import type {
  AlertConfig,
  AttackEvent,
  AttackerSession,
  CloudflareWafConfig,
} from '../types.js';
import { isPrivateOrReservedIp } from './ip.js';
import { classificationAtLeast } from './scoring.js';

/**
 * Formats an attacker session or event as ArcSight CEF (Common Event Format)
 * compatible with Splunk, Wazuh, QRadar, Elastic, and Microsoft Sentinel.
 */
export function formatCefEvent(
  session: AttackerSession,
  event?: AttackEvent,
): string {
  const severity =
    session.classification === 'CONFIRMED_AI_AGENT'
      ? 10
      : session.classification === 'SUSPECTED_AI_AGENT'
        ? 7
        : 4;
  const sigId = session.classification;
  const name = `MirageGuard ${session.classification} Detected`;
  const esc = (v: string) => v.replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/\|/g, '\\|');

  const ext = [
    `src=${esc(session.ip)}`,
    `cs1=${esc(session.id)}`,
    `cs1Label=SessionId`,
    `cn1=${session.score}`,
    `cn1Label=AgentConfidenceScore`,
    `cn2=${session.adaptiveChains}`,
    `cn2Label=AdaptiveChains`,
    `cn3=${session.estimatedTokensDrained}`,
    `cn3Label=EstimatedTokensDrained`,
    `request=${esc(event?.path ?? session.events.at(-1)?.path ?? '/')}`,
    `msg=${esc(session.signals.join(','))}`,
  ].join(' ');

  return `CEF:0|MirageGuard|ActiveDeception|0.2.0|${sigId}|${name}|${severity}|${ext}`;
}

/**
 * Computes an HMAC-SHA256 hex digest using the WinterCG Web Crypto API.
 * Used to sign outgoing SOAR / SIEM webhooks (`X-MirageGuard-Signature: sha256=...`).
 */
export async function signWebhookPayload(
  secret: string,
  timestampSec: string,
  body: string,
): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuffer = await crypto.subtle.sign(
    'HMAC',
    key,
    enc.encode(`${timestampSec}.${body}`),
  );
  return Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Dispatches high-confidence alerts to Slack, Discord, CEF, or generic SIEM/SOAR JSON webhooks.
 * Supports optional HMAC-SHA256 signatures (`webhookSecret`). Never throws or blocks request handling.
 */
export async function dispatchAlertIfNeeded(
  session: AttackerSession,
  config: AlertConfig,
): Promise<boolean> {
  if (!config.webhookUrl || session.alerted) {
    return false;
  }
  if (!classificationAtLeast(session.classification, config.minClassification)) {
    return false;
  }

  const isCef = config.webhookFormat === 'cef';
  const body = isCef
    ? formatCefEvent(session)
    : JSON.stringify(formatWebhookPayload(session, config.webhookFormat));

  const headers: Record<string, string> = {
    'Content-Type': isCef ? 'text/plain; charset=utf-8' : 'application/json',
    'User-Agent': 'MirageGuard-Alerts/0.2',
    'X-MirageGuard-Event': session.classification,
  };

  if (config.webhookSecret) {
    const ts = String(Math.floor(Date.now() / 1000));
    const hex = await signWebhookPayload(config.webhookSecret, ts, body);
    headers['X-MirageGuard-Timestamp'] = ts;
    headers['X-MirageGuard-Signature'] = `sha256=${hex}`;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(config.webhookUrl, {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Optional Auto-Remediation: pushes an IP Access Rule directly to the enterprise's
 * Cloudflare account so confirmed offensive AI agents are neutralized across ALL domains.
 */
export async function enforceCloudflareWafIfConfigured(
  session: AttackerSession,
  wafConfig?: CloudflareWafConfig,
): Promise<boolean> {
  if (
    !wafConfig ||
    session.wafBlocked ||
    session.classification !== 'CONFIRMED_AI_AGENT' ||
    isPrivateOrReservedIp(session.ip)
  ) {
    return false;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(wafConfig.accountId)}/firewall/access_rules/rules`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${wafConfig.apiToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          mode: wafConfig.mode,
          configuration: {
            target: 'ip',
            value: session.ip,
          },
          notes: `MirageGuard auto-remediation: CONFIRMED_AI_AGENT (score=${session.score}, chains=${session.adaptiveChains})`,
        }),
        signal: controller.signal,
      },
    );
    clearTimeout(timer);
    return res.ok;
  } catch {
    return false;
  }
}

export function formatWebhookPayload(
  session: AttackerSession,
  format: AlertConfig['webhookFormat'],
): unknown {
  const headline = `[MirageGuard] ${session.classification} detected (${session.score}/100)`;
  const summaryLines = [
    `IP: ${session.ip}${session.relatedIps.length ? ` (linked IPs: ${session.relatedIps.join(', ')})` : ''}`,
    `Adaptive chains: ${session.adaptiveChains} | Honeytoken reuses: ${session.honeytokenReuses} | Tokens drained: ~${session.estimatedTokensDrained}`,
    `Signals: ${session.signals.join(', ')}`,
  ];

  if (format === 'slack') {
    return {
      text: `${headline}\n${summaryLines.join('\n')}`,
    };
  }

  if (format === 'discord') {
    return {
      content: `**${headline}**\n\`\`\`\n${summaryLines.join('\n')}\n\`\`\``,
    };
  }

  return {
    source: 'mirageguard',
    event: 'ai_agent_detected',
    timestamp: new Date().toISOString(),
    sessionId: session.id,
    ip: session.ip,
    relatedIps: session.relatedIps,
    score: session.score,
    classification: session.classification,
    signals: session.signals,
    adaptiveChains: session.adaptiveChains,
    honeytokenReuses: session.honeytokenReuses,
    estimatedTokensDrained: session.estimatedTokensDrained,
    totalTarpitMs: session.totalTarpitMs,
    cef: formatCefEvent(session),
    recentPaths: session.events.slice(-10).map((e) => `${e.method} ${e.path}`),
  };
}
