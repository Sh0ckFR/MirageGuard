import type { AttackerSession, TarpitConfig } from '../types.js';
import type { DeceptionProfile } from './polymorph.js';

let activeTarpitSlots = 0;
const activeTarpitByIp = new Map<string, number>();

export function getActiveTarpitCount(): number {
  return activeTarpitSlots;
}

export function getActiveTarpitCountForIp(ip: string): number {
  return activeTarpitByIp.get(ip) ?? 0;
}

/**
 * Rough token count estimate (~4 chars per token for English/JSON).
 */
export function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

/**
 * Computes progressive non-blocking tarpit delay (safe for Cloudflare Workers & Node).
 * Includes both global and per-IP concurrency caps so a single client cannot starve
 * tarpit slots or exhaust server sockets.
 */
export function computeTarpitDelayMs(
  session: AttackerSession,
  config: TarpitConfig,
  clientIp?: string,
): number {
  if (!config.enabled) return 0;
  if (activeTarpitSlots >= config.maxConcurrentTarpits) {
    // Shed latency gracefully under flood while keeping Mirage & context drain active
    return 0;
  }
  const ip = clientIp ?? session.ip;
  const maxPerIp = Math.max(1, config.maxConcurrentTarpitsPerIp || 3);
  if ((activeTarpitByIp.get(ip) ?? 0) >= maxPerIp) {
    return 0;
  }

  let multiplier = 1;
  if (session.classification === 'CONFIRMED_AI_AGENT') {
    multiplier = 2.5;
  } else if (session.classification === 'SUSPECTED_AI_AGENT') {
    multiplier = 1.6;
  } else if (session.lureHits <= 1) {
    return Math.min(120, config.maxDelayMs);
  }

  const raw = Math.round(
    config.baseDelayMs * multiplier + Math.min(session.requestCount, 12) * 180,
  );
  const jitterFactor = 0.85 + Math.random() * 0.3;
  return Math.min(config.maxDelayMs, Math.max(0, Math.round(raw * jitterFactor)));
}

export async function applyTarpitDelay(
  ms: number,
  maxConcurrent: number,
  clientIp = 'unknown',
  maxPerIp = 3,
): Promise<number> {
  const perIpCap = Math.max(1, Math.min(maxPerIp, maxConcurrent));
  const currentForIp = activeTarpitByIp.get(clientIp) ?? 0;
  if (ms <= 0 || activeTarpitSlots >= maxConcurrent || currentForIp >= perIpCap) {
    return 0;
  }
  activeTarpitSlots += 1;
  activeTarpitByIp.set(clientIp, currentForIp + 1);
  try {
    await new Promise((resolve) => setTimeout(resolve, ms));
    return ms;
  } finally {
    activeTarpitSlots = Math.max(0, activeTarpitSlots - 1);
    const remaining = (activeTarpitByIp.get(clientIp) ?? 1) - 1;
    if (remaining <= 0) {
      activeTarpitByIp.delete(clientIp);
    } else {
      activeTarpitByIp.set(clientIp, remaining);
    }
  }
}

/**
 * Generates realistic, verbose synthetic telemetry records to expand
 * an automated crawler/agent's context window safely without real data.
 */
export function buildSyntheticAuditRecords(
  sessionId: string,
  page: number,
  targetKb: number,
  profile?: DeceptionProfile,
): {
  page: number;
  next_cursor: string;
  has_more: boolean;
  total_estimated: number;
  records: Array<Record<string, unknown>>;
} {
  const records: Array<Record<string, unknown>> = [];
  const maxBytes = Math.max(1024, Math.min(targetKb, 48) * 1024);
  let approxBytes = 256;
  let index = (page - 1) * 25 + 1;

  const services = profile?.labyrinthServices ?? [
    'billing-sync',
    'iam-federation',
    'vault-proxy',
    'ledger-worker',
  ];
  const shardPrefix = profile?.labyrinthShardPrefix ?? 'shard';
  const summaryPrefix =
    profile?.labyrinthSummaryPrefix ?? 'Periodic reconciliation completed for';
  const totalEstimated = profile?.labyrinthTotalEstimated ?? 14820;
  const primaryRegion = profile?.envRegion ?? 'eu-west-1';
  const regions = [primaryRegion, 'eu-central-1', 'us-east-1'];

  while (approxBytes < maxBytes && records.length < 120) {
    const rec = {
      event_id: `evt_${sessionId.slice(-6)}_${page}_${index}`,
      tenant: `${shardPrefix}-${(index % 9) + 1}`,
      service: services[index % services.length],
      status: index % 7 === 0 ? 'partial_sync_retry' : 'verified',
      region: regions[index % regions.length],
      checksum: `sha256:${((index * 2654435761) >>> 0).toString(16).padStart(8, '0')}a9f4c2e1`,
      trace_context: {
        parent_span: `sp_${page}_${index}_root`,
        upstream_route: `/api/v2/audit/${shardPrefix}-${(index % 12) + 1}/details`,
        latency_ms: 42 + (index % 190),
        policy_version: `2026.12.${(index % 20) + 1}`,
      },
      summary: `${summaryPrefix} ${shardPrefix} ${index}; next checkpoint queued on internal node.`,
    };
    approxBytes += JSON.stringify(rec).length + 2;
    records.push(rec);
    index += 1;
  }

  return {
    page,
    next_cursor: `cur_${sessionId.slice(-6)}_p${page + 1}`,
    has_more: true,
    total_estimated: totalEstimated,
    records,
  };
}
