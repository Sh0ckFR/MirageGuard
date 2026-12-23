import { serve } from '@hono/node-server';
import {
  createMirageGuardApp,
  type AiResponderFn,
  type FeedPolicy,
  type StateStore,
  type WebhookFormat,
} from '@mirageguard/core';
import { RedisStateStore } from './redis-store.js';
import { createSelfHostedStore, SqliteStateStore } from './sqlite-store.js';

function buildLocalLlmResponder(): AiResponderFn | undefined {
  const url = process.env.LLM_API_URL?.trim();
  if (!url) return undefined;
  const model = process.env.LLM_MODEL?.trim() || 'llama3.1:8b';
  const apiKey = process.env.LLM_API_KEY?.trim();

  return async ({ method, pathname, decoyOrgName, adminPath }) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model,
          temperature: 0.4,
          max_tokens: 260,
          messages: [
            {
              role: 'system',
              content:
                'Return valid JSON only (no markdown fences) simulating an internal staging microservice telemetry response. Never include real personal data.',
            },
            {
              role: 'user',
              content: `Organization: ${decoyOrgName}. Request: ${method} ${pathname}. Include a realistic "next_endpoint" field set to "${adminPath}/records?page=2".`,
            },
          ],
        }),
        signal: controller.signal,
      });
      if (!res.ok) return null;
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      const content = data.choices?.[0]?.message?.content?.trim();
      if (!content) return null;
      JSON.parse(content); // Ensure strict valid JSON before returning
      return content;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  };
}

const port = Number(process.env.PORT ?? '8080') || 8080;
const host = process.env.HOST ?? '0.0.0.0';
const adminPath = process.env.ADMIN_PATH ?? '/__mirage';
const adminToken = process.env.ADMIN_TOKEN ?? 'mirage-dev-token';
const siemApiToken = process.env.SIEM_API_TOKEN || undefined;
const allowQueryTokenAuth = process.env.ALLOW_QUERY_TOKEN_AUTH !== 'false';
const upstreamUrl = process.env.UPSTREAM_URL || undefined;
const sqlitePath = process.env.SQLITE_PATH ?? './data/mirageguard.db';
const redisUrl = process.env.REDIS_URL || undefined;
const redisPrefix = process.env.REDIS_KEY_PREFIX ?? 'mirageguard:';
const retentionDays = Math.max(1, Number(process.env.RETENTION_DAYS ?? '21') || 21);

const trustProxyHeaders = process.env.TRUST_PROXY_HEADERS !== 'false';
const clientIpHeader = process.env.CLIENT_IP_HEADER || undefined;
const trustedProxyHops = Math.max(
  1,
  Number(process.env.TRUSTED_PROXY_HOPS ?? '1') || 1,
);
const structuredLogging = process.env.STRUCTURED_LOGS !== 'false';

const feedPolicy: FeedPolicy =
  process.env.FEED_POLICY === 'block' || process.env.FEED_POLICY === 'off'
    ? process.env.FEED_POLICY
    : 'mirage';

const webhookFormat: WebhookFormat =
  process.env.WEBHOOK_FORMAT === 'slack' ||
  process.env.WEBHOOK_FORMAT === 'discord' ||
  process.env.WEBHOOK_FORMAT === 'cef'
    ? process.env.WEBHOOK_FORMAT
    : 'generic';

const cloudflareWaf =
  process.env.CF_ACCOUNT_ID && process.env.CF_WAF_API_TOKEN
    ? {
        accountId: process.env.CF_ACCOUNT_ID,
        apiToken: process.env.CF_WAF_API_TOKEN,
        mode:
          process.env.CF_WAF_MODE === 'block' ||
          process.env.CF_WAF_MODE === 'js_challenge'
            ? (process.env.CF_WAF_MODE as 'block' | 'js_challenge')
            : ('managed_challenge' as const),
      }
    : undefined;

let store: StateStore;
let backendLabel: string;
let cleanupTimer: ReturnType<typeof setInterval> | null = null;

if (redisUrl) {
  const redisStore = new RedisStateStore(redisUrl, {
    keyPrefix: redisPrefix,
    ttlDays: retentionDays,
  });
  try {
    await redisStore.ping();
    store = redisStore;
    backendLabel = `Redis HA (${retentionDays}d TTL, prefix=${redisPrefix})`;
  } catch (err) {
    redisStore.close();
    console.error(
      `[MirageGuard] Redis connection failed (${err instanceof Error ? err.message : String(err)}); falling back to local store.`,
    );
    const fallback = await createSelfHostedStore(sqlitePath);
    store = fallback.store;
    backendLabel =
      fallback.backend === 'sqlite'
        ? `SQLite (${sqlitePath}, ${retentionDays}d TTL)`
        : 'In-Memory LRU';
  }
} else {
  const selfHosted = await createSelfHostedStore(sqlitePath);
  store = selfHosted.store;
  backendLabel =
    selfHosted.backend === 'sqlite'
      ? `SQLite (${sqlitePath}, ${retentionDays}d TTL)`
      : 'In-Memory LRU';
}

if (store instanceof SqliteStateStore) {
  store.pruneExpired(retentionDays);
  cleanupTimer = setInterval(
    () => {
      if (store instanceof SqliteStateStore) {
        store.pruneExpired(retentionDays);
      }
    },
    6 * 60 * 60 * 1000,
  );
  cleanupTimer.unref();
}

const deceptionSeed = process.env.DECEPTION_SEED?.trim() || undefined;
const aiResponder = buildLocalLlmResponder();

const { app, config } = createMirageGuardApp(
  {
    upstreamUrl,
    adminPath,
    adminToken,
    siemApiToken,
    allowQueryTokenAuth,
    trustProxyHeaders,
    clientIpHeader,
    trustedProxyHops,
    resolveClientIp: (_req, env) => {
      const incoming = (env as { incoming?: { socket?: { remoteAddress?: string } } })
        ?.incoming;
      return incoming?.socket?.remoteAddress || undefined;
    },
    structuredLogging,
    decoyOrgName: process.env.DECOY_ORG_NAME ?? 'Acme Cloud Corp',
    deceptionSeed,
    decoyKeyPrefix: process.env.DECOY_KEY_PREFIX || undefined,
    aiResponder,
    injectBreadcrumbs: process.env.INJECT_BREADCRUMBS !== 'false',
    semanticCanary: process.env.SEMANTIC_CANARY !== 'false',
    tarpit: {
      enabled: process.env.TARPIT_ENABLED !== 'false',
      baseDelayMs: Number(process.env.TARPIT_BASE_DELAY_MS ?? '350') || 350,
      maxDelayMs: Number(process.env.TARPIT_MAX_DELAY_MS ?? '3500') || 3500,
      maxConcurrentTarpits: Number(process.env.TARPIT_MAX_CONCURRENT ?? '50') || 50,
      inflateResponses: process.env.TARPIT_INFLATE !== 'false',
      maxInflationKb: Number(process.env.TARPIT_MAX_KB ?? '24') || 24,
    },
    feed: {
      url: process.env.FEED_URL || undefined,
      policy: feedPolicy,
      reportEnabled: process.env.FEED_REPORT_ENABLED === 'true',
      reportUrl: process.env.FEED_REPORT_URL || undefined,
      instanceId: process.env.INSTANCE_ID || undefined,
    },
    alerts: {
      webhookUrl: process.env.WEBHOOK_URL || undefined,
      webhookFormat,
      webhookSecret: process.env.WEBHOOK_SECRET || undefined,
      cloudflareWaf,
    },
  },
  store,
);

const server = serve({ fetch: app.fetch, port, hostname: host }, () => {
  const displayHost = host === '0.0.0.0' ? 'localhost' : host;
  console.log('');
  console.log('  __  __ _                      ____                     _ ');
  console.log(' |  \\/  (_)_ __ __ _  __ _  ___/ ___|_   _  __ _ _ __ __| |');
  console.log(' | |\\/| | | \'__/ _` |/ _` |/ _ \\ |  _| | | |/ _` | \'__/ _` |');
  console.log(' | |  | | | | | (_| | (_| |  __/ |_| | |_| | (_| | | | (_| |');
  console.log(' |_|  |_|_|_|  \\__,_|\\__, |\\___|\\____|\\__,_|\\__,_|_|  \\__,_|');
  console.log('                     |___/                                  ');
  console.log('');
  console.log(`  Mode:        ${upstreamUrl ? `Reverse Proxy -> ${upstreamUrl}` : 'Standalone Canary (Zero-Risk)'}`);
  console.log(`  Storage:     ${backendLabel}`);
  console.log(`  Listening:   http://${displayHost}:${port}`);
  console.log(`  SOC Console: http://${displayHost}:${port}${adminPath}/dashboard`);
  console.log(`  Prometheus:  http://${displayHost}:${port}${adminPath}/metrics`);
  console.log(`  Probes:      http://${displayHost}:${port}/healthz | /readyz`);
  console.log(
    `  Client IP:   ${
      trustProxyHeaders
        ? clientIpHeader
          ? `Header ${clientIpHeader}`
          : `Proxy headers (hops=${trustedProxyHops})`
        : 'Direct TCP socket'
    }`,
  );
  console.log(`  SIEM Token:  ${siemApiToken ? 'Enabled (least-privilege read-only)' : 'Shared with ADMIN_TOKEN'}`);
  console.log(
    `  Deception:   Polymorphic (${deceptionSeed ? 'secret DECEPTION_SEED' : 'ephemeral seed'}, prefix=${config.profile.apiKeyPrefix}, path=${config.profile.dynamicPathBase}*)`,
  );
  if (aiResponder) {
    console.log(`  Hybrid LLM:  Enabled (${process.env.LLM_API_URL})`);
  }
  console.log(`  JSON Logs:   ${structuredLogging ? 'Enabled (stdout)' : 'Disabled'}`);
  console.log(`  Feed Policy: ${feedPolicy}${process.env.FEED_URL ? ` (${process.env.FEED_URL})` : ' (local)'}`);
  if (cloudflareWaf) {
    console.log(`  Auto-WAF:    Enabled (Cloudflare ${cloudflareWaf.mode})`);
  }
  console.log('');
});

function gracefulShutdown(signal: string): void {
  console.log(`[MirageGuard] Received ${signal}, shutting down gracefully...`);
  if (cleanupTimer) clearInterval(cleanupTimer);
  server.close(() => {
    if ('close' in store && typeof store.close === 'function') {
      store.close();
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
