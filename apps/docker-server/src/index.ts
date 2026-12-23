import { serve } from '@hono/node-server';
import {
  createMirageGuardApp,
  type FeedPolicy,
  type WebhookFormat,
} from '@mirageguard/core';
import { createSelfHostedStore } from './sqlite-store.js';

const port = Number(process.env.PORT ?? '8080') || 8080;
const host = process.env.HOST ?? '0.0.0.0';
const adminPath = process.env.ADMIN_PATH ?? '/__mirage';
const adminToken = process.env.ADMIN_TOKEN ?? 'mirage-dev-token';
const upstreamUrl = process.env.UPSTREAM_URL || undefined;
const sqlitePath = process.env.SQLITE_PATH ?? './data/mirageguard.db';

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

const { store, backend } = await createSelfHostedStore(sqlitePath);

const { app } = createMirageGuardApp(
  {
    upstreamUrl,
    adminPath,
    adminToken,
    decoyOrgName: process.env.DECOY_ORG_NAME ?? 'Acme Cloud Corp',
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
      cloudflareWaf,
    },
  },
  store,
);

serve({ fetch: app.fetch, port, hostname: host }, () => {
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
  console.log(`  Storage:     ${backend === 'sqlite' ? `SQLite (${sqlitePath})` : 'In-Memory LRU'}`);
  console.log(`  Listening:   http://${displayHost}:${port}`);
  console.log(`  SOC Console: http://${displayHost}:${port}${adminPath}/dashboard`);
  console.log(`  Feed Policy: ${feedPolicy}${process.env.FEED_URL ? ` (${process.env.FEED_URL})` : ' (local)'}`);
  if (cloudflareWaf) {
    console.log(`  Auto-WAF:    Enabled (Cloudflare ${cloudflareWaf.mode})`);
  }
  console.log('');
});
