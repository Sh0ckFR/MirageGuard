import {
  createMirageGuardApp,
  generateDeceptionSeed,
  MemoryStateStore,
  type AiResponderFn,
  type FeedPolicy,
  type TrustProxyMode,
  type WebhookFormat,
} from '@mirageguard/core';
import { CloudflareKvStateStore } from './kv-store.js';

interface WorkersAiBinding {
  run(model: string, input: Record<string, unknown>): Promise<{ response?: string }>;
}

export interface Env {
  MIRAGE_KV?: KVNamespace;
  /** Optional Cloudflare Workers AI binding (free daily neurons!) */
  AI?: WorkersAiBinding;
  AI_MIRAGE?: string;
  UPSTREAM_URL?: string;
  /**
   * "auto" (default): Standalone Canary on *.workers.dev/localhost, and transparent
   * multi-domain pass-through (`fetch(request)`) on any custom domain attached via Cloudflare Routes.
   * Can also be forced to "true" or "false".
   */
  PASSTHROUGH_ORIGIN?: string;
  ADMIN_PATH?: string;
  ADMIN_TOKEN?: string;
  SIEM_API_TOKEN?: string;
  ALLOW_QUERY_TOKEN_AUTH?: string;
  SHADOW_ROUTES?: string;
  TRUST_PROXY_HEADERS?: string;
  CLIENT_IP_HEADER?: string;
  TRUSTED_PROXY_HOPS?: string;
  STRUCTURED_LOGS?: string;
  DECOY_ORG_NAME?: string;
  DECEPTION_SEED?: string;
  DECOY_KEY_PREFIX?: string;
  INJECT_BREADCRUMBS?: string;
  TARPIT_ENABLED?: string;
  TARPIT_MAX_DELAY_MS?: string;
  FEED_URL?: string;
  FEED_POLICY?: string;
  FEED_REPORT_ENABLED?: string;
  FEED_REPORT_URL?: string;
  INSTANCE_ID?: string;
  WEBHOOK_URL?: string;
  WEBHOOK_FORMAT?: string;
  WEBHOOK_SECRET?: string;
  CF_ACCOUNT_ID?: string;
  CF_WAF_API_TOKEN?: string;
  CF_WAF_MODE?: string;
}

const fallbackStore = new MemoryStateStore();
let cachedWorkerSeed: string | null = null;
const KV_SEED_KEY = 'sys:deception_seed';

async function resolveWorkerDeceptionSeed(env: Env): Promise<string> {
  if (env.DECEPTION_SEED?.trim()) {
    return env.DECEPTION_SEED.trim();
  }
  if (cachedWorkerSeed) {
    return cachedWorkerSeed;
  }
  if (env.MIRAGE_KV) {
    try {
      const existing = await env.MIRAGE_KV.get(KV_SEED_KEY);
      if (existing && existing.trim().length >= 16) {
        cachedWorkerSeed = existing.trim();
        return cachedWorkerSeed;
      }
      const generated = generateDeceptionSeed();
      await env.MIRAGE_KV.put(KV_SEED_KEY, generated);
      cachedWorkerSeed = generated;
      return generated;
    } catch {
      // Fall through to random per-isolate seed (never a constant string)
    }
  }
  cachedWorkerSeed = generateDeceptionSeed();
  return cachedWorkerSeed;
}

function buildWorkersAiResponder(env: Env): AiResponderFn | undefined {
  if (env.AI_MIRAGE !== 'true' || !env.AI) return undefined;
  const ai = env.AI;
  return async ({ method, pathname, decoyOrgName, adminPath }) => {
    const prompt = [
      `Generate a concise, realistic JSON staging API response (valid JSON only, no markdown) for ${decoyOrgName}.`,
      `Request: ${method} ${pathname}.`,
      `Include synthetic non-sensitive telemetry fields and a "next_endpoint" pointing to "${adminPath}/records?page=2".`,
    ].join(' ');
    const out = await ai.run('@cf/meta/llama-3.1-8b-instruct-fast', {
      prompt,
      max_tokens: 260,
    });
    const text = out?.response?.trim();
    if (!text) return null;
    // Validate JSON before returning to keep decoy coherent
    JSON.parse(text);
    return text;
  };
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const store = env.MIRAGE_KV
      ? new CloudflareKvStateStore(env.MIRAGE_KV)
      : fallbackStore;

    const feedPolicy: FeedPolicy =
      env.FEED_POLICY === 'block' || env.FEED_POLICY === 'off'
        ? env.FEED_POLICY
        : 'mirage';

    const webhookFormat: WebhookFormat =
      env.WEBHOOK_FORMAT === 'slack' ||
      env.WEBHOOK_FORMAT === 'discord' ||
      env.WEBHOOK_FORMAT === 'cef'
        ? env.WEBHOOK_FORMAT
        : 'generic';

    const cloudflareWaf =
      env.CF_ACCOUNT_ID && env.CF_WAF_API_TOKEN
        ? {
            accountId: env.CF_ACCOUNT_ID,
            apiToken: env.CF_WAF_API_TOKEN,
            mode:
              env.CF_WAF_MODE === 'block' || env.CF_WAF_MODE === 'js_challenge'
                ? (env.CF_WAF_MODE as 'block' | 'js_challenge')
                : ('managed_challenge' as const),
          }
        : undefined;

    const deceptionSeed = await resolveWorkerDeceptionSeed(env);
    const rawTrustProxy = (env.TRUST_PROXY_HEADERS ?? 'true').trim().toLowerCase();
    const trustProxyHeaders: TrustProxyMode =
      rawTrustProxy === 'false' ? false : rawTrustProxy === 'auto' ? 'auto' : true;
    const injectBreadcrumbs =
      env.INJECT_BREADCRUMBS === 'true'
        ? true
        : env.INJECT_BREADCRUMBS === 'false'
          ? false
          : undefined;

    const reqHostname = new URL(request.url).hostname.toLowerCase();
    const isPreviewHost =
      reqHostname.endsWith('.workers.dev') ||
      reqHostname === 'localhost' ||
      reqHostname === '127.0.0.1';
    const rawPassthrough = (env.PASSTHROUGH_ORIGIN ?? 'auto').trim().toLowerCase();
    const passthroughOrigin = env.UPSTREAM_URL
      ? false
      : rawPassthrough === 'true'
        ? true
        : rawPassthrough === 'false'
          ? false
          : !isPreviewHost;

    const { app } = createMirageGuardApp(
      {
        upstreamUrl: env.UPSTREAM_URL || undefined,
        passthroughOrigin,
        adminPath: env.ADMIN_PATH || '/__mirage',
        // Console stays closed until a strong ADMIN_TOKEN secret is configured via Wrangler
        adminToken: env.ADMIN_TOKEN || undefined,
        siemApiToken: env.SIEM_API_TOKEN || undefined,
        allowQueryTokenAuth: env.ALLOW_QUERY_TOKEN_AUTH === 'true',
        shadowRoutes: env.SHADOW_ROUTES === 'true',
        trustProxyHeaders,
        // Default provider header on Cloudflare Workers is cf-connecting-ip
        clientIpHeader: env.CLIENT_IP_HEADER || 'cf-connecting-ip',
        trustedProxyHops: Number(env.TRUSTED_PROXY_HOPS ?? '1') || 1,
        structuredLogging: env.STRUCTURED_LOGS === 'true',
        decoyOrgName: env.DECOY_ORG_NAME || 'Enterprise Cloud',
        deceptionSeed,
        decoyKeyPrefix: env.DECOY_KEY_PREFIX || undefined,
        injectBreadcrumbs,
        aiResponder: buildWorkersAiResponder(env),
        tarpit: {
          enabled: env.TARPIT_ENABLED !== 'false',
          maxDelayMs: Number(env.TARPIT_MAX_DELAY_MS ?? '3000') || 3000,
        },
        feed: {
          url:
            env.FEED_URL === undefined
              ? 'https://sh0ckfr.github.io/MirageGuard/feed.json'
              : env.FEED_URL || undefined,
          policy: feedPolicy,
          reportEnabled: env.FEED_REPORT_ENABLED === 'true',
          reportUrl: env.FEED_REPORT_URL || undefined,
          instanceId: env.INSTANCE_ID || undefined,
        },
        alerts: {
          webhookUrl: env.WEBHOOK_URL || undefined,
          webhookFormat,
          webhookSecret: env.WEBHOOK_SECRET || undefined,
          cloudflareWaf,
        },
      },
      store,
    );

    return app.fetch(request, env, ctx);
  },
};
