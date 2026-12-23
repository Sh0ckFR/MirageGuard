import { Hono, type MiddlewareHandler } from 'hono';
import { renderDashboardHtml, renderLoginHtml } from './dashboard/ui.js';
import {
  dispatchAlertIfNeeded,
  enforceCloudflareWafIfConfigured,
  formatCefEvent,
  signWebhookPayload,
} from './engine/alerts.js';
import {
  buildAnonymizedReport,
  fetchThreatFeed,
  lookupCollectiveFeed,
  submitCollectiveReport,
} from './engine/feed.js';
import {
  extractCandidateHoneytokens,
  generateId,
} from './engine/honeytokens.js';
import { matchLurePath } from './engine/lures.js';
import { formatPrometheusMetrics } from './engine/metrics.js';
import {
  deriveDeceptionProfile,
  generateDeceptionSeed,
} from './engine/polymorph.js';
import { proxyToUpstream } from './engine/proxy.js';
import { generateMirageResponse } from './engine/scenarios.js';
import { updateSessionScore } from './engine/scoring.js';
import {
  applyTarpitDelay,
  computeTarpitDelayMs,
  estimateTokens,
  getActiveTarpitCount,
} from './engine/tarpit.js';
import type { StateStore } from './storage/interface.js';
import { MemoryStateStore } from './storage/memory.js';
import type {
  AttackEvent,
  AttackerSession,
  MirageGuardConfig,
  PartialMirageGuardConfig,
  StructuredLogEntry,
} from './types.js';

export * from './types.js';
export * from './storage/interface.js';
export * from './storage/memory.js';
export { formatCefEvent, signWebhookPayload } from './engine/alerts.js';
export { buildAnonymizedReport, lookupCollectiveFeed } from './engine/feed.js';
export { matchLurePath } from './engine/lures.js';
export { formatPrometheusMetrics } from './engine/metrics.js';
export {
  deriveDeceptionProfile,
  generateDeceptionSeed,
  type DeceptionProfile,
} from './engine/polymorph.js';
export { updateSessionScore } from './engine/scoring.js';

const SESSION_COOKIE_NAME = 'mg_admin_session';

export function resolveConfig(
  input: PartialMirageGuardConfig = {},
): MirageGuardConfig {
  const hops =
    typeof input.trustedProxyHops === 'number' &&
    Number.isFinite(input.trustedProxyHops) &&
    input.trustedProxyHops >= 1
      ? Math.floor(input.trustedProxyHops)
      : 1;

  const deceptionSeed = input.deceptionSeed?.trim() || generateDeceptionSeed();
  const profile = deriveDeceptionProfile(deceptionSeed, {
    decoyKeyPrefix: input.decoyKeyPrefix,
  });

  return {
    upstreamUrl: input.upstreamUrl,
    upstreamTimeoutMs: input.upstreamTimeoutMs ?? 10_000,
    adminPath: (input.adminPath ?? '/__mirage').replace(/\/+$/, ''),
    adminToken: input.adminToken ?? 'mirage-dev-token',
    siemApiToken: input.siemApiToken || undefined,
    allowQueryTokenAuth: input.allowQueryTokenAuth ?? true,
    injectBreadcrumbs: input.injectBreadcrumbs ?? true,
    semanticCanary: input.semanticCanary ?? true,
    trustProxyHeaders: input.trustProxyHeaders ?? true,
    clientIpHeader: input.clientIpHeader?.trim() || undefined,
    trustedProxyHops: hops,
    resolveClientIp: input.resolveClientIp,
    structuredLogging: input.structuredLogging ?? false,
    onStructuredLog: input.onStructuredLog,
    decoyOrgName: input.decoyOrgName ?? 'Acme Cloud Corp',
    deceptionSeed,
    decoyKeyPrefix: profile.apiKeyPrefix,
    profile,
    aiResponder: input.aiResponder,
    tarpit: {
      enabled: input.tarpit?.enabled ?? true,
      baseDelayMs: input.tarpit?.baseDelayMs ?? 350,
      maxDelayMs: input.tarpit?.maxDelayMs ?? 3500,
      maxConcurrentTarpits: input.tarpit?.maxConcurrentTarpits ?? 50,
      inflateResponses: input.tarpit?.inflateResponses ?? true,
      maxInflationKb: input.tarpit?.maxInflationKb ?? 24,
    },
    feed: {
      url: input.feed?.url,
      policy: input.feed?.policy ?? 'mirage',
      refreshIntervalMs: input.feed?.refreshIntervalMs ?? 15 * 60 * 1000,
      reportEnabled: input.feed?.reportEnabled ?? false,
      reportUrl: input.feed?.reportUrl,
      instanceId: input.feed?.instanceId ?? generateId('inst'),
    },
    alerts: {
      webhookUrl: input.alerts?.webhookUrl,
      webhookFormat: input.alerts?.webhookFormat ?? 'generic',
      webhookSecret: input.alerts?.webhookSecret || undefined,
      minClassification: input.alerts?.minClassification ?? 'CONFIRMED_AI_AGENT',
      cloudflareWaf: input.alerts?.cloudflareWaf,
    },
  };
}

/**
 * Constant-time string comparison (WinterCG compatible, no Node crypto needed).
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

async function deriveSessionCookieValue(adminToken: string): Promise<string> {
  const data = new TextEncoder().encode(`mirageguard-session-v1:${adminToken}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function getCookie(request: Request, name: string): string | null {
  const header = request.headers.get('cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

function normalizeIpAddress(raw: string): string {
  const trimmed = raw.trim();
  // Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:203.0.113.10 -> 203.0.113.10)
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

/**
 * Extracts the real client IP while defending against X-Forwarded-For spoofing:
 * 1. When `clientIpHeader` is configured (e.g. True-Client-IP, X-Azure-ClientIP), uses it first.
 * 2. When reading `X-Forwarded-For`, counts `trustedProxyHops` from the RIGHT so attacker-prepended
 *    leftmost IPs cannot spoof identity behind NGINX, HAProxy, F5, AWS ALB, or Azure Front Door.
 * 3. Falls back to runtime `resolveClientIp` (e.g. TCP socket remoteAddress) when not behind a proxy.
 */
export function extractClientIp(
  request: Request,
  config: Pick<
    MirageGuardConfig,
    'trustProxyHeaders' | 'clientIpHeader' | 'trustedProxyHops' | 'resolveClientIp'
  >,
  env?: unknown,
): string {
  if (config.trustProxyHeaders) {
    if (config.clientIpHeader) {
      const explicit = request.headers.get(config.clientIpHeader);
      if (explicit) {
        const parts = explicit
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean);
        const last = parts[parts.length - 1];
        if (last) {
          return normalizeIpAddress(last);
        }
      }
    }

    const cfIp = request.headers.get('cf-connecting-ip');
    if (cfIp?.trim()) return normalizeIpAddress(cfIp);

    const xff = request.headers.get('x-forwarded-for');
    if (xff) {
      const parts = xff
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      if (parts.length > 0) {
        const hops = Math.max(1, config.trustedProxyHops || 1);
        const idx = Math.max(0, parts.length - hops);
        const chosen = parts[idx];
        if (chosen) return normalizeIpAddress(chosen);
      }
    }

    const realIp = request.headers.get('x-real-ip');
    if (realIp?.trim()) return normalizeIpAddress(realIp);
  }

  const runtimeIp = config.resolveClientIp?.(request, env);
  if (runtimeIp?.trim()) {
    return normalizeIpAddress(runtimeIp);
  }

  return '127.0.0.1';
}

type AdminAuthRole = 'admin' | 'siem' | 'none';

async function resolveAdminAuth(
  request: Request,
  config: MirageGuardConfig,
): Promise<{ role: AdminAuthRole; viaQueryToken: boolean }> {
  const url = new URL(request.url);
  if (config.allowQueryTokenAuth) {
    const queryToken = url.searchParams.get('token');
    if (queryToken && constantTimeEqual(queryToken, config.adminToken)) {
      return { role: 'admin', viaQueryToken: true };
    }
  }

  const headerToken = request.headers.get('x-mirage-token');
  const auth = request.headers.get('authorization');
  const bearerToken = auth?.startsWith('Bearer ') ? auth.slice(7) : null;
  const presented = headerToken || bearerToken;

  if (presented) {
    if (constantTimeEqual(presented, config.adminToken)) {
      return { role: 'admin', viaQueryToken: false };
    }
    if (config.siemApiToken && constantTimeEqual(presented, config.siemApiToken)) {
      return { role: 'siem', viaQueryToken: false };
    }
  }

  const cookieVal = getCookie(request, SESSION_COOKIE_NAME);
  if (cookieVal) {
    const expected = await deriveSessionCookieValue(config.adminToken);
    if (constantTimeEqual(cookieVal, expected)) {
      return { role: 'admin', viaQueryToken: false };
    }
  }

  return { role: 'none', viaQueryToken: false };
}

function emitStructuredLog(
  config: MirageGuardConfig,
  entry: StructuredLogEntry,
): void {
  if (config.onStructuredLog) {
    try {
      config.onStructuredLog(entry);
    } catch {
      // Never break request handling on log sink failure
    }
  }
  if (config.structuredLogging) {
    console.log(JSON.stringify(entry));
  }
}

function buildAdminCookieHeader(
  value: string,
  adminPath: string,
  isHttps: boolean,
  maxAgeSec: number,
): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${value}`,
    `Path=${adminPath}`,
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

/**
 * Core request interception handler shared by standalone app and 3-line middleware.
 * Returns a Response when intercepted (Mirage / Collective Block / Admin), or null to pass through.
 */
async function handleMirageInterception(
  req: Request,
  config: MirageGuardConfig,
  store: StateStore,
  env?: unknown,
): Promise<Response | null> {
  const url = new URL(req.url);
  const ip = extractClientIp(req, config, env);
  const userAgent = req.headers.get('user-agent') ?? 'unknown';

  await store.incrementMetrics({ totalRequests: 1 });

  // 1. Collective Threat Feed lookup (21-day TTL community intelligence)
  const feedEntry = await lookupCollectiveFeed(ip, config.feed, store);
  if (feedEntry && feedEntry.tier === 2 && config.feed.policy === 'block') {
    await store.incrementMetrics({ feedBlockedRequests: 1 });
    emitStructuredLog(config, {
      timestamp: new Date().toISOString(),
      service: 'mirageguard',
      event_type: 'collective_block',
      ip,
      related_ips: [],
      classification: 'CONFIRMED_AI_AGENT',
      score: feedEntry.confidence,
      method: req.method,
      path: url.pathname + url.search,
      status: 403,
      scenario: 'collective_feed_block',
      adaptive_chain: false,
      honeytoken_matched: false,
      cross_ip_pivot: false,
      tarpit_ms: 0,
      tokens_drained: 0,
      signals: feedEntry.patterns,
    });
    return new Response(
      JSON.stringify({
        error: 'forbidden',
        code: 'ACCESS_DENIED',
        message: 'Request blocked by edge security policy.',
      }),
      { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } },
    );
  }

  // 2. Match lure path & extract honeytokens from URL/headers (and body only when relevant)
  const lure = matchLurePath(url.pathname, config.profile);
  let candidateTokens = extractCandidateHoneytokens(
    req.url,
    req.headers,
    '',
    config.profile,
  );
  let requestBodyText = '';

  const existingIpSession = await store.getSessionByIp(ip);
  if ((lure || existingIpSession) && req.method !== 'GET' && req.method !== 'HEAD') {
    try {
      requestBodyText = (await req.clone().text()).slice(0, 16_384);
      if (requestBodyText) {
        const bodyTokens = extractCandidateHoneytokens(
          req.url,
          req.headers,
          requestBodyText,
          config.profile,
        );
        candidateTokens = Array.from(new Set([...candidateTokens, ...bodyTokens]));
      }
    } catch {
      // Ignore unreadable body
    }
  }

  const matchedTokenRecords = [];
  for (const tok of candidateTokens) {
    const rec = await store.getHoneytoken(tok);
    if (rec) matchedTokenRecords.push(rec);
  }

  const forceFeedMirage =
    Boolean(feedEntry && feedEntry.tier === 2 && config.feed.policy === 'mirage') &&
    url.pathname !== '/' &&
    url.pathname !== '/health';

  const shouldTrap = Boolean(lure || matchedTokenRecords.length > 0 || forceFeedMirage);
  if (!shouldTrap) {
    return null;
  }

  // 3. Resolve or create session (supports Cross-IP Pivot via stolen honeytokens)
  const now = Date.now();
  let session: AttackerSession | null = existingIpSession;
  let crossIpPivot = false;
  let honeytokenReused = false;
  let semanticCanaryTriggered = false;
  let earliestIssuedAt: number | undefined;

  for (const rec of matchedTokenRecords) {
    rec.useCount += 1;
    if (!rec.usedByIps.includes(ip)) {
      rec.usedByIps.push(ip);
    }
    await store.saveHoneytoken(rec);

    if (rec.kind === 'canary_code') {
      semanticCanaryTriggered = true;
    } else if (rec.kind !== 'admin_path') {
      honeytokenReused = true;
    }

    if (earliestIssuedAt === undefined || rec.issuedAt < earliestIssuedAt) {
      earliestIssuedAt = rec.issuedAt;
    }
    if (rec.issuedIp !== ip) {
      crossIpPivot = true;
    }
    if (!session) {
      const linked = await store.getSessionById(rec.sessionId);
      if (linked) session = linked;
    }
  }

  if (!session) {
    session = {
      id: generateId('sess'),
      ip,
      relatedIps: [],
      userAgent,
      firstSeen: now,
      lastSeen: now,
      requestCount: 0,
      lureHits: 0,
      adaptiveChains: 0,
      honeytokenReuses: 0,
      crossIpCorrelations: 0,
      machineSpeedChains: 0,
      semanticCanaryHits: 0,
      score: 0,
      classification: 'BENIGN',
      signals: [],
      estimatedTokensDrained: 0,
      totalTarpitMs: 0,
      issuedTokens: [],
      issuedPaths: [],
      events: [],
      alerted: false,
      reportedToFeed: false,
    };
  }

  if (session.ip !== ip && !session.relatedIps.includes(ip)) {
    session.relatedIps.push(ip);
    crossIpPivot = true;
  }

  session.lastSeen = now;
  session.requestCount += 1;
  if (userAgent !== 'unknown') {
    session.userAgent = userAgent;
  }

  const followedDynamicPath = session.issuedPaths.some((p) =>
    url.pathname.startsWith(p),
  );
  const adaptiveChain =
    followedDynamicPath ||
    honeytokenReused ||
    semanticCanaryTriggered ||
    (lure?.scenario === 'labyrinth_endpoint' && session.lureHits >= 1) ||
    (lure?.scenario === 'mcp_server' && requestBodyText.includes('tools/call'));

  const referenceTimestamp = earliestIssuedAt ?? session.lastArtifactAt;
  const reactionTimeMs =
    adaptiveChain && referenceTimestamp ? Math.max(1, now - referenceTimestamp) : undefined;

  // 4. Offensive Turing Test scoring
  updateSessionScore({
    session,
    lureMatched: Boolean(lure),
    highValueLure: Boolean(lure?.highValue),
    adaptiveChain,
    reactionTimeMs,
    honeytokenReused,
    crossIpPivot,
    semanticCanaryTriggered,
    feedTierHit: feedEntry?.tier,
  });

  // 5. Anti-DoS capped progressive Tarpit
  const plannedDelay = computeTarpitDelayMs(session, config.tarpit);
  const tarpitMs = await applyTarpitDelay(
    plannedDelay,
    config.tarpit.maxConcurrentTarpits,
  );

  // 6. Generate stateful Mirage response
  const scenarioName = lure?.scenario ?? 'labyrinth_endpoint';
  const mirageRes = await generateMirageResponse({
    scenario: scenarioName,
    pathname: url.pathname,
    searchParams: url.searchParams,
    method: req.method,
    requestBodyText,
    session,
    store,
    config,
    matchedTokens: matchedTokenRecords.map((r) => r.token),
  });

  if (mirageRes.issuedArtifact) {
    session.lastArtifactAt = Date.now();
  }

  const estTokens = estimateTokens(mirageRes.body);
  session.estimatedTokensDrained += estTokens;
  session.totalTarpitMs += tarpitMs;

  const event: AttackEvent = {
    id: generateId('ev'),
    timestamp: now,
    ip,
    method: req.method,
    path: url.pathname + url.search,
    status: mirageRes.status,
    userAgent,
    scenario: scenarioName,
    lureMatched: Boolean(lure),
    adaptiveChain,
    reactionTimeMs,
    honeytokenMatched: matchedTokenRecords[0]?.token,
    crossIpPivot,
    tarpitMs,
    responseBytes: mirageRes.body.length,
    estimatedTokens: estTokens,
    notes: mirageRes.notes,
  };

  session.events.push(event);
  if (session.events.length > 100) {
    session.events = session.events.slice(-100);
  }

  // 7. Alerts, Auto-WAF & opt-in collective reporting (all fail-safe)
  if (!session.alerted) {
    const sent = await dispatchAlertIfNeeded(session, config.alerts);
    if (sent) session.alerted = true;
  }
  if (!session.wafBlocked && config.alerts.cloudflareWaf) {
    const blocked = await enforceCloudflareWafIfConfigured(
      session,
      config.alerts.cloudflareWaf,
    );
    if (blocked) session.wafBlocked = true;
  }
  if (!session.reportedToFeed && session.classification === 'CONFIRMED_AI_AGENT') {
    const reported = await submitCollectiveReport(session, config.feed);
    if (reported) session.reportedToFeed = true;
  }

  await store.saveSession(session);
  await store.incrementMetrics({
    mirageRequests: 1,
    feedMiragedRequests: forceFeedMirage ? 1 : 0,
    estimatedTokensDrained: estTokens,
    totalTarpitMs: tarpitMs,
  });

  emitStructuredLog(config, {
    timestamp: new Date(now).toISOString(),
    service: 'mirageguard',
    event_type: 'mirage_intercept',
    ip,
    related_ips: session.relatedIps,
    session_id: session.id,
    classification: session.classification,
    score: session.score,
    method: req.method,
    path: url.pathname + url.search,
    status: mirageRes.status,
    scenario: scenarioName,
    adaptive_chain: adaptiveChain,
    honeytoken_matched: matchedTokenRecords.length > 0,
    cross_ip_pivot: crossIpPivot,
    tarpit_ms: tarpitMs,
    tokens_drained: estTokens,
    signals: session.signals,
  });

  const responseHeaders = new Headers(mirageRes.headers ?? {});
  responseHeaders.set('Content-Type', mirageRes.contentType);
  responseHeaders.set('X-Request-Id', event.id);

  return new Response(mirageRes.body, {
    status: mirageRes.status,
    headers: responseHeaders,
  });
}

/**
 * 3-Line Drop-In Hono Middleware for SaaS developers who want MirageGuard
 * embedded directly inside an existing Hono / Edge / Node application.
 */
export function createMirageGuardMiddleware(
  partialConfig: PartialMirageGuardConfig = {},
  store: StateStore = new MemoryStateStore(),
): MiddlewareHandler {
  const config = resolveConfig(partialConfig);
  return async (c, next) => {
    const intercepted = await handleMirageInterception(c.req.raw, config, store, c.env);
    if (intercepted) {
      return intercepted;
    }
    await store.incrementMetrics({ proxiedRequests: 1 });
    await next();
  };
}

/**
 * Creates a WinterCG-compatible Hono application implementing MirageGuard.
 * Runs identically on Cloudflare Workers, Node.js/Docker, Bun, Deno, and Edge platforms.
 */
export function createMirageGuardApp(
  partialConfig: PartialMirageGuardConfig = {},
  store: StateStore = new MemoryStateStore(),
): { app: Hono; config: MirageGuardConfig; store: StateStore } {
  const config = resolveConfig(partialConfig);
  const app = new Hono();

  // --- Kubernetes / Load-Balancer Liveness & Readiness Probes ---
  const healthHandler = async (c: { json: (data: unknown, status?: 200) => Response }) => {
    const metrics = await store.getMetrics();
    return c.json({
      status: 'ok',
      service: 'mirageguard',
      mode: config.upstreamUrl ? 'reverse-proxy' : 'standalone-canary',
      uptimeSec: Math.max(0, Math.floor((Date.now() - metrics.startedAt) / 1000)),
    });
  };
  app.get('/healthz', healthHandler);
  app.get('/readyz', healthHandler);

  // --- Admin Login / Logout (HttpOnly SameSite=Strict cookie) ---
  app.post(`${config.adminPath}/login`, async (c) => {
    const url = new URL(c.req.url);
    const body = await c.req.parseBody();
    const submitted = typeof body.token === 'string' ? body.token : '';
    if (!constantTimeEqual(submitted, config.adminToken)) {
      return c.html(renderLoginHtml(config.adminPath, 'Invalid admin token.'), 401);
    }
    const cookieVal = await deriveSessionCookieValue(config.adminToken);
    const res = c.redirect(`${config.adminPath}/dashboard`, 303);
    res.headers.set(
      'Set-Cookie',
      buildAdminCookieHeader(
        cookieVal,
        config.adminPath,
        url.protocol === 'https:',
        12 * 3600,
      ),
    );
    return res;
  });

  app.post(`${config.adminPath}/logout`, (c) => {
    const url = new URL(c.req.url);
    const res = c.redirect(`${config.adminPath}/dashboard`, 303);
    res.headers.set(
      'Set-Cookie',
      buildAdminCookieHeader('', config.adminPath, url.protocol === 'https:', 0),
    );
    return res;
  });

  // --- Admin Dashboard & Telemetry API ---
  const READ_ONLY_TELEMETRY_PATHS = new Set([
    '/api/overview',
    '/api/blocklist.txt',
    '/api/events.cef',
    '/api/reports.jsonl',
    '/metrics',
  ]);

  app.all(`${config.adminPath}/*`, async (c) => {
    const url = new URL(c.req.url);
    const subPath = url.pathname.slice(config.adminPath.length);
    const auth = await resolveAdminAuth(c.req.raw, config);

    if (auth.role === 'none') {
      if (subPath === '/dashboard' || subPath === '/') {
        return c.html(renderLoginHtml(config.adminPath), 401);
      }
      return c.json(
        {
          error: 'unauthorized',
          hint: 'Authenticate via Authorization: Bearer <ADMIN_TOKEN|SIEM_API_TOKEN>, X-Mirage-Token, or SOC login form.',
        },
        401,
      );
    }

    // Enforce least-privilege RBAC: read-only SIEM tokens can ONLY access telemetry endpoints
    if (auth.role === 'siem' && !READ_ONLY_TELEMETRY_PATHS.has(subPath)) {
      return c.json(
        {
          error: 'forbidden',
          message: 'SIEM read-only token cannot access admin UI or mutating endpoints.',
        },
        403,
      );
    }

    // Upgrade ?token= on dashboard into an HttpOnly cookie & strip token from browser URL!
    if ((subPath === '/dashboard' || subPath === '/') && auth.viaQueryToken) {
      const cookieVal = await deriveSessionCookieValue(config.adminToken);
      const res = c.redirect(`${config.adminPath}/dashboard`, 302);
      res.headers.set(
        'Set-Cookie',
        buildAdminCookieHeader(
          cookieVal,
          config.adminPath,
          url.protocol === 'https:',
          12 * 3600,
        ),
      );
      return res;
    }

    if (subPath === '/dashboard' || subPath === '/') {
      return c.html(renderDashboardHtml(config.adminPath));
    }

    if (subPath === '/metrics') {
      const [metrics, sessions] = await Promise.all([
        store.getMetrics(),
        store.listSessions(500),
      ]);
      return new Response(
        formatPrometheusMetrics(metrics, sessions, getActiveTarpitCount()),
        {
          status: 200,
          headers: { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' },
        },
      );
    }

    if (subPath === '/api/overview') {
      const [metrics, sessions, honeytokens, feedCache] = await Promise.all([
        store.getMetrics(),
        store.listSessions(100),
        store.listHoneytokens(100),
        store.getFeedCache(),
      ]);

      return c.json({
        metrics,
        sessions,
        honeytokens,
        feed: feedCache
          ? {
              generatedAt: feedCache.feed.generatedAt,
              ttlDays: feedCache.feed.ttlDays,
              totalEntries: feedCache.feed.totalEntries,
              tier1Count: feedCache.feed.tier1Count,
              tier2Count: feedCache.feed.tier2Count,
              fetchedAt: feedCache.fetchedAt,
            }
          : null,
        config: {
          mode: config.upstreamUrl ? 'reverse-proxy' : 'standalone-canary',
          injectBreadcrumbs: config.injectBreadcrumbs,
          tarpitEnabled: config.tarpit.enabled,
          hybridAi: Boolean(config.aiResponder),
          feedPolicy: config.feed.policy,
          feedConfigured: Boolean(config.feed.url),
          reportEnabled: config.feed.reportEnabled,
        },
      });
    }

    if (subPath === '/api/blocklist.txt') {
      const [sessions, feedCache] = await Promise.all([
        store.listSessions(500),
        store.getFeedCache(),
      ]);
      const ips = new Set<string>();
      for (const s of sessions) {
        if (s.classification === 'CONFIRMED_AI_AGENT') {
          ips.add(s.ip);
          for (const rip of s.relatedIps) ips.add(rip);
        }
      }
      if (feedCache) {
        for (const entry of Object.values(feedCache.feed.entries)) {
          if (entry.tier === 2) ips.add(entry.ip);
        }
      }
      const header = [
        '# MirageGuard Confirmed Offensive AI Agent Blocklist',
        `# Generated: ${new Date().toISOString()}`,
        '# TTL policy: 21 days sliding window',
        ...Array.from(ips).sort(),
      ].join('\n');
      return c.text(header + '\n');
    }

    if (subPath === '/api/events.cef') {
      const sessions = await store.listSessions(200);
      const lines = sessions
        .filter((s) => s.lureHits > 0 || s.score > 0)
        .map((s) => formatCefEvent(s));
      return c.text(lines.join('\n') + (lines.length ? '\n' : ''));
    }

    if (subPath === '/api/reports.jsonl') {
      const sessions = await store.listSessions(500);
      const lines = sessions
        .filter((s) => s.classification === 'CONFIRMED_AI_AGENT')
        .map((s) => JSON.stringify(buildAnonymizedReport(s, config.feed.instanceId)));
      return c.text(lines.join('\n') + (lines.length ? '\n' : ''));
    }

    if (subPath === '/api/feed/refresh' && c.req.method === 'POST') {
      if (!config.feed.url) {
        return c.json({ ok: false, error: 'feed.url is not configured' }, 400);
      }
      const feed = await fetchThreatFeed(config.feed.url);
      if (!feed) {
        return c.json({ ok: false, error: 'failed to fetch threat feed' }, 502);
      }
      await store.saveFeedCache(feed, Date.now());
      return c.json({ ok: true, totalEntries: feed.totalEntries });
    }

    return c.json({ error: 'not_found' }, 404);
  });

  app.get(config.adminPath, (c) => {
    const url = new URL(c.req.url);
    return c.redirect(`${config.adminPath}/dashboard${url.search}`);
  });

  // --- Core MirageGuard Protection Pipeline ---
  app.all('*', async (c) => {
    const intercepted = await handleMirageInterception(c.req.raw, config, store, c.env);
    if (intercepted) {
      return intercepted;
    }
    await store.incrementMetrics({ proxiedRequests: 1 });
    return proxyToUpstream(c.req.raw, config);
  });

  return { app, config, store };
}
