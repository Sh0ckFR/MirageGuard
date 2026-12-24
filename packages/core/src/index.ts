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
import {
  isPrivateOrLoopbackPeer,
  isPrivateOrReservedIp,
  isValidIp,
  normalizeIp,
} from './engine/ip.js';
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
export {
  isPrivateOrReservedIp,
  isValidIp,
  normalizeIp,
} from './engine/ip.js';
export { matchLurePath } from './engine/lures.js';
export { formatPrometheusMetrics } from './engine/metrics.js';
export {
  deriveDeceptionProfile,
  generateDeceptionSeed,
  type DeceptionProfile,
} from './engine/polymorph.js';
export { updateSessionScore } from './engine/scoring.js';

const SESSION_COOKIE_NAME = 'mg_admin_session';

const PLACEHOLDER_TOKENS = new Set([
  'mirage-dev-token',
  'change-me',
  'change-me-before-production',
  'replace-with-strong-secret',
  'replace-me',
  'changeme',
  'admin',
  'password',
  'secret',
  'token',
  'default',
  'test',
]);

/**
 * Rejects empty strings, short secrets (< 8 chars), and known placeholder/default tokens
 * so the SOC console can never accidentally open with a predictable password.
 */
export function isUsableAdminToken(token?: string): token is string {
  if (!token) return false;
  const trimmed = token.trim();
  if (trimmed.length < 8) return false;
  if (PLACEHOLDER_TOKENS.has(trimmed.toLowerCase())) return false;
  return true;
}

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

  const adminToken = isUsableAdminToken(input.adminToken)
    ? input.adminToken.trim()
    : undefined;
  const siemApiToken = isUsableAdminToken(input.siemApiToken)
    ? input.siemApiToken.trim()
    : undefined;

  const passthroughOrigin = input.passthroughOrigin ?? false;
  const hasUpstream = Boolean(input.upstreamUrl || passthroughOrigin);

  return {
    upstreamUrl: input.upstreamUrl,
    passthroughOrigin,
    originFetch: input.originFetch,
    upstreamTimeoutMs: input.upstreamTimeoutMs ?? 10_000,
    adminPath: (input.adminPath ?? '/__mirage').replace(/\/+$/, ''),
    adminToken,
    siemApiToken,
    allowQueryTokenAuth: input.allowQueryTokenAuth ?? false,
    injectBreadcrumbs: input.injectBreadcrumbs ?? !hasUpstream,
    semanticCanary: input.semanticCanary ?? true,
    shadowRoutes: input.shadowRoutes ?? false,
    trustProxyHeaders: input.trustProxyHeaders ?? 'auto',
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
      maxConcurrentTarpitsPerIp: input.tarpit?.maxConcurrentTarpitsPerIp ?? 3,
      inflateResponses: input.tarpit?.inflateResponses ?? true,
      maxInflationKb: input.tarpit?.maxInflationKb ?? 24,
    },
    feed: {
      url: input.feed?.url,
      policy: input.feed?.policy ?? 'mirage',
      refreshIntervalMs: input.feed?.refreshIntervalMs ?? 15 * 60 * 1000,
      failureCooldownMs: input.feed?.failureCooldownMs ?? 60_000,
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

async function createSignedSessionCookie(
  adminToken: string,
  ttlSeconds = 12 * 3600,
): Promise<string> {
  const expSec = String(Math.floor(Date.now() / 1000) + ttlSeconds);
  const nonce = generateId('s').slice(2);
  const sig = await signWebhookPayload(
    adminToken,
    expSec,
    `mirageguard-session-v2:${nonce}`,
  );
  return `${expSec}.${nonce}.${sig}`;
}

async function verifySignedSessionCookie(
  cookieVal: string,
  adminToken: string,
  nowMs = Date.now(),
): Promise<boolean> {
  const parts = cookieVal.split('.');
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  if (!expStr || !nonce || !sig) return false;
  if (!/^\d+$/.test(expStr)) return false;
  const expSec = Number(expStr);
  if (!Number.isSafeInteger(expSec) || expSec * 1000 <= nowMs) return false;
  const expected = await signWebhookPayload(
    adminToken,
    expStr,
    `mirageguard-session-v2:${nonce}`,
  );
  return constantTimeEqual(sig, expected);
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

/**
 * Extracts and validates the real client IP while defending against header spoofing:
 * 1. In `trustProxyHeaders: 'auto'` mode, proxy headers are ONLY trusted when the raw TCP
 *    peer IP (if available) is private/loopback — direct public internet clients cannot spoof headers.
 * 2. Provider-specific headers (like `CF-Connecting-IP` or `True-Client-IP`) are ONLY read
 *    when explicitly configured via `clientIpHeader` (default on Cloudflare Workers: `cf-connecting-ip`).
 * 3. `X-Forwarded-For` is parsed right-to-left using `trustedProxyHops`, rejecting any non-IP values.
 */
export function extractClientIp(
  request: Request,
  config: Pick<
    MirageGuardConfig,
    'trustProxyHeaders' | 'clientIpHeader' | 'trustedProxyHops' | 'resolveClientIp'
  >,
  env?: unknown,
): string {
  const rawPeer = config.resolveClientIp?.(request, env);
  const peerIp = rawPeer && isValidIp(rawPeer) ? normalizeIp(rawPeer) : undefined;

  const shouldTrustHeaders =
    config.trustProxyHeaders === true
      ? true
      : config.trustProxyHeaders === false
        ? false
        : peerIp
          ? isPrivateOrLoopbackPeer(peerIp)
          : true;

  if (shouldTrustHeaders) {
    if (config.clientIpHeader) {
      const explicit = request.headers.get(config.clientIpHeader);
      if (explicit) {
        const validParts = explicit
          .split(',')
          .map((p) => p.trim())
          .filter((p) => isValidIp(p));
        const last = validParts[validParts.length - 1];
        if (last) return normalizeIp(last);
      }
    }

    const xff = request.headers.get('x-forwarded-for');
    if (xff) {
      const validParts = xff
        .split(',')
        .map((p) => p.trim())
        .filter((p) => isValidIp(p));
      if (validParts.length > 0) {
        const hops = Math.max(1, config.trustedProxyHops || 1);
        const idx = Math.max(0, validParts.length - hops);
        const chosen = validParts[idx];
        if (chosen) return normalizeIp(chosen);
      }
    }

    const realIp = request.headers.get('x-real-ip');
    if (realIp && isValidIp(realIp)) {
      return normalizeIp(realIp);
    }
  }

  return peerIp ?? '127.0.0.1';
}

type AdminAuthRole = 'admin' | 'siem' | 'none';

async function resolveAdminAuth(
  request: Request,
  config: MirageGuardConfig,
): Promise<{ role: AdminAuthRole; viaQueryToken: boolean }> {
  const url = new URL(request.url);
  if (config.adminToken && config.allowQueryTokenAuth) {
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
    if (config.adminToken && constantTimeEqual(presented, config.adminToken)) {
      return { role: 'admin', viaQueryToken: false };
    }
    if (config.siemApiToken && constantTimeEqual(presented, config.siemApiToken)) {
      return { role: 'siem', viaQueryToken: false };
    }
  }

  if (config.adminToken) {
    const cookieVal = getCookie(request, SESSION_COOKIE_NAME);
    if (cookieVal && (await verifySignedSessionCookie(cookieVal, config.adminToken))) {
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

const MAX_BODY_INSPECT_BYTES = 16_384;
const MAX_HONEYTOKEN_LOOKUPS = 16;
const MAX_SESSION_RELATED_IPS = 64;
const MAX_TOKEN_USED_BY_IPS = 64;

function isBinaryContentType(contentType: string): boolean {
  const lower = contentType.toLowerCase();
  return (
    lower.startsWith('multipart/') ||
    lower.startsWith('application/octet-stream') ||
    lower.startsWith('image/') ||
    lower.startsWith('video/') ||
    lower.startsWith('audio/')
  );
}

/**
 * Reads at most `maxBytes` from a Request body stream without cloning the full request
 * or buffering large uploads into memory.
 */
async function readBoundedBodyPrefix(
  req: Request,
  maxBytes = MAX_BODY_INSPECT_BYTES,
): Promise<string> {
  if (!req.body) return '';
  const contentType = req.headers.get('content-type') ?? '';
  if (isBinaryContentType(contentType)) return '';
  const contentLength = Number(req.headers.get('content-length') ?? '');
  if (Number.isFinite(contentLength) && contentLength > maxBytes) return '';

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }

  if (chunks.length === 0) return '';
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

interface InterceptOptions {
  /** When true, ambiguous lures (e.g. /v1/models, /mcp, /actuator) defer to the real app first */
  deferAmbiguous?: boolean;
  /** Skip incrementing totalRequests on second-pass 404 fallback */
  skipTotalMetric?: boolean;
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
  options: InterceptOptions = {},
): Promise<Response | null> {
  const url = new URL(req.url);
  const ip = extractClientIp(req, config, env);
  const ipIsPrivate = isPrivateOrReservedIp(ip);
  const userAgent = req.headers.get('user-agent') ?? 'unknown';

  if (!options.skipTotalMetric) {
    await store.incrementMetrics({ totalRequests: 1 });
  }

  // 1. Collective Threat Feed lookup (21-day TTL community intelligence — never blocks private IPs)
  const feedEntry = ipIsPrivate
    ? null
    : await lookupCollectiveFeed(ip, config.feed, store);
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

  // 2. Match lure path & extract honeytokens from URL/headers (never clone large uploads!)
  const lure = matchLurePath(url.pathname, config.profile);
  let candidateTokens = extractCandidateHoneytokens(
    req.url,
    req.headers,
    '',
    config.profile,
  ).slice(0, MAX_HONEYTOKEN_LOOKUPS);
  let requestBodyText = '';

  const existingIpSession = await store.getSessionByIp(ip);

  // Only read a bounded body prefix when the request is ALREADY destined to be trapped
  // on a lure route (never clone/tee bodies for normal application routes or uploads).
  const isEagerLure = Boolean(lure && (!lure.ambiguous || !options.deferAmbiguous));
  if (isEagerLure && req.method !== 'GET' && req.method !== 'HEAD') {
    try {
      requestBodyText = await readBoundedBodyPrefix(req, MAX_BODY_INSPECT_BYTES);
      if (requestBodyText) {
        const bodyTokens = extractCandidateHoneytokens(
          req.url,
          req.headers,
          requestBodyText,
          config.profile,
        );
        candidateTokens = Array.from(
          new Set([...candidateTokens, ...bodyTokens]),
        ).slice(0, MAX_HONEYTOKEN_LOOKUPS);
      }
    } catch {
      // Ignore unreadable body
    }
  }

  const matchedTokenRecords = [];
  for (const tok of candidateTokens.slice(0, MAX_HONEYTOKEN_LOOKUPS)) {
    const rec = await store.getHoneytoken(tok);
    if (rec) matchedTokenRecords.push(rec);
  }

  const forceFeedMirage =
    Boolean(feedEntry && feedEntry.tier === 2 && config.feed.policy === 'mirage') &&
    url.pathname !== '/' &&
    url.pathname !== '/health' &&
    url.pathname !== '/healthz' &&
    url.pathname !== '/readyz';

  // In reverse proxy / middleware mode (when shadowRoutes=false), let the real app handle
  // ambiguous lures first; MirageGuard will trap them only if the real app returns 404.
  if (
    options.deferAmbiguous &&
    lure?.ambiguous &&
    matchedTokenRecords.length === 0 &&
    !forceFeedMirage
  ) {
    return null;
  }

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
      if (rec.usedByIps.length > MAX_TOKEN_USED_BY_IPS) {
        rec.usedByIps = rec.usedByIps.slice(-MAX_TOKEN_USED_BY_IPS);
      }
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
    if (session.relatedIps.length > MAX_SESSION_RELATED_IPS) {
      session.relatedIps = session.relatedIps.slice(-MAX_SESSION_RELATED_IPS);
    }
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

  // 5. Anti-DoS globally & per-IP capped progressive Tarpit
  const plannedDelay = computeTarpitDelayMs(session, config.tarpit, ip);
  const tarpitMs = await applyTarpitDelay(
    plannedDelay,
    config.tarpit.maxConcurrentTarpits,
    ip,
    config.tarpit.maxConcurrentTarpitsPerIp,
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
    const deferAmbiguous = !config.shadowRoutes;
    try {
      const intercepted = await handleMirageInterception(
        c.req.raw,
        config,
        store,
        c.env,
        { deferAmbiguous },
      );
      if (intercepted) {
        return intercepted;
      }
    } catch {
      // Fail-open: never block or break the real application if store/deception throws
    }

    await next();

    // If an ambiguous lure path returned 404 from the real app, trap it now (fail-open on error)
    if (deferAmbiguous && c.res.status === 404) {
      try {
        const url = new URL(c.req.raw.url);
        const lure = matchLurePath(url.pathname, config.profile);
        if (lure?.ambiguous) {
          const fallbackTrap = await handleMirageInterception(
            c.req.raw,
            config,
            store,
            c.env,
            { deferAmbiguous: false, skipTotalMetric: true },
          );
          if (fallbackTrap) {
            c.res = fallbackTrap;
            return;
          }
        }
      } catch {
        // Keep original app 404 response on deception failure
      }
    }

    await store.incrementMetrics({ proxiedRequests: 1 }).catch(() => {});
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

  // --- Kubernetes / Load-Balancer Liveness & Readiness Probes (zero product fingerprint) ---
  const healthHandler = (c: { json: (data: unknown, status?: 200) => Response }) =>
    c.json({ status: 'ok' });
  app.get('/healthz', healthHandler);
  app.get('/readyz', healthHandler);

  // --- Admin Login / Logout (Expiring HMAC-signed HttpOnly SameSite=Strict cookie) ---
  app.post(`${config.adminPath}/login`, async (c) => {
    if (!config.adminToken) {
      return c.json(
        {
          error: 'admin_console_disabled',
          message: 'Configure a strong ADMIN_TOKEN to enable the SOC console.',
        },
        503,
      );
    }
    const url = new URL(c.req.url);
    const body = await c.req.parseBody();
    const submitted = typeof body.token === 'string' ? body.token : '';
    if (!constantTimeEqual(submitted, config.adminToken)) {
      return c.html(renderLoginHtml(config.adminPath, 'Invalid admin token.'), 401);
    }
    const cookieVal = await createSignedSessionCookie(config.adminToken, 12 * 3600);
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
    if (!config.adminToken) {
      return c.json({ error: 'admin_console_disabled' }, 503);
    }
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
    const isTelemetryPath = READ_ONLY_TELEMETRY_PATHS.has(subPath);

    // Keep console closed if no strong ADMIN_TOKEN is configured (and no SIEM token for telemetry)
    if (!config.adminToken && (!isTelemetryPath || !config.siemApiToken)) {
      return c.json(
        {
          error: 'admin_console_disabled',
          message: 'Configure a strong ADMIN_TOKEN to enable the SOC console.',
        },
        503,
      );
    }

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
    if (auth.role === 'siem' && !isTelemetryPath) {
      return c.json(
        {
          error: 'forbidden',
          message: 'SIEM read-only token cannot access admin UI or mutating endpoints.',
        },
        403,
      );
    }

    // Upgrade ?token= on dashboard into an expiring HMAC-signed HttpOnly cookie (only if explicitly enabled)
    if (
      (subPath === '/dashboard' || subPath === '/') &&
      auth.viaQueryToken &&
      config.adminToken
    ) {
      const cookieVal = await createSignedSessionCookie(config.adminToken, 12 * 3600);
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
          mode: config.upstreamUrl
            ? 'reverse-proxy'
            : config.passthroughOrigin
              ? 'passthrough-origin'
              : 'standalone-canary',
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
          if (!isPrivateOrReservedIp(s.ip)) ips.add(s.ip);
          for (const rip of s.relatedIps) {
            if (!isPrivateOrReservedIp(rip)) ips.add(rip);
          }
        }
      }
      if (feedCache) {
        for (const entry of Object.values(feedCache.feed.entries)) {
          if (entry.tier === 2 && !isPrivateOrReservedIp(entry.ip)) {
            ips.add(entry.ip);
          }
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
        .filter(
          (s) =>
            s.classification === 'CONFIRMED_AI_AGENT' &&
            !isPrivateOrReservedIp(s.ip),
        )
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
    if (!config.adminToken) {
      return c.json(
        {
          error: 'admin_console_disabled',
          message: 'Configure a strong ADMIN_TOKEN to enable the SOC console.',
        },
        503,
      );
    }
    const url = new URL(c.req.url);
    return c.redirect(`${config.adminPath}/dashboard${url.search}`);
  });

  // --- Core MirageGuard Protection Pipeline (fail-open to upstream on store/lure errors) ---
  app.all('*', async (c) => {
    const hasUpstream = Boolean(config.upstreamUrl || config.passthroughOrigin);
    const deferAmbiguous = hasUpstream && !config.shadowRoutes;
    try {
      const intercepted = await handleMirageInterception(
        c.req.raw,
        config,
        store,
        c.env,
        { deferAmbiguous },
      );
      if (intercepted) {
        return intercepted;
      }
    } catch {
      // Fail-open: never break upstream traffic if store or lure engine throws
    }

    const upstreamRes = await proxyToUpstream(c.req.raw, config);

    // In reverse proxy mode, ambiguous lures pass to upstream first and only trap on 404
    if (deferAmbiguous && upstreamRes.status === 404) {
      try {
        const url = new URL(c.req.raw.url);
        const lure = matchLurePath(url.pathname, config.profile);
        if (lure?.ambiguous) {
          await upstreamRes.body?.cancel().catch(() => {});
          const fallbackTrap = await handleMirageInterception(
            c.req.raw,
            config,
            store,
            c.env,
            { deferAmbiguous: false, skipTotalMetric: true },
          );
          if (fallbackTrap) {
            return fallbackTrap;
          }
        }
      } catch {
        // Keep upstream 404 response on deception failure
      }
    }

    await store.incrementMetrics({ proxiedRequests: 1 }).catch(() => {});
    return upstreamRes;
  });

  return { app, config, store };
}
