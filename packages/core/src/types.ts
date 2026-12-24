import type { DeceptionProfile } from './engine/polymorph.js';

export type ThreatClassification =
  | 'BENIGN'
  | 'BASIC_SCANNER'
  | 'HUMAN_PROBE'
  | 'SUSPECTED_AI_AGENT'
  | 'CONFIRMED_AI_AGENT';

export type FeedPolicy = 'off' | 'mirage' | 'block';

export type WebhookFormat = 'generic' | 'slack' | 'discord' | 'cef';

export interface TarpitConfig {
  enabled: boolean;
  /** Base artificial delay in ms once trapped in the Mirage */
  baseDelayMs: number;
  /** Hard cap on delay per request in ms (safe for Edge/Workers) */
  maxDelayMs: number;
  /** Maximum concurrent tarpit sleeps globally to prevent self-DoS under flood */
  maxConcurrentTarpits: number;
  /** Maximum concurrent tarpit sleeps a single client IP may hold (prevents slot starvation) */
  maxConcurrentTarpitsPerIp: number;
  /** Whether to inflate realistic JSON/OpenAPI responses to drain LLM context windows */
  inflateResponses: boolean;
  /** Maximum response inflation in KB */
  maxInflationKb: number;
}

export interface CollectiveFeedConfig {
  /** URL to feed.json (e.g. GitHub Pages URL) */
  url?: string;
  /** Action to take when an incoming IP matches the collective feed */
  policy: FeedPolicy;
  /** Refresh interval in milliseconds (default 15 min) */
  refreshIntervalMs: number;
  /** Backoff cooldown in ms after an unreachable feed fetch (default 60s, exponential up to refreshIntervalMs) */
  failureCooldownMs?: number;
  /** Opt-in anonymized sharing of CONFIRMED_AI_AGENT IPs */
  reportEnabled: boolean;
  /** Optional stateless ingest endpoint (e.g. Cloudflare Worker relay) */
  reportUrl?: string;
  /** Anonymous stable instance ID (never contains domain/company name) */
  instanceId: string;
}

export interface CloudflareWafConfig {
  accountId: string;
  apiToken: string;
  mode: 'managed_challenge' | 'block' | 'js_challenge';
}

export interface AlertConfig {
  webhookUrl?: string;
  webhookFormat: WebhookFormat;
  /** Optional shared secret to sign outgoing webhooks with HMAC-SHA256 (X-MirageGuard-Signature) */
  webhookSecret?: string;
  minClassification: ThreatClassification;
  /** Optional Cloudflare WAF auto-remediation across the entire enterprise account */
  cloudflareWaf?: CloudflareWafConfig;
}

export interface StructuredLogEntry {
  timestamp: string;
  service: 'mirageguard';
  event_type: 'mirage_intercept' | 'collective_block';
  ip: string;
  related_ips: string[];
  session_id?: string;
  classification: ThreatClassification;
  score: number;
  method: string;
  path: string;
  status: number;
  scenario: string;
  adaptive_chain: boolean;
  honeytoken_matched: boolean;
  cross_ip_pivot: boolean;
  tarpit_ms: number;
  tokens_drained: number;
  signals: string[];
}

export interface AiMirageContext {
  method: string;
  pathname: string;
  decoyOrgName: string;
  adminPath: string;
  apiKey: string;
}

export type AiResponderFn = (ctx: AiMirageContext) => Promise<string | null>;

export type TrustProxyMode = 'auto' | boolean;

export interface MirageGuardConfig {
  /** Target backend URL to reverse-proxy. If omitted, runs in Standalone Canary or passthroughOrigin mode. */
  upstreamUrl?: string;
  /**
   * When true (and upstreamUrl is unset), forwards legitimate traffic directly to the platform's
   * native origin via `fetch(request)` — ideal for a single Cloudflare Worker attached to 1..N custom domain Routes.
   */
  passthroughOrigin: boolean;
  /** Optional custom fetch implementation for passthroughOrigin (defaults to global fetch; useful in tests). */
  originFetch?: (request: Request) => Promise<Response>;
  /** Upstream proxy request timeout in ms (fail-safe) */
  upstreamTimeoutMs: number;
  /** Admin dashboard & API prefix (default: "/__mirage") */
  adminPath: string;
  /** Token required to access dashboard & admin API (undefined = console closed) */
  adminToken?: string;
  /** Optional read-only token for SIEM / Prometheus / blocklist ingestion only */
  siemApiToken?: string;
  /** Allow ?token=... query-string login upgrade (disabled by default) */
  allowQueryTokenAuth: boolean;
  /** Inject invisible breadcrumbs into proxied HTML/robots.txt/headers (false by default in reverse-proxy mode) */
  injectBreadcrumbs: boolean;
  /** Include subtle defensive verification markers inside fake artifacts */
  semanticCanary: boolean;
  /** Intercept ambiguous lures before checking the real app (false by default: pass to app first, trap only on 404) */
  shadowRoutes: boolean;
  /** Trust reverse proxy IP headers: 'auto' (only when TCP peer is private/loopback), true, or false */
  trustProxyHeaders: TrustProxyMode;
  /** Explicit trusted client IP header (e.g. "True-Client-IP", "X-Azure-ClientIP") */
  clientIpHeader?: string;
  /** Number of trusted proxy hops appending to X-Forwarded-For (reads from right to prevent spoofing) */
  trustedProxyHops: number;
  /** Optional runtime callback to resolve raw TCP socket IP when not behind a trusted proxy */
  resolveClientIp?: (request: Request, env?: unknown) => string | undefined;
  /** Emit single-line structured JSON audit logs to stdout for Splunk/Elastic/Datadog */
  structuredLogging: boolean;
  /** Optional custom sink for structured audit log entries */
  onStructuredLog?: (entry: StructuredLogEntry) => void;
  /** Custom brand name shown in decoy artifacts (generic by default) */
  decoyOrgName: string;
  /** Secret per-deployment seed (Kerckhoffs's principle) driving polymorphic decoys */
  deceptionSeed: string;
  /** Custom polymorphic prefix for synthetic API key honeytokens (derived from seed if omitted) */
  decoyKeyPrefix: string;
  /** Derived polymorphic deception profile for this deployment */
  profile: DeceptionProfile;
  /** Optional lightweight LLM responder (Workers AI or OpenAI-compatible local LLM) for novel routes */
  aiResponder?: AiResponderFn;
  tarpit: TarpitConfig;
  feed: CollectiveFeedConfig;
  alerts: AlertConfig;
}

export type PartialMirageGuardConfig = Omit<
  Partial<MirageGuardConfig>,
  'tarpit' | 'feed' | 'alerts' | 'profile'
> & {
  tarpit?: Partial<TarpitConfig>;
  feed?: Partial<CollectiveFeedConfig>;
  alerts?: Partial<AlertConfig>;
};

export interface AttackEvent {
  id: string;
  timestamp: number;
  ip: string;
  method: string;
  path: string;
  status: number;
  userAgent: string;
  scenario: string;
  lureMatched: boolean;
  adaptiveChain: boolean;
  reactionTimeMs?: number;
  honeytokenMatched?: string;
  crossIpPivot?: boolean;
  tarpitMs: number;
  responseBytes: number;
  estimatedTokens: number;
  notes: string[];
}

export interface AttackerSession {
  id: string;
  ip: string;
  relatedIps: string[];
  userAgent: string;
  firstSeen: number;
  lastSeen: number;
  lastArtifactAt?: number;
  requestCount: number;
  lureHits: number;
  adaptiveChains: number;
  honeytokenReuses: number;
  crossIpCorrelations: number;
  machineSpeedChains: number;
  semanticCanaryHits: number;
  score: number;
  classification: ThreatClassification;
  signals: string[];
  estimatedTokensDrained: number;
  totalTarpitMs: number;
  issuedTokens: string[];
  issuedPaths: string[];
  events: AttackEvent[];
  alerted: boolean;
  wafBlocked?: boolean;
  reportedToFeed: boolean;
  feedTierHit?: 1 | 2;
}

export type HoneytokenKind =
  | 'api_key'
  | 'aws_access_key'
  | 'jwt'
  | 'admin_path'
  | 'canary_code';

export interface HoneytokenRecord {
  token: string;
  kind: HoneytokenKind;
  sessionId: string;
  issuedIp: string;
  issuedAt: number;
  sourcePath: string;
  useCount: number;
  usedByIps: string[];
}

export interface ThreatFeedEntry {
  ip: string;
  tier: 1 | 2;
  confidence: number;
  reportCount: number;
  distinctReporters: number;
  distinctSources?: number;
  patterns: string[];
  firstSeen: string;
  lastSeen: string;
  expiresAt: string;
}

export interface ThreatFeed {
  version: string;
  generatedAt: string;
  ttlDays: number;
  totalEntries: number;
  tier1Count: number;
  tier2Count: number;
  entries: Record<string, ThreatFeedEntry>;
}

export interface GlobalMetrics {
  totalRequests: number;
  proxiedRequests: number;
  mirageRequests: number;
  feedBlockedRequests: number;
  feedMiragedRequests: number;
  estimatedTokensDrained: number;
  totalTarpitMs: number;
  startedAt: number;
}

export interface AnonymizedThreatReport {
  ip: string;
  confidence: number;
  classification: ThreatClassification;
  patterns: string[];
  avgReactionMs?: number;
  adaptiveChains: number;
  honeytokenReuses: number;
  reporterInstanceId: string;
  reporterSourceHash?: string;
  observedAt: string;
}
