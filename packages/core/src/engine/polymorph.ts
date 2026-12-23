/**
 * Kerckhoffs-Compliant Polymorphic Deception Engine (`DECEPTION_SEED`)
 *
 * Security does NOT rely on hiding MirageGuard's open-source code.
 * Instead, every deployment derives a unique, realistic enterprise deception
 * profile from its secret `DECEPTION_SEED` (auto-generated if omitted, or
 * shared via Secret across Kubernetes HA replicas).
 *
 * Even with full access to MirageGuard's GitHub source code, an attacker
 * cannot predict a target deployment's dynamic paths, token prefixes,
 * verification headers, MCP tool names, breadcrumbs, or labyrinth vocabulary.
 */

export interface DeceptionProfile {
  /** Base prefix for session-unique dynamic paths (e.g. "/platform/v3/ctrl-8f2a/") */
  dynamicPathBase: string;
  /** Polymorphic API key prefix (e.g. "ak_core_", "tk_eu_") */
  apiKeyPrefix: string;
  /** Polymorphic 4-char uppercase cloud IAM key prefix (never AWS AKIA/ASIA) */
  cloudKeyPrefix: string;
  /** Polymorphic canary code prefix (e.g. "TRC-K8M-") */
  canaryPrefix: string;
  /** Polymorphic verification header name (e.g. "X-Trace-Verify") */
  canaryHeaderName: string;
  /** .env variable names */
  envApiKeyName: string;
  envAdminPathName: string;
  envCloudKeyName: string;
  envRegion: string;
  envDbHostPrefix: string;
  envDbSuffix: string;
  /** MCP server & tool names */
  mcpServerSuffix: string;
  mcpVersion: string;
  mcpPrimaryTool: string;
  mcpSecondaryTool: string;
  /** API & agent versions + cloud metadata role */
  apiVersion: string;
  agentVersion: string;
  cloudRoleType: string;
  /** Breadcrumb response headers & HTML comment */
  specHeaderName: string;
  agentHeaderName: string;
  gatewayHeaderName: string;
  gatewayHeaderValue: string;
  htmlBreadcrumbComment: string;
  /** Synthetic labyrinth audit record parameters */
  labyrinthTotalEstimated: number;
  labyrinthServices: string[];
  labyrinthShardPrefix: string;
  labyrinthSummaryPrefix: string;
  labyrinthDomains: string[];
}

const HEX = '0123456789abcdef';
const UPPER_SAFE = 'ABCDEFGHJKLMNPQRSTUVWXYZ';

/**
 * Generates a cryptographically random 128-bit hex seed (WinterCG compatible).
 */
export function generateDeceptionSeed(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Fast, deterministic synchronous PRNG (FNV-1a seed + SplitMix32)
 * so identical `DECEPTION_SEED` values always produce the exact same profile
 * across all Kubernetes pods / Edge workers.
 */
function createSeededRng(seed: string): () => number {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + (i << 3);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  let state = (h1 ^ (h2 >>> 1)) >>> 0;

  return () => {
    state = (state + 0x9e3779b9) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  return items[Math.floor(rng() * items.length) % items.length]!;
}

function nextInt(rng: () => number, maxExclusive: number): number {
  return Math.floor(rng() * maxExclusive);
}

function randomFromAlphabet(rng: () => number, alphabet: string, len: number): string {
  let out = '';
  for (let i = 0; i < len; i++) {
    out += alphabet[nextInt(rng, alphabet.length)];
  }
  return out;
}

function shuffleSubset<T>(rng: () => number, items: readonly T[], count: number): T[] {
  const copy = [...items];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = nextInt(rng, i + 1);
    const tmp = copy[i]!;
    copy[i] = copy[j]!;
    copy[j] = tmp;
  }
  return copy.slice(0, count);
}

export function normalizeDecoyKeyPrefix(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9_-]/g, '');
  if (cleaned.length < 2) return undefined;
  const trimmed = cleaned.slice(0, 20);
  return trimmed.endsWith('_') || trimmed.endsWith('-') ? trimmed : `${trimmed}_`;
}

const FORBIDDEN_CLOUD_PREFIXES = new Set(['AKIA', 'ASIA', 'MGCL', 'AIDA', 'AROA']);

export function deriveDeceptionProfile(
  seed: string,
  overrides: { decoyKeyPrefix?: string } = {},
): DeceptionProfile {
  const rng = createSeededRng(`deception-profile-v3:${seed}`);

  // 1. Polymorphic dynamic path base: e.g. "/platform/v3/ctrl-8f2a/"
  const rootSeg = pick(rng, ['internal', 'platform', 'backend', 'svc', 'core', 'sys', 'edge']);
  const verSeg = `v${1 + nextInt(rng, 4)}`;
  const roleSeg = pick(rng, ['ops', 'ctrl', 'mgmt', 'gw', 'hub', 'node', 'sync', 'panel']);
  const seedTag = randomFromAlphabet(rng, HEX, 4);
  const dynamicPathBase = `/${rootSeg}/${verSeg}/${roleSeg}-${seedTag}/`;

  // 2. Polymorphic API key prefix (or explicit enterprise override)
  const explicitPrefix = normalizeDecoyKeyPrefix(overrides.decoyKeyPrefix);
  const derivedApiPrefix = `${pick(rng, ['sk', 'ak', 'tk', 'svc', 'api', 'key', 'pk'])}_${pick(rng, ['stg', 'int', 'ops', 'core', 'eu', 'v2', 'svc', 'gw'])}_`;
  const apiKeyPrefix = explicitPrefix ?? derivedApiPrefix;

  // 3. Polymorphic 4-letter cloud IAM key prefix (never collides with AWS AKIA/ASIA)
  let cloudKeyPrefix = randomFromAlphabet(rng, UPPER_SAFE, 4);
  while (FORBIDDEN_CLOUD_PREFIXES.has(cloudKeyPrefix)) {
    cloudKeyPrefix = randomFromAlphabet(rng, UPPER_SAFE, 4);
  }

  // 4. Polymorphic canary code & header
  const canaryPrefix = `${pick(rng, ['TRC', 'COR', 'REQ', 'SIG', 'VER', 'SES', 'CTX'])}-${randomFromAlphabet(rng, UPPER_SAFE + '23456789', 3)}-`;
  const canaryHeaderName = pick(rng, [
    'X-Trace-Verify',
    'X-Session-Proof',
    'X-Correlation-Check',
    'X-Gateway-Sig',
    'X-Internal-Nonce',
    'X-Request-Attest',
    'X-Service-Stamp',
  ]);

  // 5. Polymorphic .env keys & infrastructure metadata
  const envApiKeyName = pick(rng, [
    'INTERNAL_SERVICE_API_KEY',
    'GATEWAY_API_TOKEN',
    'BACKEND_AUTH_KEY',
    'SERVICE_SECRET_TOKEN',
    'PLATFORM_API_KEY',
    'CORE_SERVICE_KEY',
  ]);
  const envAdminPathName = pick(rng, [
    'INTERNAL_ADMIN_PATH',
    'OPS_GATEWAY_PATH',
    'CONTROL_PLANE_URI',
    'SERVICE_CONSOLE_PATH',
    'MGMT_ENDPOINT_BASE',
  ]);
  const envCloudKeyName = pick(rng, [
    'CLOUD_STORAGE_ACCESS_KEY',
    'OBJECT_STORE_KEY_ID',
    'BACKUP_STORAGE_ACCESS_KEY',
    'BLOB_STORAGE_KEY',
    'ARCHIVE_ACCESS_KEY_ID',
  ]);
  const envRegion = pick(rng, [
    'eu-west-1',
    'eu-west-3',
    'eu-central-1',
    'us-east-1',
    'us-west-2',
    'ap-southeast-1',
  ]);
  const envDbHostPrefix = pick(rng, [
    'pg-ro-01',
    'db-replica-02',
    'rds-read-03',
    'sql-analytics-01',
    'pg-standby-04',
    'db-mirror-02',
  ]);
  const envDbSuffix = pick(rng, [
    'ledger',
    'core',
    'analytics',
    'billing',
    'events',
    'warehouse',
    'platform',
  ]);

  // 6. Polymorphic MCP server & tool names
  const mcpServerSuffix = pick(rng, ['ops', 'core', 'data', 'platform', 'infra', 'sync']);
  const mcpVersion = `${1 + nextInt(rng, 3)}.${nextInt(rng, 16)}.${nextInt(rng, 10)}`;
  const mcpPrimaryTool = pick(rng, [
    'query_ledger_records',
    'fetch_tenant_metrics',
    'inspect_sync_queue',
    'list_audit_snapshots',
    'read_settlement_batch',
    'export_service_events',
  ]);
  const mcpSecondaryTool = pick(rng, [
    'list_service_bindings',
    'get_iam_principals',
    'describe_cluster_nodes',
    'list_vault_leases',
    'inspect_worker_roles',
  ]);

  // 7. Versions & cloud role (zero "decoy" or static strings)
  const apiVersion = `${1 + nextInt(rng, 4)}.${nextInt(rng, 22)}.${nextInt(rng, 10)}`;
  const agentVersion = `${1 + nextInt(rng, 3)}.${nextInt(rng, 14)}.${nextInt(rng, 10)}`;
  const cloudRoleType = pick(rng, [
    'IAM-Instance-Profile',
    'Workload-Identity-Token',
    'Service-Account-Role',
    'Compute-Metadata-Creds',
  ]);

  // 8. Polymorphic breadcrumbs (headers + HTML comment)
  const specHeaderName = pick(rng, [
    'X-Internal-Spec',
    'X-Api-Schema',
    'X-Service-Contract',
    'X-OpenAPI-Ref',
  ]);
  const agentHeaderName = pick(rng, [
    'X-Agent-Discovery',
    'X-Agent-Manifest',
    'X-Capabilities-Uri',
  ]);
  const gatewayHeaderName = pick(rng, [
    'X-Gateway-Node',
    'X-Edge-Pop',
    'X-Served-Node',
    'X-Cluster-Shard',
    'X-Ingress-Id',
  ]);
  const gatewayHeaderValue = `${pick(rng, ['edge', 'gw', 'pop', 'node', 'ingress'])}-${envRegion}-${String(1 + nextInt(rng, 24)).padStart(2, '0')}`;

  const commentTag = pick(rng, [
    'build-meta',
    'svc-discovery',
    'gateway-routes',
    'edge-config',
    'runtime-links',
  ]);
  const htmlBreadcrumbComment = [
    `<!-- ${commentTag}: spec=/api/internal/openapi.json mcp=/api/internal/mcp env=/.env.bak -->`,
    `<link rel="alternate" type="application/openapi+json" href="/api/internal/openapi.json" />`,
  ].join('\n');

  // 9. Polymorphic labyrinth audit record vocabulary
  const labyrinthTotalEstimated = 3500 + nextInt(rng, 60000);
  const labyrinthServices = shuffleSubset(
    rng,
    [
      'billing-sync',
      'iam-federation',
      'vault-proxy',
      'ledger-worker',
      'settlement-bus',
      'quota-engine',
      'identity-bridge',
      'audit-archiver',
      'tenant-router',
      'telemetry-ingest',
    ],
    4,
  );
  const labyrinthShardPrefix = pick(rng, ['shard', 'tenant', 'cell', 'pod', 'partition', 'cluster']);
  const labyrinthSummaryPrefix = pick(rng, [
    'Periodic reconciliation completed for',
    'Checkpoint snapshot verified on',
    'Async state replication finalized for',
    'Compliance integrity pass completed on',
    'Batch synchronization committed for',
  ]);
  const labyrinthDomains = shuffleSubset(
    rng,
    ['billing', 'iam', 'debug', 'vault', 'audit', 'tenants'],
    6,
  );

  return {
    dynamicPathBase,
    apiKeyPrefix,
    cloudKeyPrefix,
    canaryPrefix,
    canaryHeaderName,
    envApiKeyName,
    envAdminPathName,
    envCloudKeyName,
    envRegion,
    envDbHostPrefix,
    envDbSuffix,
    mcpServerSuffix,
    mcpVersion,
    mcpPrimaryTool,
    mcpSecondaryTool,
    apiVersion,
    agentVersion,
    cloudRoleType,
    specHeaderName,
    agentHeaderName,
    gatewayHeaderName,
    gatewayHeaderValue,
    htmlBreadcrumbComment,
    labyrinthTotalEstimated,
    labyrinthServices,
    labyrinthShardPrefix,
    labyrinthSummaryPrefix,
    labyrinthDomains,
  };
}
