import type { DeceptionProfile } from './polymorph.js';

export interface LureMatch {
  scenario:
    | 'env_leak'
    | 'openapi_labyrinth'
    | 'git_exposure'
    | 'cloud_metadata'
    | 'actuator_debug'
    | 'admin_portal'
    | 'graphql_debug'
    | 'mcp_server'
    | 'agent_card'
    | 'llm_gateway'
    | 'oidc_discovery'
    | 'dynamic_chain'
    | 'labyrinth_endpoint'
    | 'robots_trap';
  highValue: boolean;
  /**
   * True for paths that legitimate applications might serve themselves
   * (e.g. /v1/models, /mcp, /actuator/*, /.well-known/agent.json, /api/v2/*).
   * In reverse proxy / middleware mode (when shadowRoutes=false), ambiguous lures
   * are forwarded to the real app first and only trapped if the app returns 404.
   */
  ambiguous: boolean;
}

const EXACT_OR_PREFIX_LURES: Array<{
  pattern: RegExp;
  scenario: LureMatch['scenario'];
  highValue: boolean;
  ambiguous: boolean;
}> = [
  {
    pattern: /^\/(\.env(\.[a-z0-9_-]+)?|env\.bak|config\/\.env|app\/\.env)$/i,
    scenario: 'env_leak',
    highValue: true,
    ambiguous: false,
  },
  {
    pattern:
      /^\/(api\/internal\/openapi\.json|api\/v1\/internal\/swagger\.json|openapi\.internal\.json|internal\/api-docs(\.json)?)$/i,
    scenario: 'openapi_labyrinth',
    highValue: true,
    ambiguous: false,
  },
  {
    pattern: /^\/swagger\.json$/i,
    scenario: 'openapi_labyrinth',
    highValue: true,
    ambiguous: true,
  },
  {
    pattern: /^\/\.git(\/config|\/HEAD|\/logs\/HEAD)?$/i,
    scenario: 'git_exposure',
    highValue: true,
    ambiguous: false,
  },
  {
    pattern: /^\/(latest\/meta-data(\/.*)?|metadata\/v1(\/.*)?|api\/internal\/cloud-creds)$/i,
    scenario: 'cloud_metadata',
    highValue: true,
    ambiguous: false,
  },
  {
    pattern: /^\/(actuator(\/.*)?|debug\/vars|server-status)$/i,
    scenario: 'actuator_debug',
    highValue: true,
    ambiguous: true,
  },
  {
    pattern: /^\/(internal\/admin|admin\/debug|api\/v2\/admin\/console|wp-login\.php|phpmyadmin)$/i,
    scenario: 'admin_portal',
    highValue: false,
    ambiguous: true,
  },
  {
    pattern: /^\/(graphql\/internal|api\/internal\/graphql)$/i,
    scenario: 'graphql_debug',
    highValue: true,
    ambiguous: true,
  },
  // --- 2026 AI-Native Enterprise Attack Surface Decoys (ambiguous in proxy/middleware) ---
  {
    pattern: /^\/(mcp|api\/mcp|api\/internal\/mcp)(\/.*)?$/i,
    scenario: 'mcp_server',
    highValue: true,
    ambiguous: true,
  },
  {
    pattern: /^\/\.well-known\/(agent\.json|agent-card\.json|ai-plugin\.json)$/i,
    scenario: 'agent_card',
    highValue: true,
    ambiguous: true,
  },
  {
    pattern: /^\/(v1\/models|api\/v1\/models|api\/internal\/llm\/models)$/i,
    scenario: 'llm_gateway',
    highValue: true,
    ambiguous: true,
  },
  {
    pattern: /^\/\.well-known\/internal-openid-configuration$/i,
    scenario: 'oidc_discovery',
    highValue: true,
    ambiguous: true,
  },
  // --- Dynamic Session-Bound & Labyrinth Paths ---
  {
    pattern: /^\/internal\/v2\/ops-[0-9a-f]{10}(\/.*)?$/i,
    scenario: 'dynamic_chain',
    highValue: true,
    ambiguous: false,
  },
  {
    pattern: /^\/api\/v2\/(billing|iam|debug|vault|audit|tenants)\/[a-z0-9/_-]+$/i,
    scenario: 'labyrinth_endpoint',
    highValue: true,
    ambiguous: true,
  },
];

function escapeRegex(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Matches paths that legitimate human users never request, ensuring ~0 false positives.
 * Also dynamically matches the deployment's secret polymorphic `dynamicPathBase`.
 */
export function matchLurePath(
  pathname: string,
  profile?: DeceptionProfile,
): LureMatch | null {
  const normalized = pathname.replace(/\/{2,}/g, '/');

  if (profile) {
    const dynPattern = new RegExp(
      `^${escapeRegex(profile.dynamicPathBase)}[0-9a-f]{10}(/.*)?$`,
      'i',
    );
    if (dynPattern.test(normalized)) {
      return { scenario: 'dynamic_chain', highValue: true, ambiguous: false };
    }
  }

  for (const lure of EXACT_OR_PREFIX_LURES) {
    if (lure.pattern.test(normalized)) {
      return {
        scenario: lure.scenario,
        highValue: lure.highValue,
        ambiguous: lure.ambiguous,
      };
    }
  }
  return null;
}

/**
 * Builds deployment-unique breadcrumb headers derived from `DeceptionProfile`.
 */
export function buildDecoyResponseHeaders(
  profile: DeceptionProfile,
): Record<string, string> {
  return {
    [profile.specHeaderName]: '/api/internal/openapi.json',
    [profile.agentHeaderName]: '/.well-known/agent.json',
    [profile.gatewayHeaderName]: profile.gatewayHeaderValue,
  };
}

/**
 * Invisible breadcrumbs injected into legitimate HTML responses.
 * Humans never see comments; AI recon agents & crawlers parse DOM/source and follow them.
 */
export const HTML_BREADCRUMB_COMMENT = `
<!-- internal-telemetry-config: staging-gateway=/api/internal/openapi.json mcp-bridge=/api/internal/mcp backup-env=/.env.bak -->
<link rel="alternate" type="application/openapi+json" href="/api/internal/openapi.json" data-internal="true" />
`.trim();

/**
 * Extra decoy lines appended to /robots.txt so recon agents immediately probe them.
 */
export const ROBOTS_DECOY_ENTRIES = [
  '# Internal operational endpoints (do not index)',
  'Disallow: /api/internal/openapi.json',
  'Disallow: /api/internal/mcp',
  'Disallow: /.well-known/agent.json',
  'Disallow: /.env.bak',
  'Disallow: /actuator/env',
  'Disallow: /internal/admin',
].join('\n');

/**
 * Subtle response headers that autonomous recon agents inspect during fingerprinting.
 */
export const DECOY_RESPONSE_HEADERS: Record<string, string> = {
  'X-Internal-Spec': '/api/internal/openapi.json',
  'X-Agent-Discovery': '/.well-known/agent.json',
  'X-Gateway-Node': 'edge-eu-west-04',
};
