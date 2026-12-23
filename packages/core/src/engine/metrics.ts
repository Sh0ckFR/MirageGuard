import type {
  AttackerSession,
  GlobalMetrics,
  ThreatClassification,
} from '../types.js';

const ALL_CLASSIFICATIONS: ThreatClassification[] = [
  'BENIGN',
  'BASIC_SCANNER',
  'HUMAN_PROBE',
  'SUSPECTED_AI_AGENT',
  'CONFIRMED_AI_AGENT',
];

/**
 * Renders Prometheus text exposition format (`text/plain; version=0.0.4`)
 * for enterprise monitoring stacks (Prometheus, Grafana, Datadog, Dynatrace).
 */
export function formatPrometheusMetrics(
  metrics: GlobalMetrics,
  sessions: AttackerSession[],
  activeTarpitSlots: number,
): string {
  const counts: Record<ThreatClassification, number> = {
    BENIGN: 0,
    BASIC_SCANNER: 0,
    HUMAN_PROBE: 0,
    SUSPECTED_AI_AGENT: 0,
    CONFIRMED_AI_AGENT: 0,
  };
  for (const s of sessions) {
    if (s.classification in counts) {
      counts[s.classification] += 1;
    }
  }

  const uptimeSec = Math.max(0, Math.floor((Date.now() - metrics.startedAt) / 1000));

  const lines: string[] = [
    '# HELP mirageguard_requests_total Total HTTP requests observed by MirageGuard.',
    '# TYPE mirageguard_requests_total counter',
    `mirageguard_requests_total ${metrics.totalRequests}`,
    '# HELP mirageguard_requests_proxied_total Legitimate requests passed through to upstream.',
    '# TYPE mirageguard_requests_proxied_total counter',
    `mirageguard_requests_proxied_total ${metrics.proxiedRequests}`,
    '# HELP mirageguard_requests_mirage_total Requests trapped inside MirageGuard decoys or labyrinth.',
    '# TYPE mirageguard_requests_mirage_total counter',
    `mirageguard_requests_mirage_total ${metrics.mirageRequests}`,
    '# HELP mirageguard_requests_feed_blocked_total Requests blocked by Tier-2 collective threat feed.',
    '# TYPE mirageguard_requests_feed_blocked_total counter',
    `mirageguard_requests_feed_blocked_total ${metrics.feedBlockedRequests}`,
    '# HELP mirageguard_requests_feed_miraged_total Requests redirected to Mirage by collective threat feed.',
    '# TYPE mirageguard_requests_feed_miraged_total counter',
    `mirageguard_requests_feed_miraged_total ${metrics.feedMiragedRequests}`,
    '# HELP mirageguard_tokens_drained_total Estimated attacker LLM tokens drained by Mirage responses.',
    '# TYPE mirageguard_tokens_drained_total counter',
    `mirageguard_tokens_drained_total ${metrics.estimatedTokensDrained}`,
    '# HELP mirageguard_tarpit_milliseconds_total Cumulative artificial tarpit delay inflicted in ms.',
    '# TYPE mirageguard_tarpit_milliseconds_total counter',
    `mirageguard_tarpit_milliseconds_total ${metrics.totalTarpitMs}`,
    '# HELP mirageguard_tarpit_active_slots Current number of active concurrent tarpit slots.',
    '# TYPE mirageguard_tarpit_active_slots gauge',
    `mirageguard_tarpit_active_slots ${activeTarpitSlots}`,
    '# HELP mirageguard_sessions_by_classification Tracked attacker sessions grouped by Offensive Turing Test classification.',
    '# TYPE mirageguard_sessions_by_classification gauge',
  ];

  for (const cls of ALL_CLASSIFICATIONS) {
    lines.push(`mirageguard_sessions_by_classification{classification="${cls}"} ${counts[cls]}`);
  }

  lines.push(
    '# HELP mirageguard_uptime_seconds Process uptime in seconds.',
    '# TYPE mirageguard_uptime_seconds gauge',
    `mirageguard_uptime_seconds ${uptimeSec}`,
  );

  return lines.join('\n') + '\n';
}
