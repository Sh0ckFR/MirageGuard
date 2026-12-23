import type { StateStore } from '../storage/interface.js';
import type {
  AnonymizedThreatReport,
  AttackerSession,
  CollectiveFeedConfig,
  ThreatFeed,
  ThreatFeedEntry,
} from '../types.js';

/**
 * Loads and caches the zero-infra collective threat feed (e.g. GitHub Pages feed.json).
 * Never blocks or breaks requests if the feed URL is unreachable (fail-open).
 */
export async function lookupCollectiveFeed(
  ip: string,
  config: CollectiveFeedConfig,
  store: StateStore,
): Promise<ThreatFeedEntry | null> {
  if (config.policy === 'off' || !config.url) {
    return null;
  }

  const now = Date.now();
  let cached = await store.getFeedCache();

  if (!cached || now - cached.fetchedAt > config.refreshIntervalMs) {
    const refreshed = await fetchThreatFeed(config.url);
    if (refreshed) {
      await store.saveFeedCache(refreshed, now);
      cached = { feed: refreshed, fetchedAt: now };
    }
  }

  if (!cached) return null;

  const entry = cached.feed.entries[ip];
  if (!entry) return null;

  // Respect 21-day TTL locally as an extra safeguard even if feed cache is stale
  if (entry.expiresAt && Date.parse(entry.expiresAt) < now) {
    return null;
  }

  return entry;
}

export async function fetchThreatFeed(url: string): Promise<ThreatFeed | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'MirageGuard-FeedClient/0.1' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = (await res.json()) as ThreatFeed;
    if (!data || typeof data.entries !== 'object') return null;
    return data;
  } catch {
    return null;
  }
}

/**
 * Builds an anonymized, GDPR-safe threat report (zero company domain, zero payloads).
 */
export function buildAnonymizedReport(
  session: AttackerSession,
  instanceId: string,
): AnonymizedThreatReport {
  const reactionTimes = session.events
    .map((e) => e.reactionTimeMs)
    .filter((v): v is number => typeof v === 'number' && v > 0);
  const avgReactionMs =
    reactionTimes.length > 0
      ? Math.round(reactionTimes.reduce((a, b) => a + b, 0) / reactionTimes.length)
      : undefined;

  return {
    ip: session.ip,
    confidence: session.score,
    classification: session.classification,
    patterns: session.signals.slice(0, 8),
    avgReactionMs,
    adaptiveChains: session.adaptiveChains,
    honeytokenReuses: session.honeytokenReuses,
    reporterInstanceId: instanceId,
    observedAt: new Date().toISOString(),
  };
}

/**
 * Opt-in submission of a CONFIRMED_AI_AGENT IP to the stateless community ingest endpoint.
 * Fire-and-forget; never affects request latency or availability.
 */
export async function submitCollectiveReport(
  session: AttackerSession,
  config: CollectiveFeedConfig,
): Promise<boolean> {
  if (!config.reportEnabled || !config.reportUrl) {
    return false;
  }
  if (session.classification !== 'CONFIRMED_AI_AGENT') {
    return false;
  }

  const report = buildAnonymizedReport(session, config.instanceId);
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    const res = await fetch(config.reportUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'MirageGuard-Reporter/0.1',
      },
      body: JSON.stringify(report),
      signal: controller.signal,
    });
    clearTimeout(timer);
    return res.ok;
  } catch {
    return false;
  }
}
