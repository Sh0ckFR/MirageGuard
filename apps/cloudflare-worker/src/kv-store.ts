import type {
  AttackerSession,
  GlobalMetrics,
  HoneytokenRecord,
  StateStore,
  ThreatFeed,
} from '@mirageguard/core';

const SESSION_TTL_SEC = 21 * 24 * 60 * 60; // 21 days sliding retention
const INDEX_KEY = 'idx:sessions';
const TOKEN_INDEX_KEY = 'idx:honeytokens';
const METRICS_KEY = 'sys:metrics';
const FEED_CACHE_KEY = 'sys:feed_cache';

/**
 * Cloudflare KV StateStore adapter (free-tier friendly with automatic 21-day TTL).
 */
export class CloudflareKvStateStore implements StateStore {
  constructor(private readonly kv: KVNamespace) {}

  async getSessionByIp(ip: string): Promise<AttackerSession | null> {
    const id = await this.kv.get(`ip:${ip}`);
    if (!id) return null;
    return this.getSessionById(id);
  }

  async getSessionById(id: string): Promise<AttackerSession | null> {
    return this.kv.get<AttackerSession>(`sess:${id}`, 'json');
  }

  async saveSession(session: AttackerSession): Promise<void> {
    const writes: Array<Promise<void>> = [
      this.kv.put(`sess:${session.id}`, JSON.stringify(session), {
        expirationTtl: SESSION_TTL_SEC,
      }),
      this.kv.put(`ip:${session.ip}`, session.id, {
        expirationTtl: SESSION_TTL_SEC,
      }),
    ];

    for (const relatedIp of session.relatedIps) {
      writes.push(
        this.kv.put(`ip:${relatedIp}`, session.id, {
          expirationTtl: SESSION_TTL_SEC,
        }),
      );
    }

    const index = (await this.kv.get<string[]>(INDEX_KEY, 'json')) ?? [];
    if (!index.includes(session.id)) {
      const updated = [session.id, ...index].slice(0, 200);
      writes.push(this.kv.put(INDEX_KEY, JSON.stringify(updated)));
    }

    await Promise.all(writes);
  }

  async listSessions(limit = 50): Promise<AttackerSession[]> {
    const index = (await this.kv.get<string[]>(INDEX_KEY, 'json')) ?? [];
    const slice = index.slice(0, limit);
    const items = await Promise.all(slice.map((id) => this.getSessionById(id)));
    return items
      .filter((s): s is AttackerSession => s !== null)
      .sort((a, b) => b.score - a.score || b.lastSeen - a.lastSeen);
  }

  async saveHoneytoken(record: HoneytokenRecord): Promise<void> {
    const writes: Array<Promise<void>> = [
      this.kv.put(`tok:${record.token}`, JSON.stringify(record), {
        expirationTtl: SESSION_TTL_SEC,
      }),
    ];
    const index = (await this.kv.get<string[]>(TOKEN_INDEX_KEY, 'json')) ?? [];
    if (!index.includes(record.token)) {
      const updated = [record.token, ...index].slice(0, 300);
      writes.push(this.kv.put(TOKEN_INDEX_KEY, JSON.stringify(updated)));
    }
    await Promise.all(writes);
  }

  async getHoneytoken(token: string): Promise<HoneytokenRecord | null> {
    return this.kv.get<HoneytokenRecord>(`tok:${token}`, 'json');
  }

  async listHoneytokens(limit = 50): Promise<HoneytokenRecord[]> {
    const index = (await this.kv.get<string[]>(TOKEN_INDEX_KEY, 'json')) ?? [];
    const slice = index.slice(0, limit);
    const items = await Promise.all(slice.map((t) => this.getHoneytoken(t)));
    return items
      .filter((t): t is HoneytokenRecord => t !== null)
      .sort((a, b) => b.useCount - a.useCount || b.issuedAt - a.issuedAt);
  }

  async getFeedCache(): Promise<{ feed: ThreatFeed; fetchedAt: number } | null> {
    return this.kv.get<{ feed: ThreatFeed; fetchedAt: number }>(
      FEED_CACHE_KEY,
      'json',
    );
  }

  async saveFeedCache(feed: ThreatFeed, fetchedAt: number): Promise<void> {
    await this.kv.put(FEED_CACHE_KEY, JSON.stringify({ feed, fetchedAt }), {
      expirationTtl: 24 * 60 * 60,
    });
  }

  async getMetrics(): Promise<GlobalMetrics> {
    const saved = await this.kv.get<GlobalMetrics>(METRICS_KEY, 'json');
    if (saved) return saved;
    return {
      totalRequests: 0,
      proxiedRequests: 0,
      mirageRequests: 0,
      feedBlockedRequests: 0,
      feedMiragedRequests: 0,
      estimatedTokensDrained: 0,
      totalTarpitMs: 0,
      startedAt: Date.now(),
    };
  }

  async incrementMetrics(
    delta: Partial<Omit<GlobalMetrics, 'startedAt'>>,
  ): Promise<void> {
    const current = await this.getMetrics();
    if (delta.totalRequests) current.totalRequests += delta.totalRequests;
    if (delta.proxiedRequests) current.proxiedRequests += delta.proxiedRequests;
    if (delta.mirageRequests) current.mirageRequests += delta.mirageRequests;
    if (delta.feedBlockedRequests)
      current.feedBlockedRequests += delta.feedBlockedRequests;
    if (delta.feedMiragedRequests)
      current.feedMiragedRequests += delta.feedMiragedRequests;
    if (delta.estimatedTokensDrained)
      current.estimatedTokensDrained += delta.estimatedTokensDrained;
    if (delta.totalTarpitMs) current.totalTarpitMs += delta.totalTarpitMs;
    await this.kv.put(METRICS_KEY, JSON.stringify(current));
  }
}
