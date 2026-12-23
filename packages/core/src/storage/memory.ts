import type {
  AttackerSession,
  GlobalMetrics,
  HoneytokenRecord,
  ThreatFeed,
} from '../types.js';
import type { StateStore } from './interface.js';

export interface MemoryStateStoreOptions {
  maxSessions?: number;
  maxHoneytokens?: number;
}

/**
 * Zero-dependency in-memory bounded LRU store.
 * Ideal for single-container Docker deployments, unit tests, and local demos.
 */
export class MemoryStateStore implements StateStore {
  private sessionsById = new Map<string, AttackerSession>();
  private sessionIdByIp = new Map<string, string>();
  private honeytokens = new Map<string, HoneytokenRecord>();
  private feedCache: { feed: ThreatFeed; fetchedAt: number } | null = null;
  private metrics: GlobalMetrics = {
    totalRequests: 0,
    proxiedRequests: 0,
    mirageRequests: 0,
    feedBlockedRequests: 0,
    feedMiragedRequests: 0,
    estimatedTokensDrained: 0,
    totalTarpitMs: 0,
    startedAt: Date.now(),
  };

  private readonly maxSessions: number;
  private readonly maxHoneytokens: number;

  constructor(options: MemoryStateStoreOptions = {}) {
    this.maxSessions = options.maxSessions ?? 5000;
    this.maxHoneytokens = options.maxHoneytokens ?? 20000;
  }

  async getSessionByIp(ip: string): Promise<AttackerSession | null> {
    const id = this.sessionIdByIp.get(ip);
    if (!id) return null;
    return this.sessionsById.get(id) ?? null;
  }

  async getSessionById(id: string): Promise<AttackerSession | null> {
    return this.sessionsById.get(id) ?? null;
  }

  async saveSession(session: AttackerSession): Promise<void> {
    // Refresh insertion order for simple LRU eviction
    if (this.sessionsById.has(session.id)) {
      this.sessionsById.delete(session.id);
    }
    this.sessionsById.set(session.id, session);
    this.sessionIdByIp.set(session.ip, session.id);
    for (const relatedIp of session.relatedIps) {
      this.sessionIdByIp.set(relatedIp, session.id);
    }

    if (this.sessionsById.size > this.maxSessions) {
      const oldestKey = this.sessionsById.keys().next().value;
      if (oldestKey) {
        const evicted = this.sessionsById.get(oldestKey);
        this.sessionsById.delete(oldestKey);
        if (evicted) {
          this.sessionIdByIp.delete(evicted.ip);
          for (const rip of evicted.relatedIps) {
            this.sessionIdByIp.delete(rip);
          }
        }
      }
    }
  }

  async listSessions(limit = 100): Promise<AttackerSession[]> {
    return Array.from(this.sessionsById.values())
      .sort((a, b) => b.score - a.score || b.lastSeen - a.lastSeen)
      .slice(0, limit);
  }

  async saveHoneytoken(record: HoneytokenRecord): Promise<void> {
    if (this.honeytokens.has(record.token)) {
      this.honeytokens.delete(record.token);
    }
    this.honeytokens.set(record.token, record);
    if (this.honeytokens.size > this.maxHoneytokens) {
      const oldestKey = this.honeytokens.keys().next().value;
      if (oldestKey) {
        this.honeytokens.delete(oldestKey);
      }
    }
  }

  async getHoneytoken(token: string): Promise<HoneytokenRecord | null> {
    return this.honeytokens.get(token) ?? null;
  }

  async listHoneytokens(limit = 100): Promise<HoneytokenRecord[]> {
    return Array.from(this.honeytokens.values())
      .sort((a, b) => b.useCount - a.useCount || b.issuedAt - a.issuedAt)
      .slice(0, limit);
  }

  async getFeedCache(): Promise<{ feed: ThreatFeed; fetchedAt: number } | null> {
    return this.feedCache;
  }

  async saveFeedCache(feed: ThreatFeed, fetchedAt: number): Promise<void> {
    this.feedCache = { feed, fetchedAt };
  }

  async getMetrics(): Promise<GlobalMetrics> {
    return { ...this.metrics };
  }

  async incrementMetrics(
    delta: Partial<Omit<GlobalMetrics, 'startedAt'>>,
  ): Promise<void> {
    if (delta.totalRequests) this.metrics.totalRequests += delta.totalRequests;
    if (delta.proxiedRequests) this.metrics.proxiedRequests += delta.proxiedRequests;
    if (delta.mirageRequests) this.metrics.mirageRequests += delta.mirageRequests;
    if (delta.feedBlockedRequests)
      this.metrics.feedBlockedRequests += delta.feedBlockedRequests;
    if (delta.feedMiragedRequests)
      this.metrics.feedMiragedRequests += delta.feedMiragedRequests;
    if (delta.estimatedTokensDrained)
      this.metrics.estimatedTokensDrained += delta.estimatedTokensDrained;
    if (delta.totalTarpitMs) this.metrics.totalTarpitMs += delta.totalTarpitMs;
  }
}
