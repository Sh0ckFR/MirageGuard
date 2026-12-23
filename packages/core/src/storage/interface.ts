import type {
  AttackerSession,
  GlobalMetrics,
  HoneytokenRecord,
  ThreatFeed,
} from '../types.js';

/**
 * Storage abstraction so the exact same MirageGuard engine runs on:
 * - In-memory LRU (Docker / Node / local dev / tests)
 * - Cloudflare KV / Durable Objects (1-click Cloudflare Worker deploy)
 * - Redis / SQLite (optional custom adapters)
 */
export interface StateStore {
  getSessionByIp(ip: string): Promise<AttackerSession | null>;
  getSessionById(id: string): Promise<AttackerSession | null>;
  saveSession(session: AttackerSession): Promise<void>;
  listSessions(limit?: number): Promise<AttackerSession[]>;

  saveHoneytoken(record: HoneytokenRecord): Promise<void>;
  getHoneytoken(token: string): Promise<HoneytokenRecord | null>;
  listHoneytokens(limit?: number): Promise<HoneytokenRecord[]>;

  getFeedCache(): Promise<{ feed: ThreatFeed; fetchedAt: number } | null>;
  saveFeedCache(feed: ThreatFeed, fetchedAt: number): Promise<void>;

  getMetrics(): Promise<GlobalMetrics>;
  incrementMetrics(delta: Partial<Omit<GlobalMetrics, 'startedAt'>>): Promise<void>;
}
