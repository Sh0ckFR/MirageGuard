import fs from 'node:fs';
import path from 'node:path';
import {
  generateDeceptionSeed,
  MemoryStateStore,
  type AttackerSession,
  type GlobalMetrics,
  type HoneytokenRecord,
  type StateStore,
  type ThreatFeed,
} from '@mirageguard/core';

interface SqliteStatement {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

/**
 * Zero-dependency persistent SQLite StateStore powered by Node's built-in `node:sqlite`.
 * Ensures sessions, honeytokens, and metrics survive Docker/on-prem container restarts.
 */
export class SqliteStateStore implements StateStore {
  private readonly db: SqliteDatabase;

  constructor(db: SqliteDatabase) {
    this.db = db;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        ip TEXT NOT NULL,
        score INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        data TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ip_index (
        ip TEXT PRIMARY KEY,
        session_id TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS honeytokens (
        token TEXT PRIMARY KEY,
        use_count INTEGER NOT NULL,
        issued_at INTEGER NOT NULL,
        data TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS kv_meta (
        key TEXT PRIMARY KEY,
        data TEXT NOT NULL
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  /**
   * Purges sessions, orphaned IP mappings, and honeytokens older than `ttlDays`
   * so long-running self-hosted SQLite deployments stay bounded in size.
   */
  pruneExpired(ttlDays = 21): { sessionsRemoved: number; honeytokensRemoved: number } {
    const cutoff = Date.now() - Math.max(1, ttlDays) * 24 * 60 * 60 * 1000;
    const expiredSessions = this.db
      .prepare('SELECT id FROM sessions WHERE last_seen < ?')
      .all(cutoff)
      .filter((r): r is { id: string } => typeof r.id === 'string');

    if (expiredSessions.length > 0) {
      this.db.prepare('DELETE FROM sessions WHERE last_seen < ?').run(cutoff);
      this.db
        .prepare('DELETE FROM ip_index WHERE session_id NOT IN (SELECT id FROM sessions)')
        .run();
    }

    const expiredTokens = this.db
      .prepare('SELECT token FROM honeytokens WHERE issued_at < ?')
      .all(cutoff);
    if (expiredTokens.length > 0) {
      this.db.prepare('DELETE FROM honeytokens WHERE issued_at < ?').run(cutoff);
    }

    return {
      sessionsRemoved: expiredSessions.length,
      honeytokensRemoved: expiredTokens.length,
    };
  }

  async getSessionByIp(ip: string): Promise<AttackerSession | null> {
    const row = this.db
      .prepare('SELECT session_id FROM ip_index WHERE ip = ?')
      .get(ip);
    if (!row || typeof row.session_id !== 'string') return null;
    return this.getSessionById(row.session_id);
  }

  async getSessionById(id: string): Promise<AttackerSession | null> {
    const row = this.db.prepare('SELECT data FROM sessions WHERE id = ?').get(id);
    if (!row || typeof row.data !== 'string') return null;
    return JSON.parse(row.data) as AttackerSession;
  }

  async saveSession(session: AttackerSession): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO sessions (id, ip, score, last_seen, data)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           ip = excluded.ip,
           score = excluded.score,
           last_seen = excluded.last_seen,
           data = excluded.data`,
      )
      .run(
        session.id,
        session.ip,
        session.score,
        session.lastSeen,
        JSON.stringify(session),
      );

    const upsertIp = this.db.prepare(
      `INSERT INTO ip_index (ip, session_id) VALUES (?, ?)
       ON CONFLICT(ip) DO UPDATE SET session_id = excluded.session_id`,
    );
    upsertIp.run(session.ip, session.id);
    for (const relatedIp of session.relatedIps) {
      upsertIp.run(relatedIp, session.id);
    }
  }

  async listSessions(limit = 100): Promise<AttackerSession[]> {
    const rows = this.db
      .prepare('SELECT data FROM sessions ORDER BY score DESC, last_seen DESC LIMIT ?')
      .all(limit);
    return rows
      .filter((r): r is { data: string } => typeof r.data === 'string')
      .map((r) => JSON.parse(r.data) as AttackerSession);
  }

  async saveHoneytoken(record: HoneytokenRecord): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO honeytokens (token, use_count, issued_at, data)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(token) DO UPDATE SET
           use_count = excluded.use_count,
           data = excluded.data`,
      )
      .run(
        record.token,
        record.useCount,
        record.issuedAt,
        JSON.stringify(record),
      );
  }

  async getHoneytoken(token: string): Promise<HoneytokenRecord | null> {
    const row = this.db
      .prepare('SELECT data FROM honeytokens WHERE token = ?')
      .get(token);
    if (!row || typeof row.data !== 'string') return null;
    return JSON.parse(row.data) as HoneytokenRecord;
  }

  async listHoneytokens(limit = 100): Promise<HoneytokenRecord[]> {
    const rows = this.db
      .prepare(
        'SELECT data FROM honeytokens ORDER BY use_count DESC, issued_at DESC LIMIT ?',
      )
      .all(limit);
    return rows
      .filter((r): r is { data: string } => typeof r.data === 'string')
      .map((r) => JSON.parse(r.data) as HoneytokenRecord);
  }

  async getFeedCache(): Promise<{ feed: ThreatFeed; fetchedAt: number } | null> {
    const row = this.db
      .prepare('SELECT data FROM kv_meta WHERE key = ?')
      .get('feed_cache');
    if (!row || typeof row.data !== 'string') return null;
    return JSON.parse(row.data) as { feed: ThreatFeed; fetchedAt: number };
  }

  async saveFeedCache(feed: ThreatFeed, fetchedAt: number): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO kv_meta (key, data) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET data = excluded.data`,
      )
      .run('feed_cache', JSON.stringify({ feed, fetchedAt }));
  }

  async getMetrics(): Promise<GlobalMetrics> {
    const row = this.db
      .prepare('SELECT data FROM kv_meta WHERE key = ?')
      .get('metrics');
    if (row && typeof row.data === 'string') {
      return JSON.parse(row.data) as GlobalMetrics;
    }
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

    this.db
      .prepare(
        `INSERT INTO kv_meta (key, data) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET data = excluded.data`,
      )
      .run('metrics', JSON.stringify(current));
  }
}

/**
 * Loads or generates a persistent per-installation DECEPTION_SEED stored alongside
 * the SQLite database (`<sqlitePath>.seed`, mode 0600) so polymorphic paths and
 * honeytokens remain consistent across Docker container restarts without requiring
 * a manual env var. Falls back to an ephemeral random seed on read-only filesystems.
 */
export function loadOrCreatePersistedSeed(sqlitePath?: string): string {
  if (!sqlitePath || sqlitePath === 'memory' || sqlitePath === ':memory:') {
    return generateDeceptionSeed();
  }
  const seedFile = `${path.resolve(sqlitePath)}.seed`;
  try {
    if (fs.existsSync(seedFile)) {
      const existing = fs.readFileSync(seedFile, 'utf8').trim();
      if (existing.length >= 16) return existing;
    }
    const created = generateDeceptionSeed();
    fs.mkdirSync(path.dirname(seedFile), { recursive: true });
    fs.writeFileSync(seedFile, `${created}\n`, { encoding: 'utf8', mode: 0o600 });
    return created;
  } catch {
    return generateDeceptionSeed();
  }
}

/**
 * Loads native `node:sqlite` if available (Node 22.5+), falling back cleanly
 * to MemoryStateStore on older Node versions or when sqlitePath === ":memory_only:".
 */
export async function createSelfHostedStore(
  sqlitePath?: string,
): Promise<{ store: StateStore; backend: 'sqlite' | 'memory' }> {
  if (!sqlitePath || sqlitePath === 'memory') {
    return { store: new MemoryStateStore(), backend: 'memory' };
  }

  try {
    if (sqlitePath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(sqlitePath)), { recursive: true });
    }
    const mod = (await import('node:sqlite' as string)) as {
      DatabaseSync: new (location: string) => SqliteDatabase;
    };
    const db = new mod.DatabaseSync(sqlitePath);
    return { store: new SqliteStateStore(db), backend: 'sqlite' };
  } catch {
    return { store: new MemoryStateStore(), backend: 'memory' };
  }
}
