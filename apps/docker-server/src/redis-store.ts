import net from 'node:net';
import tls from 'node:tls';
import type {
  AttackerSession,
  GlobalMetrics,
  HoneytokenRecord,
  StateStore,
  ThreatFeed,
} from '@mirageguard/core';

type RespValue = string | number | null | RespValue[];

interface ParsedResp {
  value: RespValue;
  nextOffset: number;
}

const DEFAULT_TTL_SECONDS = 21 * 24 * 60 * 60; // 21-day sliding retention

function encodeRespCommand(args: Array<string | number>): Buffer {
  const chunks: Buffer[] = [Buffer.from(`*${args.length}\r\n`, 'utf8')];
  for (const arg of args) {
    const buf = Buffer.from(String(arg), 'utf8');
    chunks.push(Buffer.from(`$${buf.length}\r\n`, 'utf8'), buf, Buffer.from('\r\n', 'utf8'));
  }
  return Buffer.concat(chunks);
}

function findCrlf(buf: Buffer, start: number): number {
  for (let i = start; i < buf.length - 1; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10) return i;
  }
  return -1;
}

function parseRespValue(buf: Buffer, offset = 0): ParsedResp | null {
  if (offset >= buf.length) return null;
  const prefix = buf[offset];
  const lineEnd = findCrlf(buf, offset + 1);
  if (lineEnd === -1) return null;

  const line = buf.subarray(offset + 1, lineEnd).toString('utf8');

  // Simple String '+'
  if (prefix === 43) {
    return { value: line, nextOffset: lineEnd + 2 };
  }
  // Error '-'
  if (prefix === 45) {
    throw new Error(`Redis error: ${line}`);
  }
  // Integer ':'
  if (prefix === 58) {
    return { value: Number(line), nextOffset: lineEnd + 2 };
  }
  // Bulk String '$'
  if (prefix === 36) {
    const len = Number(line);
    if (len === -1) {
      return { value: null, nextOffset: lineEnd + 2 };
    }
    const bodyStart = lineEnd + 2;
    const bodyEnd = bodyStart + len;
    if (buf.length < bodyEnd + 2) return null;
    const str = buf.subarray(bodyStart, bodyEnd).toString('utf8');
    return { value: str, nextOffset: bodyEnd + 2 };
  }
  // Array '*'
  if (prefix === 42) {
    const count = Number(line);
    if (count === -1) {
      return { value: null, nextOffset: lineEnd + 2 };
    }
    const arr: RespValue[] = [];
    let cursor = lineEnd + 2;
    for (let i = 0; i < count; i++) {
      const item = parseRespValue(buf, cursor);
      if (!item) return null;
      arr.push(item.value);
      cursor = item.nextOffset;
    }
    return { value: arr, nextOffset: cursor };
  }

  throw new Error(`Unexpected RESP prefix byte: ${prefix}`);
}

interface PendingCommand {
  resolve: (val: RespValue) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Lightweight, zero-dependency RESP2 TCP/TLS Redis client.
 * Supports `redis://` and `rediss://` (TLS), ACL username/password AUTH, and DB selection.
 */
class MinimalRedisClient {
  private readonly host: string;
  private readonly port: number;
  private readonly useTls: boolean;
  private readonly username?: string;
  private readonly password?: string;
  private readonly db: number;
  private readonly commandTimeoutMs: number;

  private socket: net.Socket | tls.TLSSocket | null = null;
  private connectPromise: Promise<void> | null = null;
  private readBuffer: Buffer = Buffer.alloc(0);
  private pending: PendingCommand[] = [];
  private closed = false;

  constructor(redisUrl: string, commandTimeoutMs = 4000) {
    const parsed = new URL(redisUrl);
    if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
      throw new Error(`Unsupported Redis protocol: ${parsed.protocol}`);
    }
    this.useTls = parsed.protocol === 'rediss:';
    this.host = parsed.hostname || '127.0.0.1';
    this.port = parsed.port ? Number(parsed.port) : 6379;
    this.username = parsed.username ? decodeURIComponent(parsed.username) : undefined;
    this.password = parsed.password ? decodeURIComponent(parsed.password) : undefined;
    const dbSegment = parsed.pathname.replace(/^\/+/, '');
    this.db = dbSegment ? Number(dbSegment) || 0 : 0;
    this.commandTimeoutMs = commandTimeoutMs;
  }

  private async ensureConnected(): Promise<void> {
    if (this.closed) throw new Error('Redis client is closed');
    if (this.socket && !this.socket.destroyed) return;
    if (this.connectPromise) return this.connectPromise;

    this.connectPromise = new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        cleanupListeners();
        this.resetSocket(err);
        reject(err);
      };

      const socket = this.useTls
        ? tls.connect({
            host: this.host,
            port: this.port,
            servername: this.host,
          })
        : net.createConnection({
            host: this.host,
            port: this.port,
          });

      const onConnect = async () => {
        cleanupListeners();
        this.socket = socket;
        this.readBuffer = Buffer.alloc(0);
        socket.setKeepAlive(true, 15_000);
        socket.on('data', (chunk: Buffer) => this.handleData(chunk));
        socket.on('error', (err) => this.resetSocket(err));
        socket.on('close', () => this.resetSocket(new Error('Redis socket closed')));

        try {
          if (this.password) {
            if (this.username) {
              await this.sendRaw(['AUTH', this.username, this.password]);
            } else {
              await this.sendRaw(['AUTH', this.password]);
            }
          }
          if (this.db > 0) {
            await this.sendRaw(['SELECT', this.db]);
          }
          resolve();
        } catch (authErr) {
          this.resetSocket(authErr instanceof Error ? authErr : new Error(String(authErr)));
          reject(authErr);
        }
      };

      const connectEvent = this.useTls ? 'secureConnect' : 'connect';
      const cleanupListeners = () => {
        socket.off('error', onError);
        socket.off(connectEvent, onConnect);
      };

      socket.once('error', onError);
      socket.once(connectEvent, onConnect);
    }).finally(() => {
      this.connectPromise = null;
    });

    return this.connectPromise;
  }

  private handleData(chunk: Buffer): void {
    this.readBuffer =
      this.readBuffer.length === 0 ? chunk : Buffer.concat([this.readBuffer, chunk]);

    while (this.pending.length > 0 && this.readBuffer.length > 0) {
      let parsed: ParsedResp | null = null;
      try {
        parsed = parseRespValue(this.readBuffer, 0);
      } catch (err) {
        const next = this.pending.shift();
        const lineEnd = findCrlf(this.readBuffer, 0);
        this.readBuffer =
          lineEnd === -1 ? Buffer.alloc(0) : this.readBuffer.subarray(lineEnd + 2);
        if (next) {
          clearTimeout(next.timer);
          next.reject(err instanceof Error ? err : new Error(String(err)));
        }
        continue;
      }

      if (!parsed) break;
      this.readBuffer = this.readBuffer.subarray(parsed.nextOffset);
      const next = this.pending.shift();
      if (next) {
        clearTimeout(next.timer);
        next.resolve(parsed.value);
      }
    }
  }

  private resetSocket(err: Error): void {
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
    this.readBuffer = Buffer.alloc(0);
    while (this.pending.length > 0) {
      const cmd = this.pending.shift()!;
      clearTimeout(cmd.timer);
      cmd.reject(err);
    }
  }

  private sendRaw(args: Array<string | number>): Promise<RespValue> {
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(new Error('Redis socket not connected'));
    }
    const payload = encodeRespCommand(args);
    return new Promise<RespValue>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.pending.findIndex((p) => p.timer === timer);
        if (idx !== -1) this.pending.splice(idx, 1);
        reject(new Error(`Redis command timed out after ${this.commandTimeoutMs}ms`));
      }, this.commandTimeoutMs);
      timer.unref();

      this.pending.push({ resolve, reject, timer });
      this.socket!.write(payload);
    });
  }

  async command(args: Array<string | number>): Promise<RespValue> {
    await this.ensureConnected();
    return this.sendRaw(args);
  }

  close(): void {
    this.closed = true;
    this.resetSocket(new Error('Redis client closed'));
  }
}

/**
 * Multi-replica High-Availability Redis StateStore for Kubernetes & enterprise clusters.
 * Shares sessions, cross-IP honeytoken correlation, feed cache, and atomic metrics across
 * all pods with automatic 21-day TTL expiration. Zero external npm dependencies.
 */
export class RedisStateStore implements StateStore {
  private readonly client: MinimalRedisClient;
  private readonly prefix: string;
  private readonly ttlSeconds: number;
  private readonly startedAt: number;

  constructor(
    redisUrl: string,
    options: { keyPrefix?: string; ttlDays?: number; commandTimeoutMs?: number } = {},
  ) {
    this.client = new MinimalRedisClient(redisUrl, options.commandTimeoutMs ?? 4000);
    this.prefix = options.keyPrefix ?? 'mirageguard:';
    const days = options.ttlDays ?? 21;
    this.ttlSeconds = Math.max(60, Math.floor(days * 24 * 60 * 60));
    this.startedAt = Date.now();
  }

  private k(suffix: string): string {
    return `${this.prefix}${suffix}`;
  }

  async ping(): Promise<boolean> {
    const res = await this.client.command(['PING']);
    return res === 'PONG';
  }

  close(): void {
    this.client.close();
  }

  async getSessionByIp(ip: string): Promise<AttackerSession | null> {
    const sessionId = await this.client.command(['GET', this.k(`ip:${ip}`)]);
    if (typeof sessionId !== 'string' || !sessionId) return null;
    return this.getSessionById(sessionId);
  }

  async getSessionById(id: string): Promise<AttackerSession | null> {
    const raw = await this.client.command(['GET', this.k(`sess:${id}`)]);
    if (typeof raw !== 'string' || !raw) return null;
    try {
      return JSON.parse(raw) as AttackerSession;
    } catch {
      return null;
    }
  }

  async saveSession(session: AttackerSession): Promise<void> {
    const json = JSON.stringify(session);
    const ops: Array<Promise<RespValue>> = [
      this.client.command(['SET', this.k(`sess:${session.id}`), json, 'EX', this.ttlSeconds]),
      this.client.command(['SET', this.k(`ip:${session.ip}`), session.id, 'EX', this.ttlSeconds]),
      this.client.command([
        'ZADD',
        this.k('sess:index'),
        session.lastSeen,
        session.id,
      ]),
    ];
    for (const relatedIp of session.relatedIps) {
      ops.push(
        this.client.command([
          'SET',
          this.k(`ip:${relatedIp}`),
          session.id,
          'EX',
          this.ttlSeconds,
        ]),
      );
    }
    await Promise.all(ops);
  }

  async listSessions(limit = 100): Promise<AttackerSession[]> {
    const ids = await this.client.command([
      'ZREVRANGE',
      this.k('sess:index'),
      0,
      Math.max(0, limit - 1),
    ]);
    if (!Array.isArray(ids) || ids.length === 0) return [];

    const validIds = ids.filter((id): id is string => typeof id === 'string');
    if (validIds.length === 0) return [];

    const keys = validIds.map((id) => this.k(`sess:${id}`));
    const values = await this.client.command(['MGET', ...keys]);
    if (!Array.isArray(values)) return [];

    const sessions: AttackerSession[] = [];
    const staleIds: string[] = [];

    for (let i = 0; i < validIds.length; i++) {
      const id = validIds[i];
      if (!id) continue;
      const raw = values[i];
      if (typeof raw === 'string') {
        try {
          sessions.push(JSON.parse(raw) as AttackerSession);
        } catch {
          staleIds.push(id);
        }
      } else {
        staleIds.push(id);
      }
    }

    if (staleIds.length > 0) {
      await this.client.command(['ZREM', this.k('sess:index'), ...staleIds]).catch(() => {});
    }

    return sessions.sort((a, b) => b.score - a.score || b.lastSeen - a.lastSeen);
  }

  async saveHoneytoken(record: HoneytokenRecord): Promise<void> {
    await Promise.all([
      this.client.command([
        'SET',
        this.k(`ht:${record.token}`),
        JSON.stringify(record),
        'EX',
        this.ttlSeconds,
      ]),
      this.client.command([
        'ZADD',
        this.k('ht:index'),
        record.issuedAt,
        record.token,
      ]),
    ]);
  }

  async getHoneytoken(token: string): Promise<HoneytokenRecord | null> {
    const raw = await this.client.command(['GET', this.k(`ht:${token}`)]);
    if (typeof raw !== 'string' || !raw) return null;
    try {
      return JSON.parse(raw) as HoneytokenRecord;
    } catch {
      return null;
    }
  }

  async listHoneytokens(limit = 100): Promise<HoneytokenRecord[]> {
    const tokens = await this.client.command([
      'ZREVRANGE',
      this.k('ht:index'),
      0,
      Math.max(0, limit - 1),
    ]);
    if (!Array.isArray(tokens) || tokens.length === 0) return [];

    const validTokens = tokens.filter((t): t is string => typeof t === 'string');
    if (validTokens.length === 0) return [];

    const values = await this.client.command([
      'MGET',
      ...validTokens.map((t) => this.k(`ht:${t}`)),
    ]);
    if (!Array.isArray(values)) return [];

    const records: HoneytokenRecord[] = [];
    const stale: string[] = [];

    for (let i = 0; i < validTokens.length; i++) {
      const tok = validTokens[i];
      if (!tok) continue;
      const raw = values[i];
      if (typeof raw === 'string') {
        try {
          records.push(JSON.parse(raw) as HoneytokenRecord);
        } catch {
          stale.push(tok);
        }
      } else {
        stale.push(tok);
      }
    }

    if (stale.length > 0) {
      await this.client.command(['ZREM', this.k('ht:index'), ...stale]).catch(() => {});
    }

    return records.sort((a, b) => b.useCount - a.useCount || b.issuedAt - a.issuedAt);
  }

  async getFeedCache(): Promise<{ feed: ThreatFeed; fetchedAt: number } | null> {
    const raw = await this.client.command(['GET', this.k('feed_cache')]);
    if (typeof raw !== 'string' || !raw) return null;
    try {
      return JSON.parse(raw) as { feed: ThreatFeed; fetchedAt: number };
    } catch {
      return null;
    }
  }

  async saveFeedCache(feed: ThreatFeed, fetchedAt: number): Promise<void> {
    await this.client.command([
      'SET',
      this.k('feed_cache'),
      JSON.stringify({ feed, fetchedAt }),
      'EX',
      DEFAULT_TTL_SECONDS,
    ]);
  }

  async getMetrics(): Promise<GlobalMetrics> {
    const raw = await this.client.command(['HGETALL', this.k('metrics')]);
    const map: Record<string, number> = {};
    if (Array.isArray(raw)) {
      for (let i = 0; i < raw.length - 1; i += 2) {
        const key = raw[i];
        const val = raw[i + 1];
        if (typeof key === 'string' && typeof val === 'string') {
          map[key] = Number(val) || 0;
        }
      }
    }
    return {
      totalRequests: map.totalRequests ?? 0,
      proxiedRequests: map.proxiedRequests ?? 0,
      mirageRequests: map.mirageRequests ?? 0,
      feedBlockedRequests: map.feedBlockedRequests ?? 0,
      feedMiragedRequests: map.feedMiragedRequests ?? 0,
      estimatedTokensDrained: map.estimatedTokensDrained ?? 0,
      totalTarpitMs: map.totalTarpitMs ?? 0,
      startedAt: map.startedAt || this.startedAt,
    };
  }

  async incrementMetrics(
    delta: Partial<Omit<GlobalMetrics, 'startedAt'>>,
  ): Promise<void> {
    const key = this.k('metrics');
    const ops: Array<Promise<RespValue>> = [
      this.client.command(['HSETNX', key, 'startedAt', this.startedAt]),
    ];
    for (const [field, value] of Object.entries(delta)) {
      if (typeof value === 'number' && value !== 0) {
        ops.push(this.client.command(['HINCRBY', key, field, Math.round(value)]));
      }
    }
    await Promise.all(ops);
  }
}
