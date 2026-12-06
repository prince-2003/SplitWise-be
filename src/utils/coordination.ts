import net from 'net';
import tls from 'tls';
import { logger, serializeError } from '@/utils/logger';

const coordLogger = logger.child({ component: 'coordination' });

export interface CoordinationAdapter {
  consumeNonce(key: string, ttlMs: number): Promise<boolean>;
  incrementWindow(key: string, windowMs: number): Promise<number>;
  publish(channel: string, payload: unknown): Promise<void>;
  subscribe(channel: string, handler: (payload: any) => void): () => void;
  close(): Promise<void>;
}

export const MAX_MEM_ENTRIES = 50_000;

function evictMapEntries<V>(
  map: Map<string, V>,
  maxEntries: number,
  isExpired: (val: V) => boolean
): void {
  if (map.size < maxEntries) return;
  for (const [k, v] of map) {
    if (isExpired(v)) map.delete(k);
  }
  if (map.size >= maxEntries) {
    const toRemove = map.size - maxEntries + 1;
    let removed = 0;
    for (const k of map.keys()) {
      map.delete(k);
      removed += 1;
      if (removed >= toRemove) break;
    }
  }
}

export class InMemoryCoordinationAdapter implements CoordinationAdapter {
  private nonces = new Map<string, number>();
  private counters = new Map<string, { count: number; expiresAt: number }>();
  private subs = new Map<string, Set<(payload: any) => void>>();

  constructor(private readonly maxEntries = MAX_MEM_ENTRIES) {}

  async consumeNonce(key: string, ttlMs: number): Promise<boolean> {
    const now = Date.now();
    const existing = this.nonces.get(key);
    if (existing && existing > now) return false;
    if (existing !== undefined) {
      this.nonces.delete(key);
    }
    evictMapEntries(this.nonces, this.maxEntries, (exp) => exp <= now);
    this.nonces.set(key, now + ttlMs);
    return true;
  }

  async incrementWindow(key: string, windowMs: number): Promise<number> {
    const now = Date.now();
    const existing = this.counters.get(key);
    if (!existing || existing.expiresAt <= now) {
      if (existing) {
        this.counters.delete(key);
      }
      evictMapEntries(this.counters, this.maxEntries, (entry) => entry.expiresAt <= now);
      this.counters.set(key, { count: 1, expiresAt: now + windowMs });
      return 1;
    }
    existing.count += 1;
    return existing.count;
  }

  async publish(channel: string, payload: unknown): Promise<void> {
    const listeners = this.subs.get(channel);
    if (!listeners || listeners.size === 0) return;
    for (const fn of listeners) {
      try {
        fn(payload);
      } catch (err) {
        coordLogger.warn('coordination.inmem.subscriber_error', {
          channel,
          error: serializeError(err),
        });
      }
    }
  }

  subscribe(channel: string, handler: (payload: any) => void): () => void {
    let set = this.subs.get(channel);
    if (!set) {
      set = new Set();
      this.subs.set(channel, set);
    }
    set.add(handler);
    return () => {
      set?.delete(handler);
      if (set && set.size === 0) this.subs.delete(channel);
    };
  }

  async close(): Promise<void> {
    this.nonces.clear();
    this.counters.clear();
    this.subs.clear();
  }
}

function encodeRespCommand(args: (string | number)[]): Buffer {
  const parts: string[] = [`*${args.length}\r\n`];
  for (const arg of args) {
    const s = String(arg);
    const byteLen = Buffer.byteLength(s, 'utf8');
    parts.push(`$${byteLen}\r\n${s}\r\n`);
  }
  return Buffer.from(parts.join(''), 'utf8');
}

interface RespParseResult {
  value: any;
  nextOffset: number;
}

function tryParseResp(buf: Buffer, offset = 0): RespParseResult | null {
  if (offset >= buf.length) return null;
  const prefix = String.fromCharCode(buf[offset]);
  const lineEnd = buf.indexOf('\r\n', offset);
  if (lineEnd === -1) return null;
  const header = buf.toString('utf8', offset + 1, lineEnd);

  if (prefix === '+' || prefix === '-' || prefix === ':') {
    const val = prefix === ':' ? Number(header) : prefix === '-' ? new Error(header) : header;
    return { value: val, nextOffset: lineEnd + 2 };
  }
  if (prefix === '$') {
    const len = Number(header);
    if (len === -1) return { value: null, nextOffset: lineEnd + 2 };
    const start = lineEnd + 2;
    const end = start + len;
    if (buf.length < end + 2) return null;
    return { value: buf.toString('utf8', start, end), nextOffset: end + 2 };
  }
  if (prefix === '*') {
    const count = Number(header);
    if (count === -1) return { value: null, nextOffset: lineEnd + 2 };
    const items: any[] = [];
    let cur = lineEnd + 2;
    for (let i = 0; i < count; i++) {
      const child = tryParseResp(buf, cur);
      if (!child) return null;
      items.push(child.value);
      cur = child.nextOffset;
    }
    return { value: items, nextOffset: cur };
  }
  return null;
}

export class MinimalRedisConnection {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private pending: { resolve: (v: any) => void; reject: (e: Error) => void }[] = [];
  private connectPromise: Promise<void> | null = null;
  private closed = false;
  private onPush?: (msg: any[]) => void;
  private onConnect?: () => Promise<void> | void;
  private onClose?: () => void;

  constructor(
    private readonly urlStr: string,
    onPush?: (msg: any[]) => void,
    onConnect?: () => Promise<void> | void,
    onClose?: () => void
  ) {
    this.onPush = onPush;
    this.onConnect = onConnect;
    this.onClose = onClose;
  }

  isConnected(): boolean {
    return Boolean(this.socket && !this.socket.destroyed && !this.connectPromise);
  }

  async connect(): Promise<void> {
    return this.ensureConnected();
  }

  private async ensureConnected(): Promise<void> {
    if (this.closed) throw new Error('Redis connection closed');
    if (this.socket && !this.socket.destroyed && !this.connectPromise) return;
    if (this.connectPromise) return this.connectPromise;

    this.connectPromise = new Promise<void>((resolve, reject) => {
      const parsed = new URL(this.urlStr);
      const isTls = parsed.protocol === 'rediss:';
      const host = parsed.hostname || '127.0.0.1';
      const port = Number(parsed.port || 6379);
      const password = decodeURIComponent(parsed.password || '');
      const username = decodeURIComponent(parsed.username || '');

      const sock = isTls
        ? tls.connect({ host, port, servername: host })
        : net.createConnection({ host, port });

      this.socket = sock;
      this.buffer = Buffer.alloc(0);
      let settled = false;

      const failAll = (err: Error) => {
        while (this.pending.length > 0) {
          this.pending.shift()?.reject(err);
        }
      };

      sock.on('error', (err) => {
        this.connectPromise = null;
        failAll(err);
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      sock.on('close', () => {
        this.connectPromise = null;
        this.socket = null;
        failAll(new Error('Redis socket closed'));
        if (!settled) {
          settled = true;
          reject(new Error('Redis socket closed'));
        }
        this.onClose?.();
      });

      sock.on('data', (chunk: Buffer) => {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        while (this.buffer.length > 0) {
          const res = tryParseResp(this.buffer, 0);
          if (!res) break;
          this.buffer = this.buffer.subarray(res.nextOffset);
          // Async pub/sub message frames must bypass pending command waiters
          if (
            this.onPush &&
            Array.isArray(res.value) &&
            res.value[0] === 'message'
          ) {
            this.onPush(res.value);
            continue;
          }
          const waiter = this.pending.shift();
          if (waiter) {
            if (res.value instanceof Error) waiter.reject(res.value);
            else waiter.resolve(res.value);
          }
        }
      });

      sock.once('connect', async () => {
        try {
          if (password) {
            await this.rawSend(username ? ['AUTH', username, password] : ['AUTH', password]);
          }
          if (this.onConnect) {
            await this.onConnect();
          }
          this.connectPromise = null;
          settled = true;
          resolve();
        } catch (err: any) {
          this.connectPromise = null;
          coordLogger.error('coordination.redis.connect_failed', {
            error: serializeError(err),
          });
          if (!settled) {
            settled = true;
            reject(err instanceof Error ? err : new Error('Redis connect failed'));
          }
        }
      });
    });

    return this.connectPromise;
  }

  rawSend(args: (string | number)[]): Promise<any> {
    return new Promise((resolve, reject) => {
      if (!this.socket || this.socket.destroyed) {
        reject(new Error('Redis socket not connected'));
        return;
      }
      this.pending.push({ resolve, reject });
      this.socket.write(encodeRespCommand(args));
    });
  }

  async command(args: (string | number)[]): Promise<any> {
    await this.ensureConnected();
    return this.rawSend(args);
  }

  async subscribeChannel(channel: string): Promise<void> {
    await this.ensureConnected();
    await this.rawSend(['SUBSCRIBE', channel]);
  }

  async close(): Promise<void> {
    this.closed = true;
    this.socket?.destroy();
    this.socket = null;
  }
}

class RedisCoordinationAdapter implements CoordinationAdapter {
  private fallback = new InMemoryCoordinationAdapter();
  private cmdClient: MinimalRedisConnection;
  private subClient: MinimalRedisConnection;
  private subs = new Map<string, Set<(payload: any) => void>>();
  private activeSocketSubs = new Set<string>();
  private reconnectTimer: NodeJS.Timeout | null = null;
  private closed = false;

  constructor(redisUrl: string) {
    this.cmdClient = new MinimalRedisConnection(redisUrl);
    this.subClient = new MinimalRedisConnection(
      redisUrl,
      (msg) => {
        const channel = msg[1];
        const raw = msg[2];
        const listeners = this.subs.get(channel);
        if (!listeners) return;
        let parsed: unknown = raw;
        try {
          parsed = JSON.parse(raw);
        } catch (err) {
          coordLogger.debug('coordination.redis.pubsub_non_json', {
            channel,
            error: serializeError(err),
          });
        }
        for (const fn of listeners) {
          try {
            fn(parsed);
          } catch (err) {
            coordLogger.warn('coordination.redis.subscriber_error', {
              channel,
              error: serializeError(err),
            });
          }
        }
      },
      async () => {
        for (const channel of Array.from(this.subs.keys())) {
          if (this.activeSocketSubs.has(channel)) continue;
          this.activeSocketSubs.add(channel);
          try {
            await this.subClient.rawSend(['SUBSCRIBE', channel]);
          } catch (err) {
            this.activeSocketSubs.delete(channel);
            throw err;
          }
        }
      },
      () => {
        this.activeSocketSubs.clear();
        if (!this.closed && this.subs.size > 0 && !this.reconnectTimer) {
          this.reconnectTimer = setTimeout(() => {
            this.reconnectTimer = null;
            if (this.closed || this.subs.size === 0) return;
            void this.subClient.connect().catch((err) => {
              coordLogger.warn('coordination.redis.reconnect_failed', {
                error: serializeError(err),
              });
            });
          }, 250);
          this.reconnectTimer.unref?.();
        }
      }
    );
  }

  private async ensureSubChannel(channel: string): Promise<void> {
    await this.subClient.connect();
    if (!this.subs.has(channel) || this.activeSocketSubs.has(channel)) return;
    this.activeSocketSubs.add(channel);
    try {
      await this.subClient.rawSend(['SUBSCRIBE', channel]);
    } catch (err) {
      this.activeSocketSubs.delete(channel);
      throw err;
    }
  }

  async consumeNonce(key: string, ttlMs: number): Promise<boolean> {
    try {
      const res = await this.cmdClient.command([
        'SET',
        `nonce:${key}`,
        '1',
        'PX',
        Math.max(1000, ttlMs),
        'NX',
      ]);
      return res === 'OK';
    } catch (err) {
      coordLogger.warn('coordination.redis.consume_nonce_fallback', {
        error: serializeError(err),
      });
      return this.fallback.consumeNonce(key, ttlMs);
    }
  }

  async incrementWindow(key: string, windowMs: number): Promise<number> {
    try {
      const redisKey = `rl:${key}`;
      const count = Number(await this.cmdClient.command(['INCR', redisKey]));
      if (count === 1) {
        await this.cmdClient.command(['PEXPIRE', redisKey, Math.max(1000, windowMs)]);
      }
      return count;
    } catch (err) {
      coordLogger.warn('coordination.redis.increment_window_fallback', {
        error: serializeError(err),
      });
      return this.fallback.incrementWindow(key, windowMs);
    }
  }

  async publish(channel: string, payload: unknown): Promise<void> {
    try {
      await this.cmdClient.command(['PUBLISH', channel, JSON.stringify(payload)]);
    } catch (err) {
      coordLogger.warn('coordination.redis.publish_fallback', {
        channel,
        error: serializeError(err),
      });
      await this.fallback.publish(channel, payload);
    }
  }

  subscribe(channel: string, handler: (payload: any) => void): () => void {
    let set = this.subs.get(channel);
    const isNewChannel = !set;
    if (!set) {
      set = new Set();
      this.subs.set(channel, set);
    }
    set.add(handler);
    if (isNewChannel) {
      void this.ensureSubChannel(channel).catch((err) => {
        coordLogger.warn('coordination.redis.subscribe_failed', {
          channel,
          error: serializeError(err),
        });
      });
    }
    const unsubFallback = this.fallback.subscribe(channel, handler);
    return () => {
      unsubFallback();
      set?.delete(handler);
      if (set && set.size === 0) {
        this.subs.delete(channel);
        if (this.activeSocketSubs.delete(channel) && this.subClient.isConnected()) {
          void this.subClient.rawSend(['UNSUBSCRIBE', channel]).catch(() => {});
        }
      }
    };
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.activeSocketSubs.clear();
    await Promise.all([this.cmdClient.close(), this.subClient.close(), this.fallback.close()]);
  }
}

let activeAdapter: CoordinationAdapter | null = null;
let activeUrl: string | undefined;

export function getCoordinationAdapter(): CoordinationAdapter {
  const configuredUrl = process.env.REDIS_URL?.trim() || undefined;
  if (activeAdapter && activeUrl === configuredUrl) {
    return activeAdapter;
  }
  if (activeAdapter) {
    void activeAdapter.close().catch((err) => {
      coordLogger.warn('coordination.adapter_close_failed', {
        error: serializeError(err),
      });
    });
  }
  activeUrl = configuredUrl;
  activeAdapter = configuredUrl
    ? new RedisCoordinationAdapter(configuredUrl)
    : new InMemoryCoordinationAdapter();
  return activeAdapter;
}

export async function resetCoordinationAdapter(): Promise<void> {
  if (activeAdapter) {
    await activeAdapter.close();
    activeAdapter = null;
    activeUrl = undefined;
  }
}

export async function closeCoordinationAdapter(): Promise<void> {
  await resetCoordinationAdapter();
}
