import net from 'net';
import tls from 'tls';

export interface CoordinationAdapter {
  consumeNonce(key: string, ttlMs: number): Promise<boolean>;
  incrementWindow(key: string, windowMs: number): Promise<number>;
  publish(channel: string, payload: unknown): Promise<void>;
  subscribe(channel: string, handler: (payload: any) => void): () => void;
  close(): Promise<void>;
}

const MAX_INMEM_ENTRIES = 10_000;

class InMemoryCoordinationAdapter implements CoordinationAdapter {
  private nonces = new Map<string, number>();
  private counters = new Map<string, { count: number; expiresAt: number }>();
  private subs = new Map<string, Set<(payload: any) => void>>();

  async consumeNonce(key: string, ttlMs: number): Promise<boolean> {
    const now = Date.now();
    if (this.nonces.size > MAX_INMEM_ENTRIES) {
      for (const [k, exp] of this.nonces) {
        if (exp <= now) this.nonces.delete(k);
      }
    }
    const existing = this.nonces.get(key);
    if (existing && existing > now) return false;
    this.nonces.set(key, now + ttlMs);
    return true;
  }

  async incrementWindow(key: string, windowMs: number): Promise<number> {
    const now = Date.now();
    if (this.counters.size > MAX_INMEM_ENTRIES) {
      for (const [k, entry] of this.counters) {
        if (entry.expiresAt <= now) this.counters.delete(k);
      }
    }
    const existing = this.counters.get(key);
    if (!existing || existing.expiresAt <= now) {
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
      } catch {
        // Isolate subscriber failures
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

class MinimalRedisConnection {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private pending: { resolve: (v: any) => void; reject: (e: Error) => void }[] = [];
  private connectPromise: Promise<void> | null = null;
  private closed = false;
  private onPush?: (msg: any[]) => void;

  constructor(private readonly urlStr: string, onPush?: (msg: any[]) => void) {
    this.onPush = onPush;
  }

  private async ensureConnected(): Promise<void> {
    if (this.closed) throw new Error('Redis connection closed');
    if (this.socket && !this.socket.destroyed) return;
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

      const failAll = (err: Error) => {
        while (this.pending.length > 0) {
          this.pending.shift()?.reject(err);
        }
      };

      sock.once('error', (err) => {
        this.connectPromise = null;
        failAll(err);
        reject(err);
      });

      sock.on('close', () => {
        this.connectPromise = null;
        this.socket = null;
        failAll(new Error('Redis socket closed'));
      });

      sock.on('data', (chunk: Buffer) => {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        while (this.buffer.length > 0) {
          const res = tryParseResp(this.buffer, 0);
          if (!res) break;
          this.buffer = this.buffer.subarray(res.nextOffset);
          if (
            this.onPush &&
            Array.isArray(res.value) &&
            (res.value[0] === 'message' || res.value[0] === 'subscribe') &&
            this.pending.length === 0
          ) {
            if (res.value[0] === 'message') {
              this.onPush(res.value);
            }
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
          this.connectPromise = null;
          resolve();
        } catch (err: any) {
          this.connectPromise = null;
          reject(err instanceof Error ? err : new Error('Redis auth failed'));
        }
      });
    });

    return this.connectPromise;
  }

  private rawSend(args: (string | number)[]): Promise<any> {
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
    if (this.socket && !this.socket.destroyed) {
      this.socket.write(encodeRespCommand(['SUBSCRIBE', channel]));
    }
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

  constructor(redisUrl: string) {
    this.cmdClient = new MinimalRedisConnection(redisUrl);
    this.subClient = new MinimalRedisConnection(redisUrl, (msg) => {
      const channel = msg[1];
      const raw = msg[2];
      const listeners = this.subs.get(channel);
      if (!listeners) return;
      let parsed: unknown = raw;
      try {
        parsed = JSON.parse(raw);
      } catch {
        // keep string
      }
      for (const fn of listeners) {
        try {
          fn(parsed);
        } catch {
          // Isolate handler error
        }
      }
    });
  }

  async consumeNonce(key: string, ttlMs: number): Promise<boolean> {
    try {
      const res = await this.cmdClient.command(['SET', `nonce:${key}`, '1', 'PX', Math.max(1000, ttlMs), 'NX']);
      return res === 'OK';
    } catch {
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
    } catch {
      return this.fallback.incrementWindow(key, windowMs);
    }
  }

  async publish(channel: string, payload: unknown): Promise<void> {
    try {
      await this.cmdClient.command(['PUBLISH', channel, JSON.stringify(payload)]);
    } catch {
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
      void this.subClient.subscribeChannel(channel).catch(() => {});
    }
    const unsubFallback = this.fallback.subscribe(channel, handler);
    return () => {
      unsubFallback();
      set?.delete(handler);
      if (set && set.size === 0) this.subs.delete(channel);
    };
  }

  async close(): Promise<void> {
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
    void activeAdapter.close().catch(() => {});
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
