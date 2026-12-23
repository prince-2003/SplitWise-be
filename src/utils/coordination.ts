import net from 'net';
import tls from 'tls';
import { logger, serializeError } from '@/utils/logger';

const coordLogger = logger.child({ component: 'coordination' });

export interface CoordinationAdapter {
  consumeNonce(key: string, ttlMs: number): Promise<boolean>;
  incrementWindow(key: string, windowMs: number): Promise<number>;
  publish(channel: string, payload: unknown): Promise<void>;
  subscribe(channel: string, handler: (payload: unknown) => void): () => void;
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
  private subs = new Map<string, Set<(payload: unknown) => void>>();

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

  subscribe(channel: string, handler: (payload: unknown) => void): () => void {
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

/** A decoded RESP reply. */
export type RespValue = string | number | null | Error | RespValue[];

interface RespParseResult {
  value: RespValue;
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
    const items: RespValue[] = [];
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

export const DEFAULT_REDIS_COMMAND_TIMEOUT_MS = 2000;

/** `REDIS_COMMAND_TIMEOUT_MS` (default 2000, clamped to 50..60000). Also bounds connect+AUTH. */
export function getRedisCommandTimeoutMs(): number {
  const raw = Number(process.env.REDIS_COMMAND_TIMEOUT_MS);
  if (!Number.isFinite(raw) || raw <= 0) return DEFAULT_REDIS_COMMAND_TIMEOUT_MS;
  return Math.min(60_000, Math.max(50, Math.floor(raw)));
}

interface PendingReply {
  resolve: (v: RespValue) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout | null;
}

export class MinimalRedisConnection {
  private socket: net.Socket | tls.TLSSocket | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private pending: PendingReply[] = [];
  private connectPromise: Promise<void> | null = null;
  private closed = false;
  private onPush?: (msg: RespValue[]) => void;
  private onConnect?: () => Promise<void> | void;
  private onClose?: () => void;
  private readonly commandTimeoutMs: number;

  constructor(
    private readonly urlStr: string,
    onPush?: (msg: RespValue[]) => void,
    onConnect?: () => Promise<void> | void,
    onClose?: () => void,
    options: { commandTimeoutMs?: number } = {}
  ) {
    this.onPush = onPush;
    this.onConnect = onConnect;
    this.onClose = onClose;
    this.commandTimeoutMs = options.commandTimeoutMs ?? getRedisCommandTimeoutMs();
  }

  isConnected(): boolean {
    return Boolean(this.socket && !this.socket.destroyed && !this.connectPromise);
  }

  async connect(): Promise<void> {
    return this.ensureConnected();
  }

  /**
   * Tears down `sock` if it is still the active socket: rejects every in-flight waiter (so a
   * late reply can never be matched to the wrong command), destroys the socket and notifies
   * onClose. The next command transparently reconnects. No-op for stale sockets.
   */
  private failConnection(sock: net.Socket | tls.TLSSocket, err: Error): void {
    if (this.socket !== sock) return;
    this.socket = null;
    this.connectPromise = null;
    this.buffer = Buffer.alloc(0);
    const waiters = this.pending;
    this.pending = [];
    for (const w of waiters) {
      if (w.timer) clearTimeout(w.timer);
      w.reject(err);
    }
    sock.destroy();
    this.onClose?.();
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

      const fail = (err: Error) => {
        clearTimeout(connectTimer);
        if (!settled) {
          settled = true;
          reject(err);
        }
        this.failConnection(sock, err);
      };

      // Bounds TCP/TLS handshake + AUTH + onConnect so a black-holed Redis cannot hang callers.
      const connectTimer = setTimeout(
        () => fail(new Error('Redis connect timed out')),
        this.commandTimeoutMs * 2
      );
      connectTimer.unref?.();

      sock.on('error', (err) => fail(err));
      sock.on('close', () => fail(new Error('Redis socket closed')));

      sock.on('data', (chunk: Buffer) => {
        if (this.socket !== sock) return;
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
            if (waiter.timer) clearTimeout(waiter.timer);
            if (res.value instanceof Error) waiter.reject(res.value);
            else waiter.resolve(res.value);
          }
        }
      });

      sock.once(isTls ? 'secureConnect' : 'connect', async () => {
        try {
          if (password) {
            await this.rawSend(username ? ['AUTH', username, password] : ['AUTH', password]);
          }
          if (this.onConnect) {
            await this.onConnect();
          }
          if (this.socket !== sock) throw new Error('Redis socket closed');
          clearTimeout(connectTimer);
          this.connectPromise = null;
          settled = true;
          resolve();
        } catch (err) {
          coordLogger.error('coordination.redis.connect_failed', {
            error: serializeError(err),
          });
          // Never leave a half-initialised (e.g. unauthenticated) socket in service.
          fail(err instanceof Error ? err : new Error('Redis connect failed'));
        }
      });
    });

    return this.connectPromise;
  }

  rawSend(args: (string | number)[]): Promise<RespValue> {
    return this.rawSendMany([args])[0];
  }

  /**
   * Writes several commands in one synchronous write (so no other caller's command can be
   * interleaved, e.g. inside MULTI/EXEC) and returns one promise per reply. Each reply is
   * bounded by the command timeout; on timeout the whole connection is torn down.
   */
  rawSendMany(commands: (string | number)[][]): Promise<RespValue>[] {
    const sock = this.socket;
    if (!sock || sock.destroyed) {
      return commands.map(() => Promise.reject(new Error('Redis socket not connected')));
    }
    const promises = commands.map(
      () =>
        new Promise<RespValue>((resolve, reject) => {
          const waiter: PendingReply = { resolve, reject, timer: null };
          waiter.timer = setTimeout(() => {
            waiter.timer = null;
            this.failConnection(
              sock,
              new Error(`Redis command timed out after ${this.commandTimeoutMs}ms`)
            );
          }, this.commandTimeoutMs);
          waiter.timer.unref?.();
          this.pending.push(waiter);
        })
    );
    sock.write(Buffer.concat(commands.map((c) => encodeRespCommand(c))));
    return promises;
  }

  async command(args: (string | number)[]): Promise<RespValue> {
    await this.ensureConnected();
    return this.rawSend(args);
  }

  async subscribeChannel(channel: string): Promise<void> {
    await this.ensureConnected();
    await this.rawSend(['SUBSCRIBE', channel]);
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.socket) this.failConnection(this.socket, new Error('Redis connection closed'));
  }
}

/** Atomic fixed-window counter: INCR, and set the TTL whenever the key has none. */
export const INCR_WINDOW_LUA =
  "local c = redis.call('INCR', KEYS[1]) " +
  "if c == 1 or redis.call('PTTL', KEYS[1]) < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end " +
  'return c';

const WARN_THROTTLE_MS = 10_000;
const lastWarnAt = new Map<string, { at: number; suppressed: number }>();

/** Logs a Redis degradation warning at most once per WARN_THROTTLE_MS per event name. */
function warnThrottled(event: string, err: unknown, extra: Record<string, unknown> = {}): void {
  const now = Date.now();
  const entry = lastWarnAt.get(event);
  if (entry && now - entry.at < WARN_THROTTLE_MS) {
    entry.suppressed += 1;
    return;
  }
  lastWarnAt.set(event, { at: now, suppressed: 0 });
  coordLogger.warn(event, {
    ...extra,
    suppressedSinceLastLog: entry?.suppressed ?? 0,
    error: serializeError(err),
  });
}

class RedisCoordinationAdapter implements CoordinationAdapter {
  private fallback = new InMemoryCoordinationAdapter();
  private cmdClient: MinimalRedisConnection;
  private subClient: MinimalRedisConnection;
  private subs = new Map<string, Set<(payload: unknown) => void>>();
  private activeSocketSubs = new Set<string>();
  private reconnectTimer: NodeJS.Timeout | null = null;
  private closed = false;

  constructor(redisUrl: string) {
    this.cmdClient = new MinimalRedisConnection(redisUrl);
    this.subClient = new MinimalRedisConnection(
      redisUrl,
      (msg) => {
        // A pub/sub push is [kind, channel, payload], all bulk strings.
        const channel = msg[1] as string;
        const raw = msg[2] as string;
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
              warnThrottled('coordination.redis.reconnect_failed', err);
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

  /**
   * Every nonce is recorded in this instance's memory first, so replays against this instance
   * are always caught. Redis adds protection across restarts/instances. If Redis is down we
   * fall back to the memory result instead of rejecting every signed request (single instance
   * on Render: an outage would otherwise take the whole app down).
   * shortcut: with several instances a Redis outage lets one nonce be replayed once per other
   * instance; fail closed here if the backend is ever scaled out.
   */
  async consumeNonce(key: string, ttlMs: number): Promise<boolean> {
    if (!(await this.fallback.consumeNonce(key, ttlMs))) return false;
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
      warnThrottled('coordination.redis.consume_nonce_fallback', err);
      return true; // memory already accepted it as unused on this instance
    }
  }

  /**
   * Fixed-window counter. INCR + PEXPIRE run inside one Lua script, so they are atomic: a
   * crash/timeout can never leave a counter without a TTL (which would lock an IP/email out
   * forever). The `PTTL < 0` branch also self-heals keys left TTL-less by older versions.
   * EVAL is available on every Redis >= 2.6 (incl. 6.x/7.x); unlike `PEXPIRE ... NX` it does
   * not require Redis 7, and unlike MULTI it needs one round-trip and no transaction state.
   * Fails OPEN to per-instance memory counters (availability over strictness).
   */
  async incrementWindow(key: string, windowMs: number): Promise<number> {
    try {
      const res = await this.cmdClient.command([
        'EVAL',
        INCR_WINDOW_LUA,
        1,
        `rl:${key}`,
        Math.max(1000, windowMs),
      ]);
      const count = Number(res);
      if (!Number.isFinite(count)) throw new Error('Unexpected INCR window reply');
      return count;
    } catch (err) {
      warnThrottled('coordination.redis.increment_window_fallback', err);
      return this.fallback.incrementWindow(key, windowMs);
    }
  }

  async publish(channel: string, payload: unknown): Promise<void> {
    try {
      await this.cmdClient.command(['PUBLISH', channel, JSON.stringify(payload)]);
    } catch (err) {
      warnThrottled('coordination.redis.publish_fallback', err, { channel });
      await this.fallback.publish(channel, payload);
      return;
    }
    // Redis cannot echo back while our subscriber is down, so hand it to local sockets directly.
    if (!this.activeSocketSubs.has(channel)) await this.fallback.publish(channel, payload);
  }

  subscribe(channel: string, handler: (payload: unknown) => void): () => void {
    let set = this.subs.get(channel);
    const isNewChannel = !set;
    if (!set) {
      set = new Set();
      this.subs.set(channel, set);
    }
    set.add(handler);
    if (isNewChannel) {
      void this.ensureSubChannel(channel).catch((err) => {
        warnThrottled('coordination.redis.subscribe_failed', err, { channel });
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

  ping(): Promise<unknown> {
    return this.cmdClient.command(['PING']);
  }
}

/** Startup check so the logs say whether Redis is actually in use (host only, never the password). */
export async function logCoordinationStatus(): Promise<void> {
  const adapter = getCoordinationAdapter();
  if (!(adapter instanceof RedisCoordinationAdapter)) {
    coordLogger.info('coordination.in_memory', { reason: 'REDIS_URL not set' });
    return;
  }
  let host = 'unknown';
  try {
    host = new URL(activeUrl ?? '').host;
  } catch {
    /* keep "unknown" */
  }
  try {
    await adapter.ping();
    coordLogger.info('coordination.redis.connected', { host });
  } catch (err) {
    coordLogger.warn('coordination.redis.unavailable_using_memory', { host, error: serializeError(err) });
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
