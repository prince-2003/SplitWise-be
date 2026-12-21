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

let activeAdapter: CoordinationAdapter | null = null;

export function getCoordinationAdapter(): CoordinationAdapter {
  if (!activeAdapter) {
    if (process.env.REDIS_URL?.trim()) {
      coordLogger.warn('coordination.redis_url_ignored', {
        message: 'REDIS_URL is ignored: coordination is in-memory only (single instance).',
      });
    }
    activeAdapter = new InMemoryCoordinationAdapter();
  }
  return activeAdapter;
}

export async function resetCoordinationAdapter(): Promise<void> {
  if (activeAdapter) {
    await activeAdapter.close();
    activeAdapter = null;
  }
}

export async function closeCoordinationAdapter(): Promise<void> {
  await resetCoordinationAdapter();
}
