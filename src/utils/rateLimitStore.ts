import { ipKeyGenerator } from 'express-rate-limit';
import { getCoordinationAdapter } from '@/utils/coordination';
import { hashIp, sha256Hex } from '@/utils/crypto';
import type { ClientRateLimitInfo, Options, Store } from 'express-rate-limit';

/**
 * Lightweight express-rate-limit Store backed by CoordinationAdapter.incrementWindow().
 * Uses Redis when REDIS_URL is configured and falls back to bounded in-memory counters.
 */
export class CoordinationRateLimitStore implements Store {
  readonly prefix: string;
  readonly localKeys = false;
  private windowMs = 15 * 60 * 1000;

  constructor(prefix: string) {
    this.prefix = prefix;
  }

  init(options: Options): void {
    this.windowMs = options.windowMs;
  }

  async increment(key: string): Promise<ClientRateLimitInfo> {
    const totalHits = await getCoordinationAdapter().incrementWindow(
      `${this.prefix}:${key}`,
      this.windowMs
    );
    return {
      totalHits,
      resetTime: new Date(Date.now() + this.windowMs),
    };
  }

  async decrement(_key: string): Promise<void> {
    // CoordinationAdapter tracks rolling/fixed window counts without decrement support.
  }

  async resetKey(_key: string): Promise<void> {
    // Window keys expire automatically via TTL.
  }
}

/** Across every network, so high that one stranger cannot use it up for the owner of an address. */
export const MAX_PER_EMAIL = 100;

/**
 * True when `email` got more than `perIp` tries from this network, or more than MAX_PER_EMAIL in all.
 * Decide it before any account lookup, so known and unknown addresses are refused alike.
 */
export async function overEmailLimit(
  scope: string,
  email: string,
  ip: string | undefined,
  perIp: number,
  windowMs: number
): Promise<boolean> {
  const key = `${scope}:${sha256Hex(email.trim().toLowerCase())}`;
  const adapter = getCoordinationAdapter();
  // One IPv6 customer owns a whole subnet, so count that as one address.
  const network = hashIp(ip && ipKeyGenerator(ip));
  if ((await adapter.incrementWindow(`${key}:${network}`, windowMs)) > perIp) return true;
  return (await adapter.incrementWindow(key, windowMs)) > MAX_PER_EMAIL;
}

export function createCoordinationRateLimitStore(prefix: string): Store {
  return new CoordinationRateLimitStore(prefix);
}
