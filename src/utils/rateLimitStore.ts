import type { ClientRateLimitInfo, Options, Store } from 'express-rate-limit';
import { getCoordinationAdapter } from '@/utils/coordination';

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

export function createCoordinationRateLimitStore(prefix: string): Store {
  return new CoordinationRateLimitStore(prefix);
}
