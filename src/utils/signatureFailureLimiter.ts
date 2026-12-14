/**
 * Failed-signature limiter shared by HTTP and WebSocket device auth, keyed by personId + client IP.
 *
 * After MAX_SIGNATURE_FAILURES failed verifications for one (personId, IP) pair inside a fixed
 * window, further attempts from that pair are rejected BEFORE any signature verification (and
 * before any key lookup) until the window expires. In-memory and bounded: this service runs as a
 * single instance, and a lost counter on restart only means a fresh window.
 *
 * Why the IP is part of the key: x-person-id is not secret (every co-member knows it), so a
 * person-only key would let anyone keep a victim locked out indefinitely. With the IP in the key,
 * an attacker only locks out their own IP. CPU is still bounded because each request does at
 * most one ECDSA verify with a key id (MAX_LEGACY_VERIFY_CANDIDATES without one), and the
 * per-IP HTTP/WS rate limits cap request volume.
 */
export const MAX_SIGNATURE_FAILURES = 10;
export const SIGNATURE_FAILURE_WINDOW_MS = 60_000;
const MAX_TRACKED_PEOPLE = 10_000;

interface FailureWindow {
  count: number;
  resetAt: number;
}

const failures = new Map<string, FailureWindow>();

function limiterKey(personId: string, ip?: string): string {
  return `${personId}|${ip ?? ''}`;
}

function evictIfFull(now: number): void {
  if (failures.size < MAX_TRACKED_PEOPLE) return;
  for (const [key, w] of failures) {
    if (w.resetAt <= now) failures.delete(key);
  }
  // Still full: drop the oldest insertions (Map preserves insertion order).
  while (failures.size >= MAX_TRACKED_PEOPLE) {
    const oldest = failures.keys().next().value;
    if (oldest === undefined) break;
    failures.delete(oldest);
  }
}

/** Returns the remaining block time in ms (> 0 means blocked), or 0 when attempts are allowed. */
export function signatureBlockRemainingMs(personId: string, ip?: string): number {
  const key = limiterKey(personId, ip);
  const w = failures.get(key);
  if (!w) return 0;
  const now = Date.now();
  if (w.resetAt <= now) {
    failures.delete(key);
    return 0;
  }
  return w.count >= MAX_SIGNATURE_FAILURES ? w.resetAt - now : 0;
}

/** Records one failed signature verification (or unknown key id) for the person from this IP. */
export function recordSignatureFailure(personId: string, ip?: string): void {
  const key = limiterKey(personId, ip);
  const now = Date.now();
  const w = failures.get(key);
  if (!w || w.resetAt <= now) {
    failures.delete(key);
    evictIfFull(now);
    failures.set(key, { count: 1, resetAt: now + SIGNATURE_FAILURE_WINDOW_MS });
    return;
  }
  w.count += 1;
}

/** Test helper. */
export function resetSignatureFailures(): void {
  failures.clear();
}
