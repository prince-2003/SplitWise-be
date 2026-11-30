import { createHash, randomBytes, timingSafeEqual } from 'crypto';

/** Generates a cryptographically secure 256-bit hex token. */
export function generateToken(): string {
  return randomBytes(32).toString('hex');
}

/** Hashes a token using SHA-256 so plaintext private tokens are never stored in DB. */
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/** Constant-time hash comparison to prevent timing attacks. */
export function safeEqualHash(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}
