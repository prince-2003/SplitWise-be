import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from 'crypto';
import { getRecoveryCodePepper } from '@/services/recoveryCodes';
import { logger, serializeError } from '@/utils/logger';
import type { JsonWebKey } from 'crypto';
import { ipKeyGenerator } from 'express-rate-limit';

/** Constant-time UTF-8 string comparison. */
export function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/** Generates a cryptographically secure 256-bit hex token (used for one-time claimToken). */
export function generateToken(): string {
  return randomBytes(32).toString('hex');
}

/** Computes SHA-256 hex digest of a buffer or string. */
export function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Peppered HMAC-SHA256 of a client IP (privacy-preserving logs and rate-limit keys; IPv4 space is too small for a plain hash). */
export function hashIp(ip: string | undefined): string {
  if (!ip) return 'unknown';
  return createHmac('sha256', getRecoveryCodePepper()).update(`splitr:ip:v1:${ipKeyGenerator(ip, 64)}`).digest('hex');
}

/** A public key as stored or received; only x/y identify it. */
export type Jwk = { kty?: string; crv?: string; x?: string; y?: string; [extra: string]: unknown };

/** Computes canonical 16-char hex kid for an ECDSA P-256 JWK. */
export function computeKid(jwk: Jwk): string {
  return sha256Hex(`${jwk.x}:${jwk.y}`).slice(0, 16);
}

/** Validates an ECDSA P-256 public key JWK and returns a sanitized JWK + canonical kid. */
export function validatePublicKeyJwk(publicKeyJwk: Jwk) {
  if (
    !publicKeyJwk ||
    publicKeyJwk.kty !== 'EC' ||
    publicKeyJwk.crv !== 'P-256' ||
    typeof publicKeyJwk.x !== 'string' ||
    typeof publicKeyJwk.y !== 'string' ||
    !publicKeyJwk.x ||
    !publicKeyJwk.y
  ) {
    throw new Error('Invalid ECDSA P-256 publicKeyJwk.');
  }
  const safeJwk = {
    kty: publicKeyJwk.kty,
    crv: publicKeyJwk.crv,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
    ext: true,
  };
  try {
    createPublicKey({ key: safeJwk as JsonWebKey, format: 'jwk' });
  } catch (err) {
    logger.debug('crypto.invalid_jwk_curve', { error: serializeError(err) });
    throw new Error('Invalid ECDSA P-256 curve point.');
  }
  return { safeJwk, kid: computeKid(safeJwk) };
}

/**
 * Verifies a WebCrypto ECDSA P-256 (SHA-256, IEEE P1363) signature
 * against a stored JWK public key.
 */
export function verifyEcdsaSignature(
  publicKeyJwk: Jwk,
  canonicalMessage: string,
  signatureBase64: string
): boolean {
  try {
    const keyObj = createPublicKey({ key: publicKeyJwk as JsonWebKey, format: 'jwk' });
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    return verify(
      'sha256',
      Buffer.from(canonicalMessage, 'utf8'),
      { key: keyObj, dsaEncoding: 'ieee-p1363' },
      sigBuf
    );
  } catch (err) {
    logger.debug('crypto.signature_verify_exception', { error: serializeError(err) });
    return false;
  }
}
