import { createHash, createPublicKey, randomBytes, verify } from 'crypto';

/** Generates a cryptographically secure 256-bit hex token (used for one-time claimToken). */
export function generateToken(): string {
  return randomBytes(32).toString('hex');
}

/** Computes SHA-256 hex digest of a buffer or string. */
export function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Verifies a WebCrypto ECDSA P-256 (SHA-256, IEEE P1363) signature
 * against a stored JWK public key.
 */
export function verifyEcdsaSignature(
  publicKeyJwk: Record<string, any>,
  canonicalMessage: string,
  signatureBase64: string
): boolean {
  try {
    const keyObj = createPublicKey({ key: publicKeyJwk as any, format: 'jwk' });
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    return verify(
      'sha256',
      Buffer.from(canonicalMessage, 'utf8'),
      { key: keyObj, dsaEncoding: 'ieee-p1363' },
      sigBuf
    );
  } catch {
    return false;
  }
}
