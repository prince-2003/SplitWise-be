/**
 * Wire-level request signing rules shared by the API and the web client.
 * Pure data and string builders only: hashing is injected by the caller.
 */

export const HEADER_PERSON_ID = 'x-person-id';
export const HEADER_NONCE = 'x-nonce';
export const HEADER_TIMESTAMP = 'x-timestamp';
export const HEADER_SIGNATURE = 'x-signature';
/** Lookup hint only: canonical kid of the signing key. NOT part of the signed canonical string. */
export const HEADER_KEY_ID = 'x-key-id';

/** Accepted clock skew / replay window for signed requests (milliseconds). */
export const TIMESTAMP_WINDOW_MS = 5 * 60 * 1000;

export interface CanonicalRequestParts {
  method: string;
  /** Request path plus raw query string (e.g. `/groups/x?y=1`), already normalized. */
  apiPath: string;
  timestamp: string;
  nonce: string;
  /** Lowercase hex SHA-256 of the exact raw request body ('' body is hashed too). */
  bodyHash: string;
}

/** `${METHOD}:${apiPath+rawQuery}:${timestamp}:${nonce}:${sha256Hex(body)}` */
export function buildCanonicalRequest(p: CanonicalRequestParts): string {
  return `${p.method.toUpperCase()}:${p.apiPath}:${p.timestamp}:${p.nonce}:${p.bodyHash}`;
}

/** Strips trailing slashes from the path (keeping the raw query untouched). */
export function normalizeSignedPath(originalUrl: string): string {
  const qIdx = originalUrl.indexOf('?');
  const rawPath = qIdx >= 0 ? originalUrl.slice(0, qIdx) : originalUrl;
  const rawQuery = qIdx >= 0 ? originalUrl.slice(qIdx) : '';
  const normalizedPath = rawPath.replace(/\/+$/, '') || '/';
  return `${normalizedPath}${rawQuery}`;
}
