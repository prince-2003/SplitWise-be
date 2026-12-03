import { Person } from '@/models/user';
import { computeKid, sha256Hex, validatePublicKeyJwk, verifyEcdsaSignature } from '@/utils/crypto';
import { AppError, BadRequestError } from '@/utils/errors';

export const MAX_DEVICES = 5;

export interface StoredDeviceKey {
  kid: string;
  jwk: Record<string, any>;
  label: string;
  addedAt: Date | string;
  trustedForAccount?: boolean;
}

export function parsePublicKeyJwk(publicKeyJwk: Record<string, any>) {
  try {
    return validatePublicKeyJwk(publicKeyJwk);
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new BadRequestError(
      err instanceof Error ? err.message : 'Invalid ECDSA P-256 publicKeyJwk.'
    );
  }
}

export function getAllKidsForJwk(jwk: Record<string, any>, storedKid?: string): string[] {
  const kids = new Set<string>();
  if (storedKid) kids.add(storedKid);
  if (jwk?.x && jwk?.y) {
    kids.add(computeKid(jwk));
    kids.add(sha256Hex(`${jwk.x}.${jwk.y}`).slice(0, 16));
  }
  return Array.from(kids);
}

export function matchesKid(kid: string, jwk: Record<string, any>, storedKid?: string): boolean {
  return getAllKidsForJwk(jwk, storedKid).includes(kid);
}

export function findMatchingKeyEntry(
  entries: any[],
  canonical: string,
  signature: string
): any | undefined {
  return entries.find((entry: any) => {
    const k = entry && entry.jwk ? entry.jwk : entry;
    return k && verifyEcdsaSignature(k, canonical, signature);
  });
}

export function extractKidInfo(entry: any): { canonicalKid?: string; legacyKid?: string } {
  const matchedKey = entry && entry.jwk ? entry.jwk : entry;
  const canonicalKid =
    matchedKey?.x && matchedKey?.y ? computeKid(matchedKey) : entry?.kid || undefined;
  const legacyKid = entry?.kid && entry.kid !== canonicalKid ? entry.kid : undefined;
  return { canonicalKid, legacyKid };
}

/**
 * Adds or updates an account-trusted key in `Person.publicKeys[]` (deduplicated by `kid`, max 5).
 */
export async function upsertPersonPublicKey(
  personId: string,
  entry: { kid: string; jwk: Record<string, any>; label: string; addedAt: Date | string }
): Promise<void> {
  const person = await Person.findById(personId).select('publicKeys').lean();
  if (!person) return;

  const keys = Array.isArray(person.publicKeys) ? [...person.publicKeys] : [];
  const idx = keys.findIndex((k: any) => k?.kid === entry.kid);
  if (idx >= 0) {
    keys[idx] = { ...keys[idx], ...entry };
  } else {
    keys.push(entry);
    while (keys.length > MAX_DEVICES) {
      keys.shift();
    }
  }

  await Person.updateOne({ _id: personId }, { $set: { publicKeys: keys } });
}

/**
 * Removes a device key matching `kid` from `Person.publicKeys[]`.
 * Returns the removed JWK if one matched, otherwise `null`.
 */
export async function removePersonPublicKey(
  personId: string,
  kid: string
): Promise<Record<string, any> | null> {
  const person = await Person.findById(personId).select('publicKeys').lean();
  if (!person || !Array.isArray(person.publicKeys) || person.publicKeys.length === 0) {
    return null;
  }

  let removedJwk: Record<string, any> | null = null;
  const filtered = person.publicKeys.filter((e: any) => {
    const jwk = e?.jwk || e;
    const matched = matchesKid(kid, jwk, e?.kid);
    if (matched && !removedJwk && jwk?.x && jwk?.y) {
      removedJwk = jwk;
    }
    return !matched;
  });

  if (filtered.length !== person.publicKeys.length) {
    await Person.updateOne({ _id: personId }, { $set: { publicKeys: filtered } });
  }

  return removedJwk;
}
