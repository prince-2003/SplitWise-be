import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Person } from '@/models/user';
import { computeKid, Jwk, sha256Hex, validatePublicKeyJwk, verifyEcdsaSignature } from '@/utils/crypto';
import { AppError, BadRequestError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { notifyDeviceRevoked } from '@/ws/deviceAuthWs';

const deviceKeyLogger = logger.child({ component: 'deviceKeys' });
const REVOCATION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export const MAX_DEVICES = 5;

/** An entry of `publicKeys[]`: usually `{ kid, jwk, ... }`; very old rows hold the bare JWK. */
export type KeyEntry = Jwk & {
  kid?: string;
  jwk?: Jwk | null;
  label?: string;
  addedAt?: Date | string;
  trustedForAccount?: boolean;
};

/** The `bulkWrite` operation that replaces the keys on one Balance. */
export type BalanceKeyOp = {
  updateOne: {
    filter: Record<string, unknown>;
    update: { $set: Record<string, unknown> & { publicKeys: KeyEntry[] }; $setOnInsert?: Record<string, number> };
    upsert?: boolean;
  };
};

export interface StoredDeviceKey {
  kid: string;
  jwk: Jwk;
  label: string;
  addedAt: Date | string;
  trustedForAccount?: boolean;
}

export interface DeviceRevocationTarget {
  kid: string;
  jwk?: Jwk | null;
  removeFromPerson?: boolean;
  reason?: string;
}

export function parsePublicKeyJwk(publicKeyJwk: Jwk) {
  try {
    return validatePublicKeyJwk(publicKeyJwk);
  } catch (err) {
    deviceKeyLogger.warn('device_key.invalid_jwk', {
      error: serializeError(err),
    });
    if (err instanceof AppError) throw err;
    throw new BadRequestError(
      err instanceof Error ? err.message : 'Invalid ECDSA P-256 publicKeyJwk.'
    );
  }
}

export function getAllKidsForJwk(jwk: Jwk, storedKid?: string): string[] {
  const kids = new Set<string>();
  if (storedKid) kids.add(storedKid);
  if (jwk?.x && jwk?.y) {
    kids.add(computeKid(jwk));
    kids.add(sha256Hex(`${jwk.x}.${jwk.y}`).slice(0, 16));
  }
  return Array.from(kids);
}

export function matchesKid(kid: string, jwk: Jwk, storedKid?: string): boolean {
  return getAllKidsForJwk(jwk, storedKid).includes(kid);
}

/** Canonical kid format: 16 lowercase hex chars (`computeKid`). */
export const KEY_ID_PATTERN = /^[0-9a-f]{16}$/;

export function isValidKeyId(kid: unknown): kid is string {
  return typeof kid === 'string' && KEY_ID_PATTERN.test(kid);
}

/**
 * Max signature verifications per request for legacy clients that send no `x-key-id`.
 * TODO: remove once all clients send `x-key-id` / WS `kid`; the header will become mandatory.
 */
export const MAX_LEGACY_VERIFY_CANDIDATES = 8;

/** Max balances scanned (in memory, hash-only) when no balance stores the requested kid verbatim. */
const LEGACY_KID_BALANCE_SCAN_LIMIT = 50;

/**
 * Verifies one request signature against candidate key entries with a hard bound on ECDSA work.
 * - With a `kid`: only entries matching that kid are verified (normally exactly one).
 * - Without a `kid` (legacy client): at most MAX_LEGACY_VERIFY_CANDIDATES keys are verified.
 * Identical public keys (the same device key is usually stored in every group's Balance) are
 * verified once per request, across every `find()` call on the same verifier.
 */
export class DeviceKeyVerifier {
  private readonly tried = new Set<string>();
  private legacyBudget = MAX_LEGACY_VERIFY_CANDIDATES;
  /** Number of ECDSA verifications performed so far. */
  verifications = 0;

  constructor(
    private readonly canonical: string,
    private readonly signature: string,
    readonly kid?: string
  ) {}

  /** True when at least one key has already been verified (and failed) for this request. */
  get hasTriedKeys(): boolean {
    return this.verifications > 0;
  }

  find<T extends KeyEntry>(entries: T[]): T | undefined {
    for (const entry of entries) {
      const k = entry && entry.jwk ? entry.jwk : entry;
      if (!k) continue;
      if (this.kid) {
        if (!matchesKid(this.kid, k, entry?.kid)) continue;
      }
      if (k.x && k.y) {
        const id = `${k.x}:${k.y}`;
        if (this.tried.has(id)) continue;
        this.tried.add(id);
      }
      if (!this.kid) {
        if (this.legacyBudget <= 0) return undefined;
        this.legacyBudget -= 1;
      }
      this.verifications += 1;
      if (verifyEcdsaSignature(k, this.canonical, this.signature)) return entry;
    }
    return undefined;
  }
}

function sortByAddedAtDesc(entries: KeyEntry[]): KeyEntry[] {
  const ts = (e: KeyEntry) => {
    const t = new Date(e?.addedAt ?? 0).getTime();
    return Number.isFinite(t) ? t : 0;
  };
  return entries
    .map((e, i) => ({ e, i, t: ts(e) }))
    .sort((a, b) => b.t - a.t || a.i - b.i)
    .map((x) => x.e);
}

/**
 * Loads the account-trusted (`trustedForAccount !== false`) key entries from the person's
 * Balances across groups they are a member of.
 *
 * With a `kid` we only load balances that store that kid (`publicKeys.kid`), so an account in
 * ~1000 groups never loads/iterates every Balance. Stored kids are canonical for all keys
 * registered through `validatePublicKeyJwk`; only very old entries may carry a legacy-form
 * `kid`, so when the exact-kid query matches nothing we do ONE bounded fallback scan
 * (newest LEGACY_KID_BALANCE_SCAN_LIMIT balances, hash comparison only, no ECDSA) that
 * recognises legacy-form kids via `matchesKid`.
 *
 * Without a `kid` (legacy client) all trusted entries are returned, most recently added
 * first; the verifier caps how many are actually verified.
 */
export async function loadTrustedBalanceKeyEntries(
  personId: string,
  kid?: string
): Promise<KeyEntry[]> {
  const groups = await Group.find({ members: personId }).select('_id').lean();
  const groupIds = groups.map((g) => g._id);
  if (groupIds.length === 0) return [];

  const collect = (balances: Array<{ publicKeys?: KeyEntry[] }>): KeyEntry[] => {
    const out: KeyEntry[] = [];
    for (const b of balances) {
      if (!Array.isArray(b?.publicKeys)) continue;
      for (const entry of b.publicKeys) {
        if (!entry || entry.trustedForAccount === false) continue;
        if (kid && !matchesKid(kid, entry.jwk ?? entry, entry.kid)) continue;
        out.push(entry);
      }
    }
    return out;
  };

  if (!kid) {
    const all = await Balance.find({ person: personId, group: { $in: groupIds } })
      .select('publicKeys')
      .lean();
    return sortByAddedAtDesc(collect(all));
  }

  const exact = collect(
    await Balance.find({ person: personId, group: { $in: groupIds }, 'publicKeys.kid': kid })
      .select('publicKeys')
      .lean()
  );
  if (exact.length > 0) return exact;

  return collect(
    await Balance.find({ person: personId, group: { $in: groupIds } })
      .select('publicKeys')
      .sort({ _id: -1 })
      .limit(LEGACY_KID_BALANCE_SCAN_LIMIT)
      .lean()
  );
}

/** True when any membership of this person holds the key, account-trusted or not. */
export async function isKeyOnAnyBalance(personId: string, kid: string): Promise<boolean> {
  const balances = await Balance.find({ person: personId }).select('publicKeys').lean();
  return balances.some((b) =>
    ((b.publicKeys ?? []) as KeyEntry[]).some((e) => matchesKid(kid, e.jwk ?? e, e.kid))
  );
}

export function extractKidInfo(entry: KeyEntry | null | undefined): { canonicalKid?: string; legacyKid?: string } {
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
  entry: { kid: string; jwk: Jwk; label: string; addedAt: Date | string },
  session?: mongoose.ClientSession
): Promise<void> {
  const query = Person.findById(personId).select('publicKeys');
  if (session) query.session(session);
  const person = await query.lean();
  if (!person) return;

  const keys = Array.isArray(person.publicKeys) ? [...person.publicKeys] : [];
  const idx = keys.findIndex((k) => k?.kid === entry.kid);
  let evictedCount = 0;
  if (idx >= 0) {
    keys[idx] = { ...keys[idx], ...entry };
  } else {
    keys.push(entry);
    while (keys.length > MAX_DEVICES) {
      keys.shift();
      evictedCount += 1;
    }
  }

  await Person.updateOne(
    { _id: personId },
    { $set: { publicKeys: keys } },
    session ? { session } : undefined
  );
  deviceKeyLogger.debug('device_key.person_upserted', {
    personId,
    kid: entry.kid,
    replaced: idx >= 0,
    evictedCount,
    totalKeys: keys.length,
  });
}

/**
 * Removes a device key matching `kid` from `Person.publicKeys[]`.
 * Returns the removed JWK if one matched, otherwise `null`.
 */
export async function removePersonPublicKey(
  personId: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<Jwk | null> {
  const query = Person.findById(personId).select('publicKeys');
  if (session) query.session(session);
  const person = await query.lean();
  if (!person || !Array.isArray(person.publicKeys) || person.publicKeys.length === 0) {
    return null;
  }

  let removedJwk: Jwk | null = null;
  const filtered = person.publicKeys.filter((e) => {
    const jwk = e?.jwk || e;
    const matched = matchesKid(kid, jwk, e?.kid);
    if (matched && !removedJwk && jwk?.x && jwk?.y) {
      removedJwk = jwk;
    }
    return !matched;
  });

  if (filtered.length !== person.publicKeys.length) {
    await Person.updateOne(
      { _id: personId },
      { $set: { publicKeys: filtered } },
      session ? { session } : undefined
    );
    deviceKeyLogger.debug('device_key.person_removed', {
      personId,
      kid,
      remainingKeys: filtered.length,
    });
  }

  return removedJwk;
}

export interface DeviceRevocationNotification {
  kid: string;
  requestId?: string;
  hasRevocationRecord: boolean;
  reason: string;
}

/**
 * Records pending device revocation notices in the database (optionally within a transaction)
 * and returns descriptors so callers can emit `device:revoked` strictly post-commit.
 */
export async function recordDeviceRevocations(
  personId: string,
  targets: DeviceRevocationTarget[],
  session?: mongoose.ClientSession
): Promise<DeviceRevocationNotification[]> {
  const notifications: DeviceRevocationNotification[] = [];
  for (const target of targets) {
    let revJwk = target.jwk ?? null;
    if (target.removeFromPerson) {
      const removedPersonJwk = await removePersonPublicKey(personId, target.kid, session);
      if (removedPersonJwk) {
        revJwk = removedPersonJwk;
      }
    }

    let requestId: string | undefined;
    if (revJwk) {
      const revData = {
        person: personId,
        kind: 'revocation' as const,
        kid: target.kid,
        publicKeyJwk: revJwk,
        status: 'pending' as const,
        expiresAt: new Date(Date.now() + REVOCATION_TTL_MS),
      };
      const [revDoc] = await DeviceAuthRequest.create(
        [revData],
        session ? { session } : undefined
      );
      requestId = revDoc._id.toString();
    }

    notifications.push({
      kid: target.kid,
      requestId,
      hasRevocationRecord: Boolean(requestId),
      reason: target.reason || 'revoked',
    });
  }
  return notifications;
}

/**
 * Emits real-time `device:revoked` notifications via `@/ws/deviceAuthWs` after commit.
 */
export function emitDeviceRevocationNotifications(
  personId: string,
  notifications: DeviceRevocationNotification[]
): void {
  for (const n of notifications) {
    deviceKeyLogger.warn('device_key.revoked', {
      personId,
      kid: n.kid,
      hasRevocationRecord: n.hasRevocationRecord,
      reason: n.reason,
    });
    notifyDeviceRevoked(personId, n.kid, n.requestId);
  }
}

/**
 * Records pending device revocation notices (for offline WS reconnect delivery)
 * and emits real-time `device:revoked` notifications via `@/ws/deviceAuthWs`.
 */
export async function recordDeviceRevocationsAndNotify(
  personId: string,
  targets: DeviceRevocationTarget[]
): Promise<void> {
  const notifications = await recordDeviceRevocations(personId, targets);
  emitDeviceRevocationNotifications(personId, notifications);
}
