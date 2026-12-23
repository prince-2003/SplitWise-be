import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Person } from '@/models/user';
import { computeKid, Jwk, sha256Hex, validatePublicKeyJwk, verifyEcdsaSignature } from '@/utils/crypto';
import { InMemoryCoordinationAdapter } from '@/utils/coordination';
import { AppError, BadRequestError, ConflictError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { notifyDeviceRevoked } from '@/ws/deviceAuthWs';
import { DEVICE_LIMIT_REACHED_CODE, DEVICE_LIMIT_REVOKE_REASON } from '@contract/index';

const deviceKeyLogger = logger.child({ component: 'deviceKeys' });
const DAY_MS = 24 * 60 * 60 * 1000;
/** How stale `lastUsedAt` may get, so a device in constant use never looks like the one to remove. */
const LAST_USED_STEP_MS = 60 * 60 * 1000;
const REVOCATION_TTL_MS = 30 * DAY_MS;
/** Longer: a device removed by the limit keeps its unsynced changes, so it must still learn why after months offline. */
const LIMIT_REVOCATION_TTL_MS = 365 * DAY_MS;

export const MAX_DEVICES = 5;

/** An entry of `publicKeys[]`: usually `{ kid, jwk, ... }`; very old rows hold the bare JWK. */
export type KeyEntry = Jwk & {
  kid?: string;
  jwk?: Jwk | null;
  label?: string;
  addedAt?: Date | string;
  lastUsedAt?: Date | string;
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

// Per process on purpose: this only saves writes, the filter below is what makes it once an hour.
const lastUsedThrottle = new InMemoryCoordinationAdapter();

/** Records that an account device was used recently. Fire-and-forget: never delays or fails the request. */
export async function touchDeviceLastUsed(
  personId: string,
  kid: string,
  legacyKid = kid
): Promise<void> {
  if (mongoose.connection.readyState !== 1) return;
  if (!(await lastUsedThrottle.consumeNonce(`${personId}:${kid}`, LAST_USED_STEP_MS))) return;
  const now = Date.now();
  try {
    await Person.updateOne(
      {
        _id: personId,
        publicKeys: {
          $elemMatch: {
            kid: { $in: [kid, legacyKid] },
            lastUsedAt: { $not: { $gt: new Date(now - LAST_USED_STEP_MS) } },
          },
        },
      },
      { $set: { 'publicKeys.$.lastUsedAt': new Date(now) } },
      { timestamps: false }
    );
  } catch (err) {
    deviceKeyLogger.warn('device_key.last_used_failed', { personId, kid, error: serializeError(err) });
  }
}

export interface DeviceLimitOptions {
  /** The signed-in device behind this request; never removed. */
  keepKid?: string;
  /** Approval: the approver has to name the device to remove instead of having one picked. */
  mustChoose?: boolean;
  removeKid?: string;
}

/**
 * The device that has to go so `newKid` fits on the account (the least recently used unless one was
 * chosen), or null when there is room. With `mustChoose` and no valid choice: 409 with the choices.
 */
export function pickDeviceToRemove(
  accountKeys: KeyEntry[],
  newKid: string,
  { keepKid, mustChoose, removeKid }: DeviceLimitOptions = {}
): { kid: string; label: string } | null {
  const isKey = (kid: string | undefined, e: KeyEntry) =>
    Boolean(kid) && matchesKid(kid!, e.jwk ?? e, e.kid);
  if (accountKeys.length < MAX_DEVICES || accountKeys.some((e) => isKey(newKid, e))) return null;

  const usedMs = (e: KeyEntry) => new Date(e.lastUsedAt ?? e.addedAt ?? 0).getTime() || 0;
  const choices = accountKeys
    .filter((e) => !isKey(keepKid, e))
    .sort((a, b) => usedMs(a) - usedMs(b));
  const chosen = choices.find((e) => isKey(removeKid, e));
  if (!chosen && mustChoose) {
    throw new ConflictError(
      `You already have ${MAX_DEVICES} devices. Remove one on the Devices page, then approve this one.`,
      {
        code: DEVICE_LIMIT_REACHED_CODE,
        devices: choices.map((e) => ({
          ...describe(e),
          lastUsedAt: usedMs(e) ? new Date(usedMs(e)).toISOString() : null,
        })),
      }
    );
  }
  return describe(chosen ?? choices[0]);
}

const describe = (e: KeyEntry) => ({
  kid: extractKidInfo(e).canonicalKid ?? '',
  label: e.label || 'Linked device',
});

/**
 * Group lists follow the account list: when one is over the limit only keys that are not in
 * `protectedKeys` (group-only or very old ones) give way, oldest first.
 */
export function capGroupKeys(
  keys: KeyEntry[],
  protectedKeys: KeyEntry[]
): { keys: KeyEntry[]; dropped: DeviceRevocationTarget[] } {
  const keep = new Set(protectedKeys.map((k) => extractKidInfo(k).canonicalKid));
  const dropped: DeviceRevocationTarget[] = [];
  let over = keys.length - MAX_DEVICES;
  const kept = keys.filter((k) => {
    const { canonicalKid } = extractKidInfo(k);
    if (over <= 0 || keep.has(canonicalKid)) return true;
    over -= 1;
    if (canonicalKid) dropped.push({ kid: canonicalKid, jwk: k.jwk ?? k, reason: DEVICE_LIMIT_REVOKE_REASON });
    return false;
  });
  return { keys: kept, dropped };
}

/**
 * Adds or updates an account-trusted key in `Person.publicKeys[]` (deduplicated by `kid`). On a full
 * list the device from `pickDeviceToRemove` is removed everywhere in the same transaction.
 */
export async function upsertPersonPublicKey(
  personId: string,
  entry: { kid: string; jwk: Jwk; label: string; addedAt: Date | string },
  session: mongoose.ClientSession,
  limit: DeviceLimitOptions = {}
): Promise<{
  accountKeys: KeyEntry[];
  removedDevice?: { kid: string; label: string };
  notifications: DeviceRevocationNotification[];
}> {
  const person = await Person.findById(personId).select('publicKeys').session(session).lean();
  if (!person) return { accountKeys: [], notifications: [] };

  let keys: KeyEntry[] = Array.isArray(person.publicKeys) ? [...person.publicKeys] : [];
  const removedDevice = pickDeviceToRemove(keys, entry.kid, limit) ?? undefined;
  let notifications: DeviceRevocationNotification[] = [];
  if (removedDevice) {
    ({ notifications } = await removeDeviceEverywhere(
      personId,
      removedDevice.kid,
      DEVICE_LIMIT_REVOKE_REASON,
      session
    ));
    keys = keys.filter((k) => !matchesKid(removedDevice.kid, k.jwk ?? k, k.kid));
  }

  const idx = keys.findIndex((k) => matchesKid(entry.kid, k?.jwk ?? k, k?.kid));
  if (idx >= 0) keys[idx] = { ...keys[idx], ...entry };
  else keys.push(entry);

  await Person.updateOne({ _id: personId }, { $set: { publicKeys: keys } }, { session });
  deviceKeyLogger.debug('device_key.person_upserted', {
    personId,
    kid: entry.kid,
    replaced: idx >= 0,
    removedKid: removedDevice?.kid,
    totalKeys: keys.length,
  });
  return { accountKeys: keys, removedDevice, notifications };
}

/**
 * Removes a device from `Person.publicKeys[]`, every Balance and the push subscriptions, and records
 * the revocation notice. Callers emit the returned notifications after commit.
 */
export async function removeDeviceEverywhere(
  personId: string,
  kid: string,
  reason: string,
  session: mongoose.ClientSession
): Promise<{ found: boolean; removedCount: number; notifications: DeviceRevocationNotification[] }> {
  const personRemovedJwk = await removePersonPublicKey(personId, kid, session);
  const balances = await Balance.find({ person: personId }).session(session).lean();
  let removedJwk: Jwk | null = personRemovedJwk;
  const bulkOps: BalanceKeyOp[] = [];

  for (const balance of balances) {
    const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
    const filtered = existing.filter((e) => {
      const jwk = e?.jwk || e;
      const match = matchesKid(kid, jwk, e?.kid);
      if (match && !removedJwk && jwk?.x && jwk?.y) {
        removedJwk = jwk;
      }
      return !match;
    });

    if (filtered.length !== existing.length) {
      bulkOps.push({
        updateOne: {
          filter: { _id: balance._id },
          update: { $set: { publicKeys: filtered } },
        },
      });
    }
  }

  if (bulkOps.length === 0 && !personRemovedJwk) {
    return { found: false, removedCount: 0, notifications: [] };
  }

  if (bulkOps.length > 0) {
    await Balance.bulkWrite(bulkOps, { session });
  }

  const personPushDoc = await Person.findById(personId)
    .select('+pushSubscriptions')
    .session(session)
    .lean();
  if (
    Array.isArray(personPushDoc?.pushSubscriptions) &&
    personPushDoc.pushSubscriptions.some((s) => s?.kid === kid)
  ) {
    await Person.updateOne({ _id: personId }, { $pull: { pushSubscriptions: { kid } } }, { session });
  }

  const notifications = await recordDeviceRevocations(
    personId,
    [{ kid, jwk: removedJwk, removeFromPerson: false, reason }],
    session
  );
  return { found: true, removedCount: bulkOps.length, notifications };
}

/** Why `kid` was removed from this account; undefined if it never was, or is registered again. */
export async function findRevocationReason(
  personId: string,
  kid: string | undefined
): Promise<string | undefined> {
  if (!kid || mongoose.connection.readyState !== 1) return undefined;
  if (await Person.exists({ _id: personId, 'publicKeys.kid': kid })) return undefined;
  const revocation = await DeviceAuthRequest.findOne({ person: personId, kind: 'revocation', kid })
    .sort({ createdAt: -1 })
    .select('reason')
    .lean();
  return revocation?.reason;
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
        reason: target.reason,
        publicKeyJwk: revJwk,
        status: 'pending' as const,
        expiresAt: new Date(
          Date.now() +
            (target.reason === DEVICE_LIMIT_REVOKE_REASON ? LIMIT_REVOCATION_TTL_MS : REVOCATION_TTL_MS)
        ),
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
    notifyDeviceRevoked(personId, n.kid, n.requestId, n.reason);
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
