import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Person, IPerson } from "@/models/user";
import { generateToken } from "@/utils/crypto";
import { parsePublicKeyJwk } from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";

export const groupLogger = logger.child({ component: "group" });

export const formatSafeGroup = (group: any) => ({
  _id: group._id,
  name: group.name,
  category: group.category,
  owner: group.owner,
  members: Array.isArray(group.members)
    ? group.members.map((m: any) =>
        m && typeof m === "object" && "_id" in m
          ? {
              _id: m._id,
              name: m.name,
              ...(m.upiId !== undefined ? { upiId: m.upiId } : {}),
            }
          : { _id: m }
      )
    : [],
  archivedAt: group.archivedAt ?? null,
  isDirect: Boolean(group.directPairKey),
  kittyEnabled: Boolean(group.kittyEnabled),
  kittyHolder: group.kittyHolder ?? null,
  createdAt: group.createdAt,
});

export const findOrCreatePerson = async (
  personDetails: Pick<IPerson, "email" | "name">
): Promise<IPerson> => {
  const email = personDetails.email.trim().toLowerCase();
  const name = personDetails.name.trim();
  try {
    const person = await Person.findOneAndUpdate(
      { email },
      { $setOnInsert: { email, name } },
      { upsert: true, new: true }
    );
    return person!;
  } catch (err: any) {
    if (err?.code === 11000) {
      const existing = await Person.findOne({ email });
      if (existing) {
        groupLogger.debug("group.find_or_create_person_duplicate_resolved", {
          personId: existing._id?.toString(),
        });
        return existing;
      }
    }
    throw err;
  }
};

const hasEntries = (v: unknown): boolean => Array.isArray(v) && v.length > 0;

/**
 * True when the Person already owns account-level credentials (an account-trusted device key,
 * a WebAuthn passkey, or backup recovery codes). Such a user reaches new groups through their own
 * trusted device (`POST /users/device-auth/unlock-invited`, passkey/recovery login), so nobody else
 * may ever be handed a claimToken for their member slot.
 */
export const personHasAccountCredentials = (
  person:
    | Pick<IPerson, "publicKeys" | "passkeys" | "recoveryCodes">
    | { publicKeys?: unknown; passkeys?: unknown; recoveryCodes?: unknown }
    | null
    | undefined
): boolean =>
  Boolean(person) &&
  (hasEntries(person!.publicKeys) ||
    hasEntries(person!.passkeys) ||
    hasEntries(person!.recoveryCodes));

/** Session-aware DB check equivalent to `personHasAccountCredentials` (no credential data is loaded). */
export const personIdHasAccountCredentials = async (
  personId: string,
  session?: mongoose.ClientSession
): Promise<boolean> => {
  const query = Person.exists({
    _id: personId,
    $or: [
      { "publicKeys.0": { $exists: true } },
      { "passkeys.0": { $exists: true } },
      { "recoveryCodes.0": { $exists: true } },
    ],
  });
  if (session) query.session(session);
  return Boolean(await query);
};

/**
 * Ensures a Balance record exists for (person, group) and returns a one-time public claimToken
 * the inviter can hand to the invitee, re-issuing one if an unclaimed/kicked member had it cleared.
 *
 * Returns null (and never stores a token) when:
 *  - the member already has a registered key in this group, or
 *  - the Person already has account-level credentials (device keys, passkeys or recovery codes).
 *    Handing that token to the inviter would let them bind their own key to a registered user's
 *    member slot and impersonate them; the real user unlocks the group from a trusted device instead.
 */
export const issueOneTimeClaimToken = async (
  personId: string,
  groupId: string,
  session?: mongoose.ClientSession
): Promise<string | null> => {
  const query = Balance.findOne({ person: personId, group: groupId });
  if (session) query.session(session);
  const existing = await query;
  if (existing) {
    const hasKey = Array.isArray(existing.publicKeys) && existing.publicKeys.length > 0;
    if (hasKey) return null;
  }

  const isRegistered = await personIdHasAccountCredentials(personId, session);

  if (existing) {
    if (isRegistered) {
      // Invalidate any stale token (e.g. issued before the user registered) instead of returning it.
      if (existing.claimToken) {
        existing.claimToken = null;
        await existing.save(session ? { session } : undefined);
      }
      return null;
    }
    if (existing.claimToken) return existing.claimToken;
    const newToken = generateToken();
    existing.claimToken = newToken;
    await existing.save(session ? { session } : undefined);
    return newToken;
  }

  const claimToken = isRegistered ? null : generateToken();
  await Balance.create(
    [
      {
        person: personId,
        group: groupId,
        amount: 0,
        amountPaise: 0,
        claimToken,
        publicKeys: [],
      },
    ],
    session ? { session } : undefined
  );
  return claimToken;
};

export const isDuplicateKeyError = (err: any): boolean =>
  err?.code === 11000 || err?.cause?.code === 11000;

export const buildDeviceEntry = (
  jwkInput: Record<string, any>,
  opts?: { kid?: string; label?: string; addedAt?: Date | string; trustedForAccount?: boolean }
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(jwkInput);
  return {
    kid: opts?.kid || kid,
    label: (opts?.label || "Primary device").slice(0, 60),
    addedAt: opts?.addedAt || new Date().toISOString(),
    trustedForAccount: opts?.trustedForAccount ?? true,
    jwk: safeJwk,
  };
};

/**
 * Checks whether a user already has any verified device key on their Person record
 * or on another group's Balance, and determines whether `kid` should be account-trusted.
 */
export const hasExistingDeviceKey = async (
  personKeys: any[],
  personId: any,
  excludeGroupId: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<{ sameKidInPerson: boolean; trustedForAccount: boolean }> => {
  const sameKidInPerson = personKeys.some((k: any) => k?.kid === kid);
  const hasDifferentPersonKey = personKeys.some((k: any) => k?.kid !== kid);
  let hasOtherBalanceKey = false;
  if (!sameKidInPerson && !hasDifferentPersonKey) {
    const query = Balance.findOne({
      person: personId,
      group: { $ne: excludeGroupId },
      "publicKeys.0": { $exists: true },
    }).select("_id");
    if (session) query.session(session);
    hasOtherBalanceKey = Boolean(await query.lean());
  }
  const trustedForAccount =
    sameKidInPerson || (!hasDifferentPersonKey && !hasOtherBalanceKey);
  return { sameKidInPerson, trustedForAccount };
};

/**
 * Emits per-member query invalidation events for group detail + user groups list.
 */
export const emitGroupAndMembersInvalidation = (
  memberIds: Iterable<string>,
  groupId: string | null,
  extraGroupKeys: string[][] = [],
  actor?: QueryInvalidationActor
): void => {
  const seen = new Set<string>();
  for (const rawId of memberIds) {
    const mId = rawId.toString();
    if (seen.has(mId)) continue;
    seen.add(mId);
    const keys: string[][] = groupId
      ? [["group", groupId, "detail"], ...extraGroupKeys, ["user", mId, "groups"]]
      : [["user", mId, "groups"]];
    notifyQueryInvalidation([mId], keys, actor);
  }
};
