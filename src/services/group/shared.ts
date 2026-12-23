import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Person, IPerson } from "@/models/user";
import { generateToken } from "@/utils/crypto";
import { newClaimTokenExpiry } from "@/utils/inviteExpiry";
import { parsePublicKeyJwk } from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import type { Jwk } from "@/utils/crypto";
import type { KeyEntry } from "@/utils/deviceKeys";
import type { IGroup } from "@/models/group";

export const groupLogger = logger.child({ component: "group" });

/** A group member after `.populate()`: only the selected fields are present. */
export type MemberDoc = { _id: mongoose.Types.ObjectId; name?: string; email?: string; upiId?: string | null };
/** A member slot: populated, or still a bare id. */
export type Member = mongoose.Types.ObjectId | MemberDoc;
/** What `formatSafeGroup` reads from a lean, hydrated or hand-built group. */
export type GroupView = Pick<IGroup, "name" | "category" | "directPairKey" | "archivedAt" | "kittyEnabled" | "kittyLog"> & {
  _id: unknown;
  owner?: unknown;
  members?: Member[];
  kittyHolder?: unknown;
  createdAt?: Date;
};

/**
 * Public shape of a populated group member. Populate `email` alongside `name` so a deleted
 * (anonymized) account can be flagged; the email itself never leaves this function.
 */
export const formatSafeMember = (m: Member) =>
  m && typeof m === "object" && "_id" in m
    ? {
        _id: m._id,
        name: (m as MemberDoc).name,
        ...((m as MemberDoc).upiId !== undefined ? { upiId: (m as MemberDoc).upiId } : {}),
        ...((m as MemberDoc).email !== undefined ? { deleted: isDeletedAccountEmail((m as MemberDoc).email!) } : {}),
      }
    : { _id: m };

/**
 * Shows which address an invite is for without revealing it: first 2 characters of the local
 * part (1 if it is that short), then "***", then the full domain. "ash@gmail.com" -> "as***@gmail.com".
 */
export const maskEmail = (email: string): string => {
  const normalized = String(email || "").trim().toLowerCase();
  const at = normalized.lastIndexOf("@");
  if (at <= 0) return "***";
  const local = normalized.slice(0, at);
  const keep = local.length > 2 ? 2 : 1;
  return `${local.slice(0, keep)}***@${normalized.slice(at + 1)}`;
};

/** Group view for anonymous invite-link holders: no payment handles (UPI IDs) of members. */
export const stripMemberUpiIds = <T extends { members?: unknown[] }>(group: T): T => ({
  ...group,
  members: Array.isArray(group.members)
    ? group.members.map((m) => {
        if (!m || typeof m !== "object") return m;
        const { upiId: _upi, ...rest } = m as { upiId?: string | null };
        return rest;
      })
    : group.members,
});

export const formatSafeGroup = (group: GroupView) => ({
  _id: group._id,
  name: group.name,
  category: group.category,
  owner: group.owner,
  members: Array.isArray(group.members) ? group.members.map(formatSafeMember) : [],
  archivedAt: group.archivedAt ?? null,
  isDirect: Boolean(group.directPairKey),
  kittyEnabled: Boolean(group.kittyEnabled),
  kittyHolder: group.kittyHolder ?? null,
  kittyLog: (group.kittyLog ?? []).map((e) => ({
    type: e.type,
    holderId: e.holderId ? String(e.holderId) : null,
    by: e.by ? String(e.by) : null,
    at: new Date(e.at).toISOString(),
  })),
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
      { upsert: true, returnDocument: 'after' }
    );
    return person!;
  } catch (err) {
    if ((err as { code?: number } | null)?.code === 11000) {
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
export const issueOneTimeClaimTokenWithExpiry = async (
  personId: string,
  groupId: string,
  session?: mongoose.ClientSession,
  opts?: { invitedBy?: string | null }
): Promise<{ claimToken: string | null; expiresAt: Date | null }> => {
  const none = { claimToken: null, expiresAt: null };
  const invitedBy = opts?.invitedBy && opts.invitedBy !== personId ? opts.invitedBy : null;
  const query = Balance.findOne({ person: personId, group: groupId });
  if (session) query.session(session);
  const existing = await query;
  if (existing) {
    const hasKey = Array.isArray(existing.publicKeys) && existing.publicKeys.length > 0;
    if (hasKey) return none;
    if (invitedBy && existing.invitedBy?.toString() !== invitedBy) {
      // Re-added (e.g. after a kick): the new inviter is the one who may re-send the link.
      existing.invitedBy = new mongoose.Types.ObjectId(invitedBy);
      await existing.save(session ? { session } : undefined);
    }
  }

  const isRegistered = await personIdHasAccountCredentials(personId, session);

  if (existing) {
    if (isRegistered) {
      // Invalidate any stale token (e.g. issued before the user registered) instead of returning it.
      if (existing.claimToken) {
        existing.claimToken = null;
        existing.claimTokenExpiresAt = null;
        await existing.save(session ? { session } : undefined);
      }
      return none;
    }
    const now = Date.now();
    if (existing.claimToken) {
      const current = existing.claimTokenExpiresAt ? new Date(existing.claimTokenExpiresAt) : null;
      if (!current) {
        // Legacy token without expiry: stamp lazily so existing invites keep working for one TTL.
        const stamped = newClaimTokenExpiry(now);
        existing.claimTokenExpiresAt = stamped;
        await existing.save(session ? { session } : undefined);
        return { claimToken: existing.claimToken, expiresAt: stamped };
      }
      if (current.getTime() > now) return { claimToken: existing.claimToken, expiresAt: current };
      // Expired: fall through and issue a fresh one.
    }
    const newToken = generateToken();
    const expiresAt = newClaimTokenExpiry(now);
    existing.claimToken = newToken;
    existing.claimTokenExpiresAt = expiresAt;
    await existing.save(session ? { session } : undefined);
    return { claimToken: newToken, expiresAt };
  }

  const claimToken = isRegistered ? null : generateToken();
  const expiresAt = claimToken ? newClaimTokenExpiry() : null;
  await Balance.create(
    [
      {
        person: personId,
        group: groupId,
        amount: 0,
        amountPaise: 0,
        claimToken,
        claimTokenExpiresAt: expiresAt,
        publicKeys: [],
        invitedBy,
      },
    ],
    session ? { session } : undefined
  );
  return { claimToken, expiresAt };
};

export const issueOneTimeClaimToken = async (
  personId: string,
  groupId: string,
  session?: mongoose.ClientSession
): Promise<string | null> =>
  (await issueOneTimeClaimTokenWithExpiry(personId, groupId, session)).claimToken;

export const DIRECT_LEDGER_LEAVE_MESSAGE = "Leave isn't available for 1:1 ledgers.";
export const DIRECT_LEDGER_KICK_MESSAGE = "Members can't be removed from a 1:1 ledger.";

const MAX_GROUP_NAME_LENGTH = 100;

/** "Alice", "Alice & Bob", "Alice, Bob & Carol" */
export const joinMemberNames = (names: string[]): string => {
  const clean = names.map((n) => (n || "").trim()).filter(Boolean);
  if (clean.length <= 1) return clean[0] || "";
  return `${clean.slice(0, -1).join(", ")} & ${clean[clean.length - 1]}`;
};

/**
 * Builds the update that turns a 1:1 (direct) ledger into a normal group when someone is added.
 * - `directPairKey` is unset so `isDirect` becomes false and the (unique) pair key is freed for a
 *   fresh 1:1 between the original pair later.
 * - The synthetic "A & B" name (direct ledgers cannot be renamed) becomes "A, B & C"; a custom
 *   (legacy) name is kept.
 * - An owner is guaranteed: the existing owner if still a member, else the acting member, else the
 *   first member (the original creator of a direct ledger).
 * History (expenses, settlements, balances) is untouched.
 */
export const buildDirectConversionUpdate = (
  group: { name?: string; owner?: unknown; members: Member[] },
  newMemberName: string,
  actorPersonId?: string | null
): { $set: Record<string, unknown>; $unset: Record<string, 1> } => {
  const members = (group.members || []).filter(Boolean);
  const memberIds = members.map((m) => (m?._id ?? m).toString());
  const memberNames = (members as MemberDoc[]).map((m) => (typeof m?.name === "string" ? m.name.trim() : ""));

  const currentName = (group.name || "").trim();
  let name = currentName;
  const [a, b] = memberNames;
  const isSynthetic =
    !currentName ||
    (memberNames.length === 2 &&
      Boolean(a && b) &&
      (currentName === `${a} & ${b}` || currentName === `${b} & ${a}`));
  if (isSynthetic) {
    const built = joinMemberNames([...memberNames, newMemberName]);
    if (built) name = built.slice(0, MAX_GROUP_NAME_LENGTH);
  }

  const ownerStr = group.owner ? ((group.owner as { _id?: unknown }| null | undefined)?._id ?? (group.owner as string)).toString() : null;
  const owner =
    ownerStr && memberIds.includes(ownerStr)
      ? ownerStr
      : actorPersonId && memberIds.includes(actorPersonId)
        ? actorPersonId
        : memberIds[0] ?? ownerStr;

  return {
    $set: {
      ...(name ? { name } : {}),
      ...(owner ? { owner: new mongoose.Types.ObjectId(owner) } : {}),
      convertedFromDirectAt: new Date(),
    },
    $unset: { directPairKey: 1 },
  };
};

/**
 * Picks the next owner for a group whose owner is leaving (e.g. account deletion), in member order:
 *  1. members who have claimed this group (>= 1 device key on their Balance for this group),
 *  2. members with an account-trusted device key on their Person (they can unlock the group from
 *     their own device; mirrors the `transferOwnership` "has claimed device access" rule).
 * Returns null when every remaining member is unclaimed: an unclaimed slot can be bound by whoever
 * holds its one-time claimToken, so ownership must never be handed to it.
 * Queries run sequentially because they may share one transaction session.
 */
export const pickClaimedSuccessorOwner = async (
  groupId: string,
  candidateIds: string[],
  session?: mongoose.ClientSession
): Promise<string | null> => {
  if (candidateIds.length === 0) return null;
  const balQuery = Balance.find({
    group: groupId,
    person: { $in: candidateIds },
    "publicKeys.0": { $exists: true },
  }).select("person");
  if (session) balQuery.session(session);
  const claimedInGroup = new Set(
    (await balQuery.lean()).map((b) => b.person.toString())
  );
  const inGroup = candidateIds.find((id) => claimedInGroup.has(id));
  if (inGroup) return inGroup;

  const personQuery = Person.find({
    _id: { $in: candidateIds },
    "publicKeys.0": { $exists: true },
  }).select("_id");
  if (session) personQuery.session(session);
  const keyed = new Set((await personQuery.lean()).map((p) => p._id.toString()));
  return candidateIds.find((id) => keyed.has(id)) ?? null;
};

/**
 * Batch check (two queries total, no N+1) of which of `personIds` have claimed their slot in the
 * group: a device public key on their Balance for this group, or account-level credentials on the
 * Person. Only booleans leave this function; keys and tokens are never loaded.
 */
export const findClaimedMemberIds = async (
  groupId: string,
  personIds: string[]
): Promise<Set<string>> => {
  const claimed = new Set<string>();
  if (personIds.length === 0) return claimed;
  const balances = await Balance.find({
    group: groupId,
    person: { $in: personIds },
    "publicKeys.0": { $exists: true },
  })
    .select("person")
    .lean();
  for (const b of balances) claimed.add(b.person.toString());
  const remaining = personIds.filter((id) => !claimed.has(id));
  if (remaining.length > 0) {
    const people = await Person.find({
      _id: { $in: remaining },
      $or: [
        { "publicKeys.0": { $exists: true } },
        { "passkeys.0": { $exists: true } },
        { "recoveryCodes.0": { $exists: true } },
      ],
    })
      .select("_id")
      .lean();
    for (const p of people) claimed.add(p._id.toString());
  }
  return claimed;
};

export const isDuplicateKeyError = (err: unknown): boolean =>
  (err as { code?: number } | null)?.code === 11000 || (err as { cause?: { code?: number } } | null)?.cause?.code === 11000;

export const buildDeviceEntry = (
  jwkInput: Jwk,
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
  personKeys: KeyEntry[],
  personId: string | mongoose.Types.ObjectId,
  excludeGroupId: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<{ sameKidInPerson: boolean; trustedForAccount: boolean }> => {
  const sameKidInPerson = personKeys.some((k) => k?.kid === kid);
  const hasDifferentPersonKey = personKeys.some((k) => k?.kid !== kid);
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
