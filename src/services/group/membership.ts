import { randomUUID } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Expense } from "@/models/expenses";
import { Group, pushKittyLog } from "@/models/group";
import { Settlement } from "@/models/settlement";
import { Person, IPerson } from "@/models/user";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { runInTransaction } from "@/utils/db";
import {
  CLAIM_TOKEN_EXPIRED_MESSAGE,
  newClaimTokenExpiry,
  newGroupInviteExpiry,
} from "@/utils/inviteExpiry";
import { capGroupKeys, parsePublicKeyJwk } from "@/utils/deviceKeys";
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
  TooManyRequestsError,
} from "@/utils/errors";
import { getCoordinationAdapter } from "@/utils/coordination";
import { readPaise } from "@/utils/money";
import {
  notifyGroupKicked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import {
  buildDeviceEntry,
  buildDirectConversionUpdate,
  DIRECT_LEDGER_KICK_MESSAGE,
  DIRECT_LEDGER_LEAVE_MESSAGE,
  emitGroupAndMembersInvalidation,
  findOrCreatePerson,
  formatSafeGroup,
  groupLogger,
  issueOneTimeClaimTokenWithExpiry,
  maskEmail,
  personHasAccountCredentials,
} from "./shared";
import { signInWithEmailProof } from "@/services/user";
import type { Jwk } from "@/utils/crypto";
import type { MemberDoc } from "./shared";

const DELETED_EMAIL_REJECTION = "This email cannot be used.";

/**
 * A Person is "pristine" when nothing about it predates this request: no account
 * device keys, passkeys or recovery codes, no Balance in any group, no group
 * membership and no device-auth request, i.e. nobody is using this email yet.
 */
const isPristinePerson = async (
  person: Pick<IPerson, "publicKeys" | "passkeys" | "recoveryCodes"> & { _id?: mongoose.Types.ObjectId },
  session?: mongoose.ClientSession
): Promise<boolean> => {
  const hasAny = (v: unknown) => Array.isArray(v) && v.length > 0;
  if (hasAny(person.publicKeys) || hasAny(person.passkeys) || hasAny(person.recoveryCodes)) {
    return false;
  }
  const withSession = <Q extends { session: (s: mongoose.ClientSession) => Q }>(q: Q): Q =>
    session ? q.session(session) : q;
  // Sequential (not Promise.all): operations sharing one transaction session must not run concurrently.
  if (await withSession(Balance.exists({ person: person._id }))) return false;
  if (await withSession(Group.exists({ members: person._id }))) return false;
  if (await withSession(DeviceAuthRequest.exists({ person: person._id }))) return false;
  return true;
};

/** Same limit createGroup enforces via validate.ts. */
export const MAX_GROUP_MEMBERS = 50;

export const EMAIL_IN_USE_CODE = "EMAIL_IN_USE";
const EMAIL_IN_USE_MESSAGE =
  "This email is already used on Splitr. Sign in with it on this device first, then open the invite link again.";
export const JOIN_ACCOUNT_MISMATCH_CODE = "JOIN_ACCOUNT_MISMATCH";

/**
 * Who may join a group with an invite link as `email`:
 *  - "trusted":    the request is signed by a trusted device of the account that owns `email`
 *                  (checked by the caller), or (legacy unsigned clients) the key presented is
 *                  already one of that account's keys: an unsigned key proves nothing, but it can
 *                  only ever be used by its holder, so this grants nobody new access;
 *  - "group_only": nobody uses the email yet (pristine Person): a guest seat in this group;
 *  - "refused":    the email belongs to someone (an account, pending invites or seats) and the
 *                  caller has not proven to be them; letting them in would impersonate that person.
 */
const classifyJoiner = async (
  person: Pick<IPerson, "publicKeys" | "passkeys" | "recoveryCodes"> & { _id?: mongoose.Types.ObjectId },
  kid: string,
  signedByOwner: boolean,
  session?: mongoose.ClientSession
): Promise<"trusted" | "group_only" | "refused"> => {
  if (signedByOwner) return "trusted";
  const personKeys = Array.isArray(person.publicKeys) ? person.publicKeys : [];
  if (personKeys.some((k) => k?.kid === kid)) return "trusted";
  return (await isPristinePerson(person, session)) ? "group_only" : "refused";
};

export const addMember = async (
  groupId: string,
  memberDetails: IPerson,
  actor?: QueryInvalidationActor
) => {
  if (isDeletedAccountEmail(memberDetails.email)) {
    throw new BadRequestError(DELETED_EMAIL_REJECTION);
  }

  const preGroup = await Group.findById(groupId)
    .populate<{ members: MemberDoc[] }>("members", "name email")
    .lean();
  if (!preGroup) {
    throw new NotFoundError("Group not found.");
  }
  if (preGroup.archivedAt) {
    throw new BadRequestError("This group is archived.");
  }

  const inputEmail = memberDetails.email?.trim().toLowerCase();
  if (
    inputEmail &&
    preGroup.members.some(
      (m) => m.email?.trim().toLowerCase() === inputEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputName = memberDetails.name?.trim().toLowerCase();
  if (
    inputName &&
    preGroup.members.some(
      (m) => m.name?.trim().toLowerCase() === inputName
    )
  ) {
    throw new ConflictError(
      `A member named "${memberDetails.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  // Run person upsert outside the transaction so E11000 races do not abort a WiredTiger tx
  const person = await findOrCreatePerson(memberDetails);
  const personIdStr = person._id!.toString();

  const { updatedGroup, claimToken, claimTokenExpiresAt, memberIds, convertedFromDirect } = await runInTransaction(
    async (session) => {
      const existingGroup = await Group.findById(groupId)
        .populate<{ members: MemberDoc[] }>("members", "name email")
        .session(session)
        .lean();
      if (!existingGroup) {
        throw new NotFoundError("Group not found.");
      }
      if (existingGroup.archivedAt) {
        throw new BadRequestError("This group is archived.");
      }

      const alreadyMember = existingGroup.members.some(
        (m) => m._id.toString() === personIdStr
      );
      if (alreadyMember) {
        throw new ConflictError("Person is already a member of this group.");
      }
      if (existingGroup.members.length >= MAX_GROUP_MEMBERS) {
        throw new BadRequestError(`A group can have at most ${MAX_GROUP_MEMBERS} members.`);
      }

      const targetName = (person.name || memberDetails.name).trim().toLowerCase();
      const duplicateName = existingGroup.members.some(
        (m) => m.name?.trim().toLowerCase() === targetName
      );
      if (duplicateName) {
        throw new ConflictError(
          `A member named "${person.name}" is already in this group. Please use a distinct name.`
        );
      }

      // Adding anyone to a 1:1 ledger converts it into a normal group (history is kept).
      const conversion = existingGroup.directPairKey
        ? buildDirectConversionUpdate(
            existingGroup,
            person.name || memberDetails.name,
            actor?.personId
          )
        : null;

      const nextGroup = await Group.findByIdAndUpdate(
        groupId,
        { $addToSet: { members: person._id }, ...(conversion ?? {}) },
        { returnDocument: 'after', session }
      ).populate<{ members: MemberDoc[] }>("members", "name upiId email");

      const issued = await issueOneTimeClaimTokenWithExpiry(
        personIdStr,
        groupId,
        session,
        { invitedBy: actor?.personId }
      );

      const ids = [
        ...(nextGroup?.members || []).map((m) => (m?._id ?? m).toString()),
        personIdStr,
      ];

      return {
        updatedGroup: nextGroup,
        claimToken: issued.claimToken,
        claimTokenExpiresAt: issued.expiresAt,
        memberIds: ids,
        convertedFromDirect: Boolean(conversion),
      };
    }
  );

  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_added", {
    groupId,
    personId: personIdStr,
    issuedClaimToken: Boolean(claimToken),
    convertedFromDirect,
  });

  return {
    group: updatedGroup ? formatSafeGroup(updatedGroup) : updatedGroup,
    claimToken,
    claimTokenExpiresAt,
    convertedFromDirect,
  };
};

/**
 * Allows a user with a valid invite secret (`x-group-secret`) to join a group directly
 * by registering their ECDSA P-256 public key.
 */
export const joinGroup = async (
  groupId: string,
  input: {
    name: string;
    email: string;
    publicKeyJwk: Jwk;
    deviceLabel?: string;
  },
  /** Set when the request was signed by a trusted account device (optionalTrustedAccountDevice). */
  signer?: { personId: string; kid: string }
) => {
  if (isDeletedAccountEmail(input.email)) {
    throw new BadRequestError(DELETED_EMAIL_REJECTION);
  }

  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);
  if (signer) {
    if (signer.kid !== kid) {
      throw new BadRequestError("publicKeyJwk must be the key that signed this request.");
    }
    // A signed-in device may only join as its own account.
    const owner = await Person.findOne({ email: input.email.trim().toLowerCase() })
      .select("_id")
      .lean();
    if (!owner || String(owner._id) !== signer.personId) {
      throw new ForbiddenError(
        "You are signed in to a different account than this email. Switch accounts to join with it.",
        { code: JOIN_ACCOUNT_MISMATCH_CODE }
      );
    }
  }

  const preGroup = await Group.findById(groupId)
    .populate<{ members: MemberDoc[] }>("members", "name email")
    .lean();
  if (!preGroup) {
    throw new NotFoundError("Group not found.");
  }
  if (preGroup.archivedAt) {
    throw new BadRequestError("This group is archived.");
  }

  const normalizedEmail = input.email.trim().toLowerCase();
  if (
    preGroup.members.some(
      (m) => m.email?.trim().toLowerCase() === normalizedEmail
    )
  ) {
    throw new ConflictError("Person is already a member of this group.");
  }

  const inputNameLower = input.name.trim().toLowerCase();
  if (
    preGroup.members.some(
      (m) => m.name?.trim().toLowerCase() === inputNameLower
    )
  ) {
    throw new ConflictError(
      `A member named "${input.name.trim()}" is already in this group. Please use a distinct name.`
    );
  }

  // Run person upsert outside the transaction so E11000 races do not abort a WiredTiger tx
  const person = await findOrCreatePerson({
    name: input.name,
    email: normalizedEmail,
  });

  const personIdStr = person._id!.toString();
  const addedAt = new Date().toISOString();
  const label = (input.deviceLabel || "Primary device").slice(0, 60);

  // Cheap pre-check outside the transaction (re-checked inside on fresh data).
  if ((await classifyJoiner(person, kid, Boolean(signer))) === "refused") {
    throw new ConflictError(EMAIL_IN_USE_MESSAGE, { code: EMAIL_IN_USE_CODE });
  }

  const { updatedGroup, trustedForAccount, memberIds, convertedFromDirect } =
    await runInTransaction(
    async (session) => {
      const existingGroup = await Group.findById(groupId)
        .populate<{ members: MemberDoc[] }>("members", "name email")
        .session(session)
        .lean();
      if (!existingGroup) {
        throw new NotFoundError("Group not found.");
      }
      if (existingGroup.archivedAt) {
        throw new BadRequestError("This group is archived.");
      }

      if (existingGroup.members.some((m) => m._id.toString() === personIdStr)) {
        throw new ConflictError("Person is already a member of this group.");
      }
      if (existingGroup.members.length >= MAX_GROUP_MEMBERS) {
        throw new BadRequestError(`A group can have at most ${MAX_GROUP_MEMBERS} members.`);
      }

      const resolvedNameLower = (person.name || input.name).trim().toLowerCase();
      if (
        existingGroup.members.some(
          (m) => m.name?.trim().toLowerCase() === resolvedNameLower
        )
      ) {
        throw new ConflictError(
          `A member named "${person.name}" is already in this group. Please use a distinct name.`
        );
      }

      // Re-read inside the transaction: `person` came from an upsert outside it.
      const freshPerson =
        (await Person.findById(person._id)
          .select("publicKeys passkeys recoveryCodes")
          .session(session)
          .lean()) ?? person;
      const joiner = await classifyJoiner(freshPerson, kid, Boolean(signer), session);
      if (joiner === "refused") {
        throw new ConflictError(EMAIL_IN_USE_MESSAGE, { code: EMAIL_IN_USE_CODE });
      }
      const trusted = joiner === "trusted";

      const deviceEntry = buildDeviceEntry(safeJwk, {
        kid,
        label,
        addedAt,
        trustedForAccount: trusted,
      });

      const conversion = existingGroup.directPairKey
        ? buildDirectConversionUpdate(existingGroup, person.name || input.name, null)
        : null;

      const nextGroup = await Group.findByIdAndUpdate(
        groupId,
        { $addToSet: { members: person._id }, ...(conversion ?? {}) },
        { returnDocument: 'after', session }
      )
        .select("-groupSecret")
        .populate<{ members: MemberDoc[] }>("members", "name upiId email")
        .lean();

      const existingBalance = await Balance.findOne({
        person: person._id,
        group: groupId,
      })
        .session(session)
        .lean();

      if (existingBalance) {
        const keys = Array.isArray(existingBalance.publicKeys)
          ? [...existingBalance.publicKeys]
          : [];
        const idx = keys.findIndex((k) => k?.kid === kid);
        if (idx >= 0) {
          keys[idx] = {
            ...keys[idx],
            ...deviceEntry,
            trustedForAccount: trusted || keys[idx].trustedForAccount === true,
          };
        } else {
          keys.push(deviceEntry);
        }
        await Balance.updateOne(
          { _id: existingBalance._id },
          {
            $set: {
              publicKeys: capGroupKeys(keys, [...(freshPerson.publicKeys ?? []), deviceEntry]).keys,
              claimToken: null,
              claimTokenExpiresAt: null,
            },
          },
          { session }
        );
      } else {
        await Balance.create(
          [
            {
              person: person._id,
              group: groupId,
              amount: 0,
              amountPaise: 0,
              publicKeys: [deviceEntry],
              claimToken: null,
              claimTokenExpiresAt: null,
            },
          ],
          { session }
        );
      }

      const ids = [
        ...((nextGroup?.members) || []).map((m) =>
          (m?._id ?? m).toString()
        ),
        personIdStr,
      ];

      return {
        updatedGroup: nextGroup,
        trustedForAccount: trusted,
        memberIds: ids,
        convertedFromDirect: Boolean(conversion),
      };
    }
  );

  const actor: QueryInvalidationActor = { personId: personIdStr, kid };
  emitGroupAndMembersInvalidation(memberIds, groupId, [], actor);

  groupLogger.info("group.member_joined", {
    groupId,
    personId: personIdStr,
    kid,
    trustedForAccount,
    convertedFromDirect,
  });

  return {
    personId: personIdStr,
    person: {
      _id: personIdStr,
      name: person.name,
      email: person.email,
    },
    trustedForAccount,
    group: updatedGroup ? formatSafeGroup(updatedGroup) : null,
  };
};

/** `code` values of the claim responses that ask the client to prove identity first. */
export const CLAIM_REQUIRES_DEVICE_APPROVAL = "CLAIM_REQUIRES_DEVICE_APPROVAL";
export const CLAIM_REQUIRES_EMAIL_VERIFICATION = "CLAIM_REQUIRES_EMAIL_VERIFICATION";
export const CLAIM_ACCOUNT_MISMATCH = "CLAIM_ACCOUNT_MISMATCH";
const INVALID_CLAIM_MESSAGE = "Invalid or already-claimed invite token.";

/** Loads the unclaimed seat behind a live claim token (lazily stamping legacy tokens). */
const loadClaimSeat = async (groupId: string, claimToken: string) => {
  const seat = await Balance.findOne({ group: groupId, claimToken })
    .select("person claimTokenExpiresAt")
    .lean();
  if (!seat) {
    throw new ForbiddenError(INVALID_CLAIM_MESSAGE);
  }
  let expiresAt = seat.claimTokenExpiresAt ? new Date(seat.claimTokenExpiresAt) : null;
  if (!expiresAt) {
    // Legacy token issued before expiry existed: stamp lazily so it keeps working for one TTL.
    expiresAt = newClaimTokenExpiry();
    await Balance.updateOne(
      { _id: seat._id, claimToken, claimTokenExpiresAt: { $in: [null] } },
      { $set: { claimTokenExpiresAt: expiresAt } }
    );
  } else if (expiresAt.getTime() <= Date.now()) {
    throw new ForbiddenError(CLAIM_TOKEN_EXPIRED_MESSAGE);
  }
  const person = await Person.findById(seat.person)
    .select("name email publicKeys passkeys recoveryCodes")
    .lean();
  if (!person || isDeletedAccountEmail(person.email)) {
    throw new ForbiddenError(INVALID_CLAIM_MESSAGE);
  }
  return { seat, person, expiresAt };
};

/**
 * What an anonymous holder of the group link + claim token sees before claiming: who the seat is
 * for, with the email masked. No UPI IDs, no account state.
 */
export const previewClaimToken = async (
  groupId: string,
  claimToken: string
): Promise<{ personId: string; name: string; maskedEmail: string; expiresAt: Date }> => {
  const { person, expiresAt } = await loadClaimSeat(groupId, claimToken);
  return {
    personId: String(person._id),
    name: person.name,
    maskedEmail: maskEmail(person.email),
    expiresAt,
  };
};

export type ClaimResult = {
  status: "claimed";
  personId: string;
  person: { _id: string; name: string; email: string };
  trustedForAccount: true;
  /** Groups this device can now open (this one, or every group after an email proof). */
  groups: { groupId: string; groupSecret: string }[];
  emailVerified: boolean;
  replacedDevices: boolean;
};

/**
 * Claims an invitee's seat. A claim link only says WHICH seat; it never proves who the caller is.
 * Identity comes from exactly one of:
 *  (a) a request signed by a trusted account key of the invitee (that device is already signed in
 *      as the invitee) whose email is verified: the key is bound to this group's seat, nothing else
 *      changes (an unverified account gets CLAIM_REQUIRES_EMAIL_VERIFICATION: verify, then retry);
 *  (b) an `emailProofToken` (purpose sign_in) for the invitee's email: same rules as
 *      POST /users + proof (signInWithEmailProof): a placeholder becomes a verified account with this
 *      key; an unverified account with other devices needs `replaceExistingDevices` (409 otherwise);
 *      a verified account with credentials needs device approval.
 * Otherwise nothing is written and the client is told what to do next (409 with a `code`):
 *  - invitee already has an account            -> CLAIM_REQUIRES_DEVICE_APPROVAL (sign in, then retry signed);
 *  - invitee never signed in                    -> CLAIM_REQUIRES_EMAIL_VERIFICATION (email code, retry with proof);
 *  - signed by a different account              -> CLAIM_ACCOUNT_MISMATCH (switch account).
 * The token stays valid in those cases so the retry can use it.
 */
export const claimMemberToken = async (
  groupId: string,
  claimToken: string,
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  opts: {
    signer?: { personId: string; kid: string };
    emailProofToken?: string;
    replaceExistingDevices?: boolean;
  } = {}
): Promise<ClaimResult> => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const { seat, person } = await loadClaimSeat(groupId, claimToken);
  const personIdStr = String(person._id);
  const maskedEmail = maskEmail(person.email);
  const label = (deviceLabel || "Primary device").slice(0, 60);
  const personSummary = { _id: personIdStr, name: person.name, email: person.email };

  if (opts.signer) {
    if (opts.signer.kid !== kid) {
      throw new BadRequestError("publicKeyJwk must be the key that signed this request.");
    }
    if (opts.signer.personId !== personIdStr) {
      throw new ConflictError(
        `This invite is for ${maskedEmail}. Switch to that account on this device to accept it.`,
        { code: CLAIM_ACCOUNT_MISMATCH, maskedEmail }
      );
    }
    // An unverified (pre-verification) account has not proven it owns this email, and the seat
    // was offered to that email: same gate as unlock-invited. Verify the email, then retry.
    const verified = await Person.findById(personIdStr).select("emailVerifiedAt publicKeys").lean();
    if (!verified?.emailVerifiedAt) {
      throw new ConflictError(
        `Confirm that ${maskedEmail} is your email to accept this invite.`,
        { code: CLAIM_REQUIRES_EMAIL_VERIFICATION, maskedEmail }
      );
    }
    // (a) The invitee's own signed-in, verified device: bind it to this seat.
    const balance = await Balance.findOne({ _id: seat._id }).select("publicKeys").lean();
    const keys = (Array.isArray(balance?.publicKeys) ? balance!.publicKeys : []).filter(
      (k) => k?.kid !== kid
    );
    const deviceEntry = buildDeviceEntry(safeJwk, { kid, label, trustedForAccount: true });
    keys.push(deviceEntry);
    const claimed = await Balance.findOneAndUpdate(
      { _id: seat._id, claimToken, claimTokenExpiresAt: { $gt: new Date() } },
      { $set: { claimToken: null, claimTokenExpiresAt: null, publicKeys: capGroupKeys(keys, [...(verified.publicKeys ?? []), deviceEntry]).keys } },
      { returnDocument: "after" }
    );
    if (!claimed) throw new ForbiddenError(INVALID_CLAIM_MESSAGE);
    const group = await Group.findById(groupId).select("+groupSecret").lean();
    emitGroupAndMembersInvalidation(
      ((group?.members) || []).map((m) => String(m)),
      groupId,
      [["group", groupId, "devices"]],
      { personId: personIdStr, kid }
    );
    groupLogger.info("group.member_token_claimed", { groupId, personId: personIdStr, kid, via: "signed" });
    return {
      status: "claimed",
      personId: personIdStr,
      person: personSummary,
      trustedForAccount: true,
      groups: group?.groupSecret ? [{ groupId, groupSecret: group.groupSecret }] : [],
      emailVerified: true,
      replacedDevices: false,
    };
  }

  if (opts.emailProofToken) {
    // (b) Proof of the invitee's inbox: the shared sign-in rules decide (create/bind/409/approval).
    const result = await signInWithEmailProof({
      name: person.name,
      email: person.email,
      publicKeyJwk,
      deviceLabel: label,
      emailProofToken: opts.emailProofToken,
      replaceExistingDevices: opts.replaceExistingDevices,
    });
    if (result.status === "requires_device_approval") {
      throw new ConflictError(
        `This invite is for an existing Splitr account (${maskedEmail}). Approve this device from one of its signed-in devices, then open the invite again.`,
        { code: CLAIM_REQUIRES_DEVICE_APPROVAL, maskedEmail }
      );
    }
    // The key is now an account key and was authorized in every group (this seat included).
    await Balance.updateOne(
      { _id: seat._id, claimToken },
      { $set: { claimToken: null, claimTokenExpiresAt: null } }
    );
    groupLogger.info("group.member_token_claimed", { groupId, personId: personIdStr, kid, via: "email_proof" });
    return {
      status: "claimed",
      personId: personIdStr,
      person: personSummary,
      trustedForAccount: true,
      groups: result.groups,
      emailVerified: true,
      replacedDevices: result.replacedDevices,
    };
  }

  if (personHasAccountCredentials(person)) {
    throw new ConflictError(
      `This invite is for an existing Splitr account (${maskedEmail}). Sign in to it on this device, then open the invite again.`,
      { code: CLAIM_REQUIRES_DEVICE_APPROVAL, maskedEmail }
    );
  }
  throw new ConflictError(
    `Confirm that ${maskedEmail} is your email to accept this invite.`,
    { code: CLAIM_REQUIRES_EMAIL_VERIFICATION, maskedEmail }
  );
};

/**
 * Group Owner Kick: Removes a member from the group if their net balance is settled (0).
 * Keeps historical expenses intact for audit and revokes all of the removed member's device keys.
 */
/**
 * Called inside the leave/kick transaction. Pending ledger items can no longer be resolved
 * correctly once a party has left (confirming them would move a non-member's balance), so:
 * - pending settlements where the departing member is debtor or creditor -> 'cancelled'
 * - pending expenses that reference the departing member (creator, payer or split) -> 'rejected'
 * Confirmed/active history is never touched.
 */
export const closePendingLedgerItemsForDeparture = async (
  groupId: string,
  personId: string,
  session: mongoose.ClientSession
): Promise<void> => {
  const now = new Date();
  await Settlement.updateMany(
    {
      group: groupId,
      status: "pending",
      $or: [{ from: personId }, { to: personId }],
    },
    { $set: { status: "cancelled", respondedAt: now } },
    { session }
  );

  const pendingExpenses = await Expense.find({ group: groupId, status: "pending" })
    .select("_id paid_by created_by pendingPayerIds split_details")
    .session(session)
    .lean();
  const refersTo = (v: unknown) => v != null && String((v as { _id?: unknown })?._id ?? v) === personId;
  const affectedIds = pendingExpenses
    .filter(
      (e) =>
        refersTo(e.paid_by) ||
        refersTo(e.created_by) ||
        (Array.isArray(e.pendingPayerIds) && e.pendingPayerIds.some(refersTo)) ||
        (Array.isArray(e.split_details) && e.split_details.some((s) => refersTo(s?.id)))
    )
    .map((e) => e._id);
  if (affectedIds.length > 0) {
    await Expense.updateMany(
      { _id: { $in: affectedIds } },
      {
        $set: {
          status: "rejected",
          pendingPayerIds: [],
          rejectedReason: "A member involved in this expense left the group.",
          rejectedAt: now,
        },
      },
      { session }
    );
  }
};

export const kickMember = async (
  groupId: string,
  ownerPersonId: string,
  targetPersonId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const remainingMemberIds = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner !== ownerPersonId) {
      throw new ForbiddenError("Only the group owner can remove members.");
    }

    if (targetPersonId === ownerPersonId) {
      throw new BadRequestError("The group owner cannot remove themselves.");
    }

    if (group.directPairKey && group.members.length <= 2) {
      throw new BadRequestError(DIRECT_LEDGER_KICK_MESSAGE);
    }

    const isMember = group.members.some((m) => m.toString() === targetPersonId);
    if (!isMember) {
      throw new NotFoundError("Target person is not a member of this group.");
    }

    const balance = await Balance.findOne({
      group: groupId,
      person: targetPersonId,
    }).session(session);
    if (balance && Math.abs(readPaise(balance)) >= 1) {
      throw new BadRequestError(
        "Cannot remove a member with an unsettled balance. Please settle up first."
      );
    }

    group.members = group.members.filter(
      (m) => m.toString() !== targetPersonId
    );
    if (group.kittyHolder?.toString() === targetPersonId) {
      group.kittyHolder = null;
      pushKittyLog(group, { type: "holder_cleared", holderId: null, by: ownerPersonId });
    }
    // Rotate groupSecret so the removed member immediately loses read and enrollment access
    group.groupSecret = randomUUID();
    group.groupSecretExpiresAt = newGroupInviteExpiry();
    // A stale pair key on a >2-member group (pre-conversion data) no longer describes a 1:1.
    if (group.directPairKey) group.directPairKey = undefined;
    await group.save({ session });
    await closePendingLedgerItemsForDeparture(groupId, targetPersonId, session);

    if (balance) {
      balance.publicKeys = [];
      balance.claimToken = null;
      balance.claimTokenExpiresAt = null;
      balance.deviceLinkToken = null;
      balance.deviceLinkExpiresAt = null;
      balance.markModified("publicKeys");
      await balance.save({ session });
    }

    return group.members.map((m) => m.toString());
  });

  notifyGroupKicked(targetPersonId, groupId);
  emitGroupAndMembersInvalidation(
    remainingMemberIds,
    groupId,
    [
      ["group", groupId, "balances"],
      ["group", groupId, "expenses"],
      ["group", groupId, "settlements"],
      ["group", groupId, "settlementsHistory"],
    ],
    actor
  );
  notifyQueryInvalidation(
    [targetPersonId],
    [["user", targetPersonId, "groups"]],
    actor
  );

  groupLogger.info("group.member_kicked", {
    groupId,
    ownerPersonId,
    targetPersonId,
  });
};

/**
 * Allows a settled non-owner member to leave a non-direct group.
 * Rotates groupSecret, revokes the member's group device keys, and retains historical balance/expenses.
 */
export const leaveGroup = async (
  groupId: string,
  personId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const remainingMemberIds = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    if (group.directPairKey && group.members.length <= 2) {
      throw new BadRequestError(DIRECT_LEDGER_LEAVE_MESSAGE);
    }

    const isMember = group.members.some((m) => m.toString() === personId);
    if (!isMember) {
      throw new NotFoundError("You are not a member of this group.");
    }

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    if (effectiveOwner === personId) {
      throw new BadRequestError(
        "Transfer ownership before leaving, or archive the group."
      );
    }

    const balance = await Balance.findOne({
      group: groupId,
      person: personId,
    }).session(session);
    if (balance && Math.abs(readPaise(balance)) >= 1) {
      throw new BadRequestError(
        "Cannot leave a group with an unsettled balance. Please settle up first."
      );
    }

    group.members = group.members.filter((m) => m.toString() !== personId);
    if (group.kittyHolder?.toString() === personId) {
      group.kittyHolder = null;
      pushKittyLog(group, { type: "holder_cleared", holderId: null, by: personId });
    }
    group.groupSecret = randomUUID();
    group.groupSecretExpiresAt = newGroupInviteExpiry();
    if (group.directPairKey) group.directPairKey = undefined;
    await group.save({ session });
    await closePendingLedgerItemsForDeparture(groupId, personId, session);

    if (balance) {
      balance.publicKeys = [];
      balance.claimToken = null;
      balance.claimTokenExpiresAt = null;
      balance.deviceLinkToken = null;
      balance.deviceLinkExpiresAt = null;
      balance.markModified("publicKeys");
      await balance.save({ session });
    }

    return group.members.map((m) => m.toString());
  });

  notifyGroupKicked(personId, groupId);
  emitGroupAndMembersInvalidation(
    remainingMemberIds,
    groupId,
    [
      ["group", groupId, "balances"],
      ["group", groupId, "expenses"],
      ["group", groupId, "settlements"],
      ["group", groupId, "settlementsHistory"],
    ],
    actor
  );
  notifyQueryInvalidation(
    [personId],
    [["user", personId, "groups"]],
    actor
  );

  groupLogger.info("group.member_left", {
    groupId,
    personId,
  });
};

/**
 * Issues a fresh one-time claim link token (new token, new expiry) for a member who has not
 * claimed their seat yet. Any previously shared token for the slot stops working.
 * Any member may do this: a claim link only points at a seat, claiming it still needs the
 * invitee's own identity (signed-in device or email code), so the link is not a credential.
 * Rate-limited per group + invitee. Registered users get `claimToken: null`: they unlock the
 * group from their own device.
 */
export const INVITE_REISSUE_RATE_LIMITED_CODE = "INVITE_REISSUE_RATE_LIMITED";
export const MAX_INVITE_REISSUES_PER_WINDOW = 5;
export const INVITE_REISSUE_WINDOW_MS = 60 * 60 * 1000;

export const inviteMember = async (
  groupId: string,
  personId: string,
  actorPersonId: string
): Promise<{ claimToken: string | null; expiresAt: Date | null; message?: string }> => {
  const group = await Group.findOne({ _id: groupId, members: personId }).select("_id").lean();
  if (!group) throw new NotFoundError("Member not found in this group.");

  const balance = await Balance.findOne({ person: personId, group: groupId })
    .select("publicKeys")
    .lean();

  if (Array.isArray(balance?.publicKeys) && balance!.publicKeys!.length > 0) {
    throw new ConflictError("This member has already claimed their seat.");
  }

  const target = await Person.findById(personId).select("email").lean();
  if (!target || isDeletedAccountEmail(target.email)) {
    throw new BadRequestError(DELETED_EMAIL_REJECTION);
  }

  const reissues = await getCoordinationAdapter().incrementWindow(
    `invite-reissue:${groupId}:${personId}`,
    INVITE_REISSUE_WINDOW_MS
  );
  if (reissues > MAX_INVITE_REISSUES_PER_WINDOW) {
    throw new TooManyRequestsError(
      "Too many new invite links for this member. Please try again later.",
      {
        code: INVITE_REISSUE_RATE_LIMITED_CODE,
        retryAfterSeconds: Math.ceil(INVITE_REISSUE_WINDOW_MS / 1000),
      }
    );
  }

  if (balance) {
    await Balance.updateOne(
      { _id: balance._id },
      { $set: { claimToken: null, claimTokenExpiresAt: null } }
    );
  }
  const issued = await issueOneTimeClaimTokenWithExpiry(personId, groupId);
  groupLogger.info("group.member_invite_reissued", {
    groupId,
    personId,
    actorPersonId,
    issued: Boolean(issued.claimToken),
  });
  if (!issued.claimToken) {
    return {
      claimToken: null,
      expiresAt: null,
      message: "This member has an account and can unlock the group from their own device.",
    };
  }
  return { claimToken: issued.claimToken, expiresAt: issued.expiresAt };
};
