import { randomUUID } from 'crypto';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Expense } from '@/models/expenses';
import { Group, pushKittyLog } from '@/models/group';
import { Nudge } from '@/models/nudge';
import { Settlement } from '@/models/settlement';
import { Person, IPerson } from '@/models/user';
import { cancelAccountLinks } from '@/services/deviceAuth/accountLinks';
import { announceAccountAccess } from '@/services/accountAlerts';
import {
  clearPendingApprovalsForPerson,
  completeTrustedDeviceRecovery,
} from '@/services/deviceAuth/approvals';
import { listAccountDevices } from '@/services/deviceAuth/devices';
import {
  assertDeviceChoice,
  authorizeKeyAcrossAllGroups,
  emitAccountInvalidation,
} from '@/services/deviceAuth/shared';
import {
  consumeEmailProof,
  invalidProofError,
  isEmailProofValid,
} from '@/services/emailVerification';
import { approveChange, maskRecoveryEmail, sendNotice } from '@/services/recoveryEmail';
import { sanitizePasskeySummary } from '@/services/passkey/config';
import { buildDeletedEmail, isDeletedAccountEmail } from '@/utils/accountConstants';
import { formatSafeMember, isDuplicateKeyError } from '@/services/group/shared';
import { closePendingLedgerItemsForDeparture } from '@/services/group/membership';
import { computeKid } from '@/utils/crypto';
import { runInTransaction } from '@/utils/db';
import { newGroupInviteExpiry } from '@/utils/inviteExpiry';
import { BadRequestError, ConflictError, NotFoundError } from '@/utils/errors';
import {
  DeviceLimitOptions,
  DeviceRevocationNotification,
  emitDeviceRevocationNotifications,
  parsePublicKeyJwk,
  recordDeviceRevocations,
} from '@/utils/deviceKeys';
import { logger } from '@/utils/logger';
import { fromPaise, readPaise } from '@/utils/money';
import {
  notifyAccountDeleted,
  notifyDeviceRevoked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';
import type { Jwk } from '@/utils/crypto';
import type { KeyEntry } from '@/utils/deviceKeys';
import type { BalanceKeyOp } from '@/utils/deviceKeys';
import type { OneMoreStep } from '@contract/index';

/** A person as `.populate()` returns them: only the selected fields. */
type PopulatedPerson = { _id: mongoose.Types.ObjectId; name?: string; email?: string; upiId?: string | null };
type PopulatedSplit = { id: PopulatedPerson; share: number; sharePaise?: number };

const userLogger = logger.child({ component: 'user' });

/**
 * Picks the new owner after the current owner's account is deleted: the longest-standing
 * remaining member, i.e. the earliest entry in `group.members` (append-ordered on join) whose
 * account has not itself been deleted. `remainingMemberIds` must already exclude the deleting person.
 */
const pickLongestStandingSuccessorOwner = async (
  remainingMemberIds: string[],
  session: mongoose.ClientSession
): Promise<string | null> => {
  if (remainingMemberIds.length === 0) return null;
  const people = await Person.find({ _id: { $in: remainingMemberIds } })
    .select('email')
    .session(session)
    .lean();
  const deleted = new Set(
    people.filter((p) => isDeletedAccountEmail(p.email)).map((p) => String(p._id))
  );
  return remainingMemberIds.find((id) => !deleted.has(id)) ?? null;
};

export interface CreatePersonInput {
  name: string;
  email: string;
  publicKeyJwk?: Jwk;
  deviceLabel?: string;
  /** Terms version shown on the welcome screen; only persisted once a key is bound with email proof. */
  acceptedTermsVersion?: string;
}

/**
 * Records that the account holder accepted `version` of the Terms. Monotonic: an equal or older
 * version never overwrites a newer one. Callers must only invoke this when the request provably
 * comes from the account holder (new account, or a verified trusted device key).
 */
export const recordTermsAcceptance = async (personId: string, version: string): Promise<void> => {
  await Person.updateOne(
    {
      _id: personId,
      $or: [{ termsAcceptedVersion: null }, { termsAcceptedVersion: { $lt: version } }],
    },
    { $set: { termsAcceptedVersion: version, termsAcceptedAt: new Date() } }
  );
};

/**
 * Finds or creates the Person for `email` WITHOUT binding any device key. A key is only ever
 * attached to an account through a proof of email ownership (`signInWithEmailProof`) or an existing
 * trusted credential (device approval, account link, passkey, recovery code); a self-asserted email
 * alone must never make the caller an account holder (account squatting).
 * `publicKeyJwk` is still validated so malformed keys keep failing with 400; the caller learns
 * `keyRegistered` by checking whether that key is already one of the account's keys.
 */
export const createPerson = async (
  personData: CreatePersonInput,
  opts: { createIfMissing?: boolean } = {}
): Promise<IPerson> => {
  const email = personData.email.trim().toLowerCase();
  const name = personData.name.trim();

  if (personData.publicKeyJwk) {
    parsePublicKeyJwk(personData.publicKeyJwk);
  }

  let person: IPerson | null = null;
  try {
    if (opts.createIfMissing === false) {
      // Anonymous POST /users without a proof: never write. Creating a placeholder here would let
      // anyone pre-register any address (and choose its display name) without owning the inbox.
      person = await Person.findOne({ email });
      if (!person) return { name, email, publicKeys: [] } as unknown as IPerson;
    } else {
      // Mongoose's own generics for this call recurse past the compiler's depth limit.
      const upsert = Person as unknown as {
        findOneAndUpdate(filter: object, update: object, options: object): Promise<IPerson | null>;
      };
      person = await upsert.findOneAndUpdate(
        { email },
        { $setOnInsert: { name, email } },
        { upsert: true, returnDocument: 'after' }
      );
    }
  } catch (err) {
    if ((err as { code?: number } | null)?.code === 11000) {
      const existing = await Person.findOne({ email });
      if (existing) {
        userLogger.debug('user.create_person_duplicate_resolved', {
          personId: existing._id?.toString(),
        });
        person = existing;
      } else {
        throw err;
      }
    } else {
      throw err;
    }
  }

  const reqKid = personData.publicKeyJwk ? computeKid(personData.publicKeyJwk) : null;
  const keyRegistered = Boolean(
    reqKid &&
      person &&
      Array.isArray(person.publicKeys) &&
      person.publicKeys.some((k) => k?.kid === reqKid)
  );
  userLogger.info('user.person_upserted', {
    personId: person?._id?.toString(),
    keyRegistered,
  });

  if (!keyRegistered && person) {
    // Not the account holder's device: never hand back stored profile fields (name masked).
    const plain =
      typeof person.toObject === 'function'
        ? person.toObject()
        : { ...person };
    plain.name = name;
    return plain as IPerson;
  }

  return person!;
};

export const EMAIL_ACCOUNT_HAS_OTHER_DEVICES = 'EMAIL_ACCOUNT_HAS_OTHER_DEVICES';

export interface EmailProofSignInInput {
  name: string;
  email: string;
  publicKeyJwk: Jwk;
  deviceLabel?: string;
  acceptedTermsVersion?: string;
  /** Single-use proof (purpose `sign_in`) from POST /users/email-code/verify for this exact email. */
  emailProofToken: string;
  /** Explicit consent to sign out every other device, passkey and recovery code of the account. */
  replaceExistingDevices?: boolean;
}

export type EmailProofSignInResult =
  | {
      status: 'registered';
      person: { _id: string; name: string; email: string; upiId: string | null };
      groups: { groupId: string; groupSecret: string }[];
      created: boolean;
      replacedDevices: boolean;
      /** Label of the device that made room for this one on a full account. */
      removedDevice?: string;
    }
  | { status: 'one_more_step'; oneMoreStep: OneMoreStep };

const canonicalKidOf = (entry: KeyEntry | null | undefined): string | null => {
  const jwk = entry?.jwk || entry;
  return jwk?.x && jwk?.y ? computeKid(jwk) : null;
};

type BindingPlan =
  | { kind: 'one_more_step'; oneMoreStep: OneMoreStep }
  | { kind: 'add_device'; personId: string }
  | { kind: 'already_bound'; personId: string }
  | {
      kind: 'rebind';
      personId: string;
      hasAccountCredentials: boolean;
      /** Every other device key on the account (Person + all Balances), canonical kid -> jwk. */
      others: Map<string, Jwk | null>;
      balanceOps: BalanceKeyOp[];
      passkeyCount: number;
      hasRecoveryCodes: boolean;
      /** Set by whoever held this account while its email was unproven; the inbox owner drops it. */
      untrustedRecoveryEmail: string | null;
      /** True when binding would revoke anything (other keys, passkeys or recovery codes). */
      replaced: boolean;
    };

async function loadBindingPlan(
  email: string,
  kid: string,
  session?: mongoose.ClientSession
): Promise<BindingPlan> {
  const personQuery = Person.findOne({ email }).select(
    'publicKeys passkeys recoveryCodes emailVerifiedAt recoveryEmail'
  );
  if (session) personQuery.session(session);
  const person = await personQuery.lean();
  if (!person) throw invalidProofError();
  const personId = String(person._id);
  const personKeys: KeyEntry[] = Array.isArray(person.publicKeys) ? person.publicKeys : [];
  if (personKeys.some((k) => k?.kid === kid || canonicalKidOf(k) === kid)) {
    return { kind: 'already_bound', personId };
  }
  const passkeyCount = Array.isArray(person.passkeys) ? person.passkeys.length : 0;
  const hasRecoveryCodes = Array.isArray(person.recoveryCodes) && person.recoveryCodes.length > 0;
  if (person.emailVerifiedAt) {
    // The one rule: only something the owner still has after losing every device asks for a second step.
    // A device, a passkey that lives on one device or a used-up code would lock out who lost it.
    const backupCode = (person.recoveryCodes ?? []).some((c) => !c.usedAt);
    const recoveryEmail = Boolean(person.recoveryEmail);
    if (backupCode || recoveryEmail || person.passkeys?.some((p) => p.backedUp)) {
      return {
        kind: 'one_more_step',
        oneMoreStep: {
          passkey: passkeyCount > 0,
          backupCode,
          recoveryEmail,
          otherDevice: personKeys.length > 0,
        },
      };
    }
    return { kind: 'add_device', personId };
  }
  const hasAccountCredentials = personKeys.length > 0 || passkeyCount > 0 || hasRecoveryCodes;

  const balanceQuery = Balance.find({ person: personId }).select('publicKeys');
  if (session) balanceQuery.session(session);
  const balances = await balanceQuery.lean();
  const others = new Map<string, Jwk | null>();
  for (const k of personKeys) {
    const ck = canonicalKidOf(k) ?? k?.kid;
    if (ck && ck !== kid) others.set(ck, (k?.jwk || k) ?? null);
  }
  const balanceOps: BalanceKeyOp[] = [];
  for (const b of balances) {
    const keys: KeyEntry[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
    for (const k of keys) {
      const ck = canonicalKidOf(k) ?? k?.kid;
      if (ck && ck !== kid && !others.has(ck)) others.set(ck, k?.jwk || null);
    }
    const kept = keys.filter((k) => canonicalKidOf(k) === kid);
    if (kept.length !== keys.length) {
      balanceOps.push({
        updateOne: { filter: { _id: b._id }, update: { $set: { publicKeys: kept } } },
      });
    }
  }
  return {
    kind: 'rebind',
    personId,
    hasAccountCredentials,
    others,
    balanceOps,
    passkeyCount,
    hasRecoveryCodes,
    untrustedRecoveryEmail: person.recoveryEmail ?? null,
    replaced: others.size > 0 || passkeyCount > 0 || hasRecoveryCodes,
  };
}

const otherDevicesConflict = (plan: {
  others: Map<string, unknown>;
  passkeyCount: number;
  hasRecoveryCodes: boolean;
}) =>
  new ConflictError(
    'This email already has Splitr signed in on other devices. Approve this device from one of them, or continue to sign them all out.',
    {
      code: EMAIL_ACCOUNT_HAS_OTHER_DEVICES,
      otherDeviceCount: plan.others.size,
      passkeyCount: plan.passkeyCount,
      hasRecoveryCodes: plan.hasRecoveryCodes,
    }
  );

/**
 * Binds the caller's device key to the account for `email` after the caller proved they control
 * that inbox. Rules (see docs/EMAIL_VERIFICATION.md):
 *  - no account yet                       -> create it, verified, with this key;
 *  - this key is already an account key   -> just mark the email verified;
 *  - verified, with a synced passkey, an unused backup code or a recovery email
 *                                         -> no change; `oneMoreStep` says what can finish the sign-in;
 *  - verified without any of those        -> add this device, keep the others, tell the owner;
 *  - otherwise (placeholder, claim-only, or a legacy/squatted unverified account)
 *                                         -> the inbox owner wins: this key becomes the ONLY device,
 *    every other device key, passkey and recovery code is revoked and the UPI ID is cleared. If
 *    anything would be revoked the caller must send `replaceExistingDevices: true` (409 otherwise;
 *    the proof is not consumed so the retry can reuse it).
 */
export const signInWithEmailProof = async (
  input: EmailProofSignInInput,
  limit: DeviceLimitOptions = {}
): Promise<EmailProofSignInResult> => {
  const email = input.email.trim().toLowerCase();
  const name = input.name.trim();
  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);
  const label = (input.deviceLabel || 'Primary device').slice(0, 60);
  const entry = { kid, jwk: safeJwk, label, addedAt: new Date().toISOString() };

  if (
    isDeletedAccountEmail(email) ||
    !(await isEmailProofValid(input.emailProofToken, email, 'sign_in'))
  ) {
    throw invalidProofError();
  }

  const finish = async (
    personId: string,
    revocations: DeviceRevocationNotification[],
    created: boolean,
    replacedDevices: boolean,
    added?: Awaited<ReturnType<typeof completeTrustedDeviceRecovery>>
  ): Promise<EmailProofSignInResult> => {
    if (revocations.length > 0) emitDeviceRevocationNotifications(personId, revocations);
    if (replacedDevices) {
      await clearPendingApprovalsForPerson(personId, { personId, kid });
      await cancelAccountLinks(personId);
    }
    const { secrets } = added ?? (await authorizeKeyAcrossAllGroups(personId, safeJwk, label));
    emitAccountInvalidation(personId, { personId, kid });
    const fresh = await Person.findById(personId).select('name email upiId').lean();
    userLogger.info('user.email_proof_sign_in', {
      personId,
      kid,
      created,
      replacedDevices,
      revokedCount: revocations.length,
      groupCount: secrets.length,
    });
    return {
      status: 'registered',
      person: {
        _id: personId,
        name: fresh?.name ?? name,
        email: fresh?.email ?? email,
        upiId: fresh?.upiId ?? null,
      },
      groups: secrets,
      created,
      replacedDevices,
      removedDevice: added?.removedDevice,
    };
  };

  if (!(await Person.exists({ email }))) {
    try {
      const createdId = await runInTransaction(async (session) => {
        await consumeEmailProof(input.emailProofToken, email, 'sign_in', session);
        const now = new Date();
        const [doc] = await Person.create(
          [
            {
              name,
              email,
              publicKeys: [entry],
              emailVerifiedAt: now,
              ...(input.acceptedTermsVersion
                ? { termsAcceptedVersion: input.acceptedTermsVersion, termsAcceptedAt: now }
                : {}),
            },
          ],
          { session }
        );
        return String(doc._id);
      });
      return finish(createdId, [], true, false);
    } catch (err) {
      // Someone (e.g. an inviter) created a placeholder for this email meanwhile: the aborted
      // transaction left the proof unused, so apply the existing-account rules below instead.
      if (!isDuplicateKeyError(err)) throw err;
    }
  }

  // Read-only pre-check so the expected "approve instead" / 409 answers never open a transaction
  // (aborted transactions are reported as errors). The transaction re-plans on fresh data.
  const preview = await loadBindingPlan(email, kid);
  if (preview.kind === 'one_more_step') {
    return { status: 'one_more_step', oneMoreStep: preview.oneMoreStep };
  }
  if (preview.kind === 'add_device') {
    const { personId } = preview;
    await assertDeviceChoice(personId, kid, limit);
    const added = await completeTrustedDeviceRecovery(personId, safeJwk, label, [], limit, async (session) => {
      if ((await loadBindingPlan(email, kid, session)).kind !== 'add_device') {
        throw new ConflictError('This account was just changed. Please try again.');
      }
      await consumeEmailProof(input.emailProofToken, email, 'sign_in', session);
    });
    announceAccountAccess(personId, 'email_code_sign_in', kid);
    return finish(personId, [], false, false, added);
  }
  if (preview.kind === 'rebind' && preview.replaced && !input.replaceExistingDevices) {
    throw otherDevicesConflict(preview);
  }

  const outcome = await runInTransaction(async (session) => {
    const plan = await loadBindingPlan(email, kid, session);
    if (plan.kind === 'one_more_step' || plan.kind === 'add_device') {
      throw new ConflictError('This account was just changed. Please try again.');
    }
    await consumeEmailProof(input.emailProofToken, email, 'sign_in', session);
    if (plan.kind === 'already_bound') {
      await Person.updateOne(
        { _id: plan.personId, emailVerifiedAt: null },
        { $set: { emailVerifiedAt: new Date() } },
        { session }
      );
      return {
        kind: 'bound' as const,
        personId: plan.personId,
        revocations: [],
        replaced: false,
        droppedRecoveryEmail: null,
      };
    }
    if (plan.replaced && !input.replaceExistingDevices) {
      throw otherDevicesConflict(plan);
    }
    await Person.updateOne(
      { _id: plan.personId },
      {
        $set: {
          publicKeys: [entry],
          passkeys: [],
          recoveryCodes: [],
          recoveryCodesGeneratedAt: null,
          pushSubscriptions: [],
          emailVerifiedAt: new Date(),
          // Anything set through the replaced credentials (e.g. a squatter's UPI ID) is not trusted.
          ...(plan.hasAccountCredentials ? { upiId: null } : {}),
          ...(plan.untrustedRecoveryEmail ? { recoveryEmail: null, recoveryEmailAddedAt: null } : {}),
        },
      },
      { session }
    );
    if (plan.balanceOps.length > 0) {
      await Balance.bulkWrite(plan.balanceOps, { session });
    }
    const revocations =
      plan.others.size > 0
        ? await recordDeviceRevocations(
            plan.personId,
            Array.from(plan.others.entries()).map(([otherKid, jwk]) => ({
              kid: otherKid,
              jwk,
              removeFromPerson: false,
              reason: 'email_ownership_proven',
            })),
            session
          )
        : [];
    return {
      kind: 'bound' as const,
      personId: plan.personId,
      revocations,
      replaced: plan.replaced,
      droppedRecoveryEmail: plan.untrustedRecoveryEmail,
    };
  });

  if (outcome.replaced) {
    userLogger.warn('user.email_proof_replaced_devices', {
      personId: outcome.personId,
      revokedCount: outcome.revocations.length,
    });
  }
  if (outcome.droppedRecoveryEmail) {
    sendNotice(outcome.droppedRecoveryEmail, {
      kind: 'recovery_removed',
      to: 'recovery',
      account: maskRecoveryEmail(email),
      recovery: maskRecoveryEmail(outcome.droppedRecoveryEmail),
    });
  }
  return finish(outcome.personId, outcome.revocations, false, outcome.replaced);
};

export interface PaginationOptions {
  paginated?: boolean;
  limit?: number;
  before?: string;
}

/**
 * Groups this person belongs to but cannot unlock yet because they only reached them through an
 * email invite and have not verified that email (see authorizeKeyAcrossAllGroups).
 */
const findEmailLockedGroupIds = async (personId: string, groups: Array<{ _id: mongoose.Types.ObjectId }>): Promise<Set<string>> => {
  const locked = new Set<string>();
  if (groups.length === 0) return locked;
  const person = await Person.findById(personId).select('emailVerifiedAt').lean();
  if (!person || person.emailVerifiedAt) return locked;
  const accessed = await Balance.find({
    person: personId,
    group: { $in: groups.map((g) => g._id) },
    'publicKeys.0': { $exists: true },
  })
    .select('group')
    .lean();
  const accessedIds = new Set((accessed || []).map((b) => String(b.group)));
  for (const g of groups) {
    if (!accessedIds.has(String(g._id))) locked.add(String(g._id));
  }
  return locked;
};

export const getMyGroups = async (personId: string, opts?: PaginationOptions) => {
  let locked = new Set<string>();
  const mapGroup = <
    T extends {
      _id: unknown;
      members?: unknown;
      archivedAt?: Date | null;
      directPairKey?: string;
      kittyEnabled?: boolean;
      kittyHolder?: unknown;
    },
  >(
    g: T
  ) => {
    const isLocked = locked.has(String(g._id));
    return {
      ...g,
      members: Array.isArray(g.members)
        ? g.members.map((m) => {
            const safe: Record<string, unknown> = formatSafeMember(m);
            // Until the email is verified, an invited-only group reveals no payment handles.
            if (isLocked) delete safe.upiId;
            return safe;
          })
        : [],
      archivedAt: g.archivedAt ?? null,
      isDirect: Boolean(g.directPairKey),
      kittyEnabled: Boolean(g.kittyEnabled),
      kittyHolder: g.kittyHolder ?? null,
      ...(isLocked ? { emailVerificationRequired: true } : {}),
    };
  };

  const usePagination =
    Boolean(opts?.paginated) || opts?.limit !== undefined || opts?.before !== undefined;
  if (!usePagination) {
    const query = Group.find({ members: personId })
      .select('-groupSecret')
      .populate<{ members: PopulatedPerson[] }>('members', 'name _id upiId email');
    if (typeof query.limit === 'function') {
      query.limit(200);
    }
    const groups = (await query.lean()) || [];
    locked = await findEmailLockedGroupIds(personId, groups);
    return groups.map(mapGroup);
  }

  const filter: Record<string, unknown> = { members: personId };
  if (opts?.before !== undefined) {
    if (!/^[a-f\d]{24}$/i.test(opts.before)) {
      throw new BadRequestError('Invalid pagination cursor.');
    }
    filter._id = { $lt: opts.before };
  }
  const pageSize = Math.min(Math.max(opts?.limit || 50, 1), 100);
  const rows = await Group.find(filter)
    .sort({ _id: -1 })
    .limit(pageSize + 1)
    .select('-groupSecret')
    .populate<{ members: PopulatedPerson[] }>('members', 'name _id upiId email')
    .lean();

  locked = await findEmailLockedGroupIds(personId, rows || []);
  const list = (rows || []).map(mapGroup);
  const hasMore = list.length > pageSize;
  const items = hasMore ? list.slice(0, pageSize) : list;
  const nextCursor = hasMore && items.length > 0 ? String(items[items.length - 1]._id) : null;
  return { items, nextCursor, hasMore };
};

/** Public shape returned by a self-rename. Deliberately excludes every account-level field. */
export type RenamedPerson = { _id: string; name: string };

export const updatePersonName = async (
  personId: string,
  name: string,
  _groupId?: string,
  actor?: QueryInvalidationActor
): Promise<RenamedPerson | null> => {
  const trimmed = name.trim();
  const lower = trimmed.toLowerCase();

  // Prevent duplicate display names across all groups the user belongs to (Person.name is global)
  const groupsQuery = Group.find({ members: personId }).populate<{ members: PopulatedPerson[] }>('members', 'name');
  if (typeof groupsQuery.limit === 'function') {
    groupsQuery.limit(200);
  }
  const groups = await groupsQuery.lean();
  for (const g of groups) {
    const conflict = g.members.some(
      (m) => m._id.toString() !== personId && m.name?.trim().toLowerCase() === lower
    );
    if (conflict) {
      userLogger.warn('user.name_update_conflict', {
        personId,
        conflictGroupId: g._id?.toString(),
      });
      throw new ConflictError(`Another member in "${g.name}" already uses the name "${trimmed}".`);
    }
  }

  const doc = await Person.findByIdAndUpdate(
    personId,
    { name: trimmed },
    { returnDocument: 'after', projection: { _id: 1, name: 1 } }
  );
  if (!doc) return null;
  // Minimal projection only: this result is returned to (and idempotency-cached for) a group-scoped
  // route, so it must never carry email, publicKeys, passkeys or recovery-code metadata.
  const updated: RenamedPerson = { _id: String(doc._id), name: doc.name };

  const keysByMember = new Map<string, string[][]>();
  for (const g of groups) {
    const gid = g._id.toString();
    const groupKeys: string[][] = [
      ['group', gid, 'detail'],
      ['group', gid, 'expenses'],
      ['group', gid, 'balances'],
      ['group', gid, 'settlements'],
      ['group', gid, 'settlementsHistory'],
    ];
    for (const m of g.members || []) {
      const mId = (m?._id ?? m).toString();
      const existingKeys = keysByMember.get(mId) || [];
      existingKeys.push(...groupKeys);
      keysByMember.set(mId, existingKeys);
    }
  }

  for (const [mId, keys] of keysByMember.entries()) {
    keys.push(['user', mId, 'groups']);
    notifyQueryInvalidation([mId], keys, actor);
  }

  userLogger.info('user.name_updated', {
    personId,
    groupCount: groups.length,
  });

  return updated;
};

export const updatePersonUpi = async (
  personId: string,
  upiId: string,
  actor?: QueryInvalidationActor
): Promise<{ upiId: string | null } | null> => {
  const trimmed = upiId.trim();
  const normalized = trimmed === '' ? null : trimmed;

  const updated = await Person.findByIdAndUpdate(
    personId,
    { upiId: normalized },
    { returnDocument: 'after' }
  );
  if (!updated) return null;

  const groupsQuery = Group.find({ members: personId }).select('_id members');
  if (typeof groupsQuery.limit === 'function') {
    groupsQuery.limit(200);
  }
  const groups = (await groupsQuery.lean()) || [];

  const keysByMember = new Map<string, string[][]>();
  keysByMember.set(personId, []);
  for (const g of groups) {
    const gid = g._id.toString();
    for (const m of g.members || []) {
      const mId = (m?._id ?? m).toString();
      const existingKeys = keysByMember.get(mId) || [];
      existingKeys.push(['group', gid, 'detail']);
      keysByMember.set(mId, existingKeys);
    }
  }

  for (const [mId, keys] of keysByMember.entries()) {
    keys.push(['user', mId, 'groups']);
    notifyQueryInvalidation([mId], keys, actor);
  }

  userLogger.info('user.upi_updated', {
    personId,
    hasUpi: Boolean(normalized),
    groupCount: groups.length,
  });

  return { upiId: updated.upiId ?? null };
};

export const exportMyData = async (personId: string) => {
  const person = await Person.findById(personId)
    .select(
      'name email upiId termsAcceptedVersion termsAcceptedAt passkeys.credentialId passkeys.label passkeys.backedUp passkeys.deviceType passkeys.createdAt passkeys.lastUsedAt createdAt recoveryEmailAddedAt recoveryEmail'
    )
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const [devices, groups, balances] = await Promise.all([
    listAccountDevices(personId),
    Group.find({ members: personId })
      .select('-groupSecret')
      .populate<{ members: PopulatedPerson[] }>('members', 'name _id upiId')
      .lean(),
    Balance.find({ person: personId })
      .select('group amount amountPaise')
      .lean(),
  ]);

  const balanceByGroup = new Map<string, number>();
  for (const b of balances || []) {
    balanceByGroup.set(b.group.toString(), fromPaise(readPaise(b)));
  }

  const groupIds = (groups || []).map((g) => g._id);
  const [rawExpenses, rawSettlements] =
    groupIds.length > 0
      ? await Promise.all([
          Expense.find({
            group: { $in: groupIds },
            deletedAt: null,
            $or: [{ paid_by: personId }, { created_by: personId }, { 'split_details.id': personId }],
          })
            .sort({ createdAt: -1, _id: -1 })
            .populate<{ paid_by: PopulatedPerson }>('paid_by', 'name')
            .populate<{ split_details: PopulatedSplit[] }>('split_details.id', 'name')
            .lean(),
          Settlement.find({ group: { $in: groupIds }, $or: [{ from: personId }, { to: personId }] })
            .sort({ settledAt: -1, _id: -1 })
            .populate<{ from: PopulatedPerson }>('from', 'name')
            .populate<{ to: PopulatedPerson }>('to', 'name')
            .lean(),
        ])
      : [[], []];

  const passkeys = Array.isArray(person.passkeys)
    ? person.passkeys.map(sanitizePasskeySummary)
    : [];

  const formattedGroups = (groups || []).map((g) => ({
    id: g._id.toString(),
    name: g.name,
    category: g.category,
    owner: g.owner ? g.owner.toString() : null,
    members: Array.isArray(g.members)
      ? g.members.map((m) => ({
          id: (m?._id ?? m).toString(),
          name: m?.name ?? 'Member',
          ...(m?.upiId ? { upiId: m.upiId } : {}),
        }))
      : [],
    archivedAt: g.archivedAt ?? null,
    kittyEnabled: Boolean(g.kittyEnabled),
    kittyHolder: g.kittyHolder ? g.kittyHolder.toString() : null,
    myBalance: balanceByGroup.get(g._id.toString()) ?? 0,
    createdAt: g.createdAt ?? null,
  }));

  const expenses = (rawExpenses || [])
    .map((e) => ({
      id: e._id.toString(),
      groupId: e.group.toString(),
      description: e.description,
      amount: fromPaise(readPaise(e)),
      paidBy: {
        id: (e.paid_by?._id ?? e.paid_by).toString(),
        name: e.paid_by?.name ?? 'Former member',
      },
      category: e.category ?? 'other',
      kind: e.kind ?? 'standard',
      source: e.source ?? 'personal',
      expenseDate: e.expenseDate ?? null,
      notes: e.notes ?? null,
      splitDetails: Array.isArray(e.split_details)
        ? e.split_details.map((s) => ({
            id: (s.id?._id ?? s.id).toString(),
            name: s.id?.name ?? 'Former member',
            share: fromPaise(readPaise(s)),
          }))
        : [],
      createdAt: e.createdAt ?? null,
    }));

  const settlements = (rawSettlements || [])
    .map((s) => ({
      id: s._id.toString(),
      groupId: s.group.toString(),
      from: {
        id: (s.from?._id ?? s.from).toString(),
        name: s.from?.name ?? 'Former member',
      },
      to: {
        id: (s.to?._id ?? s.to).toString(),
        name: s.to?.name ?? 'Former member',
      },
      amount: fromPaise(readPaise(s)),
      note: s.note ?? null,
      status: s.status ?? 'confirmed',
      settledAt: s.settledAt ?? null,
    }));

  userLogger.info('user.data_exported', {
    personId,
    groupCount: formattedGroups.length,
    expenseCount: expenses.length,
    settlementCount: settlements.length,
  });

  return {
    exportedAt: new Date().toISOString(),
    profile: {
      id: person._id.toString(),
      name: person.name,
      email: person.email,
      // Masked here too: the API never returns the full address.
      recoveryEmail: maskRecoveryEmail(person.recoveryEmail),
      recoveryEmailAddedAt: person.recoveryEmailAddedAt ?? null,
      upiId: person.upiId ?? null,
      createdAt: person.createdAt ?? null,
      termsAcceptedVersion: person.termsAcceptedVersion ?? null,
      termsAcceptedAt: person.termsAcceptedAt ?? null,
    },
    devices,
    passkeys,
    groups: formattedGroups,
    expenses,
    settlements,
  };
};

export const deleteMyAccount = async (
  personId: string,
  input: { confirmEmail: string; confirmUnsettled?: boolean; emailProofToken?: string },
  actor?: QueryInvalidationActor,
  /** Support verifies the person another way (docs/SUPPORT.md). Never set it from a request. */
  { skipEmailCode = false } = {}
) => {
  const person = await Person.findById(personId)
    .select('email emailVerifiedAt recoveryEmail recoveryEmailAddedAt name publicKeys')
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  if (input.confirmEmail.trim().toLowerCase() !== person.email.toLowerCase()) {
    throw new BadRequestError('Please enter your exact account email to confirm deletion.');
  }

  const [allBalances, memberGroupDocs] = await Promise.all([
    Balance.find({ person: personId }).select('group amount amountPaise').lean(),
    Group.find({ members: personId }).select('name').lean(),
  ]);

  const groupNameMap = new Map<string, string>();
  for (const g of memberGroupDocs || []) {
    groupNameMap.set(g._id.toString(), g.name);
  }
  const missingGroupIds = (allBalances || [])
    .map((b) => b.group.toString())
    .filter((gid) => !groupNameMap.has(gid));
  if (missingGroupIds.length > 0) {
    const extraGroups = await Group.find({ _id: { $in: missingGroupIds } })
      .select('name')
      .lean();
    for (const g of extraGroups || []) {
      groupNameMap.set(g._id.toString(), g.name);
    }
  }

  const unsettledGroups = (allBalances || [])
    .filter((b) => Math.abs(readPaise(b)) >= 1)
    .map((b) => ({
      groupId: b.group.toString(),
      groupName: groupNameMap.get(b.group.toString()) ?? 'Group',
      amount: fromPaise(readPaise(b)),
    }));

  if (unsettledGroups.length > 0 && !input.confirmUnsettled) {
    throw new ConflictError('You have unsettled balances in one or more groups.', {
      code: 'UNSETTLED_BALANCES',
      unsettledGroups,
    });
  }

  const useProof = skipEmailCode
    ? undefined
    : await approveChange(person, 'delete_account', input.emailProofToken);

  const personKids = Array.isArray(person.publicKeys)
    ? person.publicKeys.map((k) => k?.kid).filter((k): k is string => Boolean(k))
    : [];

  const groupInvalidations = await runInTransaction(async (session) => {
    await useProof?.(session);
    await Person.updateOne(
      { _id: personId },
      {
        $set: {
          name: 'Deleted user',
          email: buildDeletedEmail(personId),
          recoveryEmail: null,
          recoveryEmailAddedAt: null,
          upiId: null,
          publicKeys: [],
          passkeys: [],
          recoveryCodes: [],
          recoveryCodesGeneratedAt: null,
          pushSubscriptions: [],
          emailVerifiedAt: null,
        },
      },
      { session }
    );

    const txBalances = await Balance.find({ person: personId }).session(session);
    const nonZeroGroupIds = new Set<string>();
    for (const bal of txBalances) {
      if (Math.abs(readPaise(bal)) >= 1) {
        nonZeroGroupIds.add(bal.group.toString());
      }
      bal.publicKeys = [];
      bal.claimToken = null;
      bal.claimTokenExpiresAt = null;
      bal.deviceLinkToken = null;
      bal.deviceLinkExpiresAt = null;
      bal.deviceLinkTrusted = false;
      bal.markModified('publicKeys');
      await bal.save({ session });
    }

    const memberGroups = await Group.find({ members: personId }).session(session);
    const invalidations: { groupId: string; coMemberIds: string[] }[] = [];

    for (const group of memberGroups) {
      const gid = String(group._id);
      const coMemberIds = group.members
        .map((m) => m.toString())
        .filter((id) => id !== personId);
      invalidations.push({ groupId: gid, coMemberIds });
      await closePendingLedgerItemsForDeparture(gid, personId, session);

      // Generated group titles carry member names; deletion must take this one out of them.
      if (group.directPairKey) {
        // 1:1 titles can't be renamed by users, so rebuild it (the name in it may be an old one).
        const other = coMemberIds[0]
          ? await Person.findById(coMemberIds[0]).select('name').session(session).lean()
          : null;
        group.name = other ? `${other.name} & Deleted user` : 'Deleted user';
      } else if (group.convertedFromDirectAt) {
        group.name = group.name
          .split(/(, | & )/)
          .map((part) => (part === person.name ? 'Deleted user' : part))
          .join('');
      }

      if (!nonZeroGroupIds.has(gid)) {
        const remainingMembers = group.members.filter(
          (m) => m.toString() !== personId
        );
        group.members = remainingMembers;
        if (group.kittyHolder?.toString() === personId) {
          group.kittyHolder = null;
          pushKittyLog(group, { type: "holder_cleared", holderId: null, by: personId });
        }
        group.groupSecret = randomUUID();
        group.groupSecretExpiresAt = newGroupInviteExpiry();

        if (remainingMembers.length === 0) {
          group.archivedAt = group.archivedAt ?? new Date();
          group.owner = undefined;
        } else if (group.owner?.toString() === personId) {
          // Ownership passes to the longest-standing remaining member (earliest in `members`).
          const nextOwner = await pickLongestStandingSuccessorOwner(
            remainingMembers.map((m) => m.toString()),
            session
          );
          if (nextOwner) {
            group.owner = remainingMembers.find((m) => m.toString() === nextOwner);
          }
        }

        await group.save({ session });
      } else {
        // Unsettled group retains the anonymized member in `members` for ledger integrity,
        // but must still release owner/kittyHolder and rotate groupSecret cleanly.
        let modifiedUnsettled = false;
        if (group.kittyHolder?.toString() === personId) {
          group.kittyHolder = null;
          pushKittyLog(group, { type: "holder_cleared", holderId: null, by: personId });
          modifiedUnsettled = true;
        }
        if (group.owner?.toString() === personId) {
          const remainingMembers = group.members.filter(
            (m) => m.toString() !== personId
          );
          const nextOwner = await pickLongestStandingSuccessorOwner(
            remainingMembers.map((m) => m.toString()),
            session
          );
          if (nextOwner) {
            group.owner = remainingMembers.find((m) => m.toString() === nextOwner);
            modifiedUnsettled = true;
          }
        }
        group.groupSecret = randomUUID();
        group.groupSecretExpiresAt = newGroupInviteExpiry();
        modifiedUnsettled = true;
        if (modifiedUnsettled) {
          await group.save({ session });
        }
      }
    }

    await DeviceAuthRequest.deleteMany({ person: personId }, { session });
    await Nudge.deleteMany(
      { $or: [{ from: personId }, { to: personId }] },
      { session }
    );

    return invalidations;
  });

  for (const kid of personKids) {
    notifyDeviceRevoked(personId, kid);
  }
  notifyAccountDeleted(personId);

  for (const { groupId, coMemberIds } of groupInvalidations) {
    for (const coMemberId of coMemberIds) {
      notifyQueryInvalidation(
        [coMemberId],
        [
          ['group', groupId, 'detail'],
          ['group', groupId, 'expenses'],
          ['group', groupId, 'balances'],
          ['group', groupId, 'settlements'],
          ['user', coMemberId, 'groups'],
        ],
        actor
      );
    }
  }

  userLogger.info('user.account_deleted', {
    personId,
    affectedGroups: groupInvalidations.length,
    unsettledCount: unsettledGroups.length,
  });

  return { deleted: true };
};
