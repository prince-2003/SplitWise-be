import { randomUUID } from 'crypto';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Expense } from '@/models/expenses';
import { Group } from '@/models/group';
import { Nudge } from '@/models/nudge';
import { Settlement } from '@/models/settlement';
import { Person, IPerson } from '@/models/user';
import { listAccountDevices } from '@/services/deviceAuth/devices';
import { sanitizePasskeySummary } from '@/services/passkey/config';
import { buildDeletedEmail, isDeletedAccountEmail } from '@/utils/accountConstants';
import { formatSafeMember } from '@/services/group/shared';
import { runInTransaction } from '@/utils/db';
import { newGroupInviteExpiry } from '@/utils/inviteExpiry';
import { BadRequestError, ConflictError, NotFoundError } from '@/utils/errors';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { logger } from '@/utils/logger';
import { fromPaise, readPaise } from '@/utils/money';
import {
  notifyAccountDeleted,
  notifyDeviceRevoked,
  notifyQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';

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
    people.filter((p: any) => isDeletedAccountEmail(p.email)).map((p: any) => String(p._id))
  );
  return remainingMemberIds.find((id) => !deleted.has(id)) ?? null;
};

export interface CreatePersonInput {
  name: string;
  email: string;
  publicKeyJwk?: Record<string, any>;
  deviceLabel?: string;
  /** Terms version shown on the welcome screen; only persisted for a brand-new account. */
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

export const createPerson = async (personData: CreatePersonInput): Promise<IPerson> => {
  const email = personData.email.trim().toLowerCase();
  const name = personData.name.trim();

  let parsedKey: { safeJwk: Record<string, any>; kid: string } | null = null;
  if (personData.publicKeyJwk) {
    parsedKey = parsePublicKeyJwk(personData.publicKeyJwk);
  }

  const entry = parsedKey
    ? {
        kid: parsedKey.kid,
        jwk: parsedKey.safeJwk,
        label: (personData.deviceLabel || 'Primary device').slice(0, 60),
        addedAt: new Date().toISOString(),
      }
    : null;

  const setOnInsert: Record<string, any> = { name, email };
  if (personData.acceptedTermsVersion) {
    // $setOnInsert: only a request that just CREATED the account can set this; an anonymous
    // request for an existing email never touches the stored acceptance.
    setOnInsert.termsAcceptedVersion = personData.acceptedTermsVersion;
    setOnInsert.termsAcceptedAt = new Date();
  }
  if (entry) {
    setOnInsert.publicKeys = [entry];
  }

  let person: IPerson | null = null;
  try {
    person = await (Person as any).findOneAndUpdate(
      { email },
      { $setOnInsert: setOnInsert },
      { upsert: true, returnDocument: 'after' }
    );
  } catch (err: any) {
    if (err?.code === 11000) {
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

  let keyAttached = Boolean(
    entry &&
      person &&
      Array.isArray(person.publicKeys) &&
      person.publicKeys.some((k: any) => k?.kid === entry.kid)
  );
  if (entry && person && !keyAttached) {
    const hasPersonKeys = Array.isArray(person.publicKeys) && person.publicKeys.length > 0;
    const hasPasskeys = Array.isArray(person.passkeys) && person.passkeys.length > 0;
    const hasRecoveryCodes = Array.isArray(person.recoveryCodes) && person.recoveryCodes.length > 0;

    if (!hasPersonKeys && !hasPasskeys && !hasRecoveryCodes) {
      const [hasBalance, hasGroup, hasDeviceAuth] = await Promise.all([
        Balance.exists({ person: person._id }),
        Group.exists({ members: person._id }),
        DeviceAuthRequest.exists({ person: person._id }),
      ]);

      if (!hasBalance && !hasGroup && !hasDeviceAuth) {
        const updated = await Person.findOneAndUpdate(
          {
            _id: person._id,
            'publicKeys.0': { $exists: false },
            'passkeys.0': { $exists: false },
            'recoveryCodes.0': { $exists: false },
          },
          { $push: { publicKeys: { $each: [entry], $slice: -5 } } },
          { returnDocument: 'after' }
        );
        if (updated) {
          person = updated;
          keyAttached = true;
        }
      }
    }
  }

  userLogger.info('user.person_upserted', {
    personId: person?._id?.toString(),
    keyAttached,
  });

  if (!keyAttached && person) {
    const plain =
      typeof (person as any).toObject === 'function'
        ? (person as any).toObject()
        : { ...(person as any) };
    plain.name = name;
    return plain as IPerson;
  }

  return person!;
};

export interface PaginationOptions {
  paginated?: boolean;
  limit?: number;
  before?: string;
}

export const getMyGroups = async (personId: string, opts?: PaginationOptions) => {
  const mapGroup = (g: any) => ({
    ...g,
    members: Array.isArray(g.members) ? g.members.map(formatSafeMember) : [],
    archivedAt: g.archivedAt ?? null,
    isDirect: Boolean(g.directPairKey),
    kittyEnabled: Boolean(g.kittyEnabled),
    kittyHolder: g.kittyHolder ?? null,
  });

  const usePagination =
    Boolean(opts?.paginated) || opts?.limit !== undefined || opts?.before !== undefined;
  if (!usePagination) {
    const query = Group.find({ members: personId })
      .select('-groupSecret')
      .populate('members', 'name _id upiId email');
    if (typeof (query as any).limit === 'function') {
      query.limit(200);
    }
    const groups = await query.lean();
    return (groups || []).map(mapGroup);
  }

  const filter: Record<string, any> = { members: personId };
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
    .populate('members', 'name _id upiId email')
    .lean();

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
  const groupsQuery = Group.find({ members: personId }).populate('members', 'name');
  if (typeof (groupsQuery as any).limit === 'function') {
    groupsQuery.limit(200);
  }
  const groups = await groupsQuery.lean();
  for (const g of groups) {
    const conflict = (g.members as any[]).some(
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
    for (const m of (g.members as any[]) || []) {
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
  if (typeof (groupsQuery as any).limit === 'function') {
    groupsQuery.limit(200);
  }
  const groups = (await groupsQuery.lean()) || [];

  const keysByMember = new Map<string, string[][]>();
  keysByMember.set(personId, []);
  for (const g of groups) {
    const gid = g._id.toString();
    for (const m of (g.members as any[]) || []) {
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
      'name email upiId termsAcceptedVersion termsAcceptedAt passkeys.credentialId passkeys.label passkeys.backedUp passkeys.deviceType passkeys.createdAt passkeys.lastUsedAt createdAt'
    )
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const [devices, groups, balances] = await Promise.all([
    listAccountDevices(personId),
    Group.find({ members: personId })
      .select('-groupSecret')
      .populate('members', 'name _id upiId')
      .lean(),
    Balance.find({ person: personId })
      .select('group amount amountPaise')
      .lean(),
  ]);

  const balanceByGroup = new Map<string, number>();
  for (const b of balances || []) {
    balanceByGroup.set(b.group.toString(), fromPaise(readPaise(b)));
  }

  const groupIds = (groups || []).map((g: any) => g._id);
  const [rawExpenses, rawSettlements] =
    groupIds.length > 0
      ? await Promise.all([
          Expense.find({ group: { $in: groupIds }, deletedAt: null })
            .sort({ createdAt: -1, _id: -1 })
            .populate('paid_by', 'name')
            .populate('split_details.id', 'name')
            .lean(),
          Settlement.find({ group: { $in: groupIds } })
            .sort({ settledAt: -1, _id: -1 })
            .populate('from', 'name')
            .populate('to', 'name')
            .lean(),
        ])
      : [[], []];

  const passkeys = Array.isArray(person.passkeys)
    ? person.passkeys.map(sanitizePasskeySummary)
    : [];

  const formattedGroups = (groups || []).map((g: any) => ({
    id: g._id.toString(),
    name: g.name,
    category: g.category,
    owner: g.owner ? g.owner.toString() : null,
    members: Array.isArray(g.members)
      ? g.members.map((m: any) => ({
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
    .filter((e: any) => {
      const paidById = (e.paid_by?._id ?? e.paid_by)?.toString();
      const createdById = e.created_by ? e.created_by.toString() : null;
      const inSplits =
        Array.isArray(e.split_details) &&
        e.split_details.some((s: any) => (s.id?._id ?? s.id)?.toString() === personId);
      return paidById === personId || createdById === personId || inSplits;
    })
    .map((e: any) => ({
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
        ? e.split_details.map((s: any) => ({
            id: (s.id?._id ?? s.id).toString(),
            name: s.id?.name ?? 'Former member',
            share: fromPaise(readPaise(s)),
          }))
        : [],
      createdAt: e.createdAt ?? null,
    }));

  const settlements = (rawSettlements || [])
    .filter((s: any) => {
      const fromId = (s.from?._id ?? s.from)?.toString();
      const toId = (s.to?._id ?? s.to)?.toString();
      return fromId === personId || toId === personId;
    })
    .map((s: any) => ({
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
      upiId: person.upiId ?? null,
      createdAt: (person as any).createdAt ?? null,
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
  input: { confirmEmail: string; confirmUnsettled?: boolean },
  actor?: QueryInvalidationActor
) => {
  const person = await Person.findById(personId)
    .select('email name publicKeys')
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

  const personKids = Array.isArray(person.publicKeys)
    ? person.publicKeys.map((k: any) => k?.kid).filter((k: any): k is string => Boolean(k))
    : [];

  const groupInvalidations = await runInTransaction(async (session) => {
    await Person.updateOne(
      { _id: personId },
      {
        $set: {
          name: 'Deleted user',
          email: buildDeletedEmail(personId),
          upiId: null,
          publicKeys: [],
          passkeys: [],
          recoveryCodes: [],
          recoveryCodesGeneratedAt: null,
          pushSubscriptions: [],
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

      if (!nonZeroGroupIds.has(gid)) {
        const remainingMembers = group.members.filter(
          (m) => m.toString() !== personId
        );
        group.members = remainingMembers;
        if (group.kittyHolder?.toString() === personId) {
          group.kittyHolder = null;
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
