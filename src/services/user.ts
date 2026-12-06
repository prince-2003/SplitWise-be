import { Balance } from '@/models/balance';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { Person, IPerson } from '@/models/user';
import { BadRequestError, ConflictError } from '@/utils/errors';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { logger } from '@/utils/logger';
import { notifyQueryInvalidation, QueryInvalidationActor } from '@/ws/deviceAuthWs';

const userLogger = logger.child({ component: 'user' });

export interface CreatePersonInput {
  name: string;
  email: string;
  publicKeyJwk?: Record<string, any>;
  deviceLabel?: string;
}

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
  if (entry) {
    setOnInsert.publicKeys = [entry];
  }

  let person: IPerson | null = null;
  try {
    person = await Person.findOneAndUpdate(
      { email },
      { $setOnInsert: setOnInsert },
      { upsert: true, new: true }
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
          { new: true }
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

  return person!;
};

export interface PaginationOptions {
  paginated?: boolean;
  limit?: number;
  before?: string;
}

export const getMyGroups = async (personId: string, opts?: PaginationOptions) => {
  const usePagination =
    Boolean(opts?.paginated) || opts?.limit !== undefined || opts?.before !== undefined;
  if (!usePagination) {
    const query = Group.find({ members: personId })
      .select('-groupSecret')
      .populate('members', 'name _id');
    if (typeof (query as any).limit === 'function') {
      query.limit(200);
    }
    const groups = await query.lean();
    return groups || [];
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
    .populate('members', 'name _id')
    .lean();

  const list = rows || [];
  const hasMore = list.length > pageSize;
  const items = hasMore ? list.slice(0, pageSize) : list;
  const nextCursor = hasMore && items.length > 0 ? String(items[items.length - 1]._id) : null;
  return { items, nextCursor, hasMore };
};

export const updatePersonName = async (
  personId: string,
  name: string,
  _groupId?: string,
  actor?: QueryInvalidationActor
): Promise<IPerson | null> => {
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

  const updated = await Person.findByIdAndUpdate(personId, { name: trimmed }, { new: true });
  if (!updated) return null;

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
