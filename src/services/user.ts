import { Balance } from '@/models/balance';
import { Group } from '@/models/group';
import { Person, IPerson } from '@/models/user';
import { ConflictError } from '@/utils/errors';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { notifyQueryInvalidation, QueryInvalidationActor } from '@/ws/deviceAuthWs';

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

  let person: IPerson | null = null;
  try {
    person = await Person.findOneAndUpdate(
      { email },
      { $setOnInsert: { name, email } },
      { upsert: true, new: true }
    );
  } catch (err: any) {
    if (err?.code === 11000) {
      const existing = await Person.findOne({ email });
      if (existing) person = existing;
      else throw err;
    } else {
      throw err;
    }
  }

  if (parsedKey && person) {
    const hasPersonKeys = Array.isArray(person.publicKeys) && person.publicKeys.length > 0;
    const hasExistingMembershipOrBalance =
      !hasPersonKeys &&
      Boolean(
        (await Balance.exists({ person: person._id })) ||
          (await Group.exists({ members: person._id }))
      );

    if (!hasPersonKeys && !hasExistingMembershipOrBalance) {
      const entry = {
        kid: parsedKey.kid,
        jwk: parsedKey.safeJwk,
        label: (personData.deviceLabel || 'Primary device').slice(0, 60),
        addedAt: new Date().toISOString(),
      };
      const updated = await Person.findOneAndUpdate(
        { _id: person._id, 'publicKeys.0': { $exists: false } },
        { $push: { publicKeys: { $each: [entry], $slice: -5 } } },
        { new: true }
      );
      if (updated) {
        person = updated;
      }
    }
  }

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
    const groups = await Group.find({ members: personId })
      .select('-groupSecret')
      .populate('members', 'name _id')
      .lean();
    return groups || [];
  }

  const filter: Record<string, any> = { members: personId };
  if (opts?.before) {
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
  const groups = await Group.find({ members: personId }).populate('members', 'name').lean();
  for (const g of groups) {
    const conflict = (g.members as any[]).some(
      (m) => m._id.toString() !== personId && m.name?.trim().toLowerCase() === lower
    );
    if (conflict) {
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

  return updated;
};
