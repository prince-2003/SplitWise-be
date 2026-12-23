import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { fromPaise, readPaise } from "@/utils/money";

export const addDeltaPaise = (
  map: Map<string, number>,
  personId: string | mongoose.Types.ObjectId,
  deltaPaise: number
) => {
  if (deltaPaise === 0) return;
  const key = personId.toString();
  map.set(key, (map.get(key) ?? 0) + deltaPaise);
};

export const applyBalanceDeltas = async (
  groupId: string | mongoose.Types.ObjectId,
  deltasPaise: Map<string, number>,
  session: mongoose.ClientSession
) => {
  const nonZero = Array.from(deltasPaise.entries()).filter(([, delta]) => delta !== 0);
  if (nonZero.length === 0) return;

  const personIds = nonZero.map(([id]) => id);
  const existingDocs = await Balance.find({
    group: groupId,
    person: { $in: personIds },
  })
    .select("person amount amountPaise")
    .session(session)
    .lean();

  const existingByPerson = new Map<string, number>();
  for (const doc of existingDocs) {
    existingByPerson.set(doc.person.toString(), readPaise(doc));
  }

  const ops = nonZero.map(([personId, deltaPaise]) => {
    const currentPaise = existingByPerson.get(personId) ?? 0;
    const nextPaise = currentPaise + deltaPaise;
    return {
      updateOne: {
        filter: { person: personId, group: groupId },
        update: {
          $set: {
            amountPaise: nextPaise,
            amount: fromPaise(nextPaise),
          },
          $setOnInsert: { publicKeys: [], claimToken: null },
        },
        upsert: true,
      },
    };
  });

  await Balance.bulkWrite(ops, { session });
};

/** Adds (sign=1) or reverses (sign=-1) one expense's effect on balances into a delta map. */
export const addExpenseEffect = (
  map: Map<string, number>,
  payerId: string | mongoose.Types.ObjectId,
  amountPaise: number,
  splits: Array<{ id: string | mongoose.Types.ObjectId; share?: number; sharePaise?: number }>,
  sign: 1 | -1
) => {
  addDeltaPaise(map, payerId, sign * amountPaise);
  for (const split of splits) {
    addDeltaPaise(map, split.id, -sign * readPaise(split));
  }
};

export const readNetPaise = async (
  groupId: string,
  personId: string,
  session: mongoose.ClientSession
): Promise<number> => {
  const doc = await Balance.findOne({ person: personId, group: groupId }).session(session);
  return doc ? readPaise(doc) : 0;
};

export const getBalances = async (groupId: string) => {
  const balancesQuery = Balance.find({ group: groupId }).populate('person', 'name');
  if (typeof balancesQuery.limit === 'function') {
    balancesQuery.limit(200);
  }
  const balances = await balancesQuery.lean();

  if (!balances || balances.length === 0) {
    return [];
  }

  return balances.map((b) => ({
    person: b.person,
    balance: fromPaise(readPaise(b)),
  }));
};
