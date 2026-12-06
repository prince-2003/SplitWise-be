import { Expense, IExpense, ISplitDetail } from "@/models/expenses";
import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Settlement } from "@/models/settlement";
import mongoose from "mongoose";
import { runInTransaction } from "@/utils/db";
import { logger } from "@/utils/logger";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";

import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";

export { ConflictError, runInTransaction };

const expensesLogger = logger.child({ component: "expenses" });

const toCents = (amount: number): number => Math.round(amount * 100);
const fromCents = (cents: number): number => cents / 100;

const addDeltaCents = (
  map: Map<string, number>,
  personId: string | mongoose.Types.ObjectId,
  deltaCents: number
) => {
  if (deltaCents === 0) return;
  const key = personId.toString();
  map.set(key, (map.get(key) ?? 0) + deltaCents);
};

const applyBalanceDeltas = async (
  groupId: string | mongoose.Types.ObjectId,
  deltasCents: Map<string, number>,
  session: mongoose.ClientSession
) => {
  const nonZero = Array.from(deltasCents.entries()).filter(([, delta]) => delta !== 0);
  if (nonZero.length === 0) return;

  const personIds = nonZero.map(([id]) => id);
  const existingDocs = await Balance.find({
    group: groupId,
    person: { $in: personIds },
  })
    .select("person amount")
    .session(session)
    .lean();

  const existingByPerson = new Map<string, number>();
  for (const doc of existingDocs) {
    existingByPerson.set(doc.person.toString(), toCents(doc.amount || 0));
  }

  const ops = nonZero.map(([personId, deltaCents]) => {
    const currentCents = existingByPerson.get(personId) ?? 0;
    const nextAmount = fromCents(currentCents + deltaCents);
    return {
      updateOne: {
        filter: { person: personId, group: groupId },
        update: {
          $set: { amount: nextAmount },
          $setOnInsert: { publicKeys: [], claimToken: null },
        },
        upsert: true,
      },
    };
  });

  await Balance.bulkWrite(ops, { session });
};

export const addExpenseToGroup = async (
  groupId: string,
  expenseData: Partial<IExpense>,
  actor?: QueryInvalidationActor
): Promise<IExpense> => {
  const { description, amount, paid_by, split_details } = expenseData;

  const { newExpense, memberIds } = await runInTransaction(async (session) => {
    const amountCents = toCents(amount!);
    const totalSplitCents = split_details!.reduce(
      (sum: number, split: ISplitDetail) => sum + toCents(split.share),
      0
    );
    if (totalSplitCents !== amountCents) {
      throw new BadRequestError("The sum of splits must equal the total expense amount.");
    }

    const group = await Group.findById(groupId).session(session);
    if (!group) {
      throw new NotFoundError("Group not found.");
    }

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    const allInvolvedIds = [
      paid_by,
      ...split_details!.map((s: ISplitDetail) => s.id),
    ];
    for (const personId of allInvolvedIds) {
      if (!memberIdsSet.has(personId!.toString())) {
        throw new BadRequestError(
          `Person with ID ${personId} is not a member of this group.`
        );
      }
    }

    const [created] = await Expense.create(
      [{ description, amount: fromCents(amountCents), paid_by, group: groupId, split_details }],
      { session }
    );

    const deltasCents = new Map<string, number>();
    addDeltaCents(deltasCents, paid_by!, amountCents);
    for (const split of split_details!) {
      addDeltaCents(deltasCents, split.id, -toCents(split.share));
    }
    await applyBalanceDeltas(groupId, deltasCents, session);

    return { newExpense: created, memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(
    memberIds,
    [
      ["group", groupId, "expenses"],
      ["group", groupId, "balances"],
      ["group", groupId, "settlements"],
    ],
    actor
  );

  expensesLogger.info("expense.created", {
    groupId,
    expenseId: newExpense._id?.toString(),
    paidBy: paid_by?.toString(),
    amount: newExpense.amount,
    splitCount: split_details?.length ?? 0,
  });

  return newExpense;
};

export interface PaginationQuery {
  paginated?: boolean;
  limit?: number;
  before?: string;
}

export const getExpensesForGroup = async (
  groupId: string,
  opts?: PaginationQuery
): Promise<any> => {
  const filter: Record<string, any> = { group: groupId, deletedAt: null };
  if (opts?.before !== undefined) {
    if (!/^[a-f\d]{24}$/i.test(opts.before)) {
      throw new BadRequestError("Invalid pagination cursor.");
    }
    filter._id = { $lt: opts.before };
  }
  const pageSize = Math.min(Math.max(opts?.limit || 50, 1), 100);
  const query = Expense.find(filter)
    .sort({ createdAt: -1, _id: -1 })
    .populate("paid_by", "name")
    .populate("split_details.id", "name");

  if (opts?.paginated || opts?.limit !== undefined || opts?.before !== undefined) {
    query.limit(pageSize + 1);
  } else if (typeof (query as any).limit === "function") {
    query.limit(200);
  }

  const rawExpenses = await query.lean();
  const mapRow = (expense: any) => ({
    ...expense,
    split_details: expense.split_details.map((split: any) => ({
      id: split.id?._id ?? split.id,
      name: split.id?.name ?? "Former member",
      share: split.share,
    })),
  });

  if (!opts?.paginated && opts?.limit === undefined && opts?.before === undefined) {
    return rawExpenses.map(mapRow);
  }

  const hasMore = rawExpenses.length > pageSize;
  const sliced = hasMore ? rawExpenses.slice(0, pageSize) : rawExpenses;
  const items = sliced.map(mapRow);
  const nextCursor = hasMore && items.length > 0 ? String(items[items.length - 1]._id) : null;
  return { items, nextCursor, hasMore };
};

export const deleteExpenseFromGroup = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  expectedVersion?: number,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const memberIds = await runInTransaction(async (session) => {
    const expense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    if (!expense) {
      throw new NotFoundError("Expense not found.");
    }

    if (expense.paid_by.toString() !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who paid this expense can delete it.");
    }

    if (expense.deletedAt) {
      if (expectedVersion !== undefined) {
        expensesLogger.warn("expense.delete_conflict_already_deleted", {
          groupId,
          expenseId,
          expectedVersion,
        });
        throw new ConflictError("This expense was already deleted while you were offline.", {
          reason: "deleted",
          deletedAt: expense.deletedAt,
        });
      }
      throw new NotFoundError("Expense not found.");
    }

    if (
      expectedVersion !== undefined &&
      (expense.version ?? 1) !== expectedVersion
    ) {
      expensesLogger.warn("expense.delete_conflict_version_mismatch", {
        groupId,
        expenseId,
        expectedVersion,
        currentVersion: expense.version ?? 1,
      });
      throw new ConflictError(
        "This expense was modified by someone else while you were offline.",
        {
          reason: "version_mismatch",
          currentVersion: expense.version ?? 1,
        }
      );
    }

    const { group, amount, paid_by, split_details } = expense;
    const deltasCents = new Map<string, number>();
    addDeltaCents(deltasCents, paid_by, -toCents(amount));
    for (const split of split_details) {
      addDeltaCents(deltasCents, split.id, toCents(split.share));
    }
    await applyBalanceDeltas(group, deltasCents, session);

    // Soft delete (tombstone) so offline edits receive a 409 Conflict instead of a blind 404
    await Expense.findByIdAndUpdate(
      expenseId,
      { deletedAt: new Date(), deletedBy: verifiedPersonId },
      { session }
    );

    const groupDoc = await Group.findById(groupId).select("members").session(session).lean();
    return (groupDoc?.members || []).map((id: any) => id.toString());
  });

  if (memberIds.length > 0) {
    notifyQueryInvalidation(
      memberIds,
      [
        ["group", groupId, "expenses"],
        ["group", groupId, "balances"],
        ["group", groupId, "settlements"],
      ],
      actor
    );
  }

  expensesLogger.info("expense.deleted", {
    groupId,
    expenseId,
    verifiedPersonId,
    expectedVersion,
  });
};

export const updateExpenseInGroup = async (
  groupId: string,
  expenseId: string,
  newExpenseData: Partial<IExpense>,
  verifiedPersonId: string,
  expectedVersion?: number,
  actor?: QueryInvalidationActor
): Promise<IExpense> => {
  const { updatedExpense, memberIds } = await runInTransaction(async (session) => {
    const oldExpense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    if (!oldExpense) {
      throw new NotFoundError("Expense not found to update.");
    }

    if (oldExpense.paid_by.toString() !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who paid this expense can update it.");
    }

    if (oldExpense.deletedAt) {
      expensesLogger.warn("expense.update_conflict_deleted", {
        groupId,
        expenseId,
        expectedVersion,
      });
      throw new ConflictError("This expense was deleted while you were offline.", {
        reason: "deleted",
        deletedAt: oldExpense.deletedAt,
      });
    }

    if (
      expectedVersion !== undefined &&
      (oldExpense.version ?? 1) !== expectedVersion
    ) {
      expensesLogger.warn("expense.update_conflict_version_mismatch", {
        groupId,
        expenseId,
        expectedVersion,
        currentVersion: oldExpense.version ?? 1,
      });
      throw new ConflictError(
        "This expense was modified by someone else while you were offline.",
        {
          reason: "version_mismatch",
          currentVersion: oldExpense.version ?? 1,
        }
      );
    }

    const { description, amount, paid_by, split_details } = newExpenseData;

    if (!split_details || !amount || !paid_by) {
      throw new BadRequestError("Missing required expense data.");
    }

    // Validate new splits (exact integer-cent equality) before mutating balances
    const newAmountCents = toCents(amount);
    const totalSplitCents = split_details.reduce(
      (sum, split) => sum + toCents(split.share),
      0
    );
    if (totalSplitCents !== newAmountCents) {
      throw new BadRequestError("The sum of new splits must equal the new total amount.");
    }

    // Validate all people in the new split are still group members
    const group = await Group.findById(oldExpense.group).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    const allInvolvedIds = [paid_by, ...split_details.map((s) => s.id)];
    for (const personId of allInvolvedIds) {
      if (!memberIdsSet.has(personId!.toString())) {
        throw new BadRequestError(`Person with ID ${personId} is not a member of this group.`);
      }
    }

    // Compute combined net balance delta (reverse old + apply new) in a single bulkWrite
    const deltasCents = new Map<string, number>();
    addDeltaCents(deltasCents, oldExpense.paid_by, -toCents(oldExpense.amount));
    for (const split of oldExpense.split_details) {
      addDeltaCents(deltasCents, split.id, toCents(split.share));
    }
    addDeltaCents(deltasCents, paid_by, newAmountCents);
    for (const split of split_details) {
      addDeltaCents(deltasCents, split.id, -toCents(split.share));
    }
    await applyBalanceDeltas(oldExpense.group, deltasCents, session);

    const updated = await Expense.findByIdAndUpdate(
      expenseId,
      {
        description,
        amount: fromCents(newAmountCents),
        paid_by,
        split_details,
        version: (oldExpense.version ?? 1) + 1,
      },
      { new: true, session }
    );

    return { updatedExpense: updated!, memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(
    memberIds,
    [
      ["group", groupId, "expenses"],
      ["group", groupId, "balances"],
      ["group", groupId, "settlements"],
    ],
    actor
  );

  expensesLogger.info("expense.updated", {
    groupId,
    expenseId,
    verifiedPersonId,
    amount: updatedExpense.amount,
    version: updatedExpense.version,
  });

  return updatedExpense;
};

export const getBalances = async (groupId: string) => {
  const balancesQuery = Balance.find({ group: groupId }).populate('person', 'name');
  if (typeof (balancesQuery as any).limit === 'function') {
    balancesQuery.limit(200);
  }
  const balances = await balancesQuery.lean();

  if (!balances || balances.length === 0) {
    return [];
  }

  return balances.map((b) => ({
    person: b.person,
    balance: fromCents(toCents(b.amount || 0)),
  }));
};

export const getSettlements = async (groupId: string) => {
  const rawBalancesQuery = Balance.find({ group: groupId }).populate('person', 'name');
  if (typeof (rawBalancesQuery as any).limit === 'function') {
    rawBalancesQuery.limit(200);
  }
  const rawBalances = await rawBalancesQuery.lean();

  const debtors: { person: any; cents: number }[] = [];
  const creditors: { person: any; cents: number }[] = [];

  for (const b of rawBalances) {
    const cents = toCents(b.amount || 0);
    if (cents < 0) {
      debtors.push({ person: b.person, cents: -cents });
    } else if (cents > 0) {
      creditors.push({ person: b.person, cents });
    }
  }

  const transactions: { from: any; to: any; amount: number }[] = [];

  while (debtors.length > 0 && creditors.length > 0) {
    let maxDebtorIdx = 0;
    for (let i = 1; i < debtors.length; i++) {
      if (debtors[i].cents > debtors[maxDebtorIdx].cents) maxDebtorIdx = i;
    }
    let maxCreditorIdx = 0;
    for (let i = 1; i < creditors.length; i++) {
      if (creditors[i].cents > creditors[maxCreditorIdx].cents) maxCreditorIdx = i;
    }

    const debtor = debtors[maxDebtorIdx];
    const creditor = creditors[maxCreditorIdx];
    const transferCents = Math.min(debtor.cents, creditor.cents);

    if (transferCents > 0) {
      transactions.push({
        from: debtor.person,
        to: creditor.person,
        amount: fromCents(transferCents),
      });
    }

    debtor.cents -= transferCents;
    creditor.cents -= transferCents;

    if (debtor.cents === 0) debtors.splice(maxDebtorIdx, 1);
    if (creditor.cents === 0) creditors.splice(maxCreditorIdx, 1);
  }
  return transactions;
};

/** Record that a debt has been paid between two people in a group */
export const recordSettlement = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  amount: number,
  note?: string,
  actor?: QueryInvalidationActor
) => {
  const { settlement, memberIds } = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    if (!memberIdsSet.has(fromPersonId) || !memberIdsSet.has(toPersonId)) {
      throw new BadRequestError("Both people must be members of this group.");
    }

    if (fromPersonId === toPersonId) {
      throw new BadRequestError("You cannot record a settlement with yourself.");
    }

    const amountCents = toCents(amount);
    if (amountCents <= 0) throw new BadRequestError("Settlement amount must be greater than zero.");

    const fromBalDoc = await Balance.findOne({ person: fromPersonId, group: groupId }).session(session);
    const fromCentsVal = fromBalDoc ? toCents(fromBalDoc.amount || 0) : 0;
    if (fromCentsVal >= 0) {
      throw new BadRequestError("You do not have an outstanding debt to settle in this group.");
    }
    if (amountCents > Math.abs(fromCentsVal)) {
      throw new BadRequestError("Settlement amount cannot exceed your outstanding debt.");
    }

    const toBalDoc = await Balance.findOne({ person: toPersonId, group: groupId }).session(session);
    const toCentsVal = toBalDoc ? toCents(toBalDoc.amount || 0) : 0;
    if (toCentsVal <= 0) {
      throw new BadRequestError("Recipient does not have a positive creditor balance in this group.");
    }
    if (amountCents > toCentsVal) {
      throw new BadRequestError("Settlement amount cannot exceed recipient's owed balance.");
    }

    // from pays to → from balance goes up (less owed), to balance goes down
    const deltasCents = new Map<string, number>();
    addDeltaCents(deltasCents, fromPersonId, amountCents);
    addDeltaCents(deltasCents, toPersonId, -amountCents);
    await applyBalanceDeltas(groupId, deltasCents, session);

    const created = await Settlement.create(
      [{
        group: groupId,
        from: fromPersonId,
        to: toPersonId,
        amount: fromCents(amountCents),
        note,
      }],
      { session }
    );

    return { settlement: created[0], memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(
    memberIds,
    [
      ["group", groupId, "settlements"],
      ["group", groupId, "settlementsHistory"],
      ["group", groupId, "balances"],
    ],
    actor
  );

  expensesLogger.info("settlement.recorded", {
    groupId,
    settlementId: settlement._id?.toString(),
    fromPersonId,
    toPersonId,
    amount: settlement.amount,
  });

  return settlement;
};

/** Voids/deletes a recorded settlement and reverses both balances atomically. */
export const voidSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const memberIds = await runInTransaction(async (session) => {
    const [settlement, group] = await Promise.all([
      Settlement.findOne({ _id: settlementId, group: groupId }).session(session),
      Group.findById(groupId).session(session),
    ]);
    if (!settlement) throw new NotFoundError("Settlement not found.");
    if (!group) throw new NotFoundError("Group not found.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const isAllowed =
      settlement.from.toString() === verifiedPersonId ||
      settlement.to.toString() === verifiedPersonId ||
      effectiveOwner === verifiedPersonId;
    if (!isAllowed) {
      throw new ForbiddenError("Only settlement participants or the group owner can void a settlement.");
    }

    const amountCents = toCents(settlement.amount || 0);
    const deltasCents = new Map<string, number>();
    addDeltaCents(deltasCents, settlement.from, -amountCents);
    addDeltaCents(deltasCents, settlement.to, amountCents);
    await applyBalanceDeltas(groupId, deltasCents, session);

    await Settlement.deleteOne({ _id: settlementId, group: groupId }, { session });

    return group.members.map((m) => m.toString());
  });

  if (memberIds.length > 0) {
    notifyQueryInvalidation(
      memberIds,
      [
        ["group", groupId, "settlements"],
        ["group", groupId, "settlementsHistory"],
        ["group", groupId, "balances"],
      ],
      actor
    );
  }

  expensesLogger.info("settlement.voided", {
    groupId,
    settlementId,
    verifiedPersonId,
  });
};

/** Get all recorded settlement payments for a group */
export const getSettlementHistory = async (
  groupId: string,
  opts?: PaginationQuery
): Promise<any> => {
  const filter: Record<string, any> = { group: groupId };
  if (opts?.before !== undefined) {
    if (!/^[a-f\d]{24}$/i.test(opts.before)) {
      throw new BadRequestError("Invalid pagination cursor.");
    }
    filter._id = { $lt: opts.before };
  }
  const pageSize = Math.min(Math.max(opts?.limit || 50, 1), 100);
  const query = Settlement.find(filter)
    .populate('from', 'name')
    .populate('to', 'name')
    .sort({ settledAt: -1, _id: -1 });

  if (opts?.paginated || opts?.limit !== undefined || opts?.before !== undefined) {
    query.limit(pageSize + 1);
  } else if (typeof (query as any).limit === 'function') {
    query.limit(200);
  }

  const rows = await query.lean();
  if (!opts?.paginated && opts?.limit === undefined && opts?.before === undefined) {
    return rows;
  }

  const hasMore = rows.length > pageSize;
  const items = hasMore ? rows.slice(0, pageSize) : rows;
  const nextCursor = hasMore && items.length > 0 ? String((items[items.length - 1] as any)._id) : null;
  return { items, nextCursor, hasMore };
};
