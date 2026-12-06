import {
  EXPENSE_CATEGORIES,
  EXPENSE_KINDS,
  EXPENSE_SOURCES,
  Expense,
  IExpense,
  ISplitDetail,
} from "@/models/expenses";
import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Settlement } from "@/models/settlement";
import mongoose from "mongoose";
import { parseExpenseDate } from "@/utils/dates";
import { runInTransaction } from "@/utils/db";
import { logger } from "@/utils/logger";
import { fromPaise, readPaise, toPaise } from "@/utils/money";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";

import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  NotFoundError,
} from "@/utils/errors";

export { ConflictError, runInTransaction };

const expensesLogger = logger.child({ component: "expenses" });

const addDeltaPaise = (
  map: Map<string, number>,
  personId: string | mongoose.Types.ObjectId,
  deltaPaise: number
) => {
  if (deltaPaise === 0) return;
  const key = personId.toString();
  map.set(key, (map.get(key) ?? 0) + deltaPaise);
};

const applyBalanceDeltas = async (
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

export type ExpenseMutationInput = Partial<Omit<IExpense, "expenseDate">> & {
  expenseDate?: Date | string | null;
};

const formatExpenseRow = (expense: any) => ({
  ...expense,
  amount: fromPaise(readPaise(expense)),
  kind: expense.kind ?? "standard",
  source: expense.source ?? "personal",
  split_details: (expense.split_details || []).map((split: any) => ({
    id: split.id?._id ?? split.id,
    name: split.id?.name ?? "Former member",
    share: fromPaise(readPaise(split)),
  })),
});

export const addExpenseToGroup = async (
  groupId: string,
  expenseData: ExpenseMutationInput,
  actor?: QueryInvalidationActor
): Promise<IExpense> => {
  const {
    description,
    amount,
    paid_by,
    created_by,
    split_details,
    category,
    kind,
    source,
    expenseDate,
    notes,
  } = expenseData;

  const effectivePaidBy = paid_by ?? actor?.personId;
  if (!effectivePaidBy) {
    throw new BadRequestError("paid_by is required.");
  }
  const effectiveCreator = actor?.personId ?? created_by ?? effectivePaidBy;

  if (category !== undefined && !EXPENSE_CATEGORIES.includes(category)) {
    throw new BadRequestError("Invalid expense category.");
  }
  if (kind !== undefined && !EXPENSE_KINDS.includes(kind)) {
    throw new BadRequestError("Invalid expense kind.");
  }
  if (source !== undefined && !EXPENSE_SOURCES.includes(source)) {
    throw new BadRequestError("Invalid expense source.");
  }
  const parsedExpenseDate =
    expenseDate !== undefined && expenseDate !== null && expenseDate !== ""
      ? parseExpenseDate(expenseDate)
      : undefined;
  const trimmedNotes = typeof notes === "string" ? notes.trim() : undefined;

  const { newExpense, memberIds } = await runInTransaction(async (session) => {
    const amountPaise = toPaise(amount!);
    const normalizedSplits = split_details!.map((split: ISplitDetail) => {
      const sharePaise = toPaise(split.share);
      return {
        id: split.id,
        share: fromPaise(sharePaise),
        sharePaise,
      };
    });
    const totalSplitPaise = normalizedSplits.reduce(
      (sum: number, split) => sum + split.sharePaise,
      0
    );
    if (totalSplitPaise !== amountPaise) {
      throw new BadRequestError("The sum of splits must equal the total expense amount.");
    }

    const group = await Group.findById(groupId).session(session);
    if (!group) {
      throw new NotFoundError("Group not found.");
    }
    if (group.archivedAt) {
      throw new BadRequestError("This group is archived.");
    }

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    const allInvolvedIds = [
      effectivePaidBy,
      ...normalizedSplits.map((s) => s.id),
    ];
    for (const personId of allInvolvedIds) {
      if (!memberIdsSet.has(personId!.toString())) {
        throw new BadRequestError(
          `Person with ID ${personId} is not a member of this group.`
        );
      }
    }

    const now = new Date();
    const [created] = await Expense.create(
      [
        {
          description,
          amount: fromPaise(amountPaise),
          amountPaise,
          paid_by: effectivePaidBy,
          created_by: effectiveCreator,
          category: category ?? "other",
          kind: kind ?? "standard",
          source: source ?? "personal",
          expenseDate: parsedExpenseDate ?? now,
          ...(trimmedNotes ? { notes: trimmedNotes } : {}),
          disputes: [],
          group: groupId,
          split_details: normalizedSplits,
        },
      ],
      { session }
    );

    const deltasPaise = new Map<string, number>();
    addDeltaPaise(deltasPaise, effectivePaidBy, amountPaise);
    for (const split of normalizedSplits) {
      addDeltaPaise(deltasPaise, split.id, -split.sharePaise);
    }
    await applyBalanceDeltas(groupId, deltasPaise, session);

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
    paidBy: effectivePaidBy?.toString(),
    createdBy: effectiveCreator?.toString(),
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
    .populate("created_by", "name")
    .populate("last_edited_by", "name")
    .populate("disputes.person", "name")
    .populate("split_details.id", "name");

  if (opts?.paginated || opts?.limit !== undefined || opts?.before !== undefined) {
    query.limit(pageSize + 1);
  } else if (typeof (query as any).limit === "function") {
    query.limit(200);
  }

  const rawExpenses = await query.lean();

  if (!opts?.paginated && opts?.limit === undefined && opts?.before === undefined) {
    return rawExpenses.map(formatExpenseRow);
  }

  const hasMore = rawExpenses.length > pageSize;
  const sliced = hasMore ? rawExpenses.slice(0, pageSize) : rawExpenses;
  const items = sliced.map(formatExpenseRow);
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

    const effectiveCreator = (expense.created_by ?? expense.paid_by).toString();
    if (effectiveCreator !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who added this expense can edit/delete it.");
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

    const groupDoc = await Group.findById(groupId)
      .select("members archivedAt")
      .session(session)
      .lean();
    if (!groupDoc) {
      throw new NotFoundError("Group not found.");
    }
    if (groupDoc.archivedAt) {
      throw new BadRequestError("This group is archived.");
    }

    const { group, paid_by, split_details } = expense;
    const deltasPaise = new Map<string, number>();
    addDeltaPaise(deltasPaise, paid_by, -readPaise(expense));
    for (const split of split_details) {
      addDeltaPaise(deltasPaise, split.id, readPaise(split));
    }
    await applyBalanceDeltas(group, deltasPaise, session);

    // Soft delete (tombstone) so offline edits receive a 409 Conflict instead of a blind 404
    await Expense.findByIdAndUpdate(
      expenseId,
      { deletedAt: new Date(), deletedBy: verifiedPersonId },
      { session }
    );

    return (groupDoc.members || []).map((id: any) => id.toString());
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
  newExpenseData: ExpenseMutationInput,
  verifiedPersonId: string,
  expectedVersion?: number,
  actor?: QueryInvalidationActor
): Promise<IExpense> => {
  const {
    description,
    amount,
    paid_by,
    split_details,
    category,
    kind,
    source,
    expenseDate,
    notes,
  } = newExpenseData;

  if (category !== undefined && !EXPENSE_CATEGORIES.includes(category)) {
    throw new BadRequestError("Invalid expense category.");
  }
  if (kind !== undefined && !EXPENSE_KINDS.includes(kind)) {
    throw new BadRequestError("Invalid expense kind.");
  }
  if (source !== undefined && !EXPENSE_SOURCES.includes(source)) {
    throw new BadRequestError("Invalid expense source.");
  }
  const parsedExpenseDate =
    expenseDate !== undefined && expenseDate !== null && expenseDate !== ""
      ? parseExpenseDate(expenseDate)
      : undefined;

  const { updatedExpense, memberIds } = await runInTransaction(async (session) => {
    const oldExpense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    if (!oldExpense) {
      throw new NotFoundError("Expense not found to update.");
    }

    const effectiveCreator = (oldExpense.created_by ?? oldExpense.paid_by).toString();
    if (effectiveCreator !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who added this expense can edit/delete it.");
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

    const nextPaidBy = paid_by ?? oldExpense.paid_by;

    if (!split_details || !amount || !nextPaidBy) {
      throw new BadRequestError("Missing required expense data.");
    }

    // Validate new splits (exact integer-paise equality) before mutating balances
    const newAmountPaise = toPaise(amount);
    const normalizedSplits = split_details.map((split) => {
      const sharePaise = toPaise(split.share);
      return {
        id: split.id,
        share: fromPaise(sharePaise),
        sharePaise,
      };
    });
    const totalSplitPaise = normalizedSplits.reduce(
      (sum, split) => sum + split.sharePaise,
      0
    );
    if (totalSplitPaise !== newAmountPaise) {
      throw new BadRequestError("The sum of new splits must equal the new total amount.");
    }

    // Validate all people in the new split are still group members and group is not archived
    const group = await Group.findById(oldExpense.group).session(session);
    if (!group) throw new NotFoundError("Group not found.");
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    const allInvolvedIds = [nextPaidBy, ...normalizedSplits.map((s) => s.id)];
    for (const personId of allInvolvedIds) {
      if (!memberIdsSet.has(personId!.toString())) {
        throw new BadRequestError(`Person with ID ${personId} is not a member of this group.`);
      }
    }

    // Compute combined net balance delta (reverse old + apply new) in a single bulkWrite
    const deltasPaise = new Map<string, number>();
    addDeltaPaise(deltasPaise, oldExpense.paid_by, -readPaise(oldExpense));
    for (const split of oldExpense.split_details) {
      addDeltaPaise(deltasPaise, split.id, readPaise(split));
    }
    addDeltaPaise(deltasPaise, nextPaidBy, newAmountPaise);
    for (const split of normalizedSplits) {
      addDeltaPaise(deltasPaise, split.id, -split.sharePaise);
    }
    await applyBalanceDeltas(oldExpense.group, deltasPaise, session);

    const updatePayload: Record<string, any> = {
      description,
      amount: fromPaise(newAmountPaise),
      amountPaise: newAmountPaise,
      paid_by: nextPaidBy,
      split_details: normalizedSplits,
      last_edited_by: verifiedPersonId,
      last_edited_at: new Date(),
      version: (oldExpense.version ?? 1) + 1,
    };
    if (category !== undefined) {
      updatePayload.category = category;
    }
    if (kind !== undefined) {
      updatePayload.kind = kind;
    }
    if (source !== undefined) {
      updatePayload.source = source;
    }
    if (parsedExpenseDate !== undefined) {
      updatePayload.expenseDate = parsedExpenseDate;
    }
    if (notes !== undefined) {
      updatePayload.notes = typeof notes === "string" ? notes.trim() : "";
    }

    const updated = await Expense.findByIdAndUpdate(
      expenseId,
      updatePayload,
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
    balance: fromPaise(readPaise(b)),
  }));
};

export const getSettlements = async (groupId: string) => {
  const rawBalancesQuery = Balance.find({ group: groupId }).populate('person', 'name');
  if (typeof (rawBalancesQuery as any).limit === 'function') {
    rawBalancesQuery.limit(200);
  }
  const rawBalances = await rawBalancesQuery.lean();

  const debtors: { person: any; paise: number }[] = [];
  const creditors: { person: any; paise: number }[] = [];

  for (const b of rawBalances) {
    const paise = readPaise(b);
    if (paise < 0) {
      debtors.push({ person: b.person, paise: -paise });
    } else if (paise > 0) {
      creditors.push({ person: b.person, paise });
    }
  }

  const transactions: { from: any; to: any; amount: number }[] = [];

  while (debtors.length > 0 && creditors.length > 0) {
    let maxDebtorIdx = 0;
    for (let i = 1; i < debtors.length; i++) {
      if (debtors[i].paise > debtors[maxDebtorIdx].paise) maxDebtorIdx = i;
    }
    let maxCreditorIdx = 0;
    for (let i = 1; i < creditors.length; i++) {
      if (creditors[i].paise > creditors[maxCreditorIdx].paise) maxCreditorIdx = i;
    }

    const debtor = debtors[maxDebtorIdx];
    const creditor = creditors[maxCreditorIdx];
    const transferPaise = Math.min(debtor.paise, creditor.paise);

    if (transferPaise > 0) {
      transactions.push({
        from: debtor.person,
        to: creditor.person,
        amount: fromPaise(transferPaise),
      });
    }

    debtor.paise -= transferPaise;
    creditor.paise -= transferPaise;

    if (debtor.paise === 0) debtors.splice(maxDebtorIdx, 1);
    if (creditor.paise === 0) creditors.splice(maxCreditorIdx, 1);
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
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    if (!memberIdsSet.has(fromPersonId) || !memberIdsSet.has(toPersonId)) {
      throw new BadRequestError("Both people must be members of this group.");
    }

    if (fromPersonId === toPersonId) {
      throw new BadRequestError("You cannot record a settlement with yourself.");
    }

    const amountPaise = toPaise(amount);
    if (amountPaise <= 0) throw new BadRequestError("Settlement amount must be greater than zero.");

    const fromBalDoc = await Balance.findOne({ person: fromPersonId, group: groupId }).session(session);
    const fromPaiseVal = fromBalDoc ? readPaise(fromBalDoc) : 0;
    if (fromPaiseVal >= 0) {
      throw new BadRequestError("You do not have an outstanding debt to settle in this group.");
    }
    if (amountPaise > Math.abs(fromPaiseVal)) {
      throw new BadRequestError("Settlement amount cannot exceed your outstanding debt.");
    }

    const toBalDoc = await Balance.findOne({ person: toPersonId, group: groupId }).session(session);
    const toPaiseVal = toBalDoc ? readPaise(toBalDoc) : 0;
    if (toPaiseVal <= 0) {
      throw new BadRequestError("Recipient does not have a positive creditor balance in this group.");
    }
    if (amountPaise > toPaiseVal) {
      throw new BadRequestError("Settlement amount cannot exceed recipient's owed balance.");
    }

    // from pays to → from balance goes up (less owed), to balance goes down
    const deltasPaise = new Map<string, number>();
    addDeltaPaise(deltasPaise, fromPersonId, amountPaise);
    addDeltaPaise(deltasPaise, toPersonId, -amountPaise);
    await applyBalanceDeltas(groupId, deltasPaise, session);

    const created = await Settlement.create(
      [{
        group: groupId,
        from: fromPersonId,
        to: toPersonId,
        amount: fromPaise(amountPaise),
        amountPaise,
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
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const isAllowed =
      settlement.from.toString() === verifiedPersonId ||
      settlement.to.toString() === verifiedPersonId ||
      effectiveOwner === verifiedPersonId;
    if (!isAllowed) {
      throw new ForbiddenError("Only settlement participants or the group owner can void a settlement.");
    }

    const amountPaise = readPaise(settlement);
    const deltasPaise = new Map<string, number>();
    addDeltaPaise(deltasPaise, settlement.from, -amountPaise);
    addDeltaPaise(deltasPaise, settlement.to, amountPaise);
    await applyBalanceDeltas(groupId, deltasPaise, session);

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

  const rows = (await query.lean()).map((row: any) => ({
    ...row,
    amount: fromPaise(readPaise(row)),
  }));
  if (!opts?.paginated && opts?.limit === undefined && opts?.before === undefined) {
    return rows;
  }

  const hasMore = rows.length > pageSize;
  const items = hasMore ? rows.slice(0, pageSize) : rows;
  const nextCursor = hasMore && items.length > 0 ? String((items[items.length - 1] as any)._id) : null;
  return { items, nextCursor, hasMore };
};

const mutateExpenseDisputes = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  computeDisputes: (expense: IExpense) => any[],
  logEvent: string,
  actor?: QueryInvalidationActor
) => {
  const { updatedExpense, memberIds } = await runInTransaction(async (session) => {
    const [expense, group] = await Promise.all([
      Expense.findOne({ _id: expenseId, group: groupId }).session(session),
      Group.findById(groupId).select("members archivedAt").session(session).lean(),
    ]);
    if (!group) throw new NotFoundError("Group not found.");
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const memberIdsList = (group.members || []).map((m: any) => m.toString());
    if (!memberIdsList.includes(verifiedPersonId)) {
      throw new ForbiddenError("You are not a member of this group.");
    }
    if (!expense || expense.deletedAt) {
      throw new NotFoundError("Expense not found.");
    }

    const nextDisputes = computeDisputes(expense);
    const updated = await Expense.findByIdAndUpdate(
      expenseId,
      { $set: { disputes: nextDisputes } },
      { new: true, session }
    )
      .populate("paid_by", "name")
      .populate("created_by", "name")
      .populate("last_edited_by", "name")
      .populate("disputes.person", "name")
      .populate("split_details.id", "name")
      .lean();

    return {
      updatedExpense: formatExpenseRow(updated),
      memberIds: memberIdsList,
    };
  });

  notifyQueryInvalidation(memberIds, [["group", groupId, "expenses"]], actor);

  expensesLogger.info(logEvent, {
    groupId,
    expenseId,
    personId: verifiedPersonId,
  });

  return updatedExpense;
};

export const disputeExpense = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  reason?: string,
  actor?: QueryInvalidationActor
) =>
  mutateExpenseDisputes(
    groupId,
    expenseId,
    verifiedPersonId,
    (expense) => {
      const effectiveCreator = (expense.created_by ?? expense.paid_by).toString();
      if (effectiveCreator === verifiedPersonId) {
        throw new BadRequestError("You cannot dispute an expense you added.");
      }

      const existingDisputes = Array.isArray(expense.disputes) ? [...expense.disputes] : [];
      const trimmedReason = typeof reason === "string" ? reason.trim() : "";
      const nextEntry = {
        person: new mongoose.Types.ObjectId(verifiedPersonId),
        ...(trimmedReason ? { reason: trimmedReason } : {}),
        createdAt: new Date(),
      };
      const existingIdx = existingDisputes.findIndex(
        (d: any) => (d.person?._id ?? d.person).toString() === verifiedPersonId
      );
      if (existingIdx >= 0) {
        existingDisputes[existingIdx] = nextEntry;
      } else {
        existingDisputes.push(nextEntry);
      }
      return existingDisputes;
    },
    "expense.disputed",
    actor
  );

export const clearExpenseDispute = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor
) =>
  mutateExpenseDisputes(
    groupId,
    expenseId,
    verifiedPersonId,
    (expense) => {
      const effectiveCreator = (expense.created_by ?? expense.paid_by).toString();
      const existingDisputes = Array.isArray(expense.disputes) ? expense.disputes : [];
      return effectiveCreator === verifiedPersonId
        ? []
        : existingDisputes.filter(
            (d: any) => (d.person?._id ?? d.person).toString() !== verifiedPersonId
          );
    },
    "expense.dispute_cleared",
    actor
  );
