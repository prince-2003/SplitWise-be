import {
  EXPENSE_CATEGORIES,
  EXPENSE_KINDS,
  EXPENSE_SOURCES,
  Expense,
  ExpenseStatus,
  IExpense,
  ISplitDetail,
} from "@/models/expenses";
import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Settlement, readSettlementStatus } from "@/models/settlement";
import { sendPushToPerson } from "@/utils/webPush";
import mongoose from "mongoose";
import { parseExpenseDate } from "@/utils/dates";
import { runInTransaction } from "@/utils/db";
import { logger, serializeError } from "@/utils/logger";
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

/** Legacy documents (written before payer confirmation existed) have no status: they are active. */
export const readExpenseStatus = (
  expense: { status?: string | null } | null | undefined
): ExpenseStatus =>
  expense?.status === "pending" || expense?.status === "rejected" ? expense.status : "active";

const idOf = (value: any): string | undefined => {
  const raw = value?._id ?? value;
  return raw === undefined || raw === null ? undefined : raw.toString();
};

/**
 * Payers named on an expense other than the person writing it. Each of them must confirm before
 * the expense affects balances, so nobody can create a debt between two other people.
 */
const computePendingPayerIds = (payerIds: any[], requesterId: string | undefined): string[] => {
  const pending = new Set<string>();
  for (const payer of payerIds) {
    const id = idOf(payer);
    if (id && id !== requesterId) pending.add(id);
  }
  return Array.from(pending);
};

/** Adds (sign=1) or reverses (sign=-1) one expense's effect on balances into a delta map. */
const addExpenseEffect = (
  map: Map<string, number>,
  payerId: string | mongoose.Types.ObjectId,
  amountPaise: number,
  splits: Array<{ id: any; share?: number; sharePaise?: number }>,
  sign: 1 | -1
) => {
  addDeltaPaise(map, payerId, sign * amountPaise);
  for (const split of splits) {
    addDeltaPaise(map, split.id, -sign * readPaise(split as any));
  }
};

/**
 * Trip-kitty pool in integer paise. Mirrors the client formula: +top-ups, -refunds,
 * -kitty-funded spends. Only ACTIVE (confirmed) expenses count.
 */
export const computeKittyPoolPaise = (expenses: any[]): number => {
  let pool = 0;
  for (const expense of expenses) {
    if (!expense || expense.deletedAt || readExpenseStatus(expense) !== "active") continue;
    const amountPaise = readPaise(expense);
    if (expense.kind === "kitty_topup") pool += amountPaise;
    else if (expense.kind === "kitty_refund") pool -= amountPaise;
    else if (expense.source === "kitty") pool -= amountPaise;
  }
  return pool;
};

const loadKittyPoolPaise = async (
  groupId: string | mongoose.Types.ObjectId,
  session: mongoose.ClientSession,
  excludeExpenseId?: string
): Promise<number> => {
  const rows = await Expense.find({
    group: groupId,
    deletedAt: null,
    $or: [{ kind: { $in: ["kitty_topup", "kitty_refund"] } }, { source: "kitty" }],
  })
    .select("kind source amount amountPaise status deletedAt")
    .session(session)
    .lean();
  return computeKittyPoolPaise(
    (rows || []).filter((row: any) => !excludeExpenseId || idOf(row._id) !== excludeExpenseId)
  );
};

/**
 * Server-enforced trip-kitty rules for expense writes (create + update). History written under
 * older rules (or before the kitty was disabled / its holder changed) is left untouched; only new
 * writes are validated.
 */
const assertKittyRules = async (args: {
  groupId: string | mongoose.Types.ObjectId;
  group: { kittyEnabled?: boolean | null; kittyHolder?: any };
  kind: string;
  source: string;
  payerId: string;
  requesterId: string;
  splits: Array<{ id: any; sharePaise: number }>;
  amountPaise: number;
  excludeExpenseId?: string;
  session: mongoose.ClientSession;
}) => {
  const { kind, source, payerId, requesterId, splits, amountPaise } = args;
  if (kind === "standard" && source !== "kitty") return;

  const holderId = idOf(args.group.kittyHolder);
  if (!args.group.kittyEnabled || !holderId) {
    throw new BadRequestError(
      "The trip kitty isn't set up for this group. Ask the group owner to enable it and choose a holder."
    );
  }

  if (kind === "kitty_topup") {
    if (source === "kitty") {
      throw new BadRequestError("A kitty top-up can't be paid from the kitty itself.");
    }
    if (payerId !== requesterId) {
      throw new BadRequestError("You can only top up the kitty with your own money — you must be the payer.");
    }
    if (payerId === holderId) {
      throw new BadRequestError("The kitty holder can't top up the kitty to themselves.");
    }
    if (
      splits.length !== 1 ||
      idOf(splits[0].id) !== holderId ||
      splits[0].sharePaise !== amountPaise
    ) {
      throw new BadRequestError("A kitty top-up must be split 100% to the kitty holder.");
    }
    return;
  }

  // Kitty-funded spend or kitty refund: only the holder handles the pool's money.
  // 400 (not 403): clients treat 403 on expense writes as a revoked device key.
  if (requesterId !== holderId) {
    throw new BadRequestError(
      kind === "kitty_refund"
        ? "Only the kitty holder can refund the kitty."
        : "Only the kitty holder can pay from the kitty."
    );
  }
  if (payerId !== holderId) {
    throw new BadRequestError("Kitty payments and refunds must be paid by the kitty holder.");
  }

  if (kind === "kitty_refund") {
    // Overspending the pool is allowed (the holder fronting money is legit); refunds are capped.
    // Concurrent refunds both write the holder's Balance doc, so the transaction retry re-checks.
    const poolPaise = await loadKittyPoolPaise(args.groupId, args.session, args.excludeExpenseId);
    if (amountPaise > poolPaise) {
      const available = fromPaise(Math.max(poolPaise, 0)).toFixed(2);
      throw new ConflictError(
        `This refund is more than what's left in the kitty (₹${available} available).`,
        { reason: "kitty_refund_exceeds_pool", poolPaise }
      );
    }
  }
};

const notifyPendingPayers = (groupId: string, pendingPayerIds: string[]) => {
  for (const payerId of pendingPayerIds) {
    void sendPushToPerson(payerId, { groupId, kind: "expense_confirm" }).catch((err) => {
      expensesLogger.warn("expense.confirm_push_failed", {
        groupId,
        payerId,
        error: serializeError(err),
      });
    });
  }
};

const EXPENSE_INVALIDATION_KEYS = (groupId: string): string[][] => [
  ["group", groupId, "expenses"],
  ["group", groupId, "balances"],
  ["group", groupId, "settlements"],
];

const populateExpenseQuery = <Q extends { populate: (...args: any[]) => any }>(query: Q): Q =>
  query
    .populate("paid_by", "name")
    .populate("created_by", "name")
    .populate("last_edited_by", "name")
    .populate("rejectedBy", "name")
    .populate("disputes.person", "name")
    .populate("split_details.id", "name");

const formatExpenseRow = (expense: any) => ({
  ...expense,
  amount: fromPaise(readPaise(expense)),
  kind: expense.kind ?? "standard",
  source: expense.source ?? "personal",
  status: readExpenseStatus(expense),
  pendingPayerIds: Array.isArray(expense.pendingPayerIds)
    ? expense.pendingPayerIds.map((id: any) => idOf(id)).filter(Boolean)
    : [],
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

  const { newExpense, memberIds, pendingPayerIds } = await runInTransaction(async (session) => {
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

    const requesterId = effectiveCreator.toString();
    await assertKittyRules({
      groupId,
      group,
      kind: kind ?? "standard",
      source: source ?? "personal",
      payerId: effectivePaidBy.toString(),
      requesterId,
      splits: normalizedSplits,
      amountPaise,
      session,
    });

    // Naming someone else as payer creates a pending expense: no balance effect until confirmed.
    const pendingPayerIds = computePendingPayerIds([effectivePaidBy], requesterId);
    const status: ExpenseStatus = pendingPayerIds.length > 0 ? "pending" : "active";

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
          status,
          pendingPayerIds,
        },
      ],
      { session }
    );

    if (status === "active") {
      const deltasPaise = new Map<string, number>();
      addExpenseEffect(deltasPaise, effectivePaidBy, amountPaise, normalizedSplits, 1);
      await applyBalanceDeltas(groupId, deltasPaise, session);
    }

    return { newExpense: created, memberIds: Array.from(memberIdsSet), pendingPayerIds };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);
  notifyPendingPayers(groupId, pendingPayerIds);

  expensesLogger.info("expense.created", {
    groupId,
    expenseId: newExpense._id?.toString(),
    paidBy: effectivePaidBy?.toString(),
    createdBy: effectiveCreator?.toString(),
    amount: newExpense.amount,
    splitCount: split_details?.length ?? 0,
    status: pendingPayerIds.length > 0 ? "pending" : "active",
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
  const query = populateExpenseQuery(Expense.find(filter).sort({ createdAt: -1, _id: -1 }));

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

    // Pending/rejected expenses never touched balances, so there is nothing to reverse.
    if (readExpenseStatus(expense) === "active") {
      const { group, paid_by, split_details } = expense;
      const deltasPaise = new Map<string, number>();
      addExpenseEffect(deltasPaise, paid_by, readPaise(expense), split_details, -1);
      await applyBalanceDeltas(group, deltasPaise, session);
    }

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

  const { updatedExpense, memberIds, pendingPayerIds } = await runInTransaction(async (session) => {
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

    await assertKittyRules({
      groupId: oldExpense.group,
      group,
      kind: kind ?? oldExpense.kind ?? "standard",
      source: source ?? oldExpense.source ?? "personal",
      payerId: nextPaidBy.toString(),
      requesterId: verifiedPersonId,
      splits: normalizedSplits,
      amountPaise: newAmountPaise,
      excludeExpenseId: expenseId,
      session,
    });

    // Re-derive confirmation state from the NEW payer(s): an edit naming someone else re-pends
    // the expense (and an active one has its balance effect reversed in the same transaction).
    const oldStatus = readExpenseStatus(oldExpense);
    const nextPendingPayerIds = computePendingPayerIds([nextPaidBy], verifiedPersonId);
    const nextStatus: ExpenseStatus = nextPendingPayerIds.length > 0 ? "pending" : "active";

    // Compute combined net balance delta (reverse old + apply new) in a single bulkWrite
    const deltasPaise = new Map<string, number>();
    if (oldStatus === "active") {
      addExpenseEffect(
        deltasPaise,
        oldExpense.paid_by,
        readPaise(oldExpense),
        oldExpense.split_details,
        -1
      );
    }
    if (nextStatus === "active") {
      addExpenseEffect(deltasPaise, nextPaidBy, newAmountPaise, normalizedSplits, 1);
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
      status: nextStatus,
      pendingPayerIds: nextPendingPayerIds,
      rejectedBy: null,
      rejectedReason: null,
      rejectedAt: null,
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

    return {
      updatedExpense: updated!,
      memberIds: Array.from(memberIdsSet),
      pendingPayerIds: nextPendingPayerIds,
    };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);
  notifyPendingPayers(groupId, pendingPayerIds);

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

const settlementLogger = expensesLogger.child({ feature: "settlements" });

const settlementInvalidationKeys = (groupId: string): string[][] => [
  ["group", groupId, "settlements"],
  ["group", groupId, "settlementsHistory"],
  ["group", groupId, "balances"],
];

/** Settlement docs written before the confirmation flow are confirmed (they already moved balances). */
const LEGACY_OR_CONFIRMED_FILTER = {
  $or: [{ status: "confirmed" }, { status: { $exists: false } }],
};

const readNetPaise = async (
  groupId: string,
  personId: string,
  session: mongoose.ClientSession
): Promise<number> => {
  const doc = await Balance.findOne({ person: personId, group: groupId }).session(session);
  return doc ? readPaise(doc) : 0;
};

/**
 * Validates a settlement amount against CURRENT net balances: the payer must owe, the receiver must
 * be owed, and the amount may not exceed either side. Returns an error message or null.
 * `perspective` only changes the wording (the debtor recording their own payment sees "you").
 */
const checkSettlementAgainstBalances = (
  fromNetPaise: number,
  toNetPaise: number,
  amountPaise: number,
  perspective: "debtor" | "other"
): string | null => {
  const asDebtor = perspective === "debtor";
  if (fromNetPaise >= 0) {
    return asDebtor
      ? "You do not have an outstanding debt to settle in this group."
      : "The payer does not have an outstanding debt in this group.";
  }
  if (amountPaise > Math.abs(fromNetPaise)) {
    return asDebtor
      ? "Settlement amount cannot exceed your outstanding debt."
      : "Settlement amount cannot exceed the payer's outstanding debt.";
  }
  if (toNetPaise <= 0) {
    return "Recipient does not have a positive creditor balance in this group.";
  }
  if (amountPaise > toNetPaise) {
    return "Settlement amount cannot exceed recipient's owed balance.";
  }
  return null;
};

const sumPendingPaise = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  session: mongoose.ClientSession
): Promise<number> => {
  const pending = await Settlement.find({
    group: groupId,
    from: fromPersonId,
    to: toPersonId,
    status: "pending",
  })
    .select("amount amountPaise")
    .session(session)
    .lean();
  return (pending || []).reduce((sum: number, s: any) => sum + readPaise(s), 0);
};

const applySettlementDeltas = async (
  groupId: string,
  fromPersonId: string | mongoose.Types.ObjectId,
  toPersonId: string | mongoose.Types.ObjectId,
  amountPaise: number,
  session: mongoose.ClientSession
) => {
  // from pays to → from balance goes up (less owed), to balance goes down
  const deltasPaise = new Map<string, number>();
  addDeltaPaise(deltasPaise, fromPersonId, amountPaise);
  addDeltaPaise(deltasPaise, toPersonId, -amountPaise);
  await applyBalanceDeltas(groupId, deltasPaise, session);
};

/**
 * Record that a debt has been paid between two people in a group.
 *
 * - Recorded by the debtor (`from`): created as `pending`; balances are NOT touched until the
 *   creditor confirms. Pending totals to the same creditor may not exceed what is owed (409).
 * - Recorded by the creditor (`to`, "payment received"): confirmed immediately and balances applied.
 *
 * `recordedById` defaults to the actor, then to `fromPersonId` (debtor-recorded).
 */
export const recordSettlement = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  amount: number,
  note?: string,
  actor?: QueryInvalidationActor,
  recordedById?: string
) => {
  const recordedBy = recordedById ?? actor?.personId ?? fromPersonId;
  const creditorRecorded = recordedBy === toPersonId && recordedBy !== fromPersonId;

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

    if (recordedBy !== fromPersonId && recordedBy !== toPersonId) {
      throw new ForbiddenError("You can only record payments you made or received.");
    }

    const amountPaise = toPaise(amount);
    if (amountPaise <= 0) throw new BadRequestError("Settlement amount must be greater than zero.");

    const fromNetPaise = await readNetPaise(groupId, fromPersonId, session);
    const toNetPaise = await readNetPaise(groupId, toPersonId, session);
    const problem = checkSettlementAgainstBalances(
      fromNetPaise,
      toNetPaise,
      amountPaise,
      creditorRecorded ? "other" : "debtor"
    );
    if (problem) throw new BadRequestError(problem);

    const now = new Date();
    if (creditorRecorded) {
      await applySettlementDeltas(groupId, fromPersonId, toPersonId, amountPaise, session);
    } else {
      const pendingPaise = await sumPendingPaise(groupId, fromPersonId, toPersonId, session);
      const capPaise = Math.min(Math.abs(fromNetPaise), toNetPaise);
      if (pendingPaise + amountPaise > capPaise) {
        throw new ConflictError(
          `You already have ${fromPaise(pendingPaise).toFixed(2)} awaiting confirmation to this person; ` +
            "this payment would take the pending total above what you owe.",
          { pendingAmount: fromPaise(pendingPaise), maxAmount: fromPaise(Math.max(capPaise - pendingPaise, 0)) }
        );
      }
    }

    const created = await Settlement.create(
      [{
        group: groupId,
        from: fromPersonId,
        to: toPersonId,
        amount: fromPaise(amountPaise),
        amountPaise,
        note,
        status: creditorRecorded ? "confirmed" : "pending",
        recordedBy,
        confirmedAt: creditorRecorded ? now : null,
        respondedBy: creditorRecorded ? recordedBy : null,
        respondedAt: creditorRecorded ? now : null,
      }],
      { session }
    );

    return { settlement: created[0], memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);

  if (!creditorRecorded) {
    // Privacy-safe push (fixed template, no amounts/names) asking the creditor to confirm.
    void sendPushToPerson(toPersonId, { groupId, kind: "settlement_pending" }).catch((err) => {
      settlementLogger.warn("settlement.push_dispatch_failed", {
        groupId,
        toPersonId,
        error: serializeError(err),
      });
    });
  }

  settlementLogger.info(creditorRecorded ? "settlement.recorded_confirmed" : "settlement.recorded_pending", {
    groupId,
    settlementId: settlement._id?.toString(),
    fromPersonId,
    toPersonId,
    recordedBy,
    amount: settlement.amount,
  });

  return settlement;
};

const loadSettlementForUpdate = async (
  groupId: string,
  settlementId: string,
  session: mongoose.ClientSession
) => {
  const [settlement, group] = await Promise.all([
    Settlement.findOne({ _id: settlementId, group: groupId }).session(session),
    Group.findById(groupId).session(session),
  ]);
  if (!settlement) throw new NotFoundError("Settlement not found.");
  if (!group) throw new NotFoundError("Group not found.");
  if (group.archivedAt) throw new BadRequestError("This group is archived.");
  return { settlement, group, status: readSettlementStatus(settlement) };
};

/** Moves a pending settlement to a terminal status; throws 409 if it was resolved concurrently. */
const transitionPending = async (
  groupId: string,
  settlementId: string,
  set: Record<string, unknown>,
  session: mongoose.ClientSession
) => {
  const res: any = await Settlement.updateOne(
    { _id: settlementId, group: groupId, status: "pending" },
    { $set: set },
    { session }
  );
  if (!res || res.matchedCount === 0) {
    throw new ConflictError("This payment is no longer pending.");
  }
};

const fetchSettlementView = async (settlementId: string, session: mongoose.ClientSession) => {
  const doc: any = await Settlement.findById(settlementId).session(session).lean();
  return doc ? { ...doc, status: readSettlementStatus(doc), amount: fromPaise(readPaise(doc)) } : doc;
};

/**
 * Creditor confirms a pending settlement. The amount is re-validated against CURRENT balances
 * (they may have moved since the debtor recorded it) and applied atomically.
 */
export const confirmSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor
) => {
  const { view, memberIds } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    const fromId = settlement.from.toString();
    const toId = settlement.to.toString();
    if (toId !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who received this payment can confirm it.");
    }
    if (status !== "pending") {
      throw new ConflictError(`This payment is already ${status}.`);
    }
    const members = new Set(group.members.map((m) => m.toString()));
    if (!members.has(fromId) || !members.has(toId)) {
      throw new ConflictError("This payment can no longer be confirmed: both people must still be members of this group.");
    }

    const amountPaise = readPaise(settlement);
    const [fromNetPaise, toNetPaise] = [
      await readNetPaise(groupId, fromId, session),
      await readNetPaise(groupId, toId, session),
    ];
    const problem = checkSettlementAgainstBalances(fromNetPaise, toNetPaise, amountPaise, "other");
    if (problem) {
      throw new ConflictError(
        `This payment can no longer be confirmed because balances have changed: ${problem} ` +
          "Reject it and ask for a new one with the current amount."
      );
    }

    const now = new Date();
    await transitionPending(
      groupId,
      settlementId,
      { status: "confirmed", confirmedAt: now, respondedBy: verifiedPersonId, respondedAt: now },
      session
    );
    await applySettlementDeltas(groupId, fromId, toId, amountPaise, session);

    return {
      view: await fetchSettlementView(settlementId, session),
      memberIds: Array.from(members),
    };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  settlementLogger.info("settlement.confirmed", { groupId, settlementId, verifiedPersonId });
  return view;
};

/** Creditor rejects a pending settlement. Balances are untouched. */
export const rejectSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  reason?: string,
  actor?: QueryInvalidationActor
) => {
  const { view, memberIds } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    if (settlement.to.toString() !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who received this payment can reject it.");
    }
    if (status !== "pending") {
      throw new ConflictError(`This payment is already ${status}.`);
    }
    const now = new Date();
    const trimmed = typeof reason === "string" ? reason.trim().slice(0, 200) : "";
    await transitionPending(
      groupId,
      settlementId,
      {
        status: "rejected",
        respondedBy: verifiedPersonId,
        respondedAt: now,
        rejectionReason: trimmed || null,
      },
      session
    );
    return {
      view: await fetchSettlementView(settlementId, session),
      memberIds: group.members.map((m) => m.toString()),
    };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  settlementLogger.info("settlement.rejected", { groupId, settlementId, verifiedPersonId });
  return view;
};

/**
 * DELETE on a settlement.
 * - pending:   the debtor (or group owner) cancels it → 'cancelled'; the creditor → 'rejected'.
 *              Balances are untouched.
 * - confirmed: participants or the group owner void it → balances reversed atomically and the
 *              document is kept as a 'voided' tombstone.
 */
export const voidSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const { memberIds, outcome } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    const fromId = settlement.from.toString();
    const toId = settlement.to.toString();
    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const members = group.members.map((m) => m.toString());
    const now = new Date();

    if (status === "pending") {
      if (fromId !== verifiedPersonId && toId !== verifiedPersonId && effectiveOwner !== verifiedPersonId) {
        throw new ForbiddenError("Only the person who recorded this payment can cancel it.");
      }
      const isCreditor = toId === verifiedPersonId && fromId !== verifiedPersonId;
      await transitionPending(
        groupId,
        settlementId,
        {
          status: isCreditor ? "rejected" : "cancelled",
          respondedBy: verifiedPersonId,
          respondedAt: now,
        },
        session
      );
      return { memberIds: members, outcome: isCreditor ? "rejected" : "cancelled" };
    }

    if (status !== "confirmed") {
      throw new ConflictError(`This payment was already ${status}.`);
    }

    const isAllowed =
      fromId === verifiedPersonId || toId === verifiedPersonId || effectiveOwner === verifiedPersonId;
    if (!isAllowed) {
      throw new ForbiddenError("Only settlement participants or the group owner can void a settlement.");
    }

    const res: any = await Settlement.updateOne(
      { _id: settlementId, group: groupId, ...LEGACY_OR_CONFIRMED_FILTER },
      { $set: { status: "voided", voidedAt: now, voidedBy: verifiedPersonId } },
      { session }
    );
    if (!res || res.matchedCount === 0) {
      throw new ConflictError("This payment was already voided.");
    }

    // Reverse the original application: from owes again, to is owed again.
    await applySettlementDeltas(groupId, fromId, toId, -readPaise(settlement), session);

    return { memberIds: members, outcome: "voided" };
  });

  if (memberIds.length > 0) {
    notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  }

  settlementLogger.info(`settlement.${outcome}`, {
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
    // Legacy rows (pre-confirmation flow) have no status and were applied immediately.
    status: readSettlementStatus(row),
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
    const updated = await populateExpenseQuery(
      Expense.findByIdAndUpdate(
        expenseId,
        { $set: { disputes: nextDisputes } },
        { new: true, session }
      )
    ).lean();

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
      if (readExpenseStatus(expense) !== "active") {
        throw new BadRequestError(
          "Only confirmed expenses can be disputed. Reject it instead if you're a named payer."
        );
      }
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

// ── Payer confirmation ───────────────────────────────────────────────────────

type ConfirmationDecision = { kind: "confirm" } | { kind: "reject"; reason?: string };

const decidePendingExpense = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  decision: ConfirmationDecision,
  expectedVersion: number | undefined,
  actor?: QueryInvalidationActor
) => {
  const { updatedExpense, memberIds, nextStatus } = await runInTransaction(async (session) => {
    const [expense, group] = await Promise.all([
      Expense.findOne({ _id: expenseId, group: groupId }).session(session),
      Group.findById(groupId).select("members archivedAt").session(session).lean(),
    ]);
    if (!group) throw new NotFoundError("Group not found.");
    if (group.archivedAt) throw new BadRequestError("This group is archived.");
    if (!expense) throw new NotFoundError("Expense not found.");
    if (expense.deletedAt) {
      if (expectedVersion !== undefined) {
        throw new ConflictError("This expense was deleted while you were offline.", {
          reason: "deleted",
          deletedAt: expense.deletedAt,
        });
      }
      throw new NotFoundError("Expense not found.");
    }

    const status = readExpenseStatus(expense);
    const pending = (expense.pendingPayerIds || []).map((id: any) => idOf(id)!);
    const namedPayers = new Set<string>([idOf(expense.paid_by)!, ...pending]);
    if (!namedPayers.has(verifiedPersonId)) {
      throw new ForbiddenError("Only a payer named on this expense can confirm or reject it.");
    }

    const currentVersion = expense.version ?? 1;
    if (expectedVersion !== undefined && currentVersion !== expectedVersion) {
      throw new ConflictError("This expense was changed after you loaded it. Review it and try again.", {
        reason: "version_mismatch",
        currentVersion,
      });
    }
    if (status !== "pending") {
      throw new ConflictError(
        status === "rejected"
          ? "This expense was already rejected."
          : "This expense is already confirmed.",
        { reason: `already_${status}`, currentVersion }
      );
    }
    if (!pending.includes(verifiedPersonId)) {
      throw new ConflictError("You already confirmed this expense.", {
        reason: "already_confirmed",
        currentVersion,
      });
    }

    const now = new Date();
    let update: Record<string, any>;
    let resultingStatus: ExpenseStatus;
    if (decision.kind === "reject") {
      const trimmedReason = typeof decision.reason === "string" ? decision.reason.trim() : "";
      resultingStatus = "rejected";
      update = {
        status: "rejected",
        pendingPayerIds: [],
        rejectedBy: verifiedPersonId,
        rejectedReason: trimmedReason || null,
        rejectedAt: now,
        version: currentVersion + 1,
      };
    } else {
      const remaining = pending.filter((id) => id !== verifiedPersonId);
      resultingStatus = remaining.length === 0 ? "active" : "pending";
      if (resultingStatus === "active") {
        // Last confirmation: the expense now counts, atomically with the status flip.
        const deltasPaise = new Map<string, number>();
        addExpenseEffect(
          deltasPaise,
          expense.paid_by,
          readPaise(expense),
          expense.split_details,
          1
        );
        await applyBalanceDeltas(expense.group, deltasPaise, session);
      }
      update = {
        status: resultingStatus,
        pendingPayerIds: remaining,
        version: currentVersion + 1,
      };
    }

    const updated = await populateExpenseQuery(
      Expense.findByIdAndUpdate(expenseId, { $set: update }, { new: true, session })
    ).lean();

    return {
      updatedExpense: formatExpenseRow(updated),
      memberIds: (group.members || []).map((m: any) => m.toString()),
      nextStatus: resultingStatus,
    };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);

  expensesLogger.info(
    decision.kind === "reject" ? "expense.rejected" : "expense.confirmed",
    { groupId, expenseId, personId: verifiedPersonId, status: nextStatus }
  );

  return updatedExpense;
};

/** A named payer confirms a pending expense; the last confirmation applies its balances. */
export const confirmExpense = (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  expectedVersion?: number,
  actor?: QueryInvalidationActor
) =>
  decidePendingExpense(groupId, expenseId, verifiedPersonId, { kind: "confirm" }, expectedVersion, actor);

/** A named payer rejects a pending expense; it never affects balances. */
export const rejectExpense = (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  reason?: string,
  expectedVersion?: number,
  actor?: QueryInvalidationActor
) =>
  decidePendingExpense(
    groupId,
    expenseId,
    verifiedPersonId,
    { kind: "reject", reason },
    expectedVersion,
    actor
  );
