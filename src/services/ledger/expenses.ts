import mongoose from "mongoose";
import { EXPENSE_CATEGORIES, EXPENSE_KINDS, EXPENSE_SOURCES, Expense, ExpenseStatus, IExpense, IExpenseDispute } from "@/models/expenses";
import { Group } from "@/models/group";
import { parseExpenseDate } from "@/utils/dates";
import { runInTransaction } from "@/utils/db";
import { fromPaise, readPaise, toPaise } from "@/utils/money";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from "@/utils/errors";
import { EXPENSE_INVALIDATION_KEYS, ExpenseMutationInput, PaginationQuery, expensesLogger, formatExpenseRow, idOf, notifyPendingPayers, populateExpenseQuery, readExpenseStatus, PersistInTx, findDeletedPersonIds, hasDepartedParty, notifyAffected, notifyDisputedCreator } from "./shared";
import { addExpenseEffect, applyBalanceDeltas } from "./balances";
import { assertKittyRules } from "./kitty";

/**
 * Payers named on an expense other than the person writing it. Each of them must confirm before
 * the expense affects balances, so nobody can create a debt between two other people.
 */
const computePendingPayerIds = (payerIds: unknown[], requesterId: string | undefined): string[] => {
  const pending = new Set<string>();
  for (const payer of payerIds) {
    const id = idOf(payer);
    if (id && id !== requesterId) pending.add(id);
  }
  return Array.from(pending);
};

/**
 * Reversing an active expense moves money onto its old payer/participants. Anyone who has left the
 * group or deleted their account can't be settled with afterwards, so refuse (409, not 403: the
 * client treats 403 as a revoked device). Flagging such an expense is refused too: nobody can fix it.
 */
const assertOldPartiesAreMembers = async (
  expense: IExpense,
  members: unknown[],
  session: mongoose.ClientSession
) => {
  const involved = [expense.paid_by, ...(expense.split_details || []).map((s) => s.id)];
  if (await hasDepartedParty(involved, members, session)) {
    throw new ConflictError(
      "This expense involves someone who has left the group or deleted their account, so it can't be changed, deleted or flagged."
    );
  }
};

/** New expense parties must not be deleted accounts (they stay in `members` while unsettled). */
const assertNoDeletedParties = async (ids: unknown[], session: mongoose.ClientSession) => {
  if ((await findDeletedPersonIds(ids, session)).size > 0) {
    throw new BadRequestError("Someone in this expense has deleted their account. Remove them and try again.");
  }
};

export const addExpenseToGroup = async (
  groupId: string,
  expenseData: ExpenseMutationInput,
  actor?: QueryInvalidationActor,
  persist?: PersistInTx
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
    const normalizedSplits = split_details!.map((split) => {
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
    await assertNoDeletedParties(allInvolvedIds, session);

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

    await persist?.(session, created);

    return { newExpense: created, memberIds: Array.from(memberIdsSet), pendingPayerIds };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);
  notifyPendingPayers(groupId, pendingPayerIds);
  if (pendingPayerIds.length === 0) notifyAffected(groupId, "expense_added", newExpense, effectiveCreator.toString());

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

export const getExpensesForGroup = async (
  groupId: string,
  opts?: PaginationQuery
) => {
  const filter: Record<string, unknown> = { group: groupId, deletedAt: null };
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
  } else if (typeof query.limit === "function") {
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
  actor?: QueryInvalidationActor,
  persist?: PersistInTx
): Promise<void> => {
  const { deleted, memberIds } = await runInTransaction(async (session) => {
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
      await assertOldPartiesAreMembers(expense, groupDoc.members, session);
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
    await persist?.(session, null);

    return { deleted: expense, memberIds: (groupDoc.members || []).map((id) => id.toString()) };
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

  if (readExpenseStatus(deleted) === "active") {
    notifyAffected(groupId, "expense_deleted", deleted, verifiedPersonId);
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
  actor?: QueryInvalidationActor,
  persist?: PersistInTx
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

  const { updatedExpense, memberIds, pendingPayerIds, before } = await runInTransaction(async (session) => {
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
    await assertNoDeletedParties(allInvolvedIds, session);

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
    if (oldStatus === "active") await assertOldPartiesAreMembers(oldExpense, group.members, session);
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

    const updatePayload: Record<string, unknown> = {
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
      { returnDocument: 'after', session }
    );

    await persist?.(session, updated);

    return {
      updatedExpense: updated!,
      memberIds: Array.from(memberIdsSet),
      pendingPayerIds: nextPendingPayerIds,
      before: oldExpense,
    };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);
  notifyPendingPayers(groupId, pendingPayerIds);
  if (readExpenseStatus(before) === "active") {
    notifyAffected(groupId, "expense_edited", updatedExpense, verifiedPersonId, { before, exclude: pendingPayerIds });
  } else if (pendingPayerIds.length === 0) {
    // It only starts counting now.
    notifyAffected(groupId, "expense_added", updatedExpense, verifiedPersonId);
  }

  expensesLogger.info("expense.updated", {
    groupId,
    expenseId,
    verifiedPersonId,
    amount: updatedExpense.amount,
    version: updatedExpense.version,
  });

  return updatedExpense;
};

const mutateExpenseDisputes = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string,
  computeDisputes: (
    expense: IExpense,
    members: mongoose.Types.ObjectId[],
    session: mongoose.ClientSession
  ) => IExpenseDispute[] | Promise<IExpenseDispute[]>,
  logEvent: string,
  actor?: QueryInvalidationActor
) => {
  const { updatedExpense, memberIds } = await runInTransaction(async (session) => {
    // Sequential: parallel ops on one transaction session fail on Atlas.
    const expense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    const group = await Group.findById(groupId).select("members archivedAt").session(session).lean();
    if (!group) throw new NotFoundError("Group not found.");
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const memberIdsList = (group.members || []).map((m) => m.toString());
    if (!memberIdsList.includes(verifiedPersonId)) {
      throw new ForbiddenError("You are not a member of this group.");
    }
    if (!expense || expense.deletedAt) {
      throw new NotFoundError("Expense not found.");
    }

    const nextDisputes = await computeDisputes(expense, group.members || [], session);
    const updated = await populateExpenseQuery(
      Expense.findByIdAndUpdate(
        expenseId,
        { $set: { disputes: nextDisputes } },
        { returnDocument: 'after', session }
      )
    ).lean();

    return {
      updatedExpense: formatExpenseRow(updated!),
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
) => {
  const updated = await mutateExpenseDisputes(
    groupId,
    expenseId,
    verifiedPersonId,
    async (expense, members, session) => {
      if (readExpenseStatus(expense) !== "active") {
        throw new BadRequestError(
          "Only confirmed expenses can be disputed. Reject it instead if you're a named payer."
        );
      }
      const effectiveCreator = (expense.created_by ?? expense.paid_by).toString();
      if (effectiveCreator === verifiedPersonId) {
        throw new BadRequestError("You cannot dispute an expense you added.");
      }
      await assertOldPartiesAreMembers(expense, members, session);

      const existingDisputes = Array.isArray(expense.disputes) ? [...expense.disputes] : [];
      const trimmedReason = typeof reason === "string" ? reason.trim() : "";
      const nextEntry = {
        person: new mongoose.Types.ObjectId(verifiedPersonId),
        ...(trimmedReason ? { reason: trimmedReason } : {}),
        createdAt: new Date(),
      };
      const existingIdx = existingDisputes.findIndex(
        (d) => (d.person?._id ?? d.person).toString() === verifiedPersonId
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
  notifyDisputedCreator(groupId, updated, verifiedPersonId);
  return updated;
};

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
    async (expense, members, session) => {
      const existingDisputes = Array.isArray(expense.disputes) ? expense.disputes : [];
      let others = existingDisputes.filter((d) => idOf(d.person) !== verifiedPersonId);
      if (idOf(expense.created_by ?? expense.paid_by) === verifiedPersonId) {
        // Nobody else can clear a flag whose raiser left or deleted their account.
        const current = new Set(members.map(String));
        const deleted = await findDeletedPersonIds(others.map((d) => d.person), session);
        others = others.filter((d) => {
          const raiser = idOf(d.person)!;
          return current.has(raiser) && !deleted.has(raiser);
        });
      }
      if (others.length > 0 && others.length === existingDisputes.length) {
        throw new BadRequestError("Only the person who raised a flag can clear it.");
      }
      return others;
    },
    "expense.dispute_cleared",
    actor
  );

