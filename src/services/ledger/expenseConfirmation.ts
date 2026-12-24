import { Expense, ExpenseStatus } from "@/models/expenses";
import { Group } from "@/models/group";
import { runInTransaction } from "@/utils/db";
import { readPaise } from "@/utils/money";
import { notifyQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from "@/utils/errors";
import { EXPENSE_INVALIDATION_KEYS, expensesLogger, formatExpenseRow, idOf, notifyAffected, populateExpenseQuery, readExpenseStatus } from "./shared";
import { addExpenseEffect, applyBalanceDeltas } from "./balances";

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
    // Sequential: parallel ops on one transaction session fail on Atlas.
    const expense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    const group = await Group.findById(groupId).select("members archivedAt").session(session).lean();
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
    const pending = (expense.pendingPayerIds || []).map((id) => idOf(id)!);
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
    let update: Record<string, unknown>;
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
      Expense.findByIdAndUpdate(expenseId, { $set: update }, { returnDocument: 'after', session })
    ).lean();

    return {
      updatedExpense: formatExpenseRow(updated!),
      memberIds: (group.members || []).map((m) => m.toString()),
      nextStatus: resultingStatus,
    };
  });

  notifyQueryInvalidation(memberIds, EXPENSE_INVALIDATION_KEYS(groupId), actor);
  if (nextStatus === "active") {
    // It charges people from now on. Whoever wrote it already knows.
    const writer = (updatedExpense.created_by ?? updatedExpense.paid_by) as unknown;
    notifyAffected(groupId, "expense_added", updatedExpense, verifiedPersonId, { exclude: [idOf(writer)!] });
  }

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
