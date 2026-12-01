import { Expense, IExpense, ISplitDetail } from "@/models/expenses";
import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Settlement } from "@/models/settlement";
import mongoose from "mongoose";

export class ConflictError extends Error {
  details: Record<string, any>;
  constructor(message: string, details: Record<string, any>) {
    super(message);
    this.name = "ConflictError";
    this.details = details;
  }
}

const updateBalance = async (
  personId: string | mongoose.Types.ObjectId,
  groupId: string | mongoose.Types.ObjectId,
  changeAmount: number,
  session: mongoose.ClientSession
) => {
  return Balance.findOneAndUpdate(
    { person: personId, group: groupId },
    { $inc: { amount: changeAmount } },
    { new: true, upsert: true, session }
  );
};

export const runInTransaction = async <T>(
  fn: (session: mongoose.ClientSession) => Promise<T>
): Promise<T> => {
  const maxAttempts = 4;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const session = await mongoose.startSession();
    session.startTransaction();
    try {
      const result = await fn(session);
      await session.commitTransaction();
      return result;
    } catch (error: any) {
      if (session.inTransaction()) {
        await session.abortTransaction().catch(() => {});
      }
      const isTransient =
        error?.hasErrorLabel?.("TransientTransactionError") ||
        error?.errorLabels?.includes?.("TransientTransactionError") ||
        /Write conflict/i.test(error?.message || "");
      if (isTransient && attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 40 * attempt));
        continue;
      }
      throw error;
    } finally {
      await session.endSession();
    }
  }
  throw new Error("Transaction failed after retries.");
};

export const addExpenseToGroup = async (
  groupId: string,
  expenseData: Partial<IExpense>
): Promise<IExpense> => {
  const { description, amount, paid_by, split_details } = expenseData;

  return runInTransaction(async (session) => {
    const totalSplitCents = split_details!.reduce(
      (sum: number, split: ISplitDetail) => sum + Math.round(split.share * 100),
      0
    );
    if (totalSplitCents !== Math.round(amount! * 100)) {
      throw new Error("The sum of splits must equal the total expense amount.");
    }

    const group = await Group.findById(groupId).session(session);
    if (!group) {
      throw new Error("Group not found.");
    }

    const memberIds = group.members.map((id) => id.toString());
    const allInvolvedIds = [
      paid_by,
      ...split_details!.map((s: ISplitDetail) => s.id),
    ];
    for (const personId of allInvolvedIds) {
      if (!memberIds.includes(personId!.toString())) {
        throw new Error(
          `Person with ID ${personId} is not a member of this group.`
        );
      }
    }

    const [newExpense] = await Expense.create(
      [{ description, amount, paid_by, group: groupId, split_details }],
      { session }
    );

    await updateBalance(paid_by!, groupId, amount!, session);

    for (const split of split_details!) {
      await updateBalance(split.id.toString(), groupId, -split.share, session);
    }
    return newExpense;
  });
};

export const getExpensesForGroup = async (groupId: string): Promise<any[]> => {
  const expenses = await Expense.find({ group: groupId, deletedAt: null })
    .populate("paid_by", "name")
    .populate("split_details.id", "name")
    .lean();

  const transformedExpenses = expenses.map((expense) => ({
    ...expense,
    split_details: expense.split_details.map((split: any) => ({
      id: split.id._id,
      name: split.id.name,
      share: split.share,
    })),
  }));

  return transformedExpenses;
};

export const deleteExpenseFromGroup = async (
  groupId: string,
  expenseId: string,
  verifiedPersonId: string
): Promise<void> => {
  return runInTransaction(async (session) => {
    const expense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    if (!expense || expense.deletedAt) {
      throw new Error("Expense not found.");
    }

    if (expense.paid_by.toString() !== verifiedPersonId) {
      throw new Error("Only the person who paid this expense can delete it.");
    }

    const { group, amount, paid_by, split_details } = expense;
    await updateBalance(paid_by, group.toString(), -amount, session);
    for (const split of split_details) {
      await updateBalance(
        split.id.toString(),
        group.toString(),
        split.share,
        session
      );
    }
    // Soft delete (tombstone) so offline edits receive a 409 Conflict instead of a blind 404
    await Expense.findByIdAndUpdate(
      expenseId,
      { deletedAt: new Date(), deletedBy: verifiedPersonId },
      { session }
    );
  });
};

export const updateExpenseInGroup = async (
  groupId: string,
  expenseId: string,
  newExpenseData: Partial<IExpense>,
  verifiedPersonId: string,
  expectedVersion?: number
): Promise<IExpense> => {
  return runInTransaction(async (session) => {
    const oldExpense = await Expense.findOne({ _id: expenseId, group: groupId }).session(session);
    if (!oldExpense) {
      throw new Error("Expense not found to update.");
    }

    if (oldExpense.deletedAt) {
      throw new ConflictError("This expense was deleted while you were offline.", {
        reason: "deleted",
        deletedAt: oldExpense.deletedAt,
      });
    }

    if (
      expectedVersion !== undefined &&
      (oldExpense.version ?? 1) !== expectedVersion
    ) {
      throw new ConflictError(
        "This expense was modified by someone else while you were offline.",
        {
          reason: "version_mismatch",
          currentVersion: oldExpense.version ?? 1,
        }
      );
    }

    if (oldExpense.paid_by.toString() !== verifiedPersonId) {
      throw new Error("Only the person who paid this expense can update it.");
    }

    // Reverse old balance effect
    await updateBalance(
      oldExpense.paid_by,
      oldExpense.group.toString(),
      -oldExpense.amount,
      session
    );
    for (const split of oldExpense.split_details) {
      await updateBalance(
        split.id.toString(),
        oldExpense.group.toString(),
        split.share,
        session
      );
    }

    const { description, amount, paid_by, split_details } = newExpenseData;

    if (!split_details || !amount || !paid_by) {
      throw new Error("Missing required expense data.");
    }

    // Validate new splits (exact integer-cent equality)
    const totalSplitCents = split_details.reduce(
      (sum, split) => sum + Math.round(split.share * 100),
      0
    );
    if (totalSplitCents !== Math.round(amount * 100)) {
      throw new Error("The sum of new splits must equal the new total amount.");
    }

    // Validate all people in the new split are still group members
    const group = await Group.findById(oldExpense.group).session(session);
    if (!group) throw new Error("Group not found.");

    const memberIds = group.members.map((id) => id.toString());
    const allInvolvedIds = [paid_by, ...split_details.map((s) => s.id)];
    for (const personId of allInvolvedIds) {
      if (!memberIds.includes(personId!.toString())) {
        throw new Error(`Person with ID ${personId} is not a member of this group.`);
      }
    }

    // Apply new balance effect
    await updateBalance(paid_by, oldExpense.group.toString(), amount, session);
    for (const split of split_details) {
      await updateBalance(
        split.id.toString(),
        oldExpense.group.toString(),
        -split.share,
        session
      );
    }

    const updatedExpense = await Expense.findByIdAndUpdate(
      expenseId,
      {
        description,
        amount,
        paid_by,
        split_details,
        version: (oldExpense.version ?? 1) + 1,
      },
      { new: true, session }
    );

    return updatedExpense!;
  });
};

export const getBalances = async (groupId: string) => {
  const balances = await Balance.find({ group: groupId })
    .populate('person', 'name')
    .lean();

  if (!balances || balances.length === 0) {
    return [];
  }

  return balances.map((b) => ({
    person: b.person,
    balance: b.amount,
  }));
};

export const getSettlements = async (groupId: string) => {
  const rawBalances = await Balance.find({ group: groupId })
    .populate('person', 'name')
    .lean();

  const debtors: { person: any; amount: number }[] = [];
  const creditors: { person: any; amount: number }[] = [];

  rawBalances.forEach((b) => {
    if (b.amount < 0) {
      debtors.push({ person: b.person, amount: -b.amount });
    } else if (b.amount > 0) {
      creditors.push({ person: b.person, amount: b.amount });
    }
  });

  debtors.sort((a, b) => b.amount - a.amount);
  creditors.sort((a, b) => b.amount - a.amount);

  const transactions: { from: any; to: any; amount: number }[] = [];

  while (debtors.length > 0 && creditors.length > 0) {
    const debtor = debtors[0];
    const creditor = creditors[0];
    const transactionAmount = Math.round(Math.min(debtor.amount, creditor.amount) * 100) / 100;

    transactions.push({
      from: debtor.person,
      to: creditor.person,
      amount: transactionAmount,
    });

    debtor.amount -= transactionAmount;
    creditor.amount -= transactionAmount;

    if (debtor.amount < 0.01) debtors.shift();
    if (creditor.amount < 0.01) creditors.shift();
  }
  return transactions;
};

/** Record that a debt has been paid between two people in a group */
export const recordSettlement = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  amount: number,
  note?: string
) => {
  return runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new Error("Group not found.");

    const memberIds = group.members.map((id) => id.toString());
    if (!memberIds.includes(fromPersonId) || !memberIds.includes(toPersonId)) {
      throw new Error("Both people must be members of this group.");
    }

    if (fromPersonId === toPersonId) {
      throw new Error("You cannot record a settlement with yourself.");
    }

    if (amount <= 0) throw new Error("Settlement amount must be greater than zero.");

    const fromBalDoc = await Balance.findOne({ person: fromPersonId, group: groupId }).session(session);
    if (!fromBalDoc || fromBalDoc.amount >= -0.01) {
      throw new Error("You do not have an outstanding debt to settle in this group.");
    }
    if (amount > Math.abs(fromBalDoc.amount) + 0.01) {
      throw new Error("Settlement amount cannot exceed your outstanding debt.");
    }

    const toBalDoc = await Balance.findOne({ person: toPersonId, group: groupId }).session(session);
    if (!toBalDoc || toBalDoc.amount <= 0.01) {
      throw new Error("Recipient does not have a positive creditor balance in this group.");
    }

    // from pays to → from balance goes up (less owed), to balance goes down
    await updateBalance(fromPersonId, groupId, amount, session);
    await updateBalance(toPersonId, groupId, -amount, session);

    const settlement = await Settlement.create(
      [{
        group: groupId,
        from: fromPersonId,
        to: toPersonId,
        amount,
        note,
      }],
      { session }
    );

    return settlement[0];
  });
};

/** Get all recorded settlement payments for a group */
export const getSettlementHistory = async (groupId: string) => {
  return Settlement.find({ group: groupId })
    .populate('from', 'name')
    .populate('to', 'name')
    .sort({ settledAt: -1 })
    .lean();
};
