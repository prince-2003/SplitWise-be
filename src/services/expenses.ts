import { Expense, IExpense, ISplitDetail } from "@/models/expenses";
import { Group } from "@/models/group";
import { Balance } from "@/models/balance";
import { Person } from "@/models/user";
import mongoose from "mongoose";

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

export const addExpenseToGroup = async (
  groupId: string,
  expenseData: Partial<IExpense>
): Promise<IExpense> => {
  const { description, amount, paid_by, split_details } = expenseData;

  const session = await mongoose.startSession();
  session.startTransaction();

  try {
    const totalSplit = split_details!.reduce(
      (sum: number, split: ISplitDetail) => sum + split.share,
      0
    );
    if (Math.abs(totalSplit - amount!) > 0.01) {
      throw new Error("The sum of splits must equal the total expense amount.");
    }

    const group = await Group.findById(groupId).session(session); // Associate read with the session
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
    await session.commitTransaction();
    return newExpense;
  } catch (error) {
    await session.abortTransaction();
    throw error;
  } finally {
    session.endSession();
  }
};

export const getExpensesForGroup = async (groupId: string): Promise<any[]> => {
  const expenses = await Expense.find({ group: groupId })
    .populate("paid_by", "name email")
    .populate("split_details.id", "name email")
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
  expenseId: string
): Promise<void> => {
  const session = await mongoose.startSession();
  session.startTransaction();

  try {
    const expense = await Expense.findById(expenseId).session(session);
    if (!expense) {
      throw new Error("Expense not found.");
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
    await Expense.findByIdAndDelete(expenseId).session(session);

    await session.commitTransaction();
  } catch (error) {
    await session.abortTransaction();
    throw error;
  } finally {
    session.endSession();
  }
};



export const updateExpenseInGroup = async (
  expenseId: string,
  newExpenseData: Partial<IExpense>,
  currentUserId: string
): Promise<IExpense> => {
  const session = await mongoose.startSession();
  session.startTransaction();

  try {
    const oldExpense = await Expense.findById(expenseId).session(session);
    if (!oldExpense) {
      throw new Error("Expense not found to update.");
    }

    if (oldExpense.paid_by.toString() !== currentUserId.toString()) {
      throw new Error("Only the person who paid this expense can update it.");
    }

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
    const totalSplit = split_details.reduce(
      (sum, split) => sum + split.share,
      0
    );
    if (Math.abs(totalSplit - amount) > 0.01) {
      throw new Error("The sum of new splits must equal the new total amount.");
    }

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
      { description, amount, paid_by, split_details },
      { new: true, session }
    );

    await session.commitTransaction();
    return updatedExpense!;
  } catch (error) {
    await session.abortTransaction();
    throw error;
  } finally {
    session.endSession();
  }
};
;

export const getBalances = async (groupId: string) => {
  const balances = await Balance.find({ group: groupId });

  if (!balances || balances.length === 0) {
    return [];
  }

  return balances.map((b) => ({
    id: b.person,
    balance: b.amount,
  }));
};

export const getSettlements = async (groupId: string) => {
  const balances = await getBalances(groupId);

  const debtors: any[] = [];
  const creditors: any[] = [];

  balances.forEach((b) => {
    if (b.balance < 0) {
      debtors.push({ person: b.id, amount: -b.balance });
    } else if (b.balance > 0) {
      creditors.push({ person: b.id, amount: b.balance });
    }
  });

  debtors.sort((a, b) => b.amount - a.amount);
  creditors.sort((a, b) => b.amount - a.amount);

  const transactions = [];

  while (debtors.length > 0 && creditors.length > 0) {
    const debtor = debtors[0];
    const creditor = creditors[0];
    const transactionAmount = Math.min(debtor.amount, creditor.amount);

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
