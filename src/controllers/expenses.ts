import { Request, Response } from "express";
import {
  addExpenseToGroup,
  ConflictError,
  getExpensesForGroup,
  getBalances,
  getSettlements,
  deleteExpenseFromGroup,
  updateExpenseInGroup,
  recordSettlement,
  getSettlementHistory,
} from "@/services/expenses";
import { saveIdempotencyResult } from "@/middleware/auth";

const handleError = (res: Response, error: unknown) => {
  if (error instanceof ConflictError) {
    return res.status(409).json({
      message: error.message,
      ...error.details,
    });
  }
  if (error instanceof Error) {
    if (error.message.includes("not found")) {
      return res.status(404).json({ message: error.message });
    }
    if (error.message.includes("Only the person")) {
      return res.status(403).json({ message: error.message });
    }
    return res.status(400).json({ message: error.message });
  }
  return res.status(500).json({ message: "An unknown error occurred." });
};

export const addExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { description, amount, paid_by, split_details } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    if (!description || !amount || !split_details) {
      return res.status(400).json({ message: "description, amount, and split_details are required." });
    }

    if (paid_by && paid_by !== verifiedPersonId) {
      return res.status(403).json({ message: "You can only add expenses paid by yourself." });
    }

    if (typeof amount !== "number" || amount <= 0) {
      return res.status(400).json({ message: "amount must be a positive number." });
    }

    const transformedSplitDetails = split_details.map((split: any) => ({
      id: split.id,
      share: split.share,
    }));

    const expenseData = {
      description,
      amount,
      paid_by: verifiedPersonId as any,
      split_details: transformedSplitDetails,
    };

    const newExpense = await addExpenseToGroup(groupId, expenseData);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 201, newExpense, res.locals.idempotencyMeta);
    return res.status(201).json(newExpense);
  } catch (error) {
    return handleError(res, error);
  }
};

export const getExpensesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const expenses = await getExpensesForGroup(groupId);
    return res.status(200).json(expenses);
  } catch (error) {
    return handleError(res, error);
  }
};

export const getGroupBalancesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const balances = await getBalances(groupId);
    return res.status(200).json(balances);
  } catch (error) {
    return handleError(res, error);
  }
};

export const getGroupSettlementsHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const settlements = await getSettlements(groupId);
    return res.status(200).json(settlements);
  } catch (error) {
    return handleError(res, error);
  }
};

export const updateExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, expenseId } = req.params;
    const { description, amount, paid_by, split_details, expectedVersion } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    if (paid_by && paid_by !== verifiedPersonId) {
      return res.status(403).json({ message: "You can only assign paid_by to yourself." });
    }

    const expenseData = {
      description,
      amount,
      paid_by: verifiedPersonId as any,
      split_details,
    };
    const updatedExpense = await updateExpenseInGroup(
      groupId,
      expenseId,
      expenseData,
      verifiedPersonId,
      expectedVersion
    );
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 200, updatedExpense, res.locals.idempotencyMeta);
    return res.status(200).json(updatedExpense);
  } catch (error) {
    return handleError(res, error);
  }
};

export const deleteExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, expenseId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const rawVersion = req.body?.expectedVersion ?? req.query?.expectedVersion;
    let expectedVersion: number | undefined;
    if (rawVersion !== undefined) {
      if (!/^[1-9]\d*$/.test(String(rawVersion))) {
        return res.status(400).json({ message: "expectedVersion must be a positive integer." });
      }
      expectedVersion = Number(rawVersion);
    }
    await deleteExpenseFromGroup(groupId, expenseId, verifiedPersonId, expectedVersion);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 204, null, res.locals.idempotencyMeta);
    return res.status(204).send();
  } catch (error) {
    return handleError(res, error);
  }
};

export const recordSettlementHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { to, amount, note } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    if (!to || !amount) {
      return res.status(400).json({ message: "to (person ID) and amount are required." });
    }
    if (typeof amount !== "number" || amount <= 0) {
      return res.status(400).json({ message: "amount must be a positive number." });
    }

    const settlement = await recordSettlement(groupId, verifiedPersonId, to, amount, note);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 201, settlement, res.locals.idempotencyMeta);
    return res.status(201).json(settlement);
  } catch (error) {
    return handleError(res, error);
  }
};

export const getSettlementHistoryHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const history = await getSettlementHistory(groupId);
    return res.status(200).json(history);
  } catch (error) {
    return handleError(res, error);
  }
};
