import { Request, Response } from "express";
import {
  addExpenseToGroup,
  clearExpenseDispute,
  disputeExpense,
  getExpensesForGroup,
  getBalances,
  getSettlements,
  deleteExpenseFromGroup,
  updateExpenseInGroup,
  recordSettlement,
  getSettlementHistory,
  voidSettlement,
} from "@/services/expenses";
import { persistIdempotency } from "@/controllers/helpers";
import { BadRequestError, sendErrorResponse } from "@/utils/errors";

const handleError = (res: Response, error: unknown) => {
  return sendErrorResponse(res, error);
};

export const addExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const { description, amount, paid_by, split_details, category, kind, source, expenseDate, notes } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    const transformedSplitDetails = split_details.map((split: any) => ({
      id: split.id,
      share: split.share,
    }));

    const expenseData = {
      description,
      amount,
      paid_by: (paid_by ?? verifiedPersonId) as any,
      created_by: verifiedPersonId as any,
      split_details: transformedSplitDetails,
      category,
      kind,
      source,
      expenseDate,
      notes,
    };

    const newExpense = await addExpenseToGroup(groupId, expenseData, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 201, newExpense);
    return res.status(201).json(newExpense);
  } catch (error) {
    return handleError(res, error);
  }
};

function parsePaginationQuery(req: Request) {
  const rawLimit = typeof req.query?.limit === "string" ? Number(req.query.limit) : undefined;
  const before =
    typeof req.query?.before === "string" && req.query.before.trim()
      ? req.query.before.trim()
      : undefined;
  const paginated = req.query?.paginated === "1" || req.query?.paginated === "true";
  return {
    paginated,
    limit: rawLimit !== undefined && Number.isFinite(rawLimit) ? rawLimit : undefined,
    before,
  };
}

export const getExpensesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const expenses = await getExpensesForGroup(groupId, parsePaginationQuery(req));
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
    const {
      description,
      amount,
      paid_by,
      split_details,
      expectedVersion,
      category,
      kind,
      source,
      expenseDate,
      notes,
    } = req.body;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    const expenseData = {
      description,
      amount,
      ...(paid_by !== undefined ? { paid_by } : {}),
      split_details,
      category,
      kind,
      source,
      expenseDate,
      notes,
    };
    const updatedExpense = await updateExpenseInGroup(
      groupId,
      expenseId,
      expenseData,
      verifiedPersonId,
      expectedVersion,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
    );
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updatedExpense);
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
        throw new BadRequestError("expectedVersion must be a positive integer.");
      }
      expectedVersion = Number(rawVersion);
    }
    await deleteExpenseFromGroup(groupId, expenseId, verifiedPersonId, expectedVersion, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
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

    const settlement = await recordSettlement(groupId, verifiedPersonId, to, amount, note, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 201, settlement);
    return res.status(201).json(settlement);
  } catch (error) {
    return handleError(res, error);
  }
};

export const voidSettlementHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, settlementId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await voidSettlement(groupId, settlementId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return handleError(res, error);
  }
};

export const getSettlementHistoryHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const history = await getSettlementHistory(groupId, parsePaginationQuery(req));
    return res.status(200).json(history);
  } catch (error) {
    return handleError(res, error);
  }
};

export const disputeExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, expenseId } = req.params;
    const { reason } = req.body ?? {};
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    const updated = await disputeExpense(groupId, expenseId, verifiedPersonId, reason, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return handleError(res, error);
  }
};

export const clearExpenseDisputeHandler = async (req: Request, res: Response) => {
  try {
    const { groupId, expenseId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;

    const updated = await clearExpenseDispute(groupId, expenseId, verifiedPersonId, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(groupId, verifiedPersonId, res, 200, updated);
    return res.status(200).json(updated);
  } catch (error) {
    return handleError(res, error);
  }
};
