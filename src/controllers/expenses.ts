import { Request, Response } from 'express';
import {
  addExpenseToGroup,
  getExpensesForGroup,
  getBalances,
  getSettlements,
  deleteExpenseFromGroup,
  updateExpenseInGroup
} from '@/services/expenses';

const handleError = (res: Response, error: unknown) => {
  if (error instanceof Error) {
    // Check for specific error messages to return a 404
    if (error.message.includes('not found')) {
      return res.status(404).json({ message: error.message });
    }
    return res.status(400).json({ message: error.message });
  }
  return res.status(500).json({ message: 'An unknown error occurred.' });
};

export const addExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const expenseData = req.body;
    const newExpense = await addExpenseToGroup(groupId, expenseData);
    return res.status(201).json(newExpense);
  } catch (error) {
    handleError(res, error);
  }
};

export const getExpensesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    console.log('Fetching expenses for group:', groupId);
    const expenses = await getExpensesForGroup(groupId);
    return res.status(200).json(expenses);
  } catch (error) {
    handleError(res, error);
  }
};

export const getGroupBalancesHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const balances = await getBalances(groupId);
    return res.status(200).json(balances);
  } catch (error) {
    handleError(res, error);
  }
};

export const getGroupSettlementsHandler = async (req: Request, res: Response) => {
  try {
    const { groupId } = req.params;
    const settlements = await getSettlements(groupId);
    return res.status(200).json(settlements);
  } catch (error) {
    handleError(res, error);
  }
};

export const updateExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { expenseId } = req.params;
    const expenseData = req.body;
    const updatedExpense = await updateExpenseInGroup(expenseId, expenseData);
    return res.status(200).json(updatedExpense);
  } catch (error) {
    handleError(res, error);
  }
};

export const deleteExpenseHandler = async (req: Request, res: Response) => {
  try {
    const { expenseId } = req.params;
    await deleteExpenseFromGroup(expenseId);
    return res.status(204).send();
  } catch (error) {
    handleError(res, error);
  }
};