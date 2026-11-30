import {
  addExpenseHandler,
  deleteExpenseHandler,
  getExpensesHandler,
  getGroupBalancesHandler,
  getGroupSettlementsHandler,
  updateExpenseHandler,
  recordSettlementHandler,
  getSettlementHistoryHandler,
} from "@/controllers/expenses";
import { verifyGroupSecret, verifyPersonToken } from "@/middleware/auth";
import { Router } from "express";

const expenseRouter = Router({ mergeParams: true });

// ── READ ONLY (no auth needed — anyone with the groupId can view) ─────────────
expenseRouter.get('/expenses', getExpensesHandler);
expenseRouter.get('/balances', getGroupBalancesHandler);
expenseRouter.get('/settlements', getGroupSettlementsHandler);
expenseRouter.get('/settlements/history', getSettlementHistoryHandler);

// ── WRITE + OWNERSHIP (require groupSecret + rotating personToken) ──────────────
expenseRouter.post('/expenses', verifyGroupSecret, verifyPersonToken, addExpenseHandler);
expenseRouter.put('/expenses/:expenseId', verifyGroupSecret, verifyPersonToken, updateExpenseHandler);
expenseRouter.delete('/expenses/:expenseId', verifyGroupSecret, verifyPersonToken, deleteExpenseHandler);

// ── SETTLEMENT RECORDING (require personToken — the payer records it) ─────────
expenseRouter.post('/settlements', verifyGroupSecret, verifyPersonToken, recordSettlementHandler);

export default expenseRouter;