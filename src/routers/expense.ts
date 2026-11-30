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
import { verifyGroupSecret, verifyDeviceSignature } from "@/middleware/auth";
import {
  expenseSchema,
  settlementSchema,
  validateBody,
  validateObjectIdParams,
} from "@/middleware/validate";
import { Router } from "express";

const expenseRouter = Router({ mergeParams: true });

// Validate :groupId on every nested route
expenseRouter.use(validateObjectIdParams('groupId'));

// ── READ ONLY (require groupSecret so strangers with only groupId cannot read) ──
expenseRouter.get('/expenses', verifyGroupSecret, getExpensesHandler);
expenseRouter.get('/balances', verifyGroupSecret, getGroupBalancesHandler);
expenseRouter.get('/settlements', verifyGroupSecret, getGroupSettlementsHandler);
expenseRouter.get('/settlements/history', verifyGroupSecret, getSettlementHistoryHandler);

// ── WRITE + DEVICE SIGNATURE + IDEMPOTENCY + ZOD VALIDATION ───────────────────
expenseRouter.post(
  '/expenses',
  verifyGroupSecret,
  verifyDeviceSignature,
  validateBody(expenseSchema),
  addExpenseHandler
);

expenseRouter.put(
  '/expenses/:expenseId',
  validateObjectIdParams('expenseId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  validateBody(expenseSchema),
  updateExpenseHandler
);

expenseRouter.delete(
  '/expenses/:expenseId',
  validateObjectIdParams('expenseId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  deleteExpenseHandler
);

expenseRouter.post(
  '/settlements',
  verifyGroupSecret,
  verifyDeviceSignature,
  validateBody(settlementSchema),
  recordSettlementHandler
);

export default expenseRouter;
