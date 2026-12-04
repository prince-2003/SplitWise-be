import {
  addExpenseHandler,
  deleteExpenseHandler,
  getExpensesHandler,
  getGroupBalancesHandler,
  getGroupSettlementsHandler,
  updateExpenseHandler,
  recordSettlementHandler,
  getSettlementHistoryHandler,
  voidSettlementHandler,
} from '@/controllers/expenses';
import {
  authenticateGroupDevice,
  enforceIdempotency,
  requireGroupMember,
  requireSelfBodyField,
} from '@/middleware/auth';
import {
  expenseSchema,
  settlementSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import { Router } from 'express';

const expenseRouter = Router({ mergeParams: true });

// Validate :groupId on every nested route
expenseRouter.use(validateObjectIdParams('groupId'));

// ── READ ONLY (strictly ECDSA-authenticated group members) ───────────────────
expenseRouter.get('/expenses', authenticateGroupDevice, requireGroupMember, getExpensesHandler);
expenseRouter.get('/balances', authenticateGroupDevice, requireGroupMember, getGroupBalancesHandler);
expenseRouter.get('/settlements', authenticateGroupDevice, requireGroupMember, getGroupSettlementsHandler);
expenseRouter.get('/settlements/history', authenticateGroupDevice, requireGroupMember, getSettlementHistoryHandler);

// ── WRITE: DEVICE AUTH -> GROUP MEMBERSHIP -> VALIDATION -> SELF FIELD -> IDEMPOTENCY
expenseRouter.post(
  '/expenses',
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(expenseSchema),
  requireSelfBodyField('paid_by'),
  enforceIdempotency,
  addExpenseHandler
);

expenseRouter.put(
  '/expenses/:expenseId',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(expenseSchema),
  requireSelfBodyField('paid_by'),
  enforceIdempotency,
  updateExpenseHandler
);

expenseRouter.delete(
  '/expenses/:expenseId',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  deleteExpenseHandler
);

expenseRouter.post(
  '/settlements',
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(settlementSchema),
  enforceIdempotency,
  recordSettlementHandler
);

expenseRouter.delete(
  '/settlements/:settlementId',
  validateObjectIdParams('settlementId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  voidSettlementHandler
);

export default expenseRouter;
