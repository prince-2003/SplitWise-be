import {
  addExpenseHandler,
  clearExpenseDisputeHandler,
  deleteExpenseHandler,
  disputeExpenseHandler,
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
} from '@/middleware/auth';
import {
  disputeExpenseSchema,
  expenseSchema,
  settlementSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import { Router } from 'express';

const expenseRouter = Router({ mergeParams: true });

// Validate :groupId on every route this router defines — and ONLY those. This router is mounted
// at /groups/:groupId ahead of groupRouter, so an unscoped `.use()` would also run for literal
// group routes such as POST /groups/direct (groupId="direct") and reject them with 400 before
// groupRouter is reached. Keep this list in sync with the route prefixes below.
expenseRouter.use(['/expenses', '/balances', '/settlements'], validateObjectIdParams('groupId'));

// ── READ ONLY (strictly ECDSA-authenticated group members) ───────────────────
expenseRouter.get('/expenses', authenticateGroupDevice, requireGroupMember, getExpensesHandler);
expenseRouter.get('/balances', authenticateGroupDevice, requireGroupMember, getGroupBalancesHandler);
expenseRouter.get('/settlements', authenticateGroupDevice, requireGroupMember, getGroupSettlementsHandler);
expenseRouter.get('/settlements/history', authenticateGroupDevice, requireGroupMember, getSettlementHistoryHandler);

// ── WRITE: DEVICE AUTH -> GROUP MEMBERSHIP -> VALIDATION -> IDEMPOTENCY
expenseRouter.post(
  '/expenses',
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(expenseSchema),
  enforceIdempotency,
  addExpenseHandler
);

expenseRouter.put(
  '/expenses/:expenseId',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(expenseSchema),
  enforceIdempotency,
  updateExpenseHandler
);

expenseRouter.post(
  '/expenses/:expenseId/dispute',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(disputeExpenseSchema),
  enforceIdempotency,
  disputeExpenseHandler
);

expenseRouter.delete(
  '/expenses/:expenseId/dispute',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  clearExpenseDisputeHandler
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
