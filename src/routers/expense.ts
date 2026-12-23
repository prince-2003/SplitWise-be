import {
  addExpenseHandler,
  clearExpenseDisputeHandler,
  confirmExpenseHandler,
  rejectExpenseHandler,
  deleteExpenseHandler,
  disputeExpenseHandler,
  getExpensesHandler,
  getGroupBalancesHandler,
  getGroupSettlementsHandler,
  updateExpenseHandler,
  recordSettlementHandler,
  getSettlementHistoryHandler,
  voidSettlementHandler,
  confirmSettlementHandler,
  rejectSettlementHandler,
} from '@/controllers/expenses';
import {
  authenticateGroupDevice,
  authenticateGroupDeviceWithGroup,
  enforceIdempotency,
  requireGroupMember,
} from '@/middleware/auth';
import {
  confirmExpenseSchema,
  rejectExpenseSchema,
  disputeExpenseSchema,
  expenseSchema,
  settlementSchema,
  rejectSettlementSchema,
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
expenseRouter.get('/expenses', authenticateGroupDeviceWithGroup, requireGroupMember, getExpensesHandler);
expenseRouter.get('/balances', authenticateGroupDeviceWithGroup, requireGroupMember, getGroupBalancesHandler);
expenseRouter.get('/settlements', authenticateGroupDeviceWithGroup, requireGroupMember, getGroupSettlementsHandler);
expenseRouter.get('/settlements/history', authenticateGroupDeviceWithGroup, requireGroupMember, getSettlementHistoryHandler);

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

// Payer confirmation: an expense naming someone else as payer stays pending until each named
// payer confirms (or any of them rejects). Only named payers may call these (403 otherwise).
expenseRouter.post(
  '/expenses/:expenseId/confirm',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(confirmExpenseSchema),
  enforceIdempotency,
  confirmExpenseHandler
);

expenseRouter.post(
  '/expenses/:expenseId/reject',
  validateObjectIdParams('expenseId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(rejectExpenseSchema),
  enforceIdempotency,
  rejectExpenseHandler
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

// Creditor confirms a debtor-recorded (pending) settlement → balances applied atomically.
expenseRouter.post(
  '/settlements/:settlementId/confirm',
  validateObjectIdParams('settlementId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  confirmSettlementHandler
);

// Creditor rejects a pending settlement → no balance change.
expenseRouter.post(
  '/settlements/:settlementId/reject',
  validateObjectIdParams('settlementId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(rejectSettlementSchema),
  enforceIdempotency,
  rejectSettlementHandler
);

// Pending → debtor cancels (creditor DELETE = reject). Confirmed → void + reverse balances (tombstone).
expenseRouter.delete(
  '/settlements/:settlementId',
  validateObjectIdParams('settlementId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  voidSettlementHandler
);

export default expenseRouter;
