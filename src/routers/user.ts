import {
  createPersonHandler,
  getMyGroupsHandler,
} from '@/controllers/user';
import {
  completeAccountLinkHandler,
  createAccountLinkHandler,
  getDeviceApprovalStatusHandler,
  listAccountDevicesHandler,
  listPendingDeviceApprovalsHandler,
  requestDeviceApprovalHandler,
  respondToDeviceApprovalHandler,
  revokeAccountDeviceHandler,
  unlockInvitedGroupsHandler,
} from '@/controllers/deviceAuth';
import {
  authenticateAccountDevice,
  enforceIdempotency,
  requireTrustedDevice,
  verifyPollToken,
} from '@/middleware/auth';
import {
  accountLinkCompleteSchema,
  createUserSchema,
  deviceAuthRequestSchema,
  respondDeviceApprovalSchema,
  unlockInvitedSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import { Router } from 'express';

const userRouter = Router();

// Note: GET /users and GET /users/:personId are intentionally disabled to prevent PII/balance enumeration.
userRouter.post('/', validateBody(createUserSchema), createPersonHandler);

userRouter.get(
  '/me/groups',
  authenticateAccountDevice,
  enforceIdempotency,
  getMyGroupsHandler
);

// Account-level device sign-in approval & account-link completion
userRouter.post(
  '/device-auth/request',
  validateBody(deviceAuthRequestSchema),
  requestDeviceApprovalHandler
);
userRouter.get(
  '/device-auth/:requestId/status',
  validateObjectIdParams('requestId'),
  verifyPollToken,
  getDeviceApprovalStatusHandler
);
userRouter.post(
  '/device-auth/account-link/complete',
  validateBody(accountLinkCompleteSchema),
  completeAccountLinkHandler
);

// Authenticated account-level device management (requires account ECDSA signature)
userRouter.get(
  '/device-auth/devices',
  authenticateAccountDevice,
  enforceIdempotency,
  listAccountDevicesHandler
);
userRouter.delete(
  '/device-auth/devices/:kid',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  revokeAccountDeviceHandler
);
userRouter.get(
  '/device-auth/pending',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  listPendingDeviceApprovalsHandler
);
userRouter.post(
  '/device-auth/:requestId/respond',
  validateObjectIdParams('requestId'),
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(respondDeviceApprovalSchema),
  enforceIdempotency,
  respondToDeviceApprovalHandler
);
userRouter.post(
  '/device-auth/account-link',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  createAccountLinkHandler
);
userRouter.post(
  '/device-auth/unlock-invited',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(unlockInvitedSchema),
  enforceIdempotency,
  unlockInvitedGroupsHandler
);

export default userRouter;
