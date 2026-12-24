import {
  createPersonHandler,
  deleteMyAccountHandler,
  exportMyDataHandler,
  getMyGroupsHandler,
  getVapidKeyHandler,
  listMyNudgesHandler,
  markNudgeReadHandler,
  resolveContactHandler,
  subscribePushHandler,
  unsubscribePushHandler,
  updateMyUpiHandler,
} from '@/controllers/user';
import {
  cancelAccountLinksHandler,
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
  getMyEmailVerificationHandler,
  requestEmailCodeHandler,
  verifyEmailCodeHandler,
  verifyMyEmailHandler,
} from '@/controllers/emailVerification';
import {
  confirmRecoveryEmailHandler,
  getRecoveryEmailHandler,
  removeRecoveryEmailHandler,
  requestChangeCodeHandler,
  requestRecoveryEmailHandler,
  requestRecoverySignInHandler,
  signInWithRecoveryEmailHandler,
  verifyChangeCodeHandler,
  verifyRecoverySignInHandler,
} from '@/controllers/recoveryEmail';
import {
  authenticateAccountDevice,
  enforceIdempotency,
  requireTrustedDevice,
  verifyPollToken,
} from '@/middleware/auth';
import {
  accountLinkCompleteSchema,
  changeCodeSchema,
  changeCodeVerifySchema,
  confirmRecoveryEmailSchema,
  createUserSchema,
  deleteAccountSchema,
  deviceAuthRequestSchema,
  emailCodeRequestSchema,
  emailCodeVerifySchema,
  pushSubscribeSchema,
  pushUnsubscribeSchema,
  recoveryEmailSchema,
  removeRecoveryEmailSchema,
  recoverySignInRequestSchema,
  recoverySignInSchema,
  recoverySignInVerifySchema,
  respondDeviceApprovalSchema,
  unlockInvitedSchema,
  updateUpiSchema,
  validateBody,
  validateObjectIdParams,
  verifyMyEmailSchema,
} from '@/middleware/validate';
import { Router } from 'express';

const userRouter = Router();

// Note: GET /users and GET /users/:personId are intentionally disabled to prevent PII/balance enumeration.
userRouter.post('/', validateBody(createUserSchema), createPersonHandler);

// One-time email codes (email ownership proof). Unauthenticated; never reveal account existence.
userRouter.post('/email-code/request', validateBody(emailCodeRequestSchema), requestEmailCodeHandler);
userRouter.post('/email-code/verify', validateBody(emailCodeVerifySchema), verifyEmailCodeHandler);

// Existing accounts verify their email once from a signed-in (trusted) device.
userRouter.get(
  '/me/email-verification',
  authenticateAccountDevice,
  getMyEmailVerificationHandler
);
userRouter.post(
  '/me/email-verification',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(verifyMyEmailSchema),
  enforceIdempotency,
  verifyMyEmailHandler
);

// Recovery email: managed from a trusted device...
userRouter.get(
  '/me/recovery-email',
  authenticateAccountDevice,
  requireTrustedDevice,
  getRecoveryEmailHandler
);
userRouter.post(
  '/me/recovery-email/code',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(recoveryEmailSchema),
  enforceIdempotency,
  requestRecoveryEmailHandler
);
userRouter.put(
  '/me/recovery-email',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(confirmRecoveryEmailSchema),
  enforceIdempotency,
  confirmRecoveryEmailHandler
);
userRouter.delete(
  '/me/recovery-email',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(removeRecoveryEmailSchema),
  enforceIdempotency,
  removeRecoveryEmailHandler
);
// A code from one of the account's own inboxes, needed to change that email or delete the account.
userRouter.post(
  '/me/change-code',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(changeCodeSchema),
  enforceIdempotency,
  requestChangeCodeHandler
);
userRouter.post(
  '/me/change-code/verify',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(changeCodeVerifySchema),
  enforceIdempotency,
  verifyChangeCodeHandler
);
// ...and used, with a code sent to it, by a device that is not signed in.
// No proof of the main inbox: limits are in app.ts (per IP) and services/recoveryEmail.ts.
userRouter.post(
  '/recovery-email/request',
  validateBody(recoverySignInRequestSchema),
  requestRecoverySignInHandler
);
userRouter.post(
  '/recovery-email/verify',
  validateBody(recoverySignInVerifySchema),
  verifyRecoverySignInHandler
);
userRouter.post(
  '/recovery-email/sign-in',
  validateBody(recoverySignInSchema),
  signInWithRecoveryEmailHandler
);

// Authenticated email -> personId resolution for "Add friend" (POST /users no longer returns ids
// of existing accounts to anonymous callers).
userRouter.post(
  '/me/contacts',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(createUserSchema),
  enforceIdempotency,
  resolveContactHandler
);

userRouter.get(
  '/me/groups',
  authenticateAccountDevice,
  getMyGroupsHandler
);

userRouter.patch(
  '/me/upi',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(updateUpiSchema),
  enforceIdempotency,
  updateMyUpiHandler
);

// In-App Nudge Inbox & VAPID Web Push
userRouter.get(
  '/me/nudges',
  authenticateAccountDevice,
  requireTrustedDevice,
  listMyNudgesHandler
);

userRouter.patch(
  '/me/nudges/:nudgeId/read',
  validateObjectIdParams('nudgeId'),
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  markNudgeReadHandler
);

userRouter.get('/push/vapid-key', getVapidKeyHandler);

userRouter.post(
  '/me/push-subscribe',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(pushSubscribeSchema),
  enforceIdempotency,
  subscribePushHandler
);

userRouter.delete(
  '/me/push-subscribe',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(pushUnsubscribeSchema),
  enforceIdempotency,
  unsubscribePushHandler
);

// GDPR Data Export & Account Anonymization Deletion
userRouter.get(
  '/me/export',
  authenticateAccountDevice,
  requireTrustedDevice,
  exportMyDataHandler
);

userRouter.delete(
  '/me',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(deleteAccountSchema),
  enforceIdempotency,
  deleteMyAccountHandler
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
// Cancel every still-usable pairing link (pairing screen closed / QR hidden)
userRouter.delete(
  '/device-auth/account-link',
  authenticateAccountDevice,
  requireTrustedDevice,
  enforceIdempotency,
  cancelAccountLinksHandler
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
