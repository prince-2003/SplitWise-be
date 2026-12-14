import {
  addMemberToGroupHandler,
  archiveGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createDeviceLinkHandler,
  createGroupHandler,
  createNudgeHandler,
  createTemplateHandler,
  deleteTemplateHandler,
  ensureDirectGroupHandler,
  getGroupHandler,
  getInviteSecretHandler,
  inviteMemberHandler,
  joinGroupHandler,
  kickMemberHandler,
  leaveGroupHandler,
  listMyDevicesHandler,
  listTemplatesHandler,
  previewClaimHandler,
  recoverMemberDeviceHandler,
  revokeMyDeviceHandler,
  rotateInviteSecretHandler,
  transferOwnershipHandler,
  updateGroupHandler,
  updateTemplateHandler,
} from '@/controllers/group';
import { updateMyNameHandler } from '@/controllers/user';
import {
  allowMemberOrInviteSecret,
  authenticateAccountDevice,
  authenticateGroupDevice,
  enforceIdempotency,
  optionalTrustedAccountDevice,
  requireGroupMember,
  requireGroupOwner,
  requireTrustedDevice,
  verifyInviteSecret,
} from '@/middleware/auth';
import {
  addMemberSchema,
  archiveGroupSchema,
  claimPreviewSchema,
  claimTokenSchema,
  completeDeviceLinkSchema,
  createGroupSchema,
  createNudgeSchema,
  createTemplateSchema,
  directGroupSchema,
  joinGroupSchema,
  renameMeSchema,
  transferOwnerSchema,
  updateGroupSchema,
  updateTemplateSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import { Router } from 'express';

const groupRouter = Router();

groupRouter.post(
  '/',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(createGroupSchema),
  enforceIdempotency,
  createGroupHandler
);

groupRouter.post(
  '/direct',
  authenticateAccountDevice,
  requireTrustedDevice,
  validateBody(directGroupSchema),
  enforceIdempotency,
  ensureDirectGroupHandler
);

groupRouter.get(
  '/:groupId',
  validateObjectIdParams('groupId'),
  allowMemberOrInviteSecret,
  getGroupHandler
);

// Anonymous (new guest email) or signed by a trusted device of the account that owns `email`.
groupRouter.post(
  '/:groupId/join',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(joinGroupSchema),
  optionalTrustedAccountDevice,
  joinGroupHandler
);

groupRouter.post(
  '/:groupId/members',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(addMemberSchema),
  enforceIdempotency,
  addMemberToGroupHandler
);

// Who a claim link is for (masked email), before claiming.
groupRouter.post(
  '/:groupId/claim/preview',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(claimPreviewSchema),
  previewClaimHandler
);

// Claiming needs identity: a signature from the invitee's trusted device, or an email proof.
groupRouter.post(
  '/:groupId/claim',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(claimTokenSchema),
  optionalTrustedAccountDevice,
  claimMemberTokenHandler
);

// Signed self-rename: only the member who proves ownership via ECDSA signature can rename themselves.
// Person.name is global (shared by every group), so group-only keys (trustedForAccount: false —
// e.g. claim-link or owner-recovered keys) must not be able to change it.
groupRouter.patch(
  '/:groupId/me',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireTrustedDevice,
  validateBody(renameMeSchema),
  enforceIdempotency,
  updateMyNameHandler
);

// Google Drive-style invite link retrieval & rotation (requires ECDSA member proof)
groupRouter.get(
  '/:groupId/invite',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  getInviteSecretHandler
);

groupRouter.post(
  '/:groupId/invite/rotate',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  enforceIdempotency,
  rotateInviteSecretHandler
);

// Multi-device linking: Device A generates a 5-min linkToken; Device B exchanges it for its own publicKey
groupRouter.post(
  '/:groupId/devices/link',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  createDeviceLinkHandler
);

groupRouter.post(
  '/:groupId/devices/complete',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(completeDeviceLinkSchema),
  completeDeviceLinkHandler
);

// List & revoke your own linked devices
groupRouter.get(
  '/:groupId/devices',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  listMyDevicesHandler
);

groupRouter.delete(
  '/:groupId/devices/:kid',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  revokeMyDeviceHandler
);

// Group Owner Recovery: issue a 5-min recovery link for a member who lost all devices
groupRouter.post(
  '/:groupId/members/:personId/recover',
  validateObjectIdParams('groupId', 'personId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  enforceIdempotency,
  recoverMemberDeviceHandler
);

// Any member (trusted device) can re-issue a fresh one-time claim link for a teammate who has not
// claimed yet; the previous link stops working. Rate-limited per group + invitee.
groupRouter.post(
  '/:groupId/members/:personId/invite',
  validateObjectIdParams('groupId', 'personId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireTrustedDevice,
  enforceIdempotency,
  inviteMemberHandler
);

// Group Owner Kick: remove a settled member from the group
groupRouter.delete(
  '/:groupId/members/:personId',
  validateObjectIdParams('groupId', 'personId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  enforceIdempotency,
  kickMemberHandler
);

// Group Ownership Transfer: owner promotes another current member
groupRouter.patch(
  '/:groupId/owner',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  validateBody(transferOwnerSchema),
  enforceIdempotency,
  transferOwnershipHandler
);

// Group Edit: owner updates group name and/or category (disallowed on direct groups)
groupRouter.patch(
  '/:groupId',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  validateBody(updateGroupSchema),
  enforceIdempotency,
  updateGroupHandler
);

// Group Archive / Unarchive: owner toggles read-only archived state (disallowed on direct groups)
groupRouter.patch(
  '/:groupId/archive',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  requireGroupOwner,
  validateBody(archiveGroupSchema),
  enforceIdempotency,
  archiveGroupHandler
);

// Group Leave: settled non-owner member leaves the group
groupRouter.post(
  '/:groupId/leave',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  leaveGroupHandler
);

// Payment Nudges
groupRouter.post(
  '/:groupId/nudges',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(createNudgeSchema),
  enforceIdempotency,
  createNudgeHandler
);

// Recurring Flatmate Templates
groupRouter.get(
  '/:groupId/templates',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  listTemplatesHandler
);

groupRouter.post(
  '/:groupId/templates',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(createTemplateSchema),
  enforceIdempotency,
  createTemplateHandler
);

groupRouter.patch(
  '/:groupId/templates/:templateId',
  validateObjectIdParams('groupId', 'templateId'),
  authenticateGroupDevice,
  requireGroupMember,
  validateBody(updateTemplateSchema),
  enforceIdempotency,
  updateTemplateHandler
);

groupRouter.delete(
  '/:groupId/templates/:templateId',
  validateObjectIdParams('groupId', 'templateId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  deleteTemplateHandler
);

export default groupRouter;
