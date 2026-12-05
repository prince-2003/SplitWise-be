import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createDeviceLinkHandler,
  createGroupHandler,
  ensureDirectGroupHandler,
  getGroupHandler,
  getInviteSecretHandler,
  joinGroupHandler,
  kickMemberHandler,
  listMyDevicesHandler,
  recoverMemberDeviceHandler,
  revokeMyDeviceHandler,
  rotateInviteSecretHandler,
  transferOwnershipHandler,
} from '@/controllers/group';
import { updateMyNameHandler } from '@/controllers/user';
import {
  allowMemberOrInviteSecret,
  authenticateAccountDevice,
  authenticateGroupDevice,
  enforceIdempotency,
  requireGroupMember,
  requireGroupOwner,
  requireTrustedDevice,
  verifyInviteSecret,
} from '@/middleware/auth';
import {
  addMemberSchema,
  claimTokenSchema,
  completeDeviceLinkSchema,
  createGroupSchema,
  directGroupSchema,
  joinGroupSchema,
  renameMeSchema,
  transferOwnerSchema,
  validateBody,
  validateObjectIdParams,
} from '@/middleware/validate';
import { Router } from 'express';

const groupRouter = Router();

groupRouter.post('/', validateBody(createGroupSchema), createGroupHandler);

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

groupRouter.post(
  '/:groupId/join',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(joinGroupSchema),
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

groupRouter.post(
  '/:groupId/claim',
  validateObjectIdParams('groupId'),
  verifyInviteSecret,
  validateBody(claimTokenSchema),
  claimMemberTokenHandler
);

// Signed self-rename: only the member who proves ownership via ECDSA signature can rename themselves
groupRouter.patch(
  '/:groupId/me',
  validateObjectIdParams('groupId'),
  authenticateGroupDevice,
  requireGroupMember,
  enforceIdempotency,
  validateBody(renameMeSchema),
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

export default groupRouter;
