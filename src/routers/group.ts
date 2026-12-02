import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  completeDeviceLinkHandler,
  createDeviceLinkHandler,
  createGroupHandler,
  getGroupHandler,
  getInviteSecretHandler,
  kickMemberHandler,
  listMyDevicesHandler,
  recoverMemberDeviceHandler,
  revokeMyDeviceHandler,
  rotateInviteSecretHandler,
} from "@/controllers/group";
import {
  createAccountLinkHandler,
  listAccountDevicesHandler,
  listPendingDeviceApprovalsHandler,
  respondToDeviceApprovalHandler,
  revokeAccountDeviceHandler,
  unlockInvitedGroupsHandler,
} from "@/controllers/deviceAuth";
import { updateMyNameHandler } from "@/controllers/user";
import { requireTrustedDevice, verifyDeviceSignature, verifyGroupSecret } from "@/middleware/auth";
import {
  addMemberSchema,
  claimTokenSchema,
  completeDeviceLinkSchema,
  createGroupSchema,
  renameMeSchema,
  respondDeviceApprovalSchema,
  unlockInvitedSchema,
  validateBody,
  validateObjectIdParams,
} from "@/middleware/validate";
import { Router } from "express";

const groupRouter = Router();

groupRouter.post('/', validateBody(createGroupSchema), createGroupHandler);

groupRouter.get('/:groupId', validateObjectIdParams('groupId'), verifyGroupSecret, getGroupHandler);

groupRouter.post(
  '/:groupId/members',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  validateBody(addMemberSchema),
  addMemberToGroupHandler
);

groupRouter.post(
  '/:groupId/claim',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  validateBody(claimTokenSchema),
  claimMemberTokenHandler
);

// Signed self-rename: only the member who proves ownership via ECDSA signature can rename themselves
groupRouter.patch(
  '/:groupId/me',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  validateBody(renameMeSchema),
  updateMyNameHandler
);

// Google Drive-style invite link retrieval & rotation (requires ECDSA member proof)
groupRouter.get(
  '/:groupId/invite',
  validateObjectIdParams('groupId'),
  verifyDeviceSignature,
  getInviteSecretHandler
);

groupRouter.post(
  '/:groupId/invite/rotate',
  validateObjectIdParams('groupId'),
  verifyDeviceSignature,
  rotateInviteSecretHandler
);

// Multi-device linking: Device A generates a 5-min linkToken; Device B exchanges it for its own publicKey
groupRouter.post(
  '/:groupId/devices/link',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  createDeviceLinkHandler
);

groupRouter.post(
  '/:groupId/devices/complete',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  validateBody(completeDeviceLinkSchema),
  completeDeviceLinkHandler
);

// List & revoke your own linked devices
groupRouter.get(
  '/:groupId/devices',
  validateObjectIdParams('groupId'),
  verifyDeviceSignature,
  listMyDevicesHandler
);

groupRouter.delete(
  '/:groupId/devices/:kid',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  revokeMyDeviceHandler
);

// Group Owner Recovery: issue a 5-min recovery link for a member who lost all devices
groupRouter.post(
  '/:groupId/members/:personId/recover',
  validateObjectIdParams('groupId', 'personId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  recoverMemberDeviceHandler
);

// Group Owner Kick: remove a settled member from the group
groupRouter.delete(
  '/:groupId/members/:personId',
  validateObjectIdParams('groupId', 'personId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  kickMemberHandler
);

// Account-wide device approval, device list/revoke & account-link (authenticated via any verified group ECDSA key)
groupRouter.get(
  '/:groupId/device-auth/devices',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  listAccountDevicesHandler
);

groupRouter.delete(
  '/:groupId/device-auth/devices/:kid',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  requireTrustedDevice,
  revokeAccountDeviceHandler
);
groupRouter.get(
  '/:groupId/device-auth/pending',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  requireTrustedDevice,
  listPendingDeviceApprovalsHandler
);

groupRouter.post(
  '/:groupId/device-auth/:requestId/respond',
  validateObjectIdParams('groupId', 'requestId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  requireTrustedDevice,
  validateBody(respondDeviceApprovalSchema),
  respondToDeviceApprovalHandler
);

groupRouter.post(
  '/:groupId/device-auth/account-link',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  requireTrustedDevice,
  createAccountLinkHandler
);

groupRouter.post(
  '/:groupId/device-auth/unlock-invited',
  validateObjectIdParams('groupId'),
  verifyGroupSecret,
  verifyDeviceSignature,
  requireTrustedDevice,
  validateBody(unlockInvitedSchema),
  unlockInvitedGroupsHandler
);

export default groupRouter;
