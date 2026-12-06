import { replayPendingApprovalsToSocket as _replayPendingApprovalsToSocket } from "./auth";
import {
  notifyAccountDeleted as _notifyAccountDeleted,
  notifyApprovalResolved as _notifyApprovalResolved,
  notifyDeviceRevoked as _notifyDeviceRevoked,
  notifyGroupKicked as _notifyGroupKicked,
  notifyNewApprovalRequest as _notifyNewApprovalRequest,
  notifyQueryInvalidation as _notifyQueryInvalidation,
  notifyTrustedQueryInvalidation as _notifyTrustedQueryInvalidation,
  type QueryInvalidationActor,
} from "./broadcast";
import {
  closeDeviceAuthWs as _closeDeviceAuthWs,
  initDeviceAuthWs as _initDeviceAuthWs,
  type InitDeviceAuthWsOptions,
} from "./server";

const replayPendingApprovalsToSocket = _replayPendingApprovalsToSocket;
const notifyNewApprovalRequest = _notifyNewApprovalRequest;
const notifyApprovalResolved = _notifyApprovalResolved;
const notifyDeviceRevoked = _notifyDeviceRevoked;
const notifyGroupKicked = _notifyGroupKicked;
const notifyAccountDeleted = _notifyAccountDeleted;
const notifyQueryInvalidation = _notifyQueryInvalidation;
const notifyTrustedQueryInvalidation = _notifyTrustedQueryInvalidation;
const initDeviceAuthWs = _initDeviceAuthWs;
const closeDeviceAuthWs = _closeDeviceAuthWs;

export {
  replayPendingApprovalsToSocket,
  notifyNewApprovalRequest,
  notifyApprovalResolved,
  notifyDeviceRevoked,
  notifyGroupKicked,
  notifyAccountDeleted,
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
  initDeviceAuthWs,
  closeDeviceAuthWs,
};

export type { QueryInvalidationActor, InitDeviceAuthWsOptions };
