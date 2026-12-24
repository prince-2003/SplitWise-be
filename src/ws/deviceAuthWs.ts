import { replayPendingApprovalsToSocket as _replayPendingApprovalsToSocket } from "./auth";
import {
  notifyAccountDeleted as _notifyAccountDeleted,
  notifyApprovalResolved as _notifyApprovalResolved,
  notifyDeviceRevoked as _notifyDeviceRevoked,
  notifyGroupKicked as _notifyGroupKicked,
  notifyMemberRecoveryIssued as _notifyMemberRecoveryIssued,
  notifyNewApprovalRequest as _notifyNewApprovalRequest,
  notifyQueryInvalidation as _notifyQueryInvalidation,
  notifyRecoverySignIn as _notifyRecoverySignIn,
  notifySecurityAlert as _notifySecurityAlert,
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
const notifyMemberRecoveryIssued = _notifyMemberRecoveryIssued;
const notifyRecoverySignIn = _notifyRecoverySignIn;
const notifySecurityAlert = _notifySecurityAlert;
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
  notifyMemberRecoveryIssued,
  notifyRecoverySignIn,
  notifySecurityAlert,
  notifyAccountDeleted,
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
  initDeviceAuthWs,
  closeDeviceAuthWs,
};

export type { QueryInvalidationActor, InitDeviceAuthWsOptions };
export type { MemberRecoveryIssuedEvent } from "./broadcast";
