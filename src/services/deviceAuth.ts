import { authorizeKeyAcrossAllGroups } from "./deviceAuth/shared";
import {
  clearPendingApprovalsForPerson,
  completeTrustedDeviceRecovery,
  getDeviceApprovalStatus,
  listPendingDeviceApprovals,
  requestDeviceApproval,
  respondToDeviceApproval,
} from "./deviceAuth/approvals";
import {
  cancelAccountLinks,
  completeAccountLink,
  createAccountLink,
  unlockInvitedGroups,
} from "./deviceAuth/accountLinks";
import {
  listAccountDevices,
  revokeAccountDevice,
} from "./deviceAuth/devices";

export {
  clearPendingApprovalsForPerson,
  completeTrustedDeviceRecovery,
  authorizeKeyAcrossAllGroups,
  requestDeviceApproval,
  getDeviceApprovalStatus,
  listPendingDeviceApprovals,
  respondToDeviceApproval,
  createAccountLink,
  cancelAccountLinks,
  completeAccountLink,
  unlockInvitedGroups,
  listAccountDevices,
  revokeAccountDevice,
};
