import {
  TIMESTAMP_WINDOW_MS as _TIMESTAMP_WINDOW_MS,
  authenticateGroupDevice as _authenticateGroupDevice,
  authenticateAccountDevice as _authenticateAccountDevice,
} from './auth/deviceSignature';
import {
  verifyInviteSecret as _verifyInviteSecret,
  requireGroupMember as _requireGroupMember,
  requireGroupOwner as _requireGroupOwner,
  requireSelfBodyField as _requireSelfBodyField,
  allowMemberOrInviteSecret as _allowMemberOrInviteSecret,
  requireTrustedDevice as _requireTrustedDevice,
  verifyPollToken as _verifyPollToken,
} from './auth/groupAccess';
import {
  enforceIdempotency as _enforceIdempotency,
  saveIdempotencyResult as _saveIdempotencyResult,
} from './auth/idempotency';

const TIMESTAMP_WINDOW_MS = _TIMESTAMP_WINDOW_MS;
const verifyInviteSecret = _verifyInviteSecret;
const authenticateGroupDevice = _authenticateGroupDevice;
const authenticateAccountDevice = _authenticateAccountDevice;
const requireGroupMember = _requireGroupMember;
const requireGroupOwner = _requireGroupOwner;
const requireSelfBodyField = _requireSelfBodyField;
const allowMemberOrInviteSecret = _allowMemberOrInviteSecret;
const verifyPollToken = _verifyPollToken;
const enforceIdempotency = _enforceIdempotency;
const requireTrustedDevice = _requireTrustedDevice;
const saveIdempotencyResult = _saveIdempotencyResult;

export {
  TIMESTAMP_WINDOW_MS,
  verifyInviteSecret,
  authenticateGroupDevice,
  authenticateAccountDevice,
  requireGroupMember,
  requireGroupOwner,
  requireSelfBodyField,
  allowMemberOrInviteSecret,
  verifyPollToken,
  enforceIdempotency,
  requireTrustedDevice,
  saveIdempotencyResult,
};
