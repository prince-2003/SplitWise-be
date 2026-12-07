/** Error codes / messages in API responses that the web client matches on. */

/** `reason` of the 409 returned when an idempotent replay has no stored response. */
export const REPLAY_UNAVAILABLE_REASON = 'replay_unavailable';
export const REPLAY_UNAVAILABLE_MESSAGE = 'This request was already processed. Please retry the action.';

/** `code` of the 409 returned when a member/account still has unsettled balances. */
export const UNSETTLED_BALANCES_CODE = 'UNSETTLED_BALANCES';

export const CLAIM_TOKEN_EXPIRED_MESSAGE =
  'This invite link has expired. Ask a group member to send you a new one.';
export const GROUP_INVITE_EXPIRED_MESSAGE =
  'This invite link has expired. Ask a group member for a new link.';

/** 403 for account-wide actions attempted from a device that is not account-trusted. */
export const TRUSTED_DEVICE_REQUIRED_MESSAGE =
  'Verify this device from an existing trusted device before managing account-wide access.';
export const UNTRUSTED_REVOKE_TRUSTED_MESSAGE = 'Verify this device to remove a trusted device.';
