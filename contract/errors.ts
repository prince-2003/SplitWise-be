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

/** `code` of the 409 (with `devices`) returned when approving or signing in a device needs one removed first. */
export const DEVICE_LIMIT_REACHED_CODE = 'DEVICE_LIMIT_REACHED';
/** `reason` sent to a device that was signed out to make room for a new one, not by someone's choice to revoke it. */
export const DEVICE_LIMIT_REVOKE_REASON = 'max_devices_evicted';

/**
 * Sent with the refusal after a correct code from the main inbox when the account is protected: what it
 * really has to finish signing in with. Never sent before that code, so it reveals nothing to a stranger.
 */
export interface OneMoreStep {
  passkey: boolean;
  backupCode: boolean;
  recoveryEmail: boolean;
  otherDevice: boolean;
}

/** 403 for account-wide actions attempted from a device that is not account-trusted. */
export const TRUSTED_DEVICE_REQUIRED_MESSAGE =
  'Verify this device from an existing trusted device before managing account-wide access.';
export const UNTRUSTED_REVOKE_TRUSTED_MESSAGE = 'Verify this device to remove a trusted device.';
