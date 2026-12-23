/** WebSocket message `type` values exchanged between the API and the web client. */

export const WS_SERVER_EVENTS = {
  AUTH_OK: 'auth_ok',
  AUTH_ERROR: 'auth_error',
  RATE_LIMITED: 'rate_limited',
  QUERY_INVALIDATE: 'query:invalidate',
  DEVICE_AUTH_PENDING: 'device_auth:pending',
  DEVICE_AUTH_RESOLVED: 'device_auth:resolved',
  DEVICE_AUTH_ACKED: 'device_auth:acked',
  DEVICE_REVOKED: 'device:revoked',
  ACCOUNT_DELETED: 'account:deleted',
  GROUP_KICKED: 'group:kicked',
  GROUP_MEMBER_RECOVERY_ISSUED: 'group:member_recovery_issued',
  ACCOUNT_RECOVERY_SIGN_IN: 'account:recovery_sign_in',
} as const;

export const WS_CLIENT_EVENTS = {
  AUTH_DEVICE: 'auth_device',
  WATCH_REQUEST: 'watch_request',
  DEVICE_AUTH_ACK: 'device_auth:ack',
  DEVICE_AUTH_RESOLVED_ACK: 'device_auth:resolved_ack',
  DEVICE_REVOKED_ACK: 'device:revoked_ack',
} as const;

export type WsServerEventType = (typeof WS_SERVER_EVENTS)[keyof typeof WS_SERVER_EVENTS];
export type WsClientEventType = (typeof WS_CLIENT_EVENTS)[keyof typeof WS_CLIENT_EVENTS];

/** `code` values carried by `auth_error`. */
export const WS_AUTH_ERROR_CODES = {
  DEVICE_AUTH_FAILED: 'device_auth_failed',
  INVALID_REQUEST_ID: 'invalid_request_id',
} as const;
