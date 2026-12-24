import { WebSocket } from "ws";
import { getCoordinationAdapter } from "@/utils/coordination";
import {
  AuthedSocket,
  groupRoomKey,
  groupUserSockets,
  requestSockets,
  sendJson,
  userSockets,
} from "./rooms";
import { WS_SERVER_EVENTS, type SecurityAlertEvent } from "@contract/index";

export const WS_BROADCAST_CHANNEL = "splitr:ws:broadcast";

export interface QueryInvalidationActor {
  personId?: string;
  kid?: string;
}

export function deliverNewApprovalRequestLocal(
  personId: string,
  reqItem: { _id: string; code?: string; deviceLabel: string; createdAt: string }
): boolean {
  const sockets = userSockets.get(personId);
  if (!sockets || sockets.size === 0) return false;
  let notified = false;
  for (const ws of sockets) {
    if (ws.trustedForAccount === false) continue;
    sendJson(ws, {
      type: WS_SERVER_EVENTS.DEVICE_AUTH_PENDING,
      requests: [reqItem],
      replay: false,
    });
    notified = true;
  }
  return notified;
}

export function deliverApprovalResolvedLocal(
  requestId: string,
  payload: {
    status: "approved" | "denied" | "expired";
    groups?: { groupId: string; groupSecret: string }[];
    personId?: string;
  }
): boolean {
  const sockets = requestSockets.get(requestId);
  if (!sockets || sockets.size === 0) return false;
  for (const ws of sockets) {
    sendJson(ws, {
      type: WS_SERVER_EVENTS.DEVICE_AUTH_RESOLVED,
      requestId,
      ...payload,
    });
  }
  return true;
}

export function deliverDeviceRevokedLocal(
  personId: string,
  kid: string,
  requestId?: string,
  reason?: string
): boolean {
  const deliverToSet = (sockets: Set<AuthedSocket> | undefined): boolean => {
    if (!sockets || sockets.size === 0) return false;
    let hit = false;
    for (const ws of sockets) {
      const matchesSocket = !ws.kid || ws.kid === kid || ws.legacyKid === kid;
      if (matchesSocket) {
        sendJson(ws, {
          type: WS_SERVER_EVENTS.DEVICE_REVOKED,
          kid,
          ...(requestId ? { requestId } : {}),
          ...(reason ? { reason } : {}),
        });
        hit = true;
        if (ws.kid === kid || ws.legacyKid === kid) {
          setTimeout(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.close(4001, "Device revoked");
            }
          }, 3000);
        }
      }
    }
    return hit;
  };

  let notified = deliverToSet(userSockets.get(personId));
  const suffix = `:${personId}`;
  for (const [roomKey, sockets] of groupUserSockets.entries()) {
    if (roomKey.endsWith(suffix)) {
      if (deliverToSet(sockets)) {
        notified = true;
      }
    }
  }
  return notified;
}

export function deliverGroupKickedLocal(personId: string, groupId: string): boolean {
  const payload = {
    type: WS_SERVER_EVENTS.GROUP_KICKED,
    groupId,
  };
  let sent = false;
  const sockets = userSockets.get(personId);
  if (sockets && sockets.size > 0) {
    for (const ws of sockets) {
      sendJson(ws, payload);
      sent = true;
    }
  }
  const groupSockets = groupUserSockets.get(groupRoomKey(groupId, personId));
  if (groupSockets && groupSockets.size > 0) {
    for (const ws of groupSockets) {
      sendJson(ws, payload);
      sent = true;
    }
  }
  return sent;
}

export function deliverAccountDeletedLocal(personId: string): boolean {
  const closeSet = (sockets: Set<AuthedSocket> | undefined): boolean => {
    if (!sockets || sockets.size === 0) return false;
    let closed = false;
    for (const ws of sockets) {
      if (ws.readyState === WebSocket.OPEN) {
        sendJson(ws, {
          type: WS_SERVER_EVENTS.DEVICE_REVOKED,
          reason: "account_deleted",
        });
        ws.close(4001, "Account deleted");
        closed = true;
      }
    }
    return closed;
  };

  let hit = closeSet(userSockets.get(personId));
  const suffix = `:${personId}`;
  for (const [roomKey, sockets] of groupUserSockets.entries()) {
    if (roomKey.endsWith(suffix)) {
      if (closeSet(sockets)) {
        hit = true;
      }
    }
  }
  return hit;
}

export interface MemberRecoveryIssuedEvent {
  groupId: string;
  groupName?: string;
  issuedByName?: string;
}

/**
 * Security alert to the TARGET member's trusted sockets (account room plus any group rooms)
 * when a group owner issues a device-recovery link for them.
 */
export function deliverMemberRecoveryIssuedLocal(
  personId: string,
  event: MemberRecoveryIssuedEvent
): boolean {
  return sendToTrustedSockets(personId, {
    type: WS_SERVER_EVENTS.GROUP_MEMBER_RECOVERY_ISSUED,
    groupId: event.groupId,
    ...(event.groupName ? { groupName: event.groupName } : {}),
    ...(event.issuedByName ? { issuedByName: event.issuedByName } : {}),
  });
}

export interface RecoverySignInEvent {
  /** The device that signed in; it is not alerted about itself. */
  kid: string;
  deviceLabel?: string;
}

/** Security alert to the account's other devices when one signed in with the recovery email. */
export function deliverRecoverySignInLocal(personId: string, event: RecoverySignInEvent): boolean {
  return sendToTrustedSockets(
    personId,
    {
      type: WS_SERVER_EVENTS.ACCOUNT_RECOVERY_SIGN_IN,
      ...(event.deviceLabel ? { deviceLabel: event.deviceLabel } : {}),
    },
    event.kid
  );
}

export interface SecurityAlert {
  event: SecurityAlertEvent;
  /** The device that did it; it is not alerted about itself. */
  kid?: string;
  deviceLabel?: string;
}

/** Security alert to the account's other devices about a new way in that was used or made. */
export function deliverSecurityAlertLocal(personId: string, alert: SecurityAlert): boolean {
  return sendToTrustedSockets(
    personId,
    {
      type: WS_SERVER_EVENTS.ACCOUNT_SECURITY_ALERT,
      event: alert.event,
      ...(alert.deviceLabel ? { deviceLabel: alert.deviceLabel } : {}),
    },
    alert.kid
  );
}

function sendToTrustedSockets(
  personId: string,
  payload: Record<string, unknown>,
  exceptKid?: string
): boolean {
  const delivered = new Set<AuthedSocket>();
  const deliverToSet = (sockets: Set<AuthedSocket> | undefined) => {
    if (!sockets) return;
    for (const ws of sockets) {
      if (ws.trustedForAccount === false || delivered.has(ws)) continue;
      if (exceptKid && ws.kid === exceptKid) continue;
      sendJson(ws, payload);
      delivered.add(ws);
    }
  };
  deliverToSet(userSockets.get(personId));
  const suffix = `:${personId}`;
  for (const [roomKey, sockets] of groupUserSockets.entries()) {
    if (roomKey.endsWith(suffix)) deliverToSet(sockets);
  }
  return delivered.size > 0;
}

export function deliverQueryInvalidationLocal(
  personIds: string[],
  keys: string[][],
  actor: QueryInvalidationActor | undefined,
  trustedOnly: boolean
): boolean {
  if (!keys || keys.length === 0) return false;
  let sent = false;
  const payload = {
    type: WS_SERVER_EVENTS.QUERY_INVALIDATE,
    keys,
    ...(actor?.personId ? { actorPersonId: actor.personId } : {}),
    ...(actor?.kid ? { actorKid: actor.kid } : {}),
  };
  const uniqueIds = new Set(personIds.map((id) => id.toString()));
  for (const personId of uniqueIds) {
    const sockets = userSockets.get(personId);
    if (!sockets || sockets.size === 0) continue;
    for (const ws of sockets) {
      if (trustedOnly && ws.trustedForAccount === false) continue;
      sendJson(ws, payload);
      sent = true;
    }
  }

  if (!trustedOnly) {
    const keysByGroup = new Map<string, string[][]>();
    for (const k of keys) {
      if (Array.isArray(k) && k[0] === "group" && typeof k[1] === "string" && k[1]) {
        let groupKeys = keysByGroup.get(k[1]);
        if (!groupKeys) {
          groupKeys = [];
          keysByGroup.set(k[1], groupKeys);
        }
        groupKeys.push(k);
      }
    }
    for (const [targetGroupId, groupKeys] of keysByGroup.entries()) {
      const groupPayload = {
        type: WS_SERVER_EVENTS.QUERY_INVALIDATE,
        keys: groupKeys,
        ...(actor?.personId ? { actorPersonId: actor.personId } : {}),
        ...(actor?.kid ? { actorKid: actor.kid } : {}),
      };
      for (const personId of uniqueIds) {
        const groupSockets = groupUserSockets.get(groupRoomKey(targetGroupId, personId));
        if (!groupSockets || groupSockets.size === 0) continue;
        for (const ws of groupSockets) {
          sendJson(ws, groupPayload);
          sent = true;
        }
      }
    }
  }
  return sent;
}

/** What instances publish to each other; each payload matches its local delivery function. */
export type BroadcastEvent =
  | { kind: "approval_pending"; personId: string; reqItem: Parameters<typeof deliverNewApprovalRequestLocal>[1] }
  | { kind: "approval_resolved"; requestId: string; payload: Parameters<typeof deliverApprovalResolvedLocal>[1] }
  | { kind: "device_revoked"; personId: string; kid: string; requestId?: string; reason?: string }
  | { kind: "group_kicked"; personId: string; groupId: string }
  | { kind: "account_deleted"; personId: string }
  | { kind: "member_recovery_issued"; personId: string; event: Parameters<typeof deliverMemberRecoveryIssuedLocal>[1] }
  | { kind: "recovery_sign_in"; personId: string; event: RecoverySignInEvent }
  | { kind: "security_alert"; personId: string; event: SecurityAlert }
  | {
      kind: "query_invalidate";
      personIds: string[];
      keys: Parameters<typeof deliverQueryInvalidationLocal>[1];
      actor?: Parameters<typeof deliverQueryInvalidationLocal>[2];
      trustedOnly?: boolean;
    };

export function dispatchBroadcastEvent(event: BroadcastEvent): void {
  if (!event || typeof event !== "object") return;
  if (event.kind === "approval_pending") {
    deliverNewApprovalRequestLocal(event.personId, event.reqItem);
  } else if (event.kind === "approval_resolved") {
    deliverApprovalResolvedLocal(event.requestId, event.payload);
  } else if (event.kind === "device_revoked") {
    deliverDeviceRevokedLocal(event.personId, event.kid, event.requestId, event.reason);
  } else if (event.kind === "group_kicked") {
    deliverGroupKickedLocal(event.personId, event.groupId);
  } else if (event.kind === "account_deleted") {
    deliverAccountDeletedLocal(event.personId);
  } else if (event.kind === "member_recovery_issued") {
    deliverMemberRecoveryIssuedLocal(event.personId, event.event);
  } else if (event.kind === "recovery_sign_in") {
    deliverRecoverySignInLocal(event.personId, event.event);
  } else if (event.kind === "security_alert") {
    deliverSecurityAlertLocal(event.personId, event.event);
  } else if (event.kind === "query_invalidate") {
    deliverQueryInvalidationLocal(
      event.personIds,
      event.keys,
      event.actor,
      Boolean(event.trustedOnly)
    );
  }
}

export function notifyNewApprovalRequest(
  personId: string,
  reqItem: { _id: string; code?: string; deviceLabel: string; createdAt: string }
): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "approval_pending",
    personId,
    reqItem,
  });
  return true;
}

export function notifyApprovalResolved(
  requestId: string,
  payload: {
    status: "approved" | "denied" | "expired" | "completed";
    groups?: { groupId: string; groupSecret: string }[];
    personId?: string;
  }
): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "approval_resolved",
    requestId,
    payload,
  });
  return true;
}

export function notifyDeviceRevoked(
  personId: string,
  kid: string,
  requestId?: string,
  reason?: string
): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "device_revoked",
    personId,
    kid,
    requestId,
    reason,
  });
  return true;
}

export function notifyGroupKicked(personId: string, groupId: string): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "group_kicked",
    personId,
    groupId,
  });
  return true;
}

export function notifyAccountDeleted(personId: string): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "account_deleted",
    personId,
  });
  return true;
}

function emitQueryInvalidation(
  personIds: string[],
  keys: string[][],
  actor: QueryInvalidationActor | undefined,
  trustedOnly: boolean
): boolean {
  if (!keys || keys.length === 0) return false;
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "query_invalidate",
    personIds: personIds.map((id) => id.toString()),
    keys,
    actor,
    trustedOnly,
  });
  return true;
}

export function notifyMemberRecoveryIssued(
  personId: string,
  event: MemberRecoveryIssuedEvent
): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "member_recovery_issued",
    personId,
    event,
  });
  return true;
}

export function notifyRecoverySignIn(personId: string, event: RecoverySignInEvent): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "recovery_sign_in",
    personId,
    event,
  });
  return true;
}

export function notifySecurityAlert(personId: string, event: SecurityAlert): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, { kind: "security_alert", personId, event });
  return true;
}

export function notifyQueryInvalidation(
  personIds: string[],
  keys: string[][],
  actor?: QueryInvalidationActor
): boolean {
  return emitQueryInvalidation(personIds, keys, actor, false);
}

export function notifyTrustedQueryInvalidation(
  personIds: string[],
  keys: string[][],
  actor?: QueryInvalidationActor
): boolean {
  return emitQueryInvalidation(personIds, keys, actor, true);
}
