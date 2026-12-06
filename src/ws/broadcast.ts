import { WebSocket } from "ws";
import { getCoordinationAdapter } from "@/utils/coordination";
import { requestSockets, sendJson, userSockets } from "./rooms";

export const WS_BROADCAST_CHANNEL = "splitr:ws:broadcast";

export interface QueryInvalidationActor {
  personId?: string;
  kid?: string;
}

export function deliverNewApprovalRequestLocal(
  personId: string,
  reqItem: { _id: string; code: string; deviceLabel: string; createdAt: string }
): boolean {
  const sockets = userSockets.get(personId);
  if (!sockets || sockets.size === 0) return false;
  let notified = false;
  for (const ws of sockets) {
    if (ws.trustedForAccount === false) continue;
    sendJson(ws, {
      type: "device_auth:pending",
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
  }
): boolean {
  const sockets = requestSockets.get(requestId);
  if (!sockets || sockets.size === 0) return false;
  for (const ws of sockets) {
    sendJson(ws, {
      type: "device_auth:resolved",
      requestId,
      ...payload,
    });
  }
  return true;
}

export function deliverDeviceRevokedLocal(
  personId: string,
  kid: string,
  requestId?: string
): boolean {
  const sockets = userSockets.get(personId);
  if (!sockets || sockets.size === 0) return false;
  let notified = false;
  for (const ws of sockets) {
    const matchesSocket = !ws.kid || ws.kid === kid || ws.legacyKid === kid;
    if (matchesSocket) {
      sendJson(ws, {
        type: "device:revoked",
        kid,
        ...(requestId ? { requestId } : {}),
      });
      notified = true;
      if (ws.kid === kid || ws.legacyKid === kid) {
        setTimeout(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.close(4001, "Device revoked");
          }
        }, 3000);
      }
    }
  }
  return notified;
}

export function deliverGroupKickedLocal(personId: string, groupId: string): boolean {
  const sockets = userSockets.get(personId);
  if (!sockets || sockets.size === 0) return false;
  for (const ws of sockets) {
    sendJson(ws, {
      type: "group:kicked",
      groupId,
    });
  }
  return true;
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
    type: "query:invalidate",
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
  return sent;
}

export function dispatchBroadcastEvent(event: any): void {
  if (!event || typeof event !== "object") return;
  if (event.kind === "approval_pending") {
    deliverNewApprovalRequestLocal(event.personId, event.reqItem);
  } else if (event.kind === "approval_resolved") {
    deliverApprovalResolvedLocal(event.requestId, event.payload);
  } else if (event.kind === "device_revoked") {
    deliverDeviceRevokedLocal(event.personId, event.kid, event.requestId);
  } else if (event.kind === "group_kicked") {
    deliverGroupKickedLocal(event.personId, event.groupId);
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
  reqItem: { _id: string; code: string; deviceLabel: string; createdAt: string }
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
    status: "approved" | "denied" | "expired";
    groups?: { groupId: string; groupSecret: string }[];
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
  requestId?: string
): boolean {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "device_revoked",
    personId,
    kid,
    requestId,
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
