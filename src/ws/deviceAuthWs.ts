import http from "http";
import { WebSocketServer, WebSocket } from "ws";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { sha256Hex, verifyEcdsaSignature } from "@/utils/crypto";

type AuthedSocket = WebSocket & {
  personId?: string;
  watchRequestId?: string;
  isAlive?: boolean;
};

const userSockets = new Map<string, Set<AuthedSocket>>();
const requestSockets = new Map<string, Set<AuthedSocket>>();

function addToRoom(
  map: Map<string, Set<AuthedSocket>>,
  key: string,
  ws: AuthedSocket
) {
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(ws);
}

function removeFromRooms(ws: AuthedSocket) {
  if (ws.personId) {
    const set = userSockets.get(ws.personId);
    if (set) {
      set.delete(ws);
      if (set.size === 0) userSockets.delete(ws.personId);
    }
  }
  if (ws.watchRequestId) {
    const set = requestSockets.get(ws.watchRequestId);
    if (set) {
      set.delete(ws);
      if (set.size === 0) requestSockets.delete(ws.watchRequestId);
    }
  }
}

function sendJson(ws: WebSocket, payload: unknown) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

async function verifyWsDeviceAuth(msg: {
  personId?: string;
  groupId?: string;
  groupSecret?: string;
  nonce?: string;
  signature?: string;
}): Promise<string | null> {
  const { personId, groupId, groupSecret, nonce, signature } = msg;
  if (!personId || !groupId || !groupSecret || !nonce || !signature) return null;

  const group = await Group.findById(groupId).select("groupSecret").lean();
  if (!group || group.groupSecret !== groupSecret) return null;

  const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
  const rawEntries = [
    ...(Array.isArray(balance?.publicKeys) ? balance.publicKeys : []),
    ...(balance?.publicKeyJwk ? [balance.publicKeyJwk] : []),
  ];
  const keys: Record<string, any>[] = rawEntries.map((entry: any) =>
    entry && entry.jwk ? entry.jwk : entry
  );
  if (keys.length === 0) return null;

  const canonical = `WS:/ws:${nonce}:${sha256Hex(Buffer.from(""))}`;
  const ok = keys.some((k) => verifyEcdsaSignature(k, canonical, signature));
  return ok ? personId : null;
}

export async function replayPendingApprovalsToSocket(
  personId: string,
  ws: AuthedSocket
) {
  const pending = await DeviceAuthRequest.find({
    person: personId,
    kind: "approval",
    status: "pending",
    expiresAt: { $gt: new Date() },
  })
    .sort({ createdAt: -1 })
    .select("code deviceLabel createdAt expiresAt")
    .lean();

  sendJson(ws, {
    type: "device_auth:pending",
    requests: pending,
    replay: true,
  });
}

export function notifyNewApprovalRequest(
  personId: string,
  reqItem: { _id: string; code: string; deviceLabel: string; createdAt: string }
) {
  const sockets = userSockets.get(personId);
  if (!sockets || sockets.size === 0) return false;
  for (const ws of sockets) {
    sendJson(ws, {
      type: "device_auth:pending",
      requests: [reqItem],
      replay: false,
    });
  }
  return true;
}

export function notifyApprovalResolved(
  requestId: string,
  payload: {
    status: "approved" | "denied" | "expired";
    groups?: { groupId: string; groupSecret: string }[];
  }
) {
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

export function initDeviceAuthWs(server: http.Server) {
  const wss = new WebSocketServer({ server, path: "/ws" });

  wss.on("connection", (rawWs: WebSocket) => {
    const ws = rawWs as AuthedSocket;
    ws.isAlive = true;

    ws.on("pong", () => {
      ws.isAlive = true;
    });

    ws.on("message", async (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (msg?.type === "auth_device") {
          const verifiedId = await verifyWsDeviceAuth(msg);
          if (!verifiedId) {
            sendJson(ws, { type: "auth_error", message: "Invalid device signature" });
            return;
          }
          ws.personId = verifiedId;
          addToRoom(userSockets, verifiedId, ws);
          sendJson(ws, { type: "auth_ok", personId: verifiedId });
          await replayPendingApprovalsToSocket(verifiedId, ws);
        } else if (msg?.type === "device_auth:ack" && ws.personId && msg.requestId) {
          sendJson(ws, { type: "device_auth:acked", requestId: msg.requestId });
        } else if (msg?.type === "watch_request" && typeof msg.requestId === "string") {
          ws.watchRequestId = msg.requestId;
          addToRoom(requestSockets, msg.requestId, ws);
          const doc = await DeviceAuthRequest.findById(msg.requestId);
          if (!doc || doc.kind !== "approval" || doc.expiresAt < new Date()) {
            sendJson(ws, {
              type: "device_auth:resolved",
              requestId: msg.requestId,
              status: "expired",
            });
          } else if (doc.status === "approved") {
            sendJson(ws, {
              type: "device_auth:resolved",
              requestId: msg.requestId,
              status: "approved",
              groups: doc.approvedGroupSecrets || [],
            });
          } else if (doc.status === "denied") {
            sendJson(ws, {
              type: "device_auth:resolved",
              requestId: msg.requestId,
              status: "denied",
            });
          }
        } else if (
          msg?.type === "device_auth:resolved_ack" &&
          typeof msg.requestId === "string"
        ) {
          await DeviceAuthRequest.findOneAndUpdate(
            { _id: msg.requestId, status: "approved" },
            { $set: { status: "completed", approvedGroupSecrets: [] } }
          );
        }
      } catch {
        // Ignore malformed WS payloads
      }
    });

    ws.on("close", () => {
      removeFromRooms(ws);
    });
  });

  const heartbeat = setInterval(() => {
    for (const rawWs of wss.clients) {
      const ws = rawWs as AuthedSocket;
      if (ws.isAlive === false) {
        removeFromRooms(ws);
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 25000);

  wss.on("close", () => clearInterval(heartbeat));
  return wss;
}
