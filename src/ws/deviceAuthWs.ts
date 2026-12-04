import http from "http";
import { WebSocketServer, WebSocket } from "ws";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { safeStringEqual, sha256Hex, verifyEcdsaSignature } from "@/utils/crypto";
import { extractKidInfo, findMatchingKeyEntry } from "@/utils/deviceKeys";
import { getCoordinationAdapter } from "@/utils/coordination";
import { isOriginAllowed } from "@/utils/env";

type AuthedSocket = WebSocket & {
  personId?: string;
  kid?: string;
  legacyKid?: string;
  trustedForAccount?: boolean;
  watchRequestId?: string;
  isAlive?: boolean;
  clientIp?: string;
  authTimer?: ReturnType<typeof setTimeout>;
};

export interface InitDeviceAuthWsOptions {
  authTimeoutMs?: number;
  maxConnectionsPerIp?: number;
}

const userSockets = new Map<string, Set<AuthedSocket>>();
const requestSockets = new Map<string, Set<AuthedSocket>>();
const WS_NONCE_TTL_MS = 10 * 60 * 1000;
const WS_TIMESTAMP_WINDOW_MS = 5 * 60 * 1000;
const DEFAULT_WS_AUTH_TIMEOUT_MS = Number(process.env.WS_AUTH_TIMEOUT_MS) || 10_000;
const DEFAULT_WS_MAX_CONNS_PER_IP = Number(process.env.WS_MAX_CONNS_PER_IP) || 50;
const WS_BROADCAST_CHANNEL = "splitr:ws:broadcast";
const isHexObjectId = (val: unknown): val is string =>
  typeof val === "string" && /^[a-fA-F0-9]{24}$/.test(val);

async function consumeWsNonce(key: string): Promise<boolean> {
  return getCoordinationAdapter().consumeNonce(`ws:${key}`, WS_NONCE_TTL_MS);
}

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

function clearAuthTimer(ws: AuthedSocket) {
  if (ws.authTimer) {
    clearTimeout(ws.authTimer);
    ws.authTimer = undefined;
  }
}

function extractWsClientIp(req: http.IncomingMessage): string {
  const rawXff = req.headers["x-forwarded-for"];
  const xffStr = Array.isArray(rawXff) ? rawXff[rawXff.length - 1] : rawXff;
  if (typeof xffStr === "string" && xffStr.trim()) {
    const parts = xffStr.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) {
      // Rightmost XFF entry corresponds to the TCP peer observed by the trusted proxy
      return parts[parts.length - 1];
    }
  }
  return req.socket?.remoteAddress || "unknown";
}

async function verifyWsDeviceAuth(msg: {
  personId?: unknown;
  groupId?: unknown;
  groupSecret?: unknown;
  nonce?: unknown;
  timestamp?: unknown;
  signature?: unknown;
}): Promise<{
  personId: string;
  kid: string;
  legacyKid?: string;
  trustedForAccount: boolean;
  revokedRequestId?: string;
} | null> {
  const { personId, groupId, nonce, timestamp, signature } = msg;
  if (
    !isHexObjectId(personId) ||
    typeof nonce !== "string" ||
    !nonce ||
    typeof signature !== "string" ||
    !signature
  ) {
    return null;
  }

  const tsStr = timestamp !== undefined && timestamp !== null ? String(timestamp) : "";
  if (!/^\d{10,16}$/.test(tsStr)) {
    return null;
  }
  const tsNum = Number(tsStr);
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() - tsNum) > WS_TIMESTAMP_WINDOW_MS) {
    return null;
  }

  const hasGroupScope = groupId !== undefined;
  const canonical = `WS:/ws:${tsStr}:${nonce}:${sha256Hex(Buffer.from(""))}`;
  let balances: any[] = [];
  let nonceKey: string;
  let matchedPersonKeyEntry: any = undefined;

  if (hasGroupScope) {
    if (!isHexObjectId(groupId)) {
      return null;
    }
    // Registered device ECDSA key + Group.members membership is authoritative; do NOT reject remaining members over a rotated invite groupSecret
    const group = await Group.findById(groupId).lean();
    if (
      !group ||
      !Array.isArray(group.members) ||
      !group.members.some((m: any) => m.toString() === personId)
    ) {
      return null;
    }
    const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
    if (balance) balances = [balance];
    nonceKey = `${groupId}:${personId}:${nonce}`;
  } else {
    nonceKey = `account:${personId}:${nonce}`;
    const person = await Person.findById(personId).select("publicKeys").lean();
    const personEntries = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
    matchedPersonKeyEntry = findMatchingKeyEntry(personEntries, canonical, signature);

    if (!matchedPersonKeyEntry) {
      const groups = await Group.find({ members: personId }).select("_id").lean();
      const groupIds = groups.map((g: any) => g._id);
      balances =
        groupIds.length > 0
          ? await Balance.find({ person: personId, group: { $in: groupIds } }).lean()
          : [];
    }
  }

  let matchedBalance: any = undefined;
  let matchedEntry: any = matchedPersonKeyEntry;
  if (!matchedEntry) {
    for (const b of balances) {
      const rawEntries = Array.isArray(b?.publicKeys) ? b.publicKeys : [];
      const found = findMatchingKeyEntry(rawEntries, canonical, signature);
      if (found) {
        matchedBalance = b;
        matchedEntry = found;
        break;
      }
    }
  }

  if (!matchedEntry) {
    // Check if this is a previously revoked device reconnecting to receive its revocation notice
    const pendingRevocations = await DeviceAuthRequest.find({
      person: personId,
      kind: "revocation",
      status: "pending",
      expiresAt: { $gt: new Date() },
    }).lean();
    const matchedRev = pendingRevocations.find(
      (r) => r.publicKeyJwk && verifyEcdsaSignature(r.publicKeyJwk, canonical, signature)
    );
    if (!matchedRev) return null;

    if (!(await consumeWsNonce(nonceKey))) return null;
    return {
      personId: personId.toString(),
      kid: matchedRev.kid || "",
      trustedForAccount: false,
      revokedRequestId: (matchedRev._id as any).toString(),
    };
  }

  if (!(await consumeWsNonce(nonceKey))) return null;

  const { canonicalKid, legacyKid } = extractKidInfo(matchedEntry);

  return {
    personId: matchedBalance?.person?.toString() || personId.toString(),
    kid: canonicalKid || "",
    legacyKid,
    trustedForAccount: matchedPersonKeyEntry ? true : matchedEntry?.trustedForAccount !== false,
  };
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

function deliverNewApprovalRequestLocal(
  personId: string,
  reqItem: { _id: string; code: string; deviceLabel: string; createdAt: string }
) {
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

function deliverApprovalResolvedLocal(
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

function deliverDeviceRevokedLocal(personId: string, kid: string, requestId?: string) {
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

function deliverGroupKickedLocal(personId: string, groupId: string) {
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

export interface QueryInvalidationActor {
  personId?: string;
  kid?: string;
}

function deliverQueryInvalidationLocal(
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

function dispatchBroadcastEvent(event: any) {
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
    deliverQueryInvalidationLocal(event.personIds, event.keys, event.actor, Boolean(event.trustedOnly));
  }
}

export function notifyNewApprovalRequest(
  personId: string,
  reqItem: { _id: string; code: string; deviceLabel: string; createdAt: string }
) {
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
) {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "approval_resolved",
    requestId,
    payload,
  });
  return true;
}

export function notifyDeviceRevoked(personId: string, kid: string, requestId?: string) {
  void getCoordinationAdapter().publish(WS_BROADCAST_CHANNEL, {
    kind: "device_revoked",
    personId,
    kid,
    requestId,
  });
  return true;
}

export function notifyGroupKicked(personId: string, groupId: string) {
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

export function initDeviceAuthWs(
  server: http.Server,
  options?: InitDeviceAuthWsOptions
) {
  const authTimeoutMs = options?.authTimeoutMs ?? DEFAULT_WS_AUTH_TIMEOUT_MS;
  const maxConnectionsPerIp = options?.maxConnectionsPerIp ?? DEFAULT_WS_MAX_CONNS_PER_IP;
  const ipSockets = new Map<string, Set<AuthedSocket>>();

  const releaseIpSocket = (ws: AuthedSocket) => {
    if (!ws.clientIp) return;
    const set = ipSockets.get(ws.clientIp);
    if (set) {
      set.delete(ws);
      if (set.size === 0) ipSockets.delete(ws.clientIp);
    }
  };

  const unsubscribeBroadcast = getCoordinationAdapter().subscribe(
    WS_BROADCAST_CHANNEL,
    dispatchBroadcastEvent
  );

  const wss = new WebSocketServer({
    server,
    path: "/ws",
    maxPayload: 64 * 1024,
    verifyClient: (info, cb) => {
      if (!isOriginAllowed(info.origin)) {
        cb(false, 403, "Origin not allowed");
        return;
      }
      if (maxConnectionsPerIp > 0) {
        const ip = extractWsClientIp(info.req);
        const activeCount = ipSockets.get(ip)?.size ?? 0;
        if (activeCount >= maxConnectionsPerIp) {
          cb(false, 429, "Too many WebSocket connections");
          return;
        }
      }
      cb(true);
    },
  });

  wss.on("connection", (rawWs: WebSocket, req: http.IncomingMessage) => {
    const ws = rawWs as AuthedSocket;
    const clientIp = extractWsClientIp(req);
    if (maxConnectionsPerIp > 0 && (ipSockets.get(clientIp)?.size ?? 0) >= maxConnectionsPerIp) {
      ws.close(4029, "Too many WebSocket connections");
      return;
    }
    ws.clientIp = clientIp;
    addToRoom(ipSockets, clientIp, ws);
    ws.isAlive = true;

    if (authTimeoutMs > 0) {
      ws.authTimer = setTimeout(() => {
        if (!ws.personId && !ws.watchRequestId) {
          clearAuthTimer(ws);
          removeFromRooms(ws);
          releaseIpSocket(ws);
          ws.terminate();
        }
      }, authTimeoutMs);
      ws.authTimer.unref?.();
    }

    ws.on("pong", () => {
      ws.isAlive = true;
    });

    ws.on("message", async (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (msg?.type === "auth_device") {
          const verified = await verifyWsDeviceAuth(msg);
          if (!verified) {
            sendJson(ws, {
              type: "auth_error",
              code: "device_auth_failed",
              message: "Invalid device signature",
            });
            return;
          }
          clearAuthTimer(ws);
          if (ws.personId) {
            const oldSet = userSockets.get(ws.personId);
            if (oldSet) {
              oldSet.delete(ws);
              if (oldSet.size === 0) userSockets.delete(ws.personId);
            }
          }
          ws.personId = verified.personId;
          ws.kid = verified.kid;
          ws.legacyKid = verified.legacyKid;
          ws.trustedForAccount = verified.trustedForAccount;
          if (verified.revokedRequestId) {
            sendJson(ws, {
              type: "device:revoked",
              kid: verified.kid,
              requestId: verified.revokedRequestId,
            });
            setTimeout(() => {
              if (ws.readyState === WebSocket.OPEN) {
                ws.close(4001, "Device revoked");
              }
            }, 3000);
            return;
          }
          addToRoom(userSockets, verified.personId, ws);
          sendJson(ws, { type: "auth_ok", personId: verified.personId });
          if (verified.trustedForAccount) {
            await replayPendingApprovalsToSocket(verified.personId, ws);
          }
        } else if (msg?.type === "device:revoked_ack" && ws.personId && isHexObjectId(msg.requestId)) {
          await DeviceAuthRequest.findOneAndUpdate(
            { _id: msg.requestId, person: ws.personId, kind: "revocation" },
            { $set: { status: "completed" } }
          );
          if (ws.readyState === WebSocket.OPEN) {
            ws.close(4001, "Device revoked");
          }
        } else if (msg?.type === "device_auth:ack" && ws.personId && isHexObjectId(msg.requestId)) {
          sendJson(ws, { type: "device_auth:acked", requestId: msg.requestId });
        } else if (msg?.type === "watch_request" && isHexObjectId(msg.requestId)) {
          const doc = await DeviceAuthRequest.findById(msg.requestId);
          if (doc?.pollTokenHash) {
            const providedHash = typeof msg.pollToken === "string" ? sha256Hex(msg.pollToken.trim()) : "";
            const matchesCurrent = providedHash === doc.pollTokenHash;
            const matchesPrev = !!doc.previousPollTokenHash && providedHash === doc.previousPollTokenHash;
            if (!matchesCurrent && !matchesPrev) {
              sendJson(ws, {
                type: "auth_error",
                code: "poll_token_invalid",
                message: "Invalid pollToken",
              });
              return;
            }
          }
          if (ws.watchRequestId) {
            const oldSet = requestSockets.get(ws.watchRequestId);
            if (oldSet) {
              oldSet.delete(ws);
              if (oldSet.size === 0) requestSockets.delete(ws.watchRequestId);
            }
          }
          ws.watchRequestId = msg.requestId;
          clearAuthTimer(ws);
          addToRoom(requestSockets, msg.requestId, ws);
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
          } else if (doc.status === "completed") {
            sendJson(ws, {
              type: "device_auth:resolved",
              requestId: msg.requestId,
              status: "completed",
            });
          }
        } else if (
          msg?.type === "device_auth:resolved_ack" &&
          isHexObjectId(msg.requestId)
        ) {
          const doc = await DeviceAuthRequest.findById(msg.requestId)
            .select("pollTokenHash previousPollTokenHash")
            .lean();
          if (doc?.pollTokenHash) {
            const providedHash = typeof msg.pollToken === "string" ? sha256Hex(msg.pollToken.trim()) : "";
            const matchesCurrent = providedHash === doc.pollTokenHash;
            const matchesPrev = !!doc.previousPollTokenHash && providedHash === doc.previousPollTokenHash;
            if (!matchesCurrent && !matchesPrev) {
              return;
            }
          }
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
      clearAuthTimer(ws);
      removeFromRooms(ws);
      releaseIpSocket(ws);
    });
  });

  const heartbeat = setInterval(() => {
    for (const rawWs of wss.clients) {
      const ws = rawWs as AuthedSocket;
      if (ws.isAlive === false) {
        clearAuthTimer(ws);
        removeFromRooms(ws);
        releaseIpSocket(ws);
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 25000);

  wss.on("close", () => {
    clearInterval(heartbeat);
    for (const rawWs of wss.clients) {
      clearAuthTimer(rawWs as AuthedSocket);
    }
    ipSockets.clear();
    unsubscribeBroadcast();
  });
  return wss;
}
