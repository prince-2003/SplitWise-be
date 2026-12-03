import http from "http";
import { WebSocketServer, WebSocket } from "ws";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { safeStringEqual, sha256Hex, verifyEcdsaSignature } from "@/utils/crypto";
import { extractKidInfo, findMatchingKeyEntry } from "@/utils/deviceKeys";

type AuthedSocket = WebSocket & {
  personId?: string;
  kid?: string;
  legacyKid?: string;
  trustedForAccount?: boolean;
  watchRequestId?: string;
  isAlive?: boolean;
};

const userSockets = new Map<string, Set<AuthedSocket>>();
const requestSockets = new Map<string, Set<AuthedSocket>>();
const usedWsNonces = new Map<string, number>();
const WS_NONCE_TTL_MS = 10 * 60 * 1000;
const isHexObjectId = (val: unknown): val is string =>
  typeof val === "string" && /^[a-fA-F0-9]{24}$/.test(val);

function consumeWsNonce(key: string): boolean {
  const now = Date.now();
  if (usedWsNonces.size > 5000) {
    for (const [k, exp] of usedWsNonces) {
      if (exp <= now) usedWsNonces.delete(k);
    }
  }
  const existingExp = usedWsNonces.get(key);
  if (existingExp && existingExp > now) return false;
  usedWsNonces.set(key, now + WS_NONCE_TTL_MS);
  return true;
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

async function verifyWsDeviceAuth(msg: {
  personId?: unknown;
  groupId?: unknown;
  groupSecret?: unknown;
  nonce?: unknown;
  signature?: unknown;
}): Promise<{
  personId: string;
  kid: string;
  legacyKid?: string;
  trustedForAccount: boolean;
  revokedRequestId?: string;
} | null> {
  const { personId, groupId, groupSecret, nonce, signature } = msg;
  if (
    !isHexObjectId(personId) ||
    typeof nonce !== "string" ||
    !nonce ||
    typeof signature !== "string" ||
    !signature
  ) {
    return null;
  }

  const hasGroupScope = groupId !== undefined || groupSecret !== undefined;
  const canonical = `WS:/ws:${nonce}:${sha256Hex(Buffer.from(""))}`;
  let balances: any[] = [];
  let nonceKey: string;
  let matchedPersonKeyEntry: any = undefined;

  if (hasGroupScope) {
    if (!isHexObjectId(groupId) || typeof groupSecret !== "string" || !groupSecret) {
      return null;
    }
    const group = await Group.findById(groupId).select("+groupSecret").lean();
    if (
      !group ||
      !group.groupSecret ||
      !safeStringEqual(group.groupSecret, groupSecret) ||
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

    if (!consumeWsNonce(nonceKey)) return null;
    return {
      personId: personId.toString(),
      kid: matchedRev.kid || "",
      trustedForAccount: false,
      revokedRequestId: (matchedRev._id as any).toString(),
    };
  }

  if (!consumeWsNonce(nonceKey)) return null;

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

export function notifyNewApprovalRequest(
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

export function notifyDeviceRevoked(personId: string, kid: string, requestId?: string) {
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

export function notifyGroupKicked(personId: string, groupId: string) {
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

function emitQueryInvalidation(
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

export function initDeviceAuthWs(server: http.Server) {
  const allowedOrigins = process.env.CORS_ORIGINS
    ? process.env.CORS_ORIGINS.split(",").map((s) => s.trim())
    : ["http://localhost:5173", "https://dev-dynamics-fe.vercel.app"];

  const wss = new WebSocketServer({
    server,
    path: "/ws",
    maxPayload: 64 * 1024,
    verifyClient: (info, cb) => {
      const origin = info.origin;
      if (!origin || allowedOrigins.includes(origin)) {
        cb(true);
      } else {
        cb(false, 403, "Origin not allowed");
      }
    },
  });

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
          const verified = await verifyWsDeviceAuth(msg);
          if (!verified) {
            sendJson(ws, {
              type: "auth_error",
              code: "device_auth_failed",
              message: "Invalid device signature",
            });
            return;
          }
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
