import { randomUUID } from "crypto";
import http from "http";
import { WebSocket, WebSocketServer } from "ws";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { getSyntheticApproval } from "@/services/deviceAuth/approvals";
import { getCoordinationAdapter } from "@/utils/coordination";
import { hashIp, safeStringEqual, sha256Hex } from "@/utils/crypto";
import { isOriginAllowed } from "@/utils/env";
import {
  logger,
  runWithTraceContext,
  serializeError,
  updateTraceContext,
} from "@/utils/logger";
import {
  isHexObjectId,
  replayPendingApprovalsToSocket,
  verifyWsDeviceAuth,
} from "./auth";
import { dispatchBroadcastEvent, WS_BROADCAST_CHANNEL } from "./broadcast";
import {
  addToRoom,
  AuthedSocket,
  clearAuthTimer,
  clearWatchTimer,
  extractWsClientIp,
  groupRoomKey,
  groupUserSockets,
  removeFromRooms,
  requestSockets,
  sendJson,
  userSockets,
} from "./rooms";
import { WS_SERVER_EVENTS, WS_CLIENT_EVENTS, WS_AUTH_ERROR_CODES } from "@contract/index";

const DEFAULT_WS_AUTH_TIMEOUT_MS = Number(process.env.WS_AUTH_TIMEOUT_MS) || 10_000;
const DEFAULT_WS_MAX_CONNS_PER_IP = Number(process.env.WS_MAX_CONNS_PER_IP) || 50;
const WS_BUCKET_MAX_TOKENS = 20;
const WS_BUCKET_REFILL_PER_SEC = 5;
const WS_BUCKET_MAX_VIOLATIONS = 3;
const MAX_WATCH_TIMER_MS = 10 * 60_000;
const WATCH_TIMER_GRACE_MS = 15_000;
const SAFE_TRACE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

const wsLogger = logger.child({ component: "ws" });
let activeWss: WebSocketServer | null = null;

export interface InitDeviceAuthWsOptions {
  authTimeoutMs?: number;
  maxConnectionsPerIp?: number;
}

function parseWsTraceId(rawUrl: string | undefined): string {
  if (typeof rawUrl === "string") {
    const qIdx = rawUrl.indexOf("?");
    if (qIdx >= 0) {
      const params = new URLSearchParams(rawUrl.slice(qIdx + 1));
      const candidate = params.get("traceId")?.trim();
      if (candidate && SAFE_TRACE_ID_RE.test(candidate)) {
        return candidate;
      }
    }
  }
  return randomUUID();
}

export function initDeviceAuthWs(
  server: http.Server,
  options?: InitDeviceAuthWsOptions
) {
  const authTimeoutMs = options?.authTimeoutMs ?? DEFAULT_WS_AUTH_TIMEOUT_MS;
  const maxConnectionsPerIp =
    options?.maxConnectionsPerIp ?? DEFAULT_WS_MAX_CONNS_PER_IP;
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
    // Only our own instances publish on this channel.
    dispatchBroadcastEvent as (payload: unknown) => void
  );

  const wss = new WebSocketServer({
    server,
    path: "/ws",
    maxPayload: 64 * 1024,
    verifyClient: (info, cb) => {
      const ip = extractWsClientIp(info.req);
      const traceId = parseWsTraceId(info.req.url);
      if (!isOriginAllowed(info.origin)) {
        wsLogger.warn("ws.connection.rejected", {
          statusCode: 403,
          reason: "origin_not_allowed",
          origin: info.origin,
          ip: hashIp(ip),
          traceId,
        });
        cb(false, 403, "Origin not allowed");
        return;
      }
      if (maxConnectionsPerIp > 0) {
        const activeCount = ipSockets.get(ip)?.size ?? 0;
        if (activeCount >= maxConnectionsPerIp) {
          wsLogger.warn("ws.connection.rejected", {
            statusCode: 429,
            reason: "max_connections_per_ip",
            ip: hashIp(ip),
            activeCount,
            maxConnectionsPerIp,
            traceId,
          });
          cb(false, 429, "Too many WebSocket connections");
          return;
        }
      }
      cb(true);
    },
  });

  wss.on("connection", (rawWs: WebSocket, req: http.IncomingMessage) => {
    const ws = rawWs as AuthedSocket;
    const connectionId = randomUUID();
    const traceId = parseWsTraceId(req.url);
    const clientIp = extractWsClientIp(req);

    ws.connectionId = connectionId;
    ws.traceId = traceId;

    if (
      maxConnectionsPerIp > 0 &&
      (ipSockets.get(clientIp)?.size ?? 0) >= maxConnectionsPerIp
    ) {
      wsLogger.warn("ws.connection.rejected", {
        statusCode: 4029,
        reason: "max_connections_per_ip",
        ip: hashIp(clientIp),
        connectionId,
        traceId,
      });
      ws.close(4029, "Too many WebSocket connections");
      return;
    }

    ws.clientIp = clientIp;
    addToRoom(ipSockets, clientIp, ws);
    ws.isAlive = true;

    let bucketTokens = WS_BUCKET_MAX_TOKENS;
    let bucketLastRefill = Date.now();
    let rateViolations = 0;

    runWithTraceContext({ connectionId, traceId }, () => {
      wsLogger.info("ws.connection.opened", { ip: hashIp(clientIp) });
    });

    if (authTimeoutMs > 0) {
      ws.authTimer = setTimeout(() => {
        if (!ws.personId && !ws.watchRequestId) {
          clearAuthTimer(ws);
          clearWatchTimer(ws);
          removeFromRooms(ws);
          releaseIpSocket(ws);
          runWithTraceContext(
            { connectionId: ws.connectionId, traceId: ws.traceId },
            () => {
              wsLogger.warn("ws.auth_timeout.terminated", {
                ip: hashIp(ws.clientIp),
                authTimeoutMs,
              });
            }
          );
          ws.terminate();
        }
      }, authTimeoutMs);
      ws.authTimer.unref?.();
    }

    ws.on("pong", () => {
      ws.isAlive = true;
    });

    ws.on("message", (raw) => {
      void runWithTraceContext(
        {
          connectionId: ws.connectionId,
          traceId: ws.traceId,
          ...(ws.personId ? { personId: ws.personId } : {}),
          ...(ws.groupId ? { groupId: ws.groupId } : {}),
          ...(ws.kid ? { kid: ws.kid } : {}),
        },
        async () => {
          const now = Date.now();
          const elapsedSec = Math.max(0, (now - bucketLastRefill) / 1000);
          bucketTokens = Math.min(
            WS_BUCKET_MAX_TOKENS,
            bucketTokens + elapsedSec * WS_BUCKET_REFILL_PER_SEC
          );
          bucketLastRefill = now;

          // Client-supplied JSON: every field is still checked before use.
          let msg: { type?: string; personId?: string; groupId?: string; requestId?: string; pollToken?: unknown } | null;
          try {
            msg = JSON.parse(raw.toString());
          } catch (err) {
            if (bucketTokens < 1) {
              rateViolations += 1;
              wsLogger.warn("ws.rate_limit.exceeded", {
                ip: hashIp(ws.clientIp),
                violations: rateViolations,
                cost: 1,
              });
              sendJson(ws, {
                type: WS_SERVER_EVENTS.RATE_LIMITED,
                message: "Too many WebSocket messages",
              });
              if (rateViolations >= WS_BUCKET_MAX_VIOLATIONS) {
                ws.close(4029, "Rate limit exceeded");
              }
              return;
            }
            bucketTokens -= 1;
            wsLogger.warn("ws.message.malformed", {
              ip: hashIp(ws.clientIp),
              error: serializeError(err),
            });
            return;
          }

          const cost =
            msg?.type === WS_CLIENT_EVENTS.AUTH_DEVICE || msg?.type === WS_CLIENT_EVENTS.WATCH_REQUEST ? 2 : 1;
          if (bucketTokens < cost) {
            rateViolations += 1;
            wsLogger.warn("ws.rate_limit.exceeded", {
              ip: hashIp(ws.clientIp),
              violations: rateViolations,
              cost,
            });
            sendJson(ws, {
              type: WS_SERVER_EVENTS.RATE_LIMITED,
              message: "Too many WebSocket messages",
            });
            if (rateViolations >= WS_BUCKET_MAX_VIOLATIONS) {
              ws.close(4029, "Rate limit exceeded");
            }
            return;
          }
          bucketTokens -= cost;

          try {
            if (msg?.type === WS_CLIENT_EVENTS.AUTH_DEVICE) {
              const verified = await verifyWsDeviceAuth(msg, ws.clientIp);
              if (!verified) {
                wsLogger.warn("ws.auth_device.failed", {
                  ip: hashIp(ws.clientIp),
                  ...(isHexObjectId(msg?.personId)
                    ? { personId: msg.personId }
                    : {}),
                  ...(isHexObjectId(msg?.groupId)
                    ? { groupId: msg.groupId }
                    : {}),
                });
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.AUTH_ERROR,
                  code: WS_AUTH_ERROR_CODES.DEVICE_AUTH_FAILED,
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
                if (ws.groupId) {
                  const oldGKey = groupRoomKey(ws.groupId, ws.personId);
                  const oldGSet = groupUserSockets.get(oldGKey);
                  if (oldGSet) {
                    oldGSet.delete(ws);
                    if (oldGSet.size === 0) groupUserSockets.delete(oldGKey);
                  }
                }
              }
              ws.personId = verified.personId;
              ws.groupId = verified.groupId;
              ws.kid = verified.kid;
              ws.legacyKid = verified.legacyKid;
              ws.trustedForAccount = verified.trustedForAccount;
              updateTraceContext({
                personId: verified.personId,
                ...(verified.groupId ? { groupId: verified.groupId } : {}),
                ...(verified.kid ? { kid: verified.kid } : {}),
              });
              if (verified.revokedRequestId) {
                wsLogger.warn("ws.auth_device.revoked_reconnect", {
                  revokedRequestId: verified.revokedRequestId,
                });
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.DEVICE_REVOKED,
                  kid: verified.kid,
                  requestId: verified.revokedRequestId,
                  reason: verified.revokedReason,
                });
                setTimeout(() => {
                  if (ws.readyState === WebSocket.OPEN) {
                    ws.close(4001, "Device revoked");
                  }
                }, 3000);
                return;
              }
              if (verified.groupId) {
                addToRoom(
                  groupUserSockets,
                  groupRoomKey(verified.groupId, verified.personId),
                  ws
                );
              } else {
                addToRoom(userSockets, verified.personId, ws);
              }
              wsLogger.info("ws.auth_device.succeeded", {
                trustedForAccount: verified.trustedForAccount,
                scope: verified.groupId ? "group" : "account",
              });
              sendJson(ws, { type: WS_SERVER_EVENTS.AUTH_OK, personId: verified.personId });
              if (!verified.groupId && verified.trustedForAccount) {
                await replayPendingApprovalsToSocket(verified.personId, ws);
              }
            } else if (
              msg?.type === WS_CLIENT_EVENTS.DEVICE_REVOKED_ACK &&
              ws.personId &&
              isHexObjectId(msg.requestId)
            ) {
              await DeviceAuthRequest.findOneAndUpdate(
                { _id: msg.requestId, person: ws.personId, kind: "revocation" },
                { $set: { status: "completed" } }
              );
              if (ws.readyState === WebSocket.OPEN) {
                ws.close(4001, "Device revoked");
              }
            } else if (
              msg?.type === WS_CLIENT_EVENTS.DEVICE_AUTH_ACK &&
              ws.personId &&
              !ws.groupId &&
              ws.trustedForAccount !== false &&
              isHexObjectId(msg.requestId)
            ) {
              sendJson(ws, { type: WS_SERVER_EVENTS.DEVICE_AUTH_ACKED, requestId: msg.requestId });
            } else if (msg?.type === WS_CLIENT_EVENTS.WATCH_REQUEST) {
              if (!isHexObjectId(msg.requestId)) {
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.AUTH_ERROR,
                  code: WS_AUTH_ERROR_CODES.INVALID_REQUEST_ID,
                  message: "Invalid requestId",
                });
                ws.close(4000, "Invalid requestId");
                return;
              }
              const doc = await DeviceAuthRequest.findById(msg.requestId);
              const synthetic = !doc ? getSyntheticApproval(msg.requestId) : null;
              const activePollHash = doc?.pollTokenHash || synthetic?.pollTokenHash;
              const prevPollHash = doc?.previousPollTokenHash || synthetic?.previousPollTokenHash;
              if (activePollHash) {
                const providedHash =
                  typeof msg.pollToken === "string"
                    ? sha256Hex(msg.pollToken.trim())
                    : "";
                const matchesCurrent =
                  Boolean(providedHash) && safeStringEqual(providedHash, activePollHash);
                const matchesPrev =
                  Boolean(providedHash) &&
                  Boolean(prevPollHash) &&
                  safeStringEqual(providedHash, prevPollHash as string);
                if (!matchesCurrent && !matchesPrev) {
                  wsLogger.warn("ws.watch_request.poll_token_invalid", {
                    requestId: msg.requestId,
                  });
                  sendJson(ws, {
                    type: WS_SERVER_EVENTS.AUTH_ERROR,
                    code: "poll_token_invalid",
                    message: "Invalid pollToken",
                  });
                  ws.close(4003, "Invalid pollToken");
                  return;
                }
              }

              if (!synthetic && (!doc || doc.kind !== "approval" || doc.expiresAt < new Date())) {
                wsLogger.info("ws.watch_request", {
                  requestId: msg.requestId,
                  status: "expired",
                });
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.DEVICE_AUTH_RESOLVED,
                  requestId: msg.requestId,
                  status: "expired",
                });
                ws.close(4000, "Watch request expired");
                return;
              }

              if (doc && (doc.status === "denied" || doc.status === "completed")) {
                wsLogger.info("ws.watch_request", {
                  requestId: msg.requestId,
                  status: doc.status,
                });
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.DEVICE_AUTH_RESOLVED,
                  requestId: msg.requestId,
                  status: doc.status,
                });
                ws.close(1000, "Watch request resolved");
                return;
              }

              if (ws.watchRequestId) {
                const oldSet = requestSockets.get(ws.watchRequestId);
                if (oldSet) {
                  oldSet.delete(ws);
                  if (oldSet.size === 0)
                    requestSockets.delete(ws.watchRequestId);
                }
              }
              ws.watchRequestId = msg.requestId;
              clearAuthTimer(ws);
              addToRoom(requestSockets, msg.requestId, ws);

              const expiresAtMs = doc ? doc.expiresAt.getTime() : synthetic!.expiresAt;
              const watchTimeoutMs =
                Math.min(MAX_WATCH_TIMER_MS, Math.max(0, expiresAtMs - Date.now())) +
                WATCH_TIMER_GRACE_MS;
              clearWatchTimer(ws);
              ws.watchTimer = setTimeout(() => {
                clearWatchTimer(ws);
                removeFromRooms(ws);
                releaseIpSocket(ws);
                if (ws.readyState === WebSocket.OPEN) {
                  sendJson(ws, {
                    type: WS_SERVER_EVENTS.DEVICE_AUTH_RESOLVED,
                    requestId: msg.requestId,
                    status: "expired",
                  });
                  ws.close(4000, "Watch request expired");
                }
              }, watchTimeoutMs);
              ws.watchTimer.unref?.();

              wsLogger.info("ws.watch_request", {
                requestId: msg.requestId,
                status: doc ? doc.status : "pending",
              });

              if (doc?.status === "approved") {
                sendJson(ws, {
                  type: WS_SERVER_EVENTS.DEVICE_AUTH_RESOLVED,
                  requestId: msg.requestId,
                  status: "approved",
                  groups: doc.approvedGroupSecrets || [],
                  ...(doc.person ? { personId: doc.person.toString() } : {}),
                });
              }
            } else if (
              msg?.type === WS_CLIENT_EVENTS.DEVICE_AUTH_RESOLVED_ACK &&
              isHexObjectId(msg.requestId)
            ) {
              const doc = await DeviceAuthRequest.findById(msg.requestId)
                .select("pollTokenHash previousPollTokenHash")
                .lean();
              if (doc?.pollTokenHash) {
                const providedHash =
                  typeof msg.pollToken === "string"
                    ? sha256Hex(msg.pollToken.trim())
                    : "";
                const matchesCurrent =
                  Boolean(providedHash) &&
                  safeStringEqual(providedHash, doc.pollTokenHash);
                const matchesPrev =
                  Boolean(providedHash) &&
                  Boolean(doc.previousPollTokenHash) &&
                  safeStringEqual(providedHash, doc.previousPollTokenHash as string);
                if (!matchesCurrent && !matchesPrev) {
                  return;
                }
              }
              await DeviceAuthRequest.findOneAndUpdate(
                { _id: msg.requestId, status: "approved" },
                { $set: { status: "completed", approvedGroupSecrets: [] } }
              );
            }
          } catch (err) {
            wsLogger.warn("ws.message.malformed", {
              ip: hashIp(ws.clientIp),
              error: serializeError(err),
            });
          }
        }
      );
    });

    ws.on("close", (code, reason) => {
      clearAuthTimer(ws);
      clearWatchTimer(ws);
      removeFromRooms(ws);
      releaseIpSocket(ws);
      runWithTraceContext(
        {
          connectionId: ws.connectionId,
          traceId: ws.traceId,
          ...(ws.personId ? { personId: ws.personId } : {}),
          ...(ws.groupId ? { groupId: ws.groupId } : {}),
          ...(ws.kid ? { kid: ws.kid } : {}),
        },
        () => {
          wsLogger.info("ws.connection.closed", {
            code,
            ...(reason?.length ? { reason: reason.toString() } : {}),
            ip: hashIp(ws.clientIp),
          });
        }
      );
    });
  });

  const heartbeat = setInterval(() => {
    for (const rawWs of wss.clients) {
      const ws = rawWs as AuthedSocket;
      if (ws.isAlive === false) {
        clearAuthTimer(ws);
        clearWatchTimer(ws);
        removeFromRooms(ws);
        releaseIpSocket(ws);
        runWithTraceContext(
          {
            connectionId: ws.connectionId,
            traceId: ws.traceId,
            ...(ws.personId ? { personId: ws.personId } : {}),
            ...(ws.groupId ? { groupId: ws.groupId } : {}),
            ...(ws.kid ? { kid: ws.kid } : {}),
          },
          () => {
            wsLogger.warn("ws.heartbeat.terminated", {
              ip: hashIp(ws.clientIp),
            });
          }
        );
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 25000);

  activeWss = wss;
  wss.on("close", () => {
    if (activeWss === wss) {
      activeWss = null;
    }
    clearInterval(heartbeat);
    for (const rawWs of wss.clients) {
      const s = rawWs as AuthedSocket;
      clearAuthTimer(s);
      clearWatchTimer(s);
    }
    ipSockets.clear();
    unsubscribeBroadcast();
  });
  return wss;
}

export async function closeDeviceAuthWs(
  wssInstance: WebSocketServer | null = activeWss
): Promise<void> {
  if (!wssInstance) return;
  for (const client of wssInstance.clients) {
    try {
      client.close(1001, "Server shutting down");
    } catch {
      client.terminate();
    }
  }
  await Promise.race([
    new Promise<void>((resolve) => wssInstance.close(() => resolve())),
    new Promise<void>((resolve) => setTimeout(resolve, 2000).unref?.()),
  ]);
  for (const client of wssInstance.clients) {
    client.terminate();
  }
  if (activeWss === wssInstance) {
    activeWss = null;
  }
}
