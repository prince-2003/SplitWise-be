import { randomUUID } from "crypto";
import http from "http";
import { WebSocket, WebSocketServer } from "ws";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { getCoordinationAdapter } from "@/utils/coordination";
import { sha256Hex } from "@/utils/crypto";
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
  extractWsClientIp,
  removeFromRooms,
  requestSockets,
  sendJson,
  userSockets,
} from "./rooms";

const DEFAULT_WS_AUTH_TIMEOUT_MS = Number(process.env.WS_AUTH_TIMEOUT_MS) || 10_000;
const DEFAULT_WS_MAX_CONNS_PER_IP = Number(process.env.WS_MAX_CONNS_PER_IP) || 50;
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
    dispatchBroadcastEvent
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
          ip,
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
            ip,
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
        ip: clientIp,
        connectionId,
        traceId,
      });
      ws.close(4029, "Too many WebSocket connections");
      return;
    }

    ws.clientIp = clientIp;
    addToRoom(ipSockets, clientIp, ws);
    ws.isAlive = true;

    runWithTraceContext({ connectionId, traceId }, () => {
      wsLogger.info("ws.connection.opened", { ip: clientIp });
    });

    if (authTimeoutMs > 0) {
      ws.authTimer = setTimeout(() => {
        if (!ws.personId && !ws.watchRequestId) {
          clearAuthTimer(ws);
          removeFromRooms(ws);
          releaseIpSocket(ws);
          runWithTraceContext(
            { connectionId: ws.connectionId, traceId: ws.traceId },
            () => {
              wsLogger.warn("ws.auth_timeout.terminated", {
                ip: ws.clientIp,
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
          ...(ws.kid ? { kid: ws.kid } : {}),
        },
        async () => {
          try {
            const msg = JSON.parse(raw.toString());
            if (msg?.type === "auth_device") {
              const verified = await verifyWsDeviceAuth(msg);
              if (!verified) {
                wsLogger.warn("ws.auth_device.failed", {
                  ip: ws.clientIp,
                  ...(isHexObjectId(msg?.personId)
                    ? { personId: msg.personId }
                    : {}),
                  ...(isHexObjectId(msg?.groupId)
                    ? { groupId: msg.groupId }
                    : {}),
                });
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
              updateTraceContext({
                personId: verified.personId,
                ...(verified.kid ? { kid: verified.kid } : {}),
              });
              if (verified.revokedRequestId) {
                wsLogger.warn("ws.auth_device.revoked_reconnect", {
                  revokedRequestId: verified.revokedRequestId,
                });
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
              wsLogger.info("ws.auth_device.succeeded", {
                trustedForAccount: verified.trustedForAccount,
              });
              sendJson(ws, { type: "auth_ok", personId: verified.personId });
              if (verified.trustedForAccount) {
                await replayPendingApprovalsToSocket(verified.personId, ws);
              }
            } else if (
              msg?.type === "device:revoked_ack" &&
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
              msg?.type === "device_auth:ack" &&
              ws.personId &&
              isHexObjectId(msg.requestId)
            ) {
              sendJson(ws, { type: "device_auth:acked", requestId: msg.requestId });
            } else if (
              msg?.type === "watch_request" &&
              isHexObjectId(msg.requestId)
            ) {
              const doc = await DeviceAuthRequest.findById(msg.requestId);
              if (doc?.pollTokenHash) {
                const providedHash =
                  typeof msg.pollToken === "string"
                    ? sha256Hex(msg.pollToken.trim())
                    : "";
                const matchesCurrent = providedHash === doc.pollTokenHash;
                const matchesPrev =
                  !!doc.previousPollTokenHash &&
                  providedHash === doc.previousPollTokenHash;
                if (!matchesCurrent && !matchesPrev) {
                  wsLogger.warn("ws.watch_request.poll_token_invalid", {
                    requestId: msg.requestId,
                  });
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
                  if (oldSet.size === 0)
                    requestSockets.delete(ws.watchRequestId);
                }
              }
              ws.watchRequestId = msg.requestId;
              clearAuthTimer(ws);
              addToRoom(requestSockets, msg.requestId, ws);

              const resolvedStatus =
                !doc || doc.kind !== "approval" || doc.expiresAt < new Date()
                  ? "expired"
                  : doc.status;
              wsLogger.info("ws.watch_request", {
                requestId: msg.requestId,
                status: resolvedStatus,
              });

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
                const providedHash =
                  typeof msg.pollToken === "string"
                    ? sha256Hex(msg.pollToken.trim())
                    : "";
                const matchesCurrent = providedHash === doc.pollTokenHash;
                const matchesPrev =
                  !!doc.previousPollTokenHash &&
                  providedHash === doc.previousPollTokenHash;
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
              ip: ws.clientIp,
              error: serializeError(err),
            });
          }
        }
      );
    });

    ws.on("close", (code, reason) => {
      clearAuthTimer(ws);
      removeFromRooms(ws);
      releaseIpSocket(ws);
      runWithTraceContext(
        {
          connectionId: ws.connectionId,
          traceId: ws.traceId,
          ...(ws.personId ? { personId: ws.personId } : {}),
          ...(ws.kid ? { kid: ws.kid } : {}),
        },
        () => {
          wsLogger.info("ws.connection.closed", {
            code,
            ...(reason?.length ? { reason: reason.toString() } : {}),
            ip: ws.clientIp,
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
        removeFromRooms(ws);
        releaseIpSocket(ws);
        runWithTraceContext(
          {
            connectionId: ws.connectionId,
            traceId: ws.traceId,
            ...(ws.personId ? { personId: ws.personId } : {}),
            ...(ws.kid ? { kid: ws.kid } : {}),
          },
          () => {
            wsLogger.warn("ws.heartbeat.terminated", {
              ip: ws.clientIp,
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
      clearAuthTimer(rawWs as AuthedSocket);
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
