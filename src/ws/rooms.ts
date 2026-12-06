import http from "http";
import { WebSocket } from "ws";

export type AuthedSocket = WebSocket & {
  connectionId?: string;
  traceId?: string;
  personId?: string;
  kid?: string;
  legacyKid?: string;
  trustedForAccount?: boolean;
  watchRequestId?: string;
  isAlive?: boolean;
  clientIp?: string;
  authTimer?: ReturnType<typeof setTimeout>;
};

export const userSockets = new Map<string, Set<AuthedSocket>>();
export const requestSockets = new Map<string, Set<AuthedSocket>>();

export function addToRoom(
  map: Map<string, Set<AuthedSocket>>,
  key: string,
  ws: AuthedSocket
): void {
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(ws);
}

export function removeFromRooms(ws: AuthedSocket): void {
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

export function sendJson(ws: WebSocket, payload: unknown): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

export function clearAuthTimer(ws: AuthedSocket): void {
  if (ws.authTimer) {
    clearTimeout(ws.authTimer);
    ws.authTimer = undefined;
  }
}

export function extractWsClientIp(req: http.IncomingMessage): string {
  const rawXff = req.headers["x-forwarded-for"];
  const xffStr = Array.isArray(rawXff) ? rawXff[rawXff.length - 1] : rawXff;
  if (typeof xffStr === "string" && xffStr.trim()) {
    const parts = xffStr
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      // Rightmost XFF entry corresponds to the TCP peer observed by the trusted proxy
      return parts[parts.length - 1];
    }
  }
  return req.socket?.remoteAddress || "unknown";
}
