import http from "http";
import { WebSocket } from "ws";
import { getTrustProxyHops, platformClientIp } from "@/utils/env";

export type AuthedSocket = WebSocket & {
  connectionId?: string;
  traceId?: string;
  personId?: string;
  groupId?: string;
  kid?: string;
  legacyKid?: string;
  trustedForAccount?: boolean;
  watchRequestId?: string;
  isAlive?: boolean;
  clientIp?: string;
  authTimer?: ReturnType<typeof setTimeout>;
  watchTimer?: ReturnType<typeof setTimeout>;
};

export const userSockets = new Map<string, Set<AuthedSocket>>();
export const groupUserSockets = new Map<string, Set<AuthedSocket>>();
export const requestSockets = new Map<string, Set<AuthedSocket>>();

export function groupRoomKey(groupId: string, personId: string): string {
  return `${groupId}:${personId}`;
}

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
    if (ws.groupId) {
      const gKey = groupRoomKey(ws.groupId, ws.personId);
      const gSet = groupUserSockets.get(gKey);
      if (gSet) {
        gSet.delete(ws);
        if (gSet.size === 0) groupUserSockets.delete(gKey);
      }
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

export function clearWatchTimer(ws: AuthedSocket): void {
  if (ws.watchTimer) {
    clearTimeout(ws.watchTimer);
    ws.watchTimer = undefined;
  }
}

/**
 * Parses X-Forwarded-For exactly like the `forwarded` package used by Express/proxy-addr:
 * comma-separated, only spaces trimmed, empty entries skipped, returned right-to-left.
 */
function parseXffRightToLeft(header: string): string[] {
  const list: string[] = [];
  let end = header.length;
  let start = header.length;
  for (let i = header.length - 1; i >= 0; i--) {
    const code = header.charCodeAt(i);
    if (code === 0x20) {
      if (start === end) start = end = i;
    } else if (code === 0x2c) {
      if (start !== end) list.push(header.substring(start, end));
      start = end = i;
    } else {
      start = i;
    }
  }
  if (start !== end) list.push(header.substring(start, end));
  return list;
}

/**
 * Resolves the client IP with the same semantics as Express `req.ip` under
 * `app.set("trust proxy", hops)` (proxy-addr with a numeric hop count):
 * addresses = [socket peer, ...XFF right-to-left]; the result is addresses[hops], clamped to
 * the furthest available entry. hops = 0 ignores X-Forwarded-For entirely. Addresses are
 * returned verbatim (no ::ffff: stripping), matching how Express reports req.ip.
 * On Render the platform's own client address wins, as it does for req.ip (see app.ts).
 */
export function extractWsClientIp(
  req: http.IncomingMessage,
  hops: number = getTrustProxyHops()
): string {
  const platformIp = platformClientIp(req.headers);
  if (platformIp) return platformIp;
  const socketAddr = req.socket?.remoteAddress;
  const trusted = Number.isInteger(hops) && hops > 0 ? hops : 0;
  if (trusted === 0) return socketAddr || "unknown";
  const rawXff = req.headers["x-forwarded-for"];
  const xff = Array.isArray(rawXff) ? rawXff.join(", ") : rawXff || "";
  const addrs: (string | undefined)[] = [socketAddr, ...parseXffRightToLeft(xff)];
  return addrs[Math.min(trusted, addrs.length - 1)] || "unknown";
}
