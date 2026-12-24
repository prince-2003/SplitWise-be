import type { IncomingHttpHeaders } from "http";
import { isIP } from "net";

/**
 * Parses and normalizes comma-separated origins from `process.env.CORS_ORIGINS`.
 * Evaluated dynamically so environment updates take effect without hardcoded fallbacks.
 */
export function getAllowedOrigins(): string[] {
  return (process.env.CORS_ORIGINS || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

/**
 * Number of reverse-proxy hops in front of the app (`TRUST_PROXY_HOPS`, default 1).
 * 0 means the app is reached directly and `X-Forwarded-For` must be ignored entirely.
 * Shared by Express (`app.set("trust proxy", n)`) and the WebSocket client-IP extractor
 * so HTTP and WS rate limits always agree on who the client is.
 */
export function getTrustProxyHops(): number {
  const raw = (process.env.TRUST_PROXY_HOPS ?? "").trim();
  if (raw === "") return 1;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 10 ? n : 1;
}

/**
 * The client address reported by the platform, for HTTP and WebSockets alike; undefined means
 * "use the proxy hops". Render puts Cloudflare in front of every service and its proxy addresses
 * change between requests, so a hop count cannot find the client there, while Cloudflare sets
 * CF-Connecting-IP itself. Anywhere else the caller could have written that header, so it is ignored.
 */
export function platformClientIp(headers: IncomingHttpHeaders): string | undefined {
  const ip = process.env.RENDER ? headers["cf-connecting-ip"] : undefined;
  return typeof ip === "string" && isIP(ip) ? ip : undefined;
}

/** Checks whether a browser `Origin` header is permitted by `CORS_ORIGINS`. */
export function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  const normalized = origin.trim().replace(/\/+$/, "");
  return getAllowedOrigins().includes(normalized);
}
