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

/** Checks whether a browser `Origin` header is permitted by `CORS_ORIGINS`. */
export function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  const normalized = origin.trim().replace(/\/+$/, "");
  return getAllowedOrigins().includes(normalized);
}
