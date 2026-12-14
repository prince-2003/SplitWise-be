import { z } from "zod";

/**
 * Startup configuration gate.
 *
 * Validates `process.env` once at boot so a misconfigured deploy fails fast with a clear,
 * secret-free message instead of degrading silently (e.g. passkeys falling back to localhost
 * origins, rate limits silently going per-process). Other modules keep reading `process.env`
 * directly; this module only decides whether the process is allowed to start.
 */

export type EnvLike = Record<string, string | undefined>;

export interface ConfigValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
}

const LOG_LEVELS = ["debug", "info", "warn", "error", "silent"] as const;

/** Trims and maps blank strings to `undefined` so `FOO=` in a .env file counts as unset. */
const optionalString = z.preprocess((value) => {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}, z.string().optional());

const envSchema = z.object({
  NODE_ENV: optionalString,
  PORT: optionalString,
  MONGODB_URI: optionalString,
  CORS_ORIGINS: optionalString,
  PUBLIC_URL: optionalString,
  TRUST_PROXY_HOPS: optionalString,
  LOG_LEVEL: optionalString,
  REDIS_URL: optionalString,
  REDIS_COMMAND_TIMEOUT_MS: optionalString,
  ALLOW_SINGLE_INSTANCE: optionalString,
  WEBAUTHN_RP_ID: optionalString,
  WEBAUTHN_RP_NAME: optionalString,
  WEBAUTHN_ORIGINS: optionalString,
  VAPID_PUBLIC_KEY: optionalString,
  VAPID_PRIVATE_KEY: optionalString,
  VAPID_SUBJECT: optionalString,
  WS_AUTH_TIMEOUT_MS: optionalString,
  WS_MAX_CONNS_PER_IP: optionalString,
  RECOVERY_CODE_PEPPER: optionalString,
  CLAIM_TOKEN_TTL_DAYS: optionalString,
  GROUP_INVITE_TTL_DAYS: optionalString,
  SENTRY_DSN: optionalString,
  SENTRY_ENVIRONMENT: optionalString,
  GMAIL_CLIENT_ID: optionalString,
  GMAIL_CLIENT_SECRET: optionalString,
  GMAIL_REFRESH_TOKEN: optionalString,
  GMAIL_SENDER: optionalString,
});

const GMAIL_KEYS = ["GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_REFRESH_TOKEN", "GMAIL_SENDER"] as const;

type ParsedEnv = z.infer<typeof envSchema>;

function splitList(raw: string | undefined): string[] {
  return (raw || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseIntInRange(raw: string, min: number, max: number): number | null {
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
}

function parseHttpOrigin(raw: string): URL | null {
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url;
  } catch {
    return null;
  }
}

function isLocalHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

const schema = envSchema.superRefine((env: ParsedEnv, ctx) => {
  const fail = (path: keyof ParsedEnv, message: string) =>
    ctx.addIssue({ code: "custom", path: [path], message });
  const isProd = env.NODE_ENV === "production";

  // ── Always required ──────────────────────────────────────────────────────────
  if (!env.MONGODB_URI) {
    fail("MONGODB_URI", "is required");
  } else if (!/^mongodb(\+srv)?:\/\//.test(env.MONGODB_URI)) {
    fail("MONGODB_URI", "must start with mongodb:// or mongodb+srv://");
  }

  // ── Always validated when present ────────────────────────────────────────────
  if (env.PORT !== undefined && parseIntInRange(env.PORT, 0, 65535) === null) {
    fail("PORT", "must be an integer between 0 and 65535 (0 = ephemeral)");
  }
  if (env.TRUST_PROXY_HOPS !== undefined && parseIntInRange(env.TRUST_PROXY_HOPS, 0, 10) === null) {
    fail("TRUST_PROXY_HOPS", "must be an integer between 0 and 10");
  }
  if (env.LOG_LEVEL !== undefined && !(LOG_LEVELS as readonly string[]).includes(env.LOG_LEVEL.toLowerCase())) {
    fail("LOG_LEVEL", `must be one of ${LOG_LEVELS.join(", ")}`);
  }
  for (const key of ["WS_AUTH_TIMEOUT_MS", "WS_MAX_CONNS_PER_IP", "REDIS_COMMAND_TIMEOUT_MS"] as const) {
    const raw = env[key];
    if (raw !== undefined && parseIntInRange(raw, 1, 86_400_000) === null) {
      fail(key, "must be a positive integer");
    }
  }
  for (const key of ["CLAIM_TOKEN_TTL_DAYS", "GROUP_INVITE_TTL_DAYS"] as const) {
    const raw = env[key];
    if (raw !== undefined && parseIntInRange(raw, 1, 3650) === null) {
      fail(key, "must be a positive integer (days)");
    }
  }
  if (env.REDIS_URL !== undefined && !/^rediss?:\/\//.test(env.REDIS_URL)) {
    fail("REDIS_URL", "must start with redis:// or rediss://");
  }
  if (
    env.ALLOW_SINGLE_INSTANCE !== undefined &&
    env.ALLOW_SINGLE_INSTANCE !== "true" &&
    env.ALLOW_SINGLE_INSTANCE !== "false"
  ) {
    fail("ALLOW_SINGLE_INSTANCE", 'must be "true" or "false"');
  }
  if (env.RECOVERY_CODE_PEPPER !== undefined && env.RECOVERY_CODE_PEPPER.length < 32) {
    fail("RECOVERY_CODE_PEPPER", "must be at least 32 characters (e.g. openssl rand -base64 48)");
  }
  if (env.PUBLIC_URL !== undefined && !parseHttpOrigin(env.PUBLIC_URL)) {
    fail("PUBLIC_URL", "must be an absolute http(s) URL");
  }

  const corsOrigins = splitList(env.CORS_ORIGINS);
  for (const origin of corsOrigins) {
    if (origin === "*") {
      fail("CORS_ORIGINS", 'must list explicit origins; "*" is not allowed');
    } else if (!parseHttpOrigin(origin)) {
      fail("CORS_ORIGINS", "contains an entry that is not an absolute http(s) origin");
    }
  }

  const webauthnOrigins = splitList(env.WEBAUTHN_ORIGINS);
  const originUrls: URL[] = [];
  for (const origin of webauthnOrigins) {
    const url = parseHttpOrigin(origin);
    if (!url) {
      fail("WEBAUTHN_ORIGINS", "contains an entry that is not an absolute http(s) origin");
    } else {
      originUrls.push(url);
      if (isProd && url.protocol !== "https:" && !isLocalHostname(url.hostname)) {
        fail("WEBAUTHN_ORIGINS", "must use https:// in production (passkeys require a secure context)");
      }
    }
  }

  const rpIds = splitList(env.WEBAUTHN_RP_ID).map((id) => id.toLowerCase());
  for (const rpId of rpIds) {
    if (rpId.includes("/") || rpId.includes(":")) {
      fail("WEBAUTHN_RP_ID", "must be a bare domain (no scheme, port, or path)");
    }
  }
  if (rpIds.length > 0 && originUrls.length > 0) {
    const unmatched = originUrls.filter(
      (url) =>
        !rpIds.some((rpId) => url.hostname === rpId || url.hostname.endsWith(`.${rpId}`))
    );
    if (unmatched.length > 0) {
      fail("WEBAUTHN_ORIGINS", "every origin's host must equal or be a subdomain of a WEBAUTHN_RP_ID");
    }
  }

  // ── Production-only requirements ─────────────────────────────────────────────
  if (!isProd) return;

  if (corsOrigins.length === 0) {
    fail("CORS_ORIGINS", "is required in production (comma-separated explicit origins)");
  }
  if (rpIds.length === 0) {
    fail("WEBAUTHN_RP_ID", "is required in production so passkeys never fall back to CORS origins/localhost");
  }
  if (webauthnOrigins.length === 0) {
    fail("WEBAUTHN_ORIGINS", "is required in production so passkeys never fall back to CORS origins/localhost");
  }
  if (!env.REDIS_URL && env.ALLOW_SINGLE_INSTANCE !== "true") {
    fail(
      "REDIS_URL",
      "is required in production (shared rate limits, replay protection, WS fan-out); set ALLOW_SINGLE_INSTANCE=true to run a single instance without Redis"
    );
  }
  if (!env.RECOVERY_CODE_PEPPER) {
    fail(
      "RECOVERY_CODE_PEPPER",
      "is required in production (server-side HMAC pepper for backup recovery code hashes, >=32 chars)"
    );
  }
  const vapidKeysSet = [env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY].filter(Boolean).length;
  if (vapidKeysSet === 1) {
    fail(
      env.VAPID_PUBLIC_KEY ? "VAPID_PRIVATE_KEY" : "VAPID_PUBLIC_KEY",
      "VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY must be set together (or both left unset to disable push)"
    );
  }
});

function collectWarnings(env: ParsedEnv): string[] {
  const warnings: string[] = [];
  const isProd = env.NODE_ENV === "production";
  const vapidKeysSet = [env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY].filter(Boolean).length;

  if (vapidKeysSet === 0) {
    if (isProd) warnings.push("VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY are unset: web push notifications are disabled");
    if (env.VAPID_SUBJECT) warnings.push("VAPID_SUBJECT is set but has no effect without VAPID keys");
  } else if (vapidKeysSet === 1 && !isProd) {
    warnings.push("only one of VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY is set: web push is disabled");
  }
  if (env.VAPID_SUBJECT && !/^(mailto:|https:\/\/)/.test(env.VAPID_SUBJECT)) {
    warnings.push("VAPID_SUBJECT should start with mailto: or https://");
  }
  if (isProd && !env.REDIS_URL && env.ALLOW_SINGLE_INSTANCE === "true") {
    warnings.push(
      "ALLOW_SINGLE_INSTANCE=true without REDIS_URL: rate limits, nonce replay protection and WS fan-out are per-process; do not scale beyond one instance"
    );
  }
  if (!isProd && !env.RECOVERY_CODE_PEPPER) {
    warnings.push(
      "RECOVERY_CODE_PEPPER is unset: recovery codes are hashed with a fixed development pepper (never use this in production)"
    );
  }
  if (isProd && env.TRUST_PROXY_HOPS === undefined) {
    warnings.push("TRUST_PROXY_HOPS is unset; defaulting to 1 (one reverse proxy in front of the app)");
  }
  if (env.SENTRY_DSN && !/^https:\/\//.test(env.SENTRY_DSN)) {
    warnings.push("SENTRY_DSN should be an https:// URL: error reporting may not work");
  }
  // Email codes: never fatal (the request endpoint answers 503 instead), but loud in production
  // because without them nobody can create an account or verify an email.
  const gmailSet = GMAIL_KEYS.filter((key) => Boolean(env[key]));
  if (gmailSet.length > 0 && gmailSet.length < GMAIL_KEYS.length) {
    const missing = GMAIL_KEYS.filter((key) => !env[key]).join(", ");
    warnings.push(`Gmail email delivery is partially configured (missing ${missing}): email codes are disabled`);
  } else if (gmailSet.length === 0 && isProd) {
    warnings.push(
      "GMAIL_CLIENT_ID/GMAIL_CLIENT_SECRET/GMAIL_REFRESH_TOKEN/GMAIL_SENDER are unset: email codes answer 503, so new accounts and email verification are unavailable"
    );
  }
  if (env.GMAIL_SENDER && !/^[^\s@<>",]+@[^\s@<>",]+\.[^\s@<>",]+$/.test(env.GMAIL_SENDER)) {
    warnings.push("GMAIL_SENDER must be a bare email address (e.g. no-reply@example.com): email codes are disabled");
  }
  return warnings;
}

/**
 * Pure validation of an environment object. Never includes variable values in messages,
 * so the output is safe to print even when a secret is malformed.
 */
export function validateConfig(env: EnvLike): ConfigValidationResult {
  const result = schema.safeParse(env);
  if (!result.success) {
    const errors = result.error.issues.map((issue) => {
      const key = issue.path.length > 0 ? String(issue.path[0]) : "(env)";
      return `${key}: ${issue.message}`;
    });
    // Warnings are still useful context when other errors exist.
    const parsed = envSchema.safeParse(env);
    return {
      ok: false,
      errors: Array.from(new Set(errors)),
      warnings: parsed.success ? collectWarnings(parsed.data) : [],
    };
  }
  return { ok: true, errors: [], warnings: collectWarnings(result.data) };
}

/** Formats a failed validation into a single human-readable, secret-free block. */
export function formatConfigErrors(result: ConfigValidationResult): string {
  return [
    "Invalid configuration - refusing to start:",
    ...result.errors.map((error) => `  - ${error}`),
    "See .env.example for the full list of variables and production rules.",
  ].join("\n");
}
