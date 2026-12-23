import { AsyncLocalStorage } from "async_hooks";

export type LogLevel = "debug" | "info" | "warn" | "error" | "silent";

export interface TraceContext {
  traceId?: string;
  requestId?: string;
  connectionId?: string;
  personId?: string;
  kid?: string;
  groupId?: string;
  method?: string;
  path?: string;
  [key: string]: unknown;
}

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 50,
};

const SENSITIVE_KEY_EXACT = new Set([
  "groupsecret",
  "claimtoken",
  "claimtokens",
  "linktoken",
  "polltoken",
  "accountlinktoken",
  "recoverycode",
  "recoverycodes",
  "codes",
  "otp",
  "otpcode",
  "verificationcode",
  "approvalcode",
  "emailcode",
  "codehash",
  "prooftokenhash",
  "authorization",
  "x-group-secret",
  "x-poll-token",
  "x-signature",
  "password",
  "signature",
  "token",
  "secret",
  "email",
  "maskedemail",
  "recoveryemail",
]);

const traceStorage = new AsyncLocalStorage<TraceContext>();

export function getLogLevel(): LogLevel {
  const raw = process.env.LOG_LEVEL?.trim().toLowerCase();
  if (
    raw === "debug" ||
    raw === "info" ||
    raw === "warn" ||
    raw === "error" ||
    raw === "silent"
  ) {
    return raw;
  }
  const isTestEnv =
    process.env.NODE_ENV === "test" ||
    process.execArgv.some((arg) => arg.includes("test")) ||
    process.argv.some((arg) => arg.includes("test"));
  return isTestEnv ? "warn" : "info";
}

export function runWithTraceContext<T>(ctx: TraceContext, fn: () => T): T {
  const parent = traceStorage.getStore();
  return traceStorage.run({ ...(parent || {}), ...ctx }, fn);
}

export function getTraceContext(): TraceContext | undefined {
  return traceStorage.getStore();
}

export function updateTraceContext(patch: Partial<TraceContext>): void {
  const current = traceStorage.getStore();
  if (!current) return;
  Object.assign(current, patch);
}

const EMAIL_IN_TEXT = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
// 32+ char hex / base64 / base64url runs: token hashes, poll tokens, group secrets, key material.
const LONG_SECRET_RUN = /[A-Za-z0-9+/_-]{32,}={0,2}/g;

/**
 * Scrubs free-form error text before it is logged: driver messages (e.g. Mongo E11000
 * `dup key: { email: "a@b.com" }` or `{ pollTokenHash: "<64 hex>" }`) would otherwise
 * bypass key-based redaction because they arrive inside `message`.
 */
export function redactLogText(text: string): string {
  if (typeof text !== "string" || text.length === 0) return text;
  return text.replace(EMAIL_IN_TEXT, "[EMAIL]").replace(LONG_SECRET_RUN, "[REDACTED]");
}

export function serializeError(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    const rawMessage = typeof error.message === "string" ? error.message : "";
    const message = redactLogText(rawMessage);
    // Only rewrite the message portion embedded in the stack; frame paths stay intact.
    const stack =
      typeof error.stack === "string" && rawMessage && message !== rawMessage
        ? error.stack.split(rawMessage).join(message)
        : error.stack;
    const out: Record<string, unknown> = {
      name: error.name,
      message,
      ...(stack ? { stack } : {}),
    };
    const extra = error as unknown as Record<string, unknown>;
    if (extra.statusCode !== undefined) out.statusCode = extra.statusCode;
    if (extra.code !== undefined) out.code = extra.code;
    if (Array.isArray(extra.errorLabels)) out.errorLabels = extra.errorLabels;
    return out;
  }
  if (typeof error === "object" && error !== null) {
    return redactSensitive(error) as Record<string, unknown>;
  }
  return { value: String(error) };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * `code` is ambiguous: device-approval OTPs ("123456") and recovery codes ("ABCD-EFGH-IJKL")
 * must never be logged, but structured error codes (Mongo `11000`, Node `ERR_ASSERTION`,
 * errno `ECONNREFUSED`, app codes like `UNSETTLED_BALANCES` / `device_auth_failed`) are
 * essential for debugging. Only values that cannot be an OTP/recovery code are kept.
 */
const ERROR_CODE_IDENTIFIER = /^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+$/;
const ERRNO_CODE = /^E[A-Z]{2,15}$/;

function isStructuredErrorCode(value: unknown, container: Record<string, unknown>): boolean {
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value !== "string") return false;
  if (ERROR_CODE_IDENTIFIER.test(value)) return true;
  // Bare errno-style codes only when the surrounding object is clearly an error.
  const errorLike = typeof container.message === "string" || typeof container.name === "string";
  return errorLike && ERRNO_CODE.test(value);
}

function shouldRedactKey(
  key: string,
  parentJwkLike: boolean,
  value?: unknown,
  container?: Record<string, unknown>
): boolean {
  const lower = key.toLowerCase();
  if (lower === "code") return !isStructuredErrorCode(value, container || {});
  if (SENSITIVE_KEY_EXACT.has(lower)) return true;
  if (parentJwkLike && lower === "d") return true;
  return (
    lower.endsWith("secret") ||
    lower.endsWith("token") ||
    lower.endsWith("signature") ||
    lower.endsWith("password")
  );
}

export function redactSensitive<T = unknown>(
  value: T,
  seen = new WeakSet<object>(),
  parentKey?: string,
  depth = 0
): T {
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (depth > 8) return "[MaxDepth]" as T;
  if (seen.has(value)) return "[Circular]" as T;
  seen.add(value);

  if (value instanceof Date) {
    return value.toISOString() as T;
  }
  if (value instanceof Error) {
    return serializeError(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitive(item, seen, parentKey, depth + 1)) as T;
  }
  if (!isPlainRecord(value)) {
    return String(value) as T;
  }

  const jwkLike =
    Boolean(parentKey && parentKey.toLowerCase().includes("jwk")) ||
    (typeof value.kty === "string" && typeof value.crv === "string");

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    const isPresenceFlag = k.startsWith("has") && typeof v === "boolean";
    if (!isPresenceFlag && shouldRedactKey(k, jwkLike, v, value)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactSensitive(v, seen, k, depth + 1);
    }
  }
  return out as T;
}

type ErrorReporter = (msg: string, payload: Record<string, unknown>) => void;
let errorReporter: ErrorReporter | null = null;

/** Registers a sink for error-level logs (receives the already-redacted payload). */
export function setErrorReporter(fn: ErrorReporter | null): void {
  errorReporter = fn;
}

function emitLog(
  level: Exclude<LogLevel, "silent">,
  msg: string,
  bindings?: Record<string, unknown>,
  meta?: Record<string, unknown>
): void {
  const threshold = getLogLevel();
  const reportOnly = LEVEL_PRIORITY[level] < LEVEL_PRIORITY[threshold];
  if (reportOnly && !(level === "error" && errorReporter)) {
    return;
  }

  const ctx = traceStorage.getStore();
  const payload: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    msg,
    ...(ctx ? (redactSensitive(ctx) as Record<string, unknown>) : {}),
    ...(bindings ? (redactSensitive(bindings) as Record<string, unknown>) : {}),
    ...(meta ? (redactSensitive(meta) as Record<string, unknown>) : {}),
  };

  if (level === "error" && errorReporter) {
    try {
      errorReporter(msg, payload);
    } catch {
      // reporting must never break logging
    }
  }
  if (reportOnly) return;

  const line = `${JSON.stringify(payload)}\n`;
  if (level === "error" || level === "warn") {
    process.stderr.write(line);
  } else {
    process.stdout.write(line);
  }
}

export interface Logger {
  debug(msg: string, meta?: Record<string, unknown>): void;
  info(msg: string, meta?: Record<string, unknown>): void;
  warn(msg: string, meta?: Record<string, unknown>): void;
  error(msg: string, meta?: Record<string, unknown>): void;
  child(bindings: Record<string, unknown>): Logger;
}

export function createLogger(bindings?: Record<string, unknown>): Logger {
  return {
    debug: (msg, meta) => emitLog("debug", msg, bindings, meta),
    info: (msg, meta) => emitLog("info", msg, bindings, meta),
    warn: (msg, meta) => emitLog("warn", msg, bindings, meta),
    error: (msg, meta) => emitLog("error", msg, bindings, meta),
    child: (extra) => createLogger({ ...(bindings || {}), ...extra }),
  };
}

export const logger = createLogger();
