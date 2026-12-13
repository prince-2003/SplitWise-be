// Must be the first import of the entry point. Inert without SENTRY_DSN and always inert under tests.
import dotenv from "dotenv";
import fs from "fs";
import path from "path";
import * as Sentry from "@sentry/node";
import { setErrorReporter } from "@/utils/logger";
import { scrubServerBreadcrumb, scrubServerEvent } from "@/utils/errorReportingScrub";

dotenv.config();

function resolveRelease(): string {
  const commit = process.env.RENDER_GIT_COMMIT?.trim();
  if (commit) return `splitr-api@${commit.slice(0, 12)}`;
  let version = "unknown";
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf8"));
    if (typeof pkg.version === "string") version = pkg.version;
  } catch {
    // keep "unknown"
  }
  return `splitr-api@${version}`;
}

let initialised = false;
let reporting = false;

// Access-log lines for 5xx responses: the error behind them is already captured
// (by the Express instrumentation or `http.unhandled_error`), so sending these too
// would file every server error twice.
const NOT_REPORTED = new Set(["http.request.completed"]);

function report(msg: string, payload: Record<string, unknown>): void {
  if (reporting || NOT_REPORTED.has(msg)) return;
  reporting = true;
  try {
    const { error, stack: _stack, ...rest } = payload;
    const tags: Record<string, string> = { log: msg };
    for (const key of ["requestId", "method", "path"] as const) {
      if (typeof rest[key] === "string") tags[key] = rest[key] as string;
    }
    const err = error as Record<string, unknown> | undefined;
    if (err && typeof err === "object" && typeof err.stack === "string") {
      const rebuilt = new Error(typeof err.message === "string" ? err.message : "");
      rebuilt.name = typeof err.name === "string" ? err.name : "Error";
      rebuilt.stack = err.stack;
      Sentry.captureException(rebuilt, { tags, extra: rest });
    } else {
      Sentry.captureMessage(msg, { level: "error", extra: payload });
    }
  } finally {
    reporting = false;
  }
}

const dsn = process.env.SENTRY_DSN?.trim();
if (dsn && process.env.NODE_ENV !== "test") {
  Sentry.init({
    dsn,
    environment: process.env.SENTRY_ENVIRONMENT || process.env.NODE_ENV || "development",
    release: resolveRelease(),
    // v11 replaced `sendDefaultPii` with `dataCollection`; turn every automatic category off.
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      databaseQueryData: false,
      queues: false,
      stackFrameVariables: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
      mcp: { inputs: false, outputs: false },
    },
    includeLocalVariables: false,
    maxBreadcrumbs: 30,
    // Keep Node's crash-on-unhandled-rejection behaviour (the default integration would only warn).
    integrations: (defaults) => [
      ...defaults.filter((i) => i.name !== "OnUnhandledRejection"),
      Sentry.onUnhandledRejectionIntegration({ mode: "strict" }),
    ],
    beforeSend: scrubServerEvent,
    beforeBreadcrumb: scrubServerBreadcrumb,
  });
  initialised = true;
  setErrorReporter(report);
}

export async function flushErrorReporting(timeoutMs = 2000): Promise<void> {
  if (!initialised) return;
  try {
    await Sentry.flush(timeoutMs);
  } catch {
    // never block shutdown
  }
}
