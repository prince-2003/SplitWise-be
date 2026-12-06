import { randomUUID } from "crypto";
import { NextFunction, Request, Response } from "express";
import { hashIp } from "@/utils/crypto";
import { sendErrorResponse } from "@/utils/errors";
import { logger, runWithTraceContext, updateTraceContext } from "@/utils/logger";

const SAFE_CORRELATION_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

function parseCorrelationHeader(raw: string | string[] | undefined): string {
  const val = Array.isArray(raw) ? raw[0] : raw;
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (SAFE_CORRELATION_ID_RE.test(trimmed)) {
      return trimmed;
    }
  }
  return randomUUID();
}

/**
 * Establishes per-request correlation IDs (`x-request-id`, `x-trace-id`) in `AsyncLocalStorage`,
 * echoes them in response headers, and emits structured HTTP completion logs.
 */
export const requestContextMiddleware = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  const requestId = parseCorrelationHeader(req.headers["x-request-id"]);
  const rawTrace = req.headers["x-trace-id"];
  const traceId = rawTrace ? parseCorrelationHeader(rawTrace) : requestId;
  const cleanPath = (req.originalUrl || req.path || "/").split("?")[0];
  const startedAt = process.hrtime.bigint();

  res.locals.requestId = requestId;
  res.locals.traceId = traceId;
  res.setHeader("x-request-id", requestId);
  res.setHeader("x-trace-id", traceId);

  runWithTraceContext(
    {
      requestId,
      traceId,
      method: req.method,
      path: cleanPath,
    },
    () => {
      res.on("finish", () => {
        const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
        const personId = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
        const kid = res.locals.auth?.kid ?? res.locals.verifiedKeyKid;
        const groupId = req.params?.groupId;

        updateTraceContext({
          ...(personId ? { personId } : {}),
          ...(kid ? { kid } : {}),
          ...(groupId ? { groupId } : {}),
        });

        const meta: Record<string, unknown> = {
          statusCode: res.statusCode,
          durationMs: Math.round(durationMs * 100) / 100,
          ip: hashIp(req.ip),
        };

        if (cleanPath === "/health" && res.statusCode < 400) {
          logger.debug("http.request.completed", meta);
          return;
        }
        if (res.statusCode >= 500) {
          logger.error("http.request.completed", meta);
        } else if (res.statusCode >= 400) {
          logger.warn("http.request.completed", meta);
        } else {
          logger.info("http.request.completed", meta);
        }
      });

      next();
    }
  );
};

/** Terminal Express error middleware ensuring unhandled route/middleware errors are logged and sanitized. */
export const errorHandlerMiddleware = (
  error: unknown,
  _req: Request,
  res: Response,
  next: NextFunction
): void => {
  if (typeof res.locals?.releaseIdempotencyLock === "function") {
    void res.locals.releaseIdempotencyLock();
  }
  if (res.headersSent) {
    next(error);
    return;
  }
  sendErrorResponse(res, error);
};
