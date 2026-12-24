import express, { Express, Request, Response } from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import mongoose from "mongoose";
import expenseRouter from "@routers/expense";
import groupRouter from "@routers/group";
import passkeyRouter from "@routers/passkey";
import recoveryCodesRouter from "@routers/recoveryCodes";
import userRouter from "@routers/user";
import { getTrustProxyHops, isOriginAllowed, platformClientIp } from "@/utils/env";
import { logger, serializeError } from "@/utils/logger";
import { createCoordinationRateLimitStore } from "@/utils/rateLimitStore";
import { errorHandlerMiddleware, requestContextMiddleware } from "@/middleware/requestContext";
import type { IncomingMessage } from "http";

const HEALTH_PING_TIMEOUT_MS = 2000;

type MongoReadiness = { ok: true } | { ok: false; reason: "not_connected" | "ping_failed" };

/** Mongo readiness: connection state must be `connected` (1) and an admin ping must succeed in time. */
async function checkMongoReady(): Promise<MongoReadiness> {
  if (mongoose.connection.readyState !== 1) {
    return { ok: false, reason: "not_connected" };
  }
  try {
    const admin = mongoose.connection.db?.admin();
    if (admin) {
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          admin.ping(),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("DB ping timeout")), HEALTH_PING_TIMEOUT_MS);
            timer.unref?.();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    return { ok: true };
  } catch (err) {
    logger.warn("health.db_ping_failed", { error: serializeError(err) });
    return { ok: false, reason: "ping_failed" };
  }
}

/**
 * Builds the fully-assembled Express app (middleware stack, rate limiters, and router
 * mount order) without side effects: no DB connection, no listening socket, no WS server.
 * Process bootstrap (dotenv, DNS, Mongo connect, HTTP/WS server, signals) lives in index.ts.
 */
export function createApp(): Express {
  const app = express();

  // Trust reverse proxy (Nginx / Render / Vercel) for accurate rate-limit IP detection
  app.set("trust proxy", getTrustProxyHops());

  // Before anything reads req.ip (rate limits, sign-in limits, logs)
  app.use((req, _res, next) => {
    const ip = platformClientIp(req.headers);
    if (ip) Object.defineProperty(req, "ip", { value: ip });
    next();
  });

  app.use(helmet());

  // Apply CORS before rate limiting and body parsing so 429/413/400 responses retain CORS headers
  app.use(
    cors({
      origin: (origin, callback) => {
        callback(null, isOriginAllowed(origin));
      },
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
      allowedHeaders: [
        "Content-Type",
        "Authorization",
        "x-group-secret",
        "x-person-id",
        "x-nonce",
        "x-timestamp",
        "x-signature",
        "x-key-id",
        "x-poll-token",
        "Idempotency-Key",
        "x-request-id",
        "x-trace-id",
      ],
      exposedHeaders: ["x-request-id", "x-trace-id"],
      // Let browsers reuse the preflight answer (Chrome caps this at 2h).
      maxAge: 7200,
    })
  );

  const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    limit: 1000,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    store: createCoordinationRateLimitStore("api"),
    message: { message: "Too many requests, please try again later." },
  });

  const strictCreateLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 60,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    store: createCoordinationRateLimitStore("strict-create"),
    message: { message: "Too many creation requests, please slow down." },
  });

  const groupReadLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 240,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    store: createCoordinationRateLimitStore("group-read"),
    message: { message: "Too many group read requests, please slow down." },
  });

  const deviceStatusPollLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 180,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    store: createCoordinationRateLimitStore("device-poll"),
    message: { message: "Too many status polling requests, please slow down." },
  });

  app.use(apiLimiter);

  app.use(
    express.json({
      limit: "100kb",
      verify: (req: IncomingMessage & { rawBody?: Buffer }, _res, buf) => {
        req.rawBody = buf;
      },
    })
  );

  app.use(requestContextMiddleware);

  // Liveness: the process is up and the event loop responds. Never touches the DB, so an
  // orchestrator won't restart a healthy container just because Mongo is briefly unreachable.
  app.get("/livez", (_req, res) => {
    res.status(200).json({ status: "ok" });
  });

  // Readiness: Mongo is connected and answers a ping; gate traffic routing on this.
  app.get("/readyz", async (_req, res) => {
    const mongo = await checkMongoReady();
    if (mongo.ok) {
      res.status(200).json({ status: "ready", checks: { mongo: "ok" } });
      return;
    }
    res.status(503).json({ status: "not_ready", checks: { mongo: mongo.reason } });
  });

  // Legacy health endpoint (kept byte-for-byte compatible for existing probes).
  app.get("/health", async (_req, res) => {
    const mongo = await checkMongoReady();
    if (mongo.ok) {
      res.status(200).send("OK");
    } else if (mongo.reason === "not_connected") {
      res.status(503).send("DB not ready");
    } else {
      res.status(503).send("DB ping failed");
    }
  });

  // Apply strict and polling limiters to unauthenticated, creation, and secret-gated routes
  app.post("/groups", strictCreateLimiter);
  app.post("/groups/:groupId/join", strictCreateLimiter);
  app.post("/groups/:groupId/claim", strictCreateLimiter);
  app.post("/groups/:groupId/claim/preview", strictCreateLimiter);
  app.post("/groups/:groupId/devices/complete", strictCreateLimiter);
  app.get("/groups/:groupId", groupReadLimiter);
  app.post("/users", strictCreateLimiter);
  app.post("/users/email-code/request", strictCreateLimiter);
  app.post("/users/email-code/verify", strictCreateLimiter);
  app.post("/users/recovery-email/request", strictCreateLimiter);
  app.post("/users/recovery-email/verify", strictCreateLimiter);
  app.post("/users/recovery-email/sign-in", strictCreateLimiter);
  app.post("/users/device-auth/request", strictCreateLimiter);
  app.get("/users/device-auth/:requestId/status", deviceStatusPollLimiter);
  app.post("/users/device-auth/account-link/complete", strictCreateLimiter);
  app.post("/users/passkeys/login/options", strictCreateLimiter);
  app.post("/users/passkeys/login/verify", strictCreateLimiter);
  app.post("/users/recovery-codes/recover", strictCreateLimiter);

  // expenseRouter only validates :groupId on its own route prefixes (see routers/expense.ts),
  // so literal group routes such as POST /groups/direct fall through to groupRouter.
  app.use("/groups/:groupId", expenseRouter);
  app.use("/groups", groupRouter);
  app.use("/users/passkeys", passkeyRouter);
  app.use("/users/recovery-codes", recoveryCodesRouter);
  app.use("/users", userRouter);

  app.get("/", (_req: Request, res: Response) => {
    res.send("Welcome, to SplitWiser!");
  });

  app.use(errorHandlerMiddleware);

  return app;
}
