import express, { Request, Response } from "express";
import http from "http";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import mongoose from "mongoose";
import dns from "dns";
import expenseRouter from "@routers/expense";
import groupRouter from "@routers/group";
import passkeyRouter from "@routers/passkey";
import recoveryCodesRouter from "@routers/recoveryCodes";
import userRouter from "@routers/user";
import { closeDeviceAuthWs, initDeviceAuthWs } from "@/ws/deviceAuthWs";
import { closeCoordinationAdapter } from "@/utils/coordination";
import { isOriginAllowed } from "@/utils/env";
import { logger, serializeError } from "@/utils/logger";
import { createCoordinationRateLimitStore } from "@/utils/rateLimitStore";
import { errorHandlerMiddleware, requestContextMiddleware } from "@/middleware/requestContext";
import dotenv from "dotenv";

dotenv.config();

// Use public DNS servers on Windows when resolving MongoDB Atlas SRV records
if (process.platform === "win32" && (process.env.MONGODB_URI || "").startsWith("mongodb+srv://")) {
  dns.setServers(["8.8.8.8", "1.1.1.1"]);
}

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || "";
const HEALTH_PING_TIMEOUT_MS = 2000;
const SHUTDOWN_TIMEOUT_MS = 10_000;

// Trust reverse proxy (Nginx / Render / Vercel) for accurate rate-limit IP detection
app.set("trust proxy", 1);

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
      "x-poll-token",
      "Idempotency-Key",
      "x-request-id",
      "x-trace-id",
    ],
    exposedHeaders: ["x-request-id", "x-trace-id"],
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
    verify: (req: any, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

app.use(requestContextMiddleware);

app.get("/health", async (_req, res) => {
  if (mongoose.connection.readyState !== 1) {
    res.status(503).send("DB not ready");
    return;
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
    res.status(200).send("OK");
  } catch (err) {
    logger.warn("health.db_ping_failed", { error: serializeError(err) });
    res.status(503).send("DB ping failed");
  }
});

// Apply strict and polling limiters to unauthenticated, creation, and secret-gated routes
app.post("/groups", strictCreateLimiter);
app.post("/groups/:groupId/join", strictCreateLimiter);
app.post("/groups/:groupId/claim", strictCreateLimiter);
app.post("/groups/:groupId/devices/complete", strictCreateLimiter);
app.get("/groups/:groupId", groupReadLimiter);
app.post("/users", strictCreateLimiter);
app.post("/users/device-auth/request", strictCreateLimiter);
app.get("/users/device-auth/:requestId/status", deviceStatusPollLimiter);
app.post("/users/device-auth/account-link/complete", strictCreateLimiter);
app.post("/users/passkeys/login/options", strictCreateLimiter);
app.post("/users/passkeys/login/verify", strictCreateLimiter);
app.post("/users/recovery-codes/recover", strictCreateLimiter);

app.use("/groups/:groupId", expenseRouter);
app.use("/groups", groupRouter);
app.use("/users/passkeys", passkeyRouter);
app.use("/users/recovery-codes", recoveryCodesRouter);
app.use("/users", userRouter);

app.get("/", (_req: Request, res: Response) => {
  res.send("Welcome, to SplitWiser!");
});

app.use(errorHandlerMiddleware);

const server = http.createServer(app);
const wss = initDeviceAuthWs(server);

let shuttingDown = false;
const gracefulShutdown = async (signal: string) => {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info("server.shutdown.started", { signal });

  const forceTimer = setTimeout(() => {
    logger.error("server.shutdown.timeout", { signal });
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS);
  forceTimer.unref?.();

  try {
    await closeDeviceAuthWs(wss);
    if (server.listening) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections?.();
      });
    }
    await Promise.allSettled([
      mongoose.disconnect(),
      closeCoordinationAdapter(),
    ]);
    logger.info("server.shutdown.completed", { signal });
    clearTimeout(forceTimer);
    process.exit(0);
  } catch (err) {
    logger.error("server.shutdown.failed", { signal, error: serializeError(err) });
    clearTimeout(forceTimer);
    process.exit(1);
  }
};

const onSigTerm = () => void gracefulShutdown("SIGTERM");
const onSigInt = () => void gracefulShutdown("SIGINT");

process.on("SIGTERM", onSigTerm);
process.on("SIGINT", onSigInt);

server.once("close", () => {
  process.off("SIGTERM", onSigTerm);
  process.off("SIGINT", onSigInt);
});

mongoose
  .connect(MONGODB_URI)
  .then(() => {
    logger.info("db.mongodb.connected");
    server.listen(PORT, () => {
      const publicUrl = process.env.PUBLIC_URL?.trim();
      logger.info("server.listening", {
        port: PORT,
        ...(publicUrl ? { publicUrl } : {}),
      });
    });
  })
  .catch((error) => {
    logger.error("db.mongodb.connection_error", { error: serializeError(error) });
    process.exit(1);
  });
