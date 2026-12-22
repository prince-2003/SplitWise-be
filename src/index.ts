import "./instrument";
import http from "http";
import mongoose from "mongoose";
import dns from "dns";
import { createApp } from "@/app";
import { closeDeviceAuthWs, initDeviceAuthWs } from "@/ws/deviceAuthWs";
import { closeCoordinationAdapter, logCoordinationStatus } from "@/utils/coordination";
import { logger, serializeError } from "@/utils/logger";
import { formatConfigErrors, validateConfig } from "@/utils/config";
import { flushErrorReporting } from "./instrument";
import dotenv from "dotenv";

dotenv.config();

// Startup gate: fail fast (exit 1) on missing/invalid configuration before touching the network.
const configResult = validateConfig(process.env);
if (!configResult.ok) {
  process.stderr.write(`${formatConfigErrors(configResult)}
`);
  process.exit(1);
}
for (const warning of configResult.warnings) {
  logger.warn("config.warning", { detail: warning });
}

// Use public DNS servers on Windows when resolving MongoDB Atlas SRV records
if (process.platform === "win32" && (process.env.MONGODB_URI || "").startsWith("mongodb+srv://")) {
  dns.setServers(["8.8.8.8", "1.1.1.1"]);
}

const app = createApp();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || "";
const SHUTDOWN_TIMEOUT_MS = 10_000;

const server = http.createServer(app);
const wss = initDeviceAuthWs(server);

let shuttingDown = false;
const gracefulShutdown = async (signal: string) => {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info("server.shutdown.started", { signal });

  const forceTimer = setTimeout(() => {
    logger.error("server.shutdown.timeout", { signal });
    void flushErrorReporting(500).finally(() => process.exit(1));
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
    await flushErrorReporting();
    process.exit(0);
  } catch (err) {
    logger.error("server.shutdown.failed", { signal, error: serializeError(err) });
    clearTimeout(forceTimer);
    await flushErrorReporting();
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
    void logCoordinationStatus();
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
