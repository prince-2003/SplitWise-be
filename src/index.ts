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
import { initDeviceAuthWs } from "@/ws/deviceAuthWs";
import { isOriginAllowed } from "@/utils/env";
import dotenv from "dotenv";

dotenv.config();

// Use public DNS servers on Windows when resolving MongoDB Atlas SRV records
if (process.platform === "win32" && (process.env.MONGODB_URI || "").startsWith("mongodb+srv://")) {
  dns.setServers(["8.8.8.8", "1.1.1.1"]);
}

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || "";

// Trust reverse proxy (Nginx / Render / Vercel) for accurate rate-limit IP detection
app.set("trust proxy", 1);

app.use(helmet());

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 1000,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { message: "Too many requests, please try again later." },
});

const strictCreateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { message: "Too many creation requests, please slow down." },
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
    ],
  })
);

app.get("/health", (_req, res) => {
  if (mongoose.connection.readyState !== 1) {
    res.status(503).send("DB not ready");
    return;
  }
  res.status(200).send("OK");
});

// Apply strict limiter to top-level creation and unauthenticated device-auth endpoints
app.post("/groups", strictCreateLimiter);
app.post("/users", strictCreateLimiter);
app.post("/users/device-auth/request", strictCreateLimiter);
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

const server = http.createServer(app);
initDeviceAuthWs(server);

mongoose
  .connect(MONGODB_URI)
  .then(() => {
    console.log("Connected to MongoDB");
    server.listen(PORT, () => {
      const publicUrl = process.env.PUBLIC_URL?.trim();
      console.log(
        publicUrl ? `Server is running on ${publicUrl}` : `Server is listening on port ${PORT}`
      );
    });
  })
  .catch((error) => {
    console.error("MongoDB connection error:", error);
    process.exit(1);
  });
