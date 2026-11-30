import express, { Request, Response } from "express";
import cors from "cors";
import mongoose from "mongoose";
import dns from "dns";
import expenseRouter from "@routers/expense";
import groupRouter from "@routers/group";
import userRouter from "@routers/user";
import dotenv from "dotenv";

dotenv.config();

// Use public DNS servers so Node's c-ares resolver can resolve MongoDB Atlas SRV records reliably on Windows
dns.setServers(["8.8.8.8", "1.1.1.1"]);

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI || "";

mongoose
  .connect(MONGODB_URI)
  .then(() => {
    console.log("Connected to MongoDB");
  })
  .catch((error) => {
    console.error("MongoDB connection error:", error);
    process.exit(1);
  });

app.use(express.json());

const allowedOrigins = process.env.CORS_ORIGINS
  ? process.env.CORS_ORIGINS.split(",")
  : ["http://localhost:5173", "https://dev-dynamics-fe.vercel.app"];

app.use(
  cors({
    origin: allowedOrigins,
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization", "x-group-secret", "x-person-token"],
    exposedHeaders: ["x-next-person-token"],
  })
);

app.get("/health", (_req, res) => {
  res.status(200).send("OK");
});

app.use("/groups/:groupId", expenseRouter);
app.use("/groups", groupRouter);
app.use("/users", userRouter);

app.get("/", (_req: Request, res: Response) => {
  res.send("Welcome, to SplitWiser!");
});

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});
