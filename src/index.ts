import express, { Request, Response } from "express";
import cors from "cors";
import mongoose from "mongoose";
import expenseRouter from "@routers/expense";
import groupRouter from "@routers/group";
import dotenv from "dotenv";
import userRouter from "./routers/user";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;
const MONGODB_URI =
  process.env.MONGODB_URI || "";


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
app.use(cors({
  origin: ["http://localhost:5173", "https://dev-dynamics-fe.vercel.app"],
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));

app.get("/health", (req, res) => {
  res.status(200).send("OK");
});


app.use("/groups/:groupId", expenseRouter);
app.use("/groups", groupRouter);
app.use("/users", userRouter);

app.get("/", (req: Request, res: Response) => {
  res.send("Welcome, to SplitWiser!");
});

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});
