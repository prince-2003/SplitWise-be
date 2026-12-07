import mongoose from "mongoose";
import { Expense } from "@/models/expenses";
import { fromPaise, readPaise } from "@/utils/money";
import { BadRequestError, ConflictError } from "@/utils/errors";
import { idOf, readExpenseStatus } from "./shared";

/**
 * Trip-kitty pool in integer paise. Mirrors the client formula: +top-ups, -refunds,
 * -kitty-funded spends. Only ACTIVE (confirmed) expenses count.
 */
export const computeKittyPoolPaise = (expenses: any[]): number => {
  let pool = 0;
  for (const expense of expenses) {
    if (!expense || expense.deletedAt || readExpenseStatus(expense) !== "active") continue;
    const amountPaise = readPaise(expense);
    if (expense.kind === "kitty_topup") pool += amountPaise;
    else if (expense.kind === "kitty_refund") pool -= amountPaise;
    else if (expense.source === "kitty") pool -= amountPaise;
  }
  return pool;
};

const loadKittyPoolPaise = async (
  groupId: string | mongoose.Types.ObjectId,
  session: mongoose.ClientSession,
  excludeExpenseId?: string
): Promise<number> => {
  const rows = await Expense.find({
    group: groupId,
    deletedAt: null,
    $or: [{ kind: { $in: ["kitty_topup", "kitty_refund"] } }, { source: "kitty" }],
  })
    .select("kind source amount amountPaise status deletedAt")
    .session(session)
    .lean();
  return computeKittyPoolPaise(
    (rows || []).filter((row: any) => !excludeExpenseId || idOf(row._id) !== excludeExpenseId)
  );
};

/**
 * Server-enforced trip-kitty rules for expense writes (create + update). History written under
 * older rules (or before the kitty was disabled / its holder changed) is left untouched; only new
 * writes are validated.
 */
export const assertKittyRules = async (args: {
  groupId: string | mongoose.Types.ObjectId;
  group: { kittyEnabled?: boolean | null; kittyHolder?: any };
  kind: string;
  source: string;
  payerId: string;
  requesterId: string;
  splits: Array<{ id: any; sharePaise: number }>;
  amountPaise: number;
  excludeExpenseId?: string;
  session: mongoose.ClientSession;
}) => {
  const { kind, source, payerId, requesterId, splits, amountPaise } = args;
  if (kind === "standard" && source !== "kitty") return;

  const holderId = idOf(args.group.kittyHolder);
  if (!args.group.kittyEnabled || !holderId) {
    throw new BadRequestError(
      "The trip kitty isn't set up for this group. Ask the group owner to enable it and choose a holder."
    );
  }

  if (kind === "kitty_topup") {
    if (source === "kitty") {
      throw new BadRequestError("A kitty top-up can't be paid from the kitty itself.");
    }
    if (payerId !== requesterId) {
      throw new BadRequestError("You can only top up the kitty with your own money — you must be the payer.");
    }
    if (payerId === holderId) {
      throw new BadRequestError("The kitty holder can't top up the kitty to themselves.");
    }
    if (
      splits.length !== 1 ||
      idOf(splits[0].id) !== holderId ||
      splits[0].sharePaise !== amountPaise
    ) {
      throw new BadRequestError("A kitty top-up must be split 100% to the kitty holder.");
    }
    return;
  }

  // Kitty-funded spend or kitty refund: only the holder handles the pool's money.
  // 400 (not 403): clients treat 403 on expense writes as a revoked device key.
  if (requesterId !== holderId) {
    throw new BadRequestError(
      kind === "kitty_refund"
        ? "Only the kitty holder can refund the kitty."
        : "Only the kitty holder can pay from the kitty."
    );
  }
  if (payerId !== holderId) {
    throw new BadRequestError("Kitty payments and refunds must be paid by the kitty holder.");
  }

  if (kind === "kitty_refund") {
    // Overspending the pool is allowed (the holder fronting money is legit); refunds are capped.
    // Concurrent refunds both write the holder's Balance doc, so the transaction retry re-checks.
    const poolPaise = await loadKittyPoolPaise(args.groupId, args.session, args.excludeExpenseId);
    if (amountPaise > poolPaise) {
      const available = fromPaise(Math.max(poolPaise, 0)).toFixed(2);
      throw new ConflictError(
        `This refund is more than what's left in the kitty (₹${available} available).`,
        { reason: "kitty_refund_exceeds_pool", poolPaise }
      );
    }
  }
};
