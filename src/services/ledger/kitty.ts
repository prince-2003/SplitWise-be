import mongoose from "mongoose";
import { Expense } from "@/models/expenses";
import { fromPaise, MoneyFields, readPaise } from "@/utils/money";
import { BadRequestError, ConflictError } from "@/utils/errors";
import { idOf, readExpenseStatus } from "./shared";

/** The expense fields the kitty maths reads. */
export type KittyExpense = MoneyFields & {
  deletedAt?: Date | null;
  status?: string | null;
  kind?: string | null;
  source?: string | null;
  paid_by?: unknown;
  split_details?: Array<MoneyFields & { id: unknown }> | null;
};

/**
 * Trip-kitty pool in integer paise. Mirrors the client formula: +top-ups, -refunds,
 * -kitty-funded spends. Only ACTIVE (confirmed) expenses count.
 */
export const computeKittyPoolPaise = (expenses: KittyExpense[]): number => {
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
    (rows || []).filter((row) => !excludeExpenseId || idOf(row._id) !== excludeExpenseId)
  );
};

/**
 * Server-enforced trip-kitty rules for expense writes (create + update). History written under
 * older rules (or before the kitty was disabled / its holder changed) is left untouched; only new
 * writes are validated.
 */
export const assertKittyRules = async (args: {
  groupId: string | mongoose.Types.ObjectId;
  group: { kittyEnabled?: boolean | null; kittyHolder?: unknown };
  kind: string;
  source: string;
  payerId: string;
  requesterId: string;
  splits: Array<{ id: unknown; sharePaise: number }>;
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
      throw new BadRequestError("You can only top up the kitty with your own money. You must be the payer.");
    }
    // The holder may top up too: no balance change, but it grows the pool and their stake.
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

export interface KittySetAside {
  setAsidePaise: number;
  holderId: string;
  stakes: Array<{ personId: string; paise: number }>;
}

/**
 * Settle-up must not tell the holder to pay out money still sitting in the kitty. Moves the pool
 * out of the raw balances: holder += pool, each contributor -= their pro-rata stake (top-ups minus
 * refunds, largest-remainder rounding). Pure; stored Balance docs are never changed. The client
 * implements the identical algorithm.
 */
export const applyKittySetAside = (
  balancesPaise: Map<string, number>,
  group: { kittyEnabled?: boolean | null; kittyHolder?: unknown; members?: unknown[] },
  expenses: KittyExpense[]
): { balances: Map<string, number>; kitty: KittySetAside | null } => {
  const unchanged = { balances: balancesPaise, kitty: null };
  const holderId = idOf(group.kittyHolder);
  if (!group.kittyEnabled || !holderId) return unchanged;
  const setAside = Math.max(computeKittyPoolPaise(expenses), 0);
  if (setAside === 0) return unchanged;

  const contribution = new Map<string, number>();
  for (const m of group.members ?? []) {
    const id = idOf(m);
    if (id) contribution.set(id, 0); // holder included: their own top-ups are their stake
  }
  for (const e of expenses) {
    if (!e || e.deletedAt || readExpenseStatus(e) !== "active") continue;
    if (e.kind === "kitty_topup") {
      const payer = idOf(e.paid_by);
      if (payer && contribution.has(payer)) contribution.set(payer, contribution.get(payer)! + readPaise(e));
    } else if (e.kind === "kitty_refund") {
      for (const s of e.split_details ?? []) {
        const id = idOf(s.id);
        if (id && contribution.has(id)) contribution.set(id, contribution.get(id)! - readPaise(s));
      }
    }
  }
  let total = 0;
  for (const [id, v] of contribution) {
    if (v < 0) contribution.set(id, 0);
    else total += v;
  }
  if (total === 0) return unchanged;

  // BigInt: setAside * contribution can exceed 2^53 for large groups' paise.
  const rows = [...contribution].map(([personId, c]) => {
    const num = BigInt(setAside) * BigInt(c);
    return { personId, alloc: Number(num / BigInt(total)), rem: num % BigInt(total) };
  });
  let left = setAside - rows.reduce((s, r) => s + r.alloc, 0);
  [...rows]
    .sort((a, b) => (a.rem === b.rem ? (a.personId < b.personId ? -1 : 1) : a.rem > b.rem ? -1 : 1))
    .forEach((r) => {
      if (left > 0) {
        r.alloc += 1;
        left -= 1;
      }
    });

  const balances = new Map(balancesPaise);
  balances.set(holderId, (balances.get(holderId) ?? 0) + setAside);
  const stakes: KittySetAside["stakes"] = [];
  for (const r of rows) {
    if (r.alloc <= 0) continue;
    balances.set(r.personId, (balances.get(r.personId) ?? 0) - r.alloc);
    stakes.push({ personId: r.personId, paise: r.alloc });
  }
  return { balances, kitty: { setAsidePaise: setAside, holderId, stakes } };
};

export interface SimplifiedDebtPaise {
  fromPersonId: string;
  toPersonId: string;
  amountPaise: number;
}

/** Greedy debt simplification: repeatedly match the largest debtor with the largest creditor. */
export const simplifyBalances = (balancesPaise: Map<string, number>): SimplifiedDebtPaise[] => {
  const debtors: { id: string; paise: number }[] = [];
  const creditors: { id: string; paise: number }[] = [];
  for (const [id, paise] of balancesPaise) {
    if (paise < 0) debtors.push({ id, paise: -paise });
    else if (paise > 0) creditors.push({ id, paise });
  }
  const edges: SimplifiedDebtPaise[] = [];
  while (debtors.length > 0 && creditors.length > 0) {
    let d = 0;
    for (let i = 1; i < debtors.length; i++) if (debtors[i].paise > debtors[d].paise) d = i;
    let c = 0;
    for (let i = 1; i < creditors.length; i++) if (creditors[i].paise > creditors[c].paise) c = i;
    const amountPaise = Math.min(debtors[d].paise, creditors[c].paise);
    edges.push({ fromPersonId: debtors[d].id, toPersonId: creditors[c].id, amountPaise });
    debtors[d].paise -= amountPaise;
    creditors[c].paise -= amountPaise;
    if (debtors[d].paise === 0) debtors.splice(d, 1);
    if (creditors[c].paise === 0) creditors.splice(c, 1);
  }
  return edges;
};
