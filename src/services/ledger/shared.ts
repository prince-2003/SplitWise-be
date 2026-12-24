import type { ClientSession, Types } from "mongoose";
import { ExpenseStatus, IExpense } from "@/models/expenses";
import { NoticeKind, Nudge } from "@/models/nudge";
import { sendPushToPerson } from "@/utils/webPush";
import { logger, serializeError } from "@/utils/logger";
import { fromPaise, MoneyFields, readPaise } from "@/utils/money";
import { Person } from "@/models/user";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { notifyTrustedQueryInvalidation } from "@/ws/deviceAuthWs";

/** Writes the idempotency record inside the ledger transaction so both commit (or neither) together. */
export type PersistInTx = (session: ClientSession, body: unknown) => Promise<void>;

export const expensesLogger = logger.child({ component: "expenses" });

/** Ids may arrive as validated hex strings; mongoose casts them on write. */
export type ExpenseMutationInput = Partial<Omit<IExpense, "expenseDate" | "paid_by" | "created_by" | "split_details">> & {
  expenseDate?: Date | string | null;
  paid_by?: Types.ObjectId | string;
  created_by?: Types.ObjectId | string | null;
  split_details?: Array<{ id: Types.ObjectId | string; share: number; sharePaise?: number }>;
};

/** Legacy documents (written before payer confirmation existed) have no status: they are active. */
export const readExpenseStatus = (
  expense: { status?: string | null } | null | undefined
): ExpenseStatus =>
  expense?.status === "pending" || expense?.status === "rejected" ? expense.status : "active";

export const idOf = (value: unknown): string | undefined => {
  const raw = (value as { _id?: unknown } | null | undefined)?._id ?? value;
  return raw === undefined || raw === null ? undefined : raw.toString();
};

/** Ids (of those given) whose account was deleted. They stay in `members` only while unsettled. */
export const findDeletedPersonIds = async (
  ids: unknown[],
  session?: ClientSession | null
): Promise<Set<string>> => {
  const unique = [...new Set(ids.map((id) => idOf(id)).filter((id): id is string => Boolean(id)))];
  if (unique.length === 0) return new Set();
  const rows = await Person.find({ _id: { $in: unique } }).select("email").session(session ?? null).lean();
  return new Set(
    (rows || []).filter((p) => isDeletedAccountEmail(p.email)).map((p) => p._id.toString())
  );
};

/** True when anyone here has left the group or deleted their account, so nothing can be settled with them. */
export const hasDepartedParty = async (
  ids: unknown[],
  members: unknown[],
  session: ClientSession
): Promise<boolean> => {
  const current = new Set(members.map((m) => String(m)));
  return ids.some((id) => !current.has(idOf(id)!)) || (await findDeletedPersonIds(ids, session)).size > 0;
};

/** Tells an expense's creator someone flagged it (fixed privacy-safe template, best effort). */
export const notifyDisputedCreator = (groupId: string, expense: { created_by?: unknown; paid_by?: unknown } | null | undefined, flaggerId: string) => {
  const creatorId = idOf(expense?.created_by) ?? idOf(expense?.paid_by);
  if (!creatorId || creatorId === flaggerId) return;
  void sendPushToPerson(creatorId, { groupId, kind: "expense_disputed" }).catch((err) => {
    expensesLogger.warn("expense.disputed_push_failed", { groupId, error: serializeError(err) });
  });
};

export const notifyPendingPayers = (groupId: string, pendingPayerIds: string[]) => {
  for (const payerId of pendingPayerIds) {
    void sendPushToPerson(payerId, { groupId, kind: "expense_confirm" }).catch((err) => {
      expensesLogger.warn("expense.confirm_push_failed", {
        groupId,
        payerId,
        error: serializeError(err),
      });
    });
  }
};

type NotifiableExpense = Pick<IExpense, "paid_by" | "split_details" | "description" | "amount"> & {
  _id?: unknown;
  status?: string | null;
};

/**
 * Tells everyone with a share or the payer that an expense which counts was added, changed or
 * deleted: a push plus an in-app notice. Best effort, after commit: it can never fail the write.
 * An expense has one unread notice per person; a later change updates it instead of piling up.
 */
export const notifyAffected = (
  groupId: string,
  kind: NoticeKind,
  expense: NotifiableExpense,
  actorId: string,
  opts: { before?: NotifiableExpense; exclude?: string[] } = {}
) => {
  const affected = new Set<string>();
  for (const e of [expense, opts.before]) {
    if (!e) continue;
    affected.add(idOf(e.paid_by)!);
    for (const s of e.split_details) if (readPaise(s) > 0) affected.add(idOf(s.id)!);
  }
  for (const id of [actorId, ...(opts.exclude ?? [])]) affected.delete(id);
  if (affected.size === 0) return;

  const failed = (err: unknown) =>
    expensesLogger.warn("expense.notice_failed", { groupId, kind, error: serializeError(err) });
  const notice = {
    group: groupId,
    from: actorId,
    kind,
    expenseTitle: expense.description,
    amount: expense.amount,
    amountPaise: readPaise(expense),
    createdAt: new Date(),
  };
  void (async () => {
    for (const id of await findDeletedPersonIds([...affected])) affected.delete(id);
    if (affected.size === 0) return;
    for (const id of affected) void sendPushToPerson(id, { groupId, kind }).catch(failed);
    await Nudge.bulkWrite(
      [...affected].map((to) => ({
        updateOne: { filter: { to, expenseId: idOf(expense)!, readAt: null }, update: { $set: notice }, upsert: true },
      }))
    );
    for (const id of affected) notifyTrustedQueryInvalidation([id], [["user", id, "nudges"]]);
  })().catch(failed);
};

export const EXPENSE_INVALIDATION_KEYS = (groupId: string): string[][] => [
  ["group", groupId, "expenses"],
  ["group", groupId, "balances"],
  ["group", groupId, "settlements"],
];

export const populateExpenseQuery = <Q extends { populate: (path: string, select: string) => Q }>(query: Q): Q =>
  query
    .populate("paid_by", "name")
    .populate("created_by", "name")
    .populate("last_edited_by", "name")
    .populate("rejectedBy", "name")
    .populate("disputes.person", "name")
    .populate("split_details.id", "name");

/** A lean expense after populateExpenseQuery: people are `{ _id, name }`, or a bare id if gone. */
export type ExpenseRow = MoneyFields & {
  kind?: string | null;
  source?: string | null;
  status?: string | null;
  pendingPayerIds?: unknown[] | null;
  split_details?: Array<MoneyFields & { id?: Types.ObjectId | { _id?: Types.ObjectId; name?: string } | null }> | null;
};

export const formatExpenseRow = <T extends ExpenseRow>(expense: T) => ({
  ...expense,
  amount: fromPaise(readPaise(expense)),
  kind: expense.kind ?? "standard",
  source: expense.source ?? "personal",
  status: readExpenseStatus(expense),
  pendingPayerIds: Array.isArray(expense.pendingPayerIds)
    ? expense.pendingPayerIds.map((id) => idOf(id)).filter(Boolean)
    : [],
  split_details: (expense.split_details || []).map((split) => ({
    id: (split.id as { _id?: Types.ObjectId } | null | undefined)?._id ?? split.id,
    name: (split.id as { name?: string } | null | undefined)?.name ?? "Former member",
    share: fromPaise(readPaise(split)),
  })),
});

export interface PaginationQuery {
  paginated?: boolean;
  limit?: number;
  before?: string;
}
