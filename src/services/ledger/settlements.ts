import mongoose from "mongoose";
import { Group } from "@/models/group";
import { Expense } from "@/models/expenses";
import { Balance } from "@/models/balance";
import { ISettlement, Settlement, readSettlementStatus } from "@/models/settlement";
import { Nudge } from "@/models/nudge";
import { sendPushToPerson } from "@/utils/webPush";
import { runInTransaction } from "@/utils/db";
import { serializeError } from "@/utils/logger";
import { fromPaise, readPaise, toPaise } from "@/utils/money";
import { notifyQueryInvalidation, notifyTrustedQueryInvalidation, QueryInvalidationActor } from "@/ws/deviceAuthWs";
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from "@/utils/errors";
import { PaginationQuery, PersistInTx, expensesLogger, idOf, findDeletedPersonIds, hasDepartedParty } from "./shared";
import { applyKittySetAside, simplifyBalances, KittySetAside } from "./kitty";
import { addDeltaPaise, applyBalanceDeltas, readNetPaise } from "./balances";

/**
 * The single settle-up computation: reads ALL balances, sets aside money still in the trip kitty,
 * then simplifies. Used by both getSettlements and the nudge debt check so they cannot drift.
 * A pending payment counts as sent, so nobody is asked to send it again; balances are untouched.
 */
export const computeSimplifiedDebts = async (groupId: string, session?: mongoose.ClientSession) => {
  const balanceQuery = Balance.find({ group: groupId }).populate("person", "name");
  const groupQuery = Group.findById(groupId).select("kittyEnabled kittyHolder members");
  if (session) {
    balanceQuery.session(session);
    groupQuery.session(session);
  }
  // Sequential: nudges call this inside a transaction, where parallel ops on one session fail.
  const rawBalances = await balanceQuery.lean();
  const group = await groupQuery.lean();
  const pendingQuery = Settlement.find({ group: groupId, status: "pending" }).select(
    "from to amount amountPaise"
  );
  if (session) pendingQuery.session(session);
  const pending = (await pendingQuery.lean()) || [];

  const people = new Map<string, { _id?: unknown; name?: string }>();
  const raw = new Map<string, number>();
  for (const b of rawBalances) {
    const id = idOf(b.person);
    if (!id) continue;
    people.set(id, b.person);
    raw.set(id, (raw.get(id) ?? 0) + readPaise(b));
  }
  for (const p of pending) {
    const from = String(p.from);
    const to = String(p.to);
    raw.set(from, (raw.get(from) ?? 0) + readPaise(p));
    raw.set(to, (raw.get(to) ?? 0) - readPaise(p));
  }

  let balances = raw;
  let kitty: KittySetAside | null = null;
  if (group?.kittyEnabled && group?.kittyHolder) {
    const expenseQuery = Expense.find({
      group: groupId,
      deletedAt: null,
      $or: [{ kind: { $in: ["kitty_topup", "kitty_refund"] } }, { source: "kitty" }],
    }).select("kind source amount amountPaise status deletedAt paid_by split_details");
    if (session) expenseQuery.session(session);
    ({ balances, kitty } = applyKittySetAside(raw, group, (await expenseQuery.lean()) || []));
  }
  return { edges: simplifyBalances(balances), people, kitty };
};

/** Same edges as getSettlements plus the kitty set-aside info (null when not applied). */
export const getSettlementsWithKitty = async (groupId: string) => {
  const { edges, people, kitty } = await computeSimplifiedDebts(groupId);
  const settlements = edges.map((e) => ({
    from: people.get(e.fromPersonId) ?? { _id: e.fromPersonId },
    to: people.get(e.toPersonId) ?? { _id: e.toPersonId },
    amount: fromPaise(e.amountPaise),
  }));
  return { settlements, kitty };
};

export const getSettlements = async (groupId: string) =>
  (await getSettlementsWithKitty(groupId)).settlements;

const settlementLogger = expensesLogger.child({ feature: "settlements" });

const settlementInvalidationKeys = (groupId: string): string[][] => [
  ["group", groupId, "settlements"],
  ["group", groupId, "settlementsHistory"],
  ["group", groupId, "balances"],
];

/** Settlement docs written before the confirmation flow are confirmed (they already moved balances). */
const LEGACY_OR_CONFIRMED_FILTER = {
  $or: [{ status: "confirmed" as const }, { status: { $exists: false } }],
};

/**
 * Validates a settlement amount against CURRENT net balances: the payer must owe, the receiver must
 * be owed, and the amount may not exceed either side. Returns an error message or null.
 * `perspective` only changes the wording (the debtor recording their own payment sees "you").
 */
const checkSettlementAgainstBalances = (
  fromNetPaise: number,
  toNetPaise: number,
  amountPaise: number,
  perspective: "debtor" | "other"
): string | null => {
  const asDebtor = perspective === "debtor";
  if (fromNetPaise >= 0) {
    return asDebtor
      ? "You do not have an outstanding debt to settle in this group."
      : "The payer does not have an outstanding debt in this group.";
  }
  if (amountPaise > Math.abs(fromNetPaise)) {
    return asDebtor
      ? "Settlement amount cannot exceed your outstanding debt."
      : "Settlement amount cannot exceed the payer's outstanding debt.";
  }
  if (toNetPaise <= 0) {
    return "Recipient does not have a positive creditor balance in this group.";
  }
  if (amountPaise > toNetPaise) {
    return "Settlement amount cannot exceed recipient's owed balance.";
  }
  return null;
};

const sumPendingPaise = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  session: mongoose.ClientSession
): Promise<number> => {
  const pending = await Settlement.find({
    group: groupId,
    from: fromPersonId,
    to: toPersonId,
    status: "pending",
  })
    .select("amount amountPaise")
    .session(session)
    .lean();
  return (pending || []).reduce((sum: number, s) => sum + readPaise(s), 0);
};

const applySettlementDeltas = async (
  groupId: string,
  fromPersonId: string | mongoose.Types.ObjectId,
  toPersonId: string | mongoose.Types.ObjectId,
  amountPaise: number,
  session: mongoose.ClientSession
) => {
  // from pays to → from balance goes up (less owed), to balance goes down
  const deltasPaise = new Map<string, number>();
  addDeltaPaise(deltasPaise, fromPersonId, amountPaise);
  addDeltaPaise(deltasPaise, toPersonId, -amountPaise);
  await applyBalanceDeltas(groupId, deltasPaise, session);
};

/**
 * Record that a debt has been paid between two people in a group.
 *
 * - Recorded by the debtor (`from`): created as `pending`; balances are NOT touched until the
 *   creditor confirms. Pending totals to the same creditor may not exceed what is owed (409).
 * - Recorded by the creditor (`to`, "payment received"): confirmed immediately and balances applied.
 *
 * `recordedById` defaults to the actor, then to `fromPersonId` (debtor-recorded).
 */
export const recordSettlement = async (
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  amount: number,
  note?: string,
  actor?: QueryInvalidationActor,
  recordedById?: string,
  persist?: PersistInTx
) => {
  const recordedBy = recordedById ?? actor?.personId ?? fromPersonId;
  const creditorRecorded = recordedBy === toPersonId && recordedBy !== fromPersonId;

  const { settlement, memberIds } = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session);
    if (!group) throw new NotFoundError("Group not found.");
    if (group.archivedAt) throw new BadRequestError("This group is archived.");

    const memberIdsSet = new Set(group.members.map((id) => id.toString()));
    if (!memberIdsSet.has(fromPersonId) || !memberIdsSet.has(toPersonId)) {
      throw new BadRequestError("Both people must be members of this group.");
    }

    if (fromPersonId === toPersonId) {
      throw new BadRequestError("You cannot record a settlement with yourself.");
    }

    if (recordedBy !== fromPersonId && recordedBy !== toPersonId) {
      throw new ForbiddenError("You can only record payments you made or received.");
    }

    // A payment to a deleted account would wait forever for their confirmation. The creditor
    // marking money received FROM a deleted account still works (it applies immediately).
    if (!creditorRecorded && (await findDeletedPersonIds([toPersonId], session)).size > 0) {
      throw new BadRequestError("This person deleted their account, so they can't confirm a payment.");
    }

    const amountPaise = toPaise(amount);
    if (amountPaise <= 0) throw new BadRequestError("Settlement amount must be greater than zero.");

    const fromNetPaise = await readNetPaise(groupId, fromPersonId, session);
    const toNetPaise = await readNetPaise(groupId, toPersonId, session);
    const problem = checkSettlementAgainstBalances(
      fromNetPaise,
      toNetPaise,
      amountPaise,
      creditorRecorded ? "other" : "debtor"
    );
    if (problem) throw new BadRequestError(problem);

    const now = new Date();
    if (creditorRecorded) {
      await applySettlementDeltas(groupId, fromPersonId, toPersonId, amountPaise, session);
    } else {
      const pendingPaise = await sumPendingPaise(groupId, fromPersonId, toPersonId, session);
      const capPaise = Math.min(Math.abs(fromNetPaise), toNetPaise);
      if (pendingPaise + amountPaise > capPaise) {
        throw new ConflictError(
          `You already have ${fromPaise(pendingPaise).toFixed(2)} awaiting confirmation to this person; ` +
            "this payment would take the pending total above what you owe.",
          { pendingAmount: fromPaise(pendingPaise), maxAmount: fromPaise(Math.max(capPaise - pendingPaise, 0)) }
        );
      }
    }

    const created = await Settlement.create(
      [{
        group: groupId,
        from: fromPersonId,
        to: toPersonId,
        amount: fromPaise(amountPaise),
        amountPaise,
        note,
        status: creditorRecorded ? "confirmed" : "pending",
        recordedBy,
        confirmedAt: creditorRecorded ? now : null,
        respondedBy: creditorRecorded ? recordedBy : null,
        respondedAt: creditorRecorded ? now : null,
      }],
      { session }
    );

    await persist?.(session, created[0]);

    return { settlement: created[0], memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);

  if (!creditorRecorded) {
    // Privacy-safe push (fixed template, no amounts/names) asking the creditor to confirm.
    void sendPushToPerson(toPersonId, { groupId, kind: "settlement_pending" }).catch((err) => {
      settlementLogger.warn("settlement.push_dispatch_failed", {
        groupId,
        toPersonId,
        error: serializeError(err),
      });
    });
  }

  settlementLogger.info(creditorRecorded ? "settlement.recorded_confirmed" : "settlement.recorded_pending", {
    groupId,
    settlementId: settlement._id?.toString(),
    fromPersonId,
    toPersonId,
    recordedBy,
    amount: settlement.amount,
  });

  return settlement;
};

const loadSettlementForUpdate = async (
  groupId: string,
  settlementId: string,
  session: mongoose.ClientSession
) => {
  // Sequential: parallel ops on one transaction session fail on Atlas.
  const settlement = await Settlement.findOne({ _id: settlementId, group: groupId }).session(session);
  const group = await Group.findById(groupId).session(session);
  if (!settlement) throw new NotFoundError("Settlement not found.");
  if (!group) throw new NotFoundError("Group not found.");
  if (group.archivedAt) throw new BadRequestError("This group is archived.");
  return { settlement, group, status: readSettlementStatus(settlement) };
};

/** Moves a pending settlement to a terminal status; throws 409 if it was resolved concurrently. */
const transitionPending = async (
  groupId: string,
  settlementId: string,
  set: Record<string, unknown>,
  session: mongoose.ClientSession
) => {
  const res = await Settlement.updateOne(
    { _id: settlementId, group: groupId, status: "pending" },
    { $set: set },
    { session }
  );
  if (!res || res.matchedCount === 0) {
    throw new ConflictError("This payment is no longer pending.");
  }
};

const fetchSettlementView = async (settlementId: string, session: mongoose.ClientSession) => {
  const doc = await Settlement.findById(settlementId).session(session).lean();
  return doc ? { ...doc, status: readSettlementStatus(doc), amount: fromPaise(readPaise(doc)) } : doc;
};

/**
 * Creditor confirms a pending settlement. The amount is re-validated against CURRENT balances
 * (they may have moved since the debtor recorded it) and applied atomically.
 */
export const confirmSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor,
  persist?: PersistInTx
) => {
  const { view, memberIds } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    const fromId = settlement.from.toString();
    const toId = settlement.to.toString();
    if (toId !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who received this payment can confirm it.");
    }
    if (status !== "pending") {
      throw new ConflictError(`This payment is already ${status}.`);
    }
    const members = new Set(group.members.map((m) => m.toString()));
    if (!members.has(fromId) || !members.has(toId)) {
      throw new ConflictError("This payment can no longer be confirmed: both people must still be members of this group.");
    }

    const amountPaise = readPaise(settlement);
    const [fromNetPaise, toNetPaise] = [
      await readNetPaise(groupId, fromId, session),
      await readNetPaise(groupId, toId, session),
    ];
    const problem = checkSettlementAgainstBalances(fromNetPaise, toNetPaise, amountPaise, "other");
    if (problem) {
      throw new ConflictError(
        `This payment can no longer be confirmed because balances have changed: ${problem} ` +
          "Reject it and ask for a new one with the current amount."
      );
    }

    const now = new Date();
    await transitionPending(
      groupId,
      settlementId,
      { status: "confirmed", confirmedAt: now, respondedBy: verifiedPersonId, respondedAt: now },
      session
    );
    await applySettlementDeltas(groupId, fromId, toId, amountPaise, session);

    const confirmedView = await fetchSettlementView(settlementId, session);
    await persist?.(session, confirmedView);

    return {
      view: confirmedView,
      memberIds: Array.from(members),
    };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  settlementLogger.info("settlement.confirmed", { groupId, settlementId, verifiedPersonId });
  return view;
};

/** Creditor rejects a pending settlement. Balances are untouched. */
export const rejectSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  reason?: string,
  actor?: QueryInvalidationActor
) => {
  const { view, memberIds } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    if (settlement.to.toString() !== verifiedPersonId) {
      throw new ForbiddenError("Only the person who received this payment can reject it.");
    }
    if (status !== "pending") {
      throw new ConflictError(`This payment is already ${status}.`);
    }
    const now = new Date();
    const trimmed = typeof reason === "string" ? reason.trim().slice(0, 200) : "";
    await transitionPending(
      groupId,
      settlementId,
      {
        status: "rejected",
        respondedBy: verifiedPersonId,
        respondedAt: now,
        rejectionReason: trimmed || null,
      },
      session
    );
    return {
      view: await fetchSettlementView(settlementId, session),
      memberIds: group.members.map((m) => m.toString()),
    };
  });

  notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  settlementLogger.info("settlement.rejected", { groupId, settlementId, verifiedPersonId });
  return view;
};

/** Tells both sides of a payment, except whoever undid it: a push plus an in-app notice, best effort. */
const notifyVoided = (groupId: string, settlement: ISettlement, actorId: string) => {
  const failed = (err: unknown) =>
    settlementLogger.warn("settlement.void_notice_failed", { groupId, error: serializeError(err) });
  for (const to of [settlement.from.toString(), settlement.to.toString()]) {
    if (to === actorId) continue;
    void sendPushToPerson(to, { groupId, kind: "payment_voided" }).catch(failed);
    void Nudge.create({
      group: groupId,
      from: actorId,
      to,
      kind: "payment_voided",
      amount: fromPaise(readPaise(settlement)),
      amountPaise: readPaise(settlement),
    })
      .then(() => notifyTrustedQueryInvalidation([to], [["user", to, "nudges"]]))
      .catch(failed);
  }
};

/**
 * DELETE on a settlement.
 * - pending:   the debtor (or group owner) cancels it → 'cancelled'; the creditor → 'rejected'.
 *              Balances are untouched.
 * - confirmed: participants or the group owner void it → balances reversed atomically and the
 *              document is kept as a 'voided' tombstone.
 */
export const voidSettlement = async (
  groupId: string,
  settlementId: string,
  verifiedPersonId: string,
  actor?: QueryInvalidationActor
): Promise<void> => {
  const { memberIds, outcome, settlement } = await runInTransaction(async (session) => {
    const { settlement, group, status } = await loadSettlementForUpdate(groupId, settlementId, session);
    const fromId = settlement.from.toString();
    const toId = settlement.to.toString();
    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const members = group.members.map((m) => m.toString());
    const now = new Date();

    if (status === "pending") {
      if (fromId !== verifiedPersonId && toId !== verifiedPersonId && effectiveOwner !== verifiedPersonId) {
        throw new ForbiddenError("Only the person who recorded this payment can cancel it.");
      }
      const isCreditor = toId === verifiedPersonId && fromId !== verifiedPersonId;
      await transitionPending(
        groupId,
        settlementId,
        {
          status: isCreditor ? "rejected" : "cancelled",
          respondedBy: verifiedPersonId,
          respondedAt: now,
        },
        session
      );
      return { memberIds: members, outcome: isCreditor ? "rejected" : "cancelled", settlement };
    }

    if (status !== "confirmed") {
      throw new ConflictError(`This payment was already ${status}.`);
    }

    const isAllowed =
      fromId === verifiedPersonId || toId === verifiedPersonId || effectiveOwner === verifiedPersonId;
    if (!isAllowed) {
      throw new ForbiddenError("Only settlement participants or the group owner can void a settlement.");
    }

    // Reversing puts debt back on both sides; someone who left or deleted their account can't clear it.
    if (await hasDepartedParty([fromId, toId], members, session)) {
      throw new ConflictError(
        "This payment involves someone who has left the group or deleted their account, so it can't be voided."
      );
    }

    const res = await Settlement.updateOne(
      { _id: settlementId, group: groupId, ...LEGACY_OR_CONFIRMED_FILTER },
      { $set: { status: "voided", voidedAt: now, voidedBy: verifiedPersonId } },
      { session }
    );
    if (!res || res.matchedCount === 0) {
      throw new ConflictError("This payment was already voided.");
    }

    // Reverse the original application: from owes again, to is owed again.
    await applySettlementDeltas(groupId, fromId, toId, -readPaise(settlement), session);

    return { memberIds: members, outcome: "voided", settlement };
  });

  if (memberIds.length > 0) {
    notifyQueryInvalidation(memberIds, settlementInvalidationKeys(groupId), actor);
  }

  if (outcome === "voided") notifyVoided(groupId, settlement, verifiedPersonId);

  settlementLogger.info(`settlement.${outcome}`, {
    groupId,
    settlementId,
    verifiedPersonId,
  });
};

/** Get all recorded settlement payments for a group */
export const getSettlementHistory = async (
  groupId: string,
  opts?: PaginationQuery
) => {
  const filter: Record<string, unknown> = { group: groupId };
  if (opts?.before !== undefined) {
    if (!/^[a-f\d]{24}$/i.test(opts.before)) {
      throw new BadRequestError("Invalid pagination cursor.");
    }
    filter._id = { $lt: opts.before };
  }
  const pageSize = Math.min(Math.max(opts?.limit || 50, 1), 100);
  const query = Settlement.find(filter)
    .populate('from', 'name')
    .populate('to', 'name')
    .sort({ settledAt: -1, _id: -1 });

  if (opts?.paginated || opts?.limit !== undefined || opts?.before !== undefined) {
    query.limit(pageSize + 1);
  } else if (typeof query.limit === 'function') {
    query.limit(200);
  }

  const rows = (await query.lean()).map((row) => ({
    ...row,
    // Legacy rows (pre-confirmation flow) have no status and were applied immediately.
    status: readSettlementStatus(row),
    amount: fromPaise(readPaise(row)),
  }));
  if (!opts?.paginated && opts?.limit === undefined && opts?.before === undefined) {
    return rows;
  }

  const hasMore = rows.length > pageSize;
  const items = hasMore ? rows.slice(0, pageSize) : rows;
  const nextCursor = hasMore && items.length > 0 ? String(items[items.length - 1]._id) : null;
  return { items, nextCursor, hasMore };
};
