import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { Group } from '@/models/group';
import { Nudge } from '@/models/nudge';
import { Person } from '@/models/user';
import { getCoordinationAdapter } from '@/utils/coordination';
import { runInTransaction } from '@/utils/db';
import {
  BadRequestError,
  NotFoundError,
  TooManyRequestsError,
} from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { fromPaise, readPaise } from '@/utils/money';
import { buildNudgePushPayload, sendPushToPerson } from '@/utils/webPush';
import {
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';

const nudgeLogger = logger.child({ component: 'nudges' });

export const NUDGE_MIN_PAISE = 100; // ₹1.00
export const NUDGE_COOLDOWN_MS = 24 * 60 * 60 * 1000;
export const MAX_PUSH_SUBSCRIPTIONS = 5;
/** Max nudges one person can receive across all groups per rolling 24h. */
export const NUDGE_RECIPIENT_DAILY_CAP = 5;
/** Max nudges from one sender to one recipient across all groups per rolling 24h. */
export const NUDGE_PAIR_DAILY_CAP = 1;
export const NUDGE_PAIR_LIMIT_MESSAGE =
  'You already sent this person a reminder in the last 24 hours. Try again tomorrow.';
export const NUDGE_RECIPIENT_LIMIT_MESSAGE =
  'This person has already received several reminders today. Try again tomorrow.';

export interface SimplifiedDebtPaise {
  fromPersonId: string;
  toPersonId: string;
  amountPaise: number;
}

/**
 * Computes simplified net debts in integer paise for a group using the same greedy matching
 * algorithm as `getSettlements`.
 */
export async function computeGroupSimplifiedDebts(
  groupId: string,
  session?: mongoose.ClientSession
): Promise<SimplifiedDebtPaise[]> {
  const query = Balance.find({ group: groupId }).select('person amount amountPaise');
  if (session) query.session(session);
  const rawBalances = await query.lean();

  const debtors: { personId: string; paise: number }[] = [];
  const creditors: { personId: string; paise: number }[] = [];

  for (const b of rawBalances) {
    const paise = readPaise(b);
    if (paise < 0) {
      debtors.push({ personId: b.person.toString(), paise: -paise });
    } else if (paise > 0) {
      creditors.push({ personId: b.person.toString(), paise });
    }
  }

  const edges: SimplifiedDebtPaise[] = [];
  while (debtors.length > 0 && creditors.length > 0) {
    let maxDebtorIdx = 0;
    for (let i = 1; i < debtors.length; i++) {
      if (debtors[i].paise > debtors[maxDebtorIdx].paise) maxDebtorIdx = i;
    }
    let maxCreditorIdx = 0;
    for (let i = 1; i < creditors.length; i++) {
      if (creditors[i].paise > creditors[maxCreditorIdx].paise) maxCreditorIdx = i;
    }

    const debtor = debtors[maxDebtorIdx];
    const creditor = creditors[maxCreditorIdx];
    const transferPaise = Math.min(debtor.paise, creditor.paise);

    if (transferPaise > 0) {
      edges.push({
        fromPersonId: debtor.personId,
        toPersonId: creditor.personId,
        amountPaise: transferPaise,
      });
    }

    debtor.paise -= transferPaise;
    creditor.paise -= transferPaise;
    if (debtor.paise === 0) debtors.splice(maxDebtorIdx, 1);
    if (creditor.paise === 0) creditors.splice(maxCreditorIdx, 1);
  }

  return edges;
}

export async function createNudge(
  groupId: string,
  fromPersonId: string,
  toPersonId: string,
  message?: string,
  actor?: QueryInvalidationActor
) {
  if (toPersonId === fromPersonId) {
    throw new BadRequestError('You cannot nudge yourself.');
  }

  const trimmedMessage = typeof message === 'string' ? message.trim() : '';

  // 1. Validate membership, debt and the durable (DB) rate limits in one consistent read.
  const owedPaise = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session).lean();
    if (!group) {
      throw new NotFoundError('Group not found.');
    }
    if (group.archivedAt) {
      throw new BadRequestError('This group is archived.');
    }

    const isRecipientMember = group.members.some((m) => m.toString() === toPersonId);
    if (!isRecipientMember) {
      throw new BadRequestError('Recipient is not a member of this group.');
    }

    const simplified = await computeGroupSimplifiedDebts(groupId, session);
    const matchingDebt = simplified.find(
      (edge) => edge.fromPersonId === toPersonId && edge.toPersonId === fromPersonId
    );
    const owed = matchingDebt?.amountPaise ?? 0;

    if (owed < NUDGE_MIN_PAISE) {
      throw new BadRequestError('Recipient does not owe you at least ₹1.00 in this group.');
    }

    const cooldownCutoff = new Date(Date.now() - NUDGE_COOLDOWN_MS);
    // Sender -> recipient cooldown applies across ALL groups (not per group).
    const recentPairNudge = await Nudge.exists({
      from: fromPersonId,
      to: toPersonId,
      createdAt: { $gt: cooldownCutoff },
    }).session(session);
    if (recentPairNudge) {
      throw new TooManyRequestsError(NUDGE_PAIR_LIMIT_MESSAGE);
    }

    const recipientCount = await Nudge.countDocuments({
      to: toPersonId,
      createdAt: { $gt: cooldownCutoff },
    }).session(session);
    if (recipientCount >= NUDGE_RECIPIENT_DAILY_CAP) {
      throw new TooManyRequestsError(NUDGE_RECIPIENT_LIMIT_MESSAGE);
    }

    return owed;
  });

  // 2. Atomic reservation (Redis INCR / in-memory counter) closes the read-then-insert race:
  //    concurrent requests both pass the DB check above, but only the first wins the counter.
  //    The pair slot is reserved first so a rejected spammer never burns the recipient's quota.
  const coordination = getCoordinationAdapter();
  const pairCount = await coordination.incrementWindow(
    `nudge:pair:${fromPersonId}:${toPersonId}`,
    NUDGE_COOLDOWN_MS
  );
  if (pairCount > NUDGE_PAIR_DAILY_CAP) {
    throw new TooManyRequestsError(NUDGE_PAIR_LIMIT_MESSAGE);
  }
  const recipientReserved = await coordination.incrementWindow(
    `nudge:to:${toPersonId}`,
    NUDGE_COOLDOWN_MS
  );
  if (recipientReserved > NUDGE_RECIPIENT_DAILY_CAP) {
    throw new TooManyRequestsError(NUDGE_RECIPIENT_LIMIT_MESSAGE);
  }

  // 3. Single-document insert (no transaction needed).
  const createdNudge = await Nudge.create({
    group: groupId,
    from: fromPersonId,
    to: toPersonId,
    amount: fromPaise(owedPaise),
    amountPaise: owedPaise,
    ...(trimmedMessage ? { message: trimmedMessage } : {}),
    readAt: null,
  });

  notifyTrustedQueryInvalidation(
    [toPersonId],
    [['user', toPersonId, 'nudges']],
    actor
  );

  void sendPushToPerson(toPersonId, buildNudgePushPayload(groupId)).catch((err) => {
    nudgeLogger.warn('nudge.push_dispatch_failed', {
      groupId,
      toPersonId,
      error: serializeError(err),
    });
  });

  nudgeLogger.info('nudge.created', {
    groupId,
    fromPersonId,
    toPersonId,
    nudgeId: createdNudge._id?.toString(),
    amountPaise: createdNudge.amountPaise,
  });

  return createdNudge;
}

export async function listMyNudges(personId: string) {
  const nudges = await Nudge.find({ to: personId })
    .sort({ createdAt: -1, _id: -1 })
    .limit(30)
    .populate('from', 'name')
    .populate('group', 'name')
    .lean();

  return { nudges };
}

export async function markNudgeRead(
  personId: string,
  nudgeId: string,
  actor?: QueryInvalidationActor
) {
  const updated = await Nudge.findOneAndUpdate(
    { _id: nudgeId, to: personId },
    { $set: { readAt: new Date() } },
    { returnDocument: 'after' }
  )
    .populate('from', 'name')
    .populate('group', 'name')
    .lean();

  if (!updated) {
    throw new NotFoundError('Nudge not found.');
  }

  notifyTrustedQueryInvalidation(
    [personId],
    [['user', personId, 'nudges']],
    actor
  );

  nudgeLogger.info('nudge.marked_read', {
    personId,
    nudgeId,
  });

  return updated;
}

export async function subscribePush(
  personId: string,
  input: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
    deviceLabel?: string;
  },
  kid?: string,
  actor?: QueryInvalidationActor
) {
  const person = await Person.findById(personId)
    .select('+pushSubscriptions')
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const existing = Array.isArray(person.pushSubscriptions)
    ? person.pushSubscriptions
    : [];
  const filtered = existing.filter((s) => s.endpoint !== input.endpoint);
  filtered.push({
    endpoint: input.endpoint,
    keys: {
      p256dh: input.keys.p256dh,
      auth: input.keys.auth,
    },
    kid: kid ?? null,
    ...(input.deviceLabel ? { deviceLabel: input.deviceLabel.slice(0, 80) } : {}),
    createdAt: new Date(),
  });
  const nextSubs = filtered.slice(-MAX_PUSH_SUBSCRIPTIONS);

  await Person.updateOne(
    { _id: personId },
    { $set: { pushSubscriptions: nextSubs } }
  );

  notifyTrustedQueryInvalidation(
    [personId],
    [['account', 'push']],
    actor
  );

  nudgeLogger.info('web_push.subscribed', {
    personId,
    kid: kid ?? null,
    count: nextSubs.length,
  });

  return { subscribed: true, count: nextSubs.length };
}

export async function unsubscribePush(
  personId: string,
  endpoint: string,
  actor?: QueryInvalidationActor
) {
  await Person.updateOne(
    { _id: personId },
    { $pull: { pushSubscriptions: { endpoint } } }
  );

  notifyTrustedQueryInvalidation(
    [personId],
    [['account', 'push']],
    actor
  );

  nudgeLogger.info('web_push.unsubscribed', {
    personId,
  });

  return { unsubscribed: true };
}
