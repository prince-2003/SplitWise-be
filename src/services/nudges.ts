import mongoose from 'mongoose';
import { computeSimplifiedDebts } from '@/services/ledger/settlements';
import { findDeletedPersonIds } from '@/services/ledger/shared';
import { Group } from '@/models/group';
import { NOTICE_KINDS, NoticeKind, Nudge } from '@/models/nudge';
import { Person } from '@/models/user';
import { getCoordinationAdapter } from '@/utils/coordination';
import { runInTransaction } from '@/utils/db';
import {
  BadRequestError,
  NotFoundError,
  TooManyRequestsError,
} from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { fromPaise } from '@/utils/money';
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

export type { SimplifiedDebtPaise } from '@/services/ledger/kitty';

/** Simplified net debts in integer paise: the same computation as `getSettlements`. */
export async function computeGroupSimplifiedDebts(
  groupId: string,
  session?: mongoose.ClientSession
) {
  return (await computeSimplifiedDebts(groupId, session)).edges;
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
    if ((await findDeletedPersonIds([toPersonId], session)).size > 0) {
      throw new BadRequestError('This person deleted their account.');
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
      kind: null, // notices don't count as reminders
      from: fromPersonId,
      to: toPersonId,
      createdAt: { $gt: cooldownCutoff },
    }).session(session);
    if (recentPairNudge) {
      throw new TooManyRequestsError(NUDGE_PAIR_LIMIT_MESSAGE);
    }

    const recipientCount = await Nudge.countDocuments({
      kind: null,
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
  const list = (kind: null | { $in: readonly NoticeKind[] }) =>
    Nudge.find({ to: personId, kind })
      .sort({ createdAt: -1, _id: -1 })
      .limit(30)
      .populate('from', 'name')
      .populate('group', 'name')
      .lean();

  // Separate lists: older clients render everything in `nudges` as a payment reminder.
  const [nudges, notices] = await Promise.all([list(null), list({ $in: NOTICE_KINDS })]);
  return { nudges, notices };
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
