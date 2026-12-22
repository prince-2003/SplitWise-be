import { EXPENSE_CATEGORIES } from '@/models/expenses';
import { Group } from '@/models/group';
import {
  IRecurringTemplate,
  RecurringTemplate,
  TEMPLATE_CADENCES,
  TEMPLATE_SPLIT_METHODS,
} from '@/models/recurringTemplate';
import { runInTransaction } from '@/utils/db';
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
} from '@/utils/errors';
import { fromPaise, toPaise } from '@/utils/money';
import { notifyQueryInvalidation, QueryInvalidationActor } from '@/ws/deviceAuthWs';
import { groupLogger } from './shared';

export interface CreateTemplateInput {
  title: string;
  amount: number;
  category?: (typeof EXPENSE_CATEGORIES)[number];
  notes?: string;
  splitMethod: (typeof TEMPLATE_SPLIT_METHODS)[number];
  split_details: { id: string; share: number }[];
  cadence: (typeof TEMPLATE_CADENCES)[number];
  dayOfMonth?: number;
  nextDueDate?: string | Date;
}

export async function listGroupTemplates(groupId: string) {
  const templates = await RecurringTemplate.find({ group: groupId })
    .sort({ nextDueDate: 1, _id: 1 })
    .lean();
  return { templates };
}

function computeInitialDueDate(
  cadence: (typeof TEMPLATE_CADENCES)[number],
  dayOfMonth: number,
  explicitDate?: string | Date
): Date {
  if (explicitDate !== undefined && explicitDate !== null && explicitDate !== '') {
    let parsed: Date;
    if (explicitDate instanceof Date) {
      parsed = explicitDate;
    } else if (/^\d{4}-\d{2}-\d{2}$/.test(explicitDate.trim())) {
      parsed = new Date(`${explicitDate.trim()}T12:00:00.000Z`);
    } else {
      parsed = new Date(explicitDate);
    }
    if (Number.isNaN(parsed.getTime())) {
      throw new BadRequestError('Invalid nextDueDate.');
    }
    return parsed;
  }

  const now = new Date();
  if (cadence === 'weekly') {
    return new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 7, 12, 0, 0, 0)
    );
  }
  const monthOffset = now.getUTCDate() <= dayOfMonth ? 0 : 1;
  return new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + monthOffset, dayOfMonth, 12, 0, 0, 0)
  );
}

export function computeAdvancedDueDate(
  currentDueDate: Date | string,
  cadence: (typeof TEMPLATE_CADENCES)[number],
  dayOfMonth: number
): Date {
  const base = new Date(currentDueDate);
  if (cadence === 'weekly') {
    return new Date(
      Date.UTC(
        base.getUTCFullYear(),
        base.getUTCMonth(),
        base.getUTCDate() + 7,
        base.getUTCHours(),
        base.getUTCMinutes(),
        base.getUTCSeconds()
      )
    );
  }
  const targetDay = Math.min(Math.max(Math.trunc(dayOfMonth || base.getUTCDate()), 1), 28);
  return new Date(
    Date.UTC(
      base.getUTCFullYear(),
      base.getUTCMonth() + 1,
      targetDay,
      base.getUTCHours(),
      base.getUTCMinutes(),
      base.getUTCSeconds()
    )
  );
}

export async function createGroupTemplate(
  groupId: string,
  createdByPersonId: string,
  input: CreateTemplateInput,
  actor?: QueryInvalidationActor
): Promise<IRecurringTemplate> {
  const amountPaise = toPaise(input.amount);
  const dayOfMonth = Math.min(Math.max(Math.trunc(input.dayOfMonth ?? 1), 1), 28);
  const nextDueDate = computeInitialDueDate(input.cadence, dayOfMonth, input.nextDueDate);

  let normalizedSplits: { id: string; share: number; sharePaise?: number }[];
  if (input.splitMethod === 'exact') {
    normalizedSplits = input.split_details.map((s) => {
      const sharePaise = toPaise(s.share);
      return { id: s.id, share: fromPaise(sharePaise), sharePaise };
    });
    const total = normalizedSplits.reduce((sum, s) => sum + (s.sharePaise ?? 0), 0);
    if (total !== amountPaise) {
      throw new BadRequestError('The sum of exact splits must equal the template amount.');
    }
  } else if (input.splitMethod === 'equal') {
    const tentativePaise = input.split_details.map((s) => toPaise(s.share));
    const totalPaise = tentativePaise.reduce((sum, v) => sum + v, 0);
    if (totalPaise === amountPaise) {
      normalizedSplits = input.split_details.map((s, idx) => ({
        id: s.id,
        share: fromPaise(tentativePaise[idx]),
        sharePaise: tentativePaise[idx],
      }));
    } else {
      normalizedSplits = input.split_details.map((s) => ({
        id: s.id,
        share: s.share,
      }));
    }
  } else if (input.splitMethod === 'percentage') {
    const totalPct = input.split_details.reduce((sum, s) => sum + s.share, 0);
    if (Math.abs(totalPct - 100) > 0.05) {
      throw new BadRequestError('Percentage splits must sum to 100.');
    }
    normalizedSplits = input.split_details.map((s) => ({
      id: s.id,
      share: s.share,
    }));
  } else {
    const totalShares = input.split_details.reduce((sum, s) => sum + s.share, 0);
    if (totalShares <= 0) {
      throw new BadRequestError('Share weights must sum to more than zero.');
    }
    normalizedSplits = input.split_details.map((s) => ({
      id: s.id,
      share: s.share,
    }));
  }

  const trimmedNotes = typeof input.notes === 'string' ? input.notes.trim() : '';

  const { created, memberIds } = await runInTransaction(async (session) => {
    const group = await Group.findById(groupId).session(session).lean();
    if (!group) {
      throw new NotFoundError('Group not found.');
    }
    if (group.archivedAt) {
      throw new BadRequestError('This group is archived.');
    }

    const memberIdsSet = new Set(group.members.map((m) => m.toString()));
    for (const split of normalizedSplits) {
      if (!memberIdsSet.has(split.id.toString())) {
        throw new BadRequestError(`Person with ID ${split.id} is not a member of this group.`);
      }
    }

    const [doc] = await RecurringTemplate.create(
      [
        {
          group: groupId,
          createdBy: createdByPersonId,
          title: input.title.trim(),
          amount: fromPaise(amountPaise),
          amountPaise,
          category: input.category ?? 'other',
          ...(trimmedNotes ? { notes: trimmedNotes } : {}),
          splitMethod: input.splitMethod,
          split_details: normalizedSplits,
          cadence: input.cadence,
          dayOfMonth,
          nextDueDate,
          paused: false,
        },
      ],
      { session }
    );

    return { created: doc, memberIds: Array.from(memberIdsSet) };
  });

  notifyQueryInvalidation(memberIds, [['group', groupId, 'templates']], actor);

  groupLogger.info('group.template_created', {
    groupId,
    templateId: created._id?.toString(),
    createdBy: createdByPersonId,
    cadence: input.cadence,
  });

  return created;
}

export async function updateGroupTemplate(
  groupId: string,
  templateId: string,
  personId: string,
  input: { action: 'advance' | 'pause' | 'resume' },
  actor?: QueryInvalidationActor
): Promise<IRecurringTemplate> {
  const { updated, memberIds } = await runInTransaction(async (session) => {
    // Sequential: parallel ops on one transaction session fail on Atlas.
    const group = await Group.findById(groupId).session(session).lean();
    const template = await RecurringTemplate.findOne({ _id: templateId, group: groupId }).session(session);
    if (!group) {
      throw new NotFoundError('Group not found.');
    }
    if (group.archivedAt) {
      throw new BadRequestError('This group is archived.');
    }
    if (!template) {
      throw new NotFoundError('Recurring template not found.');
    }

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const isCreatorOrOwner =
      template.createdBy.toString() === personId || effectiveOwner === personId;

    if ((input.action === 'pause' || input.action === 'resume') && !isCreatorOrOwner) {
      throw new ForbiddenError(
        'Only the template creator or group owner can pause or resume this template.'
      );
    }

    if (input.action === 'pause') {
      template.paused = true;
    } else if (input.action === 'resume') {
      template.paused = false;
    } else if (input.action === 'advance') {
      template.nextDueDate = computeAdvancedDueDate(
        template.nextDueDate,
        template.cadence,
        template.dayOfMonth
      );
    }

    await template.save({ session });

    return {
      updated: template,
      memberIds: group.members.map((m) => m.toString()),
    };
  });

  notifyQueryInvalidation(memberIds, [['group', groupId, 'templates']], actor);

  groupLogger.info('group.template_updated', {
    groupId,
    templateId,
    action: input.action,
    personId,
  });

  return updated;
}

export async function deleteGroupTemplate(
  groupId: string,
  templateId: string,
  personId: string,
  actor?: QueryInvalidationActor
): Promise<void> {
  const memberIds = await runInTransaction(async (session) => {
    // Sequential: parallel ops on one transaction session fail on Atlas.
    const group = await Group.findById(groupId).session(session).lean();
    const template = await RecurringTemplate.findOne({ _id: templateId, group: groupId })
      .session(session)
      .lean();
    if (!group) {
      throw new NotFoundError('Group not found.');
    }
    if (group.archivedAt) {
      throw new BadRequestError('This group is archived.');
    }
    if (!template) {
      throw new NotFoundError('Recurring template not found.');
    }

    const effectiveOwner = group.owner?.toString() || group.members[0]?.toString();
    const isCreatorOrOwner =
      template.createdBy.toString() === personId || effectiveOwner === personId;
    if (!isCreatorOrOwner) {
      throw new ForbiddenError(
        'Only the template creator or group owner can delete this template.'
      );
    }

    await RecurringTemplate.deleteOne({ _id: templateId, group: groupId }, { session });
    return group.members.map((m) => m.toString());
  });

  notifyQueryInvalidation(memberIds, [['group', groupId, 'templates']], actor);

  groupLogger.info('group.template_deleted', {
    groupId,
    templateId,
    personId,
  });
}
