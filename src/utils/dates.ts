import { BadRequestError } from '@/utils/errors';

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_PREFIX_RE = /^\d{4}-\d{2}-\d{2}/;

/**
 * Parses a YYYY-MM-DD date string (stored as noon UTC to avoid TZ off-by-one shifts)
 * or an ISO date string / Date, ensuring it is a valid date and not > 2 days in the future.
 */
export function parseExpenseDate(value: string | Date): Date {
  let parsed: Date;

  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new BadRequestError('Valid date required.');
    }
    parsed = value;
  } else if (typeof value === 'string') {
    const trimmed = value.trim();
    const dateOnlyMatch = DATE_ONLY_RE.exec(trimmed);
    if (dateOnlyMatch) {
      const year = Number(dateOnlyMatch[1]);
      const month = Number(dateOnlyMatch[2]);
      const day = Number(dateOnlyMatch[3]);
      parsed = new Date(Date.UTC(year, month - 1, day, 12, 0, 0, 0));
      if (
        Number.isNaN(parsed.getTime()) ||
        parsed.getUTCFullYear() !== year ||
        parsed.getUTCMonth() !== month - 1 ||
        parsed.getUTCDate() !== day
      ) {
        throw new BadRequestError('Valid date required.');
      }
    } else if (DATE_PREFIX_RE.test(trimmed)) {
      parsed = new Date(trimmed);
      if (Number.isNaN(parsed.getTime())) {
        throw new BadRequestError('Valid date required.');
      }
    } else {
      throw new BadRequestError('Valid date required.');
    }
  } else {
    throw new BadRequestError('Valid date required.');
  }

  const now = new Date();
  const maxAllowedMs = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate() + 2,
    23,
    59,
    59,
    999
  );
  if (parsed.getTime() > maxAllowedMs) {
    throw new BadRequestError('Expense date cannot be more than 2 days in the future.');
  }

  return parsed;
}
