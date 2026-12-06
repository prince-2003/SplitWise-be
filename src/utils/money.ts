import { BadRequestError } from '@/utils/errors';

export interface MoneyFields {
  amountPaise?: number | null;
  amount?: number | null;
  sharePaise?: number | null;
  share?: number | null;
}

/**
 * Converts a rupee amount (float with up to 2 decimal places) to integer paise.
 * Throws BadRequestError if the input is non-finite or exceeds safe integer bounds.
 */
export function toPaise(rupees: number): number {
  if (typeof rupees !== 'number' || !Number.isFinite(rupees)) {
    throw new BadRequestError('Invalid monetary amount.');
  }
  const paise = Math.round(rupees * 100);
  if (!Number.isSafeInteger(paise)) {
    throw new BadRequestError('Monetary amount exceeds safe integer range.');
  }
  return paise === 0 ? 0 : paise;
}

/**
 * Converts integer paise back to a rupee number for HTTP responses and legacy field dual-writes.
 */
export function fromPaise(paise: number): number {
  const truncated = Math.trunc(paise);
  const rupees = truncated / 100;
  return rupees === 0 ? 0 : rupees;
}

/**
 * Reads the canonical integer paise value from a Balance, Expense, Split, or Settlement doc,
 * preferring `amountPaise` / `sharePaise` and falling back to legacy `amount` / `share`.
 */
export function readPaise(doc: MoneyFields | null | undefined): number {
  if (!doc) return 0;
  if (typeof doc.amountPaise === 'number' && Number.isInteger(doc.amountPaise)) {
    return doc.amountPaise === 0 ? 0 : doc.amountPaise;
  }
  if (typeof doc.sharePaise === 'number' && Number.isInteger(doc.sharePaise)) {
    return doc.sharePaise === 0 ? 0 : doc.sharePaise;
  }
  return toPaise(doc.amount ?? doc.share ?? 0);
}
