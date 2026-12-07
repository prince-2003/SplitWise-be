/**
 * Shared account-level constants. Keep every producer/consumer of these values
 * importing from here so they can never drift apart (e.g. a deletion writer and
 * a deletion check using different email suffixes).
 */

/** Email domain written onto anonymized (GDPR-deleted) Person records. */
export const DELETED_EMAIL_DOMAIN = "deleted.splitr.local";

/** Builds the anonymized email for a deleted person. */
export const buildDeletedEmail = (personId: string): string =>
  `deleted_${personId}@${DELETED_EMAIL_DOMAIN}`;

/** True when an email belongs to an anonymized (deleted) account. */
export const isDeletedAccountEmail = (email: string | null | undefined): boolean =>
  typeof email === "string" &&
  email.trim().toLowerCase().endsWith(`@${DELETED_EMAIL_DOMAIN}`);
