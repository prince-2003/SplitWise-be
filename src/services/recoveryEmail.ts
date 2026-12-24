import { Person } from '@/models/user';
import { completeTrustedDeviceRecovery } from '@/services/deviceAuth/approvals';
import { assertDeviceChoice } from '@/services/deviceAuth/shared';
import {
  consumeEmailProof,
  EMAIL_CODE_ERRORS,
  EMAIL_CODE_SENT,
  hashEmailForVerification,
  invalidProofError,
  isEmailProofValid,
  issueEmailCode,
  logHash,
  normalizeEmail,
  rateLimited,
  requestEmailCode,
  verifyEmailCode,
} from '@/services/emailVerification';
import { isDeletedAccountEmail } from '@/utils/accountConstants';
import { getCoordinationAdapter } from '@/utils/coordination';
import { DeviceLimitOptions, parsePublicKeyJwk } from '@/utils/deviceKeys';
import { emailDelivery, NoticeEmail } from '@/utils/email';
import { runInTransaction } from '@/utils/db';
import { BadRequestError, ConflictError, ForbiddenError, NotFoundError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { sendRecoverySignInPush } from '@/utils/webPush';
import {
  notifyRecoverySignIn,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';
import type { ClientSession, Types } from 'mongoose';
import type { Jwk } from '@/utils/crypto';

const recoveryLogger = logger.child({ component: 'recoveryEmail' });

export const RECOVERY_EMAIL_SAME = 'RECOVERY_EMAIL_SAME';
const DAY_MS = 24 * 60 * 60 * 1000;
/** Recovery codes per day for one account and typed inbox. With 5 tries per code it also caps guessing at 50 a day, from any number of IPs. */
export const MAX_RECOVERY_REQUESTS_PER_DAY = 10;
/** Confirmation codes one address can be sent per hour, over all accounts. */
const MAX_ADD_CODES_PER_ADDRESS = 5;

/** The inbox behind an address: case, `+suffix` and (for Gmail) dots do not make a new one. */
export const mailboxOf = (email: string): string => {
  const [local, domain] = normalizeEmail(email).split('@');
  const base = local.split('+')[0];
  return domain === 'gmail.com' || domain === 'googlemail.com'
    ? `${base.replace(/\./g, '')}@gmail.com`
    : `${base}@${domain}`;
};

/** "rohi@gmail.com" -> "r•••i@gmail.com"; the only form in which the API returns a recovery email. */
export function maskRecoveryEmail(email: string): string;
export function maskRecoveryEmail(email: string | null | undefined): string | null;
export function maskRecoveryEmail(email: string | null | undefined): string | null {
  if (!email) return null;
  const [local, domain] = email.split('@');
  const first = local.length > 1 ? local[0] : '';
  const last = local.length > 2 ? local.at(-1) : '';
  return `${first}•••${last}@${domain}`;
}

/** Ties a code to one account AND one address. An address has no spaces, so this is unambiguous. */
const recoverySubject = (accountEmail: string, address: string) =>
  `${normalizeEmail(accountEmail)} ${address}`;

/** Fire-and-forget: a notice that cannot be sent never undoes or delays what it is about. */
export function sendNotice(to: string, notice: NoticeEmail): void {
  void emailDelivery
    .sendNoticeEmail({ to, notice, emailHashPrefix: logHash(hashEmailForVerification(to)) })
    .catch((error) =>
      recoveryLogger.warn('recovery_email.notice_failed', {
        kind: notice.kind,
        error: serializeError(error),
      })
    );
}

const loadPerson = async (personId: string) => {
  const person = await Person.findById(personId)
    .select('email emailVerifiedAt recoveryEmailAddedAt recoveryEmail')
    .lean();
  if (!person || isDeletedAccountEmail(person.email)) throw new NotFoundError('Account not found.');
  return person;
};

export const getRecoveryEmail = async (personId: string) => {
  const person = await loadPerson(personId);
  return {
    maskedEmail: maskRecoveryEmail(person.recoveryEmail),
    addedAt: person.recoveryEmailAddedAt ?? null,
  };
};

const assertUsable = (
  person: { email: string; recoveryEmail?: string | null },
  address: string
): void => {
  if (mailboxOf(address) === mailboxOf(person.email)) {
    throw new BadRequestError('Use a different inbox from the one you sign in with.', {
      code: RECOVERY_EMAIL_SAME,
    });
  }
  if (person.recoveryEmail && mailboxOf(address) === mailboxOf(person.recoveryEmail)) {
    throw new BadRequestError("That's already your recovery email.", { code: RECOVERY_EMAIL_SAME });
  }
  if (isDeletedAccountEmail(address)) throw new BadRequestError('Valid email is required.');
};

export const ACCOUNT_CHANGE_NEEDS_CODE = 'ACCOUNT_CHANGE_NEEDS_CODE';
export const RECOVERY_EMAIL_TOO_NEW = 'RECOVERY_EMAIL_TOO_NEW';
/** Adding the first recovery email needs no code, so a new one must not be able to approve changes at once. */
const RECOVERY_APPROVES_AFTER_MS = 7 * DAY_MS;

export type ChangeAction = 'change_recovery' | 'delete_account' | 'add_passkey' | 'new_backup_codes';
interface ChangeCode {
  action: ChangeAction;
  inbox: 'main' | 'recovery';
}
interface AccountInboxes {
  email: string;
  emailVerifiedAt?: Date | null;
  recoveryEmail?: string | null;
  recoveryEmailAddedAt?: Date | null;
}

const recoveryApprovesFrom = (person: AccountInboxes) =>
  new Date((person.recoveryEmailAddedAt?.getTime() ?? 0) + RECOVERY_APPROVES_AFTER_MS);

const changeInbox = (person: AccountInboxes, inbox: ChangeCode['inbox']): string => {
  if (inbox === 'main') return person.email;
  if (!person.recoveryEmail) throw new BadRequestError('This account has no recovery email.');
  const from = recoveryApprovesFrom(person);
  if (from.getTime() > Date.now()) {
    const date = from.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', timeZone: 'UTC' });
    throw new ForbiddenError(
      `This recovery email is new and can only confirm changes from ${date}. Use your main email until then.`,
      { code: RECOVERY_EMAIL_TOO_NEW }
    );
  }
  return person.recoveryEmail;
};

/** Emails a code to one of the account's own inboxes; it approves exactly one `action`. */
export const requestChangeCode = async (personId: string, { action, inbox }: ChangeCode, ip?: string) => {
  const person = await loadPerson(personId);
  const address = changeInbox(person, inbox);
  return requestEmailCode({
    email: address,
    purpose: action,
    ip,
    subject: recoverySubject(person.email, address),
    account: maskRecoveryEmail(person.email),
  });
};

export const verifyChangeCode = async (
  personId: string,
  { action, inbox, code }: ChangeCode & { code: string },
  ip?: string
) => {
  const person = await loadPerson(personId);
  return verifyEmailCode({
    email: recoverySubject(person.email, changeInbox(person, inbox)),
    purpose: action,
    code,
    ip,
  });
};

/**
 * A signed-in device is not enough to change the recovery email, add another way in or delete the
 * account: a code from the main inbox or the current recovery inbox is needed too. Checks the proof without using it up
 * and returns what does so, for the transaction that makes the change.
 */
export const approveChange = async (
  person: AccountInboxes,
  action: ChangeAction,
  emailProofToken: string | undefined
): Promise<(session: ClientSession) => Promise<void>> => {
  // Nobody ever confirmed an inbox of this account (it may be a typo), so a code could lock the owner out.
  if (!person.emailVerifiedAt && !person.recoveryEmail) return async () => undefined;
  if (!emailProofToken) {
    // Older apps show this message as it is; newer ones ask for the code. Not a 409: older apps read
    // any 409 on deletion as unsettled balances.
    throw new ForbiddenError(
      'This now needs a code sent to your email. Reload Splitr to update it, then try again.',
      { code: ACCOUNT_CHANGE_NEEDS_CODE }
    );
  }
  const inboxes = [person.email];
  if (person.recoveryEmail && recoveryApprovesFrom(person).getTime() <= Date.now()) {
    inboxes.push(person.recoveryEmail);
  }
  for (const address of inboxes) {
    const subject = recoverySubject(person.email, address);
    if (await isEmailProofValid(emailProofToken, subject, action)) {
      return (session) => consumeEmailProof(emailProofToken, subject, action, session);
    }
  }
  throw invalidProofError();
};

/** Uses up the approval and stores the change, only while the address it was given for is still current. */
const replaceRecoveryEmail = (
  person: { _id: Types.ObjectId; email: string; recoveryEmail?: string | null },
  next: { recoveryEmail: string | null; recoveryEmailAddedAt: Date | null },
  useProof?: (session: ClientSession) => Promise<void>
) =>
  runInTransaction(async (session) => {
    await useProof?.(session);
    const changed = await Person.findOneAndUpdate(
      { _id: person._id, email: person.email, recoveryEmail: person.recoveryEmail ?? null },
      { $set: next },
      { session }
    )
      .select('_id')
      .lean();
    if (!changed) {
      throw new ConflictError('Your recovery email was changed on another device. Please try again.');
    }
  });

/** Sends a code to the address the signed-in account wants to use as its recovery email. */
export const requestRecoveryEmailChange = async (
  personId: string,
  email: string,
  ip?: string,
  emailProofToken?: string
) => {
  const person = await loadPerson(personId);
  if (person.recoveryEmail) await approveChange(person, 'change_recovery', emailProofToken);
  const address = normalizeEmail(email);
  assertUsable(person, address);
  const sends = await getCoordinationAdapter().incrementWindow(
    `recovery-add-to:${hashEmailForVerification(mailboxOf(address))}`,
    DAY_MS / 24
  );
  if (sends > MAX_ADD_CODES_PER_ADDRESS) {
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many codes were requested for this email. Please wait a while and try again.',
      DAY_MS / 24
    );
  }
  return requestEmailCode({
    email: address,
    purpose: 'recovery_add',
    ip,
    subject: recoverySubject(person.email, address),
    account: maskRecoveryEmail(person.email),
  });
};

/** Stores the address once its code is entered, replacing any earlier one, and tells everyone concerned. */
export const confirmRecoveryEmail = async (
  personId: string,
  { email, code, emailProofToken }: { email: string; code: string; emailProofToken?: string },
  actor?: QueryInvalidationActor,
  ip?: string
) => {
  const person = await loadPerson(personId);
  const old = person.recoveryEmail ?? null;
  const useProof = old ? await approveChange(person, 'change_recovery', emailProofToken) : undefined;
  const address = normalizeEmail(email);
  assertUsable(person, address);
  await verifyEmailCode({
    email: recoverySubject(person.email, address),
    purpose: 'recovery_add',
    code,
    ip,
  });

  const addedAt = new Date();
  await replaceRecoveryEmail(person, { recoveryEmail: address, recoveryEmailAddedAt: addedAt }, useProof);

  const account = maskRecoveryEmail(person.email);
  const recovery = maskRecoveryEmail(address);
  sendNotice(address, { kind: 'recovery_added', to: 'recovery', account, recovery });
  if (old) {
    const changed = { kind: 'recovery_changed', account, recovery: maskRecoveryEmail(old), newRecovery: recovery } as const;
    sendNotice(old, { ...changed, to: 'recovery' });
    sendNotice(person.email, { ...changed, to: 'main' });
  } else {
    sendNotice(person.email, { kind: 'recovery_added', to: 'main', account, recovery });
  }
  notifyTrustedQueryInvalidation([personId], [['account', 'recoveryEmail']], actor);
  recoveryLogger.info('recovery_email.set', { personId, replaced: Boolean(old) });
  return { maskedEmail: recovery, addedAt };
};

export const removeRecoveryEmail = async (
  personId: string,
  emailProofToken?: string,
  actor?: QueryInvalidationActor
) => {
  const before = await loadPerson(personId);
  if (before.recoveryEmail) {
    const useProof = await approveChange(before, 'change_recovery', emailProofToken);
    await replaceRecoveryEmail(before, { recoveryEmail: null, recoveryEmailAddedAt: null }, useProof);
    const removed = {
      kind: 'recovery_removed',
      account: maskRecoveryEmail(before.email),
      recovery: maskRecoveryEmail(before.recoveryEmail),
    } as const;
    sendNotice(before.recoveryEmail, { ...removed, to: 'recovery' });
    sendNotice(before.email, { ...removed, to: 'main' });
    notifyTrustedQueryInvalidation([personId], [['account', 'recoveryEmail']], actor);
    recoveryLogger.info('recovery_email.removed', { personId });
  }
  return { maskedEmail: null, addedAt: null };
};

interface RecoveryAttempt {
  /** Main email: only names the account. Nothing is sent to it and nothing proves it. */
  email: string;
  recoveryEmail: string;
}

const signInSubject = ({ email, recoveryEmail }: RecoveryAttempt) =>
  recoverySubject(email, mailboxOf(recoveryEmail));

/** The account for `email` when `typed` is the inbox of its recovery email. */
const findByRecoveryEmail = async (email: string, typed: string) => {
  const person = await Person.findOne({ email: normalizeEmail(email) })
    .select('name email recoveryEmail')
    .lean();
  return person?.recoveryEmail && mailboxOf(person.recoveryEmail) === mailboxOf(typed)
    ? { ...person, recoveryEmail: person.recoveryEmail }
    : null;
};

/**
 * Sends a sign-in code to the recovery email if `recoveryEmail` is it. A code is issued for ANY typed
 * address and the account is only looked up after answering, so neither the body, the status, the
 * timing nor the later "wrong code" answers tell whether it matched or whether there is one at all.
 */
export const requestRecoverySignIn = async (attempt: RecoveryAttempt, ip?: string) => {
  const subject = signInSubject(attempt);
  // Not per account alone: anyone who knows the main email could then lock its owner out.
  const count = await getCoordinationAdapter().incrementWindow(
    `recovery-sign-in:${hashEmailForVerification(subject)}`,
    DAY_MS
  );
  if (count > MAX_RECOVERY_REQUESTS_PER_DAY) {
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many recovery attempts today. Please try again tomorrow.',
      DAY_MS
    );
  }
  const { code, emailHashPrefix } = await issueEmailCode({
    email: subject,
    purpose: 'recovery_sign_in',
    ip,
  });

  void (async () => {
    const person = await findByRecoveryEmail(attempt.email, attempt.recoveryEmail);
    if (!person) return;
    // To the stored address, never to the spelling that was typed.
    await emailDelivery.sendCodeEmail({
      to: person.recoveryEmail,
      code,
      purpose: 'recovery_sign_in',
      account: maskRecoveryEmail(person.email),
      emailHashPrefix,
    });
  })().catch((error) =>
    recoveryLogger.error('recovery_email.code_send_failed', { error: serializeError(error) })
  );
  return EMAIL_CODE_SENT;
};

export const verifyRecoverySignIn = async (
  attempt: RecoveryAttempt & { code: string },
  ip?: string
) => {
  const { emailProofToken, expiresInSeconds } = await verifyEmailCode({
    email: signInSubject(attempt),
    purpose: 'recovery_sign_in',
    code: attempt.code,
    ip,
  });
  return { recoveryProofToken: emailProofToken, expiresInSeconds };
};

/**
 * Adds a device with proof of the recovery inbox alone. The proof is used up in the transaction that adds the
 * device, so being asked which device to remove (409) costs nothing and success works only once.
 */
export const signInWithRecoveryEmail = async (
  input: RecoveryAttempt & { recoveryProofToken: string; publicKeyJwk: Jwk; deviceLabel?: string },
  limit: DeviceLimitOptions = {}
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);
  const subject = signInSubject(input);
  const person =
    (await isEmailProofValid(input.recoveryProofToken, subject, 'recovery_sign_in')) &&
    (await findByRecoveryEmail(input.email, input.recoveryEmail));
  if (!person) throw invalidProofError();

  const personId = String(person._id);
  await assertDeviceChoice(personId, kid, limit);
  const { secrets, removedDevice } = await completeTrustedDeviceRecovery(
    personId,
    safeJwk,
    input.deviceLabel,
    [],
    limit,
    async (session) => {
      // The address may have been changed or removed since it was read above.
      const current = await Person.findOne({ _id: personId, recoveryEmail: person.recoveryEmail })
        .select('_id')
        .session(session)
        .lean();
      if (!current) throw invalidProofError();
      await consumeEmailProof(input.recoveryProofToken, subject, 'recovery_sign_in', session);
    }
  );

  const account = maskRecoveryEmail(person.email);
  const recovery = maskRecoveryEmail(person.recoveryEmail);
  const notice = {
    kind: 'recovery_sign_in',
    account,
    recovery,
    deviceLabel: input.deviceLabel,
    removedDevice,
    at: new Date(),
  } as const;
  sendNotice(person.recoveryEmail, { ...notice, to: 'recovery' });
  sendNotice(person.email, { ...notice, to: 'main' });
  void sendRecoverySignInPush(personId, input.deviceLabel).catch((error) =>
    recoveryLogger.warn('recovery_email.push_failed', { personId, error: serializeError(error) })
  );
  notifyRecoverySignIn(personId, { kid, deviceLabel: input.deviceLabel });
  recoveryLogger.warn('recovery_email.signed_in', { personId, kid, groupCount: secrets.length });
  return { personId, name: person.name, email: person.email, groups: secrets, removedDevice };
};
