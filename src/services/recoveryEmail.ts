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
import { BadRequestError, NotFoundError } from '@/utils/errors';
import { logger, serializeError } from '@/utils/logger';
import { sendRecoverySignInPush } from '@/utils/webPush';
import {
  notifyRecoverySignIn,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';
import type { Jwk } from '@/utils/crypto';

const recoveryLogger = logger.child({ component: 'recoveryEmail' });

export const RECOVERY_EMAIL_SAME = 'RECOVERY_EMAIL_SAME';
const DAY_MS = 24 * 60 * 60 * 1000;
/** Recovery codes one account can ask for per day, over all addresses typed. */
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
    .select('email recoveryEmailAddedAt recoveryEmail')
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

/** Sends a code to the address the signed-in account wants to use as its recovery email. */
export const requestRecoveryEmailChange = async (personId: string, email: string, ip?: string) => {
  const person = await loadPerson(personId);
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
  email: string,
  code: string,
  actor?: QueryInvalidationActor,
  ip?: string
) => {
  const person = await loadPerson(personId);
  const address = normalizeEmail(email);
  assertUsable(person, address);
  await verifyEmailCode({
    email: recoverySubject(person.email, address),
    purpose: 'recovery_add',
    code,
    ip,
  });

  const addedAt = new Date();
  // Returns the document as it was, so exactly the address that was replaced is told about it.
  const before = await Person.findOneAndUpdate(
    { _id: personId, email: person.email },
    { $set: { recoveryEmail: address, recoveryEmailAddedAt: addedAt } },
    { new: false }
  )
    .select('recoveryEmail')
    .lean();
  if (!before) throw new NotFoundError('Account not found.');

  const account = maskRecoveryEmail(person.email);
  const recovery = maskRecoveryEmail(address);
  const old = before.recoveryEmail;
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

export const removeRecoveryEmail = async (personId: string, actor?: QueryInvalidationActor) => {
  const before = await Person.findOneAndUpdate(
    { _id: personId, recoveryEmail: { $ne: null } },
    { $set: { recoveryEmail: null, recoveryEmailAddedAt: null } },
    { new: false }
  )
    .select('email recoveryEmail')
    .lean();
  if (before?.recoveryEmail) {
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
  email: string;
  /** Proof of the main inbox (purpose sign_in). Checked at every step, used up only by the sign-in. */
  emailProofToken: string;
  recoveryEmail: string;
}

const assertMainProof = async ({ email, emailProofToken }: RecoveryAttempt): Promise<void> => {
  if (!(await isEmailProofValid(emailProofToken, email, 'sign_in'))) throw invalidProofError();
};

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
  await assertMainProof(attempt);
  const count = await getCoordinationAdapter().incrementWindow(
    `recovery-sign-in:${hashEmailForVerification(attempt.email)}`,
    DAY_MS
  );
  if (count > MAX_RECOVERY_REQUESTS_PER_DAY) {
    throw rateLimited(
      EMAIL_CODE_ERRORS.RATE_LIMITED,
      'Too many recovery attempts for this account today. Please try again tomorrow.',
      DAY_MS
    );
  }
  const { code, emailHashPrefix } = await issueEmailCode({
    email: recoverySubject(attempt.email, mailboxOf(attempt.recoveryEmail)),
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
  await assertMainProof(attempt);
  const { emailProofToken, expiresInSeconds } = await verifyEmailCode({
    email: recoverySubject(attempt.email, mailboxOf(attempt.recoveryEmail)),
    purpose: 'recovery_sign_in',
    code: attempt.code,
    ip,
  });
  return { recoveryProofToken: emailProofToken, expiresInSeconds };
};

/**
 * Adds a device with proof of BOTH inboxes. The proofs are used up in the transaction that adds the
 * device, so being asked which device to remove (409) costs nothing and success works only once.
 */
export const signInWithRecoveryEmail = async (
  input: RecoveryAttempt & { recoveryProofToken: string; publicKeyJwk: Jwk; deviceLabel?: string },
  limit: DeviceLimitOptions = {}
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(input.publicKeyJwk);
  await assertMainProof(input);
  const subject = recoverySubject(input.email, mailboxOf(input.recoveryEmail));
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
      await consumeEmailProof(input.emailProofToken, input.email, 'sign_in', session);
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
