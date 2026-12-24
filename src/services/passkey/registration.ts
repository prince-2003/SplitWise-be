import { randomBytes } from 'crypto';
import type { RegistrationResponseJSON } from '@simplewebauthn/server';
import { IPersonPasskey, Person } from '@/models/user';
import { announceAccountAccess } from '@/services/accountAlerts';
import {
  WEBAUTHN_CHALLENGE_TTL_MS,
  WebAuthnChallenge,
} from '@/models/webauthnChallenge';
import {
  BadRequestError,
  ConflictError,
  NotFoundError,
} from '@/utils/errors';
import { serializeError } from '@/utils/logger';
import {
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';
import {
  buildCredentialDescriptor,
  getWebAuthnConfig,
  MAX_PASSKEYS,
  passkeyLogger,
  sanitizePasskeySummary,
  webauthnAdapter,
} from './config';

/** Lists registered passkey summaries (excluding raw publicKey bytes) for an account. */
export async function listPasskeys(personId: string) {
  const person = await Person.findById(personId)
    .select(
      'passkeys.credentialId passkeys.label passkeys.backedUp passkeys.deviceType passkeys.createdAt passkeys.lastUsedAt'
    )
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const passkeys = Array.isArray(person.passkeys)
    ? person.passkeys.map(sanitizePasskeySummary)
    : [];

  return {
    count: passkeys.length,
    max: MAX_PASSKEYS,
    passkeys,
  };
}

/** Generates WebAuthn registration options and persists a 5-minute single-use challenge. */
export async function createPasskeyRegistrationOptions(
  personId: string,
  originHeader?: string
) {
  const person = await Person.findById(personId)
    .select('email name passkeys.credentialId passkeys.transports')
    .lean();
  if (!person) {
    throw new NotFoundError('Account not found.');
  }

  const existingPasskeys = Array.isArray(person.passkeys) ? person.passkeys : [];
  if (existingPasskeys.length >= MAX_PASSKEYS) {
    throw new BadRequestError(
      `Maximum of ${MAX_PASSKEYS} passkeys reached. Remove an existing passkey first.`
    );
  }

  const { rpName, rpId } = getWebAuthnConfig(originHeader);
  const options = await webauthnAdapter.generateRegistrationOptions({
    rpName,
    rpID: rpId,
    userName: person.email,
    userDisplayName: person.name,
    userID: Buffer.from(personId, 'utf8'),
    attestationType: 'none',
    excludeCredentials: existingPasskeys.map(buildCredentialDescriptor),
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'required',
    },
  });

  const challengeId = randomBytes(32).toString('hex');
  await WebAuthnChallenge.create({
    challengeId,
    challenge: options.challenge,
    purpose: 'register',
    person: personId,
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });

  passkeyLogger.info('passkey.registration_options_created', { personId, rpId });

  return { challengeId, options };
}

/** Atomically consumes a registration challenge, verifies attestation, and stores up to 10 passkeys. */
export async function verifyPasskeyRegistration(
  personId: string,
  input: {
    challengeId: string;
    response: RegistrationResponseJSON;
    label?: string;
  },
  originHeader?: string,
  actor?: QueryInvalidationActor
) {
  const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
    challengeId: input.challengeId,
    purpose: 'register',
    person: personId,
    expiresAt: { $gt: new Date() },
  }).lean();

  if (!challengeDoc) {
    throw new BadRequestError('Passkey registration challenge expired or invalid.');
  }

  const { rpIds, origins } = getWebAuthnConfig(originHeader);
  let verification;
  try {
    verification = await webauthnAdapter.verifyRegistrationResponse({
      response: input.response,
      expectedChallenge: challengeDoc.challenge,
      expectedOrigin: origins,
      expectedRPID: rpIds,
      requireUserVerification: true,
    });
  } catch (err) {
    passkeyLogger.warn('passkey.registration_verification_failed', {
      personId,
      error: serializeError(err),
    });
    // Never echo @simplewebauthn internals (origin/RP/challenge details) to the client.
    throw new BadRequestError('Passkey verification failed.');
  }

  if (!verification.verified || !verification.registrationInfo) {
    throw new BadRequestError('Passkey registration could not be verified.');
  }

  const { credential, credentialBackedUp, credentialDeviceType } =
    verification.registrationInfo;
  const transports =
    (Array.isArray(credential.transports) && credential.transports.length > 0
      ? credential.transports
      : input.response.response?.transports) || [];

  const now = new Date();
  const label = (input.label?.trim() || 'Passkey').slice(0, 60);
  const newPasskey: IPersonPasskey = {
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey),
    counter: credential.counter,
    transports: [...transports],
    backedUp: Boolean(credentialBackedUp),
    deviceType: credentialDeviceType,
    label,
    createdAt: now,
    lastUsedAt: now,
  };

  let updated: { _id: unknown } | null = null;
  try {
    updated = await Person.findOneAndUpdate(
      {
        _id: personId,
        [`passkeys.${MAX_PASSKEYS - 1}`]: { $exists: false },
        'passkeys.credentialId': { $ne: credential.id },
      },
      { $push: { passkeys: newPasskey } },
      { returnDocument: 'after' }
    )
      .select('_id')
      .lean();
  } catch (err) {
    if ((err as { code?: number } | null)?.code === 11000) {
      throw new ConflictError('This passkey is already registered.');
    }
    throw err;
  }

  if (!updated) {
    const existing = await Person.findById(personId)
      .select('passkeys.credentialId')
      .lean();
    if (!existing) {
      throw new NotFoundError('Account not found.');
    }
    const existingList = Array.isArray(existing.passkeys) ? existing.passkeys : [];
    if (existingList.some((p) => p.credentialId === credential.id)) {
      throw new ConflictError('This passkey is already registered.');
    }
    if (existingList.length >= MAX_PASSKEYS) {
      throw new BadRequestError(
        `Maximum of ${MAX_PASSKEYS} passkeys reached. Remove an existing passkey first.`
      );
    }
    throw new ConflictError('Passkey could not be registered.');
  }

  notifyTrustedQueryInvalidation(
    [personId],
    [['account', 'passkeys']],
    actor
  );

  announceAccountAccess(personId, 'passkey_added', actor?.kid);

  passkeyLogger.info('passkey.registered', {
    personId,
    credentialId: credential.id,
    backedUp: Boolean(credentialBackedUp),
  });

  return {
    verified: true,
    passkey: sanitizePasskeySummary(newPasskey),
  };
}

/** Removes a registered passkey by credentialId from an account. */
export async function removePasskey(
  personId: string,
  credentialId: string,
  actor?: QueryInvalidationActor
) {
  const trimmedId = credentialId.trim();
  if (!trimmedId) {
    throw new BadRequestError('Passkey credentialId is required.');
  }

  const updated = await Person.findOneAndUpdate(
    { _id: personId, 'passkeys.credentialId': trimmedId },
    { $pull: { passkeys: { credentialId: trimmedId } } },
    { returnDocument: 'after' }
  )
    .select('_id')
    .lean();

  if (!updated) {
    throw new NotFoundError('Passkey not found.');
  }

  notifyTrustedQueryInvalidation(
    [personId],
    [['account', 'passkeys']],
    actor
  );

  passkeyLogger.info('passkey.removed', {
    personId,
    credentialId: trimmedId,
  });

  return { removed: true, credentialId: trimmedId };
}
