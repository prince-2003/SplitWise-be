import { randomBytes } from 'crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { IPersonPasskey, Person } from '@/models/user';
import {
  WEBAUTHN_CHALLENGE_TTL_MS,
  WebAuthnChallenge,
} from '@/models/webauthnChallenge';
import {
  authorizeKeyAcrossAllGroups,
  clearPendingApprovalsForPerson,
} from '@/services/deviceAuth';
import { parsePublicKeyJwk } from '@/utils/deviceKeys';
import { getAllowedOrigins } from '@/utils/env';
import {
  BadRequestError,
  ConflictError,
  NotFoundError,
  UnauthorizedError,
} from '@/utils/errors';
import {
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from '@/ws/deviceAuthWs';

export const MAX_PASSKEYS = 10;

export const webauthnAdapter = {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
};

export interface PasskeySummary {
  credentialId: string;
  label: string;
  backedUp: boolean;
  deviceType: string;
  createdAt: Date;
  lastUsedAt: Date;
}

export function toPublicKeyBytes(rawPk: unknown): Uint8Array {
  if (rawPk instanceof Uint8Array) {
    return new Uint8Array(rawPk);
  }
  if (rawPk && typeof rawPk === 'object' && 'buffer' in rawPk) {
    const bin = rawPk as { buffer: unknown; position?: number };
    if (bin.buffer instanceof Uint8Array) {
      const end =
        typeof bin.position === 'number' && bin.position >= 0
          ? bin.position
          : bin.buffer.length;
      return new Uint8Array(bin.buffer.subarray(0, end));
    }
  }
  return new Uint8Array(0);
}

export function getWebAuthnConfig(originHeader?: string) {
  const rpName = process.env.WEBAUTHN_RP_NAME?.trim() || 'Splitr';
  const rawOrigins = (process.env.WEBAUTHN_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  const corsOrigins = getAllowedOrigins();
  const origins =
    rawOrigins.length > 0
      ? rawOrigins
      : corsOrigins.length > 0
        ? corsOrigins
        : ['http://localhost:5173'];

  const rawRpIds = (process.env.WEBAUTHN_RP_ID || '')
    .split(',')
    .map((id) => id.trim().toLowerCase())
    .filter(Boolean);
  const derivedRpIds = Array.from(
    new Set(
      origins
        .map((origin) => {
          try {
            return new URL(origin).hostname.toLowerCase();
          } catch {
            return '';
          }
        })
        .filter(Boolean)
    )
  );
  const rpIds =
    rawRpIds.length > 0
      ? rawRpIds
      : derivedRpIds.length > 0
        ? derivedRpIds
        : ['localhost'];

  let rpId = rpIds[0];
  if (originHeader) {
    try {
      const hostname = new URL(originHeader.trim()).hostname.toLowerCase();
      if (hostname && rpIds.includes(hostname)) {
        rpId = hostname;
      }
    } catch {
      // Ignore malformed origin header and fall back to rpIds[0]
    }
  }

  return { rpName, rpId, rpIds, origins };
}

function sanitizePasskeySummary(
  passkey: Pick<
    IPersonPasskey,
    'credentialId' | 'label' | 'backedUp' | 'deviceType' | 'createdAt' | 'lastUsedAt'
  >
): PasskeySummary {
  return {
    credentialId: passkey.credentialId,
    label: passkey.label,
    backedUp: Boolean(passkey.backedUp),
    deviceType: passkey.deviceType || 'singleDevice',
    createdAt: passkey.createdAt,
    lastUsedAt: passkey.lastUsedAt,
  };
}

function buildCredentialDescriptor(passkey: {
  credentialId: string;
  transports?: string[];
}) {
  return {
    id: passkey.credentialId,
    ...(Array.isArray(passkey.transports) && passkey.transports.length > 0
      ? { transports: passkey.transports }
      : {}),
  };
}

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
      residentKey: 'preferred',
      userVerification: 'preferred',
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
      requireUserVerification: false,
    });
  } catch (err: any) {
    throw new BadRequestError(err?.message || 'Passkey registration verification failed.');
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

  let updated: any = null;
  try {
    updated = await Person.findOneAndUpdate(
      {
        _id: personId,
        [`passkeys.${MAX_PASSKEYS - 1}`]: { $exists: false },
        'passkeys.credentialId': { $ne: credential.id },
      },
      { $push: { passkeys: newPasskey } },
      { new: true }
    )
      .select('_id')
      .lean();
  } catch (err: any) {
    if (err?.code === 11000) {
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
    { new: true }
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

  return { removed: true, credentialId: trimmedId };
}

/**
 * Generates WebAuthn login options. Uses empty allowCredentials when email is omitted
 * or unmatched to avoid leaking account existence, while preserving stored transports
 * (including "hybrid") for matched accounts with passkeys.
 */
export async function createPasskeyLoginOptions(
  email?: string,
  originHeader?: string
) {
  const normalizedEmail = email?.trim().toLowerCase();
  let matchedPerson: {
    _id: any;
    passkeys?: { credentialId: string; transports?: string[] }[];
  } | null = null;

  if (normalizedEmail) {
    const candidate = await Person.findOne({ email: normalizedEmail })
      .select('passkeys.credentialId passkeys.transports')
      .lean();
    if (
      candidate &&
      Array.isArray(candidate.passkeys) &&
      candidate.passkeys.length > 0
    ) {
      matchedPerson = candidate;
    }
  }

  const { rpId } = getWebAuthnConfig(originHeader);
  const allowCredentials = matchedPerson?.passkeys
    ? matchedPerson.passkeys.map(buildCredentialDescriptor)
    : [];

  const options = await webauthnAdapter.generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials,
    userVerification: 'preferred',
  });

  const challengeId = randomBytes(32).toString('hex');
  await WebAuthnChallenge.create({
    challengeId,
    challenge: options.challenge,
    purpose: 'login',
    person: matchedPerson?._id ?? null,
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });

  return { challengeId, options };
}

/**
 * Verifies a WebAuthn assertion and authorizes the new device's ECDSA key across all groups.
 * Validates `publicKeyJwk` BEFORE consuming the one-time login challenge.
 */
export async function verifyPasskeyLogin(
  input: {
    challengeId: string;
    assertion: AuthenticationResponseJSON;
    publicKeyJwk: Record<string, any>;
    deviceLabel?: string;
  },
  originHeader?: string
) {
  const { safeJwk } = parsePublicKeyJwk(input.publicKeyJwk);

  const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
    challengeId: input.challengeId,
    purpose: 'login',
    expiresAt: { $gt: new Date() },
  }).lean();

  if (!challengeDoc) {
    throw new BadRequestError('Passkey login challenge expired or invalid.');
  }

  const credentialId = input.assertion?.id;
  if (!credentialId) {
    throw new UnauthorizedError('Passkey assertion is missing credential id.');
  }

  const person = await Person.findOne({ 'passkeys.credentialId': credentialId })
    .select(
      'email name passkeys.credentialId passkeys.counter passkeys.transports passkeys.backedUp passkeys.deviceType passkeys.label passkeys.createdAt passkeys.lastUsedAt +passkeys.publicKey'
    )
    .lean();

  if (!person) {
    throw new UnauthorizedError('Passkey not recognized.');
  }

  const personId = person._id.toString();
  if (challengeDoc.person && personId !== challengeDoc.person.toString()) {
    throw new UnauthorizedError('Passkey does not match the requested account.');
  }

  const passkey = Array.isArray(person.passkeys)
    ? person.passkeys.find((p) => p.credentialId === credentialId)
    : undefined;
  if (!passkey || !passkey.publicKey) {
    throw new UnauthorizedError('Passkey not recognized.');
  }

  const { rpIds, origins } = getWebAuthnConfig(originHeader);
  let verification;
  try {
    verification = await webauthnAdapter.verifyAuthenticationResponse({
      response: input.assertion,
      expectedChallenge: challengeDoc.challenge,
      expectedOrigin: origins,
      expectedRPID: rpIds,
      credential: {
        id: passkey.credentialId,
        publicKey: toPublicKeyBytes(passkey.publicKey),
        counter: passkey.counter,
        transports: passkey.transports,
      },
      requireUserVerification: false,
    });
  } catch (err: any) {
    throw new UnauthorizedError(err?.message || 'Passkey authentication failed.');
  }

  if (!verification.verified) {
    throw new UnauthorizedError('Passkey authentication failed.');
  }

  await Person.updateOne(
    { _id: person._id, 'passkeys.credentialId': passkey.credentialId },
    {
      $set: {
        'passkeys.$.counter': verification.authenticationInfo.newCounter,
        'passkeys.$.backedUp': verification.authenticationInfo.credentialBackedUp,
        'passkeys.$.lastUsedAt': new Date(),
      },
    }
  );

  const { kid, secrets: groups } = await authorizeKeyAcrossAllGroups(
    personId,
    safeJwk,
    input.deviceLabel
  );

  await clearPendingApprovalsForPerson(personId, { personId, kid });

  notifyTrustedQueryInvalidation(
    [personId],
    [
      ['account', 'devices'],
      ['account', 'passkeys'],
    ],
    { personId, kid }
  );

  return {
    personId,
    name: person.name,
    email: person.email,
    passkeyBackedUp: verification.authenticationInfo.credentialBackedUp,
    groups,
  };
}
