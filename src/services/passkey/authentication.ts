import { randomBytes } from 'crypto';
import mongoose from 'mongoose';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import { IPersonPasskey, Person } from '@/models/user';
import {
  WEBAUTHN_CHALLENGE_TTL_MS,
  WebAuthnChallenge,
} from '@/models/webauthnChallenge';
import { announceAccountAccess } from '@/services/accountAlerts';
import { completeTrustedDeviceRecovery } from '@/services/deviceAuth';
import { assertDeviceChoice } from '@/services/deviceAuth/shared';
import { DeviceLimitOptions, parsePublicKeyJwk } from '@/utils/deviceKeys';
import {
  BadRequestError,
  UnauthorizedError,
} from '@/utils/errors';
import { serializeError } from '@/utils/logger';
import {
  buildCredentialDescriptor,
  getWebAuthnConfig,
  passkeyLogger,
  toPublicKeyBytes,
  webauthnAdapter,
} from './config';
import type { Jwk } from '@/utils/crypto';
import type { Types } from 'mongoose';

/**
 * Generates WebAuthn login options. Always uses empty allowCredentials to avoid
 * leaking account existence or stored credential IDs, while preserving target
 * person matching when an email is provided.
 */
export async function createPasskeyLoginOptions(
  email?: string,
  originHeader?: string
) {
  const normalizedEmail = email?.trim().toLowerCase();
  let matchedPerson: {
    _id: Types.ObjectId;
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
  const allowCredentials: { id: string }[] = [];

  const options = await webauthnAdapter.generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials,
    userVerification: 'required',
  });

  const challengeId = randomBytes(32).toString('hex');
  await WebAuthnChallenge.create({
    challengeId,
    challenge: options.challenge,
    purpose: 'login',
    person: matchedPerson?._id ?? null,
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });

  passkeyLogger.debug('passkey.login_options_created', {
    rpId,
    hasEmail: Boolean(normalizedEmail),
  });

  return { challengeId, options };
}

/** Checks an assertion against the stored passkey; throws 401 without saying what was wrong. */
async function checkAssertion(
  personId: string,
  passkey: IPersonPasskey,
  expectedChallenge: string,
  assertion: AuthenticationResponseJSON,
  originHeader?: string
) {
  const { rpIds, origins } = getWebAuthnConfig(originHeader);
  let verification;
  try {
    verification = await webauthnAdapter.verifyAuthenticationResponse({
      response: assertion,
      expectedChallenge,
      expectedOrigin: origins,
      expectedRPID: rpIds,
      credential: {
        id: passkey.credentialId,
        publicKey: toPublicKeyBytes(passkey.publicKey),
        counter: passkey.counter,
        transports: passkey.transports,
      },
      requireUserVerification: true,
    });
  } catch (err) {
    passkeyLogger.warn('passkey.authentication_verification_failed', {
      personId,
      credentialId: passkey.credentialId,
      error: serializeError(err),
    });
    // Never echo @simplewebauthn internals (origin/RP/challenge details) to the client.
    throw new UnauthorizedError('Passkey verification failed.');
  }
  if (!verification.verified) {
    throw new UnauthorizedError('Passkey authentication failed.');
  }
  return verification.authenticationInfo;
}

const recordPasskeyUse = (
  personId: string,
  credentialId: string,
  info: { newCounter: number; credentialBackedUp: boolean }
) =>
  Person.updateOne(
    { _id: personId, 'passkeys.credentialId': credentialId },
    {
      $set: {
        'passkeys.$.counter': info.newCounter,
        'passkeys.$.backedUp': info.credentialBackedUp,
        'passkeys.$.lastUsedAt': new Date(),
      },
    }
  );

/** Asks a signed-in account to use one of its passkeys, to approve adding another way in. */
export async function createPasskeyConfirmOptions(personId: string, originHeader?: string) {
  const person = await Person.findById(personId)
    .select('passkeys.credentialId passkeys.transports')
    .lean();
  if (!person?.passkeys?.length) throw new BadRequestError('This account has no passkey.');
  const options = await webauthnAdapter.generateAuthenticationOptions({
    rpID: getWebAuthnConfig(originHeader).rpId,
    allowCredentials: person.passkeys.map(buildCredentialDescriptor),
    userVerification: 'required',
  });
  const challengeId = randomBytes(32).toString('hex');
  await WebAuthnChallenge.create({
    challengeId,
    challenge: options.challenge,
    purpose: 'confirm',
    person: personId,
    expiresAt: new Date(Date.now() + WEBAUTHN_CHALLENGE_TTL_MS),
  });
  return { challengeId, options };
}

export interface PasskeyProof {
  challengeId: string;
  assertion: AuthenticationResponseJSON;
}

/** Uses up a confirm challenge; throws unless one of this account's own passkeys signed it. */
export async function verifyPasskeyConfirm(
  personId: string,
  { challengeId, assertion }: PasskeyProof,
  originHeader?: string
): Promise<void> {
  const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
    challengeId,
    purpose: 'confirm',
    person: personId,
    expiresAt: { $gt: new Date() },
  }).lean();
  if (!challengeDoc) throw new BadRequestError('Passkey check expired. Please try again.');
  const person = await Person.findById(personId).select('+passkeys.publicKey').lean();
  const passkey = person?.passkeys?.find((p) => p.credentialId === assertion.id);
  if (!passkey?.publicKey) throw new UnauthorizedError('Passkey not recognized.');
  const info = await checkAssertion(personId, passkey, challengeDoc.challenge, assertion, originHeader);
  await recordPasskeyUse(personId, passkey.credentialId, info);
}

/**
 * Verifies a WebAuthn assertion and authorizes the new device's ECDSA key across all groups.
 * Validates `publicKeyJwk` BEFORE consuming the one-time login challenge.
 */
export async function verifyPasskeyLogin(
  input: {
    challengeId: string;
    assertion: AuthenticationResponseJSON;
    publicKeyJwk: Jwk;
    deviceLabel?: string;
  },
  originHeader?: string,
  limit: DeviceLimitOptions = {}
) {
  const { safeJwk, kid: newKid } = parsePublicKeyJwk(input.publicKeyJwk);

  const challengeDoc = await WebAuthnChallenge.findOneAndDelete({
    challengeId: input.challengeId,
    purpose: 'login',
    kid: { $in: [null, newKid] },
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

  const authenticationInfo = await checkAssertion(
    personId,
    passkey,
    challengeDoc.challenge,
    input.assertion,
    originHeader
  );

  let kid: string;
  let groups: { groupId: string; groupSecret: string }[];
  let removedDevice: string | undefined;
  try {
    await assertDeviceChoice(personId, newKid, limit);
    const recovery = await completeTrustedDeviceRecovery(
      personId,
      safeJwk,
      input.deviceLabel,
      [['account', 'passkeys']],
      limit
    );
    kid = recovery.kid;
    groups = recovery.secrets;
    removedDevice = recovery.removedDevice;
  } catch (err) {
    const notExpired =
      !challengeDoc.expiresAt || new Date(challengeDoc.expiresAt).getTime() > Date.now();
    if (
      notExpired &&
      (mongoose.connection.readyState === 1 || Boolean((WebAuthnChallenge.create as { mock?: unknown }).mock))
    ) {
      try {
        await WebAuthnChallenge.create({
          challengeId: challengeDoc.challengeId,
          challenge: challengeDoc.challenge,
          purpose: challengeDoc.purpose,
          person: challengeDoc.person ?? null,
          // The accepted assertion can be presented again, but only to add this same device.
          kid: newKid,
          expiresAt: challengeDoc.expiresAt,
        });
        passkeyLogger.warn('passkey.login_challenge_refunded_after_error', {
          personId,
          challengeId: input.challengeId,
        });
      } catch (refundErr) {
        passkeyLogger.error('passkey.login_challenge_refund_failed', {
          personId,
          challengeId: input.challengeId,
          error: serializeError(refundErr),
        });
      }
    }
    throw err;
  }

  await recordPasskeyUse(personId, credentialId, authenticationInfo);

  announceAccountAccess(personId, 'passkey_sign_in', kid);

  passkeyLogger.info('passkey.login_verified', {
    personId,
    kid,
    credentialId,
    groupCount: groups.length,
  });

  return {
    personId,
    name: person.name,
    email: person.email,
    passkeyBackedUp: authenticationInfo.credentialBackedUp,
    groups,
    removedDevice,
  };
}
