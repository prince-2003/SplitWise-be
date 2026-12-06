import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { IPersonPasskey } from '@/models/user';
import { getAllowedOrigins } from '@/utils/env';
import { logger, serializeError } from '@/utils/logger';

export const passkeyLogger = logger.child({ component: 'passkey' });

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
          } catch (err) {
            passkeyLogger.warn('passkey.config.invalid_origin_url', {
              origin,
              error: serializeError(err),
            });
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
    } catch (err) {
      passkeyLogger.debug('passkey.config.invalid_origin_header', {
        error: serializeError(err),
      });
    }
  }

  return { rpName, rpId, rpIds, origins };
}

export function sanitizePasskeySummary(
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

export function buildCredentialDescriptor(passkey: {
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
