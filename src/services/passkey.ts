import {
  getWebAuthnConfig,
  MAX_PASSKEYS,
  type PasskeySummary,
  toPublicKeyBytes,
  webauthnAdapter,
} from './passkey/config';
import {
  createPasskeyRegistrationOptions,
  listPasskeys,
  removePasskey,
  verifyPasskeyRegistration,
} from './passkey/registration';
import {
  createPasskeyConfirmOptions,
  createPasskeyLoginOptions,
  type PasskeyProof,
  verifyPasskeyConfirm,
  verifyPasskeyLogin,
} from './passkey/authentication';

export {
  MAX_PASSKEYS,
  webauthnAdapter,
  toPublicKeyBytes,
  getWebAuthnConfig,
  listPasskeys,
  createPasskeyRegistrationOptions,
  verifyPasskeyRegistration,
  removePasskey,
  createPasskeyConfirmOptions,
  createPasskeyLoginOptions,
  verifyPasskeyConfirm,
  verifyPasskeyLogin,
};

export type { PasskeyProof, PasskeySummary };
