import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { getCoordinationAdapter } from "@/utils/coordination";
import { hashIp, sha256Hex } from "@/utils/crypto";
import {
  DeviceKeyVerifier,
  extractKidInfo,
  isValidKeyId,
  loadTrustedBalanceKeyEntries,
} from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import { recordSignatureFailure, signatureBlockRemainingMs } from "@/utils/signatureFailureLimiter";
import { AuthedSocket, sendJson } from "./rooms";
import { TIMESTAMP_WINDOW_MS, WS_SERVER_EVENTS } from "@contract/index";
import type { KeyEntry } from "@/utils/deviceKeys";

const WS_NONCE_TTL_MS = 10 * 60 * 1000;
const WS_TIMESTAMP_WINDOW_MS = TIMESTAMP_WINDOW_MS;

const wsAuthLogger = logger.child({ component: "ws" });

export const isHexObjectId = (val: unknown): val is string =>
  typeof val === "string" && /^[a-fA-F0-9]{24}$/.test(val);

export async function consumeWsNonce(key: string): Promise<boolean> {
  return getCoordinationAdapter().consumeNonce(`ws:${key}`, WS_NONCE_TTL_MS);
}

export async function verifyWsDeviceAuth(msg: {
  personId?: unknown;
  groupId?: unknown;
  groupSecret?: unknown;
  nonce?: unknown;
  timestamp?: unknown;
  signature?: unknown;
  /** Canonical kid of the signing key (lookup hint only; optional for legacy clients). */
  kid?: unknown;
}, clientIp?: string): Promise<{
  personId: string;
  groupId?: string;
  kid: string;
  legacyKid?: string;
  trustedForAccount: boolean;
  revokedRequestId?: string;
  revokedReason?: string;
} | null> {
  const { personId, groupId, nonce, timestamp, signature } = msg;
  if (
    !isHexObjectId(personId) ||
    typeof nonce !== "string" ||
    !nonce ||
    typeof signature !== "string" ||
    !signature
  ) {
    return null;
  }

  // Failed-signature limiter keyed by person + IP (shared with HTTP): reject before any lookup/verification.
  if (signatureBlockRemainingMs(personId, clientIp) > 0) {
    wsAuthLogger.warn("ws.auth_device.rate_limited", { personId });
    return null;
  }

  // Per-IP cap on auth attempts (any outcome): bounds DB lookups and signature checks per source.
  if ((await getCoordinationAdapter().incrementWindow(`ws-auth:${hashIp(clientIp)}`, 60_000)) > 30) {
    wsAuthLogger.warn("ws.auth_device.ip_rate_limited", { ip: hashIp(clientIp) });
    return null;
  }

  // TODO: make kid mandatory once old cached PWA clients have expired.
  let kid: string | undefined;
  if (msg.kid !== undefined && msg.kid !== null) {
    if (!isValidKeyId(msg.kid)) return null;
    kid = msg.kid;
  }

  const tsStr = timestamp !== undefined && timestamp !== null ? String(timestamp) : "";
  if (!/^\d{10,16}$/.test(tsStr)) {
    return null;
  }
  const tsNum = Number(tsStr);
  if (!Number.isFinite(tsNum) || Math.abs(Date.now() - tsNum) > WS_TIMESTAMP_WINDOW_MS) {
    return null;
  }

  const hasGroupScope = groupId !== undefined;
  const canonical = `WS:/ws:${tsStr}:${nonce}:${sha256Hex(Buffer.from(""))}`;
  const verifier = new DeviceKeyVerifier(canonical, signature, kid);
  let groupBalanceEntries: KeyEntry[] = [];
  let nonceKey: string;
  let matchedPersonKeyEntry: KeyEntry | undefined = undefined;
  let matchedBalanceEntry: KeyEntry | undefined = undefined;

  if (hasGroupScope) {
    if (!isHexObjectId(groupId)) {
      return null;
    }
    // Registered device ECDSA key + Group.members membership is authoritative; do NOT reject remaining members over a rotated invite groupSecret
    const group = await Group.findById(groupId).lean();
    if (
      !group ||
      !Array.isArray(group.members) ||
      !group.members.some((m) => m.toString() === personId)
    ) {
      return null;
    }
    const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
    if (balance && Array.isArray(balance.publicKeys)) groupBalanceEntries = balance.publicKeys;
    nonceKey = `${groupId}:${personId}:${nonce}`;
  } else {
    nonceKey = `account:${personId}:${nonce}`;
    const person = await Person.findById(personId).select("publicKeys").lean();
    const personEntries = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
    matchedPersonKeyEntry = verifier.find(personEntries);

    // With a kid, a key already verified (and failed) above can't succeed from a Balance either.
    if (!matchedPersonKeyEntry && !(kid && verifier.hasTriedKeys)) {
      matchedBalanceEntry = verifier.find(await loadTrustedBalanceKeyEntries(personId, kid));
    }
  }

  let matchedEntry = matchedPersonKeyEntry ?? matchedBalanceEntry;
  if (!matchedEntry && hasGroupScope) {
    matchedEntry = verifier.find(groupBalanceEntries);
  }

  if (!matchedEntry) {
    // Check if this is a previously revoked device reconnecting to receive its revocation notice.
    // The verifier only considers revocations matching the kid (or, for legacy clients without a
    // kid, a bounded number of them) and never re-verifies a key it already tried.
    const pendingRevocations = await DeviceAuthRequest.find({
      person: personId,
      kind: "revocation",
      status: "pending",
      expiresAt: { $gt: new Date() },
    }).lean();
    const matchedRevEntry = verifier.find(
      pendingRevocations
        .filter((r) => r.publicKeyJwk)
        .map((r) => ({ jwk: r.publicKeyJwk, kid: r.kid, rev: r }))
    );
    const matchedRev = matchedRevEntry?.rev;
    if (!matchedRev) {
      recordSignatureFailure(personId, clientIp);
      return null;
    }

    if (!(await consumeWsNonce(nonceKey))) {
      wsAuthLogger.warn("ws.auth_device.nonce_replay", {
        personId: personId.toString(),
        kid: matchedRev.kid || "",
      });
      return null;
    }
    return {
      personId: personId.toString(),
      ...(hasGroupScope ? { groupId: String(groupId) } : {}),
      kid: matchedRev.kid || "",
      trustedForAccount: false,
      revokedRequestId: matchedRev._id.toString(),
      revokedReason: matchedRev.reason,
    };
  }

  if (!(await consumeWsNonce(nonceKey))) {
    wsAuthLogger.warn("ws.auth_device.nonce_replay", {
      personId: personId.toString(),
      ...(hasGroupScope ? { groupId: String(groupId) } : {}),
    });
    return null;
  }

  const { canonicalKid, legacyKid } = extractKidInfo(matchedEntry);

  return {
    personId: personId.toString(),
    ...(hasGroupScope ? { groupId: String(groupId) } : {}),
    kid: canonicalKid || "",
    legacyKid,
    trustedForAccount: matchedPersonKeyEntry ? true : matchedEntry?.trustedForAccount !== false,
  };
}

export async function replayPendingApprovalsToSocket(
  personId: string,
  ws: AuthedSocket
): Promise<void> {
  const pending = await DeviceAuthRequest.find({
    person: personId,
    kind: "approval",
    status: "pending",
    expiresAt: { $gt: new Date() },
  })
    .sort({ createdAt: -1 })
    // Never send the 6-digit code to trusted devices: the approver must read it from the new
    // device's screen and type it into POST /users/device-auth/:requestId/respond.
    .select("deviceLabel createdAt expiresAt")
    .lean();

  sendJson(ws, {
    type: WS_SERVER_EVENTS.DEVICE_AUTH_PENDING,
    requests: pending,
    replay: true,
  });
}
