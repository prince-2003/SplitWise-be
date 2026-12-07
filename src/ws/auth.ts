import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { getCoordinationAdapter } from "@/utils/coordination";
import { sha256Hex, verifyEcdsaSignature } from "@/utils/crypto";
import { extractKidInfo, findMatchingKeyEntry } from "@/utils/deviceKeys";
import { logger } from "@/utils/logger";
import { AuthedSocket, sendJson } from "./rooms";
import { TIMESTAMP_WINDOW_MS, WS_SERVER_EVENTS } from "@contract/index";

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
}): Promise<{
  personId: string;
  groupId?: string;
  kid: string;
  legacyKid?: string;
  trustedForAccount: boolean;
  revokedRequestId?: string;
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
  let balances: any[] = [];
  let nonceKey: string;
  let matchedPersonKeyEntry: any = undefined;

  if (hasGroupScope) {
    if (!isHexObjectId(groupId)) {
      return null;
    }
    // Registered device ECDSA key + Group.members membership is authoritative; do NOT reject remaining members over a rotated invite groupSecret
    const group = await Group.findById(groupId).lean();
    if (
      !group ||
      !Array.isArray(group.members) ||
      !group.members.some((m: any) => m.toString() === personId)
    ) {
      return null;
    }
    const balance = await Balance.findOne({ group: groupId, person: personId }).lean();
    if (balance) balances = [balance];
    nonceKey = `${groupId}:${personId}:${nonce}`;
  } else {
    nonceKey = `account:${personId}:${nonce}`;
    const person = await Person.findById(personId).select("publicKeys").lean();
    const personEntries = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
    matchedPersonKeyEntry = findMatchingKeyEntry(personEntries, canonical, signature);

    if (!matchedPersonKeyEntry) {
      const groups = await Group.find({ members: personId }).select("_id").lean();
      const groupIds = groups.map((g: any) => g._id);
      balances =
        groupIds.length > 0
          ? await Balance.find({ person: personId, group: { $in: groupIds } }).lean()
          : [];
    }
  }

  let matchedBalance: any = undefined;
  let matchedEntry: any = matchedPersonKeyEntry;
  if (!matchedEntry) {
    for (const b of balances) {
      const rawEntries = Array.isArray(b?.publicKeys) ? b.publicKeys : [];
      const candidateEntries = hasGroupScope
        ? rawEntries
        : rawEntries.filter((e: any) => e && e.trustedForAccount !== false);
      const found = findMatchingKeyEntry(candidateEntries, canonical, signature);
      if (found) {
        matchedBalance = b;
        matchedEntry = found;
        break;
      }
    }
  }

  if (!matchedEntry) {
    // Check if this is a previously revoked device reconnecting to receive its revocation notice
    const pendingRevocations = await DeviceAuthRequest.find({
      person: personId,
      kind: "revocation",
      status: "pending",
      expiresAt: { $gt: new Date() },
    }).lean();
    const matchedRev = pendingRevocations.find(
      (r) => r.publicKeyJwk && verifyEcdsaSignature(r.publicKeyJwk, canonical, signature)
    );
    if (!matchedRev) return null;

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
      revokedRequestId: (matchedRev._id as any).toString(),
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
    personId: matchedBalance?.person?.toString() || personId.toString(),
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
