import { randomInt } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { computeKid, generateToken, sha256Hex } from "@/utils/crypto";
import {
  MAX_DEVICES,
  matchesKid,
  parsePublicKeyJwk,
  removePersonPublicKey,
  upsertPersonPublicKey,
} from "@/utils/deviceKeys";
import { BadRequestError, ForbiddenError, NotFoundError, TooManyRequestsError } from "@/utils/errors";
import { getCoordinationAdapter } from "@/utils/coordination";
import {
  notifyApprovalResolved,
  notifyDeviceRevoked,
  notifyNewApprovalRequest,
  notifyQueryInvalidation,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";

const TTL_MS = 5 * 60 * 1000;
const MAX_PENDING_APPROVALS = 5;
const OTP_RESEND_COOLDOWN_MS = 30 * 1000;
const OTP_EMAIL_WINDOW_MS = 15 * 60 * 1000;
const MAX_OTP_REQUESTS_PER_EMAIL = 10;

function emitAccountInvalidation(personId: string, actor?: QueryInvalidationActor) {
  notifyTrustedQueryInvalidation(
    [personId],
    [
      ["account", "approvals"],
      ["account", "devices"],
    ],
    actor
  );
  notifyQueryInvalidation([personId], [["user", personId, "groups"]], actor);
}

/**
 * Cancels any open 6-digit OTP approval requests for `personId` once the user
 * authenticates via another trusted recovery door (Account Link, Passkey, or
 * Backup Recovery Code) and broadcasts a WS invalidation to clear banners/modals.
 */
export async function clearPendingApprovalsForPerson(
  personId: string,
  actor?: QueryInvalidationActor
): Promise<string[]> {
  const isDbConnected = mongoose.connection.readyState === 1;
  const isFindMocked = Boolean((DeviceAuthRequest.find as any)?.mock);
  if (!isDbConnected && !isFindMocked) {
    return [];
  }

  const pendingDocs = await DeviceAuthRequest.find({
    person: personId,
    kind: "approval",
    status: "pending",
  })
    .select("_id")
    .lean();

  if (!Array.isArray(pendingDocs) || pendingDocs.length === 0) {
    return [];
  }

  const cancelledIds: string[] = [];
  for (const doc of pendingDocs) {
    const updated = await DeviceAuthRequest.findOneAndUpdate(
      { _id: (doc as any)._id, kind: "approval", status: "pending" },
      { $set: { status: "completed" } },
      { new: true }
    )
      .select("_id")
      .lean();
    if (updated) {
      const requestId = (updated as any)._id.toString();
      cancelledIds.push(requestId);
      notifyApprovalResolved(requestId, { status: "expired" });
    }
  }

  if (cancelledIds.length > 0) {
    notifyTrustedQueryInvalidation([personId], [["account", "approvals"]], actor);
  }

  return cancelledIds;
}

/**
 * Registers a device's ECDSA P-256 public key in `Person.publicKeys[]` and across all groups
 * the user belongs to, returning `{ groupId, groupSecret }[]` so the new device unlocks
 * account-wide access.
 */
export async function authorizeKeyAcrossAllGroups(
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{ kid: string; secrets: { groupId: string; groupSecret: string }[] }> {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Browser device").slice(0, 60);
  const now = new Date();

  await upsertPersonPublicKey(personId, {
    kid,
    jwk: safeJwk,
    label,
    addedAt: now.toISOString(),
  });

  const groups = await Group.find({ members: personId }).select("+groupSecret").lean();
  if (groups.length === 0) return { kid, secrets: [] };

  const groupIds = groups.map((g) => g._id);
  const existingBalances = await Balance.find({
    person: personId,
    group: { $in: groupIds },
  }).lean();
  const balanceByGroup = new Map<string, any>();
  for (const b of existingBalances) {
    balanceByGroup.set(b.group.toString(), b);
  }

  const evictedDevices = new Map<string, Record<string, any>>();
  const bulkOps: any[] = [];
  const secrets: { groupId: string; groupSecret: string }[] = [];

  for (const g of groups) {
    const gid = g._id.toString();
    const balanceDoc = balanceByGroup.get(gid);
    const keys: any[] = Array.isArray(balanceDoc?.publicKeys)
      ? [...balanceDoc.publicKeys]
      : [];

    const existingIdx = keys.findIndex((k: any) => k.kid === kid);
    if (existingIdx >= 0) {
      keys[existingIdx] = {
        ...keys[existingIdx],
        jwk: safeJwk,
        label,
        trustedForAccount: true,
      };
    } else {
      while (keys.length >= MAX_DEVICES) {
        const evicted = keys.shift();
        const evictedJwk = evicted?.jwk || evicted;
        if (evictedJwk?.x && evictedJwk?.y) {
          const evictedKid = evicted?.kid || computeKid(evictedJwk);
          if (evictedKid !== kid && !evictedDevices.has(evictedKid)) {
            evictedDevices.set(evictedKid, evictedJwk);
          }
        }
      }
      keys.push({ kid, jwk: safeJwk, label, trustedForAccount: true, addedAt: now });
    }

    if (balanceDoc) {
      bulkOps.push({
        updateOne: {
          filter: { _id: balanceDoc._id },
          update: { $set: { publicKeys: keys, claimToken: null } },
        },
      });
    } else {
      bulkOps.push({
        updateOne: {
          filter: { person: personId, group: g._id },
          update: {
            $set: { publicKeys: keys, claimToken: null },
            $setOnInsert: { amount: 0 },
          },
          upsert: true,
        },
      });
    }
    secrets.push({ groupId: gid, groupSecret: g.groupSecret });
  }

  if (bulkOps.length > 0) {
    await Balance.bulkWrite(bulkOps);
  }

  // Notify any devices evicted due to MAX_DEVICES cap
  for (const [evictedKid, evictedJwk] of evictedDevices.entries()) {
    const stillPresent = bulkOps.some((op) =>
      (op.updateOne.update.$set.publicKeys || []).some(
        (k: any) => (k.kid || (k.jwk?.x && k.jwk?.y ? computeKid(k.jwk) : "")) === evictedKid
      )
    );
    if (!stillPresent) {
      await removePersonPublicKey(personId, evictedKid);
      const revDoc = await DeviceAuthRequest.create({
        person: personId,
        kind: "revocation",
        kid: evictedKid,
        publicKeyJwk: evictedJwk,
        status: "pending",
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      });
      notifyDeviceRevoked(personId, evictedKid, (revDoc._id as any).toString());
    }
  }

  return { kid, secrets };
}

export const requestDeviceApproval = async (
  email: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
) => {
  const person = await Person.findOne({ email: email.trim().toLowerCase() }).lean();
  if (!person) {
    return { requiresApproval: false, hasRegisteredDevices: false };
  }

  const personId = person._id.toString();
  const hasPersonDevice = Array.isArray(person.publicKeys) && person.publicKeys.length > 0;
  const hasBalanceDevice =
    !hasPersonDevice &&
    Boolean(
      await Balance.exists({
        person: personId,
        "publicKeys.0": { $exists: true },
      })
    );
  if (!hasPersonDevice && !hasBalanceDevice) {
    return { requiresApproval: false, hasRegisteredDevices: false };
  }

  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);

  // Per-email flood limit across all source IPs (prevents approval-popup DoS against known emails)
  const reqCount = await getCoordinationAdapter().incrementWindow(
    `otp-req:${personId}`,
    OTP_EMAIL_WINDOW_MS
  );
  if (reqCount > MAX_OTP_REQUESTS_PER_EMAIL) {
    throw new TooManyRequestsError(
      "Too many sign-in approval requests for this account. Please wait a few minutes and try again."
    );
  }

  // If this exact key is already registered on Person.publicKeys[], no approval is needed
  if (
    hasPersonDevice &&
    Array.isArray(person.publicKeys) &&
    person.publicKeys.some((k: any) => k?.kid === kid)
  ) {
    return {
      requiresApproval: false,
      hasRegisteredDevices: true,
      alreadyRegistered: true,
    };
  }

  // If this exact device key already has a pending request, preserve previousPollTokenHash so active polls don't 403
  const existing = await DeviceAuthRequest.findOne({
    person: personId,
    kind: "approval",
    kid,
    status: "pending",
    expiresAt: { $gt: new Date() },
  });
  if (existing) {
    const pollToken = generateToken();
    existing.previousPollTokenHash = existing.pollTokenHash;
    existing.pollTokenHash = sha256Hex(pollToken);
    if (existing.expiresAt.getTime() - Date.now() < TTL_MS - 60_000) {
      existing.expiresAt = new Date(Date.now() + TTL_MS);
    }
    await existing.save();
    const reqId = (existing._id as any).toString();
    const createdMs = (existing as any).createdAt
      ? new Date((existing as any).createdAt).getTime()
      : 0;
    if (Date.now() - createdMs > OTP_RESEND_COOLDOWN_MS) {
      notifyNewApprovalRequest(personId, {
        _id: reqId,
        code: existing.code!,
        deviceLabel: existing.deviceLabel,
        createdAt: ((existing as any).createdAt || new Date()).toISOString(),
      });
      emitAccountInvalidation(personId, { personId, kid });
    }
    return {
      requiresApproval: true,
      hasRegisteredDevices: true,
      requestId: reqId,
      code: existing.code,
      pollToken,
    };
  }

  const pendingCount = await DeviceAuthRequest.countDocuments({
    person: personId,
    kind: "approval",
    status: "pending",
    expiresAt: { $gt: new Date() },
  });
  if (pendingCount >= MAX_PENDING_APPROVALS) {
    throw new BadRequestError("Too many pending sign-in requests. Approve or wait for existing requests to expire.");
  }

  const code = String(randomInt(100000, 1000000));
  const pollToken = generateToken();
  const reqDoc = await DeviceAuthRequest.create({
    person: personId,
    kind: "approval",
    code,
    pollTokenHash: sha256Hex(pollToken),
    kid,
    publicKeyJwk: safeJwk,
    deviceLabel: (deviceLabel || "Browser device").slice(0, 60),
    status: "pending",
    expiresAt: new Date(Date.now() + TTL_MS),
  });

  const reqId = (reqDoc._id as any).toString();
  notifyNewApprovalRequest(personId, {
    _id: reqId,
    code,
    deviceLabel: reqDoc.deviceLabel,
    createdAt: ((reqDoc as any).createdAt || new Date()).toISOString(),
  });
  emitAccountInvalidation(personId, { personId, kid });

  return {
    requiresApproval: true,
    hasRegisteredDevices: true,
    requestId: reqId,
    code,
    pollToken,
  };
};

export const getDeviceApprovalStatus = async (
  requestId: string,
  pollToken?: string,
  prefetchedDoc?: any
) => {
  const doc = prefetchedDoc ?? (await DeviceAuthRequest.findById(requestId).lean());
  if (!doc || doc.kind !== "approval" || doc.expiresAt < new Date()) {
    return { status: "expired" as const };
  }
  if (doc.pollTokenHash) {
    const providedHash = pollToken ? sha256Hex(pollToken.trim()) : "";
    const matchesCurrent = providedHash === doc.pollTokenHash;
    const matchesPrevious = !!doc.previousPollTokenHash && providedHash === doc.previousPollTokenHash;
    if (!pollToken || (!matchesCurrent && !matchesPrevious)) {
      throw new ForbiddenError("Unauthorized device approval poll.");
    }
  }
  if (doc.status === "processing") {
    return { status: "pending" as const };
  }
  if (doc.status === "approved") {
    // Allow a 60s retry window so a dropped HTTP response does not strand the user, then auto-expire
    const graceExpiry = new Date(Math.min(doc.expiresAt.getTime(), Date.now() + 60_000));
    if (graceExpiry.getTime() < doc.expiresAt.getTime()) {
      await DeviceAuthRequest.updateOne(
        { _id: requestId, status: "approved" },
        { $set: { expiresAt: graceExpiry } }
      );
    }
    return { status: "approved" as const, groups: doc.approvedGroupSecrets || [] };
  }
  return { status: doc.status };
};

export const listPendingDeviceApprovals = async (personId: string) => {
  const docs = await DeviceAuthRequest.find({
    person: personId,
    kind: "approval",
    status: "pending",
    expiresAt: { $gt: new Date() },
  })
    .sort({ createdAt: -1 })
    .select("code deviceLabel createdAt expiresAt")
    .lean();
  return docs;
};

export const respondToDeviceApproval = async (
  requestId: string,
  verifiedPersonId: string,
  action: "approve" | "deny",
  actor?: QueryInvalidationActor
) => {
  // Atomically claim the pending request to prevent concurrent approve/deny races
  const claimed = await DeviceAuthRequest.findOneAndUpdate(
    {
      _id: requestId,
      person: verifiedPersonId,
      kind: "approval",
      status: "pending",
      expiresAt: { $gt: new Date() },
    },
    { $set: { status: action === "deny" ? "denied" : "processing" } },
    { new: true }
  );
  if (!claimed) {
    throw new NotFoundError("Sign-in request not found or expired.");
  }

  if (action === "deny") {
    notifyApprovalResolved(requestId, { status: "denied" });
    emitAccountInvalidation(verifiedPersonId, actor);
    return { status: "denied" as const };
  }

  let secrets: { groupId: string; groupSecret: string }[];
  try {
    const authRes = await authorizeKeyAcrossAllGroups(
      verifiedPersonId,
      claimed.publicKeyJwk!,
      claimed.deviceLabel
    );
    secrets = authRes.secrets;
    claimed.status = "approved";
    claimed.approvedGroupSecrets = secrets;
    await claimed.save();
  } catch (err) {
    await DeviceAuthRequest.updateOne(
      { _id: requestId, status: "processing" },
      { $set: { status: "pending" } }
    );
    throw err;
  }

  notifyApprovalResolved(requestId, { status: "approved", groups: secrets });
  emitAccountInvalidation(verifiedPersonId, actor);
  return { status: "approved" as const, groupCount: secrets.length };
};

export const createAccountLink = async (personId: string) => {
  const token = generateToken();
  await DeviceAuthRequest.create({
    person: personId,
    kind: "account_link",
    tokenHash: sha256Hex(token),
    status: "pending",
    expiresAt: new Date(Date.now() + TTL_MS),
  });
  return { accountLinkToken: token };
};

export const completeAccountLink = async (
  accountLinkToken: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
) => {
  // Validate the JWK curve point BEFORE consuming the one-time accountLinkToken
  parsePublicKeyJwk(publicKeyJwk);

  const tokenHash = sha256Hex(accountLinkToken.trim());
  const doc = await DeviceAuthRequest.findOneAndUpdate(
    {
      kind: "account_link",
      tokenHash,
      status: "pending",
      expiresAt: { $gt: new Date() },
    },
    { $set: { status: "completed" } },
    { new: true }
  );
  if (!doc) {
    throw new BadRequestError("Account link expired or already used.");
  }

  const personId = doc.person.toString();
  const person = await Person.findById(personId).select("name email").lean();
  if (!person) {
    throw new NotFoundError("Account not found.");
  }

  const { kid, secrets: groups } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel
  );
  await clearPendingApprovalsForPerson(personId, { personId, kid });
  emitAccountInvalidation(personId, { personId, kid });

  return {
    person,
    groups,
  };
};

/** Unlocks all groups the verified member belongs to for this device's account key. */
export const unlockInvitedGroups = async (
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string,
  actor?: QueryInvalidationActor
) => {
  const { secrets: groups } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel
  );
  emitAccountInvalidation(personId, actor);
  return { groups };
};

/** Lists all unique linked devices across Person.publicKeys and every group the user belongs to. */
export const listAccountDevices = async (personId: string) => {
  const [person, balances] = await Promise.all([
    Person.findById(personId).select("publicKeys").lean(),
    Balance.find({ person: personId }).lean(),
  ]);

  const byKid = new Map<
    string,
    { kid: string; legacyKid?: string; label: string; addedAt: string | null; groupCount: number }
  >();

  const personKeys = Array.isArray(person?.publicKeys) ? person.publicKeys : [];
  for (const e of personKeys) {
    const jwk = e?.jwk || e;
    if (!jwk?.x || !jwk?.y) continue;
    const canonicalKid = sha256Hex(`${jwk.x}:${jwk.y}`).slice(0, 16);
    if (!byKid.has(canonicalKid)) {
      byKid.set(canonicalKid, {
        kid: canonicalKid,
        ...(e.kid && e.kid !== canonicalKid ? { legacyKid: e.kid } : {}),
        label: e.label || "Linked device",
        addedAt: e.addedAt ? new Date(e.addedAt).toISOString() : null,
        groupCount: 0,
      });
    }
  }

  for (const b of balances) {
    const entries: any[] = Array.isArray(b.publicKeys) ? b.publicKeys : [];
    const seenInGroup = new Set<string>();
    for (const e of entries) {
      const jwk = e?.jwk || e;
      if (!jwk?.x || !jwk?.y) continue;
      const canonicalKid = sha256Hex(`${jwk.x}:${jwk.y}`).slice(0, 16);
      if (seenInGroup.has(canonicalKid)) continue;
      seenInGroup.add(canonicalKid);

      const existing = byKid.get(canonicalKid);
      if (existing) {
        existing.groupCount += 1;
        if (e.kid && e.kid !== canonicalKid) existing.legacyKid = e.kid;
      } else {
        byKid.set(canonicalKid, {
          kid: canonicalKid,
          ...(e.kid && e.kid !== canonicalKid ? { legacyKid: e.kid } : {}),
          label: e.label || "Linked device",
          addedAt: e.addedAt ? new Date(e.addedAt).toISOString() : null,
          groupCount: 1,
        });
      }
    }
  }

  return Array.from(byKid.values());
};

/** Revokes a device key by kid across Person.publicKeys and ALL groups the user belongs to. */
export const revokeAccountDevice = async (
  personId: string,
  kid: string,
  actor?: QueryInvalidationActor
) => {
  const personRemovedJwk = await removePersonPublicKey(personId, kid);
  const balances = await Balance.find({ person: personId }).lean();
  let removedCount = 0;
  let removedJwk: Record<string, any> | null = personRemovedJwk;
  const bulkOps: any[] = [];

  for (const balance of balances) {
    const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
    const filtered = existing.filter((e: any) => {
      const jwk = e?.jwk || e;
      const match = matchesKid(kid, jwk, e?.kid);
      if (match && !removedJwk && jwk?.x && jwk?.y) {
        removedJwk = jwk;
      }
      return !match;
    });

    if (filtered.length !== existing.length) {
      bulkOps.push({
        updateOne: {
          filter: { _id: balance._id },
          update: { $set: { publicKeys: filtered } },
        },
      });
      removedCount += 1;
    }
  }

  if (removedCount === 0 && !personRemovedJwk) {
    throw new NotFoundError("Device not found.");
  }

  if (bulkOps.length > 0) {
    await Balance.bulkWrite(bulkOps);
  }

  let requestId: string | undefined;
  if (removedJwk) {
    const revDoc = await DeviceAuthRequest.create({
      person: personId,
      kind: "revocation",
      kid,
      publicKeyJwk: removedJwk,
      status: "pending",
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    });
    requestId = (revDoc._id as any).toString();
  }

  notifyDeviceRevoked(personId, kid, requestId);
  emitAccountInvalidation(personId, actor);
};
