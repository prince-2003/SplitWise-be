import { randomInt } from "crypto";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { computeKid, generateToken, sha256Hex, validatePublicKeyJwk } from "@/utils/crypto";
import {
  notifyApprovalResolved,
  notifyDeviceRevoked,
  notifyNewApprovalRequest,
} from "@/ws/deviceAuthWs";

const TTL_MS = 5 * 60 * 1000;
const MAX_DEVICES = 5;
const MAX_PENDING_APPROVALS = 5;

function getAllKidsForJwk(jwk: Record<string, any>, storedKid?: string): string[] {
  const kids = new Set<string>();
  if (storedKid) kids.add(storedKid);
  if (jwk?.x && jwk?.y) {
    kids.add(computeKid(jwk));
    kids.add(sha256Hex(`${jwk.x}.${jwk.y}`).slice(0, 16));
  }
  return Array.from(kids);
}

/**
 * Registers a device's ECDSA P-256 public key across all groups the user belongs to
 * and returns `{ groupId, groupSecret }[]` so the new device unlocks account-wide access.
 */
async function authorizeKeyAcrossAllGroups(
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
): Promise<{ groupId: string; groupSecret: string }[]> {
  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);
  const label = (deviceLabel || "Browser device").slice(0, 60);
  const groups = await Group.find({ members: personId }).select("+groupSecret").lean();
  if (groups.length === 0) return [];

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
  const now = new Date();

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
            $setOnInsert: { amount: 0, publicKeyJwk: null },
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

  return secrets;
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
  const hasRegisteredDevice = await Balance.exists({
    person: personId,
    $or: [
      { "publicKeys.0": { $exists: true } },
      { publicKeyJwk: { $ne: null } },
    ],
  });
  if (!hasRegisteredDevice) {
    return { requiresApproval: false, hasRegisteredDevices: false };
  }

  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);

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
    const createdMs = ((existing as any).createdAt ? new Date((existing as any).createdAt).getTime() : 0);
    if (Date.now() - createdMs > 5000) {
      notifyNewApprovalRequest(personId, {
        _id: reqId,
        code: existing.code!,
        deviceLabel: existing.deviceLabel,
        createdAt: ((existing as any).createdAt || new Date()).toISOString(),
      });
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
    throw new Error("Too many pending sign-in requests. Approve or wait for existing requests to expire.");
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

  return {
    requiresApproval: true,
    hasRegisteredDevices: true,
    requestId: reqId,
    code,
    pollToken,
  };
};

export const getDeviceApprovalStatus = async (requestId: string, pollToken?: string) => {
  const doc = await DeviceAuthRequest.findById(requestId).lean();
  if (!doc || doc.kind !== "approval" || doc.expiresAt < new Date()) {
    return { status: "expired" as const };
  }
  if (doc.pollTokenHash) {
    const providedHash = pollToken ? sha256Hex(pollToken.trim()) : "";
    const matchesCurrent = providedHash === doc.pollTokenHash;
    const matchesPrevious = !!doc.previousPollTokenHash && providedHash === doc.previousPollTokenHash;
    if (!pollToken || (!matchesCurrent && !matchesPrevious)) {
      throw new Error("Unauthorized device approval poll.");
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
  action: "approve" | "deny"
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
    throw new Error("Sign-in request not found or expired.");
  }

  if (action === "deny") {
    notifyApprovalResolved(requestId, { status: "denied" });
    return { status: "denied" as const };
  }

  let secrets: { groupId: string; groupSecret: string }[];
  try {
    secrets = await authorizeKeyAcrossAllGroups(
      verifiedPersonId,
      claimed.publicKeyJwk!,
      claimed.deviceLabel
    );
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
  validatePublicKeyJwk(publicKeyJwk);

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
    throw new Error("Account link expired or already used.");
  }

  const personId = doc.person.toString();
  const person = await Person.findById(personId).select("name email").lean();
  if (!person) {
    throw new Error("Account not found.");
  }

  const groups = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel
  );
  return {
    person,
    groups,
  };
};

/** Unlocks all groups the verified member belongs to for this device's account key. */
export const unlockInvitedGroups = async (
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
) => {
  const groups = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel
  );
  return { groups };
};

/** Lists all unique linked devices across every group the user belongs to. */
export const listAccountDevices = async (personId: string) => {
  const balances = await Balance.find({ person: personId }).lean();
  const byKid = new Map<
    string,
    { kid: string; legacyKid?: string; label: string; addedAt: string | null; groupCount: number }
  >();

  for (const b of balances) {
    const entries: any[] = [
      ...(Array.isArray(b.publicKeys) ? b.publicKeys : []),
      ...(b.publicKeyJwk ? [{ jwk: b.publicKeyJwk, label: "Legacy device" }] : []),
    ];
    const seenInGroup = new Set<string>();
    for (const e of entries) {
      const jwk = e.jwk || e;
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

/** Revokes a device key by kid across ALL groups the user belongs to. */
export const revokeAccountDevice = async (personId: string, kid: string) => {
  const balances = await Balance.find({ person: personId }).lean();
  let removedCount = 0;
  let removedJwk: Record<string, any> | null = null;
  const bulkOps: any[] = [];

  for (const balance of balances) {
    const existing = Array.isArray(balance.publicKeys) ? balance.publicKeys : [];
    const filtered = existing.filter((e: any) => {
      const jwk = e.jwk || e;
      const match = getAllKidsForJwk(jwk, e.kid).includes(kid);
      if (match && !removedJwk && jwk?.x && jwk?.y) {
        removedJwk = jwk;
      }
      return !match;
    });

    let clearLegacy = false;
    if (balance.publicKeyJwk && getAllKidsForJwk(balance.publicKeyJwk).includes(kid)) {
      clearLegacy = true;
      if (!removedJwk) removedJwk = balance.publicKeyJwk;
    }

    if (filtered.length !== existing.length || clearLegacy) {
      const updateSet: Record<string, any> = { publicKeys: filtered };
      if (clearLegacy) updateSet.publicKeyJwk = null;
      bulkOps.push({
        updateOne: {
          filter: { _id: balance._id },
          update: { $set: updateSet },
        },
      });
      removedCount += 1;
    }
  }

  if (removedCount === 0) {
    throw new Error("Device not found.");
  }

  await Balance.bulkWrite(bulkOps);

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
};
