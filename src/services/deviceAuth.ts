import { createPublicKey, randomInt } from "crypto";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { generateToken, sha256Hex } from "@/utils/crypto";
import {
  notifyApprovalResolved,
  notifyDeviceRevoked,
  notifyNewApprovalRequest,
} from "@/ws/deviceAuthWs";

const TTL_MS = 5 * 60 * 1000;
const MAX_DEVICES = 5;
const MAX_PENDING_APPROVALS = 5;

function validatePublicKeyJwk(publicKeyJwk: Record<string, any>) {
  if (
    !publicKeyJwk ||
    publicKeyJwk.kty !== "EC" ||
    publicKeyJwk.crv !== "P-256" ||
    typeof publicKeyJwk.x !== "string" ||
    typeof publicKeyJwk.y !== "string" ||
    !publicKeyJwk.x ||
    !publicKeyJwk.y
  ) {
    throw new Error("Invalid ECDSA P-256 publicKeyJwk.");
  }
  const safeJwk = {
    kty: publicKeyJwk.kty,
    crv: publicKeyJwk.crv,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
    ext: true,
  };
  try {
    createPublicKey({ key: safeJwk as any, format: "jwk" });
  } catch {
    throw new Error("Invalid ECDSA P-256 curve point.");
  }
  const kid = sha256Hex(`${safeJwk.x}:${safeJwk.y}`).slice(0, 16);
  return { safeJwk, kid };
}

function getAllKidsForJwk(jwk: Record<string, any>, storedKid?: string): string[] {
  const kids = new Set<string>();
  if (storedKid) kids.add(storedKid);
  if (jwk?.x && jwk?.y) {
    kids.add(sha256Hex(`${jwk.x}:${jwk.y}`).slice(0, 16));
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
  const secrets: { groupId: string; groupSecret: string }[] = [];

  for (const g of groups) {
    const gid = g._id.toString();
    let balanceDoc = await Balance.findOne({ person: personId, group: gid });
    if (!balanceDoc) {
      balanceDoc = await Balance.create({
        person: personId,
        group: gid,
        amount: 0,
        publicKeys: [],
      });
    }

    const keys = balanceDoc.publicKeys || [];
    const existingIdx = keys.findIndex((k: any) => k.kid === kid);
    if (existingIdx >= 0) {
      (keys[existingIdx] as any).jwk = safeJwk;
      keys[existingIdx].label = label;
      (keys[existingIdx] as any).trustedForAccount = true;
    } else {
      if (keys.length >= MAX_DEVICES) {
        keys.shift();
      }
      keys.push({ kid, jwk: safeJwk, label, trustedForAccount: true, addedAt: new Date() } as any);
    }
    balanceDoc.publicKeys = keys as any;
    balanceDoc.claimToken = null;
    balanceDoc.markModified("publicKeys");
    await balanceDoc.save();
    secrets.push({ groupId: gid, groupSecret: g.groupSecret });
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
    "publicKeys.0": { $exists: true },
  });
  if (!hasRegisteredDevice) {
    return { requiresApproval: false, hasRegisteredDevices: false };
  }

  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);

  // If this exact device key already has a pending request, rotate its pollToken and reuse it
  const existing = await DeviceAuthRequest.findOne({
    person: personId,
    kind: "approval",
    kid,
    status: "pending",
    expiresAt: { $gt: new Date() },
  });
  if (existing) {
    const pollToken = generateToken();
    existing.pollTokenHash = sha256Hex(pollToken);
    await existing.save();
    const reqId = (existing._id as any).toString();
    notifyNewApprovalRequest(personId, {
      _id: reqId,
      code: existing.code!,
      deviceLabel: existing.deviceLabel,
      createdAt: ((existing as any).createdAt || new Date()).toISOString(),
    });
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
    if (!pollToken || sha256Hex(pollToken.trim()) !== doc.pollTokenHash) {
      throw new Error("Unauthorized device approval poll.");
    }
  }
  if (doc.status === "approved") {
    const consumed = await DeviceAuthRequest.findOneAndUpdate(
      {
        _id: requestId,
        kind: "approval",
        status: "approved",
        expiresAt: { $gt: new Date() },
      },
      { $set: { status: "completed", approvedGroupSecrets: [] } },
      { new: false }
    ).lean();
    if (!consumed) {
      return { status: "completed" as const };
    }
    return { status: "approved" as const, groups: consumed.approvedGroupSecrets || [] };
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
  const doc = await DeviceAuthRequest.findOne({
    _id: requestId,
    person: verifiedPersonId,
    kind: "approval",
    status: "pending",
    expiresAt: { $gt: new Date() },
  });
  if (!doc) {
    throw new Error("Sign-in request not found or expired.");
  }

  if (action === "deny") {
    doc.status = "denied";
    await doc.save();
    notifyApprovalResolved(requestId, { status: "denied" });
    return { status: "denied" as const };
  }

  const secrets = await authorizeKeyAcrossAllGroups(
    verifiedPersonId,
    doc.publicKeyJwk!,
    doc.deviceLabel
  );
  doc.status = "approved";
  doc.approvedGroupSecrets = secrets;
  await doc.save();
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
  const balances = await Balance.find({ person: personId });
  let removedCount = 0;
  let removedJwk: Record<string, any> | null = null;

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
      balance.publicKeys = filtered;
      if (clearLegacy) balance.publicKeyJwk = null;
      balance.markModified("publicKeys");
      await balance.save();
      removedCount += 1;
    }
  }

  if (removedCount === 0) {
    throw new Error("Device not found.");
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
};
