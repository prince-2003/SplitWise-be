import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { generateToken, sha256Hex } from "@/utils/crypto";
import {
  notifyApprovalResolved,
  notifyNewApprovalRequest,
} from "@/ws/deviceAuthWs";

const TTL_MS = 5 * 60 * 1000;
const MAX_DEVICES = 5;

function validatePublicKeyJwk(publicKeyJwk: Record<string, any>) {
  if (
    !publicKeyJwk ||
    publicKeyJwk.kty !== "EC" ||
    publicKeyJwk.crv !== "P-256" ||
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
  const kid = sha256Hex(`${safeJwk.x}.${safeJwk.y}`).slice(0, 16);
  return { safeJwk, kid };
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
  const groups = await Group.find({ members: personId }).lean();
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
    } else {
      if (keys.length >= MAX_DEVICES) {
        keys.shift();
      }
      keys.push({ kid, jwk: safeJwk, label, addedAt: new Date() } as any);
    }
    balanceDoc.publicKeys = keys as any;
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
    return { requiresApproval: false };
  }

  const personId = person._id.toString();
  const hasRegisteredDevice = await Balance.exists({
    person: personId,
    "publicKeys.0": { $exists: true },
  });
  if (!hasRegisteredDevice) {
    return { requiresApproval: false };
  }

  const { safeJwk, kid } = validatePublicKeyJwk(publicKeyJwk);

  // If this exact device key already has a pending request, reuse it instead of spamming
  const existing = await DeviceAuthRequest.findOne({
    person: personId,
    kind: "approval",
    kid,
    status: "pending",
    expiresAt: { $gt: new Date() },
  });
  if (existing) {
    const reqId = (existing._id as any).toString();
    notifyNewApprovalRequest(personId, {
      _id: reqId,
      code: existing.code!,
      deviceLabel: existing.deviceLabel,
      createdAt: ((existing as any).createdAt || new Date()).toISOString(),
    });
    return {
      requiresApproval: true,
      requestId: reqId,
      code: existing.code,
    };
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  const reqDoc = await DeviceAuthRequest.create({
    person: personId,
    kind: "approval",
    code,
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
    requestId: reqId,
    code,
  };
};

export const getDeviceApprovalStatus = async (requestId: string) => {
  const doc = await DeviceAuthRequest.findById(requestId);
  if (!doc || doc.kind !== "approval" || doc.expiresAt < new Date()) {
    return { status: "expired" as const };
  }
  if (doc.status === "approved") {
    const groups = doc.approvedGroupSecrets || [];
    doc.status = "completed";
    doc.approvedGroupSecrets = [];
    await doc.save();
    return { status: "approved" as const, groups };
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
