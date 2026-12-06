import { randomInt } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest } from "@/models/deviceAuth";
import { Person } from "@/models/user";
import { getCoordinationAdapter } from "@/utils/coordination";
import { generateToken, safeStringEqual, sha256Hex } from "@/utils/crypto";
import { parsePublicKeyJwk } from "@/utils/deviceKeys";
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
  TooManyRequestsError,
} from "@/utils/errors";
import { serializeError } from "@/utils/logger";
import {
  notifyApprovalResolved,
  notifyNewApprovalRequest,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import {
  authorizeKeyAcrossAllGroups,
  deviceAuthLogger,
  emitAccountInvalidation,
  MAX_OTP_REQUESTS_PER_EMAIL,
  MAX_PENDING_APPROVALS,
  OTP_EMAIL_WINDOW_MS,
  OTP_RESEND_COOLDOWN_MS,
  TTL_MS,
} from "./shared";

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
    deviceAuthLogger.info("device_auth.pending_approvals_cleared", {
      personId,
      count: cancelledIds.length,
    });
  }

  return cancelledIds;
}

/**
 * Post-recovery authorization sequence shared by Passkey login and Recovery Codes:
 * authorizes the new device key across all groups, cancels pending OTP approvals,
 * and notifies trusted sessions.
 */
export async function completeTrustedDeviceRecovery(
  personId: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel: string | undefined,
  extraInvalidationKeys: string[][] = []
): Promise<{ kid: string; secrets: { groupId: string; groupSecret: string }[] }> {
  const { kid, secrets } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel
  );

  await clearPendingApprovalsForPerson(personId, { personId, kid });

  notifyTrustedQueryInvalidation(
    [personId],
    [["account", "devices"], ...extraInvalidationKeys],
    { personId, kid }
  );

  return { kid, secrets };
}

const MAX_SYNTHETIC_APPROVALS = 10_000;
const syntheticApprovals = new Map<string, { pollTokenHash: string; expiresAt: number }>();

function pruneSyntheticApprovals(now = Date.now()): void {
  for (const [id, entry] of syntheticApprovals) {
    if (entry.expiresAt <= now) {
      syntheticApprovals.delete(id);
    }
  }
  while (syntheticApprovals.size >= MAX_SYNTHETIC_APPROVALS) {
    const oldestKey = syntheticApprovals.keys().next().value;
    if (!oldestKey) break;
    syntheticApprovals.delete(oldestKey);
  }
}

export function getSyntheticApproval(
  requestId: string
): { pollTokenHash: string; expiresAt: number } | null {
  const entry = syntheticApprovals.get(requestId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    syntheticApprovals.delete(requestId);
    return null;
  }
  return entry;
}

function createSyntheticApprovalResponse() {
  const now = Date.now();
  pruneSyntheticApprovals(now);
  const requestId = new mongoose.Types.ObjectId().toString();
  const code = String(randomInt(100000, 1000000));
  const pollToken = generateToken();
  syntheticApprovals.set(requestId, {
    pollTokenHash: sha256Hex(pollToken),
    expiresAt: now + TTL_MS,
  });
  return {
    requiresApproval: true as const,
    hasRegisteredDevices: true as const,
    requestId,
    code,
    pollToken,
  };
}

export const requestDeviceApproval = async (
  email: string,
  publicKeyJwk: Record<string, any>,
  deviceLabel?: string
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);

  const person = await Person.findOne({ email: email.trim().toLowerCase() }).lean();
  if (!person) {
    return createSyntheticApprovalResponse();
  }

  const personId = person._id.toString();
  const hasPersonDevice =
    Array.isArray(person.publicKeys) && person.publicKeys.length > 0;
  const hasBalanceDevice =
    !hasPersonDevice &&
    Boolean(
      await Balance.exists({
        person: personId,
        "publicKeys.0": { $exists: true },
      })
    );
  if (!hasPersonDevice && !hasBalanceDevice) {
    return createSyntheticApprovalResponse();
  }

  // Per-email flood limit across all source IPs (prevents approval-popup DoS against known emails)
  const reqCount = await getCoordinationAdapter().incrementWindow(
    `otp-req:${personId}`,
    OTP_EMAIL_WINDOW_MS
  );
  if (reqCount > MAX_OTP_REQUESTS_PER_EMAIL) {
    deviceAuthLogger.warn("device_auth.approval_request_rate_limited", {
      personId,
      reqCount,
    });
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
    deviceAuthLogger.info("device_auth.approval_request_reused", {
      personId,
      requestId: reqId,
      kid,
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
    deviceAuthLogger.warn("device_auth.approval_max_pending_reached", {
      personId,
      pendingCount,
    });
    throw new BadRequestError(
      "Too many pending sign-in requests. Approve or wait for existing requests to expire."
    );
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

  deviceAuthLogger.info("device_auth.approval_requested", {
    personId,
    requestId: reqId,
    kid,
  });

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
  if (!doc) {
    const synthetic = getSyntheticApproval(requestId);
    if (!synthetic) {
      return { status: "expired" as const };
    }
    const providedHash = pollToken ? sha256Hex(pollToken.trim()) : "";
    if (!pollToken || !safeStringEqual(providedHash, synthetic.pollTokenHash)) {
      deviceAuthLogger.warn("device_auth.approval_poll_unauthorized", {
        requestId,
      });
      throw new ForbiddenError("Unauthorized device approval poll.");
    }
    return { status: "pending" as const };
  }
  if (doc.kind !== "approval" || doc.expiresAt < new Date()) {
    return { status: "expired" as const };
  }
  if (doc.pollTokenHash) {
    const providedHash = pollToken ? sha256Hex(pollToken.trim()) : "";
    const matchesCurrent = providedHash === doc.pollTokenHash;
    const matchesPrevious =
      !!doc.previousPollTokenHash && providedHash === doc.previousPollTokenHash;
    if (!pollToken || (!matchesCurrent && !matchesPrevious)) {
      deviceAuthLogger.warn("device_auth.approval_poll_unauthorized", {
        requestId,
      });
      throw new ForbiddenError("Unauthorized device approval poll.");
    }
  }
  if (doc.status === "processing") {
    return { status: "pending" as const };
  }
  if (doc.status === "approved") {
    // Allow a 60s retry window so a dropped HTTP response does not strand the user, then auto-expire
    const graceExpiry = new Date(
      Math.min(doc.expiresAt.getTime(), Date.now() + 60_000)
    );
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
    deviceAuthLogger.info("device_auth.approval_denied", {
      personId: verifiedPersonId,
      requestId,
    });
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
    deviceAuthLogger.warn("device_auth.approval_failed_reverted", {
      personId: verifiedPersonId,
      requestId,
      error: serializeError(err),
    });
    await DeviceAuthRequest.updateOne(
      { _id: requestId, status: "processing" },
      { $set: { status: "pending" } }
    );
    throw err;
  }

  notifyApprovalResolved(requestId, { status: "approved", groups: secrets });
  emitAccountInvalidation(verifiedPersonId, actor);
  deviceAuthLogger.info("device_auth.approval_approved", {
    personId: verifiedPersonId,
    requestId,
    groupCount: secrets.length,
  });
  return { status: "approved" as const, groupCount: secrets.length };
};
