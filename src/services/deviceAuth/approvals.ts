import { randomInt } from "crypto";
import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { DeviceAuthRequest, IDeviceAuthRequest } from "@/models/deviceAuth";
import { Person } from "@/models/user";
import { generateToken, safeStringEqual, sha256Hex } from "@/utils/crypto";
import { DeviceLimitOptions, parsePublicKeyJwk } from "@/utils/deviceKeys";
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
  TooManyRequestsError,
} from "@/utils/errors";
import { serializeError } from "@/utils/logger";
import { overEmailLimit } from "@/utils/rateLimitStore";
import { sendDeviceApprovalPush } from "@/utils/webPush";
import {
  notifyApprovalResolved,
  notifyNewApprovalRequest,
  notifyTrustedQueryInvalidation,
  QueryInvalidationActor,
} from "@/ws/deviceAuthWs";
import {
  assertDeviceChoice,
  authorizeKeyAcrossAllGroups,
  deviceAuthLogger,
  emitAccountInvalidation,
  MAX_OTP_REQUESTS_PER_EMAIL,
  MAX_PENDING_APPROVALS,
  OTP_EMAIL_WINDOW_MS,
  OTP_RESEND_COOLDOWN_MS,
  TTL_MS,
} from "./shared";
import type { Jwk } from '@/utils/crypto';

type TrustedApprovalItem = Parameters<typeof notifyNewApprovalRequest>[1];

/**
 * Builds the `device_auth:pending` item pushed to trusted devices. The 6-digit code is
 * deliberately omitted so the approver has to read it from the new device's screen.
 */
function trustedApprovalItem(item: {
  _id: string;
  deviceLabel: string;
  createdAt: string;
}): TrustedApprovalItem {
  return item as TrustedApprovalItem;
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
  const isFindMocked = Boolean((DeviceAuthRequest.find as { mock?: unknown }).mock);
  if (!isDbConnected && !isFindMocked) {
    return [];
  }

  const pendingDocs = await DeviceAuthRequest.find({
    person: personId,
    kind: "approval",
    status: "pending",
  })
    .select("_id kid")
    .lean();

  if (!Array.isArray(pendingDocs) || pendingDocs.length === 0) {
    return [];
  }

  const cancelledIds: string[] = [];
  for (const doc of pendingDocs) {
    const updated = await DeviceAuthRequest.findOneAndUpdate(
      { _id: doc._id, kind: "approval", status: "pending" },
      { $set: { status: "completed" } },
      { returnDocument: 'after' }
    )
      .select("_id")
      .lean();
    if (updated) {
      const requestId = updated._id.toString();
      cancelledIds.push(requestId);
      // The device that signed in another way must not be told its own request ran out.
      const own = Boolean(actor?.kid) && doc.kid === actor?.kid;
      notifyApprovalResolved(requestId, { status: own ? "completed" : "expired" });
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
  publicKeyJwk: Jwk,
  deviceLabel: string | undefined,
  extraInvalidationKeys: string[][] = [],
  limit: DeviceLimitOptions = {},
  useProof?: (session: mongoose.ClientSession) => Promise<void>
): Promise<{
  kid: string;
  secrets: { groupId: string; groupSecret: string }[];
  removedDevice?: string;
}> {
  const { kid, secrets, removedDevice } = await authorizeKeyAcrossAllGroups(
    personId,
    publicKeyJwk,
    deviceLabel,
    limit,
    useProof
  );

  await clearPendingApprovalsForPerson(personId, { personId, kid });

  notifyTrustedQueryInvalidation(
    [personId],
    [["account", "devices"], ...extraInvalidationKeys],
    { personId, kid }
  );

  return { kid, secrets, removedDevice };
}

/**
 * Web Push to the account's trusted devices (fire-and-forget, so the response time of a real
 * account stays independent of push delivery). The approval code is never in the push.
 */
function pushApprovalRequest(personId: string, deviceLabel?: string | null): void {
  void sendDeviceApprovalPush(personId, deviceLabel).catch((err) => {
    deviceAuthLogger.warn("device_auth.approval_push_failed", {
      personId,
      error: serializeError(err),
    });
  });
}

const MAX_SYNTHETIC_APPROVALS = 10_000;
interface SyntheticApproval {
  /** Email hash and device key: asking again finds the same request, as it does for a real account. */
  key: string;
  code: string;
  pollTokenHash: string;
  previousPollTokenHash?: string;
  expiresAt: number;
}
// shortcut: in memory, so a restart or a second instance forgets them; move to Redis if there is ever more than one instance.
const syntheticApprovals = new Map<string, SyntheticApproval>();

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

export function getSyntheticApproval(requestId: string): SyntheticApproval | null {
  const entry = syntheticApprovals.get(requestId);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    syntheticApprovals.delete(requestId);
    return null;
  }
  return entry;
}

function findSyntheticApproval(key: string): [string, SyntheticApproval] | undefined {
  pruneSyntheticApprovals();
  return [...syntheticApprovals].find(([, entry]) => entry.key === key);
}

/** Must behave exactly like a real request, also when asked again (see `existing` below). */
function syntheticApprovalResponse(key: string) {
  const now = Date.now();
  const [requestId, prior] = findSyntheticApproval(key) ?? [new mongoose.Types.ObjectId().toString()];
  const code = prior?.code ?? String(randomInt(100000, 1000000));
  const pollToken = generateToken();
  syntheticApprovals.set(requestId, {
    key,
    code,
    pollTokenHash: sha256Hex(pollToken),
    previousPollTokenHash: prior?.pollTokenHash,
    expiresAt: prior && prior.expiresAt - now >= TTL_MS - 60_000 ? prior.expiresAt : now + TTL_MS,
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
  publicKeyJwk: Jwk,
  deviceLabel?: string,
  ip?: string
) => {
  const { safeJwk, kid } = parsePublicKeyJwk(publicKeyJwk);
  const normalizedEmail = email.trim().toLowerCase();

  // Flood limit applied BEFORE the account lookup and keyed on the email hash (not the personId) so
  // unknown, keyless, and real accounts all hit an identical 429 — the response must never reveal
  // whether the email has an account.
  const emailHash = sha256Hex(normalizedEmail);
  if (await overEmailLimit("otp-req", normalizedEmail, ip, MAX_OTP_REQUESTS_PER_EMAIL, OTP_EMAIL_WINDOW_MS)) {
    deviceAuthLogger.warn("device_auth.approval_request_rate_limited", {
      emailHash: emailHash.slice(0, 16),
    });
    throw new TooManyRequestsError(
      "Too many sign-in approval requests for this account. Please wait a few minutes and try again."
    );
  }

  const syntheticKey = `${emailHash}:${kid}`;
  const person = await Person.findOne({ email: normalizedEmail }).lean();
  if (!person) {
    return syntheticApprovalResponse(syntheticKey);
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
    return syntheticApprovalResponse(syntheticKey);
  }

  // If this exact key is already registered on Person.publicKeys[], no approval is needed
  if (
    hasPersonDevice &&
    Array.isArray(person.publicKeys) &&
    person.publicKeys.some((k) => k?.kid === kid)
  ) {
    // The caller presented a public key already registered on this account (same trust level
    // as POST /users returning keyRegistered:true), so echoing the personId leaks nothing new.
    return {
      requiresApproval: false,
      hasRegisteredDevices: true,
      alreadyRegistered: true,
      personId,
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
    const reqId = existing._id.toString();
    const createdMs = existing.createdAt
      ? new Date(existing.createdAt).getTime()
      : 0;
    if (Date.now() - createdMs > OTP_RESEND_COOLDOWN_MS) {
      notifyNewApprovalRequest(
        personId,
        trustedApprovalItem({
          _id: reqId,
          deviceLabel: existing.deviceLabel,
          createdAt: (existing.createdAt || new Date()).toISOString(),
        })
      );
      emitAccountInvalidation(personId, { personId, kid });
      pushApprovalRequest(personId, existing.deviceLabel);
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
    // Answer with a synthetic-looking response instead of a distinguishable 400: unknown emails
    // never reach this cap, so an error here would confirm the account exists.
    deviceAuthLogger.warn("device_auth.approval_max_pending_reached", {
      personId,
      pendingCount,
    });
    return syntheticApprovalResponse(syntheticKey);
  }

  // A device that got a synthetic answer earlier keeps the id and code it is showing.
  const [priorId, prior] = findSyntheticApproval(syntheticKey) ?? [];
  const code = prior?.code ?? String(randomInt(100000, 1000000));
  const pollToken = generateToken();
  const reqDoc = await DeviceAuthRequest.create({
    ...(prior ? { _id: priorId, previousPollTokenHash: prior.pollTokenHash } : {}),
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

  if (priorId) syntheticApprovals.delete(priorId);

  const reqId = reqDoc._id.toString();
  notifyNewApprovalRequest(
    personId,
    trustedApprovalItem({
      _id: reqId,
      deviceLabel: reqDoc.deviceLabel,
      createdAt: (reqDoc.createdAt || new Date()).toISOString(),
    })
  );
  emitAccountInvalidation(personId, { personId, kid });
  pushApprovalRequest(personId, reqDoc.deviceLabel);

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
  prefetchedDoc?: (IDeviceAuthRequest & { _id: unknown }) | null
) => {
  const doc = prefetchedDoc ?? (await DeviceAuthRequest.findById(requestId).lean());
  if (!doc) {
    const synthetic = getSyntheticApproval(requestId);
    if (!synthetic) {
      return { status: "expired" as const };
    }
    const providedHash = pollToken ? sha256Hex(pollToken.trim()) : "";
    if (
      !pollToken ||
      (!safeStringEqual(providedHash, synthetic.pollTokenHash) &&
        providedHash !== synthetic.previousPollTokenHash)
    ) {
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
    // personId is only revealed to the poll-token holder after the account owner approved this
    // device; POST /users no longer returns it for existing accounts.
    return {
      status: "approved" as const,
      groups: doc.approvedGroupSecrets || [],
      personId: doc.person ? String(doc.person) : undefined,
    };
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
    .select("deviceLabel createdAt expiresAt")
    .lean();
  // `code` is deliberately not selected: the approver must read it off the new device.
  return docs;
};

export const MAX_APPROVAL_CODE_ATTEMPTS = 5;
export const INCORRECT_APPROVAL_CODE_MESSAGE =
  "Incorrect code. Enter the 6-digit code shown on the new device.";

const pendingApprovalFilter = (requestId: string, personId: string) => ({
  _id: requestId,
  person: personId,
  kind: "approval" as const,
  status: "pending" as const,
  expiresAt: { $gt: new Date() },
});

/**
 * Verifies the 6-digit code typed on the trusted device against the code shown on the new
 * device (constant-time). Wrong codes are counted atomically; the 5th wrong code cancels the
 * request and notifies the waiting device exactly like a deny. Returns the new device's key.
 */
async function verifyApprovalCode(
  requestId: string,
  verifiedPersonId: string,
  code: string | undefined,
  actor?: QueryInvalidationActor
): Promise<Jwk> {
  const doc = await DeviceAuthRequest.findOne(
    pendingApprovalFilter(requestId, verifiedPersonId)
  )
    .select("code publicKeyJwk")
    .lean();
  if (!doc) {
    throw new NotFoundError("Sign-in request not found or expired.");
  }
  const provided = typeof code === "string" ? code.trim() : "";
  const stored = typeof doc.code === "string" ? doc.code : "";
  if (/^\d{6}$/.test(provided) && stored && safeStringEqual(provided, stored)) {
    return doc.publicKeyJwk!;
  }

  const bumped = await DeviceAuthRequest.findOneAndUpdate(
    pendingApprovalFilter(requestId, verifiedPersonId),
    { $inc: { failedCodeAttempts: 1 } },
    { returnDocument: 'after' }
  );
  if (!bumped) {
    throw new NotFoundError("Sign-in request not found or expired.");
  }
  const attempts = Number(bumped.failedCodeAttempts) || 0;
  deviceAuthLogger.warn("device_auth.approval_code_mismatch", {
    personId: verifiedPersonId,
    requestId,
    attempts,
  });
  if (attempts >= MAX_APPROVAL_CODE_ATTEMPTS) {
    const cancelled = await DeviceAuthRequest.findOneAndUpdate(
      { _id: requestId, person: verifiedPersonId, kind: "approval", status: "pending" },
      { $set: { status: "denied" } },
      { returnDocument: 'after' }
    );
    if (cancelled) {
      notifyApprovalResolved(requestId, { status: "denied" });
      emitAccountInvalidation(verifiedPersonId, actor);
      deviceAuthLogger.warn("device_auth.approval_code_locked", {
        personId: verifiedPersonId,
        requestId,
      });
    }
    throw new BadRequestError(
      "Too many incorrect codes. This sign-in request was cancelled; start again on the new device."
    );
  }
  throw new BadRequestError(INCORRECT_APPROVAL_CODE_MESSAGE);
}

export const respondToDeviceApproval = async (
  requestId: string,
  verifiedPersonId: string,
  action: "approve" | "deny",
  actor?: QueryInvalidationActor,
  code?: string,
  removeKid?: string
) => {
  const limit: DeviceLimitOptions = { keepKid: actor?.kid, mustChoose: true, removeKid };
  if (action === "approve") {
    const newKey = await verifyApprovalCode(requestId, verifiedPersonId, code, actor);
    // Only after the code is right: a full account answers 409 with the devices to choose from and
    // the request stays pending. Checked again inside the transaction that adds the key.
    await assertDeviceChoice(verifiedPersonId, parsePublicKeyJwk(newKey).kid, limit);
  }

  // Atomically claim the pending request to prevent concurrent approve/deny races
  const claimed = await DeviceAuthRequest.findOneAndUpdate(
    pendingApprovalFilter(requestId, verifiedPersonId),
    { $set: { status: action === "deny" ? "denied" : "processing" } },
    { returnDocument: 'after' }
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
  let removedDevice: string | undefined;
  try {
    const authRes = await authorizeKeyAcrossAllGroups(
      verifiedPersonId,
      claimed.publicKeyJwk!,
      claimed.deviceLabel,
      limit
    );
    secrets = authRes.secrets;
    removedDevice = authRes.removedDevice;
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

  notifyApprovalResolved(requestId, {
    status: "approved",
    groups: secrets,
    personId: verifiedPersonId,
  });
  emitAccountInvalidation(verifiedPersonId, actor);
  deviceAuthLogger.info("device_auth.approval_approved", {
    personId: verifiedPersonId,
    requestId,
    groupCount: secrets.length,
  });
  return { status: "approved" as const, groupCount: secrets.length, removedDevice };
};
