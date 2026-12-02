import { Request, Response } from "express";
import { saveIdempotencyResult } from "@/middleware/auth";
import {
  completeAccountLink,
  createAccountLink,
  getDeviceApprovalStatus,
  listAccountDevices,
  listPendingDeviceApprovals,
  requestDeviceApproval,
  respondToDeviceApproval,
  revokeAccountDevice,
  unlockInvitedGroups,
} from "@/services/deviceAuth";

type AuthedReq = Request & { verifiedPersonId?: string };

export const requestDeviceApprovalHandler = async (req: Request, res: Response) => {
  try {
    const { email, publicKeyJwk, deviceLabel } = req.body;
    if (!email || !publicKeyJwk) {
      return res.status(400).json({ message: "email and publicKeyJwk are required." });
    }
    const result = await requestDeviceApproval(email, publicKeyJwk, deviceLabel);
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const getDeviceApprovalStatusHandler = async (req: Request, res: Response) => {
  try {
    const pollToken = (req.headers["x-poll-token"] as string | undefined) || (req.query.pollToken as string | undefined);
    const result = await getDeviceApprovalStatus(req.params.requestId, pollToken);
    res.status(200).json(result);
  } catch (err) {
    const msg = (err as Error).message;
    const status = msg.includes("Unauthorized") ? 403 : 400;
    res.status(status).json({ message: msg });
  }
};

export const listPendingDeviceApprovalsHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const list = await listPendingDeviceApprovals(verifiedPersonId);
    await saveIdempotencyResult(req.params.groupId, verifiedPersonId, res.locals.idempotencyKey, 200, list, res.locals.idempotencyMeta);
    res.status(200).json(list);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const respondToDeviceApprovalHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const action = req.body?.action;
    if (action !== "approve" && action !== "deny") {
      return res.status(400).json({ message: "action must be 'approve' or 'deny'." });
    }
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await respondToDeviceApproval(
      req.params.requestId,
      verifiedPersonId,
      action
    );
    await saveIdempotencyResult(req.params.groupId, verifiedPersonId, res.locals.idempotencyKey, 200, result, res.locals.idempotencyMeta);
    res.status(200).json(result);
  } catch (err) {
    const msg = (err as Error).message;
    const status = msg.includes("not found or expired") ? 404 : 400;
    res.status(status).json({ message: msg });
  }
};

export const createAccountLinkHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await createAccountLink(verifiedPersonId);
    await saveIdempotencyResult(req.params.groupId, verifiedPersonId, res.locals.idempotencyKey, 201, result, res.locals.idempotencyMeta);
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const completeAccountLinkHandler = async (req: Request, res: Response) => {
  try {
    const { accountLinkToken, publicKeyJwk, deviceLabel } = req.body;
    if (!accountLinkToken || !publicKeyJwk) {
      return res
        .status(400)
        .json({ message: "accountLinkToken and publicKeyJwk are required." });
    }
    const result = await completeAccountLink(
      accountLinkToken,
      publicKeyJwk,
      deviceLabel
    );
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const listAccountDevicesHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const devices = await listAccountDevices(verifiedPersonId);
    await saveIdempotencyResult(req.params.groupId, verifiedPersonId, res.locals.idempotencyKey, 200, devices, res.locals.idempotencyMeta);
    res.status(200).json(devices);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const revokeAccountDeviceHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const { kid, groupId } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await revokeAccountDevice(verifiedPersonId, kid);
    await saveIdempotencyResult(groupId, verifiedPersonId, res.locals.idempotencyKey, 204, null, res.locals.idempotencyMeta);
    res.status(204).send();
  } catch (err) {
    const msg = (err as Error).message;
    const status = msg.includes("not found") ? 404 : 500;
    res.status(status).json({ message: msg });
  }
};

export const unlockInvitedGroupsHandler = async (
  req: Request,
  res: Response
) => {
  try {
    if (!res.locals.verifiedKeyTrusted) {
      return res.status(403).json({
        message: "Verify this device from an existing trusted device before unlocking other groups.",
      });
    }
    const { publicKeyJwk, deviceLabel } = req.body || {};
    if (!publicKeyJwk) {
      return res.status(400).json({ message: "publicKeyJwk is required." });
    }
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await unlockInvitedGroups(
      verifiedPersonId,
      publicKeyJwk,
      deviceLabel
    );
    await saveIdempotencyResult(req.params.groupId, verifiedPersonId, res.locals.idempotencyKey, 200, result, res.locals.idempotencyMeta);
    res.status(200).json(result);
  } catch (err) {
    const msg = (err as Error).message;
    const status = msg.includes("not found or expired") ? 404 : 400;
    res.status(status).json({ message: msg });
  }
};
