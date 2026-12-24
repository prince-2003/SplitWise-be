import { Request, Response } from "express";
import { persistIdempotency } from "@/controllers/helpers";
import { deviceChoiceOf } from "@/middleware/validate";
import { BadRequestError, sendErrorResponse } from "@/utils/errors";
import {
  cancelAccountLinks,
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

export const requestDeviceApprovalHandler = async (req: Request, res: Response) => {
  try {
    const { email, publicKeyJwk, deviceLabel } = req.body;
    if (!email || !publicKeyJwk) {
      throw new BadRequestError("email and publicKeyJwk are required.");
    }
    const result = await requestDeviceApproval(email, publicKeyJwk, deviceLabel, req.ip);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const getDeviceApprovalStatusHandler = async (req: Request, res: Response) => {
  try {
    const headerToken = req.headers["x-poll-token"];
    const pollToken = typeof headerToken === "string" ? headerToken : undefined;
    const result = await getDeviceApprovalStatus(
      req.params.requestId,
      pollToken,
      res.locals.deviceAuthRequest
    );
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const listPendingDeviceApprovalsHandler = async (
  _req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const list = await listPendingDeviceApprovals(verifiedPersonId);
    return res.status(200).json(list);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const respondToDeviceApprovalHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const action = req.body?.action;
    if (action !== "approve" && action !== "deny") {
      throw new BadRequestError("action must be 'approve' or 'deny'.");
    }
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await respondToDeviceApproval(
      req.params.requestId,
      verifiedPersonId,
      action,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid },
      typeof req.body?.code === "string" ? req.body.code : undefined,
      typeof req.body?.removeKid === "string" ? req.body.removeKid : undefined
    );
    await persistIdempotency(req.params.groupId || null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const createAccountLinkHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await createAccountLink(verifiedPersonId, res.locals.verifiedKeyKid);
    await persistIdempotency(req.params.groupId || null, verifiedPersonId, res, 201, result);
    return res.status(201).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const cancelAccountLinksHandler = async (req: Request, res: Response) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await cancelAccountLinks(verifiedPersonId);
    await persistIdempotency(req.params.groupId || null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const completeAccountLinkHandler = async (req: Request, res: Response) => {
  try {
    const { accountLinkToken, publicKeyJwk, deviceLabel } = req.body;
    if (!accountLinkToken || !publicKeyJwk) {
      throw new BadRequestError("accountLinkToken and publicKeyJwk are required.");
    }
    const result = await completeAccountLink(
      accountLinkToken,
      publicKeyJwk,
      deviceLabel,
      deviceChoiceOf(req.body)
    );
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const listAccountDevicesHandler = async (
  _req: Request,
  res: Response
) => {
  try {
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const devices = await listAccountDevices(verifiedPersonId);
    return res.status(200).json(devices);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const revokeAccountDeviceHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const { kid } = req.params;
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    await revokeAccountDevice(verifiedPersonId, kid, {
      personId: verifiedPersonId,
      kid: res.locals.verifiedKeyKid,
    });
    await persistIdempotency(req.params.groupId || null, verifiedPersonId, res, 204, null);
    return res.status(204).send();
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};

export const unlockInvitedGroupsHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const { publicKeyJwk, deviceLabel } = req.body || {};
    if (!publicKeyJwk) {
      throw new BadRequestError("publicKeyJwk is required.");
    }
    const verifiedPersonId: string = res.locals.verifiedPersonId;
    const result = await unlockInvitedGroups(
      verifiedPersonId,
      publicKeyJwk,
      deviceLabel,
      { personId: verifiedPersonId, kid: res.locals.verifiedKeyKid }
    );
    await persistIdempotency(req.params.groupId || null, verifiedPersonId, res, 200, result);
    return res.status(200).json(result);
  } catch (error) {
    return sendErrorResponse(res, error);
  }
};
