import { Request, Response } from "express";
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
    const result = await getDeviceApprovalStatus(req.params.requestId);
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const listPendingDeviceApprovalsHandler = async (
  _req: Request,
  res: Response
) => {
  try {
    const list = await listPendingDeviceApprovals(res.locals.verifiedPersonId);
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
    const action = req.body?.action === "deny" ? "deny" : "approve";
    const result = await respondToDeviceApproval(
      req.params.requestId,
      res.locals.verifiedPersonId,
      action
    );
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};

export const createAccountLinkHandler = async (
  _req: Request,
  res: Response
) => {
  try {
    const result = await createAccountLink(res.locals.verifiedPersonId);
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
  _req: Request,
  res: Response
) => {
  try {
    const devices = await listAccountDevices(res.locals.verifiedPersonId);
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
    const { kid } = req.params;
    await revokeAccountDevice(res.locals.verifiedPersonId, kid);
    res.status(204).send();
  } catch (err) {
    res.status(404).json({ message: (err as Error).message });
  }
};

export const unlockInvitedGroupsHandler = async (
  req: Request,
  res: Response
) => {
  try {
    const { publicKeyJwk, deviceLabel } = req.body || {};
    if (!publicKeyJwk) {
      return res.status(400).json({ message: "publicKeyJwk is required." });
    }
    const result = await unlockInvitedGroups(
      res.locals.verifiedPersonId,
      publicKeyJwk,
      deviceLabel
    );
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ message: (err as Error).message });
  }
};
