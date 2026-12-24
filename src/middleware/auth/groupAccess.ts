import { Request, Response, NextFunction } from 'express';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { Group } from '@/models/group';
import { getSyntheticApproval } from '@/services/deviceAuth/approvals';
import { GROUP_INVITE_EXPIRED_MESSAGE, newGroupInviteExpiry } from '@/utils/inviteExpiry';
import { safeStringEqual, sha256Hex } from '@/utils/crypto';
import { logger, serializeError, updateTraceContext } from '@/utils/logger';
import { TRUSTED_DEVICE_REQUIRED_MESSAGE } from '@contract/index';
import { authenticateAccountDevice, authenticateGroupDevice } from './deviceSignature';

const authLogger = logger.child({ component: 'auth' });

/**
 * Verifies the x-group-secret header matches the group's stored secret.
 * Attaches sanitized `res.locals.group` (without `groupSecret`) and `res.locals.inviteSecretVerified = true`.
 */
export const verifyInviteSecret = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const groupId = req.params.groupId;
    if (!groupId) {
      res.status(400).json({ message: 'Group ID is required.' });
      return;
    }

    updateTraceContext({ groupId });

    const secret = req.headers['x-group-secret'] as string | undefined;
    if (!secret) {
      authLogger.warn('auth.invite_secret.missing', { groupId });
      res.status(401).json({
        message: 'Missing x-group-secret header. Use your group invite link to get the secret.',
      });
      return;
    }

    const group = await Group.findById(groupId).select('+groupSecret').lean();
    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    if (!group.groupSecret || !safeStringEqual(group.groupSecret, secret)) {
      authLogger.warn('auth.invite_secret.mismatch', { groupId });
      res.status(403).json({
        message: 'Invalid group secret. Make sure you are using the correct invite link.',
      });
      return;
    }

    // Invite links are time-limited. Legacy groups without an expiry are stamped lazily so
    // existing links keep working for one more TTL. Member (ECDSA) access is unaffected.
    if (!group.groupSecretExpiresAt) {
      await Group.updateOne(
        { _id: groupId, groupSecretExpiresAt: { $in: [null] } },
        { $set: { groupSecretExpiresAt: newGroupInviteExpiry() } }
      );
    } else if (new Date(group.groupSecretExpiresAt).getTime() <= Date.now()) {
      authLogger.warn('auth.invite_secret.expired', { groupId });
      res.status(403).json({ message: GROUP_INVITE_EXPIRED_MESSAGE });
      return;
    }

    const { groupSecret: _stripped, ...sanitizedGroup } = group as typeof group & { groupSecret?: string };
    res.locals.group = sanitizedGroup;
    res.locals.inviteSecretVerified = true;
    next();
  } catch (err) {
    authLogger.error('auth.invite_secret.error', {
      groupId: req.params.groupId,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying group access.' });
  }
};

/**
 * Ensures the authenticated person is a current member of the target group.
 * Uses `res.locals.group` if already loaded, otherwise fetches from DB.
 */
export const requireGroupMember = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    let group = res.locals.group;
    if (!group) {
      const groupId = req.params.groupId;
      if (!groupId) {
        res.status(400).json({ message: 'Group ID is required.' });
        return;
      }
      updateTraceContext({ personId, groupId });
      group = await Group.findById(groupId).lean();
    } else if (group._id) {
      updateTraceContext({ personId, groupId: String(group._id) });
    }

    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    const isMember =
      Array.isArray(group.members) &&
      group.members.some((m: { toString(): string }) => m.toString() === personId);
    if (!isMember) {
      authLogger.warn('auth.group_member.forbidden', {
        groupId: String(group._id ?? req.params.groupId ?? ''),
        personId,
      });
      res.status(403).json({ message: 'You are not a member of this group.' });
      return;
    }

    res.locals.group = group;
    next();
  } catch (err) {
    authLogger.error('auth.group_member.error', {
      groupId: req.params.groupId,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying group membership.' });
  }
};

/**
 * Ensures the authenticated group member is the group owner (or legacy first member).
 * Must run after `requireGroupMember`.
 */
export const requireGroupOwner = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    const group =
      res.locals.group ??
      (req.params.groupId ? await Group.findById(req.params.groupId).lean() : null);
    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    const effectiveOwner = group.owner?.toString() || group.members?.[0]?.toString();
    if (!effectiveOwner || effectiveOwner !== personId) {
      authLogger.warn('auth.group_owner.forbidden', {
        groupId: String(group._id ?? req.params.groupId ?? ''),
        personId,
      });
      res.status(403).json({ message: 'Only the group owner can perform this action.' });
      return;
    }

    next();
  } catch (err) {
    authLogger.error('auth.group_owner.error', {
      groupId: req.params.groupId,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying group ownership.' });
  }
};

/**
 * Middleware factory ensuring that if `req.body?.[fieldName]` is provided, it matches the authenticated personId.
 */
export const requireSelfBodyField = (fieldName: string) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const personId: string | undefined = res.locals.auth?.personId ?? res.locals.verifiedPersonId;
    if (!personId) {
      res.status(401).json({ message: 'Authentication required.' });
      return;
    }

    const fieldValue = req.body?.[fieldName];
    if (fieldValue !== undefined && String(fieldValue) !== personId) {
      authLogger.warn('auth.self_body_field.forbidden', {
        personId,
        fieldName,
      });
      res.status(403).json({
        message: `You can only set ${fieldName} to your own person ID.`,
      });
      return;
    }

    next();
  };
};

/**
 * Used ONLY on `GET /groups/:groupId`: allows either a pre-claim invite preview (`x-group-secret`)
 * OR an authenticated group member (`authenticateGroupDevice` + `requireGroupMember`).
 */
export const allowMemberOrInviteSecret = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const hasDeviceHeaders = Boolean(
    req.headers['x-person-id'] !== undefined ||
      req.headers['x-nonce'] !== undefined ||
      req.headers['x-signature'] !== undefined
  );

  if (!hasDeviceHeaders) {
    await verifyInviteSecret(req, res, next);
    return;
  }

  let authSucceeded = false;
  await authenticateGroupDevice(req, res, () => {
    authSucceeded = true;
  });
  if (!authSucceeded) return;

  await requireGroupMember(req, res, next);
};

/**
 * For routes that also serve anonymous link holders (join / claim): when device signature headers
 * are present they must be a valid signature from a trusted ACCOUNT device (then
 * `res.locals.verifiedPersonId` / `verifiedKeyKid` identify the signer); without them the request
 * continues anonymously.
 */
export const optionalTrustedAccountDevice = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  const hasDeviceHeaders = Boolean(
    req.headers['x-person-id'] !== undefined ||
      req.headers['x-nonce'] !== undefined ||
      req.headers['x-signature'] !== undefined
  );
  if (!hasDeviceHeaders) {
    next();
    return;
  }
  let authSucceeded = false;
  await authenticateAccountDevice(req, res, () => {
    authSucceeded = true;
  });
  if (!authSucceeded) return;
  requireTrustedDevice(req, res, next);
};

/**
 * Ensures the verified ECDSA device key is trusted for account-wide operations
 * (prevents group-only or owner-recovered keys from unlocking/managing other groups).
 */
export const requireTrustedDevice = (
  _req: Request,
  res: Response,
  next: NextFunction
): void => {
  const trusted = res.locals.auth?.trustedForAccount ?? res.locals.verifiedKeyTrusted;
  if (!trusted) {
    authLogger.warn('auth.trusted_device.forbidden', {
      personId: res.locals.auth?.personId ?? res.locals.verifiedPersonId,
      kid: res.locals.auth?.kid ?? res.locals.verifiedKeyKid,
    });
    res.status(403).json({
      message: TRUSTED_DEVICE_REQUIRED_MESSAGE,
    });
    return;
  }
  next();
};

/**
 * Validates `x-poll-token` / `req.query.pollToken` for active `approval` DeviceAuthRequests.
 */
export const verifyPollToken = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const doc = await DeviceAuthRequest.findById(req.params.requestId).lean();
    const synthetic = !doc ? getSyntheticApproval(req.params.requestId) : null;
    const activePollHash =
      doc &&
      doc.kind === 'approval' &&
      new Date(doc.expiresAt) >= new Date() &&
      doc.pollTokenHash
        ? doc.pollTokenHash
        : synthetic?.pollTokenHash;
    const prevPollHash =
      doc &&
      doc.kind === 'approval' &&
      new Date(doc.expiresAt) >= new Date() &&
      doc.previousPollTokenHash
        ? (doc.previousPollTokenHash as string)
        : synthetic?.previousPollTokenHash;

    if (activePollHash) {
      const headerToken =
        typeof req.headers['x-poll-token'] === 'string'
          ? req.headers['x-poll-token']
          : undefined;
      const trimmed = headerToken?.trim();
      const providedHash = trimmed ? sha256Hex(trimmed) : '';
      const matchesCurrent =
        Boolean(trimmed) && safeStringEqual(providedHash, activePollHash);
      const matchesPrevious =
        Boolean(trimmed) &&
        Boolean(prevPollHash) &&
        safeStringEqual(providedHash, prevPollHash as string);

      if (!matchesCurrent && !matchesPrevious) {
        authLogger.warn('auth.poll_token.mismatch', {
          requestId: req.params.requestId,
        });
        res.status(403).json({ message: 'Unauthorized device approval poll.' });
        return;
      }
    }

    res.locals.deviceAuthRequest = doc;
    next();
  } catch (err) {
    authLogger.error('auth.poll_token.error', {
      requestId: req.params.requestId,
      error: serializeError(err),
    });
    res.status(500).json({ message: 'Error verifying poll token.' });
  }
};
