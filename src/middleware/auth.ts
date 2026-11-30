import { Request, Response, NextFunction } from 'express';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { generateToken, hashToken, safeEqualHash } from '@/utils/crypto';

/**
 * Verifies the x-group-secret header matches the group's stored secret.
 * Attach this to any route that modifies a group (expenses, members, settlements).
 */
export const verifyGroupSecret = async (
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

    const secret = req.headers['x-group-secret'] as string | undefined;
    if (!secret) {
      res.status(401).json({
        message: 'Missing x-group-secret header. Use your group invite link to get the secret.',
      });
      return;
    }

    const group = await Group.findById(groupId).select('groupSecret').lean();
    if (!group) {
      res.status(404).json({ message: 'Group not found.' });
      return;
    }

    if (group.groupSecret !== secret) {
      res.status(403).json({
        message: 'Invalid group secret. Make sure you are using the correct invite link.',
      });
      return;
    }

    next();
  } catch {
    res.status(500).json({ message: 'Error verifying group access.' });
  }
};

/**
 * Verifies the x-person-token header by hashing it with SHA-256 and comparing
 * against Balance.personTokenHash (the plaintext token is never stored in DB).
 */
export const verifyPersonToken = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const groupId = req.params.groupId;
    const token = req.headers['x-person-token'] as string | undefined;

    if (!token) {
      res.status(401).json({
        message: 'Missing x-person-token header. Claim your one-time invite token first.',
      });
      return;
    }

    const incomingHash = hashToken(token);
    const balance = await Balance.findOne({
      group: groupId,
      personTokenHash: incomingHash,
    }).lean();

    if (!balance || !balance.personTokenHash || !safeEqualHash(incomingHash, balance.personTokenHash)) {
      res.status(403).json({ message: 'Invalid or already-rotated person token.' });
      return;
    }

    res.locals.verifiedPersonId = balance.person.toString();
    res.locals.balanceId = balance._id.toString();
    next();
  } catch {
    res.status(500).json({ message: 'Error verifying person token.' });
  }
};

/**
 * Rotates the user's private personToken after a verified mutation,
 * storing only the new SHA-256 hash in DB and returning the new plaintext token
 * in the `x-next-person-token` response header.
 */
export const rotatePersonToken = async (
  balanceId: string | undefined,
  res: Response
): Promise<void> => {
  if (!balanceId) return;
  const nextToken = generateToken();
  await Balance.findByIdAndUpdate(balanceId, {
    personTokenHash: hashToken(nextToken),
  });
  res.setHeader('x-next-person-token', nextToken);
};
