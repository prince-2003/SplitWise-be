import { randomBytes } from 'crypto';
import { EmailVerification } from '@/models/emailVerification';
import {
  EMAIL_PROOF_TTL_MS,
  hashEmailForVerification,
  hashEmailProofToken,
} from '@/services/emailVerification';

/**
 * Test fixture: stores a live emailProofToken for `email` (as if the user had just entered the
 * emailed code) and returns it. Requires an installed InMemoryMongoStore.
 */
export async function seedEmailProof(
  email: string,
  purpose: 'sign_in' | 'verify_email' | 'group_recovery' | 'delete_account' = 'sign_in'
): Promise<string> {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + EMAIL_PROOF_TTL_MS);
  await EmailVerification.findOneAndUpdate(
    { emailHash: hashEmailForVerification(email), purpose },
    {
      $set: {
        codeHash: null,
        codeExpiresAt: null,
        attempts: 0,
        proofTokenHash: hashEmailProofToken(token),
        proofExpiresAt: expiresAt,
        expiresAt,
      },
    },
    { upsert: true }
  );
  return token;
}

/** A proof from the account's main inbox that allows deleting it. */
export const seedDeletionProof = (email: string) => seedEmailProof(`${email} ${email}`, 'delete_account');
