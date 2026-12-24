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
  purpose: 'sign_in' | 'verify_email' | 'group_recovery' = 'sign_in'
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
