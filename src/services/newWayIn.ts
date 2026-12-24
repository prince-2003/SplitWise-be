import { Person } from '@/models/user';
import { PasskeyProof, verifyPasskeyConfirm } from '@/services/passkey';
import { approveChange } from '@/services/recoveryEmail';
import { runInTransaction } from '@/utils/db';
import { NotFoundError } from '@/utils/errors';

/**
 * A signed-in device may set up the first passkey and the first backup codes by itself. After that,
 * another passkey or new codes also need an existing passkey or an emailed code: otherwise whoever holds
 * an unlocked device for a minute could keep a way in, or replace the owner's. Uses the proof up.
 */
export async function approveNewWayIn(
  personId: string,
  action: 'add_passkey' | 'new_backup_codes',
  proof: { emailProofToken?: string; passkeyProof?: PasskeyProof } = {},
  originHeader?: string
): Promise<void> {
  const person = await Person.findById(personId)
    .select('email emailVerifiedAt recoveryEmail recoveryEmailAddedAt passkeys.credentialId recoveryCodes.usedAt')
    .lean();
  if (!person) throw new NotFoundError('Account not found.');
  const existing = action === 'add_passkey' ? person.passkeys : person.recoveryCodes;
  if (!existing?.length) return;
  if (proof.passkeyProof) return verifyPasskeyConfirm(personId, proof.passkeyProof, originHeader);
  await runInTransaction(await approveChange(person, action, proof.emailProofToken));
}
