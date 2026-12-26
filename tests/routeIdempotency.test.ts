import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { authenticateAccountDevice, authenticateGroupDevice, authenticateGroupDeviceWithGroup } from '@/middleware/auth/deviceSignature';
import { optionalTrustedAccountDevice } from '@/middleware/auth/groupAccess';
import { enforceIdempotency } from '@/middleware/auth/idempotency';
import expenseRouter from '@/routers/expense';
import groupRouter from '@/routers/group';
import passkeyRouter from '@/routers/passkey';
import recoveryCodesRouter from '@/routers/recoveryCodes';
import userRouter from '@/routers/user';

const SIGNED: unknown[] = [
  authenticateAccountDevice,
  authenticateGroupDevice,
  authenticateGroupDeviceWithGroup,
  optionalTrustedAccountDevice,
];
// Safe to replay without it: a second join is a 409, and a claim token works once.
const EXEMPT = ['post /:groupId/join', 'post /:groupId/claim'];

// Signed writes get their replay protection from enforceIdempotency, not from the nonce check.
describe('every signed write route blocks replays', () => {
  it('has enforceIdempotency', () => {
    let checked = 0;
    const missing: string[] = [];
    for (const router of [expenseRouter, groupRouter, passkeyRouter, recoveryCodesRouter, userRouter]) {
      for (const { route } of (router as any).stack) {
        if (!route) continue;
        const handlers = route.stack.map((l: any) => l.handle);
        const methods = Object.keys(route.methods).filter((m) => m !== 'get');
        if (!methods.length || !handlers.some((h: unknown) => SIGNED.includes(h))) continue;
        checked++;
        const id = `${methods[0]} ${route.path}`;
        if (!handlers.includes(enforceIdempotency) && !EXEMPT.includes(id)) missing.push(id);
      }
    }
    assert.ok(checked > 40, `only ${checked} routes found`);
    assert.deepEqual(missing, []);
  });
});
