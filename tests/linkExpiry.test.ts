import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Balance } from '@/models/balance';
import { createDeviceLinkToken } from '@/services/group/devices';

const minutesLeft = (at: Date) => Math.round((at.getTime() - Date.now()) / 60_000);

describe('device link lifetime', () => {
  it('gives an owner recovery link 15 minutes, to cover the emailed code', async (t) => {
    t.mock.method(Balance, 'findOneAndUpdate', (async () => ({})) as any);
    const owner = await createDeviceLinkToken('g1', 'p1', false);
    assert.equal(minutesLeft(owner.expiresAt), 15);
  });

  it("keeps a member's own links at 5 minutes", async (t) => {
    t.mock.method(Balance, 'findOneAndUpdate', (async () => ({})) as any);
    assert.equal(minutesLeft((await createDeviceLinkToken('g1', 'p1', true, 'kid')).expiresAt), 5);
    assert.equal(minutesLeft((await createDeviceLinkToken('g1', 'p1', false, 'kid')).expiresAt), 5);
  });
});
