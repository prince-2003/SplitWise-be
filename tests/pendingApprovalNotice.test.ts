import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { clearPendingApprovalsForPerson } from '@/services/deviceAuth';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { newObjectId } from './helpers/testUtils';

describe('a pending approval replaced by another sign-in', () => {
  it('reads as completed to the device that signed in, and expired to any other', async (t) => {
    const db = new InMemoryMongoStore();
    db.install(t);
    const personId = newObjectId();
    const [own, other] = [newObjectId(), newObjectId()];
    const pending = (_id: string, kid: string) => ({
      _id,
      person: personId,
      kind: 'approval',
      status: 'pending',
      kid,
    });
    db.collections.deviceAuthRequests.push(pending(own, 'kid-signing-in'), pending(other, 'kid-waiting'));
    const sent: Record<string, string> = {};
    t.mock.method(wsMod, 'notifyApprovalResolved', (id: string, payload: { status: string }) => {
      sent[id] = payload.status;
      return true;
    });
    t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);

    await clearPendingApprovalsForPerson(personId, { personId, kid: 'kid-signing-in' });

    assert.deepEqual(sent, { [own]: 'completed', [other]: 'expired' });
  });
});
