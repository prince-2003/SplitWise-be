import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import { runInTransaction } from '@/utils/db';
import { createMockSession } from './helpers/testUtils';

const labelled = (label: string, message = label): any => {
  const err: any = new Error(message);
  err.errorLabels = [label];
  err.hasErrorLabel = (l: string) => l === label;
  return err;
};

/** Mock sessions whose commit fails per a script (shared across sessions). */
function mockSessions(t: any, commitScript: Array<'unknown' | 'transient' | 'ok'> = []) {
  const sessions: ReturnType<typeof createMockSession>[] = [];
  let commitCalls = 0;
  t.mock.method(mongoose, 'startSession', async () => {
    const s = createMockSession();
    const origCommit = s.commitTransaction;
    s.commitTransaction = async () => {
      const step = commitScript[commitCalls] ?? 'ok';
      commitCalls += 1;
      if (step === 'unknown') {
        // Driver leaves the session in a committed state after an unknown result.
        s.inTx = false;
        throw labelled('UnknownTransactionCommitResult', 'connection reset during commit');
      }
      if (step === 'transient') {
        throw labelled('TransientTransactionError', 'commit write conflict');
      }
      await origCommit();
    };
    sessions.push(s);
    return s as any;
  });
  return { sessions, commitCalls: () => commitCalls };
}

describe('utils/db runInTransaction retry semantics', () => {
  it('retries ONLY the commit on UnknownTransactionCommitResult (callback runs once)', async (t) => {
    const m = mockSessions(t, ['unknown', 'ok']);
    let runs = 0;
    const res = await runInTransaction(async () => {
      runs += 1;
      return 'created';
    });
    assert.equal(res, 'created');
    assert.equal(runs, 1);
    assert.equal(m.commitCalls(), 2);
    assert.equal(m.sessions.length, 1);
    assert.equal(m.sessions[0].committed, 1);
    assert.equal(m.sessions[0].aborted, 0);
    assert.equal(m.sessions[0].ended, 1);
  });

  it('re-runs the callback on TransientTransactionError thrown by the callback', async (t) => {
    const m = mockSessions(t);
    let runs = 0;
    const res = await runInTransaction(async () => {
      runs += 1;
      if (runs === 1) throw labelled('TransientTransactionError', 'NoSuchTransaction');
      return 'ok';
    });
    assert.equal(res, 'ok');
    assert.equal(runs, 2);
    assert.equal(m.sessions.length, 2);
    assert.equal(m.sessions[0].aborted, 1);
    assert.equal(m.sessions[0].ended, 1);
    assert.equal(m.sessions[1].committed, 1);
    assert.equal(m.sessions[1].ended, 1);
  });

  it('re-runs the callback when commit itself fails with TransientTransactionError', async (t) => {
    const m = mockSessions(t, ['transient', 'ok']);
    let runs = 0;
    const res = await runInTransaction(async () => {
      runs += 1;
      return runs;
    });
    assert.equal(res, 2);
    assert.equal(runs, 2);
    assert.equal(m.commitCalls(), 2);
    assert.equal(m.sessions[0].aborted, 1);
    assert.equal(m.sessions[1].committed, 1);
  });

  it('surfaces a persistent UnknownTransactionCommitResult after bounded commit attempts without re-running the callback', async (t) => {
    const m = mockSessions(t, Array(20).fill('unknown'));
    let runs = 0;
    await assert.rejects(
      () =>
        runInTransaction(async () => {
          runs += 1;
          return 'x';
        }),
      (err: any) => err.hasErrorLabel('UnknownTransactionCommitResult')
    );
    assert.equal(runs, 1);
    assert.equal(m.commitCalls(), 4);
    assert.equal(m.sessions.length, 1);
    assert.equal(m.sessions[0].aborted, 0, 'must not abort after an unknown commit outcome');
    assert.equal(m.sessions[0].ended, 1);
  });

  it('spreads retries out, so transactions that collided do not collide again in step', async (t) => {
    const delays: number[] = [];
    const realSetTimeout = global.setTimeout;
    t.mock.method(global, 'setTimeout', ((fn: () => void, ms: number) => {
      delays.push(ms);
      return realSetTimeout(fn, 0);
    }) as any);
    const firstDelay = async (random: number) => {
      t.mock.method(Math, 'random', () => random);
      mockSessions(t, ['transient', 'ok']);
      delays.length = 0;
      await runInTransaction(async () => 'ok');
      return delays[0];
    };
    assert.notEqual(await firstDelay(0), await firstDelay(0.9));
  });

  it('does not retry non-transient callback errors', async (t) => {
    const m = mockSessions(t);
    let runs = 0;
    await assert.rejects(
      () =>
        runInTransaction(async () => {
          runs += 1;
          throw new Error('Fatal');
        }),
      /Fatal/
    );
    assert.equal(runs, 1);
    assert.equal(m.sessions[0].aborted, 1);
    assert.equal(m.sessions[0].ended, 1);
    assert.equal(m.commitCalls(), 0);
  });
});
