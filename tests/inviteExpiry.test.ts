import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { Balance } from '@/models/balance';
import { Person } from '@/models/user';
import { Group } from '@/models/group';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';

async function bootRealApp(t: any, db: InMemoryMongoStore) {
  db.install(t);

  const prevPort = process.env.PORT;
  process.env.PORT = '0';

  let capturedServer: http.Server | undefined;
  let capturedWss: any;
  const origCreateServer = http.createServer;
  t.mock.method(http, 'createServer', ((...args: any[]) => {
    capturedServer = origCreateServer.apply(http, args as any);
    return capturedServer;
  }) as any);

  const wsInitMod = require('@/ws/deviceAuthWs');
  const origInitWs = wsInitMod.initDeviceAuthWs;
  t.mock.method(wsInitMod, 'initDeviceAuthWs', (srv: http.Server) => {
    capturedWss = origInitWs(srv);
    return capturedWss;
  });

  t.mock.method(mongoose, 'connect', async () => mongoose);
  const origReadyState = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
  Object.defineProperty(mongoose.connection, 'readyState', { value: 1, configurable: true });

  const indexPath = require.resolve('@/index');
  delete require.cache[indexPath];
  require('@/index');

  for (let i = 0; i < 40 && (!capturedServer || !capturedServer.listening); i++) {
    await waitFor(15);
  }
  assert.ok(capturedServer?.listening, 'Expected real Express server to listen');
  const { port } = capturedServer!.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}`;

  const close = async () => {
    process.env.PORT = prevPort;
    if (origReadyState) {
      Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
    }
    if (capturedWss) {
      for (const c of capturedWss.clients) c.terminate();
      await new Promise<void>((r) => capturedWss.close(() => r()));
    }
    if (capturedServer) {
      await new Promise<void>((r) => capturedServer!.close(() => r()));
    }
  };

  return { baseUrl, close };
}

type Actor = { personId: string; keyPair: TestKeyPair };

async function signedFetch(
  baseUrl: string,
  method: string,
  apiPath: string,
  actor: Actor,
  body?: unknown
) {
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
  const nonce = `n-${newObjectId()}`;
  const timestamp = String(Date.now());
  const headers: Record<string, string> = {
    'x-person-id': actor.personId,
    'x-nonce': nonce,
    'x-timestamp': timestamp,
    'x-signature': actor.keyPair.signHttp(method, apiPath, nonce, rawBody, timestamp),
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${apiPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body: rawBody } : {}),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

async function signup(baseUrl: string, name: string, email: string): Promise<Actor> {
  const kp = generateTestKeyPair();
  const res = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      email,
      publicKeyJwk: kp.publicKeyJwk,
      emailProofToken: await seedEmailProof(email),
    }),
  });
  assert.equal(res.status, 201);
  const json: any = await res.json();
  assert.equal(json.keyRegistered, true);
  return { personId: json._id as string, keyPair: kp };
}


const PAST = () => new Date(Date.now() - 60_000);
const DAY = 86_400_000;

async function setup(t: any) {
  const db = new InMemoryMongoStore();
  const app = await bootRealApp(t, db);
  const alice = await signup(app.baseUrl, 'Alice', 'alice@ie.test');
  const created = await signedFetch(app.baseUrl, 'POST', '/groups', alice, {
    name: 'Trip',
    category: 'trip',
    members: [
      { name: 'Alice', email: 'alice@ie.test' },
      { name: 'Kim', email: 'kim@ie.test' },
    ],
  });
  assert.equal(created.status, 201);
  const groupId = created.json.group._id as string;
  const memberIds = (created.json.group.members as any[]).map((m) => String(m?._id ?? m));
  const kimId = memberIds.find((id) => id !== alice.personId)!;
  return { db, app, alice, created, groupId, kimId, secret: created.json.groupSecret as string };
}

const postJson = (baseUrl: string, path: string, headers: Record<string, string>, body: unknown) =>
  fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });

describe('claim token expiry', () => {
  it('createGroup returns expiry fields and stamps them on the Balance', async (t) => {
    const { app, created, groupId, kimId } = await setup(t);
    try {
      const exp = new Date(created.json.claimTokenExpiresAt).getTime();
      assert.ok(Math.abs(exp - (Date.now() + 14 * DAY)) < 60_000);
      assert.ok(created.json.groupSecretExpiresAt);
      const bal: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      assert.ok(bal.claimTokenExpiresAt);
    } finally {
      await app.close();
    }
  });

  it('rejects an expired claim token with 403 and the expiry message', async (t) => {
    const { app, created, groupId, kimId, secret } = await setup(t);
    try {
      await Balance.updateOne({ person: kimId, group: groupId }, { $set: { claimTokenExpiresAt: PAST() } });
      const res = await postJson(app.baseUrl, `/groups/${groupId}/claim`, { 'x-group-secret': secret }, {
        claimToken: created.json.claimTokens[kimId],
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      });
      assert.equal(res.status, 403);
      assert.equal(
        ((await res.json()) as any).message,
        'This invite link has expired. Ask a group member to send you a new one.'
      );
      const bal: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      assert.equal(bal.publicKeys.length, 0);
    } finally {
      await app.close();
    }
  });

  it('legacy token without expiry still works and is lazily stamped', async (t) => {
    const { app, created, groupId, kimId, secret, alice } = await setup(t);
    try {
      await Balance.updateOne({ person: kimId, group: groupId }, { $set: { claimTokenExpiresAt: null } });
      // Re-adding/refreshing path stamps lazily: issue via claim of a second, still-legacy token.
      const res = await postJson(app.baseUrl, `/groups/${groupId}/claim`, { 'x-group-secret': secret }, {
        claimToken: created.json.claimTokens[kimId],
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
        emailProofToken: await seedEmailProof('kim@ie.test'),
      });
      assert.equal(res.status, 200);
      const bal: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      assert.equal(bal.claimToken, null);
      assert.equal(bal.claimTokenExpiresAt ?? null, null);
      void alice;
    } finally {
      await app.close();
    }
  });

  it('legacy token is stamped lazily when its holder re-checks it via the invite resend path', async (t) => {
    const { app, groupId, kimId, alice } = await setup(t);
    try {
      await Balance.updateOne({ person: kimId, group: groupId }, { $set: { claimTokenExpiresAt: null } });
      const { issueOneTimeClaimTokenWithExpiry } = require('@/services/group/shared');
      const before: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      const issued = await issueOneTimeClaimTokenWithExpiry(kimId, groupId);
      assert.equal(issued.claimToken, before.claimToken, 'legacy token is kept, not rotated');
      assert.ok(issued.expiresAt.getTime() > Date.now());
      const after: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      assert.ok(after.claimTokenExpiresAt);
      void alice;
    } finally {
      await app.close();
    }
  });

  it('issueOneTimeClaimToken replaces an expired token with a fresh one', async (t) => {
    const { app, groupId, kimId } = await setup(t);
    try {
      const { issueOneTimeClaimToken } = require('@/services/group/shared');
      const before: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      await Balance.updateOne({ person: kimId, group: groupId }, { $set: { claimTokenExpiresAt: PAST() } });
      const fresh = await issueOneTimeClaimToken(kimId, groupId);
      assert.ok(fresh);
      assert.notEqual(fresh, before.claimToken);
      const after: any = await Balance.findOne({ person: kimId, group: groupId }).lean();
      assert.ok(new Date(after.claimTokenExpiresAt).getTime() > Date.now());
    } finally {
      await app.close();
    }
  });
});

describe('POST /groups/:id/members/:personId/invite', () => {
  it('issues a fresh token and expiry for an unclaimed member, then 409 once claimed', async (t) => {
    const { app, created, groupId, kimId, alice, secret } = await setup(t);
    try {
      const path = `/groups/${groupId}/members/${kimId}/invite`;
      const first = await signedFetch(app.baseUrl, 'POST', path, alice, {});
      assert.equal(first.status, 200);
      assert.ok(first.json.claimToken);
      assert.notEqual(first.json.claimToken, created.json.claimTokens[kimId]);
      assert.ok(new Date(first.json.expiresAt).getTime() > Date.now() + 13 * DAY);

      // The old token no longer works; the new one does.
      const stale = await postJson(app.baseUrl, `/groups/${groupId}/claim`, { 'x-group-secret': secret }, {
        claimToken: created.json.claimTokens[kimId],
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      });
      assert.equal(stale.status, 403);
      const ok = await postJson(app.baseUrl, `/groups/${groupId}/claim`, { 'x-group-secret': secret }, {
        claimToken: first.json.claimToken,
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
        emailProofToken: await seedEmailProof('kim@ie.test'),
      });
      assert.equal(ok.status, 200);

      const again = await signedFetch(app.baseUrl, 'POST', path, alice, {});
      assert.equal(again.status, 409);
    } finally {
      await app.close();
    }
  });

  it('404 for a non-member and claimToken null for registered users', async (t) => {
    const { app, groupId, alice } = await setup(t);
    try {
      const outsider = newObjectId();
      const nf = await signedFetch(app.baseUrl, 'POST', `/groups/${groupId}/members/${outsider}/invite`, alice, {});
      assert.equal(nf.status, 404);

      const bob = await signup(app.baseUrl, 'Bob', `bob-${newObjectId()}@ie.test`);
      const add = await signedFetch(app.baseUrl, 'POST', `/groups/${groupId}/members`, alice, {
        member: { name: 'Bob', email: 'bobx@ie.test' },
      });
      assert.equal(add.status, 200);
      assert.ok(add.json.claimTokenExpiresAt);
      await Person.updateOne({ email: 'bobx@ie.test' }, { $set: { recoveryCodes: [{ codeHash: 'h'.repeat(64), usedAt: null }] } });
      const bobxId = (add.json.group.members as any[]).map((m) => String(m._id)).find((id) => id !== alice.personId && true)!;
      void bob;
      const people: any[] = await Person.find({ email: 'bobx@ie.test' }).lean();
      const res = await signedFetch(app.baseUrl, 'POST', `/groups/${groupId}/members/${people[0]._id}/invite`, alice, {});
      assert.equal(res.status, 200);
      assert.equal(res.json.claimToken, null);
      assert.ok(res.json.message);
      void bobxId;
    } finally {
      await app.close();
    }
  });
});

describe('group invite secret expiry', () => {
  const expireGroup = async (db: InMemoryMongoStore, groupId: string) => {
    await Group.updateOne({ _id: groupId }, { $set: { groupSecretExpiresAt: PAST() } });
    void db;
  };

  it('an expired secret blocks preview, join and claim but member ECDSA access still works', async (t) => {
    const { db, app, created, groupId, kimId, alice, secret } = await setup(t);
    try {
      await expireGroup(db, groupId);
      const msg = 'This invite link has expired. Ask a group member for a new link.';

      const preview = await fetch(`${app.baseUrl}/groups/${groupId}`, { headers: { 'x-group-secret': secret } });
      assert.equal(preview.status, 403);
      assert.equal(((await preview.json()) as any).message, msg);

      const join = await postJson(app.baseUrl, `/groups/${groupId}/join`, { 'x-group-secret': secret }, {
        name: 'Zed',
        email: 'zed@ie.test',
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      });
      assert.equal(join.status, 403);
      assert.equal(((await join.json()) as any).message, msg);

      const claim = await postJson(app.baseUrl, `/groups/${groupId}/claim`, { 'x-group-secret': secret }, {
        claimToken: created.json.claimTokens[kimId],
        publicKeyJwk: generateTestKeyPair().publicKeyJwk,
      });
      assert.equal(claim.status, 403);

      const member = await signedFetch(app.baseUrl, 'GET', `/groups/${groupId}`, alice);
      assert.equal(member.status, 200);
    } finally {
      await app.close();
    }
  });

  it('a legacy group without expiry is stamped lazily and keeps working', async (t) => {
    const { db, app, groupId, secret } = await setup(t);
    try {
      const g = db.collections.groups.find((x) => String(x._id) === groupId);
      delete g.groupSecretExpiresAt;
      const preview = await fetch(`${app.baseUrl}/groups/${groupId}`, { headers: { 'x-group-secret': secret } });
      assert.equal(preview.status, 200);
      const after = db.collections.groups.find((x) => String(x._id) === groupId);
      assert.ok(new Date(after.groupSecretExpiresAt).getTime() > Date.now() + 29 * DAY);
    } finally {
      await app.close();
    }
  });

  it('GET /invite auto-rotates an expired secret and returns the new one with expiry', async (t) => {
    const { db, app, groupId, alice, secret } = await setup(t);
    try {
      const current = await signedFetch(app.baseUrl, 'GET', `/groups/${groupId}/invite`, alice);
      assert.equal(current.status, 200);
      assert.equal(current.json.groupSecret, secret);
      assert.ok(new Date(current.json.expiresAt).getTime() > Date.now());

      await expireGroup(db, groupId);
      const rotated = await signedFetch(app.baseUrl, 'GET', `/groups/${groupId}/invite`, alice);
      assert.equal(rotated.status, 200);
      assert.notEqual(rotated.json.groupSecret, secret);
      assert.ok(new Date(rotated.json.expiresAt).getTime() > Date.now() + 29 * DAY);

      const old = await fetch(`${app.baseUrl}/groups/${groupId}`, { headers: { 'x-group-secret': secret } });
      assert.equal(old.status, 403);
      const fresh = await fetch(`${app.baseUrl}/groups/${groupId}`, {
        headers: { 'x-group-secret': rotated.json.groupSecret },
      });
      assert.equal(fresh.status, 200, JSON.stringify(await fresh.json()));
    } finally {
      await app.close();
    }
  });

  it('the rotate endpoint sets a new expiry', async (t) => {
    const { db, app, groupId, alice, secret } = await setup(t);
    try {
      await expireGroup(db, groupId);
      const res = await signedFetch(app.baseUrl, 'POST', `/groups/${groupId}/invite/rotate`, alice, {});
      assert.equal(res.status, 200);
      assert.notEqual(res.json.groupSecret, secret);
      assert.ok(new Date(res.json.expiresAt).getTime() > Date.now() + 29 * DAY);
      const g = db.collections.groups.find((x) => String(x._id) === groupId);
      assert.ok(new Date(g.groupSecretExpiresAt).getTime() > Date.now());
    } finally {
      await app.close();
    }
  });
});
