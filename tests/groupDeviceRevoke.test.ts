import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import mongoose from 'mongoose';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId, TestKeyPair, waitFor } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';
import { Balance } from '@/models/balance';
import { Person } from '@/models/user';

type Actor = { personId: string; keyPair: TestKeyPair };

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

async function signedFetch(baseUrl: string, method: string, apiPath: string, actor: Actor, body?: unknown) {
  const nonce = `n-${newObjectId()}`;
  const timestamp = String(Date.now());
  const rawBody = body !== undefined ? JSON.stringify(body) : '';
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
  const keyPair = generateTestKeyPair();
  const res = await fetch(`${baseUrl}/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name,
      email,
      publicKeyJwk: keyPair.publicKeyJwk,
      emailProofToken: await seedEmailProof(email),
    }),
  });
  assert.equal(res.status, 201);
  const data: any = await res.json();
  return { personId: data._id, keyPair };
}

const hasKid = (entries: any[] | undefined, kid: string) =>
  (entries ?? []).some((e: any) => e?.kid === kid);

describe('DELETE /groups/:groupId/devices/:kid trust boundary', () => {
  it('group-only key cannot remove account-trusted keys but can manage group-only keys; trusted callers unchanged', async (t) => {
    const db = new InMemoryMongoStore();
    const { baseUrl, close } = await bootRealApp(t, db);

    try {
      // Bob (victim) is a fully registered user who owns the group -> his key is account-trusted
      const bob = await signup(baseUrl, 'Bob', 'bob-gdr@splitr.app');
      const g = await signedFetch(baseUrl, 'POST', '/groups', bob, {
        name: 'Trip',
        category: 'trip',
        members: [
          { name: 'Bob', email: 'bob-gdr@splitr.app' },
          { name: 'Carol', email: 'carol-gdr@splitr.app' },
        ],
      });
      assert.equal(g.status, 201);
      const groupId: string = g.json.group._id;
      const groupSecret: string = g.json.groupSecret;

      // A group-only key lands on Bob's seat via a recovery-style link (deviceLinkTrusted: false)
      const issueGroupOnlyKey = async (label: string): Promise<{ actor: Actor; kid: string }> => {
        const link = await signedFetch(baseUrl, 'POST', `/groups/${groupId}/devices/link`, bob, {});
        assert.equal(link.status, 200, JSON.stringify(link.json));
        await Balance.updateOne({ group: groupId, person: bob.personId }, { $set: { deviceLinkTrusted: false } });
        const kp = generateTestKeyPair();
        const done = await fetch(`${baseUrl}/groups/${groupId}/devices/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-group-secret': groupSecret },
          body: JSON.stringify({ linkToken: link.json.linkToken, deviceLabel: label, publicKeyJwk: kp.publicKeyJwk }),
        });
        assert.equal(done.status, 200, await done.text());
        return { actor: { personId: bob.personId, keyPair: kp }, kid: kp.kid };
      };

      const attacker = await issueGroupOnlyKey('Attacker');
      const bal0: any = await Balance.findOne({ group: groupId, person: bob.personId }).lean();
      const attackerEntry = bal0.publicKeys.find((e: any) => e.kid === attacker.kid);
      assert.equal(attackerEntry?.trustedForAccount, false, 'setup: attacker key must be group-only');
      assert.ok(hasKid(bal0.publicKeys, bob.keyPair.kid), 'setup: trusted key present in group');

      // 1. Group-only key -> revoke account-trusted key -> 403, key intact on Balance + Person
      const denied = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/devices/${bob.keyPair.kid}`, attacker.actor);
      assert.equal(denied.status, 403);
      assert.equal(denied.json.message, 'Verify this device to remove a trusted device.');
      const bal1: any = await Balance.findOne({ group: groupId, person: bob.personId }).lean();
      assert.ok(hasKid(bal1.publicKeys, bob.keyPair.kid));
      const person1: any = await Person.findById(bob.personId).lean();
      assert.ok(hasKid(person1.publicKeys, bob.keyPair.kid));

      // 2. Group-only key -> revoke another group-only key in the same group -> 204
      const other = await issueGroupOnlyKey('Other group-only');
      const okGroupOnly = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/devices/${other.kid}`, attacker.actor);
      assert.equal(okGroupOnly.status, 204);
      const bal2: any = await Balance.findOne({ group: groupId, person: bob.personId }).lean();
      assert.equal(hasKid(bal2.publicKeys, other.kid), false);
      assert.ok(hasKid(bal2.publicKeys, bob.keyPair.kid));
      const person2: any = await Person.findById(bob.personId).lean();
      assert.ok(hasKid(person2.publicKeys, bob.keyPair.kid));

      // 3. Trusted caller keeps today's behavior: can revoke the group-only key ...
      const trustedRevoke = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/devices/${attacker.kid}`, bob);
      assert.equal(trustedRevoke.status, 204);
      const bal3: any = await Balance.findOne({ group: groupId, person: bob.personId }).lean();
      assert.equal(hasKid(bal3.publicKeys, attacker.kid), false);

      // ... and its own trusted key (removed from Person.publicKeys when not in any other group)
      const selfRevoke = await signedFetch(baseUrl, 'DELETE', `/groups/${groupId}/devices/${bob.keyPair.kid}`, bob);
      assert.equal(selfRevoke.status, 204);
      const bal4: any = await Balance.findOne({ group: groupId, person: bob.personId }).lean();
      assert.equal(hasKid(bal4.publicKeys, bob.keyPair.kid), false);
      const person4: any = await Person.findById(bob.personId).lean();
      assert.equal(hasKid(person4.publicKeys, bob.keyPair.kid), false);
    } finally {
      await close();
    }
  });
});
