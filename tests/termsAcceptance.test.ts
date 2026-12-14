import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createPersonHandler } from '@/controllers/user';
import { createUserSchema } from '@/middleware/validate';
import { Person } from '@/models/user';
import { exportMyData } from '@/services/user';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { createMockReq, createMockRes, generateTestKeyPair } from './helpers/testUtils';
import { seedEmailProof } from './helpers/emailProof';

const post = async (body: Record<string, unknown>) => {
  const res = createMockRes();
  await createPersonHandler(createMockReq({ body }), res as any);
  return res;
};

const stored = async (email: string) =>
  (await Person.findOne({ email }).lean()) as any;

describe('terms acceptance recording (POST /users)', () => {
  it('a new account stores the accepted version and date', async (t) => {
    new InMemoryMongoStore().install(t);
    const kp = generateTestKeyPair();
    const res = await post({
      name: 'Ann',
      email: 'ann@terms.test',
      publicKeyJwk: kp.publicKeyJwk,
      acceptedTermsVersion: '2026-05-01',
      emailProofToken: await seedEmailProof('ann@terms.test'),
    });
    assert.equal(res.statusCode, 201);
    const p = await stored('ann@terms.test');
    assert.equal(p.termsAcceptedVersion, '2026-05-01');
    assert.ok(p.termsAcceptedAt instanceof Date);
  });

  it('an unauthenticated request for an existing email does not change it and looks identical', async (t) => {
    new InMemoryMongoStore().install(t);
    const kp = generateTestKeyPair();
    await post({
      name: 'Bea',
      email: 'bea@terms.test',
      publicKeyJwk: kp.publicKeyJwk,
      acceptedTermsVersion: '2026-05-01',
      emailProofToken: await seedEmailProof('bea@terms.test'),
    });
    const before = await stored('bea@terms.test');

    const attacker = generateTestKeyPair();
    const withField = await post({
      name: 'Probe',
      email: 'bea@terms.test',
      publicKeyJwk: attacker.publicKeyJwk,
      acceptedTermsVersion: '2030-01-01',
    });
    const withoutField = await post({
      name: 'Probe',
      email: 'bea@terms.test',
      publicKeyJwk: attacker.publicKeyJwk,
    });
    const keyless = await post({
      name: 'Probe',
      email: 'bea@terms.test',
      acceptedTermsVersion: '2030-01-01',
    });

    for (const r of [withField, withoutField, keyless]) {
      assert.equal(r.statusCode, 201);
      assert.deepEqual(r.body, { keyRegistered: false });
    }
    const after = await stored('bea@terms.test');
    assert.equal(after.termsAcceptedVersion, '2026-05-01');
    assert.equal(after.termsAcceptedAt.getTime(), before.termsAcceptedAt.getTime());
  });

  it('a verified trusted device can record a newer version, but an older one never overwrites it', async (t) => {
    new InMemoryMongoStore().install(t);
    const kp = generateTestKeyPair();
    const base = { name: 'Cy', email: 'cy@terms.test', publicKeyJwk: kp.publicKeyJwk };
    await post({
      ...base,
      acceptedTermsVersion: '2026-05-01',
      emailProofToken: await seedEmailProof('cy@terms.test'),
    });

    const newer = await post({ ...base, acceptedTermsVersion: '2026-09-01' });
    assert.equal(newer.statusCode, 201);
    assert.equal((await stored('cy@terms.test')).termsAcceptedVersion, '2026-09-01');
    const stamp = (await stored('cy@terms.test')).termsAcceptedAt.getTime();

    const older = await post({ ...base, acceptedTermsVersion: '2026-01-01' });
    assert.equal(older.statusCode, 201);
    // Response shape is identical whether or not acceptance was recorded.
    assert.deepEqual(Object.keys(older.body as object).sort(), Object.keys(newer.body as object).sort());
    const p = await stored('cy@terms.test');
    assert.equal(p.termsAcceptedVersion, '2026-09-01');
    assert.equal(p.termsAcceptedAt.getTime(), stamp);
  });

  it('validation rejects a malformed version and accepts a missing one', () => {
    const ok = { name: 'D', email: 'd@terms.test' };
    assert.equal(createUserSchema.safeParse(ok).success, true);
    assert.equal(createUserSchema.safeParse({ ...ok, acceptedTermsVersion: '2026-05-01' }).success, true);
    for (const bad of ['2026-5-1', 'v1', '2026-05-01T00:00:00Z', '', 20260501]) {
      assert.equal(
        createUserSchema.safeParse({ ...ok, acceptedTermsVersion: bad }).success,
        false,
        String(bad)
      );
    }
  });

  it('the GDPR export includes the stored version and date', async (t) => {
    new InMemoryMongoStore().install(t);
    const kp = generateTestKeyPair();
    const res = await post({
      name: 'Eve',
      email: 'eve@terms.test',
      publicKeyJwk: kp.publicKeyJwk,
      acceptedTermsVersion: '2026-05-01',
      emailProofToken: await seedEmailProof('eve@terms.test'),
    });
    const exported = await exportMyData(String((res.body as any)._id));
    assert.equal(exported.profile.termsAcceptedVersion, '2026-05-01');
    assert.ok(exported.profile.termsAcceptedAt instanceof Date);
  });
});
