import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { formatConfigErrors, validateConfig } from '@/utils/config';

const MONGO = 'mongodb://user:s3cr3t-pass@mongo:27017/splitwise?replicaSet=rs0';

const validProd = {
  NODE_ENV: 'production',
  MONGODB_URI: MONGO,
  CORS_ORIGINS: 'https://splitr.example.com',
  WEBAUTHN_RP_ID: 'splitr.example.com',
  WEBAUTHN_ORIGINS: 'https://splitr.example.com',
  REDIS_URL: 'redis://:redis-pass@redis:6379',
  TRUST_PROXY_HOPS: '1',
  VAPID_PUBLIC_KEY: 'pub',
  VAPID_PRIVATE_KEY: 'priv',
  VAPID_SUBJECT: 'mailto:ops@example.com',
  RECOVERY_CODE_PEPPER: 'test-pepper-0123456789-abcdefghijklmnop',
  GMAIL_CLIENT_ID: 'client-id.apps.googleusercontent.com',
  GMAIL_CLIENT_SECRET: 'gmail-client-secret-value',
  GMAIL_REFRESH_TOKEN: 'gmail-refresh-token-value',
  GMAIL_SENDER: 'no-reply@splitr.example.com',
};

const keysOf = (errors: string[]) => errors.map((e) => e.split(':')[0]);

describe('utils/config startup validation', () => {
  it('accepts a minimal development environment', () => {
    const result = validateConfig({ MONGODB_URI: MONGO });
    assert.equal(result.ok, true);
    assert.deepEqual(result.errors, []);
  });

  it('requires MONGODB_URI in every environment and treats blank values as unset', () => {
    assert.deepEqual(keysOf(validateConfig({}).errors), ['MONGODB_URI']);
    assert.deepEqual(keysOf(validateConfig({ MONGODB_URI: '   ' }).errors), ['MONGODB_URI']);
    assert.deepEqual(keysOf(validateConfig({ MONGODB_URI: 'http://nope' }).errors), ['MONGODB_URI']);
  });

  it('accepts a complete production environment', () => {
    const result = validateConfig(validProd);
    assert.equal(result.ok, true, result.errors.join('; '));
    assert.deepEqual(result.warnings, []);
  });

  it('lists every missing production variable', () => {
    const result = validateConfig({ NODE_ENV: 'production', MONGODB_URI: MONGO });
    assert.equal(result.ok, false);
    const keys = keysOf(result.errors);
    for (const key of ['CORS_ORIGINS', 'WEBAUTHN_RP_ID', 'WEBAUTHN_ORIGINS', 'REDIS_URL', 'RECOVERY_CODE_PEPPER']) {
      assert.ok(keys.includes(key), `expected error for ${key}: ${result.errors.join('; ')}`);
    }
    assert.ok(result.warnings.some((w) => w.includes('push notifications are disabled')));
  });

  it('rejects wildcard CORS in production and in development', () => {
    for (const NODE_ENV of ['production', 'development']) {
      const result = validateConfig({ ...validProd, NODE_ENV, CORS_ORIGINS: '*' });
      assert.equal(result.ok, false);
      assert.ok(keysOf(result.errors).includes('CORS_ORIGINS'));
    }
  });

  it('allows a Redis-less production deploy only with explicit ALLOW_SINGLE_INSTANCE=true', () => {
    const { REDIS_URL: _omit, ...noRedis } = validProd;
    assert.equal(validateConfig(noRedis).ok, false);
    assert.equal(validateConfig({ ...noRedis, ALLOW_SINGLE_INSTANCE: 'false' }).ok, false);
    const single = validateConfig({ ...noRedis, ALLOW_SINGLE_INSTANCE: 'true' });
    assert.equal(single.ok, true);
    assert.ok(single.warnings.some((w) => w.includes('ALLOW_SINGLE_INSTANCE')));
    assert.equal(validateConfig({ ...validProd, REDIS_URL: 'http://redis:6379' }).ok, false);
  });

  it('requires VAPID keys to be all-set or all-unset in production', () => {
    const { VAPID_PUBLIC_KEY: _p, VAPID_PRIVATE_KEY: _k, VAPID_SUBJECT: _s, ...noVapid } = validProd;
    const unset = validateConfig(noVapid);
    assert.equal(unset.ok, true);
    assert.ok(unset.warnings.some((w) => w.includes('push notifications are disabled')));

    const partial = validateConfig({ ...noVapid, VAPID_PUBLIC_KEY: 'pub' });
    assert.equal(partial.ok, false);
    assert.deepEqual(keysOf(partial.errors), ['VAPID_PRIVATE_KEY']);

    // Development only warns about a partial VAPID config.
    const devPartial = validateConfig({ MONGODB_URI: MONGO, VAPID_PRIVATE_KEY: 'priv' });
    assert.equal(devPartial.ok, true);
    assert.ok(devPartial.warnings.length > 0);
  });

  it('validates TRUST_PROXY_HOPS as an integer in 0..10', () => {
    for (const ok of ['0', '1', '2', '10']) {
      assert.equal(validateConfig({ MONGODB_URI: MONGO, TRUST_PROXY_HOPS: ok }).ok, true, ok);
    }
    for (const bad of ['-1', '11', '1.5', 'true', 'one']) {
      const result = validateConfig({ MONGODB_URI: MONGO, TRUST_PROXY_HOPS: bad });
      assert.equal(result.ok, false, bad);
      assert.deepEqual(keysOf(result.errors), ['TRUST_PROXY_HOPS']);
    }
  });

  it('validates PORT, LOG_LEVEL and WS tuning knobs', () => {
    assert.equal(validateConfig({ MONGODB_URI: MONGO, PORT: '70000' }).ok, false);
    assert.equal(validateConfig({ MONGODB_URI: MONGO, LOG_LEVEL: 'verbose' }).ok, false);
    assert.equal(validateConfig({ MONGODB_URI: MONGO, LOG_LEVEL: 'DEBUG' }).ok, true);
    assert.equal(validateConfig({ MONGODB_URI: MONGO, WS_MAX_CONNS_PER_IP: '0' }).ok, false);
    assert.equal(validateConfig({ MONGODB_URI: MONGO, WS_AUTH_TIMEOUT_MS: '5000' }).ok, true);
  });

  it('enforces WebAuthn origin/RP ID consistency and https in production', () => {
    const mismatch = validateConfig({ ...validProd, WEBAUTHN_RP_ID: 'other.example.org' });
    assert.equal(mismatch.ok, false);
    assert.ok(keysOf(mismatch.errors).includes('WEBAUTHN_ORIGINS'));

    const subdomain = validateConfig({
      ...validProd,
      WEBAUTHN_RP_ID: 'example.com',
      WEBAUTHN_ORIGINS: 'https://app.example.com,https://example.com',
    });
    assert.equal(subdomain.ok, true, subdomain.errors.join('; '));

    const plainHttp = validateConfig({
      ...validProd,
      WEBAUTHN_ORIGINS: 'http://splitr.example.com',
    });
    assert.equal(plainHttp.ok, false);

    const localhost = validateConfig({
      ...validProd,
      CORS_ORIGINS: 'http://localhost',
      WEBAUTHN_RP_ID: 'localhost',
      WEBAUTHN_ORIGINS: 'http://localhost',
    });
    assert.equal(localhost.ok, true, localhost.errors.join('; '));

    assert.equal(validateConfig({ ...validProd, WEBAUTHN_RP_ID: 'https://splitr.example.com' }).ok, false);
  });

  it('never echoes variable values in error messages', () => {
    const result = validateConfig({
      NODE_ENV: 'production',
      MONGODB_URI: 'postgres://admin:hunter2@db',
      REDIS_URL: 'http://:topsecret@redis',
      VAPID_PRIVATE_KEY: 'very-private-key',
    });
    assert.equal(result.ok, false);
    const text = formatConfigErrors(result) + result.warnings.join('\n');
    for (const secret of ['hunter2', 'topsecret', 'very-private-key', 'postgres://']) {
      assert.ok(!text.includes(secret), `leaked ${secret}`);
    }
    assert.match(text, /Invalid configuration/);
  });

  it('requires a >=32-char RECOVERY_CODE_PEPPER in production and warns about the dev fallback', () => {
    const missing = validateConfig({ ...validProd, RECOVERY_CODE_PEPPER: undefined });
    assert.equal(missing.ok, false);
    assert.ok(keysOf(missing.errors).includes('RECOVERY_CODE_PEPPER'));

    const short = validateConfig({ MONGODB_URI: MONGO, RECOVERY_CODE_PEPPER: 'too-short' });
    assert.equal(short.ok, false);
    assert.ok(!formatConfigErrors(short).includes('too-short'));

    const dev = validateConfig({ MONGODB_URI: MONGO });
    assert.equal(dev.ok, true);
    assert.ok(dev.warnings.some((w) => w.includes('RECOVERY_CODE_PEPPER')));
  });

  it('treats Gmail email delivery as optional: never fatal, but warns when unset/partial in production', () => {
    const { GMAIL_CLIENT_ID: _a, GMAIL_CLIENT_SECRET: _b, GMAIL_REFRESH_TOKEN: _c, GMAIL_SENDER: _d, ...noGmail } =
      validProd;
    const unset = validateConfig(noGmail);
    assert.equal(unset.ok, true, unset.errors.join('; '));
    assert.ok(unset.warnings.some((w) => w.includes('email codes answer 503')));

    const partial = validateConfig({ ...validProd, GMAIL_REFRESH_TOKEN: undefined });
    assert.equal(partial.ok, true);
    assert.ok(partial.warnings.some((w) => w.includes('missing GMAIL_REFRESH_TOKEN')));

    const badSender = validateConfig({ ...validProd, GMAIL_SENDER: 'Splitr <no-reply@x.com>' });
    assert.equal(badSender.ok, true);
    assert.ok(badSender.warnings.some((w) => w.includes('GMAIL_SENDER')));
    const text = badSender.warnings.join(' | ');
    for (const secret of ['gmail-client-secret-value', 'gmail-refresh-token-value']) {
      assert.ok(!text.includes(secret), `leaked ${secret}`);
    }

    const dev = validateConfig({ MONGODB_URI: MONGO });
    assert.ok(!dev.warnings.some((w) => w.includes('GMAIL')));
  });
});
