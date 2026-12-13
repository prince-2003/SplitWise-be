import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { scrubServerBreadcrumb, scrubServerEvent } from '@/utils/errorReportingScrub';
import { logger, setErrorReporter } from '@/utils/logger';

const TOKEN = 'a'.repeat(40);

describe('error reporting scrubbers', () => {
  it('scrubServerEvent strips request data, redacts text, and drops user', () => {
    const event: any = {
      request: {
        method: 'POST',
        url: 'https://api.example.com/groups/1?secret=abc',
        data: { upi: 'a@upi' },
        headers: { authorization: 'x' },
        cookies: { s: '1' },
        query_string: 'secret=abc',
        env: { REMOTE_ADDR: '1.2.3.4' },
      },
      user: { id: 'u1', email: 'a@b.com' },
      message: 'failed for bob@example.com',
      exception: { values: [{ type: 'Error', value: `bad alice@example.com ${TOKEN}` }] },
      extra: { groupSecret: 'shh', note: 'ok' },
      breadcrumbs: [{ message: 'hi carol@example.com', data: { url: 'https://x.io/a/b?c=1' } }],
    };
    const out: any = scrubServerEvent(event);
    assert.deepEqual(out.request, { method: 'POST', url: 'https://api.example.com/groups/1' });
    assert.equal(out.user, undefined);
    assert.ok(!out.message.includes('bob@example.com'));
    const v = out.exception.values[0].value;
    assert.ok(!v.includes('alice@example.com') && !v.includes(TOKEN));
    assert.equal(out.extra.groupSecret, '[REDACTED]');
    assert.equal(out.breadcrumbs[0].data.url, 'https://x.io');
    assert.ok(!out.breadcrumbs[0].message.includes('carol@example.com'));
  });

  it('scrubServerBreadcrumb reduces urls to origin and drops query/body', () => {
    const crumb: any = scrubServerBreadcrumb({
      category: 'http',
      data: { url: 'https://fcm.googleapis.com/fcm/send/abcdef123456', 'http.query': 'a=1', body: 'x', query: 'q' },
    } as any);
    assert.equal(crumb.data.url, 'https://fcm.googleapis.com');
    assert.equal(crumb.data['http.query'], undefined);
    assert.equal(crumb.data.body, undefined);
    assert.equal(crumb.data.query, undefined);
  });
});

describe('logger error reporter hook', () => {
  afterEach(() => setErrorReporter(null));

  it('reports only error level, with a redacted payload', () => {
    const calls: Array<[string, Record<string, unknown>]> = [];
    setErrorReporter((m, p) => calls.push([m, p]));
    logger.info('i', { email: 'a@b.com' });
    logger.warn('w');
    assert.equal(calls.length, 0);
    logger.error('boom', { email: 'a@b.com', note: 'x' });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], 'boom');
    assert.equal(calls[0][1].email, '[REDACTED]');
    assert.ok(!JSON.stringify(calls[0][1]).includes('a@b.com'));
  });

  it('a throwing reporter does not break logging', () => {
    setErrorReporter(() => {
      throw new Error('reporter down');
    });
    assert.doesNotThrow(() => logger.error('boom'));
  });
});

describe('instrument', () => {
  it('is inert without SENTRY_DSN', async () => {
    delete process.env.SENTRY_DSN;
    const mod = await import('../src/instrument');
    const Sentry = await import('@sentry/node');
    assert.equal(Sentry.getClient(), undefined);
    await assert.doesNotReject(mod.flushErrorReporting(10));
  });
});
