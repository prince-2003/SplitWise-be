import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'http';
import WebSocket from 'ws';
import {
  getTraceContext,
  logger,
  redactSensitive,
  runWithTraceContext,
  updateTraceContext,
} from '@/utils/logger';
import {
  errorHandlerMiddleware,
  requestContextMiddleware,
} from '@/middleware/requestContext';
import { hashIp } from '@/utils/crypto';
import { sendErrorResponse } from '@/utils/errors';
import { initDeviceAuthWs } from '@/ws/deviceAuthWs';
import { createMockRes, waitFor } from './helpers/testUtils';

describe('utils/logger & trace correlation', () => {
  it('redactSensitive masks tokens, secrets, signatures, recovery codes, and private jwk.d', () => {
    const sample = {
      personId: '507f1f77bcf86cd799439011',
      email: 'alice@example.com',
      amount: 42.5,
      hasSignature: false,
      groupSecret: 'secret-123',
      claimToken: 'claim-abc',
      pollToken: 'poll-xyz',
      xSignature: 'sig-1',
      nested: {
        recoveryCodes: ['AAAA-BBBB'],
        jwk: { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', d: 'private-scalar' },
      },
    };

    const redacted = redactSensitive(sample) as Record<string, any>;
    assert.equal(redacted.personId, '507f1f77bcf86cd799439011');
    assert.equal(redacted.email, '[REDACTED]');
    assert.equal(redacted.amount, 42.5);
    assert.equal(redacted.hasSignature, false);
    assert.equal(redacted.groupSecret, '[REDACTED]');
    assert.equal(redacted.xSignature, '[REDACTED]');
    assert.equal(redacted.claimToken, '[REDACTED]');
    assert.equal(redacted.pollToken, '[REDACTED]');
    assert.equal(redacted.nested.recoveryCodes, '[REDACTED]');
    assert.equal(redacted.nested.jwk.x, 'abc');
    assert.equal(redacted.nested.jwk.d, '[REDACTED]');
  });

  it('redactSensitive keeps structured error codes but redacts OTP and recovery codes', () => {
    const redacted = redactSensitive({
      error: { name: 'MongoServerError', message: 'dup key', code: 11000 },
      nodeError: { name: 'Error', message: 'boom', code: 'ERR_ASSERTION' },
      netError: { name: 'Error', message: 'connect failed', code: 'ECONNREFUSED' },
      appError: { code: 'UNSETTLED_BALANCES' },
      wsError: { code: 'device_auth_failed' },
      approval: { code: '123456', deviceLabel: 'Pixel' },
      recovery: { code: 'ABCD-EFGH-IJKL' },
      bareErrnoLike: { code: 'EABCDEFGH' },
      codes: ['ABCD-EFGH-IJKL'],
      recoveryCodes: ['ABCD-EFGH-IJKL'],
      otp: '654321',
      otpCode: '654321',
    }) as Record<string, any>;

    assert.equal(redacted.error.code, 11000);
    assert.equal(redacted.nodeError.code, 'ERR_ASSERTION');
    assert.equal(redacted.netError.code, 'ECONNREFUSED');
    assert.equal(redacted.appError.code, 'UNSETTLED_BALANCES');
    assert.equal(redacted.wsError.code, 'device_auth_failed');
    assert.equal(redacted.approval.code, '[REDACTED]');
    assert.equal(redacted.approval.deviceLabel, 'Pixel');
    assert.equal(redacted.recovery.code, '[REDACTED]');
    assert.equal(redacted.bareErrnoLike.code, '[REDACTED]');
    assert.equal(redacted.codes, '[REDACTED]');
    assert.equal(redacted.recoveryCodes, '[REDACTED]');
    assert.equal(redacted.otp, '[REDACTED]');
    assert.equal(redacted.otpCode, '[REDACTED]');
  });

  it('propagates AsyncLocalStorage trace context across async awaits and emits redacted JSON', async (t) => {
    const prevLevel = process.env.LOG_LEVEL;
    process.env.LOG_LEVEL = 'debug';
    const stdoutLines: string[] = [];
    t.mock.method(process.stdout, 'write', (chunk: any) => {
      stdoutLines.push(String(chunk));
      return true;
    });

    try {
      await runWithTraceContext({ requestId: 'req-1', traceId: 'trace-1' }, async () => {
        await waitFor(5);
        updateTraceContext({ personId: 'user-99', kid: 'kid-01' });
        assert.equal(getTraceContext()?.traceId, 'trace-1');
        logger.info('test.trace.event', { groupSecret: 'top-secret', ok: true });
      });

      const parsedLines = stdoutLines.flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
      const parsed = parsedLines.find((e) => e.msg === 'test.trace.event');
      assert.ok(parsed);
      assert.equal(parsed.level, 'info');
      assert.equal(parsed.msg, 'test.trace.event');
      assert.equal(parsed.requestId, 'req-1');
      assert.equal(parsed.traceId, 'trace-1');
      assert.equal(parsed.personId, 'user-99');
      assert.equal(parsed.kid, 'kid-01');
      assert.equal(parsed.groupSecret, '[REDACTED]');
      assert.equal(parsed.ok, true);
    } finally {
      if (prevLevel === undefined) delete process.env.LOG_LEVEL;
      else process.env.LOG_LEVEL = prevLevel;
    }
  });

  it('requestContextMiddleware propagates valid correlation headers, replaces unsafe headers, and errorHandlerMiddleware logs 500s', async (t) => {
    const prevLevel = process.env.LOG_LEVEL;
    process.env.LOG_LEVEL = 'debug';
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    t.mock.method(process.stdout, 'write', (chunk: any) => {
      stdoutLines.push(String(chunk));
      return true;
    });
    t.mock.method(process.stderr, 'write', (chunk: any) => {
      stderrLines.push(String(chunk));
      return true;
    });

    const app = express();
    app.use(requestContextMiddleware);
    app.get('/ok', (_req, res) => {
      res.status(200).json({ ctxTrace: getTraceContext()?.traceId, reqId: res.locals.requestId });
    });
    app.get('/boom', () => {
      throw new Error('boom-secret-detail');
    });
    app.use(errorHandlerMiddleware);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const okRes = await fetch(`${baseUrl}/ok`, {
        headers: { 'x-request-id': 'fe-req-123', 'x-trace-id': 'fe-trace-456' },
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get('x-request-id'), 'fe-req-123');
      assert.equal(okRes.headers.get('x-trace-id'), 'fe-trace-456');
      const okBody: any = await okRes.json();
      assert.equal(okBody.ctxTrace, 'fe-trace-456');
      assert.equal(okBody.reqId, 'fe-req-123');

      const badHeaderRes = await fetch(`${baseUrl}/ok`, {
        headers: { 'x-request-id': 'bad header with spaces!' },
      });
      assert.equal(badHeaderRes.status, 200);
      assert.notEqual(badHeaderRes.headers.get('x-request-id'), 'bad header with spaces!');
      assert.ok((badHeaderRes.headers.get('x-request-id') || '').length >= 16);

      const boomRes = await fetch(`${baseUrl}/boom`, {
        headers: { 'x-trace-id': 'trace-boom-1' },
      });
      assert.equal(boomRes.status, 500);
      assert.equal(boomRes.headers.get('x-trace-id'), 'trace-boom-1');

      const parsedErrs = stderrLines.flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
      assert.equal(
        parsedErrs.some(
          (e) => e.msg === 'http.unhandled_error' && e.traceId === 'trace-boom-1'
        ),
        true
      );

      // sendErrorResponse directly logs unexpected errors too
      const mockRes = createMockRes();
      sendErrorResponse(mockRes as any, new Error('direct-fail'));
      assert.equal(mockRes.statusCode, 500);
    } finally {
      if (prevLevel === undefined) delete process.env.LOG_LEVEL;
      else process.env.LOG_LEVEL = prevLevel;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('WebSocket server preserves client ?traceId=... query param and assigns connectionId in logs', async (t) => {
    const prevLevel = process.env.LOG_LEVEL;
    process.env.LOG_LEVEL = 'debug';
    const stdoutLines: string[] = [];
    t.mock.method(process.stdout, 'write', (chunk: any) => {
      stdoutLines.push(String(chunk));
      return true;
    });

    const server = http.createServer();
    const wss = initDeviceAuthWs(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as { port: number };

    try {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/ws?traceId=ws-client-trace-77`);
      await new Promise<void>((resolve) => ws.once('open', () => resolve()));
      await waitFor(30);
      ws.close();
      await waitFor(30);

      const events = stdoutLines.flatMap((l) => {
        try {
          return [JSON.parse(l)];
        } catch {
          return [];
        }
      });
      const openEvt = events.find((e) => e.msg === 'ws.connection.opened');
      assert.ok(openEvt);
      assert.equal(openEvt.traceId, 'ws-client-trace-77');
      assert.ok(typeof openEvt.connectionId === 'string' && openEvt.connectionId.length >= 16);
      assert.match(openEvt.ip, /^[a-f0-9]{64}$/);
      assert.notEqual(openEvt.ip, '127.0.0.1');
      assert.equal(openEvt.ip, hashIp(openEvt.ip) ? openEvt.ip : '');
    } finally {
      if (prevLevel === undefined) delete process.env.LOG_LEVEL;
      else process.env.LOG_LEVEL = prevLevel;
      for (const client of wss.clients) client.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
