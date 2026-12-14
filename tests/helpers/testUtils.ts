import { EventEmitter } from 'events';
import { generateKeyPairSync, KeyObject, sign } from 'crypto';
import mongoose from 'mongoose';
import { sha256Hex, computeKid } from '@/utils/crypto';

export interface TestKeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
  publicKeyJwk: Record<string, any>;
  kid: string;
  signCanonical: (canonical: string) => string;
  signHttp: (
    method: string,
    apiPath: string,
    nonce: string,
    rawBody?: Buffer | string,
    timestamp?: string | number
  ) => string;
  signWs: (nonce: string, timestamp?: string | number) => string;
}

export function generateTestKeyPair(): TestKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicKeyJwk = publicKey.export({ format: 'jwk' }) as Record<string, any>;
  const kid = computeKid(publicKeyJwk);

  const signCanonical = (canonical: string): string =>
    sign('sha256', Buffer.from(canonical, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    }).toString('base64');

  const signHttp = (
    method: string,
    apiPath: string,
    nonce: string,
    rawBody: Buffer | string = '',
    timestamp: string | number = Date.now()
  ): string => {
    const buf = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody;
    const qIdx = apiPath.indexOf('?');
    const pathPart = qIdx >= 0 ? apiPath.slice(0, qIdx) : apiPath;
    const queryPart = qIdx >= 0 ? apiPath.slice(qIdx) : '';
    const normalizedPath = `${pathPart.replace(/\/+$/, '') || '/'}${queryPart}`;
    const canonical = `${method.toUpperCase()}:${normalizedPath}:${timestamp}:${nonce}:${sha256Hex(buf)}`;
    return signCanonical(canonical);
  };

  const signWs = (nonce: string, timestamp: string | number = Date.now()): string => {
    const canonical = `WS:/ws:${timestamp}:${nonce}:${sha256Hex(Buffer.from(''))}`;
    return signCanonical(canonical);
  };

  return { privateKey, publicKey, publicKeyJwk, kid, signCanonical, signHttp, signWs };
}

export function newObjectId(): string {
  return new mongoose.Types.ObjectId().toString();
}

export interface MockRequestOptions {
  method?: string;
  baseUrl?: string;
  path?: string;
  params?: Record<string, string>;
  query?: Record<string, any>;
  headers?: Record<string, string | undefined>;
  body?: any;
  rawBody?: Buffer;
}

export function createMockReq(opts: MockRequestOptions = {}): any {
  const headers: Record<string, string> = {};
  if (opts.headers) {
    for (const [k, v] of Object.entries(opts.headers)) {
      if (v !== undefined) headers[k.toLowerCase()] = v;
    }
  }
  const body = opts.body ?? {};
  const rawBody =
    opts.rawBody ??
    (opts.body !== undefined ? Buffer.from(JSON.stringify(opts.body), 'utf8') : Buffer.from(''));

  return {
    method: (opts.method ?? 'GET').toUpperCase(),
    baseUrl: opts.baseUrl ?? '',
    path: opts.path ?? '/',
    params: opts.params ?? {},
    query: opts.query ?? {},
    headers,
    body,
    rawBody,
  };
}

export interface MockResponse extends EventEmitter {
  statusCode: number;
  body: any;
  sent: boolean;
  writableEnded: boolean;
  locals: Record<string, any>;
  headers: Record<string, string>;
  setHeader: (name: string, value: string) => MockResponse;
  status: (code: number) => MockResponse;
  json: (payload: any) => MockResponse;
  send: (payload?: any) => MockResponse;
}

export function createMockRes(): MockResponse {
  const emitter = new EventEmitter() as MockResponse;
  emitter.statusCode = 200;
  emitter.body = undefined;
  emitter.sent = false;
  emitter.writableEnded = false;
  emitter.locals = {};
  emitter.headers = {};
  emitter.setHeader = (name: string, value: string) => {
    emitter.headers[name.toLowerCase()] = value;
    return emitter;
  };

  emitter.status = (code: number) => {
    emitter.statusCode = code;
    return emitter;
  };
  emitter.json = (payload: any) => {
    emitter.body = payload;
    emitter.sent = true;
    emitter.writableEnded = true;
    emitter.emit('finish');
    return emitter;
  };
  emitter.send = (payload?: any) => {
    emitter.body = payload;
    emitter.sent = true;
    emitter.writableEnded = true;
    emitter.emit('finish');
    return emitter;
  };

  return emitter;
}

/**
 * Creates a chainable, thenable Mongoose-like Query mock supporting
 * .select(), .populate(), .sort(), .session(), .lean()
 */
export function createQueryMock<T>(value: T): any {
  const chain: any = {
    select() {
      return chain;
    },
    populate() {
      return chain;
    },
    sort() {
      return chain;
    },
    limit() {
      return chain;
    },
    session() {
      return chain;
    },
    lean() {
      return chain;
    },
    then(onFulfilled: (v: T) => any, onRejected?: (e: any) => any) {
      return Promise.resolve(value).then(onFulfilled, onRejected);
    },
    catch(onRejected: (e: any) => any) {
      return Promise.resolve(value).catch(onRejected);
    },
  };
  return chain;
}

export function createQueryRejectMock(err: unknown): any {
  const chain: any = {
    select() {
      return chain;
    },
    populate() {
      return chain;
    },
    sort() {
      return chain;
    },
    limit() {
      return chain;
    },
    session() {
      return chain;
    },
    lean() {
      return chain;
    },
    then(onFulfilled: any, onRejected?: any) {
      return Promise.reject(err).then(onFulfilled, onRejected);
    },
    catch(onRejected: any) {
      return Promise.reject(err).catch(onRejected);
    },
  };
  return chain;
}

export interface MockSession {
  inTx: boolean;
  committed: number;
  aborted: number;
  ended: number;
  startTransaction: () => void;
  commitTransaction: () => Promise<void>;
  abortTransaction: () => Promise<void>;
  endSession: () => Promise<void>;
  inTransaction: () => boolean;
}

export function createMockSession(): MockSession {
  const session: MockSession = {
    inTx: false,
    committed: 0,
    aborted: 0,
    ended: 0,
    startTransaction() {
      session.inTx = true;
    },
    async commitTransaction() {
      session.inTx = false;
      session.committed += 1;
    },
    async abortTransaction() {
      session.inTx = false;
      session.aborted += 1;
    },
    async endSession() {
      session.ended += 1;
    },
    inTransaction() {
      return session.inTx;
    },
  };
  return session;
}

export async function waitFor(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
