import mongoose from 'mongoose';
import { randomUUID } from 'crypto';
import { Person } from '@/models/user';
import { Group } from '@/models/group';
import { Balance } from '@/models/balance';
import { Expense } from '@/models/expenses';
import { Settlement } from '@/models/settlement';
import { DeviceAuthRequest } from '@/models/deviceAuth';
import { IdempotencyRecord } from '@/models/idempotency';
import { WebAuthnChallenge } from '@/models/webauthnChallenge';
import { Nudge } from '@/models/nudge';
import { RecurringTemplate } from '@/models/recurringTemplate';
import { EmailVerification } from '@/models/emailVerification';

type CollectionName =
  | 'persons'
  | 'groups'
  | 'balances'
  | 'expenses'
  | 'settlements'
  | 'deviceAuthRequests'
  | 'idempotencyRecords'
  | 'webauthnChallenges'
  | 'nudges'
  | 'recurringTemplates'
  | 'emailVerifications';

function cloneValue<T>(val: T): T {
  if (val === null || val === undefined) return val;
  if (val instanceof Date) return new Date(val.getTime()) as any;
  if (val instanceof mongoose.Types.ObjectId) return val.toString() as any;
  if (Array.isArray(val)) return val.map(cloneValue) as any;
  if (typeof val === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(val as Record<string, any>)) {
      if (typeof v !== 'function') {
        out[k] = cloneValue(v);
      }
    }
    return out as T;
  }
  return val;
}

function normalizeId(val: any): any {
  if (val instanceof mongoose.Types.ObjectId) return val.toString();
  return val;
}

function getByPath(obj: any, path: string): any {
  const parts = path.split('.');
  let cur = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined) return undefined;
    if (Array.isArray(cur) && /^\d+$/.test(part)) {
      cur = cur[Number(part)];
    } else if (Array.isArray(cur)) {
      // Mongo array dot-notation: collect property from elements
      cur = cur.map((el) => (el && typeof el === 'object' ? el[part] : undefined));
    } else {
      cur = cur[part];
    }
  }
  return cur;
}

function setByPath(obj: any, path: string, value: any): void {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!cur[parts[i]] || typeof cur[parts[i]] !== 'object') {
      cur[parts[i]] = {};
    }
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = cloneValue(value);
}

function valuesEqual(a: any, b: any): boolean {
  const na = normalizeId(a);
  const nb = normalizeId(b);
  if (na instanceof Date && nb instanceof Date) return na.getTime() === nb.getTime();
  return na === nb;
}

function matchesCondition(docVal: any, cond: any): boolean {
  if (cond && typeof cond === 'object' && !(cond instanceof Date) && !(cond instanceof mongoose.Types.ObjectId) && !Array.isArray(cond)) {
    const ops = Object.keys(cond);
    if (ops.some((k) => k.startsWith('$'))) {
      for (const op of ops) {
        const expected = cond[op];
        if (op === '$in') {
          const list = Array.isArray(expected) ? expected : [];
          if (Array.isArray(docVal)) {
            if (!docVal.some((item) => list.some((e) => valuesEqual(item, e)))) return false;
          } else if (!list.some((e) => valuesEqual(docVal === undefined ? null : docVal, e))) { // real MongoDB: null matches missing fields
            return false;
          }
        } else if (op === '$ne') {
          if (valuesEqual(docVal, expected)) return false;
        } else if (op === '$gt') {
          const a = docVal instanceof Date ? docVal.getTime() : docVal;
          const b = expected instanceof Date ? expected.getTime() : expected;
          if (!(a > b)) return false;
        } else if (op === '$gte') {
          const a = docVal instanceof Date ? docVal.getTime() : docVal;
          const b = expected instanceof Date ? expected.getTime() : expected;
          if (!(a >= b)) return false;
        } else if (op === '$lt') {
          const a = docVal instanceof Date ? docVal.getTime() : docVal;
          const b = expected instanceof Date ? expected.getTime() : expected;
          if (!(a < b)) return false;
        } else if (op === '$lte') {
          const a = docVal instanceof Date ? docVal.getTime() : docVal;
          const b = expected instanceof Date ? expected.getTime() : expected;
          if (!(a <= b)) return false;
        } else if (op === '$exists') {
          const exists = docVal !== undefined;
          if (Boolean(expected) !== exists) return false;
        } else if (op === '$all') {
          const reqList = Array.isArray(expected) ? expected : [];
          if (!Array.isArray(docVal) || !reqList.every((e) => docVal.some((item) => valuesEqual(item, e)))) {
            return false;
          }
        } else if (op === '$size') {
          if (!Array.isArray(docVal) || docVal.length !== Number(expected)) {
            return false;
          }
        } else if (op === '$not') {
          if (matchesCondition(docVal, expected)) return false;
        } else if (op === '$elemMatch') {
          if (!Array.isArray(docVal) || !docVal.some((item) => matchesFilter(item, expected))) return false;
        }
      }
      return true;
    }
  }

  if (Array.isArray(docVal)) {
    if (Array.isArray(cond)) {
      return (
        docVal.length === cond.length &&
        docVal.every((v, idx) => valuesEqual(v, cond[idx]))
      );
    }
    return docVal.some((item) => valuesEqual(item, cond));
  }

  if (cond === null) {
    return docVal === null || docVal === undefined;
  }
  return valuesEqual(docVal, cond);
}

function matchesFilter(doc: any, filter: Record<string, any> = {}): boolean {
  for (const [key, cond] of Object.entries(filter)) {
    if (key === '$or' && Array.isArray(cond)) {
      if (!cond.some((sub) => matchesFilter(doc, sub))) return false;
      continue;
    }
    if (key === '$and' && Array.isArray(cond)) {
      if (!cond.every((sub) => matchesFilter(doc, sub))) return false;
      continue;
    }
    const val = getByPath(doc, key);
    if (!matchesCondition(val, cond)) return false;
  }
  return true;
}

/** Resolves the positional `$` in `$set` paths to the array element the filter's `$elemMatch` matched. */
function resolvePositional(doc: any, filter: Record<string, any>, update: Record<string, any>): Record<string, any> {
  if (!update.$set) return update;
  const $set = Object.fromEntries(
    Object.entries(update.$set).map(([path, value]) => {
      const [arrayPath, rest] = path.split('.$.');
      const match = filter[arrayPath]?.$elemMatch;
      if (!rest || !match) return [path, value];
      const idx = getByPath(doc, arrayPath).findIndex((item: any) => matchesFilter(item, match));
      return [`${arrayPath}.${idx}.${rest}`, value];
    })
  );
  return { ...update, $set };
}

function makeDuplicateKeyError(message = 'E11000 duplicate key error'): Error {
  const err: any = new Error(message);
  err.code = 11000;
  return err;
}

export class InMemoryMongoStore {
  collections: Record<CollectionName, any[]> = {
    persons: [],
    groups: [],
    balances: [],
    expenses: [],
    settlements: [],
    deviceAuthRequests: [],
    idempotencyRecords: [],
    webauthnChallenges: [],
    nudges: [],
    recurringTemplates: [],
    emailVerifications: [],
  };

  private snapshots = new Map<any, Record<CollectionName, any[]>>();
  private seq = 0;

  private nextId(): string {
    return new mongoose.Types.ObjectId().toString();
  }

  private assertUniqueConstraints(col: CollectionName): void {
    if (col === 'persons') {
      const seen = new Set<string>();
      for (const p of this.collections.persons) {
        const email = String(p.email || '').trim().toLowerCase();
        if (seen.has(email)) throw makeDuplicateKeyError(`Duplicate Person email ${email}`);
        seen.add(email);
      }
    } else if (col === 'balances') {
      const seen = new Set<string>();
      for (const b of this.collections.balances) {
        const k = `${normalizeId(b.person)}:${normalizeId(b.group)}`;
        if (seen.has(k)) throw makeDuplicateKeyError(`Duplicate Balance ${k}`);
        seen.add(k);
      }
    } else if (col === 'idempotencyRecords') {
      const seen = new Set<string>();
      for (const r of this.collections.idempotencyRecords) {
        const k = `${r.key}:${r.group === null || r.group === undefined ? 'null' : normalizeId(r.group)}:${normalizeId(r.person)}`;
        if (seen.has(k)) throw makeDuplicateKeyError(`Duplicate IdempotencyRecord ${k}`);
        seen.add(k);
      }
    } else if (col === 'webauthnChallenges') {
      const seen = new Set<string>();
      for (const c of this.collections.webauthnChallenges) {
        if (seen.has(c.challengeId)) throw makeDuplicateKeyError(`Duplicate WebAuthnChallenge ${c.challengeId}`);
        seen.add(c.challengeId);
      }
    } else if (col === 'emailVerifications') {
      const seen = new Set<string>();
      for (const v of this.collections.emailVerifications) {
        const k = `${v.emailHash}:${v.purpose}`;
        if (seen.has(k)) throw makeDuplicateKeyError(`Duplicate EmailVerification ${k}`);
        seen.add(k);
      }
    }
  }

  private applyDefaults(col: CollectionName, raw: any, isInsert = true): any {
    const doc = cloneValue(raw);
    if (isInsert && !doc._id) doc._id = this.nextId();
    const now = new Date(Date.now() + this.seq++);

    if (col === 'persons') {
      if (typeof doc.email === 'string') doc.email = doc.email.trim().toLowerCase();
      if (typeof doc.name === 'string') doc.name = doc.name.trim();
      if (!Array.isArray(doc.publicKeys)) doc.publicKeys = [];
      if (!Array.isArray(doc.pushSubscriptions)) doc.pushSubscriptions = [];
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'groups') {
      if (typeof doc.name === 'string') doc.name = doc.name.trim();
      if (!Array.isArray(doc.members)) doc.members = [];
      doc.members = doc.members.map(normalizeId);
      if (doc.owner) doc.owner = normalizeId(doc.owner);
      if (!doc.category) doc.category = 'default';
      if (!doc.groupSecret) doc.groupSecret = randomUUID();
      if (doc.archivedAt === undefined) doc.archivedAt = null;
      if (doc.archivedBy === undefined) doc.archivedBy = null;
      if (doc.kittyEnabled === undefined) doc.kittyEnabled = false;
      if (doc.kittyHolder === undefined) doc.kittyHolder = null;
      else if (doc.kittyHolder !== null) doc.kittyHolder = normalizeId(doc.kittyHolder);
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'balances') {
      doc.person = normalizeId(doc.person);
      doc.group = normalizeId(doc.group);
      if (doc.amount === undefined) doc.amount = 0;
      if (!Array.isArray(doc.publicKeys)) doc.publicKeys = [];
      if (doc.claimToken === undefined) doc.claimToken = null;
      if (doc.deviceLinkToken === undefined) doc.deviceLinkToken = null;
      if (doc.deviceLinkExpiresAt === undefined) doc.deviceLinkExpiresAt = null;
      if (doc.deviceLinkTrusted === undefined) doc.deviceLinkTrusted = false;
    } else if (col === 'expenses') {
      doc.group = normalizeId(doc.group);
      doc.paid_by = normalizeId(doc.paid_by);
      if (doc.created_by) doc.created_by = normalizeId(doc.created_by);
      if (doc.last_edited_by) doc.last_edited_by = normalizeId(doc.last_edited_by);
      if (Array.isArray(doc.disputes)) {
        doc.disputes = doc.disputes.map((d: any) => ({
          ...d,
          person: normalizeId(d.person),
        }));
      }
      if (Array.isArray(doc.split_details)) {
        doc.split_details = doc.split_details.map((s: any) => ({
          id: normalizeId(s.id),
          share: s.share,
          ...(s.sharePaise !== undefined ? { sharePaise: s.sharePaise } : {}),
        }));
      }
      if (!doc.kind) doc.kind = 'standard';
      if (!doc.source) doc.source = 'personal';
      if (doc.version === undefined) doc.version = 1;
      if (doc.deletedAt === undefined) doc.deletedAt = null;
      if (doc.deletedBy === undefined) doc.deletedBy = null;
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'settlements') {
      doc.group = normalizeId(doc.group);
      doc.from = normalizeId(doc.from);
      doc.to = normalizeId(doc.to);
      if (!doc.settledAt) doc.settledAt = now;
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'deviceAuthRequests') {
      doc.person = normalizeId(doc.person);
      if (!doc.deviceLabel) doc.deviceLabel = 'Browser device';
      if (!doc.status) doc.status = 'pending';
      if (!Array.isArray(doc.approvedGroupSecrets)) doc.approvedGroupSecrets = [];
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'idempotencyRecords') {
      doc.person = normalizeId(doc.person);
      doc.group = doc.group === undefined ? null : normalizeId(doc.group);
      if (doc.responseBody === undefined) doc.responseBody = null;
      if (!doc.createdAt) doc.createdAt = now;
    } else if (col === 'webauthnChallenges') {
      doc.person = doc.person === undefined || doc.person === null ? null : normalizeId(doc.person);
      if (!doc.expiresAt) doc.expiresAt = new Date(Date.now() + 5 * 60 * 1000);
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    } else if (col === 'nudges') {
      doc.group = normalizeId(doc.group);
      doc.from = normalizeId(doc.from);
      doc.to = normalizeId(doc.to);
      if (doc.readAt === undefined) doc.readAt = null;
      if (!doc.createdAt) doc.createdAt = now;
    } else if (col === 'emailVerifications') {
      if (doc.attempts === undefined) doc.attempts = 0;
      for (const f of ['codeHash', 'codeExpiresAt', 'proofTokenHash', 'proofExpiresAt']) {
        if (doc[f] === undefined) doc[f] = null;
      }
    } else if (col === 'recurringTemplates') {
      doc.group = normalizeId(doc.group);
      doc.createdBy = normalizeId(doc.createdBy);
      if (typeof doc.title === 'string') doc.title = doc.title.trim();
      if (!doc.category) doc.category = 'other';
      if (doc.dayOfMonth === undefined) doc.dayOfMonth = 1;
      if (doc.paused === undefined) doc.paused = false;
      if (Array.isArray(doc.split_details)) {
        doc.split_details = doc.split_details.map((s: any) => ({
          id: normalizeId(s.id),
          share: s.share,
          ...(s.sharePaise !== undefined ? { sharePaise: s.sharePaise } : {}),
        }));
      }
      if (isInsert) {
        doc.createdAt = doc.createdAt ?? now;
        doc.updatedAt = doc.updatedAt ?? now;
      }
    }
    return doc;
  }

  private applyUpdate(doc: any, update: Record<string, any>, isInsert = false): any {
    const next = cloneValue(doc);
    const hasOperators = Object.keys(update).some((k) => k.startsWith('$'));
    if (!hasOperators) {
      for (const [k, v] of Object.entries(update)) {
        setByPath(next, k, v);
      }
    } else {
      if (update.$set) {
        for (const [k, v] of Object.entries(update.$set)) {
          setByPath(next, k, v);
        }
      }
      if (update.$unset) {
        for (const k of Object.keys(update.$unset)) {
          const parts = k.split('.');
          const parent = parts.length > 1 ? getByPath(next, parts.slice(0, -1).join('.')) : next;
          if (parent && typeof parent === 'object') delete parent[parts[parts.length - 1]];
        }
      }
      if (isInsert && update.$setOnInsert) {
        for (const [k, v] of Object.entries(update.$setOnInsert)) {
          setByPath(next, k, v);
        }
      }
      if (update.$inc) {
        for (const [k, v] of Object.entries(update.$inc)) {
          setByPath(next, k, (Number(getByPath(next, k)) || 0) + Number(v));
        }
      }
      if (update.$push) {
        for (const [k, spec] of Object.entries(update.$push)) {
          const arr = Array.isArray(getByPath(next, k)) ? [...getByPath(next, k)] : [];
          if (spec && typeof spec === 'object' && Array.isArray((spec as any).$each)) {
            for (const item of (spec as any).$each) {
              arr.push(cloneValue(item));
            }
            const slice = (spec as any).$slice;
            if (typeof slice === 'number' && slice < 0) {
              while (arr.length > Math.abs(slice)) arr.shift();
            }
          } else {
            arr.push(cloneValue(spec));
          }
          setByPath(next, k, arr);
        }
      }
      if (update.$addToSet) {
        for (const [k, val] of Object.entries(update.$addToSet)) {
          const arr = Array.isArray(getByPath(next, k)) ? [...getByPath(next, k)] : [];
          if (!arr.some((item) => valuesEqual(item, val))) {
            arr.push(normalizeId(cloneValue(val)));
          }
          setByPath(next, k, arr);
        }
      }
      if (update.$pull) {
        for (const [k, cond] of Object.entries(update.$pull)) {
          const arr = Array.isArray(getByPath(next, k)) ? [...getByPath(next, k)] : [];
          const filtered = arr.filter((item) => {
            if (
              cond &&
              typeof cond === 'object' &&
              !(cond instanceof Date) &&
              !(cond instanceof mongoose.Types.ObjectId) &&
              !Array.isArray(cond)
            ) {
              const condKeys = Object.keys(cond);
              if (condKeys.some((ck) => ck.startsWith('$'))) {
                return !matchesCondition(item, cond);
              }
              return !(item && typeof item === 'object' && matchesFilter(item, cond));
            }
            return !valuesEqual(item, cond);
          });
          setByPath(next, k, filtered);
        }
      }
    }
    next.updatedAt = new Date();
    return next;
  }

  private projectDoc(col: CollectionName, doc: any, selectSpec?: string): any {
    const out = cloneValue(doc);
    if (!selectSpec) {
      if (col === 'groups') {
        delete out.groupSecret;
      } else if (col === 'persons') {
        delete out.pushSubscriptions;
        delete out.recoveryEmail;
      }
      return out;
    }
    const tokens = selectSpec.split(/\s+/).filter(Boolean);
    const includes = tokens.filter((t) => !t.startsWith('-') && !t.startsWith('+'));
    const excludes = tokens.filter((t) => t.startsWith('-')).map((t) => t.slice(1));
    const plusFields = tokens.filter((t) => t.startsWith('+')).map((t) => t.slice(1));

    if (includes.length > 0) {
      const picked: Record<string, any> = { _id: out._id };
      // Nested paths return the whole top-level field: close enough for reading it back.
      for (const f of includes.concat(plusFields).map((path) => path.split('.')[0])) {
        if (f in out) picked[f] = out[f];
      }
      return picked;
    }

    if (col === 'groups' && !plusFields.includes('groupSecret')) {
      delete out.groupSecret;
    }
    if (col === 'persons' && !plusFields.includes('pushSubscriptions')) {
      delete out.pushSubscriptions;
    }
    if (col === 'persons' && !plusFields.includes('recoveryEmail')) {
      delete out.recoveryEmail;
    }
    for (const f of excludes) {
      delete out[f];
    }
    return out;
  }

  private populateDoc(doc: any, pops: { path: string; select?: string }[]): any {
    const out = cloneValue(doc);
    for (const { path, select } of pops) {
      const fields = select ? select.split(/\s+/).filter(Boolean) : null;
      const pickFrom = (colName: CollectionName, idVal: any) => {
        const docFound = this.collections[colName].find((x) => valuesEqual(x._id, idVal));
        if (!docFound) return null;
        if (!fields) return cloneValue(docFound);
        const res: Record<string, any> = { _id: docFound._id };
        for (const f of fields) {
          if (f in docFound) res[f] = docFound[f];
        }
        return res;
      };

      if (path === 'members' && Array.isArray(out.members)) {
        out.members = out.members.map((id: any) => pickFrom('persons', id)).filter(Boolean);
      } else if (path === 'split_details.id' && Array.isArray(out.split_details)) {
        out.split_details = out.split_details.map((s: any) => ({
          ...s,
          id: pickFrom('persons', s.id),
        }));
      } else if (path === 'disputes.person' && Array.isArray(out.disputes)) {
        out.disputes = out.disputes.map((d: any) => ({
          ...d,
          person: pickFrom('persons', d.person),
        }));
      } else if (path === 'group' && out.group !== undefined) {
        out.group = pickFrom('groups', out.group);
      } else if (out[path] !== undefined) {
        out[path] = pickFrom('persons', out[path]);
      }
    }
    return out;
  }

  private wrapDocument(col: CollectionName, raw: any): any {
    const store = this;
    const doc = cloneValue(raw);
    Object.defineProperty(doc, 'markModified', {
      enumerable: false,
      value: () => {},
    });
    Object.defineProperty(doc, 'save', {
      enumerable: false,
      value: async () => {
        const idx = store.collections[col].findIndex((x) => valuesEqual(x._id, doc._id));
        const sanitized = store.applyDefaults(col, doc, idx < 0);
        sanitized.updatedAt = new Date();
        if (idx >= 0) {
          store.collections[col][idx] = sanitized;
        } else {
          store.collections[col].push(sanitized);
        }
        store.assertUniqueConstraints(col);
        Object.assign(doc, cloneValue(sanitized));
        return doc;
      },
    });
    return doc;
  }

  private makeQuery<T>(col: CollectionName, single: boolean, resolver: (select?: string) => any[]): any {
    let selectSpec: string | undefined;
    const pops: { path: string; select?: string }[] = [];
    let sortSpec: Record<string, 1 | -1> | undefined;
    let limitNum: number | undefined;
    let isLean = false;

    const execute = async (): Promise<T> => {
      let rows = resolver(selectSpec);
      if (sortSpec) {
        const entries = Object.entries(sortSpec);
        rows.sort((a, b) => {
          for (const [k, dir] of entries) {
            const va = a[k] instanceof Date ? a[k].getTime() : a[k];
            const vb = b[k] instanceof Date ? b[k].getTime() : b[k];
            if (va < vb) return -1 * dir;
            if (va > vb) return 1 * dir;
          }
          return 0;
        });
      }
      if (typeof limitNum === 'number' && limitNum >= 0) {
        rows = rows.slice(0, limitNum);
      }
      rows = rows.map((r) => {
        const projected = this.projectDoc(col, r, selectSpec);
        const populated = pops.length > 0 ? this.populateDoc(projected, pops) : projected;
        return isLean ? populated : this.wrapDocument(col, populated);
      });
      if (single) {
        return (rows[0] ?? null) as T;
      }
      return rows as T;
    };

    const query: any = {
      select(spec: string) {
        selectSpec = spec;
        return query;
      },
      populate(path: string, select?: string) {
        pops.push({ path, select });
        return query;
      },
      sort(spec: Record<string, 1 | -1>) {
        sortSpec = spec;
        return query;
      },
      limit(n: number) {
        limitNum = n;
        return query;
      },
      session() {
        return query;
      },
      lean() {
        isLean = true;
        return query;
      },
      then(onFulfilled: any, onRejected: any) {
        return execute().then(onFulfilled, onRejected);
      },
      catch(onRejected: any) {
        return execute().catch(onRejected);
      },
    };
    return query;
  }

  private makeScalarQuery<T>(resolver: () => T): any {
    const execute = async (): Promise<T> => resolver();
    const query: any = {
      session() {
        return query;
      },
      lean() {
        return query;
      },
      then(onFulfilled: any, onRejected: any) {
        return execute().then(onFulfilled, onRejected);
      },
      catch(onRejected: any) {
        return execute().catch(onRejected);
      },
    };
    return query;
  }

  private attachModel(t: any, Model: any, col: CollectionName) {
    const store = this;

    t.mock.method(Model, 'find', (filter: Record<string, any> = {}) =>
      store.makeQuery(col, false, () =>
        store.collections[col].filter((d) => matchesFilter(d, filter))
      )
    );

    t.mock.method(Model, 'findOne', (filter: Record<string, any> = {}) =>
      store.makeQuery(col, true, () => {
        const found = store.collections[col].find((d) => matchesFilter(d, filter));
        return found ? [found] : [];
      })
    );

    t.mock.method(Model, 'findById', (id: any) =>
      store.makeQuery(col, true, () => {
        const found = store.collections[col].find((d) => valuesEqual(d._id, id));
        return found ? [found] : [];
      })
    );

    t.mock.method(Model, 'exists', (filter: Record<string, any> = {}) =>
      store.makeScalarQuery(() => {
        const found = store.collections[col].find((d) => matchesFilter(d, filter));
        return found ? { _id: found._id } : null;
      })
    );

    t.mock.method(Model, 'countDocuments', (filter: Record<string, any> = {}) =>
      store.makeScalarQuery(
        () => store.collections[col].filter((d) => matchesFilter(d, filter)).length
      )
    );

    t.mock.method(Model, 'create', async (input: any) => {
      const isArr = Array.isArray(input);
      const items = isArr ? input : [input];
      const created: any[] = [];
      for (const item of items) {
        const doc = store.applyDefaults(col, item, true);
        store.collections[col].push(doc);
        try {
          store.assertUniqueConstraints(col);
        } catch (err) {
          store.collections[col].pop();
          throw err;
        }
        created.push(store.wrapDocument(col, doc));
      }
      return isArr ? created : created[0];
    });

    t.mock.method(Model, 'insertMany', async (items: any[]) => {
      const created: any[] = [];
      for (const item of items) {
        const doc = store.applyDefaults(col, item, true);
        store.collections[col].push(doc);
        store.assertUniqueConstraints(col);
        created.push(store.wrapDocument(col, doc));
      }
      return created;
    });

    t.mock.method(
      Model,
      'findOneAndUpdate',
      (filter: Record<string, any>, update: Record<string, any>, opts: any = {}) =>
        store.makeQuery(col, true, () => {
          const idx = store.collections[col].findIndex((d) => matchesFilter(d, filter));
          if (idx < 0) {
            if (!opts?.upsert) return [];
            const base: Record<string, any> = {};
            for (const [k, v] of Object.entries(filter)) {
              if (!k.startsWith('$') && (typeof v !== 'object' || v === null || v instanceof mongoose.Types.ObjectId)) {
                base[k] = v;
              }
            }
            const inserted = store.applyDefaults(
              col,
              store.applyUpdate(base, update, true),
              true
            );
            store.collections[col].push(inserted);
            try {
              store.assertUniqueConstraints(col);
            } catch (err) {
              store.collections[col].pop();
              throw err;
            }
            return [opts?.new === false ? null : inserted].filter(Boolean);
          }
          const before = cloneValue(store.collections[col][idx]);
          const after = store.applyUpdate(before, resolvePositional(before, filter, update), false);
          store.collections[col][idx] = after;
          try {
            store.assertUniqueConstraints(col);
          } catch (err) {
            store.collections[col][idx] = before;
            throw err;
          }
          return [opts?.new === false ? before : after];
        })
    );

    t.mock.method(Model, 'findOneAndDelete', (filter: Record<string, any>) =>
      store.makeQuery(col, true, () => {
        const idx = store.collections[col].findIndex((d) => matchesFilter(d, filter));
        return idx < 0 ? [] : store.collections[col].splice(idx, 1);
      })
    );

    t.mock.method(
      Model,
      'findByIdAndUpdate',
      (id: any, update: Record<string, any>, opts: any = {}) =>
        store.makeQuery(col, true, () => {
          const idx = store.collections[col].findIndex((d) => valuesEqual(d._id, id));
          if (idx < 0) return [];
          const before = cloneValue(store.collections[col][idx]);
          const after = store.applyUpdate(before, update, false);
          store.collections[col][idx] = after;
          store.assertUniqueConstraints(col);
          return [opts?.new === false ? before : after];
        })
    );

    t.mock.method(Model, 'updateOne', async (filter: Record<string, any>, update: Record<string, any>, opts: any = {}) => {
      const idx = store.collections[col].findIndex((d) => matchesFilter(d, filter));
      if (idx < 0) {
        if (!opts?.upsert) return { matchedCount: 0, modifiedCount: 0 };
        const base: Record<string, any> = {};
        for (const [k, v] of Object.entries(filter)) {
          if (!k.startsWith('$') && (typeof v !== 'object' || v === null || v instanceof mongoose.Types.ObjectId)) {
            base[k] = v;
          }
        }
        const inserted = store.applyDefaults(col, store.applyUpdate(base, update, true), true);
        store.collections[col].push(inserted);
        store.assertUniqueConstraints(col);
        return { matchedCount: 0, modifiedCount: 0, upsertedCount: 1 };
      }
      const before = cloneValue(store.collections[col][idx]);
      store.collections[col][idx] = store.applyUpdate(before, resolvePositional(before, filter, update), false);
      store.assertUniqueConstraints(col);
      return { matchedCount: 1, modifiedCount: 1 };
    });

    t.mock.method(Model, 'updateMany', async (filter: Record<string, any> = {}, update: Record<string, any>) => {
      let matched = 0;
      store.collections[col] = store.collections[col].map((d) => {
        if (!matchesFilter(d, filter)) return d;
        matched++;
        return store.applyUpdate(cloneValue(d), update, false);
      });
      store.assertUniqueConstraints(col);
      return { matchedCount: matched, modifiedCount: matched };
    });

    t.mock.method(Model, 'deleteOne', async (filter: Record<string, any>) => {
      const idx = store.collections[col].findIndex((d) => matchesFilter(d, filter));
      if (idx < 0) return { deletedCount: 0 };
      store.collections[col].splice(idx, 1);
      return { deletedCount: 1 };
    });

    t.mock.method(Model, 'deleteMany', async (filter: Record<string, any> = {}) => {
      const beforeLen = store.collections[col].length;
      store.collections[col] = store.collections[col].filter((d) => !matchesFilter(d, filter));
      return { deletedCount: beforeLen - store.collections[col].length };
    });

    t.mock.method(Model, 'bulkWrite', async (ops: any[]) => {
      for (const op of ops) {
        if (op.updateOne) {
          const { filter, update, upsert } = op.updateOne;
          const idx = store.collections[col].findIndex((d) => matchesFilter(d, filter));
          if (idx < 0) {
            if (upsert) {
              const base: Record<string, any> = {};
              for (const [k, v] of Object.entries(filter)) {
                if (!k.startsWith('$')) base[k] = v;
              }
              const inserted = store.applyDefaults(col, store.applyUpdate(base, update, true), true);
              store.collections[col].push(inserted);
            }
          } else {
            store.collections[col][idx] = store.applyUpdate(
              store.collections[col][idx],
              update,
              false
            );
          }
        }
      }
      store.assertUniqueConstraints(col);
      return { ok: 1 };
    });
  }

  install(t: any): void {
    const store = this;
    this.attachModel(t, Person, 'persons');
    this.attachModel(t, Group, 'groups');
    this.attachModel(t, Balance, 'balances');
    this.attachModel(t, Expense, 'expenses');
    this.attachModel(t, Settlement, 'settlements');
    this.attachModel(t, DeviceAuthRequest, 'deviceAuthRequests');
    this.attachModel(t, IdempotencyRecord, 'idempotencyRecords');
    this.attachModel(t, WebAuthnChallenge, 'webauthnChallenges');
    this.attachModel(t, Nudge, 'nudges');
    this.attachModel(t, RecurringTemplate, 'recurringTemplates');
    this.attachModel(t, EmailVerification, 'emailVerifications');

    t.mock.method(mongoose, 'startSession', async () => {
      let inTx = false;
      const session: any = {
        startTransaction() {
          inTx = true;
          store.snapshots.set(session, cloneValue(store.collections));
        },
        async commitTransaction() {
          inTx = false;
          store.snapshots.delete(session);
        },
        async abortTransaction() {
          inTx = false;
          const snap = store.snapshots.get(session);
          if (snap) {
            store.collections = snap;
            store.snapshots.delete(session);
          }
        },
        async endSession() {
          store.snapshots.delete(session);
        },
        inTransaction() {
          return inTx;
        },
      };
      return session;
    });
  }
}
