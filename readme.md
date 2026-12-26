# Splitr Backend (`splitr-be`)

Backend API server for **Splitr**, an offline-first, zero-password expense-splitting PWA. Built with **Node.js 22**, **Express 5**, **TypeScript**, **MongoDB (Mongoose)**, **ws**, optional **Redis**, **Zod**, and **WebCrypto ECDSA P-256** device authentication. The web client lives in the sibling repo `../Splitr`. Design rationale and behavior: [`docs/FEATURES_AND_DESIGN.md`](docs/FEATURES_AND_DESIGN.md); test scenarios: [`docs/HOLISTIC_TEST_SCENARIOS.md`](docs/HOLISTIC_TEST_SCENARIOS.md).

---

## Key Features

- **Zero-password identity:** each device holds a non-extractable ECDSA P-256 key; every authenticated request is signed (`x-person-id`, `x-nonce`, `x-timestamp`, `x-signature`) over a canonical string defined in `contract/signing.ts`. Reads and writes are replay-protected (timestamp window plus single-use nonces kept in memory and in Redis when configured) and writes are idempotent (sensitive responses are redacted before caching).
- **Trusted devices & recovery:** account-trusted vs group-only keys, 6-digit cross-device approval, 5-minute account/device links, WebAuthn passkeys, and one-time backup recovery codes (HMAC with `RECOVERY_CODE_PEPPER`). Max 5 devices per person.
- **Groups & links:** multi-member groups and 1:1 ledgers (a 1:1 converts to a normal group when someone is added). Per-member claim links expire (`CLAIM_TOKEN_TTL_DAYS`, resendable); the shared invite secret expires and auto-rotates (`GROUP_INVITE_TTL_DAYS`). Members expose a `claimed` flag. Deleting an account hands group ownership to the longest-standing remaining member.
- **Integer-paise ledger:** transactional expenses and balances; settlements need creditor confirmation; expenses naming another payer stay pending until that payer confirms; a departing member's pending items are cancelled/rejected; trip-kitty rules (holder-only spend/refund, capped refunds) are enforced server-side; disputes, soft-delete and optimistic `version` conflicts for offline sync.
- **Real-time & push:** authenticated `/ws` hub with per-IP and per-socket limits, Redis fan-out across instances, SSRF-guarded VAPID web push, nudges, and notices when an expense or payment that involves you changes.
- **Hardening:** helmet, rate limiting (`TRUST_PROXY_HOPS`-aware), zod validation, privacy-safe structured logging, GDPR export/deletion.

---

## Project Structure

```text
contract/              # Shared wire contract (signing, money, WS events, errors, vectors); synced to ../Splitr/src/contract
scripts/sync-contract.mjs
src/
├── index.ts           # Bootstrap: config check, Mongo, HTTP server, /ws, graceful shutdown
├── app.ts             # createApp(): helmet, CORS, rate limits, /livez /readyz, routers, error handler
├── routers/           # expense (/groups/:groupId/*), group, user, passkey, recoveryCodes
├── controllers/       # HTTP handlers
├── middleware/        # auth/{deviceSignature,groupAccess,idempotency}, validate, requestContext
├── services/
│   ├── ledger/        # expenses, expenseConfirmation, settlements, balances, kitty (barrel: expenses.ts)
│   ├── group/         # lifecycle, membership, directGroup, devices, templates (barrel: group.ts)
│   ├── deviceAuth/    # approvals, accountLinks, devices
│   ├── passkey/       # WebAuthn registration/authentication
│   └── user.ts, nudges.ts, recoveryCodes.ts
├── models/            # Mongoose schemas
├── ws/                # WebSocket server, auth, fan-out
├── utils/             # config (zod env), coordination (Redis/memory), webPush, money, logger, ...
└── scripts/            # backfillPaise.ts, emailPreview.ts, support.ts (operator tool)
tests/                 # node:test suites (see docs/HOLISTIC_TEST_SCENARIOS.md)
```

### Shared contract

`contract/` is the single source of truth for the client/server wire format. After editing it run `npm run contract:sync` (copies into `../Splitr/src/contract` and updates `CONTRACT_HASH` on both sides); `npm run contract:check` verifies both copies match. Set `SPLITR_DIR` or pass a path if the frontend is not at `../Splitr`.

---

## Local Development Setup

### Prerequisites

- **Node.js** v22+
- **MongoDB** replica set (multi-document transactions need one; Atlas or the compose `mongo` service)

### Setup

```bash
git clone https://github.com/prince-2003/splitr-be.git splitr-be
cd splitr-be
npm install
cp .env.example .env     # set MONGODB_URI, CORS_ORIGINS (see below)
npm run dev              # ts-node + nodemon
```

Other scripts: `npm test`, `npm run lint`, `npm run build` (output in `dist/`), `npm start` (runs `dist/src/index.js`), `npm run support -- <command>` (operator tool, see [`docs/SUPPORT.md`](docs/SUPPORT.md)).

---

## Configuration & Deployment

All variables are documented in [`.env.example`](.env.example). `src/utils/config.ts` validates
the environment at startup and exits with code 1, listing offending variable **names** (never
values), when something is missing or malformed.

- **Always required:** `MONGODB_URI`.
- **`NODE_ENV=production` also requires:** `CORS_ORIGINS` (explicit origins, no `*`),
  `WEBAUTHN_RP_ID` + `WEBAUTHN_ORIGINS` (so passkeys never fall back to CORS/localhost),
  `REDIS_URL` (unless `ALLOW_SINGLE_INSTANCE=true` is set deliberately), and either both
  `VAPID_PUBLIC_KEY`/`VAPID_PRIVATE_KEY` or neither (unset = push disabled, logged as a warning).
- **`TRUST_PROXY_HOPS`** (0..10, default 1): `0` = directly exposed, `1` = one reverse proxy
  (nginx), `2` = CDN + load balancer. It decides which client IP rate limits use. On Render it is
  only the fallback: the client address comes from `CF-Connecting-IP`, trusted only when `RENDER` is set.

**Health probes:** `GET /livez` (process up, no DB; use for liveness), `GET /readyz`
(Mongo connected + ping; use for readiness/load balancers), `GET /health` (legacy, unchanged).

**Docker:** the image runs `node -r module-alias/register dist/src/index.js` under `tini` as the
non-root `node` user, so `SIGTERM` triggers the graceful shutdown. `docker-compose.yml` starts
Mongo (replica set), Redis, the backend and the frontend (`../Splitr`, nginx serving the PWA and
proxying `/api/*` and `/api/ws` to the backend):

```bash
cp .env.example .env   # set MONGO_ROOT_PASSWORD, MONGO_APP_PASSWORD, REDIS_PASSWORD
docker compose up -d --build
```

CI (`.github/workflows/ci.yml`) runs typecheck, lint, tests, `npm audit --omit=dev --audit-level=high`,
the build, and a Docker image build on every push and pull request.

---

## Production Checklist

Set these before `NODE_ENV=production` (startup aborts with the offending variable names otherwise; see [`.env.example`](.env.example)):

- [ ] `MONGODB_URI` on a replica set; `CORS_ORIGINS` = exact frontend origin(s), no `*`.
- [ ] `RECOVERY_CODE_PEPPER` (>= 32 random chars, e.g. `openssl rand -base64 48`). Keep it stable: rotating it invalidates every outstanding recovery code.
- [ ] `WEBAUTHN_RP_ID` (registrable domain) and `WEBAUTHN_ORIGINS` (exact https origin(s) of the frontend).
- [ ] `REDIS_URL` for shared nonces/rate limits/WS fan-out, or `ALLOW_SINGLE_INSTANCE=true` to deliberately run a single instance without it.
- [ ] `TRUST_PROXY_HOPS` matching your real proxy chain (default 1; 0 if directly exposed, 2 for CDN + LB). Not needed on Render.
- [ ] `CLAIM_TOKEN_TTL_DAYS` (default 14) and `GROUP_INVITE_TTL_DAYS` (default 30), if the defaults do not suit.
- [ ] Optional push: both `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` (or neither).
- [ ] Deploy the backend before, or together with, the frontend: the client depends on newer endpoints and on the shared contract (`npm run contract:check`).
- [ ] Start with `node -r module-alias/register dist/src/index.js` (`npm run build && npm start`; the Docker image does this under `tini`). Point liveness at `/livez` and readiness at `/readyz`.
- [ ] One-off maintenance: legacy data without integer paise is migrated by `src/scripts/backfillPaise.ts` (idempotent; add `--dry-run` to preview), e.g. `npx ts-node -r tsconfig-paths/register src/scripts/backfillPaise.ts --dry-run`, or after a build `node -r module-alias/register dist/src/scripts/backfillPaise.js`. Idempotency records, nudges and challenges expire through MongoDB TTL indexes; no cleanup job is needed.

---

## API Overview

Authenticated routes require the signed request headers (`x-person-id`, `x-nonce`, `x-timestamp`, `x-signature`); group routes verify the key against that member's `Balance`, account routes against the person. Full behavior is in the design doc; main surface:

- **Health:** `GET /livez`, `GET /readyz`, `GET /health` (legacy).
- **Users (`/users`):** `POST /` sign-up; `GET /me/groups` (cursor pagination), `POST /me/contacts`, `GET /me/export`; `PATCH /me/upi`; `DELETE /me`; nudges (`GET /me/nudges`, `PATCH /me/nudges/:id/read`); push (`GET /push/vapid-key`, `POST|DELETE /me/push-subscribe`).
- **Device auth (`/users/device-auth`):** `POST /request`, `GET /:requestId/status`, `GET /pending`, `POST /:requestId/respond` (approve needs the 6-digit code), `POST|DELETE /account-link`, `POST /account-link/complete`, `POST /unlock-invited`, `GET /devices`, `DELETE /devices/:kid`.
- **Passkeys and recovery codes:** `/users/passkeys/*` (register, confirm, login, list, delete), `/users/recovery-codes/*` (generate, status, `POST /recover`).
- **Recovery email:** `/users/me/recovery-email` (see, set, remove) and `/users/recovery-email/*` (sign in with a code sent to it). Changing or removing it and deleting the account need a code from `/users/me/change-code`. See `docs/EMAIL_VERIFICATION.md` 3.8.
- **Groups (`/groups`):** `POST /`, `POST /direct`, `GET|PATCH /:groupId`, `PATCH /:groupId/archive`, `PATCH /:groupId/owner`, `POST /:groupId/leave`; invites: `POST /:groupId/join`, `POST /:groupId/claim`, `GET /:groupId/invite` (auto-rotates when expired), `POST /:groupId/invite/rotate`; members: `POST /:groupId/members`, `POST /:groupId/members/:personId/invite` (resend claim link), `POST /:groupId/members/:personId/recover`, `DELETE /:groupId/members/:personId`, `PATCH /:groupId/me`; devices: `POST /:groupId/devices/link`, `POST /:groupId/devices/complete`, `GET /:groupId/devices`, `DELETE /:groupId/devices/:kid`; `POST /:groupId/nudges`; templates: `GET|POST /:groupId/templates`, `PATCH|DELETE /:groupId/templates/:templateId`.
- **Ledger (`/groups/:groupId`):** `GET|POST /expenses`, `PUT|DELETE /expenses/:expenseId`, `POST /expenses/:expenseId/{confirm,reject}`, `POST|DELETE /expenses/:expenseId/dispute`, `GET /balances`, `GET /settlements` (simplified suggestions), `GET /settlements/history`, `POST /settlements`, `POST /settlements/:settlementId/{confirm,reject}`, `DELETE /settlements/:settlementId` (cancel or void). Writes accept `Idempotency-Key` / reuse `x-nonce`.
