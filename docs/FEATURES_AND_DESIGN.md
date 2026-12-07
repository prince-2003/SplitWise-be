# Splitr — Features, Design Rationale & System Behavior Guide

This document explains **why** each subsystem and feature in **Splitr** (`SplitWise-be` + `splitwise-fe`) was created, **what** it is supposed to do at runtime, and **where** it lives in the codebase.

---

## Table of Contents

1. [System Goals & Threat Model](#1-system-goals--threat-model)
2. [Zero-Password ECDSA P-256 Cryptography & Trust Boundaries](#2-zero-password-ecdsa-p-256-cryptography--trust-boundaries)
3. [Multi-Device Onboarding, Approval, Passkeys & Recovery Codes](#3-multi-device-onboarding-approval-passkeys--recovery-codes)
4. [Groups, Invites, Governance & Flatmate Templates](#4-groups-invites-governance--flatmate-templates)
5. [Expense Splitting, Integer-Cent Ledger, Disputes & Settlements](#5-expense-splitting-integer-cent-ledger-disputes--settlements)
6. [Payment Nudges, UPI Handles, Web Push & Privacy (GDPR)](#6-payment-nudges-upi-handles-web-push--privacy-gdpr)
7. [Offline-First PWA, Sync Queue, Idempotency & Conflict Isolation](#7-offline-first-pwa-sync-queue-idempotency--conflict-isolation)
8. [Real-Time WebSocket Engine & Horizontal Coordination](#8-real-time-websocket-engine--horizontal-coordination)
9. [Structured Logging & End-to-End Traceability](#9-structured-logging--end-to-end-traceability)
10. [Configuration, Origins & Verification](#10-configuration-origins--verification)

---

## 1. System Goals & Threat Model

### Why Splitr Is Built This Way
Expense-splitting apps are typically used on trips, shared flats, and intermittent mobile networks where:
- Friends want to join a trip ledger from a shared invite link **without creating passwords or verifying email OTPs upfront**.
- Users still expect **strong integrity**: nobody in the group should be able to edit someone else's expense, forge a request as another member (`x-person-id` spoofing), drain invite secrets silently, or create duplicate charges when flushes happen after offline reconnect.
- Offline edits and intermittent connectivity should never freeze the UI or silently lose user data.

### Core Architectural Principles
1. **Asymmetric Key Identity Instead of Passwords:** Each browser/device generates non-extractable ECDSA P-256 WebCrypto keys stored locally in IndexedDB and registers only the public JWK on the server.
2. **Signed Canonical Requests & Strict Replay Windows:** Every authenticated request proves key possession, timestamp freshness, and single-use nonces.
3. **Atomic Ledger Mutations:** Expense and settlement writes update group balances inside MongoDB multi-document transactions (`runInTransaction`) using integer-cent math (`toCents` / `fromCents`).
4. **Offline Queue with Conflict Isolation:** Offline writes carry a deterministic nonce as their `Idempotency-Key` and isolate server rejections (`400`/`404`/`409`) into an explicit conflict review queue rather than dropping them.

---

## 2. Zero-Password ECDSA P-256 Cryptography & Trust Boundaries

### Feature: Signed HTTP Authentication (`authenticateGroupDevice`, `authenticateAccountDevice`)
- **Why it was created:** Sending a bare `personId` or shared `groupSecret` lets any group member impersonate another member, and excluding query parameters or timestamps from signatures would allow tampering with `?expectedVersion=` or replaying captured read requests indefinitely.
- **What it does:**
  - Frontend signs every authenticated HTTP request (`src/utils/deviceAuth.ts`) using the canonical string:
    ```text
    ${METHOD}:${apiPath}:${timestamp}:${nonce}:${sha256Hex(bodyString)}
    ```
    where `apiPath` includes the normalized path **plus the raw query string** (`buildSignedApiPath` in `src/middleware/auth/deviceSignature.ts`).
  - Required headers: `x-person-id`, `x-nonce`, `x-timestamp`, `x-signature`.
  - **Timestamp window:** Requests outside `±5 minutes` (`TIMESTAMP_WINDOW_MS = 5 * 60 * 1000`) are rejected (`401`).
  - **Read replay guard (`consumeReadNonceIfNeeded`):** `GET` and `HEAD` requests consume `http:${scope}:${personId}:${nonce}` for `TIMESTAMP_WINDOW_MS * 2` via `CoordinationAdapter.consumeNonce` strictly *after* signature verification succeeds, blocking replay of captured read requests even inside the 5-minute clock-skew window.
  - **Group-scoped vs. Account-scoped keys:**
    - `authenticateGroupDevice` verifies against `Balance.publicKeys[]` for `(groupId, personId)`.
    - `authenticateAccountDevice` verifies against `Person.publicKeys[]` and falls back to `Balance.publicKeys[]` entries where `trustedForAccount !== false`.

### Feature: `trustedForAccount` Trust-Boundary Isolation (`requireTrustedDevice`)
- **Why it was created:** Group-only links (a secondary device joining a single group via `?claim=` when the user already has another device, or a group owner helping a member recover access via `createMemberRecoveryToken`) should grant access **to that group only** — not let a group owner escalate into taking over someone's entire cross-group account or approving new logins.
- **What it does:**
  - Keys added via secondary group joins or owner-issued group recovery are marked `trustedForAccount: false` and are **not** synced to `Person.publicKeys[]`.
  - Account-wide routes (creating groups/direct ledgers, listing/responding to OTP sign-in approvals, generating account links, unlocking other invited groups, managing passkeys/recovery codes, updating UPI, nudges/push subscriptions, GDPR export/deletion) require `requireTrustedDevice`.
  - A group-only key can be upgraded only through an account-trusted flow (`completeAccountLink`, cross-device OTP approval, passkey login, or backup recovery code).

### Feature: Bounded Device Keys & Automatic Eviction (`MAX_DEVICES = 5`)
- **Why it was created:** Without a per-member device cap, stale public keys accumulate indefinitely on `Balance` and `Person` documents and old browsers never learn they were replaced.
- **What it does:**
  - `src/utils/deviceKeys.ts` caps keys at `MAX_DEVICES = 5` (evicting the oldest key FIFO when a 6th distinct device `kid` is linked).
  - Revoked or evicted keys trigger `recordDeviceRevocationsAndNotify` (creating a 30-day pending `DeviceAuthRequest` with `kind: "revocation"` and broadcasting `device:revoked` over WebSockets) so even offline devices receive a revocation notice upon reconnecting.
  - Revoking a device inside one group removes it from `Person.publicKeys[]` and emits account-wide `device:revoked` only if no other group still holds that `kid`.

---

## 3. Multi-Device Onboarding, Approval, Passkeys & Recovery Codes

### Feature: Cross-Device 6-Digit OTP Login Approval
- **Why it was created:** Users logging in by name/email on a new browser without an invite link need a phishing-resistant way to authorize the new browser from an existing trusted device.
- **What it does (`src/services/deviceAuth/approvals.ts`, `src/routers/user.ts`):**
  1. New browser generates a local account keypair and calls `POST /users/device-auth/request` (`requestDeviceApproval`). Backend generates a 6-digit OTP and a single-use `pollToken` (returned to caller, stored only as `sha256Hex` in `pollTokenHash` + `previousPollTokenHash` for 60s retry grace) and broadcasts `device_auth:pending` over WS strictly to trusted sockets.
  2. **Abuse controls:**
     - Email OTP window limit (`MAX_OTP_REQUESTS_PER_EMAIL`, `OTP_EMAIL_WINDOW_MS`) and `OTP_RESEND_COOLDOWN_MS` (30s cooldown) return `429 TooManyRequestsError` to prevent flooding trusted devices with popups.
     - `MAX_PENDING_APPROVALS` bounds open approval documents per person.
     - `GET /users/device-auth/:requestId/status` (`verifyPollToken`) reads `x-poll-token` strictly from headers (no query string leakage into logs/proxies).
  3. Trusted device calls `POST /users/device-auth/:requestId/respond` (`approve` or `deny`), atomically claiming the request via `findOneAndUpdate`, authorizing the new key across all user groups (`authorizeKeyAcrossAllGroups`), and emitting `device_auth:resolved`.

### Feature: Account Link QR / URL & Auto-Unlocking Invited Groups
- **Why it was created:** Moving a session from laptop to phone via QR/link or letting an existing user open newly invited groups without re-opening every individual invite link improves multi-device ergonomics.
- **What it does (`src/services/deviceAuth/accountLinks.ts`):**
  - `POST /users/device-auth/account-link` creates a short-lived hashed `accountLinkToken`; `POST /users/device-auth/account-link/complete` verifies the curve, consumes the token atomically, authorizes the key across all groups, clears open OTP approvals, and returns group secrets.
  - `POST /users/device-auth/unlock-invited` lets a trusted account device claim access to groups where the user is already a member (`useSplitrQueries.ts` invokes this automatically on boot when locked groups exist).

### Feature: WebAuthn Passkeys & Crockford Base32 Backup Recovery Codes
- **Why it was created:** Trusted devices can still be cleared or lost. Rather than weakening passwordless security with unauthenticated email links, Splitr adds hardware/OS-backed WebAuthn passkeys and one-time offline backup recovery codes (while intentionally leaving accounts locked if all trusted devices, passkeys, and backup codes are lost).
- **What it does:**
  - **Passkeys (`src/routers/passkey.ts`, `src/services/passkey/*`):** Powered by `@simplewebauthn/server` (`MAX_PASSKEYS = 10`). Authenticated trusted devices register/list/delete passkeys; unauthenticated browsers recover via `/users/passkeys/login/options` + `/login/verify`, which binds the browser's fresh ECDSA public key across all groups via `completeTrustedDeviceRecovery`.
  - **Recovery Codes (`src/routers/recoveryCodes.ts`, `src/services/recoveryCodes.ts`):** Generates `RECOVERY_CODE_COUNT = 8` codes formatted `XXXX-XXXX-XXXX` using unambiguous 32-char Crockford Base32 (`RECOVERY_CODE_ALPHABET`, `RECOVERY_CODE_LENGTH = 12`). Only hashed codes are stored; plaintext codes are returned once and redacted in logs. Recovery via `POST /users/recovery-codes/recover` enforces both per-IP (`10 / 15 min`) and per-email (`8 / 15 min`) rate limits.

---

## 4. Groups, Invites, Governance & Flatmate Templates

### Feature: Multi-Member & 1-on-1 Direct Groups
- **Why it was created:** Users split both multi-person trip/household bills and quick 1-on-1 IOUs. Treating direct splits as standard 2-member groups lets both flows share the same cryptographic, balance, and settlement engine.
- **What it does (`src/services/group/*`, `src/routers/group.ts`):**
  - `POST /groups` validates emails/member names, ensures case-insensitive member name uniqueness per group (`409` on collision), creates `Balance` documents atomically inside a transaction, and returns `groupSecret` + per-member one-time `claimTokens`.
  - `POST /groups/direct` (`ensureDirectGroup`) finds or creates a 2-person direct ledger between caller and friend.

### Feature: Invite Links, One-Time Claims & Secret Rotation
- **Why it was created:** Invite links work like Google Drive links: fast onboarding for friends via `?group=...&secret=...`, paired with personalized `?claim=...` tokens so Alice's invite link cannot be claimed to impersonate Bob.
- **What it does:**
  - `POST /groups/:groupId/claim` atomically consumes a single-use hashed `claimToken` bound to a specific member slot.
  - `POST /groups/:groupId/join` lets new people self-join using the group's shared `groupSecret`.
  - `GET /groups/:groupId/invite` retrieves the current `groupSecret`; `POST /groups/:groupId/invite/rotate` (owner-only) rotates `groupSecret` immediately to invalidate leaked invite links (and notifies members via WS `query:invalidate`). Note: rotating `groupSecret` does **not** break already-verified members' ECDSA HTTP/WS sessions.

### Feature: Group Governance (Kick, Leave, Edit, Archive, Ownership Transfer)
- **Why it was created:** Groups evolve over time — owners leave, typos happen, settled trips finish, or inactive/removed members need cleanup without corrupting unsettled ledgers or stalling a group when the creator disappears.
- **What it does (`src/routers/group.ts`, `src/services/group/*`, `GroupMembersModal.tsx`):**
  - **Self-Rename (`PATCH /groups/:groupId/me`):** Only the authenticated member can rename themselves, enforcing cross-group display-name uniqueness.
  - **Update / Archive (`PATCH /groups/:groupId`, `PATCH /groups/:groupId/archive`):** Owner-only on non-direct groups; archiving puts the group into read-only archived state.
  - **Kick / Leave (`DELETE /groups/:groupId/members/:personId`, `POST /groups/:groupId/leave`):** Only **settled** members (`|balance| < 0.01`) can leave or be kicked; kicking rotates `groupSecret`, clears the member's `Balance.publicKeys[]`, and emits `group:kicked` over WS.
  - **Ownership Transfer (`PATCH /groups/:groupId/owner`):** Owner transfers ownership to another active member who has already claimed at least one device key.
  - **Owner Lost-Device Recovery (`POST /groups/:groupId/members/:personId/recover`):** Owner issues a 5-minute single-use `?link=` token for a member who lost group access (`trustedForAccount: false`).

### Feature: Recurring Flatmate Templates
- **Why it was created:** Shared apartments repeatedly log the same monthly split (rent, Wi-Fi, utilities, maid/cook) with the same participant shares.
- **What it does (`GET/POST/PATCH/DELETE /groups/:groupId/templates`):** Lets any authenticated group member save, edit, list, and delete reusable expense split templates within the group.

---

## 5. Expense Splitting, Integer-Cent Ledger, Disputes & Settlements

### Feature: Transactional Expenses & Floating-Point-Free Math
- **Why it was created:** JavaScript IEEE-754 floating point causes penny drift (`0.1 + 0.2 !== 0.3`), and partial failures between writing an `Expense` and updating member balances would permanently desynchronize group totals.
- **What it does (`src/services/expenses.ts`, `src/utils/ledger.ts`, `ExpenseFormModal.tsx`):**
  - All currency math converts to integer cents/paise (`toCents` / `fromCents`) and validates `sum(splits) === totalAmount` down to the exact cent.
  - `Balance` deltas are applied in a single `Balance.bulkWrite` inside `runInTransaction`, emitting WS `query:invalidate` strictly **after** transaction commit.
  - Frontend `ExpenseFormModal.tsx` supports **Equal**, **Exact**, **Percentage**, and **Shares** splits, automatically recomputing equal splits when members are toggled or the total amount changes.
  - **Creator-only & concurrency guards:** Editing (`PUT`) or deleting (`DELETE`) checks ownership (`paid_by` match -> `403`) *before* version/deletion checks (`409` if soft-deleted or `expectedVersion` mismatches). `DELETE` passes `?expectedVersion=` inside the signed URL query string so it cannot be stripped in transit.

### Feature: Expense Disputes
- **Why it was created:** Because only the original payer can edit/delete an expense (`paid_by === reqPerson`), other members needed an in-ledger way to flag an incorrect amount or split for correction.
- **What it does (`POST/DELETE /groups/:groupId/expenses/:expenseId/dispute`):** Any group member can flag a dispute with a reason/note and clear it once resolved.

### Feature: Balances, Debt Simplification & Settlement Voiding
- **Why it was created:** Multi-person groups quickly create circular or redundant debts (`A -> B -> C`), whereas direct-edge mode (`simplifyDebts === false`) previously allowed users to submit direct payments that exceeded a member's net group position (resulting in API `400` errors), and mistaken settlement clicks could not be undone.
- **What it does:**
  - **Debt Simplification (`GET /groups/:groupId/settlements`, `RightPanel.tsx`):** Greedy creditor/debtor matching minimizes the number of transfers to clear all balances.
  - **Net-Balance Validation & Guard (`RightPanel.tsx`):** `POST /groups/:groupId/settlements` validates against net group balances (`from` owes > 0, `to` is owed > 0, `amount <= min(|fromNet|, toNet)`). When `simplifyDebts === false`, `RightPanel.tsx` caps each Settle Up amount to `maxNetSettle` against net group balances or displays a notice explaining why simplified settlements apply.
  - **Void Settlement (`DELETE /groups/:groupId/settlements/:settlementId`, `SettlementRow.tsx`):** Allows `from`, `to`, or the group owner to atomically void a settlement inside a transaction, reversing both members' balances and invalidating queries.

### Feature: Cursor Pagination
- **Why it was created:** Fetching unbounded histories on active groups bloats response payloads and hits browser `localStorage` limits.
- **What it does:** `GET /users/me/groups`, `GET /groups/:groupId/expenses`, and `GET /groups/:groupId/settlements/history` accept optional `?paginated=1&limit=...&before=...` cursors returning `{ items, nextCursor, hasMore }` (while keeping array responses backward-compatible when `paginated` is omitted). Frontend loads pages of 50 items and offers a **Load older expenses** control in `GroupLedgerView.tsx`.

---

## 6. Payment Nudges, UPI Handles, Web Push & Privacy (GDPR)

### Feature: UPI Handles, In-App Nudges & VAPID Web Push
- **Why it was created:** Calculating who owes whom is only half the workflow — reminding debtors gently and letting them pay quickly via UPI closes the loop without needing external chat apps.
- **What it does (`src/routers/user.ts`, `src/routers/group.ts`):**
  - `PATCH /users/me/upi` stores a user's UPI handle (trusted device).
  - `POST /groups/:groupId/nudges` sends a settlement reminder to another group member; recipients view and acknowledge reminders via `GET /users/me/nudges` and `PATCH /users/me/nudges/:nudgeId/read`.
  - `GET /users/push/vapid-key`, `POST /users/me/push-subscribe`, and `DELETE /users/me/push-subscribe` manage browser Web Push subscriptions alongside the PWA service worker.

### Feature: PII Enumeration Block & GDPR Data Export / Deletion
- **Why it was created:** Exposing `GET /users` or `GET /users/:id` would let anyone probe email addresses or balances, and users need self-service data portability and erasure rights.
- **What it does (`src/routers/user.ts`):**
  - Unauthenticated user enumeration endpoints (`GET /users`, `GET /users/:id`) are intentionally absent (`404`).
  - `GET /users/me/export` returns the signed-in user's exportable data bundle (trusted device).
  - `DELETE /users/me` (`deleteAccountSchema`) performs account anonymization/erasure with confirmation checks and idempotency protection.

---

## 7. Offline-First PWA, Sync Queue, Idempotency & Conflict Isolation

### Feature: IndexedDB Query Persistence & Service Worker Shell
- **Why it was created:** Browsers cap `localStorage` around ~5 MB; caching growing expense/settlement histories there causes `QuotaExceededError` crashes and wipes offline reads.
- **What it does (`d:\Projects\DevDynamics-fe\src\queries\queryClient.ts`, `vite.config.ts`):**
  - `vite-plugin-pwa` caches the app shell (`sw.js`) for instant offline cold starts while keeping `/api` excluded from SW navigation fallback.
  - TanStack Query persists snapshots asynchronously into IndexedDB (`splitr-rq-cache` database), cleans up legacy `localStorage` keys, respects `MAX_CACHE_AGE_MS`, and avoids overwriting fresher live query data fetched during boot.

### Feature: FIFO `pendingQueue`, Atomic Idempotency & Conflict Isolation
- **Why it was created:** On unreliable mobile networks, requests time out after succeeding server-side or execute offline after another group member has already edited/deleted the target expense or changed balances. Dropping failed mutations behind a brief toast silently loses user entries, while retrying without idempotency creates duplicate expenses.
- **What it does:**
  - **Client FIFO Queue (`src/utils/store/ledgerSlice.ts`, `offlineQueueSlice.ts`):** Offline or network-failed `ADD_EXPENSE`, `UPDATE_EXPENSE`, `DELETE_EXPENSE`, and `RECORD_SETTLEMENT` operations are queued with a unique `nonce` and rendered optimistically in `useSplitrQueries.ts`.
  - **Backend `enforceIdempotency` (`src/middleware/auth/idempotency.ts`):** Runs *after* AuthN/AuthZ on writes using `nonce` / `Idempotency-Key`. Acquires an atomic lock (`statusCode: 0`, stale locks cleared after `30_000 ms`), rejects mismatched payload reuse with `409`, releases locks on 4xx/5xx or aborted streams, and replays cached `200`/`201`/`204` responses (kept off `GET` routes so reads never double-write DB or cache `groupSecret`).
  - **Conflict Isolation (`flushQueue` + `resolveConflict` in `offlineQueueSlice.ts`):** Network errors and `>= 500` server errors pause queue flushing cleanly to retry later; `400`, `404`, and `409` server rejections across all four mutation types move the item into `conflicts[]` (`SyncConflict` banner in `App.tsx`) with explicit actions: **Keep Mine**, **Force Delete**, **Retry**, **Re-create as New**, or **Discard**.

---

## 8. Real-Time WebSocket Engine & Horizontal Coordination

### Feature: Authenticated `/ws` Hub & DoS Protections
- **Why it was created:** Polling APIs for real-time balance updates and 6-digit approval popups wastes bandwidth and delays UX, but exposing `/ws` outside Express's HTTP rate limiters opens DoS vectors (idle open sockets, spoofed `Origin` floods, message spam, or replaying captured handshake frames).
- **What it does (`src/ws/*`):**
  - **Dynamic Origin Check:** `verifyClient` validates `Origin` via `isOriginAllowed` (`CORS_ORIGINS`).
  - **Idle Auth Timeout & Per-IP Cap:** Sockets must complete signed `auth_device` or valid `watch_request` within `DEFAULT_WS_AUTH_TIMEOUT_MS` (`10s`) or be terminated (`ws.terminate()`). Concurrent connections per IP are capped at `DEFAULT_WS_MAX_CONNS_PER_IP` (`50`, returning HTTP `429` in `verifyClient` using proxy-safe `extractWsClientIp`).
  - **Inbound Message Rate Limit:** Per-socket token bucket (`WS_BUCKET_MAX_TOKENS = 20`, refilling `5/sec`) drops abusive flood frames and closes after `3` violations.
  - **Signed Replay Protection:** `verifyWsDeviceAuth` requires a signed timestamp (`WS_TIMESTAMP_WINDOW_MS = 5 min < WS_NONCE_TTL_MS = 10 min`) on `WS:/ws:${ts}:${nonce}:${bodyHash}`, verifies ECDSA keys against `Person.publicKeys[]` / `Balance.publicKeys[]` / pending revocations (ignoring rotated `groupSecret` for group-only sockets), and consumes nonces strictly *after* signature verification succeeds.
  - **Targeted Fan-Out:** Emits `query:invalidate`, `device_auth:pending`, `device_auth:resolved`, `device:revoked`, and `group:kicked`, skipping untrusted sockets for account-sensitive `notifyTrustedQueryInvalidation` and approval popups.

### Feature: Zero-Dependency Multi-Instance Coordination (`CoordinationAdapter`)
- **Why it was created:** In-memory `Map` stores for nonces, rate limits, and WS sockets break once the backend scales across multiple instances (one instance misses WS invalidations or accepts a nonce already used on another instance).
- **What it does (`src/utils/coordination.ts`, `src/utils/rateLimitStore.ts`):**
  - When `REDIS_URL` is unset, `InMemoryCoordinationAdapter` handles single-node operation with expired-only pruning above `10,000` entries.
  - When `REDIS_URL` is set, `RedisCoordinationAdapter` connects over native Node `net`/`tls` RESP2 sockets (zero npm runtime dependencies) to share `SET ... NX PX` nonces, sliding window counters (used by OTP limits, recovery limits, and Express `createCoordinationRateLimitStore`), and `PUBLISH`/`SUBSCRIBE` WS broadcasts across instances — falling back cleanly with warning logs if Redis transiently fails.

---

## 9. Structured Logging & End-to-End Traceability

### Feature: End-to-End Request & WebSocket Correlation
- **Why it was created:** Silent `catch` blocks, sparse `console.log` calls, and missing correlation IDs made intermittent 4xx/5xx, WS disconnect, transaction retry, and offline-sync bugs hard to diagnose.
- **What it does:**
  - **Frontend (`src/utils/logger.ts`, `src/api/http.ts`, `src/utils/deviceAuthWs.ts`, `src/queries/queryClient.ts`, `src/App.tsx`):**
    - Generates `x-request-id` and `x-trace-id` (`createTraceId()`) on HTTP calls (and `?traceId=` + payload `traceId` on WS connections).
    - Records server-returned correlation IDs onto `ApiError`, logs `QueryCache` / `MutationCache` failures, logs offline queue batches, and keeps a redacted 200-entry ring buffer (`getRecentLogs()`, `exportDiagnosticLogs()`) configurable via `VITE_LOG_LEVEL` or `localStorage.getItem('splitr-log-level')`.
  - **Backend (`src/utils/logger.ts`, `src/middleware/requestContext.ts`, `src/utils/errors.ts`):**
    - `requestContextMiddleware` propagates `requestId` and `traceId` via Node `AsyncLocalStorage<TraceContext>` and echoes `x-request-id` / `x-trace-id` headers (exposed in CORS `exposedHeaders`).
    - Auth middleware updates `TraceContext` with `personId`, `kid`, and `groupId`; WS connections bind `connectionId` + `traceId` for all socket message handlers.
    - All log lines emit structured single-line JSON controlled by `LOG_LEVEL`, recursively redacting sensitive secrets/tokens/signatures/recovery codes/private JWK fields (`redactSensitive`) while keeping boolean flags readable.

---

## 10. Configuration, Origins & Verification

### Dynamic Environment Configuration
- **Why it was created:** Hardcoding `http://localhost:3000`, `http://localhost:5173`, or specific Vercel origins in source files couples deployments to code edits and causes subtle production CORS/WS failures.
- **What it does:**
  - **Backend (`src/utils/env.ts`, `.env.example`):** `CORS_ORIGINS` (comma-separated, trimmed, trailing-slash normalized) is read dynamically per HTTP request and WS upgrade (`isOriginAllowed`). Startup uses `PORT` and optional `PUBLIC_URL`. Redis horizontal coordination activates automatically when `REDIS_URL` is configured.
  - **Frontend (`src/utils/env.ts`, `.env.example`):** Reads `VITE_API_URL` (supporting both full `http(s)://...` origins and same-origin reverse-proxy prefixes like `/api`), optional `VITE_WS_URL`, and optional `VITE_LOG_LEVEL`.

### Modular Code Organization
- Oversized monolithic files were decomposed into domain-focused submodules with writable CommonJS / ESM barrels so all imports and `node:test` mocks remain compatible:
  - Backend: `src/middleware/auth/*`, `src/ws/*`, `src/services/group/*`, `src/services/deviceAuth/*`, `src/services/passkey/*`, `src/utils/{logger,db,coordination,deviceKeys,env}.ts`, `src/controllers/helpers.ts`, `src/routers/helpers.ts`.
  - Frontend: `src/api/*`, `src/utils/store/*`, `src/components/modals/*`, `src/components/feed/*`, `src/components/GroupIcon.tsx`, `src/utils/logger.ts`, `src/utils/env.ts`.
