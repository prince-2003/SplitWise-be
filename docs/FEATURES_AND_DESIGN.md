# Splitr — Features, Design Rationale & System Behavior Guide

This document explains **why** each subsystem and feature in **Splitr** (backend `splitr-be`, frontend `../Splitr`) was created, **what** it is supposed to do at runtime, and **where** it lives in the codebase.

---

## Table of Contents

1. [System Goals & Threat Model](#1-system-goals--threat-model)
2. [Zero-Password ECDSA P-256 Cryptography & Trust Boundaries](#2-zero-password-ecdsa-p-256-cryptography--trust-boundaries)
3. [Multi-Device Onboarding, Approval, Passkeys & Recovery Codes](#3-multi-device-onboarding-approval-passkeys--recovery-codes)
4. [Groups, Invites, Governance & Flatmate Templates](#4-groups-invites-governance--flatmate-templates)
5. [Expense Splitting, Integer-Paise Ledger, Confirmations & Settlements](#5-expense-splitting-integer-paise-ledger-confirmations--settlements)
6. [Payment Nudges, UPI Handles, Web Push & Privacy (GDPR)](#6-payment-nudges-upi-handles-web-push--privacy-gdpr)
7. [Offline-First PWA, Sync Queue, Idempotency & Conflict Isolation](#7-offline-first-pwa-sync-queue-idempotency--conflict-isolation)
8. [Real-Time WebSocket Engine & Horizontal Coordination](#8-real-time-websocket-engine--horizontal-coordination)
9. [Structured Logging & End-to-End Traceability](#9-structured-logging--end-to-end-traceability)
10. [Configuration, Source Layout & Verification](#10-configuration-source-layout--verification)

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
3. **Atomic Ledger Mutations:** Expense and settlement writes update group balances inside MongoDB multi-document transactions (`runInTransaction`) using integer-paise math (`src/utils/money.ts`, shared rules in `contract/money.ts`).
4. **Offline Queue with Conflict Isolation:** Offline writes carry a deterministic `x-nonce` as their `Idempotency-Key` and isolate server rejections (`400`/`404`/`409`) into an explicit conflict review queue rather than dropping them.

---

## 2. Zero-Password ECDSA P-256 Cryptography & Trust Boundaries

### Feature: Signed HTTP Authentication (`authenticateGroupDevice`, `authenticateAccountDevice`)
- **Why it was created:** Sending a bare `personId` or shared `groupSecret` lets any group member impersonate another member, and excluding query parameters or timestamps from signatures would allow tampering with `?expectedVersion=` or replaying captured read requests indefinitely.
- **What it does:**
  - Frontend signs every authenticated HTTP request (`Splitr/src/core/deviceAuth.ts`) using the canonical string built by `buildCanonicalRequest` in the shared `contract/signing.ts` (identical code on both sides):
    ```text
    ${METHOD}:${apiPath}:${timestamp}:${nonce}:${sha256Hex(bodyString)}
    ```
    where `apiPath` is the path with trailing slashes stripped **plus the raw query string** (`normalizeSignedPath`). The signature is ECDSA P-256 / SHA-256 (IEEE P-1363 encoding); `contract/vectors.json` pins test vectors for both repos.
  - Required headers: `x-person-id`, `x-nonce`, `x-timestamp`, `x-signature`.
  - **Timestamp window:** Requests outside `±5 minutes` (`TIMESTAMP_WINDOW_MS = 5 * 60 * 1000`) are rejected (`401`).
  - **Read replay guard (`consumeReadNonceIfNeeded`):** `GET` and `HEAD` requests consume `http-read:${personId}:${nonce}` for `TIMESTAMP_WINDOW_MS` via `CoordinationAdapter.consumeNonce` strictly *after* signature verification succeeds, blocking replay of captured read requests inside the clock-skew window. Writes are protected by idempotency records (section 7). Each nonce is recorded in process memory and, when configured, in Redis; if Redis errors the in-memory result is used (replays against this instance are still rejected). Single-instance trade-off: scale out only after making this fail closed.
  - **Group-scoped vs. Account-scoped keys:**
    - `authenticateGroupDevice` verifies against `Balance.publicKeys[]` for `(groupId, personId)`.
    - `authenticateAccountDevice` verifies against `Person.publicKeys[]` and falls back to `Balance.publicKeys[]` entries where `trustedForAccount !== false`.

### Feature: `trustedForAccount` Trust-Boundary Isolation (`requireTrustedDevice`)
- **Why it was created:** Group-only links (a secondary device joining a single group via `?claim=` when the user already has another device, or a group owner helping a member recover access via `createMemberRecoveryToken`) should grant access **to that group only** — not let a group owner escalate into taking over someone's entire cross-group account or approving new logins.
- **What it does:**
  - Keys added via secondary group joins or owner-issued group recovery are marked `trustedForAccount: false` and are **not** synced to `Person.publicKeys[]`.
  - Account-wide routes (creating groups/direct ledgers, listing/responding to OTP sign-in approvals, generating account links, unlocking other invited groups, managing passkeys/recovery codes, updating UPI, nudges/push subscriptions, GDPR export/deletion) require `requireTrustedDevice`.
  - A group-only key can be upgraded only through an account-trusted flow (`completeAccountLink`, cross-device OTP approval, passkey login, or backup recovery code).

### Feature: Credential Hashing & Secret Hygiene
- Group claim/invite/link tokens, poll tokens and account-link tokens are stored only as `sha256Hex` hashes.
- **Recovery codes** are hashed with HMAC-SHA256 keyed by `RECOVERY_CODE_PEPPER` (`h2:` prefix, `src/services/recoveryCodes.ts`); a database leak alone cannot be brute-forced. The pepper (>= 32 chars) is mandatory in production and must stay stable (rotating it invalidates outstanding codes). Dev/test fall back to an insecure fixed pepper with a warning.
- Real client IPs for HTTP and WS rate limits come from `TRUST_PROXY_HOPS` (0..10, default 1), applied identically by Express (`req.ip`) and `extractWsClientIp`. On Render (`RENDER` set by the platform) both use `CF-Connecting-IP` instead when it is a valid address (`platformClientIp`), because the proxy addresses in `X-Forwarded-For` change between requests; the header is ignored everywhere else.

### Feature: Bounded Device Keys & Automatic Eviction (`MAX_DEVICES = 5`)
- **Why it was created:** Without a per-member device cap, stale public keys accumulate indefinitely on `Balance` and `Person` documents and old browsers never learn they were replaced.
- **What it does:**
  - `Person.publicKeys[]` (the account list) is capped at `MAX_DEVICES = 5` and decides who is removed; `removeDeviceEverywhere` then takes that device out of every group. Group lists only drop keys that are not account devices (`capGroupKeys`), so a group-only recovery key can sit next to 5 account devices.
  - Each key has a `lastUsedAt`, written at most once an hour (`touchDeviceLastUsed`); keys without one count from `addedAt`.
  - Approving a 6th device: after the correct 6-digit code the server answers `409 DEVICE_LIMIT_REACHED` with the approver's other devices, least recently used first, and the request stays pending. The approver repeats the call with `removeKid`; removing and adding are one transaction. Nothing is removed otherwise, and the new device never sees the list.
  - Passkey, backup code, account link, device link and recovery email work the same way once their proof is accepted, for clients that send `canChooseDevice: true`: the same 409 with the devices (without the one that made the link), then the same request with `removeKid`. The 409 does not use up the code, link or proof; the passkey challenge is handed back tied to the same device key, so nobody else can replay it. Clients that do not send `canChooseDevice` still get the automatic removal of the least recently used device, named in `removedDevice`.
  - Devices removed by the limit are told `reason: "max_devices_evicted"` (WS `device:revoked` and the 403 body), so the client can keep unsynced changes for the same account.
  - Revoked or evicted keys trigger `recordDeviceRevocations` (creating a pending `DeviceAuthRequest` with `kind: "revocation"`, kept for a year, and broadcasting `device:revoked` over WebSockets) so even offline devices receive a revocation notice upon reconnecting. A 403 for an unknown key carries a `reason` only when the key really was removed; without one the client treats the key as lost and keeps the user's unsynced changes.
  - Revoking a device inside one group removes it from `Person.publicKeys[]` and emits account-wide `device:revoked` only if no other group still holds that `kid`.

---

## 3. Multi-Device Onboarding, Approval, Passkeys & Recovery Codes

### Feature: Cross-Device 6-Digit OTP Login Approval
- **Why it was created:** Users logging in by name/email on a new browser without an invite link need a phishing-resistant way to authorize the new browser from an existing trusted device.
- **What it does (`src/services/deviceAuth/approvals.ts`, `src/routers/user.ts`):**
  1. New browser generates a local account keypair and calls `POST /users/device-auth/request` (`requestDeviceApproval`). Backend generates a 6-digit OTP and a single-use `pollToken` (returned to caller, stored only as `sha256Hex` in `pollTokenHash` + `previousPollTokenHash` for 60s retry grace) and broadcasts `device_auth:pending` over WS strictly to trusted sockets.
  2. **Abuse controls:**
     - `overEmailLimit` (`src/utils/rateLimitStore.ts`): 10 requests per 15 min for one email from one network, and 100 for that email in all, so nobody else can use up the owner's allowance. Counted before the account lookup. `OTP_RESEND_COOLDOWN_MS` (30s) limits popups on trusted devices.
     - `MAX_PENDING_APPROVALS` (30) bounds open approval documents per person.
     - Unknown emails, accounts without devices and accounts at the cap get the same kind of answer, and asking again with the same device key returns the same request, as for a real one. If a real request becomes possible later it keeps that id and code.
     - `GET /users/device-auth/:requestId/status` (`verifyPollToken`) reads `x-poll-token` strictly from headers (no query string leakage into logs/proxies).
  3. Trusted device calls `POST /users/device-auth/:requestId/respond` (`approve` requires the 6-digit code shown on the new device; or `deny`), atomically claiming the request via `findOneAndUpdate`, authorizing the new key across all user groups (`authorizeKeyAcrossAllGroups`), and emitting `device_auth:resolved`.

### Feature: Account Link QR / URL & Auto-Unlocking Invited Groups
- **Why it was created:** Moving a session from laptop to phone via QR/link or letting an existing user open newly invited groups without re-opening every individual invite link improves multi-device ergonomics.
- **What it does (`src/services/deviceAuth/accountLinks.ts`):**
  - `POST /users/device-auth/account-link` creates a hashed `accountLinkToken` valid for 5 minutes; `POST /users/device-auth/account-link/complete` verifies the curve, consumes the token atomically, authorizes the key across all groups, clears open OTP approvals, and returns group secrets.
  - `POST /users/device-auth/unlock-invited` lets a trusted account device claim access to groups where the user is already a member (the web client's `useUnlockInvitedGroups.ts` invokes this automatically on boot when locked groups exist).

### Feature: WebAuthn Passkeys & Crockford Base32 Backup Recovery Codes
- **Why it was created:** Trusted devices can still be cleared or lost. Rather than weakening passwordless security with unauthenticated email links, Splitr adds hardware/OS-backed WebAuthn passkeys and one-time offline backup recovery codes. An account that has a synced passkey, an unused backup code or a recovery email needs one of them (or a signed-in device) next to the emailed code; an account with none is signed in by the emailed code alone, and its devices are told. The rule, the order of the steps and the scenarios: `docs/EMAIL_VERIFICATION.md` 1, 3.0 and 3.10. The optional recovery email signs a device in with a code sent to it, even when the main inbox is lost; see `docs/EMAIL_VERIFICATION.md` 3.8.
- **What it does:**
  - **Passkeys (`src/routers/passkey.ts`, `src/services/passkey/*`):** Powered by `@simplewebauthn/server` (`MAX_PASSKEYS = 10`). Relying party and origins come from `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` (required in production). Authenticated trusted devices register/list/delete passkeys (a second one, or replacing the backup codes, also needs an existing passkey or an emailed code: `src/services/newWayIn.ts`); unauthenticated browsers recover via `/users/passkeys/login/options` + `/login/verify`, which binds the browser's fresh ECDSA public key across all groups via `completeTrustedDeviceRecovery`.
  - **Recovery Codes (`src/routers/recoveryCodes.ts`, `src/services/recoveryCodes.ts`):** Generates `RECOVERY_CODE_COUNT = 8` codes formatted `XXXX-XXXX-XXXX` using unambiguous 32-char Crockford Base32 (`RECOVERY_CODE_ALPHABET`, `RECOVERY_CODE_LENGTH = 12`). Only peppered HMAC hashes are stored; plaintext codes are returned once and redacted in logs. Recovery via `POST /users/recovery-codes/recover` enforces per-IP (`10 / 15 min`), per-email-and-network (`8 / 15 min`) and per-email (`100 / 15 min`) rate limits.
  - **Alerts (`src/services/accountAlerts.ts`):** a sign-in with an emailed code on an existing account, a passkey, backup code, account link or account-wide group link, a new passkey and new backup codes are announced: email to the main inbox, push and a WS `account:security_alert` to the other trusted devices. Sent after the change is stored; a failed one is logged and undoes nothing. Recovery email sign-ins have their own (`docs/EMAIL_VERIFICATION.md` 3.8).

---

## 4. Groups, Invites, Governance & Flatmate Templates

### Feature: Multi-Member & 1-on-1 Direct Groups
- **Why it was created:** Users split both multi-person trip/household bills and quick 1-on-1 IOUs. Treating direct splits as standard 2-member groups lets both flows share the same cryptographic, balance, and settlement engine.
- **What it does (`src/services/group/*`, `src/routers/group.ts`):**
  - `POST /groups` validates emails/member names, ensures case-insensitive member name uniqueness per group (`409` on collision), creates `Balance` documents atomically inside a transaction, and returns `groupSecret` + per-member one-time `claimTokens`. Member objects carry a server-computed `claimed` flag (has this member registered a device key yet).
  - `POST /groups/direct` (`ensureDirectGroup`) finds or creates a 2-person direct ledger between caller and friend.
  - **1:1 conversion:** adding anyone to a direct group (`POST /groups/:groupId/members`) converts it into a normal group (`convertedFromDirectAt`, history kept); a converted group is never re-adopted as a direct ledger.

### Feature: Expiring Invite Links, One-Time Claims & Secret Rotation
- **Why it was created:** Invite links work like Google Drive links: fast onboarding for friends via `?group=...&secret=...`, paired with personalized `?claim=...` tokens so Alice's invite link cannot be claimed to impersonate Bob. Both expire so a leaked old link goes stale.
- **What it does (`src/utils/inviteExpiry.ts`):**
  - `POST /groups/:groupId/claim` atomically consumes a single-use hashed `claimToken` bound to a specific member slot. Claim tokens expire after `CLAIM_TOKEN_TTL_DAYS` (default 14); an expired token returns a distinct error message from `contract/errors.ts`. `POST /groups/:groupId/members/:personId/invite` (any member) re-issues a fresh claim token for a member who has not claimed yet.
  - `POST /groups/:groupId/join` lets new people self-join using the shared `groupSecret`, which expires after `GROUP_INVITE_TTL_DAYS` (default 30).
  - `GET /groups/:groupId/invite` returns the current `groupSecret` and **auto-rotates it once expired**; `POST /groups/:groupId/invite/rotate` (owner-only) rotates immediately (members are notified via WS `query:invalidate`). Rotating `groupSecret` does **not** break already-verified members' ECDSA HTTP/WS sessions.
  - Account links and device links (`?accountLink=`, `?link=`) are valid for 5 minutes (an owner's recovery link for 15) and stop working at once when the device that made them is removed or loses that group.

### Feature: Group Governance (Kick, Leave, Edit, Archive, Ownership Transfer)
- **Why it was created:** Groups evolve over time — owners leave, typos happen, settled trips finish, or inactive/removed members need cleanup without corrupting unsettled ledgers or stalling a group when the creator disappears.
- **What it does (`src/routers/group.ts`, `src/services/group/*`):**
  - **Self-Rename (`PATCH /groups/:groupId/me`):** Only the authenticated member can rename themselves, enforcing cross-group display-name uniqueness.
  - **Update / Archive (`PATCH /groups/:groupId`, `PATCH /groups/:groupId/archive`):** Owner-only on non-direct groups; archiving puts the group into read-only archived state.
  - **Departure cleanup:** when a member leaves, is kicked or deleted, their pending settlements become `cancelled` and pending expenses that reference them become `rejected` (section 5).
  - **Kick / Leave (`DELETE /groups/:groupId/members/:personId`, `POST /groups/:groupId/leave`):** Only **settled** members (zero paise balance) can leave or be kicked; kicking rotates `groupSecret`, clears the member's `Balance.publicKeys[]`, and emits `group:kicked` over WS.
  - **Ownership Transfer (`PATCH /groups/:groupId/owner`):** Owner transfers ownership to another active member who has already claimed at least one device key. When an owner's **account is deleted**, ownership passes automatically to the longest-standing remaining member (earliest in `members`; `pickLongestStandingSuccessorOwner` in `src/services/user.ts`).
  - **Owner Lost-Device Recovery (`POST /groups/:groupId/members/:personId/recover`):** Owner issues a 15-minute single-use `?link=` token for a member who lost group access (`trustedForAccount: false`). Opening it needs a code sent to the member's own email, so the owner cannot use it (`docs/EMAIL_VERIFICATION.md` 3.5a).

### Feature: Recurring Flatmate Templates
- **Why it was created:** Shared apartments repeatedly log the same monthly split (rent, Wi-Fi, utilities, maid/cook) with the same participant shares.
- **What it does (`GET/POST/PATCH/DELETE /groups/:groupId/templates`):** Lets any authenticated group member save, edit, list, and delete reusable expense split templates within the group.

---

## 5. Expense Splitting, Integer-Paise Ledger, Confirmations & Settlements

### Feature: Transactional Expenses & Floating-Point-Free Math
- **Why it was created:** JavaScript IEEE-754 floating point causes penny drift (`0.1 + 0.2 !== 0.3`), and partial failures between writing an `Expense` and updating member balances would permanently desynchronize group totals.
- **What it does (`src/services/ledger/*`, re-exported by the barrel `src/services/expenses.ts`):**
  - All money is stored and computed as **integer paise** (`amountPaise`, `split_details[].sharePaise`, `Balance.amountPaise`); rupee floats exist only at the API edge (`toPaise` / `fromPaise` in `src/utils/money.ts`). `sum(splits) === totalAmount` is validated exactly. `src/scripts/backfillPaise.ts` migrates legacy documents (idempotent, supports `--dry-run`).
  - `Balance` deltas are applied in a single `Balance.bulkWrite` inside `runInTransaction`, emitting WS `query:invalidate` strictly **after** commit.
  - **Creator-only & concurrency guards:** Editing (`PUT`) or deleting (`DELETE`) checks ownership *before* version/deletion checks (`409` if soft-deleted or `expectedVersion` mismatches). `DELETE` passes `?expectedVersion=` inside the signed URL query string so it cannot be stripped in transit.
  - Layout: `ledger/expenses.ts` (CRUD, disputes), `ledger/expenseConfirmation.ts`, `ledger/settlements.ts`, `ledger/balances.ts`, `ledger/kitty.ts`, `ledger/shared.ts`.

### Feature: Payer-Confirmed Expenses
- **What it does:** An expense naming a payer other than its creator is stored `pending` and does not touch balances until that payer confirms (`POST .../expenses/:expenseId/confirm`); `.../reject` sets `rejected`. Statuses: `active | pending | rejected` (legacy documents without a status are active). Departing members' pending expenses are auto-rejected.

### Feature: Change Notices
- **What it does:** when an expense that counts is added, changed or deleted, everyone with a share and the payer (except whoever did it) gets a push and an in-app notice. When a confirmed payment is undone, both of its sides do, except whoever undid it. Notices are sent after the write commits and can never fail it. They are read from the nudge inbox (section 6).

### Feature: Expense Disputes
- **What it does (`POST/DELETE /groups/:groupId/expenses/:expenseId/dispute`):** Any other group member can flag an expense with a reason; only the person who raised a flag can clear it. If that person left the group or deleted their account, whoever added the expense can clear that flag.

### Feature: Server-Enforced Trip Kitty
- **What it does (`src/services/ledger/kitty.ts`, `assertKittyRules` on create and update):** Expenses carry `kind` (`standard | kitty_topup | kitty_refund`) and `source` (`personal | kitty`). The pool is top-ups minus refunds minus kitty-sourced spends (active expenses only). Top-ups must be paid by the contributor from their own money and split 100% to the kitty holder (the holder cannot top up to themselves); kitty-funded spends and refunds can only be recorded by the holder, must be paid by the holder, and refunds are capped at the remaining pool (`409`; overspending via a kitty-sourced expense is allowed because the holder may front money). Rule violations return `400`. History written before the kitty was disabled or its holder changed is left untouched.

### Feature: Balances, Debt Simplification & Settlement Voiding
- **Why it was created:** Multi-person groups quickly create circular or redundant debts (`A -> B -> C`), debtors should not be able to unilaterally erase what they owe, and mistaken settlements must be reversible.
- **What it does:**
  - **Debt Simplification (`GET /groups/:groupId/settlements`):** `planTransfers` (`contract/transfers.ts`, shared with the app) finds the fewest transfers that clear all balances: exact up to 16 unsettled people, ID-order matching above that. Paying a listed row leaves the others unchanged.
  - **Creditor-confirmed settlements:** `POST /groups/:groupId/settlements` validates against net group balances (`from` owes > 0, `to` is owed > 0, `amount <= min(|fromNet|, toNet)`). A settlement recorded by the debtor is `pending` and leaves balances untouched until the creditor confirms (`POST .../settlements/:settlementId/confirm`); one recorded by the creditor is `confirmed` immediately. Statuses: `pending | confirmed | rejected | cancelled | voided`.
  - **`DELETE /groups/:groupId/settlements/:settlementId`:** on a pending settlement the debtor/owner cancels it (`cancelled`) or the creditor rejects it (`rejected`); on a confirmed one `from`, `to` or the owner voids it inside a transaction, reversing both balances and keeping a `voided` tombstone. Voiding is refused (`409`) once either side has left the group or deleted their account, because the debt it restores could never be cleared (expenses follow the same rule). `.../reject` is also available explicitly.

### Feature: Cursor Pagination
- **Why it was created:** Fetching unbounded histories on active groups bloats response payloads and hits browser `localStorage` limits.
- **What it does:** `GET /users/me/groups`, `GET /groups/:groupId/expenses`, and `GET /groups/:groupId/settlements/history` accept optional `?paginated=1&limit=...&before=...` cursors returning `{ items, nextCursor, hasMore }` (while keeping array responses backward-compatible when `paginated` is omitted). The frontend loads pages of 50 items with "Load older" controls.

---

## 6. Payment Nudges, UPI Handles, Web Push & Privacy (GDPR)

### Feature: UPI Handles, In-App Nudges & VAPID Web Push
- **Why it was created:** Calculating who owes whom is only half the workflow — reminding debtors gently and letting them pay quickly via UPI closes the loop without needing external chat apps.
- **What it does (`src/routers/user.ts`, `src/routers/group.ts`):**
  - `PATCH /users/me/upi` stores a user's UPI handle (trusted device).
  - `POST /groups/:groupId/nudges` sends a settlement reminder to another group member; recipients view and acknowledge reminders via `GET /users/me/nudges` and `PATCH /users/me/nudges/:nudgeId/read`. Change notices (`kind`: `expense_added | expense_edited | expense_deleted | payment_voided`) share the collection and come back in a separate `notices` array, one unread notice per person and expense. They don't count toward reminder limits, and their push text carries no title, name or amount.
  - `GET /users/push/vapid-key`, `POST /users/me/push-subscribe`, and `DELETE /users/me/push-subscribe` manage browser Web Push subscriptions alongside the PWA service worker. Push is disabled unless both `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` are set.
  - **SSRF guard (`src/utils/webPush.ts`):** subscription endpoints must be https on port 443, with no credentials, raw IPs or `.local`/`.internal`/`.localhost` names; DNS is resolved up front, private/loopback/link-local/CGNAT addresses are rejected, and the connection is pinned to the validated address (no redirects, 5s timeout).

### Feature: PII Enumeration Block & GDPR Data Export / Deletion
- **Why it was created:** Exposing `GET /users` or `GET /users/:id` would let anyone probe email addresses or balances, and users need self-service data portability and erasure rights.
- **What it does (`src/routers/user.ts`):**
  - Unauthenticated user enumeration endpoints (`GET /users`, `GET /users/:id`) are intentionally absent (`404`).
  - `GET /users/me/export` returns the signed-in user's exportable data bundle (trusted device).
  - `DELETE /users/me` (`deleteAccountSchema`) performs account anonymization/erasure with confirmation checks and idempotency protection; owned groups transfer to the longest-standing remaining member (section 4), and the pending ledger items of the departing member are closed. The deleted name is also removed from generated 1:1 titles, including groups converted from 1:1.
  - **Operator support (`src/scripts/support.ts`, `npm run support`):** there is no admin panel or admin endpoint. Unlocking an account, suspending it, deleting an expense, transferring a group and checking the ledger run locally and preview unless `--apply` is given; see [SUPPORT.md](SUPPORT.md). `Person.suspendedEmail` holds a suspended account's real address.

---

## 7. Offline-First PWA, Sync Queue, Idempotency & Conflict Isolation

### Feature: IndexedDB Query Persistence & Service Worker Shell
- **Why it was created:** Browsers cap `localStorage` around ~5 MB; caching growing expense/settlement histories there causes `QuotaExceededError` crashes and wipes offline reads.
- **What it does (frontend `../Splitr/src/core/queryClient.ts`, `vite.config.ts`):**
  - `vite-plugin-pwa` (`registerType: "prompt"`) caches the app shell for instant offline cold starts while keeping `/api` excluded from SW navigation fallback.
  - TanStack Query persists snapshots asynchronously into IndexedDB (`splitr-rq-cache` database), cleans up legacy `localStorage` keys, respects `MAX_CACHE_AGE_MS`, and avoids overwriting fresher live query data fetched during boot.

### Feature: FIFO `pendingQueue`, Atomic Idempotency & Conflict Isolation
- **Why it was created:** On unreliable mobile networks, requests time out after succeeding server-side or execute offline after another group member has already edited/deleted the target expense or changed balances. Dropping failed mutations behind a brief toast silently loses user entries, while retrying without idempotency creates duplicate expenses.
- **What it does:**
  - **Client FIFO Queue (`Splitr/src/core/store/queueSlice.ts`, `ledgerSlice.ts`):** Offline or network-failed `ADD_EXPENSE`, `UPDATE_EXPENSE`, `DELETE_EXPENSE`, and `RECORD_SETTLEMENT` operations are queued with a unique `nonce` and rendered optimistically in `useSplitrData.ts`.
  - **Backend `enforceIdempotency` (`src/middleware/auth/idempotency.ts`):** Runs *after* AuthN/AuthZ on writes using `nonce` / `Idempotency-Key` (records live 7 days via TTL index). Acquires an atomic lock (`statusCode: 0`, stale locks cleared after `30_000 ms`), rejects mismatched payload reuse with `409`, releases locks on 4xx/5xx or aborted streams, and replays cached `200`/`201`/`204` responses (kept off `GET` routes). **Sensitive responses are redacted before caching**: bodies containing secrets/tokens (any key ending in `secret`/`token(s)`, plus a known-key list such as `groupSecret`, `claimToken(s)`, recovery codes) are replaced by a marker, so the cache never stores live credentials.
  - **Conflict Isolation (`flushQueue` + `resolveConflict` in `queueSlice.ts`):** Network errors and `>= 500` server errors pause queue flushing cleanly to retry later; `400`, `404`, and `409` server rejections across all four mutation types move the item into `conflicts[]` (`ConflictBanner`) with explicit actions: **Keep Mine**, **Force Delete**, **Retry**, **Re-create as New**, or **Discard**.

---

## 8. Real-Time WebSocket Engine & Horizontal Coordination

### Feature: Authenticated `/ws` Hub & DoS Protections
- **Why it was created:** Polling APIs for real-time balance updates and 6-digit approval popups wastes bandwidth and delays UX, but exposing `/ws` outside Express's HTTP rate limiters opens DoS vectors (idle open sockets, spoofed `Origin` floods, message spam, or replaying captured handshake frames).
- **What it does (`src/ws/*`):**
  - **Dynamic Origin Check:** `verifyClient` validates `Origin` via `isOriginAllowed` (`CORS_ORIGINS`).
  - **Idle Auth Timeout & Per-IP Cap:** Sockets must complete signed `auth_device` or valid `watch_request` within `DEFAULT_WS_AUTH_TIMEOUT_MS` (`10s`) or be terminated (`ws.terminate()`). Concurrent connections per IP are capped at `DEFAULT_WS_MAX_CONNS_PER_IP` (`50`, returning HTTP `429` in `verifyClient` using proxy-safe `extractWsClientIp`).
  - **Inbound Message Rate Limit:** Per-socket token bucket (`WS_BUCKET_MAX_TOKENS = 20`, refilling `5/sec`) drops abusive flood frames and closes after `3` violations.
  - **Signed Replay Protection:** `verifyWsDeviceAuth` requires a signed timestamp (`WS_TIMESTAMP_WINDOW_MS = 5 min < WS_NONCE_TTL_MS = 10 min`) on `WS:/ws:${ts}:${nonce}:${bodyHash}`, verifies ECDSA keys (`src/ws/auth.ts`) against `Person.publicKeys[]` / `Balance.publicKeys[]` / pending revocations (ignoring rotated `groupSecret` for group-only sockets), and consumes nonces strictly *after* signature verification succeeds.
  - **Targeted Fan-Out:** Event names live in `contract/wsEvents.ts`. Emits `query:invalidate`, `device_auth:pending`, `device_auth:resolved`, `device:revoked`, and `group:kicked`, skipping untrusted sockets for account-sensitive `notifyTrustedQueryInvalidation` and approval popups.

### Feature: Zero-Dependency Multi-Instance Coordination (`CoordinationAdapter`)
- **Why it was created:** In-memory `Map` stores for nonces, rate limits, and WS sockets break once the backend scales across multiple instances (one instance misses WS invalidations or accepts a nonce already used on another instance).
- **What it does (`src/utils/coordination.ts`, `src/utils/rateLimitStore.ts`):**
  - When `REDIS_URL` is unset, `InMemoryCoordinationAdapter` handles single-node operation with expired-only pruning above `10,000` entries.
  - When `REDIS_URL` is set, `RedisCoordinationAdapter` connects over native Node `net`/`tls` RESP2 sockets (zero npm runtime dependencies) to share `SET ... NX PX` nonces, sliding window counters (used by OTP limits, recovery limits, and Express `createCoordinationRateLimitStore`), and `PUBLISH`/`SUBSCRIBE` WS broadcasts across instances — degrading to local behavior with throttled warning logs for rate limits/fan-out if Redis transiently fails (nonces fall back to the per-instance memory record).

---

## 9. Structured Logging & End-to-End Traceability

### Feature: End-to-End Request & WebSocket Correlation
- **Why it was created:** Silent `catch` blocks, sparse `console.log` calls, and missing correlation IDs made intermittent 4xx/5xx, WS disconnect, transaction retry, and offline-sync bugs hard to diagnose.
- **What it does:**
  - **Frontend (`Splitr/src/core/{logger,deviceAuthWs,queryClient}.ts`, `src/core/api/http.ts`):**
    - Generates `x-request-id` and `x-trace-id` (one per browser session) on HTTP calls (and `?traceId=` + payload `traceId` on WS connections).
    - Records server-returned correlation IDs onto `ApiError`, logs `QueryCache` / `MutationCache` failures, logs offline queue batches, and keeps a redacted 200-entry ring buffer (`getRecentLogs()`, `exportDiagnosticLogs()`) configurable via `VITE_LOG_LEVEL` or `localStorage.getItem('splitr-log-level')`.
  - **Backend (`src/utils/logger.ts`, `src/middleware/requestContext.ts`, `src/utils/errors.ts`):**
    - `requestContextMiddleware` propagates `requestId` and `traceId` via Node `AsyncLocalStorage<TraceContext>` and echoes `x-request-id` / `x-trace-id` headers (exposed in CORS `exposedHeaders`).
    - Auth middleware updates `TraceContext` with `personId`, `kid`, and `groupId`; WS connections bind `connectionId` + `traceId` for all socket message handlers.
    - All log lines emit structured single-line JSON controlled by `LOG_LEVEL`, recursively redacting sensitive secrets/tokens/signatures/recovery codes/private JWK fields (`redactSensitive`) while keeping boolean flags readable.

---

## 10. Configuration, Source Layout & Verification

### Validated Environment Configuration
- `src/utils/config.ts` (zod) validates the environment at startup and exits with code 1 listing offending variable **names** (never values). `.env.example` documents every variable; blank values count as unset.
- Always required: `MONGODB_URI`. With `NODE_ENV=production` also: `CORS_ORIGINS` (explicit, no `*`), `WEBAUTHN_RP_ID` + `WEBAUTHN_ORIGINS`, `RECOVERY_CODE_PEPPER`, `REDIS_URL` (or deliberate `ALLOW_SINGLE_INSTANCE=true`), and VAPID keys both-or-neither.
- Optional: `PORT`, `PUBLIC_URL`, `TRUST_PROXY_HOPS`, `LOG_LEVEL`, `WEBAUTHN_RP_NAME`, `REDIS_COMMAND_TIMEOUT_MS`, `VAPID_SUBJECT`, `WS_AUTH_TIMEOUT_MS`, `WS_MAX_CONNS_PER_IP`, `CLAIM_TOKEN_TTL_DAYS`, `GROUP_INVITE_TTL_DAYS`.
- `CORS_ORIGINS` is read per HTTP request and WS upgrade (`isOriginAllowed`, `src/utils/env.ts`). Frontend env: `VITE_API_URL` (full origin or same-origin prefix like `/api`), optional `VITE_WS_URL`, `VITE_LOG_LEVEL`.
- Probes: `GET /livez` (process up, no DB), `GET /readyz` (Mongo ping), legacy `GET /health`.

### Source Layout
- **Entry points:** `src/app.ts` exports `createApp()` (helmet, CORS, rate limiters, request context, health probes, routers, error handler) and is what tests mount; `src/index.ts` handles bootstrap (config validation, Mongo connect, HTTP server, `/ws`, graceful shutdown). Build output starts at `dist/src/index.js`.
- **Services:** `src/services/ledger/*` (barrel `expenses.ts`), `src/services/group/*` (barrel `group.ts`: `lifecycle`, `membership`, `directGroup`, `devices`, `templates`, `shared`), `src/services/deviceAuth/*`, `src/services/passkey/*`, plus `user.ts`, `nudges.ts`, `recoveryCodes.ts`. Barrels keep imports and `node:test` mocks stable.
- **Middleware / infra:** `src/middleware/auth/*` (device signature, group access, idempotency), `src/ws/*`, `src/utils/{config,env,logger,db,coordination,rateLimitStore,deviceKeys,inviteExpiry,money,webPush}.ts`.
- **Shared wire contract:** top-level `contract/` (signing canonical string and headers, money rules, WS event names, shared error messages, `vectors.json`, `hash.ts` with `CONTRACT_HASH`) is the single source of truth. `npm run contract:sync` copies it into `../Splitr/src/contract` and writes the hash on both sides; `npm run contract:check` verifies both copies (also run via `tests/contract.test.ts`). Edit only the backend copy.
- **Frontend (`../Splitr/src`):** `app/`, `pages/`, `features/`, `components/`, `domain/`, `lib/` (API client, device keys, query client), `store/` (one Zustand slice per concern), `contract/`; plus the `packages/pdf-writer` workspace. Details: the frontend's `docs/FEATURES-AND-ARCHITECTURE.md`.

### Build, Runtime & CI
- Node 22; `npm run build` (`tsc`) then `npm start` (`node -r module-alias/register dist/src/index.js`). The Dockerfile runs this under `tini` as the non-root `node` user with a `/readyz` healthcheck, so SIGTERM triggers graceful shutdown.
- ESLint 9 flat config (`eslint.config.mjs`, `npm run lint`). CI (`.github/workflows/ci.yml`, both repos) runs typecheck, lint, tests and build; both also run `npm audit --omit=dev` and a Docker image build.
- Test inventory and scenarios: see `HOLISTIC_TEST_SCENARIOS.md`.
