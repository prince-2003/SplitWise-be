# Splitr Platform — Holistic End-to-End Test Scenarios

This playbook defines the full-platform scenarios used to validate `DevDynamics` (backend) and `Splitr` (frontend, sibling repo `../Splitr`) end-to-end across REST, ECDSA P-256 device cryptography, WebSocket real-time query invalidation, MongoDB transactions, and offline-first sync.

---

## Part A: Automated Multi-Actor E2E Suite (`tests/holisticScenarios.test.ts`)

Run the whole backend suite (`node:test`, all `tests/**/*.test.ts`) with:
```bash
npm test
```
Before it, CI also runs `npx tsc --noEmit` and `npm run lint`; `npm run contract:check` verifies the shared contract copy in `../Splitr`.

The automated holistic suite boots the real server (`src/index.ts`, which mounts `createApp()` from `src/app.ts`), middleware pipeline, Zod validators, services, and `initDeviceAuthWs` WebSocket server against a stateful transactional in-memory MongoDB simulator (`tests/helpers/inMemoryDb.ts`):

### Backend Suite Index (`tests/`)

| Area | Files |
| --- | --- |
| Full-stack scenarios (this Part A) | `holisticScenarios.test.ts`, `appRouting.test.ts`, `userAndApp.test.ts` |
| Contract and crypto | `contract.test.ts` (canonical-string / money vectors shared with the frontend), `cryptoAndValidate.test.ts`, `authMiddleware.test.ts` |
| Auth, devices, recovery | `deviceAuthAndWs.test.ts`, `approvalCode.test.ts`, `groupDeviceRevoke.test.ts`, `joinTrust.test.ts`, `renameTrust.test.ts`, `claimTokenIssuance.test.ts`, `recoveryAddons.test.ts` (recovery codes, passkeys), `signInScenarios.test.ts` (the sign-in table in `EMAIL_VERIFICATION.md` 3.10), `newWayIn.test.ts` |
| Links | `inviteExpiry.test.ts` (claim-token and group-invite expiry, resend) |
| Ledger | `expenses.test.ts` (paise, backfill), `expenseConfirmation.test.ts`, `notices.test.ts` (change notices, who can clear a flag), `settlementConfirmation.test.ts` (also departure cleanup), `kittyRules.test.ts`, `transactionRetry.test.ts`, `idempotencySecrets.test.ts` |
| Groups and account | `group.test.ts`, `groupDirectAndNudges.test.ts` (1:1 conversion, nudge limits, owner transfer on deletion), `nudgesTemplatesKittyGdpr.test.ts` (nudges, templates, kitty, GDPR), `privacyHardening.test.ts` |
| Infra and ops | `config.test.ts`, `health.test.ts`, `proxyIp.test.ts`, `coordinationRedis.test.ts`, `loggerAndTrace.test.ts`, `webPushSsrf.test.ts`, `webPushLibrary.test.ts` |

Frontend tests (`../Splitr`): `npm test` (vitest) under `src/core/__tests__`, `src/features/__tests__`, `src/contract/__tests__`.

1. **Scenario 1 — Multi-User Onboarding, Anti-Hijack, Self-Join, Exact Cent Math & Real-Time WS Fan-Out**
   - `POST /users` signup registers `Person.publicKeys[]` (`keyRegistered: true`) for brand-new users.
   - Pre-invited members (`POST /groups`) cannot be hijacked via unauthenticated `POST /users` (`keyRegistered: false`).
   - Personal `?claim=` (`POST /groups/:id/claim`), shared-link self-join (`POST /groups/:id/join`), and member addition (`POST /groups/:id/members`) populate `Person` + `Balance`.
   - Multi-way uneven splits (`$10.00 = $3.34 + $3.33 + $3.33`) and `$0.01` settlements maintain exact zero-sum integer-cent balances, simplified debt suggestions, and real-time WS `query:invalidate` broadcasts (`detail`, `expenses`, `balances`, `settlements`, `settlementsHistory`, `['user', id, 'groups']`) with `actorKid`.

2. **Scenario 2 — Offline Queue Replay, Lock Release, Transaction Rollback & `409` Conflict Resolution**
   - Failed `400` writes abort transactions cleanly without emitting WS `query:invalidate` and release the in-flight `IdempotencyRecord` lock.
   - Replaying the exact `x-nonce` returns cached `201` without duplicate expenses; reusing an `x-nonce` with a modified payload returns `409`.
   - Non-owner `PUT`/`DELETE` returns `403` before leaking `409` version/deleted state.
   - Stale `expectedVersion` on `PUT` or `DELETE` returns `409` (`version_mismatch` with `currentVersion`, or `deleted`).

3. **Scenario 3 — Cross-Device Sign-In Approval, Account Link, 6th-Device Eviction & Offline Revocation Replay**
   - New device requests approval (`POST /users/device-auth/request`) and watches via WS `watch_request`; trusted device receives `device_auth:pending`, approves via `POST /users/device-auth/:id/respond`, and new device receives `device_auth:resolved` + ACKs (`device_auth:resolved_ack`).
   - Adding a 6th device via `POST /users/device-auth/account-link` + `complete` without `canChooseDevice` removes the least recently used device, pushes `device:revoked`, closes its live WS with `4001`, and rejects future HTTP calls (`403`).
   - Revoking an offline device (`DELETE /users/device-auth/devices/:kid`) delivers `device:revoked` on its next WS `auth_device` reconnect until `device:revoked_ack` completes it.

4. **Scenario 4 — Trust Boundary Isolation (`trustedForAccount: false`) & Upgrade**
   - Secondary-group claim and owner recovery (`POST /groups/:id/members/:personId/recover` -> `POST /groups/:id/devices/complete` with the member's `group_recovery` email proof) mark keys `trustedForAccount: false`.
   - Untrusted keys work inside their authorized group, return `403` on `/users/me/groups` and `/users/device-auth/*`, and do not receive `device_auth:pending` over WS until upgraded via a trusted `account-link`.

5. **Scenario 5 — Invite Secret Rotation, Unsettled Kick Block, Kick + Re-Add Recovery & Cross-Group Self-Rename**
   - `POST /groups/:id/invite/rotate` blocks old invite links (`403`) while existing members' ECDSA reads/writes keep working uninterrupted.
   - `DELETE /groups/:id/members/:personId` blocks unsettled members (`400`), kicks settled members (`204`), emits `group:kicked` over WS, and blocks kicked member access (`403`).
   - Re-adding a previously kicked member issues a fresh non-null `claimToken`.
   - `PATCH /groups/:id/me` enforces cross-group name uniqueness (`409`) and fans out `query:invalidate` across all groups the member belongs to.

---

## Part B: Live Full-Stack Browser QA Checklist (`DevDynamics` + `Splitr` + MongoDB Replica Set)

Run this checklist with MongoDB `--replSet rs0` (`docker compose up` or local `mongod` + `npm run dev` on backend & frontend) using two separate browser profiles (e.g. Chrome Profile A = Alice, Chrome Incognito B = Bob):

1. **Real-Time Multi-Tab Expense & Settlement Sync:**
   - Sign in as Alice (Profile A) and join the same group as Bob (Profile B). Confirm the WS indicator is connected in both.
   - In Profile A, add an expense (`Beach Dinner`, `$30.00` split `10/20`). Verify Profile B updates within ~1s **without refreshing or switching window focus**, including updated balances and simplified debt suggestions.
   - In Profile B, click **Settle Up** and record a settlement. Verify Profile A's **Settlement History**, **Balances**, and **Settle Up** cards update automatically.
2. **Offline Queue + Conflict Resolution UI:**
   - In Profile A DevTools -> Network -> **Offline**, add an expense and edit an existing expense (`v1`). Verify optimistic items appear in the feed and the offline queue badge shows `2 pending`.
   - In Profile B (online), edit that same expense (`v1 -> v2`).
   - Re-enable Network in Profile A. Verify `flushQueue()` uploads the new expense, surfaces the **Offline Sync Conflict** banner for the edited expense, and lets Alice choose **Keep Mine**, **Retry**, **Re-create as New** or **Discard**.
3. **Device Approval, Eviction & Live Revocation:**
   - In a fresh Incognito window (Profile C) choose **Sign in**, **Try another way** and enter Alice's email. Verify Profile C displays the 6-digit code and Profile A shows the incoming approval prompt immediately.
   - Enter the code shown on Profile C and approve in Profile A -> Profile C automatically unlocks all of Alice's groups.
   - Open **Manage Account Devices** in Profile A and revoke Profile C. Verify Profile C receives `device:revoked`, clears its local auth state, and stops reconnecting.
4. **Group-Only / Owner Recovery Isolation:**
   - On a clean browser (Profile D), have Alice issue an Owner Recovery link for Bob (`Group Members -> Recover`). Open the recovery link in Profile D and enter the code sent to Bob's email.
   - Verify Bob can view and add expenses in that group, while **Link Another Device** and **Account Approvals** are hidden and no `403` network polling occurs in DevTools.
5. **Invite Link Rotation & Kick:**
   - In Profile A (Owner), open **Share Group** -> **Reset Invite Link**. Verify Profile B stays operational and Profile B's **Share Group** modal fetches the newly rotated link when opened.
   - Settle Bob to zero and kick Bob in Profile A. Verify Profile B immediately removes the group from its sidebar via `group:kicked` and cannot re-enter with the old invite URL.
6. **Confirmations, Links & Kitty (manual, covered by backend tests above):**
   - Bob records a settlement to Alice: it shows as pending for both until Alice confirms (balances change only then). An expense Alice logs as paid by Bob stays pending until Bob confirms.
   - Open a claim link older than `CLAIM_TOKEN_TTL_DAYS` (or set the var to `1` and wait): it shows an expired message, and any member can issue a new one with **Send new invite link** in the members modal. Opening an expired group invite rotates the secret.
   - With Trip Kitty enabled, only the holder can spend from or refund the kitty; adding a person to a 1:1 ledger converts it to a normal group.
