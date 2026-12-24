# Splitr Backend v2 — Frontend Overhaul Guide

This document describes the complete v2 API contract, ECDSA P-256 authentication & canonical signing rules, WebSocket protocol, TanStack Query invalidation taxonomy, and error contract for the Splitr backend.

---

## 1. Authentication & Cryptographic Signing

### Key Types & Canonical `kid`
- **Algorithm:** WebCrypto ECDSA **P-256** (`namedCurve: 'P-256'`) with **SHA-256** and **IEEE P1363** signature format (WebCrypto's default output for `SubtleCrypto.sign`), base64-encoded.
- **Public Key JWK:** `{ kty: 'EC', crv: 'P-256', x: string, y: string, ext: true }`.
- **Canonical `kid`:** `sha256Hex("${jwk.x}:${jwk.y}").slice(0, 16)`.
- **Key Stores (max 5 account devices; on a full account the user picks which one gives way):**
  - **Account-level (`Person.publicKeys[]`):** Account-trusted devices registered at sign-up (`POST /users`), first group join/claim, device linking (`trustedForAccount: true`), or account-wide device approval / account-link.
  - **Group-level (`Balance.publicKeys[]`):** Per-group device keys (`{ kid, jwk, label, addedAt, trustedForAccount }`). Group-only or owner-recovered keys have `trustedForAccount: false` and cannot manage account-wide settings until verified from a trusted device.

### Auth Headers
| Header | Used By | Description |
| :--- | :--- | :--- |
| `x-person-id` | ECDSA Account & Group routes | 24-char hex MongoDB `ObjectId` of the authenticated `Person`. |
| `x-nonce` | ECDSA Account & Group routes | Unique per-request string (UUID recommended). Acts as replay guard and idempotency key. |
| `x-signature` | ECDSA Account & Group routes | Base64 IEEE P1363 ECDSA P-256 SHA-256 signature of the canonical string. |
| `x-group-secret` | Invite-secret routes | Group invite secret (`UUID`) embedded in the group invite link. |
| `x-poll-token` | Approval polling | Secret poll token returned by `POST /users/device-auth/request` (also accepted via `?pollToken=`). |

### Canonical Payload Construction
- **HTTP Requests:**
  ```text
  ${METHOD}:${apiPath}:${nonce}:${sha256Hex(rawBody)}
  ```
  - `METHOD`: Uppercase HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
  - `apiPath`: Full request path without query string and with trailing slashes stripped (`path.replace(/\/+$/, '') || '/'`), e.g. `/users/me/groups` or `/groups/65a.../expenses`.
  - `nonce`: Exact value sent in `x-nonce`.
  - `sha256Hex(rawBody)`: Lowercase hex SHA-256 digest of the exact UTF-8 request body bytes (for `GET`/`DELETE` with empty body, `sha256Hex('')` = `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).
- **WebSocket `auth_device`:**
  ```text
  WS:/ws:${nonce}:${sha256Hex('')}
  ```

### Idempotency (`enforceIdempotency`)
- Applied to all account-scoped ECDSA endpoints (`/users/me/groups`, `/users/device-auth/*` authenticated routes) and all group-scoped ECDSA mutations (`POST /members`, `PATCH /me`, `GET /invite`, `POST /invite/rotate`, `POST /devices/link`, `GET /devices`, `DELETE /devices/:kid`, `POST /members/:personId/recover`, `DELETE /members/:personId`, `POST/PUT/DELETE /expenses*`, `POST /settlements`).
- Scoped uniquely by `(key: x-nonce, group: groupId | null, person: personId)`.
- Reusing the same `x-nonce` with identical method, path, and body hash replays the cached `2xx` response (`200`, `201`, or `204`).
- Reusing the same `x-nonce` while a request is still in flight or with a different method, path, or payload returns **`409 Conflict`**.
- `4xx`/`5xx` failures release the in-flight lock so the caller can retry after fixing the request.

---

## 2. REST API Reference

### Health
| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /health` | None | Returns `200 OK` (`"OK"`) when MongoDB is connected, `503` (`"DB not ready"`) otherwise. |

### Users & Account (`/users`)
*(Legacy `GET /users/:patientID/groups`, `GET /users`, and `GET /users/:personId` are removed.)*

| Method & Path | Auth | Request Body / Params | Response |
| :--- | :--- | :--- | :--- |
| `POST /users` | None (strict rate limit) | `{ name, email, publicKeyJwk?, deviceLabel? }` | `201` `{ _id, name, email, keyRegistered }`. If `publicKeyJwk` is provided and the user has 0 keys in `Person.publicKeys`, 0 `Balance` docs, and 0 `Group` memberships, stores the key in `Person.publicKeys[]`. Never adds keys to pre-invited or already-registered accounts. |
| `GET /users/me/groups` | `authenticateAccountDevice` + `enforceIdempotency` | — | `200` `Group[]` (without `groupSecret`, `members` populated with `{ _id, name }`). |

### Account-Level Device Auth (`/users/device-auth`)
*(All 6 authenticated device-auth endpoints live under `/users/device-auth/*`, NOT `/groups/:groupId/device-auth/*`.)*

| Method & Path | Auth | Request Body / Params | Response |
| :--- | :--- | :--- | :--- |
| `POST /users/device-auth/request` | None (strict rate limit) | `{ email, publicKeyJwk, deviceLabel? }` | `200` `{ requiresApproval, hasRegisteredDevices, requestId?, code?, pollToken? }`. Emits `device_auth:pending` + `query:invalidate` (`['account', 'approvals']`, `['account', 'devices']`, `['user', personId, 'groups']`) to trusted sockets. |
| `GET /users/device-auth/:requestId/status` | `verifyPollToken` (`x-poll-token` or `?pollToken=`) | Param: `requestId` | `200` `{ status: 'pending' \| 'approved' \| 'denied' \| 'completed' \| 'expired', groups?: [{ groupId, groupSecret }] }`. |
| `POST /users/device-auth/account-link/complete` | None (strict rate limit) | `{ accountLinkToken, publicKeyJwk, deviceLabel? }` | `200` `{ person: { _id, name, email }, groups: [{ groupId, groupSecret }] }`. |
| `GET /users/device-auth/devices` | `authenticateAccountDevice` + `enforceIdempotency` | — | `200` `[{ kid, legacyKid?, label, addedAt, groupCount }]` (merges `Person.publicKeys` and `Balance.publicKeys`). |
| `DELETE /users/device-auth/devices/:kid` | `authenticateAccountDevice` + `requireTrustedDevice` + `enforceIdempotency` | Param: `kid` | `204` (revokes across `Person.publicKeys` and all `Balance.publicKeys`, creates revocation notice, emits WS `device:revoked` & `query:invalidate`). |
| `GET /users/device-auth/pending` | `authenticateAccountDevice` + `requireTrustedDevice` + `enforceIdempotency` | — | `200` pending `DeviceAuthRequest[]` (`code, deviceLabel, createdAt, expiresAt`). |
| `POST /users/device-auth/:requestId/respond` | `authenticateAccountDevice` + `requireTrustedDevice` + `enforceIdempotency` | Param: `requestId`; Body: `{ action: 'approve' \| 'deny' }` | `200` `{ status: 'approved', groupCount }` or `{ status: 'denied' }`. |
| `POST /users/device-auth/account-link` | `authenticateAccountDevice` + `requireTrustedDevice` + `enforceIdempotency` | — | `201` `{ accountLinkToken }` (5-minute single-use token). |
| `POST /users/device-auth/unlock-invited` | `authenticateAccountDevice` + `requireTrustedDevice` + `enforceIdempotency` | `{ publicKeyJwk, deviceLabel? }` | `200` `{ groups: [{ groupId, groupSecret }] }`. |

### Groups, Invites & Group Devices (`/groups`)
| Method & Path | Auth | Request Body / Params | Response |
| :--- | :--- | :--- | :--- |
| `POST /groups` | None (strict rate limit) | `{ name, category?, members: [{ name, email }] }` | `201` `{ group, groupSecret, claimTokens, message }`. |
| `GET /groups/:groupId` | `allowMemberOrInviteSecret` (`x-group-secret` OR group ECDSA member) | Param: `groupId` | `200` `{ _id, name, category, owner, members: [{ _id, name }], createdAt }`. |
| `POST /groups/:groupId/join` | `verifyInviteSecret` (`x-group-secret`) | `{ name, email, publicKeyJwk, deviceLabel? }` | `200` `{ personId, person: { _id, name, email }, trustedForAccount, group }`. Atomically finds/creates `Person`, enforces distinct member name, adds to `group.members`, creates/updates `Balance.publicKeys` (`trustedForAccount: !hasOtherVerifiedDevice`), and syncs `Person.publicKeys` if first device anywhere. |
| `POST /groups/:groupId/members` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | `{ member: { name, email } }` | `200` `{ group, claimToken, message }`. |
| `POST /groups/:groupId/claim` | `verifyInviteSecret` (`x-group-secret`) | `{ claimToken, publicKeyJwk, deviceLabel? }` | `200` `{ personId, person: { _id, name, email }, trustedForAccount }`. Syncs `Person.publicKeys` if `trustedForAccount`. |
| `PATCH /groups/:groupId/me` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | `{ name }` | `200` updated `Person`. Enforces cross-group name uniqueness (`409` on conflict). |
| `GET /groups/:groupId/invite` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | — | `200` `{ groupSecret }`. |
| `POST /groups/:groupId/invite/rotate` | `authenticateGroupDevice` + `requireGroupMember` + `requireGroupOwner` + `enforceIdempotency` | — | `200` `{ groupSecret }`. |
| `POST /groups/:groupId/devices/link` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | — | `200` `{ linkToken, expiresAt }` (5-minute single-use). |
| `POST /groups/:groupId/devices/complete` | `verifyInviteSecret` (`x-group-secret`) | `{ linkToken, publicKeyJwk, deviceLabel?, emailProofToken? }` (proof of the member's email, only for owner recovery links; `409 LINK_REQUIRES_EMAIL_VERIFICATION` without it) | `200` `{ personId, person: { _id, name, email }, trustedForAccount }`. Syncs `Person.publicKeys` if `trustedForAccount`. |
| `GET /groups/:groupId/devices` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | — | `200` `[{ kid, label, addedAt }]`. |
| `DELETE /groups/:groupId/devices/:kid` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | Param: `kid` | `204`. Removes from `Person.publicKeys` and closes WS if this was the device's last active group. |
| `POST /groups/:groupId/members/:personId/recover` | `authenticateGroupDevice` + `requireGroupMember` + `requireGroupOwner` + `enforceIdempotency` | Params: `groupId, personId` | `200` `{ linkToken, expiresAt }` (`trustedForAccount: false`). |
| `DELETE /groups/:groupId/members/:personId` | `authenticateGroupDevice` + `requireGroupMember` + `requireGroupOwner` + `enforceIdempotency` | Params: `groupId, personId` | `204`. Settled members only (`400` if unsettled); rotates `groupSecret` and clears member keys. |

### Expenses, Balances & Settlements (`/groups/:groupId`)
*(All read and write endpoints strictly require `authenticateGroupDevice` + `requireGroupMember`; `x-group-secret` alone is NOT accepted.)*

| Method & Path | Auth | Request Body / Params | Response |
| :--- | :--- | :--- | :--- |
| `GET /groups/:groupId/expenses` | `authenticateGroupDevice` + `requireGroupMember` | — | `200` active `Expense[]` (`deletedAt: null`, sorted newest-first). |
| `POST /groups/:groupId/expenses` | `authenticateGroupDevice` + `requireGroupMember` + `requireSelfBodyField('paid_by')` + `enforceIdempotency` | `{ description, amount, paid_by?, split_details: [{ id, share }] }` | `201` created `Expense`. |
| `PUT /groups/:groupId/expenses/:expenseId` | `authenticateGroupDevice` + `requireGroupMember` + `requireSelfBodyField('paid_by')` + `enforceIdempotency` | `{ description, amount, paid_by?, expectedVersion?, split_details }` | `200` updated `Expense` (`403` if not payer, `409` on `deleted` or `version_mismatch`). |
| `DELETE /groups/:groupId/expenses/:expenseId` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | Optional `expectedVersion` in body or `?expectedVersion=` | `204` (`403` if not payer, `409` on `deleted` or `version_mismatch`). |
| `GET /groups/:groupId/balances` | `authenticateGroupDevice` + `requireGroupMember` | — | `200` `[{ person: { _id, name }, balance }]`. |
| `GET /groups/:groupId/settlements` | `authenticateGroupDevice` + `requireGroupMember` | — | `200` `[{ from: { _id, name }, to: { _id, name }, amount }]`. |
| `GET /groups/:groupId/settlements/history` | `authenticateGroupDevice` + `requireGroupMember` | — | `200` `Settlement[]` (sorted `settledAt` desc). |
| `POST /groups/:groupId/settlements` | `authenticateGroupDevice` + `requireGroupMember` + `enforceIdempotency` | `{ to, amount, note? }` | `201` created `Settlement`. |

---

## 3. WebSocket Protocol (`/ws`)

### Client -> Server Messages
1. **Authenticate Device (`auth_device`):**
   - **Account-level (recommended for main app socket):**
     ```json
     {
       "type": "auth_device",
       "personId": "<24-hex>",
       "nonce": "<uuid>",
       "signature": "<base64 signature of WS:/ws:<nonce>:<emptySha256>>"
     }
     ```
     Verified against `Person.publicKeys[]`, active `Balance.publicKeys[]` across group memberships, and pending revocations.
   - **Group-scoped:**
     Include `"groupId"` and `"groupSecret"` alongside `personId`, `nonce`, and `signature`.
2. **Watch Pending Approval (`watch_request`):**
   ```json
   { "type": "watch_request", "requestId": "<24-hex>", "pollToken": "<pollToken>" }
   ```
3. **Acknowledgments:**
   - `{ "type": "device_auth:resolved_ack", "requestId": "<24-hex>", "pollToken": "<pollToken>" }`
   - `{ "type": "device:revoked_ack", "requestId": "<24-hex>" }`
   - `{ "type": "device_auth:ack", "requestId": "<24-hex>" }`

### Server -> Client Messages
- `{ "type": "auth_ok", "personId": "..." }`
- `{ "type": "auth_error", "code": "device_auth_failed" | "poll_token_invalid", "message": "..." }`
- `{ "type": "device_auth:pending", "requests": [...], "replay": boolean }` *(trusted sockets only)*
- `{ "type": "device_auth:resolved", "requestId": "...", "status": "approved" | "denied" | "completed" | "expired", "groups"?: [...] }`
- `{ "type": "device:revoked", "kid": "...", "requestId"?: "..." }` *(closes socket with `4001`)*
- `{ "type": "group:kicked", "groupId": "..." }`
- `{ "type": "query:invalidate", "keys": string[][], "actorPersonId"?: string, "actorKid"?: string }`

---

## 4. Exact Query Key Taxonomy (`query:invalidate`)

All `query:invalidate` emissions occur **strictly after database transaction commit / persistence**. Frontend clients can pass each `key` directly to `queryClient.invalidateQueries({ queryKey: key })` and optionally skip redundant refetches when `actorPersonId === myPersonId && actorKid === myKid`.

| Query Key | Meaning / Backing Endpoint | Emitted On |
| :--- | :--- | :--- |
| `['user', personId, 'groups']` | `GET /users/me/groups` | `createGroup`, `addMember`, `joinGroup`, `kickMember` (remaining + kicked), `updatePersonName`, `requestDeviceApproval`, `respondToDeviceApproval`, `completeAccountLink`, `revokeAccountDevice`, `unlockInvitedGroups` |
| `['group', groupId, 'detail']` | `GET /groups/:groupId` | `addMember`, `joinGroup`, `kickMember`, `updatePersonName` |
| `['group', groupId, 'expenses']` | `GET /groups/:groupId/expenses` | `addExpenseToGroup`, `updateExpenseInGroup`, `deleteExpenseFromGroup`, `updatePersonName` |
| `['group', groupId, 'balances']` | `GET /groups/:groupId/balances` | `addExpenseToGroup`, `updateExpenseInGroup`, `deleteExpenseFromGroup`, `recordSettlement`, `kickMember`, `updatePersonName` |
| `['group', groupId, 'settlements']` | `GET /groups/:groupId/settlements` | `addExpenseToGroup`, `updateExpenseInGroup`, `deleteExpenseFromGroup`, `recordSettlement`, `updatePersonName` |
| `['group', groupId, 'settlementsHistory']` | `GET /groups/:groupId/settlements/history` | `recordSettlement`, `updatePersonName` |
| `['group', groupId, 'invite']` | `GET /groups/:groupId/invite` | `rotateGroupInviteSecret` |
| `['group', groupId, 'devices']` | `GET /groups/:groupId/devices` | `claimMemberToken`, `completeDeviceLink`, `revokeMyDevice` |
| `['account', 'devices']` | `GET /users/device-auth/devices` | `claimMemberToken`, `completeDeviceLink`, `revokeMyDevice`, `requestDeviceApproval`, `respondToDeviceApproval`, `completeAccountLink`, `revokeAccountDevice`, `unlockInvitedGroups` *(trusted sockets)* |
| `['account', 'approvals']` | `GET /users/device-auth/pending` | `requestDeviceApproval`, `respondToDeviceApproval`, `completeAccountLink`, `revokeAccountDevice`, `unlockInvitedGroups` *(trusted sockets)* |

---

## 5. Error Contract

All HTTP errors return JSON in the shape:
```json
{
  "message": "Human-readable error description"
}
```
With optional structured fields for optimistic concurrency conflicts (`409 Conflict` on `PUT`/`DELETE /expenses/:expenseId`):
- Deleted offline: `{ "message": "...", "reason": "deleted", "deletedAt": "<ISO date>" }`
- Stale version: `{ "message": "...", "reason": "version_mismatch", "currentVersion": 3 }`

| Status | Meaning |
| :--- | :--- |
| `400` | Zod validation error, invalid `ObjectId`, split sum mismatch, or unsettled kick attempt. |
| `401` | Missing `x-group-secret` or missing/malformed device auth headers (`x-person-id`, `x-nonce`, `x-signature`). |
| `403` | Invalid signature, unregistered/untrusted device key, invalid `x-group-secret`, invalid `x-poll-token`, non-member, non-owner, or editing another member's expense. |
| `404` | Group, expense, device, or pending request not found. |
| `409` | Duplicate email/name in group, name collision across groups, `x-nonce` in-flight or payload mismatch, or expense `deleted`/`version_mismatch` conflict. |
| `429` | Rate limit exceeded (`apiLimiter` 1000/15m, `strictCreateLimiter` 60/15m). |
| `500` | Unexpected server error. |
