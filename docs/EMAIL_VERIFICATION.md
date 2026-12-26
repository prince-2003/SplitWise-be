# Email ownership verification (one-time email codes)

Status: implemented on the backend (`security/hardening-and-prod-readiness`). Revision 2: approval-first
sign-in, claim links carry no identity (section 6). Revision 3: passkey first, one rule for the main inbox
(sections 1, 3.0, 3.1 and 3.10).

## 1. Why

Splitr is passwordless: an account is a set of ECDSA P-256 device keys. Until now nothing proved
that the person typing an email address owns it, so "the first key presented for an email becomes
that account". Two High-severity takeovers followed from that:

| # | Issue | Root cause |
|---|---|---|
| H1 | **Account squatting.** `POST /users` for an email with no account bound the caller's key as trusted. Groups that later invited that email auto-unlocked for the squatter (`unlock-invited`), who could set their own UPI ID and receive the real person's payments. | Self-asserted email accepted as identity. |
| H2 | **Claim-link hijack.** Any group member could re-issue an unclaimed invitee's claim link, claim it, and (as "first device of the invitee") get `trustedForAccount: true` = the invitee's whole account. | Possession of a claim link treated as proof of the email. |

Fix in one sentence: **a link only takes you somewhere; identity comes only from a trusted device,
passkey or recovery code (approval first), or from a one-time code sent to the inbox, and only a
verified email unlocks groups that invited it.**

What a code sent to the **main inbox** can do follows one rule, on every route that takes one:

> If the account has a **synced passkey, an unused backup code or a recovery email**, the code is not enough:
> one of those (or approval on a signed-in device) must follow. If it has none of them, the code signs the
> device in; the other devices stay and are told.

A signed-in device, a passkey that exists on one device only and used backup codes do not count: whoever lost
the device would be locked out by them. With a recovery email set up, a code sent to that second inbox adds a
device, without one from the main inbox (3.8). Accounts that never confirmed their email have their own rule
(3.1, last row).

## 2. Building blocks

### 2.1 One-time email codes (`src/services/emailVerification.ts`, `src/models/emailVerification.ts`)

| Property | Value | Why |
|---|---|---|
| Code | 6 digits, `crypto.randomInt(0, 1e6)`, zero-padded | Typeable on a phone, uniform. |
| Storage | `EmailVerification` doc keyed by `(emailHash, purpose)`, unique | One live code per address and purpose; a new request overwrites (invalidates) the old code **and** any unused proof. |
| `emailHash` | `HMAC-SHA256(pepper, "splitr:email:v1:" + normalizedEmail)` | Address never stored or logged in clear (logs carry the first 12 hex chars only). |
| `codeHash` | `HMAC-SHA256(pepper, "splitr:email-code:v1:" + emailHash + purpose + code)` | A DB leak does not reveal live codes (a bare SHA of 10^6 values would be trivially reversible, hence the pepper). |
| Pepper | `RECOVERY_CODE_PEPPER` (same secret as recovery codes, distinct domain prefixes) | Already required in production (config refuses to start without a >= 32 char value); dev/test fall back to a fixed dev pepper with a warning. |
| Compare | `crypto.timingSafeEqual` on the hex HMACs | Constant time. |
| Lifetime | 10 min (`codeExpiresAt`), TTL index on `expiresAt` purges docs | |
| Attempts | Max 5 per code. The attempt is reserved atomically (`$inc` with `attempts < 5` in the filter) **before** comparing, so parallel guesses can't exceed 5. The 5th wrong guess kills the code. | |
| Daily guess cap | 30 guesses per address and IP per 24 h, counted only for guesses against a **live** code and checked before a try is reserved | Bounds online guessing across many codes. A refused guess does not use up one of the code's 5 tries. Calls for an address with no live code are not counted, so anyone can't burn the owner's budget for free. |
| Purposes | `sign_in` (create account / bind a device), `verify_email` (existing signed-in account), `group_recovery` (open an owner recovery link, 3.5a), `recovery_add` and `recovery_sign_in` (3.8, own endpoints), `change_recovery` and `delete_account` (3.9, own endpoints) | A proof is only accepted for the purpose it was issued for. The last four are also bound to one account and one address. |

### 2.2 Send rate limits (coordination adapter = Redis in prod, in-memory otherwise)

* Every per-IP limit counts one IPv6 /64 as one IP (`hashIp`).
* 60 s resend cooldown per address (`EMAIL_CODE_COOLDOWN`).
* 3 sends per address per hour (`EMAIL_CODE_RATE_LIMITED`).
* 10 requests per IP per hour (`EMAIL_CODE_RATE_LIMITED`); plus the existing `strictCreateLimiter`.
* 429 responses carry `retryAfterSeconds` and a `Retry-After` header.

### 2.3 Proof tokens

A correct code is consumed and exchanged for an `emailProofToken`: 32 random bytes (base64url),
stored as SHA-256, bound to `(emailHash, purpose)`, valid 15 minutes, **single use** (burned
atomically inside the transaction that uses it). Requesting a new code voids an unused proof.

### 2.4 No account-existence oracle

* `POST /users/email-code/request` never looks the address up: known, unknown and deleted-account
  addresses get the identical `202`. Deleted-account placeholders (`deleted_<id>@deleted.splitr.local`)
  are simply never mailed.
* `POST /users/email-code/verify` never looks up accounts either.
* `POST /users` **without** a proof answers `{ keyRegistered: false }` for both a new and an existing
  email, and no longer creates a placeholder Person (anonymous callers could otherwise pre-register any
  address and pick its display name).
* Only a caller holding a valid proof (= the inbox owner) learns whether an account exists.

### 2.5 Sending (`src/utils/email/`)

* Gmail API over HTTPS (Render blocks SMTP): refresh-token grant against
  `https://oauth2.googleapis.com/token`, access token cached in-process until 60 s before expiry,
  `POST https://gmail.googleapis.com/gmail/v1/users/me/messages/send` with `{ raw: base64url(MIME) }`.
  10 s timeout per call (`AbortSignal.timeout`). A `401` from Gmail drops the cached token and retries once.
* MIME: RFC 2822, CRLF, `multipart/alternative` (text + HTML, both base64), RFC 2047 `B` encoding for
  non-ASCII headers, strict address validation so header injection is impossible.
  `From: Splitr <GMAIL_SENDER>`, `Auto-Submitted: auto-generated`.
* Env: `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REFRESH_TOKEN`, `GMAIL_SENDER` (optional in
  config validation; startup warning in production if missing or partial).
  * production + missing creds: `POST /users/email-code/request` -> **503 `EMAIL_UNAVAILABLE`** (server keeps running).
  * dev/test without creds: nothing is sent; logs `email.would_be_sent` with the hashed address; the
    code itself is included **only** when `NODE_ENV=development`.
  * Under the test runner (`NODE_ENV=test` or `node --test`) the env sender is force-disabled even if `.env`
    has real credentials, so tests can never send mail.
* Failures are logged at error level (`email.send_failed`, reaches Sentry) with stage / HTTP status /
  Google's short error identifier only. Never the address, code, token or credentials. If sending fails the
  stored code is discarded and the client gets **503 `EMAIL_SEND_FAILED`**.
* Templates (`template.ts`): every email (codes and notices) is plain data passed to one `renderEmail`
  layout, which writes the HTML and the plain text from the same content and escapes every value. Table
  layout, inline styles, the design system's light and dark tokens, logo attached inside the message
  (CID), no links, no remote images, no tracking. Codes keep the subject `Your Splitr code: 123456`.
  Preview all of them without sending: `npm run email:preview -- out.html`.

### 2.6 Logging / Sentry

`code` values that look like OTPs, any key ending in `token`/`secret`, `email`, `codeHash`,
`proofTokenHash` and `emailCode` are redacted by `redactSensitive` (also used by the Sentry scrubber,
which additionally strips request bodies). Service logs only ever carry `emailHash` prefixes.

## 3. Rules

### 3.0 Signing in on a new device

The app offers **Sign in with passkey**. "Try another way" asks for the email and then shows one step per
screen, always these and in this order, whatever the account has:

1. approve on another signed-in device ("I don't have my devices" goes on)
2. a code sent to the main inbox; after a right code the server applies the rule of section 1
3. a backup code
4. a code sent to the recovery email
5. contact support

Each step asks the server for something only when it is reached: the other devices are not disturbed and no
email is sent before that. Nothing says which steps can work until something is proved: after a right
main-inbox code the server names what the account has (`oneMoreStep`) and the app offers only that.

After a sign-in by email code, backup code or recovery email the app asks "Still have your old device?" and
offers to remove it.

#### Approval on another device

`request` is made when step 1 is reached:
`POST /users/device-auth/request { email, publicKeyJwk, deviceLabel }` (unchanged, enumeration-safe:
unknown, keyless and rate-capped emails get an identical synthetic response). For a real account it
creates the pending request (6-digit code shown on the **new** device) and now also:

* **Web Push** to the account's trusted devices (`sendDeviceApprovalPush`, `src/utils/webPush.ts`),
  reusing the existing VAPID sender and its SSRF-pinned transport. Fixed text, no code, no email:
  title `New sign-in request`, body `Someone is trying to sign in to Splitr on <device label>. Open
  Splitr to approve or deny.`, `tag: "splitr-device-approval"`, `url: "/"`, urgency high, TTL 10 min.
  The label is attacker-controlled, so it is reduced to letters, spaces, `( ) -` (NFKC, max 40 chars;
  no digits, URLs or punctuation, so it cannot carry a code or link); fewer than 2 letters -> `a new device`.
  Only subscriptions registered by a key that is still an account key (or legacy ones without a `kid`)
  receive it. Sent once per new request, and again on a re-request of the same key only after the 30 s
  resend cooldown; at most **3 approval pushes per account per 10 min** (`approval-push:<personId>`).
  Fire-and-forget, so response timing does not depend on it.
* WS `device_auth:pending` to trusted devices (unchanged).
* `GET /users/device-auth/pending` (signed, trusted account device) lists pending requests:
  `[{ _id, deviceLabel, createdAt, expiresAt }]`. No code (the approver types the code shown on the new
  device), no location (none is stored).

The next step, the code to the main inbox, is 3.1.

### 3.1 Account creation and device binding: `POST /users` + `emailProofToken`

`signInWithEmailProof` (`src/services/user.ts`) applies, in order:

| Situation for the proven email | Result |
|---|---|
| No account | Create it with this key, `emailVerifiedAt = now`. |
| This key is already one of the account's keys | Mark the email verified. |
| Account **verified**, with a synced passkey, an unused backup code or a recovery email | No change: `{ keyRegistered: false, requiresDeviceApproval: true, oneMoreStep }`. The proof is not consumed. |
| Account **verified**, with none of those | This key is added as one more device. The others stay; the account gets the `email_code_sign_in` email, push and in-app alert. On a full account the caller picks the device to remove (section 5). The proof is consumed. |
| Anything else: unverified (legacy or squatted) account, placeholder created by an inviter, claim-only person | **The inbox owner wins.** This key becomes the account's only device: every other device key (Person + every group Balance), passkey and recovery code is revoked (revocation records + WS notifications to those devices), push subscriptions are cleared, the UPI ID is cleared if the account had credentials, pending approvals and account links are cancelled, `emailVerifiedAt = now`, then the key is authorized in all the account's groups. **If anything would be revoked the caller must send `replaceExistingDevices: true`**; otherwise `409 EMAIL_ACCOUNT_HAS_OTHER_DEVICES` (proof not consumed, so the confirmed retry reuses it). |

Everything runs in a transaction that re-reads the account, so the plan can't go stale between the
preview and the write.

Without a proof `POST /users` never binds a key (only recognises an already-registered key, as before).
Device approval, account link, passkey and recovery code need no code from the main inbox.

### 3.2 Verified-email gating of invites

Group membership by email is created by **other** people typing an address. So for an account with
`emailVerifiedAt = null`, `authorizeKeyAcrossAllGroups` (used by `unlock-invited`, device approval,
account links, passkey and recovery-code sign-in) only unlocks groups where the person already has at
least one device key on their Balance, i.e. groups they already used. Groups that merely invited the
email stay locked (`lockedGroupCount`) and `GET /users/me/groups` marks them
`emailVerificationRequired: true` and omits members' `upiId` for them.

Existing users lose nothing they already had (every group they used has a key on its Balance). To
unlock pending email invites they verify once: `verify_email` code -> `POST /users/me/email-verification`
from a trusted, signed-in device. That sets `emailVerifiedAt` without touching devices or UPI ID.

### 3.3 Claim links

A claim link only says **which seat**; it never proves who the caller is. There is no group-only claim
any more. `POST /groups/:groupId/claim` (invite secret) succeeds, with full account trust, only when:

* **(a) signed** by a trusted account key of the invitee, whose email is verified (the body key must be
  the signing key). The key is bound to this seat (`trustedForAccount: true`), the token is consumed,
  members get an invalidation. Nothing else on the account changes. Signed by another account ->
  `409 CLAIM_ACCOUNT_MISMATCH`. Signed by the invitee but the account is unverified ->
  `409 CLAIM_REQUIRES_EMAIL_VERIFICATION` (verify via `POST /users/me/email-verification`, then retry
  signed), the same gate as `unlock-invited` (3.2).
* **(b) `emailProofToken`** (purpose `sign_in`) for the invitee's email. Same rules as `POST /users` +
  proof (3.1), applied to the invitee's email: placeholder -> becomes a verified account with this key,
  token consumed, every group of the account returned; unverified account with other devices ->
  `409 EMAIL_ACCOUNT_HAS_OTHER_DEVICES` unless `replaceExistingDevices: true`; verified account ->
  the rule of section 1: added as a device, or `409 CLAIM_REQUIRES_DEVICE_APPROVAL` with `oneMoreStep`.
* Neither: nothing is written, the token stays valid and the answer is `409 CLAIM_REQUIRES_EMAIL_VERIFICATION`
  (email code, retry with the proof), the same whether or not the invitee has an account.

All 409s carry `maskedEmail`. A proof for a different inbox fails (`400 EMAIL_PROOF_INVALID`) and writes
nothing. Deleted accounts -> 403.

`POST /groups/:groupId/claim/preview { claimToken }` (invite secret) shows who the seat is for before
claiming: `{ personId, name, maskedEmail, expiresAt }`; `maskedEmail` = first 2 characters of the local
part (1 if it is 2 or shorter) + `***@` + full domain, e.g. `as***@gmail.com`. 403 for invalid, expired,
used or deleted.

`GET /groups/:groupId` with only the invite secret no longer returns members' `upiId` (it never returned
emails). Signed members still see them.

**Invitees without an email:** the backend requires an email for every member (`createGroup`,
`addMember`, `join` all validate it), so name-only invitees do not exist today. If they are ever added,
their seat can only be claimed by a signed-in device of theirs (there is no inbox to prove).

### 3.4 Re-issuing a claim link

`POST /groups/:groupId/members/:personId/invite`: **any member on a trusted account device** may
re-issue (a link is not a credential any more, see 3.3). Group-only keys get 403. Re-issuing nulls the
old token before minting a new one, so the previous link stops working. Rate limit: 5 re-issues per
group + invitee per hour -> `429 INVITE_REISSUE_RATE_LIMITED` with `retryAfterSeconds` and `Retry-After`.
`Balance.invitedBy` is still recorded (informational only).

### 3.5 Joining with an invite link (`POST /groups/:groupId/join`)

* **Signed** by a trusted account device (optional signature; the body key must be the signing key):
  allowed only with the signer's own email -> joins with `trustedForAccount: true`. Any other email
  (another account's, or one with no account) -> `403 JOIN_ACCOUNT_MISMATCH`.
* Unsigned, key already on the Person -> trusted (legacy clients that do not sign the join).
* Unsigned, email unused (no keys, passkeys, codes, balances, groups or device-auth requests) -> guest
  seat, group-only key (`trustedForAccount: false`). This is the one remaining group-only path: the guest
  chose a fresh address, nothing of anyone else's is reachable. They upgrade with an email code
  (`POST /users` + proof with the same key).
* Unsigned, anything else -> **409 `EMAIL_IN_USE`** ("sign in on this device first, then join"). This now
  includes a guest device re-using its guest email for a second group.

### 3.5a Owner recovery links

`POST /groups/:groupId/members/:personId/recover` gives the group owner a 15-minute link for a member who
lost their devices. The owner sees that link, so it proves nothing about who opens it.
`POST /groups/:groupId/devices/complete` therefore needs an `emailProofToken` (purpose `group_recovery`)
for the **member's stored email**:

* No proof -> `409 { code: "LINK_REQUIRES_EMAIL_VERIFICATION", maskedEmail }`. Wrong inbox, wrong purpose,
  expired or used proof -> `400 EMAIL_PROOF_INVALID`. Neither uses up the link.
* With the proof -> a group-only key (`trustedForAccount: false`). Link and proof are used up in the same transaction.
* `group_recovery` codes do nothing else: they cannot sign in or verify an account, and sign-in codes do not
  open a recovery link.
* Only the owner's recovery link is issued now (`Balance.deviceLinkKid: null`). `completeDeviceLink` still handles
  a member's own link (`deviceLinkKid` set to the signing device), though no route creates one.

### 3.6 Signing out / switching accounts on a device

`DELETE /users/device-auth/devices/:kid` (signed, trusted account device, idempotent via `x-nonce`)
accepts the caller's own `kid`: the key is removed from the Person and every Balance, push subscriptions
registered by it are deleted, a revocation is recorded and other devices are notified. `204`; the key's
signatures are refused afterwards. The client then drops its key pair and signs in to the other account
(approval first, or email code). There is no "last device" guard: signing out the only device leaves
recovery to passkeys / recovery codes / email (unverified accounts) as usual.

### 3.7 Deleted accounts

`createGroup`, `addMember`, `join`, `inviteMember` (re-issue), `claim` and `signInWithEmailProof` all
reject deleted-account placeholder emails, so a deleted account's seat cannot be revived by re-invite +
claim. `deleteMyAccount` also clears `emailVerifiedAt`. Deleting needs an emailed code (3.9).

### 3.8 Recovery email (`src/services/recoveryEmail.ts`)

An optional second address on `Person.recoveryEmail` (`select: false`). It is not unique: one inbox may
back up several accounts.

* **Set, change, remove**: only a signed, trusted account device; changing and removing also need a code
  from an inbox of the account (3.9). A `recovery_add` code sent to the new address confirms it. It must be a
  different inbox from the main email: case, `+suffix` and, for Gmail, dots and `googlemail.com` are ignored
  when comparing (`mailboxOf`).
* **Never returned in full.** The API and the data export give `r•••i@gmail.com` and the date it was added.
* **Emails**: added -> both addresses. Changed or removed -> the old recovery address and the main one
  (the new one gets "added"). Sign-in with it -> both, plus a push and a WS event
  (`account:recovery_sign_in`) to the other trusted devices. They are sent after the response and a failed
  one is logged (`recovery_email.notice_failed`), never retried.
* **Sign-in** needs only a `recovery_sign_in` proof of the recovery inbox. The main email is typed to name
  the account; no code goes to it, so losing that inbox does not matter. The proof is used up inside the
  transaction that adds the device, where the stored address is checked again, so changing or removing the
  recovery email stops a sign-in that is under way.
* **No oracle.** `/request` issues a code for any typed address and answers before it looks at the
  account. The email goes out only on a match, always to the stored spelling. A wrong address, no recovery
  email and a wrong code all look the same.
* **Limits**: 5 tries per code; per account and typed inbox a 60 s cooldown, 3 codes per hour and 10
  requests per day (so at most 50 guesses a day, from any number of IPs); 5 confirmation codes per address
  per hour; and the per-IP limits of 2.2. No limit is per account alone: the endpoints are open, so anyone
  who knows the main email could then lock its owner out.
* Cleared by account deletion, by `suspend`, and when the inbox owner reclaims an unverified account.

### 3.9 Changes that need a code as well as a signed-in device

Changing or removing the recovery email, deleting the account, adding **another** passkey and replacing the
backup codes need a code from the **main inbox or the
current recovery inbox** (`approveChange` in `src/services/recoveryEmail.ts`), so a device left signed in is
not enough. Each code approves one action, and the proof is used up in the transaction that makes the change.

* Adding a first recovery email needs only the code sent to it: someone who can no longer read the main inbox
  must still be able to add one. In return, a recovery email approves changes only once it is 7 days old. The
  main inbox always can.
* The first passkey and the first backup codes need nothing more. For another passkey or new codes, one of the
  account's own passkeys is accepted instead of a code (`src/services/newWayIn.ts`).
* An account that never confirmed any inbox (`emailVerifiedAt` null and no recovery email) can be deleted
  without a code: its address may be a typo nobody can read.
* Support can delete an account without the code after checking the person (`docs/SUPPORT.md`).
* The app cached on a phone from before this shows the server's message, which asks to reload.

### 3.10 Scenarios

Every row has a test. Server: `tests/signInScenarios.test.ts` unless named otherwise. App (`../Splitr`):
`src/app/__tests__/signInSteps.test.tsx`, and `src/store/__tests__/lostKey.test.tsx` for 1 and 4.

| # | Situation | How they get in | Server test | App test |
|---|---|---|---|---|
| 1 | Same browser | Already in | (nothing new to decide) | yes |
| 2 | New phone, synced passkey | Passkey | yes | yes |
| 3 | New laptop, still has the phone | Approve on the phone | `approvalCode.test.ts` | yes |
| 4 | The browser lost its key, nothing set up | Emailed code; the dead key is replaced and unsynced changes stay | yes | yes |
| 5 | Lost the only phone, nothing set up | Emailed code, then "Still have your old device?" | yes | yes |
| 6 | Lost the phone, has backup codes | Emailed code and a backup code (or the backup code alone) | yes | yes |
| 7 | Lost the phone, has a recovery email | Emailed code and a code to the recovery email (or that one alone) | yes | yes |
| 8 | Lost the phone and the main inbox, has a recovery email | Main address typed, code to the recovery email | yes | yes |
| 9 | Set something up but cannot use any of it | Support | yes | yes |
| 10 | Lost everything, nothing set up | No access | yes | yes |
| 11 | Someone else reads the inbox, account protected | Stopped at "One more step" | yes | yes |
| 12 | Someone else reads the inbox, nothing set up | Gets in; the owner is told and can remove the device | yes | same screens as 5 |
| 13 | In-app browser without passkeys | The other steps | (same routes) | yes |
| 14 | Invited, no account yet | Preview, then an emailed code | `emailVerification.test.ts` | yes |

## 4. Threat cases

| Case | Outcome |
|---|---|
| **Squatter, new** (types someone's email on `POST /users`) | No proof -> nothing bound, nothing created. |
| **Squatter, legacy** (account created before this change by someone else's device) | Can't verify (no inbox) -> no new email invites unlock for them. The inbox owner proves the email, confirms "sign out other devices", and gets the account; squatter's keys, passkeys, recovery codes are revoked and the squatter-set UPI ID is cleared. |
| **Claim-link hijack** (member re-issues/claims an invitee's link) | Any member can re-issue, but the link alone claims nothing: it needs the invitee's own verified signed-in device or a code from the invitee's inbox. |
| **Owner opens a member's recovery link** to act as them (e.g. confirm a settlement that clears the owner's debt) | Refused without a code from the member's inbox. The email says not to share it with the group owner. |
| **Approval-push phishing** (attacker requests sign-in with a crafted device label) | Push text is fixed; the label is letters-only (no digits/URLs), so it cannot carry a code or link; the code is only shown on the requesting device and must be typed on the approver. At most 3 pushes / 10 min per account. |
| **Genuine user, new device** | See 3.10. Unverified legacy account: a 409 warns that other devices exist; they can approve from an old device instead, or consent to replace them. |
| **Genuine user without the inbox** (lost access to email) | Keeps everything; can still add devices via approval / passkey / recovery codes; can't verify, so email invites (claim links and `unlock-invited`) stay locked. They can still join via an invite **link** signed from their device. |
| **Someone else controls the main inbox** (compromised / recycled address) | Account with a synced passkey, unused backup code or recovery email: the inbox alone gets nothing. Account with none of them: they get a device, the owner's devices stay and are told (push, in-app alert) and can remove it. Accepted: the alternative is that losing a phone loses the account. The app therefore asks everyone to add a passkey, and then weekly until there is a way back. |
| **Attacker controls the recovery inbox** and knows the main email | Gets a device on the account; the main inbox is not needed. Accepted so that losing the main inbox is survivable. Both inboxes and the other devices are told, and any trusted device can remove the recovery email and sign the new device out. |
| **Attacker knows both addresses, reads neither** | Can mail the recovery inbox up to 3 codes an hour and use up that pair's 10 requests of the day; guessing succeeds with <= 5e-5 per day. Approval, passkeys and backup codes still work. |
| **Code guessing** | 5 tries per code, 3 codes/hour, 30 counted guesses/day per address and IP. From many IPs the ceiling is 360 guesses a day (3 x 5 x 24) -> <= 3.6e-4 success per day per address. |
| **DoS** | An attacker can spend an address's 3 sends/hour or (with live codes, which mail the victim) the 30 guesses/day of their own IP. Accepted: standard OTP trade-off, time-bounded. |

## 5. API contract for the frontend

Error bodies are `{ message, ...details }`; `details.code` is a stable string to branch on.
"Signed" = the usual `x-person-id` / `x-nonce` / `x-timestamp` / `x-signature` (+ optional `x-key-id`) device signature.

### `POST /users/email-code/request` (unsigned)
Request `{ "email": string, "purpose"?: "sign_in" | "verify_email" | "group_recovery" }` (default `sign_in`).
* `202 { "sent": true, "expiresInSeconds": 600, "resendAfterSeconds": 60 }` for every valid address.
* `429 { code: "EMAIL_CODE_COOLDOWN" | "EMAIL_CODE_RATE_LIMITED", retryAfterSeconds }` + `Retry-After`.
* `503 { code: "EMAIL_UNAVAILABLE" }` (not configured) or `{ code: "EMAIL_SEND_FAILED" }` (Gmail error; retry later).
* `400` invalid email.

### `POST /users/email-code/verify` (unsigned)
Request `{ "email", "purpose"?, "code": "123456" }`.
* `200 { "emailProofToken": string, "expiresInSeconds": 900 }`.
* `400 { code: "EMAIL_CODE_INVALID", attemptsRemaining }` / `{ code: "EMAIL_CODE_ATTEMPTS_EXCEEDED" }` / `{ code: "EMAIL_CODE_EXPIRED" }` (expired, used, superseded or never sent -> request a new code).
* `429 { code: "EMAIL_CODE_RATE_LIMITED", retryAfterSeconds }` (daily cap).

### `POST /users` (unsigned)
Request `{ name, email, publicKeyJwk, deviceLabel?, acceptedTermsVersion?, emailProofToken?, replaceExistingDevices? }`.
* With `emailProofToken` (purpose `sign_in`, same email) **and** `publicKeyJwk`:
  * `201 { _id, name, email, upiId, keyRegistered: true, emailVerified: true, created: boolean, replacedDevices: boolean, groups: [{ groupId, groupSecret }] }` -> signed in; store the group secrets like the approval flow does.
  * `201 { keyRegistered: false, requiresDeviceApproval: true, oneMoreStep: { passkey, backupCode, recoveryEmail, otherDevice } }` -> protected account: offer the ones that are `true`. `requiresDeviceApproval` is what clients from before `oneMoreStep` read.
  * `409 { code: "DEVICE_LIMIT_REACHED", devices }` with `canChooseDevice: true`, see "Choosing a device" below.
  * `409 { code: "EMAIL_ACCOUNT_HAS_OTHER_DEVICES", otherDeviceCount, passkeyCount, hasRecoveryCodes }` -> show "This email is signed in on N other device(s). Approve this device from one of them, or sign them all out and continue." Retry the same body with `replaceExistingDevices: true` (proof still valid ~15 min).
  * `400 { code: "EMAIL_PROOF_INVALID" }` -> proof expired/used/wrong email: restart at request.
* Without a proof: unchanged contract. `201 { keyRegistered: false }` for new **and** existing emails (new emails are no longer created), or the profile when this exact key is already registered.

### `GET /users/me/email-verification` (signed, account device)
`200 { emailVerified: boolean, emailVerifiedAt: string | null }`.

### `POST /users/me/email-verification` (signed, **trusted** account device, idempotent via `x-nonce`)
Request `{ emailProofToken }` from a `verify_email` code for the account's own email.
* `200 { emailVerified: true, emailVerifiedAt }` (also when already verified). Then call `unlock-invited` again.
* `400 { code: "EMAIL_PROOF_INVALID" }`, `403` (group-only / untrusted key), `404` (deleted account).

### `/users/me/recovery-email` (signed, **trusted** account device)
* `GET` -> `200 { maskedEmail: string | null, addedAt: string | null }`.
* `POST /code { email }` -> `202 { sent, expiresInSeconds, resendAfterSeconds }`. `400 { code: "RECOVERY_EMAIL_SAME" }`
  for the main inbox or the current recovery email; `429` / `503` as in `/users/email-code/request`.
* `PUT { email, code }` -> `200 { maskedEmail, addedAt }`; code errors as in `/users/email-code/verify`.
* `DELETE` -> `200 { maskedEmail: null, addedAt: null }`.
* When there already is a recovery email all three also need `emailProofToken` (action `change_recovery`, below).
  `409` means it was changed on another device meanwhile.

### `/users/me/change-code` (signed, **trusted** account device)
* `POST { action: "change_recovery" | "delete_account" | "add_passkey" | "new_backup_codes", inbox: "main" | "recovery" }`
  -> `202 { sent, expiresInSeconds, resendAfterSeconds }`. `403 { code: "RECOVERY_EMAIL_TOO_NEW" }` for a
  recovery email added less than 7 days ago, `400` when there is none.
* `POST /verify { action, inbox, code }` -> `200 { emailProofToken, expiresInSeconds }`; code errors as above.
* Send that token as `emailProofToken` with the change or with `DELETE /users/me { confirmEmail, confirmUnsettled? }`.
  Without one: `403 { code: "ACCOUNT_CHANGE_NEEDS_CODE" }`, with a message older apps can show as it is. Expired,
  used or for something else: `400 { code: "EMAIL_PROOF_INVALID" }`. `DELETE /users/me` answers
  `409 UNSETTLED_BALANCES` first, so the code is asked for last.

### Another passkey, or new backup codes (signed, **trusted** account device)
* `POST /users/passkeys/register/options` when there is a passkey, and `POST /users/recovery-codes/generate` when
  there were codes, need `{ emailProofToken }` (action `add_passkey` / `new_backup_codes`, above) or
  `{ passkeyProof: { challengeId, assertion } }`. Without one: `403 { code: "ACCOUNT_CHANGE_NEEDS_CODE" }`.
* `POST /users/passkeys/confirm/options` -> `200 { challengeId, options }` for that passkey check. One use, 5 minutes.

### `/users/recovery-email/*` (unsigned)
Every body has `email` (the main one, to name the account) and `recoveryEmail`. Any problem with the proof is
`400 { code: "EMAIL_PROOF_INVALID" }`: ask for a new code. An `emailProofToken` from older clients is ignored.
* `POST /request` -> `202 { sent, expiresInSeconds, resendAfterSeconds }`, whether or not the address matches.
* `POST /verify { ..., code }` -> `200 { recoveryProofToken, expiresInSeconds }`; code errors as in `/users/email-code/verify`.
* `POST /sign-in { ..., recoveryProofToken, publicKeyJwk, deviceLabel?, canChooseDevice?, removeKid? }`
  -> `200 { personId, name, email, groups, removedDevice }`, or the 409 below.

### Choosing a device on a full account
Email code (`POST /users` and claim), passkey, backup code, account link, device link and recovery email accept `canChooseDevice: true` and
`removeKid`. On a full account the first call answers, only after the proof is accepted,
`409 { code: "DEVICE_LIMIT_REACHED", devices: [{ kid, label, lastUsedAt }] }`, least recently used first.
Send the same request again with `removeKid`. The backup code, link or proof is not used up by the 409.
Without `canChooseDevice` (older clients) the least recently used device is removed automatically.

### `POST /users/device-auth/request` (unsigned, unchanged contract)
Request `{ email, publicKeyJwk, deviceLabel? }` -> `200 { requiresApproval, hasRegisteredDevices, requestId, code, pollToken }`
(identical shape for unknown emails). New: a real request also sends the approval push (3.0).

### `GET /users/device-auth/pending` (signed, trusted account device)
`200 [{ _id, deviceLabel, createdAt, expiresAt }]`, newest first. Approve/deny with the existing
`POST /users/device-auth/:requestId/respond { action, code }`.

### `DELETE /users/device-auth/devices/:kid` (signed, trusted account device; own `kid` allowed)
`204`. Use it to sign this device out before switching accounts.

### `POST /groups/:groupId/claim/preview` (invite secret `x-group-secret`)
Request `{ claimToken }` -> `200 { personId, name, maskedEmail, expiresAt }`; `403` invalid/expired/used/deleted.

### `POST /groups/:groupId/claim` (invite secret; optionally signed)
Request `{ claimToken, publicKeyJwk, deviceLabel?, emailProofToken?, replaceExistingDevices? }`.
If signed, `publicKeyJwk` must be the signing key and the key must be a trusted account key.
* `200 { status: "claimed", personId, person: { _id, name, email }, trustedForAccount: true, groups: [{ groupId, groupSecret }], emailVerified, replacedDevices }` -> store the group secrets; the device is signed in as `personId`.
* `409 { code: "CLAIM_REQUIRES_EMAIL_VERIFICATION", maskedEmail }` -> email-code flow for that address, retry with `emailProofToken` (or, if this device is already signed in to that unverified account, verify via `POST /users/me/email-verification` and retry signed).
* `409 { code: "CLAIM_REQUIRES_DEVICE_APPROVAL", maskedEmail, oneMoreStep }` -> only after a right code: "One more step" with what is `true`, then retry **signed**.
* `409 { code: "CLAIM_ACCOUNT_MISMATCH", maskedEmail }` -> signed in to another account: offer to switch (sign out this device, then sign in).
* `409 { code: "EMAIL_ACCOUNT_HAS_OTHER_DEVICES", otherDeviceCount, passkeyCount, hasRecoveryCodes }` -> consent prompt, retry with `replaceExistingDevices: true` (same proof).
* `400 { code: "EMAIL_PROOF_INVALID" }`, `400` key mismatch, `401/403` bad signature or group-only key, `403` invalid/expired/used link or deleted account.

### `POST /groups/:groupId/join` (invite secret; optionally signed)
Request `{ name, email, publicKeyJwk, deviceLabel? }`.
* Signed with own email -> `200 { personId, person, trustedForAccount: true, group }`.
* Signed with any other email -> `403 { code: "JOIN_ACCOUNT_MISMATCH" }`; signed with a different body key -> `400`.
* Unsigned with an unused email -> `200 { ..., trustedForAccount: false }` (guest); with a used email -> `409 { code: "EMAIL_IN_USE" }`.

### `POST /groups/:groupId/members/:personId/invite` (signed, trusted account device, member)
`200 { claimToken, expiresAt }` (`claimToken: null` + message when the person can unlock it from their own device). `429 { code: "INVITE_REISSUE_RATE_LIMITED", retryAfterSeconds }` + `Retry-After`; `409` already claimed; `400` deleted account; `403` group-only key. `INVITE_REISSUE_FORBIDDEN` no longer exists.

### Other changed responses
* `POST /users/device-auth/unlock-invited` -> `{ groups, lockedGroupCount }`; `lockedGroupCount > 0` = show "Verify your email to open N pending invites".
* `GET /users/me/groups` -> groups the account cannot unlock yet carry `emailVerificationRequired: true` and their members have no `upiId`.
* `GET /groups/:groupId` with only `x-group-secret` -> members have no `upiId`.

### When the client must ask for a code
1. New account: request a `sign_in` code, verify, `POST /users` with the proof.
2. Sign-in on a new device: only when the user reaches that step (3.0) -> `POST /users` + proof, then `oneMoreStep` if there is one.
3. Claim link for an invitee who never signed in (`CLAIM_REQUIRES_EMAIL_VERIFICATION`): code for the masked address, retry the claim with the proof.
4. Guest device (link join) that wants an account: `POST /users` + proof with the same key.
5. Existing signed-in users with `emailVerified: false`: banner -> `verify_email` code -> `POST /users/me/email-verification` -> `unlock-invited`.

## 6. Frontend migration (deploy order)

**Revision 3**: deploy this backend first, then the frontend.

* An app from before it keeps working: a protected account still ends on its approval screen
  (`requiresDeviceApproval`), an unprotected one is signed in. Adding another passkey or new backup codes shows
  the server's message, which asks to reload.
* The new app against an older backend: without `oneMoreStep` it offers every step, and a 403 without a `reason`
  asks the user to confirm it's them instead of signing them out.

Revision 2 changes for a frontend built against revision 1:

1. **Claim**: handle the 409 `code`s above instead of expecting `200 { trustedForAccount: false }`. On
   success the response is `{ status: "claimed", trustedForAccount: true, groups }`: store every group
   secret and the key as an account key (no "verify your email to upgrade" step after a claim). Sign the
   claim when the device is already signed in; attach `emailProofToken` otherwise.
2. **Preview**: call `POST /groups/:id/claim/preview` to show "This invite is for as***@gmail.com" and
   prefill the email-code step; never show the full address.
3. **Join**: sign the join when the device has a trusted account key (with the account's own email);
   handle `JOIN_ACCOUNT_MISMATCH` and keep handling `EMAIL_IN_USE`.
4. **Re-issue**: drop `INVITE_REISSUE_FORBIDDEN` handling / inviter-or-owner button hiding; show the
   button to every member on a trusted device; handle 429 `INVITE_REISSUE_RATE_LIMITED`.
5. **Sign-in**: see 3.0 (revision 3).
6. **Devices page**: show `GET /users/device-auth/pending` (label, time, expiry) with approve/deny and
   code entry. Optional: a push notification click (`tag: splitr-device-approval`, `url: "/"`) should land on it.
7. **Account switching**: "Sign out of this device" -> `DELETE /users/device-auth/devices/:ownKid`, then
   clear local keys and secrets.

Against a frontend that predates email verification entirely, this backend breaks:

1. **New sign-ups.** The app calls `POST /users` without a proof, gets `{ keyRegistered: false }`, then
   `POST /users/device-auth/request` gets a synthetic "approval pending" response for the unknown email,
   and the user waits on an approval code nobody can approve until it expires. Nobody new can create an
   account until the frontend implements the email-code step.
2. **Claim links** return 409 until the app sends an email proof or a signed request. New users arriving
   via an invite **link** get a group-only guest device with no UI to upgrade.
3. **Existing users invited by email to new groups** never get them unlocked (the app ignores
   `lockedGroupCount` and has no verify UI); the groups appear in `/users/me/groups` but stay locked.
4. Joining a group via link with an email that already has an account from a device not signed in to it
   now fails with 409 `EMAIL_IN_USE` (message is user-readable).

Existing signed-in users on existing devices keep working (signing, groups they use, approvals,
passkeys, recovery codes). Because of (1)-(3), **do not deploy this backend before the frontend
supports it.** Recommended: ship a frontend that feature-detects (`POST /users/email-code/request`
404 -> old flow), deploy it, then deploy this backend; or deploy both together.

## 7. Not done / known limitations

* No group notification on claim-link re-issue (no cheap mechanism). Mitigated: the link alone grants nothing.
* The approval push's device label is chosen by the requester. It is reduced to letters, but words
  remain possible ("on Splitr Support"); the fixed sentence around it and the code-on-the-new-device
  rule limit the damage. No location is stored or shown.
* A member who also lost their inbox cannot use an owner recovery link (3.5a). They need a passkey, backup
  code or recovery email.
* Group-only keys bound through owner recovery links before 3.5a existed stay valid until revoked.
* Unsigned joins whose key is already an account key still get account trust (legacy clients that do
  not sign joins). Signing proves the same thing; this path can be removed once clients sign.
* `POST /groups/:id/join` returning 409 `EMAIL_IN_USE` reveals to a holder of that group's invite link
  that an email is used on Splitr (rate-limited by `strictCreateLimiter`); accepted to stop in-group
  impersonation of existing users.
* A guest who joined with an unused email acts as that email (group-only) in that group until the real
  owner proves the email, which revokes the guest key. The same email cannot join a second group
  unsigned (`EMAIL_IN_USE`).
* Verifying via `POST /users/me/email-verification` does not review other keys already on the account;
  the device list (`GET /users/device-auth/devices`) is the place to review them.
* An account that set up a passkey, backup codes or a recovery email and can use none of them, nor any device,
  is not recoverable in the app, even with the main inbox: that is what they are for. Support decides
  (`docs/SUPPORT.md`).
* An account with none of them is only as safe as its main inbox (section 1).
* The recovery inbox alone is enough to sign in, so it must be as well protected as the account.
* Whoever knows both addresses can use up the recovery requests of that pair for the day. Passkeys, backup
  codes and approval still work.
* `unlock-invited` and group-only device links never ask which device to remove.
