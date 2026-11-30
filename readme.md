# Splitr Backend (`SplitWise-be`)

Backend API server for **Splitr**, an offline-first expense splitting and group ledger platform built with **Node.js**, **Express 5**, **TypeScript**, **MongoDB (Mongoose)**, **Zod**, and **WebCrypto ECDSA P-256** device authentication.

---

## Key Features

- **Group & 1-on-1 Direct Ledgers:** Create multi-member groups or 2-person direct ledgers with invite secrets (`groupSecret`) and one-time member `?claim=` tokens.
- **Cryptographic Device Auth (ECDSA P-256):** Every write operation requires a valid `x-group-secret` plus an ECDSA P-256 signature (`x-person-id`, `x-nonce`, `x-signature`) verified against the member's registered device keys (up to 5 linked devices per member per group).
- **Multi-Device Linking & Owner Recovery:** Issue 5-minute single-use device link tokens (`?link=`) for secondary devices, list/revoke linked devices, and allow group owners to issue recovery links for members who lost all devices.
- **Pre-Calculated Balances & Simplified Settlements:** Maintains per-group `Balance` documents atomically inside **MongoDB transactions** and computes minimum-transfer debt simplification.
- **Offline Sync & Conflict Protection:**
  - `Idempotency-Key` support on writes to prevent duplicate expenses when offline queues flush.
  - Optimistic concurrency (`version` field) returning `409 Conflict` when editing a stale or deleted expense.
  - Soft-deleted expenses (`deletedAt`, `deletedBy`) so offline edits detect deletions cleanly.
- **Security Hardening:** `helmet` headers, `express-rate-limit` (global + strict creation limits on `POST /groups` and `POST /users`), Zod body/param validation, case-insensitive duplicate member-name prevention per group, and ownership checks (`403`) preventing spoofing or editing/deleting another member's expense.

---

## Project Structure

```text
src/
├── controllers/
│   ├── expenses.ts        # Expense, balance, and settlement handlers
│   ├── group.ts           # Group, invite, device-link, and recovery handlers
│   └── user.ts            # User lookup/creation, groups list, self-rename
├── middleware/
│   ├── auth.ts            # verifyGroupSecret + verifyDeviceSignature (ECDSA + nonce)
│   └── validate.ts        # Zod schemas & ObjectId param guards
├── models/
│   ├── balance.ts         # Member balances + registered publicKeys[] (max 5)
│   ├── expenses.ts        # Versioned expenses with soft-delete metadata
│   ├── group.ts           # Groups with owner & rotatable groupSecret
│   ├── idempotency.ts     # Idempotency-Key deduplication records
│   ├── settlement.ts      # Recorded settlement transfers
│   └── user.ts            # Person records
├── routers/
│   ├── expense.ts         # /groups/:groupId/{expenses,balances,settlements}
│   ├── group.ts           # /groups/*
│   └── user.ts            # /users/*
├── services/              # Transactional business logic
├── utils/crypto.ts        # ECDSA P-256 JWK verification & token hashing
└── index.ts               # Express app, CORS, rate limiters, MongoDB bootstrap
```

---

## Local Development Setup

### Prerequisites

- **Node.js** v18+ (v20+ recommended)
- **MongoDB** (local or MongoDB Atlas)

### Setup

1. **Clone & install:**
   ```bash
   git clone https://github.com/prince-2003/SplitWise-be.git
   cd DevDynamics
   npm install
   ```

2. **Configure `.env`:**
   ```env
   MONGODB_URI=your_mongodb_connection_string
   PORT=3000
   CORS_ORIGINS=http://localhost:5173,https://dev-dynamics-fe.vercel.app
   ```

3. **Run:**
   ```bash
   # Development (ts-node + nodemon)
   npm run dev

   # Production build & start
   npm run build
   npm run start
   ```

---

## API Overview

### Health & Users
- `GET /health` — Health check (`200 OK`)
- `POST /users` — Create or find user by `{ name, email }`
- `GET /users/:userId/groups` — List groups for a user

### Groups, Invites & Devices (`/groups`)
- `POST /groups` — Create a group (returns `group`, `groupSecret`, `claimTokens`)
- `GET /groups/:groupId` — Get group details *(requires `x-group-secret`)*
- `POST /groups/:groupId/members` — Add member and issue one-time `claimToken` *(requires `x-group-secret`)*
- `POST /groups/:groupId/claim` — Register device ECDSA public key using `claimToken` *(requires `x-group-secret`)*
- `PATCH /groups/:groupId/me` — Self-rename display name *(requires `x-group-secret` + ECDSA signature)*
- `GET /groups/:groupId/invite` — Fetch current invite secret *(requires `x-group-secret` + ECDSA signature)*
- `POST /groups/:groupId/invite/rotate` — Reset `groupSecret` and invalidate old invite links *(requires `x-group-secret` + ECDSA signature)*
- `POST /groups/:groupId/devices/link` — Generate 5-minute single-use `?link=` token for another device
- `POST /groups/:groupId/devices/complete` — Complete device linking with `?link=` token + new public key
- `GET /groups/:groupId/devices` — List your linked devices (`kid`, `label`, `addedAt`)
- `DELETE /groups/:groupId/devices/:kid` — Revoke a linked device
- `POST /groups/:groupId/recover` — Owner-issued 5-minute recovery link for a member who lost all devices

### Expenses, Balances & Settlements (`/groups/:groupId`)
All reads require `x-group-secret`; all writes require `x-group-secret` + ECDSA signature headers (`x-person-id`, `x-nonce`, `x-signature`).

- `GET /groups/:groupId/expenses` — List active expenses
- `POST /groups/:groupId/expenses` — Create expense (supports `Idempotency-Key`)
- `PUT /groups/:groupId/expenses/:expenseId` — Update expense (requires matching `version`; returns `409` on conflict)
- `DELETE /groups/:groupId/expenses/:expenseId` — Soft-delete expense (creator only)
- `GET /groups/:groupId/balances` — Pre-calculated member balances
- `GET /groups/:groupId/settlements` — Simplified debt transfer suggestions
- `GET /groups/:groupId/settlements/history` — Recorded settlement ledger
- `POST /groups/:groupId/settlements` — Record a settlement transfer
