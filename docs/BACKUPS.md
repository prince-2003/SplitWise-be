# Database backups

MongoDB Atlas free tier (M0) has no backups, so `.github/workflows/db-backup.yml` takes a nightly
dump at 02:00 IST (20:30 UTC), encrypts it with AES-256 and stores it as a workflow artifact for
14 days.

The repository is public and any signed-in GitHub user can download artifacts, so the dump is
encrypted while it is streamed out of `mongodump`. An unencrypted dump never touches disk. Without
`BACKUP_PASSPHRASE` the file is useless; if that passphrase leaks, rotate it and delete old artifacts.

## One-time setup

### 1. Create a read-only Atlas user
Atlas > Database Access > Add New Database User:
- Authentication: password (generate a long random one).
- Database User Privileges: Built-in Role > `Only read any database` (`readAnyDatabase`).
  Or "Specific privileges": `read` on the Splitr database only.
- Do not reuse the application's user.

Build the connection string from Atlas > Connect > Drivers, e.g.
`mongodb+srv://backup-ro:<password>@<cluster>.mongodb.net/<db>`. URL-encode special characters in
the password.

### 2. Allow GitHub runners in Network Access
Atlas > Network Access. GitHub-hosted runners use dynamic IPs, so the list must allow
`0.0.0.0/0` (Render's free tier needs this anyway). This is only acceptable with strong,
unique passwords, so keep both database users' passwords long and random.

### 3. Add the two repository secrets
Repo > Settings > Secrets and variables > Actions > New repository secret:

| Secret | Value |
|---|---|
| `MONGODB_BACKUP_URI` | the read-only connection string from step 1 |
| `BACKUP_PASSPHRASE` | output of `openssl rand -base64 32` |

Store the passphrase somewhere safe outside GitHub (password manager). Losing it means losing
every backup.

## Running manually
Repo > Actions > "DB backup" > Run workflow (branch: `main`). The artifact
`splitr-db-<UTC date>.archive.gz.gpg` appears on the run page. The job fails early if a secret is
missing, and fails if the encrypted file is under 1 KB.

## Restoring
Never restore straight over production. Restore into a NEW or staging database, check it, then
decide.

1. Download the artifact zip from the run page and unzip it.
2. Decrypt and restore (needs `gpg` and the MongoDB Database Tools locally):
   ```sh
   gpg -d splitr-db-2026-01-01.archive.gz.gpg \
     | mongorestore --archive --gzip --uri "<NEW or staging connection string>"
   ```
   gpg asks for `BACKUP_PASSPHRASE`.
3. To restore into a differently named database (the dump keeps the original name):
   ```sh
   gpg -d splitr-db-2026-01-01.archive.gz.gpg \
     | mongorestore --archive --gzip --uri "<connection string>" \
         --nsFrom 'splitr.*' --nsTo 'splitr_restore.*'
   ```
   Replace `splitr` with the real source database name.
4. Verify: connect with mongosh or Compass, compare collection counts (`persons`, `groups`,
   `expenses`, `settlements`, `balances`) and spot-check recent records.
5. Only then point the app at it (change `MONGODB_URI` on Render) or copy back the specific
   collections/documents you need.

A restore uses a user with write access; do not use the read-only backup user.
Test a restore once after setup so you know the procedure works before you need it.
See also `docs/INCIDENT_RESPONSE.md`.
