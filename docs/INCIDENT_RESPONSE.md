# Data breach incident response (DPDP Act 2023 and DPDP Rules 2025)

Short runbook for a suspected or confirmed personal data breach in Splitr.
Incident contact and decision owner: **Prince, prince.work.1721@gmail.com**.

A "personal data breach" is any unauthorised access, disclosure, alteration, loss or loss of
access to personal data (names, emails, UPI IDs, group and expense data, push subscriptions).
When in doubt, treat it as a breach and start the clock (note the time you became aware).

## 1. Detect
Sources, in rough order of usefulness:
- **Sentry** (org `prince-ef`, projects `splitr-web` and `splitr-api`) alerts: spikes in 5xx or auth errors.
- **Render logs** for the API service: repeated 401/403, unusual 2xx volume, unknown paths.
  Request logs carry a request id and a hashed IP (`ip` is a SHA-256, not the raw address).
- **User reports** (email, app feedback) of access they did not make or data they did not expect.
- Notices from GitHub (secret scanning), MongoDB Atlas (access alerts) or Render.

Write down: when it was noticed, by whom, and what was seen. Open an entry in the incident log (step 6).

## 2. Contain (do this first, investigate after)
1. **MongoDB**: Atlas > Database Access > change the app user's password; update `MONGODB_URI`
   on Render and redeploy. Check Atlas > Network Access for entries you do not recognise and
   review the Atlas access log. Rotate `MONGODB_BACKUP_URI` the same way.
2. **Rotate secrets** (names from `.env.example`), then redeploy:
   - `VAPID_PRIVATE_KEY` and `VAPID_PUBLIC_KEY` (new pair; existing push subscriptions stop working
     and clients must re-subscribe).
   - `RECOVERY_CODE_PEPPER` (invalidates all stored recovery codes; users must generate new ones).
   - `REDIS_URL` / `REDIS_PASSWORD` if Redis is used.
   - `SENTRY_DSN` (create a new key in Sentry, disable the old one).
   - `MONGO_ROOT_PASSWORD`, `MONGO_APP_PASSWORD` if the docker-compose setup was ever exposed.
   - `GMAIL_CLIENT_SECRET` and `GMAIL_REFRESH_TOKEN` (reset in Google Cloud Console, then issue a new token).
   - `BACKUP_PASSPHRASE` (GitHub Actions secret); delete older backup artifacts if it leaked.
3. **Revoke tokens** if they may be exposed: Sentry auth tokens (Settings > Auth Tokens), GitHub
   personal access tokens and deploy keys, Render API keys, Vercel tokens.
4. **Maintenance mode** if data is still being exposed or altered: suspend the Render service
   (Dashboard > service > Suspend) or deploy a build that returns 503. Prefer a short outage over
   continued exposure.
5. Preserve evidence: export the relevant Render logs and Atlas logs before they roll over.
   Do not delete data you may need later.

## 3. Assess
Answer these, with times in UTC and IST:
- **What data**: which collections and fields (`persons`, `groups`, `expenses`, `settlements`,
  `balances`, `nudges`, device keys, push subscriptions). Passwords are not stored; account
  access uses device keys, passkeys and hashed recovery codes.
- **How many users**: count distinct `personId` values in the affected request logs or documents.
- **Time window**: first and last malicious request. Use Render logs (request id, path, status,
  hashed IP) to separate attacker traffic from normal use; compare hashed IPs, not raw ones.
- **Cause and status**: how access happened and whether it is closed.
- **Risk to people**: likelihood of harm (financial, identity, harassment). Financial data here is
  expense records and optional UPI IDs.

## 4. Notify
**Data Protection Board of India** (DPDP Rules 2025, Rule 7): inform the Board **without delay**,
then send a detailed report **within 72 hours** of becoming aware (or a longer period the Board
allows). The report covers: nature, extent, timing and location of the breach; likely impact;
measures taken or planned to mitigate; findings about who caused it; remedial steps to prevent
recurrence; and the notices sent to users. Use the Board's reporting channel as currently
published; keep a copy of what was submitted.

**Affected users**: notify each affected user **without delay**, in plain language, by email
(and in-app if possible). Do not wait for the full investigation. Template:

> Subject: Security notice about your Splitr account
>
> Hi <name>,
>
> On <date> we found that <short, factual description of what happened>. It affected
> <what data: e.g. your name, email and expense records in the groups you belong to>. It did not
> affect <what was not exposed>.
>
> What we have done: <containment and fixes>.
> What you can do: <e.g. review your trusted devices in Settings and remove any you do not
> recognise, generate new recovery codes, be cautious of messages asking for payment>.
>
> Questions or concerns: prince.work.1721@gmail.com. You can also complain to the Data
> Protection Board of India.
>
> Prince, Splitr

Only email the people actually affected. Do not include other users' data in the notice.

## 5. Recover and review
- If data was altered or deleted, restore from the latest good encrypted backup into a NEW
  database, verify it, then switch over. See [docs/BACKUPS.md](BACKUPS.md).
- Remove the root cause (patch, config, permissions) and confirm with logs that it is closed.
- Write a short post-mortem within a week: timeline, cause, impact, what worked, what did not,
  actions with owners.
- Add tests or checks that would have caught it (see `tests/`), update `npm audit` and CI gates,
  and update this runbook.

## 6. Record
Keep a log of **every** incident (including near-misses and ones not reported to the Board) in a
private location, one entry each:

| Field | Content |
|---|---|
| ID / date aware | e.g. 2026-12-13-01, time in IST |
| Summary | what happened |
| Data and users affected | collections, count |
| Window | first and last malicious activity |
| Actions | containment steps with times |
| Notifications | Board (time, reference), users (time, count) |
| Post-mortem link and follow-ups | |
