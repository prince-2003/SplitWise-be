# Support runbook

All fixes go through `npm run support`, which runs on your machine against `MONGODB_URI`.
Never hand-edit expenses, settlements, balances or group members: stored balances stop matching.

The app shows a "Contact support" step only with the address in the frontend's `VITE_SUPPORT_EMAIL`.
Until that is set the step only says that we can't confirm the account is theirs.

## Before changing anything
1. Put the production `MONGODB_URI` in your shell or `.env`. The script prints the database host first; check it.
2. Run the command **without** `--apply` and read the preview.
3. Only then repeat it with `--apply`. Applied commands are appended to `support-actions.log` (git-ignored).

On Windows, if the connection fails with `querySrv ECONNREFUSED`, the script already switches to public DNS;
check that nothing else is blocking it.

## Requests
| User says | What to do |
|---|---|
| Lost my device, never set anything up | No action. Sign in, "Try another way", their email, "I don't have my devices", then the emailed code. |
| Lost my device; I set up a passkey, backup codes or a recovery email but can't use any of them | The emailed code alone is refused on purpose, so reading the inbox proves nothing here either. Check the request comes from the account's address **and** that they can name things only the owner would know (`show <email>`: group names, a balance). Email the address a notice, wait 48 hours, and stop if anyone objects. Then `unlock-email <email>`. The next emailed code replaces all old devices, passkeys, codes and the recovery email, and clears the UPI ID. |
| Lost the device and the email | If they set a recovery email: "Try another way", type the **main** address, then "Try another way" up to "Recovery email". It needs only that inbox. A backup code works too. Otherwise refuse. Identity cannot be proven. |
| "This browser needs to confirm it's you" | The browser cleared its key. Signing in again keeps the account and changes not synced yet. They must not clear site data first. |
| "The recovery code never arrives" | The app never says whether the address matched. Ask them to check the spelling and spam; do not confirm or deny the address. |
| A wrong expense its creator won't fix | Ask other members to flag it first. Then `delete-expense <groupId> <expenseId>`. |
| Group owner vanished | `show <member email>` to get ids, then `transfer-owner <groupId> <personId>`. The new owner needs a device. |
| Delete my account and I can't sign in, or can't read either inbox for the code | Verify the address, then `delete-account <email>` (add `--unsettled` only if they accept it). |
| Someone is abusing the app | `suspend <email>`. Reverse with `unsuspend <email>`. It cuts off access; their name and past expenses stay visible to their groups. |
| Balances look wrong | `check-ledger`. A mismatch is a bug: investigate, don't patch the number. |

`show <email>` lists a user's devices, groups, group ids and balances.

Suspension does not stop the person making a new, empty account. Old invite links they hold still work
until the group owner replaces them in the app.

## Reply times
The privacy policy promises an answer within 30 days. For a suspected breach, follow
`INCIDENT_RESPONSE.md` instead.
