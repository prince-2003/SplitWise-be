# Support runbook

All fixes go through `npm run support`, which runs on your machine against `MONGODB_URI`.
Never hand-edit expenses, settlements, balances or group members: stored balances stop matching.

## Before changing anything
1. Put the production `MONGODB_URI` in your shell or `.env`. The script prints the database host first; check it.
2. Run the command **without** `--apply` and read the preview.
3. Only then repeat it with `--apply`. Applied commands are appended to `support-actions.log` (git-ignored).

On Windows, if the connection fails with `querySrv ECONNREFUSED`, the script already switches to public DNS;
check that nothing else is blocking it.

## Requests
| User says | What to do |
|---|---|
| Lost my device, no passkey, recovery code or recovery email | Confirm the request comes from the account's address. Email that address a notice, wait 48 hours, then `unlock-email <email>`. The next email-code sign-in replaces all old devices and clears the UPI ID. |
| Lost the device and the email | If they set a recovery email: "I already use Splitr", then "I don't have my devices". It needs only that inbox. Otherwise refuse. Identity cannot be proven. |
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
