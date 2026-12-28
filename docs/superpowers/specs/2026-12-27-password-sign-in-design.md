# Username and password sign-in, built in

Date: 2026-12-27. Repo: tinyserver, then a small tinyclient follow-up. Status: waiting for Justin's approval.

## Why

Some members don't want passkeys, or lose them. The owner of each server should be able to offer
a username and password as well, or instead, and members should pick from what the owner allows.
Someone who loses their way in uses a recovery code. With no code left, they ask the owner.

Everything is built into tinyserver. No identity provider is part of this.

## What the owner sees

Server Settings › Privacy › "How members sign in", the choice that is there today:

| Option | Stored value | Who can sign in |
|---|---|---|
| Passkeys only | `passkey` | passkeys |
| Passkeys, or username and password | `passkey_or_password` | either |
| Username and password only | `password` | username and password |

- An update changes nobody's setting and never turns passwords on. A server with no provider that
  never chose stays on *Passkeys only*.
- The two older provider options are listed only on a server that still has a provider configured.
- The choice takes effect at once. Open sessions carry on.
- A switch is refused if it would lock the owner out. If it would lock members out, the owner is
  told how many and can go on anyway, as today.

## What members see

- **Joining with an invite:** a name others see, then a passkey, or a username and password,
  whichever the server allows. Then 10 recovery codes, and they must tick that they saved them.
- **Opening a claim or reset link:** the same choice, on their existing account. Id, roles and
  messages stay. If they still have recovery codes on file, those are kept and the page tells them
  they can make a new set in Tiny.
- **Signing in:** the page offers what the server allows. Password managers can fill it in.
- **Adding or changing a password later:** Settings › Sign-in › "Add a passkey" opens this page.
- **Lost passkey or password:** one recovery code lets them set a new passkey or password. The page
  shows their username, since they may have forgotten that too.
- **No codes left:** the sign-in page says to ask the server's owner for a reset link.
- A browser without passkey support can still use a password. Today that page turns every button off.

## Rules

- **Username:** 3 to 32 letters, numbers, dots, dashes or underscores. Case doesn't matter. Unique on
  the server. Used only to sign in; other members never see it.
- **Password:** 12 to 128 characters, with no required symbols. Refused if it contains the username.
- **Storage:** Argon2id hash only (19 MiB, 2 passes), at most two at a time so a small host stays up.
  The table is closed to the runtime role, like the passkey tables. Never logged.
- **Guessing:** the per-address limit recovery codes have (8 a minute), plus a limit per username that
  counts unknown names the same way. A wrong name and a wrong password get the same answer in the same
  time. Being limited never blocks a passkey or a recovery code.
- **Replacing a password** ends that account's other sessions. Adding a first one does not.
- Setting, changing and resetting a password are written to the audit log.

## Approaches

1. **New values in the existing sign-in choice (picked).** The client draws the options the server
   sends, so current versions of Tiny should show them.
2. Separate switches per method. Needs a client release, and older clients can't show them.
3. Leave passwords to an identity provider. Rejected: sign-in is built in.

## How it fits the code

- The password is one more credential on the account's existing built-in identity
  (`tinyserver:passkey`). Sessions, invites, bans and account deletion work as they do now.
- Migration `0066`, with a rollback: the password table and its functions, the wider check on
  `sign_in_methods`, the setup guards and counts.
- `effective()` in `auth.rs` honours the new values with or without a provider. Setup and
  `GET /v1/server` report that same value.
- Moving to `passkey_or_password` reuses the refusals `owner_needs_passkey` and
  `members_without_passkey`, which current clients already explain. `password` needs two new ones.
- One new dependency: `argon2` (RustCrypto, as the passkey library already uses).
- Rewrite every place that says there are no passwords or usernames: README, `deploy/README.md`,
  `auth-passkeys.md`, `server-setup.md`, and authentication, guarantees (G3.1, A1), compliance,
  data-flow and metadata under `docs/privacy/`.

## Tests

Real Postgres: join, sign in, claim, recover and change a password; each option refusing what it
should; lockout guards; both limits; no secret in any log; hash and username unreadable by the
runtime role. Plus a real browser run of each page, and an `e2e/scenarios/password-sign-in`.

## tinyclient follow-up

Current versions work with *Passkeys, or username and password*. A small release then adds:

- Words and "Switch anyway" for *Username and password only*. Until then an owner can pick it only
  once everyone has a password.
- A reset link button that is always there. Today the link screen can make one for any member, but it
  only opens while switching to *Passkeys only* with members still missing a passkey.
- "Change password", and labels that don't say only "passkey".

## Not included

Email, password reset by email, two-factor codes, public usernames, sign-up without an invite, and
removing provider support from tinyserver for other people who run it.

Signing in does not bring back encrypted messages on a new device. Those keys stay on devices.
