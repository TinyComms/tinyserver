# Built-in sign-in: passkeys, and passwords if the owner allows them

tinyserver can sign people in by itself, with a passkey or with a username and password, so a community does not need a separate identity provider. This document says what that is, what it stores, what it cannot do, how to turn it on, and how to move a community that signs in through Pocket ID without losing anyone's account.

Status: implemented and tested against a real Postgres with a software authenticator (section 10 lists exactly what is and is not covered). The sign-in pages have been run by hand in a desktop browser with a virtual authenticator. Try them on your own domain, with the devices your members use, before you move anyone (section 8, step 3).

## 1. What it is

A passkey is a key pair made on a person's device. The device keeps the private half; the server keeps the public half and a counter. Signing in is the device signing a fresh challenge from the server. There is no password to steal or reuse.

tinyserver treats a passkey as one more source of a person's identity, next to OpenID Connect. The identity is the pair `(issuer, subject)`: for a passkey the issuer is `tinyserver:passkey` and the subject is a random 128-bit account id made at sign-up. Invites, bans, roles, sessions, the owner bootstrap and account deletion are the code that already ran for OIDC. Only the proof of "this is that person" is new.

The library that does the WebAuthn work is `webauthn-rs` (0.6.2, pinned, RustCrypto underneath, no OpenSSL). tinyserver does not implement WebAuthn or any cryptography.

### Passwords

A password is a second kind of credential on the same built-in identity, so an account may have passkeys, a password, or both, and everything else about it is the same. It is off until the owner allows it; an update never turns it on. Allow it for members whose devices or browsers cannot use passkeys: a password can be phished and reused, and a passkey cannot.

- **Username.** 3 to 32 letters, digits, dots, dashes and underscores. Case does not count. It is for signing in only: no other member is shown it, and no list the API returns has it, other than the person's own `GET /v1/me/passkeys`. The page behind a claim link shows it, so an owner who makes one and opens it can see it.
- **Password.** At most 128 characters, not containing the username. The owner sets the rest in Server Settings › Privacy: how short it may be (8 to 64, 12 to start with), and whether it must have upper and lower case letters, a number, or a symbol. All three are off to start with, because length helps most. New rules apply when someone next sets a password; the ones already set keep working.
- **What is kept.** An Argon2id hash (19 MiB, 2 passes, a random salt). At most two are computed at once, so sign-ins cannot take the memory that calls need.
- **Guessing.** Eight tries a minute per address, and ten wrong tries in 15 minutes per username from anywhere. Then that username's password is refused for a while, and its passkeys and recovery codes still work. A username nobody has gets the same answer, takes as long and is limited the same.
- **Changing it.** With a link the person makes for themself in Tiny, a recovery code, or a claim link from the owner. A new password ends every session the account had, and any link or sign-in still open for it. A first one ends none.

## 2. How people sign in

Built-in sign-in is always on. The server always serves the sign-in page, the claim pages and the passkey ceremonies, whatever else is configured; there is no environment variable for it. (`TINYSERVER_AUTH` is gone. A server started with it still set logs one warning and ignores it.) The one fact about the deployment is whether an identity provider is configured (`TINYSERVER_OIDC_ISSUER` or `TINYSERVER_OIDC_PROVIDERS`).

What the community *accepts* is the owner's choice, made in the client at Server Settings › Privacy (the API is in [`server-setup.md`](server-setup.md)). It takes effect at once, with no restart and no shell:

| Owner's choice (`sign_in_methods`) | `POST /v1/auth/start` returns | Who can get in |
|---|---|---|
| *Through Pocket ID only* (`provider`, the default) | the provider's authorize URL | provider accounts |
| *Passkeys, or through Pocket ID* (`any`) | the passkey page, with "Sign in with Pocket ID instead" | both |
| *Passkeys only* (`passkey`) | the passkey page, no provider link | passkeys |
| *Passkeys, or username and password* (`passkey_or_password`) | the same page, with both | passkeys and passwords |
| *Username and password only* (`password`) | the same page, with the password form only | passwords |

The first two are offered only where a provider is configured.

A client that names the provider (`"provider": "default"`) goes straight to it under the first two rows, as before; under the last three the name is ignored and the built-in page opens (only under *Through Pocket ID only* is `"provider": "passkey"` refused, with a 400). Without a provider the first two mean *Passkeys only*, and that is what the owner is shown. The stored choice is left alone, so it applies again if the provider comes back. A server that starts with a provider, *Through Pocket ID only* stored and members without a provider sign-in logs a warning saying so, and changes nothing.

**Upgrading from `TINYSERVER_AUTH`.** The variable is no longer read, and the database cannot see what it said: migration 0033 stores *Through Pocket ID only* for every server that has a provider configured. A server that ran `TINYSERVER_AUTH=both` (or `passkey` with the OIDC variables still set) therefore starts with passkey sign-in off for members whose only sign-in is a passkey, and logs a warning at start saying so. Choose *Passkeys, or through Pocket ID* (or *Passkeys only*) in Server Settings › Privacy straight after the upgrade. Open sessions and claim links keep working meanwhile. A server that ran `oidc`, or left it unset, changes nothing.

tinyclient needs no change to sign in. It never picks a provider: it calls `/v1/auth/start`, opens the `authorize_url` it gets in the system browser, and listens on `127.0.0.1` for the one-time code, which the passkey page sends exactly as the OIDC callback does. (`GET /v1/auth/config` lists `passkey` as a provider unless the choice is *Through Pocket ID only*, names the default button for the built-in ways the owner chose unless it is, and still says `"methods": ["oidc"]`, so an older client does not meet a value it does not know.)

Other settings:

| Variable | Meaning |
|---|---|
| `TINYSERVER_PUBLIC_URL` | Always required. The passkey page and the claim links are served from it. |
| `TINYSERVER_PASSKEY_RP_NAME` | The name a browser shows when it asks for a passkey. Default `TinyComms`. |
| `TINYSERVER_PASSKEY_RP_ID` | The relying party id. Unset means the host of `TINYSERVER_PUBLIC_URL`. See section 6. |
| `TINYSERVER_SESSION_MAX_DAYS` | How long a session lasts. Existing sessions are not touched by changing the sign-in choice. |

## 3. What is stored, and what is not

For each passkey: its credential id, the public key and counter (inside the library's own serialisation), whether the platform may sync it, a label the person gave it (default "Passkey"), when it was made and when it was last used.

For each account: the display name typed at sign-up, a random subject, and the account's recovery codes as hashes. For an account with a password: the username, the hash, and when it was made and last changed.

Not stored by this module, in any table or log: an IP address, a user agent, an email, a phone number, an attestation statement, or a device model. A test reads the passkey tables' column names and fails if one names any of those. (A member who signed up through Pocket ID may have an email on their account from before; `auth export-members` shows it so the operator can deliver a claim link. Passkey sign-up never asks for one.)

Short-lived rows: a ceremony in progress (the library's challenge state) lives 5 minutes and is deleted the moment it is used or expires. A one-time claim link lives as long as the operator chose, and is kept only as a SHA-256 hash.

Every one of these tables is reached only through `SECURITY DEFINER` functions. The runtime role has no grant on them, and row-level security is forced with no policy, so a grant added by mistake would still show nothing. A test checks all of that.

What the server does see, as with any login: when a sign-in happens and which account it is (`user_id` in the info log, as with OIDC), and the connection's address for as long as the connection lasts, plus whatever sits in front of it (see `docs/privacy/network.md`).

## 4. The flows

All pages are served by tinyserver itself, with one fixed inline script that loads nothing and talks only to this server. The page's content security policy names that script by its hash, allows no other script, no framing, no form posts. No third-party request is made.

**Sign in.** The page asks the browser for a passkey with no username: the browser offers the passkeys it holds for this site and the account's user handle comes back with the signature. The server checks the signature, the challenge, the origin and the counter. A challenge works once.

**Sign up.** Needs an invite, exactly as OIDC does. The person types the name others will see, makes a passkey, and is shown 10 recovery codes before they continue. The account, the invite, the passkey and the codes are written together or not at all, so a failed attempt spends nothing.

**Lost passkeys, or a forgotten password.** A recovery code (25 characters, 125 bits, any case, dashes optional) lets a person make a new passkey, or set a new password where the server takes them (the page shows them their username), and sign in. The code is used up at that moment. Two tries at one code let one in.

**More than one device.** Each device or synced passkey store is one more passkey on the same account. A signed-in person (who signed in within the last 10 minutes) asks for a link with `POST /v1/me/passkeys/link`; opening it on the other device makes a passkey there. The link is good for an hour and works once. **tinyclient has no screen for this yet**; until it does, the owner issues a claim link (section 8) for a second device the same way.

**Managing them.** `GET /v1/me/passkeys` lists them, `PATCH` renames, `DELETE` removes (the last one only while a recovery code is left), `POST /v1/me/recovery-codes` replaces the set. Removing, replacing codes and making a link need a sign-in within the last 10 minutes, so a stolen old session cannot plant a passkey of its own.

**A passkey that looks copied.** A valid signature with a counter that did not go up is refused and the passkey is turned off until its owner removes it. Many passkeys (those that sync) keep the counter at 0 and are not subject to this.

## 5. When everything is lost

If a person loses every way of signing in and every recovery code, **they cannot get back in alone**. The server holds nothing that proves who they are: no email, no phone, no identity document, and that is the point. The owner can give them a claim link (section 8, step 5), which sets a new passkey or password on the same account. The owner has to be sure who is asking, since whoever holds the link gets the account.

The sign-up screen says this in plain words next to the codes. Tell your members before they depend on it.

Signing back in on a new device does not bring back message history for end-to-end encrypted conversations: those keys belong to devices and are separate from signing in.

### Where the pages live

The sign-in and claim pages are served by the community's own tinyserver, at `TINYSERVER_PUBLIC_URL`, through the same tunnel as everything else on that hostname. No port is forwarded, and no second hostname is needed now that Pocket ID is gone. They are not part of `tinyclient.io`: the invite link there is only a launcher that opens the app, and a passkey is bound to the exact site that made it (section 6), so a page on another site could never make or use one for this server.

Each page shows the server's own name and icon, with a small TinyServer mark, so a person can see which community they are signing in to. The server's name and icon are otherwise members-only, so the pages show them only to someone who holds a live sign-in (started from Tiny) or a claim link the owner made. A visitor who only knows the address, or has an expired state, is shown nothing about it. The icon travels inside the page as an image (`img-src data:`), never fetched from anywhere.

Once a claim page has made its passkey, it ends on **Open Tiny**: a link to `tinyclient://signin#<origin of TINYSERVER_PUBLIC_URL>`. An installed tinyclient opens on this server, adds it if it is new (the person confirms the address first), and starts sign-in, which ends in the passkey prompt. The link carries no secret. A quiet **Get Tiny** link to https://tinyclient.io/ is under it for someone without the app. A tinyclient from before the link only opens, without starting sign-in.

## 6. The relying party: do not change it later

A passkey works only for the relying party id it was made for. By default that is the host of `TINYSERVER_PUBLIC_URL`, for example `chat.example.org`. If the community later moves to another host, **every passkey stops working**, and everyone needs a recovery code or a new claim link.

If you may ever move a community between subdomains, set `TINYSERVER_PASSKEY_RP_ID` to the domain above them (`example.org`) **before anyone makes a passkey**. Passkeys then work from any host under that domain. The cost: any site under that domain can ask the browser for these passkeys, so a taken-over subdomain becomes a place to phish them. The default, the exact host, is the safer choice. The setting must be the host itself or a registrable domain above it; anything else stops the server starting.

Pocket ID's passkeys are made for Pocket ID's own host (for example `auth.example.org`), so **they cannot be reused**. Everyone makes a new one for the chat host. That is why the move below uses claim links.

## 7. What an operator can and cannot do

An operator with database access can mint sessions for any account, read who is a member, and delete or ban anyone. Passkeys do not defend against the operator of the server; nothing that signs people in to a server can. What they do give is that no one else, including whoever hosts the database, learns a secret that lets them sign in as a member, and that a leaked database does not hand over a way in. A leaked database does hold the hashes of any passwords. Argon2id makes guessing them slow, not impossible, so a weak password that someone also uses elsewhere is at risk.

TinyCloud, the managed host, is in the same position as any operator. See `docs/privacy/threat-model.md`.

## 8. Moving a community from Pocket ID

Keep a plain rule in mind: **a member's account does not change.** They keep their user id, display name, roles, messages and end-to-end device keys. The move adds a passkey identity to the same account. Pocket ID's identity stays until you remove it.

The steps are for the compose deployment in `deploy/`. `HOST` stands for the machine that runs it; every `docker compose` command runs in the directory that holds `compose.yml` and `.env`. Nothing here touches a host by itself: you run each step and check it.

Until step 9 the move can be undone with one choice in the client (see "Going back").

### Before you start

- Tell members what is coming, and what a recovery code is.
- Check `docker compose version` is 2.24.4 or later (step 9 needs `!override`).
- Decide the relying party (section 6) now, in `.env`, if you want one other than the exact host.
- Pick a date. A member's current session keeps working after the move, for up to `TINYSERVER_SESSION_MAX_DAYS` (30 by default). When it ends they sign in with a passkey, so they need their link before then.

### Steps

The owner drives the move from the client. A shell is needed for the backup, the update and the optional last step; steps 5 and 6 give optional shell alternatives.

1. **Back up, and check the backup.** On HOST:

   ```
   umask 077
   docker compose exec -T postgres pg_dump -U postgres -d tinyserver -Fc > tinyserver-before-passkeys.dump
   test -s tinyserver-before-passkeys.dump && docker compose exec -T postgres pg_restore --list < tinyserver-before-passkeys.dump | head
   docker run --rm -v tinyserver_tinyserver_uploads:/data:ro -v "$PWD":/out alpine tar -C /data -czf /out/uploads-before-passkeys.tgz .
   ```

   Copy both files off the machine, to somewhere only you can read. (The volume name is `<project>_tinyserver_uploads`; `docker volume ls` shows it.)

2. **Update, staying on Pocket ID.** Pull and rebuild the release that has the sign-in switch and run `docker compose up -d`. The migrations (0030 passkeys, 0031 setup, 0033 sign-in switch) are applied by `tinyserver-init`. Nothing about sign-in changes: the choice starts at *Through Pocket ID only*, which is what the server did before, and `GET /v1/setup` says `needed`. Check that a member can still sign in.

3. **Add your own passkey.** In the client, Server Settings › Sign-in › Add a passkey. This uses a claim page, which works while the choice is still *Through Pocket ID only*; signing in with a passkey does not yet.

4. **Choose *Passkeys, or through Pocket ID*, then try your passkey.** Server Settings › Privacy. The passkey page now opens at sign-in, with "Sign in with Pocket ID instead", so members who have not moved still get in. The choice takes effect at once. Nothing is refused here. Now sign in with your passkey in every browser your members use, on both a phone and a computer.

5. **Members move themselves automatically (no manual links needed).** While *Passkeys, or through Pocket ID* is on:
   - Any member who signs in through Pocket ID without a built-in passkey yet is prompted right inside the sign-in flow to create their passkey (with a *Skip for now* fallback) before returning to Tiny.
   - Any member already signed in to Tiny can create their first passkey in one click from the in-app banner or Server Settings › Sign-in › *Add a passkey*, without needing to sign out and back in first (`POST /v1/me/passkeys/link` skips the 10-minute recent-sign-in check for a member's first passkey).
   - Manual claim links from Server Settings › Privacy (or `auth claim-links` below) remain available as a fallback if you need to onboard someone who lost Pocket ID access.

   Send each person only their own link, by a way you trust (Signal, email, in person). The link carries its token after a `#`, which a browser never sends anywhere, so it is not in any server or proxy log. Anyone who holds an unused link can set up a passkey on that account, so treat a link like a password reset.

   From a shell, `auth claim-links` still makes links from a roster export. It suits making them for everyone at once, or running without the client. First export the roster:

   ```
   install -d -m 700 -o 10001 -g 10001 ./auth-out
   docker compose run --rm --no-deps -v "$PWD/auth-out:/out" \
     --entrypoint tinyserver tinyserver-init auth export-members --out /out/members.tsv
   ```

   `members.tsv` lists each member: id, name, the email Pocket ID gave (if any), role, joined, last seen, how many passkeys, banned or not, what signs them in, and the provider's own name for them (`identities`, as `issuer subject`). Keep it: after Pocket ID is gone it is how you know who is who, and how a retired identity is put back.

   Then make the links:

   ```
   docker compose run --rm --no-deps -v "$PWD/auth-out:/out" \
     --entrypoint tinyserver tinyserver-init auth claim-links --all-unclaimed --days 14 --out /out/claims.tsv
   ```

   The tokens are in `claims.tsv` only; the log gets a count. Both files are mode 0600 and never overwritten. The file is made before the first link, so when `claims.tsv` is already there or cannot be written, the command stops with an error and changes no link: name a file that is free. Each link is written as it is made, so when the command fails partway, the file holds the links made until then and the error says how many and where the file is: keep it, for those links work. A link whose line cannot be written is lost, and the error names that member. Run it again with a file that is free; the links it makes then replace those. For one person use `--user <id>` instead of `--all-unclaimed`. Then move the files off HOST and delete them there:

   ```
   sudo chown "$USER" auth-out/*.tsv && mv auth-out/*.tsv /secure/place/ && rmdir auth-out
   ```

6. **Watch the counts.** The same page shows, for the members other than you (banned ones left out), how many have a passkey and how many do not, and who. `docker compose run --rm --no-deps --entrypoint tinyserver tinyserver-init auth status` gives the same counts from a shell, except that it counts you too, so its numbers can be one higher than the client's. Re-issue links as needed (step 5).

7. **Choose *Passkeys only*, or *Passkeys, or username and password*.** Server Settings › Privacy. It is refused unless you have a passkey yourself (step 3). If some members have not claimed one yet, the page says how many and offers "Switch anyway": they stay members, keep any session they have until it ends, and cannot sign in again until you give them a link. Take a fresh backup first (step 1). The privacy preset makes this choice together with the others.

8. **Check.** Sign in with a passkey. Make an invite and sign up a test account with it. Check the counts, or `auth status`.

9. **Optional, in a shell: retire Pocket ID.** Remove the Pocket ID identities of members who have a passkey and a recovery code, so a compromised Pocket ID can no longer sign them in:

   ```
   docker compose run --rm --no-deps --entrypoint tinyserver tinyserver-init auth retire-oidc-identities          # says what it would do
   docker compose run --rm --no-deps --entrypoint tinyserver tinyserver-init auth retire-oidc-identities --apply
   ```

   Members who have no passkey keep their identity and can still sign in through Pocket ID until you remove it. Then stop Pocket ID with the overlay:

   ```
   docker compose -f compose.yml -f compose.passkey.yml up -d
   ```

   With no provider configured the server takes only the built-in ways the owner chose, and passkeys only if the choice was one that uses a provider, so do step 7 first. Keep `AUTH_PUBLIC_URL` in `.env`: compose reads it before the override applies, and it is unused here. Pocket ID's volume is left in place. After you are sure you will not go back, remove the auth hostname from the tunnel in Cloudflare.

   Members who have not claimed a passkey cannot sign in once their session ends and Pocket ID is gone. Make each a link (step 5). Since there is no provider to confirm who is asking, give a link only to someone you know is that member.

### Going back

- Before step 9: in the client, choose *Through Pocket ID only*. It takes effect at once. It is refused unless you have a Pocket ID sign-in yourself, and, for members who have none, offers "Switch anyway". Passkeys already made stay stored and are unused.
- After step 9, with Pocket ID's volume intact: `docker compose -f compose.yml up -d` brings Pocket ID back, then choose *Through Pocket ID only* (or *Passkeys, or through Pocket ID*) in the client. Members whose Pocket ID identity was retired need it back. The `identities` column of `members.tsv` (and the `retire-oidc-identities` listing) has each one's subject: `tinyserver relink-identity --user-id <id> --issuer <issuer> --subject <subject>` per member. That includes you: *Through Pocket ID only* is refused while you have no Pocket ID sign-in, so relink your own identity first, or choose *Passkeys, or through Pocket ID*, which needs none.
- Last resort: restore the dump from step 1. Everything after it, including passkeys made since, is lost.

### What the move does not do

- It does not carry Pocket ID passkeys over. They are bound to Pocket ID's host and cannot be exported.
- It does not email anyone. tinyserver sends no email; delivering links is yours.
- It does not make members use passkeys on a particular device type.

## 9. Operating notes

- **Rate limits.** The passkey routes allow 30 posts a minute per address; recovery codes and claim links allow 8, and password sign-in and sign-up allow 8 of their own. Wrong passwords are also counted per username (section 1), in memory, for 15 minutes. The address is the connection's, or the header your proxy sets (Cloudflare's by default, `TINYSERVER_CLIENT_IP_HEADER` otherwise) only from a trusted proxy (`docs/privacy/network.md`), kept as a keyed hash in memory for a minute.
- **Logs.** Never a token, challenge, credential id, recovery code, claim link, invite or name from tinyserver's own code. A test runs a sign-up, sign-in, recovery and claim with a trace-level subscriber and fails if any secret it generated appears. One thing it found: `webauthn-rs`'s core crate traces each whole registration, credential id included, at TRACE. tinyserver's log policy holds that crate at warn whatever the operator asks for (a unit test checks it), and its warnings and errors carry only fixed text, lengths and flag values. The info log has `user_id` for sign-in events, as it has for OIDC.
- **Deletion.** `DELETE /v1/me` removes the account's passkeys, password, recovery codes, claim links and any ceremony in progress. A ban stays on the account.
- **Audit.** Adding, removing and flagging a passkey, setting and changing a password (`password.add`, `password.change`, never the username), replacing codes, using a code, claiming, and the operator's claim links and retiring of identities are written to the audit log, with the account but no address.

## 10. What is tested, and what is not

Tested (`crates/api/tests/passkey.rs`, `crates/db/src/passkey.rs`, `crates/api/src/passkey.rs`, and the compose files) against a real Postgres and the library's software authenticator:

- sign-up with an invite, and the account, role, identity and absence of email it makes; sign-in with no username; a challenge working once; a ceremony begun for one sign-in refused for another
- a registration made for another origin refused, and nothing created; an invite that is used up or missing refused, and nothing spent
- under a read-only suspension (`tinyserver operator suspend --read-only`): sign-up with an invite is `503 read_only` and makes nothing, the invite unspent; a member still signs in; a kicked person's passkey sign-in carrying an invite is turned away with `not_member` until the community is resumed (`a_read_only_suspension_lets_a_member_sign_in_but_nobody_sign_up`, `a_read_only_suspension_signs_no_kicked_person_in_with_an_invite`)
- a counter that goes back flags the passkey and it stays refused; another account's passkey with a borrowed user handle refused
- recovery codes: stored as hashes only, case and dashes ignored, single use, two tries letting one in, a new set replacing the old
- the last passkey kept unless a recovery code remains; an old session refused for removing, replacing codes and making a link, and still refused after the same person signs in again elsewhere
- claim links: hash-only storage, single use, expiry, wrong or mismatched token, replacement by a newer link, a banned member getting none, a ban holding after the Pocket ID identity is retired, the account (id, name, email, creation time) unchanged and both identities kept
- retiring identities: dry run changes nothing; members without a passkey are skipped; it is audited; the roster is right
- a second device through a self-made link; account deletion removing everything; the tables holding no address, agent, email or phone, closed to the runtime role with row-level security forced; the migration's functions closed to the world
- the pages' policy names exactly their script; the passkey routes are mounted whether or not a provider is configured; each of the three choices opens the page it should (`provider` the provider's address, `any` the passkey page with the provider kept on the row, `passkey` the passkey page whatever provider the request names); rate limits. (An old `TINYSERVER_AUTH` being ignored with a warning is a few lines in `main.rs` and is not covered by a test.)
- compose: `docker compose config` accepts the default file (Pocket ID is still a service) and the passkey variant (no Pocket ID service, secret or OIDC variable; the owner database password only in `tinyserver-init`). These were validated, not started: no stack was brought up
- the owner's setup where it meets sign-in (`crates/api/tests/setup.rs`, `passkey.rs`, and [`server-setup.md`](server-setup.md) section 7): every switch refused until the owner has the sign-in it moves to and the other members have it or the owner accepts the lockout; the owner left out of the member counts and the member list; a provider turned away without spending its invite; and, with no provider configured, the stored choice recorded without the provider guards firing while sign-in still opens the passkey page
- `auth claim-links` in `crates/server/src/auth_cmd.rs`, as unit tests with a scripted stand-in that records each call for the minting: the links file is made before the first link, so an output file that exists or cannot be made leaves every link as it was; a failure partway leaves the links made before it in the file and says so; each member gets one row with their own link; an existing file is never overwritten and is mode 0600
- logs: a trace-level capture of a sign-up, sign-in, recovery and claim finds none of the secrets they made; the server's log policy is checked to hold the WebAuthn crates at warn
- passwords (`crates/api/tests/password.rs`): joining, signing in and out of case, one answer for a wrong password and a username nobody has, both limits and that a recovery code works past them, a refused sign-up spending no invite, two people after one username, claim links and recovery codes setting and replacing one, the sessions that ends, an old session refused a link, each of the five choices taking and showing only its own ways, bans and deletion, the owner's guards, and a trace-level log capture with no username or password in it
- the existing sign-in suites (auth, http, limit, account, privacy, rules, server, signup_logs) and all unit tests still pass

Not covered, and what that means:

- **A real browser, in CI.** The script that runs in the page (`crates/api/src/passkey.js`) is unit-checked only for what it must not contain. Every page was run by hand in one desktop browser with a virtual authenticator, under each built-in choice and with passkeys missing. Other browsers and real phones were not. Test every browser you support on your own domain.
- **Hardware keys and platform quirks** (resident-key behaviour, Android credential managers). The server asks for a discoverable credential; whether a particular authenticator makes one is the authenticator's decision.
- **The whole move on a copy of your real data.** The sequence is tested end to end on seeded data, not against yours. Rehearse it on a restored backup.
- **The operator commands as the real binary.** No test runs `tinyserver auth` against a database. `auth status`, `export-members` beyond its file helpers, the argument checks of `claim-links` and what `retire-oidc-identities` prints are not covered; the database functions behind them are.
- **Independent security review.** This is new authentication code. The WebAuthn verification is the library's; the handling around it (ceremony state, hand-back to tinyclient, recovery, claim links, session recency) is ours and should be reviewed before the service is described as secure to customers.
- **The Windows file-mode check** for the operator's output files runs only on Unix.
