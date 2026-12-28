# Username and password sign-in: implementation plan

**Goal:** the owner can let members sign in with a passkey, a username and password, or either.

**Spec:** `docs/superpowers/specs/2026-12-27-password-sign-in-design.md`. Built in one session, in this order.

## Decisions the spec leaves open

- Stored values: `passkey_or_password`, `password`. Table: `password_credentials` (one row per account).
- The password belongs to the account's `tinyserver:passkey` identity, so nothing downstream changes.
- Routes, one post each, no ceremony row: `/v1/auth/password/{login,signup,recover/peek,recover,claim}`.
- A server started with no provider turns a stored `provider` or `any` into `passkey`, which is what it
  already did in effect, so the client can show the current choice.
- A session made more than ten minutes ago cannot make a link that replaces a password, as for a passkey.

## Tasks

- [ ] 1. `0066_password_sign_in.sql` and its rollback; `crates/db/tests/rollback.rs` passes.
- [ ] 2. `crates/db/src/password.rs`; new values, counts and refusals in `crates/db/src/setup.rs`.
- [ ] 3. `crates/api/src/password.rs`: rules, Argon2id, both limits, the five routes. `limit.rs`, `operator.rs`.
- [ ] 4. `auth.rs`, `setup.rs`, `passkey.rs`, `main.rs`, `auth_cmd.rs` honour the new values.
- [ ] 5. The pages and `passkey.js`.
- [ ] 6. `crates/api/tests/password.rs`, and the changed passkey and setup tests.
- [ ] 7. A real browser run of every page, in each mode.
- [ ] 8. Docs, `e2e/scenarios/password-sign-in`, pull request.

## Inputs most likely to bite

1. A browser with no passkey support, on a server that takes passwords: the password form must work.
2. Caps in a username: the same account.
3. An accented password typed on another system: the page normalises it (NFKC).
4. Two people taking one username at once: one gets it, the other's invite is not spent.
5. A password replaced while another device is signed in: that device is signed out.
