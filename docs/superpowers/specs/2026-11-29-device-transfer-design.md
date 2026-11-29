# Device Transfer Support: Session Handoff & Blind Rendezvous Relay

Date: 2026-11-29. Repos: `tinyserver` and `tinyclient`.
Companion client spec: `tinyclient/docs/superpowers/specs/2026-11-29-device-transfer-design.md`.

## 1. Problem & Goals

Today, `tinyserver` supports post-login E2EE device linking (`POST /v1/e2ee/links`, `crates/api/src/e2ee_link.rs`), which requires the new device to already hold a signed-in Bearer session. When a user transfers Tiny to a new PC or phone, they must manually enter every Tiny server URL and complete a separate OIDC/passkey sign-in on each server before E2EE linking can even begin.

This spec adds two minimal, zero-knowledge-friendly capabilities to `tinyserver`:

1. **`device_handoff`**: An authenticated existing device can mint a short-lived, single-use, PKCE-bound **session handoff grant** (`POST /v1/auth/device-handoff`) so the user's new device can redeem its own **independent Bearer session** (`POST /v1/auth/device-handoff/redeem`) without copying raw session tokens or re-running browser auth.
2. **`transfer_relay`**: An authenticated member can open a short-lived (5-minute), single-use **blind rendezvous mailbox** (`POST /v1/transfer/rendezvous`) so their unauthenticated new device can complete an end-to-end encrypted transfer when the two devices are not on the same LAN (e.g., phone on 5G ↔ desktop). The server relays only opaque ciphertext it cannot read.

Both capabilities are strictly backward-compatible (`GET /v1/capabilities`) and keep `tinyserver`'s privacy guarantees intact: no plaintext secrets, no new identifying data, no central Tiny cloud, and full owner control.

---

## 2. Capabilities & Server Settings

### 2.1 `GET /v1/capabilities` (`crates/api/src/admin.rs`)

Add to `FEATURES`:
- `"device_handoff"`
- `"transfer_relay"`

Add to `Capabilities` JSON:
```json
{
  "device_handoff": true,
  "transfer_relay": true,
  "transfer_relay_max": 52428800
}
```
- `device_handoff`: reflects the community's live `server_settings.device_handoff` boolean (so clients know immediately before starting a transfer whether handoff is allowed).
- `transfer_relay`: `true` on servers with the relay routes enabled (respecting operator limits).
- `transfer_relay_max`: max bytes per blind relay blob (defaults to `e2ee_link_archive_max`).

### 2.2 Owner Privacy Toggle (`crates/api/src/setup.rs`)

- New column on `server_settings`: `device_handoff BOOLEAN NOT NULL DEFAULT TRUE`.
- **Default**: Enabled on **all** servers, including `sign_in_methods = 'passkey'`.
- Exposed at the top level of `GET /v1/setup` (`"device_handoff": true`) and in `ServerSettings`, and writable via `PATCH /v1/setup` or `PUT /v1/setup` with `{"device_handoff": false}` (owner-only, audited as `setup.device_handoff`). A body with only `device_handoff` does not mark setup done.
- When an owner sets `device_handoff = false`:
  - `GET /v1/capabilities` reports `"device_handoff": false`.
  - `POST /v1/auth/device-handoff` refuses with `403 {"error": "handoff_disabled"}`.
  - `POST /v1/auth/device-handoff/redeem` also checks the live setting and refuses with `403 {"error": "handoff_disabled"}` (invalidating any in-flight grant).
  - Clients must respect `handoff_disabled` and require normal passkey/OIDC sign-in on the new device (never bypassing via token copy).

---

## 3. Database Migration (`0061_device_transfer.sql`)

The tables follow the pattern of `0035_e2ee_device_link.sql`: `app_runtime` has no privilege on
them, row level security is on and forced, and every read and write goes through a
`SECURITY DEFINER SET search_path = public` function that is revoked from `PUBLIC` and granted to
`app_runtime`. `users.id` is `uuid`.

```sql
ALTER TABLE server_settings
    ADD COLUMN device_handoff boolean NOT NULL DEFAULT true;

CREATE TABLE device_handoffs (
    grant_hash bytea PRIMARY KEY CHECK (octet_length(grant_hash) = 32),        -- SHA-256(grant_code)
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issued_by_hash bytea NOT NULL CHECK (octet_length(issued_by_hash) = 32),   -- SHA-256(issuing session token)
    pkce_challenge bytea NOT NULL CHECK (octet_length(pkce_challenge) = 32),   -- raw SHA-256(pkce_verifier)
    device_label text NOT NULL DEFAULT '' CHECK (char_length(device_label) <= 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL                                            -- created_at + 60 s
);
CREATE INDEX device_handoffs_user ON device_handoffs (user_id);
CREATE INDEX device_handoffs_expiry ON device_handoffs (expires_at);

CREATE TABLE transfer_rendezvous (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),    -- SHA-256(capability token)
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,                                           -- created_at + 5 min
    msg_count integer NOT NULL DEFAULT 0 CHECK (msg_count BETWEEN 0 AND 32),
    blob_name text UNIQUE CHECK (blob_name ~ '^[0-9a-f]{64}$'),                -- under {upload_dir}/transfer/
    blob_state text NOT NULL DEFAULT 'none' CHECK (blob_state IN ('none', 'uploading', 'ready')),
    blob_bytes bigint CHECK (blob_bytes >= 1),
    CHECK ((blob_state = 'none') = (blob_name IS NULL)),
    CHECK ((blob_state = 'none') = (blob_bytes IS NULL))
);
CREATE INDEX transfer_rendezvous_user ON transfer_rendezvous (user_id);
CREATE INDEX transfer_rendezvous_expiry ON transfer_rendezvous (expires_at);

CREATE TABLE transfer_rendezvous_messages (
    rendezvous_id bytea NOT NULL REFERENCES transfer_rendezvous (id) ON DELETE CASCADE,
    seq integer NOT NULL CHECK (seq BETWEEN 1 AND 32),
    sender text NOT NULL CHECK (sender IN ('old', 'new')),
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),        -- opaque AEAD frame
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rendezvous_id, seq)
);

REVOKE ALL ON device_handoffs, transfer_rendezvous, transfer_rendezvous_messages FROM app_runtime;
ALTER TABLE device_handoffs ENABLE ROW LEVEL SECURITY;               -- and FORCE, for all three
```

Functions (all `SECURITY DEFINER SET search_path = public`, `EXECUTE` revoked from `PUBLIC` and
granted to `app_runtime` unless noted):

| Function | What it does |
|---|---|
| `app_device_handoff_enabled() -> boolean` | The owner's switch, for capabilities and the issue path. |
| `app_device_handoff_create(p_grant_hash, p_issued_by_hash, p_pkce_challenge, p_device_label) -> text` | Member gate (`app_msg_gate`), `P0E26 handoff_disabled` when off, the issuing session must be the caller's own live session, at most 3 unexpired per person (`P0E11 slow_down`), audits `session.handoff_issued` with the label only, returns the expiry stamp. |
| `app_device_handoff_redeem(p_grant_hash) -> (r_status, r_user_id, r_pkce_challenge, r_device_label, r_issuer)` | `DELETE ... RETURNING` first, so the grant is spent right or wrong; then `disabled` when the switch is off, `invalid` unless unexpired, the issuing session is alive, and the person is a member, not deleted and not banned; else `ok`. The verifier is checked by the caller in constant time in the same transaction, which then opens the session, audits `session.handoff_redeemed` and emits `session.handoff_added`. |
| `app_setup_device_handoff(p_enabled boolean)` | Owner only (`app_owner_of(app_uid())`); turning it off deletes every grant in flight; audits `setup.device_handoff`. |
| `app_transfer_rendezvous_open(p_token_hash)` | Internal (not granted): the live mailbox, locked, else `P0002`. |
| `app_transfer_rendezvous_create(p_id, p_token_hash) -> (r_expires, r_gone_hashes, r_gone_blobs)` | Member gate; replaces the person's earlier mailbox (one at a time) and returns what went, so waiting readers wake and files go. |
| `app_transfer_rendezvous_post`, `_messages`, `_delete_token`, `_delete_id` | Capability-token message relay; `_delete_id` deletes the caller's own mailbox by id. |
| `app_transfer_rendezvous_blob_begin`, `_abort`, `_done`, `_get`, `_names` | The one blob, capped by `e2ee_link_archive_max`; a second is `P0E20 archive_exists`. |
| `app_transfer_sweep() -> setof text` | Expired grants and mailboxes; returns blob names to unlink. |
| `app_transfer_revoke_user(p_user_id uuid) -> setof text` | The person themselves, or a caller who may kick or ban: deletes their grants and mailboxes. Called on sign-out everywhere, account deletion, kick and ban. |
| trigger `users_forget_transfer` | On `users.deleted_at`, does what the foreign keys would. |

New SQLSTATE `P0E26 handoff_disabled`, mapped in `crates/db/src/messages.rs` to
`MessageError::HandoffDisabled`, answered as `403 {"error": "handoff_disabled"}`.

- **Cleanup**: Opportunistic sweep when a rendezvous is opened, plus the background periodic sweep (`db::sweep`, counted as `Swept::transfer_blobs`), delete expired rows, unlink `{upload_dir}/transfer/<blob_name>`, and unlink any blob file no row names.
- **Rollback**: `crates/db/rollback/0061_device_transfer.down.sql` drops the trigger, the functions, the three tables and the column, and removes migration 61 from `_sqlx_migrations`. Non-destructive to every existing table; safe to roll back with zero data loss.

---

## 4. API Specification: Session Handoff (`device_handoff`)

Routes mounted in `crates/api/src/session.rs` (or a dedicated `crates/api/src/transfer.rs` module merged in `lib.rs`):

### 4.1 `POST /v1/auth/device-handoff` (Authenticated)

- **Auth**: Valid member Bearer session (bots refused with `403`).
- **Preconditions**:
  - `server_settings.device_handoff == true`, else `403 {"error": "handoff_disabled"}`.
  - User is not banned or suspended.
  - Rate limit: 5 per minute per `user_id`; max 3 open unexpired handoffs per `user_id` (4th returns `429 {"error": "slow_down"}`).
- **Request**:
  ```json
  {
    "pkce_challenge": "<base64url of 32-byte SHA-256(verifier)>",
    "device_label": "MacBook Pro"
  }
  ```
  - `pkce_challenge` must decode to exactly 32 bytes; `device_label` trimmed and capped at 64 chars (no control chars).
- **Response (`201 Created`)**:
  ```json
  {
    "grant_code": "<base64url of 32 random bytes>",
    "expires_in": 60
  }
  ```
- **Side effects**:
  - Stores only `SHA-256(grant_code)` in `device_handoffs`. Never logs `grant_code` or `pkce_challenge`.
  - Writes `audit_log` row: `action = 'session.handoff_issued'`, `actor_id = user_id`, metadata `{ "device_label": ... }`.

### 4.2 `POST /v1/auth/device-handoff/redeem` (Unauthenticated)

- **Rate limit**: Strict per-IP rate limit (5 attempts / minute / IP, matching `/v1/auth/token`).
- **Request**:
  ```json
  {
    "grant_code": "<base64url of 32 bytes>",
    "pkce_verifier": "<32..=128 unreserved ASCII chars>"
  }
  ```
- **Atomic redemption**:
  - `DELETE FROM device_handoffs WHERE grant_hash = $1 RETURNING ...` — spent on the **first try, right or wrong** (same invariant as OIDC one-time code in `docs/privacy/authentication.md`).
  - Checks:
    1. Row existed and `expires_at > NOW()`.
    2. `server_settings.device_handoff == true` (else `403 {"error": "handoff_disabled"}`).
    3. `SHA-256(pkce_verifier) == pkce_challenge` (constant-time compare).
    4. User still exists, is still a member, and is not banned.
    5. Issuing session (`issued_by_hash`) still exists (if the user signed out everywhere mid-flight, the grant is invalid!).
  - Any failure returns `401 {"error": "invalid_grant"}` (uniform error, no oracle).
- **Success (`200 OK`)**:
  - Creates a **new, independent session** in `sessions` (32 random bytes, stored as SHA-256 hash, standard `TINYSERVER_SESSION_MAX_DAYS` TTL — identical to OIDC/passkey login).
  - Writes `audit_log` row: `action = 'session.handoff_redeemed'`, `actor_id = user_id`.
  - Broadcasts live event `session.handoff_added` (`{ "device_label": ..., "created_at": ... }`) to the user's other open live sockets so the user gets an immediate security alert (with a 1-click "Sign out everywhere" escape hatch, matching `e2ee.device` notifications).
  - Response (a superset of `POST /v1/auth/token`, so client session handling is identical; `user` is the `/v1/me` shape):
    ```json
    {
      "token": "<fresh 32-byte session token>",
      "expires_at": "2026-12-29T12:00:00Z",
      "user_id": "...",
      "email": null,
      "display_name": "...",
      "role": "member",
      "user": {
        "user_id": "...",
        "display_name": "...",
        "role": "member",
        "owner": false,
        "roles": [],
        "permissions": 63,
        "rank": 0
      }
    }
    ```
  - The new session keeps the issuing session's provider `issuer` (so back-channel logout by subject reaches it), but not its `sid`.

---

## 5. API Specification: Blind Rendezvous Relay (`transfer_relay`)

Reuses the exact design pattern, in-memory `Notify` waker map, streaming I/O, and zero-logging discipline of `crates/api/src/e2ee_link.rs`, except the unauthenticated peer authenticates via a **256-bit single-session capability token** (`token`) embedded in the QR code.

### 5.1 Routes

| Method & Path | Auth | Purpose |
|---|---|---|
| `POST /v1/transfer/rendezvous` | Member Bearer session | Opens a 5-minute rendezvous mailbox. Returns `{ "id", "token", "expires_in": 300 }`. Max 1 active rendezvous per user (creating a new one replaces/deletes the old one). |
| `DELETE /v1/transfer/{token}` | Capability `token` (either device) OR creator's Bearer session with the 22-character `id` in place of the token | Immediately closes mailbox, wakes waiters, and unlinks any staged blob file. `204`, or the uniform `404`. |
| `POST /v1/transfer/{token}/messages` | Capability `token` (in path) | Posts one opaque AEAD ciphertext frame (`{"sender": "old" \| "new", "body": "<standard base64>"}`, max 16 KiB decoded / 24 KiB HTTP body). Max 32 messages per rendezvous. Returns `201 {"seq": n}`. |
| `GET /v1/transfer/{token}/messages?after=<seq>&wait=25` | Capability `token` | Long-polls (up to 25 s via `Notify` wakers, max 2 concurrent waiters per rendezvous) for messages with `seq > after`. Returns `[{"seq", "sender", "body"}]`. |
| `PUT /v1/transfer/{token}/blob` | Capability `token` | Streams one opaque encrypted archive blob into `{upload_dir}/transfer/<random_hex>`. Hard cap: `transfer_relay_max` (`e2ee_link_archive_max`). Never scanned by ClamAV, never reachable by `/v1/media`. |
| `GET /v1/transfer/{token}/blob` | Capability `token` | Streams the opaque blob back with `Range` support (matching `e2ee_link.rs`). |

### 5.2 Abuse & Privacy Hardening

- **Uniform 404**: Unknown, expired, or deleted `{token}` always returns `404 {"error": "not_found"}` (no timing/existence oracle).
- **256-bit capability entropy**: `token` is 32 CSPRNG bytes (`base64url`, 43 chars), stored only as `SHA-256(token)` in Postgres. Un-guessable offline or online.
- **No sensitive logging**: Never log `token`, `id`, message bytes, or blob sizes. `observe::http_span` records only the matched route template (`/v1/transfer/{token}/...`), never the URI, so the token never reaches a span; `is_send` excludes `/v1/transfer` so relay posts are not timed as chat sends.
- **Strict per-IP & per-user limits**:
  - Create: 3 per minute per user, 1 active at a time.
  - Message post/poll: 32 burst / 1 per sec per rendezvous; per-IP 404 limiter against scanning (20 wrong tokens a minute, then every capability request from that client is `429 slow_down` for the rest of the minute).
  - Hard 5-minute TTL on every rendezvous; `DELETE` on `Committed` or `Abort` immediately frees disk space.
- **Server-level isolation**: Blobs live in `{upload_dir}/transfer/` (separate from `{upload_dir}/{uuid}` and `{upload_dir}/links/`), and `operator.sh` backup/export scripts exclude `transfer/` ephemeral files.

---

## 6. Security & Compatibility Checklist

- **Older client, new server**: Completely unaffected; ignores new fields in `/v1/capabilities` and `/v1/setup`.
- **New client, older server**: `GET /v1/capabilities` omits `device_handoff` / `transfer_relay` (or returns 404) → client uses LAN direct transport and mode-aware fallback described in the client spec.
- **Sign-out everywhere (`DELETE /v1/sessions`) / Kick / Ban**: Immediately invalidates any open `device_handoffs` (since `redeem` verifies `issued_by_hash` still exists and user is not banned) and deletes open `transfer_rendezvous` rows for that user.
- **Zero key custody**: `tinyserver` never sees the transfer QR `secret`, ephemeral private keys, settings, third-party tokens, E2EE private signing keys, or decrypted history.

---

## 7. Required Tests (`crates/api/tests/`)

1. `device_handoff_mints_independent_session_and_notifies_other_sockets`
2. `device_handoff_grant_is_single_use_and_enforces_pkce`
3. `device_handoff_respects_owner_privacy_switch_at_issue_and_redeem`
4. `device_handoff_fails_if_issuing_session_signed_out_or_user_banned`
5. `device_handoff_is_audited_and_never_logs_grant_or_verifier`
6. `transfer_rendezvous_relays_messages_and_blob_and_cleans_up_on_delete_and_expiry`
7. `transfer_rendezvous_enforces_size_count_rate_limits_and_uniform_404`
8. `transfer_rendezvous_path_token_is_redacted_from_http_logs`
