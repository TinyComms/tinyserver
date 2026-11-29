-- Device transfer: what a person's existing device needs from the server to move Tiny to a new
-- device. Two parts, both opaque to the server. The design is
-- docs/superpowers/specs/2026-11-29-device-transfer-design.md.
--
-- 1. Session handoff. A signed-in device asks for a grant that lives 60 seconds, bound to the
--    PKCE challenge of a verifier only the new device holds. The new device trades the grant and
--    the verifier for its own session. The grant is spent by the first try, right or wrong. The
--    server keeps only SHA-256 of the grant and of the issuing session's token.
--
-- 2. A blind rendezvous relay. A member opens a mailbox that lives 5 minutes. Their new device,
--    which has no session yet, reaches it with a 256-bit capability token from the QR code; the
--    server keeps only SHA-256 of the token. Up to 32 sealed messages and one sealed blob pass
--    through it. The blob is a file in the upload directory, under transfer/, named by 32 random
--    bytes that are neither the mailbox id nor the token. No media route reads it, and the
--    scanner never sees it.
--
-- The owner may turn handoff off (`device_handoff`). That refuses new grants, and redeeming one,
-- and deletes every grant in flight.
--
-- New SQLSTATE of class P0E, mapped in crates/db/src/messages.rs:
--   P0E26 handoff_disabled

ALTER TABLE server_settings
    -- Whether a signed-in device may hand a new device a session. On by default, for every
    -- sign-in method.
    ADD COLUMN device_handoff boolean NOT NULL DEFAULT true;

CREATE TABLE device_handoffs (
    -- SHA-256 of the 32-byte grant code.
    grant_hash bytea PRIMARY KEY CHECK (octet_length(grant_hash) = 32),
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- SHA-256 of the issuing session's token. The grant dies with that session.
    issued_by_hash bytea NOT NULL CHECK (octet_length(issued_by_hash) = 32),
    -- The raw 32 bytes of SHA-256(pkce_verifier).
    pkce_challenge bytea NOT NULL CHECK (octet_length(pkce_challenge) = 32),
    -- Shown in the security alert on the person's other devices. Never used to decide anything.
    device_label text NOT NULL DEFAULT '' CHECK (char_length(device_label) <= 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX device_handoffs_user ON device_handoffs (user_id);
CREATE INDEX device_handoffs_expiry ON device_handoffs (expires_at);

CREATE TABLE transfer_rendezvous (
    -- 16 random bytes, made by the server. Only the creator's sessions may name a mailbox by it.
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    -- SHA-256 of the 32-byte capability token.
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    msg_count integer NOT NULL DEFAULT 0 CHECK (msg_count BETWEEN 0 AND 32),
    -- The blob's file name: 64 hex characters, random, never derived from the id or the token.
    blob_name text UNIQUE CHECK (blob_name ~ '^[0-9a-f]{64}$'),
    blob_state text NOT NULL DEFAULT 'none'
        CHECK (blob_state IN ('none', 'uploading', 'ready')),
    blob_bytes bigint CHECK (blob_bytes >= 1),
    CHECK ((blob_state = 'none') = (blob_name IS NULL)),
    CHECK ((blob_state = 'none') = (blob_bytes IS NULL))
);

CREATE INDEX transfer_rendezvous_user ON transfer_rendezvous (user_id);
CREATE INDEX transfer_rendezvous_expiry ON transfer_rendezvous (expires_at);

-- At most 32 per mailbox, numbered from 1. `sender` is the label the client sent.
CREATE TABLE transfer_rendezvous_messages (
    rendezvous_id bytea NOT NULL REFERENCES transfer_rendezvous (id) ON DELETE CASCADE,
    seq integer NOT NULL CHECK (seq BETWEEN 1 AND 32),
    sender text NOT NULL CHECK (sender IN ('old', 'new')),
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rendezvous_id, seq)
);

-- app_runtime may not touch these tables. Every read and write goes through a function.
REVOKE ALL ON device_handoffs, transfer_rendezvous, transfer_rendezvous_messages FROM app_runtime;

ALTER TABLE device_handoffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_handoffs FORCE ROW LEVEL SECURITY;
ALTER TABLE transfer_rendezvous ENABLE ROW LEVEL SECURITY;
ALTER TABLE transfer_rendezvous FORCE ROW LEVEL SECURITY;
ALTER TABLE transfer_rendezvous_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE transfer_rendezvous_messages FORCE ROW LEVEL SECURITY;

-- ---- session handoff ---------------------------------------------------------------------------

-- What GET /v1/capabilities says, and what the issue path checks first.
CREATE FUNCTION app_device_handoff_enabled()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT coalesce((SELECT s.device_handoff FROM server_settings s), true);
$$;

-- A new grant for the caller, issued by their session `p_issued_by_hash`. At most 3 unexpired per
-- person (`slow_down`). Audited as `session.handoff_issued` with the label only. Returns when it
-- expires.
CREATE FUNCTION app_device_handoff_create(
    p_grant_hash bytea,
    p_issued_by_hash bytea,
    p_pkce_challenge bytea,
    p_device_label text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_user uuid := app_uid();
    v_label text := coalesce(p_device_label, '');
    v_expires timestamptz;
BEGIN
    PERFORM app_msg_gate();
    IF NOT app_device_handoff_enabled() THEN
        RAISE EXCEPTION 'handoff disabled' USING ERRCODE = 'P0E26';
    END IF;
    IF p_grant_hash IS NULL OR octet_length(p_grant_hash) <> 32
       OR p_issued_by_hash IS NULL OR octet_length(p_issued_by_hash) <> 32
       OR p_pkce_challenge IS NULL OR octet_length(p_pkce_challenge) <> 32
       OR char_length(v_label) > 64 THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    -- The issuing session must be the caller's own, and alive.
    IF NOT EXISTS (
        SELECT 1 FROM sessions s
        WHERE s.token_hash = p_issued_by_hash AND s.user_id = v_user AND s.expires_at > now()
    ) THEN
        RAISE EXCEPTION 'not allowed' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tinyserver.device.handoff.' || v_user::text, 0));
    DELETE FROM device_handoffs h WHERE h.user_id = v_user AND h.expires_at <= now();
    IF (SELECT count(*) FROM device_handoffs h WHERE h.user_id = v_user) >= 3 THEN
        RAISE EXCEPTION 'too many handoffs' USING ERRCODE = 'P0E11';
    END IF;
    INSERT INTO device_handoffs (grant_hash, user_id, issued_by_hash, pkce_challenge, device_label,
                                 expires_at)
    VALUES (p_grant_hash, v_user, p_issued_by_hash, p_pkce_challenge, v_label,
            now() + interval '60 seconds')
    RETURNING expires_at INTO v_expires;
    PERFORM app_audit('session.handoff_issued', 'session',
                      jsonb_build_object('device_label', v_label), NULL, NULL);
    RETURN app_stamp(v_expires);
END;
$$;

-- Spends the grant whose hash is `p_grant_hash`, whether or not it is still good: the row goes on
-- the first try, right or wrong. One row back, always:
--   r_status 'disabled' the owner turned handoff off;
--   r_status 'invalid'  no such grant, it expired, its issuing session ended, or the person is no
--                       longer a member in good standing;
--   r_status 'ok'       with the person, the challenge to check the verifier against, the label,
--                       and the provider the issuing session came from.
-- The verifier is checked by the caller, in constant time, inside the same transaction.
CREATE FUNCTION app_device_handoff_redeem(p_grant_hash bytea)
RETURNS TABLE (
    r_status text,
    r_user_id uuid,
    r_pkce_challenge bytea,
    r_device_label text,
    r_issuer text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_row device_handoffs;
    v_issuer text;
BEGIN
    DELETE FROM device_handoffs h WHERE h.grant_hash = p_grant_hash RETURNING h.* INTO v_row;
    IF NOT app_device_handoff_enabled() THEN
        RETURN QUERY SELECT 'disabled'::text, NULL::uuid, NULL::bytea, NULL::text, NULL::text;
        RETURN;
    END IF;
    IF v_row.grant_hash IS NULL OR v_row.expires_at <= now() THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::bytea, NULL::text, NULL::text;
        RETURN;
    END IF;
    SELECT s.issuer INTO v_issuer FROM sessions s
    WHERE s.token_hash = v_row.issued_by_hash AND s.user_id = v_row.user_id
      AND s.expires_at > now();
    IF NOT FOUND
       OR NOT EXISTS (
           SELECT 1 FROM users u
           JOIN memberships m ON m.user_id = u.id
           WHERE u.id = v_row.user_id AND u.deleted_at IS NULL
       )
       OR app_banned(v_row.user_id) THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::bytea, NULL::text, NULL::text;
        RETURN;
    END IF;
    RETURN QUERY SELECT 'ok'::text, v_row.user_id, v_row.pkce_challenge, v_row.device_label,
                        v_issuer;
END;
$$;

-- The owner's switch. Turning it off deletes every grant in flight. Audited as
-- `setup.device_handoff`.
CREATE FUNCTION app_setup_device_handoff(p_enabled boolean)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_user uuid := app_uid();
BEGIN
    IF v_user IS NULL OR NOT app_owner_of(v_user) THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    IF p_enabled IS NULL THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE server_settings SET device_handoff = p_enabled;
    IF NOT p_enabled THEN
        DELETE FROM device_handoffs;
    END IF;
    PERFORM app_audit('setup.device_handoff', 'server',
                      jsonb_build_object('device_handoff', p_enabled), NULL, NULL);
END;
$$;

-- ---- the rendezvous relay ----------------------------------------------------------------------

-- The mailbox for a capability token, locked, while it may still be used. An expired one and one
-- that does not exist are the same `not found`.
CREATE FUNCTION app_transfer_rendezvous_open(p_token_hash bytea)
RETURNS transfer_rendezvous
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_row transfer_rendezvous;
BEGIN
    SELECT * INTO v_row FROM transfer_rendezvous r
    WHERE r.token_hash = p_token_hash AND r.expires_at > now()
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not found' USING ERRCODE = 'P0002';
    END IF;
    RETURN v_row;
END;
$$;

REVOKE EXECUTE ON FUNCTION app_transfer_rendezvous_open(bytea) FROM PUBLIC, app_runtime;

-- A new mailbox for the caller, good for 5 minutes. A person has one at a time: any other of
-- theirs is deleted, and its token hash and blob file name come back so the caller can wake its
-- readers and delete the file.
CREATE FUNCTION app_transfer_rendezvous_create(p_id bytea, p_token_hash bytea)
RETURNS TABLE (r_expires text, r_gone_hashes bytea[], r_gone_blobs text[])
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_user uuid := app_uid();
    v_expires timestamptz;
    v_hashes bytea[];
    v_blobs text[];
BEGIN
    PERFORM app_msg_gate();
    IF p_id IS NULL OR octet_length(p_id) <> 16
       OR p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tinyserver.transfer.' || v_user::text, 0));
    WITH gone AS (
        DELETE FROM transfer_rendezvous r WHERE r.user_id = v_user
        RETURNING r.token_hash, r.blob_name
    )
    SELECT coalesce(array_agg(g.token_hash), '{}'),
           coalesce(array_agg(g.blob_name) FILTER (WHERE g.blob_name IS NOT NULL), '{}')
    INTO v_hashes, v_blobs
    FROM gone g;
    INSERT INTO transfer_rendezvous (id, token_hash, user_id, expires_at)
    VALUES (p_id, p_token_hash, v_user, now() + interval '5 minutes')
    RETURNING expires_at INTO v_expires;
    RETURN QUERY SELECT app_stamp(v_expires), v_hashes, v_blobs;
END;
$$;

-- One message. The 33rd is `slow_down`. Returns its number.
CREATE FUNCTION app_transfer_rendezvous_post(p_token_hash bytea, p_sender text, p_body bytea)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_row transfer_rendezvous;
    v_seq integer;
BEGIN
    v_row := app_transfer_rendezvous_open(p_token_hash);
    IF p_sender IS NULL OR p_sender NOT IN ('old', 'new') THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    IF p_body IS NULL OR octet_length(p_body) < 1 THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_body) > 16384 THEN
        RAISE EXCEPTION 'too large' USING ERRCODE = '22023';
    END IF;
    v_seq := v_row.msg_count + 1;
    IF v_seq > 32 THEN
        RAISE EXCEPTION 'too many messages' USING ERRCODE = 'P0E11';
    END IF;
    INSERT INTO transfer_rendezvous_messages (rendezvous_id, seq, sender, body)
    VALUES (v_row.id, v_seq, p_sender, p_body);
    UPDATE transfer_rendezvous SET msg_count = v_seq WHERE id = v_row.id;
    RETURN v_seq;
END;
$$;

-- The messages after `p_after`, in order. Not locked: a long poll reads this every few seconds.
CREATE FUNCTION app_transfer_rendezvous_messages(p_token_hash bytea, p_after integer)
RETURNS TABLE (r_seq integer, r_sender text, r_body bytea)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_id bytea;
BEGIN
    SELECT r.id INTO v_id FROM transfer_rendezvous r
    WHERE r.token_hash = p_token_hash AND r.expires_at > now();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not found' USING ERRCODE = 'P0002';
    END IF;
    RETURN QUERY
        SELECT m.seq, m.sender, m.body
        FROM transfer_rendezvous_messages m
        WHERE m.rendezvous_id = v_id AND m.seq > coalesce(p_after, 0)
        ORDER BY m.seq;
END;
$$;

-- Deletes the mailbox a capability token names, expired or not, with its messages. No row back
-- when there was none; otherwise one, with the blob file name (or NULL) for the caller to delete.
CREATE FUNCTION app_transfer_rendezvous_delete_token(p_token_hash bytea)
RETURNS TABLE (r_blob text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    DELETE FROM transfer_rendezvous r WHERE r.token_hash = p_token_hash RETURNING r.blob_name;
$$;

-- Deletes the caller's own mailbox by its id. Someone else's is left alone and looks the same as
-- none. Returns its token hash, to wake its readers, and its blob file name.
CREATE FUNCTION app_transfer_rendezvous_delete_id(p_id bytea)
RETURNS TABLE (r_token_hash bytea, r_blob text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    PERFORM app_msg_gate();
    RETURN QUERY
        DELETE FROM transfer_rendezvous r
        WHERE r.id = p_id AND r.user_id = app_uid()
        RETURNING r.token_hash, r.blob_name;
END;
$$;

-- Starts the mailbox's one blob. `p_bytes` is the declared length; past the server's
-- `e2ee_link_archive_max` it is `too large`. A second blob is `archive exists`.
CREATE FUNCTION app_transfer_rendezvous_blob_begin(p_token_hash bytea, p_name text, p_bytes bigint)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_row transfer_rendezvous;
BEGIN
    v_row := app_transfer_rendezvous_open(p_token_hash);
    IF p_name IS NULL OR p_name !~ '^[0-9a-f]{64}$' OR p_bytes IS NULL OR p_bytes < 1 THEN
        RAISE EXCEPTION 'invalid' USING ERRCODE = '22023';
    END IF;
    IF p_bytes > (SELECT s.e2ee_link_archive_max FROM server_settings s) THEN
        RAISE EXCEPTION 'too large' USING ERRCODE = '22023';
    END IF;
    IF v_row.blob_state <> 'none' THEN
        RAISE EXCEPTION 'archive exists' USING ERRCODE = 'P0E20';
    END IF;
    UPDATE transfer_rendezvous
    SET blob_name = p_name, blob_state = 'uploading', blob_bytes = p_bytes
    WHERE id = v_row.id;
END;
$$;

-- An upload that failed: the mailbox may take another. Nothing when the upload is not this one.
CREATE FUNCTION app_transfer_rendezvous_blob_abort(p_token_hash bytea, p_name text)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    UPDATE transfer_rendezvous
    SET blob_name = NULL, blob_state = 'none', blob_bytes = NULL
    WHERE token_hash = p_token_hash AND blob_name = p_name AND blob_state = 'uploading';
$$;

-- An upload that finished with every byte it declared. False when the mailbox went meanwhile:
-- the caller then deletes the file.
CREATE FUNCTION app_transfer_rendezvous_blob_done(p_token_hash bytea, p_name text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    UPDATE transfer_rendezvous
    SET blob_state = 'ready'
    WHERE token_hash = p_token_hash AND blob_name = p_name AND blob_state = 'uploading'
      AND expires_at > now();
    RETURN FOUND;
END;
$$;

-- The mailbox's stored blob: its file name and length, while the mailbox lives.
CREATE FUNCTION app_transfer_rendezvous_blob_get(p_token_hash bytea)
RETURNS TABLE (r_name text, r_bytes bigint)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    RETURN QUERY
        SELECT r.blob_name, r.blob_bytes
        FROM transfer_rendezvous r
        WHERE r.token_hash = p_token_hash AND r.blob_state = 'ready' AND r.expires_at > now();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not found' USING ERRCODE = 'P0002';
    END IF;
END;
$$;

-- Every blob file name a row still has, so the sweep can delete files no row names: one left by a
-- crash, a replaced mailbox, or a deleted account.
CREATE FUNCTION app_transfer_rendezvous_blob_names()
RETURNS SETOF text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT r.blob_name FROM transfer_rendezvous r WHERE r.blob_name IS NOT NULL;
$$;

-- The periodic sweep: expired grants, and expired mailboxes with their messages. Returns the blob
-- file names whose rows went, for the caller to delete.
CREATE FUNCTION app_transfer_sweep()
RETURNS SETOF text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    DELETE FROM device_handoffs h WHERE h.expires_at <= now();
    RETURN QUERY
        DELETE FROM transfer_rendezvous r
        WHERE r.expires_at <= now()
        RETURNING r.blob_name;
END;
$$;

-- Ends everything in flight for one person: their grants and their mailboxes. For sign-out
-- everywhere and account deletion (the person themselves), and a kick or a ban (someone who may
-- kick or ban). Returns the blob file names for the caller to delete.
CREATE FUNCTION app_transfer_revoke_user(p_user_id uuid)
RETURNS SETOF text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_caller uuid := app_uid();
BEGIN
    IF v_caller IS NULL
       OR (p_user_id IS DISTINCT FROM v_caller AND app_perms_of(v_caller) & (2048 | 4096) = 0) THEN
        RAISE EXCEPTION 'not allowed' USING ERRCODE = '42501';
    END IF;
    DELETE FROM device_handoffs h WHERE h.user_id = p_user_id;
    RETURN QUERY
        DELETE FROM transfer_rendezvous r
        WHERE r.user_id = p_user_id AND r.blob_name IS NOT NULL
        RETURNING r.blob_name;
    DELETE FROM transfer_rendezvous r WHERE r.user_id = p_user_id;
END;
$$;

DO $$
DECLARE
    v_function text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'app_device_handoff_enabled()',
        'app_device_handoff_create(bytea, bytea, bytea, text)',
        'app_device_handoff_redeem(bytea)',
        'app_setup_device_handoff(boolean)',
        'app_transfer_rendezvous_create(bytea, bytea)',
        'app_transfer_rendezvous_post(bytea, text, bytea)',
        'app_transfer_rendezvous_messages(bytea, integer)',
        'app_transfer_rendezvous_delete_token(bytea)',
        'app_transfer_rendezvous_delete_id(bytea)',
        'app_transfer_rendezvous_blob_begin(bytea, text, bigint)',
        'app_transfer_rendezvous_blob_abort(bytea, text)',
        'app_transfer_rendezvous_blob_done(bytea, text)',
        'app_transfer_rendezvous_blob_get(bytea)',
        'app_transfer_rendezvous_blob_names()',
        'app_transfer_sweep()',
        'app_transfer_revoke_user(uuid)'
    ]
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_function);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO app_runtime', v_function);
    END LOOP;
END;
$$;

-- Deleting an account tombstones the user row, so the foreign keys above do not fire. This does
-- what they would. The sweep deletes any blob file, which no row names any more.
CREATE FUNCTION app_transfer_forget_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    DELETE FROM device_handoffs WHERE user_id = NEW.id;
    DELETE FROM transfer_rendezvous WHERE user_id = NEW.id;
    RETURN NULL;
END;
$$;

REVOKE EXECUTE ON FUNCTION app_transfer_forget_user() FROM PUBLIC;

CREATE TRIGGER users_forget_transfer
    AFTER UPDATE OF deleted_at ON users
    FOR EACH ROW
    WHEN (OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL)
    EXECUTE FUNCTION app_transfer_forget_user();
