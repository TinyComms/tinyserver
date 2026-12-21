-- A back-channel logout token works once (issue #89). POST /v1/auth/backchannel-logout checked
-- that the token has a `jti`, the identifier that makes it one token (OpenID Connect Back-Channel
-- Logout 1.0, section 2.4), but kept nothing of it. Whoever held the provider's one request could
-- post it again for as long as its `iat` was inside the window (60 seconds ahead of this server
-- to 10 minutes behind), and every repeat ended the sessions the person had opened since.
--
-- Each token the server acted on is kept as the SHA-256 of its issuer, a newline, and its `jti`,
-- for as long as its `iat` can still be inside that window: past that the token is refused for
-- its `iat` anyway. The row names no person, session or subject, and a token whose hash is still
-- here ends nothing.
--
-- Rollback: crates/db/rollback/0063_backchannel_logout_jti.down.sql

CREATE TABLE auth_logout_tokens (
    jti_hash bytea PRIMARY KEY CHECK (octet_length(jti_hash) = 32),
    -- The token's `iat` plus ten minutes and a second: the window keeps its last second.
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Default privileges gave app_runtime everything on new tables. Narrow it to what the route
-- does, as 0004 did for auth_pending and auth_codes: keep a token, and read and move it once the
-- last window is over. The sweep deletes as the owner.
REVOKE ALL ON auth_logout_tokens FROM app_runtime;
GRANT SELECT, INSERT, UPDATE ON auth_logout_tokens TO app_runtime;

-- The sweep also deletes logout tokens past their window. They are not counted: no person made
-- the row. Its result is the same as 0005's.
CREATE OR REPLACE FUNCTION app_sweep(
    OUT expired_sessions bigint,
    OUT expired_invites bigint,
    OUT expired_keys bigint,
    OUT expired_events bigint,
    OUT expired_logins bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_through bigint;
    v_codes bigint;
BEGIN
    DELETE FROM sessions WHERE expires_at <= now();
    GET DIAGNOSTICS expired_sessions = ROW_COUNT;
    DELETE FROM invites WHERE accepted_at IS NULL AND expires_at <= now();
    GET DIAGNOSTICS expired_invites = ROW_COUNT;
    DELETE FROM idempotency_keys WHERE expires_at <= now();
    GET DIAGNOSTICS expired_keys = ROW_COUNT;
    DELETE FROM auth_pending WHERE expires_at <= now();
    GET DIAGNOSTICS expired_logins = ROW_COUNT;
    DELETE FROM auth_codes WHERE expires_at <= now();
    GET DIAGNOSTICS v_codes = ROW_COUNT;
    expired_logins := expired_logins + v_codes;
    DELETE FROM auth_logout_tokens WHERE expires_at <= now();
    DELETE FROM bans WHERE expires_at <= now();

    expired_events := 0;
    SELECT max(id) INTO v_through FROM outbox WHERE created_at <= now() - interval '24 hours';
    IF v_through IS NOT NULL THEN
        DELETE FROM outbox WHERE id <= v_through;
        GET DIAGNOSTICS expired_events = ROW_COUNT;
        UPDATE outbox_pruned SET through = greatest(through, v_through);
    END IF;
END;
$$;
