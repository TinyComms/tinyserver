-- Rollback for 0063_backchannel_logout_jti.sql. Run as the owner role, in one transaction, then
-- start the previous build. Removes what was kept of back-channel logout tokens and the sweep's
-- delete of it. Nothing else is touched. Afterwards a logout token can be posted again inside
-- its window, as before 0063.

BEGIN;

DROP TABLE IF EXISTS auth_logout_tokens;

-- Restore `app_sweep` from 0005_server.sql.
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

DELETE FROM _sqlx_migrations WHERE version = 63;

COMMIT;
