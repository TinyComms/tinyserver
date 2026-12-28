-- Undoes migrations/0066_password_sign_in.sql. Run as the owner role, in one transaction, then
-- start the previous image.
--
-- This deletes every username and password. Someone who signs in only that way keeps their account
-- and their recovery codes, and needs one of those or a claim link to make a passkey. A server set
-- to take passwords goes to 'passkey', the built-in way the previous image knows.

BEGIN;

UPDATE server_settings SET sign_in_methods = 'passkey'
WHERE sign_in_methods IN ('passkey_or_password', 'password');
ALTER TABLE server_settings DROP CONSTRAINT server_settings_sign_in_methods_check;
ALTER TABLE server_settings ADD CONSTRAINT server_settings_sign_in_methods_check
    CHECK (sign_in_methods IN ('provider', 'any', 'passkey'));

DROP FUNCTION app_setup_state();
CREATE FUNCTION app_setup_state()
RETURNS TABLE (
    completed_at timestamptz,
    provider_profile text,
    activity_visibility text,
    sign_in_methods text,
    members integer,
    members_without_passkey integer,
    members_without_provider integer,
    emails_stored integer,
    owner_has_passkey boolean,
    owner_has_provider boolean
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    IF NOT app_owner_of(app_uid()) THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT s.setup_completed_at, s.provider_profile, s.activity_visibility, s.sign_in_methods,
           (SELECT count(*)::integer FROM memberships m
             WHERE m.user_id <> app_uid() AND NOT app_banned(m.user_id)),
           (SELECT count(*)::integer FROM memberships m
             WHERE m.user_id <> app_uid() AND NOT app_banned(m.user_id)
               AND NOT EXISTS (SELECT 1 FROM passkey_credentials c WHERE c.user_id = m.user_id)),
           (SELECT count(*)::integer FROM memberships m
             WHERE m.user_id <> app_uid() AND NOT app_banned(m.user_id)
               AND NOT EXISTS (SELECT 1 FROM user_identities i
                                WHERE i.user_id = m.user_id AND i.issuer <> 'tinyserver:passkey')),
           (SELECT count(*)::integer FROM users u
             WHERE u.email IS NOT NULL
               AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id)),
           EXISTS (SELECT 1 FROM passkey_credentials c WHERE c.user_id = app_uid()),
           EXISTS (SELECT 1 FROM user_identities i
                    WHERE i.user_id = app_uid() AND i.issuer <> 'tinyserver:passkey')
    FROM server_settings s;
END;
$$;

CREATE OR REPLACE FUNCTION app_setup_apply(
    p_provider_profile text,
    p_activity_visibility text,
    p_sign_in_methods text,
    p_erase_emails boolean,
    p_allow_lockout boolean,
    p_providers boolean
)
RETURNS TABLE (emails_erased integer, last_seen_cleared integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_user uuid := app_uid();
    v_erased integer := 0;
    v_cleared integer := 0;
    v_lacking integer;
    v_sign_in text;
    v_activity text;
BEGIN
    IF v_user IS NULL OR NOT app_owner_of(v_user) THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    -- One setup at a time, and not alongside a change of owners.
    PERFORM pg_advisory_xact_lock(hashtext('tinyserver.owners'));

    v_sign_in := coalesce(p_sign_in_methods, (SELECT sign_in_methods FROM server_settings));
    v_activity := coalesce(p_activity_visibility,
                           (SELECT activity_visibility FROM server_settings));

    IF v_sign_in = 'passkey'
       AND p_sign_in_methods IS NOT NULL
       AND (SELECT sign_in_methods FROM server_settings) <> 'passkey' THEN
        IF NOT EXISTS (SELECT 1 FROM passkey_credentials WHERE user_id = v_user) THEN
            RAISE EXCEPTION 'owner_needs_passkey' USING ERRCODE = '22023';
        END IF;
        SELECT count(*)::integer INTO v_lacking
        FROM memberships m
        WHERE m.user_id <> v_user AND NOT app_banned(m.user_id)
          AND NOT EXISTS (SELECT 1 FROM passkey_credentials c WHERE c.user_id = m.user_id);
        IF v_lacking > 0 AND NOT p_allow_lockout THEN
            RAISE EXCEPTION 'members_without_passkey:%', v_lacking USING ERRCODE = '22023';
        END IF;
    END IF;

    IF p_providers THEN
        IF v_sign_in = 'provider'
           AND p_sign_in_methods IS NOT NULL
           AND (SELECT sign_in_methods FROM server_settings) <> 'provider' THEN
            IF NOT EXISTS (SELECT 1 FROM user_identities i
                            WHERE i.user_id = v_user AND i.issuer <> 'tinyserver:passkey') THEN
                RAISE EXCEPTION 'owner_needs_provider' USING ERRCODE = '22023';
            END IF;
            SELECT count(*)::integer INTO v_lacking
            FROM memberships m
            WHERE m.user_id <> v_user AND NOT app_banned(m.user_id)
              AND NOT EXISTS (SELECT 1 FROM user_identities i
                               WHERE i.user_id = m.user_id AND i.issuer <> 'tinyserver:passkey');
            IF v_lacking > 0 AND NOT p_allow_lockout THEN
                RAISE EXCEPTION 'members_without_provider:%', v_lacking USING ERRCODE = '22023';
            END IF;
        END IF;
    END IF;

    UPDATE server_settings
    SET provider_profile = coalesce(p_provider_profile, provider_profile),
        activity_visibility = v_activity,
        sign_in_methods = v_sign_in,
        setup_completed_at = coalesce(setup_completed_at, now()),
        setup_completed_by = coalesce(setup_completed_by, v_user);

    IF p_erase_emails THEN
        UPDATE users u SET email = NULL
        WHERE u.email IS NOT NULL
          AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id);
        GET DIAGNOSTICS v_erased = ROW_COUNT;
    END IF;
    IF v_activity = 'nobody' THEN
        UPDATE memberships SET last_seen_at = NULL WHERE last_seen_at IS NOT NULL;
        GET DIAGNOSTICS v_cleared = ROW_COUNT;
    END IF;
    RETURN QUERY SELECT v_erased, v_cleared;
END;
$$;

DROP FUNCTION app_setup_members();
CREATE FUNCTION app_setup_members()
RETURNS TABLE (user_id uuid, display_name text, passkey boolean, provider boolean)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    IF NOT app_owner_of(app_uid()) THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT u.id, u.display_name,
           EXISTS (SELECT 1 FROM passkey_credentials c WHERE c.user_id = u.id),
           EXISTS (SELECT 1 FROM user_identities i
                    WHERE i.user_id = u.id AND i.issuer <> 'tinyserver:passkey')
    FROM memberships m
    JOIN users u ON u.id = m.user_id
    WHERE u.deleted_at IS NULL AND NOT app_banned(m.user_id) AND m.user_id <> app_uid()
    ORDER BY u.display_name, u.id;
END;
$$;

CREATE OR REPLACE FUNCTION app_passkey_forget_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    DELETE FROM passkey_credentials WHERE user_id = NEW.id;
    DELETE FROM passkey_recovery_codes WHERE user_id = NEW.id;
    DELETE FROM passkey_claims WHERE user_id = NEW.id;
    DELETE FROM passkey_ceremonies WHERE user_id = NEW.id;
    RETURN NULL;
END;
$$;

DO $$
DECLARE
    v_function text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'app_setup_state()',
        'app_setup_members()'
    ] LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_function);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO app_runtime', v_function);
    END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION app_passkey_remove(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_user uuid := app_uid();
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'passkey not found' USING ERRCODE = 'P0002';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tinyserver.passkey' || v_user::text, 0));
    IF NOT EXISTS (SELECT 1 FROM passkey_credentials WHERE id = p_id AND user_id = v_user) THEN
        RAISE EXCEPTION 'passkey not found' USING ERRCODE = 'P0002';
    END IF;
    IF (SELECT count(*) FROM passkey_credentials WHERE user_id = v_user) <= 1
       AND NOT EXISTS (SELECT 1 FROM passkey_recovery_codes WHERE user_id = v_user) THEN
        RAISE EXCEPTION 'last credential' USING ERRCODE = '42501';
    END IF;
    DELETE FROM passkey_credentials WHERE id = p_id AND user_id = v_user;
    INSERT INTO audit_log (actor_id, action, subject, detail, subject_user_id)
    VALUES (v_user, 'passkey.remove', 'user', jsonb_build_object('credential', p_id), v_user);
END;
$$;

DROP FUNCTION app_can_sign_in(uuid, text);
DROP FUNCTION app_password_set(uuid, text, text, text);
DROP FUNCTION app_password_username_taken(text, uuid);
DROP FUNCTION app_password_username(uuid);
DROP FUNCTION app_password_find(text);
DROP TABLE password_credentials;

DELETE FROM _sqlx_migrations WHERE version = 66;

COMMIT;
