-- Username and password sign-in, built in beside passkeys. The owner chooses which of the two the
-- server takes. `sign_in_methods` gains two values:
--
--   'passkey_or_password'  either built-in way.
--   'password'             a username and password only.
--
-- A password is one more credential on the account's built-in identity, the same
-- 'tinyserver:passkey' subject its passkeys use, so invites, bans, roles, sessions and deletion
-- are untouched. Nothing here turns passwords on: only the owner's choice does.
--
-- What is stored about a person, and nothing else: the username they sign in with, in lower case,
-- which no other member is shown; an Argon2id hash; when it was made and last replaced. The table
-- is reached only through the SECURITY DEFINER functions below, as the passkey tables are.
--
-- Rollback: rollback/0066_password_sign_in.down.sql.

CREATE TABLE password_credentials (
    user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,32}$'),
    password_hash text NOT NULL
        CHECK (password_hash LIKE '$argon2id$%' AND char_length(password_hash) <= 256),
    created_at timestamptz NOT NULL DEFAULT now(),
    changed_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE password_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_credentials FORCE ROW LEVEL SECURITY;
REVOKE ALL ON password_credentials FROM app_runtime;

DO $$
DECLARE
    v_name text;
BEGIN
    SELECT conname INTO v_name
    FROM pg_constraint
    WHERE conrelid = 'server_settings'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%sign_in_methods%';
    IF v_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE server_settings DROP CONSTRAINT %I', v_name);
    END IF;
END;
$$;

ALTER TABLE server_settings
    ADD CONSTRAINT server_settings_sign_in_methods_check CHECK
        (sign_in_methods IN ('provider', 'any', 'passkey', 'passkey_or_password', 'password'));

-- What a sign-in is checked against: the hash, and the subject the account signs in as.
CREATE FUNCTION app_password_find(p_username text)
RETURNS TABLE (user_id uuid, subject text, password_hash text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT c.user_id, i.subject, c.password_hash
    FROM password_credentials c
    JOIN user_identities i ON i.user_id = c.user_id AND i.issuer = 'tinyserver:passkey'
    WHERE c.username = p_username
    ORDER BY i.created_at
    LIMIT 1;
$$;

-- The username an account signs in with, or nothing. For the person themself: the caller has
-- checked a recovery code, a claim link or a session first.
CREATE FUNCTION app_password_username(p_user uuid)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT username FROM password_credentials WHERE user_id = p_user;
$$;

CREATE FUNCTION app_password_username_taken(p_username text, p_user uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (SELECT 1 FROM password_credentials
                   WHERE username = p_username AND user_id IS DISTINCT FROM p_user);
$$;

-- Sets or replaces an account's username and password. Returns whether there was one before, so
-- the caller ends the sessions the old one opened. 23505 when someone else has the username.
CREATE FUNCTION app_password_set(p_user uuid, p_subject text, p_username text, p_hash text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_replaced boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM user_identities
        WHERE user_id = p_user AND issuer = 'tinyserver:passkey' AND subject = p_subject
    ) THEN
        RAISE EXCEPTION 'no built-in identity' USING ERRCODE = 'P0002';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('tinyserver.passkey' || p_user::text, 0));
    UPDATE password_credentials
    SET username = p_username, password_hash = p_hash, changed_at = now()
    WHERE user_id = p_user;
    v_replaced := FOUND;
    IF NOT v_replaced THEN
        INSERT INTO password_credentials (user_id, username, password_hash)
        VALUES (p_user, p_username, p_hash);
    ELSE
        -- Whoever knew the old one may have made a link or begun a sign-in with it.
        DELETE FROM passkey_claims WHERE user_id = p_user;
        DELETE FROM passkey_ceremonies WHERE user_id = p_user;
        DELETE FROM auth_codes WHERE user_id = p_user;
    END IF;
    INSERT INTO audit_log (actor_id, action, subject, detail, subject_user_id)
    VALUES (p_user, CASE WHEN v_replaced THEN 'password.change' ELSE 'password.add' END, 'user',
            '{}'::jsonb, p_user);
    RETURN v_replaced;
END;
$$;

-- Whether an account has something to sign in with under a choice. A flagged passkey is refused at
-- sign-in, so it does not count.
CREATE FUNCTION app_can_sign_in(p_user uuid, p_methods text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT (p_methods IN ('any', 'passkey', 'passkey_or_password')
            AND EXISTS (SELECT 1 FROM passkey_credentials
                         WHERE user_id = p_user AND flagged_at IS NULL))
        OR (p_methods IN ('passkey_or_password', 'password')
            AND EXISTS (SELECT 1 FROM password_credentials WHERE user_id = p_user))
        OR (p_methods IN ('provider', 'any')
            AND EXISTS (SELECT 1 FROM user_identities
                         WHERE user_id = p_user AND issuer <> 'tinyserver:passkey'));
$$;

-- Only the functions here ask it.
REVOKE EXECUTE ON FUNCTION app_can_sign_in(uuid, text) FROM PUBLIC;

-- As in 0030, except that a password the server takes is a way in as well, so the last passkey of
-- someone who has one can go.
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
       AND NOT EXISTS (SELECT 1 FROM passkey_recovery_codes WHERE user_id = v_user)
       AND NOT ((SELECT sign_in_methods IN ('passkey_or_password', 'password')
                   FROM server_settings)
                AND app_can_sign_in(v_user, 'password')) THEN
        RAISE EXCEPTION 'last credential' USING ERRCODE = '42501';
    END IF;
    DELETE FROM passkey_credentials WHERE id = p_id AND user_id = v_user;
    INSERT INTO audit_log (actor_id, action, subject, detail, subject_user_id)
    VALUES (v_user, 'passkey.remove', 'user', jsonb_build_object('credential', p_id), v_user);
END;
$$;

-- As in 0033, plus who has a password.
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
    owner_has_provider boolean,
    members_without_password integer,
    owner_has_password boolean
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
               AND NOT app_can_sign_in(m.user_id, 'passkey')),
           (SELECT count(*)::integer FROM memberships m
             WHERE m.user_id <> app_uid() AND NOT app_banned(m.user_id)
               AND NOT app_can_sign_in(m.user_id, 'provider')),
           (SELECT count(*)::integer FROM users u
             WHERE u.email IS NOT NULL
               AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id)),
           app_can_sign_in(app_uid(), 'passkey'),
           app_can_sign_in(app_uid(), 'provider'),
           (SELECT count(*)::integer FROM memberships m
             WHERE m.user_id <> app_uid() AND NOT app_banned(m.user_id)
               AND NOT app_can_sign_in(m.user_id, 'password')),
           app_can_sign_in(app_uid(), 'password')
    FROM server_settings s;
END;
$$;

-- As in 0033, plus the two new choices. Refuses as well:
--   'owner_needs_password'           to 'password' while the owner has none.
--   'members_without_password:<n>'   to 'password' while n members have none, unless
--                                    p_allow_lockout.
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
    v_current text;
    v_sign_in text;
    v_guarded boolean;
    v_way text;
    v_activity text;
BEGIN
    IF v_user IS NULL OR NOT app_owner_of(v_user) THEN
        RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';
    END IF;
    -- One setup at a time, and not alongside a change of owners.
    PERFORM pg_advisory_xact_lock(hashtext('tinyserver.owners'));

    SELECT sign_in_methods INTO v_current FROM server_settings;
    v_sign_in := coalesce(p_sign_in_methods, v_current);
    v_activity := coalesce(p_activity_visibility,
                           (SELECT activity_visibility FROM server_settings));
    v_guarded := v_sign_in <> v_current;
    -- With no provider these two let nobody in but passkeys, so that is what is stored. Moving
    -- there from either of them changes nothing for anyone.
    IF NOT p_providers AND p_sign_in_methods IN ('provider', 'any') THEN
        v_sign_in := 'passkey';
        v_guarded := v_current NOT IN ('provider', 'any', 'passkey');
    END IF;
    -- 'any' lets in everyone 'provider' and 'passkey' do. It shuts out only passwords.
    IF v_sign_in = 'any' AND v_current IN ('provider', 'passkey') THEN
        v_guarded := false;
    END IF;

    IF v_guarded THEN
        -- Where either of two ways will do, the refusals are the passkey ones: a client from
        -- before passwords knows their words, and a link is what gets the person in.
        v_way := CASE WHEN v_sign_in IN ('provider', 'password') THEN v_sign_in ELSE 'passkey' END;
        IF NOT app_can_sign_in(v_user, v_sign_in) THEN
            RAISE EXCEPTION 'owner_needs_%', v_way USING ERRCODE = '22023';
        END IF;
        SELECT count(*)::integer INTO v_lacking
        FROM memberships m
        WHERE m.user_id <> v_user AND NOT app_banned(m.user_id)
          AND NOT app_can_sign_in(m.user_id, v_sign_in);
        IF v_lacking > 0 AND NOT p_allow_lockout THEN
            RAISE EXCEPTION 'members_without_%:%', v_way, v_lacking USING ERRCODE = '22023';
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

-- As in 0033, plus whether each has a password.
DROP FUNCTION app_setup_members();
CREATE FUNCTION app_setup_members()
RETURNS TABLE (user_id uuid, display_name text, passkey boolean, provider boolean,
               password boolean)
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
                    WHERE i.user_id = u.id AND i.issuer <> 'tinyserver:passkey'),
           EXISTS (SELECT 1 FROM password_credentials c WHERE c.user_id = u.id)
    FROM memberships m
    JOIN users u ON u.id = m.user_id
    WHERE u.deleted_at IS NULL AND NOT app_banned(m.user_id) AND m.user_id <> app_uid()
    ORDER BY u.display_name, u.id;
END;
$$;

-- As in 0030, plus the password.
CREATE OR REPLACE FUNCTION app_passkey_forget_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    DELETE FROM passkey_credentials WHERE user_id = NEW.id;
    DELETE FROM password_credentials WHERE user_id = NEW.id;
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
        'app_password_find(text)',
        'app_password_username(uuid)',
        'app_password_username_taken(text, uuid)',
        'app_password_set(uuid, text, text, text)',
        'app_setup_state()',
        'app_setup_members()'
    ] LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_function);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO app_runtime', v_function);
    END LOOP;
END;
$$;
