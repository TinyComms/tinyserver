-- The owner's rules for a new password: how long it is, and what it must hold. They start as the
-- rule the server had built in, 12 characters and nothing else. They are checked when a password
-- is set, so one set before a change keeps working.
--
-- Rollback: rollback/0067_password_rules.down.sql.

ALTER TABLE server_settings
    -- 8 is the least an owner may choose. A password is at most 128 characters whatever they do.
    ADD COLUMN password_min_length smallint NOT NULL DEFAULT 12
        CHECK (password_min_length BETWEEN 8 AND 64),
    ADD COLUMN password_mixed_case boolean NOT NULL DEFAULT false,
    ADD COLUMN password_number boolean NOT NULL DEFAULT false,
    ADD COLUMN password_symbol boolean NOT NULL DEFAULT false;

-- Read by the sign-in pages, which have no caller. The rules are no secret: whoever picks a
-- password is shown them.
CREATE FUNCTION app_password_rules()
RETURNS TABLE (min_length smallint, mixed_case boolean, number boolean, symbol boolean)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT s.password_min_length, s.password_mixed_case, s.password_number, s.password_symbol
    FROM server_settings s;
$$;

-- Owners only. Audited as `setup.password_rules`.
CREATE FUNCTION app_setup_password_rules(
    p_min_length smallint,
    p_mixed_case boolean,
    p_number boolean,
    p_symbol boolean
)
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
    UPDATE server_settings SET
        password_min_length = p_min_length,
        password_mixed_case = p_mixed_case,
        password_number = p_number,
        password_symbol = p_symbol;
    PERFORM app_audit('setup.password_rules', 'server',
                      jsonb_build_object('min_length', p_min_length, 'mixed_case', p_mixed_case,
                                         'number', p_number, 'symbol', p_symbol), NULL, NULL);
END;
$$;

REVOKE EXECUTE ON FUNCTION app_password_rules() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION app_setup_password_rules(smallint, boolean, boolean, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_password_rules() TO app_runtime;
GRANT EXECUTE ON FUNCTION app_setup_password_rules(smallint, boolean, boolean, boolean) TO app_runtime;
