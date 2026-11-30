-- Seamless OIDC-to-passkey upgrade during sign-in. When a community accepts passkeys alongside
-- an identity provider (`sign_in_methods = 'any'`), a member who signs in through the provider
-- without a passkey is shown a one-tap passkey setup screen right inside the sign-in flow before
-- returning to tinyclient.
--
-- The `upgrade` ceremony holds the pending client redirect/PKCE data for up to 15 minutes so the
-- member can create their passkey (retrying if cancelled) and save recovery codes, or skip for
-- now, and then return straight to tinyclient with a fresh one-time code.
--
-- Rollback:
--   DROP FUNCTION IF EXISTS app_passkey_upgrade_peek(bytea);
--   DELETE FROM passkey_ceremonies WHERE kind = 'upgrade';
--   ALTER TABLE passkey_ceremonies DROP CONSTRAINT passkey_ceremonies_kind_check;
--   ALTER TABLE passkey_ceremonies ADD CONSTRAINT passkey_ceremonies_kind_check
--     CHECK (kind IN ('signup', 'login', 'recover', 'claim', 'continue'));

DO $$
DECLARE
    v_constraint text;
BEGIN
    SELECT conname INTO v_constraint
    FROM pg_constraint
    WHERE conrelid = 'passkey_ceremonies'::regclass
      AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%kind%';
    IF v_constraint IS NOT NULL THEN
        EXECUTE format('ALTER TABLE passkey_ceremonies DROP CONSTRAINT %I', v_constraint);
    END IF;
END;
$$;

ALTER TABLE passkey_ceremonies
    ADD CONSTRAINT passkey_ceremonies_kind_check
    CHECK (kind IN ('signup', 'login', 'recover', 'claim', 'continue', 'upgrade'));

-- Reads a live OIDC-to-passkey upgrade ceremony without spending it, so the member can retry if
-- they cancel the browser's passkey prompt, and still finish or skip afterwards.
CREATE FUNCTION app_passkey_upgrade_peek(p_id_hash bytea)
RETURNS TABLE (user_id uuid, display_name text, state jsonb)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT c.user_id, u.display_name, c.state
    FROM passkey_ceremonies c
    JOIN users u ON u.id = c.user_id AND u.deleted_at IS NULL
    WHERE c.id_hash = p_id_hash
      AND c.kind = 'upgrade'
      AND c.expires_at > now()
      AND NOT app_banned(c.user_id);
$$;

REVOKE EXECUTE ON FUNCTION app_passkey_upgrade_peek(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_passkey_upgrade_peek(bytea) TO app_runtime;
