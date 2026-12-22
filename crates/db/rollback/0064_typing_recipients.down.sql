-- Rollback for 0064_typing_recipients.sql. Restores `app_typing_recipients` to its 0057
-- definition and removes the migration record. Nothing else was changed, so nothing else is
-- undone. Run as the owner role, in one transaction, then start the previous build.

BEGIN;

-- Restore `app_typing_recipients` from 0057_group_reachability.sql.
CREATE OR REPLACE FUNCTION app_typing_recipients(p_conversation uuid)
RETURNS text[]
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_kind text;
    v_channel uuid;
    v_direct uuid;
    v_low uuid;
    v_high uuid;
    v_group uuid;
BEGIN
    SELECT kind, channel_id, direct_id, low_user_id, high_user_id, group_dm_id
    INTO v_kind, v_channel, v_direct, v_low, v_high, v_group
    FROM app_open_conversation(p_conversation, true);
    IF v_kind = 'direct' THEN
        RETURN ARRAY[
            CASE WHEN v_low = app_uid() THEN v_high ELSE v_low END::text
        ];
    ELSIF v_kind = 'group' THEN
        RETURN coalesce((
            SELECT array_agg(gm.user_id::text)
            FROM group_dm_members gm
            JOIN memberships m ON m.user_id = gm.user_id
            WHERE gm.group_dm_id = v_group
              AND gm.user_id <> app_uid()
              AND m.groups_seen_at IS NOT NULL
        ), '{}'::text[]);
    END IF;
    RETURN coalesce((
        SELECT array_agg(m.user_id::text)
        FROM memberships m
        WHERE m.user_id <> app_uid()
          AND app_channel_perms_of(v_channel, m.user_id) & 1 = 1
    ), '{}'::text[]);
END;
$$;

DELETE FROM _sqlx_migrations WHERE version = 64;

COMMIT;
