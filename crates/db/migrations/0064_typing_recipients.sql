-- A typing frame in a channel everyone can view costs no permission lookup per member (issue
-- #99, SF-6).
--
-- `app_typing_recipients` evaluated `app_channel_perms_of` for every membership row of the
-- community on each frame, four lookups a member, even in a channel everyone can view. It now
-- asks `app_channel_viewers` (0013_private_channel_events.sql) first. When every member can view
-- the channel (the @everyone role holds view_channel and no override on the channel touches
-- it), the audience is every member but the sender and no permission is worked out per
-- member. Only a channel that can be restricted still evaluates a permission per member when a
-- frame arrives; the live socket's `typing` rate (docs/calls.md) bounds how often that can be
-- asked. The sender's own membership, view and speak are checked as before.
--
-- The recipients are the same set as before in every case: every other member in a channel
-- everyone can view, the members who can view a restricted one, the other person in a direct,
-- and the reachable members of a group. Only the body of this one function changes: no table,
-- no column, no data, and nothing a client sees.
--
-- The number: 0063 is left to the pull requests that carry one (#104, and the outbox indexes), so
-- this one takes 0064. It is checked again before this merges.
--
-- Rollback: crates/db/rollback/0064_typing_recipients.down.sql.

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
    v_viewers uuid[];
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
    -- NULL when every member can view the channel; else the members who can, and the nil
    -- uuid when nobody can (0013).
    v_viewers := app_channel_viewers(v_channel);
    IF v_viewers IS NULL THEN
        RETURN coalesce((
            SELECT array_agg(m.user_id::text)
            FROM memberships m
            WHERE m.user_id <> app_uid()
        ), '{}'::text[]);
    END IF;
    RETURN coalesce((
        SELECT array_agg(v.user_id::text)
        FROM unnest(v_viewers) AS v(user_id)
        WHERE v.user_id <> app_uid()
          AND v.user_id <> '00000000-0000-0000-0000-000000000000'::uuid
    ), '{}'::text[]);
END;
$$;
