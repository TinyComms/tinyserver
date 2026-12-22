-- The outbox rows of one message or one person are found through an index, and no longer by
-- reading every row (issue #99, SB-4).
--
-- Since 0001 the outbox has had its primary key and nothing else. Three places look in it for the
-- rows of one thing:
--
--   * `app_scrub_outbox` (0022), which `messages_scrub_outbox` (0014) runs once for every message
--     row whose body or `deleted_at` changes: the `message.created` and `message.edited` rows of
--     that message, and on a delete the `channel.created` and `channel.updated` rows whose last
--     message it is.
--   * `app_delete_account` (0056): the `member.*` rows of the person.
--   * `app_group_scrub_deleted_outbox` (0056), which `users_scrub_group_outbox` runs when the
--     account deletion tombstones the person: the `group.created` and `group.member_added` rows
--     that name them.
--
-- Each of those read every row the outbox still holds, which is the last 24 hours of events: for
-- every post a row holding the whole message, with a body of up to 4000 characters. The jsonb
-- path was pulled out of each row of the message topics. An account deletion empties every
-- message the person wrote in one statement, so it did two such reads per message, and then three
-- more. For a person with an E2EE device those came after the function's `app_emit`, so they ran
-- under the outbox lock that every post in the community waits for.
--
-- One B-tree per lookup. The three jsonb ones are partial on the path itself: `=` is a strict
-- operator, so Postgres proves `IS NOT NULL` from the statement's own `=` on the same expression,
-- and no statement changes. They hold only the rows that carry the path. `outbox_topic` serves the
-- two group statements, which each name one topic.
--
-- Nothing else changes: no function, trigger, topic or payload. Every statement returns the rows
-- it did; the previous image runs again on this schema once the rollback has removed the
-- row of this migration.
--
-- Building the indexes reads the outbox several times: each of the four is its own statement,
-- which scans the rows and sorts them; the first takes a SHARE lock that lasts until the
-- migration commits. For that window every insert from a server still running waits, as no
-- lock timeout is set. The outbox is at most a day of events, and a migration runs before the
-- server is replaced.
-- It cannot be CONCURRENTLY: sqlx runs a migration in one transaction.
--
-- Rollback: crates/db/rollback/0063_outbox_lookups.down.sql.

CREATE INDEX outbox_message ON outbox ((payload #>> '{message,id}'))
    WHERE payload #>> '{message,id}' IS NOT NULL;

CREATE INDEX outbox_channel_last_message ON outbox ((payload #>> '{channel,last_message,id}'))
    WHERE payload #>> '{channel,last_message,id}' IS NOT NULL;

CREATE INDEX outbox_member ON outbox ((payload #>> '{member,user_id}'))
    WHERE payload #>> '{member,user_id}' IS NOT NULL;

CREATE INDEX outbox_topic ON outbox (topic);
