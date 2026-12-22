-- Rollback for 0064_outbox_lookups.sql.
-- Drops the four indexes and removes migration 64 from `_sqlx_migrations`. No function or trigger
-- changed in 0064, so the previous image runs as it did: the lookups read the whole outbox again.
-- Run as the owner role, in one transaction, then start the previous build.

BEGIN;

DROP INDEX IF EXISTS outbox_topic;
DROP INDEX IF EXISTS outbox_member;
DROP INDEX IF EXISTS outbox_channel_last_message;
DROP INDEX IF EXISTS outbox_message;

DELETE FROM _sqlx_migrations WHERE version = 64;

COMMIT;
