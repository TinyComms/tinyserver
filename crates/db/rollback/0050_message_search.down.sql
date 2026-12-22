-- Undoes migrations/0050_message_search.sql. Run as the owner role, in one transaction, then
-- start the previous image. It drops app_search_messages, the account-deletion trigger and its
-- function, the search_rate_log table and the messages_body_search index, and removes the
-- migration's record, so the previous image's migration check passes. The migration replaced
-- nothing, so nothing is put back, and no function that stays read any of these. Messages are
-- not touched: the index was a second copy of their words, and the rate log held who searched
-- when, never what.

BEGIN;

DROP FUNCTION IF EXISTS app_search_messages(text, uuid, uuid, uuid, integer);
DROP TRIGGER IF EXISTS users_forget_search_rate_log ON users;
DROP FUNCTION IF EXISTS app_search_forget_user();
DROP TABLE IF EXISTS search_rate_log;
DROP INDEX IF EXISTS messages_body_search;

DELETE FROM _sqlx_migrations WHERE version = 50;

COMMIT;
