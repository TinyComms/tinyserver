-- Undoes migrations/0052_call_user_limit.sql. Run as the owner role, in one transaction, then
-- start the previous build. A room whose cap is above 99 goes back to 99, the highest the check
-- put back allows, and rooms.user_limit's check goes back to 0005_server.sql's
-- CHECK (user_limit BETWEEN 0 AND 99). It removes the migration's record, so the previous
-- build's migration check passes.

BEGIN;

UPDATE rooms SET user_limit = 99 WHERE user_limit > 99;
ALTER TABLE rooms DROP CONSTRAINT IF EXISTS rooms_user_limit_check;
ALTER TABLE rooms ADD CONSTRAINT rooms_user_limit_check CHECK (user_limit BETWEEN 0 AND 99);

DELETE FROM _sqlx_migrations WHERE version = 52;

COMMIT;
