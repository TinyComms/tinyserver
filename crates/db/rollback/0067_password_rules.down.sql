-- Undoes migrations/0067_password_rules.sql. Run as the owner role, in one transaction, then start
-- the previous image. The owner's password rules are lost, and a new password is 12 characters or
-- more again. Passwords already set keep working.

BEGIN;

DROP FUNCTION app_setup_password_rules(smallint, boolean, boolean, boolean);
DROP FUNCTION app_password_rules();
ALTER TABLE server_settings
    DROP COLUMN password_symbol,
    DROP COLUMN password_number,
    DROP COLUMN password_mixed_case,
    DROP COLUMN password_min_length;

DELETE FROM _sqlx_migrations WHERE version = 67;

COMMIT;
