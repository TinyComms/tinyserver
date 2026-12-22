-- Undoes migrations/0062_passkey_upgrade.sql. Run as the owner role, in one transaction, then
-- start the previous image. Drops the read of a pending upgrade ceremony and the upgrade
-- ceremonies themselves, which the previous image knows no kind for, and puts back the check of
-- the five kinds it knows. Nothing else was changed by the migration.

BEGIN;

DROP FUNCTION IF EXISTS app_passkey_upgrade_peek(bytea);
DELETE FROM passkey_ceremonies WHERE kind = 'upgrade';
ALTER TABLE passkey_ceremonies DROP CONSTRAINT passkey_ceremonies_kind_check;
ALTER TABLE passkey_ceremonies ADD CONSTRAINT passkey_ceremonies_kind_check
    CHECK (kind IN ('signup', 'login', 'recover', 'claim', 'continue'));

DELETE FROM _sqlx_migrations WHERE version = 62;

COMMIT;
