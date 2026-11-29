-- Rollback for 0061_device_transfer.sql.
-- Removes session handoff grants, the rendezvous relay, and the owner's switch. Nothing else is
-- touched. Blob files under {upload_dir}/transfer/ are ephemeral; delete that directory by hand.

BEGIN;

DROP TRIGGER IF EXISTS users_forget_transfer ON users;
DROP FUNCTION IF EXISTS app_transfer_forget_user();
DROP FUNCTION IF EXISTS app_transfer_revoke_user(uuid);
DROP FUNCTION IF EXISTS app_transfer_sweep();
DROP FUNCTION IF EXISTS app_transfer_rendezvous_blob_names();
DROP FUNCTION IF EXISTS app_transfer_rendezvous_blob_get(bytea);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_blob_done(bytea, text);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_blob_abort(bytea, text);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_blob_begin(bytea, text, bigint);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_delete_id(bytea);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_delete_token(bytea);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_messages(bytea, integer);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_post(bytea, text, bytea);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_create(bytea, bytea);
DROP FUNCTION IF EXISTS app_transfer_rendezvous_open(bytea);
DROP FUNCTION IF EXISTS app_setup_device_handoff(boolean);
DROP FUNCTION IF EXISTS app_device_handoff_redeem(bytea);
DROP FUNCTION IF EXISTS app_device_handoff_create(bytea, bytea, bytea, text);
DROP FUNCTION IF EXISTS app_device_handoff_enabled();

DROP TABLE IF EXISTS transfer_rendezvous_messages;
DROP TABLE IF EXISTS transfer_rendezvous;
DROP TABLE IF EXISTS device_handoffs;

ALTER TABLE server_settings DROP COLUMN IF EXISTS device_handoff;

DELETE FROM _sqlx_migrations WHERE version = 61;

COMMIT;
