# Usable rollbacks: database integration

Run `sh e2e/scenarios/sb5-usable-rollbacks/run.sh` with `TEST_DATABASE_URL_MIGRATE`
pointing to an owned disposable Postgres 17 service, initialized with
`docker/postgres/init/01-roles.sh`. The owner role needs CREATEDB. Each test that needs a
database creates and drops its own uniquely named database and connects only as the owner.
No server is started, and no existing community database is used.

Tinyserver issue #99, finding SB-5: four written rollbacks could not be used. The previous
image refused to start on the record a script left in `_sqlx_migrations`, and functions
were left reading tables the script had dropped. The driver runs four tests of
`crates/db/tests/rollback.rs` by name:

- `rolling_back_0045_leaves_the_schema_its_migration_found` migrates a scratch database to
  0044 and to 0045, runs `0045_moderator_message_delete.down.sql`, and reads the catalogs
  again. Every relation, column, constraint, index, trigger, function with its definition and
  its grant, policy and sequence must be what 0044 left, and the record of 45 must be gone.
- `rolling_back_0049_to_0051_leaves_the_schema_after_0048` migrates to 0048, 0049, 0050 and
  0051, reading the schema at each step, then runs the three rollbacks in reverse order. After
  each one the schema must be what the migration below it left. Then the migrate of an image
  built through 0048 passes and applies nothing, and refuses a record of 51 put back by hand.
- `rolling_back_0062_leaves_the_schema_after_0061` migrates to 0061 and to 0062, runs
  `0062_passkey_upgrade.down.sql`, and reads the catalogs again. Everything must be what 0061
  left, and the record of 62 gone.
- `every_down_script_is_one_transaction_and_removes_its_own_record` reads every script in
  `crates/db/rollback`: its first statement is `BEGIN;`, its last `COMMIT;`, and the DELETE of
  its own version stands before that. From the first script's version on, every migration in
  `crates/db/migrations` must have a script.

On `main` the first test fails because 0045's script leaves its record, the second after the
rollback of 0051 because `app_post_message` and `app_edit_message` are gone and
`app_message_json` and `app_delete_message` still read `message_previews`, the third because
`main` has no script for 0062 at all (its rollback was five lines in a comment), and the fourth
on the scripts of 0045, 0049, 0050, 0051 and 0052, and on 0062, which has none.

A scenario for tinyserver is a released client that drives the server; this one cannot be
that, and the owners have not ruled yet whether a rollback may be proved by a test against the
real database instead.
