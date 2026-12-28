//! A written rollback leaves the schema as its migration found it and removes its own record,
//! so the previous image starts (tinyserver issue #99, finding SB-5).
//!
//! Each test makes a scratch database as `app_owner`, migrates it step by step as the binary of
//! each version does, and runs a rollback script as an operator does: the whole file, as the
//! owner. That needs `TEST_DATABASE_URL_MIGRATE`, an `app_owner` URL with CREATEDB on a Postgres
//! set up by `docker/postgres/init/01-roles.sh`. When it is unset those tests return early and
//! pass.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection, PgPool};

/// The application's schemas as the system catalogs describe them: one line for every relation,
/// column, constraint, index, trigger, function (with who may run it), policy and sequence
/// outside the system's own schemas.
type Schema = BTreeMap<String, String>;

/// Reads them. Nothing here is `ORDER`ed: every object's line is kept under its own name.
const CATALOG: &str = r#"
WITH app_schemas AS (
    SELECT oid
    FROM pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema')
      AND nspname NOT LIKE 'pg_toast%'
      AND nspname NOT LIKE 'pg_temp%'
)
SELECT 'relation ' || n.nspname::text || '.' || c.relname::text,
       c.relkind::text
           || ' ' || c.relpersistence::text
           || ' rls=' || c.relrowsecurity::text
           || ' force=' || c.relforcerowsecurity::text
           || ' ' || coalesce(c.relacl::text, '-')
           || CASE WHEN c.relkind IN ('v', 'm') THEN chr(10) || pg_get_viewdef(c.oid) ELSE '' END
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.oid IN (SELECT oid FROM app_schemas)
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'c', 'S')
UNION ALL
SELECT 'column ' || n.nspname::text || '.' || c.relname::text || '.' || a.attname::text,
       format_type(a.atttypid, a.atttypmod)
           || CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END
           || coalesce(' DEFAULT ' || pg_get_expr(d.adbin, d.adrelid), '')
           || CASE WHEN a.attidentity::text <> '' THEN ' ' || a.attidentity::text ELSE '' END
           || CASE WHEN a.attgenerated::text <> '' THEN ' ' || a.attgenerated::text ELSE '' END
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
WHERE n.oid IN (SELECT oid FROM app_schemas)
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'c')
  AND a.attnum > 0
  AND NOT a.attisdropped
UNION ALL
SELECT 'constraint ' || n.nspname::text || '.' || coalesce(t.relname::text, y.typname::text)
          || '.' || k.conname::text,
       k.contype::text || ' ' || pg_get_constraintdef(k.oid)
           || CASE WHEN k.convalidated THEN '' ELSE ' NOT VALID' END
FROM pg_constraint k
JOIN pg_namespace n ON n.oid = k.connamespace
LEFT JOIN pg_class t ON t.oid = k.conrelid
LEFT JOIN pg_type y ON y.oid = k.contypid
WHERE n.oid IN (SELECT oid FROM app_schemas)
UNION ALL
SELECT 'index ' || schemaname::text || '.' || indexname::text, indexdef
FROM pg_indexes
WHERE schemaname IN (SELECT nspname FROM pg_namespace WHERE oid IN (SELECT oid FROM app_schemas))
UNION ALL
SELECT 'trigger ' || n.nspname::text || '.' || c.relname::text || '.' || t.tgname::text,
       t.tgenabled::text || ' ' || pg_get_triggerdef(t.oid)
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.oid IN (SELECT oid FROM app_schemas)
  AND NOT t.tgisinternal
UNION ALL
SELECT 'function ' || n.nspname::text || '.' || p.proname::text || '('
          || pg_get_function_identity_arguments(p.oid) || ')',
       coalesce(pg_get_functiondef(p.oid), p.prosrc) || chr(10)
           || coalesce(p.proacl::text, '-')
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.oid IN (SELECT oid FROM app_schemas)
UNION ALL
SELECT 'policy ' || schemaname::text || '.' || tablename::text || '.' || policyname::text,
       permissive || ' ' || cmd || ' to ' || array_to_string(roles, ',')
           || ' using ' || coalesce(qual, '-') || ' check ' || coalesce(with_check, '-')
FROM pg_policies
WHERE schemaname IN (SELECT nspname FROM pg_namespace WHERE oid IN (SELECT oid FROM app_schemas))
UNION ALL
SELECT 'sequence ' || schemaname::text || '.' || sequencename::text,
       data_type::text || ' ' || start_value::text || '..' || max_value::text
           || ' by ' || increment_by::text || ' cache ' || cache_size::text
           || CASE WHEN cycle THEN ' cycle' ELSE '' END
FROM pg_sequences
WHERE schemaname IN (SELECT nspname FROM pg_namespace WHERE oid IN (SELECT oid FROM app_schemas))
"#;

fn crate_dir(part: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(part)
}

/// The migrate of the binary built with every migration through `version`: it applies what it
/// carries and is not applied yet, and refuses a record of a version it does not carry. It is
/// `sqlx::migrate!` read from the folder instead of embedded, cut after that version.
async fn image_through(version: i64) -> Migrator {
    let mut binary = Migrator::new(crate_dir("migrations"))
        .await
        .expect("read crates/db/migrations");
    binary
        .migrations
        .to_mut()
        .retain(|migration| migration.version <= version);
    binary
}

/// Migrates the database as that binary does on start.
async fn migrated_to(db: &PgPool, version: i64) {
    image_through(version)
        .await
        .run(db)
        .await
        .unwrap_or_else(|error| panic!("the migrate of version {version}: {error}"));
}

/// The result of that migrate, for a test that wants the refusal.
async fn migrate_of(db: &PgPool, version: i64) -> Result<(), MigrateError> {
    image_through(version).await.run(db).await
}

/// The version in a rollback script's name: 49 for `0049_message_mentions.down.sql`.
fn version_of(path: &Path) -> Option<i64> {
    let name = path.file_name()?.to_str()?;
    let (number, _) = name.strip_suffix(".down.sql")?.split_once('_')?;
    number.parse().ok()
}

/// The version in a migration's name: 62 for `0062_passkey_upgrade.sql`.
fn migration_version(path: &Path) -> Option<i64> {
    let name = path.file_name()?.to_str()?.strip_suffix(".sql")?;
    name.split_once('_')?.0.parse().ok()
}

/// Every rollback script, by the version in its name.
fn rollback_scripts() -> Vec<(i64, PathBuf)> {
    let mut scripts: Vec<(i64, PathBuf)> = std::fs::read_dir(crate_dir("rollback"))
        .expect("read crates/db/rollback")
        .map(|entry| entry.expect("an entry of crates/db/rollback").path())
        .filter_map(|path| {
            let version = version_of(&path)?;
            Some((version, path))
        })
        .collect();
    scripts.sort_by_key(|(version, _)| *version);
    scripts
}

/// Runs the written rollback of `version` as an operator does: the whole file, as the owner.
async fn rolled_back(db: &PgPool, version: i64) {
    let (_, script) = rollback_scripts()
        .into_iter()
        .find(|(recorded, _)| *recorded == version)
        .unwrap_or_else(|| panic!("no rollback script for {version}"));
    let sql = std::fs::read_to_string(&script)
        .unwrap_or_else(|error| panic!("read {}: {error}", script.display()));
    sqlx::raw_sql(&sql)
        .execute(db)
        .await
        .unwrap_or_else(|error| panic!("the rollback of {version}: {error}"));
}

/// One line, with every run of whitespace as one space: the same text with other line endings or
/// indentation reads the same.
fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the database holds now.
async fn schema(db: &PgPool) -> Schema {
    let objects: Vec<(String, String)> = sqlx::query_as(CATALOG)
        .fetch_all(db)
        .await
        .expect("read the application's schemas");
    let mut schema = Schema::new();
    for (object, definition) in objects {
        if let Some(first) = schema.insert(object.clone(), squeezed(&definition)) {
            panic!("{object} is read twice: {first}");
        }
    }
    schema
}

/// Fails unless the reading holds `key`; when it does not, it says what else of that kind and
/// name it holds.
fn assert_seen(held: &Schema, key: &str) {
    if held.contains_key(key) {
        return;
    }
    let (kind, name) = key.split_once(' ').map_or((key, ""), |(kind, rest)| {
        (kind, rest.split('(').next().unwrap_or(rest))
    });
    let near: Vec<&str> = held
        .keys()
        .filter(|object| object.starts_with(kind) && object.contains(name))
        .map(String::as_str)
        .collect();
    panic!(
        "the reading holds no {key}; of that kind and name it holds {near:?}, and {} objects in all",
        held.len()
    );
}

/// Fails unless the database is as `found` was: the rollback leaves the objects the migration
/// found, each with the definition it had, and nothing the migration made.
async fn assert_same_schema(found: &Schema, db: &PgPool, version: i64) {
    let after = schema(db).await;
    let mut differences = Vec::new();
    for (object, definition) in found {
        match after.get(object) {
            None => differences.push(format!("{object}: gone after the rollback")),
            Some(rolled_back) if rolled_back != definition => differences.push(format!(
                "{object}:\n  as the migration found it: {definition}\n  after the rollback: {rolled_back}"
            )),
            _ => {}
        }
    }
    for object in after.keys() {
        if !found.contains_key(object) {
            differences.push(format!("{object}: left behind by the rollback"));
        }
    }
    assert!(
        differences.is_empty(),
        "the rollback of {version} does not leave the schema its migration found:\n{}",
        differences.join("\n")
    );
}

/// Fails unless the rollback removed its own record from `_sqlx_migrations`.
async fn assert_record_removed(db: &PgPool, version: i64) {
    let records: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE version = $1")
            .bind(version)
            .fetch_one(db)
            .await
            .expect("read _sqlx_migrations");
    assert_eq!(
        records, 0,
        "the rollback of {version} left its record in _sqlx_migrations"
    );
}

/// A scratch database the owner migrated.
struct Scratch {
    db: PgPool,
}

/// Makes a scratch database as `app_owner` and runs `test` on it. The database is dropped
/// afterwards, even when the test panics. Without `TEST_DATABASE_URL_MIGRATE` the test returns
/// early and passes.
async fn with_scratch_database<F, Fut>(test: F)
where
    F: FnOnce(Scratch) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let Ok(url) = std::env::var("TEST_DATABASE_URL_MIGRATE") else {
        eprintln!("skipped: TEST_DATABASE_URL_MIGRATE is not set");
        return;
    };
    let owner = PgConnectOptions::from_str(&url).expect("TEST_DATABASE_URL_MIGRATE parses");
    let mut admin = PgConnection::connect_with(&owner)
        .await
        .expect("connect as app_owner");
    let name: String = sqlx::query_scalar(
        "SELECT 'tinyserver_rollback_' || replace(gen_random_uuid()::text, '-', '')",
    )
    .fetch_one(&mut admin)
    .await
    .expect("a database name");
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .expect("create the scratch database");
    let db = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(owner.clone().database(&name))
        .await
        .expect("the owner's pool on the scratch database");

    let outcome = tokio::spawn(test(Scratch { db: db.clone() })).await;

    db.close().await;
    // A closed pool can leave idle backends behind, and DROP DATABASE waits on them.
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = $1 AND usename = current_user AND pid <> pg_backend_pid()",
    )
    .bind(&name)
    .execute(&mut admin)
    .await;
    for attempt in 1..=10 {
        match admin
            .execute(format!("DROP DATABASE IF EXISTS {name}").as_str())
            .await
        {
            Ok(_) => break,
            Err(_) if attempt < 10 => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(error) => panic!("drop {name}: {error}"),
        }
    }
    let _ = admin.close().await;
    if let Err(error) = outcome {
        std::panic::resume_unwind(error.into_panic());
    }
}

#[tokio::test]
async fn rolling_back_0045_leaves_the_schema_its_migration_found() {
    with_scratch_database(|scratch| async move {
        // What the migration found: the database as the 0044 binary left it.
        migrated_to(&scratch.db, 44).await;
        let found = schema(&scratch.db).await;
        assert!(
            !found.contains_key("column public.messages.deleted_by"),
            "the reading does not see the column 0045 adds"
        );
        migrated_to(&scratch.db, 45).await;
        assert_seen(
            &schema(&scratch.db).await,
            "column public.messages.deleted_by",
        );

        rolled_back(&scratch.db, 45).await;

        assert_same_schema(&found, &scratch.db, 45).await;
        assert_record_removed(&scratch.db, 45).await;
        // The 0044 image starts: its migrate finds no record it does not carry, nothing to apply.
        migrated_to(&scratch.db, 44).await;
    })
    .await;
}

#[tokio::test]
async fn rolling_back_0049_to_0051_leaves_the_schema_after_0048() {
    with_scratch_database(|scratch| async move {
        // What each of the three migrations found: the database as the binary before it left it.
        let mut found = BTreeMap::new();
        for version in [48, 49, 50, 51] {
            migrated_to(&scratch.db, version).await;
            found.insert(version, schema(&scratch.db).await);
        }
        // The reading sees what they changed, so it is not blind to what a rollback must undo.
        // A function's key names its arguments as the reading does: with their names.
        let post = "function public.app_post_message(p_conversation uuid, p_body text, p_reply uuid, p_client text, p_attachments uuid[])";
        assert_seen(&found[&48], post);
        assert!(!found[&49].contains_key(post));
        assert_seen(&found[&49], "relation public.message_mentions");
        assert_seen(
            &found[&49],
            "function public.app_unread_mentions(p_kind text, p_conversation uuid)",
        );
        assert_seen(&found[&50], "index public.messages_body_search");
        assert_seen(&found[&51], "column public.attachments.is_preview");

        // In reverse order, as an operator runs them.
        for version in [51, 50, 49] {
            rolled_back(&scratch.db, version).await;
            let before = version - 1;
            assert_same_schema(&found[&before], &scratch.db, version).await;
            assert_record_removed(&scratch.db, version).await;
        }

        // The 0048 image starts: its migrate finds no record it does not carry, nothing to apply.
        migrated_to(&scratch.db, 48).await;

        // The record is what stops an image. One left behind, as these scripts left it, and the
        // same migrate refuses the database.
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
             VALUES (51, 'left behind', true, decode('00', 'hex'), 0)",
        )
        .execute(&scratch.db)
        .await
        .expect("leave a record behind");
        let refused = migrate_of(&scratch.db, 48).await;
        assert!(
            matches!(refused, Err(MigrateError::VersionMissing(51))),
            "the 0048 image's migrate did not refuse a record left behind: {refused:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn rolling_back_0062_leaves_the_schema_after_0061() {
    with_scratch_database(|scratch| async move {
        migrated_to(&scratch.db, 61).await;
        let found = schema(&scratch.db).await;
        let check = "constraint public.passkey_ceremonies.passkey_ceremonies_kind_check";
        let peek = "function public.app_passkey_upgrade_peek(p_id_hash bytea)";
        assert_seen(&found, check);
        assert!(!found.contains_key(peek));
        migrated_to(&scratch.db, 62).await;
        assert_seen(&schema(&scratch.db).await, peek);
        rolled_back(&scratch.db, 62).await;
        assert_same_schema(&found, &scratch.db, 62).await;
        assert_record_removed(&scratch.db, 62).await;
        // The 0061 image starts: its migrate finds no record it does not carry, nothing to apply.
        migrated_to(&scratch.db, 61).await;
    })
    .await;
}

#[tokio::test]
async fn rolling_back_0066_leaves_the_schema_after_0065_and_a_choice_the_old_image_knows() {
    with_scratch_database(|scratch| async move {
        migrated_to(&scratch.db, 65).await;
        let found = schema(&scratch.db).await;
        let table = "relation public.password_credentials";
        assert!(!found.contains_key(table));
        migrated_to(&scratch.db, 66).await;
        assert_seen(&schema(&scratch.db).await, table);
        sqlx::query("UPDATE server_settings SET sign_in_methods = 'passkey_or_password'")
            .execute(&scratch.db)
            .await
            .expect("choose passwords");
        rolled_back(&scratch.db, 66).await;
        assert_same_schema(&found, &scratch.db, 66).await;
        assert_record_removed(&scratch.db, 66).await;
        let chosen: String = sqlx::query_scalar("SELECT sign_in_methods FROM server_settings")
            .fetch_one(&scratch.db)
            .await
            .expect("the choice");
        assert_eq!(chosen, "passkey");
        migrated_to(&scratch.db, 65).await;
    })
    .await;
}

#[tokio::test]
async fn rolling_back_0067_leaves_the_schema_after_0066() {
    with_scratch_database(|scratch| async move {
        migrated_to(&scratch.db, 66).await;
        let found = schema(&scratch.db).await;
        let rules = "function public.app_password_rules()";
        assert!(!found.contains_key(rules));
        migrated_to(&scratch.db, 67).await;
        assert_seen(&schema(&scratch.db).await, rules);
        rolled_back(&scratch.db, 67).await;
        assert_same_schema(&found, &scratch.db, 67).await;
        assert_record_removed(&scratch.db, 67).await;
        migrated_to(&scratch.db, 66).await;
    })
    .await;
}

#[test]
fn every_down_script_is_one_transaction_and_removes_its_own_record() {
    let scripts = rollback_scripts();
    assert!(!scripts.is_empty(), "crates/db/rollback holds no script");
    let mut broken = Vec::new();
    for (version, path) in &scripts {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        // The statements, without blank lines and comments.
        let text = text.replace("\r\n", "\n");
        let mut statements = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("--"));
        let first = statements.next();
        let last = statements.next_back();
        let before_last = statements.next_back();
        let record = format!("DELETE FROM _sqlx_migrations WHERE version = {version};");
        if (first, before_last, last) != (Some("BEGIN;"), Some(record.as_str()), Some("COMMIT;")) {
            broken.push(format!(
                "{}: opens with {first:?}, closes with {last:?}, before that {before_last:?}",
                path.display()
            ));
        }
    }
    assert!(
        broken.is_empty(),
        "a rollback script is one transaction that ends by removing its own record:\n{}",
        broken.join("\n")
    );

    // From the first script's version on, every migration has a script. A rollback that is only
    // a comment in the migration file is none: it has no transaction and leaves the record the
    // previous image refuses to start on.
    let mut migrations: Vec<i64> = std::fs::read_dir(crate_dir("migrations"))
        .expect("read crates/db/migrations")
        .map(|entry| entry.expect("an entry of crates/db/migrations").path())
        .filter_map(|path| migration_version(&path))
        .collect();
    migrations.sort_unstable();
    let first = scripts[0].0;
    let without_script: Vec<i64> = migrations
        .into_iter()
        .filter(|version| *version >= first && !scripts.iter().any(|(script, _)| script == version))
        .collect();
    assert!(
        without_script.is_empty(),
        "migrations with no script in crates/db/rollback: {without_script:?}"
    );
}
