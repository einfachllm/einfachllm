//! The Postgres half of the schema, actually executed.
//!
//! `core/schema/baseline_postgres.sql` and every `postgres` arm in
//! `MIGRATIONS` are production-only code paths: the unit tests all run on an
//! in-memory SQLite, and the golden test runs the binary on a SQLite file.
//! A typo in a `postgres` arm therefore passes `cargo test`, clippy, fmt and
//! the golden suite, and first fails in the migrate initContainer of a
//! rollout — a CrashLoopBackOff of every replica at once.
//!
//! These run the real migrator against a real Postgres and compare the
//! schema it produces with the one SQLite produces from the same ledger, so
//! a column added to one dialect and not the other is caught here.
//!
//! Ignored by default and gated on `POSTGRES_URL`, like the Redis tests are
//! on `REDIS_URL`.

use einfachllm_core::auth::Db;
use einfachllm_core::schema::{self, Outcome};

#[path = "../../dataplane/tests/support/pg_url.rs"]
mod pg_url;

fn url() -> String {
    std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set for the Postgres schema tests")
}

/// A schema of this run's own, dropped at the end: the migrator writes into
/// `public`, so two runs against one server would meet each other.
async fn fresh() -> (sqlx::PgPool, String) {
    let name = format!(
        "schema_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
    let admin = sqlx::PgPool::connect(&url()).await.expect("connect");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .expect("create database");
    admin.close().await;
    let pool = sqlx::PgPool::connect(&pg_url::with_database(&url(), &name))
        .await
        .expect("connect to the fresh database");
    (pool, name)
}

async fn drop_database(name: &str) {
    let admin = sqlx::PgPool::connect(&url()).await.expect("connect");
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await;
    admin.close().await;
}

/// `(table, column)` for the whole schema, sorted — the shape both dialects
/// must agree on. Types are deliberately not compared: `DATETIME` against
/// `timestamp with time zone` is the baselines' own convention, not drift.
async fn postgres_columns(pool: &sqlx::PgPool) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT table_name, column_name FROM information_schema.columns \
         WHERE table_schema = 'public' ORDER BY table_name, column_name",
    )
    .fetch_all(pool)
    .await
    .expect("columns")
}

async fn sqlite_columns(pool: &sqlx::SqlitePool) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT m.name, i.name FROM sqlite_master m \
         JOIN pragma_table_info(m.name) i \
         WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' \
         ORDER BY m.name, i.name",
    )
    .fetch_all(pool)
    .await
    .expect("columns")
}

async fn migrated_sqlite() -> sqlx::SqlitePool {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:")
        .await
        .expect("sqlite");
    schema::migrate(&Db::Sqlite(pool.clone()))
        .await
        .expect("sqlite migrate");
    pool
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn an_empty_postgres_database_is_created_and_then_up_to_date() {
    let (pool, name) = fresh().await;
    let db = Db::Postgres(pool.clone());

    let created = schema::migrate(&db).await.expect("migrate");
    assert!(
        matches!(created, Outcome::Created),
        "first migrate: {created:?}"
    );
    let again = schema::migrate(&db).await.expect("migrate again");
    assert!(
        matches!(again, Outcome::UpToDate),
        "second migrate: {again:?}"
    );

    // `UpToDate` above already proves the stamp is the ledger's last
    // revision: the migrator refuses a revision it does not know and would
    // have returned `Applied` for anything earlier.
    let stamps: Vec<String> = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_all(&pool)
        .await
        .expect("stamp");
    assert_eq!(stamps.len(), 1, "exactly one stamp: {stamps:?}");
    assert!(!stamps[0].is_empty());

    pool.close().await;
    drop_database(&name).await;
}

/// The whole point: every `postgres` arm runs, and what it produces is the
/// same shape the `sqlite` arm produces.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn both_dialects_produce_the_same_tables_and_columns() {
    let (pool, name) = fresh().await;
    schema::migrate(&Db::Postgres(pool.clone()))
        .await
        .expect("migrate");
    let mut theirs = postgres_columns(&pool).await;
    pool.close().await;
    drop_database(&name).await;

    let sqlite = migrated_sqlite().await;
    let mut ours = sqlite_columns(&sqlite).await;
    sqlite.close().await;

    theirs.sort();
    ours.sort();
    let missing_in_postgres: Vec<_> = ours.iter().filter(|c| !theirs.contains(c)).collect();
    let missing_in_sqlite: Vec<_> = theirs.iter().filter(|c| !ours.contains(c)).collect();
    assert!(
        missing_in_postgres.is_empty() && missing_in_sqlite.is_empty(),
        "dialect drift — only in SQLite: {missing_in_postgres:?}; \
         only in Postgres: {missing_in_sqlite:?}"
    );
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn config_bootstrap_and_writers_are_serialized_across_connections() {
    use einfachllm_core::{config::store, dbx};
    let (pool, name) = fresh().await;
    let db = Db::Postgres(pool.clone());
    schema::migrate(&db).await.unwrap();
    let files = serde_json::json!({"runtime": {"currency": "EUR"}, "routing": {
        "providers": [{"id":"p","type":"local","region":"local","base_url":"http://localhost:1"}],
        "models": [{"name":"m","provider":"p","upstream_model":"m"}], "aliases": []}});
    let mut a = dbx::begin(&db).await.unwrap();
    assert!(store::initialize(&mut a, &files).await.unwrap());
    let peer = Db::Postgres(pool.clone());
    let theirs = files.clone();
    let concurrent = tokio::spawn(async move {
        let mut b = dbx::begin(&peer).await.unwrap();
        let won = store::initialize(&mut b, &theirs).await.unwrap();
        b.commit().await.unwrap();
        won
    });
    a.commit().await.unwrap();
    assert!(!concurrent.await.unwrap());
    let stored = store::read(&db).await.unwrap().unwrap();
    let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
        .await
        .unwrap();
    listener
        .listen(einfachllm_core::events::CHANNEL)
        .await
        .unwrap();
    store::publish(&db, &stored, &files).await.unwrap();
    let notification = tokio::time::timeout(std::time::Duration::from_secs(3), listener.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(notification.payload().contains("config.reload"));
    assert!(matches!(
        store::save_draft(&db, stored.revision, &files).await,
        Err(store::Error::Conflict)
    ));
    assert_eq!(store::active_version(&db).await.unwrap(), 2);
    assert_eq!(store::read(&db).await.unwrap().unwrap().active, files);
    let provider: String =
        sqlx::query_scalar("SELECT provider_id FROM models WHERE version = 2 AND name = 'm'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(provider, "p");
    assert!(
        sqlx::query("DELETE FROM providers WHERE version = 2 AND id = 'p'")
            .execute(&pool)
            .await
            .is_err()
    );
    let current = store::read(&db).await.unwrap().unwrap();
    let mut a = files.clone();
    a["runtime"]["currency"] = serde_json::json!("USD");
    let mut b = files.clone();
    b["runtime"]["currency"] = serde_json::json!("GBP");
    let (a_result, b_result) = tokio::join!(
        store::save_draft(&db, current.revision, &a),
        store::save_draft(&db, current.revision, &b)
    );
    assert_ne!(
        a_result.is_ok(),
        b_result.is_ok(),
        "only one simultaneous writer can win"
    );
    let saved = store::read(&db).await.unwrap().unwrap();
    assert_eq!(saved.active, files);
    assert!(saved.draft == a || saved.draft == b);

    drop(listener);
    pool.close().await;
    drop_database(&name).await;
}

/// An invite cannot outlive or predate its user on Postgres either: the
/// reference closes the race between minting an invite and deleting its user.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn an_invite_belongs_to_its_user_row() {
    let (pool, name) = fresh().await;
    schema::migrate(&Db::Postgres(pool.clone()))
        .await
        .expect("migrate");
    let invite = "INSERT INTO user_invites (user_id, token_hash, created_by, created_at, \
                  expires_at) VALUES ($1, $2, 'master', now(), now() + interval '1 day')";
    let orphan = sqlx::query(invite)
        .bind("ghost")
        .bind("h0")
        .execute(&pool)
        .await;
    assert!(orphan.is_err(), "an invite for a missing user is refused");
    sqlx::raw_sql(
        "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', false, 0); \
         INSERT INTO users (id, org_id, type, role) VALUES ('alice', 'o', 'human', 'member')",
    )
    .execute(&pool)
    .await
    .expect("user");
    sqlx::query(invite)
        .bind("alice")
        .bind("h1")
        .execute(&pool)
        .await
        .expect("invite");
    sqlx::query("DELETE FROM users WHERE id = 'alice'")
        .execute(&pool)
        .await
        .expect("delete");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM user_invites")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(left, 0, "deleting the user deletes its invite");
    pool.close().await;
    drop_database(&name).await;
}

/// The A2A task ledger is pseudonymized, not purged: on Postgres too the
/// creating key of an expired task is cleared, its owner stays, and a
/// second cycle has nothing left to do.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn expired_a2a_tasks_lose_their_key_and_keep_their_owner_on_postgres() {
    use einfachllm_core::retention::{purge_once, Policy, Pseudonymize};
    let (pool, name) = fresh().await;
    let db = std::sync::Arc::new(Db::Postgres(pool.clone()));
    schema::migrate(&db).await.expect("migrate");
    for (task, age_days) in [("t-old", 400i64), ("t-new", 0)] {
        let at = (chrono::Utc::now() - chrono::Duration::days(age_days))
            .format("%Y-%m-%d %H:%M:%S%.6f+00:00")
            .to_string();
        sqlx::query(
            "INSERT INTO a2a_tasks (agent_id, task_id, api_key_id, team_id, org_id, \
             context_id, created_at) VALUES ('agent', $1, 'key-1', 'team-a', 'org', 'ctx', \
             $2::timestamptz)",
        )
        .bind(task)
        .bind(&at)
        .execute(&pool)
        .await
        .expect("insert");
    }
    let policy = Policy {
        table: "a2a_tasks",
        purge_action: "a2a_tasks.pseudonymize",
        retention_days: 30,
        prefix_by_id: false,
        archive_watermark: None,
        pseudonymize: Some(Pseudonymize {
            column: "api_key_id",
            ts_column: "created_at",
            key: "agent_id, task_id",
        }),
    };
    let audit = einfachllm_core::audit::start(db.clone());
    assert_eq!(purge_once(&db, &audit, &policy).await.expect("cycle"), 1);
    let rows: Vec<(String, Option<String>, String)> =
        sqlx::query_as("SELECT task_id, api_key_id, team_id FROM a2a_tasks ORDER BY task_id")
            .fetch_all(&pool)
            .await
            .expect("rows");
    assert_eq!(
        rows,
        vec![
            (
                "t-new".to_owned(),
                Some("key-1".to_owned()),
                "team-a".to_owned()
            ),
            ("t-old".to_owned(), None, "team-a".to_owned()),
        ]
    );
    assert_eq!(purge_once(&db, &audit, &policy).await.expect("cycle"), 0);
    pool.close().await;
    drop_database(&name).await;
}

/// The hourly rollup stores one hour's sums. Two served rows of 1.5 billion
/// tokens each fit a usage row, but their sum does not fit a 32-bit
/// `integer`: before the counters were widened the aggregator's insert
/// failed with "integer out of range" and the watermark never moved again.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn an_hour_summing_past_32_bits_rolls_up_on_postgres() {
    let (pool, name) = fresh().await;
    let db = Db::Postgres(pool.clone());
    schema::migrate(&db).await.expect("migrate");
    for minute in ["05", "35"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO usage_logs (api_key_id, team_id, model, provider_id, status, \
             tokens_in, tokens_out, cost, latency_ms, ts) VALUES ('key-1', 'team-a', 'm', \
             'p', 'success', 1500000000, 0, 0, 10, '2026-11-01 10:{minute}:00+00:00')"
        )))
        .execute(&pool)
        .await
        .expect("insert usage row");
    }
    let target = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .expect("instant")
        .with_timezone(&chrono::Utc);
    einfachllm_core::stats::aggregator::run_until(&db, target)
        .await
        .expect("the hour rolls up");
    let (requests, tokens_in): (i64, i64) = sqlx::query_as(
        "SELECT requests, tokens_in FROM usage_rollup_hourly WHERE team_id = 'team-a'",
    )
    .fetch_one(&pool)
    .await
    .expect("rollup row");
    assert_eq!((requests, tokens_in), (2, 3_000_000_000));

    // A WebAuthn signCount is unsigned 32-bit: the column must hold its
    // whole range.
    let sign_count: String = sqlx::query_scalar(
        "SELECT data_type FROM information_schema.columns \
         WHERE table_name = 'webauthn_credentials' AND column_name = 'sign_count'",
    )
    .fetch_one(&pool)
    .await
    .expect("column");
    assert_eq!(sign_count, "bigint");

    pool.close().await;
    drop_database(&name).await;
}
