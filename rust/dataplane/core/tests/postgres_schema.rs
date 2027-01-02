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
use einfachllm_core::stats::rollup::{self, Scope, SeriesQuery};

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
            own_lock: false,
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

    // Reading the widened rollup back through the row mapping must not turn
    // Postgres `sum(bigint)` (`NUMERIC`) into zeros.
    let scope = Scope::everything();
    let sums = rollup::summary(&db, None, None, &scope)
        .await
        .expect("rollup summary");
    assert_eq!(sums.requests, 2);
    assert_eq!(sums.tokens, 3_000_000_000);
    let cells = rollup::timeseries(&db, None, None, "hour", &scope)
        .await
        .expect("rollup timeseries");
    assert_eq!(cells.len(), 1);
    assert_eq!((cells[0].1.requests, cells[0].1.tokens), (2, 3_000_000_000));
    let top = rollup::top_usage(&db, "model", "model", None, None, 5, &scope)
        .await
        .expect("rollup top");
    assert_eq!(top.len(), 1);
    assert_eq!((top[0].1.requests, top[0].1.tokens), (2, 3_000_000_000));
    let series = rollup::grouped_series(
        &db,
        (None, None),
        &SeriesQuery {
            bucket: "hour",
            group_by: "model",
            metric: "requests",
            limit: 5,
        },
        &scope,
    )
    .await
    .expect("grouped series query")
    .expect("valid grouped series");
    assert_eq!(series["series"][0]["total"], serde_json::json!(2.0));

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

/// The OAuth store on Postgres, on a session whose `TimeZone` and
/// `DateStyle` are not UTC/ISO: every grant's timestamps are read back and
/// compared correctly (a `timestamptz::text` cast would render `+01` and
/// `SQL, DMY` and make fresh grants look expired), and a token issued here
/// authenticates through the OAuth lookup.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn oauth_grants_round_trip_on_postgres_whatever_the_session_settings() {
    use einfachllm_core::oauth::{self, DevicePollOutcome};
    let (setup, name) = fresh().await;
    setup.close().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET TimeZone = 'Asia/Kolkata'")
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("SET DateStyle = 'SQL, DMY'")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&pg_url::with_database(&url(), &name))
        .await
        .expect("connect");
    let db = Db::Postgres(pool.clone());
    schema::migrate(&db).await.expect("migrate");
    for sql in [
        "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('org-a', 'Org A', false, 0.0)",
        "INSERT INTO teams (id, name, org_id, spend) VALUES ('team-a', 'Team A', 'org-a', 0.0)",
        "INSERT INTO users (id, org_id, type, role, email, disabled) \
         VALUES ('alice', 'org-a', 'human', 'member', 'alice@example.com', false)",
        "INSERT INTO team_membership (user_id, team_id, role) VALUES ('alice', 'team-a', 'member')",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .expect(sql);
    }

    // Device flow: pending, approved, issued, single use.
    let (device_code, row) = oauth::create_device_code(&db, "cli", "llm mcp", 600)
        .await
        .unwrap();
    assert!(
        oauth::get_device_code_by_user_code(&db, &row.user_code)
            .await
            .unwrap()
            .is_some_and(|r| r.expires_at > chrono::Utc::now()),
        "a fresh device code reads as unexpired"
    );
    assert!(matches!(
        oauth::poll_device_code(&db, &device_code, Some("cli"), 3600, 86400)
            .await
            .unwrap(),
        DevicePollOutcome::Pending
    ));
    assert!(
        oauth::approve_device_code(&db, &row.user_code, "alice", "team-a")
            .await
            .unwrap()
    );
    let DevicePollOutcome::Issued(device_tok) =
        oauth::poll_device_code(&db, &device_code, Some("cli"), 3600, 86400)
            .await
            .unwrap()
    else {
        panic!("approved device code must issue");
    };

    // The issued token authenticates through the OAuth lookup.
    let cache = einfachllm_core::auth::KeyCache::new(std::time::Duration::from_secs(30));
    let principal =
        einfachllm_core::auth::principal_by_hash(&db, &cache, &device_tok.access_token_hash)
            .await
            .unwrap_or_else(|_| panic!("OAuth token authenticates"));
    assert_eq!(principal.user_id, "alice");
    assert_eq!(
        principal.oauth.as_ref().map(|g| g.scopes.clone()),
        Some(vec!["llm".to_owned(), "mcp".to_owned()])
    );

    // Refresh rotation reads `refresh_expires_at` back.
    let rotated = oauth::rotate_refresh_token(
        &db,
        device_tok.refresh_token.as_deref().unwrap(),
        Some("cli"),
        3600,
        86400,
    )
    .await
    .expect("fresh refresh token rotates");

    // Authorization code + PKCE reads `expires_at` back.
    let client = oauth::register_client(
        &db,
        "PG client",
        vec!["http://127.0.0.1:9999/cb".into()],
        vec!["authorization_code".into(), "refresh_token".into()],
    )
    .await
    .unwrap();
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let code = oauth::create_auth_code(
        &db,
        &client.client_id,
        "http://127.0.0.1:9999/cb",
        &einfachllm_core::oidc::pkce_challenge(verifier),
        "S256",
        "mcp",
        None,
        "alice",
        "team-a",
    )
    .await
    .unwrap();
    oauth::exchange_auth_code(
        &db,
        &code,
        &client.client_id,
        "http://127.0.0.1:9999/cb",
        verifier,
        3600,
        86400,
    )
    .await
    .expect("fresh authorization code exchanges");

    // Membership loss retires every grant of the user in that team.
    let mut tx = einfachllm_core::dbx::begin(&db).await.unwrap();
    let revoked = oauth::revoke_for_identity(&mut tx, Some("alice"), Some(&["team-a".to_owned()]))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        revoked.len(),
        2,
        "the rotated device token and the PKCE token"
    );
    assert!(oauth::rotate_refresh_token(
        &db,
        rotated.refresh_token.as_deref().unwrap(),
        None,
        3600,
        86400
    )
    .await
    .is_err());

    pool.close().await;
    drop_database(&name).await;
}

/// Gateway-held Responses state on Postgres (READ COMMITTED): concurrent
/// stores of one scope never leave it over its cap, a store admitted before
/// a revoke or a team deletion waits on their lock and then writes nothing,
/// and an expired key does not keep a lineage live.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn response_state_stores_serialize_with_purges_on_postgres() {
    use einfachllm_core::dbx::{self, Val};
    use einfachllm_core::response_state::{
        self as rs, Cipher, Scope as StateScope, StoreError, Transcript, MAX_ENTRIES_PER_SCOPE,
    };
    let (pool, name) = fresh().await;
    let db = std::sync::Arc::new(Db::Postgres(pool.clone()));
    schema::migrate(&db).await.expect("migrate");
    sqlx::query(
        "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('org', 'org', false, 0)",
    )
    .execute(&pool)
    .await
    .expect("org");
    for team in ["team-a", "team-b"] {
        sqlx::query("INSERT INTO teams (id, org_id, name, spend) VALUES ($1, 'org', $1, 0)")
            .bind(team)
            .execute(&pool)
            .await
            .expect("team");
    }
    for (key, team, expires) in [
        ("key-cap", "team-a", None),
        ("key-race", "team-a", None),
        ("key-expired", "team-a", Some("2000-01-01 00:00:00+00:00")),
        ("key-b", "team-b", None),
    ] {
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
             allowed_models, spend, allow_non_eu, revoked, expires_at) \
             VALUES ($1, $2, 'u', $1, 'ein_', 'n', '[]', 0, false, false, $3::timestamptz)",
        )
        .bind(key)
        .bind(team)
        .bind(expires)
        .execute(&pool)
        .await
        .expect("key");
    }
    let cipher = std::sync::Arc::new(Cipher::from_master("pg-response-state").unwrap());
    let scope = |team: &str, lineage: &str| StateScope {
        team_id: team.to_owned(),
        scope_id: lineage.to_owned(),
        scope_kind: einfachllm_core::response_state::SCOPE_KIND.to_owned(),
    };
    let transcript = Transcript {
        model: "m".to_owned(),
        input: vec![serde_json::json!({"type": "message", "role": "user", "content": "hi"})],
        output: Vec::new(),
    };
    let count = |team: &'static str, lineage: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM response_state WHERE team_id = $1 AND scope_id = $2",
            )
            .bind(team)
            .bind(lineage)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };

    // A full scope, then concurrent stores: the cap holds.
    sqlx::query(
        "INSERT INTO response_state (response_id, team_id, scope_kind, scope_id, model, body, \
         created_at, expires_at) SELECT 'resp_seed_' || g, 'team-a', 'key', 'key-cap', 'm', 'x', \
         g, 4000000000 FROM generate_series(1, $1) AS g",
    )
    .bind(MAX_ENTRIES_PER_SCOPE)
    .execute(&pool)
    .await
    .expect("seed rows");
    let now = chrono::Utc::now().timestamp();
    let stores: Vec<_> = (0..16)
        .map(|i| {
            let (db, cipher, transcript) = (db.clone(), cipher.clone(), transcript.clone());
            let scope = scope("team-a", "key-cap");
            tokio::spawn(async move {
                rs::store(
                    &db,
                    &cipher,
                    &scope,
                    &format!("resp_new_{i}"),
                    &transcript,
                    3600,
                    now,
                )
                .await
            })
        })
        .collect();
    for store in stores {
        store.await.expect("join").expect("store");
    }
    assert_eq!(count("team-a", "key-cap").await, MAX_ENTRIES_PER_SCOPE);

    // An expired key is not live.
    let mut tx = dbx::begin(&db).await.expect("begin");
    assert!(!rs::lineage_has_live_key(&mut tx, "team-a", "key-expired")
        .await
        .unwrap());
    assert!(rs::lineage_has_live_key(&mut tx, "team-a", "key-race")
        .await
        .unwrap());
    tx.rollback().await;
    assert!(matches!(
        rs::store(
            &db,
            &cipher,
            &scope("team-a", "key-expired"),
            "resp_x",
            &transcript,
            3600,
            now
        )
        .await,
        Err(StoreError::OwnerGone)
    ));

    // A revoke holding the lineage lock: the store waits, then sees the
    // lineage dead and writes nothing.
    let mut revoke = dbx::begin(&db).await.expect("begin");
    rs::lock_lineages(&mut revoke, &[("team-a", "key-race")])
        .await
        .unwrap();
    revoke
        .execute(
            "UPDATE api_keys SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str("key-race")],
        )
        .await
        .unwrap();
    let pending = {
        let (db, cipher, transcript) = (db.clone(), cipher.clone(), transcript.clone());
        let scope = scope("team-a", "key-race");
        tokio::spawn(async move {
            rs::store(&db, &cipher, &scope, "resp_race", &transcript, 3600, now).await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !pending.is_finished(),
        "the store must wait for the revoke's lock"
    );
    assert!(
        rs::purge_key_if_lineage_dead(&mut revoke, "team-a", "key-race")
            .await
            .unwrap()
    );
    revoke.commit().await.unwrap();
    assert!(matches!(
        pending.await.expect("join"),
        Err(StoreError::OwnerGone)
    ));
    assert_eq!(count("team-a", "key-race").await, 0);

    // A team deletion holding the team lock: same outcome.
    let mut delete = dbx::begin(&db).await.expect("begin");
    rs::lock_team(&mut delete, "team-b").await.unwrap();
    let pending = {
        let (db, cipher, transcript) = (db.clone(), cipher.clone(), transcript.clone());
        let scope = scope("team-b", "key-b");
        tokio::spawn(async move {
            rs::store(&db, &cipher, &scope, "resp_team", &transcript, 3600, now).await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !pending.is_finished(),
        "the store must wait for the team deletion"
    );
    rs::purge_team(&mut delete, "team-b").await.unwrap();
    delete
        .execute("DELETE FROM teams WHERE id = ?", &[Val::str("team-b")])
        .await
        .unwrap();
    delete.commit().await.unwrap();
    assert!(matches!(
        pending.await.expect("join"),
        Err(StoreError::OwnerGone)
    ));
    assert_eq!(count("team-b", "key-b").await, 0);

    pool.close().await;
    drop_database(&name).await;
}

/// The same keys and audit rows as the SQLite unit test, same outcome.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn the_secret_holder_is_backfilled_from_the_users_own_mints() {
    let (pool, name) = fresh().await;
    let db = Db::Postgres(pool.clone());
    schema::migrate(&db).await.expect("migrate");
    sqlx::raw_sql(
        "ALTER TABLE operator_tokens DROP COLUMN team_ids; \
         ALTER TABLE audit_logs DROP COLUMN client_ip, DROP COLUMN detail; \
         ALTER TABLE users DROP COLUMN sso_provider, DROP COLUMN sso_subject; \
         DROP TABLE response_owners; ALTER TABLE api_keys DROP COLUMN secret_holder; \
         UPDATE schema_version SET version = 'c61e0d9a7f38'",
    )
    .execute(&pool)
    .await
    .expect("step back");
    sqlx::raw_sql(include_str!("support/secret_holder.sql"))
        .execute(&pool)
        .await
        .expect("seed");
    schema::migrate(&db).await.expect("replay");
    let held: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT id, secret_holder FROM api_keys ORDER BY id COLLATE \"C\"")
            .fetch_all(&pool)
            .await
            .expect("keys");
    let expected = [
        ("by-lead", None),
        ("by-master", None),
        ("by-self", Some("alice")),
        ("unaudited", None),
    ]
    .map(|(id, holder)| (id.to_owned(), holder.map(str::to_owned)));
    assert_eq!(held, expected);
    pool.close().await;
    drop_database(&name).await;
}

/// A migration that computes something: the same stored aliases as the
/// SQLite unit test, with the same outcome.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn stored_routing_strategies_become_the_four_that_remain() {
    let (pool, name) = fresh().await;
    let db = Db::Postgres(pool.clone());
    schema::migrate(&db).await.expect("migrate");
    // The migration changes records only, so stepping the stamp back to its
    // predecessor replays it on the rows below; what later migrations add
    // goes first.
    sqlx::raw_sql(
        "ALTER TABLE operator_tokens DROP COLUMN team_ids; \
         ALTER TABLE audit_logs DROP COLUMN client_ip, DROP COLUMN detail; \
         ALTER TABLE users DROP COLUMN sso_provider, DROP COLUMN sso_subject; \
         DROP TABLE response_owners; ALTER TABLE api_keys DROP COLUMN secret_holder; \
         UPDATE schema_version SET version = 'a7d3f0b85c19'",
    )
    .execute(&pool)
    .await
    .expect("step back");
    sqlx::raw_sql(include_str!("support/routing_strategies.sql"))
        .execute(&pool)
        .await
        .expect("seed");
    schema::migrate(&db).await.expect("replay");
    let expected: &[(i64, &str, Option<&str>, &str)] =
        include!("support/routing_strategies_expected.in");
    for (version, alias, routing, targets) in expected {
        let attributes: String = sqlx::query_scalar(
            "SELECT attributes FROM model_aliases WHERE version = $1 AND name = $2",
        )
        .bind(version)
        .bind(alias)
        .fetch_one(&pool)
        .await
        .expect("alias");
        let stored: serde_json::Value = serde_json::from_str(&attributes).expect("json");
        let targets: serde_json::Value = serde_json::from_str(targets).expect("json");
        assert_eq!(stored["routing"].as_str(), *routing, "{version}/{alias}");
        assert_eq!(stored["targets"], targets, "{version}/{alias}");
    }
    pool.close().await;
    drop_database(&name).await;
}
