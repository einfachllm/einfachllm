//! What a second pod's L1 response cache sees when a peer writes or purges.
//!
//! The L1 cache is per process, so "an invalidation reaches the other pod" is
//! a property of the channel, not of the cache — and the only way to test it
//! is two caches over two independent connections to one Postgres, which is
//! what a second pod is.
//!
//! The gap this closes: `response_cache.rs`'s unit tests run on SQLite, where
//! `events::notify` is a no-op and no listener exists. Here the peer runs the
//! gateway's own `auth::spawn_revocation_listener`, so the event parsing, the
//! purge payloads, the listener-health gate and the reconnect clear are all
//! exercised over a real `LISTEN`/`NOTIFY` channel.
//!
//! Ignored by default and gated on `POSTGRES_URL`, like the other
//! service-gated tests.

use std::sync::Arc;
use std::time::Duration;

use einfachllm_core::adminauth::PrincipalCache;
use einfachllm_core::auth::{spawn_revocation_listener, Db, KeyCache};
use einfachllm_core::dbx;
use einfachllm_core::events;
use einfachllm_core::policy::cache::{CacheBody, Share};
use einfachllm_core::response_cache::{
    commit_and_purge, lookup_with_l1, purge_key, purge_team, store_with_l1, Cipher, L1Purge,
    ResponseCacheL1, Scope, Stored,
};
use serde_json::json;

#[path = "../../dataplane/tests/support/pg_url.rs"]
mod pg_url;
use pg_url::with_database;

fn url() -> String {
    std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set for the peer-cache tests")
}

/// A database of its own per run, so a re-run never meets its own leftovers.
/// Returns the pool, the `Db`, and the URL of the fresh database — the peer
/// pod's `LISTEN` has to be on the same database as the writer's `NOTIFY`.
async fn fresh_db(name: &str) -> (sqlx::PgPool, Db, String) {
    let base = url();
    let admin = sqlx::PgPool::connect(&base).await.expect("connect");
    // `CREATE DATABASE` takes no bind parameter. The name is built here from a
    // fixed prefix, the caller's test name and a nanosecond timestamp, and is
    // checked to be plain ASCII alphanumerics and underscores before it is
    // spliced in, so nothing a caller controls can reach the statement.
    let db_name = format!(
        "peer_{name}_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
    assert!(
        db_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "the database name must be a bare identifier"
    );
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
        .execute(&admin)
        .await
        .expect("create database");
    admin.close().await;
    // `POSTGRES_URL` may carry a path (`/postgres`) or a `dbname` query
    // parameter, so the fresh database is swapped in rather than appended.
    let fresh_url = with_database(&base, &db_name);
    let pool = sqlx::PgPool::connect(&fresh_url)
        .await
        .expect("connect to the fresh database");
    let db = Db::Postgres(pool.clone());
    einfachllm_core::schema::migrate(&db)
        .await
        .expect("migrate");
    (pool, db, fresh_url)
}

fn scope(share: Share, scope_id: &str) -> Scope {
    Scope {
        team_id: "team-a".to_owned(),
        share,
        scope_id: scope_id.to_owned(),
        policy: "faq".to_owned(),
        body: CacheBody {
            ttl_seconds: 3600,
            max_entries: 10,
            share,
        },
    }
}

fn answer(text: &str) -> serde_json::Value {
    json!({"choices": [{"finish_reason": "stop",
        "message": {"role": "assistant", "content": text}}]})
}

fn text(stored: &Stored) -> &str {
    stored
        .body
        .pointer("/choices/0/message/content")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

/// The peer pod: the gateway's own listener, feeding the peer's L1.
fn spawn_peer(db: &Db, fresh_url: &str) -> Arc<ResponseCacheL1> {
    let l1 = Arc::new(ResponseCacheL1::awaiting_listener());
    spawn_revocation_listener(
        db,
        Arc::new(KeyCache::new(Duration::from_secs(60))),
        Arc::new(PrincipalCache::new()),
        Some(fresh_url.to_owned()),
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(|_| {}),
        Arc::clone(&l1),
    );
    l1
}

/// Wait, boundedly, until `done` holds: delivery over the channel is
/// asynchronous, and a fixed sleep is either slow or flaky.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

/// A purge the way the admin handlers run it: the rows go, the event rides
/// the same transaction, and the writer's own L1 is purged after the commit.
async fn admin_purge(db: &Db, writer_l1: &Arc<ResponseCacheL1>, purge: L1Purge) {
    let mut tx = dbx::begin(db).await.expect("begin");
    match &purge {
        L1Purge::Team(team_id) => purge_team(&mut tx, team_id).await.map(drop),
        L1Purge::Key {
            team_id,
            lineage_id,
        } => purge_key(&mut tx, team_id, lineage_id).await.map(drop),
    }
    .expect("delete");
    // `events::notify` stamps this process's origin, and the listener skips
    // its own process's events — right for a pod, but here the writer and
    // the peer share one process. Publish as another pod would.
    let message = json!({
        "type": events::RESPONSE_CACHE_PURGE,
        "payload": purge.payload(),
        "origin": "writer-pod",
    })
    .to_string();
    tx.execute(
        "SELECT pg_notify(?::text, ?::text)",
        &[dbx::Val::str(events::CHANNEL), dbx::Val::Str(message)],
    )
    .await
    .expect("notify");
    commit_and_purge(tx, writer_l1, purge)
        .await
        .expect("commit");
}

#[allow(clippy::too_many_arguments)]
async fn put(
    db: &Db,
    l1: &ResponseCacheL1,
    cipher: &Cipher,
    s: &Scope,
    key: &str,
    body: &str,
    now: i64,
) {
    store_with_l1(
        db,
        Some(l1),
        cipher,
        s,
        "m",
        key,
        &answer(body),
        1,
        1,
        0.0,
        now,
    )
    .await
    .expect("store");
}

async fn read(
    db: &Db,
    l1: &ResponseCacheL1,
    cipher: &Cipher,
    s: &Scope,
    key: &str,
    now: i64,
) -> Option<String> {
    lookup_with_l1(db, Some(l1), cipher, s, key, now)
        .await
        .expect("lookup")
        .map(|stored| text(&stored).to_owned())
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn a_peer_pod_serves_only_while_subscribed_and_evicts_what_a_purge_deleted() {
    let (pool, db, fresh_url) = fresh_db("cache").await;
    let cipher = Cipher::from_master("peer-cache-master").unwrap();
    let writer_l1 = Arc::new(ResponseCacheL1::default());
    let peer_l1 = spawn_peer(&db, &fresh_url);
    let key_scope = scope(Share::Key, "lineage-1");
    let team_scope = scope(Share::Team, "team-a");
    let now = chrono_now();

    // 0. L1 serves only once the listener stands.
    eventually("the peer listener subscribed", || peer_l1.stats().enabled).await;

    // 1. The peer fills its L1 from the table. A later overwrite by another
    // pod broadcasts nothing: the peer may serve the answer it read for up to
    // L1_MAX_AGE_SECONDS, a valid answer to the identical request.
    put(&db, &writer_l1, &cipher, &key_scope, "key-1", "first", now).await;
    put(
        &db,
        &writer_l1,
        &cipher,
        &team_scope,
        "team-key",
        "shared",
        now,
    )
    .await;
    assert_eq!(
        read(&db, &peer_l1, &cipher, &key_scope, "key-1", now + 1)
            .await
            .as_deref(),
        Some("first")
    );
    assert_eq!(
        read(&db, &peer_l1, &cipher, &team_scope, "team-key", now + 1)
            .await
            .as_deref(),
        Some("shared")
    );
    put(
        &db,
        &writer_l1,
        &cipher,
        &key_scope,
        "key-1",
        "second",
        now + 2,
    )
    .await;
    assert_eq!(peer_l1.stats().entries, 2);

    // 2. A key purge evicts that lineage on both pods, and only it.
    admin_purge(
        &db,
        &writer_l1,
        L1Purge::Key {
            team_id: "team-a".into(),
            lineage_id: "lineage-1".into(),
        },
    )
    .await;
    assert!(
        writer_l1.get(&key_scope, "key-1", now + 3).is_none(),
        "the writer purged its own L1"
    );
    eventually("the key purge reached the peer", || {
        peer_l1.get(&key_scope, "key-1", now + 3).is_none()
    })
    .await;
    assert!(
        peer_l1.get(&team_scope, "team-key", now + 3).is_some(),
        "the team's shared answers survive a key purge"
    );
    assert_eq!(
        read(&db, &peer_l1, &cipher, &key_scope, "key-1", now + 3).await,
        None,
        "the rows are gone"
    );

    // 3. A team purge drops the team on the peer.
    admin_purge(&db, &writer_l1, L1Purge::Team("team-a".into())).await;
    eventually("the team purge reached the peer", || {
        peer_l1.get(&team_scope, "team-key", now + 4).is_none()
    })
    .await;
    assert_eq!(
        read(&db, &peer_l1, &cipher, &team_scope, "team-key", now + 4).await,
        None
    );

    // 4. A dropped listener connection: the peer stops serving, resubscribes
    // and comes back empty, because every event in the gap is lost.
    put(
        &db,
        &writer_l1,
        &cipher,
        &team_scope,
        "team-key",
        "again",
        now + 5,
    )
    .await;
    assert!(
        read(&db, &peer_l1, &cipher, &team_scope, "team-key", now + 5)
            .await
            .is_some()
    );
    assert_eq!(peer_l1.stats().entries, 1);
    let killed: Vec<(bool,)> = sqlx::query_as(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND query ILIKE 'LISTEN%'",
    )
    .fetch_all(&pool)
    .await
    .expect("terminate the listener");
    assert!(!killed.is_empty(), "the peer's listener backend was found");
    eventually("the peer cleared its L1 on the dropped connection", || {
        peer_l1.stats().entries == 0
    })
    .await;
    eventually("the peer resubscribed", || peer_l1.stats().enabled).await;
    assert_eq!(
        read(&db, &peer_l1, &cipher, &team_scope, "team-key", now + 6)
            .await
            .as_deref(),
        Some("again")
    );

    pool.close().await;
}

/// Real wall-clock seconds: the rows' expiry is checked by the database too.
fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs() as i64
}
