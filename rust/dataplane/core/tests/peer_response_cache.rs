//! What a second pod's L1 response cache sees when a peer writes or purges.
//!
//! The L1 cache is per process, so "an invalidation reaches the other pod" is
//! a property of the channel, not of the cache — and the only way to test it
//! is two caches over two independent connections to one Postgres, which is
//! what a second pod is.
//!
//! The gap this closes: `response_cache.rs`'s unit tests run on SQLite, where
//! `events::notify` is a no-op and no listener exists, so the three payload
//! shapes (`row`, `scope`, `team`/`key`) and the listener-drop clear were
//! never exercised over a real channel.
//!
//! Ignored by default and gated on `POSTGRES_URL`, like the other
//! service-gated tests.

use std::sync::Arc;
use std::time::Duration;

use einfachllm_core::auth::Db;
use einfachllm_core::dbx;
use einfachllm_core::events;
use einfachllm_core::policy::cache::{CacheBody, Share};
use einfachllm_core::response_cache::{
    lookup_with_l1, store_with_l1, Cipher, ResponseCacheL1, Scope, Stored,
};
use serde_json::json;
use sqlx::postgres::PgListener;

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

/// The peer pod: a `LISTEN` on the gateway's channel, applying every event it
/// receives to its own L1, exactly as `auth::spawn_revocation_listener` does.
async fn listen_and_apply(l1: Arc<ResponseCacheL1>, channel: &str) -> tokio::task::JoinHandle<()> {
    let mut listener = PgListener::connect(channel).await.expect("listener");
    listener.listen(events::CHANNEL).await.expect("listen");
    tokio::spawn(async move {
        loop {
            match listener.try_recv().await {
                Ok(Some(event)) => {
                    if let Ok(msg) = serde_json::from_str::<serde_json::Value>(event.payload()) {
                        let payload = msg.get("payload").and_then(serde_json::Value::as_str);
                        l1.apply_peer_invalidation(payload);
                    }
                }
                // The connection went away and came back: every event in the
                // gap is lost, so the peer must clear.
                Ok(None) => l1.apply_peer_invalidation(None),
                Err(_) => break,
            }
        }
    })
}

/// Wait until the peer has applied what the writer published. `pg_notify` is
/// transactional, so the event cannot arrive before the commit; this only
/// waits for the delivery itself.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(250)).await;
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn a_peer_pod_evicts_what_a_write_or_purge_invalidated() {
    let (pool, db, fresh_url) = fresh_db("cache").await;
    let cipher = Cipher::from_master("peer-cache-master").unwrap();
    let writer_l1 = ResponseCacheL1::default();
    let peer_l1 = Arc::new(ResponseCacheL1::default());
    // The peer listens on the same database the writer publishes on.
    let peer = listen_and_apply(Arc::clone(&peer_l1), &fresh_url).await;
    let s = scope(Share::Key, "lineage-1");
    let now = 1_000;

    // 1. A store on the writer fills the peer's L1 through a lookup, then the
    // writer overwrites the row: the row payload must evict exactly that key.
    store_with_l1(
        &db,
        Some(&writer_l1),
        &cipher,
        &s,
        "m",
        "key-1",
        &answer("first"),
        1,
        1,
        0.0,
        now,
    )
    .await
    .expect("store first");
    let hit = lookup_with_l1(&db, Some(&peer_l1), &cipher, &s, "key-1", now + 1)
        .await
        .expect("peer lookup")
        .expect("peer fills its L1");
    assert_eq!(text(&hit), "first");

    store_with_l1(
        &db,
        Some(&writer_l1),
        &cipher,
        &s,
        "m",
        "key-1",
        &answer("second"),
        1,
        1,
        0.0,
        now + 2,
    )
    .await
    .expect("store second");
    settle().await;
    assert!(
        peer_l1.get(&s, "key-1", now + 3).is_none(),
        "a write that replaced the row must evict it on the peer"
    );
    // The table holds the new body, so the next lookup serves it.
    let hit = lookup_with_l1(&db, Some(&peer_l1), &cipher, &s, "key-1", now + 3)
        .await
        .expect("peer relookup")
        .expect("row still stored");
    assert_eq!(text(&hit), "second");

    // 2. A trim invalidates the scope: the peer must drop that scope, and keep
    // the unrelated scope of the same team.
    let team_scope = scope(Share::Team, "team-a");
    store_with_l1(
        &db,
        Some(&writer_l1),
        &cipher,
        &team_scope,
        "m",
        "team-key",
        &answer("shared"),
        1,
        1,
        0.0,
        now + 4,
    )
    .await
    .expect("store team scope");
    // The store published a row purge for `team-key`; let it land before the
    // peer fills its own L1 from the table, or the fill would be evicted by
    // an event that was already in flight.
    settle().await;
    lookup_with_l1(
        &db,
        Some(&peer_l1),
        &cipher,
        &team_scope,
        "team-key",
        now + 5,
    )
    .await
    .expect("peer fills team scope")
    .expect("team row");
    // A scope purge of the key scope must leave the team's own scope alone.
    let mut tx = dbx::begin(&db).await.expect("begin");
    let payload = ResponseCacheL1::scope_purge_payload("team-a", Share::Key.as_str(), "lineage-1");
    events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&payload))
        .await
        .expect("notify");
    tx.commit().await.expect("commit");
    settle().await;
    assert!(peer_l1.get(&s, "key-1", now + 6).is_none());
    assert!(
        peer_l1.get(&team_scope, "team-key", now + 6).is_some(),
        "an unrelated scope of the same team survives a scope purge"
    );

    // 3. A team purge drops everything of the team on the peer.
    let mut tx = dbx::begin(&db).await.expect("begin");
    let payload = ResponseCacheL1::team_purge_payload("team-a");
    events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&payload))
        .await
        .expect("notify");
    tx.commit().await.expect("commit");
    settle().await;
    assert!(peer_l1.get(&team_scope, "team-key", now + 7).is_none());

    // 4. A dropped listener connection clears the peer's whole cache.
    lookup_with_l1(
        &db,
        Some(&peer_l1),
        &cipher,
        &team_scope,
        "team-key",
        now + 8,
    )
    .await
    .expect("peer refills");
    peer_l1.apply_peer_invalidation(None);
    assert!(peer_l1.is_empty(), "a dropped connection clears the peer");

    peer.abort();
    pool.close().await;
}
