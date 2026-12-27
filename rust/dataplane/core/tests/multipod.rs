//! What a second replica sees. Every limiter in `limits/` is constructed
//! per process over a store handle, so "shared across pods" is a property of
//! the *store*, not of the limiter — and the way to test it is two limiter
//! instances over two independent connections to one Redis, which is what a
//! second pod is.
//!
//! In-process concurrency tests (`store.rs`, `scoped.rs`) already cover
//! racing tasks inside one pod. They cannot catch a limiter that bucket-keys
//! per instance, or a Lua script that is atomic per connection but not across
//! them; the gateway's whole claim to shared limits lives in that gap.
//!
//! Ignored by default and gated on `REDIS_URL`, like the store's own Redis
//! tests.

use std::sync::Arc;
use std::time::Duration;

use einfachllm_core::limits::cooldowns::CooldownSync;
use einfachllm_core::limits::redis_store::RedisBucketStore;
use einfachllm_core::limits::scoped::{Attachments, LimitPolicy, PolicyCatalog, ScopedLimiter};
use einfachllm_core::limits::session_targets::{self, SessionTargets};
use einfachllm_core::limits::store::AsyncBucketStore;

fn url() -> String {
    std::env::var("REDIS_URL").expect("REDIS_URL must be set for the multi-pod tests")
}

/// One pod's store handle: its own connection, as a separate process would
/// have. Never share one handle between the two — that would test a mutex,
/// not a shared store.
fn pod() -> Box<dyn AsyncBucketStore> {
    Box::new(RedisBucketStore::open(&url(), Duration::from_secs(2)).expect("redis store"))
}

/// A scope suffix unique per run, so a re-run does not meet its own leftovers
/// and the tests can run against a Redis someone else is also using.
fn scope(name: &str) -> String {
    format!(
        "multipod-{name}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    )
}

fn policy(rpm: Option<i64>, tpm: Option<i64>) -> LimitPolicy {
    LimitPolicy {
        rpm,
        tpm,
        successful_rpm: None,
    }
}

/// A catalog with one policy, `house`, and nothing else attached.
fn catalog(house: LimitPolicy) -> PolicyCatalog {
    PolicyCatalog {
        policies: std::collections::HashMap::from([("house".to_owned(), house)]),
        by_model: std::collections::HashMap::new(),
        by_provider: std::collections::HashMap::new(),
        default_member: None,
        budgets: std::collections::HashMap::new(),
        budget_by_model: std::collections::HashMap::new(),
        budget_by_provider: std::collections::HashMap::new(),
        default_member_budget: None,
    }
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_teams_rpm_binds_two_pods_with_different_keys() {
    let (a, b) = (ScopedLimiter::new(pod()), ScopedLimiter::new(pod()));
    let team = scope("team-rpm");
    let catalog = catalog(policy(Some(1), None));
    let attached = |user| Attachments {
        user_id: user,
        team_id: &team,
        org_id: "o",
        team_policy: Some("house"),
        member_policy: None,
        org_policy: None,
    };

    // Different members on different pods: only the team scope is shared, which
    // is the dimension a tenant-wide ceiling actually rests on.
    a.check(&catalog, &attached("key-a"), "m", 0)
        .await
        .expect("first");
    let denied = b
        .check(&catalog, &attached("key-b"), "m", 0)
        .await
        .expect_err("the team allowance is spent");
    assert_eq!(denied.scope, "team");
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_named_policy_is_one_allowance_across_pods() {
    let (a, b) = (ScopedLimiter::new(pod()), ScopedLimiter::new(pod()));
    let user = scope("policy");
    let catalog = catalog(policy(Some(1), None));
    let attached = Attachments {
        user_id: &user,
        team_id: "t",
        org_id: "o",
        team_policy: None,
        member_policy: Some("house"),
        org_policy: None,
    };

    a.check(&catalog, &attached, "m", 0).await.expect("first");
    let denied = b
        .check(&catalog, &attached, "m", 0)
        .await
        .expect_err("the policy's rpm of 1 is spent");
    assert_eq!(denied.scope, "member");
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_model_ceiling_counts_every_pods_requests() {
    let (a, b) = (ScopedLimiter::new(pod()), ScopedLimiter::new(pod()));
    let model = scope("model");
    // The ceiling is a limit policy attached to the model — the shape the
    // model form writes — so the catalog must carry the attachment, or the
    // model scope never resolves and nothing is enforced.
    let catalog = PolicyCatalog {
        by_model: std::collections::HashMap::from([(model.clone(), "house".to_owned())]),
        ..catalog(policy(Some(2), None))
    };
    let attached = Attachments::default();

    a.check(&catalog, &attached, &model, 0)
        .await
        .expect("first");
    b.check(&catalog, &attached, &model, 0)
        .await
        .expect("second");
    let denied = a
        .check(&catalog, &attached, &model, 0)
        .await
        .expect_err("the global ceiling counts both pods");
    assert_eq!(denied.scope, "model");
    assert_eq!(denied.kind, "rpm");
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_soft_ceiling_settled_on_one_pod_is_debt_on_the_other() {
    let (a, b) = (ScopedLimiter::new(pod()), ScopedLimiter::new(pod()));
    let user = scope("tpm-settle");
    let catalog = catalog(policy(None, Some(100)));
    let attached = Attachments {
        user_id: &user,
        team_id: "t",
        org_id: "o",
        team_policy: None,
        member_policy: Some("house"),
        org_policy: None,
    };

    // Pod A reserves and then settles a response far past the allowance. TPM
    // is soft, so the crossing request completes and the *next* one pays.
    a.check(&catalog, &attached, "m", 10)
        .await
        .expect("admitted");
    a.record_tokens(&catalog, &attached, "m", None, 200).await;

    // Pod B is the one that meets the debt. A per-pod bucket would let it
    // through, which is exactly the multi-pod overshoot this store exists to
    // stop.
    b.check(&catalog, &attached, "m", 1)
        .await
        .expect_err("the other pod's settlement put the bucket in debt");
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_park_published_by_one_pod_reaches_the_other() {
    let client = redis::Client::open(url()).expect("redis client");
    let publisher = Arc::new(CooldownSync::new(
        redis::aio::ConnectionManager::new(client.clone())
            .await
            .expect("publisher connection"),
    ));
    let subscriber = CooldownSync::new(
        redis::aio::ConnectionManager::new(client)
            .await
            .expect("subscriber connection"),
    );
    let provider = scope("provider");

    // Nothing published yet. `None` is reserved for a store this pod could
    // not read — an empty list is the reachable-and-nothing-parked answer,
    // and the difference is what keeps an unreachable Redis from reading as
    // "no peer has parked anything".
    assert_eq!(
        subscriber.poll(std::slice::from_ref(&provider)).await,
        Some(Vec::new()),
        "reachable and quiet is Some(empty), never None"
    );

    publisher.publish(&provider, 30.0);
    // `publish` is fire-and-forget on a spawned task, so poll until it lands
    // rather than sleeping for a guess.
    let mut seen = None;
    for _ in 0..50 {
        match subscriber.poll(std::slice::from_ref(&provider)).await {
            Some(parks) if !parks.is_empty() => {
                seen = Some(parks);
                break;
            }
            Some(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            None => panic!("the store is reachable; None would mean it is not"),
        }
    }
    let parks = seen.expect("the park published by one pod is visible to the other");
    assert_eq!(parks.len(), 1);
    assert_eq!(parks[0].0, provider);
    assert!(
        parks[0].1 > 0.0 && parks[0].1 <= 30.0,
        "the peer's remaining park, counting down from 30: {}",
        parks[0].1
    );
}

#[tokio::test]
#[ignore = "needs REDIS_URL"]
async fn a_session_keeps_one_target_on_every_pod() {
    let pod = || {
        let store = RedisBucketStore::open(&url(), Duration::from_secs(2)).expect("redis store");
        SessionTargets::new(Some(Arc::new(store)))
    };
    let (a, b) = (pod(), pod());
    let key = session_targets::key("team", "lineage", "auto", &scope("session"));

    assert_eq!(a.get(&key).await, None);
    assert_eq!(a.remember(&key, "small", None).await, "small");
    // Pod B decided for the same new conversation at the same time: the first
    // stored choice holds for both.
    assert_eq!(b.remember(&key, "large", None).await, "small");
    // The alias dropped "small", so pod B replaces it and pod A follows,
    // although its own memory still says otherwise.
    assert_eq!(b.remember(&key, "large", Some("small")).await, "large");
    assert_eq!(a.get(&key).await.as_deref(), Some("large"));

    let mut conn = redis::Client::open(url())
        .expect("redis client")
        .get_multiplexed_async_connection()
        .await
        .expect("connection");
    let name = format!("einfachllm:st:{key}");
    let ttl = |mut conn: redis::aio::MultiplexedConnection, name: String| async move {
        let ttl: i64 = redis::cmd("PTTL")
            .arg(name)
            .query_async(&mut conn)
            .await
            .expect("PTTL");
        ttl
    };
    let _: () = redis::cmd("PEXPIRE")
        .arg(&name)
        .arg(60_000)
        .query_async(&mut conn)
        .await
        .expect("PEXPIRE");
    a.get(&key).await;
    assert!(ttl(conn.clone(), name.clone()).await > 3_000_000, "renewed");

    // Redis lost it (a restart): the pod that remembers puts it back.
    let _: () = redis::cmd("DEL")
        .arg(&name)
        .query_async(&mut conn)
        .await
        .expect("DEL");
    assert_eq!(a.get(&key).await.as_deref(), Some("large"));
    assert!(ttl(conn, name).await > 0);
}
