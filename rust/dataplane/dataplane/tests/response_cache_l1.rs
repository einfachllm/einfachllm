//! End-to-end test of the process-local L1 cache in front of the
//! `response_cache` table, against the real `einfachllm` binary.
//!
//! What a table-backed cache gets wrong is visible only through the served
//! answers, so every assertion here goes through `/v1/chat/completions` and a
//! mock upstream that counts its calls:
//!
//! 1. A miss stores, an identical repeat is answered from L1 (one upstream
//!    call for both).
//! 2. A purge drops the entry from L1 as well as the table — the repeat after
//!    it reaches the upstream again.
//! 3. `Cache-Control: no-cache` refreshes the stored answer, and the next
//!    plain request serves the refreshed body, not the one L1 held before.
//! 4. Rewriting one entry many times does not push the other scope's entry out
//!    of the bounded L1.
//! 5. A key's `off` attachment stops its team policy from applying.
//! 6. Deleting the team removes its stored answers: a team recreated under the
//!    same id, with the same `share: team` policy and so the same cache key,
//!    misses.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

const MASTER_KEY: &str = "response-cache-l1-master-key-0123456789";

struct MockUpstream {
    chat_calls: AtomicUsize,
}

async fn mock_chat(State(state): State<Arc<MockUpstream>>, Json(body): Json<Value>) -> Json<Value> {
    let n = state.chat_calls.fetch_add(1, Ordering::SeqCst) + 1;
    let prompt = body
        .pointer("/messages")
        .and_then(Value::as_array)
        .and_then(|msgs| msgs.last())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Json(json!({
        "id": format!("chatcmpl-mock-{n}"),
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": body.get("model").and_then(Value::as_str).unwrap_or("mock-chat"),
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": format!("call #{n} for {prompt}")},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 24, "completion_tokens": 12, "total_tokens": 36}
    }))
}

#[tokio::test]
async fn the_l1_cache_serves_drops_and_refreshes_like_the_table() {
    let upstream = Arc::new(MockUpstream {
        chat_calls: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .with_state(upstream.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let mock_addr = listener.local_addr().expect("mock addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let config = format!(
        r#"
routing:
  providers:
    - id: local-mock
      type: local
      region: local
      base_url: http://{mock_addr}
  models:
    - name: chat-model
      provider: local-mock
      upstream_model: mock-chat
tenancy:
  organizations:
    - id: org-l1
      name: L1 Org
  teams:
    - id: team-l1
      org: org-l1
      name: L1 Team
  users:
    - id: alice
      org: org-l1
      type: human
      email: alice@l1.example
      role: member
      teams: [team-l1]
"#
    );

    let gw = gateway::boot("response-cache-l1", &config, MASTER_KEY, &[]);
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let admin = |req: reqwest::RequestBuilder| req.bearer_auth(MASTER_KEY);

    // 1. A cache policy on the team.
    let create: Value = admin(http.post(format!("{}/admin/api/policies", gw.base)))
        .json(&json!({
            "name": "l1-cache",
            "kind": "cache",
            "ttl_seconds": 3600,
            "max_entries": 100,
            "share": "key"
        }))
        .send()
        .await
        .expect("create policy")
        .error_for_status()
        .expect("policy 2xx")
        .json()
        .await
        .expect("policy json");
    let policy_id = create["id"].as_str().expect("policy id");
    admin(http.post(format!(
        "{}/admin/api/policies/{policy_id}/activate",
        gw.base
    )))
    .json(&json!({}))
    .send()
    .await
    .expect("activate")
    .error_for_status()
    .expect("activate 2xx");
    admin(http.put(format!("{}/admin/api/teams/team-l1/cache-policy", gw.base)))
        .json(&json!({"policy": "l1-cache"}))
        .send()
        .await
        .expect("attach")
        .error_for_status()
        .expect("attach 2xx");

    // Two application keys of the team.
    let mut keys = Vec::new();
    for name in ["app", "other"] {
        let resp: Value = admin(http.post(format!("{}/admin/keys", gw.base)))
            .json(&json!({"team_id": "team-l1", "user_id": "alice", "name": name}))
            .send()
            .await
            .expect("create key")
            .error_for_status()
            .expect("key 2xx")
            .json()
            .await
            .expect("key json");
        keys.push((
            resp["id"].as_str().expect("key id").to_owned(),
            resp["key"].as_str().expect("plaintext key").to_owned(),
        ));
    }
    let (app_id, app_key) = keys[0].clone();
    let (other_id, other_key) = keys[1].clone();

    let ask = |key: &str, text: &str| {
        http.post(format!("{}/v1/chat/completions", gw.base))
            .bearer_auth(key)
            .json(&json!({
                "model": "chat-model",
                "messages": [{"role": "user", "content": text}]
            }))
    };
    let cache_header = |resp: &reqwest::Response| {
        resp.headers()
            .get("x-einfachllm-cache")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>")
            .to_owned()
    };
    let answer_of = |body: &Value| {
        body.pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let question = "How do I reset my password?";

    // 2. Miss, then an identical repeat served from L1.
    let r1 = ask(&app_key, question).send().await.expect("r1");
    assert_eq!(r1.status(), 200);
    assert_eq!(cache_header(&r1), "miss");
    let b1: Value = r1.json().await.expect("b1");
    let first = answer_of(&b1);
    assert_eq!(first, format!("call #1 for {question}"));
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 1);

    let r2 = ask(&app_key, question).send().await.expect("r2");
    assert_eq!(cache_header(&r2), "hit");
    let b2: Value = r2.json().await.expect("b2");
    assert_eq!(answer_of(&b2), first);
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 1);

    // 3. A purge drops L1 with the table: the repeat reaches the upstream.
    let purge: Value = admin(http.delete(format!(
        "{}/admin/api/keys/{app_id}/response-cache",
        gw.base
    )))
    .send()
    .await
    .expect("purge")
    .error_for_status()
    .expect("purge 2xx")
    .json()
    .await
    .expect("purge json");
    assert_eq!(purge["removed"], 1);
    let r3 = ask(&app_key, question).send().await.expect("r3");
    assert_eq!(cache_header(&r3), "miss");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 2);

    // 4. `no-cache` refreshes the entry; the next plain request serves the
    // refreshed answer, not the one L1 held before the refresh.
    let refreshed = ask(&app_key, question)
        .header("Cache-Control", "no-cache")
        .send()
        .await
        .expect("refresh");
    assert_eq!(cache_header(&refreshed), "bypass");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 3);
    let r4 = ask(&app_key, question).send().await.expect("r4");
    assert_eq!(cache_header(&r4), "hit");
    let b4: Value = r4.json().await.expect("b4");
    assert_eq!(answer_of(&b4), format!("call #3 for {question}"));
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 3);

    // 5. Rewriting one entry must not lose an unrelated hot entry.
    let other = ask(&other_key, question).send().await.expect("other");
    assert_eq!(cache_header(&other), "miss");
    let other_first: Value = other.json().await.expect("other json");
    let other_answer = answer_of(&other_first);
    for _ in 0..40 {
        ask(&app_key, question)
            .header("Cache-Control", "no-cache")
            .send()
            .await
            .expect("rewrite")
            .error_for_status()
            .expect("rewrite 2xx");
    }
    let other_hit = ask(&other_key, question).send().await.expect("other hit");
    assert_eq!(cache_header(&other_hit), "hit");
    let other_body: Value = other_hit.json().await.expect("other hit json");
    assert_eq!(answer_of(&other_body), other_answer);

    // 6. `off` on a key stops its team's policy from applying to it.
    admin(http.put(format!(
        "{}/admin/api/keys/{other_id}/cache-policy",
        gw.base
    )))
    .json(&json!({"policy": "off"}))
    .send()
    .await
    .expect("opt out")
    .error_for_status()
    .expect("opt out 2xx");
    let opted_out = ask(&other_key, question).send().await.expect("opted out");
    assert_eq!(cache_header(&opted_out), "<none>");
    let before = upstream.chat_calls.load(Ordering::SeqCst);
    let opted_out_again = ask(&other_key, question).send().await.expect("again");
    assert_eq!(cache_header(&opted_out_again), "<none>");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), before + 1);

    // 7. Deleting the team removes its stored answers. Switch the team to a
    // `share: team` policy first: its cache key names the team, not the key,
    // so a recreated team of the same id asking the same question computes
    // the very same key — the only way a leak of the deleted team's answers
    // could show. Then the two application keys are live, so the delete
    // needs `?cascade=true`.
    let team_policy: Value = admin(http.post(format!("{}/admin/api/policies", gw.base)))
        .json(&json!({
            "name": "l1-team",
            "kind": "cache",
            "ttl_seconds": 3600,
            "max_entries": 100,
            "share": "team"
        }))
        .send()
        .await
        .expect("create team policy")
        .error_for_status()
        .expect("team policy 2xx")
        .json()
        .await
        .expect("team policy json");
    let team_policy_id = team_policy["id"].as_str().expect("team policy id");
    admin(http.post(format!(
        "{}/admin/api/policies/{team_policy_id}/activate",
        gw.base
    )))
    .json(&json!({}))
    .send()
    .await
    .expect("activate team policy")
    .error_for_status()
    .expect("activate team policy 2xx");
    admin(http.put(format!("{}/admin/api/teams/team-l1/cache-policy", gw.base)))
        .json(&json!({"policy": "l1-team"}))
        .send()
        .await
        .expect("attach team policy")
        .error_for_status()
        .expect("attach team policy 2xx");
    let shared = ask(&app_key, question).send().await.expect("shared miss");
    assert_eq!(cache_header(&shared), "miss");
    let shared_hit = ask(&app_key, question).send().await.expect("shared hit");
    assert_eq!(
        cache_header(&shared_hit),
        "hit",
        "the team-shared answer is cached"
    );
    let before = upstream.chat_calls.load(Ordering::SeqCst);
    let deleted: Value =
        admin(http.delete(format!("{}/admin/api/teams/team-l1?cascade=true", gw.base)))
            .send()
            .await
            .expect("delete team")
            .error_for_status()
            .expect("delete 2xx")
            .json()
            .await
            .expect("delete json");
    assert_eq!(deleted["id"], "team-l1");
    assert_eq!(deleted["revoked_keys"], 2);

    // The keys went with the team, so they can no longer authenticate.
    let after_delete = ask(&app_key, question).send().await.expect("after delete");
    assert_eq!(
        after_delete.status(),
        401,
        "a key of a deleted team must not authenticate"
    );

    // Recreate the team under the same id and ask the same question with a
    // fresh key. If the delete had left the answers behind, this would be a
    // hit replaying the deleted team's answer.
    admin(http.post(format!("{}/admin/api/teams", gw.base)))
        .json(&json!({"id": "team-l1", "org": "org-l1", "name": "L1 Team Again"}))
        .send()
        .await
        .expect("recreate team")
        .error_for_status()
        .expect("recreate team 2xx");
    // The delete removed the memberships, so the key needs one again. This is
    // a full replace: `teams` maps a team id to its role.
    admin(http.put(format!("{}/admin/api/users/alice/teams", gw.base)))
        .json(&json!({"teams": {"team-l1": "member"}}))
        .send()
        .await
        .expect("recreate membership")
        .error_for_status()
        .expect("recreate membership 2xx");
    let reborn_key: Value = admin(http.post(format!("{}/admin/keys", gw.base)))
        .json(&json!({"team_id": "team-l1", "user_id": "alice", "name": "reborn"}))
        .send()
        .await
        .expect("recreate key")
        .error_for_status()
        .expect("recreate key 2xx")
        .json()
        .await
        .expect("recreate key json");
    let reborn_secret = reborn_key["key"].as_str().expect("reborn plaintext key");
    // The team lost its attachment with the delete, so the cache is off and
    // the request carries no verdict at all. Put the policy back: what this
    // pins is that a reused id does not serve the deleted team's answers, and
    // that needs the cache to apply again.
    admin(http.put(format!("{}/admin/api/teams/team-l1/cache-policy", gw.base)))
        .json(&json!({"policy": "l1-team"}))
        .send()
        .await
        .expect("re-attach")
        .error_for_status()
        .expect("re-attach 2xx");
    let reborn = ask(reborn_secret, question).send().await.expect("reborn");
    assert_eq!(reborn.status(), 200);
    assert_eq!(
        cache_header(&reborn),
        "miss",
        "a reused team id must not be served the deleted team's answers"
    );
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), before + 1);

    mock_handle.abort();
}
