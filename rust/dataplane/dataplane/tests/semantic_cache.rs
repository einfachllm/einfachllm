//! End-to-end POC test for two-stage caching (L1/L2 exact -> semantic) on
//! `/v1/chat/completions` against the real `einfachllm` binary.
//!
//! Spawns a local mock OpenAI server that serves both `/v1/chat/completions`
//! and `/v1/embeddings` (with deterministic topic-clustered embeddings and
//! call counters), then proves:
//! 1. First query -> `miss` (1 chat call, 1 embed call).
//! 2. Identical query -> `hit` (0 new chat calls, 0 new embed calls: exact-first).
//! 3. Paraphrased query -> `semantic-hit` with `x-einfachllm-cache-similarity`
//!    (0 new chat calls, 1 new embed call, same cached answer).
//! 4. Same paraphrase under a different system prompt -> `miss` (hard
//!    `context_hash` partition prevents cross-prompt poisoning).
//! 5. Unrelated query -> `miss` (below cosine similarity threshold).
//! 6. `DELETE /admin/api/teams/{team}/response-cache` clears both DB and L1.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

const MASTER_KEY: &str = "semantic-cache-poc-master-key-0123456789";

struct MockUpstream {
    chat_calls: AtomicUsize,
    embed_calls: AtomicUsize,
}

async fn mock_chat(State(state): State<Arc<MockUpstream>>, Json(body): Json<Value>) -> Json<Value> {
    let n = state.chat_calls.fetch_add(1, Ordering::SeqCst) + 1;
    let prompt = body
        .pointer("/messages")
        .and_then(Value::as_array)
        .and_then(|msgs| msgs.last())
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let answer = if prompt.to_ascii_lowercase().contains("password") {
        format!("Use the Forgot Password link (call #{n}).")
    } else {
        format!("Answer #{n} for: {prompt}")
    };
    Json(json!({
        "id": format!("chatcmpl-mock-{n}"),
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": body.get("model").and_then(Value::as_str).unwrap_or("mock-chat"),
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": answer},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 24, "completion_tokens": 12, "total_tokens": 36}
    }))
}

async fn mock_embeddings(
    State(state): State<Arc<MockUpstream>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    state.embed_calls.fetch_add(1, Ordering::SeqCst);
    let input = body
        .get("input")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    // Deterministic 4D embeddings: password-reset paraphrases cluster tightly
    // (cosine > 0.99), while unrelated topics are orthogonal.
    let vec: [f32; 4] = if input.contains("password") && input.contains("reset") {
        if input.contains("forgot") {
            [0.95, 0.30, 0.05, 0.02]
        } else {
            [0.96, 0.27, 0.04, 0.01]
        }
    } else if input.contains("capital") || input.contains("france") {
        [0.02, 0.05, 0.98, 0.15]
    } else {
        [0.01, 0.02, 0.05, 0.99]
    };
    Json(json!({
        "object": "list",
        "data": [{"object": "embedding", "index": 0, "embedding": vec}],
        "model": body.get("model").and_then(Value::as_str).unwrap_or("mock-embed"),
        "usage": {"prompt_tokens": 6, "total_tokens": 6}
    }))
}

#[tokio::test]
async fn semantic_cache_two_stage_e2e() {
    let upstream = Arc::new(MockUpstream {
        chat_calls: AtomicUsize::new(0),
        embed_calls: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .route("/v1/embeddings", post(mock_embeddings))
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
    - name: embed-model
      provider: local-mock
      upstream_model: mock-embed
      capabilities: [embeddings]
tenancy:
  organizations:
    - id: org-sem
      name: Semantic Org
  teams:
    - id: team-sem
      org: org-sem
      name: Semantic Team
  users:
    - id: alice
      org: org-sem
      type: human
      email: alice@sem.example
      role: member
      teams: [team-sem]
"#
    );

    let gw = gateway::boot("semantic-cache", &config, MASTER_KEY, &[]);
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let admin = |req: reqwest::RequestBuilder| req.bearer_auth(MASTER_KEY);

    // 1. Create and activate a semantic cache policy.
    let create: Value = admin(http.post(format!("{}/admin/api/policies", gw.base)))
        .json(&json!({
            "name": "faq-semantic",
            "kind": "cache",
            "ttl_seconds": 3600,
            "max_entries": 100,
            "share": "team",
            "semantic": {
                "embedding_model": "embed-model",
                "similarity_threshold": 0.92,
                "max_embed_chars": 2000,
                "max_temperature": 0.3
            }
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

    // 2. Attach to team-sem and issue an API key for alice.
    admin(http.put(format!("{}/admin/api/teams/team-sem/cache-policy", gw.base)))
        .json(&json!({"policy": "faq-semantic"}))
        .send()
        .await
        .expect("attach")
        .error_for_status()
        .expect("attach 2xx");

    let key_resp: Value = admin(http.post(format!("{}/admin/keys", gw.base)))
        .json(&json!({
            "team_id": "team-sem",
            "user_id": "alice",
            "name": "sem-app"
        }))
        .send()
        .await
        .expect("create key")
        .error_for_status()
        .expect("key 2xx")
        .json()
        .await
        .expect("key json");
    let api_key = key_resp["key"].as_str().expect("plaintext api key");

    let ask = |system: &str, user: &str| {
        http.post(format!("{}/v1/chat/completions", gw.base))
            .bearer_auth(api_key)
            .json(&json!({
                "model": "chat-model",
                "temperature": 0.0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user}
                ]
            }))
    };

    // Call 1: cold miss -> 1 chat call, 1 embed call.
    let r1 = ask("Answer briefly.", "How do I reset my password?")
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers().get("x-einfachllm-cache").unwrap(), "miss");
    let b1: Value = r1.json().await.expect("b1");
    let ans1 = b1["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(ans1.contains("call #1"), "unexpected ans1: {ans1}");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.embed_calls.load(Ordering::SeqCst), 1);

    // Call 2: exact repeat -> L1 exact hit, ZERO new embed calls, ZERO new chat calls!
    let r2 = ask("Answer briefly.", "How do I reset my password?")
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), 200);
    assert_eq!(r2.headers().get("x-einfachllm-cache").unwrap(), "hit");
    assert!(r2.headers().get("x-einfachllm-cache-similarity").is_none());
    let b2: Value = r2.json().await.expect("b2");
    assert_eq!(
        b2["choices"][0]["message"]["content"].as_str().unwrap(),
        ans1
    );
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.embed_calls.load(Ordering::SeqCst), 1);

    // Call 3: semantic paraphrase -> semantic-hit! 0 new chat calls, 1 new embed call.
    let r3 = ask(
        "Answer briefly.",
        "I forgot my password, how can I reset it?",
    )
    .send()
    .await
    .expect("r3");
    assert_eq!(r3.status(), 200);
    assert_eq!(
        r3.headers().get("x-einfachllm-cache").unwrap(),
        "semantic-hit"
    );
    let sim: f32 = r3
        .headers()
        .get("x-einfachllm-cache-similarity")
        .expect("similarity header")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(sim >= 0.92, "expected similarity >= 0.92, got {sim}");
    let b3: Value = r3.json().await.expect("b3");
    assert_eq!(
        b3["choices"][0]["message"]["content"].as_str().unwrap(),
        ans1
    );
    assert_eq!(b3["usage"]["total_tokens"], 0);
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.embed_calls.load(Ordering::SeqCst), 2);

    // Call 4: same paraphrase, DIFFERENT system prompt -> must MISS (context_hash isolation).
    let r4 = ask(
        "Answer in German.",
        "I forgot my password, how can I reset it?",
    )
    .send()
    .await
    .expect("r4");
    assert_eq!(r4.status(), 200);
    assert_eq!(r4.headers().get("x-einfachllm-cache").unwrap(), "miss");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 2);

    // Call 5: unrelated question -> below threshold -> MISS.
    let r5 = ask("Answer briefly.", "What is the capital of France?")
        .send()
        .await
        .expect("r5");
    assert_eq!(r5.status(), 200);
    assert_eq!(r5.headers().get("x-einfachllm-cache").unwrap(), "miss");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 3);

    // Call 6: purge team cache -> clears both DB and L1 -> paraphrase now misses.
    admin(http.delete(format!(
        "{}/admin/api/teams/team-sem/response-cache",
        gw.base
    )))
    .send()
    .await
    .expect("purge")
    .error_for_status()
    .expect("purge 2xx");

    let r6 = ask(
        "Answer briefly.",
        "I forgot my password, how can I reset it?",
    )
    .send()
    .await
    .expect("r6");
    assert_eq!(r6.status(), 200);
    assert_eq!(r6.headers().get("x-einfachllm-cache").unwrap(), "miss");
    assert_eq!(upstream.chat_calls.load(Ordering::SeqCst), 4);

    mock_handle.abort();
}
