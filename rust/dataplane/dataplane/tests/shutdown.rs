//! SIGTERM with a stream still open: the binary ends the stream after its
//! drain timeout, records what it cost and exits, instead of waiting for the
//! orchestrator to kill it with the usage unrecorded.
#![cfg(unix)]

#[path = "support/gateway.rs"]
mod gateway;

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};

const MASTER_KEY: &str = "shutdown-test-master-key-0123456789abcdef";

/// One delta, then an open connection without another byte.
async fn endless_chat() -> impl IntoResponse {
    let stream = async_stream::stream! {
        let chunk = json!({"id": "c1", "object": "chat.completion.chunk", "model": "mock",
            "choices": [{"index": 0, "delta": {"content": "hello"}, "finish_reason": null}]});
        yield Ok::<_, std::io::Error>(Bytes::from(format!("data: {chunk}\n\n")));
        tokio::time::sleep(Duration::from_secs(120)).await;
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_cut_by_shutdown_leaves_its_usage_row() {
    let app = Router::new().route("/v1/chat/completions", post(endless_chat));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let config = format!(
        r#"
routing:
  providers:
    - {{id: mock, type: local, region: local, base_url: "http://{addr}"}}
  models:
    - {{name: chat, provider: mock, upstream_model: mock, input_price: 1.0, output_price: 1.0}}
tenancy:
  organizations:
    - {{id: org-s, name: Org}}
  teams:
    - {{id: team-s, org: org-s, name: Team}}
  users:
    - {{id: alice, org: org-s, type: human, email: alice@s.example, role: member, teams: [team-s]}}
"#
    );
    let mut gw = gateway::boot(
        "shutdown",
        &config,
        MASTER_KEY,
        &[("DP_DRAIN_TIMEOUT_SECS", "1".to_owned())],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key: Value = http
        .post(format!("{}/admin/keys", gw.base))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"team_id": "team-s", "user_id": "alice", "name": "app"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut answer = http
        .post(format!("{}/v1/chat/completions", gw.base))
        .bearer_auth(key["key"].as_str().expect("key"))
        .json(&json!({"model": "chat", "stream": true, "max_tokens": 50,
                      "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert!(answer.status().is_success());
    let first = answer.chunk().await.unwrap().expect("a first chunk");
    assert!(String::from_utf8_lossy(&first).contains("hello"));

    let took = tokio::task::block_in_place(|| gw.terminate());
    assert!(took >= Duration::from_secs(1), "cut early: {took:?}");
    assert!(took < Duration::from_secs(15), "exited late: {took:?}");

    let rows: Vec<(String, i64, bool)> =
        sqlx::query_as("SELECT model, tokens_out, cost > 0 FROM usage_logs")
            .fetch_all(&gw.database().await)
            .await
            .unwrap();
    assert_eq!(rows, vec![("chat".to_owned(), 50, true)]);
}
