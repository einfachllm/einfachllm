//! End-to-end test of streamed answers filling the response cache, against
//! the real `einfachllm` binary and a mock upstream that counts its calls.
//!
//! A streamed answer is stored only when its stream reached its normal end.
//! Each case streams one question and asks it again: the repeat is a `hit`
//! when the first answer was stored and a second upstream call when not.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

const MASTER_KEY: &str = "response-cache-stream-master-key-0123456789";
const SCRAPE_TOKEN: &str = "response-cache-stream-scrape-token";
const DONE: &str = "data: [DONE]\n\n";

#[derive(Default)]
struct Upstream {
    calls: AtomicUsize,
}

fn question(body: &Value) -> String {
    body.pointer("/messages/0/content")
        .map(|content| match content {
            Value::String(text) => text.clone(),
            other => other
                .pointer("/0/text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .unwrap_or_default()
}

/// An event stream of `events`; `broken` drops the connection after them,
/// `hanging` keeps it open without another byte.
fn sse(events: Vec<String>, broken: bool, hanging: bool) -> Response {
    let stream = async_stream::stream! {
        for event in events {
            yield Ok(Bytes::from(event));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if hanging {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        if broken {
            yield Err(std::io::Error::other("broken"));
        }
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

async fn mock_chat(State(up): State<Arc<Upstream>>, Json(body): Json<Value>) -> Response {
    let n = up.calls.fetch_add(1, Ordering::SeqCst) + 1;
    let asked = question(&body);
    let chunk = |delta: Value, finish: Value| {
        let event = json!({"id": format!("c{n}"), "object": "chat.completion.chunk",
            "created": 1_700_000_000, "model": "mock-chat",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
        format!("data: {event}\n\n")
    };
    let text = |content: &str| chunk(json!({"content": content}), Value::Null);
    let stop = chunk(json!({}), json!("stop"));
    let usage = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":24,\
                 \"completion_tokens\":12,\"total_tokens\":36}}\n\n"
        .to_owned();
    let mut events = vec![
        chunk(json!({"role": "assistant", "content": ""}), Value::Null),
        text(&format!("call #{n} ")),
        text(&format!("for {asked}")),
    ];
    match asked.as_str() {
        "tool" => events.push(chunk(
            json!({"tool_calls": [{"index": 0, "id": "t", "type": "function",
                   "function": {"name": "f", "arguments": "{}"}}]}),
            Value::Null,
        )),
        "huge" => events.extend((0..5).map(|_| text(&"x".repeat(64 * 1024)))),
        "error" => events.push("data: {\"error\":{\"message\":\"boom\"}}\n\n".to_owned()),
        _ => {}
    }
    match asked.as_str() {
        "broken" => return sse(events, true, false),
        "hang" => return sse(events, false, true),
        "truncated" => return sse(events, false, false),
        "length" => events.push(chunk(json!({}), json!("length"))),
        _ => events.push(stop),
    }
    events.extend([usage, DONE.to_owned()]);
    // "leaves at [DONE]": the upstream holds the connection open afterwards.
    sse(events, false, asked == "leaves at [DONE]")
}

async fn mock_messages(State(up): State<Arc<Upstream>>, Json(body): Json<Value>) -> Response {
    let n = up.calls.fetch_add(1, Ordering::SeqCst) + 1;
    let answer = format!("call #{n} for {}", question(&body));
    let mut events = vec![
        json!({"type": "message_start", "message": {"id": "m", "type": "message",
               "role": "assistant", "model": "mock-claude", "content": [],
               "usage": {"input_tokens": 24, "output_tokens": 1}}}),
        json!({"type": "content_block_start", "index": 0,
               "content_block": {"type": "text", "text": ""}}),
    ];
    for part in answer.split_inclusive(' ') {
        events.push(json!({"type": "content_block_delta", "index": 0,
                           "delta": {"type": "text_delta", "text": part}}));
    }
    events.extend([
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
               "usage": {"output_tokens": 12}}),
        json!({"type": "message_stop"}),
    ]);
    let events = events
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
        .collect();
    sse(events, false, false)
}

/// The `x-einfachllm-cache` verdict of a response.
fn verdict(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("x-einfachllm-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<none>")
        .to_owned()
}

/// The text of a streamed answer, as far as it got.
fn text_of(sse: &str) -> String {
    sse.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str::<Value>(data).ok())
        .filter_map(|event| {
            event
                .pointer("/choices/0/delta/content")?
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

struct Fixture {
    gw: gateway::Gateway,
    http: reqwest::Client,
    key: String,
    upstream: Arc<Upstream>,
}

impl Fixture {
    async fn boot() -> Fixture {
        let upstream = Arc::new(Upstream::default());
        let app = Router::new()
            .route("/v1/chat/completions", post(mock_chat))
            .route("/v1/messages", post(mock_messages))
            .with_state(upstream.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        // The failing streams get a provider each, so the breaker they trip
        // parks no other case.
        let config = format!(
            r#"
routing:
  providers:
    - {{id: plain, type: local, region: local, base_url: "http://{addr}"}}
    - {{id: breaks, type: local, region: local, base_url: "http://{addr}"}}
    - {{id: errors, type: local, region: local, base_url: "http://{addr}"}}
    - {{id: claude, type: local, region: local, protocol: anthropic, base_url: "http://{addr}"}}
  models:
    - {{name: chat-model, provider: plain, upstream_model: mock-chat}}
    - {{name: breaking-model, provider: breaks, upstream_model: mock-chat}}
    - {{name: erroring-model, provider: errors, upstream_model: mock-chat}}
    - {{name: claude-model, provider: claude, upstream_model: mock-claude}}
observability:
  exporters:
    prometheus: {{enabled: true, token: "${{SCRAPE_TOKEN}}"}}
tenancy:
  organizations:
    - {{id: org-s, name: Stream Org}}
  teams:
    - {{id: team-s, org: org-s, name: Stream Team}}
  users:
    - {{id: alice, org: org-s, type: human, email: alice@s.example, role: member, teams: [team-s]}}
"#
        );
        let gw = gateway::boot(
            "response-cache-stream",
            &config,
            MASTER_KEY,
            &[("SCRAPE_TOKEN", SCRAPE_TOKEN.to_owned())],
        );
        let http = gateway::client();
        gateway::wait_health(&http, &gw.base).await;
        let admin = |method: reqwest::Method, path: String, body: Value| {
            let request = http
                .request(method, format!("{}{path}", gw.base))
                .bearer_auth(MASTER_KEY)
                .json(&body);
            async move {
                let resp = request.send().await.expect("admin call");
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                assert!(status.is_success(), "{path}: {status} {text}");
                serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)
            }
        };
        let policy = admin(
            reqwest::Method::POST,
            "/admin/api/policies".into(),
            json!({"name": "s-cache", "kind": "cache", "ttl_seconds": 3600,
                   "max_entries": 100, "share": "key"}),
        )
        .await;
        let id = policy["id"].as_str().expect("policy id");
        admin(
            reqwest::Method::POST,
            format!("/admin/api/policies/{id}/activate"),
            json!({}),
        )
        .await;
        admin(
            reqwest::Method::PUT,
            "/admin/api/teams/team-s/cache-policy".into(),
            json!({"policy": "s-cache"}),
        )
        .await;
        let key = admin(
            reqwest::Method::POST,
            "/admin/keys".into(),
            json!({"team_id": "team-s", "user_id": "alice", "name": "app"}),
        )
        .await;
        let key = key["key"].as_str().expect("key").to_owned();
        Fixture {
            gw,
            http,
            key,
            upstream,
        }
    }

    fn ask(&self, model: &str, text: &str, stream: bool) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/v1/chat/completions", self.gw.base))
            .bearer_auth(&self.key)
            .json(&json!({"model": model, "stream": stream,
                          "messages": [{"role": "user", "content": text}]}))
    }

    /// Stream a question to its end, however that comes: the cache verdict
    /// and everything that arrived.
    async fn stream(&self, model: &str, text: &str) -> (String, String) {
        let mut resp = self.ask(model, text, true).send().await.expect("stream");
        assert_eq!(resp.status(), 200, "{model}: {text}");
        let verdict = verdict(&resp);
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            body.extend_from_slice(&chunk);
        }
        (verdict, String::from_utf8(body).expect("utf-8"))
    }

    /// Stream until `until` has arrived, then hang up.
    async fn leave(&self, text: &str, until: &str) {
        let mut resp = self.ask("chat-model", text, true).send().await.unwrap();
        let mut body = String::new();
        while !body.contains(until) {
            let chunk = resp.chunk().await.expect("chunk").expect("more");
            body.push_str(&String::from_utf8_lossy(&chunk));
        }
    }

    fn calls(&self) -> usize {
        self.upstream.calls.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn a_streamed_answer_is_stored_only_when_it_ended_normally() {
    let f = Fixture::boot().await;

    // A whole answer, from an OpenAI and from an Anthropic upstream: the
    // repeat is a hit, streamed or not, with the same text.
    for model in ["chat-model", "claude-model"] {
        let before = f.calls();
        let (first, sse) = f.stream(model, "plain").await;
        assert_eq!(first, "miss", "{model}");
        assert!(sse.ends_with(DONE), "{model}: {sse}");
        let answer = text_of(&sse);
        assert_eq!(answer, format!("call #{} for plain", before + 1));

        let (again, replay) = f.stream(model, "plain").await;
        assert_eq!(again, "hit", "{model}");
        assert_eq!(text_of(&replay), answer);
        let resp = f.ask(model, "plain", false).send().await.unwrap();
        assert_eq!(verdict(&resp), "hit", "{model}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["object"], "chat.completion");
        assert_eq!(body["choices"][0]["message"]["content"], answer.as_str());
        assert_eq!(f.calls(), before + 1, "{model}");
    }
    // What the hits saved is what the streams were metered at: 24 + 12
    // tokens each, two hits per model.
    let metrics = f
        .http
        .get(format!("{}/metrics", f.gw.base))
        .bearer_auth(SCRAPE_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for model in ["chat-model", "claude-model"] {
        let line = format!("einfachllm_response_cache_saved_tokens_total{{model=\"{model}\"}} 72");
        assert!(metrics.contains(&line), "{line} missing in {metrics}");
    }

    // Everything that is not a plain answer with a normal end.
    for (model, text) in [
        ("chat-model", "length"),
        ("chat-model", "truncated"),
        ("chat-model", "tool"),
        ("chat-model", "huge"),
        ("breaking-model", "broken"),
        ("erroring-model", "error"),
    ] {
        let before = f.calls();
        let (_, sse) = f.stream(model, text).await;
        // The client still gets all there was.
        assert!(text_of(&sse).starts_with(&format!("call #{} for {text}", before + 1)));
        if text == "huge" {
            assert!(text_of(&sse).len() > 5 * 64 * 1024);
            assert!(sse.ends_with(DONE));
        }
        let (again, _) = f.stream(model, text).await;
        assert_eq!(again, "miss", "{text}");
        assert_eq!(f.calls(), before + 2, "{text}");
    }

    // `no-store` keeps a streamed answer out as well; `no-cache` stores it.
    for (directive, expected) in [("no-store", "miss"), ("no-cache", "hit")] {
        let resp = f
            .ask("chat-model", directive, true)
            .header("Cache-Control", directive)
            .send()
            .await
            .unwrap();
        assert_eq!(verdict(&resp), "bypass");
        resp.bytes().await.unwrap();
        assert_eq!(f.stream("chat-model", directive).await.0, expected);
    }

    // The client goes away in the middle: nothing is stored. The pause is
    // for the gateway to notice, so a wrong write would have landed.
    f.leave("hang", "for hang").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let resp = f.ask("chat-model", "hang", true).send().await.unwrap();
    assert_eq!(verdict(&resp), "miss");
    drop(resp);

    // The client hangs up on `[DONE]`, as SDKs do: it had the whole answer.
    f.leave("leaves at [DONE]", DONE).await;
    let before = f.calls();
    let mut last = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        // A miss is dropped before its own `[DONE]`, so it stores nothing.
        let resp = f
            .ask("chat-model", "leaves at [DONE]", true)
            .send()
            .await
            .unwrap();
        last = verdict(&resp);
        if last == "hit" {
            break;
        }
    }
    assert_eq!(last, "hit", "{} more upstream calls", f.calls() - before);
}
