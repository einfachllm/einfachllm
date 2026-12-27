//! `claude_login_passthrough`, against the real binary: Claude Code signed in
//! to a Claude plan talks to Anthropic through the gateway. The gateway key
//! decides everything here, the login reaches the marked provider and nothing
//! else — no other provider, no database row, no log line — and what
//! Anthropic says about the plan comes back to its owner unchanged.

#[path = "support/gateway.rs"]
mod gateway;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::Row;

const MASTER_KEY: &str = "claude-login-master-key-0123456789abcdef";
const LOGIN: &str = "sk-ant-oat01-alice-secret-login";
const LIMITED: &str = "sk-ant-oat01-bob-is-out-of-quota";
const BETA: &str = "claude-code-20250219,oauth-2025-04-20";
const SESSION: &str = "f353b0cb-ee3d-41c6-9d00-c1ba13a546e0";
const LIMIT_BODY: &str =
    r#"{"type":"error","error":{"type":"rate_limit_error","message":"plan limit"},"extra":1}"#;

#[derive(Default)]
struct Upstream {
    calls: Mutex<Vec<(String, HeaderMap, Value)>>,
}

impl Upstream {
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    fn last(&self) -> (String, HeaderMap, Value) {
        self.calls.lock().unwrap().last().cloned().expect("a call")
    }
}

async fn anthropic(
    State(up): State<Arc<Upstream>>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let limited = header(&headers, "authorization") == format!("Bearer {LIMITED}");
    let stream = body["stream"] == true;
    up.calls
        .lock()
        .unwrap()
        .push((uri.path().to_owned(), headers, body));
    if limited {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [
                ("content-type", "application/json"),
                ("retry-after", "7"),
                ("anthropic-ratelimit-unified-status", "rejected"),
            ],
            LIMIT_BODY,
        )
            .into_response();
    }
    let plan = [("anthropic-ratelimit-unified-status", "allowed")];
    if uri.path().ends_with("count_tokens") {
        return (plan, Json(json!({"input_tokens": 42}))).into_response();
    }
    if !stream {
        return (
            plan,
            Json(json!({
                "id": "m", "type": "message", "role": "assistant", "model": "claude-up",
                "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 5}
            })),
        )
            .into_response();
    }
    let events: String = [
        json!({"type": "message_start", "message": {"model": "claude-up", "usage": {"input_tokens": 10, "output_tokens": 1}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}}),
        json!({"type": "message_stop"}),
    ]
    .iter()
    .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
    .collect();
    (
        [
            ("content-type", "text/event-stream"),
            ("anthropic-ratelimit-unified-status", "allowed"),
        ],
        events,
    )
        .into_response()
}

fn header(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn upstream() -> (Arc<Upstream>, String) {
    let state = Arc::new(Upstream::default());
    let app = Router::new()
        .route("/v1/messages", post(anthropic))
        .route("/v1/messages/count_tokens", post(anthropic))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, base)
}

fn config(plan: &str, company: &str) -> String {
    format!(
        r#"
routing:
  providers:
    - {{id: plan, type: cloud, region: local, base_url: "{plan}", protocol: anthropic, claude_login_passthrough: true}}
    - {{id: company, type: cloud, region: local, base_url: "{company}", protocol: anthropic, api_key: "${{COMPANY_KEY}}"}}
  models:
    - {{name: claude, provider: plan, upstream_model: claude-up, subscription: true, input_price: 0, output_price: 0}}
    - {{name: paid, provider: company, upstream_model: claude-up, input_price: 1.0, output_price: 1.0}}
    - {{name: "claude-*", provider: plan, upstream_model: "claude-*", subscription: true, input_price: 0, output_price: 0}}
    - {{name: claude-company, provider: company, upstream_model: claude-up, input_price: 1.0, output_price: 1.0}}
  aliases:
    - {{name: either, targets: [claude, paid]}}
tenancy:
  organizations:
    - {{id: org, name: Org}}
  teams:
    - {{id: one, org: org, name: One, audit_content: true, allowed_models: [claude, paid, either, "claude-*"]}}
    - {{id: two, org: org, name: Two, allowed_models: [paid]}}
  users:
    - {{id: alice, org: org, type: human, email: alice@example.com, role: member, teams: [one, two]}}
"#
    )
}

struct Fixture {
    gw: gateway::Gateway,
    http: reqwest::Client,
    plan: Arc<Upstream>,
    company: Arc<Upstream>,
    db: PathBuf,
}

impl Fixture {
    async fn start(name: &str) -> Self {
        let (plan, plan_url) = upstream().await;
        let (company, company_url) = upstream().await;
        let db =
            std::env::temp_dir().join(format!("einfachllm-{name}-{}.db", uuid::Uuid::new_v4()));
        let gw = gateway::boot(
            name,
            &config(&plan_url, &company_url),
            MASTER_KEY,
            &[
                ("COMPANY_KEY", "company-key".to_owned()),
                ("DATABASE_URL", format!("sqlite://{}", db.display())),
            ],
        );
        let http = gateway::client();
        gateway::wait_health(&http, &gw.base).await;
        Fixture {
            gw,
            http,
            plan,
            company,
            db,
        }
    }

    async fn key(&self, team: &str) -> String {
        let body: Value = self
            .http
            .post(format!("{}/admin/keys", self.gw.base))
            .bearer_auth(MASTER_KEY)
            .json(&json!({"team_id": team, "user_id": "alice", "name": "k"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        ["key", "secret", "api_key"]
            .iter()
            .find_map(|field| body[*field].as_str())
            .unwrap_or_else(|| panic!("no secret in {body}"))
            .to_owned()
    }

    /// One request the way Claude Code sends it.
    async fn claude(
        &self,
        path: &str,
        key: &str,
        login: Option<&str>,
        model: &str,
        stream: bool,
    ) -> reqwest::Response {
        let user = json!({"device_id": "d", "session_id": SESSION}).to_string();
        let mut request = self
            .http
            .post(format!("{}{path}", self.gw.base))
            .header("x-einfachllm-api-key", key)
            .header("anthropic-beta", BETA)
            .header("user-agent", "claude-cli/2.1.358 (external, cli)")
            .header("x-app", "cli")
            .json(&json!({"model": model, "max_tokens": 16, "stream": stream,
                "metadata": {"user_id": user},
                "messages": [{"role": "user", "content": "what is in this repo"}]}));
        if let Some(login) = login {
            request = request.bearer_auth(login);
        }
        request.send().await.unwrap()
    }
}

#[tokio::test]
async fn the_login_reaches_anthropic_and_the_session_is_logged_without_it() {
    let f = Fixture::start("claude-login-served").await;
    let key = f.key("one").await;

    for stream in [false, true] {
        let answer = f
            .claude("/v1/messages", &key, Some(LOGIN), "claude", stream)
            .await;
        assert_eq!(answer.status(), 200);
        assert_eq!(
            header(answer.headers(), "anthropic-ratelimit-unified-status"),
            "allowed"
        );
        assert!(answer.text().await.unwrap().contains("ok"));
        let (_, sent, body) = f.plan.last();
        assert_eq!(header(&sent, "authorization"), format!("Bearer {LOGIN}"));
        assert_eq!(header(&sent, "anthropic-beta"), BETA);
        assert!(header(&sent, "user-agent").starts_with("claude-cli/"));
        assert_eq!(header(&sent, "x-app"), "cli");
        assert!(!sent.contains_key("x-api-key"));
        assert!(!sent.contains_key("x-einfachllm-api-key"));
        assert_eq!(body["model"], "claude-up");
    }
    let counted = f
        .claude(
            "/v1/messages/count_tokens",
            &key,
            Some(LOGIN),
            "claude",
            false,
        )
        .await;
    assert_eq!(counted.json::<Value>().await.unwrap()["input_tokens"], 42);
    let (path, sent, _) = f.plan.last();
    assert_eq!(path, "/v1/messages/count_tokens");
    assert_eq!(header(&sent, "authorization"), format!("Bearer {LOGIN}"));

    // The usage rows name the session and the agent, the opted-in team's
    // prompts are kept, and the login is in no byte of the database.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f.db.display()))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let (usage, prompts) = loop {
        let usage = sqlx::query("SELECT agent, session_id, provider_id, tokens_in, tokens_out, cost FROM usage_logs WHERE status = 'success'")
            .fetch_all(&pool).await.unwrap();
        let prompts = sqlx::query("SELECT prompt, response FROM inference_audit")
            .fetch_all(&pool)
            .await
            .unwrap();
        if usage.len() == 2 && prompts.len() == 2 {
            break (usage, prompts);
        }
        assert!(
            Instant::now() < deadline,
            "{} usage rows, {} prompts",
            usage.len(),
            prompts.len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for row in &usage {
        assert_eq!(row.get::<String, _>("agent"), "claude-cli");
        assert_eq!(row.get::<String, _>("session_id"), SESSION);
        assert_eq!(row.get::<String, _>("provider_id"), "plan");
        assert_eq!(row.get::<i64, _>("tokens_in"), 10);
        assert_eq!(row.get::<i64, _>("tokens_out"), 5);
        assert_eq!(row.get::<f64, _>("cost"), 0.0);
    }
    for row in &prompts {
        assert!(row
            .get::<String, _>("prompt")
            .contains("what is in this repo"));
        assert_eq!(row.get::<String, _>("response"), "ok");
    }
    pool.close().await;
    for suffix in ["", "-wal"] {
        let file = format!("{}{suffix}", f.db.display());
        let bytes = std::fs::read(&file).unwrap_or_default();
        let login = LOGIN.as_bytes();
        assert!(!bytes.windows(login.len()).any(|w| w == login), "{file}");
    }
}

#[tokio::test]
async fn the_gateway_key_decides_and_the_login_goes_nowhere_else() {
    let f = Fixture::start("claude-login-scope").await;
    let key = f.key("one").await;
    let messages = "/v1/messages";

    // Another provider keeps its own credential, login or not.
    let paid = f.claude(messages, &key, Some(LOGIN), "paid", false).await;
    assert_eq!(paid.status(), 200);
    let (_, sent, _) = f.company.last();
    assert_eq!(header(&sent, "x-api-key"), "company-key");
    assert!(!sent.contains_key("authorization"));

    // An alias over both: a login stays on the plan, no login stays off it.
    let (plan, company) = (f.plan.count(), f.company.count());
    assert_eq!(
        f.claude(messages, &key, Some(LOGIN), "either", false)
            .await
            .status(),
        200
    );
    assert_eq!((f.plan.count(), f.company.count()), (plan + 1, company));
    assert_eq!(
        f.claude(messages, &key, None, "either", false)
            .await
            .status(),
        200
    );
    assert_eq!((f.plan.count(), f.company.count()), (plan + 1, company + 1));

    let calls = f.plan.count();
    // No login, or something that is not one: refused, never forwarded.
    for login in [None, Some("sk-ant-api03-not-a-login"), Some(key.as_str())] {
        for path in [messages, "/v1/messages/count_tokens"] {
            let answer = f.claude(path, &key, login, "claude", false).await;
            assert_eq!(answer.status(), 400, "{path}");
            let body: Value = answer.json().await.unwrap();
            let message = body["error"]["message"].as_str().unwrap();
            assert!(message.contains("x-einfachllm-api-key"), "{message}");
        }
    }
    // Other surfaces have no login to forward.
    let chat = f
        .http
        .post(format!("{}/v1/chat/completions", f.gw.base))
        .bearer_auth(&key)
        .json(&json!({"model": "claude", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(chat.status(), 400);
    // A login is no gateway credential, and a bad key is not rescued by a
    // good one in `Authorization`.
    for (bad, bearer) in [("nope", LOGIN), ("nope", key.as_str()), ("", key.as_str())] {
        let answer = f.claude(messages, bad, Some(bearer), "claude", false).await;
        assert_eq!(answer.status(), 401);
    }
    // The key's own access rules hold.
    let outsider = f.key("two").await;
    let denied = f
        .claude(messages, &outsider, Some(LOGIN), "claude", false)
        .await;
    assert_eq!(denied.status(), 403);
    assert_eq!(f.plan.count(), calls, "nothing was sent");
}

#[tokio::test]
async fn a_wildcard_serves_every_claude_model_as_one_entry() {
    let f = Fixture::start("claude-login-wildcard").await;
    let key = f.key("one").await;
    let messages = "/v1/messages";

    // Any model id, asked of Anthropic by the name the client sent.
    for (model, stream) in [("claude-new-9", false), ("claude-other-1.5", true)] {
        let answer = f.claude(messages, &key, Some(LOGIN), model, stream).await;
        assert_eq!(answer.status(), 200, "{model}");
        let text = answer.text().await.unwrap();
        assert!(!text.contains("claude-*"), "{text}");
        assert_eq!(f.plan.last().2["model"], model);
    }
    let count = "/v1/messages/count_tokens";
    let counted = f
        .claude(count, &key, Some(LOGIN), "claude-new-9", false)
        .await;
    assert_eq!(counted.status(), 200);
    assert_eq!(f.plan.last().2["model"], "claude-new-9");

    // An entry of its own wins over the wildcard, and keeps its own access
    // rule: the wildcard is no way around it.
    let (plan, company) = (f.plan.count(), f.company.count());
    for path in [messages, count] {
        let own = f
            .claude(path, &key, Some(LOGIN), "claude-company", false)
            .await;
        assert_eq!(own.status(), 403, "{path}");
        // The wildcard is no model, and matches plain model ids only.
        for name in ["claude-*", "claude-", "claude-a b", "claude-a/../b"] {
            let answer = f.claude(path, &key, Some(LOGIN), name, false).await;
            let want = if name == "claude-*" { 404 } else { 403 };
            assert_eq!(answer.status(), want, "{path} {name}");
        }
        // Not granted to this team; no login; not a Claude name.
        let outsider = f.key("two").await;
        for (key, login, name, want) in [
            (&outsider, Some(LOGIN), "claude-new-9", 403),
            (&key, None, "claude-new-9", 400),
            (&key, Some(LOGIN), "gpt-9", 403),
        ] {
            let answer = f.claude(path, key, login, name, false).await;
            assert_eq!(answer.status(), want, "{path} {name}");
        }
    }
    assert_eq!(f.company.count(), company);
    assert_eq!(f.plan.count(), plan, "nothing was sent");

    // Counted under the entry, with the real model beside it.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f.db.display()))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let rows = sqlx::query("SELECT model, upstream_model FROM usage_logs WHERE status = 'success' ORDER BY upstream_model")
            .fetch_all(&pool).await.unwrap();
        if rows.len() == 2 {
            for (row, upstream) in rows.iter().zip(["claude-new-9", "claude-other-1.5"]) {
                assert_eq!(row.get::<String, _>("model"), "claude-*");
                assert_eq!(row.get::<String, _>("upstream_model"), upstream);
            }
            break;
        }
        assert!(Instant::now() < deadline, "{} usage rows", rows.len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pool.close().await;
}

#[tokio::test]
async fn one_users_plan_limit_is_theirs_alone() {
    let f = Fixture::start("claude-login-limit").await;
    let key = f.key("one").await;
    let company = f.company.count();
    for stream in [false, true] {
        let calls = f.plan.count();
        let answer = f
            .claude("/v1/messages", &key, Some(LIMITED), "either", stream)
            .await;
        assert_eq!(answer.status(), 429);
        assert_eq!(header(answer.headers(), "retry-after"), "7");
        assert_eq!(
            header(answer.headers(), "anthropic-ratelimit-unified-status"),
            "rejected"
        );
        assert_eq!(answer.text().await.unwrap(), LIMIT_BODY);
        assert_eq!(f.plan.count(), calls + 1, "no retry");
    }
    let counted = f
        .claude(
            "/v1/messages/count_tokens",
            &key,
            Some(LIMITED),
            "claude",
            false,
        )
        .await;
    assert_eq!(counted.status(), 429);
    assert_eq!(counted.text().await.unwrap(), LIMIT_BODY);
    assert_eq!(f.company.count(), company, "no spill to a paid provider");
    // The provider is not parked for the next caller.
    let next = f
        .claude("/v1/messages", &key, Some(LOGIN), "claude", false)
        .await;
    assert_eq!(next.status(), 200);
}
