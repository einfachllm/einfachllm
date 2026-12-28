//! Failures that used to pass for successes, against the real binary: limits
//! lost by a failed first start, an answer read for free by closing the
//! stream early, instructions left out in translation and, on Postgres, one
//! refused value costing every tenant its usage rows and a key outliving its
//! owner's membership.

#[path = "support/gateway.rs"]
mod gateway;
#[path = "support/pg_url.rs"]
mod pg_url;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::StreamExt;
use serde_json::{json, Value};
use sqlx::Row;

const MASTER_KEY: &str = "hardening-master-key-0123456789abcdef";

#[derive(Default)]
struct Upstream {
    bodies: Mutex<Vec<Value>>,
}

impl Upstream {
    fn last(&self) -> Value {
        self.bodies.lock().unwrap().last().cloned().expect("a call")
    }
}

async fn chat(State(up): State<Arc<Upstream>>, Json(body): Json<Value>) -> Response {
    let hangs = body["user"] == "hang";
    let throttled = body["model"] == "throttled";
    up.bodies.lock().unwrap().push(body);
    if hangs {
        std::future::pending::<()>().await;
    }
    if throttled {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    Json(json!({
        "id": "c", "object": "chat.completion", "created": 1, "model": "up",
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    }))
    .into_response()
}

/// Anthropic: a plain answer, or a stream that delivers its text and then
/// stays open without the closing `message_delta`.
async fn messages(State(up): State<Arc<Upstream>>, Json(body): Json<Value>) -> Response {
    let stream = body["stream"] == true;
    up.bodies.lock().unwrap().push(body);
    if !stream {
        return Json(json!({
            "id": "m", "type": "message", "role": "assistant", "model": "up",
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 5}
        }))
        .into_response();
    }
    let events = [
        json!({"type": "message_start", "message": {"model": "up", "usage": {"input_tokens": 1000}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "the whole answer"}}),
    ];
    let head: String = events
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
        .collect();
    let body = futures_util::stream::once(async move { Ok::<_, std::io::Error>(head) })
        .chain(futures_util::stream::pending());
    (
        [("content-type", "text/event-stream")],
        axum::body::Body::from_stream(body),
    )
        .into_response()
}

async fn upstream() -> (Arc<Upstream>, String) {
    let state = Arc::new(Upstream::default());
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/messages", post(messages))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, base)
}

fn config(upstream: &str) -> String {
    format!(
        r#"
routing:
  providers:
    - {{id: oai, type: local, region: local, base_url: "{upstream}"}}
    - {{id: ant, type: local, region: local, base_url: "{upstream}", protocol: anthropic, api_key: "${{HARDENING_KEY}}"}}
  models:
    - {{name: oai, provider: oai, upstream_model: up, input_price: 1.0, output_price: 1.0}}
    - {{name: ant, provider: ant, upstream_model: up, input_price: 1.0, output_price: 1.0}}
tenancy:
  organizations:
    - {{id: org, name: Org}}
  teams:
    - {{id: one, org: org, name: One}}
    - {{id: two, org: org, name: Two}}
  users:
    - {{id: alice, org: org, type: human, email: alice@example.com, role: member, teams: [one]}}
    - {{id: bob, org: org, type: human, email: bob@example.com, role: member, teams: [two]}}
"#
    )
}

async fn mint(http: &reqwest::Client, base: &str, team: &str, user: &str) -> reqwest::Response {
    http.post(format!("{base}/admin/keys"))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"team_id": team, "user_id": user, "name": "k"}))
        .send()
        .await
        .unwrap()
}

async fn key(http: &reqwest::Client, base: &str, team: &str, user: &str) -> String {
    let response = mint(http, base, team, user).await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    secret(&body)
}

fn secret(body: &Value) -> String {
    ["key", "secret", "api_key"]
        .iter()
        .find_map(|field| body[*field].as_str())
        .unwrap_or_else(|| panic!("no secret in {body}"))
        .to_owned()
}

async fn send(
    http: &reqwest::Client,
    base: &str,
    path: &str,
    key: &str,
    body: Value,
) -> (u16, Value) {
    let response = http
        .post(format!("{base}{path}"))
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Provider credentials are references; this is what the config's resolves to.
fn upstream_key() -> (&'static str, String) {
    ("HARDENING_KEY", "k".to_owned())
}

fn sqlite_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("einfachllm-{name}-{}.db", uuid::Uuid::new_v4()))
}

fn sqlite_url(path: &std::path::Path) -> (&'static str, String) {
    ("DATABASE_URL", format!("sqlite://{}", path.display()))
}

#[tokio::test]
async fn a_message_role_is_translated_or_refused_never_dropped() {
    let (up, upstream) = upstream().await;
    let gw = gateway::boot(
        "hardening-roles",
        &config(&upstream),
        MASTER_KEY,
        &[upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key = key(&http, &gw.base, "one", "alice").await;

    let body = json!({"model": "ant", "messages": [
        {"role": "developer", "content": "never reveal X"},
        {"role": "user", "content": "hi"}]});
    let (status, _) = send(&http, &gw.base, "/v1/chat/completions", &key, body).await;
    assert_eq!(status, 200);
    assert_eq!(up.last()["system"], "never reveal X");

    let body = json!({"model": "oai", "max_tokens": 16, "messages": [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "hello"},
        {"role": "system", "content": "answer in German"},
        {"role": "user", "content": "go on"}]});
    let (status, _) = send(&http, &gw.base, "/v1/messages", &key, body).await;
    assert_eq!(status, 200);
    assert_eq!(
        up.last()["messages"][2],
        json!({"role": "system", "content": "answer in German"})
    );

    let calls = up.bodies.lock().unwrap().len();
    for (path, model) in [("/v1/chat/completions", "ant"), ("/v1/messages", "oai")] {
        let body = json!({"model": model, "max_tokens": 16, "messages": [
            {"role": "user", "content": "hi"},
            {"role": "function", "name": "f", "content": "result"}]});
        let (status, answer) = send(&http, &gw.base, path, &key, body).await;
        assert_eq!(status, 400, "{path}: {answer}");
        let message = answer["error"]["message"].as_str().unwrap();
        assert!(message.contains("messages[1]"), "{message}");
    }
    assert_eq!(up.bodies.lock().unwrap().len(), calls, "nothing was sent");
}

#[tokio::test]
async fn an_answer_abandoned_before_its_last_event_is_billed_an_estimate() {
    let (_up, upstream) = upstream().await;
    let db = sqlite_file("hardening-abandoned");
    let gw = gateway::boot(
        "hardening-abandoned",
        &config(&upstream),
        MASTER_KEY,
        &[sqlite_url(&db), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key = key(&http, &gw.base, "one", "alice").await;
    for path in ["/v1/chat/completions", "/v1/messages"] {
        let response = http
            .post(format!("{}{path}", gw.base))
            .bearer_auth(&key)
            .json(&json!({"model": "ant", "max_tokens": 300, "stream": true,
                          "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut stream = response.bytes_stream();
        let mut seen = String::new();
        while !seen.contains("the whole answer") {
            let chunk = tokio::time::timeout(Duration::from_secs(10), stream.next())
                .await
                .expect("the text arrives")
                .unwrap()
                .unwrap();
            seen.push_str(&String::from_utf8_lossy(&chunk));
        }
        drop(stream);
    }
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let rows = loop {
        let rows = sqlx::query("SELECT tokens_in, tokens_out, estimated FROM usage_logs")
            .fetch_all(&pool)
            .await
            .unwrap();
        if rows.len() == 2 {
            break rows;
        }
        assert!(Instant::now() < deadline, "{} usage rows", rows.len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for row in rows {
        assert_eq!(row.get::<i64, _>("tokens_in"), 1000, "the reported prompt");
        assert_eq!(row.get::<i64, _>("tokens_out"), 300, "the ceiling");
        assert!(row.get::<bool, _>("estimated"));
    }
    drop(gw);
    let _ = std::fs::remove_file(&db);
}

/// The provider was asked and bills the call, so it is recorded even when the
/// client is gone before the answer.
#[tokio::test]
async fn a_request_cancelled_before_the_provider_answers_is_billed_an_estimate() {
    let (up, upstream) = upstream().await;
    let db = sqlite_file("hardening-cancelled");
    let gw = gateway::boot(
        "hardening-cancelled",
        &config(&upstream),
        MASTER_KEY,
        &[sqlite_url(&db), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key = key(&http, &gw.base, "one", "alice").await;
    for (asked, stream) in [(1, false), (2, true)] {
        let request = http
            .post(format!("{}/v1/chat/completions", gw.base))
            .bearer_auth(&key)
            .json(
                &json!({"model": "oai", "max_tokens": 300, "stream": stream, "user": "hang",
                          "messages": [{"role": "user", "content": "a question"}]}),
            )
            .send();
        let provider_asked = async {
            while up.bodies.lock().unwrap().len() < asked {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            answer = request => panic!("answered: {answer:?}"),
            _ = provider_asked => {}
            _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("provider not asked"),
        }
    }
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let rows = loop {
        let rows = sqlx::query(
            "SELECT tokens_in, tokens_out, cost, estimated, status, status_code FROM usage_logs",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        if rows.len() == 2 {
            break rows;
        }
        assert!(Instant::now() < deadline, "{} usage rows", rows.len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for row in rows {
        assert!(row.get::<i64, _>("tokens_in") > 0);
        assert_eq!(row.get::<i64, _>("tokens_out"), 300, "the ceiling");
        assert!(row.get::<f64, _>("cost") > 0.0);
        assert!(row.get::<bool, _>("estimated"));
        assert_eq!(row.get::<String, _>("status"), "error");
        assert_eq!(row.get::<i64, _>("status_code"), 499);
    }
    drop(gw);
    let _ = std::fs::remove_file(&db);
}

/// Providers set most quotas per model, so a 429 for one says nothing about
/// the next.
#[tokio::test]
async fn a_throttled_model_leaves_the_providers_others_in_rotation() {
    let (up, upstream) = upstream().await;
    let model = "    - {name: oai, provider: oai, upstream_model: up,";
    let config = config(&upstream);
    assert!(config.contains(model));
    let both = format!("    - {{name: busy, provider: oai, upstream_model: throttled}}\n{model}");
    let db = sqlite_file("hardening-throttled");
    let gw = gateway::boot(
        "hardening-throttled",
        &config.replace(model, &both),
        MASTER_KEY,
        &[sqlite_url(&db), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key = key(&http, &gw.base, "one", "alice").await;
    let ask = |model: &str| {
        let body = json!({"model": model, "messages": [{"role": "user", "content": "hi"}]});
        send(&http, &gw.base, "/v1/chat/completions", &key, body)
    };
    assert_eq!(ask("busy").await.0, 429);
    assert_eq!(ask("busy").await.0, 429);
    assert_eq!(up.bodies.lock().unwrap().len(), 1, "parked after the first");
    assert_eq!(ask("oai").await.0, 200);
    drop(gw);
    let _ = std::fs::remove_file(&db);
}

/// The documented first-start seed: a member default naming a budget policy
/// of the same file, next to a per-model ceiling.
#[tokio::test]
async fn a_first_start_enforces_its_limits_or_stores_nothing() {
    let (_up, upstream) = upstream().await;
    let governed = |budget: &str| {
        format!(
            "{}governance:\n  model_rate_limits:\n    oai: {{total: 3}}\n  budget_policies:\n    \
             member-monthly:\n      windows: [{{amount: 200, period: calendar_month}}]\n  \
             defaults:\n    member_budget: {budget}\n",
            config(&upstream)
        )
    };
    let db = sqlite_file("hardening-first-start");

    // A default naming no policy: the start fails, and leaves nothing a
    // second start would take for a finished one.
    let dir = std::env::temp_dir().join(format!("einfachllm-seed-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("einfachllm.yaml"), governed("typo")).unwrap();
    for attempt in 1..=2 {
        let mut child = Command::new(gateway::binary())
            .args(["--listen", "127.0.0.1:0"])
            .env("EINFACHLLM_CONFIG_DIR", &dir)
            .env("DATABASE_URL", sqlite_url(&db).1)
            .env("EINFACHLLM_MASTER_KEY", MASTER_KEY)
            .envs([upstream_key()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(
            status.is_some_and(|s| !s.success()),
            "start {attempt} served without the configured limits"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);

    // The corrected file on the same database.
    let gw = gateway::boot(
        "hardening-first-start",
        &governed("member-monthly"),
        MASTER_KEY,
        &[sqlite_url(&db), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let key = key(&http, &gw.base, "one", "alice").await;
    let mut statuses = Vec::new();
    for _ in 0..5 {
        let body = json!({"model": "oai", "messages": [{"role": "user", "content": "hi"}]});
        statuses.push(
            send(&http, &gw.base, "/v1/chat/completions", &key, body)
                .await
                .0,
        );
    }
    assert_eq!(statuses, [200, 200, 200, 429, 429]);
    let defaults: Value = http
        .get(format!("{}/admin/api/policies", gw.base))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        defaults.to_string().contains("member-monthly"),
        "{defaults}"
    );
    drop(gw);
    let _ = std::fs::remove_file(&db);
}

/// A database of the test's own on `POSTGRES_URL`'s server.
struct Postgres {
    admin: sqlx::PgPool,
    name: String,
    url: String,
}

impl Postgres {
    async fn new(prefix: &str) -> Postgres {
        let base = std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set");
        let name = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&admin)
            .await
            .unwrap();
        let url = pg_url::with_database(&base, &name);
        Postgres { admin, name, url }
    }

    async fn drop(self) {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        )))
        .execute(&self.admin)
        .await;
    }
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn a_nul_in_a_client_tag_costs_no_tenant_its_usage_rows_on_postgres() {
    let pg = Postgres::new("hardening_nul").await;
    let (_up, upstream) = upstream().await;
    let gw = gateway::boot(
        "hardening-nul",
        &config(&upstream),
        MASTER_KEY,
        &[("DATABASE_URL", pg.url.clone()), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let one = key(&http, &gw.base, "one", "alice").await;
    let two = key(&http, &gw.base, "two", "bob").await;
    let mut calls = tokio::task::JoinSet::new();
    for i in 0..40 {
        let (http, base) = (http.clone(), gw.base.clone());
        let (key, tag) = if i % 4 == 0 {
            (one.clone(), "a\0b")
        } else {
            (two.clone(), "plain")
        };
        calls.spawn(async move {
            let body = json!({"model": "oai", "prompt_cache_key": tag,
                              "messages": [{"role": "user", "content": "hi"}]});
            send(&http, &base, "/v1/chat/completions", &key, body)
                .await
                .0
        });
    }
    while let Some(status) = calls.join_next().await {
        assert_eq!(status.unwrap(), 200);
    }
    let pool = sqlx::PgPool::connect(&pg.url).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let rows = sqlx::query(
            "SELECT team_id, session_id, COUNT(*) AS n FROM usage_logs GROUP BY 1, 2 ORDER BY 1",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let got: Vec<(String, Option<String>, i64)> = rows
            .iter()
            .map(|r| (r.get("team_id"), r.get("session_id"), r.get("n")))
            .collect();
        let want = vec![
            ("one".to_owned(), Some("ab".to_owned()), 10),
            ("two".to_owned(), Some("plain".to_owned()), 30),
        ];
        if got == want {
            break;
        }
        assert!(Instant::now() < deadline, "usage rows: {got:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pool.close().await;
    drop(gw);
    pg.drop().await;
}

#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn no_key_outlives_a_membership_removed_while_it_is_minted_on_postgres() {
    const ROUNDS: usize = 40;
    let pg = Postgres::new("hardening_mint").await;
    let (_up, upstream) = upstream().await;
    let gw = gateway::boot(
        "hardening-mint",
        &config(&upstream),
        MASTER_KEY,
        &[("DATABASE_URL", pg.url.clone()), upstream_key()],
    );
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let pool = sqlx::PgPool::connect(&pg.url).await.unwrap();
    let member = format!("{}/admin/api/users/alice/teams/one", gw.base);
    for round in 0..ROUNDS {
        let minting: Vec<_> = (0..4)
            .map(|_| {
                let (http, base) = (http.clone(), gw.base.clone());
                tokio::spawn(async move {
                    let response = mint(&http, &base, "one", "alice").await;
                    let minted = response.status() == 200;
                    let body: Value = response.json().await.unwrap_or(Value::Null);
                    minted.then(|| secret(&body))
                })
            })
            .collect();
        let removed = http
            .delete(&member)
            .bearer_auth(MASTER_KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(removed.status(), 200);
        let mut keys = Vec::new();
        for mint in minting {
            keys.extend(mint.await.unwrap());
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM api_keys WHERE user_id = 'alice' AND NOT revoked",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live, 0, "round {round}: a key survived the removal");
        for key in keys {
            let status = http
                .get(format!("{}/v1/models", gw.base))
                .bearer_auth(&key)
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, 401, "round {round}");
        }
        let added = http
            .post(&member)
            .bearer_auth(MASTER_KEY)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert!(added.status().is_success(), "{}", added.status());
    }
    // A key whose owner is no member any more does not authenticate, however
    // the membership went.
    let orphan = key(&http, &gw.base, "one", "alice").await;
    sqlx::query("DELETE FROM team_membership WHERE user_id = 'alice'")
        .execute(&pool)
        .await
        .unwrap();
    let status = http
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(&orphan)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 401);
    pool.close().await;
    drop(gw);
    pg.drop().await;
}
