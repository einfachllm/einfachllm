//! A user's personal MCP connection serves only credentials whose secret that
//! user alone was given: a team admin who mints or rotates a member's key
//! acts under the deployment's connection, never under the member's.

#[path = "support/gateway.rs"]
mod gateway;

use axum::extract::Form;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE};
use serde_json::{json, Value};
use std::collections::HashMap;

const MASTER_KEY: &str = "personal-mcp-test-master-key-0123456789";
const PASSWORD: &str = "Personal-Mcp-Passw0rd!";

/// The token endpoint answers a token named after the authorization code.
async fn token(Form(form): Form<HashMap<String, String>>) -> Json<Value> {
    let code = form.get("code").map_or("none", String::as_str);
    Json(
        json!({"access_token": format!("token-of-{code}"), "token_type": "bearer", "expires_in": 3600}),
    )
}

/// An MCP server whose one tool answers the credential it was called with.
async fn mcp(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let Some(id) = body.get("id") else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match body["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake", "version": "1"},
        }),
        Some("tools/list") => json!({"tools": [
            {"name": "whoami", "inputSchema": {"type": "object"}},
        ]}),
        _ => json!({"content": [{
            "type": "text",
            "text": headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
        }]}),
    };
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

fn config(upstream: &str) -> String {
    format!(
        r#"
routing:
  providers:
    - {{id: local-test, type: local, region: local, base_url: "http://127.0.0.1:1"}}
  models:
    - {{name: test-model, provider: local-test, upstream_model: m}}
upstreams:
  mcp:
    servers:
      - id: crm
        region: local
        base_url: {upstream}/mcp
        auth:
          flow: authorization_code
          authorization_url: {upstream}/authorize
          token_url: {upstream}/token
          client_id: c
          client_secret: ${{TEST_MCP_CLIENT_SECRET}}
          redirect_url: http://127.0.0.1/admin/mcp/crm/oauth/callback
access:
  login:
    session_cookie_secure: false
tenancy:
  organizations:
    - {{id: acme, name: Acme}}
  teams:
    - {{id: eng, org: acme, name: Engineering}}
  users:
    - {{id: lead, org: acme, type: human, email: lead@acme.example, role: member, teams: [{{id: eng, role: team_admin}}]}}
    - {{id: alice, org: acme, type: human, email: alice@acme.example, role: member, teams: [eng]}}
"#
    )
}

struct Harness {
    gw: gateway::Gateway,
    client: reqwest::Client,
}

impl Harness {
    /// Run the authorization-code connect that starts at `path`, as `auth`.
    async fn connect(&self, path: &str, auth: (&str, &str), code: &str) {
        let start = self
            .client
            .get(format!("{}{path}", self.gw.base))
            .header(auth.0, auth.1)
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), 302, "connect {path}");
        let location = start.headers()[LOCATION].to_str().unwrap();
        let state = url::Url::parse(location)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let cookies: Vec<&str> = start
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next())
            .collect();
        let done = self
            .client
            .get(format!("{}/admin/mcp/crm/oauth/callback", self.gw.base))
            .query(&[("code", code), ("state", state.as_str())])
            .header(COOKIE, cookies.join("; "))
            .send()
            .await
            .unwrap();
        assert!(done.status().as_u16() < 400, "callback: {}", done.status());
    }

    async fn write(&self, path: &str, auth: (&str, &str), body: Value) -> Value {
        let resp = self
            .client
            .post(format!("{}{path}", self.gw.base))
            .header(auth.0, auth.1)
            .header("X-Requested-With", "einfachllm")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        resp.json().await.unwrap()
    }

    /// The credential the MCP server saw for a call with this gateway key.
    async fn seen_by_upstream(&self, key: &Value) -> String {
        let answer: Value = self
            .client
            .post(format!("{}/mcp", self.gw.base))
            .bearer_auth(key["key"].as_str().expect("key secret"))
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "crm__whoami", "arguments": {}},
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no tool result: {answer}"))
            .to_owned()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_key_its_user_holds_alone_uses_their_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/token", post(token))
        .route("/mcp", post(mcp));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let gw = gateway::boot(
        "personal-mcp",
        &config(&upstream),
        MASTER_KEY,
        &[("TEST_MCP_CLIENT_SECRET", "s".to_owned())],
    );
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;
    let alice_cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", PASSWORD).await;
    let lead_cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "lead", PASSWORD).await;
    let master_bearer = format!("Bearer {MASTER_KEY}");
    let (alice, lead) = (
        ("cookie", alice_cookie.as_str()),
        ("cookie", lead_cookie.as_str()),
    );
    let master = ("authorization", master_bearer.as_str());
    let h = Harness { gw, client };
    h.connect("/admin/mcp/crm/oauth/authorize", master, "deployment")
        .await;
    h.connect("/admin/mcp/crm/oauth/user/authorize", alice, "alice")
        .await;
    let (personal, shared) = ("Bearer token-of-alice", "Bearer token-of-deployment");

    let mint = |name: &str| json!({"name": name, "team_id": "eng", "user_id": "alice"});
    let own = h.write("/admin/keys", alice, mint("own")).await;
    assert_eq!(h.seen_by_upstream(&own).await, personal);
    let by_lead = h.write("/admin/keys", lead, mint("by-lead")).await;
    assert_eq!(h.seen_by_upstream(&by_lead).await, shared);
    let by_master = h.write("/admin/keys", master, mint("by-master")).await;
    assert_eq!(h.seen_by_upstream(&by_master).await, shared);

    // Rotating hands the secret to the caller: the lead's rotation takes the
    // connection away from the key, the user's own gives it back.
    let rotate = |key: &Value| format!("/admin/keys/{}/rotate", key["id"].as_str().unwrap());
    let taken = h.write(&rotate(&own), lead, json!({})).await;
    assert_eq!(h.seen_by_upstream(&taken).await, shared);
    let returned = h.write(&rotate(&taken), alice, json!({})).await;
    assert_eq!(h.seen_by_upstream(&returned).await, personal);
}
