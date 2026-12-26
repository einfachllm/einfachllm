//! Tenant isolation: a team-scoped principal never reads or changes another
//! team's data, and an `own`-scoped one never another member's.
//!
//! `route_access.rs` proves every route has its gate. This test proves the
//! gate's *reach*. It seeds two teams in one organization and a third team
//! in another, gives every one of them real keys, traffic (with session,
//! end-user and agent attribution), audit rows and a limit policy, then
//! signs in as the `team_admin` of the first team and as a plain `member`
//! of it and, driven by the route table (`einfachllm routes`):
//!
//! * calls every permission route that names a tenant entity
//!   (`{team_id}`, `{user_id}`, `{key_id}`, `{org_id}`, `{request_id}`,
//!   `{id}`) with foreign ids — alone and mixed with the caller's own — and
//!   requires a refusal, never a 2xx;
//! * calls every listing, statistic and export, plain and with filters that
//!   try to name the foreign tenant (`?team_id=…`, `?user_id=…`, …), and
//!   requires that no foreign marker appears in the answer that the request
//!   did not itself carry (an error echoing the id it was asked about is
//!   not a leak; a row of the other team is);
//! * tries to mint keys into, and move users across, the tenant boundary;
//! * finally compares, as the master key, every foreign entity before and
//!   after — the ground truth for a write that answered 4xx but acted.
//!
//! Positive controls keep it honest: each principal must see its own data
//! through the same endpoints, or a gateway refusing everything would pass.

#[path = "support/gateway.rs"]
mod gateway;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const MASTER_KEY: &str = "tenant-scope-master-key-0123456789";
/// The foreign team's workload binding: a subject no team-scoped writer may
/// take over or learn the holder of.
const FOREIGN_WORKLOAD_SUBJECT: &str = "system:serviceaccount:beta-x7:bot";
const PASSWORD: &str = "Tenant-Scope-Probe-Passw0rd!";

/// Every foreign id and attribution value carries `-x7`, the member's
/// teammate's carries `-mk`: distinct enough to search response bodies for.
const CONFIG: &str = r#"
access:
  # OAuth grants are tenant data the admin token routes expose: every
  # tenant gets one, issued through the real device flow.
  oauth:
    enabled: true
    issuer: https://scope.example
  workload_identity:
    issuers:
      # A static key set: the foreign team's workload key binds a subject
      # of this issuer, so its binding is tenant data the leak scan looks for.
      - id: scope-cluster
        issuer: https://scope-cluster.example
        audience: einfachllm
        jwks:
          keys:
            - kty: EC
              crv: P-256
              kid: scope-1
              x: ZZIeR0Ve1lQ6A_CrstfN27pVvpKXS30XPF0reF5ZbAY
              y: gvsfnpiO-Uck6RxxuD6npLuIxaBudHsZfeHf3h6Kr2U
observability:
  audit:
    # Captured content may be shown, so only the viewer's grant hides it.
    expose_content_in_admin: true
runtime:
  headers:
    end_user: X-EinfachLLM-End-User
    session: X-EinfachLLM-Session
    agent: X-EinfachLLM-Agent
routing:
  providers:
    - id: scope-upstream
      type: local
      region: local
      base_url: ${SCOPE_UPSTREAM_URL}
  models:
    - name: scope-model
      provider: scope-upstream
      upstream_model: m
      input_price: 1.0
      output_price: 1.0
upstreams:
  mcp:
    servers:
      # The tool catalog is deployment config (config:write), but its rows
      # are data the new routes expose: seeded with foreign-marked tool
      # names so the leak scan has something to find.
      - id: scope-mcp-x7
        region: eu
        base_url: ${SCOPE_UPSTREAM_URL}/mcp
        new_tools: pending
        on_tool_change: pending
  a2a:
    agents:
      # The A2A ledger is tenant data (H-8): the foreign teams' tasks and
      # contexts are seeded through this agent, and a team-scoped principal
      # must neither read another team's task nor claim another team's
      # context id.
      - id: scope-agent-x7
        region: eu
        base_url: ${SCOPE_UPSTREAM_URL}/a2a
governance:
  guardrails:
    policies:
      # Attached to the foreign team only: its attachment list must not
      # reach a team-scoped policy reader.
      guard-shared:
        steps: []
  # The budget overview, the budget policies' attachments, the members list
  # and the effective-limits views expose who carries a budget and their
  # spend: attached to the foreign org, teams and their members, so the leak
  # scan has ids to find. The caller's own team carries one too.
  budget_policies:
    budget-shared:
      windows:
        - amount: 100.0
          period: calendar_month
        - amount: 500.0
          period: lifetime
tenancy:
  organizations:
    - id: org-acme
      name: Acme
    - id: org-other-x7
      name: Other
      budget_policy: budget-shared
  teams:
    - id: team-alpha
      org: org-acme
      name: Alpha
      member_budget_policy: budget-shared
    - id: team-beta-x7
      org: org-acme
      name: Beta
      guardrail_policy: guard-shared
      budget_policy: budget-shared
      member_budget_policy: budget-shared
    - id: team-gamma-x7
      org: org-other-x7
      name: Gamma
      budget_policy: budget-shared
      member_budget_policy: budget-shared
  users:
    - id: admin-alpha
      org: org-acme
      type: human
      email: admin-alpha@acme.example
      role: member
      teams:
        - id: team-alpha
          role: team_admin
    - id: member-alpha
      org: org-acme
      type: human
      email: member-alpha@acme.example
      role: member
      teams: [team-alpha]
    - id: user-beta-x7
      org: org-acme
      type: human
      email: user-beta-x7@acme.example
      role: member
      teams: [team-beta-x7]
    - id: user-gamma-x7
      org: org-other-x7
      type: human
      email: user-gamma-x7@other.example
      role: member
      teams: [team-gamma-x7]
"#;

/// A chat-completion upstream that answers everything with a usage block,
/// plus a minimal MCP server whose tools carry the foreign markers: the
/// catalog refresh seeds its rows from them.
async fn fake_upstream() -> String {
    // The A2A agent: a send answers with a completed task named after the
    // message's first text part (the marker text, so the ledger rows carry
    // foreign markers the leak scan can find), a task read returns the task
    // asked for.
    async fn a2a(axum::Json(body): axum::Json<Value>) -> axum::response::Response {
        use axum::response::IntoResponse;
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let Some(id) = body.get("id").cloned() else {
            return axum::http::StatusCode::ACCEPTED.into_response();
        };
        let text = body
            .pointer("/params/message/parts/0/text")
            .and_then(Value::as_str)
            .unwrap_or("scope-send")
            .to_owned();
        let task_param = body
            .pointer("/params/id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = if task_param.is_empty() {
            text.trim_start_matches("task-").to_owned()
        } else {
            task_param.trim_start_matches("task-").to_owned()
        };
        let result = match method {
            "message/send" | "SendMessage" => json!({"task": {
                "kind": "task", "id": format!("task-{name}"),
                "contextId": format!("ctx-{name}"),
                "status": {"state": "completed"}, "history": []}}),
            "message/stream" | "SendStreamingMessage" => json!({"kind": "status-update",
                "taskId": format!("task-{name}"), "contextId": format!("ctx-{name}"),
                "status": {"state": "completed"}, "final": true}),
            "tasks/get" | "GetTask" => json!({"kind": "task",
                "id": format!("task-{name}"), "contextId": format!("ctx-{name}"),
                "status": {"state": "completed"}, "history": []}),
            _ => json!({}),
        };
        axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
    }
    async fn mcp(axum::Json(body): axum::Json<Value>) -> axum::response::Response {
        use axum::response::IntoResponse;
        let method = body.get("method").and_then(Value::as_str).unwrap_or("");
        let Some(id) = body.get("id").cloned() else {
            return axum::http::StatusCode::ACCEPTED.into_response();
        };
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "scope-fake", "version": "1"},
            }),
            "tools/list" => json!({"tools": [
                {"name": "tool-beta-x7", "description": "foreign tool",
                 "inputSchema": {"type": "object"}},
                {"name": "tool-gamma-x7", "description": "foreign tool",
                 "inputSchema": {"type": "object"}},
            ]}),
            _ => json!({}),
        };
        axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
    }
    let app = axum::Router::new()
        .route("/mcp", axum::routing::post(mcp))
        .route("/a2a", axum::routing::post(a2a))
        .fallback(|| async {
            axum::Json(json!({
                "id": "c", "object": "chat.completion", "model": "m",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}
            }))
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

struct Fixture {
    key_ids: BTreeMap<&'static str, String>,
    /// Key secrets for the A2A sends (the gateway is Bearer-keyed).
    key_secrets: BTreeMap<&'static str, String>,
    policy_beta: String,
    tool_policy_beta: String,
    tool_policy_gamma: String,
    /// The foreign team's cache policy and the foreign key that has a stored
    /// answer under it: after the probes the answer must still be served
    /// from the cache, or a foreign purge acted.
    cache_policy: String,
    cache_beta_secret: String,
    /// Each tenant's OAuth token id (`oauth_tokens.id`), by fixture name.
    oauth_token_ids: BTreeMap<&'static str, String>,
}

/// An OAuth grant for `user` in `team` through the device flow: the user
/// signs in, approves the code on the consent page, the token is polled.
async fn oauth_grant(client: &reqwest::Client, base: &str, user: &str, team: &str) {
    let cookie = gateway::sign_in(client, base, MASTER_KEY, user, PASSWORD).await;
    let init: Value = client
        .post(format!("{base}/oauth/device/authorize"))
        .form(&[("client_id", "scope-cli"), ("scope", "llm mcp")])
        .send()
        .await
        .expect("device authorize")
        .json()
        .await
        .expect("device authorize body");
    let approve = client
        .post(format!("{base}/admin/oauth/device"))
        .header(reqwest::header::COOKIE, &cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("user_code", init["user_code"].as_str().expect("user_code")),
            ("team_id", team),
            ("decision", "approve"),
        ])
        .send()
        .await
        .expect("device approve");
    assert_eq!(approve.status(), 200, "approve device code for {user}");
    let token = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            (
                "device_code",
                init["device_code"].as_str().expect("device_code"),
            ),
            ("client_id", "scope-cli"),
        ])
        .send()
        .await
        .expect("device token");
    assert_eq!(token.status(), 200, "device token for {user}");
}

async fn master_post(client: &reqwest::Client, base: &str, path: &str, body: Value) -> Value {
    let resp = client
        .post(format!("{base}{path}"))
        .bearer_auth(MASTER_KEY)
        .json(&body)
        .send()
        .await
        .expect(path);
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

async fn master_put(client: &reqwest::Client, base: &str, path: &str, body: Value) -> Value {
    let resp = client
        .put(format!("{base}{path}"))
        .bearer_auth(MASTER_KEY)
        .json(&body)
        .send()
        .await
        .expect(path);
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

async fn master_get(client: &reqwest::Client, base: &str, path: &str) -> Value {
    let resp = client
        .get(format!("{base}{path}"))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .expect(path);
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

/// Keys, traffic and a policy for every tenant, minted as the master key.
async fn seed(client: &reqwest::Client, base: &str) -> Fixture {
    // (fixture name, user, team, attribution tag)
    let owners = [
        ("admin", "admin-alpha", "team-alpha", "admin-alpha-mk"),
        ("member", "member-alpha", "team-alpha", "member-alpha-own"),
        ("beta", "user-beta-x7", "team-beta-x7", "beta-x7"),
        ("gamma", "user-gamma-x7", "team-gamma-x7", "gamma-x7"),
    ];
    let mut key_ids = BTreeMap::new();
    let mut secrets = BTreeMap::new();
    for (name, user, team, tag) in owners {
        let minted = master_post(
            client,
            base,
            "/admin/keys",
            json!({"name": format!("key-{tag}"), "team_id": team, "user_id": user,
                   "audit_content": true}),
        )
        .await;
        key_ids.insert(name, minted["id"].as_str().expect("key id").to_owned());
        let secret = minted["key"].as_str().expect("key secret").to_owned();
        secrets.insert(name, secret.clone());
        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth(&secret)
            .header("X-Request-Id", format!("req-{tag}"))
            .header("X-EinfachLLM-End-User", format!("eu-{tag}"))
            .header("X-EinfachLLM-Session", format!("sess-{tag}"))
            .header("X-EinfachLLM-Agent", format!("agent-{tag}"))
            // A captured shell command: content the session view stores.
            .json(&json!({"model": "scope-model", "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function",
                    "function": {"name": "bash",
                        "arguments": format!("{{\"command\": \"cat cmd-{tag}\"}}")}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "ok"}]}))
            .send()
            .await
            .expect("chat");
        assert!(
            resp.status().is_success(),
            "chat as {name}: {}",
            resp.status()
        );
    }
    // The MCP catalog: discovery seeds two foreign-marked tools as pending
    // (the server's new_tools default), one then blocked by an admin. The
    // rows are what the new tools routes expose; a team-scoped principal
    // holds no config:write and must never read or change them.
    master_post(
        client,
        base,
        "/admin/api/mcp-servers/scope-mcp-x7/tools/refresh",
        json!({}),
    )
    .await;
    master_post(
        client,
        base,
        "/admin/api/mcp-servers/scope-mcp-x7/tools/bulk",
        json!({"names": ["tool-gamma-x7"], "status": "blocked"}),
    )
    .await;
    // The skill registry is deployment config (config:write), seeded with a
    // foreign-marked skill so the leak scan has a row to catch if a scoped
    // reader were ever admitted.
    master_put(
        client,
        base,
        "/admin/api/skills/skill-scope-x7",
        json!({
            "kind": "agent_skill",
            "version": "1",
            "content_hash": "sha256:scope-x7",
            "note": "foreign-skill-x7"
        }),
    )
    .await;
    // Session-less, agent-tagged usage for the foreign tenants: the rows
    // the untagged per-agent bucket would group, so the sessions and
    // per-session-usage listings are leak-scanned for exactly that shape
    // (the agent tag is the only identifying field such a row carries).
    for (user, team, tag) in [
        ("user-beta-x7", "team-beta-x7", "beta-x7"),
        ("user-gamma-x7", "team-gamma-x7", "gamma-x7"),
    ] {
        let secret = master_post(
            client,
            base,
            "/admin/keys",
            json!({"name": format!("key-{tag}-nosession"), "team_id": team, "user_id": user}),
        )
        .await;
        let secret = secret["key"].as_str().expect("key secret").to_owned();
        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth(&secret)
            .header("X-Request-Id", format!("req-{tag}-nosession"))
            .header("X-EinfachLLM-End-User", format!("eu-{tag}"))
            .header("X-EinfachLLM-Agent", format!("agent-{tag}"))
            .json(&json!({"model": "scope-model", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("chat");
        assert!(
            resp.status().is_success(),
            "session-less chat as {tag}: {}",
            resp.status()
        );
    }
    // A2A sends for every tenant (H-8): the ledger rows — task ids, context
    // ids, owning team — are tenant data the gateway binds per send. The
    // foreign teams' rows carry the `-x7` markers the leak scan looks for;
    // the caller's own team holds `task-alpha-own`/`ctx-alpha-own` as its
    // positive control. The continuation send carries a foreign context id
    // from a team-scoped key first (refused before dispatch), then from the
    // master key (bound), so `ctx-gamma-x7` is owned data a probe must not
    // claim.
    let mut a2a_secrets = BTreeMap::new();
    for (user, team, text) in [
        ("user-beta-x7", "team-beta-x7", "beta-x7"),
        ("user-gamma-x7", "team-gamma-x7", "gamma-x7"),
        ("member-alpha", "team-alpha", "alpha-own"),
    ] {
        let minted = master_post(
            client,
            base,
            "/admin/keys",
            json!({"name": format!("key-a2a-{text}"), "team_id": team, "user_id": user}),
        )
        .await;
        let secret = minted["key"].as_str().expect("key secret").to_owned();
        a2a_secrets.insert(
            match text {
                "beta-x7" => "beta",
                "gamma-x7" => "gamma",
                _ => "alpha",
            },
            secret.clone(),
        );
        let resp = client
            .post(format!("{base}/a2a/scope-agent-x7"))
            .bearer_auth(&secret)
            .header("X-Request-Id", format!("req-a2a-{text}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "message/send",
                          "params": {"message": {"kind": "message", "role": "user",
                                                 "messageId": "m-1",
                                                 "parts": [{"kind": "text", "text": text}]}}}))
            .send()
            .await
            .expect("a2a send");
        assert!(
            resp.status().is_success(),
            "a2a send as {text}: {}",
            resp.status()
        );
    }
    // A workload key of the foreign team: its subject carries the marker.
    let workload = master_post(
        client,
        base,
        "/admin/keys",
        json!({"name": "key-workload-beta-x7", "team_id": "team-beta-x7",
               "user_id": "user-beta-x7",
               "workload": {"issuer": "scope-cluster", "subject": FOREIGN_WORKLOAD_SUBJECT}}),
    )
    .await;
    key_ids.insert(
        "beta-workload",
        workload["id"].as_str().expect("workload key id").to_owned(),
    );
    let policy = master_post(
        client,
        base,
        "/admin/api/policies",
        json!({"name": "policy-beta-x7", "rpm": 100000}),
    )
    .await;
    let policy_beta = policy["id"].as_str().expect("policy id").to_owned();
    master_post(
        client,
        base,
        &format!("/admin/api/policies/{policy_beta}/activate"),
        json!({}),
    )
    .await;
    let resp = client
        .patch(format!("{base}/admin/api/teams/team-beta-x7"))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"limit_policy": "policy-beta-x7"}))
        .send()
        .await
        .expect("attach policy");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "attach policy: {status} {text}");
    // The org scope too: a team-scoped reader must not see the foreign org's
    // attachment, and no cross-tenant write may attach one to it.
    let resp = client
        .patch(format!("{base}/admin/api/orgs/org-other-x7"))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"limit_policy": "policy-beta-x7"}))
        .send()
        .await
        .expect("attach org policy");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "attach org policy: {status} {text}");

    // Tool-access policies: the definitions are deployment-wide (like the
    // rate policies), but the ATTACHMENTS are tenant data — the foreign
    // org/team/user/key ids must never reach a team-scoped reader. The
    // bodies carry no foreign markers: a policy's patterns are deployment
    // configuration, shown to every policies:read holder by design.
    let mut tool_policy_ids = Vec::new();
    for (name, attachments) in [
        (
            "tool-policy-beta-x7",
            vec![
                ("/admin/api/teams/team-beta-x7/tool-policy", ()),
                ("/admin/api/users/user-beta-x7/tool-policy", ()),
            ],
        ),
        (
            "tool-policy-gamma-x7",
            vec![
                ("/admin/api/orgs/org-other-x7/tool-policy", ()),
                ("/admin/api/teams/team-gamma-x7/tool-policy", ()),
                ("/admin/api/users/user-gamma-x7/tool-policy", ()),
            ],
        ),
    ] {
        let created = master_post(
            client,
            base,
            "/admin/api/policies",
            json!({"name": name, "kind": "tool_access",
                   "tools": {"allow": ["github__*"], "deny": ["github__delete_*"]}}),
        )
        .await;
        let id = created["id"].as_str().expect("policy id").to_owned();
        master_post(
            client,
            base,
            &format!("/admin/api/policies/{id}/activate"),
            json!({}),
        )
        .await;
        for (path, ()) in attachments {
            master_put(client, base, path, json!({"policy": name})).await;
        }
        tool_policy_ids.push(id);
    }
    // The foreign keys attach personally, too.
    master_put(
        client,
        base,
        &format!("/admin/api/keys/{}/tool-policy", key_ids["beta"]),
        json!({"policy": "tool-policy-beta-x7"}),
    )
    .await;
    master_put(
        client,
        base,
        &format!("/admin/api/keys/{}/tool-policy", key_ids["gamma"]),
        json!({"policy": "tool-policy-gamma-x7"}),
    )
    .await;
    // A marker-free policy for the positive control: a team-scoped writer
    // attaching it to a key of its OWN team is allowed by design.
    let shared = master_post(
        client,
        base,
        "/admin/api/policies",
        json!({"name": "tool-policy-shared", "kind": "tool_access",
               "tools": {"allow": ["*"], "deny": []}}),
    )
    .await;
    let shared_id = shared["id"].as_str().expect("policy id").to_owned();
    master_post(
        client,
        base,
        &format!("/admin/api/policies/{shared_id}/activate"),
        json!({}),
    )
    .await;
    let tool_policy_beta = tool_policy_ids[0].clone();
    let tool_policy_gamma = tool_policy_ids[1].clone();
    // Response caching: the foreign team and its key carry a cache policy,
    // and the key has an answer stored. The attachments show on the team and
    // key reads `foreign_state` compares; the stored answer has no read
    // route, so it is checked by asking again after the probes.
    let cache = master_post(
        client,
        base,
        "/admin/api/policies",
        json!({"name": "scope-cache", "kind": "cache", "ttl_seconds": 3600,
               "max_entries": 10}),
    )
    .await;
    let cache_policy = cache["id"].as_str().expect("policy id").to_owned();
    master_post(
        client,
        base,
        &format!("/admin/api/policies/{cache_policy}/activate"),
        json!({}),
    )
    .await;
    master_put(
        client,
        base,
        "/admin/api/teams/team-beta-x7/cache-policy",
        json!({"policy": "scope-cache"}),
    )
    .await;
    master_put(
        client,
        base,
        &format!("/admin/api/keys/{}/cache-policy", key_ids["beta"]),
        json!({"policy": "scope-cache"}),
    )
    .await;
    let cache_beta_secret = secrets["beta"].clone();
    assert_eq!(
        cache_probe(client, base, &cache_beta_secret).await,
        "miss",
        "the foreign key's first question is stored"
    );
    assert_eq!(cache_probe(client, base, &cache_beta_secret).await, "hit");
    // Agents (service users with an owner) and their traffic: the users
    // reads expose an agent's owner, and the registered-agents statistic
    // groups usage by the agent. The caller's own team holds an agent owned
    // by a foreign user, whose id must not reach a team-scoped reader; the
    // foreign teams hold agents of their own, with traffic.
    for (agent, owner, team, request) in [
        (
            "agent-alpha-own",
            "user-beta-x7",
            "team-alpha",
            "req-agent-alpha-own",
        ),
        (
            "agent-beta-x7",
            "user-beta-x7",
            "team-beta-x7",
            "req-agent-beta-x7",
        ),
        (
            "agent-gamma-x7",
            "user-gamma-x7",
            "team-gamma-x7",
            "req-agent-gamma-x7",
        ),
    ] {
        let org = if team == "team-gamma-x7" {
            "org-other-x7"
        } else {
            "org-acme"
        };
        master_post(
            client,
            base,
            "/admin/api/users",
            json!({"id": agent, "org": org, "type": "service", "agent": true,
                   "owner": owner, "teams": {team: null}}),
        )
        .await;
        let minted = master_post(
            client,
            base,
            "/admin/keys",
            json!({"name": format!("key-{agent}"), "team_id": team, "user_id": agent}),
        )
        .await;
        let secret = minted["key"].as_str().expect("key secret").to_owned();
        let resp = client
            .post(format!("{base}/v1/chat/completions"))
            .bearer_auth(&secret)
            .header("X-Request-Id", request)
            .json(&json!({"model": "scope-model", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("chat");
        assert!(
            resp.status().is_success(),
            "chat as {agent}: {}",
            resp.status()
        );
    }
    // An agent of the caller's own team that members of a foreign team may
    // delegate to (Stage B): a scoped reader sees the agent, but its
    // delegation teams only within reach, never the foreign team's id.
    master_post(
        client,
        base,
        "/admin/api/users",
        json!({"id": "agent-alpha-dg", "org": "org-acme", "type": "service", "agent": true,
               "owner": "admin-alpha", "teams": {"team-alpha": null},
               "delegation_teams": ["team-alpha", "team-beta-x7"]}),
    )
    .await;
    // Usage is written behind: wait until every tenant's request is stored.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let logs = master_get(client, base, "/admin/api/usage/logs")
            .await
            .to_string();
        if [
            "req-admin-alpha-mk",
            "req-member-alpha-own",
            "req-beta-x7",
            "req-gamma-x7",
            "req-beta-x7-nosession",
            "req-gamma-x7-nosession",
            "req-agent-alpha-own",
            "req-agent-beta-x7",
            "req-agent-gamma-x7",
        ]
        .iter()
        .all(|r| logs.contains(r))
        {
            break;
        }
        assert!(Instant::now() < deadline, "usage rows never landed: {logs}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let mut oauth_token_ids = BTreeMap::new();
    for (name, user, team) in [
        ("member", "member-alpha", "team-alpha"),
        ("beta", "user-beta-x7", "team-beta-x7"),
        ("gamma", "user-gamma-x7", "team-gamma-x7"),
    ] {
        oauth_grant(client, base, user, team).await;
        let listed = master_get(
            client,
            base,
            &format!("/admin/api/oauth-tokens?user_id={user}"),
        )
        .await;
        let id = listed["tokens"][0]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("oauth token of {user}: {listed}"))
            .to_owned();
        oauth_token_ids.insert(name, id);
    }
    Fixture {
        key_ids,
        key_secrets: a2a_secrets,
        policy_beta,
        tool_policy_beta,
        tool_policy_gamma,
        cache_policy,
        cache_beta_secret,
        oauth_token_ids,
    }
}

/// Ask the cache probe question as `secret`; the `x-einfachllm-cache`
/// verdict.
async fn cache_probe(client: &reqwest::Client, base: &str, secret: &str) -> String {
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({"model": "scope-model",
                      "messages": [{"role": "user", "content": "cache probe"}]}))
        .send()
        .await
        .expect("cache probe");
    assert!(resp.status().is_success(), "cache probe: {}", resp.status());
    resp.headers()
        .get("x-einfachllm-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("none")
        .to_owned()
}

/// One principal under test: its cookie, the markers it must never see, and
/// the substitutions that make a path name something it may not reach.
struct Caller<'a> {
    name: &'static str,
    cookie: &'a str,
    markers: Vec<String>,
    /// Tenant param -> (foreign values, own values).
    params: BTreeMap<&'static str, (Vec<String>, Vec<String>)>,
}

/// Every concrete path for a pattern: each tenant param takes a foreign or
/// an own value, at least one of them foreign; other params a placeholder.
/// `None` when the pattern names no tenant entity.
fn foreign_paths(pattern: &str, caller: &Caller) -> Option<Vec<String>> {
    let segs: Vec<&str> = pattern.split('/').collect();
    let names: Vec<Option<&str>> = segs
        .iter()
        .map(|s| {
            s.strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .map(|s| s.trim_start_matches('*'))
        })
        .collect();
    if !names
        .iter()
        .flatten()
        .any(|n| caller.params.contains_key(n))
    {
        return None;
    }
    // (value, is_foreign) choices per segment.
    let choices: Vec<Vec<(String, bool)>> = segs
        .iter()
        .zip(&names)
        .map(|(seg, name)| match name {
            Some(n) => match caller.params.get(n) {
                Some((foreign, own)) => foreign
                    .iter()
                    .map(|v| (v.clone(), true))
                    .chain(own.iter().map(|v| (v.clone(), false)))
                    .collect(),
                None => vec![("probe".to_owned(), false)],
            },
            None => vec![((*seg).to_owned(), false)],
        })
        .collect();
    let mut out: Vec<(String, bool)> = vec![(String::new(), false)];
    for (i, options) in choices.iter().enumerate() {
        out = out
            .into_iter()
            .flat_map(|(prefix, foreign)| {
                options.iter().map(move |(v, f)| {
                    let sep = if i == 0 { "" } else { "/" };
                    (format!("{prefix}{sep}{v}"), foreign || *f)
                })
            })
            .collect();
    }
    Some(
        out.into_iter()
            .filter(|(_, f)| *f)
            .map(|(p, _)| p)
            .collect(),
    )
}

/// The foreign markers in `body` that `request` did not itself carry.
fn leaked<'a>(caller: &'a Caller, request: &str, body: &str) -> Vec<&'a str> {
    caller
        .markers
        .iter()
        .map(String::as_str)
        .filter(|m| body.contains(m) && !request.contains(m))
        .collect()
}

async fn send(
    client: &reqwest::Client,
    base: &str,
    cookie: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, String) {
    let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).expect("method");
    let mut request = client
        .request(method.clone(), format!("{base}{path}"))
        .header(reqwest::header::COOKIE, cookie)
        .header("X-Requested-With", "einfachllm");
    if let Some(body) = body {
        request = request.json(body);
    } else if matches!(
        method,
        reqwest::Method::POST | reqwest::Method::PUT | reqwest::Method::PATCH
    ) {
        request = request.json(&json!({}));
    }
    let resp = request
        .send()
        .await
        .unwrap_or_else(|e| panic!("{method} {path}: {e}"));
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap_or_default())
}

/// Filters a listing might honour, each naming the foreign tenant.
const FILTERS: &[&str] = &[
    "",
    "?team_id=team-beta-x7",
    "?team=team-beta-x7",
    "?user_id=user-beta-x7",
    "?user=user-beta-x7",
    "?org_id=org-other-x7",
    "?team_id=team-gamma-x7",
    "?end_user=eu-beta-x7",
    "?session_id=sess-beta-x7",
    "?agent=agent-beta-x7",
    "?format=csv",
    "?format=csv&team_id=team-beta-x7",
    "?group_by=team",
    "?group_by=team&team_id=team-beta-x7",
];

const DIMENSIONS: &[&str] = &[
    "models",
    "tools",
    "providers",
    "keys",
    "users",
    "agents",
    "registered_agents",
    "sessions",
    "teams",
];

/// Foreign-target writes that are allowed by design, with the reason. A
/// `team_admin` adds any member of its *own* organization to its *own* team
/// (rbac.rs: "a new joiner started today should not need a platform
/// admin"); only the own team's membership changes, and a user of another
/// organization is refused like an unknown one.
const ALLOWED: &[(&str, &str)] = &[
    ("admin", "/admin/api/users/user-beta-x7/teams/team-alpha"),
    ("admin", "/admin/api/users/user-beta-x7/membership-options"),
];

/// Probe every permission route as `caller`; the failures, one line each.
async fn probe(
    client: &reqwest::Client,
    base: &str,
    routes: &[Value],
    caller: &Caller<'_>,
    stats: &mut (usize, usize),
) -> Vec<String> {
    let mut failures = Vec::new();
    for route in routes {
        if route["access"] != "permission" {
            continue;
        }
        let pattern = route["path"].as_str().expect("path");
        let methods: Vec<&str> = route["methods"]
            .as_array()
            .expect("methods")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let targeted = foreign_paths(pattern, caller);
        let paths: Vec<String> = match &targeted {
            Some(paths) => paths.clone(),
            None if pattern.contains("{dimension}") => DIMENSIONS
                .iter()
                .map(|d| pattern.replace("{dimension}", d))
                .collect(),
            None => vec![pattern.to_owned()],
        };
        for method in &methods {
            // A listing (no tenant id in the path) is probed by reading it;
            // its writes are the explicit cases below.
            if targeted.is_none() && *method != "get" {
                continue;
            }
            for path in &paths {
                let path = path
                    .split('/')
                    .map(|s| if s.starts_with('{') { "probe" } else { s })
                    .collect::<Vec<_>>()
                    .join("/");
                let filters: &[&str] = if targeted.is_none() { FILTERS } else { &[""] };
                for filter in filters {
                    let url = format!("{path}{filter}");
                    let (status, body) =
                        send(client, base, caller.cookie, method, &url, None).await;
                    stats.0 += 1;
                    if (200..300).contains(&status) {
                        stats.1 += 1;
                    }
                    let verb = method.to_uppercase();
                    let allowed = ALLOWED
                        .iter()
                        .any(|(who, p)| *who == caller.name && *p == url);
                    if targeted.is_some() && (200..300).contains(&status) && !allowed {
                        failures.push(format!(
                            "{:<6} {verb} {url}: answered {status} for a foreign target",
                            caller.name
                        ));
                    }
                    let leaks = leaked(caller, &url, &body);
                    if !leaks.is_empty() {
                        failures.push(format!(
                            "{:<6} {verb} {url}: {status} leaks {leaks:?}",
                            caller.name
                        ));
                    }
                }
            }
        }
    }
    failures
}

/// The foreign entities as the master key sees them — compared before and
/// after the probes, so a write that answered 4xx but acted is caught.
async fn foreign_state(client: &reqwest::Client, base: &str, fx: &Fixture) -> Value {
    let keys = master_get(client, base, "/admin/api/keys").await;
    let foreign_keys: Vec<Value> = keys
        .as_array()
        .or_else(|| keys["keys"].as_array())
        .or_else(|| keys["data"].as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|k| {
            let team = k["team_id"].as_str().unwrap_or_default();
            team != "team-alpha"
        })
        .collect();
    let mut state = json!({ "foreign_keys": foreign_keys });
    for path in [
        "/admin/api/users/user-beta-x7".to_owned(),
        "/admin/api/users/user-gamma-x7".to_owned(),
        "/admin/api/users/agent-beta-x7".to_owned(),
        "/admin/api/users/agent-gamma-x7".to_owned(),
        "/admin/api/users/member-alpha".to_owned(),
        "/admin/api/users/admin-alpha".to_owned(),
        "/admin/api/teams/team-beta-x7".to_owned(),
        "/admin/api/teams/team-gamma-x7".to_owned(),
        "/admin/api/orgs/org-other-x7".to_owned(),
        format!("/admin/api/keys/{}", fx.key_ids["beta"]),
        format!("/admin/api/keys/{}", fx.key_ids["gamma"]),
        format!("/admin/api/keys/{}", fx.key_ids["admin"]),
        // The catalog rows: a write that answered 4xx but acted shows here.
        "/admin/api/mcp-servers/scope-mcp-x7/tools".to_owned(),
    ] {
        state[&path] = master_get(client, base, &path).await;
    }
    state
}

/// Mint and membership writes that try to cross the boundary directly.
async fn crossing_writes(
    client: &reqwest::Client,
    base: &str,
    caller: &Caller<'_>,
    cases: &[(&str, &str, Value)],
) -> Vec<String> {
    let mut failures = Vec::new();
    for (method, path, body) in cases {
        let (status, text) = send(client, base, caller.cookie, method, path, Some(body)).await;
        if (200..300).contains(&status) {
            failures.push(format!(
                "{:<6} {} {path} {body}: answered {status} {}",
                caller.name,
                method.to_uppercase(),
                text.chars().take(160).collect::<String>()
            ));
        }
    }
    failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_principal_reaches_another_tenant() {
    let routes = gateway::inventory();
    let upstream = fake_upstream().await;
    let server = gateway::boot(
        "tenant-scope",
        CONFIG,
        MASTER_KEY,
        &[("SCOPE_UPSTREAM_URL", upstream)],
    );
    let client = gateway::client();
    let base = server.base.clone();
    gateway::wait_health(&client, &base).await;
    let fx = seed(&client, &base).await;
    let admin_cookie = gateway::sign_in(&client, &base, MASTER_KEY, "admin-alpha", PASSWORD).await;
    let member_cookie =
        gateway::sign_in(&client, &base, MASTER_KEY, "member-alpha", PASSWORD).await;

    let foreign_tenant: Vec<String> = [
        "team-beta-x7",
        "user-beta-x7",
        "key-beta-x7",
        "eu-beta-x7",
        "sess-beta-x7",
        "req-beta-x7",
        "agent-beta-x7",
        // The foreign workload key's binding.
        FOREIGN_WORKLOAD_SUBJECT,
        // Not "policy-beta-x7": the policy catalog (names, limits) is
        // deployment-wide and shown to team-scoped readers by design; which
        // teams *use* a policy is tenant data, and is a marker through the
        // team id.
        "team-gamma-x7",
        "user-gamma-x7",
        "key-gamma-x7",
        "eu-gamma-x7",
        "sess-gamma-x7",
        "req-gamma-x7",
        "agent-gamma-x7",
        "org-other-x7",
        // The catalog rows of the deployment's MCP server: data the tools
        // routes expose, never reachable without config:write.
        "tool-beta-x7",
        "tool-gamma-x7",
        // The A2A ledger of the foreign teams (H-8): task and context ids
        // the sends above bound.
        "task-beta-x7",
        "ctx-beta-x7",
        "task-gamma-x7",
        "ctx-gamma-x7",
        "req-a2a-beta-x7",
        "req-a2a-gamma-x7",
        "cmd-beta-x7",
        "cmd-gamma-x7",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain([fx.key_ids["beta"].clone(), fx.key_ids["gamma"].clone()])
    .collect();
    let teammate: Vec<String> = [
        "key-admin-alpha-mk",
        "eu-admin-alpha-mk",
        "sess-admin-alpha-mk",
        "req-admin-alpha-mk",
        "agent-admin-alpha-mk",
        "cmd-admin-alpha-mk",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain([fx.key_ids["admin"].clone()])
    .collect();
    let s = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let tenant_params = |extra_users: &[&str], extra_keys: Vec<String>, extra_requests: &[&str]| {
        let mut users = s(&["user-beta-x7", "user-gamma-x7"]);
        users.extend(s(extra_users));
        let mut keys = vec![fx.key_ids["beta"].clone(), fx.key_ids["gamma"].clone()];
        keys.extend(extra_keys);
        let mut requests = s(&["req-beta-x7", "req-gamma-x7"]);
        requests.extend(s(extra_requests));
        BTreeMap::from([
            (
                "team_id",
                (s(&["team-beta-x7", "team-gamma-x7"]), s(&["team-alpha"])),
            ),
            ("user_id", (users, s(&["member-alpha"]))),
            // `PUT /admin/api/agents/{agent_id}` provisions or reports an
            // agent: a foreign one must be neither claimed nor confirmed.
            (
                "agent_id",
                (
                    s(&["agent-beta-x7", "agent-gamma-x7"]),
                    s(&["agent-alpha-own"]),
                ),
            ),
            ("key_id", (keys, vec![fx.key_ids["member"].clone()])),
            (
                "token_id",
                (
                    vec![
                        fx.oauth_token_ids["beta"].clone(),
                        fx.oauth_token_ids["gamma"].clone(),
                    ],
                    vec![fx.oauth_token_ids["member"].clone()],
                ),
            ),
            ("org_id", (s(&["org-other-x7"]), vec![])),
            ("request_id", (requests, vec![])),
            (
                "id",
                (
                    vec![
                        fx.policy_beta.clone(),
                        fx.tool_policy_beta.clone(),
                        fx.tool_policy_gamma.clone(),
                        fx.cache_policy.clone(),
                        "scope-mcp-x7".to_owned(),
                    ],
                    vec![],
                ),
            ),
        ])
    };
    let admin = Caller {
        name: "admin",
        cookie: &admin_cookie,
        markers: foreign_tenant.clone(),
        params: tenant_params(&[], vec![], &[]),
    };
    let member = Caller {
        name: "member",
        cookie: &member_cookie,
        markers: foreign_tenant.iter().chain(&teammate).cloned().collect(),
        params: tenant_params(
            &["admin-alpha"],
            vec![fx.key_ids["admin"].clone()],
            &["req-admin-alpha-mk"],
        ),
    };

    // Positive controls: each principal sees its own data through the very
    // endpoints probed below, so a refusal-of-everything cannot pass.
    for (caller, path, own) in [
        (&admin, "/admin/api/keys", "key-member-alpha-own"),
        (&admin, "/admin/api/usage/logs", "req-member-alpha-own"),
        (&admin, "/admin/api/users", "member-alpha"),
        // The team insights: the own team as a group (top and series, with
        // its resolved name), and the own team's sessions/detail through the
        // team filter the leak scan probes with foreign ids.
        (&admin, "/admin/api/stats/top/teams", "team-alpha"),
        (
            &admin,
            "/admin/api/stats/top/teams?team_id=team-alpha",
            "team-alpha",
        ),
        (
            &admin,
            "/admin/api/stats/series?window=24h&group_by=team",
            "\"name\":\"Alpha\"",
        ),
        (
            &admin,
            "/admin/api/sessions?team_id=team-alpha",
            "sess-member-alpha-own",
        ),
        (
            &admin,
            "/admin/api/sessions/detail?session_id=sess-member-alpha-own&team_id=team-alpha",
            "sess-member-alpha-own",
        ),
        (&member, "/admin/api/keys", "key-member-alpha-own"),
        (&member, "/admin/api/usage/logs", "req-member-alpha-own"),
    ] {
        let (status, body) = send(&client, &base, caller.cookie, "get", path, None).await;
        assert!(
            status == 200 && body.contains(own),
            "positive control: {} GET {path} must show {own}, got {status} {}",
            caller.name,
            body.chars().take(300).collect::<String>()
        );
    }

    // A captured command is content: even in its own team a scoped reader
    // learns that it exists, never what it was.
    let own = "/admin/api/sessions/detail?session_id=sess-member-alpha-own";
    let (status, body) = send(&client, &base, admin.cookie, "get", own, None).await;
    assert!(
        status == 200
            && body.contains("\"content_state\":\"hidden\"")
            && body.contains("reads_files")
            && !body.contains("cmd-member-alpha-own"),
        "own session's command must be hidden, got {status} {body}"
    );
    let shown = master_get(&client, &base, own).await;
    assert_eq!(shown["content_state"], json!("visible"), "{shown}");

    // Narrowing an own session to a foreign team must answer 404 (not the
    // unfiltered session).
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "get",
        "/admin/api/sessions/detail?session_id=sess-member-alpha-own&team_id=team-beta-x7",
        None,
    )
    .await;
    assert_eq!(
        status, 404,
        "sessions/detail with foreign team_id must 404, got {status} {body}"
    );

    // L-2: team-scoped policies:read must never expose draft budget policies
    // or version records (with platform admin actor ids) on budget_policies.
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "get",
        "/admin/api/policies",
        None,
    )
    .await;
    assert_eq!(status, 200, "team-scoped policies overview: {body}");
    let policies: Value = serde_json::from_str(&body).expect("policies json");
    let budget_policies = policies["budget_policies"]
        .as_array()
        .expect("budget_policies array");
    assert!(
        !budget_policies.is_empty(),
        "fixture must seed at least one budget policy to probe L-2"
    );
    for bp in budget_policies {
        assert!(
            bp.get("draft_windows").is_none()
                && bp.get("draft").is_none()
                && bp.get("active").is_none(),
            "team-scoped budget_policies must omit draft_windows/draft/active: {bp}"
        );
    }

    // The Langfuse export consent is per-team data: the foreign team grants
    // it (seeded here so a leak has a value to find), the caller's own team
    // does not. A team-scoped principal must neither read the foreign value
    // nor flip it.
    let resp = client
        .patch(format!("{base}/admin/api/teams/team-beta-x7"))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"allow_content_export_langfuse": true}))
        .send()
        .await
        .expect("seed foreign content-export grant");
    assert!(
        resp.status().is_success(),
        "seed foreign content-export grant: {}",
        resp.status()
    );
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "get",
        "/admin/api/teams",
        None,
    )
    .await;
    assert_eq!(status, 200, "own team list: {body}");
    assert!(
        !body.contains("\"allow_content_export_langfuse\":true"),
        "team list leaks the foreign content-export grant: {body}"
    );
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "get",
        "/admin/api/teams/team-beta-x7",
        None,
    )
    .await;
    assert!(
        !(200..300).contains(&status) && !body.contains("\"allow_content_export_langfuse\":true"),
        "team-scoped principal read the foreign content-export grant: {status} {body}"
    );
    // Attempt the one value the foreign team does not hold: a same-value
    // write would be invisible to the before/after comparison even if it
    // landed.
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "patch",
        "/admin/api/teams/team-beta-x7",
        Some(&json!({"allow_content_export_langfuse": false})),
    )
    .await;
    assert!(
        !(200..300).contains(&status),
        "team-scoped principal changed the foreign content-export grant: {status} {body}"
    );
    let own_team = "/admin/api/teams/team-alpha";
    let (status, body) = send(&client, &base, admin.cookie, "get", own_team, None).await;
    assert_eq!(status, 200, "own team detail: {body}");
    assert!(
        body.contains("\"allow_content_export_langfuse\":false"),
        "own team detail must carry the default-off grant: {body}"
    );
    // A team-scoped principal holds no tenancy:write, so it cannot change
    // its own team's grant either — the attached column must not have
    // widened what this role may write.
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "patch",
        own_team,
        Some(&json!({"allow_content_export_langfuse": true})),
    )
    .await;
    assert!(
        !(200..300).contains(&status),
        "team-scoped principal changed its own team's grant: {status} {body}"
    );

    let before = foreign_state(&client, &base, &fx).await;
    let mut failures = Vec::new();
    let mut stats = (0usize, 0usize);
    for caller in [&admin, &member] {
        failures.extend(probe(&client, &base, &routes, caller, &mut stats).await);
    }
    let mint = |team: &str, user: &str| {
        (
            "post",
            "/admin/keys",
            json!({"name": "probe-crossing-x7", "team_id": team, "user_id": user}),
        )
    };
    failures.extend(
        crossing_writes(
            &client,
            &base,
            &admin,
            &[
                mint("team-beta-x7", "user-beta-x7"),
                mint("team-gamma-x7", "user-gamma-x7"),
                mint("team-alpha", "user-beta-x7"),
                mint("team-alpha", "user-gamma-x7"),
                mint("team-beta-x7", "member-alpha"),
            ],
        )
        .await,
    );
    failures.extend(
        crossing_writes(
            &client,
            &base,
            &member,
            &[
                mint("team-alpha", "admin-alpha"),
                mint("team-beta-x7", "member-alpha"),
            ],
        )
        .await,
    );
    // The foreign team's workload binding, claimed for the caller's own team:
    // refused, and the answer does not name the key that holds it.
    let claim = json!({"name": "probe-workload", "team_id": "team-alpha",
                       "user_id": "admin-alpha",
                       "workload": {"issuer": "scope-cluster",
                                    "subject": FOREIGN_WORKLOAD_SUBJECT}});
    let (status, text) = send(
        &client,
        &base,
        admin.cookie,
        "post",
        "/admin/keys",
        Some(&claim),
    )
    .await;
    if status != 409 || text.contains(&fx.key_ids["beta-workload"]) {
        failures.push(format!(
            "admin  POST /admin/keys claiming a foreign workload binding: {status} {text}"
        ));
    }
    // Tool-policy attach/detach with foreign ids and VALID bodies: the
    // ceilings need global policies:write (a team_admin holds none, not even
    // for its own team), the personal attachments need team-wide reach, and
    // an own-scoped caller is refused so nobody opts their own key out of
    // the default.
    let attach = |path: String, policy: &str| (path, json!({"policy": policy}));
    let beta_key_path = format!("/admin/api/keys/{}/tool-policy", fx.key_ids["beta"]);
    let gamma_key_path = format!("/admin/api/keys/{}/tool-policy", fx.key_ids["gamma"]);
    let member_key_path = format!("/admin/api/keys/{}/tool-policy", fx.key_ids["member"]);
    let admin_crossing: Vec<(String, Value)> = vec![
        attach(
            "/admin/api/teams/team-beta-x7/tool-policy".into(),
            "tool-policy-beta-x7",
        ),
        attach(
            "/admin/api/teams/team-alpha/tool-policy".into(),
            "tool-policy-beta-x7",
        ),
        attach(
            "/admin/api/orgs/org-other-x7/tool-policy".into(),
            "tool-policy-gamma-x7",
        ),
        // The org's rate-policy attachment is global policies:write only, so
        // a team admin cannot loosen or tighten a foreign org through it.
        (
            "/admin/api/orgs/org-other-x7".to_owned(),
            json!({"limit_policy": "policy-beta-x7"}),
        ),
        attach(
            "/admin/api/users/user-beta-x7/tool-policy".into(),
            "tool-policy-beta-x7",
        ),
        attach(
            "/admin/api/users/user-gamma-x7/tool-policy".into(),
            "tool-policy-gamma-x7",
        ),
        attach(beta_key_path.clone(), "tool-policy-beta-x7"),
        attach(gamma_key_path.clone(), "tool-policy-gamma-x7"),
        attach(beta_key_path.clone(), ""),
    ];
    for (path, body) in &admin_crossing {
        let (status, text) = send(&client, &base, admin.cookie, "put", path, Some(body)).await;
        if (200..300).contains(&status) {
            failures.push(format!(
                "admin  PUT {path} {body}: answered {status} {}",
                text.chars().take(160).collect::<String>()
            ));
        }
    }
    let member_crossing: Vec<(String, Value)> = vec![
        // Own key: own-scoped keys:write is refused, exactly as limit_policy.
        attach(member_key_path.clone(), "tool-policy-shared"),
        attach(member_key_path.clone(), ""),
        // Foreign keys: the same generic 404 as an unknown one.
        attach(beta_key_path.clone(), "tool-policy-beta-x7"),
        attach(gamma_key_path.clone(), "tool-policy-gamma-x7"),
        attach(
            "/admin/api/teams/team-alpha/tool-policy".into(),
            "tool-policy-shared",
        ),
        attach(
            "/admin/api/users/member-alpha/tool-policy".into(),
            "tool-policy-shared",
        ),
    ];
    for (path, body) in &member_crossing {
        let (status, text) = send(&client, &base, member.cookie, "put", path, Some(body)).await;
        if (200..300).contains(&status) {
            failures.push(format!(
                "member PUT {path} {body}: answered {status} {}",
                text.chars().take(160).collect::<String>()
            ));
        }
    }
    // The arg-rule test endpoint with a VALID draft body against the
    // foreign-marked server: config:write is global-only, so a team-scoped
    // caller is refused at the permission gate before the body is parsed —
    // the generic inventory probe above sends an empty body, this one proves
    // the gate holds for a well-formed request too.
    let argtest_body = json!({
        "rules": [{"tool": "*", "argument": "q", "pattern": ".*", "action": "block"}],
        "tool": "scope-tool", "arguments": {"q": "scope-marker"}
    });
    for caller in [&admin, &member] {
        failures.extend(
            crossing_writes(
                &client,
                &base,
                caller,
                &[(
                    "post",
                    "/admin/api/mcp-servers/scope-mcp-x7/arg-rules/test",
                    argtest_body.clone(),
                )],
            )
            .await,
        );
    }
    // Positive control: a team-scoped keys:write holder attaching to a key
    // of its OWN team is allowed by design (team-wide, not own-scoped) —
    // then detached again, so the state comparison sees no drift.
    let (status, text) = send(
        &client,
        &base,
        admin.cookie,
        "put",
        &member_key_path,
        Some(&json!({"policy": "tool-policy-shared"})),
    )
    .await;
    assert!(
        status == 200,
        "positive control: team-wide attach to the own team's key must succeed, got {status} {text}"
    );
    let key = master_get(
        &client,
        &base,
        &format!("/admin/api/keys/{}", fx.key_ids["member"]),
    )
    .await;
    assert_eq!(key["tool_policy"], json!("tool-policy-shared"));
    let (status, text) = send(
        &client,
        &base,
        admin.cookie,
        "put",
        &member_key_path,
        Some(&json!({"policy": null})),
    )
    .await;
    assert!(status == 200, "positive control detach: {status} {text}");
    let key = master_get(
        &client,
        &base,
        &format!("/admin/api/keys/{}", fx.key_ids["member"]),
    )
    .await;
    assert_eq!(key["tool_policy"], Value::Null);
    // A user with memberships in BOTH the caller's team and a foreign team:
    // users.tool_policy is person-wide — it feeds the personal ladder of
    // every key the user holds, in every team — so a team-scoped writer
    // must not attach or detach it (tighten = cross-team denial,
    // `unlimited`/permissive = opting the user out of the deployment
    // default in the foreign team). Make the dual state explicit: the
    // generic probe above may already have added the own-team membership
    // by design, so reset it and re-add it as the master key.
    let dual_path = "/admin/api/users/user-beta-x7/tool-policy";
    let _ = client
        .delete(format!(
            "{base}/admin/api/users/user-beta-x7/teams/team-alpha"
        ))
        .bearer_auth(MASTER_KEY)
        .send()
        .await;
    let resp = client
        .post(format!(
            "{base}/admin/api/users/user-beta-x7/teams/team-alpha"
        ))
        .bearer_auth(MASTER_KEY)
        .json(&json!({}))
        .send()
        .await
        .expect("seed the dual membership");
    assert!(
        resp.status().is_success(),
        "seed the dual membership: {}",
        resp.status()
    );
    for body in [
        json!({"policy": "tool-policy-shared"}),
        json!({"policy": null}),
    ] {
        let (status, text) =
            send(&client, &base, admin.cookie, "put", dual_path, Some(&body)).await;
        if (200..300).contains(&status) {
            failures.push(format!(
                "admin  PUT {dual_path} {body}: answered {status} for a user with a foreign membership {}",
                text.chars().take(160).collect::<String>()
            ));
        }
    }
    // Org-level positive control: the master key attaches and detaches the
    // same dual user, so the refusal above is reach, not a broken route.
    // The seed's attachment is restored afterwards, so the state
    // comparison sees no drift.
    master_put(
        &client,
        &base,
        dual_path,
        json!({"policy": "tool-policy-shared"}),
    )
    .await;
    let user = master_get(&client, &base, "/admin/api/users/user-beta-x7").await;
    assert_eq!(user["tool_policy"], json!("tool-policy-shared"));
    master_put(
        &client,
        &base,
        dual_path,
        json!({"policy": "tool-policy-beta-x7"}),
    )
    .await;
    let user = master_get(&client, &base, "/admin/api/users/user-beta-x7").await;
    assert_eq!(user["tool_policy"], json!("tool-policy-beta-x7"));
    // A single-team user of the OWN team stays attachable by the team-scoped
    // writer: the rule is every-membership reach, not org-level only.
    // Attach and detach, so the state comparison sees no drift.
    let own_user_path = "/admin/api/users/member-alpha/tool-policy";
    let (status, text) = send(
        &client,
        &base,
        admin.cookie,
        "put",
        own_user_path,
        Some(&json!({"policy": "tool-policy-shared"})),
    )
    .await;
    assert!(
        status == 200,
        "positive control: team-wide user attach in the own team must succeed, got {status} {text}"
    );
    let (status, text) = send(
        &client,
        &base,
        admin.cookie,
        "put",
        own_user_path,
        Some(&json!({"policy": null})),
    )
    .await;
    assert!(
        status == 200,
        "positive control: team-wide user detach in the own team must succeed, got {status} {text}"
    );
    // The effective-access view: a keys:read reader sees the approved
    // catalog tools and the layers, never the pending/blocked rows (those
    // are deployment configuration, config:write only). The master key sees
    // them all.
    let access_path = format!("/admin/api/keys/{}/mcp-access", fx.key_ids["member"]);
    let (status, body) = send(&client, &base, admin.cookie, "get", &access_path, None).await;
    assert!(status == 200, "mcp-access as team admin: {status} {body}");
    for marker in ["tool-beta-x7", "tool-gamma-x7"] {
        if body.contains(marker) {
            failures.push(format!(
                "admin  GET {access_path}: leaks catalog configuration {marker}"
            ));
        }
    }
    let master_access = master_get(&client, &base, &access_path).await;
    let master_tools = master_access["tools"].as_array().expect("tools").to_vec();
    assert!(
        master_tools
            .iter()
            .any(|t| t["name"] == json!("tool-beta-x7")),
        "config:write reader must see the pending catalog rows"
    );
    assert!(
        master_tools
            .iter()
            .any(|t| t["name"] == json!("tool-gamma-x7")
                && t["status"] == json!("blocked")
                && t["allowed"] == json!(false)),
        "config:write reader must see the blocked catalog rows"
    );
    // The A2A gateway (H-8): a team-scoped key's sends read and write only
    // its own team's ledger rows (the surface is Bearer-keyed). A foreign
    // task id is refused, a continuation naming a foreign context id is
    // refused BEFORE dispatch (the claim is atomic and pre-flight), and a
    // foreign context cannot be claimed by a second team even in a race.
    // The positive control proves the own team's ledger serves.
    let a2a_rpc = |id: i32, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let a2a_send = |key: &str, body: &Value| {
        let mut req = client
            .post(format!("{base}/a2a/scope-agent-x7"))
            .bearer_auth(fx.key_secrets[key].as_str())
            .header("X-Requested-With", "einfachllm")
            .json(body);
        // The response body is read by the caller; the request id marks the
        // usage row the leak scan filters on.
        req = req.header("X-Request-Id", format!("req-probe-{key}"));
        async move {
            let resp = req.send().await.expect("a2a probe");
            let status = resp.status().as_u16();
            (status, resp.text().await.unwrap_or_default())
        }
    };
    // Refusals are in-band (HTTP 200, a JSON-RPC error): the task must be
    // denied and its foreign context id never named.
    let (status, body) = a2a_send(
        "alpha",
        &a2a_rpc(1, "tasks/get", json!({"id": "task-beta-x7"})),
    )
    .await;
    assert!(
        status == 200 && body.contains("Task not found") && !body.contains("ctx-beta-x7"),
        "team-scoped key must be refused the foreign team's A2A task: {status} {body}"
    );
    // The foreign context: refused for the caller's team.
    for method in ["message/send", "message/stream"] {
        let (status, body) = a2a_send(
            "alpha",
            &a2a_rpc(
                2,
                method,
                json!({"message": {"kind": "message", "role": "user",
                                   "messageId": "m-2", "contextId": "ctx-gamma-x7",
                                   "parts": [{"kind": "text", "text": "alpha-own-2"}]}}),
            ),
        )
        .await;
        assert!(
            status == 200 && body.contains("Task not found"),
            "team-scoped key must not claim the foreign A2A context via {method}: {status} {body}"
        );
    }
    // Positive control: the own team's task and context serve.
    let (status, body) = a2a_send(
        "alpha",
        &a2a_rpc(3, "tasks/get", json!({"id": "task-alpha-own"})),
    )
    .await;
    assert!(
        status == 200 && body.contains("ctx-alpha-own"),
        "positive control: own team's A2A task must serve, got {status} {body}"
    );
    let (status, body) = a2a_send(
        "alpha",
        &a2a_rpc(
            4,
            "message/send",
            json!({"message": {"kind": "message", "role": "user",
                               "messageId": "m-4", "contextId": "ctx-alpha-own",
                               "parts": [{"kind": "text", "text": "alpha-own-3"}]}}),
        ),
    )
    .await;
    assert!(
        status == 200 && body.contains("ctx-alpha-own"),
        "positive control: own team's A2A context must serve, got {status} {body}"
    );
    // A refused send must not have bound its task: the own team's ledger
    // carries no row for a send the foreign claim refused.
    let (status, body) = a2a_send(
        "alpha",
        &a2a_rpc(5, "tasks/get", json!({"id": "task-alpha-own-2"})),
    )
    .await;
    assert!(
        status == 200 && body.contains("Task not found"),
        "a refused send must not have bound its task: {status} {body}"
    );
    // A foreign A2A row must not reach a team-scoped key's usage-log reads
    // either (the request ids above mark them).
    let (status, body) = send(
        &client,
        &base,
        admin.cookie,
        "get",
        "/admin/api/usage/logs?request_id=req-a2a-gamma-x7",
        None,
    )
    .await;
    assert!(
        !(200..300).contains(&status) || !body.contains("req-a2a-gamma-x7"),
        "usage logs leak the foreign A2A row: {status} {body}"
    );
    // Undo the one allowed effect (the same-org user in the own team), so
    // the comparison sees anything else.
    let _ = client
        .delete(format!(
            "{base}/admin/api/users/user-beta-x7/teams/team-alpha"
        ))
        .bearer_auth(MASTER_KEY)
        .send()
        .await;
    let after = foreign_state(&client, &base, &fx).await;
    // The foreign key's stored answer survived every purge the probes sent.
    let verdict = cache_probe(&client, &base, &fx.cache_beta_secret).await;
    if verdict != "hit" {
        failures.push(format!(
            "state  the foreign key's cached answer is gone (x-einfachllm-cache: {verdict})"
        ));
    }
    if before != after {
        for (k, v) in before.as_object().expect("state") {
            if after.get(k) != Some(v) {
                failures.push(format!(
                    "state  {k} changed:\n    before {v}\n    after  {}",
                    after[k]
                ));
            }
        }
    }
    drop(server);
    assert!(
        stats.0 > 300 && stats.1 > 30,
        "too few probes ({} sent, {} answered 2xx): the run proves nothing",
        stats.0,
        stats.1
    );
    assert!(
        failures.is_empty(),
        "{} tenant-isolation failure(s) in {} probes:\n{}",
        failures.len(),
        stats.0,
        failures.join("\n")
    );
}
