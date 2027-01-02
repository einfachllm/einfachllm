//! `access.admin_allowed_ips` against the real binary: which routes it covers,
//! how the address is established behind a proxy, that nobody can lock
//! themselves out through the API, how to get back in, and what the audit log
//! and the alert channel say about admin actions.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::routing::post;
use axum::{Json, Router};
use reqwest::Method;
use serde_json::{json, Value};

const MASTER_KEY: &str = "admin-access-master-key-0123456789ab";
const PASSWORD: &str = "Admin-Access-Probe-Passw0rd!";
const OFFICE: &str = "203.0.113.9";
const ELSEWHERE: &str = "198.51.100.1";
const REFUSED: &str = "admin access is not allowed from this address";

/// Public routes that start or finish a sign-in: refused like the
/// authenticated ones.
const SIGN_INS: &[&str] = &[
    "/admin/invite/accept",
    "/admin/invite/check",
    "/admin/login",
    "/admin/login/webauthn",
    "/admin/login/webauthn/options",
    "/admin/mcp/{server_id}/oauth/callback",
];

/// Public routes under `/admin` that hand out nothing of an account, or answer
/// a refused address as signed out. A new public admin route has to be placed
/// in one of the two lists.
const OPEN: &[&str] = &[
    "/admin/app",
    "/admin/app/",
    "/admin/app/assets/{file}",
    "/admin/app/{*path}",
    "/admin/logout",
    "/admin/oauth/authorize",
    "/admin/oauth/device",
    "/admin/public/models",
    "/admin/session",
    "/admin/setup-status",
    "/admin/sso/callback",
    "/admin/sso/login",
    "/admin/sso/logout",
    "/admin/ui",
    "/admin/ui/{*path}",
];

fn config(allowed: &str, alerts: &str) -> String {
    format!(
        r#"
routing:
  providers:
    - id: probe
      type: local
      region: local
      base_url: http://127.0.0.1:1
  models:
    - name: probe-model
      provider: probe
      upstream_model: m
access:
  admin_allowed_ips: [{allowed}]
  login:
    session_cookie_secure: false
  sso:
    issuer: http://127.0.0.1:1/realms/probe
    client_id: probe
{alerts}
tenancy:
  organizations:
    - id: probe
      name: Probe
  teams:
    - id: probe
      org: probe
      name: Probe
  users:
    - id: auditor
      org: probe
      type: human
      email: auditor@probe.example
      role: team_admin
      teams: [probe]
"#
    )
}

struct Probe {
    client: reqwest::Client,
    server: gateway::Gateway,
}

impl Probe {
    async fn boot(name: &str, config: &str, env: &[(&str, &str)]) -> Probe {
        let mut vars = vec![("FORWARDED_ALLOW_IPS", "127.0.0.1".to_owned())];
        vars.extend(env.iter().map(|(key, value)| (*key, (*value).to_owned())));
        let server = gateway::boot(name, config, MASTER_KEY, &vars);
        let client = gateway::client();
        gateway::wait_health(&client, &server.base).await;
        Probe { client, server }
    }

    fn request(&self, method: &str, path: &str, from: &str) -> reqwest::RequestBuilder {
        let method = Method::from_bytes(method.to_uppercase().as_bytes()).expect("method");
        self.client
            .request(method, format!("{}{path}", self.server.base))
            .header("X-Forwarded-For", from)
    }

    /// One call with the master key: status and JSON body.
    async fn master(&self, method: &str, path: &str, from: &str, body: Value) -> (u16, Value) {
        let mut request = self.request(method, path, from).bearer_auth(MASTER_KEY);
        if !body.is_null() {
            request = request.json(&body);
        }
        let response = request.send().await.expect("send");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn save(&self, path: &str, value: Value, from: &str) -> (u16, Value) {
        let body = json!({"values": {path: value}});
        self.master("patch", "/admin/api/config/values", from, body)
            .await
    }

    async fn publish(&self, from: &str) -> (u16, Value) {
        self.master("post", "/admin/reload", from, json!({})).await
    }

    /// The newest audit row of `action` by the master key; rows are written by a flusher.
    async fn audited(&self, action: &str) -> Value {
        for _ in 0..100 {
            let path = format!("/admin/api/audit?action={action}");
            let (status, body) = self.master("get", &path, OFFICE, Value::Null).await;
            assert_eq!(status, 200, "{body}");
            let rows = body["items"].as_array().expect("items");
            if let Some(row) = rows
                .iter()
                .find(|row| row["action"] == action && row["actor"] == "master")
            {
                return row.clone();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no audit row {action}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_address_is_needed_on_every_admin_route_and_nowhere_else() {
    let gw = Probe::boot("admin-ips", &config("203.0.113.0/24", ""), &[]).await;
    let mut failures = Vec::new();
    let mut checked = 0;
    for route in gateway::inventory() {
        let pattern = route["path"].as_str().expect("path");
        let access = route["access"].as_str().expect("access");
        let path = pattern
            .split('/')
            .map(|part| if part.starts_with('{') { "probe" } else { part })
            .collect::<Vec<_>>()
            .join("/");
        let covered = match access {
            "permission" | "session" => true,
            "public" if pattern.starts_with("/admin") => {
                let sign_in = SIGN_INS.contains(&pattern);
                assert!(
                    sign_in != OPEN.contains(&pattern),
                    "{pattern}: a public admin route is in exactly one of SIGN_INS and OPEN"
                );
                sign_in
            }
            _ => false,
        };
        for method in route["methods"].as_array().expect("methods") {
            let method = method.as_str().expect("method");
            if pattern.starts_with("/admin/sso/log") || pattern == "/admin/logout" {
                continue; // below
            }
            checked += 1;
            let (status, body) = gw.master(method, &path, ELSEWHERE, Value::Null).await;
            let refused = status == 403 && body["error"]["message"] == REFUSED;
            if refused != covered {
                failures.push(format!(
                    "{access} {method} {pattern}: {status} {body}, expected {}",
                    if covered { "a refusal" } else { "no refusal" }
                ));
            }
        }
    }
    assert!(checked > 150, "only {checked} route methods were checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // Single sign-on goes back to the login page, which says why.
    for path in ["/admin/sso/login", "/admin/sso/callback?code=c&state=s"] {
        let response = gw.request("get", path, ELSEWHERE).send().await.unwrap();
        let location = response.headers()["location"].to_str().unwrap().to_owned();
        assert!(
            location.ends_with("sso_error=address_not_allowed"),
            "{path}: {location}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_counts_only_at_a_listed_address() {
    let gw = Probe::boot("admin-ips-session", &config("203.0.113.0/24", ""), &[]).await;
    let (status, _) = gw
        .master(
            "post",
            "/admin/users/auditor/password",
            OFFICE,
            json!({"new_password": PASSWORD}),
        )
        .await;
    assert_eq!(status, 200);
    let credentials = json!({"username": "auditor", "password": PASSWORD});
    let login = gw
        .request("post", "/admin/login", OFFICE)
        .json(&credentials)
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let get = |path: &'static str, from: &'static str| {
        let request = gw.request("get", path, from).header("Cookie", &cookie);
        async move { request.send().await.unwrap() }
    };
    let signed_in = |body: Value| body["authenticated"] == true;
    assert!(signed_in(
        get("/admin/session", OFFICE).await.json().await.unwrap()
    ));
    assert!(!signed_in(
        get("/admin/session", ELSEWHERE).await.json().await.unwrap()
    ));
    assert_eq!(get("/admin/api/teams", OFFICE).await.status(), 200);
    assert_eq!(get("/admin/api/teams", ELSEWHERE).await.status(), 403);
    // The consent pages of the coding-tool sign-in need the session as well.
    let consent = get("/admin/oauth/device", ELSEWHERE).await;
    assert_ne!(consent.status(), 200);
    // The address is the last hop the trusted proxy did not add itself; what a
    // client writes in front of it does not count.
    assert_eq!(
        get("/admin/api/teams", "203.0.113.9, 198.51.100.1")
            .await
            .status(),
        403
    );

    // A team's auditor sees what happened, but no addresses.
    let (status, minted) = gw
        .master(
            "post",
            "/admin/keys",
            OFFICE,
            json!({"team_id": "probe", "user_id": "auditor", "name": "ci"}),
        )
        .await;
    assert!(status < 300, "{minted}");
    let row = gw.audited("key.mint").await;
    assert_eq!(row["client_ip"], OFFICE);
    assert_eq!(row["detail"]["name"], "ci");
    assert!(row["detail"].get("expires_at").is_some(), "{row}");
    let own: Value = get("/admin/api/audit?action=key.mint", OFFICE)
        .await
        .json()
        .await
        .unwrap();
    let own = &own["items"][0];
    assert_eq!(own["client_ip"], Value::Null, "{own}");
    assert_eq!(own["detail"]["name"], "ci", "{own}");
    let export = get("/admin/api/audit/export?format=jsonl", OFFICE).await;
    assert_eq!(export.status(), 200);
    let text = export.text().await.unwrap();
    assert!(
        text.contains("key.mint") && !text.contains(OFFICE),
        "{text}"
    );

    // Writes that outlive the request name the address, too.
    let team = json!({"id": "second", "org": "probe", "name": "Second"});
    let (status, body) = gw.master("post", "/admin/api/teams", OFFICE, team).await;
    assert!(status < 300, "{body}");
    assert_eq!(gw.audited("team.create").await["client_ip"], OFFICE);
    let entry = json!({"entry": {"id": "probe", "type": "local", "region": "local",
        "base_url": "http://127.0.0.1:2"}});
    let item = "/admin/api/config/items/providers/probe";
    let (status, body) = gw.master("patch", item, OFFICE, entry).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(gw.audited("config.edit").await["client_ip"], OFFICE);

    // The correct master key from outside is named in the log.
    gw.master("get", "/admin/api/teams", ELSEWHERE, Value::Null)
        .await;
    let row = gw.audited("auth.admin_ip_denied").await;
    assert_eq!(row["client_ip"], ELSEWHERE);
    let (_, verified) = gw
        .master("get", "/admin/api/audit/verify", OFFICE, Value::Null)
        .await;
    assert_eq!(verified["ok"], true, "{verified}");

    // Signing out works from everywhere.
    let logout = gw
        .request("post", "/admin/logout", ELSEWHERE)
        .header("Cookie", &cookie)
        .header("X-Requested-With", "einfachllm")
        .send()
        .await
        .unwrap();
    assert!(logout.status().is_success(), "{}", logout.status());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_locks_themselves_out_and_the_environment_lets_them_back_in() {
    const LIST: &str = "access.admin_allowed_ips";
    let mut gw = Probe::boot("admin-ips-lockout", &config("", ""), &[]).await;
    let (status, body) = gw.save(LIST, json!([ELSEWHERE]), OFFICE).await;
    assert_eq!(status, 422, "{body}");
    assert!(
        body["error"]["message"].as_str().unwrap().contains(OFFICE),
        "{body}"
    );
    let (status, body) = gw.save(LIST, json!(["office"]), OFFICE).await;
    assert_eq!(status, 400, "{body}");
    // Saved by somebody on the list, published by somebody who is not.
    let (status, body) = gw.save(LIST, json!([OFFICE]), OFFICE).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = gw.publish(ELSEWHERE).await;
    assert_eq!(status, 422, "{body}");
    let (status, body) = gw.publish(OFFICE).await;
    assert_eq!(status, 200, "{body}");
    let row = gw.audited("config.reload").await;
    assert_eq!(
        row["detail"]["admin_allowed_ips"],
        json!({"from": [], "to": [OFFICE]}),
        "{row}"
    );
    let teams = "/admin/api/teams";
    assert_eq!(gw.master("get", teams, OFFICE, Value::Null).await.0, 200);
    assert_eq!(gw.master("get", teams, ELSEWHERE, Value::Null).await.0, 403);

    // The office moved: the environment replaces the list until it is fixed.
    gw.server.set_env("EINFACHLLM_ADMIN_ALLOWED_IPS", "*");
    gw.server.restart();
    gateway::wait_health(&gw.client, &gw.server.base).await;
    assert_eq!(gw.master("get", teams, ELSEWHERE, Value::Null).await.0, 200);
    let values = "/admin/api/config/values";
    let (_, body) = gw.master("get", values, ELSEWHERE, Value::Null).await;
    assert_eq!(body["admin_allowed_ips_overridden"], true, "{body}");
    assert_eq!(body["client_ip"], ELSEWHERE, "{body}");
    assert_eq!(gw.save(LIST, json!([ELSEWHERE]), ELSEWHERE).await.0, 200);
    assert_eq!(gw.publish(ELSEWHERE).await.0, 200);
    gw.server.set_env("EINFACHLLM_ADMIN_ALLOWED_IPS", "");
    gw.server.restart();
    gateway::wait_health(&gw.client, &gw.server.base).await;
    assert_eq!(gw.master("get", teams, ELSEWHERE, Value::Null).await.0, 200);
    assert_eq!(gw.master("get", teams, OFFICE, Value::Null).await.0, 403);

    // A value that cannot be read stops the start instead of guessing.
    gw.server.set_env("EINFACHLLM_ADMIN_ALLOWED_IPS", "office");
    gw.server.restart();
    assert!(!gw.server.wait_exit().success());
}

/// Behind a proxy the gateway does not know, every caller has the proxy's
/// address: a list would let in everybody or nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_needs_a_known_proxy() {
    let gw = Probe::boot(
        "admin-ips-proxy",
        &config("", ""),
        &[("FORWARDED_ALLOW_IPS", "10.9.9.9")],
    )
    .await;
    let list = json!(["127.0.0.1"]);
    let (status, body) = gw
        .save("access.admin_allowed_ips", list, "203.0.113.9")
        .await;
    assert_eq!(status, 422, "{body}");
    let detail = body["error"]["message"].as_str().unwrap();
    assert!(detail.contains("FORWARDED_ALLOW_IPS"), "{detail}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_actions_reach_the_alert_channel_once_asked_for() {
    let received: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sink = received.clone();
    let hook = Router::new().route(
        "/hook",
        post(move |Json(body): Json<Value>| {
            let sink = sink.clone();
            async move { sink.lock().unwrap().push(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let alerts = "observability:\n  alerts:\n    webhook:\n      url: ${ADMIN_ACCESS_HOOK}";
    tokio::spawn(async move { axum::serve(listener, hook).await.unwrap() });
    let mut gw = Probe::boot(
        "admin-alerts",
        &config("", alerts),
        &[("ADMIN_ACCESS_HOOK", &url)],
    )
    .await;
    let mint = json!({"team_id": "probe", "user_id": "auditor", "name": "ci"});
    assert!(
        gw.master("post", "/admin/keys", OFFICE, mint.clone())
            .await
            .0
            < 300
    );

    // Switched on by a publication, without a restart.
    const EVENTS: &str = "observability.alerts.admin_events";
    let (status, body) = gw.save(EVENTS, json!(["everything"]), OFFICE).await;
    assert_eq!(status, 400, "{body}");
    let wanted = json!(["key_created", "address_changed"]);
    assert_eq!(gw.save(EVENTS, wanted, OFFICE).await.0, 200);
    let (status, body) = gw.publish(OFFICE).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["restart_required"], json!([]), "{body}");
    assert!(gw.master("post", "/admin/keys", OFFICE, mint).await.0 < 300);
    for _ in 0..100 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A shutdown delivers what the pace still holds back.
    let moved = json!({"entry": {"id": "probe", "type": "local", "region": "local",
        "base_url": "http://127.0.0.2:1"}});
    let (status, body) = gw
        .master(
            "patch",
            "/admin/api/config/items/providers/probe",
            OFFICE,
            moved,
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(gw.publish(OFFICE).await.0, 200);
    gw.server.terminate();
    let received = received.lock().unwrap();
    assert_eq!(received.len(), 2, "{received:?}");
    let first = &received[0]["items"][0];
    assert_eq!(received[0]["event"], "admin.activity");
    assert_eq!(first["kind"], "key_created");
    assert_eq!(first["client_ip"], OFFICE);
    assert_eq!(first["detail"]["name"], "ci");
    let second = &received[1]["items"][0];
    assert_eq!(second["kind"], "address_changed");
    let text = second["text"].as_str().unwrap();
    assert!(text.contains("http://127.0.0.2:1"), "{text}");
}
