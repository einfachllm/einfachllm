//! Every route enforces the access class `routes.rs` declares for it.
//!
//! Auth lives inside each handler, so "every route is gated" is otherwise a
//! property of a hundred and more handlers that nothing checks as a whole.
//! This test reads the table from the binary (`einfachllm routes`), boots a
//! gateway on a fresh SQLite database and sends every route × method:
//!
//! * a request with no credential — every non-public class must answer 401;
//! * the same request from a signed-in principal that holds **no**
//!   permission (a custom role with an empty grant set) — a `permission`
//!   route must answer 403, a `session` route must accept the session, and
//!   the data plane, SCIM and the scrape endpoint must not take an admin
//!   session for their own credential.
//!
//! A new route lands here automatically: mounting it requires a class, and
//! the class is checked against what the handler actually does. A handler
//! that forgot its `require` answers something other than 401 and fails the
//! run with its path and method.

#[path = "support/gateway.rs"]
mod gateway;

use serde_json::json;

const MASTER_KEY: &str = "route-access-master-key-0123456789";
const SCIM_TOKEN: &str = "route-access-scim-token-0123456789";
const SCRAPE_TOKEN: &str = "route-access-scrape-token-0123456789";
const PASSWORD: &str = "Route-Access-Probe-Passw0rd!";

/// One permission-less user, plus the switches that make SCIM and the
/// scrape endpoint answer 401 rather than 404 (so their gate is exercised,
/// not their absence). The SSO issuer is never contacted: no test logs in
/// through it.
const CONFIG: &str = r#"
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
  custom_roles:
    nobody: {}
  sso:
    issuer: http://127.0.0.1:1/realms/probe
    client_id: probe
  scim:
    enabled: true
    token: ${ROUTE_ACCESS_SCIM_TOKEN}
observability:
  exporters:
    prometheus:
      enabled: true
      require_auth: true
      token: ${ROUTE_ACCESS_SCRAPE_TOKEN}
tenancy:
  organizations:
    - id: probe
      name: Probe
  teams:
    - id: probe
      org: probe
      name: Probe
  users:
    - id: nobody
      org: probe
      type: human
      email: nobody@probe.example
      role: nobody
      teams: [probe]
"#;

/// A concrete path for a pattern: every `{param}` and `{*rest}` becomes a
/// plain segment, which reaches the handler (an unknown id is the
/// handler's business, after its gate).
fn concrete(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|seg| if seg.starts_with('{') { "probe" } else { seg })
        .collect::<Vec<_>>()
        .join("/")
}

/// Sign the permission-less user in and return its session cookie.
async fn nobody_session(client: &reqwest::Client, base: &str) -> String {
    let pair = gateway::sign_in(client, base, MASTER_KEY, "nobody", PASSWORD).await;
    // The principal really holds nothing: a plain permission read is refused.
    let probe = client
        .get(format!("{base}/admin/api/orgs"))
        .header(reqwest::header::COOKIE, &pair)
        .send()
        .await
        .expect("probe");
    assert_eq!(
        probe.status(),
        403,
        "the probe principal must hold no permission"
    );
    pair
}

async fn status(
    client: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    cookie: Option<&str>,
) -> u16 {
    status_with_headers(client, base, method, path, cookie, cookie.is_some(), None).await
}

async fn status_with_headers(
    client: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    with_xrw: bool,
    sec_fetch_site: Option<&str>,
) -> u16 {
    let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).expect("method");
    let mut request = client.request(method.clone(), format!("{base}{path}"));
    if let Some(cookie) = cookie {
        request = request.header(reqwest::header::COOKIE, cookie);
    }
    if with_xrw {
        request = request.header("X-Requested-With", "einfachllm");
    }
    if let Some(site) = sec_fetch_site {
        request = request.header("Sec-Fetch-Site", site);
    }
    if matches!(
        method,
        reqwest::Method::POST | reqwest::Method::PUT | reqwest::Method::PATCH
    ) {
        request = request.json(&json!({}));
    }
    request
        .send()
        .await
        .unwrap_or_else(|e| panic!("{method} {path}: {e}"))
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_route_enforces_its_declared_access() {
    let routes = gateway::inventory();
    assert!(
        routes.len() > 100,
        "the inventory looks truncated: {}",
        routes.len()
    );
    let server = gateway::boot(
        "route-access",
        CONFIG,
        MASTER_KEY,
        &[
            ("ROUTE_ACCESS_SCIM_TOKEN", SCIM_TOKEN.to_owned()),
            ("ROUTE_ACCESS_SCRAPE_TOKEN", SCRAPE_TOKEN.to_owned()),
        ],
    );
    let client = gateway::client();
    gateway::wait_health(&client, &server.base).await;
    let cookie = nobody_session(&client, &server.base).await;
    // A master session cookie (holds every permission) to prove mutating admin
    // routes enforce cookie CSRF even when the caller is fully authorized.
    let master_cookie = format!(
        "einfachllm_admin={}",
        einfachllm_core::session::issue_session(MASTER_KEY, "master", None)
    );

    let mut failures = Vec::new();
    let mut checked = 0;
    let mut csrf_checked = 0;
    for route in &routes {
        let pattern = route["path"].as_str().expect("path");
        let access = route["access"].as_str().expect("access");
        let path = concrete(pattern);
        for method in route["methods"].as_array().expect("methods") {
            let method = method.as_str().expect("method");
            let mutating = matches!(method, "post" | "put" | "patch" | "delete");
            let is_cookie_mutating_admin = mutating
                && (matches!(access, "permission" | "session")
                    || matches!(pattern, "/admin/logout" | "/admin/sso/logout"));
            if is_cookie_mutating_admin {
                csrf_checked += 1;
                let missing_xrw = status_with_headers(
                    &client,
                    &server.base,
                    method,
                    &path,
                    Some(&master_cookie),
                    false,
                    None,
                )
                .await;
                if missing_xrw != 403 {
                    failures.push(format!(
                        "csrf       {} {pattern}: cookie without X-Requested-With answered {missing_xrw}, expected 403",
                        method.to_uppercase()
                    ));
                }
                let same_site = status_with_headers(
                    &client,
                    &server.base,
                    method,
                    &path,
                    Some(&master_cookie),
                    true,
                    Some("same-site"),
                )
                .await;
                if same_site != 403 {
                    failures.push(format!(
                        "csrf       {} {pattern}: cookie with Sec-Fetch-Site: same-site answered {same_site}, expected 403",
                        method.to_uppercase()
                    ));
                }
            }
            if access == "public" {
                continue;
            }
            checked += 1;
            let anonymous = status(&client, &server.base, method, &path, None).await;
            if anonymous != 401 {
                failures.push(format!(
                    "{access:<10} {} {pattern}: no credential answered {anonymous}, expected 401",
                    method.to_uppercase()
                ));
            }
            let signed_in = status(&client, &server.base, method, &path, Some(&cookie)).await;
            let ok = match access {
                "permission" => signed_in == 403,
                "session" => signed_in != 401,
                // An admin session is not a data-plane, SCIM or scrape credential.
                "api_key" | "scim" | "metrics" => signed_in == 401,
                other => panic!("{pattern}: unknown access class {other}"),
            };
            if !ok {
                let expected = match access {
                    "permission" => "403",
                    "session" => "anything but 401",
                    _ => "401",
                };
                failures.push(format!(
                    "{access:<10} {} {pattern}: a permission-less session answered {signed_in}, expected {expected}",
                    method.to_uppercase()
                ));
            }
        }
    }
    drop(server);
    assert!(checked > 100, "only {checked} route methods were checked");
    assert!(
        csrf_checked > 40,
        "only {csrf_checked} mutating admin route methods were CSRF-checked"
    );
    assert!(
        failures.is_empty(),
        "{} of {checked} route methods do not enforce their declared access / CSRF:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
