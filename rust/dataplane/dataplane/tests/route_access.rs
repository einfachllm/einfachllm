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
//! run with its path and method. The probes live in `einfachllm::route_probe`
//! so extension routes can be checked with the same code.

#[path = "support/gateway.rs"]
mod gateway;

use einfachllm::route_probe::{probe_access, AccessProbe};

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

    let report = probe_access(
        &client,
        &server.base,
        &routes,
        &AccessProbe {
            nobody_cookie: &cookie,
            master_cookie: &master_cookie,
        },
    )
    .await;
    drop(server);
    assert!(
        report.checked > 100,
        "only {} route methods were checked",
        report.checked
    );
    assert!(
        report.csrf_checked > 40,
        "only {} mutating admin route methods were CSRF-checked",
        report.csrf_checked
    );
    assert!(
        report.failures.is_empty(),
        "{} of {} route methods do not enforce their declared access / CSRF:\n{}",
        report.failures.len(),
        report.checked,
        report.failures.join("\n")
    );
}
