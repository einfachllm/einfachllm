//! Reusable HTTP probes behind `tests/route_access.rs` and
//! `tests/tenant_scope.rs`, exposed so out-of-tree wrapper crates can run the
//! exact same access-class, CSRF and tenant-isolation checks against their
//! extension routes (`routes::router_with` or a booted wrapper binary).
//!
//! The probes take the route inventory JSON (`einfachllm routes`, or
//! `routes::inventory_with(&extensions)` — filter its array to extension paths
//! to probe only those). They return the list of failures rather than
//! panicking so a caller can aggregate with its own fixtures and assert on the
//! probe counts (a probe run that never gets a 2xx proves nothing).

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// Result of [`probe_access`].
#[derive(Debug, Default)]
pub struct AccessReport {
    /// Non-public route methods checked.
    pub checked: usize,
    /// Mutating admin route methods checked for cookie CSRF.
    pub csrf_checked: usize,
    pub failures: Vec<String>,
}

/// Credentials for [`probe_access`]: a session cookie of a principal holding
/// **no** permission, and a master session cookie (holds every permission).
pub struct AccessProbe<'a> {
    pub nobody_cookie: &'a str,
    pub master_cookie: &'a str,
}

/// Result of [`probe_tenant`].
#[derive(Debug, Default)]
pub struct TenantReport {
    /// Requests sent.
    pub requests: usize,
    /// Requests that answered 2xx (positive control signal).
    pub successes: usize,
    pub failures: Vec<String>,
}

/// One caller's parameters for [`probe_tenant`].
pub struct TenantProbe<'a> {
    /// Caller label used in failure lines (and matched in `allowed`).
    pub name: &'a str,
    pub cookie: &'a str,
    /// Strings from foreign tenants that must never appear in a response body
    /// unless the request URL itself carried them.
    pub markers: &'a [String],
    /// Tenant path parameter -> `(foreign values, own values)`. Patterns
    /// naming at least one of these parameters are probed with combinations
    /// containing at least one foreign value.
    pub params: &'a BTreeMap<String, (Vec<String>, Vec<String>)>,
    /// `(caller name, concrete URL)` foreign-target requests allowed to
    /// answer 2xx by design; empty for extension routes unless intended.
    pub allowed: &'a [(&'a str, &'a str)],
    /// Query suffixes (`""`, `"?team_id=…"`, …) used when probing listings.
    pub filters: &'a [&'a str],
    /// Substitutions for a `{dimension}` path parameter; optional.
    pub dimensions: &'a [&'a str],
}

/// A concrete path for a pattern: every `{param}` and `{*rest}` becomes a
/// plain segment, which reaches the handler (an unknown id is the handler's
/// business, after its gate).
pub fn concrete_path(pattern: &str) -> String {
    pattern
        .split('/')
        .map(|seg| if seg.starts_with('{') { "probe" } else { seg })
        .collect::<Vec<_>>()
        .join("/")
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

/// Probe every route × method in `routes` for its declared access class and,
/// on mutating admin routes, cookie CSRF enforcement:
///
/// * no credential → 401 on every non-public class;
/// * permission-less session cookie → 403 on `permission`, anything but 401
///   on `session`, 401 on `api_key` / `scim` / `metrics`;
/// * master cookie without `X-Requested-With` or with
///   `Sec-Fetch-Site: same-site` on a mutating admin route → 403.
pub async fn probe_access(
    client: &reqwest::Client,
    base: &str,
    routes: &[Value],
    probe: &AccessProbe<'_>,
) -> AccessReport {
    let mut report = AccessReport::default();
    for route in routes {
        let pattern = route["path"].as_str().expect("path");
        let access = route["access"].as_str().expect("access");
        let path = concrete_path(pattern);
        for method in route["methods"].as_array().expect("methods") {
            let method = method.as_str().expect("method");
            let mutating = matches!(method, "post" | "put" | "patch" | "delete");
            let is_cookie_mutating_admin = mutating
                && (matches!(access, "permission" | "session")
                    || matches!(pattern, "/admin/logout" | "/admin/sso/logout"));
            if is_cookie_mutating_admin {
                report.csrf_checked += 1;
                let missing_xrw = status_with_headers(
                    client,
                    base,
                    method,
                    &path,
                    Some(probe.master_cookie),
                    false,
                    None,
                )
                .await;
                if missing_xrw != 403 {
                    report.failures.push(format!(
                        "csrf       {} {pattern}: cookie without X-Requested-With answered {missing_xrw}, expected 403",
                        method.to_uppercase()
                    ));
                }
                let same_site = status_with_headers(
                    client,
                    base,
                    method,
                    &path,
                    Some(probe.master_cookie),
                    true,
                    Some("same-site"),
                )
                .await;
                if same_site != 403 {
                    report.failures.push(format!(
                        "csrf       {} {pattern}: cookie with Sec-Fetch-Site: same-site answered {same_site}, expected 403",
                        method.to_uppercase()
                    ));
                }
            }
            if access == "public" {
                continue;
            }
            report.checked += 1;
            let anonymous = status(client, base, method, &path, None).await;
            if anonymous != 401 {
                report.failures.push(format!(
                    "{access:<10} {} {pattern}: no credential answered {anonymous}, expected 401",
                    method.to_uppercase()
                ));
            }
            let signed_in = status(client, base, method, &path, Some(probe.nobody_cookie)).await;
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
                report.failures.push(format!(
                    "{access:<10} {} {pattern}: a permission-less session answered {signed_in}, expected {expected}",
                    method.to_uppercase()
                ));
            }
        }
    }
    report
}

/// Every concrete path for `pattern` with at least one foreign tenant param;
/// `None` when `pattern` names no parameter from `params`.
fn foreign_paths(
    pattern: &str,
    params: &BTreeMap<String, (Vec<String>, Vec<String>)>,
) -> Option<Vec<String>> {
    let segs: Vec<&str> = pattern.split('/').collect();
    let names: Vec<Option<&str>> = segs
        .iter()
        .map(|s| {
            s.strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .map(|s| s.trim_start_matches('*'))
        })
        .collect();
    if !names.iter().flatten().any(|n| params.contains_key(*n)) {
        return None;
    }
    // (value, is_foreign) choices per segment.
    let choices: Vec<Vec<(String, bool)>> = segs
        .iter()
        .zip(&names)
        .map(|(seg, name)| match name {
            Some(n) => match params.get(*n) {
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

/// Foreign markers in `body` that the request URL did not itself carry.
fn leaked<'a>(markers: &'a [String], request: &str, body: &str) -> Vec<&'a str> {
    markers
        .iter()
        .map(String::as_str)
        .filter(|m| body.contains(m) && !request.contains(m))
        .collect()
}

async fn send_cookie(
    client: &reqwest::Client,
    base: &str,
    cookie: &str,
    method: &str,
    path: &str,
) -> (u16, String) {
    let method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).expect("method");
    let mut request = client
        .request(method.clone(), format!("{base}{path}"))
        .header(reqwest::header::COOKIE, cookie)
        .header("X-Requested-With", "einfachllm");
    if matches!(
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

/// Probe `permission` routes as a tenant-scoped `caller`:
///
/// * targeted routes (naming a parameter in `probe.params`) are called with
///   foreign ids — alone and mixed with own ids — and must not answer 2xx
///   (unless listed in `probe.allowed`);
/// * listing routes (`get` with no tenant parameter) are called with every
///   `probe.filters` suffix;
/// * no response body may carry a marker in `probe.markers` that the request
///   URL did not itself carry.
///
/// Non-`get` methods on untargeted routes are skipped (callers cover their
/// own write bodies explicitly).
pub async fn probe_tenant(
    client: &reqwest::Client,
    base: &str,
    routes: &[Value],
    probe: &TenantProbe<'_>,
) -> TenantReport {
    let mut report = TenantReport::default();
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
        let targeted = foreign_paths(pattern, probe.params);
        let paths: Vec<String> = match &targeted {
            Some(paths) => paths.clone(),
            None if pattern.contains("{dimension}") => probe
                .dimensions
                .iter()
                .map(|d| pattern.replace("{dimension}", d))
                .collect(),
            None => vec![pattern.to_owned()],
        };
        for method in &methods {
            if targeted.is_none() && *method != "get" {
                continue;
            }
            for path in &paths {
                let path = concrete_path(path);
                let filters: &[&str] = if targeted.is_none() {
                    probe.filters
                } else {
                    &[""]
                };
                for filter in filters {
                    let url = format!("{path}{filter}");
                    let (status, body) =
                        send_cookie(client, base, probe.cookie, method, &url).await;
                    report.requests += 1;
                    if (200..300).contains(&status) {
                        report.successes += 1;
                    }
                    let verb = method.to_uppercase();
                    let allowed = probe
                        .allowed
                        .iter()
                        .any(|(who, p)| *who == probe.name && *p == url);
                    if targeted.is_some() && (200..300).contains(&status) && !allowed {
                        report.failures.push(format!(
                            "{:<6} {verb} {url}: answered {status} for a foreign target",
                            probe.name
                        ));
                    }
                    let leaks = leaked(probe.markers, &url, &body);
                    if !leaks.is_empty() {
                        report.failures.push(format!(
                            "{:<6} {verb} {url}: {status} leaks {leaks:?}",
                            probe.name
                        ));
                    }
                }
            }
        }
    }
    report
}
