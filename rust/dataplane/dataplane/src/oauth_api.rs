//! Developer SSO Device Flow (RFC 8628), Claude Code Gateway discovery, and
//! client-facing MCP OAuth 2.1 (RFC 9728 / RFC 8414 / PKCE / RFC 7591 DCR).
//!
//! Security invariants:
//! - Every endpoint fails closed (`404`) unless `access.oauth.enabled: true`.
//! - The public issuer URL is derived strictly from `access.oauth.issuer` or
//!   the origin of `access.sso.redirect_url`, never from client-controlled
//!   `Host` or `X-Forwarded-*` headers.
//! - Browser consent is served at `/admin/oauth/device` and
//!   `/admin/oauth/authorize`, inside the admin session cookie's `Path=/admin`;
//!   the advertised `/oauth/device` and `/oauth/authorize` hand the browser
//!   over to them. Consent authenticates the human user via that session (or
//!   sends them through `/admin/sso/login?next=...`) and verifies that the
//!   selected `team_id` is an actual membership of that user.
//! - Every issued token carries a validated scope (`llm`, `mcp`, `a2a`) and,
//!   optionally, an RFC 8707 resource on this gateway; admission enforces both
//!   (`AppState::authenticate`).
//! - Issued access tokens (`eoa_…`) and refresh tokens (`eor_…`) live in
//!   `oauth_tokens` bound to `(user_id, team_id)` and resolve directly to the
//!   standard data-plane `Principal` (inheriting all org/team/member budgets,
//!   rate limits, tool policies, guardrails, and region ceilings).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, PRAGMA, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::adminauth::{self, AdminConfig};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::snapshot::OAuthSnapshot;
use einfachllm_core::errors::{detail_response, request_id, with_request_id};
use einfachllm_core::limits::store::Check;
use einfachllm_core::login_throttle::ip_key;
use einfachllm_core::oauth::{self, DevicePollOutcome, IssuedToken, TokenExchangeError};
use einfachllm_core::rbac::{Permission, PrincipalKind};

use crate::admin_api::{db_unavailable, enforce_cookie_csrf, json_response, require};
use crate::proxy::AppState;

const MAX_OAUTH_BODY: usize = 64 * 1024;

fn audit(state: &AppState, actor: &str, action: &str, target: &str, request_id: &str) {
    state.audit.record(AuditEvent::new(
        actor.to_owned(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    ));
}

fn active_oauth(state: &AppState, request_id: &str) -> Result<(OAuthSnapshot, String), Response> {
    let config = state.current_config();
    let Some(oauth) = config.oauth.clone().filter(|o| o.enabled) else {
        return Err(detail_response(
            StatusCode::NOT_FOUND,
            "OAuth is not enabled",
            request_id,
        ));
    };
    let Some(issuer) = oauth.effective_issuer(config.sso.as_ref()) else {
        return Err(detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "access.oauth.issuer (or access.sso.redirect_url) must be configured as an https URL (http only for loopback)",
            request_id,
        ));
    };
    Ok((oauth, issuer))
}

fn oauth_json(status: StatusCode, body: Value, request_id: &str) -> Response {
    let mut resp = (
        status,
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
            (PRAGMA, "no-cache"),
        ],
        body.to_string(),
    )
        .into_response();
    resp = with_request_id(resp, request_id);
    resp
}

fn oauth_error(status: StatusCode, error: &str, description: &str, request_id: &str) -> Response {
    oauth_json(
        status,
        json!({
            "error": error,
            "error_description": description,
        }),
        request_id,
    )
}

fn redirect(url: &str, request_id: &str) -> Response {
    let mut resp = Response::builder()
        .status(StatusCode::FOUND)
        .body(axum::body::Body::empty())
        .expect("302 builds")
        .into_response();
    if let Ok(value) = HeaderValue::from_str(url) {
        resp.headers_mut().insert(LOCATION, value);
    }
    with_request_id(resp, request_id)
}

fn html_response(status: StatusCode, html: String, request_id: &str) -> Response {
    html_response_with_form_target(status, html, None, request_id)
}

/// The CSP source a form submission may be redirected to, for a validated
/// redirect URI: its origin for `http(s)`, its scheme for a private-use app
/// scheme (`cursor:`). Chromium applies `form-action` to the redirect that
/// follows a form post, so the consent page must allow the callback.
fn form_action_source(redirect_uri: &str) -> Option<String> {
    let url = url::Url::parse(redirect_uri).ok()?;
    match url.scheme() {
        "http" | "https" => {
            let origin = url.origin().ascii_serialization();
            (origin != "null").then_some(origin)
        }
        scheme => Some(format!("{scheme}:")),
    }
}

const OAUTH_PAGE_CSS: &str = "main{font-family:system-ui,sans-serif;max-width:440px;margin:48px auto;padding:24px;border:1px solid #ddd;border-radius:8px}input[name=user_code]{width:100%;padding:8px;margin:6px 0 14px;font-family:monospace;font-size:1.1em}select[name=team_id]{width:100%;padding:8px;margin:6px 0 18px}.actions{display:flex;gap:10px}.actions button{padding:8px 16px}";

fn oauth_style_csp_hash() -> String {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(OAUTH_PAGE_CSS.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

fn html_response_with_form_target(
    status: StatusCode,
    html: String,
    form_target: Option<&str>,
    request_id: &str,
) -> Response {
    let mut resp = (
        status,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        html.clone(),
    )
        .into_response();
    let style_hash = html.contains(OAUTH_PAGE_CSS).then(oauth_style_csp_hash);
    for (name, value) in
        crate::security_headers::document(html.as_bytes(), crate::security_headers::Document::Spa)
    {
        let value = if name == axum::http::header::CONTENT_SECURITY_POLICY {
            value
                .to_str()
                .ok()
                .map(|csp| {
                    let mut csp = csp.to_owned();
                    if let Some(source) = form_target.and_then(form_action_source) {
                        csp = csp.replace(
                            "form-action 'self'",
                            &format!("form-action 'self' {source}"),
                        );
                    }
                    if let Some(hash) = &style_hash {
                        csp = csp.replace("style-src 'self'", &format!("style-src 'self' {hash}"));
                    }
                    csp
                })
                .and_then(|csp| HeaderValue::from_str(&csp).ok())
                .unwrap_or(value)
        } else {
            value
        };
        resp.headers_mut().insert(name, value);
    }
    with_request_id(resp, request_id)
}

/// A same-origin hand-over page: the advertised `/oauth/*` browser endpoints
/// send the browser to their `/admin/oauth/*` consent page with a meta
/// refresh, not a 302, so the navigation starts on this origin and the
/// `SameSite=strict` session cookie travels even when the client opened the
/// flow from another site.
fn handover(target: &str, request_id: &str) -> Response {
    let escaped = html_escape(target);
    html_response(
        StatusCode::OK,
        format!(
            "<!doctype html>\n<meta charset=\"utf-8\">\n\
             <meta http-equiv=\"refresh\" content=\"0; url={escaped}\">\n\
             <title>Continue</title>\n<p><a href=\"{escaped}\">Continue</a></p>\n"
        ),
        request_id,
    )
}

/// The path plus query of a consent page for `base` with the request's raw
/// query.
fn with_query(base: &str, raw_query: &str) -> String {
    if raw_query.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{raw_query}")
    }
}

/// Redirect an authorization error to the verified client callback
/// (RFC 6749 §4.1.2.1), carrying `state` back.
fn callback_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    st: &str,
    request_id: &str,
) -> Response {
    let Ok(mut target) = url::Url::parse(redirect_uri) else {
        return oauth_error(StatusCode::BAD_REQUEST, error, description, request_id);
    };
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("error", error);
        pairs.append_pair("error_description", description);
        if !st.is_empty() {
            pairs.append_pair("state", st);
        }
    }
    redirect(target.as_str(), request_id)
}

/// The token endpoint's success body; `refresh_token` only when one was
/// issued.
fn token_response(tok: &IssuedToken, request_id: &str) -> Response {
    let mut body = json!({
        "access_token": tok.access_token,
        "token_type": "Bearer",
        "expires_in": tok.expires_in,
        "scope": tok.scope,
    });
    if let Some(refresh) = tok.refresh_token.as_deref() {
        body["refresh_token"] = json!(refresh);
    }
    oauth_json(StatusCode::OK, body, request_id)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Parse either `application/x-www-form-urlencoded` or `application/json`
/// flat string parameters.
fn parse_params(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<HashMap<String, String>, &'static str> {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.starts_with("application/json") || body.first().is_some_and(|b| *b == b'{') {
        let val: Value = serde_json::from_slice(body).map_err(|_| "invalid JSON body")?;
        let Some(map) = val.as_object() else {
            return Err("expected JSON object");
        };
        let mut out = HashMap::new();
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            } else if v.is_number() || v.is_boolean() {
                out.insert(k.clone(), v.to_string());
            }
        }
        Ok(out)
    } else {
        Ok(url::form_urlencoded::parse(body)
            .into_owned()
            .collect::<HashMap<_, _>>())
    }
}

async fn read_body(body: axum::body::Body) -> Result<Bytes, &'static str> {
    axum::body::to_bytes(body, MAX_OAUTH_BODY)
        .await
        .map_err(|_| "request body too large or unreadable")
}

/// Resolve the signed-in human user from the request's session cookie (or
/// admin bearer). Returns `None` if unauthenticated.
async fn signed_in_user(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
) -> Option<(einfachllm_core::rbac::Principal, bool)> {
    let config = state.current_config();
    let admin =
        AdminConfig::from_snapshot(state.master_key.clone(), state.server_key.clone(), &config);
    adminauth::current_principal_with_source(
        &state.db,
        &admin,
        &state.admin_principals,
        headers,
        &state.audit,
        request_id,
        path,
    )
    .await
    .ok()
}

fn login_redirect_for(
    state: &AppState,
    current_path_and_query: &str,
    request_id: &str,
) -> Response {
    let config = state.current_config();
    if config.sso_configured {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("next", current_path_and_query)
            .finish();
        redirect(&format!("/admin/sso/login?{encoded}"), request_id)
    } else {
        // Local sign-in happens in the admin console, which has no return
        // path: keep this page's address on screen to come back to.
        let back = html_escape(current_path_and_query);
        html_response(
            StatusCode::OK,
            format!(
                "<!doctype html><meta charset=\"utf-8\"><title>Sign in — einfachllm</title>\
                 <style>{OAUTH_PAGE_CSS}</style>\
                 <main>\
                 <h1>Sign in to continue</h1>\
                 <p><a href=\"/admin/app\" target=\"_blank\" rel=\"noopener\">Sign in to the admin console</a> in this browser, then \
                 <a href=\"{back}\">continue the authorization</a>.</p></main>"
            ),
            request_id,
        )
    }
}

/// Drop revoked access hashes from this pod's key cache, after the revoke
/// (and its `key.revoke` notifies for the peers) committed.
async fn invalidate_local(state: &AppState, access_hashes: &[String]) {
    for hash in access_hashes {
        state.cache.invalidate(hash).await;
    }
}

fn make_csrf_token(master_key: &str, user_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let exp = chrono::Utc::now().timestamp() + 900;
    let payload = format!("{user_id}:{exp}");
    let mut mac = Hmac::<Sha256>::new_from_slice(master_key.as_bytes()).expect("hmac key");
    mac.update(b"oauth-csrf:");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{exp}.{sig}")
}

fn verify_csrf_token(master_key: &str, user_id: &str, token: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let Some((exp_s, sig_hex)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_s.parse::<i64>() else {
        return false;
    };
    if exp < chrono::Utc::now().timestamp() {
        return false;
    }
    let payload = format!("{user_id}:{exp}");
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(master_key.as_bytes()) else {
        return false;
    };
    mac.update(b"oauth-csrf:");
    mac.update(payload.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    adminauth::constant_time_eq(&expected, sig_hex)
}

/// CSRF gate for browser HTML consent forms (`/oauth/device`, `/oauth/authorize`):
/// rejects cross-origin `Sec-Fetch-Site` and requires either a valid hidden
/// `csrf_token` minted for this user or a non-empty `X-Requested-With` header.
fn check_oauth_form_csrf(
    state: &AppState,
    from_cookie: bool,
    headers: &HeaderMap,
    user_id: &str,
    csrf_param: Option<&str>,
    request_id: &str,
) -> Result<(), Response> {
    if !from_cookie {
        return Ok(());
    }
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return Err(detail_response(
                StatusCode::FORBIDDEN,
                "cross-origin request rejected",
                request_id,
            ));
        }
    }
    let has_xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    let valid_token = csrf_param.is_some_and(|t| verify_csrf_token(&state.server_key, user_id, t));
    if !has_xrw && !valid_token {
        return Err(detail_response(
            StatusCode::FORBIDDEN,
            "missing or invalid CSRF token",
            request_id,
        ));
    }
    Ok(())
}

/// Public helper for `mcp.rs`: returns the RFC 9728 `WWW-Authenticate` header
/// value when client-facing OAuth is enabled and has an issuer.
pub(crate) fn mcp_www_authenticate(
    state: &AppState,
    err: &einfachllm_core::auth::AuthError,
) -> Option<String> {
    // Signing in again does not lift a stop: no challenge, or an MCP client
    // sends its user through a login that cannot help.
    if matches!(err, einfachllm_core::auth::AuthError::Suspended { .. }) {
        return None;
    }
    let config = state.current_config();
    let oauth = config.oauth.as_ref().filter(|o| o.enabled)?;
    let issuer = oauth.effective_issuer(config.sso.as_ref())?;
    Some(format!(
        "Bearer resource_metadata=\"{issuer}/.well-known/oauth-protected-resource\""
    ))
}

// --------------------------------------------------------------------------- //
// 1. Discovery metadata (RFC 9728, RFC 8414, Claude Code Gateway)
// --------------------------------------------------------------------------- //

/// `GET /.well-known/oauth-protected-resource` (RFC 9728 for MCP OAuth 2.1).
pub async fn protected_resource_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let req_id = request_id(&headers);
    let (_oauth, issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    oauth_json(
        StatusCode::OK,
        json!({
            "resource": format!("{issuer}/mcp"),
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["llm", "mcp", "a2a"],
        }),
        &req_id,
    )
}

/// `GET /.well-known/oauth-authorization-server` (RFC 8414) and
/// `GET /claude_code_gateway/.well-known/oauth-authorization-server`.
pub async fn authorization_server_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let req_id = request_id(&headers);
    let (oauth, issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let mut doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "device_authorization_endpoint": format!("{issuer}/oauth/device/authorize"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["llm", "mcp", "a2a"],
    });
    if oauth.allow_dynamic_registration {
        doc["registration_endpoint"] = json!(format!("{issuer}/oauth/register"));
    }
    oauth_json(StatusCode::OK, doc, &req_id)
}

// --------------------------------------------------------------------------- //
// 2. Dynamic Client Registration (RFC 7591) for MCP clients
// --------------------------------------------------------------------------- //

const UNTRUSTED_REDIRECT: &str = "redirect_uri must be a loopback or app-scheme address, or its \
     host must be listed in access.oauth.trusted_redirect_hosts";

#[derive(Deserialize)]
struct RegisterRequest {
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    grant_types: Option<Vec<String>>,
}

/// Per-minute ceilings of the two anonymous endpoints that write a row, per
/// client address. An office behind one address stays below them.
const REGISTRATIONS_PER_MINUTE: i64 = 20;
const DEVICE_REQUESTS_PER_MINUTE: i64 = 60;

/// Admit one anonymous request of `kind`, or answer the 429.
#[allow(clippy::result_large_err)]
fn admit_anonymous(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    (kind, limit): (&str, i64),
    request_id: &str,
) -> Result<(), Response> {
    let ip = ip_key(&crate::proxy::client_host(state, peer, headers));
    let check = Check::hard(format!("{kind}:{ip}"), limit, kind);
    let Some(denial) = state.oauth_throttle.admit_batch(&[check]) else {
        return Ok(());
    };
    let mut resp = oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "too many requests from this address — try again later",
        request_id,
    );
    let seconds = denial.retry_after.ceil().max(1.0) as u64;
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(seconds));
    Err(resp)
}

/// `POST /oauth/register`
pub async fn register_client(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    let (oauth, _issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if !oauth.allow_dynamic_registration {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "registration_not_supported",
            "dynamic client registration is disabled",
            &req_id,
        );
    }
    if let Err(resp) = admit_anonymous(
        &state,
        peer,
        &headers,
        ("register", REGISTRATIONS_PER_MINUTE),
        &req_id,
    ) {
        return resp;
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                msg,
                &req_id,
            )
        }
    };
    let req: RegisterRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "request body must be valid JSON",
                &req_id,
            )
        }
    };
    let redirect_uris = req.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() || redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain 1 to 10 URIs",
            &req_id,
        );
    }
    for uri in &redirect_uris {
        if let Err(msg) = oauth::validate_redirect_uri(uri) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                &msg,
                &req_id,
            );
        }
        if !oauth::redirect_is_trusted(uri, &oauth.trusted_redirect_hosts) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                UNTRUSTED_REDIRECT,
                &req_id,
            );
        }
    }
    let client_name = req
        .client_name
        .unwrap_or_else(|| "MCP Client".to_owned())
        .chars()
        .take(120)
        .collect::<String>();
    let grant_types = match oauth::normalize_grant_types(req.grant_types) {
        Ok(g) => g,
        Err(msg) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                msg,
                &req_id,
            )
        }
    };
    match oauth::register_client(&state.db, &client_name, redirect_uris, grant_types).await {
        Ok(client) => {
            audit(
                &state,
                "oauth",
                "oauth.client_register",
                &client.client_id,
                &req_id,
            );
            oauth_json(
                StatusCode::CREATED,
                json!({
                    "client_id": client.client_id,
                    "client_name": client.client_name,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": client.grant_types,
                    "token_endpoint_auth_method": client.token_endpoint_auth_method,
                }),
                &req_id,
            )
        }
        Err(_) => db_unavailable(&req_id),
    }
}

// --------------------------------------------------------------------------- //
// 3. RFC 8628 Device Authorization Flow (Claude Code /login & einfachllm login)
// --------------------------------------------------------------------------- //

/// `POST /oauth/device/authorize`
pub async fn device_authorize(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    let (oauth, issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if let Err(resp) = admit_anonymous(
        &state,
        peer,
        &headers,
        ("device", DEVICE_REQUESTS_PER_MINUTE),
        &req_id,
    ) {
        return resp;
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    let params = match parse_params(&headers, &bytes) {
        Ok(p) => p,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    let client_id = params
        .get("client_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("einfachllm-cli");
    if !oauth::is_valid_client_id(client_id) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "invalid client_id",
            &req_id,
        );
    }
    let scope = match oauth::normalize_scope(
        params
            .get("scope")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("llm mcp"),
    ) {
        Ok(scope) => scope,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope", msg, &req_id),
    };

    match oauth::create_device_code(&state.db, client_id, &scope, oauth.device_code_ttl_seconds)
        .await
    {
        Ok((device_code, row)) => {
            let verification_uri = format!("{issuer}/oauth/device");
            let verification_uri_complete =
                format!("{issuer}/oauth/device?user_code={}", row.user_code);
            oauth_json(
                StatusCode::OK,
                json!({
                    "device_code": device_code,
                    "user_code": row.user_code,
                    "verification_uri": verification_uri,
                    "verification_uri_complete": verification_uri_complete,
                    "expires_in": oauth.device_code_ttl_seconds,
                    "interval": row.interval_secs,
                }),
                &req_id,
            )
        }
        Err(_) => db_unavailable(&req_id),
    }
}

#[derive(Deserialize, Default)]
pub struct DevicePageQuery {
    user_code: Option<String>,
}

/// `GET /oauth/device` — the advertised verification URI: hands the browser
/// over to the consent page under `/admin`, where the session cookie lives.
pub async fn device_handover(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let req_id = request_id(req.headers());
    if let Err(resp) = active_oauth(&state, &req_id) {
        return resp;
    }
    handover(
        &with_query("/admin/oauth/device", req.uri().query().unwrap_or("")),
        &req_id,
    )
}

/// `GET /admin/oauth/device` — browser verification & team-selection page.
pub async fn device_verify_page(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DevicePageQuery>,
) -> Response {
    let req_id = request_id(&headers);
    if let Err(resp) = active_oauth(&state, &req_id) {
        return resp;
    }
    let current = match q.user_code.as_deref() {
        Some(code) if !code.is_empty() => format!(
            "/admin/oauth/device?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("user_code", code)
                .finish()
        ),
        _ => "/admin/oauth/device".to_owned(),
    };
    let Some((principal, _)) =
        signed_in_user(&state, &headers, "/admin/oauth/device", &req_id).await
    else {
        return login_redirect_for(&state, &current, &req_id);
    };
    if principal.kind != PrincipalKind::User {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Sign in as a user</title><p>Device login requires a user account (not the master key).</p>".to_owned(),
            &req_id,
        );
    }
    let Some(user_id) = principal.user_id.as_deref() else {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Sign in as a user</title><p>Device login requires a user account (not the master key).</p>".to_owned(),
            &req_id,
        );
    };
    if !principal.can(Permission::KeysWrite) {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Not permitted</title><p>Device authorization requires the keys:write permission.</p>".to_owned(),
            &req_id,
        );
    }
    let teams = match oauth::user_teams(&state.db, user_id).await {
        Ok(t) => t,
        Err(_) => return db_unavailable(&req_id),
    };
    let teams: Vec<_> = teams
        .into_iter()
        .filter(|(tid, _)| reach_covers_token(&principal, Permission::KeysWrite, tid, user_id))
        .collect();
    if teams.is_empty() {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>No team</title><p>Your account is not a member of any team where you hold keys:write.</p>"
                .to_owned(),
            &req_id,
        );
    }
    // Nothing to approve before the page can say what is being approved: a
    // missing or dead code gets the form that asks for one.
    let typed = q.user_code.as_deref().unwrap_or("");
    let (client_id, scope) = match oauth::pending_device_request(&state.db, typed).await {
        Ok(Some(request)) => request,
        Ok(None) => return device_code_form(!typed.trim().is_empty(), &req_id),
        Err(_) => return db_unavailable(&req_id),
    };
    let code_val = html_escape(&oauth::normalize_user_code(typed));
    let mut options = String::new();
    for (tid, tname) in &teams {
        options.push_str(&format!(
            "<option value=\"{}\">{} ({})</option>",
            html_escape(tid),
            html_escape(tname),
            html_escape(tid),
        ));
    }
    let csrf = make_csrf_token(&state.server_key, user_id);
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Authorize device — einfachllm</title>\
         <style>{OAUTH_PAGE_CSS}</style>\
         <main>\
         <h1>Authorize {}</h1>\
         <p>Signed in as <strong>{}</strong>. Requested scope: <code>{}</code>.</p>\
         <p>Approving gives access to your account to the device that shows the code <strong>{code_val}</strong>.</p>\
         <p><strong>Unverified app.</strong> It chose the name above itself. \
         Approve only if you started this sign-in yourself and your own terminal shows this code. \
         If someone sent you the link or the code, deny it.</p>\
         <form method=\"POST\" action=\"/admin/oauth/device\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
         <input type=\"hidden\" name=\"user_code\" value=\"{code_val}\">\
         <label>Team<br><select name=\"team_id\">{options}</select></label>\
         <div class=\"actions\">\
         <button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\
         </div></form></main>",
        html_escape(&client_id),
        html_escape(user_id),
        html_escape(&scope),
        html_escape(&csrf),
    );
    html_response(StatusCode::OK, html, &req_id)
}

/// The device page before a usable code: asks for the one on the user's
/// terminal and leads back here with it.
fn device_code_form(rejected: bool, request_id: &str) -> Response {
    let notice = if rejected {
        "<p><strong>This code is not valid or has expired.</strong> Start the sign-in again to get a new one.</p>"
    } else {
        ""
    };
    html_response(
        StatusCode::OK,
        format!(
            "<!doctype html><meta charset=\"utf-8\"><title>Authorize device — einfachllm</title>\
             <style>{OAUTH_PAGE_CSS}</style>\
             <main>\
             <h1>Authorize a device</h1>{notice}\
             <form method=\"GET\" action=\"/admin/oauth/device\">\
             <label>Code shown in your terminal<br><input name=\"user_code\" required></label>\
             <div class=\"actions\"><button type=\"submit\">Continue</button></div></form></main>"
        ),
        request_id,
    )
}

/// `POST /admin/oauth/device` — approve or deny a pending device code.
pub async fn device_verify_submit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    if let Err(resp) = active_oauth(&state, &req_id) {
        return resp;
    }
    let Some((principal, from_cookie)) =
        signed_in_user(&state, &headers, "/admin/oauth/device", &req_id).await
    else {
        return detail_response(StatusCode::UNAUTHORIZED, "authentication required", &req_id);
    };
    if principal.kind != PrincipalKind::User {
        return detail_response(
            StatusCode::FORBIDDEN,
            "device authorization requires a user account",
            &req_id,
        );
    }
    let Some(user_id) = principal.user_id.as_deref() else {
        return detail_response(
            StatusCode::FORBIDDEN,
            "device authorization requires a user account",
            &req_id,
        );
    };
    if !principal.can(Permission::KeysWrite) {
        return detail_response(
            StatusCode::FORBIDDEN,
            "device authorization requires the keys:write permission",
            &req_id,
        );
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => return detail_response(StatusCode::BAD_REQUEST, msg, &req_id),
    };
    let params = match parse_params(&headers, &bytes) {
        Ok(p) => p,
        Err(msg) => return detail_response(StatusCode::BAD_REQUEST, msg, &req_id),
    };
    if let Err(resp) = check_oauth_form_csrf(
        &state,
        from_cookie,
        &headers,
        user_id,
        params.get("csrf_token").map(String::as_str),
        &req_id,
    ) {
        return resp;
    }
    let user_code = params.get("user_code").map(String::as_str).unwrap_or("");
    if user_code.trim().is_empty() {
        return detail_response(StatusCode::BAD_REQUEST, "user_code is required", &req_id);
    }
    let decision = params
        .get("decision")
        .map(String::as_str)
        .unwrap_or("approve");
    if decision == "deny" {
        match oauth::deny_device_code(&state.db, user_code).await {
            Ok(true) => {
                audit(
                    &state,
                    &principal.actor(),
                    "oauth.device_deny",
                    user_code,
                    &req_id,
                );
                return html_response(
                    StatusCode::OK,
                    "<!doctype html><title>Denied</title><p>Device authorization denied. You may close this tab.</p>".to_owned(),
                    &req_id,
                );
            }
            Ok(false) => {
                return detail_response(
                    StatusCode::BAD_REQUEST,
                    "invalid or expired device code",
                    &req_id,
                );
            }
            Err(_) => return db_unavailable(&req_id),
        }
    }
    let teams = match oauth::user_teams(&state.db, user_id).await {
        Ok(t) => t,
        Err(_) => return db_unavailable(&req_id),
    };
    let requested_team = params.get("team_id").map(String::as_str).unwrap_or("");
    let chosen_team = if requested_team.is_empty() && teams.len() == 1 {
        teams[0].0.as_str()
    } else if teams.iter().any(|(tid, _)| tid == requested_team) {
        requested_team
    } else {
        return detail_response(
            StatusCode::FORBIDDEN,
            "you are not a member of the selected team",
            &req_id,
        );
    };
    if !reach_covers_token(&principal, Permission::KeysWrite, chosen_team, user_id) {
        return detail_response(
            StatusCode::FORBIDDEN,
            "keys:write permission is required in the selected team",
            &req_id,
        );
    }
    match oauth::approve_device_code(&state.db, user_code, user_id, chosen_team).await {
        Ok(true) => {
            audit(
                &state,
                &principal.actor(),
                "oauth.device_approve",
                chosen_team,
                &req_id,
            );
            html_response(
                StatusCode::OK,
                format!(
                    "<!doctype html><title>Authorized</title>\
                     <p>Device authorized for team <strong>{}</strong>. You may close this tab and return to your terminal.</p>",
                    html_escape(chosen_team)
                ),
                &req_id,
            )
        }
        Ok(false) => detail_response(
            StatusCode::BAD_REQUEST,
            "invalid, already used, or expired device code",
            &req_id,
        ),
        Err(_) => db_unavailable(&req_id),
    }
}

// --------------------------------------------------------------------------- //
// 4. OAuth 2.1 Authorization Code + PKCE (MCP clients: Claude Desktop / Cursor)
// --------------------------------------------------------------------------- //

#[derive(Deserialize, Default)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    resource: Option<String>,
}

/// `GET /oauth/authorize` — the advertised authorization endpoint: hands
/// the browser over to the consent page under `/admin`.
pub async fn authorize_handover(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let req_id = request_id(req.headers());
    if let Err(resp) = active_oauth(&state, &req_id) {
        return resp;
    }
    handover(
        &with_query("/admin/oauth/authorize", req.uri().query().unwrap_or("")),
        &req_id,
    )
}

/// `GET /admin/oauth/authorize`
pub async fn authorize_page(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let req_id = request_id(&parts.headers);
    let (oauth, issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let raw_query = parts.uri.query().unwrap_or("");
    let q: AuthorizeQuery = serde_json::from_value(Value::Object(
        url::form_urlencoded::parse(raw_query.as_bytes())
            .into_owned()
            .map(|(k, v)| (k, Value::String(v)))
            .collect(),
    ))
    .unwrap_or_default();

    let client_id = q.client_id.as_deref().unwrap_or("");
    let redirect_uri = q.redirect_uri.as_deref().unwrap_or("");
    let client = match oauth::get_client(&state.db, client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "unknown client_id",
                &req_id,
            )
        }
        Err(_) => return db_unavailable(&req_id),
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri does not match registered client",
            &req_id,
        );
    }
    // Again here: a client may have registered before its host was removed
    // from the list, or before there was one.
    if !oauth::redirect_is_trusted(redirect_uri, &oauth.trusted_redirect_hosts) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            UNTRUSTED_REDIRECT,
            &req_id,
        );
    }
    // The client and its callback are verified: from here on an invalid
    // request is answered at the callback, with the client's `state`.
    let st = q.state.as_deref().unwrap_or("");
    if q.response_type.as_deref() != Some("code") {
        return callback_error(
            redirect_uri,
            "unsupported_response_type",
            "only response_type=code is supported",
            st,
            &req_id,
        );
    }
    let challenge = q.code_challenge.as_deref().unwrap_or("");
    if challenge.is_empty() || q.code_challenge_method.as_deref() != Some("S256") {
        return callback_error(
            redirect_uri,
            "invalid_request",
            "PKCE S256 code_challenge is required",
            st,
            &req_id,
        );
    }
    let scope = match oauth::normalize_scope(
        q.scope
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("mcp"),
    ) {
        Ok(scope) => scope,
        Err(msg) => return callback_error(redirect_uri, "invalid_scope", msg, st, &req_id),
    };
    let res = match q.resource.as_deref().filter(|r| !r.is_empty()) {
        None => String::new(),
        Some(raw) => match oauth::normalize_resource(raw, &issuer) {
            Some(resource) => resource,
            None => {
                return callback_error(
                    redirect_uri,
                    "invalid_target",
                    "resource is not served by this gateway",
                    st,
                    &req_id,
                )
            }
        },
    };

    let current = with_query("/admin/oauth/authorize", raw_query);
    let Some((principal, _)) =
        signed_in_user(&state, &parts.headers, "/admin/oauth/authorize", &req_id).await
    else {
        return login_redirect_for(&state, &current, &req_id);
    };
    if principal.kind != PrincipalKind::User {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Sign in as a user</title><p>OAuth authorization requires a user account.</p>".to_owned(),
            &req_id,
        );
    }
    let Some(user_id) = principal.user_id.as_deref() else {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Sign in as a user</title><p>OAuth authorization requires a user account.</p>".to_owned(),
            &req_id,
        );
    };
    if !principal.can(Permission::KeysWrite) {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>Not permitted</title><p>OAuth authorization requires the keys:write permission.</p>".to_owned(),
            &req_id,
        );
    }
    let teams = match oauth::user_teams(&state.db, user_id).await {
        Ok(t) => t,
        Err(_) => return db_unavailable(&req_id),
    };
    let teams: Vec<_> = teams
        .into_iter()
        .filter(|(tid, _)| reach_covers_token(&principal, Permission::KeysWrite, tid, user_id))
        .collect();
    if teams.is_empty() {
        return html_response(
            StatusCode::FORBIDDEN,
            "<!doctype html><title>No team</title><p>Your account is not a member of any team where you hold keys:write.</p>"
                .to_owned(),
            &req_id,
        );
    }
    let mut options = String::new();
    for (tid, tname) in &teams {
        options.push_str(&format!(
            "<option value=\"{}\">{} ({})</option>",
            html_escape(tid),
            html_escape(tname),
            html_escape(tid),
        ));
    }
    let recipient = match oauth::redirect_target(redirect_uri) {
        Some(oauth::RedirectTarget::Web(host)) => {
            format!("the website <strong>{}</strong>", html_escape(&host))
        }
        Some(oauth::RedirectTarget::App(scheme)) => format!(
            "the app on this device that opens <strong>{}:</strong> links",
            html_escape(&scheme)
        ),
        Some(oauth::RedirectTarget::Loopback) => {
            "a program running on <strong>this device</strong>".to_owned()
        }
        None => unreachable!("an untrusted redirect_uri was refused above"),
    };
    let csrf = make_csrf_token(&state.server_key, user_id);
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Authorize {} — einfachllm</title>\
         <style>{OAUTH_PAGE_CSS}</style>\
         <main>\
         <h1>Authorize {}</h1>\
         <p>Signed in as <strong>{}</strong>. Requested scope: <code>{}</code>.</p>\
         <p>Approving gives access to your account to {recipient}.</p>\
         <p><strong>Unverified app.</strong> It chose the name above itself. \
         Approve only if you started this sign-in yourself.</p>\
         <form method=\"POST\" action=\"/admin/oauth/authorize\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
         <input type=\"hidden\" name=\"client_id\" value=\"{}\">\
         <input type=\"hidden\" name=\"redirect_uri\" value=\"{}\">\
         <input type=\"hidden\" name=\"code_challenge\" value=\"{}\">\
         <input type=\"hidden\" name=\"code_challenge_method\" value=\"S256\">\
         <input type=\"hidden\" name=\"scope\" value=\"{}\">\
         <input type=\"hidden\" name=\"state\" value=\"{}\">\
         <input type=\"hidden\" name=\"resource\" value=\"{}\">\
         <label>Team<br><select name=\"team_id\">{options}</select></label>\
         <div class=\"actions\">\
         <button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\
         </div></form></main>",
        html_escape(&client.client_name),
        html_escape(&client.client_name),
        html_escape(user_id),
        html_escape(&scope),
        html_escape(&csrf),
        html_escape(client_id),
        html_escape(redirect_uri),
        html_escape(challenge),
        html_escape(&scope),
        html_escape(st),
        html_escape(&res),
    );
    html_response_with_form_target(StatusCode::OK, html, Some(redirect_uri), &req_id)
}

/// `POST /admin/oauth/authorize`
pub async fn authorize_submit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    let (oauth, issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let Some((principal, from_cookie)) =
        signed_in_user(&state, &headers, "/admin/oauth/authorize", &req_id).await
    else {
        return detail_response(StatusCode::UNAUTHORIZED, "authentication required", &req_id);
    };
    if principal.kind != PrincipalKind::User {
        return detail_response(
            StatusCode::FORBIDDEN,
            "OAuth authorization requires a user account",
            &req_id,
        );
    }
    let Some(user_id) = principal.user_id.as_deref() else {
        return detail_response(
            StatusCode::FORBIDDEN,
            "OAuth authorization requires a user account",
            &req_id,
        );
    };
    if !principal.can(Permission::KeysWrite) {
        return detail_response(
            StatusCode::FORBIDDEN,
            "OAuth authorization requires the keys:write permission",
            &req_id,
        );
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => return detail_response(StatusCode::BAD_REQUEST, msg, &req_id),
    };
    let params = match parse_params(&headers, &bytes) {
        Ok(p) => p,
        Err(msg) => return detail_response(StatusCode::BAD_REQUEST, msg, &req_id),
    };
    if let Err(resp) = check_oauth_form_csrf(
        &state,
        from_cookie,
        &headers,
        user_id,
        params.get("csrf_token").map(String::as_str),
        &req_id,
    ) {
        return resp;
    }
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let client = match oauth::get_client(&state.db, client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "unknown client_id",
                &req_id,
            )
        }
        Err(_) => return db_unavailable(&req_id),
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri does not match registered client",
            &req_id,
        );
    }
    // Again here: a client may have registered before its host was removed
    // from the list, or before there was one.
    if !oauth::redirect_is_trusted(redirect_uri, &oauth.trusted_redirect_hosts) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            UNTRUSTED_REDIRECT,
            &req_id,
        );
    }
    let st = params.get("state").map(String::as_str).unwrap_or("");
    let decision = params
        .get("decision")
        .map(String::as_str)
        .unwrap_or("approve");
    if decision == "deny" {
        let mut target = url::Url::parse(redirect_uri).expect("validated redirect_uri");
        {
            let mut pairs = target.query_pairs_mut();
            pairs.append_pair("error", "access_denied");
            if !st.is_empty() {
                pairs.append_pair("state", st);
            }
        }
        return redirect(target.as_str(), &req_id);
    }
    let challenge = params
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
    let method = params
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("");
    if challenge.is_empty() || method != "S256" {
        return callback_error(
            redirect_uri,
            "invalid_request",
            "PKCE S256 code_challenge is required",
            st,
            &req_id,
        );
    }
    let teams = match oauth::user_teams(&state.db, user_id).await {
        Ok(t) => t,
        Err(_) => return db_unavailable(&req_id),
    };
    let requested_team = params.get("team_id").map(String::as_str).unwrap_or("");
    let chosen_team = if requested_team.is_empty() && teams.len() == 1 {
        teams[0].0.as_str()
    } else if teams.iter().any(|(tid, _)| tid == requested_team) {
        requested_team
    } else {
        return detail_response(
            StatusCode::FORBIDDEN,
            "you are not a member of the selected team",
            &req_id,
        );
    };
    if !reach_covers_token(&principal, Permission::KeysWrite, chosen_team, user_id) {
        return detail_response(
            StatusCode::FORBIDDEN,
            "keys:write permission is required in the selected team",
            &req_id,
        );
    }
    let scope = match oauth::normalize_scope(
        params
            .get("scope")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("mcp"),
    ) {
        Ok(scope) => scope,
        Err(msg) => return callback_error(redirect_uri, "invalid_scope", msg, st, &req_id),
    };
    let resource = match params.get("resource").filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match oauth::normalize_resource(raw, &issuer) {
            Some(resource) => Some(resource),
            None => {
                return callback_error(
                    redirect_uri,
                    "invalid_target",
                    "resource is not served by this gateway",
                    st,
                    &req_id,
                )
            }
        },
    };

    let code = match oauth::create_auth_code(
        &state.db,
        client_id,
        redirect_uri,
        challenge,
        "S256",
        &scope,
        resource.as_deref(),
        user_id,
        chosen_team,
    )
    .await
    {
        Ok(c) => c,
        Err(_) => return db_unavailable(&req_id),
    };
    audit(
        &state,
        &principal.actor(),
        "oauth.authorize",
        client_id,
        &req_id,
    );
    let mut target = url::Url::parse(redirect_uri).expect("validated redirect_uri");
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &code);
        if !st.is_empty() {
            pairs.append_pair("state", st);
        }
    }
    redirect(target.as_str(), &req_id)
}

// --------------------------------------------------------------------------- //
// 5. Token Exchange & Revocation (/oauth/token, /oauth/revoke)
// --------------------------------------------------------------------------- //

/// `POST /oauth/token`
pub async fn token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    let (oauth, _issuer) = match active_oauth(&state, &req_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    let params = match parse_params(&headers, &bytes) {
        Ok(p) => p,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    match grant_type {
        "urn:ietf:params:oauth:grant-type:device_code" => {
            let Some(device_code) = params.get("device_code").filter(|s| !s.is_empty()) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "device_code is required",
                    &req_id,
                );
            };
            let client_id = params.get("client_id").map(String::as_str);
            match oauth::poll_device_code(
                &state.db,
                device_code,
                client_id,
                oauth.access_token_ttl_seconds,
                oauth.refresh_token_ttl_seconds,
            )
            .await
            {
                Ok(DevicePollOutcome::Pending) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "authorization_pending",
                    "waiting for user authorization",
                    &req_id,
                ),
                Ok(DevicePollOutcome::SlowDown) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "slow_down",
                    "polling too frequently",
                    &req_id,
                ),
                Ok(DevicePollOutcome::AccessDenied) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "access_denied",
                    "user denied the authorization request",
                    &req_id,
                ),
                Ok(DevicePollOutcome::Expired) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "expired_token",
                    "device code has expired",
                    &req_id,
                ),
                Ok(DevicePollOutcome::InvalidGrant) => oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "invalid or already used device code",
                    &req_id,
                ),
                Ok(DevicePollOutcome::Issued(tok)) => {
                    audit(
                        &state,
                        &format!("u:{}", tok.user_id),
                        "oauth.token_issue",
                        &tok.id,
                        &req_id,
                    );
                    token_response(&tok, &req_id)
                }
                Err(_) => db_unavailable(&req_id),
            }
        }
        "authorization_code" => {
            let code = params.get("code").map(String::as_str).unwrap_or("");
            let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            let verifier = params
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");
            if code.is_empty() || client_id.is_empty() || redirect_uri.is_empty() || verifier.is_empty() {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code, client_id, redirect_uri, and code_verifier are required",
                    &req_id,
                );
            }
            match oauth::exchange_auth_code(
                &state.db,
                code,
                client_id,
                redirect_uri,
                verifier,
                oauth.access_token_ttl_seconds,
                oauth.refresh_token_ttl_seconds,
            )
            .await
            {
                Ok(tok) => {
                    audit(
                        &state,
                        &format!("u:{}", tok.user_id),
                        "oauth.token_issue",
                        &tok.id,
                        &req_id,
                    );
                    token_response(&tok, &req_id)
                }
                Err(TokenExchangeError::InvalidGrant(msg)) => {
                    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", msg, &req_id)
                }
                Err(TokenExchangeError::InvalidGrantRevoked(msg, hashes)) => {
                    for h in &hashes {
                        state.cache.invalidate(h).await;
                    }
                    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", msg, &req_id)
                }
                Err(TokenExchangeError::Db(_)) => db_unavailable(&req_id),
            }
        }
        "refresh_token" => {
            let refresh = params
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
            if refresh.is_empty() {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                    &req_id,
                );
            }
            let client_id = params.get("client_id").map(String::as_str);
            match oauth::rotate_refresh_token(
                &state.db,
                refresh,
                client_id,
                oauth.access_token_ttl_seconds,
                oauth.refresh_token_ttl_seconds,
            )
            .await
            {
                Ok(tok) => {
                    // The rotation's `key.revoke` for the peers committed with
                    // it; drop this pod's cached principal of the old token.
                    if let Some(old_hash) = tok.previous_access_token_hash.as_deref() {
                        state.cache.invalidate(old_hash).await;
                    }
                    audit(
                        &state,
                        &format!("u:{}", tok.user_id),
                        "oauth.token_refresh",
                        &tok.id,
                        &req_id,
                    );
                    token_response(&tok, &req_id)
                }
                Err(TokenExchangeError::InvalidGrant(msg)) => {
                    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", msg, &req_id)
                }
                Err(TokenExchangeError::InvalidGrantRevoked(msg, hashes)) => {
                    for h in &hashes {
                        state.cache.invalidate(h).await;
                    }
                    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", msg, &req_id)
                }
                Err(TokenExchangeError::Db(_)) => db_unavailable(&req_id),
            }
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types: authorization_code, refresh_token, urn:ietf:params:oauth:grant-type:device_code",
            &req_id,
        ),
    }
}

/// `POST /oauth/revoke` (RFC 7009)
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let req_id = request_id(&headers);
    if let Err(resp) = active_oauth(&state, &req_id) {
        return resp;
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    let params = match parse_params(&headers, &bytes) {
        Ok(p) => p,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg, &req_id),
    };
    if let Some(tok) = params.get("token").filter(|s| !s.is_empty()) {
        match oauth::revoke_by_secret(&state.db, tok).await {
            Ok(hashes) => {
                if !hashes.is_empty() {
                    invalidate_local(&state, &hashes).await;
                    audit(&state, "oauth", "oauth.token_revoke", "self", &req_id);
                }
            }
            // A failed write is not "unknown token": the token may still be
            // live, so the caller is told to retry (RFC 7009 §2.2.1).
            Err(_) => {
                return oauth_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "revocation could not be recorded; retry",
                    &req_id,
                )
            }
        }
    }
    // RFC 7009 §2.2: 200 OK whether the token existed or not.
    with_request_id(StatusCode::OK.into_response(), &req_id)
}

// --------------------------------------------------------------------------- //
// 6. Admin OAuth Token Management (tenant-scoped)
// --------------------------------------------------------------------------- //

#[derive(Deserialize, Default)]
pub struct ListTokensQuery {
    team_id: Option<String>,
    user_id: Option<String>,
    include_revoked: Option<bool>,
}

fn reach_covers_token(
    principal: &einfachllm_core::rbac::Principal,
    perm: Permission,
    team_id: &str,
    user_id: &str,
) -> bool {
    let reach = principal.reach(perm);
    if reach.everything || reach.teams.iter().any(|t| t == team_id) {
        return true;
    }
    let caller_uid = principal.user_id.as_deref().unwrap_or("");
    !caller_uid.is_empty()
        && caller_uid == user_id
        && (reach.own || reach.own_in.iter().any(|t| t == team_id))
}

/// `GET /admin/api/oauth-tokens`
pub async fn admin_list_tokens(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ListTokensQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/oauth-tokens",
        Permission::KeysRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    // The caller's reach and the filters run in the query, before its row
    // limit, so tokens out of reach cannot crowd out the ones in reach.
    let reach = ctx.principal.reach(Permission::KeysRead);
    let rows = match oauth::list_tokens(
        &state.db,
        &oauth::TokenListFilter {
            reach: &reach,
            team_id: q.team_id.as_deref(),
            user_id: q.user_id.as_deref(),
            include_revoked: q.include_revoked.unwrap_or(false),
        },
    )
    .await
    {
        Ok(r) => r,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let filtered: Vec<_> = rows
        .into_iter()
        .filter(|t| {
            reach_covers_token(&ctx.principal, Permission::KeysRead, &t.team_id, &t.user_id)
        })
        .collect();
    json_response(json!({ "tokens": filtered }), &ctx.request_id)
}

/// `POST /admin/api/oauth-tokens/{token_id}/revoke`
pub async fn admin_revoke_token(
    State(state): State<Arc<AppState>>,
    Path(token_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/api/oauth-tokens/{token_id}/revoke");
    let ctx = match require(&state, &headers, &path, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Err(resp) = enforce_cookie_csrf(
        &state,
        &ctx.principal.actor(),
        ctx.from_cookie,
        &headers,
        &path,
        &ctx.request_id,
    ) {
        return resp;
    }
    let token = match oauth::get_token_by_id(&state.db, &token_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return detail_response(
                StatusCode::NOT_FOUND,
                "OAuth token not found",
                &ctx.request_id,
            )
        }
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    // Out of reach answers exactly like an unknown id: a foreign tenant's
    // token id must not be confirmable.
    if !reach_covers_token(
        &ctx.principal,
        Permission::KeysWrite,
        &token.team_id,
        &token.user_id,
    ) {
        return detail_response(
            StatusCode::NOT_FOUND,
            "OAuth token not found",
            &ctx.request_id,
        );
    }
    match oauth::revoke_by_id(&state.db, &token_id).await {
        Ok(Some(hashes)) => {
            invalidate_local(&state, &hashes).await;
            audit(
                &state,
                &ctx.principal.actor(),
                "oauth.token_revoke",
                &token_id,
                &ctx.request_id,
            );
            json_response(json!({ "id": token_id, "revoked": true }), &ctx.request_id)
        }
        Ok(None) => detail_response(
            StatusCode::NOT_FOUND,
            "OAuth token not found",
            &ctx.request_id,
        ),
        Err(_) => db_unavailable(&ctx.request_id),
    }
}
