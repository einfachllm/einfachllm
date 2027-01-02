//! The one-time admin connect flow for `authorization_code` MCP upstreams
//!.
//!
//! Hosted MCP servers like GitHub's offer no machine-to-machine grant — their
//! OAuth is user-delegated. So an admin authorizes this gateway once:
//! `GET /admin/mcp/{id}/oauth/authorize` sends the browser to the IdP, and
//! `GET /admin/mcp/{id}/oauth/callback` exchanges the returned code and
//! stores the access and refresh tokens. From then on the gateway refreshes
//! them lazily (see [`crate::mcp`]) — agents keep using their einfachllm API
//! key and never see any of this.
//!
//! **The signed state cookie is the callback's only authorization proof.**
//! The callback arrives as a cross-site top-level GET, which the
//! `SameSite=strict` admin session cookie does not accompany, so the session
//! cannot authorize it. The state cookie is minted only after the
//! `config:write` check, signed with the master key, short-lived, and bound
//! to *both* the server id and the CSRF `state` parameter — a state minted
//! for one server cannot land tokens under another. PKCE (S256) rides along:
//! IdPs that support it get the extra binding, those that ignore it lose
//! nothing.
//!
//! The browser sees a confirmation page, never a token.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::header::{HeaderValue, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::snapshot::{McpOAuth, McpServer};
use einfachllm_core::config::DpConfig;
use einfachllm_core::errors::{detail_response, request_id, with_request_id};
use einfachllm_core::rbac::{Permission, PrincipalKind};
use serde::Deserialize;

use einfachllm_core::mcp_state::{
    mint_state, verify_state_at, COOKIE_PATH, MAX_AGE_SECONDS, STATE_COOKIE,
};

use crate::proxy::AppState;

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn audit(state: &AppState, actor: &str, action: &str, target: &str, request_id: &str) {
    let status = if action.ends_with(".error") {
        "error"
    } else {
        "success"
    };
    // Inside an admin request the audit sink counts the row itself.
    if einfachllm_core::admin_access::admin_address().is_none() {
        state.metrics.record_audit(action, status);
    }
    let mut row = AuditEvent::new(
        actor.to_owned(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    );
    row.status = status;
    state.audit.record(row);
}

/// The server and its delegated auth, or the refusal the gateway renders.
fn delegated<'a>(
    cfg: &'a DpConfig,
    server_id: &str,
    request_id: &str,
) -> Result<(&'a McpServer, &'a McpOAuth), Response> {
    let Some(server) = cfg.mcp_registry.iter().find(|s| s.id == server_id) else {
        return Err(detail_response(
            StatusCode::NOT_FOUND,
            &format!(
                "unknown MCP server {}",
                einfachllm_core::textfmt::quote(server_id)
            ),
            request_id,
        ));
    };
    match &server.auth {
        Some(auth) if auth.delegated() => Ok((server, auth)),
        _ => Err(detail_response(
            StatusCode::BAD_REQUEST,
            &format!(
                "MCP server {} does not use the authorization_code flow",
                einfachllm_core::textfmt::quote(server_id)
            ),
            request_id,
        )),
    }
}

fn set_cookie(value: &str, max_age: i64, secure: bool) -> String {
    let mut cookie = format!(
        "{STATE_COOKIE}={value}; HttpOnly; Max-Age={max_age}; Path={COOKIE_PATH}; SameSite=lax"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_cookie() -> String {
    format!(
        "{STATE_COOKIE}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; \
         Path={COOKIE_PATH}; SameSite=lax"
    )
}

fn append_cookie(resp: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        resp.headers_mut().append(SET_COOKIE, value);
    }
}

fn html(body: String, status: StatusCode, request_id: &str) -> Response {
    // The OAuth callback answers HTML on the admin origin: without a policy a
    // script reflected into this page (a `message`, a server id) could call
    // `/admin/api` with the operator's session cookie. The pages are static —
    // no scripts at all — so the same document policy the SPA shell gets
    // (which allows only hash-pinned inline scripts, and here there are none)
    // applies unchanged.
    let headers =
        crate::security_headers::document(body.as_bytes(), crate::security_headers::Document::Spa);
    let mut resp = (status, [("content-type", "text/html; charset=utf-8")], body).into_response();
    for (name, value) in headers {
        resp.headers_mut().insert(name, value);
    }
    resp = with_request_id(resp, request_id);
    resp
}

/// Coarse, static messages only — IdP and token details are never surfaced.
fn fail_page(message: &str, request_id: &str) -> Response {
    let mut resp = html(
        format!(
            "<!doctype html>\n<meta charset=\"utf-8\">\n<title>MCP connect failed</title>\n\
             <p>{message}</p>\n"
        ),
        StatusCode::BAD_REQUEST,
        request_id,
    );
    append_cookie(&mut resp, &clear_cookie());
    resp
}

/// The callback URL the IdP was registered with. Must be configured explicitly
/// — deriving it from client-supplied `Host` or `X-Forwarded-Proto` headers
/// would allow an attacker to redirect the authorization code elsewhere.
fn redirect_url(auth: &McpOAuth) -> Result<String, &'static str> {
    auth.redirect_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or("MCP server OAuth requires an explicit auth.redirect_url")
}

/// Drop this pod's cached credential so the next call picks the new one up at
/// once. Peers receive `mcp.oauth.changed` via `pg_notify` and call
/// [`apply_peer_invalidation`].
fn forget_cached(state: &AppState, server_id: &str) {
    state
        .mcp_tokens
        .lock()
        .expect("mcp token lock")
        .remove(server_id);
    // The deployment identity's session — under either key spelling, since
    // whether the server is delegated decides how the key was built. A
    // user's own session was negotiated under their own token and survives.
    let deployment_key = crate::mcp::deployment_identity_key(server_id);
    {
        let mut sessions = state.mcp_sessions.lock().expect("mcp session lock");
        sessions.remove(server_id);
        sessions.remove(&deployment_key);
    }
    {
        let mut tools = state.mcp_tools.lock().expect("mcp tools lock");
        tools.remove(server_id);
        tools.remove(&deployment_key);
    }
    state
        .mcp_token_force
        .lock()
        .expect("mcp token lock")
        .remove(server_id);
    state
        .mcp_token_failures
        .lock()
        .expect("mcp token failure lock")
        .remove(server_id);
}

/// The per-user counterpart: drop that user's cached token (positive or
/// negative) so the next call resolves the new row, and the pod's session
/// for the server, handshaken under the old credential.
fn forget_user_cached(state: &AppState, server_id: &str, user_id: &str) {
    state
        .mcp_user_tokens
        .lock()
        .expect("mcp user token lock")
        .remove(&(server_id.to_owned(), user_id.to_owned()));
    state
        .mcp_user_token_force
        .lock()
        .expect("mcp user token lock")
        .remove(&(server_id.to_owned(), user_id.to_owned()));
    state
        .mcp_user_token_failures
        .lock()
        .expect("mcp user token failure lock")
        .remove(&(server_id.to_owned(), user_id.to_owned()));
    // The session this user's key negotiated under their own token, and the
    // tools list cached under it: after a disconnect they fall back to the
    // deployment credential, whose tool set may differ.
    let user_key = crate::mcp::user_identity_key(server_id, user_id);
    state
        .mcp_sessions
        .lock()
        .expect("mcp session lock")
        .remove(&user_key);
    state
        .mcp_tools
        .lock()
        .expect("mcp tools lock")
        .remove(&user_key);
}

/// Drop every cached MCP OAuth token, forced-refresh flag, session and tools
/// list belonging to `user_id` across all servers. Called when the user is
/// disabled or deleted so delegated tokens never outlive the account.
pub(crate) fn forget_all_user_cached(state: &AppState, user_id: &str) {
    state
        .mcp_user_tokens
        .lock()
        .expect("mcp user token lock")
        .retain(|(_, u), _| u != user_id);
    state
        .mcp_user_token_force
        .lock()
        .expect("mcp user token lock")
        .retain(|(_, u)| u != user_id);
    state
        .mcp_user_token_failures
        .lock()
        .expect("mcp user token failure lock")
        .retain(|(_, u), _| u != user_id);
    state
        .mcp_sessions
        .lock()
        .expect("mcp session lock")
        .retain(|k, _| !crate::mcp::is_user_identity_key(k, user_id));
    state
        .mcp_tools
        .lock()
        .expect("mcp tools lock")
        .retain(|k, _| !crate::mcp::is_user_identity_key(k, user_id));
}

/// Delete all per-user delegated MCP OAuth tokens for `user_id` inside `tx`
/// and notify peer pods to evict their cached tokens/sessions for that user.
pub(crate) async fn purge_user_tokens_in_tx(
    tx: &mut einfachllm_core::dbx::Tx,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    tx.execute(
        "DELETE FROM mcp_user_oauth_tokens WHERE user_id = ?",
        &[einfachllm_core::dbx::Val::str(user_id)],
    )
    .await?;
    let payload = serde_json::json!({"user": user_id}).to_string();
    einfachllm_core::events::notify(
        tx,
        einfachllm_core::events::MCP_OAUTH_CHANGED,
        Some(&payload),
    )
    .await?;
    Ok(())
}

/// Apply an `mcp.oauth.changed` event from a peer pod (or a full flush on
/// `None` when the Postgres listener reconnected after a gap).
pub(crate) fn apply_peer_invalidation(state: &AppState, payload: Option<&str>) {
    if let Some(raw) = payload {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
            if let Some(server_id) = value.get("server").and_then(|v| v.as_str()) {
                match value.get("user").and_then(|v| v.as_str()) {
                    Some(user_id) => forget_user_cached(state, server_id, user_id),
                    None => forget_cached(state, server_id),
                }
                return;
            }
            if let Some(user_id) = value.get("user").and_then(|v| v.as_str()) {
                forget_all_user_cached(state, user_id);
                return;
            }
        }
    }
    state.mcp_tokens.lock().expect("mcp token lock").clear();
    state
        .mcp_token_force
        .lock()
        .expect("mcp token lock")
        .clear();
    state
        .mcp_token_failures
        .lock()
        .expect("mcp token failure lock")
        .clear();
    state
        .mcp_user_tokens
        .lock()
        .expect("mcp user token lock")
        .clear();
    state
        .mcp_user_token_force
        .lock()
        .expect("mcp user token lock")
        .clear();
    state
        .mcp_user_token_failures
        .lock()
        .expect("mcp user token failure lock")
        .clear();
    state.mcp_sessions.lock().expect("mcp session lock").clear();
    state.mcp_tools.lock().expect("mcp tools lock").clear();
}

pub(crate) fn oauth_event_payload(server_id: &str, user_id: Option<&str>) -> String {
    serde_json::json!({"server": server_id, "user": user_id}).to_string()
}

/// Whether a per-user OAuth callback may still land the token: the user row
/// exists, is enabled, and was not deleted/recreated or session-revoked after
/// the state cookie was minted. Mirrors the admin session freshness rule.
async fn user_scope_still_valid(
    state: &AppState,
    user_id: &str,
    issued_at_ms: i64,
) -> Result<bool, sqlx::Error> {
    let mut tx = einfachllm_core::dbx::begin(&state.db).await?;
    let valid = user_scope_current_in_tx(&mut tx, user_id, issued_at_ms).await?;
    tx.rollback().await;
    Ok(valid)
}

async fn user_scope_current_in_tx(
    tx: &mut einfachllm_core::dbx::Tx,
    user_id: &str,
    issued_at_ms: i64,
) -> Result<bool, sqlx::Error> {
    let sql = if tx.is_postgres() {
        "SELECT disabled, to_char(session_revoked_at AT TIME ZONE 'UTC', \
         'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS session_revoked_at \
         FROM users WHERE id = ?"
    } else {
        "SELECT disabled, session_revoked_at FROM users WHERE id = ?"
    };
    let row = tx
        .fetch_optional(sql, &[einfachllm_core::dbx::Val::str(user_id)])
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    if row.bool_("disabled") {
        return Ok(false);
    }
    let revoked = row
        .opt_string("session_revoked_at")
        .as_deref()
        .and_then(einfachllm_core::adminauth::parse_revoked_epoch);
    Ok(!revoked.is_some_and(|ms| issued_at_ms <= ms))
}

/// Whether the administrator or operator who started the deployment-wide
/// flow may still finish it. The signed state lasts ten minutes; in that
/// window the initiator may be disabled, logged out, lose the permission
/// that admitted them, or have their operator token revoked/expired. Re-read
/// the database afresh (never the 30 s admin principal cache — this is a
/// credential write), and require `config:write` at completion as at start.
async fn deployment_actor_still_valid(
    state: &AppState,
    actor: &str,
    issued_at_ms: i64,
) -> Result<bool, ()> {
    use einfachllm_core::dbx::Val;
    if actor == "master" {
        if state.master_key.is_empty() {
            return Ok(false);
        }
        // Master carries config:write always, but a logout/security event
        // stamps `master_credential.session_revoked_at`; a flow started
        // before that stamp must not still land tokens afterwards.
        let sql = if matches!(&*state.db, einfachllm_core::auth::Db::Postgres(_)) {
            "SELECT to_char(session_revoked_at AT TIME ZONE 'UTC', \
             'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS session_revoked_at \
             FROM master_credential WHERE id = 1"
        } else {
            "SELECT session_revoked_at FROM master_credential WHERE id = 1"
        };
        let rows = einfachllm_core::dbx::all_rows_with(&state.db, sql, &[])
            .await
            .map_err(|_| ())?;
        let revoked_at_ms = rows.first().and_then(|row| {
            row.opt_string("session_revoked_at")
                .as_deref()
                .and_then(einfachllm_core::adminauth::parse_revoked_epoch)
        });
        return Ok(!revoked_at_ms.is_some_and(|revoked| issued_at_ms <= revoked));
    }
    if let Some(operator_id) = actor.strip_prefix("operator:") {
        if operator_id.is_empty() {
            return Ok(false);
        }
        let sql = if matches!(&*state.db, einfachllm_core::auth::Db::Postgres(_)) {
            "SELECT permissions::text AS permissions FROM operator_tokens \
             WHERE id = ? AND revoked = false \
             AND (expires_at IS NULL OR expires_at >= now())"
        } else {
            "SELECT CAST(permissions AS TEXT) AS permissions FROM operator_tokens \
             WHERE id = ? AND revoked = 0 \
             AND (expires_at IS NULL OR julianday(expires_at) >= julianday('now'))"
        };
        let rows = einfachllm_core::dbx::all_rows_with(&state.db, sql, &[Val::str(operator_id)])
            .await
            .map_err(|_| ())?;
        let Some(row) = rows.first() else {
            return Ok(false);
        };
        let permissions =
            serde_json::from_str::<Vec<String>>(&row.string_("permissions")).unwrap_or_default();
        return Ok(permissions
            .iter()
            .any(|permission| permission == Permission::ConfigWrite.value()));
    }
    if let Some(user_id) = actor.strip_prefix("user:") {
        if user_id.is_empty() {
            return Ok(false);
        }
        let admin = einfachllm_core::adminauth::AdminConfig::from_snapshot(
            state.master_key.clone(),
            state.server_key.clone(),
            &state.current_config(),
        );
        let cache = einfachllm_core::adminauth::PrincipalCache::with_ttl(std::time::Duration::ZERO);
        let subject = format!("u:{user_id}");
        let (principal, revoked_at_ms) =
            einfachllm_core::adminauth::resolve_principal_with_revoked(
                &subject, &state.db, &admin, &cache,
            )
            .await
            .map_err(|_| ())?;
        if revoked_at_ms.is_some_and(|revoked| issued_at_ms <= revoked) {
            return Ok(false);
        }
        return Ok(principal.is_some_and(|principal| principal.can(Permission::ConfigWrite)));
    }
    Ok(false)
}

/// The state cookie's scope marker for the per-user flow. The deployment
/// authorize endpoint stores its token deployment-wide whatever its actor
/// reads (a session user's `actor()` is `user:<id>`); the user flow encodes
/// its scope explicitly, so the callback can tell the two apart by prefix
/// instead of guessing from the actor shape.
const USER_SCOPE_PREFIX: &str = "selfuser:";

/// `GET /admin/mcp/{id}/oauth/authorize`: the signed state cookie and a 302
/// to the IdP.
pub async fn authorize(
    State(state): State<Arc<AppState>>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/mcp/{server_id}/oauth/authorize");
    let ctx =
        match crate::admin_api::require(&state, &headers, &path, Permission::ConfigWrite).await {
            Ok(ctx) => ctx,
            Err(response) => return response,
        };
    let actor = ctx.principal.actor();
    start_flow(state, server_id, headers, actor, "mcp.oauth.start").await
}

/// `GET /admin/mcp/{id}/oauth/user/authorize`: the per-user connect flow —
/// any signed-in user connects **their own** account for a delegated server,
/// without `config:write`. The callback stores the tokens under the user's
/// id, and the data plane resolves a key's calls through its owner's row
/// first, falling back to the deployment credential.
///
/// Scope note (§ the "unknown vs out-of-reach" rule): MCP server definitions
/// are deployment configuration, not tenant data — `mcp_registry` has no
/// team/owner dimension (`ProvidersRead` and `ConfigWrite` are all-scope
/// permissions), so there is no reach predicate to test a server id against
/// and inventing one would refuse nothing real. What this flow can leak is
/// nothing: it connects only the caller's own account (`ctx.principal`'s
/// user), stores under that user id, and the data plane still enforces the
/// calling key's `allowed_mcp_servers`/policy layers at call time. An
/// unknown server id is a 404 (`delegated`), which is the same answer an
/// unreachable one would get.
pub async fn authorize_user(
    State(state): State<Arc<AppState>>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/admin/mcp/{server_id}/oauth/user/authorize");
    let ctx = match crate::admin_api::require(&state, &headers, &path, Permission::KeysRead).await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    // Only a real user session connects a personal account: the master key
    // and an operator token have no user identity to store the tokens under
    // (an operator token holds `keys:read`, so the kind check is load-bearing).
    let user_id = match (&ctx.principal.kind, &ctx.principal.user_id) {
        (PrincipalKind::User, Some(user_id)) => user_id.clone(),
        _ => {
            return detail_response(
                StatusCode::FORBIDDEN,
                "sign in as a user to connect your own account",
                &ctx.request_id,
            );
        }
    };
    start_flow(
        state,
        server_id,
        headers,
        format!("{USER_SCOPE_PREFIX}{user_id}"),
        "mcp.oauth.user.start",
    )
    .await
}

/// The shared authorize half of both flows: server check, signed state
/// cookie, 302 to the IdP. `actor` is stored inside the state and comes back
/// for the audit line and the storage scope.
async fn start_flow(
    state: Arc<AppState>,
    server_id: String,
    headers: HeaderMap,
    actor: String,
    action: &'static str,
) -> Response {
    let request_id = request_id(&headers);
    let config = state.current_config();
    let (server, auth) = match delegated(&config, &server_id, &request_id) {
        Ok(pair) => pair,
        Err(response) => return response,
    };
    if state.server_key.is_empty() {
        // The state cookie is signed with the server key; without one none
        // can be minted or verified — the same contract as admin sessions.
        return detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin API disabled: neither a master key nor an encryption key is configured",
            &request_id,
        );
    }
    let Some(authorization_url) = &auth.authorization_url else {
        return detail_response(
            StatusCode::BAD_REQUEST,
            &format!(
                "MCP server {} has no authorization_url",
                einfachllm_core::textfmt::quote(&server.id)
            ),
            &request_id,
        );
    };
    let redirect = match redirect_url(auth) {
        Ok(url) => url,
        Err(message) => {
            return detail_response(StatusCode::INTERNAL_SERVER_ERROR, message, &request_id);
        }
    };
    let (cookie, csrf, verifier) = mint_state(
        &state.server_key,
        &server.id,
        &actor,
        chrono::Utc::now().timestamp_millis(),
    );
    let mut query = vec![
        ("response_type", "code".to_owned()),
        ("client_id", auth.client_id.clone()),
        ("redirect_uri", redirect),
        ("state", csrf),
        (
            "code_challenge",
            einfachllm_core::oidc::pkce_challenge(&verifier),
        ),
        ("code_challenge_method", "S256".to_owned()),
    ];
    if let Some(scope) = &auth.scope {
        query.push(("scope", scope.clone()));
    }
    // Appended to whatever query the configured URL already carries (an
    // IdP's `audience=` parameter, say), never glued on with a second `?`.
    let Ok(mut url) = url::Url::parse(authorization_url) else {
        return detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "authorization_url is not a valid URL",
            &request_id,
        );
    };
    url.query_pairs_mut()
        .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
    let url = url.to_string();
    audit(&state, &actor, action, &server.id, &request_id);
    let mut resp = Response::builder()
        .status(StatusCode::FOUND)
        .body(axum::body::Body::empty())
        .expect("302 builds")
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&url) {
        resp.headers_mut().insert(LOCATION, value);
    }
    append_cookie(
        &mut resp,
        &set_cookie(&cookie, MAX_AGE_SECONDS, config.session_cookie_secure),
    );
    with_request_id(resp, &request_id)
}

/// `GET /admin/mcp/{id}/oauth/callback`: CSRF check, code exchange, token
/// stored.
pub async fn callback(
    State(state): State<Arc<AppState>>,
    Path(server_id): Path<String>,
    Query(params): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    let request_id = request_id(&headers);
    if let Err(resp) = crate::admin_api::require_admin_address(
        &state,
        &headers,
        "/admin/mcp/{server_id}/oauth/callback",
        &request_id,
    ) {
        return resp;
    }
    if state.server_key.is_empty() {
        return detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin API disabled: neither a master key nor an encryption key is configured",
            &request_id,
        );
    }
    // The signed state first, before the server is even looked up: this
    // endpoint is unauthenticated, and the cookie binds the server id, so a
    // server that is not configured, or not on the delegated flow, is
    // answered exactly like a missing or invalid state — the configured set
    // is not probeable from here.
    let verified = match (
        // Every `Cookie` header (HTTP/2 may split them), like the admin session.
        einfachllm_core::adminauth::cookie_value(&headers, STATE_COOKIE),
        params.state.as_deref(),
    ) {
        (Some(cookie), Some(state_param)) => verify_state_at(
            &cookie,
            &state.server_key,
            &server_id,
            state_param,
            chrono::Utc::now().timestamp_millis(),
        ),
        _ => None,
    };
    // Read before the config it belongs to: a publish in between makes
    // `store_token` refuse, never store under a server that has moved.
    let config_version = state
        .config_version
        .load(std::sync::atomic::Ordering::Acquire);
    let config = state.current_config();
    let routed = delegated(&config, &server_id, &request_id).ok();
    let (Some((actor, verifier, issued_at_ms)), Some((server, auth))) = (verified, routed) else {
        // The target names the server only once it is known to be one:
        // the path segment is unbounded caller text otherwise.
        let target = match config.mcp_registry.iter().find(|s| s.id == server_id) {
            Some(server) => format!("{}:state_invalid", server.id),
            None => "state_invalid".to_owned(),
        };
        audit(&state, "unknown", "mcp.oauth.error", &target, &request_id);
        return fail_page(
            "The authorization state is missing, expired, or invalid. \
             Restart the flow from the authorize endpoint.",
            &request_id,
        );
    };

    // The scope the state was minted under decides where the tokens land:
    // `selfuser:<id>` is the per-user flow's own account, everything else is
    // the deployment-wide credential.
    let user_scope = actor.strip_prefix(USER_SCOPE_PREFIX).map(str::to_owned);
    if let Some(user) = user_scope.as_deref() {
        match user_scope_still_valid(&state, user, issued_at_ms).await {
            Ok(true) => {}
            Ok(false) => {
                audit(
                    &state,
                    &actor,
                    "mcp.oauth.user.error",
                    &format!("{}:identity_revoked", server.id),
                    &request_id,
                );
                return fail_page(
                    "The account that started this connection is no longer active. \
                     Restart the flow from the MCP page.",
                    &request_id,
                );
            }
            Err(_) => {
                return detail_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database unavailable",
                    &request_id,
                )
            }
        }
    }
    let (connect_action, error_action) = if user_scope.is_some() {
        ("mcp.oauth.user.connect", "mcp.oauth.user.error")
    } else {
        ("mcp.oauth.connect", "mcp.oauth.error")
    };
    // The IdP reports failures (the admin cancelled, a misconfiguration) as
    // an `?error=` redirect instead of a code. The audit carries the IdP's
    // registered error slug only, never free text from the URL.
    if let Some(error) = &params.error {
        let slug: String = error.chars().take(64).collect();
        audit(
            &state,
            &actor,
            error_action,
            &format!("{}:{slug}", server.id),
            &request_id,
        );
        return fail_page(
            "The identity provider reported an error. Restart the authorization.",
            &request_id,
        );
    }
    let Some(code) = params.code.as_deref() else {
        audit(
            &state,
            &actor,
            error_action,
            &format!("{}:state_invalid", server.id),
            &request_id,
        );
        return fail_page(
            "The authorization state is missing, expired, or invalid. \
             Restart the flow from the authorize endpoint.",
            &request_id,
        );
    };

    let redirect = match redirect_url(auth) {
        Ok(url) => url,
        Err(_) => {
            audit(
                &state,
                &actor,
                error_action,
                &format!("{}:redirect_url_unconfigured", server.id),
                &request_id,
            );
            return fail_page(
                "MCP server OAuth requires an explicit redirect_url.",
                &request_id,
            );
        }
    };
    let form = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", redirect),
        ("client_id", auth.client_id.clone()),
        ("client_secret", auth.client_secret.clone()),
        ("code_verifier", verifier),
    ];
    let body =
        match crate::mcp::oauth_token_request(&state.client, &server.id, &auth.token_url, &form)
            .await
        {
            Ok(body) => body,
            Err(err) => {
                eprintln!("mcp: oauth connect for {} failed: {err}", server.id);
                audit(
                    &state,
                    &actor,
                    error_action,
                    &format!("{}:code_exchange_failed", server.id),
                    &request_id,
                );
                return fail_page(
                    "The code exchange with the identity provider failed.",
                    &request_id,
                );
            }
        };
    let access = body["access_token"].as_str().unwrap_or_default().to_owned();
    let refresh = body
        .get("refresh_token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    // `expires_in` is upstream-controlled: clamped so no absurd value can
    // overflow the millisecond cast or the `DateTime + Duration` addition.
    let expires_at = body
        .get("expires_in")
        .and_then(serde_json::Value::as_f64)
        .filter(|seconds| seconds.is_finite())
        .map(crate::mcp::token_expiry_after);
    if user_scope.is_none() {
        match deployment_actor_still_valid(&state, &actor, issued_at_ms).await {
            Ok(true) => {}
            Ok(false) => {
                audit(
                    &state,
                    &actor,
                    error_action,
                    &format!("{}:identity_revoked", server.id),
                    &request_id,
                );
                return fail_page(
                    "The administrator who started this connection is no longer active or \
                     no longer permitted to configure the gateway. Restart the flow from \
                     the MCP page.",
                    &request_id,
                );
            }
            Err(()) => {
                return detail_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database unavailable",
                    &request_id,
                )
            }
        }
    }
    if let Err(err) = store_token(
        &state,
        config_version,
        &server.id,
        user_scope.as_deref(),
        issued_at_ms,
        &access,
        refresh,
        expires_at,
    )
    .await
    {
        eprintln!(
            "mcp: storing the connected token for {} failed: {err}",
            server.id
        );
        audit(
            &state,
            &actor,
            error_action,
            &format!("{}:store_failed", server.id),
            &request_id,
        );
        return fail_page("Storing the token failed.", &request_id);
    }
    match &user_scope {
        Some(user) => forget_user_cached(&state, &server.id, user),
        None => forget_cached(&state, &server.id),
    }
    audit(&state, &actor, connect_action, &server.id, &request_id);
    let (title, line) = if user_scope.is_some() {
        (
            "MCP account connected",
            format!(
                "MCP server <strong>{}</strong>: your own account is connected — you can close \
                 this tab.",
                server.id
            ),
        )
    } else {
        (
            "MCP server connected",
            format!(
                "MCP server <strong>{}</strong> is connected — you can close this tab.",
                server.id
            ),
        )
    };
    let mut resp = html(
        format!(
            "<!doctype html>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n<p>{line}</p>\n"
        ),
        StatusCode::OK,
        &request_id,
    );
    append_cookie(&mut resp, &clear_cookie());
    resp
}

/// Upsert the connected credential. One row per server id (deployment flow)
/// or per server id + user (the per-user flow), so re-connecting replaces
/// rather than accumulates.
#[allow(clippy::too_many_arguments)]
async fn store_token(
    state: &Arc<AppState>,
    config_version: i64,
    server_id: &str,
    user_id: Option<&str>,
    issued_at_ms: i64,
    access: &str,
    refresh: Option<String>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), String> {
    use einfachllm_core::dbx::{self, Val};
    let sealed_access =
        einfachllm_core::config::encrypted_secrets::seal_mcp_token(&state.server_key, access)
            .map_err(|err| format!("access token encrypt failed: {err}"))?;
    let sealed_refresh = match refresh {
        Some(raw) => Some(
            einfachllm_core::config::encrypted_secrets::seal_mcp_token(&state.server_key, &raw)
                .map_err(|err| format!("refresh token encrypt failed: {err}"))?,
        ),
        None => None,
    };
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|err| format!("token store unavailable: {err}"))?;
    match einfachllm_core::config::store::is_active_in(&mut tx, config_version).await {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return Err("the configuration changed during the sign-in".to_owned());
        }
        Err(err) => {
            tx.rollback().await;
            return Err(format!("token store unavailable: {err}"));
        }
    }
    if let Some(user_id) = user_id {
        match user_scope_current_in_tx(&mut tx, user_id, issued_at_ms).await {
            Ok(true) => {}
            Ok(false) => {
                tx.rollback().await;
                return Err("the account is no longer active".to_owned());
            }
            Err(err) => {
                tx.rollback().await;
                return Err(format!("token store unavailable: {err}"));
            }
        }
    }
    let now = chrono::Utc::now();
    let postgres = tx.is_postgres();
    let ts = |at: Option<chrono::DateTime<chrono::Utc>>| {
        at.map(|at| {
            if postgres {
                at.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string()
            } else {
                at.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
            }
        })
    };
    let conflict = if user_id.is_some() {
        "(server_id, user_id)"
    } else {
        "(server_id)"
    };
    let sql = if postgres {
        format!(
            "INSERT INTO {table} (server_id{user_col}, access_token, refresh_token, expires_at, \
             updated_at) VALUES (?,{user_ph} ?, ?, ?::timestamptz, ?::timestamptz) \
             ON CONFLICT {conflict} DO UPDATE SET access_token = EXCLUDED.access_token, \
             refresh_token = EXCLUDED.refresh_token, expires_at = EXCLUDED.expires_at, \
             updated_at = EXCLUDED.updated_at",
            table = user_id.map_or("mcp_oauth_tokens", |_| "mcp_user_oauth_tokens"),
            user_col = user_id.map(|_| ", user_id").unwrap_or(""),
            user_ph = user_id.map(|_| " ?,").unwrap_or(""),
            conflict = conflict,
        )
    } else {
        format!(
            "INSERT INTO {table} (server_id{user_col}, access_token, refresh_token, expires_at, \
             updated_at) VALUES (?,{user_ph} ?, ?, ?, ?) \
             ON CONFLICT {conflict} DO UPDATE SET access_token = excluded.access_token, \
             refresh_token = excluded.refresh_token, expires_at = excluded.expires_at, \
             updated_at = excluded.updated_at",
            table = user_id.map_or("mcp_oauth_tokens", |_| "mcp_user_oauth_tokens"),
            user_col = user_id.map(|_| ", user_id").unwrap_or(""),
            user_ph = user_id.map(|_| " ?,").unwrap_or(""),
            conflict = conflict,
        )
    };
    let mut params = vec![Val::str(server_id)];
    if let Some(user_id) = user_id {
        params.push(Val::str(user_id));
    }
    params.push(Val::str(sealed_access));
    params.push(Val::opt_str(sealed_refresh));
    params.push(Val::opt_str(ts(expires_at)));
    params.push(Val::opt_str(ts(Some(now))));
    match tx.execute(&sql, &params).await {
        Ok(_) => {
            let payload = oauth_event_payload(server_id, user_id);
            if let Err(err) = einfachllm_core::events::notify(
                &mut tx,
                einfachllm_core::events::MCP_OAUTH_CHANGED,
                Some(&payload),
            )
            .await
            {
                tx.rollback().await;
                return Err(format!("token store notify failed: {err}"));
            }
            tx.commit()
                .await
                .map_err(|err| format!("token store commit failed: {err}"))
        }
        Err(err) => {
            tx.rollback().await;
            Err(format!("token store write failed: {err}"))
        }
    }
}

/// `DELETE /admin/mcp/{id}/oauth/user/token`: forget **your own** connected
/// credential. Credential hygiene for the per-user flow — a disconnected
/// account falls back to the deployment credential on the next call.
/// Idempotent, and this pod's caches are dropped immediately.
pub async fn disconnect_user(
    State(state): State<Arc<AppState>>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    use einfachllm_core::dbx::{self, Val};
    let path = format!("/admin/mcp/{server_id}/oauth/user/token");
    let ctx = match crate::admin_api::require(&state, &headers, &path, Permission::KeysRead).await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    if let Err(response) = crate::admin_api::enforce_cookie_csrf(
        &state,
        &ctx.principal.actor(),
        ctx.from_cookie,
        &headers,
        &path,
        &ctx.request_id,
    ) {
        return response;
    }
    let user_id = match (&ctx.principal.kind, &ctx.principal.user_id) {
        (PrincipalKind::User, Some(user_id)) => user_id.clone(),
        _ => {
            return detail_response(
                StatusCode::FORBIDDEN,
                "sign in as a user to disconnect your own account",
                &ctx.request_id,
            );
        }
    };
    let config = state.current_config();
    let server = match delegated(&config, &server_id, &ctx.request_id) {
        Ok((server, _)) => server,
        Err(response) => return response,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return crate::admin_api::db_unavailable(&ctx.request_id),
    };
    let deleted = tx
        .execute(
            "DELETE FROM mcp_user_oauth_tokens WHERE server_id = ? AND user_id = ?",
            &[Val::str(&server.id), Val::str(&user_id)],
        )
        .await;
    if deleted.is_err() {
        tx.rollback().await;
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    let payload = oauth_event_payload(&server.id, Some(&user_id));
    if einfachllm_core::events::notify(
        &mut tx,
        einfachllm_core::events::MCP_OAUTH_CHANGED,
        Some(&payload),
    )
    .await
    .is_err()
    {
        tx.rollback().await;
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    if tx.commit().await.is_err() {
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    forget_user_cached(&state, &server.id, &user_id);
    audit(
        &state,
        &ctx.principal.actor(),
        "mcp.oauth.user.disconnect",
        &server.id,
        &ctx.request_id,
    );
    crate::admin_api::json_response(
        serde_json::json!({"status": "disconnected", "id": server.id}),
        &ctx.request_id,
    )
}

/// `DELETE /admin/mcp/{id}/oauth/token`: forget the stored credential.
///
/// Credential hygiene when an upstream is retired or must be re-authorized
/// from scratch. Idempotent, and this pod's caches are dropped immediately.
pub async fn disconnect(
    State(state): State<Arc<AppState>>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    use einfachllm_core::dbx::{self, Val};
    let path = format!("/admin/mcp/{server_id}/oauth/token");
    let ctx =
        match crate::admin_api::require(&state, &headers, &path, Permission::ConfigWrite).await {
            Ok(ctx) => ctx,
            Err(response) => return response,
        };
    if let Err(response) = crate::admin_api::enforce_cookie_csrf(
        &state,
        &ctx.principal.actor(),
        ctx.from_cookie,
        &headers,
        &path,
        &ctx.request_id,
    ) {
        return response;
    }
    let config = state.current_config();
    let server = match delegated(&config, &server_id, &ctx.request_id) {
        Ok((server, _)) => server,
        Err(response) => return response,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return crate::admin_api::db_unavailable(&ctx.request_id),
    };
    let deleted = tx
        .execute(
            "DELETE FROM mcp_oauth_tokens WHERE server_id = ?",
            &[Val::str(&server.id)],
        )
        .await;
    if deleted.is_err() {
        tx.rollback().await;
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    let payload = oauth_event_payload(&server.id, None);
    if einfachllm_core::events::notify(
        &mut tx,
        einfachllm_core::events::MCP_OAUTH_CHANGED,
        Some(&payload),
    )
    .await
    .is_err()
    {
        tx.rollback().await;
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    if tx.commit().await.is_err() {
        return crate::admin_api::db_unavailable(&ctx.request_id);
    }
    forget_cached(&state, &server.id);
    audit(
        &state,
        &ctx.principal.actor(),
        "mcp.oauth.disconnect",
        &server.id,
        &ctx.request_id,
    );
    crate::admin_api::json_response(
        serde_json::json!({"status": "disconnected", "id": server.id}),
        &ctx.request_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn purge_user_tokens_deletes_only_the_target_users_rows() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        for (srv, uid) in [("s1", "alice"), ("s2", "alice"), ("s1", "bob")] {
            sqlx::query(
                "INSERT INTO mcp_user_oauth_tokens (server_id, user_id, access_token, updated_at) \
                 VALUES (?, ?, 'tok', '2026-01-01 00:00:00')",
            )
            .bind(srv)
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
        }
        let mut tx = einfachllm_core::dbx::begin(&db).await.unwrap();
        purge_user_tokens_in_tx(&mut tx, "alice").await.unwrap();
        tx.commit().await.unwrap();

        let remaining: Vec<(String, String)> = sqlx::query_as(
            "SELECT server_id, user_id FROM mcp_user_oauth_tokens ORDER BY server_id, user_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(remaining, vec![("s1".to_owned(), "bob".to_owned())]);
    }

    #[tokio::test]
    async fn a_user_scope_callback_must_match_the_current_row() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        einfachllm_core::schema::migrate(&db).await.unwrap();
        let mut tx = einfachllm_core::dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) \
             VALUES ('org', 'org', 0, 0.0)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO users (id, org_id, type, role, disabled) \
             VALUES ('alice', 'org', 'human', 'member', 0)",
            &[],
        )
        .await
        .unwrap();
        assert!(user_scope_current_in_tx(&mut tx, "alice", 1000)
            .await
            .unwrap());
        assert!(!user_scope_current_in_tx(&mut tx, "nobody", 1000)
            .await
            .unwrap());
        tx.execute(
            "UPDATE users SET session_revoked_at = '2030-01-01 00:00:00' \
             WHERE id = 'alice'",
            &[],
        )
        .await
        .unwrap();
        assert!(!user_scope_current_in_tx(&mut tx, "alice", 1000)
            .await
            .unwrap());
        // Later in the very second of the stamp is after it; its own
        // millisecond is not.
        let revoked_ms = 1_893_456_000_000;
        assert!(!user_scope_current_in_tx(&mut tx, "alice", revoked_ms)
            .await
            .unwrap());
        assert!(user_scope_current_in_tx(&mut tx, "alice", revoked_ms + 1)
            .await
            .unwrap());
        tx.execute("UPDATE users SET disabled = 1 WHERE id = 'alice'", &[])
            .await
            .unwrap();
        assert!(!user_scope_current_in_tx(&mut tx, "alice", revoked_ms + 1)
            .await
            .unwrap());
        tx.rollback().await;
    }

    #[test]
    fn delegated_identity_key_helpers_match_and_isolate_namespaces() {
        let deploy = crate::mcp::deployment_identity_key("s1");
        let alice = crate::mcp::user_identity_key("s1", "alice");
        let bob = crate::mcp::user_identity_key("s1", "bob");
        let sneaky = crate::mcp::user_identity_key("s1", "other__user:alice");
        let named_deploy = crate::mcp::user_identity_key("s1", "deployment");

        assert_ne!(deploy, named_deploy);
        assert!(crate::mcp::is_user_identity_key(&alice, "alice"));
        assert!(!crate::mcp::is_user_identity_key(&bob, "alice"));
        assert!(!crate::mcp::is_user_identity_key(&deploy, "deployment"));
        assert!(!crate::mcp::is_user_identity_key(&sneaky, "alice"));
        assert!(crate::mcp::is_user_identity_key(
            &sneaky,
            "other__user:alice"
        ));
        assert!(!crate::mcp::is_user_identity_key("s1", "s1"));
    }
}
