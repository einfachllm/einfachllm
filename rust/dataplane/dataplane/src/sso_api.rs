//! OIDC SSO login.
//!
//! `GET /admin/sso/login` + `GET /admin/sso/callback` + `GET
//! /admin/sso/logout`: deliberately unauthenticated (login establishes
//! auth), like the session routes. Login and callback 404 when no `sso:`
//! block is configured, so an SSO-less deployment exposes nothing new —
//! except logout, which must always clear the local session, IdP hop or
//! not. The callback JIT-provisions the user in the DB (`users.source =
//! "sso"` + team memberships replaced on every login) and then mints the
//! exact same signed session cookie as a master/API-key login, so RBAC, key
//! self-service and the SPA work unchanged downstream.
//!
//! Security invariants (mirrored from the gateway):
//! - state/nonce/PKCE travel in a short-lived HMAC cookie
//!   (`einfachllm_sso_state`); no server-side store, any pod can verify the
//!   callback.
//! - The ID token is verified (signature via JWKS, iss, aud, exp, nonce)
//!   before any claim is read; mappings/roles come from server-side config
//!   only.
//! - A user id that collides with a YAML-managed user is rejected — YAML
//!   wins, SSO can never overwrite operator-managed tenancy.
//! - Failures redirect to the SPA with a coarse `?sso_error=<code>`; token
//!   contents are never surfaced.
//!
//! Security decisions derive only from the DB and the snapshot, never from
//! client-controlled input.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{HeaderValue, CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::Value;

use einfachllm_core::adminauth;
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::SsoSnapshot;
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::errors::{detail_response, request_id, with_request_id};
use einfachllm_core::events;
use einfachllm_core::oidc::{self, MappedIdentity, OidcError, SsoState, STATE_COOKIE};
use einfachllm_core::session::{self, COOKIE_NAME, MAX_AGE_SECONDS};
use einfachllm_core::sso_groups::{self, GroupMapping};

use crate::admin_api::db_unavailable;
use crate::proxy::AppState;
use crate::session_api::set_session_cookie;
use crate::tenancy_write::{btree_pairs, replace_memberships};

/// The raw ID token, stashed httpOnly at login so `/admin/sso/logout` can
/// pass it as `id_token_hint` for seamless RP-initiated logout. Scoped to
/// `/admin` (covers `/admin/sso`); short-lived like the token itself.
const IDTOKEN_COOKIE: &str = "einfachllm_sso_idtoken";
/// Optional post-login return path for the `/admin/oauth/*` consent pages,
/// stored percent-encoded (a query may hold `;`, which would end the cookie
/// value).
const NEXT_COOKIE: &str = "einfachllm_sso_next";

fn is_safe_oauth_next(path: &str) -> bool {
    path.starts_with("/admin/oauth/")
        && !path.starts_with("//")
        && !path.contains('\r')
        && !path.contains('\n')
        && !path.contains('"')
        && !path.contains('<')
        && !path.contains('>')
        && path.len() <= 2048
}

fn html_attr_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn done_html_for(target: &str) -> String {
    format!(
        "<!doctype html>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"refresh\" content=\"0; url={target}\">\n<title>Signed in</title>\n<p>Signed in — redirecting…</p>\n"
    )
}

/// Post-login interstitial: the session cookie is `samesite=strict`, so a
/// 302 in the IdP's cross-site redirect chain would not carry it. The meta
/// refresh is a same-site top-level navigation (which does send the cookie)
/// and stays valid under a strict CSP with no inline-script allowance.
const DONE_HTML: &str = "<!doctype html>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"refresh\" content=\"0; url=/admin/app\">\n<title>Signed in</title>\n<p>Signed in — redirecting…</p>\n";

fn audit(state: &AppState, actor: &str, action: &str, target: &str, request_id: &str) {
    let mut event = AuditEvent::new(
        actor.to_owned(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    );
    // A refused sign-in reaches a SIEM as a warning, not as a success.
    if einfachllm_core::audit_outcome::outcome_of(action).is_some() {
        event.status = "error";
    }
    state.audit.record(event);
}

/// Whether the caller is outside the admin address allowlist. The browser is
/// sent back to the login page, which explains it.
fn address_refused(state: &AppState, parts: &axum::http::request::Parts, request_id: &str) -> bool {
    crate::admin_api::require_admin_address(state, &parts.headers, parts.uri.path(), request_id)
        .is_err()
}

fn not_configured(request_id: &str) -> Response {
    detail_response(StatusCode::NOT_FOUND, "SSO is not configured", request_id)
}

fn master_unconfigured(request_id: &str) -> Response {
    detail_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "admin API disabled: neither a master key nor an encryption key is configured",
        request_id,
    )
}

/// A 302, the way the gateway's `RedirectResponse(url, status_code=302)`
/// renders it: status + `location`, an empty body, nothing else.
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

fn append_cookie(resp: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        resp.headers_mut().append(SET_COOKIE, value);
    }
}

/// A `Set-Cookie` value (httpOnly, max-age,
/// path, SameSite, then `Secure` from config — the backend hop sees http
/// behind a TLS-terminating proxy, so a scheme check would wrongly drop it
/// in production).
fn set_cookie(
    name: &str,
    value: &str,
    max_age: i64,
    path: &str,
    samesite: &str,
    secure: bool,
) -> String {
    let mut cookie =
        format!("{name}={value}; HttpOnly; Max-Age={max_age}; Path={path}; SameSite={samesite}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// The clearing cookie: `Max-Age=0`
/// plus the epoch expiry.
fn delete_cookie_at(name: &str, path: &str, _now: DateTime<Utc>) -> String {
    format!(
        "{name}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path={path}; SameSite=lax",
    )
}

fn error_redirect(code: &str, request_id: &str) -> Response {
    let mut resp = redirect(&format!("/admin/app?sso_error={code}"), request_id);
    append_cookie(
        &mut resp,
        &delete_cookie_at(STATE_COOKIE, "/admin/sso", Utc::now()),
    );
    resp
}

/// An SSO deployment with no configured `redirect_url` cannot build a safe
/// OIDC redirect: the request `Host`/`X-Forwarded-Proto` are client-controlled,
/// so deriving one from them lets a spoofed header point the authorization
/// response (or the post-logout target) at an attacker's origin. Fail closed
/// rather than fall back to the request.
fn missing_redirect_url(request_id: &str) -> Response {
    detail_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "sso.redirect_url must be set: the SSO callback URL is never derived from the request Host",
        request_id,
    )
}

pub async fn login(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let request_id = request_id(&parts.headers);
    if address_refused(&state, &parts, &request_id) {
        return error_redirect("address_not_allowed", &request_id);
    }
    let Some(sso) = state.current_config().sso.clone() else {
        return not_configured(&request_id);
    };
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }
    let discovery = match oidc::load_provider(&state.client, &sso, &state.oidc).await {
        Ok(discovery) => discovery,
        Err(err) => {
            audit(&state, "unknown", "auth.sso_error", &err.code, &request_id);
            return error_redirect(&err.code, &request_id);
        }
    };

    let Some(uri) = sso.redirect_url.clone() else {
        audit(
            &state,
            "unknown",
            "auth.sso_error",
            "redirect_url_missing",
            &request_id,
        );
        return missing_redirect_url(&request_id);
    };
    let (cookie_value, st) = oidc::mint_state(&state.server_key, None);
    let scopes = sso.scopes.join(" ");
    let challenge = oidc::pkce_challenge(&st.verifier);
    let target_url = match url::Url::parse(&discovery.authorization_endpoint) {
        Ok(mut url) => {
            url.query_pairs_mut().extend_pairs([
                ("response_type", "code"),
                ("client_id", sso.client_id.as_str()),
                ("redirect_uri", uri.as_str()),
                ("scope", scopes.as_str()),
                ("state", st.state.as_str()),
                ("nonce", st.nonce.as_str()),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ]);
            url.to_string()
        }
        Err(_) => {
            audit(
                &state,
                "unknown",
                "auth.sso_error",
                "idp_invalid",
                &request_id,
            );
            return error_redirect("idp_invalid", &request_id);
        }
    };
    let mut resp = redirect(&target_url, &request_id);
    // `samesite=lax` is required: the callback arrives as a top-level
    // cross-site GET from the IdP, which strict would exclude. httpOnly;
    // scoped tightly.
    append_cookie(
        &mut resp,
        &set_cookie(
            STATE_COOKIE,
            &cookie_value,
            oidc::MAX_AGE_SECONDS,
            "/admin/sso",
            "lax",
            state.current_config().session_cookie_secure,
        ),
    );
    if let Some(next_path) = parts.uri.query().and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "next")
            .map(|(_, v)| v.into_owned())
    }) {
        if is_safe_oauth_next(&next_path) {
            let encoded: String =
                url::form_urlencoded::byte_serialize(next_path.as_bytes()).collect();
            append_cookie(
                &mut resp,
                &set_cookie(
                    NEXT_COOKIE,
                    &encoded,
                    oidc::MAX_AGE_SECONDS,
                    "/admin/sso",
                    "lax",
                    state.current_config().session_cookie_secure,
                ),
            );
        }
    }
    resp
}

/// Redeem the authorization code; return the raw ID token.
async fn exchange_code(
    client: &reqwest::Client,
    sso: &SsoSnapshot,
    token_endpoint: &str,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<String, OidcError> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", sso.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    if let Some(secret) = sso.client_secret.as_deref() {
        form.push(("client_secret", secret));
    }
    let resp = client
        .post(token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            OidcError::new(
                "idp_unreachable",
                format!("token endpoint unreachable: {e}"),
            )
        })?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(OidcError::new(
            "code_exchange_failed",
            format!("token endpoint returned {}", resp.status().as_u16()),
        ));
    }
    let text = resp
        .text()
        .await
        .map_err(|_| OidcError::new("idp_invalid", "token endpoint returned invalid JSON"))?;
    let body: Value = serde_json::from_str(&text)
        .map_err(|_| OidcError::new("idp_invalid", "token endpoint returned invalid JSON"))?;
    match body.get("id_token").and_then(Value::as_str) {
        Some(id_token) => Ok(id_token.to_owned()),
        None => Err(OidcError::new(
            "code_exchange_failed",
            "token response carries no id_token",
        )),
    }
}

/// A provision failure: either an `OidcError` (YAML collision, disabled
/// user — audited as `auth.sso_denied` with the `?sso_error=` redirect,
/// exactly like a verification failure) or a dead database (503, no
/// redirect).
enum ProvisionFailure {
    Denied(OidcError),
    Unavailable(Response),
}

/// Upsert the SSO user and replace their memberships (every login re-syncs
/// groups). Refuses to touch a YAML-managed row — YAML wins.
///
/// Offboarding bites: keys in teams the user just LOST are revoked in the
/// same transaction, with the same cache-invalidation as an explicit
/// revoke. The gateway only sees group changes at login (the IdP pushes
/// nothing), so keys of users who never return need expiry or a manual
/// revoke.
async fn provision(
    state: &Arc<AppState>,
    identity: &MappedIdentity,
    request_id: &str,
) -> Result<bool, ProvisionFailure> {
    let unavailable = |tx: dbx::Tx| async move {
        tx.rollback().await;
        ProvisionFailure::Unavailable(db_unavailable(request_id))
    };
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| ProvisionFailure::Unavailable(db_unavailable(request_id)))?;
    let user = match tx
        .fetch_optional(
            "SELECT source, disabled, sso_provider, sso_subject FROM users WHERE id = ?",
            &[Val::str(&identity.user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => return Err(unavailable(tx).await),
    };
    if let Some(user) = user.as_ref() {
        if !matches!(user.opt_string("source").as_deref(), Some("sso" | "scim")) {
            // NULL = reconciled from tenancy.yaml: YAML wins, SSO can
            // never overwrite operator-managed tenancy.
            tx.rollback().await;
            return Err(ProvisionFailure::Denied(OidcError::new(
                "user_conflict",
                "user id is managed locally by the gateway admin",
            )));
        }
        if user.bool_("disabled") {
            // Checked before the upsert so a disabled user's login attempt
            // neither updates the row nor re-syncs memberships.
            tx.rollback().await;
            return Err(ProvisionFailure::Denied(OidcError::new(
                "user_disabled",
                "user is disabled",
            )));
        }
        // The username alone does not prove who signs in: the provider may
        // have given it to somebody else. The first sign-in binds the row;
        // another provider or client names people anew, and only a full admin
        // can configure one.
        let updated = tx
            .execute(
                "UPDATE users SET org_id = ?, type = ?, role = ?, email = ?, \
                 sso_provider = ?, sso_subject = ? \
                 WHERE id = ? AND (sso_subject IS NULL OR sso_provider IS NULL \
                 OR sso_provider <> ? OR sso_subject = ?)",
                &[
                    Val::str(&identity.org_id),
                    Val::str("human"),
                    Val::str(&identity.role),
                    Val::opt_str(identity.email.clone()),
                    Val::str(&identity.provider),
                    Val::str(&identity.subject),
                    Val::str(&identity.user_id),
                    Val::str(&identity.provider),
                    Val::str(&identity.subject),
                ],
            )
            .await;
        match updated {
            Ok(0) => {
                tx.rollback().await;
                return Err(ProvisionFailure::Denied(OidcError::new(
                    "identity_mismatch",
                    "user id belongs to another account at the identity provider",
                )));
            }
            Ok(_) => {}
            Err(_) => return Err(unavailable(tx).await),
        }
    } else {
        let revoked_ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        if tx
            .execute(
                &format!(
                    "INSERT INTO users (id, org_id, type, role, email, source, sso_provider, \
                     sso_subject, session_revoked_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, {revoked_ts})"
                ),
                &[
                    Val::str(&identity.user_id),
                    Val::str(&identity.org_id),
                    Val::str("human"),
                    Val::str(&identity.role),
                    Val::opt_str(identity.email.clone()),
                    Val::str("sso"),
                    Val::str(&identity.provider),
                    Val::str(&identity.subject),
                    now,
                ],
            )
            .await
            .is_err()
        {
            return Err(unavailable(tx).await);
        }
    }

    // The group mapping's role applies inside its own team; None falls back
    // to the user's base role. Shared helper: identical offboarding
    // semantics as SCIM group sync and the admin API.
    let team_roles: BTreeMap<String, Option<String>> = identity
        .teams
        .iter()
        .map(|team| {
            (
                team.clone(),
                identity.team_roles.get(team).cloned().flatten(),
            )
        })
        .collect();
    // The memberships as they are now, so a loss is known even when the user
    // held no key in the team it costs them (the key cache would still carry
    // a `dg:` delegation entry naming that team).
    let teams_before: BTreeSet<String> = match tx
        .fetch_all(
            "SELECT team_id FROM team_membership WHERE user_id = ?",
            &[Val::str(&identity.user_id)],
        )
        .await
    {
        Ok(rows) => rows.iter().map(|row| row.string_("team_id")).collect(),
        Err(_) => return Err(unavailable(tx).await),
    };
    let revoked =
        match replace_memberships(&mut tx, &identity.user_id, &btree_pairs(&team_roles)).await {
            Ok(revoked) => revoked,
            Err(_) => return Err(unavailable(tx).await),
        };
    let membership_lost = teams_before
        .iter()
        .any(|team| !team_roles.contains_key(team));
    // A login rewrites the user's base role and every membership, so the
    // peers must drop their caches: otherwise a demotion in the IdP takes
    // effect on the pod that served the login and nowhere else until the
    // principal TTL runs out.
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(&identity.user_id))
        .await
        .is_err()
    {
        return Err(unavailable(tx).await);
    }
    if tx.commit().await.is_err() {
        return Err(ProvisionFailure::Unavailable(db_unavailable(request_id)));
    }
    let subject = format!("u:{}", identity.user_id);
    for key in &revoked {
        // Same mechanics as the key-revoke surface: drop the cached copy
        // immediately.
        state.cache.invalidate(&key.hashed_key).await;
        audit(
            state,
            &subject,
            "key.revoke.group_loss",
            &format!("{} ({})", key.id, key.team_id),
            request_id,
        );
    }
    if membership_lost {
        // A lost team can leave a `dg:` delegation entry naming a human who
        // is no longer a member; those are keyed by key hash, not by team,
        // so the per-key invalidate above cannot reach them. Drop the whole
        // cache — only on an actual loss, never on every login. (Peers do
        // the same on the `tenancy.changed` queued above.)
        state.cache.clear().await;
    }
    // A re-login may have changed role/teams: drop the cached principal now
    // instead of waiting out the TTL. Peers do the same on the
    // `tenancy.changed` queued above. Tenancy itself needs no refresh here —
    // this side reads it straight from the database, so dropping the caches
    // IS the refresh.
    state.admin_principals.invalidate(&identity.user_id).await;
    Ok(user.is_none())
}

/// The DB tenancy the login resolves against: the SSO group → team mappings
/// and (`team id → org id`). A dead database is a 503 with no redirect — the
/// gateway's unhandled 500 for the same failure, in this side's idiom.
async fn tenancy(
    state: &Arc<AppState>,
    request_id: &str,
) -> Result<(Vec<GroupMapping>, HashMap<String, String>), Response> {
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let teams = match tx.fetch_all("SELECT id, org_id FROM teams", &[]).await {
        Ok(rows) => rows,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let mappings = match sso_groups::all_in(&mut tx).await {
        Ok(mappings) => mappings,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    tx.rollback().await;
    Ok((
        mappings,
        teams
            .iter()
            .map(|row| (row.string_("id"), row.string_("org_id")))
            .collect(),
    ))
}

/// A callback failure: either an `OidcError` (audited as `auth.sso_denied`
/// with the `?sso_error=` redirect) or a dead database (503, no redirect).
enum CallbackFailure {
    Denied(OidcError),
    Unavailable(Response),
}

impl From<OidcError> for CallbackFailure {
    fn from(err: OidcError) -> Self {
        CallbackFailure::Denied(err)
    }
}

pub async fn callback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let request_id = request_id(&parts.headers);
    if address_refused(&state, &parts, &request_id) {
        return error_redirect("address_not_allowed", &request_id);
    }
    let query = parts.uri.query().unwrap_or("");
    let code = oidc::query_param(query, "code");
    let state_param = oidc::query_param(query, "state");
    let error = oidc::query_param(query, "error");

    let Some(sso) = state.current_config().sso.clone() else {
        return not_configured(&request_id);
    };
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }

    // The IdP reports failures (user cancelled, misconfiguration) as an
    // `?error=...` redirect instead of a code — surface that honestly
    // rather than as a state mismatch. The audit carries the IdP's error
    // slug only (a registered OAuth error code, not free text from the URL).
    if let Some(error) = error {
        let slug: String = error.chars().take(64).collect();
        audit(&state, "unknown", "auth.sso_error", &slug, &request_id);
        return error_redirect("idp_error", &request_id);
    }

    let cookie = adminauth::cookie_value(&parts.headers, STATE_COOKIE);
    let st: Option<SsoState> = match (cookie, state_param) {
        (Some(cookie), Some(state_param)) => {
            oidc::verify_state(&cookie, &state.server_key, &state_param, None)
        }
        _ => None,
    };
    let (Some(st), Some(code)) = (st, code) else {
        // A request that carried no state cookie at all is not a failed
        // flow, only a stray hit on an unauthenticated route: audited as a
        // failure only when a cookie was presented and did not verify.
        if adminauth::cookie_value(&parts.headers, STATE_COOKIE).is_some() {
            audit(
                &state,
                "unknown",
                "auth.sso_error",
                "state_invalid",
                &request_id,
            );
        }
        return error_redirect("state_invalid", &request_id);
    };

    let Some(uri) = sso.redirect_url.clone() else {
        audit(
            &state,
            "unknown",
            "auth.sso_error",
            "redirect_url_missing",
            &request_id,
        );
        return missing_redirect_url(&request_id);
    };
    let outcome: Result<(MappedIdentity, String), CallbackFailure> = async {
        let discovery = oidc::load_provider(&state.client, &sso, &state.oidc).await?;
        let id_token = exchange_code(
            &state.client,
            &sso,
            &discovery.token_endpoint,
            &code,
            &st.verifier,
            &uri,
        )
        .await?;
        let claims =
            oidc::verify_id_token(&state.client, &state.oidc, &sso, &id_token, &st.nonce).await?;
        let (mappings, teams) = tenancy(&state, &request_id)
            .await
            .map_err(CallbackFailure::Unavailable)?;
        let identity = oidc::map_identity(&sso, &mappings, &teams, &claims)?;
        Ok((identity, id_token))
    }
    .await;
    let (identity, id_token) = match outcome {
        Ok(ok) => ok,
        Err(CallbackFailure::Denied(err)) => {
            audit(&state, "unknown", "auth.sso_denied", &err.code, &request_id);
            return error_redirect(&err.code, &request_id);
        }
        Err(CallbackFailure::Unavailable(resp)) => return resp,
    };
    let created = match provision(&state, &identity, &request_id).await {
        Ok(created) => created,
        Err(ProvisionFailure::Denied(err)) => {
            audit(&state, "unknown", "auth.sso_denied", &err.code, &request_id);
            return error_redirect(&err.code, &request_id);
        }
        Err(ProvisionFailure::Unavailable(resp)) => return resp,
    };
    if created {
        // `provision` stamped `session_revoked_at = now` on the new row so
        // cookies from a deleted user with the same id cannot revive; wait
        // past that millisecond before minting this login's own cookie.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }

    let subject = format!("u:{}", identity.user_id);
    let secure = state.current_config().session_cookie_secure;
    let next_target = adminauth::cookie_value(&parts.headers, NEXT_COOKIE)
        .map(|raw| {
            url::form_urlencoded::parse(format!("v={raw}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        })
        .filter(|p| is_safe_oauth_next(p));
    let html = match next_target.as_deref() {
        Some(target) => done_html_for(&html_attr_escape(target)),
        None => DONE_HTML.to_owned(),
    };
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/html; charset=utf-8")],
        html.clone(),
    )
        .into_response();
    for (name, value) in
        crate::security_headers::document(html.as_bytes(), crate::security_headers::Document::Spa)
    {
        resp.headers_mut().insert(name, value);
    }
    append_cookie(
        &mut resp,
        &set_session_cookie(
            &session::issue_session(state.session_keys(), &subject, None),
            secure,
        ),
    );
    // Keep the ID token for `id_token_hint` at logout.
    append_cookie(
        &mut resp,
        &set_cookie(
            IDTOKEN_COOKIE,
            &id_token,
            MAX_AGE_SECONDS,
            "/admin",
            "strict",
            secure,
        ),
    );
    append_cookie(
        &mut resp,
        &delete_cookie_at(STATE_COOKIE, "/admin/sso", Utc::now()),
    );
    if next_target.is_some() {
        append_cookie(
            &mut resp,
            &delete_cookie_at(NEXT_COOKIE, "/admin/sso", Utc::now()),
        );
    }
    // The gateway's echo middleware tags every response; the shared helper
    // does the same for the JSON/error paths, so tag this one too.
    let tagged = with_request_id(resp, &request_id);
    audit(&state, &subject, "auth.sso_login", &sso.issuer, &request_id);
    tagged
}

pub async fn logout(State(state): State<Arc<AppState>>, req: Request) -> Response {
    // Ending one's own session works from every address.
    einfachllm_core::admin_access::admits(&[]);
    let (parts, _) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let has_cookie = adminauth::cookie_value(&parts.headers, COOKIE_NAME).is_some()
        || adminauth::cookie_value(&parts.headers, IDTOKEN_COOKIE).is_some();
    if has_cookie {
        if let Err(resp) = crate::admin_api::enforce_cookie_csrf(
            &state,
            "unknown",
            true,
            &parts.headers,
            parts.uri.path(),
            &request_id,
        ) {
            return resp;
        }
    }
    // The verified session, if the request carries one that is still valid:
    // its row is revoked below, so the cookie being cleared cannot be
    // replayed. An already-revoked cookie stamps nothing — replaying it
    // must not kill newer sessions.
    let verified: Option<String> = match (
        state.server_key.is_empty(),
        adminauth::cookie_value(&parts.headers, COOKIE_NAME),
    ) {
        (false, Some(cookie)) => {
            match session::verify_session_issued_ms(&cookie, state.session_keys(), None) {
                Some((subject, issued_at_ms)) => {
                    let admin = adminauth::AdminConfig::from_snapshot(
                        state.master_key.clone(),
                        state.server_key.clone(),
                        &state.current_config(),
                    );
                    let revoked = adminauth::is_session_revoked(
                        &subject,
                        issued_at_ms,
                        &state.db,
                        &admin,
                        &state.admin_principals,
                    )
                    .await
                    .unwrap_or(true);
                    (!revoked).then_some(subject)
                }
                None => None,
            }
        }
        _ => None,
    };
    if let Some(subject) = verified.as_deref() {
        crate::session_api::revoke_session_subject(&state, subject).await;
    }
    // Best-effort actor for the audit line (the cookie is cleared below
    // anyway).
    let actor = verified.unwrap_or_else(|| "unknown".to_owned());
    // The origin the configured redirect_url names; there is no
    // request-derived fallback, because the Host header is client-controlled.
    let sso_origin = state.current_config().sso.as_ref().and_then(|sso| {
        sso.redirect_url
            .as_deref()
            .and_then(|url| url::Url::parse(url).ok())
            .map(|url| url.origin().ascii_serialization())
    });
    let mut target = "/admin/app".to_owned();

    // SSO may have been switched off since this user logged in (config
    // reload). Never 404: clearing the local session must always succeed,
    // IdP hop or not.
    let sso = state.current_config().sso.clone();
    if let Some(sso) = sso.as_ref() {
        let end_session = match oidc::load_provider(&state.client, sso, &state.oidc).await {
            Ok(discovery) => discovery.end_session_endpoint,
            Err(_) => None,
        };
        // Without a configured origin there is no trustworthy absolute
        // post-logout target, so skip the IdP hop and land on the local SPA.
        if let (Some(end_session), Some(origin)) = (end_session, sso_origin.as_deref()) {
            let mut pairs = vec![
                ("post_logout_redirect_uri", format!("{origin}/admin/app")),
                ("client_id", sso.client_id.clone()),
            ];
            if let Some(id_token) = adminauth::cookie_value(&parts.headers, IDTOKEN_COOKIE) {
                pairs.push(("id_token_hint", id_token));
            }
            let query: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            target = format!("{}?{}", end_session, oidc::encode_query(&query));
        }
    }

    let mut resp =
        crate::admin_api::json_response(serde_json::json!({"redirect_url": target}), &request_id);
    // Clear the admin cookies the request carried, whether or not the IdP
    // hop happens.
    for name in [COOKIE_NAME, IDTOKEN_COOKIE] {
        if adminauth::cookie_value(&parts.headers, name).is_some() {
            append_cookie(&mut resp, &delete_cookie_at(name, "/admin", Utc::now()));
        }
    }
    audit(
        &state,
        &actor,
        "auth.sso_logout",
        sso.as_ref()
            .map(|sso| sso.issuer.as_str())
            .unwrap_or("local"),
        &request_id,
    );
    resp
}
