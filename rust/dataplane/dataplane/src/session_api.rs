//! Admin-session login for the SPA (`POST /admin/login`, `POST /admin/logout`,
//! `GET /admin/session`).
//!
//! These endpoints are deliberately **not** behind any auth gate (login is
//! what establishes auth). `POST /admin/login` accepts **either** the master
//! key (→ a superadmin session) or username+password (+TOTP once enrolled;
//! → a session for that tenancy user, whose role drives what the SPA
//! exposes), and sets a signed, httpOnly session cookie;
//! `POST /admin/logout` clears it and `GET /admin/session` reports the
//! current principal + its permissions.
//!
//! A body the request model rejects is answered 422. Security decisions
//! (master-key compare, model allowlist, expiry, TOTP replay) derive only
//! from the DB and the snapshot, never from client-controlled input.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use einfachllm_core::admin_access;
use einfachllm_core::adminauth::{self, AdminConfig};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::auth::Db;
use einfachllm_core::config::encrypted_secrets;
use einfachllm_core::config::DpConfig;
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::errors::{detail_response, request_id};
use einfachllm_core::events;
use einfachllm_core::login_throttle::{account_key, ip_key, LoginThrottle, Outcome};
use einfachllm_core::passwords::{hash_password, verify_password, MIN_PASSWORD_LENGTH};
use einfachllm_core::rbac::{Permission, Principal, PrincipalKind};
use einfachllm_core::session::{self, COOKIE_NAME, MASTER_SUBJECT, MAX_AGE_SECONDS};
use einfachllm_core::totp::{generate_secret, provisioning_uri, verify_code};
use einfachllm_core::webauthn::{
    self, CeremonyFailure, CHALLENGE_MAX_AGE_SECONDS, LOGIN_COOKIE, REGISTER_COOKIE,
};

use crate::admin_api::{db_unavailable, json_response};
use crate::admin_write::{parse_stored_ts, ts_text, utc_timestamp};
use crate::proxy::AppState;

/// Exactly one method: master_key → superadmin, username+password
/// (+totp_code once enrolled) → that user. All optional: a wrong type fails
/// to parse and is answered 422 (`invalid request body`). `api_key` is read
/// only to refuse it by name: API keys are `/v1` credentials and no longer
/// open a console session.
#[derive(Debug, Default, Deserialize)]
struct LoginRequest {
    #[serde(default)]
    master_key: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
}

/// The full `Set-Cookie` value for an issued session. `Secure` is driven by config (default true), not
/// the request scheme: behind a TLS-terminating proxy the app sees http on
/// the backend hop, so a scheme check would wrongly drop it in production.
pub fn set_session_cookie(token: &str, secure: bool) -> String {
    let mut cookie = format!(
        "{COOKIE_NAME}={token}; HttpOnly; Max-Age={MAX_AGE_SECONDS}; Path=/admin; SameSite=strict"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// The clearing cookie `POST /admin/logout` answers with: `Max-Age=0` plus
/// the epoch expiry.
/// The authenticator's assertion counter as the column value: raw, so a
/// large counter stores rather than becoming NULL.
fn counter_val(counter: i64) -> Val {
    Val::OptI64(Some(counter))
}

fn delete_named_cookie_at(name: &str) -> String {
    format!(
        "{name}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/admin; SameSite=lax",
    )
}

fn delete_session_cookie_at(_now: chrono::DateTime<chrono::Utc>) -> String {
    delete_named_cookie_at(COOKIE_NAME)
}

fn delete_session_cookie() -> String {
    delete_session_cookie_at(chrono::Utc::now())
}

fn append_cookie(resp: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        resp.headers_mut()
            .append(axum::http::header::SET_COOKIE, value);
    }
}

/// A body the request model cannot parse: 422 with a plain detail. Only
/// ever reached before any row is written.
fn invalid_body(request_id: &str) -> Response {
    detail_response(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid request body",
        request_id,
    )
}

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

/// The brute-force gate in front of the login handlers: a key is blocked
/// when either its client IP or its account is. The IP is derived exactly
/// like the /v1 IP allowlist's (`crate::proxy::client_host`); the account
/// is the lowercased username, `"master"`, or the passkey-login username (a
/// signed-in user's re-authentication counts against their user id).
///
/// Only credential failures (a login's 401s, a re-authentication's 403s) feed
/// the counter, never 400/422 — a
/// success clears only the authenticated account's key, never the shared IP
/// key, or any valid credential would reset the spray protection for every
/// other account behind the same address. The SSO callback (`sso_api.rs`)
/// stays outside on purpose: the IdP rate-limits that flow.
/// A gate admission: every admitted key is settled exactly once — explicitly
/// as [`Outcome::Failed`]/[`Outcome::Succeeded`], or as
/// [`Outcome::Released`] on drop (early returns, 500s, option requests).
/// Drop runs on every path the explicit calls miss, so a reservation can
/// never leak past the request.
struct Admission<'a> {
    throttle: &'a LoginThrottle,
    ip: String,
    account: Option<String>,
    settled: bool,
}

impl Admission<'_> {
    fn fail(&mut self) {
        let now = Instant::now();
        self.throttle.settle(&self.ip, Outcome::Failed, now);
        if let Some(account) = &self.account {
            self.throttle.settle(account, Outcome::Failed, now);
        }
        self.settled = true;
    }

    fn succeed(&mut self, account: &str) {
        let now = Instant::now();
        self.throttle.settle(&self.ip, Outcome::Released, now);
        let account = account_key(account);
        // From a known address the account key was not admitted: its failures
        // are somebody else's and stay.
        if !self.throttle.knows(&account, &self.ip, now) {
            self.throttle.settle(&account, Outcome::Succeeded, now);
        }
        self.throttle.remember(&account, &self.ip, now);
        self.settled = true;
    }
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        if !self.settled {
            let now = Instant::now();
            self.throttle.settle(&self.ip, Outcome::Released, now);
            if let Some(account) = &self.account {
                self.throttle.settle(account, Outcome::Released, now);
            }
        }
    }
}

/// Admit one login attempt on its IP and account keys, or answer the 429.
/// The IP is admitted first so a blocked account releases it again below;
/// a blocked key reserves nothing, so only admitted keys are settled.
fn throttle_admit<'a>(
    state: &'a AppState,
    ip: &str,
    account: Option<&str>,
    path: &str,
    request_id: &str,
) -> Result<Admission<'a>, Response> {
    let now = Instant::now();
    let ip_k = ip_key(ip);
    let ip_block = state.login_throttle.admit(&ip_k, now);
    // Somebody else's failures never keep an account out of an address it
    // signed in from before; the IP key alone limits guessing from there.
    let named = account.map(account_key);
    let acct_k = named
        .clone()
        .filter(|key| !state.login_throttle.knows(key, &ip_k, now));
    let acct_block = acct_k
        .as_deref()
        .and_then(|key| state.login_throttle.admit(key, now));
    let remaining = match (ip_block, acct_block) {
        (None, None) => {
            return Ok(Admission {
                throttle: &state.login_throttle,
                ip: ip_k,
                account: acct_k,
                settled: false,
            });
        }
        (Some(ip_r), Some(acct_r)) => ip_r.max(acct_r),
        (Some(ip_r), None) => {
            // The IP is blocked; the account was admitted — release it.
            if let Some(key) = &acct_k {
                state.login_throttle.settle(key, Outcome::Released, now);
            }
            ip_r
        }
        (None, Some(acct_r)) => {
            // The account is blocked; the IP was admitted — release it.
            state.login_throttle.settle(&ip_k, Outcome::Released, now);
            acct_r
        }
    };
    Err(throttled(state, named, path, request_id, remaining))
}

/// The 429 a blocked login gets, audited under the account's throttle key.
fn throttled(
    state: &AppState,
    acct_k: Option<String>,
    path: &str,
    request_id: &str,
    remaining: Duration,
) -> Response {
    // The account's throttle key, not the submitted name: the row's actor is
    // an identity the gateway established or a fingerprint, never text an
    // unauthenticated caller typed.
    state.audit.record(AuditEvent::new_error(
        acct_k.unwrap_or_else(|| "unknown".to_owned()),
        "auth.login_throttled".to_owned(),
        path.to_owned(),
        request_id.to_owned(),
    ));
    let mut resp = detail_response(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed login attempts — try again later",
        request_id,
    );
    let secs = remaining.as_secs_f64().ceil() as u64;
    if let Ok(value) = HeaderValue::from_str(&secs.max(1).to_string()) {
        resp.headers_mut()
            .insert(axum::http::header::RETRY_AFTER, value);
    }
    resp
}

/// The throttle account for a login body, matching `login()`'s dispatch
/// order: a body carrying a master key takes the master-key branch even when
/// a username is also present, so it must count against `"master"` — or an
/// attacker guessing TOTP could rotate usernames and never trip the
/// account-wide limit.
fn login_account(login: &LoginRequest) -> Option<String> {
    if login.master_key.is_some() {
        Some("master".to_owned())
    } else if login.username.is_some() {
        Some(
            login
                .username
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_lowercase(),
        )
    } else {
        None
    }
}

/// The throttle account a successful login clears, derived from the
/// authenticated subject rather than the request: the session proves its
/// holder knows that account's credential.
fn success_account(subject: &str) -> Option<String> {
    if subject == MASTER_SUBJECT {
        Some(MASTER_SUBJECT.to_owned())
    } else {
        subject.strip_prefix("u:").map(str::to_owned)
    }
}

/// The master-key branch: the shared key (→ the superadmin subject), gated by
/// the optional TOTP second factor.
/// Dialect-aware rendering of `session_revoked_at` into text, matching the
/// existing readers in `core::adminauth`: Postgres `timestamptz` does not
/// decode into `String`, so it is rendered with a UTC offset; SQLite stores
/// the naive text already.
fn session_revoked_expr(db: &einfachllm_core::auth::Db) -> &'static str {
    match db {
        einfachllm_core::auth::Db::Sqlite(_) => "session_revoked_at",
        einfachllm_core::auth::Db::Postgres(_) => {
            "to_char(session_revoked_at AT TIME ZONE 'UTC', \
             'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00')"
        }
    }
}

fn parse_revoked(raw: Option<String>) -> Option<i64> {
    raw.as_deref()
        .and_then(einfachllm_core::adminauth::parse_revoked_epoch)
}

async fn login_master(
    state: &Arc<AppState>,
    login: &LoginRequest,
    request_id: &str,
) -> Result<(String, Option<i64>), Response> {
    let config = state.current_config();
    if !config.master_key_login || state.master_key.is_empty() {
        // Retired as a daily login — per-user credentials/SSO only. The
        // master key, where one is set, stays a Bearer credential.
        audit(
            state,
            "unknown",
            "auth.login_method_disabled",
            "master",
            request_id,
        );
        return Err(detail_response(
            StatusCode::FORBIDDEN,
            "master-key login is disabled — sign in as yourself",
            request_id,
        ));
    }
    if !adminauth::is_master_key(&state.master_key, login.master_key.as_deref().unwrap_or("")) {
        audit(state, "unknown", "auth.login_invalid", "master", request_id);
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid master key",
            request_id,
        ));
    }
    // Optional 2FA: once TOTP is enrolled for the master key, the login
    // additionally requires a code. The replay high-water mark is committed
    // before the session is issued, so the same code can never log in twice.
    //
    // The read and the write run in separate transactions, and the write is
    // conditional (`... WHERE totp_last_counter < ?`): two concurrent logins
    // presenting the same code race on the write, and the loser touches zero
    // rows — a consumed code, answered exactly like a bad one.
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let master_sql = format!(
        "SELECT totp_secret, totp_confirmed, \
         CAST(totp_last_counter AS BIGINT) AS totp_last_counter, \
         {} AS session_revoked_at FROM master_credential WHERE id = 1",
        session_revoked_expr(&state.db)
    );
    let row = match tx.fetch_optional(&master_sql, &[]).await {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let initial_revoked = parse_revoked(
        row.as_deref()
            .and_then(|row| row.opt_string("session_revoked_at")),
    );
    let enrolled: Option<(String, i64)> = match row.as_deref() {
        Some(row) if row.bool_("totp_confirmed") => row
            .opt_string("totp_secret")
            .map(|secret| (secret, row.opt_i64("totp_last_counter").unwrap_or(0))),
        _ => None,
    };
    // Read-only from here: release the lock before verifying the code.
    tx.rollback().await;
    let Some((secret, last)) = enrolled else {
        return Ok((MASTER_SUBJECT.to_owned(), initial_revoked));
    };
    let secret = open_totp(state, MASTER_SUBJECT, &secret, request_id)?;
    let Some(counter) = verify_code(
        &secret,
        login.totp_code.as_deref().unwrap_or(""),
        last,
        None,
    ) else {
        audit(state, "master", "auth.login_invalid", "totp", request_id);
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "totp_required",
            request_id,
        ));
    };
    let counter_value = counter_val(counter);
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    match tx
        .execute(
            "UPDATE master_credential SET totp_last_counter = ? \
             WHERE id = 1 AND totp_last_counter < ?",
            &[counter_value.clone(), counter_value],
        )
        .await
    {
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
        Ok(0) => {
            // Lost the race: a concurrent login consumed this code first.
            tx.rollback().await;
            audit(state, "master", "auth.login_invalid", "totp", request_id);
            return Err(detail_response(
                StatusCode::UNAUTHORIZED,
                "totp_required",
                request_id,
            ));
        }
        Ok(_) => {}
    }
    if tx.commit().await.is_err() {
        return Err(db_unavailable(request_id));
    }
    Ok((MASTER_SUBJECT.to_owned(), initial_revoked))
}

/// The user id a typed login name signs in as. User ids are case-sensitive
/// and may hold capitals, so the name is first matched exactly as typed;
/// failing that, its lowercase form is, so the owner of a lowercase id still
/// signs in however they capitalize it. With no match the lowercase form is
/// returned anyway and the caller's lookups find nothing — the uniform 401.
async fn login_user_id(tx: &mut dbx::Tx, typed: &str) -> Result<String, sqlx::Error> {
    let typed = typed.trim();
    if tx
        .exists("SELECT id FROM users WHERE id = ?", &[Val::str(typed)])
        .await?
    {
        return Ok(typed.to_owned());
    }
    Ok(typed.to_lowercase())
}

/// The username+password branch (+TOTP once enrolled).
///
/// Uniform 401 for unknown user / disabled / no password / wrong password — a
/// login form must not confirm which usernames exist. TOTP is a distinct 401
/// (`totp_required`) so the SPA knows to ask for the code; that only happens
/// after the password verified, so it discloses nothing to guessers.
/// `access.login.password: false` (SSO-only for people): local credentials —
/// password and passkey — are refused before any is looked at, like the
/// master-key switch. `target` names the method in the audit.
pub(crate) fn password_login_disabled(
    state: &AppState,
    target: &str,
    request_id: &str,
) -> Option<Response> {
    if state.current_config().password_login {
        return None;
    }
    audit(
        state,
        "unknown",
        "auth.login_method_disabled",
        target,
        request_id,
    );
    Some(detail_response(
        StatusCode::FORBIDDEN,
        "password login is disabled — sign in via SSO",
        request_id,
    ))
}

/// Debug-build synchronization point for the golden harness: a request whose
/// id starts with `golden-race-` publishes `<point>.ready` inside the
/// harness's race directory and waits for `<point>.go`, so the harness can
/// change the credential row between the request's read and its freshness
/// check. Release builds compile this to a no-op.
async fn golden_race_point(request_id: &str, point: &str) {
    #[cfg(debug_assertions)]
    {
        if request_id != format!("golden-race-{point}") {
            return;
        }
        let Ok(dir) = std::env::var("EINFACHLLM_GOLDEN_RACE_DIR") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        if !dir.is_dir() {
            return;
        }
        let ready = dir.join(format!("{point}.ready"));
        let go = dir.join(format!("{point}.go"));
        if std::fs::write(&ready, b"1").is_err() {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !go.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = (request_id, point);
}

/// Re-read the credential row after an off-runtime KDF: false when the hash
/// changed or the account was disabled while the verification ran. The
/// ordering matches the write side: a password reset commits the new hash
/// before it returns, so a stale verification cannot mint a session or pass
/// a re-authentication after the reset.
async fn password_still_matches(
    db: &einfachllm_core::auth::Db,
    user_id: &str,
    expected_hash: Option<&str>,
) -> Result<bool, ()> {
    let rows = dbx::all_rows_with(
        db,
        "SELECT c.password_hash, u.disabled FROM admin_credentials c \
         JOIN users u ON u.id = c.user_id WHERE c.user_id = ?",
        &[Val::str(user_id)],
    )
    .await
    .map_err(|_| ())?;
    Ok(rows.first().is_some_and(|row| {
        !row.bool_("disabled") && row.opt_string("password_hash").as_deref() == expected_hash
    }))
}

/// The subject's current `session_revoked_at` stamp, read directly (not from
/// the principal cache). A login snapshots it before credential checks and
/// compares it after they finish, so any logout/reset that committed during
/// the login — including one whose stamp was taken before the login started
/// but which committed while it was in flight — refuses the new session.
async fn session_revocation_stamp(
    db: &einfachllm_core::auth::Db,
    subject: &str,
) -> Result<Option<i64>, ()> {
    let expr = session_revoked_expr(db);
    let rows = if subject == MASTER_SUBJECT {
        dbx::all_rows_with(
            db,
            &format!("SELECT {expr} AS session_revoked_at FROM master_credential WHERE id = 1"),
            &[],
        )
        .await
        .map_err(|_| ())?
    } else if let Some(user_id) = subject.strip_prefix("u:") {
        dbx::all_rows_with(
            db,
            &format!("SELECT {expr} AS session_revoked_at FROM users WHERE id = ?"),
            &[Val::str(user_id)],
        )
        .await
        .map_err(|_| ())?
    } else {
        Vec::new()
    };
    Ok(parse_revoked(
        rows.first()
            .and_then(|row| row.opt_string("session_revoked_at")),
    ))
}

async fn login_password(
    state: &Arc<AppState>,
    login: &LoginRequest,
    request_id: &str,
) -> Result<(String, Option<i64>), Response> {
    if let Some(resp) = password_login_disabled(state, "password", request_id) {
        return Err(resp);
    }
    // The scrypt KDF runs in `spawn_blocking`, never on a Tokio worker — so
    // the hash is read first, the transaction released, and only then is the
    // password verified off the async runtime. The TOTP write below runs in
    // its own transaction for the same reason.
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let username = match login_user_id(&mut tx, login.username.as_deref().unwrap_or("")).await {
        Ok(username) => username,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let user_sql = format!(
        "SELECT id, disabled, {} AS session_revoked_at FROM users WHERE id = ?",
        session_revoked_expr(&state.db)
    );
    let user = match tx.fetch_optional(&user_sql, &[Val::str(&username)]).await {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let credential = match tx
        .fetch_optional(
            "SELECT password_hash, totp_secret, totp_confirmed, \
             CAST(totp_last_counter AS BIGINT) AS totp_last_counter \
             FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&username)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let enabled = user.as_ref().is_some_and(|user| !user.bool_("disabled"));
    let initial_revoked = parse_revoked(
        user.as_ref()
            .and_then(|user| user.opt_string("session_revoked_at")),
    );
    let stored_hash: Option<String> = credential
        .as_ref()
        .and_then(|row| row.opt_string("password_hash"));
    let enrolled: Option<(String, i64)> = match credential.as_deref() {
        Some(credential) if credential.bool_("totp_confirmed") => credential
            .opt_string("totp_secret")
            .map(|secret| (secret, credential.opt_i64("totp_last_counter").unwrap_or(0))),
        _ => None,
    };
    // Read-only from here: release the lock before the memory-hard verify.
    tx.rollback().await;
    golden_race_point(request_id, "login").await;
    golden_race_point(request_id, "logout").await;
    let password = login.password.clone().unwrap_or_default();
    // Unknown, disabled and password-less accounts still pay for one verify
    // against a fixed hash: the miss is decided after the work, never
    // before it, so the answer's timing does not name the accounts that
    // exist. The result of that verify is discarded. The fixed hash is
    // minted on the blocking pool too — its first use is a full scrypt.
    let expected_hash = stored_hash.clone();
    let stored = match (enabled, stored_hash) {
        (true, Some(hash)) => Some(hash),
        _ => None,
    };
    let counts = stored.is_some();
    let password_ok = match tokio::task::spawn_blocking(move || {
        let hash = stored.unwrap_or_else(|| timing_hash().to_owned());
        verify_password(&password, &hash)
    })
    .await
    {
        Ok(ok) => ok && counts,
        Err(_) => {
            return Err(detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "password verification failed",
                request_id,
            ));
        }
    };
    if !password_ok {
        audit(
            state,
            "unknown",
            "auth.login_invalid",
            "password",
            request_id,
        );
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid username or password",
            request_id,
        ));
    }
    // A password reset or disable that landed while the KDF ran must not
    // let this in-flight verification mint a post-reset session.
    match password_still_matches(&state.db, &username, expected_hash.as_deref()).await {
        Ok(true) => {}
        Ok(false) => {
            audit(
                state,
                "unknown",
                "auth.login_invalid",
                "session",
                request_id,
            );
            return Err(detail_response(
                StatusCode::CONFLICT,
                "session_revoked",
                request_id,
            ));
        }
        Err(()) => return Err(db_unavailable(request_id)),
    }
    let subject = format!("u:{username}");
    if let Some((secret, last)) = enrolled {
        require_totp(state, login, &username, &secret, last, request_id).await?;
    }
    Ok((subject, initial_revoked))
}

/// The second factor once a user has enrolled one: the code must verify and
/// be newer than the last one consumed. TOTP verification itself is cheap
/// (HMAC); only the replay high-water write needs a transaction, and it is
/// conditional so a concurrent login consuming the same code wins the race
/// outright — the loser touches zero rows and is answered like a bad code.
async fn require_totp(
    state: &Arc<AppState>,
    login: &LoginRequest,
    username: &str,
    stored_secret: &str,
    last: i64,
    request_id: &str,
) -> Result<(), Response> {
    let subject = format!("u:{username}");
    let secret = open_totp(state, &subject, stored_secret, request_id)?;
    let Some(counter) = verify_code(
        &secret,
        login.totp_code.as_deref().unwrap_or(""),
        last,
        None,
    ) else {
        audit(state, &subject, "auth.login_invalid", "totp", request_id);
        // The SPA switches to the code prompt on this exact detail.
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "totp_required",
            request_id,
        ));
    };
    let counter_value = counter_val(counter);
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    match tx
        .execute(
            "UPDATE admin_credentials SET totp_last_counter = ? \
             WHERE user_id = ? AND totp_last_counter < ?",
            [counter_value.clone(), Val::str(username), counter_value].as_slice(),
        )
        .await
    {
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
        Ok(0) => {
            tx.rollback().await;
            audit(state, &subject, "auth.login_invalid", "totp", request_id);
            return Err(detail_response(
                StatusCode::UNAUTHORIZED,
                "totp_required",
                request_id,
            ));
        }
        Ok(_) => {}
    }
    if tx.commit().await.is_err() {
        return Err(db_unavailable(request_id));
    }
    Ok(())
}

/// The TOTP secret of `subject` as it is stored: encrypted under the server key.
#[allow(clippy::result_large_err)]
fn seal_totp(
    state: &AppState,
    subject: &str,
    secret: &str,
    request_id: &str,
) -> Result<String, Response> {
    encrypted_secrets::seal_totp_secret(&state.server_key, subject, secret).map_err(|err| {
        eprintln!("{err}");
        detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the two-factor secret could not be encrypted",
            request_id,
        )
    })
}

/// The TOTP secret behind a stored value. One that does not open (its
/// key was changed) refuses the sign-in: the second factor is never skipped.
#[allow(clippy::result_large_err)]
fn open_totp(
    state: &AppState,
    subject: &str,
    stored: &str,
    request_id: &str,
) -> Result<String, Response> {
    encrypted_secrets::open_totp_secret(&state.read_keys(), subject, stored).map_err(|err| {
        eprintln!("request {request_id}: stored two-factor secret unreadable: {err}");
        detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "the stored two-factor secret cannot be read, probably because the key it \
             was encrypted with changed: an administrator has to reset this sign-in",
            request_id,
        )
    })
}

/// Encrypt the TOTP secrets an earlier release stored in plain text.
pub async fn seal_stored_totp(db: &Db, key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Ok(());
    }
    let failed = |err: sqlx::Error| format!("cannot encrypt the stored TOTP secrets: {err}");
    let mut tx = dbx::begin(db).await.map_err(failed)?;
    let users = tx
        .fetch_all(
            "SELECT user_id, totp_secret FROM admin_credentials \
             WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:%'",
            &[],
        )
        .await
        .map_err(failed)?;
    for row in users {
        let (user_id, secret) = (row.string_("user_id"), row.string_("totp_secret"));
        let subject = format!("u:{user_id}");
        let sealed = encrypted_secrets::seal_totp_secret(key, &subject, &secret)?;
        tx.execute(
            "UPDATE admin_credentials SET totp_secret = ? WHERE user_id = ? AND totp_secret = ?",
            &[Val::str(sealed), Val::str(user_id), Val::str(secret)],
        )
        .await
        .map_err(failed)?;
    }
    let master = tx
        .fetch_optional(
            "SELECT totp_secret FROM master_credential \
             WHERE id = 1 AND totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:%'",
            &[],
        )
        .await
        .map_err(failed)?;
    if let Some(row) = master {
        let secret = row.string_("totp_secret");
        let sealed = encrypted_secrets::seal_totp_secret(key, MASTER_SUBJECT, &secret)?;
        tx.execute(
            "UPDATE master_credential SET totp_secret = ? WHERE id = 1 AND totp_secret = ?",
            &[Val::str(sealed), Val::str(secret)],
        )
        .await
        .map_err(failed)?;
    }
    tx.commit().await.map_err(failed)
}

/// Mint the timing hash before the first login is served: minted lazily, the
/// first miss after boot would cost two KDFs where a hit costs one.
pub fn warm_timing_hash() {
    let _ = timing_hash();
}

/// The hash a missing user or password is verified against, so a login for
/// an unknown name costs the same scrypt work as one for a known name and
/// the response time confirms nothing about which usernames exist.
fn timing_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hash_password("no such account, same cost").expect("fixed params"))
}

/// The `source` of a tenancy user, for the session's `sso` flag (IdP rows
/// vs. tenancy-seeded ones). `None` on any DB failure — the session still
/// authenticates, it just does not route sign-out through the IdP.
async fn user_source(state: &Arc<AppState>, user_id: &str) -> Option<String> {
    let mut tx = dbx::begin(&state.db).await.ok()?;
    let row = tx
        .fetch_optional(
            "SELECT source FROM users WHERE id = ?",
            &[Val::str(user_id)],
        )
        .await
        .ok()??;
    tx.rollback().await;
    row.opt_string("source")
}

fn unauthenticated_status() -> serde_json::Value {
    serde_json::json!({
        "authenticated": false,
        "kind": null,
        "user_id": null,
        "role": null,
        "teams": null,
        "team_roles": null,
        "permissions": null,
        "permission_reach": null,
        "sso": false,
    })
}

/// The collapsed permission scopes drive navigation, not row-level controls.
/// Report the same concrete reach that the write handlers enforce.
fn permission_reach(principal: &Principal) -> serde_json::Value {
    principal
        .grants()
        .keys()
        .map(|permission| {
            let reach = principal.reach(*permission);
            (
                permission.value().to_owned(),
                serde_json::json!({
                    "everything": reach.everything,
                    "teams": reach.teams,
                    "own": reach.own,
                    "own_in": reach.own_in,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The `SessionStatus` body for a verified subject: the resolved principal +
/// its permissions, or `{"authenticated": false}` when the subject resolves
/// to nothing (e.g. the user was deleted since the login).
async fn status_body(state: &Arc<AppState>, subject: &str) -> Result<serde_json::Value, Response> {
    let config = state.current_config();
    let admin =
        AdminConfig::from_snapshot(state.master_key.clone(), state.server_key.clone(), &config);
    // A backend failure escapes the gateway's session route as a crash (the
    // plain-text 500); only a subject that resolves to nothing reads as
    // unauthenticated.
    let principal =
        match adminauth::resolve_principal_any(subject, &state.db, &admin, &state.admin_principals)
            .await
        {
            Ok(principal) => principal,
            Err(_) => return Err(unhandled_500()),
        };
    let Some(principal) = principal else {
        return Ok(unauthenticated_status());
    };
    // `SessionStatus.sso`: an IdP-sourced row plus a configured SSO block,
    // like the gateway (`user.source in IDP_SOURCES and settings.sso is not
    // None`).
    let sso = config.sso_configured
        && principal.kind == PrincipalKind::User
        && user_source(state, principal.user_id.as_deref().unwrap_or(""))
            .await
            .is_some_and(|source| source == "sso" || source == "scim");
    Ok(serde_json::json!({
        "authenticated": true,
        "kind": principal.kind.value(),
        "user_id": principal.user_id,
        "role": principal.role,
        "teams": principal.teams,
        "team_roles": principal.team_roles,
        "permissions": principal.permissions(),
        "permission_reach": permission_reach(&principal),
        "sso": sso,
        // Navigation the admin hid for the whole instance: display only,
        // every page's API still checks its own permission.
        "hidden_pages": config.admin_hidden_pages,
    }))
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let path = parts.uri.path().to_owned();
    if let Err(resp) =
        crate::admin_api::require_admin_address(&state, &parts.headers, &path, &request_id)
    {
        return resp;
    }
    let ip = crate::proxy::client_host(&state, peer, &parts.headers);
    // Public by design, so the 64 KiB cap is the whole body gate; the login
    // throttle below runs before any row is read. The cap is what bounds the
    // buffer — reading it here, not after admission, keeps an unauthenticated
    // caller from sending a body the pod would otherwise hold.
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(login) = serde_json::from_slice::<LoginRequest>(&body) else {
        return invalid_body(&request_id);
    };
    if state.server_key.is_empty() {
        return detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin API disabled: neither a master key nor an encryption key is configured",
            &request_id,
        );
    }
    let account = login_account(&login);
    let mut admission = match throttle_admit(&state, &ip, account.as_deref(), &path, &request_id) {
        Ok(admission) => admission,
        Err(throttled) => return throttled,
    };
    // Sessions are dated from the start of this login, not its end: a logout
    // or credential reset committed while the password KDF or TOTP check ran
    // revokes the in-flight login too, instead of minting a cookie that is
    // newer than the revocation.
    let issued_at_ms = chrono::Utc::now().timestamp_millis();
    let (subject, initial_revoked) = if login.master_key.is_some() {
        match login_master(&state, &login, &request_id).await {
            Ok(pair) => pair,
            Err(resp) => {
                if resp.status() == StatusCode::UNAUTHORIZED {
                    admission.fail();
                }
                return resp;
            }
        }
    } else if login.username.is_some() {
        match login_password(&state, &login, &request_id).await {
            Ok(pair) => pair,
            Err(resp) => {
                if resp.status() == StatusCode::UNAUTHORIZED {
                    admission.fail();
                }
                return resp;
            }
        }
    } else if login.api_key.is_some() {
        // Not a credential failure (nothing is checked), so the admission is
        // released on drop rather than counted.
        return detail_response(
            StatusCode::BAD_REQUEST,
            "API-key login is not supported — sign in with username and password, \
             or via SSO; API keys authenticate /v1 requests only",
            &request_id,
        );
    } else {
        // No credential was presented: the admission is released on drop.
        return detail_response(
            StatusCode::BAD_REQUEST,
            "provide master_key, or username+password",
            &request_id,
        );
    };
    let cleared = success_account(&subject);
    let body = match status_body(&state, &subject).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    // Re-read the revocation stamp after all authentication awaits: a logout
    // or reset that committed while the login was in flight (even one whose
    // stamp was taken before the request's issued_at) must not yield a
    // cookie, and must not report a successful login.
    let current_revoked = match session_revocation_stamp(&state.db, &subject).await {
        Ok(stamp) => stamp,
        Err(()) => return db_unavailable(&request_id),
    };
    if current_revoked != initial_revoked
        || current_revoked.is_some_and(|revoked| revoked >= issued_at_ms)
    {
        drop(admission);
        audit(
            &state,
            &subject,
            "auth.login_invalid",
            "session",
            &request_id,
        );
        return detail_response(StatusCode::CONFLICT, "session_revoked", &request_id);
    }
    if let Some(cleared) = cleared {
        admission.succeed(&cleared);
    } else {
        // No attributable account (unreachable today — every method mints a
        // subject): release rather than miscount.
        drop(admission);
    }

    let token = session::issue_session_ms(state.session_keys(), &subject, Some(issued_at_ms));
    let secure = state.current_config().session_cookie_secure;
    audit(&state, &subject, "auth.login", &path, &request_id);
    let mut resp = json_response(body, &request_id);
    append_cookie(&mut resp, &set_session_cookie(&token, secure));
    resp
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let headers = req.headers();
    // Ending one's own session works from every address.
    admin_access::admits(&[]);
    let request_id = request_id(headers);
    if adminauth::cookie_value(headers, COOKIE_NAME).is_some() {
        if let Err(resp) = crate::admin_api::enforce_cookie_csrf(
            &state,
            "unknown",
            true,
            headers,
            req.uri().path(),
            &request_id,
        ) {
            return resp;
        }
    }
    // Revoke the session this request carries, so replaying the cookie
    // authenticates nothing; the cookie is cleared either way. A master
    // bearer revokes the master sessions the same way a master cookie does.
    // Only a currently-valid session may revoke: replaying an already
    // revoked cookie must not stamp again and kill newer sessions issued
    // after the first logout.
    if !state.server_key.is_empty() {
        let admin = AdminConfig::from_snapshot(
            state.master_key.clone(),
            state.server_key.clone(),
            &state.current_config(),
        );
        if let Some(cookie) = adminauth::cookie_value(headers, COOKIE_NAME) {
            if let Some((subject, issued_at_ms)) =
                session::verify_session_issued_ms(&cookie, state.session_keys(), None)
            {
                let revoked = adminauth::is_session_revoked(
                    &subject,
                    issued_at_ms,
                    &state.db,
                    &admin,
                    &state.admin_principals,
                )
                .await
                .unwrap_or(true);
                if !revoked {
                    revoke_session_subject(&state, &subject).await;
                }
            }
        } else if let Ok(token) = adminauth::extract_bearer(headers) {
            if adminauth::is_master_key(&state.master_key, &token) {
                revoke_session_subject(&state, MASTER_SUBJECT).await;
            }
        }
    }
    let mut resp = json_response(unauthenticated_status(), &request_id);
    append_cookie(&mut resp, &delete_session_cookie());
    resp
}

/// End every sign-in of a user whose password changes, inside the caller's
/// write transaction: the console sessions and the OAuth grants of their
/// coding agents. Whoever signed in with the old password must not keep access
/// through a device they approved with it. API keys are not sign-ins and stay.
/// The caller holds `lock_user_credentials` and calls `forget_sign_ins` with
/// the returned access hashes once `tx` is committed.
pub(crate) async fn end_sign_ins_in_tx(
    tx: &mut dbx::Tx,
    user_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    stamp_session_revoked_in_tx(tx, Some(user_id)).await?;
    einfachllm_core::oauth::revoke_for_identity(tx, Some(user_id), None).await
}

/// Drop what this pod cached for the sign-ins `end_sign_ins_in_tx` ended; the
/// peers are told by the notifies queued in that transaction.
pub(crate) async fn forget_sign_ins(state: &AppState, user_id: &str, access_hashes: &[String]) {
    state.admin_principals.invalidate(user_id).await;
    for hash in access_hashes {
        state.cache.invalidate(hash).await;
    }
}

/// Atomically stamp `session_revoked_at = now` and queue `SESSION_REVOKE`
/// inside the caller's open write transaction (`user_id == None` targets
/// `master_credential`, upserting if the row does not exist yet). Callers
/// must invalidate `state.admin_principals` after committing `tx`.
pub(crate) async fn stamp_session_revoked_in_tx(
    tx: &mut dbx::Tx,
    user_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    let touched = if let Some(user_id) = user_id {
        tx.execute(
            &format!("UPDATE users SET session_revoked_at = {ts} WHERE id = ?"),
            &[now, Val::str(user_id)],
        )
        .await?
    } else {
        tx.execute(
            &format!("UPDATE master_credential SET session_revoked_at = {ts} WHERE id = 1"),
            std::slice::from_ref(&now),
        )
        .await?
    };
    if touched == 0 && user_id.is_none() {
        let ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        tx.execute(
            &format!(
                "INSERT INTO master_credential (id, totp_secret, totp_confirmed, \
                 totp_last_counter, updated_at, session_revoked_at) \
                 VALUES (?, NULL, ?, ?, {ts}, {ts})"
            ),
            &[
                Val::OptI32(Some(1)),
                Val::Bool(false),
                Val::OptI32(Some(0)),
                now.clone(),
                now,
            ],
        )
        .await?;
    }
    let subject = user_id
        .map(|id| format!("u:{id}"))
        .unwrap_or_else(|| MASTER_SUBJECT.to_owned());
    events::notify(tx, events::SESSION_REVOKE, Some(&subject)).await
}

/// Stamp `session_revoked_at = now` on the subject's row — the users row for
/// a user session, the `master_credential` row for a master one — so a
/// cookie issued at or before now stops authenticating. Best-effort: the
/// caller (logout) must clear the cookie even when the stamp fails, and the
/// cookie's 12 h expiry remains the backstop.
///
/// The `master_credential` row only exists once TOTP was set up, so a master
/// revoke upserts it (with neutral, unenrolled TOTP columns). This pod drops
/// its cached revocation instant at once; peer pods follow within the
/// principal-cache TTL — SQLite has no cross-pod notify, so there the TTL is
/// the only backstop.
pub(crate) async fn revoke_session_subject(state: &Arc<AppState>, subject: &str) {
    let user_id = if subject == MASTER_SUBJECT {
        None
    } else if let Some(user_id) = subject.strip_prefix("u:") {
        Some(user_id.to_owned())
    } else {
        return;
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return,
    };
    if stamp_session_revoked_in_tx(&mut tx, user_id.as_deref())
        .await
        .is_err()
    {
        tx.rollback().await;
        return;
    }
    if tx.commit().await.is_err() {
        return;
    }
    match user_id.as_deref() {
        Some(user_id) => state.admin_principals.invalidate(user_id).await,
        None => state.admin_principals.invalidate_master().await,
    }
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
}

pub async fn session(
    State(state): State<Arc<AppState>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let headers: &HeaderMap = &parts.headers;
    let request_id = request_id(headers);
    let path = parts.uri.path().to_owned();
    // No master gate here (unlike `login`, which must sign new sessions and
    // keeps its 503): the gateway's `GET /admin/session` has no master check
    // — without a configured key (or cookie) it answers 200 unauthenticated.
    // From an address the admin surface does not answer, nobody is signed in;
    // the sign-in itself says why.
    if !admin_access::admits(&admin_access::effective(
        &state.current_config().admin_allowed_ips,
    )) {
        return json_response(unauthenticated_status(), &request_id);
    }
    match session_subject(state.session_keys(), headers) {
        None => json_response(unauthenticated_status(), &request_id),
        Some((subject, issued_at_ms)) => {
            let config = state.current_config();
            let admin = AdminConfig::from_snapshot(
                state.master_key.clone(),
                state.server_key.clone(),
                &config,
            );
            match adminauth::is_session_revoked(
                &subject,
                issued_at_ms,
                &state.db,
                &admin,
                &state.admin_principals,
            )
            .await
            {
                Err(_) => unhandled_500(),
                // A revoked cookie is rejected outright (401 with its own
                // audit action), not answered as merely unauthenticated.
                Ok(true) => {
                    state.audit.record(AuditEvent::new(
                        subject.clone(),
                        "auth.session_revoked".to_owned(),
                        path,
                        request_id.clone(),
                    ));
                    detail_response(StatusCode::UNAUTHORIZED, "not authenticated", &request_id)
                }
                Ok(false) => match status_body(&state, &subject).await {
                    Ok(body) => json_response(body, &request_id),
                    Err(resp) => resp,
                },
            }
        }
    }
}

/// The session cookie's subject and issue instant (in epoch millis), or `None`
/// when there is no session to speak of. An empty master key means no cookie
/// can verify, so the answer is unauthenticated — never a 503 (only `login` 503s without a key).
fn session_subject<'a>(
    keys: impl Into<session::SessionKeys<'a>>,
    headers: &HeaderMap,
) -> Option<(String, i64)> {
    adminauth::cookie_value(headers, COOKIE_NAME)
        .and_then(|cookie| session::verify_session_issued_ms(&cookie, keys, None))
}

// --------------------------------------------------------------------------- //
// security overview + passwords
// --------------------------------------------------------------------------- //

/// The set-own-password body: a missing `new_password` fails to parse (422).
#[derive(Debug, Deserialize)]
struct SetOwnPasswordRequest {
    new_password: String,
    #[serde(default)]
    current_password: Option<String>,
}

/// The set-user-password body.
#[derive(Debug, Deserialize)]
struct SetUserPasswordRequest {
    new_password: String,
}

/// The verified session/token principal — `current_principal_with_source`,
/// enforcing cookie CSRF on mutating HTTP methods.
async fn authenticated(
    state: &Arc<AppState>,
    method: &axum::http::Method,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
) -> Result<(Principal, bool), Response> {
    let config = state.current_config();
    let admin =
        AdminConfig::from_snapshot(state.master_key.clone(), state.server_key.clone(), &config);
    let (principal, from_cookie) = match adminauth::current_principal_with_source(
        &state.db,
        &admin,
        &state.admin_principals,
        headers,
        &state.audit,
        request_id,
        path,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => return Err(err.to_response(request_id)),
    };
    if adminauth::is_mutating_method(method) {
        crate::admin_api::enforce_cookie_csrf(
            state,
            &principal.actor(),
            from_cookie,
            headers,
            path,
            request_id,
        )?;
    }
    Ok((principal, from_cookie))
}

/// The cap on a session/credential request body. These bodies are a password,
/// a TOTP code, a small JSON document or one WebAuthn ceremony blob — never a
/// prompt or a document upload — so 64 KiB is far above the largest honest
/// payload and far below the 10 MiB `max_request_body_bytes` the `/v1` path
/// allows. The cap is enforced on the credential routes (and on the public
/// login/invite routes, which have no auth to do first) so a caller cannot
/// make the pod buffer an arbitrary upload, authenticated or not.
pub(crate) const SESSION_BODY_CAP: usize = 64 * 1024;

/// How many of an account's passkeys the unauthenticated passkey-login prompt
/// lists. The prompt is public, so the list is a size class, not an
/// inventory: one entry for unknown/zero-passkey accounts (synthetic, see
/// [`webauthn::synthetic_credential_id`]) and at most this many real ids for
/// everyone else. A browser is not expected to need more than this; the
/// remainder can still authenticate once the challenge is complete (the
/// finish step binds the credential to the challenge's user, not to this
/// list).
const LOGIN_ALLOWED_CREDENTIALS: usize = 8;

/// A session request after the auth gate: the principal is already verified
/// (cookie CSRF included on mutating methods) and the body is still unread.
/// Everything a handler needs to answer a body-less refusal is here, so the
/// authentication order can be "auth first, body second" everywhere.
struct AuthedRequest {
    parts: Parts,
    body: Body,
    principal: Principal,
    from_cookie: bool,
    request_id: String,
}

/// Re-authenticate a user session inside the transaction that writes the
/// credential. A user deleted/recreated, disabled or logged out while a
/// credential-changing request was in flight carries a session issued at or
/// before the row's `session_revoked_at`; the original auth pass happened
/// before that. The check runs in the write transaction and locks the user
/// row (`FOR UPDATE` on Postgres; SQLite write transactions are `BEGIN
/// IMMEDIATE`), so a revocation either commits before it and is seen, or
/// waits for the write and then revokes the session it produced.
async fn ensure_session_current(
    state: &Arc<AppState>,
    tx: &mut dbx::Tx,
    headers: &HeaderMap,
    principal: &Principal,
    path: &str,
    request_id: &str,
) -> Result<(), Response> {
    if principal.kind != PrincipalKind::User {
        return Ok(());
    }
    let unauthorized =
        || detail_response(StatusCode::UNAUTHORIZED, "not authenticated", request_id);
    let cookie = adminauth::cookie_value(headers, session::COOKIE_NAME).ok_or_else(unauthorized)?;
    let (subject, issued_ms) =
        session::verify_session_issued_ms(&cookie, state.session_keys(), None)
            .ok_or_else(unauthorized)?;
    let Some(user_id) = subject.strip_prefix("u:") else {
        return Err(unauthorized());
    };
    // Read the row directly (not the principal cache): the whole point is to
    // notice a disable/delete/recreate that committed while the body/KDF ran,
    // before any cache invalidation event is processed.
    let sql = format!(
        "SELECT id, disabled, {} AS session_revoked_at FROM users WHERE id = ?{}",
        session_revoked_expr(&state.db),
        if tx.is_postgres() { " FOR UPDATE" } else { "" }
    );
    let row = match tx.fetch_optional(&sql, &[Val::str(user_id)]).await {
        Ok(Some(row)) => row,
        Ok(None) => return Err(unauthorized()),
        Err(_) => return Err(db_unavailable(request_id)),
    };
    let revoked = parse_revoked(row.opt_string("session_revoked_at"));
    if row.bool_("disabled") || revoked.is_some_and(|revoked_ms| issued_ms <= revoked_ms) {
        audit(
            state,
            &principal.actor(),
            "auth.session_revoked",
            path,
            request_id,
        );
        return Err(unauthorized());
    }
    if principal.user_id.as_deref() != Some(user_id) {
        return Err(unauthorized());
    }
    Ok(())
}

/// Verify the request's own credential from its parts, before a single byte of
/// the body is buffered: an unauthenticated caller learns nothing about body
/// parsing, the cap or the rows the handler would touch, and cannot make the
/// pod buffer an upload with no credential at all.
async fn authenticated_request(
    state: &Arc<AppState>,
    req: Request,
) -> Result<AuthedRequest, Response> {
    let (parts, body) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let path = parts.uri.path().to_owned();
    let (principal, from_cookie) =
        authenticated(state, &parts.method, &parts.headers, &path, &request_id).await?;
    Ok(AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    })
}

/// Buffer a request body under `cap`: an over-limit body is the 413 gateway
/// callers expect of a too-large request, anything else unreadable is a 400.
/// Only reached after the auth gate on session routes; the public login and
/// ceremony routes call it directly (there is no credential to check first).
async fn read_body_capped(body: Body, cap: usize, request_id: &str) -> Result<Bytes, Response> {
    axum::body::to_bytes(body, cap).await.map_err(|err| {
        let over_limit = err
            .into_inner()
            .downcast_ref::<http_body_util::LengthLimitError>()
            .is_some();
        if over_limit {
            detail_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
                request_id,
            )
        } else {
            detail_response(
                StatusCode::BAD_REQUEST,
                "request body unreadable",
                request_id,
            )
        }
    })
}

/// Parse an optional re-authentication body: an empty (or whitespace-only)
/// body is the default (which then fails the credential check as a 403), any
/// other body must be the JSON model or it is a 422.
fn parse_optional_reauth(body: &Bytes, request_id: &str) -> Result<PasskeyReauthRequest, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(PasskeyReauthRequest::default());
    }
    serde_json::from_slice::<PasskeyReauthRequest>(body).map_err(|_| invalid_body(request_id))
}

/// The session's own user id; the master key (and operator tokens) have no
/// per-user credentials.
#[allow(clippy::result_large_err)] // `Response` errors are the handler shape
fn self_user_id(principal: &Principal, request_id: &str) -> Result<String, Response> {
    match (&principal.kind, &principal.user_id) {
        (PrincipalKind::User, Some(user_id)) => Ok(user_id.clone()),
        _ => Err(detail_response(
            StatusCode::CONFLICT,
            "the master key has no per-user credentials — sign in as a user",
            request_id,
        )),
    }
}

/// The local-credential rule as a pure function: `None` when the row may
/// hold local login credentials, else the status + detail to answer.
pub(crate) fn local_human_error(
    row: Option<(&str, Option<&str>)>,
    user_id: &str,
) -> Option<(StatusCode, String)> {
    let Some((user_type, source)) = row else {
        return Some((StatusCode::NOT_FOUND, format!("user '{user_id}' not found")));
    };
    if user_type != "human" {
        return Some((
            StatusCode::CONFLICT,
            "service users authenticate with API keys".to_owned(),
        ));
    }
    if matches!(source, Some("sso" | "scim")) {
        return Some((
            StatusCode::CONFLICT,
            "IdP-managed user — credentials (and offboarding) belong to the IdP".to_owned(),
        ));
    }
    None
}

/// The user row, required to be a local (non-IdP) human — the only kind that
/// gets local login credentials — plus the email the passkey options render
/// as `displayName`.
async fn local_human_email(
    state: &Arc<AppState>,
    user_id: &str,
    request_id: &str,
) -> Result<Option<String>, Response> {
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let row = match tx
        .fetch_optional(
            "SELECT type, source, email FROM users WHERE id = ?",
            &[Val::str(user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    let mapped = row.map(|row| {
        (
            row.string_("type"),
            row.opt_string("source"),
            row.opt_string("email"),
        )
    });
    tx.rollback().await;
    if let Some((status, detail)) = local_human_error(
        mapped
            .as_ref()
            .map(|(user_type, source, _)| (user_type.as_str(), source.as_deref())),
        user_id,
    ) {
        return Err(detail_response(status, &detail, request_id));
    }
    Ok(mapped.and_then(|(_, _, email)| email))
}

/// The user row, required to be a local (non-IdP) human — the only kind that
/// gets local login credentials.
async fn local_human(
    state: &Arc<AppState>,
    user_id: &str,
    request_id: &str,
) -> Result<(), Response> {
    local_human_email(state, user_id, request_id)
        .await
        .map(|_| ())
}

/// A password the hash refuses (over-long): a plain-text
/// `Internal Server Error` with no `x-request-id`, not the JSON error
/// envelope `detail_response` renders.
pub(crate) fn unhandled_500() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
}

#[allow(clippy::result_large_err)] // `Response` errors are the handler shape
pub(crate) fn check_new_password(password: &str, request_id: &str) -> Result<(), Response> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(detail_response(
            StatusCode::BAD_REQUEST,
            &format!("password must be at least {MIN_PASSWORD_LENGTH} characters"),
            request_id,
        ));
    }
    Ok(())
}

/// Write a user's own new password only if the stored credential is still
/// the one the request verified: the `WHERE` compares the hash (or its
/// absence) and the fresh-row insert uses `ON CONFLICT DO NOTHING`, so a
/// concurrent admin reset cannot be overwritten even between the read and
/// the write on Postgres. Returns `false` when the row moved underneath.
async fn store_own_password_if_unchanged(
    tx: &mut dbx::Tx,
    user_id: &str,
    hashed: &str,
    has_row: bool,
    expected_hash: Option<&str>,
) -> Result<bool, ()> {
    let now = tx.ts_value(chrono::Utc::now());
    let ts = tx.ts_placeholder();
    let result = if has_row {
        match expected_hash {
            Some(expected) => {
                tx.execute(
                    &format!(
                        "UPDATE admin_credentials SET password_hash = ?, updated_at = {ts} \
                         WHERE user_id = ? AND password_hash = ?"
                    ),
                    &[Val::str(hashed), now, Val::str(user_id), Val::str(expected)],
                )
                .await
            }
            None => {
                tx.execute(
                    &format!(
                        "UPDATE admin_credentials SET password_hash = ?, updated_at = {ts} \
                         WHERE user_id = ? AND password_hash IS NULL"
                    ),
                    &[Val::str(hashed), now, Val::str(user_id)],
                )
                .await
            }
        }
    } else {
        tx.execute(
            &format!(
                "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
                 totp_confirmed, totp_last_counter, updated_at) \
                 VALUES (?, ?, NULL, ?, ?, {ts}) ON CONFLICT (user_id) DO NOTHING"
            ),
            &[
                Val::str(user_id),
                Val::str(hashed),
                Val::Bool(false),
                Val::OptI32(Some(0)),
                now,
            ],
        )
        .await
    };
    match result {
        Ok(1) => Ok(true),
        Ok(_) => Ok(false),
        Err(_) => Err(()),
    }
}

/// Insert or replace the user's password hash (the local-credential + length
/// checks already passed). The caller rolls back and answers on `Err`.
pub(crate) async fn store_password(
    tx: &mut dbx::Tx,
    user_id: &str,
    hashed: &str,
    has_row: bool,
) -> Result<(), ()> {
    let now = tx.ts_value(chrono::Utc::now());
    let ts = tx.ts_placeholder();
    let ok = if has_row {
        tx.execute(
            &format!(
                "UPDATE admin_credentials SET password_hash = ?, updated_at = {ts} \
                 WHERE user_id = ?"
            ),
            &[Val::str(hashed), now, Val::str(user_id)],
        )
        .await
        .is_ok()
    } else {
        // A fresh row must name the NOT NULL TOTP columns explicitly: they
        // have no column defaults.
        tx.execute(
            &format!(
                "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
                 totp_confirmed, totp_last_counter, updated_at) \
                 VALUES (?, ?, NULL, ?, ?, {ts})"
            ),
            &[
                Val::str(user_id),
                Val::str(hashed),
                Val::Bool(false),
                Val::OptI32(Some(0)),
                now,
            ],
        )
        .await
        .is_ok()
    };
    ok.then_some(()).ok_or(())
}

pub async fn security_status(
    State(state): State<Arc<AppState>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let path = parts.uri.path().to_owned();
    let webauthn_available = state.current_config().webauthn_available;
    let (principal, _from_cookie) =
        match authenticated(&state, &parts.method, &parts.headers, &path, &request_id).await {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if principal.kind == PrincipalKind::Master {
        let row = match tx
            .fetch_optional(
                "SELECT totp_confirmed FROM master_credential WHERE id = 1",
                &[],
            )
            .await
        {
            Ok(row) => row,
            Err(_) => {
                tx.rollback().await;
                return db_unavailable(&request_id);
            }
        };
        let enrolled = row.as_ref().is_some_and(|row| row.bool_("totp_confirmed"));
        tx.rollback().await;
        // The master key is deployment config, not a person: no password,
        // no passkeys (but TOTP can be enrolled on top).
        return json_response(
            serde_json::json!({
                "password_set": false,
                "totp_enrolled": enrolled,
                "passkeys": [],
                "webauthn_available": false,
                "master": true,
            }),
            &request_id,
        );
    }
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    let credential = match tx
        .fetch_optional(
            "SELECT password_hash, totp_confirmed FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let passkey_select = format!(
        "SELECT credential_id, label, {} FROM webauthn_credentials \
         WHERE user_id = ? ORDER BY created_at",
        ts_text(tx.is_postgres(), "created_at", "created_at")
    );
    let passkeys = match tx.fetch_all(&passkey_select, &[Val::str(&user_id)]).await {
        Ok(rows) => rows,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    tx.rollback().await;
    // Whether passkey ceremonies are configured rides the snapshot (like
    // the gateway's `bool(webauthn_rp_id and webauthn_origin)`).
    let passkeys: Vec<serde_json::Value> = passkeys
        .iter()
        .map(|row| {
            let created_at = row
                .opt_string("created_at")
                .and_then(|raw| parse_stored_ts(&raw))
                .map(|(at, _)| serde_json::Value::String(utc_timestamp(at)))
                .unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "credential_id": row.string_("credential_id"),
                "label": row.string_("label"),
                "created_at": created_at,
            })
        })
        .collect();
    json_response(
        serde_json::json!({
            "password_set": credential.as_ref().is_some_and(|row| row.opt_string("password_hash").is_some()),
            "totp_enrolled": credential.as_ref().is_some_and(|row| row.bool_("totp_confirmed")),
            "passkeys": passkeys,
            "webauthn_available": webauthn_available,
            "master": false,
        }),
        &request_id,
    )
}

pub async fn set_own_password(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Auth first, body second: an unauthenticated caller must not be able to
    // make the pod buffer a body (nor learn the cap) before it presents a
    // session.
    let AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<SetOwnPasswordRequest>(&body) else {
        return invalid_body(&request_id);
    };
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => return resp,
    };
    if let Err(resp) = local_human(&state, &user_id, &request_id).await {
        return resp;
    }
    if let Err(resp) = check_new_password(&payload.new_password, &request_id) {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    let (has_row, stored_hash) = match tx
        .fetch_optional(
            "SELECT password_hash FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(Some(row)) => (true, row.opt_string("password_hash")),
        Ok(None) => (false, None),
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    // Read-only from here: release the lock before the memory-hard KDF.
    tx.rollback().await;
    golden_race_point(&request_id, "password").await;
    // Changing an existing password requires the current one — a hijacked
    // session must not rotate the credential silently. A row without a hash
    // (TOTP-only) sets the first password freely, like the gateway.
    if let Some(hash) = stored_hash.as_deref() {
        let ip = crate::proxy::client_host(&state, peer, &parts.headers);
        let mut admission = match throttle_admit(&state, &ip, Some(&user_id), &path, &request_id) {
            Ok(admission) => admission,
            Err(throttled) => return throttled,
        };
        let current = payload.current_password.clone().unwrap_or_default();
        let hash = hash.to_owned();
        let ok = match tokio::task::spawn_blocking(move || verify_password(&current, &hash)).await {
            Ok(ok) => ok,
            Err(_) => {
                return detail_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "password verification failed",
                    &request_id,
                );
            }
        };
        if !ok {
            audit(
                &state,
                &principal.actor(),
                "auth.password_change_invalid",
                &user_id,
                &request_id,
            );
            admission.fail();
            return detail_response(
                StatusCode::FORBIDDEN,
                "current password is wrong",
                &request_id,
            );
        }
        admission.succeed(&user_id);
    }
    let new_password = payload.new_password.clone();
    let hashed = match tokio::task::spawn_blocking(move || hash_password(&new_password)).await {
        Ok(Ok(hashed)) => hashed,
        // An over-long password fails the hash like the gateway's unhandled
        // `ValueError`: plain-text 500, not the JSON error envelope.
        Ok(Err(_)) | Err(_) => {
            return unhandled_500();
        }
    };
    golden_race_point(&request_id, "password-session-revoked").await;
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    // Before any row lock: a sign-in being approved or refreshed takes this
    // lock first and the user's row after it.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &user_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    // Conditional on the credential read before the KDF: an admin reset
    // that committed while the KDF ran must not be overwritten.
    match store_own_password_if_unchanged(
        &mut tx,
        &user_id,
        &hashed,
        has_row,
        stored_hash.as_deref(),
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return detail_response(
                StatusCode::CONFLICT,
                "password changed while this request was in flight; retry",
                &request_id,
            );
        }
        Err(()) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    }
    let revoked = match end_sign_ins_in_tx(&mut tx, &user_id).await {
        Ok(hashes) => hashes,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    forget_sign_ins(&state, &user_id, &revoked).await;
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    audit(
        &state,
        &principal.actor(),
        "auth.password_set",
        &user_id,
        &request_id,
    );
    let mut resp = json_response(serde_json::json!({"status": "ok"}), &request_id);
    if from_cookie {
        let token = session::issue_session(state.session_keys(), &format!("u:{user_id}"), None);
        let secure = state.current_config().session_cookie_secure;
        append_cookie(&mut resp, &set_session_cookie(&token, secure));
    }
    resp
}

pub async fn set_user_password(
    State(state): State<Arc<AppState>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let AuthedRequest {
        body,
        principal,
        request_id,
        ..
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    // The admin bootstrap/reset grant — the same one that creates users —
    // checked before the body is even read, like every other gated write:
    // a caller without it learns nothing about what a valid request looks
    // like, and cannot make the pod buffer an unauthenticated upload.
    if principal.scope_for(Permission::TenancyWrite).is_none() {
        // A refused credential write leaves a row like the other denials
        // (the wrong-current-password path below audits the same action):
        // an attempt to set someone's password is worth seeing even when it
        // was refused.
        state.audit.record(AuditEvent::new_error(
            principal.actor(),
            "auth.password_set_denied".to_owned(),
            user_id.clone(),
            request_id.clone(),
        ));
        return detail_response(
            StatusCode::FORBIDDEN,
            "setting a user's password needs tenancy:write",
            &request_id,
        );
    }
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<SetUserPasswordRequest>(&body) else {
        return invalid_body(&request_id);
    };
    if let Err(resp) = local_human(&state, &user_id, &request_id).await {
        return resp;
    }
    if let Err(resp) = crate::tenancy_write::check_user_grant_ceiling(
        &state,
        &principal,
        &user_id,
        "set a password for",
        &request_id,
    )
    .await
    {
        return resp;
    }
    if let Err(resp) = check_new_password(&payload.new_password, &request_id) {
        return resp;
    }
    // The memory-hard KDF runs in `spawn_blocking`, never on a Tokio worker
    // — and it needs no transaction, so it hashes before any row is locked.
    let new_password = payload.new_password.clone();
    let hashed = match tokio::task::spawn_blocking(move || hash_password(&new_password)).await {
        Ok(Ok(hashed)) => hashed,
        // An over-long password fails the hash like the gateway's unhandled
        // `ValueError`: plain-text 500, not the JSON error envelope.
        Ok(Err(_)) | Err(_) => {
            return unhandled_500();
        }
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    // Before any row lock: a sign-in being approved or refreshed takes this
    // lock first and the user's row after it.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &user_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    // Re-verify the target's credential kind and grant ceiling against the
    // locked current row: a user demoted, switched to IdP-managed, or deleted
    // while the KDF ran must not receive the password write.
    let user_sql = format!(
        "SELECT type, source FROM users WHERE id = ?{}",
        if tx.is_postgres() { " FOR UPDATE" } else { "" }
    );
    let user_row = match tx.fetch_optional(&user_sql, &[Val::str(&user_id)]).await {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let mapped = user_row
        .as_ref()
        .map(|row| (row.string_("type"), row.opt_string("source")));
    if let Some((status, detail)) = local_human_error(
        mapped
            .as_ref()
            .map(|(user_type, source)| (user_type.as_str(), source.as_deref())),
        &user_id,
    ) {
        tx.rollback().await;
        return detail_response(status, &detail, &request_id);
    }
    if let Err(resp) = crate::tenancy_write::check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &principal,
        &user_id,
        "set a password for",
        crate::tenancy_write::TargetCeiling::Credential,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let credential = match tx
        .fetch_optional(
            "SELECT password_hash, totp_secret FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    // A second factor encrypted under a former key can never verify
    // again. The reset ends it, or the user could not get in with any password.
    let unreadable = credential
        .as_ref()
        .and_then(|row| row.opt_string("totp_secret"))
        .is_some_and(|stored| {
            let subject = format!("u:{user_id}");
            encrypted_secrets::open_totp_secret(&state.read_keys(), &subject, &stored).is_err()
        });
    if unreadable
        && tx
            .execute(
                "UPDATE admin_credentials SET totp_secret = NULL, totp_confirmed = ? \
                 WHERE user_id = ?",
                &[Val::Bool(false), Val::str(&user_id)],
            )
            .await
            .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if store_password(&mut tx, &user_id, &hashed, credential.is_some())
        .await
        .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    let revoked = match end_sign_ins_in_tx(&mut tx, &user_id).await {
        Ok(hashes) => hashes,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    forget_sign_ins(&state, &user_id, &revoked).await;
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    audit(
        &state,
        &principal.actor(),
        "auth.password_set",
        &user_id,
        &request_id,
    );
    json_response(
        serde_json::json!({"status": "ok", "id": user_id}),
        &request_id,
    )
}

// --------------------------------------------------------------------------- //
// TOTP enrolment
// --------------------------------------------------------------------------- //

/// The TOTP confirm body: a missing (or mistyped) `code` fails to parse
/// (422). The re-authentication fields are optional in the schema — a missing
/// one fails the credential check (403), not the parse — and an empty body is
/// still rejected here: confirming needs the fresh code either way.
#[derive(Debug, Deserialize)]
struct TotpConfirmRequest {
    code: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    master_key: Option<String>,
}

impl TotpConfirmRequest {
    /// The same body as the shared re-authentication model, so the one
    /// verifier (`passkey_reauth`) serves this route too.
    fn reauth(&self) -> PasskeyReauthRequest {
        PasskeyReauthRequest {
            password: self.password.clone(),
            totp_code: self.totp_code.clone(),
            master_key: self.master_key.clone(),
        }
    }
}

/// The TOTP disable body: both re-authentication fields optional — a
/// missing one fails the check, not the parse.
#[derive(Debug, Default, Deserialize)]
struct TotpDisableRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    master_key: Option<String>,
}

/// Mint a fresh TOTP secret (inert until confirmed). Re-running replaces an
/// unconfirmed secret, never a confirmed one (disable that first). Works for
/// user sessions AND the master key — the latter keeps its own row. No audit
/// on setup, like the gateway.
///
/// M-09: setup changes the second factor, so it re-authenticates the primary
/// factor first: a master session authenticated by cookie must send
/// `master_key` in the body (a request bearing the master key as its bearer
/// already proved it), and a human session sends the current password (+
/// enrolled TOTP). The body is optional and bounded by [`SESSION_BODY_CAP`]
/// after the auth gate.
pub async fn totp_setup(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let reauth = match parse_optional_reauth(&body, &request_id) {
        Ok(reauth) => reauth,
        Err(resp) => return resp,
    };
    // M-09: enrolling the second factor is a credential change. A master
    // session authenticated by cookie must present the master key again;
    // a request bearing the key as its bearer already proved it.
    if principal.kind == PrincipalKind::Master
        && from_cookie
        && !master_key_matches(&state, reauth.master_key.as_deref())
    {
        audit(
            &state,
            "master",
            "auth.reauth_invalid",
            "master_key",
            &request_id,
        );
        return detail_response(StatusCode::FORBIDDEN, "master key is required", &request_id);
    }
    // The HMAC-free secret mint holds the write lock only for the integer
    // casts and the row write; verification (confirm) and the scrypt check
    // (disable) stay off the transaction like the login handlers do.
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if principal.kind == PrincipalKind::Master {
        let row = match tx
            .fetch_optional(
                "SELECT totp_confirmed FROM master_credential WHERE id = 1",
                &[],
            )
            .await
        {
            Ok(row) => row,
            Err(_) => {
                tx.rollback().await;
                return db_unavailable(&request_id);
            }
        };
        if row.as_ref().is_some_and(|row| row.bool_("totp_confirmed")) {
            tx.rollback().await;
            return detail_response(
                StatusCode::CONFLICT,
                "TOTP is already enrolled — disable first",
                &request_id,
            );
        }
        let secret = generate_secret();
        let sealed = match seal_totp(&state, MASTER_SUBJECT, &secret, &request_id) {
            Ok(sealed) => sealed,
            Err(resp) => {
                tx.rollback().await;
                return resp;
            }
        };
        let ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        let wrote = if row.is_some() {
            tx.execute(
                &format!(
                    "UPDATE master_credential SET totp_secret = ?, totp_confirmed = ?, \
                     totp_last_counter = ?, updated_at = {ts} WHERE id = 1"
                ),
                &[
                    Val::str(&sealed),
                    Val::Bool(false),
                    Val::OptI32(Some(0)),
                    now,
                ],
            )
            .await
        } else {
            tx.execute(
                &format!(
                    "INSERT INTO master_credential (id, totp_secret, totp_confirmed, \
                     totp_last_counter, updated_at) VALUES (?, ?, ?, ?, {ts})"
                ),
                &[
                    Val::OptI32(Some(1)),
                    Val::str(&sealed),
                    Val::Bool(false),
                    Val::OptI32(Some(0)),
                    now,
                ],
            )
            .await
        };
        if wrote.is_err() {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
        if tx.commit().await.is_err() {
            return db_unavailable(&request_id);
        }
        return json_response(
            serde_json::json!({"secret": secret, "otpauth_uri": provisioning_uri(&secret, "master")}),
            &request_id,
        );
    }
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    // Read-only from here: release the lock before the user-row check.
    tx.rollback().await;
    if let Err(resp) = local_human(&state, &user_id, &request_id).await {
        return resp;
    }
    // M-09: a human session must prove the primary factor before a new
    // secret is minted; the master branch above already proved the key.
    if let Err(resp) = reauthenticate(
        &state,
        &principal,
        from_cookie,
        &reauth,
        peer,
        &parts,
        &path,
        &request_id,
    )
    .await
    {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let credential = match tx
        .fetch_optional(
            "SELECT totp_confirmed FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if credential
        .as_ref()
        .is_some_and(|row| row.bool_("totp_confirmed"))
    {
        tx.rollback().await;
        return detail_response(
            StatusCode::CONFLICT,
            "TOTP is already enrolled — disable first",
            &request_id,
        );
    }
    let secret = generate_secret();
    let sealed = match seal_totp(&state, &format!("u:{user_id}"), &secret, &request_id) {
        Ok(sealed) => sealed,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    let wrote = if credential.is_some() {
        tx.execute(
            &format!(
                "UPDATE admin_credentials SET totp_secret = ?, totp_confirmed = ?, \
                 totp_last_counter = ?, updated_at = {ts} WHERE user_id = ?"
            ),
            &[
                Val::str(&sealed),
                Val::Bool(false),
                Val::OptI32(Some(0)),
                now,
                Val::str(&user_id),
            ],
        )
        .await
    } else {
        // A fresh row must name the NOT NULL TOTP columns explicitly: they
        // have no column defaults.
        tx.execute(
            &format!(
                "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
                 totp_confirmed, totp_last_counter, updated_at) \
                 VALUES (?, NULL, ?, ?, ?, {ts})"
            ),
            &[
                Val::str(&user_id),
                Val::str(&sealed),
                Val::Bool(false),
                Val::OptI32(Some(0)),
                now,
            ],
        )
        .await
    };
    if wrote.is_err() {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    json_response(
        serde_json::json!({"secret": secret, "otpauth_uri": provisioning_uri(&secret, &user_id)}),
        &request_id,
    )
}

/// Activate the pending secret with a first valid code — proof the
/// authenticator actually holds it. From now on login requires a code.
pub async fn totp_confirm(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Auth first, body second (M-10): no credential, no buffering.
    let AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<TotpConfirmRequest>(&body) else {
        return invalid_body(&request_id);
    };
    let is_master = principal.kind == PrincipalKind::Master;
    let target = if is_master {
        "master".to_owned()
    } else {
        match self_user_id(&principal, &request_id) {
            Ok(user_id) => user_id,
            Err(resp) => return resp,
        }
    };
    // M-09: activating the pending secret is a second-factor change and needs
    // the primary factor again (`reauthenticate`). At this point TOTP is not
    // yet confirmed, so [`passkey_reauth`] asks for the password only — the
    // new code is the body's `code`, verified below.
    if let Err(resp) = reauthenticate(
        &state,
        &principal,
        from_cookie,
        &payload.reauth(),
        peer,
        &parts,
        &path,
        &request_id,
    )
    .await
    {
        return resp;
    }
    // The TOTP check itself is a cheap HMAC; only the replay high-water
    // write needs the transaction, and it runs in the same one the row was
    // read in — like the gateway's `async with sessionmaker()` block.
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let credential = match if is_master {
        tx.fetch_optional(
            "SELECT totp_secret, totp_confirmed, \
             CAST(totp_last_counter AS BIGINT) AS totp_last_counter \
             FROM master_credential WHERE id = 1",
            &[],
        )
        .await
    } else {
        tx.fetch_optional(
            "SELECT totp_secret, totp_confirmed, \
             CAST(totp_last_counter AS BIGINT) AS totp_last_counter \
             FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&target)],
        )
        .await
    } {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let secret = credential
        .as_ref()
        .and_then(|row| row.opt_string("totp_secret"));
    let Some(secret) = secret else {
        tx.rollback().await;
        return detail_response(
            StatusCode::CONFLICT,
            "run /admin/security/totp/setup first",
            &request_id,
        );
    };
    if credential
        .as_ref()
        .is_some_and(|row| row.bool_("totp_confirmed"))
    {
        tx.rollback().await;
        return detail_response(
            StatusCode::CONFLICT,
            "TOTP is already enrolled",
            &request_id,
        );
    }
    let last = credential
        .as_ref()
        .and_then(|row| row.opt_i64("totp_last_counter"))
        .unwrap_or(0);
    let subject = if is_master {
        MASTER_SUBJECT.to_owned()
    } else {
        format!("u:{target}")
    };
    let secret = match open_totp(&state, &subject, &secret, &request_id) {
        Ok(secret) => secret,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    let Some(counter) = verify_code(&secret, &payload.code, last, None) else {
        tx.rollback().await;
        return detail_response(StatusCode::BAD_REQUEST, "invalid code", &request_id);
    };
    let counter_value = counter_val(counter);
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    let wrote = if is_master {
        tx.execute(
            &format!(
                "UPDATE master_credential SET totp_confirmed = ?, totp_last_counter = ?, \
                 updated_at = {ts} WHERE id = 1"
            ),
            &[Val::Bool(true), counter_value, now],
        )
        .await
    } else {
        tx.execute(
            &format!(
                "UPDATE admin_credentials SET totp_confirmed = ?, totp_last_counter = ?, \
                 updated_at = {ts} WHERE user_id = ?"
            ),
            &[Val::Bool(true), counter_value, now, Val::str(&target)],
        )
        .await
    };
    if wrote.is_err() {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    audit(
        &state,
        &principal.actor(),
        "auth.totp_enrolled",
        &target,
        &request_id,
    );
    json_response(serde_json::json!({"status": "ok"}), &request_id)
}

/// Disable the second factor; requires the first factor — the password for
/// a user, the master key itself for a master session — so a hijacked session
/// alone cannot weaken login.
pub async fn totp_disable(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Auth first, body second (M-10): no credential, no buffering.
    let AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<TotpDisableRequest>(&body) else {
        return invalid_body(&request_id);
    };
    let is_master = principal.kind == PrincipalKind::Master;
    let target = if is_master {
        "master".to_owned()
    } else {
        match self_user_id(&principal, &request_id) {
            Ok(user_id) => user_id,
            Err(resp) => return resp,
        }
    };
    // The scrypt check runs in `spawn_blocking`, never on a Tokio worker —
    // so the enrolment state and the hash are read first, the transaction
    // released, and only then is the password verified off the async runtime.
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    let credential = match if is_master {
        tx.fetch_optional(
            "SELECT totp_confirmed FROM master_credential WHERE id = 1",
            &[],
        )
        .await
    } else {
        tx.fetch_optional(
            "SELECT password_hash, totp_confirmed FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&target)],
        )
        .await
    } {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if !credential
        .as_ref()
        .is_some_and(|row| row.bool_("totp_confirmed"))
    {
        tx.rollback().await;
        return detail_response(StatusCode::CONFLICT, "TOTP is not enrolled", &request_id);
    }
    let ip = crate::proxy::client_host(&state, peer, &parts.headers);
    let mut admission = match throttle_admit(&state, &ip, Some(&target), &path, &request_id) {
        Ok(admission) => admission,
        Err(throttled) => {
            tx.rollback().await;
            return throttled;
        }
    };
    if is_master {
        // The master key is deployment config: constant-time compare against
        // the configured key, like the login branch.
        let master_ok = payload
            .master_key
            .as_deref()
            .is_some_and(|key| adminauth::is_master_key(&state.master_key, key));
        if !master_ok {
            tx.rollback().await;
            admission.fail();
            return detail_response(StatusCode::FORBIDDEN, "master key is wrong", &request_id);
        }
        admission.succeed(&target);
        // Read-only up to here for the master branch; the write below owns
        // the same transaction the row was read in.
        let ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        let wrote = tx
            .execute(
                &format!(
                    "UPDATE master_credential SET totp_secret = NULL, totp_confirmed = ?, \
                     totp_last_counter = ?, updated_at = {ts}, session_revoked_at = {ts} \
                     WHERE id = 1"
                ),
                &[Val::Bool(false), Val::OptI32(Some(0)), now.clone(), now],
            )
            .await;
        if wrote.is_err() {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
        if events::notify(&mut tx, events::SESSION_REVOKE, Some(MASTER_SUBJECT))
            .await
            .is_err()
        {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
        if tx.commit().await.is_err() {
            return db_unavailable(&request_id);
        }
        state.admin_principals.invalidate_master().await;
    } else {
        let stored_hash: Option<String> = credential
            .as_ref()
            .and_then(|row| row.opt_string("password_hash"));
        // Read-only from here: release the lock before the memory-hard verify.
        tx.rollback().await;
        // A missing hash fails like a wrong password — a TOTP-only row has
        // no first factor to re-check, like the gateway.
        let expected_hash = stored_hash.clone();
        let password = payload.password.clone().unwrap_or_default();
        let password_ok = match stored_hash {
            Some(hash) => {
                match tokio::task::spawn_blocking(move || verify_password(&password, &hash)).await {
                    Ok(ok) => ok,
                    Err(_) => {
                        return detail_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "password verification failed",
                            &request_id,
                        );
                    }
                }
            }
            None => false,
        };
        if !password_ok {
            admission.fail();
            return detail_response(StatusCode::FORBIDDEN, "password is wrong", &request_id);
        }
        match password_still_matches(&state.db, &target, expected_hash.as_deref()).await {
            Ok(true) => {}
            Ok(false) => {
                drop(admission);
                return detail_response(StatusCode::CONFLICT, "session_revoked", &request_id);
            }
            Err(()) => return db_unavailable(&request_id),
        }
        golden_race_point(&request_id, "totp").await;
        admission.succeed(&target);
        let expected_hash = expected_hash.unwrap_or_default();
        let mut tx = match dbx::begin(&state.db).await {
            Ok(tx) => tx,
            Err(_) => return db_unavailable(&request_id),
        };
        if let Err(resp) = ensure_session_current(
            &state,
            &mut tx,
            &parts.headers,
            &principal,
            &path,
            &request_id,
        )
        .await
        {
            tx.rollback().await;
            return resp;
        }
        let enrolled = match tx
            .fetch_optional(
                "SELECT totp_confirmed FROM admin_credentials WHERE user_id = ?",
                &[Val::str(&target)],
            )
            .await
        {
            Ok(row) => row.is_some_and(|row| row.bool_("totp_confirmed")),
            Err(_) => {
                tx.rollback().await;
                return db_unavailable(&request_id);
            }
        };
        if !enrolled {
            tx.rollback().await;
            return detail_response(StatusCode::CONFLICT, "TOTP is not enrolled", &request_id);
        }
        let ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        let wrote = tx
            .execute(
                &format!(
                    "UPDATE admin_credentials SET totp_secret = NULL, totp_confirmed = ?, \
                     totp_last_counter = ?, updated_at = {ts} \
                     WHERE user_id = ? AND password_hash = ? AND totp_confirmed = ?"
                ),
                &[
                    Val::Bool(false),
                    Val::OptI32(Some(0)),
                    now,
                    Val::str(&target),
                    Val::str(&expected_hash),
                    Val::Bool(true),
                ],
            )
            .await;
        match wrote {
            Ok(0) => {
                tx.rollback().await;
                return detail_response(
                    StatusCode::CONFLICT,
                    "credentials changed while this request was in flight; retry",
                    &request_id,
                );
            }
            Ok(_) => {}
            Err(_) => {
                tx.rollback().await;
                return db_unavailable(&request_id);
            }
        }
        if stamp_session_revoked_in_tx(&mut tx, Some(&target))
            .await
            .is_err()
        {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
        if tx.commit().await.is_err() {
            return db_unavailable(&request_id);
        }
        state.admin_principals.invalidate(&target).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    audit(
        &state,
        &principal.actor(),
        "auth.totp_disabled",
        &target,
        &request_id,
    );
    let mut resp = json_response(serde_json::json!({"status": "ok"}), &request_id);
    if from_cookie {
        let subject = if is_master {
            MASTER_SUBJECT.to_owned()
        } else {
            format!("u:{target}")
        };
        let token = session::issue_session(state.session_keys(), &subject, None);
        let secure = state.current_config().session_cookie_secure;
        append_cookie(&mut resp, &set_session_cookie(&token, secure));
    }
    resp
}

// --------------------------------------------------------------------------- //
// WebAuthn passkeys
// --------------------------------------------------------------------------- //

/// The passkey register body: the credential must be an object (anything
/// else is a 422), the label defaults to `"passkey"`. Re-authentication
/// happens earlier, on `register/options`: only a re-authenticated user is
/// handed the challenge this body must answer.
#[derive(Debug, Deserialize)]
struct PasskeyRegisterRequest {
    credential: serde_json::Map<String, serde_json::Value>,
    #[serde(default = "default_passkey_label")]
    label: String,
}

/// The passkey register-options body: the re-authentication (`password`, plus
/// `totp_code` when TOTP is enrolled). Both are optional in the schema, and an
/// empty body is accepted, so a missing factor answers 403 rather than 422,
/// matching `TotpDisableRequest`.
#[derive(Debug, Default, Deserialize)]
struct PasskeyReauthRequest {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
    /// Required when a master session authenticated by cookie re-authenticates
    /// (a request bearing the master key as its bearer already proved it).
    #[serde(default)]
    master_key: Option<String>,
}

fn default_passkey_label() -> String {
    "passkey".to_owned()
}

/// The passkey login-start body: a missing username fails to parse (422).
#[derive(Debug, Deserialize)]
struct PasskeyLoginStartRequest {
    username: String,
}

/// The passkey login body.
#[derive(Debug, Deserialize)]
struct PasskeyLoginRequest {
    credential: serde_json::Map<String, serde_json::Value>,
}

/// The RP identity, or the gateway's 503 without it.
/// Empty strings count as unconfigured.
fn webauthn_settings(config: &DpConfig) -> Option<(&str, &str)> {
    match (
        config.webauthn_rp_id.as_deref(),
        config.webauthn_origin.as_deref(),
    ) {
        (Some(rp_id), Some(origin)) if !rp_id.is_empty() && !origin.is_empty() => {
            Some((rp_id, origin))
        }
        _ => None,
    }
}

fn webauthn_unconfigured(request_id: &str) -> Response {
    detail_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "passkeys are not configured — set webauthn_rp_id and webauthn_origin",
        request_id,
    )
}

fn master_unconfigured(request_id: &str) -> Response {
    detail_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "admin API disabled: neither a master key nor an encryption key is configured",
        request_id,
    )
}

/// The challenge-cookie `Set-Cookie` value, rendered like the session
/// cookie (httpOnly, short max-age, strict, secure
/// from config, `Path=/admin`).
fn set_challenge_cookie(name: &str, value: &str, secure: bool) -> String {
    let mut cookie = format!(
        "{name}={value}; HttpOnly; Max-Age={CHALLENGE_MAX_AGE_SECONDS}; \
         Path=/admin; SameSite=strict"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// The clearing cookie a finished WebAuthn ceremony answers with for the spent
/// challenge (`Path=/admin`).
fn delete_challenge_cookie(name: &str) -> String {
    delete_named_cookie_at(name)
}

fn webauthn_challenge_hash(purpose: &str, challenge: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(purpose.as_bytes());
    hasher.update(b":");
    hasher.update(challenge.as_bytes());
    hex::encode(hasher.finalize())
}

/// Record a WebAuthn challenge as consumed inside `tx`, pruning markers whose
/// cookie window has passed. Returns `Ok(true)` on first consumption and
/// `Ok(false)` on any replay (including concurrent races across pods).
async fn consume_webauthn_challenge(
    tx: &mut dbx::Tx,
    purpose: &str,
    challenge: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<bool, sqlx::Error> {
    let ts = tx.ts_placeholder();
    let now_val = tx.ts_value(now);
    // Keep markers slightly past the cookie TTL to absorb clock skew across
    // pods before pruning them.
    let expires_val = tx.ts_value(now + chrono::Duration::seconds(CHALLENGE_MAX_AGE_SECONDS + 60));
    tx.execute(
        &format!("DELETE FROM webauthn_consumed_challenges WHERE expires_at < {ts}"),
        &[now_val],
    )
    .await?;
    let hash = webauthn_challenge_hash(purpose, challenge);
    let inserted = tx
        .execute(
            &format!(
                "INSERT INTO webauthn_consumed_challenges (challenge_hash, expires_at) \
                 VALUES (?, {ts}) ON CONFLICT (challenge_hash) DO NOTHING"
            ),
            &[Val::str(&hash), expires_val],
        )
        .await?;
    Ok(inserted == 1)
}

/// The audit target for a passkey row: the user plus the credential's
/// 12-character prefix, like the gateway's `f"{user_id}
/// ({credential_id[:12]}…)"`.
fn passkey_target(user_id: &str, credential_id: &str) -> String {
    let prefix: String = credential_id.chars().take(12).collect();
    format!("{user_id} ({prefix}…)")
}

/// The operator-facing passkey name: 64 CHARS, falling back to `"passkey"`.
fn passkey_label(label: &str) -> String {
    let label: String = label.chars().take(64).collect();
    if label.is_empty() {
        "passkey".to_owned()
    } else {
        label
    }
}

/// Re-authenticate a signed-in user before a passkey is created: the current
/// password, plus a fresh TOTP code when one is enrolled (its counter is
/// consumed, so the code cannot be replayed). A passkey signs in without TOTP,
/// so a hijacked session alone must never be able to plant one. The check
/// runs behind the login throttle on the client IP and the account, and every
/// refusal is audited (`auth.reauth_invalid`), so the password cannot be
/// guessed here faster, or more quietly, than at the login form.
async fn passkey_reauth(
    state: &Arc<AppState>,
    user_id: &str,
    reauth: &PasskeyReauthRequest,
    ip: &str,
    path: &str,
    request_id: &str,
) -> Result<(), Response> {
    let mut admission = throttle_admit(state, ip, Some(user_id), path, request_id)?;
    let subject = format!("u:{user_id}");
    // Read the credential row and release the transaction before the
    // memory-hard verify, which runs off the async runtime.
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let cred_row = match tx
        .fetch_optional(
            "SELECT password_hash, totp_secret, totp_confirmed, \
             CAST(totp_last_counter AS BIGINT) AS totp_last_counter \
             FROM admin_credentials WHERE user_id = ?",
            &[Val::str(user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return Err(db_unavailable(request_id));
        }
    };
    tx.rollback().await;
    golden_race_point(request_id, "reauth").await;
    let stored_hash = cred_row
        .as_ref()
        .and_then(|row| row.opt_string("password_hash"));
    let expected_hash = stored_hash.clone();
    let password = reauth.password.clone().unwrap_or_default();
    let password_ok = match stored_hash {
        Some(hash) => {
            match tokio::task::spawn_blocking(move || verify_password(&password, &hash)).await {
                Ok(ok) => ok,
                Err(_) => {
                    return Err(detail_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "password verification failed",
                        request_id,
                    ));
                }
            }
        }
        None => false,
    };
    if !password_ok {
        audit(
            state,
            &subject,
            "auth.reauth_invalid",
            "password",
            request_id,
        );
        admission.fail();
        return Err(detail_response(
            StatusCode::FORBIDDEN,
            "password is wrong",
            request_id,
        ));
    }
    match password_still_matches(&state.db, user_id, expected_hash.as_deref()).await {
        Ok(true) => {}
        Ok(false) => {
            audit(
                state,
                &subject,
                "auth.reauth_invalid",
                "session",
                request_id,
            );
            drop(admission);
            return Err(detail_response(
                StatusCode::CONFLICT,
                "session_revoked",
                request_id,
            ));
        }
        Err(()) => return Err(db_unavailable(request_id)),
    }
    let enrolled: Option<(String, i64)> = match cred_row.as_deref() {
        Some(row) if row.bool_("totp_confirmed") => row
            .opt_string("totp_secret")
            .map(|secret| (secret, row.opt_i64("totp_last_counter").unwrap_or(0))),
        _ => None,
    };
    if let Some((secret, last)) = enrolled {
        let secret = open_totp(state, &subject, &secret, request_id)?;
        let totp_refused = |admission: &mut Admission<'_>| {
            audit(state, &subject, "auth.reauth_invalid", "totp", request_id);
            admission.fail();
            detail_response(StatusCode::FORBIDDEN, "invalid TOTP code", request_id)
        };
        let Some(counter) = verify_code(
            &secret,
            reauth.totp_code.as_deref().unwrap_or(""),
            last,
            None,
        ) else {
            return Err(totp_refused(&mut admission));
        };
        // Advance the high-water mark conditionally, so a code consumed by a
        // concurrent login or re-auth cannot be used twice.
        let counter_value = counter_val(counter);
        let mut tx = dbx::begin(&state.db)
            .await
            .map_err(|_| db_unavailable(request_id))?;
        match tx
            .execute(
                "UPDATE admin_credentials SET totp_last_counter = ? \
                 WHERE user_id = ? AND totp_last_counter < ?",
                &[counter_value.clone(), Val::str(user_id), counter_value],
            )
            .await
        {
            Ok(0) => {
                tx.rollback().await;
                return Err(totp_refused(&mut admission));
            }
            Ok(_) => {}
            Err(_) => {
                tx.rollback().await;
                return Err(db_unavailable(request_id));
            }
        }
        if tx.commit().await.is_err() {
            return Err(db_unavailable(request_id));
        }
    }
    admission.succeed(user_id);
    Ok(())
}

/// The primary-factor re-authentication every credential-changing session
/// action runs first (M-09: TOTP enrolment/confirmation, passkey registration,
/// passkey deletion).
///
/// Master-vs-human rule: a master principal must prove the deployment secret
/// again on this request — either the request itself bore the master key as
/// its bearer (not a cookie), or the body carries `master_key` — so a stolen
/// master session cookie cannot change the second factor. A human session
/// must present its current password (plus a fresh TOTP code when one is
/// enrolled) and goes through [`passkey_reauth`]: the login throttle on IP
/// and account, the `auth.reauth_invalid` audit, and the conditional TOTP
/// counter advance are all shared with passkey registration — one verifier,
/// not two.
#[allow(clippy::too_many_arguments)]
async fn reauthenticate(
    state: &Arc<AppState>,
    principal: &Principal,
    from_cookie: bool,
    reauth: &PasskeyReauthRequest,
    peer: SocketAddr,
    parts: &Parts,
    path: &str,
    request_id: &str,
) -> Result<(), Response> {
    if principal.kind == PrincipalKind::Master {
        if !from_cookie || master_key_matches(state, reauth.master_key.as_deref()) {
            return Ok(());
        }
        audit(
            state,
            "master",
            "auth.reauth_invalid",
            "master_key",
            request_id,
        );
        return Err(detail_response(
            StatusCode::FORBIDDEN,
            "master key is required",
            request_id,
        ));
    }
    let user_id = self_user_id(principal, request_id)?;
    let ip = crate::proxy::client_host(state, peer, &parts.headers);
    passkey_reauth(state, &user_id, reauth, &ip, path, request_id).await
}

/// Constant-time check of a presented master key against the configured one.
fn master_key_matches(state: &AppState, presented: Option<&str>) -> bool {
    presented.is_some_and(|key| adminauth::is_master_key(&state.master_key, key))
}

/// `POST /admin/security/webauthn/register/options`: re-authenticate the user
/// (password, plus TOTP when enrolled), then answer the
/// `PublicKeyCredentialCreationOptions` for `navigator.credentials.create`.
/// Re-authenticating here, before the ceremony, means a mistyped password
/// never leaves an orphaned credential on the authenticator. The challenge
/// travels in a signed, short-lived cookie and is consumed once server-side
/// on registration completion, so only a re-authenticated user can finish.
pub async fn webauthn_register_options(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Auth first, body second (M-10): the re-authentication itself is what
    // this route is for, so nothing about the body is read before it.
    let AuthedRequest {
        parts,
        body,
        principal,
        request_id,
        ..
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let reauth = match parse_optional_reauth(&body, &request_id) {
        Ok(reauth) => reauth,
        Err(resp) => return resp,
    };
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => return resp,
    };
    let email = match local_human_email(&state, &user_id, &request_id).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some((rp_id, _)) = webauthn_settings(&config) else {
        return webauthn_unconfigured(&request_id);
    };
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }
    let ip = crate::proxy::client_host(&state, peer, &parts.headers);
    if let Err(resp) = passkey_reauth(&state, &user_id, &reauth, &ip, &path, &request_id).await {
        return resp;
    }
    let (cookie, challenge) =
        webauthn::mint_challenge(&state.server_key, &user_id, "register", None);
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let existing = match tx
        .fetch_all(
            "SELECT credential_id FROM webauthn_credentials WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    tx.rollback().await;
    let user_b64 = webauthn::b64url_encode(user_id.as_bytes());
    let display_name = email
        .filter(|email| !email.is_empty())
        .unwrap_or(user_id.clone());
    let mut resp = json_response(
        serde_json::json!({
            "rp": {"id": rp_id, "name": "einfachllm"},
            "user": {"id": user_b64, "name": user_id, "displayName": display_name},
            "challenge": challenge,
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -257},
            ],
            "timeout": 60_000,
            "attestation": "none",
            "excludeCredentials": existing
                .iter()
                .map(|row| serde_json::json!({"type": "public-key", "id": row.string_("credential_id")}))
                .collect::<Vec<_>>(),
            "authenticatorSelection": {"userVerification": "required"},
        }),
        &request_id,
    );
    append_cookie(
        &mut resp,
        &set_challenge_cookie(REGISTER_COOKIE, &cookie, config.session_cookie_secure),
    );
    resp
}

/// `POST /admin/security/webauthn/register`: verify the creation response
/// against the challenge cookie (minted only after re-authentication on
/// `register/options`), consume the challenge once, store the credential, and
/// clear the challenge cookie.
pub async fn webauthn_register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Auth first, body second (M-10): no credential, no buffering.
    let AuthedRequest {
        parts,
        body,
        principal,
        request_id,
        ..
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<PasskeyRegisterRequest>(&body) else {
        return invalid_body(&request_id);
    };
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => return resp,
    };
    if let Err(resp) = local_human(&state, &user_id, &request_id).await {
        return resp;
    }
    let config = state.current_config();
    let Some((rp_id, origin)) = webauthn_settings(&config) else {
        return webauthn_unconfigured(&request_id);
    };
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }
    let challenged = adminauth::cookie_value(&parts.headers, REGISTER_COOKIE).and_then(|cookie| {
        webauthn::verify_challenge_cookie(&cookie, &state.server_key, "register", None)
    });
    let Some((challenged_user, challenge)) = challenged else {
        return detail_response(
            StatusCode::BAD_REQUEST,
            "registration challenge missing or expired",
            &request_id,
        );
    };
    if challenged_user != user_id {
        return detail_response(
            StatusCode::BAD_REQUEST,
            "registration challenge missing or expired",
            &request_id,
        );
    }
    let credential = serde_json::Value::Object(payload.credential);
    let registered = match webauthn::verify_registration(&credential, &challenge, origin, rp_id) {
        Ok(registered) => registered,
        Err(CeremonyFailure::Deny(err)) => {
            return detail_response(StatusCode::BAD_REQUEST, &err.0, &request_id);
        }
        // Client bytes the decoder rejects outside the ceremony checks: a 500.
        Err(CeremonyFailure::Corrupt) => return unhandled_500(),
    };
    let path = parts.uri.path().to_owned();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let duplicate = match tx
        .fetch_optional(
            "SELECT credential_id FROM webauthn_credentials WHERE credential_id = ?",
            &[Val::str(&registered.credential_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if duplicate.is_some() {
        tx.rollback().await;
        return detail_response(
            StatusCode::CONFLICT,
            "credential is already registered",
            &request_id,
        );
    }
    let now_utc = chrono::Utc::now();
    match consume_webauthn_challenge(&mut tx, "register", &challenge, now_utc).await {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return detail_response(
                StatusCode::BAD_REQUEST,
                "registration challenge missing or expired",
                &request_id,
            );
        }
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    }
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(now_utc);
    let label = passkey_label(&payload.label);
    let wrote = tx
        .execute(
            &format!(
                "INSERT INTO webauthn_credentials (credential_id, user_id, public_key, \
                 sign_count, label, created_at) VALUES (?, ?, ?, ?, ?, {ts})"
            ),
            &[
                Val::str(&registered.credential_id),
                Val::str(&user_id),
                Val::str(&registered.public_key),
                counter_val(i64::from(registered.sign_count)),
                Val::str(&label),
                now,
            ],
        )
        .await;
    if wrote.is_err() {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    audit(
        &state,
        &principal.actor(),
        "auth.passkey_registered",
        &passkey_target(&user_id, &registered.credential_id),
        &request_id,
    );
    let mut resp = json_response(
        serde_json::json!({"status": "ok", "credential_id": registered.credential_id}),
        &request_id,
    );
    append_cookie(&mut resp, &delete_challenge_cookie(REGISTER_COOKIE));
    resp
}

/// `DELETE /admin/security/webauthn/{credential_id}`: remove one of the
/// session's own passkeys. A missing id and a foreign user's id share the
/// same 404, so a foreign credential id is not probeable.
///
/// M-09: deleting a passkey removes a way into the account, so it
/// re-authenticates the primary factor first (`reauthenticate`). The body is
/// optional — the master key has no passkeys and a human user gets the same
/// `{password, totp_code}` body passkey registration takes — and is bounded
/// by [`SESSION_BODY_CAP`] after the auth gate.
pub async fn webauthn_delete(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(credential_id): Path<String>,
    req: Request,
) -> Response {
    let AuthedRequest {
        parts,
        body,
        principal,
        from_cookie,
        request_id,
    } = match authenticated_request(&state, req).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let path = parts.uri.path().to_owned();
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let reauth = match parse_optional_reauth(&body, &request_id) {
        Ok(reauth) => reauth,
        Err(resp) => return resp,
    };
    let user_id = match self_user_id(&principal, &request_id) {
        Ok(user_id) => user_id,
        Err(resp) => return resp,
    };
    // Re-authenticate before the row is looked at, so a wrong password can
    // neither delete nor probe for a credential id.
    if let Err(resp) = reauthenticate(
        &state,
        &principal,
        from_cookie,
        &reauth,
        peer,
        &parts,
        &path,
        &request_id,
    )
    .await
    {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    if let Err(resp) = ensure_session_current(
        &state,
        &mut tx,
        &parts.headers,
        &principal,
        &path,
        &request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let row = match tx
        .fetch_optional(
            "SELECT user_id FROM webauthn_credentials WHERE credential_id = ?",
            &[Val::str(&credential_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if row
        .as_ref()
        .is_none_or(|row| row.string_("user_id") != user_id)
    {
        tx.rollback().await;
        return detail_response(StatusCode::NOT_FOUND, "unknown passkey", &request_id);
    }
    let wrote = tx
        .execute(
            "DELETE FROM webauthn_credentials WHERE credential_id = ?",
            &[Val::str(&credential_id)],
        )
        .await;
    if wrote.is_err() {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    audit(
        &state,
        &principal.actor(),
        "auth.passkey_removed",
        &passkey_target(&user_id, &credential_id),
        &request_id,
    );
    json_response(serde_json::json!({"status": "ok"}), &request_id)
}

/// `POST /admin/login/webauthn/options`:
/// `PublicKeyCredentialRequestOptions` for `navigator.credentials.get`.
///
/// Unauthenticated by nature (login is what authenticates). To prevent
/// username enumeration, an unknown username (or one with no passkeys) gets a
/// deterministic synthetic credential ID in `allowCredentials`, so the shape
/// matches a real passkey user while failing client-side without confirming
/// whether the account exists.
pub async fn webauthn_login_options(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Public by design (the challenge is step one of signing in), so there
    // is no auth to do first: the 64 KiB cap bounds the buffer, and the
    // login throttle below runs before any row is read.
    let (parts, body) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let path = parts.uri.path().to_owned();
    if let Err(resp) =
        crate::admin_api::require_admin_address(&state, &parts.headers, &path, &request_id)
    {
        return resp;
    }
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<PasskeyLoginStartRequest>(&body) else {
        return invalid_body(&request_id);
    };
    if let Some(resp) = password_login_disabled(&state, "webauthn", &request_id) {
        return resp;
    }
    let ip = crate::proxy::client_host(&state, peer, &parts.headers);
    let account = payload.username.trim().to_lowercase();
    // No credential is verified here, so a failure is impossible — but a
    // blocked key mints no more challenges either. The admission is
    // released at the end of the request (or on drop for early returns).
    let _admission = match throttle_admit(&state, &ip, Some(&account), &path, &request_id) {
        Ok(admission) => admission,
        Err(throttled) => return throttled,
    };
    let config = state.current_config();
    let Some((rp_id, _)) = webauthn_settings(&config) else {
        return webauthn_unconfigured(&request_id);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    // The challenge is bound to the resolved id: the finish step checks the
    // credential's owner against it.
    let username = match login_user_id(&mut tx, &payload.username).await {
        Ok(username) => username,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let ids = match tx
        .fetch_all(
            "SELECT credential_id FROM webauthn_credentials WHERE user_id = ?",
            &[Val::str(&username)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    tx.rollback().await;
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }
    // The body of this answer is public: it must not confirm whether (or how
    // many) passkeys an account holds beyond a bounded size class. An
    // unknown username and an account without a passkey both get exactly one
    // deterministic synthetic credential id (an HMAC under the master key),
    // so the empty case is shape-identical to a one-passkey account and
    // repeats across tries. A real list is capped at
    // [`LOGIN_ALLOWED_CREDENTIALS`] so an account with many passkeys cannot
    // blow the response size up either.
    let allow_credentials: Vec<serde_json::Value> = if ids.is_empty() {
        let synthetic = webauthn::synthetic_credential_id(&state.server_key, &account);
        vec![serde_json::json!({"type": "public-key", "id": synthetic})]
    } else {
        ids.iter()
            .take(LOGIN_ALLOWED_CREDENTIALS)
            .map(
                |row| serde_json::json!({"type": "public-key", "id": row.string_("credential_id")}),
            )
            .collect()
    };
    let (cookie, challenge) = webauthn::mint_challenge(&state.server_key, &username, "login", None);
    let mut resp = json_response(
        serde_json::json!({
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": 60_000,
            "userVerification": "required",
            "allowCredentials": allow_credentials,
        }),
        &request_id,
    );
    append_cookie(
        &mut resp,
        &set_challenge_cookie(LOGIN_COOKIE, &cookie, config.session_cookie_secure),
    );
    resp
}

/// `POST /admin/login/webauthn`: finish the passkey assertion and mint the
/// same admin session every other login method mints. TOTP is deliberately
/// not stacked on top: a passkey requires user verification (`UV`) on top of
/// hardware/platform key possession.
///
/// Failures share one uniform 401 — a login form must not confirm which
/// usernames or credential ids exist.
pub async fn webauthn_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    // Public by design (the assertion is the credential), so the 64 KiB cap
    // is the whole body gate; the login throttle runs before verification.
    let (parts, body) = req.into_parts();
    let request_id = request_id(&parts.headers);
    let path = parts.uri.path().to_owned();
    if let Err(resp) =
        crate::admin_api::require_admin_address(&state, &parts.headers, &path, &request_id)
    {
        return resp;
    }
    let body = match read_body_capped(body, SESSION_BODY_CAP, &request_id).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<PasskeyLoginRequest>(&body) else {
        return invalid_body(&request_id);
    };
    if let Some(resp) = password_login_disabled(&state, "webauthn", &request_id) {
        return resp;
    }
    let ip = crate::proxy::client_host(&state, peer, &parts.headers);
    // The account is unknown until the challenge cookie verifies, so the
    // IP key is admitted first; the account key follows once it resolves.
    let mut ip_admission = match throttle_admit(&state, &ip, None, &path, &request_id) {
        Ok(admission) => admission,
        Err(throttled) => return throttled,
    };
    let config = state.current_config();
    let Some((rp_id, origin)) = webauthn_settings(&config) else {
        return webauthn_unconfigured(&request_id);
    };
    if state.server_key.is_empty() {
        return master_unconfigured(&request_id);
    }
    let invalid = || {
        detail_response(
            StatusCode::UNAUTHORIZED,
            "passkey login failed",
            &request_id,
        )
    };
    let challenged = adminauth::cookie_value(&parts.headers, LOGIN_COOKIE).and_then(|cookie| {
        webauthn::verify_challenge_cookie(&cookie, &state.server_key, "login", None)
    });
    let Some((username, challenge)) = challenged else {
        // No account to count against — an expired cookie, not a guess.
        ip_admission.fail();
        return invalid();
    };
    let account = username.clone();
    // The account admission replaces the IP-only one: release the latter
    // first so one attempt never holds two IP reservations.
    drop(ip_admission);
    let mut admission = match throttle_admit(&state, &ip, Some(&account), &path, &request_id) {
        Ok(admission) => admission,
        Err(throttled) => return throttled,
    };
    // Sessions are dated from the start of this login: a logout or disable
    // committed while the assertion verified revokes the in-flight login too.
    let issued_at_ms = chrono::Utc::now().timestamp_millis();
    let credential_id: Option<String> = payload
        .credential
        .get("id")
        .and_then(|id| id.as_str())
        .map(str::to_owned);
    // The credential id is client input: a missing or mistyped one matches
    // no row and fails like an unknown credential, never like a 500.
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    let login_sql = format!(
        "SELECT c.user_id, c.public_key, CAST(c.sign_count AS BIGINT) AS sign_count, \
         u.disabled AS disabled, {} AS session_revoked_at \
         FROM webauthn_credentials c LEFT JOIN users u ON u.id = c.user_id \
         WHERE c.credential_id = ?",
        session_revoked_expr(&state.db)
    );
    let row = match tx
        .fetch_optional(
            // `disabled` comes along so a login for a disabled user is refused
            // *before* the clone-detection counter is advanced: a disabled
            // account must not be able to move its own high-water mark (that
            // would let it desynchronise a later re-enable from the
            // authenticator), and it must fail like a revoked account rather
            // than as an unknown credential.
            &login_sql,
            &[Val::str(credential_id.as_deref().unwrap_or(""))],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    // Read-only from here: release the lock before the signature verify.
    tx.rollback().await;
    let Some(row) = row else {
        audit(
            &state,
            "unknown",
            "auth.login_invalid",
            "webauthn",
            &request_id,
        );
        admission.fail();
        return invalid();
    };
    if row.string_("user_id") != username {
        audit(
            &state,
            "unknown",
            "auth.login_invalid",
            "webauthn",
            &request_id,
        );
        admission.fail();
        return invalid();
    }
    // A disabled (or since-deleted) user is refused here, before verification
    // commits to anything: the credential row outlives the account's right to
    // use it. A deleted user leaves the LEFT JOIN's null side, and a dangling
    // credential authorizes nobody either.
    if row.opt_bool("disabled").unwrap_or(true) {
        audit(
            &state,
            &format!("u:{username}"),
            "auth.login_invalid",
            "webauthn",
            &request_id,
        );
        admission.fail();
        return invalid();
    }
    let initial_revoked = parse_revoked(row.opt_string("session_revoked_at"));
    let public_key = row.string_("public_key");
    let stored_sign_count = row.opt_i64("sign_count").unwrap_or(0);
    let credential = serde_json::Value::Object(payload.credential);
    let new_count = match webauthn::verify_assertion(
        &credential,
        &challenge,
        origin,
        rp_id,
        &public_key,
        stored_sign_count,
    ) {
        Ok(new_count) => new_count,
        Err(CeremonyFailure::Deny(_)) | Err(CeremonyFailure::Corrupt) => {
            audit(
                &state,
                &format!("u:{username}"),
                "auth.login_invalid",
                "webauthn",
                &request_id,
            );
            admission.fail();
            return invalid();
        }
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    // Re-check the account under the write transaction's user-row lock: a
    // disable or session revocation committed while the assertion verified
    // must stop this in-flight login, not be missed by the pre-verify read.
    let lock_sql = format!(
        "SELECT disabled, {} AS session_revoked_at FROM users WHERE id = ?{}",
        session_revoked_expr(&state.db),
        if tx.is_postgres() { " FOR UPDATE" } else { "" }
    );
    let account_row = match tx.fetch_optional(&lock_sql, &[Val::str(&username)]).await {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let Some(account_row) = account_row else {
        tx.rollback().await;
        audit(
            &state,
            &format!("u:{username}"),
            "auth.login_invalid",
            "webauthn",
            &request_id,
        );
        admission.fail();
        return invalid();
    };
    if account_row.bool_("disabled") {
        tx.rollback().await;
        audit(
            &state,
            &format!("u:{username}"),
            "auth.login_invalid",
            "webauthn",
            &request_id,
        );
        admission.fail();
        return invalid();
    }
    let current_revoked = parse_revoked(account_row.opt_string("session_revoked_at"));
    if current_revoked != initial_revoked
        || current_revoked.is_some_and(|revoked| revoked >= issued_at_ms)
    {
        tx.rollback().await;
        audit(
            &state,
            &format!("u:{username}"),
            "auth.login_invalid",
            "session",
            &request_id,
        );
        admission.fail();
        return detail_response(StatusCode::CONFLICT, "session_revoked", &request_id);
    }
    // Consume the challenge once inside the same transaction as the counter
    // advance: even a non-incrementing passkey (`sign_count == 0`) cannot
    // replay the same challenge cookie + assertion within its 5-minute TTL.
    match consume_webauthn_challenge(&mut tx, "login", &challenge, chrono::Utc::now()).await {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            audit(
                &state,
                &format!("u:{username}"),
                "auth.login_invalid",
                "webauthn",
                &request_id,
            );
            admission.fail();
            return invalid();
        }
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    }
    // The clone-detection high-water mark commits conditionally
    // (`... WHERE sign_count < ? OR (sign_count = 0 AND ? = 0)`): two
    // concurrent ceremonies presenting the same counter both pass verification
    // and race here — the loser touches zero rows. Non-incrementing
    // authenticators stay at 0 only when the stored counter is also 0; a
    // non-zero stored counter can never be reset back to 0.
    let new_value = counter_val(i64::from(new_count));
    match tx
        .execute(
            "UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ? \
             AND (sign_count < ? OR (sign_count = 0 AND ? = 0))",
            &[
                new_value.clone(),
                Val::str(credential_id.as_deref().unwrap_or("")),
                new_value.clone(),
                new_value,
            ],
        )
        .await
    {
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
        Ok(0) => {
            // Lost the race: a concurrent ceremony consumed this counter first.
            tx.rollback().await;
            audit(
                &state,
                &format!("u:{username}"),
                "auth.login_invalid",
                "webauthn",
                &request_id,
            );
            admission.fail();
            return invalid();
        }
        Ok(_) => {}
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    let subject = format!("u:{username}");
    // Resolve the fresh principal, bypassing any entry cached before the
    // transaction's disable/revocation check.
    state.admin_principals.invalidate(&username).await;
    let admin =
        AdminConfig::from_snapshot(state.master_key.clone(), state.server_key.clone(), &config);
    match adminauth::resolve_principal_any(&subject, &state.db, &admin, &state.admin_principals)
        .await
    {
        Ok(Some(_)) => {}
        // Disabled or deleted since registration: no session, no audit.
        Ok(None) => {
            admission.fail();
            return invalid();
        }
        Err(_) => return unhandled_500(),
    }
    if let Some(cleared) = success_account(&subject) {
        admission.succeed(&cleared);
    } else {
        drop(admission);
    }
    let token = session::issue_session(state.session_keys(), &subject, None);
    let secure = state.current_config().session_cookie_secure;
    audit(&state, &subject, "auth.login", "webauthn", &request_id);
    let body = match status_body(&state, &subject).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let mut resp = json_response(body, &request_id);
    append_cookie(&mut resp, &delete_challenge_cookie(LOGIN_COOKIE));
    append_cookie(&mut resp, &set_session_cookie(&token, secure));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookies_carry_their_flags() {
        let token =
            "v2.master.1790000000.a3d366fca4a4eeaf2a1ef9fc4bc142e54eb23604e4aed28e9f0c78238accddd0";
        assert_eq!(
            set_session_cookie(token, true),
            format!(
                "einfachllm_admin={token}; HttpOnly; Max-Age=43200; \
                 Path=/admin; SameSite=strict; Secure"
            )
        );
        assert_eq!(
            set_session_cookie(token, false),
            format!(
                "einfachllm_admin={token}; HttpOnly; Max-Age=43200; \
                 Path=/admin; SameSite=strict"
            )
        );
    }

    #[test]
    fn logout_clears_the_cookie() {
        // The epoch expiry, whatever "now" is.
        let now = chrono::DateTime::from_timestamp(1_767_225_600, 0).expect("fixed instant");
        assert_eq!(
            delete_session_cookie_at(now),
            "einfachllm_admin=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; \
             Max-Age=0; Path=/admin; SameSite=lax"
        );
    }

    #[test]
    fn unauthenticated_bodies_match_the_gateway_shape() {
        // `SessionStatus(authenticated=False)`: every field present, `sso`
        // false — what both logout and an empty session answer with.
        assert_eq!(
            unauthenticated_status(),
            serde_json::json!({
                "authenticated": false,
                "kind": null,
                "user_id": null,
                "role": null,
                "teams": null,
                "team_roles": null,
                "permissions": null,
                "permission_reach": null,
                "sso": false,
            })
        );
    }

    #[test]
    fn session_reach_preserves_team_overrides_and_independent_own_grants() {
        use einfachllm_core::rbac::Scope;

        let mut principal = Principal {
            kind: PrincipalKind::User,
            user_id: Some("u".into()),
            teams: vec!["a".into(), "b".into()],
            custom_grants: Some(Default::default()),
            team_grants: [(
                "a".to_owned(),
                [(Permission::KeysWrite, Scope::Team)].into(),
            )]
            .into(),
            ..Principal::default()
        };
        assert_eq!(principal.permissions()["keys:write"], "team");
        assert_eq!(
            permission_reach(&principal),
            serde_json::json!({"keys:write": {
                "everything": false, "teams": ["a"], "own": false, "own_in": [],
            }}),
        );
        principal.custom_grants = Some([(Permission::KeysWrite, Scope::Own)].into());
        assert_eq!(
            permission_reach(&principal)["keys:write"],
            serde_json::json!({"everything": false, "teams": ["a"], "own": true, "own_in": []}),
        );
        // An `own` grant on a per-team role is reported against its team only.
        principal.custom_grants = Some(Default::default());
        principal
            .team_grants
            .insert("b".to_owned(), [(Permission::KeysWrite, Scope::Own)].into());
        assert_eq!(
            permission_reach(&principal)["keys:write"],
            serde_json::json!({"everything": false, "teams": ["a"], "own": false, "own_in": ["b"]}),
        );
    }

    #[test]
    fn session_reach_reports_global_and_denied_permissions_without_inference() {
        assert_eq!(
            permission_reach(&Principal::master())["keys:write"],
            serde_json::json!({"everything": true, "teams": [], "own": false, "own_in": []}),
        );
        assert_eq!(
            permission_reach(&Principal {
                kind: PrincipalKind::User,
                ..Principal::default()
            }),
            serde_json::json!({}),
        );
    }

    #[tokio::test]
    async fn passkey_sign_count_commit_is_a_conditional_high_water_mark() {
        // The passkey login advances its clone-detection counter with
        // `... AND (sign_count < ? OR (sign_count = 0 AND ? = 0))`: two
        // ceremonies racing on the same counter both pass verification, and
        // the loser's write touches zero rows; a non-zero stored counter can
        // never be reset back to 0.
        async fn commit(db: &einfachllm_core::auth::Db, cred: &str, new_count: Option<i32>) -> u64 {
            let mut tx = dbx::begin(db).await.unwrap();
            let new_value = Val::OptI32(new_count);
            let touched = tx
                .execute(
                    "UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ? \
                     AND (sign_count < ? OR (sign_count = 0 AND ? = 0))",
                    &[
                        new_value.clone(),
                        Val::str(cred),
                        new_value.clone(),
                        new_value,
                    ],
                )
                .await
                .unwrap();
            tx.commit().await.unwrap();
            touched
        }

        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE webauthn_credentials \
             (credential_id TEXT PRIMARY KEY, sign_count INTEGER)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO webauthn_credentials (credential_id, sign_count) VALUES (?, ?)",
            &[Val::str("cred-1"), Val::OptI32(Some(1))],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO webauthn_credentials (credential_id, sign_count) VALUES (?, ?)",
            &[Val::str("cred-zero"), Val::OptI32(Some(0))],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // A fresh counter advances the mark; replaying the same counter
        // touches zero rows — the lost race the login rejects.
        assert_eq!(commit(&db, "cred-1", Some(5)).await, 1);
        assert_eq!(commit(&db, "cred-1", Some(5)).await, 0);
        // Regressing a non-zero counter back to 0 must touch zero rows (H-5).
        assert_eq!(commit(&db, "cred-1", Some(0)).await, 0);
        // Non-incrementing authenticators (stored 0 -> incoming 0) still commit.
        assert_eq!(commit(&db, "cred-zero", Some(0)).await, 1);
        assert_eq!(commit(&db, "cred-zero", Some(1)).await, 1);
        assert_eq!(commit(&db, "cred-zero", Some(0)).await, 0);
    }

    #[tokio::test]
    async fn webauthn_challenge_consumption_is_single_use_and_prunes_expired() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        einfachllm_core::schema::migrate(&db).await.unwrap();

        let t0 = chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(consume_webauthn_challenge(&mut tx, "login", "chal-1", t0)
            .await
            .unwrap());
        // Replaying the same challenge in the same or a later tx returns false.
        assert!(!consume_webauthn_challenge(&mut tx, "login", "chal-1", t0)
            .await
            .unwrap());
        // Purpose domain separation: same raw string under "register" is distinct.
        assert!(
            consume_webauthn_challenge(&mut tx, "register", "chal-1", t0)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();

        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(!consume_webauthn_challenge(&mut tx, "login", "chal-1", t0)
            .await
            .unwrap());
        // After expiry, a new consumption prunes the old marker.
        let t_later = t0 + chrono::Duration::seconds(CHALLENGE_MAX_AGE_SECONDS + 120);
        assert!(
            consume_webauthn_challenge(&mut tx, "login", "chal-2", t_later)
                .await
                .unwrap()
        );
        let remaining = tx
            .fetch_all(
                "SELECT challenge_hash FROM webauthn_consumed_challenges",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn logout_answers_the_cleared_session() {
        // The logout body carries the cleared session through the same JSON
        // envelope the handler answers with.
        let resp = json_response(unauthenticated_status(), "req-1");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["authenticated"], false);
        assert_eq!(parsed["sso"], false);
    }

    #[test]
    fn local_human_rules_match_the_gateway() {
        // Unknown user: 404 with the repr-quoted id.
        assert_eq!(
            local_human_error(None, "ghost"),
            Some((StatusCode::NOT_FOUND, "user 'ghost' not found".to_owned()))
        );
        // Service users authenticate with API keys, never passwords.
        assert_eq!(
            local_human_error(Some(("service", None)), "svc"),
            Some((
                StatusCode::CONFLICT,
                "service users authenticate with API keys".to_owned()
            ))
        );
        // IdP-sourced humans belong to the IdP, both sources.
        for source in ["sso", "scim"] {
            assert_eq!(
                local_human_error(Some(("human", Some(source))), "idp-user"),
                Some((
                    StatusCode::CONFLICT,
                    "IdP-managed user — credentials (and offboarding) belong to the IdP".to_owned()
                ))
            );
        }
        // Local humans (and rows with no recorded source) may hold passwords.
        assert_eq!(local_human_error(Some(("human", None)), "ada"), None);
    }

    #[test]
    fn session_without_master_is_unauthenticated_not_503() {
        // The gateway's `GET /admin/session` has no master check: without a
        // configured key even a well-formed cookie verifies to nothing, and
        // the handler answers 200 unauthenticated (only `login` 503s).
        let token = session::issue_session("configured-master", MASTER_SUBJECT, None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE_NAME}={token}")).unwrap(),
        );
        assert_eq!(session_subject("", &headers), None);
        assert_eq!(session_subject("", &HeaderMap::new()), None);
        // With a key configured the same cookie resolves to its subject.
        assert_eq!(
            session_subject("configured-master", &headers).map(|(subject, _)| subject),
            Some(MASTER_SUBJECT.to_owned())
        );
    }

    #[tokio::test]
    async fn an_oversized_session_body_is_413_not_400() {
        // M-10: the session routes cap their bodies at 64 KiB, and an
        // over-limit body is the gateway's 413 — not the old 400 — whether
        // it is a `Content-Length` short-circuit or an unread stream.
        let over = vec![b'{'; SESSION_BODY_CAP + 1];
        let resp = read_body_capped(Body::from(over), SESSION_BODY_CAP, "req-cap")
            .await
            .expect_err("over-limit body must be refused");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // A body inside the cap still buffers.
        let ok = read_body_capped(Body::from(vec![b'{'; 32]), SESSION_BODY_CAP, "req-ok")
            .await
            .expect("in-cap body");
        assert_eq!(ok.len(), 32);
    }

    #[test]
    fn an_empty_reauth_body_is_the_default_not_a_parse_error() {
        // Master sessions and the first TOTP enrolment send no body: that is
        // the default (which then fails a human's credential check as a 403),
        // never a 422.
        let empty = parse_optional_reauth(&Bytes::new(), "req-empty").expect("empty body");
        assert!(empty.password.is_none() && empty.totp_code.is_none());
        let blank =
            parse_optional_reauth(&Bytes::from_static(b"  \n"), "req-blank").expect("blank");
        assert!(blank.password.is_none());
        // A malformed body is a 422 (invalid request body).
        let bad = parse_optional_reauth(&Bytes::from_static(b"{not json"), "req-bad")
            .expect_err("malformed body");
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // The shared re-authentication model parses the fields both the
        // passkey and the TOTP routes use.
        let parsed = parse_optional_reauth(
            &Bytes::from_static(br#"{"password":"pw","totp_code":"123456"}"#),
            "req-full",
        )
        .expect("full body");
        assert_eq!(parsed.password.as_deref(), Some("pw"));
        assert_eq!(parsed.totp_code.as_deref(), Some("123456"));
    }

    #[test]
    fn totp_confirm_keeps_its_code_and_accepts_the_reauth_fields() {
        // M-09 compatibility: the existing `{code}` body still parses, and
        // the added fields are optional (the re-auth view is the same model
        // the passkey route takes).
        let legacy: TotpConfirmRequest =
            serde_json::from_slice(br#"{"code":"123456"}"#).expect("legacy body");
        assert_eq!(legacy.code, "123456");
        assert!(legacy.reauth().password.is_none());
        let full: TotpConfirmRequest =
            serde_json::from_slice(br#"{"code":"123456","password":"pw","totp_code":"654321"}"#)
                .expect("full body");
        assert_eq!(full.reauth().password.as_deref(), Some("pw"));
        assert_eq!(full.reauth().totp_code.as_deref(), Some("654321"));
    }

    #[tokio::test]
    async fn hash_failure_is_a_plain_text_500() {
        // An over-long password fails the hash: a plain-text
        // `Internal Server Error` — never the JSON error envelope.
        let resp = unhandled_500();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "text/plain; charset=utf-8"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Internal Server Error");
    }

    async fn credential_test_db() -> einfachllm_core::auth::Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool);
        einfachllm_core::schema::migrate(&db).await.unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) \
             VALUES ('org', 'Org', 1, 0)",
            &[],
        )
        .await
        .unwrap();
        for user in ["u1", "u2", "u3"] {
            tx.execute(
                "INSERT INTO users (id, org_id, type, role, disabled) \
                 VALUES (?, 'org', 'human', 'member', ?)",
                &[Val::str(user), Val::Bool(false)],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        db
    }

    #[tokio::test]
    async fn self_service_password_write_rejects_a_changed_credential() {
        let db = credential_test_db().await;
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
             totp_confirmed, totp_last_counter, updated_at) \
             VALUES ('u1', 'old-hash', NULL, ?, 0, '2026-01-01T00:00:00Z')",
            &[Val::Bool(false)],
        )
        .await
        .unwrap();
        // An admin reset lands before the self-service write: the stale
        // expected hash must touch zero rows and keep the reset hash.
        tx.execute(
            "UPDATE admin_credentials SET password_hash = 'admin-reset' WHERE user_id = 'u1'",
            &[],
        )
        .await
        .unwrap();
        assert!(!store_own_password_if_unchanged(
            &mut tx,
            "u1",
            "attacker-new",
            true,
            Some("old-hash")
        )
        .await
        .unwrap());
        let row = tx
            .fetch_optional(
                "SELECT password_hash FROM admin_credentials WHERE user_id = 'u1'",
                &[],
            )
            .await
            .unwrap()
            .expect("credential row");
        assert_eq!(
            row.opt_string("password_hash").as_deref(),
            Some("admin-reset")
        );
        // Only the current hash matches, once.
        assert!(store_own_password_if_unchanged(
            &mut tx,
            "u1",
            "self-new",
            true,
            Some("admin-reset")
        )
        .await
        .unwrap());
        assert!(!store_own_password_if_unchanged(
            &mut tx,
            "u1",
            "replay",
            true,
            Some("admin-reset")
        )
        .await
        .unwrap());
        // A TOTP-only row matches only a missing hash, and an absent row
        // inserts once (a concurrent insert is not overwritten).
        tx.execute(
            "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
             totp_confirmed, totp_last_counter, updated_at) \
             VALUES ('u2', NULL, NULL, ?, 0, '2026-01-01T00:00:00Z')",
            &[Val::Bool(false)],
        )
        .await
        .unwrap();
        assert!(
            store_own_password_if_unchanged(&mut tx, "u2", "totp-first", true, None)
                .await
                .unwrap()
        );
        assert!(
            !store_own_password_if_unchanged(&mut tx, "u2", "totp-second", true, None)
                .await
                .unwrap()
        );
        assert!(
            store_own_password_if_unchanged(&mut tx, "u3", "fresh-first", false, None)
                .await
                .unwrap()
        );
        assert!(
            !store_own_password_if_unchanged(&mut tx, "u3", "fresh-second", false, None)
                .await
                .unwrap()
        );
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn in_flight_password_verification_detects_reset_or_disable() {
        let db = credential_test_db().await;
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO admin_credentials (user_id, password_hash, totp_secret, \
             totp_confirmed, totp_last_counter, updated_at) \
             VALUES ('u1', 'old-hash', NULL, ?, 0, '2026-01-01T00:00:00Z')",
            &[Val::Bool(false)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(password_still_matches(&db, "u1", Some("old-hash"))
            .await
            .unwrap());

        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE admin_credentials SET password_hash = 'new-hash' WHERE user_id = 'u1'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(!password_still_matches(&db, "u1", Some("old-hash"))
            .await
            .unwrap());
        assert!(password_still_matches(&db, "u1", Some("new-hash"))
            .await
            .unwrap());

        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute("UPDATE users SET disabled = 1 WHERE id = 'u1'", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(!password_still_matches(&db, "u1", Some("new-hash"))
            .await
            .unwrap());
    }
}
