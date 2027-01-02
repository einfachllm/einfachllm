//! User invites: a link that lets a local human user set their own password.
//!
//! `POST /admin/api/users/{user_id}/invite` (`tenancy:write`, the grant that
//! creates users and sets their passwords) mints the link and, with
//! `send_email`, mails it through the shared `settings.smtp` relay. The two
//! public endpoints redeem it: `POST /admin/invite/check` says whose invite a
//! token is, `POST /admin/invite/accept` sets the password and spends it.
//!
//! The token is a 256-bit random secret, returned once inside the link and
//! stored only as its SHA-256 (like an API key), so the database never holds
//! a usable link. It travels in the URL fragment (`…/admin/app/invite#token`),
//! which browsers never send to a server: it stays out of access logs and
//! `Referer` headers. The link's origin is the operator's
//! `access.invites.base_url`, never the request's Host header.
//!
//! One open invite per user: a new one replaces the old. An invite dies when
//! it is redeemed, expires (`access.invites.ttl_hours`), or its user is
//! deleted; a user who became disabled, IdP-managed or a service user in the
//! meantime cannot redeem it. Redeeming sets a password and nothing else — it
//! does not sign the user in, so an enrolled TOTP is still asked at login.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;

use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::DpConfig;
use einfachllm_core::dbx::{self, Tx, Val};
use einfachllm_core::errors::{detail_response, request_id};
use einfachllm_core::keys::{hash_api_key, token_urlsafe};
use einfachllm_core::mail::SmtpConfig;
use einfachllm_core::passwords::{hash_password, MAX_PASSWORD_LENGTH};
use einfachllm_core::rbac::Permission;
use einfachllm_core::textfmt::quote;

use crate::admin_api::{db_unavailable, json_response};
use crate::admin_write::{invalid_body, open, parse_stored_ts, ts_text, utc_timestamp};
use crate::proxy::AppState;
use crate::session_api::{
    check_new_password, end_sign_ins_in_tx, forget_sign_ins, local_human_error,
    password_login_disabled, store_password, unhandled_500, SESSION_BODY_CAP,
};

/// Bytes of CSPRNG behind one invite token (43 base64url characters).
const TOKEN_BYTES: usize = 32;
/// Longer than any token this module mints; a longer one is not looked up.
const MAX_TOKEN_CHARS: usize = 128;
/// The answer to every token that cannot be redeemed, whatever the reason:
/// a guesser learns nothing about which links exist.
const INVALID_INVITE: &str = "invite link is invalid or has expired";

/// The link a token is redeemed at: the SPA's invite page, token in the
/// fragment.
fn invite_url(base_url: &str, token: &str) -> String {
    format!(
        "{}/admin/app/invite#{token}",
        base_url.trim_end_matches('/')
    )
}

fn invite_subject() -> &'static str {
    "einfachllm: Einladung / invitation"
}

/// German first, then English: the same facts, never more than the user id,
/// the link and its expiry.
fn invite_body(user_id: &str, url: &str, expires_at: DateTime<Utc>) -> String {
    let until = expires_at.format("%Y-%m-%d %H:%M UTC");
    format!(
        "Hallo,\n\n\
         für Sie wurde ein Zugang zu einfachllm eingerichtet. Ihr Benutzername: {user_id}\n\n\
         Legen Sie Ihr Passwort über diesen Link fest (gültig bis {until}):\n{url}\n\n\
         ---\n\n\
         Hello,\n\n\
         an einfachllm account has been set up for you. Your username: {user_id}\n\n\
         Set your password with this link (valid until {until}):\n{url}\n\n\
         Wenn Sie diese E-Mail nicht erwartet haben, ignorieren Sie sie. / \
         If you did not expect this email, ignore it.\n"
    )
}

/// What the live config must provide for an invite: password login (an
/// invite sets a password), the public origin the link points at and, to
/// mail it, the relay. `Err` is the 409's detail.
fn preconditions(
    config: &DpConfig,
    send_email: bool,
) -> Result<(String, Option<SmtpConfig>), &'static str> {
    if !config.password_login {
        return Err(
            "invite links set a password, and password login is disabled (access.login.password)",
        );
    }
    let base_url = config
        .invite_base_url
        .clone()
        .ok_or("invite links need access.invites.base_url: the public address of this gateway")?;
    let smtp = match (send_email, &config.smtp) {
        (false, _) => None,
        (true, Some(smtp)) => Some(smtp.clone()),
        (true, None) => return Err("sending an invite needs the shared SMTP relay (runtime.smtp)"),
    };
    Ok((base_url, smtp))
}

/// The `InviteCreate` body; absent or empty means a link without an email.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteCreate {
    #[serde(default)]
    send_email: bool,
}

/// `POST /admin/api/users/{user_id}/invite`.
pub async fn create_invite(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse_optional::<InviteCreate>() else {
        return invalid_body(&ctx);
    };
    let config = state.current_config();
    let (base_url, smtp) = match preconditions(&config, body.send_email) {
        Ok(ready) => ready,
        Err(detail) => return ctx.detail(StatusCode::CONFLICT, detail),
    };
    let ttl_hours = config.invite_ttl_hours;
    drop(config);

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let row = match tx
        .fetch_optional(
            "SELECT type, source, email, disabled FROM users WHERE id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let user = row.map(|row| {
        (
            row.string_("type"),
            row.opt_string("source"),
            row.opt_string("email"),
            row.bool_("disabled"),
        )
    });
    if let Some((status, detail)) = local_human_error(
        user.as_ref()
            .map(|(user_type, source, _, _)| (user_type.as_str(), source.as_deref())),
        &user_id,
    ) {
        tx.rollback().await;
        return ctx.detail(status, &detail);
    }
    let (_, _, email, disabled) = user.expect("checked above");
    if disabled {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!("user {} is disabled", quote(&user_id)),
        );
    }
    let email = email.filter(|email| !email.trim().is_empty());
    if smtp.is_some() && email.is_none() {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("user {} has no email address", quote(&user_id)),
        );
    }
    // Check that the caller's reach covers everything this user can do before
    // minting a link that logs in as them.
    let config = state.current_config();
    if let Err(resp) = crate::tenancy_write::check_user_grant_ceiling_in_tx(
        &mut tx,
        &config,
        &ctx.principal,
        &user_id,
        "create an invite for",
        crate::tenancy_write::TargetCeiling::Credential,
        &ctx.request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }

    let token = token_urlsafe(TOKEN_BYTES);
    let token_hash = hash_api_key(&token);
    let now = Utc::now();
    let expires_at = now + Duration::hours(ttl_hours);
    let ts = tx.ts_placeholder();
    // One row per user (the primary key): an existing invite is replaced in
    // the same statement, so two concurrent mints leave one live link.
    let upsert = format!(
        "INSERT INTO user_invites (token_hash, user_id, created_by, created_at, expires_at) \
         VALUES (?, ?, ?, {ts}, {ts}) \
         ON CONFLICT (user_id) DO UPDATE SET token_hash = excluded.token_hash, \
         created_by = excluded.created_by, created_at = excluded.created_at, \
         expires_at = excluded.expires_at, claimed = excluded.claimed"
    );
    let created_at = tx.ts_value(now);
    let expires_value = tx.ts_value(expires_at);
    let written = tx
        .execute(
            &upsert,
            &[
                Val::str(&token_hash),
                Val::str(&user_id),
                Val::str(ctx.principal.actor()),
                created_at,
                expires_value,
            ],
        )
        .await
        .is_ok();
    if !written {
        tx.rollback().await;
        return ctx.db_error();
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }

    let url = invite_url(&base_url, &token);
    // Sent after the commit, so no row is locked for the relay's round trip.
    // A failed send takes the invite back: the caller asked for a mailed
    // link, and an unmailed one nobody holds would only linger.
    if let (Some(smtp), Some(email)) = (&smtp, &email) {
        let body = invite_body(&user_id, &url, expires_at);
        if let Err(err) =
            einfachllm_core::mail::send(smtp, std::slice::from_ref(email), invite_subject(), &body)
                .await
        {
            if let Ok(mut tx) = dbx::begin(&state.db).await {
                let deleted = tx
                    .execute(
                        "DELETE FROM user_invites WHERE token_hash = ?",
                        &[Val::str(&token_hash)],
                    )
                    .await
                    .is_ok();
                if deleted {
                    let _ = tx.commit().await;
                } else {
                    tx.rollback().await;
                }
            }
            ctx.audit_error(&state, "user.invite", &user_id);
            return ctx.detail(
                StatusCode::BAD_GATEWAY,
                &format!("the invite email could not be sent: {err}"),
            );
        }
    }
    ctx.audit(&state, "user.invite", &user_id, None);
    ctx.created(serde_json::json!({
        "user_id": user_id,
        "url": url,
        "expires_at": utc_timestamp(expires_at),
        "email_sent": smtp.is_some(),
    }))
}

/// A redeemable invite: its user, and when it stops being redeemable.
struct Invite {
    user_id: String,
    email: Option<String>,
    expires_at: DateTime<Utc>,
}

/// The invite `token` names, if it can still be redeemed: unexpired, and
/// its user still an enabled local human.
async fn redeemable(tx: &mut Tx, token: &str) -> Result<Option<Invite>, sqlx::Error> {
    if token.is_empty() || token.chars().count() > MAX_TOKEN_CHARS {
        return Ok(None);
    }
    let sql = format!(
        "SELECT i.user_id AS user_id, u.type AS type, u.source AS source, \
         u.email AS email, u.disabled AS disabled, {} \
         FROM user_invites i JOIN users u ON u.id = i.user_id \
         WHERE i.token_hash = ? AND i.claimed = ?",
        ts_text(tx.is_postgres(), "i.expires_at", "expires_at")
    );
    let Some(row) = tx
        .fetch_optional(&sql, &[Val::str(hash_api_key(token)), Val::Bool(false)])
        .await?
    else {
        return Ok(None);
    };
    let user_id = row.string_("user_id");
    let user_type = row.string_("type");
    let source = row.opt_string("source");
    if local_human_error(Some((&user_type, source.as_deref())), &user_id).is_some()
        || row.bool_("disabled")
    {
        return Ok(None);
    }
    let Some((expires_at, _)) = row
        .opt_string("expires_at")
        .and_then(|raw| parse_stored_ts(&raw))
    else {
        return Ok(None);
    };
    if expires_at <= Utc::now() {
        return Ok(None);
    }
    Ok(Some(Invite {
        user_id,
        email: row.opt_string("email"),
        expires_at,
    }))
}

/// Buffer an unauthenticated body under [`SESSION_BODY_CAP`] (64 KiB), the
/// same bound the public login and passkey routes use — never the 10 MiB
/// `/v1` request-body limit.
async fn read_body(
    state: &AppState,
    req: Request,
) -> Result<(axum::body::Bytes, String), Response> {
    let (parts, body) = req.into_parts();
    let request_id = request_id(&parts.headers);
    crate::admin_api::require_admin_address(state, &parts.headers, parts.uri.path(), &request_id)?;
    match axum::body::to_bytes(body, SESSION_BODY_CAP).await {
        Ok(body) => Ok((body, request_id)),
        Err(_) => Err(detail_response(
            StatusCode::BAD_REQUEST,
            "request body unreadable",
            &request_id,
        )),
    }
}

fn unparsable(request_id: &str) -> Response {
    detail_response(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid request body",
        request_id,
    )
}

fn invalid_invite(request_id: &str) -> Response {
    detail_response(StatusCode::NOT_FOUND, INVALID_INVITE, request_id)
}

#[derive(Debug, Deserialize)]
struct InviteCheck {
    token: String,
}

/// `POST /admin/invite/check` (public): whose invite the token is, so the
/// page can name the username before the password is chosen.
pub async fn check_invite(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (body, request_id) = match read_body(&state, req).await {
        Ok(read) => read,
        Err(resp) => return resp,
    };
    let Ok(check) = serde_json::from_slice::<InviteCheck>(&body) else {
        return unparsable(&request_id);
    };
    if let Some(resp) = password_login_disabled(&state, "invite", &request_id) {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    let invite = redeemable(&mut tx, &check.token).await;
    tx.rollback().await;
    match invite {
        Ok(Some(invite)) => json_response(
            serde_json::json!({
                "user_id": invite.user_id,
                "email": invite.email,
                "expires_at": utc_timestamp(invite.expires_at),
            }),
            &request_id,
        ),
        Ok(None) => invalid_invite(&request_id),
        Err(_) => db_unavailable(&request_id),
    }
}

#[derive(Debug, Deserialize)]
struct InviteAccept {
    token: String,
    new_password: String,
}

/// `POST /admin/invite/accept` (public): set the password and spend the
/// invite, exactly once.
pub async fn accept_invite(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (body, request_id) = match read_body(&state, req).await {
        Ok(read) => read,
        Err(resp) => return resp,
    };
    let Ok(accept) = serde_json::from_slice::<InviteAccept>(&body) else {
        return unparsable(&request_id);
    };
    // A link minted while password login was on is dead once it is off.
    if let Some(resp) = password_login_disabled(&state, "invite", &request_id) {
        return resp;
    }
    // Everything cheap first. An over-long password fails the hash like the
    // admin password routes (plain 500), but here before the invite is spent.
    if let Err(resp) = check_new_password(&accept.new_password, &request_id) {
        return resp;
    }
    if accept.new_password.chars().count() > MAX_PASSWORD_LENGTH {
        return unhandled_500();
    }
    // Then the claim: the invite is marked `claimed` (and committed) before
    // the memory-hard KDF runs. A token without a live invite makes the
    // server hash nothing, and a live one buys exactly one hash however many
    // requests race on it — of concurrent redeems only the one whose update
    // flips the mark goes on. The row itself stays until the password write
    // below: its reference to the user is what proves, at that write, that
    // the user is still the one the invite was minted for.
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    let invite = match redeemable(&mut tx, &accept.token).await {
        Ok(Some(invite)) => invite,
        Ok(None) => {
            tx.rollback().await;
            return invalid_invite(&request_id);
        }
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let token_hash = hash_api_key(&accept.token);
    match tx
        .execute(
            "UPDATE user_invites SET claimed = ? WHERE token_hash = ? AND claimed = ?",
            &[Val::Bool(true), Val::str(&token_hash), Val::Bool(false)],
        )
        .await
    {
        Ok(1) => {}
        Ok(_) => {
            tx.rollback().await;
            return invalid_invite(&request_id);
        }
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    }
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    // From here a failure leaves the invite claimed and no password set: the
    // admin mints a new link (which replaces it). Rare (a database outage
    // mid-request), and the price of never hashing for a link that is
    // already being redeemed.
    let new_password = accept.new_password.clone();
    let hashed = match tokio::task::spawn_blocking(move || hash_password(&new_password)).await {
        Ok(Ok(hashed)) => hashed,
        Ok(Err(_)) | Err(_) => return unhandled_500(),
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&request_id),
    };
    // Before any row lock: a sign-in being approved or refreshed takes this
    // lock first and the user's row after it.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &invite.user_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    // The user may have been disabled, deleted or handed to the IdP while
    // the KDF ran: they must still be one who may hold a local password. On
    // Postgres the row is locked, so a concurrent delete waits for this
    // write (SQLite serializes writers anyway).
    let lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
    let user = match tx
        .fetch_optional(
            &format!("SELECT type, source, disabled FROM users WHERE id = ?{lock}"),
            &[Val::str(&invite.user_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    let eligible = user.as_ref().is_some_and(|row| {
        let user_type = row.string_("type");
        let source = row.opt_string("source");
        local_human_error(Some((&user_type, source.as_deref())), &invite.user_id).is_none()
            && !row.bool_("disabled")
    });
    if !eligible {
        tx.rollback().await;
        return invalid_invite(&request_id);
    }
    // The claimed row must still exist: deleting the user cascades it away,
    // so a user deleted and re-created under the same id during the KDF
    // finds nothing here and gets no password.
    match tx
        .execute(
            "DELETE FROM user_invites WHERE token_hash = ? AND claimed = ?",
            &[Val::str(&token_hash), Val::Bool(true)],
        )
        .await
    {
        Ok(1) => {}
        Ok(_) => {
            tx.rollback().await;
            return invalid_invite(&request_id);
        }
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    }
    let has_row = match tx
        .exists(
            "SELECT user_id FROM admin_credentials WHERE user_id = ?",
            &[Val::str(&invite.user_id)],
        )
        .await
    {
        Ok(has_row) => has_row,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if store_password(&mut tx, &invite.user_id, &hashed, has_row)
        .await
        .is_err()
    {
        tx.rollback().await;
        return db_unavailable(&request_id);
    }
    let revoked = match end_sign_ins_in_tx(&mut tx, &invite.user_id).await {
        Ok(hashes) => hashes,
        Err(_) => {
            tx.rollback().await;
            return db_unavailable(&request_id);
        }
    };
    if tx.commit().await.is_err() {
        return db_unavailable(&request_id);
    }
    forget_sign_ins(&state, &invite.user_id, &revoked).await;
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    // The invitee proved they hold the link; that is the actor.
    state.audit.record(AuditEvent::new(
        format!("user:{}", invite.user_id),
        "auth.invite_accepted".to_owned(),
        invite.user_id.clone(),
        request_id.clone(),
    ));
    json_response(
        serde_json::json!({"status": "ok", "user_id": invite.user_id}),
        &request_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::config::loader::load_from_parts;
    use einfachllm_core::config::yaml::parse;

    fn snapshot(settings: &str) -> DpConfig {
        let config = load_from_parts(
            &parse("providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n").unwrap(),
            &parse("models:\n  - name: m\n    provider: p\n    upstream_model: u\n").unwrap(),
            None,
            &parse(settings).unwrap(),
            &parse("{}").unwrap(),
            &parse("{}").unwrap(),
        )
        .expect("config");
        DpConfig::from_config(&config, "sqlite://").expect("snapshot")
    }

    #[test]
    fn an_invite_needs_its_origin_and_a_mailed_one_its_relay() {
        let bare = snapshot("{}");
        assert!(preconditions(&bare, false)
            .unwrap_err()
            .contains("access.invites.base_url"));
        let linked = snapshot("invite_base_url: https://llm.example\n");
        assert_eq!(
            preconditions(&linked, false).unwrap(),
            ("https://llm.example".to_owned(), None)
        );
        assert!(preconditions(&linked, true)
            .unwrap_err()
            .contains("runtime.smtp"));
        let mailed = snapshot(
            "invite_base_url: https://llm.example\n\
             smtp: {host: relay.example, from_addr: gw@example.com}\n",
        );
        let (_, smtp) = preconditions(&mailed, true).unwrap();
        let smtp = smtp.expect("relay");
        assert_eq!((smtp.host.as_str(), smtp.port), ("relay.example", 587));
        assert_eq!(mailed.invite_ttl_hours, 24);
        // An invite sets a password: none while password login is off.
        let sso_only = snapshot(
            "invite_base_url: https://llm.example\n\
             password_login: false\n\
             sso: {issuer: https://idp.example, client_id: gw, group_mappings: [{group: g, team: t}]}\n",
        );
        assert!(preconditions(&sso_only, false)
            .unwrap_err()
            .contains("access.login.password"));
    }

    #[test]
    fn the_link_carries_the_token_in_the_fragment() {
        assert_eq!(
            invite_url("https://llm.example/", "tok"),
            "https://llm.example/admin/app/invite#tok"
        );
        assert_eq!(
            invite_url("https://llm.example/gw", "tok"),
            "https://llm.example/gw/admin/app/invite#tok"
        );
    }

    #[test]
    fn the_email_names_the_user_link_and_expiry() {
        let at = DateTime::parse_from_rfc3339("2026-10-21T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let body = invite_body("alice", "https://llm.example/admin/app/invite#t", at);
        assert!(body.contains("Benutzername: alice"), "{body}");
        assert!(body.contains("username: alice"), "{body}");
        assert_eq!(
            body.matches("https://llm.example/admin/app/invite#t")
                .count(),
            2
        );
        assert!(body.contains("2026-10-21 09:30 UTC"), "{body}");
    }
}
