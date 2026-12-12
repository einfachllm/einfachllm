//! First-class OAuth 2.1 (PKCE + RFC 7591 DCR) and Device Authorization
//! (RFC 8628) store.
//!
//! Issued access tokens (`eoa_…`) and refresh tokens (`eor_…`) live in
//! `oauth_tokens` bound to `(user_id, team_id)` — keeping `api_keys` clean
//! while resolving to the exact same [`crate::auth::Principal`] and honoring
//! every org/team/member budget, rate limit, tool policy, guardrail and region
//! ceiling. Only SHA-256 hashes are persisted; raw secrets are returned once
//! at issuance.

use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::auth::{Db, RowLike};
use crate::dbx::{self, Val};
use crate::keys::{hash_api_key, token_urlsafe};
use crate::oidc::pkce_challenge;

pub const ACCESS_TOKEN_PREFIX: &str = "eoa_";
pub const REFRESH_TOKEN_PREFIX: &str = "eor_";
pub const TOKEN_ID_PREFIX: &str = "oat_";
pub const CLIENT_ID_PREFIX: &str = "oac_";
pub const DEVICE_POLL_INTERVAL_SECS: i64 = 5;
const AUTH_CODE_TTL_SECS: i64 = 300;

/// Unambiguous uppercase characters for RFC 8628 `user_code` (`XXXX-XXXX`).
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct DeviceCodeRow {
    pub user_code: String,
    pub client_id: String,
    pub scope: String,
    pub status: String,
    pub user_id: Option<String>,
    pub team_id: Option<String>,
    pub interval_secs: i64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct IssuedToken {
    pub id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub access_token_hash: String,
    pub expires_in: i64,
    pub scope: String,
    pub user_id: String,
    pub team_id: String,
    pub previous_access_token_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OAuthTokenSummary {
    pub id: String,
    pub client_id: String,
    pub user_id: String,
    pub team_id: String,
    pub org_id: Option<String>,
    pub scope: String,
    pub resource: Option<String>,
    pub expires_at: String,
    pub refresh_expires_at: String,
    pub revoked: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug)]
pub enum DevicePollOutcome {
    Pending,
    SlowDown,
    AccessDenied,
    Expired,
    InvalidGrant,
    Issued(IssuedToken),
}

#[derive(Debug)]
pub enum TokenExchangeError {
    InvalidGrant(&'static str),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for TokenExchangeError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

pub fn generate_user_code() -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            out.push('-');
        }
        let idx = rng.random_range(0..USER_CODE_ALPHABET.len());
        out.push(USER_CODE_ALPHABET[idx] as char);
    }
    out
}

/// Normalize user input for `user_code` (trim, uppercase, insert hyphen if 8
/// chars without one).
pub fn normalize_user_code(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() == 8 {
        format!("{}-{}", &cleaned[..4], &cleaned[4..])
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

/// Validate a redirect URI for RFC 7591 / OAuth 2.1:
/// - must parse as a URL with no fragment;
/// - `https://` with non-empty host;
/// - `http://` ONLY for loopback (`localhost`, `127.0.0.1`, `[::1]`) per RFC 8252 §7.3;
/// - private-use app schemes (e.g., `cursor://`, `vscode://`, `claude://`),
///   explicitly excluding dangerous schemes (`javascript`, `data`, `file`, `blob`, `vbscript`).
pub fn validate_redirect_uri(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw).map_err(|_| "redirect_uri is not a valid URL".to_owned())?;
    if parsed.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment".to_owned());
    }
    let scheme = parsed.scheme();
    match scheme {
        "https" => {
            if parsed.host_str().is_none_or(|h| h.is_empty()) {
                return Err("https redirect_uri must include a host".to_owned());
            }
            Ok(())
        }
        "http" => {
            let host = parsed.host_str().unwrap_or_default();
            if matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") {
                Ok(())
            } else {
                Err("http redirect_uri is allowed only for loopback hosts".to_owned())
            }
        }
        "javascript" | "data" | "file" | "blob" | "vbscript" => {
            Err(format!("redirect_uri scheme '{scheme}' is not permitted"))
        }
        other => {
            if other
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            {
                Ok(())
            } else {
                Err("redirect_uri has an invalid scheme".to_owned())
            }
        }
    }
}

/// RFC 7636 §4.1 + §4.6 S256 PKCE verifier check (constant-time comparison).
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let computed = pkce_challenge(verifier);
    computed.as_bytes().ct_eq(challenge.as_bytes()).into()
}

/// Validate a client_id for public device authorization requests.
pub fn is_valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= 128
        && client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_ts(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f")
                .map(|ndt| ndt.and_utc())
                .ok()
        })
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S")
                .map(|ndt| ndt.and_utc())
                .ok()
        })
}

fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

async fn opt_row(
    db: &Db,
    sql: &str,
    params: &[Val],
) -> Result<Option<Box<dyn RowLike>>, sqlx::Error> {
    Ok(dbx::all_rows_with(db, sql, params)
        .await?
        .into_iter()
        .next())
}

pub async fn register_client(
    db: &Db,
    client_name: &str,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
) -> Result<OAuthClient, sqlx::Error> {
    let client_id = format!("{CLIENT_ID_PREFIX}{}", token_urlsafe(16));
    let now = fmt_ts(Utc::now());
    let uris_json = serde_json::to_string(&redirect_uris).unwrap_or_else(|_| "[]".into());
    let grants_json = serde_json::to_string(&grant_types).unwrap_or_else(|_| "[]".into());
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO oauth_clients \
         (client_id, client_name, redirect_uris, grant_types, token_endpoint_auth_method, created_at) \
         VALUES (?, ?, ?, ?, 'none', {ts})"
    );
    tx.execute(
        &sql,
        &[
            Val::str(&client_id),
            Val::str(client_name),
            Val::str(&uris_json),
            Val::str(&grants_json),
            Val::str(&now),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(OAuthClient {
        client_id,
        client_name: client_name.to_owned(),
        redirect_uris,
        grant_types,
        token_endpoint_auth_method: "none".to_owned(),
        created_at: now,
    })
}

pub async fn get_client(db: &Db, client_id: &str) -> Result<Option<OAuthClient>, sqlx::Error> {
    let row = opt_row(
        db,
        "SELECT client_id, client_name, redirect_uris, grant_types, \
         token_endpoint_auth_method, CAST(created_at AS TEXT) AS created_at \
         FROM oauth_clients WHERE client_id = ?",
        &[Val::str(client_id)],
    )
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let redirect_uris: Vec<String> =
        serde_json::from_str(&r.string_("redirect_uris")).unwrap_or_default();
    let grant_types: Vec<String> =
        serde_json::from_str(&r.string_("grant_types")).unwrap_or_default();
    Ok(Some(OAuthClient {
        client_id: r.string_("client_id"),
        client_name: r.string_("client_name"),
        redirect_uris,
        grant_types,
        token_endpoint_auth_method: r.string_("token_endpoint_auth_method"),
        created_at: r.string_("created_at"),
    }))
}

pub async fn create_device_code(
    db: &Db,
    client_id: &str,
    scope: &str,
    ttl_secs: i64,
) -> Result<(String, DeviceCodeRow), sqlx::Error> {
    let raw_device_code = token_urlsafe(32);
    let device_code_hash = hash_api_key(&raw_device_code);
    let user_code = generate_user_code();
    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl_secs);
    let now_s = fmt_ts(now);
    let exp_s = fmt_ts(expires_at);
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO oauth_device_codes \
         (device_code_hash, user_code, client_id, scope, status, interval_secs, expires_at, created_at) \
         VALUES (?, ?, ?, ?, 'pending', ?, {ts}, {ts})"
    );
    tx.execute(
        &sql,
        &[
            Val::str(&device_code_hash),
            Val::str(&user_code),
            Val::str(client_id),
            Val::str(scope),
            Val::OptI32(Some(DEVICE_POLL_INTERVAL_SECS as i32)),
            Val::str(&exp_s),
            Val::str(&now_s),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok((
        raw_device_code,
        DeviceCodeRow {
            user_code,
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
            status: "pending".to_owned(),
            user_id: None,
            team_id: None,
            interval_secs: DEVICE_POLL_INTERVAL_SECS,
            expires_at,
        },
    ))
}

pub async fn get_device_code_by_user_code(
    db: &Db,
    raw_user_code: &str,
) -> Result<Option<DeviceCodeRow>, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    let row = opt_row(
        db,
        "SELECT user_code, client_id, scope, status, user_id, team_id, interval_secs, \
         CAST(expires_at AS TEXT) AS expires_at \
         FROM oauth_device_codes WHERE user_code = ?",
        &[Val::str(&code)],
    )
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let Some(expires_at) = parse_ts(&r.string_("expires_at")) else {
        return Ok(None);
    };
    Ok(Some(DeviceCodeRow {
        user_code: r.string_("user_code"),
        client_id: r.string_("client_id"),
        scope: r.string_("scope"),
        status: r.string_("status"),
        user_id: r.opt_string("user_id"),
        team_id: r.opt_string("team_id"),
        interval_secs: r
            .opt_i64("interval_secs")
            .unwrap_or(DEVICE_POLL_INTERVAL_SECS),
        expires_at,
    }))
}

pub async fn approve_device_code(
    db: &Db,
    raw_user_code: &str,
    user_id: &str,
    team_id: &str,
) -> Result<bool, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    let now_s = fmt_ts(Utc::now());
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "UPDATE oauth_device_codes \
         SET status = 'approved', user_id = ?, team_id = ? \
         WHERE user_code = ? AND status = 'pending' AND expires_at > {ts}"
    );
    let affected = tx
        .execute(
            &sql,
            &[
                Val::str(user_id),
                Val::str(team_id),
                Val::str(&code),
                Val::str(&now_s),
            ],
        )
        .await?;
    tx.commit().await?;
    Ok(affected == 1)
}

pub async fn deny_device_code(db: &Db, raw_user_code: &str) -> Result<bool, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    let mut tx = dbx::begin(db).await?;
    let affected = tx
        .execute(
            "UPDATE oauth_device_codes SET status = 'denied' \
             WHERE user_code = ? AND status = 'pending'",
            &[Val::str(&code)],
        )
        .await?;
    tx.commit().await?;
    Ok(affected == 1)
}

pub async fn poll_device_code(
    db: &Db,
    raw_device_code: &str,
    client_id: Option<&str>,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> Result<DevicePollOutcome, sqlx::Error> {
    let hash = hash_api_key(raw_device_code);
    let row = opt_row(
        db,
        "SELECT client_id, scope, status, user_id, team_id, interval_secs, \
         CAST(last_polled_at AS TEXT) AS last_polled_at, \
         CAST(expires_at AS TEXT) AS expires_at \
         FROM oauth_device_codes WHERE device_code_hash = ?",
        &[Val::str(&hash)],
    )
    .await?;
    let Some(r) = row else {
        return Ok(DevicePollOutcome::InvalidGrant);
    };
    let stored_client = r.string_("client_id");
    if let Some(cid) = client_id {
        if !cid.is_empty() && cid != stored_client {
            return Ok(DevicePollOutcome::InvalidGrant);
        }
    }
    let now = Utc::now();
    let expires_at = parse_ts(&r.string_("expires_at")).unwrap_or(now - Duration::seconds(1));
    if expires_at <= now {
        return Ok(DevicePollOutcome::Expired);
    }
    let status = r.string_("status");
    match status.as_str() {
        "pending" => {
            let interval = r
                .opt_i64("interval_secs")
                .unwrap_or(DEVICE_POLL_INTERVAL_SECS);
            let last_polled = r.opt_string("last_polled_at").and_then(|s| parse_ts(&s));
            let now_s = fmt_ts(now);
            let mut tx = dbx::begin(db).await?;
            let ts = tx.ts_placeholder();
            if let Some(lp) = last_polled {
                if (now - lp).num_seconds() < interval {
                    let sql = format!(
                        "UPDATE oauth_device_codes \
                         SET last_polled_at = {ts}, interval_secs = interval_secs + 5 \
                         WHERE device_code_hash = ?"
                    );
                    let _ = tx.execute(&sql, &[Val::str(&now_s), Val::str(&hash)]).await;
                    let _ = tx.commit().await;
                    return Ok(DevicePollOutcome::SlowDown);
                }
            }
            let sql = format!(
                "UPDATE oauth_device_codes SET last_polled_at = {ts} WHERE device_code_hash = ?"
            );
            let _ = tx.execute(&sql, &[Val::str(&now_s), Val::str(&hash)]).await;
            let _ = tx.commit().await;
            Ok(DevicePollOutcome::Pending)
        }
        "denied" => Ok(DevicePollOutcome::AccessDenied),
        "consumed" => Ok(DevicePollOutcome::InvalidGrant),
        "approved" => {
            let (Some(user_id), Some(team_id)) = (r.opt_string("user_id"), r.opt_string("team_id"))
            else {
                return Ok(DevicePollOutcome::InvalidGrant);
            };
            let scope = r.string_("scope");
            let mut tx = dbx::begin(db).await?;
            let claimed = tx
                .execute(
                    "UPDATE oauth_device_codes SET status = 'consumed' \
                     WHERE device_code_hash = ? AND status = 'approved'",
                    &[Val::str(&hash)],
                )
                .await?;
            if claimed != 1 {
                tx.rollback().await;
                return Ok(DevicePollOutcome::InvalidGrant);
            }
            tx.commit().await?;
            let issued = issue_token(
                db,
                &stored_client,
                &user_id,
                &team_id,
                &scope,
                None,
                access_ttl_secs,
                refresh_ttl_secs,
            )
            .await?;
            Ok(DevicePollOutcome::Issued(issued))
        }
        _ => Ok(DevicePollOutcome::InvalidGrant),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn create_auth_code(
    db: &Db,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    scope: &str,
    resource: Option<&str>,
    user_id: &str,
    team_id: &str,
) -> Result<String, sqlx::Error> {
    let raw_code = token_urlsafe(32);
    let code_hash = hash_api_key(&raw_code);
    let now = Utc::now();
    let expires_at = now + Duration::seconds(AUTH_CODE_TTL_SECS);
    let now_s = fmt_ts(now);
    let exp_s = fmt_ts(expires_at);
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO oauth_auth_codes \
         (code_hash, client_id, redirect_uri, code_challenge, code_challenge_method, \
          scope, resource, user_id, team_id, expires_at, consumed, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, {ts}, ?, {ts})"
    );
    tx.execute(
        &sql,
        &[
            Val::str(&code_hash),
            Val::str(client_id),
            Val::str(redirect_uri),
            Val::str(code_challenge),
            Val::str(code_challenge_method),
            Val::str(scope),
            Val::OptStr(resource.map(str::to_owned)),
            Val::str(user_id),
            Val::str(team_id),
            Val::str(&exp_s),
            Val::Bool(false),
            Val::str(&now_s),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(raw_code)
}

#[allow(clippy::too_many_arguments)]
pub async fn exchange_auth_code(
    db: &Db,
    raw_code: &str,
    client_id: &str,
    redirect_uri: &str,
    code_verifier: &str,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> Result<IssuedToken, TokenExchangeError> {
    let code_hash = hash_api_key(raw_code);
    let row = opt_row(
        db,
        "SELECT client_id, redirect_uri, code_challenge, code_challenge_method, \
         scope, resource, user_id, team_id, consumed, CAST(expires_at AS TEXT) AS expires_at \
         FROM oauth_auth_codes WHERE code_hash = ?",
        &[Val::str(&code_hash)],
    )
    .await?;
    let Some(r) = row else {
        return Err(TokenExchangeError::InvalidGrant(
            "unknown authorization code",
        ));
    };
    if r.bool_("consumed") {
        return Err(TokenExchangeError::InvalidGrant(
            "authorization code already used",
        ));
    }
    let expires_at =
        parse_ts(&r.string_("expires_at")).unwrap_or(Utc::now() - Duration::seconds(1));
    if expires_at <= Utc::now() {
        return Err(TokenExchangeError::InvalidGrant(
            "authorization code expired",
        ));
    }
    if r.string_("client_id") != client_id || r.string_("redirect_uri") != redirect_uri {
        return Err(TokenExchangeError::InvalidGrant(
            "client_id or redirect_uri mismatch",
        ));
    }
    if r.string_("code_challenge_method") != "S256"
        || !verify_pkce_s256(code_verifier, &r.string_("code_challenge"))
    {
        return Err(TokenExchangeError::InvalidGrant("PKCE verification failed"));
    }
    let mut tx = dbx::begin(db).await?;
    let claimed = tx
        .execute(
            "UPDATE oauth_auth_codes SET consumed = ? WHERE code_hash = ? AND consumed = ?",
            &[Val::Bool(true), Val::str(&code_hash), Val::Bool(false)],
        )
        .await?;
    if claimed != 1 {
        tx.rollback().await;
        return Err(TokenExchangeError::InvalidGrant(
            "authorization code already used",
        ));
    }
    tx.commit().await?;
    let user_id = r.string_("user_id");
    let team_id = r.string_("team_id");
    let scope = r.string_("scope");
    let resource = r.opt_string("resource");
    let issued = issue_token(
        db,
        client_id,
        &user_id,
        &team_id,
        &scope,
        resource.as_deref(),
        access_ttl_secs,
        refresh_ttl_secs,
    )
    .await?;
    Ok(issued)
}

#[allow(clippy::too_many_arguments)]
pub async fn issue_token(
    db: &Db,
    client_id: &str,
    user_id: &str,
    team_id: &str,
    scope: &str,
    resource: Option<&str>,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> Result<IssuedToken, sqlx::Error> {
    let id = format!("{TOKEN_ID_PREFIX}{}", token_urlsafe(12));
    let access_token = format!("{ACCESS_TOKEN_PREFIX}{}", token_urlsafe(32));
    let refresh_token = format!("{REFRESH_TOKEN_PREFIX}{}", token_urlsafe(32));
    let access_hash = hash_api_key(&access_token);
    let refresh_hash = hash_api_key(&refresh_token);
    let now = Utc::now();
    let expires_at = now + Duration::seconds(access_ttl_secs);
    let refresh_expires_at = now + Duration::seconds(refresh_ttl_secs);
    let now_s = fmt_ts(now);
    let exp_s = fmt_ts(expires_at);
    let rexp_s = fmt_ts(refresh_expires_at);
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO oauth_tokens \
         (id, access_token_hash, refresh_token_hash, client_id, user_id, team_id, \
          scope, resource, expires_at, refresh_expires_at, revoked, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, {ts}, {ts}, ?, {ts})"
    );
    tx.execute(
        &sql,
        &[
            Val::str(&id),
            Val::str(&access_hash),
            Val::str(&refresh_hash),
            Val::str(client_id),
            Val::str(user_id),
            Val::str(team_id),
            Val::str(scope),
            Val::OptStr(resource.map(str::to_owned)),
            Val::str(&exp_s),
            Val::str(&rexp_s),
            Val::Bool(false),
            Val::str(&now_s),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(IssuedToken {
        id,
        access_token,
        refresh_token,
        access_token_hash: access_hash,
        expires_in: access_ttl_secs,
        scope: scope.to_owned(),
        user_id: user_id.to_owned(),
        team_id: team_id.to_owned(),
        previous_access_token_hash: None,
    })
}

/// Rotate a refresh token: revokes the old row atomically and mints a fresh
/// access + refresh token pair bound to the same `(user_id, team_id, client_id)`.
/// Refuses disabled users or users who lost membership in `team_id`.
pub async fn rotate_refresh_token(
    db: &Db,
    raw_refresh: &str,
    client_id: Option<&str>,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> Result<IssuedToken, TokenExchangeError> {
    let refresh_hash = hash_api_key(raw_refresh);
    let row = opt_row(
        db,
        "SELECT t.id, t.access_token_hash, t.client_id, t.user_id, t.team_id, \
         t.scope, t.resource, t.revoked, CAST(t.refresh_expires_at AS TEXT) AS refresh_expires_at, \
         u.disabled AS user_disabled, \
         (tm.user_id IS NOT NULL) AS still_member \
         FROM oauth_tokens t \
         JOIN users u ON u.id = t.user_id \
         LEFT JOIN team_membership tm ON tm.user_id = t.user_id AND tm.team_id = t.team_id \
         WHERE t.refresh_token_hash = ?",
        &[Val::str(&refresh_hash)],
    )
    .await?;
    let Some(r) = row else {
        return Err(TokenExchangeError::InvalidGrant("invalid refresh token"));
    };
    if r.bool_("revoked") {
        return Err(TokenExchangeError::InvalidGrant("refresh token revoked"));
    }
    if r.bool_("user_disabled") || !r.bool_("still_member") {
        return Err(TokenExchangeError::InvalidGrant(
            "user or team membership inactive",
        ));
    }
    let stored_client = r.string_("client_id");
    if let Some(cid) = client_id {
        if !cid.is_empty() && cid != stored_client {
            return Err(TokenExchangeError::InvalidGrant("client_id mismatch"));
        }
    }
    let rexp =
        parse_ts(&r.string_("refresh_expires_at")).unwrap_or(Utc::now() - Duration::seconds(1));
    if rexp <= Utc::now() {
        return Err(TokenExchangeError::InvalidGrant("refresh token expired"));
    }
    let old_id = r.string_("id");
    let old_access_hash = r.string_("access_token_hash");
    let user_id = r.string_("user_id");
    let team_id = r.string_("team_id");
    let scope = r.string_("scope");
    let resource = r.opt_string("resource");

    let mut tx = dbx::begin(db).await?;
    let revoked = tx
        .execute(
            "UPDATE oauth_tokens SET revoked = ? WHERE id = ? AND revoked = ?",
            &[Val::Bool(true), Val::str(&old_id), Val::Bool(false)],
        )
        .await?;
    if revoked != 1 {
        tx.rollback().await;
        return Err(TokenExchangeError::InvalidGrant(
            "refresh token already rotated",
        ));
    }
    tx.commit().await?;
    let mut issued = issue_token(
        db,
        &stored_client,
        &user_id,
        &team_id,
        &scope,
        resource.as_deref(),
        access_ttl_secs,
        refresh_ttl_secs,
    )
    .await?;
    issued.previous_access_token_hash = Some(old_access_hash);
    Ok(issued)
}

/// Revoke by raw access or refresh token (RFC 7009). Returns the revoked
/// row's `access_token_hash` so callers can invalidate `KeyCache`.
pub async fn revoke_by_secret(db: &Db, raw_token: &str) -> Result<Option<String>, sqlx::Error> {
    let hash = hash_api_key(raw_token);
    let row = opt_row(
        db,
        "SELECT id, access_token_hash FROM oauth_tokens \
         WHERE (access_token_hash = ? OR refresh_token_hash = ?) AND revoked = ?",
        &[Val::str(&hash), Val::str(&hash), Val::Bool(false)],
    )
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let id = r.string_("id");
    let access_hash = r.string_("access_token_hash");
    let mut tx = dbx::begin(db).await?;
    tx.execute(
        "UPDATE oauth_tokens SET revoked = ? WHERE id = ?",
        &[Val::Bool(true), Val::str(&id)],
    )
    .await?;
    tx.commit().await?;
    Ok(Some(access_hash))
}

pub async fn get_token_by_id(
    db: &Db,
    token_id: &str,
) -> Result<Option<OAuthTokenSummary>, sqlx::Error> {
    let row = opt_row(
        db,
        "SELECT o.id, o.client_id, o.user_id, o.team_id, t.org_id, o.scope, o.resource, \
         CAST(o.expires_at AS TEXT) AS expires_at, \
         CAST(o.refresh_expires_at AS TEXT) AS refresh_expires_at, \
         o.revoked, CAST(o.created_at AS TEXT) AS created_at, \
         CAST(o.last_used_at AS TEXT) AS last_used_at \
         FROM oauth_tokens o \
         LEFT JOIN teams t ON t.id = o.team_id \
         WHERE o.id = ?",
        &[Val::str(token_id)],
    )
    .await?;
    Ok(row.map(|r| row_to_summary(r.as_ref())))
}

pub async fn revoke_by_id(db: &Db, token_id: &str) -> Result<Option<String>, sqlx::Error> {
    let row = opt_row(
        db,
        "SELECT access_token_hash FROM oauth_tokens WHERE id = ?",
        &[Val::str(token_id)],
    )
    .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let access_hash = r.string_("access_token_hash");
    let mut tx = dbx::begin(db).await?;
    tx.execute(
        "UPDATE oauth_tokens SET revoked = ? WHERE id = ?",
        &[Val::Bool(true), Val::str(token_id)],
    )
    .await?;
    tx.commit().await?;
    Ok(Some(access_hash))
}

pub async fn list_tokens(
    db: &Db,
    org_id: Option<&str>,
    team_ids: Option<&[String]>,
    user_id: Option<&str>,
    include_revoked: bool,
) -> Result<Vec<OAuthTokenSummary>, sqlx::Error> {
    let mut sql = String::from(
        "SELECT o.id, o.client_id, o.user_id, o.team_id, t.org_id, o.scope, o.resource, \
         CAST(o.expires_at AS TEXT) AS expires_at, \
         CAST(o.refresh_expires_at AS TEXT) AS refresh_expires_at, \
         o.revoked, CAST(o.created_at AS TEXT) AS created_at, \
         CAST(o.last_used_at AS TEXT) AS last_used_at \
         FROM oauth_tokens o \
         LEFT JOIN teams t ON t.id = o.team_id WHERE 1=1",
    );
    let mut params: Vec<Val> = Vec::new();
    if !include_revoked {
        sql.push_str(" AND o.revoked = ?");
        params.push(Val::Bool(false));
    }
    if let Some(org) = org_id {
        sql.push_str(" AND t.org_id = ?");
        params.push(Val::str(org));
    }
    if let Some(uid) = user_id {
        sql.push_str(" AND o.user_id = ?");
        params.push(Val::str(uid));
    }
    if let Some(teams) = team_ids {
        if teams.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = vec!["?"; teams.len()].join(", ");
        sql.push_str(&format!(" AND o.team_id IN ({placeholders})"));
        for tid in teams {
            params.push(Val::str(tid));
        }
    }
    sql.push_str(" ORDER BY o.created_at DESC LIMIT 200");
    let rows = dbx::all_rows_with(db, &sql, &params).await?;
    Ok(rows.iter().map(|r| row_to_summary(r.as_ref())).collect())
}

/// Teams an active human user belongs to (for consent team selection).
pub async fn user_teams(db: &Db, user_id: &str) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows = dbx::all_rows_with(
        db,
        "SELECT t.id, t.name FROM team_membership tm \
         JOIN teams t ON t.id = tm.team_id \
         WHERE tm.user_id = ? ORDER BY t.id",
        &[Val::str(user_id)],
    )
    .await?;
    Ok(rows
        .iter()
        .map(|r| (r.string_("id"), r.string_("name")))
        .collect())
}

fn row_to_summary(r: &dyn RowLike) -> OAuthTokenSummary {
    OAuthTokenSummary {
        id: r.string_("id"),
        client_id: r.string_("client_id"),
        user_id: r.string_("user_id"),
        team_id: r.string_("team_id"),
        org_id: r.opt_string("org_id"),
        scope: r.string_("scope"),
        resource: r.opt_string("resource"),
        expires_at: r.string_("expires_at"),
        refresh_expires_at: r.string_("refresh_expires_at"),
        revoked: r.bool_("revoked"),
        created_at: r.string_("created_at"),
        last_used_at: r.opt_string("last_used_at"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema;

    async fn test_db() -> Db {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        let db = Db::Sqlite(pool);
        schema::migrate(&db).await.expect("migrate");
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('org-a', 'Org A', 0, 0.0)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO teams (id, name, org_id, spend) VALUES ('team-a', 'Team A', 'org-a', 0.0)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO users (id, org_id, type, role, email, disabled) \
             VALUES ('alice', 'org-a', 'human', 'member', 'alice@example.com', 0)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO team_membership (user_id, team_id, role) VALUES ('alice', 'team-a', 'member')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        db
    }

    #[test]
    fn pkce_s256_roundtrip_and_rejections() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_challenge(verifier);
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256(
            "wrong-verifier-that-is-still-43-characters-long!",
            &challenge
        ));
        assert!(!verify_pkce_s256("too-short", &challenge));
    }

    #[test]
    fn redirect_uri_validation() {
        assert!(validate_redirect_uri("http://127.0.0.1:8765/callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:3000/cb").is_ok());
        assert!(validate_redirect_uri("https://app.example.com/oauth/cb").is_ok());
        assert!(validate_redirect_uri("cursor://anysphere.cursor-mcp/oauth/callback").is_ok());
        assert!(validate_redirect_uri("http://evil.example.com/cb").is_err());
        assert!(validate_redirect_uri("https://app.example.com/cb#frag").is_err());
        assert!(validate_redirect_uri("javascript:alert(1)").is_err());
    }

    #[tokio::test]
    async fn device_flow_lifecycle_and_single_use() {
        let db = test_db().await;
        let (device_code, row) = create_device_code(&db, "claude-code", "llm mcp", 600)
            .await
            .unwrap();
        assert_eq!(row.user_code.len(), 9);
        assert!(matches!(
            poll_device_code(&db, &device_code, Some("claude-code"), 3600, 86400)
                .await
                .unwrap(),
            DevicePollOutcome::Pending
        ));
        assert!(approve_device_code(&db, &row.user_code, "alice", "team-a")
            .await
            .unwrap());
        let issued = match poll_device_code(&db, &device_code, Some("claude-code"), 3600, 86400)
            .await
            .unwrap()
        {
            DevicePollOutcome::Issued(t) => t,
            other => panic!("expected Issued, got {other:?}"),
        };
        assert!(issued.access_token.starts_with(ACCESS_TOKEN_PREFIX));
        assert!(issued.refresh_token.starts_with(REFRESH_TOKEN_PREFIX));
        assert!(matches!(
            poll_device_code(&db, &device_code, Some("claude-code"), 3600, 86400)
                .await
                .unwrap(),
            DevicePollOutcome::InvalidGrant
        ));
        let rotated =
            rotate_refresh_token(&db, &issued.refresh_token, Some("claude-code"), 3600, 86400)
                .await
                .unwrap();
        assert_ne!(rotated.access_token, issued.access_token);
        assert_eq!(
            rotated.previous_access_token_hash.as_deref(),
            Some(issued.access_token_hash.as_str())
        );
        assert!(
            rotate_refresh_token(&db, &issued.refresh_token, Some("claude-code"), 3600, 86400)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn auth_code_pkce_and_revocation() {
        let db = test_db().await;
        let client = register_client(
            &db,
            "Cursor",
            vec!["http://127.0.0.1:9999/cb".into()],
            vec!["authorization_code".into(), "refresh_token".into()],
        )
        .await
        .unwrap();
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let challenge = pkce_challenge(verifier);
        let code = create_auth_code(
            &db,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            &challenge,
            "S256",
            "mcp",
            Some("https://gw.example/mcp"),
            "alice",
            "team-a",
        )
        .await
        .unwrap();
        assert!(exchange_auth_code(
            &db,
            &code,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            "wrong-verifier-that-is-over-43-characters-long-here",
            3600,
            86400,
        )
        .await
        .is_err());
        let issued = exchange_auth_code(
            &db,
            &code,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            verifier,
            3600,
            86400,
        )
        .await
        .unwrap();
        assert!(exchange_auth_code(
            &db,
            &code,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            verifier,
            3600,
            86400,
        )
        .await
        .is_err());
        let revoked_hash = revoke_by_secret(&db, &issued.access_token).await.unwrap();
        assert_eq!(
            revoked_hash.as_deref(),
            Some(issued.access_token_hash.as_str())
        );
    }
}
