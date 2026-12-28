//! First-class OAuth 2.1 (PKCE + RFC 7591 DCR) and Device Authorization
//! (RFC 8628) store.
//!
//! Issued access tokens (`eoa_…`) and refresh tokens (`eor_…`) live in
//! `oauth_tokens` bound to `(user_id, team_id)` — keeping `api_keys` clean
//! while resolving to the exact same [`crate::auth::Principal`] and honoring
//! every org/team/member budget, rate limit, tool policy, guardrail and region
//! ceiling. Only SHA-256 hashes are persisted; raw secrets are returned once
//! at issuance.
//!
//! Every grant (device code, authorization code, refresh token) is claimed
//! and its successor token inserted in one transaction: a failed insert rolls
//! the claim back, so the caller can retry with the same credential, and the
//! conditional claim still lets exactly one caller win. Each rotation keeps
//! the grant's `grant_id`, so revoking any token of a grant (or presenting an
//! already-rotated refresh token) retires the whole chain.

use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::auth::{Db, RowLike};
use crate::dbx::{self, Tx, Val};
use crate::events;
use crate::keys::{hash_api_key, token_urlsafe};
use crate::oidc::pkce_challenge;
use crate::rbac::Reach;

pub const ACCESS_TOKEN_PREFIX: &str = "eoa_";
pub const REFRESH_TOKEN_PREFIX: &str = "eor_";
pub const TOKEN_ID_PREFIX: &str = "oat_";
pub const CLIENT_ID_PREFIX: &str = "oac_";
pub const DEVICE_POLL_INTERVAL_SECS: i64 = 5;
const AUTH_CODE_TTL_SECS: i64 = 300;
/// Expired device and authorization codes are kept this long (so a late
/// poll still reads `expired_token`) and then pruned, a bounded batch per
/// new code.
const CODE_RETENTION_SECS: i64 = 3_600;
const CODE_PRUNE_BATCH: i64 = 100;
/// How long a registered client may stay without a single sign-in. Anyone can
/// register one, so those nobody ever approved are removed again.
const UNUSED_CLIENT_RETENTION_DAYS: i64 = 7;

pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The scopes the gateway issues, one per served surface.
pub const SCOPES: &[&str] = &["llm", "mcp", "a2a"];

/// Unambiguous uppercase characters for RFC 8628 `user_code` (`XXXX-XXXX`).
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// The served surface a bearer is presented to. An OAuth token must carry
/// the surface's scope, and a resource-bound token must name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    /// `/v1/*` (OpenAI and Anthropic ingress, model listing, tool policy).
    Llm,
    /// `/mcp*`.
    Mcp,
    /// `/a2a*`.
    A2a,
}

impl Surface {
    pub fn scope(self) -> &'static str {
        match self {
            Surface::Llm => "llm",
            Surface::Mcp => "mcp",
            Surface::A2a => "a2a",
        }
    }

    fn resource_path(self) -> &'static str {
        match self {
            Surface::Llm => "/v1",
            Surface::Mcp => "/mcp",
            Surface::A2a => "/a2a",
        }
    }
}

/// What an OAuth token was granted: its scopes and, when the client sent an
/// RFC 8707 resource indicator, the audience it is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthGrant {
    pub scopes: Vec<String>,
    pub resource: Option<String>,
}

impl OAuthGrant {
    pub fn from_columns(scope: &str, resource: Option<String>) -> Self {
        OAuthGrant {
            scopes: scope.split_whitespace().map(str::to_owned).collect(),
            resource: resource.filter(|r| !r.is_empty()),
        }
    }

    /// Whether this grant admits a call on `surface` of the gateway whose
    /// live issuer is `issuer` (`None`: OAuth is off or has no issuer, and
    /// no OAuth token is admitted at all). A token bound to the gateway's
    /// root resource reaches every surface its scopes name; one bound to a
    /// surface's resource reaches only that surface.
    pub fn admits(&self, surface: Surface, issuer: Option<&str>) -> bool {
        let Some(issuer) = issuer else {
            return false;
        };
        if !self.scopes.iter().any(|s| s == surface.scope()) {
            return false;
        }
        match self.resource.as_deref() {
            None => true,
            Some(resource) => {
                resource == issuer || resource == format!("{issuer}{}", surface.resource_path())
            }
        }
    }
}

/// Canonicalize an RFC 8707 resource indicator against the gateway's issuer:
/// the issuer itself or one of its served surfaces (`/v1`, `/mcp`, `/a2a`),
/// trailing slash ignored. `None` = not a resource this server serves.
pub fn normalize_resource(raw: &str, issuer: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed == issuer {
        return Some(issuer.to_owned());
    }
    [Surface::Llm, Surface::Mcp, Surface::A2a]
        .iter()
        .map(|s| format!("{issuer}{}", s.resource_path()))
        .find(|candidate| candidate == trimmed)
}

/// Validate and canonicalize a requested scope string: space-separated,
/// each one of [`SCOPES`], duplicates dropped, order kept.
pub fn normalize_scope(raw: &str) -> Result<String, &'static str> {
    let mut out: Vec<&str> = Vec::new();
    for scope in raw.split_whitespace() {
        if !SCOPES.contains(&scope) {
            return Err("unsupported scope (supported: llm, mcp, a2a)");
        }
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    if out.is_empty() {
        return Err("scope must name at least one of: llm, mcp, a2a");
    }
    Ok(out.join(" "))
}

/// Validate the grant types a dynamically registered client asks for. Such
/// a client uses the browser flow, so `authorization_code` is required and
/// `refresh_token` optional; the device grant belongs to the separate
/// public CLI flow and is not registered. Omitted = both browser grants.
pub fn normalize_grant_types(raw: Option<Vec<String>>) -> Result<Vec<String>, &'static str> {
    let requested = raw.unwrap_or_else(|| {
        vec![
            GRANT_AUTHORIZATION_CODE.to_owned(),
            GRANT_REFRESH_TOKEN.to_owned(),
        ]
    });
    let mut out: Vec<String> = Vec::new();
    for grant in requested {
        if grant != GRANT_AUTHORIZATION_CODE && grant != GRANT_REFRESH_TOKEN {
            return Err("grant_types may contain only authorization_code and refresh_token");
        }
        if !out.contains(&grant) {
            out.push(grant);
        }
    }
    if !out.iter().any(|g| g == GRANT_AUTHORIZATION_CODE) {
        return Err("grant_types must include authorization_code");
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: String,
}

impl OAuthClient {
    pub fn allows_refresh(&self) -> bool {
        self.grant_types.iter().any(|g| g == GRANT_REFRESH_TOKEN)
    }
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
    /// `None` when the client did not register the `refresh_token` grant.
    pub refresh_token: Option<String>,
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
    /// The grant was rejected and its live access tokens were revoked (e.g.
    /// refresh-token reuse detection); the caller must evict these access
    /// hashes from its local `KeyCache`.
    InvalidGrantRevoked(&'static str, Vec<String>),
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

/// Normalize user input for `user_code`: whitespace and hyphens dropped,
/// uppercased, and rendered `XXXX-XXXX` when what is left is eight
/// characters of the code alphabet. Anything else cannot be a code and
/// normalizes to the empty string, which matches no row.
pub fn normalize_user_code(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() == 8 && cleaned.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)) {
        format!("{}-{}", &cleaned[..4], &cleaned[4..])
    } else {
        String::new()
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
            if is_loopback_url(&parsed) {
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

/// Where a registered client's callback sends the authorization code, as the
/// approval page names it to the person who decides.
#[derive(Debug, PartialEq, Eq)]
pub enum RedirectTarget {
    /// A program listening on the person's own machine.
    Loopback,
    /// An app that claimed this URL scheme on the person's device.
    App(String),
    /// A website, by host.
    Web(String),
}

pub fn redirect_target(raw: &str) -> Option<RedirectTarget> {
    let url = url::Url::parse(raw).ok()?;
    match url.scheme() {
        "http" | "https" if is_loopback_url(&url) => Some(RedirectTarget::Loopback),
        "http" | "https" => Some(RedirectTarget::Web(url.host_str()?.to_ascii_lowercase())),
        scheme => Some(RedirectTarget::App(scheme.to_owned())),
    }
}

/// Whether a self-registered client may receive codes at `raw`. Anyone can
/// register a client under any name, so a website gets them only when an
/// administrator listed its host (`access.oauth.trusted_redirect_hosts`).
pub fn redirect_is_trusted(raw: &str, trusted_hosts: &[String]) -> bool {
    match redirect_target(raw) {
        Some(RedirectTarget::Web(host)) => trusted_hosts.contains(&host),
        Some(RedirectTarget::Loopback | RedirectTarget::App(_)) => true,
        None => false,
    }
}

/// Whether a URL's host is the loopback interface (`localhost`,
/// `127.0.0.0/8`, `[::1]`).
pub fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether a URL may carry OAuth credentials: `https`, or `http` to a
/// loopback host (local development).
pub fn is_secure_or_loopback(raw: &str) -> bool {
    url::Url::parse(raw)
        .is_ok_and(|u| u.scheme() == "https" || (u.scheme() == "http" && is_loopback_url(&u)))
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
}

/// The stored form of an instant: RFC 3339 UTC with `Z`, the same on both
/// backends (Postgres reads it into `timestamptz`).
fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn is_pg(db: &Db) -> bool {
    matches!(db, Db::Postgres(_))
}

/// A timestamp column read as RFC 3339 UTC text on both backends. Postgres'
/// own text cast depends on the session's `DateStyle` and `TimeZone`
/// (`+00` without minutes), so it is formatted explicitly; SQLite returns
/// the stored text, written by [`fmt_ts`].
fn ts_col(pg: bool, expr: &str, alias: &str) -> String {
    if pg {
        format!("to_char({expr} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS {alias}")
    } else {
        format!("{expr} AS {alias}")
    }
}

/// The database's clock at the statement, comparable with stored values:
/// what a claim checks expiry against, so a wait for the write lock cannot
/// let a credential expire between the read and the claim.
fn db_now(pg: bool) -> &'static str {
    if pg {
        "clock_timestamp()"
    } else {
        "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')"
    }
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
    prune_unused_clients(&mut tx).await?;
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
    let sql = format!(
        "SELECT client_id, client_name, redirect_uris, grant_types, \
         token_endpoint_auth_method, {} \
         FROM oauth_clients WHERE client_id = ?",
        ts_col(is_pg(db), "created_at", "created_at")
    );
    let row = opt_row(db, &sql, &[Val::str(client_id)]).await?;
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

/// Delete a bounded batch of codes that expired more than
/// [`CODE_RETENTION_SECS`] ago, oldest first, using the expiry index.
async fn prune_expired(tx: &mut Tx, table: &str, key: &str) -> Result<(), sqlx::Error> {
    let ts = tx.ts_placeholder();
    let cutoff = fmt_ts(Utc::now() - Duration::seconds(CODE_RETENTION_SECS));
    let sql = format!(
        "DELETE FROM {table} WHERE {key} IN \
         (SELECT {key} FROM {table} WHERE expires_at < {ts} ORDER BY expires_at LIMIT {CODE_PRUNE_BATCH})"
    );
    tx.execute(&sql, &[Val::str(&cutoff)]).await?;
    Ok(())
}

/// Delete a bounded batch of clients that nobody signed in through within
/// [`UNUSED_CLIENT_RETENTION_DAYS`] of their registration. Token rows are
/// kept after they expire, so a client that was ever used stays.
async fn prune_unused_clients(tx: &mut Tx) -> Result<(), sqlx::Error> {
    let ts = tx.ts_placeholder();
    let cutoff = fmt_ts(Utc::now() - Duration::days(UNUSED_CLIENT_RETENTION_DAYS));
    let sql = format!(
        "DELETE FROM oauth_clients WHERE client_id IN \
         (SELECT c.client_id FROM oauth_clients c WHERE c.created_at < {ts} \
          AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.client_id = c.client_id) \
          AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes a WHERE a.client_id = c.client_id) \
          ORDER BY c.created_at LIMIT {CODE_PRUNE_BATCH})"
    );
    tx.execute(&sql, &[Val::str(&cutoff)]).await?;
    Ok(())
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
    prune_expired(&mut tx, "oauth_device_codes", "device_code_hash").await?;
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
    if code.is_empty() {
        return Ok(None);
    }
    let sql = format!(
        "SELECT user_code, client_id, scope, status, user_id, team_id, interval_secs, {} \
         FROM oauth_device_codes WHERE user_code = ?",
        ts_col(is_pg(db), "expires_at", "expires_at")
    );
    let row = opt_row(db, &sql, &[Val::str(&code)]).await?;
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

/// The client and scope a pending, unexpired user code was issued for: what the
/// approval page names. `None` for a code that cannot be approved.
pub async fn pending_device_request(
    db: &Db,
    raw_user_code: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    if code.is_empty() {
        return Ok(None);
    }
    let now = db_now(is_pg(db));
    let row = opt_row(
        db,
        &format!(
            "SELECT client_id, scope FROM oauth_device_codes \
             WHERE user_code = ? AND status = 'pending' AND expires_at > {now}"
        ),
        &[Val::str(&code)],
    )
    .await?;
    Ok(row.map(|row| (row.string_("client_id"), row.string_("scope"))))
}

pub async fn approve_device_code(
    db: &Db,
    raw_user_code: &str,
    user_id: &str,
    team_id: &str,
) -> Result<bool, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    if code.is_empty() {
        return Ok(false);
    }
    let now = db_now(is_pg(db));
    let mut tx = dbx::begin(db).await?;
    lock_oauth_member(&mut tx, user_id, team_id).await?;
    if !identity_active_in_tx(&mut tx, user_id, team_id).await? {
        tx.rollback().await;
        return Ok(false);
    }
    let sql = format!(
        "UPDATE oauth_device_codes \
         SET status = 'approved', user_id = ?, team_id = ? \
         WHERE user_code = ? AND status = 'pending' AND expires_at > {now}"
    );
    let affected = tx
        .execute(
            &sql,
            &[Val::str(user_id), Val::str(team_id), Val::str(&code)],
        )
        .await?;
    tx.commit().await?;
    Ok(affected == 1)
}

pub async fn deny_device_code(db: &Db, raw_user_code: &str) -> Result<bool, sqlx::Error> {
    let code = normalize_user_code(raw_user_code);
    if code.is_empty() {
        return Ok(false);
    }
    let now = db_now(is_pg(db));
    let mut tx = dbx::begin(db).await?;
    let affected = tx
        .execute(
            &format!(
                "UPDATE oauth_device_codes SET status = 'denied' \
                 WHERE user_code = ? AND status = 'pending' AND expires_at > {now}"
            ),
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
    let pg = is_pg(db);
    let hash = hash_api_key(raw_device_code);
    let sql = format!(
        "SELECT client_id, scope, status, user_id, team_id, interval_secs, {}, {} \
         FROM oauth_device_codes WHERE device_code_hash = ?",
        ts_col(pg, "last_polled_at", "last_polled_at"),
        ts_col(pg, "expires_at", "expires_at"),
    );
    let row = opt_row(db, &sql, &[Val::str(&hash)]).await?;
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
            let too_fast = last_polled.is_some_and(|lp| (now - lp).num_seconds() < interval);
            let sql = if too_fast {
                format!(
                    "UPDATE oauth_device_codes \
                     SET last_polled_at = {ts}, interval_secs = interval_secs + 5 \
                     WHERE device_code_hash = ?"
                )
            } else {
                format!(
                    "UPDATE oauth_device_codes SET last_polled_at = {ts} WHERE device_code_hash = ?"
                )
            };
            tx.execute(&sql, &[Val::str(&now_s), Val::str(&hash)])
                .await?;
            tx.commit().await?;
            Ok(if too_fast {
                DevicePollOutcome::SlowDown
            } else {
                DevicePollOutcome::Pending
            })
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
            lock_oauth_member(&mut tx, &user_id, &team_id).await?;
            let claimed = tx
                .execute(
                    &format!(
                        "UPDATE oauth_device_codes SET status = 'consumed' \
                         WHERE device_code_hash = ? AND status = 'approved' \
                         AND expires_at > {}",
                        db_now(pg)
                    ),
                    &[Val::str(&hash)],
                )
                .await?;
            if claimed != 1 {
                tx.rollback().await;
                return Ok(DevicePollOutcome::InvalidGrant);
            }
            if !identity_active_in_tx(&mut tx, &user_id, &team_id).await? {
                tx.rollback().await;
                return Ok(DevicePollOutcome::InvalidGrant);
            }
            // The insert rides the claim's transaction: if it fails, the
            // claim rolls back with it and the client may poll again.
            let issued = insert_token(
                &mut tx,
                &NewToken {
                    client_id: &stored_client,
                    user_id: &user_id,
                    team_id: &team_id,
                    scope: &scope,
                    resource: None,
                    grant_id: None,
                    with_refresh: true,
                    access_ttl_secs,
                    refresh_ttl_secs,
                },
            )
            .await?;
            tx.commit().await?;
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
    lock_oauth_member(&mut tx, user_id, team_id).await?;
    if !identity_active_in_tx(&mut tx, user_id, team_id).await? {
        tx.rollback().await;
        return Err(sqlx::Error::Protocol(
            "user or team membership inactive".to_owned(),
        ));
    }
    prune_expired(&mut tx, "oauth_auth_codes", "code_hash").await?;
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

/// The grant every token of an authorization code belongs to, so the code
/// presented again finds what was issued from it.
fn code_grant_id(code_hash: &str) -> String {
    format!("code:{code_hash}")
}

/// An authorization code presented again: one of its two holders is not the
/// app it was issued to, so every token issued from it is retired
/// (OAuth 2.1 §4.1.3).
async fn code_reused(mut tx: Tx, code_hash: &str) -> Result<IssuedToken, TokenExchangeError> {
    let revoked = revoke_grant_in_tx(&mut tx, &code_grant_id(code_hash)).await?;
    tx.commit().await?;
    Err(TokenExchangeError::InvalidGrantRevoked(
        "authorization code already used or expired",
        revoked,
    ))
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
    let pg = is_pg(db);
    let code_hash = hash_api_key(raw_code);
    let sql = format!(
        "SELECT client_id, redirect_uri, code_challenge, code_challenge_method, \
         scope, resource, user_id, team_id, consumed, {} \
         FROM oauth_auth_codes WHERE code_hash = ?",
        ts_col(pg, "expires_at", "expires_at")
    );
    let row = opt_row(db, &sql, &[Val::str(&code_hash)]).await?;
    let Some(r) = row else {
        return Err(TokenExchangeError::InvalidGrant(
            "unknown authorization code",
        ));
    };
    if r.bool_("consumed") {
        return code_reused(dbx::begin(db).await?, &code_hash).await;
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
    let Some(client) = get_client(db, client_id).await? else {
        return Err(TokenExchangeError::InvalidGrant("unknown client_id"));
    };
    let user_id = r.string_("user_id");
    let team_id = r.string_("team_id");
    let scope = r.string_("scope");
    let resource = r.opt_string("resource");
    let mut tx = dbx::begin(db).await?;
    // Serialize with user/team deletion and membership removal (same order as
    // revoke_for_identity: user, then team, then grant).
    lock_oauth_member(&mut tx, &user_id, &team_id).await?;
    let claimed = tx
        .execute(
            &format!(
                "UPDATE oauth_auth_codes SET consumed = ? \
                 WHERE code_hash = ? AND consumed = ? AND expires_at > {}",
                db_now(pg)
            ),
            &[Val::Bool(true), Val::str(&code_hash), Val::Bool(false)],
        )
        .await?;
    if claimed != 1 {
        return code_reused(tx, &code_hash).await;
    }
    if !identity_active_in_tx(&mut tx, &user_id, &team_id).await? {
        tx.rollback().await;
        return Err(TokenExchangeError::InvalidGrant(
            "user or team membership inactive",
        ));
    }
    let issued = insert_token(
        &mut tx,
        &NewToken {
            client_id,
            user_id: &user_id,
            team_id: &team_id,
            scope: &scope,
            resource: resource.as_deref(),
            grant_id: Some(&code_grant_id(&code_hash)),
            with_refresh: client.allows_refresh(),
            access_ttl_secs,
            refresh_ttl_secs,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(issued)
}

/// What [`insert_token`] writes.
struct NewToken<'a> {
    client_id: &'a str,
    user_id: &'a str,
    team_id: &'a str,
    scope: &'a str,
    resource: Option<&'a str>,
    /// The grant chain this token continues; `None` starts a new one.
    grant_id: Option<&'a str>,
    with_refresh: bool,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
}

/// Insert a fresh token pair inside the caller's transaction (the claim of
/// the grant that earns it rides the same one).
async fn insert_token(tx: &mut Tx, new: &NewToken<'_>) -> Result<IssuedToken, sqlx::Error> {
    let id = format!("{TOKEN_ID_PREFIX}{}", token_urlsafe(12));
    let grant_id = new.grant_id.unwrap_or(&id).to_owned();
    let access_token = format!("{ACCESS_TOKEN_PREFIX}{}", token_urlsafe(32));
    let refresh_token = new
        .with_refresh
        .then(|| format!("{REFRESH_TOKEN_PREFIX}{}", token_urlsafe(32)));
    let access_hash = hash_api_key(&access_token);
    let refresh_hash = refresh_token.as_deref().map(hash_api_key);
    let now = Utc::now();
    let expires_at = now + Duration::seconds(new.access_ttl_secs);
    // A token without a refresh secret cannot be renewed past its own expiry.
    let refresh_expires_at = if new.with_refresh {
        now + Duration::seconds(new.refresh_ttl_secs)
    } else {
        expires_at
    };
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO oauth_tokens \
         (id, grant_id, access_token_hash, refresh_token_hash, client_id, user_id, team_id, \
          scope, resource, expires_at, refresh_expires_at, revoked, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, {ts}, {ts}, ?, {ts})"
    );
    tx.execute(
        &sql,
        &[
            Val::str(&id),
            Val::str(&grant_id),
            Val::str(&access_hash),
            Val::OptStr(refresh_hash),
            Val::str(new.client_id),
            Val::str(new.user_id),
            Val::str(new.team_id),
            Val::str(new.scope),
            Val::OptStr(new.resource.map(str::to_owned)),
            Val::str(fmt_ts(expires_at)),
            Val::str(fmt_ts(refresh_expires_at)),
            Val::Bool(false),
            Val::str(fmt_ts(now)),
        ],
    )
    .await?;
    Ok(IssuedToken {
        id,
        access_token,
        refresh_token,
        access_token_hash: access_hash,
        expires_in: new.access_ttl_secs,
        scope: new.scope.to_owned(),
        user_id: new.user_id.to_owned(),
        team_id: new.team_id.to_owned(),
        previous_access_token_hash: None,
    })
}

/// Serialize concurrent PostgreSQL transactions touching the same OAuth grant
/// or membership scope (`READ COMMITTED` otherwise lets a revocation or
/// membership-removal scan miss a successor row inserted concurrently).
/// SQLite already serializes write transactions.
async fn lock_pg_advisory(tx: &mut Tx, domain: &str, key: &str) -> Result<(), sqlx::Error> {
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext(?), hashtext(?))",
            &[Val::str(domain), Val::str(key)],
        )
        .await?;
    }
    Ok(())
}

/// Serialize a user's credential minting (API keys here, OAuth grants through
/// `lock_oauth_member`) with the loss of their memberships. The mint takes it
/// before it checks the membership, the removal before it lists the keys to
/// revoke: whichever comes second sees what the first committed. Taken before
/// any key-lineage or grant lock.
pub async fn lock_user_credentials(tx: &mut Tx, user_id: &str) -> Result<(), sqlx::Error> {
    lock_pg_advisory(tx, "oauth_member", &format!("user:{user_id}")).await
}

/// Take the user+team advisory locks every token-minting or revocation path
/// uses (global order: user, then team; grant locks follow).
async fn lock_oauth_member(tx: &mut Tx, user_id: &str, team_id: &str) -> Result<(), sqlx::Error> {
    lock_user_credentials(tx, user_id).await?;
    lock_pg_advisory(tx, "oauth_member", &format!("team:{team_id}")).await
}

/// Whether the user is enabled and still a member of the team, checked under
/// the identity locks before a token/code is minted.
async fn identity_active_in_tx(
    tx: &mut Tx,
    user_id: &str,
    team_id: &str,
) -> Result<bool, sqlx::Error> {
    tx.exists(
        "SELECT u.id FROM users u JOIN team_membership tm \
         ON tm.user_id = u.id AND tm.team_id = ? \
         WHERE u.id = ? AND u.disabled = ?",
        &[Val::str(team_id), Val::str(user_id), Val::Bool(false)],
    )
    .await
}

/// Revoke every live token of a grant chain inside `tx`, queueing a
/// `key.revoke` per access hash so peers drop their cached principals
/// exactly when the revoke commits. Returns the revoked access hashes, for
/// the caller's local cache after commit.
async fn revoke_grant_in_tx(tx: &mut Tx, grant_id: &str) -> Result<Vec<String>, sqlx::Error> {
    lock_pg_advisory(tx, "oauth_grant", grant_id).await?;
    let rows = tx
        .fetch_all(
            "SELECT id, access_token_hash FROM oauth_tokens WHERE grant_id = ? AND revoked = ?",
            &[Val::str(grant_id), Val::Bool(false)],
        )
        .await?;
    let mut hashes = Vec::with_capacity(rows.len());
    for row in &rows {
        tx.execute(
            "UPDATE oauth_tokens SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str(row.string_("id"))],
        )
        .await?;
        let hash = row.string_("access_token_hash");
        events::notify(tx, events::KEY_REVOKE, Some(&hash)).await?;
        hashes.push(hash);
    }
    Ok(hashes)
}

/// Rotate a refresh token: revokes the old row and mints a fresh access +
/// refresh token pair bound to the same `(user_id, team_id, client_id)` in
/// one transaction. Refuses disabled users, users who lost membership in
/// `team_id`, and clients that did not register the `refresh_token` grant.
/// Presenting a refresh token that was already rotated retires the whole
/// grant chain (OAuth 2.1 §4.3.1 refresh-token reuse detection).
pub async fn rotate_refresh_token(
    db: &Db,
    raw_refresh: &str,
    client_id: Option<&str>,
    access_ttl_secs: i64,
    refresh_ttl_secs: i64,
) -> Result<IssuedToken, TokenExchangeError> {
    let pg = is_pg(db);
    let refresh_hash = hash_api_key(raw_refresh);
    let sql = format!(
        "SELECT t.id, t.grant_id, t.access_token_hash, t.client_id, t.user_id, t.team_id, \
         t.scope, t.resource, t.revoked, {}, \
         u.disabled AS user_disabled, \
         (tm.user_id IS NOT NULL) AS still_member \
         FROM oauth_tokens t \
         JOIN users u ON u.id = t.user_id \
         LEFT JOIN team_membership tm ON tm.user_id = t.user_id AND tm.team_id = t.team_id \
         WHERE t.refresh_token_hash = ?",
        ts_col(pg, "t.refresh_expires_at", "refresh_expires_at")
    );
    let row = opt_row(db, &sql, &[Val::str(&refresh_hash)]).await?;
    let Some(r) = row else {
        return Err(TokenExchangeError::InvalidGrant("invalid refresh token"));
    };
    let grant_id = r.string_("grant_id");
    if r.bool_("revoked") {
        // A rotated (or revoked) refresh token presented again: whoever holds
        // it, the chain is compromised. Retire every live token of it.
        let mut tx = dbx::begin(db).await?;
        let revoked_hashes = revoke_grant_in_tx(&mut tx, &grant_id).await?;
        tx.commit().await?;
        return Err(TokenExchangeError::InvalidGrantRevoked(
            "refresh token revoked",
            revoked_hashes,
        ));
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
    // A dynamically registered client renews only if it registered the
    // grant (the device flow's public CLI clients are not registered).
    if stored_client.starts_with(CLIENT_ID_PREFIX) {
        match get_client(db, &stored_client).await? {
            Some(client) if client.allows_refresh() => {}
            _ => {
                return Err(TokenExchangeError::InvalidGrant(
                    "client is not registered for the refresh_token grant",
                ))
            }
        }
    }
    let old_id = r.string_("id");
    let old_access_hash = r.string_("access_token_hash");
    let user_id = r.string_("user_id");
    let team_id = r.string_("team_id");
    let scope = r.string_("scope");
    let resource = r.opt_string("resource");

    let mut tx = dbx::begin(db).await?;
    // Serialize against concurrent revocation, rotation, and membership removal
    // on Postgres (lock order: user, team, then grant, matching
    // revoke_for_identity).
    lock_oauth_member(&mut tx, &user_id, &team_id).await?;
    lock_pg_advisory(&mut tx, "oauth_grant", &grant_id).await?;
    // The claim re-checks expiry, the user and the membership at the write,
    // on the database clock: a revoke or removal that committed after the
    // read above wins.
    let revoked = tx
        .execute(
            &format!(
                "UPDATE oauth_tokens SET revoked = ? \
                 WHERE id = ? AND revoked = ? AND refresh_expires_at > {} \
                 AND EXISTS (SELECT 1 FROM users u WHERE u.id = oauth_tokens.user_id AND u.disabled = ?) \
                 AND EXISTS (SELECT 1 FROM team_membership tm \
                             WHERE tm.user_id = oauth_tokens.user_id AND tm.team_id = oauth_tokens.team_id)",
                db_now(pg)
            ),
            &[
                Val::Bool(true),
                Val::str(&old_id),
                Val::Bool(false),
                Val::Bool(false),
            ],
        )
        .await?;
    if revoked != 1 {
        // If another concurrent refresh just rotated this row, apply OAuth 2.1
        // reuse detection and retire the entire grant chain.
        let now_revoked = tx
            .fetch_optional(
                "SELECT revoked FROM oauth_tokens WHERE id = ?",
                &[Val::str(&old_id)],
            )
            .await?
            .is_some_and(|row| row.bool_("revoked"));
        if now_revoked {
            let revoked_hashes = revoke_grant_in_tx(&mut tx, &grant_id).await?;
            tx.commit().await?;
            return Err(TokenExchangeError::InvalidGrantRevoked(
                "refresh token revoked",
                revoked_hashes,
            ));
        }
        tx.rollback().await;
        return Err(TokenExchangeError::InvalidGrant(
            "refresh token already rotated or no longer valid",
        ));
    }
    events::notify(&mut tx, events::KEY_REVOKE, Some(&old_access_hash)).await?;
    let mut issued = insert_token(
        &mut tx,
        &NewToken {
            client_id: &stored_client,
            user_id: &user_id,
            team_id: &team_id,
            scope: &scope,
            resource: resource.as_deref(),
            grant_id: Some(&grant_id),
            with_refresh: true,
            access_ttl_secs,
            refresh_ttl_secs,
        },
    )
    .await?;
    tx.commit().await?;
    issued.previous_access_token_hash = Some(old_access_hash);
    Ok(issued)
}

/// Revoke by raw access or refresh token (RFC 7009): retires the whole grant
/// chain the token belongs to, even when the presented token was already
/// rotated (so a sign-out racing a refresh cannot leave the successor
/// alive). Returns the revoked access hashes so callers can invalidate their
/// local `KeyCache` after the commit; empty = unknown token.
pub async fn revoke_by_secret(db: &Db, raw_token: &str) -> Result<Vec<String>, sqlx::Error> {
    let hash = hash_api_key(raw_token);
    let mut tx = dbx::begin(db).await?;
    let row = tx
        .fetch_optional(
            "SELECT grant_id FROM oauth_tokens \
             WHERE access_token_hash = ? OR refresh_token_hash = ?",
            &[Val::str(&hash), Val::str(&hash)],
        )
        .await?;
    let Some(r) = row else {
        tx.rollback().await;
        return Ok(Vec::new());
    };
    let hashes = revoke_grant_in_tx(&mut tx, &r.string_("grant_id")).await?;
    tx.commit().await?;
    Ok(hashes)
}

fn summary_columns(pg: bool) -> String {
    format!(
        "o.id, o.client_id, o.user_id, o.team_id, t.org_id, o.scope, o.resource, \
         {}, {}, o.revoked, {}, {}",
        ts_col(pg, "o.expires_at", "expires_at"),
        ts_col(pg, "o.refresh_expires_at", "refresh_expires_at"),
        ts_col(pg, "o.created_at", "created_at"),
        ts_col(pg, "o.last_used_at", "last_used_at"),
    )
}

pub async fn get_token_by_id(
    db: &Db,
    token_id: &str,
) -> Result<Option<OAuthTokenSummary>, sqlx::Error> {
    let sql = format!(
        "SELECT {} FROM oauth_tokens o \
         LEFT JOIN teams t ON t.id = o.team_id \
         WHERE o.id = ?",
        summary_columns(is_pg(db))
    );
    let row = opt_row(db, &sql, &[Val::str(token_id)]).await?;
    Ok(row.map(|r| row_to_summary(r.as_ref())))
}

/// Revoke a token (and the rest of its grant chain) by id. Returns the
/// revoked access hashes; `None` = no such token.
pub async fn revoke_by_id(db: &Db, token_id: &str) -> Result<Option<Vec<String>>, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let row = tx
        .fetch_optional(
            "SELECT grant_id FROM oauth_tokens WHERE id = ?",
            &[Val::str(token_id)],
        )
        .await?;
    let Some(r) = row else {
        tx.rollback().await;
        return Ok(None);
    };
    let hashes = revoke_grant_in_tx(&mut tx, &r.string_("grant_id")).await?;
    tx.commit().await?;
    Ok(Some(hashes))
}

/// Retire every OAuth credential of an identity inside the caller's
/// transaction: the live tokens (each with its `key.revoke` notify), the
/// unexchanged authorization codes, and the approved device codes not yet
/// redeemed. `user_id` and/or `teams` select the rows; `teams = Some(&[])`
/// selects nothing. Called on user deletion, deprovisioning, membership loss
/// and team deletion, so a credential never outlives the identity it was
/// granted to — a tenancy id is reusable, and a recreated user or a rejoined
/// membership must not inherit an old grant.
pub async fn revoke_for_identity(
    tx: &mut Tx,
    user_id: Option<&str>,
    teams: Option<&[String]>,
) -> Result<Vec<String>, sqlx::Error> {
    if teams.is_some_and(<[String]>::is_empty) || (user_id.is_none() && teams.is_none()) {
        return Ok(Vec::new());
    }
    // Lock every dimension the caller named, in the global order (user first,
    // then sorted teams). A user-wide sweep (user_id only) and a team-wide
    // sweep (teams only) must serialize with exchanges/refreshes too, not
    // only the pair case.
    if let Some(uid) = user_id {
        lock_pg_advisory(tx, "oauth_member", &format!("user:{uid}")).await?;
    }
    if let Some(team_list) = teams {
        let mut sorted: Vec<&String> = team_list.iter().collect();
        sorted.sort_unstable();
        sorted.dedup();
        for tid in sorted {
            lock_pg_advisory(tx, "oauth_member", &format!("team:{tid}")).await?;
        }
    }
    let mut filter = String::new();
    let mut params: Vec<Val> = Vec::new();
    if let Some(uid) = user_id {
        filter.push_str(" AND user_id = ?");
        params.push(Val::str(uid));
    }
    if let Some(teams) = teams {
        filter.push_str(&format!(
            " AND team_id IN ({})",
            vec!["?"; teams.len()].join(", ")
        ));
        params.extend(teams.iter().map(Val::str));
    }
    let mut select_params = vec![Val::Bool(false)];
    select_params.extend(params.iter().cloned());
    let rows = tx
        .fetch_all(
            &format!("SELECT id, access_token_hash FROM oauth_tokens WHERE revoked = ?{filter}"),
            &select_params,
        )
        .await?;
    let mut hashes = Vec::with_capacity(rows.len());
    for row in &rows {
        tx.execute(
            "UPDATE oauth_tokens SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str(row.string_("id"))],
        )
        .await?;
        let hash = row.string_("access_token_hash");
        events::notify(tx, events::KEY_REVOKE, Some(&hash)).await?;
        hashes.push(hash);
    }
    tx.execute(
        &format!("DELETE FROM oauth_auth_codes WHERE 1=1{filter}"),
        &params,
    )
    .await?;
    tx.execute(
        &format!("DELETE FROM oauth_device_codes WHERE status = 'approved'{filter}"),
        &params,
    )
    .await?;
    Ok(hashes)
}

/// The admin listing's filters. `reach` is the caller's reach for the read
/// permission; it is applied in the query, before the row limit, so rows the
/// caller may not see cannot crowd out the ones it may.
pub struct TokenListFilter<'a> {
    pub reach: &'a Reach,
    pub team_id: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub include_revoked: bool,
}

pub async fn list_tokens(
    db: &Db,
    filter: &TokenListFilter<'_>,
) -> Result<Vec<OAuthTokenSummary>, sqlx::Error> {
    let mut sql = format!(
        "SELECT {} FROM oauth_tokens o \
         LEFT JOIN teams t ON t.id = o.team_id WHERE 1=1",
        summary_columns(is_pg(db))
    );
    let mut params: Vec<Val> = Vec::new();
    if !filter.include_revoked {
        sql.push_str(" AND o.revoked = ?");
        params.push(Val::Bool(false));
    }
    if let Some(tid) = filter.team_id {
        sql.push_str(" AND o.team_id = ?");
        params.push(Val::str(tid));
    }
    if let Some(uid) = filter.user_id {
        sql.push_str(" AND o.user_id = ?");
        params.push(Val::str(uid));
    }
    let reach = filter.reach;
    if !reach.everything {
        let mut arms: Vec<String> = Vec::new();
        if !reach.teams.is_empty() {
            arms.push(format!(
                "o.team_id IN ({})",
                vec!["?"; reach.teams.len()].join(", ")
            ));
            params.extend(reach.teams.iter().map(Val::str));
        }
        if let Some(own_user) = reach.user_id.as_deref() {
            if reach.own {
                arms.push("o.user_id = ?".to_owned());
                params.push(Val::str(own_user));
            } else if !reach.own_in.is_empty() {
                arms.push(format!(
                    "(o.user_id = ? AND o.team_id IN ({}))",
                    vec!["?"; reach.own_in.len()].join(", ")
                ));
                params.push(Val::str(own_user));
                params.extend(reach.own_in.iter().map(Val::str));
            }
        }
        if arms.is_empty() {
            return Ok(Vec::new());
        }
        sql.push_str(&format!(" AND ({})", arms.join(" OR ")));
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

    /// The emergency stop reaches the credentials that are not API keys: an
    /// OAuth token, and a person delegating through the stopped team.
    #[tokio::test]
    async fn a_suspended_team_or_org_stops_tokens_and_delegation() {
        use crate::auth::{principal_by_hash, AuthError, KeyCache};
        let db = test_db().await;
        let (code, row) = create_device_code(&db, "claude-code", "llm mcp", 600)
            .await
            .unwrap();
        assert!(approve_device_code(&db, &row.user_code, "alice", "team-a")
            .await
            .unwrap());
        let DevicePollOutcome::Issued(token) =
            poll_device_code(&db, &code, Some("claude-code"), 3600, 86400)
                .await
                .unwrap()
        else {
            panic!("expected a token");
        };
        let hash = hash_api_key(&token.access_token);
        let teams = ["team-a".to_owned()];
        // No cache: what the database says is what is asserted.
        let cache = KeyCache::new(std::time::Duration::ZERO);
        for (table, suspended) in [
            ("teams", false),
            ("teams", true),
            ("teams", false),
            ("organizations", true),
            ("organizations", false),
        ] {
            let mut tx = dbx::begin(&db).await.unwrap();
            tx.execute(
                &format!("UPDATE {table} SET suspended = ?"),
                &[Val::Bool(suspended)],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            match principal_by_hash(&db, &cache, &hash).await {
                Ok(principal) => assert!(!suspended && principal.team_id == "team-a"),
                Err(AuthError::Suspended { team_id, .. }) => {
                    assert!(suspended && team_id == "team-a")
                }
                Err(_) => panic!("{table} suspended={suspended}: another refusal"),
            }
            if table == "teams" {
                let member =
                    crate::delegation::lookup_member(&db, Some("org-a"), "alice", &teams).await;
                assert_eq!(member.is_err(), suspended);
            }
        }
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
        let refresh = issued
            .refresh_token
            .clone()
            .expect("device tokens carry a refresh token");
        assert!(refresh.starts_with(REFRESH_TOKEN_PREFIX));
        assert!(matches!(
            poll_device_code(&db, &device_code, Some("claude-code"), 3600, 86400)
                .await
                .unwrap(),
            DevicePollOutcome::InvalidGrant
        ));
        let rotated = rotate_refresh_token(&db, &refresh, Some("claude-code"), 3600, 86400)
            .await
            .unwrap();
        assert_ne!(rotated.access_token, issued.access_token);
        assert_eq!(
            rotated.previous_access_token_hash.as_deref(),
            Some(issued.access_token_hash.as_str())
        );
        // Reusing the rotated refresh token fails and retires the chain: the
        // successor's access token is revoked too.
        assert!(
            rotate_refresh_token(&db, &refresh, Some("claude-code"), 3600, 86400)
                .await
                .is_err()
        );
        let successor = rotated.refresh_token.clone().unwrap();
        assert!(
            rotate_refresh_token(&db, &successor, Some("claude-code"), 3600, 86400)
                .await
                .is_err()
        );
        let live = dbx::all_rows_with(
            &db,
            "SELECT id FROM oauth_tokens WHERE revoked = ?",
            &[Val::Bool(false)],
        )
        .await
        .unwrap();
        assert!(live.is_empty());
    }

    #[test]
    fn user_code_normalization_rejects_non_codes_without_panicking() {
        assert_eq!(normalize_user_code("bcdf-ghjk"), "BCDF-GHJK");
        assert_eq!(normalize_user_code(" BCDF GHJK "), "BCDF-GHJK");
        assert_eq!(normalize_user_code("ééééé"), "");
        assert_eq!(normalize_user_code("abcé-defg"), "");
        assert_eq!(normalize_user_code("AAAA-AAAA"), "");
    }

    #[test]
    fn scope_resource_and_grant_validation() {
        assert_eq!(normalize_scope("mcp llm mcp").unwrap(), "mcp llm");
        assert!(normalize_scope("").is_err());
        assert!(normalize_scope("admin").is_err());
        let iss = "https://gw.example";
        assert_eq!(
            normalize_resource("https://gw.example/mcp/", iss).as_deref(),
            Some("https://gw.example/mcp")
        );
        assert_eq!(
            normalize_resource("https://gw.example", iss).as_deref(),
            Some(iss)
        );
        assert!(normalize_resource("https://other.example/mcp", iss).is_none());
        assert!(normalize_grant_types(Some(vec!["refresh_token".into()])).is_err());
        assert!(normalize_grant_types(Some(vec![GRANT_DEVICE_CODE.into()])).is_err());
        assert_eq!(
            normalize_grant_types(Some(vec!["authorization_code".into()])).unwrap(),
            vec!["authorization_code".to_owned()]
        );
        let mcp_only = OAuthGrant::from_columns("mcp", Some(format!("{iss}/mcp")));
        assert!(mcp_only.admits(Surface::Mcp, Some(iss)));
        assert!(!mcp_only.admits(Surface::Llm, Some(iss)));
        assert!(!mcp_only.admits(Surface::Mcp, None));
        let both_bound_to_mcp = OAuthGrant::from_columns("llm mcp", Some(format!("{iss}/mcp")));
        assert!(!both_bound_to_mcp.admits(Surface::Llm, Some(iss)));
        let root = OAuthGrant::from_columns("llm mcp", Some(iss.to_owned()));
        assert!(root.admits(Surface::Llm, Some(iss)));
        assert!(!root.admits(Surface::A2a, Some(iss)));
        assert!(!root.admits(Surface::Llm, Some("https://moved.example")));
    }

    #[tokio::test]
    async fn identity_revocation_and_code_pruning() {
        let db = test_db().await;
        let (device_code, row) = create_device_code(&db, "cli", "llm", 600).await.unwrap();
        approve_device_code(&db, &row.user_code, "alice", "team-a")
            .await
            .unwrap();
        let DevicePollOutcome::Issued(tok) = poll_device_code(&db, &device_code, None, 3600, 86400)
            .await
            .unwrap()
        else {
            panic!("expected a token");
        };
        let mut tx = dbx::begin(&db).await.unwrap();
        let hashes = revoke_for_identity(&mut tx, Some("alice"), Some(&["team-b".to_owned()]))
            .await
            .unwrap();
        assert!(hashes.is_empty(), "another team's removal leaves the token");
        let hashes = revoke_for_identity(&mut tx, Some("alice"), Some(&["team-a".to_owned()]))
            .await
            .unwrap();
        assert_eq!(hashes, vec![tok.access_token_hash.clone()]);
        tx.commit().await.unwrap();
        assert!(rotate_refresh_token(
            &db,
            tok.refresh_token.as_deref().unwrap(),
            None,
            3600,
            86400
        )
        .await
        .is_err());

        // Codes long expired are pruned by the next issuance; fresh ones stay.
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE oauth_device_codes SET expires_at = '2000-01-01T00:00:00Z'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        create_device_code(&db, "cli", "llm", 600).await.unwrap();
        let rows = dbx::all_rows_with(&db, "SELECT user_code FROM oauth_device_codes", &[])
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn auth_code_client_without_refresh_grant_gets_no_refresh_token() {
        let db = test_db().await;
        let client = register_client(
            &db,
            "NoRefresh",
            vec!["http://127.0.0.1:9999/cb".into()],
            vec!["authorization_code".into()],
        )
        .await
        .unwrap();
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let code = create_auth_code(
            &db,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            &pkce_challenge(verifier),
            "S256",
            "mcp",
            None,
            "alice",
            "team-a",
        )
        .await
        .unwrap();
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
        assert!(issued.refresh_token.is_none());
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
        // The code presented again also ends what a refresh made of its tokens.
        let refresh = issued.refresh_token.as_deref().unwrap();
        let rotated = rotate_refresh_token(&db, refresh, Some(&client.client_id), 3600, 86400)
            .await
            .unwrap();
        match exchange_auth_code(
            &db,
            &code,
            &client.client_id,
            "http://127.0.0.1:9999/cb",
            verifier,
            3600,
            86400,
        )
        .await
        {
            Err(TokenExchangeError::InvalidGrantRevoked(_, revoked)) => {
                assert_eq!(revoked, vec![rotated.access_token_hash]);
            }
            other => panic!("expected the grant to be revoked, got {other:?}"),
        }
        assert!(revoke_by_secret(&db, &issued.access_token)
            .await
            .unwrap()
            .is_empty());
        assert!(revoke_by_secret(&db, "eoa_unknown")
            .await
            .unwrap()
            .is_empty());

        // A client nobody ever signed in through is removed a week later; one
        // that was used stays.
        let unused = register_client(&db, "Unused", vec!["http://127.0.0.1:1/cb".into()], vec![])
            .await
            .unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE oauth_clients SET created_at = '2000-01-01T00:00:00Z'",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let fresh = register_client(&db, "Fresh", vec!["http://127.0.0.1:1/cb".into()], vec![])
            .await
            .unwrap();
        assert!(get_client(&db, &unused.client_id).await.unwrap().is_none());
        for kept in [&client.client_id, &fresh.client_id] {
            assert!(get_client(&db, kept).await.unwrap().is_some());
        }
    }
}
