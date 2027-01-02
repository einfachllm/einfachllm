//! Admin-surface authentication and principal resolution.
//!
//! From a verified admin-session cookie, the master-key
//! bearer, or a scoped operator token, resolve the authorization
//! [`Principal`](crate::rbac::Principal) a later task's routes will gate
//! their endpoints with — `require_permission` answers 401 (not
//! authenticated), 403 (missing permission, audited as
//! `authz.denied.<permission>`) or hands the principal to the handler.
//!
//! Identity is derived from the verified session/token, never from
//! client-supplied fields. User subjects resolve from `users` +
//! `team_membership` (the DB owns tenancy) through a 30 s per-pod TTL cache,
//! and operator tokens from `operator_tokens`
//! (SHA-256 hashed, expiry checked, revoked never served).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use axum::response::IntoResponse;

use crate::audit::Audit;
use crate::auth::Db;
use crate::errors::detail_response;
use crate::rbac::ordered_custom_roles;
use crate::rbac::{
    compile_team_grants, grants_for_role, is_builtin_role, Grants, Permission, Principal,
    PrincipalKind,
};
use crate::session;

/// Environment variable the master key is read from.
pub const MASTER_KEY_ENV: &str = "EINFACHLLM_MASTER_KEY";

/// TTL for the per-pod user-principal cache: bounds how stale a role/team
/// change can be on a pod that did not serve the login. The default; the live value comes from
/// `settings.admin_principal_cache_ttl_seconds`.
pub const DEFAULT_PRINCIPAL_TTL: Duration = Duration::from_secs(30);

/// A missing or malformed `Authorization` header:
/// a 401 with this exact detail string.
pub fn extract_bearer(headers: &HeaderMap) -> Result<String, AdminAuthError> {
    const DETAIL: &str = "missing or malformed Authorization header";
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Err(AdminAuthError {
            status: StatusCode::UNAUTHORIZED,
            detail: DETAIL.to_owned(),
            unhandled: false,
        });
    };
    let Ok(value) = value.to_str() else {
        return Err(AdminAuthError {
            status: StatusCode::UNAUTHORIZED,
            detail: DETAIL.to_owned(),
            unhandled: false,
        });
    };
    // RFC 6750: the "Bearer" scheme name is case-insensitive, and so is the
    // gateway's check (`authorization.lower().startswith("bearer ")`) — any
    // casing the gateway accepts must authenticate here too.
    const PREFIX: &[u8] = b"bearer ";
    let bytes = value.as_bytes();
    if bytes.len() < PREFIX.len() || !bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return Err(AdminAuthError {
            status: StatusCode::UNAUTHORIZED,
            detail: DETAIL.to_owned(),
            unhandled: false,
        });
    }
    // The value after the seven-character prefix, untrimmed; the
    // prefix is pure ASCII, so the byte offset is a char boundary.
    Ok(value[PREFIX.len()..].to_owned())
}

/// The admin surface's input, gathered once per request from the process env
/// and the live snapshot.
#[derive(Clone, Default)]
pub struct AdminConfig {
    /// Empty when the deployment runs without a master key: then nothing
    /// authenticates as master.
    pub master_key: String,
    /// What sessions are signed with ([`crate::server_keys::server_key`]).
    pub server_key: String,
    /// `settings.custom_roles`, from the snapshot, in config order. Empty
    /// unless configured.
    pub custom_roles: crate::rbac::CustomRoles,
    /// The SCIM static token, present only when SCIM is enabled and
    /// configured; `None` means the `/scim/v2` surface answers 404.
    pub scim_token: Option<String>,
    /// The addresses the admin surface answers; empty = every address
    /// ([`crate::admin_access`]).
    pub allowed_ips: Vec<String>,
}

impl AdminConfig {
    /// Gather the config from the environment and the current snapshot.
    /// `custom_roles` keeps the snapshot's config order (the gateway's dict
    /// order), which validation reports errors in.
    pub fn from_snapshot(
        master_key: String,
        server_key: String,
        config: &crate::config::DpConfig,
    ) -> Self {
        Self {
            master_key,
            server_key,
            custom_roles: ordered_custom_roles(&config.custom_roles),
            scim_token: config.scim_token.clone(),
            allowed_ips: crate::admin_access::effective(&config.admin_allowed_ips),
        }
    }

    pub fn session_keys(&self) -> session::SessionKeys<'_> {
        session::SessionKeys {
            server: &self.server_key,
            master: &self.master_key,
        }
    }
}

/// Whether `presented` is the configured master key. Without one configured
/// nothing is, an empty value included.
pub fn is_master_key(configured: &str, presented: &str) -> bool {
    !configured.is_empty() && constant_time_eq(presented, configured)
}

/// An authorization failure: status and detail, before the error envelope is
/// rendered.
#[derive(Debug)]
pub struct AdminAuthError {
    pub status: StatusCode,
    pub detail: String,
    /// A backend failure (DB unreachable), not an auth verdict: a plain-text
    /// 500 with no audit row and no request id.
    pub unhandled: bool,
}

impl AdminAuthError {
    /// The response: the OpenAI-style envelope for real verdicts, the
    /// bare `Internal Server Error` for backend failures.
    pub fn to_response(&self, request_id: &str) -> Response {
        if self.unhandled {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response();
        }
        crate::errors::detail_response(self.status, &self.detail, request_id)
    }

    /// The backend-failure error: 500, no audit action.
    fn backend_failure() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            detail: String::new(),
            unhandled: true,
        }
    }
}

/// The value of one cookie this surface reads (`einfachllm_admin=<value>`; quoted values are
/// unquoted).
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    // Every `Cookie` header, not just the first: HTTP/2 allows a request to
    // carry several (RFC 9113 §8.2.3, and RFC 6265 §5.4 lets the server
    // concatenate them with `; `), and a client or proxy that splits them
    // must not hide the cookie this surface needs — a split-off session
    // cookie would authenticate nobody, and a split-off logout a no-op.
    // Each header is parsed on its own so a value containing `;`-separated
    // pairs stays intact either way.
    for raw in headers.get_all(axum::http::header::COOKIE) {
        // Lenient over the header as a whole: a sibling cookie another app set
        // on the same host — nameless, or with bytes outside visible ASCII —
        // must not hide this one, or a logout would revoke nothing.
        let raw = String::from_utf8_lossy(raw.as_bytes());
        for pair in raw.split(';') {
            let pair = pair.trim();
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            if key.trim() == name {
                let value = value.trim();
                return Some(
                    value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value)
                        .to_owned(),
                );
            }
        }
    }
    None
}

/// Assemble a user Principal, compiling custom-role grants from config
///.
///
/// `team_roles` maps every team the user belongs to → the role that applies
/// *inside* that team, or `None` for "the base role applies here". A per-team
/// role replaces the base role's `team`-scoped grants in that team; the base
/// role's `all` grants stay global and its `own` grants stay personal.
///
/// Builtin roles resolve through the static matrix inside
/// [`Principal::grants`]; a role defined in `settings.custom_roles` carries
/// its compiled grants on the principal. An unknown role (e.g. removed from
/// config after assignment) grants nothing — the session authenticates but
/// every permission is denied.
pub fn build_principal(
    user_id: &str,
    role: &str,
    team_roles: &BTreeMap<String, Option<String>>,
    custom_roles: &crate::rbac::CustomRoles,
) -> Principal {
    let custom_grants = if is_builtin_role(role) {
        None
    } else {
        grants_for_role(role, custom_roles)
    };
    let mut team_grants: BTreeMap<String, Grants> = BTreeMap::new();
    let mut reported_roles: BTreeMap<String, String> = BTreeMap::new();
    for (team_id, role) in team_roles {
        let Some(role) = role else {
            continue; // the base role already covers this team
        };
        // A named role replaces the base role in this team even when it grants
        // nothing: an empty custom role, or one deleted from config after it
        // was assigned (config validation rejects unknown names at load; this
        // is the belt-and-braces path). Skipping the entry would hand the base
        // role back — the grant ceiling (`membership_conferred`) already
        // counted the override alone, so that would be an escalation.
        let grants = grants_for_role(role, custom_roles).unwrap_or_default();
        team_grants.insert(team_id.clone(), compile_team_grants(&grants));
        reported_roles.insert(team_id.clone(), role.clone());
    }
    let mut teams: Vec<String> = team_roles.keys().cloned().collect();
    teams.sort();
    Principal {
        kind: PrincipalKind::User,
        user_id: Some(user_id.to_owned()),
        role: Some(role.to_owned()),
        teams,
        custom_grants,
        team_grants,
        team_roles: reported_roles,
    }
}

/// Per-pod TTL cache of resolved user principals: bounds how stale a role/team change can be on a
/// pod that did not serve the login. Only successful resolves are cached, so
/// a user deleted or disabled in the DB stops resolving within the TTL.
///
/// Each entry also carries the row's `session_revoked_at` (as an epoch, or
/// `None` when never revoked), so the cookie path can reject a revoked
/// session from the cache — no extra DB hit per request. A revocation lands
/// on a peer pod at latest when its entry expires; on SQLite (no cross-pod
/// notify) the TTL is the only backstop.
pub struct PrincipalCache {
    entries: RwLock<HashMap<String, CachedPrincipal>>,
    master_revoked_at: RwLock<Option<(Instant, Option<i64>)>>,
    /// Nanoseconds; settable, since a config reload that changes
    /// `admin_principal_cache_ttl_seconds` adopts the new TTL.
    ttl_nanos: AtomicU64,
    /// Bumped by every invalidation, like `KeyCache::generation`. A resolve
    /// that read the rows before a disable or a role change must not write
    /// that snapshot back afterwards — it would serve the authority the
    /// operator has just taken away for a whole TTL.
    generation: AtomicU64,
}

impl Default for PrincipalCache {
    fn default() -> Self {
        Self {
            entries: RwLock::default(),
            master_revoked_at: RwLock::default(),
            ttl_nanos: AtomicU64::new(DEFAULT_PRINCIPAL_TTL.as_nanos() as u64),
            generation: AtomicU64::new(0),
        }
    }
}

/// One cached resolve: the principal, when it expires, and the row's
/// `session_revoked_at` instant (`None` when never revoked).
type CachedPrincipal = (Instant, Principal, Option<i64>);

/// Like the gateway's caches: bounded, so many distinct users cannot grow the
/// map without bound.
const PRINCIPAL_CACHE_MAX_ENTRIES: usize = 10_000;

impl PrincipalCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// A cache with the deployment's TTL (`settings.admin_principal_cache_ttl_seconds`):
    /// how stale a role/team change may be on a pod that did not serve it.
    /// Zero disables caching — every admin request re-resolves.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            entries: RwLock::default(),
            master_revoked_at: RwLock::default(),
            ttl_nanos: AtomicU64::new(ttl.as_nanos() as u64),
            generation: AtomicU64::new(0),
        }
    }

    fn ttl(&self) -> Duration {
        Duration::from_nanos(self.ttl_nanos.load(Ordering::Relaxed))
    }

    /// Adopt a new TTL for entries cached from now on; the caller clears the
    /// existing ones.
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_nanos
            .store(ttl.as_nanos() as u64, Ordering::Relaxed);
    }

    async fn get(&self, user_id: &str) -> Option<(Principal, Option<i64>)> {
        if self.ttl().is_zero() {
            return None;
        }
        let entries = self.entries.read().await;
        let (expiry, principal, revoked_at) = entries.get(user_id)?;
        (*expiry > Instant::now()).then(|| (principal.clone(), *revoked_at))
    }

    /// The generation a resolve must quote back to `put`.
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Drop one user's entry: a role, membership
    /// or disable change must bite on this pod at once, not after the TTL.
    pub async fn invalidate(&self, user_id: &str) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.entries.write().await.remove(user_id);
    }

    /// Drop the cached master revocation instant (a master logout on this
    /// pod): master sessions re-read it on the next request.
    pub async fn invalidate_master(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        *self.master_revoked_at.write().await = None;
    }

    /// Drop every entry (a peer's `user.disable` / `tenancy.changed`).
    pub async fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.entries.write().await.clear();
        *self.master_revoked_at.write().await = None;
    }

    /// Cache the master row's revocation instant, under the same generation
    /// guard as `put`: a logout that landed while the read was in flight
    /// must not have its pre-logout value written back, or the session it
    /// revoked keeps authenticating for the whole TTL.
    async fn put_master(&self, revoked_at: Option<i64>, read_generation: u64) {
        let ttl = self.ttl();
        if ttl.is_zero() {
            return;
        }
        if self.generation.load(Ordering::Acquire) != read_generation {
            return;
        }
        let mut slot = self.master_revoked_at.write().await;
        if self.generation.load(Ordering::Acquire) != read_generation {
            return;
        }
        *slot = Some((Instant::now() + ttl, revoked_at));
    }

    async fn put(
        &self,
        user_id: String,
        principal: Principal,
        revoked_at: Option<i64>,
        read_generation: u64,
    ) {
        let ttl = self.ttl();
        if ttl.is_zero() {
            return;
        }
        if self.generation.load(Ordering::Acquire) != read_generation {
            return; // an invalidation raced the DB read; don't cache the stale row
        }
        let mut entries = self.entries.write().await;
        // Again under the lock: every invalidation bumps the generation
        // before taking it, so one that landed while we waited is visible
        // here. Without this, the invalidation would clear the map and this
        // insert would put the stale principal straight back.
        if self.generation.load(Ordering::Acquire) != read_generation {
            return;
        }
        // Sweep the expired entries at the cap, then shed arbitrary ones if
        // the map is genuinely full: a sweep alone frees nothing when every
        // entry is live, and the map would grow past the cap on every insert.
        if entries.len() >= PRINCIPAL_CACHE_MAX_ENTRIES {
            let now = Instant::now();
            entries.retain(|_, (expiry, _, _)| *expiry > now);
            while entries.len() >= PRINCIPAL_CACHE_MAX_ENTRIES {
                let victim = entries.keys().next().cloned().expect("non-empty map");
                entries.remove(&victim);
            }
        }
        entries.insert(user_id, (Instant::now() + ttl, principal, revoked_at));
    }
}

/// Resolve a verified subject: master from the config, users from the DB
/// (`resolve_principal_any`).
///
/// One path — the DB owns tenancy, so every user (seeded, admin-created,
/// SSO- or SCIM-provisioned) resolves from their row and membership rows. A
/// disabled user resolves to `None` — their session authenticates nothing.
pub async fn resolve_principal_any(
    subject: &str,
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
) -> Result<Option<Principal>, AdminAuthError> {
    Ok(resolve_principal_with_revoked(subject, db, admin, cache)
        .await?
        .0)
}

/// Like [`resolve_principal_any`], but also returns the row's
/// `session_revoked_at` (as an epoch, `None` when never revoked) so the
/// cookie path can reject sessions issued at or before the revocation
/// without a second query. The master subject carries the
/// `master_credential` row's instant instead (cached for the principal TTL,
/// same staleness bound as the user entries).
pub async fn resolve_principal_with_revoked(
    subject: &str,
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
) -> Result<(Option<Principal>, Option<i64>), AdminAuthError> {
    if subject == session::MASTER_SUBJECT {
        if admin.master_key.is_empty() {
            return Ok((None, None));
        }
        let revoked_at = master_revoked_at(db, cache)
            .await
            .map_err(|_| AdminAuthError::backend_failure())?;
        return Ok((Some(Principal::master()), revoked_at));
    }
    let Some(user_id) = subject.strip_prefix("u:") else {
        return Ok((None, None));
    };
    if let Some((principal, revoked_at)) = cache.get(user_id).await {
        return Ok((Some(principal), revoked_at));
    }

    // Captured before the read, quoted back to `put`: an invalidation in
    // between wins and the snapshot is dropped.
    let read_generation = cache.generation();
    let rows = user_rows(db, user_id)
        .await
        .map_err(|_| AdminAuthError::backend_failure())?;
    // Row 0 always exists when the user does (the LEFT JOIN's null side).
    let Some(first) = rows.first() else {
        return Ok((None, None));
    };
    if first.disabled {
        // Disabled resolves to nothing — but the row's revocation instant
        // still reports, so a session killed by the disable is rejected as
        // revoked rather than merely anonymous.
        return Ok((None, first.session_revoked_at));
    }
    let mut team_roles: BTreeMap<String, Option<String>> = BTreeMap::new();
    for row in &rows {
        if let Some(team_id) = &row.team_id {
            team_roles.insert(team_id.clone(), row.team_role.clone());
        }
    }
    let principal = build_principal(
        &first.user_id,
        &first.role,
        &team_roles,
        &admin.custom_roles,
    );
    cache
        .put(
            user_id.to_owned(),
            principal.clone(),
            first.session_revoked_at,
            read_generation,
        )
        .await;
    Ok((Some(principal), first.session_revoked_at))
}

struct UserRow {
    user_id: String,
    role: String,
    disabled: bool,
    team_id: Option<String>,
    team_role: Option<String>,
    session_revoked_at: Option<i64>,
}

const USER_SQL_BASE: &str = "SELECT u.id AS user_id, u.role, u.disabled, \
     m.team_id AS team_id, m.role AS team_role, ";

async fn user_rows(db: &Db, user_id: &str) -> Result<Vec<UserRow>, sqlx::Error> {
    // The revocation instant is rendered as text on both backends (SQLite
    // stores the naive string as it is; Postgres' timestamptz does not
    // decode into a String, so it is rendered with its offset).
    let (sql, bind): (String, &str) = match db {
        Db::Sqlite(_) => (
            format!(
                "{USER_SQL_BASE} u.session_revoked_at AS session_revoked_at \
                 FROM users u LEFT JOIN team_membership m ON m.user_id = u.id WHERE u.id = ?1"
            ),
            user_id,
        ),
        Db::Postgres(_) => (
            format!(
                "{USER_SQL_BASE} to_char(u.session_revoked_at AT TIME ZONE 'UTC', \
                 'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS session_revoked_at \
                 FROM users u LEFT JOIN team_membership m ON m.user_id = u.id WHERE u.id = $1"
            ),
            user_id,
        ),
    };
    let rows: Vec<Box<dyn UserRowBox>> = match db {
        Db::Sqlite(pool) => sqlx::query(crate::dbx::audited(&sql))
            .bind(bind)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| Box::new(r) as Box<dyn UserRowBox>)
            .collect(),
        Db::Postgres(pool) => sqlx::query(crate::dbx::audited(&sql))
            .bind(bind)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| Box::new(r) as Box<dyn UserRowBox>)
            .collect(),
    };
    Ok(rows.iter().map(|r| r.as_ref().to_row()).collect())
}

/// The `master_credential` row's `session_revoked_at` as an epoch (`None`
/// when never revoked or the row is absent), cached 30 s like the user
/// entries: a master logout lands on a peer pod at latest when the entry
/// expires, and no request pays a DB hit beyond today's level.
async fn master_revoked_at(db: &Db, cache: &PrincipalCache) -> Result<Option<i64>, sqlx::Error> {
    if !cache.ttl().is_zero() {
        if let Some((expiry, revoked_at)) = *cache.master_revoked_at.read().await {
            if expiry > Instant::now() {
                return Ok(revoked_at);
            }
        }
    }
    // Captured before the read and quoted back to the fill below.
    let read_generation = cache.generation();
    let (sqlite_sql, pg_sql) = (
        "SELECT session_revoked_at FROM master_credential WHERE id = 1",
        "SELECT to_char(session_revoked_at AT TIME ZONE 'UTC', \
          'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS session_revoked_at \
          FROM master_credential WHERE id = 1",
    );
    // The scalar itself is nullable (an existing, never-revoked row
    // carries NULL): decode `Option<String>` and flatten, or a present row
    // with a NULL column errors as UnexpectedNull and every master session
    // 500s.
    let raw: Option<Option<String>> = match db {
        Db::Sqlite(pool) => sqlx::query_scalar(sqlite_sql).fetch_optional(pool).await?,
        Db::Postgres(pool) => sqlx::query_scalar(pg_sql).fetch_optional(pool).await?,
    };
    let revoked_at = raw.flatten().as_deref().and_then(parse_revoked_epoch);
    cache.put_master(revoked_at, read_generation).await;
    Ok(revoked_at)
}

/// Read a `session_revoked_at` column back as epoch milliseconds. Both writers
/// store UTC (`ts_value`): SQLite keeps `YYYY-MM-DD HH:MM:SS[.ffffff]`,
/// Postgres is selected through `to_char` with `.US+00:00`. An unparseable
/// value reads as never revoked — only this binary writes the column.
pub fn parse_revoked_epoch(raw: &str) -> Option<i64> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(&text.replacen(' ', "T", 1)) {
        return Some(parsed.timestamp_millis());
    }
    let naive = text.replacen(' ', "T", 1);
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(parsed) = chrono::NaiveDateTime::parse_from_str(&naive, format) {
            return Some(parsed.and_utc().timestamp_millis());
        }
    }
    None
}

/// Erases the driver's row type so both backends map through one function.
trait UserRowBox: crate::auth::RowLike {
    fn to_row(&self) -> UserRow;
}

impl UserRowBox for sqlx::sqlite::SqliteRow {
    fn to_row(&self) -> UserRow {
        row_to_user(self)
    }
}

impl UserRowBox for sqlx::postgres::PgRow {
    fn to_row(&self) -> UserRow {
        row_to_user(self)
    }
}

fn row_to_user(row: &impl crate::auth::RowLike) -> UserRow {
    UserRow {
        user_id: row.string_("user_id"),
        role: row.string_("role"),
        disabled: row.bool_("disabled"),
        team_id: row.opt_string("team_id"),
        team_role: row.opt_string("team_role"),
        session_revoked_at: row
            .opt_string("session_revoked_at")
            .as_deref()
            .and_then(parse_revoked_epoch),
    }
}

/// What the request's session cookie established: a usable principal, a
/// revoked session (logout, disable or SCIM deprovision stamped
/// `session_revoked_at` at or after the cookie was issued — rejected with
/// its own audit action), or no session at all (fall through to the bearer
/// check, like an unsigned cookie).
pub enum CookieVerdict {
    Valid(Principal),
    Revoked,
    Anonymous,
}

/// Verify the cookie's signature and expiry, then compare its `issued_at`
/// (in epoch milliseconds) against the subject row's revocation instant. A
/// cookie issued at or before the revocation is dead (`issued_at_ms <=
/// revoked_at_ms`); anything after (a fresh login) still authenticates.
pub async fn check_cookie_session(
    cookie: &str,
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
) -> Result<CookieVerdict, AdminAuthError> {
    let Some((subject, issued_at_ms)) =
        session::verify_session_issued_ms(cookie, admin.session_keys(), None)
    else {
        return Ok(CookieVerdict::Anonymous);
    };
    let (principal, revoked_at_ms) = resolve_principal_with_revoked(&subject, db, admin, cache)
        .await
        .map_err(|_| AdminAuthError::backend_failure())?;
    // Revocation first: a session killed by a disable must read as revoked
    // even though its (disabled) subject no longer resolves to a principal.
    if revoked_at_ms.is_some_and(|revoked_at_ms| issued_at_ms <= revoked_at_ms) {
        return Ok(CookieVerdict::Revoked);
    }
    let Some(principal) = principal else {
        return Ok(CookieVerdict::Anonymous);
    };
    Ok(CookieVerdict::Valid(principal))
}

/// Whether the verified `subject`/`issued_at_ms` pair is revoked: the row
/// carries a `session_revoked_at` at or after the issue. Checked before and
/// independently of resolution, so a session killed by a disable reads as
/// revoked even though its subject no longer resolves.
pub async fn is_session_revoked(
    subject: &str,
    issued_at_ms: i64,
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
) -> Result<bool, AdminAuthError> {
    let (_, revoked_at_ms) = resolve_principal_with_revoked(subject, db, admin, cache)
        .await
        .map_err(|_| AdminAuthError::backend_failure())?;
    Ok(revoked_at_ms.is_some_and(|revoked_at_ms| issued_at_ms <= revoked_at_ms))
}

async fn operator_row(db: &Db, hashed: &str) -> Result<Option<OperatorRow>, sqlx::Error> {
    // Revoked and expired rows never resolve; the expiry is compared in SQL so
    // both backends' stored formats are handled by their own engines.
    let (sqlite_sql, pg_sql) = (
        "SELECT id, CAST(permissions AS TEXT) AS permissions, team_ids FROM operator_tokens \
         WHERE hashed_token = ?1 AND revoked = 0 \
         AND (expires_at IS NULL OR julianday(expires_at) >= julianday('now'))",
        "SELECT id, permissions::text AS permissions, team_ids FROM operator_tokens \
         WHERE hashed_token = $1 AND revoked = false \
         AND (expires_at IS NULL OR expires_at >= now())",
    );
    let row: Option<Box<dyn OperatorRowLike + '_>> = match db {
        Db::Sqlite(pool) => sqlx::query(sqlite_sql)
            .bind(hashed)
            .fetch_optional(pool)
            .await?
            .map(|r| Box::new(r) as _),
        Db::Postgres(pool) => sqlx::query(pg_sql)
            .bind(hashed)
            .fetch_optional(pool)
            .await?
            .map(|r| Box::new(r) as _),
    };
    Ok(row.as_deref().map(OperatorRow::from_row))
}

struct OperatorRow {
    id: String,
    permissions: Vec<Permission>,
    teams: Option<Vec<String>>,
}

impl OperatorRow {
    fn from_row(row: &dyn OperatorRowLike) -> OperatorRow {
        let permissions = row.string_("permissions");
        let permissions = serde_json::from_str::<Vec<String>>(&permissions).unwrap_or_default();
        OperatorRow {
            id: row.string_("id"),
            // A name the matrix does not know cannot pass the mint API; a
            // corrupted row skips it, and an unreadable team list reaches no
            // team.
            permissions: permissions
                .iter()
                .filter_map(|p| Permission::parse(p))
                .collect(),
            teams: row
                .opt_string("team_ids")
                .map(|raw| serde_json::from_str(&raw).unwrap_or_default()),
        }
    }
}

/// Both drivers' row types, mapped through one function.
trait OperatorRowLike: crate::auth::RowLike {}

impl OperatorRowLike for sqlx::sqlite::SqliteRow {}
impl OperatorRowLike for sqlx::postgres::PgRow {}

/// Whether the two strings are equal, without short-circuiting on the first
/// differing byte.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Whether an HTTP method is state-changing (anything other than GET, HEAD,
/// OPTIONS).
pub fn is_mutating_method(method: &axum::http::Method) -> bool {
    !matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

/// Same-site subdomain CSRF defense for cookie-authenticated mutations.
///
/// `SameSite=Strict` blocks cross-site requests, not same-site subdomains
/// (`evil.corp.example` → `llm.corp.example`). Requiring a non-CORS-safelisted
/// header (`X-Requested-With`) forces a CORS preflight from any other origin
/// (including same-site subdomains), which fails closed because `/admin/*`
/// emits no CORS allow headers. Rejecting an explicit non-same-origin
/// `Sec-Fetch-Site` header provides defense in depth.
pub fn check_cookie_csrf(headers: &HeaderMap) -> Result<(), &'static str> {
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return Err("cross-origin request rejected");
        }
    }
    let has_xrw = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.trim().is_empty());
    if !has_xrw {
        return Err("missing X-Requested-With header");
    }
    Ok(())
}

/// Resolve the authenticated admin-surface [`Principal`] (401 if none)
/// — `current_principal`.
///
/// Accepts a valid admin-session cookie (master, API-key, or SSO login) or
/// the master key as a bearer token; a bearer token with the operator prefix
/// resolves through `operator_tokens`. The cookie wins when both are
/// presented.
pub async fn current_principal(
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
) -> Result<Principal, AdminAuthError> {
    current_principal_with_source(db, admin, cache, headers, audit, request_id, path)
        .await
        .map(|(principal, _)| principal)
}

/// Like [`current_principal`], also returning `true` when the request was
/// authenticated via the browser session cookie (and `false` for Bearer auth).
pub async fn current_principal_with_source(
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
) -> Result<(Principal, bool), AdminAuthError> {
    let err = |status: StatusCode, detail: &str, action: Option<&str>| {
        if let Some(action) = action {
            audit.record(crate::audit::AuditEvent::new_error(
                "unknown".to_owned(),
                action.to_owned(),
                path.to_owned(),
                request_id.to_owned(),
            ));
        }
        AdminAuthError {
            status,
            detail: detail.to_owned(),
            unhandled: false,
        }
    };
    crate::admin_access::check(admin, headers, audit, request_id, path)?;
    if admin.server_key.is_empty() {
        return Err(AdminAuthError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            detail: "admin API disabled: master key not configured".to_owned(),
            unhandled: false,
        });
    }

    if let Some(cookie) = cookie_value(headers, session::COOKIE_NAME) {
        match check_cookie_session(&cookie, db, admin, cache).await {
            Ok(CookieVerdict::Valid(principal)) => return Ok((principal, true)),
            // A backend failure is a verdict of its own; a revoked session
            // is rejected with its own audit action (same 401 detail, so a
            // client cannot tell it from a missing session, but auditors
            // can). Anything else falls through to the bearer check, like
            // an unsigned cookie.
            Err(err) => return Err(err),
            Ok(CookieVerdict::Revoked) => {
                return Err(err(
                    StatusCode::UNAUTHORIZED,
                    "not authenticated",
                    Some("auth.session_revoked"),
                ));
            }
            Ok(CookieVerdict::Anonymous) => {}
        }
    }

    if let Ok(token) = extract_bearer(headers) {
        if is_master_key(&admin.master_key, &token) {
            return Ok((Principal::master(), false));
        }
        if token.starts_with("ein_op_") {
            let hashed = hex::encode(Sha256::digest(token.as_bytes()));
            // A DB failure is not an auth verdict: plain-text 500, no audit
            // row.
            let row = operator_row(db, &hashed)
                .await
                .map_err(|_| AdminAuthError::backend_failure())?;
            if let Some(operator) = row {
                return Ok((
                    Principal::operator(operator.id, &operator.permissions, operator.teams),
                    false,
                ));
            }
            // Its own audit action: an expired CI token must not read as an
            // attempt on the master key, or alerting on that signal is noise.
            return Err(err(
                StatusCode::UNAUTHORIZED,
                "invalid operator token",
                Some("auth.operator_token_invalid"),
            ));
        }
        // A bearer was presented but is not the master key: keep the
        // established audit action for a bad master credential.
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "invalid master key",
            Some("auth.master_invalid"),
        ));
    }

    Err(err(
        StatusCode::UNAUTHORIZED,
        "not authenticated",
        Some("auth.unauthenticated"),
    ))
}

/// Authenticate (401) and authorize `permission` (403) — `require_permission`.
///
/// Returns the [`Principal`] so the handler can read `scope_for` and restrict
/// its query to the granted scope (`all` / `team` / `own`). The decision
/// derives entirely from the verified session/token — never from
/// client-supplied fields. The 403 audit row is `authz.denied.<permission>`,
/// actor = the principal, target = the path.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
pub async fn require_permission(
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
    permission: Permission,
) -> Result<Principal, Response> {
    require_permission_with_source(
        db, admin, cache, headers, audit, request_id, path, permission,
    )
    .await
    .map(|(principal, _)| principal)
}

/// Like [`require_permission`], also returning whether authentication came
/// from a browser session cookie.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::result_large_err)]
pub async fn require_permission_with_source(
    db: &Db,
    admin: &AdminConfig,
    cache: &PrincipalCache,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
    permission: Permission,
) -> Result<(Principal, bool), Response> {
    let (principal, from_cookie) =
        current_principal_with_source(db, admin, cache, headers, audit, request_id, path)
            .await
            .map_err(|e| detail_response(e.status, &e.detail, request_id))?;
    if !principal.can(permission) {
        audit.record(crate::audit::AuditEvent::new_error(
            principal.actor(),
            format!("authz.denied.{}", permission.value()),
            path.to_owned(),
            request_id.to_owned(),
        ));
        return Err(detail_response(
            StatusCode::FORBIDDEN,
            &format!("missing permission '{}'", permission.value()),
            request_id,
        ));
    }
    Ok((principal, from_cookie))
}

/// Authenticate the SCIM client (the IdP's provisioning agent) —
/// `require_scim_token`.
///
/// 404 when SCIM is unconfigured or disabled — like the SSO routes, an
/// unconfigured deployment exposes nothing. The token is a dedicated machine
/// credential scoped to `/scim/v2`: deliberately not the master key and never
/// resolved to an RBAC Principal.
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
pub fn require_scim_token(
    admin: &AdminConfig,
    headers: &HeaderMap,
    audit: &Audit,
    request_id: &str,
    path: &str,
) -> Result<(), Response> {
    let Some(token) = admin.scim_token.as_deref() else {
        return Err(detail_response(
            StatusCode::NOT_FOUND,
            "SCIM is not configured",
            request_id,
        ));
    };
    let bearer =
        extract_bearer(headers).map_err(|e| detail_response(e.status, &e.detail, request_id))?;
    if !constant_time_eq(&bearer, token) {
        audit.record(crate::audit::AuditEvent {
            status: "error",
            actor: "unknown".to_owned(),
            action: "auth.scim_invalid".to_owned(),
            target: path.to_owned(),
            request_id: request_id.to_owned(),
            team_id: None,
            client_ip: None,
            detail: None,
        });
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid SCIM token",
            request_id,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit;
    use crate::rbac::Scope;
    use crate::session::{self, COOKIE_NAME, MASTER_SUBJECT};
    use axum::http::{header, HeaderValue};
    use sqlx::Row;
    use std::sync::Arc;

    const MASTER: &str = "bench-master";

    async fn db() -> sqlx::SqlitePool {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for ddl in [
            "CREATE TABLE users (id TEXT PRIMARY KEY, org_id TEXT, type TEXT, role TEXT, \
             disabled INTEGER NOT NULL DEFAULT 0, session_revoked_at TEXT)",
            "CREATE TABLE team_membership (team_id TEXT, user_id TEXT, role TEXT)",
            "CREATE TABLE operator_tokens (id TEXT PRIMARY KEY, name TEXT, hashed_token TEXT, \
             prefix TEXT, permissions TEXT, expires_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, team_ids TEXT)",
            "CREATE TABLE master_credential (id INTEGER PRIMARY KEY, session_revoked_at TEXT)",
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, \
             action TEXT NOT NULL, target TEXT NOT NULL, request_id TEXT, team_id TEXT, \
             ts DATETIME NOT NULL, prev_hash TEXT, row_hash TEXT, client_ip TEXT, detail TEXT)",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        pool
    }

    async fn insert_user(
        pool: &sqlx::SqlitePool,
        id: &str,
        role: &str,
        disabled: bool,
        teams: &[(&str, Option<&str>)],
    ) {
        sqlx::query("INSERT INTO users (id, org_id, type, role, disabled) VALUES (?1, 'org', 'human', ?2, ?3)")
            .bind(id)
            .bind(role)
            .bind(disabled)
            .execute(pool)
            .await
            .unwrap();
        for (team_id, team_role) in teams {
            sqlx::query("INSERT INTO team_membership (team_id, user_id, role) VALUES (?1, ?2, ?3)")
                .bind(team_id)
                .bind(id)
                .bind(team_role)
                .execute(pool)
                .await
                .unwrap();
        }
    }

    async fn insert_operator_token(
        pool: &sqlx::SqlitePool,
        id: &str,
        token: &str,
        permissions: &[&str],
        age: &str,
    ) {
        sqlx::query(
            "INSERT INTO operator_tokens (id, name, hashed_token, prefix, permissions, \
             expires_at, revoked) VALUES (?1, ?2, ?3, ?4, ?5, \
             datetime('now', ?6), 0)",
        )
        .bind(id)
        .bind(id)
        .bind(hex::encode(Sha256::digest(token.as_bytes())))
        .bind(token.get(..12).unwrap_or(token))
        .bind(serde_json::json!(permissions).to_string())
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }

    fn admin() -> AdminConfig {
        AdminConfig {
            master_key: MASTER.to_owned(),
            server_key: MASTER.to_owned(),
            ..AdminConfig::default()
        }
    }

    fn headers(pairs: &[(&str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.insert(
                axum::http::HeaderName::from_lowercase(name.as_bytes()).expect("header name"),
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        h
    }

    fn cookie_headers(cookie: &str, bearer: Option<&str>) -> HeaderMap {
        let mut pairs = vec![(header::COOKIE.as_str(), format!("{COOKIE_NAME}={cookie}"))];
        if let Some(bearer) = bearer {
            pairs.push((header::AUTHORIZATION.as_str(), format!("Bearer {bearer}")));
        }
        headers(&pairs)
    }

    #[test]
    fn cookie_value_reads_every_cookie_header_not_just_the_first() {
        // HTTP/2 lets a request carry several `Cookie` headers; the session
        // cookie may be in any of them.
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("theme=dark"));
        h.append(
            header::COOKIE,
            HeaderValue::from_static("einfachllm_sso_state=s1"),
        );
        h.append(
            header::COOKIE,
            HeaderValue::from_static("einfachllm_admin=abc"),
        );
        assert_eq!(cookie_value(&h, COOKIE_NAME).as_deref(), Some("abc"));
        assert_eq!(cookie_value(&h, "theme").as_deref(), Some("dark"));
        assert_eq!(cookie_value(&h, "missing"), None);
        // The first header naming the cookie wins (a request never carries
        // two live session cookies, and the first is the one a client sent).
        h.append(
            header::COOKIE,
            HeaderValue::from_static("einfachllm_admin=later"),
        );
        assert_eq!(cookie_value(&h, COOKIE_NAME).as_deref(), Some("abc"));
    }

    #[test]
    fn cookie_value_survives_odd_sibling_cookies() {
        let mut h = HeaderMap::new();
        // A nameless pair and non-ASCII bytes from another app on the host.
        h.insert(
            header::COOKIE,
            HeaderValue::from_bytes(
                b"junk; =bare; theme=caf\xc3\xa9; einfachllm_admin=\"v2.x\"; other=1",
            )
            .unwrap(),
        );
        assert_eq!(cookie_value(&h, COOKIE_NAME).as_deref(), Some("v2.x"));
        assert_eq!(cookie_value(&h, "missing"), None);
    }

    fn plain_headers(bearer: Option<&str>) -> HeaderMap {
        match bearer {
            Some(b) => headers(&[(header::AUTHORIZATION.as_str(), format!("Bearer {b}"))]),
            None => HeaderMap::new(),
        }
    }

    /// A sink over the shared scratch DB, so tests can assert its rows.
    async fn audit(pool: &sqlx::SqlitePool) -> Arc<Audit> {
        audit::start(Arc::new(Db::Sqlite(pool.clone())))
    }

    async fn resolve(
        pool: &sqlx::SqlitePool,
        cache: &PrincipalCache,
        a: &Arc<Audit>,
        h: &HeaderMap,
    ) -> Result<Principal, AdminAuthError> {
        current_principal(
            &Db::Sqlite(pool.clone()),
            &admin(),
            cache,
            h,
            a,
            "req-1",
            "/admin/api/keys",
        )
        .await
    }

    async fn audit_actions(pool: &sqlx::SqlitePool) -> Vec<String> {
        sqlx::query("SELECT action FROM audit_logs ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.get::<String, _>("action"))
            .collect()
    }

    /// RFC 6750 scheme names are case-insensitive and the gateway matches
    /// them that way; the token after the seven-character prefix is taken
    /// untrimmed, so a doubled space stays part of the credential.
    #[test]
    fn the_bearer_scheme_is_matched_case_insensitively() {
        for scheme in ["Bearer", "bearer", "BEARER", "bEaReR"] {
            let h = headers(&[(header::AUTHORIZATION.as_str(), format!("{scheme} tok-1"))]);
            assert_eq!(extract_bearer(&h).unwrap(), "tok-1", "{scheme}");
        }
        let doubled = headers(&[(header::AUTHORIZATION.as_str(), "Bearer  tok-1".to_owned())]);
        assert_eq!(extract_bearer(&doubled).unwrap(), " tok-1");
        for bad in ["Bearer", "Basic tok-1", "bearertok-1", ""] {
            let h = headers(&[(header::AUTHORIZATION.as_str(), bad.to_owned())]);
            assert_eq!(
                extract_bearer(&h).unwrap_err().status,
                StatusCode::UNAUTHORIZED,
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn master_cookie_survives_an_unrevoked_master_row() {
        // A migrated TOTP enrollment: the row exists, session_revoked_at is
        // NULL. Decoding the column as non-nullable 500d every master
        // session here; the cookie must keep resolving.
        let pool = db().await;
        sqlx::query("INSERT INTO master_credential (id) VALUES (1)")
            .execute(&pool)
            .await
            .unwrap();
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let cookie = session::issue_session(MASTER, MASTER_SUBJECT, None);
        let p = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        assert_eq!(p.kind, PrincipalKind::Master);
    }

    #[tokio::test]
    async fn master_cookie_stamped_revoked_is_rejected_with_its_action() {
        let pool = db().await;
        let cookie = session::issue_session(MASTER, MASTER_SUBJECT, None);
        let stamped = chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S%.6f")
            .to_string();
        sqlx::query("INSERT INTO master_credential (id, session_revoked_at) VALUES (1, ?1)")
            .bind(&stamped)
            .execute(&pool)
            .await
            .unwrap();
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail, "not authenticated");
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    #[tokio::test]
    async fn master_bearer_and_master_cookie_resolve_master() {
        let pool = db().await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let bearer = resolve(&pool, &cache, &a, &plain_headers(Some(MASTER)))
            .await
            .unwrap();
        assert_eq!(bearer.kind, PrincipalKind::Master);
        let cookie = session::issue_session(MASTER, MASTER_SUBJECT, None);
        let via_cookie = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        assert_eq!(via_cookie.kind, PrincipalKind::Master);
    }

    #[tokio::test]
    async fn missing_master_key_disables_the_admin_surface() {
        let pool = db().await;
        let cache = PrincipalCache::new();
        let mut cfg = admin();
        cfg.master_key = String::new();
        cfg.server_key = String::new();
        let audit = audit(&pool).await;
        let err = current_principal(
            &Db::Sqlite(pool.clone()),
            &cfg,
            &cache,
            &plain_headers(Some(MASTER)),
            &audit,
            "req",
            "/x",
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(err.detail.contains("master key not configured"));
    }

    #[tokio::test]
    async fn user_cookie_resolves_role_teams_and_team_grant_drop_rule() {
        let pool = db().await;
        // A user whose membership carries `admin` (rows written before the
        // write-time check): the drop rule must neutralise it at resolution.
        insert_user(&pool, "u1", "member", false, &[("platform", Some("admin"))]).await;
        let cache = PrincipalCache::new();
        let cookie = session::issue_session(MASTER, "u:u1", None);
        let a = audit(&pool).await;
        let p = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        assert_eq!(p.kind, PrincipalKind::User);
        assert_eq!(p.role.as_deref(), Some("member"));
        assert_eq!(p.teams, vec!["platform".to_string()]);
        // keys:write from the per-team role survives, narrowed to the team.
        assert_eq!(
            p.grants_in_team("platform").get(&Permission::KeysWrite),
            Some(&Scope::Team)
        );
        // config:write / tenancy:write / reload:write were dropped, not collapsed.
        assert!(!p.can(Permission::ConfigWrite));
        assert!(!p.can(Permission::TenancyWrite));
        assert!(!p.can(Permission::ReloadWrite));
        // The base member grant still applies.
        assert_eq!(p.scope_for(Permission::KeysWrite), Some(Scope::Team));
    }

    #[tokio::test]
    async fn unknown_role_in_a_membership_confers_nothing() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[("platform", Some("ghost"))]).await;
        let cache = PrincipalCache::new();
        let cookie = session::issue_session(MASTER, "u:u1", None);
        let a = audit(&pool).await;
        let p = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        assert_eq!(
            p.team_roles.get("platform").map(String::as_str),
            Some("ghost")
        );
        assert!(!p.can(Permission::ConfigWrite));
        // ... but the base role still applies.
        assert!(p.can(Permission::CatalogRead));
    }

    #[tokio::test]
    async fn disabled_and_unknown_user_cookies_authenticate_nothing() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", true, &[]).await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        for subject in ["u:u1", "u:missing"] {
            let cookie = session::issue_session(MASTER, subject, None);
            let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert_eq!(err.detail, "not authenticated");
        }
        // An anonymous request fails with the same action: the session
        // authenticates nothing.
        let err = resolve(&pool, &cache, &a, &HeaderMap::new())
            .await
            .unwrap_err();
        assert_eq!(err.detail, "not authenticated");
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.unauthenticated"; 3]);
    }

    #[tokio::test]
    async fn operator_tokens_resolve_scoped_and_fail_closed() {
        let pool = db().await;
        insert_operator_token(&pool, "op1", "ein_op_good", &["keys:read"], "+30 days").await;
        insert_operator_token(&pool, "op2", "ein_op_old", &["keys:read"], "-1 day").await;
        insert_operator_token(&pool, "op3", "ein_op_dead", &["keys:read"], "+30 days").await;
        sqlx::query("UPDATE operator_tokens SET revoked = 1 WHERE id = 'op3'")
            .execute(&pool)
            .await
            .unwrap();
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;

        let p = resolve(&pool, &cache, &a, &plain_headers(Some("ein_op_good")))
            .await
            .unwrap();
        assert_eq!(p.kind, PrincipalKind::Operator);
        assert_eq!(p.actor(), "operator:op1");
        assert!(p.can(Permission::KeysRead));
        assert!(!p.can(Permission::KeysWrite));

        for token in ["ein_op_old", "ein_op_dead"] {
            let err = resolve(&pool, &cache, &a, &plain_headers(Some(token)))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert_eq!(err.detail, "invalid operator token");
        }
        // Both failures audit as their own action, never as a master attempt.
        a.drain().await;
        assert_eq!(
            audit_actions(&pool).await,
            vec!["auth.operator_token_invalid"; 2]
        );
    }

    #[tokio::test]
    async fn bad_bearers_and_anonymous_requests_fail_with_their_actions() {
        let pool = db().await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        for (bearer, action, detail) in [
            (
                Some("ein_nope"),
                "auth.master_invalid",
                "invalid master key",
            ),
            (None, "auth.unauthenticated", "not authenticated"),
        ] {
            let err = resolve(&pool, &cache, &a, &plain_headers(bearer))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED);
            assert_eq!(err.detail, detail);
            a.drain().await;
            assert_eq!(audit_actions(&pool).await.last(), Some(&action.to_string()));
        }
    }

    #[tokio::test]
    async fn the_cookie_wins_over_a_junk_bearer_like_the_gateway() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let cookie = session::issue_session(MASTER, "u:u1", None);
        let a = audit(&pool).await;
        let p = resolve(
            &pool,
            &cache,
            &a,
            &cookie_headers(&cookie, Some("ein_nope")),
        )
        .await
        .unwrap();
        assert_eq!(p.kind, PrincipalKind::User);
    }

    #[tokio::test]
    async fn require_permission_draws_the_403_boundary_and_audits_it() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let cookie = session::issue_session(MASTER, "u:u1", None);
        let h = cookie_headers(&cookie, None);
        let a = audit(&pool).await;
        let _ = cache;
        let cache = PrincipalCache::new();

        // The member base role holds catalog:read at `all` and keys:write at
        // `own`, but not users:write.
        let p = require_permission(
            &Db::Sqlite(pool.clone()),
            &admin(),
            &cache,
            &h,
            &a,
            "req-2",
            "/admin/api/users",
            Permission::UsersWrite,
        )
        .await
        .unwrap_err();
        let (status, body) = (
            p.status(),
            axum::body::to_bytes(p.into_body(), 1 << 16).await.unwrap(),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&body).contains("missing permission 'users:write'"));
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["authz.denied.users:write"]);

        let p = require_permission(
            &Db::Sqlite(pool.clone()),
            &admin(),
            &cache,
            &h,
            &a,
            "req-3",
            "/admin/api/model-catalog",
            Permission::CatalogRead,
        )
        .await
        .unwrap();
        assert_eq!(p.actor(), "user:u1");
    }

    #[tokio::test]
    async fn scim_token_gate_behaves_like_the_dependency() {
        let pool = db().await;
        let _cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let mut cfg = admin();
        cfg.scim_token = Some("a-long-scim-token-value".to_owned());

        // Unconfigured: 404, nothing exposed.
        let err = require_scim_token(
            &admin(),
            &plain_headers(Some("x")),
            &a,
            "req",
            "/scim/v2/Users",
        )
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::NOT_FOUND);

        for (bearer, ok) in [
            ("a-long-scim-token-value", true),
            ("a-long-scim-token-valu", false),
            ("", false),
        ] {
            let outcome = require_scim_token(
                &cfg,
                &plain_headers(Some(bearer)),
                &a,
                "req",
                "/scim/v2/Users",
            );
            assert_eq!(outcome.is_ok(), ok, "{bearer:?}");
        }
        let malformed =
            require_scim_token(&cfg, &HeaderMap::new(), &a, "req", "/scim/v2/Users").unwrap_err();
        assert_eq!(malformed.status(), StatusCode::UNAUTHORIZED);
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.scim_invalid"; 2]);
    }

    fn epoch_text(secs: i64) -> String {
        chrono::DateTime::from_timestamp(secs, 0)
            .expect("epoch")
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    }

    async fn revoke_user(pool: &sqlx::SqlitePool, user_id: &str, at_secs: i64) {
        sqlx::query("UPDATE users SET session_revoked_at = ?1 WHERE id = ?2")
            .bind(epoch_text(at_secs))
            .bind(user_id)
            .execute(pool)
            .await
            .unwrap();
    }

    #[test]
    fn revoked_instants_parse_from_both_backends_stored_forms() {
        // SQLite's naive string and Postgres' to_char rendering with offset.
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 3, 1)
            .expect("date")
            .and_hms_opt(12, 0, 0)
            .expect("time")
            .and_utc()
            .timestamp_millis();
        assert_eq!(parse_revoked_epoch("2026-03-01 12:00:00"), Some(expected));
        assert_eq!(
            parse_revoked_epoch("2026-03-01 12:00:00.500000"),
            Some(expected + 500)
        );
        assert_eq!(
            parse_revoked_epoch("2026-03-01T12:00:00.500000+00:00"),
            Some(expected + 500)
        );
        assert_eq!(parse_revoked_epoch(""), None);
        assert_eq!(parse_revoked_epoch("not-a-timestamp"), None);
    }

    #[tokio::test]
    async fn a_cookie_issued_at_or_before_the_revocation_is_rejected() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        // Revoked exactly at the issue instant (the boundary): dead, with
        // its own audit action but the same 401 detail (a client cannot
        // tell it from a missing session).
        let issued = chrono::Utc::now().timestamp() - 3600;
        revoke_user(&pool, "u1", issued).await;
        for issued_at in [issued - 1, issued] {
            let cookie = session::issue_session(MASTER, "u:u1", Some(issued_at));
            let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{issued_at}");
            assert_eq!(err.detail, "not authenticated");
        }
        // Issued after the revocation (a fresh login): valid.
        let fresh = session::issue_session(MASTER, "u:u1", None);
        let p = resolve(&pool, &cache, &a, &cookie_headers(&fresh, None))
            .await
            .unwrap();
        assert_eq!(p.actor(), "user:u1");
        a.drain().await;
        assert_eq!(
            audit_actions(&pool).await,
            vec!["auth.session_revoked", "auth.session_revoked"]
        );
    }

    #[tokio::test]
    async fn a_session_killed_by_a_disable_reads_as_revoked_not_anonymous() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let issued = chrono::Utc::now().timestamp() - 3600;
        let cookie = session::issue_session(MASTER, "u:u1", Some(issued));
        // The disable path stamps the revocation alongside the flag.
        sqlx::query("UPDATE users SET disabled = 1, session_revoked_at = ?1 WHERE id = 'u1'")
            .bind(epoch_text(issued + 1800))
            .execute(&pool)
            .await
            .unwrap();
        let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail, "not authenticated");
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    #[tokio::test]
    async fn the_revocation_check_rides_the_cache_without_a_db_hit() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        // First resolve caches the row (never revoked).
        let issued = chrono::Utc::now().timestamp() - 3600;
        let cookie = session::issue_session(MASTER, "u:u1", Some(issued));
        resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        // A revocation stamped afterwards is stale on this pod until the
        // 30 s entry expires: the cached resolve still serves.
        revoke_user(&pool, "u1", issued + 1800).await;
        resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        // A pod without the entry (or past the TTL) re-reads and rejects.
        let cold = PrincipalCache::new();
        let err = resolve(&pool, &cold, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    #[tokio::test]
    async fn a_zero_ttl_disables_the_cache() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::with_ttl(Duration::ZERO);
        let a = audit(&pool).await;
        let issued = chrono::Utc::now().timestamp() - 3600;
        let cookie = session::issue_session(MASTER, "u:u1", Some(issued));
        resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        // No stale entry survives: a revocation stamped afterwards is
        // visible on the very next request.
        revoke_user(&pool, "u1", issued + 1800).await;
        let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    #[tokio::test]
    async fn set_ttl_applies_to_entries_cached_from_now_on() {
        let pool = db().await;
        insert_user(&pool, "u1", "member", false, &[]).await;
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let issued = chrono::Utc::now().timestamp() - 3600;
        let cookie = session::issue_session(MASTER, "u:u1", Some(issued));
        // A reload that disables the cache: existing entries were cleared by
        // the caller, new resolves must not stick.
        cache.set_ttl(Duration::ZERO);
        cache.clear().await;
        resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap();
        revoke_user(&pool, "u1", issued + 1800).await;
        let err = resolve(&pool, &cache, &a, &cookie_headers(&cookie, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    #[tokio::test]
    async fn master_sessions_revoke_through_the_master_row() {
        let pool = db().await;
        sqlx::query("INSERT INTO master_credential (id, session_revoked_at) VALUES (1, NULL)")
            .execute(&pool)
            .await
            .unwrap();
        let cache = PrincipalCache::new();
        let a = audit(&pool).await;
        let issued = chrono::Utc::now().timestamp() - 3600;
        let old = session::issue_session(MASTER, MASTER_SUBJECT, Some(issued));
        resolve(&pool, &cache, &a, &cookie_headers(&old, None))
            .await
            .unwrap();
        sqlx::query("UPDATE master_credential SET session_revoked_at = ?1 WHERE id = 1")
            .bind(epoch_text(issued))
            .execute(&pool)
            .await
            .unwrap();
        // The entry this pod cached still reads "never revoked": stale for
        // up to 30 s, like the user entries.
        resolve(&pool, &cache, &a, &cookie_headers(&old, None))
            .await
            .unwrap();
        cache.invalidate_master().await;
        let err = resolve(&pool, &cache, &a, &cookie_headers(&old, None))
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.detail, "not authenticated");
        // A session minted after the revocation still authenticates.
        let fresh = session::issue_session(MASTER, MASTER_SUBJECT, None);
        let p = resolve(&pool, &cache, &a, &cookie_headers(&fresh, None))
            .await
            .unwrap();
        assert_eq!(p.kind, PrincipalKind::Master);
        a.drain().await;
        assert_eq!(audit_actions(&pool).await, vec!["auth.session_revoked"]);
    }

    fn principal_for(user_id: &str) -> Principal {
        Principal {
            kind: PrincipalKind::User,
            user_id: Some(user_id.to_owned()),
            role: Some("member".to_owned()),
            ..Principal::default()
        }
    }

    #[tokio::test]
    async fn an_invalidation_racing_a_resolve_is_not_written_back() {
        let cache = PrincipalCache::new();
        // What a resolve does: read the generation, read the rows, put. The
        // invalidation lands in between — the snapshot is already stale.
        let read_generation = cache.generation();
        cache.invalidate("alice").await;
        cache
            .put(
                "alice".to_owned(),
                principal_for("alice"),
                None,
                read_generation,
            )
            .await;
        assert!(cache.get("alice").await.is_none());
        // Without a racing invalidation the same sequence does cache.
        let read_generation = cache.generation();
        cache
            .put(
                "alice".to_owned(),
                principal_for("alice"),
                None,
                read_generation,
            )
            .await;
        assert!(cache.get("alice").await.is_some());
        // `clear` and `invalidate_master` guard the same way.
        for drop_it in [0u8, 1] {
            let read_generation = cache.generation();
            if drop_it == 0 {
                cache.clear().await;
            } else {
                cache.invalidate_master().await;
            }
            cache
                .put(
                    "bob".to_owned(),
                    principal_for("bob"),
                    None,
                    read_generation,
                )
                .await;
            assert!(cache.get("bob").await.is_none(), "drop_it={drop_it}");
        }
    }

    #[tokio::test]
    async fn an_invalidation_racing_the_write_lock_is_not_written_back() {
        // The narrow window the pre-lock check alone leaves open: the
        // resolve passes the check, then waits for the write lock while an
        // invalidation bumps the generation and clears the map. Held
        // deterministically by taking the lock first.
        let cache = Arc::new(PrincipalCache::new());
        let read_generation = cache.generation();
        let guard = cache.entries.write().await;
        let writer = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                cache
                    .put(
                        "alice".to_owned(),
                        principal_for("alice"),
                        None,
                        read_generation,
                    )
                    .await;
            })
        };
        // The put is now blocked on the lock. An invalidation bumps the
        // generation before it takes the lock, so the bump is visible to the
        // put once it gets in.
        while !writer.is_finished() {
            tokio::task::yield_now().await;
            if cache.generation.load(Ordering::Acquire) == read_generation {
                cache.generation.fetch_add(1, Ordering::AcqRel);
                break;
            }
        }
        drop(guard);
        writer.await.expect("writer");
        assert!(cache.get("alice").await.is_none());
    }

    #[tokio::test]
    async fn a_master_logout_racing_its_fill_is_not_written_back() {
        // The master revocation slot is filled from its own DB read; a
        // logout in flight must win it, or the session it revoked keeps
        // authenticating for the whole TTL.
        let cache = PrincipalCache::new();
        let read_generation = cache.generation();
        cache.invalidate_master().await;
        cache.put_master(None, read_generation).await;
        assert!(cache.master_revoked_at.read().await.is_none());
        // Uncontended, the same sequence does fill.
        let read_generation = cache.generation();
        cache.put_master(Some(42), read_generation).await;
        assert_eq!(
            cache.master_revoked_at.read().await.map(|(_, at)| at),
            Some(Some(42))
        );
    }

    #[tokio::test]
    async fn the_cache_stays_bounded_when_every_entry_is_live() {
        // A long TTL, so the expiry sweep frees nothing and only the shed
        // keeps the map at its cap.
        let cache = PrincipalCache::with_ttl(Duration::from_secs(3600));
        for i in 0..PRINCIPAL_CACHE_MAX_ENTRIES + 50 {
            let id = format!("u{i}");
            let generation = cache.generation();
            cache
                .put(id.clone(), principal_for(&id), None, generation)
                .await;
        }
        assert_eq!(
            cache.entries.read().await.len(),
            PRINCIPAL_CACHE_MAX_ENTRIES
        );
    }

    #[test]
    fn cookie_csrf_rejects_missing_header_and_same_site_subdomain() {
        let empty = HeaderMap::new();
        assert_eq!(
            check_cookie_csrf(&empty),
            Err("missing X-Requested-With header")
        );

        let mut ok = HeaderMap::new();
        ok.insert("x-requested-with", "einfachllm".parse().unwrap());
        assert_eq!(check_cookie_csrf(&ok), Ok(()));

        let mut same_origin = ok.clone();
        same_origin.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert_eq!(check_cookie_csrf(&same_origin), Ok(()));

        let mut same_site = ok.clone();
        same_site.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert_eq!(
            check_cookie_csrf(&same_site),
            Err("cross-origin request rejected")
        );

        let mut cross_site = ok.clone();
        cross_site.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert_eq!(
            check_cookie_csrf(&cross_site),
            Err("cross-origin request rejected")
        );
    }
}
