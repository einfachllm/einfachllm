//! Persistence for versioned policies (rate and tool-access kinds).
//!
//! Every write is one transaction. The invariants — at most one `active` and
//! one `draft` per policy — are enforced by partial unique indexes in the
//! schema, not only by the handlers here, so a race loses with a conflict
//! instead of leaving a policy with two active versions.

use chrono::{DateTime, Utc};

use super::{
    ActivePolicy, PolicyBody, PolicySnapshot, KIND_BUDGET, KIND_CACHE, KIND_LIMIT, KIND_TOOL_ACCESS,
};
use crate::auth::Db;
use crate::config::schema::{DefaultLimitPolicies, UNLIMITED_POLICY};
use crate::dbx::{self, Val};

#[derive(Debug)]
pub enum PolicyError {
    Db(sqlx::Error),
    NotFound(String),
    Conflict(String),
    Invalid(String),
}

impl From<sqlx::Error> for PolicyError {
    fn from(err: sqlx::Error) -> Self {
        PolicyError::Db(err)
    }
}

impl From<String> for PolicyError {
    fn from(detail: String) -> Self {
        PolicyError::Invalid(detail)
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Db(err) => write!(f, "database error: {err}"),
            PolicyError::NotFound(detail) => write!(f, "{detail}"),
            PolicyError::Conflict(detail) => write!(f, "{detail}"),
            PolicyError::Invalid(detail) => write!(f, "{detail}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct VersionRecord {
    pub version: i64,
    /// `draft` | `active` | `superseded` | `archived`.
    pub status: String,
    pub body: PolicyBody,
    pub hash: String,
    pub parent_version: Option<i64>,
    pub created_by: String,
    /// Rendered by the backend: SQLite's zoneless UTC string, Postgres'
    /// offset form. The admin layer parses it before it reaches JSON.
    pub created_at: String,
    pub activated_by: Option<String>,
    pub activated_at: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PolicyRecord {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: String,
    /// `None` for a policy authored by name; `import` / `custom` for the
    /// content-addressed budget policies the import or the UI's custom
    /// amount created.
    pub origin: Option<String>,
    pub active: Option<VersionRecord>,
    pub draft: Option<VersionRecord>,
}

/// `DateTime` columns travel as text, the way every admin read renders them:
/// SQLite's stored form as it is, Postgres formatted with its offset.
fn ts_select(is_postgres: bool, expr: &str, alias: &str) -> String {
    if is_postgres {
        format!(
            "to_char({expr} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS {alias}"
        )
    } else {
        format!("{expr} AS {alias}")
    }
}

fn version_sql(is_postgres: bool) -> String {
    format!(
        "SELECT version, status, body, hash, parent_version, created_by, \
         {} , activated_by, {} \
         FROM policy_versions",
        ts_select(is_postgres, "created_at", "created_at"),
        ts_select(is_postgres, "activated_at", "activated_at"),
    )
}

fn version_from_row(
    row: &dyn crate::auth::RowLike,
    kind: &str,
) -> Result<VersionRecord, PolicyError> {
    let raw = row.string_("body");
    let body = PolicyBody::parse(kind, &raw).map_err(PolicyError::Invalid)?;
    Ok(VersionRecord {
        version: row.opt_i64("version").unwrap_or(0),
        status: row.string_("status"),
        body,
        hash: row.string_("hash"),
        parent_version: row.opt_i64("parent_version"),
        created_by: row.string_("created_by"),
        created_at: row.string_("created_at"),
        activated_by: row.opt_string("activated_by"),
        activated_at: row.opt_string("activated_at"),
    })
}

fn policy_from_row(row: &dyn crate::auth::RowLike) -> PolicyRecord {
    PolicyRecord {
        id: row.string_("id"),
        kind: row.string_("kind"),
        name: row.string_("name"),
        description: row.opt_string("description"),
        created_by: row.string_("created_by"),
        created_at: row.string_("created_at"),
        origin: row.opt_string("origin"),
        active: None,
        draft: None,
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.is_unique_violation())
}

/// Every policy, in name order, with its active and draft versions.
pub async fn list(db: &Db) -> Result<Vec<PolicyRecord>, PolicyError> {
    let is_pg = matches!(db, Db::Postgres(_));
    let rows = dbx::all_rows_with(
        db,
        &format!(
            "SELECT id, kind, name, description, created_by, origin, {} FROM policies ORDER BY name",
            ts_select(is_pg, "created_at", "created_at")
        ),
        &[],
    )
    .await?;
    let mut policies: Vec<PolicyRecord> = rows
        .iter()
        .map(|row| policy_from_row(row.as_ref()))
        .collect();
    // `body` is a JSON column on Postgres; both dialects read it as text. The
    // version rows need their owning policy id and kind, which the shared
    // select does not carry, so this one spells the columns out.
    let attributed = dbx::all_rows_with(
        db,
        &format!(
            "SELECT v.policy_id, p.kind, v.version, v.status, v.body, v.hash, v.parent_version, \
             v.created_by, {}, v.activated_by, {} \
             FROM policy_versions v JOIN policies p ON p.id = v.policy_id \
             ORDER BY v.policy_id, v.version",
            ts_select(is_pg, "v.created_at", "created_at"),
            ts_select(is_pg, "v.activated_at", "activated_at"),
        ),
        &[],
    )
    .await?;
    let mut by_id: std::collections::HashMap<
        String,
        (Option<VersionRecord>, Option<VersionRecord>),
    > = std::collections::HashMap::new();
    for row in &attributed {
        let record = version_from_row(row.as_ref(), &row.string_("kind"))?;
        let slot = by_id.entry(row.string_("policy_id")).or_default();
        match record.status.as_str() {
            "active" => slot.0 = Some(record),
            "draft" => slot.1 = Some(record),
            _ => {}
        }
    }
    for policy in &mut policies {
        if let Some((active, draft)) = by_id.remove(&policy.id) {
            policy.active = active;
            policy.draft = draft;
        }
    }
    Ok(policies)
}

/// One policy with all of its versions, newest last.
pub async fn get(db: &Db, id: &str) -> Result<(PolicyRecord, Vec<VersionRecord>), PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let is_pg = tx.is_postgres();
    let row = tx
        .fetch_optional(
            &format!(
                "SELECT id, kind, name, description, created_by, origin, {} \
                 FROM policies WHERE id = ?",
                ts_select(is_pg, "created_at", "created_at")
            ),
            &[Val::str(id)],
        )
        .await?
        .ok_or_else(|| PolicyError::NotFound(format!("policy {id} not found")))?;
    let mut policy = policy_from_row(row.as_ref());
    let rows = tx
        .fetch_all(
            &format!(
                "{} WHERE policy_id = ? ORDER BY version",
                version_sql(is_pg)
            ),
            &[Val::str(id)],
        )
        .await?;
    tx.rollback().await;
    let versions: Vec<VersionRecord> = rows
        .iter()
        .map(|row| version_from_row(row.as_ref(), &policy.kind))
        .collect::<Result<_, _>>()?;
    for version in &versions {
        match version.status.as_str() {
            "active" => policy.active = Some(version.clone()),
            "draft" => policy.draft = Some(version.clone()),
            _ => {}
        }
    }
    Ok((policy, versions))
}

/// The active versions only, parsed for the request path.
pub async fn active(db: &Db) -> Result<Vec<ActivePolicy>, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let active = active_in(&mut tx).await;
    tx.rollback().await;
    active
}

async fn active_in(tx: &mut dbx::Tx) -> Result<Vec<ActivePolicy>, PolicyError> {
    let rows = tx
        .fetch_all(
            "SELECT p.id, p.kind, p.name, v.version, v.body FROM policies p \
             JOIN policy_versions v ON v.policy_id = p.id AND v.status = 'active' \
             ORDER BY p.name",
            &[],
        )
        .await?;
    rows.iter()
        .map(|row| {
            let body = PolicyBody::parse(&row.string_("kind"), &row.string_("body"))
                .map_err(PolicyError::Invalid)?;
            Ok(ActivePolicy {
                id: row.string_("id"),
                name: row.string_("name"),
                version: row.opt_i64("version").unwrap_or(0),
                body,
            })
        })
        .collect()
}

/// The policy revision: bumped by every activation/deactivation so reloads
/// notice a policy change the metadata version does not carry.
pub async fn revision(db: &Db) -> Result<i64, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let row = tx
        .fetch_optional("SELECT revision FROM policy_state WHERE id = 1", &[])
        .await?;
    tx.rollback().await;
    Ok(row
        .map(|row| row.opt_i64("revision").unwrap_or(0))
        .unwrap_or(0))
}

pub struct NewPolicy<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub body: &'a PolicyBody,
    pub actor: &'a str,
}

/// Create a policy with its first draft.
pub async fn create(
    db: &Db,
    new: NewPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<PolicyRecord, PolicyError> {
    new.body.validate()?;
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let created = tx
        .execute(
            &format!(
                "INSERT INTO policies (id, kind, name, description, created_by, created_at) \
                 VALUES (?, ?, ?, ?, ?, {ts})"
            ),
            &[
                Val::str(new.id),
                Val::str(new.body.kind()),
                Val::str(new.name),
                Val::opt_str(new.description),
                Val::str(new.actor),
                tx.ts_value(now),
            ],
        )
        .await;
    if let Err(err) = created {
        return if is_unique_violation(&err) {
            Err(PolicyError::Conflict(format!(
                "a policy named {} already exists",
                crate::textfmt::quote(new.name)
            )))
        } else {
            Err(PolicyError::from(err))
        };
    }
    tx.execute(
        &format!(
            "INSERT INTO policy_versions (policy_id, version, status, body, hash, parent_version, \
             created_by, created_at) VALUES (?, 1, 'draft', ?, ?, NULL, ?, {ts})"
        ),
        &[
            Val::str(new.id),
            Val::str(new.body.to_json()),
            Val::str(new.body.hash()),
            Val::str(new.actor),
            tx.ts_value(now),
        ],
    )
    .await?;
    // A new name is referenceable at once: the snapshot carries every name.
    bump_revision(&mut tx).await?;
    tx.commit().await?;
    let (policy, _) = get(db, new.id).await?;
    Ok(policy)
}

/// Create or update the single mutable draft. A new draft starts from the
/// next version number and records the active version as its parent. The
/// body must match the policy's kind.
pub async fn save_draft(
    db: &Db,
    id: &str,
    body: &PolicyBody,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<VersionRecord, PolicyError> {
    body.validate()?;
    let mut tx = dbx::begin(db).await?;
    let is_pg = tx.is_postgres();
    let ts = tx.ts_placeholder();
    let kind = tx
        .fetch_optional("SELECT kind FROM policies WHERE id = ?", &[Val::str(id)])
        .await?
        .map(|row| row.string_("kind"))
        .ok_or_else(|| PolicyError::NotFound(format!("policy {id} not found")))?;
    if kind != body.kind() {
        return Err(PolicyError::Invalid(format!(
            "policy {id} is a {kind} policy; the body must be a {kind} body"
        )));
    }
    let body_json = body.to_json();
    let hash = body.hash();
    let draft = tx
        .fetch_optional(
            "SELECT version FROM policy_versions WHERE policy_id = ? AND status = 'draft'",
            &[Val::str(id)],
        )
        .await?;
    let version = match draft {
        Some(row) => {
            let version = row.opt_i64("version").unwrap_or(0);
            tx.execute(
                &format!(
                    "UPDATE policy_versions SET body = ?, hash = ?, created_by = ?, \
                     created_at = {ts} WHERE policy_id = ? AND version = ? AND status = 'draft'"
                ),
                &[
                    Val::str(body_json),
                    Val::str(hash),
                    Val::str(actor),
                    tx.ts_value(now),
                    Val::str(id),
                    Val::OptI64(Some(version)),
                ],
            )
            .await?;
            version
        }
        None => {
            let next = tx
                .fetch_optional(
                    "SELECT CAST(COALESCE(MAX(version), 0) + 1 AS BIGINT) AS v \
                     FROM policy_versions WHERE policy_id = ?",
                    &[Val::str(id)],
                )
                .await?
                .map(|row| row.opt_i64("v").unwrap_or(1))
                .unwrap_or(1);
            let parent = tx
                .fetch_optional(
                    "SELECT version FROM policy_versions WHERE policy_id = ? AND status = 'active'",
                    &[Val::str(id)],
                )
                .await?
                .and_then(|row| row.opt_i64("version"));
            let inserted = tx
                .execute(
                    &format!(
                        "INSERT INTO policy_versions (policy_id, version, status, body, hash, \
                         parent_version, created_by, created_at) \
                         VALUES (?, ?, 'draft', ?, ?, ?, ?, {ts})"
                    ),
                    &[
                        Val::str(id),
                        Val::OptI64(Some(next)),
                        Val::str(body_json),
                        Val::str(hash),
                        Val::OptI64(parent),
                        Val::str(actor),
                        tx.ts_value(now),
                    ],
                )
                .await;
            match inserted {
                Ok(_) => next,
                Err(err) if is_unique_violation(&err) => {
                    return Err(PolicyError::Conflict(
                        "another draft was saved concurrently; reload and save again".to_owned(),
                    ))
                }
                Err(err) => return Err(PolicyError::from(err)),
            }
        }
    };
    // Read the row back so the caller renders exactly what was stored.
    let row = tx
        .fetch_optional(
            &format!("{} WHERE policy_id = ? AND version = ?", version_sql(is_pg)),
            &[Val::str(id), Val::OptI64(Some(version))],
        )
        .await?
        .ok_or_else(|| PolicyError::Db(sqlx::Error::RowNotFound))?;
    let record = version_from_row(row.as_ref(), &kind)?;
    tx.commit().await?;
    Ok(record)
}

/// Activate a version: the given one (a rollback) or the current draft.
/// The previous active version becomes `superseded`, never deleted.
pub async fn activate(
    db: &Db,
    id: &str,
    version: Option<i64>,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<VersionRecord, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let is_pg = tx.is_postgres();
    let ts = tx.ts_placeholder();
    let kind = tx
        .fetch_optional("SELECT kind FROM policies WHERE id = ?", &[Val::str(id)])
        .await?
        .map(|row| row.string_("kind"))
        .ok_or_else(|| PolicyError::NotFound(format!("policy {id} not found")))?;
    let target = match version {
        Some(version) => tx
            .fetch_optional(
                "SELECT version, status FROM policy_versions WHERE policy_id = ? AND version = ?",
                &[Val::str(id), Val::OptI64(Some(version))],
            )
            .await?
            .ok_or_else(|| PolicyError::NotFound(format!("policy {id} has no version {version}")))?,
        None => tx
            .fetch_optional(
                "SELECT version, status FROM policy_versions WHERE policy_id = ? AND status = 'draft'",
                &[Val::str(id)],
            )
            .await?
            .ok_or_else(|| PolicyError::Conflict("this policy has no draft to activate".to_owned()))?,
    };
    let target_version = target.opt_i64("version").unwrap_or(0);
    if target.string_("status") == "active" {
        return Err(PolicyError::Conflict(format!(
            "version {target_version} is already active"
        )));
    }
    // Re-validate what is stored: a draft written by an older binary must not
    // become active just because it was accepted once.
    let stored = tx
        .fetch_optional(
            "SELECT body FROM policy_versions WHERE policy_id = ? AND version = ?",
            &[Val::str(id), Val::OptI64(Some(target_version))],
        )
        .await?
        .ok_or_else(|| {
            PolicyError::NotFound(format!("policy {id} has no version {target_version}"))
        })?;
    let body = PolicyBody::parse(&kind, &stored.string_("body")).map_err(PolicyError::Invalid)?;
    body.validate()?;

    tx.execute(
        "UPDATE policy_versions SET status = 'superseded' \
         WHERE policy_id = ? AND status = 'active'",
        &[Val::str(id)],
    )
    .await?;
    let updated = tx
        .execute(
            &format!(
                "UPDATE policy_versions SET status = 'active', activated_by = ?, \
                 activated_at = {ts} WHERE policy_id = ? AND version = ? AND status != 'active'"
            ),
            &[
                Val::str(actor),
                tx.ts_value(now),
                Val::str(id),
                Val::OptI64(Some(target_version)),
            ],
        )
        .await;
    let updated = match updated {
        Ok(rows) => rows,
        Err(err) if is_unique_violation(&err) => {
            return Err(PolicyError::Conflict(
                "another activation won; reload and try again".to_owned(),
            ))
        }
        Err(err) => return Err(PolicyError::from(err)),
    };
    if updated != 1 {
        return Err(PolicyError::Conflict(
            "the version changed while activating; reload and try again".to_owned(),
        ));
    }
    bump_revision(&mut tx).await?;
    let row = tx
        .fetch_optional(
            &format!("{} WHERE policy_id = ? AND version = ?", version_sql(is_pg)),
            &[Val::str(id), Val::OptI64(Some(target_version))],
        )
        .await?
        .ok_or_else(|| PolicyError::Db(sqlx::Error::RowNotFound))?;
    let record = version_from_row(row.as_ref(), &kind)?;
    tx.commit().await?;
    Ok(record)
}

/// Take the active version out of service. It is archived, not deleted, and
/// the pointer stays empty so the policy enforces nothing until reactivated.
pub async fn deactivate(
    db: &Db,
    id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<(), PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let updated = tx
        .execute(
            &format!(
                "UPDATE policy_versions SET status = 'archived', activated_by = ?, \
                 activated_at = {ts} WHERE policy_id = ? AND status = 'active'"
            ),
            &[Val::str(actor), tx.ts_value(now), Val::str(id)],
        )
        .await?;
    if updated == 0 {
        return Err(PolicyError::Conflict(
            "this policy has no active version".to_owned(),
        ));
    }
    bump_revision(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

/// The database rows that name `name`: team, org, user and key references
/// and the scope defaults, as "team research (limit_policy)" descriptions.
/// A name is unique across kinds (`ux_policies_name`), so every reference
/// column is searched whatever the policy's kind. Revoked keys are not
/// counted: they serve nothing, and their stale name is harmless.
pub async fn references(db: &Db, name: &str) -> Result<Vec<String>, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let found = references_in(&mut tx, name).await?;
    tx.rollback().await;
    Ok(found)
}

async fn references_in(tx: &mut dbx::Tx, name: &str) -> Result<Vec<String>, sqlx::Error> {
    let mut found = Vec::new();
    let tables: [(&str, &str, &[&str]); 3] = [
        (
            "team",
            "teams",
            &[
                "limit_policy",
                "member_limit_policy",
                "budget_policy",
                "member_budget_policy",
                "tool_policy",
                "cache_policy",
            ],
        ),
        (
            "org",
            "organizations",
            &["limit_policy", "budget_policy", "tool_policy"],
        ),
        ("user", "users", &["tool_policy"]),
    ];
    for (label, table, columns) in tables {
        let filter = columns
            .iter()
            .map(|c| format!("{c} = ?"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let params: Vec<Val> = columns.iter().map(|_| Val::str(name)).collect();
        let sql = format!(
            "SELECT id, {} FROM {table} WHERE {filter} ORDER BY id",
            columns.join(", ")
        );
        for row in tx.fetch_all(&sql, &params).await? {
            for column in columns {
                if row.opt_string(column).as_deref() == Some(name) {
                    found.push(format!("{label} {} ({column})", row.string_("id")));
                }
            }
        }
    }
    for column in ["tool_policy", "cache_policy"] {
        let keys = tx
            .fetch_optional(
                &format!(
                    "SELECT CAST(count(*) AS TEXT) AS n FROM api_keys \
                     WHERE {column} = ? AND revoked = ?"
                ),
                &[Val::str(name), Val::Bool(false)],
            )
            .await?
            .map(|row| row.string_("n").parse::<i64>().unwrap_or(0))
            .unwrap_or(0);
        if keys > 0 {
            found.push(format!("{keys} key(s) ({column})"));
        }
    }
    for row in tx
        .fetch_all(
            "SELECT scope FROM policy_defaults WHERE policy = ? ORDER BY scope",
            &[Val::str(name)],
        )
        .await?
    {
        found.push(format!("the {} default", row.string_("scope")));
    }
    Ok(found)
}

/// Delete a policy and every version of it. Refused with a conflict while a
/// database row still names it — checked in the same transaction as the
/// delete, so a reference written meanwhile blocks it instead of dangling.
/// References in the published metadata (models, providers, MCP servers,
/// A2A agents) are the caller's to check: they live in the serving config.
pub async fn delete(db: &Db, id: &str) -> Result<PolicyRecord, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let is_pg = tx.is_postgres();
    let row = tx
        .fetch_optional(
            &format!(
                "SELECT id, kind, name, description, created_by, origin, {} \
                 FROM policies WHERE id = ?{}",
                ts_select(is_pg, "created_at", "created_at"),
                // On PostgreSQL an attachment holds the row FOR SHARE until
                // it commits: lock it before the reference check, so the
                // check sees every attachment that committed first and a
                // later one finds the row gone. SQLite serializes writers.
                if is_pg { " FOR UPDATE" } else { "" }
            ),
            &[Val::str(id)],
        )
        .await?
        .ok_or_else(|| PolicyError::NotFound(format!("policy {id} not found")))?;
    let policy = policy_from_row(row.as_ref());
    let used = references_in(&mut tx, &policy.name).await?;
    if !used.is_empty() {
        return Err(PolicyError::Conflict(in_use_message(&policy.name, &used)));
    }
    tx.execute(
        "DELETE FROM policy_versions WHERE policy_id = ?",
        &[Val::str(id)],
    )
    .await?;
    tx.execute("DELETE FROM policies WHERE id = ?", &[Val::str(id)])
        .await?;
    bump_revision(&mut tx).await?;
    tx.commit().await?;
    Ok(policy)
}

/// "policy x is still used by team a (limit_policy), … — detach it there
/// first"; at most ten entries are named.
pub fn in_use_message(name: &str, used: &[String]) -> String {
    const SHOWN: usize = 10;
    let mut list = used
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if used.len() > SHOWN {
        list.push_str(&format!(" and {} more", used.len() - SHOWN));
    }
    format!("policy {name} is still used by {list} — detach it there first")
}

pub(crate) async fn bump_revision(tx: &mut dbx::Tx) -> Result<(), sqlx::Error> {
    tx.execute(
        "UPDATE policy_state SET revision = revision + 1 WHERE id = 1",
        &[],
    )
    .await?;
    Ok(())
}

/// Every rate-policy name, whatever the status of its versions.
async fn names_in(tx: &mut dbx::Tx) -> Result<Vec<String>, sqlx::Error> {
    Ok(tx
        .fetch_all(
            "SELECT name FROM policies WHERE kind = ? ORDER BY name",
            &[Val::str(KIND_LIMIT)],
        )
        .await?
        .iter()
        .map(|row| row.string_("name"))
        .collect())
}

/// Every budget-policy name, whatever the status of its versions.
async fn budget_names_in(tx: &mut dbx::Tx) -> Result<Vec<String>, sqlx::Error> {
    Ok(tx
        .fetch_all(
            "SELECT name FROM policies WHERE kind = ? ORDER BY name",
            &[Val::str(KIND_BUDGET)],
        )
        .await?
        .iter()
        .map(|row| row.string_("name"))
        .collect())
}

/// Every cache-policy name, whatever the status of its versions.
async fn cache_names_in(tx: &mut dbx::Tx) -> Result<Vec<String>, sqlx::Error> {
    Ok(tx
        .fetch_all(
            "SELECT name FROM policies WHERE kind = ? ORDER BY name",
            &[Val::str(KIND_CACHE)],
        )
        .await?
        .iter()
        .map(|row| row.string_("name"))
        .collect())
}

/// Every tool-access-policy name, whatever the status of its versions.
async fn tool_access_names_in(tx: &mut dbx::Tx) -> Result<Vec<String>, sqlx::Error> {
    Ok(tx
        .fetch_all(
            "SELECT name FROM policies WHERE kind = ? ORDER BY name",
            &[Val::str(KIND_TOOL_ACCESS)],
        )
        .await?
        .iter()
        .map(|row| row.string_("name"))
        .collect())
}

async fn defaults_in(
    tx: &mut dbx::Tx,
) -> Result<(DefaultLimitPolicies, Option<String>), sqlx::Error> {
    let mut defaults = DefaultLimitPolicies::default();
    let mut tool_access = None;
    for row in tx
        .fetch_all("SELECT scope, policy FROM policy_defaults", &[])
        .await?
    {
        match row.string_("scope").as_str() {
            "member" => defaults.member = row.opt_string("policy"),
            "member_budget" => defaults.member_budget = row.opt_string("policy"),
            "tool_access" => tool_access = row.opt_string("policy"),
            _ => {}
        }
    }
    Ok((defaults, tool_access))
}

/// The scope defaults: the policy a key or member without its own
/// attachment inherits.
pub async fn defaults(db: &Db) -> Result<DefaultLimitPolicies, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let (defaults, _) = defaults_in(&mut tx).await?;
    tx.rollback().await;
    Ok(defaults)
}

/// Everything the serving snapshot reads, in one transaction so the active
/// set, the names and the defaults describe the same moment.
pub async fn snapshot(db: &Db) -> Result<PolicySnapshot, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let snapshot = snapshot_in(&mut tx).await;
    tx.rollback().await;
    snapshot
}

/// [`snapshot`] inside the caller's transaction, its own writes included.
pub async fn snapshot_in(tx: &mut dbx::Tx) -> Result<PolicySnapshot, PolicyError> {
    let active = active_in(tx).await?;
    let names = names_in(tx).await?;
    let tool_access_names = tool_access_names_in(tx).await?;
    let budget_names = budget_names_in(tx).await?;
    let cache_names = cache_names_in(tx).await?;
    let (defaults, tool_access_default) = defaults_in(tx).await?;
    Ok(PolicySnapshot {
        active,
        names,
        tool_access_names,
        budget_names,
        cache_names,
        defaults,
        tool_access_default,
    })
}

/// Check one scope default before it is written: it names an existing
/// policy of the scope's kind, never the reserved opt-out (no default means
/// the same). With `require_active` the policy must also have an active
/// version — an admin-set default that enforces nothing is refused, since it
/// would read as protection while admitting everything. The one-time config
/// import passes `false`: it writes the defaults in the same transaction that
/// imports the policies, and those are imported active.
async fn check_default(
    tx: &mut dbx::Tx,
    scope: &str,
    kind: &str,
    name: &str,
    require_active: bool,
) -> Result<(), PolicyError> {
    if name == UNLIMITED_POLICY {
        return Err(PolicyError::Invalid(format!(
            "the {scope} default cannot be {UNLIMITED_POLICY:?}; leave it empty instead"
        )));
    }
    let row = tx
        .fetch_optional(
            "SELECT p.id, (SELECT COUNT(*) FROM policy_versions v \
             WHERE v.policy_id = p.id AND v.status = 'active') AS active_versions \
             FROM policies p WHERE p.kind = ? AND p.name = ?",
            &[Val::str(kind), Val::str(name)],
        )
        .await?;
    let Some(row) = row else {
        let label = match kind {
            KIND_LIMIT => "limit_policy",
            KIND_BUDGET => "budget policy",
            _ => "tool_policy",
        };
        return Err(PolicyError::Invalid(format!(
            "the {scope} default references unknown {label} {}",
            crate::textfmt::quote(name)
        )));
    };
    if require_active && row.opt_i64("active_versions").unwrap_or(0) == 0 {
        return Err(PolicyError::Invalid(format!(
            "the {scope} default {} has no active version, so it would enforce nothing \
             — activate it first",
            crate::textfmt::quote(name)
        )));
    }
    Ok(())
}

/// Patch the rate scope defaults: `None` leaves a scope untouched,
/// `Some(None)` clears it, `Some(Some(name))` sets it. Only the scopes named
/// are written, each as its own row, so two concurrent patches of different
/// scopes cannot overwrite each other (a read-then-replace of the pair could).
/// Every named policy must have an active version ([`check_default`]).
/// Returns the stored pair after the write.
pub async fn patch_defaults(
    db: &Db,
    member: Option<Option<String>>,
    member_budget: Option<Option<String>>,
) -> Result<DefaultLimitPolicies, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    let scopes = [
        ("member", member, KIND_LIMIT),
        ("member_budget", member_budget, KIND_BUDGET),
    ];
    for (scope, value, kind) in &scopes {
        if let Some(Some(name)) = value {
            check_default(&mut tx, scope, kind, name, true).await?;
        }
    }
    // The retired key scope goes with any write, as `write_defaults` does.
    tx.execute("DELETE FROM policy_defaults WHERE scope = 'key'", &[])
        .await?;
    for (scope, value, _) in scopes {
        let Some(value) = value else { continue };
        tx.execute(
            "DELETE FROM policy_defaults WHERE scope = ?",
            &[Val::str(scope)],
        )
        .await?;
        if let Some(name) = value {
            tx.execute(
                "INSERT INTO policy_defaults (scope, policy) VALUES (?, ?)",
                &[Val::str(scope), Val::str(name)],
            )
            .await?;
        }
    }
    bump_revision(&mut tx).await?;
    let (stored, _) = defaults_in(&mut tx).await?;
    tx.commit().await?;
    Ok(stored)
}

pub(crate) async fn write_defaults(
    tx: &mut dbx::Tx,
    defaults: &DefaultLimitPolicies,
) -> Result<(), PolicyError> {
    for (scope, name, kind) in [
        ("member", &defaults.member, KIND_LIMIT),
        ("member_budget", &defaults.member_budget, KIND_BUDGET),
    ] {
        if let Some(name) = name {
            check_default(tx, scope, kind, name, false).await?;
        }
    }
    tx.execute(
        "DELETE FROM policy_defaults WHERE scope IN ('key', 'member', 'member_budget')",
        &[],
    )
    .await?;
    for (scope, name) in [
        ("member", &defaults.member),
        ("member_budget", &defaults.member_budget),
    ] {
        if let Some(name) = name {
            tx.execute(
                "INSERT INTO policy_defaults (scope, policy) VALUES (?, ?)",
                &[Val::str(scope), Val::str(name)],
            )
            .await?;
        }
    }
    Ok(())
}

/// Replace the `tool_access` scope default: the policy a caller without a
/// key or user attachment inherits. `None` clears it. The name must be a
/// tool-access policy with an active version; the reserved opt-out is not a
/// default.
pub async fn set_tool_access_default(
    db: &Db,
    name: Option<&str>,
) -> Result<Option<String>, PolicyError> {
    let mut tx = dbx::begin(db).await?;
    if let Some(name) = name {
        check_default(&mut tx, "tool_access", KIND_TOOL_ACCESS, name, true).await?;
    }
    tx.execute(
        "DELETE FROM policy_defaults WHERE scope = 'tool_access'",
        &[],
    )
    .await?;
    if let Some(name) = name {
        tx.execute(
            "INSERT INTO policy_defaults (scope, policy) VALUES ('tool_access', ?)",
            &[Val::str(name)],
        )
        .await?;
    }
    bump_revision(&mut tx).await?;
    let (_, stored) = defaults_in(&mut tx).await?;
    tx.commit().await?;
    Ok(stored)
}

/// Insert a policy whose first version is already active, inside the
/// caller's transaction — the one-time config imports.
pub(crate) async fn insert_active_in(
    tx: &mut dbx::Tx,
    new: NewPolicy<'_>,
    now: DateTime<Utc>,
) -> Result<(), PolicyError> {
    new.body.validate_values()?;
    let ts = tx.ts_placeholder();
    tx.execute(
        &format!(
            "INSERT INTO policies (id, kind, name, description, created_by, created_at) \
             VALUES (?, ?, ?, ?, ?, {ts})"
        ),
        &[
            Val::str(new.id),
            Val::str(new.body.kind()),
            Val::str(new.name),
            Val::opt_str(new.description),
            Val::str(new.actor),
            tx.ts_value(now),
        ],
    )
    .await?;
    tx.execute(
        &format!(
            "INSERT INTO policy_versions (policy_id, version, status, body, hash, parent_version, \
             created_by, created_at, activated_by, activated_at) \
             VALUES (?, 1, 'active', ?, ?, NULL, ?, {ts}, ?, {ts})"
        ),
        &[
            Val::str(new.id),
            Val::str(new.body.to_json()),
            Val::str(new.body.hash()),
            Val::str(new.actor),
            tx.ts_value(now),
            Val::str(new.actor),
            tx.ts_value(now),
        ],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::LimitBody;

    async fn db() -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        db
    }

    fn body(rpm: i64) -> LimitBody {
        LimitBody {
            rpm: Some(rpm),
            ..LimitBody::default()
        }
    }

    async fn create(db: &Db, id: &str, name: &str, rpm: i64) -> PolicyRecord {
        let body = body(rpm);
        create_policy(db, id, name, &body).await
    }

    async fn create_policy(db: &Db, id: &str, name: &str, body: &LimitBody) -> PolicyRecord {
        let body = PolicyBody::Rate(body.clone());
        let new = NewPolicy {
            id,
            name,
            description: None,
            body: &body,
            actor: "tester",
        };
        super::create(db, new, Utc::now()).await.expect("created")
    }

    #[tokio::test]
    async fn create_starts_with_one_draft_and_no_active_version() {
        let db = db().await;
        let policy = create(&db, "p1", "house", 10).await;
        assert_eq!(policy.name, "house");
        assert!(policy.active.is_none());
        let draft = policy.draft.expect("draft");
        assert_eq!(draft.version, 1);
        assert_eq!(draft.status, "draft");
        assert_eq!(draft.body.as_rate().unwrap().rpm, Some(10));
        assert_eq!(draft.created_by, "tester");
        // The new name is referenceable at once, so the snapshot reloads.
        assert_eq!(revision(&db).await.expect("revision"), 1);
        // Only the draft exists, so nothing is enforced yet.
        assert!(active(&db).await.expect("active").is_empty());
    }

    #[tokio::test]
    async fn activate_supersedes_the_previous_version_and_bumps_the_revision() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let first = activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("activated");
        assert_eq!((first.version, first.status.as_str()), (1, "active"));
        assert_eq!(revision(&db).await.expect("revision"), 2);
        let active_now = active(&db).await.expect("active");
        assert_eq!(active_now.len(), 1);
        assert_eq!(active_now[0].version, 1);

        // The next edit is a new version whose parent is the active one.
        let draft = save_draft(
            &db,
            "p1",
            &PolicyBody::Rate(body(20)),
            "tester2",
            Utc::now(),
        )
        .await
        .expect("draft");
        assert_eq!(draft.version, 2);
        assert_eq!(draft.parent_version, Some(1));

        let second = activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("activated");
        assert_eq!((second.version, second.status.as_str()), (2, "active"));
        assert_eq!(revision(&db).await.expect("revision"), 3);
        let (_, versions) = get(&db, "p1").await.expect("get");
        let statuses: Vec<(i64, &str)> = versions
            .iter()
            .map(|v| (v.version, v.status.as_str()))
            .collect();
        assert_eq!(statuses, [(1, "superseded"), (2, "active")]);
    }

    #[tokio::test]
    async fn a_saved_draft_is_updated_in_place_not_versioned_again() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let updated = save_draft(&db, "p1", &PolicyBody::Rate(body(5)), "tester", Utc::now())
            .await
            .expect("draft");
        assert_eq!(updated.version, 1);
        assert_eq!(updated.body.as_rate().unwrap().rpm, Some(5));
        let (_, versions) = get(&db, "p1").await.expect("get");
        assert_eq!(versions.len(), 1);
    }

    #[tokio::test]
    async fn a_rollback_reactivates_a_superseded_version() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("v1");
        save_draft(&db, "p1", &PolicyBody::Rate(body(20)), "tester", Utc::now())
            .await
            .expect("v2 draft");
        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("v2");
        let rolled_back = activate(&db, "p1", Some(1), "tester", Utc::now())
            .await
            .expect("rollback");
        assert_eq!(
            (rolled_back.version, rolled_back.status.as_str()),
            (1, "active")
        );
        let (_, versions) = get(&db, "p1").await.expect("get");
        assert_eq!(
            versions
                .iter()
                .map(|v| (v.version, v.status.as_str()))
                .collect::<Vec<_>>(),
            [(1, "active"), (2, "superseded")]
        );
        assert_eq!(revision(&db).await.expect("revision"), 4);
    }

    #[tokio::test]
    async fn activating_the_active_version_is_a_conflict() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("v1");
        let err = activate(&db, "p1", Some(1), "tester", Utc::now())
            .await
            .expect_err("already active");
        assert!(matches!(err, PolicyError::Conflict(_)), "{err}");
        assert_eq!(revision(&db).await.expect("revision"), 2);
    }

    #[tokio::test]
    async fn deactivate_archives_the_active_version_and_stops_enforcing_it() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("v1");
        deactivate(&db, "p1", "tester", Utc::now())
            .await
            .expect("deactivated");
        assert!(active(&db).await.expect("active").is_empty());
        assert_eq!(revision(&db).await.expect("revision"), 3);
        let (_, versions) = get(&db, "p1").await.expect("get");
        assert_eq!(versions[0].status, "archived");
        assert!(deactivate(&db, "p1", "tester", Utc::now()).await.is_err());
    }

    #[tokio::test]
    async fn a_duplicate_name_is_a_conflict_and_a_missing_policy_is_not_found() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let duplicate_body = PolicyBody::Rate(body(1));
        let duplicate = NewPolicy {
            id: "p2",
            name: "house",
            description: None,
            body: &duplicate_body,
            actor: "tester",
        };
        let err = super::create(&db, duplicate, Utc::now())
            .await
            .expect_err("duplicate");
        assert!(matches!(err, PolicyError::Conflict(_)), "{err}");
        let err = save_draft(
            &db,
            "nope",
            &PolicyBody::Rate(body(1)),
            "tester",
            Utc::now(),
        )
        .await
        .expect_err("missing");
        assert!(matches!(err, PolicyError::NotFound(_)), "{err}");
    }

    #[tokio::test]
    async fn an_invalid_body_is_rejected_before_any_row_is_written() {
        let db = db().await;
        let empty = PolicyBody::Rate(LimitBody::default());
        let new = NewPolicy {
            id: "p1",
            name: "house",
            description: None,
            body: &empty,
            actor: "tester",
        };
        let err = super::create(&db, new, Utc::now())
            .await
            .expect_err("invalid");
        assert!(matches!(err, PolicyError::Invalid(_)), "{err}");
        assert!(list(&db).await.expect("list").is_empty());
    }

    #[tokio::test]
    async fn patch_defaults_writes_only_the_scopes_it_names() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let budget = PolicyBody::Budget(crate::policy::budget::BudgetBody {
            windows: vec![crate::policy::budget::BudgetWindow {
                amount: 100.0,
                period: "calendar_month".to_owned(),
            }],
        });
        let new = NewPolicy {
            id: "b1",
            name: "tight",
            description: None,
            body: &budget,
            actor: "tester",
        };
        super::create(&db, new, Utc::now()).await.expect("budget");
        for id in ["p1", "b1"] {
            activate(&db, id, None, "tester", Utc::now())
                .await
                .expect("activated");
        }

        let stored = patch_defaults(&db, Some(Some("house".to_owned())), None)
            .await
            .expect("set rate");
        assert_eq!(stored.member.as_deref(), Some("house"));
        assert!(stored.member_budget.is_none());

        // Absent `member`: the rate default survives the budget write.
        let stored = patch_defaults(&db, None, Some(Some("tight".to_owned())))
            .await
            .expect("set budget");
        assert_eq!(stored.member.as_deref(), Some("house"));
        assert_eq!(stored.member_budget.as_deref(), Some("tight"));

        // Explicit clear of one leaves the other.
        let stored = patch_defaults(&db, Some(None), None)
            .await
            .expect("clear rate");
        assert!(stored.member.is_none());
        assert_eq!(stored.member_budget.as_deref(), Some("tight"));

        // A refused value writes nothing, including the scope that was valid.
        let err = patch_defaults(
            &db,
            Some(Some("house".to_owned())),
            Some(Some("ghost".to_owned())),
        )
        .await
        .expect_err("unknown budget");
        assert!(err.to_string().contains("ghost"), "{err}");
        let current = defaults(&db).await.expect("defaults");
        assert!(current.member.is_none());
        assert_eq!(current.member_budget.as_deref(), Some("tight"));
        assert!(
            patch_defaults(&db, None, Some(Some("unlimited".to_owned())))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn defaults_name_existing_active_policies_and_land_in_the_snapshot() {
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let err = patch_defaults(&db, Some(Some("ghost".to_owned())), None)
            .await
            .expect_err("unknown");
        assert!(err.to_string().contains("ghost"), "{err}");
        assert!(
            patch_defaults(&db, Some(Some("unlimited".to_owned())), None)
                .await
                .is_err()
        );

        // A draft-only policy is a known name but enforces nothing, so it is
        // refused as a default until it is activated.
        let err = patch_defaults(&db, Some(Some("house".to_owned())), None)
            .await
            .expect_err("draft only");
        assert!(matches!(err, PolicyError::Invalid(_)), "{err}");
        assert!(err.to_string().contains("no active version"), "{err}");
        assert!(defaults(&db).await.expect("defaults").member.is_none());

        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("activated");
        patch_defaults(&db, Some(Some("house".to_owned())), None)
            .await
            .expect("set");
        let snapshot = snapshot(&db).await.expect("snapshot");
        assert_eq!(snapshot.defaults.member.as_deref(), Some("house"));
        assert_eq!(snapshot.names, ["house"]);

        patch_defaults(&db, Some(None), Some(None))
            .await
            .expect("cleared");
        assert!(defaults(&db).await.expect("defaults").member.is_none());
    }

    /// A tool_access policy lives in the same tables, versions like a rate
    /// policy, and lands in the snapshot as its own kind.
    #[tokio::test]
    async fn a_tool_access_policy_versions_and_lands_in_the_snapshot() {
        use crate::policy::tool_access::{PatternSection, ToolAccessBody};
        let db = db().await;
        let ta_body = PolicyBody::ToolAccess(ToolAccessBody {
            servers: Some(PatternSection {
                allow: vec!["github".to_owned()],
                deny: vec![],
            }),
            tools: None,
            ..Default::default()
        });
        let new = NewPolicy {
            id: "ta1",
            name: "github-only",
            description: None,
            body: &ta_body,
            actor: "tester",
        };
        let policy = super::create(&db, new, Utc::now()).await.expect("created");
        assert_eq!(policy.kind, KIND_TOOL_ACCESS);
        assert_eq!(policy.draft.as_ref().unwrap().body, ta_body);
        // The rate name set does not carry it; the tool-access one does.
        let snap = snapshot(&db).await.expect("snapshot");
        assert!(snap.names.is_empty());
        assert_eq!(snap.tool_access_names, ["github-only"]);
        assert!(snap.active.is_empty());

        activate(&db, "ta1", None, "tester", Utc::now())
            .await
            .expect("activated");
        let snap = snapshot(&db).await.expect("snapshot");
        assert_eq!(snap.active.len(), 1);
        assert_eq!(snap.active[0].body, ta_body);

        // A rate body cannot be saved onto a tool_access policy.
        let err = save_draft(&db, "ta1", &PolicyBody::Rate(body(1)), "tester", Utc::now())
            .await
            .expect_err("kind mismatch");
        assert!(matches!(err, PolicyError::Invalid(_)), "{err}");
        // A tool_access draft updates in place, like a rate one.
        let edited = PolicyBody::ToolAccess(ToolAccessBody {
            servers: None,
            tools: Some(PatternSection {
                allow: vec!["github__*".to_owned()],
                deny: vec!["github__delete_*".to_owned()],
            }),
            ..Default::default()
        });
        let draft = save_draft(&db, "ta1", &edited, "tester", Utc::now())
            .await
            .expect("draft");
        assert_eq!(draft.version, 2);
        assert_eq!(draft.body, edited);
    }

    /// The tool_access scope default is its own row: setting the rate
    /// defaults leaves it alone, and it names a tool_access policy only.
    #[tokio::test]
    async fn the_tool_access_default_is_a_separate_scope() {
        use crate::policy::tool_access::ToolAccessBody;
        let db = db().await;
        create(&db, "p1", "house", 10).await;
        let ta_body = PolicyBody::ToolAccess(ToolAccessBody::default());
        let new = NewPolicy {
            id: "ta1",
            name: "open-tools",
            description: None,
            body: &ta_body,
            actor: "tester",
        };
        super::create(&db, new, Utc::now()).await.expect("created");
        activate(&db, "ta1", None, "tester", Utc::now())
            .await
            .expect("activated");

        // A rate policy name is not a tool_access default.
        let err = set_tool_access_default(&db, Some("house"))
            .await
            .expect_err("wrong kind");
        assert!(err.to_string().contains("house"), "{err}");
        assert!(set_tool_access_default(&db, Some("unlimited"))
            .await
            .is_err());
        assert!(set_tool_access_default(&db, Some("ghost")).await.is_err());
        // A tool_access policy with no active version would enforce nothing.
        let idle = NewPolicy {
            id: "ta2",
            name: "idle-tools",
            description: None,
            body: &ta_body,
            actor: "tester",
        };
        super::create(&db, idle, Utc::now()).await.expect("idle");
        let err = set_tool_access_default(&db, Some("idle-tools"))
            .await
            .expect_err("draft only");
        assert!(err.to_string().contains("no active version"), "{err}");

        set_tool_access_default(&db, Some("open-tools"))
            .await
            .expect("set");
        // The rate defaults write does not clear it.
        activate(&db, "p1", None, "tester", Utc::now())
            .await
            .expect("rate activated");
        patch_defaults(&db, Some(Some("house".to_owned())), None)
            .await
            .expect("rate defaults");
        let snap = snapshot(&db).await.expect("snapshot");
        assert_eq!(snap.tool_access_default.as_deref(), Some("open-tools"));
        assert_eq!(snap.defaults.member.as_deref(), Some("house"));

        set_tool_access_default(&db, None).await.expect("cleared");
        assert!(snapshot(&db)
            .await
            .expect("snapshot")
            .tool_access_default
            .is_none());
    }

    #[tokio::test]
    async fn delete_is_refused_while_referenced_and_removes_every_version() {
        let db = db().await;
        create(&db, "p-del", "doomed", 10).await;
        activate(&db, "p-del", None, "tester", Utc::now())
            .await
            .expect("activated");
        patch_defaults(&db, Some(Some("doomed".to_owned())), None)
            .await
            .expect("default set");
        match delete(&db, "p-del").await {
            Err(PolicyError::Conflict(message)) => {
                assert_eq!(
                    message,
                    "policy doomed is still used by the member default — detach it there first"
                )
            }
            other => panic!("expected a conflict, got {other:?}"),
        }
        patch_defaults(&db, Some(None), None)
            .await
            .expect("default cleared");
        let before = revision(&db).await.expect("revision");
        let deleted = delete(&db, "p-del").await.expect("deleted");
        assert_eq!(deleted.name, "doomed");
        assert!(matches!(
            get(&db, "p-del").await,
            Err(PolicyError::NotFound(_))
        ));
        let mut tx = dbx::begin(&db).await.expect("tx");
        let left = tx
            .fetch_all(
                "SELECT version FROM policy_versions WHERE policy_id = ?",
                &[Val::str("p-del")],
            )
            .await
            .expect("versions");
        tx.rollback().await;
        assert!(left.is_empty(), "no orphaned version rows");
        assert_eq!(
            revision(&db).await.expect("revision"),
            before + 1,
            "peers reload"
        );
        assert!(matches!(
            delete(&db, "p-del").await,
            Err(PolicyError::NotFound(_))
        ));
    }

    #[test]
    fn in_use_message_names_ten_and_counts_the_rest() {
        let used: Vec<String> = (0..12)
            .map(|i| format!("team t{i} (limit_policy)"))
            .collect();
        let message = in_use_message("p", &used);
        assert!(message.contains("team t9 (limit_policy) and 2 more — detach it there first"));
        assert!(!message.contains("t10"));
    }
}
