//! Fingerprinted skill registry with approval lifecycle and capability
//! attenuation.
//!
//! Mirrors [`crate::mcp_catalog`]: each skill (`agent_skill` or `a2a_skill`)
//! carries a content hash (`content_hash`), an approval status (`pending`,
//! `approved`, `blocked`), and optional capability bounds (`allowed_servers`,
//! `allowed_tools`, `allowed_llm_tools`) that strictly narrow what a caller
//! may invoke while the skill is active. Updating `content_hash` on an
//! approved skill reverts `status` to `pending` so tampered skill definitions
//! cannot silently inherit a prior approval.

use chrono::{DateTime, Utc};

use crate::auth::{Db, RowLike};
use crate::dbx::{self, Val};
use crate::policy::tool_access;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkillStatus {
    Pending,
    Approved,
    Blocked,
}

impl SkillStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Blocked => "blocked",
        }
    }

    pub fn audit_action(self) -> &'static str {
        match self {
            Self::Pending => "skill.pending",
            Self::Approved => "skill.approve",
            Self::Blocked => "skill.block",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SkillRow {
    pub id: String,
    pub kind: String,
    pub version: String,
    pub status: SkillStatus,
    pub content_hash: String,
    pub approved_hash: Option<String>,
    pub allowed_servers: Option<Vec<String>>,
    pub allowed_tools: Option<Vec<String>>,
    pub allowed_llm_tools: Option<Vec<String>>,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
    pub note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl SkillRow {
    /// True when the skill is approved and its hash has not drifted.
    pub fn is_active_approved(&self) -> bool {
        self.status == SkillStatus::Approved
            && self.approved_hash.as_deref() == Some(self.content_hash.as_str())
    }

    /// Capability attenuation for `/v1` or local LLM tools: `None` imposes no
    /// extra narrowing; `Some(list)` requires at least one matching pattern.
    pub fn permits_llm_tool(&self, tool: &str) -> bool {
        self.allowed_llm_tools
            .as_ref()
            .is_none_or(|list| list.iter().any(|p| tool_access::matches_pattern(p, tool)))
    }

    /// Capability attenuation for MCP servers & namespaced tools.
    pub fn permits_mcp_tool(&self, server: &str, namespaced_tool: &str) -> bool {
        let server_ok = self
            .allowed_servers
            .as_ref()
            .is_none_or(|list| list.iter().any(|p| tool_access::matches_pattern(p, server)));
        let tool_ok = self.allowed_tools.as_ref().is_none_or(|list| {
            list.iter()
                .any(|p| tool_access::matches_pattern(p, namespaced_tool))
        });
        server_ok && tool_ok
    }
}

pub struct UpsertSkill<'a> {
    pub id: &'a str,
    pub kind: &'a str,
    pub version: &'a str,
    pub content_hash: &'a str,
    pub allowed_servers: Option<&'a [String]>,
    pub allowed_tools: Option<&'a [String]>,
    pub allowed_llm_tools: Option<&'a [String]>,
    pub note: Option<&'a str>,
}

fn parse_opt_list(raw: Option<String>) -> Option<Vec<String>> {
    let raw = raw?;
    serde_json::from_str::<Vec<String>>(&raw).ok()
}

fn encode_opt_list(list: Option<&[String]>) -> Option<String> {
    list.map(|v| serde_json::to_string(v).expect("string slice serializes"))
}

fn from_row(row: &dyn RowLike) -> SkillRow {
    SkillRow {
        id: row.string_("id"),
        kind: row.string_("kind"),
        version: row.string_("version"),
        status: SkillStatus::parse(&row.string_("status")).unwrap_or(SkillStatus::Pending),
        content_hash: row.string_("content_hash"),
        approved_hash: row.opt_string("approved_hash"),
        allowed_servers: parse_opt_list(row.opt_string("allowed_servers")),
        allowed_tools: parse_opt_list(row.opt_string("allowed_tools")),
        allowed_llm_tools: parse_opt_list(row.opt_string("allowed_llm_tools")),
        decided_by: row.opt_string("decided_by"),
        decided_at: row.opt_string("decided_at"),
        note: row.opt_string("note"),
        created_at: row.string_("created_at"),
        updated_at: row.string_("updated_at"),
    }
}

const SELECT_COLS: &str = "id, kind, version, status, content_hash, approved_hash, \
    allowed_servers, allowed_tools, allowed_llm_tools, decided_by, \
    CAST(decided_at AS TEXT) AS decided_at, note, \
    CAST(created_at AS TEXT) AS created_at, CAST(updated_at AS TEXT) AS updated_at";

pub async fn list(db: &Db) -> Result<Vec<SkillRow>, sqlx::Error> {
    let rows = dbx::all_rows_with(
        db,
        &format!("SELECT {SELECT_COLS} FROM skills ORDER BY id"),
        &[],
    )
    .await?;
    Ok(rows.iter().map(|r| from_row(r.as_ref())).collect())
}

pub async fn get(db: &Db, id: &str) -> Result<Option<SkillRow>, sqlx::Error> {
    let rows = dbx::all_rows_with(
        db,
        &format!("SELECT {SELECT_COLS} FROM skills WHERE id = ?"),
        &[Val::str(id)],
    )
    .await?;
    Ok(rows.first().map(|r| from_row(r.as_ref())))
}

/// Register or update a skill. When an existing approved skill receives a new
/// `content_hash`, its status automatically reverts to `pending` so a modified
/// skill requires re-approval.
pub async fn upsert(
    db: &Db,
    input: UpsertSkill<'_>,
    now: DateTime<Utc>,
) -> Result<SkillRow, sqlx::Error> {
    let existing = get(db, input.id).await?;
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let now_val = tx.ts_value(now);
    let servers = encode_opt_list(input.allowed_servers);
    let tools = encode_opt_list(input.allowed_tools);
    let llm_tools = encode_opt_list(input.allowed_llm_tools);
    if let Some(prev) = existing {
        let next_status =
            if prev.status == SkillStatus::Approved && prev.content_hash != input.content_hash {
                SkillStatus::Pending
            } else {
                prev.status
            };
        tx.execute(
            &format!(
                "UPDATE skills SET kind = ?, version = ?, status = ?, content_hash = ?, \
                 allowed_servers = ?, allowed_tools = ?, allowed_llm_tools = ?, note = ?, \
                 updated_at = {ts} WHERE id = ?"
            ),
            &[
                Val::str(input.kind),
                Val::str(input.version),
                Val::str(next_status.as_str()),
                Val::str(input.content_hash),
                Val::opt_str(servers),
                Val::opt_str(tools),
                Val::opt_str(llm_tools),
                Val::opt_str(input.note.map(str::to_owned)),
                now_val,
                Val::str(input.id),
            ],
        )
        .await?;
    } else {
        tx.execute(
            &format!(
                "INSERT INTO skills (id, kind, version, status, content_hash, approved_hash, \
                 allowed_servers, allowed_tools, allowed_llm_tools, note, created_at, updated_at) \
                 VALUES (?, ?, ?, 'pending', ?, NULL, ?, ?, ?, ?, {ts}, {ts})"
            ),
            &[
                Val::str(input.id),
                Val::str(input.kind),
                Val::str(input.version),
                Val::str(input.content_hash),
                Val::opt_str(servers),
                Val::opt_str(tools),
                Val::opt_str(llm_tools),
                Val::opt_str(input.note.map(str::to_owned)),
                now_val.clone(),
                now_val,
            ],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(get(db, input.id).await?.expect("just upserted"))
}

/// Record an admin approval/block/pending decision for an existing skill.
/// Returns `Ok(None)` when no skill with `id` exists.
pub async fn decide(
    db: &Db,
    id: &str,
    status: SkillStatus,
    actor: &str,
    note: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<SkillRow>, sqlx::Error> {
    let Some(prev) = get(db, id).await? else {
        return Ok(None);
    };
    let approved_hash = match status {
        SkillStatus::Approved => Some(prev.content_hash.clone()),
        SkillStatus::Blocked | SkillStatus::Pending => prev.approved_hash.clone(),
    };
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let now_val = tx.ts_value(now);
    tx.execute(
        &format!(
            "UPDATE skills SET status = ?, approved_hash = ?, decided_by = ?, \
             decided_at = {ts}, note = COALESCE(?, note), updated_at = {ts} WHERE id = ?"
        ),
        &[
            Val::str(status.as_str()),
            Val::opt_str(approved_hash),
            Val::str(actor),
            now_val.clone(),
            Val::opt_str(note.map(str::to_owned)),
            now_val,
            Val::str(id),
        ],
    )
    .await?;
    tx.commit().await?;
    get(db, id).await
}

pub async fn delete(db: &Db, id: &str) -> Result<bool, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let deleted = tx
        .execute("DELETE FROM skills WHERE id = ?", &[Val::str(id)])
        .await?
        > 0;
    tx.commit().await?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.unwrap();
        db
    }

    #[tokio::test]
    async fn upsert_approve_and_hash_drift_reverts_to_pending() {
        let db = db().await;
        let now = Utc::now();
        let llm = vec!["@file_read".to_owned()];
        let row = upsert(
            &db,
            UpsertSkill {
                id: "code-review",
                kind: "agent_skill",
                version: "1",
                content_hash: "sha256:aaa",
                allowed_servers: Some(&["github".to_owned()]),
                allowed_tools: Some(&["github__get_*".to_owned()]),
                allowed_llm_tools: Some(&llm),
                note: Some("initial"),
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(row.status, SkillStatus::Pending);
        assert!(!row.is_active_approved());

        let approved = decide(
            &db,
            "code-review",
            SkillStatus::Approved,
            "admin",
            None,
            now,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(approved.is_active_approved());
        assert!(approved.permits_llm_tool("read_file"));
        assert!(!approved.permits_llm_tool("bash"));
        assert!(approved.permits_mcp_tool("github", "github__get_pr"));
        assert!(!approved.permits_mcp_tool("github", "github__delete_repo"));

        // Changing content_hash reverts approved -> pending (rug-pull defense).
        let drifted = upsert(
            &db,
            UpsertSkill {
                id: "code-review",
                kind: "agent_skill",
                version: "2",
                content_hash: "sha256:bbb",
                allowed_servers: Some(&["github".to_owned()]),
                allowed_tools: Some(&["github__get_*".to_owned()]),
                allowed_llm_tools: Some(&llm),
                note: None,
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(drifted.status, SkillStatus::Pending);
        assert!(!drifted.is_active_approved());
        assert!(delete(&db, "code-review").await.unwrap());
        assert!(get(&db, "code-review").await.unwrap().is_none());
    }
}
