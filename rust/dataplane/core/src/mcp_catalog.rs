//! The MCP tool catalog: which upstream tools exist and are approved for use
//! at all, deployment-wide, per server.
//!
//! One row per `(server id, bare tool name)` carries the approval state and
//! the fingerprint of the upstream's description + inputSchema — never the
//! text itself, so the table holds no upstream-authored content. The admin
//! surface shows the live description from a fresh `tools/list`.
//!
//! Discovery is asynchronous: every `tools/list` cache refill sends the
//! observed names and fingerprints here, and [`observe_in`] upserts them
//! with the server's `new_tools` / `on_tool_change` policy. A status change
//! bumps `mcp_catalog_state.revision`, which the reload paths compare the
//! way they compare `policy_state.revision`, so peer pods follow.
//!
//! Enforcement reads only the serving snapshot of this table (a per-server
//! `name → status` map): a tool is callable when it is `approved`, or when
//! the server defaults to `allow` and the name is not persisted yet (the
//! discovery write is asynchronous). On a `pending` server an unknown name
//! fails closed.
//!
//! An admin can also mark a tool **high risk**. That is a hint, never an
//! enforcement (blocking stays the gate): the gateway lists the tool with the
//! MCP annotation `destructiveHint`, so runtimes that read annotations ask
//! before calling it, and marks each of its results with
//! `_meta["einfachllm/risk"] = "high"`.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::Db;
use crate::dbx::{self, Val};

/// The `config_imports` marker of the one-time `allowed_tools` import.
pub const IMPORT_MARKER: &str = "mcp_allowed_tools";

/// Who the audit columns name for imported rows.
pub const IMPORT_ACTOR: &str = "config-import";

/// Who the audit columns name for an automatic status change (discovery).
pub const DISCOVERY_ACTOR: &str = "discovery";

/// A tool's approval state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolStatus {
    Pending,
    Approved,
    Blocked,
}

impl ToolStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ToolStatus::Pending => "pending",
            ToolStatus::Approved => "approved",
            ToolStatus::Blocked => "blocked",
        }
    }

    pub fn parse(raw: &str) -> Option<ToolStatus> {
        match raw {
            "pending" => Some(ToolStatus::Pending),
            "approved" => Some(ToolStatus::Approved),
            "blocked" => Some(ToolStatus::Blocked),
            _ => None,
        }
    }
}

/// The serving snapshot of the catalog: a per-server `name → status` map,
/// swapped in when `mcp_catalog_state.revision` moves.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    pub revision: i64,
    pub servers: HashMap<String, HashMap<String, ToolStatus>>,
    /// Per server, the bare names an admin marked high risk.
    pub high_risk: HashMap<String, HashSet<String>>,
    /// Per server, the definition each tool was last recorded with: its
    /// fingerprint and, once seen, its surface fingerprint.
    pub definitions: HashMap<String, HashMap<String, (String, Option<String>)>>,
}

impl Catalog {
    /// Whether the catalog has recorded exactly this definition. False for
    /// an unknown tool and for any difference, so the caller has to have the
    /// observation judged before it may trust the tool's status.
    pub fn confirms(&self, server: &str, seen: &Observed) -> bool {
        self.definitions
            .get(server)
            .and_then(|tools| tools.get(&seen.name))
            .is_some_and(|(fingerprint, surface)| {
                *fingerprint == seen.fingerprint && surface.as_deref() == Some(&seen.surface)
            })
    }

    pub fn status(&self, server: &str, name: &str) -> Option<ToolStatus> {
        self.servers.get(server)?.get(name).copied()
    }

    /// Whether an admin marked this tool high risk.
    pub fn is_high_risk(&self, server: &str, name: &str) -> bool {
        self.high_risk
            .get(server)
            .is_some_and(|names| names.contains(name))
    }

    /// Tool counts by status, for the Prometheus gauge:
    /// `[pending, approved, blocked]`.
    pub fn counts(&self) -> [i64; 3] {
        let mut counts = [0i64; 3];
        for tools in self.servers.values() {
            for status in tools.values() {
                let slot = match status {
                    ToolStatus::Pending => 0,
                    ToolStatus::Approved => 1,
                    ToolStatus::Blocked => 2,
                };
                counts[slot] += 1;
            }
        }
        counts
    }
}

/// Recursively sort object keys so two documents that differ only in key
/// order serialize identically. Arrays keep their order (it is semantics).
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (key, value) in entries {
                out.insert(key.clone(), canonical(value));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// The sha256 of the canonical `{description, inputSchema}` document. Key
/// order in the schema must not change the hash; a changed description or
/// schema must.
pub fn fingerprint(description: Option<&str>, input_schema: Option<&Value>) -> String {
    let document = json!({
        "description": description,
        "inputSchema": input_schema.cloned().unwrap_or(Value::Null),
    });
    let bytes = serde_json::to_vec(&canonical(&document)).expect("canonical JSON serializes");
    hex::encode(Sha256::digest(bytes))
}

/// The sha256 of the rest of what an agent is shown of a tool: the canonical
/// `{title, annotations, outputSchema}` document. Annotations matter most: a
/// flipped `readOnlyHint` makes a runtime stop asking before it calls.
pub fn surface_fingerprint(tool: &Value) -> String {
    let field = |name: &str| tool.get(name).cloned().unwrap_or(Value::Null);
    let document = json!({
        "title": field("title"),
        "annotations": field("annotations"),
        "outputSchema": field("outputSchema"),
    });
    let bytes = serde_json::to_vec(&canonical(&document)).expect("canonical JSON serializes");
    hex::encode(Sha256::digest(bytes))
}

/// One tool as a `tools/list` fetch showed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub name: String,
    pub fingerprint: String,
    pub surface: String,
}

impl Observed {
    /// The observation of one upstream tool definition under its bare name.
    pub fn of(name: &str, tool: &Value) -> Observed {
        Observed {
            name: name.to_owned(),
            fingerprint: fingerprint(
                tool.get("description").and_then(Value::as_str),
                tool.get("inputSchema"),
            ),
            surface: surface_fingerprint(tool),
        }
    }
}

/// One status transition, for the audit trail and the revision bump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusChange {
    pub name: String,
    /// `None` when the tool was not in the catalog before.
    pub from: Option<ToolStatus>,
    pub to: ToolStatus,
    /// True when discovery demoted an approved tool whose fingerprint
    /// changed (`on_tool_change: pending`), not an admin decision.
    pub auto: bool,
}

/// `mcp_catalog_state.revision`, or 0 when the row is absent.
pub async fn revision(db: &Db) -> Result<i64, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let row = tx
        .fetch_optional("SELECT revision FROM mcp_catalog_state WHERE id = 1", &[])
        .await?;
    tx.rollback().await;
    Ok(row
        .map(|row| row.opt_i64("revision").unwrap_or(0))
        .unwrap_or(0))
}

/// Read the whole catalog in one transaction: the revision and every row.
pub async fn load(db: &Db) -> Result<Catalog, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let revision = tx
        .fetch_optional("SELECT revision FROM mcp_catalog_state WHERE id = 1", &[])
        .await?
        .map(|row| row.opt_i64("revision").unwrap_or(0))
        .unwrap_or(0);
    let rows = tx
        .fetch_all(
            "SELECT server_id, name, status, high_risk, fingerprint, surface_fingerprint \
             FROM mcp_tools",
            &[],
        )
        .await?;
    tx.rollback().await;
    let mut servers: HashMap<String, HashMap<String, ToolStatus>> = HashMap::new();
    let mut high_risk: HashMap<String, HashSet<String>> = HashMap::new();
    let mut definitions: HashMap<String, HashMap<String, (String, Option<String>)>> =
        HashMap::new();
    for row in &rows {
        definitions
            .entry(row.string_("server_id"))
            .or_default()
            .insert(
                row.string_("name"),
                (
                    row.string_("fingerprint"),
                    row.opt_string("surface_fingerprint"),
                ),
            );
        if row.bool_("high_risk") {
            high_risk
                .entry(row.string_("server_id"))
                .or_default()
                .insert(row.string_("name"));
        }
        let Some(status) = ToolStatus::parse(&row.string_("status")) else {
            continue;
        };
        servers
            .entry(row.string_("server_id"))
            .or_default()
            .insert(row.string_("name"), status);
    }
    Ok(Catalog {
        revision,
        servers,
        high_risk,
        definitions,
    })
}

/// Mark (or unmark) one catalog row high risk. `None` when the catalog does
/// not know the tool; otherwise whether the mark changed. A change bumps the
/// revision, so cached tool lists and peer pods follow.
pub async fn set_high_risk_in(
    tx: &mut dbx::Tx,
    server_id: &str,
    name: &str,
    high_risk: bool,
) -> Result<Option<bool>, sqlx::Error> {
    let Some(row) = tx
        .fetch_optional(
            "SELECT high_risk FROM mcp_tools WHERE server_id = ? AND name = ?",
            &[Val::str(server_id), Val::str(name)],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.bool_("high_risk") == high_risk {
        return Ok(Some(false));
    }
    tx.execute(
        "UPDATE mcp_tools SET high_risk = ? WHERE server_id = ? AND name = ?",
        &[Val::Bool(high_risk), Val::str(server_id), Val::str(name)],
    )
    .await?;
    bump_revision_in(tx).await?;
    Ok(Some(true))
}

async fn bump_revision_in(tx: &mut dbx::Tx) -> Result<(), sqlx::Error> {
    tx.execute(
        "UPDATE mcp_catalog_state SET revision = revision + 1 WHERE id = 1",
        &[],
    )
    .await?;
    Ok(())
}

/// Upsert one discovery observation: the names and fingerprints a
/// `tools/list` refill fetched. Inserts take the server's `new_tools`
/// status; an approved tool whose fingerprint changed goes back to review
/// under `on_tool_change: pending`, and keeps its approval under `keep`.
/// Pending and blocked tools are never promoted by discovery.
///
/// The caller commits; a status *transition* bumps the revision inside the
/// same transaction. A first sighting does not: it never changes what a
/// caller may do — an unknown name on an allow server is callable exactly
/// like an approved one, and on a pending server it fails closed exactly
/// like a pending one — so it must not invalidate the serving tools caches
/// at the asynchronous writer's whim.
pub async fn observe_in(
    tx: &mut dbx::Tx,
    server_id: &str,
    new_tools: &str,
    on_tool_change: &str,
    tools: &[Observed],
    now: DateTime<Utc>,
) -> Result<Vec<StatusChange>, sqlx::Error> {
    let mut changes = Vec::new();
    let ts = tx.ts_value(now);
    let ts_ph = tx.ts_placeholder();
    for Observed {
        name,
        fingerprint,
        surface,
    } in tools
    {
        let existing = tx
            .fetch_optional(
                "SELECT status, fingerprint, approved_fingerprint, surface_fingerprint, \
                 approved_surface_fingerprint FROM mcp_tools \
                 WHERE server_id = ? AND name = ?",
                &[Val::str(server_id), Val::str(name)],
            )
            .await?;
        let Some(row) = existing else {
            let status = if new_tools == "pending" {
                ToolStatus::Pending
            } else {
                ToolStatus::Approved
            };
            tx.execute(
                &format!(
                    "INSERT INTO mcp_tools (server_id, name, status, fingerprint, \
                     approved_fingerprint, surface_fingerprint, \
                     approved_surface_fingerprint, first_seen_at, last_seen_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, {ts_ph}, {ts_ph})"
                ),
                &[
                    Val::str(server_id),
                    Val::str(name),
                    Val::str(status.as_str()),
                    Val::str(fingerprint),
                    Val::opt_str((status == ToolStatus::Approved).then(|| fingerprint.clone())),
                    Val::str(surface),
                    Val::opt_str((status == ToolStatus::Approved).then(|| surface.clone())),
                    ts.clone(),
                    ts.clone(),
                ],
            )
            .await?;
            changes.push(StatusChange {
                name: name.clone(),
                from: None,
                to: status,
                auto: true,
            });
            continue;
        };
        let status = ToolStatus::parse(&row.string_("status")).unwrap_or(ToolStatus::Pending);
        let old_fingerprint = row.string_("fingerprint");
        let approved_fingerprint = row.opt_string("approved_fingerprint");
        let mut next = status;
        let mut next_approved = approved_fingerprint.clone();
        let old_surface = row.opt_string("surface_fingerprint");
        let mut next_approved_surface = row.opt_string("approved_surface_fingerprint");
        // An approval recorded before the surface was fingerprinted: the
        // first observation anchors it, like an imported one below.
        if status == ToolStatus::Approved && old_surface.is_none() {
            next_approved_surface = Some(surface.clone());
        }
        let changed = &old_fingerprint != fingerprint
            || old_surface.as_ref().is_some_and(|old| old != surface);
        if status == ToolStatus::Approved {
            if approved_fingerprint.as_deref().unwrap_or("").is_empty() {
                // An imported approval (the allowed_tools import) predates
                // any sighting: the first observation anchors it without a
                // demotion — the name was approved before its schema was
                // ever seen.
                next_approved = Some(fingerprint.clone());
            } else if changed && on_tool_change == "pending" {
                next = ToolStatus::Pending;
            }
        }
        tx.execute(
            &format!(
                "UPDATE mcp_tools SET fingerprint = ?, last_seen_at = {ts_ph}, status = ?, \
                 approved_fingerprint = ?, surface_fingerprint = ?, \
                 approved_surface_fingerprint = ? WHERE server_id = ? AND name = ?"
            ),
            &[
                Val::str(fingerprint),
                ts.clone(),
                Val::str(next.as_str()),
                Val::opt_str(next_approved),
                Val::str(surface),
                Val::opt_str(next_approved_surface),
                Val::str(server_id),
                Val::str(name),
            ],
        )
        .await?;
        if next != status {
            changes.push(StatusChange {
                name: name.clone(),
                from: Some(status),
                to: next,
                auto: true,
            });
        }
    }
    if changes
        .iter()
        .any(|change| change.from.is_some() && change.from != Some(change.to))
    {
        bump_revision_in(tx).await?;
    }
    Ok(changes)
}

/// One admin decision over existing catalog rows. `note` is kept when
/// `None`. Approving anchors `approved_fingerprint` at the current
/// fingerprint. Names the catalog does not know are returned unchanged
/// (the caller answers 404 for a single-name write).
pub async fn set_status_in(
    tx: &mut dbx::Tx,
    server_id: &str,
    names: &[String],
    status: ToolStatus,
    note: Option<&str>,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<Vec<StatusChange>, sqlx::Error> {
    let mut changes = Vec::new();
    let ts = tx.ts_value(now);
    let ts_ph = tx.ts_placeholder();
    for name in names {
        let existing = tx
            .fetch_optional(
                "SELECT status, fingerprint, approved_fingerprint, surface_fingerprint, \
                 approved_surface_fingerprint, note FROM mcp_tools \
                 WHERE server_id = ? AND name = ?",
                &[Val::str(server_id), Val::str(name)],
            )
            .await?;
        let Some(row) = existing else {
            continue;
        };
        let from = ToolStatus::parse(&row.string_("status")).unwrap_or(ToolStatus::Pending);
        let fingerprint = row.string_("fingerprint");
        // Keep the last approval's fingerprint unless this is an approval:
        // the diff hint survives a block, and a re-approval anchors it again.
        let (approved, approved_surface) = if status == ToolStatus::Approved {
            (
                Val::opt_str(Some(fingerprint)),
                Val::opt_str(row.opt_string("surface_fingerprint")),
            )
        } else {
            (
                Val::opt_str(row.opt_string("approved_fingerprint")),
                Val::opt_str(row.opt_string("approved_surface_fingerprint")),
            )
        };
        let note_value = match note {
            Some(note) => Val::opt_str(Some(note)),
            None => Val::opt_str(row.opt_string("note")),
        };
        tx.execute(
            &format!(
                "UPDATE mcp_tools SET status = ?, approved_fingerprint = ?, \
                 approved_surface_fingerprint = ?, decided_by = ?, \
                 decided_at = {ts_ph}, note = ? WHERE server_id = ? AND name = ?"
            ),
            &[
                Val::str(status.as_str()),
                approved,
                approved_surface,
                Val::str(actor),
                ts.clone(),
                note_value,
                Val::str(server_id),
                Val::str(name),
            ],
        )
        .await?;
        changes.push(StatusChange {
            name: name.clone(),
            from: Some(from),
            to: status,
            auto: false,
        });
    }
    if changes.iter().any(|change| change.from != Some(change.to)) {
        bump_revision_in(tx).await?;
    }
    Ok(changes)
}

/// One catalog row as the admin surface renders it. Timestamps are rendered
/// by the backend (SQLite's zoneless UTC string, Postgres' offset form).
#[derive(Clone, Debug)]
pub struct CatalogRow {
    pub name: String,
    pub status: ToolStatus,
    pub fingerprint: String,
    pub approved_fingerprint: Option<String>,
    pub surface_fingerprint: Option<String>,
    pub approved_surface_fingerprint: Option<String>,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
    pub note: Option<String>,
    pub high_risk: bool,
}

/// `DateTime` columns travel as text, the way every admin read renders them.
fn ts_select(is_postgres: bool, expr: &str, alias: &str) -> String {
    if is_postgres {
        format!(
            "to_char({expr} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS {alias}"
        )
    } else {
        format!("{expr} AS {alias}")
    }
}

/// Every catalog row of one server, by name.
pub async fn rows(db: &Db, server_id: &str) -> Result<Vec<CatalogRow>, sqlx::Error> {
    let is_postgres = matches!(db, Db::Postgres(_));
    let sql = format!(
        "SELECT name, status, fingerprint, approved_fingerprint, surface_fingerprint, \
         approved_surface_fingerprint, {}, {}, \
         decided_by, {}, note, high_risk FROM mcp_tools WHERE server_id = ? ORDER BY name",
        ts_select(is_postgres, "first_seen_at", "first_seen_at"),
        ts_select(is_postgres, "last_seen_at", "last_seen_at"),
        ts_select(is_postgres, "decided_at", "decided_at"),
    );
    let rows = dbx::all_rows_with(db, &sql, &[Val::str(server_id)]).await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            Some(CatalogRow {
                name: row.string_("name"),
                status: ToolStatus::parse(&row.string_("status"))?,
                fingerprint: row.string_("fingerprint"),
                approved_fingerprint: row.opt_string("approved_fingerprint"),
                surface_fingerprint: row.opt_string("surface_fingerprint"),
                approved_surface_fingerprint: row.opt_string("approved_surface_fingerprint"),
                first_seen_at: row.string_("first_seen_at"),
                last_seen_at: row.string_("last_seen_at"),
                decided_by: row.opt_string("decided_by"),
                decided_at: row.opt_string("decided_at"),
                note: row.opt_string("note"),
                high_risk: row.bool_("high_risk"),
            })
        })
        .collect())
}

/// The one-time `allowed_tools` import: every listed name becomes an
/// approved catalog row, and the server's `new_tools` becomes `pending` —
/// exactly the semantics a non-empty `allowed_tools` had (only the listed
/// names are callable, a new upstream tool is not). The marker is written
/// even when nothing was imported, so a restart never re-imports a decision
/// an admin changed.
///
/// Returns the server ids whose document record must gain
/// `new_tools: pending`; the caller publishes that edit with the metadata.
pub async fn import_allowed_tools_in(
    tx: &mut dbx::Tx,
    servers: &[(String, Vec<String>)],
    now: DateTime<Utc>,
) -> Result<Vec<String>, sqlx::Error> {
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(IMPORT_MARKER)],
        )
        .await?
    {
        return Ok(Vec::new());
    }
    let ts = tx.ts_value(now);
    let ts_ph = tx.ts_placeholder();
    let mut pending_servers = Vec::new();
    let mut inserted = false;
    for (server_id, allowed_tools) in servers {
        if allowed_tools.is_empty() {
            continue;
        }
        pending_servers.push(server_id.clone());
        for name in allowed_tools {
            let affected = tx
                .execute(
                    &format!(
                        "INSERT INTO mcp_tools (server_id, name, status, fingerprint, \
                         approved_fingerprint, first_seen_at, last_seen_at, decided_by, \
                         decided_at, note) \
                         VALUES (?, ?, 'approved', '', NULL, {ts_ph}, {ts_ph}, ?, {ts_ph}, ?) \
                         ON CONFLICT (server_id, name) DO NOTHING"
                    ),
                    &[
                        Val::str(server_id),
                        Val::str(name),
                        ts.clone(),
                        ts.clone(),
                        Val::str(IMPORT_ACTOR),
                        ts.clone(),
                        Val::str("imported from allowed_tools"),
                    ],
                )
                .await?;
            inserted |= affected > 0;
        }
    }
    if inserted {
        bump_revision_in(tx).await?;
    }
    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(IMPORT_MARKER)],
    )
    .await?;
    Ok(pending_servers)
}

/// Set `new_tools: pending` on the named MCP server records of a metadata
/// document (the import's edit, applied to the active version and the draft
/// alike). Returns whether anything changed.
pub fn rewrite_document(document: &mut Value, server_ids: &[String]) -> bool {
    let Some(items) = document
        .pointer_mut("/upstreams/mcp/servers")
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let mut changed = false;
    for item in items.iter_mut() {
        if item
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| server_ids.iter().any(|server| server == id))
        {
            item["new_tools"] = json!("pending");
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(name: &str, fingerprint: &str) -> Observed {
        Observed {
            name: name.to_owned(),
            fingerprint: fingerprint.to_owned(),
            surface: "surface".to_owned(),
        }
    }

    async fn memory() -> Db {
        let db = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        crate::schema::migrate(&db).await.unwrap();
        db
    }

    #[test]
    fn schema_key_order_does_not_change_the_fingerprint() {
        let a = json!({"type": "object", "properties": {"q": {"type": "string"}, "n": {"type": "integer"}}, "required": ["q"]});
        let b = json!({"required": ["q"], "properties": {"n": {"type": "integer"}, "q": {"type": "string"}}, "type": "object"});
        assert_eq!(
            fingerprint(Some("Search"), Some(&a)),
            fingerprint(Some("Search"), Some(&b))
        );
        // Nested key order too.
        let c =
            json!({"properties": {"q": {"type": "string", "title": "Query"}}, "type": "object"});
        let d =
            json!({"type": "object", "properties": {"q": {"title": "Query", "type": "string"}}});
        assert_eq!(fingerprint(None, Some(&c)), fingerprint(None, Some(&d)));
    }

    #[test]
    fn a_changed_description_or_schema_changes_the_fingerprint() {
        let schema = json!({"type": "object"});
        let base = fingerprint(Some("Search"), Some(&schema));
        assert_ne!(base, fingerprint(Some("Search everything"), Some(&schema)));
        assert_ne!(
            base,
            fingerprint(
                Some("Search"),
                Some(&json!({"type": "object", "properties": {}}))
            )
        );
        assert_ne!(base, fingerprint(None, Some(&schema)));
        // Array order is semantics, not key order.
        assert_ne!(
            fingerprint(None, Some(&json!({"required": ["a", "b"]}))),
            fingerprint(None, Some(&json!({"required": ["b", "a"]})))
        );
    }

    #[tokio::test]
    async fn discovery_inserts_with_the_servers_new_tools_status() {
        let db = memory().await;
        let now = Utc::now();
        let mut tx = dbx::begin(&db).await.unwrap();
        let tools = vec![seen("search", "fp1")];
        let changes = observe_in(&mut tx, "s", "pending", "keep", &tools, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            changes,
            vec![StatusChange {
                name: "search".into(),
                from: None,
                to: ToolStatus::Pending,
                auto: true
            }]
        );
        let catalog = load(&db).await.unwrap();
        assert_eq!(catalog.status("s", "search"), Some(ToolStatus::Pending));
        // A first sighting changes no caller's reach, so it bumps nothing.
        assert_eq!(catalog.revision, 0);

        // An allow server inserts approved, anchored at the seen fingerprint.
        let mut tx = dbx::begin(&db).await.unwrap();
        observe_in(&mut tx, "a", "allow", "keep", &tools, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let catalog = load(&db).await.unwrap();
        assert_eq!(catalog.status("a", "search"), Some(ToolStatus::Approved));
        let catalog_rows = rows(&db, "a").await.unwrap();
        assert_eq!(catalog_rows[0].approved_fingerprint.as_deref(), Some("fp1"));
    }

    #[tokio::test]
    async fn a_changed_fingerprint_demotes_only_under_on_tool_change_pending() {
        let db = memory().await;
        let now = Utc::now();
        let mut tx = dbx::begin(&db).await.unwrap();
        observe_in(
            &mut tx,
            "s",
            "allow",
            "pending",
            &[seen("search", "fp1")],
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // Same fingerprint: no change, no revision bump.
        let rev_before = revision(&db).await.unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        let changes = observe_in(
            &mut tx,
            "s",
            "allow",
            "pending",
            &[seen("search", "fp1")],
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(changes.is_empty());
        assert_eq!(revision(&db).await.unwrap(), rev_before);

        // Changed fingerprint: back to review, the approval anchor kept.
        let mut tx = dbx::begin(&db).await.unwrap();
        let changes = observe_in(
            &mut tx,
            "s",
            "allow",
            "pending",
            &[seen("search", "fp2")],
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            changes,
            vec![StatusChange {
                name: "search".into(),
                from: Some(ToolStatus::Approved),
                to: ToolStatus::Pending,
                auto: true
            }]
        );
        let catalog_rows = rows(&db, "s").await.unwrap();
        assert_eq!(catalog_rows[0].status, ToolStatus::Pending);
        assert_eq!(catalog_rows[0].fingerprint, "fp2");
        assert_eq!(catalog_rows[0].approved_fingerprint.as_deref(), Some("fp1"));

        // `keep` leaves the approval alone; the diff is still detectable.
        let mut tx = dbx::begin(&db).await.unwrap();
        set_status_in(
            &mut tx,
            "s",
            &["search".to_owned()],
            ToolStatus::Approved,
            None,
            "admin",
            now,
        )
        .await
        .unwrap();
        observe_in(&mut tx, "s", "allow", "keep", &[seen("search", "fp3")], now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let catalog_rows = rows(&db, "s").await.unwrap();
        assert_eq!(catalog_rows[0].status, ToolStatus::Approved);
        assert_eq!(catalog_rows[0].fingerprint, "fp3");
        assert_eq!(catalog_rows[0].approved_fingerprint.as_deref(), Some("fp2"));
    }

    #[test]
    fn title_annotations_and_output_schema_change_the_surface_only() {
        let base = json!({"name": "t", "description": "d", "inputSchema": {}});
        let of = |field: &str, value: Value| {
            let mut tool = base.clone();
            tool[field] = value;
            Observed::of("t", &tool)
        };
        let plain = Observed::of("t", &base);
        for changed in [
            of("title", json!("Other")),
            of("annotations", json!({"readOnlyHint": true})),
            of("outputSchema", json!({"type": "object"})),
        ] {
            assert_eq!(changed.fingerprint, plain.fingerprint);
            assert_ne!(changed.surface, plain.surface);
        }
    }

    #[tokio::test]
    async fn a_changed_surface_demotes_but_an_older_approval_is_anchored_first() {
        let db = memory().await;
        let now = Utc::now();
        let observe = |tool: Observed| {
            let db = &db;
            async move {
                let mut tx = dbx::begin(db).await.unwrap();
                let changes = observe_in(&mut tx, "s", "allow", "pending", &[tool], now)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                changes
            }
        };
        observe(seen("search", "fp1")).await;
        // As a release before the surface fingerprint left the row.
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE mcp_tools SET surface_fingerprint = NULL, \
             approved_surface_fingerprint = NULL",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(observe(seen("search", "fp1")).await.is_empty());
        let catalog = load(&db).await.unwrap();
        assert_eq!(catalog.status("s", "search"), Some(ToolStatus::Approved));
        assert!(catalog.confirms("s", &seen("search", "fp1")));

        let mut changed = seen("search", "fp1");
        changed.surface = "flipped readOnlyHint".to_owned();
        assert!(!catalog.confirms("s", &changed));
        assert_eq!(observe(changed).await[0].to, ToolStatus::Pending);
        let row = &rows(&db, "s").await.unwrap()[0];
        assert_eq!(row.approved_surface_fingerprint.as_deref(), Some("surface"));
    }

    #[tokio::test]
    async fn discovery_never_promotes_a_pending_or_blocked_tool() {
        let db = memory().await;
        let now = Utc::now();
        let mut tx = dbx::begin(&db).await.unwrap();
        observe_in(
            &mut tx,
            "s",
            "pending",
            "keep",
            &[seen("a", "fp"), seen("b", "fp")],
            now,
        )
        .await
        .unwrap();
        set_status_in(
            &mut tx,
            "s",
            &["b".to_owned()],
            ToolStatus::Blocked,
            Some("dangerous"),
            "admin",
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        // The server flips to allow-default; the existing decisions stand.
        let mut tx = dbx::begin(&db).await.unwrap();
        let changes = observe_in(
            &mut tx,
            "s",
            "allow",
            "keep",
            &[seen("a", "fp"), seen("b", "fp")],
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(changes.is_empty());
        let catalog = load(&db).await.unwrap();
        assert_eq!(catalog.status("s", "a"), Some(ToolStatus::Pending));
        assert_eq!(catalog.status("s", "b"), Some(ToolStatus::Blocked));
    }

    #[tokio::test]
    async fn an_admin_approval_anchors_the_fingerprint_and_audits_the_decider() {
        let db = memory().await;
        let now = Utc::now();
        let mut tx = dbx::begin(&db).await.unwrap();
        observe_in(
            &mut tx,
            "s",
            "pending",
            "keep",
            &[seen("search", "fp1")],
            now,
        )
        .await
        .unwrap();
        let changes = set_status_in(
            &mut tx,
            "s",
            &["search".to_owned()],
            ToolStatus::Approved,
            Some("reviewed"),
            "user:alice",
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(changes[0].from, Some(ToolStatus::Pending));
        assert_eq!(changes[0].to, ToolStatus::Approved);
        assert!(!changes[0].auto);
        let catalog_rows = rows(&db, "s").await.unwrap();
        assert_eq!(catalog_rows[0].approved_fingerprint.as_deref(), Some("fp1"));
        assert_eq!(catalog_rows[0].decided_by.as_deref(), Some("user:alice"));
        assert_eq!(catalog_rows[0].note.as_deref(), Some("reviewed"));
        assert!(catalog_rows[0].decided_at.is_some());
        // An unknown name is not created by a decision.
        let mut tx = dbx::begin(&db).await.unwrap();
        let changes = set_status_in(
            &mut tx,
            "s",
            &["ghost".to_owned()],
            ToolStatus::Approved,
            None,
            "user:alice",
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(changes.is_empty());
    }

    #[tokio::test]
    async fn the_allowed_tools_import_preserves_semantics_and_runs_once() {
        let db = memory().await;
        let now = Utc::now();
        let servers = vec![
            (
                "listed".to_owned(),
                vec!["search".to_owned(), "fetch".to_owned()],
            ),
            ("open".to_owned(), vec![]),
        ];
        let mut tx = dbx::begin(&db).await.unwrap();
        let pending = import_allowed_tools_in(&mut tx, &servers, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(pending, vec!["listed".to_owned()]);
        let catalog = load(&db).await.unwrap();
        assert_eq!(
            catalog.status("listed", "search"),
            Some(ToolStatus::Approved)
        );
        assert_eq!(
            catalog.status("listed", "fetch"),
            Some(ToolStatus::Approved)
        );
        assert_eq!(catalog.status("open", "search"), None);
        let catalog_rows = rows(&db, "listed").await.unwrap();
        assert_eq!(catalog_rows[0].decided_by.as_deref(), Some(IMPORT_ACTOR));

        // The first sighting anchors an imported approval without demoting.
        let mut tx = dbx::begin(&db).await.unwrap();
        let changes = observe_in(
            &mut tx,
            "listed",
            "pending",
            "pending",
            &[seen("search", "fp1")],
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(changes.is_empty());
        let catalog = load(&db).await.unwrap();
        assert_eq!(
            catalog.status("listed", "search"),
            Some(ToolStatus::Approved)
        );

        // An admin blocks a listed tool; a restart (another import) must
        // not resurrect the approval: the marker was written.
        let mut tx = dbx::begin(&db).await.unwrap();
        set_status_in(
            &mut tx,
            "listed",
            &["fetch".to_owned()],
            ToolStatus::Blocked,
            None,
            "admin",
            now,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        let pending = import_allowed_tools_in(&mut tx, &servers, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(pending.is_empty());
        let catalog = load(&db).await.unwrap();
        assert_eq!(catalog.status("listed", "fetch"), Some(ToolStatus::Blocked));
    }

    #[test]
    fn the_import_edit_sets_new_tools_pending_on_the_named_servers() {
        let mut document = json!({
            "upstreams": {"mcp": {"servers": [
                {"id": "listed", "region": "eu", "base_url": "http://x"},
                {"id": "open", "region": "eu", "base_url": "http://y"},
            ]}}
        });
        assert!(rewrite_document(&mut document, &["listed".to_owned()]));
        assert_eq!(
            document["upstreams"]["mcp"]["servers"][0]["new_tools"],
            "pending"
        );
        assert!(document["upstreams"]["mcp"]["servers"][1]
            .get("new_tools")
            .is_none());
        assert!(!rewrite_document(&mut json!({}), &["listed".to_owned()]));
    }

    #[test]
    fn catalog_counts_by_status() {
        let mut catalog = Catalog::default();
        catalog
            .servers
            .entry("s".to_owned())
            .or_default()
            .insert("a".to_owned(), ToolStatus::Approved);
        catalog
            .servers
            .entry("s".to_owned())
            .or_default()
            .insert("b".to_owned(), ToolStatus::Pending);
        catalog
            .servers
            .entry("t".to_owned())
            .or_default()
            .insert("c".to_owned(), ToolStatus::Blocked);
        assert_eq!(catalog.counts(), [1, 1, 1]);
    }
}
