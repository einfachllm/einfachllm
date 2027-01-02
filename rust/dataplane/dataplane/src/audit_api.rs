//! The audit read surface.
//!
//! One visibility predicate governs all of it, and the shape of it is
//! deliberate: an `all`-scoped grant sees everything, a team-scoped one sees
//! `team_id IN (...)`. `IN` excludes NULL, and that is load-bearing — org-level
//! rows (a config reload, a failed login, a cross-team user disable) carry
//! `team_id IS NULL` and must never reach a team-scoped viewer. Two routes go
//! further and require org-wide `audit:read` outright, with a 403 rather than
//! a filtered answer: chain verification walks the whole table, and the
//! inference export carries prompt and response content.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use einfachllm_core::errors::detail_response;
use einfachllm_core::rbac::{Permission, Reach};
use serde_json::Value;

use crate::admin_api::{
    all_rows, db_unavailable, json_response, opt_datetime, require, sql_literal, ts_column,
};
use crate::proxy::AppState;
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::audit_outcome::{outcome_of, AuditOutcome};
use einfachllm_core::auth::{Db, RowLike};
use einfachllm_core::dbx::{all_rows_with, Val};

/// A WHERE clause assembled from fragments that may carry bound parameters:
/// every client-supplied value is bound, never interpolated, so the SQL the
/// driver sees contains no value at all. Fragments and their values are
/// pushed together and the values are bound in that order, which is the
/// order the `?` placeholders occur in the final SQL.
#[derive(Default)]
struct Filters {
    fragments: Vec<String>,
    params: Vec<Val>,
}

impl Filters {
    fn push(&mut self, fragment: String, params: Vec<Val>) {
        self.fragments.push(fragment);
        self.params.extend(params);
    }

    fn clause(&self) -> String {
        if self.fragments.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.fragments.join(" AND "))
        }
    }
}

/// The WHERE fragment, or `None` for an unrestricted
/// reach. An empty team set yields `IN ()`, which matches nothing — the
/// fail-closed answer, not an unfiltered one. The team ids are bound, not
/// quoted: they come from the DB, but the same path serves client filters.
fn visibility(reach: &Reach, column: &str) -> Option<(String, Vec<Val>)> {
    if reach.everything {
        return None;
    }
    if reach.teams.is_empty() {
        return Some(("1 = 0".to_owned(), Vec::new()));
    }
    let placeholders = vec!["?"; reach.teams.len()].join(", ");
    Some((
        format!("{column} IN ({placeholders})"),
        reach.teams.iter().map(|id| Val::str(id.as_str())).collect(),
    ))
}

/// A `LIKE '%x%'` on a client-supplied filter, bound as a parameter with
/// LIKE's own wildcards escaped so a `%` in the input matches a literal `%`.
fn icontains(column: &str, value: &str) -> (String, Val) {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    (
        format!("lower({column}) LIKE lower(?) ESCAPE '\\'"),
        Val::str(format!("%{escaped}%")),
    )
}

/// The `actor` filter, widened to the key identities the list resolves: a
/// key's name or prefix. The raw column match stays, so a raw id still works.
/// User emails are deliberately not matched: the list never names users, and
/// a filter that matched them would confirm an identity it does not disclose.
///
/// The `api_keys` subquery is scoped to the viewer's reach, because the
/// widened match is an oracle otherwise: a team-scoped reader could probe
/// another tenant's key names and prefixes, whose rows the list itself never
/// shows. It carries the same predicate as the list — `team_id IN (reach)` for
/// a scoped reach, no predicate for an org-wide one — so a key with a NULL
/// team is matchable only by a viewer who can already see org-level rows.
/// The four patterns bind in the order the fragments name them.
fn actor_filter(value: &str, reach: &Reach) -> (String, Vec<Val>) {
    let (raw, raw_param) = icontains("actor", value);
    let (name, name_param) = icontains("name", value);
    let (prefix, prefix_param) = icontains("prefix", value);
    let mut params = vec![raw_param, name_param, prefix_param];
    let key_scope = match visibility(reach, "team_id") {
        Some((fragment, scope_params)) => {
            params.extend(scope_params);
            format!(" AND {fragment}")
        }
        // An org-wide reach lists every key, NULL team included.
        None => String::new(),
    };
    (
        format!(
            "({raw} OR actor IN (SELECT id FROM api_keys WHERE ({name} OR {prefix}){key_scope}))"
        ),
        params,
    )
}

/// One row's `actor`, resolved for display: the kind of principal it names,
/// and a human label when the viewer could name that identity anyway.
struct ResolvedActor {
    kind: &'static str,
    label: Option<String>,
}

/// SQL list of internal ids (already-escaped, never client input).
fn sql_ids(ids: &[&str]) -> String {
    ids.iter()
        .map(|id| sql_literal(id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolve the distinct `actor` values of one page. `actor` mixes namespaces:
/// `master`, `operator:<user id>`, `user:<user id>`, and bare API-key ids
/// (the gateway's own events name the key, not the human behind it). Labels
/// come from `api_keys` or its delete tombstone only: a key or tombstone
/// whose team is outside the viewer's reach keeps its raw id, and users are
/// never named — an email is not this list's to disclose, whoever the visible
/// row is about.
async fn resolve_actors(
    db: &Db,
    reach: &Reach,
    actors: &[&str],
) -> Result<HashMap<String, ResolvedActor>, sqlx::Error> {
    let mut resolved: HashMap<String, ResolvedActor> = HashMap::new();
    let mut key_ids: Vec<&str> = Vec::new();
    for actor in actors {
        if *actor == "master" {
            resolved.insert(
                (*actor).to_owned(),
                ResolvedActor {
                    kind: "master",
                    label: None,
                },
            );
        } else if actor.strip_prefix("operator:").is_some() {
            resolved.insert(
                (*actor).to_owned(),
                ResolvedActor {
                    kind: "operator",
                    label: None,
                },
            );
        } else if actor.strip_prefix("user:").is_some() {
            resolved.insert(
                (*actor).to_owned(),
                ResolvedActor {
                    kind: "user",
                    label: None,
                },
            );
        } else {
            key_ids.push(actor);
        }
    }
    if !key_ids.is_empty() {
        let mut keys: HashMap<String, (String, Option<String>)> = HashMap::new();
        let sql = format!(
            "SELECT id, name, team_id FROM api_keys WHERE id IN ({})",
            sql_ids(&key_ids)
        );
        for row in all_rows(db, &sql).await? {
            keys.insert(
                row.string_("id"),
                (row.string_("name"), row.opt_string("team_id")),
            );
        }
        let mut tombstones: HashMap<String, (String, Option<String>)> = HashMap::new();
        let sql = format!(
            "SELECT entity_id AS id, name, team_id FROM deleted_entities \
             WHERE kind = 'key' AND entity_id IN ({})",
            sql_ids(&key_ids)
        );
        for row in all_rows(db, &sql).await? {
            tombstones.insert(
                row.string_("id"),
                (row.string_("name"), row.opt_string("team_id")),
            );
        }
        for id in key_ids {
            let (kind, label) = if let Some((name, team_id)) = keys.get(id) {
                (
                    "key",
                    team_visible(reach, team_id.as_deref()).then_some(name.clone()),
                )
            } else if let Some((name, team_id)) = tombstones.get(id) {
                (
                    "deleted_key",
                    team_visible(reach, team_id.as_deref()).then_some(name.clone()),
                )
            } else {
                ("unknown", None)
            };
            resolved.insert(id.to_owned(), ResolvedActor { kind, label });
        }
    }
    Ok(resolved)
}

/// A key or tombstone's team is listable by this viewer, so its name may be
/// shown. `team_id IS NULL` is not listable by a team-scoped viewer, matching
/// the audit list's own `team_id IN (...)` predicate.
fn team_visible(reach: &Reach, team_id: Option<&str>) -> bool {
    reach.everything || team_id.is_some_and(|id| reach.teams.contains(id))
}

fn bounded(params: &HashMap<String, String>, key: &str, default: i64, min: i64, max: i64) -> i64 {
    params
        .get(key)
        .and_then(|raw| raw.parse::<i64>().ok())
        .filter(|value| *value >= min && *value <= max)
        .unwrap_or(default)
}

/// A client-supplied timestamp bound as the dialect's stored instant, quoted
/// for the WHERE clause — parsed, not compared as text: SQLite stores
/// `YYYY-MM-DD HH:MM:SS`, so an ISO value with a `T` would sort past every
/// row of its day, and Postgres would refuse an unparsable one with a 503.
fn ts_bound(
    db: &Db,
    params: &HashMap<String, String>,
    key: &str,
) -> Result<Option<String>, String> {
    Ok(crate::stats_api::parse_dt(params.get(key))?.map(|at| {
        einfachllm_core::stats::lit(&einfachllm_core::stats::windows::sql_instant(db, at))
    }))
}

/// The since/until filters, or the 422 an unparsable bound earns.
fn ts_filters(
    db: &Db,
    params: &HashMap<String, String>,
    request_id: &str,
) -> Result<Vec<String>, Response> {
    let mut filters = Vec::new();
    for (key, op) in [("since", ">="), ("until", "<")] {
        match ts_bound(db, params, key) {
            Ok(Some(instant)) => filters.push(format!("ts {op} {instant}")),
            Ok(None) => {}
            Err(msg) => {
                return Err(detail_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("{key}: {msg}"),
                    request_id,
                ))
            }
        }
    }
    Ok(filters)
}

/// A stored detail as the object it was written from.
pub(crate) fn detail_json(raw: Option<String>) -> Value {
    raw.and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(Value::Null)
}

/// `GET /admin/api/audit` — newest-first page for the SPA viewer, with
/// `total` over the filtered set so the client can page.
pub async fn list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let ctx = match require(&state, &headers, "/admin/api/audit", Permission::AuditRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::AuditRead);
    let mut filters = Filters::default();
    if let Some((fragment, params)) = visibility(&reach, "team_id") {
        filters.push(fragment, params);
    }
    if let Some(actor) = params.get("actor").filter(|v| !v.is_empty()) {
        let (fragment, params) = actor_filter(actor, &reach);
        filters.push(fragment, params);
    }
    if let Some(action) = params.get("action").filter(|v| !v.is_empty()) {
        let (fragment, param) = icontains("action", action);
        filters.push(fragment, vec![param]);
    }
    if let Some(target) = params.get("target").filter(|v| !v.is_empty()) {
        let (fragment, param) = icontains("target", target);
        filters.push(fragment, vec![param]);
    }
    if let Some(raw) = params.get("outcome").filter(|v| !v.is_empty()) {
        let Some(outcome) = AuditOutcome::parse(raw) else {
            return detail_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!(
                    "outcome must be one of 'refused', 'failed', not {}",
                    einfachllm_core::textfmt::quote(raw)
                ),
                &ctx.request_id,
            );
        };
        filters.fragments.push(outcome.sql());
    }
    match ts_filters(&state.db, &params, &ctx.request_id) {
        Ok(bounds) => {
            // The bound is parsed above and rendered by `sql_instant`, which
            // emits only digits, `-`, `:`, `.`, `T` and `+` — it cannot carry a
            // quote or a `?`, so a literal is exact and keeps Postgres from
            // inferring the comparison as text.
            for fragment in bounds {
                filters.fragments.push(fragment);
            }
        }
        Err(resp) => return resp,
    }
    let limit = bounded(&params, "limit", 50, 1, 200);
    let offset = bounded(&params, "offset", 0, 0, i64::MAX);
    let clause = filters.clause();

    let total_sql = format!("SELECT count(*) AS total FROM audit_logs{clause}");
    let total = match all_rows_with(&state.db, &total_sql, &filters.params).await {
        Ok(rows) => rows.first().and_then(|r| r.opt_i64("total")).unwrap_or(0),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    // `ts_column`: a Postgres timestamptz cannot be read back as text.
    let sql = format!(
        "SELECT id, {}, actor, action, target, team_id, request_id, client_ip, detail \
         FROM audit_logs{clause} \
         ORDER BY id DESC LIMIT {limit} OFFSET {offset}",
        ts_column(&state.db, "ts", "ts")
    );
    let rows = match all_rows_with(&state.db, &sql, &filters.params).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    // Resolve the actors of this page only — never the whole table, and never
    // an identity the viewer's reach would not list.
    // A `key.*` event's target is a key id, named under the same rule.
    let named: Vec<String> = rows
        .iter()
        .flat_map(|row| {
            let target = row
                .string_("action")
                .starts_with("key.")
                .then(|| row.string_("target"));
            std::iter::once(row.string_("actor")).chain(target)
        })
        .collect();
    let named_refs: Vec<&str> = named.iter().map(String::as_str).collect();
    let resolved = match resolve_actors(&state.db, &reach, &named_refs).await {
        Ok(resolved) => resolved,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let actor = row.string_("actor");
            let (actor_kind, actor_label) = resolved
                .get(&actor)
                .map(|resolved| (resolved.kind, resolved.label.clone()))
                .unwrap_or(("unknown", None));
            let action = row.string_("action");
            let target = row.string_("target");
            let target_label = action
                .starts_with("key.")
                .then(|| resolved.get(&target)?.label.clone())
                .flatten();
            serde_json::json!({
                "id": row.opt_i64("id"),
                "ts": opt_datetime(row.opt_string("ts")),
                "actor": actor,
                "actor_kind": actor_kind,
                "actor_label": actor_label,
                // What the action name says about the end of the event; null
                // when it says nothing.
                "outcome": outcome_of(&action).map(AuditOutcome::as_str),
                "action": action,
                "target": target,
                "target_label": target_label,
                "team_id": row.opt_string("team_id"),
                // The correlation id of the request that produced the event:
                // joins an audit row to the request log / SIEM record.
                "request_id": row.opt_string("request_id").unwrap_or_default(),
                // Where the caller sat is for whoever watches the whole
                // deployment, not for a team's own view.
                "client_ip": row.opt_string("client_ip").filter(|_| reach.everything),
                "detail": detail_json(row.opt_string("detail")),
            })
        })
        .collect();
    json_response(
        serde_json::json!({"total": total, "items": items}),
        &ctx.request_id,
    )
}

/// `GET /admin/api/audit/deleted` — what an id in a retained usage or audit
/// row used to mean. Same visibility rule as the list: a key tombstone
/// carries the team the key lived in, a team tombstone its own id.
pub async fn list_deleted(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/audit/deleted",
        Permission::AuditRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::AuditRead);
    let mut filters = Filters::default();
    if let Some((fragment, params)) = visibility(&reach, "team_id") {
        filters.push(fragment, params);
    }
    // `kind` is a validated enum, so its value is an internal constant, not
    // client text; it stays a literal rather than becoming a parameter.
    if let Some(kind) = params.get("kind").filter(|v| !v.is_empty()) {
        if kind != "key" && kind != "team" {
            return detail_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!(
                    "kind must be one of 'key', 'team', not {}",
                    einfachllm_core::textfmt::quote(kind)
                ),
                &ctx.request_id,
            );
        }
        filters.fragments.push(format!("kind = '{kind}'"));
    }
    let limit = bounded(&params, "limit", 50, 1, 200);
    let offset = bounded(&params, "offset", 0, 0, i64::MAX);
    let clause = filters.clause();

    let total_sql = format!("SELECT count(*) AS total FROM deleted_entities{clause}");
    let total = match all_rows_with(&state.db, &total_sql, &filters.params).await {
        Ok(rows) => rows.first().and_then(|r| r.opt_i64("total")).unwrap_or(0),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let sql = format!(
        "SELECT id, kind, entity_id, name, team_id, org_id, user_id, prefix, spend, \
         deleted_by, {} FROM deleted_entities{clause} \
         ORDER BY id DESC LIMIT {limit} OFFSET {offset}",
        ts_column(&state.db, "deleted_at", "deleted_at")
    );
    let rows = match all_rows_with(&state.db, &sql, &filters.params).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.opt_i64("id"),
                "kind": row.string_("kind"),
                "entity_id": row.string_("entity_id"),
                "name": row.string_("name"),
                "team_id": row.opt_string("team_id"),
                "org_id": row.opt_string("org_id"),
                "user_id": row.opt_string("user_id"),
                "prefix": row.opt_string("prefix"),
                "spend": row.opt_f64("spend").unwrap_or(0.0),
                "deleted_by": row.string_("deleted_by"),
                "deleted_at": opt_datetime(row.opt_string("deleted_at")),
            })
        })
        .collect();
    json_response(
        serde_json::json!({"total": total, "items": items}),
        &ctx.request_id,
    )
}

/// `GET /admin/api/audit/verify` — walk the tamper-evidence chain across
/// every writer's rows. Org-wide only: a partial walk cannot verify a chain,
/// so a team-scoped grant is refused rather than given a misleading answer.
pub async fn verify_chain(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/audit/verify",
        Permission::AuditRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::AuditRead).everything {
        return detail_response(
            StatusCode::FORBIDDEN,
            "chain verification requires org-wide audit:read",
            &ctx.request_id,
        );
    }
    let sql = format!(
        "SELECT id, {}, actor, action, target, team_id, request_id, client_ip, detail, \
         prev_hash, row_hash FROM audit_logs ORDER BY id",
        ts_column(&state.db, "ts", "ts")
    );
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let verdict = chain_verdict(&rows);
    // The verification is itself on the record, outcome included — and a
    // walk that found a break says so in the trail it was checking.
    state.audit.record(AuditEvent::new(
        ctx.principal.actor(),
        "audit.verify".to_owned(),
        format!(
            "ok={} checked={} pre_chain={}",
            verdict["ok"], verdict["checked"], verdict["pre_chain"]
        ),
        ctx.request_id.clone(),
    ));
    json_response(verdict, &ctx.request_id)
}

/// The walk: every row's `prev_hash` must be its predecessor's `row_hash`
/// and its content must re-hash to its own. Rows are in id order, `ts` as
/// the stored text (`stored_row_hash` canonicalises either dialect's form).
///
/// The encoding is chosen from each row's own stored hash, so legacy rows
/// (bare hex, no `request_id` in the material) keep verifying with no
/// migration while new rows (`v2:<hex>`, `request_id` covered) are checked
/// against the versioned encoding. One ordering rule is enforced on top:
/// once a versioned row has been seen, a later legacy-encoded row is a break — an
/// old writer cannot come after an upgraded one, so such a row is a
/// downgrade (a way to make a tampered row re-derive under the weaker,
/// `request_id`-blind encoding), not a genuine legacy row.
pub(crate) fn chain_verdict(rows: &[Box<dyn RowLike>]) -> Value {
    let mut prev: Option<String> = None;
    let mut checked: i64 = 0;
    let mut pre_chain: i64 = 0;
    let mut head: Option<String> = None;
    let mut first_break: Option<Value> = None;
    let mut seen_v2 = false;
    for row in rows {
        let id = row.opt_i64("id").unwrap_or(0);
        let row_hash = row.opt_string("row_hash");
        let prev_hash = row.opt_string("prev_hash");
        // Hashless rows may predate chaining or have been stripped. Count
        // them as unverified; absence of a hashed row cannot certify them.
        let Some(row_hash) = row_hash else {
            if first_break.is_none() && (checked > 0 || prev_hash.is_some()) {
                first_break = Some(serde_json::json!({
                    "id": id, "reason": "row after the chain start carries no hash"
                }));
            }
            pre_chain += 1;
            continue;
        };
        let recomputed = einfachllm_core::audit::stored_row_hash(
            &row_hash,
            &einfachllm_core::audit::StoredRow {
                prev_hash: prev_hash.as_deref().unwrap_or(""),
                ts: &row.string_("ts"),
                actor: &row.string_("actor"),
                action: &row.string_("action"),
                target: &row.string_("target"),
                team_id: row.opt_string("team_id").as_deref(),
                request_id: row.opt_string("request_id").as_deref(),
                client_ip: row.opt_string("client_ip").as_deref(),
                detail: row.opt_string("detail").as_deref(),
            },
        );
        let v2 = einfachllm_core::audit::is_versioned_hash(&row_hash);
        let downgraded = seen_v2 && !v2;
        if first_break.is_none() {
            // Retention removes an id prefix. The first surviving row is
            // the trust root; its predecessor is still covered by its hash.
            // Only an external archive can attest to a removed prefix.
            // If legacy rows survive, retention cannot have removed the
            // first chained row after them: that row must link to genesis.
            if prev_hash.is_none()
                || (checked == 0
                    && pre_chain > 0
                    && prev_hash.as_deref() != Some(einfachllm_core::audit::GENESIS))
                || prev
                    .as_ref()
                    .is_some_and(|hash| prev_hash.as_ref() != Some(hash))
            {
                first_break = Some(serde_json::json!({
                    "id": id,
                    "reason": "prev_hash does not match the preceding row (deleted or inserted rows)"
                }));
            } else if downgraded {
                first_break = Some(serde_json::json!({
                    "id": id,
                    "reason": "row carries a legacy hash after a versioned row"
                }));
            } else if recomputed != row_hash {
                first_break = Some(serde_json::json!({
                    "id": id, "reason": "row content does not match its stored hash"
                }));
            }
        }
        if v2 {
            seen_v2 = true;
        }
        prev = Some(row_hash.clone());
        head = Some(row_hash);
        checked += 1;
    }
    serde_json::json!({
        "ok": checked > 0 && first_break.is_none(),
        "checked": checked,
        "pre_chain": pre_chain,
        "head": head,
        "first_break": first_break,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn chained(n: usize) -> (sqlx::SqlitePool, Arc<Db>) {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, \
             action TEXT NOT NULL, target TEXT NOT NULL, request_id TEXT, team_id TEXT, \
             ts DATETIME NOT NULL, prev_hash TEXT, row_hash TEXT, \
             client_ip TEXT, detail TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let db = Arc::new(Db::Sqlite(pool.clone()));
        let audit = einfachllm_core::audit::start(db.clone());
        for i in 0..n {
            audit.record(AuditEvent::new(
                "a".to_owned(),
                format!("act.{i}"),
                "t".to_owned(),
                "r".to_owned(),
            ));
        }
        audit.drain().await;
        (pool, db)
    }

    async fn verdict(db: &Db) -> Value {
        let rows = all_rows(
            db,
            "SELECT id, ts, actor, action, target, team_id, request_id, client_ip, detail, \
             prev_hash, row_hash \
             FROM audit_logs ORDER BY id",
        )
        .await
        .unwrap();
        chain_verdict(&rows)
    }

    /// The walk reports the first row that no longer matches: a rewritten
    /// row by its content, a deleted one by the link its successor lost.
    #[tokio::test]
    async fn the_walk_finds_a_rewritten_and_a_deleted_row() {
        let (pool, db) = chained(3).await;
        let clean = verdict(&db).await;
        assert_eq!(clean["ok"], true);
        assert_eq!(clean["checked"], 3);
        assert!(clean["head"].is_string());

        sqlx::query("UPDATE audit_logs SET target = 'x' WHERE id = 2")
            .execute(&pool)
            .await
            .unwrap();
        let rewritten = verdict(&db).await;
        assert_eq!(rewritten["ok"], false);
        assert_eq!(rewritten["first_break"]["id"], 2);
        assert!(rewritten["first_break"]["reason"]
            .as_str()
            .unwrap()
            .contains("content"));

        sqlx::query("UPDATE audit_logs SET target = 't' WHERE id = 2")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(verdict(&db).await["ok"], true);
        sqlx::query("DELETE FROM audit_logs WHERE id = 2")
            .execute(&pool)
            .await
            .unwrap();
        let deleted = verdict(&db).await;
        assert_eq!(deleted["ok"], false);
        assert_eq!(deleted["first_break"]["id"], 3);
        assert!(deleted["first_break"]["reason"]
            .as_str()
            .unwrap()
            .contains("prev_hash"));
    }

    #[tokio::test]
    async fn retained_prefix_uses_the_first_survivor_as_root_but_checks_its_content() {
        let (pool, db) = chained(4).await;
        sqlx::query("DELETE FROM audit_logs WHERE id <= 2")
            .execute(&pool)
            .await
            .unwrap();
        let retained = verdict(&db).await;
        assert_eq!(retained["ok"], true);
        assert_eq!(retained["checked"], 2);

        sqlx::query("UPDATE audit_logs SET target = 'tampered' WHERE id = 3")
            .execute(&pool)
            .await
            .unwrap();
        let modified = verdict(&db).await;
        assert_eq!(modified["ok"], false);
        assert_eq!(modified["first_break"]["id"], 3);

        sqlx::query("UPDATE audit_logs SET prev_hash = NULL WHERE id = 3")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(verdict(&db).await["ok"], false);
    }

    #[tokio::test]
    async fn cleared_leading_hashes_cannot_be_reclassified_as_legacy() {
        for retained_prefix in [0, 2] {
            for stripped in [1, 2] {
                let (pool, db) = chained(6).await;
                sqlx::query("DELETE FROM audit_logs WHERE id <= ?")
                    .bind(retained_prefix)
                    .execute(&pool)
                    .await
                    .unwrap();
                sqlx::query(
                    "UPDATE audit_logs SET row_hash = NULL, prev_hash = NULL WHERE id <= ?",
                )
                .bind(retained_prefix + stripped)
                .execute(&pool)
                .await
                .unwrap();
                let result = verdict(&db).await;
                assert_eq!(
                    result["ok"], false,
                    "retained={retained_prefix} stripped={stripped}"
                );
                assert_eq!(result["first_break"]["id"], retained_prefix + stripped + 1);
            }
        }
    }

    #[tokio::test]
    async fn entirely_hashless_or_empty_history_is_unverifiable() {
        for retained_prefix in [0, 2, 4] {
            let (pool, db) = chained(4).await;
            sqlx::query("DELETE FROM audit_logs WHERE id <= ?")
                .bind(retained_prefix)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("UPDATE audit_logs SET row_hash = NULL, prev_hash = NULL")
                .execute(&pool)
                .await
                .unwrap();
            let result = verdict(&db).await;
            assert_eq!(result["ok"], false, "retained={retained_prefix}");
            assert_eq!(result["checked"], 0);
            assert_eq!(result["pre_chain"], 4 - retained_prefix);
            assert!(result["head"].is_null());
            assert!(result["first_break"].is_null());
        }
    }

    #[tokio::test]
    async fn missing_row_hash_with_predecessor_is_never_legacy() {
        let (pool, db) = chained(3).await;
        sqlx::query("UPDATE audit_logs SET row_hash = NULL")
            .execute(&pool)
            .await
            .unwrap();
        let result = verdict(&db).await;
        assert_eq!(result["ok"], false);
        assert_eq!(result["first_break"]["id"], 1);
    }

    #[tokio::test]
    async fn genuine_legacy_rows_can_precede_the_genesis_root() {
        let (pool, db) = chained(3).await;
        sqlx::query(
            "INSERT INTO audit_logs (id, ts, actor, action, target) \
             VALUES (0, '2000-01-01 00:00:00', 'legacy', 'legacy', 'legacy')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let result = verdict(&db).await;
        assert_eq!(result["ok"], true);
        assert_eq!(result["pre_chain"], 1);
        assert_eq!(result["checked"], 3);
    }

    /// The old newline encoding, re-derived here exactly as the previous
    /// release produced it: a bare hex sha256 over the newline-joined fields,
    /// no `request_id`. Kept in the test so a legacy fixture cannot silently
    /// track a change to the legacy encoding the verifier still relies on.
    fn legacy_row_hash(
        prev_hash: &str,
        ts: &str,
        actor: &str,
        action: &str,
        target: &str,
    ) -> String {
        use sha2::{Digest, Sha256};
        // The writer hashed the canonical form (`T`, six fractional digits),
        // while SQLite stores the naive `Y-m-d H:i:s.f` text.
        let canonical = ts.replacen(' ', "T", 1);
        let material = [prev_hash, &canonical, actor, action, target, ""].join("\n");
        hex::encode(Sha256::digest(material.as_bytes()))
    }

    /// An upgraded deployment does not need a migration: rows written by the
    /// old release (bare hex, no `request_id` in the material) keep verifying
    /// in the same chain, and v2 rows appended after them link to the legacy
    /// head verbatim. Without the version dispatch the upgrade would break
    /// every existing chain.
    #[tokio::test]
    async fn legacy_rows_then_v2_rows_verify_as_one_chain() {
        let (pool, db) = chained(2).await;
        // Replace the two v2 rows the flusher wrote with genuine legacy ones:
        // same fields, old encoding, genesis root, request ids not covered.
        sqlx::query("DELETE FROM audit_logs")
            .execute(&pool)
            .await
            .unwrap();
        let legacy = [
            (
                "2000-01-01 00:00:00.000000",
                "conf-1",
                "auth.invalid_key",
                "m",
            ),
            ("2000-01-01 00:00:01.000000", "conf-1", "model.denied", "m"),
        ];
        let mut prev = einfachllm_core::audit::GENESIS.to_owned();
        for (ts, actor, action, target) in legacy {
            let hash = legacy_row_hash(&prev, ts, actor, action, target);
            sqlx::query(
                "INSERT INTO audit_logs (actor, action, target, request_id, ts, prev_hash, row_hash) \
                 VALUES (?, ?, ?, NULL, ?, ?, ?)",
            )
            .bind(actor)
            .bind(action)
            .bind(target)
            .bind(ts)
            .bind(&prev)
            .bind(&hash)
            .execute(&pool)
            .await
            .unwrap();
            prev = hash;
        }
        // The live writer appends on top of the legacy head.
        let audit = einfachllm_core::audit::start(db.clone());
        audit.record(AuditEvent::new(
            "a".to_owned(),
            "audit.verify".to_owned(),
            "t".to_owned(),
            "r".to_owned(),
        ));
        audit.drain().await;

        let result = verdict(&db).await;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["checked"], 3);
        assert_eq!(result["pre_chain"], 0);
        let stored_head: String =
            sqlx::query_scalar("SELECT row_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(stored_head.starts_with("v2:"), "{stored_head}");
        assert_eq!(result["head"].as_str(), Some(stored_head.as_str()));
        let link: Option<String> =
            sqlx::query_scalar("SELECT prev_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(link.as_deref(), Some(prev.as_str()));

        // A tampered legacy row still breaks: the legacy encoding is applied
        // to the stored bytes, so an edit does not re-derive. (Ids continue
        // past the deleted v2 rows, so the second row's id is looked up.)
        let second: i64 =
            sqlx::query_scalar("SELECT id FROM audit_logs ORDER BY id LIMIT 1 OFFSET 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        sqlx::query("UPDATE audit_logs SET target = 'x' WHERE id = ?")
            .bind(second)
            .execute(&pool)
            .await
            .unwrap();
        let broken = verdict(&db).await;
        assert_eq!(broken["ok"], false);
        assert_eq!(broken["first_break"]["id"], second);
    }

    /// A legacy-encoded row appended after a v2 row is a downgrade, not a
    /// legacy row: an old writer cannot exist after the upgrade, so such a
    /// row is how a tampered row would try to re-derive under the weaker
    /// encoding (which ignores `request_id`). Refused as a break.
    #[tokio::test]
    async fn a_legacy_hash_after_a_v2_row_is_refused() {
        let (pool, db) = chained(2).await;
        let head: String =
            sqlx::query_scalar("SELECT row_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(head.starts_with("v2:"));
        // Append a well-formed *legacy* row that links to the v2 head: it
        // would verify under the legacy encoding, which is the downgrade.
        let ts = "2000-01-01 00:00:00.000000";
        let hash = legacy_row_hash(&head, ts, "a", "forged", "t");
        sqlx::query(
            "INSERT INTO audit_logs (actor, action, target, request_id, ts, prev_hash, row_hash) \
             VALUES ('a', 'forged', 't', 'r', ?, ?, ?)",
        )
        .bind(ts)
        .bind(&head)
        .bind(&hash)
        .execute(&pool)
        .await
        .unwrap();
        let result = verdict(&db).await;
        assert_eq!(result["ok"], false);
        assert_eq!(result["first_break"]["id"], 3);
        assert!(
            result["first_break"]["reason"]
                .as_str()
                .unwrap()
                .contains("legacy"),
            "{result}"
        );
    }

    /// Resolution names keys (and key tombstones) inside the viewer's reach
    /// and never users — an email is not the audit list's to disclose, even
    /// for an org-wide viewer. The `actor` filter matches key names/prefixes
    /// but no email, so it cannot confirm one either.
    #[tokio::test]
    async fn actors_name_keys_in_reach_and_never_users() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for ddl in [
            "CREATE TABLE api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, team_id TEXT, prefix TEXT)",
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT)",
            "CREATE TABLE deleted_entities (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             kind TEXT NOT NULL, entity_id TEXT NOT NULL, name TEXT NOT NULL, team_id TEXT)",
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, team_id TEXT)",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        for (id, name, team, prefix) in [
            ("k1", "Alpha Key", "t1", "sk-al"),
            ("k2", "Beta Key", "t2", "sk-be"),
        ] {
            sqlx::query("INSERT INTO api_keys (id, name, team_id, prefix) VALUES (?, ?, ?, ?)")
                .bind(id)
                .bind(name)
                .bind(team)
                .bind(prefix)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO deleted_entities (kind, entity_id, name, team_id) \
             VALUES ('key', 'k3', 'Gone Key', 't2')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO users (id, email) VALUES ('u1', 'someone@example.com')")
            .execute(&pool)
            .await
            .unwrap();
        for actor in ["k1", "k2", "k3", "user:u1", "operator:u1", "master"] {
            sqlx::query("INSERT INTO audit_logs (actor, action, target) VALUES (?, 'a', 't')")
                .bind(actor)
                .execute(&pool)
                .await
                .unwrap();
        }
        let db = Arc::new(Db::Sqlite(pool.clone()));
        let actors = [
            "master",
            "operator:u1",
            "user:u1",
            "k1",
            "k2",
            "k3",
            "missing",
        ];

        let all = Reach {
            everything: true,
            teams: std::collections::BTreeSet::new(),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        let resolved = resolve_actors(&db, &all, &actors).await.unwrap();
        assert_eq!(resolved["k1"].kind, "key");
        assert_eq!(resolved["k1"].label.as_deref(), Some("Alpha Key"));
        assert_eq!(resolved["k2"].label.as_deref(), Some("Beta Key"));
        assert_eq!(resolved["k3"].kind, "deleted_key");
        assert_eq!(resolved["k3"].label.as_deref(), Some("Gone Key"));
        for (raw, kind) in [
            ("master", "master"),
            ("operator:u1", "operator"),
            ("user:u1", "user"),
            ("missing", "unknown"),
        ] {
            assert_eq!(resolved[raw].kind, kind);
            assert_eq!(resolved[raw].label, None, "{raw} must not be named");
        }

        let scoped = Reach {
            everything: false,
            teams: ["t1".to_owned()].into_iter().collect(),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        let resolved = resolve_actors(&db, &scoped, &actors).await.unwrap();
        assert_eq!(resolved["k1"].label.as_deref(), Some("Alpha Key"));
        assert_eq!(resolved["k2"].kind, "key");
        assert_eq!(resolved["k2"].label, None);
        assert_eq!(resolved["k3"].kind, "deleted_key");
        assert_eq!(resolved["k3"].label, None);
        assert_eq!(resolved["user:u1"].label, None);

        // The filter names keys, never emails: an email substring matches no
        // row even though a visible row's actor is that very user. An
        // org-wide viewer resolves keys across every team.
        for (value, want) in [
            ("Alpha", 1),
            ("sk-al", 1),
            ("someone@example.com", 0),
            ("example.com", 0),
        ] {
            // Bound, never interpolated: the input is a parameter now.
            let (fragment, params) = actor_filter(value, &all);
            let sql = format!("SELECT count(*) AS n FROM audit_logs WHERE {fragment}");
            let n = all_rows_with(&db, &sql, &params).await.unwrap()[0]
                .opt_i64("n")
                .unwrap();
            assert_eq!(n, want, "actor filter {value:?}");
        }
    }

    /// The `actor` filter's key-name/prefix widening is scoped to the
    /// viewer's reach: a team-scoped reader cannot probe another tenant's key
    /// names or prefixes (which the list itself never discloses), while an
    /// org-wide reader still resolves every key. The count and page queries
    /// share this one predicate (both build it from `filters`).
    #[tokio::test]
    async fn the_actor_filter_names_only_keys_in_reach() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for ddl in [
            "CREATE TABLE api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, team_id TEXT, prefix TEXT)",
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, team_id TEXT)",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        for (id, name, team, prefix) in [
            ("k1", "Alpha Key", Some("t1"), "sk-al"),
            ("k2", "Beta Key", Some("t2"), "sk-be"),
            ("k3", "Orphan Key", None, "sk-or"),
        ] {
            sqlx::query("INSERT INTO api_keys (id, name, team_id, prefix) VALUES (?, ?, ?, ?)")
                .bind(id)
                .bind(name)
                .bind(team)
                .bind(prefix)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO audit_logs (actor, action, target, team_id) VALUES (?, 'a', 't', ?)",
            )
            .bind(id)
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();
        }
        let db = Db::Sqlite(pool.clone());
        let scoped = Reach {
            everything: false,
            teams: ["t1".to_owned()].into_iter().collect(),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        let all = Reach {
            everything: true,
            teams: std::collections::BTreeSet::new(),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        async fn count(db: &Db, reach: &Reach, value: &str) -> i64 {
            let (fragment, params) = actor_filter(value, reach);
            let sql = format!("SELECT count(*) AS n FROM audit_logs WHERE {fragment}");
            all_rows_with(db, &sql, &params).await.unwrap()[0]
                .opt_i64("n")
                .unwrap()
        }
        // In reach: matched by name and by prefix.
        assert_eq!(count(&db, &scoped, "Alpha").await, 1);
        assert_eq!(count(&db, &scoped, "sk-al").await, 1);
        // Another tenant's key: the raw actor id still matches (the row is
        // visible only if its team is in reach), but its name/prefix does
        // not resolve through the other tenant's key row.
        assert_eq!(count(&db, &scoped, "Beta").await, 0);
        assert_eq!(count(&db, &scoped, "sk-be").await, 0);
        // A NULL-team key is org-level: only an org-wide viewer matches it.
        assert_eq!(count(&db, &scoped, "Orphan").await, 0);
        assert_eq!(count(&db, &scoped, "sk-or").await, 0);
        // The org-wide viewer still resolves every key, NULL team included.
        assert_eq!(count(&db, &all, "Beta").await, 1);
        assert_eq!(count(&db, &all, "sk-be").await, 1);
        assert_eq!(count(&db, &all, "Orphan").await, 1);
    }

    /// The client-supplied filters are bound, never interpolated: a value
    /// carrying `?`, a quote or a LIKE wildcard reaches the driver as data
    /// (and so survives the Postgres `?`→`$n` rewrite untouched), while the
    /// LIKE semantics stay the same — `%` and `_` match literally.
    #[tokio::test]
    async fn filter_values_are_bound_and_like_wildcards_stay_literal() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for ddl in [
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, actor TEXT, action TEXT, target TEXT)",
            "CREATE TABLE api_keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT)",
        ] {
            sqlx::query(ddl).execute(&pool).await.unwrap();
        }
        for (action, target) in [
            ("100% done", "t"),
            ("what?", "t"),
            ("it's here", "t"),
            ("nope", "t"),
        ] {
            sqlx::query("INSERT INTO audit_logs (action, target) VALUES (?, ?)")
                .bind(action)
                .bind(target)
                .execute(&pool)
                .await
                .unwrap();
        }
        let db = Db::Sqlite(pool.clone());
        for (value, want) in [
            // `%` is a literal: only the row that really contains it matches,
            // and it cannot widen to every row.
            ("%", 1),
            ("100%", 1),
            // A literal `?` is data, not a placeholder.
            ("?", 1),
            // A quote is data, not the end of a literal.
            ("it's", 1),
            ("absent", 0),
        ] {
            let (fragment, param) = icontains("action", value);
            let sql = format!("SELECT count(*) AS n FROM audit_logs WHERE {fragment}");
            let n = all_rows_with(&db, &sql, &[param]).await.unwrap()[0]
                .opt_i64("n")
                .unwrap();
            assert_eq!(n, want, "icontains {value:?}");
        }
        // The actor filter binds three patterns in fragment order (plus the
        // key-scope parameters an org-wide reach does not add): a value
        // containing a placeholder character still answers.
        let all = Reach {
            everything: true,
            teams: std::collections::BTreeSet::new(),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        let (fragment, params) = actor_filter("what?", &all);
        assert_eq!(params.len(), 3);
        let sql = format!("SELECT count(*) AS n FROM audit_logs WHERE {fragment}");
        let n = all_rows_with(&db, &sql, &params).await.unwrap()[0]
            .opt_i64("n")
            .unwrap();
        assert_eq!(n, 0, "no key row exists to match");
    }

    /// A bound is parsed and rendered as the dialect's stored instant, not
    /// compared as the text the client sent; an unparsable one is a 422.
    #[tokio::test]
    async fn time_bounds_are_parsed_not_compared_as_text() {
        let db = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        let params: HashMap<String, String> = [
            ("since".to_owned(), "2026-01-01T00:00:00Z".to_owned()),
            ("until".to_owned(), "2026-02-01".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            ts_filters(&db, &params, "r").unwrap(),
            [
                "ts >= '2026-01-01 00:00:00.000000'",
                "ts < '2026-02-01 00:00:00.000000'"
            ]
        );
        let bad: HashMap<String, String> = [("since".to_owned(), "yesterday".to_owned())]
            .into_iter()
            .collect();
        let resp = ts_filters(&db, &bad, "r").expect_err("refused");
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
