//! Agent-session analytics: the Traffic → Sessions views.
//!
//! Four reads over the usage facts, every one gated by `costs:read` and
//! scoped exactly like the other cost views (`costs_api::scope_filter`):
//!
//! - `GET /admin/api/sessions` — one row per session tag in the window, the
//!   busiest-recent first, with its span, cost, cache hit ratio, context peak
//!   and tool outcomes. Served requests with no session tag but a known
//!   agent come back as ONE clearly-labeled bucket per agent (`session_id`
//!   null, the agent on the row, `untagged: true`) — never as a session id.
//! - `GET /admin/api/sessions/detail?session_id=` — one session as a
//!   timeline: each served turn with the client's time before it, the tools
//!   it asked for and the outcomes it reported back, plus per-model and
//!   per-tool breakdowns.
//! - `GET /admin/api/sessions/agents` — per agent: sessions, cost per
//!   session, session length, error and tool-error rates, its top tools.
//! - `GET /admin/api/sessions/tools` — per tool: calls requested, outcomes
//!   reported, errors, and the measured time.
//!
//! The session and agent tags are client-chosen labels, never a scope: the
//! rows in reach are fixed by the principal's grant, so two tenants tagging
//! the same session id each see only their own share. Names, counts, timings
//! and action labels only — never prompt, arguments or results. The one
//! exception is the detail view's shortened command, captured content that
//! exists only for a key or team with `audit_content` and is shown only to an
//! org-wide auditor (`content_state`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use einfachllm_core::auth::{Db, RowLike};
use einfachllm_core::dbx::all_rows;
use einfachllm_core::rbac::Permission;
use einfachllm_core::stats;

use crate::admin_api::{api_datetime, db_unavailable, json_response, require, ts_column};
use crate::costs_api::{scope_filter, ScopeFilter};
use crate::keys_api::bad_request;
use crate::proxy::AppState;
use crate::stats_api::{bounded, resolve_range, window_filters, StatsQuery};

/// The most turns a session detail returns; a longer session says it was
/// cut (`truncated`) rather than answering an unbounded body.
const MAX_TURNS: i64 = 2000;
/// Top tools listed per agent.
const AGENT_TOP_TOOLS: usize = 5;

#[derive(serde::Deserialize, Default)]
pub struct SessionsQuery {
    window: Option<String>,
    since: Option<String>,
    until: Option<String>,
    agent: Option<String>,
    session_id: Option<String>,
    team_id: Option<String>,
    sort: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
}

impl SessionsQuery {
    fn range_query(&self) -> StatsQuery {
        StatsQuery {
            window: self.window.clone(),
            since: self.since.clone(),
            until: self.until.clone(),
            ..Default::default()
        }
    }

    fn window_label(&self) -> &str {
        self.window.as_deref().unwrap_or("all")
    }

    fn agent(&self) -> Option<&str> {
        self.agent.as_deref().filter(|a| !a.is_empty())
    }

    fn team(&self) -> Option<&str> {
        self.team_id.as_deref().filter(|t| !t.is_empty())
    }
}

/// `team_id` on a fact table that carries the row's team. It is ANDed onto
/// the principal's visibility clause, so it narrows the reach and never
/// widens it: a team outside the reach matches nothing, exactly like a team
/// with no traffic.
fn team_narrowing(table: &str, team: Option<&str>) -> Option<String> {
    team.map(|team| format!("{table}.team_id = {}", stats::lit(team)))
}

/// A row's instant in milliseconds, comparable within one dialect only: the
/// SQLite form counts from the Julian epoch. Every use subtracts two of them.
fn epoch_ms(db: &Db, column: &str) -> String {
    match db {
        Db::Sqlite(_) => format!("(julianday({column}) * 86400000.0)"),
        Db::Postgres(_) => {
            format!("CAST(EXTRACT(EPOCH FROM {column}) * 1000.0 AS DOUBLE PRECISION)")
        }
    }
}

/// A boolean column as 0/1, the same in both dialects.
fn flag(column: &str) -> String {
    format!("CASE WHEN {column} THEN 1 ELSE 0 END")
}

fn where_clause(filters: &[String]) -> String {
    if filters.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filters.join(" AND "))
    }
}

fn ratio(part: i64, whole: i64) -> f64 {
    if whole <= 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

fn pricing_status_label(turns: i64, unpriced_turns: i64) -> &'static str {
    if unpriced_turns <= 0 {
        "exact"
    } else if turns > 0 && unpriced_turns >= turns {
        "unpriced"
    } else {
        "partial"
    }
}

fn parse_ts(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&api_datetime(raw))
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// The per-session aggregate select list shared by the two sides of the
/// sessions query: the real sessions (grouped by their tag) and the
/// untagged bucket (grouped by agent over the no-session rows). The extra
/// `last_ms`/`turns`/`cost` aliases carry the sort keys of the outer union.
fn session_aggregate(db: &Db) -> String {
    let t = epoch_ms(db, "usage_logs.ts");
    format!(
        "min(usage_logs.agent) AS agent, \
         count(DISTINCT usage_logs.agent) AS agents, \
         min(usage_logs.team_id) AS team_id, \
         count(DISTINCT usage_logs.team_id) AS teams, \
         {}, {}, \
         CAST(max({t} + coalesce(usage_logs.latency_ms, 0)) - min({t}) AS DOUBLE PRECISION) \
           AS duration_ms, \
         CAST(sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END) AS BIGINT) \
           AS requests, \
         CAST(sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END) AS BIGINT) AS errors, \
         CAST(coalesce(sum(usage_logs.tokens_in), 0) AS BIGINT) AS tokens_in, \
         CAST(coalesce(sum(usage_logs.tokens_out), 0) AS BIGINT) AS tokens_out, \
         CAST(coalesce(sum(usage_logs.cached_tokens), 0) AS BIGINT) AS cached_tokens, \
         CAST(coalesce(sum(usage_logs.cache_write_tokens), 0) AS BIGINT) AS cache_write_tokens, \
         CAST(coalesce(sum(usage_logs.reasoning_tokens), 0) AS BIGINT) AS reasoning_tokens, \
         CAST(coalesce(sum(usage_logs.cost), 0.0) AS DOUBLE PRECISION) AS cost, \
         CAST(sum(CASE WHEN usage_logs.protocol IS NOT NULL \
                        AND usage_logs.price_input IS NULL \
                        AND usage_logs.price_output IS NULL \
                        AND NOT ({hit} = 1) THEN 1 ELSE 0 END) AS BIGINT) AS unpriced_turns, \
         min(usage_logs.currency) AS currency, \
         CAST(coalesce(sum(usage_logs.tool_call_count), 0) AS BIGINT) AS tool_calls, \
         CAST(coalesce(max(usage_logs.tokens_in), 0) AS BIGINT) AS peak_context, \
         count(DISTINCT usage_logs.model) AS models, \
         CAST(coalesce(sum({hit}), 0) AS BIGINT) AS response_cache_hits, \
         CAST(coalesce(sum(usage_logs.response_cache_saved_tokens), 0) AS BIGINT) \
           AS response_cache_saved_tokens, \
         CAST(coalesce(sum(usage_logs.response_cache_saved_cost), 0.0) AS DOUBLE PRECISION) \
           AS response_cache_saved_cost, \
         max({t}) AS last_ms, \
         count(*) AS turns",
        ts_column(db, "min(usage_logs.ts)", "first_ts"),
        ts_column(db, "max(usage_logs.ts)", "last_ts"),
        hit = flag("usage_logs.response_cache_hit"),
    )
}

/// The per-session aggregate over served `usage_logs` rows: one row per
/// session tag. `requests` counts successes and `errors` failures, as in
/// every other usage view.
fn session_rows_sql(db: &Db, filters: &[String]) -> String {
    let mut tagged = filters.to_vec();
    tagged.push("usage_logs.session_id IS NOT NULL".to_owned());
    format!(
        "SELECT usage_logs.session_id AS session_id, {} FROM usage_logs{} \
         GROUP BY usage_logs.session_id",
        session_aggregate(db),
        where_clause(&tagged),
    )
}

fn session_json(row: &dyn RowLike) -> Value {
    let tokens_in = row.opt_i64("tokens_in").unwrap_or(0);
    let cached = row.opt_i64("cached_tokens").unwrap_or(0);
    let requests = row.opt_i64("requests").unwrap_or(0);
    let errors = row.opt_i64("errors").unwrap_or(0);
    let cost = row.opt_f64("cost").unwrap_or(0.0);
    let turns = row.opt_i64("turns").unwrap_or(requests + errors);
    let unpriced_turns = row.opt_i64("unpriced_turns").unwrap_or(0);
    let pricing_status = pricing_status_label(turns, unpriced_turns);
    json!({
        "session_id": row.opt_string("session_id"),
        "agent": row.opt_string("agent"),
        "agents": row.opt_i64("agents").unwrap_or(0),
        "team_id": row.opt_string("team_id"),
        "teams": row.opt_i64("teams").unwrap_or(0),
        "first_ts": row.opt_string("first_ts").map(|t| api_datetime(&t)),
        "last_ts": row.opt_string("last_ts").map(|t| api_datetime(&t)),
        "duration_ms": row.opt_f64("duration_ms").unwrap_or(0.0).max(0.0).round() as i64,
        "requests": requests,
        "errors": errors,
        "error_rate": stats::error_rate(requests, errors),
        "tokens": tokens_in + row.opt_i64("tokens_out").unwrap_or(0),
        "tokens_in": tokens_in,
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": cached,
        "cache_write_tokens": row.opt_i64("cache_write_tokens").unwrap_or(0),
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cache_hit_ratio": ratio(cached, tokens_in),
        "cost": cost,
        "currency": row.opt_string("currency"),
        "pricing_status": pricing_status,
        "unpriced_turns": unpriced_turns,
        "tool_calls": row.opt_i64("tool_calls").unwrap_or(0),
        "peak_context": row.opt_i64("peak_context").unwrap_or(0),
        "models": row.opt_i64("models").unwrap_or(0),
        "response_cache_hits": row.opt_i64("response_cache_hits").unwrap_or(0),
        "response_cache_saved_tokens": row.opt_i64("response_cache_saved_tokens").unwrap_or(0),
        "response_cache_saved_cost": row.opt_f64("response_cache_saved_cost").unwrap_or(0.0),
    })
}

/// The base filters of a usage read: served rows in the principal's reach
/// and the window. No session requirement: rows with no session tag but a
/// known agent form the untagged per-agent bucket (the sessions list and the
/// per-agent view count it as one session); rows with neither a session nor
/// an agent are nobody's session and stay out of both.
fn usage_filters(
    db: &Db,
    sf: &ScopeFilter,
    range: (Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    team: Option<&str>,
) -> Vec<String> {
    let mut filters = vec![stats::is_served(db).to_owned()];
    filters.extend(sf.visibility());
    filters.extend(window_filters(db, "usage_logs.ts", range.0, range.1));
    filters.extend(team_narrowing("usage_logs", team));
    filters
}

fn outcome_filters(
    db: &Db,
    sf: &ScopeFilter,
    range: (Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    team: Option<&str>,
) -> Vec<String> {
    let mut filters = sf.visibility_on("tool_results");
    filters.extend(window_filters(db, "tool_results.ts", range.0, range.1));
    filters.extend(team_narrowing("tool_results", team));
    filters
}

/// Authenticate, resolve the window and the scope: the preamble of every
/// read here.
async fn preamble(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    path: &str,
    q: &SessionsQuery,
) -> Result<
    (
        String,
        ScopeFilter,
        (Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    ),
    Response,
> {
    let ctx = require(state, headers, path, Permission::CostsRead).await?;
    let range = resolve_range(&q.range_query(), Utc::now())
        .map_err(|msg| bad_request(&msg, &ctx.request_id))?;
    let sf = scope_filter(state, &ctx.principal)
        .await
        .map_err(|_| db_unavailable(&ctx.request_id))?;
    Ok((ctx.request_id, sf, range))
}

/// `GET /admin/api/sessions` — the sessions in the window, plus the
/// untagged per-agent bucket for the session-less agent rows (session id
/// null, agent set, `untagged: true`). `sort` is `recent` (last activity,
/// the default), `cost`, `requests` or `duration`; `agent` and `team_id`
/// narrow to one agent tag / team.
pub async fn sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SessionsQuery>,
) -> Response {
    let (request_id, sf, range) = match preamble(&state, &headers, "/admin/api/sessions", &q).await
    {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    let (Some(limit), Some(offset)) = (
        bounded(q.limit.as_ref(), 50, 1, 200),
        bounded(q.offset.as_ref(), 0, 0, i64::MAX),
    ) else {
        return crate::admin_api::invalid_query(&request_id);
    };
    let order = match q.sort.as_deref().unwrap_or("recent") {
        "recent" => "last_ms DESC".to_owned(),
        "cost" => "cost DESC".to_owned(),
        "requests" => "turns DESC".to_owned(),
        "duration" => "duration_ms DESC".to_owned(),
        _ => return crate::admin_api::invalid_query(&request_id),
    };
    let mut filters = usage_filters(&state.db, &sf, range, q.team());
    if let Some(agent) = q.agent() {
        filters.push(format!("usage_logs.agent = {}", stats::lit(agent)));
    }
    // Real sessions plus the untagged per-agent buckets, one top list: the
    // session-tagged rows grouped by their tag and the no-session rows with
    // an agent grouped by theirs (the agent column carries the agent, the
    // session id stays null). `(session_id IS NULL)` sorts the buckets after
    // the real sessions on ties the same way in both dialects, and the
    // `byte_order` pin keeps the tag tie-break dialect-independent.
    let bucket_filters = {
        let mut f = filters.clone();
        f.push("usage_logs.session_id IS NULL".to_owned());
        f.push("usage_logs.agent IS NOT NULL".to_owned());
        f
    };
    let sql = format!(
        "SELECT * FROM ({} UNION ALL SELECT NULL AS session_id, {} FROM usage_logs{} \
         GROUP BY usage_logs.agent) AS u \
         ORDER BY {order}, (session_id IS NULL) ASC, {}, {} ASC LIMIT {limit} OFFSET {offset}",
        session_rows_sql(&state.db, &filters),
        session_aggregate(&state.db),
        where_clause(&bucket_filters),
        stats::byte_order(&state.db, "session_id"),
        stats::byte_order(&state.db, "agent"),
    );
    let total_sql = format!(
        "SELECT count(DISTINCT usage_logs.session_id) AS n, \
         count(DISTINCT CASE WHEN usage_logs.session_id IS NULL \
           THEN usage_logs.agent END) AS buckets FROM usage_logs{}",
        where_clause(&filters)
    );
    let totals = match all_rows(&state.db, &total_sql).await {
        Ok(rows) => (
            rows.first().and_then(|r| r.opt_i64("n")).unwrap_or(0),
            rows.first().and_then(|r| r.opt_i64("buckets")).unwrap_or(0),
        ),
        Err(_) => return db_unavailable(&request_id),
    };
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    let mut items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut item = session_json(row.as_ref());
            // The union's bucket side is the only source of a null session
            // id, so the flag travels with the row: additive, and never
            // mistakable for a client-sent session id.
            item["untagged"] = json!(item["session_id"].is_null());
            // A bucket has no session id, so no tool-outcome query ever
            // touches it; defaulting every row keeps the item shape the same
            // on a page made up of buckets alone.
            item["tool_results"] = json!(0);
            item["tool_errors"] = json!(0);
            item
        })
        .collect();
    let total = totals.0 + totals.1;

    // The page's tool outcomes, one query for every listed session.
    let ids: Vec<String> = items
        .iter()
        .filter_map(|item| item["session_id"].as_str().map(str::to_owned))
        .collect();
    if !ids.is_empty() {
        let mut filters = outcome_filters(&state.db, &sf, range, q.team());
        filters.push(stats::in_list("tool_results.session_id", &ids));
        let sql = format!(
            "SELECT tool_results.session_id AS session_id, count(*) AS results, \
             CAST(sum({}) AS BIGINT) AS errors FROM tool_results{} \
             GROUP BY tool_results.session_id",
            flag("tool_results.is_error"),
            where_clause(&filters)
        );
        let outcomes = match all_rows(&state.db, &sql).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&request_id),
        };
        let by_id: HashMap<String, (i64, i64)> = outcomes
            .iter()
            .map(|row| {
                (
                    row.string_("session_id"),
                    (
                        row.opt_i64("results").unwrap_or(0),
                        row.opt_i64("errors").unwrap_or(0),
                    ),
                )
            })
            .collect();
        for item in &mut items {
            let (results, errors) = item["session_id"]
                .as_str()
                .and_then(|id| by_id.get(id).copied())
                .unwrap_or((0, 0));
            item["tool_results"] = json!(results);
            item["tool_errors"] = json!(errors);
        }
    }
    json_response(
        json!({
            "scope": sf.scope,
            "window": q.window_label(),
            "total": total,
            "items": items,
        }),
        &request_id,
    )
}

/// One served turn of a session, as the detail lists it.
fn turn_json(row: &dyn RowLike) -> Value {
    let tokens_in = row.opt_i64("tokens_in").unwrap_or(0);
    let cached = row.opt_i64("cached_tokens").unwrap_or(0);
    let fallbacks = row
        .opt_string("tried_targets")
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .map_or(0, |tried| tried.len());
    json!({
        "ts": row.opt_string("ts").map(|t| api_datetime(&t)),
        "request_id": row.string_("request_id"),
        "model": row.string_("model"),
        "provider_id": row.opt_string("provider_id"),
        "agent": row.opt_string("agent"),
        "status": row.string_("status"),
        "status_code": row.opt_i64("status_code"),
        "tokens_in": tokens_in,
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": cached,
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cache_hit_ratio": ratio(cached, tokens_in),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        "latency_ms": row.opt_i64("latency_ms").unwrap_or(0),
        "ttft_ms": row.opt_i64("ttft_ms"),
        "finish_reason": row.opt_string("finish_reason"),
        "tool_call_count": row.opt_i64("tool_call_count").unwrap_or(0),
        "fallbacks": fallbacks,
        "response_cache_hit": row.opt_bool("response_cache_hit").unwrap_or(false),
        "response_cache_saved_tokens": row.opt_i64("response_cache_saved_tokens").unwrap_or(0),
        "response_cache_saved_cost": row.opt_f64("response_cache_saved_cost").unwrap_or(0.0),
    })
}

#[derive(Default)]
struct ToolTally {
    requested: i64,
    results: i64,
    errors: i64,
    timed: i64,
    timed_ms: i64,
    max_ms: Option<i64>,
    source: Option<String>,
}

impl ToolTally {
    fn add_outcome(&mut self, is_error: bool, duration_ms: Option<i64>, batch_size: i64) {
        self.results += 1;
        self.errors += i64::from(is_error);
        // A time is attributable to one tool only when its turn ran one.
        if let (Some(ms), 1) = (duration_ms, batch_size) {
            self.timed += 1;
            self.timed_ms += ms;
            self.max_ms = Some(self.max_ms.map_or(ms, |m| m.max(ms)));
        }
    }

    fn to_json(&self, name: &str) -> Value {
        json!({
            "tool_name": name,
            "source": self.source,
            "requested": self.requested,
            "results": self.results,
            "errors": self.errors,
            "error_rate": ratio(self.errors, self.results),
            "timed": self.timed,
            "avg_duration_ms": (self.timed > 0)
                .then(|| self.timed_ms as f64 / self.timed as f64),
            "max_duration_ms": self.max_ms,
        })
    }
}

/// `GET /admin/api/sessions/detail?session_id=&team_id=` — one session, whole:
/// the window does not cut a session in half; `team_id` narrows to one team in
/// reach. 404 when nothing in reach carries the tag.
pub async fn session_detail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SessionsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/sessions/detail",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let request_id = ctx.request_id.clone();
    let Some(session_id) = q.session_id.as_deref().filter(|s| !s.is_empty()) else {
        return crate::admin_api::invalid_query(&request_id);
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&request_id),
    };
    let db = &state.db;
    let session = stats::lit(session_id);

    let mut filters = vec![
        format!("usage_logs.session_id = {session}"),
        stats::is_served(db).to_owned(),
    ];
    filters.extend(sf.visibility());
    filters.extend(team_narrowing("usage_logs", q.team()));
    let sql = format!(
        "SELECT usage_logs.id, {}, usage_logs.request_id, usage_logs.model, \
         usage_logs.provider_id, usage_logs.protocol, usage_logs.agent, usage_logs.status, \
         CAST(usage_logs.status_code AS BIGINT) AS status_code, usage_logs.tokens_in, \
         usage_logs.tokens_out, usage_logs.cached_tokens, usage_logs.cache_write_tokens, \
         usage_logs.reasoning_tokens, usage_logs.cost, usage_logs.currency, \
         usage_logs.price_input, usage_logs.price_output, usage_logs.price_cache_ratio, \
         usage_logs.price_cached_input, usage_logs.price_cache_write, \
         usage_logs.price_reasoning_output, usage_logs.chain_id, \
         CAST(usage_logs.chain_depth AS BIGINT) AS chain_depth, \
         usage_logs.latency_ms, usage_logs.ttft_ms, usage_logs.finish_reason, \
         usage_logs.tool_call_count, usage_logs.tried_targets, usage_logs.response_cache_hit, \
         usage_logs.response_cache_saved_tokens, usage_logs.response_cache_saved_cost \
         FROM usage_logs{} \
         ORDER BY usage_logs.ts ASC, usage_logs.id ASC LIMIT {}",
        ts_column(db, "usage_logs.ts", "ts"),
        where_clause(&filters),
        MAX_TURNS + 1
    );
    let mut rows = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    let truncated = rows.len() as i64 > MAX_TURNS;
    rows.truncate(MAX_TURNS as usize);

    let mut filters = vec![format!("tool_results.session_id = {session}")];
    filters.extend(sf.visibility_on("tool_results"));
    filters.extend(team_narrowing("tool_results", q.team()));
    let sql = format!(
        "SELECT tool_results.request_id, tool_results.source, tool_results.tool_name, \
         tool_results.call_id, {} AS is_error, tool_results.duration_ms, \
         tool_results.batch_size, tool_results.actions, tool_results.confidence, \
         tool_results.command FROM tool_results{} ORDER BY tool_results.id ASC",
        flag("tool_results.is_error"),
        where_clause(&filters)
    );
    let outcomes = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    if rows.is_empty() && outcomes.is_empty() {
        return einfachllm_core::errors::detail_response(
            axum::http::StatusCode::NOT_FOUND,
            &format!(
                "no records for session {}",
                einfachllm_core::textfmt::quote(session_id)
            ),
            &request_id,
        );
    }

    let mut filters = vec![format!("tool_call_logs.session_id = {session}")];
    filters.extend(sf.visibility_on("tool_call_logs"));
    filters.extend(team_narrowing("tool_call_logs", q.team()));
    let sql = format!(
        "SELECT tool_call_logs.request_id, tool_call_logs.tool_name, \
         CAST(sum(tool_call_logs.count) AS BIGINT) AS calls FROM tool_call_logs{} \
         GROUP BY tool_call_logs.request_id, tool_call_logs.tool_name \
         ORDER BY tool_call_logs.request_id, tool_call_logs.tool_name",
        where_clause(&filters)
    );
    let requested = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };

    let mut tools: BTreeMap<String, ToolTally> = BTreeMap::new();
    let mut requested_by_turn: HashMap<String, Vec<Value>> = HashMap::new();
    for row in &requested {
        let name = row.string_("tool_name");
        let calls = row.opt_i64("calls").unwrap_or(0);
        tools.entry(name.clone()).or_default().requested += calls;
        if let Some(rid) = row.opt_string("request_id") {
            requested_by_turn
                .entry(rid)
                .or_default()
                .push(json!({"tool_name": name, "calls": calls}));
        }
    }
    // A stored command is captured content, under the same bar as the request
    // browser's: the deployment shows content and the viewer is an org-wide
    // auditor. Its existence is reported either way.
    let content_state = if outcomes
        .iter()
        .all(|row| row.opt_string("command").is_none())
    {
        "none"
    } else if state.current_config().expose_content_in_admin
        && ctx.principal.reach(Permission::AuditRead).everything
    {
        "visible"
    } else {
        "hidden"
    };
    if content_state == "visible" {
        state.audit.record(einfachllm_core::audit::AuditEvent::new(
            ctx.principal.actor(),
            "inference_audit.view".to_owned(),
            format!("session_id={session_id}"),
            request_id.clone(),
        ));
    }
    let mut results_by_turn: HashMap<String, Vec<Value>> = HashMap::new();
    for row in &outcomes {
        let name = row.string_("tool_name");
        let is_error = row.opt_i64("is_error").unwrap_or(0) != 0;
        let duration = row.opt_i64("duration_ms");
        let batch = row.opt_i64("batch_size").unwrap_or(0);
        let tally = tools.entry(name.clone()).or_default();
        tally.add_outcome(is_error, duration, batch);
        tally.source = row.opt_string("source");
        results_by_turn
            .entry(row.string_("request_id"))
            .or_default()
            .push(json!({
                "tool_name": name,
                "call_id": row.opt_string("call_id"),
                "is_error": is_error,
                "duration_ms": duration,
                "source": row.opt_string("source"),
                "actions": row.opt_string("actions").map_or_else(Vec::new, |ids| {
                    ids.split(',').map(str::to_owned).collect()
                }),
                "confidence": row.opt_string("confidence"),
                "command": row.opt_string("command").filter(|_| content_state == "visible"),
            }));
    }

    // The turns, each with the client's time since the previous turn ended.
    let mut turns = Vec::with_capacity(rows.len());
    let mut models: BTreeMap<String, (i64, i64, f64)> = BTreeMap::new();
    let mut agents: Vec<String> = Vec::new();
    let mut prev_end: Option<DateTime<Utc>> = None;
    let (mut first, mut last_end): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = (None, None);
    let (mut client_ms, mut model_ms) = (0i64, 0i64);
    let mut totals = (0i64, 0i64, 0i64, 0i64, 0i64, 0.0f64, 0i64, 0i64, 0i64);
    // Response-cache hits among the turns: count, saved tokens, saved cost.
    let mut saved = (0i64, 0i64, 0.0f64);
    let mut cache_write_tokens_total = 0i64;
    let mut reasoning_tokens_total = 0i64;
    let mut unpriced_turns = 0i64;
    let mut currency: Option<String> = None;
    let (mut llm_cost, mut tool_cost) = (0.0f64, 0.0f64);
    let mut breakdown = einfachllm_core::metering::CostBreakdown::default();
    let mut by_hop: BTreeMap<(i64, Option<String>), (i64, f64)> = BTreeMap::new();
    for row in &rows {
        let mut turn = turn_json(row.as_ref());
        let start = row.opt_string("ts").as_deref().and_then(parse_ts);
        let latency = row.opt_i64("latency_ms").unwrap_or(0).max(0);
        let gap = match (prev_end, start) {
            (Some(prev), Some(start)) => {
                Some((start - prev).num_milliseconds()).filter(|gap| *gap >= 0)
            }
            _ => None,
        };
        client_ms += gap.unwrap_or(0);
        model_ms += latency;
        turn["client_ms"] = json!(gap);
        let rid = row.string_("request_id");
        turn["tools_requested"] = json!(requested_by_turn.remove(&rid).unwrap_or_default());
        turn["tool_results"] = json!(results_by_turn.remove(&rid).unwrap_or_default());
        if let Some(start) = start {
            let end = start + chrono::Duration::milliseconds(latency);
            first = Some(first.map_or(start, |f| f.min(start)));
            last_end = Some(last_end.map_or(end, |l| l.max(end)));
            prev_end = Some(prev_end.map_or(end, |p| p.max(end)));
        }
        let row_agent = row.opt_string("agent");
        if let Some(agent) = &row_agent {
            if !agents.contains(agent) {
                agents.push(agent.clone());
            }
        }
        let success = row.string_("status") == "success";
        let tokens_in = row.opt_i64("tokens_in").unwrap_or(0);
        let tokens_out = row.opt_i64("tokens_out").unwrap_or(0);
        let cached_tokens = row.opt_i64("cached_tokens").unwrap_or(0);
        let cache_write_tokens = row.opt_i64("cache_write_tokens").unwrap_or(0);
        let reasoning_tokens = row.opt_i64("reasoning_tokens").unwrap_or(0);
        let cost = row.opt_f64("cost").unwrap_or(0.0);
        let is_cache_hit = turn["response_cache_hit"].as_bool().unwrap_or(false);
        let protocol = row.opt_string("protocol");
        if currency.is_none() {
            currency = row.opt_string("currency");
        }
        if protocol.is_some() {
            llm_cost += cost;
            let price_in = row.opt_f64("price_input");
            let price_out = row.opt_f64("price_output");
            if price_in.is_none() && price_out.is_none() && !is_cache_hit {
                unpriced_turns += 1;
            } else {
                let b = einfachllm_core::metering::compute_cost_breakdown(
                    einfachllm_core::metering::Prices {
                        input: price_in,
                        output: price_out,
                        cache_ratio: row.opt_f64("price_cache_ratio").unwrap_or(1.0),
                        cached_input: row.opt_f64("price_cached_input"),
                        cache_write: row.opt_f64("price_cache_write"),
                        reasoning_output: row.opt_f64("price_reasoning_output"),
                    },
                    einfachllm_core::metering::ParsedUsage {
                        tokens_in,
                        tokens_out,
                        cached_tokens,
                        cache_write_tokens,
                        reasoning_tokens,
                    },
                );
                breakdown.input += b.input;
                breakdown.cache_read += b.cache_read;
                breakdown.cache_write += b.cache_write;
                breakdown.output += b.output;
                breakdown.reasoning += b.reasoning;
            }
        } else if !is_cache_hit {
            tool_cost += cost;
        }
        let hop_depth = row.opt_i64("chain_depth").unwrap_or(0);
        let hop = by_hop.entry((hop_depth, row_agent)).or_default();
        hop.0 += 1;
        hop.1 += cost;

        let model = models.entry(row.string_("model")).or_default();
        model.0 += 1;
        model.1 += tokens_in + tokens_out;
        model.2 += cost;
        totals.0 += i64::from(success);
        totals.1 += i64::from(!success);
        totals.2 += tokens_in;
        totals.3 += tokens_out;
        totals.4 += cached_tokens;
        cache_write_tokens_total += cache_write_tokens;
        reasoning_tokens_total += reasoning_tokens;
        totals.5 += cost;
        totals.6 += row.opt_i64("tool_call_count").unwrap_or(0);
        totals.7 = totals.7.max(tokens_in);
        totals.8 += turn["fallbacks"].as_i64().unwrap_or(0);
        if is_cache_hit {
            saved.0 += 1;
            saved.1 += turn["response_cache_saved_tokens"].as_i64().unwrap_or(0);
            saved.2 += turn["response_cache_saved_cost"].as_f64().unwrap_or(0.0);
        }
        turns.push(turn);
    }
    // Outcomes reported on a turn no longer in reach (or past the cap) are
    // still counted in the per-tool totals above; they have no turn to sit on.
    let tool_results: i64 = tools.values().map(|t| t.results).sum();
    let tool_errors: i64 = tools.values().map(|t| t.errors).sum();
    let mut tool_list: Vec<Value> = tools.iter().map(|(name, t)| t.to_json(name)).collect();
    tool_list.sort_by(|a, b| {
        let calls = |v: &Value| {
            v["requested"]
                .as_i64()
                .unwrap_or(0)
                .max(v["results"].as_i64().unwrap_or(0))
        };
        calls(b).cmp(&calls(a))
    });
    let pricing_status = pricing_status_label(rows.len() as i64, unpriced_turns);
    let summary = json!({
        "first_ts": first.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "last_ts": last_end.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "duration_ms": match (first, last_end) {
            (Some(f), Some(l)) => (l - f).num_milliseconds(),
            _ => 0,
        },
        "model_ms": model_ms,
        "client_ms": client_ms,
        "requests": totals.0,
        "errors": totals.1,
        "error_rate": stats::error_rate(totals.0, totals.1),
        "tokens_in": totals.2,
        "tokens_out": totals.3,
        "tokens": totals.2 + totals.3,
        "cached_tokens": totals.4,
        "cache_write_tokens": cache_write_tokens_total,
        "reasoning_tokens": reasoning_tokens_total,
        "cache_hit_ratio": ratio(totals.4, totals.2),
        "cost": totals.5,
        "currency": currency.unwrap_or_else(|| state.current_config().currency.clone()),
        "pricing_status": pricing_status,
        "unpriced_turns": unpriced_turns,
        "cost_breakdown": {
            "llm_cost": llm_cost,
            "tool_cost": tool_cost,
            "input_cost": breakdown.input,
            "cache_read_cost": breakdown.cache_read,
            "cache_write_cost": breakdown.cache_write,
            "output_cost": breakdown.output,
            "reasoning_cost": breakdown.reasoning,
        },
        "tool_calls": totals.6,
        "tool_results": tool_results,
        "tool_errors": tool_errors,
        "tool_error_rate": ratio(tool_errors, tool_results),
        "peak_context": totals.7,
        "fallbacks": totals.8,
        "response_cache_hits": saved.0,
        "response_cache_saved_tokens": saved.1,
        "response_cache_saved_cost": saved.2,
    });
    let hops: Vec<Value> = by_hop
        .into_iter()
        .map(|((chain_depth, agent), (requests, cost))| {
            json!({
                "chain_depth": chain_depth,
                "agent": agent,
                "requests": requests,
                "cost": cost,
            })
        })
        .collect();
    json_response(
        json!({
            "session_id": session_id,
            "scope": sf.scope,
            "agents": agents,
            "summary": summary,
            "by_hop": hops,
            "models": models.iter().map(|(model, (requests, tokens, cost))| json!({
                "model": model, "requests": requests, "tokens": tokens, "cost": cost,
            })).collect::<Vec<Value>>(),
            "tools": tool_list,
            "turns": turns,
            "truncated": truncated,
            "content_state": content_state,
        }),
        &request_id,
    )
}

/// `GET /admin/api/sessions/agents` — per agent tag, over served requests in
/// the window: sessions, cost and length per session, error and tool-error
/// rates, and the agent's busiest tools. A session-less agent's traffic
/// counts as the agent's one untagged bucket.
pub async fn agents(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SessionsQuery>,
) -> Response {
    let (request_id, sf, range) =
        match preamble(&state, &headers, "/admin/api/sessions/agents", &q).await {
            Ok(parts) => parts,
            Err(resp) => return resp,
        };
    let db = &state.db;
    let t = epoch_ms(db, "usage_logs.ts");
    // A row with neither a session nor an agent is nobody's session and
    // stays out of the per-agent view; the agent-less bucket the view does
    // show is the session-tagged, agent-less traffic it always grouped.
    let mut filters = usage_filters(db, &sf, range, q.team());
    filters.push("(usage_logs.session_id IS NOT NULL OR usage_logs.agent IS NOT NULL)".to_owned());
    // The averages are taken over doubles: Postgres averages integers as
    // `numeric`, whose rounding differs from SQLite's double in the last
    // digit (11/9 read 1.222222222222222 instead of 1.2222222222222223).
    let sql = format!(
        "SELECT s.agent AS agent, count(*) AS sessions, \
         CAST(sum(s.requests) AS BIGINT) AS requests, CAST(sum(s.errors) AS BIGINT) AS errors, \
         CAST(sum(s.tokens_in) AS BIGINT) AS tokens_in, \
         CAST(sum(s.tokens_out) AS BIGINT) AS tokens_out, \
         CAST(sum(s.cached) AS BIGINT) AS cached_tokens, \
         CAST(sum(s.cost) AS DOUBLE PRECISION) AS cost, \
         CAST(sum(s.tool_calls) AS BIGINT) AS tool_calls, \
         avg(CAST(s.duration_ms AS DOUBLE PRECISION)) AS avg_duration_ms, \
         avg(CAST(s.turns AS DOUBLE PRECISION)) AS avg_requests, \
         CAST(max(s.cost) AS DOUBLE PRECISION) AS max_session_cost \
         FROM (SELECT usage_logs.agent AS agent, usage_logs.session_id AS session_id, \
           count(*) AS turns, \
           sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END) AS requests, \
           sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END) AS errors, \
           coalesce(sum(usage_logs.tokens_in), 0) AS tokens_in, \
           coalesce(sum(usage_logs.tokens_out), 0) AS tokens_out, \
           coalesce(sum(usage_logs.cached_tokens), 0) AS cached, \
           coalesce(sum(usage_logs.cost), 0.0) AS cost, \
           coalesce(sum(usage_logs.tool_call_count), 0) AS tool_calls, \
           max({t} + coalesce(usage_logs.latency_ms, 0)) - min({t}) AS duration_ms \
           FROM usage_logs{} GROUP BY usage_logs.agent, usage_logs.session_id) s \
         GROUP BY s.agent ORDER BY count(*) DESC, s.agent ASC LIMIT 100",
        where_clause(&filters)
    );
    let rows = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    let sql = format!(
        "SELECT tool_results.agent AS agent, tool_results.tool_name AS tool_name, \
         count(*) AS results, CAST(sum({}) AS BIGINT) AS errors FROM tool_results{} \
         GROUP BY tool_results.agent, tool_results.tool_name",
        flag("tool_results.is_error"),
        where_clause(&outcome_filters(db, &sf, range, q.team()))
    );
    let outcomes = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    // Per agent (NULL as its own group): its outcome totals and top tools.
    let mut per_agent: HashMap<Option<String>, Vec<(String, i64, i64)>> = HashMap::new();
    for row in &outcomes {
        per_agent.entry(row.opt_string("agent")).or_default().push((
            row.string_("tool_name"),
            row.opt_i64("results").unwrap_or(0),
            row.opt_i64("errors").unwrap_or(0),
        ));
    }
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let agent = row.opt_string("agent");
            let sessions = row.opt_i64("sessions").unwrap_or(0);
            let requests = row.opt_i64("requests").unwrap_or(0);
            let errors = row.opt_i64("errors").unwrap_or(0);
            let tokens_in = row.opt_i64("tokens_in").unwrap_or(0);
            let cached = row.opt_i64("cached_tokens").unwrap_or(0);
            let cost = row.opt_f64("cost").unwrap_or(0.0);
            let mut tools = per_agent.remove(&agent).unwrap_or_default();
            tools.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let tool_results: i64 = tools.iter().map(|t| t.1).sum();
            let tool_errors: i64 = tools.iter().map(|t| t.2).sum();
            json!({
                "agent": agent,
                "sessions": sessions,
                "requests": requests,
                "errors": errors,
                "error_rate": stats::error_rate(requests, errors),
                "tokens_in": tokens_in,
                "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
                "cached_tokens": cached,
                "cache_hit_ratio": ratio(cached, tokens_in),
                "cost": cost,
                "avg_session_cost": if sessions > 0 { cost / sessions as f64 } else { 0.0 },
                "max_session_cost": row.opt_f64("max_session_cost").unwrap_or(0.0),
                "avg_session_requests": row.opt_f64("avg_requests").unwrap_or(0.0),
                "avg_session_duration_ms": row.opt_f64("avg_duration_ms").unwrap_or(0.0).max(0.0),
                "tool_calls": row.opt_i64("tool_calls").unwrap_or(0),
                "tool_results": tool_results,
                "tool_errors": tool_errors,
                "tool_error_rate": ratio(tool_errors, tool_results),
                "top_tools": tools.iter().take(AGENT_TOP_TOOLS).map(|(name, results, errors)| json!({
                    "tool_name": name, "results": results, "errors": errors,
                })).collect::<Vec<Value>>(),
            })
        })
        .collect();
    json_response(
        json!({
            "scope": sf.scope,
            "window": q.window_label(),
            "items": items,
        }),
        &request_id,
    )
}

/// `GET /admin/api/sessions/tools` — per tool name in the window: how often
/// a model asked for it (`tool_call_logs`), how many outcomes came back and
/// how many failed (`tool_results`), and its measured time. `agent`,
/// `session_id` and `team_id` narrow both sides.
pub async fn tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SessionsQuery>,
) -> Response {
    let (request_id, sf, range) =
        match preamble(&state, &headers, "/admin/api/sessions/tools", &q).await {
            Ok(parts) => parts,
            Err(resp) => return resp,
        };
    let Some(limit) = bounded(q.limit.as_ref(), 50, 1, 200) else {
        return crate::admin_api::invalid_query(&request_id);
    };
    let db = &state.db;
    let narrow = |table: &str, filters: &mut Vec<String>| {
        if let Some(agent) = q.agent() {
            filters.push(format!("{table}.agent = {}", stats::lit(agent)));
        }
        if let Some(session) = q.session_id.as_deref().filter(|s| !s.is_empty()) {
            filters.push(format!("{table}.session_id = {}", stats::lit(session)));
        }
    };
    let mut filters = outcome_filters(db, &sf, range, q.team());
    narrow("tool_results", &mut filters);
    let sql = format!(
        "SELECT tool_results.tool_name AS tool_name, min(tool_results.source) AS source, \
         count(*) AS results, CAST(sum({}) AS BIGINT) AS errors, \
         CAST(sum(CASE WHEN tool_results.batch_size = 1 \
           AND tool_results.duration_ms IS NOT NULL THEN 1 ELSE 0 END) AS BIGINT) AS timed, \
         CAST(sum(CASE WHEN tool_results.batch_size = 1 \
           THEN tool_results.duration_ms END) AS BIGINT) AS timed_ms, \
         CAST(max(CASE WHEN tool_results.batch_size = 1 \
           THEN tool_results.duration_ms END) AS BIGINT) AS max_ms \
         FROM tool_results{} GROUP BY tool_results.tool_name",
        flag("tool_results.is_error"),
        where_clause(&filters)
    );
    let outcomes = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    let mut filters = sf.visibility_on("tool_call_logs");
    filters.extend(window_filters(db, "tool_call_logs.ts", range.0, range.1));
    filters.extend(team_narrowing("tool_call_logs", q.team()));
    narrow("tool_call_logs", &mut filters);
    let sql = format!(
        "SELECT tool_call_logs.tool_name AS tool_name, \
         CAST(coalesce(sum(tool_call_logs.count), 0) AS BIGINT) AS calls \
         FROM tool_call_logs{} GROUP BY tool_call_logs.tool_name",
        where_clause(&filters)
    );
    let requested = match all_rows(db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&request_id),
    };
    let mut tools: BTreeMap<String, ToolTally> = BTreeMap::new();
    for row in &requested {
        tools.entry(row.string_("tool_name")).or_default().requested +=
            row.opt_i64("calls").unwrap_or(0);
    }
    for row in &outcomes {
        let tally = tools.entry(row.string_("tool_name")).or_default();
        tally.source = row.opt_string("source");
        tally.results = row.opt_i64("results").unwrap_or(0);
        tally.errors = row.opt_i64("errors").unwrap_or(0);
        tally.timed = row.opt_i64("timed").unwrap_or(0);
        tally.timed_ms = row.opt_i64("timed_ms").unwrap_or(0);
        tally.max_ms = row.opt_i64("max_ms");
    }
    let mut items: Vec<(&String, &ToolTally)> = tools.iter().collect();
    items.sort_by(|a, b| {
        let busy = |t: &ToolTally| t.requested.max(t.results);
        busy(b.1).cmp(&busy(a.1)).then_with(|| a.0.cmp(b.0))
    });
    let totals = tools.values().fold((0, 0, 0), |acc, t| {
        (acc.0 + t.requested, acc.1 + t.results, acc.2 + t.errors)
    });
    json_response(
        json!({
            "scope": sf.scope,
            "window": q.window_label(),
            "totals": {
                "requested": totals.0,
                "results": totals.1,
                "errors": totals.2,
                "error_rate": ratio(totals.2, totals.1),
            },
            "items": items.iter().take(limit as usize)
                .map(|(name, t)| t.to_json(name)).collect::<Vec<Value>>(),
        }),
        &request_id,
    )
}
