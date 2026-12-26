//! The self-service cost views.
//!
//! Every route is gated by `costs:read` and scoped by the grant: `own` (an
//! member: only their own keys' rows), `team` (a team_admin: their teams'
//! rows), `all` (finops/admin/master). The scope is derived server-side from
//! the authenticated session — an `own` grant resolves to the user's key ids
//! **looked up in the DB**, never taken from the request — and the two
//! dimensions are OR-ed, because a per-team role can reach whole teams *and*
//! the caller's own keys elsewhere at the same time. AND-ing them would
//! silently return nothing.
//!
//! `/logs`' `team_id` and `api_key_id` parameters apply *on top of* that
//! reach, so they can only narrow it.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::Utc;
use serde_json::{json, Value};

use einfachllm_core::dbx::all_rows;
use einfachllm_core::rbac::{Permission, Principal};
use einfachllm_core::stats::{self, rollup};

use crate::admin_api::{db_unavailable, json_response, opt_datetime, require, ts_column, AdminCtx};
use crate::keys_api::bad_request;
use crate::proxy::AppState;
use crate::stats_api::StatsQuery;

/// `_ScopeFilter`: the resolved `usage_logs` filter for one principal.
pub struct ScopeFilter {
    /// `own` | `team` | `mixed` | `all` — echoed in the response.
    pub scope: &'static str,
    pub team_ids: Option<Vec<String>>,
    pub api_key_ids: Option<Vec<String>>,
}

impl ScopeFilter {
    /// The visibility predicate, as `queries._visible` builds it: a union of
    /// the two dimensions, or nothing at all for an `all` grant.
    pub fn visibility(&self) -> Vec<String> {
        self.visibility_on("usage_logs")
    }

    /// The same predicate over another fact table that carries the row's
    /// `team_id` and `api_key_id` (`tool_call_logs`, `tool_results`).
    pub fn visibility_on(&self, table: &str) -> Vec<String> {
        let mut clauses = Vec::new();
        if let Some(teams) = &self.team_ids {
            clauses.push(stats::in_list(&format!("{table}.team_id"), teams));
        }
        if let Some(keys) = &self.api_key_ids {
            clauses.push(stats::in_list(&format!("{table}.api_key_id"), keys));
        }
        match clauses.len() {
            0 => Vec::new(),
            1 => clauses,
            _ => vec![format!("({})", clauses.join(" OR "))],
        }
    }

    /// The rollup scope. A key-restricted grant is not expressible in the
    /// rollup (it carries no `api_key_id`), so those reads fall back raw.
    fn rollup_scope(&self) -> rollup::Scope {
        match (&self.team_ids, &self.api_key_ids) {
            (None, None) => rollup::Scope::everything(),
            (Some(teams), None) => rollup::Scope::teams(teams),
            _ => rollup::Scope::raw_only(self.visibility()),
        }
    }
}

pub async fn scope_filter(
    state: &Arc<AppState>,
    principal: &Principal,
) -> Result<ScopeFilter, sqlx::Error> {
    let reach = principal.reach(Permission::CostsRead);
    if reach.everything {
        return Ok(ScopeFilter {
            scope: "all",
            team_ids: None,
            api_key_ids: None,
        });
    }
    let team_ids: Option<Vec<String>> = if reach.teams.is_empty() {
        None
    } else {
        Some(reach.teams.iter().cloned().collect())
    };
    let mut api_key_ids: Option<Vec<String>> = None;
    if reach.own || !reach.own_in.is_empty() {
        // The user's keys, straight from the DB — never from the request. A
        // per-team role's `own` grant covers only that team's keys.
        let user_id = principal.user_id.clone().unwrap_or_default();
        let mut params = vec![einfachllm_core::dbx::Val::str(&user_id)];
        let team_filter = if reach.own {
            String::new()
        } else {
            params.extend(reach.own_in.iter().map(einfachllm_core::dbx::Val::str));
            format!(
                " AND team_id IN ({})",
                vec!["?"; reach.own_in.len()].join(", ")
            )
        };
        let sql = format!("SELECT id FROM api_keys WHERE user_id = ?{team_filter}");
        api_key_ids = Some(
            einfachllm_core::dbx::all_rows_with(&state.db, &sql, &params)
                .await?
                .iter()
                .map(|row| row.string_("id"))
                .collect(),
        );
    }
    let scope = match (&team_ids, &api_key_ids) {
        (Some(_), Some(_)) => "mixed",
        (Some(_), None) => "team",
        _ => "own",
    };
    if scope == "own" && api_key_ids.is_none() {
        // No reach at all: match nothing rather than everything.
        api_key_ids = Some(Vec::new());
    }
    Ok(ScopeFilter {
        scope,
        team_ids,
        api_key_ids,
    })
}

fn window_label(q: &StatsQuery) -> &str {
    q.window.as_deref().unwrap_or("all")
}

/// `GET /admin/api/usage/summary` — windowed totals and the applicable
/// budgets with their burn.
pub async fn usage_summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/summary",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = Utc::now();
    let range = match crate::stats_api::resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let scope = sf.rollup_scope();
    let summary = match rollup::summary(&state.db, range.0, range.1, &scope).await {
        Ok(sums) => sums,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let budgets = match budgets_for(&state, &ctx, &sf).await {
        Ok(budgets) => budgets,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    json_response(
        json!({
            "scope": sf.scope,
            "window": window_label(&q),
            "summary": summary.to_json(),
            "budgets": budgets,
        }),
        &ctx.request_id,
    )
}

/// `_budgets_for`: the budgets the principal burns against, narrowed to their
/// reach, in the Budgets overview's row shape (`level`, `id`, `name`,
/// `policy`, `source`, `windows`, each window with its spend and reset).
///
/// An `all` grant lists every budgeted team and org. A narrower one lists the
/// teams the caller's keys belong to — the caller's own member budget in each
/// (their spend only), the team's budget and its org's. Keys carry no limits
/// of their own (D4), so there is no key line.
async fn budgets_for(
    state: &Arc<AppState>,
    ctx: &AdminCtx,
    sf: &ScopeFilter,
) -> Result<Vec<Value>, sqlx::Error> {
    use crate::budget_view::{
        budget_json_from_grouped, collect_periods, load_grouped_spend, resolve_budget,
        GroupedScope, GroupedSpend,
    };
    use std::collections::BTreeSet;

    let snapshot = state.current_config();
    let now = Utc::now();
    let mut lines: Vec<Value> = Vec::new();
    let mut push = |level: &str, id: String, name: String, budget: Value| {
        // `none`/`unlimited` carry nothing to burn against.
        if matches!(budget["source"].as_str(), Some("none" | "unlimited")) {
            return;
        }
        lines.push(json!({
            "level": level,
            "id": id,
            "name": name,
            "policy": budget["name"],
            "source": budget["source"],
            "windows": budget["windows"],
        }));
    };

    let team_ids: Vec<String> = if sf.scope == "all" {
        all_rows(&state.db, "SELECT id FROM teams ORDER BY id")
            .await?
            .iter()
            .map(|row| row.string_("id"))
            .collect()
    } else {
        let mut wanted: std::collections::BTreeSet<String> = sf
            .team_ids
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let key_ids = sf.api_key_ids.clone().unwrap_or_default();
        if !key_ids.is_empty() {
            let sql = format!(
                "SELECT team_id FROM api_keys WHERE {} ORDER BY id",
                stats::in_list("id", &key_ids)
            );
            for row in all_rows(&state.db, &sql).await? {
                wanted.insert(row.string_("team_id"));
            }
        }
        wanted.into_iter().collect()
    };
    if team_ids.is_empty() {
        return Ok(lines);
    }
    let sql = format!(
        "SELECT id, name, org_id, budget_policy, member_budget_policy FROM teams \
         WHERE {} ORDER BY id",
        stats::in_list("id", &team_ids)
    );
    let teams = all_rows(&state.db, &sql).await?;
    let mut org_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for team in &teams {
        org_set.insert(team.string_("org_id"));
    }
    let org_list: Vec<String> = org_set.into_iter().filter(|id| !id.is_empty()).collect();
    let orgs = if org_list.is_empty() {
        Vec::new()
    } else {
        let sql = format!(
            "SELECT id, name, budget_policy FROM organizations WHERE {} ORDER BY id",
            stats::in_list("id", &org_list)
        );
        all_rows(&state.db, &sql).await?
    };

    // The caller's own share: a narrower grant is about the caller.
    let member_user = if sf.scope != "all" {
        ctx.principal.user_id.clone()
    } else {
        None
    };

    // Resolve every visible budget once to learn which periods the grouped
    // reads must cover: one query per period instead of one per entity.
    let mut team_periods = BTreeSet::new();
    let mut org_periods = BTreeSet::new();
    let mut member_periods = BTreeSet::new();
    for team in &teams {
        let reference = team.opt_string("budget_policy");
        let resolved = resolve_budget(reference.as_deref(), None, &snapshot);
        collect_periods(&resolved, &mut team_periods);
        if member_user.is_some() {
            let reference = team.opt_string("member_budget_policy");
            let resolved = resolve_budget(
                reference.as_deref(),
                snapshot.default_budget_policy_member.as_deref(),
                &snapshot,
            );
            collect_periods(&resolved, &mut member_periods);
        }
    }
    for org in &orgs {
        let reference = org.opt_string("budget_policy");
        let resolved = resolve_budget(reference.as_deref(), None, &snapshot);
        collect_periods(&resolved, &mut org_periods);
    }

    let team_spend =
        load_grouped_spend(&state.db, GroupedScope::Team, &team_ids, &team_periods, now).await;
    let org_spend =
        load_grouped_spend(&state.db, GroupedScope::Org, &org_list, &org_periods, now).await;
    let member_spend = match member_user.as_deref() {
        Some(user) => {
            load_grouped_spend(
                &state.db,
                GroupedScope::Member { user },
                &team_ids,
                &member_periods,
                now,
            )
            .await
        }
        None => GroupedSpend::new(),
    };

    for team in &teams {
        let id = team.string_("id");
        let name = team.string_("name");
        if member_user.is_some() {
            let reference = team.opt_string("member_budget_policy");
            let resolved = resolve_budget(
                reference.as_deref(),
                snapshot.default_budget_policy_member.as_deref(),
                &snapshot,
            );
            let budget = budget_json_from_grouped(&resolved, &id, &member_spend, now);
            push("member", id.clone(), format!("{name} · your share"), budget);
        }
        let reference = team.opt_string("budget_policy");
        let resolved = resolve_budget(reference.as_deref(), None, &snapshot);
        let budget = budget_json_from_grouped(&resolved, &id, &team_spend, now);
        push("team", id, name, budget);
    }
    for org in &orgs {
        let id = org.string_("id");
        let reference = org.opt_string("budget_policy");
        let resolved = resolve_budget(reference.as_deref(), None, &snapshot);
        let budget = budget_json_from_grouped(&resolved, &id, &org_spend, now);
        push("org", id, org.string_("name"), budget);
    }
    Ok(lines)
}

/// `GET /admin/api/usage/timeseries`.
pub async fn usage_timeseries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/timeseries",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = Utc::now();
    let range = match crate::stats_api::resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let bucket = match crate::stats_api::resolve_bucket(&q, range, now) {
        Ok(bucket) => bucket,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    match rollup::timeseries(&state.db, range.0, range.1, bucket, &sf.rollup_scope()).await {
        Ok(points) => json_response(
            json!({
                "window": window_label(&q),
                "bucket": bucket,
                "points": points.iter().map(|(label, cell)| cell.to_json(label))
                    .collect::<Vec<Value>>(),
            }),
            &ctx.request_id,
        ),
        Err(_) => db_unavailable(&ctx.request_id),
    }
}

/// `GET /admin/api/usage/models`.
pub async fn usage_models(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/models",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = Utc::now();
    let range = match crate::stats_api::resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let Some(limit) = crate::stats_api::bounded(q.limit.as_ref(), 10, 1, 100) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    match rollup::top_usage(
        &state.db,
        "usage_logs.model",
        "r.model",
        range.0,
        range.1,
        limit,
        &sf.rollup_scope(),
    )
    .await
    {
        Ok(rows) => json_response(
            json!({
                "window": window_label(&q),
                "items": rows.iter().map(|(group, sums)| sums.to_json("model", group))
                    .collect::<Vec<Value>>(),
            }),
            &ctx.request_id,
        ),
        Err(_) => db_unavailable(&ctx.request_id),
    }
}

/// `GET /admin/api/usage/sessions` — reads the raw rows, not the rollup: the
/// rollup does not carry `session_id`. Rows that carry a session tag are
/// grouped by it; rows with no session tag but a known agent are NOT
/// excluded — they come back as ONE bucket per agent (`session_id` null,
/// the agent on the row, `untagged: true`), so agent traffic that never
/// sends a session id (DeepSeek Harness, for one) is still visible without
/// being mistakable for a client-chosen session id. Rows with neither a
/// session nor an agent stay excluded.
///
/// The session id comes from a client-supplied header or body field, so it
/// is a label the caller chose. It is never a security decision: the rows in
/// reach are fixed by the scope filter, so two users tagging the same
/// session id each see only their own share.
pub async fn usage_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/sessions",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = Utc::now();
    let range = match crate::stats_api::resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let Some(limit) = crate::stats_api::bounded(q.limit.as_ref(), 10, 1, 100) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let mut filters =
        crate::stats_api::window_filters(&state.db, "usage_logs.ts", range.0, range.1);
    filters.extend(sf.visibility());
    // The two sides of the top list, each `top_sql`-ordered (requests
    // descending, then the tag's byte order) and capped at `limit`: the
    // global top-N restricted to one side is a prefix of that side's list,
    // so merging the two capped lists and cutting at `limit` keeps the exact
    // top-N semantics. The bucket side selects the no-session rows with an
    // agent; `top_sql` itself adds the group column's own non-NULL filter.
    let mut bucket_filters = filters.clone();
    bucket_filters.push("usage_logs.session_id IS NULL".to_owned());
    let sessions = all_rows(
        &state.db,
        &stats::top_sql(&state.db, "usage_logs.session_id", &filters, limit),
    )
    .await;
    let buckets = all_rows(
        &state.db,
        &stats::top_sql(&state.db, "usage_logs.agent", &bucket_filters, limit),
    )
    .await;
    let (sessions, buckets) = match (sessions, buckets) {
        (Ok(sessions), Ok(buckets)) => (sessions, buckets),
        _ => return db_unavailable(&ctx.request_id),
    };
    let mut items: Vec<Value> = sessions
        .iter()
        .map(|row| {
            let mut item = stats::top_json(row.as_ref(), "session_id");
            item["untagged"] = json!(false);
            item
        })
        .collect();
    items.extend(buckets.iter().map(|row| {
        let mut item = stats::top_json(row.as_ref(), "agent");
        item["session_id"] = Value::Null;
        item["untagged"] = json!(true);
        item
    }));
    items.sort_by(|a, b| {
        let requests = |v: &Value| v["requests"].as_i64().unwrap_or(0);
        // The same tie-break `top_sql` applies: the tag's byte order,
        // dialect-independent.
        let tag = |v: &Value| -> String {
            v["session_id"]
                .as_str()
                .or_else(|| v["agent"].as_str())
                .unwrap_or_default()
                .to_owned()
        };
        requests(b)
            .cmp(&requests(a))
            .then_with(|| tag(a).as_bytes().cmp(tag(b).as_bytes()))
    });
    items.truncate(limit as usize);
    json_response(
        json!({
            "window": window_label(&q),
            "items": items,
        }),
        &ctx.request_id,
    )
}

/// The `usage_logs` columns the request-log views return, in the out-model's
/// field order.
fn logs_sql(db: &einfachllm_core::auth::Db) -> String {
    format!(
        "SELECT usage_logs.id, {}, usage_logs.request_id, usage_logs.api_key_id, \
         usage_logs.team_id, usage_logs.org_id, usage_logs.user_id, usage_logs.model, \
         usage_logs.provider_id, usage_logs.upstream_model, usage_logs.protocol, \
         usage_logs.provider_type, usage_logs.status, \
         CAST(usage_logs.status_code AS BIGINT) AS status_code, usage_logs.stream, \
         usage_logs.tokens_in, usage_logs.tokens_out, \
         usage_logs.cached_tokens, usage_logs.cache_write_tokens, usage_logs.reasoning_tokens, \
         usage_logs.cost, usage_logs.latency_ms, usage_logs.ttft_ms, usage_logs.finish_reason, \
         usage_logs.tool_call_count, usage_logs.end_user, usage_logs.agent, \
         usage_logs.delegator_id, usage_logs.chain_id, usage_logs.chain_depth, \
         usage_logs.session_id, usage_logs.estimated, usage_logs.price_input, \
         usage_logs.price_output, usage_logs.price_cache_ratio, usage_logs.currency, \
         usage_logs.config_hash, usage_logs.tried_targets, usage_logs.price_cached_input, \
         usage_logs.price_cache_write, usage_logs.price_reasoning_output, \
         usage_logs.gateway_overhead_ms, usage_logs.upstream_ttfb_ms, \
         usage_logs.response_cache_hit, usage_logs.response_cache_saved_tokens, \
         usage_logs.response_cache_saved_cost FROM usage_logs",
        ts_column(db, "usage_logs.ts", "ts"),
    )
}

/// The stored fallback chain back as JSON: NULL (old rows, or nothing walked
/// past) stays `null` rather than becoming an empty array.
fn tried_targets(row: &dyn einfachllm_core::auth::RowLike) -> Value {
    row.opt_string("tried_targets")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null)
}

/// One usage row as the request views render it. `show_delegator`: the
/// human a delegated call was made for (Stage B) is shown to an all-scope
/// reader only, since that human may sit in a team the reader cannot reach.
fn log_json(row: &dyn einfachllm_core::auth::RowLike, show_delegator: bool) -> Value {
    let mut item = json!({
        "id": row.opt_i64("id").unwrap_or(0),
        // SQLite hands back naive UTC; the gateway makes the wire value
        // unambiguous, so this one always carries the zone.
        "ts": opt_datetime(row.opt_string("ts")),
        "request_id": row.string_("request_id"),
        "api_key_id": row.opt_string("api_key_id"),
        "team_id": row.opt_string("team_id"),
        "org_id": row.opt_string("org_id"),
        "user_id": row.opt_string("user_id"),
        "model": row.string_("model"),
        "provider_id": row.opt_string("provider_id"),
        "upstream_model": row.opt_string("upstream_model"),
        "protocol": row.opt_string("protocol"),
        "provider_type": row.opt_string("provider_type"),
        "status": row.string_("status"),
        "status_code": row.opt_i64("status_code"),
        "stream": row.bool_("stream"),
        "tokens_in": row.opt_i64("tokens_in").unwrap_or(0),
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": row.opt_i64("cached_tokens").unwrap_or(0),
        "cache_write_tokens": row.opt_i64("cache_write_tokens").unwrap_or(0),
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        // Whether those figures are the upstream's or the gateway's estimate;
        // null for rows written before the column existed.
        "estimated": row.opt_bool("estimated"),
        // The cost receipt: the price rule the amount was computed
        // from, its currency and config version, and the fallback chain.
        // All null for rows written before the receipt existed.
        "price_input": row.opt_f64("price_input"),
        "price_output": row.opt_f64("price_output"),
        "price_cache_ratio": row.opt_f64("price_cache_ratio"),
        // The per-token-kind prices; null where the entry set none (the
        // ratio / the plain side price applied) and on older rows.
        "price_cached_input": row.opt_f64("price_cached_input"),
        "price_cache_write": row.opt_f64("price_cache_write"),
        "price_reasoning_output": row.opt_f64("price_reasoning_output"),
        "currency": row.opt_string("currency"),
        "config_hash": row.opt_string("config_hash"),
        "tried_targets": tried_targets(row),
        "latency_ms": row.opt_i64("latency_ms").unwrap_or(0),
        "ttft_ms": row.opt_i64("ttft_ms"),
        // Where the time went: the gateway's own share before dispatch and
        // the serving provider's time to headers; null when not measured.
        "gateway_overhead_ms": row.opt_i64("gateway_overhead_ms"),
        "upstream_ttfb_ms": row.opt_i64("upstream_ttfb_ms"),
        "finish_reason": row.opt_string("finish_reason"),
        "tool_call_count": row.opt_i64("tool_call_count").unwrap_or(0),
        "end_user": row.opt_string("end_user"),
        "delegator": row
            .opt_string("delegator_id")
            .filter(|_| show_delegator),
        "agent": row.opt_string("agent"),
        "session_id": row.opt_string("session_id"),
    });
    // Stage C: the chain node the call was made within, and its depth; null
    // outside a chain. The node id names no person. Added after the literal,
    // which is at `json!`'s recursion limit.
    item["chain_id"] = json!(row.opt_string("chain_id"));
    item["chain_depth"] = json!(row.opt_i64("chain_depth"));
    // Answered from the response cache: no provider, no tokens, no cost; the
    // saved figures are what the replayed answer cost when first served.
    item["response_cache_hit"] = json!(row.opt_bool("response_cache_hit").unwrap_or(false));
    item["response_cache_saved_tokens"] =
        json!(row.opt_i64("response_cache_saved_tokens").unwrap_or(0));
    item["response_cache_saved_cost"] =
        json!(row.opt_f64("response_cache_saved_cost").unwrap_or(0.0));
    item
}

#[derive(serde::Deserialize, Default)]
pub struct LogsQuery {
    window: Option<String>,
    since: Option<String>,
    until: Option<String>,
    request_id: Option<String>,
    model: Option<String>,
    provider_id: Option<String>,
    status: Option<String>,
    team_id: Option<String>,
    api_key_id: Option<String>,
    end_user: Option<String>,
    agent: Option<String>,
    session_id: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /admin/api/usage/logs` — the newest-first page of individual
/// requests. Legacy `shadow` rows (traffic the removed alias experiment
/// mirrored; nobody received it) are never listed.
pub async fn request_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/logs",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = Utc::now();
    let sq = StatsQuery {
        window: q.window.clone(),
        since: q.since.clone(),
        until: q.until.clone(),
        ..Default::default()
    };
    let range = match crate::stats_api::resolve_range(&sq, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let (Some(limit), Some(offset)) = (
        crate::stats_api::bounded(q.limit.as_ref(), 50, 1, 200),
        crate::stats_api::bounded(q.offset.as_ref(), 0, 0, i64::MAX),
    ) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    if let Some(status) = q.status.as_deref().filter(|s| !s.is_empty()) {
        if status != "success" && status != "error" {
            // Anything but `success` / `error` is a 422.
            return crate::admin_api::invalid_query(&ctx.request_id);
        }
    }
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let mut filters = sf.visibility();
    filters.extend(crate::stats_api::window_filters(
        &state.db,
        "usage_logs.ts",
        range.0,
        range.1,
    ));
    filters.push(stats::is_served(&state.db).to_owned());
    // Exact matches: these are ids, not search terms. A substring match on an
    // id column cannot use the index and would invite scans. They narrow the
    // principal's reach, never widen it — the visibility clause is already in
    // `filters` above.
    for (value, column) in [
        (&q.request_id, "usage_logs.request_id"),
        (&q.model, "usage_logs.model"),
        (&q.provider_id, "usage_logs.provider_id"),
        (&q.status, "usage_logs.status"),
        (&q.team_id, "usage_logs.team_id"),
        (&q.api_key_id, "usage_logs.api_key_id"),
        (&q.end_user, "usage_logs.end_user"),
        (&q.agent, "usage_logs.agent"),
        (&q.session_id, "usage_logs.session_id"),
    ] {
        if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
            filters.push(format!("{column} = {}", stats::lit(value)));
        }
    }
    let where_clause = if filters.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filters.join(" AND "))
    };
    let total = match all_rows(
        &state.db,
        &format!("SELECT count(*) AS n FROM usage_logs{where_clause}"),
    )
    .await
    {
        Ok(rows) => rows.first().and_then(|r| r.opt_i64("n")).unwrap_or(0),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let sql = format!(
        "{}{where_clause} ORDER BY usage_logs.id DESC LIMIT {limit} OFFSET {offset}",
        logs_sql(&state.db)
    );
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    json_response(
        json!({
            "scope": sf.scope,
            "total": total,
            "items": rows
                .iter()
                .map(|row| log_json(row.as_ref(), sf.scope == "all"))
                .collect::<Vec<Value>>(),
        }),
        &ctx.request_id,
    )
}

/// `GET /admin/api/usage/logs/{request_id}` — everything the gateway retained
/// about one request id, from three sources each behind its own gate:
/// the metering rows (scoped like the list), the audit events emitted while
/// serving it (`audit:read`, narrowed to the teams it reaches — this is what
/// makes a *denied* request visible at all), and the captured content.
///
/// 404 only when the id resolves to nothing this principal may see: a
/// correlation id the client chose is not proof anything was recorded.
pub async fn request_log_detail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(request_id): Path<String>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/usage/logs",
        Permission::CostsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let sf = match scope_filter(&state, &ctx.principal).await {
        Ok(sf) => sf,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let mut filters = vec![format!(
        "usage_logs.request_id = {}",
        stats::lit(&request_id)
    )];
    filters.extend(sf.visibility());
    let sql = format!(
        "{} WHERE {} ORDER BY usage_logs.id ASC",
        logs_sql(&state.db),
        filters.join(" AND ")
    );
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };

    let mut events: Vec<Value> = Vec::new();
    let audit_reach = ctx.principal.reach(Permission::AuditRead);
    // `empty` covers both "holds no audit:read" and "holds it at a scope that
    // resolves to nothing".
    let audit_empty = !audit_reach.everything && audit_reach.teams.is_empty();
    if !audit_empty {
        let mut audit_filters = vec![format!(
            "audit_logs.request_id = {}",
            stats::lit(&request_id)
        )];
        if !audit_reach.everything {
            let teams: Vec<String> = audit_reach.teams.iter().cloned().collect();
            audit_filters.push(stats::in_list("audit_logs.team_id", &teams));
        }
        let sql = format!(
            "SELECT audit_logs.id, {}, audit_logs.actor, audit_logs.action, audit_logs.target, \
             audit_logs.team_id FROM audit_logs WHERE {} ORDER BY audit_logs.id ASC",
            ts_column(&state.db, "audit_logs.ts", "ts"),
            audit_filters.join(" AND ")
        );
        match all_rows(&state.db, &sql).await {
            Ok(audit_rows) => {
                for row in &audit_rows {
                    events.push(json!({
                        "id": row.opt_i64("id").unwrap_or(0),
                        "ts": opt_datetime(row.opt_string("ts")),
                        "actor": row.string_("actor"),
                        "action": row.string_("action"),
                        "target": row.string_("target"),
                        "team_id": row.opt_string("team_id"),
                    }));
                }
            }
            Err(_) => return db_unavailable(&ctx.request_id),
        }
    }

    if rows.is_empty() && events.is_empty() {
        return einfachllm_core::errors::detail_response(
            axum::http::StatusCode::NOT_FOUND,
            &format!(
                "no records for request {}",
                einfachllm_core::textfmt::quote(&request_id)
            ),
            &ctx.request_id,
        );
    }

    let (content_state, content) =
        match request_content(&state, &ctx, &request_id, &rows, &audit_reach).await {
            Ok(pair) => pair,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
    if content_state == "visible" {
        // An inline content view discloses exactly what the export discloses,
        // so it leaves the same trail.
        state.audit.record(einfachllm_core::audit::AuditEvent::new(
            ctx.principal.actor(),
            "inference_audit.view".to_owned(),
            format!("request_id={request_id}"),
            ctx.request_id.clone(),
        ));
    }
    json_response(
        json!({
            "request_id": request_id,
            "requests": rows
                .iter()
                .map(|row| log_json(row.as_ref(), sf.scope == "all"))
                .collect::<Vec<Value>>(),
            "audit_events": events,
            "content_state": content_state,
            "content": content,
        }),
        &ctx.request_id,
    )
}

/// `_request_content`: what was captured, and whether it may be shown.
///
/// Existence is reported even when the content stays hidden — an operator
/// needs to know the compliance export has something to give them. The row is
/// pinned to a key that produced one of the *visible* metering rows, so a
/// client reusing another tenant's correlation id cannot pull their content
/// into this response.
async fn request_content(
    state: &Arc<AppState>,
    ctx: &AdminCtx,
    request_id: &str,
    rows: &[Box<dyn einfachllm_core::auth::RowLike>],
    audit_reach: &einfachllm_core::rbac::Reach,
) -> Result<(&'static str, Value), sqlx::Error> {
    let _ = ctx;
    if rows.is_empty() {
        return Ok(("none", Value::Null));
    }
    let key_ids: Vec<String> = rows
        .iter()
        .filter_map(|row| row.opt_string("api_key_id"))
        .collect();
    let sql = format!(
        "SELECT prompt, response, finish_reason FROM inference_audit \
         WHERE request_id = {} AND {} ORDER BY id ASC LIMIT 1",
        stats::lit(request_id),
        stats::in_list("api_key_id", &key_ids)
    );
    let found = all_rows(&state.db, &sql).await?;
    let Some(row) = found.first() else {
        return Ok(("none", Value::Null));
    };
    if !state.current_config().expose_content_in_admin {
        return Ok(("hidden", Value::Null));
    }
    // Same bar as the compliance export: content disclosure is an org-wide
    // auditor's action, never a team lead's.
    if !audit_reach.everything {
        return Ok(("hidden", Value::Null));
    }
    Ok((
        "visible",
        json!({
            "prompt": row.opt_string("prompt"),
            "response": row.opt_string("response"),
            "finish_reason": row.opt_string("finish_reason"),
        }),
    ))
}
