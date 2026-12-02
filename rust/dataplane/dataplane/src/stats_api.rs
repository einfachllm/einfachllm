//! The stats read surface.
//!
//! Every route is gated by `analytics:read` and, for a team-scoped grant,
//! narrowed to that grant's teams. Two exceptions carry their own rule and
//! are the security-relevant ones here:
//!
//! * `/denials` reads **audit rows**, so it is gated by the stronger
//!   `audit:read` and scoped with the audit browser's own predicate.
//!   `analytics:read` is the weaker grant and must not reach audit content
//!   through a stats route.
//! * `group_by`, `metric`, `model` and `provider` are group *labels* chosen
//!   by the caller, never security input — the team filter always comes from
//!   the authenticated principal.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Value};

use einfachllm_core::auth::Db;
use einfachllm_core::dbx::all_rows;
use einfachllm_core::rbac::{Permission, Reach};
use einfachllm_core::stats::{self, rollup, windows};

use crate::admin_api::{db_unavailable, json_response, require};
use crate::keys_api::bad_request;
use crate::proxy::AppState;

/// A reach's teams as the sorted list every filter here interpolates. The
/// set is already ordered; this is the `sorted(reach.teams)` the gateway
/// writes at each call site.
fn sorted_teams(reach: &Reach) -> Vec<String> {
    reach.teams.iter().cloned().collect()
}

/// The teams a stats read covers, `None` meaning every row. `analytics:read`
/// is all-or-team, so the reach is fully described by its team set — there
/// is no own-rows branch to fold in.
///
/// `team_id` narrows the reach, it never widens it: a team outside the
/// caller's reach matches nothing (an empty answer, exactly like a team with
/// no traffic, so the filter cannot be used to probe which team ids exist).
fn read_teams(reach: &Reach, team_id: Option<&str>) -> Option<Vec<String>> {
    match team_id.filter(|t| !t.is_empty()) {
        Some(team) if reach.everything || reach.teams.contains(team) => Some(vec![team.to_owned()]),
        Some(_) => Some(Vec::new()),
        None if reach.everything => None,
        None => Some(sorted_teams(reach)),
    }
}

/// `read_teams` as the rollup-merge scope.
fn team_scope(teams: &Option<Vec<String>>) -> rollup::Scope {
    match teams {
        None => rollup::Scope::everything(),
        Some(teams) => rollup::Scope::teams(teams),
    }
}

/// The names of `ids`, for labelling team groups. The ids come from rows
/// already in the caller's reach, so the names are of teams it can see.
async fn team_names(
    db: &Db,
    ids: &[String],
) -> Result<std::collections::BTreeMap<String, String>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Default::default());
    }
    let sql = format!(
        "SELECT id, name FROM teams WHERE {}",
        stats::in_list("id", ids)
    );
    Ok(all_rows(db, &sql)
        .await?
        .iter()
        .map(|row| (row.string_("id"), row.string_("name")))
        .collect())
}

/// The scope of one stats request: the principal's reach, narrowed by the
/// request's `team_id`.
fn request_scope(reach: &Reach, q: &StatsQuery) -> Option<Vec<String>> {
    read_teams(reach, q.team_id.as_deref())
}

/// The raw-side window predicate shared by the routes that do not go through
/// the rollup merge (performance, denials).
pub(crate) fn window_filters(
    db: &einfachllm_core::auth::Db,
    column: &str,
    since: Option<jiff::Timestamp>,
    until: Option<jiff::Timestamp>,
) -> Vec<String> {
    let mut filters = Vec::new();
    if let Some(since) = since {
        filters.push(format!(
            "{column} >= {}",
            stats::lit(&windows::sql_instant(db, since))
        ));
    }
    if let Some(until) = until {
        filters.push(format!(
            "{column} < {}",
            stats::lit(&windows::sql_instant(db, until))
        ));
    }
    filters
}

#[derive(serde::Deserialize, Default)]
pub struct StatsQuery {
    pub window: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub bucket: Option<String>,
    #[serde(default)]
    pub previous: Option<String>,
    pub group_by: Option<String>,
    pub metric: Option<String>,
    pub limit: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    /// Narrows the read to one team in the caller's reach (`read_teams`).
    pub team_id: Option<String>,
}

/// A `datetime` query parameter: ISO-8601 with or without a zone. A naive value is read as UTC, matching
/// the stored timestamps.
pub(crate) fn parse_dt(raw: Option<&String>) -> Result<Option<jiff::Timestamp>, String> {
    let Some(raw) = raw.map(String::as_str).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Some(aware) = einfachllm_core::textfmt::parse_rfc3339(raw) {
        return Ok(Some(aware));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d",
    ] {
        if let Some(naive) = einfachllm_core::clock::parse_naive(raw, fmt) {
            return Ok(Some(naive));
        }
        if let Some(date) = jiff::civil::Date::strptime(fmt, raw).ok().and_then(|d| {
            einfachllm_core::clock::from_civil(d.to_datetime(jiff::civil::Time::midnight()))
        }) {
            return Ok(Some(date));
        }
    }
    Err("invalid datetime".to_owned())
}

/// A boolean query parameter in its usual spellings.
pub(crate) fn truthy(raw: Option<&String>) -> bool {
    matches!(
        raw.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("true" | "1" | "on" | "yes" | "y" | "t")
    )
}

/// An `int` query parameter with the route's bounds: absent or empty is the
/// default, out of range or unparseable is `None` (the caller's 422).
pub(crate) fn bounded(raw: Option<&String>, default: i64, lo: i64, hi: i64) -> Option<i64> {
    match raw.map(String::as_str).filter(|s| !s.is_empty()) {
        None => Some(default),
        Some(raw) => raw.parse::<i64>().ok().filter(|v| *v >= lo && *v <= hi),
    }
}

/// The `[since, until)` a request asks for, or the 400 the gateway raises.
pub(crate) fn resolve_range(
    q: &StatsQuery,
    now: jiff::Timestamp,
) -> Result<windows::Range, String> {
    let since = parse_dt(q.since.as_ref())?;
    let until = parse_dt(q.until.as_ref())?;
    windows::parse_range(q.window.as_deref(), since, until, now)
}

/// The bucket for a request: explicit bounds resolve against the range's own
/// span, a named window against its allowed set.
pub(crate) fn resolve_bucket(
    q: &StatsQuery,
    range: windows::Range,
    now: jiff::Timestamp,
) -> Result<&'static str, String> {
    let explicit = parse_dt(q.since.as_ref())?.is_some() || parse_dt(q.until.as_ref())?.is_some();
    if explicit {
        windows::resolve_bucket_for_range(range.0, range.1, q.bucket.as_deref(), now)
    } else {
        windows::resolve_bucket(q.window.as_deref(), q.bucket.as_deref())
    }
}

fn window_label(q: &StatsQuery) -> &str {
    q.window.as_deref().unwrap_or("all")
}

/// `GET /admin/api/stats/summary`.
pub async fn summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/summary",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = jiff::Timestamp::now();
    let explicit = match (parse_dt(q.since.as_ref()), parse_dt(q.until.as_ref())) {
        (Ok(s), Ok(u)) => s.is_some() || u.is_some(),
        _ => return bad_request("invalid datetime", &ctx.request_id),
    };
    let previous = truthy(q.previous.as_ref());
    let range = if explicit {
        if previous {
            return bad_request(
                "previous=true only applies to named windows",
                &ctx.request_id,
            );
        }
        match resolve_range(&q, now) {
            Ok(range) => range,
            Err(msg) => return bad_request(&msg, &ctx.request_id),
        }
    } else {
        match windows::range_(q.window.as_deref(), previous, now) {
            Ok(range) => range,
            Err(msg) => return bad_request(&msg, &ctx.request_id),
        }
    };
    let scope = team_scope(&request_scope(
        &ctx.principal.reach(Permission::AnalyticsRead),
        &q,
    ));
    match rollup::summary(&state.db, range.0, range.1, &scope).await {
        Ok(sums) => json_response(sums.to_json(), &ctx.request_id),
        Err(_) => db_unavailable(&ctx.request_id),
    }
}

/// `GET /admin/api/stats/timeseries`.
pub async fn timeseries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/timeseries",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = jiff::Timestamp::now();
    let range = match resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let bucket = match resolve_bucket(&q, range, now) {
        Ok(bucket) => bucket,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let scope = team_scope(&request_scope(
        &ctx.principal.reach(Permission::AnalyticsRead),
        &q,
    ));
    match rollup::timeseries(&state.db, range.0, range.1, bucket, &scope).await {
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

/// `GET /admin/api/stats/series` — the stacked chart's columnar body.
pub async fn series(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/series",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = jiff::Timestamp::now();
    let range = match resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let bucket = match resolve_bucket(&q, range, now) {
        Ok(bucket) => bucket,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let Some(limit) = bounded(q.limit.as_ref(), 6, 1, 10) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let scope = team_scope(&request_scope(
        &ctx.principal.reach(Permission::AnalyticsRead),
        &q,
    ));
    let sq = rollup::SeriesQuery {
        bucket,
        group_by: q.group_by.as_deref().unwrap_or("model"),
        metric: q.metric.as_deref().unwrap_or("cost"),
        limit,
    };
    match rollup::grouped_series(&state.db, range, &sq, &scope).await {
        Err(_) => db_unavailable(&ctx.request_id),
        Ok(Err(msg)) => bad_request(&msg, &ctx.request_id),
        Ok(Ok(mut body)) => {
            // A team series is keyed by id; each series carries the team's
            // name so a chart legend need not look it up.
            if sq.group_by == "team" {
                let ids: Vec<String> = body["series"]
                    .as_array()
                    .map(|series| {
                        series
                            .iter()
                            .filter_map(|s| s["key"].as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let names = match team_names(&state.db, &ids).await {
                    Ok(names) => names,
                    Err(_) => return db_unavailable(&ctx.request_id),
                };
                if let Some(series) = body["series"].as_array_mut() {
                    for s in series {
                        let name = s["key"].as_str().and_then(|k| names.get(k)).cloned();
                        s["name"] = json!(name);
                    }
                }
            }
            // `{"window": …, **result}`: window first, then the series body.
            let mut out = serde_json::Map::new();
            out.insert("window".to_owned(), json!(window_label(&q)));
            if let Some(obj) = body.as_object_mut() {
                out.append(obj);
            }
            json_response(Value::Object(out), &ctx.request_id)
        }
    }
}

/// `GET /admin/api/stats/denials` — the one view that tells a throttled
/// client apart from a quiet one, since a policy denial writes an audit row
/// and no usage row.
pub async fn denials(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/denials",
        Permission::AuditRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    // Named windows only, and not `all`: the action filter scans the window's
    // audit rows rather than an index, so the range has to stay bounded.
    let window = q.window.as_deref().unwrap_or("all");
    if window == "all" || q.window.is_none() {
        return bad_request(
            "denials requires a bounded window (1h, 24h, 7d, 30d)",
            &ctx.request_id,
        );
    }
    let since = match windows::since(Some(window), jiff::Timestamp::now()) {
        Ok(since) => since,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let mut filters = window_filters(&state.db, "audit_logs.ts", since, None);
    let reach = ctx.principal.reach(Permission::AuditRead);
    if !reach.everything {
        // `IN` excludes NULL, which is right: a row with no team is about the
        // deployment, not about a tenant.
        filters.push(stats::in_list("audit_logs.team_id", &sorted_teams(&reach)));
    }
    let rows = match all_rows(&state.db, &stats::denials_sql(&filters)).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let mut total = 0i64;
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let count = row.opt_i64("n").unwrap_or(0);
            total += count;
            json!({"action": row.string_("action"), "count": count})
        })
        .collect();
    json_response(
        json!({"window": window, "total": total, "items": items}),
        &ctx.request_id,
    )
}

/// `GET /admin/api/stats/performance`.
pub async fn performance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/performance",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let now = jiff::Timestamp::now();
    let range = match resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let Some(limit) = bounded(q.limit.as_ref(), 25, 1, 100) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let explicit = match (parse_dt(q.since.as_ref()), parse_dt(q.until.as_ref())) {
        (Ok(s), Ok(u)) => s.is_some() || u.is_some(),
        _ => return bad_request("invalid datetime", &ctx.request_id),
    };
    // `rps` is null over an unbounded window: a rate needs a denominator.
    let seconds: Option<f64> = if explicit {
        range
            .0
            .map(|since| (range.1.unwrap_or(now) - since).as_millis() as f64 / 1000.0)
    } else {
        match windows::window_seconds(q.window.as_deref()) {
            Ok(seconds) => seconds,
            Err(msg) => return bad_request(&msg, &ctx.request_id),
        }
    };

    let mut filters = window_filters(&state.db, "usage_logs.ts", range.0, range.1);
    let reach = ctx.principal.reach(Permission::AnalyticsRead);
    if !reach.everything {
        filters.push(stats::in_list("usage_logs.team_id", &sorted_teams(&reach)));
    }
    // Group labels, not security input: they narrow the rows the caller may
    // already see, they never widen them.
    if let Some(model) = q.model.as_deref().filter(|m| !m.is_empty()) {
        filters.push(format!("usage_logs.model = {}", stats::lit(model)));
    }
    if let Some(provider) = q.provider.as_deref().filter(|p| !p.is_empty()) {
        filters.push(format!("usage_logs.provider_id = {}", stats::lit(provider)));
    }

    let mut out = Vec::new();
    for (column, key) in [
        ("usage_logs.provider_id", "provider_id"),
        ("usage_logs.model", "model"),
    ] {
        match performance_rows(&state.db, column, key, &filters, limit, seconds).await {
            Ok(rows) => out.push(rows),
            Err(_) => return db_unavailable(&ctx.request_id),
        }
    }
    let models = out.pop().unwrap_or_default();
    let providers = out.pop().unwrap_or_default();
    json_response(
        json!({
            "window": window_label(&q),
            "window_seconds": seconds,
            "model": q.model,
            "provider": q.provider,
            "providers": providers,
            "models": models,
        }),
        &ctx.request_id,
    )
}

/// Select groups by total traffic, then attach success-only latency samples
/// and error counts. A complete outage stays visible with zero successes.
async fn performance_rows(
    db: &Db,
    column: &str,
    key: &str,
    filters: &[String],
    limit: i64,
    seconds: Option<f64>,
) -> Result<Vec<Value>, sqlx::Error> {
    let groups = all_rows(
        db,
        &stats::performance_groups_sql(db, column, filters, limit),
    )
    .await?;
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<String> = groups.iter().map(|row| row.string_("grp")).collect();
    let mut latency_filters = filters.to_vec();
    latency_filters.push(stats::in_list(column, &names));
    let rows = all_rows(
        db,
        &stats::performance_sql(db, column, &latency_filters, limit),
    )
    .await?;
    let mut items = Vec::with_capacity(groups.len());
    for group in groups {
        let name = group.string_("grp");
        let latency = rows.iter().find(|row| row.string_("grp") == name);
        // Missing latency columns map to the existing numeric zero defaults;
        // requests=0 lets clients distinguish absence from measured latency.
        let mut item = stats::performance_json(
            latency.map(|row| row.as_ref()).unwrap_or(group.as_ref()),
            key,
        );
        let errors = group.opt_i64("n").unwrap_or(0);
        let e4 = group.opt_i64("n4").unwrap_or(0);
        let e5 = group.opt_i64("n5").unwrap_or(0);
        let requests = item["requests"].as_i64().unwrap_or(0);
        let obj = item.as_object_mut().expect("performance row is an object");
        obj.insert("errors".to_owned(), json!(errors));
        obj.insert("errors_4xx".to_owned(), json!(e4));
        obj.insert("errors_5xx".to_owned(), json!(e5));
        obj.insert(
            "error_rate".to_owned(),
            json!(stats::error_rate(requests, errors)),
        );
        obj.insert(
            "rps".to_owned(),
            match seconds {
                Some(seconds) if seconds != 0.0 => json!(requests as f64 / seconds),
                _ => Value::Null,
            },
        );
        items.push(item);
    }
    Ok(items)
}

/// `GET /admin/api/stats/top/{dimension}`. Teams, models and providers read
/// the rollup (merged with the raw tail); the high-cardinality dimensions
/// (keys, users, agents, sessions, tools) stay raw — the rollup deliberately
/// does not carry them.
pub async fn top(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(dimension): Path<String>,
    Query(q): Query<StatsQuery>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/stats/top",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let known = [
        "models",
        "tools",
        "providers",
        "keys",
        "users",
        "agents",
        "registered_agents",
        "sessions",
        "teams",
    ];
    if !known.contains(&dimension.as_str()) {
        return einfachllm_core::errors::detail_response(
            axum::http::StatusCode::NOT_FOUND,
            &format!(
                "unknown dimension {}",
                einfachllm_core::textfmt::quote(&dimension)
            ),
            &ctx.request_id,
        );
    }
    let now = jiff::Timestamp::now();
    let range = match resolve_range(&q, now) {
        Ok(range) => range,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let Some(limit) = bounded(q.limit.as_ref(), 10, 1, 100) else {
        return crate::admin_api::invalid_query(&ctx.request_id);
    };
    let reach = ctx.principal.reach(Permission::AnalyticsRead);
    let teams = request_scope(&reach, &q);
    let scope = team_scope(&teams);

    let items: Vec<Value> = match dimension.as_str() {
        "teams" => {
            let rows = match rollup::top_usage(
                &state.db,
                "usage_logs.team_id",
                "r.team_id",
                range.0,
                range.1,
                limit,
                &scope,
            )
            .await
            {
                Ok(rows) => rows,
                Err(_) => return db_unavailable(&ctx.request_id),
            };
            let ids: Vec<String> = rows.iter().map(|(team, _)| team.clone()).collect();
            let names = match team_names(&state.db, &ids).await {
                Ok(names) => names,
                Err(_) => return db_unavailable(&ctx.request_id),
            };
            rows.iter()
                .map(|(team, sums)| {
                    let mut item = sums.to_json("team_id", team);
                    item["team_name"] = json!(names.get(team));
                    item
                })
                .collect()
        }
        "models" | "providers" => {
            let (raw, rollup_col, key) = if dimension == "models" {
                ("usage_logs.model", "r.model", "model")
            } else {
                ("usage_logs.provider_id", "r.provider_id", "provider_id")
            };
            match rollup::top_usage(&state.db, raw, rollup_col, range.0, range.1, limit, &scope)
                .await
            {
                Ok(rows) => rows
                    .iter()
                    .map(|(group, sums)| sums.to_json(key, group))
                    .collect(),
                Err(_) => return db_unavailable(&ctx.request_id),
            }
        }
        "tools" => {
            let mut filters = window_filters(&state.db, "tool_call_logs.ts", range.0, range.1);
            if let Some(teams) = &teams {
                filters.push(stats::in_list("tool_call_logs.team_id", teams));
            }
            match all_rows(&state.db, &stats::top_tools_sql(&state.db, &filters, limit)).await {
                Ok(rows) => rows
                    .iter()
                    .map(|row| {
                        json!({
                            "tool_name": row.string_("tool_name"),
                            "calls": row.opt_i64("calls").unwrap_or(0),
                        })
                    })
                    .collect(),
                Err(_) => return db_unavailable(&ctx.request_id),
            }
        }
        other => {
            let (column, key) = match other {
                "keys" => ("usage_logs.api_key_id", "api_key_id"),
                "users" => ("usage_logs.end_user", "end_user"),
                "agents" => ("usage_logs.agent", "agent"),
                // The trusted agent: the key owner, when that user is an
                // agent. `agents` stays the client's tag (the software).
                "registered_agents" => ("usage_logs.user_id", "agent_id"),
                _ => ("usage_logs.session_id", "session_id"),
            };
            let mut filters = window_filters(&state.db, "usage_logs.ts", range.0, range.1);
            filters.extend(scope.raw.iter().cloned());
            if other == "registered_agents" {
                filters.push("usage_logs.user_id IN (SELECT user_id FROM agents)".to_owned());
            }
            match all_rows(
                &state.db,
                &stats::top_sql(&state.db, column, &filters, limit),
            )
            .await
            {
                Ok(rows) => rows
                    .iter()
                    .map(|row| stats::top_json(row.as_ref(), key))
                    .collect(),
                Err(_) => return db_unavailable(&ctx.request_id),
            }
        }
    };
    json_response(
        json!({
            "dimension": dimension,
            "window": window_label(&q),
            "items": items,
        }),
        &ctx.request_id,
    )
}

#[cfg(test)]
mod team_scope_tests {
    use super::*;

    fn team_reach(teams: &[&str]) -> Reach {
        Reach {
            teams: teams.iter().map(|t| (*t).to_owned()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn team_filter_narrows_and_never_widens() {
        let all = Reach {
            everything: true,
            ..Default::default()
        };
        // An `all` reach: no filter is every row, a filter is that team.
        assert_eq!(read_teams(&all, None), None);
        assert_eq!(read_teams(&all, Some("")), None);
        assert_eq!(read_teams(&all, Some("b")), Some(vec!["b".to_owned()]));
        // A team reach: its own teams, or one of them.
        let reach = team_reach(&["a", "c"]);
        assert_eq!(
            read_teams(&reach, None),
            Some(vec!["a".to_owned(), "c".to_owned()])
        );
        assert_eq!(read_teams(&reach, Some("c")), Some(vec!["c".to_owned()]));
        // A team outside the reach matches nothing; it does not fall back
        // to the whole reach or to the named team.
        assert_eq!(read_teams(&reach, Some("b")), Some(Vec::new()));
        assert_eq!(read_teams(&team_reach(&[]), None), Some(Vec::new()));
    }

    async fn seeded() -> Db {
        let options = "sqlite::memory:"
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .unwrap()
            .foreign_keys(false);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        for (id, name) in [("a", "Alpha"), ("b", "Beta")] {
            sqlx::query("INSERT INTO teams (id, org_id, name, spend) VALUES (?, 'o', ?, 0)")
                .bind(id)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
        }
        let at = jiff::Timestamp::now() - jiff::SignedDuration::from_mins(5);
        for (team, tokens, cost) in [
            (Some("a"), 10, 1.0),
            (Some("a"), 20, 2.0),
            (Some("b"), 5, 0.5),
            (None, 7, 0.7),
        ] {
            sqlx::query(
                "INSERT INTO usage_logs (api_key_id, model, provider_id, status, team_id, ts, \
                 latency_ms, tokens_in, tokens_out, cost) \
                 VALUES ('key', 'm', 'p', 'success', ?, ?, 1, ?, 0, ?)",
            )
            .bind(team)
            .bind(at.strftime("%Y-%m-%d %H:%M:%S").to_string())
            .bind(tokens)
            .bind(cost)
            .execute(&pool)
            .await
            .unwrap();
        }
        db
    }

    #[tokio::test]
    async fn team_groups_and_team_filter_on_the_rollup_reads() {
        let db = seeded().await;
        let window = (
            Some(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)),
            None,
        );
        let everything = team_scope(&None);

        let top = rollup::top_usage(
            &db,
            "usage_logs.team_id",
            "r.team_id",
            window.0,
            window.1,
            10,
            &everything,
        )
        .await
        .unwrap();
        let groups: Vec<(&str, i64)> = top
            .iter()
            .map(|(team, sums)| (team.as_str(), sums.requests))
            .collect();
        // Team-less traffic (the master key) is nobody's team group.
        assert_eq!(groups, vec![("a", 2), ("b", 1)]);
        let names = team_names(&db, &["a".to_owned(), "zz".to_owned()])
            .await
            .unwrap();
        assert_eq!(names.get("a").map(String::as_str), Some("Alpha"));
        assert!(!names.contains_key("zz"));

        let sq = rollup::SeriesQuery {
            bucket: "minute",
            group_by: "team",
            metric: "tokens",
            limit: 6,
        };
        let body = rollup::grouped_series(&db, window, &sq, &everything)
            .await
            .unwrap()
            .unwrap();
        let totals: Vec<(String, f64)> = body["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["key"].as_str().unwrap().to_owned(),
                    s["total"].as_f64().unwrap(),
                )
            })
            .collect();
        assert_eq!(totals, vec![("a".to_owned(), 30.0), ("b".to_owned(), 5.0)]);
        // The team-less row is not lost: it is the `other` band.
        assert_eq!(body["other"]["total"], 7.0);

        // A filtered read sees one team only — and a foreign one nothing.
        let only_b = team_scope(&read_teams(&team_reach(&["a", "b"]), Some("b")));
        let sums = rollup::summary(&db, window.0, window.1, &only_b)
            .await
            .unwrap();
        assert_eq!(sums.requests, 1);
        let foreign = team_scope(&read_teams(&team_reach(&["a"]), Some("b")));
        let sums = rollup::summary(&db, window.0, window.1, &foreign)
            .await
            .unwrap();
        assert_eq!(sums.requests, 0);
        let top = rollup::top_usage(
            &db,
            "usage_logs.team_id",
            "r.team_id",
            window.0,
            window.1,
            10,
            &foreign,
        )
        .await
        .unwrap();
        assert!(top.is_empty());
    }
}

#[cfg(test)]
mod performance_tests {
    use super::*;

    #[tokio::test]
    async fn performance_keeps_outages_and_scopes_latency_samples() {
        let options = "sqlite::memory:"
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .unwrap()
            .foreign_keys(false);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        let at = "2026-09-01 12:00:00";
        let old = "2026-08-01 12:00:00";
        for (model, status, code, team, shadow, ts, latency) in [
            ("outage", "error", Some(502), "visible", false, at, 900),
            ("outage", "error", Some(429), "visible", false, at, 900),
            ("outage", "error", None, "visible", false, at, 900),
            ("mixed", "success", Some(200), "visible", false, at, 100),
            ("mixed", "error", Some(500), "visible", false, at, 900),
            ("healthy", "success", Some(200), "visible", false, at, 200),
            ("outage", "success", Some(200), "hidden", false, at, 10),
            ("outage", "success", Some(200), "visible", true, at, 10),
            ("outage", "success", Some(200), "visible", false, old, 10),
            ("hidden", "error", Some(500), "hidden", false, at, 900),
            ("shadow", "error", Some(500), "visible", true, at, 900),
        ] {
            sqlx::query(
                "INSERT INTO usage_logs (api_key_id, model, provider_id, status, status_code, \
                 team_id, shadow, ts, latency_ms, tokens_in, tokens_out, cost) \
                 VALUES ('key', ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0)",
            )
            .bind(model)
            .bind(model)
            .bind(status)
            .bind(code)
            .bind(team)
            .bind(shadow)
            .bind(ts)
            .bind(latency)
            .execute(&pool)
            .await
            .unwrap();
        }
        let filters = vec![
            "usage_logs.team_id = 'visible'".into(),
            "usage_logs.ts >= '2026-09-01 00:00:00'".into(),
        ];
        for (column, key) in [
            ("usage_logs.model", "model"),
            ("usage_logs.provider_id", "provider_id"),
        ] {
            let rows = performance_rows(&db, column, key, &filters, 10, Some(60.0))
                .await
                .unwrap();
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0][key], "outage");
            assert_eq!(rows[0]["requests"], 0);
            assert_eq!(rows[0]["errors"], 3);
            assert_eq!(rows[0]["errors_4xx"], 1);
            assert_eq!(rows[0]["errors_5xx"], 1);
            assert_eq!(rows[0]["error_rate"], 1.0);
            assert_eq!(rows[0]["p95_latency_ms"], 0);
            assert_eq!(rows[0]["tokens_per_second"], Value::Null);
            assert_eq!(rows[0]["rps"], 0.0);
            assert_eq!(rows[1][key], "mixed");
            assert_eq!(rows[1]["requests"], 1);
            assert_eq!(rows[1]["errors"], 1);
            assert_eq!(rows[1]["error_rate"], 0.5);
            assert_eq!(rows[1]["p95_latency_ms"], 100);
            let limited = performance_rows(&db, column, key, &filters, 1, None)
                .await
                .unwrap();
            assert_eq!(limited.len(), 1);
            assert_eq!(limited[0][key], "outage");
            assert_eq!(limited[0]["rps"], Value::Null);
        }
    }
}
