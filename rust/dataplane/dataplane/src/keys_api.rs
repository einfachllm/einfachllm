//! The key detail reads: the key, its effective limits and its time series.
//!
//! All three share one scope rule, `_load_key_in_scope`: an unknown id and an
//! id outside the caller's `keys:read` reach both answer 404, so a direct
//! lookup cannot confirm that a key exists elsewhere. The reach is the union
//! of whole teams and the caller's own keys, exactly as the list read builds
//! it.
//!
//! `effective-limits` is a *view of the enforcement rule*, not a second
//! implementation of it: the resolution ladder (explicit attachment ->
//! scope default -> nothing, with `unlimited` and a dangling name both
//! contributing no limits and not falling back) and the cost window both come
//! from `einfachllm_core::limits`, so the view cannot drift from what the data
//! plane actually enforces.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Value};

use einfachllm_core::auth::{Db, RowLike};
use einfachllm_core::rbac::{Permission, Principal, Reach};
use einfachllm_core::stats;

use crate::admin_api::{
    all_rows, db_unavailable, json_response, opt_datetime, ts_column, unknown, AdminCtx,
};
use crate::proxy::AppState;

/// One key row plus the two joined labels, in the detail view's shape. Kept
/// separate from `keys_sql` because the detail adds `created_at` and the
/// team/org columns the effective-limits view reads.
fn key_detail_sql(db: &Db, key_id: &str) -> String {
    format!(
        "SELECT k.id, k.prefix, k.name, k.team_id, k.user_id, \
         CAST(k.allowed_models AS TEXT) AS allowed_models, \
         CAST(k.allowed_mcp_servers AS TEXT) AS allowed_mcp_servers, \
         CAST(k.allowed_mcp_tools AS TEXT) AS allowed_mcp_tools, \
         CAST(k.allowed_a2a_agents AS TEXT) AS allowed_a2a_agents, \
         k.tool_policy, k.cache_policy, k.spend, \
         CAST(k.ip_allowlist AS TEXT) AS ip_allowlist, \
         k.audit_content, k.risk_class, k.use_case, k.revoked, \
         k.credential, k.workload_issuer, k.workload_subject, \
         k.delegation_issuer, k.delegation_client_id, {}, {}, \
         t.name AS team_name, u.email AS user_email \
         FROM api_keys k LEFT JOIN teams t ON t.id = k.team_id \
         LEFT JOIN users u ON u.id = k.user_id WHERE k.id = {}",
        ts_column(db, "k.expires_at", "expires_at"),
        ts_column(db, "k.created_at", "created_at"),
        crate::admin_api::sql_literal(key_id),
    )
}

/// `_load_key_in_scope`: the row, or the 404 both an unknown id and an
/// out-of-reach id answer with.
pub(crate) async fn load_key_in_scope(
    state: &Arc<AppState>,
    ctx: &AdminCtx,
    key_id: &str,
) -> Result<Box<dyn RowLike>, Response> {
    let rows = match all_rows(&state.db, &key_detail_sql(&state.db, key_id)).await {
        Ok(rows) => rows,
        Err(_) => return Err(db_unavailable(&ctx.request_id)),
    };
    let mut rows = rows;
    let Some(row) = rows.pop() else {
        return Err(unknown("key", key_id, &ctx.request_id));
    };
    if !covers(
        &ctx.principal.reach(Permission::KeysRead),
        &ctx.principal,
        &row.string_("team_id"),
        &row.string_("user_id"),
    ) {
        return Err(unknown("key", key_id, &ctx.request_id));
    }
    Ok(row)
}

/// `Reach.covers(team_id=…, user_id=…)`: everything, or one of the reachable
/// teams, or — with `own` — the caller's own key.
fn covers(reach: &Reach, principal: &Principal, team_id: &str, user_id: &str) -> bool {
    if reach.everything {
        return true;
    }
    if reach.teams.iter().any(|t| t == team_id) {
        return true;
    }
    reach.own_covers_team(team_id) && principal.user_id.as_deref() == Some(user_id)
}

/// `GET /admin/api/keys/{key_id}` — the list row plus `created_at`,
/// `last_used` (derived from `usage_logs`, never written back to the key) and
/// the sixteen-field usage summary for this key alone.
pub async fn get_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Response {
    let ctx =
        match crate::admin_api::require(&state, &headers, "/admin/api/keys", Permission::KeysRead)
            .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
    let row = match load_key_in_scope(&state, &ctx, &key_id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };

    let key_filter = format!("usage_logs.api_key_id = {}", stats::lit(&key_id));
    let summary_rows = match all_rows(
        &state.db,
        &stats::summary_sql(&state.db, std::slice::from_ref(&key_filter)),
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let usage = match summary_rows.first() {
        Some(row) => stats::summary_json(row.as_ref()),
        None => return db_unavailable(&ctx.request_id),
    };

    // `key_last_used`: MAX(ts) over the key's served rows, NULL if never used.
    let last_used_sql = format!(
        "SELECT {} FROM usage_logs WHERE {key_filter} AND {}",
        ts_column(&state.db, "max(usage_logs.ts)", "last_used"),
        stats::is_served(&state.db),
    );
    let last_used = match all_rows(&state.db, &last_used_sql).await {
        Ok(rows) => rows
            .first()
            .and_then(|r| r.opt_string("last_used"))
            .filter(|s| !s.is_empty()),
        Err(_) => return db_unavailable(&ctx.request_id),
    };

    let mut body = crate::admin_api::key_json(row.as_ref());
    let obj = body.as_object_mut().expect("key_json is an object");
    obj.insert(
        "created_at".to_owned(),
        opt_datetime(row.opt_string("created_at")),
    );
    obj.insert("last_used".to_owned(), opt_datetime(last_used));
    obj.insert("usage".to_owned(), usage);
    json_response(body, &ctx.request_id)
}

#[derive(serde::Deserialize, Default)]
pub struct EffectiveQuery {
    /// Adds the model and provider scopes the request would meet.
    model: Option<String>,
}

/// Why an effective-limits view could not be built.
pub(crate) enum EffectiveError {
    Db,
    UnknownModel(String),
}

impl EffectiveError {
    fn respond(self, request_id: &str) -> Response {
        match self {
            EffectiveError::Db => db_unavailable(request_id),
            EffectiveError::UnknownModel(model) => unknown("model", &model, request_id),
        }
    }
}

/// Every limit one team membership meets, per scope, with provenance: the
/// member scope (its rate policy and budget, each with the scope default),
/// the team, the org, and — with `model` — the model and the providers it
/// routes to. Each budget window carries its spend, share and reset instant;
/// `binding` names the scope a caller meets first per dimension.
///
/// The resolution ladder and the reads are the enforcement's own
/// ([`crate::budget_view`]), so the view cannot drift from the check. A key
/// carries no limits of its own (D4): the key view is its owner's membership.
pub(crate) async fn effective_limits(
    state: &AppState,
    user_id: &str,
    team_id: &str,
    model: Option<&str>,
    key_allowed_models: &[String],
    full: bool,
) -> Result<Value, EffectiveError> {
    use crate::budget_view::{binding, budget_json_with_spend, resolve_budget, resolved_policy};
    use einfachllm_core::limits::cost::BudgetScope;

    let snapshot = state.current_config();
    // The team row (and, through it, the org). A team row that is gone
    // renders every team-scope field as null, like the gateway's guards.
    let rows = einfachllm_core::dbx::all_rows_with(
        &state.db,
        "SELECT t.org_id, t.limit_policy, t.budget_policy, t.member_limit_policy, \
         t.member_budget_policy, CAST(t.allowed_models AS TEXT) AS team_allowed_models, \
         o.limit_policy AS org_limit_policy, \
         o.budget_policy AS org_budget_policy, o.allowed_regions AS org_allowed_regions \
         FROM teams t LEFT JOIN organizations o ON o.id = t.org_id WHERE t.id = ?",
        &[einfachllm_core::dbx::Val::str(team_id)],
    )
    .await
    .map_err(|_| EffectiveError::Db)?;
    let team = rows.first().map(|r| r.as_ref());
    let column = |name: &str| team.and_then(|t| t.opt_string(name));
    let org_id = column("org_id").filter(|org| !org.is_empty());
    // `?model=` must name a model this membership can actually request: the
    // key's allowlist, the team's entitlement (including access groups) and
    // its organization's region ceiling. Answer like an unknown model so a
    // caller cannot probe unentitled names or reach outside its tenant.
    let model = model.map(|model| snapshot.entry_name(model));
    if let Some(model) = model {
        let Some(model_cfg) = snapshot.models.get(model) else {
            return Err(EffectiveError::UnknownModel(model.to_owned()));
        };
        let team_allowed = einfachllm_core::dbx::parse_json_list(column("team_allowed_models"));
        let team_allows = team_allowed.is_empty()
            || team_allowed
                .iter()
                .any(|entry| match snapshot.access_group_members.get(entry) {
                    Some(members) => members.iter().any(|m| m == model),
                    None => entry == model,
                });
        let key_allows =
            key_allowed_models.is_empty() || key_allowed_models.iter().any(|m| m == model);
        let regions = einfachllm_core::region::RegionCeiling::from_column(
            column("org_allowed_regions").as_deref(),
        );
        let open_regions = snapshot.open_region_set();
        let region_allows = model_cfg
            .targets
            .iter()
            .any(|target| regions.allows(open_regions, target.region.as_str()));
        if !team_allows || !key_allows || !region_allows {
            return Err(EffectiveError::UnknownModel(model.to_owned()));
        }
    }
    let rate = |attached: Option<&str>, default: Option<&str>| {
        resolved_policy(
            attached,
            default,
            &snapshot.limit_policies,
            &snapshot.limit_policy_order,
        )
    };
    let now = chrono::Utc::now();

    let member_budget = column("member_budget_policy");
    let member = json!({
        "policy": rate(
            column("member_limit_policy").as_deref(),
            snapshot.default_limit_policy_member.as_deref(),
        ),
        "budget": budget_json_with_spend(
            &state.db,
            &BudgetScope::Member { user: user_id.to_owned(), team: team_id.to_owned() },
            &resolve_budget(
                member_budget.as_deref(),
                snapshot.default_budget_policy_member.as_deref(),
                &snapshot,
            ),
            now,
            true,
        )
        .await,
    });
    let team_budget = column("budget_policy");
    let team_scope = json!({
        "policy": rate(column("limit_policy").as_deref(), None),
        "budget": budget_json_with_spend(
            &state.db,
            &BudgetScope::Team(team_id.to_owned()),
            &resolve_budget(team_budget.as_deref(), None, &snapshot),
            now,
            true,
        )
        .await,
    });
    // An org-less team has no org scope: the gateway sums no `org_id = ''`.
    // The org total spans sibling teams, so only a global-scope reader sees
    // its spend; a tenant-scoped reader sees the attached policy and amounts.
    let org_budget = column("org_budget_policy");
    let org = match &org_id {
        Some(org) => json!({
            "id": org,
            "policy": rate(column("org_limit_policy").as_deref(), None),
            "budget": budget_json_with_spend(
                &state.db,
                &BudgetScope::Org(org.clone()),
                &resolve_budget(org_budget.as_deref(), None, &snapshot),
                now,
                full,
            )
            .await,
        }),
        None => json!({
            "id": null,
            "policy": rate(None, None),
            "budget": {"source": "none", "name": null, "windows": []},
        }),
    };

    let mut body = json!({
        "user_id": user_id,
        "team_id": team_id,
        "key": {"policy": Value::Null, "budget": Value::Null},
        "member": member,
        "team": team_scope,
        "org": org,
    });
    let mut scopes: Vec<(String, Value)> = vec![
        ("member".to_owned(), body["member"].clone()),
        ("team".to_owned(), body["team"].clone()),
        ("org".to_owned(), body["org"].clone()),
    ];
    if let Some(model) = model {
        let model_scope = json!({
            "name": model,
            "policy": rate(snapshot.model_limit_policies.get(model).map(String::as_str), None),
            "budget": budget_json_with_spend(
                &state.db,
                &BudgetScope::Model(model.to_owned()),
                &resolve_budget(
                    snapshot.model_budget_policies.get(model).map(String::as_str),
                    None,
                    &snapshot,
                ),
                now,
                full,
            )
            .await,
        });
        scopes.push(("model".to_owned(), model_scope.clone()));
        body["model"] = model_scope;
        // Provider topology and spend are deployment-wide: only a global
        // reader gets the provider ids/scopes. A tenant-scoped caller still
        // sees the model's own policy, just not which internal providers
        // serve it or what they spend across all tenants.
        let mut providers = Vec::new();
        if full {
            let mut seen = std::collections::BTreeSet::new();
            for target in &snapshot.models[model].targets {
                if !seen.insert(target.provider_id.clone()) {
                    continue;
                }
                let id = target.provider_id.as_str();
                let provider = json!({
                    "id": id,
                    "policy": rate(snapshot.provider_limit_policies.get(id).map(String::as_str), None),
                    "budget": budget_json_with_spend(
                        &state.db,
                        &BudgetScope::Provider(id.to_owned()),
                        &resolve_budget(
                            snapshot.provider_budget_policies.get(id).map(String::as_str),
                            None,
                            &snapshot,
                        ),
                        now,
                        true,
                    )
                    .await,
                });
                scopes.push((format!("provider:{id}"), provider.clone()));
                providers.push(provider);
            }
        }
        body["providers"] = Value::Array(providers);
    }
    let refs: Vec<(&str, &Value)> = scopes.iter().map(|(s, v)| (s.as_str(), v)).collect();
    body["binding"] = binding(&refs);
    Ok(body)
}

/// `GET /admin/api/keys/{key_id}/effective-limits[?model=]` — every limit
/// that applies to one key, per scope, with provenance: its owner's
/// membership (a key carries none of its own), the team and the org, and
/// with `?model=` the model and its providers.
pub async fn get_key_effective_limits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
    Query(query): Query<EffectiveQuery>,
) -> Response {
    let ctx =
        match crate::admin_api::require(&state, &headers, "/admin/api/keys", Permission::KeysRead)
            .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
    let key = match load_key_in_scope(&state, &ctx, &key_id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let model = query.model.as_deref().filter(|m| !m.is_empty());
    let key_allowed_models =
        einfachllm_core::dbx::parse_json_list(key.opt_string("allowed_models"));
    let full = ctx.principal.reach(Permission::KeysRead).everything;
    match effective_limits(
        &state,
        &key.string_("user_id"),
        &key.string_("team_id"),
        model,
        &key_allowed_models,
        full,
    )
    .await
    {
        Ok(mut body) => {
            let mut out = serde_json::Map::new();
            out.insert("id".to_owned(), json!(key.string_("id")));
            if let Some(map) = body.as_object_mut() {
                out.append(map);
            }
            json_response(Value::Object(out), &ctx.request_id)
        }
        Err(error) => error.respond(&ctx.request_id),
    }
}

/// `GET /admin/api/users/{user_id}/teams/{team_id}/effective-limits[?model=]`
/// — the same view per membership, for the team's members list and for a
/// member without a key yet. Reachable through `tenancy:read` on the team
/// (or `own` for the caller's own membership); a membership outside the
/// reach answers 404, like one that does not exist.
pub async fn get_membership_effective_limits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((user_id, team_id)): Path<(String, String)>,
    Query(query): Query<EffectiveQuery>,
) -> Response {
    let ctx = match crate::admin_api::require(
        &state,
        &headers,
        "/admin/api/users",
        Permission::TenancyRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let label = format!("{user_id} in {team_id}");
    if !covers(
        &ctx.principal.reach(Permission::TenancyRead),
        &ctx.principal,
        &team_id,
        &user_id,
    ) {
        return unknown("membership", &label, &ctx.request_id);
    }
    let member = einfachllm_core::dbx::all_rows_with(
        &state.db,
        "SELECT user_id FROM team_membership WHERE user_id = ? AND team_id = ?",
        &[
            einfachllm_core::dbx::Val::str(&user_id),
            einfachllm_core::dbx::Val::str(&team_id),
        ],
    )
    .await;
    match member {
        Ok(rows) if rows.is_empty() => return unknown("membership", &label, &ctx.request_id),
        Ok(_) => {}
        Err(_) => return db_unavailable(&ctx.request_id),
    }
    let model = query.model.as_deref().filter(|m| !m.is_empty());
    let full = ctx.principal.reach(Permission::TenancyRead).everything;
    match effective_limits(&state, &user_id, &team_id, model, &[], full).await {
        Ok(body) => json_response(body, &ctx.request_id),
        Err(error) => error.respond(&ctx.request_id),
    }
}

/// `GET /admin/api/teams/{team_id}/member-limits` — the team's members list:
/// one row per member with the member rate policy and the member budget's
/// windows, each with that member's spend. One grouped read per window, not
/// one per member. The rate and budget policies are the same for every
/// member of a team (no per-member overrides, D11); only the spend differs.
pub async fn get_team_member_limits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(team_id): Path<String>,
) -> Response {
    use crate::budget_view::{resolve_budget, resolved_policy, window_json};
    use einfachllm_core::limits::cost::{self, Period};

    let ctx = match crate::admin_api::require(
        &state,
        &headers,
        "/admin/api/teams",
        Permission::TenancyRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::TenancyRead);
    if !reach.everything && !reach.teams.iter().any(|t| t == &team_id) {
        return unknown("team", &team_id, &ctx.request_id);
    }
    let team = match einfachllm_core::dbx::all_rows_with(
        &state.db,
        "SELECT member_limit_policy, member_budget_policy FROM teams WHERE id = ?",
        &[einfachllm_core::dbx::Val::str(&team_id)],
    )
    .await
    {
        Ok(rows) => match rows.into_iter().next() {
            Some(row) => row,
            None => return unknown("team", &team_id, &ctx.request_id),
        },
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let members = match einfachllm_core::dbx::all_rows_with(
        &state.db,
        "SELECT m.user_id, m.role, u.email, u.type FROM team_membership m \
         JOIN users u ON u.id = m.user_id WHERE m.team_id = ? ORDER BY m.user_id",
        &[einfachllm_core::dbx::Val::str(&team_id)],
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let snapshot = state.current_config();
    let member_budget = team.opt_string("member_budget_policy");
    let resolved = resolve_budget(
        member_budget.as_deref(),
        snapshot.default_budget_policy_member.as_deref(),
        &snapshot,
    );
    let now = chrono::Utc::now();
    // One grouped read per window; a failed read renders `spend: null`.
    let mut by_window = Vec::new();
    for window in resolved
        .body
        .map(|b| b.windows.as_slice())
        .unwrap_or_default()
    {
        let Some(period) = Period::parse(&window.period) else {
            continue;
        };
        let spend = match cost::member_spend_by_user(&state.db, &team_id, period, now).await {
            Ok(spend) => Some(spend),
            Err(err) => {
                eprintln!("warning: members list: spend read failed ({period:?}): {err}");
                None
            }
        };
        by_window.push((window, period, spend));
    }
    let rows: Vec<Value> = members
        .iter()
        .map(|m| {
            let user = m.string_("user_id");
            let windows: Vec<Value> = by_window
                .iter()
                .map(|(window, period, spend)| {
                    let spent = spend
                        .as_ref()
                        .map(|by_user| by_user.get(&user).copied().unwrap_or(0.0));
                    window_json(window.amount, *period, &window.period, spent, now)
                })
                .collect();
            json!({
                "user_id": user,
                "email": m.opt_string("email"),
                "type": m.opt_string("type"),
                "team_role": m.opt_string("role"),
                "windows": windows,
            })
        })
        .collect();
    json_response(
        json!({
            "team_id": team_id,
            "policy": resolved_policy(
                team.opt_string("member_limit_policy").as_deref(),
                snapshot.default_limit_policy_member.as_deref(),
                &snapshot.limit_policies,
                &snapshot.limit_policy_order,
            ),
            "budget": {"source": resolved.source, "name": resolved.name},
            "members": rows,
        }),
        &ctx.request_id,
    )
}

#[derive(serde::Deserialize)]
pub struct TimeseriesQuery {
    window: Option<String>,
    bucket: Option<String>,
}

/// `GET /admin/api/keys/{key_id}/timeseries` — the detail view's trend chart.
/// The window/bucket validation runs *before* the key lookup, like the
/// gateway's, so a bad bucket answers 400 even for an unknown key.
pub async fn get_key_timeseries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
    Query(q): Query<TimeseriesQuery>,
) -> Response {
    let ctx =
        match crate::admin_api::require(&state, &headers, "/admin/api/keys", Permission::KeysRead)
            .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
    let now = chrono::Utc::now();
    let since = match stats::windows::since(q.window.as_deref(), now) {
        Ok(since) => since,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    let bucket = match stats::windows::resolve_bucket(q.window.as_deref(), q.bucket.as_deref()) {
        Ok(bucket) => bucket,
        Err(msg) => return bad_request(&msg, &ctx.request_id),
    };
    if let Err(resp) = load_key_in_scope(&state, &ctx, &key_id).await {
        return resp;
    }
    let mut filters = vec![format!("usage_logs.api_key_id = {}", stats::lit(&key_id))];
    if let Some(since) = since {
        filters.push(format!(
            "usage_logs.ts >= {}",
            stats::lit(&stats::windows::sql_instant(&state.db, since))
        ));
    }
    let rows = match all_rows(
        &state.db,
        &stats::timeseries_sql(&state.db, bucket, &filters),
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let points: Vec<Value> = rows
        .iter()
        .map(|r| stats::timeseries_json(r.as_ref()))
        .collect();
    json_response(
        json!({
            "window": q.window.as_deref().unwrap_or("all"),
            "bucket": bucket,
            "points": points,
        }),
        &ctx.request_id,
    )
}

pub(crate) fn bad_request(message: &str, request_id: &str) -> Response {
    einfachllm_core::errors::detail_response(
        axum::http::StatusCode::BAD_REQUEST,
        message,
        request_id,
    )
}
