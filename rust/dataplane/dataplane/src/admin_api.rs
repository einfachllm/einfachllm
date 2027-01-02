//! The admin read surface (`/admin/api/*`).
//!
//! The tenancy reads (orgs, teams, users), the key reads (list +
//! detail), the provider/model catalog, `/admin/api/meta`, and
//! `/health/ready`. Every route authenticates and authorizes through the
//! `require_permission` and applies the principal's `reach()` — the
//! team-scoped visibility rules are the security property of this surface.
//!
//! Datetimes are ISO-8601 in UTC with `Z`, the microsecond fraction only when
//! nonzero, on both backends (see `ts_column` and `api_datetime`).
//! Columns whose Postgres type `RowLike` cannot decode are cast in the query,
//! not in the mapping. SQL values interpolated into the WHERE clauses are
//! internal ids read from the same database — never client input.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use einfachllm_core::adminauth::{self, AdminConfig};
use einfachllm_core::auth::{Db, RowLike};
use einfachllm_core::errors::{detail_response, request_id};
use einfachllm_core::rbac::{Permission, Principal, Reach};

use crate::proxy::AppState;

/// A stored timestamp as the API returns it: `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`,
/// the fraction only when nonzero. Stored timestamps are UTC on both backends
/// (SQLite keeps a zoneless `YYYY-MM-DD HH:MM:SS.ffffff`, Postgres is read
/// through `ts_column`), so the `Z` is always right — and without it a
/// browser would read the time as local.
pub fn api_datetime(raw: &str) -> String {
    if raw.is_empty() {
        return raw.to_owned();
    }
    let formatted = raw.replacen(' ', "T", 1);
    if let Some(dot) = formatted.find('.') {
        let rest = &formatted[dot + 1..];
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if rest[..digits].chars().all(|c| c == '0') {
            return with_z(format!("{}{}", &formatted[..dot], &rest[digits..]));
        }
    }
    with_z(formatted)
}

fn with_z(text: String) -> String {
    if text.ends_with('Z') {
        text
    } else if let Some(base) = text.strip_suffix("+00:00") {
        format!("{base}Z")
    } else {
        format!("{text}Z")
    }
}

/// Select a timestamp column as text [`api_datetime`] renders: SQLite's
/// stored string as it is, Postgres's `timestamptz` (which `RowLike` cannot
/// decode) through `to_char` in UTC.
pub(crate) fn ts_column(db: &Db, expr: &str, alias: &str) -> String {
    match db {
        Db::Sqlite(_) => format!("{expr} AS {alias}"),
        Db::Postgres(_) => format!(
            "to_char({expr} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS {alias}"
        ),
    }
}

pub(crate) fn opt_datetime(raw: Option<String>) -> Value {
    raw.map(|raw| Value::String(api_datetime(&raw)))
        .unwrap_or(Value::Null)
}

pub(crate) fn json_list_column(raw: Option<String>) -> Vec<Value> {
    raw.and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

/// The team ids of a reach as a SQL list literal (internal ids, not client
/// input); empty when the reach has no teams.
pub(crate) fn sql_team_list(reach: &Reach) -> String {
    reach
        .teams
        .iter()
        .map(|id| format!("'{}'", id.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The admin request context: the principal after `require_permission`, plus
/// the request id for the error envelopes.
pub struct AdminCtx {
    pub principal: Principal,
    pub request_id: String,
    pub from_cookie: bool,
}

/// `require_permission` + the OpenAI-style error envelope this surface answers
/// with.
#[allow(clippy::result_large_err)] // `Response` errors are the handler shape
pub async fn require(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    path: &str,
    permission: Permission,
) -> Result<AdminCtx, Response> {
    let request_id = request_id(headers);
    let admin = AdminConfig::from_snapshot(
        state.master_key.clone(),
        state.server_key.clone(),
        &state.current_config(),
    );
    let (principal, from_cookie) = adminauth::require_permission_with_source(
        &state.db,
        &admin,
        &state.admin_principals,
        headers,
        &state.audit,
        &request_id,
        path,
        permission,
    )
    .await?;
    Ok(AdminCtx {
        principal,
        request_id,
        from_cookie,
    })
}

/// The admin address allowlist for a route whose caller has no credential yet
/// (the sign-ins, invites and OAuth callbacks). Authenticated routes check it
/// inside `current_principal`.
#[allow(clippy::result_large_err)]
pub(crate) fn require_admin_address(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
) -> Result<(), Response> {
    let admin = AdminConfig::from_snapshot(
        state.master_key.clone(),
        state.server_key.clone(),
        &state.current_config(),
    );
    einfachllm_core::admin_access::check(&admin, headers, &state.audit, request_id, path)
        .map_err(|err| err.to_response(request_id))
}

/// Reject cookie-authenticated state-changing requests that fail the
/// same-site subdomain CSRF check (`X-Requested-With` + `Sec-Fetch-Site`).
#[allow(clippy::result_large_err)]
pub fn enforce_cookie_csrf(
    state: &Arc<AppState>,
    actor: &str,
    from_cookie: bool,
    headers: &HeaderMap,
    path: &str,
    request_id: &str,
) -> Result<(), Response> {
    if !from_cookie {
        return Ok(());
    }
    if let Err(detail) = adminauth::check_cookie_csrf(headers) {
        state
            .audit
            .record(einfachllm_core::audit::AuditEvent::new_error(
                actor.to_owned(),
                "auth.csrf_denied".to_owned(),
                path.to_owned(),
                request_id.to_owned(),
            ));
        return Err(detail_response(StatusCode::FORBIDDEN, detail, request_id));
    }
    Ok(())
}

pub fn db_unavailable(request_id: &str) -> Response {
    detail_response(StatusCode::BAD_GATEWAY, "database unavailable", request_id)
}

/// A query parameter outside its declared bounds or literal set: 422 before
/// the handler does anything.
pub fn invalid_query(request_id: &str) -> Response {
    detail_response(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid query parameters",
        request_id,
    )
}

pub fn json_response(value: Value, request_id: &str) -> Response {
    let mut resp = (StatusCode::OK, axum::Json(value)).into_response();
    if let Ok(header_value) = HeaderValue::from_str(request_id) {
        resp.headers_mut().insert("x-request-id", header_value);
    }
    resp
}

// --------------------------------------------------------------------------- //
// row shapes
// --------------------------------------------------------------------------- //

const ORGS_SQL: &str =
    "SELECT id, name, allowed_regions, spend, limit_policy, budget_policy, tool_policy, suspended \
     FROM organizations";
const ORGS_ORDER: &str = " ORDER BY id";

fn org_json(row: &dyn RowLike) -> Value {
    serde_json::json!({
        "id": row.string_("id"),
        "name": row.string_("name"),
        // `null` follows the deployment default (`settings.open_regions`).
        "allowed_regions": einfachllm_core::region::RegionCeiling::column_json(
            row.opt_string("allowed_regions").as_deref(),
        ),
        "spend": row.opt_f64("spend").unwrap_or(0.0),
        "limit_policy": row.opt_string("limit_policy"),
        "budget_policy": row.opt_string("budget_policy"),
        "tool_policy": row.opt_string("tool_policy"),
        "suspended": row.bool_("suspended"),
    })
}

const TEAMS_SQL: &str = "SELECT t.id, t.name, t.org_id, o.name AS org_name, \
     t.spend, t.use_case, t.risk_class, t.annex_iii, t.owner, t.contact, t.audit_content, \
     t.allow_content_export_langfuse, t.limit_policy, t.guardrail_policy, t.tool_policy, \
     t.cache_policy, \
     CAST(t.allowed_models AS TEXT) AS allowed_models, t.member_limit_policy, \
     t.budget_policy, t.member_budget_policy, t.suspended, o.suspended AS org_suspended \
     FROM teams t JOIN organizations o ON o.id = t.org_id";
const TEAMS_ORDER: &str = " ORDER BY t.id";

fn team_json(row: &dyn RowLike) -> Value {
    serde_json::json!({
        "id": row.string_("id"),
        "name": row.string_("name"),
        "org_id": row.string_("org_id"),
        "org_name": row.string_("org_name"),
        "spend": row.opt_f64("spend").unwrap_or(0.0),
        "use_case": row.opt_string("use_case"),
        "risk_class": row.opt_string("risk_class"),
        "annex_iii": row.bool_("annex_iii"),
        "owner": row.opt_string("owner"),
        "contact": row.opt_string("contact"),
        "audit_content": row.bool_("audit_content"),
        "allow_content_export_langfuse": row.bool_("allow_content_export_langfuse"),
        "limit_policy": row.opt_string("limit_policy"),
        "guardrail_policy": row.opt_string("guardrail_policy"),
        "tool_policy": row.opt_string("tool_policy"),
        "cache_policy": row.opt_string("cache_policy"),
        // Legacy rows can hold NULL here; read as the unrestricted empty list.
        "allowed_models": json_list_column(row.opt_string("allowed_models")),
        "member_limit_policy": row.opt_string("member_limit_policy"),
        // The money ceilings: `budget` policy references, the team's own and
        // its members'.
        "budget_policy": row.opt_string("budget_policy"),
        "member_budget_policy": row.opt_string("member_budget_policy"),
        // The emergency stop: the team's own, and its organization's, which
        // stops the team as well.
        "suspended": row.bool_("suspended"),
        "org_suspended": row.bool_("org_suspended"),
    })
}

/// Attach each team's SSO group mappings (`sso_groups`) to its JSON. One extra
/// read for the whole page; a team without mappings gets the empty list.
async fn attach_sso_groups(db: &Db, teams: &mut [Value]) -> Result<(), ()> {
    if teams.is_empty() {
        return Ok(());
    }
    let rows = all_rows(
        db,
        "SELECT team_id, group_name, role FROM team_sso_groups ORDER BY team_id, group_name",
    )
    .await
    .map_err(|_| ())?;
    let mut by_team: HashMap<String, Vec<Value>> = HashMap::new();
    for row in &rows {
        by_team
            .entry(row.string_("team_id"))
            .or_default()
            .push(serde_json::json!({
                "group": row.string_("group_name"),
                "role": row.opt_string("role"),
            }));
    }
    for team in teams.iter_mut() {
        let id = team
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        team["sso_groups"] = serde_json::json!(by_team.remove(&id).unwrap_or_default());
    }
    Ok(())
}

/// Users joined with their memberships (one row per membership, one row for a
/// user with none), ordered so each user's rows are contiguous.
const USERS_SQL: &str =
    "SELECT u.id, u.email, u.type, u.role, u.org_id, u.source, u.disabled, u.tool_policy, \
     a.user_id AS agent_id, a.owner_id, a.a2a_agent_id, a.description AS agent_description, \
     CAST(a.delegation_teams AS TEXT) AS delegation_teams, a.chain_only, \
     m.team_id AS team_id, m.role AS team_role \
     FROM users u LEFT JOIN agents a ON a.user_id = u.id \
     LEFT JOIN team_membership m ON m.user_id = u.id";
const USERS_ORDER: &str = " ORDER BY u.id, m.team_id";

/// One user's row group → the user object the API returns.
fn user_json(first: &dyn RowLike, rows: &[Box<dyn RowLike>]) -> Value {
    let mut teams: Vec<String> = Vec::new();
    let mut team_roles: BTreeMap<String, String> = BTreeMap::new();
    for row in rows {
        if let Some(team_id) = row.opt_string("team_id") {
            teams.push(team_id.clone());
            if let Some(role) = row.opt_string("team_role") {
                team_roles.insert(team_id, role);
            }
        }
    }
    teams.sort();
    serde_json::json!({
        "id": first.string_("id"),
        "email": first.opt_string("email"),
        "type": first.string_("type"),
        "role": first.string_("role"),
        "org_id": first.string_("org_id"),
        "teams": teams,
        "team_roles": team_roles,
        // A row without a source is DB-authored (created in the admin UI, the
        // API or a one-time tenancy seed): local credentials, not IdP-managed.
        "source": first.opt_string("source").unwrap_or_else(|| "local".to_owned()),
        "disabled": first.bool_("disabled"),
        "tool_policy": first.opt_string("tool_policy"),
        // A row in `agents` is the marker (agent identity, phase 1d).
        "agent": first.opt_string("agent_id").is_some(),
        // The reader's reach is applied by the caller ([`hide_unreachable_owner`]).
        "owner": first.opt_string("owner_id"),
        // The A2A agent record this agent is reachable as: configuration,
        // not a tenant's data, so it needs no reach filter.
        "a2a_agent": first.opt_string("a2a_agent_id"),
        "agent_description": first.opt_string("agent_description"),
        // Stage B: whose members may delegate to the agent. A scoped reader
        // sees only teams in reach ([`trim_delegation_teams`]).
        "delegation_teams": json_list_column(first.opt_string("delegation_teams")),
        // Stage C: the agent acts only within a chain; false for a user who
        // is no agent.
        "chain_only": first.opt_bool("chain_only").unwrap_or(false),
    })
}

/// A scoped reader sees an agent's delegation teams only where they are in
/// its reach, like every other nested list.
fn trim_delegation_teams(user: &mut Value, reach: &einfachllm_core::rbac::Reach) {
    if let Some(teams) = user
        .get_mut("delegation_teams")
        .and_then(Value::as_array_mut)
    {
        teams.retain(|team| team.as_str().is_some_and(|t| reach.teams.contains(t)));
    }
}

/// A scoped reader sees a shared user's memberships and per-team roles only
/// for teams within its reach, never foreign team IDs or roles.
fn trim_team_memberships(user: &mut Value, reach: &einfachllm_core::rbac::Reach) {
    if let Some(teams) = user.get_mut("teams").and_then(Value::as_array_mut) {
        teams.retain(|team| team.as_str().is_some_and(|t| reach.teams.contains(t)));
    }
    if let Some(roles) = user.get_mut("team_roles").and_then(Value::as_object_mut) {
        roles.retain(|team, _| reach.teams.contains(team));
    }
}

/// An agent's owner is another user: a scoped reader sees it only when that
/// user is in their reach too (shares a team they can read), like every other
/// nested identifier; otherwise `owner` reads `null`.
fn hide_unreachable_owner(user: &mut Value, visible: &dyn Fn(&str) -> bool) {
    let hidden = user
        .get("owner")
        .and_then(Value::as_str)
        .is_some_and(|owner| !visible(owner));
    if hidden {
        user["owner"] = Value::Null;
    }
}

/// The key list columns. The integer ceilings are widened to `BIGINT`
/// (Postgres stores them as `INT4`) and `expires_at` is rendered per backend
/// (`ts_column`), the two column types `RowLike` cannot decode as they stand.
fn keys_sql(db: &Db) -> String {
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
         k.delegation_issuer, k.delegation_client_id, {}, \
         t.name AS team_name, u.email AS user_email \
         FROM api_keys k LEFT JOIN teams t ON t.id = k.team_id \
         LEFT JOIN users u ON u.id = k.user_id",
        ts_column(db, "k.expires_at", "expires_at")
    )
}

pub(crate) fn key_json(row: &dyn RowLike) -> Value {
    serde_json::json!({
        "id": row.string_("id"),
        "prefix": row.string_("prefix"),
        "name": row.string_("name"),
        "team_id": row.string_("team_id"),
        "team_name": row
            .opt_string("team_name")
            .unwrap_or_else(|| row.string_("team_id")),
        "user_id": row.string_("user_id"),
        "user_label": row
            .opt_string("user_email")
            .filter(|email| !email.is_empty())
            .unwrap_or_else(|| row.string_("user_id")),
        "allowed_models": json_list_column(row.opt_string("allowed_models")),
        "allowed_mcp_servers": json_list_column(row.opt_string("allowed_mcp_servers")),
        "allowed_mcp_tools": json_list_column(row.opt_string("allowed_mcp_tools")),
        "allowed_a2a_agents": json_list_column(row.opt_string("allowed_a2a_agents")),
        "tool_policy": row.opt_string("tool_policy"),
        "cache_policy": row.opt_string("cache_policy"),
        "spend": row.opt_f64("spend").unwrap_or(0.0),
        "ip_allowlist": json_list_column(row.opt_string("ip_allowlist")),
        "audit_content": row.bool_("audit_content"),
        "risk_class": row.opt_string("risk_class"),
        "use_case": row.opt_string("use_case"),
        "revoked": row.bool_("revoked"),
        "expires_at": opt_datetime(row.opt_string("expires_at")),
        // A workload key holds no secret: it is bound to an issuer and a
        // subject (`docs/workload-identity.md`).
        "credential": row.string_("credential"),
        "workload": row.opt_string("workload_issuer").map(|issuer| serde_json::json!({
            "issuer": issuer,
            "subject": row.opt_string("workload_subject"),
        })),
        // Stage B: the agent's client id at a delegation issuer.
        "delegation_client": crate::admin_write::delegation_client_json(row),
    })
}

// --------------------------------------------------------------------------- //
// handlers
// --------------------------------------------------------------------------- //

/// `GET /admin/api/orgs` — an org is visible through any of its reachable
/// teams (`reach(tenancy:read)`); orgs sit above teams, so there is no direct
/// org scope.
pub async fn list_orgs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(&state, &headers, "/admin/api/orgs", Permission::TenancyRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::TenancyRead);
    let mut orgs: Vec<Value> = Vec::new();
    if !(reach.everything) && reach.teams.is_empty() {
        return json_response(Vec::<Value>::new().into(), &ctx.request_id);
    }
    let sql = if reach.everything {
        format!("{ORGS_SQL}{ORGS_ORDER}")
    } else {
        format!(
            "{ORGS_SQL} WHERE id IN (SELECT org_id FROM teams WHERE id IN ({})){ORGS_ORDER}",
            sql_team_list(&reach)
        )
    };
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    for row in &rows {
        orgs.push(org_json(row.as_ref()));
    }
    json_response(orgs.into(), &ctx.request_id)
}

/// `GET /admin/api/teams`.
pub async fn list_teams(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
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
    let mut teams: Vec<Value> = Vec::new();
    // Nothing in reach: no query, an empty list (the gateway's behaviour).
    if reach.everything || !reach.teams.is_empty() {
        let sql = if reach.everything {
            format!("{TEAMS_SQL}{TEAMS_ORDER}")
        } else {
            format!(
                "{TEAMS_SQL} WHERE t.id IN ({}){TEAMS_ORDER}",
                sql_team_list(&reach)
            )
        };
        let rows = match all_rows(&state.db, &sql).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        for row in &rows {
            teams.push(team_json(row.as_ref()));
        }
        if attach_sso_groups(&state.db, &mut teams).await.is_err() {
            return db_unavailable(&ctx.request_id);
        }
    }
    json_response(teams.into(), &ctx.request_id)
}

/// `GET /admin/api/users` — only users in a team this grant reaches.
pub async fn list_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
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
    let reach = ctx.principal.reach(Permission::TenancyRead);
    let mut users: Vec<Value> = Vec::new();
    // Nothing in reach: no query, an empty list (the gateway's behaviour).
    if reach.everything || !reach.teams.is_empty() {
        let sql = if reach.everything {
            format!("{USERS_SQL}{USERS_ORDER}")
        } else {
            format!(
                "{USERS_SQL} WHERE u.id IN (SELECT user_id FROM team_membership WHERE team_id IN ({})){USERS_ORDER}",
                sql_team_list(&reach)
            )
        };
        let rows = match all_rows(&state.db, &sql).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        let mut index = 0;
        while index < rows.len() {
            let user_id = rows[index].string_("id");
            let mut group_end = index;
            while group_end < rows.len() && rows[group_end].string_("id") == user_id {
                group_end += 1;
            }
            users.push(user_json(rows[index].as_ref(), &rows[index..group_end]));
            index = group_end;
        }
        if !reach.everything {
            // The listing is exactly the users in reach.
            let listed: BTreeSet<String> = users
                .iter()
                .filter_map(|u| u["id"].as_str().map(str::to_owned))
                .collect();
            for user in &mut users {
                hide_unreachable_owner(user, &|owner| listed.contains(owner));
                trim_delegation_teams(user, &reach);
                trim_team_memberships(user, &reach);
            }
        }
    }
    json_response(users.into(), &ctx.request_id)
}

/// `GET /admin/api/keys` — the reach union: whole teams from team-scoped
/// grants, the caller's own keys from an own-scoped one. A grant that
/// resolves to neither sees nothing (`where(false())`).
pub async fn list_keys(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(&state, &headers, "/admin/api/keys", Permission::KeysRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::KeysRead);
    let mut keys: Vec<Value> = Vec::new();
    if !reach.empty() {
        let mut params: Vec<einfachllm_core::dbx::Val> = Vec::new();
        let where_clause = if reach.everything {
            String::new()
        } else {
            let placeholders = |n: usize| vec!["?"; n].join(", ");
            let mut visible: Vec<String> = Vec::new();
            if !reach.teams.is_empty() {
                visible.push(format!(
                    "k.team_id IN ({})",
                    placeholders(reach.teams.len())
                ));
                params.extend(reach.teams.iter().map(einfachllm_core::dbx::Val::str));
            }
            let user_id = ctx.principal.user_id.clone().unwrap_or_default();
            if reach.own {
                visible.push("k.user_id = ?".to_owned());
                params.push(einfachllm_core::dbx::Val::str(&user_id));
            } else if !reach.own_in.is_empty() {
                // A per-team role's `own` grant: the caller's keys in that
                // team only.
                visible.push(format!(
                    "(k.user_id = ? AND k.team_id IN ({}))",
                    placeholders(reach.own_in.len())
                ));
                params.push(einfachllm_core::dbx::Val::str(&user_id));
                params.extend(reach.own_in.iter().map(einfachllm_core::dbx::Val::str));
            }
            if visible.is_empty() {
                " WHERE 1 = 0".to_owned()
            } else {
                format!(" WHERE {}", visible.join(" OR "))
            }
        };
        let rows = match einfachllm_core::dbx::all_rows_with(
            &state.db,
            &format!("{}{where_clause} ORDER BY k.name", keys_sql(&state.db)),
            &params,
        )
        .await
        {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        for row in &rows {
            keys.push(key_json(row.as_ref()));
        }
    }
    json_response(keys.into(), &ctx.request_id)
}

/// `GET /admin/api/providers` — the config's provider/model catalog; keys are
/// never included, only their presence. Every configured provider is listed,
/// in config order, whether or not a model routes to it.
pub async fn list_providers(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/providers",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let providers: Vec<Value> = config
        .providers
        .iter()
        .map(|provider| {
            serde_json::json!({
                "id": provider.id,
                "type": provider.provider_type,
                "region": provider.region,
                "protocol": match provider.protocol {
                    einfachllm_core::config::Protocol::OpenAi => "openai",
                    einfachllm_core::config::Protocol::Anthropic => "anthropic",
                    einfachllm_core::config::Protocol::Bedrock => "bedrock",
                    einfachllm_core::config::Protocol::BedrockConverse => "bedrock_converse",
                    einfachllm_core::config::Protocol::Azure => "azure",
                    einfachllm_core::config::Protocol::Vertex => "vertex",
                },
                "base_url": provider.base_url,
                "has_api_key": provider.has_api_key,
                "max_concurrency": provider.max_concurrency,
            })
        })
        .collect();
    // Direct models only (aliases are gateway-side routing, not entries), in
    // config order.
    let models: Vec<Value> = config
        .model_order
        .iter()
        .filter_map(|name| {
            let cfg = config.models.get(name).filter(|cfg| cfg.direct)?;
            let target = &cfg.targets[0];
            Some(serde_json::json!({
                "name": name,
                "provider": target.provider_id,
                "upstream_model": target.upstream_model,
                "input_price": target.input_price,
                "output_price": target.output_price,
            }))
        })
        .collect();
    json_response(
        serde_json::json!({"providers": providers, "models": models}),
        &ctx.request_id,
    )
}

/// `GET /admin/api/meta` — gateway version, the display currency and the
/// deployment's default open regions. Any authenticated principal may read
/// it (the gateway gates it with `current_principal`, not
/// `require_permission`).
pub async fn meta(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let request_id = request_id(&headers);
    let admin = AdminConfig::from_snapshot(
        state.master_key.clone(),
        state.server_key.clone(),
        &state.current_config(),
    );
    let _principal = match adminauth::current_principal(
        &state.db,
        &admin,
        &state.admin_principals,
        &headers,
        &state.audit,
        &request_id,
        "/admin/api/meta",
    )
    .await
    {
        Ok(principal) => principal,
        Err(err) => return err.to_response(&request_id),
    };
    let config = state.current_config();
    let mut payload = serde_json::json!({
        "version": config.gateway_version,
        "currency": config.currency,
        "max_key_lifetime_days": config.max_key_lifetime_days,
        // The configured attribution header, so the by-session empty state
        // names the real one instead of hardcoding the default.
        "session_header": config.session_header,
        // The regions open to every org that has no list of its own,
        // so the forms can say what "follows the default" means.
        "open_regions": config.open_regions,
        // The workload issuers a key can be bound to, by id only: what
        // the key form offers next to a secret.
        "workload_issuers": config
            .workload_issuers
            .iter()
            .map(|issuer| issuer.id.as_str())
            .collect::<Vec<_>>(),
        // Stage B: the delegation issuers a key can be bound to, by id.
        "delegation_issuers": config
            .delegation_issuers
            .iter()
            .map(|issuer| issuer.issuer.id.as_str())
            .collect::<Vec<_>>(),
    });
    if !state.extension_features.is_empty() {
        payload["features"] = serde_json::json!(state.extension_features);
    }
    json_response(payload, &request_id)
}

/// `GET /health/ready` — 503 while the DB is unreachable, so a rollout never
/// shifts traffic onto a pod that cannot authenticate keys or persist usage;
/// sink depths ride along, informational only.
///
/// `GET /health/ready`: the database answers and the write-behind sinks
/// report their depth. Static by design otherwise, so a pod is never
/// unready for a reason the DB check does not already cover.
///
/// The sink object is built pure so its shape is unit-testable: the golden
/// suite scrubs the whole object as volatile, so this test is what pins the
/// optional sink keys.
fn sinks_status(
    usage: (i64, u64),
    audit_logs: (i64, u64),
    inference_audit: (i64, u64),
    siem: Option<(i64, u64)>,
    langfuse: Option<(i64, u64)>,
    alerts: Option<(i64, u64)>,
) -> serde_json::Map<String, serde_json::Value> {
    use einfachllm_core::metrics::{
        SINK_ALERTS, SINK_AUDIT_LOGS, SINK_INFERENCE_AUDIT, SINK_LANGFUSE, SINK_SIEM, SINK_USAGE,
    };
    let mut sinks = serde_json::Map::new();
    sinks.insert(SINK_USAGE.to_owned(), serde_json::json!([usage.0, usage.1]));
    sinks.insert(
        SINK_AUDIT_LOGS.to_owned(),
        serde_json::json!([audit_logs.0, audit_logs.1]),
    );
    sinks.insert(
        SINK_INFERENCE_AUDIT.to_owned(),
        serde_json::json!([inference_audit.0, inference_audit.1]),
    );
    for (name, stats) in [
        (SINK_SIEM, siem),
        (SINK_LANGFUSE, langfuse),
        (SINK_ALERTS, alerts),
    ] {
        if let Some((depth, dropped)) = stats {
            sinks.insert(name.to_owned(), serde_json::json!([depth, dropped]));
        }
    }
    sinks
}
pub async fn health_ready(State(state): State<Arc<AppState>>) -> Response {
    let ready = ping(&state.db).await.is_ok();
    let (usage_depth, usage_dropped) = state.meter.sink_stats();
    let (audit_depth, audit_dropped) = state.audit.sink_stats();
    let (content_depth, content_dropped) = state.inference_audit.sink_stats();
    // The gateway's shape exactly (`main.health_ready` over
    // `batcher.sink_stats`): sink-name keys with `[depth, dropped]` arrays.
    // Optional sinks (SIEM, Langfuse, alerts) report only when configured,
    // so an unconfigured deployment keeps the three DB-backed keys.
    let siem = state.siem.as_ref().map(|siem| siem.sink_stats());
    let langfuse = state.langfuse.as_ref().map(|s| s.sink_stats());
    let body = serde_json::json!({
        "status": if ready { "ok" } else { "unavailable" },
        "sinks": sinks_status(
            (usage_depth, usage_dropped),
            (audit_depth, audit_dropped),
            (content_depth, content_dropped),
            siem,
            langfuse,
            state.meter.alerts_stats(),
        ),
    });
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, axum::Json(body)).into_response()
}

/// Map every row of a query through a driver-erased box.
pub(crate) use einfachllm_core::dbx::all_rows;

async fn ping(db: &Db) -> Result<(), sqlx::Error> {
    match db {
        Db::Sqlite(pool) => sqlx::query("SELECT 1").execute(pool).await.map(|_| ()),
        Db::Postgres(pool) => sqlx::query("SELECT 1").execute(pool).await.map(|_| ()),
    }
}

/// `GET /admin/api/catalog`: the curated provider reference with
/// ready-to-paste provider snippets. Config- and DB-free — the list is a
/// constant — but still permission-gated (`providers:read`, which has no
/// team scope).
pub async fn catalog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/catalog",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let _ = ctx;
    let entries: Vec<Value> = crate::catalog::PROVIDER_CATALOG
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "name": p.name,
                "country": p.country,
                "region": p.region,
                "base_url": p.base_url,
                "note": p.note,
                "snippet": p.snippet,
            })
        })
        .collect();
    axum::Json(entries).into_response()
}

/// `GET /llms.txt`: public and unauthenticated, like the gateway's.
pub async fn llms_txt() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/markdown; charset=utf-8",
        )],
        crate::docs_index::LLMS_TXT,
    )
        .into_response()
}

/// `GET /admin/ui` and `/admin/ui/{*path}`: the legacy SPA path. A **308**,
/// not a 301/302 — the method must be preserved, and the gateway's is 308.
pub async fn admin_ui_redirect() -> Response {
    (
        StatusCode::PERMANENT_REDIRECT,
        [(axum::http::header::LOCATION, "/admin/app")],
    )
        .into_response()
}

/// A path parameter as a SQL string literal. These are client-controlled, so
/// they are quoted, never interpolated raw.
pub(crate) fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// The gateway's 404 for a detail read. Deliberately **not** a 403: a direct
/// id lookup must not confirm that an entity exists outside the caller's
/// scope, so an unknown id and an out-of-reach id answer identically.
pub(crate) fn unknown(kind: &str, id: &str, request_id: &str) -> Response {
    detail_response(
        StatusCode::NOT_FOUND,
        &format!("unknown {kind} {}", einfachllm_core::textfmt::quote(id)),
        request_id,
    )
}

/// `GET /admin/api/orgs/{org_id}` — visible only through a reachable team,
/// since orgs sit above teams and have no direct scope.
pub async fn get_org(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(org_id): Path<String>,
) -> Response {
    let ctx = match require(&state, &headers, "/admin/api/orgs", Permission::TenancyRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let sql = format!("{ORGS_SQL} WHERE id = {}", sql_literal(&org_id));
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let Some(row) = rows.first() else {
        return unknown("org", &org_id, &ctx.request_id);
    };
    let reach = ctx.principal.reach(Permission::TenancyRead);
    if !reach.everything {
        if reach.teams.is_empty() {
            return unknown("org", &org_id, &ctx.request_id);
        }
        let probe = format!(
            "SELECT id FROM teams WHERE org_id = {} AND id IN ({}) LIMIT 1",
            sql_literal(&org_id),
            sql_team_list(&reach)
        );
        match all_rows(&state.db, &probe).await {
            Ok(found) if !found.is_empty() => {}
            Ok(_) => return unknown("org", &org_id, &ctx.request_id),
            Err(_) => return db_unavailable(&ctx.request_id),
        }
    }
    json_response(org_json(row.as_ref()), &ctx.request_id)
}

/// `GET /admin/api/teams/{team_id}` — the reach check runs before the read,
/// like the gateway's.
pub async fn get_team(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(team_id): Path<String>,
) -> Response {
    let ctx = match require(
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
    let sql = format!("{TEAMS_SQL} WHERE t.id = {}", sql_literal(&team_id));
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    match rows.first() {
        Some(row) => {
            let mut teams = vec![team_json(row.as_ref())];
            if attach_sso_groups(&state.db, &mut teams).await.is_err() {
                return db_unavailable(&ctx.request_id);
            }
            json_response(teams.into(), &ctx.request_id)
        }
        None => unknown("team", &team_id, &ctx.request_id),
    }
}

/// `GET /admin/api/users/{user_id}` — reachable when any of the user's
/// memberships intersects the caller's teams.
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Response {
    let ctx = match require(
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
    let sql = format!("{USERS_SQL} WHERE u.id = {}", sql_literal(&user_id));
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let Some(first) = rows.first() else {
        return unknown("user", &user_id, &ctx.request_id);
    };
    let reach = ctx.principal.reach(Permission::TenancyRead);
    if !reach.everything {
        // The intersection, not "any membership": a caller sees a user only
        // through a team they can reach.
        let teams: Vec<String> = rows
            .iter()
            .filter_map(|r| r.opt_string("team_id"))
            .collect();
        if !teams.iter().any(|t| reach.teams.contains(t)) {
            return unknown("user", &user_id, &ctx.request_id);
        }
    }
    let mut user = user_json(first.as_ref(), &rows);
    if !reach.everything {
        trim_delegation_teams(&mut user, &reach);
        trim_team_memberships(&mut user, &reach);
        if let Some(owner) = first.opt_string("owner_id") {
            let sql = format!(
                "SELECT user_id FROM team_membership WHERE user_id = {} AND team_id IN ({})",
                sql_literal(&owner),
                sql_team_list(&reach)
            );
            let reachable = match all_rows(&state.db, &sql).await {
                Ok(rows) => !rows.is_empty(),
                Err(_) => return db_unavailable(&ctx.request_id),
            };
            hide_unreachable_owner(&mut user, &|_| reachable);
        }
    }
    json_response(user, &ctx.request_id)
}

/// `GET /admin/api/alerts` — the fired-threshold history. All-scope only:
/// `alert_states` carries no per-team attribution to trim to, so a
/// team-scoped viewer gets the gateway's 403 rather than a filtered list.
pub async fn list_alerts(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/alerts",
        Permission::AnalyticsRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::AnalyticsRead).everything {
        return detail_response(
            StatusCode::FORBIDDEN,
            "alert history requires all-scope analytics",
            &ctx.request_id,
        );
    }
    let limit = match parse_bounded(params.get("limit"), 100, 1, 500) {
        Ok(limit) => limit,
        Err(resp) => return resp(&ctx.request_id),
    };
    let sql = format!(
        "SELECT scope, scope_id, threshold_pct, period, limit_value, spend_at_fire, {} \
         FROM alert_states ORDER BY fired_at DESC LIMIT {limit}",
        ts_column(&state.db, "fired_at", "fired_at")
    );
    let rows = match all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let alerts: Vec<Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "scope": row.string_("scope"),
                "scope_id": row.string_("scope_id"),
                "threshold_pct": row.opt_i64("threshold_pct"),
                "period": row.opt_string("period"),
                "limit_value": row.opt_f64("limit_value"),
                "spend_at_fire": row.opt_f64("spend_at_fire"),
                "fired_at": opt_datetime(row.opt_string("fired_at")),
            })
        })
        .collect();
    json_response(alerts.into(), &ctx.request_id)
}

/// A bounded integer query parameter, rejected with a 422 when
/// it is not a number or falls outside `[min, max]`.
#[allow(clippy::type_complexity)]
fn parse_bounded(
    raw: Option<&String>,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, Box<dyn Fn(&str) -> Response>> {
    let Some(raw) = raw else { return Ok(default) };
    match raw.parse::<i64>() {
        Ok(value) if value >= min && value <= max => Ok(value),
        _ => {
            let raw = raw.clone();
            Err(Box::new(move |request_id: &str| {
                detail_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("invalid limit {}", einfachllm_core::textfmt::quote(&raw)),
                    request_id,
                )
            }))
        }
    }
}

/// `GET /admin/api/mcp-catalog` — server ids and regions for the key form's
/// picker. Gated on `catalog:read`, not `providers:read`, so a caller who may
/// mint keys can populate the picker without operator-level provider detail.
pub async fn mcp_catalog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/mcp-catalog",
        Permission::CatalogRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    json_response(
        serde_json::to_value(&config.mcp_catalog).unwrap_or_else(|_| Value::Array(Vec::new())),
        &ctx.request_id,
    )
}

/// `GET /admin/api/a2a-catalog` — the `/a2a` analog of the MCP picker.
pub async fn a2a_catalog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/a2a-catalog",
        Permission::CatalogRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    json_response(
        serde_json::to_value(&config.a2a_catalog).unwrap_or_else(|_| Value::Array(Vec::new())),
        &ctx.request_id,
    )
}

/// `GET /admin/api/model-catalog` — every requestable model and alias with its
/// region, prices and context window. Config only: prices and context lengths
/// are vendored in `models.yaml`, never fetched.
pub async fn model_catalog(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/model-catalog",
        Permission::CatalogRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    json_response(Value::Array(config.model_catalog.clone()), &ctx.request_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_reports_the_three_db_backed_sinks_unconfigured() {
        let sinks = sinks_status((0, 0), (1, 2), (3, 4), None, None, None);
        let keys: Vec<&str> = sinks.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["usage", "audit_logs", "inference_audit"]);
        assert_eq!(sinks["usage"], serde_json::json!([0, 0]));
        assert_eq!(sinks["audit_logs"], serde_json::json!([1, 2]));
        assert_eq!(sinks["inference_audit"], serde_json::json!([3, 4]));
    }

    #[test]
    fn ready_adds_each_optional_sink_only_when_configured() {
        let sinks = sinks_status((0, 0), (0, 0), (0, 0), Some((5, 6)), None, Some((7, 8)));
        let keys: Vec<&str> = sinks.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["usage", "audit_logs", "inference_audit", "siem", "alerts"]
        );
        assert_eq!(sinks["siem"], serde_json::json!([5, 6]));
        assert_eq!(sinks["alerts"], serde_json::json!([7, 8]));
        assert!(!sinks.contains_key("langfuse"));
    }

    #[test]
    fn trim_team_memberships_hides_foreign_teams_and_roles() {
        let mut user = serde_json::json!({
            "id": "shared",
            "teams": ["team-a", "team-b"],
            "team_roles": {
                "team-a": "member",
                "team-b": "team_admin"
            }
        });
        let reach = einfachllm_core::rbac::Reach {
            everything: false,
            teams: BTreeSet::from(["team-a".to_owned()]),
            own: false,
            own_in: Default::default(),
            user_id: None,
        };
        trim_team_memberships(&mut user, &reach);
        assert_eq!(user["teams"], serde_json::json!(["team-a"]));
        assert_eq!(user["team_roles"], serde_json::json!({"team-a": "member"}));
    }

    /// Both backends' stored forms render in UTC with `Z`: SQLite's zoneless
    /// string, Postgres' `timestamptz` (selected through `ts_column`) — the
    /// fraction only when it is nonzero, in both.
    #[test]
    fn datetimes_render_in_utc_on_both_backends() {
        for (raw, want) in [
            ("2026-09-02 10:00:00.000000", "2026-09-02T10:00:00Z"),
            ("2026-09-02 10:00:00.123456", "2026-09-02T10:00:00.123456Z"),
            ("2026-09-02 10:00:00.123000", "2026-09-02T10:00:00.123000Z"),
            ("2026-09-02 10:00:00", "2026-09-02T10:00:00Z"),
            (
                "2026-09-02T10:00:00.123456+00:00",
                "2026-09-02T10:00:00.123456Z",
            ),
            ("2026-09-02T10:00:00.000000Z", "2026-09-02T10:00:00Z"),
            ("2026-09-02T10:00:00.123456Z", "2026-09-02T10:00:00.123456Z"),
            ("", ""),
        ] {
            assert_eq!(api_datetime(raw), want, "{raw:?}");
        }
    }

    /// A column type `RowLike` cannot decode as it stands: a Postgres
    /// `timestamptz` read as text panics in `Row::get`, so the query has to
    /// render it — on either backend, since one `key_json` maps both.
    #[tokio::test]
    async fn key_queries_render_the_types_the_row_mapping_reads() {
        let sqlite = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        // Lazy: the URL is never dialled, only the dialect is needed.
        let postgres =
            Db::Postgres(sqlx::PgPool::connect_lazy("postgres://u@127.0.0.1/db").unwrap());

        for db in [&sqlite, &postgres] {
            let keys = keys_sql(db);
            // Never the bare column: Postgres hands back a `timestamptz`.
            assert!(!keys.contains("k.expires_at,"));
        }
        // SQLite keeps its stored zoneless string; Postgres renders the value
        // as UTC text.
        assert_eq!(
            ts_column(&sqlite, "k.expires_at", "expires_at"),
            "k.expires_at AS expires_at"
        );
        assert_eq!(
            ts_column(&postgres, "k.expires_at", "expires_at"),
            "to_char(k.expires_at AT TIME ZONE 'UTC', \
             'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS expires_at"
        );
    }
}
