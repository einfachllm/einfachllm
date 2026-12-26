//! Tool-access policy attachments and the effective-access view.
//!
//! Four attach routes, one per scope, all `PUT …/tool-policy` with
//! `{"policy": "<name>" | null}` (null detaches):
//!
//! - org and team ceilings: global `policies:write` AND reach on the target
//!   — a team admin must not be able to swap their own team's ceiling for a
//!   looser one;
//! - user and key personal attachments: team-wide `users:write` /
//!   `keys:write` with reach over the target — for a user, over EVERY team
//!   they belong to, the attachment being person-wide; an own-scoped
//!   (self-service) caller is refused, exactly as for `limit_policy`, so
//!   nobody opts their own key out of the default.
//!
//! Reach comes before anything that names the target: an out-of-reach id
//! answers the same generic 404 as an unknown one, checked before the policy
//! name is validated or the owner named.
//!
//! `GET /admin/api/keys/{key_id}/mcp-access` is the effective-access view:
//! every catalog tool with allowed/denied and WHICH LAYER decided, for one
//! key (`keys:read` with reach). It is a view of the enforcement rule, not a
//! second implementation: the resolution ladder and the per-policy verdict
//! come from `einfachllm_core::policy::tool_access`, the same functions the
//! MCP gate runs. The catalog's pending and blocked rows are deployment
//! configuration: hidden from readers without `config:write` (blocked per
//! the design's resolved decision, pending by the same rationale — neither
//! is ever listed to a key), shown whole to readers with it.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::dbx::{self, Val};
use einfachllm_core::events;
use einfachllm_core::policy::tool_access::{self, ToolAccessBody};
use einfachllm_core::rbac::Permission;
use einfachllm_core::textfmt::quote;

use crate::admin_api::{all_rows, db_unavailable, json_response, require, unknown};
use crate::admin_write::{invalid_body, open, WriteCtx};
use crate::proxy::AppState;

/// The attach body: a policy name, or null to detach. The field is required
/// — an empty body is a 422, not a silent detach. A `serde_json::Value` field,
/// unlike an `Option`, is an error when missing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachRequest {
    policy: Value,
}

impl AttachRequest {
    /// `Some(None)` detaches, `Some(Some(name))` attaches; `None` is neither
    /// a string nor null.
    fn policy(&self) -> Option<Option<String>> {
        match &self.policy {
            Value::Null => Some(None),
            Value::String(name) => Some(Some(name.clone())),
            _ => None,
        }
    }
}

/// A tool_policy reference must name a tool-access policy record (active or
/// not) or the reserved opt-out — the rate kind's names are not valid here.
fn validate_tool_policy(
    config: &einfachllm_core::config::DpConfig,
    name: Option<&str>,
) -> Result<(), String> {
    let Some(name) = name else { return Ok(()) };
    if name == tool_access::UNLIMITED_POLICY || config.tool_policy_order.iter().any(|n| n == name) {
        return Ok(());
    }
    Err(format!(
        "unknown tool_policy {}: no tool access policy of that name exists",
        quote(name)
    ))
}

/// The refusal an own-scoped caller gets: self-service keys take the
/// configured default, exactly as for limit_policy.
fn self_service_refusal(ctx: &WriteCtx, permission: &str) -> Response {
    ctx.detail(
        StatusCode::FORBIDDEN,
        &format!(
            "tool_policy requires team- or org-level {permission} — \
             self-service keys take the configured default"
        ),
    )
}

/// `PUT /admin/api/orgs/{org_id}/tool-policy` — the org ceiling. Global
/// `policies:write` and reach on the org; an out-of-reach org answers the
/// same generic 404 as an unknown one.
pub async fn attach_org_tool_policy(
    State(state): State<Arc<AppState>>,
    Path(org_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(policy) = ctx.parse::<AttachRequest>().ok().and_then(|b| b.policy()) else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let exists = match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(&org_id)],
        )
        .await
    {
        Ok(exists) => exists,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    // Reach before naming: the org ceiling is deployment-wide, so only an
    // all-scope policies:write holder reaches it.
    if !exists || !ctx.principal.reach(Permission::PoliciesWrite).everything {
        return abort(tx, unknown("org", &org_id, &ctx.request_id)).await;
    }
    if let Err(detail) = validate_tool_policy(&state.current_config(), policy.as_deref()) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    if tx
        .execute(
            "UPDATE organizations SET tool_policy = ? WHERE id = ?",
            &[Val::opt_str(policy.clone()), Val::str(&org_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    finish_tenancy(&state, &ctx, tx, "org.tool_policy", &org_id, policy).await
}

/// `PUT /admin/api/teams/{team_id}/tool-policy` — the team ceiling. Global
/// `policies:write` AND reach on the team: a team admin (who holds no
/// policies:write at all) cannot swap their own team's ceiling.
pub async fn attach_team_tool_policy(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(policy) = ctx.parse::<AttachRequest>().ok().and_then(|b| b.policy()) else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let exists = match tx
        .exists("SELECT id FROM teams WHERE id = ?", &[Val::str(&team_id)])
        .await
    {
        Ok(exists) => exists,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let reach = ctx.principal.reach(Permission::PoliciesWrite);
    if !exists || !(reach.everything || reach.teams.contains(&team_id)) {
        return abort(tx, unknown("team", &team_id, &ctx.request_id)).await;
    }
    if let Err(detail) = validate_tool_policy(&state.current_config(), policy.as_deref()) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    if tx
        .execute(
            "UPDATE teams SET tool_policy = ? WHERE id = ?",
            &[Val::opt_str(policy.clone()), Val::str(&team_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    finish_tenancy(&state, &ctx, tx, "team.tool_policy", &team_id, policy).await
}

/// The tenancy write ordering: notify inside the transaction, commit, drop
/// the key cache (the next request re-reads the row this write changed),
/// audit.
async fn finish_tenancy(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    mut tx: dbx::Tx,
    action: &str,
    target: &str,
    policy: Option<String>,
) -> Response {
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(target))
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.cache.clear().await;
    ctx.audit(state, action, target, None);
    ctx.json(json!({"id": target, "tool_policy": policy}))
}

/// `PUT /admin/api/users/{user_id}/tool-policy` — the user's personal
/// attachment. Team-wide `users:write` with reach over EVERY team the user
/// belongs to: the attachment is person-wide, so a team_admin of one of
/// the user's teams must not change the user's access in the others. An
/// own-scoped caller is refused so nobody opts themselves out of the
/// default. Every live key of the user re-reads the attachment at once.
pub async fn attach_user_tool_policy(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(policy) = ctx.parse::<AttachRequest>().ok().and_then(|b| b.policy()) else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    // The user's teams: reach is over the rows the user lives in, and the
    // own-scoped refusal reads the same reach.
    let teams = match tx
        .fetch_all(
            "SELECT team_id FROM team_membership WHERE user_id = ? ORDER BY team_id",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| r.string_("team_id"))
            .collect::<Vec<String>>(),
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let exists = match tx
        .exists("SELECT id FROM users WHERE id = ?", &[Val::str(&user_id)])
        .await
    {
        Ok(exists) => exists,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let reach = ctx.principal.reach(Permission::UsersWrite);
    // users.tool_policy is person-wide: it feeds the personal ladder of
    // every key the user holds, in EVERY team. Like a membership write,
    // every team the user lives in must be inside the caller's reach — a
    // team_admin of one of the user's teams must not tighten the user's
    // access in the others, nor loosen it there via `unlimited` or a
    // permissive policy (opting the user out of the deployment default).
    // users:write is all- or team-scoped (no own scope); anything else
    // answers the same generic 404 as an unknown user, before the policy
    // is named — the refusal never names the out-of-reach teams.
    let covered = reach.everything
        || (!teams.is_empty() && teams.iter().all(|team| reach.teams.contains(team)));
    if !exists || !covered {
        return abort(tx, unknown("user", &user_id, &ctx.request_id)).await;
    }
    if let Err(detail) = validate_tool_policy(&state.current_config(), policy.as_deref()) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    if tx
        .execute(
            "UPDATE users SET tool_policy = ? WHERE id = ?",
            &[Val::opt_str(policy.clone()), Val::str(&user_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // The user's live keys resolve the attachment on every request: drop
    // them cluster-wide, like a disable does.
    let hashes = match tx
        .fetch_all(
            "SELECT hashed_key FROM api_keys WHERE user_id = ? AND revoked = ?",
            &[Val::str(&user_id), Val::Bool(false)],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| r.string_("hashed_key"))
            .collect::<Vec<_>>(),
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    for hashed in &hashes {
        if events::notify(&mut tx, events::KEY_REVOKE, Some(hashed))
            .await
            .is_err()
        {
            return abort(tx, ctx.db_error()).await;
        }
    }
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(&user_id))
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    for hashed in &hashes {
        state.cache.invalidate(hashed).await;
    }
    state.admin_principals.invalidate(&user_id).await;
    ctx.audit(&state, "user.tool_policy", &user_id, None);
    ctx.json(json!({"id": user_id, "tool_policy": policy}))
}

/// `PUT /admin/api/keys/{key_id}/tool-policy` — the key's personal
/// attachment. Team-wide `keys:write` with reach over the key; an
/// own-scoped caller is refused, exactly as for limit_policy.
pub async fn attach_key_tool_policy(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(policy) = ctx.parse::<AttachRequest>().ok().and_then(|b| b.policy()) else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let row = match tx
        .fetch_optional(
            "SELECT team_id, user_id, hashed_key FROM api_keys WHERE id = ?",
            &[Val::str(&key_id)],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let Some(row) = row else {
        return abort(tx, unknown("key", &key_id, &ctx.request_id)).await;
    };
    let team_id = row.string_("team_id");
    let user_id = row.string_("user_id");
    let hashed = row.string_("hashed_key");
    let reach = ctx.principal.reach(Permission::KeysWrite);
    // Reach before naming: an out-of-reach key answers the same generic 404
    // as an unknown one.
    if !reach.covers(&team_id, &user_id) {
        return abort(tx, unknown("key", &key_id, &ctx.request_id)).await;
    }
    if !(reach.everything || reach.teams.contains(&team_id)) {
        return abort(tx, self_service_refusal(&ctx, "keys:write")).await;
    }
    if let Err(detail) = validate_tool_policy(&state.current_config(), policy.as_deref()) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    if tx
        .execute(
            "UPDATE api_keys SET tool_policy = ? WHERE id = ?",
            &[Val::opt_str(policy.clone()), Val::str(&key_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if events::notify(&mut tx, events::KEY_REVOKE, Some(&hashed))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.cache.invalidate(&hashed).await;
    ctx.audit(&state, "key.tool_policy", &key_id, Some(&team_id));
    ctx.json(json!({"id": key_id, "tool_policy": policy}))
}

/// Roll the transaction back and answer.
async fn abort(tx: dbx::Tx, resp: Response) -> Response {
    tx.rollback().await;
    resp
}

/// One layer's provenance in the effective-access view: which attachment
/// won, and the name it carries (a dangling name is shown, it enforces
/// nothing).
fn layer_json(source: &str, name: Option<String>) -> Value {
    json!({"source": source, "name": name})
}

/// `GET /admin/api/keys/{key_id}/mcp-access` — every catalog tool with
/// allowed/denied and which layer decided, for one key. `keys:read` with
/// reach; an out-of-reach key answers the same 404 as an unknown one.
/// Blocked tools are hidden from readers without `config:write`.
pub async fn get_key_mcp_access(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Response {
    let ctx = match require(&state, &headers, "/admin/api/keys", Permission::KeysRead).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let key = match crate::keys_api::load_key_in_scope(&state, &ctx, &key_id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let team_id = key.string_("team_id");
    let user_id = key.string_("user_id");

    // The team, org and user rows the layers read. A missing row renders
    // its layer as no attachment, like the gateway's guards.
    let rows = match all_rows(
        &state.db,
        &format!(
            "SELECT t.tool_policy AS team_tool_policy, t.org_id, \
             o.tool_policy AS org_tool_policy, o.allowed_regions AS org_allowed_regions \
             FROM teams t LEFT JOIN organizations o ON o.id = t.org_id \
             WHERE t.id = {}",
            crate::admin_api::sql_literal(&team_id)
        ),
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let team = rows.first().map(|r| r.as_ref());
    let user_rows = match all_rows(
        &state.db,
        &format!(
            "SELECT tool_policy FROM users WHERE id = {}",
            crate::admin_api::sql_literal(&user_id)
        ),
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let user_tool_policy = user_rows.first().and_then(|r| r.opt_string("tool_policy"));

    // Scope note: the key row above is reach-checked (`load_key_in_scope`),
    // so everything *about the key* is inside the caller's reach. The tool
    // catalog is deployment configuration, not tenant data — MCP server
    // definitions are global (`ProvidersRead`/`ConfigWrite` are all-scope
    // permissions), and there is no team dimension to filter them by. What
    // is tenant-scoped is the key's own allowlists and policy layers, and
    // those are applied per row below; a reader only ever sees which of the
    // fleet's configured tools *this reachable key* may call. A reader
    // without `config:write` still sees no pending/blocked catalog rows.
    let config = state.current_config();
    let catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
    let policies = &config.tool_access_policies;

    let org_name = team.and_then(|t| t.opt_string("org_tool_policy"));
    let team_name = team.and_then(|t| t.opt_string("team_tool_policy"));
    let key_name = key.opt_string("tool_policy");
    let org = tool_access::ceiling(org_name.as_deref(), policies);
    let team_ceiling = tool_access::ceiling(team_name.as_deref(), policies);
    let (personal_source, personal) = tool_access::personal(
        key_name.as_deref(),
        user_tool_policy.as_deref(),
        config.default_tool_access_policy.as_deref(),
        policies,
    );
    let personal_name = match personal_source {
        tool_access::PersonalSource::Key => key_name.clone(),
        tool_access::PersonalSource::User => user_tool_policy.clone(),
        tool_access::PersonalSource::Default => config.default_tool_access_policy.clone(),
        tool_access::PersonalSource::Unlimited => Some(tool_access::UNLIMITED_POLICY.to_owned()),
        tool_access::PersonalSource::None => None,
    };

    // The legacy conjuncts, read off the key row exactly as the gate does.
    let allowed_servers =
        einfachllm_core::dbx::parse_json_list(key.opt_string("allowed_mcp_servers"));
    let allowed_tools = einfachllm_core::dbx::parse_json_list(key.opt_string("allowed_mcp_tools"));
    // The org's region list, or the deployment default — as the principal
    // reads it. A key with no team row has no org: it follows the default.
    let regions = einfachllm_core::region::RegionCeiling::from_column(
        team.and_then(|t| t.opt_string("org_allowed_regions"))
            .as_deref(),
    );
    let open_regions = config.open_region_set();
    // The catalog's pending and blocked rows are deployment configuration
    // (phase 1 gates the Tools tab behind config:write, and tools/list never
    // shows them): a keys:read reader without config:write sees only the
    // approved tools its key could list anyway. Readers with config:write
    // see every row, blocked included.
    let show_catalog_config = ctx.principal.can(Permission::ConfigWrite);

    let mut tools: Vec<Value> = Vec::new();
    let mut entries: Vec<(String, String)> = catalog
        .servers
        .iter()
        .flat_map(|(server, names)| names.keys().map(move |name| (server.clone(), name.clone())))
        .collect();
    entries.sort();
    for (server_id, name) in entries {
        let Some(status) = catalog.status(&server_id, &name) else {
            continue;
        };
        if status != einfachllm_core::mcp_catalog::ToolStatus::Approved && !show_catalog_config {
            continue;
        }
        let ident = format!("{server_id}__{name}");
        let server = config.mcp_registry.iter().find(|s| s.id == server_id);
        // The enforcement order: server reach, the server ceiling, the
        // catalog, the ceilings, the personal layer, the legacy key
        // patterns. The first denying layer is the answer.
        let denial: Option<(&str, &str)> = if server.is_none() {
            // A catalog row whose server left the config (the catalog does
            // not prune removed servers): the gateway refuses the call as
            // an unknown tool, so the view must not render it allowed.
            Some(("reach", "unknown_server"))
        } else if !allowed_servers.is_empty() && !allowed_servers.contains(&server_id) {
            Some(("reach", "allowlist"))
        } else if server.is_some_and(|s| !regions.allows(open_regions, &s.region)) {
            Some(("reach", "region"))
        } else if server.is_some_and(|s| {
            !s.allowed_tools.is_empty() && !s.allowed_tools.iter().any(|t| t == &name)
        }) {
            Some(("server", "tool"))
        } else if status != einfachllm_core::mcp_catalog::ToolStatus::Approved {
            Some((
                "catalog",
                match status {
                    einfachllm_core::mcp_catalog::ToolStatus::Pending => "catalog_pending",
                    _ => "catalog_blocked",
                },
            ))
        } else if org.is_some_and(|body: &ToolAccessBody| !body.permits(&server_id, &ident)) {
            Some(("org", "policy_ceiling"))
        } else if team_ceiling
            .is_some_and(|body: &ToolAccessBody| !body.permits(&server_id, &ident))
        {
            Some(("team", "policy_ceiling"))
        } else if personal.is_some_and(|body: &ToolAccessBody| !body.permits(&server_id, &ident)) {
            Some(("personal", "policy_personal"))
        } else if !allowed_tools.is_empty()
            && !allowed_tools
                .iter()
                .any(|pattern| einfachllm_core::fnmatch::fnmatch(pattern, &ident))
        {
            Some(("key_allowlist", "key_tool"))
        } else {
            None
        };
        let (allowed, layer, reason) = match denial {
            None => (true, Value::Null, Value::Null),
            Some((layer, reason)) => (false, json!(layer), json!(reason)),
        };
        tools.push(json!({
            "server": server_id,
            "name": name,
            "tool": ident,
            "status": status.as_str(),
            "allowed": allowed,
            "layer": layer,
            "reason": reason,
        }));
    }

    json_response(
        json!({
            "id": key_id,
            "layers": {
                "org": layer_json(
                    if org_name.is_some() { "attached" } else { "none" },
                    org_name,
                ),
                "team": layer_json(
                    if team_name.is_some() { "attached" } else { "none" },
                    team_name,
                ),
                "personal": layer_json(personal_source.as_str(), personal_name),
            },
            "tools": tools,
        }),
        &ctx.request_id,
    )
}
