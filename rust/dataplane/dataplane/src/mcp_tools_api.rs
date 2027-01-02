//! The MCP tool catalog admin surface: the per-server Tools tab.
//!
//! `GET …/tools` renders the catalog rows plus, when the upstream answers,
//! the live description and schema — the table itself stores only the
//! fingerprint, never upstream-authored text. `PATCH …/tools/{name}` and
//! `POST …/tools/bulk` record an admin decision; `POST …/tools/refresh`
//! triggers discovery with the deployment identity (or the caller's
//! delegated token). Every write is `config:write` — the server record's
//! own permission — checked before the body is parsed, and every decision
//! is audited (`mcp.tool.approve` / `.block` / `.pending`). The same PATCH
//! marks a tool high risk (`high_risk`, audited `mcp.tool.risk_high` /
//! `.risk_cleared`): a hint the gateway passes on to the agent, never an
//! enforcement.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::config::snapshot::McpServer;
use einfachllm_core::dbx;
use einfachllm_core::mcp_catalog::{self, CatalogRow, ToolStatus};
use einfachllm_core::rbac::{Permission, PrincipalKind};

use crate::admin_api::{api_datetime, db_unavailable, json_response, require};
use crate::admin_write::{invalid_body, open};
use crate::proxy::AppState;

/// One catalog row as the Tools tab renders it. `description`/`inputSchema`
/// come from the live fetch when the upstream answered; `changed` is the
/// diff hint — the fingerprint moved since the last approval.
fn row_json(row: &CatalogRow, live: Option<&Value>) -> Value {
    let changed = row
        .approved_fingerprint
        .as_deref()
        .is_some_and(|approved| approved != row.fingerprint)
        || row
            .approved_surface_fingerprint
            .as_ref()
            .is_some_and(|approved| Some(approved) != row.surface_fingerprint.as_ref());
    json!({
        "name": row.name,
        "status": row.status.as_str(),
        "fingerprint": row.fingerprint,
        "approved_fingerprint": row.approved_fingerprint,
        // Both dialects render the same UTC `Z` form, like every admin read.
        "first_seen_at": api_datetime(&row.first_seen_at),
        "last_seen_at": api_datetime(&row.last_seen_at),
        "decided_by": row.decided_by,
        "decided_at": row.decided_at.as_deref().map(api_datetime),
        "note": row.note,
        "high_risk": row.high_risk,
        "changed": changed,
        "description": live.and_then(|t| t.get("description")).cloned().unwrap_or(Value::Null),
        "inputSchema": live.and_then(|t| t.get("inputSchema")).cloned().unwrap_or(Value::Null),
    })
}

/// The live tools by bare name, from a namespaced `tools/list` fetch.
fn live_by_name(server_id: &str, tools: &[Value]) -> std::collections::HashMap<String, Value> {
    let prefix = format!("{server_id}__");
    tools
        .iter()
        .filter_map(|tool| {
            let name = tool.get("name")?.as_str()?.strip_prefix(&prefix)?;
            Some((name.to_owned(), tool.clone()))
        })
        .collect()
}

/// The caller's user id when they are a signed-in user: a delegated server
/// then fetches with their own connected token (falling back to the
/// deployment credential), every other principal with the deployment one.
fn caller_user(principal: &einfachllm_core::rbac::Principal) -> Option<String> {
    match (&principal.kind, &principal.user_id) {
        (PrincipalKind::User, Some(user_id)) => Some(user_id.clone()),
        _ => None,
    }
}

async fn tools_view(
    state: &Arc<AppState>,
    server: &McpServer,
    live: Option<Vec<Value>>,
    request_id: &str,
) -> Response {
    let rows = match mcp_catalog::rows(&state.db, &server.id).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(request_id),
    };
    let revision = match mcp_catalog::revision(&state.db).await {
        Ok(revision) => revision,
        Err(_) => return db_unavailable(request_id),
    };
    let live_map = live
        .as_ref()
        .map(|tools| live_by_name(&server.id, tools))
        .unwrap_or_default();
    let tools: Vec<Value> = rows
        .iter()
        .map(|row| row_json(row, live_map.get(&row.name)))
        .collect();
    json_response(
        json!({
            "revision": revision,
            "upstream": if live.is_some() { "ok" } else { "unavailable" },
            "tools": tools,
        }),
        request_id,
    )
}

/// `GET /admin/api/mcp-servers/{id}/tools` — the catalog rows plus the live
/// description and schema for display, when the upstream answers.
pub async fn list_tools(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/mcp-servers/{id}/tools",
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(server) = config.mcp_registry.iter().find(|s| s.id == id) else {
        return einfachllm_core::errors::detail_response(
            StatusCode::NOT_FOUND,
            &format!("MCP server '{id}' not found"),
            &ctx.request_id,
        );
    };
    let user = caller_user(&ctx.principal);
    let live = crate::mcp::paginate(
        &state,
        server,
        "tools/list",
        "tools",
        "name",
        user.as_deref(),
    )
    .await
    .ok()
    .map(|(tools, _)| tools);
    tools_view(&state, server, live, &ctx.request_id).await
}

#[derive(Deserialize)]
struct PatchBody {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    note: Option<String>,
    /// Mark (`true`) or unmark (`false`) the tool high risk.
    #[serde(default)]
    high_risk: Option<bool>,
}

#[derive(Deserialize)]
struct BulkBody {
    names: Vec<String>,
    status: String,
}

/// The audit action of one decision.
fn decision_action(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::Approved => "mcp.tool.approve",
        ToolStatus::Blocked => "mcp.tool.block",
        ToolStatus::Pending => "mcp.tool.pending",
    }
}

/// Apply one decision over the named tools: the transaction, the audit rows
/// and the cluster-wide reload. `single` answers 404 for an unknown name;
/// a bulk write skips the names the catalog does not know.
#[allow(clippy::too_many_arguments)]
async fn decide(
    state: &Arc<AppState>,
    server: &McpServer,
    names: &[String],
    status: ToolStatus,
    note: Option<&str>,
    actor: &str,
    request_id: &str,
    single: bool,
) -> Result<Vec<mcp_catalog::StatusChange>, Response> {
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|_| db_unavailable(request_id))?;
    let changes =
        mcp_catalog::set_status_in(&mut tx, &server.id, names, status, note, actor, Utc::now())
            .await
            .map_err(|_| db_unavailable(request_id))?;
    if single && changes.is_empty() {
        tx.rollback().await;
        return Err(einfachllm_core::errors::detail_response(
            StatusCode::NOT_FOUND,
            &format!(
                "tool '{}' not found in the catalog of server '{}'",
                names[0], server.id
            ),
            request_id,
        ));
    }
    tx.commit().await.map_err(|_| db_unavailable(request_id))?;
    for change in &changes {
        state.audit.record(einfachllm_core::audit::AuditEvent {
            status: "success",
            actor: actor.to_owned(),
            action: decision_action(status).to_owned(),
            target: format!("{}__{}", server.id, change.name),
            request_id: request_id.to_owned(),
            team_id: None,
            client_ip: None,
            detail: None,
        });
    }
    // The decision is committed; refresh the serving catalog on this pod
    // and tell the peers, exactly as a policy activation does.
    crate::reload::reload_from_database(state, true, true).await;
    Ok(changes)
}

/// Mark or unmark one tool high risk: 404 for a tool the catalog does not
/// know; a change is audited and reloaded cluster-wide like a decision.
async fn mark_risk(
    state: &Arc<AppState>,
    server: &McpServer,
    name: &str,
    high_risk: bool,
    ctx: &crate::admin_write::WriteCtx,
) -> Result<(), Response> {
    let mut tx = dbx::begin(&state.db).await.map_err(|_| ctx.db_error())?;
    let changed = match mcp_catalog::set_high_risk_in(&mut tx, &server.id, name, high_risk).await {
        Ok(Some(changed)) => changed,
        Ok(None) => {
            tx.rollback().await;
            return Err(ctx.detail(
                StatusCode::NOT_FOUND,
                &format!(
                    "tool '{name}' not found in the catalog of server '{}'",
                    server.id
                ),
            ));
        }
        Err(_) => {
            tx.rollback().await;
            return Err(ctx.db_error());
        }
    };
    tx.commit().await.map_err(|_| ctx.db_error())?;
    if changed {
        state.audit.record(einfachllm_core::audit::AuditEvent {
            status: "success",
            actor: ctx.principal.actor(),
            action: if high_risk {
                "mcp.tool.risk_high"
            } else {
                "mcp.tool.risk_cleared"
            }
            .to_owned(),
            target: format!("{}__{name}", server.id),
            request_id: ctx.request_id.clone(),
            team_id: None,
            client_ip: None,
            detail: None,
        });
        crate::reload::reload_from_database(state, true, true).await;
    }
    Ok(())
}

/// `PATCH /admin/api/mcp-servers/{id}/tools/{name}` — `{status, note,
/// high_risk}`, at least one of `status` and `high_risk`.
pub async fn patch_tool(
    State(state): State<Arc<AppState>>,
    Path((id, name)): Path<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(server) = config.mcp_registry.iter().find(|s| s.id == id) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("MCP server '{id}' not found"),
        );
    };
    let Ok(body) = ctx.parse::<PatchBody>() else {
        return invalid_body(&ctx);
    };
    if body.status.is_none() && body.high_risk.is_none() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "name a status, high_risk or both",
        );
    }
    let status = match body.status.as_deref().map(ToolStatus::parse) {
        None => None,
        Some(Some(status)) => Some(status),
        Some(None) => {
            return ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "status must be one of: pending, approved, blocked",
            )
        }
    };
    let server = server.clone();
    if let Some(high_risk) = body.high_risk {
        if let Err(resp) = mark_risk(&state, &server, &name, high_risk, &ctx).await {
            return resp;
        }
    }
    if let Some(status) = status {
        match decide(
            &state,
            &server,
            std::slice::from_ref(&name),
            status,
            body.note.as_deref(),
            &ctx.principal.actor(),
            &ctx.request_id,
            true,
        )
        .await
        {
            Ok(_) => {}
            Err(resp) => return resp,
        }
    }
    let rows = match mcp_catalog::rows(&state.db, &id).await {
        Ok(rows) => rows,
        Err(_) => return ctx.db_error(),
    };
    let row = rows
        .iter()
        .find(|row| row.name == name)
        .map(|row| row_json(row, None))
        .unwrap_or(Value::Null);
    ctx.json(json!({"tool": row}))
}

/// `POST /admin/api/mcp-servers/{id}/tools/bulk` — `{names, status}`.
pub async fn bulk_tools(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(server) = config.mcp_registry.iter().find(|s| s.id == id) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("MCP server '{id}' not found"),
        );
    };
    let Ok(body) = ctx.parse::<BulkBody>() else {
        return invalid_body(&ctx);
    };
    let Some(status) = ToolStatus::parse(&body.status) else {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "status must be one of: pending, approved, blocked",
        );
    };
    if body.names.is_empty() {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, "names must not be empty");
    }
    let server = server.clone();
    let changes = match decide(
        &state,
        &server,
        &body.names,
        status,
        None,
        &ctx.principal.actor(),
        &ctx.request_id,
        false,
    )
    .await
    {
        Ok(changes) => changes,
        Err(resp) => return resp,
    };
    ctx.json(json!({
        "updated": changes.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
        "status": status.as_str(),
    }))
}

/// `POST /admin/api/mcp-servers/{id}/tools/refresh` — trigger discovery:
/// fetch `tools/list` with the deployment identity (or the caller's
/// delegated token) and upsert the catalog synchronously, so the answer
/// already carries what the fetch found.
pub async fn refresh_tools(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(server) = config.mcp_registry.iter().find(|s| s.id == id) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("MCP server '{id}' not found"),
        );
    };
    let server = server.clone();
    let user = caller_user(&ctx.principal);
    let (tools, _complete) = match crate::mcp::paginate(
        &state,
        &server,
        "tools/list",
        "tools",
        "name",
        user.as_deref(),
    )
    .await
    {
        Ok(fetched) => fetched,
        Err(_) => {
            return ctx.detail(
                StatusCode::BAD_GATEWAY,
                &format!("upstream MCP server '{id}' did not answer tools/list"),
            );
        }
    };
    let prefix = format!("{}__", server.id);
    let observed: Vec<mcp_catalog::Observed> = tools
        .iter()
        .filter_map(|tool| {
            let bare = tool.get("name")?.as_str()?.strip_prefix(&prefix)?;
            Some(mcp_catalog::Observed::of(bare, tool))
        })
        .collect();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let changes = match mcp_catalog::observe_in(
        &mut tx,
        &server.id,
        &server.new_tools,
        &server.on_tool_change,
        &observed,
        Utc::now(),
    )
    .await
    {
        Ok(changes) => changes,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if let Err(err) = tx.commit().await {
        let _ = err;
        return ctx.db_error();
    }
    for change in &changes {
        if change.auto && change.from == Some(ToolStatus::Approved) {
            state.audit.record(einfachllm_core::audit::AuditEvent {
                status: "success",
                actor: mcp_catalog::DISCOVERY_ACTOR.to_owned(),
                action: "mcp.tool.pending".to_owned(),
                target: format!("{}__{}", server.id, change.name),
                request_id: ctx.request_id.clone(),
                team_id: None,
                client_ip: None,
                detail: None,
            });
        }
    }
    crate::reload::reload_from_database(&state, true, true).await;
    tools_view(&state, &server, Some(tools), &ctx.request_id).await
}
