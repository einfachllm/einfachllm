//! Admin API for the fingerprinted skills registry (`GET /admin/api/skills`,
//! `PUT /admin/api/skills/{id}`, `PATCH /admin/api/skills/{id}/decision`,
//! `DELETE /admin/api/skills/{id}`).
//!
//! Every endpoint requires `config:write` (checked before parsing the body),
//! and every write emits an audit row.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::rbac::Permission;
use einfachllm_core::skills::{self, DecideOutcome, SkillRow, SkillStatus, UpsertSkill};

use crate::admin_api::{api_datetime, db_unavailable, json_response, require, unknown};
use crate::admin_write::{invalid_body, open};
use crate::proxy::AppState;

fn row_json(row: &SkillRow) -> Value {
    let changed = row
        .approved_hash
        .as_deref()
        .is_some_and(|approved| approved != row.content_hash);
    json!({
        "id": row.id,
        "kind": row.kind,
        "version": row.version,
        "status": row.status.as_str(),
        "content_hash": row.content_hash,
        "approved_hash": row.approved_hash,
        "changed": changed,
        "allowed_servers": row.allowed_servers,
        "allowed_tools": row.allowed_tools,
        "allowed_llm_tools": row.allowed_llm_tools,
        "decided_by": row.decided_by,
        "decided_at": row.decided_at.as_deref().map(api_datetime),
        "note": row.note,
        "created_at": api_datetime(&row.created_at),
        "updated_at": api_datetime(&row.updated_at),
    })
}

/// `GET /admin/api/skills` — list all registered skills.
pub async fn list_skills(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/skills",
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let rows = match skills::list(&state.db).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    json_response(
        json!({ "skills": rows.iter().map(row_json).collect::<Vec<_>>() }),
        &ctx.request_id,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertSkillRequest {
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default = "default_version")]
    version: String,
    content_hash: String,
    #[serde(default)]
    allowed_servers: Option<Vec<String>>,
    #[serde(default)]
    allowed_tools: Option<Vec<String>>,
    #[serde(default)]
    allowed_llm_tools: Option<Vec<String>>,
    #[serde(default)]
    note: Option<String>,
}

fn default_kind() -> String {
    "agent_skill".to_owned()
}

fn default_version() -> String {
    "1".to_owned()
}

/// `PUT /admin/api/skills/{id}` — register or update a skill manifest hash and
/// optional capability attenuation bounds.
pub async fn put_skill(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<UpsertSkillRequest>() else {
        return invalid_body(&ctx);
    };
    let id = id.trim();
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "skill id must be 1..=128 non-whitespace characters",
        );
    }
    if !id.chars().all(|c| c.is_ascii_graphic()) {
        // New IDs must be representable in the HTTP skill header, but an
        // existing non-ASCII row (used through the JSON PDP) stays editable.
        match skills::get(&state.db, id).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return ctx.detail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "skill id must be 1..=128 visible ASCII characters",
                );
            }
            Err(_) => return ctx.db_error(),
        }
    }
    if !matches!(body.kind.as_str(), "agent_skill" | "a2a_skill") {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "kind must be \"agent_skill\" or \"a2a_skill\"",
        );
    }
    let hash = body.content_hash.trim();
    if hash.is_empty() || hash.len() > 256 {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "content_hash must be a non-empty hash string",
        );
    }
    let row = match skills::upsert(
        &state.db,
        UpsertSkill {
            id,
            kind: &body.kind,
            version: body.version.trim(),
            content_hash: hash,
            allowed_servers: body.allowed_servers.as_deref(),
            allowed_tools: body.allowed_tools.as_deref(),
            allowed_llm_tools: body.allowed_llm_tools.as_deref(),
            note: body.note.as_deref(),
        },
        Utc::now(),
    )
    .await
    {
        Ok(row) => row,
        Err(_) => return ctx.db_error(),
    };
    ctx.audit(&state, "skill.upsert", id, None);
    json_response(row_json(&row), &ctx.request_id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideSkillRequest {
    status: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    expected_hash: Option<String>,
}

/// `PATCH /admin/api/skills/{id}/decision` — approve, block, or reset a skill.
pub async fn decide_skill(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<DecideSkillRequest>() else {
        return invalid_body(&ctx);
    };
    let Some(status) = SkillStatus::parse(&body.status) else {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "status must be \"approved\", \"blocked\", or \"pending\"",
        );
    };
    let actor = ctx.principal.actor();
    let expected_hash = body
        .expected_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let row = match skills::decide(
        &state.db,
        &id,
        status,
        &actor,
        body.note.as_deref(),
        expected_hash,
        Utc::now(),
    )
    .await
    {
        Ok(DecideOutcome::Updated(row)) => *row,
        Ok(DecideOutcome::NotFound) => return unknown("skill", &id, &ctx.request_id),
        Ok(DecideOutcome::HashConflict) => {
            return ctx.detail(
                StatusCode::CONFLICT,
                "skill content_hash changed since last read; refresh and review before approving",
            );
        }
        Err(_) => return ctx.db_error(),
    };
    ctx.audit(&state, status.audit_action(), &id, None);
    json_response(row_json(&row), &ctx.request_id)
}

/// `DELETE /admin/api/skills/{id}` — remove a skill from the registry.
pub async fn delete_skill(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    match skills::delete(&state.db, &id).await {
        Ok(true) => {
            ctx.audit(&state, "skill.delete", &id, None);
            json_response(json!({ "deleted": true, "id": id }), &ctx.request_id)
        }
        Ok(false) => unknown("skill", &id, &ctx.request_id),
        Err(_) => ctx.db_error(),
    }
}
