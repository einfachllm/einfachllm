//! Response-cache attachments and purges (`einfachllm_core::response_cache`).
//!
//! - `PUT /admin/api/teams/{team_id}/cache-policy` with
//!   `{"policy": "<name>" | null}`: switch caching on (or off) for every key
//!   of a team. `policies:write` with reach on the team, like the team's
//!   tool-access ceiling.
//! - `PUT /admin/api/keys/{key_id}/cache-policy`: the key's own attachment,
//!   which wins over its team's; `"off"` opts the key out of its team's
//!   policy. Team-wide `keys:write` with reach on the key; an own-scoped
//!   caller is refused, as for the key's other policy attachments.
//! - `DELETE /admin/api/teams/{team_id}/response-cache`: drop every stored
//!   answer of the team (`policies:write`, team reach).
//! - `DELETE /admin/api/keys/{key_id}/response-cache`: drop the answers the
//!   key keeps on its own (`share: key`); answers it shares with its team are
//!   the team's (`keys:write`, team reach).
//!
//! Reach comes before anything that names the target: an out-of-reach id
//! answers the same generic 404 as an unknown one, checked before the policy
//! name is validated.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::dbx::{self, Val};
use einfachllm_core::events;
use einfachllm_core::policy::cache::{validate_attachment, CACHE_OFF, KIND_CACHE};
use einfachllm_core::rbac::Permission;
use einfachllm_core::response_cache;

use crate::admin_api::unknown;
use crate::admin_write::{invalid_body, open, WriteCtx};
use crate::proxy::AppState;

/// The attach body: a policy name, or null to detach. The field is required
/// — an empty body is a 422, not a silent detach (which would switch a key's
/// `off` back to its team's policy). A `serde_json::Value` field, unlike an
/// `Option`, is an error when missing.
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

/// Whether the named cache policy still has its row, read inside the attach
/// transaction. On PostgreSQL the row is held `FOR SHARE` until commit, so a
/// concurrent policy delete (which locks it `FOR UPDATE` before its
/// reference check) either waits for this attachment and then sees it, or
/// commits first and this read finds no row. SQLite serializes writers.
/// Detach and `off` name no row.
async fn policy_row_held(tx: &mut dbx::Tx, name: Option<&str>) -> Result<bool, sqlx::Error> {
    let Some(name) = name.filter(|n| *n != CACHE_OFF) else {
        return Ok(true);
    };
    let lock = if tx.is_postgres() { " FOR SHARE" } else { "" };
    tx.exists(
        &format!("SELECT id FROM policies WHERE name = ? AND kind = ?{lock}"),
        &[Val::str(name), Val::str(KIND_CACHE)],
    )
    .await
}

async fn abort(tx: dbx::Tx, resp: Response) -> Response {
    tx.rollback().await;
    resp
}

/// Whether the caller reaches the team for `permission`: an all-scope
/// holder or one scoped to this team.
fn reaches_team(ctx: &WriteCtx, permission: Permission, team_id: &str) -> bool {
    let reach = ctx.principal.reach(permission);
    reach.everything || reach.teams.contains(team_id)
}

/// `PUT /admin/api/teams/{team_id}/cache-policy`.
pub async fn attach_team_cache_policy(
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
    if !exists || !reaches_team(&ctx, Permission::PoliciesWrite, &team_id) {
        return abort(tx, unknown("team", &team_id, &ctx.request_id)).await;
    }
    let config = state.current_config();
    if let Err(detail) = validate_attachment(&config.cache_policy_order, policy.as_deref(), false) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    match policy_row_held(&mut tx, policy.as_deref()).await {
        Ok(true) => {}
        Ok(false) => {
            let detail = validate_attachment(&[], policy.as_deref(), false)
                .err()
                .unwrap_or_default();
            return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
        }
        Err(_) => return abort(tx, ctx.db_error()).await,
    }
    if tx
        .execute(
            "UPDATE teams SET cache_policy = ? WHERE id = ?",
            &[Val::opt_str(policy.clone()), Val::str(&team_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(&team_id))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    // Every key of the team resolves the attachment on its next request.
    state.cache.clear().await;
    ctx.audit(&state, "team.cache_policy", &team_id, Some(&team_id));
    ctx.json(json!({"id": team_id, "cache_policy": policy}))
}

/// The key row a key route acts on, after reach: `(team_id, hashed_key,
/// lineage_id)`. An out-of-reach key answers like an unknown one; an
/// own-scoped caller is refused once the key is known to be theirs.
async fn key_in_reach(
    tx: &mut dbx::Tx,
    ctx: &WriteCtx,
    key_id: &str,
) -> Result<(String, String, String), Response> {
    let row = tx
        .fetch_optional(
            "SELECT team_id, user_id, hashed_key, lineage_id FROM api_keys WHERE id = ?",
            &[Val::str(key_id)],
        )
        .await
        .map_err(|_| ctx.db_error())?;
    let Some(row) = row else {
        return Err(unknown("key", key_id, &ctx.request_id));
    };
    let team_id = row.string_("team_id");
    let user_id = row.string_("user_id");
    let reach = ctx.principal.reach(Permission::KeysWrite);
    if !reach.covers(&team_id, &user_id) {
        return Err(unknown("key", key_id, &ctx.request_id));
    }
    if !(reach.everything || reach.teams.contains(&team_id)) {
        return Err(ctx.detail(
            StatusCode::FORBIDDEN,
            "cache_policy requires team- or org-level keys:write — \
             self-service keys take their team's setting",
        ));
    }
    let lineage = row
        .opt_string("lineage_id")
        .unwrap_or_else(|| key_id.to_owned());
    Ok((team_id, row.string_("hashed_key"), lineage))
}

/// `PUT /admin/api/keys/{key_id}/cache-policy`.
pub async fn attach_key_cache_policy(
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
    let (team_id, hashed, _) = match key_in_reach(&mut tx, &ctx, &key_id).await {
        Ok(found) => found,
        Err(resp) => return abort(tx, resp).await,
    };
    let config = state.current_config();
    if let Err(detail) = validate_attachment(&config.cache_policy_order, policy.as_deref(), true) {
        return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    match policy_row_held(&mut tx, policy.as_deref()).await {
        Ok(true) => {}
        Ok(false) => {
            let detail = validate_attachment(&[], policy.as_deref(), true)
                .err()
                .unwrap_or_default();
            return abort(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
        }
        Err(_) => return abort(tx, ctx.db_error()).await,
    }
    if tx
        .execute(
            "UPDATE api_keys SET cache_policy = ? WHERE id = ?",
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
    ctx.audit(&state, "key.cache_policy", &key_id, Some(&team_id));
    ctx.json(json!({"id": key_id, "cache_policy": policy}))
}

/// `DELETE /admin/api/teams/{team_id}/response-cache`.
pub async fn purge_team_cache(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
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
    if !exists || !reaches_team(&ctx, Permission::PoliciesWrite, &team_id) {
        return abort(tx, unknown("team", &team_id, &ctx.request_id)).await;
    }
    let removed = match response_cache::purge_team(&mut tx, &team_id).await {
        Ok(removed) => removed,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let purge = response_cache::L1Purge::Team(team_id.clone());
    if let Err(resp) = commit_purge(&state, &ctx, tx, purge, &team_id, &team_id).await {
        return resp;
    }
    ctx.json(json!({"id": team_id, "removed": removed}))
}

/// `DELETE /admin/api/keys/{key_id}/response-cache`.
pub async fn purge_key_cache(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let (team_id, _, lineage) = match key_in_reach(&mut tx, &ctx, &key_id).await {
        Ok(found) => found,
        Err(resp) => return abort(tx, resp).await,
    };
    let removed = match response_cache::purge_key(&mut tx, &team_id, &lineage).await {
        Ok(removed) => removed,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let purge = response_cache::L1Purge::Key {
        team_id: team_id.clone(),
        lineage_id: lineage,
    };
    if let Err(resp) = commit_purge(&state, &ctx, tx, purge, &key_id, &team_id).await {
        return resp;
    }
    ctx.json(json!({"id": key_id, "removed": removed}))
}

/// Queue a purge's `response_cache.purge` event inside the transaction that
/// deleted the rows — `pg_notify` delivers on commit, so the peer pods evict
/// their L1 exactly when the rows go away — then commit, purge this pod's L1,
/// and record the audit event in a task a client disconnect cannot cancel.
async fn commit_purge(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    mut tx: dbx::Tx,
    purge: response_cache::L1Purge,
    target: &str,
    team_id: &str,
) -> Result<(), Response> {
    let payload = purge.payload();
    if events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&payload))
        .await
        .is_err()
    {
        return Err(abort(tx, ctx.db_error()).await);
    }
    let state = Arc::clone(state);
    let actor = ctx.principal.actor();
    let request_id = ctx.request_id.clone();
    let target = target.to_owned();
    let team_id = team_id.to_owned();
    let task = einfachllm_core::admin_access::spawn(async move {
        tx.commit().await?;
        purge.apply(&state.response_cache_l1);
        state.audit.record(einfachllm_core::audit::AuditEvent {
            status: "success",
            actor,
            action: "response_cache.purge".to_owned(),
            target,
            request_id,
            team_id: Some(team_id),
            client_ip: None,
            detail: None,
        });
        Ok::<(), sqlx::Error>(())
    });
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(ctx.db_error()),
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Err(_) => Err(ctx.db_error()),
    }
}
