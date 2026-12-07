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
    // Queued inside the transaction: `pg_notify` delivers on commit, so a peer
    // pod evicts its L1 exactly when the rows go away, never before.
    let purge_payload = response_cache::ResponseCacheL1::team_purge_payload(&team_id);
    if events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&purge_payload))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Armed before the commit await, so a client that disconnects mid-commit
    // cannot leave this pod serving answers the commit just deleted. On
    // SQLite there is no listener to deliver the event back, so nothing else
    // would evict them.
    let _purge = PurgeOnDrop::team(Arc::clone(&state.response_cache_l1), &team_id);
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "response_cache.purge", &team_id, Some(&team_id));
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
    // Queued inside the transaction, like the team purge above.
    let purge_payload = response_cache::ResponseCacheL1::key_purge_payload(&team_id, &lineage);
    if events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&purge_payload))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    let _purge = PurgeOnDrop::key(Arc::clone(&state.response_cache_l1), &team_id, &lineage);
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "response_cache.purge", &key_id, Some(&team_id));
    ctx.json(json!({"id": key_id, "removed": removed}))
}

/// Evict from L1 when a purge handler is dropped, whatever ended it.
///
/// These handlers are request futures: a client that disconnects cancels one
/// at its next pending await, and the commit is already durable by then. On
/// SQLite the event published inside the transaction is a no-op and there is
/// no listener, so a handler cancelled between the commit and its own
/// eviction would keep serving the purged answers until their expiry.
struct PurgeOnDrop {
    l1: Arc<response_cache::ResponseCacheL1>,
    team_id: String,
    lineage: Option<String>,
}

impl PurgeOnDrop {
    fn team(l1: Arc<response_cache::ResponseCacheL1>, team_id: &str) -> Self {
        Self {
            l1,
            team_id: team_id.to_owned(),
            lineage: None,
        }
    }

    fn key(l1: Arc<response_cache::ResponseCacheL1>, team_id: &str, lineage: &str) -> Self {
        Self {
            l1,
            team_id: team_id.to_owned(),
            lineage: Some(lineage.to_owned()),
        }
    }
}

impl Drop for PurgeOnDrop {
    fn drop(&mut self) {
        match &self.lineage {
            Some(lineage) => self.l1.purge_key(&self.team_id, lineage),
            None => self.l1.purge_team(&self.team_id),
        }
    }
}
