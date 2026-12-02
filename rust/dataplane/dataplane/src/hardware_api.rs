//! The on-prem hardware inventory (`/admin/api/hardware`).
//!
//! An overview of the servers a customer runs **local** models on: which
//! GPUs each server has, which local provider (one inference-engine
//! instance) occupies which of them, the models and aliases routed to it,
//! and how busy it is. Cloud providers are out of scope by construction:
//! a deployment can only name a provider whose `type` is `local`.
//!
//! - `GET /admin/api/hardware` (`providers:read`) — the inventory joined
//!   with the live config: per deployment its models and aliases, the
//!   provider's in-flight requests on this pod against `max_concurrency`,
//!   and — for a principal that also holds org-wide `analytics:read` — the
//!   last seven days of served usage from the rollup.
//! - `GET /admin/api/hardware/reconcile` (`providers:read`) — each local
//!   provider's `/v1/models` (the same probe `/providers/health` runs, with
//!   the provider's own credential), compared with the upstream models the
//!   config routes to it: what is configured but not loaded, and what is
//!   loaded but not configured. On demand only; nothing polls.
//! - `POST /admin/api/hardware/servers`, `PUT`/`DELETE
//!   /admin/api/hardware/servers/{id}`, `PUT`/`DELETE
//!   /admin/api/hardware/deployments/{provider_id}` (`config:write`, the
//!   grant that authors providers) — the inventory writes, each audited.
//!
//! The inventory is documentation an admin maintains: nothing on the request
//! path reads it, and it never changes routing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::config::{DpConfig, ProviderCfg};
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::rbac::Permission;
use einfachllm_core::stats::{lit, rollup};
use einfachllm_core::textfmt::quote;

use crate::admin_api::{db_unavailable, json_response, require};
use crate::admin_write::{invalid_body, open, WriteCtx};
use crate::policies_api::probe_provider;
use crate::proxy::AppState;

/// The usage window the overview reports.
const USAGE_DAYS: i64 = 7;
/// Bounds on the free-text fields: an inventory label, not a document.
const MAX_LABEL_CHARS: usize = 200;
const MAX_NOTES_CHARS: usize = 2000;
const MAX_ID_CHARS: usize = 64;
/// More GPUs than one server holds, or more memory than one GPU has, is a
/// typo, not hardware.
const MAX_GPU_COUNT: i64 = 64;
const MAX_GPU_MEMORY_GB: i64 = 4096;

// --------------------------------------------------------------------------- //
// request models
// --------------------------------------------------------------------------- //

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerCreate {
    id: String,
    #[serde(flatten)]
    fields: ServerFields,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFields {
    #[serde(default)]
    location: Option<String>,
    gpu_model: String,
    gpu_count: i64,
    gpu_memory_gb: i64,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentPut {
    server_id: String,
    gpus: Vec<i64>,
    #[serde(default)]
    memory_gb: Option<i64>,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

/// An optional text field: trimmed, empty means absent.
fn clean(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn too_long(value: &Option<String>, max: usize) -> bool {
    value.as_ref().is_some_and(|v| v.chars().count() > max)
}

/// A server id: what an admin types to name a machine, and a path segment.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Validated server fields, or the 422's detail.
struct Server {
    location: Option<String>,
    gpu_model: String,
    gpu_count: i64,
    gpu_memory_gb: i64,
    notes: Option<String>,
}

fn validate_server(fields: ServerFields) -> Result<Server, String> {
    let location = clean(fields.location);
    let notes = clean(fields.notes);
    let gpu_model = fields.gpu_model.trim().to_owned();
    if gpu_model.is_empty() || gpu_model.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "gpu_model must be 1 to {MAX_LABEL_CHARS} characters"
        ));
    }
    if too_long(&location, MAX_LABEL_CHARS) {
        return Err(format!(
            "location must be at most {MAX_LABEL_CHARS} characters"
        ));
    }
    if too_long(&notes, MAX_NOTES_CHARS) {
        return Err(format!(
            "notes must be at most {MAX_NOTES_CHARS} characters"
        ));
    }
    if !(1..=MAX_GPU_COUNT).contains(&fields.gpu_count) {
        return Err(format!("gpu_count must be between 1 and {MAX_GPU_COUNT}"));
    }
    if !(1..=MAX_GPU_MEMORY_GB).contains(&fields.gpu_memory_gb) {
        return Err(format!(
            "gpu_memory_gb must be between 1 and {MAX_GPU_MEMORY_GB}"
        ));
    }
    Ok(Server {
        location,
        gpu_model,
        gpu_count: fields.gpu_count,
        gpu_memory_gb: fields.gpu_memory_gb,
        notes,
    })
}

/// The local providers of the live config, by id. Only these can be placed
/// on a server.
fn local_providers(config: &DpConfig) -> BTreeMap<&str, &ProviderCfg> {
    config
        .providers
        .iter()
        .filter(|p| p.provider_type == "local")
        .map(|p| (p.id.as_str(), p))
        .collect()
}

// --------------------------------------------------------------------------- //
// stored rows
// --------------------------------------------------------------------------- //

struct ServerRow {
    id: String,
    location: Option<String>,
    gpu_model: String,
    gpu_count: i64,
    gpu_memory_gb: i64,
    notes: Option<String>,
}

struct DeploymentRow {
    provider_id: String,
    server_id: String,
    gpus: Vec<i64>,
    memory_gb: Option<i64>,
    engine: Option<String>,
    notes: Option<String>,
}

fn gpus_text(gpus: &[i64]) -> String {
    serde_json::to_string(gpus).expect("a list of integers serializes")
}

fn parse_gpus(raw: &str) -> Vec<i64> {
    serde_json::from_str(raw).unwrap_or_default()
}

async fn load(
    db: &einfachllm_core::auth::Db,
) -> Result<(Vec<ServerRow>, Vec<DeploymentRow>), sqlx::Error> {
    let servers = dbx::all_rows(
        db,
        "SELECT id, location, gpu_model, gpu_count, gpu_memory_gb, notes \
         FROM hardware_servers ORDER BY id",
    )
    .await?
    .into_iter()
    .map(|row| ServerRow {
        id: row.string_("id"),
        location: row.opt_string("location"),
        gpu_model: row.string_("gpu_model"),
        gpu_count: row.opt_i64("gpu_count").unwrap_or(0),
        gpu_memory_gb: row.opt_i64("gpu_memory_gb").unwrap_or(0),
        notes: row.opt_string("notes"),
    })
    .collect();
    let deployments = dbx::all_rows(
        db,
        "SELECT provider_id, server_id, gpus, memory_gb, engine, notes \
         FROM hardware_deployments ORDER BY server_id, provider_id",
    )
    .await?
    .into_iter()
    .map(|row| DeploymentRow {
        provider_id: row.string_("provider_id"),
        server_id: row.string_("server_id"),
        gpus: parse_gpus(&row.string_("gpus")),
        memory_gb: row.opt_i64("memory_gb"),
        engine: row.opt_string("engine"),
        notes: row.opt_string("notes"),
    })
    .collect();
    Ok((servers, deployments))
}

fn server_json(server: &ServerRow) -> Value {
    json!({
        "id": server.id,
        "location": server.location,
        "gpu_model": server.gpu_model,
        "gpu_count": server.gpu_count,
        "gpu_memory_gb": server.gpu_memory_gb,
        "notes": server.notes,
    })
}

// --------------------------------------------------------------------------- //
// the overview
// --------------------------------------------------------------------------- //

/// What the live config routes to one provider: the direct models it serves
/// (by public name, with the upstream id) and the aliases with a target on it.
struct Routed {
    models: Vec<(String, String)>,
    aliases: Vec<String>,
}

fn routed(config: &DpConfig, provider_id: &str) -> Routed {
    let mut models = Vec::new();
    let mut aliases = Vec::new();
    for name in &config.model_order {
        let Some(cfg) = config.models.get(name) else {
            continue;
        };
        if cfg.direct {
            if let Some(target) = cfg.targets.first().filter(|t| t.provider_id == provider_id) {
                models.push((name.clone(), target.upstream_model.clone()));
            }
        } else if cfg.targets.iter().any(|t| t.provider_id == provider_id) {
            aliases.push(name.clone());
        }
    }
    Routed { models, aliases }
}

/// Seven days of served usage per provider, and how many teams used each.
async fn usage(
    db: &einfachllm_core::auth::Db,
    providers: &[String],
) -> Result<BTreeMap<String, Value>, sqlx::Error> {
    let since = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * USAGE_DAYS));
    let mut out = BTreeMap::new();
    if providers.is_empty() {
        return Ok(out);
    }
    let everything = rollup::Scope::everything();
    let per_provider = rollup::top_usage(
        db,
        "usage_logs.provider_id",
        "r.provider_id",
        since,
        None,
        i64::MAX,
        &everything,
    )
    .await?;
    let sums: BTreeMap<String, rollup::TopSums> = per_provider.into_iter().collect();
    for provider in providers {
        let scope = rollup::Scope {
            raw: vec![format!("usage_logs.provider_id = {}", lit(provider))],
            rollup: vec![format!("r.provider_id = {}", lit(provider))],
            rollup_capable: true,
        };
        let teams = rollup::top_usage(
            db,
            "usage_logs.team_id",
            "r.team_id",
            since,
            None,
            i64::MAX,
            &scope,
        )
        .await?
        .len();
        let s = sums.get(provider).cloned().unwrap_or_default();
        out.insert(
            provider.clone(),
            json!({
                "days": USAGE_DAYS,
                "requests": s.requests,
                "tokens_in": s.tokens_in,
                "tokens_out": s.tokens_out,
                "tokens_per_day": (s.tokens_in + s.tokens_out) / USAGE_DAYS,
                "avg_ttft_ms": if s.ttft_count > 0 {
                    Value::from(s.ttft_sum / s.ttft_count as f64)
                } else {
                    Value::Null
                },
                "teams": teams,
            }),
        );
    }
    Ok(out)
}

/// `GET /admin/api/hardware`.
pub async fn overview(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/hardware",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let (servers, deployments) = match load(&state.db).await {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let config = state.current_config();
    let locals = local_providers(&config);
    // Usage is analytics data: shown only to a principal who may read the
    // org-wide analytics too, never inferred from holding the inventory read.
    let show_usage = ctx.principal.reach(Permission::AnalyticsRead).everything;
    let placed: Vec<String> = deployments.iter().map(|d| d.provider_id.clone()).collect();
    let usage = if show_usage {
        match usage(&state.db, &placed).await {
            Ok(usage) => Some(usage),
            Err(_) => return db_unavailable(&ctx.request_id),
        }
    } else {
        None
    };
    let inflight: BTreeMap<String, u32> = {
        let health = state.health.lock().expect("health lock");
        placed
            .iter()
            .map(|id| (id.clone(), health.inflight.get(id).copied().unwrap_or(0)))
            .collect()
    };

    let deployment_json = |d: &DeploymentRow| {
        let provider = locals.get(d.provider_id.as_str());
        let routed = routed(&config, &d.provider_id);
        json!({
            "provider_id": d.provider_id,
            "server_id": d.server_id,
            "gpus": d.gpus,
            "memory_gb": d.memory_gb,
            "engine": d.engine,
            "notes": d.notes,
            // A provider deleted (or turned into a cloud one) after it was
            // placed: the row stays until an admin removes it.
            "provider_configured": provider.is_some(),
            "models": routed.models.iter().map(|(name, upstream)| json!({
                "name": name, "upstream_model": upstream,
            })).collect::<Vec<_>>(),
            "aliases": routed.aliases,
            "inflight": inflight.get(&d.provider_id).copied().unwrap_or(0),
            "max_concurrency": provider.and_then(|p| p.max_concurrency),
            "usage": usage.as_ref().map(|u| u.get(&d.provider_id).cloned().unwrap_or(Value::Null)),
        })
    };

    let mut gpus_total = 0i64;
    let mut gpus_used = 0i64;
    let mut memory_total = 0i64;
    let mut memory_used = 0i64;
    let servers_json: Vec<Value> = servers
        .iter()
        .map(|server| {
            let on_server: Vec<&DeploymentRow> = deployments
                .iter()
                .filter(|d| d.server_id == server.id)
                .collect();
            let used: BTreeSet<i64> = on_server
                .iter()
                .flat_map(|d| d.gpus.iter().copied())
                .collect();
            gpus_total += server.gpu_count;
            gpus_used += used.len() as i64;
            memory_total += server.gpu_count * server.gpu_memory_gb;
            memory_used += on_server.iter().filter_map(|d| d.memory_gb).sum::<i64>();
            let mut value = server_json(server);
            value["deployments"] = Value::from(
                on_server
                    .iter()
                    .map(|d| deployment_json(d))
                    .collect::<Vec<_>>(),
            );
            value
        })
        .collect();
    let unplaced: Vec<&str> = locals
        .keys()
        .copied()
        .filter(|id| !placed.iter().any(|p| p == id))
        .collect();
    json_response(
        json!({
            "servers": servers_json,
            "unplaced_providers": unplaced,
            "totals": {
                "servers": servers.len(),
                "gpus": gpus_total,
                "gpus_used": gpus_used,
                "memory_gb": memory_total,
                "memory_gb_used": memory_used,
                "deployments": deployments.len(),
            },
            "usage_visible": show_usage,
        }),
        &ctx.request_id,
    )
}

/// `GET /admin/api/hardware/reconcile`.
pub async fn reconcile(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/hardware/reconcile",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let locals: Vec<&ProviderCfg> = local_providers(&config).into_values().collect();
    let client = &state.client;
    let azure_tokens = &state.azure_tokens;
    let vertex_tokens = &state.vertex_tokens;
    let probes = futures_util::future::join_all(locals.iter().map(|provider| async move {
        probe_provider(client, azure_tokens, vertex_tokens, provider).await
    }))
    .await;
    let mut body = serde_json::Map::new();
    for (provider, probe) in locals.iter().zip(probes) {
        let configured: BTreeSet<String> = routed(&config, &provider.id)
            .models
            .into_iter()
            .map(|(_, upstream)| upstream)
            .chain(
                config
                    .models
                    .values()
                    .filter(|cfg| !cfg.direct)
                    .flat_map(|cfg| {
                        cfg.targets
                            .iter()
                            .filter(|t| t.provider_id == provider.id)
                            .map(|t| t.upstream_model.clone())
                    }),
            )
            .collect();
        let mut entry = probe.status();
        // A list is only comparable when the probe read one.
        if probe.status == "ok" {
            let loaded: BTreeSet<String> = probe.models.iter().cloned().collect();
            entry["loaded"] = json!(loaded);
            entry["configured_not_loaded"] =
                json!(configured.difference(&loaded).collect::<Vec<_>>());
            entry["loaded_not_configured"] =
                json!(loaded.difference(&configured).collect::<Vec<_>>());
        }
        entry["configured"] = json!(configured);
        body.insert(provider.id.clone(), entry);
    }
    json_response(Value::Object(body), &ctx.request_id)
}

// --------------------------------------------------------------------------- //
// writes
// --------------------------------------------------------------------------- //

fn unprocessable(ctx: &WriteCtx, detail: &str) -> Response {
    ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, detail)
}

/// The highest GPU index any deployment on `server_id` uses, if any.
async fn highest_gpu_in_use(tx: &mut dbx::Tx, server_id: &str) -> Result<Option<i64>, sqlx::Error> {
    let rows = tx
        .fetch_all(
            "SELECT gpus FROM hardware_deployments WHERE server_id = ?",
            &[Val::str(server_id)],
        )
        .await?;
    Ok(rows
        .iter()
        .flat_map(|row| parse_gpus(&row.string_("gpus")))
        .max())
}

/// `POST /admin/api/hardware/servers`.
pub async fn create_server(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<ServerCreate>() else {
        return invalid_body(&ctx);
    };
    let id = body.id.trim().to_owned();
    if !valid_id(&id) {
        return unprocessable(
            &ctx,
            &format!(
                "id must be 1 to {MAX_ID_CHARS} characters of letters, digits, '-', '_' or '.'"
            ),
        );
    }
    let server = match validate_server(body.fields) {
        Ok(server) => server,
        Err(detail) => return unprocessable(&ctx, &detail),
    };
    let Ok(mut tx) = dbx::begin(&state.db).await else {
        return ctx.db_error();
    };
    match tx
        .exists(
            "SELECT 1 FROM hardware_servers WHERE id = ?",
            &[Val::str(&id)],
        )
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!("server {} already exists", quote(&id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(jiff::Timestamp::now());
    let inserted = tx
        .execute(
            &format!(
                "INSERT INTO hardware_servers (id, location, gpu_model, gpu_count, gpu_memory_gb, \
                 notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, {ts}, {ts})"
            ),
            &[
                Val::str(&id),
                Val::opt_str(server.location.clone()),
                Val::str(&server.gpu_model),
                Val::OptI32(Some(server.gpu_count as i32)),
                Val::OptI32(Some(server.gpu_memory_gb as i32)),
                Val::opt_str(server.notes.clone()),
                now.clone(),
                now,
            ],
        )
        .await
        .is_ok();
    if !inserted || tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "hardware.server.create", &id, None);
    ctx.created(server_json(&ServerRow {
        id,
        location: server.location,
        gpu_model: server.gpu_model,
        gpu_count: server.gpu_count,
        gpu_memory_gb: server.gpu_memory_gb,
        notes: server.notes,
    }))
}

/// `PUT /admin/api/hardware/servers/{id}` — replace an existing server's
/// fields. Shrinking `gpu_count` below a GPU a deployment occupies is a 409.
pub async fn replace_server(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(fields) = ctx.parse::<ServerFields>() else {
        return invalid_body(&ctx);
    };
    let server = match validate_server(fields) {
        Ok(server) => server,
        Err(detail) => return unprocessable(&ctx, &detail),
    };
    let Ok(mut tx) = dbx::begin(&state.db).await else {
        return ctx.db_error();
    };
    match tx
        .exists(
            "SELECT 1 FROM hardware_servers WHERE id = ?",
            &[Val::str(&id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("server {} not found", quote(&id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    match highest_gpu_in_use(&mut tx, &id).await {
        Ok(Some(highest)) if highest >= server.gpu_count => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "GPU {highest} of server {} is in use; move that deployment first",
                    quote(&id)
                ),
            );
        }
        Ok(_) => {}
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(jiff::Timestamp::now());
    let updated = tx
        .execute(
            &format!(
                "UPDATE hardware_servers SET location = ?, gpu_model = ?, gpu_count = ?, \
                 gpu_memory_gb = ?, notes = ?, updated_at = {ts} WHERE id = ?"
            ),
            &[
                Val::opt_str(server.location.clone()),
                Val::str(&server.gpu_model),
                Val::OptI32(Some(server.gpu_count as i32)),
                Val::OptI32(Some(server.gpu_memory_gb as i32)),
                Val::opt_str(server.notes.clone()),
                now,
                Val::str(&id),
            ],
        )
        .await
        .is_ok();
    if !updated || tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "hardware.server.update", &id, None);
    ctx.json(server_json(&ServerRow {
        id,
        location: server.location,
        gpu_model: server.gpu_model,
        gpu_count: server.gpu_count,
        gpu_memory_gb: server.gpu_memory_gb,
        notes: server.notes,
    }))
}

/// `DELETE /admin/api/hardware/servers/{id}` — only an empty server: a
/// deployment still on it is a 409, never deleted along with it.
pub async fn delete_server(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(mut tx) = dbx::begin(&state.db).await else {
        return ctx.db_error();
    };
    match tx
        .exists(
            "SELECT 1 FROM hardware_deployments WHERE server_id = ?",
            &[Val::str(&id)],
        )
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "server {} still has deployments; remove them first",
                    quote(&id)
                ),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let deleted = match tx
        .execute(
            "DELETE FROM hardware_servers WHERE id = ?",
            &[Val::str(&id)],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if deleted == 0 {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("server {} not found", quote(&id)),
        );
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "hardware.server.delete", &id, None);
    ctx.json(json!({"id": id, "deleted": true}))
}

/// `PUT /admin/api/hardware/deployments/{provider_id}` — place a local
/// provider on a server's GPUs, or move it. Several providers may share a
/// GPU (an engine that serves several models, or a small embedding model
/// next to a chat model): the inventory records it, it does not forbid it.
pub async fn put_deployment(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<DeploymentPut>() else {
        return invalid_body(&ctx);
    };
    {
        let config = state.current_config();
        if !local_providers(&config).contains_key(provider_id.as_str()) {
            return unprocessable(
                &ctx,
                &format!(
                    "provider {} is not a configured local provider",
                    quote(&provider_id)
                ),
            );
        }
    }
    let engine = clean(body.engine);
    let notes = clean(body.notes);
    if too_long(&engine, MAX_LABEL_CHARS) {
        return unprocessable(
            &ctx,
            &format!("engine must be at most {MAX_LABEL_CHARS} characters"),
        );
    }
    if too_long(&notes, MAX_NOTES_CHARS) {
        return unprocessable(
            &ctx,
            &format!("notes must be at most {MAX_NOTES_CHARS} characters"),
        );
    }
    let mut gpus = body.gpus;
    gpus.sort_unstable();
    gpus.dedup();
    if gpus.is_empty() {
        return unprocessable(&ctx, "gpus must name at least one GPU index");
    }
    let Ok(mut tx) = dbx::begin(&state.db).await else {
        return ctx.db_error();
    };
    let server = match tx
        .fetch_optional(
            "SELECT gpu_count, gpu_memory_gb FROM hardware_servers WHERE id = ?",
            &[Val::str(&body.server_id)],
        )
        .await
    {
        Ok(row) => row.map(|row| {
            (
                row.opt_i64("gpu_count").unwrap_or(0),
                row.opt_i64("gpu_memory_gb").unwrap_or(0),
            )
        }),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let Some((gpu_count, gpu_memory_gb)) = server else {
        tx.rollback().await;
        return unprocessable(
            &ctx,
            &format!("server {} not found", quote(&body.server_id)),
        );
    };
    if let Some(bad) = gpus.iter().find(|g| !(0..gpu_count).contains(*g)) {
        tx.rollback().await;
        return unprocessable(
            &ctx,
            &format!(
                "GPU {bad} does not exist on server {} (GPUs 0 to {})",
                quote(&body.server_id),
                gpu_count - 1
            ),
        );
    }
    let capacity = gpus.len() as i64 * gpu_memory_gb;
    if let Some(memory) = body.memory_gb {
        if !(0..=capacity).contains(&memory) {
            tx.rollback().await;
            return unprocessable(
                &ctx,
                &format!("memory_gb must be between 0 and {capacity} (the GPUs' memory)"),
            );
        }
    }
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(jiff::Timestamp::now());
    let written = tx
        .execute(
            &format!(
                "INSERT INTO hardware_deployments (provider_id, server_id, gpus, memory_gb, engine, \
                 notes, updated_at) VALUES (?, ?, ?, ?, ?, ?, {ts}) \
                 ON CONFLICT (provider_id) DO UPDATE SET server_id = excluded.server_id, \
                 gpus = excluded.gpus, memory_gb = excluded.memory_gb, engine = excluded.engine, \
                 notes = excluded.notes, updated_at = excluded.updated_at"
            ),
            &[
                Val::str(&provider_id),
                Val::str(&body.server_id),
                Val::str(gpus_text(&gpus)),
                Val::OptI32(body.memory_gb.map(|m| m as i32)),
                Val::opt_str(engine.clone()),
                Val::opt_str(notes.clone()),
                now,
            ],
        )
        .await
        .is_ok();
    if !written || tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "hardware.deployment.put", &provider_id, None);
    ctx.json(json!({
        "provider_id": provider_id,
        "server_id": body.server_id,
        "gpus": gpus,
        "memory_gb": body.memory_gb,
        "engine": engine,
        "notes": notes,
    }))
}

/// `DELETE /admin/api/hardware/deployments/{provider_id}`. Works for a
/// provider no longer in the config too: that is how an orphan goes away.
pub async fn delete_deployment(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(mut tx) = dbx::begin(&state.db).await else {
        return ctx.db_error();
    };
    let deleted = match tx
        .execute(
            "DELETE FROM hardware_deployments WHERE provider_id = ?",
            &[Val::str(&provider_id)],
        )
        .await
    {
        Ok(n) => n,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if deleted == 0 {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("no deployment for provider {}", quote(&provider_id)),
        );
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "hardware.deployment.delete", &provider_id, None);
    ctx.json(json!({"provider_id": provider_id, "deleted": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(gpu_count: i64, gpu_memory_gb: i64) -> ServerFields {
        ServerFields {
            location: Some("  RZ Frankfurt ".into()),
            gpu_model: " NVIDIA H100 ".into(),
            gpu_count,
            gpu_memory_gb,
            notes: Some("   ".into()),
        }
    }

    #[test]
    fn server_fields_are_trimmed_and_bounded() {
        let server = validate_server(fields(4, 80)).expect("valid");
        assert_eq!(server.location.as_deref(), Some("RZ Frankfurt"));
        assert_eq!(server.gpu_model, "NVIDIA H100");
        assert_eq!(server.notes, None, "blank notes are absent");
        assert!(validate_server(fields(0, 80)).is_err());
        assert!(validate_server(fields(MAX_GPU_COUNT + 1, 80)).is_err());
        assert!(validate_server(fields(4, 0)).is_err());
        let mut empty = fields(4, 80);
        empty.gpu_model = "  ".into();
        assert!(validate_server(empty).is_err());
    }

    #[test]
    fn server_ids_are_path_safe() {
        assert!(valid_id("gpu-fra-01"));
        assert!(valid_id("ws.muc_01"));
        assert!(!valid_id(""));
        assert!(!valid_id("a/b"));
        assert!(!valid_id("a b"));
        assert!(!valid_id(&"x".repeat(MAX_ID_CHARS + 1)));
    }

    #[test]
    fn gpu_lists_round_trip_and_tolerate_garbage() {
        assert_eq!(gpus_text(&[0, 1]), "[0,1]");
        assert_eq!(parse_gpus("[0,1]"), vec![0, 1]);
        assert!(parse_gpus("not json").is_empty());
    }
}
