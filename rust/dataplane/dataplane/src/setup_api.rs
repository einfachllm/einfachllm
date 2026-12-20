//! The first-run wizard's two probes.
//!
//! `/admin/setup-status` is **unauthenticated** and deliberately booleans
//! only: it drives the login page's banner before anyone can log in, so it
//! must not disclose anything a caller could not already infer from which
//! login methods the page offers.
//!
//! `/admin/public/models` is **unauthenticated** too, and answers only when
//! the operator opted in (`access.login.model_catalog`): the served models
//! with their specifications for the login page — never prices, upstream
//! model names or anything a key's entitlements would narrow. The provider
//! ids behind them are named only under a second opt-in
//! (`access.login.show_providers`), for the page's provider map.
//!
//! `/admin/api/setup` is the wizard's detailed environment check, gated by
//! `reload:write`. Every check reports red rather than raising: a broken
//! install is exactly what the wizard exists to show, so a failed DB
//! connection or an unparseable config is a field in the answer, not a 500.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use einfachllm_core::dbx::all_rows;
use einfachllm_core::rbac::Permission;

use crate::admin_api::{json_response, require};
use crate::proxy::{model_spec, region_openable, AppState};
use einfachllm_core::config::Target;

/// A minted key alone says nothing about a working route. Use actual,
/// non-shadow successes, including rollups after raw-log retention.
const SUCCESSFUL_REQUESTS_SQL: &str = "SELECT 1 AS found FROM usage_rollup_hourly \
     WHERE status = 'success' AND requests > 0 AND tokens_in + tokens_out > 0 \
     UNION ALL SELECT 1 AS found FROM usage_logs \
     WHERE status = 'success' AND NOT shadow AND protocol IS NOT NULL LIMIT 1";

async fn successful_requests(db: &einfachllm_core::auth::Db) -> Result<bool, sqlx::Error> {
    let rows = all_rows(db, SUCCESSFUL_REQUESTS_SQL).await?;
    Ok(!rows.is_empty())
}

/// `GET /admin/setup-status` — the pre-auth first-run signal.
pub async fn setup_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let request_id = einfachllm_core::errors::request_id(&headers);
    let config = state.current_config();
    // A broken fresh install should still get the wizard, so an unreachable
    // database reads as first_run rather than as an error.
    let first_run = !successful_requests(&state.db).await.unwrap_or(false);
    json_response(
        json!({
            "first_run": first_run,
            "master_key_configured": einfachllm_core::config::loader::runtime_env("EINFACHLLM_MASTER_KEY")
                .is_some_and(|v| !v.is_empty()),
            "sso_enabled": config.sso_configured,
            "password_login": config.password_login,
            "master_key_login": config.master_key_login,
            "webauthn_enabled": config.webauthn_available,
            "model_catalog": config.login_model_catalog,
            "show_providers": config.login_model_catalog && config.login_show_providers,
        }),
        &request_id,
    )
}

/// `GET /admin/public/models` — the login page's model catalog. A bare 404
/// unless `access.login.model_catalog` is on (read live, so a reload
/// switches it): with the option off, the endpoint does not exist.
///
/// Every model the gateway serves, in catalog order, described over the
/// targets in a region some organization could open (an `unassigned` target
/// serves nobody) — the most any caller could reach. Which of them a given
/// key may use is not public: neither an entitlement nor an organization's
/// region list narrows this list. `open_regions` is the deployment default
/// (what an organization without its own list may reach), so the page can
/// tell an open region from one opened per organization.
///
/// With `access.login.show_providers` each model also names its providers
/// (`providers`, ids in target order) and the answer lists every provider
/// that serves one of them with its region; without it neither key appears.
pub async fn public_models(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let request_id = einfachllm_core::errors::request_id(&headers);
    let config = state.current_config();
    if !config.login_model_catalog {
        return StatusCode::NOT_FOUND.into_response();
    }
    let show_providers = config.login_show_providers;
    let mut providers: Vec<(String, String)> = Vec::new();
    let mut served_providers: Vec<(String, String)> = Vec::new();
    let models: Vec<serde_json::Value> = config
        .catalog_order
        .iter()
        .filter_map(|name| config.models.get(name).map(|cfg| (name, cfg)))
        .filter_map(|(name, cfg)| {
            let targets: Vec<&Target> = cfg
                .targets
                .iter()
                .filter(|t| region_openable(&t.region))
                .collect();
            if targets.is_empty() {
                return None;
            }
            for t in &targets {
                if !served_providers.iter().any(|(id, _)| *id == t.provider_id) {
                    served_providers.push((t.provider_id.clone(), t.region.clone()));
                }
            }
            let spec = model_spec(&targets);
            let mut model = json!({
                "name": name,
                "kind": if cfg.direct { "model" } else { "alias" },
                "description": cfg.description,
                "region": spec.region,
                "regions": spec.regions,
                "context_length": spec.context_length,
                "max_output_tokens": spec.max_output_tokens,
                "capabilities": spec.capabilities,
            });
            if show_providers {
                let mut ids: Vec<&str> = Vec::new();
                for t in &targets {
                    if !ids.contains(&t.provider_id.as_str()) {
                        ids.push(&t.provider_id);
                    }
                    if !providers.iter().any(|(id, _)| *id == t.provider_id) {
                        providers.push((t.provider_id.clone(), t.region.clone()));
                    }
                }
                model["providers"] = json!(ids);
            }
            Some(model)
        })
        .collect();
    let health = state.health.lock().unwrap_or_else(|e| e.into_inner());
    let regions: Vec<serde_json::Value> = einfachllm_core::region::OPENABLE
        .iter()
        .filter_map(|&region| {
            let in_region: Vec<&str> = served_providers
                .iter()
                .filter(|(_, r)| r == region)
                .map(|(id, _)| id.as_str())
                .collect();
            if in_region.is_empty() {
                return None;
            }
            let samples: Vec<u64> = in_region
                .iter()
                .filter_map(|id| health.observed_latency_ms(id))
                .collect();
            let avg = if samples.is_empty() {
                None
            } else {
                let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
                Some((sum / samples.len() as u128) as u64)
            };
            Some(json!({"region": region, "latency_ms": avg}))
        })
        .collect();
    let mut body = json!({
        "models": models,
        "open_regions": config.open_regions,
        "regions": regions,
    });
    if show_providers {
        providers.sort();
        body["providers"] = providers
            .iter()
            .map(|(id, region)| {
                json!({
                    "id": id,
                    "region": region,
                    "latency_ms": health.observed_latency_ms(id),
                })
            })
            .collect();
    }
    drop(health);
    json_response(body, &request_id)
}

/// `GET /admin/api/setup` — the wizard's environment checks.
pub async fn setup_checks(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/setup",
        Permission::ReloadWrite,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let dialect = match &*state.db {
        einfachllm_core::auth::Db::Sqlite(_) => "sqlite",
        einfachllm_core::auth::Db::Postgres(_) => "postgresql",
    };
    let (db_ok, key_count) = match all_rows(&state.db, "SELECT count(*) AS n FROM api_keys").await {
        Ok(rows) => (true, rows.first().and_then(|r| r.opt_i64("n")).unwrap_or(0)),
        Err(_) => (false, 0),
    };
    // A separate query: on Postgres a missing schema_version aborts the
    // transaction, which must not poison the checks around it.
    let db_revision = if db_ok {
        all_rows(&state.db, "SELECT version FROM schema_version")
            .await
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.opt_string("version")))
    } else {
        None
    };
    let head_revision = Some(einfachllm_core::schema::revision().to_owned());
    let schema_status = match (&db_revision, &head_revision) {
        (Some(db), Some(head)) if db == head => "ok",
        (Some(_), Some(_)) => "behind",
        // No recorded version: neutral, never a failure.
        _ => "unknown",
    };
    // Loading resolves `${...}` references, which may call a secret backend
    // over blocking HTTP: off the runtime's worker threads, like the reload.
    let (config_ok, config_error) = match crate::config_store::active(&state.db).await {
        Ok(_) => (true, None),
        Err(message) => (false, Some(message)),
    };
    // Shared PostgreSQL metadata refuses `${local:...}` references (a local
    // secret file is not shared between replicas), so never offer them there.
    let local_secrets_available = dialect == "sqlite"
        && tokio::task::spawn_blocking(einfachllm_core::config::local_secrets::available)
            .await
            .unwrap_or(false);
    // Where a pasted provider key would be stored: the same choice the item
    // writes make, so the form offers the field exactly when a save can work.
    let postgres = dialect != "sqlite";
    let secret_storage = tokio::task::spawn_blocking(move || {
        einfachllm_core::config::encrypted_secrets::storage(postgres)
    })
    .await
    .ok()
    .flatten()
    .map(|storage| storage.as_str());
    json_response(
        json!({
            "db_ok": db_ok,
            "db_dialect": if db_ok { Some(dialect) } else { None },
            "schema_status": schema_status,
            "db_revision": db_revision,
            "head_revision": head_revision,
            "config_ok": config_ok,
            "config_error": config_error,
            "master_key_configured": einfachllm_core::config::loader::runtime_env("EINFACHLLM_MASTER_KEY")
                .is_some_and(|v| !v.is_empty()),
            "key_count": key_count,
            "successful_requests": successful_requests(&state.db).await.unwrap_or(false),
            "local_secrets_available": local_secrets_available,
            "secret_storage": secret_storage,
            "version": state.current_config().gateway_version.clone(),
        }),
        &ctx.request_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn setup_success_probe_uses_partial_indexes_without_any_successes() {
        let options = "sqlite::memory:"
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .unwrap()
            .foreign_keys(false);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        // The expensive case: a large history with no qualifying row. Mix
        // errors, shadows and tool-only successes, not just an empty table.
        sqlx::raw_sql(
            "WITH RECURSIVE rows(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM rows WHERE n < 20000) \
             INSERT INTO usage_logs \
             (api_key_id, model, tokens_in, tokens_out, cost, latency_ms, ts, status, shadow, protocol) \
             SELECT 'key', 'model', 0, 0, 0, 0, '2026-01-01', \
             CASE WHEN n % 3 = 0 THEN 'error' ELSE 'success' END, n % 3 = 1, \
             CASE WHEN n % 3 = 2 THEN NULL ELSE 'openai' END FROM rows; \
             WITH RECURSIVE rows(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM rows WHERE n < 20000) \
             INSERT INTO usage_rollup_hourly \
             (bucket, team_id, model, provider_id, status, requests, tokens_in, tokens_out, \
              cost, tool_calls, latency_ms_sum, ttft_ms_sum, ttft_count, local_savings, tokens_local, tokens_cloud) \
             SELECT CAST(n AS TEXT), 'team', 'model', 'provider', \
             CASE WHEN n % 3 = 0 THEN 'error' ELSE 'success' END, \
             CASE WHEN n % 3 = 1 THEN 0 ELSE 1 END, \
             CASE WHEN n % 3 = 2 THEN 0 ELSE 1 END, 0, 0, 0, 0, 0, 0, 0, 0, 0 FROM rows; \
             ANALYZE;",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!successful_requests(&db).await.unwrap());
        let explain = format!("EXPLAIN QUERY PLAN {SUCCESSFUL_REQUESTS_SQL}");
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(explain))
            .fetch_all(&pool)
            .await
            .unwrap();
        for (table, index) in [
            ("usage_logs", "ix_usage_logs_setup_success"),
            (
                "usage_rollup_hourly",
                "ix_usage_rollup_hourly_setup_success",
            ),
        ] {
            assert!(
                plan.iter().any(|(_, _, _, detail)| detail
                    .starts_with(&format!("SEARCH {table} "))
                    && detail.contains(index)),
                "{table} must search its qualifying-only index: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|(_, _, _, detail)| detail.starts_with(&format!("SCAN {table}"))),
                "{plan:?}"
            );
        }
        // The same migrated tables still recognize a newly completed request.
        sqlx::query("UPDATE usage_logs SET status = 'success', shadow = 0, protocol = 'openai' WHERE id = 1")
            .execute(&pool).await.unwrap();
        assert!(successful_requests(&db).await.unwrap());
        sqlx::query("UPDATE usage_logs SET status = 'error' WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE usage_rollup_hourly SET status = 'success', requests = 1, tokens_in = 1 WHERE id = 1")
            .execute(&pool).await.unwrap();
        assert!(successful_requests(&db).await.unwrap());
    }

    #[tokio::test]
    async fn setup_requires_a_real_success_not_a_key_or_failed_or_shadow_request() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE api_keys (id TEXT); INSERT INTO api_keys VALUES ('already-minted'); \
             CREATE TABLE usage_logs (status TEXT, shadow BOOLEAN, protocol TEXT); \
             CREATE TABLE usage_rollup_hourly (status TEXT, requests INTEGER, tokens_in INTEGER, tokens_out INTEGER);",
        )
        .execute(&pool)
        .await
        .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        assert!(!successful_requests(&db).await.unwrap());
        sqlx::query("INSERT INTO usage_logs VALUES ('error', 0, 'openai'), ('success', 1, 'openai'), ('success', 0, NULL)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!successful_requests(&db).await.unwrap());
        sqlx::query("INSERT INTO usage_logs VALUES ('success', 0, 'openai')")
            .execute(&pool)
            .await
            .unwrap();
        assert!(successful_requests(&db).await.unwrap());
        sqlx::query("DELETE FROM usage_logs")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO usage_rollup_hourly VALUES ('error', 2, 10, 10), ('success', 0, 10, 10), ('success', 1, 0, 0)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!successful_requests(&db).await.unwrap());
        sqlx::query("INSERT INTO usage_rollup_hourly VALUES ('success', 1, 10, 10)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(successful_requests(&db).await.unwrap());
        pool.close().await;
        assert!(successful_requests(&db).await.is_err());
    }
}
