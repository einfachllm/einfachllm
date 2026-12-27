//! `GET /v1/me` — what the presenting credential may use, its effective
//! limits and budgets, and its owner's usage in the credential's team.
//!
//! Authenticated by an API key (secret or workload) or a first-class OAuth
//! token on the `/v1` surface. Everything is derived from the authenticated
//! principal and the live config; client input only chooses the usage window
//! and an optional model whose model/provider scopes to include.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::dbx::{all_rows_with, Val};
use einfachllm_core::errors::{error_response, request_id};
use einfachllm_core::oauth::Surface;
use einfachllm_core::stats::{self, rollup, windows};

use crate::admin_api::{db_unavailable, json_response, opt_datetime, ts_column};
use crate::keys_api::{bad_request, effective_limits, EffectiveError};
use crate::proxy::{
    audit_auth_failure, auth_error_response, client_host, ip_denied, model_requestable,
    team_entitlement, unreadable_allowlist, AppState,
};

#[derive(Deserialize, Default)]
pub struct MeQuery {
    /// Named usage window: `1h`, `24h`, `7d`, `30d` or `all` (default `24h`).
    window: Option<String>,
    /// Adds the model and its providers' scopes to `limits`.
    model: Option<String>,
}

/// `GET /v1/me`
pub async fn me(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<MeQuery>,
) -> Response {
    let rid = request_id(&headers);
    let principal = match state.authenticate(&headers, Surface::Llm).await {
        Ok(p) => p,
        Err(err) => {
            audit_auth_failure(&state, &headers, &err, "/v1/me", &rid);
            return auth_error_response(err, &rid);
        }
    };
    if let Some(denied) = ip_denied(
        &state,
        &principal,
        &headers,
        &client_host(&state, peer, &headers),
        "/v1/me",
        &rid,
    ) {
        return denied;
    }
    if principal.allowlist_unparseable {
        return unreadable_allowlist(&rid);
    }

    let now = Utc::now();
    let window = q
        .window
        .as_deref()
        .filter(|w| !w.is_empty())
        .unwrap_or("24h");
    let since = match windows::since(Some(window), now) {
        Ok(since) => since,
        Err(msg) => return bad_request(&msg, &rid),
    };
    let model = q.model.as_deref().filter(|m| !m.is_empty());
    let config = state.current_config();
    let model = model.map(|model| config.entry_name(model));
    if let Some(model) = model {
        if !team_entitlement(&principal, &config, model)
            || !model_requestable(&principal, &config, model)
        {
            return error_response(
                StatusCode::NOT_FOUND,
                "model_not_found",
                &format!("model '{model}' not found"),
                &rid,
            );
        }
    }

    let limits = match effective_limits(
        &state,
        &principal.user_id,
        &principal.team_id,
        model,
        &principal.allowed_models,
        false,
    )
    .await
    {
        Ok(body) => body,
        Err(EffectiveError::Db) => return db_unavailable(&rid),
        Err(EffectiveError::UnknownModel(model)) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "model_not_found",
                &format!("model '{model}' not found"),
                &rid,
            )
        }
    };

    let identity = match all_rows_with(
        &state.db,
        "SELECT u.email AS user_email, t.name AS team_name, t.org_id AS org_id, \
         o.name AS org_name FROM users u JOIN teams t ON t.id = ? \
         LEFT JOIN organizations o ON o.id = t.org_id WHERE u.id = ?",
        &[Val::str(&principal.team_id), Val::str(&principal.user_id)],
    )
    .await
    {
        Ok(rows) => rows.first().map(|row| {
            (
                row.opt_string("user_email"),
                row.opt_string("team_name"),
                row.opt_string("org_id"),
                row.opt_string("org_name"),
            )
        }),
        Err(_) => return db_unavailable(&rid),
    };
    let (user_email, team_name, org_id, org_name) = identity.unwrap_or_default();

    let credential = if principal.oauth.is_some() {
        let sql = format!(
            "SELECT client_id, scope, {} FROM oauth_tokens WHERE id = ?",
            ts_column(&state.db, "expires_at", "expires_at")
        );
        let rows = match all_rows_with(&state.db, &sql, &[Val::str(&principal.key_id)]).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&rid),
        };
        let row = rows.first().map(|r| r.as_ref());
        json!({
            "kind": "oauth",
            "id": principal.key_id,
            "name": Value::Null,
            "prefix": Value::Null,
            "client_id": row.and_then(|r| r.opt_string("client_id")),
            "scope": row.and_then(|r| r.opt_string("scope")),
            "expires_at": opt_datetime(row.and_then(|r| r.opt_string("expires_at"))),
            "workload": Value::Null,
        })
    } else {
        let sql = format!(
            "SELECT name, prefix, credential, workload_issuer, workload_subject, \
             {} FROM api_keys WHERE id = ?",
            ts_column(&state.db, "expires_at", "expires_at")
        );
        let rows = match all_rows_with(&state.db, &sql, &[Val::str(&principal.key_id)]).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&rid),
        };
        let row = rows.first().map(|r| r.as_ref());
        let workload = row.and_then(|r| {
            r.opt_string("workload_issuer").map(|issuer| {
                json!({
                    "issuer": issuer,
                    "subject": r.opt_string("workload_subject"),
                })
            })
        });
        let kind = match row.and_then(|r| r.opt_string("credential")) {
            Some(credential) if credential == "workload" => "workload_key",
            _ => "api_key",
        };
        json!({
            "kind": kind,
            "id": principal.key_id,
            "name": row.and_then(|r| r.opt_string("name")),
            "prefix": row.and_then(|r| r.opt_string("prefix")),
            "client_id": Value::Null,
            "scope": Value::Null,
            "expires_at": opt_datetime(row.and_then(|r| r.opt_string("expires_at"))),
            "workload": workload,
        })
    };

    // Own usage in this team: the same row predicate the admin self-service
    // views use for an `own` grant, independent of which key minted the
    // request (a refreshed OAuth token is a new row with the same owner).
    let scope = rollup::Scope::raw_only(vec![
        format!("usage_logs.user_id = {}", stats::lit(&principal.user_id)),
        format!("usage_logs.team_id = {}", stats::lit(&principal.team_id)),
    ]);
    let usage = match rollup::summary(&state.db, since, None, &scope).await {
        Ok(sums) => sums.to_json(),
        Err(_) => return db_unavailable(&rid),
    };
    let config = state.current_config();
    let org = match org_id.filter(|id| !id.is_empty()) {
        Some(id) => json!({"id": id, "name": org_name}),
        None => Value::Null,
    };
    json_response(
        json!({
            "credential": credential,
            "user": {"id": principal.user_id, "email": user_email},
            "team": {"id": principal.team_id, "name": team_name},
            "org": org,
            "currency": config.currency,
            "window": window,
            "usage": usage,
            "limits": limits,
        }),
        &rid,
    )
}
