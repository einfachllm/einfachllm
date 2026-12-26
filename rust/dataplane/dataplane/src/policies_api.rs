//! The policy, MCP-server and provider-health reads: `/admin/api/policies`,
//! `/admin/api/mcp-servers` and `/admin/api/providers/health`.
//!
//! `/policies` is the only one with a team-scoped narrowing: a caller whose
//! `policies:read` is team-scoped sees their own teams' budgets and team
//! rules, and nothing else. Model-level rules, the named-policy definitions
//! (limit and guardrail) and the role matrix are global config rather than
//! per-tenant data, so they are returned whole to every caller who may read
//! the surface at all.
//!
//! `/providers/health` probes each provider's model list **with the
//! provider's own credential**, so `auth_error` means the configured key was
//! refused and `ok` means a real request would get through; it still returns
//! only a coarse status, never an internal hostname or a DNS error. The same
//! probe runs in the background when `health_check_interval_seconds` is set
//! and feeds the router (`spawn_health_checks`), and backs the model
//! discovery the model editor offers (`/providers/{id}/models`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::auth::RowLike;
use einfachllm_core::config::{DpConfig, Protocol, ProviderCfg};
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::errors::detail_response;
use einfachllm_core::limits::cost;
use einfachllm_core::policy::store::{self, PolicyError, PolicyRecord, VersionRecord};
use einfachllm_core::policy::tool_access::{self, PatternSection, ToolAccessBody};
use einfachllm_core::policy::{
    validate_name, LimitBody, PolicyBody, KIND_CACHE, KIND_LIMIT, KIND_TOOL_ACCESS,
};
use einfachllm_core::rbac::{self, Permission, Scope};
use einfachllm_core::textfmt::{quote, utc_timestamp};

use crate::admin_api::{all_rows, db_unavailable, json_response, opt_datetime, require, ts_column};
use crate::admin_write::{invalid_body, open, present, Patch, WriteCtx};
use crate::proxy::AppState;
use einfachllm_core::dbx::all_rows_with;

/// `GET /admin/api/providers/health` — one authenticated GET per provider,
/// probed in parallel: each provider's `/v1/models` with its own credential.
pub async fn providers_health(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/providers/health",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let results = probe_all(&state, &config).await;
    let mut body = serde_json::Map::new();
    for (id, probe) in results {
        body.insert(id, probe.status());
    }
    json_response(Value::Object(body), &ctx.request_id)
}

/// `GET /admin/api/providers/{id}/models` — the upstream's own model list,
/// fetched with the provider's credential, for the model editor's
/// `upstream_model` picker. Ids only, sorted; `not_discoverable` for a
/// protocol with no list endpoint the gateway can call (Bedrock).
pub async fn provider_models(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/providers/{id}/models",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let Some(provider) = config.providers.iter().find(|p| p.id == id) else {
        return detail_response(
            StatusCode::NOT_FOUND,
            &format!("provider '{id}' not found"),
            &ctx.request_id,
        );
    };
    let probe = probe_provider(
        &state.client,
        &state.azure_tokens,
        &state.vertex_tokens,
        provider,
    )
    .await;
    let mut body = probe.status();
    body["models"] = json!(probe.models);
    json_response(body, &ctx.request_id)
}

/// What one probe found: the coarse status the admin surface reports, and —
/// on `ok` — the model ids the upstream listed.
pub(crate) struct Probe {
    pub(crate) status: &'static str,
    http_status: Option<u16>,
    latency_ms: Option<i64>,
    pub(crate) models: Vec<String>,
}

impl Probe {
    pub(crate) fn status(&self) -> Value {
        let mut value = json!({"status": self.status});
        if let Some(code) = self.http_status {
            value["http_status"] = json!(code);
        }
        if let Some(ms) = self.latency_ms {
            value["latency_ms"] = json!(ms);
        }
        value
    }

    /// Whether the router may keep dispatching to this provider: a probe that
    /// cannot say (`not_probeable`) never takes a provider out.
    fn healthy(&self) -> bool {
        matches!(self.status, "ok" | "not_probeable")
    }
}

async fn probe_all(state: &AppState, config: &DpConfig) -> Vec<(String, Probe)> {
    let probes = config.providers.iter().map(|provider| async move {
        (
            provider.id.clone(),
            probe_provider(
                &state.client,
                &state.azure_tokens,
                &state.vertex_tokens,
                provider,
            )
            .await,
        )
    });
    futures_util::future::join_all(probes).await
}

/// The most model-list pages one probe follows: Anthropic pages its
/// catalog (`has_more` / `last_id`, `after_id` to continue), and a bound
/// keeps a misbehaving upstream from holding the probe open forever.
const MODEL_LIST_PAGES: usize = 20;

/// One `GET /v1/models` with the provider's credential, 5 s per page (the
/// shared client's connect timeout is longer and never the binding one).
/// OpenAI-protocol upstreams take a bearer, Anthropic `x-api-key` plus the
/// pinned version, Azure its `api-key` or an Entra ID bearer on
/// `/openai/v1/models`; Bedrock has no list endpoint on the runtime host and
/// every call there is signed, so it is `not_probeable`, as is a provider
/// reached with each caller's own Claude login. Vertex documents no
/// model list on its OpenAI-compatible surface either: its probe mints the
/// service-account token (a refused key is an `auth_error`) and is otherwise
/// `not_probeable`, so a missing list endpoint never takes it out of
/// routing. The status and latency are the first page's; the model ids are
/// every page's.
pub(crate) async fn probe_provider(
    client: &reqwest::Client,
    azure_tokens: &crate::azure::TokenCache,
    vertex_tokens: &einfachllm_core::config::vertex::TokenCache,
    provider: &ProviderCfg,
) -> Probe {
    let not_probeable = Probe {
        status: "not_probeable",
        http_status: None,
        latency_ms: None,
        models: Vec::new(),
    };
    if matches!(
        provider.protocol,
        Protocol::Bedrock | Protocol::BedrockConverse
    ) || provider.claude_login_passthrough
    {
        return not_probeable;
    }
    if provider.protocol == Protocol::Vertex {
        return match einfachllm_core::config::vertex::provider_auth_header(
            vertex_tokens,
            client,
            provider,
        )
        .await
        {
            Ok(_) => not_probeable,
            Err(_) => Probe {
                status: "auth_error",
                http_status: None,
                latency_ms: None,
                models: Vec::new(),
            },
        };
    }
    let url = match provider.protocol {
        Protocol::Azure => crate::azure::endpoint_url(&provider.base_url, "/v1/models"),
        _ => format!("{}/v1/models", provider.base_url.trim_end_matches('/')),
    };
    // An Entra token that cannot be minted is the probe's auth failure: the
    // upstream was never asked.
    let azure_credential = if provider.protocol == Protocol::Azure {
        match crate::azure::provider_auth_header(azure_tokens, client, provider).await {
            Ok(credential) => Some(credential),
            Err(_) => {
                return Probe {
                    status: "auth_error",
                    http_status: None,
                    latency_ms: None,
                    models: Vec::new(),
                }
            }
        }
    } else {
        None
    };
    let page = |after_id: Option<&str>| {
        let mut request = client
            .get(&url)
            .header("Accept", "application/json")
            .timeout(Duration::from_secs(5));
        if let Some(after_id) = after_id {
            request = request.query(&[("after_id", after_id), ("limit", "100")]);
        }
        if let Some((name, value)) = &azure_credential {
            request = request.header(name, value);
        } else if let Some(key) = &provider.api_key {
            request = match provider.protocol {
                Protocol::Anthropic => request
                    .header("x-api-key", key)
                    .header("anthropic-version", crate::anthropic::ANTHROPIC_VERSION),
                Protocol::OpenAi
                | Protocol::Bedrock
                | Protocol::BedrockConverse
                | Protocol::Azure
                | Protocol::Vertex => request.bearer_auth(key),
            };
        }
        request.send()
    };
    let started = std::time::Instant::now();
    let Ok(resp) = page(None).await else {
        return Probe {
            status: "unreachable",
            http_status: None,
            latency_ms: None,
            models: Vec::new(),
        };
    };
    // `int(elapsed * 1000)`: truncation, not rounding.
    let latency_ms = started.elapsed().as_millis() as i64;
    let code = resp.status().as_u16();
    let status = if (200..300).contains(&code) {
        "ok"
    } else if code == 401 || code == 403 {
        "auth_error"
    } else {
        "error"
    };
    // Both protocols list `{"data": [{"id": ...}]}`; anything else is an
    // `ok` with no discoverable models, never an error. A page that says
    // `has_more` names its `last_id`; the next page starts after it.
    let mut models: Vec<String> = Vec::new();
    let mut body = if status == "ok" {
        resp.json::<Value>().await.ok()
    } else {
        None
    };
    for _ in 0..MODEL_LIST_PAGES {
        let Some(current) = body.take() else {
            break;
        };
        models.extend(
            current
                .get("data")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("id")?.as_str().map(str::to_owned)),
        );
        let more = current.get("has_more").and_then(Value::as_bool) == Some(true);
        let Some(last_id) = current.get("last_id").and_then(Value::as_str) else {
            break;
        };
        if !more {
            break;
        }
        body = match page(Some(last_id)).await {
            Ok(next) if next.status().is_success() => next.json::<Value>().await.ok(),
            _ => None, // a later page failing keeps what the earlier ones listed
        };
    }
    models.sort();
    models.dedup();
    Probe {
        status,
        http_status: Some(code),
        latency_ms: Some(latency_ms),
        models,
    }
}

/// The background health check (`settings.health_check_interval_seconds`):
/// every interval, probe each provider of the live config and tell the
/// router which ones failed. A provider whose probe fails is skipped like
/// one with an open breaker until a later probe passes; one the probe cannot
/// judge is left to the breaker. Per pod, like the breaker itself: each
/// replica reaches its own verdict, so a partition seen by one pod does not
/// take a provider out everywhere.
pub fn spawn_health_checks(state: Arc<AppState>, interval: Duration) {
    tokio::spawn(async move {
        // What the last round found, so the log carries transitions rather
        // than one line per provider per round.
        let mut last_down: HashMap<String, bool> = HashMap::new();
        loop {
            // Probe first: a pod that boots against a dead provider should
            // learn it before the first request pays for it.
            let config = state.current_config();
            let results = probe_all(&state, &config).await;
            {
                let mut health = state.health.lock().expect("health lock");
                for (id, probe) in &results {
                    health.set_probe_down(id, !probe.healthy());
                }
            }
            for (id, probe) in &results {
                let down = !probe.healthy();
                let was_down = last_down.insert(id.clone(), down).unwrap_or(false);
                if down && !was_down {
                    eprintln!(
                        "warning: provider '{id}' failed its health check ({}); skipping it \
                         until a check passes",
                        probe.status
                    );
                } else if !down && was_down {
                    eprintln!("provider '{id}' passed its health check; dispatching to it again");
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
}

/// `GET /admin/api/mcp-servers` — the configured upstreams with their auth
/// mode, pricing and, for delegated (authorization_code) servers, whether an
/// admin has completed the connect flow. `?probe=true` adds a bounded
/// reachability probe per server: one `ping` through the MCP client, with
/// the gateway's own credentials, never a caller key (`probe_mcp_server`).
pub async fn list_mcp_servers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/mcp-servers",
        Permission::ProvidersRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();
    let mut reachable: HashMap<String, bool> = HashMap::new();
    if truthy(query.as_deref()) {
        let probes = config
            .mcp_registry
            .iter()
            .map(|server| async { (server.id.clone(), crate::mcp::probe(&state, server).await) });
        reachable = futures_util::future::join_all(probes)
            .await
            .into_iter()
            .collect();
    }
    let delegated: Vec<String> = config
        .mcp_server_detail
        .iter()
        .filter(|s| s.get("auth_mode").and_then(Value::as_str) == Some("oauth_authorization_code"))
        .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let mut tokens: HashMap<String, (Value, Value)> = HashMap::new();
    if !delegated.is_empty() {
        let placeholders = delegated.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT server_id, {}, {} FROM mcp_oauth_tokens WHERE server_id IN ({placeholders})",
            ts_column(&state.db, "expires_at", "expires_at"),
            ts_column(&state.db, "updated_at", "updated_at"),
        );
        let params: Vec<Val> = delegated.iter().map(Val::str).collect();
        let rows = match all_rows_with(&state.db, &sql, &params).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        for row in &rows {
            tokens.insert(
                row.string_("server_id"),
                (
                    opt_datetime(row.opt_string("expires_at")),
                    opt_datetime(row.opt_string("updated_at")),
                ),
            );
        }
    }
    // The requesting session user's own connections, when the caller is one:
    // the same list answers "is MY account connected" for the SPA's
    // per-user connect button. A master or operator principal sees none.
    let user_id = match (&ctx.principal.kind, &ctx.principal.user_id) {
        (einfachllm_core::rbac::PrincipalKind::User, Some(user_id)) if !delegated.is_empty() => {
            Some(user_id.clone())
        }
        _ => None,
    };
    let mut user_tokens: HashMap<String, Value> = HashMap::new();
    if let Some(user_id) = &user_id {
        let placeholders = delegated.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT server_id, {} FROM mcp_user_oauth_tokens \
             WHERE user_id = ? AND server_id IN ({placeholders})",
            ts_column(&state.db, "expires_at", "expires_at"),
        );
        let mut params: Vec<Val> = vec![Val::str(user_id)];
        params.extend(delegated.iter().map(Val::str));
        let rows = match all_rows_with(&state.db, &sql, &params).await {
            Ok(rows) => rows,
            Err(_) => return db_unavailable(&ctx.request_id),
        };
        for row in &rows {
            user_tokens.insert(
                row.string_("server_id"),
                opt_datetime(row.opt_string("expires_at")),
            );
        }
    }
    let out: Vec<Value> = config
        .mcp_server_detail
        .iter()
        .map(|server| {
            let id = server.get("id").and_then(Value::as_str).unwrap_or_default();
            let delegated =
                server.get("auth_mode").and_then(Value::as_str) == Some("oauth_authorization_code");
            let row = tokens.get(id);
            let mut out = server.clone();
            let obj = out.as_object_mut().expect("snapshot record is an object");
            obj.insert(
                "connected".to_owned(),
                if delegated {
                    Value::Bool(row.is_some())
                } else {
                    Value::Null
                },
            );
            let (expires, updated) = match row {
                Some((expires, updated)) => (expires.clone(), updated.clone()),
                None => (Value::Null, Value::Null),
            };
            obj.insert("token_expires_at".to_owned(), expires);
            obj.insert("token_updated_at".to_owned(), updated);
            obj.insert(
                "user_connected".to_owned(),
                match (&user_id, delegated) {
                    (Some(_), true) => Value::Bool(user_tokens.contains_key(id)),
                    _ => Value::Null,
                },
            );
            obj.insert(
                "user_token_expires_at".to_owned(),
                user_tokens.get(id).cloned().unwrap_or(Value::Null),
            );
            // `reachable` is None unless ?probe=true asked for it.
            obj.insert(
                "reachable".to_owned(),
                reachable
                    .get(id)
                    .map(|up| Value::Bool(*up))
                    .unwrap_or(Value::Null),
            );
            out
        })
        .collect();
    json_response(Value::Array(out), &ctx.request_id)
}

/// `?probe=<true>`: the usual boolean spellings over the raw query string;
/// the last value wins.
fn truthy(query: Option<&str>) -> bool {
    let mut value = None;
    for pair in query.unwrap_or_default().split('&') {
        if let Some(raw) = pair.strip_prefix("probe=") {
            value = Some(raw.to_ascii_lowercase());
        } else if pair == "probe" {
            value = Some(String::new());
        }
    }
    matches!(
        value.as_deref(),
        Some("true" | "1" | "on" | "yes" | "y" | "t")
    )
}

/// `GET /admin/api/policies` — the effective rate-limit rules, the budgets
/// with live spend, the named limit and guardrail policies with their
/// attachments, the tool-access policies with theirs, and the role matrix.
pub async fn get_policies(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match require(
        &state,
        &headers,
        "/admin/api/policies",
        Permission::PoliciesRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let config = state.current_config();

    // Orgs and teams, id-sorted like the gateway's `sorted(snapshot.*)`. The
    // gateway reads names from its TTL-cached tenancy snapshot and spend live
    // from the DB; both come from the DB here, so a row created since that
    // cache last filled appears here first.
    let orgs = match all_rows(
        &state.db,
        "SELECT id, name, budget_policy, spend, limit_policy, tool_policy \
         FROM organizations ORDER BY id",
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let teams = match all_rows(
        &state.db,
        "SELECT id, name, budget_policy, member_budget_policy, spend, limit_policy, \
         member_limit_policy, guardrail_policy, tool_policy, cache_policy \
         FROM teams ORDER BY id",
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };

    let reach = ctx.principal.reach(Permission::PoliciesRead);

    // The limit- and guardrail-policy attachments below name every team that
    // uses a policy: a team-scoped reader sees its own teams' only, like the
    // budgets above — never the ids of other teams or other organizations.
    let teams: Vec<_> = if reach.everything {
        teams
    } else {
        teams
            .into_iter()
            .filter(|t| {
                let id = t.string_("id");
                reach.teams.iter().any(|own| *own == id)
            })
            .collect()
    };
    // The budgets overview, built from the reach-filtered rows only: a
    // team-scoped reader sees its teams and their members, never another
    // tenant's spend, and the org, model and provider rows (deployment-wide)
    // only with global reach.
    let budgets = match budget_overview(&state.db, &config, &teams, &orgs, reach.everything).await {
        Ok(budgets) => budgets,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    // The tool-access attachments: org ceilings are deployment-wide (an org
    // id is no business of a team-scoped reader); user and key attachments
    // are tenant data, filtered through the same reach.
    let org_attachments: Vec<(String, String)> = if reach.everything {
        orgs.iter()
            .filter_map(|o| {
                o.opt_string("tool_policy")
                    .map(|name| (name, o.string_("id")))
            })
            .collect()
    } else {
        Vec::new()
    };
    let user_sql = if reach.everything {
        "SELECT id, tool_policy FROM users WHERE tool_policy IS NOT NULL ORDER BY id".to_owned()
    } else if reach.teams.is_empty() {
        "SELECT id, tool_policy FROM users WHERE 1 = 0".to_owned()
    } else {
        format!(
            "SELECT DISTINCT u.id, u.tool_policy FROM users u \
             JOIN team_membership m ON m.user_id = u.id \
             WHERE u.tool_policy IS NOT NULL AND m.team_id IN ({}) \
             ORDER BY u.id",
            crate::admin_api::sql_team_list(&reach)
        )
    };
    let user_attachments = match all_rows(&state.db, &user_sql).await {
        Ok(rows) => rows
            .iter()
            .filter_map(|u| {
                u.opt_string("tool_policy")
                    .map(|name| (name, u.string_("id")))
            })
            .collect::<Vec<(String, String)>>(),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let key_rows = match all_rows(
        &state.db,
        "SELECT id, team_id, tool_policy FROM api_keys \
         WHERE tool_policy IS NOT NULL AND revoked = false ORDER BY id",
    )
    .await
    {
        Ok(rows) => rows,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let key_attachments: Vec<(String, String)> = key_rows
        .iter()
        .filter(|k| reach.everything || reach.teams.contains(&k.string_("team_id")))
        .filter_map(|k| {
            k.opt_string("tool_policy")
                .map(|name| (name, k.string_("id")))
        })
        .collect();
    // The cache-policy key attachments, through the same reach.
    let cache_key_attachments: Vec<(String, String)> = match all_rows(
        &state.db,
        "SELECT id, team_id, cache_policy FROM api_keys \
         WHERE cache_policy IS NOT NULL AND revoked = false ORDER BY id",
    )
    .await
    {
        Ok(rows) => rows
            .iter()
            .filter(|k| reach.everything || reach.teams.contains(&k.string_("team_id")))
            .filter_map(|k| {
                k.opt_string("cache_policy")
                    .map(|name| (name, k.string_("id")))
            })
            .collect(),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let records = match store::list(&state.db).await {
        Ok(records) => records,
        Err(error) => {
            eprintln!("limit policies unavailable: {error}");
            return db_unavailable(&ctx.request_id);
        }
    };
    json_response(
        json!({
            "budgets": budgets,
            "limit_policies": limit_policies(
                &config,
                &records,
                &teams,
                &orgs,
                reach.everything,
                reach.everything,
            ),
            // The `budget` policy definitions with their attachments, for the
            // window editor and the pickers on the entity forms.
            "budget_policies": budget_policies(&records, &teams, &orgs, &config, reach.everything),
            "limit_policy_defaults": {
                "member": config.default_limit_policy_member,
                "member_budget": config.default_budget_policy_member,
            },
            "tool_access_policies": tool_access_policies(
                &records,
                &teams,
                &org_attachments,
                &user_attachments,
                &key_attachments,
                reach.everything,
            ),
            "tool_access_default": config.default_tool_access_policy,
            // The `cache` policies with the teams and keys that attach them.
            "cache_policies": cache_policies(
                &records,
                &teams,
                &cache_key_attachments,
                reach.everything,
            ),
            "guardrail_policies": guardrail_policies(&config, &teams),
            "roles": role_matrix(&config),
        }),
        &ctx.request_id,
    )
}

/// Every cache policy with the teams and keys that attach it (reach-filtered
/// by the caller), its active body, and — for all-scope readers — its
/// version records.
fn cache_policies(
    records: &[PolicyRecord],
    teams: &[Box<dyn RowLike>],
    keys: &[(String, String)],
    with_versions: bool,
) -> Vec<Value> {
    let kind = KIND_CACHE;
    let mut attachments: HashMap<&str, Vec<Value>> = records
        .iter()
        .filter(|record| record.kind == kind)
        .map(|record| (record.name.as_str(), Vec::new()))
        .collect();
    let mut attach = |name: &str, scope: &str, id: &str| {
        if let Some(list) = attachments.get_mut(name) {
            list.push(json!({"scope": scope, "id": id}));
        }
    };
    for team in teams {
        if let Some(name) = team.opt_string("cache_policy") {
            attach(&name, "team", &team.string_("id"));
        }
    }
    for (name, id) in keys {
        attach(name, "key", id);
    }
    records
        .iter()
        .filter(|record| record.kind == kind)
        .map(|record| {
            let mut view = json!({
                "id": record.id,
                "name": record.name,
                "description": record.description,
                "body": record.active.as_ref().map(|version| body_json(&version.body)),
                "attachments": attachments.remove(record.name.as_str()).unwrap_or_default(),
            });
            if with_versions {
                view["active"] = record.active.as_ref().map(version_json).into();
                view["draft"] = record.draft.as_ref().map(version_json).into();
                view["created_by"] = json!(record.created_by);
                view["created_at"] = ts_json(&record.created_at);
            }
            view
        })
        .collect()
}

/// Every tool-access policy with the entities that reference it by name:
/// org and team ceilings, user and key personal attachments, and the scope
/// default. The values are the active version's; a policy without one
/// enforces nothing and shows none. Version records are platform
/// administration and go to all-scope readers only, like the rate ones.
fn tool_access_policies(
    records: &[PolicyRecord],
    teams: &[Box<dyn RowLike>],
    orgs: &[(String, String)],
    users: &[(String, String)],
    keys: &[(String, String)],
    with_versions: bool,
) -> Vec<Value> {
    let mut attachments: HashMap<&str, Vec<Value>> = records
        .iter()
        .filter(|record| record.kind == KIND_TOOL_ACCESS)
        .map(|record| (record.name.as_str(), Vec::new()))
        .collect();
    let mut attach = |name: &str, scope: &str, id: &str| {
        if let Some(list) = attachments.get_mut(name) {
            list.push(json!({"scope": scope, "id": id}));
        }
    };
    for (name, id) in orgs {
        attach(name, "org", id);
    }
    for team in teams {
        if let Some(name) = team.opt_string("tool_policy") {
            attach(&name, "team", &team.string_("id"));
        }
    }
    for (name, id) in users {
        attach(name, "user", id);
    }
    for (name, id) in keys {
        attach(name, "key", id);
    }
    records
        .iter()
        .filter(|record| record.kind == KIND_TOOL_ACCESS)
        .map(|record| {
            let mut view = json!({
                "id": record.id,
                "name": record.name,
                "description": record.description,
                "body": record.active.as_ref().map(|version| body_json(&version.body)),
                "attachments": attachments.remove(record.name.as_str()).unwrap_or_default(),
            });
            if with_versions {
                view["active"] = record.active.as_ref().map(version_json).into();
                view["draft"] = record.draft.as_ref().map(version_json).into();
                view["created_by"] = json!(record.created_by);
                view["created_at"] = ts_json(&record.created_at);
            }
            view
        })
        .collect()
}

/// Every limit policy with the entities that reference it by name. The
/// attachment order is teams by id, then the scope defaults, then providers,
/// models, aliases, MCP servers and A2A agents in config order. The values
/// are the active version's; a policy without one enforces nothing and shows
/// none. Version records (who activated what, the pending draft) are platform
/// administration and go to all-scope readers only.
fn limit_policies(
    config: &DpConfig,
    records: &[PolicyRecord],
    teams: &[Box<dyn RowLike>],
    orgs: &[Box<dyn RowLike>],
    with_versions: bool,
    all_scope_reader: bool,
) -> Vec<Value> {
    let mut attachments: HashMap<&str, Vec<Value>> = records
        .iter()
        .filter(|record| record.kind == KIND_LIMIT)
        .map(|record| (record.name.as_str(), Vec::new()))
        .collect();
    let mut attach = |name: Option<String>, scope: &str, id: &str| {
        let Some(name) = name else { return };
        if let Some(list) = attachments.get_mut(name.as_str()) {
            list.push(json!({"scope": scope, "id": id}));
        }
    };
    for team in teams {
        let id = team.string_("id");
        attach(team.opt_string("limit_policy"), "team", &id);
        attach(team.opt_string("member_limit_policy"), "member", &id);
    }
    // The org ceiling is the outer boundary of the whole deployment, so its
    // attachment is a global decision: only an all-scope reader is told which
    // org names which policy. A team-scoped reader sees the policy
    // definitions (deployment-wide by design) but not that attachment.
    if all_scope_reader {
        for org in orgs {
            attach(org.opt_string("limit_policy"), "org", &org.string_("id"));
        }
    }
    attach(
        config.default_limit_policy_member.clone(),
        "default",
        "member",
    );
    for provider in &config.providers {
        attach(
            config.provider_limit_policies.get(&provider.id).cloned(),
            "provider",
            &provider.id,
        );
    }
    for name in &config.model_order {
        attach(
            config.model_limit_policies.get(name).cloned(),
            "model",
            name,
        );
    }
    // Aliases are dispatchable names of their own: a policy attached to one
    // caps the alias, not its targets.
    for name in &config.catalog_order {
        if config.model_order.contains(name) {
            continue;
        }
        attach(
            config.model_limit_policies.get(name).cloned(),
            "alias",
            name,
        );
    }
    for server in &config.mcp_server_detail {
        let id = server.get("id").and_then(Value::as_str).unwrap_or_default();
        attach(
            server
                .get("limit_policy")
                .and_then(Value::as_str)
                .map(str::to_owned),
            "mcp_server",
            id,
        );
    }
    for agent in &config.a2a_registry {
        attach(agent.limit_policy.clone(), "a2a_agent", &agent.id);
    }
    records
        .iter()
        .filter(|record| record.kind == KIND_LIMIT)
        .map(|record| {
            let active = record
                .active
                .as_ref()
                .and_then(|version| version.body.as_rate());
            let value = |pick: fn(&LimitBody) -> Option<i64>| active.and_then(pick);
            let mut view = json!({
                "id": record.id,
                "name": record.name,
                "description": record.description,
                "rpm": value(|b| b.rpm),
                "tpm": value(|b| b.tpm),
                "successful_rpm": value(|b| b.successful_rpm),
                "attachments": attachments.remove(record.name.as_str()).unwrap_or_default(),
            });
            if with_versions {
                view["active"] = record.active.as_ref().map(version_json).into();
                view["draft"] = record.draft.as_ref().map(version_json).into();
                view["created_by"] = json!(record.created_by);
                view["created_at"] = ts_json(&record.created_at);
            }
            view
        })
        .collect()
}

/// Every `budget` policy with the entities that reference it by name: teams
/// (their own and their members'), orgs, models/aliases and providers, plus
/// the active and draft versions' windows and the policy's `origin`.
///
/// `teams` is already reach-filtered; the org, model and provider
/// attachments are deployment-wide and listed for a global reader only, like
/// the rate policies' — a team-scoped reader never learns another org's id.
fn budget_policies(
    records: &[PolicyRecord],
    teams: &[Box<dyn RowLike>],
    orgs: &[Box<dyn RowLike>],
    config: &DpConfig,
    all_scope_reader: bool,
) -> Vec<Value> {
    let mut attachments: HashMap<&str, Vec<Value>> = records
        .iter()
        .filter(|record| record.kind == einfachllm_core::policy::KIND_BUDGET)
        .map(|record| (record.name.as_str(), Vec::new()))
        .collect();
    let mut attach = |name: Option<String>, scope: &str, id: &str| {
        let Some(name) = name else { return };
        if let Some(list) = attachments.get_mut(name.as_str()) {
            list.push(json!({"scope": scope, "id": id}));
        }
    };
    for team in teams {
        let id = team.string_("id");
        attach(team.opt_string("budget_policy"), "team", &id);
        attach(team.opt_string("member_budget_policy"), "member", &id);
    }
    if all_scope_reader {
        for org in orgs {
            attach(org.opt_string("budget_policy"), "org", &org.string_("id"));
        }
        let mut models: Vec<_> = config.model_budget_policies.iter().collect();
        models.sort();
        for (name, policy) in models {
            attach(Some(policy.clone()), "model", name);
        }
        let mut providers: Vec<_> = config.provider_budget_policies.iter().collect();
        providers.sort();
        for (id, policy) in providers {
            attach(Some(policy.clone()), "provider", id);
        }
    }
    records
        .iter()
        .filter(|record| record.kind == einfachllm_core::policy::KIND_BUDGET)
        .map(|record| {
            let windows = |version: Option<&VersionRecord>| {
                version
                    .and_then(|version| version.body.as_budget())
                    .map(|body| json!(body.windows))
                    .unwrap_or(Value::Null)
            };
            // Pending draft budgets and version actor records (created_by,
            // activated_by) are platform administration and go to all-scope
            // readers only, matching `limit_policies` and `tool_access_policies`.
            let mut view = json!({
                "id": record.id,
                "name": record.name,
                "description": record.description,
                "origin": record.origin,
                "windows": windows(record.active.as_ref()),
                "is_default": config.default_budget_policy_member.as_deref()
                    == Some(record.name.as_str()),
                "attachments": attachments.remove(record.name.as_str()).unwrap_or_default(),
            });
            if all_scope_reader {
                view["draft_windows"] = windows(record.draft.as_ref());
                view["active"] = record.active.as_ref().map(version_json).into();
                view["draft"] = record.draft.as_ref().map(version_json).into();
            }
            view
        })
        .collect()
}

/// The Budgets overview: one row per budgeted entity — org, team, team
/// member, model, provider — with every window it enforces, each with the
/// entity's own spend, share and reset instant, and where the budget comes
/// from (`attached` or the member `default`).
///
/// A reference that enforces nothing (`inactive`, `dangling`) still gets a
/// row with no windows, so an admin sees the budget they think applies does
/// not; `none` and `unlimited` get none. Member spend is one grouped read per
/// team and window. A failed spend read renders `spend: null`, never 0.
async fn budget_overview(
    db: &einfachllm_core::auth::Db,
    config: &DpConfig,
    teams: &[Box<dyn RowLike>],
    orgs: &[Box<dyn RowLike>],
    all_scope_reader: bool,
) -> Result<Vec<Value>, sqlx::Error> {
    use crate::budget_view::{
        collect_periods, grouped_member_spend, load_grouped_spend, load_members_spend,
        resolve_budget, scope_windows_from_grouped, window_json, GroupedScope, GroupedSpend,
        ResolvedBudget,
    };

    let now = Utc::now();
    let mut rows: Vec<Value> = Vec::new();
    fn row(
        level: &str,
        id: &str,
        name: &str,
        resolved: &ResolvedBudget<'_>,
        spend: &GroupedSpend,
        now: chrono::DateTime<Utc>,
    ) -> Option<Value> {
        if matches!(resolved.source, "none" | "unlimited") {
            return None;
        }
        let windows = match resolved.body {
            Some(body) => scope_windows_from_grouped(body, id, spend, now),
            None => Vec::new(),
        };
        Some(json!({
            "level": level,
            "id": id,
            "name": name,
            "policy": resolved.name,
            "source": resolved.source,
            "windows": windows,
        }))
    }

    let team_ids: Vec<String> = teams.iter().map(|t| t.string_("id")).collect();
    let org_ids: Vec<String> = orgs.iter().map(|o| o.string_("id")).collect();
    let mut model_policies: Vec<(&String, &String)> = config.model_budget_policies.iter().collect();
    model_policies.sort();
    let model_ids: Vec<String> = model_policies
        .iter()
        .map(|(name, _)| (**name).clone())
        .collect();
    let mut provider_policies: Vec<(&String, &String)> =
        config.provider_budget_policies.iter().collect();
    provider_policies.sort();
    let provider_ids: Vec<String> = provider_policies
        .iter()
        .map(|(id, _)| (**id).clone())
        .collect();

    // Resolve every visible budget once to learn which periods the grouped
    // reads must cover: one query per period instead of one per entity.
    let mut team_periods = std::collections::BTreeSet::new();
    let mut member_periods = std::collections::BTreeSet::new();
    let mut org_periods = std::collections::BTreeSet::new();
    let mut model_periods = std::collections::BTreeSet::new();
    let mut provider_periods = std::collections::BTreeSet::new();
    for team in teams {
        let reference = team.opt_string("budget_policy");
        let resolved = resolve_budget(reference.as_deref(), None, config);
        collect_periods(&resolved, &mut team_periods);
        let reference = team.opt_string("member_budget_policy");
        let resolved = resolve_budget(
            reference.as_deref(),
            config.default_budget_policy_member.as_deref(),
            config,
        );
        collect_periods(&resolved, &mut member_periods);
    }
    if all_scope_reader {
        for org in orgs {
            let reference = org.opt_string("budget_policy");
            let resolved = resolve_budget(reference.as_deref(), None, config);
            collect_periods(&resolved, &mut org_periods);
        }
        for (_, reference) in &model_policies {
            let resolved = resolve_budget(Some(reference.as_str()), None, config);
            collect_periods(&resolved, &mut model_periods);
        }
        for (_, reference) in &provider_policies {
            let resolved = resolve_budget(Some(reference.as_str()), None, config);
            collect_periods(&resolved, &mut provider_periods);
        }
    }

    let team_spend =
        load_grouped_spend(db, GroupedScope::Team, &team_ids, &team_periods, now).await;
    let member_spend = load_members_spend(db, &team_ids, &member_periods, now).await;
    let org_spend = if all_scope_reader {
        load_grouped_spend(db, GroupedScope::Org, &org_ids, &org_periods, now).await
    } else {
        GroupedSpend::new()
    };
    let model_spend = if all_scope_reader {
        load_grouped_spend(db, GroupedScope::Model, &model_ids, &model_periods, now).await
    } else {
        GroupedSpend::new()
    };
    let provider_spend = if all_scope_reader {
        load_grouped_spend(
            db,
            GroupedScope::Provider,
            &provider_ids,
            &provider_periods,
            now,
        )
        .await
    } else {
        GroupedSpend::new()
    };

    // Every membership of the listed teams, once.
    // team id -> (user id, email, user type)
    type Member = (String, Option<String>, Option<String>);
    let mut members: HashMap<String, Vec<Member>> = HashMap::new();
    if !team_ids.is_empty() {
        let placeholders = vec!["?"; team_ids.len()].join(", ");
        let binds: Vec<Val> = team_ids.iter().map(Val::str).collect();
        for m in dbx::all_rows_with(
            db,
            &format!(
                "SELECT m.team_id, m.user_id, u.email, u.type FROM team_membership m \
                 JOIN users u ON u.id = m.user_id WHERE m.team_id IN ({placeholders}) \
                 ORDER BY m.team_id, m.user_id"
            ),
            &binds,
        )
        .await?
        {
            members.entry(m.string_("team_id")).or_default().push((
                m.string_("user_id"),
                m.opt_string("email"),
                m.opt_string("type"),
            ));
        }
    }

    if all_scope_reader {
        for org in orgs {
            let id = org.string_("id");
            let reference = org.opt_string("budget_policy");
            let resolved = resolve_budget(reference.as_deref(), None, config);
            if let Some(out) = row("org", &id, &org.string_("name"), &resolved, &org_spend, now) {
                rows.push(out);
            }
        }
    }

    for team in teams {
        let id = team.string_("id");
        let team_name = team.string_("name");
        let own = team.opt_string("budget_policy");
        let resolved = resolve_budget(own.as_deref(), None, config);
        if let Some(out) = row("team", &id, &team_name, &resolved, &team_spend, now) {
            rows.push(out);
        }

        // Its members: the team's member budget, or the member default.
        let reference = team.opt_string("member_budget_policy");
        let resolved = resolve_budget(
            reference.as_deref(),
            config.default_budget_policy_member.as_deref(),
            config,
        );
        if matches!(resolved.source, "none" | "unlimited") {
            continue;
        }
        let mut by_window = Vec::new();
        for window in resolved
            .body
            .map(|b| b.windows.as_slice())
            .unwrap_or_default()
        {
            let Some(period) = cost::Period::parse(&window.period) else {
                continue;
            };
            by_window.push((window, period));
        }
        for (user, email, kind) in members.get(&id).into_iter().flatten() {
            let windows: Vec<Value> = by_window
                .iter()
                .map(|(window, period)| {
                    let spent = grouped_member_spend(&member_spend, *period, &id, user);
                    window_json(window.amount, *period, &window.period, spent, now)
                })
                .collect();
            rows.push(json!({
                "level": "member",
                "id": format!("{id}/{user}"),
                "name": email.clone().unwrap_or_else(|| user.clone()),
                "team_id": id,
                "team_name": team_name,
                "user_id": user,
                "service_user": kind.as_deref() == Some("service"),
                "policy": resolved.name,
                "source": resolved.source,
                "windows": windows,
            }));
        }
    }

    if all_scope_reader {
        for (name, reference) in &model_policies {
            let resolved = resolve_budget(Some(reference.as_str()), None, config);
            let name = name.as_str();
            if let Some(out) = row("model", name, name, &resolved, &model_spend, now) {
                rows.push(out);
            }
        }
        for (id, reference) in &provider_policies {
            let resolved = resolve_budget(Some(reference.as_str()), None, config);
            let id = id.as_str();
            if let Some(out) = row("provider", id, id, &resolved, &provider_spend, now) {
                rows.push(out);
            }
        }
    }
    Ok(rows)
}

/// `_guardrail_policies`: the content-guardrail policies from the live
/// snapshot, with the teams attached to each. Like the limit policies, the
/// definitions live in the config (`settings.guardrail_policies`) and are
/// edited on the Config page — this is a read view only. A step's
/// `api_key` never leaves the gateway; a `has_api_key` flag stands in, the
/// same treatment the provider views give credentials.
fn guardrail_policies(config: &DpConfig, teams: &[Box<dyn RowLike>]) -> Vec<Value> {
    let mut attachments: HashMap<String, Vec<Value>> = config
        .guardrail_runtime
        .keys()
        .map(|name| (name.clone(), Vec::new()))
        .collect();
    for team in teams {
        let Some(name) = team.opt_string("guardrail_policy") else {
            continue;
        };
        if let Some(list) = attachments.get_mut(&name) {
            list.push(json!({"scope": "team", "id": team.string_("id")}));
        }
    }
    config
        .guardrail_runtime
        .iter()
        .map(|(name, snapshot)| {
            json!({
                "name": name,
                "is_default": config.default_guardrail_policy.as_deref() == Some(name.as_str()),
                "steps": snapshot
                    .steps
                    .iter()
                    .map(|s| {
                        json!({
                            "type": s.kind,
                            "mode": s.mode,
                            "entities": s.entities,
                            "patterns": s.patterns,
                            "terms": s.terms,
                            "language": s.language,
                            "score_threshold": s.score_threshold,
                            "endpoint": s.endpoint,
                            "has_api_key": s.api_key.is_some(),
                        })
                    })
                    .collect::<Vec<_>>(),
                "attachments": attachments.get(name).cloned().unwrap_or_default(),
            })
        })
        .collect()
}

/// `_role_matrix`: the builtin grants plus `settings.custom_roles`, which
/// override a builtin of the same name.
fn role_matrix(config: &DpConfig) -> Value {
    let mut matrix = serde_json::Map::new();
    for role in ["admin", "finops", "team_admin", "auditor", "member"] {
        let Some(grants) = rbac::grants_for_role(role, &Vec::new()) else {
            continue;
        };
        let rendered: serde_json::Map<String, Value> = grants
            .iter()
            .map(|(permission, scope)| {
                (
                    permission.value().to_owned(),
                    Value::String(scope_name(*scope).to_owned()),
                )
            })
            .collect();
        matrix.insert(role.to_owned(), Value::Object(rendered));
    }
    // A custom role replaces a builtin of the same name, exactly as
    // `_role_matrix`'s second pass overwrites the first's entry. The grants
    // are already `{permission: scope}` strings — the loader validated them
    // before the snapshot was exported.
    for (name, grants) in &config.custom_roles {
        matrix.insert(name.clone(), grants.clone());
    }
    Value::Object(matrix)
}

fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::All => "all",
        Scope::Team => "team",
        Scope::Own => "own",
    }
}

// The limit-policy write surface behind the Policies page.
//
// The logic lives in [`einfachllm_core::policy`]; this module is the HTTP
// shell — authenticate, authorize, validate, call the store and, for every
// change the request path sees (a new name, an activation, a deactivation,
// the defaults), refresh the serving snapshot so it bites immediately and
// every peer pod hears about it.

/// The dimensions the rate unify removed, and what replaced them.
///
/// A client written against an older release still sends them; `deny_unknown_fields`
/// would answer the generic "invalid request body", which names nothing. The
/// refusal here says the counter is `rpm` now.
const REMOVED_RATE_FIELDS: &[(&str, &str)] = &[
    (
        "mcp_rpm",
        "mcp_rpm was removed: rpm counts every metered request — /v1 requests, \
         MCP tool calls and A2A sends — so set rpm instead",
    ),
    (
        "a2a_rpm",
        "a2a_rpm was removed: rpm counts every metered request — /v1 requests, \
         MCP tool calls and A2A sends — so set rpm instead",
    ),
];

/// The 422 detail for a body naming a removed dimension, if it names one.
fn removed_dimension(ctx: &crate::admin_write::WriteCtx) -> Option<Response> {
    let body: Value = serde_json::from_slice(&ctx.body).ok()?;
    let object = body.as_object()?;
    let (_, detail) = REMOVED_RATE_FIELDS
        .iter()
        .find(|(field, _)| object.contains_key(*field))?;
    Some(ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, detail))
}

/// A version body as a request carries it. Strict, unlike the stored form,
/// which still reads bodies an older binary wrote. `kind` selects the body
/// shape: absent or `rate` = the rate ceilings, `tool_access` = the pattern
/// sections. The store re-checks the kind against the policy being edited.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BodyRequest {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    rpm: Option<i64>,
    #[serde(default)]
    tpm: Option<i64>,
    #[serde(default)]
    successful_rpm: Option<i64>,
    #[serde(default)]
    cost: Option<f64>,
    #[serde(default)]
    period: Option<String>,
    #[serde(default)]
    servers: Option<PatternSection>,
    #[serde(default)]
    tools: Option<PatternSection>,
    #[serde(default)]
    llm_tools: Option<PatternSection>,
    #[serde(default)]
    skills: Option<PatternSection>,
    #[serde(default)]
    llm_tool_mode: Option<einfachllm_core::policy::tool_access::LlmToolMode>,
    #[serde(default)]
    arg_rules: Vec<einfachllm_core::policy::tool_access::ToolArgRule>,
    /// The money windows of a `budget` policy.
    #[serde(default)]
    windows: Option<Vec<einfachllm_core::policy::budget::BudgetWindow>>,
    /// The fields of a `cache` policy.
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[serde(default)]
    max_entries: Option<i64>,
    #[serde(default)]
    share: Option<einfachllm_core::policy::cache::Share>,
}

impl BodyRequest {
    /// The body this request carries, or the detail the 422 names. A
    /// `tool_access` body must not carry rate dimensions and vice versa —
    /// a mixed body is a typo, not a policy.
    fn body(&self) -> Result<PolicyBody, String> {
        let rate_fields = [
            self.rpm.is_some(),
            self.tpm.is_some(),
            self.successful_rpm.is_some(),
            self.cost.is_some(),
            self.period.is_some(),
        ];
        let has_rate = rate_fields.into_iter().any(|set| set);
        let has_tool_access = self.servers.is_some()
            || self.tools.is_some()
            || self.llm_tools.is_some()
            || self.skills.is_some()
            || self.llm_tool_mode.is_some()
            || !self.arg_rules.is_empty();
        let has_cache =
            self.ttl_seconds.is_some() || self.max_entries.is_some() || self.share.is_some();
        if has_cache && self.kind.as_deref() != Some(KIND_CACHE) {
            return Err(
                "ttl_seconds, max_entries and share belong to a cache policy: set kind to cache"
                    .to_owned(),
            );
        }
        match self.kind.as_deref() {
            Some(KIND_CACHE) => {
                if has_rate || has_tool_access || self.windows.is_some() {
                    return Err(
                        "a cache policy carries ttl_seconds, max_entries and share only".to_owned(),
                    );
                }
                let (Some(ttl_seconds), Some(max_entries)) = (self.ttl_seconds, self.max_entries)
                else {
                    return Err("a cache policy needs ttl_seconds and max_entries".to_owned());
                };
                Ok(PolicyBody::Cache(
                    einfachllm_core::policy::cache::CacheBody {
                        ttl_seconds,
                        max_entries,
                        share: self.share.unwrap_or_default(),
                    },
                ))
            }
            Some(einfachllm_core::policy::KIND_BUDGET) => {
                if has_rate || has_tool_access {
                    return Err(
                        "a budget policy carries money windows, not rate ceilings or \
                         servers/tools sections"
                            .to_owned(),
                    );
                }
                Ok(PolicyBody::Budget(
                    einfachllm_core::policy::budget::BudgetBody {
                        windows: self.windows.clone().unwrap_or_default(),
                    },
                ))
            }
            Some(KIND_TOOL_ACCESS) => {
                if self.windows.is_some() {
                    return Err("a tool_access policy carries no money windows".to_owned());
                }
                if has_rate {
                    return Err(
                        "a tool_access policy carries servers/tools sections, not rate ceilings"
                            .to_owned(),
                    );
                }
                Ok(PolicyBody::ToolAccess(ToolAccessBody {
                    servers: self.servers.clone(),
                    tools: self.tools.clone(),
                    llm_tools: self.llm_tools.clone(),
                    skills: self.skills.clone(),
                    llm_tool_mode: self.llm_tool_mode,
                    arg_rules: self.arg_rules.clone(),
                }))
            }
            Some(KIND_LIMIT) | None => {
                if has_tool_access {
                    return Err(
                        "a rate policy carries rpm/tpm ceilings, not servers/tools sections"
                            .to_owned(),
                    );
                }
                // Money moved out of the rate kind: a `cost` window is a
                // `budget` policy now, so the two never disagree about a
                // ceiling again.
                if let Some(field) = [
                    ("cost", self.cost.is_some()),
                    ("period", self.period.is_some()),
                ]
                .into_iter()
                .find_map(|(field, set)| set.then_some(field))
                {
                    return Err(format!(
                        "{field} was removed from rate policies: money ceilings are budget \
                         policies — create one with kind budget and windows \
                         [{{amount, period}}]"
                    ));
                }
                if self.windows.is_some() {
                    return Err("windows belong to a budget policy: set kind to budget".to_owned());
                }
                Ok(PolicyBody::Rate(LimitBody {
                    rpm: self.rpm,
                    tpm: self.tpm,
                    successful_rpm: self.successful_rpm,
                }))
            }
            Some(other) => Err(format!(
                "unknown policy kind {}: one of rate, budget, tool_access, cache",
                einfachllm_core::textfmt::quote(other)
            )),
        }
    }
}

/// The request body of `POST /admin/api/policies`: the version body plus the
/// identity fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePolicyRequest {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    rpm: Option<i64>,
    #[serde(default)]
    tpm: Option<i64>,
    #[serde(default)]
    successful_rpm: Option<i64>,
    #[serde(default)]
    cost: Option<f64>,
    #[serde(default)]
    period: Option<String>,
    #[serde(default)]
    servers: Option<PatternSection>,
    #[serde(default)]
    tools: Option<PatternSection>,
    #[serde(default)]
    llm_tools: Option<PatternSection>,
    #[serde(default)]
    skills: Option<PatternSection>,
    #[serde(default)]
    llm_tool_mode: Option<einfachllm_core::policy::tool_access::LlmToolMode>,
    #[serde(default)]
    arg_rules: Vec<einfachllm_core::policy::tool_access::ToolArgRule>,
    #[serde(default)]
    windows: Option<Vec<einfachllm_core::policy::budget::BudgetWindow>>,
    /// The fields of a `cache` policy.
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[serde(default)]
    max_entries: Option<i64>,
    #[serde(default)]
    share: Option<einfachllm_core::policy::cache::Share>,
}

impl CreatePolicyRequest {
    fn body(&self) -> Result<PolicyBody, String> {
        let draft = BodyRequest {
            kind: self.kind.clone(),
            rpm: self.rpm,
            tpm: self.tpm,
            successful_rpm: self.successful_rpm,
            cost: self.cost,
            period: self.period.clone(),
            servers: self.servers.clone(),
            tools: self.tools.clone(),
            llm_tools: self.llm_tools.clone(),
            skills: self.skills.clone(),
            llm_tool_mode: self.llm_tool_mode,
            arg_rules: self.arg_rules.clone(),
            windows: self.windows.clone(),
            ttl_seconds: self.ttl_seconds,
            max_entries: self.max_entries,
            share: self.share,
        };
        draft.body()
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ActivateRequest {
    #[serde(default)]
    version: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ImpactQuery {
    #[serde(default)]
    version: Option<i64>,
}

/// `PUT /admin/api/policies/defaults`.
///
/// Every field is a [`Patch`]: absent keeps the stored default, an explicit
/// `null` clears it. A client that edits one default therefore writes only
/// that one — the page's three default controls each send their own field
/// and nothing else, so saving the budget default can never rewrite the
/// rate default (which is what the old all-fields-required body did).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultsRequest {
    /// Retired: keys carry no limits (D4). A value is refused; `null` (what
    /// an older client sends) is accepted and ignored.
    #[serde(default, deserialize_with = "present")]
    key: Patch<String>,
    #[serde(default, deserialize_with = "present")]
    member: Patch<String>,
    #[serde(default, deserialize_with = "present")]
    member_budget: Patch<String>,
}

/// `PUT /admin/api/policies/tool-access-default`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolAccessDefaultRequest {
    policy: Option<String>,
}

fn status_for(error: &PolicyError) -> StatusCode {
    match error {
        PolicyError::Db(_) => StatusCode::BAD_GATEWAY,
        PolicyError::NotFound(_) => StatusCode::NOT_FOUND,
        PolicyError::Conflict(_) => StatusCode::CONFLICT,
        PolicyError::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

fn error_response(ctx: &WriteCtx, error: PolicyError) -> Response {
    if matches!(error, PolicyError::Db(_)) {
        eprintln!("policy write failed: {error}");
        return db_unavailable(&ctx.request_id);
    }
    ctx.detail(status_for(&error), &error.to_string())
}

fn ts_json(raw: &str) -> Value {
    match crate::admin_write::parse_stored_ts(raw) {
        Some((ts, _)) => Value::String(utc_timestamp(ts)),
        // A stored timestamp this build cannot parse is shown verbatim rather
        // than silently dropped: the row exists, and the operator can see it.
        None if raw.is_empty() => Value::Null,
        None => Value::String(raw.to_owned()),
    }
}

fn body_json(body: &PolicyBody) -> Value {
    match body {
        PolicyBody::Rate(body) => json!({
            "rpm": body.rpm,
            "tpm": body.tpm,
            "successful_rpm": body.successful_rpm,
        }),
        PolicyBody::Budget(body) => serde_json::to_value(body).expect("a BudgetBody serializes"),
        PolicyBody::ToolAccess(body) => {
            serde_json::to_value(body).expect("a ToolAccessBody serializes")
        }
        PolicyBody::Cache(body) => serde_json::to_value(body).expect("a CacheBody serializes"),
    }
}

fn version_json(version: &VersionRecord) -> Value {
    json!({
        "version": version.version,
        "status": version.status,
        "body": body_json(&version.body),
        "hash": version.hash,
        "parent_version": version.parent_version,
        "created_by": version.created_by,
        "created_at": ts_json(&version.created_at),
        "activated_by": version.activated_by,
        "activated_at": version.activated_at.as_deref().map(ts_json),
    })
}

fn policy_json(policy: &PolicyRecord) -> Value {
    json!({
        "id": policy.id,
        "kind": policy.kind,
        "name": policy.name,
        "description": policy.description,
        "origin": policy.origin,
        "created_by": policy.created_by,
        "created_at": ts_json(&policy.created_at),
        "active": policy.active.as_ref().map(version_json),
        "draft": policy.draft.as_ref().map(version_json),
    })
}

/// `GET /admin/api/policies/{id}` — the policy with its versions, oldest
/// first, so the SPA can render history and diff a draft against the active
/// version.
pub async fn get_authored_policy(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let ctx = match crate::admin_api::require(
        &state,
        &headers,
        "/admin/api/policies/{id}",
        Permission::PoliciesRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(denied) = require_all_scope_read(&ctx) {
        return denied;
    }
    match store::get(&state.db, &id).await {
        Ok((policy, versions)) => crate::admin_api::json_response(
            json!({
                "policy": policy_json(&policy),
                "versions": versions.iter().map(version_json).collect::<Vec<_>>(),
            }),
            &ctx.request_id,
        ),
        Err(error) => authored_error(&ctx, error),
    }
}

/// A policy's version history and impact preview are platform
/// administration: the preview names every team's keys and their traffic. A
/// team-scoped `policies:read` grant therefore reads neither.
fn require_all_scope_read(ctx: &crate::admin_api::AdminCtx) -> Option<Response> {
    if ctx.principal.reach(Permission::PoliciesRead).everything {
        return None;
    }
    Some(einfachllm_core::errors::detail_response(
        StatusCode::FORBIDDEN,
        "policy versions and impact require all-scope policies:read",
        &ctx.request_id,
    ))
}

/// For the read handlers, which have no `WriteCtx`: the same mapping, with the
/// request id they already carry.
fn authored_error(ctx: &crate::admin_api::AdminCtx, error: PolicyError) -> Response {
    if matches!(error, PolicyError::Db(_)) {
        eprintln!("policy read failed: {error}");
        return db_unavailable(&ctx.request_id);
    }
    einfachllm_core::errors::detail_response(
        status_for(&error),
        &error.to_string(),
        &ctx.request_id,
    )
}

/// `POST /admin/api/policies` — create a policy with its first draft. The
/// name is referenceable at once (a draft-only policy enforces nothing), so
/// the snapshot is refreshed.
pub async fn create_policy(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(refusal) = removed_dimension(&ctx) {
        return refusal;
    }
    let Ok(request) = ctx.parse::<CreatePolicyRequest>() else {
        return invalid_body(&ctx);
    };
    if let Err(detail) = validate_name(&request.name) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let body = match request.body() {
        Ok(body) => body,
        Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let id = match &body {
        PolicyBody::Rate(_) => einfachllm_core::policy::policy_id(&request.name),
        PolicyBody::Budget(_) => einfachllm_core::policy::budget_policy_id(&request.name),
        PolicyBody::ToolAccess(_) => einfachllm_core::policy::tool_access_policy_id(&request.name),
        PolicyBody::Cache(_) => {
            if let Err(detail) = einfachllm_core::policy::cache::validate_cache_name(&request.name)
            {
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
            einfachllm_core::policy::cache_policy_id(&request.name)
        }
    };
    let description = request
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    let actor = ctx.principal.actor();
    let new = store::NewPolicy {
        id: &id,
        name: &request.name,
        description,
        body: &body,
        actor: &actor,
    };
    match store::create(&state.db, new, Utc::now()).await {
        Ok(policy) => {
            crate::reload::reload_from_database(&state, true, true).await;
            ctx.audit(&state, "policy.create", &policy.id, None);
            let mut out = policy_json(&policy);
            attach_warnings(&state, &body, &mut out);
            ctx.created(out)
        }
        Err(error) => error_response(&ctx, error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomBudgetRequest {
    amount: f64,
    period: String,
}

/// `POST /admin/api/policies/budget-custom` — the budget pickers' "Custom
/// amount…": find or create the `origin = 'custom'` budget policy for one
/// amount and period, active at once, and return its name to attach.
///
/// Content-addressed like the import's (`budget-500-calendar_month`), so the
/// same amount picked on two teams lands on one policy instead of a sprawl of
/// copies; each attachment still keeps its own spend (D2). A policy of that
/// name with other content keeps it, and this one gets a hash suffix. 201
/// when it was created, 200 when an existing one was reused.
pub async fn create_custom_budget(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(request) = ctx.parse::<CustomBudgetRequest>() else {
        return invalid_body(&ctx);
    };
    let windows = vec![einfachllm_core::policy::budget::BudgetWindow {
        amount: request.amount,
        period: request.period,
    }];
    let actor = ctx.principal.actor();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let found = einfachllm_core::policy::budget_seed::find_or_create(
        &mut tx,
        &windows,
        einfachllm_core::policy::budget_seed::ORIGIN_CUSTOM,
        "Custom amount",
        &actor,
        Utc::now(),
    )
    .await;
    let (name, _, created) = match found {
        Ok(found) => found,
        Err(error) => {
            tx.rollback().await;
            return error_response(&ctx, error);
        }
    };
    if tx.commit().await.is_err() {
        return db_unavailable(&ctx.request_id);
    }
    crate::reload::reload_from_database(&state, true, true).await;
    let policy = match store::list(&state.db).await {
        Ok(records) => records.into_iter().find(|record| record.name == name),
        Err(_) => return db_unavailable(&ctx.request_id),
    };
    let Some(policy) = policy else {
        return db_unavailable(&ctx.request_id);
    };
    if created {
        ctx.audit(&state, "policy.create", &policy.id, None);
    }
    let mut out = policy_json(&policy);
    out["created"] = json!(created);
    if created {
        ctx.created(out)
    } else {
        ctx.json(out)
    }
}

/// The write-time warnings of a tool_access body: patterns that match no
/// known catalog entry. Servers can be added later, so these are warnings
/// in the response, never an error. Rate bodies carry none here; the inert
/// attachments of a rate policy are reported by the impact preview
/// (`policy_impact`), which is where an admin audits who a policy binds.
fn attach_warnings(state: &AppState, body: &PolicyBody, out: &mut Value) {
    let PolicyBody::ToolAccess(body) = body else {
        return;
    };
    let config = state.current_config();
    let catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
    let entries: Vec<(String, String)> = catalog
        .servers
        .iter()
        .flat_map(|(server, tools)| tools.keys().map(move |name| (server.clone(), name.clone())))
        .collect();
    let warnings = tool_access::unmatched_patterns(body, &config.mcp_servers, &entries);
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
}

/// `PUT /admin/api/policies/{id}/draft` — create or update the single draft.
pub async fn save_draft(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(refusal) = removed_dimension(&ctx) {
        return refusal;
    }
    let Ok(request) = ctx.parse::<BodyRequest>() else {
        return invalid_body(&ctx);
    };
    let body = match request.body() {
        Ok(body) => body,
        Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    match store::save_draft(
        &state.db,
        &id,
        &body,
        ctx.principal.actor().as_str(),
        Utc::now(),
    )
    .await
    {
        Ok(version) => {
            ctx.audit(&state, "policy.draft", &id, None);
            let mut out = json!({"policy_id": id, "version": version_json(&version)});
            attach_warnings(&state, &body, &mut out);
            ctx.json(out)
        }
        Err(error) => error_response(&ctx, error),
    }
}

/// `POST /admin/api/policies/{id}/activate` — swap the active version and
/// refresh the serving snapshot cluster-wide. An optional `version` activates
/// a historical one (a rollback).
pub async fn activate_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let request = match ctx.parse_optional::<ActivateRequest>() {
        Ok(request) => request,
        Err(()) => return invalid_body(&ctx),
    };
    // Publishing is an attach in disguise: a new version can make an
    // existing attachment enforce nothing at its scope. Judge the version
    // about to go live against every entity that names the policy, refuse
    // it when one would be wholly inert, and return the partial losses as
    // warnings.
    let fit_warnings = match activation_fit(&state, &id, request.version).await {
        Ok(warnings) => warnings,
        Err(resp) => return resp.into_response(&ctx),
    };
    let activated = match store::activate(
        &state.db,
        &id,
        request.version,
        ctx.principal.actor().as_str(),
        Utc::now(),
    )
    .await
    {
        Ok(version) => version,
        Err(error) => return error_response(&ctx, error),
    };
    // The activation is committed; refresh the snapshot the request path
    // reads. A failed reload keeps the old snapshot and says so — the policy
    // is active in the database and the next reload will pick it up.
    crate::reload::reload_from_database(&state, true, true).await;
    ctx.audit(&state, "policy.activate", &id, None);
    let mut out = json!({"policy_id": id, "activated": version_json(&activated)});
    attach_warnings(&state, &activated.body, &mut out);
    if !fit_warnings.is_empty() {
        out["warnings"] = json!(fit_warnings);
    }
    ctx.json(out)
}

/// Why an activation is refused before anything is written.
enum ActivationRefusal {
    Policy(PolicyError),
    Db,
    Inert(String),
}

impl ActivationRefusal {
    fn into_response(self, ctx: &WriteCtx) -> Response {
        match self {
            ActivationRefusal::Policy(error) => error_response(ctx, error),
            ActivationRefusal::Db => ctx.db_error(),
            ActivationRefusal::Inert(message) => {
                ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &message)
            }
        }
    }
}

/// The dimension fit of the version an activation would publish, against
/// every current attachment of the policy (`impact_rows`) and the scope
/// defaults that name it. `Ok` carries the warnings for dimensions some
/// scope ignores; `Err(Inert)` names the first attachment the version would
/// leave enforcing nothing.
async fn activation_fit(
    state: &Arc<AppState>,
    id: &str,
    version: Option<i64>,
) -> Result<Vec<String>, ActivationRefusal> {
    let (policy, versions) = store::get(&state.db, id)
        .await
        .map_err(ActivationRefusal::Policy)?;
    let target = match version {
        Some(number) => versions.iter().find(|v| v.version == number),
        None => policy.draft.as_ref(),
    };
    // A missing version is `store::activate`'s refusal to give.
    let Some(version) = target else {
        return Ok(Vec::new());
    };
    let config = state.current_config();
    let body = match &version.body {
        PolicyBody::Rate(body) => body,
        PolicyBody::Budget(body) => {
            return activation_fit_budget(state, &config, &policy.name, body).await
        }
        // Tool-access and cache bodies carry no per-scope window dimensions.
        PolicyBody::ToolAccess(_) | PolicyBody::Cache(_) => return Ok(Vec::new()),
    };
    let (rows, _) = impact_rows(state, &config, &policy.name)
        .await
        .map_err(|_| ActivationRefusal::Db)?;
    let mut scopes: Vec<(String, &str)> = rows
        .iter()
        .map(|row| (format!("{} {}", row.scope, quote(&row.id)), row.scope))
        .collect();
    if config.default_limit_policy_member.as_deref() == Some(policy.name.as_str()) {
        scopes.push(("the member default".to_owned(), "member"));
    }
    let mut warnings = Vec::new();
    for (entity, scope) in scopes {
        let Some(scope) = einfachllm_core::policy::scopes::AttachScope::from_impact_scope(scope)
        else {
            continue;
        };
        match einfachllm_core::policy::scopes::check_attachment(&policy.name, body, scope) {
            Ok(extra) => warnings.extend(extra.into_iter().map(|w| format!("{entity}: {w}"))),
            Err(message) => {
                return Err(ActivationRefusal::Inert(format!(
                    "{entity}: {message} (or detach it there before activating this version)"
                )))
            }
        }
    }
    Ok(warnings)
}

/// A budget version's scope-window fit: every attachment that names the policy
/// must be able to measure every window the body declares (`session` and
/// `lifetime` are caller-side only, never on a model or provider). An
/// attachment where a window is not measurable refuses the activation.
async fn activation_fit_budget(
    state: &Arc<AppState>,
    config: &DpConfig,
    name: &str,
    body: &einfachllm_core::policy::budget::BudgetBody,
) -> Result<Vec<String>, ActivationRefusal> {
    let mut checks: Vec<(String, &'static str)> = Vec::new();
    if config.default_budget_policy_member.as_deref() == Some(name) {
        checks.push(("the member default".to_owned(), "member"));
    }
    {
        let mut tx = dbx::begin(&state.db)
            .await
            .map_err(|_| ActivationRefusal::Db)?;
        let teams = tx
            .fetch_all(
                "SELECT id, budget_policy, member_budget_policy FROM teams \
                 WHERE budget_policy = ? OR member_budget_policy = ? ORDER BY id",
                &[Val::str(name), Val::str(name)],
            )
            .await
            .map_err(|_| ActivationRefusal::Db)?;
        for row in &teams {
            let id = row.string_("id");
            if row.opt_string("budget_policy").as_deref() == Some(name) {
                checks.push((format!("team {}", quote(&id)), "team"));
            }
            if row.opt_string("member_budget_policy").as_deref() == Some(name) {
                checks.push((format!("team {} members", quote(&id)), "member"));
            }
        }
        let orgs = tx
            .fetch_all(
                "SELECT id FROM organizations WHERE budget_policy = ? ORDER BY id",
                &[Val::str(name)],
            )
            .await
            .map_err(|_| ActivationRefusal::Db)?;
        for row in &orgs {
            checks.push((format!("org {}", quote(&row.string_("id"))), "org"));
        }
        tx.rollback().await;
    }
    let mut models: Vec<(&String, &String)> = config.model_budget_policies.iter().collect();
    models.sort();
    for (model, reference) in models {
        if reference.as_str() == name {
            checks.push((format!("model {}", quote(model)), "model"));
        }
    }
    let mut providers: Vec<(&String, &String)> = config.provider_budget_policies.iter().collect();
    providers.sort();
    for (provider, reference) in providers {
        if reference.as_str() == name {
            checks.push((format!("provider {}", quote(provider)), "provider"));
        }
    }
    for (entity, scope) in checks {
        if let Err(message) = einfachllm_core::policy::budget::validate_for_scope(body, scope) {
            return Err(ActivationRefusal::Inert(format!(
                "{entity}: {message} (or detach it there before activating this version)"
            )));
        }
    }
    Ok(Vec::new())
}

/// `POST /admin/api/policies/{id}/deactivate` — take the active version out
/// of service without deleting it. Entities keep their reference, which
/// enforces nothing until a version is active again.
pub async fn deactivate_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    match store::deactivate(&state.db, &id, ctx.principal.actor().as_str(), Utc::now()).await {
        Ok(()) => {
            crate::reload::reload_from_database(&state, true, true).await;
            ctx.audit(&state, "policy.deactivate", &id, None);
            ctx.json(json!({"policy_id": id, "status": "deactivated"}))
        }
        Err(error) => error_response(&ctx, error),
    }
}

/// `DELETE /admin/api/policies/{id}` — remove a policy and every version of
/// it. policies:write is all-scope only (the role matrix grants no
/// narrower scope), so the refusal below may name any team or org.
///
/// Refused with a 409 naming the entities while anything still references
/// the policy — a team, org, user or key, a scope default, or a model,
/// alias, provider, MCP server or A2A agent of the published metadata — so
/// no reference is left dangling. An unpublished metadata draft is not
/// searched; its publish validates the name and fails if it is gone.
pub async fn delete_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let (policy, _) = match store::get(&state.db, &id).await {
        Ok(found) => found,
        Err(error) => return error_response(&ctx, error),
    };
    let config = state.current_config();
    let mut used = match store::references(&state.db, &policy.name).await {
        Ok(found) => found,
        Err(error) => return error_response(&ctx, error),
    };
    used.extend(metadata_references(&config, &policy.name));
    if !used.is_empty() {
        return ctx.detail(
            StatusCode::CONFLICT,
            &store::in_use_message(&policy.name, &used),
        );
    }
    match store::delete(&state.db, &id).await {
        Ok(deleted) => {
            crate::reload::reload_from_database(&state, true, true).await;
            ctx.audit(&state, "policy.delete", &deleted.id, None);
            ctx.json(json!({"policy_id": deleted.id, "name": deleted.name, "deleted": true}))
        }
        Err(error) => error_response(&ctx, error),
    }
}

/// The published metadata records that name `policy`: model and alias,
/// provider, MCP server and A2A agent references (rate and budget kinds).
fn metadata_references(config: &DpConfig, policy: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (label, map) in [
        ("model", &config.model_limit_policies),
        ("model", &config.model_budget_policies),
        ("provider", &config.provider_limit_policies),
        ("provider", &config.provider_budget_policies),
    ] {
        let mut ids: Vec<&String> = map
            .iter()
            .filter(|(_, name)| name.as_str() == policy)
            .map(|(id, _)| id)
            .collect();
        ids.sort();
        found.extend(ids.into_iter().map(|id| format!("{label} {id}")));
    }
    for server in &config.mcp_server_detail {
        if server.get("limit_policy").and_then(Value::as_str) == Some(policy) {
            let id = server.get("id").and_then(Value::as_str).unwrap_or_default();
            found.push(format!("MCP server {id}"));
        }
    }
    for agent in &config.a2a_registry {
        if agent.limit_policy.as_deref() == Some(policy) {
            found.push(format!("A2A agent {}", agent.id));
        }
    }
    found
}

/// `PUT /admin/api/policies/defaults` — the policy every key and every team
/// member without an attachment of its own inherits. Each field is a patch:
/// an absent field keeps the stored default, an explicit `null` clears it.
pub async fn set_defaults(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(request) = ctx.parse::<DefaultsRequest>() else {
        return invalid_body(&ctx);
    };
    // An explicit `null` on the retired field stays accepted (what an older
    // client sends); naming a policy there is still refused.
    if matches!(request.key, Some(Some(_))) {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the key default was removed: a key carries no limits — set the member \
             default instead",
        );
    }
    // A body that names neither field changes nothing: answer with the stored
    // pair without a write, a revision bump, a reload or an audit row.
    if request.member.is_none() && request.member_budget.is_none() {
        return match store::defaults(&state.db).await {
            Ok(stored) => {
                ctx.json(json!({"member": stored.member, "member_budget": stored.member_budget}))
            }
            Err(error) => error_response(&ctx, error),
        };
    }
    // Write only the fields the request carried, each scope as its own row:
    // no read-then-replace of the pair, so two admins saving different
    // defaults at once cannot overwrite each other.
    match store::patch_defaults(&state.db, request.member, request.member_budget).await {
        Ok(stored) => {
            crate::reload::reload_from_database(&state, true, true).await;
            ctx.audit(&state, "policy.defaults", "defaults", None);
            ctx.json(json!({"member": stored.member, "member_budget": stored.member_budget}))
        }
        Err(error) => error_response(&ctx, error),
    }
}

/// `PUT /admin/api/policies/tool-access-default` — the tool_access policy a
/// caller without a key or user attachment of its own inherits. `null`
/// clears it. A separate scope from the rate defaults, so writing one never
/// disturbs the other.
pub async fn set_tool_access_default(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::PoliciesWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(request) = ctx.parse::<ToolAccessDefaultRequest>() else {
        return invalid_body(&ctx);
    };
    match store::set_tool_access_default(&state.db, request.policy.as_deref()).await {
        Ok(stored) => {
            crate::reload::reload_from_database(&state, true, true).await;
            ctx.audit(&state, "policy.defaults", "tool-access-default", None);
            ctx.json(json!({"policy": stored}))
        }
        Err(error) => error_response(&ctx, error),
    }
}

/// One entity a policy applies to, what it enforces besides the policy and
/// how busy it is — the activation's impact preview. Counts are the last
/// minute from the usage rows, not a live bucket read: the buckets are the
/// limiter's business and a second source of truth here would drift.
struct AttachmentImpact {
    scope: &'static str,
    id: String,
    name: Option<String>,
    current: Value,
    requests_last_minute: Option<i64>,
}

/// The most keys the preview lists one by one; `keys_total` says how many
/// reference the policy in all.
const IMPACT_KEY_LIMIT: i64 = 200;

/// `GET /admin/api/policies/{id}/impact?version=` — who the version would
/// bind (every entity referencing the policy, plus the scope defaults that
/// name it), and what they see today.
pub async fn policy_impact(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<ImpactQuery>,
) -> Response {
    let ctx = match crate::admin_api::require(
        &state,
        &headers,
        "/admin/api/policies/{id}/impact",
        Permission::PoliciesRead,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(denied) = require_all_scope_read(&ctx) {
        return denied;
    }
    let (policy, versions) = match store::get(&state.db, &id).await {
        Ok(found) => found,
        Err(error) => return authored_error(&ctx, error),
    };
    let version = match query.version {
        Some(number) => versions.iter().find(|v| v.version == number),
        None => policy.draft.as_ref().or(policy.active.as_ref()),
    };
    let Some(version) = version else {
        return authored_error(
            &ctx,
            PolicyError::NotFound(format!("policy {id} has no version to preview")),
        );
    };
    let config = state.current_config();
    let tool_access = policy.kind == KIND_TOOL_ACCESS;
    let cache = policy.kind == KIND_CACHE;
    let defaults: Vec<&str> = if cache {
        // A cache policy is never a default: caching is opt-in per team or key.
        Vec::new()
    } else if tool_access {
        if config.default_tool_access_policy.as_deref() == Some(policy.name.as_str()) {
            vec!["tool_access"]
        } else {
            Vec::new()
        }
    } else {
        [("member", &config.default_limit_policy_member)]
            .into_iter()
            .filter(|(_, name)| name.as_deref() == Some(policy.name.as_str()))
            .map(|(scope, _)| scope)
            .collect()
    };
    let rows = if cache {
        cache_impact_rows(&state, &policy.name).await
    } else if tool_access {
        tool_access_impact_rows(&state, &policy.name).await
    } else {
        impact_rows(&state, &config, &policy.name).await
    };
    match rows {
        Ok((rows, keys_total)) => {
            // Which attachments of this version would enforce nothing, or
            // only part of it. The impact preview is where an admin audits
            // who the policy binds, so it is where the inert ones belong.
            let warnings = match version.body.as_rate() {
                Some(body) => rows
                    .iter()
                    .flat_map(|row| {
                        einfachllm_core::policy::scopes::warnings_for_attachment(
                            &policy.name,
                            body,
                            row.scope,
                        )
                    })
                    .collect::<Vec<_>>(),
                None => Vec::new(),
            };
            let mut out = json!({
                "policy_id": id,
                "version": version.version,
                "body": body_json(&version.body),
                "default_for": defaults,
                "keys_total": keys_total,
                "attachments": rows.iter().map(|row| json!({
                    "scope": row.scope,
                    "id": row.id,
                    "name": row.name,
                    "current": row.current,
                    "requests_last_minute": row.requests_last_minute,
                })).collect::<Vec<_>>(),
            });
            if !warnings.is_empty() {
                out["warnings"] = json!(warnings);
            }
            crate::admin_api::json_response(out, &ctx.request_id)
        }
        Err(error) => authored_error(&ctx, error),
    }
}

/// Every entity whose reference names `policy`, in the order the list view
/// uses: teams (and their members), keys, providers, models, MCP servers,
/// A2A agents.
async fn impact_rows(
    state: &Arc<AppState>,
    config: &DpConfig,
    policy: &str,
) -> Result<(Vec<AttachmentImpact>, i64), PolicyError> {
    let mut tx = dbx::begin(&state.db).await?;
    let teams = tx
        .fetch_all(
            "SELECT id, name, limit_policy, member_limit_policy FROM teams \
             WHERE limit_policy = ? OR member_limit_policy = ? ORDER BY id",
            &[Val::str(policy), Val::str(policy)],
        )
        .await?;
    let orgs = tx
        .fetch_all(
            "SELECT id, name FROM organizations WHERE limit_policy = ? ORDER BY id",
            &[Val::str(policy)],
        )
        .await?;
    // Keys carry no rate policies (D4): nothing to list, nothing to count.
    let keys_total = 0;
    let team_ids: Vec<String> = teams.iter().map(|row| row.string_("id")).collect();
    let minute_ago = Utc::now() - chrono::Duration::seconds(60);
    let usage = usage_last_minute(&mut tx, &team_ids, &[], minute_ago).await?;
    tx.rollback().await;

    let mut rows = Vec::new();
    for org in &orgs {
        rows.push(AttachmentImpact {
            scope: "org",
            id: org.string_("id"),
            name: Some(org.string_("name")),
            current: json!({}),
            requests_last_minute: None,
        });
    }
    for team in &teams {
        let id = team.string_("id");
        for (scope, column) in [("team", "limit_policy"), ("member", "member_limit_policy")] {
            if team.opt_string(column).as_deref() != Some(policy) {
                continue;
            }
            rows.push(AttachmentImpact {
                scope,
                id: id.clone(),
                name: Some(team.string_("name")),
                current: json!({}),
                requests_last_minute: usage.teams.get(&id).copied(),
            });
        }
    }
    for provider in &config.providers {
        if config
            .provider_limit_policies
            .get(&provider.id)
            .map(String::as_str)
            == Some(policy)
        {
            rows.push(AttachmentImpact {
                scope: "provider",
                id: provider.id.clone(),
                name: Some(provider.id.clone()),
                current: json!({}),
                requests_last_minute: usage.providers.get(&provider.id).copied(),
            });
        }
    }
    for model in &config.model_order {
        if config.model_limit_policies.get(model).map(String::as_str) == Some(policy) {
            rows.push(AttachmentImpact {
                scope: "model",
                id: model.clone(),
                name: Some(model.clone()),
                current: json!({}),
                requests_last_minute: usage.models.get(model).copied(),
            });
        }
    }
    for name in &config.catalog_order {
        if config.model_order.contains(name) {
            continue;
        }
        if config.model_limit_policies.get(name).map(String::as_str) == Some(policy) {
            rows.push(AttachmentImpact {
                scope: "alias",
                id: name.clone(),
                name: Some(name.clone()),
                current: json!({}),
                requests_last_minute: usage.models.get(name).copied(),
            });
        }
    }
    for server in &config.mcp_server_detail {
        if server.get("limit_policy").and_then(Value::as_str) == Some(policy) {
            let id = server.get("id").and_then(Value::as_str).unwrap_or_default();
            rows.push(AttachmentImpact {
                scope: "mcp_server",
                id: id.to_owned(),
                name: Some(id.to_owned()),
                current: json!({}),
                requests_last_minute: None,
            });
        }
    }
    for agent in &config.a2a_registry {
        if agent.limit_policy.as_deref() == Some(policy) {
            rows.push(AttachmentImpact {
                scope: "a2a_agent",
                id: agent.id.clone(),
                name: Some(agent.id.clone()),
                current: json!({}),
                requests_last_minute: None,
            });
        }
    }
    Ok((rows, keys_total))
}

/// Every entity whose `tool_policy` names `policy`: the org and team
/// ceilings, then the user and key personal attachments. Keys carry their
/// last-minute traffic like the rate preview; the ceilings and users have
/// no per-entity request count of their own.
async fn tool_access_impact_rows(
    state: &Arc<AppState>,
    policy: &str,
) -> Result<(Vec<AttachmentImpact>, i64), PolicyError> {
    let mut tx = dbx::begin(&state.db).await?;
    let orgs = tx
        .fetch_all(
            "SELECT id, name FROM organizations WHERE tool_policy = ? ORDER BY id",
            &[Val::str(policy)],
        )
        .await?;
    let teams = tx
        .fetch_all(
            "SELECT id, name FROM teams WHERE tool_policy = ? ORDER BY id",
            &[Val::str(policy)],
        )
        .await?;
    let users = tx
        .fetch_all(
            "SELECT id, email FROM users WHERE tool_policy = ? ORDER BY id",
            &[Val::str(policy)],
        )
        .await?;
    let keys = tx
        .fetch_all(
            &format!(
                "SELECT id, name FROM api_keys \
                 WHERE tool_policy = ? AND revoked = ? ORDER BY id LIMIT {IMPACT_KEY_LIMIT}"
            ),
            &[Val::str(policy), Val::Bool(false)],
        )
        .await?;
    let keys_total = tx
        .fetch_optional(
            "SELECT CAST(count(*) AS TEXT) AS n FROM api_keys \
             WHERE tool_policy = ? AND revoked = ?",
            &[Val::str(policy), Val::Bool(false)],
        )
        .await?
        .map(|row| row.string_("n").parse().unwrap_or(0))
        .unwrap_or(0);
    let key_ids: Vec<String> = keys.iter().map(|row| row.string_("id")).collect();
    let minute_ago = Utc::now() - chrono::Duration::seconds(60);
    let usage = usage_last_minute(&mut tx, &[], &key_ids, minute_ago).await?;
    tx.rollback().await;

    let mut rows = Vec::new();
    for org in &orgs {
        rows.push(AttachmentImpact {
            scope: "org",
            id: org.string_("id"),
            name: Some(org.string_("name")),
            current: json!({}),
            requests_last_minute: None,
        });
    }
    for team in &teams {
        rows.push(AttachmentImpact {
            scope: "team",
            id: team.string_("id"),
            name: Some(team.string_("name")),
            current: json!({}),
            requests_last_minute: None,
        });
    }
    for user in &users {
        rows.push(AttachmentImpact {
            scope: "user",
            id: user.string_("id"),
            name: user.opt_string("email"),
            current: json!({}),
            requests_last_minute: None,
        });
    }
    for key in &keys {
        let id = key.string_("id");
        rows.push(AttachmentImpact {
            scope: "key",
            name: Some(key.string_("name")),
            current: json!({}),
            requests_last_minute: usage.keys.get(&id).copied(),
            id,
        });
    }
    Ok((rows, keys_total))
}

/// The teams and live keys a cache policy is attached to. A key set to the
/// opt-out is not listed: it names `off`, not this policy.
async fn cache_impact_rows(
    state: &Arc<AppState>,
    policy: &str,
) -> Result<(Vec<AttachmentImpact>, i64), PolicyError> {
    let mut tx = dbx::begin(&state.db).await?;
    let teams = tx
        .fetch_all(
            "SELECT id, name FROM teams WHERE cache_policy = ? ORDER BY id",
            &[Val::str(policy)],
        )
        .await?;
    let keys = tx
        .fetch_all(
            &format!(
                "SELECT id, name FROM api_keys \
                 WHERE cache_policy = ? AND revoked = ? ORDER BY name, id LIMIT {IMPACT_KEY_LIMIT}"
            ),
            &[Val::str(policy), Val::Bool(false)],
        )
        .await?;
    let keys_total = tx
        .fetch_optional(
            "SELECT CAST(count(*) AS TEXT) AS n FROM api_keys \
             WHERE cache_policy = ? AND revoked = ?",
            &[Val::str(policy), Val::Bool(false)],
        )
        .await?
        .map(|row| row.string_("n").parse().unwrap_or(0))
        .unwrap_or(0);
    let team_ids: Vec<String> = teams.iter().map(|row| row.string_("id")).collect();
    let key_ids: Vec<String> = keys.iter().map(|row| row.string_("id")).collect();
    let minute_ago = Utc::now() - chrono::Duration::seconds(60);
    let usage = usage_last_minute(&mut tx, &team_ids, &key_ids, minute_ago).await?;
    tx.rollback().await;

    let mut rows = Vec::new();
    for team in &teams {
        let id = team.string_("id");
        rows.push(AttachmentImpact {
            scope: "team",
            name: Some(team.string_("name")),
            current: json!({}),
            requests_last_minute: usage.teams.get(&id).copied(),
            id,
        });
    }
    for key in &keys {
        let id = key.string_("id");
        rows.push(AttachmentImpact {
            scope: "key",
            name: Some(key.string_("name")),
            current: json!({}),
            requests_last_minute: usage.keys.get(&id).copied(),
            id,
        });
    }
    Ok((rows, keys_total))
}

#[derive(Default)]
struct MinuteUsage {
    teams: std::collections::HashMap<String, i64>,
    keys: std::collections::HashMap<String, i64>,
    models: std::collections::HashMap<String, i64>,
    providers: std::collections::HashMap<String, i64>,
}

async fn usage_last_minute(
    tx: &mut dbx::Tx,
    team_ids: &[String],
    key_ids: &[String],
    since: chrono::DateTime<chrono::Utc>,
) -> Result<MinuteUsage, PolicyError> {
    let mut usage = MinuteUsage::default();
    let ts = tx.ts_placeholder();
    let since = tx.ts_value(since);
    if !team_ids.is_empty() {
        let sql = format!(
            "SELECT team_id AS id, CAST(count(*) AS TEXT) AS n FROM usage_logs \
             WHERE ts >= {ts} AND team_id IN ({}) GROUP BY team_id",
            placeholders(team_ids.len())
        );
        let mut params = vec![since.clone()];
        params.extend(team_ids.iter().map(Val::str));
        for row in tx.fetch_all(&sql, &params).await? {
            usage
                .teams
                .insert(row.string_("id"), row.string_("n").parse().unwrap_or(0));
        }
    }
    if !key_ids.is_empty() {
        let sql = format!(
            "SELECT api_key_id AS id, CAST(count(*) AS TEXT) AS n FROM usage_logs \
             WHERE ts >= {ts} AND api_key_id IN ({}) GROUP BY api_key_id",
            placeholders(key_ids.len())
        );
        let mut params = vec![since.clone()];
        params.extend(key_ids.iter().map(Val::str));
        for row in tx.fetch_all(&sql, &params).await? {
            usage
                .keys
                .insert(row.string_("id"), row.string_("n").parse().unwrap_or(0));
        }
    }
    // Model and provider counts read the same window for every id; the
    // caller picks the ones it lists.
    for (sql, target) in [
        (
            format!(
                "SELECT model AS id, CAST(count(*) AS TEXT) AS n FROM usage_logs \
                 WHERE ts >= {ts} GROUP BY model"
            ),
            UsageTarget::Models,
        ),
        (
            format!(
                "SELECT provider_id AS id, CAST(count(*) AS TEXT) AS n FROM usage_logs \
                 WHERE ts >= {ts} AND provider_id IS NOT NULL GROUP BY provider_id"
            ),
            UsageTarget::Providers,
        ),
    ] {
        for row in tx.fetch_all(&sql, std::slice::from_ref(&since)).await? {
            let count = row.string_("n").parse().unwrap_or(0);
            match target {
                UsageTarget::Models => {
                    usage.models.insert(row.string_("id"), count);
                }
                UsageTarget::Providers => {
                    usage.providers.insert(row.string_("id"), count);
                }
            }
        }
    }
    Ok(usage)
}

enum UsageTarget {
    Models,
    Providers,
}

fn placeholders(n: usize) -> String {
    std::iter::repeat_n("?", n).collect::<Vec<_>>().join(", ")
}
