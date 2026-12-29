//! The data-plane snapshot, built from the validated config.
//!
//! The snapshot holds every public model name with its resolved
//! targets in config order and the alias's routing policy, the settings the
//! hot path and the background tasks read, the admin catalogs, the MCP and
//! A2A registries with their credentials resolved. The loader refuses what
//! this binary cannot serve (a guardrail type it has no matcher for), so a
//! loaded config is a servable config.
//!
//! The document is a `serde_json::Value` rather than a `DpConfig` so that
//! `config_hash` is the sha256 of its canonical rendering
//! ([`json_sorted`](crate::textfmt::json_sorted)), and so that `einfachllm snapshot`
//! can print a build for a byte-for-byte diff.

use serde_json::{json, Map, Value as Json};
use sha2::{Digest, Sha256};

use super::schema::{
    Config, GuardrailStep, McpServer, ModelMapping, Provider, S3ExportConfig, SettingsConfig,
    SmtpConfig,
};
use super::snapshot::SNAPSHOT_VERSION;
use super::yaml::Value as Yaml;
use crate::textfmt::json_sorted;

/// `json.dumps(..., default=str)` of a YAML scalar tree (`parameter_override`).
fn yaml_to_json(value: &Yaml) -> Json {
    match value {
        Yaml::Null => Json::Null,
        Yaml::Bool(b) => Json::Bool(*b),
        Yaml::Int(i) => json!(i),
        Yaml::Float(f) => json!(f),
        Yaml::Date(iso) => json!(iso),
        Yaml::DateTime { text, .. } => json!(text),
        Yaml::Str(s) => json!(s),
        Yaml::Bytes(bytes) => json!(String::from_utf8_lossy(bytes)),
        Yaml::List(items) => Json::Array(items.iter().map(yaml_to_json).collect()),
        Yaml::Dict(entries) => {
            let mut map = Map::new();
            for (key, value) in entries {
                let key = super::checks::key_text(key);
                map.insert(key, yaml_to_json(value));
            }
            Json::Object(map)
        }
    }
}

fn str_map(pairs: &[(String, String)]) -> Json {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key.clone(), json!(value));
    }
    Json::Object(map)
}

/// One model's route rendered as one snapshot target:
/// the provider's identity and credential, the model entry's
/// prices and window, the effective cache ratio.
fn sorted_capabilities(mapping: &ModelMapping) -> Vec<String> {
    let mut capabilities = mapping.capabilities.clone();
    capabilities.sort();
    capabilities
}

fn target(
    mapping: &ModelMapping,
    provider: &Provider,
    settings: &SettingsConfig,
    weight: i64,
) -> Json {
    let capabilities = sorted_capabilities(mapping);
    json!({
        "provider_id": provider.id,
        "base_url": provider.base_url,
        "upstream_model": mapping.upstream_model,
        "region": provider.region,
        "provider_type": provider.type_,
        "protocol": provider.protocol,
        "api_key": provider.api_key,
        "aws_region": provider.aws_region,
        "aws_access_key_id": provider.aws_access_key_id,
        "aws_secret_access_key": provider.aws_secret_access_key,
        "aws_session_token": provider.aws_session_token,
        "azure_tenant_id": provider.azure_tenant_id,
        "azure_client_id": provider.azure_client_id,
        "azure_client_secret": provider.azure_client_secret,
        "azure_authority_host": provider.azure_authority_host,
        "google_service_account_json": provider.google_service_account_json,
        "input_price": mapping.input_price,
        "output_price": mapping.output_price,
        "cached_input_price": mapping.cached_input_price,
        "cache_write_price": mapping.cache_write_price,
        "reasoning_output_price": mapping.reasoning_output_price,
        "reference_input_price": mapping.reference_input_price,
        "reference_output_price": mapping.reference_output_price,
        "cache_ratio": provider.cache_ratio.unwrap_or(settings.cache_ratio),
        "parameter_drop": mapping.parameter_drop,
        "parameter_override": yaml_to_json(&Yaml::Dict(mapping.parameter_override.clone())),
        "weight": weight,
        "max_concurrency": provider.max_concurrency,
        "first_byte_timeout_secs": provider.first_byte_timeout_seconds,
        "read_timeout_secs": provider.read_timeout_seconds,
        "degraded_after_secs": provider.degraded_after_seconds,
        "context_length": mapping.context_length,
        "max_output_tokens": mapping.max_output_tokens,
        "capabilities": capabilities,
    })
}

fn guardrail_step(step: &GuardrailStep) -> Json {
    json!({
        "type": step.type_,
        "mode": step.mode,
        "entities": step.entities,
        "patterns": str_map(&step.patterns),
        "terms": step.terms,
        "language": step.language,
        "score_threshold": step.score_threshold,
        "endpoint": step.endpoint,
        "api_key": step.api_key,
        "region": step.region,
    })
}

/// Every named policy, compiled for the request path. An empty `steps` list
/// stays an explicit opt-out — a policy with no steps, not an absence. The
/// loader already refused any type this binary has no matcher for.
fn guardrail_runtime(settings: &SettingsConfig) -> Json {
    let mut policies: Vec<&(String, Vec<GuardrailStep>)> =
        settings.guardrail_policies.iter().collect();
    policies.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Map::new();
    for (name, steps) in policies {
        out.insert(
            name.clone(),
            json!({ "steps": steps.iter().map(guardrail_step).collect::<Vec<_>>() }),
        );
    }
    Json::Object(out)
}

/// One periodic S3 archive, or `None` when unconfigured: the data plane
/// starts a task per entry, so absence is the clearer contract.
fn s3_archive(cfg: &S3ExportConfig) -> Json {
    let Some(bucket) = cfg.bucket.as_ref().filter(|_| cfg.enabled) else {
        return Json::Null;
    };
    json!({
        "enabled": true,
        "bucket": bucket,
        "endpoint_url": cfg.endpoint_url,
        "region": cfg.region,
        "access_key_id": cfg.access_key_id,
        "secret_access_key": cfg.secret_access_key,
        "prefix": cfg.prefix,
        "format": cfg.format,
        "compress": cfg.compress,
        "interval_seconds": cfg.interval_seconds,
        "lag_seconds": cfg.lag_seconds,
    })
}

/// The SMTP relay, password resolved like every other channel credential.
fn smtp_json(smtp: &SmtpConfig) -> Json {
    json!({
        "host": smtp.host,
        "port": smtp.port,
        "username": smtp.username,
        "password": smtp.password,
        "starttls": smtp.starttls,
        "from_addr": smtp.from_addr,
        "timeout_seconds": smtp.timeout_seconds,
    })
}

/// How the gateway authenticates to one MCP upstream — the mode, never a
/// credential (`mcp_auth_mode`).
fn mcp_auth_mode(server: &McpServer) -> &'static str {
    match &server.auth {
        None if server.api_key.is_some() => "api_key",
        None => "none",
        Some(auth) if auth.flow == "authorization_code" => "oauth_authorization_code",
        Some(_) => "oauth_client_credentials",
    }
}

fn f64_map(pairs: &[(String, f64)]) -> Json {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key.clone(), json!(value));
    }
    Json::Object(map)
}

/// `string_map` — a `dict[str, str]` (the stdio env) as a JSON object.
fn string_map(pairs: &[(String, String)]) -> Json {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert(key.clone(), json!(value));
    }
    Json::Object(map)
}

/// The complete snapshot for `config`, `config_hash` included.
pub fn build_snapshot(config: &Config, database_url: &str) -> Json {
    let settings = &config.settings;
    let provider_of = |id: &str| -> &Provider {
        config
            .providers
            .providers
            .iter()
            .find(|p| p.id == id)
            .expect("cross_file_refs checked every provider reference")
    };
    let mapping_of = |name: &str| -> &ModelMapping {
        config
            .models
            .models
            .iter()
            .find(|m| m.name == name)
            .expect("the loader checked every alias target")
    };

    let mut models = Map::new();
    for mapping in &config.models.models {
        let provider = provider_of(&mapping.provider);
        models.insert(
            mapping.name.clone(),
            json!({
                "direct": true,
                "description": mapping.description,
                "fallback": true,
                "strategy": "priority",
                "local_first": false,
                "session_affinity": false,
                "targets": [target(mapping, provider, settings, 1)],
            }),
        );
    }
    for alias in &config.models.aliases {
        let targets: Vec<Json> = alias
            .targets
            .iter()
            .map(|t| {
                let mapping = mapping_of(&t.model);
                let mut out = target(mapping, provider_of(&mapping.provider), settings, t.weight);
                if let Some(when) = &t.when {
                    out["decision_option"] = json!({"name": t.model, "when": when});
                }
                out
            })
            .collect();
        let mut entry = json!({
            "direct": false,
            "description": alias.description,
            "fallback": alias.policy.fallback,
            "strategy": alias.routing,
            "local_first": alias.policy.local_first,
            "session_affinity": alias.policy.session_affinity,
            "targets": targets,
        });
        if let Some(decision) = &alias.decision {
            entry["decision"] = json!({
                "model": decision.model,
                "instructions": decision.instructions,
                "timeout_secs": decision.timeout_seconds,
                "min_confidence": decision.min_confidence,
            });
        }
        models.insert(alias.name.clone(), entry);
    }

    let mut access_groups: Vec<&String> = config
        .models
        .models
        .iter()
        .flat_map(|m| m.access_groups.iter())
        .collect();
    access_groups.sort();
    access_groups.dedup();
    let mut access_group_members: std::collections::BTreeMap<String, Vec<String>> =
        Default::default();
    for mapping in &config.models.models {
        for group in &mapping.access_groups {
            access_group_members
                .entry(group.clone())
                .or_default()
                .push(mapping.name.clone());
        }
    }
    for members in access_group_members.values_mut() {
        members.sort();
        members.dedup();
    }

    let mut limit_policies: Vec<&(String, super::schema::LimitPolicy)> =
        settings.limit_policies.iter().collect();
    limit_policies.sort_by(|a, b| a.0.cmp(&b.0));
    let limit_policies: Map<String, Json> = limit_policies
        .into_iter()
        .map(|(name, policy)| {
            (
                name.clone(),
                json!({
                    "rpm": policy.rpm,
                    "tpm": policy.tpm,
                    "successful_rpm": policy.successful_rpm,
                }),
            )
        })
        .collect();
    let mut guardrail_policies: Vec<&String> =
        settings.guardrail_policies.iter().map(|(n, _)| n).collect();
    guardrail_policies.sort();

    // The tool-access policies, name-sorted like the rate ones: the body is
    // the compiled pattern lists the MCP gate evaluates per tool.
    let mut tool_access_policies: Vec<&(String, crate::policy::tool_access::ToolAccessBody)> =
        settings.tool_access_policies.iter().collect();
    tool_access_policies.sort_by(|a, b| a.0.cmp(&b.0));
    let tool_access_policies: Map<String, Json> = tool_access_policies
        .into_iter()
        .map(|(name, body)| {
            (
                name.clone(),
                serde_json::to_value(body).expect("a ToolAccessBody serializes"),
            )
        })
        .collect();

    let mut custom_roles = Map::new();
    for (name, grants) in &settings.custom_roles {
        custom_roles.insert(name.clone(), str_map(grants));
    }

    let model_limit_policies: Map<String, Json> = config
        .models
        .models
        .iter()
        .filter_map(|m| m.limit_policy.as_ref().map(|p| (m.name.clone(), json!(p))))
        // An alias is a dispatchable name of its own: the client calls it, so
        // its model-scope buckets follow the alias, not the targets'.
        .chain(
            config
                .models
                .aliases
                .iter()
                .filter_map(|a| a.limit_policy.as_ref().map(|p| (a.name.clone(), json!(p)))),
        )
        .collect();
    let provider_limit_policies: Map<String, Json> = config
        .providers
        .providers
        .iter()
        .filter_map(|p| p.limit_policy.as_ref().map(|l| (p.id.clone(), json!(l))))
        .collect();

    // The money windows: the active budget policies whole (they are
    // templates), and which model, alias and provider attaches which.
    let mut budget_policies: Map<String, Json> = Map::new();
    for (name, body) in &settings.budget_policies {
        budget_policies.insert(
            name.clone(),
            serde_json::to_value(body).expect("a BudgetBody serializes"),
        );
    }
    // The response-cache policies (`crate::response_cache`): the active
    // bodies, by name, and every name an attachment may reference.
    let mut cache_policies: Map<String, Json> = Map::new();
    for (name, body) in &settings.cache_policies {
        cache_policies.insert(
            name.clone(),
            serde_json::to_value(body).expect("a CacheBody serializes"),
        );
    }
    let model_budget_policies: Map<String, Json> = config
        .models
        .models
        .iter()
        .filter_map(|m| m.budget_policy.as_ref().map(|p| (m.name.clone(), json!(p))))
        .chain(
            config
                .models
                .aliases
                .iter()
                .filter_map(|a| a.budget_policy.as_ref().map(|p| (a.name.clone(), json!(p)))),
        )
        .collect();
    let provider_budget_policies: Map<String, Json> = config
        .providers
        .providers
        .iter()
        .filter_map(|p| p.budget_policy.as_ref().map(|l| (p.id.clone(), json!(l))))
        .collect();

    let observability = &settings.observability;
    let audit = &settings.audit;
    let alerts = &settings.alerts;
    let otel = &observability.exporters.otel;
    let langfuse = &observability.exporters.langfuse;

    let model_catalog: Vec<Json> = config
        .models
        .models
        .iter()
        .map(|m| {
            let provider = provider_of(&m.provider);
            json!({
                "name": m.name,
                "description": m.description,
                "kind": "model",
                "provider": provider.id,
                "region": provider.region,
                "protocol": provider.protocol,
                "input_price": m.input_price,
                "output_price": m.output_price,
                // The effective cached-token ratio a request through this
                // model bills at — the same resolution a routing target
                // gets, so a client-side cost estimate can mirror the
                // gateway's formula.
                "cache_ratio": provider.cache_ratio.unwrap_or(settings.cache_ratio),
                "cached_input_price": m.cached_input_price,
                "cache_write_price": m.cache_write_price,
                "reasoning_output_price": m.reasoning_output_price,
                // Informational billing markers for the admin catalog: the
                // flat-rate flag and the reference list prices. The flag
                // never reaches a routing target; the reference prices are
                // the ones metering already bills with.
                "subscription": m.subscription,
                "reference_input_price": m.reference_input_price,
                "reference_output_price": m.reference_output_price,
                "context_length": m.context_length,
                "max_output_tokens": m.max_output_tokens,
                "capabilities": sorted_capabilities(m),
                "targets": [],
                "routing": Json::Null,
                "fallback": Json::Null,
                "local_first": Json::Null,
            })
        })
        .chain(config.models.aliases.iter().map(|a| {
            json!({
                "name": a.name,
                "description": a.description,
                "kind": "alias",
                "provider": Json::Null,
                "region": Json::Null,
                "protocol": Json::Null,
                "input_price": Json::Null,
                "output_price": Json::Null,
                "cache_ratio": Json::Null,
                "cached_input_price": Json::Null,
                "cache_write_price": Json::Null,
                "reasoning_output_price": Json::Null,
                "subscription": false,
                "reference_input_price": Json::Null,
                "reference_output_price": Json::Null,
                "context_length": Json::Null,
                "max_output_tokens": Json::Null,
                "capabilities": [],
                "targets": a.targets.iter().map(|t| json!({"model": t.model, "weight": t.weight})).collect::<Vec<_>>(),
                "routing": a.routing,
                "fallback": a.policy.fallback,
                "local_first": a.policy.local_first,
            })
        }))
        .collect();

    let webauthn_available = settings
        .webauthn_rp_id
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        && settings
            .webauthn_origin
            .as_deref()
            .is_some_and(|s| !s.is_empty());

    // Several literals, merged in order: one `json!` this size overruns the
    // macro recursion limit.
    let mut snapshot = Map::new();
    merge(
        &mut snapshot,
        json!({
            "version": SNAPSHOT_VERSION,
            "database_url": database_url,
            "circuit_breaker_failures": settings.circuit_breaker_failures,
            "circuit_breaker_cooldown_secs": settings.circuit_breaker_cooldown_seconds,
            "circuit_breaker_error_ratio": settings.circuit_breaker_error_ratio,
            "circuit_breaker_window_secs": settings.circuit_breaker_window_seconds,
            "provider_cooldown_secs": settings.provider_cooldown_seconds,
            "retries_per_target": settings.retries_per_target,
            "retry_backoff_base_secs": settings.retry_backoff_base_seconds,
            "request_deadline_secs": settings.request_deadline_seconds,
            "first_byte_timeout_secs": settings.first_byte_timeout_seconds,
            "max_request_body_bytes": settings.max_request_body_bytes,
            "tpm_default_max_completion_tokens": settings.tpm_default_max_completion_tokens,
            "key_cache_ttl_secs": settings.key_cache_ttl_seconds,
            "admin_principal_cache_ttl_secs": settings.admin_principal_cache_ttl_seconds,
            "budget_spend_cache_ttl_secs": settings.budget_spend_cache_ttl_seconds,
            "rate_limit_redis_url": settings.rate_limit_redis_url,
            "rate_limit_redis_timeout_secs": settings.rate_limit_redis_timeout_seconds,
            "provider_cooldown_sync_secs": settings.provider_cooldown_sync_seconds,
            "health_check_interval_secs": settings.health_check_interval_seconds,
            "budget_hold_secs": settings.budget_hold_seconds,
            "open_regions": settings.open_regions,
            "upstream_model_check": settings.upstream_model_check == "warn",
            "end_user_header": settings.end_user_header,
            "agent_header": settings.agent_header,
            "session_header": settings.session_header,
            "access_groups": access_groups,
            "access_group_members": access_group_members,
            "default_guardrail_policy": settings.default_guardrail_policy,
            "guardrail_runtime": guardrail_runtime(settings),
            "expose_content_in_admin": audit.expose_content_in_admin,
            "redact_patterns": audit.redact_patterns,
            "inference_audit_enabled": observability.inference_audit.enabled,
            "audit_retention_days": audit.retention_days,
            "inference_retention_days": audit.inference_retention_days,
            "usage_retention_days": observability.usage_retention_days,
            "server_timing": observability.server_timing,
            "audit_archive_enabled": audit.archive.enabled,
            "s3_export": s3_archive(&observability.s3_export),
            "audit_archive": s3_archive(&audit.archive),
        }),
    );
    merge(
        &mut snapshot,
        json!({
            "otel": if otel.enabled {
                json!({
                    "enabled": true,
                    "endpoint": otel.endpoint,
                    "metrics": otel.metrics,
                    "traces": otel.traces,
                    "propagate": otel.propagate,
                })
            } else {
                Json::Null
            },
            "langfuse": if langfuse.enabled {
                json!({
                    "enabled": true,
                    "host": langfuse.host,
                    "public_key": langfuse.public_key,
                    "secret_key": langfuse.secret_key,
                    "batch_size": langfuse.batch_size,
                    "max_queue": langfuse.max_queue,
                    "include_content": langfuse.include_content,
                })
            } else {
                Json::Null
            },
            "siem": {
                "syslog": audit.syslog.as_ref().map(|s| json!({
                    "host": s.host,
                    "port": s.port,
                    "transport": s.transport,
                    "app_name": s.app_name,
                })),
                "http": audit.http.as_ref().map(|h| json!({
                    "url": h.url,
                    "headers": str_map(&h.headers),
                    "timeout_seconds": h.timeout_seconds,
                })),
            },
            "alerts": {
                "thresholds": alerts.thresholds,
                "sweep_interval_seconds": alerts.sweep_interval_seconds,
                "admin_events": alerts.admin_events,
                "webhook": alerts.webhook.as_ref().map(|w| json!({
                    "url": w.url,
                    "headers": str_map(&w.headers),
                    "timeout_seconds": w.timeout_seconds,
                })),
                // The resolved relay plus the recipients; validation has
                // filled in the shared relay where the block has none.
                "email": alerts.email.as_ref().and_then(|e| {
                    let mut email = smtp_json(e.smtp.as_ref()?);
                    email["to"] = json!(e.to);
                    Some(email)
                }),
            },
        }),
    );
    merge(
        &mut snapshot,
        json!({
            "default_limit_policy_member": settings.default_limit_policies.member,
            "default_budget_policy_member": settings.default_limit_policies.member_budget,
            "custom_roles": custom_roles,
            "admin_allowed_ips": settings.admin_allowed_ips,
            "limit_policies": limit_policies,
            "tool_access_policies": tool_access_policies,
            "default_tool_access_policy": settings.default_tool_access_policy,
            "model_limit_policies": model_limit_policies,
            "provider_limit_policies": provider_limit_policies,
            "budget_policies": budget_policies,
            "budget_policy_order": settings.budget_policy_names,
            "cache_policies": cache_policies,
            "cache_policy_order": settings.cache_policy_names,
            "model_budget_policies": model_budget_policies,
            "provider_budget_policies": provider_budget_policies,
            "guardrail_policies": guardrail_policies,
            "mcp_servers": config.mcp.servers.iter().map(|s| &s.id).collect::<Vec<_>>(),
            "a2a_agents": config.a2a.agents.iter().map(|a| &a.id).collect::<Vec<_>>(),
            "a2a_registry": config.a2a.agents.iter().map(|a| json!({
                "id": a.id,
                "region": a.region,
                "base_url": a.base_url,
                "card_url": a.card_url,
                "api_key": a.api_key,
                "message_price": a.message_price,
                "limit_policy": a.limit_policy,
            })).collect::<Vec<_>>(),
            "a2a_card_ttl_secs": settings.a2a_card_ttl_seconds,
            "a2a_public_base_url": settings.a2a_public_base_url,
            "mcp_registry": config.mcp.servers.iter().map(|s| json!({
                "id": s.id,
                "region": s.region,
                "transport": s.transport,
                "base_url": s.base_url,
                "api_key": s.api_key,
                "auth": s.auth.as_ref().map(|auth| json!({
                    "token_url": auth.token_url,
                    "client_id": auth.client_id,
                    "client_secret": auth.client_secret,
                    "scope": auth.scope,
                    "flow": auth.flow,
                    "authorization_url": auth.authorization_url,
                    "redirect_url": auth.redirect_url,
                })),
                "allowed_tools": s.allowed_tools,
                "new_tools": s.new_tools,
                "on_tool_change": s.on_tool_change,
                "tool_call_price": s.tool_call_price,
                "tool_prices": f64_map(&s.tool_prices),
                "limit_policy": s.limit_policy,
                "arg_rules": s.arg_rules.iter().map(|r| json!({
                    "tool": r.tool,
                    "argument": r.argument,
                    "pattern": r.pattern,
                    "action": r.action,
                })).collect::<Vec<_>>(),
                "command": s.command,
                "args": s.args,
                "env": string_map(&s.env),
            })).collect::<Vec<_>>(),
        }),
    );
    merge(
        &mut snapshot,
        json!({
            "mcp_tools_list_ttl_secs": settings.mcp_tools_list_ttl_seconds,
            "mcp_catalog": config.mcp.servers.iter().map(|s| json!({"id": s.id, "region": s.region})).collect::<Vec<_>>(),
            "mcp_server_detail": config.mcp.servers.iter().map(|s| json!({
                "id": s.id,
                "region": s.region,
                "transport": s.transport,
                "base_url": s.base_url,
                "auth_mode": mcp_auth_mode(s),
                "allowed_tools": s.allowed_tools,
                "new_tools": s.new_tools,
                "on_tool_change": s.on_tool_change,
                "tool_call_price": s.tool_call_price,
                "tool_prices": f64_map(&s.tool_prices),
                "limit_policy": s.limit_policy,
                "arg_rules": s.arg_rules.iter().map(|r| json!({
                    "tool": r.tool,
                    "argument": r.argument,
                    "pattern": r.pattern,
                    "action": r.action,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "limit_policy_order": settings.limit_policy_names,
            "tool_policy_order": settings.tool_policy_names,
            "a2a_catalog": config.a2a.agents.iter().map(|a| json!({"id": a.id, "region": a.region})).collect::<Vec<_>>(),
            "model_catalog": model_catalog,
            "scim_token": settings.scim.as_ref().filter(|s| s.enabled).and_then(|s| s.token.clone()),
            // The /metrics scrape gate: a disabled exporter does not serve,
            // and a null token fails closed while require_auth holds.
            "prometheus_enabled": settings.observability.exporters.prometheus.enabled,
            "prometheus_token": Some(&settings.observability.exporters.prometheus)
                .filter(|p| p.enabled)
                .and_then(|p| p.token.clone()),
            "prometheus_require_auth": settings.observability.exporters.prometheus.require_auth,
            "gateway_version": env!("CARGO_PKG_VERSION"),
            "currency": settings.currency,
            "max_key_lifetime_days": settings.max_key_lifetime_days,
            "session_cookie_secure": settings.session_cookie_secure,
            "master_key_login": settings.master_key_login,
            "password_login": settings.password_login,
            "login_model_catalog": settings.login_model_catalog,
            "login_show_providers": settings.login_show_providers,
            "admin_hidden_pages": settings.admin_hidden_pages,
            "responses_state_enabled": settings.responses_state_enabled,
            "responses_state_ttl_secs": settings.responses_state_ttl_seconds,
            "workload_issuers": settings.workload_issuers.iter().map(|i| json!({
                "id": i.id,
                "issuer": i.issuer,
                "audience": i.audience,
                "discovery": i.discovery,
                "jwks_uri": i.jwks_uri,
                "jwks": i.jwks,
                "algorithms": i.algorithms,
                "max_token_lifetime_seconds": i.max_token_lifetime_seconds,
            })).collect::<Vec<_>>(),
            "delegation_header": settings.delegation_header,
            "delegation_issuers": settings.delegation_issuers.iter().map(|d| json!({
                "id": d.issuer.id,
                "issuer": d.issuer.issuer,
                "audience": d.issuer.audience,
                "discovery": d.issuer.discovery,
                "jwks_uri": d.issuer.jwks_uri,
                "jwks": d.issuer.jwks,
                "algorithms": d.issuer.algorithms,
                "max_token_lifetime_seconds": d.issuer.max_token_lifetime_seconds,
                "user_claim": d.user_claim,
            })).collect::<Vec<_>>(),
            "chain_header": settings.chain_header,
            "chain_max_depth": settings.chain_max_depth,
            "chain_max_lifetime_seconds": settings.chain_max_lifetime_seconds,
            "sso_configured": settings.sso.is_some(),
            "sso": settings.sso.as_ref().map(|sso| json!({
                "issuer": sso.issuer,
                "client_id": sso.client_id,
                "client_secret": sso.client_secret,
                "redirect_url": sso.redirect_url,
                "scopes": sso.scopes,
                "username_claim": sso.username_claim,
                "groups_claim": sso.groups_claim,
                "email_claim": sso.email_claim,
                "default_role": sso.default_role,
                "require_email_verified": sso.require_email_verified,
            })),
            "oauth": settings.oauth.as_ref().map(|oauth| json!({
                "enabled": oauth.enabled,
                "issuer": oauth.issuer,
                "access_token_ttl_seconds": oauth.access_token_ttl_seconds,
                "refresh_token_ttl_seconds": oauth.refresh_token_ttl_seconds,
                "device_code_ttl_seconds": oauth.device_code_ttl_seconds,
                "allow_dynamic_registration": oauth.allow_dynamic_registration,
                "trusted_redirect_hosts": oauth.trusted_redirect_hosts,
            })),
        }),
    );
    merge(
        &mut snapshot,
        json!({
            "webauthn_available": webauthn_available,
            "webauthn_rp_id": settings.webauthn_rp_id,
            "webauthn_origin": settings.webauthn_origin,
            "smtp": settings.smtp.as_ref().map(smtp_json),
            "invite_ttl_hours": settings.invite_ttl_hours,
            "invite_base_url": settings.invite_base_url,
            "providers": config.providers.providers.iter().map(|p| json!({
                "id": p.id,
                "type": p.type_,
                "region": p.region,
                "protocol": p.protocol,
                "base_url": p.base_url,
                "has_api_key": p.api_key.is_some(),
                "api_key": p.api_key,
                "max_concurrency": p.max_concurrency,
                "azure_tenant_id": p.azure_tenant_id,
                "azure_client_id": p.azure_client_id,
                "azure_client_secret": p.azure_client_secret,
                "azure_authority_host": p.azure_authority_host,
                "google_service_account_json": p.google_service_account_json,
            })).collect::<Vec<_>>(),
            "model_order": config.models.models.iter().map(|m| &m.name).collect::<Vec<_>>(),
            "catalog_order": config.models.models.iter().map(|m| &m.name)
                .chain(config.models.aliases.iter().map(|a| &a.name)).collect::<Vec<_>>(),
            "models": models,
        }),
    );
    let mut snapshot = Json::Object(snapshot);
    let hash = config_hash(&snapshot);
    snapshot
        .as_object_mut()
        .expect("object")
        .insert("config_hash".to_string(), json!(hash));
    snapshot
}

fn merge(into: &mut Map<String, Json>, part: Json) {
    let Json::Object(part) = part else {
        unreachable!("json! object literal")
    };
    into.extend(part);
}

/// `sha256(json.dumps(snapshot, sort_keys=True, default=str))`, over the
/// document without its `config_hash`.
pub fn config_hash(snapshot: &Json) -> String {
    let rendering = json_sorted(snapshot);
    let digest = Sha256::digest(rendering.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::loader::load_from_parts;
    use crate::config::yaml::parse;

    fn config(providers: &str, models: &str, settings: &str, mcp: &str, a2a: &str) -> Config {
        load_from_parts(
            &parse(providers).unwrap(),
            &parse(models).unwrap(),
            None,
            &parse(settings).unwrap(),
            &parse(mcp).unwrap(),
            &parse(a2a).unwrap(),
        )
        .expect("valid config")
    }

    const PROVIDERS: &str = "
providers:
  - id: ollama
    type: local
    region: local
    base_url: http://127.0.0.1:11434
  - id: mistral
    type: cloud
    region: eu
    base_url: https://api.mistral.ai/v1
    api_key: sk-eu
    cache_ratio: 0.5
    max_concurrency: 8
";
    const MODELS: &str = "
models:
  - name: llama
    provider: ollama
    upstream_model: llama3
    access_groups: [zeta, alpha]
    capabilities: [vision, tools]
    context_length: 8192
    parameter_override: {temperature: 0.2, max_tokens: 100}
    parameter_drop: [logit_bias]
  - name: mistral-large
    provider: mistral
    upstream_model: mistral-large-latest
    input_price: 2
    output_price: 6.5
    access_groups: [alpha]
    limit_policy: p
  - name: llama-small
    provider: ollama
    upstream_model: llama3:8b
aliases:
  - name: smart
    routing: weighted
    targets:
      - model: mistral-large
        weight: 3
      - llama
    policy: {allow_non_eu: true, fallback: true}
";
    const SETTINGS: &str = "
limit_policies:
  z: {rpm: 10, successful_rpm: 8}
  p: {tpm: 5000}
guardrail_policies:
  scan:
    steps:
      - type: regex
        entities: [email]
        patterns: {ticket: 'T-[0-9]+'}
  ner:
    steps:
      - type: lakera
        endpoint: http://lakera
        api_key: lk
      - type: regex
        entities: [iban]
webauthn_rp_id: ''
webauthn_origin: https://x
scim: {enabled: true, token: 0123456789abcdef}
sso:
  issuer: https://idp
  client_id: c
  group_mappings: [{group: g, team: t}]
audit:
  archive: {enabled: true, bucket: b}
observability:
  s3_export: {enabled: false, bucket: b}
  exporters:
    otel: {enabled: true, endpoint: http://otel:4318, traces: true}
    langfuse: {enabled: true, public_key: pk, secret_key: sk, batch_size: 5}
    prometheus: {enabled: true, token: scrape-token}
";

    #[test]
    fn mirrors_build_snapshot() {
        let cfg = config(PROVIDERS, MODELS, SETTINGS, "{}", "{}");
        let snap = build_snapshot(&cfg, "sqlite://x.db");
        assert_eq!(snap["version"], SNAPSHOT_VERSION);
        assert_eq!(snap["access_groups"], json!(["alpha", "zeta"]));
        let llama = &snap["models"]["llama"];
        assert_eq!(
            llama["targets"][0]["capabilities"],
            json!(["tools", "vision"])
        );
        assert_eq!(llama["targets"][0]["cache_ratio"], json!(1.0));
        assert_eq!(
            llama["targets"][0]["parameter_override"],
            json!({"temperature": 0.2, "max_tokens": 100})
        );
        let large = &snap["models"]["mistral-large"]["targets"][0];
        assert_eq!(large["cache_ratio"], json!(0.5));
        assert_eq!(large["input_price"], json!(2.0));
        assert_eq!(large["api_key"], json!("sk-eu"));
        // The end-user catalog mirrors the effective ratio a client-side cost
        // estimate needs, and aliases (whose prices are the target's) carry
        // none.
        let catalog = snap["model_catalog"].as_array().expect("catalog list");
        assert_eq!(catalog[0]["cache_ratio"], json!(1.0));
        assert_eq!(
            catalog
                .iter()
                .find(|e| e["kind"] == "alias")
                .expect("an alias entry")["cache_ratio"],
            Json::Null
        );
        let smart = &snap["models"]["smart"];
        assert_eq!(smart["strategy"], json!("weighted"));
        assert_eq!(smart["targets"][0]["weight"], json!(3));
        assert_eq!(smart["targets"][1]["weight"], json!(1));
        assert_eq!(
            snap["access_group_members"],
            json!({"alpha": ["llama", "mistral-large"], "zeta": ["llama"]})
        );
        // Sorted where the gateway sorted, config order where it kept it.
        assert_eq!(
            snap["limit_policies"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["p", "z"]
        );
        assert_eq!(snap["limit_policy_order"], json!(["z", "p"]));
        assert_eq!(snap["limit_policies"]["p"]["tpm"], json!(5000));
        // The soft successful-request ceiling travels with the policy body.
        assert_eq!(snap["limit_policies"]["z"]["successful_rpm"], json!(8));
        // The config ceilings are policies since the import; the snapshot
        // carries them nowhere else.
        assert_eq!(snap.get("model_rate_limits"), None);
        assert_eq!(snap["model_limit_policies"], json!({"mistral-large": "p"}));
        assert_eq!(snap["guardrail_policies"], json!(["ner", "scan"]));
        assert_eq!(
            snap["guardrail_runtime"]["ner"]["steps"][0]["endpoint"],
            json!("http://lakera")
        );
        assert_eq!(
            snap["guardrail_runtime"]["scan"]["steps"][0]["patterns"],
            json!({"ticket": "T-[0-9]+"})
        );
        // An empty rp_id counts as unset: not available, but carried.
        assert_eq!(snap["webauthn_available"], json!(false));
        assert_eq!(snap["webauthn_rp_id"], json!(""));
        assert_eq!(snap["scim_token"], json!("0123456789abcdef"));
        assert_eq!(snap["prometheus_token"], json!("scrape-token"));
        assert_eq!(snap["prometheus_require_auth"], json!(true));
        assert_eq!(snap["sso_configured"], json!(true));
        // Mappings are tenancy records now: the snapshot must not carry a
        // second, stale copy of them.
        assert_eq!(snap["sso"].get("group_mappings"), None);
        assert_eq!(snap["audit_archive_enabled"], json!(true));
        assert_eq!(snap["audit_archive"]["prefix"], json!("audit/"));
        assert_eq!(snap["audit_archive"]["interval_seconds"], json!(86400.0));
        assert_eq!(snap["s3_export"], Json::Null);
        assert_eq!(
            snap["otel"],
            json!({"enabled": true, "endpoint": "http://otel:4318", "metrics": true, "traces": true, "propagate": false})
        );
        assert_eq!(
            snap["langfuse"]["host"],
            json!("https://cloud.langfuse.com")
        );
        assert_eq!(snap["langfuse"]["batch_size"], json!(5));
        assert_eq!(snap["langfuse"]["max_queue"], json!(10000));
        assert_eq!(snap["langfuse"]["include_content"], json!(false));
        assert_eq!(snap["alerts"]["thresholds"], json!([0.8, 1.0]));
        assert_eq!(
            snap["catalog_order"],
            json!(["llama", "mistral-large", "llama-small", "smart"])
        );
        assert_eq!(
            snap["model_catalog"][3]["targets"],
            json!([{"model": "mistral-large", "weight": 3}, {"model": "llama", "weight": 1}])
        );
        assert_eq!(snap["config_hash"].as_str().unwrap().len(), 64);
        // The hash covers everything but itself.
        let mut without = snap.clone();
        without.as_object_mut().unwrap().remove("config_hash");
        assert_eq!(snap["config_hash"], json!(config_hash(&without)));
        // And the document is a valid DpConfig.
        let dp = crate::config::DpConfig::from_config(&cfg, "sqlite://x.db").unwrap();
        assert_eq!(dp.models["smart"].targets[0].weight, 3);
        assert_eq!(dp.config_hash, snap["config_hash"]);
    }

    /// The catalog carries the informational billing markers — the flat-rate
    /// flag and the reference list prices — while a routing target carries
    /// only the reference prices it meters with, never the flag.
    #[test]
    fn catalog_carries_subscription_and_reference_prices() {
        let models = "
models:
  - name: abo
    provider: ollama
    upstream_model: llama3
    subscription: true
    input_price: 0
    output_price: 0
    reference_input_price: 3
    reference_output_price: 15
  - name: plain
    provider: ollama
    upstream_model: llama3
aliases:
  - name: combo
    targets: [abo, plain]
";
        let cfg = config(PROVIDERS, models, "{}", "{}", "{}");
        let snap = build_snapshot(&cfg, "sqlite://x.db");
        let catalog = snap["model_catalog"].as_array().expect("catalog list");
        let abo = catalog
            .iter()
            .find(|e| e["name"] == "abo")
            .expect("abo entry");
        assert_eq!(abo["subscription"], json!(true));
        assert_eq!(abo["reference_input_price"], json!(3.0));
        assert_eq!(abo["reference_output_price"], json!(15.0));
        assert_eq!(abo["input_price"], json!(0.0));
        assert_eq!(abo["output_price"], json!(0.0));
        let plain = catalog
            .iter()
            .find(|e| e["name"] == "plain")
            .expect("plain entry");
        assert_eq!(plain["subscription"], json!(false));
        assert_eq!(plain["reference_input_price"], Json::Null);
        assert_eq!(plain["reference_output_price"], Json::Null);
        let combo = catalog
            .iter()
            .find(|e| e["kind"] == "alias")
            .expect("alias entry");
        assert_eq!(combo["subscription"], json!(false));
        assert_eq!(combo["reference_input_price"], Json::Null);
        assert_eq!(combo["reference_output_price"], Json::Null);
        // Informational only: routing never sees the marker.
        let target = &snap["models"]["abo"]["targets"][0];
        assert!(target.get("subscription").is_none());
        assert_eq!(target["reference_input_price"], json!(3.0));
    }

    #[test]
    fn an_empty_policy_stays_an_explicit_opt_out() {
        let value = parse("guardrail_policies:\n  empty: {steps: []}\n").unwrap();
        let settings = crate::config::schema::validate_settings(&value).unwrap();
        assert_eq!(guardrail_runtime(&settings)["empty"], json!({"steps": []}));
    }

    #[test]
    fn enabled_usage_export_and_disabled_exporters() {
        let settings = "
limit_policies: {p: {rpm: 1}}
observability:
  s3_export: {enabled: true, bucket: usage, prefix: x/, compress: false, interval_seconds: 600}
  exporters:
    otel: {endpoint: http://otel:4318}
    prometheus: {token: scrape-token, require_auth: false}
";
        let cfg = config(PROVIDERS, MODELS, settings, "{}", "{}");
        let snap = build_snapshot(&cfg, "sqlite://x.db");
        assert_eq!(
            snap["s3_export"],
            json!({
                "enabled": true, "bucket": "usage", "endpoint_url": null, "region": null,
                "access_key_id": null, "secret_access_key": null, "prefix": "x/",
                "format": "jsonl", "compress": false, "interval_seconds": 600.0,
                "lag_seconds": 900.0
            })
        );
        assert_eq!(snap["audit_archive"], Json::Null);
        assert_eq!(snap["audit_archive_enabled"], json!(false));
        // A configured but disabled exporter is carried as None.
        assert_eq!(snap["otel"], Json::Null);
        assert_eq!(snap["langfuse"], Json::Null);
        // A token on a disabled exporter is not carried; the flag still is.
        assert_eq!(snap["prometheus_token"], Json::Null);
        assert_eq!(snap["prometheus_require_auth"], json!(false));
        assert_eq!(
            snap.get("default_limit_policy_key"),
            None,
            "keys carry no limits"
        );
        assert_eq!(snap["model_limit_policies"], json!({"mistral-large": "p"}));
        assert_eq!(snap["provider_limit_policies"], json!({}));
    }

    #[test]
    fn mcp_and_a2a_registries() {
        let mcp = "
servers:
  - id: plain
    region: eu
    base_url: http://127.0.0.1:1/mcp
    allowed_tools: [search]
    tool_call_price: 0.001
    tool_prices: {search: 0.002}
  - id: static
    region: eu
    base_url: http://127.0.0.1:1/mcp
    api_key: s
  - id: oauth
    region: other
    base_url: http://127.0.0.1:1/sse
    auth:
      token_url: http://127.0.0.1:1/token
      client_id: c
      client_secret: s
      flow: authorization_code
      authorization_url: http://127.0.0.1:1/authorize
  - id: cc
    region: eu
    base_url: http://127.0.0.1:1/mcp
    auth: {token_url: http://t, client_id: c, client_secret: s, scope: 'a b'}
";
        let a2a = "
agents:
  - id: helper
    region: eu
    base_url: http://127.0.0.1:1/a2a
    message_price: 0.5
";
        let cfg = config(PROVIDERS, MODELS, "limit_policies: {p: {rpm: 1}}", mcp, a2a);
        let snap = build_snapshot(&cfg, "sqlite://x.db");
        let modes: Vec<&str> = snap["mcp_server_detail"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["auth_mode"].as_str().unwrap())
            .collect();
        assert_eq!(
            modes,
            [
                "none",
                "api_key",
                "oauth_authorization_code",
                "oauth_client_credentials"
            ]
        );
        assert_eq!(
            snap["mcp_registry"][0]["tool_prices"],
            json!({"search": 0.002})
        );
        assert_eq!(snap["mcp_registry"][2]["auth"]["redirect_url"], Json::Null);
        assert_eq!(snap["mcp_registry"][3]["auth"]["scope"], json!("a b"));
        assert_eq!(
            snap["mcp_registry"][3]["auth"]["flow"],
            json!("client_credentials")
        );
        assert_eq!(
            snap["mcp_catalog"],
            json!([{"id": "plain", "region": "eu"}, {"id": "static", "region": "eu"}, {"id": "oauth", "region": "unassigned"}, {"id": "cc", "region": "eu"}])
        );
        assert_eq!(snap["a2a_registry"][0]["message_price"], json!(0.5));
        assert_eq!(snap["a2a_registry"][0]["card_url"], Json::Null);
        assert_eq!(snap["a2a_agents"], json!(["helper"]));
    }

    #[test]
    fn sorted_rendering_is_canonical() {
        let doc = json!({"b": [1, 2.5, 1e-7, "ü"], "a": {"z": null, "y": true}});
        assert_eq!(
            json_sorted(&doc),
            r#"{"a": {"y": true, "z": null}, "b": [1, 2.5, 1e-07, "\u00fc"]}"#
        );
    }
}
