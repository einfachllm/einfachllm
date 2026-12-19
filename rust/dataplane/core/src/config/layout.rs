//! The single-file config layout.
//!
//! One declarative table maps a path in ``einfachllm.yaml`` to a path in the
//! legacy file set; `split` turns one document into the per-file raw mappings
//! the loader validates. Unknown keys fail with a message that enumerates the
//! layout's children, and the layout test checks the table against
//! `SettingsConfig`.

use super::yaml::Value;

/// Document path → path in the legacy file set, `"<config-attr>.<field...>"`.
pub const LAYOUT: &[(&str, &str)] = &[
    // --- runtime: how the process runs -----------------------------------
    ("runtime.currency", "settings.currency"),
    ("runtime.headers.end_user", "settings.end_user_header"),
    ("runtime.headers.agent", "settings.agent_header"),
    ("runtime.headers.session", "settings.session_header"),
    (
        "runtime.http.max_connections",
        "settings.upstream_max_connections",
    ),
    (
        "runtime.http.max_keepalive_connections",
        "settings.upstream_max_keepalive_connections",
    ),
    (
        "runtime.http.keepalive_expiry_seconds",
        "settings.upstream_keepalive_expiry_seconds",
    ),
    (
        "runtime.caches.key_ttl_seconds",
        "settings.key_cache_ttl_seconds",
    ),
    (
        "runtime.caches.tenancy_ttl_seconds",
        "settings.tenancy_cache_ttl_seconds",
    ),
    (
        "runtime.caches.admin_principal_ttl_seconds",
        "settings.admin_principal_cache_ttl_seconds",
    ),
    (
        "runtime.caches.budget_spend_ttl_seconds",
        "settings.budget_spend_cache_ttl_seconds",
    ),
    (
        "runtime.caches.mcp_tools_ttl_seconds",
        "settings.mcp_tools_list_ttl_seconds",
    ),
    (
        "runtime.caches.a2a_card_ttl_seconds",
        "settings.a2a_card_ttl_seconds",
    ),
    (
        "runtime.responses_state.enabled",
        "settings.responses_state_enabled",
    ),
    (
        "runtime.responses_state.ttl_seconds",
        "settings.responses_state_ttl_seconds",
    ),
    ("runtime.smtp", "settings.smtp"),
    // --- routing: where a request goes ------------------------------------
    ("routing.providers", "providers.providers"),
    ("routing.models", "models.models"),
    ("routing.aliases", "models.aliases"),
    (
        "routing.upstream_model_check",
        "settings.upstream_model_check",
    ),
    ("routing.cache_ratio", "settings.cache_ratio"),
    (
        "routing.resilience.first_byte_timeout_seconds",
        "settings.first_byte_timeout_seconds",
    ),
    (
        "routing.resilience.request_deadline_seconds",
        "settings.request_deadline_seconds",
    ),
    (
        "routing.resilience.max_request_body_bytes",
        "settings.max_request_body_bytes",
    ),
    (
        "routing.resilience.retries.per_target",
        "settings.retries_per_target",
    ),
    (
        "routing.resilience.retries.backoff_base_seconds",
        "settings.retry_backoff_base_seconds",
    ),
    (
        "routing.resilience.circuit_breaker.failures",
        "settings.circuit_breaker_failures",
    ),
    (
        "routing.resilience.circuit_breaker.cooldown_seconds",
        "settings.circuit_breaker_cooldown_seconds",
    ),
    (
        "routing.resilience.circuit_breaker.error_ratio",
        "settings.circuit_breaker_error_ratio",
    ),
    (
        "routing.resilience.circuit_breaker.window_seconds",
        "settings.circuit_breaker_window_seconds",
    ),
    (
        "routing.resilience.provider_cooldown.seconds",
        "settings.provider_cooldown_seconds",
    ),
    (
        "routing.resilience.provider_cooldown.sync_seconds",
        "settings.provider_cooldown_sync_seconds",
    ),
    (
        "routing.resilience.health_check.interval_seconds",
        "settings.health_check_interval_seconds",
    ),
    (
        "routing.resilience.redis.url",
        "settings.rate_limit_redis_url",
    ),
    (
        "routing.resilience.redis.timeout_seconds",
        "settings.rate_limit_redis_timeout_seconds",
    ),
    // --- governance: who may spend how much -------------------------------
    ("governance.limit_policies", "settings.limit_policies"),
    ("governance.budget_policies", "settings.budget_policies"),
    ("governance.defaults", "settings.default_limit_policies"),
    ("governance.model_rate_limits", "settings.model_rate_limits"),
    (
        "governance.budget_hold_seconds",
        "settings.budget_hold_seconds",
    ),
    ("governance.open_regions", "settings.open_regions"),
    (
        "governance.tpm_default_max_completion_tokens",
        "settings.tpm_default_max_completion_tokens",
    ),
    (
        "governance.guardrails.policies",
        "settings.guardrail_policies",
    ),
    (
        "governance.guardrails.default",
        "settings.default_guardrail_policy",
    ),
    // --- access: who gets in ----------------------------------------------
    ("access.custom_roles", "settings.custom_roles"),
    // Retired (API-key login was removed): still mapped so a document that
    // carries it loads; the value is ignored.
    ("access.login.api_key", "settings.api_key_login"),
    ("access.login.password", "settings.password_login"),
    ("access.login.master_key", "settings.master_key_login"),
    ("access.login.model_catalog", "settings.login_model_catalog"),
    (
        "access.login.show_providers",
        "settings.login_show_providers",
    ),
    (
        "access.admin_ui.hidden_pages",
        "settings.admin_hidden_pages",
    ),
    (
        "access.login.session_cookie_secure",
        "settings.session_cookie_secure",
    ),
    (
        "access.max_key_lifetime_days",
        "settings.max_key_lifetime_days",
    ),
    ("access.webauthn.rp_id", "settings.webauthn_rp_id"),
    ("access.webauthn.origin", "settings.webauthn_origin"),
    ("access.invites.ttl_hours", "settings.invite_ttl_hours"),
    ("access.invites.base_url", "settings.invite_base_url"),
    ("access.sso", "settings.sso"),
    ("access.oauth", "settings.oauth"),
    ("access.scim", "settings.scim"),
    (
        "access.workload_identity.issuers",
        "settings.workload_issuers",
    ),
    ("access.delegation.header", "settings.delegation_header"),
    ("access.delegation.issuers", "settings.delegation_issuers"),
    ("access.chains.header", "settings.chain_header"),
    ("access.chains.max_depth", "settings.chain_max_depth"),
    (
        "access.chains.max_lifetime_seconds",
        "settings.chain_max_lifetime_seconds",
    ),
    // --- observability: what is visible afterwards ------------------------
    ("observability.usage", "settings.observability.usage"),
    (
        "observability.audit_log",
        "settings.observability.audit_log",
    ),
    (
        "observability.inference_audit",
        "settings.observability.inference_audit",
    ),
    (
        "observability.exporters",
        "settings.observability.exporters",
    ),
    ("observability.rollup", "settings.observability.rollup"),
    (
        "observability.s3_export",
        "settings.observability.s3_export",
    ),
    (
        "observability.usage_retention_days",
        "settings.observability.usage_retention_days",
    ),
    (
        "observability.server_timing",
        "settings.observability.server_timing",
    ),
    ("observability.audit", "settings.audit"),
    ("observability.alerts", "settings.alerts"),
    // --- upstreams: the non-LLM upstreams ---------------------------------
    ("upstreams.mcp.servers", "mcp.servers"),
    ("upstreams.a2a.agents", "a2a.agents"),
    (
        "upstreams.a2a.public_base_url",
        "settings.a2a_public_base_url",
    ),
    // --- tenancy: who exists (seed only) ----------------------------------
    ("tenancy.organizations", "tenancy.organizations"),
    ("tenancy.teams", "tenancy.teams"),
    ("tenancy.users", "tenancy.users"),
];

/// Top-level document sections, in write order.
pub const SECTIONS: &[&str] = &[
    "runtime",
    "routing",
    "governance",
    "access",
    "observability",
    "upstreams",
    "tenancy",
];

/// Master-key or full-admin human only: roles, login switches and spend policies.
pub const PROTECTED_SECTIONS: &[&str] = &["access", "governance"];

/// The database owns tenancy; the section is a one-time seed.
pub const READ_ONLY_SECTIONS: &[&str] = &["tenancy"];

fn ancestors(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path.split('.').collect();
    (1..parts.len()).map(|i| parts[..i].join(".")).collect()
}

/// Paths that lead to a leaf, so a walk knows to recurse.
fn groups() -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for (path, _) in LAYOUT {
        out.extend(ancestors(path));
    }
    out
}

/// The keys valid directly below `path` (empty string = the root), sorted.
pub fn children_of(path: &str) -> Vec<String> {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}.")
    };
    let depth = prefix.split('.').count().saturating_sub(1);
    let mut out: Vec<String> = LAYOUT
        .iter()
        .flat_map(|(candidate, _)| [*candidate])
        .chain(groups().iter().map(|s| s.as_str()))
        .filter(|candidate| candidate.starts_with(&prefix) && *candidate != path)
        .map(|candidate| {
            candidate
                .split('.')
                .nth(depth)
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The `unknown config key` error, with the layout's children enumerated.
fn unknown_key(path: &str) -> String {
    let (parent, where_) = match path.rsplit_once('.') {
        Some((parent, _)) => (
            parent,
            format!("under {} ", super::super::textfmt::quote(parent)),
        ),
        None => ("", "at the top level ".to_string()),
    };
    let children: Vec<String> = children_of(parent)
        .iter()
        .map(|c| super::super::textfmt::quote(c))
        .collect();
    format!(
        "unknown config key {}: {}the layout defines {}",
        super::super::textfmt::quote(path),
        where_,
        children.join(", ")
    )
}

fn assign(target: &mut Value, path: &str, value: Value) {
    // Set `target` at a dotted path, creating intermediate mappings; the
    // last segment is the key that receives `value`.
    let parts: Vec<&str> = path.split('.').collect();
    let mut node = target;
    for (i, part) in parts.iter().enumerate() {
        let dict = node.as_dict_mut().expect("intermediate nodes are mappings");
        if i == parts.len() - 1 {
            match dict
                .iter_mut()
                .position(|(k, _)| matches!(k, Value::Str(s) if s.as_str() == *part))
            {
                Some(index) => dict[index].1 = value,
                None => dict.push((Value::Str(part.to_string()), value)),
            }
            return;
        }
        let index = match dict
            .iter()
            .position(|(k, _)| matches!(k, Value::Str(s) if s.as_str() == *part))
        {
            Some(index) => index,
            None => {
                dict.push((Value::Str(part.to_string()), Value::Dict(Vec::new())));
                dict.len() - 1
            }
        };
        node = &mut dict[index].1;
    }
}

/// The inverse of [`split`]: per-file raw mappings → one document
/// (`layout.merge`). Keys the source files do not set are left out, so a
/// merged document is as short as the config it came from; anything the
/// source files hold that no section claims is an error rather than a
/// silent drop.
pub fn merge(files: &[(String, Value)]) -> Result<Value, String> {
    let mut document = Value::Dict(Vec::new());
    for (doc_path, flat) in LAYOUT {
        let (file_name, rest) = flat.split_once('.').expect("layout targets have a file");
        let Some(mut node) = files
            .iter()
            .find(|(name, _)| name == file_name)
            .map(|(_, v)| v)
        else {
            continue;
        };
        let mut found = true;
        for part in rest.split('.') {
            match node.as_dict().and_then(|entries| Value::get(entries, part)) {
                Some(child) => node = child,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if found {
            assign(&mut document, doc_path, node.clone());
        }
    }
    let mut unclaimed = unclaimed_paths(files);
    unclaimed.sort();
    if !unclaimed.is_empty() {
        return Err(format!(
            "these keys have no place in the single-file layout: {} — add them to \
             the LAYOUT table in core/src/config/layout.rs",
            unclaimed.join(", ")
        ));
    }
    let entries = document.as_dict().cloned().unwrap_or_default();
    Ok(Value::Dict(
        SECTIONS
            .iter()
            .filter_map(|section| {
                Value::get(&entries, section)
                    .map(|v| (Value::Str((*section).to_string()), v.clone()))
            })
            .collect(),
    ))
}

/// Flat paths present in the source files that the layout does not map.
fn unclaimed_paths(files: &[(String, Value)]) -> Vec<String> {
    let claimed: std::collections::BTreeSet<&str> = LAYOUT.iter().map(|(_, f)| *f).collect();
    let mut prefixes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for flat in &claimed {
        let parts: Vec<&str> = flat.split('.').collect();
        for n in 1..parts.len() {
            prefixes.insert(parts[..n].join("."));
        }
    }
    fn walk(
        node: &Value,
        path: String,
        claimed: &std::collections::BTreeSet<&str>,
        prefixes: &std::collections::BTreeSet<String>,
        found: &mut Vec<String>,
    ) {
        if claimed.contains(path.as_str()) {
            return;
        }
        let Some(entries) = node.as_dict().filter(|_| prefixes.contains(&path)) else {
            found.push(path);
            return;
        };
        for (key, value) in entries {
            let key = key.as_str().map(str::to_string).unwrap_or_default();
            walk(value, format!("{path}.{key}"), claimed, prefixes, found);
        }
    }
    let mut found = Vec::new();
    for (file_name, raw) in files {
        let Some(entries) = raw.as_dict() else {
            continue;
        };
        for (key, value) in entries {
            let key = key.as_str().map(str::to_string).unwrap_or_default();
            walk(
                value,
                format!("{file_name}.{key}"),
                &claimed,
                &prefixes,
                &mut found,
            );
        }
    }
    found
}

/// One `einfachllm.yaml` document → the per-file raw mappings
/// (`{"settings": {...}, ...}`), exactly what the legacy loader read.
pub fn split(document: &Value) -> Result<Vec<(String, Value)>, String> {
    if document.as_dict().is_none() {
        return Err("the config document must be a mapping at the top level".to_string());
    }
    let group_paths = groups();
    let mut out: Vec<(String, Value)> = Vec::new();
    fn walk(
        out: &mut Vec<(String, Value)>,
        group_paths: &std::collections::BTreeSet<String>,
        node: &Value,
        path: &str,
    ) -> Result<(), String> {
        if let Some((_, flat)) = LAYOUT.iter().find(|(p, _)| *p == path) {
            let (file_name, rest) = flat.split_once('.').expect("layout targets have a file");
            let target = match out.iter_mut().find(|(name, _)| name == file_name) {
                Some((_, v)) => v,
                None => {
                    out.push((file_name.to_string(), Value::Dict(Vec::new())));
                    &mut out.last_mut().expect("just pushed").1
                }
            };
            assign(target, rest, node.clone());
            return Ok(());
        }
        if !group_paths.contains(path) {
            return Err(unknown_key(path));
        }
        let Some(entries) = node.as_dict() else {
            let kind = match node {
                Value::List(_) => "a list",
                Value::Int(_) | Value::Float(_) => "a number",
                Value::Bool(_) => "a boolean",
                Value::Null => "null",
                _ => "a string",
            };
            return Err(format!(
                "config key {} groups other keys, so it must be an object, not {kind}",
                super::super::textfmt::quote(path),
            ));
        };
        for (key, value) in entries {
            let name = super::checks::key_text(key);
            walk(out, group_paths, value, &format!("{path}.{name}"))?;
        }
        Ok(())
    }
    for (key, value) in document.as_dict().expect("checked above") {
        let name = super::checks::key_text(key);
        walk(&mut out, &group_paths, value, &name)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Value {
        super::super::yaml::parse(text).expect("yaml")
    }

    #[test]
    fn splits_into_sections() {
        let doc = parse(
            "runtime:\n  currency: EUR\nrouting:\n  cache_ratio: 0.5\ntenancy:\n  teams: []\n",
        );
        let out = split(&doc).expect("split");
        let settings = out.iter().find(|(n, _)| n == "settings").expect("settings");
        assert_eq!(
            Value::get(settings.1.as_dict().unwrap(), "currency").unwrap(),
            &Value::Str("EUR".into())
        );
        // runtime.currency and routing.cache_ratio both land in settings.
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn unknown_keys_name_the_children() {
        let doc = parse("runtime:\n  currancy: EUR\n");
        let err = split(&doc).unwrap_err();
        assert_eq!(
            err,
            "unknown config key 'runtime.currancy': under 'runtime' the layout defines \
             'caches', 'currency', 'headers', 'http', 'responses_state', 'smtp'"
        );
    }

    #[test]
    fn scalar_where_mapping_expected() {
        let doc = parse("governance: 5\n");
        let err = split(&doc).unwrap_err();
        assert_eq!(
            err,
            "config key 'governance' groups other keys, so it must be an object, not a number"
        );
    }

    #[test]
    fn document_must_be_mapping() {
        let doc = parse("- 1\n");
        assert_eq!(
            split(&doc).unwrap_err(),
            "the config document must be a mapping at the top level"
        );
    }

    #[test]
    fn layout_paths_are_unique() {
        let mut paths: Vec<&str> = LAYOUT.iter().map(|(p, _)| *p).collect();
        paths.sort_unstable();
        let len = paths.len();
        paths.dedup();
        assert_eq!(paths.len(), len, "duplicate LAYOUT document path");
        let mut targets: Vec<&str> = LAYOUT.iter().map(|(_, t)| *t).collect();
        targets.sort_unstable();
        let len = targets.len();
        targets.dedup();
        assert_eq!(targets.len(), len, "duplicate LAYOUT target");
    }
}
