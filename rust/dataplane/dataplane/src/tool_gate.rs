//! Unified `/v1` tool & skill gating and local tool Policy Decision Point
//! (`POST /v1/policy/authorize-tool`).
//!
//! Enforces the same `tool_access` policy ladder as `/mcp` (org ceiling, team
//! ceiling, personal layer, delegated human, and chain ancestors) over:
//! - `/v1` request `tools[]` declarations (`filter` or `reject`),
//! - `/v1` response model-generated tool calls & argument rules (plugged into
//!   `response_guard.rs` for both buffered and streaming responses),
//! - registered `skills` approval + hash verification + capability attenuation,
//! - local tool / skill authorization via `POST /v1/policy/authorize-tool`.
//!
//! For `mcp_tool` the PDP applies the `/mcp` `tools/call` gate itself
//! (`mcp::reach_denial` then `mcp::tool_denial`, the helpers `/mcp` calls), so
//! its decision matches the gateway's own; a server outside the caller's
//! reach is reported as `unknown_server` whatever withheld it.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};

use einfachllm_core::auth::Principal;
use einfachllm_core::config::DpConfig;
use einfachllm_core::errors::error_response;
use einfachllm_core::mcp_arg::ArgAction;
use einfachllm_core::policy::tool_access::{self, ArgRuleScope, LlmToolMode, ToolAccessBody};
use einfachllm_core::skills;

use crate::proxy::{self, AppState};

/// Optional request header declaring the active skill for capability
/// attenuation on `/v1`.
pub(crate) const SKILL_HEADER: &str = "einfachllm-skill";

fn resolve_layers<'a>(
    config: &'a DpConfig,
    p: &Principal,
) -> (
    Option<&'a ToolAccessBody>,
    Option<&'a ToolAccessBody>,
    Option<&'a ToolAccessBody>,
) {
    let policies = &config.tool_access_policies;
    let org = tool_access::ceiling(p.org_tool_policy.as_deref(), policies);
    let team = tool_access::ceiling(p.team_tool_policy.as_deref(), policies);
    let (_, personal) = tool_access::personal(
        p.key_tool_policy.as_deref(),
        p.user_tool_policy.as_deref(),
        config.default_tool_access_policy.as_deref(),
        policies,
    );
    (org, team, personal)
}

/// Evaluate `/v1` or local LLM tool access across the full principal ladder
/// (caller, delegated human, and chain ancestors).
pub(crate) fn llm_tool_denial(
    config: &DpConfig,
    p: &Principal,
    tool: &str,
) -> Option<&'static str> {
    let (org, team, personal) = resolve_layers(config, p);
    tool_access::evaluate_llm_tool(org, team, personal, tool)
        .err()
        .map(|l| l.reason())
        .or_else(|| {
            let d = p.delegation.as_ref()?;
            let d_team =
                tool_access::ceiling(d.team_tool_policy.as_deref(), &config.tool_access_policies);
            let (_, d_personal) = tool_access::personal(
                None,
                d.user_tool_policy.as_deref(),
                config.default_tool_access_policy.as_deref(),
                &config.tool_access_policies,
            );
            tool_access::evaluate_llm_tool(org, d_team, d_personal, tool)
                .err()
                .map(|l| l.reason())
        })
        .or_else(|| {
            p.chain_ancestors
                .iter()
                .find_map(|ancestor| llm_tool_denial(config, ancestor, tool))
        })
}

/// Evaluate skill access across the full principal ladder.
pub(crate) fn skill_denial(config: &DpConfig, p: &Principal, skill: &str) -> Option<&'static str> {
    let (org, team, personal) = resolve_layers(config, p);
    tool_access::evaluate_skill(org, team, personal, skill)
        .err()
        .map(|l| l.reason())
        .or_else(|| {
            let d = p.delegation.as_ref()?;
            let d_team =
                tool_access::ceiling(d.team_tool_policy.as_deref(), &config.tool_access_policies);
            let (_, d_personal) = tool_access::personal(
                None,
                d.user_tool_policy.as_deref(),
                config.default_tool_access_policy.as_deref(),
                &config.tool_access_policies,
            );
            tool_access::evaluate_skill(org, d_team, d_personal, skill)
                .err()
                .map(|l| l.reason())
        })
        .or_else(|| {
            p.chain_ancestors
                .iter()
                .find_map(|ancestor| skill_denial(config, ancestor, skill))
        })
}

/// Whether any layer in the principal ladder declares `/v1` `llm_tools` or
/// `llm_tool`-scoped `arg_rules`.
pub(crate) fn has_llm_tool_controls(config: &DpConfig, p: &Principal) -> bool {
    let (org, team, personal) = resolve_layers(config, p);
    if tool_access::has_llm_tool_controls(org, team, personal) {
        return true;
    }
    if let Some(d) = p.delegation.as_ref() {
        let d_team =
            tool_access::ceiling(d.team_tool_policy.as_deref(), &config.tool_access_policies);
        let (_, d_personal) = tool_access::personal(
            None,
            d.user_tool_policy.as_deref(),
            config.default_tool_access_policy.as_deref(),
            &config.tool_access_policies,
        );
        if tool_access::has_llm_tool_controls(org, d_team, d_personal) {
            return true;
        }
    }
    p.chain_ancestors
        .iter()
        .any(|ancestor| has_llm_tool_controls(config, ancestor))
}

/// Effective `/v1` request-side mode (`Reject` wins over `Filter`).
pub(crate) fn effective_llm_tool_mode(config: &DpConfig, p: &Principal) -> LlmToolMode {
    let (org, team, personal) = resolve_layers(config, p);
    if tool_access::effective_llm_tool_mode(org, team, personal) == LlmToolMode::Reject {
        return LlmToolMode::Reject;
    }
    if let Some(d) = p.delegation.as_ref() {
        let d_team =
            tool_access::ceiling(d.team_tool_policy.as_deref(), &config.tool_access_policies);
        let (_, d_personal) = tool_access::personal(
            None,
            d.user_tool_policy.as_deref(),
            config.default_tool_access_policy.as_deref(),
            &config.tool_access_policies,
        );
        if tool_access::effective_llm_tool_mode(org, d_team, d_personal) == LlmToolMode::Reject {
            return LlmToolMode::Reject;
        }
    }
    if p.chain_ancestors
        .iter()
        .any(|a| effective_llm_tool_mode(config, a) == LlmToolMode::Reject)
    {
        return LlmToolMode::Reject;
    }
    LlmToolMode::Filter
}

/// Evaluate policy-level argument rules across the full principal ladder.
/// Block takes precedence over log across all layers and ancestors.
pub(crate) fn arg_rule_verdict(
    config: &DpConfig,
    p: &Principal,
    scope: ArgRuleScope,
    tool: &str,
    arguments: Option<&Value>,
) -> Option<(&'static str, ArgAction)> {
    let (org, team, personal) = resolve_layers(config, p);
    let mut first_log = None;
    let mut check = |verdict: Option<(tool_access::DenialLayer, ArgAction)>| -> Option<(&'static str, ArgAction)> {
        match verdict {
            Some((layer, ArgAction::Block)) => Some((layer.reason(), ArgAction::Block)),
            Some((layer, ArgAction::Log)) if first_log.is_none() => {
                first_log = Some((layer.reason(), ArgAction::Log));
                None
            }
            _ => None,
        }
    };
    if let Some(block) = check(tool_access::evaluate_arg_rules(
        org, team, personal, scope, tool, arguments,
    )) {
        return Some(block);
    }
    if let Some(d) = p.delegation.as_ref() {
        let d_team =
            tool_access::ceiling(d.team_tool_policy.as_deref(), &config.tool_access_policies);
        let (_, d_personal) = tool_access::personal(
            None,
            d.user_tool_policy.as_deref(),
            config.default_tool_access_policy.as_deref(),
            &config.tool_access_policies,
        );
        if let Some(block) = check(tool_access::evaluate_arg_rules(
            org, d_team, d_personal, scope, tool, arguments,
        )) {
            return Some(block);
        }
    }
    for ancestor in &p.chain_ancestors {
        match arg_rule_verdict(config, ancestor, scope, tool, arguments) {
            Some((layer, ArgAction::Block)) => return Some((layer, ArgAction::Block)),
            Some((layer, ArgAction::Log)) if first_log.is_none() => {
                first_log = Some((layer, ArgAction::Log));
            }
            _ => {}
        }
    }
    first_log
}

fn declared_tool_name(tool: &Value) -> Option<&str> {
    // OpenAI Chat Completions: { "type": "function", "function": { "name": "..." } }
    if let Some(name) = tool
        .get("function")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
    {
        return Some(name);
    }
    // Anthropic Messages / OpenAI Responses: { "name": "..." }
    if let Some(name) = tool.get("name").and_then(Value::as_str) {
        return Some(name);
    }
    // OpenAI Responses built-in / client tools (`local_shell`,
    // `computer_use_preview`, hosted tools) carry only a type, no name. Use
    // the type as their policy name so an allowlist/reject mode can see them
    // instead of passing them through as an unrecognized entry.
    tool.get("type")
        .and_then(Value::as_str)
        .filter(|kind| !kind.is_empty() && *kind != "function" && *kind != "custom")
}

fn forced_tool_choice_name(payload: &Value) -> Option<&str> {
    let tc = payload.get("tool_choice")?;
    if let Some(name) = tc
        .get("function")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
    {
        return Some(name);
    }
    if let Some(name) = tc.get("name").and_then(Value::as_str) {
        return Some(name);
    }
    // A bare `type` names a built-in tool (`{"type": "local_shell"}`) unless
    // it is a selection mode: Anthropic `auto`/`any`/`none`/`tool`, OpenAI
    // `allowed_tools`/`function`/`custom`. A mode forces no tool.
    tc.get("type").and_then(Value::as_str).filter(|kind| {
        !matches!(
            *kind,
            "" | "function"
                | "custom"
                | "allowed_tools"
                | "auto"
                | "any"
                | "none"
                | "tool"
                | "required"
        )
    })
}

fn legacy_function_name(function: &Value) -> Option<&str> {
    function.get("name").and_then(Value::as_str)
}

fn forced_legacy_function_call_name(payload: &Value) -> Option<&str> {
    payload
        .get("function_call")
        .and_then(|call| call.get("name"))
        .and_then(Value::as_str)
}

/// A client-executed OpenAI Responses built-in call: its policy name (the
/// declared tool type) and the item field that carries its payload. These
/// carry no `name`, and the client runs them, so `llm_tools` and the active
/// skill gate them on the response like function calls. Hosted calls
/// (`web_search_call`, `file_search_call`, `code_interpreter_call`,
/// `mcp_call`, ...) already ran at the provider when the response arrives:
/// they are gated on the request declaration only, and their items and
/// stream events pass through unchanged.
pub(crate) fn responses_builtin_call(item_type: &str) -> Option<(&'static str, &'static str)> {
    match item_type {
        "local_shell_call" => Some(("local_shell", "action")),
        "computer_call" => Some(("computer_use_preview", "action")),
        _ => None,
    }
}

/// A skill-header refusal before dispatch, in the shape both HTTP error
/// responses and MCP JSON-RPC errors can render.
pub(crate) struct SkillRefusal {
    pub status: StatusCode,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Debug, PartialEq)]
enum DeclaredSkill<'a> {
    Absent,
    Invalid,
    Present(&'a str),
}

/// Parse the optional `EinfachLLM-Skill` header without treating an
/// unreadable or empty declared value as if no skill were supplied.
fn declared_skill(headers: &HeaderMap) -> DeclaredSkill<'_> {
    let Some(raw) = headers.get(SKILL_HEADER) else {
        return DeclaredSkill::Absent;
    };
    let Ok(text) = raw.to_str() else {
        return DeclaredSkill::Invalid;
    };
    let skill_id = text.trim();
    if skill_id.is_empty() {
        DeclaredSkill::Invalid
    } else {
        DeclaredSkill::Present(skill_id)
    }
}

/// Resolve and authorize the optional `EinfachLLM-Skill` request header.
/// Shared by `/v1` and `/mcp` so a skill's approval, hash, and attenuation
/// cannot differ between the two surfaces. A declared skill must always be
/// a readable, approved registry row: invalid headers, inactive rows, and
/// unregistered ids all get the same caller-visible refusal and the same
/// `skill.not_approved` audit action, so the header cannot be used to probe
/// registry state.
pub(crate) async fn load_active_skill(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<Option<Arc<skills::SkillRow>>, SkillRefusal> {
    let skill_id = match declared_skill(headers) {
        DeclaredSkill::Absent => return Ok(None),
        DeclaredSkill::Invalid => {
            proxy::audit_denial(
                state,
                principal,
                "skill.not_approved",
                "<invalid>",
                request_id,
            );
            return Err(SkillRefusal {
                status: StatusCode::FORBIDDEN,
                kind: "skill_not_approved",
                message: "skill is not approved".to_owned(),
            });
        }
        DeclaredSkill::Present(skill_id) => skill_id,
    };
    if let Some(_reason) = skill_denial(config, principal, skill_id) {
        proxy::audit_denial(state, principal, "skill.denied", skill_id, request_id);
        return Err(SkillRefusal {
            status: StatusCode::FORBIDDEN,
            kind: "skill_access_denied",
            message: format!(
                "skill {} is not permitted by policy",
                einfachllm_core::textfmt::quote(skill_id)
            ),
        });
    }
    let refusal = || {
        proxy::audit_denial(state, principal, "skill.not_approved", skill_id, request_id);
        SkillRefusal {
            status: StatusCode::FORBIDDEN,
            kind: "skill_not_approved",
            message: format!(
                "skill {} is not approved",
                einfachllm_core::textfmt::quote(skill_id)
            ),
        }
    };
    match skills::get(&state.db, skill_id).await {
        Ok(Some(row)) if row.is_active_approved() => Ok(Some(Arc::new(row))),
        // Keep missing and inactive rows on one public refusal and one audit
        // action; the registry is administratively readable, not probeable.
        Ok(Some(_)) | Ok(None) => Err(refusal()),
        Err(_) => Err(SkillRefusal {
            status: StatusCode::SERVICE_UNAVAILABLE,
            kind: "service_unavailable",
            message: "skill registry unavailable".to_owned(),
        }),
    }
}

/// Gate `/v1` request `tools[]` definitions (and optional `EinfachLLM-Skill`
/// header attenuation) before forwarding to the upstream provider.
pub(crate) async fn gate_v1_request_tools(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    headers: &HeaderMap,
    mut payload: Value,
    request_id: &str,
) -> Result<(Value, Option<Arc<skills::SkillRow>>), Response> {
    let active_skill = match load_active_skill(state, config, principal, headers, request_id).await
    {
        Ok(skill) => skill,
        Err(refusal) => {
            return Err(error_response(
                refusal.status,
                refusal.kind,
                &refusal.message,
                request_id,
            ));
        }
    };

    if active_skill.is_none() && !has_llm_tool_controls(config, principal) {
        return Ok((payload, None));
    }

    let mode = effective_llm_tool_mode(config, principal);
    let is_permitted = |name: &str| -> bool {
        if llm_tool_denial(config, principal, name).is_some() {
            return false;
        }
        if let Some(skill) = &active_skill {
            if !skill.permits_llm_tool(name) {
                return false;
            }
        }
        true
    };

    for forced in [
        forced_tool_choice_name(&payload),
        forced_legacy_function_call_name(&payload),
    ]
    .into_iter()
    .flatten()
    {
        if !is_permitted(forced) {
            proxy::audit_denial(state, principal, "llm.tool.denied", forced, request_id);
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "tool_access_denied",
                &format!(
                    "tool {} is not permitted by policy",
                    einfachllm_core::textfmt::quote(forced)
                ),
                request_id,
            ));
        }
    }

    let mut removed = Vec::new();
    if let Some(tools) = payload.get_mut("tools").and_then(Value::as_array_mut) {
        tools.retain(|tool| match declared_tool_name(tool) {
            Some(name) if !is_permitted(name) => {
                removed.push(name.to_owned());
                false
            }
            Some(_) => true,
            None => {
                // Fail closed: an unnameable tool entry cannot be checked
                // against the policy/skill, so it is not forwarded.
                removed.push("<unnamed>".to_owned());
                false
            }
        });
    }
    // Legacy Chat Completions `functions[]` are the same declarations in the
    // older shape; leaving them alone silently bypassed reject/filter mode.
    if let Some(functions) = payload.get_mut("functions").and_then(Value::as_array_mut) {
        functions.retain(|function| match legacy_function_name(function) {
            Some(name) if !is_permitted(name) => {
                removed.push(name.to_owned());
                false
            }
            Some(_) => true,
            None => {
                removed.push("<unnamed>".to_owned());
                false
            }
        });
    }
    if !removed.is_empty() {
        if mode == LlmToolMode::Reject {
            proxy::audit_denial(state, principal, "llm.tool.denied", &removed[0], request_id);
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "tool_access_denied",
                &format!(
                    "tool {} is not permitted by policy",
                    einfachllm_core::textfmt::quote(&removed[0])
                ),
                request_id,
            ));
        }
        for name in &removed {
            proxy::audit_denial(state, principal, "llm.tool.filtered", name, request_id);
        }
    }

    Ok((payload, active_skill))
}

/// Extract `(tool_name, parsed_arguments)` pairs from a `/v1` response or
/// assembled streaming tool-call value across Chat, Messages, and Responses.
fn extract_response_tool_calls(value: &Value) -> Vec<(String, Option<Value>)> {
    let mut out = Vec::new();
    // OpenAI Chat Completions: choices[].message.tool_calls[] and legacy function_call
    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for choice in choices {
            let Some(msg) = choice.get("message") else {
                continue;
            };
            if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    if let Some(func) = call.get("function") {
                        if let Some(name) = func.get("name").and_then(Value::as_str) {
                            let args = func
                                .get("arguments")
                                .and_then(Value::as_str)
                                .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
                            out.push((name.to_owned(), args));
                        }
                    }
                }
            }
            if let Some(func) = msg.get("function_call") {
                if let Some(name) = func.get("name").and_then(Value::as_str) {
                    let args = func
                        .get("arguments")
                        .and_then(Value::as_str)
                        .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
                    out.push((name.to_owned(), args));
                }
            }
        }
    }
    // Anthropic Messages: content[] blocks with type == "tool_use"
    if let Some(content) = value.get("content").and_then(Value::as_array) {
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                if let Some(name) = block.get("name").and_then(Value::as_str) {
                    out.push((name.to_owned(), block.get("input").cloned()));
                }
            }
        }
    }
    // OpenAI Responses: output[] items. Function/custom calls carry `name`;
    // client-executed built-in calls (`local_shell_call`, `computer_call`)
    // have only a type and map through `responses_builtin_call`.
    if let Some(output) = value.get("output").and_then(Value::as_array) {
        let parse_args = |raw: Option<&Value>| match raw {
            Some(Value::String(raw)) => serde_json::from_str::<Value>(raw).ok(),
            Some(obj) if obj.is_object() => Some(obj.clone()),
            _ => None,
        };
        for item in output {
            let Some(kind) = item.get("type").and_then(Value::as_str) else {
                continue;
            };
            if matches!(kind, "function_call" | "custom_tool_call") {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    let args = parse_args(item.get("arguments").or_else(|| item.get("input")));
                    out.push((name.to_owned(), args));
                }
            } else if let Some((name, field)) = responses_builtin_call(kind) {
                out.push((name.to_owned(), parse_args(item.get(field))));
            }
        }
    }
    out
}

/// Inspect one model-generated `/v1` tool call (buffered or streamed) against
/// `llm_tools`, active skill attenuation, and policy-level `arg_rules`.
/// Returns `Some((code, message))` on block. Never records argument values.
pub(crate) fn check_single_tool_call(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    active_skill: Option<&skills::SkillRow>,
    name: &str,
    args: Option<&Value>,
    request_id: &str,
) -> Option<(&'static str, String)> {
    if active_skill.is_none() && !has_llm_tool_controls(config, principal) {
        return None;
    }
    if llm_tool_denial(config, principal, name).is_some() {
        proxy::audit_denial(state, principal, "llm.tool.call.denied", name, request_id);
        return Some((
            "tool_access_denied",
            format!(
                "tool call {} blocked by tool access policy",
                einfachllm_core::textfmt::quote(name)
            ),
        ));
    }
    if let Some(skill) = active_skill {
        if !skill.permits_llm_tool(name) {
            proxy::audit_denial(state, principal, "skill.tool.call.denied", name, request_id);
            return Some((
                "skill_attenuation_denied",
                format!(
                    "tool call {} blocked by active skill bounds",
                    einfachllm_core::textfmt::quote(name)
                ),
            ));
        }
    }
    if let Some((_layer, action)) =
        arg_rule_verdict(config, principal, ArgRuleScope::LlmTool, name, args)
    {
        match action {
            ArgAction::Block => {
                proxy::audit_denial(state, principal, "llm.tool.arg.denied", name, request_id);
                return Some((
                    "tool_arg_denied",
                    format!(
                        "tool call {} blocked by argument policy",
                        einfachllm_core::textfmt::quote(name)
                    ),
                ));
            }
            ArgAction::Log => {
                proxy::audit_success(state, principal, "llm.tool.arg.log", name, request_id);
            }
        }
    }
    None
}

/// Inspect model-generated `/v1` tool calls in a response envelope against
/// `llm_tools`, active skill bounds, and `arg_rules`.
/// Returns `Some((code, message))` on block. Never records argument values.
pub(crate) fn check_response_tool_calls(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    active_skill: Option<&skills::SkillRow>,
    value: &Value,
    request_id: &str,
) -> Option<(&'static str, String)> {
    if active_skill.is_none() && !has_llm_tool_controls(config, principal) {
        return None;
    }
    for (name, args) in extract_response_tool_calls(value) {
        if let Some(denied) = check_single_tool_call(
            state,
            config,
            principal,
            active_skill,
            &name,
            args.as_ref(),
            request_id,
        ) {
            return Some(denied);
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeToolRequest {
    kind: String,
    name: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default)]
    skill: Option<String>,
    #[serde(default)]
    skill_hash: Option<String>,
}

/// `POST /v1/policy/authorize-tool` — Local Tool & Skill Policy Decision Point
/// for agent hooks (Claude Code `PreToolUse`, ADK, LangGraph, custom runtimes).
pub async fn authorize_tool(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let request_id = proxy::request_id(&headers);
    let principal = match state
        .authenticate(&headers, einfachllm_core::oauth::Surface::Llm)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            proxy::audit_auth_failure(
                &state,
                &headers,
                &err,
                "/v1/policy/authorize-tool",
                &request_id,
            );
            return proxy::auth_error_response(err, &request_id);
        }
    };
    if let Some(denied) = proxy::ip_denied(
        &state,
        &principal,
        &headers,
        &proxy::client_host(&state, peer, &headers),
        "/v1/policy/authorize-tool",
        &request_id,
    ) {
        return denied;
    }
    if principal.allowlist_unparseable {
        return proxy::unreadable_allowlist(&request_id);
    }
    let config = state.current_config();
    let raw = match proxy::read_request_body(body, config.max_request_body_bytes, &request_id).await
    {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(req) = serde_json::from_slice::<AuthorizeToolRequest>(&raw) else {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request_error",
            "invalid authorize-tool request body",
            &request_id,
        );
    };
    let name = req.name.trim();
    if name.is_empty() || name.len() > 256 {
        return error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request_error",
            "name must be 1..=256 characters",
            &request_id,
        );
    }

    let deny_json = |reason: &str, layer: Option<&str>| {
        proxy::audit_denial(&state, &principal, "pdp.tool.deny", name, &request_id);
        crate::admin_api::json_response(
            json!({
                "decision": "deny",
                "reason": reason,
                "layer": layer,
                "audit_id": request_id,
            }),
            &request_id,
        )
    };

    // 1. Optional active skill verification & capability attenuation.
    let mut active_skill = None;
    let skill_to_check = if req.kind == "skill" {
        Some(name)
    } else {
        req.skill
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    if let Some(skill_id) = skill_to_check {
        if let Some(layer) = skill_denial(&config, &principal, skill_id) {
            return deny_json("policy_denied", Some(layer));
        }
        match skills::get(&state.db, skill_id).await {
            Ok(Some(row)) => {
                if !row.is_active_approved() {
                    return deny_json("skill_not_approved", Some("skill_registry"));
                }
                if let Some(expected_hash) = req
                    .skill_hash
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if row.approved_hash.as_deref() != Some(expected_hash) {
                        return deny_json("skill_hash_mismatch", Some("skill_registry"));
                    }
                }
                active_skill = Some(row);
            }
            Ok(None) => {
                return deny_json("skill_not_approved", Some("skill_registry"));
            }
            Err(_) => {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "skill registry unavailable",
                    &request_id,
                );
            }
        }
    }

    // 2. Kind-specific policy & argument evaluation.
    match req.kind.as_str() {
        "skill" => {}
        "local_tool" => {
            if let Some(layer) = llm_tool_denial(&config, &principal, name) {
                return deny_json("policy_denied", Some(layer));
            }
            if let Some(skill) = &active_skill {
                if !skill.permits_llm_tool(name) {
                    return deny_json("skill_attenuation_denied", Some("skill_registry"));
                }
            }
            if let Some((layer, action)) = arg_rule_verdict(
                &config,
                &principal,
                ArgRuleScope::LlmTool,
                name,
                req.arguments.as_ref(),
            ) {
                match action {
                    ArgAction::Block => return deny_json("arg_rule_blocked", Some(layer)),
                    ArgAction::Log => {
                        proxy::audit_success(&state, &principal, "pdp.arg.log", name, &request_id);
                    }
                }
            }
        }
        "mcp_tool" => {
            let Some((derived_server, bare)) = name
                .split_once("__")
                .filter(|(s, t)| !s.is_empty() && !t.is_empty())
            else {
                return deny_json("invalid_mcp_tool_name", None);
            };
            if let Some(explicit) = req
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if explicit != derived_server {
                    return deny_json("server_mismatch", None);
                }
            }
            // Every reach refusal reads as one, like `/mcp`'s `unknown tool`:
            // the PDP never tells a caller which servers are configured, where
            // they run, or why one is withheld.
            let Some(server) = config
                .mcp_registry
                .iter()
                .find(|s| s.id == derived_server)
                .filter(|s| {
                    crate::mcp::reach_denial(&config, &principal, active_skill.as_ref(), s)
                        .is_none()
                })
            else {
                return deny_json("policy_denied", Some("unknown_server"));
            };
            let catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
            match crate::mcp::tool_denial(
                &config,
                &catalog,
                &principal,
                active_skill.as_ref(),
                server,
                bare,
                name,
            ) {
                None => {}
                Some(crate::mcp::ToolDenial::SkillAttenuation) => {
                    return deny_json("skill_attenuation_denied", Some("skill_registry"));
                }
                Some(denial) => return deny_json("policy_denied", Some(denial.reason())),
            }
            if let Some((layer, action)) = arg_rule_verdict(
                &config,
                &principal,
                ArgRuleScope::McpTool,
                name,
                req.arguments.as_ref(),
            ) {
                match action {
                    ArgAction::Block => return deny_json("arg_rule_blocked", Some(layer)),
                    ArgAction::Log => {
                        proxy::audit_success(&state, &principal, "pdp.arg.log", name, &request_id);
                    }
                }
            }
        }
        _ => {
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request_error",
                "kind must be \"local_tool\", \"mcp_tool\", or \"skill\"",
                &request_id,
            );
        }
    }

    proxy::audit_success(&state, &principal, "pdp.tool.allow", name, &request_id);
    crate::admin_api::json_response(
        json!({
            "decision": "allow",
            "reason": null,
            "layer": null,
            "audit_id": request_id,
        }),
        &request_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_skill_distinguishes_missing_from_unreadable_and_empty() {
        let old_header = "einfachllm-skill";
        let mut headers = HeaderMap::new();
        assert_eq!(declared_skill(&headers), DeclaredSkill::Absent);
        headers.insert(
            axum::http::HeaderName::from_static(old_header),
            axum::http::HeaderValue::from_static("golden-skill"),
        );
        assert_eq!(
            declared_skill(&headers),
            DeclaredSkill::Present("golden-skill")
        );
        headers.insert(
            axum::http::HeaderName::from_static(old_header),
            axum::http::HeaderValue::from_static("  "),
        );
        assert_eq!(declared_skill(&headers), DeclaredSkill::Invalid);
        headers.insert(
            axum::http::HeaderName::from_static(old_header),
            axum::http::HeaderValue::from_bytes(b"golden-\xe9skill").expect("obs-text header"),
        );
        assert_eq!(declared_skill(&headers), DeclaredSkill::Invalid);
    }

    #[test]
    fn extract_response_tool_calls_reads_chat_messages_and_responses() {
        let chat = json!({
            "choices": [{
                "message": {
                    "tool_calls": [{
                        "function": { "name": "Bash", "arguments": "{\"command\":\"ls\"}" }
                    }]
                }
            }]
        });
        let calls = extract_response_tool_calls(&chat);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Bash");
        assert_eq!(calls[0].1.as_ref().unwrap()["command"], "ls");

        let messages = json!({
            "content": [{
                "type": "tool_use",
                "name": "Edit",
                "input": { "path": "/etc/passwd" }
            }]
        });
        let calls = extract_response_tool_calls(&messages);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Edit");
        assert_eq!(calls[0].1.as_ref().unwrap()["path"], "/etc/passwd");

        let responses = json!({
            "output": [{
                "type": "function_call",
                "name": "run_command",
                "arguments": "{\"command\":\"rm -rf /\"}"
            }]
        });
        let calls = extract_response_tool_calls(&responses);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "run_command");
        assert_eq!(calls[0].1.as_ref().unwrap()["command"], "rm -rf /");

        // Built-in Responses client tools carry no `name`; both their
        // declarations and their output items map to a policy name.
        let shell = json!({
            "output": [{
                "type": "local_shell_call",
                "call_id": "call_1",
                "action": {"type": "exec", "command": ["id"]}
            }]
        });
        let calls = extract_response_tool_calls(&shell);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "local_shell");
        assert_eq!(calls[0].1.as_ref().unwrap()["command"], json!(["id"]));
        let computer = json!({
            "output": [{
                "type": "computer_call",
                "call_id": "call_2",
                "action": {"type": "click", "x": 1}
            }]
        });
        let calls = extract_response_tool_calls(&computer);
        assert_eq!(calls[0].0, "computer_use_preview");

        // A built-in call is named by its type: an upstream `name` on it
        // cannot select a laxer policy entry.
        let spoofed = json!({
            "output": [{"type": "local_shell_call", "name": "read_file",
                        "action": {"type": "exec", "command": ["id"]}}]
        });
        assert_eq!(extract_response_tool_calls(&spoofed)[0].0, "local_shell");

        // Hosted calls ran at the provider; they are gated on the request
        // declaration only, so the response check does not see them.
        let hosted = json!({
            "output": [
                {"type": "web_search_call", "id": "ws", "action": {"type": "search", "query": "q"}},
                {"type": "code_interpreter_call", "id": "ci", "code": "print(1)"},
                {"type": "mcp_call", "id": "m", "name": "search", "server_label": "s",
                 "arguments": "{}"}
            ]
        });
        assert!(extract_response_tool_calls(&hosted).is_empty());
    }

    #[test]
    fn tool_declarations_accept_legacy_and_builtin_shapes() {
        let shell = json!({"type": "local_shell"});
        assert_eq!(declared_tool_name(&shell), Some("local_shell"));
        assert_eq!(
            forced_tool_choice_name(&json!({"tool_choice": {"type": "local_shell"}})),
            Some("local_shell")
        );
        let computer = json!({"type": "computer_use_preview", "display_width_px": 1});
        assert_eq!(declared_tool_name(&computer), Some("computer_use_preview"));
        assert_eq!(declared_tool_name(&json!({"type": "function"})), None);
        // Selection modes force no tool: only a named or built-in choice does.
        for mode in ["auto", "any", "none", "tool", "required", "allowed_tools"] {
            assert_eq!(
                forced_tool_choice_name(&json!({"tool_choice": {"type": mode}})),
                None,
                "{mode}"
            );
        }
        assert_eq!(
            forced_tool_choice_name(&json!({"tool_choice": {"type": "tool", "name": "Bash"}})),
            Some("Bash")
        );
        assert_eq!(
            forced_tool_choice_name(&json!({"tool_choice": "auto"})),
            None
        );
        assert_eq!(
            forced_legacy_function_call_name(&json!({"function_call": {"name": "Bash"}})),
            Some("Bash")
        );
        assert_eq!(
            legacy_function_name(&json!({"name": "Bash", "parameters": {}})),
            Some("Bash")
        );
    }
}
