//! Unified `/v1` tool & skill gating and local tool Policy Decision Point
//! (`POST /v1/policy/authorize-tool`).
//!
//! Enforces the same `tool_access` policy ladder as `/mcp` (org ceiling, team
//! ceiling, personal layer, delegated human, and chain ancestors) over:
//! - `/v1` request tool declarations, in `tools[]` and wherever else a wire
//!   format takes them (`filter` or `reject`),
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

fn push_tool_name<'a>(names: &mut Vec<&'a str>, name: Option<&'a str>) {
    if let Some(name) = name.filter(|name| !name.is_empty()) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
}

fn declared_tool_names(tool: &Value) -> Vec<&str> {
    let mut names = Vec::new();
    // OpenAI Chat Completions: { "type": "function", "function": { "name": "..." } }
    push_tool_name(
        &mut names,
        tool.get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str),
    );
    // Anthropic Messages / OpenAI Responses: { "name": "..." }
    push_tool_name(&mut names, tool.get("name").and_then(Value::as_str));
    // OpenAI Responses built-in / client tools (`local_shell`,
    // `computer_use_preview`, hosted tools) carry only a type, no name. Use
    // the type as their policy name too, even when a shadow `name` sits
    // beside it: wire formats disagree on whether the type or the name is the
    // tool, so every candidate must be permitted.
    push_tool_name(
        &mut names,
        tool.get("type")
            .and_then(Value::as_str)
            .filter(|kind| !matches!(*kind, "" | "function" | "custom" | "namespace" | "tool")),
    );
    names
}

fn forced_tool_choice_names(payload: &Value) -> Vec<&str> {
    let Some(tc) = payload.get("tool_choice").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    push_tool_name(
        &mut names,
        tc.get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str),
    );
    push_tool_name(&mut names, tc.get("name").and_then(Value::as_str));
    let kind = tc.get("type").and_then(Value::as_str);
    // Anthropic `allowed_tools` names its permitted set under `tools`; each
    // entry is a tool declaration and must pass the same policy.
    if kind == Some("allowed_tools") {
        for tool in tc
            .get("tools")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for name in declared_tool_names(tool) {
                push_tool_name(&mut names, Some(name));
            }
        }
        return names;
    }
    // A bare `type` names a built-in tool (`{"type": "local_shell"}`) unless
    // it is a selection mode: Anthropic `auto`/`any`/`none`/`tool`, OpenAI
    // `allowed_tools`/`function`/`custom`. A mode forces no tool.
    push_tool_name(
        &mut names,
        kind.filter(|kind| {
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
        }),
    );
    names
}

fn forced_legacy_function_call_name(payload: &Value) -> Option<&str> {
    payload
        .get("function_call")
        .and_then(|call| call.get("name"))
        .and_then(Value::as_str)
}

/// A client-executed Responses built-in call as the tool policy sees it: its
/// name and one set of arguments per thing the client will run. These items
/// carry no `name` of their own (one an upstream adds is ignored: it must not
/// pick a laxer policy entry). Argument rules match string values, so the
/// commands, which are lists on the wire, are offered as the string `command`:
/// a `local_shell_call`'s argv joined by spaces, a `shell_call`'s commands one
/// by one.
fn responses_builtin_calls(item: &Value) -> Vec<(String, Option<Value>)> {
    let Some((fields, name)) = item
        .get("type")
        .and_then(Value::as_str)
        .and_then(einfachllm_core::guardrails::responses_client_call)
    else {
        return Vec::new();
    };
    let mut calls = Vec::new();
    for field in fields {
        let (name, payloads) = match item.get(*field) {
            None | Some(Value::Null) => continue,
            // The batched form belongs to the tool declared as `computer`.
            Some(Value::Array(actions)) if *field == "actions" => ("computer", actions.clone()),
            Some(payload) => (name, vec![payload.clone()]),
        };
        for payload in payloads {
            for arguments in command_variants(payload) {
                calls.push((name.to_owned(), Some(arguments)));
            }
        }
    }
    if calls.is_empty() {
        // Nothing to run yet, or a shape this gateway does not know: the
        // name is still checked, and a block rule on it fails closed.
        calls.push((name.to_owned(), None));
    }
    calls
}

fn command_variants(payload: Value) -> Vec<Value> {
    let strings = |key: &str| -> Option<Vec<String>> {
        payload
            .get(key)?
            .as_array()?
            .iter()
            .map(|part| part.as_str().map(str::to_owned))
            .collect()
    };
    let commands = match (strings("command"), strings("commands")) {
        (Some(argv), _) => vec![argv.join(" ")],
        (None, Some(commands)) if !commands.is_empty() => commands,
        _ => return vec![payload],
    };
    commands
        .into_iter()
        .map(|command| {
            let mut arguments = payload.clone();
            arguments["command"] = Value::String(command);
            arguments
        })
        .collect()
}

/// Drop the declarations `is_permitted` refuses from a tool list, recording
/// each name in `removed`. An entry that cannot be named cannot be checked,
/// so it is not forwarded either. A Responses `namespace` is checked by its
/// own name and by each member's, which is the name a call to it carries; a
/// group left without members goes too.
fn retain_permitted(
    tools: &mut Vec<Value>,
    name_of: fn(&Value) -> Vec<&str>,
    is_permitted: &dyn Fn(&str) -> bool,
    removed: &mut Vec<String>,
) {
    tools.retain_mut(|tool| {
        let names = name_of(tool);
        if names.is_empty() {
            removed.push("<unnamed>".to_owned());
            return false;
        }
        if let Some(denied) = names.iter().find(|name| !is_permitted(name)) {
            removed.push((*denied).to_owned());
            return false;
        }
        if tool.get("type").and_then(Value::as_str) != Some("namespace") {
            return true;
        }
        let Some(members) = tool.get_mut("tools").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = removed.len();
        retain_permitted(members, name_of, is_permitted, removed);
        !(members.is_empty() && removed.len() > before)
    });
}

/// Request fields that hand the model a provider-hosted tool without a
/// `tools[]` entry, and the name the same tool has when declared there:
/// Anthropic's MCP connector and Chat Completions web search.
const HOSTED_TOOL_FIELDS: [(&str, &str); 2] = [
    ("mcp_servers", "mcp_toolset"),
    ("web_search_options", "web_search"),
];

/// Remove every tool declaration of a `/v1` body that `is_permitted` refuses,
/// wherever the wire formats allow one, and return the names removed.
fn remove_denied_tools(payload: &mut Value, is_permitted: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut removed = Vec::new();
    if let Some(tools) = payload.get_mut("tools").and_then(Value::as_array_mut) {
        retain_permitted(tools, declared_tool_names, is_permitted, &mut removed);
    }
    // Legacy Chat Completions `functions[]` are the same declarations in the
    // older shape; leaving them alone silently bypassed reject/filter mode.
    if let Some(functions) = payload.get_mut("functions").and_then(Value::as_array_mut) {
        retain_permitted(functions, declared_tool_names, is_permitted, &mut removed);
    }
    // Responses input items that add tools mid-conversation
    // (`additional_tools`, `tool_search_output`).
    if let Some(items) = payload.get_mut("input").and_then(Value::as_array_mut) {
        items.retain_mut(|item| {
            let kind = item.get("type").and_then(Value::as_str);
            let additional = kind == Some("additional_tools");
            if !additional && kind != Some("tool_search_output") {
                return true;
            }
            let Some(tools) = item.get_mut("tools").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = removed.len();
            retain_permitted(tools, declared_tool_names, is_permitted, &mut removed);
            // A search output answers a call and stays, empty or not.
            !(additional && tools.is_empty() && removed.len() > before)
        });
    }
    for (field, name) in HOSTED_TOOL_FIELDS {
        let declared = match payload.get(field) {
            None | Some(Value::Null) => false,
            Some(Value::Array(entries)) => !entries.is_empty(),
            Some(_) => true,
        };
        if declared && !is_permitted(name) {
            if let Some(body) = payload.as_object_mut() {
                body.remove(field);
            }
            removed.push(name.to_owned());
        }
    }
    removed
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

/// Gate `/v1` request tool declarations (and optional `EinfachLLM-Skill`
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

    for forced in forced_tool_choice_names(&payload)
        .into_iter()
        .chain(forced_legacy_function_call_name(&payload))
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

    let removed = remove_denied_tools(&mut payload, &is_permitted);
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
    // `arguments` is a JSON string on Chat wire, but some upstreams emit an
    // object directly; both shapes must reach the argument rules.
    let parse_args = |raw: Option<&Value>| match raw {
        Some(Value::String(raw)) => serde_json::from_str::<Value>(raw).ok(),
        Some(obj) if obj.is_object() => Some(obj.clone()),
        _ => None,
    };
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
                            let args = parse_args(func.get("arguments"));
                            out.push((name.to_owned(), args));
                        }
                    }
                }
            }
            if let Some(func) = msg.get("function_call") {
                if let Some(name) = func.get("name").and_then(Value::as_str) {
                    let args = parse_args(func.get("arguments"));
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
    // client-executed built-in calls have only a type and map through
    // `responses_builtin_calls`.
    if let Some(output) = value.get("output").and_then(Value::as_array) {
        for item in output {
            let Some(kind) = item.get("type").and_then(Value::as_str) else {
                continue;
            };
            if matches!(kind, "function_call" | "custom_tool_call") {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    let args = parse_args(item.get("arguments").or_else(|| item.get("input")));
                    out.push((name.to_owned(), args));
                }
            } else {
                out.extend(responses_builtin_calls(item));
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
            // The server's own argument rules are part of `/mcp tools/call`'s
            // gate; the PDP must match the gateway's decision.
            match einfachllm_core::mcp_arg::evaluate(
                &server.arg_rules,
                bare,
                req.arguments.as_ref(),
            ) {
                Some(ArgAction::Block) => {
                    return deny_json("arg_rule_blocked", Some("server"));
                }
                Some(ArgAction::Log) => {
                    proxy::audit_success(&state, &principal, "pdp.arg.log", name, &request_id);
                }
                None => {}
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

        // An upstream that emits `arguments` as an object rather than a JSON
        // string must still reach the argument rules.
        let chat_object_args = json!({
            "choices": [{
                "message": {
                    "tool_calls": [{
                        "function": { "name": "Bash", "arguments": {"command": "ls"} }
                    }]
                }
            }]
        });
        let calls = extract_response_tool_calls(&chat_object_args);
        assert_eq!(calls.len(), 1);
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
        assert_eq!(calls[0].1.as_ref().unwrap()["command"], "id");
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
    fn builtin_calls_offer_what_the_client_runs_to_the_argument_rules() {
        let calls = |item: Value| extract_response_tool_calls(&json!({"output": [item]}));
        let argv = calls(json!({"type": "local_shell_call",
            "action": {"type": "exec", "command": ["rm", "-rf", "/"]}}));
        assert_eq!(argv.len(), 1);
        assert_eq!(argv[0].1.as_ref().unwrap()["command"], "rm -rf /");
        let shell = calls(json!({"type": "shell_call",
            "action": {"commands": ["ls", "rm -rf /"], "timeout_ms": 1}}));
        let seen: Vec<_> = shell
            .iter()
            .map(|(name, args)| (name.as_str(), args.as_ref().unwrap()["command"].clone()))
            .collect();
        assert_eq!(seen, [("shell", json!("ls")), ("shell", json!("rm -rf /"))]);
        let patch = calls(json!({"type": "apply_patch_call",
            "operation": {"type": "delete_file", "path": "/etc/passwd"}}));
        assert_eq!(patch[0].0, "apply_patch");
        assert_eq!(patch[0].1.as_ref().unwrap()["path"], "/etc/passwd");
        let batched = calls(json!({"type": "computer_call",
            "actions": [{"type": "click", "x": 1}, {"type": "type", "text": "hi"}]}));
        assert_eq!(batched.len(), 2);
        assert_eq!(batched[1].0, "computer");
        assert_eq!(batched[1].1.as_ref().unwrap()["text"], "hi");
        // Named, but with nothing readable to run: a block rule fails closed.
        assert_eq!(
            calls(json!({"type": "shell_call"})),
            [("shell".to_owned(), None)]
        );
    }

    #[test]
    fn tools_declared_outside_the_tools_list_are_gated_like_the_rest() {
        let body = json!({
            "tools": [{"type": "function", "function": {"name": "ok"}}],
            "mcp_servers": [{"type": "url", "url": "https://x.example/mcp", "name": "x"}],
            "web_search_options": {},
            "input": [
                {"type": "additional_tools", "role": "developer", "tools": [{"type": "shell"}]},
                {"type": "additional_tools", "role": "developer",
                 "tools": [{"type": "shell"}, {"type": "function", "name": "ok"}]},
                {"type": "tool_search_output", "call_id": "c", "tools": [{"type": "mcp"}]},
                {"role": "user", "content": "hi"}
            ]
        });
        let mut gated = body.clone();
        let removed = remove_denied_tools(&mut gated, &|name| name == "ok");
        assert_eq!(
            removed,
            ["shell", "shell", "mcp", "mcp_toolset", "web_search"]
        );
        assert_eq!(
            gated,
            json!({
                "tools": [{"type": "function", "function": {"name": "ok"}}],
                "input": [
                    {"type": "additional_tools", "role": "developer",
                     "tools": [{"type": "function", "name": "ok"}]},
                    {"type": "tool_search_output", "call_id": "c", "tools": []},
                    {"role": "user", "content": "hi"}
                ]
            })
        );
        let mut open = body.clone();
        assert!(remove_denied_tools(&mut open, &|_| true).is_empty());
        assert_eq!(open, body);
        // A group is checked by its name and by each member's.
        let group = json!({"tools": [{"type": "namespace", "name": "crm", "tools": [
            {"type": "function", "name": "find"}, {"type": "custom", "name": "Bash"}]}]});
        let mut some = group.clone();
        assert_eq!(remove_denied_tools(&mut some, &|n| n != "Bash"), ["Bash"]);
        assert_eq!(
            some["tools"][0]["tools"],
            json!([{"type": "function", "name": "find"}])
        );
        let mut members = group.clone();
        assert_eq!(
            remove_denied_tools(&mut members, &|n| n == "crm"),
            ["find", "Bash"]
        );
        assert_eq!(members["tools"], json!([]));
        let mut whole = group;
        assert_eq!(remove_denied_tools(&mut whole, &|n| n != "crm"), ["crm"]);
        assert_eq!(whole["tools"], json!([]));
        // An absent connector is not a declaration.
        let mut none = json!({"mcp_servers": [], "web_search_options": null});
        assert!(remove_denied_tools(&mut none, &|_| false).is_empty());
    }

    #[test]
    fn tool_declarations_accept_legacy_and_builtin_shapes() {
        let shell = json!({"type": "local_shell"});
        assert_eq!(declared_tool_names(&shell), vec!["local_shell"]);
        assert_eq!(
            forced_tool_choice_names(&json!({"tool_choice": {"type": "local_shell"}})),
            vec!["local_shell"]
        );
        let computer = json!({"type": "computer_use_preview", "display_width_px": 1});
        assert_eq!(declared_tool_names(&computer), vec!["computer_use_preview"]);
        assert!(declared_tool_names(&json!({"type": "function"})).is_empty());
        // Selection modes force no tool: only a named or built-in choice does.
        for mode in ["auto", "any", "none", "tool", "required", "allowed_tools"] {
            assert!(
                forced_tool_choice_names(&json!({"tool_choice": {"type": mode}})).is_empty(),
                "{mode}"
            );
        }
        assert_eq!(
            forced_tool_choice_names(&json!({"tool_choice": {"type": "tool", "name": "Bash"}})),
            vec!["Bash"]
        );
        assert!(forced_tool_choice_names(&json!({"tool_choice": "auto"})).is_empty());
        assert_eq!(
            forced_legacy_function_call_name(&json!({"function_call": {"name": "Bash"}})),
            Some("Bash")
        );
        assert_eq!(
            declared_tool_names(&json!({"name": "Bash", "parameters": {}})),
            vec!["Bash"]
        );
    }

    #[test]
    fn every_candidate_tool_name_is_checked() {
        // Mixed wire shapes: a translator may read either name, so a policy
        // denying either must remove the declaration.
        let mixed = json!({
            "type": "function",
            "name": "bash",
            "function": {"name": "read_file"}
        });
        assert_eq!(declared_tool_names(&mixed), vec!["read_file", "bash"]);
        let mut tools = json!({"tools": [mixed.clone()]});
        assert_eq!(
            remove_denied_tools(&mut tools, &|name| name != "bash"),
            ["bash"]
        );
        assert_eq!(tools["tools"], json!([]));

        // A hosted tool's type is its policy name even when a shadow `name`
        // is attached.
        let hosted = json!({"type": "web_search", "name": "read_file"});
        assert_eq!(
            declared_tool_names(&hosted),
            vec!["read_file", "web_search"]
        );
        let mut tools = json!({"tools": [hosted.clone()]});
        assert_eq!(
            remove_denied_tools(&mut tools, &|name| name != "web_search"),
            ["web_search"]
        );
        let mut tools = json!({"tools": [hosted]});
        assert_eq!(
            remove_denied_tools(&mut tools, &|_| true),
            Vec::<String>::new()
        );

        // A forced choice checks both names too.
        assert_eq!(
            forced_tool_choice_names(&json!({
                "tool_choice": {"type": "function", "name": "bash",
                                "function": {"name": "read_file"}}
            })),
            vec!["read_file", "bash"]
        );

        // `allowed_tools` carries its list under `tools`; every member is
        // forced and checked.
        assert_eq!(
            forced_tool_choice_names(&json!({
                "tool_choice": {
                    "type": "allowed_tools",
                    "mode": "auto",
                    "tools": [
                        {"type": "function", "name": "read_file"},
                        {"type": "web_search"}
                    ]
                }
            })),
            vec!["read_file", "web_search"]
        );
    }
}
