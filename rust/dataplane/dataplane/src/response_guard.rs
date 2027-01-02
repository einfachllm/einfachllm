//! Pre-delivery guardrail inspection for model-generated `/v1` tool calls.
//!
//! Regular assistant text continues to stream unbuffered. When the caller has
//! an active guardrail policy, only tool-call payloads — OpenAI Chat
//! `tool_calls`, Anthropic Messages `tool_use`, and OpenAI Responses
//! `function_call` / `custom_tool_call` — are inspected before delivery:
//!
//! - Buffered responses inspect tool-call fields after metering/billing
//!   (`finish_buffered`), since the upstream model already ran.
//! - Streamed responses buffer only the chunks belonging to an in-flight tool
//!   call until it is complete (clients cannot execute a partial tool call
//!   anyway), then inspect it before releasing the tool call to the client.
//! - Callers with no active guardrail policy bypass wrapping completely.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::Response;
use einfachllm_core::auth::Principal;
use einfachllm_core::config::DpConfig;
use einfachllm_core::errors::error_response;
use einfachllm_core::guardrails::pipeline::Pipeline;
use einfachllm_core::guardrails::Extractor;
use futures_util::StreamExt as _;
use serde_json::{json, Value};

use crate::proxy::{self, AppState};

/// Which client-facing `/v1` wire format a response stream speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamWire {
    Chat,
    Messages,
    Responses,
}

enum GuardDecision {
    Allow(Value),
    Block {
        guardrail: String,
        category: String,
    },
    FailClosed {
        status: StatusCode,
        error_type: &'static str,
        message: String,
    },
}

/// Apply all resolved guardrail policies to `value` via `extractor`.
///
/// Short-circuits with no upstream classifier calls when `value` contains no
/// extracted tool-call text segments. Fails closed on dangling policies,
/// SaaS egress to a region not open to the org, or step runtime errors.
#[allow(clippy::too_many_arguments)]
async fn inspect_value(
    state: &AppState,
    guardrails: &Pipeline,
    principal: &Principal,
    active_skill: Option<&einfachllm_core::skills::SkillRow>,
    value: Value,
    extractor: Extractor,
    model: &str,
    request_id: &str,
) -> GuardDecision {
    if extractor != Extractor::ToolCallArguments {
        let config = state.current_config();
        if let Some((error_type, message)) = crate::tool_gate::check_response_tool_calls(
            state,
            &config,
            principal,
            active_skill,
            &value,
            request_id,
        ) {
            return GuardDecision::FailClosed {
                status: StatusCode::FORBIDDEN,
                error_type,
                message,
            };
        }
    }
    let policies = match guardrails.resolve_all(principal.guardrail_policies()) {
        Ok(policies) if policies.is_empty() => return GuardDecision::Allow(value),
        Ok(policies) => policies,
        Err(name) => {
            proxy::audit_denial(
                state,
                principal,
                "guardrail.misconfigured",
                &name,
                request_id,
            );
            return GuardDecision::FailClosed {
                status: StatusCode::SERVICE_UNAVAILABLE,
                error_type: "service_unavailable",
                message: format!(
                    "guardrail policy {} is not defined",
                    einfachllm_core::textfmt::quote(&name)
                ),
            };
        }
    };
    let open = state.current_config().open_region_set();
    if policies
        .iter()
        .any(|p| p.egress_blocked(|region| principal.regions.allows(open, region)))
    {
        proxy::audit_denial(
            state,
            principal,
            "guardrail.egress.denied",
            model,
            request_id,
        );
        return GuardDecision::FailClosed {
            status: StatusCode::FORBIDDEN,
            error_type: "region_blocked",
            message: "external (SaaS) guardrail region is not open to this organization".to_owned(),
        };
    }
    if extractor.collect(&value).is_empty() {
        return GuardDecision::Allow(value);
    }
    let mut current = value;
    for policy in policies {
        let outcome = match Pipeline::apply_with(policy, current, extractor, &state.client).await {
            Ok(outcome) => outcome,
            Err(message) => {
                proxy::audit_denial(state, principal, "guardrail.error", &message, request_id);
                return GuardDecision::FailClosed {
                    status: StatusCode::BAD_GATEWAY,
                    error_type: "api_error",
                    message,
                };
            }
        };
        proxy::record_guardrail_events(state, principal, &outcome.events, request_id);
        if let Some(blocked) = outcome.blocked {
            return GuardDecision::Block {
                guardrail: blocked.guardrail,
                category: blocked.category,
            };
        }
        current = outcome.body;
    }
    GuardDecision::Allow(current)
}

/// Inspect a buffered `/v1` response's model-generated tool calls before
/// returning the body to the client.
///
/// Returns `Ok(None)` when no guardrail policy is active or the body had no
/// tool calls to rewrite; `Ok(Some(value))` when the body was inspected
/// (possibly redacted); `Err(response)` when blocked or failed closed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn guard_buffered(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    active_skill: Option<&einfachllm_core::skills::SkillRow>,
    body: Value,
    extractor: Extractor,
    model: &str,
    request_id: &str,
) -> Result<Value, Response> {
    let guardrails = state.guardrail_pipeline(config);
    match inspect_value(
        state,
        &guardrails,
        principal,
        active_skill,
        body,
        extractor,
        model,
        request_id,
    )
    .await
    {
        GuardDecision::Allow(guarded) => Ok(guarded),
        GuardDecision::Block {
            guardrail,
            category,
        } => Err(error_response(
            StatusCode::BAD_REQUEST,
            "content_policy_violation",
            &format!("tool call blocked by guardrail ({guardrail}: {category})"),
            request_id,
        )),
        GuardDecision::FailClosed {
            status,
            error_type,
            message,
        } => Err(error_response(status, error_type, &message, request_id)),
    }
}

/// Whether `principal` has any active guardrail policy in `guardrails` OR any
/// `/v1` `llm_tools` / `arg_rules` policy in `config`.
/// Dangling guardrail policies return `true` so they still fail closed.
fn needs_inspection(
    guardrails: &Pipeline,
    config: &DpConfig,
    principal: &Principal,
    active_skill: Option<&einfachllm_core::skills::SkillRow>,
) -> bool {
    if active_skill.is_some() || crate::tool_gate::has_llm_tool_controls(config, principal) {
        return true;
    }
    !matches!(
        guardrails.resolve_all(principal.guardrail_policies()),
        Ok(policies) if policies.is_empty()
    )
}

/// Wrap a streamed `/v1` response so model-generated tool calls are buffered
/// until complete and inspected before reaching the client, while regular text
/// streams unbuffered.
///
/// Callers with no active guardrail policy get `response` back untouched.
#[allow(clippy::too_many_arguments)]
pub(crate) fn guard_stream(
    response: Response,
    wire: StreamWire,
    state: Arc<AppState>,
    config: &DpConfig,
    principal: Arc<Principal>,
    active_skill: Option<Arc<einfachllm_core::skills::SkillRow>>,
    model: String,
    request_id: String,
) -> Response {
    let guardrails = state.guardrail_pipeline(config);
    if !needs_inspection(&guardrails, config, &principal, active_skill.as_deref()) {
        return response;
    }
    let max_tool_bytes = if config.max_request_body_bytes > 0 {
        config.max_request_body_bytes
    } else {
        crate::sse::MAX_EVENT_BYTES
    };
    let (parts, body) = response.into_parts();
    let wrapped = match wire {
        StreamWire::Chat => wrap_chat_stream(
            body,
            state,
            guardrails,
            principal,
            active_skill,
            model,
            request_id,
            max_tool_bytes,
        ),
        StreamWire::Messages => wrap_messages_stream(
            body,
            state,
            guardrails,
            principal,
            active_skill,
            model,
            request_id,
            max_tool_bytes,
        ),
        StreamWire::Responses => wrap_responses_stream(
            body,
            state,
            guardrails,
            principal,
            active_skill,
            model,
            request_id,
            max_tool_bytes,
        ),
    };
    Response::from_parts(parts, wrapped)
}

fn chat_error_event(error_type: &str, message: &str, request_id: &str) -> Bytes {
    let payload = json!({
        "error": {
            "message": message,
            "type": error_type,
            "code": error_type,
            "request_id": request_id,
        }
    });
    Bytes::from(format!("data: {payload}\n\n").into_bytes())
}

fn messages_error_event(error_type: &str, message: &str) -> Bytes {
    let anthropic_type = match error_type {
        "content_policy_violation" => "invalid_request_error",
        "region_blocked" => "permission_error",
        _ => "api_error",
    };
    let payload = json!({
        "type": "error",
        "error": {
            "type": anthropic_type,
            "message": message,
        }
    });
    Bytes::from(format!("event: error\ndata: {payload}\n\n").into_bytes())
}

fn responses_error_event(code: &str, message: &str) -> Bytes {
    let payload = json!({
        "type": "error",
        "code": code,
        "message": message,
        "param": Value::Null,
    });
    Bytes::from(format!("event: error\ndata: {payload}\n\n").into_bytes())
}

fn sse_passthrough(event: Vec<u8>) -> Bytes {
    Bytes::from([event, b"\n\n".to_vec()].concat())
}

fn format_sse_named(event_type: &str, data: &Value) -> Bytes {
    Bytes::from(format!("event: {event_type}\ndata: {data}\n\n").into_bytes())
}

// --------------------------------------------------------------------------- //
// OpenAI Chat Completions SSE filter
// --------------------------------------------------------------------------- //

#[derive(Default)]
struct ChatToolSlot {
    id: Option<String>,
    typ: String,
    name: String,
    arguments: String,
    /// The legacy (pre-`tool_calls`) `delta.function_call` shape: flushed as
    /// `delta.function_call`, not as a `tool_calls` entry.
    legacy: bool,
}

/// One choice's in-flight tool calls. `n > 1` streams interleave choices, so
/// each keeps its own slots, metadata and byte budget; the inspection cap is
/// enforced cumulatively across choices by the shared counter in
/// [`wrap_chat_stream`].
#[derive(Default)]
struct ChatToolBuffer {
    slots: BTreeMap<i64, ChatToolSlot>,
    meta_id: Option<Value>,
    meta_created: Option<Value>,
    meta_model: Option<Value>,
    meta_fingerprint: Option<Value>,
    choice_index: Option<Value>,
}

impl ChatToolBuffer {
    fn record_meta(&mut self, chunk: &Value) {
        if self.meta_id.is_none() {
            self.meta_id = chunk.get("id").cloned();
        }
        if self.meta_created.is_none() {
            self.meta_created = chunk.get("created").cloned();
        }
        if self.meta_model.is_none() {
            self.meta_model = chunk.get("model").cloned();
        }
        if self.meta_fingerprint.is_none() {
            self.meta_fingerprint = chunk.get("system_fingerprint").cloned();
        }
    }

    /// Capture a chunk's meta fields from the values read before the
    /// `choices` borrow made the chunk itself unusable in `push` — the
    /// rebuilt terminal chunk must carry the upstream's id, `created`,
    /// `model` and `system_fingerprint`, never placeholders.
    fn record_meta_values(
        &mut self,
        id: &Value,
        created: &Value,
        model: &Value,
        fingerprint: &Value,
    ) {
        if self.meta_id.is_none() {
            self.meta_id = Some(id.clone());
            self.meta_created = Some(created.clone());
            self.meta_model = Some(model.clone());
            // An absent fingerprint stays absent: the flushed chunk only
            // carries `system_fingerprint` when the upstream sent one.
            self.meta_fingerprint = if fingerprint.is_null() {
                None
            } else {
                Some(fingerprint.clone())
            };
        }
    }

    /// Accumulate a `delta.tool_calls` array and/or the legacy
    /// `delta.function_call`. Returns `Err(())` if the cumulative buffered
    /// payload (`buffered_bytes`, shared across every choice) passes
    /// `max_bytes`.
    fn push(
        &mut self,
        chunk: &Value,
        tool_calls: &[Value],
        function_call: Option<&Value>,
        max_bytes: usize,
        buffered_bytes: &mut usize,
    ) -> Result<(), ()> {
        self.record_meta(chunk);
        for (pos, tc) in tool_calls.iter().enumerate() {
            let Some(obj) = tc.as_object() else {
                continue;
            };
            let index = obj
                .get("index")
                .and_then(Value::as_i64)
                .unwrap_or(pos as i64);
            let slot = self.slots.entry(index).or_default();
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                if !id.is_empty() {
                    slot.id = Some(id.to_owned());
                }
            }
            if let Some(t) = obj.get("type").and_then(Value::as_str) {
                if !t.is_empty() {
                    slot.typ = t.to_owned();
                }
            }
            if let Some(function) = obj.get("function").and_then(Value::as_object) {
                if let Some(name) = function.get("name").and_then(Value::as_str) {
                    slot.name.push_str(name);
                    *buffered_bytes += name.len();
                }
                if let Some(args) = function.get("arguments").and_then(Value::as_str) {
                    slot.arguments.push_str(args);
                    *buffered_bytes += args.len();
                }
            }
            if max_bytes > 0 && *buffered_bytes > max_bytes {
                return Err(());
            }
        }
        if let Some(function) = function_call.and_then(Value::as_object) {
            let slot = self.slots.entry(-1).or_default();
            slot.legacy = true;
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                slot.name.push_str(name);
                *buffered_bytes += name.len();
            }
            if let Some(args) = function.get("arguments").and_then(Value::as_str) {
                slot.arguments.push_str(args);
                *buffered_bytes += args.len();
            }
            if max_bytes > 0 && *buffered_bytes > max_bytes {
                return Err(());
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush(
        &mut self,
        state: &AppState,
        guardrails: &Pipeline,
        principal: &Principal,
        active_skill: Option<&einfachllm_core::skills::SkillRow>,
        model: &str,
        request_id: &str,
        buffered_bytes: &mut usize,
    ) -> Result<Option<Bytes>, Bytes> {
        if self.slots.is_empty() {
            return Ok(None);
        }
        let slots = std::mem::take(&mut self.slots);
        let config = state.current_config();
        for slot in slots.values() {
            *buffered_bytes = buffered_bytes.saturating_sub(slot.name.len() + slot.arguments.len());
            let parsed = serde_json::from_str::<Value>(&slot.arguments).ok();
            if let Some((error_type, message)) = crate::tool_gate::check_single_tool_call(
                state,
                &config,
                principal,
                active_skill,
                &slot.name,
                parsed.as_ref(),
                request_id,
            ) {
                return Err(chat_error_event(error_type, &message, request_id));
            }
        }
        let payload = Value::Array(
            slots
                .values()
                .map(|s| Value::String(s.arguments.clone()))
                .collect(),
        );
        let guarded = match inspect_value(
            state,
            guardrails,
            principal,
            active_skill,
            payload,
            Extractor::ToolCallArguments,
            model,
            request_id,
        )
        .await
        {
            GuardDecision::Allow(Value::Array(items)) => items,
            GuardDecision::Allow(_) => Vec::new(),
            GuardDecision::Block {
                guardrail,
                category,
            } => {
                return Err(chat_error_event(
                    "content_policy_violation",
                    &format!("tool call blocked by guardrail ({guardrail}: {category})"),
                    request_id,
                ));
            }
            GuardDecision::FailClosed {
                error_type,
                message,
                ..
            } => {
                return Err(chat_error_event(error_type, &message, request_id));
            }
        };
        let mut tool_calls = Vec::with_capacity(slots.len());
        let mut legacy_function_call = None;
        for ((index, slot), arg_val) in slots.into_iter().zip(guarded) {
            let arguments = arg_val
                .as_str()
                .map(str::to_owned)
                .unwrap_or(slot.arguments);
            if slot.legacy {
                legacy_function_call = Some(json!({
                    "name": slot.name,
                    "arguments": arguments,
                }));
                continue;
            }
            let mut tc = json!({
                "index": index,
                "type": if slot.typ.is_empty() { "function" } else { &slot.typ },
                "function": {
                    "name": slot.name,
                    "arguments": arguments,
                }
            });
            if let Some(id) = slot.id {
                tc["id"] = json!(id);
            }
            tool_calls.push(tc);
        }
        let mut delta = serde_json::Map::new();
        if !tool_calls.is_empty() {
            delta.insert("tool_calls".into(), Value::Array(tool_calls));
        }
        if let Some(fc) = legacy_function_call {
            delta.insert("function_call".into(), fc);
        }
        let mut out = json!({
            "id": self.meta_id.clone().unwrap_or_else(|| json!("chatcmpl-guarded")),
            "object": "chat.completion.chunk",
            "created": self.meta_created.clone().unwrap_or_else(|| json!(0)),
            "model": self.meta_model.clone().unwrap_or_else(|| json!(model)),
            "choices": [{
                "index": self.choice_index.clone().unwrap_or_else(|| json!(0)),
                "delta": Value::Object(delta),
                "finish_reason": Value::Null,
            }],
        });
        if let Some(fp) = &self.meta_fingerprint {
            out["system_fingerprint"] = fp.clone();
        }
        Ok(Some(Bytes::from(format!("data: {out}\n\n").into_bytes())))
    }
}

fn is_done_event(event: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(event) else {
        return false;
    };
    text.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .any(|data| data.trim() == "[DONE]")
}

#[allow(clippy::too_many_arguments)]
fn wrap_chat_stream(
    body: Body,
    state: Arc<AppState>,
    guardrails: Arc<Pipeline>,
    principal: Arc<Principal>,
    active_skill: Option<Arc<einfachllm_core::skills::SkillRow>>,
    model: String,
    request_id: String,
    max_tool_bytes: usize,
) -> Body {
    let stream = async_stream::stream! {
        let mut parser = crate::sse::Events::new(crate::sse::MAX_EVENT_BYTES);
        let mut incoming = body.into_data_stream();
        // One buffer per choice (`n > 1`): every choice's tool calls are
        // guarded, not just the first. The byte cap is cumulative across
        // choices — splitting one oversized payload over choices must not
        // buy extra headroom.
        let mut pending: BTreeMap<i64, ChatToolBuffer> = BTreeMap::new();
        let mut buffered_bytes = 0usize;
        let mut aborted = false;

        'outer: while let Some(item) = incoming.next().await {
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => {
                    yield Err(std::io::Error::other(err));
                    aborted = true;
                    break 'outer;
                }
            };
            let events = match parser.feed(&chunk) {
                Ok(events) => events,
                Err(_) => {
                    yield Ok::<_, std::io::Error>(chat_error_event(
                        "api_error",
                        "stream event exceeds guardrail inspection limit",
                        &request_id,
                    ));
                    aborted = true;
                    break 'outer;
                }
            };
            for event in events {
                if is_done_event(&event) {
                    let buffers = std::mem::take(&mut pending);
                    for (_, mut buffer) in buffers {
                        match buffer.flush(&state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id, &mut buffered_bytes).await {
                            Ok(Some(bytes)) => yield Ok(bytes),
                            Ok(None) => {}
                            Err(err_bytes) => {
                                yield Ok(err_bytes);
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                    yield Ok(sse_passthrough(event));
                    continue;
                }
                let Some(mut json) = crate::sse::event_json(&event) else {
                    yield Ok(sse_passthrough(event));
                    continue;
                };
                let mut any_tools = false;
                let mut any_finish = false;
                let mut finished_choices: Vec<i64> = Vec::new();
                let mut tool_choices: Vec<i64> = Vec::new();
                // Read the chunk-level fields before borrowing `choices`
                // mutably: the text passthrough below rebuilds a chunk from
                // them while the choices borrow is still live.
                let meta_id = json.get("id").cloned().unwrap_or(Value::Null);
                let meta_created = json.get("created").cloned().unwrap_or(json!(0));
                let meta_model = json
                    .get("model")
                    .cloned()
                    .unwrap_or_else(|| json!(model));
                let meta_fingerprint = json.get("system_fingerprint").cloned().unwrap_or(Value::Null);
                if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
                    for (pos, choice) in choices.iter_mut().enumerate() {
                        let choice_index = choice
                            .get("index")
                            .and_then(Value::as_i64)
                            .unwrap_or(pos as i64);
                        let has_finish = choice
                            .get("finish_reason")
                            .is_some_and(|v| !v.is_null());
                        any_finish |= has_finish;
                        let tcs = choice
                            .pointer("/delta/tool_calls")
                            .and_then(Value::as_array)
                            .filter(|a| !a.is_empty())
                            .cloned()
                            .unwrap_or_default();
                        let fc = choice
                            .pointer("/delta/function_call")
                            .filter(|v| v.is_object())
                            .cloned();
                        let has_tools = !tcs.is_empty() || fc.is_some();
                        if has_tools {
                            any_tools = true;
                            tool_choices.push(choice_index);
                            let buffer = pending.entry(choice_index).or_default();
                            if buffer.choice_index.is_none() {
                                buffer.choice_index =
                                    Some(choice.get("index").cloned().unwrap_or(json!(choice_index)));
                            }
                            // Meta is captured from the values read before
                            // the `choices` borrow; pushing a null chunk
                            // keeps the borrow of `json` (held mutably by
                            // `choices`) out of `push` while still seeding
                            // the terminal chunk's real id/created/model.
                            buffer.record_meta_values(
                                &meta_id,
                                &meta_created,
                                &meta_model,
                                &meta_fingerprint,
                            );
                            if buffer
                                .push(&Value::Null, &tcs, fc.as_ref(), max_tool_bytes, &mut buffered_bytes)
                                .is_err()
                            {
                                proxy::audit_denial(
                                    &state,
                                    &principal,
                                    "guardrail.error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                    &request_id,
                                );
                                yield Ok(chat_error_event(
                                    "api_error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                    &request_id,
                                ));
                                aborted = true;
                                break 'outer;
                            }
                        }
                        if has_tools || (has_finish && pending.contains_key(&choice_index)) {
                            // Strip the buffered tool fields; if the same
                            // chunk also carried text content, forward the
                            // text immediately as its own chunk and clear it
                            // from the retained choice so the rebuilt chunk
                            // never delivers that content a second time.
                            // Clone the text copy before clearing the
                            // buffered fields from the retained choice: a
                            // mixed text + tool-call chunk must forward its
                            // text, not an empty delta.
                            let has_text = choice
                                .get("delta")
                                .and_then(|d| d.get("content"))
                                .and_then(Value::as_str)
                                .is_some_and(|s| !s.is_empty());
                            let text_choice = has_text.then(|| choice.clone());
                            if let Some(delta) =
                                choice.get_mut("delta").and_then(Value::as_object_mut)
                            {
                                delta.remove("tool_calls");
                                delta.remove("function_call");
                                if has_text {
                                    delta.remove("content");
                                }
                            }
                            if let Some(mut text_choice) = text_choice {
                                if let Some(obj) = text_choice.as_object_mut() {
                                    obj.insert("finish_reason".into(), Value::Null);
                                }
                                let text_chunk = json!({
                                    "id": meta_id.clone(),
                                    "object": "chat.completion.chunk",
                                    "created": meta_created.clone(),
                                    "model": meta_model.clone(),
                                    "choices": [text_choice],
                                });
                                yield Ok(Bytes::from(format!("data: {text_chunk}\n\n").into_bytes()));
                            }
                        }
                        if has_finish {
                            finished_choices.push(choice_index);
                        }
                    }
                }

                // Flush the tool calls of every finished choice before its
                // finish chunk reaches the client.
                for idx in &finished_choices {
                    if let Some(mut buffer) = pending.remove(idx) {
                        match buffer.flush(&state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id, &mut buffered_bytes).await {
                            Ok(Some(bytes)) => yield Ok(bytes),
                            Ok(None) => {}
                            Err(err_bytes) => {
                                yield Ok(err_bytes);
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                }

                if any_tools {
                    // The chunk is rebuilt from what is left: choices that
                    // carried only tool fields drop out, finished choices
                    // keep their (now empty-delta) finish chunk.
                    if let Some(choices) = json.get_mut("choices").and_then(Value::as_array_mut) {
                        choices.retain(|choice| {
                            let idx = choice.get("index").and_then(Value::as_i64);
                            let carried_tools = match idx {
                                Some(i) => tool_choices.contains(&i),
                                None => false,
                            };
                            if !carried_tools {
                                return true;
                            }
                            let has_text = choice
                                .pointer("/delta/content")
                                .and_then(Value::as_str)
                                .is_some_and(|s| !s.is_empty());
                            let has_finish = choice
                                .get("finish_reason")
                                .is_some_and(|v| !v.is_null());
                            has_text || has_finish
                        });
                        for choice in choices.iter_mut() {
                            if choice.get("finish_reason").is_some_and(|v| !v.is_null()) {
                                if let Some(delta) =
                                    choice.get_mut("delta").and_then(Value::as_object_mut)
                                {
                                    delta.clear();
                                }
                            }
                        }
                    }
                    let empty = json
                        .get("choices")
                        .and_then(Value::as_array)
                        .is_some_and(Vec::is_empty);
                    if !empty {
                        yield Ok(Bytes::from(format!("data: {json}\n\n").into_bytes()));
                    }
                    continue;
                }

                // Flush pending tool calls before a finish chunk, a usage-only
                // chunk, or an error chunk that follows tool calls.
                let choices_empty = json
                    .get("choices")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                if !pending.is_empty() && (any_finish || choices_empty || json.get("error").is_some()) {
                    let buffers = std::mem::take(&mut pending);
                    for (_, mut buffer) in buffers {
                        match buffer.flush(&state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id, &mut buffered_bytes).await {
                            Ok(Some(bytes)) => yield Ok(bytes),
                            Ok(None) => {}
                            Err(err_bytes) => {
                                yield Ok(err_bytes);
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                }
                yield Ok(sse_passthrough(event));
            }
        }

        if !aborted && !pending.is_empty() {
            let buffers = std::mem::take(&mut pending);
            for (_, mut buffer) in buffers {
                match buffer.flush(&state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id, &mut buffered_bytes).await {
                    Ok(Some(bytes)) => yield Ok(bytes),
                    Ok(None) => {}
                    Err(err_bytes) => {
                        yield Ok(err_bytes);
                        break;
                    }
                }
            }
        }
    };
    Body::from_stream(stream)
}

// --------------------------------------------------------------------------- //
// Anthropic Messages SSE filter
// --------------------------------------------------------------------------- //

struct AnthropicToolSlot {
    index: i64,
    start_event: Value,
    partial_json: String,
    has_deltas: bool,
}

impl AnthropicToolSlot {
    #[allow(clippy::too_many_arguments)]
    async fn flush(
        mut self,
        stop_event: Option<Vec<u8>>,
        state: &AppState,
        guardrails: &Pipeline,
        principal: &Principal,
        active_skill: Option<&einfachllm_core::skills::SkillRow>,
        model: &str,
        request_id: &str,
    ) -> Result<Vec<Bytes>, Bytes> {
        let mut out = Vec::new();
        let config = state.current_config();
        let tool_name = self
            .start_event
            .pointer("/content_block/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if self.has_deltas || !self.partial_json.is_empty() {
            let parsed = serde_json::from_str::<Value>(&self.partial_json).ok();
            if let Some((error_type, message)) = crate::tool_gate::check_single_tool_call(
                state,
                &config,
                principal,
                active_skill,
                tool_name,
                parsed.as_ref(),
                request_id,
            ) {
                return Err(messages_error_event(error_type, &message));
            }
            let guarded = match inspect_value(
                state,
                guardrails,
                principal,
                active_skill,
                Value::String(self.partial_json.clone()),
                Extractor::ToolCallArguments,
                model,
                request_id,
            )
            .await
            {
                GuardDecision::Allow(Value::String(s)) => s,
                GuardDecision::Allow(_) => self.partial_json,
                GuardDecision::Block {
                    guardrail,
                    category,
                } => {
                    return Err(messages_error_event(
                        "content_policy_violation",
                        &format!("tool call blocked by guardrail ({guardrail}: {category})"),
                    ));
                }
                GuardDecision::FailClosed {
                    error_type,
                    message,
                    ..
                } => return Err(messages_error_event(error_type, &message)),
            };
            // Ensure start_event does not leak any non-empty uninspected input.
            if let Some(block) = self
                .start_event
                .get_mut("content_block")
                .and_then(Value::as_object_mut)
            {
                block.insert("input".into(), json!({}));
            }
            out.push(format_sse_named("content_block_start", &self.start_event));
            if !guarded.is_empty() {
                let delta = json!({
                    "type": "content_block_delta",
                    "index": self.index,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": guarded,
                    }
                });
                out.push(format_sse_named("content_block_delta", &delta));
            }
        } else {
            let input = self
                .start_event
                .pointer("/content_block/input")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Some((error_type, message)) = crate::tool_gate::check_single_tool_call(
                state,
                &config,
                principal,
                active_skill,
                tool_name,
                Some(&input),
                request_id,
            ) {
                return Err(messages_error_event(error_type, &message));
            }
            let guarded = match inspect_value(
                state,
                guardrails,
                principal,
                active_skill,
                input,
                Extractor::ToolCallArguments,
                model,
                request_id,
            )
            .await
            {
                GuardDecision::Allow(val) => val,
                GuardDecision::Block {
                    guardrail,
                    category,
                } => {
                    return Err(messages_error_event(
                        "content_policy_violation",
                        &format!("tool call blocked by guardrail ({guardrail}: {category})"),
                    ));
                }
                GuardDecision::FailClosed {
                    error_type,
                    message,
                    ..
                } => return Err(messages_error_event(error_type, &message)),
            };
            if let Some(block) = self
                .start_event
                .get_mut("content_block")
                .and_then(Value::as_object_mut)
            {
                block.insert("input".into(), guarded);
            }
            out.push(format_sse_named("content_block_start", &self.start_event));
        }
        if let Some(stop) = stop_event {
            out.push(sse_passthrough(stop));
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn wrap_messages_stream(
    body: Body,
    state: Arc<AppState>,
    guardrails: Arc<Pipeline>,
    principal: Arc<Principal>,
    active_skill: Option<Arc<einfachllm_core::skills::SkillRow>>,
    model: String,
    request_id: String,
    max_tool_bytes: usize,
) -> Body {
    let stream = async_stream::stream! {
        let mut parser = crate::sse::Events::new(crate::sse::MAX_EVENT_BYTES);
        let mut incoming = body.into_data_stream();
        // Every open tool_use block, keyed by its content-block index:
        // interleaved blocks must not evict each other's unguarded payload.
        let mut active: BTreeMap<i64, AnthropicToolSlot> = BTreeMap::new();
        // The cap is cumulative across blocks — splitting one oversized
        // payload over several tool_use blocks must not buy extra headroom.
        let mut buffered_bytes = 0usize;
        let mut aborted = false;

        'outer: while let Some(item) = incoming.next().await {
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => {
                    yield Err(std::io::Error::other(err));
                    aborted = true;
                    break 'outer;
                }
            };
            let events = match parser.feed(&chunk) {
                Ok(events) => events,
                Err(_) => {
                    yield Ok::<_, std::io::Error>(messages_error_event(
                        "api_error",
                        "stream event exceeds guardrail inspection limit",
                    ));
                    aborted = true;
                    break 'outer;
                }
            };
            for event in events {
                let Some(json) = crate::sse::event_json(&event) else {
                    yield Ok(sse_passthrough(event));
                    continue;
                };
                let kind = json.get("type").and_then(Value::as_str);
                match kind {
                    Some("content_block_start")
                        if json.pointer("/content_block/type").and_then(Value::as_str)
                            == Some("tool_use") =>
                    {
                        let Some(index) = json.get("index").and_then(Value::as_i64) else {
                            yield Ok(messages_error_event(
                                "api_error",
                                "tool_use block without an index cannot be guardrailed",
                            ));
                            aborted = true;
                            break 'outer;
                        };
                        if let Some(prev) = active.remove(&index) {
                            // A duplicate start for the same index: flush the
                            // previous block before its payload is replaced.
                            buffered_bytes = buffered_bytes.saturating_sub(prev.partial_json.len());
                            match prev.flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id).await {
                                Ok(frames) => {
                                    for frame in frames {
                                        yield Ok(frame);
                                    }
                                }
                                Err(err_bytes) => {
                                    yield Ok(err_bytes);
                                    aborted = true;
                                    break 'outer;
                                }
                            }
                        }
                        active.insert(index, AnthropicToolSlot {
                            index,
                            start_event: json,
                            partial_json: String::new(),
                            has_deltas: false,
                        });
                    }
                    Some("content_block_delta")
                        if json.pointer("/delta/type").and_then(Value::as_str)
                            == Some("input_json_delta") =>
                    {
                        // Fail closed on an orphaned or mismatched delta: a
                        // tool-input fragment with no open tool_use block at
                        // its index would otherwise stream to the client
                        // uninspected.
                        let slot = json
                            .get("index")
                            .and_then(Value::as_i64)
                            .and_then(|idx| active.get_mut(&idx));
                        let Some(slot) = slot else {
                            proxy::audit_denial(
                                &state,
                                &principal,
                                "guardrail.error",
                                "tool input delta without an open tool_use block",
                                &request_id,
                            );
                            yield Ok(messages_error_event(
                                "api_error",
                                "tool input delta without an open tool_use block",
                            ));
                            aborted = true;
                            break 'outer;
                        };
                        slot.has_deltas = true;
                        if let Some(part) = json.pointer("/delta/partial_json").and_then(Value::as_str) {
                            slot.partial_json.push_str(part);
                            buffered_bytes += part.len();
                            if max_tool_bytes > 0 && buffered_bytes > max_tool_bytes {
                                proxy::audit_denial(
                                    &state,
                                    &principal,
                                    "guardrail.error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                    &request_id,
                                );
                                yield Ok(messages_error_event(
                                    "api_error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                ));
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                    Some("content_block_stop")
                        if json.get("index").and_then(Value::as_i64)
                            .is_some_and(|idx| active.contains_key(&idx)) =>
                    {
                        let idx = json.get("index").and_then(Value::as_i64).expect("checked");
                        let slot = active.remove(&idx).expect("checked");
                        buffered_bytes = buffered_bytes.saturating_sub(slot.partial_json.len());
                        match slot.flush(Some(event), &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id).await {
                            Ok(frames) => {
                                for frame in frames {
                                    yield Ok(frame);
                                }
                            }
                            Err(err_bytes) => {
                                yield Ok(err_bytes);
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                    Some("message_delta" | "message_stop") if !active.is_empty() => {
                        let remaining = std::mem::take(&mut active);
                        buffered_bytes = 0;
                        for (_, slot) in remaining {
                            match slot.flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id).await {
                                Ok(frames) => {
                                    for frame in frames {
                                        yield Ok(frame);
                                    }
                                }
                                Err(err_bytes) => {
                                    yield Ok(err_bytes);
                                    aborted = true;
                                    break 'outer;
                                }
                            }
                        }
                        yield Ok(sse_passthrough(event));
                    }
                    _ => yield Ok(sse_passthrough(event)),
                }
            }
        }

        if !aborted && !active.is_empty() {
            let remaining = std::mem::take(&mut active);
            for (_, slot) in remaining {
                match slot.flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id).await {
                    Ok(frames) => {
                        for frame in frames {
                            yield Ok(frame);
                        }
                    }
                    Err(err_bytes) => {
                        yield Ok(err_bytes);
                        break;
                    }
                }
            }
        }
    };
    Body::from_stream(stream)
}

// --------------------------------------------------------------------------- //
// OpenAI Responses SSE filter
// --------------------------------------------------------------------------- //

struct ResponsesToolSlot {
    item_type: String,
    added_event: Value,
    delta_buf: String,
    done_event: Option<(String, Value)>,
}

fn responses_payload_field(item_type: &str) -> &'static str {
    match item_type {
        "custom_tool_call" => "input",
        _ => "arguments",
    }
}

/// Items the stream filter holds back for inspection: function/custom calls
/// and client-executed built-in calls. Hosted calls stream through as-is.
fn is_responses_tool_type(item_type: Option<&str>) -> bool {
    item_type.is_some_and(|kind| {
        matches!(kind, "function_call" | "custom_tool_call")
            || einfachllm_core::guardrails::responses_client_call(kind).is_some()
    })
}

impl ResponsesToolSlot {
    /// A client-executed built-in call, checked as the whole item the client
    /// will act on, exactly like the buffered response. Its incremental events
    /// (`response.shell_call_command.*`) are not replayed: the client gets
    /// the opening and the closing event, both with the inspected payload.
    #[allow(clippy::too_many_arguments)]
    async fn flush_builtin(
        mut self,
        item_done_event: Option<Value>,
        state: &AppState,
        guardrails: &Pipeline,
        principal: &Principal,
        active_skill: Option<&einfachllm_core::skills::SkillRow>,
        model: &str,
        request_id: &str,
    ) -> Result<(Vec<Bytes>, Option<(String, Value)>), Bytes> {
        let item = item_done_event
            .as_ref()
            .and_then(|ev| ev.get("item"))
            .or_else(|| self.added_event.get("item"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut guarded = match inspect_value(
            state,
            guardrails,
            principal,
            active_skill,
            serde_json::json!({"output": [item]}),
            Extractor::ResponsesOutputToolCalls,
            model,
            request_id,
        )
        .await
        {
            GuardDecision::Allow(envelope) => envelope["output"][0].clone(),
            GuardDecision::Block {
                guardrail,
                category,
            } => {
                return Err(responses_error_event(
                    "content_policy_violation",
                    &format!("tool call blocked by guardrail ({guardrail}: {category})"),
                ));
            }
            GuardDecision::FailClosed {
                error_type,
                message,
                ..
            } => return Err(responses_error_event(error_type, &message)),
        };
        let mut out = Vec::new();
        if !self.added_event.is_null() {
            let status = self.added_event.pointer("/item/status").cloned();
            let mut opening = guarded.clone();
            if let Some(status) = status {
                opening["status"] = status;
            }
            self.added_event["item"] = opening;
            out.push(format_sse_named(
                "response.output_item.added",
                &self.added_event,
            ));
        }
        let mut recorded = None;
        if let Some(mut done) = item_done_event {
            done["item"] = guarded.clone();
            out.push(format_sse_named("response.output_item.done", &done));
            recorded = guarded
                .get("id")
                .or_else(|| guarded.get("call_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .map(|id| (id, guarded.take()));
        }
        Ok((out, recorded))
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush(
        mut self,
        item_done_event: Option<Value>,
        state: &AppState,
        guardrails: &Pipeline,
        principal: &Principal,
        active_skill: Option<&einfachllm_core::skills::SkillRow>,
        model: &str,
        request_id: &str,
    ) -> Result<(Vec<Bytes>, Option<(String, Value)>), Bytes> {
        if let Some(kind) = item_done_event
            .as_ref()
            .and_then(|ev| ev.pointer("/item/type"))
            .and_then(Value::as_str)
        {
            self.item_type = kind.to_owned();
        }
        if einfachllm_core::guardrails::responses_client_call(&self.item_type).is_some() {
            return self
                .flush_builtin(
                    item_done_event,
                    state,
                    guardrails,
                    principal,
                    active_skill,
                    model,
                    request_id,
                )
                .await;
        }
        let field = responses_payload_field(&self.item_type);
        let raw_payload = item_done_event
            .as_ref()
            .and_then(|ev| ev.pointer(&format!("/item/{field}")))
            .cloned()
            .or_else(|| {
                self.done_event
                    .as_ref()
                    .and_then(|(_, ev)| ev.get(field))
                    .cloned()
            })
            .or_else(|| (!self.delta_buf.is_empty()).then(|| Value::String(self.delta_buf.clone())))
            .or_else(|| self.added_event.pointer(&format!("/item/{field}")).cloned())
            .unwrap_or_else(|| Value::String(String::new()));

        let tool_name = item_done_event
            .as_ref()
            .and_then(|ev| ev.pointer("/item/name"))
            .or_else(|| self.done_event.as_ref().and_then(|(_, ev)| ev.get("name")))
            .or_else(|| self.added_event.pointer("/item/name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let parsed_args = match &raw_payload {
            Value::String(raw) => serde_json::from_str::<Value>(raw).ok(),
            obj if obj.is_object() => Some(obj.clone()),
            _ => None,
        };
        let config = state.current_config();
        if let Some((error_type, message)) = crate::tool_gate::check_single_tool_call(
            state,
            &config,
            principal,
            active_skill,
            tool_name,
            parsed_args.as_ref(),
            request_id,
        ) {
            return Err(responses_error_event(error_type, &message));
        }

        let guarded = match inspect_value(
            state,
            guardrails,
            principal,
            active_skill,
            raw_payload,
            Extractor::ToolCallArguments,
            model,
            request_id,
        )
        .await
        {
            GuardDecision::Allow(val) => val,
            GuardDecision::Block {
                guardrail,
                category,
            } => {
                return Err(responses_error_event(
                    "content_policy_violation",
                    &format!("tool call blocked by guardrail ({guardrail}: {category})"),
                ));
            }
            GuardDecision::FailClosed {
                error_type,
                message,
                ..
            } => return Err(responses_error_event(error_type, &message)),
        };

        let mut out = Vec::new();
        // Clear any unredacted arguments carried on `output_item.added`; the
        // guarded payload follows immediately on `*.done` and `output_item.done`.
        // An orphaned `output_item.done` (no tracked `added`) synthesizes no
        // `added` frame — `added_event` is null there.
        if !self.added_event.is_null() {
            if let Some(item) = self
                .added_event
                .get_mut("item")
                .and_then(Value::as_object_mut)
            {
                if item.contains_key(field) {
                    item.insert(field.into(), Value::String(String::new()));
                }
            }
            out.push(format_sse_named(
                "response.output_item.added",
                &self.added_event,
            ));
        }
        if let Some((done_type, mut done_json)) = self.done_event {
            if let Some(obj) = done_json.as_object_mut() {
                obj.insert(field.into(), guarded.clone());
            }
            out.push(format_sse_named(&done_type, &done_json));
        }
        let mut recorded_item = None;
        if let Some(mut item_done) = item_done_event {
            if let Some(item) = item_done.get_mut("item").and_then(Value::as_object_mut) {
                item.insert(field.into(), guarded.clone());
                if let Some(id) = item
                    .get("id")
                    .or_else(|| item.get("call_id"))
                    .and_then(Value::as_str)
                {
                    recorded_item = Some((id.to_owned(), Value::Object(item.clone())));
                }
            }
            out.push(format_sse_named("response.output_item.done", &item_done));
        }
        Ok((out, recorded_item))
    }
}

#[allow(clippy::too_many_arguments)]
fn wrap_responses_stream(
    body: Body,
    state: Arc<AppState>,
    guardrails: Arc<Pipeline>,
    principal: Arc<Principal>,
    active_skill: Option<Arc<einfachllm_core::skills::SkillRow>>,
    model: String,
    request_id: String,
    max_tool_bytes: usize,
) -> Body {
    let stream = async_stream::stream! {
        let mut parser = crate::sse::Events::new(crate::sse::MAX_EVENT_BYTES);
        let mut incoming = body.into_data_stream();
        let mut open_tools: BTreeMap<i64, ResponsesToolSlot> = BTreeMap::new();
        let mut guarded_items: HashMap<String, Value> = HashMap::new();
        // Cumulative buffered tool-argument bytes across all open items.
        let mut buffered_bytes = 0usize;
        let mut aborted = false;

        'outer: while let Some(item) = incoming.next().await {
            let chunk = match item {
                Ok(chunk) => chunk,
                Err(err) => {
                    yield Err(std::io::Error::other(err));
                    aborted = true;
                    break 'outer;
                }
            };
            let events = match parser.feed(&chunk) {
                Ok(events) => events,
                Err(_) => {
                    yield Ok::<_, std::io::Error>(responses_error_event(
                        "api_error",
                        "stream event exceeds guardrail inspection limit",
                    ));
                    aborted = true;
                    break 'outer;
                }
            };
            for event in events {
                let Some(mut json) = crate::sse::event_json(&event) else {
                    yield Ok(sse_passthrough(event));
                    continue;
                };
                let kind = json.get("type").and_then(Value::as_str).unwrap_or("").to_owned();
                let output_index = json.get("output_index").and_then(Value::as_i64);
                match kind.as_str() {
                    "response.output_item.added"
                        if is_responses_tool_type(
                            json.pointer("/item/type").and_then(Value::as_str),
                        ) =>
                    {
                        let idx = output_index.unwrap_or(open_tools.len() as i64);
                        if let Some(prev) = open_tools.remove(&idx) {
                            // A duplicate add for the same original index:
                            // flush the previous item before its slot is
                            // replaced, and release its buffered bytes.
                            buffered_bytes =
                                buffered_bytes.saturating_sub(prev.delta_buf.len());
                            match prev
                                .flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id)
                                .await
                            {
                                Ok((frames, recorded)) => {
                                    if let Some((id, item)) = recorded {
                                        guarded_items.insert(id, item);
                                    }
                                    for frame in frames {
                                        yield Ok(frame);
                                    }
                                }
                                Err(err_bytes) => {
                                    yield Ok(err_bytes);
                                    aborted = true;
                                    break 'outer;
                                }
                            }
                        }
                        let item_type = json
                            .pointer("/item/type")
                            .and_then(Value::as_str)
                            .unwrap_or("function_call")
                            .to_owned();
                        open_tools.insert(
                            idx,
                            ResponsesToolSlot {
                                item_type,
                                added_event: json,
                                delta_buf: String::new(),
                                done_event: None,
                            },
                        );
                    }
                    "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                        // Fail closed on an orphaned delta: a tool-argument
                        // fragment with no open tool item at its output index
                        // would otherwise stream to the client uninspected.
                        let slot = output_index.and_then(|idx| open_tools.get_mut(&idx));
                        let Some(slot) = slot else {
                            proxy::audit_denial(
                                &state,
                                &principal,
                                "guardrail.error",
                                "tool argument delta without an open tool item",
                                &request_id,
                            );
                            yield Ok(responses_error_event(
                                "api_error",
                                "tool argument delta without an open tool item",
                            ));
                            aborted = true;
                            break 'outer;
                        };
                        if let Some(delta) = json.get("delta").and_then(Value::as_str) {
                            slot.delta_buf.push_str(delta);
                            buffered_bytes += delta.len();
                            // Cumulative across items: splitting one oversized
                            // payload over several tool items must not buy
                            // extra headroom.
                            if max_tool_bytes > 0 && buffered_bytes > max_tool_bytes {
                                proxy::audit_denial(
                                    &state,
                                    &principal,
                                    "guardrail.error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                    &request_id,
                                );
                                yield Ok(responses_error_event(
                                    "api_error",
                                    "tool call exceeds guardrail inspection buffer limit",
                                ));
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                    "response.function_call_arguments.done" | "response.custom_tool_call_input.done" => {
                        // Fail closed on an orphaned completion: its payload
                        // must never reach the client uninspected.
                        let slot = output_index.and_then(|idx| open_tools.get_mut(&idx));
                        let Some(slot) = slot else {
                            proxy::audit_denial(
                                &state,
                                &principal,
                                "guardrail.error",
                                "tool argument completion without an open tool item",
                                &request_id,
                            );
                            yield Ok(responses_error_event(
                                "api_error",
                                "tool argument completion without an open tool item",
                            ));
                            aborted = true;
                            break 'outer;
                        };
                        slot.done_event = Some((kind, json));
                    }
                    "response.output_item.done"
                        if is_responses_tool_type(json.pointer("/item/type").and_then(Value::as_str)) =>
                    {
                        // A tool item completing without a tracked slot is
                        // orphaned: flush-inspect it here rather than passing
                        // its payload through uninspected.
                        let slot = match output_index.and_then(|idx| open_tools.remove(&idx)) {
                            Some(slot) => {
                                buffered_bytes =
                                    buffered_bytes.saturating_sub(slot.delta_buf.len());
                                slot
                            }
                            None => ResponsesToolSlot {
                                item_type: json
                                    .pointer("/item/type")
                                    .and_then(Value::as_str)
                                    .unwrap_or("function_call")
                                    .to_owned(),
                                added_event: Value::Null,
                                delta_buf: String::new(),
                                done_event: None,
                            },
                        };
                        match slot
                            .flush(Some(json), &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id)
                            .await
                        {
                            Ok((frames, recorded)) => {
                                if let Some((id, item)) = recorded {
                                    guarded_items.insert(id, item);
                                }
                                for frame in frames {
                                    yield Ok(frame);
                                }
                            }
                            Err(err_bytes) => {
                                yield Ok(err_bytes);
                                aborted = true;
                                break 'outer;
                            }
                        }
                    }
                    "response.completed" | "response.incomplete" => {
                        // Flush any tool items that were never closed by an
                        // explicit `output_item.done`.
                        let remaining = std::mem::take(&mut open_tools);
                        buffered_bytes = 0;
                        for (_, slot) in remaining {
                            match slot
                                .flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id)
                                .await
                            {
                                Ok((frames, recorded)) => {
                                    if let Some((id, item)) = recorded {
                                        guarded_items.insert(id, item);
                                    }
                                    for frame in frames {
                                        yield Ok(frame);
                                    }
                                }
                                Err(err_bytes) => {
                                    yield Ok(err_bytes);
                                    aborted = true;
                                    break 'outer;
                                }
                            }
                        }
                        // Substitute already-inspected items into `response.output[]`
                        // and inspect any tool call that appeared here directly
                        // without a preceding `output_item.added`.
                        let mut uninspected = Vec::new();
                        if let Some(output) = json
                            .pointer_mut("/response/output")
                            .and_then(Value::as_array_mut)
                        {
                            for (pos, item) in output.iter_mut().enumerate() {
                                if !is_responses_tool_type(
                                    item.get("type").and_then(Value::as_str),
                                ) {
                                    continue;
                                }
                                let key = item
                                    .get("id")
                                    .or_else(|| item.get("call_id"))
                                    .and_then(Value::as_str);
                                if let Some(replacement) =
                                    key.and_then(|id| guarded_items.get(id))
                                {
                                    *item = replacement.clone();
                                } else {
                                    uninspected.push(pos);
                                }
                            }
                        }
                        if !uninspected.is_empty() {
                            let response_obj = json.get("response").cloned().unwrap_or(Value::Null);
                            match inspect_value(
                                &state,
                                &guardrails,
                                &principal,
                                active_skill.as_deref(),
                                response_obj,
                                Extractor::ResponsesOutputToolCalls,
                                &model,
                                &request_id,
                            )
                            .await
                            {
                                GuardDecision::Allow(guarded_resp) => {
                                    json["response"] = guarded_resp;
                                }
                                GuardDecision::Block {
                                    guardrail,
                                    category,
                                } => {
                                    yield Ok(responses_error_event(
                                        "content_policy_violation",
                                        &format!(
                                            "tool call blocked by guardrail ({guardrail}: {category})"
                                        ),
                                    ));
                                    aborted = true;
                                    break 'outer;
                                }
                                GuardDecision::FailClosed {
                                    error_type,
                                    message,
                                    ..
                                } => {
                                    yield Ok(responses_error_event(error_type, &message));
                                    aborted = true;
                                    break 'outer;
                                }
                            }
                        }
                        yield Ok(format_sse_named(&kind, &json));
                    }
                    _ if kind.starts_with("response.")
                        && output_index
                            .is_some_and(|idx| open_tools.contains_key(&idx)) =>
                    {
                        // An unhandled event for a held tool item must not reach
                        // the client uninspected. Keep its delta text for the
                        // final flush, or retain a done frame for it. Only
                        // function/custom and client-executed built-in calls are
                        // held (`is_responses_tool_type`); hosted calls' event
                        // streams never get here.
                        if let Some(idx) = output_index {
                            if let Some(slot) = open_tools.get_mut(&idx) {
                                if let Some(delta) = json.get("delta").and_then(Value::as_str) {
                                    slot.delta_buf.push_str(delta);
                                    buffered_bytes += delta.len();
                                    if max_tool_bytes > 0 && buffered_bytes > max_tool_bytes {
                                        proxy::audit_denial(
                                            &state,
                                            &principal,
                                            "guardrail.error",
                                            "tool call exceeds guardrail inspection buffer limit",
                                            &request_id,
                                        );
                                        yield Ok(responses_error_event(
                                            "api_error",
                                            "tool call exceeds guardrail inspection buffer limit",
                                        ));
                                        aborted = true;
                                        break 'outer;
                                    }
                                } else if kind.ends_with(".done") {
                                    slot.done_event = Some((kind.clone(), json));
                                }
                            }
                        }
                    }
                    // A fragment of a command or diff whose item was never
                    // opened: fail closed, like an orphaned argument delta.
                    _ if kind.starts_with("response.shell_call_command.")
                        || kind.starts_with("response.apply_patch_call_") =>
                    {
                        proxy::audit_denial(
                            &state,
                            &principal,
                            "guardrail.error",
                            "tool argument delta without an open tool item",
                            &request_id,
                        );
                        yield Ok(responses_error_event(
                            "api_error",
                            "tool argument delta without an open tool item",
                        ));
                        aborted = true;
                        break 'outer;
                    }
                    _ => yield Ok(sse_passthrough(event)),
                }
            }
        }

        if !aborted && !open_tools.is_empty() {
            let remaining = std::mem::take(&mut open_tools);
            for (_, slot) in remaining {
                match slot
                    .flush(None, &state, &guardrails, &principal, active_skill.as_deref(), &model, &request_id)
                    .await
                {
                    Ok((frames, _)) => {
                        for frame in frames {
                            yield Ok(frame);
                        }
                    }
                    Err(err_bytes) => {
                        yield Ok(err_bytes);
                        break;
                    }
                }
            }
        }
    };
    Body::from_stream(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::auth::{testutil::principal, Db, KeyCache};
    use einfachllm_core::config::testutil::snapshot_json;
    use std::time::Duration;

    /// A minimal live state: an in-memory SQLite for the audit/metering
    /// sinks, the testutil snapshot with one denylist policy attached to the
    /// principal. `max_tool_bytes` rides `max_request_body_bytes`, exactly
    /// as `guard_stream` reads it.
    async fn setup(
        terms: &[&str],
        max_tool_bytes: usize,
    ) -> (Arc<AppState>, DpConfig, Arc<Principal>) {
        let db = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        let db = Arc::new(db);
        let mut cfg: DpConfig = DpConfig::from_json(&snapshot_json("{}")).unwrap();
        cfg.max_request_body_bytes = max_tool_bytes;
        cfg.guardrail_runtime = serde_json::from_value(json!({
            "scan": {"steps": [
                {"type": "denylist", "mode": "block", "terms": terms},
            ]},
        }))
        .unwrap();
        let source = einfachllm_core::config::loader::load_document(&json!({
            "routing": {
                "providers": [{"id": "p", "type": "local", "region": "local",
                               "base_url": "http://x"}],
                "models": [{"name": "m", "provider": "p", "upstream_model": "u"}]
            }
        }))
        .expect("config document");
        let client = reqwest::Client::new();
        let (catalog_tx, _catalog_rx) = tokio::sync::mpsc::channel::<crate::mcp::CatalogDiscovery>(
            crate::mcp::CATALOG_QUEUE_MAX,
        );
        let state = Arc::new(AppState {
            client: client.clone(),
            clients: std::sync::Mutex::new(HashMap::new()),
            upstream_pool: proxy::UpstreamPool {
                max_idle_per_host: 1,
                idle_timeout: Duration::from_secs(1),
            },
            db: db.clone(),
            cache: Arc::new(KeyCache::new(Duration::from_secs(30))),
            config: Arc::new(std::sync::RwLock::new(Arc::new(cfg.clone()))),
            source: std::sync::RwLock::new(Arc::new(source)),
            config_version: std::sync::atomic::AtomicI64::new(1),
            policy_revision: std::sync::atomic::AtomicI64::new(1),
            budget_alerts: false,
            health: std::sync::Mutex::new(proxy::Health::default()),
            rotation: std::sync::Mutex::new(HashMap::new()),
            meter: einfachllm_core::metering::start(db.clone()),
            scoped_limiter: einfachllm_core::limits::scoped::ScopedLimiter::new(Box::new(
                einfachllm_core::limits::store::MemoryBucketStore::new(),
            )),
            spend_cache: Arc::new(einfachllm_core::limits::cost::SpendCache::default()),
            cooldowns: None,
            session_targets: einfachllm_core::limits::session_targets::SessionTargets::new(None),
            audit: einfachllm_core::audit::start(db.clone()),
            metrics: Default::default(),
            admin_alerts: None,
            metrics_gate: proxy::MetricsGate::from_config(&cfg),
            max_response_bytes: 1 << 20,
            started_at_secs: 0,
            master_key: "test-master-key".to_owned(),
            server_key: "test-master-key".to_owned(),
            config_lock: tokio::sync::Mutex::new(()),
            admin_principals: Arc::new(einfachllm_core::adminauth::PrincipalCache::new()),
            login_throttle: einfachllm_core::login_throttle::LoginThrottle::new(),
            oauth_throttle: einfachllm_core::limits::buckets::BucketStore::new(),
            oidc: einfachllm_core::oidc::OidcCache::new(),
            workload: Arc::new(einfachllm_core::workload::WorkloadStore::new(
                client.clone(),
            )),
            delegation: Arc::new(einfachllm_core::workload::WorkloadStore::new(
                client.clone(),
            )),
            mcp_sessions: std::sync::Mutex::new(HashMap::new()),
            mcp_tokens: std::sync::Mutex::new(HashMap::new()),
            azure_tokens: Default::default(),
            vertex_tokens: Default::default(),
            mcp_token_force: std::sync::Mutex::new(std::collections::HashSet::new()),
            mcp_token_failures: std::sync::Mutex::new(HashMap::new()),
            mcp_user_tokens: std::sync::Mutex::new(HashMap::new()),
            mcp_user_token_force: std::sync::Mutex::new(std::collections::HashSet::new()),
            mcp_user_token_failures: std::sync::Mutex::new(HashMap::new()),
            mcp_tools: std::sync::Mutex::new(HashMap::new()),
            mcp_param_headers: std::sync::Mutex::new(HashMap::new()),
            mcp_catalog: std::sync::RwLock::new(Arc::new(
                einfachllm_core::mcp_catalog::Catalog::default(),
            )),
            mcp_catalog_tx: catalog_tx,
            mcp_catalog_dropped: std::sync::atomic::AtomicU64::new(0),
            mcp_stdio: std::sync::Mutex::new(HashMap::new()),
            mcp_locks: std::sync::Mutex::new(HashMap::new()),
            mcp_stream_clients: std::sync::Mutex::new(HashMap::new()),
            mcp_stream_next: std::sync::atomic::AtomicU64::new(0),
            mcp_notify_tasks: std::sync::Mutex::new(HashMap::new()),
            a2a_cards: std::sync::Mutex::new(HashMap::new()),
            inference_audit: einfachllm_core::inference_audit::start(db.clone(), &[]),
            response_cache: None,
            response_cache_l1: Arc::new(einfachllm_core::response_cache::ResponseCacheL1::default()),
            response_owners: einfachllm_core::response_owner::start(db.clone()),
            response_state: None,
            siem: None,
            langfuse: None,
            trusted_hosts: einfachllm_core::clientip::TrustedHosts::new(&[]),
            guardrails: std::sync::Mutex::new(None),
            traces: false,
            trace_propagate: false,
            server_timing: false,
            extension_features: Vec::new(),
        });
        let mut p = principal();
        p.guardrail_policy = Some("scan".to_owned());
        (state, cfg, Arc::new(p))
    }

    fn sse(events: &[Value]) -> Response {
        let mut bytes = Vec::new();
        for ev in events {
            let event_type = ev.get("type").and_then(Value::as_str);
            if let Some(t) = event_type {
                bytes.extend_from_slice(format!("event: {t}\n").as_bytes());
            }
            bytes.extend_from_slice(format!("data: {ev}\n\n").as_bytes());
        }
        Response::new(Body::from(bytes))
    }

    async fn run_stream(
        wire: StreamWire,
        events: &[Value],
        terms: &[&str],
        max_tool_bytes: usize,
    ) -> Vec<Value> {
        let (state, cfg, principal) = setup(terms, max_tool_bytes).await;
        let guarded = guard_stream(
            sse(events),
            wire,
            state,
            &cfg,
            principal,
            None,
            "m".to_owned(),
            "r".to_owned(),
        );
        let bytes = axum::body::to_bytes(guarded.into_body(), usize::MAX)
            .await
            .expect("stream body");
        let text = String::from_utf8(bytes.to_vec()).expect("utf8");
        text.split("\n\n")
            .filter_map(|frame| crate::sse::event_json(frame.as_bytes()))
            .collect()
    }

    fn error_events(events: &[Value]) -> Vec<&Value> {
        events
            .iter()
            .filter(|e| e.get("error").is_some() || e.get("type") == Some(&json!("error")))
            .collect()
    }

    fn chat_chunk(choice: i64, delta: Value, finish: Value) -> Value {
        json!({
            "id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 0, "model": "m",
            "choices": [{"index": choice, "delta": delta, "finish_reason": finish}],
        })
    }

    #[tokio::test]
    async fn chat_second_choice_tool_calls_are_guarded() {
        // n > 1: the banned term rides choice 1, not choice 0. The old
        // choices[0]-only filter passed it through untouched.
        let events = vec![
            chat_chunk(0, json!({"content": "hello"}), Value::Null),
            chat_chunk(
                1,
                json!({"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                    "function": {"name": "send", "arguments": "{\"to\":\"bad@evil.example\"}"}}]}),
                Value::Null,
            ),
            chat_chunk(1, json!({}), json!("tool_calls")),
        ];
        let out = run_stream(StreamWire::Chat, &events, &["bad@evil.example"], 1 << 20).await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected a block: {out:?}");
        assert_eq!(errors[0]["error"]["type"], "content_policy_violation");
        // The uninspected tool payload never reached the client.
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
    }

    #[tokio::test]
    async fn chat_legacy_delta_function_call_is_guarded() {
        let events = vec![
            chat_chunk(
                0,
                json!({"function_call": {"name": "send", "arguments": "{\"to\":\""}}),
                Value::Null,
            ),
            chat_chunk(
                0,
                json!({"function_call": {"arguments": "bad@evil.example\"}"}}),
                Value::Null,
            ),
            chat_chunk(0, json!({}), json!("function_call")),
        ];
        let out = run_stream(StreamWire::Chat, &events, &["bad@evil.example"], 1 << 20).await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected a block: {out:?}");
        assert_eq!(errors[0]["error"]["type"], "content_policy_violation");
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
        // A clean legacy call is flushed back in the legacy shape.
        let clean = vec![
            chat_chunk(
                0,
                json!({"function_call": {"name": "send", "arguments": "{\"to\":\"ok@example.com\"}"}}),
                Value::Null,
            ),
            chat_chunk(0, json!({}), json!("function_call")),
        ];
        let out = run_stream(StreamWire::Chat, &clean, &["bad@evil.example"], 1 << 20).await;
        assert!(error_events(&out).is_empty(), "{out:?}");
        let flushed = out
            .iter()
            .find_map(|e| e.pointer("/choices/0/delta/function_call").cloned())
            .expect("legacy function_call flushed");
        assert_eq!(flushed["name"], "send");
        assert_eq!(flushed["arguments"], "{\"to\":\"ok@example.com\"}");
        assert!(out
            .iter()
            .all(|e| e.pointer("/choices/0/delta/tool_calls").is_none()));
    }

    fn anthropic_start(index: i64, id: &str) -> Value {
        json!({"type": "content_block_start", "index": index,
               "content_block": {"type": "tool_use", "id": id, "name": "send", "input": {}}})
    }

    fn anthropic_delta(index: i64, part: &str) -> Value {
        json!({"type": "content_block_delta", "index": index,
               "delta": {"type": "input_json_delta", "partial_json": part}})
    }

    fn anthropic_stop(index: i64) -> Value {
        json!({"type": "content_block_stop", "index": index})
    }

    #[tokio::test]
    async fn anthropic_mismatched_input_json_delta_fails_closed() {
        // The delta names index 1 while the open tool_use block is index 0:
        // the old single-slot filter passed the fragment through uninspected.
        let events = vec![
            anthropic_start(0, "tu_1"),
            anthropic_delta(1, "{\"to\":\"bad@evil.example\"}"),
            anthropic_stop(0),
            json!({"type": "message_stop"}),
        ];
        let out = run_stream(
            StreamWire::Messages,
            &events,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected fail-closed: {out:?}");
        assert!(
            errors[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("without an open tool_use block"),
            "{errors:?}"
        );
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
        // An orphaned delta with no open block at all fails closed too.
        let orphan = vec![anthropic_delta(0, "{}"), json!({"type": "message_stop"})];
        let out = run_stream(StreamWire::Messages, &orphan, &["x"], 1 << 20).await;
        assert_eq!(error_events(&out).len(), 1, "{out:?}");
    }

    #[tokio::test]
    async fn anthropic_cap_is_cumulative_across_slots() {
        // Two interleaved tool_use blocks, each under the cap on its own;
        // together they exceed it. The per-slot cap used to let both through.
        let events = vec![
            anthropic_start(0, "tu_1"),
            anthropic_start(1, "tu_2"),
            anthropic_delta(0, &"a".repeat(40)),
            anthropic_delta(1, &"b".repeat(40)),
            anthropic_stop(0),
            anthropic_stop(1),
            json!({"type": "message_stop"}),
        ];
        let out = run_stream(StreamWire::Messages, &events, &["x"], 60).await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected the cumulative cap: {out:?}");
        assert!(
            errors[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("buffer limit"),
            "{errors:?}"
        );
        // Both blocks' payloads were buffered and inspected before delivery:
        // a banned term in the second block is caught even though the first
        // block was still open when its deltas arrived.
        let blocked = vec![
            anthropic_start(0, "tu_1"),
            anthropic_start(1, "tu_2"),
            anthropic_delta(0, "{\"q\":\"fine\"}"),
            anthropic_delta(1, "{\"to\":\"bad@evil.example\"}"),
            anthropic_stop(0),
            anthropic_stop(1),
            json!({"type": "message_stop"}),
        ];
        let out = run_stream(
            StreamWire::Messages,
            &blocked,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        assert_eq!(error_events(&out).len(), 1, "{out:?}");
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
    }

    #[tokio::test]
    async fn responses_hosted_calls_stream_through_unchanged() {
        // A hosted call ran at the provider: every one of its events reaches
        // the client in order and its item keeps its own shape (no events
        // swallowed, no `arguments` field invented).
        let events = vec![
            json!({"type": "response.output_item.added", "output_index": 0,
                   "item": {"type": "code_interpreter_call", "id": "ci_1",
                            "status": "in_progress", "code": "", "container_id": "c1"}}),
            json!({"type": "response.code_interpreter_call.in_progress",
                   "output_index": 0, "item_id": "ci_1"}),
            json!({"type": "response.code_interpreter_call_code.delta",
                   "output_index": 0, "item_id": "ci_1", "delta": "print(1)"}),
            json!({"type": "response.code_interpreter_call_code.done",
                   "output_index": 0, "item_id": "ci_1", "code": "print(1)"}),
            json!({"type": "response.code_interpreter_call.interpreting",
                   "output_index": 0, "item_id": "ci_1"}),
            json!({"type": "response.code_interpreter_call.completed",
                   "output_index": 0, "item_id": "ci_1"}),
            json!({"type": "response.output_item.done", "output_index": 0,
                   "item": {"type": "code_interpreter_call", "id": "ci_1",
                            "status": "completed", "code": "print(1)",
                            "container_id": "c1", "outputs": null}}),
            json!({"type": "response.output_item.added", "output_index": 1,
                   "item": {"type": "web_search_call", "id": "ws_1", "status": "in_progress"}}),
            json!({"type": "response.web_search_call.searching",
                   "output_index": 1, "item_id": "ws_1"}),
            json!({"type": "response.web_search_call.completed",
                   "output_index": 1, "item_id": "ws_1"}),
            json!({"type": "response.output_item.done", "output_index": 1,
                   "item": {"type": "web_search_call", "id": "ws_1", "status": "completed",
                            "action": {"type": "search", "query": "q"}}}),
        ];
        let out = run_stream(StreamWire::Responses, &events, &["never-matches"], 1 << 20).await;
        assert_eq!(out, events);
    }

    #[tokio::test]
    async fn responses_local_shell_call_action_is_guarded() {
        let item = |status: &str| {
            json!({"type": "local_shell_call", "id": "lsh", "call_id": "call_lsh",
                   "status": status,
                   "action": {"type": "exec", "command": ["curl", "bad@evil.example"]}})
        };
        let events = vec![
            json!({"type": "response.output_item.added", "output_index": 0,
                   "item": item("in_progress")}),
            json!({"type": "response.output_item.done", "output_index": 0,
                   "item": item("completed")}),
        ];
        let out = run_stream(
            StreamWire::Responses,
            &events,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        assert_eq!(error_events(&out).len(), 1, "expected a block: {out:?}");
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
    }

    #[tokio::test]
    async fn responses_client_executed_calls_are_guarded_and_delivered_whole() {
        let bad = "bad@evil.example";
        let stream = |item: Value, partial: Value| {
            let opening = |mut item: Value| {
                item["status"] = json!("in_progress");
                item
            };
            vec![
                json!({"type": "response.output_item.added", "output_index": 0,
                       "item": opening(item.clone())}),
                partial,
                json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
                json!({"type": "response.completed", "response": {"output": [item]}}),
            ]
        };
        let command = json!({"type": "response.shell_call_command.done", "output_index": 0,
                             "command_index": 0, "command": format!("curl {bad}")});
        for (item, partial) in [
            (
                json!({"type": "shell_call", "id": "s", "call_id": "c", "status": "completed",
                       "action": {"commands": ["ls", format!("curl {bad}")]}}),
                command.clone(),
            ),
            (
                json!({"type": "apply_patch_call", "id": "p", "call_id": "c",
                       "status": "completed",
                       "operation": {"type": "create_file", "path": "a", "diff": bad}}),
                json!({"type": "response.in_progress"}),
            ),
            (
                json!({"type": "computer_call", "id": "u", "call_id": "c",
                       "status": "completed", "actions": [{"type": "type", "text": bad}]}),
                json!({"type": "response.in_progress"}),
            ),
        ] {
            let events = stream(item, partial);
            let out = run_stream(StreamWire::Responses, &events, &[bad], 1 << 20).await;
            assert_eq!(error_events(&out).len(), 1, "expected a block: {out:?}");
            assert!(!out.iter().any(|e| e.to_string().contains(bad)), "{out:?}");
            // With nothing to find, the call arrives as it was sent.
            let out = run_stream(StreamWire::Responses, &events, &["absent"], 1 << 20).await;
            let whole: Vec<Value> = events
                .iter()
                .filter(|e| e["type"] != "response.shell_call_command.done")
                .cloned()
                .collect();
            assert_eq!(out.len(), whole.len(), "{out:?}");
            for event in &whole {
                assert!(out.contains(event), "missing {event}: {out:?}");
            }
        }
        let out = run_stream(StreamWire::Responses, &[command], &["absent"], 1 << 20).await;
        assert_eq!(error_events(&out).len(), 1, "an orphan passed: {out:?}");
        assert!(!out.iter().any(|e| e.to_string().contains(bad)), "{out:?}");
    }

    fn responses_added(idx: i64, id: &str) -> Value {
        json!({"type": "response.output_item.added", "output_index": idx,
               "item": {"type": "function_call", "id": id, "call_id": id,
                        "name": "send", "arguments": ""}})
    }

    fn responses_delta(idx: i64, part: &str) -> Value {
        json!({"type": "response.function_call_arguments.delta",
               "output_index": idx, "item_id": "fc", "delta": part})
    }

    fn responses_done(idx: i64, arguments: &str) -> Value {
        json!({"type": "response.function_call_arguments.done",
               "output_index": idx, "item_id": "fc", "arguments": arguments})
    }

    fn responses_item_done(idx: i64, id: &str, arguments: &str) -> Value {
        json!({"type": "response.output_item.done", "output_index": idx,
               "item": {"type": "function_call", "id": id, "call_id": id,
                        "name": "send", "arguments": arguments}})
    }

    #[tokio::test]
    async fn responses_orphaned_delta_and_completion_fail_closed() {
        // A delta with no open tool item used to pass straight through.
        let orphan_delta = vec![
            responses_delta(0, "{\"to\":\"bad@evil.example\"}"),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run_stream(
            StreamWire::Responses,
            &orphan_delta,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected fail-closed: {out:?}");
        assert!(
            errors[0]["message"]
                .as_str()
                .unwrap()
                .contains("without an open tool item"),
            "{errors:?}"
        );
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
        // An orphaned *.done completion fails closed the same way.
        let orphan_done = vec![
            responses_done(0, "{\"to\":\"bad@evil.example\"}"),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run_stream(
            StreamWire::Responses,
            &orphan_done,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        assert_eq!(error_events(&out).len(), 1, "{out:?}");
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
        // An orphaned output_item.done (no preceding added) is inspected,
        // not passed through.
        let orphan_item = vec![
            responses_item_done(0, "fc_1", "{\"to\":\"bad@evil.example\"}"),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run_stream(
            StreamWire::Responses,
            &orphan_item,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        assert_eq!(error_events(&out).len(), 1, "{out:?}");
        assert!(
            !out.iter()
                .any(|e| e.to_string().contains("bad@evil.example")),
            "leaked: {out:?}"
        );
    }

    #[tokio::test]
    async fn responses_cap_is_cumulative_across_items() {
        let events = vec![
            responses_added(0, "fc_1"),
            responses_added(1, "fc_2"),
            responses_delta(0, &"a".repeat(40)),
            responses_delta(1, &"b".repeat(40)),
            responses_item_done(0, "fc_1", &"a".repeat(40)),
            responses_item_done(1, "fc_2", &"b".repeat(40)),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run_stream(StreamWire::Responses, &events, &["x"], 60).await;
        let errors = error_events(&out);
        assert_eq!(errors.len(), 1, "expected the cumulative cap: {out:?}");
        assert!(
            errors[0]["message"]
                .as_str()
                .unwrap()
                .contains("buffer limit"),
            "{errors:?}"
        );
        // Under the cap, a clean two-item stream still delivers both calls.
        let clean = vec![
            responses_added(0, "fc_1"),
            responses_delta(0, "{\"q\":\"ok@example.com\"}"),
            responses_done(0, "{\"q\":\"ok@example.com\"}"),
            responses_item_done(0, "fc_1", "{\"q\":\"ok@example.com\"}"),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run_stream(
            StreamWire::Responses,
            &clean,
            &["bad@evil.example"],
            1 << 20,
        )
        .await;
        assert!(error_events(&out).is_empty(), "{out:?}");
        assert!(
            out.iter().any(|e| e.pointer("/item/arguments")
                == Some(&json!("{\"q\":\"ok@example.com\"}"))),
            "guarded call missing: {out:?}"
        );
    }

    #[tokio::test]
    async fn streamed_tool_calls_enforce_llm_tools_arg_rules_and_skill_bounds_on_all_wires() {
        use einfachllm_core::policy::tool_access::{
            ArgRuleScope, PatternSection, ToolAccessBody, ToolArgRule,
        };
        use einfachllm_core::skills::{SkillRow, SkillStatus};

        let (state, mut cfg, mut p) = setup(&[], 1 << 20).await;
        let mut policies = std::collections::HashMap::new();
        policies.insert(
            "stream-gate".to_owned(),
            ToolAccessBody {
                llm_tools: Some(PatternSection {
                    allow: vec!["*".to_owned()],
                    deny: vec!["@shell".to_owned()],
                }),
                arg_rules: vec![ToolArgRule {
                    scope: ArgRuleScope::LlmTool,
                    tool: "run_query".to_owned(),
                    argument: "sql".to_owned(),
                    pattern: "DROP".to_owned(),
                    action: "block".to_owned(),
                }],
                ..Default::default()
            },
        );
        cfg.tool_access_policies = policies;
        *state.config.write().unwrap() = Arc::new(cfg.clone());
        Arc::make_mut(&mut p).key_tool_policy = Some("stream-gate".to_owned());

        let run = |wire: StreamWire, events: &[Value], skill: Option<Arc<SkillRow>>| {
            let state = Arc::clone(&state);
            let cfg = cfg.clone();
            let p = Arc::clone(&p);
            let body = sse(events);
            async move {
                let guarded = guard_stream(
                    body,
                    wire,
                    state,
                    &cfg,
                    p,
                    skill,
                    "m".to_owned(),
                    "r".to_owned(),
                );
                let bytes = axum::body::to_bytes(guarded.into_body(), usize::MAX)
                    .await
                    .expect("stream body");
                let text = String::from_utf8(bytes.to_vec()).expect("utf8");
                text.split("\n\n")
                    .filter_map(|frame| crate::sse::event_json(frame.as_bytes()))
                    .collect::<Vec<_>>()
            }
        };

        // 1. Chat wire: @shell denied
        let chat_bash = vec![
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "Bash", "arguments": "{\"cmd\":\"id\"}"}}]}, "finish_reason": null}]}),
            json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
        ];
        let out = run(StreamWire::Chat, &chat_bash, None).await;
        assert_eq!(error_events(&out).len(), 1, "chat @shell: {out:?}");

        // 2. Messages wire: arg_rule denied
        let msg_drop = vec![
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "run_query", "input": {}}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"sql\":\"DROP TABLE x\"}"}}),
            json!({"type": "content_block_stop", "index": 0}),
        ];
        let out = run(StreamWire::Messages, &msg_drop, None).await;
        assert_eq!(error_events(&out).len(), 1, "messages arg_rule: {out:?}");

        // 3. Responses wire: active skill attenuation denied
        let skill = Arc::new(SkillRow {
            id: "read-only".to_owned(),
            kind: "agent_skill".to_owned(),
            version: "1".to_owned(),
            status: SkillStatus::Approved,
            content_hash: "h1".to_owned(),
            approved_hash: Some("h1".to_owned()),
            allowed_servers: None,
            allowed_tools: None,
            allowed_llm_tools: Some(vec!["read_*".to_owned()]),
            decided_by: None,
            decided_at: None,
            note: None,
            created_at: String::new(),
            updated_at: String::new(),
        });
        let resp_write = vec![
            json!({"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "id": "fc_1", "call_id": "fc_1", "name": "write_file", "arguments": ""}}),
            responses_delta(0, "{\"path\":\"/tmp/a\"}"),
            responses_done(0, "{\"path\":\"/tmp/a\"}"),
            json!({"type": "response.output_item.done", "output_index": 0, "item": {"type": "function_call", "id": "fc_1", "call_id": "fc_1", "name": "write_file", "arguments": "{\"path\":\"/tmp/a\"}"}}),
            json!({"type": "response.completed", "response": {"output": []}}),
        ];
        let out = run(StreamWire::Responses, &resp_write, Some(skill)).await;
        assert_eq!(error_events(&out).len(), 1, "responses skill: {out:?}");
    }
}
