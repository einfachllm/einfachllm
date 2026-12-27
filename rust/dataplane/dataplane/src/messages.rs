//! Anthropic-native ingress: `POST /v1/messages`.
//!
//! Claude Code and other Anthropic-protocol agents point `ANTHROPIC_BASE_URL`
//! at the gateway and authenticate with their normal einfachllm key
//! (`x-api-key` or `Authorization: Bearer`). The request runs through the
//! exact same pre-check + candidate walk as `/v1/chat/completions` — model
//! allowlists, team entitlement, sovereignty ceiling, budgets, metering,
//! audit: nothing is bypassed and nothing is duplicated
//! (`proxy::serve_messages`). How the target is reached depends on what it
//! speaks:
//!
//! - An Anthropic or Bedrock (InvokeModel) target gets the client's own
//!   Messages body, the `anthropic-beta` header included, and its answer — the buffered
//!   object or the event stream — is relayed as it is, metered off the wire.
//!   Extended thinking, server tools, and every block type this side has no
//!   name for pass through untouched; nothing of it is stored.
//! - A Bedrock Converse target gets the Messages body re-shaped for Converse
//!   and answers with the Messages object or events re-told from Converse's
//!   ([`crate::converse`]); from there it is relayed like an Anthropic one.
//! - An OpenAI-protocol target is reached through the translation in this
//!   module: the Messages body becomes the internal chat shape, and the
//!   chat completion (buffered, or the chunk stream) is translated back into
//!   Messages events. Thinking has no chat shape and is dropped there.
//!
//! Errors wear the Anthropic envelope. `POST /v1/messages/count_tokens`
//! forwards to an Anthropic-protocol target natively and answers the
//! gateway's own estimate for every other model.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::claude_login::ClaudeLogin;
use crate::{proxy, proxy::AppState};
use einfachllm_core::config::Target;
use einfachllm_core::metering::to_int;

/// HTTP status → Anthropic error type (the envelope's `error.type`).
fn anthropic_error_type(status: u16) -> &'static str {
    match status {
        400 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        529 => "overloaded_error",
        s if s >= 500 => "api_error",
        _ => "invalid_request_error",
    }
}

fn anthropic_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "type": "error",
            "error": {"type": anthropic_error_type(status.as_u16()), "message": message}
        })),
    )
        .into_response()
}

// --------------------------------------------------------------------------- //
// request: Anthropic Messages → internal OpenAI shape
// --------------------------------------------------------------------------- //

/// Flatten a string-or-text-blocks content to plain text.
fn text_of(content: &serde_json::Value) -> String {
    match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| {
                let obj = b.as_object()?;
                (obj.get("type").and_then(|t| t.as_str()) == Some("text"))
                    .then(|| obj.get("text").and_then(|t| t.as_str()).unwrap_or(""))
            })
            .collect(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// An Anthropic image block → an OpenAI `image_url` part (data URL for base64
/// sources), or None when the source shape is unknown.
fn image_part(block: &serde_json::Value) -> Option<serde_json::Value> {
    let source = block.get("source")?.as_object()?;
    match (
        source.get("type").and_then(|t| t.as_str()),
        source.get("data").and_then(|d| d.as_str()),
        source.get("url").and_then(|u| u.as_str()),
    ) {
        (Some("base64"), Some(data), _) => {
            let media = source
                .get("media_type")
                .and_then(|m| m.as_str())
                .unwrap_or("image/png");
            Some(serde_json::json!({
                "type": "image_url",
                "image_url": {"url": format!("data:{media};base64,{data}")}
            }))
        }
        (Some("url"), _, Some(url)) => Some(serde_json::json!({
            "type": "image_url",
            "image_url": {"url": url}
        })),
        _ => None,
    }
}

/// Preserve an Anthropic prompt-caching marker on the internal OpenAI part,
/// so an Anthropic-protocol upstream gets it back (OpenAI-protocol dispatch
/// strips it — see `strip_cache_control`).
fn keep_cache_control(block: &serde_json::Value, part: &mut serde_json::Value) {
    if let Some(marker) = block.get("cache_control").filter(|m| m.is_object()) {
        part["cache_control"] = marker.clone();
    }
}

/// One Anthropic user turn → OpenAI messages (`_user_to_openai`).
///
/// `tool_result` blocks become `role: tool` messages (emitted first — they
/// answer the assistant's preceding `tool_calls`); the remaining text/image
/// blocks form the user message. All-text content collapses to a plain
/// string, the most compatible shape across upstreams.
fn user_to_openai(content: &serde_json::Value) -> Vec<serde_json::Value> {
    if let Some(text) = content.as_str() {
        return vec![serde_json::json!({"role": "user", "content": text})];
    }
    let mut tool_messages = Vec::new();
    let mut parts = Vec::new();
    if let Some(blocks) = content.as_array() {
        for block in blocks {
            let Some(obj) = block.as_object() else {
                continue;
            };
            let mut part = None;
            match obj.get("type").and_then(|t| t.as_str()) {
                Some("tool_result") => tool_messages.push(serde_json::json!({
                    "role": "tool",
                    "tool_call_id": obj.get("tool_use_id").cloned().unwrap_or(serde_json::json!("")),
                    "content": text_of(obj.get("content").unwrap_or(&serde_json::Value::Null)),
                })),
                Some("text") => {
                    part = Some(serde_json::json!({
                        "type": "text",
                        "text": obj.get("text").cloned().unwrap_or(serde_json::json!("")),
                    }));
                }
                Some("image") => part = image_part(block),
                _ => {}
            }
            if let Some(mut part) = part {
                keep_cache_control(block, &mut part);
                parts.push(part);
            }
        }
    }
    let mut out = tool_messages;
    if !parts.is_empty() {
        let all_plain_text = parts.iter().all(|p| {
            p.get("type").and_then(|t| t.as_str()) == Some("text")
                && p.get("cache_control").is_none()
        });
        if all_plain_text {
            let joined: String = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect();
            out.push(serde_json::json!({"role": "user", "content": joined}));
        } else {
            out.push(serde_json::json!({"role": "user", "content": parts}));
        }
    }
    out
}

/// The Anthropic `system` field → an OpenAI system message, or None
/// (`_system_to_openai`). Block-shaped system content carrying a
/// `cache_control` breakpoint keeps the parts shape so the marker survives
/// the round trip; anything else collapses to plain text.
fn system_to_openai(system: &serde_json::Value) -> Option<serde_json::Value> {
    if let Some(blocks) = system.as_array() {
        let has_marker = blocks.iter().any(|b| {
            b.as_object()
                .and_then(|o| o.get("cache_control"))
                .is_some_and(|c| c.is_object())
        });
        if has_marker {
            let parts: Vec<serde_json::Value> = blocks
                .iter()
                .filter_map(|b| {
                    let obj = b.as_object()?;
                    (obj.get("type").and_then(|t| t.as_str()) == Some("text")).then(|| {
                        let mut part = serde_json::json!({
                            "type": "text",
                            "text": obj.get("text").cloned().unwrap_or(serde_json::json!("")),
                        });
                        keep_cache_control(b, &mut part);
                        part
                    })
                })
                .collect();
            if !parts.is_empty() {
                return Some(serde_json::json!({"role": "system", "content": parts}));
            }
        }
    }
    let text = text_of(system);
    (!text.is_empty()).then(|| serde_json::json!({"role": "system", "content": text}))
}

/// One Anthropic assistant turn → an OpenAI assistant message
/// (`_assistant_to_openai`). `tool_use` blocks become `tool_calls`; thinking
/// blocks are dropped (the gateway never relays extended thinking).
fn assistant_to_openai(content: &serde_json::Value) -> serde_json::Value {
    if let Some(text) = content.as_str() {
        return serde_json::json!({"role": "assistant", "content": text});
    }
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    if let Some(blocks) = content.as_array() {
        for block in blocks {
            let Some(obj) = block.as_object() else {
                continue;
            };
            match obj.get("type").and_then(|t| t.as_str()) {
                Some("text") => text_parts.push(obj.get("text").and_then(|t| t.as_str()).unwrap_or("")),
                Some("tool_use") => tool_calls.push(serde_json::json!({
                    "id": obj.get("id").cloned().unwrap_or(serde_json::json!("")),
                    "type": "function",
                    "function": {
                        "name": obj.get("name").cloned().unwrap_or(serde_json::json!("")),
                        "arguments": serde_json::to_string(
                            obj.get("input").filter(|i| !i.is_null()).unwrap_or(&serde_json::json!({})),
                        ).unwrap_or_else(|_| "{}".to_owned()),
                    },
                })),
                _ => {}
            }
        }
    }
    let mut message = serde_json::json!({
        "role": "assistant",
        "content": if text_parts.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(text_parts.concat())
        },
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = serde_json::Value::Array(tool_calls);
    }
    message
}

/// Anthropic `tools` → OpenAI function tools (`_tools_to_openai`). Server
/// tools (computer use, …) have no OpenAI equivalent and are skipped.
fn tools_to_openai(tools: Option<&serde_json::Value>) -> Vec<serde_json::Value> {
    let Some(tools) = tools.and_then(|t| t.as_array()) else {
        return Vec::new();
    };
    tools
        .iter()
        .filter_map(|tool| {
            let obj = tool.as_object()?;
            let name = obj
                .get("name")
                .and_then(|n| n.as_str())
                .filter(|n| !n.is_empty())?;
            match obj.get("type").and_then(|t| t.as_str()) {
                None | Some("custom") => {}
                _ => return None,
            }
            let mut entry = serde_json::json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": obj.get("description").cloned().unwrap_or(serde_json::json!("")),
                    "parameters": obj
                        .get("input_schema")
                        .cloned()
                        .unwrap_or(serde_json::json!({"type": "object", "properties": {}})),
                },
            });
            keep_cache_control(tool, &mut entry);
            Some(entry)
        })
        .collect()
}

/// The declared tools [`tools_to_openai`] leaves out, by type.
pub(crate) fn dropped_tools(body: &serde_json::Value) -> Vec<String> {
    let mut dropped: Vec<String> = Vec::new();
    for kind in body
        .get("tools")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
        .filter_map(|tool| tool.get("type")?.as_str())
        .filter(|kind| *kind != "custom")
    {
        if !dropped.iter().any(|d| d == kind) {
            dropped.push(kind.to_owned());
        }
    }
    dropped
}

/// Anthropic `tool_choice` → OpenAI `tool_choice` (`_tool_choice_to_openai`).
fn tool_choice_to_openai(choice: Option<&serde_json::Value>) -> Option<serde_json::Value> {
    let obj = choice?.as_object()?;
    match obj.get("type").and_then(|t| t.as_str())? {
        "auto" => Some(serde_json::json!("auto")),
        "any" => Some(serde_json::json!("required")),
        "none" => Some(serde_json::json!("none")),
        "tool" => {
            let name = obj.get("name").and_then(|n| n.as_str())?;
            (!name.is_empty())
                .then(|| serde_json::json!({"type": "function", "function": {"name": name}}))
        }
        _ => None,
    }
}

/// The first message whose `role` is not in `known`, as the client's 400.
pub(crate) fn unknown_role(
    body: &serde_json::Value,
    known: &[&str],
    target: &str,
) -> Option<String> {
    let messages = body.get("messages")?.as_array()?;
    messages.iter().enumerate().find_map(|(index, message)| {
        let role = message.as_object()?.get("role").and_then(|r| r.as_str());
        match role {
            Some(role) if known.contains(&role) => None,
            Some(role) => Some(format!(
                "messages[{index}]: role {} cannot be translated for {target}",
                einfachllm_core::textfmt::quote(role)
            )),
            None => Some(format!("messages[{index}]: 'role' is required")),
        }
    })
}

/// The refusal for a Messages turn with no chat form (see
/// `anthropic::untranslatable_role` for the other direction).
pub fn untranslatable_role(body: &serde_json::Value) -> Option<String> {
    unknown_role(
        body,
        &["system", "user", "assistant"],
        "this model's provider",
    )
}

/// Convert an Anthropic Messages request to the internal OpenAI chat shape
/// (`messages_body_to_openai`). The public model name passes through
/// untouched — allowlists, entitlement and routing all key on it downstream.
pub fn messages_body_to_openai(body: &serde_json::Value) -> serde_json::Value {
    let mut messages = Vec::new();
    if let Some(system) = system_to_openai(body.get("system").unwrap_or(&serde_json::Value::Null)) {
        messages.push(system);
    }
    for msg in body
        .get("messages")
        .and_then(|m| m.as_array())
        .into_iter()
        .flatten()
    {
        let Some(obj) = msg.as_object() else {
            continue;
        };
        match obj.get("role").and_then(|r| r.as_str()) {
            Some("user") => messages.extend(user_to_openai(
                obj.get("content").unwrap_or(&serde_json::Value::Null),
            )),
            Some("assistant") => messages.push(assistant_to_openai(
                obj.get("content").unwrap_or(&serde_json::Value::Null),
            )),
            // A mid-conversation instruction keeps its place in the history.
            Some("system") => messages.extend(system_to_openai(
                obj.get("content").unwrap_or(&serde_json::Value::Null),
            )),
            // Refused before dispatch (`untranslatable_role`).
            _ => {}
        }
    }

    let mut out = serde_json::json!({ "messages": messages });
    if let Some(model) = body.get("model") {
        out["model"] = model.clone();
    }
    for field in ["max_tokens", "temperature", "top_p", "stream"] {
        if let Some(value) = body.get(field) {
            out[field] = value.clone();
        }
    }
    if let Some(stop) = body.get("stop_sequences") {
        out["stop"] = stop.clone();
    }
    let tools = tools_to_openai(body.get("tools"));
    if !tools.is_empty() {
        out["tools"] = serde_json::Value::Array(tools);
        if let Some(choice) = tool_choice_to_openai(body.get("tool_choice")) {
            out["tool_choice"] = choice;
        }
    }
    if let Some(user) = body
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .filter(|u| u.is_string())
    {
        out["user"] = user.clone();
    }
    if out.get("stream").and_then(|s| s.as_bool()) == Some(true) {
        // Ask OpenAI-compatible upstreams for the final usage chunk, so the
        // translated message_delta can report real output_tokens (the
        // Anthropic-upstream adapter drops unknown fields, so this is inert
        // there — its stream carries usage natively).
        out["stream_options"] = serde_json::json!({"include_usage": true});
    }
    out
}

// --------------------------------------------------------------------------- //
// response: internal OpenAI shape → Anthropic Messages
// --------------------------------------------------------------------------- //

fn stop_reason(finish_reason: Option<&str>) -> &'static str {
    match finish_reason {
        Some("tool_calls") => "tool_use",
        Some("length") => "max_tokens",
        _ => "end_turn",
    }
}

/// OpenAI `usage` → Anthropic shape (`_usage_to_anthropic`). OpenAI's
/// `prompt_tokens` includes cache reads with `cached_tokens` a subset;
/// Anthropic's `input_tokens` excludes them.
fn usage_to_anthropic(usage: &serde_json::Value) -> serde_json::Value {
    let cached = to_int(
        usage
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens")),
    )
    .max(0);
    let prompt = to_int(usage.get("prompt_tokens")).max(0);
    let mut out = serde_json::json!({
        "input_tokens": prompt.saturating_sub(cached),
        "output_tokens": to_int(usage.get("completion_tokens")).max(0),
    });
    if cached > 0 {
        out["cache_read_input_tokens"] = serde_json::json!(cached);
    }
    out
}

fn message_id() -> String {
    let id = uuid::Uuid::new_v4();
    let hex = id.simple().to_string();
    format!("msg_{}", &hex[..24.min(hex.len())])
}

/// Convert a non-streaming OpenAI chat completion to an Anthropic message
/// (`openai_response_to_messages`).
pub fn openai_response_to_messages(
    payload: &serde_json::Value,
    requested_model: &str,
) -> serde_json::Value {
    let choice = payload
        .get("choices")
        .and_then(|c| c.get(0))
        .cloned()
        .unwrap_or(serde_json::Value::Object(Default::default()));
    let message = choice.get("message").cloned().unwrap_or_default();
    let mut blocks = Vec::new();
    if let Some(content) = message.get("content").and_then(|c| c.as_str()) {
        if !content.is_empty() {
            blocks.push(serde_json::json!({"type": "text", "text": content}));
        }
    }
    for tc in message
        .get("tool_calls")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
    {
        let Some(obj) = tc.as_object() else {
            continue;
        };
        let function = obj.get("function").cloned().unwrap_or_default();
        let raw_args = function.get("arguments").and_then(|a| a.as_str());
        let args: serde_json::Value = raw_args
            .filter(|a| !a.is_empty())
            .and_then(|a| serde_json::from_str(a).ok())
            .unwrap_or(serde_json::json!({}));
        blocks.push(serde_json::json!({
            "type": "tool_use",
            "id": obj
                .get("id")
                .and_then(|i| i.as_str())
                .filter(|i| !i.is_empty())
                .map(|i| serde_json::json!(i))
                .unwrap_or_else(|| serde_json::json!(message_id())),
            "name": function.get("name").cloned().unwrap_or(serde_json::json!("")),
            "input": if args.is_object() { args } else { serde_json::json!({}) },
        }));
    }
    serde_json::json!({
        "id": message_id(),
        "type": "message",
        "role": "assistant",
        "model": if requested_model.is_empty() {
            payload.get("model").cloned().unwrap_or(serde_json::json!(""))
        } else {
            serde_json::json!(requested_model)
        },
        "content": blocks,
        "stop_reason": stop_reason(choice.get("finish_reason").and_then(|f| f.as_str())),
        "stop_sequence": serde_json::Value::Null,
        "usage": usage_to_anthropic(payload.get("usage").unwrap_or(&serde_json::json!({}))),
    })
}

// --------------------------------------------------------------------------- //
// streaming translation
// --------------------------------------------------------------------------- //

fn event(event_type: &str, data: &serde_json::Value) -> Vec<u8> {
    format!("event: {event_type}\ndata: {}\n\n", data).into_bytes()
}

/// Incrementally translate an OpenAI SSE chunk stream into Anthropic Messages
/// events (`MessagesStreamTranslator`): `message_start` … `message_stop`.
/// A text block closes when a tool call starts; parallel tool calls keep their
/// own content blocks open until the stream ends, so interleaved OpenAI
/// argument fragments still reach their block's `input_json_delta`.
pub struct MessagesStreamTranslator {
    model: String,
    id: String,
    buf: Vec<u8>,
    started: bool,
    done: bool,
    /// Set only on a failure/cap-exceeded abort (not on a normal `[DONE]`):
    /// `StreamRewriter::finished()` returns this so `translate_stream` drains
    /// the inner relay to EOF and settles `successful_rpm` and half-open
    /// health trials as complete.
    aborted: bool,
    /// Anthropic indices of blocks started and not yet stopped, in start order.
    open_blocks: Vec<usize>,
    /// The open text block, if the stream is currently receiving text.
    text_block: Option<usize>,
    next_index: usize,
    /// OpenAI tool index → block index.
    tool_index: std::collections::HashMap<i64, usize>,
    finish: Option<String>,
    usage: Option<serde_json::Value>,
}

impl crate::sse::StreamRewriter for MessagesStreamTranslator {
    fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        MessagesStreamTranslator::feed(self, raw)
    }

    fn finalize(&mut self) -> Vec<u8> {
        MessagesStreamTranslator::finalize(self)
    }

    fn finished(&self) -> bool {
        self.aborted
    }

    fn abort(&mut self, message: &str) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        self.fail("api_error", message)
    }
}

impl MessagesStreamTranslator {
    pub fn new(model: &str) -> Self {
        Self {
            model: model.to_owned(),
            id: message_id(),
            buf: Vec::new(),
            started: false,
            done: false,
            aborted: false,
            open_blocks: Vec::new(),
            text_block: None,
            next_index: 0,
            tool_index: std::collections::HashMap::new(),
            finish: None,
            usage: None,
        }
    }

    fn start(&mut self) -> Vec<u8> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        event(
            "message_start",
            &serde_json::json!({
                "type": "message_start",
                "message": {
                    "id": self.id,
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": serde_json::Value::Null,
                    "stop_sequence": serde_json::Value::Null,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                },
            }),
        )
    }

    fn close_text(&mut self) -> Vec<u8> {
        match self.text_block.take() {
            None => Vec::new(),
            Some(index) => {
                self.open_blocks.retain(|&i| i != index);
                event(
                    "content_block_stop",
                    &serde_json::json!({"type": "content_block_stop", "index": index}),
                )
            }
        }
    }

    fn close_all_blocks(&mut self) -> Vec<u8> {
        self.text_block = None;
        let mut out = Vec::new();
        for index in self.open_blocks.drain(..) {
            out.extend(event(
                "content_block_stop",
                &serde_json::json!({"type": "content_block_stop", "index": index}),
            ));
        }
        out
    }

    fn text_delta(&mut self, text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        if self.text_block.is_none() {
            let index = self.next_index;
            self.next_index += 1;
            self.text_block = Some(index);
            self.open_blocks.push(index);
            out.extend(event(
                "content_block_start",
                &serde_json::json!({
                    "type": "content_block_start",
                    "index": index,
                    "content_block": {"type": "text", "text": ""},
                }),
            ));
        }
        out.extend(event(
            "content_block_delta",
            &serde_json::json!({
                "type": "content_block_delta",
                "index": self.text_block.expect("set above"),
                "delta": {"type": "text_delta", "text": text},
            }),
        ));
        out
    }

    fn tool_delta(&mut self, tc: &serde_json::Value) -> Vec<u8> {
        let mut out = Vec::new();
        let openai_index = tc.get("index").and_then(|i| i.as_i64()).unwrap_or(0);
        let function = tc.get("function").cloned().unwrap_or_default();
        if !self.tool_index.contains_key(&openai_index) {
            out.extend(self.close_text());
            let block_index = self.next_index;
            self.next_index += 1;
            self.tool_index.insert(openai_index, block_index);
            self.open_blocks.push(block_index);
            out.extend(event(
                "content_block_start",
                &serde_json::json!({
                    "type": "content_block_start",
                    "index": block_index,
                    "content_block": {
                        "type": "tool_use",
                        "id": tc.get("id").cloned().filter(|i| !i.is_null()).unwrap_or(serde_json::json!(message_id())),
                        "name": function.get("name").cloned().unwrap_or(serde_json::json!("")),
                        "input": {},
                    },
                }),
            ));
        }
        if let Some(arguments) = function.get("arguments").and_then(|a| a.as_str()) {
            let block_index = self.tool_index[&openai_index];
            if !arguments.is_empty() {
                out.extend(event(
                    "content_block_delta",
                    &serde_json::json!({
                        "type": "content_block_delta",
                        "index": block_index,
                        "delta": {"type": "input_json_delta", "partial_json": arguments},
                    }),
                ));
            }
        }
        out
    }

    /// The stream has failed: the open block closes, the Anthropic `error`
    /// event carries the upstream's own classification and message (the
    /// client's answer, as the chat relay forwards it; never logged), and
    /// nothing follows — no `message_delta`, no `message_stop`.
    fn fail(&mut self, error_type: &str, message: &str) -> Vec<u8> {
        self.done = true;
        self.aborted = true;
        let mut out = self.close_all_blocks();
        out.extend(event(
            "error",
            &serde_json::json!({
                "type": "error",
                "error": {"type": error_type, "message": message},
            }),
        ));
        out
    }

    fn handle(&mut self, data: &str) -> Vec<u8> {
        if data.trim() == "[DONE]" {
            return self.finalize();
        }
        let Ok(chunk) = serde_json::from_str::<serde_json::Value>(data) else {
            return Vec::new();
        };
        if !chunk.is_object() {
            return Vec::new();
        }
        // A chat-compatible upstream's in-band error object, on a stream
        // that answered 200: the failure, not a chunk to skip on the way
        // to a fabricated `message_stop`.
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            let (error_type, message) = crate::responses_translate::error_parts(error);
            let error_type = match error_type.as_str() {
                "rate_limit" | "rate_limit_error" => "rate_limit_error",
                "overloaded_error" => "overloaded_error",
                _ => "api_error",
            };
            return self.fail(error_type, &message);
        }
        let mut out = self.start();
        if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(usage.clone());
        }
        let choice = chunk
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let delta = choice.get("delta").cloned().unwrap_or_default();
        if let Some(content) = delta.get("content").and_then(|c| c.as_str()) {
            if !content.is_empty() {
                out.extend(self.text_delta(content));
            }
        }
        for tc in delta
            .get("tool_calls")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
        {
            if tc.is_object() {
                out.extend(self.tool_delta(tc));
            }
        }
        if let Some(finish) = choice.get("finish_reason").and_then(|f| f.as_str()) {
            self.finish = Some(stop_reason(Some(finish)).to_owned());
        }
        out
    }

    /// The closing events for a stream that ended (`_finalize`).
    pub fn finalize(&mut self) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        let mut out = Vec::new();
        // A final event the upstream closed on without its blank-line
        // delimiter is still in the buffer: read now, or its last fragment,
        // finish reason or usage would be lost. A trailing `[DONE]`
        // finalizes from inside `handle`, so the sentinel is not closed
        // twice.
        let tail = std::mem::take(&mut self.buf);
        if !tail.iter().all(u8::is_ascii_whitespace) {
            out.extend(self.handle_block(&tail));
            if self.done {
                return out;
            }
        }
        self.done = true;
        out.extend(self.start());
        out.extend(self.close_all_blocks());
        // The full usage from the relay's final usage chunk. input_tokens
        // rides the closing message_delta (an optional field there) because a
        // translated stream only knows the prompt size at the end —
        // message_start already went out with zeros.
        let usage = match &self.usage {
            Some(usage) => usage_to_anthropic(usage),
            None => serde_json::json!({"output_tokens": 0}),
        };
        out.extend(event(
            "message_delta",
            &serde_json::json!({
                "type": "message_delta",
                "delta": {
                    "stop_reason": self.finish.clone().unwrap_or_else(|| "end_turn".to_owned()),
                    "stop_sequence": serde_json::Value::Null,
                },
                "usage": usage,
            }),
        ));
        out.extend(event(
            "message_stop",
            &serde_json::json!({"type": "message_stop"}),
        ));
        out
    }

    /// Feed raw relayed bytes as they arrive; returns the events that became
    /// complete (`feed`).
    pub fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        if self.done {
            // Nothing after the end is translated, and nothing is kept.
            return Vec::new();
        }
        let mut out = Vec::new();
        self.buf.extend_from_slice(raw);
        // CRLF-normalized: the inner
        // relay forwards upstream framing verbatim, so a CRLF upstream would
        // otherwise never hit the delimiter and the client would get an
        // empty answer.
        crate::anthropic::normalize_crlf(&mut self.buf);
        while let Some(pos) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.buf.drain(..pos + 2).collect();
            out.extend(self.handle_block(&block[..block.len() - 2]));
            if self.done {
                self.buf.clear();
                return out;
            }
        }
        // An event past the relay cap with no delimiter in sight: the tee
        // degrades to raw pass-through there, but there is no raw shape for
        // this client, so the stream fails rather than buffering on.
        if self.buf.len() > crate::sse::MAX_EVENT_BYTES {
            self.buf = Vec::new();
            out.extend(self.fail(
                "api_error",
                &format!(
                    "upstream event exceeded the relay cap of {} bytes",
                    crate::sse::MAX_EVENT_BYTES
                ),
            ));
        }
        out
    }

    /// One SSE block (its lines, without the delimiter): the `data:` lines
    /// joined make the event.
    fn handle_block(&mut self, block: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(block);
        let data_lines: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .collect();
        if data_lines.is_empty() {
            return Vec::new();
        }
        self.handle(&data_lines.join("\n"))
    }
}

// --------------------------------------------------------------------------- //
// endpoint
// --------------------------------------------------------------------------- //

/// The error message inside a drained pipeline error body (`_error_message`).
pub(crate) fn error_message(body: &[u8], status: u16) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|parsed| {
            parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("upstream request failed with status {status}"))
}

/// The pipeline's OpenAI-style error, re-wrapped in the Anthropic envelope
/// with its `Retry-After` and request id kept: Anthropic SDKs read the
/// former on 429/529, and the latter is how a client report is joined to
/// the logs. A 401 is the auth dependency's own answer and keeps the
/// OpenAI-style envelope, as it always has on this surface. An answer
/// relayed to a Claude login's owner is already Anthropic's own.
async fn anthropic_envelope(state: &AppState, inner: Response) -> Response {
    let status = inner.status();
    if status == StatusCode::UNAUTHORIZED
        || inner
            .extensions()
            .get::<crate::claude_login::Relayed>()
            .is_some()
    {
        return inner;
    }
    let retry_after = inner.headers().get(header::RETRY_AFTER).cloned();
    let inner_request_id = inner.headers().get("x-request-id").cloned();
    let body = axum::body::to_bytes(inner.into_body(), state.max_response_bytes)
        .await
        .unwrap_or_default();
    let mut error = anthropic_error(status, &error_message(&body, status.as_u16()));
    if let Some(value) = retry_after {
        error.headers_mut().insert(header::RETRY_AFTER, value);
    }
    if let Some(value) = inner_request_id {
        error.headers_mut().insert("x-request-id", value);
    }
    error
}

/// The request headers with Anthropic's `x-api-key` folded into the bearer
/// the pipeline authenticates — what every Anthropic SDK (and Claude Code)
/// actually sends. The synthesised bearer is also what an auth failure is
/// audited under, so a bad `x-api-key` lands under the key's fingerprint
/// rather than as "unknown".
///
/// A key in its own header (`claude_login::GATEWAY_KEY_HEADER`) is the only
/// gateway credential of the request: `Authorization` then belongs to the
/// client's upstream login and is replaced here, so nothing past this point
/// authenticates, audits or fingerprints it.
fn with_bearer(headers: &HeaderMap) -> HeaderMap {
    let mut auth_headers = headers.clone();
    if let Some(key) = headers.get(crate::claude_login::GATEWAY_KEY_HEADER) {
        auth_headers.remove(header::AUTHORIZATION);
        if let Some(value) = key
            .to_str()
            .ok()
            .and_then(|key| HeaderValue::from_str(&format!("Bearer {key}")).ok())
        {
            auth_headers.insert(header::AUTHORIZATION, value);
        }
        return auth_headers;
    }
    if auth_headers.get(header::AUTHORIZATION).is_none() {
        if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
            if let Ok(value) = header::HeaderValue::from_str(&format!("Bearer {key}")) {
                auth_headers.insert(header::AUTHORIZATION, value);
            }
        }
    }
    auth_headers
}

/// The pipeline's own authentication and source-IP check, run by this
/// surface before the body is read. The audit row names the surface's path.
pub(crate) async fn authenticate_surface(
    state: &AppState,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    path: &str,
) -> Result<Arc<einfachllm_core::auth::Principal>, Response> {
    let request_id = proxy::request_id(headers);
    let principal = match state
        .authenticate(headers, einfachllm_core::oauth::Surface::Llm)
        .await
    {
        Ok(principal) => principal,
        Err(err) => {
            proxy::audit_auth_failure(state, headers, &err, path, &request_id);
            return Err(proxy::auth_error_response(err, &request_id));
        }
    };
    if let Some(denied) = proxy::ip_denied(
        state,
        &principal,
        headers,
        &proxy::client_host(state, peer, headers),
        path,
        &request_id,
    ) {
        return Err(denied);
    }
    Ok(principal)
}

/// Anthropic Messages (`messages_endpoint`): the shared pipeline on the
/// Messages endpoint (`proxy::serve_messages`). An Anthropic or Bedrock
/// target gets the client's own body and answers in its own events — the
/// native relay, thinking included; a Bedrock Converse target gets it
/// re-shaped and answers in Messages events re-told from Converse's; an
/// OpenAI-protocol target is reached
/// through the chat translation and its answer translated back. Errors
/// wear the Anthropic envelope.
pub async fn messages(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // The request's clock: auth below is part of its gateway overhead.
    let arrived = std::time::Instant::now();
    let auth_headers = with_bearer(&headers);
    // Auth runs before the body is read, so an oversized body with a bad key
    // answers 401, not 413.
    let principal = match authenticate_surface(&state, peer, &auth_headers, "/v1/messages").await {
        Ok(principal) => principal,
        Err(response) => return anthropic_envelope(&state, response).await,
    };
    let authenticated = proxy::Authenticated {
        principal,
        arrived,
        claude_login: ClaudeLogin::from_headers(&headers),
    };
    match proxy::serve_messages(state.clone(), peer, &auth_headers, body, authenticated).await {
        Ok(response) => response,
        Err(inner) => {
            // The over-limit body is answered in the Anthropic envelope
            // (`request_too_large` is its 413 type here) like every other
            // pipeline refusal; the message is the pipeline's own.
            anthropic_envelope(&state, inner).await
        }
    }
}

/// `POST /v1/messages/count_tokens`: the same admission as a Messages
/// request (auth, allowlists, entitlement, the sovereignty ceiling) and then
/// no dispatch to bill. The first Anthropic-protocol target in the model's
/// routable order (after `local_first` / `fallback: false` narrowing)
/// answers natively — Anthropic's own count, with the
/// client's `anthropic-beta` forwarded — and the upstream's status and body
/// are relayed as they are. A model with no such target gets the gateway's
/// own prompt estimate, the figure its limits and budgets are sized from,
/// so a client counting for context management gets an answer on every
/// model rather than a 404 on most of them.
pub async fn count_tokens(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    const PATH: &str = "/v1/messages/count_tokens";
    let config = state.current_config();
    let request_id = proxy::request_id(&headers);
    let auth_headers = with_bearer(&headers);
    // Auth and the IP allowlist before the body is read, like the Messages
    // surface whose admission this shares.
    let principal = match authenticate_surface(&state, peer, &auth_headers, PATH).await {
        Ok(principal) => principal,
        Err(response) => return anthropic_envelope(&state, response).await,
    };
    let body =
        match proxy::read_request_body(body, config.max_request_body_bytes, &request_id).await {
            Ok(body) => body,
            Err(response) => return anthropic_envelope(&state, response).await,
        };
    let with_request_id = |mut resp: Response| {
        if let Ok(value) = HeaderValue::from_str(&request_id) {
            resp.headers_mut().insert("x-request-id", value);
        }
        resp
    };
    let parsed = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return with_request_id(anthropic_error(
                StatusCode::BAD_REQUEST,
                "invalid JSON request body",
            ))
        }
    };
    // The same body rule as a Messages request, whichever path answers:
    // an Anthropic target would refuse it upstream, the estimate would
    // count nothing, and the answer must not depend on which one a model
    // happens to have.
    match parsed.get("messages") {
        Some(serde_json::Value::Array(messages)) if !messages.is_empty() => {}
        _ => {
            return with_request_id(anthropic_error(
                StatusCode::BAD_REQUEST,
                "missing 'messages' in request body",
            ))
        }
    }
    let login = ClaudeLogin::from_headers(&headers);
    let targets = match proxy::resolve_model(
        &state,
        &config,
        &principal,
        &parsed,
        login.is_some(),
        &request_id,
    ) {
        Ok(targets) => targets,
        Err(response) => return anthropic_envelope(&state, response).await,
    };
    let model = parsed
        .get("model")
        .and_then(serde_json::Value::as_str)
        .map(|requested| config.entry_name(requested))
        .unwrap_or("")
        .to_owned();
    // Enforce RPM ceilings before running guardrails or calling upstream so
    // count_tokens cannot bypass rate limits or flood external guardrails.
    if let Err(response) =
        proxy::check_count_tokens_limits(&state, &principal, &model, &request_id).await
    {
        return anthropic_envelope(&state, response).await;
    }
    // The key's guardrails, as on a Messages request: a blocked prompt is
    // not sent upstream to be counted, and a redacted one is counted as
    // redacted — the prompt the Messages request after this will dispatch.
    let parsed =
        match proxy::apply_guardrails(&state, &config, &principal, parsed, &model, &request_id)
            .await
        {
            Ok(parsed) => parsed,
            Err(response) => return anthropic_envelope(&state, response).await,
        };
    let Some(target) = targets
        .iter()
        .find(|t| t.protocol == einfachllm_core::config::Protocol::Anthropic)
    else {
        // The gateway's own estimate, of the prompt the leading target
        // would be given.
        let shaped = targets
            .first()
            .map_or_else(|| parsed.clone(), |t| counted_body(&parsed, t));
        let estimate = crate::routing::estimate_messages_tokens(&shaped);
        return with_request_id(
            axum::Json(serde_json::json!({"input_tokens": estimate})).into_response(),
        );
    };
    let mut upstream = counted_body(&parsed, target);
    upstream["model"] = serde_json::Value::String(target.upstream_model.clone());
    // The target's own client, so a provider's `read_timeout_seconds`
    // bounds a stalled count like it bounds a stalled completion; the
    // provider RPM limit and concurrency slot are enforced without letting
    // count_tokens failures park the shared provider for inference.
    match proxy::native_token_count(
        &state,
        &config,
        &principal,
        target,
        &upstream,
        headers.get("anthropic-beta"),
        login.as_ref(),
        &request_id,
    )
    .await
    {
        // A success is relayed as answered (a count carries no content and no
        // secret, and the client asked Anthropic's question). A non-2xx is
        // not: the upstream's body is arbitrary bytes it chose, so it is
        // collapsed to the gateway's own detail — the same rewrapping every
        // other upstream failure gets (`proxy::upstream_error_detail`, capped
        // and never a verbatim body) — while the status and its error type
        // are kept. A login's owner gets Anthropic's own words.
        Ok((status, bytes)) if target.claude_login_passthrough && !status.is_success() => {
            crate::claude_login::relay(status, None, &request_id, bytes)
        }
        Ok((status, bytes)) if status.is_success() => with_request_id(
            (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        ),
        Ok((status, bytes)) => with_request_id(anthropic_error(
            status,
            &proxy::upstream_error_detail(&target.provider_id, &bytes),
        )),
        Err(inner) => anthropic_envelope(&state, inner).await,
    }
}

/// The fields Anthropic's count endpoint reads besides `messages` and
/// `model`: the ones a target's `parameter_override` may reshape the prompt
/// through. A ceiling or sampling override is not a count field (the
/// endpoint refuses it as an extra input) and does not change the prompt.
const COUNTED_KEYS: &[&str] = &["system", "tools", "tool_choice", "thinking"];

/// The count body for `target`: the client's, with the target's route params
/// applied the way a Messages dispatch applies them — every `parameter_drop`
/// key removed, the prompt-bearing overrides (`COUNTED_KEYS`) forced — so
/// the count describes the prompt the target is actually given. A count of
/// the unshaped body would let a client trim its context too early against
/// a target that drops its `tools`, or overflow one that forces a `system`
/// prompt.
fn counted_body(parsed: &serde_json::Value, target: &Target) -> serde_json::Value {
    let mut body = parsed.clone();
    if let Some(obj) = body.as_object_mut() {
        for key in &target.parameter_drop {
            obj.remove(key);
        }
        for (key, value) in &target.parameter_override {
            if COUNTED_KEYS.contains(&key.as_str()) {
                obj.insert(key.clone(), value.clone());
            }
        }
    }
    body
}

/// The streaming translation: the inner chat relay's SSE chunks feed the
/// translator, whose events become the response body. The inner response's
/// own headers travel with the translation — its request id (the one the
/// usage row carries), the routed-target headers naming the target that
/// served, and the opt-in `Server-Timing` — so a stream is correlated with
/// the logs like a buffered answer.
pub(crate) fn translate_stream<T: crate::sse::StreamRewriter>(
    upstream: Response,
    mut translator: T,
) -> Response {
    use futures_util::StreamExt;
    let carried: Vec<(header::HeaderName, HeaderValue)> = [
        "x-request-id",
        "x-einfachllm-routed-provider",
        "x-einfachllm-routed-model",
        "server-timing",
    ]
    .into_iter()
    .filter_map(|name| {
        upstream
            .headers()
            .get(name)
            .map(|value| (header::HeaderName::from_static(name), value.clone()))
    })
    .collect();
    let body = upstream.into_body();
    let mut stream = body.into_data_stream();
    let mut done = false;
    let byte_stream = futures_util::stream::poll_fn(move |cx| {
        loop {
            if done {
                return std::task::Poll::Ready(None);
            }
            match stream.poll_next_unpin(cx) {
                std::task::Poll::Ready(Some(Ok(chunk))) => {
                    let events = translator.feed(&chunk);
                    // A translation that ended on its own (the sentinel, an
                    // in-band error, an event over the cap) has nothing
                    // more for this client: the inner relay is dropped,
                    // which cancels the upstream read and settles the row.
                    done = translator.finished();
                    if !events.is_empty() {
                        return std::task::Poll::Ready(Some(Ok(Bytes::from(events))));
                    }
                    // No complete event yet: keep reading.
                }
                std::task::Poll::Ready(Some(Err(err))) => {
                    // The inner relay failed: give the translator its say
                    // first, so a client that dispatches on a terminal event
                    // gets one (the Responses `response.failed`, the
                    // Anthropic `error`) instead of a truncated stream.
                    done = true;
                    let events = translator.abort(&err.to_string());
                    if !events.is_empty() {
                        return std::task::Poll::Ready(Some(Ok(Bytes::from(events))));
                    }
                    return std::task::Poll::Ready(Some(Err(std::io::Error::other(err))));
                }
                std::task::Poll::Ready(None) => {
                    done = true;
                    let events = translator.finalize();
                    if !events.is_empty() {
                        return std::task::Poll::Ready(Some(Ok(Bytes::from(events))));
                    }
                    return std::task::Poll::Ready(None);
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    });
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream");
    for (name, value) in carried {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from_stream(crate::proxy::flushed_before_failing(
            byte_stream,
        )))
        .expect("static response parts are valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::StreamRewriter;
    use serde_json::json;

    // Reference vector: the expected translation of this fixture
    // (system markers keep the parts shape; tool_result becomes a tool
    // message first; tools/tool_choice/metadata map through).
    #[test]
    fn body_translation_matches_the_reference() {
        let body = json!({
            "model": "bench-model",
            "max_tokens": 512,
            "system": [
                {"type": "text", "text": "be brief"},
                {"type": "text", "text": "thanks", "cache_control": {"type": "ephemeral"}},
            ],
            "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "let me check"},
                    {"type": "tool_use", "id": "tu_1", "name": "lookup", "input": {"q": "x"}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "tu_1", "content": "result text"},
                    {"type": "text", "text": "and also"},
                ]},
            ],
            "tools": [{"name": "lookup", "description": "d",
                       "input_schema": {"type": "object", "properties": {}}}],
            "tool_choice": {"type": "auto"},
            "metadata": {"user_id": "u-9"},
        });
        let out = messages_body_to_openai(&body);
        assert_eq!(
            out,
            json!({
                "max_tokens": 512,
                "messages": [
                    {"role": "system", "content": [
                        {"type": "text", "text": "be brief"},
                        {"type": "text", "text": "thanks", "cache_control": {"type": "ephemeral"}},
                    ]},
                    {"role": "user", "content": "hi"},
                    {"role": "assistant", "content": "let me check", "tool_calls": [
                        {"id": "tu_1", "type": "function",
                         "function": {"name": "lookup", "arguments": "{\"q\":\"x\"}"}},
                    ]},
                    {"role": "tool", "tool_call_id": "tu_1", "content": "result text"},
                    {"role": "user", "content": "and also"},
                ],
                "model": "bench-model",
                "tool_choice": "auto",
                "tools": [{"type": "function", "function": {
                    "name": "lookup", "description": "d",
                    "parameters": {"type": "object", "properties": {}}}}],
                "user": "u-9",
            })
        );
        // Arguments are the JSON re-serialization of the input object — key
        // order differs between implementations, so compare parsed.
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                out["messages"][2]["tool_calls"][0]["function"]["arguments"]
                    .as_str()
                    .unwrap()
            )
            .unwrap(),
            json!({"q": "x"})
        );
    }

    // Reference vector: the expected translation of this completion (cached
    // tokens subtracted from input_tokens).
    #[test]
    fn response_translation_matches_the_reference() {
        let completion = json!({
            "model": "up",
            "choices": [{"message": {"content": "answer", "tool_calls": [
                {"id": "tc_1", "function": {"name": "lookup", "arguments": "{\"q\": \"x\"}"}}]},
                "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 8,
                      "prompt_tokens_details": {"cached_tokens": 5}},
        });
        let out = openai_response_to_messages(&completion, "bench-model");
        assert_eq!(out["type"], "message");
        assert_eq!(out["role"], "assistant");
        assert_eq!(out["model"], "bench-model");
        assert_eq!(out["stop_reason"], "tool_use");
        assert_eq!(out["stop_sequence"], serde_json::Value::Null);
        assert_eq!(
            out["content"],
            json!([
                {"type": "text", "text": "answer"},
                {"type": "tool_use", "id": "tc_1", "name": "lookup", "input": {"q": "x"}},
            ])
        );
        assert_eq!(
            out["usage"],
            json!({"input_tokens": 15, "output_tokens": 8, "cache_read_input_tokens": 5})
        );
    }

    fn data_event(data: &str) -> Vec<u8> {
        format!("data: {data}\n\n").into_bytes()
    }

    /// A stream is joined to the logs by the same id as a buffered answer:
    /// the inner chat response's, generated there when the caller sent none
    /// — and it names the target that served, like every success.
    #[test]
    fn a_translated_stream_carries_the_inner_request_id_and_routing() {
        let inner = Response::builder()
            .status(StatusCode::OK)
            .header("x-request-id", "req-9")
            .header("x-einfachllm-routed-provider", "fake")
            .header("x-einfachllm-routed-model", "up-m")
            .body(Body::from("data: [DONE]\n\n"))
            .unwrap();
        let out = translate_stream(inner, MessagesStreamTranslator::new("bench-model"));
        assert_eq!(out.headers()["x-request-id"], "req-9");
        assert_eq!(out.headers()["x-einfachllm-routed-provider"], "fake");
        assert_eq!(out.headers()["x-einfachllm-routed-model"], "up-m");
        assert_eq!(out.headers()[header::CONTENT_TYPE], "text/event-stream");
    }

    #[test]
    fn stream_translation_emits_the_anthropic_event_sequence() {
        let mut t = MessagesStreamTranslator::new("bench-model");
        let mut out = Vec::new();
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"role":"assistant","content":"He"}}]}"#,
        )));
        out.extend(t.feed(&data_event(r#"{"choices":[{"delta":{"content":"llo"}}]}"#)));
        // A tool call opens a second block: the text block closes first.
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tc1","function":{"name":"f","arguments":"{\"a\""}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":9,"completion_tokens":3}}"#,
        )));
        out.extend(t.feed(&data_event("[DONE]")));
        // A normal `[DONE]` must not stop `translate_stream` from draining
        // the inner relay to EOF so its finalizer records success.
        assert!(!t.finished());
        let text = String::from_utf8(out).unwrap();
        let types: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("event: "))
            .collect();
        assert_eq!(
            types,
            vec![
                "message_start",
                "content_block_start", // text
                "content_block_delta", // "He"
                "content_block_delta", // "llo"
                "content_block_stop",  // closed by the tool switch
                "content_block_start", // tool_use
                "content_block_delta", // partial json
                "content_block_stop",  // closed at finalize
                "message_delta",
                "message_stop",
            ]
        );
        // Key order as the gateway emits it (insertion order, type first) —
        // no longer hidden behind serde_json's alphabetical sort.
        assert!(text.contains(r#""type":"text_delta","text":"He""#));
        assert!(text.contains(r#""type":"input_json_delta","partial_json":"{\"a\"""#));
        assert!(text.contains(r#""stop_reason":"tool_use""#));
        // The closing message_delta carries the full usage, cache-adjusted.
        assert!(text.contains(r#""input_tokens":9,"output_tokens":3"#));
    }

    #[test]
    fn crlf_framed_upstream_events_are_translated() {
        let mut t = MessagesStreamTranslator::new("m");
        let out = t.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("message_start"), "{text}");
        assert!(text.contains("\"text\":\"hi\""), "{text}");
    }

    #[test]
    fn a_stream_without_done_still_finalizes() {
        let mut t = MessagesStreamTranslator::new("m");
        let out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        assert!(String::from_utf8_lossy(&out).contains("message_start"));
        let rest = t.finalize();
        let text = String::from_utf8(rest).unwrap();
        assert!(text.contains("content_block_stop"));
        assert!(text.contains(r#""stop_reason":"end_turn""#));
        assert!(text.contains("message_stop"));
        // Double finalize is a no-op.
        assert!(t.finalize().is_empty());
    }

    /// A chat-compatible upstream's in-band error object on a 200 stream is
    /// the failure: the open block closes, the Anthropic `error` event
    /// carries it, and no `message_delta` / `message_stop` follows —
    /// whatever arrives after it.
    #[test]
    fn an_in_band_error_fails_the_stream() {
        use crate::sse::StreamRewriter;
        let mut t = MessagesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"par"}}]}"#));
        out.extend(t.feed(&data_event(
            r#"{"error":{"message":"upstream exploded","type":"rate_limit"}}"#,
        )));
        assert!(t.finished());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("event: content_block_stop"), "{text}");
        assert!(text.ends_with(
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"upstream exploded\"}}\n\n"
        ), "{text}");
        assert!(!text.contains("message_stop"), "{text}");
        assert!(t
            .feed(&data_event(r#"{"choices":[{"delta":{"content":"more"}}]}"#))
            .is_empty());
        assert!(t.feed(&data_event("[DONE]")).is_empty());
        assert!(t.finalize().is_empty());
        assert!(t.finished());
        // An unclassified error is an `api_error`, before any block opened.
        let mut t = MessagesStreamTranslator::new("m");
        let out = t.feed(&data_event(r#"{"error":"boom"}"#));
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("event: error\n"), "{text}");
        assert!(text.contains(r#""type":"api_error""#), "{text}");
        assert!(!text.contains("message_start"), "{text}");
    }

    /// An event past the relay cap with no delimiter fails the stream and
    /// frees the buffer; nothing fed after that is kept or translated.
    #[test]
    fn an_event_over_the_cap_fails_the_stream() {
        use crate::sse::StreamRewriter;
        let mut t = MessagesStreamTranslator::new("m");
        let out = t.feed(&vec![b'x'; crate::sse::MAX_EVENT_BYTES + 1]);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("event: error\n"), "{text}");
        assert!(text.contains("relay cap"), "{text}");
        assert!(t.finished());
        assert!(t.buf.is_empty());
        assert!(t
            .feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#))
            .is_empty());
        assert!(t.buf.is_empty());
    }

    /// An upstream that closes right after its last `data:` line, without
    /// the blank-line delimiter: the frame is still read when the stream
    /// ends, so its fragment, finish reason and usage reach the events.
    #[test]
    fn a_trailing_frame_without_its_delimiter_is_read_at_finalize() {
        let mut t = MessagesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        out.extend(t.feed(
            br#"data: {"choices":[{"delta":{"content":"y"},"finish_reason":"length"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
        ));
        out.extend(t.finalize());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(r#""text":"y""#), "{text}");
        assert!(text.contains(r#""stop_reason":"max_tokens""#), "{text}");
        assert!(text.contains(r#""output_tokens":2"#), "{text}");
        // A trailing sentinel without its delimiter finalizes once.
        let mut t = MessagesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        out.extend(t.feed(b"data: [DONE]"));
        out.extend(t.finalize());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("message_stop").count(), 2, "{text}"); // event name + type field
    }

    /// Parallel OpenAI tool calls arrive interleaved across indices: each
    /// fragment must reach the block of the index it belongs to, never be
    /// dropped because another call switched the current block.
    #[test]
    fn interleaved_tool_call_arguments_keep_their_fragments() {
        let mut t = MessagesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tc0","function":{"name":"a","arguments":"{\"x\":"}}]}}]}"#,
        ));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":1,"id":"tc1","function":{"name":"b","arguments":"{\"y\":"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"arguments":"2}"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event("[DONE]")));
        let text = String::from_utf8(out).unwrap();
        for fragment in [
            r#""partial_json":"{\"x\":"#,
            r#""partial_json":"1}""#,
            r#""partial_json":"{\"y\":"#,
            r#""partial_json":"2}""#,
        ] {
            assert!(text.contains(fragment), "{fragment} missing from {text}");
        }
        // Both tool blocks close, at the end.
        assert_eq!(text.matches("content_block_stop").count(), 4, "{text}"); // 2 event names + 2 type fields
    }

    #[test]
    fn the_counted_body_carries_the_targets_prompt_params() {
        use einfachllm_core::config::testutil::target;
        let mut target: Target = serde_json::from_str(&target("p", "eu", "")).expect("target");
        target.parameter_drop = vec!["tools".to_owned()];
        target.parameter_override = json!({"system": "route says so", "max_tokens": 4096,
                                           "temperature": 0.2})
        .as_object()
        .cloned()
        .unwrap();
        let body = json!({
            "model": "m", "system": "be brief",
            "tools": [{"name": "f", "input_schema": {"type": "object"}}],
            "messages": [{"role": "user", "content": "hi"}]
        });
        let counted = counted_body(&body, &target);
        assert!(counted.get("tools").is_none());
        assert_eq!(counted["system"], "route says so");
        // Not count fields: the endpoint would refuse them as extra inputs.
        assert!(counted.get("max_tokens").is_none());
        assert!(counted.get("temperature").is_none());
        assert_eq!(counted["messages"], body["messages"]);
    }
}
