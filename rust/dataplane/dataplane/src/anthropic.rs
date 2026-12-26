//! OpenAI ↔ Anthropic Messages translation for `protocol: anthropic` targets.
//!
//! The client-facing API stays OpenAI Chat Completions; a target speaking the
//! Anthropic Messages protocol gets its request translated into a
//! `POST /v1/messages` body (`x-api-key` + `anthropic-version` auth) and its
//! response — buffered or streamed — translated back into OpenAI shape,
//! including tool calling and image content. Extended thinking is out of scope for the *translation*: a chat
//! client has no shape for a signed thinking block. The Anthropic ingress
//! (`/v1/messages`) reaches an Anthropic-protocol target natively instead,
//! through the passthrough mode of [`StreamTranslator`], and relays thinking
//! untouched — the gateway never stores it.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use einfachllm_core::metering::{to_int, ParsedUsage};

pub const MESSAGES_PATH: &str = "/v1/messages";
/// The Messages token-count endpoint, forwarded natively by
/// `/v1/messages/count_tokens`.
pub const COUNT_TOKENS_PATH: &str = "/v1/messages/count_tokens";
/// API version header Anthropic expects.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
/// Anthropic requires max_tokens; default when the client omits it.
pub const DEFAULT_MAX_TOKENS: i64 = 1024;

fn message_id() -> String {
    format!("msg_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// OpenAI's smaller finish-reason set: collapse anything unmapped to "stop".
/// A model or guardrail refusal is OpenAI's `content_filter`, so a client (and
/// the Responses translation, which reports it `incomplete`) sees the answer
/// was withheld rather than complete. Running out of context window is a
/// cut-off like `max_tokens`. Neither is `stop`, so neither is ever stored as
/// a complete answer by the response cache.
fn map_finish_reason(stop_reason: Option<&str>) -> &'static str {
    match stop_reason {
        Some("tool_use") => "tool_calls",
        Some("max_tokens") | Some("model_context_window_exceeded") => "length",
        Some("refusal") => "content_filter",
        _ => "stop",
    }
}

/// Whether a value falls back to the default (null, false, 0, "").
fn falsy(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64().map(|f| f == 0.0).unwrap_or(false),
        Value::String(s) => s.is_empty(),
        _ => false,
    }
}

/// Copy a prompt-caching marker from an OpenAI-shaped part/tool onto its
/// Anthropic translation — dropping it silently forfeits the cache-read
/// discount on repeated prefixes (`_carry_cache_control`).
fn carry_cache_control(source: &Map<String, Value>, target: &mut Value) {
    if let Some(marker) = source.get("cache_control").filter(|m| m.is_object()) {
        target["cache_control"] = marker.clone();
    }
}

/// An OpenAI `image_url` part → an Anthropic `image` block; `None` for shapes
/// Anthropic cannot take, so the caller drops just that part.
fn image_block(part: &Map<String, Value>) -> Option<Value> {
    let url = match part.get("image_url")? {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o.get("url")?.as_str().map(str::to_owned),
        _ => None,
    }?;
    if url.is_empty() {
        return None;
    }
    if let Some(rest) = url.strip_prefix("data:") {
        let (header, data) = rest.split_once(',')?;
        if !header.contains(";base64") {
            return None;
        }
        // `header` is everything between "data:" and the comma, e.g.
        // "image/webp;base64"; the media type is its first segment (default
        // image/png when absent, as in the reference).
        let media = header.split(';').next().unwrap_or("");
        let media = if media.is_empty() { "image/png" } else { media };
        Some(json!({
            "type": "image",
            "source": {"type": "base64", "media_type": media, "data": data},
        }))
    } else {
        Some(json!({"type": "image", "source": {"type": "url", "url": url}}))
    }
}

/// Normalize an OpenAI message content into Anthropic's content shape:
/// strings pass through, text and image parts are translated, other part
/// types are ignored (`_to_anthropic_content`).
fn to_anthropic_content(content: &Value) -> Value {
    match content {
        // Valid in OpenAI (assistant messages with only tool calls); send
        // empty text rather than the literal string "null".
        Value::Null => Value::String(String::new()),
        Value::String(s) => Value::String(s.clone()),
        Value::Array(parts) => {
            let mut blocks = Vec::new();
            for part in parts {
                let Some(obj) = part.as_object() else {
                    continue;
                };
                let block = match obj.get("type").and_then(Value::as_str) {
                    Some("text") => Some(json!({
                        "type": "text",
                        "text": obj.get("text").cloned().unwrap_or(json!("")),
                    })),
                    Some("image_url") | Some("input_image") => image_block(obj),
                    _ => None,
                };
                if let Some(mut block) = block {
                    carry_cache_control(obj, &mut block);
                    blocks.push(block);
                }
            }
            Value::Array(blocks)
        }
        other => Value::String(other.to_string()),
    }
}

/// Flatten a tool message's content to a string for an Anthropic tool_result.
fn stringify(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(Value::as_object)
            .filter(|p| p.get("type").and_then(Value::as_str) == Some("text"))
            .map(|p| p.get("text").and_then(Value::as_str).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(""),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// OpenAI assistant `tool_calls` → Anthropic `tool_use` blocks. A string
/// `arguments` is parsed into the tool input; unparseable → `{}` (as in the
/// reference, which never fails the whole translation over one bad call).
fn assistant_tool_blocks(tool_calls: Option<&Value>) -> Vec<Value> {
    let mut blocks = Vec::new();
    let Some(list) = tool_calls.and_then(Value::as_array) else {
        return blocks;
    };
    for tc in list {
        let Some(tc) = tc.as_object() else {
            continue;
        };
        let empty = Map::new();
        let function = tc
            .get("function")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let input = match function.get("arguments") {
            Some(Value::String(s)) if !s.is_empty() => {
                serde_json::from_str(s).unwrap_or_else(|_| json!({}))
            }
            Some(v) if !falsy(v) => v.clone(),
            _ => json!({}),
        };
        blocks.push(json!({
            "type": "tool_use",
            "id": tc.get("id").and_then(Value::as_str).unwrap_or(""),
            "name": function.get("name").and_then(Value::as_str).unwrap_or(""),
            "input": input,
        }));
    }
    blocks
}

/// OpenAI `tools` (function schema) → Anthropic `tools`.
fn tools_to_anthropic(tools: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(list) = tools.and_then(Value::as_array) else {
        return out;
    };
    for tool in list {
        let Some(tool_obj) = tool.as_object() else {
            continue;
        };
        let function = match tool_obj.get("type").and_then(Value::as_str) {
            Some("function") => tool_obj.get("function").and_then(Value::as_object),
            _ => Some(tool_obj),
        };
        let Some(function) = function else {
            continue;
        };
        let Some(name) = function
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let parameters = function
            .get("parameters")
            .filter(|p| !falsy(p))
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
        let mut entry = json!({
            "name": name,
            "description": function
                .get("description")
                .cloned()
                .unwrap_or(json!("")),
            "input_schema": parameters,
        });
        // A caching marker on the (usually last) tool definition caches the
        // whole tool block — the standard Claude Code breakpoint.
        carry_cache_control(tool_obj, &mut entry);
        out.push(entry);
    }
    out
}

/// OpenAI `tool_choice` → Anthropic `tool_choice`; `None` to omit (Anthropic
/// defaults to auto).
fn tool_choice_to_anthropic(choice: Option<&Value>) -> Option<Value> {
    match choice {
        Some(Value::String(s)) => match s.as_str() {
            "auto" => Some(json!({"type": "auto"})),
            "required" => Some(json!({"type": "any"})),
            "none" => Some(json!({"type": "none"})),
            _ => None,
        },
        Some(choice) if choice.get("type").and_then(Value::as_str) == Some("function") => choice
            .get("function")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .map(|name| json!({"type": "tool", "name": name})),
        _ => None,
    }
}

/// The refusal for a chat message whose role the Messages translation has no
/// form for (the legacy `function`, a typo): leaving the message out would
/// answer a different conversation than the one sent.
pub fn untranslatable_role(body: &Value) -> Option<String> {
    crate::messages::unknown_role(
        body,
        &["system", "developer", "user", "assistant", "tool"],
        "this model's provider",
    )
}

/// Convert an OpenAI Chat Completions body to an Anthropic Messages body.
/// `body["model"]` must already carry the upstream model name; it is forwarded
/// through unchanged (`openai_body_to_anthropic`).
pub fn openai_body_to_anthropic(body: &Value) -> Value {
    let empty = Map::new();
    let obj = body.as_object().unwrap_or(&empty);
    let mut system_blocks: Vec<Value> = Vec::new();
    let mut converted: Vec<Value> = Vec::new();
    let mut previous_was_tool = false;
    for msg in obj
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(msg) = msg.as_object() else {
            continue;
        };
        let was_tool = previous_was_tool;
        previous_was_tool = false;
        match msg.get("role").and_then(Value::as_str) {
            // `developer` is OpenAI's current name for the system role.
            Some("system" | "developer") => match msg.get("content") {
                Some(Value::String(s)) => {
                    system_blocks.push(json!({"type": "text", "text": s}));
                }
                // Parts-shaped system content, e.g. with a cache_control
                // breakpoint on the last part.
                Some(Value::Array(parts)) => {
                    for part in parts {
                        let Some(part) = part.as_object() else {
                            continue;
                        };
                        if part.get("type").and_then(Value::as_str) != Some("text") {
                            continue;
                        }
                        let mut block = json!({
                            "type": "text",
                            "text": part.get("text").cloned().unwrap_or(json!("")),
                        });
                        carry_cache_control(part, &mut block);
                        system_blocks.push(block);
                    }
                }
                _ => {}
            },
            // OpenAI tool results become Anthropic user-role tool_result
            // blocks. Consecutive tool messages share one user turn: Anthropic
            // (and Bedrock InvokeModel) expects the parallel results together
            // in a single block list, not as adjacent user messages.
            Some("tool") => {
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                    "content": stringify(&msg.get("content").cloned().unwrap_or(json!(""))),
                });
                if was_tool {
                    if let Some(Value::Array(blocks)) =
                        converted.last_mut().and_then(|turn| turn.get_mut("content"))
                    {
                        blocks.push(block);
                        previous_was_tool = true;
                        continue;
                    }
                }
                converted.push(json!({"role": "user", "content": [block]}));
                previous_was_tool = true;
            }
            Some("assistant") => {
                let tool_blocks = assistant_tool_blocks(msg.get("tool_calls"));
                if tool_blocks.is_empty() {
                    converted.push(json!({
                        "role": "assistant",
                        "content": to_anthropic_content(&msg.get("content").cloned().unwrap_or(json!(""))),
                    }));
                } else {
                    let mut blocks = Vec::new();
                    let text = stringify(&msg.get("content").cloned().unwrap_or(Value::Null));
                    if !text.is_empty() {
                        blocks.push(json!({"type": "text", "text": text}));
                    }
                    blocks.extend(tool_blocks);
                    converted.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            Some("user") => converted.push(json!({
                "role": "user",
                "content": to_anthropic_content(&msg.get("content").cloned().unwrap_or(Value::Null)),
            })),
            // Refused before dispatch (`untranslatable_role`).
            _ => {}
        }
    }
    // `max_completion_tokens` is OpenAI's current name for the completion
    // ceiling; honor either so a modern SDK's limit is not silently replaced
    // by the 1024 default.
    let requested_max = [obj.get("max_completion_tokens"), obj.get("max_tokens")]
        .into_iter()
        .find(|v| v.is_some_and(|v| !falsy(v)))
        .flatten();
    let max_tokens = match requested_max {
        Some(v) => {
            let n = to_int(Some(v));
            if n == 0 {
                DEFAULT_MAX_TOKENS
            } else {
                n
            }
        }
        None => DEFAULT_MAX_TOKENS,
    };
    let mut out = Map::new();
    out.insert(
        "model".into(),
        obj.get("model").cloned().unwrap_or(json!("")),
    );
    out.insert("messages".into(), Value::Array(converted));
    out.insert("max_tokens".into(), json!(max_tokens));
    if !system_blocks.is_empty() {
        if system_blocks
            .iter()
            .any(|b| b.get("cache_control").is_some())
        {
            // A caching breakpoint only exists on the block shape.
            out.insert("system".into(), Value::Array(system_blocks));
        } else {
            let joined = system_blocks
                .iter()
                .map(|b| b.get("text").and_then(Value::as_str).unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n\n");
            out.insert("system".into(), Value::String(joined));
        }
    }
    // Explicit nulls (OpenAI SDKs serialize unset-but-sent params as null)
    // mean "default", so they are omitted rather than forwarded — Anthropic
    // rejects null-typed sampling params with a 400.
    if let Some(t) = obj.get("temperature").filter(|v| !v.is_null()) {
        out.insert("temperature".into(), t.clone());
    }
    if let Some(t) = obj.get("top_p").filter(|v| !v.is_null()) {
        out.insert("top_p".into(), t.clone());
    }
    let stop_sequences: Vec<Value> = match obj.get("stop") {
        Some(Value::Array(a)) => a.iter().filter(|s| s.is_string()).cloned().collect(),
        Some(v) if v.is_string() => vec![v.clone()],
        _ => Vec::new(),
    };
    if !stop_sequences.is_empty() {
        out.insert("stop_sequences".into(), Value::Array(stop_sequences));
    }
    let tools = tools_to_anthropic(obj.get("tools"));
    if !tools.is_empty() {
        out.insert("tools".into(), Value::Array(tools));
        let mut choice = tool_choice_to_anthropic(obj.get("tool_choice"));
        if obj.get("parallel_tool_calls") == Some(&Value::Bool(false)) {
            // OpenAI's opt-out of parallel calls lives on the tool_choice
            // object in Anthropic's dialect; "none" is the only choice it
            // cannot ride.
            let mut chosen = choice.unwrap_or_else(|| json!({"type": "auto"}));
            if chosen.get("type").and_then(Value::as_str) != Some("none") {
                chosen["disable_parallel_tool_use"] = json!(true);
            }
            choice = Some(chosen);
        }
        if let Some(chosen) = choice {
            out.insert("tool_choice".into(), chosen);
        }
    }
    if obj.get("stream").and_then(Value::as_bool) == Some(true) {
        out.insert("stream".into(), json!(true));
    }
    Value::Object(out)
}

/// Convert a non-streaming Anthropic Messages response to OpenAI shape.
/// `requested_model` is the public model name from the original request —
/// echoed back so the client sees what it asked for, not the upstream id
/// (`anthropic_response_to_openai`).
pub fn response_to_openai(payload: &Value, requested_model: &str) -> Value {
    let empty = Map::new();
    let obj = payload.as_object().unwrap_or(&empty);
    let mut text_parts: Vec<&str> = Vec::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    for block in obj
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(block) = block.as_object() else {
            continue;
        };
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                text_parts.push(block.get("text").and_then(Value::as_str).unwrap_or(""))
            }
            Some("tool_use") => tool_calls.push(json!({
                "id": block.get("id").cloned().unwrap_or(json!("")),
                "type": "function",
                "function": {
                    "name": block.get("name").and_then(Value::as_str).unwrap_or(""),
                    "arguments": serde_json::to_string(
                        block.get("input").filter(|v| !v.is_null()).unwrap_or(&json!({})),
                    )
                    .unwrap_or_else(|_| "{}".to_owned()),
                },
            })),
            _ => {}
        }
    }
    let text = text_parts.join("");
    // OpenAI: content is null when the turn is only tool calls.
    let mut message = json!({"role": "assistant", "content": if text.is_empty() { Value::Null } else { Value::String(text) }});
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    let usage = obj.get("usage");
    let read = usage
        .and_then(|u| u.get("cache_read_input_tokens"))
        .map(|v| to_int(Some(v)).max(0))
        .unwrap_or(0);
    let creation = usage
        .and_then(|u| u.get("cache_creation_input_tokens"))
        .map(|v| to_int(Some(v)).max(0))
        .unwrap_or(0);
    let input = usage
        .and_then(|u| u.get("input_tokens"))
        .map(|v| to_int(Some(v)).max(0))
        .unwrap_or(0)
        .saturating_add(read)
        .saturating_add(creation);
    let output = usage
        .and_then(|u| u.get("output_tokens"))
        .map(|v| to_int(Some(v)).max(0))
        .unwrap_or(0);
    // Anthropic reports input_tokens EXCLUDING cache reads and cache writes;
    // OpenAI's prompt_tokens is the full prompt with cached_tokens a subset —
    // fold both back in and surface the reads in the details. Cache
    // writes bill at the input price (Anthropic's 1.25x is a deliberate
    // slight under-count), carried in the gateway-only cache_write_tokens
    // detail.
    let usage_openai = json!({
        "prompt_tokens": input,
        "completion_tokens": output,
        "total_tokens": input.saturating_add(output),
        "prompt_tokens_details": if read > 0 {
            json!({"cache_write_tokens": creation, "cached_tokens": read})
        } else {
            json!({"cache_write_tokens": creation})
        },
    });
    json!({
        "id": message_id(),
        "object": "chat.completion",
        "created": now_secs(),
        "model": requested_model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": map_finish_reason(obj.get("stop_reason").and_then(Value::as_str)),
        }],
        "usage": usage_openai,
    })
}

/// Translate a buffered Anthropic 2xx body into an OpenAI chat.completion
/// body; `None` when the body is not a JSON object (the dispatcher treats
/// that as a failed attempt and falls back, like the gateway's relay).
pub fn translate_buffered(body: &[u8], requested_model: &str) -> Option<Vec<u8>> {
    let payload: Value = serde_json::from_slice(body).ok()?;
    payload.as_object()?;
    Some(serde_json::to_vec(&response_to_openai(&payload, requested_model)).expect("serializable"))
}

/// The usage a native Messages object reported, in the OpenAI semantics the
/// usage row expects: `input_tokens` plus the cache reads and writes as the
/// prompt, the reads as `cached_tokens`, the writes as `cache_write_tokens`.
/// `None` when the body carried no usage block — or one of zeros or
/// negatives, which on this protocol is read as no report (the same rule
/// `reported_usage` applies to a translated block).
pub fn message_usage(payload: &Value) -> Option<ParsedUsage> {
    let usage = payload
        .get("usage")
        .and_then(Value::as_object)
        .filter(|u| !u.is_empty())?;
    let count = |key: &str| to_int(usage.get(key)).max(0);
    let read = count("cache_read_input_tokens");
    let creation = count("cache_creation_input_tokens");
    let parsed = ParsedUsage {
        tokens_in: count("input_tokens")
            .saturating_add(read)
            .saturating_add(creation),
        tokens_out: count("output_tokens"),
        cached_tokens: read,
        cache_write_tokens: creation,
        reasoning_tokens: 0,
    }
    .floored();
    (parsed.tokens_in > 0 || parsed.tokens_out > 0).then_some(parsed)
}

/// The tool names a native Messages object calls, in block order
/// (`tool_use` blocks only — a server tool is the provider's own call).
pub fn message_tool_names(payload: &Value) -> Vec<String> {
    payload
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|block| block.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The assembled text of a native Messages object: its `text` blocks joined,
/// `None` when there are none. Thinking blocks are never read.
pub fn message_text(payload: &Value) -> Option<String> {
    let text: String = payload
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect();
    (!text.is_empty()).then_some(text)
}

/// The OpenAI finish reason a native Messages object's `stop_reason` maps to
/// (the usage row's vocabulary), `None` when the body names none.
pub fn message_finish_reason(payload: &Value) -> Option<&'static str> {
    payload
        .get("stop_reason")
        .and_then(Value::as_str)
        .map(|reason| map_finish_reason(Some(reason)))
}

fn sse_format(value: Value) -> Vec<u8> {
    format!("data: {value}\n\n").into_bytes()
}

/// One Anthropic SSE event, as the Messages API frames it: the event name
/// line, then the JSON. The name is the event's own `type` when the caller
/// has none (a Bedrock frame carries the JSON alone).
pub fn sse_event(event_type: Option<&str>, data: &Value) -> Vec<u8> {
    let name = event_type
        .or_else(|| data.get("type").and_then(Value::as_str))
        .unwrap_or("message");
    format!("event: {name}\ndata: {data}\n\n").into_bytes()
}

/// An OpenAI streaming content chunk (`_openai_chunk`).
fn content_chunk(
    chunk_id: &str,
    model: &str,
    role: bool,
    text: Option<&str>,
    finish: Option<&str>,
) -> Value {
    let mut delta = Map::new();
    if role {
        delta.insert("role".into(), json!("assistant"));
    }
    if let Some(text) = text {
        delta.insert("content".into(), json!(text));
    }
    json!({
        "id": chunk_id,
        "object": "chat.completion.chunk",
        "created": now_secs(),
        "model": model,
        "choices": [{"index": 0, "delta": Value::Object(delta), "finish_reason": finish}],
    })
}

/// An OpenAI streaming chunk carrying one tool-call delta (`_openai_tool_chunk`).
fn tool_chunk(
    chunk_id: &str,
    model: &str,
    tool_index: i64,
    id: Option<&str>,
    name: Option<&str>,
    arguments: Option<&str>,
) -> Value {
    let mut function = Map::new();
    if let Some(name) = name {
        function.insert("name".into(), json!(name));
    }
    if let Some(arguments) = arguments {
        function.insert("arguments".into(), json!(arguments));
    }
    let mut tc = json!({"index": tool_index, "function": Value::Object(function)});
    // The first delta for this tool carries id + type.
    if let Some(id) = id {
        tc["id"] = json!(id);
        tc["type"] = json!("function");
    }
    json!({
        "id": chunk_id,
        "object": "chat.completion.chunk",
        "created": now_secs(),
        "model": model,
        "choices": [{"index": 0, "delta": {"tool_calls": [tc]}, "finish_reason": null}],
    })
}

/// Cross-event state while translating a stream (`_StreamState`):
/// `block_to_tool` maps an Anthropic content-block index to the 0-based OpenAI
/// tool-call index (text blocks get no entry).
#[derive(Default)]
struct StreamState {
    role_sent: bool,
    saw_finish: bool,
    block_to_tool: HashMap<i64, i64>,
    next_tool: i64,
}

/// Incrementally translate an Anthropic SSE byte stream into OpenAI SSE
/// chunks: feed raw upstream bytes as they arrive, forward what comes back.
/// Usage is tracked across events for metering, exactly like the gateway's
/// `AnthropicStreamTranslator`.
/// The most one upstream SSE event may occupy before the relay gives up,
/// the same bound the Bedrock frame decoder applies.
const MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

pub struct StreamTranslator {
    /// An `error` event the upstream sent mid-stream; `feed` surfaces it.
    error: Option<String>,
    model: String,
    /// The model the upstream itself reported (the first non-empty one), for
    /// the upstream-model mismatch check; distinct from `model`, the public
    /// name this translator stamps on the chunks it builds.
    pub reported_model: Option<String>,
    chunk_id: String,
    state: StreamState,
    buf: Vec<u8>,
    /// Final prompt tokens: Anthropic `input_tokens` plus cache reads and
    /// cache writes (the OpenAI semantics the usage row expects). A zero
    /// total is never a real end state, so a relay reporting `input_tokens: 0`
    /// in `message_start` does not clobber a later real count.
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub cache_creation_tokens: i64,
    /// Whether the upstream stated its output count. It does so at the end of
    /// a stream (`message_delta`), so one cut short has an input count and no
    /// output count: a zero in `output_tokens` is then not a measurement.
    pub output_reported: bool,
    /// Whether any content block arrived, i.e. the model produced output.
    pub content_seen: bool,
    /// Mapped OpenAI finish reason, set by the message_delta that carries the
    /// stop reason (`UsageLog.finish_reason`).
    pub finish_reason: Option<&'static str>,
    /// Tool names in call order, one entry per tool_use block
    /// (`UsageLog.tool_call_count` / `tool_call_logs`).
    pub tool_names: Vec<String>,
    /// Assembled `text_delta` content for an opted-in key, mirroring the
    /// SSE tee's accumulator on the OpenAI path. `None` — the default —
    /// means a text delta is never read at all.
    capture: Option<String>,
    /// Passthrough mode (the native `/v1/messages` relay): every upstream
    /// event is forwarded as the Anthropic event it is — thinking, server
    /// tools, block types this side has no name for — while the usage, stop
    /// reason and tool names are still read off it for the usage row. No
    /// OpenAI chunk is ever built.
    native: bool,
}

impl StreamTranslator {
    pub fn new(model: &str) -> Self {
        Self {
            error: None,
            model: model.to_owned(),
            reported_model: None,
            chunk_id: message_id(),
            state: StreamState::default(),
            buf: Vec::new(),
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            cache_creation_tokens: 0,
            output_reported: false,
            content_seen: false,
            finish_reason: None,
            tool_names: Vec::new(),
            capture: None,
            native: false,
        }
    }

    /// A translator that forwards the upstream's own events (see `native`).
    pub fn native(model: &str) -> Self {
        Self {
            native: true,
            ..Self::new(model)
        }
    }

    /// Start assembling the completion text (an opted-in key only).
    pub fn capture_content(&mut self) {
        self.capture = Some(String::new());
    }

    /// The assembled completion, or `None` when capture was off or produced
    /// nothing (the gateway's `"".join(parts) or None`).
    pub fn captured(&mut self) -> Option<String> {
        self.capture.take().filter(|text| !text.is_empty())
    }

    /// Process one upstream chunk; returns the OpenAI SSE bytes to forward now.
    /// CRLF line endings are normalized so a spec-conform upstream (or an
    /// intermediary rewriting to \r\n) still hits the event delimiter.
    pub fn feed(&mut self, raw: &[u8]) -> Result<Vec<u8>, String> {
        // An error event a previous chunk ended on, reported once the content
        // that preceded it has gone out.
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        self.buf.extend_from_slice(raw);
        normalize_crlf(&mut self.buf);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.windows(2).position(|w| w == b"\n\n") {
            // Bounded before it is parsed: a delimited event over the cap is
            // refused, never handed to the JSON parser.
            if pos > MAX_EVENT_BYTES {
                return Err(format!(
                    "anthropic stream event exceeds {MAX_EVENT_BYTES} bytes"
                ));
            }
            let block: Vec<u8> = self.buf.drain(..pos + 2).collect();
            self.handle(&block[..pos], &mut out);
            if self.error.is_some() {
                // Deltas that arrived in the same read as the error event
                // are relayed first; the error follows on the next call (or
                // `finish`). Failing this call would drop them, and whether
                // they share a read with the error is a matter of timing.
                return if out.is_empty() {
                    Err(self.error.take().expect("pending error"))
                } else {
                    Ok(out)
                };
            }
        }
        // An upstream that never terminates an event would otherwise grow
        // this buffer without bound (and rescan it on every chunk).
        if self.buf.len() > MAX_EVENT_BYTES {
            return Err(format!(
                "anthropic stream event exceeds {MAX_EVENT_BYTES} bytes without a delimiter"
            ));
        }
        Ok(out)
    }

    /// Flush any trailing event not terminated by a blank line — the last
    /// event may carry the stop reason / output tokens.
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        if !self.buf.iter().all(u8::is_ascii_whitespace) {
            let block = std::mem::take(&mut self.buf);
            self.handle(&block, &mut out);
        }
        self.buf.clear();
        match self.error.take() {
            Some(error) => Err(error),
            None => Ok(out),
        }
    }

    /// The final OpenAI usage chunk (`choices: []`) for clients that asked for
    /// `stream_options.include_usage` — built from the tracked counts, so it
    /// reports exactly what the data plane meters.
    pub fn usage_chunk(&self) -> Vec<u8> {
        let mut usage = json!({
            "prompt_tokens": self.input_tokens,
            "completion_tokens": self.output_tokens,
            "total_tokens": self.input_tokens.saturating_add(self.output_tokens),
        });
        if self.cached_tokens > 0 {
            usage["prompt_tokens_details"] = json!({"cached_tokens": self.cached_tokens});
        }
        sse_format(json!({
            "id": self.chunk_id,
            "object": "chat.completion.chunk",
            "created": now_secs(),
            "model": self.model,
            "choices": [],
            "usage": usage,
        }))
    }

    fn handle(&mut self, block: &[u8], out: &mut Vec<u8>) {
        let (event_type, data) = parse_event_block(block);
        self.track_usage(event_type.as_deref(), &data);
        if self.native {
            // The bookkeeping runs for its side effects (tool names, the
            // finish reason, the captured text, an `error` event); the
            // chunks it builds are discarded and the upstream's own event
            // goes out instead, byte for byte.
            self.event_to_chunks(event_type.as_deref(), &data, &mut Vec::new());
            out.extend_from_slice(block);
            out.extend_from_slice(b"\n\n");
        } else {
            self.event_to_chunks(event_type.as_deref(), &data, out);
        }
    }

    /// Process one already-parsed event (a Bedrock frame carries the JSON
    /// without SSE framing); returns the SSE bytes to forward now — OpenAI
    /// chunks, or in passthrough mode the event re-framed as Anthropic SSE.
    pub fn feed_event(&mut self, event_type: Option<&str>, data: &Value) -> Vec<u8> {
        if self.error.is_some() {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.track_usage(event_type, data);
        if self.native {
            self.event_to_chunks(event_type, data, &mut Vec::new());
            return sse_event(event_type, data);
        }
        self.event_to_chunks(event_type, data, &mut out);
        out
    }

    /// Usage bookkeeping (`_usage_from_event` + `feed_event`): `message_start`
    /// carries input tokens (excluding cache reads/writes) and the cache
    /// counts, `message_delta` the final output tokens — plus, on some relays
    /// (z.ai), the real input counts after a `message_start` with 0.
    fn track_usage(&mut self, event_type: Option<&str>, data: &Value) {
        if self.reported_model.is_none() {
            self.reported_model = data
                .get("model")
                .and_then(Value::as_str)
                .or_else(|| {
                    data.get("message")
                        .and_then(|m| m.get("model"))
                        .and_then(Value::as_str)
                })
                .map(str::trim)
                .filter(|model| !model.is_empty())
                .map(str::to_owned);
        }
        let message_start_usage = || data.get("message").and_then(|m| m.get("usage"));
        let (input, output, cached, creation) = match event_type {
            Some("message_start") => {
                let usage = message_start_usage();
                (
                    Some(to_int(usage.and_then(|u| u.get("input_tokens")))),
                    None,
                    Some(to_int(usage.and_then(|u| u.get("cache_read_input_tokens")))),
                    Some(to_int(
                        usage.and_then(|u| u.get("cache_creation_input_tokens")),
                    )),
                )
            }
            Some("message_delta") => {
                let usage = data.get("usage");
                let when = |key: &str| usage.and_then(|u| u.get(key)).map(|v| to_int(Some(v)));
                (
                    when("input_tokens"),
                    when("output_tokens"),
                    when("cache_read_input_tokens"),
                    when("cache_creation_input_tokens"),
                )
            }
            _ => (None, None, None, None),
        };
        if let Some(cached) = cached {
            self.cached_tokens = cached.max(0);
        }
        if let Some(creation) = creation {
            self.cache_creation_tokens = creation.max(0);
        }
        if let Some(input) = input {
            let total = input
                .max(0)
                .saturating_add(cached.map(|v| v.max(0)).unwrap_or(self.cached_tokens))
                .saturating_add(
                    creation
                        .map(|v| v.max(0))
                        .unwrap_or(self.cache_creation_tokens),
                );
            if total > 0 {
                self.input_tokens = total;
            }
        }
        if let Some(output) = output {
            self.output_tokens = output.max(0);
            self.output_reported = true;
        }
        if matches!(
            event_type,
            Some("content_block_start" | "content_block_delta")
        ) {
            self.content_seen = true;
        }
    }

    /// Translate one parsed Anthropic SSE event into zero or more OpenAI
    /// chunks (`_event_to_chunks`).
    fn event_to_chunks(&mut self, event_type: Option<&str>, data: &Value, out: &mut Vec<u8>) {
        match event_type {
            Some("message_start") => {
                out.extend(sse_format(content_chunk(
                    &self.chunk_id,
                    &self.model,
                    true,
                    None,
                    None,
                )));
                self.state.role_sent = true;
            }
            Some("content_block_start") => {
                let block = data.get("content_block");
                if block.and_then(|b| b.get("type")).and_then(Value::as_str) == Some("tool_use") {
                    let tool_index = self.state.next_tool;
                    self.state.next_tool += 1;
                    let block_index = data.get("index").map(|v| to_int(Some(v))).unwrap_or(0);
                    self.state.block_to_tool.insert(block_index, tool_index);
                    let name = block
                        .and_then(|b| b.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.tool_names.push(name.to_owned());
                    let id = block
                        .and_then(|b| b.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    out.extend(sse_format(tool_chunk(
                        &self.chunk_id,
                        &self.model,
                        tool_index,
                        Some(id),
                        Some(name),
                        Some(""),
                    )));
                }
            }
            Some("content_block_delta") => {
                let delta = data.get("delta");
                match delta.and_then(|d| d.get("type")).and_then(Value::as_str) {
                    Some("text_delta") => {
                        let text = delta
                            .and_then(|d| d.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !text.is_empty() {
                            if let Some(assembled) = self.capture.as_mut() {
                                crate::sse::push_capped(
                                    assembled,
                                    text,
                                    crate::sse::MAX_CAPTURE_BYTES,
                                );
                            }
                            if !self.state.role_sent {
                                out.extend(sse_format(content_chunk(
                                    &self.chunk_id,
                                    &self.model,
                                    true,
                                    None,
                                    None,
                                )));
                                self.state.role_sent = true;
                            }
                            out.extend(sse_format(content_chunk(
                                &self.chunk_id,
                                &self.model,
                                false,
                                Some(text),
                                None,
                            )));
                        }
                    }
                    Some("input_json_delta") => {
                        let block_index = data.get("index").map(|v| to_int(Some(v))).unwrap_or(0);
                        if let Some(tool_index) = self.state.block_to_tool.get(&block_index) {
                            let partial = delta
                                .and_then(|d| d.get("partial_json"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            out.extend(sse_format(tool_chunk(
                                &self.chunk_id,
                                &self.model,
                                *tool_index,
                                None,
                                None,
                                Some(partial),
                            )));
                        }
                    }
                    _ => {}
                }
            }
            Some("message_delta") if !self.state.saw_finish => {
                let stop_reason = data
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str);
                self.finish_reason = Some(map_finish_reason(stop_reason));
                out.extend(sse_format(content_chunk(
                    &self.chunk_id,
                    &self.model,
                    false,
                    None,
                    Some(map_finish_reason(stop_reason)),
                )));
                self.state.saw_finish = true;
            }
            Some("message_delta") | Some("message_stop") => {}
            // A 200 whose stream then carries `event: error` (overloaded,
            // internal) has failed: the relay must not append `[DONE]` and
            // bill a truncated answer as a success. Bedrock surfaces the
            // same through its exception frames.
            // Named by the error's `type` (a fixed classification such as
            // `overloaded_error`), never its `message`: that is response
            // content and ends up in logs.
            Some("error") => {
                let kind = data
                    .get("error")
                    .and_then(|e| e.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                self.error = Some(format!("anthropic stream error: {kind}"));
            }
            _ => {}
        }
    }
}

/// Parse a single SSE event block into `(event, data)`; unparseable or
/// non-object data becomes an empty object so one hostile event cannot
/// unwind the relay (`_parse_event_block`).
fn parse_event_block(block: &[u8]) -> (Option<String>, Value) {
    let mut event_type: Option<String> = None;
    let mut data_lines: Vec<&[u8]> = Vec::new();
    for line in block.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line.strip_prefix(b"event:") {
            event_type = Some(String::from_utf8_lossy(rest.trim_ascii()).into_owned());
        } else if let Some(rest) = line.strip_prefix(b"data:") {
            data_lines.push(rest.trim_ascii_start());
        }
    }
    let data_str = data_lines
        .iter()
        .map(|l| String::from_utf8_lossy(l))
        .collect::<Vec<_>>()
        .join("\n");
    let data = if data_str.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(&data_str).unwrap_or(Value::Object(Map::new()))
    };
    (event_type, data)
}

/// In-place \r\n → \n normalization (the reference rewrites the whole buffer
/// on every feed, so a spec-conform CRLF upstream still hits the delimiter).
pub(crate) fn normalize_crlf(buf: &mut Vec<u8>) {
    let mut write = 0;
    for read in 0..buf.len() {
        if buf[read] == b'\r' && buf.get(read + 1) == Some(&b'\n') {
            continue;
        }
        buf[write] = buf[read];
        write += 1;
    }
    buf.truncate(write);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body_json() -> Value {
        serde_json::json!({
            "model": "up-m",
            "messages": [
                {"role": "system", "content": "be brief"},
                {"role": "user", "content": "hi"}
            ]
        })
    }

    #[test]
    fn request_translation_basics_match_the_gateway() {
        let mut body = body_json();
        body["max_completion_tokens"] = json!(50);
        body["temperature"] = Value::Null; // unset-but-sent: omitted
        body["top_p"] = json!(0.9);
        body["stop"] = json!(["END", "STOP"]);
        body["tools"] = json!([{"type": "function", "function": {
            "name": "get_weather", "description": "w",
            "parameters": {"type": "object", "properties": {}}}}]);
        body["tool_choice"] = json!("required");
        body["parallel_tool_calls"] = json!(false);
        let out = openai_body_to_anthropic(&body);
        assert_eq!(out["model"], "up-m");
        assert_eq!(out["max_tokens"], 50);
        assert_eq!(out["system"], "be brief"); // string shape: no cache_control
        assert_eq!(out["messages"][0]["role"], "user");
        assert_eq!(out["messages"][0]["content"], "hi");
        assert_eq!(out["top_p"], 0.9);
        assert!(out.get("temperature").is_none());
        assert_eq!(out["stop_sequences"], json!(["END", "STOP"]));
        assert_eq!(out["tools"][0]["name"], "get_weather");
        assert_eq!(out["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(
            out["tool_choice"],
            json!({"type": "any", "disable_parallel_tool_use": true})
        );
    }

    #[test]
    fn request_translation_defaults() {
        let no_system = serde_json::json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}]
        });
        let out = openai_body_to_anthropic(&no_system);
        assert_eq!(out["max_tokens"], 1024);
        assert!(out.get("system").is_none());
        assert!(out.get("stream").is_none());
        assert!(out.get("tool_choice").is_none());
        let streamed = serde_json::json!({
            "model": "m", "stream": true,
            "messages": [{"role": "user", "content": "hi"}],
            "max_tokens": 0, // 0 falls back to the default
        });
        let out = openai_body_to_anthropic(&streamed);
        assert_eq!(out["stream"], true);
        assert_eq!(out["max_tokens"], 1024);
    }

    #[test]
    fn request_translation_tool_loop_and_images() {
        let body = serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": [{"type": "text", "text": "s1", "cache_control": {"type": "ephemeral"}}, {"type": "text", "text": "s2"}]},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "call_1", "type": "function",
                     "function": {"name": "f", "arguments": "{\"x\": 1}"}}]},
                {"role": "tool", "tool_call_id": "call_1", "content": "42"},
                {"role": "user", "content": [
                    {"type": "text", "text": "look"},
                    {"type": "image_url", "image_url": {"url": "data:image/webp;base64,QUJD"}}]}
            ]
        });
        let out = openai_body_to_anthropic(&body);
        // A cache_control breakpoint on the system blocks forces block shape.
        assert_eq!(out["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(out["system"][1]["text"], "s2");
        let msgs = out["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "assistant");
        assert_eq!(msgs[0]["content"][0]["type"], "tool_use");
        assert_eq!(msgs[0]["content"][0]["id"], "call_1");
        assert_eq!(msgs[0]["content"][0]["input"], json!({"x": 1}));
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(msgs[1]["content"][0]["type"], "tool_result");
        assert_eq!(msgs[1]["content"][0]["tool_use_id"], "call_1");
        assert_eq!(msgs[1]["content"][0]["content"], "42");
        assert_eq!(msgs[2]["content"][0]["text"], "look");
        assert_eq!(
            msgs[2]["content"][1]["source"],
            json!({"type": "base64", "media_type": "image/webp", "data": "QUJD"})
        );
    }

    #[test]
    fn response_translation_maps_tools_stop_and_usage() {
        let payload = serde_json::json!({
            "id": "msg_up", "type": "message", "role": "assistant",
            "content": [
                {"type": "text", "text": "a"},
                {"type": "text", "text": "b"},
                {"type": "tool_use", "id": "tu_1", "name": "f", "input": {"x": 2}}
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 100, "output_tokens": 7,
                      "cache_read_input_tokens": 40, "cache_creation_input_tokens": 10}
        });
        let out = response_to_openai(&payload, "alias-m");
        assert_eq!(out["object"], "chat.completion");
        assert_eq!(out["model"], "alias-m"); // the public name, not the upstream id
        assert_eq!(out["choices"][0]["finish_reason"], "tool_calls");
        // Anthropic input_tokens excludes cache reads/writes; prompt_tokens
        // is the full prompt with cached_tokens a subset.
        assert_eq!(out["usage"]["prompt_tokens"], 150);
        assert_eq!(out["usage"]["completion_tokens"], 7);
        assert_eq!(
            out["usage"]["prompt_tokens_details"],
            json!({"cache_write_tokens": 10, "cached_tokens": 40})
        );
        let message = &out["choices"][0]["message"];
        assert_eq!(message["content"], "ab");
        assert_eq!(message["tool_calls"][0]["id"], "tu_1");
        assert_eq!(message["tool_calls"][0]["function"]["name"], "f");
        assert_eq!(
            message["tool_calls"][0]["function"]["arguments"],
            r#"{"x":2}"#
        );
    }

    #[test]
    fn response_translation_text_only_and_stop_mapping() {
        let payload = serde_json::json!({
            "content": [{"type": "text", "text": "hi"}],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 3, "output_tokens": 1}
        });
        let out = response_to_openai(&payload, "m");
        assert_eq!(out["choices"][0]["finish_reason"], "length");
        assert_eq!(out["choices"][0]["message"]["content"], "hi");
        assert!(out["choices"][0]["message"].get("tool_calls").is_none());
        assert_eq!(out["usage"]["prompt_tokens"], 3);
        let end_turn = serde_json::json!({"content": [], "stop_reason": "end_turn", "usage": {}});
        let out = response_to_openai(&end_turn, "m");
        assert_eq!(out["choices"][0]["finish_reason"], "stop");
        assert_eq!(out["choices"][0]["message"]["content"], Value::Null);
    }

    const STREAM: &[u8] = b"\
event: message_start
data: {\"type\":\"message_start\",\"message\":{\"model\":\"up-m\",\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":40,\"cache_creation_input_tokens\":10}}}

event: content_block_start
data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}

event: content_block_delta
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"he\"}}

event: content_block_delta
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"y\"}}

event: content_block_stop
data: {\"type\":\"content_block_stop\",\"index\":0}

event: message_delta
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}

event: message_stop
data: {\"type\":\"message_stop\"}

";

    fn chunks_to_values(bytes: &[u8]) -> Vec<Value> {
        String::from_utf8_lossy(bytes)
            .split("\n\n")
            .filter(|s| !s.is_empty())
            .map(|event| {
                serde_json::from_str::<Value>(event.trim_start_matches("data: "))
                    .expect("every translated chunk is a data: JSON line")
            })
            .collect()
    }

    #[test]
    fn stream_translation_golden() {
        let mut t = StreamTranslator::new("alias-m");
        let mut out = t.feed(STREAM).unwrap();
        out.extend(t.finish().unwrap());
        let chunks = chunks_to_values(&out);
        // role chunk, two content chunks, finish chunk; stops/maps correct.
        assert_eq!(chunks.len(), 4, "{chunks:?}");
        assert_eq!(
            chunks[0]["choices"][0]["delta"],
            json!({"role": "assistant"})
        );
        assert_eq!(chunks[1]["choices"][0]["delta"]["content"], "he");
        assert_eq!(chunks[2]["choices"][0]["delta"]["content"], "y");
        assert_eq!(chunks[3]["choices"][0]["finish_reason"], "stop");
        for chunk in &chunks {
            assert_eq!(chunk["object"], "chat.completion.chunk");
            assert_eq!(chunk["model"], "alias-m");
            assert_eq!(chunk["id"], chunks[0]["id"]);
        }
        // Usage: input folds cache reads + writes; output from message_delta.
        assert_eq!((t.input_tokens, t.output_tokens), (150, 5));
        assert_eq!((t.cached_tokens, t.cache_creation_tokens), (40, 10));
    }

    #[test]
    fn stream_translation_tool_calls() {
        let raw = b"\
event: message_start
data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}

event: content_block_start
data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu1\",\"name\":\"f\"}}

event: content_block_delta
data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"x\\\":\"}}

event: content_block_delta
data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"1}\"}}

event: message_delta
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":9}}

event: message_stop
data: {\"type\":\"message_stop\"}

";
        let mut t = StreamTranslator::new("m");
        let mut out = t.feed(raw).unwrap();
        out.extend(t.finish().unwrap());
        let chunks = chunks_to_values(&out);
        // role, tool header (id+name+empty args), two argument deltas, finish.
        assert_eq!(chunks.len(), 5, "{chunks:?}");
        fn tc(c: &Value) -> &Value {
            &c["choices"][0]["delta"]["tool_calls"][0]
        }
        assert_eq!(
            chunks[1]["choices"][0]["delta"]["tool_calls"][0]["id"],
            "tu1"
        );
        assert_eq!(tc(&chunks[1])["function"]["name"], "f");
        assert_eq!(tc(&chunks[1])["function"]["arguments"], "");
        assert_eq!(tc(&chunks[1])["index"], 0); // OpenAI 0-based tool index
        assert_eq!(tc(&chunks[2])["function"]["arguments"], "{\"x\":");
        assert_eq!(tc(&chunks[3])["index"], 0);
        assert_eq!(tc(&chunks[3])["function"]["arguments"], "1}");
        assert_eq!(chunks[4]["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!((t.input_tokens, t.output_tokens), (10, 9));
    }

    #[test]
    fn stream_translation_survives_crlf_split_and_trailing_flush() {
        // CRLF framing, events split across feeds, and a final event without
        // a blank-line terminator (usage rides on it — must not be lost).
        let mut crlf_stream = Vec::with_capacity(STREAM.len() + 16);
        for &b in STREAM {
            if b == b'\n' {
                crlf_stream.push(b'\r');
            }
            crlf_stream.push(b);
        }
        assert!(crlf_stream.windows(4).any(|w| w == b"\r\n\r\n"));

        let mut t = StreamTranslator::new("m");
        let mut out = Vec::new();
        let (a, b) = crlf_stream.split_at(crlf_stream.len() / 2);
        out.extend(t.feed(a).unwrap());
        out.extend(t.feed(b).unwrap());
        out.extend(t.finish().unwrap());
        let chunks = chunks_to_values(&out);
        assert_eq!(chunks.len(), 4, "{chunks:?}");
        assert_eq!(chunks[3]["choices"][0]["finish_reason"], "stop");
        assert_eq!((t.input_tokens, t.output_tokens), (150, 5));
        // The usage chunk a client asking for include_usage receives.
        let usage = chunks_to_values(&t.usage_chunk()).remove(0);
        assert_eq!(usage["choices"], json!([]));
        assert_eq!(usage["usage"]["prompt_tokens"], 150);
        assert_eq!(usage["usage"]["prompt_tokens_details"]["cached_tokens"], 40);
    }

    #[test]
    fn zero_input_in_message_start_does_not_clobber_real_count() {
        // Some relays (z.ai) report input_tokens: 0 in message_start and the
        // real prompt counts only in message_delta.
        let raw = b"\
event: message_start
data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":0}}}

event: message_delta
data: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"input_tokens\":22,\"output_tokens\":3}}

event: message_stop
data: {\"type\":\"message_stop\"}

";
        let mut t = StreamTranslator::new("m");
        t.feed(raw).unwrap();
        t.finish().unwrap();
        assert_eq!((t.input_tokens, t.output_tokens), (22, 3));
    }

    #[test]
    fn buffered_translation_rejects_non_object_bodies() {
        assert!(translate_buffered(b"not json", "m").is_none());
        assert!(translate_buffered(b"[1,2]", "m").is_none());
        let out = translate_buffered(
            br#"{"content":[{"type":"text","text":"x"}],"usage":{}}"#,
            "m",
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["choices"][0]["message"]["content"], "x");
    }

    #[test]
    fn an_error_event_fails_the_stream() {
        let mut t = StreamTranslator::new("m");
        let head = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3}}}\n\n";
        assert!(t.feed(head).is_ok());
        let err = t
            .feed(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded, echoed prompt\"}}\n\n")
            .unwrap_err();
        // The classification, never the message.
        assert_eq!(err, "anthropic stream error: overloaded_error");
        // The same event as the last thing before EOF, no delimiter.
        let mut t = StreamTranslator::new("m");
        assert!(t.feed(head).is_ok());
        assert!(t
            .feed(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"x\"}}")
            .unwrap()
            .is_empty());
        assert_eq!(t.finish().unwrap_err(), "anthropic stream error: api_error");
        // Deltas that share a read with the error event go out first; the
        // error follows on the next call, and `finish` reports it too.
        let mut t = StreamTranslator::new("m");
        assert!(t.feed(head).is_ok());
        let out = t
            .feed(
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n\
                  event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}\n\n",
            )
            .unwrap();
        assert!(String::from_utf8_lossy(&out).contains("\"ok\""));
        assert_eq!(
            t.feed(b"").unwrap_err(),
            "anthropic stream error: overloaded_error"
        );
        let mut t = StreamTranslator::new("m");
        assert!(t.feed(head).is_ok());
        assert!(t
            .feed(
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n\
                  event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"x\"}}\n\n",
            )
            .is_ok());
        assert_eq!(t.finish().unwrap_err(), "anthropic stream error: api_error");
    }

    #[test]
    fn an_unterminated_event_is_capped() {
        let mut t = StreamTranslator::new("m");
        let chunk = vec![b'x'; 1024 * 1024];
        for _ in 0..16 {
            assert!(t.feed(&chunk).is_ok());
        }
        assert!(t.feed(b"y").unwrap_err().contains("without a delimiter"));
        // Delimited, but over the cap: refused before it is parsed.
        let mut t = StreamTranslator::new("m");
        for _ in 0..16 {
            assert!(t.feed(&chunk).is_ok());
        }
        let err = t.feed(b"y\n\n").unwrap_err();
        assert!(err.ends_with("bytes"), "{err}");
    }

    #[test]
    fn native_mode_forwards_events_verbatim_and_still_meters() {
        let mut t = StreamTranslator::native("pub-m");
        t.capture_content();
        let raw = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":4}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"lookup\",\"input\":{}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":7}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        // Split at an arbitrary byte so the buffering is exercised too.
        let (a, b) = raw.as_bytes().split_at(97);
        let mut out = t.feed(a).expect("first half");
        out.extend(t.feed(b).expect("second half"));
        out.extend(t.finish().expect("finish"));
        // Byte for byte: the thinking block, its signature and the tool
        // block go out exactly as the upstream framed them.
        assert_eq!(String::from_utf8(out).expect("utf8"), raw);
        assert_eq!(t.input_tokens, 14);
        assert_eq!(t.cached_tokens, 4);
        assert_eq!(t.output_tokens, 7);
        assert_eq!(t.finish_reason, Some("tool_calls"));
        assert_eq!(t.tool_names, vec!["lookup".to_owned()]);
        // The retained text is the text blocks alone, never the thinking.
        assert_eq!(t.captured().as_deref(), Some("ok"));
    }

    #[test]
    fn native_mode_forwards_an_error_event_then_fails() {
        let mut t = StreamTranslator::native("pub-m");
        let raw = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"secret detail\"}}\n\n";
        let out = t.feed(raw.as_bytes()).expect("the event itself goes out");
        assert_eq!(String::from_utf8(out).expect("utf8"), raw);
        let err = t.finish().expect_err("then the relay fails");
        assert_eq!(err, "anthropic stream error: overloaded_error");
    }

    #[test]
    fn native_feed_event_reframes_a_bedrock_event_as_sse() {
        let mut t = StreamTranslator::native("pub-m");
        let event = serde_json::json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": "ok"}});
        let out = t.feed_event(None, &event);
        let text = String::from_utf8(out).expect("utf8");
        assert!(
            text.starts_with("event: content_block_delta\ndata: {"),
            "{text}"
        );
        assert!(text.ends_with("}\n\n"), "{text}");
        assert!(text.contains("\"text\":\"ok\""), "{text}");
        // The chat translator on the same event (typed, as the Bedrock
        // decoder passes it) still builds an OpenAI chunk.
        let mut plain = StreamTranslator::new("pub-m");
        let chunk = plain.feed_event(Some("content_block_delta"), &event);
        let chunk = String::from_utf8(chunk).expect("utf8");
        assert!(chunk.starts_with("data: {\"id\":\"msg_"), "{chunk}");
        assert!(chunk.contains("\"content\":\"ok\""), "{chunk}");
    }

    #[test]
    fn message_helpers_read_a_native_object() {
        let payload = serde_json::json!({
            "type": "message", "model": "up-m", "stop_reason": "tool_use",
            "content": [
                {"type": "thinking", "thinking": "private", "signature": "s"},
                {"type": "text", "text": "hel"},
                {"type": "tool_use", "id": "t1", "name": "lookup", "input": {}},
                {"type": "text", "text": "lo"}
            ],
            "usage": {"input_tokens": 10, "cache_read_input_tokens": 4,
                      "cache_creation_input_tokens": 2, "output_tokens": 7}
        });
        let usage = message_usage(&payload).expect("reported");
        assert_eq!(usage.tokens_in, 16);
        assert_eq!(usage.cached_tokens, 4);
        assert_eq!(usage.cache_write_tokens, 2);
        assert_eq!(usage.tokens_out, 7);
        assert_eq!(message_tool_names(&payload), vec!["lookup".to_owned()]);
        assert_eq!(message_text(&payload).as_deref(), Some("hello"));
        assert_eq!(message_finish_reason(&payload), Some("tool_calls"));
        assert_eq!(
            message_finish_reason(&serde_json::json!({"stop_reason": "refusal"})),
            Some("content_filter")
        );
        assert_eq!(
            message_finish_reason(
                &serde_json::json!({"stop_reason": "model_context_window_exceeded"})
            ),
            Some("length")
        );
        // No usage, an empty block, or zeros: nothing reported.
        assert!(message_usage(&serde_json::json!({})).is_none());
        assert!(message_usage(&serde_json::json!({"usage": {}})).is_none());
        assert!(message_usage(
            &serde_json::json!({"usage": {"input_tokens": 0, "output_tokens": -3}})
        )
        .is_none());
        assert!(message_text(&serde_json::json!({"content": []})).is_none());
    }
}
