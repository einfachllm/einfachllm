//! OpenAI Responses API ↔ Chat Completions translation.
//!
//! A client speaking the Responses protocol (`POST /v1/responses`) is served
//! by the chat pipeline: the request is converted to the internal
//! OpenAI-compatible chat shape here, dispatched like `/v1/chat/completions`
//! (nothing bypassed, nothing duplicated), and the answer converted back —
//! buffered JSON for non-streaming, an incremental chunk→event translator for
//! streaming. This module is pure translation over `serde_json::Value`; the
//! pipeline reads usage, status and tool names from the Responses objects it
//! emits (`extract_responses_usage`, `responses_finish_reason`,
//! `responses_tool_calls` in `proxy.rs`), so those fields keep exactly the
//! upstream shapes.
//!
//! Deliberate v1 limits: `previous_response_id` is rejected (the gateway keeps
//! no conversation state), reasoning items and hosted tools (web search, file
//! search, computer use, MCP, …) are dropped — custom and grouped tools are
//! carried as functions, see [`crate::responses_tools`] — and the stream
//! never relays a `[DONE]` sentinel — a Responses stream ends with
//! `response.completed` (`response.incomplete` on a length cutoff).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use einfachllm_core::metering::to_int;

use crate::responses_tools::{input_to_arguments, origin_of, InputReader, Origin, ToolMap};

const PREVIOUS_RESPONSE_UNSUPPORTED: &str =
    "previous_response_id is not supported for this model: send the full conversation in input";

/// `<prefix>_<24 hex>`, the id shape of the Responses API.
fn short_id(prefix: &str) -> String {
    format!(
        "{prefix}_{}",
        &uuid::Uuid::new_v4().simple().to_string()[..24]
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --------------------------------------------------------------------------- //
// request: Responses → internal chat shape
// --------------------------------------------------------------------------- //

/// Flatten a string-or-parts content to plain text (`input_text`,
/// `output_text` and `text` parts count; everything else is skipped).
fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| {
                let obj = p.as_object()?;
                matches!(
                    obj.get("type").and_then(Value::as_str),
                    Some("input_text" | "output_text" | "text")
                )
                .then(|| obj.get("text").and_then(Value::as_str).unwrap_or(""))
            })
            .collect(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The `arguments` of a `function_call` item as the string Chat expects.
fn arguments_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "{}".to_owned(),
        Some(other) => other.to_string(),
    }
}

/// One Responses content part → one Chat content part, or None for a part
/// type Chat has no equivalent of (`input_file`, `refusal`, …).
fn content_part_to_chat(part: &Value) -> Option<Value> {
    let obj = part.as_object()?;
    match obj.get("type").and_then(Value::as_str)? {
        "input_text" | "output_text" | "text" => Some(json!({
            "type": "text",
            "text": obj.get("text").cloned().unwrap_or(json!("")),
        })),
        "input_image" => {
            let url = match obj.get("image_url") {
                Some(Value::String(url)) => url.clone(),
                // Tolerate the Chat-shaped nesting some clients send.
                Some(Value::Object(inner)) => inner.get("url")?.as_str()?.to_owned(),
                _ => return None,
            };
            let mut image_url = json!({"url": url});
            if let Some(detail) = obj.get("detail").filter(|d| d.is_string()) {
                image_url["detail"] = detail.clone();
            }
            Some(json!({"type": "image_url", "image_url": image_url}))
        }
        _ => None,
    }
}

/// A `message` input item → a Chat message, or None for a role Chat does not
/// know. All-text content collapses to a plain string — the most compatible
/// shape across upstreams (the same rule `messages.rs` applies).
fn message_to_chat(obj: &Map<String, Value>) -> Option<Value> {
    let role = match obj.get("role").and_then(Value::as_str) {
        Some("user") => "user",
        Some("assistant") => "assistant",
        Some("system" | "developer") => "system",
        _ => return None,
    };
    let content = match obj.get("content") {
        Some(Value::String(s)) => Value::String(s.clone()),
        Some(Value::Array(parts)) => {
            let parts: Vec<Value> = parts.iter().filter_map(content_part_to_chat).collect();
            let all_text = parts
                .iter()
                .all(|p| p.get("type").and_then(Value::as_str) == Some("text"));
            if parts.is_empty() && role == "assistant" {
                Value::Null
            } else if all_text {
                Value::String(
                    parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect(),
                )
            } else {
                Value::Array(parts)
            }
        }
        _ if role == "assistant" => Value::Null,
        _ => Value::String(String::new()),
    };
    Some(json!({"role": role, "content": content}))
}

/// Append one `input[]` item to the Chat message list. A function or custom
/// call rides the assistant message that precedes it (consecutive calls share
/// one message, like Chat's own `tool_calls` array).
fn push_input_item(messages: &mut Vec<Value>, item: &Value, tools: &ToolMap) {
    let Some(obj) = item.as_object() else {
        return;
    };
    match obj.get("type").and_then(Value::as_str) {
        None | Some("message") => {
            if let Some(message) = message_to_chat(obj) {
                messages.push(message);
            }
        }
        Some(kind @ ("function_call" | "custom_tool_call")) => {
            let custom = kind == "custom_tool_call";
            let call = json!({
                "id": obj
                    .get("call_id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map(|id| json!(id))
                    .unwrap_or_else(|| json!(short_id("call"))),
                "type": "function",
                "function": {
                    "name": tools.wire_name(&origin_of(obj, custom)),
                    "arguments": if custom {
                        input_to_arguments(obj.get("input"))
                    } else {
                        arguments_string(obj.get("arguments"))
                    },
                },
            });
            let preceding_assistant = messages
                .last_mut()
                .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"));
            match preceding_assistant {
                Some(assistant) => match assistant.get_mut("tool_calls") {
                    Some(Value::Array(calls)) => calls.push(call),
                    _ => assistant["tool_calls"] = json!([call]),
                },
                None => messages.push(json!({
                    "role": "assistant",
                    "content": Value::Null,
                    "tool_calls": [call],
                })),
            }
        }
        Some("function_call_output" | "custom_tool_call_output") => messages.push(json!({
            "role": "tool",
            "tool_call_id": obj.get("call_id").cloned().unwrap_or(json!("")),
            "content": text_of(obj.get("output").unwrap_or(&Value::Null)),
        })),
        // `reasoning`, hosted-tool calls and their outputs, and anything
        // else the chat shape cannot carry.
        _ => {}
    }
}

/// Responses `tool_choice` → Chat `tool_choice`, or None for a hosted-tool
/// choice (`{"type":"web_search_preview"}`, …) with no Chat equivalent.
fn tool_choice_to_chat(choice: Option<&Value>, tools: &ToolMap) -> Option<Value> {
    match choice? {
        Value::String(s) if matches!(s.as_str(), "auto" | "none" | "required") => Some(json!(s)),
        Value::Object(obj) => {
            let custom = match obj.get("type").and_then(Value::as_str)? {
                "function" => false,
                "custom" => true,
                _ => return None,
            };
            let origin = origin_of(obj, custom);
            (!origin.name.is_empty()).then(
                || json!({"type": "function", "function": {"name": tools.wire_name(&origin)}}),
            )
        }
        _ => None,
    }
}

/// Responses `text.format` → Chat `response_format`, or None for plain text.
fn response_format(text: Option<&Value>) -> Option<Value> {
    let format = text?.get("format")?.as_object()?;
    match format.get("type").and_then(Value::as_str)? {
        "json_object" => Some(json!({"type": "json_object"})),
        "json_schema" => {
            let mut schema = Map::new();
            schema.insert(
                "name".into(),
                format.get("name").cloned().unwrap_or(json!("response")),
            );
            for field in ["description", "schema", "strict"] {
                if let Some(value) = format.get(field).filter(|v| !v.is_null()) {
                    schema.insert(field.into(), value.clone());
                }
            }
            Some(json!({"type": "json_schema", "json_schema": schema}))
        }
        _ => None,
    }
}

/// Convert a Responses request to the internal Chat shape. The public model
/// name passes through untouched — allowlists, entitlement and routing all
/// key on it downstream. `stream_options` is deliberately not injected; the
/// pipeline adds it itself.
pub fn responses_body_to_chat(body: &Value) -> Result<Value, String> {
    let empty = Map::new();
    let obj = body.as_object().unwrap_or(&empty);
    if obj
        .get("previous_response_id")
        .is_some_and(|v| !v.is_null())
    {
        return Err(PREVIOUS_RESPONSE_UNSUPPORTED.to_owned());
    }

    let tools = ToolMap::of(body);
    let mut messages = Vec::new();
    if let Some(instructions) = obj
        .get("instructions")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        messages.push(json!({"role": "system", "content": instructions}));
    }
    match obj.get("input") {
        Some(Value::String(text)) => messages.push(json!({"role": "user", "content": text})),
        Some(Value::Array(items)) => {
            for item in items {
                push_input_item(&mut messages, item, &tools);
            }
        }
        _ => {}
    }

    let mut out = Map::new();
    if let Some(model) = obj.get("model") {
        out.insert("model".into(), model.clone());
    }
    out.insert("messages".into(), Value::Array(messages));
    for field in [
        "stream",
        "temperature",
        "top_p",
        "user",
        "parallel_tool_calls",
        "stop",
    ] {
        if let Some(value) = obj.get(field).filter(|v| !v.is_null()) {
            out.insert(field.into(), value.clone());
        }
    }
    if let Some(max) = obj.get("max_output_tokens").filter(|v| !v.is_null()) {
        out.insert("max_completion_tokens".into(), max.clone());
    }
    if !tools.functions.is_empty() {
        let choice = tool_choice_to_chat(obj.get("tool_choice"), &tools);
        out.insert("tools".into(), Value::Array(tools.functions));
        if let Some(choice) = choice {
            out.insert("tool_choice".into(), choice);
        }
    }
    if let Some(effort) = obj
        .get("reasoning")
        .and_then(|r| r.get("effort"))
        .filter(|e| e.is_string())
    {
        out.insert("reasoning_effort".into(), effort.clone());
    }
    if let Some(format) = response_format(obj.get("text")) {
        out.insert("response_format".into(), format);
    }
    // `metadata`, `store`, `include`, `truncation`, `background`,
    // `service_tier`, `prompt_cache_key`, `safety_identifier`: no chat
    // equivalent, dropped.
    Ok(Value::Object(out))
}

// --------------------------------------------------------------------------- //
// response: internal chat shape → Responses
// --------------------------------------------------------------------------- //

/// Chat `usage` → Responses `usage`, in the shape `extract_responses_usage`
/// reads (`input_tokens_details.cached_tokens`,
/// `output_tokens_details.reasoning_tokens`).
fn usage_to_responses(usage: &Value) -> Value {
    let input = to_int(usage.get("prompt_tokens")).max(0);
    let output = to_int(usage.get("completion_tokens")).max(0);
    let total = match usage.get("total_tokens") {
        Some(t) if !t.is_null() => to_int(Some(t)).max(0),
        _ => input.saturating_add(output),
    };
    json!({
        "input_tokens": input,
        "output_tokens": output,
        "total_tokens": total,
        "input_tokens_details": {
            "cached_tokens": to_int(
                usage.get("prompt_tokens_details").and_then(|d| d.get("cached_tokens")),
            ),
        },
        "output_tokens_details": {
            "reasoning_tokens": to_int(
                usage.get("completion_tokens_details").and_then(|d| d.get("reasoning_tokens")),
            ),
        },
    })
}

/// A Chat `usage` worth translating: an object with at least one field (an
/// empty object is not a metering source, cf. `truthy_usage`).
fn usage_of(chat: &Value) -> Option<Value> {
    chat.get("usage")
        .filter(|u| u.as_object().is_some_and(|m| !m.is_empty()))
        .map(usage_to_responses)
}

/// Chat `finish_reason` → Responses `(status, incomplete_details.reason)`.
fn status_of(finish_reason: Option<&str>) -> (&'static str, Option<&'static str>) {
    match finish_reason {
        Some("length") => ("incomplete", Some("max_output_tokens")),
        // Output cut off by the upstream's safety filtering: not a completed
        // answer, whatever text arrived before the cut.
        Some("content_filter") => ("incomplete", Some("content_filter")),
        _ => ("completed", None),
    }
}

/// The status an output item carries: an item of an incomplete response
/// was cut off too, and a client inspecting items must see that.
fn item_status(response_status: &str) -> &'static str {
    if response_status == "incomplete" {
        "incomplete"
    } else {
        "completed"
    }
}

fn output_text_part(text: &str) -> Value {
    json!({"type": "output_text", "text": text, "annotations": []})
}

fn message_item(id: &str, text: &str, status: &str) -> Value {
    json!({
        "type": "message",
        "id": id,
        "status": status,
        "role": "assistant",
        "content": [output_text_part(text)],
    })
}

/// The call item for a tool, in the form the client declared it. `payload` is
/// a function's arguments or a custom tool's input.
fn call_item(id: &str, call_id: &str, tool: &Origin, payload: &str, status: &str) -> Value {
    let (kind, field) = if tool.custom {
        ("custom_tool_call", "input")
    } else {
        ("function_call", "arguments")
    };
    let mut item = json!({
        "type": kind,
        "id": id,
        "call_id": call_id,
        "name": tool.name,
    });
    item[field] = json!(payload);
    item["status"] = json!(status);
    if let Some(namespace) = &tool.namespace {
        item["namespace"] = json!(namespace);
    }
    item
}

/// The id prefix of a tool's call item.
fn call_prefix(tool: &Origin) -> &'static str {
    if tool.custom {
        "ctc"
    } else {
        "fc"
    }
}

/// Apply the optional `store` / `previous_response_id` fields a
/// gateway-stateful response reports (absent on the stateless translation).
fn apply_state_fields(response: &mut Value, store: Option<bool>, previous: Option<&str>) {
    if let Some(store) = store {
        response["store"] = json!(store);
    }
    if let Some(previous) = previous {
        response["previous_response_id"] = json!(previous);
    }
}

/// The Responses response object shared by the buffered answer and the
/// stream's lifecycle events. `usage` is omitted (not nulled) when absent,
/// so the pipeline falls back to its estimate.
fn response_object(
    id: &str,
    created_at: u64,
    model: &str,
    status: &str,
    output: Vec<Value>,
    usage: Option<Value>,
    incomplete_reason: Option<&str>,
) -> Value {
    let mut out = json!({
        "id": id,
        "object": "response",
        "created_at": created_at,
        "status": status,
        "model": model,
        "output": output,
    });
    if let Some(usage) = usage {
        out["usage"] = usage;
    }
    out["incomplete_details"] = incomplete_reason
        .map(|reason| json!({"reason": reason}))
        .unwrap_or(Value::Null);
    out["error"] = Value::Null;
    out
}

/// The model name a Responses object reports: the one the client asked for,
/// or the upstream's when the caller passed none.
fn reported_model(chat: &Value, requested_model: &str) -> String {
    if requested_model.is_empty() {
        chat.get("model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    } else {
        requested_model.to_owned()
    }
}

/// Convert a buffered Chat completion to a Responses object. `tools` is the
/// request's, so each call is reported as the tool the client declared.
pub fn chat_response_to_responses(chat: &Value, requested_model: &str, tools: &ToolMap) -> Value {
    let choice = chat
        .get("choices")
        .and_then(|c| c.get(0))
        .cloned()
        .unwrap_or(Value::Object(Default::default()));
    let message = choice.get("message").cloned().unwrap_or_default();
    let (status, reason) = status_of(choice.get("finish_reason").and_then(Value::as_str));
    let items = item_status(status);
    let mut output = Vec::new();
    if let Some(content) = message.get("content").and_then(Value::as_str) {
        if !content.is_empty() {
            output.push(message_item(&short_id("msg"), content, items));
        }
    }
    for tc in message
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(obj) = tc.as_object() else {
            continue;
        };
        let function = obj.get("function").cloned().unwrap_or_default();
        let call_id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|i| !i.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| short_id("call"));
        let tool = tools.origin(function.get("name").and_then(Value::as_str).unwrap_or(""));
        let arguments = arguments_string(function.get("arguments"));
        let payload = if tool.custom {
            InputReader::default().finish(&arguments)
        } else {
            arguments
        };
        output.push(call_item(
            &short_id(call_prefix(&tool)),
            &call_id,
            &tool,
            &payload,
            items,
        ));
    }
    response_object(
        &short_id("resp"),
        now_secs(),
        &reported_model(chat, requested_model),
        status,
        output,
        usage_of(chat),
        reason,
    )
}

// --------------------------------------------------------------------------- //
// streaming translation
// --------------------------------------------------------------------------- //

/// The message item a stream is currently filling with text. A tool call
/// starting closes it (Chat streams its text before its tool calls); text
/// arriving after tool calls opens a new one.
struct OpenText {
    index: usize,
    id: String,
    text: String,
}

/// A tool-call item still accumulating arguments. Chat may stream
/// several tool calls at once — fragments for indexes 0, 1 and 2 in one
/// chunk, or alternating between chunks — so every tool item stays open
/// until the stream ends and is closed then, in output order. Closing one
/// as soon as another started would drop the fragments that follow for it
/// and emit truncated, often invalid, JSON arguments.
struct OpenTool {
    index: usize,
    call_id: String,
    arguments: String,
    /// The item as announced. `None` until the function's name has arrived:
    /// it decides which kind of item this is.
    item: Option<OpenCall>,
}

struct OpenCall {
    id: String,
    tool: Origin,
    /// A custom tool's input, read out of the arguments.
    input: InputReader,
}

/// Hard ceiling on total text + tool-argument bytes accumulated in memory
/// by `ResponsesStreamTranslator` to build the terminal `response.completed`
/// object. Past this the stream fails cleanly rather than growing unboundedly.
const MAX_TRANSLATED_BYTES: usize = 16 * 1024 * 1024;

/// Incrementally translate a Chat SSE chunk stream into Responses events:
/// `response.created` … `response.completed`. Consumes the relayed bytes
/// exactly like `MessagesStreamTranslator` (split anywhere, CRLF-tolerant,
/// the trailing usage-only chunk and the `[DONE]` sentinel handled).
pub struct ResponsesStreamTranslator {
    model: String,
    id: String,
    created_at: u64,
    buf: Vec<u8>,
    started: bool,
    done: bool,
    /// True only on a failure/cap-exceeded abort (not on a normal `[DONE]`):
    /// `StreamRewriter::finished()` returns this so `translate_stream` drains
    /// the inner relay to EOF and settles `successful_rpm` and half-open
    /// health trials as complete.
    aborted: bool,
    sequence: u64,
    /// Total text + tool-argument bytes retained so far across all items.
    accumulated_bytes: usize,
    /// Every output item by `output_index`: `None` while it is still open
    /// (its slot is taken when it is added, so later items keep their
    /// index), the completed item once closed.
    output: Vec<Option<Value>>,
    /// Set when gateway-held response state is in play: the `store` value
    /// reported in the response object.
    store: Option<bool>,
    /// The `previous_response_id` this turn continued, echoed on the object.
    previous_response_id: Option<String>,
    /// The message item still taking text deltas.
    open_text: Option<OpenText>,
    /// Message items that take no more text (a tool call started after
    /// them) but are not closed yet: like every item, they close when the
    /// stream ends, with the status the finish reason decides last — a
    /// text item closed as `completed` the moment a tool call started would
    /// contradict a cut-off response.
    sealed_texts: Vec<OpenText>,
    /// Chat tool index → the still-open function_call item.
    open_tools: HashMap<i64, OpenTool>,
    finish: Option<String>,
    usage: Option<Value>,
    /// The request's tools: what the function names stand for.
    tools: ToolMap,
}

impl crate::sse::StreamRewriter for ResponsesStreamTranslator {
    fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        ResponsesStreamTranslator::feed(self, raw)
    }

    fn finalize(&mut self) -> Vec<u8> {
        ResponsesStreamTranslator::finalize(self)
    }

    fn finished(&self) -> bool {
        self.aborted
    }

    fn abort(&mut self, message: &str) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        self.fail("upstream_error", message)
    }
}

/// The `(code, message)` of a chat-compatible upstream's in-band error
/// object (`{"error": {"type"|"code", "message"}}`, or a bare string): the
/// classification under `type` or `code`, `upstream_error` when it carries
/// neither, and the message as the upstream wrote it — the client's answer,
/// as the chat relay forwards it verbatim; never logged.
pub(crate) fn error_parts(error: &Value) -> (String, String) {
    match error {
        Value::String(message) => ("upstream_error".to_owned(), message.clone()),
        Value::Object(fields) => {
            let code = fields
                .get("code")
                .or_else(|| fields.get("type"))
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .unwrap_or("upstream_error")
                .to_owned();
            let message = fields
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream stream failed")
                .to_owned();
            (code, message)
        }
        _ => (
            "upstream_error".to_owned(),
            "upstream stream failed".to_owned(),
        ),
    }
}

impl ResponsesStreamTranslator {
    pub fn new(model: &str) -> Self {
        Self {
            model: model.to_owned(),
            id: short_id("resp"),
            created_at: now_secs(),
            buf: Vec::new(),
            started: false,
            done: false,
            aborted: false,
            sequence: 0,
            accumulated_bytes: 0,
            store: None,
            previous_response_id: None,
            output: Vec::new(),
            open_text: None,
            sealed_texts: Vec::new(),
            open_tools: HashMap::new(),
            finish: None,
            usage: None,
            tools: ToolMap::default(),
        }
    }

    /// Report each call as the tool the client declared.
    pub fn with_tools(mut self, tools: ToolMap) -> Self {
        self.tools = tools;
        self
    }

    /// Report the gateway-state fields on every response object this stream
    /// emits.
    pub fn with_state(mut self, store: bool, previous_response_id: Option<&str>) -> Self {
        self.store = Some(store);
        self.previous_response_id = previous_response_id.map(str::to_owned);
        self
    }

    /// The completed items so far, in output order (an open item's slot is
    /// skipped: `response.completed` reports it once closed).
    fn completed_output(&self) -> Vec<Value> {
        self.output.iter().flatten().cloned().collect()
    }

    /// One SSE event; every data object leads with `type` and the next
    /// `sequence_number`, then the event's own fields.
    fn emit(&mut self, event_type: &str, fields: Value) -> Vec<u8> {
        let mut data = Map::new();
        data.insert("type".into(), json!(event_type));
        data.insert("sequence_number".into(), json!(self.sequence));
        self.sequence += 1;
        if let Value::Object(fields) = fields {
            data.extend(fields);
        }
        format!("event: {event_type}\ndata: {}\n\n", Value::Object(data)).into_bytes()
    }

    fn start(&mut self) -> Vec<u8> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        let mut response = response_object(
            &self.id,
            self.created_at,
            &self.model,
            "in_progress",
            Vec::new(),
            None,
            None,
        );
        apply_state_fields(
            &mut response,
            self.store,
            self.previous_response_id.as_deref(),
        );
        let mut out = self.emit("response.created", json!({"response": response}));
        out.extend(self.emit("response.in_progress", json!({"response": response})));
        out
    }

    fn close_text(&mut self, text: OpenText, status: &str) -> Vec<u8> {
        let OpenText { index, id, text } = text;
        let mut out = Vec::new();
        out.extend(self.emit(
            "response.output_text.done",
            json!({"item_id": id, "output_index": index, "content_index": 0, "text": text}),
        ));
        out.extend(self.emit(
            "response.content_part.done",
            json!({
                "item_id": id,
                "output_index": index,
                "content_index": 0,
                "part": output_text_part(&text),
            }),
        ));
        let item = message_item(&id, &text, status);
        out.extend(self.emit(
            "response.output_item.done",
            json!({"output_index": index, "item": item}),
        ));
        self.output[index] = Some(item);
        out
    }

    fn close_tool(&mut self, tool: OpenTool, status: &str) -> Vec<u8> {
        let mut tool = tool;
        // A call the upstream never named is still reported.
        let mut out = self.announce_tool(&mut tool, "");
        let OpenTool {
            index,
            call_id,
            arguments,
            item,
        } = tool;
        let OpenCall { id, tool, input } = item.expect("announced above");
        let payload = if tool.custom {
            // Input the reader could not hand out as it came is one delta.
            let streamed = input.started();
            let input = input.finish(&arguments);
            if !streamed && !input.is_empty() {
                out.extend(self.emit(
                    "response.custom_tool_call_input.delta",
                    json!({"item_id": id, "output_index": index, "delta": input}),
                ));
            }
            out.extend(self.emit(
                "response.custom_tool_call_input.done",
                json!({"item_id": id, "output_index": index, "input": input}),
            ));
            input
        } else {
            out.extend(self.emit(
                "response.function_call_arguments.done",
                json!({"item_id": id, "output_index": index, "arguments": arguments}),
            ));
            arguments
        };
        let item = call_item(&id, &call_id, &tool, &payload, status);
        out.extend(self.emit(
            "response.output_item.done",
            json!({"output_index": index, "item": item}),
        ));
        self.output[index] = Some(item);
        out
    }

    /// Close every item once the stream ends — the message items, sealed or
    /// still open, and the tool items — in output order, so the `done`
    /// events read like the `added` ones did. Nothing closes earlier:
    /// `status` is the response's, which the finish reason decides last,
    /// and an item that was open when a cut-off stream ended was cut off
    /// with it.
    fn close_all(&mut self, status: &str) -> Vec<u8> {
        enum Open {
            Text(OpenText),
            Tool(OpenTool),
        }
        let mut items: Vec<(usize, Open)> = Vec::new();
        items.extend(
            self.sealed_texts
                .drain(..)
                .map(|text| (text.index, Open::Text(text))),
        );
        if let Some(text) = self.open_text.take() {
            items.push((text.index, Open::Text(text)));
        }
        items.extend(
            self.open_tools
                .drain()
                .map(|(_, tool)| (tool.index, Open::Tool(tool))),
        );
        items.sort_by_key(|(index, _)| *index);
        let mut out = Vec::new();
        for (_, item) in items {
            match item {
                Open::Text(text) => out.extend(self.close_text(text, status)),
                Open::Tool(tool) => out.extend(self.close_tool(tool, status)),
            }
        }
        out
    }

    fn text_delta(&mut self, delta: &str) -> Vec<u8> {
        if self.accumulated_bytes.saturating_add(delta.len()) > MAX_TRANSLATED_BYTES {
            return self.fail(
                "upstream_error",
                &format!("upstream response exceeded the translation cap of {MAX_TRANSLATED_BYTES} bytes"),
            );
        }
        let mut out = Vec::new();
        if self.open_text.is_none() {
            let index = self.output.len();
            self.output.push(None);
            let id = short_id("msg");
            out.extend(self.emit(
                "response.output_item.added",
                json!({"output_index": index, "item": message_item(&id, "", "in_progress")}),
            ));
            out.extend(self.emit(
                "response.content_part.added",
                json!({
                    "item_id": id,
                    "output_index": index,
                    "content_index": 0,
                    "part": output_text_part(""),
                }),
            ));
            self.open_text = Some(OpenText {
                index,
                id,
                text: String::new(),
            });
        }
        let Some(OpenText { index, id, text }) = &mut self.open_text else {
            unreachable!("opened above");
        };
        text.push_str(delta);
        self.accumulated_bytes += delta.len();
        let (index, id) = (*index, id.clone());
        out.extend(self.emit(
            "response.output_text.delta",
            json!({"item_id": id, "output_index": index, "content_index": 0, "delta": delta}),
        ));
        out
    }

    /// Open the item of a call whose function name is now known, with the
    /// arguments that arrived before the name.
    fn announce_tool(&mut self, open: &mut OpenTool, function: &str) -> Vec<u8> {
        if open.item.is_some() {
            return Vec::new();
        }
        let tool = self.tools.origin(function);
        let id = short_id(call_prefix(&tool));
        let mut out = self.emit(
            "response.output_item.added",
            json!({
                "output_index": open.index,
                "item": call_item(&id, &open.call_id, &tool, "", "in_progress"),
            }),
        );
        open.item = Some(OpenCall {
            id,
            tool,
            input: InputReader::default(),
        });
        let early = open.arguments.clone();
        out.extend(self.arguments_delta(open, &early));
        out
    }

    /// The delta event for `fragment`, already appended to the arguments.
    fn arguments_delta(&mut self, open: &mut OpenTool, fragment: &str) -> Vec<u8> {
        let Some(call) = &mut open.item else {
            return Vec::new();
        };
        let (event, delta) = if call.tool.custom {
            (
                "response.custom_tool_call_input.delta",
                call.input.read(&open.arguments),
            )
        } else {
            (
                "response.function_call_arguments.delta",
                fragment.to_owned(),
            )
        };
        if delta.is_empty() {
            return Vec::new();
        }
        let id = call.id.clone();
        self.emit(
            event,
            json!({"item_id": id, "output_index": open.index, "delta": delta}),
        )
    }

    fn tool_delta(&mut self, tc: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        let chat_index = tc.get("index").and_then(Value::as_i64).unwrap_or(0);
        let function = tc.get("function").cloned().unwrap_or_default();
        let fragment_name = function.get("name").and_then(Value::as_str).unwrap_or("");
        if let Some(fragment) = function
            .get("arguments")
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
        {
            if self.accumulated_bytes.saturating_add(fragment.len()) > MAX_TRANSLATED_BYTES {
                return self.fail(
                    "upstream_error",
                    &format!("upstream response exceeded the translation cap of {MAX_TRANSLATED_BYTES} bytes"),
                );
            }
        }
        let mut open = match self.open_tools.remove(&chat_index) {
            Some(open) => open,
            None => {
                // Text before the tool calls takes no more deltas once they
                // start (text after them opens a new message), but its item
                // closes with the stream, under the response's status.
                if let Some(text) = self.open_text.take() {
                    self.sealed_texts.push(text);
                }
                let index = self.output.len();
                self.output.push(None);
                let call_id = tc
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|i| !i.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| short_id("call"));
                OpenTool {
                    index,
                    call_id,
                    arguments: String::new(),
                    item: None,
                }
            }
        };
        if !fragment_name.is_empty() {
            out.extend(self.announce_tool(&mut open, fragment_name));
        }
        if let Some(fragment) = function
            .get("arguments")
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
        {
            open.arguments.push_str(fragment);
            self.accumulated_bytes += fragment.len();
            out.extend(self.arguments_delta(&mut open, fragment));
        }
        self.open_tools.insert(chat_index, open);
        out
    }

    /// The stream has failed: the items still open close as `incomplete`,
    /// `response.failed` carries the object with its `error`, and the
    /// Responses `error` event follows for a client that dispatches on it.
    /// Nothing is translated after this.
    fn fail(&mut self, code: &str, message: &str) -> Vec<u8> {
        self.aborted = true;
        let mut out = self.start();
        out.extend(self.close_all("incomplete"));
        let mut response = response_object(
            &self.id,
            self.created_at,
            &self.model,
            "failed",
            self.completed_output(),
            self.usage.as_ref().map(usage_to_responses),
            None,
        );
        apply_state_fields(
            &mut response,
            self.store,
            self.previous_response_id.as_deref(),
        );
        response["error"] = json!({"code": code, "message": message});
        out.extend(self.emit("response.failed", json!({"response": response})));
        out.extend(self.emit(
            "error",
            json!({"code": code, "message": message, "param": Value::Null}),
        ));
        self.done = true;
        out
    }

    fn handle(&mut self, data: &str) -> Vec<u8> {
        if data.trim() == "[DONE]" {
            return self.finalize();
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            return Vec::new();
        };
        if !chunk.is_object() {
            return Vec::new();
        }
        // A chat-compatible upstream's in-band error object, on a stream
        // that answered 200: the failure, not a chunk to skip on the way to
        // a fabricated `response.completed`.
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            let (code, message) = error_parts(error);
            return self.fail(&code, &message);
        }
        let mut out = self.start();
        if let Some(usage) = chunk
            .get("usage")
            .filter(|u| u.as_object().is_some_and(|m| !m.is_empty()))
        {
            self.usage = Some(usage.clone());
        }
        // The trailing usage-only chunk has `choices: []`: no delta, no
        // finish, just the usage captured above.
        let choice = chunk
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or(Value::Object(Default::default()));
        let delta = choice.get("delta").cloned().unwrap_or_default();
        if let Some(content) = delta.get("content").and_then(Value::as_str) {
            if !content.is_empty() {
                out.extend(self.text_delta(content));
                if self.done {
                    return out;
                }
            }
        }
        for tc in delta
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if tc.is_object() {
                out.extend(self.tool_delta(tc));
                if self.done {
                    return out;
                }
            }
        }
        if let Some(finish) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish = Some(finish.to_owned());
        }
        out
    }

    /// The closing events for a stream that ended: the open items' `done`
    /// events, then `response.completed` with the full object. Idempotent.
    pub fn finalize(&mut self) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        let mut out = Vec::new();
        // A final event the upstream closed on without its blank-line
        // delimiter is still in the buffer: read now, or its last fragment,
        // finish reason or usage would be lost and the object below built
        // from the events before it. A trailing `[DONE]` finalizes from
        // inside `handle`, so the sentinel is not closed twice.
        let tail = std::mem::take(&mut self.buf);
        if !tail.iter().all(u8::is_ascii_whitespace) {
            out.extend(self.handle_block(&tail));
            if self.done {
                return out;
            }
        }
        self.done = true;
        out.extend(self.start());
        let (status, reason) = status_of(self.finish.as_deref());
        out.extend(self.close_all(item_status(status)));
        let mut response = response_object(
            &self.id,
            self.created_at,
            &self.model,
            status,
            self.completed_output(),
            self.usage.as_ref().map(usage_to_responses),
            reason,
        );
        apply_state_fields(
            &mut response,
            self.store,
            self.previous_response_id.as_deref(),
        );
        // A length cutoff is the Responses `response.incomplete` event,
        // which is what a client dispatching on the terminal event type
        // waits for; everything else completed.
        let terminal = if status == "incomplete" {
            "response.incomplete"
        } else {
            "response.completed"
        };
        out.extend(self.emit(terminal, json!({"response": response})));
        out
    }

    /// Feed raw relayed bytes as they arrive; returns the events that became
    /// complete.
    pub fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        if self.done {
            // Nothing after the end is translated, and nothing is kept.
            return Vec::new();
        }
        let mut out = Vec::new();
        self.buf.extend_from_slice(raw);
        // CRLF-normalized like the Messages translator: the inner relay
        // forwards upstream framing verbatim, so a CRLF upstream would
        // otherwise never hit the delimiter.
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
                "upstream_error",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::StreamRewriter;

    #[test]
    fn request_translation_maps_every_field() {
        let body = json!({
            "model": "bench-model",
            "instructions": "be brief",
            "input": [
                {"role": "user", "content": "hi"},
                {"type": "message", "role": "developer", "content": [
                    {"type": "input_text", "text": "dev note"},
                ]},
                {"type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": "look at this"},
                    {"type": "input_image", "image_url": "data:image/png;base64,AAAA", "detail": "low"},
                    {"type": "input_file", "file_id": "f1"},
                ]},
                {"type": "reasoning", "id": "rs_1", "summary": []},
                {"type": "message", "role": "assistant", "content": [
                    {"type": "output_text", "text": "let me ", "annotations": []},
                    {"type": "output_text", "text": "check", "annotations": []},
                ]},
                {"type": "function_call", "call_id": "call_1", "name": "lookup", "arguments": "{\"q\":\"x\"}"},
                {"type": "function_call", "call_id": "call_2", "name": "lookup", "arguments": "{\"q\":\"y\"}"},
                {"type": "function_call_output", "call_id": "call_1", "output": "result one"},
                {"type": "function_call_output", "call_id": "call_2", "output": [
                    {"type": "input_text", "text": "result "}, {"type": "input_text", "text": "two"},
                ]},
                {"type": "function_call", "call_id": "call_3", "name": "lookup", "arguments": "{}"},
                {"type": "web_search_call", "id": "ws_1", "status": "completed"},
            ],
            "tools": [
                {"type": "function", "name": "lookup", "description": "d",
                 "parameters": {"type": "object", "properties": {}}, "strict": true},
                {"type": "web_search_preview"},
                {"type": "mcp", "server_label": "x"},
            ],
            "tool_choice": {"type": "function", "name": "lookup"},
            "max_output_tokens": 512,
            "temperature": 0.2,
            "top_p": 0.9,
            "stream": true,
            "user": "u-9",
            "parallel_tool_calls": false,
            "stop": ["END"],
            "metadata": {"trace": "t"},
            "reasoning": {"effort": "low"},
            "text": {"format": {"type": "json_schema", "name": "answer",
                                "schema": {"type": "object"}, "strict": true}},
            "store": false,
            "include": ["reasoning.encrypted_content"],
            "truncation": "auto",
            "background": false,
            "service_tier": "default",
            "prompt_cache_key": "k",
            "safety_identifier": "s",
        });
        let out = responses_body_to_chat(&body).unwrap();
        assert_eq!(
            out,
            json!({
                "model": "bench-model",
                "messages": [
                    {"role": "system", "content": "be brief"},
                    {"role": "user", "content": "hi"},
                    {"role": "system", "content": "dev note"},
                    {"role": "user", "content": [
                        {"type": "text", "text": "look at this"},
                        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA", "detail": "low"}},
                    ]},
                    {"role": "assistant", "content": "let me check", "tool_calls": [
                        {"id": "call_1", "type": "function",
                         "function": {"name": "lookup", "arguments": "{\"q\":\"x\"}"}},
                        {"id": "call_2", "type": "function",
                         "function": {"name": "lookup", "arguments": "{\"q\":\"y\"}"}},
                    ]},
                    {"role": "tool", "tool_call_id": "call_1", "content": "result one"},
                    {"role": "tool", "tool_call_id": "call_2", "content": "result two"},
                    {"role": "assistant", "content": null, "tool_calls": [
                        {"id": "call_3", "type": "function",
                         "function": {"name": "lookup", "arguments": "{}"}},
                    ]},
                ],
                "stream": true,
                "temperature": 0.2,
                "top_p": 0.9,
                "user": "u-9",
                "parallel_tool_calls": false,
                "stop": ["END"],
                "max_completion_tokens": 512,
                "tools": [{"type": "function", "function": {
                    "name": "lookup", "description": "d",
                    "parameters": {"type": "object", "properties": {}}, "strict": true}}],
                "tool_choice": {"type": "function", "function": {"name": "lookup"}},
                "reasoning_effort": "low",
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "answer", "schema": {"type": "object"}, "strict": true}},
            })
        );
        assert!(out.get("stream_options").is_none());
    }

    #[test]
    fn string_input_and_plain_formats() {
        let out = responses_body_to_chat(&json!({
            "model": "m",
            "input": "hello",
            "tool_choice": "required",
            "tools": [{"type": "function", "name": "f"}],
            "text": {"format": {"type": "json_object"}},
        }))
        .unwrap();
        assert_eq!(
            out["messages"],
            json!([{"role": "user", "content": "hello"}])
        );
        assert_eq!(out["tool_choice"], "required");
        assert_eq!(
            out["tools"],
            json!([{"type": "function", "function": {"name": "f"}}])
        );
        assert_eq!(out["response_format"], json!({"type": "json_object"}));

        // Plain text format and hosted-tool choice: nothing to carry.
        let out = responses_body_to_chat(&json!({
            "model": "m",
            "input": "hello",
            "tools": [{"type": "web_search_preview"}],
            "tool_choice": {"type": "web_search_preview"},
            "text": {"format": {"type": "text"}},
        }))
        .unwrap();
        assert!(out.get("tools").is_none());
        assert!(out.get("tool_choice").is_none());
        assert!(out.get("response_format").is_none());
    }

    #[test]
    fn previous_response_id_is_rejected() {
        let err = responses_body_to_chat(&json!({
            "model": "m", "input": "hi", "previous_response_id": "resp_abc",
        }))
        .unwrap_err();
        assert_eq!(err, PREVIOUS_RESPONSE_UNSUPPORTED);
        // An explicit null is the SDK's "unset".
        assert!(responses_body_to_chat(&json!({
            "model": "m", "input": "hi", "previous_response_id": null,
        }))
        .is_ok());
    }

    fn is_id(value: &Value, prefix: &str) -> bool {
        value.as_str().is_some_and(|s| {
            s.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('_'))
                .is_some_and(|hex| hex.len() == 24 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        })
    }

    #[test]
    fn buffered_response_with_text_tool_call_and_usage() {
        let chat = json!({
            "id": "chatcmpl-1",
            "model": "up",
            "choices": [{"message": {"role": "assistant", "content": "answer", "tool_calls": [
                {"id": "call_9", "type": "function",
                 "function": {"name": "lookup", "arguments": "{\"q\": \"x\"}"}}]},
                "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 8, "total_tokens": 28,
                      "prompt_tokens_details": {"cached_tokens": 5},
                      "completion_tokens_details": {"reasoning_tokens": 2}},
        });
        let out = chat_response_to_responses(&chat, "bench-model", &ToolMap::default());
        assert!(is_id(&out["id"], "resp"), "{}", out["id"]);
        assert_eq!(out["object"], "response");
        assert!(out["created_at"].as_u64().unwrap() > 0);
        assert_eq!(out["status"], "completed");
        assert_eq!(out["model"], "bench-model");
        assert_eq!(out["incomplete_details"], Value::Null);
        assert_eq!(out["error"], Value::Null);
        let output = out["output"].as_array().unwrap();
        assert_eq!(output.len(), 2);
        assert!(is_id(&output[0]["id"], "msg"));
        assert_eq!(output[0]["type"], "message");
        assert_eq!(output[0]["status"], "completed");
        assert_eq!(output[0]["role"], "assistant");
        assert_eq!(
            output[0]["content"],
            json!([{"type": "output_text", "text": "answer", "annotations": []}])
        );
        assert!(is_id(&output[1]["id"], "fc"));
        assert_eq!(output[1]["type"], "function_call");
        assert_eq!(output[1]["call_id"], "call_9");
        assert_eq!(output[1]["name"], "lookup");
        assert_eq!(output[1]["arguments"], "{\"q\": \"x\"}");
        assert_eq!(output[1]["status"], "completed");
        assert_eq!(
            out["usage"],
            json!({
                "input_tokens": 20, "output_tokens": 8, "total_tokens": 28,
                "input_tokens_details": {"cached_tokens": 5},
                "output_tokens_details": {"reasoning_tokens": 2},
            })
        );

        // No usage object at all: the field is omitted so the pipeline
        // bills its estimate; the upstream model fills an empty request.
        let out = chat_response_to_responses(
            &json!({"model": "up", "choices": [{"message": {"content": "x"}, "finish_reason": "stop"}]}),
            "",
            &ToolMap::default(),
        );
        assert!(out.get("usage").is_none());
        assert_eq!(out["model"], "up");
    }

    #[test]
    fn buffered_length_finish_is_incomplete() {
        let out = chat_response_to_responses(
            &json!({
                "choices": [{"message": {"content": "trunc"}, "finish_reason": "length"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2},
            }),
            "m",
            &ToolMap::default(),
        );
        assert_eq!(out["status"], "incomplete");
        assert_eq!(
            out["incomplete_details"],
            json!({"reason": "max_output_tokens"})
        );
        // The cut-off item says so too.
        assert_eq!(out["output"][0]["status"], "incomplete");
        assert_eq!(out["usage"]["total_tokens"], 3);
        assert_eq!(out["usage"]["input_tokens_details"]["cached_tokens"], 0);
        // A safety cut is incomplete as well, with its own reason.
        let filtered = chat_response_to_responses(
            &json!({"choices": [{"message": {"content": "par"}, "finish_reason": "content_filter"}]}),
            "m",
            &ToolMap::default(),
        );
        assert_eq!(filtered["status"], "incomplete");
        assert_eq!(
            filtered["incomplete_details"],
            json!({"reason": "content_filter"})
        );
        assert_eq!(filtered["output"][0]["status"], "incomplete");
    }

    fn data_event(data: &str) -> Vec<u8> {
        format!("data: {data}\n\n").into_bytes()
    }

    /// The `(event type, data)` pairs of an emitted byte stream.
    fn events(raw: &[u8]) -> Vec<(String, Value)> {
        let text = String::from_utf8(raw.to_vec()).unwrap();
        text.split("\n\n")
            .filter(|block| !block.is_empty())
            .map(|block| {
                let mut lines = block.lines();
                let event = lines
                    .next()
                    .and_then(|l| l.strip_prefix("event: "))
                    .unwrap()
                    .to_owned();
                let data = lines.next().and_then(|l| l.strip_prefix("data: ")).unwrap();
                assert!(lines.next().is_none(), "{block}");
                (event, serde_json::from_str(data).unwrap())
            })
            .collect()
    }

    /// Replace minted ids and the timestamp so two runs compare equal.
    fn scrub(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, v) in map.iter_mut() {
                    if key == "created_at" {
                        *v = json!(0);
                    } else {
                        scrub(v);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(scrub),
            Value::String(_)
                if ["resp", "msg", "fc", "call"]
                    .iter()
                    .any(|p| is_id(value, p)) =>
            {
                *value = json!("<id>");
            }
            _ => {}
        }
    }

    const STREAM: &[&str] = &[
        r#"{"choices":[{"delta":{"role":"assistant","content":"He"}}]}"#,
        r#"{"choices":[{"delta":{"content":"llo"}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_7","type":"function","function":{"name":"lookup","arguments":""}}]}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"q\""}}]}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]}}]}"#,
        r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
        r#"{"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":3,"total_tokens":12,"prompt_tokens_details":{"cached_tokens":4}}}"#,
        "[DONE]",
    ];

    fn stream_bytes() -> Vec<u8> {
        STREAM.iter().flat_map(|d| data_event(d)).collect()
    }

    #[test]
    fn stream_emits_the_responses_event_sequence() {
        let mut t = ResponsesStreamTranslator::new("bench-model");
        let mut out = Vec::new();
        for data in STREAM {
            out.extend(t.feed(&data_event(data)));
        }
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(!text.contains("[DONE]"));
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added", // message
                "response.content_part.added",
                "response.output_text.delta",             // "He"
                "response.output_text.delta",             // "llo"
                "response.output_item.added",             // function_call
                "response.function_call_arguments.delta", // {"q"
                "response.function_call_arguments.delta", // :1}
                // Every item closes at [DONE], in output order, under the
                // status the finish reason decided.
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        // Every data object leads with its type and a gapless sequence.
        for (i, (event, data)) in evs.iter().enumerate() {
            assert_eq!(data["type"], *event);
            assert_eq!(data["sequence_number"], i as u64, "{event}");
            let keys: Vec<&str> = data
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(&keys[..2], &["type", "sequence_number"], "{event}");
        }
        assert_eq!(evs[0].1["response"]["status"], "in_progress");
        assert_eq!(evs[0].1["response"]["output"], json!([]));
        assert!(evs[0].1["response"].get("usage").is_none());
        assert_eq!(evs[1].1["response"]["status"], "in_progress");
        // Text item at output_index 0.
        let msg_id = evs[2].1["item"]["id"].clone();
        assert!(is_id(&msg_id, "msg"));
        assert_eq!(evs[2].1["output_index"], 0);
        assert_eq!(evs[2].1["item"]["status"], "in_progress");
        assert_eq!(
            evs[2].1["item"]["content"],
            json!([{"type": "output_text", "text": "", "annotations": []}])
        );
        assert_eq!(evs[3].1["item_id"], msg_id);
        assert_eq!(evs[3].1["content_index"], 0);
        assert_eq!(
            evs[3].1["part"],
            json!({"type": "output_text", "text": "", "annotations": []})
        );
        assert_eq!(evs[4].1["delta"], "He");
        assert_eq!(evs[4].1["item_id"], msg_id);
        assert_eq!(evs[4].1["output_index"], 0);
        assert_eq!(evs[5].1["delta"], "llo");
        // Function call at output_index 1.
        let fc_id = evs[6].1["item"]["id"].clone();
        assert!(is_id(&fc_id, "fc"));
        assert_eq!(evs[6].1["output_index"], 1);
        assert_eq!(evs[6].1["item"]["type"], "function_call");
        assert_eq!(evs[6].1["item"]["call_id"], "call_7");
        assert_eq!(evs[6].1["item"]["name"], "lookup");
        assert_eq!(evs[6].1["item"]["arguments"], "");
        assert_eq!(evs[6].1["item"]["status"], "in_progress");
        assert_eq!(evs[7].1["item_id"], fc_id);
        assert_eq!(evs[7].1["output_index"], 1);
        assert_eq!(evs[7].1["delta"], "{\"q\"");
        assert_eq!(evs[8].1["delta"], ":1}");
        // The message closes first (output index 0), complete.
        assert_eq!(evs[9].1["text"], "Hello");
        assert_eq!(evs[10].1["part"]["text"], "Hello");
        assert_eq!(evs[11].1["output_index"], 0);
        assert_eq!(evs[11].1["item"]["status"], "completed");
        assert_eq!(evs[11].1["item"]["content"][0]["text"], "Hello");
        assert_eq!(evs[12].1["arguments"], "{\"q\":1}");
        assert_eq!(evs[13].1["output_index"], 1);
        assert_eq!(evs[13].1["item"]["arguments"], "{\"q\":1}");
        assert_eq!(evs[13].1["item"]["status"], "completed");
        // The final object is what the buffered path would have built.
        let response = &evs[14].1["response"];
        assert_eq!(response["status"], "completed");
        assert_eq!(response["model"], "bench-model");
        assert_eq!(response["output"].as_array().unwrap().len(), 2);
        assert_eq!(response["output"][0]["id"], msg_id);
        assert_eq!(response["output"][1]["id"], fc_id);
        assert_eq!(response["output"][1]["name"], "lookup");
        assert_eq!(
            response["usage"],
            json!({
                "input_tokens": 9, "output_tokens": 3, "total_tokens": 12,
                "input_tokens_details": {"cached_tokens": 4},
                "output_tokens_details": {"reasoning_tokens": 0},
            })
        );
        assert_eq!(response["incomplete_details"], Value::Null);
        // Nothing more after [DONE], but a normal sentinel must let
        // `translate_stream` drain the inner relay to EOF so its finalizer
        // records success for RPM and half-open provider health.
        assert!(!t.finished());
        assert!(t.finalize().is_empty());
    }

    #[test]
    fn stream_split_at_arbitrary_byte_boundaries_matches() {
        let whole = stream_bytes();
        let mut reference = ResponsesStreamTranslator::new("m");
        let mut expected = events(&reference.feed(&whole));
        expected.iter_mut().for_each(|(_, d)| scrub(d));
        assert_eq!(expected.len(), 15);

        for chunk_size in [1usize, 2, 3, 7, 13, 64] {
            let mut t = ResponsesStreamTranslator::new("m");
            let mut out = Vec::new();
            for piece in whole.chunks(chunk_size) {
                out.extend(t.feed(piece));
            }
            let mut got = events(&out);
            got.iter_mut().for_each(|(_, d)| scrub(d));
            assert_eq!(got, expected, "chunk size {chunk_size}");
        }

        // CRLF framing lands on the same events.
        let crlf = String::from_utf8(whole.clone())
            .unwrap()
            .replace('\n', "\r\n");
        let mut t = ResponsesStreamTranslator::new("m");
        let mut got = events(&t.feed(crlf.as_bytes()));
        got.iter_mut().for_each(|(_, d)| scrub(d));
        assert_eq!(got, expected);
    }

    #[test]
    fn finalize_without_done_completes_the_response() {
        let mut t = ResponsesStreamTranslator::new("m");
        let first = events(&t.feed(&data_event(
            r#"{"choices":[{"delta":{"content":"x"},"finish_reason":"length"}]}"#,
        )));
        assert_eq!(first[0].0, "response.created");
        let rest = events(&t.finalize());
        let types: Vec<&str> = rest.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.incomplete",
            ]
        );
        assert_eq!(rest[0].1["sequence_number"], first.len() as u64);
        let response = &rest[3].1["response"];
        assert_eq!(response["status"], "incomplete");
        assert_eq!(
            response["incomplete_details"],
            json!({"reason": "max_output_tokens"})
        );
        assert_eq!(response["output"][0]["content"][0]["text"], "x");
        // No usage chunk was seen: the field is omitted, not zeroed.
        assert!(response.get("usage").is_none());
        // Finalize is idempotent.
        assert!(t.finalize().is_empty());
        assert!(t.feed(&data_event("[DONE]")).is_empty());
    }

    #[test]
    fn text_after_a_tool_call_opens_a_second_message() {
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = Vec::new();
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{}"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"content":"after"}}]}"#,
        )));
        out.extend(t.finalize());
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                // The stream ended: the tool item closes first (output
                // index 0), then the trailing message (index 1).
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        assert_eq!(evs[4].1["output_index"], 1);
        assert_eq!(evs[7].1["output_index"], 0);
        assert_eq!(evs[9].1["output_index"], 1);
        let response = &evs[12].1["response"];
        assert_eq!(response["output"][0]["type"], "function_call");
        assert_eq!(response["output"][1]["type"], "message");
        assert_eq!(response["status"], "completed");
    }

    /// Text, then a tool call, then a cutoff: the text item took no more
    /// deltas once the tool call started, but it closes with the stream
    /// under the response's status, so no event or object calls it
    /// `completed` while the response is `incomplete`.
    #[test]
    fn text_before_a_tool_call_closes_with_the_stream_status() {
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = Vec::new();
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"content":"partial"}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{\"a\""}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{},"finish_reason":"length"}]}"#,
        )));
        out.extend(t.feed(&data_event("[DONE]")));
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                // The stream ended: the message (index 0) closes first, then
                // the tool item (index 1), both under the cut-off status.
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.incomplete",
            ]
        );
        assert_eq!(evs[9].1["output_index"], 0);
        assert_eq!(evs[9].1["item"]["status"], "incomplete");
        assert_eq!(evs[11].1["output_index"], 1);
        assert_eq!(evs[11].1["item"]["status"], "incomplete");
        let response = &evs[12].1["response"];
        assert_eq!(response["status"], "incomplete");
        assert_eq!(response["output"][0]["status"], "incomplete");
        assert_eq!(response["output"][0]["content"][0]["text"], "partial");
        assert_eq!(response["output"][1]["status"], "incomplete");
        assert_eq!(response["output"][1]["arguments"], "{\"a\"");
    }

    /// A chat-compatible upstream's in-band error object on a 200 stream is
    /// the failure: the open items close `incomplete`, `response.failed`
    /// carries the error, the `error` event follows, and nothing after it
    /// (a sentinel, more chunks, the end of the stream) adds anything.
    #[test]
    fn an_in_band_error_fails_the_response() {
        use crate::sse::StreamRewriter;
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"par"}}]}"#));
        assert!(!t.finished());
        out.extend(t.feed(&data_event(
            r#"{"error":{"message":"upstream exploded","type":"server_error"}}"#,
        )));
        assert!(t.finished());
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.failed",
                "error",
            ]
        );
        assert_eq!(evs[7].1["item"]["status"], "incomplete");
        let response = &evs[8].1["response"];
        assert_eq!(response["status"], "failed");
        assert_eq!(
            response["error"],
            json!({"code": "server_error", "message": "upstream exploded"})
        );
        assert_eq!(response["output"][0]["content"][0]["text"], "par");
        assert_eq!(evs[9].1["code"], "server_error");
        assert_eq!(evs[9].1["message"], "upstream exploded");
        assert_eq!(evs[9].1["param"], Value::Null);
        assert!(t
            .feed(&data_event(r#"{"choices":[{"delta":{"content":"more"}}]}"#))
            .is_empty());
        assert!(t.feed(&data_event("[DONE]")).is_empty());
        assert!(t.finalize().is_empty());
        // A bare-string error and one without a classification.
        assert_eq!(
            error_parts(&json!("nope")),
            ("upstream_error".to_owned(), "nope".to_owned())
        );
        assert_eq!(
            error_parts(&json!({"message": "m"})),
            ("upstream_error".to_owned(), "m".to_owned())
        );
        assert_eq!(
            error_parts(&json!({"code": "c", "type": "t", "message": "m"})),
            ("c".to_owned(), "m".to_owned())
        );
    }

    /// A gateway-stateful stream reports `store` / `previous_response_id` on
    /// `response.failed` like on every other response object; a stateless
    /// one leaves both absent.
    #[test]
    fn a_failed_stateful_stream_reports_its_state_fields() {
        let failed = |t: &mut ResponsesStreamTranslator| {
            let out = t.feed(&data_event(r#"{"error":{"message":"boom"}}"#));
            events(&out)
                .into_iter()
                .find(|(e, _)| e == "response.failed")
                .expect("response.failed")
                .1["response"]
                .clone()
        };
        let mut stateful = ResponsesStreamTranslator::new("m").with_state(true, Some("resp_prev"));
        let response = failed(&mut stateful);
        assert_eq!(response["store"], json!(true));
        assert_eq!(response["previous_response_id"], json!("resp_prev"));
        let mut stateless = ResponsesStreamTranslator::new("m");
        let response = failed(&mut stateless);
        assert!(response.get("store").is_none(), "{response}");
        assert!(response.get("previous_response_id").is_none(), "{response}");
    }

    /// A failure the inner relay only reports when it ends (a Bedrock `error`
    /// frame, an oversized event) reaches the client as the same terminal
    /// events, never as a truncated stream.
    #[test]
    fn an_aborted_relay_fails_the_response() {
        use crate::sse::StreamRewriter;
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"par"}}]}"#));
        out.extend(t.abort("anthropic stream error: overloaded_error"));
        assert!(t.finished());
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.failed",
                "error",
            ]
        );
        assert_eq!(evs[8].1["response"]["status"], "failed");
        assert_eq!(
            evs[8].1["response"]["error"],
            json!({"code": "upstream_error", "message": "anthropic stream error: overloaded_error"})
        );
        assert_eq!(
            evs[9].1["message"],
            "anthropic stream error: overloaded_error"
        );
        // Nothing after the end is translated.
        assert!(t.abort("again").is_empty());
    }

    /// An event past the relay cap with no delimiter fails the stream and
    /// frees the buffer; nothing fed after that is kept or translated.
    #[test]
    fn an_event_over_the_cap_fails_the_stream() {
        use crate::sse::StreamRewriter;
        let mut t = ResponsesStreamTranslator::new("m");
        let out = t.feed(&vec![b'x'; crate::sse::MAX_EVENT_BYTES + 1]);
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.failed",
                "error"
            ]
        );
        assert_eq!(evs[2].1["response"]["status"], "failed");
        assert_eq!(evs[3].1["code"], "upstream_error");
        assert!(t.finished());
        assert!(t.buf.is_empty());
        assert!(t
            .feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#))
            .is_empty());
        assert!(t.buf.is_empty());
        // Under the cap, delimited events drain and nothing fails.
        let mut t = ResponsesStreamTranslator::new("m");
        let mut big = data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#).repeat(2);
        big.extend(vec![b'y'; 16]);
        let out = t.feed(&big);
        assert!(!t.finished());
        assert_eq!(t.buf, vec![b'y'; 16]);
        assert!(!String::from_utf8_lossy(&out).contains("response.failed"));
    }

    #[test]
    fn translated_output_over_the_cap_fails_the_stream() {
        use crate::sse::StreamRewriter;
        let mut t = ResponsesStreamTranslator::new("m");
        t.accumulated_bytes = MAX_TRANSLATED_BYTES - 4;
        let ok = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"abcd"}}]}"#));
        assert!(!t.finished());
        assert!(!String::from_utf8_lossy(&ok).contains("response.failed"));
        let failed = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        let evs = events(&failed);
        assert!(t.finished());
        assert!(evs.iter().any(|(e, _)| e == "response.failed"));
        assert!(evs
            .iter()
            .any(|(e, v)| e == "error" && v["code"] == "upstream_error"));
    }

    /// A custom tool's input streams as it arrives, whatever the fragments
    /// cut through, and the closing item repeats exactly what was streamed. A
    /// name that arrives late still decides the item's kind.
    #[test]
    fn a_custom_call_streams_its_input() {
        let tools = ToolMap::of(&json!({"tools": [
            {"type": "custom", "name": "apply_patch"},
            {"type": "namespace", "name": "crm", "tools": [{"type": "function", "name": "find"}]},
        ]}));
        let mut t = ResponsesStreamTranslator::new("m").with_tools(tools);
        let mut out = Vec::new();
        for call in [
            json!({"index": 0, "id": "c0", "function": {"arguments": "{\"input\": \"a\\"}}),
            json!({"index": 0, "function": {"name": "apply_patch", "arguments": "nb"}}),
            json!({"index": 1, "id": "c1", "function": {"name": "crm__find", "arguments": "{}"}}),
            json!({"index": 0, "function": {"arguments": "c\"}"}}),
        ] {
            let chunk = json!({"choices": [{"delta": {"tool_calls": [call]}}]});
            out.extend(t.feed(&data_event(&chunk.to_string())));
        }
        out.extend(t.finalize());
        let evs = events(&out);
        let added: Vec<_> = evs
            .iter()
            .filter(|(e, _)| e == "response.output_item.added")
            .map(|(_, v)| (v["item"]["type"].clone(), v["item"]["name"].clone()))
            .collect();
        assert_eq!(
            added,
            [
                (json!("custom_tool_call"), json!("apply_patch")),
                (json!("function_call"), json!("find")),
            ]
        );
        let deltas: Vec<_> = evs
            .iter()
            .filter(|(e, _)| e == "response.custom_tool_call_input.delta")
            .map(|(_, v)| v["delta"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(deltas, ["a", "\nb", "c"]);
        let output = &evs.last().unwrap().1["response"]["output"];
        assert_eq!(output[0]["input"], "a\nbc");
        assert!(output[0].get("arguments").is_none());
        assert_eq!(output[1]["namespace"], "crm");
        assert_eq!(output[1]["arguments"], "{}");
        for (event, value) in &evs {
            if event == "response.custom_tool_call_input.done" {
                assert_eq!(value["input"], "a\nbc");
            }
        }
    }

    /// An upstream that closes right after its last `data:` line, without
    /// the blank-line delimiter: the frame is still read when the stream
    /// ends, so its fragment, finish reason and usage reach the object.
    #[test]
    fn a_trailing_frame_without_its_delimiter_is_read_at_finalize() {
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        out.extend(t.feed(
            br#"data: {"choices":[{"delta":{"content":"y"},"finish_reason":"length"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
        ));
        out.extend(t.finalize());
        let evs = events(&out);
        let deltas: Vec<&str> = evs
            .iter()
            .filter(|(e, _)| e == "response.output_text.delta")
            .map(|(_, d)| d["delta"].as_str().unwrap())
            .collect();
        assert_eq!(deltas, vec!["x", "y"]);
        let (terminal, data) = evs.last().unwrap();
        assert_eq!(terminal, "response.incomplete");
        assert_eq!(data["response"]["output"][0]["content"][0]["text"], "xy");
        assert_eq!(data["response"]["usage"]["total_tokens"], 3);
        // A trailing sentinel without its delimiter finalizes once.
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = t.feed(&data_event(r#"{"choices":[{"delta":{"content":"x"}}]}"#));
        out.extend(t.feed(b"data: [DONE]"));
        out.extend(t.finalize());
        let terminals = events(&out)
            .iter()
            .filter(|(e, _)| e == "response.completed")
            .count();
        assert_eq!(terminals, 1);
    }

    /// Chat streams parallel tool calls as fragments for several indexes,
    /// in one chunk or alternating between chunks. Each call's arguments
    /// must be assembled in full and every item closed once, in order.
    #[test]
    fn parallel_tool_calls_interleaved_across_chunks_are_assembled_in_full() {
        let mut t = ResponsesStreamTranslator::new("m");
        let mut out = Vec::new();
        // Both calls open in one chunk, like the tee's own fixture.
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"a","arguments":"{\"x\":"}},{"index":1,"id":"c1","function":{"name":"b","arguments":"{\"y\":"}}]}}]}"#,
        )));
        // Then they alternate.
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"arguments":"2}"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}"#,
        )));
        out.extend(t.feed(&data_event(
            r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
        )));
        out.extend(t.feed(&data_event("[DONE]")));
        let evs = events(&out);
        let types: Vec<&str> = evs.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        // Every fragment landed on its own item, whatever the order.
        assert_eq!(evs[6].1["output_index"], 1);
        assert_eq!(evs[7].1["output_index"], 0);
        assert_eq!(evs[8].1["arguments"], "{\"x\":1}");
        assert_eq!(evs[8].1["output_index"], 0);
        assert_eq!(evs[10].1["arguments"], "{\"y\":2}");
        assert_eq!(evs[10].1["output_index"], 1);
        let sequence: Vec<u64> = evs
            .iter()
            .map(|(_, d)| d["sequence_number"].as_u64().unwrap())
            .collect();
        assert_eq!(sequence, (0..13).collect::<Vec<u64>>());
        let response = &evs[12].1["response"];
        assert_eq!(response["status"], "completed");
        assert_eq!(response["output"][0]["call_id"], "c0");
        assert_eq!(response["output"][0]["arguments"], "{\"x\":1}");
        assert_eq!(response["output"][1]["call_id"], "c1");
        assert_eq!(response["output"][1]["arguments"], "{\"y\":2}");
    }
}
