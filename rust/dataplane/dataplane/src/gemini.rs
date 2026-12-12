//! Gemini-native ingress: the Gemini API's `generateContent` surface under
//! `/v1beta`, for Gemini CLI and the Google Gen AI SDKs.
//!
//! Gemini CLI points `GOOGLE_GEMINI_BASE_URL` at the gateway and sends its
//! normal einfachllm key as `GEMINI_API_KEY`; the SDK carries it in
//! `x-goog-api-key` (or `Authorization: Bearer` with
//! `GEMINI_API_KEY_AUTH_MECHANISM=bearer`). A key in the `key` query
//! parameter is not read: a URL ends up in access logs.
//!
//! - `POST /v1beta/models/{model}:generateContent` and
//!   `:streamGenerateContent` (`?alt=sse` for server-sent events, else a
//!   streamed JSON array) are translated into a chat completion request and
//!   served by the chat pipeline itself (`proxy::serve_chat`): the model
//!   allowlist, team entitlement, sovereignty ceiling, limits, budgets,
//!   guardrails, response cache, metering and audit are the chat route's
//!   own, and every target protocol is reachable — an Anthropic or Bedrock
//!   target through the chat pipeline's own translation. The chat answer
//!   (buffered, or its chunk stream) is translated back into
//!   `GenerateContentResponse` objects.
//! - `POST /v1beta/models/{model}:countTokens` answers the gateway's own
//!   prompt estimate after the same admission as a request (auth, the model
//!   rules, the count RPM ceiling, the guardrails), the figure limits and
//!   budgets are sized from.
//! - `GET /v1beta/models` and `GET /v1beta/models/{model}` are the
//!   `/v1/models` catalog — only what the key may use — in the Gemini shape.
//!
//! Gemini's server-side tools (Google Search, code execution, URL context)
//! have no chat shape and are dropped; a request that depends on state this
//! side does not keep (`cachedContent`) or asks for more than one candidate
//! is refused with a 400. Errors wear the Google API envelope
//! (`{"error": {"code", "message", "status"}}`).

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value};

use crate::{messages, proxy, proxy::AppState};
use einfachllm_core::metering::to_int;

/// The header the Gen AI SDKs send the API key in.
const API_KEY_HEADER: &str = "x-goog-api-key";

// --------------------------------------------------------------------------- //
// errors
// --------------------------------------------------------------------------- //

/// HTTP status → the Google API's canonical status name.
fn google_status(code: u16) -> &'static str {
    match code {
        400 | 413 | 422 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "ABORTED",
        429 => "RESOURCE_EXHAUSTED",
        499 => "CANCELLED",
        501 => "UNIMPLEMENTED",
        503 => "UNAVAILABLE",
        504 => "DEADLINE_EXCEEDED",
        s if s >= 500 => "INTERNAL",
        _ => "FAILED_PRECONDITION",
    }
}

fn error_object(code: u16, message: &str) -> Value {
    json!({"error": {"code": code, "message": message, "status": google_status(code)}})
}

fn gemini_error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(error_object(status.as_u16(), message))).into_response()
}

/// The pipeline's OpenAI-style error, re-wrapped in the Google envelope with
/// the headers a client acts on kept: `Retry-After` (the SDKs back off on
/// it), the request id (how a client report is joined to the logs) and
/// `WWW-Authenticate`.
async fn gemini_envelope(state: &AppState, inner: Response) -> Response {
    let status = inner.status();
    let kept: Vec<(header::HeaderName, HeaderValue)> = [
        header::RETRY_AFTER,
        header::WWW_AUTHENTICATE,
        header::HeaderName::from_static("x-request-id"),
    ]
    .into_iter()
    .filter_map(|name| inner.headers().get(&name).cloned().map(|v| (name, v)))
    .collect();
    let body = axum::body::to_bytes(inner.into_body(), state.max_response_bytes)
        .await
        .unwrap_or_default();
    let mut error = gemini_error(status, &messages::error_message(&body, status.as_u16()));
    for (name, value) in kept {
        error.headers_mut().insert(name, value);
    }
    error
}

/// The request headers with the SDK's `x-goog-api-key` folded into the
/// bearer the pipeline authenticates (an explicit `Authorization` wins). The
/// synthesised bearer is also what an auth failure is audited under.
fn with_bearer(headers: &HeaderMap) -> HeaderMap {
    let mut auth_headers = headers.clone();
    if auth_headers.get(header::AUTHORIZATION).is_none() {
        if let Some(key) = headers.get(API_KEY_HEADER).and_then(|v| v.to_str().ok()) {
            if let Ok(value) = HeaderValue::from_str(&format!("Bearer {key}")) {
                auth_headers.insert(header::AUTHORIZATION, value);
            }
        }
    }
    auth_headers
}

/// A 401 for a request that carried no credential at all names the header
/// a Gemini client is expected to send: the pipeline's own message speaks of
/// `Authorization`, which the Gen AI SDKs do not use by default.
fn missing_key_hint(headers: &HeaderMap, resp: Response) -> Response {
    if resp.status() != StatusCode::UNAUTHORIZED
        || headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(API_KEY_HEADER)
    {
        return resp;
    }
    let mut hinted = gemini_error(
        StatusCode::UNAUTHORIZED,
        "missing API key: send the einfachllm key in the x-goog-api-key header",
    );
    for name in [
        header::WWW_AUTHENTICATE,
        header::HeaderName::from_static("x-request-id"),
    ] {
        if let Some(value) = resp.headers().get(&name) {
            hinted.headers_mut().insert(name, value.clone());
        }
    }
    hinted
}

fn with_request_id(mut resp: Response, request_id: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        resp.headers_mut().insert("x-request-id", value);
    }
    resp
}

// --------------------------------------------------------------------------- //
// request: GenerateContentRequest → internal chat shape
// --------------------------------------------------------------------------- //

/// The Gemini schema `Type` names (the SDKs' `Type` enum is upper case),
/// lowered to their JSON Schema spelling. Anything else is left as sent.
fn json_schema_type(name: &str) -> Option<&'static str> {
    Some(match name {
        "STRING" => "string",
        "NUMBER" => "number",
        "INTEGER" => "integer",
        "BOOLEAN" => "boolean",
        "ARRAY" => "array",
        "OBJECT" => "object",
        "NULL" => "null",
        _ => return None,
    })
}

/// A Gemini `Schema` → JSON Schema: the upper-case `type` names lowered,
/// recursively. Only a `type` whose value is one of those names changes, so
/// a property that happens to be called `type` keeps its schema.
fn normalize_schema(schema: &Value) -> Value {
    match schema {
        Value::Object(obj) => Value::Object(
            obj.iter()
                .map(|(key, value)| {
                    let lowered = (key == "type")
                        .then(|| value.as_str().and_then(json_schema_type))
                        .flatten();
                    let value = match lowered {
                        Some(name) => Value::String(name.to_owned()),
                        None => normalize_schema(value),
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(normalize_schema).collect()),
        other => other.clone(),
    }
}

fn str_field<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

/// A `Content`'s parts, or a bare string standing for one text part (the
/// SDKs accept both for `systemInstruction`).
fn parts_of(content: &Value) -> Vec<Value> {
    match content {
        Value::String(text) => vec![json!({"text": text})],
        Value::Object(obj) => obj
            .get("parts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The plain text of a content's non-thought text parts.
fn text_of_parts(parts: &[Value], separator: &str) -> String {
    parts
        .iter()
        .filter(|p| p.get("thought").and_then(Value::as_bool) != Some(true))
        .filter_map(|p| p.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(separator)
}

/// An `inlineData` / `fileData` part → a chat content part. Images become
/// `image_url` parts (a data URL for inline bytes), inline audio an
/// `input_audio` part, any other inline document a `file` part. A file
/// reference that is not an image has no chat shape: the client's error.
fn media_part(part: &Map<String, Value>) -> Result<Option<Value>, String> {
    if let Some(inline) = part.get("inlineData").and_then(Value::as_object) {
        let mime = str_field(inline, "mimeType").unwrap_or("application/octet-stream");
        let data = str_field(inline, "data").unwrap_or("");
        if mime.starts_with("image/") {
            return Ok(Some(json!({
                "type": "image_url",
                "image_url": {"url": format!("data:{mime};base64,{data}")},
            })));
        }
        if let Some(format) = match mime {
            "audio/wav" | "audio/x-wav" | "audio/wave" => Some("wav"),
            "audio/mp3" | "audio/mpeg" => Some("mp3"),
            _ => None,
        } {
            return Ok(Some(json!({
                "type": "input_audio",
                "input_audio": {"data": data, "format": format},
            })));
        }
        let mut file = json!({"file_data": format!("data:{mime};base64,{data}")});
        if let Some(name) = str_field(inline, "displayName") {
            file["filename"] = json!(name);
        }
        return Ok(Some(json!({"type": "file", "file": file})));
    }
    if let Some(file) = part.get("fileData").and_then(Value::as_object) {
        let uri = str_field(file, "fileUri").unwrap_or("");
        let mime = str_field(file, "mimeType").unwrap_or("");
        if mime.starts_with("image/") && !uri.is_empty() {
            return Ok(Some(
                json!({"type": "image_url", "image_url": {"url": uri}}),
            ));
        }
        return Err(format!(
            "fileData parts are served for images only (got mimeType '{mime}'); \
             send the content inline"
        ));
    }
    Ok(None)
}

/// A function call's arguments as the chat wire carries them: a JSON string.
fn arguments_string(args: Option<&Value>) -> String {
    match args {
        None | Some(Value::Null) => "{}".to_owned(),
        Some(value) => serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned()),
    }
}

/// The ids the previous model turn's calls were given, so a
/// `functionResponse` without an id answers the right call: the first
/// unanswered call of the same name.
#[derive(Default)]
struct PendingCalls(Vec<(String, String)>);

impl PendingCalls {
    fn take(&mut self, name: &str) -> Option<String> {
        let at = self.0.iter().position(|(n, _)| n == name)?;
        Some(self.0.remove(at).1)
    }
}

/// One `model` turn → a chat assistant message: its text, and its function
/// calls as `tool_calls`. Thoughts are dropped (no chat shape). A call
/// without an id gets one from its position in the conversation, so the
/// matching `functionResponse` can name it.
fn model_turn(parts: &[Value], turn: usize, pending: &mut PendingCalls) -> Option<Value> {
    let text = text_of_parts(parts, "");
    let mut tool_calls = Vec::new();
    pending.0.clear();
    for (k, call) in parts
        .iter()
        .filter_map(|p| p.get("functionCall").and_then(Value::as_object))
        .enumerate()
    {
        let name = str_field(call, "name").unwrap_or("");
        let id = str_field(call, "id")
            .filter(|id| !id.is_empty())
            .map_or_else(|| format!("call_{turn}_{k}"), str::to_owned);
        pending.0.push((name.to_owned(), id.clone()));
        tool_calls.push(json!({
            "id": id,
            "type": "function",
            "function": {"name": name, "arguments": arguments_string(call.get("args"))},
        }));
    }
    if text.is_empty() && tool_calls.is_empty() {
        return None;
    }
    let mut message = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text) },
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    Some(message)
}

/// One `user` (or legacy `function`) turn → chat messages: its function
/// responses as `role: tool` messages first (they answer the preceding
/// assistant's calls), then the rest as one user message. All-text content
/// collapses to a plain string, the most compatible shape across upstreams.
fn user_turn(
    parts: &[Value],
    turn: usize,
    pending: &mut PendingCalls,
) -> Result<Vec<Value>, String> {
    let mut tool_messages = Vec::new();
    let mut content = Vec::new();
    for (k, part) in parts.iter().enumerate() {
        let Some(obj) = part.as_object() else {
            continue;
        };
        if obj.get("thought").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if let Some(response) = obj.get("functionResponse").and_then(Value::as_object) {
            let name = str_field(response, "name").unwrap_or("");
            let id = str_field(response, "id")
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .or_else(|| pending.take(name))
                .unwrap_or_else(|| format!("call_{turn}_{k}"));
            let output = response.get("response").cloned().unwrap_or(json!({}));
            tool_messages.push(json!({
                "role": "tool",
                "tool_call_id": id,
                "content": serde_json::to_string(&output).unwrap_or_else(|_| "{}".to_owned()),
            }));
            continue;
        }
        if let Some(text) = str_field(obj, "text") {
            content.push(json!({"type": "text", "text": text}));
            continue;
        }
        if let Some(media) = media_part(obj)? {
            content.push(media);
        }
    }
    let mut out = tool_messages;
    if !content.is_empty() {
        let all_text = content
            .iter()
            .all(|p| p.get("type").and_then(Value::as_str) == Some("text"));
        if all_text {
            let joined = content
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n");
            out.push(json!({"role": "user", "content": joined}));
        } else {
            out.push(json!({"role": "user", "content": content}));
        }
    }
    Ok(out)
}

/// `tools[].functionDeclarations` → chat function tools. A declaration's
/// schema is `parametersJsonSchema` (JSON Schema already) or `parameters`
/// (a Gemini `Schema`, normalized). Server-side tools — Google Search, code
/// execution, URL context, retrieval — have no chat shape and are dropped.
fn tools_to_chat(tools: Option<&Value>) -> Vec<Value> {
    tools
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tool| tool.get("functionDeclarations").and_then(Value::as_array))
        .flatten()
        .filter_map(|decl| {
            let obj = decl.as_object()?;
            let name = str_field(obj, "name").filter(|n| !n.is_empty())?;
            let parameters = obj
                .get("parametersJsonSchema")
                .filter(|s| s.is_object())
                .cloned()
                .or_else(|| {
                    obj.get("parameters")
                        .filter(|s| s.is_object())
                        .map(normalize_schema)
                })
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            Some(json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": obj.get("description").cloned().unwrap_or(json!("")),
                    "parameters": parameters,
                },
            }))
        })
        .collect()
}

/// `toolConfig.functionCallingConfig` → chat `tool_choice`. `ANY` restricted
/// to exactly one function names it; `ANY` otherwise is `required` (chat has
/// no "one of these" choice, so a longer allow-list is not narrowed).
fn tool_choice_to_chat(config: Option<&Value>) -> Option<Value> {
    let calling = config?.get("functionCallingConfig")?.as_object()?;
    match str_field(calling, "mode")? {
        "AUTO" | "VALIDATED" => Some(json!("auto")),
        "NONE" => Some(json!("none")),
        "ANY" => {
            let allowed = calling
                .get("allowedFunctionNames")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            match allowed {
                [only] if only.is_string() => {
                    Some(json!({"type": "function", "function": {"name": only}}))
                }
                _ => Some(json!("required")),
            }
        }
        _ => None,
    }
}

/// `generationConfig.responseMimeType` (+ schema) → chat `response_format`.
fn response_format(config: &Map<String, Value>) -> Option<Value> {
    if str_field(config, "responseMimeType") != Some("application/json") {
        return None;
    }
    let schema = config
        .get("responseJsonSchema")
        .filter(|s| s.is_object())
        .cloned()
        .or_else(|| {
            config
                .get("responseSchema")
                .filter(|s| s.is_object())
                .map(normalize_schema)
        });
    Some(match schema {
        Some(schema) => json!({
            "type": "json_schema",
            "json_schema": {"name": "response", "schema": schema, "strict": false},
        }),
        None => json!({"type": "json_object"}),
    })
}

/// Convert a `GenerateContentRequest` to the internal chat shape. `model`
/// is the public name from the path — allowlists, entitlement and routing
/// all key on it downstream. A request this side cannot serve faithfully is
/// the client's error (`Err` carries the message).
pub fn generate_request_to_chat(body: &Value, model: &str, stream: bool) -> Result<Value, String> {
    let Some(request) = body.as_object() else {
        return Err("request body must be a JSON object".to_owned());
    };
    if request.get("cachedContent").is_some_and(|c| !c.is_null()) {
        return Err("cachedContent is not supported: send the full contents".to_owned());
    }
    let contents = match request.get("contents") {
        Some(Value::Array(contents)) if !contents.is_empty() => contents,
        _ => return Err("contents is not specified".to_owned()),
    };
    let mut messages = Vec::new();
    if let Some(system) = request.get("systemInstruction") {
        let text = text_of_parts(&parts_of(system), "\n");
        if !text.is_empty() {
            messages.push(json!({"role": "system", "content": text}));
        }
    }
    let mut pending = PendingCalls::default();
    for (turn, content) in contents.iter().enumerate() {
        let parts = parts_of(content);
        match content.get("role").and_then(Value::as_str) {
            Some("model") => messages.extend(model_turn(&parts, turn, &mut pending)),
            _ => messages.extend(user_turn(&parts, turn, &mut pending)?),
        }
    }

    let mut out = json!({"model": model, "messages": messages});
    if let Some(config) = request.get("generationConfig").and_then(Value::as_object) {
        if to_int(config.get("candidateCount")) > 1 {
            return Err("candidateCount greater than 1 is not supported".to_owned());
        }
        for (from, to) in [
            ("temperature", "temperature"),
            ("topP", "top_p"),
            ("maxOutputTokens", "max_tokens"),
            ("stopSequences", "stop"),
            ("presencePenalty", "presence_penalty"),
            ("frequencyPenalty", "frequency_penalty"),
            ("seed", "seed"),
        ] {
            if let Some(value) = config.get(from).filter(|v| !v.is_null()) {
                out[to] = value.clone();
            }
        }
        if let Some(format) = response_format(config) {
            out["response_format"] = format;
        }
    }
    let tools = tools_to_chat(request.get("tools"));
    if !tools.is_empty() {
        out["tools"] = Value::Array(tools);
        if let Some(choice) = tool_choice_to_chat(request.get("toolConfig")) {
            out["tool_choice"] = choice;
        }
    }
    if stream {
        out["stream"] = json!(true);
        // The usage chunk: the translation reads it into the closing
        // chunk's `usageMetadata`.
        out["stream_options"] = json!({"include_usage": true});
    }
    Ok(out)
}

// --------------------------------------------------------------------------- //
// response: chat completion → GenerateContentResponse
// --------------------------------------------------------------------------- //

fn finish_reason(finish: Option<&str>) -> &'static str {
    match finish {
        Some("length") => "MAX_TOKENS",
        Some("content_filter") => "SAFETY",
        _ => "STOP",
    }
}

/// Chat `usage` → `usageMetadata`. Reasoning tokens are Gemini's
/// `thoughtsTokenCount`, reported apart from the candidates' own.
fn usage_metadata(usage: &Value) -> Value {
    let prompt = to_int(usage.get("prompt_tokens"));
    let completion = to_int(usage.get("completion_tokens"));
    let thoughts = to_int(
        usage
            .get("completion_tokens_details")
            .and_then(|d| d.get("reasoning_tokens")),
    );
    let cached = to_int(
        usage
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens")),
    );
    let total = match to_int(usage.get("total_tokens")) {
        0 => prompt + completion,
        total => total,
    };
    let mut out = json!({
        "promptTokenCount": prompt,
        "candidatesTokenCount": (completion - thoughts).max(0),
        "totalTokenCount": total,
    });
    if thoughts > 0 {
        out["thoughtsTokenCount"] = json!(thoughts);
    }
    if cached > 0 {
        out["cachedContentTokenCount"] = json!(cached);
    }
    out
}

/// A chat tool call → a `functionCall` part. Unparseable arguments become an
/// empty object (Gemini's `args` is always an object).
fn function_call_part(id: Option<&str>, name: &str, arguments: &str) -> Value {
    let args = serde_json::from_str::<Value>(arguments)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let mut call = json!({"name": name, "args": args});
    if let Some(id) = id.filter(|id| !id.is_empty()) {
        call["id"] = json!(id);
    }
    json!({"functionCall": call})
}

/// Reasoning text an OpenAI-compatible upstream reports beside the answer
/// (`reasoning_content`, or `reasoning`), surfaced as a thought part.
fn reasoning_of(message: &Value) -> Option<&str> {
    ["reasoning_content", "reasoning"]
        .iter()
        .find_map(|k| message.get(*k).and_then(Value::as_str))
        .filter(|r| !r.is_empty())
}

/// Convert a buffered chat completion to a `GenerateContentResponse`.
pub fn chat_response_to_generate(chat: &Value, model: &str) -> Value {
    let choice = chat
        .get("choices")
        .and_then(|c| c.get(0))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let message = choice.get("message").cloned().unwrap_or_else(|| json!({}));
    let mut parts = Vec::new();
    if let Some(reasoning) = reasoning_of(&message) {
        parts.push(json!({"text": reasoning, "thought": true}));
    }
    if let Some(text) = message.get("content").and_then(Value::as_str) {
        if !text.is_empty() {
            parts.push(json!({"text": text}));
        }
    }
    for call in message
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let function = call.get("function").cloned().unwrap_or_else(|| json!({}));
        parts.push(function_call_part(
            call.get("id").and_then(Value::as_str),
            function.get("name").and_then(Value::as_str).unwrap_or(""),
            function
                .get("arguments")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ));
    }
    let mut out = json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": finish_reason(choice.get("finish_reason").and_then(Value::as_str)),
            "index": 0,
        }],
        "modelVersion": model,
    });
    if let Some(usage) = chat.get("usage").filter(|u| u.is_object()) {
        out["usageMetadata"] = usage_metadata(usage);
    }
    out
}

/// A tool call whose argument fragments are still arriving.
struct OpenCall {
    id: Option<String>,
    name: String,
    arguments: String,
}

/// Incrementally translate a chat SSE chunk stream into
/// `GenerateContentResponse` chunks: text and thoughts as they arrive, the
/// function calls whole (their arguments stream in fragments, and Gemini
/// sends a call complete) in the closing chunk, which also carries the
/// finish reason and `usageMetadata`. With `sse` the chunks are
/// `data: {…}` events (`alt=sse`); without, the elements of one streamed
/// JSON array.
pub struct GeminiStreamTranslator {
    model: String,
    sse: bool,
    buf: Vec<u8>,
    done: bool,
    /// Whether an array element went out (the next one needs a comma).
    emitted: bool,
    /// Chat tool index → the call being assembled, in index order.
    calls: std::collections::BTreeMap<i64, OpenCall>,
    finish: Option<String>,
    usage: Option<Value>,
}

impl crate::sse::StreamRewriter for GeminiStreamTranslator {
    fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        GeminiStreamTranslator::feed(self, raw)
    }

    fn finalize(&mut self) -> Vec<u8> {
        GeminiStreamTranslator::finalize(self)
    }

    fn finished(&self) -> bool {
        self.done
    }

    fn abort(&mut self, message: &str) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        self.fail(500, message)
    }
}

impl GeminiStreamTranslator {
    pub fn new(model: &str, sse: bool) -> Self {
        Self {
            model: model.to_owned(),
            sse,
            buf: Vec::new(),
            done: false,
            emitted: false,
            calls: std::collections::BTreeMap::new(),
            finish: None,
            usage: None,
        }
    }

    /// One response chunk, framed for the client's wire.
    fn emit(&mut self, chunk: &Value) -> Vec<u8> {
        if self.sse {
            return format!("data: {chunk}\r\n\r\n").into_bytes();
        }
        let lead = if self.emitted { ",\r\n" } else { "[" };
        self.emitted = true;
        format!("{lead}{chunk}").into_bytes()
    }

    /// The closing bracket of a streamed array (nothing for SSE).
    fn close(&mut self) -> Vec<u8> {
        match (self.sse, self.emitted) {
            (true, _) => Vec::new(),
            (false, true) => b"]".to_vec(),
            (false, false) => b"[]".to_vec(),
        }
    }

    fn parts_chunk(&self, parts: Vec<Value>) -> Value {
        json!({
            "candidates": [{"content": {"role": "model", "parts": parts}, "index": 0}],
            "modelVersion": self.model,
        })
    }

    /// The stream has failed. The Google error object goes out on its own:
    /// the Gen AI SDK recognises a chunk that parses as `{"error": …}` and
    /// raises it as an API error rather than reading it as a response. On
    /// an array stream it is the last element. Nothing follows it.
    fn fail(&mut self, code: u16, message: &str) -> Vec<u8> {
        self.done = true;
        let error = error_object(code, message);
        if self.sse {
            return error.to_string().into_bytes();
        }
        let mut out = self.emit(&error);
        out.extend(self.close());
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
        // that answered 200: the failure, not a chunk to skip.
        if let Some(error) = chunk.get("error").filter(|e| !e.is_null()) {
            let (error_type, message) = crate::responses_translate::error_parts(error);
            let code = match error_type.as_str() {
                "rate_limit" | "rate_limit_error" => 429,
                "overloaded_error" => 503,
                _ => 500,
            };
            return self.fail(code, &message);
        }
        if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(usage.clone());
        }
        let choice = chunk
            .get("choices")
            .and_then(|c| c.get(0))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let delta = choice.get("delta").cloned().unwrap_or_else(|| json!({}));
        let mut parts = Vec::new();
        if let Some(reasoning) = reasoning_of(&delta) {
            parts.push(json!({"text": reasoning, "thought": true}));
        }
        if let Some(text) = delta.get("content").and_then(Value::as_str) {
            if !text.is_empty() {
                parts.push(json!({"text": text}));
            }
        }
        for call in delta
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let index = call.get("index").and_then(Value::as_i64).unwrap_or(0);
            let function = call.get("function").cloned().unwrap_or_else(|| json!({}));
            let open = self.calls.entry(index).or_insert_with(|| OpenCall {
                id: None,
                name: String::new(),
                arguments: String::new(),
            });
            if let Some(id) = call.get("id").and_then(Value::as_str) {
                open.id.get_or_insert_with(|| id.to_owned());
            }
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                if open.name.is_empty() {
                    open.name = name.to_owned();
                }
            }
            if let Some(fragment) = function.get("arguments").and_then(Value::as_str) {
                open.arguments.push_str(fragment);
            }
        }
        if let Some(finish) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish = Some(finish.to_owned());
        }
        if parts.is_empty() {
            return Vec::new();
        }
        let chunk = self.parts_chunk(parts);
        self.emit(&chunk)
    }

    /// The closing chunk for a stream that ended: the assembled function
    /// calls, the finish reason and the usage.
    pub fn finalize(&mut self) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        let mut out = Vec::new();
        // A final event the upstream closed on without its blank-line
        // delimiter is still in the buffer: read it now.
        let tail = std::mem::take(&mut self.buf);
        if !tail.iter().all(u8::is_ascii_whitespace) {
            out.extend(self.handle_block(&tail));
            if self.done {
                return out;
            }
        }
        self.done = true;
        let parts: Vec<Value> = std::mem::take(&mut self.calls)
            .into_values()
            .map(|call| function_call_part(call.id.as_deref(), &call.name, &call.arguments))
            .collect();
        let mut last = json!({
            "candidates": [{
                "content": {"role": "model", "parts": parts},
                "finishReason": finish_reason(self.finish.as_deref()),
                "index": 0,
            }],
            "modelVersion": self.model,
        });
        if let Some(usage) = &self.usage {
            last["usageMetadata"] = usage_metadata(usage);
        }
        out.extend(self.emit(&last));
        out.extend(self.close());
        out
    }

    /// Feed raw relayed bytes as they arrive; returns the chunks that became
    /// complete.
    pub fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.buf.extend_from_slice(raw);
        crate::anthropic::normalize_crlf(&mut self.buf);
        while let Some(pos) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.buf.drain(..pos + 2).collect();
            out.extend(self.handle_block(&block[..block.len() - 2]));
            if self.done {
                self.buf.clear();
                return out;
            }
        }
        if self.buf.len() > crate::sse::MAX_EVENT_BYTES {
            self.buf = Vec::new();
            out.extend(self.fail(
                502,
                &format!(
                    "upstream event exceeded the relay cap of {} bytes",
                    crate::sse::MAX_EVENT_BYTES
                ),
            ));
        }
        out
    }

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
// endpoints
// --------------------------------------------------------------------------- //

/// What a `POST /v1beta/models/{model}:{action}` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Generate,
    StreamGenerate,
    CountTokens,
}

/// Split `{model}:{action}` at the last colon (a model name may carry one).
fn split_action(model_action: &str) -> Option<(&str, Action)> {
    let (model, action) = model_action.rsplit_once(':')?;
    let action = match action {
        "generateContent" => Action::Generate,
        "streamGenerateContent" => Action::StreamGenerate,
        "countTokens" => Action::CountTokens,
        _ => return None,
    };
    (!model.is_empty()).then_some((model, action))
}

/// `alt=sse` in the query string.
fn wants_sse(query: Option<&str>) -> bool {
    query.unwrap_or("").split('&').any(|pair| pair == "alt=sse")
}

/// `POST /v1beta/models/{model}:{generateContent|streamGenerateContent|countTokens}`.
/// Auth and the IP allowlist run before the body is read, so an oversized
/// body with a bad key answers 401, not 413.
pub async fn model_action(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Path(model_action): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    const PATH: &str = "/v1beta/models";
    let arrived = std::time::Instant::now();
    let auth_headers = with_bearer(&headers);
    let principal = match messages::authenticate_surface(&state, peer, &auth_headers, PATH).await {
        Ok(principal) => principal,
        Err(response) => {
            return missing_key_hint(&headers, gemini_envelope(&state, response).await)
        }
    };
    let request_id = proxy::request_id(&auth_headers);
    let Some((model, action)) = split_action(&model_action) else {
        return with_request_id(
            gemini_error(
                StatusCode::NOT_FOUND,
                "unknown method: expected {model}:generateContent, \
                 {model}:streamGenerateContent or {model}:countTokens",
            ),
            &request_id,
        );
    };
    let model = model.to_owned();
    let config = state.current_config();
    let body =
        match proxy::read_request_body(body, config.max_request_body_bytes, &request_id).await {
            Ok(body) => body,
            Err(response) => return gemini_envelope(&state, response).await,
        };
    let parsed = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => {
            return with_request_id(
                gemini_error(StatusCode::BAD_REQUEST, "invalid JSON request body"),
                &request_id,
            )
        }
    };
    if action == Action::CountTokens {
        return count_tokens(&state, &principal, parsed, &model, &request_id).await;
    }
    let stream = action == Action::StreamGenerate;
    let chat = match generate_request_to_chat(&parsed, &model, stream) {
        Ok(chat) => chat,
        Err(message) => {
            return with_request_id(gemini_error(StatusCode::BAD_REQUEST, &message), &request_id)
        }
    };
    let chat_body = serde_json::to_vec(&chat).expect("serializable");
    let authenticated = proxy::Authenticated { principal, arrived };
    let inner = proxy::serve_chat(
        state.clone(),
        peer,
        auth_headers,
        Body::from(chat_body),
        Some(authenticated),
    )
    .await;
    if !inner.status().is_success() {
        return gemini_envelope(&state, inner).await;
    }
    if stream {
        let sse = wants_sse(query.as_deref());
        let mut resp = messages::translate_stream(inner, GeminiStreamTranslator::new(&model, sse));
        if !sse {
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        return resp;
    }
    let (mut parts, inner_body) = inner.into_parts();
    let bytes = axum::body::to_bytes(inner_body, state.max_response_bytes)
        .await
        .unwrap_or_default();
    let Some(chat) = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
    else {
        return with_request_id(
            gemini_error(StatusCode::BAD_GATEWAY, "upstream returned a non-JSON body"),
            &request_id,
        );
    };
    let translated = chat_response_to_generate(&chat, &model);
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Response::from_parts(
        parts,
        Body::from(Bytes::from(
            serde_json::to_vec(&translated).expect("serializable"),
        )),
    )
}

/// `:countTokens`: the same admission as a request (the model rules, the
/// count RPM ceiling, the key's guardrails — a blocked prompt is not counted,
/// a redacted one is counted as redacted), then the gateway's own estimate,
/// the figure limits and budgets are sized from. The body is either the
/// bare `contents` (+ `systemInstruction`, `tools`) or a whole
/// `generateContentRequest`.
async fn count_tokens(
    state: &Arc<AppState>,
    principal: &Arc<einfachllm_core::auth::Principal>,
    parsed: Value,
    model: &str,
    request_id: &str,
) -> Response {
    let config = state.current_config();
    let request = parsed
        .get("generateContentRequest")
        .filter(|r| r.is_object())
        .unwrap_or(&parsed);
    let chat = match generate_request_to_chat(request, model, false) {
        Ok(chat) => chat,
        Err(message) => {
            return with_request_id(gemini_error(StatusCode::BAD_REQUEST, &message), request_id)
        }
    };
    if let Err(response) = proxy::resolve_model(state, &config, principal, &chat, request_id) {
        return gemini_envelope(state, response).await;
    }
    if let Err(response) =
        proxy::check_count_tokens_limits(state, principal, model, request_id).await
    {
        return gemini_envelope(state, response).await;
    }
    let chat =
        match proxy::apply_guardrails(state, &config, principal, chat, model, request_id).await {
            Ok(chat) => chat,
            Err(response) => return gemini_envelope(state, response).await,
        };
    let estimate = crate::routing::estimate_messages_tokens(&chat);
    with_request_id(
        axum::Json(json!({"totalTokens": estimate})).into_response(),
        request_id,
    )
}

/// A `/v1/models` card → a Gemini `Model`.
fn model_from_card(card: &Value) -> Value {
    let id = card.get("id").and_then(Value::as_str).unwrap_or("");
    let mut model = json!({
        "name": format!("models/{id}"),
        "baseModelId": id,
        "version": "",
        "displayName": id,
        "supportedGenerationMethods": ["generateContent", "streamGenerateContent", "countTokens"],
    });
    if let Some(description) = card.get("description").and_then(Value::as_str) {
        model["description"] = json!(description);
    }
    for (from, to) in [
        ("context_length", "inputTokenLimit"),
        ("max_output_tokens", "outputTokenLimit"),
    ] {
        if let Some(limit) = card.get(from).filter(|v| v.is_u64()) {
            model[to] = limit.clone();
        }
    }
    model
}

/// Run a `/v1/models` handler and translate its answer: an error into the
/// Google envelope, a success through `shape`.
async fn translate_catalog(
    state: &AppState,
    inner: Response,
    shape: impl FnOnce(&Value) -> Value,
) -> Response {
    if !inner.status().is_success() {
        return gemini_envelope(state, inner).await;
    }
    let (mut parts, body) = inner.into_parts();
    let bytes = axum::body::to_bytes(body, state.max_response_bytes)
        .await
        .unwrap_or_default();
    let parsed = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(
        parts,
        Body::from(serde_json::to_vec(&shape(&parsed)).expect("serializable")),
    )
}

/// `GET /v1beta/models`: the models this key may use (`/v1/models`).
pub async fn list_models(
    State(state): State<Arc<AppState>>,
    connect: axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let inner = proxy::list_models(State(state.clone()), connect, with_bearer(&headers)).await;
    let resp = translate_catalog(&state, inner, |list| {
        let models: Vec<Value> = list
            .get("data")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(model_from_card)
            .collect();
        json!({"models": models})
    })
    .await;
    missing_key_hint(&headers, resp)
}

/// `GET /v1beta/models/{model}`: one card, only for a name this key may use
/// (`/v1/models/{model}`: a forbidden name is a 404 like an unknown one).
pub async fn get_model(
    State(state): State<Arc<AppState>>,
    connect: axum::extract::ConnectInfo<std::net::SocketAddr>,
    Path(model): Path<String>,
    headers: HeaderMap,
) -> Response {
    let model = model.strip_prefix("models/").unwrap_or(&model).to_owned();
    let inner = proxy::retrieve_model(
        State(state.clone()),
        connect,
        Path(model),
        with_bearer(&headers),
    )
    .await;
    let resp = translate_catalog(&state, inner, model_from_card).await;
    missing_key_hint(&headers, resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::StreamRewriter;

    #[test]
    fn request_translates_turns_tools_and_config() {
        let body = json!({
            "systemInstruction": {"parts": [{"text": "be brief"}, {"text": "be kind"}]},
            "contents": [
                {"role": "user", "parts": [{"text": "list files"}, {"text": "in /tmp"}]},
                {"role": "model", "parts": [
                    {"text": "thinking hard", "thought": true},
                    {"text": "Sure."},
                    {"functionCall": {"name": "ls", "args": {"path": "/tmp"}}},
                    {"functionCall": {"id": "ls__abc", "name": "ls", "args": {"path": "/"}}},
                ]},
                {"role": "user", "parts": [
                    {"functionResponse": {"id": "ls__abc", "name": "ls", "response": {"output": "etc"}}},
                    {"functionResponse": {"name": "ls", "response": {"output": "a.txt"}}},
                ]},
                {"role": "user", "parts": [
                    {"text": "and this?"},
                    {"inlineData": {"mimeType": "image/png", "data": "AAAA"}},
                ]},
            ],
            "tools": [
                {"functionDeclarations": [{
                    "name": "ls",
                    "description": "list",
                    "parameters": {"type": "OBJECT", "properties": {
                        "path": {"type": "STRING"},
                        "type": {"type": "STRING", "enum": ["OBJECT"]},
                    }, "required": ["path"]},
                }, {
                    "name": "cat",
                    "parametersJsonSchema": {"type": "object", "properties": {}},
                }]},
                {"googleSearch": {}},
            ],
            "toolConfig": {"functionCallingConfig": {"mode": "ANY", "allowedFunctionNames": ["ls"]}},
            "generationConfig": {
                "temperature": 0, "topP": 1, "topK": 40, "maxOutputTokens": 256,
                "stopSequences": ["END"], "thinkingConfig": {"thinkingBudget": 0},
                "responseMimeType": "application/json",
                "responseSchema": {"type": "OBJECT", "properties": {"n": {"type": "INTEGER"}}},
            },
            "safetySettings": [{"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"}],
        });
        let chat = generate_request_to_chat(&body, "gemini-pro", false).expect("translates");
        assert_eq!(
            chat,
            json!({
                "model": "gemini-pro",
                "messages": [
                    {"role": "system", "content": "be brief\nbe kind"},
                    {"role": "user", "content": "list files\nin /tmp"},
                    {"role": "assistant", "content": "Sure.", "tool_calls": [
                        {"id": "call_1_0", "type": "function",
                         "function": {"name": "ls", "arguments": "{\"path\":\"/tmp\"}"}},
                        {"id": "ls__abc", "type": "function",
                         "function": {"name": "ls", "arguments": "{\"path\":\"/\"}"}},
                    ]},
                    {"role": "tool", "tool_call_id": "ls__abc", "content": "{\"output\":\"etc\"}"},
                    // No id: the first unanswered call of that name.
                    {"role": "tool", "tool_call_id": "call_1_0", "content": "{\"output\":\"a.txt\"}"},
                    {"role": "user", "content": [
                        {"type": "text", "text": "and this?"},
                        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
                    ]},
                ],
                "temperature": 0,
                "top_p": 1,
                "max_tokens": 256,
                "stop": ["END"],
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "response", "strict": false,
                    "schema": {"type": "object", "properties": {"n": {"type": "integer"}}},
                }},
                "tools": [
                    {"type": "function", "function": {"name": "ls", "description": "list",
                        "parameters": {"type": "object", "properties": {
                            "path": {"type": "string"},
                            // A property called `type` keeps its schema;
                            // enum values are data, not type names.
                            "type": {"type": "string", "enum": ["OBJECT"]},
                        }, "required": ["path"]}}},
                    {"type": "function", "function": {"name": "cat", "description": "",
                        "parameters": {"type": "object", "properties": {}}}},
                ],
                "tool_choice": {"type": "function", "function": {"name": "ls"}},
            })
        );
    }

    #[test]
    fn request_stream_asks_for_usage_and_refusals_are_client_errors() {
        let body = json!({"contents": [{"parts": [{"text": "hi"}]}]});
        let chat = generate_request_to_chat(&body, "m", true).expect("translates");
        assert_eq!(chat["stream"], json!(true));
        assert_eq!(chat["stream_options"], json!({"include_usage": true}));
        assert_eq!(chat["messages"], json!([{"role": "user", "content": "hi"}]));

        for (body, needle) in [
            (json!({}), "contents is not specified"),
            (json!({"contents": []}), "contents is not specified"),
            (
                json!({"contents": [{"parts": [{"text": "hi"}]}], "cachedContent": "cachedContents/x"}),
                "cachedContent",
            ),
            (
                json!({"contents": [{"parts": [{"text": "hi"}]}],
                       "generationConfig": {"candidateCount": 2}}),
                "candidateCount",
            ),
            (
                json!({"contents": [{"parts": [{"fileData": {
                    "fileUri": "https://x/f", "mimeType": "application/pdf"}}]}]}),
                "fileData",
            ),
        ] {
            let err = generate_request_to_chat(&body, "m", false).expect_err("refused");
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn tool_choice_modes() {
        let choice =
            |mode: Value| tool_choice_to_chat(Some(&json!({"functionCallingConfig": mode})));
        assert_eq!(choice(json!({"mode": "AUTO"})), Some(json!("auto")));
        assert_eq!(choice(json!({"mode": "NONE"})), Some(json!("none")));
        assert_eq!(choice(json!({"mode": "ANY"})), Some(json!("required")));
        assert_eq!(
            choice(json!({"mode": "ANY", "allowedFunctionNames": ["a", "b"]})),
            Some(json!("required"))
        );
        assert_eq!(choice(json!({"mode": "MODE_UNSPECIFIED"})), None);
    }

    #[test]
    fn buffered_response_translates_text_calls_and_usage() {
        let chat = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "running",
                    "reasoning_content": "hmm",
                    "tool_calls": [{"id": "call_1", "type": "function",
                                    "function": {"name": "ls", "arguments": "{\"path\":\"/\"}"}},
                                   {"type": "function",
                                    "function": {"name": "pwd", "arguments": "not json"}}],
                },
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
                      "completion_tokens_details": {"reasoning_tokens": 2},
                      "prompt_tokens_details": {"cached_tokens": 4}},
        });
        assert_eq!(
            chat_response_to_generate(&chat, "gemini-pro"),
            json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [
                        {"text": "hmm", "thought": true},
                        {"text": "running"},
                        {"functionCall": {"id": "call_1", "name": "ls", "args": {"path": "/"}}},
                        {"functionCall": {"name": "pwd", "args": {}}},
                    ]},
                    "finishReason": "STOP",
                    "index": 0,
                }],
                "modelVersion": "gemini-pro",
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5,
                                  "totalTokenCount": 17, "thoughtsTokenCount": 2,
                                  "cachedContentTokenCount": 4},
            })
        );
        let length =
            json!({"choices": [{"message": {"content": "cut"}, "finish_reason": "length"}]});
        let out = chat_response_to_generate(&length, "m");
        assert_eq!(out["candidates"][0]["finishReason"], json!("MAX_TOKENS"));
        assert!(out.get("usageMetadata").is_none());
    }

    fn chunk(delta: Value, finish: Option<&str>) -> String {
        format!(
            "data: {}\n\n",
            json!({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
        )
    }

    #[test]
    fn stream_translates_text_then_closing_calls_and_usage() {
        let mut t = GeminiStreamTranslator::new("gemini-pro", true);
        let mut out = Vec::new();
        out.extend(t.feed(chunk(json!({"role": "assistant"}), None).as_bytes()));
        out.extend(t.feed(chunk(json!({"content": "Hel"}), None).as_bytes()));
        // An event split across reads.
        let split = chunk(json!({"content": "lo"}), None);
        out.extend(t.feed(&split.as_bytes()[..10]));
        out.extend(t.feed(&split.as_bytes()[10..]));
        out.extend(
            t.feed(
                chunk(
                    json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                       "function": {"name": "ls", "arguments": "{\"pa"}}]}),
                    None,
                )
                .as_bytes(),
            ),
        );
        out.extend(
            t.feed(
                chunk(
                    json!({"tool_calls": [{"index": 0, "function": {"arguments": "th\":\"/\"}"}}]}),
                    None,
                )
                .as_bytes(),
            ),
        );
        out.extend(t.feed(chunk(json!({}), Some("tool_calls")).as_bytes()));
        out.extend(t.feed(
            b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4}}\n\n",
        ));
        assert!(!t.finished());
        out.extend(t.feed(b"data: [DONE]\n\n"));
        assert!(t.finished());
        let text = String::from_utf8(out).expect("utf8");
        let events: Vec<Value> = text
            .split("\r\n\r\n")
            .filter(|e| !e.is_empty())
            .map(|e| serde_json::from_str(e.strip_prefix("data: ").expect("data")).expect("json"))
            .collect();
        assert_eq!(
            events,
            vec![
                json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hel"}]}, "index": 0}],
                       "modelVersion": "gemini-pro"}),
                json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "lo"}]}, "index": 0}],
                       "modelVersion": "gemini-pro"}),
                json!({"candidates": [{"content": {"role": "model", "parts": [
                            {"functionCall": {"id": "call_1", "name": "ls", "args": {"path": "/"}}}]},
                        "finishReason": "STOP", "index": 0}],
                       "modelVersion": "gemini-pro",
                       "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 4,
                                         "totalTokenCount": 7}}),
            ]
        );
        // Nothing after the end.
        assert!(t
            .feed(chunk(json!({"content": "late"}), None).as_bytes())
            .is_empty());
        assert!(t.finalize().is_empty());
    }

    #[test]
    fn stream_without_sse_is_one_json_array() {
        let mut t = GeminiStreamTranslator::new("m", false);
        let mut out = t.feed(chunk(json!({"content": "ok"}), None).as_bytes());
        out.extend(t.feed(chunk(json!({}), Some("length")).as_bytes()));
        // No `[DONE]`: the end of the relay closes the array.
        out.extend(t.finalize());
        let parsed: Value = serde_json::from_slice(&out).expect("one JSON array");
        assert_eq!(parsed.as_array().map(Vec::len), Some(2));
        assert_eq!(
            parsed[1]["candidates"][0]["finishReason"],
            json!("MAX_TOKENS")
        );

        let mut empty = GeminiStreamTranslator::new("m", false);
        let closed = empty.finalize();
        let parsed: Value = serde_json::from_slice(&closed).expect("array");
        assert_eq!(parsed[0]["candidates"][0]["finishReason"], json!("STOP"));
    }

    #[test]
    fn stream_in_band_error_ends_with_a_bare_google_error() {
        let mut t = GeminiStreamTranslator::new("m", true);
        let mut out = t.feed(chunk(json!({"content": "ok"}), None).as_bytes());
        let failed = t.feed(
            b"data: {\"error\":{\"message\":\"upstream exploded\",\"type\":\"server_error\"}}\n\n",
        );
        assert!(t.finished());
        assert_eq!(
            serde_json::from_slice::<Value>(&failed).expect("bare JSON"),
            json!({"error": {"code": 500, "message": "upstream exploded", "status": "INTERNAL"}})
        );
        out.extend(failed);
        assert!(t.finalize().is_empty());

        let mut array = GeminiStreamTranslator::new("m", false);
        let mut out = array.feed(chunk(json!({"content": "ok"}), None).as_bytes());
        out.extend(array.abort("relay broke"));
        let parsed: Value = serde_json::from_slice(&out).expect("closed array");
        assert_eq!(parsed[1]["error"]["status"], json!("INTERNAL"));
    }

    #[test]
    fn actions_and_alt() {
        assert_eq!(
            split_action("gemini-2.5-pro:generateContent"),
            Some(("gemini-2.5-pro", Action::Generate))
        );
        assert_eq!(
            split_action("llama3:8b:streamGenerateContent"),
            Some(("llama3:8b", Action::StreamGenerate))
        );
        assert_eq!(
            split_action("vendor/model:countTokens"),
            Some(("vendor/model", Action::CountTokens))
        );
        assert_eq!(split_action("gemini-2.5-pro"), None);
        assert_eq!(split_action("m:embedContent"), None);
        assert_eq!(split_action(":generateContent"), None);
        assert!(wants_sse(Some("alt=sse")));
        assert!(wants_sse(Some("foo=1&alt=sse")));
        assert!(!wants_sse(Some("alt=json")));
        assert!(!wants_sse(None));
    }

    #[test]
    fn api_key_header_becomes_the_bearer_unless_one_is_sent() {
        let mut headers = HeaderMap::new();
        headers.insert(API_KEY_HEADER, HeaderValue::from_static("sk-gemini"));
        assert_eq!(
            with_bearer(&headers).get(header::AUTHORIZATION).unwrap(),
            "Bearer sk-gemini"
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        assert_eq!(
            with_bearer(&headers).get(header::AUTHORIZATION).unwrap(),
            "Bearer other"
        );
    }

    #[tokio::test]
    async fn a_keyless_401_names_the_gemini_header() {
        let refused = || {
            gemini_error(
                StatusCode::UNAUTHORIZED,
                "missing or malformed Authorization header",
            )
        };
        let hinted = missing_key_hint(&HeaderMap::new(), refused());
        assert_eq!(hinted.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(hinted.into_body(), 4096)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&body).contains("x-goog-api-key"));
        // A key that was sent and refused keeps the pipeline's own answer.
        let mut sent = HeaderMap::new();
        sent.insert(API_KEY_HEADER, HeaderValue::from_static("wrong"));
        let kept = missing_key_hint(&sent, refused());
        let body = axum::body::to_bytes(kept.into_body(), 4096)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&body).contains("Authorization header"));
    }

    #[test]
    fn model_card_becomes_a_gemini_model() {
        let card = json!({"id": "gemini-pro", "description": "d", "context_length": 1000,
                          "max_output_tokens": null});
        assert_eq!(
            model_from_card(&card),
            json!({"name": "models/gemini-pro", "baseModelId": "gemini-pro", "version": "",
                   "displayName": "gemini-pro", "description": "d", "inputTokenLimit": 1000,
                   "supportedGenerationMethods": ["generateContent", "streamGenerateContent", "countTokens"]})
        );
    }
}
