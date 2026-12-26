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

/// Google-format 404 for unmounted `/v1beta` paths (called by `proxy::v1_fallback`).
pub(crate) fn not_found(request_id: &str) -> Response {
    with_request_id(gemini_error(StatusCode::NOT_FOUND, "Not Found"), request_id)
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

    fn take_id(&mut self, id: &str) {
        if let Some(at) = self.0.iter().position(|(_, existing)| existing == id) {
            self.0.remove(at);
        }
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
            let id = match str_field(response, "id").filter(|id| !id.is_empty()) {
                Some(explicit) => {
                    pending.take_id(explicit);
                    explicit.to_owned()
                }
                None => pending
                    .take(name)
                    .unwrap_or_else(|| format!("call_{turn}_{k}")),
            };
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

/// `toolConfig.functionCallingConfig` → chat `tool_choice` and any `ANY`- or
/// `VALIDATED`-mode `allowedFunctionNames` subset that must narrow the offered
/// `tools`.
fn tool_choice_to_chat(config: Option<&Value>) -> (Option<Value>, Option<Vec<String>>) {
    let Some(calling) = config
        .and_then(|c| c.get("functionCallingConfig"))
        .and_then(Value::as_object)
    else {
        return (None, None);
    };
    let allowed = || -> Vec<String> {
        calling
            .get("allowedFunctionNames")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    match str_field(calling, "mode") {
        Some("AUTO") => (Some(json!("auto")), None),
        Some("VALIDATED") => {
            let names = allowed();
            (Some(json!("auto")), (!names.is_empty()).then_some(names))
        }
        Some("NONE") => (Some(json!("none")), None),
        Some("ANY") => {
            let names = allowed();
            match names.as_slice() {
                [only] => (
                    Some(json!({"type": "function", "function": {"name": only}})),
                    Some(names),
                ),
                [] => (Some(json!("required")), None),
                _ => (Some(json!("required")), Some(names)),
            }
        }
        _ => (None, None),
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
    let mut tools = tools_to_chat(request.get("tools"));
    if !tools.is_empty() {
        let (choice, allowed_names) = tool_choice_to_chat(request.get("toolConfig"));
        if let Some(allowed) = allowed_names {
            let matches_allowed = |tool: &Value| {
                tool.get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|name| allowed.iter().any(|a| a == name))
            };
            let named_choice = choice.as_ref().is_some_and(Value::is_object);
            if !named_choice {
                tools.retain(matches_allowed);
                if tools.is_empty() {
                    return Err("allowedFunctionNames matched no declared function".to_owned());
                }
            } else if !tools.iter().any(matches_allowed) {
                return Err("allowedFunctionNames matched no declared function".to_owned());
            }
        }
        out["tools"] = Value::Array(tools);
        if let Some(choice) = choice {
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
    let prompt = prompt.max(0);
    let completion = completion.max(0);
    let thoughts = thoughts.max(0);
    let total = match to_int(usage.get("total_tokens")).max(0) {
        0 => prompt.saturating_add(completion),
        total => total,
    };
    let mut out = json!({
        "promptTokenCount": prompt,
        "candidatesTokenCount": completion.saturating_sub(thoughts),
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

/// A chat tool call → a `functionCall` part. Gemini's `args` must be a JSON
/// object; returns `None` if `arguments` does not parse as one (e.g. a
/// truncated or malformed upstream payload).
fn function_call_part(id: Option<&str>, name: &str, arguments: &str) -> Option<Value> {
    let args = serde_json::from_str::<Value>(arguments)
        .ok()
        .filter(Value::is_object)?;
    let mut call = json!({"name": name, "args": args});
    if let Some(id) = id.filter(|id| !id.is_empty()) {
        call["id"] = json!(id);
    }
    Some(json!({"functionCall": call}))
}

/// Reasoning text an OpenAI-compatible upstream reports beside the answer
/// (`reasoning_content`, or `reasoning`), surfaced as a thought part.
fn reasoning_of(message: &Value) -> Option<&str> {
    ["reasoning_content", "reasoning"]
        .iter()
        .find_map(|k| message.get(*k).and_then(Value::as_str))
        .filter(|r| !r.is_empty())
}

/// Map a chat-compatible upstream's error object to a Google-appropriate HTTP
/// status and message.
fn upstream_error_status(error: &Value) -> (StatusCode, String) {
    let (error_type, message) = crate::responses_translate::error_parts(error);
    let status = match error_type.as_str() {
        "rate_limit" | "rate_limit_error" => StatusCode::TOO_MANY_REQUESTS,
        "overloaded_error" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_GATEWAY,
    };
    (status, message)
}

/// Convert a buffered chat completion to a `GenerateContentResponse`.
/// Rejects HTTP-200 error objects, missing/empty `choices`, and unparseable
/// tool-call arguments on non-truncated responses.
pub fn chat_response_to_generate(chat: &Value, model: &str) -> Result<Value, (StatusCode, String)> {
    if let Some(error) = chat.get("error").filter(|e| !e.is_null()) {
        return Err(upstream_error_status(error));
    }
    let Some(choice) = chat
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "upstream returned an unexpected completion payload".to_owned(),
        ));
    };
    let finish = choice.get("finish_reason").and_then(Value::as_str);
    let truncated = finish == Some("length");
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
        let parsed = function_call_part(
            call.get("id").and_then(Value::as_str),
            function.get("name").and_then(Value::as_str).unwrap_or(""),
            function
                .get("arguments")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        match parsed {
            Some(part) => parts.push(part),
            None if truncated => {}
            None => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    "upstream returned invalid tool call arguments".to_owned(),
                ));
            }
        }
    }
    let mut out = json!({
        "candidates": [{
            "content": {"role": "model", "parts": parts},
            "finishReason": finish_reason(finish),
            "index": 0,
        }],
        "modelVersion": model,
    });
    if let Some(usage) = chat.get("usage").filter(|u| u.is_object()) {
        out["usageMetadata"] = usage_metadata(usage);
    }
    Ok(out)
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
    /// True once the closing chunk or a terminal error has been emitted:
    /// subsequent bytes (including anything after `[DONE]`) are ignored.
    closed: bool,
    /// True only on a failure/cap-exceeded abort: `StreamRewriter::finished()`
    /// returns this so `translate_stream` drops the inner relay on failure,
    /// while on a normal `[DONE]` it drains the inner relay to EOF so the chat
    /// relay settles `successful_rpm` and half-open health trials as complete.
    aborted: bool,
    /// Whether `[DONE]` was observed from the upstream.
    saw_done: bool,
    /// Whether an array element went out (the next one needs a comma).
    emitted: bool,
    /// Chat tool index → the call being assembled, in index order.
    calls: std::collections::BTreeMap<i64, OpenCall>,
    /// Total argument bytes buffered across all open tool calls.
    tool_arg_bytes: usize,
    /// Per-stream ceiling on buffered tool-call argument bytes.
    max_tool_bytes: usize,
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
        self.aborted
    }

    fn abort(&mut self, message: &str) -> Vec<u8> {
        if self.closed {
            return Vec::new();
        }
        self.fail(500, message)
    }
}

impl GeminiStreamTranslator {
    #[cfg(test)]
    pub fn new(model: &str, sse: bool) -> Self {
        Self::with_max_tool_bytes(model, sse, crate::sse::MAX_EVENT_BYTES)
    }

    pub fn with_max_tool_bytes(model: &str, sse: bool, max_tool_bytes: usize) -> Self {
        Self {
            model: model.to_owned(),
            sse,
            buf: Vec::new(),
            closed: false,
            aborted: false,
            saw_done: false,
            emitted: false,
            calls: std::collections::BTreeMap::new(),
            tool_arg_bytes: 0,
            max_tool_bytes,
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
        self.closed = true;
        self.aborted = true;
        self.calls.clear();
        self.buf.clear();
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
            self.saw_done = true;
            return self.finish_stream();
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
            const MAX_TOOL_CALLS: usize = 1024;
            if !self.calls.contains_key(&index) && self.calls.len() >= MAX_TOOL_CALLS {
                return self.fail(502, "upstream tool call count exceeded the relay cap");
            }
            let open = self.calls.entry(index).or_insert_with(|| OpenCall {
                id: None,
                name: String::new(),
                arguments: String::new(),
            });
            if let Some(id) = call.get("id").and_then(Value::as_str) {
                if open.id.is_none() {
                    let next_total = self.tool_arg_bytes.saturating_add(id.len());
                    if next_total > self.max_tool_bytes {
                        return self.fail(
                            502,
                            &format!(
                                "upstream tool call arguments exceeded the relay cap of {} bytes",
                                self.max_tool_bytes
                            ),
                        );
                    }
                    self.tool_arg_bytes = next_total;
                    open.id = Some(id.to_owned());
                }
            }
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                if open.name.is_empty() && !name.is_empty() {
                    let next_total = self.tool_arg_bytes.saturating_add(name.len());
                    if next_total > self.max_tool_bytes {
                        return self.fail(
                            502,
                            &format!(
                                "upstream tool call arguments exceeded the relay cap of {} bytes",
                                self.max_tool_bytes
                            ),
                        );
                    }
                    self.tool_arg_bytes = next_total;
                    open.name = name.to_owned();
                }
            }
            if let Some(fragment) = function.get("arguments").and_then(Value::as_str) {
                let next_total = self.tool_arg_bytes.saturating_add(fragment.len());
                if next_total > self.max_tool_bytes {
                    return self.fail(
                        502,
                        &format!(
                            "upstream tool call arguments exceeded the relay cap of {} bytes",
                            self.max_tool_bytes
                        ),
                    );
                }
                self.tool_arg_bytes = next_total;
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

    /// Emit the closing chunk (assembled function calls, finish reason, usage)
    /// once the stream reached completion (`[DONE]` or EOF with a finish reason).
    fn finish_stream(&mut self) -> Vec<u8> {
        if self.closed {
            return Vec::new();
        }
        self.closed = true;
        self.buf.clear();
        let truncated = self.finish.as_deref() == Some("length");
        let mut parts = Vec::new();
        for call in std::mem::take(&mut self.calls).into_values() {
            match function_call_part(call.id.as_deref(), &call.name, &call.arguments) {
                Some(part) => parts.push(part),
                None if truncated => {}
                None => {
                    return self.fail(502, "upstream returned invalid tool call arguments");
                }
            }
        }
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
        let mut out = self.emit(&last);
        out.extend(self.close());
        out
    }

    /// The closing chunk for a stream that ended at EOF: parse any residual
    /// unterminated event, then close if the upstream signalled completion
    /// (`[DONE]` or a `finish_reason`) or fail if the stream truncated without
    /// completion evidence.
    pub fn finalize(&mut self) -> Vec<u8> {
        if self.closed {
            return Vec::new();
        }
        let mut out = Vec::new();
        // A final event the upstream closed on without its blank-line
        // delimiter is still in the buffer: read it now.
        let tail = std::mem::take(&mut self.buf);
        if !tail.iter().all(u8::is_ascii_whitespace) {
            out.extend(self.handle_block(&tail));
            if self.closed {
                return out;
            }
        }
        if !self.saw_done && self.finish.is_none() {
            out.extend(self.fail(502, "upstream closed the stream before completion"));
            return out;
        }
        out.extend(self.finish_stream());
        out
    }

    /// Feed raw relayed bytes as they arrive; returns the chunks that became
    /// complete.
    pub fn feed(&mut self, raw: &[u8]) -> Vec<u8> {
        if self.closed {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.buf.extend_from_slice(raw);
        crate::anthropic::normalize_crlf(&mut self.buf);
        while let Some(pos) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.buf.drain(..pos + 2).collect();
            out.extend(self.handle_block(&block[..block.len() - 2]));
            if self.closed {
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
    model_action: Result<Path<String>, axum::extract::rejection::PathRejection>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    const PATH: &str = "/v1beta/models";
    let arrived = std::time::Instant::now();
    let mut auth_headers = with_bearer(&headers);
    let request_id = proxy::request_id(&auth_headers);
    if auth_headers.get("x-request-id").is_none() {
        if let Ok(value) = HeaderValue::from_str(&request_id) {
            auth_headers.insert("x-request-id", value);
        }
    }
    let principal = match messages::authenticate_surface(&state, peer, &auth_headers, PATH).await {
        Ok(principal) => principal,
        Err(response) => {
            return missing_key_hint(&headers, gemini_envelope(&state, response).await)
        }
    };
    let Path(model_action) = match model_action {
        Ok(path) => path,
        Err(rejection) => {
            return with_request_id(
                gemini_error(rejection.status(), &rejection.body_text()),
                &request_id,
            );
        }
    };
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
    let authenticated = proxy::Authenticated {
        principal,
        arrived,
        claude_login: None,
    };
    let inner = proxy::serve_chat(
        state.clone(),
        peer,
        auth_headers,
        proxy::InboundBody::Translated(chat, body.len()),
        Some(authenticated),
    )
    .await;
    if !inner.status().is_success() {
        return gemini_envelope(&state, inner).await;
    }
    if stream {
        let sse = wants_sse(query.as_deref());
        let max_tool_bytes = if config.max_request_body_bytes > 0 {
            config.max_request_body_bytes
        } else {
            crate::sse::MAX_EVENT_BYTES
        };
        let mut resp = messages::translate_stream(
            inner,
            GeminiStreamTranslator::with_max_tool_bytes(&model, sse, max_tool_bytes),
        );
        if !sse {
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        return resp;
    }
    let (mut parts, inner_body) = inner.into_parts();
    let inner_request_id = parts
        .headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&request_id)
        .to_owned();
    let Ok(bytes) = axum::body::to_bytes(inner_body, state.max_response_bytes).await else {
        return with_request_id(
            gemini_error(
                StatusCode::BAD_GATEWAY,
                "upstream response exceeded the response size limit",
            ),
            &inner_request_id,
        );
    };
    let Some(chat) = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
    else {
        return with_request_id(
            gemini_error(StatusCode::BAD_GATEWAY, "upstream returned a non-JSON body"),
            &inner_request_id,
        );
    };
    let translated = match chat_response_to_generate(&chat, &model) {
        Ok(translated) => translated,
        Err((status, message)) => {
            return with_request_id(gemini_error(status, &message), &inner_request_id);
        }
    };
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
    if let Err(response) = proxy::resolve_model(state, &config, principal, &chat, false, request_id)
    {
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
    // Post-guardrail estimate using the chat prompt estimator, matching chat
    // admission (including assistant tool_calls function names and arguments).
    let estimate = crate::routing::estimate_prompt_tokens(&chat);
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
    let inner_request_id = parts
        .headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Ok(bytes) = axum::body::to_bytes(body, state.max_response_bytes).await else {
        let err = gemini_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to read model catalog response",
        );
        return match inner_request_id {
            Some(id) => with_request_id(err, &id),
            None => err,
        };
    };
    let Some(parsed) = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
    else {
        let err = gemini_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to decode model catalog response",
        );
        return match inner_request_id {
            Some(id) => with_request_id(err, &id),
            None => err,
        };
    };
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
    model: Result<Path<String>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
) -> Response {
    let auth_headers = with_bearer(&headers);
    let Path(model) = match model {
        Ok(path) => path,
        Err(rejection) => {
            if let Err(response) =
                messages::authenticate_surface(&state, connect.0, &auth_headers, "/v1beta/models")
                    .await
            {
                return missing_key_hint(&headers, gemini_envelope(&state, response).await);
            }
            let request_id = proxy::request_id(&auth_headers);
            return with_request_id(
                gemini_error(rejection.status(), &rejection.body_text()),
                &request_id,
            );
        }
    };
    let model = model.strip_prefix("models/").unwrap_or(&model).to_owned();
    let inner =
        proxy::retrieve_model(State(state.clone()), connect, Path(model), auth_headers).await;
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
        assert_eq!(choice(json!({"mode": "AUTO"})), (Some(json!("auto")), None));
        assert_eq!(choice(json!({"mode": "NONE"})), (Some(json!("none")), None));
        assert_eq!(
            choice(json!({"mode": "ANY"})),
            (Some(json!("required")), None)
        );
        assert_eq!(
            choice(json!({"mode": "ANY", "allowedFunctionNames": ["a", "b"]})),
            (
                Some(json!("required")),
                Some(vec!["a".to_owned(), "b".to_owned()])
            )
        );
        assert_eq!(choice(json!({"mode": "MODE_UNSPECIFIED"})), (None, None));

        // ANY with multiple allowedFunctionNames narrows the offered tools so
        // excluded functions cannot be selected.
        let req = json!({
            "contents": [{"role": "user", "parts": [{"text": "go"}]}],
            "tools": [{"functionDeclarations": [
                {"name": "a"}, {"name": "b"}, {"name": "c"}
            ]}],
            "toolConfig": {"functionCallingConfig": {
                "mode": "ANY",
                "allowedFunctionNames": ["a", "b"],
            }},
        });
        let chat = generate_request_to_chat(&req, "m", false).expect("narrowed");
        let offered: Vec<&str> = chat["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["function"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(offered, vec!["a", "b"]);
        assert_eq!(chat["tool_choice"], json!("required"));

        // An allowlist matching no declared function is refused.
        let empty = json!({
            "contents": [{"role": "user", "parts": [{"text": "go"}]}],
            "tools": [{"functionDeclarations": [{"name": "a"}]}],
            "toolConfig": {"functionCallingConfig": {
                "mode": "ANY",
                "allowedFunctionNames": ["missing"],
            }},
        });
        assert!(generate_request_to_chat(&empty, "m", false).is_err());

        // VALIDATED mode with allowedFunctionNames narrows tools (both multi
        // and single name) while keeping tool_choice: "auto".
        for allowed in [vec!["a", "b"], vec!["b"]] {
            let req = json!({
                "contents": [{"role": "user", "parts": [{"text": "go"}]}],
                "tools": [{"functionDeclarations": [
                    {"name": "a"}, {"name": "b"}, {"name": "c"}
                ]}],
                "toolConfig": {"functionCallingConfig": {
                    "mode": "VALIDATED",
                    "allowedFunctionNames": allowed,
                }},
            });
            let chat = generate_request_to_chat(&req, "m", false).expect("validated");
            let offered: Vec<&str> = chat["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["function"]["name"].as_str().unwrap())
                .collect();
            assert_eq!(offered, allowed);
            assert_eq!(chat["tool_choice"], json!("auto"));
        }
        let missing_validated = json!({
            "contents": [{"role": "user", "parts": [{"text": "go"}]}],
            "tools": [{"functionDeclarations": [{"name": "a"}]}],
            "toolConfig": {"functionCallingConfig": {
                "mode": "VALIDATED",
                "allowedFunctionNames": ["missing"],
            }},
        });
        assert!(generate_request_to_chat(&missing_validated, "m", false).is_err());
    }

    #[test]
    fn explicit_id_tool_response_consumes_pending_call() {
        let req = json!({
            "contents": [
                {"role": "model", "parts": [
                    {"functionCall": {"id": "A", "name": "lookup", "args": {"q": "1"}}},
                    {"functionCall": {"id": "B", "name": "lookup", "args": {"q": "2"}}},
                ]},
                {"role": "user", "parts": [
                    {"functionResponse": {"id": "A", "name": "lookup", "response": {"r": 1}}},
                    {"functionResponse": {"name": "lookup", "response": {"r": 2}}},
                ]},
            ]
        });
        let chat = generate_request_to_chat(&req, "m", false).expect("valid");
        let msgs = chat["messages"].as_array().unwrap();
        assert_eq!(msgs[1]["tool_call_id"], json!("A"));
        assert_eq!(msgs[2]["tool_call_id"], json!("B"));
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
                                    "function": {"name": "pwd", "arguments": "{}"}}],
                },
                "finish_reason": "tool_calls",
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
                      "completion_tokens_details": {"reasoning_tokens": 2},
                      "prompt_tokens_details": {"cached_tokens": 4}},
        });
        assert_eq!(
            chat_response_to_generate(&chat, "gemini-pro").expect("valid"),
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
        let out = chat_response_to_generate(&length, "m").expect("length");
        assert_eq!(out["candidates"][0]["finishReason"], json!("MAX_TOKENS"));
        assert!(out.get("usageMetadata").is_none());

        // Truncated tool-call arguments are omitted on `length`, not turned into `{}`.
        let truncated_tool = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "tool_calls": [{"id": "c1", "type": "function",
                                    "function": {"name": "lookup", "arguments": "{\"q\": \"cut"}}],
                },
                "finish_reason": "length",
            }]
        });
        let out = chat_response_to_generate(&truncated_tool, "m").expect("truncated");
        assert_eq!(out["candidates"][0]["finishReason"], json!("MAX_TOKENS"));
        assert_eq!(out["candidates"][0]["content"]["parts"], json!([]));

        // Malformed tool-call arguments on a non-truncated completion fail.
        let bad_tool = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "tool_calls": [{"type": "function",
                                    "function": {"name": "pwd", "arguments": "not json"}}],
                },
                "finish_reason": "tool_calls",
            }]
        });
        assert_eq!(
            chat_response_to_generate(&bad_tool, "m").unwrap_err().0,
            StatusCode::BAD_GATEWAY
        );

        // HTTP-200 error objects and missing choices are rejected.
        let err_obj = json!({"error": {"message": "unavailable", "type": "overloaded_error"}});
        assert_eq!(
            chat_response_to_generate(&err_obj, "m").unwrap_err().0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            chat_response_to_generate(&json!({}), "m").unwrap_err().0,
            StatusCode::BAD_GATEWAY
        );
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
        // Normal `[DONE]` keeps `finished()` false so `translate_stream`
        // drains the inner chat relay to EOF and settles `successful_rpm`.
        assert!(!t.finished());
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

        // Clean EOF with neither `[DONE]` nor `finish_reason` fails instead of
        // fabricating `STOP`.
        let mut empty = GeminiStreamTranslator::new("m", false);
        let closed = empty.finalize();
        let parsed: Value = serde_json::from_slice(&closed).expect("array");
        assert_eq!(parsed[0]["error"]["code"], json!(502));
        assert_eq!(parsed[0]["error"]["status"], json!("INTERNAL"));
    }

    #[test]
    fn stream_ignores_bytes_after_done_in_same_read() {
        let mut t = GeminiStreamTranslator::new("m", true);
        let mut combined = chunk(json!({"content": "hi"}), Some("stop"));
        combined.push_str("data: [DONE]\n\n");
        combined.push_str(&chunk(json!({"content": "trailing"}), None));
        let out = t.feed(combined.as_bytes());
        let text = String::from_utf8(out).expect("utf8");
        assert!(
            !text.contains("trailing"),
            "bytes after [DONE] leaked: {text}"
        );
        assert!(t.finalize().is_empty());
    }

    #[test]
    fn stream_enforces_tool_argument_cap_and_handles_truncated_calls() {
        let mut capped = GeminiStreamTranslator::with_max_tool_bytes("m", true, 8);
        let out = capped.feed(
            chunk(
                json!({"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                                       "function": {"name": "ls", "arguments": "{\"path\":\"/too-long\"}"}}]}),
                None,
            )
            .as_bytes(),
        );
        assert!(capped.finished());
        let err: Value = serde_json::from_slice(&out).expect("error JSON");
        assert_eq!(err["error"]["code"], json!(502));

        // Truncated tool arguments on `length` are omitted instead of `{}`.
        let mut trunc = GeminiStreamTranslator::new("m", false);
        let mut out = trunc.feed(
            chunk(
                json!({"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                                       "function": {"name": "lookup", "arguments": "{\"q\":\"cut"}}]}),
                None,
            )
            .as_bytes(),
        );
        out.extend(trunc.feed(chunk(json!({}), Some("length")).as_bytes()));
        out.extend(trunc.feed(b"data: [DONE]\n\n"));
        let parsed: Value = serde_json::from_slice(&out).expect("array");
        assert_eq!(
            parsed[0]["candidates"][0]["finishReason"],
            json!("MAX_TOKENS")
        );
        assert_eq!(parsed[0]["candidates"][0]["content"]["parts"], json!([]));
    }

    #[tokio::test]
    async fn v1beta_fallback_returns_google_not_found() {
        let resp = proxy::v1_fallback(HeaderMap::new(), "/v1beta/unknown".parse().unwrap()).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("body");
        let parsed: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(parsed["error"]["code"], json!(404));
        assert_eq!(parsed["error"]["status"], json!("NOT_FOUND"));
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
