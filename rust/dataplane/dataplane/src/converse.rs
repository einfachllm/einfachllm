//! Amazon Bedrock's Converse API for `protocol: bedrock_converse` targets.
//!
//! InvokeModel (`protocol: bedrock`, [`crate::bedrock`]) carries each model's
//! own native body, which is the Anthropic Messages shape only for Claude.
//! Converse is Bedrock's one request and response shape for every model it
//! serves — Mistral, Llama, Amazon Nova, Cohere, Claude and the rest — so
//! this is the protocol that reaches the non-Anthropic part of the catalog.
//!
//! The adapter sits between the Anthropic Messages shape and Converse, in
//! both directions, so a Converse target joins the Anthropic relay paths
//! unchanged:
//!
//! - request: the Messages body (the client's own on `/v1/messages`, or the
//!   OpenAI → Messages translation on every other surface) becomes a
//!   Converse body ([`messages_body_to_converse`]);
//! - buffered answer: the Converse object becomes the Messages object the
//!   model would have answered ([`response_to_message`]);
//! - stream: the Converse events, in the same AWS event-stream frames as
//!   InvokeModel, become Anthropic events and are handed to the shared
//!   [`anthropic::StreamTranslator`] ([`StreamDecoder`]), so chunk emission,
//!   tool-call bookkeeping and token metering stay in one place.
//!
//! Signing and framing are InvokeModel's ([`crate::bedrock`]); only the path
//! and the payloads differ.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;

use serde_json::{json, Map, Value};

use crate::{anthropic, bedrock};
use einfachllm_core::metering::to_int;

/// `{base}/model/{id}/converse` or `…/converse-stream`, the model id
/// percent-encoded as for InvokeModel.
pub fn converse_url(base_url: &str, model_id: &str, stream: bool) -> String {
    bedrock::model_url(
        base_url,
        model_id,
        if stream {
            "converse-stream"
        } else {
            "converse"
        },
    )
}

// ---------------------------------------------------------------------------
// Request: Anthropic Messages → Converse
// ---------------------------------------------------------------------------

/// The Converse image formats, by the media type a Messages image names.
fn image_format(media_type: &str) -> Option<&'static str> {
    match media_type.to_ascii_lowercase().as_str() {
        "image/png" => Some("png"),
        "image/jpeg" | "image/jpg" => Some("jpeg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        _ => None,
    }
}

/// A Messages `image` block as a Converse `image` block. Converse takes the
/// bytes inline (or an S3 location, which a client cannot name here); a URL
/// source has no Converse form, and fetching it on the client's behalf would
/// turn the gateway into a fetcher of arbitrary URLs.
fn image_block(block: &Map<String, Value>) -> Result<Value, String> {
    let source = block.get("source").and_then(Value::as_object);
    match source.and_then(|s| s.get("type")).and_then(Value::as_str) {
        Some("base64") => {
            let source = source.expect("matched above");
            let media_type = source
                .get("media_type")
                .and_then(Value::as_str)
                .unwrap_or("");
            let format = image_format(media_type).ok_or_else(|| {
                format!("image media type '{media_type}' is not supported by Bedrock Converse (png, jpeg, gif, webp)")
            })?;
            Ok(json!({"image": {
                "format": format,
                "source": {"bytes": source.get("data").cloned().unwrap_or(json!(""))},
            }}))
        }
        _ => Err("Bedrock Converse takes images inline only: send the image as a base64 data: URL, not a link".to_owned()),
    }
}

/// A Messages `document` block (a base64 PDF or plain text) as a Converse
/// `document` block. Converse requires a name, unique within the request.
fn document_block(block: &Map<String, Value>, counter: &mut usize) -> Result<Value, String> {
    *counter += 1;
    let name = format!("document-{counter}");
    let source = block.get("source").and_then(Value::as_object);
    let (format, bytes) = match source.and_then(|s| s.get("type")).and_then(Value::as_str) {
        Some("base64")
            if source
                .and_then(|s| s.get("media_type"))
                .and_then(Value::as_str)
                == Some("application/pdf") =>
        {
            ("pdf", source.and_then(|s| s.get("data")).cloned())
        }
        Some("text") => {
            let text = source
                .and_then(|s| s.get("data"))
                .and_then(Value::as_str)
                .unwrap_or("");
            (
                "txt",
                Some(Value::String(
                    base64::engine::general_purpose::STANDARD.encode(text),
                )),
            )
        }
        _ => {
            return Err(
                "Bedrock Converse takes documents inline only: a base64 PDF or plain text"
                    .to_owned(),
            )
        }
    };
    Ok(json!({"document": {
        "format": format,
        "name": name,
        "source": {"bytes": bytes.unwrap_or(json!(""))},
    }}))
}

/// A `tool_result` block's content, as Converse tool-result content.
fn tool_result_content(content: Option<&Value>, documents: &mut usize) -> Result<Value, String> {
    let blocks = match content {
        None | Some(Value::Null) => vec![json!({"text": ""})],
        Some(Value::String(text)) => vec![json!({"text": text})],
        Some(Value::Array(parts)) => {
            let mut out = Vec::new();
            for part in parts.iter().filter_map(Value::as_object) {
                match part.get("type").and_then(Value::as_str) {
                    Some("text") => out.push(json!({
                        "text": part.get("text").cloned().unwrap_or(json!(""))
                    })),
                    Some("image") => out.push(image_block(part)?),
                    Some("document") => out.push(document_block(part, documents)?),
                    _ => {}
                }
            }
            if out.is_empty() {
                out.push(json!({"text": ""}));
            }
            out
        }
        Some(other) => vec![json!({"text": other.to_string()})],
    };
    Ok(Value::Array(blocks))
}

/// One message's content as Converse content blocks. Blank text blocks are
/// left out: Converse refuses them, and they carry nothing.
fn content_blocks(content: Option<&Value>, documents: &mut usize) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    match content {
        Some(Value::String(text)) => {
            if !text.trim().is_empty() {
                out.push(json!({"text": text}));
            }
        }
        Some(Value::Array(blocks)) => {
            for block in blocks.iter().filter_map(Value::as_object) {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
                        if !text.trim().is_empty() {
                            out.push(json!({"text": text}));
                        }
                    }
                    Some("image") => out.push(image_block(block)?),
                    Some("document") => out.push(document_block(block, documents)?),
                    Some("tool_use") => out.push(json!({"toolUse": {
                        "toolUseId": block.get("id").cloned().unwrap_or(json!("")),
                        "name": block.get("name").cloned().unwrap_or(json!("")),
                        "input": block.get("input").cloned().unwrap_or(json!({})),
                    }})),
                    Some("tool_result") => {
                        let mut result = json!({
                            "toolUseId": block.get("tool_use_id").cloned().unwrap_or(json!("")),
                            "content": tool_result_content(block.get("content"), documents)?,
                        });
                        if block.get("is_error").and_then(Value::as_bool) == Some(true) {
                            result["status"] = json!("error");
                        }
                        out.push(json!({"toolResult": result}));
                    }
                    // Earlier reasoning, handed back as the model produced it
                    // (Claude refuses a tool-use turn whose thinking is gone).
                    Some("thinking") => {
                        let mut text = json!({
                            "text": block.get("thinking").cloned().unwrap_or(json!(""))
                        });
                        if let Some(signature) = block.get("signature").filter(|s| s.is_string()) {
                            text["signature"] = signature.clone();
                        }
                        out.push(json!({"reasoningContent": {"reasoningText": text}}));
                    }
                    Some("redacted_thinking") => out.push(json!({"reasoningContent": {
                        "redactedContent": block.get("data").cloned().unwrap_or(json!(""))
                    }})),
                    // Server tools, citations' search results and block types
                    // this side has no name for have no Converse form.
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

/// The `toolConfig` for the declared tools, or `None` when there is none to
/// send. `history_uses_tools` says whether the conversation already holds
/// tool blocks, which Converse refuses without a `toolConfig`.
///
/// Converse has no `tool_choice: none` and no way to forbid parallel tool
/// calls. A restriction the client set is never silently dropped: `none` is
/// honoured by declaring no tools, which is possible only while the
/// conversation holds no tool blocks; otherwise, like a parallel-call ban,
/// it is the client's 400.
fn tool_config(
    tools: &[Value],
    choice: Option<&Value>,
    history_uses_tools: bool,
) -> Result<Option<Value>, String> {
    // Only client tools (a name and an input schema) have a Converse form;
    // Anthropic's server tools (`web_search_…`, `bash_…`) do not.
    let specs: Vec<Value> = tools
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|tool| {
            let schema = tool.get("input_schema")?;
            let mut spec = json!({
                "name": tool.get("name").cloned().unwrap_or(json!("")),
                "inputSchema": {"json": schema},
            });
            if let Some(description) = tool
                .get("description")
                .filter(|d| d.as_str().is_some_and(|d| !d.is_empty()))
            {
                spec["description"] = description.clone();
            }
            Some(json!({"toolSpec": spec}))
        })
        .collect();
    if specs.is_empty() {
        return Ok(None);
    }
    let kind = choice.and_then(|c| c.get("type")).and_then(Value::as_str);
    if kind == Some("none") {
        if history_uses_tools {
            return Err(
                "tool_choice 'none' cannot be enforced on Bedrock Converse once the \
                        conversation holds tool calls: Converse has no 'none' and needs the \
                        tools declared"
                    .to_owned(),
            );
        }
        return Ok(None);
    }
    if choice
        .and_then(|c| c.get("disable_parallel_tool_use"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(
            "parallel tool calls cannot be disabled on Bedrock Converse \
                    (parallel_tool_calls: false / disable_parallel_tool_use)"
                .to_owned(),
        );
    }
    let mut config = json!({"tools": specs});
    let chosen = match kind {
        Some("auto") => Some(json!({"auto": {}})),
        Some("any") => Some(json!({"any": {}})),
        Some("tool") => Some(json!({"tool": {
            "name": choice.and_then(|c| c.get("name")).cloned().unwrap_or(json!(""))
        }})),
        _ => None,
    };
    if let Some(chosen) = chosen {
        config["toolChoice"] = chosen;
    }
    Ok(Some(config))
}

/// A Messages `system` value (or a system turn's content) as Converse system
/// blocks; blank text is left out, Converse refuses it.
fn system_blocks(content: Option<&Value>) -> Vec<Value> {
    match content {
        Some(Value::String(text)) if !text.trim().is_empty() => vec![json!({"text": text})],
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .filter(|text| !text.trim().is_empty())
            .map(|text| json!({"text": text}))
            .collect(),
        _ => Vec::new(),
    }
}

/// Convert an Anthropic Messages body into a Converse body. The model id
/// travels in the URL and streaming is chosen by the endpoint, so neither
/// appears in the body.
///
/// `Err` is the client's request having no Converse form (an image named by
/// URL, a document type Converse does not read): a 400 for the caller, not a
/// failure of the provider.
pub fn messages_body_to_converse(body: &Value) -> Result<Value, String> {
    let empty = Map::new();
    let obj = body.as_object().unwrap_or(&empty);
    let mut documents = 0usize;
    // Converse requires the roles to alternate, where Messages lets
    // consecutive turns share one (several tool results, a user turn after
    // them): consecutive same-role turns are merged, and a turn with nothing
    // Converse can carry is left out rather than sent empty.
    let mut messages: Vec<Value> = Vec::new();
    // Converse has no system turn inside `messages`: a mid-conversation
    // instruction joins the system prompt instead of being left out.
    let mut system = system_blocks(obj.get("system"));
    if let Some(detail) = crate::messages::untranslatable_role(body) {
        return Err(detail);
    }
    for msg in obj
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        let role = match msg.get("role").and_then(Value::as_str) {
            Some("assistant") => "assistant",
            Some("user") => "user",
            Some("system") => {
                system.extend(system_blocks(msg.get("content")));
                continue;
            }
            _ => continue,
        };
        let blocks = content_blocks(msg.get("content"), &mut documents)?;
        if blocks.is_empty() {
            continue;
        }
        match messages.last_mut() {
            Some(last) if last["role"] == role => last["content"]
                .as_array_mut()
                .expect("built as an array")
                .extend(blocks),
            _ => messages.push(json!({"role": role, "content": blocks})),
        }
    }
    let mut out = Map::new();
    let history_uses_tools = messages.iter().any(|m| {
        m["content"].as_array().is_some_and(|blocks| {
            blocks
                .iter()
                .any(|b| b.get("toolUse").is_some() || b.get("toolResult").is_some())
        })
    });
    out.insert("messages".into(), Value::Array(messages));
    if !system.is_empty() {
        out.insert("system".into(), Value::Array(system));
    }
    let mut inference = Map::new();
    if let Some(max) = obj.get("max_tokens").filter(|v| !v.is_null()) {
        inference.insert("maxTokens".into(), max.clone());
    }
    if let Some(t) = obj.get("temperature").filter(|v| !v.is_null()) {
        inference.insert("temperature".into(), t.clone());
    }
    if let Some(p) = obj.get("top_p").filter(|v| !v.is_null()) {
        inference.insert("topP".into(), p.clone());
    }
    if let Some(stop) = obj
        .get("stop_sequences")
        .filter(|s| s.as_array().is_some_and(|a| !a.is_empty()))
    {
        inference.insert("stopSequences".into(), stop.clone());
    }
    if !inference.is_empty() {
        out.insert("inferenceConfig".into(), Value::Object(inference));
    }
    if let Some(config) = tool_config(
        obj.get("tools")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        obj.get("tool_choice"),
        history_uses_tools,
    )? {
        out.insert("toolConfig".into(), config);
    }
    // Model-specific fields Converse has no slot for ride in
    // `additionalModelRequestFields`, named as the model reads them.
    let mut additional = Map::new();
    for key in ["thinking", "top_k"] {
        if let Some(value) = obj.get(key).filter(|v| !v.is_null()) {
            additional.insert(key.into(), value.clone());
        }
    }
    if !additional.is_empty() {
        out.insert(
            "additionalModelRequestFields".into(),
            Value::Object(additional),
        );
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Response: Converse → Anthropic Messages
// ---------------------------------------------------------------------------

/// A Converse stop reason in the Messages vocabulary. A guardrail or content
/// filter that stopped the answer is Anthropic's `refusal`; the rest share
/// their names.
fn stop_reason(reason: Option<&str>) -> Value {
    match reason {
        Some("guardrail_intervened") | Some("content_filtered") => json!("refusal"),
        Some(other) => json!(other),
        None => Value::Null,
    }
}

/// Converse's usage block in the Messages spelling: `input_tokens` without
/// the cache reads and writes, which travel separately (the semantics both
/// APIs share).
fn usage_block(usage: Option<&Value>) -> Value {
    let count = |key: &str| to_int(usage.and_then(|u| u.get(key)));
    json!({
        "input_tokens": count("inputTokens"),
        "output_tokens": count("outputTokens"),
        "cache_read_input_tokens": count("cacheReadInputTokens"),
        "cache_creation_input_tokens": count("cacheWriteInputTokens"),
    })
}

fn message_id() -> String {
    format!("msg_{}", &uuid::Uuid::new_v4().simple().to_string()[..24])
}

/// A buffered Converse answer as the Messages object the model would have
/// answered; `None` when the body is not a Converse object (the dispatcher
/// treats that as a failed attempt, like an unreadable Messages body).
/// `model` is the upstream model id, which a Converse answer does not echo.
pub fn response_to_message(payload: &Value, model: &str) -> Option<Value> {
    let output = payload.get("output")?.get("message")?;
    let mut content = Vec::new();
    for block in output
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(text) = block.get("text").and_then(Value::as_str) {
            content.push(json!({"type": "text", "text": text}));
        } else if let Some(tool) = block.get("toolUse") {
            content.push(json!({
                "type": "tool_use",
                "id": tool.get("toolUseId").cloned().unwrap_or(json!("")),
                "name": tool.get("name").cloned().unwrap_or(json!("")),
                "input": tool.get("input").cloned().unwrap_or(json!({})),
            }));
        } else if let Some(reasoning) = block.get("reasoningContent") {
            if let Some(text) = reasoning.get("reasoningText") {
                content.push(json!({
                    "type": "thinking",
                    "thinking": text.get("text").cloned().unwrap_or(json!("")),
                    "signature": text.get("signature").cloned().unwrap_or(json!("")),
                }));
            } else if let Some(data) = reasoning.get("redactedContent") {
                content.push(json!({"type": "redacted_thinking", "data": data}));
            }
        }
    }
    Some(json!({
        "id": message_id(),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason(payload.get("stopReason").and_then(Value::as_str)),
        "stop_sequence": null,
        "usage": usage_block(payload.get("usage")),
    }))
}

/// [`response_to_message`] over raw bytes, serialized.
pub fn translate_buffered(body: &[u8], model: &str) -> Option<Vec<u8>> {
    let payload: Value = serde_json::from_slice(body).ok()?;
    let message = response_to_message(&payload, model)?;
    Some(serde_json::to_vec(&message).expect("serializable"))
}

// ---------------------------------------------------------------------------
// Stream: Converse events → Anthropic events
// ---------------------------------------------------------------------------

/// The kind of content block open at a Converse index.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Block {
    Text,
    Thinking,
    ToolUse,
}

/// Unwraps a ConverseStream body and re-tells its events as the Anthropic
/// events the shared translator reads.
///
/// Converse opens a text block implicitly (its first delta), reports the
/// stop reason in `messageStop` and the token counts afterwards in a
/// separate `metadata` event; Messages opens every block with
/// `content_block_start` and carries stop reason and output usage together
/// in `message_delta`. So text and reasoning blocks are opened on their
/// first delta, and the stop reason waits for the usage that follows it.
pub struct StreamDecoder {
    buf: Vec<u8>,
    model: String,
    started: bool,
    open: BTreeSet<(i64, Block)>,
    /// Redacted reasoning by block index: Messages carries it whole in the
    /// `content_block_start` of a `redacted_thinking` block, so the bytes
    /// are gathered until the block closes.
    redacted: BTreeMap<i64, Vec<u8>>,
    stop_reason: Option<String>,
    finished: bool,
}

impl StreamDecoder {
    /// `model` is the upstream model id the `message_start` names.
    pub fn new(model: &str) -> Self {
        Self {
            buf: Vec::new(),
            model: model.to_owned(),
            started: false,
            open: BTreeSet::new(),
            redacted: BTreeMap::new(),
            stop_reason: None,
            finished: false,
        }
    }

    /// Feed raw upstream bytes; returns the SSE bytes to forward now. A
    /// stream error (an exception frame, a checksum or length that cannot be
    /// read) is `Err`, as on InvokeModel.
    pub fn feed(
        &mut self,
        raw: &[u8],
        translator: &mut anthropic::StreamTranslator,
    ) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(raw);
        let mut out = Vec::new();
        while let Some(frame) = bedrock::take_frame(&mut self.buf)? {
            let (event_type, payload) = bedrock::frame_message(&frame)?;
            let Some(event_type) = event_type else {
                continue;
            };
            let Ok(data) = serde_json::from_slice::<Value>(payload) else {
                continue;
            };
            for (name, event) in self.events(&event_type, &data)? {
                out.extend(translator.feed_event(Some(name), &event));
            }
        }
        Ok(out)
    }

    const MAX_OPEN_BLOCKS: usize = 1024;
    const MAX_REDACTED_BLOCKS: usize = 1024;
    const MAX_REDACTED_BYTES: usize = 4 * 1024 * 1024;

    fn open_block(
        &mut self,
        index: i64,
        block: Block,
        out: &mut Vec<(&'static str, Value)>,
    ) -> Result<(), String> {
        if self.open.iter().any(|(i, _)| *i == index) {
            return Ok(());
        }
        let content_block = match block {
            Block::Text => json!({"type": "text", "text": ""}),
            Block::Thinking => json!({"type": "thinking", "thinking": ""}),
            Block::ToolUse => return Ok(()),
        };
        if self.open.len() >= Self::MAX_OPEN_BLOCKS {
            return Err("bedrock converse stream exceeded open content block limit".to_owned());
        }
        self.open.insert((index, block));
        out.push((
            "content_block_start",
            json!({"type": "content_block_start", "index": index, "content_block": content_block}),
        ));
        Ok(())
    }

    fn close_block(&mut self, index: i64, out: &mut Vec<(&'static str, Value)>) {
        if let Some(bytes) = self.redacted.remove(&index) {
            out.push((
                "content_block_start",
                json!({"type": "content_block_start", "index": index, "content_block": {
                    "type": "redacted_thinking",
                    "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                }}),
            ));
            out.push((
                "content_block_stop",
                json!({"type": "content_block_stop", "index": index}),
            ));
            return;
        }
        let before = self.open.len();
        self.open.retain(|(i, _)| *i != index);
        if self.open.len() != before {
            out.push((
                "content_block_stop",
                json!({"type": "content_block_stop", "index": index}),
            ));
        }
    }

    /// The Anthropic events one Converse event stands for, in order.
    fn events(
        &mut self,
        event_type: &str,
        data: &Value,
    ) -> Result<Vec<(&'static str, Value)>, String> {
        let mut out = Vec::new();
        if self.finished {
            return Ok(out);
        }
        if !self.started {
            self.started = true;
            out.push((
                "message_start",
                json!({"type": "message_start", "message": {
                    "id": message_id(),
                    "type": "message",
                    "role": "assistant",
                    "model": self.model,
                    "content": [],
                    "stop_reason": null,
                    "stop_sequence": null,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                }}),
            ));
        }
        let index = to_int(data.get("contentBlockIndex"));
        match event_type {
            "contentBlockStart" => {
                if let Some(tool) = data.get("start").and_then(|s| s.get("toolUse")) {
                    if !self.open.iter().any(|(i, _)| *i == index)
                        && self.open.len() >= Self::MAX_OPEN_BLOCKS
                    {
                        return Err(
                            "bedrock converse stream exceeded open content block limit".to_owned()
                        );
                    }
                    self.open.insert((index, Block::ToolUse));
                    out.push((
                        "content_block_start",
                        json!({"type": "content_block_start", "index": index, "content_block": {
                            "type": "tool_use",
                            "id": tool.get("toolUseId").cloned().unwrap_or(json!("")),
                            "name": tool.get("name").cloned().unwrap_or(json!("")),
                            "input": {},
                        }}),
                    ));
                }
            }
            "contentBlockDelta" => {
                let delta = data.get("delta");
                if let Some(text) = delta.and_then(|d| d.get("text")).and_then(Value::as_str) {
                    self.open_block(index, Block::Text, &mut out)?;
                    out.push((
                        "content_block_delta",
                        json!({"type": "content_block_delta", "index": index,
                               "delta": {"type": "text_delta", "text": text}}),
                    ));
                } else if let Some(input) = delta
                    .and_then(|d| d.get("toolUse"))
                    .and_then(|t| t.get("input"))
                    .and_then(Value::as_str)
                {
                    out.push((
                        "content_block_delta",
                        json!({"type": "content_block_delta", "index": index,
                               "delta": {"type": "input_json_delta", "partial_json": input}}),
                    ));
                } else if let Some(redacted) = delta
                    .and_then(|d| d.get("reasoningContent"))
                    .and_then(|r| r.get("redactedContent"))
                    .and_then(Value::as_str)
                {
                    // The blob arrives base64-encoded in the JSON payload;
                    // chunks are decoded and joined, so a block split over
                    // several deltas is re-encoded whole.
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(redacted) {
                        let current_bytes: usize = self.redacted.values().map(Vec::len).sum();
                        if (!self.redacted.contains_key(&index)
                            && self.redacted.len() >= Self::MAX_REDACTED_BLOCKS)
                            || current_bytes.saturating_add(bytes.len()) > Self::MAX_REDACTED_BYTES
                        {
                            return Err("bedrock converse stream exceeded redacted content limit"
                                .to_owned());
                        }
                        self.redacted.entry(index).or_default().extend(bytes);
                    }
                } else if let Some(reasoning) = delta.and_then(|d| d.get("reasoningContent")) {
                    self.open_block(index, Block::Thinking, &mut out)?;
                    if let Some(text) = reasoning.get("text").and_then(Value::as_str) {
                        out.push((
                            "content_block_delta",
                            json!({"type": "content_block_delta", "index": index,
                                   "delta": {"type": "thinking_delta", "thinking": text}}),
                        ));
                    }
                    if let Some(signature) = reasoning.get("signature").and_then(Value::as_str) {
                        out.push((
                            "content_block_delta",
                            json!({"type": "content_block_delta", "index": index,
                                   "delta": {"type": "signature_delta", "signature": signature}}),
                        ));
                    }
                }
            }
            "contentBlockStop" => self.close_block(index, &mut out),
            "messageStop" => {
                let open: BTreeSet<i64> = self
                    .open
                    .iter()
                    .map(|(i, _)| *i)
                    .chain(self.redacted.keys().copied())
                    .collect();
                for index in open {
                    self.close_block(index, &mut out);
                }
                self.stop_reason = data
                    .get("stopReason")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            "metadata" => {
                self.finished = true;
                out.push((
                    "message_delta",
                    json!({"type": "message_delta",
                           "delta": {"stop_reason": stop_reason(self.stop_reason.as_deref()),
                                     "stop_sequence": null},
                           "usage": usage_block(data.get("usage"))}),
                ));
                out.push(("message_stop", json!({"type": "message_stop"})));
            }
            // `messageStart` is the message_start already sent; anything
            // else is an event type this side has no name for.
            _ => {}
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_system_turn_joins_the_system_prompt_and_an_unknown_role_is_refused() {
        let body = json!({"system": "be brief", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "system", "content": "answer in German"},
            {"role": "user", "content": "go on"}]});
        let out = messages_body_to_converse(&body).expect("convertible");
        assert_eq!(
            out["system"],
            json!([{"text": "be brief"}, {"text": "answer in German"}])
        );
        assert_eq!(out["messages"].as_array().unwrap().len(), 1);
        let body = json!({"messages": [{"role": "function", "content": "x"}]});
        assert!(messages_body_to_converse(&body)
            .unwrap_err()
            .contains("messages[0]"));
    }

    fn converse(body: Value) -> Value {
        messages_body_to_converse(&body).expect("convertible")
    }

    #[test]
    fn url_names_the_converse_actions() {
        assert_eq!(
            converse_url("https://h/", "mistral.mistral-large-2407-v1:0", false),
            "https://h/model/mistral.mistral-large-2407-v1%3A0/converse"
        );
        assert_eq!(
            converse_url("https://h", "eu.amazon.nova-pro-v1:0", true),
            "https://h/model/eu.amazon.nova-pro-v1%3A0/converse-stream"
        );
    }

    #[test]
    fn body_maps_system_inference_config_and_drops_the_envelope_fields() {
        let out = converse(json!({
            "model": "m", "stream": true, "max_tokens": 64, "temperature": 0.2,
            "top_p": 0.9, "stop_sequences": ["END"], "metadata": {"user_id": "u"},
            "system": "be brief",
            "messages": [{"role": "user", "content": "hi"}],
        }));
        assert_eq!(
            out,
            json!({
                "messages": [{"role": "user", "content": [{"text": "hi"}]}],
                "system": [{"text": "be brief"}],
                "inferenceConfig": {"maxTokens": 64, "temperature": 0.2, "topP": 0.9,
                                    "stopSequences": ["END"]},
            })
        );
    }

    #[test]
    fn consecutive_turns_of_one_role_are_merged_and_blank_text_is_dropped() {
        let out = converse(json!({"messages": [
            {"role": "user", "content": "question"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "  "},
                {"type": "tool_use", "id": "t1", "name": "a", "input": {"x": 1}},
                {"type": "tool_use", "id": "t2", "name": "b", "input": {}},
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "one"}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t2", "is_error": true,
                                          "content": [{"type": "text", "text": "boom"}]}]},
            {"role": "user", "content": ""},
        ]}));
        assert_eq!(
            out["messages"],
            json!([
                {"role": "user", "content": [{"text": "question"}]},
                {"role": "assistant", "content": [
                    {"toolUse": {"toolUseId": "t1", "name": "a", "input": {"x": 1}}},
                    {"toolUse": {"toolUseId": "t2", "name": "b", "input": {}}},
                ]},
                {"role": "user", "content": [
                    {"toolResult": {"toolUseId": "t1", "content": [{"text": "one"}]}},
                    {"toolResult": {"toolUseId": "t2", "content": [{"text": "boom"}], "status": "error"}},
                ]},
            ])
        );
    }

    #[test]
    fn tools_and_choice_take_the_converse_shape() {
        let tools = json!([
            {"name": "get_weather", "description": "Weather", "input_schema": {"type": "object"}},
            {"type": "web_search_20250305", "name": "web_search"},
        ]);
        let out = converse(json!({"messages": [], "tools": tools,
                                  "tool_choice": {"type": "tool", "name": "get_weather"}}));
        assert_eq!(
            out["toolConfig"],
            json!({
                "tools": [{"toolSpec": {"name": "get_weather", "description": "Weather",
                                        "inputSchema": {"json": {"type": "object"}}}}],
                "toolChoice": {"tool": {"name": "get_weather"}},
            })
        );
        for (choice, expected) in [
            (json!({"type": "auto"}), Some(json!({"auto": {}}))),
            (json!({"type": "any"}), Some(json!({"any": {}}))),
            (json!({"type": "none"}), None),
        ] {
            let out = converse(json!({"messages": [], "tools": tools, "tool_choice": choice}));
            assert_eq!(out["toolConfig"].get("toolChoice"), expected.as_ref());
        }
        // `none` is honoured by declaring no tools — impossible once the
        // conversation holds tool blocks, which Converse refuses without a
        // toolConfig; a parallel-call ban has no Converse form at all.
        // Neither restriction is dropped silently.
        let none = json!({"type": "none"});
        let out = converse(json!({"messages": [{"role": "user", "content": "hi"}],
                                  "tools": tools, "tool_choice": none}));
        assert!(out.get("toolConfig").is_none());
        let with_history = json!({"tools": tools, "tool_choice": none, "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "get_weather", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "x"}]},
        ]});
        assert!(messages_body_to_converse(&with_history)
            .unwrap_err()
            .contains("tool_choice 'none'"));
        for choice in [
            json!({"type": "auto", "disable_parallel_tool_use": true}),
            json!({"type": "any", "disable_parallel_tool_use": true}),
        ] {
            assert!(messages_body_to_converse(
                &json!({"messages": [], "tools": tools, "tool_choice": choice})
            )
            .unwrap_err()
            .contains("parallel tool calls"));
        }
        // Only server tools: nothing Converse can declare.
        let out = converse(json!({"messages": [],
                                  "tools": [{"type": "web_search_20250305", "name": "w"}]}));
        assert!(out.get("toolConfig").is_none());
    }

    #[test]
    fn images_documents_and_thinking_are_carried_inline() {
        let out = converse(json!({
            "thinking": {"type": "enabled", "budget_tokens": 1024}, "top_k": 5,
            "messages": [
                {"role": "user", "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/jpg", "data": "AAA"}},
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "PDF"}},
                    {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "hi"}},
                ]},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "hmm", "signature": "sig"},
                    {"type": "redacted_thinking", "data": "xyz"},
                    {"type": "text", "text": "ok"},
                ]},
            ],
        }));
        assert_eq!(
            out["messages"][0]["content"],
            json!([
                {"image": {"format": "jpeg", "source": {"bytes": "AAA"}}},
                {"document": {"format": "pdf", "name": "document-1", "source": {"bytes": "PDF"}}},
                {"document": {"format": "txt", "name": "document-2", "source": {"bytes": "aGk="}}},
            ])
        );
        assert_eq!(
            out["messages"][1]["content"],
            json!([
                {"reasoningContent": {"reasoningText": {"text": "hmm", "signature": "sig"}}},
                {"reasoningContent": {"redactedContent": "xyz"}},
                {"text": "ok"},
            ])
        );
        assert_eq!(
            out["additionalModelRequestFields"],
            json!({"thinking": {"type": "enabled", "budget_tokens": 1024}, "top_k": 5})
        );
    }

    #[test]
    fn content_without_a_converse_form_is_the_clients_error() {
        for content in [
            json!([{"type": "image", "source": {"type": "url", "url": "https://x/y.png"}}]),
            json!([{"type": "image", "source": {"type": "base64", "media_type": "image/bmp", "data": "A"}}]),
            json!([{"type": "document", "source": {"type": "url", "url": "https://x/y.pdf"}}]),
        ] {
            assert!(
                messages_body_to_converse(
                    &json!({"messages": [{"role": "user", "content": content}]})
                )
                .is_err(),
                "{content} must be refused"
            );
        }
    }

    #[test]
    fn the_openai_translation_reaches_converse_intact() {
        // The chat surface's path: OpenAI → Messages → Converse.
        let chat = json!({"model": "m", "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": [
                {"type": "text", "text": "what is this"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBO"}},
            ]},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{\"a\":1}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "42"},
        ], "tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}]});
        let out = converse(anthropic::openai_body_to_anthropic(&chat));
        assert_eq!(out["system"], json!([{"text": "sys"}]));
        assert_eq!(
            out["messages"],
            json!([
                {"role": "user", "content": [
                    {"text": "what is this"},
                    {"image": {"format": "png", "source": {"bytes": "iVBO"}}},
                ]},
                {"role": "assistant", "content": [
                    {"toolUse": {"toolUseId": "c1", "name": "f", "input": {"a": 1}}}]},
                {"role": "user", "content": [
                    {"toolResult": {"toolUseId": "c1", "content": [{"text": "42"}]}}]},
            ])
        );
        assert_eq!(
            out["toolConfig"]["tools"][0]["toolSpec"]["name"],
            json!("f")
        );
        assert_eq!(
            out["inferenceConfig"]["maxTokens"],
            anthropic::DEFAULT_MAX_TOKENS
        );
    }

    #[test]
    fn a_buffered_answer_becomes_the_messages_object() {
        let answer = json!({
            "output": {"message": {"role": "assistant", "content": [
                {"reasoningContent": {"reasoningText": {"text": "think", "signature": "s"}}},
                {"text": "hello"},
                {"toolUse": {"toolUseId": "t1", "name": "f", "input": {"a": 1}}},
            ]}},
            "stopReason": "tool_use",
            "usage": {"inputTokens": 10, "outputTokens": 4, "totalTokens": 19,
                      "cacheReadInputTokens": 3, "cacheWriteInputTokens": 2},
            "metrics": {"latencyMs": 100},
        });
        let message = response_to_message(&answer, "mistral.large").expect("a message");
        assert_eq!(message["model"], "mistral.large");
        assert_eq!(message["stop_reason"], "tool_use");
        assert_eq!(
            message["content"],
            json!([
                {"type": "thinking", "thinking": "think", "signature": "s"},
                {"type": "text", "text": "hello"},
                {"type": "tool_use", "id": "t1", "name": "f", "input": {"a": 1}},
            ])
        );
        let usage = anthropic::message_usage(&message).expect("usage");
        assert_eq!(
            (
                usage.tokens_in,
                usage.tokens_out,
                usage.cached_tokens,
                usage.cache_write_tokens
            ),
            (15, 4, 3, 2)
        );
        // Through the chat translation: content and tool call both survive.
        let chat = anthropic::response_to_openai(&message, "public");
        assert_eq!(chat["choices"][0]["message"]["content"], "hello");
        assert_eq!(chat["choices"][0]["finish_reason"], "tool_calls");
        // A guardrail stop is a refusal; a body that is not a Converse
        // answer is no answer.
        let blocked =
            json!({"output": {"message": {"content": []}}, "stopReason": "guardrail_intervened"});
        assert_eq!(
            response_to_message(&blocked, "m").unwrap()["stop_reason"],
            "refusal"
        );
        assert!(translate_buffered(b"{\"message\": \"x\"}", "m").is_none());
        assert!(translate_buffered(b"not json", "m").is_none());
    }

    // --- stream ---------------------------------------------------------

    fn string_header(name: &str, value: &str) -> Vec<u8> {
        let mut out = vec![name.len() as u8];
        out.extend_from_slice(name.as_bytes());
        out.push(7);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        out
    }

    /// One ConverseStream frame as AWS sends it: the event JSON as the
    /// payload, named by `:event-type`.
    fn frame(event_type: &str, payload: Value) -> Vec<u8> {
        let mut headers = string_header(":event-type", event_type);
        headers.extend(string_header(":content-type", "application/json"));
        headers.extend(string_header(":message-type", "event"));
        let payload = payload.to_string();
        let total = (12 + headers.len() + payload.len() + 4) as u32;
        let mut body = Vec::new();
        body.extend_from_slice(&total.to_be_bytes());
        body.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        let prelude_crc = crc32fast::hash(&body);
        body.extend_from_slice(&prelude_crc.to_be_bytes());
        body.extend_from_slice(&headers);
        body.extend_from_slice(payload.as_bytes());
        let crc = crc32fast::hash(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        body
    }

    fn stream_bytes() -> Vec<u8> {
        [
            frame("messageStart", json!({"role": "assistant", "p": "abc"})),
            frame("contentBlockDelta", json!({"contentBlockIndex": 0, "delta": {"text": "Hel"}})),
            frame("contentBlockDelta", json!({"contentBlockIndex": 0, "delta": {"text": "lo"}})),
            frame("contentBlockStop", json!({"contentBlockIndex": 0})),
            frame("contentBlockStart", json!({"contentBlockIndex": 1,
                "start": {"toolUse": {"toolUseId": "t1", "name": "f"}}})),
            frame("contentBlockDelta", json!({"contentBlockIndex": 1,
                "delta": {"toolUse": {"input": "{\"a\":"}}})),
            frame("contentBlockDelta", json!({"contentBlockIndex": 1,
                "delta": {"toolUse": {"input": "1}"}}})),
            frame("contentBlockStop", json!({"contentBlockIndex": 1})),
            frame("messageStop", json!({"stopReason": "tool_use"})),
            frame("metadata", json!({"usage": {"inputTokens": 9, "outputTokens": 6,
                "cacheReadInputTokens": 1, "cacheWriteInputTokens": 0}, "metrics": {"latencyMs": 5}})),
        ]
        .concat()
    }

    fn sse_data(sse: &[u8]) -> Vec<Value> {
        String::from_utf8_lossy(sse)
            .split("\n\n")
            .filter_map(|block| block.lines().find_map(|l| l.strip_prefix("data: ")))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .collect()
    }

    #[test]
    fn a_stream_becomes_openai_chunks_with_tool_calls_and_usage() {
        let mut decoder = StreamDecoder::new("mistral.large");
        let mut translator = anthropic::StreamTranslator::new("public");
        let out = decoder.feed(&stream_bytes(), &mut translator).unwrap();
        let chunks = sse_data(&out);
        let text: String = chunks
            .iter()
            .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
            .collect();
        assert_eq!(text, "Hello");
        let args: String = chunks
            .iter()
            .filter_map(|c| {
                c["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
            })
            .collect();
        assert_eq!(args, "{\"a\":1}");
        assert_eq!(translator.finish_reason, Some("tool_calls"));
        assert_eq!(translator.tool_names, vec!["f".to_owned()]);
        assert_eq!(
            (
                translator.input_tokens,
                translator.output_tokens,
                translator.cached_tokens
            ),
            (10, 6, 1)
        );
    }

    #[test]
    fn a_native_stream_is_well_formed_anthropic_events() {
        let raw = stream_bytes();
        let mut decoder = StreamDecoder::new("mistral.large");
        let mut translator = anthropic::StreamTranslator::native("public");
        // One byte at a time: every frame boundary lands mid-read.
        let mut out = Vec::new();
        for byte in raw {
            out.extend(decoder.feed(&[byte], &mut translator).unwrap());
        }
        let types: Vec<String> = sse_data(&out)
            .iter()
            .map(|e| e["type"].as_str().unwrap_or("").to_owned())
            .collect();
        assert_eq!(
            types,
            [
                "message_start",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ]
        );
        let events = sse_data(&out);
        assert_eq!(events[0]["message"]["model"], "mistral.large");
        assert_eq!(events[1]["content_block"]["type"], "text");
        assert_eq!(events[9]["delta"]["stop_reason"], "tool_use");
        assert_eq!(events[9]["usage"]["output_tokens"], 6);
        assert_eq!(translator.output_tokens, 6);
    }

    #[test]
    fn reasoning_opens_a_thinking_block_and_exceptions_fail_the_stream() {
        let raw = [
            frame("messageStart", json!({"role": "assistant"})),
            frame(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"text": "hmm"}}}),
            ),
            frame(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"signature": "sig"}}}),
            ),
        ]
        .concat();
        let mut decoder = StreamDecoder::new("m");
        let mut translator = anthropic::StreamTranslator::native("m");
        let events = sse_data(&decoder.feed(&raw, &mut translator).unwrap());
        assert_eq!(events[1]["content_block"]["type"], "thinking");
        assert_eq!(
            events[2]["delta"],
            json!({"type": "thinking_delta", "thinking": "hmm"})
        );
        assert_eq!(
            events[3]["delta"],
            json!({"type": "signature_delta", "signature": "sig"})
        );

        // Redacted reasoning, split over two deltas, closes as one
        // `redacted_thinking` block carrying the whole blob.
        let mut decoder = StreamDecoder::new("m");
        let mut translator = anthropic::StreamTranslator::native("m");
        let raw = [
            frame("messageStart", json!({"role": "assistant"})),
            frame(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"redactedContent": "AAEC"}}}),
            ),
            frame(
                "contentBlockDelta",
                json!({"contentBlockIndex": 0,
                "delta": {"reasoningContent": {"redactedContent": "Aw=="}}}),
            ),
            frame("contentBlockStop", json!({"contentBlockIndex": 0})),
        ]
        .concat();
        let redacted = sse_data(&decoder.feed(&raw, &mut translator).unwrap());
        assert_eq!(
            redacted[1],
            json!({"type": "content_block_start", "index": 0,
                   "content_block": {"type": "redacted_thinking", "data": "AAECAw=="}})
        );
        assert_eq!(redacted[2]["type"], "content_block_stop");
        assert_eq!(redacted.len(), 3);

        let mut headers = string_header(":message-type", "exception");
        headers.extend(string_header(":exception-type", "throttlingException"));
        let payload = br#"{"message": "slow down"}"#;
        let total = (12 + headers.len() + payload.len() + 4) as u32;
        let mut body = Vec::new();
        body.extend_from_slice(&total.to_be_bytes());
        body.extend_from_slice(&(headers.len() as u32).to_be_bytes());
        let prelude_crc = crc32fast::hash(&body);
        body.extend_from_slice(&prelude_crc.to_be_bytes());
        body.extend_from_slice(&headers);
        body.extend_from_slice(payload);
        let crc = crc32fast::hash(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        let err = decoder.feed(&body, &mut translator).unwrap_err();
        assert_eq!(
            err,
            "bedrock stream exception throttlingException: slow down"
        );
    }

    #[test]
    fn stream_exceptions_cover_bedrock_error_types() {
        for exception in [
            "validationException",
            "internalServerException",
            "modelStreamErrorException",
            "serviceUnavailableException",
            "throttlingException",
        ] {
            let mut headers = string_header(":message-type", "exception");
            headers.extend(string_header(":exception-type", exception));
            let payload = br#"{"message": "  stop   now  "}"#;
            let total = (12 + headers.len() + payload.len() + 4) as u32;
            let mut raw = Vec::new();
            raw.extend_from_slice(&total.to_be_bytes());
            raw.extend_from_slice(&(headers.len() as u32).to_be_bytes());
            let prelude_crc = crc32fast::hash(&raw);
            raw.extend_from_slice(&prelude_crc.to_be_bytes());
            raw.extend_from_slice(&headers);
            raw.extend_from_slice(payload);
            let crc = crc32fast::hash(&raw);
            raw.extend_from_slice(&crc.to_be_bytes());
            let mut decoder = StreamDecoder::new("m");
            let mut translator = anthropic::StreamTranslator::native("m");
            let err = decoder.feed(&raw, &mut translator).unwrap_err();
            assert_eq!(
                err,
                format!("bedrock stream exception {exception}: stop now")
            );
        }
    }
}
