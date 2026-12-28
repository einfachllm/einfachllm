//! The guardrail runtime.
//!
//! A guardrail inspects the *text* of a request body and reports findings. It
//! never sees the surrounding JSON: this module owns extraction and, for
//! `mode: redact`, substitution, so every guardrail works uniformly across the
//! chat, embeddings, rerank and responses bodies.
//!
//! Two invariants carry the risk here:
//!
//! * **A `Finding` carries a category and a span, never the matched text.**
//!   Audit events are built from findings, so a finding that carried content
//!   would put prompt text in the audit log — which the deployment forbids.
//! * **`collect` and `map` must visit the same segments in the same order.**
//!   Redaction pairs the two by position: a traversal that collected one order
//!   and substituted another would write a redaction into the wrong field.
//!   The tests below pin that alignment rather than trusting it.
//!
//! The load-time half of the registry (unknown types, unsupported modes,
//! per-type validation) lives in `config::guardrails`.

pub mod lakera;
pub mod patterns;
pub mod pipeline;
pub mod presidio;

use serde_json::Value;

/// One detection in one text segment.
///
/// `span` is the `(start, end)` **character** range for redaction; `None`
/// marks a detection-only finding (a SaaS moderation verdict), usable for
/// block and log but never for redact — the registry rejects that pairing at
/// load, so it cannot reach here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub category: String,
    pub span: Option<(usize, usize)>,
}

impl Finding {
    pub fn new(category: impl Into<String>, span: Option<(usize, usize)>) -> Self {
        Finding {
            category: category.into(),
            span,
        }
    }
}

/// The JSON keys whose (possibly nested) string values are content text
/// across the OpenAI-compatible endpoints: chat `messages[].content` (a string
/// or a content-part list with `text`), responses `input` / `instructions`,
/// embeddings `input`, rerank `query` / `documents`, legacy `prompt`, and the
/// Anthropic Messages `system` prompt (a string, or text blocks — whose
/// `text` is already covered). Structural fields — model, role, tool
/// schemas — are never inspected or rewritten.
const TEXT_KEYS: &[&str] = &[
    "messages",
    "content",
    "text",
    "input",
    "instructions",
    "query",
    "documents",
    "prompt",
    "system",
];

/// How a JSON value is inspected for prompt content.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TextMode {
    /// Structure: strings here are ignored; nested objects re-evaluate keys.
    Structure,
    /// Structured container (e.g. `messages`, `input`): direct strings and
    /// strings in arrays are text; nested objects re-evaluate keys.
    Structured,
    /// Leaf text or array of structured content parts (e.g. `messages[].content`,
    /// `tool_result.content`, top-level `system`, `text`). A bare object passed
    /// directly here is stringified verbatim by protocol adapters, so it is
    /// promoted to [`TextMode::AllStrings`]; objects inside an array remain
    /// structured content parts whose keys are re-evaluated.
    LeafOrParts,
    /// Arbitrary JSON payload whose entire subtree is content text (e.g.
    /// `tool_use.input`, `tool_calls[].function.arguments`, Responses
    /// `function_call.arguments` / `function_call_output.output` /
    /// `custom_tool_call_output.output`, or a bare object at a leaf content
    /// key): every string leaf at any depth is inspected and redacted.
    /// A string that itself parses as a JSON object/array is decoded first
    /// (see [`decode_json_payload`]) so `\uXXXX` escapes cannot smuggle
    /// content past the matchers; the redacted value is re-serialized back
    /// into the JSON-string form, keeping the wire shape valid.
    AllStrings,
}

/// Decode a JSON-encoded string payload (tool `arguments`, tool outputs,
/// assembled streaming tool text) into its object/array form, or `None` when
/// it is not one. A raw scan of the encoded form misses `\uXXXX`-escaped
/// content — the provider decodes the string before executing the tool, so
/// the guardrail must inspect the same decoded text. Plain text and scalar
/// JSON strings stay raw: they are the payload itself, not an encoding.
fn decode_json_payload(text: &str) -> Option<Value> {
    let trimmed = text.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v @ (Value::Object(_) | Value::Array(_))) => Some(v),
        _ => None,
    }
}

/// The Responses calls the client executes itself: item type, the fields that
/// carry what it will run, and the name a tool policy knows the call by (the
/// declared tool type, since the items carry none). The one list behind the
/// response guardrail, the tool gate and the stream filter, so a call cannot
/// be known to one of them only. Hosted calls (`web_search_call`,
/// `code_interpreter_call`, `mcp_call`, ...) already ran at the provider when
/// the response arrives and are not listed.
const RESPONSES_CLIENT_CALLS: &[(&str, &[&str], &str)] = &[
    ("local_shell_call", &["action"], "local_shell"),
    ("shell_call", &["action"], "shell"),
    ("apply_patch_call", &["operation"], "apply_patch"),
    (
        "computer_call",
        &["action", "actions"],
        "computer_use_preview",
    ),
];

/// The payload fields and policy name of a client-executed Responses call
/// ([`RESPONSES_CLIENT_CALLS`]), `None` for every other item type.
pub fn responses_client_call(item_type: &str) -> Option<(&'static [&'static str], &'static str)> {
    RESPONSES_CLIENT_CALLS
        .iter()
        .find(|(kind, ..)| *kind == item_type)
        .map(|(_, fields, name)| (*fields, *name))
}

/// How `key` of a Responses `input[]` item other than a message, reasoning or
/// a bare content part is inspected: `None` for those. Everything such an
/// item carries is text the model reads (a command, its output, a diff, a
/// search result) unless the key is known to be structure or binary, so an
/// item type this gateway has never heard of is inspected, not waved through.
fn input_item_mode(key: &str, object: &serde_json::Map<String, Value>) -> Option<TextMode> {
    let kind = object.get("type").and_then(Value::as_str)?;
    if matches!(
        kind,
        "message"
            | "reasoning"
            | "text"
            | "input_text"
            | "output_text"
            | "image"
            | "image_url"
            | "input_image"
            | "input_file"
            | "input_audio"
    ) {
        return None;
    }
    let structure = matches!(
        key,
        "type"
            | "id"
            | "call_id"
            | "status"
            | "role"
            | "name"
            | "namespace"
            | "server_label"
            | "approval_request_id"
            | "caller"
            | "created_by"
            | "fingerprint"
            | "encrypted_content"
            | "environment"
            | "container_id"
            | "execution"
            | "tools"
    ) || matches!(
        // A screenshot and a generated image.
        (kind, key),
        ("computer_call_output", "output") | ("image_generation_call", "result")
    );
    Some(if structure {
        TextMode::Structure
    } else {
        TextMode::AllStrings
    })
}

/// How `key` of `object` holds content text. The plain keys above are
/// content wherever they sit; the text a conversation replays through tools
/// is content only in its documented shape — chat
/// `messages[].tool_calls[].function.arguments` and the legacy
/// `messages[].function_call.arguments`, the Responses `input[]` items that
/// are calls, their outputs or anything else but a message
/// ([`input_item_mode`]) and `prompt.variables`, the Anthropic Messages
/// `tool_use` block's `input` (`messages[].content[].input`), which the chat
/// translation used to serialize into `arguments` and which is scanned in
/// full, every string beneath it whatever its key, the `thinking` text of
/// Anthropic `thinking` blocks, Anthropic `document`
/// blocks (`title`, `context`, and `source.data` when `source.type == "text"`)
/// and the `title` of Anthropic `search_result` blocks.
/// Structural attribution fields like `metadata.output` or `metadata.system`
/// stay untouched. `path` is the chain of keys above `object` (arrays are
/// transparent).
fn key_text_mode(key: &str, path: &[&str], object: &serde_json::Map<String, Value>) -> TextMode {
    if path == ["input"] {
        if let Some(mode) = input_item_mode(key, object) {
            return mode;
        }
    }
    // The values a stored Responses prompt is filled in with, whatever the
    // variables are called: strings, or content parts.
    if path == ["prompt", "variables"] {
        return TextMode::Structured;
    }
    match key {
        "system" => {
            if path.is_empty() {
                TextMode::LeafOrParts
            } else {
                TextMode::Structure
            }
        }
        "content" => {
            if path == ["messages"] || path == ["messages", "content"] || path == ["input"] {
                TextMode::LeafOrParts
            } else {
                TextMode::Structured
            }
        }
        // `text` is content inside the conversation containers (chat and
        // Anthropic content parts, `system` blocks, Responses `input` parts,
        // rerank `documents`). Anywhere else — the Responses `text` output
        // config, a tool or `response_format` schema property named `text` —
        // it keeps the plain-key behaviour: strings are inspected, objects
        // re-scope by key, so schema strings are never collected or rewritten.
        "text" => {
            if matches!(
                path.first(),
                Some(&("messages" | "input" | "system" | "documents"))
            ) {
                TextMode::LeafOrParts
            } else {
                TextMode::Structured
            }
        }
        "input" => {
            if path == ["messages", "content"] {
                TextMode::AllStrings
            } else {
                TextMode::Structured
            }
        }
        // Anthropic `thinking` blocks replay model reasoning as conversation
        // content: the `thinking` text is inspected like any content part
        // (the `signature` stays structure).
        "thinking" => {
            if path.first() == Some(&"messages")
                && object.get("type").and_then(Value::as_str) == Some("thinking")
            {
                TextMode::LeafOrParts
            } else {
                TextMode::Structure
            }
        }
        // The reasoning of an earlier turn, replayed by clients of open
        // models: conversation text like `content`.
        "reasoning_content" | "reasoning" => {
            if path == ["messages"] {
                TextMode::LeafOrParts
            } else {
                TextMode::Structure
            }
        }
        "arguments" => {
            if path == ["messages", "tool_calls", "function"]
                || path == ["messages", "function_call"]
            {
                TextMode::AllStrings
            } else {
                TextMode::Structure
            }
        }
        "title" | "context" => {
            let block = object.get("type").and_then(Value::as_str);
            if path.first() == Some(&"messages")
                && (block == Some("document") || (key == "title" && block == Some("search_result")))
            {
                TextMode::AllStrings
            } else {
                TextMode::Structure
            }
        }
        "data" => {
            if path.first() == Some(&"messages")
                && path.last() == Some(&"source")
                && object.get("type").and_then(Value::as_str) == Some("text")
            {
                TextMode::AllStrings
            } else {
                TextMode::Structure
            }
        }
        _ if TEXT_KEYS.contains(&key) => TextMode::Structured,
        _ => TextMode::Structure,
    }
}

fn child_mode(
    key: &str,
    item: &Value,
    path: &[&str],
    fields: &serde_json::Map<String, Value>,
) -> TextMode {
    let mode = key_text_mode(key, path, fields);
    if mode == TextMode::LeafOrParts && item.is_object() {
        TextMode::AllStrings
    } else {
        mode
    }
}

/// Every text segment of a body, in the order [`map`] visits them.
pub fn collect(body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk(body, TextMode::Structure, &mut Vec::new(), &mut out);
    out
}

fn walk<'v>(value: &'v Value, mode: TextMode, path: &mut Vec<&'v str>, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if mode == TextMode::AllStrings {
                if let Some(decoded) = decode_json_payload(s) {
                    // `AllStrings` never reads `path` (keys are transparent),
                    // so the decoded local can be walked with its own path.
                    walk(&decoded, TextMode::AllStrings, &mut Vec::new(), out);
                    return;
                }
            }
            if mode != TextMode::Structure {
                out.push(s.clone());
            }
        }
        Value::Array(items) => {
            let elem_mode = match mode {
                TextMode::LeafOrParts => TextMode::Structured,
                other => other,
            };
            for item in items {
                walk(item, elem_mode, path, out);
            }
        }
        Value::Object(fields) => {
            if mode == TextMode::AllStrings {
                for item in fields.values() {
                    walk(item, TextMode::AllStrings, path, out);
                }
                return;
            }
            // Keys re-scope at every level, so `messages[].role` stays
            // untouched while `messages[].content` and a nested
            // `{"type": "text", "text": …}` part are both visited.
            for (key, item) in fields {
                let next_mode = child_mode(key, item, path, fields);
                path.push(key);
                walk(item, next_mode, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

/// A copy of `body` with each visited text segment replaced by the next value
/// from `replacements`, which must be as long as [`collect`]'s result.
pub fn map(body: &Value, replacements: &[String]) -> Value {
    let mut next = replacements.iter();
    substitute(body, TextMode::Structure, &mut Vec::new(), &mut next)
}

fn substitute<'a, 'v>(
    value: &'v Value,
    mode: TextMode,
    path: &mut Vec<&'v str>,
    next: &mut impl Iterator<Item = &'a String>,
) -> Value {
    match value {
        Value::String(s) => {
            if mode == TextMode::AllStrings {
                if let Some(decoded) = decode_json_payload(s) {
                    // `AllStrings` never reads `path` (keys are transparent),
                    // so the decoded local can be walked with its own path.
                    let guarded = substitute(&decoded, TextMode::AllStrings, &mut Vec::new(), next);
                    // Re-serialize into the JSON-string form: the wire field
                    // must stay a string holding JSON, exactly as it arrived.
                    return Value::String(guarded.to_string());
                }
            }
            if mode != TextMode::Structure {
                // A replacement list shorter than the collected segments is a
                // caller bug, not input: keep the original rather than panic,
                // so a mismatch degrades to "not redacted" and the block/log
                // modes still see the finding.
                next.next()
                    .map_or_else(|| value.clone(), |r| Value::String(r.clone()))
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => {
            let elem_mode = match mode {
                TextMode::LeafOrParts => TextMode::Structured,
                other => other,
            };
            Value::Array(
                items
                    .iter()
                    .map(|item| substitute(item, elem_mode, path, next))
                    .collect(),
            )
        }
        Value::Object(fields) => {
            let mut out = serde_json::Map::with_capacity(fields.len());
            if mode == TextMode::AllStrings {
                for (key, item) in fields {
                    out.insert(
                        key.clone(),
                        substitute(item, TextMode::AllStrings, path, next),
                    );
                }
                return Value::Object(out);
            }
            for (key, item) in fields {
                let next_mode = child_mode(key, item, path, fields);
                path.push(key);
                out.insert(key.clone(), substitute(item, next_mode, path, next));
                path.pop();
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Which text of a JSON value a guardrail inspects. `Body` is a `/v1`
/// request body ([`collect`] / [`map`]); the remaining extractors read MCP
/// tool payloads, A2A agent payloads and model-generated `/v1` tool calls
/// (`docs/guardrails.md`). Each extractor's `collect` and `map` share one
/// visitor, so they visit the same segments in the same order by
/// construction; the tests pin it anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extractor {
    Body,
    /// Every string leaf of a tool call's `arguments`, at any depth and
    /// whatever its key: tool arguments have no fixed shape. Keys, numbers
    /// and booleans are never touched.
    McpArguments,
    /// A tool result: the `text` of each `content[]` block of type `text`,
    /// the `text` of an embedded `resource` block, and every string leaf of
    /// `structuredContent`. Never `data` or `blob` (base64 images, audio and
    /// binaries) and never `_meta`.
    McpResult,
    /// A `resources/read` result: the `text` of each `contents[]` entry;
    /// never a `blob`.
    McpResourceContents,
    /// A `prompts/get` result: the text of each message's content block (a
    /// `text` block, or an embedded `resource` block's `text`).
    McpPromptMessages,
    /// A buffered OpenAI Chat Completions response: `arguments` of every
    /// `choices[].message.tool_calls[].function` and of the legacy
    /// `choices[].message.function_call` (string or arbitrary JSON subtree).
    /// Regular assistant text and structural fields stay untouched.
    ChatResponseToolCalls,
    /// A buffered Anthropic Messages response: every string leaf of `input`
    /// on each `content[]` block with `type == "tool_use"`. Text, thinking
    /// and structural fields stay untouched.
    MessagesResponseToolCalls,
    /// A buffered OpenAI Responses object: `arguments` of each `output[]`
    /// item with `type == "function_call"`, `input` of each `output[]` item
    /// with `type == "custom_tool_call"` and the payload of each
    /// client-executed built-in call ([`responses_client_call`]). Message
    /// text and structural fields stay untouched.
    ResponsesOutputToolCalls,
    /// One assembled `/v1` tool call's argument/input payload (either a
    /// JSON-encoded string or an arbitrary JSON object/array): every string
    /// leaf is inspected and redacted. A JSON-encoded string is decoded
    /// before inspection and re-serialized after redaction, so `\uXXXX`
    /// escapes cannot evade the matchers and the wire shape stays a string.
    ToolCallArguments,
    /// An A2A message (`params.message` on `message/send`, `message/stream`,
    /// `SendMessage`, `SendStreamingMessage`): the `text` of text parts and
    /// every string leaf of data parts across A2A 0.3 and 1.0 wire shapes.
    /// Binary file payloads (`bytes`, `raw`) and metadata are never touched.
    A2aMessage,
    /// An A2A result (`message/send`, `SendMessage`, `tasks/get`, `GetTask`,
    /// `tasks/cancel`, `CancelTask`, and streamed events): text and data parts
    /// of messages, task status messages, artifacts and history across A2A 0.3
    /// and 1.0 wrapper shapes.
    A2aResult,
}

impl Extractor {
    /// Every text segment of `value`, in the order [`Extractor::map`]
    /// substitutes them.
    pub fn collect(self, value: &Value) -> Vec<String> {
        if self == Extractor::Body {
            return collect(value);
        }
        let mut copy = value.clone();
        let mut out = Vec::new();
        visit_structured(self, &mut copy, &mut |text: &mut String| {
            out.push(text.clone())
        });
        out
    }

    /// A copy of `value` with each visited segment replaced by the next of
    /// `replacements`. A list shorter than the segments leaves the rest as
    /// they were (a caller bug degrades to "not redacted", like [`map`]).
    pub fn map(self, value: &Value, replacements: &[String]) -> Value {
        if self == Extractor::Body {
            return map(value, replacements);
        }
        let mut copy = value.clone();
        let mut next = replacements.iter();
        visit_structured(self, &mut copy, &mut |text: &mut String| {
            if let Some(replacement) = next.next() {
                *text = replacement.clone();
            }
        });
        copy
    }
}

/// The one traversal of the structured extractors (MCP, A2A and `/v1` tool-call responses).
fn visit_structured(extractor: Extractor, value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    match extractor {
        Extractor::Body => {}
        Extractor::McpArguments => every_string(value, visit),
        Extractor::ToolCallArguments => every_string_json(value, visit),
        Extractor::McpResult => {
            let Value::Object(result) = value else {
                return;
            };
            if let Some(Value::Array(blocks)) = result.get_mut("content") {
                for block in blocks {
                    content_block(block, visit);
                }
            }
            if let Some(structured) = result.get_mut("structuredContent") {
                every_string(structured, visit);
            }
        }
        Extractor::McpResourceContents => {
            let Some(Value::Array(contents)) = value.get_mut("contents") else {
                return;
            };
            for entry in contents {
                if let Some(Value::String(text)) = entry.get_mut("text") {
                    visit(text);
                }
            }
        }
        Extractor::McpPromptMessages => {
            let Some(Value::Array(messages)) = value.get_mut("messages") else {
                return;
            };
            for message in messages {
                match message.get_mut("content") {
                    Some(Value::Array(blocks)) => {
                        for block in blocks {
                            content_block(block, visit);
                        }
                    }
                    Some(block) => content_block(block, visit),
                    None => {}
                }
            }
        }
        Extractor::ChatResponseToolCalls => {
            let Some(Value::Array(choices)) = value.get_mut("choices") else {
                return;
            };
            for choice in choices {
                let Some(Value::Object(message)) = choice.get_mut("message") else {
                    continue;
                };
                if let Some(Value::Array(tool_calls)) = message.get_mut("tool_calls") {
                    for tc in tool_calls {
                        if let Some(Value::Object(function)) = tc.get_mut("function") {
                            if let Some(args) = function.get_mut("arguments") {
                                every_string_json(args, visit);
                            }
                        }
                    }
                }
                // The legacy (pre-`tool_calls`) single function call.
                if let Some(Value::Object(function)) = message.get_mut("function_call") {
                    if let Some(args) = function.get_mut("arguments") {
                        every_string_json(args, visit);
                    }
                }
            }
        }
        Extractor::MessagesResponseToolCalls => {
            let Some(Value::Array(blocks)) = value.get_mut("content") else {
                return;
            };
            for block in blocks {
                let Value::Object(fields) = block else {
                    continue;
                };
                if fields.get("type").and_then(Value::as_str) == Some("tool_use") {
                    if let Some(input) = fields.get_mut("input") {
                        every_string_json(input, visit);
                    }
                }
            }
        }
        Extractor::ResponsesOutputToolCalls => {
            let Some(Value::Array(output)) = value.get_mut("output") else {
                return;
            };
            for item in output {
                let Value::Object(fields) = item else {
                    continue;
                };
                match fields.get("type").and_then(Value::as_str) {
                    Some("function_call") => {
                        if let Some(args) = fields.get_mut("arguments") {
                            every_string_json(args, visit);
                        }
                    }
                    Some("custom_tool_call") => {
                        if let Some(input) = fields.get_mut("input") {
                            every_string_json(input, visit);
                        }
                    }
                    // The command, diff or action the client will run.
                    Some(kind) => {
                        let payload = responses_client_call(kind).map_or(&[][..], |(f, _)| f);
                        for field in payload {
                            if let Some(value) = fields.get_mut(*field) {
                                every_string_json(value, visit);
                            }
                        }
                    }
                    None => {}
                }
            }
        }
        Extractor::A2aMessage => a2a_message(value, visit),
        Extractor::A2aResult => a2a_result(value, visit),
    }
}

fn a2a_part(part: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    let Value::Object(fields) = part else {
        return;
    };
    // Always inspect `text` and `data` regardless of `kind`/`type`: an A2A 1.0
    // protobuf-JSON parser ignores unknown fields, so gating on `kind`/`type`
    // would let `{"kind": "file", "text": "..."}` or `{"kind": "text", "data": ...}`
    // bypass inspection. Genuine binary payloads live under `file` or `raw`/`url`
    // and never carry top-level `text` or `data`.
    if let Some(Value::String(text)) = fields.get_mut("text") {
        visit(text);
    }
    if let Some(data) = fields.get_mut("data") {
        every_string(data, visit);
    }
}

fn a2a_parts(container: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    let Some(Value::Array(parts)) = container.get_mut("parts") else {
        return;
    };
    for part in parts {
        a2a_part(part, visit);
    }
}

fn a2a_message(message: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    a2a_parts(message, visit);
}

fn a2a_task_or_update(obj: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    let Value::Object(fields) = obj else {
        return;
    };
    if let Some(Value::Array(parts)) = fields.get_mut("parts") {
        for part in parts {
            a2a_part(part, visit);
        }
    }
    if let Some(Value::Object(status)) = fields.get_mut("status") {
        if let Some(message) = status.get_mut("message") {
            a2a_message(message, visit);
        }
    }
    if let Some(artifact) = fields.get_mut("artifact") {
        a2a_parts(artifact, visit);
    }
    if let Some(Value::Array(artifacts)) = fields.get_mut("artifacts") {
        for artifact in artifacts {
            a2a_parts(artifact, visit);
        }
    }
    if let Some(Value::Array(history)) = fields.get_mut("history") {
        for message in history {
            a2a_message(message, visit);
        }
    }
}

fn a2a_result(result: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    a2a_task_or_update(result, visit);
    let Value::Object(fields) = result else {
        return;
    };
    for key in [
        "task",
        "message",
        "statusUpdate",
        "status_update",
        "artifactUpdate",
        "artifact_update",
    ] {
        if let Some(inner) = fields.get_mut(key) {
            a2a_task_or_update(inner, visit);
        }
    }
}

fn content_block(block: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    let Value::Object(fields) = block else {
        return;
    };
    let text = match fields.get("type").and_then(Value::as_str) {
        Some("text") => fields.get_mut("text"),
        Some("resource") => match fields.get_mut("resource") {
            Some(Value::Object(resource)) => resource.get_mut("text"),
            _ => None,
        },
        _ => None,
    };
    if let Some(Value::String(text)) = text {
        visit(text);
    }
}

fn every_string(value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    every_string_inner(value, false, visit);
}

/// Like [`every_string`], but a string leaf that parses as a JSON
/// object/array is decoded before its leaves are visited and re-serialized
/// afterwards, so `\uXXXX` escapes inside JSON-encoded tool arguments cannot
/// evade inspection and the redacted value keeps the JSON-string wire shape.
fn every_string_json(value: &mut Value, visit: &mut dyn FnMut(&mut String)) {
    every_string_inner(value, true, visit);
}

fn every_string_inner(value: &mut Value, decode_json: bool, visit: &mut dyn FnMut(&mut String)) {
    match value {
        Value::String(text) => {
            if decode_json {
                if let Some(mut decoded) = decode_json_payload(text) {
                    every_string_inner(&mut decoded, true, visit);
                    *text = decoded.to_string();
                    return;
                }
            }
            visit(text);
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| every_string_inner(item, decode_json, visit)),
        Value::Object(fields) => fields
            .values_mut()
            .for_each(|item| every_string_inner(item, decode_json, visit)),
        _ => {}
    }
}

/// Replace matched spans with `[REDACTED:<category>]`.
///
/// Overlapping spans are clipped to what an earlier replacement has not
/// already consumed, so overlaps collapse into adjacent placeholders instead
/// of leaking a fragment of the matched text.
///
/// Spans are **character** offsets; Rust indexes
/// bytes, so the text is walked by `char_indices` rather than sliced directly.
/// Slicing by the raw offsets would corrupt any body containing non-ASCII —
/// and would panic on a multi-byte boundary.
pub fn redact(text: &str, findings: &[Finding]) -> String {
    let mut spans: Vec<(usize, usize, &str)> = findings
        .iter()
        .filter_map(|f| f.span.map(|(s, e)| (s, e, f.category.as_str())))
        .collect();
    spans.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));

    // Character index -> byte offset, plus the end sentinel.
    let bounds: Vec<usize> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(text.len()))
        .collect();
    let byte_at = |chars: usize| bounds.get(chars).copied().unwrap_or(text.len());

    let mut out = String::new();
    let mut pos = 0usize; // in characters
    for (start, end, category) in spans {
        let start = start.max(pos);
        if start >= end {
            continue;
        }
        out.push_str(&text[byte_at(pos)..byte_at(start)]);
        out.push_str("[REDACTED:");
        out.push_str(category);
        out.push(']');
        pos = end;
    }
    out.push_str(&text[byte_at(pos)..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_content_bearing_keys_are_visited() {
        let body = json!({
            "model": "m",
            "messages": [
                {"role": "user", "content": "hello"},
                {"role": "user", "content": [
                    {"type": "text", "text": "part"},
                    {"type": "image_url", "image_url": {"url": "http://x/y.png"}}
                ]}
            ],
            "tools": [{"function": {"name": "f", "description": "not content"}}]
        });
        // `role`, `model`, the tool description and the image URL are
        // structure, not content, and must not be inspected or rewritten.
        assert_eq!(collect(&body), vec!["hello", "part"]);
    }

    #[test]
    fn anthropic_messages_body_is_content() {
        // The native Messages shape: a top-level system prompt (string or
        // text blocks), text blocks, replayed `thinking` text, tool-result
        // contents, and every string of a tool-use input (the text the chat
        // translation used to serialize into `arguments`), however it nests.
        // The tool input schema, the thinking signature and the tool name
        // stay structure.
        let body = json!({
            "model": "m",
            "system": "be brief",
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "hello"}]},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "private", "signature": "sig"},
                    {"type": "tool_use", "id": "t1", "name": "f",
                     "input": {"q": "x", "filters": {"emails": ["a@b.c"]}}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "found a@b.c"}
                ]}
            ],
            "tools": [{"name": "f", "input_schema": {"type": "object"}}]
        });
        assert_eq!(
            collect(&body),
            vec!["be brief", "hello", "private", "x", "a@b.c", "found a@b.c"]
        );
        // Redaction lands inside the tool input, on the same leaf.
        let mapped = map(
            &body,
            &[
                "be brief".into(),
                "hello".into(),
                "private".into(),
                "x".into(),
                "[E]".into(),
                "found".into(),
            ],
        );
        assert_eq!(
            mapped["messages"][1]["content"][1]["input"]["filters"]["emails"][0],
            "[E]"
        );
        assert_eq!(mapped["messages"][2]["content"][0]["content"], "found");
        let blocks = json!({"system": [{"type": "text", "text": "rules"}]});
        assert_eq!(collect(&blocks), vec!["rules"]);
        // `system` is the prompt only at the top of the body: a metadata
        // field of that name is structure, while the same key inside a tool
        // input is tool text like any other.
        let nested = json!({
            "metadata": {"system": "linux"},
            "messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "t", "name": "run", "input": {"system": "linux"}}
            ]}]
        });
        assert_eq!(collect(&nested), vec!["linux"]);
        assert!(collect(&json!({"metadata": {"system": "linux"}})).is_empty());
        // A lookalike outside the Messages content shape is structure.
        let lookalike = json!({"metadata": {"content": [{"input": {"q": "a@b.c"}}]}});
        assert!(collect(&lookalike).is_empty());
    }

    #[test]
    fn replayed_tool_text_is_content() {
        let body = json!({
            "messages": [
                {"role": "assistant", "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "lookup", "arguments": "{\"email\":\"a@b.c\"}"}}
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "found a@b.c"}
            ],
            "input": [
                {"type": "function_call", "call_id": "c2", "name": "shell",
                 "arguments": "{\"command\":\"curl -X PUT http://x.example\"}"},
                {"type": "function_call_output", "call_id": "c2", "output": "tool said x"},
                {"type": "custom_tool_call", "call_id": "c3", "name": "apply_patch",
                 "input": "*** Begin Patch"},
                {"type": "custom_tool_call_output", "call_id": "c3", "output": "patched"}
            ]
        });
        // JSON-stringified arguments are decoded first: the matcher sees the
        // string leaves, not the encoded wire form (`\uXXXX` escapes cannot
        // hide content).
        assert_eq!(
            collect(&body),
            vec![
                "a@b.c",
                "found a@b.c",
                "curl -X PUT http://x.example",
                "tool said x",
                "*** Begin Patch",
                "patched",
            ]
        );
        // The same key names outside their tool-call shapes are structure,
        // however deep the lookalike nests.
        let body = json!({
            "messages": [{"role": "user", "content": "hi"}],
            "metadata": {
                "output": "a@b.c",
                "arguments": "a@b.c",
                "function": {"arguments": "a@b.c"},
                "tool_calls": [{"function": {"arguments": "a@b.c"}}],
                "type": "function_call_output"
            },
            "input": [
                {"type": "message", "output": "not a tool result"},
                {"type": "message", "arguments": "not a tool call"}
            ],
            "extra": [{"type": "function_call_output", "output": "not under input"}]
        });
        assert_eq!(collect(&body), vec!["hi"]);
        let mut mapped = body.clone();
        mapped["messages"][0]["content"] = json!("HI");
        assert_eq!(map(&body, &["HI".into()]), mapped);
    }

    #[test]
    fn every_responses_input_item_is_content_unless_known_to_be_structure() {
        let secret = "a@b.c";
        for item in [
            json!({"type": "local_shell_call", "action": {"type": "exec", "command": ["cat", secret]}}),
            json!({"type": "local_shell_call_output", "output": secret}),
            json!({"type": "shell_call", "action": {"commands": [secret]}}),
            json!({"type": "shell_call_output", "output": [
                {"stdout": secret, "stderr": "", "outcome": {"type": "exit", "exit_code": 0}}]}),
            json!({"type": "apply_patch_call",
                   "operation": {"type": "create_file", "path": "a", "diff": secret}}),
            json!({"type": "apply_patch_call_output", "status": "completed", "output": secret}),
            json!({"type": "computer_call", "actions": [{"type": "type", "text": secret}]}),
            json!({"type": "mcp_call", "name": "n", "arguments": "{\"q\":\"a\\u0040b.c\"}"}),
            json!({"type": "mcp_call", "name": "n", "arguments": "{}", "output": secret}),
            json!({"type": "code_interpreter_call", "code": "x", "outputs": [{"logs": secret}]}),
            json!({"type": "a_type_of_next_year", "payload": {"deep": [secret]}}),
        ] {
            let body = json!({"input": [item]});
            let texts = collect(&body);
            assert!(texts.iter().any(|t| t == secret), "{body}: {texts:?}");
            let upper: Vec<String> = texts.iter().map(|t| t.replace(secret, "[E]")).collect();
            let mapped = map(&body, &upper).to_string();
            assert!(
                mapped.contains("[E]") && !mapped.contains(secret),
                "{mapped}"
            );
        }
        let structure = json!({"input": [
            {"type": "shell_call_output", "id": secret, "call_id": secret, "status": secret},
            {"type": "computer_call_output", "output": {"image_url": "data:image/png;base64,AA"}},
            {"type": "image_generation_call", "result": "iVBORw0KGgo="},
            {"type": "additional_tools", "role": "developer",
             "tools": [{"type": "function", "name": "f", "description": secret}]},
            {"type": "input_image", "image_url": "data:image/png;base64,AA"},
            {"type": "reasoning", "encrypted_content": secret}
        ]});
        assert!(collect(&structure).is_empty(), "{:?}", collect(&structure));
        let prompt = json!({"prompt": {"id": "pmpt_1", "version": "2", "variables": {
            "system": secret, "part": {"type": "input_text", "text": "hi"}}}});
        assert_eq!(collect(&prompt), vec![secret, "hi"]);
    }

    #[test]
    fn every_client_executed_responses_call_is_inspected() {
        let output = json!({"output": [
            {"type": "local_shell_call", "action": {"command": ["a"]}},
            {"type": "shell_call", "action": {"commands": ["b", "c"]}},
            {"type": "apply_patch_call", "operation": {"diff": "d"}},
            {"type": "computer_call", "action": {"text": "e"}},
            {"type": "computer_call", "actions": [{"text": "f"}]},
            {"type": "web_search_call", "action": {"query": "ran at the provider"}}
        ]});
        assert_eq!(
            Extractor::ResponsesOutputToolCalls.collect(&output),
            vec!["a", "b", "c", "d", "e", "f"]
        );
    }

    #[test]
    fn non_string_object_content_and_tool_fields_are_scanned_and_redacted() {
        // Non-string JSON objects placed in content, system, tool arguments or
        // tool output are stringified/forwarded by upstream translators: every
        // string leaf inside them must be collected and redacted.
        let body = json!({
            "system": {"rule": "sys a@b.c"},
            "messages": [
                {"role": "user", "content": {"x": "chat a@b.c", "nested": ["deep a@b.c"]}},
                {"role": "assistant", "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "lookup", "arguments": {"email": "arg a@b.c"}}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "c1", "content": {"k": "res a@b.c"}}
                ]}
            ],
            "input": [
                {"type": "function_call", "call_id": "f1", "name": "f",
                 "arguments": {"email": "fc a@b.c"}},
                {"type": "function_call_output", "call_id": "f1",
                 "output": {"body": "fco a@b.c"}}
            ]
        });
        let collected = collect(&body);
        for expected in [
            "sys a@b.c",
            "chat a@b.c",
            "deep a@b.c",
            "arg a@b.c",
            "res a@b.c",
            "fc a@b.c",
            "fco a@b.c",
        ] {
            assert!(
                collected.contains(&expected.to_owned()),
                "missing {expected} in {collected:?}"
            );
        }
        let redacted: Vec<String> = collected
            .iter()
            .map(|s| s.replace("a@b.c", "[REDACTED]"))
            .collect();
        let mapped = map(&body, &redacted);
        assert_eq!(mapped["system"]["rule"], "sys [REDACTED]");
        assert_eq!(mapped["messages"][0]["content"]["x"], "chat [REDACTED]");
        assert_eq!(
            mapped["messages"][0]["content"]["nested"][0],
            "deep [REDACTED]"
        );
        assert_eq!(
            mapped["messages"][1]["tool_calls"][0]["function"]["arguments"]["email"],
            "arg [REDACTED]"
        );
        assert_eq!(
            mapped["messages"][2]["content"][0]["content"]["k"],
            "res [REDACTED]"
        );
        assert_eq!(mapped["input"][0]["arguments"]["email"], "fc [REDACTED]");
        assert_eq!(mapped["input"][1]["output"]["body"], "fco [REDACTED]");
    }

    #[test]
    fn anthropic_document_blocks_are_scanned_and_base64_is_untouched() {
        let body = json!({
            "model": "m",
            "messages": [{
                "role": "user",
                "content": [
                    {
                        "type": "document",
                        "title": "Report for a@b.c",
                        "context": "Sent by a@b.c",
                        "source": {
                            "type": "text",
                            "media_type": "text/plain",
                            "data": "Body with a@b.c"
                        }
                    },
                    {
                        "type": "document",
                        "title": "PDF title",
                        "source": {
                            "type": "base64",
                            "media_type": "application/pdf",
                            "data": "JVBERi0xLjQ="
                        }
                    }
                ]
            }]
        });
        let collected = collect(&body);
        assert_eq!(
            collected,
            vec![
                "Report for a@b.c",
                "Sent by a@b.c",
                "Body with a@b.c",
                "PDF title"
            ]
        );
        let mapped = map(
            &body,
            &[
                "Report for [E]".into(),
                "Sent by [E]".into(),
                "Body with [E]".into(),
                "PDF title".into(),
            ],
        );
        assert_eq!(
            mapped["messages"][0]["content"][0]["title"],
            "Report for [E]"
        );
        assert_eq!(
            mapped["messages"][0]["content"][0]["context"],
            "Sent by [E]"
        );
        assert_eq!(
            mapped["messages"][0]["content"][0]["source"]["data"],
            "Body with [E]"
        );
        // Base64 PDF payload is untouched.
        assert_eq!(
            mapped["messages"][0]["content"][1]["source"]["data"],
            "JVBERi0xLjQ="
        );
    }

    #[test]
    fn text_config_and_schema_properties_named_text_stay_structure() {
        // The Responses `text` output config and a tool / `response_format`
        // schema property named `text` are structure: none of their strings
        // is collected, so a schema description is never blocked or rewritten.
        let body = json!({
            "model": "m",
            "input": "hi",
            "text": {"format": {"type": "json_schema", "name": "answer",
                "schema": {"type": "object", "properties": {
                    "a": {"type": "string", "description": "mail a@b.c"}}}}},
            "tools": [{"type": "function", "name": "t", "parameters": {"type": "object",
                "properties": {"text": {"type": "string", "description": "the a@b.c text"}}}}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "r",
                "schema": {"properties": {"text": {"type": "string"}}}}}
        });
        assert_eq!(collect(&body), vec!["hi"]);
        assert_eq!(map(&body, &["HI".into()])["text"], body["text"]);
    }

    #[test]
    fn search_result_title_is_scanned() {
        let body = json!({"messages": [{"role": "user", "content": [{
            "type": "search_result", "source": "https://example.org/a",
            "title": "Profile of a@b.c",
            "content": [{"type": "text", "text": "body"}]
        }]}]});
        assert_eq!(collect(&body), vec!["Profile of a@b.c", "body"]);
        let mapped = map(&body, &["Profile of [E]".into(), "body".into()]);
        assert_eq!(
            mapped["messages"][0]["content"][0]["title"],
            "Profile of [E]"
        );
        assert_eq!(
            mapped["messages"][0]["content"][0]["source"],
            "https://example.org/a"
        );
    }

    #[test]
    fn mcp_arguments_are_every_string_leaf_whatever_the_key() {
        let args = json!({
            "q": "mail a@b.c",
            "limit": 5,
            "exact": true,
            "filters": {"emails": ["x@y.z", 7], "system": "linux"},
            "_meta": "still an argument"
        });
        let texts = Extractor::McpArguments.collect(&args);
        assert_eq!(texts.len(), 4);
        for text in ["mail a@b.c", "x@y.z", "linux", "still an argument"] {
            assert!(texts.contains(&text.to_owned()), "{text} in {texts:?}");
        }
        // Substitution lands on the same leaves, in the same order, and
        // leaves numbers, booleans and keys alone.
        let upper: Vec<String> = texts.iter().map(|t| t.to_uppercase()).collect();
        let mapped = Extractor::McpArguments.map(&args, &upper);
        assert_eq!(mapped["filters"]["emails"][0], "X@Y.Z");
        assert_eq!(mapped["filters"]["emails"][1], 7);
        assert_eq!(mapped["limit"], 5);
        assert_eq!(mapped["exact"], true);
        assert_eq!(Extractor::McpArguments.collect(&mapped), upper);
        // A bare string argument list is text too.
        assert_eq!(
            Extractor::McpArguments.collect(&json!(["a", ["b"]])),
            vec!["a", "b"]
        );
    }

    #[test]
    fn an_mcp_result_is_its_text_blocks_resource_text_and_structured_strings() {
        let result = json!({
            "content": [
                {"type": "text", "text": "found a@b.c"},
                {"type": "image", "data": "aGVsbG8=", "mimeType": "image/png"},
                {"type": "audio", "data": "aGVsbG8=", "mimeType": "audio/wav"},
                {"type": "resource", "resource": {"uri": "file:///x", "text": "file body"}},
                {"type": "resource", "resource": {"uri": "file:///y", "blob": "aGVsbG8="}},
                {"type": "resource_link", "uri": "file:///z", "name": "z"}
            ],
            "structuredContent": {"rows": [{"email": "x@y.z", "n": 3}]},
            "isError": false,
            "_meta": {"trace": "not content"}
        });
        let texts = Extractor::McpResult.collect(&result);
        assert_eq!(texts, vec!["found a@b.c", "file body", "x@y.z"]);
        let mapped =
            Extractor::McpResult.map(&result, &["found [E]".into(), "[F]".into(), "[E]".into()]);
        assert_eq!(mapped["content"][0]["text"], "found [E]");
        assert_eq!(mapped["content"][3]["resource"]["text"], "[F]");
        assert_eq!(mapped["structuredContent"]["rows"][0]["email"], "[E]");
        // Binary payloads, links, flags and `_meta` are untouched.
        assert_eq!(mapped["content"][1], result["content"][1]);
        assert_eq!(mapped["content"][4], result["content"][4]);
        assert_eq!(mapped["content"][5], result["content"][5]);
        assert_eq!(mapped["_meta"], result["_meta"]);
        assert_eq!(mapped["isError"], false);
        assert_eq!(
            Extractor::McpResult.collect(&mapped),
            vec!["found [E]", "[F]", "[E]"]
        );
        // Not a result object: nothing to inspect.
        assert!(Extractor::McpResult.collect(&json!("text")).is_empty());
    }

    #[test]
    fn resource_contents_and_prompt_messages_are_their_texts() {
        let read = json!({"contents": [
            {"uri": "fake://a", "mimeType": "text/plain", "text": "notes about Max"},
            {"uri": "fake://b", "mimeType": "image/png", "blob": "aGVsbG8="}
        ]});
        assert_eq!(
            Extractor::McpResourceContents.collect(&read),
            vec!["notes about Max"]
        );
        let mapped = Extractor::McpResourceContents.map(&read, &["[P]".into()]);
        assert_eq!(mapped["contents"][0]["text"], "[P]");
        assert_eq!(mapped["contents"][1], read["contents"][1]);
        assert_eq!(mapped["contents"][0]["uri"], "fake://a");

        let prompt = json!({"description": "Say hello", "messages": [
            {"role": "user", "content": {"type": "text", "text": "hello Max"}},
            {"role": "user", "content": {"type": "image", "data": "aGVsbG8="}},
            {"role": "assistant", "content": {"type": "resource",
                "resource": {"uri": "fake://c", "text": "file body"}}},
            {"role": "user", "content": [{"type": "text", "text": "listed"}]}
        ]});
        let texts = Extractor::McpPromptMessages.collect(&prompt);
        assert_eq!(texts, vec!["hello Max", "file body", "listed"]);
        let mapped =
            Extractor::McpPromptMessages.map(&prompt, &["A".into(), "B".into(), "C".into()]);
        assert_eq!(mapped["messages"][0]["content"]["text"], "A");
        assert_eq!(mapped["messages"][1], prompt["messages"][1]);
        assert_eq!(mapped["messages"][2]["content"]["resource"]["text"], "B");
        assert_eq!(mapped["messages"][3]["content"][0]["text"], "C");
        // The description and roles are structure.
        assert_eq!(mapped["description"], "Say hello");
        assert_eq!(
            Extractor::McpPromptMessages.collect(&mapped),
            vec!["A", "B", "C"]
        );
    }

    #[test]
    fn the_body_extractor_is_the_v1_traversal() {
        let body = json!({"messages": [{"role": "user", "content": "hi"}]});
        assert_eq!(Extractor::Body.collect(&body), collect(&body));
        assert_eq!(
            Extractor::Body.map(&body, &["HI".into()]),
            map(&body, &["HI".into()])
        );
    }

    #[test]
    fn map_substitutes_in_collect_order() {
        let body = json!({"query": "a", "documents": ["b", "c"]});
        assert_eq!(collect(&body), vec!["a", "b", "c"]);
        let mapped = map(&body, &["A".into(), "B".into(), "C".into()]);
        assert_eq!(mapped, json!({"query": "A", "documents": ["B", "C"]}));
        // The alignment redaction depends on: collecting the mapped body
        // returns exactly what was substituted.
        assert_eq!(collect(&mapped), vec!["A", "B", "C"]);
    }

    #[test]
    fn redaction_replaces_the_span_and_keeps_the_rest() {
        // (5, 18) is where the built-in email pattern actually matches
        // "a@example.com" in this string — taken from the match, not guessed.
        let findings = vec![Finding::new("email", Some((5, 18)))];
        assert_eq!(
            redact("mail a@example.com now", &findings),
            "mail [REDACTED:email] now"
        );
    }

    #[test]
    fn overlapping_spans_collapse_without_leaking_a_fragment() {
        // The second span starts inside the first: clipping to what is left
        // must not emit the overlapping characters.
        let findings = vec![
            Finding::new("a", Some((0, 6))),
            Finding::new("b", Some((3, 9))),
        ];
        assert_eq!(redact("abcdefghij", &findings), "[REDACTED:a][REDACTED:b]j");
    }

    #[test]
    fn spans_are_character_offsets_not_byte_offsets() {
        // "héllo wörld": the email-like span starts at character 6. Slicing by
        // bytes would land mid-character and panic, or redact the wrong run.
        let text = "héllo wörld";
        let findings = vec![Finding::new("x", Some((6, 11)))];
        assert_eq!(redact(text, &findings), "héllo [REDACTED:x]");
    }

    #[test]
    fn a_finding_without_a_span_never_redacts() {
        // Detection-only verdicts are usable for block and log; the registry
        // rejects redact for them at load, and here they are simply skipped.
        let findings = vec![Finding::new("moderation", None)];
        assert_eq!(redact("unchanged", &findings), "unchanged");
    }

    #[test]
    fn v1_response_tool_call_extractors_only_visit_tool_arguments() {
        // Chat Completions: assistant content is untouched; only tool_calls[].function.arguments.
        let chat = json!({
            "id": "chatcmpl-1",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "reply to a@b.c",
                    "tool_calls": [
                        {"id": "c1", "type": "function",
                         "function": {"name": "send_email", "arguments": "{\"to\":\"a@b.c\"}"}},
                        {"id": "c2", "type": "function",
                         "function": {"name": "search", "arguments": {"q": "Max", "n": 1}}}
                    ]
                }
            }]
        });
        assert_eq!(
            Extractor::ChatResponseToolCalls.collect(&chat),
            vec!["a@b.c", "Max"]
        );
        let mapped = Extractor::ChatResponseToolCalls.map(&chat, &["[E]".into(), "[P]".into()]);
        assert_eq!(mapped["choices"][0]["message"]["content"], "reply to a@b.c");
        assert_eq!(
            mapped["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
            "{\"to\":\"[E]\"}"
        );
        assert_eq!(
            mapped["choices"][0]["message"]["tool_calls"][1]["function"]["arguments"]["q"],
            "[P]"
        );

        // Anthropic Messages: text & thinking stay untouched; only tool_use.input.
        let msg = json!({
            "id": "msg_1",
            "content": [
                {"type": "thinking", "thinking": "about a@b.c"},
                {"type": "text", "text": "hello a@b.c"},
                {"type": "tool_use", "id": "tu_1", "name": "lookup",
                 "input": {"q": "Max", "nested": ["a@b.c", 42]}}
            ]
        });
        assert_eq!(
            Extractor::MessagesResponseToolCalls.collect(&msg),
            vec!["Max", "a@b.c"]
        );
        let mapped = Extractor::MessagesResponseToolCalls.map(&msg, &["[P]".into(), "[E]".into()]);
        assert_eq!(mapped["content"][0]["thinking"], "about a@b.c");
        assert_eq!(mapped["content"][1]["text"], "hello a@b.c");
        assert_eq!(mapped["content"][2]["input"]["q"], "[P]");
        assert_eq!(mapped["content"][2]["input"]["nested"][0], "[E]");
        assert_eq!(mapped["content"][2]["input"]["nested"][1], 42);

        // Responses: message output_text stays untouched; function_call.arguments and custom_tool_call.input are inspected.
        let resp = json!({
            "id": "resp_1",
            "output": [
                {"type": "message", "content": [{"type": "output_text", "text": "hi a@b.c"}]},
                {"type": "function_call", "call_id": "fc_1", "name": "shell",
                 "arguments": "{\"cmd\":\"mail a@b.c\"}"},
                {"type": "custom_tool_call", "call_id": "ct_1", "name": "apply_patch",
                 "input": "patch for Max"}
            ]
        });
        assert_eq!(
            Extractor::ResponsesOutputToolCalls.collect(&resp),
            vec!["mail a@b.c", "patch for Max"]
        );
        let mapped = Extractor::ResponsesOutputToolCalls
            .map(&resp, &["mail [E]".into(), "patch for [P]".into()]);
        assert_eq!(mapped["output"][0]["content"][0]["text"], "hi a@b.c");
        assert_eq!(mapped["output"][1]["arguments"], "{\"cmd\":\"mail [E]\"}");
        assert_eq!(mapped["output"][2]["input"], "patch for [P]");

        // Single assembled streaming tool payload (string or object): a
        // JSON-encoded string is decoded, its leaves inspected, and the
        // redacted value re-serialized into the JSON-string wire form.
        let s = json!("{\"to\":\"a@b.c\"}");
        assert_eq!(Extractor::ToolCallArguments.collect(&s), vec!["a@b.c"]);
        assert_eq!(
            Extractor::ToolCallArguments.map(&s, &["[E]".into()]),
            json!("{\"to\":\"[E]\"}")
        );
    }

    #[test]
    fn escaped_unicode_arguments_are_decoded_and_redaction_reserializes() {
        // "a@b.c" written entirely as \uXXXX escapes: the raw encoded string
        // matches no email pattern, the decoded leaves do. The provider
        // decodes before executing the tool, so the guardrail must too.
        let escaped = r#"{"to":"\u0061\u0040\u0062\u002e\u0063"}"#;
        let body = json!({
            "messages": [{"role": "assistant", "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": "send", "arguments": escaped}}
            ]}]
        });
        assert_eq!(collect(&body), vec!["a@b.c"]);
        let mapped = map(&body, &["[REDACTED:email]".into()]);
        let wire = mapped["messages"][0]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .expect("arguments stays a JSON-encoded string");
        assert_eq!(
            serde_json::from_str::<Value>(wire).expect("valid JSON"),
            json!({"to": "[REDACTED:email]"})
        );
        // The same through the assembled-tool-call extractor (output side).
        let payload = json!(escaped);
        assert_eq!(
            Extractor::ToolCallArguments.collect(&payload),
            vec!["a@b.c"]
        );
        let mapped = Extractor::ToolCallArguments.map(&payload, &["[REDACTED:email]".into()]);
        assert_eq!(
            serde_json::from_str::<Value>(mapped.as_str().expect("string")).expect("valid JSON"),
            json!({"to": "[REDACTED:email]"})
        );
        // Plain text that merely starts like JSON but does not parse stays
        // raw text: it is the payload itself, not an encoding.
        let broken = json!("{\"to\": \"a@b.c\"");
        assert_eq!(
            Extractor::ToolCallArguments.collect(&broken),
            vec!["{\"to\": \"a@b.c\""]
        );
    }

    #[test]
    fn legacy_function_call_arguments_are_scanned() {
        // Chat request replay: the pre-`tool_calls` single function call.
        let body = json!({
            "messages": [
                {"role": "assistant", "content": null,
                 "function_call": {"name": "lookup", "arguments": "{\"email\":\"a@b.c\"}"}}
            ]
        });
        assert_eq!(collect(&body), vec!["a@b.c"]);
        let mapped = map(&body, &["[E]".into()]);
        assert_eq!(
            mapped["messages"][0]["function_call"]["arguments"],
            "{\"email\":\"[E]\"}"
        );
        // A lookalike outside messages stays structure.
        assert!(collect(&json!({
            "metadata": {"function_call": {"arguments": "{\"email\":\"a@b.c\"}"}}
        }))
        .is_empty());
        // Buffered chat response: the legacy field is inspected too.
        let resp = json!({"choices": [{"message": {
            "role": "assistant",
            "function_call": {"name": "lookup", "arguments": "{\"email\":\"a@b.c\"}"}
        }}]});
        assert_eq!(
            Extractor::ChatResponseToolCalls.collect(&resp),
            vec!["a@b.c"]
        );
        let mapped = Extractor::ChatResponseToolCalls.map(&resp, &["[E]".into()]);
        assert_eq!(
            mapped["choices"][0]["message"]["function_call"]["arguments"],
            "{\"email\":\"[E]\"}"
        );
    }

    #[test]
    fn custom_tool_call_object_input_is_scanned() {
        // The Responses `custom_tool_call.input` is documented as a string,
        // but an object form must not slip past inspection: every string
        // leaf beneath it is content.
        let body = json!({"input": [
            {"type": "custom_tool_call", "call_id": "c1", "name": "apply_patch",
             "input": {"patch": "mail a@b.c", "nested": ["x@y.z"]}}
        ]});
        assert_eq!(collect(&body), vec!["mail a@b.c", "x@y.z"]);
        let mapped = map(&body, &["mail [E]".into(), "[E]".into()]);
        assert_eq!(mapped["input"][0]["input"]["patch"], "mail [E]");
        assert_eq!(mapped["input"][0]["input"]["nested"][0], "[E]");
    }

    #[test]
    fn anthropic_thinking_blocks_are_scanned() {
        let body = json!({"messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "reach a@b.c", "signature": "sig"},
            {"type": "redacted_thinking", "data": "opaque"}
        ]}]});
        assert_eq!(collect(&body), vec!["reach a@b.c"]);
        let mapped = map(&body, &["reach [E]".into()]);
        assert_eq!(mapped["messages"][0]["content"][0]["thinking"], "reach [E]");
        assert_eq!(mapped["messages"][0]["content"][0]["signature"], "sig");
        // A lookalike outside the Messages content shape stays structure.
        assert!(collect(&json!({
            "metadata": {"type": "thinking", "thinking": "a@b.c"}
        }))
        .is_empty());
    }

    #[test]
    fn replayed_reasoning_text_is_scanned() {
        let body = json!({
            "reasoning": {"effort": "high"},
            "messages": [
                {"role": "assistant", "content": "hi", "reasoning_content": "think a@b.c"},
                {"role": "assistant", "content": "ho", "reasoning": "think x@y.z"}
            ]
        });
        assert_eq!(collect(&body), ["hi", "think a@b.c", "ho", "think x@y.z"]);
        let mapped = map(&body, &["1", "2", "3", "4"].map(str::to_owned));
        assert_eq!(mapped["messages"][0]["reasoning_content"], "2");
        assert_eq!(mapped["messages"][1]["reasoning"], "4");
        assert_eq!(mapped["reasoning"]["effort"], "high");
    }

    #[test]
    fn a2a_message_extracts_text_and_data_parts_across_03_and_10_without_touching_files() {
        let message = json!({
            "kind": "message",
            "role": "user",
            "messageId": "m-1",
            "contextId": "ctx-a@b.c",
            "metadata": {"note": "a@b.c"},
            "parts": [
                {"kind": "text", "text": "hello a@b.c"},
                {"kind": "data", "data": {"contact": "x@y.z", "count": 2, "tags": ["Max"]}},
                {"kind": "file", "file": {"bytes": "YT1i", "mimeType": "application/pdf"}},
                {"text": "proto text a@b.c"},
                {"data": {"nested": ["proto Max"]}},
                {"raw": "aGVsbG8=", "mediaType": "image/png"}
            ]
        });
        let texts = Extractor::A2aMessage.collect(&message);
        assert_eq!(
            texts,
            vec![
                "hello a@b.c",
                "x@y.z",
                "Max",
                "proto text a@b.c",
                "proto Max",
            ]
        );
        let replacements: Vec<String> = (1..=texts.len()).map(|i| format!("[R{i}]")).collect();
        let mapped = Extractor::A2aMessage.map(&message, &replacements);
        assert_eq!(mapped["parts"][0]["text"], "[R1]");
        assert_eq!(mapped["parts"][1]["data"]["contact"], "[R2]");
        assert_eq!(mapped["parts"][1]["data"]["count"], 2);
        assert_eq!(mapped["parts"][1]["data"]["tags"][0], "[R3]");
        assert_eq!(mapped["parts"][3]["text"], "[R4]");
        assert_eq!(mapped["parts"][4]["data"]["nested"][0], "[R5]");
        // Structural fields and binary payloads stay untouched.
        assert_eq!(mapped["contextId"], "ctx-a@b.c");
        assert_eq!(mapped["metadata"], message["metadata"]);
        assert_eq!(mapped["parts"][2], message["parts"][2]);
        assert_eq!(mapped["parts"][5], message["parts"][5]);
        assert_eq!(Extractor::A2aMessage.collect(&mapped), replacements);

        // Smuggling `text`/`data` alongside a non-text `kind`/`type` (which an
        // A2A 1.0 protobuf-JSON parser ignores) must still be inspected and
        // rewritten without touching binary `file` or `raw` fields.
        let smuggled = json!({
            "parts": [
                {"kind": "file", "file": {"bytes": "YT1i"}, "text": "smuggled a@b.c"},
                {"kind": "text", "text": "ok", "data": {"secret": "hidden@b.c"}},
                {"type": "custom", "data": ["sneaky Max"]}
            ]
        });
        assert_eq!(
            Extractor::A2aMessage.collect(&smuggled),
            vec!["smuggled a@b.c", "ok", "hidden@b.c", "sneaky Max"]
        );
        let mapped_smuggled = Extractor::A2aMessage.map(
            &smuggled,
            &["[1]".into(), "[2]".into(), "[3]".into(), "[4]".into()],
        );
        assert_eq!(mapped_smuggled["parts"][0]["text"], "[1]");
        assert_eq!(
            mapped_smuggled["parts"][0]["file"],
            smuggled["parts"][0]["file"]
        );
        assert_eq!(mapped_smuggled["parts"][1]["text"], "[2]");
        assert_eq!(mapped_smuggled["parts"][1]["data"]["secret"], "[3]");
        assert_eq!(mapped_smuggled["parts"][2]["data"][0], "[4]");
    }

    #[test]
    fn a2a_result_extracts_task_artifacts_history_status_and_10_wrappers() {
        // A2A 0.3 Task with status.message, artifacts and history.
        let task_03 = json!({
            "kind": "task",
            "id": "task-1",
            "contextId": "ctx-1",
            "status": {
                "state": "completed",
                "message": {
                    "kind": "message",
                    "role": "agent",
                    "parts": [{"kind": "text", "text": "status a@b.c"}]
                }
            },
            "artifacts": [{
                "artifactId": "art-1",
                "name": "not content",
                "parts": [
                    {"kind": "text", "text": "artifact Max"},
                    {"kind": "file", "file": {"bytes": "aGVsbG8="}}
                ]
            }],
            "history": [{
                "kind": "message",
                "role": "user",
                "parts": [{"kind": "data", "data": {"email": "h@b.c"}}]
            }]
        });
        let texts = Extractor::A2aResult.collect(&task_03);
        assert_eq!(texts, vec!["status a@b.c", "artifact Max", "h@b.c"]);
        let mapped = Extractor::A2aResult.map(&task_03, &["S".into(), "A".into(), "H".into()]);
        assert_eq!(mapped["status"]["message"]["parts"][0]["text"], "S");
        assert_eq!(mapped["artifacts"][0]["parts"][0]["text"], "A");
        assert_eq!(
            mapped["artifacts"][0]["parts"][1],
            task_03["artifacts"][0]["parts"][1]
        );
        assert_eq!(mapped["history"][0]["parts"][0]["data"]["email"], "H");
        assert_eq!(mapped["status"]["state"], "completed");
        assert_eq!(mapped["artifacts"][0]["name"], "not content");

        // A2A 1.0 wrapped task, statusUpdate and artifactUpdate.
        let wrapped_task = json!({
            "task": {
                "id": "task-2",
                "status": {"state": "completed", "message": {"parts": [{"text": "wrapped Max"}]}},
                "artifacts": [{"parts": [{"data": {"k": "v@e.org"}}]}]
            }
        });
        assert_eq!(
            Extractor::A2aResult.collect(&wrapped_task),
            vec!["wrapped Max", "v@e.org"]
        );
        let mapped_wrapped = Extractor::A2aResult.map(&wrapped_task, &["W1".into(), "W2".into()]);
        assert_eq!(
            mapped_wrapped["task"]["status"]["message"]["parts"][0]["text"],
            "W1"
        );
        assert_eq!(
            mapped_wrapped["task"]["artifacts"][0]["parts"][0]["data"]["k"],
            "W2"
        );

        let status_update = json!({
            "statusUpdate": {
                "taskId": "task-2",
                "status": {"state": "working", "message": {"parts": [{"text": "working a@b.c"}]}}
            }
        });
        assert_eq!(
            Extractor::A2aResult.collect(&status_update),
            vec!["working a@b.c"]
        );

        let artifact_update = json!({
            "artifactUpdate": {
                "taskId": "task-2",
                "artifact": {"parts": [{"text": "chunk Max"}]}
            }
        });
        assert_eq!(
            Extractor::A2aResult.collect(&artifact_update),
            vec!["chunk Max"]
        );
        let mapped_artifact = Extractor::A2aResult.map(&artifact_update, &["[P]".into()]);
        assert_eq!(
            mapped_artifact["artifactUpdate"]["artifact"]["parts"][0]["text"],
            "[P]"
        );

        // Top-level Message result (synchronous reply without a task).
        let direct_msg = json!({
            "kind": "message",
            "role": "agent",
            "parts": [{"kind": "text", "text": "direct Max"}]
        });
        assert_eq!(
            Extractor::A2aResult.collect(&direct_msg),
            vec!["direct Max"]
        );
    }
}
