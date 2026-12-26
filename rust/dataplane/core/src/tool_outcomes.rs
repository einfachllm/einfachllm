//! Tool outcomes: what became of the tool calls a model asked for.
//!
//! The gateway sees a model *request* a tool in its response; it never sees
//! the client run it. What it does see is the next request of the same
//! conversation, which carries the model's tool calls back in its history
//! followed by the results the client produced for them. Reading the results
//! that trail the last assistant turn — and only those, so a history replayed
//! on every turn is counted once — gives one outcome per executed tool call:
//! its name, its call id and whether it failed.
//!
//! Names, ids, an ok/error verdict and what kind of action the call was
//! ([`crate::command_label`]). The result text is inspected for
//! the verdict where the wire format has no flag for it and is never kept.
//!
//! The verdict per wire format:
//!
//! - Anthropic Messages: the `tool_result` block's own `is_error` flag.
//! - OpenAI Chat Completions and Responses carry no flag, so a result counts
//!   as an error when its text *starts* with an error marker (`Error`,
//!   `<tool_use_error>`, `Traceback (most recent call last)`, `Exception`).
//!   A heuristic, deliberately narrow: a result that merely mentions an error
//!   further in is a success.

use serde_json::{json, Value};

use crate::command_label::{label_tool, Action, Confidence};

/// The most outcomes read from one request: a parallel-call turn is a
/// handful, and a body is not a reason to write an unbounded number of rows.
pub const MAX_RESULTS: usize = 128;
/// The most of a tool name or call id that is kept, like an attribution tag.
const MAX_CHARS: usize = 256;
/// The name recorded when the history does not say which tool a result is
/// for (a stateful Responses turn sends the outputs without their calls).
pub const UNKNOWN_TOOL: &str = "unknown";

/// One executed tool call.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolOutcome {
    pub call_id: Option<String>,
    pub name: String,
    pub is_error: bool,
    /// The client's time between the model's answer and this request for an
    /// LLM tool (set by the meter, which knows when the previous turn ended),
    /// the upstream round trip for an MCP one; `None` when not measured.
    pub duration_ms: Option<i64>,
    /// `llm` (reported back by an agent) or `mcp` (run by the MCP gateway).
    pub source: &'static str,
    /// How many outcomes the same turn carried; a per-tool time is only
    /// attributable when this is 1.
    pub batch_size: i64,
    /// The call's actions, comma-separated ids, the most noteworthy first;
    /// `None` for a tool the labeller does not know.
    pub actions: Option<String>,
    /// How sure `actions` is: `high`, `medium` or `low`.
    pub confidence: Option<&'static str>,
    /// The shortened command. Content: only a caller whose key or team opted
    /// into content capture may keep it (`keep_commands`).
    pub command: Option<String>,
}

/// The most argument text labelled per request, so the work stays bounded on
/// a body of any size. A call past it is `unknown`, never silently harmless.
const LABEL_BUDGET: usize = 262_144;

/// A call's arguments: an object, or JSON (or a bare command) in a string.
fn parsed(arguments: Option<&Value>) -> Value {
    match arguments {
        Some(Value::String(text)) => {
            serde_json::from_str(text).unwrap_or_else(|_| json!({"command": text}))
        }
        Some(value) => value.clone(),
        None => Value::Null,
    }
}

/// Label each outcome from its call's arguments.
fn label(outcomes: &mut [ToolOutcome], arguments: &[Option<&Value>]) {
    let mut left = LABEL_BUDGET;
    for (outcome, arguments) in outcomes.iter_mut().zip(arguments) {
        let size = arguments.map_or(0, size_of);
        let Some(rest) = left.checked_sub(size) else {
            outcome.actions = Some(Action::Unknown.as_str().to_owned());
            outcome.confidence = Some(Confidence::Low.as_str());
            continue;
        };
        left = rest;
        if let Some(label) = label_tool(&outcome.name, &parsed(*arguments)) {
            let ids: Vec<&str> = label.actions.iter().map(|a| a.as_str()).collect();
            outcome.actions = Some(ids.join(","));
            outcome.confidence = Some(label.confidence.as_str());
            outcome.command = Some(label.shown);
        }
    }
}

/// The text a value holds, without serializing it.
fn size_of(value: &Value) -> usize {
    match value {
        Value::String(text) => text.len(),
        Value::Array(items) => items.iter().map(size_of).sum(),
        Value::Object(fields) => fields.iter().map(|(k, v)| k.len() + size_of(v)).sum(),
        _ => 1,
    }
}

/// Decide what happens to the commands. They were read from the request as it
/// arrived; what may be kept is what is left *after* the guardrails redacted
/// it, so `None` drops them and `Some` replaces them with those of the
/// redacted body, each passed through `redact`.
pub fn keep_commands(
    outcomes: &mut [ToolOutcome],
    redacted: Option<Vec<ToolOutcome>>,
    redact: impl Fn(String) -> Option<String>,
) {
    let mut kept = redacted.unwrap_or_default().into_iter();
    for outcome in outcomes {
        outcome.command = kept
            .next()
            .filter(|k| k.call_id == outcome.call_id && k.name == outcome.name)
            .and_then(|k| k.command)
            .and_then(&redact);
    }
}

/// The request's wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    Chat,
    Messages,
    Responses,
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_CHARS).collect()
}

/// Whether a result text without an error flag reads as a failure.
pub fn looks_like_error(text: &str) -> bool {
    let head: String = text.trim_start().chars().take(40).collect();
    let lower = head.to_ascii_lowercase();
    [
        "error",
        "<tool_use_error>",
        "traceback (most recent call last)",
        "exception",
    ]
    .iter()
    .any(|marker| lower.starts_with(marker))
}

/// The first text of a result: a string, or the first text part of an array.
fn result_text(content: Option<&Value>) -> Option<&str> {
    match content? {
        Value::String(s) => Some(s.as_str()),
        Value::Array(parts) => parts.iter().find_map(|part| {
            part.get("text")
                .and_then(Value::as_str)
                .or_else(|| part.as_str())
        }),
        _ => None,
    }
}

/// An outcome and the arguments of the call it answers.
type Read<'a> = (ToolOutcome, Option<&'a Value>);

/// The outcomes trailing the last model turn of a request body.
pub fn trailing_results(payload: &Value, wire: Wire) -> Vec<ToolOutcome> {
    let mut read = match wire {
        Wire::Chat => chat(payload),
        Wire::Messages => messages(payload),
        Wire::Responses => responses(payload),
    };
    read.truncate(MAX_RESULTS);
    let (mut out, arguments): (Vec<_>, Vec<_>) = read.into_iter().unzip();
    label(&mut out, &arguments);
    let batch = out.len() as i64;
    for outcome in &mut out {
        outcome.batch_size = batch;
    }
    out
}

fn outcome(call_id: Option<&str>, name: Option<&str>, is_error: bool) -> ToolOutcome {
    ToolOutcome {
        call_id: call_id.filter(|id| !id.is_empty()).map(clip),
        name: clip(name.filter(|n| !n.is_empty()).unwrap_or(UNKNOWN_TOOL)),
        is_error,
        duration_ms: None,
        source: "llm",
        batch_size: 0,
        actions: None,
        confidence: None,
        command: None,
    }
}

/// Chat Completions: the `tool` messages after the last `assistant` message,
/// named from that message's `tool_calls`.
fn chat(payload: &Value) -> Vec<Read<'_>> {
    let Some(messages) = payload.get("messages").and_then(Value::as_array) else {
        return Vec::new();
    };
    let Some(last) = messages
        .iter()
        .rposition(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
    else {
        return Vec::new();
    };
    let calls = messages[last]
        .get("tool_calls")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let call_of = |id: Option<&str>| -> Option<&Value> {
        let id = id?;
        calls
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
            .and_then(|c| c.get("function"))
    };
    messages[last + 1..]
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        .map(|m| {
            let id = m.get("tool_call_id").and_then(Value::as_str);
            let call = call_of(id);
            let name = call
                .and_then(|c| c.get("name")?.as_str())
                .or_else(|| m.get("name").and_then(Value::as_str));
            let is_error = result_text(m.get("content")).is_some_and(looks_like_error);
            (
                outcome(id, name, is_error),
                call.and_then(|c| c.get("arguments")),
            )
        })
        .collect()
}

/// Anthropic Messages: the `tool_result` blocks after the last `assistant`
/// message, named from that message's `tool_use` blocks.
fn messages(payload: &Value) -> Vec<Read<'_>> {
    let Some(messages) = payload.get("messages").and_then(Value::as_array) else {
        return Vec::new();
    };
    let Some(last) = messages
        .iter()
        .rposition(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
    else {
        return Vec::new();
    };
    let uses = messages[last]
        .get("content")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let use_of = |id: Option<&str>| -> Option<&Value> {
        let id = id?;
        uses.iter().find(|b| {
            b.get("type").and_then(Value::as_str) == Some("tool_use")
                && b.get("id").and_then(Value::as_str) == Some(id)
        })
    };
    messages[last + 1..]
        .iter()
        .filter_map(|m| m.get("content").and_then(Value::as_array))
        .flatten()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
        .map(|b| {
            let id = b.get("tool_use_id").and_then(Value::as_str);
            let is_error = b.get("is_error").and_then(Value::as_bool).unwrap_or(false);
            let call = use_of(id);
            let name = call.and_then(|b| b.get("name")?.as_str());
            (
                outcome(id, name, is_error),
                call.and_then(|b| b.get("input")),
            )
        })
        .collect()
}

/// Responses: the `function_call_output` items of the last turn. The input
/// has no assistant-message boundary between tool turns, so the turn is read
/// backwards: the outputs at the end, then the calls (and reasoning) the
/// model made before them; an output seen after that belongs to an earlier
/// turn. Names come from every `function_call` in the input — a stateful
/// turn (`previous_response_id`) sends the outputs alone, and those are
/// `unknown`.
fn responses(payload: &Value) -> Vec<Read<'_>> {
    let Some(items) = payload.get("input").and_then(Value::as_array) else {
        return Vec::new();
    };
    let kind = |item: &Value| item.get("type").and_then(Value::as_str).map(str::to_owned);
    let mut outputs: Vec<&Value> = Vec::new();
    let mut in_calls = false;
    for item in items.iter().rev() {
        match kind(item).as_deref() {
            Some("function_call_output" | "custom_tool_call_output") if !in_calls => {
                outputs.push(item)
            }
            Some("function_call" | "custom_tool_call" | "reasoning") => in_calls = true,
            _ => break,
        }
    }
    outputs.reverse();
    let call_of = |id: Option<&str>| -> Option<&Value> {
        let id = id?;
        items.iter().find(|i| {
            matches!(
                kind(i).as_deref(),
                Some("function_call" | "custom_tool_call")
            ) && i.get("call_id").and_then(Value::as_str) == Some(id)
        })
    };
    outputs
        .into_iter()
        .map(|item| {
            let id = item.get("call_id").and_then(Value::as_str);
            let is_error = result_text(item.get("output")).is_some_and(looks_like_error);
            let call = call_of(id);
            let name = call.and_then(|c| c.get("name")?.as_str());
            (
                outcome(id, name, is_error),
                call.and_then(|c| c.get("arguments").or_else(|| c.get("input"))),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(out: &[ToolOutcome]) -> Vec<(&str, bool)> {
        out.iter().map(|o| (o.name.as_str(), o.is_error)).collect()
    }

    #[test]
    fn chat_reads_only_the_results_after_the_last_assistant_turn() {
        let body = json!({"messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "tool_calls": [
                {"id": "a", "type": "function", "function": {"name": "old", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "a", "content": "fine"},
            {"role": "assistant", "tool_calls": [
                {"id": "b", "type": "function", "function": {"name": "read", "arguments": "{}"}},
                {"id": "c", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "b", "content": "file text"},
            {"role": "tool", "tool_call_id": "c", "content": "Error: exit status 1"}
        ]});
        let out = trailing_results(&body, Wire::Chat);
        assert_eq!(names(&out), vec![("read", false), ("bash", true)]);
        assert_eq!(out[0].call_id.as_deref(), Some("b"));
        assert!(out.iter().all(|o| o.batch_size == 2 && o.source == "llm"));
    }

    #[test]
    fn a_first_turn_or_a_plain_reply_has_no_outcomes() {
        let first = json!({"messages": [{"role": "user", "content": "hi"}]});
        assert!(trailing_results(&first, Wire::Chat).is_empty());
        let reply = json!({"messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "user", "content": "again"}
        ]});
        assert!(trailing_results(&reply, Wire::Chat).is_empty());
        assert!(trailing_results(&json!({}), Wire::Messages).is_empty());
        assert!(trailing_results(&json!({"input": "text"}), Wire::Responses).is_empty());
    }

    #[test]
    fn messages_use_the_is_error_flag_not_the_text() {
        let body = json!({"messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "reading"},
                {"type": "tool_use", "id": "t1", "name": "Read", "input": {}},
                {"type": "tool_use", "id": "t2", "name": "Bash", "input": {}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": "Error is in the text only"},
                {"type": "tool_result", "tool_use_id": "t2", "is_error": true,
                 "content": [{"type": "text", "text": "boom"}]},
                {"type": "text", "text": "and continue"}]}
        ]});
        let out = trailing_results(&body, Wire::Messages);
        assert_eq!(names(&out), vec![("Read", false), ("Bash", true)]);
    }

    #[test]
    fn responses_read_the_last_turn_backwards() {
        let body = json!({"input": [
            {"type": "message", "role": "user", "content": "go"},
            {"type": "function_call", "call_id": "x", "name": "old", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "x", "output": "ok"},
            {"type": "reasoning", "summary": []},
            {"type": "function_call", "call_id": "y", "name": "shell", "arguments": "{}"},
            {"type": "function_call", "call_id": "z", "name": "apply_patch", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "y", "output": "Traceback (most recent call last):"},
            {"type": "function_call_output", "call_id": "z", "output": "done"}
        ]});
        let out = trailing_results(&body, Wire::Responses);
        assert_eq!(names(&out), vec![("shell", true), ("apply_patch", false)]);
    }

    #[test]
    fn a_stateful_responses_turn_has_unnamed_outcomes() {
        let body = json!({"previous_response_id": "resp_1", "input": [
            {"type": "function_call_output", "call_id": "y", "output": "ok"}
        ]});
        let out = trailing_results(&body, Wire::Responses);
        assert_eq!(names(&out), vec![(UNKNOWN_TOOL, false)]);
    }

    #[test]
    fn the_error_heuristic_only_reads_the_start() {
        assert!(looks_like_error("  Error: no such file"));
        assert!(looks_like_error("error executing tool"));
        assert!(looks_like_error("<tool_use_error>denied</tool_use_error>"));
        assert!(!looks_like_error("Found 3 errors in the log"));
        assert!(!looks_like_error(""));
    }

    fn bash_turn(command: &str) -> Value {
        json!({"messages": [
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": command}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}
        ]})
    }

    #[test]
    fn each_wire_format_labels_the_call_it_answers() {
        let chat = json!({"messages": [
            {"role": "assistant", "tool_calls": [{"id": "a", "type": "function", "function":
                {"name": "bash", "arguments": "{\"command\": \"cat .env\"}"}}]},
            {"role": "tool", "tool_call_id": "a", "content": "x"}
        ]});
        let responses = json!({"input": [
            {"type": "function_call", "call_id": "a", "name": "shell",
             "arguments": "{\"command\": [\"bash\", \"-lc\", \"cat .env\"]}"},
            {"type": "function_call_output", "call_id": "a", "output": "x"}
        ]});
        for (body, wire) in [
            (chat, Wire::Chat),
            (bash_turn("cat .env"), Wire::Messages),
            (responses, Wire::Responses),
        ] {
            let out = trailing_results(&body, wire);
            assert_eq!(out[0].actions.as_deref(), Some("reads_secrets"), "{wire:?}");
            assert_eq!(out[0].confidence, Some("high"), "{wire:?}");
        }
        // A result whose call is not in the body has nothing to label.
        let stateful = json!({"input": [
            {"type": "function_call_output", "call_id": "y", "output": "ok"}]});
        assert_eq!(
            trailing_results(&stateful, Wire::Responses)[0].actions,
            None
        );
    }

    #[test]
    fn a_command_is_kept_only_from_the_redacted_body() {
        let read = |command: &str| trailing_results(&bash_turn(command), Wire::Messages);
        let mut out = read("mail max@example.de");
        assert!(out[0].command.is_some());
        keep_commands(&mut out, None, Some);
        assert_eq!(out[0].command, None, "no opt-in, no command");
        assert_eq!(out[0].actions.as_deref(), Some("unknown"));

        let mut out = read("mail max@example.de");
        keep_commands(&mut out, Some(read("mail [EMAIL]")), |c| {
            Some(c.replace("mail", "post"))
        });
        assert_eq!(out[0].command.as_deref(), Some("post [EMAIL]"));
        // A rewritten turn that no longer lines up keeps nothing.
        let mut other = read("ls");
        other[0].call_id = Some("t2".to_owned());
        keep_commands(&mut out, Some(other), Some);
        assert_eq!(out[0].command, None);
    }

    #[test]
    fn arguments_past_the_budget_are_unknown_not_harmless() {
        let out = trailing_results(&bash_turn(&"ls ".repeat(LABEL_BUDGET / 2)), Wire::Messages);
        assert_eq!(out[0].actions.as_deref(), Some("unknown"));
        assert_eq!((out[0].confidence, &out[0].command), (Some("low"), &None));
    }

    #[test]
    fn a_huge_turn_is_capped() {
        let calls: Vec<Value> = (0..300)
            .map(|i| {
                json!({"id": format!("c{i}"), "type": "function",
                            "function": {"name": "t", "arguments": "{}"}})
            })
            .collect();
        let mut messages = vec![json!({"role": "assistant", "tool_calls": calls})];
        for i in 0..300 {
            messages.push(json!({"role": "tool", "tool_call_id": format!("c{i}"), "content": "x"}));
        }
        let out = trailing_results(&json!({"messages": messages}), Wire::Chat);
        assert_eq!(out.len(), MAX_RESULTS);
        assert_eq!(out[0].batch_size, MAX_RESULTS as i64);
    }
}
