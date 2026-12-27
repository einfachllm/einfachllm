//! Filling the response cache (`einfachllm_core::response_cache`) from a
//! streamed chat answer.
//!
//! The relayed stream is copied while it goes to the client, after the
//! response guardrails, so what is kept is what the client was given. The
//! client's events are forwarded untouched and never wait for the copy.
//!
//! One rule decides whether the copy is kept: the stream reached its normal
//! end. That is `finish_reason: "stop"`, then `[DONE]`, and a settlement that
//! booked the call as a success. A broken upstream, a client that went away
//! mid-answer, an in-band error, a guardrail refusal and a token-limit cut-off
//! all miss one of the three. Anything the copy cannot represent faithfully
//! (tool calls, several choices, logprobs, an unknown delta field) and an
//! answer over the size limit are dropped the same way: the client's stream
//! goes on, and the next identical request asks the provider.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use axum::body::{Body, BodyDataStream, Bytes};
use einfachllm_core::response_cache::{cacheable_response, MAX_STORED_BYTES};
use futures_util::Stream;
use serde_json::{json, Map, Value};
use tokio::task::JoinHandle;

use crate::sse;

/// What a stream that was booked as a success cost. The relay's finalizer
/// sets it; an empty slot after the relay is gone means the stream failed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Settled {
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost: f64,
}

pub(crate) type SettledSlot = Arc<OnceLock<Settled>>;

/// The text fields of a delta, joined across the stream.
const TEXT_FIELDS: [&str; 4] = ["content", "reasoning_content", "reasoning", "refusal"];

/// Chunk fields that describe the chunk or are rebuilt on a hit. Every other
/// top-level field (`model`, `citations` …) is kept as a buffered answer
/// would carry it.
const CHUNK_FIELDS: [&str; 4] = ["object", "choices", "usage", "obfuscation"];

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Puts a chat completion back together from its SSE bytes.
struct Assembler {
    events: sse::Events,
    top: Map<String, Value>,
    text: [String; TEXT_FIELDS.len()],
    annotations: Vec<Value>,
    /// Bytes held in `text` and `annotations`.
    held: usize,
    stopped: bool,
    done: bool,
}

impl Assembler {
    fn new() -> Self {
        Assembler {
            events: sse::Events::new(MAX_STORED_BYTES),
            top: Map::new(),
            text: Default::default(),
            annotations: Vec::new(),
            held: 0,
            stopped: false,
            done: false,
        }
    }

    /// Take in relayed bytes, split anywhere. `None`: this answer cannot be
    /// stored, and the assembler is of no more use.
    fn feed(&mut self, bytes: &[u8]) -> Option<()> {
        for event in self.events.feed(bytes).ok()? {
            self.event(&event)?;
        }
        Some(())
    }

    fn event(&mut self, event: &[u8]) -> Option<()> {
        let Some(json) = sse::event_json(event) else {
            let text = std::str::from_utf8(event).ok()?;
            for data in text.lines().filter_map(|line| line.strip_prefix("data:")) {
                if data.trim() != "[DONE]" {
                    return None;
                }
                self.done = true;
            }
            // No data at all: a comment or keep-alive.
            return Some(());
        };
        if json.get("error").is_some_and(|e| !e.is_null()) {
            return None;
        }
        for (field, value) in json.as_object()? {
            if !CHUNK_FIELDS.contains(&field.as_str()) && !is_blank(value) {
                self.top.insert(field.clone(), value.clone());
            }
        }
        match json.get("choices").and_then(Value::as_array) {
            None => Some(()),
            Some(choices) => match choices.as_slice() {
                [] => Some(()),
                [choice] => self.choice(choice),
                _ => None,
            },
        }
    }

    fn choice(&mut self, choice: &Value) -> Option<()> {
        if choice.get("index").and_then(Value::as_i64).unwrap_or(0) != 0
            || choice.get("logprobs").is_some_and(|l| !is_blank(l))
        {
            return None;
        }
        if let Some(delta) = choice.get("delta").and_then(Value::as_object) {
            for (field, value) in delta {
                if field == "role" || is_blank(value) {
                    continue;
                }
                if let Some(slot) = TEXT_FIELDS.iter().position(|f| f == field) {
                    let text = value.as_str()?;
                    self.held += text.len();
                    self.text[slot].push_str(text);
                } else if field == "annotations" {
                    self.held += value.to_string().len();
                    self.annotations.extend(value.as_array()?.iter().cloned());
                } else {
                    return None;
                }
            }
        }
        if self.held > MAX_STORED_BYTES {
            return None;
        }
        match choice.get("finish_reason") {
            None | Some(Value::Null) => {}
            Some(reason) if reason == "stop" => self.stopped = true,
            Some(_) => return None,
        }
        Some(())
    }

    /// The buffered form of the answer, once the stream has ended normally.
    fn finish(mut self) -> Option<Value> {
        // A last event the upstream did not terminate with a blank line.
        self.feed(b"\n\n")?;
        if !(self.stopped && self.done) {
            return None;
        }
        let mut message = Map::new();
        message.insert("role".into(), json!("assistant"));
        // An answer without text keeps `content: null`, which is not cached.
        message.insert("content".into(), Value::Null);
        for (field, text) in TEXT_FIELDS.iter().zip(self.text) {
            if !text.is_empty() {
                message.insert((*field).into(), Value::String(text));
            }
        }
        if !self.annotations.is_empty() {
            message.insert("annotations".into(), Value::Array(self.annotations));
        }
        let mut answer = self.top;
        answer.insert("object".into(), json!("chat.completion"));
        answer.insert(
            "choices".into(),
            json!([{"index": 0, "message": message, "finish_reason": "stop"}]),
        );
        let answer = Value::Object(answer);
        cacheable_response(&answer).then_some(answer)
    }
}

type StoreTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type Store = Box<dyn FnOnce(Value, Settled) -> StoreTask + Send>;

struct Recorder {
    /// `None` once the relay is over, dropped so that its finalizer has run.
    inner: Option<BodyDataStream>,
    /// `None` once the answer turned out not to be storable, or was handed on.
    copy: Option<Assembler>,
    settled: SettledSlot,
    store: Option<Store>,
    writing: Option<JoinHandle<()>>,
}

impl Recorder {
    /// The relay is over, seen through or dropped by the client. A client may
    /// hang up as soon as it reads `[DONE]`, so both paths end here. The write
    /// runs in a task of its own, which a disconnect cannot cancel.
    fn end(&mut self) {
        self.inner = None;
        let Some(answer) = self.copy.take().and_then(Assembler::finish) else {
            return;
        };
        let (Some(settled), Some(store)) = (self.settled.get(), self.store.take()) else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            self.writing = Some(runtime.spawn(store(answer, *settled)));
        }
    }
}

impl Stream for Recorder {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if let Some(inner) = this.inner.as_mut() {
            match std::task::ready!(Pin::new(inner).poll_next(cx)) {
                Some(Ok(bytes)) => {
                    if this.copy.as_mut().is_some_and(|c| c.feed(&bytes).is_none()) {
                        this.copy = None;
                    }
                    return Poll::Ready(Some(Ok(bytes)));
                }
                Some(Err(err)) => {
                    this.copy = None;
                    return Poll::Ready(Some(Err(err)));
                }
                None => this.end(),
            }
        }
        // Every event is with the client by now. Only the end of the body
        // waits for the write, so a client that reads to the end finds its
        // answer stored, as after a buffered one.
        if let Some(writing) = this.writing.as_mut() {
            let _ = std::task::ready!(Pin::new(writing).poll(cx));
            this.writing = None;
        }
        Poll::Ready(None)
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.end();
    }
}

/// Relay `body` unchanged and call `store` with the whole answer once the
/// stream has ended normally. `settled` is filled by the relay's finalizer.
pub(crate) fn record<F, Fut>(body: Body, settled: SettledSlot, store: F) -> Body
where
    F: FnOnce(Value, Settled) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Body::from_stream(Recorder {
        inner: Some(body.into_data_stream()),
        copy: Some(Assembler::new()),
        settled,
        store: Some(Box::new(move |answer, settled| {
            Box::pin(store(answer, settled))
        })),
        writing: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DONE: &str = "data: [DONE]\n\n";

    fn chunk(delta: Value, finish: Value) -> String {
        let event = json!({"id": "c1", "object": "chat.completion.chunk", "created": 7,
            "model": "m", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
        format!("data: {event}\n\n")
    }

    fn text(content: &str) -> String {
        chunk(json!({"content": content}), Value::Null)
    }

    fn stop() -> String {
        chunk(json!({}), json!("stop"))
    }

    fn assemble(sse: &str, step: usize) -> Option<Value> {
        let mut assembler = Assembler::new();
        for part in sse.as_bytes().chunks(step) {
            assembler.feed(part)?;
        }
        assembler.finish()
    }

    #[test]
    fn an_answer_is_put_back_together_however_its_bytes_are_split() {
        let sse = [
            // Azure's preface: no choice, an empty model.
            "data: {\"choices\":[],\"model\":\"\",\"prompt_filter_results\":[]}\n\n".to_owned(),
            ": keep-alive\n\n".to_owned(),
            chunk(
                json!({"role": "assistant", "content": "", "refusal": null, "tool_calls": []}),
                Value::Null,
            ),
            chunk(json!({"reasoning_content": "hm"}), Value::Null),
            chunk(json!({"reasoning_content": "m"}), Value::Null),
            text("Grüße "),
            text("aus Köln"),
            chunk(
                json!({"annotations": [{"type": "url_citation"}]}),
                Value::Null,
            ),
            stop(),
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3}}\n\n".to_owned(),
            DONE.to_owned(),
        ]
        .concat();
        let expected = json!({
            "id": "c1", "created": 7, "model": "m", "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "Grüße aus Köln",
                "reasoning_content": "hmm", "annotations": [{"type": "url_citation"}]}}],
        });
        for step in [1, 2, 7, sse.len()] {
            assert_eq!(
                assemble(&sse, step).as_ref(),
                Some(&expected),
                "step {step}"
            );
        }
        let crlf = sse.replace('\n', "\r\n");
        assert_eq!(assemble(&crlf, 3), Some(expected.clone()));
        // The last event without its blank line still ends the stream.
        assert_eq!(assemble(sse.trim_end(), 5), Some(expected));
    }

    #[test]
    fn only_a_normal_end_with_a_plain_answer_is_kept() {
        let tool = chunk(
            json!({"tool_calls": [{"index": 0, "function": {"name": "f"}}]}),
            Value::Null,
        );
        let function = chunk(json!({"function_call": {"name": "f"}}), Value::Null);
        let unknown = chunk(json!({"audio": {"data": "x"}}), Value::Null);
        let second = "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"b\"}}]}\n\n";
        let logprobs =
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"logprobs\":{\"content\":[1]}}]}\n\n";
        let error = "data: {\"error\":{\"message\":\"boom\"}}\n\n";
        let garbage = "data: {not json\n\n";
        let length = chunk(json!({}), json!("length"));
        let filtered = chunk(json!({}), json!("content_filter"));
        let (a, stop) = (text("a"), stop());
        assert!(assemble(&[&a, &stop, DONE].concat(), 9).is_some());
        for (why, parts) in [
            ("no [DONE]", vec![a.as_str(), &stop]),
            ("no finish reason", vec![&a, DONE]),
            ("cut off by a limit", vec![&a, &length, DONE]),
            ("filtered", vec![&a, &filtered, DONE]),
            ("a tool call", vec![&a, &tool, &stop, DONE]),
            ("a legacy function call", vec![&a, &function, &stop, DONE]),
            ("an unknown delta", vec![&a, &unknown, &stop, DONE]),
            ("a second choice", vec![&a, second, &stop, DONE]),
            ("logprobs", vec![&a, logprobs, &stop, DONE]),
            ("an in-band error", vec![&a, &stop, error, DONE]),
            ("an unreadable event", vec![&a, garbage, &stop, DONE]),
            ("no text at all", vec![&stop, DONE]),
        ] {
            assert_eq!(assemble(&parts.concat(), 9), None, "{why}");
        }
    }

    #[test]
    fn an_oversized_answer_stops_being_copied() {
        let mut assembler = Assembler::new();
        let part = text(&"x".repeat(MAX_STORED_BYTES / 2));
        assert!(assembler.feed(part.as_bytes()).is_some());
        assert!(assembler.feed(part.as_bytes()).is_some());
        assert!(assembler.feed(text("x").as_bytes()).is_none());
    }
}
