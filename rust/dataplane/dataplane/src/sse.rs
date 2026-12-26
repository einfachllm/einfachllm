//! SSE relay tap for streamed completions.
//!
//! The dispatcher forces `stream_options.include_usage` upstream so billing
//! cannot be switched off by the client.
//! This tee re-chunks the byte stream at SSE-event granularity, captures the
//! `usage` object for metering, the finish reason and tool-call names for the
//! usage row and `tool_call_logs`, and — when the
//! client did not itself ask for the usage chunk — withholds exactly that
//! final usage-only event (`usage` set, `choices` empty) so the client sees
//! the stream it requested. If an event exceeds the buffer cap the tee
//! flushes and degrades to raw pass-through (no strip, tail-only usage
//! capture lost).

use std::collections::BTreeMap;
use std::time::Instant;

/// The gateway's `_MAX_TAP_BYTES`: past this without an event boundary the
/// tap is dropped and bytes pass through raw. The stream translators share
/// the cap: past it they have no raw shape to fall back to, so they fail the
/// stream instead of buffering on.
pub const MAX_EVENT_BYTES: usize = 4 * 1024 * 1024;

/// Hard ceiling on captured response text assembled from a stream for
/// content-audit persistence. Past this the stream keeps forwarding normally
/// and capture stops growing on a UTF-8 char boundary.
pub const MAX_CAPTURE_BYTES: usize = MAX_EVENT_BYTES;

/// Append up to `max_bytes` total UTF-8 bytes into `buf`, truncating on a
/// char boundary when `chunk` would push `buf` past the ceiling.
pub fn push_capped(buf: &mut String, chunk: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(buf.len());
    if remaining == 0 || chunk.is_empty() {
        return;
    }
    if chunk.len() <= remaining {
        buf.push_str(chunk);
    } else {
        let mut cut = remaining;
        while cut > 0 && !chunk.is_char_boundary(cut) {
            cut -= 1;
        }
        buf.push_str(&chunk[..cut]);
    }
}

/// A translator that rewrites a relayed chat SSE stream into another
/// protocol's events on the way to the client (the Messages and Responses
/// ingresses over an OpenAI-shaped relay): fed the relayed bytes as they
/// arrive, split anywhere, and asked for the closing events once at the end.
/// `finished` says the translation has ended on its own — the upstream's
/// sentinel, an in-band error, an event over the cap — so the relay can stop
/// reading an upstream that has nothing more to say to this client.
pub trait StreamRewriter: Send + 'static {
    fn feed(&mut self, raw: &[u8]) -> Vec<u8>;
    fn finalize(&mut self) -> Vec<u8>;
    fn finished(&self) -> bool;
    /// The inner relay failed (a transport error, or an upstream event it
    /// could not translate): the terminal events this protocol owes the
    /// client for a failure, so it is not left with a truncated stream. The
    /// default is none — a translator with no failure shape falls back to
    /// the relay's own error.
    fn abort(&mut self, _message: &str) -> Vec<u8> {
        Vec::new()
    }
}

pub struct SseTee {
    strip_usage: bool,
    buf: Vec<u8>,
    overflowed: bool,
    pub usage: Option<serde_json::Value>,
    /// Tool-call index → function name, from `delta.tool_calls` entries that
    /// carry a name (the gateway's `ToolCallCollector._names`).
    pub tool_names: BTreeMap<i64, String>,
    pub finish_reason: Option<String>,
    pub first_byte: Option<Instant>,
    /// Whether any bytes have been handed back to forward. `first_byte`
    /// marks arrival, which is not the same thing: a chunk carrying only
    /// part of an event produces no output at all.
    pub emitted: bool,
    /// The `model` the upstream reports (first event that carries one), for
    /// the gateway's upstream-model mismatch check.
    pub model: Option<String>,
    /// Whether the upstream reported a failure in-band — a `{"error": …}`
    /// object where a chunk was due, on a stream that answered 200. The
    /// event is forwarded like any other (it is the upstream's answer), but
    /// the stream is settled as an error: not a success for the provider's
    /// health, and no retained record of a completion that never came.
    pub in_band_error: bool,
    /// Assembled `delta.content` for an opted-in key. `None` — the
    /// default — means an ordinary request never touches a content delta at
    /// all, which is both the privacy property and the reason capture costs
    /// nothing when it is off.
    capture: Option<String>,
}

/// Map tool-call entries → index → function name for entries that carry one
/// A malformed index falls back to position. Accepted as an index: numbers
/// (bools included) and numeric strings.
fn index_is_numeric(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
        serde_json::Value::String(s) => s.trim().parse::<i64>().is_ok(),
        _ => false,
    }
}

pub(crate) fn names_by_index(tool_calls: Option<&serde_json::Value>) -> BTreeMap<i64, String> {
    let mut out = BTreeMap::new();
    let Some(list) = tool_calls.and_then(|t| t.as_array()) else {
        return out;
    };
    for (position, tc) in list.iter().enumerate() {
        let Some(tc) = tc.as_object() else {
            continue;
        };
        // The index when it parses, the position otherwise —
        // a malformed index never lands in slot 0.
        let index = match tc.get("index") {
            Some(v) if index_is_numeric(v) => einfachllm_core::metering::to_int(Some(v)),
            _ => position as i64,
        };
        if let Some(name) = tc
            .get("function")
            .and_then(|f| f.get("name"))
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty())
        {
            out.insert(index, name.to_owned());
        }
    }
    out
}

/// Byte offset just past the first SSE event delimiter. LF-LF and CR-LF-CR-LF
/// are scanned separately — `\r\n\r\n` contains no adjacent `\n\n`, so a
/// single `\n\n` search would never terminate a CRLF-delimited event and the
/// stream would buffer until EOF or overflow.
fn event_end(buf: &[u8]) -> Option<usize> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn event_data_json(event: &[u8]) -> Option<serde_json::Value> {
    let text = std::str::from_utf8(event).ok()?;
    let mut joined = String::new();
    let mut saw_data = false;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            if saw_data {
                joined.push('\n');
            }
            joined.push_str(data.trim_start());
            saw_data = true;
        }
    }
    if !saw_data {
        return None;
    }
    serde_json::from_str(&joined).ok()
}

/// The model an event names, if it names one: an empty or blank `model` is an
/// upstream saying nothing (Azure v1's filter-results preface), not a name.
pub fn reported_model(event: &serde_json::Value) -> Option<String> {
    event
        .get("model")
        .and_then(|m| m.as_str())
        .filter(|m| !m.trim().is_empty())
        .map(str::to_owned)
}

impl SseTee {
    pub fn new(strip_usage: bool) -> Self {
        Self {
            strip_usage,
            buf: Vec::new(),
            overflowed: false,
            usage: None,
            tool_names: BTreeMap::new(),
            finish_reason: None,
            first_byte: None,
            emitted: false,
            model: None,
            capture: None,
            in_band_error: false,
        }
    }

    /// Start assembling the completion text (an opted-in key only).
    pub fn capture_content(&mut self) {
        self.capture = Some(String::new());
    }

    /// The assembled completion, or `None` when capture was off. An empty
    /// assembly reports `None`, like the gateway's `"".join(parts) or None`.
    pub fn captured(&mut self) -> Option<String> {
        self.capture.take().filter(|text| !text.is_empty())
    }

    /// Process one upstream chunk; returns the bytes to forward now.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.first_byte.get_or_insert_with(Instant::now);
        if self.overflowed {
            self.emitted |= !chunk.is_empty();
            return chunk.to_vec();
        }
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_EVENT_BYTES {
            self.overflowed = true;
            let out = std::mem::take(&mut self.buf);
            self.emitted |= !out.is_empty();
            return out;
        }
        let mut out = Vec::new();
        let mut consumed = 0;
        while let Some(end) = event_end(&self.buf[consumed..]) {
            let event = self.buf[consumed..consumed + end].to_vec();
            self.handle_event(&event, &mut out);
            consumed += end;
        }
        if consumed > 0 {
            self.buf.drain(..consumed);
        }
        self.emitted |= !out.is_empty();
        out
    }

    /// Any bytes still buffered when the upstream stream ends.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.buf);
        if rest.is_empty() || self.overflowed {
            return rest;
        }
        let mut out = Vec::new();
        self.handle_event(&rest, &mut out);
        self.emitted |= !out.is_empty();
        out
    }

    /// Tool names in call order (by index), one entry per tool-call slot.
    pub fn tool_calls(&self) -> Vec<String> {
        self.tool_names.values().cloned().collect()
    }

    fn handle_event(&mut self, event: &[u8], out: &mut Vec<u8>) {
        if let Some(json) = event_data_json(event) {
            if json.get("choices").is_none() && json.get("error").is_some_and(|e| !e.is_null()) {
                self.in_band_error = true;
            }
            if self.model.is_none() {
                // An empty `model` is not a report: Azure's v1 stream opens
                // with a filter-results event that carries `"model": ""`,
                // and latching that would compare the dispatched name
                // against nothing for the rest of the stream (auditing a
                // mismatch `... -> `). Keep looking for the real name.
                self.model = reported_model(&json);
            }
            let first_choice = json
                .get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.as_object());
            if let Some(choice) = first_choice {
                if let Some(delta) = choice.get("delta").and_then(|d| d.as_object()) {
                    self.tool_names
                        .extend(names_by_index(delta.get("tool_calls")));
                    if let Some(text) = self.capture.as_mut() {
                        if let Some(chunk) = delta.get("content").and_then(|c| c.as_str()) {
                            push_capped(text, chunk, MAX_CAPTURE_BYTES);
                        }
                    }
                }
                if let Some(finish) = choice.get("finish_reason").and_then(|f| f.as_str()) {
                    self.finish_reason = Some(finish.to_owned());
                }
            }
            if let Some(usage) = json.get("usage").filter(|u| u.is_object()) {
                self.usage = Some(usage.clone());
                let choices_empty = json
                    .get("choices")
                    .and_then(|c| c.as_array())
                    .is_none_or(|a| a.is_empty());
                if self.strip_usage && choices_empty {
                    return; // withheld: the client did not ask for this chunk
                }
            }
        }
        out.extend_from_slice(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_capped_respects_ceiling_and_utf8_boundaries() {
        let mut s = String::new();
        // '€' is 3 bytes in UTF-8: cap of 5 must keep "ab€" (5 bytes), never split a char.
        push_capped(&mut s, "ab", 5);
        push_capped(&mut s, "€€", 5);
        assert_eq!(s, "ab€");
        assert_eq!(s.len(), 5);
        push_capped(&mut s, "more", 5);
        assert_eq!(s, "ab€");

        let mut s2 = String::new();
        // Cap of 4 with "ab€" stops before '€' (2 bytes) rather than slicing mid-char.
        push_capped(&mut s2, "ab€", 4);
        assert_eq!(s2, "ab");
    }

    #[test]
    fn content_deltas_are_ignored_unless_capture_is_on() {
        let mut tee = SseTee::new(false);
        tee.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        assert_eq!(tee.captured(), None, "an ordinary request keeps no text");
    }

    #[test]
    fn capture_assembles_the_completion_across_chunks() {
        let mut tee = SseTee::new(false);
        tee.capture_content();
        // Split mid-event: the framing buffer must reassemble before the
        // delta is read, or the text silently loses a fragment.
        tee.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\ndata: {\"cho");
        tee.feed(b"ices\":[{\"delta\":{\"content\":\"lo \"}}]}\n\n");
        tee.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"world\"}}]}\n\n");
        tee.feed(b"data: [DONE]\n\n");
        assert_eq!(tee.captured().as_deref(), Some("Hello world"));
    }

    #[test]
    fn a_stream_with_no_text_reports_none_not_empty() {
        // The gateway's `"".join(parts) or None`: a tool-call-only stream
        // stores NULL, not an empty string, and the two read differently in
        // the compliance export.
        let mut tee = SseTee::new(false);
        tee.capture_content();
        tee.feed(
            b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":\
{\"name\":\"f\"}}]}}]}\n\n",
        );
        assert_eq!(tee.captured(), None);
    }

    #[test]
    fn captured_is_taken_once() {
        let mut tee = SseTee::new(false);
        tee.capture_content();
        tee.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n");
        assert_eq!(tee.captured().as_deref(), Some("x"));
        assert_eq!(tee.captured(), None, "a second finalize must not duplicate");
    }

    #[test]
    fn an_empty_model_is_not_latched_as_the_reported_one() {
        // Azure v1's stream opens with the content-filter results and an
        // empty `"model": ""`. Latching that leaves the mismatch check with
        // nothing to compare, so every streamed request is audited as a
        // divergence (`upstream.model_mismatch`, `... -> `).
        let mut tee = SseTee::new(false);
        tee.feed(
            b"data: {\"choices\":[],\"id\":\"\",\"model\":\"\",\"object\":\"\",\
\"prompt_filter_results\":[]}\n\n",
        );
        assert_eq!(tee.model, None, "an empty report is not a model name");
        tee.feed(b"data: {\"model\":\"  \",\"choices\":[]}\n\n");
        assert_eq!(tee.model, None, "a blank report is not a model name");
        // The first event that actually names the model is the one kept,
        // and a later rename does not replace it.
        tee.feed(b"data: {\"model\":\"gpt-5-mini\",\"choices\":[{\"delta\":{}}]}\n\n");
        assert_eq!(tee.model.as_deref(), Some("gpt-5-mini"));
        tee.feed(b"data: {\"model\":\"something-else\",\"choices\":[{\"delta\":{}}]}\n\n");
        assert_eq!(
            tee.model.as_deref(),
            Some("gpt-5-mini"),
            "the first named model stands"
        );
    }

    const CONTENT: &[u8] = b"data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n";
    const TOOL: &[u8] = b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"search\"}}]}}]}\n\n";
    const FINISH: &[u8] =
        b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";
    const USAGE_ONLY: &[u8] =
        b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":64,\"completion_tokens\":128}}\n\n";
    const DONE: &[u8] = b"data: [DONE]\n\n";

    fn run(tee: &mut SseTee, chunks: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in chunks {
            out.extend(tee.feed(c));
        }
        out.extend(tee.finish());
        out
    }

    #[test]
    fn strips_usage_only_event_and_captures_usage() {
        let mut tee = SseTee::new(true);
        let out = run(&mut tee, &[CONTENT, USAGE_ONLY, DONE]);
        assert_eq!(out, [CONTENT, DONE].concat());
        let usage = tee.usage.unwrap();
        assert_eq!(usage["prompt_tokens"], 64);
    }

    #[test]
    fn captures_tool_names_and_finish_reason() {
        let mut tee = SseTee::new(true);
        run(&mut tee, &[CONTENT, TOOL, FINISH, USAGE_ONLY, DONE]);
        assert_eq!(tee.tool_calls(), vec!["search".to_owned()]);
        assert_eq!(tee.finish_reason.as_deref(), Some("tool_calls"));
        // A second slot with the same name counts twice, in index order.
        let both = b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"a\"}},{\"index\":1,\"function\":{\"name\":\"b\"}},{\"index\":2,\"function\":{\"name\":\"a\"}}]}}]}\n\n";
        let mut tee = SseTee::new(true);
        run(&mut tee, &[both]);
        assert_eq!(
            tee.tool_calls(),
            vec!["a".to_owned(), "b".to_owned(), "a".to_owned()]
        );
    }

    /// An in-band error object on a 200 stream is forwarded like any event
    /// (it is the upstream's answer) and marks the stream failed; a chunk
    /// with `choices` and an `error: null` does neither.
    #[test]
    fn an_in_band_error_object_marks_the_stream_failed() {
        let error =
            b"data: {\"error\":{\"message\":\"upstream exploded\",\"type\":\"server_error\"}}\n\n";
        let mut tee = SseTee::new(true);
        let out = run(&mut tee, &[CONTENT, error]);
        assert_eq!(out, [CONTENT, error].concat());
        assert!(tee.in_band_error);
        let benign = b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}],\"error\":null}\n\n";
        let mut tee = SseTee::new(true);
        run(&mut tee, &[benign, CONTENT]);
        assert!(!tee.in_band_error);
    }

    #[test]
    fn keeps_usage_event_when_client_asked() {
        let mut tee = SseTee::new(false);
        let out = run(&mut tee, &[CONTENT, USAGE_ONLY, DONE]);
        assert_eq!(out, [CONTENT, USAGE_ONLY, DONE].concat());
        assert!(tee.usage.is_some());
    }

    #[test]
    fn handles_events_split_across_chunks() {
        let mut tee = SseTee::new(true);
        let joined = [CONTENT, USAGE_ONLY, DONE].concat();
        let (a, b) = joined.split_at(CONTENT.len() + 7); // mid-usage-event split
        let out = run(&mut tee, &[a, b]);
        assert_eq!(out, [CONTENT, DONE].concat());
        assert!(tee.usage.is_some());
    }

    #[test]
    fn crlf_delimited_events_are_recognized_incrementally() {
        let mut tee = SseTee::new(true);
        let event = b"data: {\"choices\":[{}]}\r\n\r\n";
        // Forwarded as soon as the CRLF delimiter arrives, not at EOF.
        assert_eq!(tee.feed(event), event);
        let usage_crlf = b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\
\"completion_tokens\":2}}\r\n\r\n";
        // The usage-only event is stripped and captured across CRLF framing too.
        assert!(tee.feed(usage_crlf).is_empty());
        assert_eq!(parse_prompt(&tee), 1);
        assert_eq!(tee.feed(DONE), DONE);
        assert!(tee.finish().is_empty());
    }

    fn parse_prompt(tee: &SseTee) -> i64 {
        tee.usage.as_ref().unwrap()["prompt_tokens"]
            .as_i64()
            .unwrap()
    }

    #[test]
    fn events_feed_handles_multiple_events_in_one_chunk() {
        let mut events = Events::new(1024);
        let out = events.feed(b"data: one\n\ndata: two\n\n").unwrap();
        assert_eq!(out, vec![b"data: one".to_vec(), b"data: two".to_vec()]);
        assert!(events.feed(b"").unwrap().is_empty());
    }

    #[test]
    fn overflow_degrades_to_passthrough() {
        let mut tee = SseTee::new(true);
        let huge = vec![b'x'; MAX_EVENT_BYTES + 1]; // no delimiter at all
        let flushed = tee.feed(&huge);
        assert_eq!(flushed, huge);
        // After overflow every chunk is forwarded raw, even a usage-only event.
        assert_eq!(tee.feed(USAGE_ONLY), USAGE_ONLY);
        assert!(tee.usage.is_none());
    }
}

/// An upstream "event" larger than the parser's cap. Pathological rather
/// than merely large: the relays treat it as the stream ending badly, which
/// is what the gateway's `SseEventTooLarge` does.
#[derive(Debug)]
pub struct EventTooLarge(pub usize);

impl std::fmt::Display for EventTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SSE event exceeds {} bytes", self.0)
    }
}

/// The incremental SSE splitter the MCP and A2A relays share
///. CRLF is normalised over the whole buffer, so an
/// event delimiter split across two chunks still joins. The buffer is capped
/// so a stream that never delimits cannot grow until the pod is OOM-killed —
/// a cap of 0 disables the bound, like the gateway's.
pub struct Events {
    buf: Vec<u8>,
    cap: usize,
}

impl Events {
    pub fn new(max_event_bytes: usize) -> Self {
        Events {
            buf: Vec::new(),
            cap: max_event_bytes,
        }
    }

    /// Every complete event in `chunk` and whatever was buffered before it.
    /// The trailing blank line is stripped, which is why a relay re-appends
    /// it when passing an event through untouched.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, EventTooLarge> {
        self.buf.extend_from_slice(chunk);
        normalise_crlf(&mut self.buf);
        let mut out = Vec::new();
        let mut consumed = 0;
        while let Some(pos) = self.buf[consumed..].windows(2).position(|w| w == b"\n\n") {
            let end = consumed + pos + 2;
            out.push(self.buf[consumed..end - 2].to_vec());
            consumed = end;
        }
        if consumed > 0 {
            self.buf.drain(..consumed);
        }
        // Checked after draining, like the gateway: the cap bounds one
        // *undelimited* event, not a chunk carrying many complete ones.
        if self.cap > 0 && self.buf.len() > self.cap {
            return Err(EventTooLarge(self.cap));
        }
        Ok(out)
    }
}

pub(crate) fn normalise_crlf(buf: &mut Vec<u8>) {
    if !buf.windows(2).any(|w| w == b"\r\n") {
        return;
    }
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == b'\r' && buf.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    *buf = out;
}

/// One event's JSON payload: every `data:` line
/// joined with a newline, parsed, and returned only when it is an object.
/// A comment, a keep-alive or an unparseable body yields `None`.
pub fn event_json(event: &[u8]) -> Option<serde_json::Value> {
    let text = String::from_utf8_lossy(event);
    let data: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .collect();
    if data.is_empty() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(&data.join("\n")).ok()?;
    parsed.is_object().then_some(parsed)
}

/// Every JSON message in a fully buffered SSE body
///.
pub fn json_messages(text: &str) -> Vec<serde_json::Value> {
    let mut buf = text.as_bytes().to_vec();
    normalise_crlf(&mut buf);
    String::from_utf8_lossy(&buf)
        .split("\n\n")
        .filter_map(|block| event_json(block.as_bytes()))
        .collect()
}
