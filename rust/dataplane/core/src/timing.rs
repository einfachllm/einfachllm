//! Where a request's time went: the per-phase timeline the data plane keeps
//! while it admits and dispatches a request, and the W3C trace context that
//! ties the request's spans to the client's trace and to the upstream's.
//!
//! Two numbers are always measured, because they answer the operator's first
//! question ("is it us or the provider?") without a tracing backend:
//!
//! - **gateway overhead**: request arrival until the first upstream request
//!   was sent — authentication, body read, admission (allowlists, limits,
//!   budgets), guardrails and routing. `None` when nothing was dispatched.
//! - **upstream TTFB**: the serving attempt's send until its response
//!   headers arrived. For a buffered (non-streaming) response that is the
//!   whole generation; for a stream it is the provider's time to first byte.
//!
//! What lies between the two on a served request — retries, backoff, the
//! fallback walk over earlier candidates — is the difference between the
//! total and their sum.
//!
//! The phase list itself is recorded only while tracing is on (`ids` set):
//! it feeds the OTLP child spans and nothing else, so a deployment without
//! traces pays two `Instant` reads per phase and no allocation.
//!
//! Content-free: phase attributes are provider ids, model names, attempt
//! numbers and status codes — never request or response text.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

pub type TraceId = [u8; 16];
pub type SpanId = [u8; 8];

/// The request span's identity, fixed when the request arrives so the
/// `traceparent` sent upstream can name a span the exporter later emits
/// under exactly these ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceIds {
    pub trace_id: TraceId,
    /// The request span's own id.
    pub span_id: SpanId,
    /// The client's span, from a valid inbound `traceparent`; `None` makes
    /// the request span a root.
    pub parent_span_id: Option<SpanId>,
    /// The sampled flag: the client's when it sent one, else sampled.
    pub sampled: bool,
}

impl TraceIds {
    /// Continue the client's trace when `traceparent` is a valid W3C value,
    /// else start a new one. A trace id is a correlation tag, never a
    /// security input: an invalid or hostile value only starts a new trace.
    pub fn from_traceparent(traceparent: Option<&str>) -> TraceIds {
        match traceparent.and_then(parse_traceparent) {
            Some((trace_id, parent, sampled)) => TraceIds {
                trace_id,
                span_id: new_span_id(),
                parent_span_id: Some(parent),
                sampled,
            },
            None => TraceIds {
                trace_id: new_trace_id(),
                span_id: new_span_id(),
                parent_span_id: None,
                sampled: true,
            },
        }
    }

    /// The `traceparent` value naming `span_id` in this trace as the parent.
    pub fn traceparent(&self, span_id: SpanId) -> String {
        format!(
            "00-{}-{}-{}",
            hex(&self.trace_id),
            hex(&span_id),
            if self.sampled { "01" } else { "00" }
        )
    }
}

/// One timed stretch of a request, relative to its arrival.
#[derive(Clone, Debug, PartialEq)]
pub struct Phase {
    /// `auth`, `read_body`, `admission`, `guardrails`, `route`, `upstream`.
    pub name: &'static str,
    pub start: Duration,
    pub end: Duration,
    /// Preset so an upstream attempt's span is the one its `traceparent`
    /// named.
    pub span_id: SpanId,
    pub attributes: Vec<(&'static str, String)>,
    pub error: bool,
}

/// The finished timeline the span exporter reads off a usage event.
#[derive(Clone, Debug, PartialEq)]
pub struct RequestTrace {
    pub ids: TraceIds,
    /// Wall-clock arrival, the request span's start.
    pub started: SystemTime,
    pub phases: Vec<Phase>,
}

#[derive(Clone, Debug)]
pub struct Timeline {
    started: Instant,
    started_wall: SystemTime,
    ids: Option<TraceIds>,
    phases: Vec<Phase>,
    dispatched: Option<Duration>,
    upstream_ttfb: Option<Duration>,
}

impl Timeline {
    /// A timeline for a request that arrived at `started`. `ids` is `Some`
    /// only while tracing is on.
    pub fn new(started: Instant, ids: Option<TraceIds>) -> Timeline {
        let started_wall = SystemTime::now()
            .checked_sub(started.elapsed())
            .unwrap_or_else(SystemTime::now);
        Timeline {
            started,
            started_wall,
            ids,
            phases: Vec::new(),
            dispatched: None,
            upstream_ttfb: None,
        }
    }

    pub fn started(&self) -> Instant {
        self.started
    }

    pub fn ids(&self) -> Option<&TraceIds> {
        self.ids.as_ref()
    }

    /// Close a phase that began at `from` and ends now.
    pub fn phase(&mut self, name: &'static str, from: Instant) {
        if self.ids.is_none() {
            return;
        }
        let (start, end) = (self.offset(from), self.offset(Instant::now()));
        self.phases.push(Phase {
            name,
            start,
            end,
            span_id: new_span_id(),
            attributes: Vec::new(),
            error: false,
        });
    }

    /// An upstream attempt is about to be sent: the gateway overhead ends
    /// at the first one. Answers the attempt's span id, preset so the
    /// `traceparent` it carries names it (`None` while tracing is off).
    pub fn upstream_sending(&mut self, sent: Instant) -> Option<SpanId> {
        if self.dispatched.is_none() {
            self.dispatched = Some(self.offset(sent));
        }
        self.ids.as_ref().map(|_| new_span_id())
    }

    /// The attempt sent at `sent` ended — headers arrived (`status`) or the
    /// transport failed (`None`). The latest headers arrival is the upstream
    /// TTFB: the walk stops at the attempt that answers usably, so the last
    /// one standing is the serving one.
    pub fn upstream_answered(
        &mut self,
        sent: Instant,
        span_id: Option<SpanId>,
        attributes: Vec<(&'static str, String)>,
        status: Option<u16>,
    ) {
        let now = Instant::now();
        if status.is_some() {
            self.upstream_ttfb = Some(now.saturating_duration_since(sent));
        }
        let Some(span_id) = span_id.filter(|_| self.ids.is_some()) else {
            return;
        };
        let mut attributes = attributes;
        let error = match status {
            Some(code) => {
                attributes.push(("http.response.status_code", code.to_string()));
                code >= 400
            }
            None => {
                attributes.push(("error.type", "transport".to_owned()));
                true
            }
        };
        let (start, end) = (self.offset(sent), self.offset(now));
        self.phases.push(Phase {
            name: "upstream",
            start,
            end,
            span_id,
            attributes,
            error,
        });
    }

    /// Arrival until the first upstream request was sent.
    pub fn gateway_overhead(&self) -> Option<Duration> {
        self.dispatched
    }

    /// The serving attempt's send until its response headers.
    pub fn upstream_ttfb(&self) -> Option<Duration> {
        self.upstream_ttfb
    }

    /// The `traceparent` for an upstream attempt whose span is `span_id`.
    pub fn traceparent(&self, span_id: SpanId) -> Option<String> {
        self.ids.as_ref().map(|ids| ids.traceparent(span_id))
    }

    /// The exportable trace, `None` while tracing is off.
    pub fn trace(&self) -> Option<Arc<RequestTrace>> {
        self.ids.as_ref().map(|ids| {
            Arc::new(RequestTrace {
                ids: ids.clone(),
                started: self.started_wall,
                phases: self.phases.clone(),
            })
        })
    }

    fn offset(&self, at: Instant) -> Duration {
        at.saturating_duration_since(self.started)
    }
}

/// Whole milliseconds, the unit the usage row stores.
pub fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// `00-<32 hex trace>-<16 hex parent>-<2 hex flags>`, lower-case, neither id
/// all zeros (W3C Trace Context, version 00). A higher version is read by
/// its first four fields, as the spec asks; version `ff` is invalid.
pub fn parse_traceparent(value: &str) -> Option<(TraceId, SpanId, bool)> {
    let value = value.trim();
    let mut parts = value.split('-');
    let version = parts.next()?;
    let trace = parts.next()?;
    let parent = parts.next()?;
    let flags = parts.next()?;
    if version.len() != 2 || version == "ff" || !is_lower_hex(version) {
        return None;
    }
    if version == "00" && parts.next().is_some() {
        return None;
    }
    let trace_id: TraceId = unhex(trace)?;
    let span_id: SpanId = unhex(parent)?;
    if trace_id == [0; 16] || span_id == [0; 8] || flags.len() != 2 {
        return None;
    }
    let flags = u8::from_str_radix(flags, 16).ok()?;
    Some((trace_id, span_id, flags & 0x01 == 0x01))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !is_lower_hex(s) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn new_trace_id() -> TraceId {
    loop {
        let id = uuid::Uuid::new_v4().into_bytes();
        if id != [0; 16] {
            return id;
        }
    }
}

pub fn new_span_id() -> SpanId {
    loop {
        let bytes = uuid::Uuid::new_v4().into_bytes();
        let id: SpanId = bytes[..8].try_into().expect("8 bytes");
        if id != [0; 8] {
            return id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn a_valid_traceparent_is_continued() {
        let ids = TraceIds::from_traceparent(Some(VALID));
        assert_eq!(hex(&ids.trace_id), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            ids.parent_span_id.map(|p| hex(&p)),
            Some("00f067aa0ba902b7".to_owned())
        );
        assert_ne!(ids.span_id, ids.parent_span_id.unwrap());
        assert!(ids.sampled);
        let unsampled = TraceIds::from_traceparent(Some(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        ));
        assert!(!unsampled.sampled);
    }

    #[test]
    fn an_invalid_traceparent_starts_a_new_trace() {
        for bad in [
            "",
            "garbage",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f3577b34da6a3ce929d0e0e47-00f067aa0ba902b7-01",
        ] {
            assert!(parse_traceparent(bad).is_none(), "{bad:?} parsed");
            let ids = TraceIds::from_traceparent(Some(bad));
            assert!(ids.parent_span_id.is_none(), "{bad:?} continued");
            assert!(ids.sampled);
        }
        // A future version keeps its first four fields readable.
        assert!(parse_traceparent(
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-future"
        )
        .is_some());
    }

    #[test]
    fn traceparent_round_trips() {
        let ids = TraceIds::from_traceparent(None);
        let span = new_span_id();
        let value = ids.traceparent(span);
        let (trace, parent, sampled) = parse_traceparent(&value).expect("valid");
        assert_eq!((trace, parent, sampled), (ids.trace_id, span, true));
    }

    #[test]
    fn overhead_ends_at_the_first_send_and_ttfb_follows_the_last_answer() {
        let started = Instant::now() - Duration::from_millis(50);
        let mut timeline = Timeline::new(started, None);
        assert_eq!(timeline.gateway_overhead(), None);
        assert_eq!(timeline.upstream_ttfb(), None);
        let first = Instant::now();
        assert_eq!(timeline.upstream_sending(first), None);
        timeline.upstream_answered(first, None, Vec::new(), None);
        // A transport failure measures no TTFB.
        assert_eq!(timeline.upstream_ttfb(), None);
        let second = first + Duration::from_millis(5);
        timeline.upstream_sending(second);
        timeline.upstream_answered(second, None, Vec::new(), Some(200));
        let overhead = timeline.gateway_overhead().expect("dispatched");
        assert!(overhead >= Duration::from_millis(50));
        assert_eq!(overhead, first - started);
        assert!(timeline.upstream_ttfb().is_some());
        // Tracing off: no phases, no trace, no traceparent.
        timeline.phase("auth", started);
        assert!(timeline.trace().is_none());
        assert!(timeline.traceparent(new_span_id()).is_none());
    }

    #[test]
    fn traced_phases_carry_preset_attempt_ids() {
        let started = Instant::now();
        let ids = TraceIds::from_traceparent(Some(VALID));
        let mut timeline = Timeline::new(started, Some(ids.clone()));
        timeline.phase("auth", started);
        let sent = Instant::now();
        let span = timeline.upstream_sending(sent).expect("traced");
        let traceparent = timeline.traceparent(span).expect("traced");
        assert!(traceparent.contains(&hex(&span)));
        timeline.upstream_answered(
            sent,
            Some(span),
            vec![("provider", "p".to_owned())],
            Some(503),
        );
        let trace = timeline.trace().expect("traced");
        assert_eq!(trace.ids, ids);
        let names: Vec<_> = trace.phases.iter().map(|p| p.name).collect();
        assert_eq!(names, ["auth", "upstream"]);
        let upstream = &trace.phases[1];
        assert_eq!(upstream.span_id, span);
        assert!(upstream.error);
        assert!(upstream
            .attributes
            .contains(&("http.response.status_code", "503".to_owned())));
        assert!(upstream.start <= upstream.end);
    }
}
