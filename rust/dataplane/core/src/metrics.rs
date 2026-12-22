//! Hand-rolled Prometheus text exposition in the gateway's exact metric
//! families: one label schema
//! (model/provider/protocol/team/status) across requests, errors, tokens,
//! cached tokens, cost, request duration, and TTFT, so a single dashboard
//! covers both implementations. Deliberately dependency-free; label values
//! are escaped and client-controlled model names collapse into one bucket at
//! the call sites (bounded cardinality, like the gateway's audit actions).
//!
//! Two latency-split histograms carry a narrower schema (model/provider/
//! status, no team): the gateway's own share before dispatch and the
//! serving provider's time to headers. Without `team` their series count is
//! bounded by the catalog, not by the tenancy.
//!
//! Policy outcomes (auth failures, budget blocks, model and region denials)
//! are *excluded* from the model-call families — they ride the audit channel
//! and are
//! counted per action in `einfachllm_audit_events_total` instead.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

/// Canonical sink names for the health series, shared by `/metrics` and
/// `/health/ready` so the two surfaces cannot spell a sink differently.
pub const SINK_USAGE: &str = "usage";
pub const SINK_AUDIT_LOGS: &str = "audit_logs";
pub const SINK_INFERENCE_AUDIT: &str = "inference_audit";
pub const SINK_SIEM: &str = "siem";
pub const SINK_LANGFUSE: &str = "langfuse";
pub const SINK_ALERTS: &str = "alerts";
/// The MCP catalog discovery writer: a bounded channel, drops counted like
/// every sink's.
pub const SINK_MCP_CATALOG: &str = "mcp_catalog";

/// Sized for LLM traffic — the prometheus defaults top out around 10 s and
/// long completions saturate them.
const DURATION_BUCKETS: [f64; 13] = [
    0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];
/// TTFT is the interactive-latency number: finer resolution at the low end.
const TTFT_BUCKETS: [f64; 11] = [0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0];
/// The gateway's own share runs in milliseconds; a second already means a
/// slow Redis, database or guardrail.
pub const OVERHEAD_BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];
/// A buffered response's headers arrive after the whole generation, so the
/// upstream wait spans TTFT-sized and full-duration-sized values alike.
pub const UPSTREAM_TTFB_BUCKETS: [f64; 15] = [
    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];
/// The latency-split label schema.
const TIMING_LABELS: [&str; 3] = ["model", "provider", "status"];
const CALL_LABELS: [&str; 5] = ["model", "provider", "protocol", "team", "status"];

/// Where one call's time went (`crate::timing`): `None` where it was not
/// measured — nothing dispatched, or no attempt answered.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CallTiming {
    pub gateway_overhead_secs: Option<f64>,
    pub upstream_ttfb_secs: Option<f64>,
}

/// The label set shared by every model-call series (`export_labels`).
/// `provider` is "" when no target was reached (all targets failed before a
/// response), mirroring the gateway's empty `custom_llm_provider`.
#[derive(Clone, Debug)]
pub struct CallLabels {
    pub model: String,
    pub provider: String,
    pub protocol: &'static str,
    pub team: String,
}

impl CallLabels {
    /// The label values in schema order, plus any family-specific extras
    /// (`status`, `direction`).
    fn key(&self, extras: &[&str]) -> Vec<String> {
        let mut key = vec![
            self.model.clone(),
            self.provider.clone(),
            self.protocol.to_owned(),
            self.team.clone(),
        ];
        key.extend(extras.iter().map(|e| (*e).to_owned()));
        key
    }

    /// The latency-split key: model, provider, status.
    fn timing_key(&self, status: &str) -> Vec<String> {
        vec![self.model.clone(), self.provider.clone(), status.to_owned()]
    }
}

#[derive(Default)]
struct Histogram {
    buckets: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn new(width: usize) -> Self {
        Self {
            buckets: vec![0; width],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, value: f64, bounds: &[f64]) {
        for (i, bound) in bounds.iter().enumerate() {
            if value <= *bound {
                self.buckets[i] += 1;
            }
        }
        self.sum += value;
        self.count += 1;
    }
}

#[derive(Default)]
struct Inner {
    requests: BTreeMap<Vec<String>, u64>,
    errors: BTreeMap<Vec<String>, u64>,
    tokens: BTreeMap<Vec<String>, f64>,
    cached_tokens: BTreeMap<Vec<String>, f64>,
    cost: BTreeMap<Vec<String>, f64>,
    duration: BTreeMap<Vec<String>, Histogram>,
    ttft: BTreeMap<Vec<String>, Histogram>,
    overhead: BTreeMap<Vec<String>, Histogram>,
    upstream_ttfb: BTreeMap<Vec<String>, Histogram>,
    /// `einfachllm_audit_events_total{action,status}`.
    audit: BTreeMap<Vec<String>, u64>,
    /// `einfachllm_mcp_denied_total{reason}`: the MCP gateway's policy
    /// denials, by the audit action's reason slug.
    mcp_denied: BTreeMap<Vec<String>, u64>,
    /// `einfachllm_routing_decisions_total{model,target,result}`: what the
    /// decision model of a `routing: decision` alias answered.
    routing_decisions: BTreeMap<Vec<String>, u64>,
    /// `einfachllm_response_cache_total{model,result}`: lookups that hit or
    /// missed, and answers stored (`crate::response_cache`).
    response_cache: BTreeMap<Vec<String>, u64>,
    /// `einfachllm_response_cache_saved_tokens_total{model}` and
    /// `…_saved_cost_total{model}`: what the stored answers cost when they
    /// were first served, counted again on every hit that replayed them.
    response_cache_saved_tokens: BTreeMap<Vec<String>, f64>,
    response_cache_saved_cost: BTreeMap<Vec<String>, f64>,
    /// `einfachllm_mcp_catalog_tools{status}`: catalog rows by approval
    /// state, `[pending, approved, blocked]`, set on every catalog swap.
    mcp_catalog_tools: [i64; 3],
    /// Sink health per background sink, in the gateway's names.
    sinks: BTreeMap<&'static str, (i64, u64)>,
    /// See `set_stranded_spend`. A plain gauge, not per-scope: the scopes are
    /// tenancy identifiers and this series is scraped by anyone.
    stranded_spend: f64,
    /// `einfachllm_budget_spend_cache_total{result}`: budget spend cache
    /// lookup outcomes per pod.
    budget_spend_cache: crate::limits::cost::SpendCacheStats,
    /// `einfachllm_response_cache_l1_*`: the process-local response cache,
    /// copied from `ResponseCacheL1::stats` on every scrape.
    response_cache_l1: crate::response_cache::L1Stats,
}

/// Prometheus exposition label escaping: backslash, quote, newline.
fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn labels_tag(key: &[String], names: &[&str]) -> String {
    names
        .iter()
        .zip(key.iter())
        .map(|(name, value)| format!("{name}=\"{}\"", escape_label(value)))
        .collect::<Vec<_>>()
        .join(",")
}

/// A second destination for the same measurements the Prometheus families
/// carry — the OTLP push exporter. A trait rather than a concrete type
/// so the OpenTelemetry SDK stays out of this crate; a deployment can run
/// both exporters, and one with neither pays for neither.
pub trait CallSink: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn record_call(
        &self,
        labels: &CallLabels,
        status: &str,
        tokens_in: i64,
        tokens_out: i64,
        cached_tokens: i64,
        cost: f64,
        duration_secs: f64,
        ttft_secs: Option<f64>,
        timing: CallTiming,
    );
    fn record_audit(&self, action: &str, status: &str);
}

#[derive(Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
    sink: std::sync::OnceLock<std::sync::Arc<dyn CallSink>>,
}

impl Metrics {
    /// Attach the OTLP exporter, if the deployment configured one.
    pub fn set_sink(&self, sink: std::sync::Arc<dyn CallSink>) {
        let _ = self.sink.set(sink);
    }
}

impl Metrics {
    /// The exporter's `_record`: one dispatched outcome (success or upstream
    /// error) counted across every family; the errors counter drops `status`
    /// (it would be the constant "error"), and TTFT is observed only when the
    /// relay measured one (streaming); the latency split likewise only where
    /// it was measured.
    #[allow(clippy::too_many_arguments)]
    pub fn record_call(
        &self,
        labels: &CallLabels,
        status: &str,
        tokens_in: i64,
        tokens_out: i64,
        cached_tokens: i64,
        cost: f64,
        duration_secs: f64,
        ttft_secs: Option<f64>,
        timing: CallTiming,
    ) {
        if let Some(sink) = self.sink.get() {
            sink.record_call(
                labels,
                status,
                tokens_in,
                tokens_out,
                cached_tokens,
                cost,
                duration_secs,
                ttft_secs,
                timing,
            );
        }
        let mut inner = self.inner.lock().expect("metrics lock");
        *inner.requests.entry(labels.key(&[status])).or_default() += 1;
        if status == "error" {
            *inner.errors.entry(labels.key(&[])).or_default() += 1;
        }
        *inner.tokens.entry(labels.key(&[status, "in"])).or_default() += tokens_in as f64;
        *inner
            .tokens
            .entry(labels.key(&[status, "out"]))
            .or_default() += tokens_out as f64;
        *inner
            .cached_tokens
            .entry(labels.key(&[status]))
            .or_default() += cached_tokens as f64;
        *inner.cost.entry(labels.key(&[status])).or_default() += cost;
        inner
            .duration
            .entry(labels.key(&[status]))
            .or_insert_with(|| Histogram::new(DURATION_BUCKETS.len()))
            .observe(duration_secs, &DURATION_BUCKETS);
        if let Some(ttft) = ttft_secs {
            inner
                .ttft
                .entry(labels.key(&[status]))
                .or_insert_with(|| Histogram::new(TTFT_BUCKETS.len()))
                .observe(ttft, &TTFT_BUCKETS);
        }
        if let Some(overhead) = timing.gateway_overhead_secs {
            inner
                .overhead
                .entry(labels.timing_key(status))
                .or_insert_with(|| Histogram::new(OVERHEAD_BUCKETS.len()))
                .observe(overhead, &OVERHEAD_BUCKETS);
        }
        if let Some(upstream) = timing.upstream_ttfb_secs {
            inner
                .upstream_ttfb
                .entry(labels.timing_key(status))
                .or_insert_with(|| Histogram::new(UPSTREAM_TTFB_BUCKETS.len()))
                .observe(upstream, &UPSTREAM_TTFB_BUCKETS);
        }
    }

    /// Snapshot of the usage sink's health, rendered at scrape time like the
    /// gateway's `_SinkCollector`.
    /// The exporter's audit counter: one policy outcome, by action.
    pub fn record_audit(&self, action: &str, status: &str) {
        if let Some(sink) = self.sink.get() {
            sink.record_audit(action, status);
        }
        let mut inner = self.inner.lock().expect("metrics lock");
        *inner
            .audit
            .entry(vec![action.to_owned(), status.to_owned()])
            .or_default() += 1;
    }

    /// One MCP policy denial, by reason (`allowlist`, `region`, `reach`,
    /// `tool`, `key_tool`, `catalog_pending`, `catalog_blocked`). The audit
    /// channel carries the same decision as `mcp.denied.<reason>`; this is
    /// its scrapeable counter.
    pub fn record_mcp_denied(&self, reason: &str) {
        let mut inner = self.inner.lock().expect("metrics lock");
        *inner.mcp_denied.entry(vec![reason.to_owned()]).or_default() += 1;
    }

    /// One routing decision for the alias `model`. `target` is the option the
    /// decision model named, "" when there was no usable answer.
    pub fn record_routing_decision(&self, model: &str, target: &str, result: &str) {
        let mut inner = self.inner.lock().expect("metrics lock");
        *inner
            .routing_decisions
            .entry(vec![model.to_owned(), target.to_owned(), result.to_owned()])
            .or_default() += 1;
    }

    /// One response-cache outcome for `model`: `hit`, `miss` or `stored`.
    /// A hit also adds the tokens and cost the provider was not asked for.
    pub fn record_response_cache(&self, model: &str, result: &str, saved: Option<(i64, f64)>) {
        let mut inner = self.inner.lock().expect("metrics lock");
        *inner
            .response_cache
            .entry(vec![model.to_owned(), result.to_owned()])
            .or_default() += 1;
        if let Some((tokens, cost)) = saved {
            *inner
                .response_cache_saved_tokens
                .entry(vec![model.to_owned()])
                .or_default() += tokens as f64;
            *inner
                .response_cache_saved_cost
                .entry(vec![model.to_owned()])
                .or_default() += cost;
        }
    }

    /// The catalog's tool counts by status (`[pending, approved, blocked]`),
    /// refreshed whenever the serving catalog snapshot is swapped.
    pub fn set_mcp_catalog_tools(&self, counts: [i64; 3]) {
        let mut inner = self.inner.lock().expect("metrics lock");
        inner.mcp_catalog_tools = counts;
    }

    pub fn set_sink_stats(&self, sink: &'static str, depth: i64, dropped: u64) {
        let mut inner = self.inner.lock().expect("metrics lock");
        inner.sinks.insert(sink, (depth, dropped));
    }

    /// Cost the meter is holding against budgets with no usage row behind it,
    /// because the row was dropped or its flush failed. Rising here means
    /// billing detail is being lost while the budgets stay honest.
    pub fn set_stranded_spend(&self, cost: f64) {
        let mut inner = self.inner.lock().expect("metrics lock");
        inner.stranded_spend = cost;
    }

    /// Snapshot of the pod's response cache L1 counters (`ResponseCacheL1::stats`).
    pub fn set_response_cache_l1_stats(&self, stats: crate::response_cache::L1Stats) {
        let mut inner = self.inner.lock().expect("metrics lock");
        inner.response_cache_l1 = stats;
    }

    /// Snapshot of the pod's budget spend cache counters (`SpendCache::stats`).
    pub fn set_budget_spend_cache_stats(&self, stats: crate::limits::cost::SpendCacheStats) {
        let mut inner = self.inner.lock().expect("metrics lock");
        inner.budget_spend_cache = stats;
    }

    fn write_histogram(
        out: &mut String,
        name: &str,
        help: &str,
        series: &BTreeMap<Vec<String>, Histogram>,
        bounds: &[f64],
        names: &[&str],
    ) {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
        for (key, hist) in series {
            let tag = labels_tag(key, names);
            for (i, bound) in bounds.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "{name}_bucket{{{tag},le=\"{bound:?}\"}} {}",
                    hist.buckets[i]
                );
            }
            let _ = writeln!(out, "{name}_bucket{{{tag},le=\"+Inf\"}} {}", hist.count);
            let _ = writeln!(out, "{name}_sum{{{tag}}} {}", hist.sum);
            let _ = writeln!(out, "{name}_count{{{tag}}} {}", hist.count);
        }
    }

    pub fn render(&self) -> String {
        let inner = self.inner.lock().expect("metrics lock");
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP einfachllm_requests_total Requests handled.\n\
             # TYPE einfachllm_requests_total counter"
        );
        for (key, count) in &inner.requests {
            let _ = writeln!(
                out,
                "einfachllm_requests_total{{{}}} {count}",
                labels_tag(key, &["model", "provider", "protocol", "team", "status"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_errors_total Failed requests.\n\
             # TYPE einfachllm_errors_total counter"
        );
        for (key, count) in &inner.errors {
            let _ = writeln!(
                out,
                "einfachllm_errors_total{{{}}} {count}",
                labels_tag(key, &["model", "provider", "protocol", "team"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_tokens_total Tokens by direction (in/out).\n\
             # TYPE einfachllm_tokens_total counter"
        );
        for (key, value) in &inner.tokens {
            let _ = writeln!(
                out,
                "einfachllm_tokens_total{{{}}} {value}",
                labels_tag(
                    key,
                    &[
                        "model",
                        "provider",
                        "protocol",
                        "team",
                        "status",
                        "direction"
                    ]
                )
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_cached_tokens_total Cached prompt tokens.\n\
             # TYPE einfachllm_cached_tokens_total counter"
        );
        for (key, value) in &inner.cached_tokens {
            let _ = writeln!(
                out,
                "einfachllm_cached_tokens_total{{{}}} {value}",
                labels_tag(key, &["model", "provider", "protocol", "team", "status"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_cost_total Billed cost (EUR).\n\
             # TYPE einfachllm_cost_total counter"
        );
        for (key, value) in &inner.cost {
            let _ = writeln!(
                out,
                "einfachllm_cost_total{{{}}} {value}",
                labels_tag(key, &["model", "provider", "protocol", "team", "status"])
            );
        }
        Self::write_histogram(
            &mut out,
            "einfachllm_request_duration_seconds",
            "Request duration.",
            &inner.duration,
            &DURATION_BUCKETS,
            &CALL_LABELS,
        );
        Self::write_histogram(
            &mut out,
            "einfachllm_ttft_seconds",
            "Time to first token (streaming responses).",
            &inner.ttft,
            &TTFT_BUCKETS,
            &CALL_LABELS,
        );
        Self::write_histogram(
            &mut out,
            "einfachllm_gateway_overhead_seconds",
            "Arrival until the first upstream request was sent.",
            &inner.overhead,
            &OVERHEAD_BUCKETS,
            &TIMING_LABELS,
        );
        Self::write_histogram(
            &mut out,
            "einfachllm_upstream_ttfb_seconds",
            "The serving attempt's send until its response headers.",
            &inner.upstream_ttfb,
            &UPSTREAM_TTFB_BUCKETS,
            &TIMING_LABELS,
        );
        let _ = writeln!(
            out,
            "# HELP einfachllm_audit_events_total Security/admin audit events by action\n\
             # TYPE einfachllm_audit_events_total counter"
        );
        for (key, count) in &inner.audit {
            let _ = writeln!(
                out,
                "einfachllm_audit_events_total{{{}}} {count}",
                labels_tag(key, &["action", "status"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_mcp_denied_total MCP gateway policy denials by reason.\n\
             # TYPE einfachllm_mcp_denied_total counter"
        );
        for (key, count) in &inner.mcp_denied {
            let _ = writeln!(
                out,
                "einfachllm_mcp_denied_total{{{}}} {count}",
                labels_tag(key, &["reason"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_routing_decisions_total Targets named by a decision model (chosen, low_confidence) and decisions not made (failed, skipped).\n\
             # TYPE einfachllm_routing_decisions_total counter"
        );
        for (key, count) in &inner.routing_decisions {
            let _ = writeln!(
                out,
                "einfachllm_routing_decisions_total{{{}}} {count}",
                labels_tag(key, &["model", "target", "result"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_response_cache_total Response cache lookups (hit, miss) and stored answers.\n\
             # TYPE einfachllm_response_cache_total counter"
        );
        for (key, count) in &inner.response_cache {
            let _ = writeln!(
                out,
                "einfachllm_response_cache_total{{{}}} {count}",
                labels_tag(key, &["model", "result"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_response_cache_saved_tokens_total Tokens served from the response cache instead of a provider.\n\
             # TYPE einfachllm_response_cache_saved_tokens_total counter"
        );
        for (key, tokens) in &inner.response_cache_saved_tokens {
            let _ = writeln!(
                out,
                "einfachllm_response_cache_saved_tokens_total{{{}}} {tokens}",
                labels_tag(key, &["model"])
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_response_cache_saved_cost_total Provider cost avoided by response cache hits.\n\
             # TYPE einfachllm_response_cache_saved_cost_total counter"
        );
        for (key, cost) in &inner.response_cache_saved_cost {
            let _ = writeln!(
                out,
                "einfachllm_response_cache_saved_cost_total{{{}}} {cost}",
                labels_tag(key, &["model"])
            );
        }
        // The catalog gauge renders unconditionally: zero is the meaningful
        // reading for a deployment that has not discovered a tool yet.
        let _ = writeln!(
            out,
            "# HELP einfachllm_mcp_catalog_tools MCP catalog tools by approval state.\n\
             # TYPE einfachllm_mcp_catalog_tools gauge"
        );
        for (status, count) in ["pending", "approved", "blocked"]
            .iter()
            .zip(inner.mcp_catalog_tools.iter())
        {
            let _ = writeln!(
                out,
                "einfachllm_mcp_catalog_tools{{status=\"{status}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_sink_queue_depth Items queued in a background sink (QueueBatcher).\n\
             # TYPE einfachllm_sink_queue_depth gauge"
        );
        for (sink, (depth, _)) in &inner.sinks {
            let _ = writeln!(
                out,
                "einfachllm_sink_queue_depth{{sink=\"{sink}\"}} {depth}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_sink_dropped_total Items dropped by a background sink after queue or delivery failures.\n\
             # TYPE einfachllm_sink_dropped_total counter"
        );
        for (sink, (_, dropped)) in &inner.sinks {
            let _ = writeln!(
                out,
                "einfachllm_sink_dropped_total{{sink=\"{sink}\"}} {dropped}"
            );
        }
        let _ = writeln!(
            out,
            "# HELP einfachllm_stranded_spend Cost counted against budgets with no usage row behind it.\n\
             # TYPE einfachllm_stranded_spend gauge\n\
             einfachllm_stranded_spend {}",
            inner.stranded_spend
        );
        let cache = inner.budget_spend_cache;
        let _ = writeln!(
            out,
            "# HELP einfachllm_budget_spend_cache_total Budget spend cache lookups by outcome (hit, miss, coalesced, stale_fallback, unread).\n\
             # TYPE einfachllm_budget_spend_cache_total counter\n\
             einfachllm_budget_spend_cache_total{{result=\"hit\"}} {}\n\
             einfachllm_budget_spend_cache_total{{result=\"miss\"}} {}\n\
             einfachllm_budget_spend_cache_total{{result=\"coalesced\"}} {}\n\
             einfachllm_budget_spend_cache_total{{result=\"stale_fallback\"}} {}\n\
             einfachllm_budget_spend_cache_total{{result=\"unread\"}} {}",
            cache.hits, cache.misses, cache.coalesced, cache.stale_fallbacks, cache.unread_reads
        );
        let l1 = inner.response_cache_l1;
        let _ = writeln!(
            out,
            "# HELP einfachllm_response_cache_l1_total Response cache L1 lookups and fills by outcome (hit, miss, fill, stale).\n\
             # TYPE einfachllm_response_cache_l1_total counter\n\
             einfachllm_response_cache_l1_total{{result=\"hit\"}} {}\n\
             einfachllm_response_cache_l1_total{{result=\"miss\"}} {}\n\
             einfachllm_response_cache_l1_total{{result=\"fill\"}} {}\n\
             einfachllm_response_cache_l1_total{{result=\"stale\"}} {}\n\
             # HELP einfachllm_response_cache_l1_entries Answers held in the response cache L1.\n\
             # TYPE einfachllm_response_cache_l1_entries gauge\n\
             einfachllm_response_cache_l1_entries {}\n\
             # HELP einfachllm_response_cache_l1_bytes Bytes charged to the response cache L1.\n\
             # TYPE einfachllm_response_cache_l1_bytes gauge\n\
             einfachllm_response_cache_l1_bytes {}\n\
             # HELP einfachllm_response_cache_l1_enabled Whether the response cache L1 serves (0 while the PostgreSQL peer listener is not subscribed).\n\
             # TYPE einfachllm_response_cache_l1_enabled gauge\n\
             einfachllm_response_cache_l1_enabled {}",
            l1.hits,
            l1.misses,
            l1.fills,
            l1.stale,
            l1.entries,
            l1.bytes,
            u8::from(l1.enabled)
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels() -> CallLabels {
        CallLabels {
            model: "m".to_owned(),
            provider: "p".to_owned(),
            protocol: "openai",
            team: "t".to_owned(),
        }
    }

    #[test]
    fn renders_gateway_metric_families() {
        let metrics = Metrics::default();
        let timing = CallTiming {
            gateway_overhead_secs: Some(0.004),
            upstream_ttfb_secs: Some(0.3),
        };
        metrics.record_call(
            &labels(),
            "success",
            100,
            50,
            20,
            0.5,
            0.7,
            Some(0.12),
            timing,
        );
        metrics.record_call(
            &labels(),
            "error",
            0,
            0,
            0,
            0.0,
            3.0,
            None,
            CallTiming::default(),
        );
        let text = metrics.render();
        assert!(text.contains(
            "einfachllm_requests_total{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\"} 1"
        ));
        assert!(text.contains(
            "einfachllm_errors_total{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\"} 1"
        ));
        assert!(text.contains("einfachllm_tokens_total{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\",direction=\"in\"} 100"));
        assert!(text.contains("einfachllm_cached_tokens_total{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\"} 20"));
        assert!(text.contains("einfachllm_cost_total{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\"} 0.5"));
        // Gateway buckets: 0.7s in le=1; the 3s error only in higher buckets.
        assert!(text.contains("einfachllm_request_duration_seconds_bucket{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\",le=\"1.0\"} 1"));
        assert!(text.contains("status=\"success\",le=\"+Inf\"} 1"));
        assert!(text.contains("status=\"error\",le=\"+Inf\"} 1"));
        assert!(text.contains("einfachllm_ttft_seconds_bucket{model=\"m\",provider=\"p\",protocol=\"openai\",team=\"t\",status=\"success\",le=\"0.25\"} 1"));
        // The latency split: no protocol or team label, observed only where
        // measured (the error call measured nothing, so it has no series).
        assert!(text.contains("einfachllm_gateway_overhead_seconds_bucket{model=\"m\",provider=\"p\",status=\"success\",le=\"0.005\"} 1"));
        assert!(text.contains("einfachllm_gateway_overhead_seconds_bucket{model=\"m\",provider=\"p\",status=\"success\",le=\"0.0025\"} 0"));
        assert!(text.contains("einfachllm_upstream_ttfb_seconds_bucket{model=\"m\",provider=\"p\",status=\"success\",le=\"0.5\"} 1"));
        assert!(text.contains("einfachllm_upstream_ttfb_seconds_count{model=\"m\",provider=\"p\",status=\"success\"} 1"));
        assert!(!text.contains("einfachllm_gateway_overhead_seconds_count{model=\"m\",provider=\"p\",status=\"error\"}"));
        // Sink series appear once a sink reported (the scrape handler sets
        // them), named like the gateway's batchers.
        assert!(!text.contains("einfachllm_sink_queue_depth{"));
        metrics.set_sink_stats("usage", 7, 3);
        metrics.set_sink_stats("audit_logs", 1, 0);
        let text = metrics.render();
        assert!(text.contains("einfachllm_sink_queue_depth{sink=\"usage\"} 7"));
        assert!(text.contains("einfachllm_sink_dropped_total{sink=\"usage\"} 3"));
        assert!(text.contains("einfachllm_sink_queue_depth{sink=\"audit_logs\"} 1"));
        // Stranded spend renders unconditionally: zero is the meaningful
        // reading, so a deployment that has never lost a row must still say
        // so rather than leave the series absent.
        assert!(text.contains("einfachllm_stranded_spend 0"));
        metrics.set_stranded_spend(1.5);
        assert!(metrics.render().contains("einfachllm_stranded_spend 1.5"));
        metrics.set_budget_spend_cache_stats(crate::limits::cost::SpendCacheStats {
            hits: 42,
            misses: 3,
            coalesced: 7,
            stale_fallbacks: 1,
            unread_reads: 0,
        });
        let rendered = metrics.render();
        assert!(rendered.contains("einfachllm_budget_spend_cache_total{result=\"hit\"} 42"));
        assert!(rendered.contains("einfachllm_budget_spend_cache_total{result=\"miss\"} 3"));
        assert!(rendered.contains("einfachllm_budget_spend_cache_total{result=\"coalesced\"} 7"));
        assert!(
            rendered.contains("einfachllm_budget_spend_cache_total{result=\"stale_fallback\"} 1")
        );
        assert!(rendered.contains("einfachllm_budget_spend_cache_total{result=\"unread\"} 0"));
        assert!(text.contains("einfachllm_sink_dropped_total{sink=\"audit_logs\"} 0"));
    }

    #[test]
    fn audit_events_are_counted_per_action_like_the_gateway() {
        let metrics = Metrics::default();
        metrics.record_audit("model.denied", "error");
        metrics.record_audit("model.denied", "error");
        metrics.record_audit("auth.invalid_key", "error");
        let text = metrics.render();
        assert!(text.contains(
            "# TYPE einfachllm_audit_events_total counter\n\
             einfachllm_audit_events_total{action=\"auth.invalid_key\",status=\"error\"} 1\n\
             einfachllm_audit_events_total{action=\"model.denied\",status=\"error\"} 2\n"
        ));
        // Policy outcomes never leak into the model-call families.
        assert!(!text.contains("einfachllm_requests_total{"));
    }

    #[test]
    fn mcp_denials_and_catalog_tools_render_their_families() {
        let metrics = Metrics::default();
        // The catalog gauge is present even before anything was discovered.
        assert!(metrics
            .render()
            .contains("einfachllm_mcp_catalog_tools{status=\"pending\"} 0"));
        metrics.record_mcp_denied("catalog_pending");
        metrics.record_mcp_denied("catalog_pending");
        metrics.record_mcp_denied("catalog_blocked");
        metrics.set_mcp_catalog_tools([2, 5, 1]);
        let text = metrics.render();
        assert!(text.contains(
            "# TYPE einfachllm_mcp_denied_total counter\n\
             einfachllm_mcp_denied_total{reason=\"catalog_blocked\"} 1\n\
             einfachllm_mcp_denied_total{reason=\"catalog_pending\"} 2\n"
        ));
        assert!(text.contains("einfachllm_mcp_catalog_tools{status=\"pending\"} 2"));
        assert!(text.contains("einfachllm_mcp_catalog_tools{status=\"approved\"} 5"));
        assert!(text.contains("einfachllm_mcp_catalog_tools{status=\"blocked\"} 1"));
    }

    #[test]
    fn label_values_cannot_inject_exposition_lines() {
        let metrics = Metrics::default();
        let hostile = CallLabels {
            model: "m\"} 1\nfake_metric{x=\"y".to_owned(),
            provider: String::new(),
            protocol: "openai",
            team: String::new(),
        };
        metrics.record_call(
            &hostile,
            "success",
            1,
            0,
            0,
            0.0,
            1.0,
            None,
            CallTiming::default(),
        );
        let text = metrics.render();
        assert!(!text.contains("\nfake_metric"));
        assert!(text.contains("model=\"m\\\"} 1\\nfake_metric{x=\\\"y\",provider="));
    }
}
