//! The OTLP metrics exporter.
//!
//! The metric names, instrument kinds, attributes and histogram bucket
//! boundaries are the contract — a dashboard built against the gateway must
//! keep working when traffic moves here — so this mirrors them exactly rather
//! than choosing idiomatic Rust names. The Prometheus families this binary
//! already renders stay as they are; this is the push half, and a deployment
//! can run both.
//!
//! Two details that are easy to get wrong and are pinned by tests below:
//! `einfachllm_errors_total` carries the label set *minus* `status` (an error
//! counter labelled `status="error"` is redundant, and the gateway drops it),
//! and the endpoint has the signal path appended — the configured value is a
//! base, not a full URL.

use opentelemetry::metrics::{Counter, Histogram, Meter, MeterProvider};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};

use std::future::Future;
use std::pin::Pin;

/// Histogram buckets sized for
/// LLM latencies rather than the SDK's web-request defaults.
const DURATION_BUCKETS: &[f64] = &[
    0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];
const TTFT_BUCKETS: &[f64] = &[0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0];
const OVERHEAD_BUCKETS: &[f64] = &einfachllm_core::metrics::OVERHEAD_BUCKETS;
const UPSTREAM_TTFB_BUCKETS: &[f64] = &einfachllm_core::metrics::UPSTREAM_TTFB_BUCKETS;

#[derive(Clone, Debug, serde::Deserialize, Default)]
pub struct OtelConfig {
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub metrics: bool,
    pub traces: bool,
    /// Send `traceparent` upstream (`OtelExporterConfig::propagate`).
    #[serde(default)]
    pub propagate: bool,
}

pub struct Otel {
    /// `None` unless `traces` is on; spans are opt-in.
    tracer: Option<opentelemetry_sdk::trace::SdkTracer>,
    requests: Counter<u64>,
    errors: Counter<u64>,
    tokens: Counter<u64>,
    cached_tokens: Counter<u64>,
    cost: Counter<f64>,
    duration: Histogram<f64>,
    ttft: Histogram<f64>,
    gateway_overhead: Histogram<f64>,
    upstream_ttfb: Histogram<f64>,
    audit_events: Counter<u64>,
    /// Kept alive so the periodic reader keeps exporting; dropping it would
    /// shut the pipeline down.
    provider: opentelemetry_sdk::metrics::SdkMeterProvider,
    tracer_provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Otel {
    /// Export what the periodic reader and the span batcher still hold
    /// (shutdown): the last interval's metrics and spans are not lost with
    /// the pod. Blocking on the exporters' own timeouts — call it off the
    /// runtime's worker threads.
    pub fn flush(&self) {
        if let Err(err) = self.provider.force_flush() {
            eprintln!("otel metrics flush failed: {err}");
        }
        if let Some(tracer_provider) = &self.tracer_provider {
            if let Err(err) = tracer_provider.force_flush() {
                eprintln!("otel span flush failed: {err}");
            }
        }
    }
}

/// `export_labels`: the five attributes every model-call metric carries.
pub struct Labels {
    pub model: String,
    pub provider: String,
    pub protocol: String,
    pub team: String,
    pub status: String,
}

impl Labels {
    fn with_status(&self) -> Vec<KeyValue> {
        let mut attrs = self.without_status();
        attrs.push(KeyValue::new("status", self.status.clone()));
        attrs
    }

    fn without_status(&self) -> Vec<KeyValue> {
        vec![
            KeyValue::new("model", self.model.clone()),
            KeyValue::new("provider", self.provider.clone()),
            KeyValue::new("protocol", self.protocol.clone()),
            KeyValue::new("team", self.team.clone()),
        ]
    }
}

impl Otel {
    #[allow(clippy::too_many_arguments)]
    pub fn record_call(
        &self,
        labels: &Labels,
        tokens_in: i64,
        tokens_out: i64,
        cached_tokens: i64,
        cost: f64,
        duration_secs: f64,
        ttft_secs: Option<f64>,
        timing: einfachllm_core::metrics::CallTiming,
    ) {
        let attrs = labels.with_status();
        self.requests.add(1, &attrs);
        if labels.status == "error" {
            // Deliberately without `status`: an error counter labelled
            // `status="error"` says nothing the metric name does not.
            self.errors.add(1, &labels.without_status());
        }
        let mut inbound = attrs.clone();
        inbound.push(KeyValue::new("direction", "in"));
        self.tokens.add(tokens_in.max(0) as u64, &inbound);
        let mut outbound = attrs.clone();
        outbound.push(KeyValue::new("direction", "out"));
        self.tokens.add(tokens_out.max(0) as u64, &outbound);
        self.cached_tokens.add(cached_tokens.max(0) as u64, &attrs);
        self.cost.add(cost, &attrs);
        self.duration.record(duration_secs, &attrs);
        if let Some(ttft) = ttft_secs {
            self.ttft.record(ttft, &attrs);
        }
        // The latency split carries the narrower model/provider/status set,
        // the same one `/metrics` renders for it.
        if timing.gateway_overhead_secs.is_some() || timing.upstream_ttfb_secs.is_some() {
            let narrow = [
                KeyValue::new("model", labels.model.clone()),
                KeyValue::new("provider", labels.provider.clone()),
                KeyValue::new("status", labels.status.clone()),
            ];
            if let Some(overhead) = timing.gateway_overhead_secs {
                self.gateway_overhead.record(overhead, &narrow);
            }
            if let Some(upstream) = timing.upstream_ttfb_secs {
                self.upstream_ttfb.record(upstream, &narrow);
            }
        }
    }

    /// `einfachllm_audit_events_total{action,status}` — the only metric that
    /// does not carry the model-call label set.
    pub fn record_audit(&self, action: &str, status: &str) {
        self.audit_events.add(
            1,
            &[
                KeyValue::new("action", action.to_owned()),
                KeyValue::new("status", status.to_owned()),
            ],
        );
    }
}

const OTEL_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;

/// A blocking reqwest client with the configured endpoint's resolved
/// addresses pinned (`resolve_to_addrs`). The OTel exporter brings its own
/// reqwest 0.13 client, so we supply one built from our guarded resolution:
/// it cannot re-resolve DNS and dial a rebinding metadata address.
#[derive(Clone, Debug)]
struct PinnedOtelClient {
    inner: reqwest::blocking::Client,
}

impl opentelemetry_http::HttpClient for PinnedOtelClient {
    fn send_bytes<'life0, 'async_trait>(
        &'life0 self,
        request: opentelemetry_http::Request<opentelemetry_http::Bytes>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        opentelemetry_http::Response<opentelemetry_http::Bytes>,
                        opentelemetry_http::HttpError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let method = request.method().clone();
            let url = request.uri().to_string();
            let headers = request.headers().clone();
            let body = request.into_body().to_vec();
            let mut response = self
                .inner
                .request(method, url)
                .headers(headers)
                .body(body)
                .send()
                .map_err(|err| Box::new(err) as opentelemetry_http::HttpError)?;
            let status = response.status();
            let headers = response.headers().clone();
            let mut body_bytes = Vec::new();
            {
                use std::io::Read;
                response
                    .by_ref()
                    .take((OTEL_RESPONSE_LIMIT + 1) as u64)
                    .read_to_end(&mut body_bytes)
                    .map_err(|err| Box::new(err) as opentelemetry_http::HttpError)?;
            }
            if body_bytes.len() > OTEL_RESPONSE_LIMIT {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "OTLP response body exceeded 4 MiB",
                )) as opentelemetry_http::HttpError);
            }
            let mut out = opentelemetry_http::Response::builder()
                .status(status)
                .body(opentelemetry_http::Bytes::from(body_bytes))
                .map_err(|err| Box::new(err) as opentelemetry_http::HttpError)?;
            *out.headers_mut() = headers;
            Ok(out)
        })
    }
}

/// Resolve the configured endpoint once (at boot), refuse any forbidden
/// address, and pin the vetted addresses in the blocking client the exporter
/// uses. An unresolvable name fails startup rather than leaving an unpinned
/// client to resolve later.
fn pinned_otel_client(endpoint: &str) -> Result<PinnedOtelClient, String> {
    let url = url::Url::parse(endpoint).map_err(|e| format!("invalid endpoint URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("endpoint {endpoint} must be an http(s) URL"));
    }
    let port = url.port_or_known_default().unwrap_or(80);
    let refused = |ip: std::net::IpAddr| {
        format!("endpoint {endpoint} targets {ip}, a cloud metadata or link-local address")
    };
    let (domain, addrs) = match url.host() {
        Some(url::Host::Ipv4(ip)) => {
            let ip = std::net::IpAddr::V4(ip);
            if einfachllm_core::egress::forbidden(ip) {
                return Err(refused(ip));
            }
            (None, vec![std::net::SocketAddr::new(ip, port)])
        }
        Some(url::Host::Ipv6(ip)) => {
            let ip = std::net::IpAddr::V6(ip);
            if einfachllm_core::egress::forbidden(ip) {
                return Err(refused(ip));
            }
            (None, vec![std::net::SocketAddr::new(ip, port)])
        }
        Some(url::Host::Domain(name)) => {
            let resolved: Vec<std::net::SocketAddr> =
                std::net::ToSocketAddrs::to_socket_addrs(&(name, port))
                    .map_err(|e| format!("cannot resolve otel endpoint {name}:{port}: {e}"))?
                    .collect();
            if resolved.is_empty() {
                return Err(format!("otel endpoint {endpoint} resolves to no address"));
            }
            if let Some(bad) = resolved
                .iter()
                .find(|addr| einfachllm_core::egress::forbidden(addr.ip()))
            {
                return Err(refused(bad.ip()));
            }
            (Some(name.to_owned()), resolved)
        }
        _ => return Err(format!("endpoint {endpoint} has no host")),
    };
    let client = std::thread::Builder::new()
        .name("otel-http-client".to_owned())
        .spawn(move || {
            let mut builder =
                reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(10));
            if let Some(domain) = domain {
                builder = builder.resolve_to_addrs(&domain, &addrs);
            }
            builder.build()
        })
        .map_err(|e| format!("otel exporter client thread: {e}"))?
        .join()
        .map_err(|_| "otel exporter client thread panicked".to_owned())?
        .map_err(|e| format!("otel exporter client: {e}"))?;
    Ok(PinnedOtelClient { inner: client })
}

pub fn start(cfg: &OtelConfig, version: &str) -> Result<Otel, String> {
    // The OTLP exporter dials with a client of its own (reqwest 0.13), which
    // the egress connector guard cannot wrap: resolve and vet the endpoint
    // once here and hand it a blocking client pinned to those addresses.
    let pinned_http = match &cfg.endpoint {
        Some(endpoint) => {
            einfachllm_core::egress::check_endpoint(endpoint)?;
            Some(pinned_otel_client(endpoint)?)
        }
        None => None,
    };
    let mut provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder();
    // Without `metrics` the instruments exist but no reader exports them:
    // the exporter may be built for its spans alone.
    if cfg.metrics {
        let mut builder = opentelemetry_otlp::MetricExporter::builder().with_http();
        if let Some(endpoint) = &cfg.endpoint {
            // The configured value is a base; the signal path is appended,
            // like the gateway's `f"{endpoint}/v1/metrics"`.
            builder =
                builder.with_endpoint(format!("{}/v1/metrics", endpoint.trim_end_matches('/')));
        }
        if let Some(client) = pinned_http.clone() {
            builder = builder.with_http_client(client);
        }
        let exporter = builder
            .build()
            .map_err(|err| format!("otel exporter: {err}"))?;
        // The SDK's reader exports from a thread of its own, with a blocking
        // client (`reqwest-blocking-client` in Cargo.toml): the async client
        // needs a runtime that thread does not have, and dies on first use.
        let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(exporter).build();
        provider = provider.with_reader(reader);
    }
    let provider = provider
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name("einfachllm")
                .with_attribute(KeyValue::new("service.version", version.to_owned()))
                .build(),
        )
        .with_view(bucket_view(
            "einfachllm_request_duration_seconds",
            DURATION_BUCKETS,
        ))
        .with_view(bucket_view("einfachllm_ttft_seconds", TTFT_BUCKETS))
        .with_view(bucket_view(
            "einfachllm_gateway_overhead_seconds",
            OVERHEAD_BUCKETS,
        ))
        .with_view(bucket_view(
            "einfachllm_upstream_ttfb_seconds",
            UPSTREAM_TTFB_BUCKETS,
        ))
        .build();
    let mut otel = instruments(&provider, provider.meter("einfachllm"));
    if cfg.traces {
        let mut builder = opentelemetry_otlp::SpanExporter::builder().with_http();
        if let Some(endpoint) = &cfg.endpoint {
            builder =
                builder.with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')));
        }
        if let Some(client) = pinned_http.clone() {
            builder = builder.with_http_client(client);
        }
        let exporter = builder
            .build()
            .map_err(|err| format!("otel span exporter: {err}"))?;
        let tracer_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_id_generator(PresetIds::default())
            .build();
        opentelemetry::global::set_tracer_provider(tracer_provider.clone());
        otel.tracer = Some(tracer_provider.tracer("einfachllm"));
        otel.tracer_provider = Some(tracer_provider);
    }
    Ok(otel)
}

/// The gateway applies its bucket boundaries with an SDK view keyed by
/// instrument name; without it the histograms would carry the SDK's
/// web-shaped defaults and every latency dashboard would change shape.
fn bucket_view(
    name: &'static str,
    buckets: &'static [f64],
) -> impl Fn(&opentelemetry_sdk::metrics::Instrument) -> Option<opentelemetry_sdk::metrics::Stream>
       + Send
       + Sync
       + 'static {
    move |instrument: &opentelemetry_sdk::metrics::Instrument| {
        if instrument.name() != name {
            return None;
        }
        opentelemetry_sdk::metrics::Stream::builder()
            .with_aggregation(
                opentelemetry_sdk::metrics::Aggregation::ExplicitBucketHistogram {
                    boundaries: buckets.to_vec(),
                    record_min_max: true,
                },
            )
            .build()
            .ok()
    }
}

fn instruments(provider: &opentelemetry_sdk::metrics::SdkMeterProvider, meter: Meter) -> Otel {
    Otel {
        requests: meter
            .u64_counter("einfachllm_requests_total")
            .with_description("Requests handled.")
            .build(),
        errors: meter
            .u64_counter("einfachllm_errors_total")
            .with_description("Failed requests.")
            .build(),
        tokens: meter
            .u64_counter("einfachllm_tokens_total")
            .with_description("Tokens by direction (in/out).")
            .build(),
        cached_tokens: meter
            .u64_counter("einfachllm_cached_tokens_total")
            .with_description("Prompt tokens served from the provider's cache.")
            .build(),
        cost: meter
            .f64_counter("einfachllm_cost_total")
            .with_description("Accumulated cost.")
            .build(),
        duration: meter
            .f64_histogram("einfachllm_request_duration_seconds")
            .with_unit("s")
            .with_description("End-to-end request duration.")
            .build(),
        ttft: meter
            .f64_histogram("einfachllm_ttft_seconds")
            .with_unit("s")
            .with_description("Time to first token for streamed responses.")
            .build(),
        gateway_overhead: meter
            .f64_histogram("einfachllm_gateway_overhead_seconds")
            .with_unit("s")
            .with_description("Arrival until the first upstream request was sent.")
            .build(),
        upstream_ttfb: meter
            .f64_histogram("einfachllm_upstream_ttfb_seconds")
            .with_unit("s")
            .with_description("The serving attempt's send until its response headers.")
            .build(),
        audit_events: meter
            .u64_counter("einfachllm_audit_events_total")
            .with_description("Security/admin audit events by action.")
            .build(),
        provider: provider.clone(),
        tracer: None,
        tracer_provider: None,
    }
}

/// One span per completed request, named by the endpoint, carrying the same
/// attributes the metrics do plus the request id and the latency split. The
/// timestamps come from the request itself, so a span reflects when the call
/// happened rather than when it was exported.
///
/// A request the data plane timed (`event.trace`) also gets one child span
/// per phase — `auth`, `read_body`, `admission`, `guardrails`, `route`, and
/// one `upstream` span per attempt — and continues the client's trace when
/// it sent a `traceparent`. Every id is the one the timeline fixed while the
/// request ran (`PresetIds`), so the `traceparent` an upstream was sent
/// names a span that is actually exported.
impl einfachllm_core::metering::SpanSink for Otel {
    /// A tool or agent call that failed upstream lands no usage row but is
    /// exactly the span a trace is read for.
    fn takes_unbilled(&self) -> bool {
        true
    }

    fn record(&self, event: &einfachllm_core::metering::UsageEvent) {
        use opentelemetry::trace::{
            SpanContext, SpanId, SpanKind, Status, TraceContextExt, TraceFlags, TraceId,
            TraceState, Tracer,
        };
        use opentelemetry::Context;
        let Some(tracer) = &self.tracer else { return };
        let trace = event.trace.as_deref();
        let start: std::time::SystemTime = match trace {
            Some(trace) => trace.started,
            None => event.ts.into(),
        };
        // A tool or agent call's row carries no latency (it is a fact, not a
        // measurement), so its span ends with its last phase.
        let measured = std::time::Duration::from_millis(event.latency_ms.max(0) as u64);
        let end = start
            + trace
                .and_then(|t| t.phases.iter().map(|phase| phase.end).max())
                .map_or(measured, |phases| phases.max(measured));
        let mut attributes = vec![
            KeyValue::new("model", event.model.clone()),
            KeyValue::new("provider", event.provider_id.clone().unwrap_or_default()),
            KeyValue::new("protocol", event.protocol.unwrap_or("").to_owned()),
            KeyValue::new("team", event.team_id.clone()),
            KeyValue::new("status", event.status.to_owned()),
            KeyValue::new("request.id", event.request_id.clone()),
            KeyValue::new("stream", event.stream),
        ];
        if let Some(upstream_model) = &event.upstream_model {
            attributes.push(KeyValue::new("upstream_model", upstream_model.clone()));
        }
        // The run this call belongs to: the same tags the usage row carries,
        // so a trace and the Sessions view name one run the same way.
        if let Some(session) = &event.session_id {
            attributes.push(KeyValue::new("session.id", session.clone()));
        }
        if let Some(agent) = &event.agent {
            attributes.push(KeyValue::new("agent", agent.clone()));
        }
        // Stage C (C13): the chain the call was made within, so a chain and
        // its spans find each other where the client's trace broke at a hop.
        // Never the chain's human: spans carry no user.
        if let Some(chain) = &event.chain_id {
            attributes.push(KeyValue::new("einfachllm.chain.id", chain.clone()));
        }
        if let Some(depth) = event.chain_depth {
            attributes.push(KeyValue::new("einfachllm.chain.depth", i64::from(depth)));
        }
        if let Some(ms) = event.gateway_overhead_ms {
            attributes.push(KeyValue::new("gateway.overhead_ms", ms));
        }
        if let Some(ms) = event.upstream_ttfb_ms {
            attributes.push(KeyValue::new("upstream.ttfb_ms", ms));
        }
        let builder = tracer
            .span_builder(call_type(event))
            .with_kind(SpanKind::Server)
            .with_start_time(start)
            .with_attributes(attributes);
        let span = match trace {
            Some(trace) => {
                let ids = &trace.ids;
                let parent = match ids.parent_span_id {
                    Some(parent) => Context::new().with_remote_span_context(SpanContext::new(
                        TraceId::from_bytes(ids.trace_id),
                        SpanId::from_bytes(parent),
                        if ids.sampled {
                            TraceFlags::SAMPLED
                        } else {
                            TraceFlags::default()
                        },
                        true,
                        TraceState::default(),
                    )),
                    None => Context::new(),
                };
                with_preset(Some(ids.trace_id), ids.span_id, || {
                    builder.start_with_context(tracer, &parent)
                })
            }
            None => builder.start(tracer),
        };
        let cx = Context::new().with_span(span);
        if let Some(trace) = trace {
            for phase in &trace.phases {
                let mut attributes: Vec<KeyValue> = phase
                    .attributes
                    .iter()
                    .map(|(key, value)| KeyValue::new(*key, value.clone()))
                    .collect();
                attributes.push(KeyValue::new("request.id", event.request_id.clone()));
                let child = with_preset(None, phase.span_id, || {
                    tracer
                        .span_builder(phase.name)
                        .with_kind(if phase.name == "upstream" {
                            SpanKind::Client
                        } else {
                            SpanKind::Internal
                        })
                        .with_start_time(trace.started + phase.start)
                        .with_attributes(attributes)
                        .start_with_context(tracer, &cx)
                });
                let mut child = child;
                if phase.error {
                    opentelemetry::trace::Span::set_status(&mut child, Status::error(""));
                }
                opentelemetry::trace::Span::end_with_timestamp(
                    &mut child,
                    trace.started + phase.end,
                );
            }
        }
        let span = cx.span();
        if event.status == "error" {
            span.set_status(Status::error(""));
        }
        span.end_with_timestamp(end);
    }
}

/// The ids the next span built on this thread must carry (`with_preset`):
/// the trace id (for a root) and the span id.
type Preset = (Option<[u8; 16]>, Option<[u8; 8]>);

thread_local! {
    static PRESET: std::cell::Cell<Preset> = const { std::cell::Cell::new((None, None)) };
}

/// The SDK picks a span's ids itself, from the provider's id generator,
/// and the builder no longer takes them. The spans here are built after the
/// request finished, from ids the timeline fixed while it ran — the ones the
/// upstream's `traceparent` already named — so the generator hands those
/// out when `with_preset` armed them, and random ones otherwise.
#[derive(Debug, Default)]
struct PresetIds {
    random: opentelemetry_sdk::trace::RandomIdGenerator,
}

impl opentelemetry_sdk::trace::IdGenerator for PresetIds {
    fn new_trace_id(&self) -> opentelemetry::trace::TraceId {
        let preset = PRESET.with(|cell| {
            let (trace, span) = cell.get();
            cell.set((None, span));
            trace
        });
        preset.map_or_else(
            || self.random.new_trace_id(),
            opentelemetry::trace::TraceId::from_bytes,
        )
    }

    fn new_span_id(&self) -> opentelemetry::trace::SpanId {
        let preset = PRESET.with(|cell| {
            let (trace, span) = cell.get();
            cell.set((trace, None));
            span
        });
        preset.map_or_else(
            || self.random.new_span_id(),
            opentelemetry::trace::SpanId::from_bytes,
        )
    }
}

/// Build one span with these ids. The span is built synchronously inside
/// `build`, on this thread, so the thread-local cannot leak into another
/// span; it is cleared afterwards either way.
fn with_preset<R>(trace: Option<[u8; 16]>, span: [u8; 8], build: impl FnOnce() -> R) -> R {
    PRESET.with(|cell| cell.set((trace, Some(span))));
    let built = build();
    PRESET.with(|cell| cell.set((None, None)));
    built
}

/// Spans exported by a test tracer, in end order.
#[cfg(test)]
pub(crate) type Collected =
    std::sync::Arc<std::sync::Mutex<Vec<opentelemetry_sdk::trace::SpanData>>>;

#[cfg(test)]
#[derive(Debug)]
struct Collector(Collected);

#[cfg(test)]
impl opentelemetry_sdk::trace::SpanExporter for Collector {
    async fn export(
        &self,
        batch: Vec<opentelemetry_sdk::trace::SpanData>,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.lock().expect("collector lock").extend(batch);
        Ok(())
    }
}

/// An exporter whose spans land in memory, exported as each one ends, with
/// the production id generator.
#[cfg(test)]
pub(crate) fn collecting() -> (Otel, Collected) {
    let collected = Collected::default();
    let tracer_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(Collector(collected.clone()))
        .with_id_generator(PresetIds::default())
        .build();
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder().build();
    let mut otel = instruments(&provider, provider.meter("test"));
    otel.tracer = Some(tracer_provider.tracer("test"));
    otel.tracer_provider = Some(tracer_provider);
    (otel, collected)
}

/// The gateway names a span after the payload's `call_type`. The data plane
/// knows the endpoint by its protocol shape rather than by a literal, so the
/// two chat surfaces map onto the names the gateway uses.
fn call_type(event: &einfachllm_core::metering::UsageEvent) -> &'static str {
    // The gateway's tool and agent calls carry no protocol: an MCP call has
    // an `mcp` outcome, an A2A send names `a2a:{agent}`.
    if event.tool_results.iter().any(|r| r.source == "mcp") {
        return "mcp.tools_call";
    }
    if event.tool_calls.iter().any(|t| t.starts_with("a2a:")) {
        return "a2a.send";
    }
    match event.protocol {
        Some("anthropic") => "messages",
        _ => "chat.completions",
    }
}

impl einfachllm_core::metrics::CallSink for Otel {
    fn record_call(
        &self,
        labels: &einfachllm_core::metrics::CallLabels,
        status: &str,
        tokens_in: i64,
        tokens_out: i64,
        cached_tokens: i64,
        cost: f64,
        duration_secs: f64,
        ttft_secs: Option<f64>,
        timing: einfachllm_core::metrics::CallTiming,
    ) {
        let labels = Labels {
            model: labels.model.clone(),
            provider: labels.provider.clone(),
            protocol: labels.protocol.to_owned(),
            team: labels.team.clone(),
            status: status.to_owned(),
        };
        Otel::record_call(
            self,
            &labels,
            tokens_in,
            tokens_out,
            cached_tokens,
            cost,
            duration_secs,
            ttft_secs,
            timing,
        );
    }

    fn record_audit(&self, action: &str, status: &str) {
        Otel::record_audit(self, action, status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_client_refuses_metadata_literals() {
        for denied in [
            "http://169.254.169.254:4318",
            "http://[fd00:ec2::254]:4318",
            "http://[::ffff:169.254.169.254]:4318",
        ] {
            assert!(pinned_otel_client(denied).is_err(), "{denied}");
        }
        assert!(pinned_otel_client("http://127.0.0.1:4318").is_ok());
        assert!(pinned_otel_client("not a url").is_err());
    }

    fn labels(status: &str) -> Labels {
        Labels {
            model: "m".to_owned(),
            provider: "p".to_owned(),
            protocol: "openai".to_owned(),
            team: "t".to_owned(),
            status: status.to_owned(),
        }
    }

    #[test]
    fn the_error_counter_drops_the_status_label() {
        let with: Vec<String> = labels("error")
            .with_status()
            .iter()
            .map(|kv| kv.key.to_string())
            .collect();
        let without: Vec<String> = labels("error")
            .without_status()
            .iter()
            .map(|kv| kv.key.to_string())
            .collect();
        assert!(with.contains(&"status".to_owned()));
        assert!(!without.contains(&"status".to_owned()));
        assert_eq!(without, vec!["model", "provider", "protocol", "team"]);
    }

    #[test]
    fn the_buckets_are_the_llm_sized_ones() {
        // The SDK's defaults top out around 10s, which would flatten every
        // LLM latency into the last bucket.
        assert!(DURATION_BUCKETS.contains(&300.0));
        assert!(DURATION_BUCKETS.contains(&600.0));
        assert!(TTFT_BUCKETS.contains(&0.025));
        assert_eq!(DURATION_BUCKETS.len(), 13);
        assert_eq!(TTFT_BUCKETS.len(), 11);
    }

    /// Traces are an opt-in of their own: an exporter built for spans alone
    /// has a tracer and no metrics reader.
    /// An MCP tool call exports a span in the client's trace, named for the
    /// call, tagged with the run it belongs to, and as long as its upstream
    /// phase even though the usage row carries no latency.
    #[test]
    fn a_tool_call_span_joins_the_clients_trace_and_names_its_run() {
        use einfachllm_core::timing::{Timeline, TraceIds};
        use std::time::{Duration, Instant};
        let client = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let started = Instant::now();
        let mut timeline = Timeline::new(started, Some(TraceIds::from_traceparent(Some(client))));
        let sent = Instant::now();
        let span = timeline.upstream_sending(sent);
        std::thread::sleep(Duration::from_millis(5));
        timeline.upstream_answered(
            sent,
            span,
            vec![("mcp.tool", "search".to_owned())],
            Some(200),
        );

        // Made within a chain whose root human is Anna (Stage C, C13).
        let mut principal = einfachllm_core::auth::testutil::principal();
        principal.chain = Some(einfachllm_core::chain::ChainRef {
            id: "node-1".to_owned(),
            depth: 2,
            path: vec!["agent-a".to_owned(), "agent-b".to_owned()],
            delegator_id: Some("anna".to_owned()),
            delegation_team_id: Some("support".to_owned()),
            root_team_id: Some("support".to_owned()),
            expires_at: chrono::Utc::now(),
            caller_keys: vec!["key-a".to_owned()],
            session_id: None,
        });
        let mut event =
            einfachllm_core::metering::UsageEvent::tool_call(&principal, "srv", "srv__search", 0.0);
        event.tool_results = vec![einfachllm_core::tool_outcomes::ToolOutcome {
            call_id: None,
            name: "srv__search".to_owned(),
            is_error: false,
            duration_ms: Some(5),
            source: "mcp",
            batch_size: 1,
            actions: None,
            confidence: None,
            command: None,
        }];
        event.session_id = Some("ses_run".to_owned());
        event.agent = Some("codex".to_owned());
        event.trace = timeline.trace();
        assert_eq!(event.latency_ms, 0, "a tool call row carries no latency");

        let (otel, collected) = collecting();
        einfachllm_core::metering::SpanSink::record(&otel, &event);
        let spans = collected.lock().unwrap();
        let request = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .expect("request span");
        assert_eq!(request.name, "mcp.tools_call");
        assert_eq!(
            format!("{:032x}", request.span_context.trace_id()),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        let tag = |key: &str| {
            request
                .attributes
                .iter()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(tag("session.id").as_deref(), Some("ses_run"));
        assert_eq!(tag("agent").as_deref(), Some("codex"));
        assert_eq!(tag("einfachllm.chain.id").as_deref(), Some("node-1"));
        assert_eq!(tag("einfachllm.chain.depth").as_deref(), Some("2"));
        assert!(
            request
                .attributes
                .iter()
                .all(|kv| !kv.value.to_string().contains("anna")),
            "the chain's human is never on a span"
        );
        let upstream = spans
            .iter()
            .find(|s| s.name == "upstream")
            .expect("upstream phase span");
        assert!(
            request.end_time >= upstream.end_time,
            "span covers its phase"
        );
    }

    /// A tool call that failed upstream lands no usage row, yet its span is
    /// exported: named for the call, in the client's trace, with the upstream
    /// phase marked as the error it was and the request span failed.
    #[test]
    fn a_failed_tool_call_still_exports_an_error_span() {
        use einfachllm_core::timing::{Timeline, TraceIds};
        use std::time::Instant;
        let client = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut timeline = Timeline::new(
            Instant::now(),
            Some(TraceIds::from_traceparent(Some(client))),
        );
        let sent = Instant::now();
        let span = timeline.upstream_sending(sent);
        // No status: the transport failed.
        timeline.upstream_answered(sent, span, vec![("mcp.tool", "search".to_owned())], None);

        let principal = einfachllm_core::auth::testutil::principal();
        let mut event =
            einfachllm_core::metering::UsageEvent::tool_call(&principal, "srv", "srv__search", 0.0);
        event.tool_calls = Vec::new();
        event.tool_results = vec![einfachllm_core::tool_outcomes::ToolOutcome {
            call_id: None,
            name: "srv__search".to_owned(),
            is_error: true,
            duration_ms: Some(1),
            source: "mcp",
            batch_size: 1,
            actions: None,
            confidence: None,
            command: None,
        }];
        event.status = "error";
        event.usage_row = false;
        event.session_id = Some("ses_run".to_owned());
        event.trace = timeline.trace();

        let (otel, collected) = collecting();
        assert!(einfachllm_core::metering::SpanSink::takes_unbilled(&otel));
        einfachllm_core::metering::SpanSink::record(&otel, &event);
        let spans = collected.lock().unwrap();
        let request = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .expect("request span");
        assert_eq!(request.name, "mcp.tools_call");
        assert_eq!(
            format!("{:032x}", request.span_context.trace_id()),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert!(matches!(
            request.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        let upstream = spans
            .iter()
            .find(|s| s.name == "upstream")
            .expect("upstream phase span");
        assert!(matches!(
            upstream.status,
            opentelemetry::trace::Status::Error { .. }
        ));
    }

    #[test]
    fn traces_alone_build_a_tracer() {
        let cfg = OtelConfig {
            enabled: true,
            endpoint: Some("http://127.0.0.1:1".to_owned()),
            metrics: false,
            traces: true,
            propagate: false,
        };
        let otel = start(&cfg, "test").expect("exporter");
        assert!(otel.tracer.is_some());
    }

    /// The exporter actually delivers: one recorded call, one forced flush,
    /// one OTLP metrics post on the collector. The SDK's periodic reader
    /// exports from a thread of its own, and the HTTP client it is paired
    /// with has to work there — the async `reqwest` client does not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_recorded_call_reaches_the_collector() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let posts = Arc::new(AtomicUsize::new(0));
        let counter = posts.clone();
        let app = axum::Router::new().route(
            "/v1/metrics",
            axum::routing::post(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { axum::http::StatusCode::OK }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cfg = OtelConfig {
            enabled: true,
            endpoint: Some(format!("http://{addr}")),
            metrics: true,
            traces: false,
            propagate: false,
        };
        let otel = Arc::new(start(&cfg, "test").expect("exporter"));
        otel.record_call(
            &labels("success"),
            1,
            2,
            0,
            0.001,
            0.5,
            None,
            einfachllm_core::metrics::CallTiming {
                gateway_overhead_secs: Some(0.002),
                upstream_ttfb_secs: Some(0.4),
            },
        );
        let flushed = otel.clone();
        tokio::task::spawn_blocking(move || flushed.flush())
            .await
            .unwrap();
        assert!(
            posts.load(Ordering::SeqCst) >= 1,
            "no OTLP metrics post arrived"
        );
    }
}
