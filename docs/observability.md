# Observability export

einfachllm ships its request telemetry to *your* observability platform —
self-hosted, no SaaS required. Two push exporters (OTLP, Langfuse) hang off the
same completed-request event as the usage writer; the third, Prometheus,
exposes those same measurements as a pull endpoint (`GET /metrics`). All are
**off by default**, all off the hot path, and all **content-free**: they carry
model/provider/team/status metadata, token counts, cost, and latency — never
prompt or response text.

The built-in dashboard (time-series charts) lives in the admin SPA under
`/admin/app` and needs no configuration.

The dashboard, performance view, request browser and audit browser distinguish
failed reads from empty results, show when data was last refreshed, and allow
manual retries. A failed refresh marks previously loaded data as potentially
outdated. Live tail stays on the newest request page; pause it to browse older
requests. Request details include the status and HTTP code, and provider filters
can narrow an incident to one upstream.

Performance groups include providers and models with **only failed requests**.
Groups are ranked by total attempts; the `requests` and `rps` fields still count
successes, and latency percentiles still use successful requests only. With no
successful samples the API retains its numeric zero defaults, while the UI
shows a dash for unavailable latency. Error rates include every failed request,
including broken streams whose HTTP status was already 200.

## Configuration

```yaml
# einfachllm.yaml
observability:
  server_timing: false       # opt-in: Server-Timing header, see "Latency split"
  exporters:
    otel:
      enabled: true
      # endpoint: http://otel-collector:4318   # optional — the SDK reads the
      #                                        # standard OTEL_EXPORTER_OTLP_* env
      metrics: true
      traces: false          # opt-in: one span per request, a child per phase
      propagate: false       # opt-in (with traces): traceparent to the upstream
    langfuse:
      enabled: true
      host: https://langfuse.internal          # default is cloud.langfuse.com: set your own
      public_key: ${LANGFUSE_PUBLIC_KEY}       # secret refs, never literals
      secret_key: ${LANGFUSE_SECRET_KEY}
    prometheus:
      enabled: true          # exposes GET /metrics — read the security note!
      # token: ${METRICS_SCRAPE_TOKEN}   # required while require_auth is on (default)
      # require_auth: false              # only for unauth'd internal scrapers
```

Exporters are built once at startup — and so is `server_timing`. Like the other sinks (and the alert
channels), they are **restart-only** — a `POST /admin/reload` does not rebuild
them. A reload that changes such a section reports it in the summary's
`restart_required` field (`observability` for the exporters and `server_timing`,
`audit` for the audit block) so the change is never a silent no-op.

No exporter enabled ⇒ no outbound telemetry — the "no phone-home" guarantee
holds by construction.

## OTLP — the universal bridge

Ships OpenTelemetry **metrics** (and optionally one **span** per request, with a
child span per phase — see [Latency split](#latency-split)) to an
OTLP/HTTP endpoint — the standard OTLP/HTTP ingest for Grafana (Mimir/Tempo),
Prometheus (via a collector), Datadog and other OTLP backends.

Metrics (attributes: `model`, `provider`, `protocol`, `team`, `status`):

| Metric | Type |
| --- | --- |
| `einfachllm_requests_total` | counter |
| `einfachllm_errors_total` | counter (no `status` label — it would be the constant `error`) |
| `einfachllm_tokens_total` (`direction`: `in`/`out`) | counter |
| `einfachllm_cached_tokens_total` | counter |
| `einfachllm_routing_decisions_total` (`model`, `target`, `result`: `chosen`/`low_confidence`/`remembered`/`failed`/`skipped`) | counter, *Prometheus-only* — what the decision model of a `routing: decision` alias picked; `remembered` is a session kept on its earlier pick without asking; `target` is empty when it picked nothing ([routing.md](routing.md#route-by-prompt-a-decision-model)) |
| `einfachllm_response_cache_total` (`model`, `result`: `hit`/`miss`/`stored`) | counter, *Prometheus-only* — the gateway's own response cache ([response-cache.md](response-cache.md)) |
| `einfachllm_response_cache_saved_tokens_total` / `einfachllm_response_cache_saved_cost_total` (`model`) | counter, *Prometheus-only* — tokens and cost not spent again thanks to cache hits |
| `einfachllm_response_cache_l1_total` (`result`: `hit`/`miss`/`fill`/`stale`) | counter, *Prometheus-only* — the per-pod L1 in front of the response-cache table ([response-cache.md](response-cache.md)) |
| `einfachllm_response_cache_l1_entries` / `einfachllm_response_cache_l1_bytes` / `einfachllm_response_cache_l1_enabled` | gauge, *Prometheus-only* — answers and bytes the L1 holds; `enabled` is `0` while a PostgreSQL pod's peer listener is not subscribed |
| `einfachllm_cost_total` | counter (billed cost, in `runtime.currency` — default EUR) |
| `einfachllm_request_duration_seconds` | histogram (buckets up to 600 s — sized for LLM latencies) |
| `einfachllm_ttft_seconds` | histogram (streaming only: time to first token; buckets up to 60 s) |
| `einfachllm_gateway_overhead_seconds` | histogram — arrival until the first upstream request was sent (buckets 1 ms – 5 s); attributes `model`, `provider`, `status` only |
| `einfachllm_upstream_ttfb_seconds` | histogram — the serving attempt's wait for response headers (buckets 10 ms – 600 s); attributes `model`, `provider`, `status` only |
| `einfachllm_audit_events_total` (`action`, `status`) | counter — security/policy outcomes (see below) |
| `einfachllm_mcp_denied_total` (`reason`) | counter, *Prometheus-only* — tool calls and MCP reads the gateway refused; reasons in [configuration.md](configuration.md#how-agents-reach-the-tools) |
| `einfachllm_mcp_catalog_tools` (`status`: `pending`/`approved`/`blocked`) | gauge, *Prometheus-only* — tools in the MCP catalog; `pending` ones wait for an admin |
| `einfachllm_sink_queue_depth` (`sink`) | gauge, *Prometheus-only* — background-sink queue fill |
| `einfachllm_sink_dropped_total` (`sink`) | counter, *Prometheus-only* — items this sink lost: rejected by a full or closed queue, abandoned by a flush that exhausted its retries, or rejected by an exporter delivery. Shutdown-drain timeouts are logged but are not added to this counter |
| `einfachllm_stranded_spend` | gauge, *Prometheus-only* — billed cost (in `runtime.currency`, default EUR) counted against the lifetime budgets that no `usage_logs` row will ever carry: a flush that failed permanently, or an event a full or closed queue dropped before any flush saw it. Non-zero means the ledger and the budgets have diverged on this pod. These causes also bump `einfachllm_sink_dropped_total{sink="usage"}` (which does not tell them apart); queue failures additionally log at every power of two |
| `einfachllm_budget_spend_cache_total` (`result`: `hit`/`miss`/`coalesced`/`stale_fallback`/`unread`) | counter, *Prometheus-only* — per-pod budget spend cache lookups (`runtime.caches.budget_spend_ttl_seconds`): fresh cache hits, DB-fetched misses, singleflight-coalesced waiters, stale D8 fallbacks (including error-cooldown hits), and unread DB failures judged on local spend alone |

The OTLP exporter defines ten instruments (`dataplane/src/otel.rs`) and
none of the rows marked *Prometheus-only* is among them, so an OTLP-only
deployment cannot alert on any of them.

Six sinks report: `sink="usage"` (the write-behind usage meter),
`sink="audit_logs"` and `sink="inference_audit"`, plus — only when
configured — `sink="siem"` (the SIEM forwarder), `sink="langfuse"` and
`sink="alerts"` (the budget-alert evaluator). A growing depth or any drops
there means billing, audit or notification data is falling behind — the shipped
alert rules (below) fire on usage/audit drops and backlog.

The SIEM forwarder, the Langfuse exporter and the budget-alert evaluator
report queue depth and drops under their own `sink` names, so
`EinfachllmSinkDroppingData` fires for them too when they are configured.
Outright *delivery* failures log (a refused HTTP post, a dead syslog socket,
a failed alert claim) and count as drops. A full queue discards the enqueue
and counts it (logging at every power of two), so an event dropped under
producer overload is visible in `einfachllm_sink_dropped_total`. A Langfuse
`207` is a *partial* success naming the rejected events in its body's
`errors` array: the number of queued requests (payloads) behind those events
is logged and added to `sink="langfuse"` drops, and an unreadable 207 body
drops the batch rather than guessing. Like the DB-backed sinks, these counters
are per-pod and reset on restart — scrape them continuously rather than
reading them once.

`einfachllm_audit_events_total` counts the audit events of requests per action
— auth failures and IP denials, rate-limit 429s, budget blocks, model/region/
guardrail denials, upstream model mismatches, and the MCP and A2A gateways' own
outcomes — so policy outcomes are alertable from Prometheus ("auth failures
spiking", "clients being 429'd"). Admin and session events (sign-ins, key
lifecycle, config edits, exports) count too, with the status `error` when the
gateway refused them. SCIM changes and background jobs such as purges are
written to the audit log and exported, but do not increment this counter. Action
names are code-defined (bounded
cardinality); actor and target never become labels.

Endpoint resolution: `endpoint` in YAML wins; otherwise the SDK reads the
standard `OTEL_EXPORTER_OTLP_*` environment variables (set them via the Helm
chart's `extraEnv`). Export happens in the SDK's own background threads
(periodic reader / batch span processor) — nothing on the request path.

Failed model calls (terminal upstream non-2xx, unreachable providers/timeouts,
exhausted fallbacks, **and streams that die mid-body**) emit a `status="error"`
payload, so `einfachllm_errors_total` and error rates reflect real upstream
health — a 2xx that truncates counts as the failure it is. Policy denials
(auth, allowlists, rate limits, budgets) are deliberately *not* counted in the
error metrics — they surface as audit events and are counted per action in
`einfachllm_audit_events_total`, keeping the error metrics about providers,
not clients.

## Latency split

Every dispatched request records where its time went, without any exporter
configured:

| Field | Measures |
| --- | --- |
| `gateway_overhead_ms` | Arrival until the first upstream request was sent: authentication, body read, admission (allowlists, rate limits, budgets), guardrails, routing. `null` when nothing was dispatched. |
| `upstream_ttfb_ms` | The serving attempt's send until its response headers. For a buffered (non-streaming) answer that is the whole generation; for a stream it is the provider's time to first byte. `null` when no attempt answered. |

Whatever else a request took — retries, backoff, the walk over earlier
fallback candidates, and for a stream the body itself — is `latency_ms` minus
the two. The values land on the usage row (request browser, `usage/logs`,
the chargeback export), averaged per group in the performance view
(`avg_gateway_overhead_ms`, `avg_upstream_ttfb_ms`), and in the two
histograms above.

The histograms deliberately drop `protocol` and `team`: their series count
follows the catalog (models × providers × status), not the tenancy, so a
large multi-team deployment does not multiply them. To keep the cost of
`/metrics` down further, drop whole families at scrape time
(`metric_relabel_configs` with `action: drop` on `__name__`) — dropping a
*label* there collides series instead.

Measuring costs a few `Instant` reads per request (well under a
microsecond); recording happens with the existing usage row and metrics
update, off the time to first token.

**`Server-Timing`** (`observability.server_timing: true`, off by default):
successful `/v1` model responses — chat, Messages, Responses, embeddings,
rerank, streams included — answer

```
Server-Timing: gateway;dur=4.2, upstream;dur=312.0
```

(milliseconds; a metric that was not measured is left out). It tells every
client how long the gateway's own checks took, which is why it is opt-in.
Error responses never carry it.

**Traces** (`otel.traces: true`): the request span gets one child per phase
— `auth`, `read_body`, `admission`, `guardrails`, `decision` (decision aliases only), `route`, and an `upstream`
span per attempt (provider, upstream model, attempt number, HTTP status;
error status on a 4xx/5xx or a transport failure). A gap between `upstream`
spans is retry backoff. A valid inbound W3C `traceparent` makes the request
span a child of the client's span (its sampled flag is kept); an invalid one
starts a new trace. The header is a correlation tag only — never an input
to any security decision.

**Propagation** (`otel.propagate: true`, needs `traces`): every upstream
attempt is sent a `traceparent` naming that attempt's span, so a provider
that traces (vLLM with `--otlp-traces-endpoint`, a sidecar) joins the
request's trace. Not sent to Bedrock targets (SigV4-signed requests). Off by
default: the header is an identifier leaving for a third party.

**Agent runs across `/v1`, `/mcp` and `/a2a`.** An MCP `tools/call` and an
A2A send are tied to the run they belong to the same way a `/v1` request is.
They read the same session and agent tags (the configured attribution
headers, then the headers coding agents send themselves) and stamp them on
their usage row, so the Sessions views show a run's LLM turns, tool calls and
agent calls together. An A2A send with no session header is tagged with the
`contextId` of its message. With `otel.traces` each call exports a span
(`mcp.tools_call`, `a2a.send`) in the client's trace — a valid inbound
`traceparent` is continued — carrying `session.id` and `agent` (and, inside an
[agent chain](agent-chains.md), `einfachllm.chain.id` and
`einfachllm.chain.depth`, never the chain's person), with an
`upstream` child; with `otel.propagate` the HTTP upstream is sent a
`traceparent` naming that span (not a stdio MCP server). The tags and trace ids
are correlation labels only, never a security input, and carry no arguments,
results or message text. A call that fails upstream lands its tool outcome and
tags but exports no span.

## Langfuse

One content-free **trace + generation** per request: model, token usage, cost,
latency (incl. `completionStartTime` from time-to-first-token on streaming
responses), status, and attribution metadata (team/org/end-user/session/agent).
Set `host` to your self-hosted Langfuse: the default is `https://cloud.langfuse.com`.

Implementation note: einfachllm posts to Langfuse's public **batch ingestion
API** (`POST /api/public/ingestion`) over the gateway's own HTTP client — no
Langfuse SDK. Events are queued and batched by a
background task; a failed POST is logged and counted as drops (telemetry is
not billing), and a `207` partial success counts the rejected requests the
same way. Queue depth and drops ride the `sink="langfuse"` series.

### Prompt/response content: three switches

By design the exporter carries no prompt or response text — it is the one
place request content can leave the deployment. Three opt-in switches change
that, and content leaves only when **all three** are on for a request:

1. **Capture** (exists): `audit_content` on the team or key — see
   [compliance.md](compliance.md). It stores the prompt and response in the
   gateway's own `inference_audit` table. Capture alone never exports:
   while the two switches below are off, nothing leaves the deployment.
2. **Export**:
   `observability.exporters.langfuse.include_content` (default `false`) —
   the deployment's switch. It attaches captured content to the generation
   as `input`/`output` so it is visible in Langfuse alongside the usage
   fields. It is read from the live config at delivery time (per batch),
   so `POST /admin/reload` switches it immediately.
3. **Team grant**:
   `allow_content_export_langfuse` on the team (default `false`) — the
   content owner's consent. Capture is a key-**or**-team opt-in; the grant
   is a team-only ceiling, so no single key can export content the team
   treats as local. It is a `teams` column, re-checked at delivery time,
   so granting or revoking it takes effect on the team's next request —
   and a revoke applies even to already-queued batches.

Fail-closed in every direction: the export switch alone changes nothing for
teams without capture or without the grant; opting a tenant into capture
alone changes nothing while the other switches are off. The mirror carries
exactly what `inference_audit` holds for that request — `redact_patterns`
applied — never a fuller copy. The row is pinned to the request's own key
and team: `X-Request-Id` is a log tag, not an identity, and a colliding id
can never pull another tenant's captured content into the mirror. It is
**never** the system of record — see the caveat in
[compliance.md](compliance.md).

Other exports need no grant: the SIEM feed is content-free by construction,
and the operator-initiated, audited `inference_audit` export is not
automated egress.

## Prometheus `/metrics`

A native pull endpoint for setups without an OTel collector. Serves the OTLP
exporter's metric set in Prometheus text format at `GET /metrics` (404 while
the exporter is disabled), **plus** the rows marked *Prometheus-only* in the
[metrics table](#otlp--the-universal-bridge).

**Security:** `/metrics` requires `Authorization: Bearer <token>` by default
(`observability.exporters.prometheus.require_auth`, fail-closed: with
`require_auth` on and no `token` configured the endpoint answers 503 rather
than serving openly). It exposes aggregate numbers only (no content, no key
material, no end-user identifiers), but treat it as internal:

- set `token` as a `${...}` secret ref and configure the scrape job with
  `authorization: { credentials: <token> }`;
- set `require_auth: false` only for scrapers that send no auth (internal
  network), and gate the endpoint with a NetworkPolicy / ingress rule —
  **do not expose it publicly**.

Kubernetes scrape config via the Helm chart:

```yaml
podAnnotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "8000"
  prometheus.io/path: /metrics
```

A ready-made Grafana dashboard for these metrics (requests, error rate,
latency percentiles, TTFT, tokens, cost by team, cached-token ratio, policy
denials, sink health) ships at
[`deploy/grafana/einfachllm-dashboard.json`](../deploy/grafana/einfachllm-dashboard.json)
— import it via *Dashboards → Import* or drop it into a provisioning folder,
then select your Prometheus datasource. It works with either ingest path
(native `/metrics` scrape or OTLP through a collector).

### Operational alert rules

A receiver-agnostic Prometheus rule set ships at
[`deploy/prometheus/rules/einfachllm-alerts.yml`](../deploy/prometheus/rules/einfachllm-alerts.yml)
(loaded automatically by the compose overlay): target down, error rate > 5%,
p95 duration > 60 s, sink drops (data loss), sink queue backlog, auth-failure
spike, failed admin sign-ins, 429 spike. Point Prometheus at an Alertmanager to deliver them. On
Kubernetes the same rules, except target down, are available as a `PrometheusRule` (and a
`ServiceMonitor` for scraping) via the Helm chart — `prometheusRule.enabled` /
`serviceMonitor.enabled` in values.yaml. These are *operational* alerts;
budget-threshold notifications are built into the gateway itself
([alerts.md](alerts.md)).

### Readiness

`GET /health` stays static (liveness — a DB blip must not restart-loop the
fleet); `GET /health/ready` verifies the database answers (503 otherwise, so a
rollout never shifts traffic onto a pod that cannot authenticate keys or
persist usage) and reports per-sink queue depth/drops. The Helm chart's
readiness probe points at it.

### Local stack: docker compose overlay

For docker-compose deployments, an overlay starts Prometheus (scraping the
gateway) and Grafana with the datasource and dashboard pre-provisioned. Copy
the overlay template to its gitignored live name first:

```bash
cp docker-compose.observability.yml.example docker-compose.observability.yml
docker compose -f docker-compose.yml -f docker-compose.observability.yml up --build
```

Enable the exporter in `config/einfachllm.yaml`
(`observability.exporters.prometheus`: `enabled: true` and `require_auth: false`,
because the bundled scrape sends no token). On a stack that already seeded its
database, make the change with `einfachllm admin config-edit metadata.json` and
`einfachllm admin reload`, then restart the gateway. Open Grafana at
`http://localhost:3000` (admin / admin, or set `GRAFANA_ADMIN_PASSWORD`) and
Prometheus at `http://localhost:9090`. Scrape settings live in
[`deploy/prometheus/prometheus.yml`](../deploy/prometheus/prometheus.yml).

## Usage rollups and retention

Two settings keep the reporting stack healthy as `usage_logs` grows (it gains
one row per request and is the highest-volume table in the schema):

```yaml
# einfachllm.yaml
observability:
  rollup:
    enabled: true            # default — hourly pre-aggregation of usage
    # interval_seconds: 300  # how often closed hours are folded in
    # lag_seconds: 900       # safety margin for the async writer's stragglers
  usage_retention_days: 180  # purge usage_logs/tool_call_logs/tool_results/a2a_chains, pseudonymize a2a_tasks; default: keep forever
```

**Rollup** (`usage_rollup_hourly`): a background aggregator folds closed hours
of served usage into hourly cells (team × model × provider × status), and the
dashboard aggregates (summary, hour/day timeseries, top models/providers) read
rolled hours from the rollup plus the un-rolled tail from raw rows — merged as
sums, so the numbers are exact, not approximate. One pod aggregates per cycle
(advisory-locked); backfill of existing history happens automatically in
bounded steps. Raw rows are never moved: the rollup is a query accelerator.

**Retention**: `usage_retention_days` purges `usage_logs`, `tool_call_logs`,
`tool_results` and `a2a_chains` rows older than N days (chunked deletes, one purging pod via advisory lock,
daily + at startup — same machinery as the audit retention in
[compliance.md](compliance.md)). The A2A task ledger (`a2a_tasks`) is not
deleted on that window: it records which team owns a task or context, and
forgetting it would let another tenant pick up an old context as a new
conversation. Its personal part, the creating key (`api_key_id`), is cleared
instead (audited as `a2a_tasks.pseudonymize`); the team, task and context ids
stay. The floor is 35 days so a purge can never eat
into calendar-month windowed budgets; the denormalized spend counters are
unaffected. If you use *lifetime* member budgets, switch them to a
day/week/month period before enabling retention — a lifetime sum needs all
rows. Keep the rollup enabled alongside retention: rolled history keeps
all-time stats accurate after raw rows are purged.

### Sink tuning

Each DB-backed sink block (`observability.usage` / `audit_log` /
`inference_audit`) accepts `batch_size`, `max_queue`, `flush_interval_ms` and
`stop_timeout_seconds` in its config — but these keys are **currently inert**:
the sinks use fixed constants (usage: batch 256, queue 65 536, flush 500 ms;
audit and inference audit: batch 100, queue 10 000, flush 500 ms). The block's
`enabled` switch is inert here too — the three DB sinks are always started.
Setting these keys changes nothing on a reload. The Langfuse exporter accepts
`batch_size` / `max_queue` in its own block (clamped to 50 and 10 000).

## Scheduled S3 usage export

Ships the chargeback archive to an S3-compatible bucket on a schedule — MinIO
(or any S3-compatible store) keeps it sovereign; plain AWS works by omitting
`endpoint_url`. Off by default; no phone-home.

```yaml
# einfachllm.yaml
observability:
  s3_export:
    enabled: true
    bucket: einfachllm-usage
    endpoint_url: https://minio.internal:9000   # omit for AWS
    access_key_id: ${S3_ACCESS_KEY}             # optional; ambient chain otherwise
    secret_access_key: ${S3_SECRET_KEY}
    prefix: usage/
    format: jsonl        # or csv; gzipped by default (compress: false to disable)
    interval_seconds: 3600
    lag_seconds: 900     # let the async usage writer's stragglers land first
```

Each cycle exports the usage rows between the persisted watermark and
``now - lag`` as one object under
``{prefix}YYYY/MM/DD/usage-<start>-<end>.<jsonl|csv>[.gz]``, where `<start>` and
`<end>` are the window bounds as `YYYYMMDDTHHMMSS` UTC and `.gz` is written
while `compress` is on (the default).
Object keys are derived from the range, so a crash between upload and
watermark commit re-uploads the same object instead of duplicating data; one
pod exports per cycle (advisory lock). JSONL objects carry the same sha256
integrity trailer as the HTTP export; the field set is identical to
``GET /admin/api/usage/export``.

## Profiling

The binary ships no in-process profiler and has no profiling settings (a
config that carries an `observability.profiling` section fails the load with
`unknown config key`). To profile the
gateway, attach from outside: `perf` on the gateway PID (requires `SYS_PTRACE`
or a shared PID namespace) or Grafana Alloy's eBPF profiler. Profiles carry
code locations, never request content.

## Adding an exporter

An exporter is a sink fed by the completed-request event in
`rust/dataplane/core/src/metering.rs`. Follow the built-ins (`otel.rs` in the
binary crate, `langfuse.rs` in `einfachllm-core`): enqueue from the event, do
network I/O in a background task, never fail into the request path, keep
the payload content-free (the Langfuse content mirror is the one
deliberate exception, gated by the three switches described in the Langfuse
section) — and expose queue depth plus drops via
`sink_stats()` wired into `/metrics` and `/health/ready` under the
exporter's `sink` name, so silent loss stays impossible by construction.
