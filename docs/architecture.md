# Architecture

einfachllm is one Rust binary (`einfachllm`, built from the cargo workspace
in `rust/dataplane/`) that fronts one or more LLM providers
behind an OpenAI-compatible API — plus a native Anthropic `/v1/messages`
ingress, an MCP gateway (`/mcp`) and an A2A gateway (`/a2a`) — enforcing
tenancy, sovereignty, budgets, rate limits and guardrails, and metering usage,
with **no mandatory external/SaaS dependency**. Every integration that reaches
outside the cluster (external secret managers, telemetry exporters, SaaS
guardrails, SIEM forwarding, S3 export, Redis) is an opt-in, off-by-default
extra. The same binary spans single-machine
(`einfachllm serve`, SQLite) to Kubernetes (Postgres, N replicas).

## Database metadata and serving snapshots

Users, teams, providers and models are database records. YAML is used only for
an uninitialized store's first seed. Providers, models and aliases have keyed
rows; remaining configuration sections are JSON objects. Routing requests use
an in-memory snapshot built from the published database version. API keys,
credentials, sessions, usage and audit state continue to use their DB tables.

See [Database metadata](database-metadata.md) for storage, first-start migration,
draft publication and replica consistency. Secrets remain unresolved references
in metadata; the serving snapshot resolves them in memory.

## Startup

`einfachllm gateway` (`rust/dataplane/dataplane/src/main.rs`) builds
everything once, in order (conditionals in parentheses):

1. Resolve deployment secrets, connect the database and migrate its schema.
2. On the first metadata initialization only, validate the YAML seed and
   insert entity records, settings and any initial tenancy in one transaction;
   the one-time limit-policy and SSO-group imports follow it. Later startups
   read no YAML at all.
3. Read published metadata from the database, resolve secret references and
   build the in-memory routing snapshot.

4. Build the key cache and, on Postgres, start the cross-pod LISTEN/NOTIFY
   listener (key revocation, tenancy changes, config reload).
5. Start the background sinks and tasks — the write-behind usage meter, the
   audit log, the inference audit, row retention, (the hourly usage rollup,
   the OTLP / Langfuse exporters, the SIEM forwarder, budget alerts, S3
   archives).
6. Prepare the shared Redis bucket store if `routing.resilience.redis.url` is
   set; it
   connects on first use, so unreachable at boot ⇒ per-pod limits until it
   answers, never a refused start (provider-cooldown sharing is the exception:
   it binds here). Build the rate limiters, the scoped limiter (named
   policies) and the provider guard (health, parks and breakers per model at a provider);
   the guardrail pipeline is compiled from the snapshot on first use after a
   reload, not at boot.
7. Create the shared upstream HTTP client (long read timeout for generation;
   idle connections kept per `runtime.http.max_keepalive_connections` and
   `runtime.http.keepalive_expiry_seconds`; concurrent upstream requests are
   bounded only by a provider's `max_concurrency`); start the config reloader (SIGHUP, peer
   `config.reload` events); bind the port.

The built admin SPA, when present, is served at `/admin/app`. On SIGTERM (or
Ctrl-C) the listener stops accepting and open MCP SSE and stdio streams are
closed. Other open requests get `DP_DRAIN_TIMEOUT_SECS` (15 s) to finish; a
stream that runs longer is ended like one its client left, and its usage is
recorded. Then the queued usage, audit and inference-audit rows plus the sinks
they feed are drained within a 10-second bound before the process exits.

## Request lifecycle — `POST /v1/chat/completions`

The handler (`rust/dataplane/dataplane/src/proxy.rs`) is a metered reverse
proxy; the pre-dispatch pipeline is shared by chat / embeddings / rerank /
responses:

1. **Buffer the body** — read in full (bounded by `max_request_body_bytes`,
   413 over the cap) so it can be replayed to a fallback target. This runs
   before authentication: it is a size-bounded read, not a decision, and
   nothing below can be answered without the body.
2. **Authenticate** — the handler hashes the bearer token and
   looks the key up (served from the key cache when warm), including the
   owner's disabled flag and the per-key source-IP allowlist.
   Revoked/expired → 401. Every security decision below derives from this
   DB-backed key, never from client input.
3. **Endpoint fields** — the surface's own required fields are validated
   before any limiter or budget, so a malformed request gets its 400 rather
   than a 429.
4. **Model allowlist & team entitlement** — the key's `allowed_models`, then
   the team's model grants (403 `model_not_allowed`).
5. **Sovereignty ceiling** — the model is looked up (unknown → 404) and its
   targets in a region the caller's organization has not opened are dropped:
   the org's own `allowed_regions`, else the deployment's
   `governance.open_regions` (all openable regions by default; narrowable in
   Settings). The org is a ceiling no
   key or team can widen. No eligible targets left → 403 `region_blocked`, no
   upstream call.
6. **Resolve candidates** — the router orders what survived the ceiling (a
   direct model = one target; an alias = its targets, ordered by the alias's
   strategy — priority, balanced, weighted or a decision model —
   with optional session affinity and `local_first` tiering), then the
   endpoint's protocol filter drops targets it cannot speak: embeddings and
   rerank reach only OpenAI-wire targets that declare the capability (or
   leave it undeclared). Responses is never filtered — a target that serves
   it natively gets the body, every other target is reached through the
   Responses ↔ Chat translation. Nothing left is a 404 —
   a routing outcome, not a policy one — except where it is the caller's own
   ceiling that removed the last eligible target, which stays the 403 of
   step 5. Attribution is read here and below as log tags only, never as a
   security input: `session_id` (which also drives session affinity; the
   configured session header, else inferred from a known agent's header or
   the Anthropic `metadata.user_id`), `end_user` (the configured header) and
   `agent` (the configured header, else inferred from a known coding agent's
   `User-Agent`).
7. **Rate limits** — the named limit policies attached to the member, the
   team, the organization and the model. RPM is
   hard (429 + `Retry-After` before any upstream call); TPM is soft, but
   reserves the prompt estimate up front and settles the rest after the
   response, so concurrent requests cannot all read one allowance.
8. **Budgets** — every budget window of the member, team, organization, model
   and session must have room (soft). Over →
   429 `insufficient_quota`, no upstream call. See
   [budgets-and-rate-limits.md](budgets-and-rate-limits.md).
9. **Guardrails** — the team's policy runs over the buffered body: block
   (400), redact (rewrites the body before dispatch and audit), or log.
   A SaaS guardrail step names the region it sends content to and is gated by
   the same org region ceiling. See [guardrails.md](guardrails.md).
10. **Suitability ordering** — degraded providers, too-small context windows,
    and missing capabilities (tools / vision / JSON schema) demote a target,
    never silently drop it. This is the **last ordering pass**, running on the
    candidates every check above left standing: it changes the order targets
    are tried in, never whether the request is allowed, which is why it sits
    after the gates rather than among them. One refusal still follows it —
    the hold below.
11. **Budget hold** — the request's worst-case cost is reserved until it
    settles or `governance.budget_hold_seconds` elapses (default 300 s),
    whichever comes first, so a concurrent burst cannot all read the same
    pre-request spend. A hold that outlives the TTL is swept on the next
    budget check and logged; a generation longer than the TTL therefore stops
    being counted before it finishes. The predicate re-runs under the holds
    lock, which is why a refusal here is the same answer, status and audit
    action as step 8.
12. **Dispatch loop** — for each candidate: reserve a concurrency slot; skip
    if the target is rate-limit-parked, the circuit breaker is open, or the
    slot cap is hit (fail-fast → next target); check provider-scoped policy
    limits; dispatch through the adapter for the provider's `protocol`
    (`openai`, `azure`, `vertex`, `anthropic`, `bedrock` or
    `bedrock_converse`). Transient failures
    (connection / timeout / 5xx) retry in place with jittered backoff
    (`retries_per_target`) then fall back to the next candidate; a 4xx is
    terminal. Mixed protocols fall back across each other.
13. **Relay + meter** — the upstream response streams back unbuffered. As it
    streams, the relay taps the `usage` block, tool-call names, finish reason,
    and — on the first streamed byte — the time to first token; then it
    settles provider health (a stream that breaks after a 2xx counts as a
    failure), releases the slot, settles the budget against actual cost, and
    enqueues a content-free usage record to the async writer. The client
    never waits on the DB write.

`POST /v1/messages` is a native Anthropic ingress (for Claude Code /
`ANTHROPIC_BASE_URL`): the key and its source-IP allowlist are checked before
the body is read (an oversized body with a bad key answers 401, not 413),
then the body is admitted by the same pipeline, so every check above applies
unchanged, and it reaches an Anthropic or Bedrock
target as it is (the native relay: thinking, betas and unknown block types
pass through, usage is read off the wire) or an OpenAI-protocol target through
a translation to the OpenAI dialect. `POST /v1/responses` works the same way
the other way round: native to targets that serve it, translated to chat for
every other target. The Gemini surface (`/v1beta/models/{model}:generateContent`
and `:streamGenerateContent`, for Gemini CLI) authenticates the same way
before the body is read, translates the request into a chat completion and
hands it to the chat pipeline itself, translating the answer back into
Gemini's response shape. `GET /v1/models`
returns the key's requestable models/aliases. `GET /health` is an
unauthenticated liveness probe; `GET /health/ready` adds a DB ping and sink
health.

## MCP and A2A gateways

`/mcp` fronts configured upstream MCP servers (Streamable HTTP + SSE) and
`/a2a/{agent}` fronts upstream A2A agents (JSON-RPC + streaming relay, with
rewritten Agent Cards) behind the same API keys. Both derive authorization
from the authenticated key row only — per-key server/agent and tool
allowlists, the same region ceiling — meter on the same `rpm`
counter as `/v1` (one counter counts every metered request: LLM, tool call and
agent send) plus budgets, and log identifiers only,
never tool arguments, results, or message content. A2A task ownership is bound
per tenant so tasks are isolated across teams sharing an agent. See
[configuration.md](configuration.md) for the `mcp` / `a2a` config.

## Outbound connections

Whoever holds `config:write` decides where the gateway connects: a provider's
or MCP server's `base_url`, an A2A agent, the SSO issuer, the alert webhook and
SMTP relay, the SIEM collector, the shared rate-limit Redis, an S3 archive
endpoint. None of them may reach the cloud instance-metadata services, which
hand out the node's own credentials: `169.254.0.0/16` and `fe80::/10`, AWS's
`fd00:ec2::/32` (IPv6 metadata, the EKS Pod Identity agent), Alibaba's
`100.100.100.200`, the same IPv4 targets written as IPv4-mapped IPv6 or in the
`64:ff9b::/96` NAT64 prefix, and the whole local-use NAT64 prefix
`64:ff9b:1::/48`. Private networks are not refused — an on-prem gateway reaches
its models on private addresses; narrowing those is the NetworkPolicy's job.

- **HTTP clients** (providers, MCP, A2A, guardrails, webhook, SIEM HTTP) check
  the address each connection actually reached, after the connect and before
  the request is written — so redirects and DNS rebinding are covered.
- **SMTP, syslog (UDP/TCP) and Redis** open their own sockets: the host is
  resolved once through the guard, refused if *any* address is forbidden, and
  the vetted address is dialed (SMTP still verifies TLS against the configured
  name). Redis unix-socket URLs are refused so this check cannot be bypassed.
- **S3 archives** use the AWS SDK's own HTTP stack: a custom `endpoint_url`
  must be `http(s)` and is resolved and checked before every cycle, and the
  SDK client is built with a guarded DNS resolver that checks every address at
  connect time and dials exactly that vetted address, so a rebinding name
  cannot slip through. Each archive gets a client built from its own endpoint,
  region and credentials.
- The **OpenTelemetry** endpoint must be `http(s)`; its hostname is resolved
  and vetted once at startup and the exporter's blocking HTTP client is pinned
  to those addresses (no re-resolution on connect).

The secret-manager backends are outside this guard on purpose: they reach the
metadata service for the gateway's own cloud credentials, and their endpoints
come from the process environment, not from editable metadata.

## The binary

Everything above is one process: the `einfachllm` binary from the cargo
workspace in `rust/dataplane/` (`core/` is the shared library crate
`einfachllm-core` — pool, config and snapshot, limits, guardrails, sinks;
`dataplane/` is the binary with the handlers, the admin surfaces and the
CLI). It serves `/v1`, the MCP and A2A gateways, the admin API and SPA,
login/TOTP/passkeys, SSO/OIDC, SCIM, `/metrics` and `/health`, runs the
sinks and the background jobs, and carries the schema migrator and the
`admin` CLI as subcommands, against one SQLite or Postgres database. See
[operations.md](operations.md#cli-commands) for CLI commands and
[development.md](development.md#layout) for the workspace layout.

## Metering & budgets (off the hot path)

Computing cost and writing a usage row on every request would put a DB write
back on the hot path. Instead:

- **Budgets are soft and DB-canonical.** Checked before the call against
  persisted spend plus a per-pod unflushed delta and worst-case in-flight
  holds; the request that crosses the line still completes, the next is
  blocked. Member, team and organization are checked independently. See
  [budgets-and-rate-limits.md](budgets-and-rate-limits.md).
- **Named limit policies** add reusable, attachable ceilings on top: RPM/TPM
  and windowed cost budgets — rolling day/week/month, calendar month, lifetime or
  session sums read from the DB, so they are cross-pod-correct — attachable to
  members, teams, organizations, models and providers (session windows: the first
  three; rate limits also to MCP servers and A2A agents). A key carries none. `rpm` is one counter for `/v1`, MCP `tools/call`
  and A2A sends. A request must pass every applicable scope.
- **Everything fans out from one completed-request event** (`metering.rs`
  in `einfachllm-core`). Each request emits a **content-free** usage payload;
  the meter feeds its batched writer (usage rows plus `spend` increments), the
  budget-alert evaluator and the span exporters (OTLP, Langfuse), each with a
  queue + background task off the hot path. The hash-chained audit trail is a
  separate sink (`audit.rs`) for security and admin events, mirrored to the
  configured SIEM and verifiable through the audit verify endpoint; the
  strictly opt-in inference audit (`inference_audit.rs`) writes the
  content-bearing records for keys or teams with `audit_content`. Retention
  purges, hourly rollups and S3 export run as background tasks beside them.
  The Prometheus registry stays in-process and is scraped at `/metrics`.
  See [observability.md](observability.md), [alerts.md](alerts.md) and
  [compliance.md](compliance.md).

## Cross-pod model (and its limits)

Scaling is horizontal (K8s replicas). The shared truth is the database;
per-pod in-memory state is bounded-stale, with Postgres `LISTEN/NOTIFY`
closing the gap where staleness matters most:

- **Key cache** — TTL'd (`runtime.caches.key_ttl_seconds`). A revoke — from the admin
  API, offboarding, SCIM deprovisioning or SSO group loss — invalidates the
  local pod immediately and is broadcast to peers, so they invalidate within
  milliseconds. Best-effort: the TTL remains the backstop, and a listener
  that lost its connection drops the key and principal caches on reconnect,
  since the events sent during the gap are gone.
- **Tenancy** — every tenancy mutation broadcasts `tenancy.changed` (the
  admin API, SCIM user and group writes, and the membership/role rewrite an
  SSO login performs), which clears the cached key and principal views on
  every pod; TTL as backstop.
- **Config reload** — `POST /admin/reload` publishes the DB draft and updates
  the serving snapshot. Peers adopt the published version through Postgres
  notifications and five-second polling. SIGHUP refreshes the published DB
  version. None of these paths read bootstrap YAML. Sections built once at
  boot are only reported as `restart_required`, not swapped: `observability`,
  `audit`, `alerts.channels`, `alerts.thresholds`, `rate_limit_redis`,
  `health_check` and the `upstream_pool` settings take effect after a restart.
- **Budgets / rate limits** — budget enforcement reads live spend from the
  shared DB. Rate limits are per-pod by default (a hard cross-pod cap can be
  overshot); with Redis configured they are exact across pods, degrading
  fail-open to per-pod during an outage. A limit's value is part of its
  bucket's identity, so admission and settlement each read it from its live
  source at the moment they touch the bucket — the DB-backed principal for
  which policies apply, the published metadata snapshot for their values. Provider cooldowns are shared
  via Redis when present, but that connection is bound at boot: a gateway
  started while Redis was down keeps them per-pod until it restarts.
- **Startup races** — schema creation, the tenancy seed and maintenance jobs
  take Postgres advisory locks, so they are safe across pods *and* clusters
  sharing one DB.

The event channel carries only an event type + an id/hash already in the DB —
no content, no secrets. Redis stays optional, consistent with the
no-mandatory-extra-dependency stance.

## Admin surface & auth

The authenticated planes are all guarded in the handler itself
(never a separate path-matching layer that could diverge from real routing):

- **`/v1/*`, `/mcp`, `/a2a/*`** — per-caller API keys, as above.
- **`/admin/*`** — `require_permission(<permission>)` per endpoint, resolving
  a signed httpOnly **session cookie**, the **master key** as bearer
  (break-glass; every permission at `all` scope), or a **scoped operator
  token** (hashed, expiring, permission-scoped automation credentials,
  created by the master key or a full admin). Sessions come from `POST /admin/login` (master key, or
  username+password with optional TOTP), from the WebAuthn passkey
  ceremony (`POST /admin/login/webauthn/options`, then
  `POST /admin/login/webauthn`), or from the OIDC SSO flow with IdP-group →
  team/role mapping. RBAC is
  `resource:action` permissions × `all/team/own` scopes with built-in and
  config-defined custom roles. See [admin-auth.md](admin-auth.md) and
  [sso.md](sso.md).
- **`/scim/v2`** — a dedicated SCIM bearer token for IdP-driven user
  lifecycle; deactivation revokes the user's keys in the same transaction.
  See [scim.md](scim.md).
- **`/metrics`** — Prometheus text; optional static bearer, otherwise
  network-gated.

On top of that: key CRUD and tenancy CRUD, read-only JSON for the SPA, stats
and self-service cost views, audit list/export/verify, the config document API,
`POST /admin/reload`, and the **React admin SPA** at `/admin/app`. Also
unauthenticated: `GET /health`, `GET /admin/setup-status` (login-page
booleans), `GET /admin/public/models` (the login page's model catalog — a
bare 404 unless `access.login.model_catalog` is on) and `GET /llms.txt`
(AI-friendly docs index). The documentation site at `/docs` is public too,
like the admin SPA at `/admin/app`.

## Single-machine mode

`einfachllm serve` runs the same binary as a local app: it seeds a per-user
config + data directory (probing a local Ollama for installed models),
generates a master key (stored in a file whose path it prints), migrates a local
SQLite database, mints the first API key (printed once) and opens the admin UI on `127.0.0.1`; then it boots
exactly as `gateway` does. Explicit `EINFACHLLM_CONFIG_DIR` / `DATABASE_URL`
/ `EINFACHLLM_MASTER_KEY` always win — the same command serves an existing
deployment. See [quickstart.md](quickstart.md#option-a-local-app-fastest-single-machine-sqlite).
