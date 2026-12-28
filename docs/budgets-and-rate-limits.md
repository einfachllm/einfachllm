# Budgets & rate limits

Every spend and throughput control enforced by the gateway: scopes, policies,
hard vs. soft enforcement, per-pod vs. Redis cross-pod behavior, and errors.

Related: [alerts.md](alerts.md) (budget notifications),
[api.md](api.md#error-envelope) (error envelope),
[operations.md](operations.md) (Compose Redis overlay & hot reload).

## Overview

| Control | Scope | Configured via | Enforcement | Cross-pod |
| --- | --- | --- | --- | --- |
| Lifetime budget | team / member / org | `budget` policy `lifetime` window | soft | yes (Postgres) |
| Windowed budget | team / member / org / model / alias / provider | `budget` policy `day`/`week`/`month`/`calendar_month` window | soft | yes (Postgres) |
| Session budget | one agent session (key + session id) | `budget` policy `session` window on team / member / org | soft | yes (Postgres) |
| Requests/min (`rpm`) | member / team / org / model / alias / provider | `limit` policy (`rpm`) | hard | per-pod; exact with [Redis](#exact-cross-pod-limits-with-redis-optional) |
| Tokens/min (`tpm`) | member / team / org / model / alias / provider | `limit` policy (`tpm`) | soft | per-pod; exact with [Redis](#exact-cross-pod-limits-with-redis-optional) |
| Successful requests/min | member / team / org / model / alias / provider | `limit` policy (`successful_rpm`) | soft | per-pod; exact with [Redis](#exact-cross-pod-limits-with-redis-optional) |
| Upstream calls/min | MCP server / A2A agent | `limit` policy (`rpm`) | hard | per-pod; exact with [Redis](#exact-cross-pod-limits-with-redis-optional) |

Core rules:

- **Keys carry no limits of their own.** Every rate ceiling and money budget on
  a key comes from its owner's team membership (`member_limit_policy` /
  `member_budget_policy`, falling back to global member defaults), the team,
  and the org. Minting multiple keys in a team never multiplies an allowance;
  to give a service user its own ceiling, place it in its own team.
- **One `rpm` counter covers every metered surface.** `/v1` requests, MCP
  `tools/call`, and A2A message sends share a single `rpm` allowance per
  member, team, and org.
- **Conjunction across scopes.** A request must satisfy **every** applicable
  scope (member AND team AND org AND model AND provider) and both kinds
  (rate AND budget). Unconfigured dimensions are skipped with no DB/bucket hit.
- **Live DB ownership.** Team and org policy references live on their DB
  records (edited in the SPA, `PATCH /admin/api/{teams,orgs}/{id}`, or
  `einfachllm admin tenancy-sync`) and apply immediately without a reload.
  `tenancy` in YAML is cold-start seed only ([configuration.md](configuration.md#tenancy-seed-only)).

## Budgets

Budgets are money ceilings in `runtime.currency` (default `EUR`), authored as
named, versioned **`budget` policies** on the **Policies** page
(`/admin/api/policies`):

```json
{
  "windows": [
    { "amount": 150, "period": "lifetime" },
    { "amount": 100, "period": "calendar_month" }
  ]
}
```

At most one window per period, and every window must hold:

| `period` | Measures | Allowed on |
| --- | --- | --- |
| `session` | one agent session, see [below](#session-budgets) | team, member, org |
| `lifetime` | everything, never resets | team, member, org |
| `day` / `week` / `month` | the last 24 hours / 7 days / 30 days, rolling | every scope |
| `calendar_month` | since the 1st, 00:00 UTC | every scope |
- **Templates, not shared pots:** two teams naming the same policy each get
  their own allowance.
- **Attachments:** `budget_policy` on org, team, model/alias, or provider;
  `member_budget_policy` on team (caps each member's aggregate spend across all
  their keys in that team).
- **Zero window (`amount: 0`):** refuses even the first request — acts as a
  budget off-switch without revoking keys.
- **Provider budget:** checked inside the dispatch loop per candidate; an
  over-budget provider is skipped for fallback, returning `429` only if every
  candidate is exhausted.

### Session budgets

A `session` window caps what one agent run may cost, so a loop stops before it
uses up the team's month.

- The session id comes from the `X-EinfachLLM-Session` header, or from what
  known coding agents send themselves ([api.md](api.md#attribution-headers)).
- Spend is counted per API key and session id. When member, team and org
  policies each set a `session` window, the smallest amount applies.
- A request without a session id is not covered, and the client chooses the id.
  Use it against runaway runs, next to a `day` or `calendar_month` window that
  no client can avoid.
- Non-streamed responses show the state in `EinfachLLM-Session-Cost` and
  `EinfachLLM-Session-Budget-Remaining`
  ([api.md](api.md#response-headers)).

### Spend reads & in-flight reservations

Persisted spend is cached per pod for `runtime.caches.budget_spend_ttl_seconds`
(default `5.0`; `0` disables TTL caching and queries Postgres live on every
request):

- Team/org `lifetime`: running `spend` counter (not pruned by usage retention).
- Member `lifetime`: period-less `SUM(cost)` over retained `usage_logs` for `(user_id, team_id)`.
- All other windows: indexed windowed `SUM(cost)` over `usage_logs`.
- **Singleflight & parallel cold reads:** concurrent cache misses for the same
  `(scope, period, anchor)` share one in-flight DB query, and cold reads across
  scopes and windows run in parallel.
- **Flush continuity:** when the background usage writer commits a batch and
  clears its local pending delta, the committed deltas are folded into matching
  cached entries without extending their TTL, so `cached + local` never dips
  between flushes.

On top of cached persisted spend, each pod adds:

1. **Unflushed deltas** — completed requests whose usage batch has not yet flushed.
2. **In-flight holds** — worst-case cost reserved for concurrent in-flight requests
   across every scope and window until completion or `governance.budget_hold_seconds`
   (default `300`, `0` disables holds). A request's own hold never blocks itself;
   holds bound concurrent burst overshoot to at most one crossing request per pod.

**DB read failure fallback:** each pod retains the last spend read per
(scope, window) and compares that value plus local deltas/holds on DB errors
(`calendar_month` only within the same month), applying a short cooldown (up to
1 s) so an outage does not trigger a retry storm. A window never read on this
pod is judged on local spend alone with a stderr warning.

Lookups are exposed via `einfachllm_budget_spend_cache_total{result}` (`hit`,
`miss`, `coalesced`, `stale_fallback`, `unread`).

### How cost is computed

Model prices live under `routing.models` (per 1M tokens in `runtime.currency`):

| Token kind | Reported as | Price field | Fallback when unset |
| --- | --- | --- | --- |
| Prompt / completion | standard usage | `input_price` / `output_price` | `0` (cloud models log a warning) |
| Cached prompt | `prompt_tokens_details.cached_tokens` | `cached_input_price` | `input_price × cache_ratio` |
| Cache writes | `cache_creation_input_tokens` (Anthropic/Bedrock) | `cache_write_price` | `input_price` (Anthropic bills `1.25×` — set explicitly) |
| Reasoning | `completion_tokens_details.reasoning_tokens` | `reasoning_output_price` | `output_price` |

Each usage row records the prices applied (`price_*`). The usage writer always
runs (even if `observability.usage.enabled: false`). Failed DB flushes are
retried while remaining in the pod's in-memory delta; permanently dropped
batches increment `einfachllm_stranded_spend` until restart.

## Rate limits

Named, versioned **`limit` policies** (kind `rate` in the API) carry any combination of `rpm`, `tpm`,
and `successful_rpm` (authored on the **Policies** page / `/admin/api/policies`).
Activating a version automatically triggers a reload across pods; deleting a
policy referenced by any entity returns `409`.

- **Token buckets:** capacity = per-minute limit, continuously refilled at
  `limit / 60` per second. An idle scope may burst one full minute's allowance,
  then smooths to `limit / 60` per second (preventing double bursts across
  minute boundaries). To cap simultaneous backend parallelism (e.g. a local GPU),
  use per-provider `max_concurrency` under `routing.providers`.
- **Hard vs. soft:** `rpm` (and MCP/A2A upstream `rpm`) is **hard** (rejected
  before dispatch). `tpm`, `successful_rpm`, and all money budgets are **soft**
  (the crossing request finishes, subsequent requests block). Bucket debt from
  a soft overshoot is clamped at one capacity (max ~60 s recovery).
- **Model / alias scope:** follows the public name the client dispatched (an
  alias's policy caps the alias, not its target models).
- **Provider scope:** checked per candidate in the dispatch loop; an over-limit
  provider triggers fallback to the next candidate.
- **Inert attachment guard:** attaching a policy whose dimensions are *all*
  ignored at that scope (e.g. `tpm`-only on an MCP server, which only reads
  `rpm`) is refused with `422`. Partially ignored dimensions succeed with a
  `warnings` list; existing pre-upgrade inert attachments are reported in
  reload `tenancy_warnings`.

### Defaults & inspecting effective limits

Global member defaults are configured in the **Fallbacks** card below the
rate-limit, tool-access and budget tabs of the Policies page — one card for
all three scope defaults (member rate, member budget, tool access), each
saving only its own field: `PUT /admin/api/policies/defaults` with
`{"member": …}` or `{"member_budget": …}`, where an absent field keeps the
stored default and `null` clears it. The tool-access default has its own
route, `PUT /admin/api/policies/tool-access-default`. A default must name a
policy with an active version — the server refuses one that would enforce
nothing (422), and each picker offers only active policies. Deactivating a
policy that is already a default is not blocked: the picker then shows it
as "not active" until it is replaced or cleared.
Resolution at request time is:

`team's member policy` → `global member default` → `none`

- Setting `unlimited` on a team explicitly opts its members out of the global default.
- A policy with no active version (`inactive`) or a dangling name enforces nothing and does **not** fall back to the default.
- Changing a team's member policies requires global `tenancy:write`.

Inspect effective limits and which scope binds first:

- `GET /admin/api/keys/{id}/effective-limits` (optional `?model=<name>`)
- `GET /admin/api/users/{user_id}/teams/{team_id}/effective-limits`
- `GET /admin/api/teams/{team_id}/member-limits`

### Seeding policies (first start only)

On an empty database, `governance.limit_policies`, `governance.budget_policies`,
`governance.model_rate_limits` (`total` → `rpm`, `successful` → `successful_rpm`),
and `governance.defaults` (`member`, `member_budget`) are imported once into
versioned policy records and removed from the stored config document. Legacy
inline limit columns on keys/teams/orgs (`rate_limit`, `budget_limit`, etc.)
and `mcp_rpm`/`a2a_rpm` were removed; sending them returns `422`.

```yaml
# einfachllm.yaml — first start seed only
governance:
  limit_policies:
    default-member: { rpm: 60, tpm: 40000 }
  budget_policies:
    member-monthly:
      windows: [{ amount: 200, period: calendar_month }]
  defaults:
    member: default-member
    member_budget: member-monthly
```

### TPM accounting

TPM drains in two phases so concurrent bursts cannot all read one allowance:

1. **At admission:** the prompt token estimate (~4 chars/token, endpoint-aware)
   is deducted immediately.
2. **At settlement:** `max(0, actual_tokens - reserved_prompt)` is deducted
   (never refunded).

When an upstream omits `usage` (including broken/abandoned streams), the gateway
bills and settles using the prompt estimate plus the completion ceiling
(client `max_*_tokens` capped at `1,048,576`, target override, or
`governance.tpm_default_max_completion_tokens`, default `1024`; embeddings and
rerank estimate input only) and flags the usage row with `estimated: true`.
A request cancelled while a provider is working on it (the client disconnects,
or a shutdown ends it) is billed the same estimate, because the provider bills
it: its row has status `error` and code `499`. Other unserved requests bill
nothing.

### MCP tool calls

- Only `POST /mcp` `tools/call` is metered (`tools/list`, `resources/*`,
  `prompts/*` are ungated).
- Counts against the caller's member/team/org `rpm` and budgets (after auth
  and tool-access checks), plus any `limit_policy` (`rpm`) on the target
  `upstreams.mcp` server.
- Denials return HTTP `200` with JSON-RPC error `-32001` (rate limit, with
  `error.data.retry_after`) or `-32000` (budget), and audit event
  `mcp.ratelimit.policy.{member|team|org|server}` or `mcp.budget.{scope}`.

### A2A message sends

- Only `POST /a2a/{agent}` `message/send` and `message/stream` (including A2A
  1.0 spellings) are metered (`tasks/*` and Agent Cards are ungated).
- Counts against member/team/org `rpm` and budgets plus the target
  `upstreams.a2a` `limit_policy` (`rpm`) before contacting the upstream agent.
- Denials return HTTP `200` with JSON-RPC error `-32011` (rate limit, with
  `error.data.retry_after`) or `-32010` (budget), and audit event
  `a2a.ratelimit.policy.{member|team|org|agent}` or `a2a.budget.{scope}`.

## Exact cross-pod limits with Redis (optional)

Money budgets are always cross-pod via Postgres. Rate limits are **per-pod** in
memory by default (with *N* replicas, effective throughput scales up to *N*×).

To make rate limits exact across replicas, configure Redis (see
[operations.md](operations.md#docker-compose-overlays) for the local Compose
overlay):

```yaml
routing:
  resilience:
    redis:
      url: redis://redis:6379/0   # use ${...} secret ref for credentials
      # timeout_seconds: 0.25
```

- **Atomic:** each check runs in a single Lua script with identical burst, refill, and debt semantics.
- **Fail-open:** an unreachable Redis falls back to per-pod buckets and probes recovery every ~5 s (never causes an outage). Provider-cooldown sharing is the one exception bound at startup and needs a restart if Redis was down at boot.
- **Restart-only:** changing `redis.url` or `timeout_seconds` requires a process restart. On a normal metadata reload, existing buckets are preserved unless a bucket's configured limit value changed (which resets that bucket).

## Error responses

`/v1` rejections return HTTP `429` in the standard OpenAI envelope
([api.md](api.md#error-envelope)):

| Cause | `error.type` | `Retry-After` | Audit event |
| --- | --- | --- | --- |
| Any limit policy (`rpm` / `tpm` / `successful_rpm`) | `rate_limit_exceeded` | `max(1, ceil(seconds))` (whole seconds; max ~60 s for RPM, ~60–120 s after clamped TPM debt) | `ratelimit.{rpm\|tpm\|successful_rpm}.{scope}` |
| Any budget window | `insufficient_quota` | none (terminal until raised or window slides) | `budget.{scope}` |
