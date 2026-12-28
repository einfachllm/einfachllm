# Routing and fallback

> Put several models behind one name, decide which one answers each request,
> and fall through to the next one when a provider fails, is full or is
> throttled.

## Overview

Clients request a **model name**. That name is either a **model** (one
provider, one upstream model) or an **alias** (a virtual model with an ordered
list of target models). An alias is where routing happens: on every request the
gateway orders its targets, and with **fallback** on it walks that list until a
target answers.

Take an alias `chat` with three targets:

| Target | Provider | Price (in + out per 1M tokens) |
| --- | --- | --- |
| `qwen-local` | your GPU server (`type: local`) | unpriced |
| `mistral-eu` | EU cloud | 0.40 |
| `gpt-eu` | EU cloud | 2.50 |

Which target is tried first depends on the alias's **routing strategy**:

| Strategy | Who leads | Typical use |
| --- | --- | --- |
| `priority` (default) | Always `qwen-local`; the next only when it is skipped or fails | A primary with backups. List the cheapest first to save money |
| `balanced` | The target with the fewest requests in flight; equally busy ones take turns | Spread load over equals |
| `weighted` | Random draw by `weight`, e.g. 95 / 5 | Canary a new model |
| `decision` | The target a decision model picks for this prompt | Easy prompts local, hard ones to a stronger cloud model |

With **fallback** off (the default), only the leader is tried: a failure is
returned to the client. With fallback on, a `5xx`, a transport error, a `429` or
a timeout moves the request to the next target. The client sees one response
and never learns a fallback happened; the request log shows the chain.

Everything here is off or neutral by default: a fresh alias serves its
first eligible target, without fallback.

## Configure an alias

Aliases are database records. Edit them in the admin UI or the API and
publish with a reload; no restart is needed. YAML only seeds an empty database
on first start.

### Admin UI

**Models → + alias**. The form has:

- **targets (tried in this order)**: the models behind the alias. With
  `weighted`, each target gets a **weight** (relative traffic share).
- **routing**: one of the four strategies above.
- **fallback**: try the next target on a transient failure.
- **local first**: local providers lead; cloud serves only as overflow.
- **session affinity**: keep a conversation on one target. Offered with every
  strategy but `priority`, which does so anyway ([below](#session-affinity)).

Regions are not set on the alias: a target serves only when its provider's
region is open to the caller's organization (all are open by default).

**Save and apply** publishes it.

### Admin API

Create the alias, then publish the draft:

```bash
curl -X POST https://gateway.example/admin/api/config/items/aliases \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"entry": {
        "name": "chat",
        "routing": "balanced",
        "targets": ["qwen-local", "mistral-eu", "gpt-eu"],
        "policy": {"fallback": true, "local_first": true}
      }}'

curl -X POST https://gateway.example/admin/reload \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Change one field later with `PATCH /admin/api/config/items/aliases/chat`;
nested objects merge, so this turns on session affinity and keeps the rest of
`policy`:

```bash
curl -X PATCH https://gateway.example/admin/api/config/items/aliases/chat \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"entry": {"policy": {"session_affinity": true}}}'
```

The writes need `config:write`; the reload needs the global `reload:write`. The whole draft
is validated on every write, so an unknown target or a non-default `weight`
without `routing: weighted` is refused before anything is published. Full
endpoint reference: [api.md](api.md#structured-config-items-api).

### Seed YAML (first start only)

```yaml
# einfachllm.yaml: imported once into an empty database
routing:
  aliases:
    - name: canary
      routing: weighted
      targets:
        - { model: prod-model, weight: 95 }
        - { model: new-model, weight: 5 }
      policy:
        fallback: true
```

All alias fields with types and defaults:
[configuration.md](configuration.md#routingmodels-and-routingaliases).

## Route by prompt: a decision model

With `routing: decision`, a small model reads each prompt and picks the target,
for example a local model for simple questions and a cloud model for complex
coding. It must answer `POST /v1/systemone`, the endpoint NVIDIA Nemotron 3.5
Decision is served with by vLLM, SGLang and Transformers, and which vLLM Semantic
Router 0.5 documents for its own decision models. Such a model writes no text; it
scores the options it is given and names one.

1. Serve the decision model, for example with vLLM (see the
   [model card](https://huggingface.co/nvidia/NVIDIA-Nemotron-3.5-Decision-8B-BF16)
   for hardware and flags).
2. Add its server as a provider (protocol `openai`) and the model as a model,
   here `nemotron-decision`. The `upstream_model` is the served name,
   `nvidia/NVIDIA-Nemotron-3.5-Decision-8B-BF16`.
3. Create the alias. Each target's `when` says which requests it is for:

```bash
curl -X POST https://gateway.example/admin/api/config/items/aliases \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"entry": {
        "name": "auto",
        "routing": "decision",
        "decision": {"model": "nemotron-decision"},
        "targets": [
          {"model": "gpt-eu", "when": "Complex coding: several files, architecture, concurrency, hard debugging"},
          {"model": "qwen-local", "when": "Simple questions, short texts, small single-file edits"}
        ],
        "policy": {"fallback": true}
      }}'
```

Publish with a reload, then send requests to the model `auto`.

- **The first target is the default.** It leads when the decision model times
  out (`timeout_seconds`, 1 s by default), fails, or is less confident than
  `min_confidence`. A request never fails because of the decision.
- **What the model reads:** the latest user text and up to two before it, after
  the guardrails have redacted them. System prompts, tool results, images and
  the `<system-reminder>` notes Claude Code adds to user turns are not sent; long
  texts are shortened in the middle.
- **Agents:** a tool loop asks the same question at every step, so it normally
  stays on one target until the user writes again.
- **Region:** the decision model's region must be open to the caller's
  organization. If it is not, no prompt is sent to it and the first target leads.
- **Not a data boundary:** a prompt meant for a local target can still reach the
  cloud, through `fallback` or because the first target is a cloud one and the
  decision failed. To keep prompts local, use an alias with local targets only,
  or close the cloud regions for the organization.
- **Conversations:** by default a new user message can move a conversation to
  another target. [Session affinity](#session-affinity) keeps it on the first
  one picked.
- `local_first` is refused with it: it picks the leader itself.
- Embeddings, rerank, audio and image requests use config order.

### Without a GPU: the vLLM Semantic Router decision model

vLLM Semantic Router can serve its decision model alone (engine mode), without
its router; the gateway stays the one that routes, holds the provider keys and
enforces limits. Its default model, `vllm-sr/vela3-fast`, runs on a CPU and
needs about 7 GB of memory:

```bash
vllm-sr serve vllm-sr/vela3-fast --engine --platform cpu
```

Add it like the model above: the provider's `base_url` is the engine's listener
(port 8899 in its examples), the `upstream_model` is `vllm-sr/vela3-fast`. A CPU
can need longer than the default second for a long prompt; if
`einfachllm_routing_decisions_total` counts many `failed`, raise
`decision.timeout_seconds`. Installation and GPU flags:
[its quickstart](https://vllm-sr.ai/docs/model-runtime/get-started/quickstart).

Neither project publishes how well its model judges coding difficulty. Compare
them on your own prompts before relying on one.

### See what was picked

To see what was picked, read the `x-einfachllm-routed-model` response header;
`einfachllm_routing_decisions_total` counts what was decided. All fields:
[configuration.md](configuration.md#routingmodels-and-routingaliases).

## How a request is routed

The gateway decides in this order. Each step only reorders or narrows what the
previous one left.

1. **Region.** Targets in a region closed to the caller's organization are
   dropped (`allowed_regions`, else `governance.open_regions`; all regions are
   open by default). Nothing left is a `403 region_blocked`.
2. **Local first.** With `local_first`, the list splits into a local tier and a
   cloud tier; the cloud tier only ever comes after the local one.
3. **Strategy.** Each tier is ordered by the routing strategy. With **session
   affinity** under `balanced` or `weighted`, a request carrying a session id
   pins its leader instead (below).
   With `decision`, the model is asked after the guardrails have run, unless
   session affinity already remembers a target for the session.
4. **Fallback off?** The list is cut to its leader.
5. **Demotions.** Targets move to the back, never out: a model that is
   currently slow (`degraded_after_seconds`), a target whose `context_length`
   cannot hold the request, a target that declares capabilities and lacks one
   the request needs (images, tools, …). The last of these weighs most.
6. **Walk.** Targets are tried in order. A target with an open circuit breaker
   or a `429` park is skipped without a call, and so is every target of a
   provider with a failed health check or a full `max_concurrency`.

Because step 4 comes before step 5, a no-fallback alias serves exactly one
target per request; a demotion cannot hand that request to another target.

## What falls back

| Upstream outcome | With fallback | Effect on that model at the provider |
| --- | --- | --- |
| `5xx`, broken connection | Retried per `retries.per_target`, then next target | Counts toward the model's circuit breaker |
| No connection | Same | Counts toward the model's and the provider's circuit breaker |
| `408`, `409` | Retried in place, then next target | One breaker failure once retries are spent |
| `429` | Next target at once, no retry in place | Parked for the cooldown (or its shorter `Retry-After`); not a breaker failure |
| No first byte within `first_byte_timeout_seconds` | Next target | Counts as a failure |
| Any other `4xx` | **Terminal**: returned to the client | None |
| Body breaks off, non-streaming | Retried, then next target (the body is buffered) | Counts as a failure |
| Stream breaks after bytes reached the client | Not retried: the client already has part of the answer | Counts as a failure |

When every target is parked, the client gets a `429` whose `Retry-After` is the
shortest remaining park. `request_deadline_seconds` bounds the whole walk with
a `504`. Details and every knob:
[configuration.md › Upstream rate limits](configuration.md#upstream-rate-limits-429),
[Provider health](configuration.md#provider-health) and
[Request pacing](configuration.md#request-pacing).

## Session affinity

Providers bill a repeated prompt prefix cheaper, but that cache lives inside
one provider, and `balanced` or `weighted` can move every turn of a conversation
away from it. With `policy.session_affinity: true` the leader is chosen by
hashing the session id, so a conversation stays on one target across turns, pods
and restarts. Conversations split over the targets evenly under `balanced`, and
by `weight` under `weighted`: a 95 / 5 canary gets about 5% of the conversations.

Changing the targets moves as few conversations as possible. A fourth target
next to three equal ones takes over about a quarter of them, and the rest stay
where they are. Removing a target moves only its own conversations, spread over
the others, and changing the order of the targets moves none.

Under `priority` the flag changes nothing: every conversation already stays on
the first target while it can serve.

Under `decision` the first target the decision model picks is remembered for the
session, and later turns skip the decision:

- An answer that failed or was below `min_confidence` is not remembered. The
  first target serves that turn, and the next one asks again.
- A conversation that starts simple stays on the small model, also when it gets
  harder. Leave the flag off if the best model per turn matters more than the
  prompt cache.
- Everything an agent sends under one session id shares the target. If it uses
  the same alias for side tasks such as writing a title, such a request can be
  the one that decides.
- A target is forgotten after an hour without a request, or when it is no longer
  a target of the alias. The memory belongs to the API key (rotations included)
  and alias.
- With Redis (`routing.resilience.redis.url`) all pods share the memory and it
  survives a gateway restart. Without it, or while it is down, each pod
  remembers its own sessions.

The session id is the `X-EinfachLLM-Session` header (`runtime.headers.session`),
or, without it, one the gateway recognises from common agent clients (their
session headers, Claude Code's `metadata.user_id`, a `prompt_cache_key`). A
request with neither uses the alias's normal strategy.

Only the leader is pinned. A pinned target that is full, broken, parked, too
small for the request or lacking a needed capability still fails over. One
that is merely slow keeps the session, since it still holds the cache.

## Local first

`local_first` keeps cloud targets as **overflow**: a cloud target serves only
when every local one is skipped (breaker open, parked, at `max_concurrency`) or
fails. It outranks the strategy: with `routing: balanced`, an idle cloud target
still waits behind a busy local one.

For overflow on load rather than only on failure, give the local provider a
`max_concurrency` (how many requests the GPU serves at once). Pair `balanced`
with `local_first` to share the load between local machines while the cloud
stays the last resort. More:
[configuration.md › Local-first](configuration.md#local-first--cloud-overflow-local_first).

## Limits

- `balanced` counts in-flight requests **per pod** and per provider, and the
  slow-provider demotion uses per-pod measurements; replicas can disagree.
  Circuit breakers and health checks are per pod too. Only `429` parks, breaker
  opens and the targets remembered for `decision` sessions are shared, and only
  with Redis configured.
- A decision adds its own latency to every request on the alias. The decision
  call is not in the usage log and not charged to budgets, and the decision
  provider's own limit and budget policies are not applied to it: a hosted
  decision model bills you outside the gateway's accounting.
- A decision is made per user turn. Without session affinity a conversation can
  change targets between turns, which loses the provider's prompt cache.
- Context fit is an estimate (characters ÷ 4 plus the client's completion
  ceiling) against hand-maintained `context_length` values, so it demotes and
  never refuses.
- Prices on an alias come from whichever target served the request; an alias
  has no price of its own.
- An alias's `limit_policy` caps the alias name, not its targets. Rate limits
  and budgets are checked before the first dispatch (a provider's own limit
  policy per candidate, as it is tried), and the budget hold is sized for the
  most expensive candidate, so a fallback to a pricier target is already
  covered: see
  [budgets-and-rate-limits.md](budgets-and-rate-limits.md).

## Upgrading from the older strategies

`round_robin`, `least_busy`, `latency` and `cost` no longer exist. The schema
migration rewrites stored aliases; an API call or a seed file that still sends
an old name is refused with the replacement to use.

| Stored alias | Becomes | What changes |
| --- | --- | --- |
| `round_robin` (or no `routing`) with `fallback` or `session_affinity` | `balanced` | Load is considered; equally busy targets still take turns |
| `round_robin` (or no `routing`) without either | `priority` | Nothing: it always served the first target |
| `least_busy` | `balanced` | Equally busy targets take turns instead of the first always leading |
| `latency` | `balanced` | Traffic spreads by load instead of following the fastest provider. `degraded_after_seconds` still moves a slow one back |
| `cost` | `priority`, targets reordered cheapest first | The order no longer follows later price changes |

`session_affinity` used to spread conversations evenly over every target,
whatever the strategy. It now follows the weights under `weighted`, which can
move running conversations once, and has no effect under `priority`. The way a
session is matched to a target changed too, so under `balanced` and `weighted`
many running conversations move once after the upgrade.
