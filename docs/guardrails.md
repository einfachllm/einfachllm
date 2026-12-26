# Guardrails: PII redaction, DLP, content filtering

Guardrails inspect the **request body's text content** in the shared
pre-dispatch path — once, for every `/v1` and `/v1beta` endpoint, the MCP
gateway and the A2A gateway — and block, redact, or log what they find. Audio
and image data is not inspected, only text. Detection runs
**on-prem by default**: content never leaves the box, even when the request is
then routed to a cloud provider. The single exception, external SaaS
guardrails, is strictly gated (see [Egress guardrails](#egress-saas-guardrails)).

Everything is opt-in and off by default: no `governance.guardrails.policies`
means the pipeline is inert.

**What counts as text.** Message and prompt text on every surface, and the
tool traffic an agent exchanges on every turn: the calls the model makes
(Chat `tool_calls[].function.arguments`, Anthropic `tool_use` input,
Responses `function_call` arguments and `custom_tool_call` input) and the
results the client sends back (Chat `role: "tool"` content, Anthropic
`tool_result`, Responses `function_call_output` / `custom_tool_call_output`).
Of a Responses `input[]` item that is not a message, everything is inspected
except ids, names, tool declarations, encrypted content, screenshots and
generated images: shell and patch calls with their output, hosted-tool
results, and item types newer than this gateway. The `variables` of a stored
`prompt` are inspected too; the stored prompt itself is not visible here.

**Model tool calls on `/v1` responses.** In addition to scanning replayed
conversation history on the next request, the caller's policy also inspects
model-generated tool calls **on the response before they reach the client**
(across Chat Completions, Anthropic Messages and OpenAI Responses, both
buffered and streamed):

- **Regular assistant text** continues to stream unbuffered and is never
  inspected.
- **Tool-call payloads** (`tool_calls`, `tool_use`, `function_call`,
  `custom_tool_call`, and the Responses calls the client executes itself:
  `local_shell_call`, `shell_call`, `apply_patch_call`, `computer_call`) are
  held only until the call's arguments/input JSON is
  complete (bounded by `routing.resilience.max_request_body_bytes`), then inspected:
  - **block**: non-streaming responses return `400 content_policy_violation`;
    streaming responses suppress the tool call, emit a terminal protocol
    error event and close the stream. Usage already consumed upstream is
    still billed.
  - **redact**: matched spans inside the tool call's arguments/input are
    replaced with `[REDACTED:<category>]` before emitting it.
  - **log**: the tool call passes unchanged and the hit is audited.
  - Fail-closed rules apply here too: an unavailable guardrail or exceeded
    buffer cap suppresses the tool call rather than delivering it
    uninspected.

**MCP tool calls.** The same policy also runs at the MCP gateway: on the
arguments of every `tools/call` and `prompts/get` before the upstream sees
them, and on
what comes back — tool results, `resources/read` contents and `prompts/get`
messages — before it leaves (see [MCP tool calls](#mcp-tool-calls)).

**A2A messages.** The same policy also runs at the A2A gateway: on the
message parts of every send (`message/send`, `message/stream`, `SendMessage`,
`SendStreamingMessage`) before it reaches the upstream agent, and on the
messages and artifacts that come back before they leave (see
[A2A messages](#a2a-messages)).

## MCP tool calls

The policy of the calling key's team (or the default) inspects every string of
a `tools/call` request's `arguments`, at any depth and whatever its key;
keys, numbers and booleans are never touched. It runs after the server's
`arg_rules` and before the rate limits and budgets:

- **block**: the call is refused in-band with `-32003 tool call blocked by
  guardrail (<type>: <category>)`, reaches no upstream and spends no
  allowance;
- **redact**: the upstream receives the arguments with the matched spans
  replaced by `[REDACTED:<category>]`;
- **log**: the call passes and the hit is audited.

The `arguments` of a `prompts/get` are inspected the same way; a block there
reads `prompt arguments blocked by guardrail (…)`. So are the user's answers to
a server that asked for input ([api.md](api.md#mcp-revisions)), on every method
(`input response blocked by guardrail (…)`), and the server's questions before
the client gets them (`input request blocked by guardrail (…)`). The `uri` of a
`resources/read` is a locator and is not inspected.

The fail-closed rules are those of `/v1`, answered in-band with `-32603`: a
dangling policy reference, an egress step whose region is closed, or a step
that cannot run refuses the call before it reaches the upstream. Audit rows
are the same as for a `/v1` request (below), joined to the call's usage row by
`request_id`.

The same policy then runs over the answer before it leaves the gateway:
the `text` of a tool result's text blocks and embedded resources, every
string of its `structuredContent`, the `text` of each `resources/read`
content, and the text of each `prompts/get` message. Binary payloads (`data`,
`blob`) and `_meta` are never read.

- **block**: the answer is replaced by `-32003 tool result blocked by
  guardrail (<type>: <category>)` (or `resource …` / `prompt …`) with
  `data: {"stage": "result"}`, so a client can tell the tool already ran;
- **redact**: the answer leaves with the matched spans replaced;
- **log**: the answer passes and the hit is audited.

A tool call whose result is blocked, redacted or withheld is still billed:
the upstream ran it. On a streamed `tools/call`, progress and log
notifications pass through as they arrive; only the event carrying the
result is held, inspected and then emitted. The fail-closed rules apply here
too, with the result withheld and `data.stage` set.

## A2A messages

The policy of the calling key's team (and any delegating or chain ancestor
teams) inspects every text part (`text`) and every string leaf of structured
data parts (`data`) of `params.message.parts` across A2A 0.3 and 1.0 wire
shapes before the send reaches the upstream agent. Binary file payloads
(`bytes`, `raw`) and metadata are never touched. It runs after task/context
ownership checks and before rate limits, budgets and chain minting:

- **block**: the send is refused in-band with `-32013 A2A message blocked by
  guardrail (<type>: <category>)`, reaches no upstream, spends no allowance
  and opens no chain node;
- **redact**: the upstream agent receives the message with matched spans
  replaced by `[REDACTED:<category>]`;
- **log**: the send passes and the hit is audited.

The same policy runs over every non-card result coming back from the agent
(`message/send`, `SendMessage`, `tasks/get`, `GetTask`, `tasks/cancel`,
`CancelTask`, and every SSE event carrying a `result` on `message/stream`,
`SendStreamingMessage`, `tasks/resubscribe` and `SubscribeToTask`): text and
data parts of messages, task status messages, artifacts and history.

- **block**: the reply or offending SSE event is replaced by `-32013 A2A
  result blocked by guardrail (<type>: <category>)` with
  `data: {"stage": "result"}` (and a stream stops after emitting the refusal);
- **redact**: the reply or event leaves with matched spans replaced;
- **log**: the reply or event passes and the hit is audited.

The fail-closed rules (`-32603`) and result-stage billing semantics match
`/mcp`: a send whose result is blocked or withheld is still billed because
the upstream agent ran it. Dangling policies and forbidden SaaS egress are
also checked before dispatching non-card task methods (`tasks/get`,
`tasks/cancel`, `tasks/resubscribe` and their A2A 1.0 spellings), so a
misconfigured or egress-denied call never contacts the upstream agent. On
streams, each SSE event is inspected individually as it arrives; matches split
across separate chunk events are not detected across event boundaries.

## Configuration

Guardrails are **named config policies** — unlike `limit_policies` they are
not database records with versions; they live under `governance.guardrails` in
the config document. A policy is attached to a team by name or set as the
gateway default:

```yaml
# einfachllm.yaml
governance:
  guardrails:
    policies:
      pii-default:
        steps:
          - type: regex          # dependency-free
            mode: redact
            entities: [iban, credit_card, email]
          - type: denylist
            mode: block
            terms:
              - Project Nimbus
      none:
        steps: []                # empty policy = explicit opt-out

    default: pii-default
```

```yaml
# einfachllm.yaml -> tenancy — a team override wins over the default.
# Seed only: imported once into an empty database. On a live deployment set
# the same field on the team (Teams page / PATCH /admin/api/teams/{team_id}).
tenancy:
  teams:
    - id: research
      org: acme
      name: Research Team
      guardrail_policy: none   # opts this team out of pii-default
```

Steps run in order. Each step has a `type` (a registered guardrail) and a
`mode`:

| mode | effect |
|---|---|
| `block` | request rejected with 400 `content_policy_violation`; nothing is dispatched |
| `redact` | matched spans replaced with `[REDACTED:<category>]` **before dispatch** — every candidate provider (and the opt-in content audit capture) sees only the redacted text |
| `log` | audit event only, request unchanged |

Config is validated at load and on hot reload (`POST /admin/reload` rebuilds
the pipeline): every defined policy's steps are checked, and unknown types,
unsupported modes, bad regexes and a `default` naming an undefined policy fail
the load — never the first request. A dangling **team** `guardrail_policy`
reference is the exception: the team row lives in the database, so the reload
only reports it as a warning (it does not fail), and the affected team's keys
then fail closed with **503 `service_unavailable`** (`guardrail.misconfigured`)
on every request.

Assistant text in model responses is not inspected; model-generated tool-call
arguments/inputs are inspected before delivery (see
[Model tool calls on `/v1` responses](#guardrails-pii-redaction-dlp-content-filtering)).

## Built-in guardrail types

| type | egress | modes | config |
|---|---|---|---|
| `regex` | no | block, redact, log | `entities` (built-in: `iban`, `credit_card`, `email` — heuristic patterns) and/or `patterns` (category → regex) |
| `denylist` | no | block, redact, log | `terms` (literal, case-insensitive) |
| `presidio` | no | block, redact, log | `endpoint` (required: the base URL of your Presidio Analyzer service), `entities` (Presidio entity filter, empty = all), `language` (default `en`), `score_threshold` (default `0.5`) |
| `nemo` | no | block, log | `endpoint` (required: the base URL of your NeMo Guardrails server), `config_id` (required: the rails config it runs), `api_key` (optional `${...}` reference, sent as a bearer token) |
| `lakera` | **yes** | block, log | `api_key` (required, `${...}` reference), `endpoint` (optional override) |

`presidio` uses [Microsoft Presidio](https://microsoft.github.io/presidio/)'s
analyzer as a **separate service you run** — third-party software, self-hosted:
the official `mcr.microsoft.com/presidio-analyzer` image next to the gateway
(a sidecar or an in-cluster Service). The gateway calls its REST API
(`POST {endpoint}/analyze`) once per text segment and gets back entity types
with character spans, so `redact` works; the request fails closed (502) when
the analyzer is unreachable or answers with anything but a result list. It is not an egress guardrail: where the text goes
is where you placed the analyzer. Keep it in-cluster.

```yaml
governance:
  guardrails:
    policies:
      pii:
        steps:
          - type: presidio
            mode: redact
            endpoint: http://presidio-analyzer.einfachllm.svc:3000
            entities: [PERSON, PHONE_NUMBER, EMAIL_ADDRESS, IBAN_CODE]
            score_threshold: 0.6
```

### NeMo Guardrails

`nemo` runs the **input rails** of an
[NVIDIA NeMo Guardrails](https://docs.nvidia.com/nemo/guardrails/) server you
host next to the gateway: jailbreak and topic checks, content safety with
models such as NVIDIA's Nemotron safety guards, or your own Colang flows. Rails
and their models are configured on that server; the step only names the config.

```yaml
governance:
  guardrails:
    policies:
      safety:
        steps:
          - type: nemo
            mode: block
            endpoint: http://nemo-guardrails.einfachllm.svc:8000
            config_id: content-safety   # a config directory on the server
```

- It needs NeMo Guardrails **0.23 or newer**, for the check-only endpoint
  `POST {endpoint}/v1/checks`, and a Colang 1.0 config with at least one input
  rail. Other NVIDIA products expose checks under different paths, which this
  step does not call.
- The gateway makes one check per text segment, up to 8 at a time, because the
  server judges only the last user message of a request. A long conversation
  therefore costs one rail run per message on every turn. System prompts,
  assistant turns and tool traffic are checked by the same input rails.
- The audited category is the name of the rail that blocked. A rail that
  rewrites the text (masking, for example) counts as a hit with the category
  `modified`: the server reports no spans, so the gateway cannot apply the
  rewrite, and `redact` is refused at load. Use `presidio` or `regex` to
  redact.
- An unreachable server, a check over 30 seconds, or any answer without a
  verdict (an unknown `config_id` included) fails the request closed (502).
- It is not an egress guardrail: the endpoint is where you placed the server.
  But a rails config can itself call a hosted model, such as NVIDIA's API
  catalog. The gateway cannot see that, and the region ceiling does not cover
  it: point the rails at models you host if content must stay on-prem.

## Egress (SaaS) guardrails

An egress guardrail (today: `lakera`) sends request content to an **external
moderation API** — the opposite of the on-prem promise. It exists for tenants
that accept sending content to that service, and it is fenced accordingly:

- The `egress` property is declared in the guardrail's registration, **not in
  user config** — a policy cannot relabel a SaaS type as local.
- The step names the `region` the service processes content in, as a provider
  does. At request time it runs only when that region is open to the caller's
  organization — the same ceiling as provider routing. A step without a
  `region` is `unassigned` and never runs. A tenant whose policy contains an
  egress step in a closed region gets a loud
  403 `region_blocked` (audited `guardrail.egress.denied`), never a silent
  content upload.
- If the external service is unreachable or errors, the request **fails
  closed** (502) rather than passing through uninspected.
- The credential is an upstream secret like a provider `api_key`: reference it
  as `${LAKERA_API_KEY}` (or any secret-backend scheme, see
  [Secrets](secrets.md)) — never a literal in YAML.

```yaml
governance:
  guardrails:
    policies:
      cloud-moderation:
        steps:
          - type: lakera
            mode: block
            region: north_america   # where the service processes content
            api_key: ${LAKERA_API_KEY}
```

## Audit

Guardrail events record **category and count only, never content** (the
project's no-content-logging rule — a finding physically cannot carry matched
text):

| action | when | target |
|---|---|---|
| `guardrail.block` | a block-mode step matched | `<type>:<category>:<count>` |
| `guardrail.redact` | spans were redacted | `<type>:<category>:<count>` |
| `guardrail.log` | a log-mode step matched | `<type>:<category>:<count>` |
| `guardrail.egress.denied` | SaaS step blocked by the org region ceiling | model (`/v1`), namespaced tool name (MCP), or `<agent>/<method>` (or `<agent>/<method>/<task_id>`) (A2A) |
| `guardrail.error` | a guardrail could not run (request failed closed) | error summary |
| `guardrail.misconfigured` | the team's `guardrail_policy` reference is dangling (policy renamed/deleted while the team row still names it) — the request fails closed with 503 `service_unavailable` | the dangling policy name |

## Extending

A new guardrail type is a matcher in `rust/dataplane/core/src/guardrails/`
(`patterns.rs` holds `regex` and `denylist`, `presidio.rs` the analyzer call,
`nemo.rs` the NeMo Guardrails check, `lakera.rs` the egress one), wired into `build()` in `pipeline.rs` — where a
SaaS type is marked `egress`, the property the sovereignty gate keys on — and
into the load-time registry in
`rust/dataplane/core/src/config/guardrails.rs`.
