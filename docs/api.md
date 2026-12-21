# API reference

Quick jump by surface:

| Surface | Path prefix | Auth | Jump to |
| --- | --- | --- | --- |
| **LLM & health** | `/health*`, `/v1/*` | API key (`ein_…`) | [OpenAI-compatible API](#openai-compatible-api) |
| **Agent gateways** | `/mcp`, `/a2a/*` | API key (`ein_…`) | [MCP](#mcp-gateway-mcp) · [A2A](#a2a-gateway-a2a) |
| **Admin** | `/admin/*` | Session / Master key / Operator token | [Admin API](#admin-api-admin) · [Tenancy & Agents](#tenancy-api-adminapiorgsteamsusers) |
| **Usage, sessions & ops** | `/admin/api/{usage,sessions,alerts,hardware,stats}/*` | Session / Master key / Operator token | [Usage](#self-service-usage-api-adminapiusage) · [Sessions](#agent-sessions-api-adminapisessions) · [Stats](#stats-api-adminapistats) |

The admin SPA at `/admin/app` consumes `/admin/api/*`. Operational CLI and
workflows live in [operations.md](operations.md).

## Authentication

- **Per-key** (`/v1/*`, `/v1beta/*`, `/mcp`, `/a2a/*`): `Authorization: Bearer <ein_…>` (or
  `x-api-key` on `/v1/messages`, `x-goog-api-key` on `/v1beta/*`), SHA-256
  hashed and checked against the DB.
- **Master key** (`/admin/*`): `Authorization: Bearer <EINFACHLLM_MASTER_KEY>`
  (every permission at `all` scope). Required for `einfachllm gateway`;
  generated on first run by `einfachllm serve`.
- **Admin session cookie**: `POST /admin/login` (master key, or username +
  password with optional TOTP — see [admin-auth.md](admin-auth.md); API keys
  authenticate `/v1` only and cannot log into the admin UI), WebAuthn passkeys
  (`POST /admin/login/webauthn/options` → `POST /admin/login/webauthn`), or
  OIDC SSO (`/admin/sso/*`, [sso.md](sso.md)). Retire master-key UI login via
  `access.login.master_key: false`.
- **Scoped operator token** (`ein_op_…`): Bearer credential carrying a subset
  of RBAC permissions (`rust/dataplane/core/src/rbac.rs`).

The `Bearer` scheme is case-insensitive. Missing or malformed headers return `401`.

## Error envelope

Errors on `/v1/*` (except the Messages surface, `/v1/messages` and
`/v1/messages/count_tokens`, which use the Anthropic envelope), the admin API
and the stats API are an OpenAI-style object (the Gemini surface,
`/v1beta/*`, uses the Google envelope — see [Gemini API](#gemini-api-v1betamodels)):

```json
{ "error": { "message": "…", "type": "…", "request_id": "…" } }
```

`/mcp` / `/a2a` answer JSON-RPC in-band errors at HTTP 200 — see those
sections.

`request_id` echoes the request's correlation id. Most responses also carry
an `X-Request-Id` header: a client-supplied one is sanitized and echoed,
otherwise the gateway generates a UUID — quote it when reporting a problem.
Bare 404s outside `/v1`, MCP/A2A in-band errors and the MCP SSE stream carry
neither the envelope nor the header.

Successful inference responses (chat, messages, responses, embeddings and
rerank; streaming and non-streaming) additionally carry
`X-EinfachLLM-Routed-Provider` (provider id) and `X-EinfachLLM-Routed-Model`
(upstream model name): the target that actually served the request, after any
alias routing and fallback — so with `routing: round_robin` or a failover you
can see which target answered. Content-free metadata only. Error responses
that no upstream served carry neither header, and so do the routes that serve
no target: `GET /v1/models`, `GET /v1/models/{model}`,
`POST /v1/messages/count_tokens` and their Gemini counterparts
(`GET /v1beta/models[/{model}]`, `:countTokens`).

`type` values: `invalid_request_error`, `authentication_error`,
`permission_error`, `not_found_error`, `model_not_allowed`, `model_not_found`,
`region_blocked`, `rate_limit_exceeded`, `insufficient_quota`, `upstream_error`,
`service_unavailable`, `ip_not_allowed`, `content_policy_violation`,
`server_error`, `api_error`, and `error` (the default for admin-surface
statuses the map does not name: 400, 409, 422, 502). Auth/permission/not-found/503 types are applied by
the global handler from the HTTP status; the chat route sets the more specific types
directly (`content_policy_violation` on a guardrail block, `server_error` on an
unreadable key allowlist).

### 404 semantics

An unknown `/v1/...` path answers **404 with the OpenAI envelope**
(`{"error":{"message":"Not Found","type":"not_found_error","request_id":"…"}}`),
not a bare body. An unsupported method on a mounted `/v1` path (e.g. `GET
/v1/chat/completions`) is answered by the same 404 — there is no 405. Outside
`/v1`, unknown paths answer a bare 404 with no body. A configured-but-forbidden
model name is a `404 model_not_found`, exactly like an unknown one — a direct
id lookup must not confirm existence.

## OpenAI-compatible API

### `GET /health`
Unauthenticated. → `{"status": "ok", "version": "<version>"}`. Static by
design (liveness).

### `GET /health/ready`
Unauthenticated readiness probe: pings the database (503 when unreachable) and
reports per-sink queue depth/drops → `{"status": "ok", "sinks": {"usage":
[depth, dropped], …}}`.

### `GET /v1/models`
Auth: API key. Returns the models + aliases this key can actually get an answer
for, in OpenAI list shape. Three filters, the same three `POST
/v1/chat/completions` applies before dispatch:

- the team's model grant (`allowed_models` on the team, access groups expanded),
- the key's own `allowed_models` (empty allowlist = all),
- the sovereignty ceiling — a name whose every target runs in a region closed to
  the key's organization is hidden (the org's `allowed_regions`, else
  `governance.open_regions`; all regions are open by default). A model or alias
  keeps its place as long as one target in an open region remains.

```json
{ "object": "list",
  "data": [ { "id": "mistral-large-eu", "object": "model", "created": 1767225600,
              "owned_by": "einfachllm",
              "kind": "model", "description": "EU-hosted default for chat",
              "region": "eu",
              "context_length": 128000, "max_output_tokens": 8192,
              "capabilities": ["json_schema", "tools"],
              "input_price": 1.8, "output_price": 5.4,
              "cached_input_price": 0.18, "cache_write_price": null,
              "reasoning_output_price": null, "currency": "EUR" } ] }
```

Beyond the four OpenAI fields, every card carries what a client needs to size
a request and estimate its cost, straight from the model entry: `kind`
(`model` | `alias`), `description` (the entry's catalog note, `null` when
none), `region` (the one region the targets this key may reach share, e.g.
`local` or `eu`; `mixed` when they run in several), `context_length`, `max_output_tokens`,
`capabilities` (empty = undeclared), the per-1M prices and `currency`.
`created` is the serving process's start time in epoch seconds — the same
value on every card of one pod. An
alias reports the bounds its targets guarantee — the smallest declared window
and ceiling, and the capabilities every declaring target shares — and no
prices, since those are the serving target's. `cached_input_price` is the
rate cached prompt tokens bill at: the entry's own, else the input price at
the provider's `cache_ratio`. Unknown values are `null`.

### `GET /v1/models/{model}`
Auth: API key. The OpenAI `models.retrieve` endpoint — one model card, same
shape as a `data[]` entry above. SDKs and tools (Open WebUI, LangChain,
Continue) call it to validate a model before the first request.

Answers only for names `GET /v1/models` would list for this key, so a
configured-but-forbidden name is a `404 model_not_found`, exactly like an
unknown one — the endpoint never reveals a catalog entry the key is not
entitled to. Model ids containing slashes
(`mistralai/Mistral-7B-Instruct`) work unescaped.

### `POST /v1/chat/completions`
Auth: API key. OpenAI Chat Completions request. Only `model` (non-empty string)
and `stream` (bool) are acted on; the rest of the body is forwarded upstream
opaquely (so new OpenAI params pass through). `tools` / `tool_calls` are
forwarded and, for Anthropic-protocol providers, translated.

Response: the upstream completion, streamed back unbuffered (SSE when
`stream: true`, otherwise the JSON body). For an Anthropic-protocol provider the
response is translated back to OpenAI shape.

Failure statuses:

| Status | `type` | When |
| --- | --- | --- |
| 400 | `invalid_request_error` | malformed JSON, non-object body, or missing/empty `model` |
| 413 | `invalid_request_error` | body exceeds `max_request_body_bytes` |
| 403 | `model_not_allowed` | model outside the key's allowlist or the team's grant |
| 404 | `model_not_found` | model/alias not configured |
| 403 | `region_blocked` | no target runs in a region open to the key's organization (no upstream call) |
| 400 | `content_policy_violation` | a guardrail blocked the request (no upstream call) |
| 502 | `api_error` | the guardrail pipeline itself failed (fails closed) |
| 429 | `rate_limit_exceeded` | an RPM (hard, pre-call) or TPM (soft) ceiling hit at key, member, team, model or provider — or every eligible provider is over **its own** upstream quota |
| 429 | `insufficient_quota` | a budget is exhausted at key, team, org, or a windowed cost policy |
| 4xx (the upstream's) | `upstream_error` | the upstream refused the request (a terminal 4xx such as 400/404/422 — no fallback) |
| 5xx / the last target's status | `upstream_error` | every fallback target failed; the status is the last target's (e.g. 500, 502 unreachable, 503 unavailable, 504 deadline) |

Optional attribution headers (names configurable, see
[configuration.md](configuration.md)): `X-EinfachLLM-End-User`,
`X-EinfachLLM-Agent`, `X-EinfachLLM-Session`. These are recorded as usage tags
only. When the agent or session header is absent, the tag is inferred from
what coding agents already send, so `GET /admin/api/stats/top/{agents,sessions}`
work without any client configuration: the agent from Codex's `originator`
header or a known `User-Agent` product (`claude-cli`, `codex_cli_rs`,
`opencode`, `deepseek-harness`, `kilo`/`Kilo-Code` → `kilo-code`, `cline`,
`aider`, `gemini-cli`/`GeminiCLI` → `gemini-cli`, `roo-code`, `goose`, `openhands`), the session from the
session header the agent sends (Codex's `session_id`, OpenCode's
`x-session-id`/`x-session-affinity`, Kilo Code's `x-kilo-session`, OpenCode
Go's `x-opencode-session`, DeepSeek Harness's
`x-deepseek-harness-session-id`), the `session_<id>` Claude Code embeds in the
Anthropic `metadata.user_id`, or — last resort — the top-level
`prompt_cache_key` some clients put on chat and responses bodies. An explicit
header always wins. The inferred session also drives an alias's
`session_affinity`, so an agent's conversation keeps hitting the target that
holds its prompt cache.

Session-less traffic from a known agent has no session id to group under. The
`GET /admin/api/sessions` and `GET /admin/api/usage/sessions` views therefore
return it as ONE clearly-labeled bucket per agent: `session_id` is `null`, the
agent name is on the row and `untagged` is `true` — a display label only,
never a session id a client sent (real sessions carry `untagged: false`).
Rows with neither a session nor an agent are not shown.

### `POST /v1/messages`
Auth: API key — as `Authorization: Bearer` **or** Anthropic's `x-api-key`
header, so Anthropic SDKs and Claude Code work by pointing
`ANTHROPIC_BASE_URL` at the gateway. Accepts an [Anthropic Messages](https://docs.anthropic.com/en/api/messages)
request (streaming + non-streaming) for **any** configured model, admitted
through the exact same pipeline as `/v1/chat/completions` — model allowlists,
team entitlement, sovereignty ceiling, rate limits, budgets, guardrails,
metering, audit. `messages` and a positive `max_tokens` are required (400
otherwise, before any target is picked, so the same body is not served by an
OpenAI target and refused by an Anthropic one). Guardrails scan the top-level
`system`, the text blocks, tool-result contents and every string of a
`tool_use` input. How the target is reached depends on what it speaks:

- **Anthropic-protocol and Bedrock targets get the request natively.** The
  client's own body is forwarded (only `model` is substituted; on Bedrock it
  is wrapped in the InvokeModel envelope) together with the client's
  `anthropic-beta` header, and the upstream's own Messages object or event
  stream is relayed as it is — extended thinking (`thinking`, the signed
  `thinking`/`redacted_thinking` blocks and their deltas), server tools,
  `top_k`, and every block type Anthropic adds next. Usage, stop reason and
  tool names are read off the wire for the usage row; nothing of the
  thinking is stored (the retained record for an opted-in key holds the
  `text` blocks only). The response's `model` is the upstream's own, as in
  the Responses passthrough.
- **Bedrock Converse targets** (`protocol: bedrock_converse`) get the
  Messages body re-shaped for Converse and answer with a Messages object or
  event stream re-told from Converse's: text, tool use, thinking and its
  signature survive both ways, usage is Converse's own count. Server tools,
  `cache_control` and the `anthropic-beta` header have no Converse form and
  are not sent; an image or document named by URL is a 400
  ([configuration.md](configuration.md#amazon-bedrock-converse-every-model)).
  The response's `model` is the upstream model id.
- **Roles.** A `system` turn inside `messages` keeps its place on an
  OpenAI-protocol target and joins the system prompt on a Converse target. On
  every translated path, chat's `developer` role counts as `system`, and a
  message with a role the target has no form for (the legacy `function`, say)
  is a 400 rather than left out.
- **OpenAI-protocol targets are reached through a translation.** Tool
  definitions/`tool_use`/`tool_result`, images (base64 → data URL) and
  `stop_sequences` are translated both ways; thinking has no chat shape and
  is dropped on this path, and so are Anthropic's server tools (web search,
  code execution), which the `x-einfachllm-dropped-tools` response header lists
  by type. Streaming responses use the Anthropic event
  vocabulary (`message_start` … `message_stop`), with the real
  `input_tokens`/`output_tokens` in the closing `message_delta` (a
  translated stream only knows the prompt size at the end, so
  `message_start` reports zeros); an in-band error object the upstream
  streams after its 200 ends the stream with the Anthropic `error` event
  (and settles the request as an error, on every surface), and so does an
  event over the 4 MiB relay cap. `cache_control` markers are stripped for
  these targets (they may reject the unknown key).

Errors use the Anthropic envelope (`{"type": "error", "error": {"type",
"message"}}`) with the same statuses as chat, keeping `Retry-After` and
`x-request-id`. Usage rows come from the same pipeline as chat: `model` is the
requested public name, `protocol` the target's, and tokens/cost are metered as
usual.

### `POST /v1/messages/count_tokens`
Auth as above. The same admission as a Messages request (auth, allowlists,
entitlement, sovereignty ceiling, the `messages` rule, the key's guardrails:
a blocked prompt is refused and never sent to be counted, a redacted one is
counted as redacted), then no dispatch to
bill: the first Anthropic-protocol target in the model's eligible order
answers Anthropic's own count natively (the client's `anthropic-beta`
forwarded, the upstream's status and body relayed as they are); a model with
no such target answers `{"input_tokens": <estimate>}`, the gateway's own
prompt estimate — the figure its limits and budgets are sized from. Either
way the count describes the prompt the target is given: its `parameter_drop`
applies, and so does a `parameter_override` of `system`, `tools`,
`tool_choice` or `thinking` (a ceiling or sampling override changes no
prompt and is not a count field). Claude Code calls this for context
accounting; no usage row is written.

### Gemini API (`/v1beta/models`)
For Gemini CLI and the Google Gen AI SDKs. Auth: API key — in the SDKs' own
`x-goog-api-key` header, or `Authorization: Bearer`. A key in the `key` query
parameter is **not** read (a URL ends up in access logs). Point Gemini CLI at
the gateway with:

```bash
export GOOGLE_GEMINI_BASE_URL=http://localhost:8000   # https unless localhost
export GEMINI_API_KEY=ein_…                            # your einfachllm key
gemini -m <model>   # a model or alias name from GET /v1/models
```

and choose **Use Gemini API key** as the auth method (in
`~/.gemini/settings.json`: `{"security": {"auth": {"selectedType":
"gemini-api-key"}}}`). Gemini CLI also calls a few models by their Google names
for internal steps (routing, checks); create aliases with those names if your
catalog has none. Pinning the model with `-m`/`model.name` changes only the
main session model and does not change those internal utility calls.

- `POST /v1beta/models/{model}:generateContent` and
  `POST /v1beta/models/{model}:streamGenerateContent` (`?alt=sse` for
  server-sent events, as the SDKs send it; otherwise one streamed JSON
  array). The `GenerateContentRequest` is translated into a chat completion
  request and served by the **chat pipeline itself** — model allowlists, team
  entitlement, sovereignty ceiling, rate limits, budgets, guardrails, the
  response cache, metering and audit are exactly the chat route's, and every
  target protocol is reachable (an Anthropic or Bedrock target through the
  chat pipeline's own translation). `systemInstruction`, the `user`/`model`
  turns, `functionCall`/`functionResponse` parts (paired by `id`, or by name
  and order when the client sends none), inline images/audio/documents,
  `functionDeclarations` (`parameters` in Gemini `Schema` form or
  `parametersJsonSchema`), `toolConfig.functionCallingConfig` and the
  `generationConfig` fields with a chat counterpart (`temperature`, `topP`,
  `maxOutputTokens`, `stopSequences`, penalties, `seed`, JSON
  `responseMimeType` + schema) are translated. Thought parts, `topK`,
  `thinkingConfig`, `safetySettings` and Gemini's server-side tools (Google
  Search, code execution, URL context) have no chat shape and are dropped. A
  request that needs state this side does not keep (`cachedContent`), asks
  for `candidateCount` > 1, or references a non-image `fileData` URI is
  refused with 400. The answer is a `GenerateContentResponse`: text parts
  as they stream, upstream reasoning (`reasoning_content`) as `thought`
  parts, function calls whole in the closing chunk with `finishReason`
  (`STOP`, `MAX_TOKENS`, `SAFETY`) and `usageMetadata`. An in-band error after
  the 200 ends the stream with a bare Google error object, which the SDKs
  raise as an API error. Usage rows are the chat route's: `model` is the
  path's public name.
- `POST /v1beta/models/{model}:countTokens` — the same admission (the model
  rules, the count RPM ceiling, the key's guardrails), then
  `{"totalTokens": <estimate>}`, the gateway's own prompt estimate. The body
  is the bare `contents` (+ `systemInstruction`, `tools`) or a whole
  `generateContentRequest`. No usage row is written.
- `GET /v1beta/models` and `GET /v1beta/models/{model}` — the `/v1/models`
  catalog (only what the key may use; a forbidden name is a 404) as Gemini
  `Model` objects.

Any other method (`embedContent`, `batchGenerateContent`, …) is a 404. Errors
use the Google envelope (`{"error": {"code", "message", "status"}}`, e.g.
`INVALID_ARGUMENT`, `UNAUTHENTICATED`, `PERMISSION_DENIED`, `NOT_FOUND`,
`RESOURCE_EXHAUSTED`) with the same statuses as chat, keeping `Retry-After`
and `x-request-id`.

### `POST /v1/responses`
Auth: API key. OpenAI [Responses API](https://platform.openai.com/docs/api-reference/responses)
request. `input` is required (400 otherwise). `background: true` is refused
with a 400: the gateway serves no route to fetch the result later. Same auth / allowlist /
sovereignty / rate-limit / budget / metering path as chat; failure statuses
match `/v1/chat/completions` above. How the target is reached depends on
what it serves:

- **A target that serves `/v1/responses` natively** — an OpenAI-protocol
  provider whose `capabilities` are undeclared or include `responses`
  (OpenAI, Azure OpenAI with `protocol: azure`) — gets the body opaquely: only `model` and `stream`
  are acted on, the rest (`input`, `instructions`, `tools`,
  `previous_response_id`, …) is forwarded as sent, and the response is
  streamed back unbuffered (SSE when `stream: true`). Usage is metered from
  the Responses `input_tokens` / `output_tokens` block.
- **Every other target** — an Anthropic-protocol or Bedrock provider, or an
  OpenAI-compatible server that declares `capabilities` without `responses`
  — is reached through a **Responses ↔ Chat translation**, so a client
  speaking Responses (Codex) gets every configured model. `instructions`
  becomes the system message; `input` items (`message`, `function_call`,
  `custom_tool_call` and their outputs) become chat messages; tools,
  `tool_choice`, `max_output_tokens`, `reasoning.effort` and `text.format`
  map to their chat fields. A `custom` tool (Codex's `apply_patch`) reaches the
  model as a function with one string argument, `input`, and the members of a
  `namespace` as functions named `{namespace}__{tool}` (shortened past 64
  characters); calls come back as the `custom_tool_call` or namespaced
  `function_call` the client declared. A custom tool's grammar is put in the
  description only: the model is asked to follow it, nothing enforces it.
  `reasoning` items and built-in tools (web search, file search, computer use,
  MCP) are dropped, and the `x-einfachllm-dropped-tools` response header lists
  the dropped tools by type. The chat completion
  comes back as a Responses object (`message` and call output
  items, `status` `completed` or `incomplete` with `max_output_tokens`, the
  usage the upstream reported) or as the `response.created` …
  `response.completed` event stream with sequence numbers
  (`response.incomplete`, with the items marked `incomplete` too, closes a
  stream cut off by `max_output_tokens` or by the upstream's content
  filter; an in-band error object the upstream streams after its 200, or
  an event over the 4 MiB relay cap, closes it with `response.failed`
  carrying the error and the `error` event).
  The one feature
  this cannot serve is `previous_response_id`: the gateway keeps no
  conversation state, so it answers 400 — send the full conversation in
  `input`, which is what Codex does.

Observability is at parity with chat: `output[]` items of type
`function_call` and `custom_tool_call` are captured by **name** (never their
`arguments` or `input`) so Responses
tool calls appear in `GET /admin/api/stats/top/tools`, `response.status` is
normalised onto the chat `finish_reason` vocabulary (`completed` → `stop` or
`tool_calls`; `incomplete`/`max_output_tokens` → `length`), and an opted-in
tenant's `input` / `output_text` are stored to `inference_audit` under the same
`audit_content` flag. None of this changes the passthrough — the body is still
forwarded opaquely.

#### 429 semantics

Summary — the full reference (per-model ceilings, named limit policies,
member/windowed budgets, per-pod caveats) is in
[budgets-and-rate-limits.md](budgets-and-rate-limits.md).

- **RPM** (requests/min) is a **hard** limit: checked before the upstream call
  and rejected when the allowance is spent. Sourced from the limit policies the
  key, the member, the team, the model and the provider reference (`rpm`), plus
  the global per-model ceiling. Token buckets (burst up to one minute's allowance,
  then `limit/60` per second); per pod by default, exact fleet-wide with the
  optional [Redis store](budgets-and-rate-limits.md#exact-cross-pod-limits-with-redis-optional).
- **TPM** (tokens/min) is **soft**: the request that crosses the line still
  completes (token count is only known after); follow-ups are blocked until the
  overdraft refills. Sourced from the same policies (`tpm`).
- **Budget** is **soft** and hierarchical (key → team → org): checked before the
  call against persisted spend + the per-pod unflushed delta; over → 429
  `insufficient_quota`, no upstream call.
- **Upstream 429s** (the provider's own quota, not yours) do not reach the
  client while another target could serve the request: the gateway falls over to
  the next alias target and parks the throttled provider for
  `routing.resilience.provider_cooldown.seconds` (or its shorter `Retry-After`). Only when every
  eligible provider is throttled does the client see a 429, with `Retry-After`
  set to the shortest remaining park. See
  [configuration.md](configuration.md#upstream-rate-limits-429).
- **`Retry-After`**: a `rate_limit_exceeded` 429 carries a `Retry-After`
  header (seconds until enough allowance refills for one request) so SDKs back
  off for the right duration; the one exception is a 429 relayed from an
  upstream whose park has already expired, which carries none because there is
  nothing left to wait for. `insufficient_quota` 429s carry none — waiting
  does not refill a budget.

### `POST /v1/embeddings`
Auth: API key. OpenAI-compatible embeddings. Body requires `input` (a non-empty
string or list) and `model`; the remaining body is forwarded as sent, like
chat. Same auth /
allowlist / sovereignty / rate-limit / budget / metering path as chat; failure
statuses match `/v1/chat/completions`. Only providers whose `capabilities`
include `embeddings` (or that declare none) are eligible targets. →
`{"object": "list", "data": [{"object": "embedding", "embedding": [...],
"index": …}], "model": "…", "usage": {"prompt_tokens": …, "total_tokens": …}}`.

### `POST /v1/rerank`
Auth: API key. Jina-style rerank. Body requires `query` (non-empty string),
`documents` (non-empty list of
strings) and `model`. Same pipeline as embeddings. Only providers whose
`capabilities` include `rerank` (or that declare none) are eligible targets.
→ `{"object": "list", "data": [{"object": "rerank",
"index": …, "relevance_score": …}], "model": "…", "usage": {"prompt_tokens": …,
"total_tokens": …}}`.

### `POST /v1/audio/transcriptions`
Auth: API key. Audio passthrough: the gateway does not transcribe. Body
requires `file` (a non-empty string — the base64 audio payload or the name of
a file the upstream already holds) and `model`; the remaining body is
forwarded as sent, the same way chat is. Same auth / allowlist / sovereignty /
rate-limit / budget / metering path as chat; failure statuses match
`/v1/chat/completions`. Only providers whose `capabilities` include
`transcriptions` (or that declare none) are eligible targets. Metering reads
the upstream's own `usage` when present. Multipart form uploads are not
supported — the body is JSON, like the rest of the `/v1` surface. →
`{"text": "…", "usage": {"prompt_tokens": …, "completion_tokens": …,
"total_tokens": …}}` (the upstream's own transcription object, relayed as
answered — fields other than `usage` are the upstream's and relayed as they
arrive).

### `POST /v1/audio/speech`
Auth: API key. Text-to-speech passthrough: the gateway does not synthesise
audio. Body requires `input` (a non-empty string — the text to speak) and
`model`; the remaining body (`voice`, `response_format`, `speed`,
`instructions`, etc.) is forwarded as sent, `model` substituted. Same auth /
allowlist / sovereignty / rate-limit / budget / guardrails / metering path as
chat; failure statuses match `/v1/chat/completions`. Only OpenAI-protocol
targets whose `capabilities` include `speech` (or that declare none) are
eligible targets. Metering estimates input tokens from `input` (and
`instructions`, if present) when the upstream returns raw audio without a
JSON `usage` object. → the upstream's audio bytes relayed verbatim with its
`Content-Type` header (e.g. `audio/mpeg`, `audio/wav`, `audio/opus`).

### `POST /v1/images/generations`
Auth: API key. Image-generation passthrough: the gateway does not generate
images. Body requires `prompt` (a non-empty string) and `model`; the remaining
body is forwarded as sent. Same auth / allowlist / sovereignty / rate-limit /
budget / metering path as chat; failure statuses match
`/v1/chat/completions`. Only providers whose `capabilities` include `images`
(or that declare none) are eligible targets. Metering reads the upstream's own
`usage` when present. → `{"created": …, "data": [{"b64_json": "…",
"revised_prompt": …, "url": …}], "model": "…", "usage": {"prompt_tokens": …,
"completion_tokens": …, "total_tokens": …}}` (the upstream's own
`image_generation` object, relayed as answered).

### Caching

By default every admitted request reaches a provider. A team or key with a
`cache` policy attached opts in to the **response cache**: an exact repeat of
an earlier non-streamed `/v1/chat/completions` answer is replayed from the
gateway's database, encrypted at rest, without calling the provider
(`x-einfachllm-cache: hit|miss|bypass`; `Cache-Control: no-cache` /
`no-store` opt out per request). Stored answers are content, a deliberate
exception to the content-free default ([compliance.md](compliance.md)) that
exists only where it was attached. See [response-cache.md](response-cache.md).

Prompt caching is the provider's and works through the gateway:

- `cache_control` markers are carried to Anthropic and Bedrock (InvokeModel)
  targets, on `/v1/messages` and on chat requests translated to them. They
  are stripped for OpenAI-protocol targets, which may reject the unknown key,
  and not carried to `bedrock_converse` targets
  ([configuration.md](configuration.md#amazon-bedrock-converse-every-model)).
- An alias with `policy.session_affinity` keeps a conversation on the target
  that holds its prompt cache
  ([configuration.md](configuration.md#session-affinity)).
- Cached prompt tokens and cache writes are metered at their own prices
  ([budgets-and-rate-limits.md](budgets-and-rate-limits.md#how-cost-is-computed)).

## MCP gateway (`/mcp`)

Auth: an API key, like `/v1`. Answers 404 while `upstreams.mcp` configures
no server. Two routes, both **sessionless toward the client** — the gateway
issues no `Mcp-Session-Id`, so any pod serves any request:

- `POST /mcp` — one MCP Streamable HTTP JSON-RPC message per request, under
  revision `2025-06-18` or `2026-07-28` ([below](#mcp-revisions)). A JSON-RPC
  batch is refused with `-32600`. A
  notification, or a posted *response*, is accepted with 202 and dropped.
  Tools, resources, resource templates and prompts of every server the key
  may reach are listed under the namespace `{server_id}__{name}` — a resource
  `uri` and a `uriTemplate` are prefixed the same way, so a strict URI parser
  sees the prefix — and a `tools/call`, `resources/read` or `prompts/get`
  names its target the same way. A `tools/call` whose upstream answers with
  an event stream is relayed event by event as `text/event-stream`; a stream
  that ends without the reply still carries a final `-32603` for the
  request's id. Every denial — a server that is not configured, one outside
  the key's reach or region, a tool outside the server's or the key's
  allowlist — is the same in-band `-32602 unknown tool` (`resource`,
  `prompt`), so the configured set cannot be probed. A call whose arguments
  match the server's `arg_rules`
  ([configuration.md](configuration.md#argument-rules-arg_rules)) is refused
  in-band `-32002 tool call denied by argument policy` — authorization-shaped,
  so it runs before the ceilings and spends nothing; a `log` rule passes and
  is audited. The team's guardrail policy then inspects the arguments
  ([guardrails.md](guardrails.md#mcp-tool-calls)): a block is in-band
  `-32003 tool call blocked by guardrail (…)`, also before the ceilings, and a
  redaction is what the upstream receives; a policy that cannot be applied is
  `-32603`. The same policy runs over a tool result, a `resources/read`
  content and a `prompts/get` message before it leaves: a block replaces it
  with `-32003 … blocked by guardrail (…)` and `data: {"stage": "result"}`
  (the call is billed, the tool ran). `-32000` is a budget
  refusal and `-32001` a rate-limit refusal (`data.retry_after` in seconds);
  authorization runs before either, so a denied call spends nothing.
- `GET /mcp` — the server→client SSE stream: a `: connected` comment, then
  the `list_changed` notifications of the servers the key may reach, with
  keep-alive comments every 15 s. Pod-local: each pod holds its own upstream
  stream per server while it has a connected client, and drops it when the
  last one leaves.

### MCP revisions

The gateway serves two revisions on the same URL and picks per request, so old
and new clients can share it. Which one a client speaks and which one a server
speaks are independent: the gateway translates between them.

| | `2025-06-18` | `2026-07-28` |
| --- | --- | --- |
| Start | `initialize`; an offer of another revision is answered with `2025-06-18` | none; `server/discover` lists the versions and capabilities |
| Version | negotiated once | on every request, in `params._meta` and the `MCP-Protocol-Version` header |
| Change notifications | `GET /mcp` | `subscriptions/listen` on `POST /mcp`; the three `list_changed` kinds, not single resources |
| A server needs input from the user | refused | the result is `input_required`, and the client repeats the call with its answers |

A request belongs to `2026-07-28` when its `_meta` or its version header says
so. The gateway then holds it to that revision:

- `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `prompts/get` and
  `resources/read`, `Mcp-Name` must repeat the body, else HTTP 400 with
  `-32020`. Only the body decides what a request may do.
- An unknown version is HTTP 400 with `-32022` and the supported ones in
  `data.supported`; missing `_meta` fields are HTTP 400 with `-32602`; an
  unknown method, `initialize` and `ping` included, is HTTP 404 with `-32601`.
- Results carry `resultType`, and lists and reads `ttlMs` with
  `cacheScope: private`, because what is listed depends on the key.
- Extensions, tasks among them, are not passed on.

**When a server asks for input** (`elicitation`, `sampling` or `roots`), each
round is a complete request: authorization, argument rules, guardrails, rate
limits and budgets all run again.

- The client is asked only what it declared it can answer. Otherwise the call
  fails with `-32603`, or with the server's own `-32021`.
- Questions and answers pass through the team's guardrails, like results and
  arguments ([guardrails.md](guardrails.md#mcp-tool-calls)).
- `requestState` is sealed for this key and this target and is valid for one
  hour. Any other value is refused with `-32602` and audited as
  `mcp.state.denied`.
- The question is audited as `mcp.input_required` and not billed. The call that
  finishes is billed.

Only `tools/call` is metered (`docs/budgets-and-rate-limits.md`,
[MCP tool calls](budgets-and-rate-limits.md#mcp-tool-calls)); lists and reads
are free. MCP calls show up in `einfachllm_audit_events_total{action="mcp.*"}`
and in the usage sink, not in `einfachllm_requests_total`. The one-time admin
connect flow for an `authorization_code` upstream is
`GET /admin/mcp/{id}/oauth/authorize` plus its
`GET /admin/mcp/{id}/oauth/callback` (`config:write`; the callback itself is
unauthenticated), torn down with `DELETE /admin/mcp/{id}/oauth/token`. The
per-user variant is `GET …/oauth/user/authorize` + `DELETE …/oauth/user/token`
(`keys:read`) ([configuration.md](configuration.md#upstreamsmcp)). The
unauthenticated callback answers every unknown, unsuitable or unsigned request
with the same page.

## A2A gateway (`/a2a`)

Auth: an API key, like `/v1`. Answers 404 while `upstreams.a2a` configures
no agent. Agents are not aggregated: each keeps its own endpoint and card
([configuration.md](configuration.md#upstreamsa2a)):

- `GET /a2a/agents` — the rewritten cards of the agents the key may reach
  (an agent nobody answers for is left out; each card is fetched under a
  ten-second bound, at most eight at a time).
- `GET /a2a/{id}/.well-known/agent-card.json` — one agent's card, rewritten:
  the gateway's URL and bearer scheme, push notifications off, signatures
  dropped. An agent outside the key's reach is `404 unknown A2A agent`, the
  same as one that is not configured.
- `POST /a2a/{id}` — one JSON-RPC 2.0 request in either the A2A 0.3 or the
  1.0 method spelling. A batch, a body without an `id` (A2A defines no
  notifications) or a non-object `params` is refused in-band (`-32600`,
  `-32602`). A streaming method (`message/stream`, `tasks/resubscribe`, the
  1.0 `SendStreamingMessage`/`SubscribeToTask`) answers `text/event-stream`;
  an upstream that answers such a call with plain JSON is relayed as one
  event, and a stream that ends before any result still carries a final
  `-32603` for the request's id. Only the caller's `A2A-Version` and
  extensions headers (`A2A-Extensions`, 0.3 `X-A2A-Extensions`) cross to the
  upstream; the message is forwarded as it came (modulo guardrail redaction).

In-band codes beyond JSON-RPC's own: `-32001 TaskNotFound` (a task or
context the caller's team does not own is indistinguishable from an unknown
one, under the camelCase and the proto spellings of `taskId`, `contextId` and
`referenceTaskIds` alike), `-32003` for every push-notification config
(inline in `configuration`, either spelling, or as a method), `-32004` for
`ListTasks`, `-32010` budget exceeded, `-32011` rate limit exceeded
(`data.retry_after` in seconds), `-32012` agent chain refused (a loop or too
deep, [agent-chains.md](agent-chains.md)), `-32013` blocked by a guardrail
([guardrails.md](guardrails.md#a2a-messages); result-stage blocks carry
`data: {"stage": "result"}`). Authorization, the task ownership check, the
push refusals and outgoing message guardrails all precede every ceiling, so a
refused send spends nothing. Only sends are metered ([A2A message
sends](budgets-and-rate-limits.md#a2a-message-sends)); a send the client
abandons mid-stream is still audited, and billed once the upstream had
delivered a result. Sends show up in `einfachllm_audit_events_total
{action="a2a.*"}` and the usage sink, not in `einfachllm_requests_total`.

## Admin API (`/admin/*`)

Auth: a permission per endpoint (`require_permission`, see
[Authentication](#authentication)) — satisfied by the master key, which holds
every permission, or by a session principal with the matching RBAC grant. The
permission is named on each endpoint below.

### `POST /admin/keys` — mint a key
Auth: `keys:write`. Body (`CreateKeyRequest`):

| Field | Type | Default |
| --- | --- | --- |
| `team_id` | str | required |
| `user_id` | str | required |
| `name` | str | required |
| `allowed_models` | list[str] | `[]` (= all) |
| `allowed_mcp_servers` | list[str] | `[]` (= all) — **deprecated**: tool access policies supersede this list; it stays enforced during the transition and is imported once into a `migrated-<hash8>` policy (see [Tool access policies](#tool-access-policies)) |
| `allowed_mcp_tools` | list[str] | `[]` (= all) — **deprecated**, like `allowed_mcp_servers` |
| `allowed_a2a_agents` | list[str] | `[]` (= all) |
| `ip_allowlist` | list[str] | `[]` (= any IP) |
| `audit_content` | bool | `false` (capture prompt/response for this key) |
| `risk_class` | str \| null | `null` (compliance classification) |
| `use_case` | str \| null | `null` (compliance classification) |
| `expires_at` | datetime \| null | `null` |
| `workload` | `{issuer, subject}` \| absent | absent: a secret is minted. Present: a **workload key**, see below |
| `delegation_client` | `{issuer, client_id}` \| absent | absent. Stage B: the agent's client id at a delegation issuer (by id); a person's token must name it as its actor ([delegation.md](delegation.md)). 422 for an unknown issuer or a bad client id. `PATCH` sets it or clears it with `null`; a rotation keeps it; keys carry it (`null` when unset) |

`ip_allowlist` restricts the key to bare IPs or CIDRs (`403 ip_not_allowed` + `auth.fail.ip` audit event; empty = unrestricted). Matches the real TCP peer (or trusted proxy `X-Forwarded-For` — see [configuration.md](configuration.md#source-ip--the-ip-allowlist)).

Validated: every `allowed_models` entry must be a known model/alias; every
`allowed_mcp_servers` / `allowed_a2a_agents` entry must be a configured server
or agent id; every `ip_allowlist` entry must be a valid IP/CIDR; team and user
must exist; the user must be a member of the team. Response (`CreateKeyResponse`):

```json
{ "id": "<uuid>", "key": "ein_<secret>", "prefix": "<prefix>", "name": "<name>" }
```

The plaintext `key` is shown **once** and never retrievable again. Emits a
`key.mint` audit event.

**Workload keys.** With `"workload": {"issuer": "<issuer id>", "subject":
"system:serviceaccount:agents:support-bot"}` no secret is minted: the key is
bound to a subject of a configured workload issuer
(`access.workload_identity.issuers`), and a token that issuer signed for that
subject is the key's credential ([workload-identity.md](workload-identity.md)).
The answer carries `credential: "workload"` and the binding instead of `key`;
`prefix` is `workload`. 422 for an unknown issuer id or a subject that is empty,
longer than 512 characters or holds a control character; 409 when a key already
holds the binding (one key per binding; the holding key is named only to a
caller whose `keys:write` reach covers it, and a revoked holder keeps the
binding until it is deleted). Every key carries `credential` (`secret` or
`workload`) and `workload` (`{issuer, subject}` with the issuer's exact `iss`,
or `null`).

**A key carries no limits** — limits come from the owner's team-member policies ([budgets-and-rate-limits.md](budgets-and-rate-limits.md)); sending legacy limit/budget fields returns `422`.

### `PATCH /admin/keys/{key_id}`
Auth: `keys:write`. Update a key in place — no revoke + re-mint, clients keep
their secret. Partial update: an absent field is unchanged.

Updatable: `name`, `allowed_models`, `allowed_mcp_servers`,
`allowed_mcp_tools`, `allowed_a2a_agents`, `ip_allowlist`, `audit_content`,
`risk_class`, `use_case`, `expires_at`. The allowlists are validated against the
live config exactly as at mint — a name rejected there is rejected here.
`tool_policy` is **not** a body field: it attaches through
`PUT /admin/api/keys/{key_id}/tool-policy` (team-wide `keys:write`), so the
permission is checked on its own route.

**Not** updatable, and rejected with 422 rather than silently dropped:
`team_id` / `user_id` (the key's identity). The retired `allow_non_eu` is
refused on mint and update alike: regions are opened per organization
(`allowed_regions`) or deployment-wide (`governance.open_regions`).

Null semantics: an explicit `null` clears a classification (`risk_class` /
`use_case` = inherit the team's). It is rejected
(400) for `name`, `audit_content`, the list fields (`[]` already means "no
restriction") and `expires_at` — an unbounded key would defeat the offboarding
backstop. `expires_at` is bounded by `access.max_key_lifetime_days` like a
mint: beyond the cap is a 400, never a silent clamp.

→ `{"status": "updated", "id": …, <every updatable field>}`. Same RBAC scoping as
revoke (team admins within their teams, members their own keys). Takes effect
immediately on the serving pod (key-cache invalidation, cross-pod notify) and
emits a `key.update` audit event.

### `POST /admin/keys/{key_id}/rotate`
Auth: `keys:write` (same scoping as revoke). Replace a key's secret while
keeping everything else — the compromised-key path
without hand-copying a key's settings into a fresh mint. Body (optional):
`{"grace_seconds": 0}`. → `{"id": …, "key": "<new secret>", "prefix": …,
"name": …, "replaces": "<old key_id>", "previous_valid_until": …}`.

The new key inherits the old key's model/MCP/A2A allowlists, IP allowlist, tool
policy, region flag, content-audit flag, AI Act classification **and its
accumulated spend**, and joins its rotation chain (`lineage_id`). A key carries
no limits of its own (they belong to the team member), so a rotation hands back
no fresh allowance. Its expiry is the old key's, bounded by the
lifetime cap; an absent or already-elapsed one falls back to
`access.max_key_lifetime_days` (an unset cap leaves it unbounded).

The old key is revoked immediately, or with `grace_seconds` (max 7 days) stays
valid for that overlap so the new secret can be rolled out first —
`previous_valid_until` says until when, and is `null` when it was revoked
outright. The grace window can only shorten an existing expiry, never extend it.
409 if the key is already revoked, and for a workload key, which has no secret
(its issuer rotates the token). Same RBAC scoping as revoke; emits a
`key.rotate` audit event.

### `POST /admin/keys/{key_id}/revoke`
Auth: `keys:write`. → `{"status": "revoked", "id": "<key_id>"}`. Invalidates
the in-process key cache immediately, on this pod and (via Postgres NOTIFY) on
its peers, and emits a `key.revoke` audit event.

### `DELETE /admin/keys/{key_id}`
Hard-deletes a **revoked** key (409 if it is still live — revoke first). Usage
and tool-call history keep the key id, so spend/stats survive the delete. Same
scoping as revoke (`keys:write`: team_admin within their teams, member their
own keys). Emits a `key.delete` audit event.

### `POST /admin/users/{user_id}/disable` / `.../enable`
Auth: `users:write` at org scope (builtin `admin` or the master key). The
`team_admin` role holds `users:write` at team scope for membership management,
but this endpoint refuses any non-org-wide grant (403): disabling locks a
person out of every team. Disabling blocks the user everywhere — their `/v1`
keys are rejected (WITHOUT being revoked, so enable is lossless), admin
sessions stop resolving, and SSO login is refused. The user's delegated MCP
OAuth tokens (`mcp_user_oauth_tokens`) are deleted and every pod drops its
cached tokens, sessions and tool lists for the user, so after an enable the
user connects those servers again. A user cannot disable themselves (400).
Emits `user.disable` / `user.enable` audit events. For IdP-driven offboarding
that also revokes keys, see [scim.md](scim.md).

### Emergency stop
`POST /admin/api/teams/{team_id}/suspend` and `/resume`, and the same under
`/admin/api/orgs/{org_id}`. Auth: `tenancy:write` over everything (403 for a
team-scoped grant, for `resume` too). No body; answers `{id, suspended}`, and
repeating a call changes nothing. While a team or its organization is
suspended, every credential of the team — API key, OAuth token, workload
identity — is refused with 403 `access_suspended` on every API surface, and
nobody can delegate through the team. Nothing is revoked, and admin sessions
keep working. The team and organization reads carry `suspended`; a team's also
`org_suspended`. Emits `team.suspend` / `team.resume` / `org.suspend` /
`org.resume`; a refused call is audited as `auth.suspended`. When to use it:
[operations.md](operations.md#emergency-stop).

### `POST /admin/reload`
Auth: `reload:write` (master/admin, or a custom role holding it). Validates the
whole **database draft** (providers, models, aliases, settings) and publishes it
atomically — a broken draft is rejected with 400 and the running config stays.
YAML is **not** re-read: it is first-start seed input only, and all later edits
are database records (see [database-metadata.md](database-metadata.md)).
Broadcasts to peer pods (Postgres NOTIFY). → a summary (`providers`, `models`,
`aliases`, tenancy counts, added/removed ids, rebuilt components).

### Config files API
- `GET /admin/api/config/files` — the draft metadata as one generated
  `metadata.json` entry with its `revision` (`${...}` refs are **never**
  resolved, so secrets never appear) + `writable` flag. Auth: `config:write`.
- `PUT /admin/api/config/files/metadata.json` — `{content, revision}`: validate
  the whole document and save it as the draft. `revision` is required (422
  without it) and must match the current one (409 when the metadata changed
  since the read, or when editing is turned off); YAML filenames are 404.
  Auth: `config:write`. Publish afterwards via `POST /admin/reload`.

### Structured config items API
One keyed entry at a time, for the admin forms. Sections: `providers`,
`models`, `aliases` (under `routing`) and `mcp_servers` (`upstreams.mcp.servers`,
created on the first add). Every write validates the whole draft like the
files API and takes the same optional `revision` (409 when stale); publish
afterwards via `POST /admin/reload`. Auth: `config:write`. Unknown body
fields are refused with 422 — a misspelled credential parameter must not
save the entry without its credential.
- `GET /admin/api/config/items/{section}` → `{section, key_field, writable,
  reason, revision, items}` — draft entries, `${...}` refs unresolved.
- `POST /admin/api/config/items/{section}` — `{entry, revision?, api_key?}`;
  409 when the key (`id` / `name`) exists.
- `PATCH /admin/api/config/items/{section}/{key}` — `{entry, remove?,
  revision?, api_key?}`: merges `entry` into the entry (nested objects merge
  too; send `null` to clear a nested field), then drops the `remove` fields.
- `DELETE /admin/api/config/items/{section}/{key}?revision=…`.

`api_key` (`providers` and `mcp_servers`, 422 elsewhere, and 422 when empty)
is a plaintext upstream key or bearer: the server stores it where this
deployment keeps pasted credentials — the private local store on SQLite
metadata (a `${local:…}` reference) or encrypted in the record on Postgres
(`${enc:v2.…}`, bound to its section, entry and field — see
[secrets.md](secrets.md#admin-ui-credentials-on-shared-postgresql-enc)) — and
writes only that reference into `entry.api_key`, so a
provider or MCP server can be added while the gateway runs without a new
environment variable. With neither storage available (see
[secrets.md](secrets.md)) it is a 400; send a reference in
`entry.api_key` instead — a literal there is always refused.

`azure_client_secret` (`providers` only, 422 elsewhere and 422 when empty) is
a plaintext Entra ID client secret staged the same way: the server stores it
in the credential store and writes only the `${local:…}` / `${enc:…}`
reference into `entry.azure_client_secret`, so an Azure provider's whole
service principal is settable from the admin UI. The same body parameter
exists on `POST /admin/api/setup/provider`.

### Limit policies
Versioned, database-backed policies of four kinds: `rate` (the default
`kind`), `budget`, `tool_access` and `cache` (the response cache:
`{ttl_seconds, max_entries, share: key|team}`, attached as `cache_policy` on a
team or key — see [response-cache.md](response-cache.md)). A **rate** policy attaches by name from
the entity (`limit_policy` on a team, org, model, alias, provider, MCP server
or A2A agent; `member_limit_policy` on a team); its version body is
`{rpm?, tpm?, successful_rpm?}` (`successful_rpm`: a soft per-minute ceiling
on requests relayed to their end, settled on a 2xx), at least one required.
`cost` and `period` were removed from it — a body naming either is a 422
pointing at the budget kind. A **budget** policy (`"kind": "budget"`) carries
`{windows: [{amount, period}]}` with `period` one of `lifetime` | `day` |
`week` | `month` | `calendar_month`, at least one window and at most one per
period; it attaches as `budget_policy` on a team, org, model, alias or
provider and `member_budget_policy` on a team, and a `lifetime` window is
refused on a model, alias or provider. Every applicable scope must pass. `rpm` counts **every**
metered request — `/v1`, MCP `tools/call` and A2A sends — and at an MCP-server
or A2A-agent scope it means calls to that upstream across all callers. The
former `mcp_rpm`/`a2a_rpm` fields were removed; a body naming one is refused
with a 422 naming `rpm`. Auth: `policies:read` for
the list, all-scope `policies:read` for the version and impact reads,
`policies:write` (builtin `admin` or the master key) for writes.

- `GET /admin/api/policies` — `{budgets, limit_policies, budget_policies,
  limit_policy_defaults: {member, member_budget}, tool_access_policies,
  tool_access_default, cache_policies, guardrail_policies, roles}`: the
  budgets, the named policies and the RBAC matrix. (The former `rate_limits`
  list is gone: the per-model ceilings it showed are limit policies now.)
  Each policy carries its `id`,
  `name`, `description`, the **active** version's values (`null` without
  one), the entities referencing it (`attachments`: `{scope, id}` with scope
  `team`, `member`, `org`, `default`, `provider`, `model`, `alias`,
  `mcp_server`, `a2a_agent`; the `org` attachment is listed for all-scope
  readers only)
  and `key_count` (live keys naming it). All-scope readers also get `active`,
  `draft`, `created_by` and `created_at`; a team-scoped reader gets the
  definitions without the version records. Each `budget_policies` entry
  carries `origin` (`null`, `import`, `custom`), the active and draft
  `windows`, `is_default` (the member budget default) and its attachments —
  org, model and provider attachments for all-scope readers only. Each
  `cache_policies` entry carries `id`, `name`, `description`, `body` (the
  active `{ttl_seconds, max_entries, share}`, `null` without an active
  version) and `attachments` with scope `team` or `key` — no `key_count`:
  key attachments are listed one by one; all-scope readers also get
  `active`, `draft`, `created_by` and `created_at`. `budgets` is
  the overview: one row per budgeted entity (`level` `org` / `team` / `member`
  / `model` / `provider`; a member row's `id` is `<team>/<user>` and carries
  `team_id`, `team_name`, `user_id`, `service_user`) with `policy`, `source`
  and every window with `spend` (`null` when the read failed), `spent_share`,
  `remaining`, `rolling`, `lifetime`, `starts_at` and `resets_at`. A
  team-scoped reader gets its teams and their members only.
- `GET /admin/api/policies/{id}` — `{policy, versions}`, oldest first.
- `POST /admin/api/policies` — `{name, description?, …body}`. The id is
  derived from the unique name, and the call creates version 1 as a draft;
  the name is referenceable at once (a draft-only policy enforces nothing).
  409 on a duplicate name, 422 on an out-of-range value, on the reserved name
  `unlimited` or on an unknown field (there is no `attachments` field).
- `PUT /admin/api/policies/{id}/draft` — the body; creates or updates the one
  mutable draft (the next version number when none is open).
- `POST /admin/api/policies/{id}/activate` — `{version?}`. Without a version
  activates the draft; with one reactivates a historical version (rollback).
  The previous active version becomes `superseded`; an activation reloads the
  serving snapshot and notifies peers.
- `POST /admin/api/policies/{id}/deactivate` — archives the active version;
  the policy stops enforcing, references to it stay and enforce nothing.
  Deactivating deletes no version.
- `DELETE /admin/api/policies/{id}` — removes a policy (any kind) and every
  version of it; the name becomes free. 409 naming the referencing entities
  while anything still names the policy: a team, org, user or (unrevoked)
  key, a scope default, or a model, alias, provider, MCP server or A2A agent
  of the published metadata. An unpublished metadata draft is not searched;
  its publish fails validation if it names a deleted policy. Audited as
  `policy.delete` (who and which policy, not the content). 404 for an
  unknown id.
- `PUT /admin/api/policies/defaults` — `{member?, member_budget?}`: the member
  rate default and the member budget default. Both are patches: an absent
  field keeps the stored default, an explicit `null` clears it, so editing one
  default never rewrites the other; a body naming neither changes nothing
  (no write, no audit row). A default names an existing policy of its
  kind with an active version (a default that enforces nothing is refused);
  `unlimited` is not a default; `key` is refused (keys carry no limits).
  422 otherwise.
- `POST /admin/api/policies/budget-custom` — `{amount, period}`: a budget
  picker's "Custom amount…". Finds or creates the content-addressed budget
  policy for that one window (`budget-250-calendar_month`, hash-suffixed when
  another policy owns the name), active at once, `origin: "custom"`. 201 with
  `created: true` when created, 200 when an existing one was reused; 422 on an
  invalid window or an unknown field. `policies:write`.
- `GET /admin/api/keys/{key_id}/effective-limits[?model=]` (`keys:read`,
  within reach) — every limit on one key: its owner's membership (a key
  carries none of its own, so `key` is always `{policy: null, budget: null}`),
  the team and the org (`org.id`), each with the resolved `policy` and
  `budget` (`{source, name, windows}`, every window with its spend, share,
  `remaining` and reset as in the overview), and `binding` (`rpm`, `tpm`,
  `successful_rpm`: `{scope, value}`; `budget`: `{scope, period, amount,
  remaining}`; `null` where nothing applies). `?model=` adds `model` and
  `providers` (every provider the name routes to); an unknown model is a 404.
- `GET /admin/api/users/{user_id}/teams/{team_id}/effective-limits[?model=]`
  (`tenancy:read` on the team, or `own` for one's own membership) — the same
  view per membership; a membership outside the reach or not existing is a
  404.
- `GET /admin/api/teams/{team_id}/member-limits` (`tenancy:read` on the team)
  — the members list: the member rate `policy` and `budget` reference (the
  same for every member, D11) and `members` (`user_id`, `email`, `type`,
  `team_role`, `windows` with that member's spend).
- `GET /admin/api/policies/{id}/impact?version=` — the version's `body`, the
  scopes it is the default for (`default_for`), `keys_total` and every
  referencing entity (`attachments`, at most 200 keys listed) with the inline
  ceilings it has besides the policy and its request count over the last
  minute (LLM scopes; `null` for MCP/A2A targets, whose per-server counts are
  not in the usage rows).

`rpm` is enforced at the key, member, team, org, model and provider scopes for
LLM requests and at the same caller scopes for MCP `tools/call` and A2A sends
— one counter for all three — plus once more at the MCP server or A2A agent
being called (that upstream's own cap, shared by every caller). `tpm`,
`successful_rpm` and `cost` describe LLM traffic and apply at the request
scopes only.

### Tool access policies
Versioned, database-backed tool access policies (`kind = "tool_access"`) in the
same `policies` / `policy_versions` storage: who may use which **approved** MCP
tools. A version body is two optional pattern sections,
`{servers?: {allow, deny}, tools?: {allow, deny}}` — fnmatch patterns over the
server id and over the namespaced `server__tool`. **Deny wins** within a
section; an **absent** section does not restrict that dimension, a section
present with an **empty allow permits nothing** (explicit `["*"]` is "all").
Authoring and activation are `policies:write`, like the rate kind; a pattern
that matches no known catalog entry is a `warnings` list in the response, not
an error (servers can be added later).

Attachment is by name, through one route per scope — `PUT …/tool-policy` with
`{"policy": "<name>" | null}` (null detaches):

- `PUT /admin/api/orgs/{org_id}/tool-policy` and
  `PUT /admin/api/teams/{team_id}/tool-policy` — the **ceilings**: global
  `policies:write` **and** reach on the target, so a team admin cannot swap
  their own team's ceiling for a looser one. Every applicable ceiling must
  permit a call.
- `PUT /admin/api/users/{user_id}/tool-policy` and
  `PUT /admin/api/keys/{key_id}/tool-policy` — the **personal** layer:
  team-wide `users:write` / `keys:write` with reach over the target — for a
  user, over **every** team they belong to, the attachment being person-wide
  (it feeds the personal ladder of all the user's keys, in every team); an
  own-scoped (self-service) caller is refused with 403, exactly as for
  `limit_policy`. The personal layer is the FIRST of key → user → the
  `tool_access` scope default; the reserved name `unlimited` opts out.
- `PUT /admin/api/policies/tool-access-default` — `{policy}` (`null` clears):
  the scope default, a separate row from the rate defaults. Like the rate
  defaults it must name a tool-access policy with an active version; 422
  otherwise.

An out-of-reach target answers the same generic 404 as an unknown one, before
any message names the policy or owner. Effective permission for a tool is:
catalog approved AND the server's `allowed_tools` ceiling AND every ceiling
policy AND the personal policy — the legacy key columns
(`allowed_mcp_servers` / `allowed_mcp_tools`) stay enforced as an extra
conjunct during the transition. Denials read exactly like unknown tools;
the audit reason is `mcp.denied.policy_ceiling` or `mcp.denied.policy_personal`
(and `einfachllm_mcp_denied_total{reason}`).

- `GET /admin/api/keys/{key_id}/mcp-access` — the effective-access view
  (`keys:read` with reach): `{id, layers: {org, team, personal}, tools}` —
  every catalog tool with `allowed` and the `layer`/`reason` that decided it.
  Pending and blocked catalog rows are deployment configuration: hidden from
  readers without `config:write`.

On the first boot of a policy-aware binary, the key columns are imported once
(marker `mcp_key_allowlists`): each distinct non-empty
`(allowed_mcp_servers, allowed_mcp_tools)` pair becomes one active policy
`migrated-<hash8>` attached to its keys — effective access is unchanged. The
import never resurrects or overwrites admin edits on re-boot. Making the
columns read-only and dropping them is a later release.

### `GET /admin/api/audit` — audit viewer
Auth: `audit:read`. An `all`-scoped grant (`auditor`, `admin`, master key) sees
every row; a `team`-scoped one (`team_admin`) sees only rows carrying one of its
teams, and never the org-level rows whose `team_id` is null. Newest-first page of
audit rows for the SPA's Audit page: `limit` (≤ 200) / `offset` plus a filtered
`total`; `actor` and `action` filter by case-insensitive substring;
`since`/`until` bound the window (`until` exclusive; an unparsable bound is a
422). → `{total, items: [{id, ts, actor, action, target, team_id}]}`.

### `GET /admin/api/audit/deleted` — deleted keys and teams

Auth: `audit:read`, same visibility rule as the audit list (org-wide sees all,
team-scoped sees tombstones carrying one of its teams). Params: `kind=key|team`,
`limit`/`offset`.

A hard delete removes the `api_keys` / `teams` row but not the usage, audit and
tool-call rows that reference its id — those carry no FK by design. Each delete
therefore writes a `deleted_entities` tombstone, in the same transaction, with
the entity's name, owner, team/org, key prefix and lifetime spend at deletion,
plus who deleted it and when. That is what this endpoint browses: the answer to
"what was `k_3f2a`?" once the key is gone.

It is a record, not a soft delete — the entity really is deleted (no auth
lookup, cache, listing or uniqueness behaviour changes) and no endpoint turns a
tombstone back into a live entity. Entities deleted before the table existed
have no tombstone; nothing can reconstruct them.

### `GET /admin/api/audit/export` — compliance archive
Auth: `audit:read`, scoped exactly like the list above. Serves the audit
log as `jsonl` (default; ends with a `{"export": {count, sha256}}` integrity
trailer) or `csv`, optionally bounded by `since`/`until` (ISO 8601,
`since <= ts < until`; an inverted range is a 400). The body is assembled in
memory before it is sent — bound a large archive with `since`/`until`. Each
export is itself audited (`audit.export`).
Retention and the SIEM feed: [compliance.md](compliance.md).

### SSO (`/admin/sso/*`)
`GET /admin/sso/login` starts the OIDC Authorization-Code+PKCE flow;
`GET /admin/sso/callback` completes it and sets the same admin session cookie
as `POST /admin/login`. Both 404 unless an `access.sso` block is configured.
Full reference: [sso.md](sso.md).

## Tenancy API (`/admin/api/{orgs,teams,users}`)

The database owns tenancy; this is its authoring surface. The `tenancy` section
is only a one-time seed for an empty database — editing it later changes
nothing, and the config-files API refuses to write it.

Auth: `tenancy:read` for the reads, `tenancy:write` for org/team/user lifecycle,
`users:write` for memberships (team-scopable, so a team admin can manage joiners
in their own teams). Reads are filtered by the caller's reach; a single-object
`GET` outside it returns **404, not 403** — a direct id lookup must not confirm
what you may not see.

Ids are caller-chosen slugs, not generated: `^[a-z0-9][a-z0-9-]*$` (max 64) for
orgs and teams, a free string without whitespace or control characters (max
128) for users. They are the primary keys, so
an id cannot be patched — renaming means recreating.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/admin/api/orgs` · `/admin/api/orgs/{id}` | list / read an organization |
| `POST` | `/admin/api/orgs` | create (201); duplicate id → 409 |
| `PATCH` | `/admin/api/orgs/{id}` | `name`, `allowed_regions` / `clear_allowed_regions` (back to the deployment default; not both at once), `limit_policy` / `clear_limit_policy`, `budget_policy` / `clear_budget_policy` (the two policy references need global `policies:write`, set or cleared) |
| `POST` | `/admin/api/orgs/{id}/suspend` · `/resume` | [emergency stop](#emergency-stop) for every team of the organization |
| `DELETE` | `/admin/api/orgs/{id}` | 409 while it still holds teams or users (no cascade) |
| `GET` | `/admin/api/teams` · `/admin/api/teams/{id}` | list / read a team |
| `POST` | `/admin/api/teams` | create (201) |
| `PATCH` | `/admin/api/teams/{id}` | any created field; `clear: [...]` nulls optional ones |
| `POST` | `/admin/api/teams/{id}/suspend` · `/resume` | [emergency stop](#emergency-stop) for the team |
| `DELETE` | `/admin/api/teams/{id}?cascade=` | → `{id, revoked_keys}` |
| `GET` | `/admin/api/users` · `/admin/api/users/{id}` | list / read a user |
| `POST` | `/admin/api/users` | create (201), incl. initial `teams` map; `agent` + `owner` (and optionally `a2a_agent`, `agent_description`) mark a service user as an [agent](#agents) |
| `PUT` | `/admin/api/agents/{id}` | provision an agent, its team and first key in one re-runnable call ([details](#provisioning-an-agent-in-one-call)) |
| `PATCH` | `/admin/api/users/{id}` | `role`, `email`, `clear_email`, `agent`, `owner`, `a2a_agent`, `clear_a2a_agent`, `agent_description`, `clear_agent_description`, `delegation_teams`, `chain_only` — `type` and `org` are immutable |
| `DELETE` | `/admin/api/users/{id}?cascade=` | requires `disabled: true` first; without `cascade=true` a user with unrevoked keys is a 409; a user who owns agents is a 409; never yourself. Deletes the user's login credentials, invite, agent record and delegated MCP OAuth tokens; a user created later under the same id starts with `session_revoked_at` at its creation, so an old session cookie for the id never signs in as them |
| `POST` | `/admin/api/users/{id}/invite` | invite link for a local, enabled human (201 → `{user_id, url, expires_at, email_sent}`); `{"send_email": true}` also mails it. 409 without `access.invites.base_url` (or `runtime.smtp` to mail), 422 to mail a user without an email, 502 when the relay refuses |
| `PUT` | `/admin/api/users/{id}/teams` | replace all memberships (`{"teams": {team: role\|null}}`) |
| `POST` · `PATCH` · `DELETE` | `/admin/api/users/{id}/teams/{team_id}` | add / re-role / remove one membership |

An organization carries `id`, `name`, `allowed_regions` (the sovereignty
ceiling above every key in it: its own list of open regions, or `null` to
follow `governance.open_regions`; an `unassigned` or unknown entry is a 422), its `limit_policy`, its `budget_policy` and its
rolled-up `spend`. A team additionally carries `limit_policy`,
`member_limit_policy`, `budget_policy`, `member_budget_policy`,
`guardrail_policy`, `allowed_models`, `sso_groups` (its IdP-group mappings)
and the AI Act fields (`use_case`, `risk_class`, `annex_iii`, `owner`,
`contact`, `audit_content`). `limit_policy` and `member_limit_policy` name
rate policies, `budget_policy` and `member_budget_policy` budget policies
(Policies page), `guardrail_policy` a `governance` guardrail definition; an
unknown name is a 422. The retired inline fields — `rpm_limit`, `tpm_limit`,
`mcp_rpm_limit`, `budget_limit`, `member_budget`, `member_budget_period`, and
an org's `budget_limit` / `clear_budget_limit` — are a 422 that names the
replacement, in a body or a `clear` list alike.

Losing a membership revokes that user's keys in the team (reported as
`revoked_keys`). Users provisioned by an IdP (`source` = `sso`/`scim`) refuse
identity and membership edits with 409 — the next sync would overwrite them;
disable/enable/delete still work. Every mutation refreshes the tenancy snapshot
and notifies peer pods, so it is visible immediately.

### Agents

An agent is a **service user marked as one**, with an **owner**: a human user
of the same organization who answers for it. Its API keys are its
credentials, so every usage row of its calls (`/v1`, MCP, A2A) carries the
agent as `user_id`, and the audit `actor` (the key id) resolves to it. That
attribution comes from the authenticated key, unlike the `agent` tag a client
sends, which stays what it is: a label for the agent *software*.

- Create: `POST /admin/api/users` with `"type": "service", "agent": true,
  "owner": "<user id>"`. A 422 when the user is not a service user, has no
  owner, or the owner is unknown, of another org, not human, disabled or the
  agent itself; `owner` without `agent` is a 422 too.
- A2A link and description (optional): `a2a_agent` names the configured A2A
  agent the agent is reachable as (`/a2a/{id}`), so a call to that A2A agent
  and the calls the agent makes with its own keys belong to one identity.
  Each A2A agent is linked to at most one agent: one already linked is a
  409 (the other agent is not named); an unknown one is a 422.
  `agent_description` is free text, at most 1000 characters. Either without
  `agent` is a 422. A link to an A2A agent later removed from the
  configuration stays stored and is shown as it is.
- Change: `PATCH` with `owner` (the same checks), `a2a_agent` or
  `agent_description`, `clear_a2a_agent` / `clear_agent_description` to
  remove one (naming a field and its `clear_` together is a 422), or
  `"agent": false`, which clears the owner, the link and the description.
- Read: users carry `agent` (bool), `owner`, `a2a_agent` and
  `agent_description` (`null` when unset). A team-scoped reader sees the
  owner only when that user is in one of the reader's teams; otherwise
  `owner` is `null`.
- Delegation (Stage B, [delegation.md](delegation.md)): `delegation_teams`
  lists the teams whose members may delegate to the agent (empty: nobody); on
  `POST`, `PATCH` (replaces the list) and in `PUT /admin/api/agents/{id}`
  (applied on create). Every team must exist in the agent's org (422);
  without `agent` it is a 422. Users carry `delegation_teams`; a team-scoped
  reader sees only the teams in its reach.
- Chain-only (Stage C, [agent-chains.md](agent-chains.md#chain-only-agents)):
  `chain_only: true` makes every key of the agent require a live chain
  handle and narrows its rights by the chain. On `POST`, `PATCH` and in
  `PUT /admin/api/agents/{id}` (applied on create); without `agent` it is a
  422. Users carry `chain_only` (`false` for a user who is no agent).
- Storage: the agent fields live in the `agents` table, one row per agent
  keyed by its service user; the agent's identity (its usage rows, its
  member buckets) stays the service user's id.
- Lifecycle: while the owner is disabled (by an admin, or deactivated by
  SCIM), the agent's keys do not authenticate (401 `invalid API key`, audited
  `auth.user_disabled`); enabling the owner restores them. An owner cannot be
  deleted while it owns agents (409 naming them).
- Rights and limits: an agent has its own model, MCP and A2A allowlists (on its
  keys) and its own tool policy (on the user); it does not inherit its owner's.
  Limits and budgets are those of its team's members, one member policy per
  team, counted in the agent's own bucket — the same allowance as each human
  member. A separate allowance means a team of its own.
- Usage: `GET /admin/api/stats/top/registered_agents` groups usage by agent.

#### Provisioning an agent in one call

`PUT /admin/api/agents/{agent_id}` is for platforms (a template, an operator)
that create agents unattended and re-run. It needs global `tenancy:write`
**and** global `keys:write` (403 otherwise): it creates a user and issues that
user's key.

```json
{ "org": "acme", "owner": "alice",
  "a2a_agent": "support", "description": "Answers support tickets",
  "own_team": { "name": "Support bot", "member_limit_policy": "agents",
                "member_budget_policy": "agents-monthly" },
  "key": { "name": "support-bot", "allowed_models": ["gpt-eu"],
           "workload": null, "delegation_client": null,
           "allowed_mcp_servers": [], "allowed_mcp_tools": [],
           "allowed_a2a_agents": [], "ip_allowlist": [],
           "expires_at": null } }
```

- `team` names an existing team of the org; otherwise the agent gets a team
  of its own with the agent's id (`own_team`, all fields optional). Under one
  member policy per team an agent among humans gets each human's full
  allowance, so a team of its own is the default. Naming both is a 422; an
  `own_team` whose id is taken by an existing team is a 409.
- First call: the team (if its own), the service user (marked as agent, with
  the owner), the membership and the first key, in one transaction → 201
  with `"outcome": "created"` and `key: {id, key, prefix, name}`; the secret
  is shown only here.
- `key.workload` (optional, `{issuer, subject}`) makes the first key a
  workload key, with the checks of `POST /admin/keys`: the agent's
  Kubernetes ServiceAccount token is then its credential and no secret is
  shown. A re-run reports it like any live key.
- `a2a_agent` (optional) links the agent to the A2A agent it is reachable as,
  with the checks of the users route (422 unknown, 409 already linked);
  `description` is stored on create. Every answer echoes `a2a_agent`.
- Re-run with the same `org`, `owner`, `a2a_agent` and team: nothing changes → 200,
  `"outcome": "unchanged"`, and the live key as `{id, prefix, name}` without
  its secret. If every key of the agent in that team is revoked or expired, a
  new one is minted → 200, `"outcome": "key_issued"`, with the secret. The
  `key` settings apply only when a key is minted; change them with
  `PATCH /admin/keys/{key_id}`, rotate with `POST /admin/keys/{key_id}/rotate`.
- A differing `org`, `owner`, `a2a_agent` (an absent one counts as none) or
  team is a 409 naming the fields; change them with
  `PATCH /admin/api/users/{id}`. Other fields of the body (`description`,
  `own_team` policies, `key` settings) are not compared on a re-run. A re-run while the
  owner is disabled is a 409 naming the owner (the agent's keys do not
  authenticate then, so none is reported or minted). Concurrent first calls
  for one id create it once; the others answer as re-runs. An id held by a
  user that is not an agent is a 409. Owner, policy, model and team references are validated like
  everywhere else (422).
- Audited as `agent.provision` (plus `team.create`, `user.create`,
  `key.mint`); a re-run that issues a key audits `key.mint`.

Redeeming an invite needs no session — the token is the credential:
`POST /admin/invite/check {"token"}` → `{user_id, email, expires_at}`, and
`POST /admin/invite/accept {"token", "new_password"}` → `{status, user_id}`.
Every unusable token answers the same 404. See
[admin-auth.md](admin-auth.md#invite-links).

## Self-service usage API (`/admin/api/usage/*`)

Auth: session with `costs:read`; results are scoped server-side to the
principal (`own` for members, `team` for team admins, `all` for finops/admin).
- `GET /admin/api/usage/summary` — windowed totals + applicable budgets
  (incl. member budgets).
- `GET /admin/api/usage/timeseries` — per-bucket spend/requests.
- `GET /admin/api/usage/models` — per-model breakdown.
- `GET /admin/api/usage/sessions?window=&limit=` — per-session breakdown,
  grouped by the recorded session tag (the configurable session header,
  default `X-EinfachLLM-Session`, or an inferred agent session), so one tagged
  agent run (or one ticket id) is one row. Served requests with no session id
  but a known agent come back as ONE labeled bucket per agent: `session_id`
  is `null`, the agent is on the row and `untagged` is `true` (real sessions
  carry `untagged: false`); rows with neither a session nor an agent stay
  excluded. The tag is a client-set label, never a scope: two users tagging
  the same id each see only their own rows.
- `GET /admin/api/usage/export?since=&until=&format=csv|jsonl` — raw usage
  rows for chargeback, assembled in memory like the audit export, scoped like
  the views above, audited (`usage.export`). JSONL carries the same
  tamper-evident sha256 trailer as the audit export.
- `GET /admin/api/usage/logs` — one row per request, newest first, for the
  request browser. Filters: `window`/`since`/`until`, `request_id`, `model`,
  `provider_id`, `status`, `team_id`, `api_key_id`, `end_user`, `agent`,
  `session_id`, `limit`/`offset`. A delegated call's row carries
  `delegator` (the person, [delegation.md](delegation.md)) for all-scope
  readers; `null` otherwise. A call made within an agent chain carries
  `chain_id` and `chain_depth` ([agent-chains.md](agent-chains.md)); both are
  `null` otherwise. The
  `team_id`/`api_key_id` filters narrow the principal's scope, never widen it.
  Content-free — the same fields the chargeback export carries. A row's
  `estimated` flag says whether its tokens and cost came from the upstream's
  own `usage` or from the gateway's estimate of it, and is `null` on rows
  written before the flag existed (see
  [budgets-and-rate-limits.md](budgets-and-rate-limits.md#tpm-accounting)).
  Each row also carries its cost receipt: `price_input` / `price_output` /
  `price_cache_ratio` (the per-1M-token rule `cost` was computed from),
  `price_cached_input` / `price_cache_write` / `price_reasoning_output` (the
  per-token-kind prices, `null` where the entry set none and the ratio or the
  plain side price applied),
  `currency`, `config_hash` (the config version that authored the prices) and
  `tried_targets` — the fallback chain as
  `[{"provider_id","upstream_model","status"}]`, `null` when the first
  candidate served. All receipt fields are `null` on rows written before the
  receipt existed; the stored amount stays recomputable from the row alone.
  The latency split: `gateway_overhead_ms` (arrival until the first upstream
  request was sent — auth, admission, guardrails, routing; `null` when
  nothing was dispatched) and `upstream_ttfb_ms` (the serving attempt's wait
  for its response headers; `null` when no attempt answered, including a
  walk that exhausted every candidate). See
  [observability.md](observability.md#latency-split).
- `GET /admin/api/usage/logs/{request_id}` — everything retained about one
  request: the metering row(s), the audit events emitted while serving it
  (visible to an `audit:read` grant, narrowed to the teams it reaches — this is
  how a *denied* request shows up, since a denial writes an audit row and no
  usage row), and a `content_state` of `none` / `hidden` / `visible`.
  Prompt/response are returned only when the tenant captured them
  (`audit_content`), the deployment sets `audit.expose_content_in_admin`, and
  the viewer holds org-wide `audit:read`; each such view is audited
  (`inference_audit.view`). 404 when the id resolves to nothing in reach.

The correlation id is the client's `X-Request-Id` when it sent one (sanitized,
64 chars max) and a generated UUID otherwise; it is echoed on every response,
appears in error envelopes, and is stored on `usage_logs`, `audit_logs` and
`inference_audit`. Rows written before the column was added carry `null`.

## Agent sessions API (`/admin/api/sessions*`)

The Traffic → Sessions views. Auth and scoping are those of the usage API
above (`costs:read`; `own` / `team` / `all`): the session and agent tags are
client-chosen labels, never a scope, so two tenants tagging the same session id
each see only their own rows. Names, counts and timings only — no prompt,
argument or result text is stored or returned.

**Tool outcomes.** A model's tool call is recorded when the response asks for
it (`tool_call_logs`, now with the `request_id` of that response). What became
of it is recorded from the *next* request of the conversation, which carries
the results back: the results trailing the last assistant turn — Chat
`role: "tool"` messages, Anthropic `tool_result` blocks, Responses
`function_call_output` items — are one `tool_results` row each, named from the
call they answer (`unknown` when the history does not say, e.g. a stateful
Responses turn). The replayed history before that turn is not counted again,
and only a served request records them (a retry carries the same results).
The error verdict is the result's own flag where the format has one (Anthropic
`is_error`); Chat and Responses have none, so there a result counts as an error
when its text *starts* with an error marker (`Error`, `<tool_use_error>`,
`Traceback (most recent call last)`, `Exception`). An MCP `tools/call` run by
the gateway is an outcome too (`source: "mcp"`): an `isError` result, a
JSON-RPC error or an unreachable server is an error, and its duration is the
upstream round trip. A failed MCP call lands an outcome but no usage row.

**Client time.** For an agent tool, `duration_ms` is the client's time between
the end of the session's previous served turn and the request that reported
the result — tool execution plus the agent's own work. It is measured per key
and session in the gateway process that served both turns (`null` when another
pod served the previous one, when the gap is negative because a parallel
request of the same session ended in between, or longer than 30 minutes). A
per-tool average only uses turns that ran that one tool (`batch_size` 1).

Every read below (`/sessions`, `/sessions/detail`, `/sessions/agents`,
`/sessions/tools`) takes an optional `team_id`: it is ANDed onto the caller's
`costs:read` visibility, so it narrows to one team in reach and a team outside
it matches nothing.

- `GET /admin/api/sessions?window=&since=&until=&agent=&team_id=&sort=&limit=&offset=`
  — one row per session tag over served requests, plus ONE labeled bucket per
  agent for the window's session-less agent traffic (`session_id` is `null`,
  the agent is on the row and the additive `untagged` flag is `true`; real
  sessions carry `untagged: false` — see the attribution section above; rows
  with neither a session id nor an agent stay excluded), `sort` ∈ `recent`
  (default, last activity) `| cost | requests | duration`, unknown → 422;
  `limit` 1–200 (default 50). Each item: `session_id` (null on an untagged
  bucket), `agent` (one representative tag) and
  `agents` (the number of distinct agent tags), `team_id` (the session's team,
  the smallest id when it spans several; null for team-less traffic) and
  `teams` (the number of distinct teams), `first_ts`, `last_ts`,
  `duration_ms` (first request start to last request end),
  `requests`/`errors`/`error_rate`, the token totals, `cache_hit_ratio` (cached
  ÷ prompt tokens), `peak_context` (the largest prompt), `models` (the number
  of distinct models), `tool_calls` (requested), `tool_results` and
  `tool_errors` (outcomes), `cost`; `total` counts the real sessions plus the
  untagged buckets.
- `GET /admin/api/sessions/detail?session_id=&team_id=` — one session, whole
  (the window does not cut it; `team_id` narrows to one team in reach):
  `summary` (span, `model_ms` = summed latency,
  `client_ms` = summed time between turns, tokens, cache hit ratio, peak
  context, tool calls/outcomes/errors, `fallbacks`), `models`, `tools` (per
  tool: `requested`, `results`, `errors`, `avg_duration_ms` over `timed`
  outcomes, `max_duration_ms`) and `turns` in order — each with `client_ms`
  since the previous turn ended, `tools_requested` (`[{tool_name, calls}]`)
  and `tool_results` (`[{tool_name, call_id, is_error, duration_ms, source}]`).
  At most 2000 turns (`truncated: true` past that). A missing `session_id` is
  422; a tag nothing in reach carries is 404.
- `GET /admin/api/sessions/agents?window=&since=&until=&team_id=` — per agent tag, over
  served requests: real sessions group under their tag and an agent's
  session-less traffic counts as its one untagged bucket (one `sessions`
  entry), so an agent that never sends a session id is still visible:
  `sessions`, `cost`, `avg_session_cost`,
  `max_session_cost`, `avg_session_requests`, `avg_session_duration_ms`,
  `error_rate`, `cache_hit_ratio`, `tool_calls`, `tool_results`,
  `tool_errors`, `tool_error_rate` and `top_tools` (five, by outcomes).
- `GET /admin/api/sessions/tools?window=&since=&until=&agent=&session_id=&team_id=&limit=`
  — per tool name: `requested`, `results`, `errors`, `error_rate`, `source`,
  `timed`, `avg_duration_ms`, `max_duration_ms`, busiest first; plus `totals`.

`tool_results` rows follow `observability.usage_retention_days` like the other
usage facts.

## Alert history (`/admin/api/alerts`)

Auth: master key or a session with `analytics:read` at `all` scope.
`GET /admin/api/alerts?limit=` — the dedup ledger of fired budget-threshold
alerts, newest first, as a JSON array of `{scope, scope_id, threshold_pct,
period, limit_value, spend_at_fire, fired_at}`; `limit` is 1–500 (default 100,
422 outside).

## Hardware inventory (`/admin/api/hardware*`)

An overview of the on-prem servers local models run on. The inventory is
maintained by an admin and is documentation only: nothing on the request path
reads it and it never changes routing. Only providers with `type: local` can
be placed on a server.

- `GET /admin/api/hardware` (`providers:read`) — `servers` (id, `location`,
  `gpu_model`, `gpu_count`, `gpu_memory_gb`, `notes`, and their
  `deployments`), `unplaced_providers` (local providers on no server) and
  `totals` (servers, GPUs, GPUs in use, memory, memory in use, deployments).
  Each deployment carries `provider_id`, `gpus` (indices on the server),
  `memory_gb`, `engine`, `notes`, `provider_configured` (`false` once the
  provider left the config), the direct `models` and the `aliases` the config
  routes to it, `inflight` (this pod's open requests) and `max_concurrency`.
  `usage` holds the last 7 days of served traffic from the rollup —
  `requests`, `tokens_in`, `tokens_out`, `tokens_per_day`, `avg_ttft_ms` and
  the number of `teams` — only when the caller also holds `analytics:read` at
  `all` scope; otherwise `null`, and `usage_visible` says which.
- `GET /admin/api/hardware/reconcile` (`providers:read`) — on demand, per local
  provider: the [`providers/health`](#get-adminapiprovidershealth) probe of its
  `/v1/models`, the upstream models the config routes to it (`configured`) and,
  when the probe is `ok`, what the engine has `loaded`, what is
  `configured_not_loaded` and what is `loaded_not_configured`.
- `POST /admin/api/hardware/servers` (`config:write`) — create a server from
  `id` (letters, digits, `-`, `_`, `.`; at most 64), `gpu_model`, `gpu_count`
  (1–64), `gpu_memory_gb` (1–4096) and optional `location`, `notes`. An existing
  id is a `409`.
- `PUT /admin/api/hardware/servers/{id}` (`config:write`) — replace the same
  fields (without `id`). Shrinking `gpu_count` below a GPU a deployment uses is a
  `409`; an unknown id a `404`.
- `DELETE /admin/api/hardware/servers/{id}` (`config:write`) — only a server
  with no deployments (`409` otherwise).
- `PUT /admin/api/hardware/deployments/{provider_id}` (`config:write`) — place
  or move a local provider: `server_id`, `gpus` (at least one existing index;
  duplicates collapse), optional `memory_gb` (at most the chosen GPUs' memory),
  `engine`, `notes`. Several providers may share a GPU. A provider that is not a
  configured local one, or an unknown server, is a `422`.
- `DELETE /admin/api/hardware/deployments/{provider_id}` (`config:write`) —
  remove a placement, also for a provider no longer in the config.

Every write is audited (`hardware.server.create|update|delete`,
`hardware.deployment.put|delete`).

## Operator tokens (`/admin/operator-tokens`)

Auth: master key only. Plaintext tokens are returned once and never listed.

- `POST /admin/operator-tokens` — mint a token from `name`, `permissions`, and
  `expires_in_days` (1–365).
- `GET /admin/operator-tokens` — list prefixes, permissions, expiry and revoke
  state.
- `DELETE /admin/operator-tokens/{id}` — revoke immediately.

An `ein_op_…` token can call admin endpoints only where its explicit RBAC
permission is accepted. It cannot create, list or revoke operator tokens, hold
`keys:write` or `tenancy:write` (both refused at mint — they issue credentials a
human can log in with), write the `access`/`governance` sections (the
authorization model), copy a `${...}` reference out of those sections, or add,
change or remove a `transport: stdio` MCP server. See
[admin-auth.md](admin-auth.md#what-an-operator-token-may-not-hold).

## Stats API (`/admin/api/stats/*`)

Auth: master key or a session with `analytics:read` for the `/stats/*` routes
below; the two provider probes take `providers:read`, `/stats/denials` takes
`audit:read`, and `/admin/public/models` is unauthenticated. Read-only
aggregations over usage / tool-call logs — the same data the SPA dashboard
renders.
The `/stats/*` routes take `window` = `1h` | `24h` | `7d` | `30d` | `all`
(default `all`; unknown →
400). Every `/stats/*` and `/admin/api/usage/*` aggregation except `/stats/denials`
accepts explicit `since`/`until` ISO datetimes, which win over the named window
(naive values are read as UTC; `until` at or before `since` is a 400) — this is
what the SPA's date-range picker sends. Timeseries buckets resolve from the
span
(minute ≤ 25 h, hour ≤ 62 d), with the same too-fine-bucket 400. Summary, hour/day timeseries, and the models/providers top-N are served
from the [hourly usage rollup](observability.md#usage-rollups-and-retention)
merged with the raw tail — exact numbers, constant cost as history grows. An
explicit `bucket` finer than the window supports (e.g. `bucket=minute` with
`window=all`) is rejected with 400 instead of grouping the whole table.

**Team filter.** `summary`, `timeseries`, `series` and `top/{dimension}` take
an optional `team_id` that narrows the read to one team — the team insights an
org-wide admin uses to look at any team and a team admin at one of its own.
It narrows the caller's reach and never widens it: a team outside the
`analytics:read` reach answers exactly like a team with no traffic (zeros,
empty lists), so the filter cannot probe which team ids exist.

Every usage aggregation here covers **served** traffic only. Rows mirrored by
the removed alias `shadow` experiment (still flagged `usage_logs.shadow` in
older databases) are excluded.

### `GET /admin/api/providers/health`
Auth: `providers:read`. One probe per configured provider, in parallel: `GET
{base_url}/v1/models` **with the provider's own credential** (bearer on the
OpenAI protocol, `x-api-key` on Anthropic; on Azure `…/openai/v1/models` with
`api-key` or the minted Entra ID token, `auth_error` when no token can be
minted), 5 s bound. →
`{"<id>": {"status", "http_status", "latency_ms"}, …}` with `status` one of
`ok` (the credential works), `auth_error` (the provider refused it — real
requests would fail the same way), `error`, `unreachable`, or `not_probeable`
(Bedrock: no list endpoint the gateway can call). Only the coarse status is
returned, never a hostname or a DNS error. The same probe drives the router
when `routing.resilience.health_check.interval_seconds` is set (see
[configuration.md](configuration.md#provider-health)).

### `GET /admin/api/providers/{id}/models`
Auth: `providers:read`. The upstream's own model list, for the model editor's
`upstream_model` picker: the probe above, plus the ids it listed → `{"status",
"http_status", "latency_ms", "models": ["…", …]}` (sorted, deduplicated; empty
unless `status` is `ok`). Unknown id → `404`.

### `GET /admin/public/models`
Unauthenticated, opt-in (`access.login.model_catalog`; a bare `404` while
off). The login page's catalog: every served model in catalog order, described
over its targets in a region an organization can open (an `unassigned` target
serves nobody) →
`{"models": [{"name", "kind": "model"|"alias", "description", "region",
"regions", "context_length", "max_output_tokens", "capabilities"}],
"open_regions": [...], "regions": [{"region", "latency_ms"}]}`. `region` is the
one region every target runs in, or `mixed`; `regions` on each model lists them
all (`local`, `eu`, `north_america`, …), and the top-level `regions` summarizes
each served region with its recent EWMA TTFB `latency_ms` (`null` until traffic
is observed). `open_regions` is the deployment default (`governance.open_regions`),
so the page can tell a region open to organizations following the default from
one an organization must open in its own `allowed_regions` list (an
organization's own list replaces the default).
The specification is computed as on `/v1/models`. No prices or upstream model
names, and no entitlement or organization filtering — which models a key may
use is not public.

With `access.login.show_providers` also on, each model carries `providers`
(the provider ids serving it, in target order) and the answer a top-level
`providers: [{"id", "region", "latency_ms"}]` (sorted by id); without it neither
key appears.
`GET /admin/setup-status` carries `model_catalog` and `show_providers` so the
page knows whether to ask and what to draw.

### `GET /admin/api/stats/summary?window=`
→ `{"requests": int, "tokens": int, "cost": float, "tool_calls": int,
"avg_latency_ms": float, "errors": int, "error_rate": float, …}`. `requests`
counts successful requests; `errors` counts failed ones (upstream failures /
exhausted fallbacks — policy denials are audit events, not usage), and
`error_rate = errors / (requests + errors)`. `timeseries` carries
the same `errors` / `error_rate` per bucket.

### `GET /admin/api/stats/performance?window=&since=&until=&model=&provider=&limit=`
Per provider / model: the same `errors` / `error_rate` split, plus an
`errors_4xx` / `errors_5xx` split by the HTTP
status the gateway returned. Errors without a recorded status (rows
predating the migration, 2xx streams that broke mid-body) count toward
`errors` but neither class. →
`{"window", "window_seconds", "model", "provider", "providers", "models"}`.

`performance` rows also carry `tokens_per_second`: observed decode throughput,
computed as total output tokens over total decode time (`latency_ms - ttft_ms`,
summed then divided — a ratio of sums, not a mean of per-row rates). Streaming
rows only; `null` when a group has none, since nothing was measured. It includes
the time the client spent reading the stream, so it is the rate the gateway
observed rather than the provider's raw decode rate.

`performance` rows also carry the latency split averaged over the group's
successful rows that measured it: `avg_gateway_overhead_ms` and
`avg_upstream_ttfb_ms` — `null`, not 0, when none did.

### `GET /admin/api/stats/top/{dimension}?window=&limit=&team_id=`
`dimension` ∈ `models | tools | providers | keys | users | agents | registered_agents | sessions | teams`
(unknown → 404). `limit` 1–100, default 10. `sessions` groups by the recorded
session tag (the configurable session header — default
`X-EinfachLLM-Session` — or an inferred agent session), so one agent task
tagged with a session id gets its own cost/token line. →

```json
{ "dimension": "models", "window": "all",
  "items": [ { "model": "…", "requests": 12, "tokens": 3400, "cost": 0.12 } ] }
```

`items` shape varies by dimension (`tools` → `{tool_name, calls}`; the usage
dimensions → `{<dim>, requests, tokens, cost}`). The dimension key is the
attributed value: `users` → `end_user`, `keys` → `api_key_id`, `agents` →
`agent`, `sessions` → `session_id`, `providers` → `provider_id`, `teams` →
`team_id` plus the team's `team_name` (served from the rollup like `models`;
team-less traffic such as the master key's is no team's group).
`registered_agents` → `agent_id` groups by the key owner when that user is an
[agent](#agents): the trusted counterpart of `agents`, which groups by the
client's tag.

### `GET /admin/api/stats/series?window=&bucket=&group_by=&metric=&limit=&team_id=`
One metric per bucket, split into the top-`limit` groups plus an `other` band —
the stacked trend chart. A sibling of `…/timeseries` rather than a mode of it:
the body is **columnar** (a shared bucket axis plus one value array per series),
which is what a stacked chart consumes.

`group_by` ∈ `model | provider | team` (default `model`). A `team` series is
keyed by team id and also carries the team's `name`; team-less traffic falls
into `other`. `metric` ∈ `cost | requests |
tokens | tokens_in | tokens_out | cached_tokens | cache_write_tokens |
reasoning_tokens` (default `cost`). `limit` 1–10, default 6. →

```json
{ "window": "30d", "bucket": "day", "group_by": "model", "metric": "cost",
  "buckets": ["2026-08-06", "2026-08-07"],
  "series": [ { "key": "mistral-large", "values": [1.2, 0.9], "total": 2.1 } ],
  "other":    { "key": "other", "values": [0.1, 0.0], "total": 0.1 } }
```

`other` is the per-bucket total minus the plotted series, so it can never
disagree with the totals in `…/timeseries` and can never be negative. `null`
when there is no tail. Metric semantics match `…/timeseries` exactly:
`requests` counts successes only, everything else sums all served rows. Buckets
are the canonical labels (`YYYY-MM-DD` / `YYYY-MM-DD HH:00`) on every dialect.

### `GET /admin/api/stats/denials?window=`
Refusal counts per audit action over the window: rate limits, budgets, model and
region allowlists, guardrail blocks, MCP refusals. →

```json
{ "window": "24h", "total": 41,
  "items": [ { "action": "ratelimit.rpm.key", "count": 28 },
             { "action": "budget.team", "count": 13 } ] }
```

Policy denials are audit events and produce **no usage row**, so they are
invisible to every other endpoint here — a throttled client otherwise looks
identical to a quiet one. This is the one view that separates them.

Requires **`audit:read`** (not `analytics:read`): it returns audit content, and
is scoped by the same visibility rule as the audit browser. A bounded window is
required (`1h | 24h | 7d | 30d`) — the action filter scans the window's rows
rather than an index, so `all` is rejected with a 400.
