# Configuration reference

Live configuration lives in the database (providers, models, aliases, and JSON
settings). `einfachllm.yaml` under `EINFACHLLM_CONFIG_DIR` (default `config/`)
and optional `teams/` files seed an uninitialized database **once**; later
restarts and reloads read the database only. See
[database-metadata.md](database-metadata.md) for draft/publish lifecycle and
[secrets.md](secrets.md) for `${ENV_VAR}` secret references (forbidden in `id`,
`name`, and `description`).

## Sections

| Section | Purpose | Jump to |
| --- | --- | --- |
| `routing` | Providers, models, aliases, fallback, resilience | [`routing.providers`](#routingproviders) · [`routing.models` & `aliases`](#routingmodels-and-routingaliases) |
| `tenancy` | Orgs, teams, users, agents (seed only / `tenancy-sync`) | [`tenancy` (seed only)](#tenancy-seed-only) |
| `runtime` | Currency, headers, caches, mail relay, stored responses | [Runtime settings](#runtime-settings) |
| `routing.resilience`, `routing.*` | Timeouts, retries, breaker, Redis | [Routing settings](#routing-settings) |
| `governance` | Open regions, guardrails, policy seeds | [Governance settings](#governance-settings) |
| `access` | Login, SSO, SCIM, custom roles | [Access settings](#access-settings) · [Custom roles](#custom-roles-accesscustom_roles) |
| `observability` | Audit, metrics, alerts, retention, exports | [Observability settings](#observability-settings) |
| `upstreams` | MCP servers and A2A agents | [`upstreams.mcp`](#upstreamsmcp) · [Tool access policies](#tool-access-policies) · [`upstreams.a2a`](#upstreamsa2a) |
| Regions and source IP | Sovereignty ceiling and trusted proxy / IP allowlists | [Sovereignty](#sovereignty-model-summary) · [Source IP](#source-ip--the-ip-allowlist) |

Environment variables are listed in
[operations.md](operations.md#environment-variables).

Snippets below show one section body (e.g. `providers:` inside `routing:`).
Unknown fields and invalid references are rejected before saving or publishing.
Legacy multi-file YAML (`providers.yaml`, `models.yaml`, …) is still supported
when `einfachllm.yaml` is absent — see [Legacy split format](#legacy-split-format).

### Editing sections

In the admin UI, edit entities on their dedicated pages (**Providers**,
**Models**, **MCP servers**, **Policies**, **Teams**, **Users**, **Settings**)
and apply with **Apply (reload)** (`POST /admin/reload`).

The **Settings** page covers only the common switches: currency, upstream model
check, retries and timeouts, circuit breaker, login options, hidden pages, key
lifetime and open regions. The **Config** page is read-only. Change every other
setting (SSO, SCIM, Redis, exporters, audit, alerts, guardrails, custom roles)
in the document itself:

```bash
einfachllm admin config-edit metadata.json   # opens the draft in $EDITOR
einfachllm admin reload                      # publishes it; lists restart_required
```

The API form is `PUT /admin/api/config/files/metadata.json`.
`EINFACHLLM_CONFIG_EDITOR=off` disables all metadata writes. Who may write what:

| Section | Write rule |
| --- | --- |
| `tenancy` | Never writable (`409`). Manage orgs/teams/users on their pages or via `einfachllm admin tenancy-sync`. |
| `access`, `governance` | Master key or full global admin only (`403` for scoped roles / operator tokens). |
| Everything else | Any principal with `config:write`. Stale revisions return `409`. |

`access.sso.group_mappings` is a one-time import seed only; manage live
mappings on each team ([sso.md](sso.md#group-mappings-on-the-team)).

## `routing.providers`

`providers` — a non-empty list of upstream endpoints.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | str | required | Unique provider id (referenced by models). |
| `type` | `local` \| `cloud` | required | Routing tier: `local_first` leads with `local` providers, and `routing: cost` ranks an unpriced `local` target as free and an unpriced `cloud` one last. |
| `region` | `local` \| `eu` \| `north_america` \| `south_america` \| `asia` \| `oceania` \| `africa` \| `unassigned` | required | Where the provider runs: `local` (your own servers) or a continent. A request reaches it only when the region is open to the caller's organization (its `allowed_regions`, else `governance.open_regions`); `unassigned` is never open. A legacy `other` reads as `unassigned`. Operator-declared and taken as written: nothing derives it from `base_url` (only a Bedrock `aws_region` is cross-checked), so a provider tagged `eu` is one you vouch for. |
| `base_url` | str | required | Upstream base URL. An `https://` upstream is verified against the bundled Mozilla roots plus the operating system's trust store (`SSL_CERT_FILE` / `SSL_CERT_DIR` override it), so an internal CA installed on the host is trusted. |
| `api_key` | str \| null | `null` | Usually `${ENV_VAR}`; omit for local providers that need none. |
| `protocol` | `openai` \| `anthropic` \| `bedrock` \| `bedrock_converse` \| `azure` \| `vertex` | `openai` | Wire protocol; chooses request/response translation and auth. See [Amazon Bedrock](#amazon-bedrock), [Bedrock Converse](#amazon-bedrock-converse-every-model), [Azure OpenAI](#azure-openai) and [Google Vertex AI](#google-vertex-ai). |
| `claude_login_passthrough` | bool | `false` | `protocol: anthropic` only — requests go out with the caller's own Claude login instead of a provider credential. `api_key` is refused beside it, and so is any `base_url` but `https://api.anthropic.com` (loopback excepted). See [Claude subscriptions](#claude-subscriptions-claude-code). |
| `max_concurrency` | int ≥ 1 \| null | `null` | Max in-flight requests to this provider; at the cap the router fails fast to the next target. `null` = unlimited. |
| `cache_ratio` | 0 ≤ float ≤ 1 \| null | `null` | Provider-level cache discount for cached-prompt billing. `null` = the gateway default (`routing.cache_ratio`). |
| `limit_policy` | str \| null | `null` | Name of a limit policy (a record on the Policies page) attached to this provider. Unknown names fail validation. |
| `budget_policy` | str \| null | `null` | Budget policy (Policies page) for this provider's spend; a candidate over it is skipped for the next fallback. A `lifetime` window is refused here. |
| `first_byte_timeout_seconds` | float > 0, ≤ `31536000` \| null | `null` | Overrides `routing.resilience.first_byte_timeout_seconds` for this provider. Lets a slow-starting local runner keep a generous bound while cloud targets fail fast enough to fall back. |
| `read_timeout_seconds` | float > 0, ≤ `31536000` \| null | `null` | Overrides the shared HTTP client's read timeout (the gap allowed between response chunks during generation) for this provider. |
| `degraded_after_seconds` | float > 0 \| null | `null` | Demote this provider once its recent time-to-first-byte exceeds this. `null` = never. See [Provider health](#provider-health). |
| `aws_region`, `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token` | str \| null | `null` | `protocol: bedrock` and `bedrock_converse` only — the first three are required there, the session token is optional; rejected on any other protocol. `api_key` is rejected on both. |
| `azure_tenant_id`, `azure_client_id`, `azure_client_secret` | str \| null | `null` | `protocol: azure` only — a Microsoft Entra ID service principal, all three or none, instead of `api_key` (one of the two is required); rejected on any other protocol. `azure_client_secret` must be a `${…}` reference in the stored config — the config store refuses a literal credential. The admin UI and the config items API accept it as a separate `azure_client_secret` body parameter instead: the server stages the pasted secret in the credential store (a `${local:…}` / `${enc:…}` reference) exactly like a pasted `api_key`, so a principal is completed from the UI alone. |
| `azure_authority_host` | URL \| null | `null` | `protocol: azure` with Entra ID only — the token authority; `null` = `https://login.microsoftonline.com`. Set it for sovereign clouds: on `login.microsoftonline.us` and `login.chinacloudapi.cn` the token is minted for that cloud's Cognitive Services audience (`cognitiveservices.azure.us` / `.cn`), elsewhere for `cognitiveservices.azure.com`. |
| `google_service_account_json` | str \| null | `null` | `protocol: vertex` only — the Google service-account key as JSON (a `service_account` key carrying a non-empty `client_email` and `private_key`); the gateway mints and caches an OAuth2 bearer from it with the JWT-bearer grant. Rejected on any other protocol, and `api_key` is rejected on `vertex`. The whole key must be a `${…}` reference (env / `enc:` / `local:` / secret-manager backend) — the config store refuses a literal credential, and the SPA pastes it into the credential store, which writes the reference. |

### Claude subscriptions (Claude Code)

A developer signed in to Claude Code with their own Claude plan can go through
the gateway and keep using that plan. Add a provider that has no key of its own,
and one model entry for all Claude models:

```yaml
providers:
  - id: claude-plan
    type: cloud
    region: north_america
    protocol: anthropic
    base_url: https://api.anthropic.com
    claude_login_passthrough: true
models:
  - name: claude-*
    provider: claude-plan
    upstream_model: claude-*
    subscription: true      # a label: the plan is flat-rate
    input_price: 0
    output_price: 0
```

Each developer signs in once with `/login` in Claude Code and sends the gateway
key in a header of its own:

```bash
unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
export ANTHROPIC_BASE_URL="https://llm.your-org.example"
export ANTHROPIC_CUSTOM_HEADERS="x-einfachllm-api-key: $EINFACHLLM_API_KEY"
claude
```

- **The gateway key decides.** Access, regions, guardrails, rate limits and
  audit follow it, as for every request. The login is not a gateway credential.
- **One entry, every model.** On such a provider a model name may be a prefix
  and one `*` at the end, with the same `upstream_model`. It serves every model
  id with that prefix, new ones included, unless the id has an entry of its own,
  whose access rules then apply; the longest prefix wins. It is granted, limited
  and counted as one model, `claude-*`; the usage row's upstream model is the
  one that was asked for. An alias cannot target it. List models one by one
  instead to allow only some of them. Elsewhere a `*` in a name has no meaning.
- **The login is forwarded, never kept.** It goes to a provider with this field
  and to no other, and is not stored, logged or audited.
- **Requests are logged like any other.** The usage row names the agent
  (`claude-cli`) and Claude Code's session id; prompts and answers are kept
  only for a key or team with `audit_content`.
- **No spill-over.** A request with a login uses only such providers, even on an
  alias that also names others; one without a login never uses them. Anthropic's
  refusals and plan-limit headers are relayed unchanged, and one developer's
  exhausted plan does not park the provider for the rest.
- **Messages only.** Chat Completions, Responses, Gemini and the playground have
  no login to forward and answer 400.
- **Budgets see the model's prices.** With prices of 0 a money budget does not
  move; use request and token limits.
- **Do not rewrite these requests.** Anthropic asks gateways to forward the body
  unchanged, so redacting guardrails, `parameter_override` and `parameter_drop`
  can make it refuse them.

Each developer uses their own plan, under Anthropic's terms for it: Anthropic
does not allow one subscription to serve other people. Check
[its rules](https://code.claude.com/docs/en/legal-and-compliance) before a
rollout.

### Amazon Bedrock

`protocol: bedrock` serves Anthropic Claude models on Bedrock Runtime. Bedrock
carries the same Messages payloads as the Anthropic API, so the translation is
shared; what differs is the envelope — SigV4 instead of a bearer token, the
model id in the URL, and event-stream framing for streaming responses. Tool
calling, streaming, prompt-cache accounting, budgets, and fallback behave
exactly as they do on `protocol: anthropic`. Embeddings and rerank need an
OpenAI-protocol upstream; chat, Messages and Responses reach Bedrock (a
Responses request is served through the Responses → chat translation). The
admin providers probe reports it `not_probeable` — there is no credential-free
endpoint to call.

```yaml
providers:
  - id: bedrock-frankfurt
    type: cloud
    region: eu
    protocol: bedrock
    base_url: https://bedrock-runtime.eu-central-1.amazonaws.com
    aws_region: eu-central-1
    aws_access_key_id: ${vault:secret/data/einfachllm/aws#access_key_id}
    aws_secret_access_key: ${vault:secret/data/einfachllm/aws#secret_access_key}
```

```yaml
models:
  - name: claude-sonnet-eu
    provider: bedrock-frankfurt
    upstream_model: eu.anthropic.claude-sonnet-4-5-20250929-v1:0
```

Two sovereignty rules are enforced at config load:

- A provider tagged `region: eu` must have an `eu-*` `aws_region`. Otherwise the
  region check would pass while inference ran abroad.
- On such a provider, `upstream_model` may not be a non-EU cross-region
  inference profile (`us.`, `apac.`, `us-gov.`, `au.`, `jp.`, `ca.`, `global.` —
  case-insensitively, so `US.` is caught too), and it may not be an ARN whose
  own region is not `eu-*` (an ARN names its region, which beats `aws_region`).
  An `eu.` profile stays inside the EU; a bare model id
  (`anthropic.claude-…`) runs in the endpoint's own region.

Credentials are static config only — the AWS credential chain (instance profile,
IRSA, `~/.aws/credentials`) is not consulted. On EKS, project the role's
credentials into the environment and reference them as `${AWS_…}`, or use one of
the secret backends in [secrets](secrets.md). The binary signs every request
itself (SigV4, no AWS SDK on the request path).

### Amazon Bedrock Converse (every model)

`protocol: bedrock` uses InvokeModel, whose body is each model's own native
format — the Anthropic Messages shape only for Claude. `protocol:
bedrock_converse` uses Bedrock's Converse API instead: one request and
response shape for every model Bedrock serves, so it reaches Mistral, Meta
Llama, Amazon Nova, Cohere Command, DeepSeek, Claude and the rest of the
catalog in your AWS region. Credentials, SigV4 signing, the two sovereignty
rules above, `not_probeable` in the providers probe, and the absence of a
`traceparent` are exactly as on `protocol: bedrock`.

```yaml
providers:
  - id: bedrock-converse-frankfurt
    type: cloud
    region: eu
    protocol: bedrock_converse
    base_url: https://bedrock-runtime.eu-central-1.amazonaws.com
    aws_region: eu-central-1
    aws_access_key_id: ${AWS_ACCESS_KEY_ID}
    aws_secret_access_key: ${AWS_SECRET_ACCESS_KEY}
```

```yaml
models:
  - name: mistral-large-eu
    provider: bedrock-converse-frankfurt
    upstream_model: mistral.mistral-large-2407-v1:0
  - name: nova-pro-eu
    provider: bedrock-converse-frankfurt
    upstream_model: eu.amazon.nova-pro-v1:0
```

Chat Completions, Messages (`/v1/messages`) and Responses all reach a Converse
target, buffered and streamed, with tool calling, inline images and reasoning
blocks; documents reach it through `/v1/messages` only (the Chat and Responses
translation to Messages carries text and images, not file parts). What maps
where:

- System prompt, `max_tokens`, `temperature`, `top_p` and stop sequences go to
  Converse's `system` and `inferenceConfig`; a chat request that names no
  completion ceiling gets the translator's 1024, as on the other Messages
  protocols. Extended `thinking` and `top_k` ride in
  `additionalModelRequestFields`, so they reach the models that read them
  (Claude) and are refused by the ones that do not.
- Tools become `toolConfig`; Anthropic server tools (`web_search_…`) have no
  Converse form and are not sent. Converse has no `tool_choice: none` and no
  way to forbid parallel tool calls, and a restriction the client set is
  never dropped silently: `none` is honoured by declaring no tools, which is
  possible only while the conversation holds no tool calls (Converse refuses
  tool blocks without a `toolConfig`) — otherwise it is a `400`, as is
  `parallel_tool_calls: false` (`disable_parallel_tool_use` on Messages).
- Consecutive turns of one role (several tool results in a row) are merged
  into one, and blank text blocks are left out: Converse refuses both.
- Images and documents must be inline: a base64 `data:` URL for an image
  (png, jpeg, gif, webp); on `/v1/messages`, a base64 PDF or a text
  `document` block. An image or
  document named by URL is a `400` before anything is sent — the gateway does
  not fetch URLs on a client's behalf.
- Prompt-caching markers (`cache_control`) are not carried: Converse's
  `cachePoint` is supported by a few models only and refused by the rest.
- The `anthropic-beta` header is not forwarded; it has no Converse form.
- Usage — input, output, cache reads and cache writes — is read from
  Converse's own counts and billed at the model's prices.

Which models a given region serves, and which of them support tool use,
images or reasoning, is AWS's catalog; a model that refuses a feature answers
`400 ValidationException`, which reaches the client as the upstream's error.

### Azure OpenAI

`protocol: azure` serves Azure OpenAI and Microsoft Foundry deployments
through Azure's v1 API. The v1 API is the OpenAI wire format under
`/openai/v1`, so chat (buffered and streaming), embeddings, Responses
(natively), the Messages translation, tool calling and usage metering
behave exactly as they do on `protocol: openai`. Only the URL and the
credential differ:

- **`base_url`** is the resource endpoint, normally
  `https://<resource>.openai.azure.com/openai/v1` (Foundry:
  `https://<resource>.services.ai.azure.com/openai/v1`). The bare resource
  host and `…/openai` work too: the gateway adds what is missing. No
  `api-version` is sent; the v1 API needs none.
- **`upstream_model`** is the **deployment name**, not the base model name.
- **Credentials** are exactly one of:
  - `api_key`: the resource key, sent in the `api-key` header (never as a
    bearer token);
  - a Microsoft Entra ID service principal (`azure_tenant_id`,
    `azure_client_id`, `azure_client_secret`). The gateway runs the
    client-credentials grant for `https://cognitiveservices.azure.com/.default`
    in the public cloud; with a sovereign `azure_authority_host` it requests
    that cloud's audience instead (`…azure.us` / `…azure.cn`, see the
    `azure_authority_host` row above). It caches the token per provider until
    five minutes before it expires, and mints a fresh one after a secret
    rotation or a `401` from Azure. The principal needs the *Cognitive Services
    OpenAI User* role on the resource. A failed mint fails that target (and is
    not retried for five seconds, so a wrong secret does not hit the token
    endpoint on every request); the request falls back like on any unreachable
    provider. Like the resource key, the secret can be pasted into the admin
    UI or the config items API's `azure_client_secret` body parameter: it is
    then staged in the credential store and the record keeps only the
    `${local:…}` / `${enc:…}` reference. So a provider is configured from the
    UI alone, or entirely from environment references — either source for all
    three principal fields works.

```yaml
providers:
  # Resource key
  - id: azure-sweden
    type: cloud
    region: eu
    protocol: azure
    base_url: https://acme-swc.openai.azure.com/openai/v1
    api_key: ${AZURE_OPENAI_API_KEY}
  # Entra ID service principal
  - id: azure-frankfurt
    type: cloud
    region: eu
    protocol: azure
    base_url: https://acme-gwc.openai.azure.com/openai/v1
    azure_tenant_id: 11111111-2222-3333-4444-555555555555
    azure_client_id: 66666666-7777-8888-9999-000000000000
    azure_client_secret: ${vault:secret/data/einfachllm/azure#client_secret}
```

```yaml
models:
  - name: gpt-4o-eu
    provider: azure-sweden
    upstream_model: gpt-4o-prod   # the deployment name
```

`region` is taken as written: tag a provider `eu` only when the resource
sits in an EU region **and** its deployments are *Standard* (regional) or
*Data Zone EU*. A *Global* deployment may run inference anywhere, and the
gateway cannot see the deployment type. The admin providers probe and the
model picker list the resource's models from `GET /openai/v1/models` with
the same credential.

### Google Vertex AI

`protocol: vertex` serves Google Vertex AI (Gemini, and the Model Garden
models Google lists for its Chat Completions API) through Vertex's
OpenAI-compatible endpoint: the OpenAI wire format under
`…/projects/<project>/locations/<location>/endpoints/openapi`. Chat
completions (buffered and streaming), tool calling and usage metering behave
as on `protocol: openai`; the Messages API and the Responses API reach Vertex
through the gateway's translation to Chat Completions, because Vertex serves
no Responses endpoint. Embeddings are relayed to `…/endpoints/openapi/embeddings`;
Google documents only Chat Completions on this surface, so check that your
embedding model is served there before routing to it. Claude on Vertex is not
served by this endpoint (it speaks the Anthropic body on `rawPredict`). Only
the URL and the credential differ from `openai`:

- **`base_url`** is the project/location root,
  `https://<region>-aiplatform.googleapis.com/v1/projects/<project>/locations/<region>`
  (pick an EU region such as `europe-west4` for EU residency; the `global`
  location on `https://aiplatform.googleapis.com` is not region-bound). The
  gateway appends `/endpoints/openapi` itself; a base that already ends in it
  (the URL Google's samples hand the OpenAI SDK) works too. The loader refuses
  a `base_url` that does not end in `/projects/<project>/locations/<location>`
  — a bare regional host would 404 on every request.
- **`upstream_model`** is the publisher-prefixed Vertex model id, e.g.
  `google/gemini-2.5-pro`.
- **`google_service_account_json`** is the service-account key (JSON with
  `type: service_account` and a non-empty `client_email` and `private_key`). The gateway signs an RS256
  assertion (issuer and subject the service account, audience the key's
  `token_uri`, the `cloud-platform` scope), exchanges it for an OAuth2 access
  token with the JWT-bearer grant, and caches it per provider until five
  minutes before it expires. It mints a fresh token after a key rotation or a
  `401` from Google, and a failed mint is not retried for five seconds so a
  bad key does not hit the token endpoint on every request. The service account
  needs the *Vertex AI User* role on the project/region. `api_key` is never
  used on `vertex`. The whole key is a secret and must be a `${…}` reference —
  the config store refuses a literal credential, and the admin SPA pastes it
  into the credential store (a local secret file, or encrypted in the record
  under `EINFACHLLM_MASTER_KEY`) and stores only the reference. A deployment
  with no credential storage at all must supply it as an env / secret-manager
  reference; there is no application-default-credentials or metadata-server
  fallback on the request path.
- **Health and model list.** Vertex documents no model list on this surface,
  so the provider health check only mints the token: a key Google refuses
  reports `auth_error` (and takes the provider out of routing like any failed
  probe); otherwise the provider is `not_probeable` and left to the circuit
  breaker. The admin model picker lists nothing for a Vertex provider — add
  models by their id.

```yaml
providers:
  - id: gemini-munich
    type: cloud
    region: eu
    protocol: vertex
    base_url: https://europe-west4-aiplatform.googleapis.com/v1/projects/acme/locations/europe-west4
    google_service_account_json: ${local:0123456789abcdef0123456789abcdef}
models:
  - name: gemini-pro
    provider: gemini-munich
    upstream_model: google/gemini-2.5-pro
```

The service-account key is a credential like every other: on the admin API and
SPA it is handed over through a separate `google_service_account_json` body
parameter (never inside the entry), staged into the credential store, and the
published config keeps only its `${local:…}` / `${enc:…}` reference. See
[secrets](secrets.md) for the backends.

## `routing.models` and `routing.aliases`

`models` — a non-empty list of public model → provider mappings (Level 1
routing). `aliases` — optional intent names → ordered targets (Level 2).

`models[]` (`ModelMapping`):

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | str | required | Public model name clients request. Unique. |
| `description` | str \| null | `null` | One line for the catalog — what the model is for. Shown on `/v1/models` and in the admin catalog; never read by routing. |
| `provider` | str | required | A `providers[].id`. |
| `upstream_model` | str | required | The model name sent upstream. |
| `access_groups` | list[str] | `[]` | Named model bundles for team entitlement (see [Model access groups](#model-access-groups-team-entitlement)). A model may be in several; empty = not group-gated. |
| `limit_policy` | str \| null | `null` | Rate policy (a record on the Policies page) applied at the model scope: every request for this public model counts against its `rpm`/`tpm`/`successful_rpm` ceilings, whichever key or team sent it. Unknown names fail validation. |
| `budget_policy` | str \| null | `null` | Budget policy applied at the model scope: the money windows every request for this model spends against. A `lifetime` window is refused here. |
| `input_price` | float ≥ 0 \| null | `null` | `runtime.currency` per 1M input tokens. `null` → that side costs 0. |
| `output_price` | float ≥ 0 \| null | `null` | `runtime.currency` per 1M output tokens. |
| `cached_input_price` | float ≥ 0 \| null | `null` | Per 1M cached prompt tokens (`usage.prompt_tokens_details.cached_tokens`). `null` → `input_price × cache_ratio`. |
| `cache_write_price` | float ≥ 0 \| null | `null` | Per 1M cache-write tokens (Anthropic's `cache_creation_input_tokens`, a subset of the prompt). `null` → the input price, which under-bills Anthropic's 1.25× write premium. |
| `reasoning_output_price` | float ≥ 0 \| null | `null` | Per 1M reasoning tokens (`usage.completion_tokens_details.reasoning_tokens`, a subset of the completion). `null` → the output price. |
| `context_length` | int ≥ 1 \| null | `null` | Context window in tokens, for the catalog and context-aware routing. `null` = unknown, which never rules the target out. |
| `max_output_tokens` | int ≥ 1 \| null | `null` | The largest completion the upstream produces, advertised on `/v1/models` so a client can size `max_tokens`. Metadata only; nothing enforces it. |
| `reference_input_price` | float ≥ 0 \| null | `null` | Cloud-equivalent price for the local-savings estimate. Never used for billing or budgets. |
| `reference_output_price` | float ≥ 0 \| null | `null` | As above, output side. |
| `subscription` | bool | `false` | Marks a flat-rate subscription model: its per-token prices are `0` because billing happens outside the gateway. Informational — the catalog shows it; routing never reads it. |
| `capabilities` | list[`tools`\|`vision`\|`json_schema`\|`reasoning`\|`audio`\|`embeddings`\|`rerank`\|`transcriptions`\|`speech`\|`images`\|`responses`] | `[]` | Optional features this model supports. Empty = **undeclared**, not unsupported. See [Model capabilities](#model-capabilities). |
| `parameter_override` | dict | `{}` | Request params forced for every request served by this entry, e.g. `{temperature: 0.2, top_p: 0.95}`. Merged over the client body — the override wins on conflict; params the client sent but the override doesn't name pass through untouched, except that a forced completion ceiling (`max_tokens`, `max_completion_tokens`, or `max_output_tokens` on a native Responses target) also removes the client's other spellings of it, so the forced figure is the one dispatched and billed. Reserved keys (`model`, `stream`, `messages`, `input`, `query`, `documents`) are rejected at load. On `protocol: anthropic` providers, keys the Messages translation doesn't carry (e.g. `frequency_penalty`) are dropped with a debug log. |
| `parameter_drop` | list[str] | `[]` | Client params removed from every request served by this entry, e.g. `[logit_bias, reasoning_effort]` — the escape hatch for an upstream that 400s on a parameter it does not know (a 4xx is terminal, no fallback). Applied before `parameter_override`, so a key in both is forced, not removed. The same reserved keys are rejected at load. |

`aliases[]` (`Alias`):

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | str | required | Intent name (e.g. `eu-only`). Unique; cannot collide with a model name. |
| `description` | str \| null | `null` | As on a model entry: a catalog note. |
| `targets` | list[str \| {model, weight}] | required (≥1) | Model names, in config order. A plain string equals `{model: <name>, weight: 1}`. All must exist. |
| `routing` | `round_robin` \| `priority` \| `weighted` \| `least_busy` \| `cost` \| `latency` | `round_robin` | How eligible targets are ordered per request (see below). Non-default `weight`s require `routing: weighted`. |
| `limit_policy` | str \| null | `null` | Limit policy (a record on the Policies page) applied at the model scope **for this alias name**: every request dispatched as the alias counts against its ceilings, whichever key or team sent it — a cap on the alias, not on its targets. Unknown names fail validation. |
| `budget_policy` | str \| null | `null` | Budget policy applied at the model scope for this alias name. A `lifetime` window is refused here. |
| `policy.fallback` | bool | `false` | If true, all eligible targets are tried in order (load-balanced + failover); if false, only the first. |
| `policy.local_first` | bool | `false` | Prefer `type: local` providers; cloud targets serve only as overflow (see below). |
| `policy.session_affinity` | bool | `false` | Pin a conversation to one target by hashing its session id, so the provider's prompt cache keeps hitting. See [Session affinity](#session-affinity). |

Prices on an alias are inherited from whichever target serves the request.

### Routing strategies (`routing`)

For a task-oriented guide with examples, see [routing.md](routing.md).

`routing` decides how the region-eligible targets are ordered on each request;
`policy.fallback` still decides whether targets beyond the first are tried on
failure.

- `round_robin` (default) — rotates the eligible list per request to spread
  load; identical to the behavior before `routing` existed.
- `priority` — strict config order, never rotated: target N+1 serves only when
  target N is skipped (breaker open, at capacity) or fails.
- `weighted` — each request draws the leading target with probability
  proportional to its `weight` (integer ratios — `80`/`20` and `4`/`1` are
  equivalent); the remaining targets form a weighted fallback order. With
  `fallback: false` the draw still applies: a traffic split without failover.
- `least_busy` — fewest in-flight requests first (counted per pod). Where
  `round_robin` spreads requests evenly regardless of how long each one takes,
  this follows actual occupancy — the better fit for a pool of comparable local
  runners handling requests of very unequal length.
- `cost` — cheapest first, ranked by the target's `input_price + output_price`
  from its `routing.models` entry. The ranking is per target, not per request, so the whole
  fallback order stays stable and reviewable. An unpriced **local** target sorts
  as free (it runs on hardware you already pay for); an unpriced **cloud**
  target sorts last, since unknown cloud spend is not a bet a cost strategy
  should place.
- `latency` — fastest first, by observed time-to-first-byte. Targets with no
  usable measurement **lead**, keeping config order among themselves: unknown is
  not slow, and ranking an unmeasured target last would keep traffic away from
  it so it could never acquire a measurement. The estimate goes stale after a
  spell of no traffic, which returns a demoted target to the front to be
  re-measured — a provider that has since got faster is discovered rather than
  written off on an old reading.

  Use it only for targets you are genuinely indifferent between: the **same**
  model on two local machines, or on two clouds. Ranking targets of *different*
  quality by speed just picks the smallest model every time, which `priority`
  says more plainly. Ranking local against cloud picks the cloud every time —
  datacenter GPUs beat a workstation — which is exactly what `local_first`
  exists to prevent, so combine the two rather than choosing between them:

  ```yaml
  aliases:
    - name: qwen
      routing: latency          # which local machine leads
      targets: [qwen-mac, qwen-workstation, qwen-openrouter]
      policy:
        local_first: true       # cloud stays overflow
        fallback: true
  ```

  Read as: whichever local box is answering faster right now takes the request;
  the cloud serves only when every local one is saturated, broken or parked.

`weighted`, `least_busy`, `cost` and `latency` *select* a leading target, so they
apply with `fallback: false` too (one candidate, but the chosen one).
`round_robin`'s rotation only means something across a fallback list, so with
`fallback: false` it stays on the first eligible target.

```yaml
aliases:
  - name: canary
    routing: weighted
    targets:
      - { model: prod-model, weight: 95 }
      - { model: new-model, weight: 5 }
    policy:
      fallback: true
```

### Local-first / cloud-overflow (`local_first`)

With `local_first: true` (and `fallback: true`), candidates are ordered
local-tier first: `type: local` providers lead (load-spread among themselves),
cloud targets follow as an overflow list, ordered by the alias's `routing`
strategy without its round-robin rotation. A cloud target only
serves when every local candidate is skipped — because its `max_concurrency`
is saturated, its circuit breaker is open, it is parked after a 429, or it
failed.

`routing` applies *within* each tier, so `local_first` outranks it: with
`local_first: true` and `routing: cost`, the local tier is ordered cheapest-first
and still leads the cloud tier, however cheap a cloud target is.

For **capacity-based** overflow the local provider must set `max_concurrency`
(the number of requests your GPU serves in parallel); without it, local is only
skipped on failure. Two complementary knobs bound how long requests wait for a
busy GPU before spilling:

- a provider-scope limit policy (a policy record named by the provider's
  `limit_policy`, `rpm`/`tpm`) caps the local provider's per-minute throughput;
- `routing.resilience.first_byte_timeout_seconds` spills when the local runtime's queue
  delays the first response byte beyond the deadline — set the provider's own
  `first_byte_timeout_seconds` instead when a slow cold-start means the local
  runner needs a looser deadline than your cloud targets.

Sovereignty is unaffected: overflow to a provider still requires its region
to be open to the caller's organization.

### Upstream rate limits (429)

A `429` from a provider means *that provider* is over its own quota — the
request itself is fine. So it is never returned to the client while another
target could serve it:

- the request advances to the next eligible target, exactly like a `5xx`;
- the 429'd provider is **parked** out of rotation for
  `routing.resilience.provider_cooldown.seconds`, or for its `Retry-After` hint
  when that is shorter (a longer hint is clamped to the setting, so a buggy
  upstream cannot take a provider out for an hour);
- parking is *not* a circuit-breaker failure. A throttled provider is healthy,
  and returns as soon as its park expires rather than serving a breaker
  cooldown it never earned;
- the same target is not retried in place, whatever
  `routing.resilience.retries.per_target` says — it just told you it has no
  quota.

When every candidate is parked or 429s, the client gets a `429` of its own with
`Retry-After` set to the *shortest* remaining park — when the first target frees
up. `408` and `409` are transient too (the set the official OpenAI SDK retries)
but never park the provider: they say nothing about quota, so they retry in
place and then fall back (once the retries are spent, the target still counts
that as one transient failure for its circuit breaker, like a `5xx`). Every
other `4xx` stays terminal on the first target.

With `routing.resilience.redis.url` configured, parks and breaker opens are
also **shared across pods**: a pod that discovers a throttled provider publishes
the cooldown, and peers pick it up within
`routing.resilience.provider_cooldown.sync_seconds`
instead of each rediscovering it. Redis stays off the request path — pods poll
on a fixed interval, and admission is always a local check. An unreachable Redis
degrades to per-pod cooldowns (logged), never an outage. The cooldown channel is
opened once at boot: a Redis that is down when the gateway starts keeps cooldown
sharing off until the process restarts (the rate-limit bucket store itself
reconnects on its own).

### Model capabilities

A model without tool support does not reject a `tools` array — it answers in
prose, or writes a plausible-looking call into the message text. Nothing errors,
so the gateway records a success and the agent gets an unusable answer. That
makes `local_first` plus a tool-using agent a downgrade nobody is told about,
which is what `capabilities` is for:

```yaml
models:
  - name: local-small
    provider: ollama
    upstream_model: qwen3.6
    capabilities: []              # declared: supports none of the below
  - name: cloud-big
    provider: mistral
    upstream_model: mistral-large
    capabilities: [tools, vision, json_schema]
```

The gateway reads what each request needs — a non-empty `tools` array, an image
part in the content, a `response_format` of type `json_schema` — and demotes
targets that declare capabilities but lack one of them. Plain `json_object` is
near-universal and deliberately not gated.

`embeddings`, `rerank`, `transcriptions`, `speech` and `images` work the other
way round, because a chat model cannot answer those endpoints at all:
`/v1/embeddings`, `/v1/rerank`, `/v1/audio/transcriptions`,
`/v1/audio/speech` and `/v1/images/generations` skip a target that declares
capabilities without theirs, exactly as they skip an Anthropic-protocol target,
and answer `404 model does not support …` when none is left. An entry with no
`capabilities` stays reachable.
`reasoning` and `audio` are catalog metadata (`/v1/models`) — nothing routes
on them yet.

`responses` is the one entry that changes a wire choice rather than gating a
feature: it tells the gateway this OpenAI-protocol model answers
`/v1/responses` **natively**. Without it a model that declares any other
capability is reached through the Responses ↔ Chat translation (which cannot
serve `previous_response_id`, reasoning items or built-in tools); with it the
request body is forwarded as sent. Leaving `capabilities` empty reaches the
endpoint natively as well, but says nothing else about the model — which is
exactly what `responses` lets you avoid:

```yaml
- name: gpt-on-azure
  provider: azure
  upstream_model: gpt-5-mini
  capabilities: [tools, responses]   # native /v1/responses, chat tool demotion kept
```

The chat demotion still reads the other entries: a request needing `tools`
prefers a target that declares `tools`, and the `responses` entry itself is
never what a chat request is ranked on.

Declaring `responses` does, however, make the list **declared**. A model that
goes from `[]` to `[responses]` stops being "undeclared, never demoted": it is
demoted for every `tools`, vision or `json_schema` request, and
`/v1/embeddings`, `/v1/rerank`, `/v1/audio/transcriptions`,
`/v1/audio/speech` and `/v1/images/generations` start skipping it. List
everything the model supports alongside `responses`, not `responses` alone.

`responses` only has an effect on an OpenAI-protocol provider; an
Anthropic-protocol or Vertex target is always reached through the translation
(Vertex's OpenAI-compatible surface has no Responses endpoint). Like the
other entries, it appears in the model's `capabilities` on `/v1/models`.

Two rules keep this from doing harm of its own:

- **Empty means undeclared, not unsupported.** A model with no `capabilities`
  is never demoted, so adding the field to the schema cannot reroute a config
  that never opted in. The guarantee exists only where you wrote one down.
- **Demote, never drop.** A target that looks unable is still tried once
  everything else has failed, so a stale declaration costs quality rather than
  availability. Among demoted targets the one missing the least leads.

### Session affinity

Providers cache the *prefix* of a prompt and bill repeats of it cheaper, and an
agent conversation is exactly a growing shared prefix — but that cache lives
inside one provider. The default `round_robin` therefore throws the discount
away on every alternate turn. `policy.session_affinity: true` picks the leading
target by hashing the request's session id (`runtime.headers.session`), so a
conversation stays put.

Only the leader is pinned: the tier is rotated so the hashed target leads and
the rest keep their relative order, so a pinned provider that is full, broken or
parked still fails over and the session simply lands elsewhere. A pinned
provider that is merely slow (over its `degraded_after_seconds`) keeps the
session: it still holds the conversation's cache, and the demotion applies to
the rest of the list only (a pinned target that cannot hold the request's
context or lacks a capability it needs is still demoted). Requests with no
session header fall back to the alias's routing strategy. The hash (BLAKE2b of
the session id, nothing pod-local) is stable across processes and restarts, so
every pod pins a given session to the same target.

### Provider health

A provider is skipped when any of these holds; the router moves to the next
candidate rather than failing the request:

- **Consecutive failures.** `routing.resilience.circuit_breaker.failures` transport errors, 5xx and
  the retryable `408`/`409` in a row open the breaker for
  `routing.resilience.circuit_breaker.cooldown_seconds`, after which one trial request decides
  whether it closes again.
- **Error rate.** `routing.resilience.circuit_breaker.error_ratio` catches what the counter above
  cannot: a provider that fails every *other* request never builds a run, so
  each success resets the count and a half-broken provider keeps taking traffic
  forever. Set e.g. `0.5` to trip at a 50% failure rate over
  `routing.resilience.circuit_breaker.window_seconds`. `routing.resilience.circuit_breaker.failures` doubles as the
  evidence floor — the ratio cannot trip until that many failures are in the
  window, so one early failure never opens the breaker on a 1-of-1 sample.
- **Rate-limit park.** A 429; see [above](#upstream-rate-limits-429).
- **Concurrency.** The provider is at its `max_concurrency`.
- **A failed health check.** With `health_check.interval_seconds` set, every
  pod calls each provider's `/v1/models` with the provider's credential on
  that interval (the same probe `GET /admin/api/providers/health` runs on
  demand). A provider that is unreachable, answers an error, or refuses the
  credential is skipped until a later check passes — so a dead or misconfigured
  provider is found before a user's request pays for it, where the breaker
  above only learns from failures it has already served. Per pod, like the
  breaker: each replica reaches its own verdict. A provider the probe cannot
  judge (Bedrock has no list endpoint on the runtime host) is left to the
  breaker.

Separately, `degraded_after_seconds` **demotes** (rather than skips) a provider
whose recent time-to-first-byte is over the bound. `max_concurrency` answers
"how many at once" but not "how long will this take", and a saturated GPU serves
each of its concurrent requests proportionally slower — so a free slot is no
promise of a timely answer. `first_byte_timeout_seconds` does catch that, but
only by making the request wait out the whole timeout first; this acts on what
the provider has been doing over its last few requests, which costs the request
that benefits nothing. If every target is slow the least-slow one leads and the
request is still served. The estimate needs a few samples before it bites and is
discarded after a minute of silence, so a demoted provider is probed again
rather than written off on measurements it has had no chance to disprove.

The same measurement backs `routing: latency` (above). The two answer different
questions and compose: the threshold is *"is this target still acceptable?"* —
the right shape for local-vs-cloud, where you are trading money for latency and
want to choose where the line sits — while the strategy is *"which of these
equals is quickest?"*, for targets you have no preference between.

A request counts as *successful* only once its response has been relayed in
full — not when the upstream returns 2xx headers. A provider that reliably
breaks mid-stream is therefore caught, where a status-code-only check would rate
it perfectly healthy. A client disconnecting is not counted against the
provider.

Two things deliberately do **not** close an open breaker: a request that was
dispatched before it opened and only lands afterwards (a provider's own backlog
must not reopen its gate), and a 429 (that is a park, not a failure).

### Request pacing

- `routing.resilience.retries.backoff_base_seconds` grows exponentially per attempt and is
  **jittered** — each pod waits a random duration between half and all of the
  computed backoff. The exponent spreads one client's retries over time; the
  jitter spreads different pods' retries across each other, so a recovering
  provider is not knocked over by every replica retrying in the same instant.
- `request_deadline_seconds` bounds the whole walk. Without it the worst case is
  `candidates x (retries + 1) x (timeout + backoff)` — long enough that the
  client has given up while the gateway still holds a provider slot for it. The
  budget is checked before each new target and each retry, and never interrupts
  a response already being relayed; exhausting it returns `504`.

### Context windows

When a model entry records a `context_length`, targets whose window
cannot hold the request are moved to the **back** of the candidate list rather
than tried first — so a large prompt reaches the big-window target in the alias
instead of collecting a 400 from the small one ahead of it.

It is a demotion, never a filter. The request size is estimated (`chars / 4`, no
tokenizer — vendoring one would mean a runtime model download) and the windows
are hand-maintained, so neither is solid enough to refuse a request: a demoted
target is still tried if everything ahead of it fails. Targets with no recorded
window count as fitting. The worst case is exactly the behavior without the
feature, never worse.

The size counted is the prompt (on a Responses or embeddings request also
`instructions` and `input`) plus the completion ceiling the client named —
`max_completion_tokens`, `max_tokens` or `max_output_tokens`, whichever it set.
No completion size is assumed otherwise, since a guess would rule out models
over a request that might well have fit.

### Model access groups (team entitlement)

Which models a team may use is a **grant on the team**, expressed with reusable
named bundles (like LiteLLM's model access groups). Tag models into groups with
`access_groups`, then grant a team those groups (or concrete names) via the
team's `allowed_models`:

```yaml
# einfachllm.yaml -> routing
models:
  - name: gpt-4o
    provider: azure-openai
    upstream_model: gpt-4o
    access_groups: [premium]
  - name: llama3-local
    provider: ollama
    upstream_model: llama3.1:8b
    access_groups: [beta]          # experimental — granted only to opt-in teams

# einfachllm.yaml -> tenancy
teams:
  - id: platform
    org: acme
    name: Platform
    allowed_models: [premium, beta]   # groups expand to their members
  - id: interns
    org: acme
    name: Interns
    allowed_models: [beta]            # only the beta group
  - id: research
    org: acme
    name: Research
    # no allowed_models → all models (global default)
```

- **Empty `allowed_models`** = the team may use every model (the default, so
  existing configs are unchanged). A model in no group is reachable by any such
  team.
- **`allowed_models` entries** are group names, model names, or alias names. A
  group name expands to every model tagged with it. An entry that matches
  neither a configured group nor a public name grants nothing, so a list made
  only of dangling names denies every model; the admin API rejects such an
  entry when the team is written (422), while the seed and a reload only report
  it as a dangling-reference warning.
- The three tiers in one mechanism: a **global** model = left ungated (or a
  group every team is granted); a **team-specific** model = a group granted to
  select teams; an **experimental** model = a group granted only to opt-in teams.
- This composes with the per-key allowlist as a two-layer gate: the team grant
  is the ceiling, and a key's `allowed_models` narrows within it. A request for
  a model the team isn't granted returns **403** `model_not_allowed`, and
  `/v1/models` lists only what the team (∩ key) may use.

## `tenancy` (seed only)

**The database owns tenancy.** Organizations, teams, users, memberships and
team policy knobs are authored through the admin API / SPA and served to the
request path from the database (a change reaches every pod through
`pg_notify("tenancy.changed")`; the key and principal cache TTLs are the
backstop).
The `tenancy` section is optional and imported exactly once into an **empty** DB
(first boot / new cluster); afterwards it is ignored and a reload never
touches tenancy. For GitOps deployments this removes the split-brain: the
config directory carries routing + policy *definitions* (reviewed diffs),
while people and teams live in Postgres — which must therefore be backed up
as access-control state, not just billing data.

Edit live orgs, teams, users and memberships on the Organizations, Teams and
Users pages, the AI Act use-case fields below included. Writing the `tenancy`
section through the config API is refused with a 409.

Want tenancy managed declaratively past the first boot — e.g. from Git, without
a Terraform provider? `einfachllm admin tenancy-sync --file desired.yaml`
reconciles live orgs/teams/users/memberships (and agents) against a file in this exact
shape, on every run: it creates and updates but never deletes. Use
`--dir config` instead to reconcile the `tenancy` section together with the optional
per-team files below. The Helm chart
wires it as a `post-install,post-upgrade` hook Job
(`tenancySync.enabled`/`tenancySync.desiredState`) — see
[deploy-kubernetes.md](deploy-kubernetes.md#tenancy-sync-orgsteamsusers-without-terraform).

### Seed format

The org → team → user structure, imported into Postgres on first boot. Keys
(runtime, in Postgres) reference these.

`organizations` (non-empty list):

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | str | required | Unique. |
| `name` | str | required | |
| `allowed_regions` | list \| null | `null` | **Org ceiling**: the regions (`local` \| `eu` \| `north_america` \| `south_america` \| `asia` \| `oceania` \| `africa`) its providers, MCP servers and agents may run in, replacing `governance.open_regions` for everyone in the org. `null` follows that default unless the retired `allow_non_eu: true` is also set (which seeds every region); an explicit `allowed_regions` list takes precedence over `allow_non_eu`. A key or team cannot widen it. |
| `limit_policy` | string \| null | `null` | Rate policy (Policies page) applied at the **org** scope. |
| `budget_policy` | string \| null | `null` | Budget policy (Policies page): the org's money windows, in `runtime.currency`. `null` = unlimited. The retired `budget_limit` is refused with a message naming this field. |

`teams`:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | str | required | Unique. |
| `org` | str | required | An `organizations[].id`. |
| `name` | str | required | |
| `limit_policy` | string \| null | `null` | Rate policy (Policies page) applied at the **team** scope: every request from the team's keys counts against its `rpm`/`tpm`/`successful_rpm` ceilings. `null` = none. |
| `budget_policy` | string \| null | `null` | Budget policy (Policies page): the team's own money windows. `null` = none. |
| `guardrail_policy` | string \| null | `null` | A policy name from `governance.guardrails.policies`; overrides `governance.guardrails.default` for this team's requests. A policy with an empty `steps` list is an explicit opt-out. |
| `member_budget_policy` | string \| null | `null` | Budget policy applied **per member**: each member's aggregate spend across **all their keys in this team**. `null` = the `member_budget` default applies; `unlimited` opts this team's members out of it. The retired `member_budget` / `member_budget_period` are refused with a message naming this field. |
| `member_limit_policy` | string \| null | `null` | Rate policy (Policies page), applied **per member** of this team. `null` = the member default applies; `unlimited` opts this team's members out of that default. |
| `allowed_models` | list[str] | `[]` | Models this team may use — access-group names and/or concrete public names (model or alias). Empty = all (see [Model access groups](#model-access-groups-team-entitlement)). |
| `use_case` | string \| null | `null` | AI Act use-case label; carried on the team's inference-audit rows (see [compliance.md](compliance.md)). |
| `risk_class` | `high` \| `limited` \| `minimal` \| null | `null` | AI Act risk class; carried on the team's inference-audit rows. |
| `annex_iii` | bool | `false` | Marks the use case as EU AI Act Annex III. |
| `owner` | string \| null | `null` | Free-text owner of the use case. |
| `contact` | string \| null | `null` | Contact for the use case. |
| `audit_content` | bool | `false` | Store prompt/response content for this team's requests in the inference audit (opt-in; see [compliance.md](compliance.md)). |
| `allow_content_export_langfuse` | bool | `false` | Let captured content of this team go to Langfuse when `observability.exporters.langfuse.include_content` is on ([observability.md](observability.md#langfuse)). |

`users`:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | str | required | Unique. |
| `org` | str | required | An `organizations[].id`. |
| `type` | `human` \| `service` | `human` | A `service` user models an app/agent. |
| `role` | role name | `member` | The user's **base** role: builtin (`admin`, `member`, `team_admin`, `finops`, `auditor`) or a `access.custom_roles` name (see below). Applies in every team that names no role of its own. |
| `email` | email \| null | `null` | Required for `human` users; optional for `service`. |
| `teams` | list[str \| {id, role}] | `[]` | Team ids (multi-team membership; must belong to the user's org). A `{id, role}` entry gives the user a different role inside that one team — see below. |
| `agent` | object \| null | `null` | Marks a `service` user as an [agent](api.md#agents); see below. |

#### Agents

A `service` user with an `agent` block is an agent: a named identity with a
human owner who answers for it (agent identity, Stage A; delegation, Stage B).

```yaml
users:
  - id: alice
    org: acme
    type: human
    email: alice@acme.example
    teams: [support]
  - id: support-bot
    org: acme
    type: service
    teams: [support-bot]
    agent:
      owner: alice                # required
      a2a_agent: support          # optional: the A2A agent it is reachable as
      description: Answers support tickets
      delegation_teams: [support] # whose members may delegate to it (Stage B)
```

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `owner` | str | required | A `human` user **of this file**, in the agent's org. |
| `a2a_agent` | str \| null | `null` | A configured A2A agent id; each A2A agent is linked to at most one agent. |
| `description` | str \| null | `null` | Free text, at most 1000 characters. |
| `delegation_teams` | list[str] | `[]` | Teams of this file, in the agent's org, whose members may delegate to it ([delegation.md](delegation.md)). Empty = nobody. |
| `chain_only` | bool | `false` | The agent acts only within an agent chain, its rights narrowed by it ([agent-chains.md](agent-chains.md#chain-only-agents)). |

The first boot creates the agent with the user. `tenancy-sync` creates it
too, marks an existing service user as an agent, and brings owner, link,
description, delegation teams and `chain_only` to the file, clearing the optional fields the
block leaves out. A user **without** an `agent` block keeps whatever agent mark
it has: the sync never unmarks (`PATCH /admin/api/users/{id}` with
`"agent": false` does). The agent's keys, including a workload binding or a
delegation client, are not part of the file; issue them through the admin API
or `PUT /admin/api/agents/{id}`. On a sync the gateway also checks what the
file cannot: the owner must be enabled and the A2A agent configured (a 422
stops the sync). The first boot stores the link as written, like a link to an
A2A agent removed later.

#### A different role per team

A user is often a lead in one team and an ordinary member in another. Write the
membership as `{id, role}` instead of a bare team id:

```yaml
users:
  - id: ivan
    org: acme
    type: human
    email: ivan@acme.example
    role: member               # base role: applies everywhere below
    teams:
      - id: platform
        role: team_admin       # …except here, where he runs the team
      - research               # bare id = the base role applies
```

Ivan now administers every key in `platform` while still seeing only his own
keys in `research`. A per-team role **replaces** the base role inside that team;
teams without their own role keep using the base role. The base role's
`all`-scoped grants stay global, and its `own`-scoped grants stay personal —
a per-team role never strips what is not team-relative.

That replacement is what makes a local demotion possible: a user whose base role
is `team_admin` can be added to another team as `member`, and is an ordinary
member there — not a team admin. Without a per-team role the base role applies
as before, so existing memberships are unchanged.

Three rules govern a per-team role, enforced at config load (and, for roles
assigned through the admin API, at write time):

- A role granting an `own`-scoped permission (e.g. `member`) **can**
  be used per team: `own` means "your own rows" — personal authority that
  leaks nothing about other members, and the only way a demoted team lead keeps
  their own keys. Carried by a per-team role it covers your own rows **in that
  team only**; it does not follow you into teams whose role does not grant it.
  Only the base role's `own` grants apply in every team.
- A role granting a permission **no endpoint filters by team** cannot be used
  per team: `config:write`, `reload:write`, `tenancy:write`,
  `policies:write` and `providers:read`. Authorization checks that a permission
  is *held*; the scope is applied afterwards by whichever endpoint filters its
  own rows, so a permission with no team filter is enforced gateway-wide however
  narrowly it was granted. This rules out `admin` as a per-team role — assign
  it as the base role. `catalog:read` and `playground:use` are the deliberate
  exceptions: global, read-only, and carrying no tenant data.
- A grant of `all` inside a per-team role is narrowed to `team` (the two
  read-only globals excepted).

No caller may assign a membership that confers more team authority than they
themselves hold in that team — otherwise "manage my team's membership" would
include handing themselves, or a service user whose credential they hold, a
wider role. With an override role, its `team`-scoped grants count, and so does
any `own` grant or read-only global of it that the target's base role does not
already hold at least as widely — personal key rights a base role like
`auditor` lacks are new authority too. Without an override, the target's base
role applies there and only its `team`-scoped grants count: its `own` and `all`
grants are the user's already. So a caller without `keys:write` can demote a
`team_admin` to `member` in a team, but cannot make an `auditor` a `member`.
The rule applies to every principal, with no exemption: an `admin` and the
master key hold every permission, so they pass it without noticing, while a
**scoped operator token** must actually hold what it hands out. A token
carrying only `users:write` can add and remove members and may assign `member`
(a demotion), but cannot assign `team_admin`, because that would confer
`keys:write` — a permission operator tokens are denied outright (see
[admin-auth.md](admin-auth.md)) precisely so a token cannot widen its own
authority. Minting or rotating an API key is checked the same way against the
key's user, because a key logs in as that user with their whole role.

The same applies to SSO: a team's `sso_groups` entry carries a per-team role,
so it applies inside that team only. A user's base role under SSO is always
the `default_role`. Mappings are team records
([sso.md](sso.md#group-mappings-on-the-team)), not configuration.

### One governance file per team (`teams/<id>.yaml`)

Optional, and off unless you create the directory. `config/teams/<team-id>.yaml`
holds one team's **whole** governance — its limits, policies, model entitlement,
AI Act use-case fields and (see the caveat below) its members — instead of
spreading them across the `tenancy` section's `teams:` and `users:` lists. Per-team
files diff and review cleanly and stop every team's change from touching one
shared blob.

Both forms are read and merged. A team id may appear in only one of them;
a duplicate is a load error naming both files. The filename stem must equal
`id`, so the directory stays greppable. Organizations are **not** declared here
— a team references one, and the `tenancy` section must exist to define it.

```yaml
# config/teams/usecase.yaml
id: usecase                     # must match the filename
org: einfachllm
name: Use Case Team

budget_policy: budget-50-lifetime          # -> a budget policy: the team's money windows
member_budget_policy: budget-5-calendar_month  # -> every member's windows
limit_policy: standard          # -> a rate policy (Policies page): rpm, tpm, …
guardrail_policy: pii-redact    # -> governance.guardrails.policies
allowed_models: [eu-only]

use_case: CV screening assistant
risk_class: high
annex_iii: true
owner: Compliance
contact: compliance@einfachllm.example
audit_content: true

members:                        # see "Members and SSO" below
  - id: cv-screener-agent
    type: service
  - id: bob
    type: human
    email: bob@einfachllm.example
    role: team_admin            # role inside THIS team
```

Every field above the `members:` block is exactly a `teams:` entry, written
flat. `members` entries take `id`, `type`, `email` and `role`:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | str | required | The user id. |
| `type` | `human` \| `service` | `human` | A `human` member must have an `email`. |
| `email` | email \| null | `null` | Required for `human`, optional for `service`. |
| `role` | role name \| null | `null` | The role **inside this team** — not a base role. `null` = the user's base role applies here. |

The membership edge is simply inverted: a team file says "these users are in
me", the `tenancy` section's `users:` says "I am in these teams". Both produce the same
rows. A user may appear in several team files (memberships union) and may also
be listed under `tenancy` — where their **base** role and identity live. A
member declared only in team files keeps the least-privileged default base role
(`member`); the files disagreeing about someone's `type` or `email` is a load
error naming both.

#### Members and SSO

`members:` is for deployments that never connect an IdP. With an `sso:` block
configured, OIDC and SCIM provision the users and rebuild their memberships
from the teams' `sso_groups` on **every login**, so anything a team file said
about members would be undone at the next sign-in. `einfachllm admin tenancy-sync`
therefore skips `members:` entirely while SSO is configured (it probes
`/admin/setup-status`) and reconciles only the team's governance fields. Users
already provisioned by an IdP are skipped regardless, by provenance.

One door is deliberately left open: the **first-boot seed** into an empty DB
imports `members:` even when SSO is configured, exactly as it already imports
the `tenancy` section's `users:`. On a fresh SSO cluster that leaves local rows the
IdP did not create — useful as break-glass access, surprising otherwise. Ship
team files without `members:` on an SSO deployment, or remove the rows once the
first IdP login has happened.

#### Applying them

Both consumers read the merged result, so there is one format and no special
case:

```bash
einfachllm admin config-validate --dir config    # schema + cross-references, no gateway
einfachllm admin tenancy-sync --dir config       # reconcile tenancy + teams/ into the DB
```

The first boot against an **empty** DB seeds from the same merged view.
Afterwards `tenancy-sync` is the way in — it creates and updates, never deletes.

## `runtime`, `governance`, `access`, `observability`

Gateway-wide settings. Every field is optional. Paths match `einfachllm.yaml`
and the live `metadata.json` document (the legacy flat `settings.yaml` names are
mapped in `rust/dataplane/core/src/config/layout.rs`).

| You want to change | Go to |
| --- | --- |
| Currency, attribution headers, caches, mail relay, stored responses | [Runtime settings](#runtime-settings) |
| Timeouts, retries, circuit breaker, Redis, body size | [Routing settings](#routing-settings) |
| Open regions, guardrails, budget holds | [Governance settings](#governance-settings) |
| Login, SSO, SCIM, passkeys, invites, key lifetime, roles | [Access settings](#access-settings) |
| Audit, metrics, tracing, alerts, retention, exports | [Observability settings](#observability-settings) |

A change applies on reload unless the note says **restart-only**; the reload
answer lists what still waits for a restart
([operations.md](operations.md#hot-reload-vs-restart)).

### Runtime settings

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `runtime.currency` | str | `EUR` | Money unit the model prices and the spend figures are expressed in. Display only — no conversion; the gateway only multiplies tokens by the configured per-1M prices. |
| `runtime.headers.end_user` | str | `X-EinfachLLM-End-User` | Header carrying an end-user id (log tag). |
| `runtime.headers.agent` | str | `X-EinfachLLM-Agent` | Header carrying an agent name (log tag). Absent, the tag is inferred from Codex's `originator` header or a known coding agent's `User-Agent` product (see [api.md](api.md)). |
| `runtime.headers.session` | str | `X-EinfachLLM-Session` | Header carrying a session/conversation id (log tag, and the `session_affinity` key). Absent, it is inferred (see below the table). |
| `runtime.caches.key_ttl_seconds` | float `0..=31536000` | `30.0` | In-process key-cache TTL; `0` disables caching. |
| `runtime.caches.admin_principal_ttl_seconds` | float `0..=31536000` | `30.0` | Per-pod TTL for resolved admin principals (user roles/teams, master revocation instant); bounds how stale a role/team change or revocation can be on a pod that did not serve it. `0` re-resolves every admin request. |
| `runtime.caches.budget_spend_ttl_seconds` | float `0..=31536000` | `5.0` | Per-pod TTL (0 to 1 year) for cached budget spend reads (with singleflight coalescing, flush-delta continuity, and local in-flight holds layered on top). `0` disables TTL caching and queries the DB live on every request; reduce any legacy values above `31536000` before upgrading. Applies on reload. |
| `runtime.caches.mcp_tools_ttl_seconds` | float ≥ 0 | `30.0` | Per-pod TTL for the MCP `tools/list` cache; `0` re-queries every list. |
| `runtime.caches.a2a_card_ttl_seconds` | float ≥ 0 | `300.0` | Per-pod TTL for the A2A Agent Card cache; `0` re-fetches every read. Longer than the MCP tool cache — a card describes identity and skills, which change rarely. |
| `runtime.caches.tenancy_ttl_seconds` | float ≥ 1 | `30.0` | Accepted for compatibility; no effect. Tenancy changes reach every pod through Postgres notifications, with `key_ttl_seconds` and `admin_principal_ttl_seconds` as the backstop. |
| `runtime.smtp` | block \| absent | absent | The SMTP relay for everything that mails — budget-alert emails and user invites: `host`, `port` (`587`), `starttls` (`true`; STARTTLS only, no implicit TLS on 465), `username`/`password` (both or neither; the password as a `${…}` ref), `from_addr`, `timeout_seconds` (`10.0`). Messages are plain UTF-8 text. Invites read it live (a reload switches it); the alert evaluator picks up a change on restart. |
| `runtime.responses_state.enabled` | bool | `false` | Store Responses API conversations in the gateway's database, so `previous_response_id` also works on models without a native Responses API. Stores content: see [stateful-responses.md](stateful-responses.md). |
| `runtime.responses_state.ttl_seconds` | int 1–2592000 | `86400` | How long a stored response is kept. |
| `runtime.http.max_keepalive_connections` | int ≥ 0 | `100` | Idle upstream connections kept open for reuse across requests. Restart-only. |
| `runtime.http.keepalive_expiry_seconds` | float `0..=31536000` | `30.0` | How long an idle keepalive connection survives before it is closed; keep below the provider's/LB's idle timeout. Restart-only. |
| `runtime.http.max_connections` | int ≥ 1 | `1000` | Accepted for compatibility; no effect (concurrency is bounded per provider via `max_concurrency`). Still flagged restart-required on reload. |

**Session tag without the header.** The gateway then reads the session header
the agent sends itself: Codex's `session_id`, OpenCode's
`x-session-id`/`x-session-affinity`, Kilo Code's `x-kilo-session`, OpenCode Go's
`x-opencode-session`, DeepSeek Harness's `x-deepseek-harness-session-id`. Next
comes the session id in Claude Code's Anthropic `metadata.user_id` (its
`session_id` field, or `session_<id>` from older versions), and last
the body's top-level `prompt_cache_key`. Session-less traffic from a known agent
appears in the sessions views as a labeled per-agent bucket (`untagged: true`),
never as a session id.

The three attribution headers are **log tags**: they never decide who a caller
is or what it may reach. The session tag has two more uses: it is the
[session affinity](#session-affinity) key, and a `session` budget window counts
by it ([budgets-and-rate-limits.md](budgets-and-rate-limits.md#session-budgets)).

### Routing settings

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `routing.upstream_model_check` | `warn` \| `off` | `warn` | Compare the response's `model` field to the dispatched upstream model on OpenAI-protocol chat. On divergence (e.g. LM Studio silently serving whatever model is loaded): log warning + audit event `upstream.model_mismatch`. Case-insensitive; versioned variants across a separator (`gpt-4o` → `gpt-4o-2024-05-13`, `llama3` → `llama3:latest`) are not flagged. Never blocks or alters the response. |
| `routing.cache_ratio` | 0 ≤ float ≤ 1 | `1.0` | Gateway-wide cache discount, used when neither the model (`cached_input_price`) nor the provider (`cache_ratio`) sets one: cached prompt tokens bill at `input_price × cache_ratio`. |
| `routing.resilience.max_request_body_bytes` | int ≥ 1 | `10485760` (10 MiB) | Hard cap on the buffered request body; over → 413. |
| `routing.resilience.first_byte_timeout_seconds` | float > 0, ≤ `31536000` \| null | `null` | Global deadline for the upstream's first response byte; a provider's `first_byte_timeout_seconds` overrides it. `null` = no first-byte bound (the request deadline and the HTTP client's own read bound still apply). |
| `routing.resilience.request_deadline_seconds` | float > 0, ≤ `31536000` \| null | `null` | Wall-clock ceiling on one request's walk through the candidate list. `null` = unbounded. |
| `routing.resilience.retries.per_target` | int ≥ 0 | `0` | Extra attempts per target on a transient failure before falling back. |
| `routing.resilience.retries.backoff_base_seconds` | float ≥ 0 | `0.0` | Base for exponential backoff between retries. |
| `routing.resilience.circuit_breaker.failures` | int ≥ 0 | `5` | Consecutive failures before a provider is skipped; `0` disables the breaker. |
| `routing.resilience.circuit_breaker.cooldown_seconds` | float `0..=31536000` | `30.0` | How long a tripped breaker skips a provider before a half-open trial. |
| `routing.resilience.circuit_breaker.error_ratio` | 0 ≤ float ≤ 1 | `0.0` | Second breaker trigger: failure share over the window. `0.0` = off (consecutive failures only). See [Provider health](#provider-health). |
| `routing.resilience.circuit_breaker.window_seconds` | float > 0, ≤ `31536000` | `60.0` | Window the error ratio is measured over. |
| `routing.resilience.provider_cooldown.seconds` | float `0..=31536000` | `60.0` | How long a provider that answered `429` is skipped, and the ceiling for its `Retry-After` hint (see [Upstream rate limits](#upstream-rate-limits-429)). `0` disables parking. |
| `routing.resilience.provider_cooldown.sync_seconds` | float > 0, ≤ `31536000` | `1.0` | How often each pod pulls peer-discovered provider cooldowns from Redis. Only active with `routing.resilience.redis.url` set. Restart-only. |
| `routing.resilience.health_check.interval_seconds` | float > 0, ≤ `31536000` \| null | `null` | Active provider health: every pod probes each provider's `/v1/models` with its credential on this interval and skips a provider that fails until a probe passes (see [Provider health](#provider-health)). `null` = off. Restart-only. |
| `routing.resilience.redis.url` | str \| absent | absent | Optional Redis URL for exact cross-pod rate limits. Fail-open to per-pod on outage. Restart-only. See [budgets-and-rate-limits.md](budgets-and-rate-limits.md#exact-cross-pod-limits-with-redis-optional). |
| `routing.resilience.redis.timeout_seconds` | float > 0, ≤ `31536000` | `0.25` | Per-operation Redis socket timeout (latched out 5 s when failing). Restart-only. |

### Governance settings

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `governance.open_regions` | list | all openable regions | Regions open to every organization without its own `allowed_regions` (`local`, `eu`, `north_america`, `south_america`, `asia`, `oceania`, `africa` — all seven open by default; narrow to restrict). Editable live on the Settings page. See [Sovereignty model](#sovereignty-model-summary). |
| `governance.guardrails.policies` / `governance.guardrails.default` | map / str \| null | `{}` / `null` | Guardrail policies by name, and the one that applies to teams that name none. See [guardrails.md](guardrails.md). |
| `governance.budget_hold_seconds` | float ≥ 0 | `300` | How long a running request's estimated cost is held against its budgets, so a burst cannot overshoot them. `0` disables holds. |
| `governance.tpm_default_max_completion_tokens` | int ≥ 0 | `1024` | Completion-token estimate used for TPM only when an upstream returns no `usage`. |
| `governance.limit_policies` | map \| `{}` | `{}` | **First-start seed only:** imported once as versioned rate policies (`rpm`, `tpm`, `successful_rpm`); edit live policies on the Policies page ([budgets-and-rate-limits.md](budgets-and-rate-limits.md)). |
| `governance.budget_policies` | map \| `{}` | `{}` | **First-start seed only:** imported once as versioned budget policies (`{windows: [{amount, period}]}`); edit live policies on the Policies page ([budgets-and-rate-limits.md](budgets-and-rate-limits.md)). |
| `governance.defaults` | map \| `{}` | `{}` | **First-start seed only:** global `member` / `member_budget` policy defaults; edit live defaults on the Policies page ([budgets-and-rate-limits.md](budgets-and-rate-limits.md)). |
| `governance.model_rate_limits` | map \| `{}` | `{}` | **First-start seed only:** per-model `total`/`successful` ceilings imported once as limit policies; edit live ceilings on the Policies page ([budgets-and-rate-limits.md](budgets-and-rate-limits.md)). |

### Access settings

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `access.login.password` | bool | `true` | `false` = SSO-only for people: username/password login, passkey login and invite links are refused (403; creating an invite 409, audited `auth.login_method_disabled`) and the login page hides the form. Requires the `access.sso` block. Master-key login has its own switch. Applies on reload. See [admin-auth.md](admin-auth.md#sso-only). |
| `access.login.master_key` | bool | `true` | `false` retires the shared master key as a daily SPA login — per-user passwords/SSO only. The key stays the admin-API Bearer credential. Keeping it on? A master session can enrol TOTP under Security, making the master login itself 2FA. See [admin-auth.md](admin-auth.md). |
| `access.login.session_cookie_secure` | bool | `true` | Session cookies carry `Secure` and responses carry HSTS. Set `false` only for local use over plain HTTP: with `true`, a browser on `http://` does not keep the login. |
| `access.login.model_catalog` | bool | `false` | `true` = the login page presents every served model with its specification (kind, description, region, context window, output limit, capabilities) beside the sign-in form, under a world map of the continents they run in, from the unauthenticated `GET /admin/public/models`. **Public**: anyone who can open the admin URL sees it. Never prices or upstream model names (providers only with `show_providers`), and no key's entitlements narrow it. Applies on reload; also a switch on the Settings page. |
| `access.login.show_providers` | bool | `false` | With `model_catalog` on: also name the provider ids behind each model in the public catalog and place them on the login page's map. Its own opt-in because which vendors a deployment uses is **public** once on. Inert without `model_catalog`. Applies on reload; also a switch on the Settings page. |
| `access.login.api_key` | bool | — | **Retired, ignored.** API keys no longer log into the admin UI (they are `/v1` credentials only); the key is still accepted so an older config loads. |
| `access.admin_ui.hidden_pages` | list of page ids | `[]` | Admin-UI pages left out of the navigation for **everyone** on this instance, e.g. `[orgs, teams, compliance, mcp, hardware]` for a single-user install. Ids: `dashboard`, `performance`, `usage`, `requests`, `sessions`, `hardware`, `mcp`, `playground`, `governance`, `orgs`, `users`, `teams`, `policies`, `audit`, `compliance`, `setup`, `skills`, `config`. `models`, `providers`, `keys` and `settings` cannot be hidden (validation error). **Display only**: a hidden page's URL redirects to the first visible page, but its API keeps its own permission check, and permissions still hide what a role may not use — to take a capability away, change the role. A user whose permitted pages would all be hidden sees them anyway, so hiding never locks anyone out. Applies on reload; also a checklist on the Settings page. |
| `access.sso` | block \| absent | absent | OIDC single sign-on (ADFS 2016+, Keycloak, Okta, …): group→team mappings, JIT user provisioning. See [sso.md](sso.md). |
| `access.scim` | block \| absent | absent | SCIM 2.0 provisioning server (`/scim/v2`): the IdP pushes user create/deactivate; deactivation revokes all the user's keys immediately. Active only with `enabled: true` (default `false`); `token` is a dedicated bearer secret (`${…}` ref, ≥ 16 chars); requires the `access.sso` block. See [scim.md](scim.md). |
| `access.oauth` | block \| absent | absent | The gateway as OAuth server for coding agents (`einfachllm login`): `enabled` (`false`), `issuer` (https, or http on loopback), `access_token_ttl_seconds` (`86400`; 60–604800), `refresh_token_ttl_seconds` (`2592000`; 300–7776000), `device_code_ttl_seconds` (`600`; 60–3600), `allow_dynamic_registration` (`true`). See [sso.md](sso.md). |
| `access.webauthn.rp_id` / `access.webauthn.origin` | str | unset | Passkey relying-party identity; both set = passkey endpoints on. Explicit operator config — never derived from request headers. |
| `access.invites.base_url` | str \| absent | absent | Public origin of this gateway (`https://llm.example.com`, optionally with a path prefix; no query or fragment) that invite links point at — explicit operator config, never derived from request headers. Absent = `POST /admin/api/users/{id}/invite` answers 409. See [admin-auth.md](admin-auth.md#invite-links). |
| `access.invites.ttl_hours` | int 1–720 | `24` | How long a new invite link stays valid. Applies on reload to links minted afterwards. |
| `access.max_key_lifetime_days` | int ≥ 1 \| absent | absent | Maximum lifetime for **newly minted** API keys: a mint without `expires_at` defaults to now + N days; an `expires_at` beyond the cap is rejected (400, never clamped). Applies to every minter incl. the master key; existing keys untouched. The offboarding backstop recommended in [scim.md](scim.md). |
| `access.custom_roles` | map \| `{}` | `{}` | Config-defined roles: name → `{permission: scope}`. See [Custom roles](#custom-roles-accesscustom_roles). |
| `access.workload_identity.issuers` | list | `[]` | Trusted issuers of workload tokens (Kubernetes ServiceAccount tokens): a token one of them signed authenticates as the key bound to its subject. Per issuer: `id`, `issuer` (the exact `iss`), `audience` (required in `aud`), exactly one of `discovery: true`, `jwks_uri` or a static `jwks`, `algorithms` (default `[RS256, ES256]`; asymmetric only), `max_token_lifetime_seconds` (default `86400`, at most 7 days). Key sets are fetched at boot and on reload and refreshed in the background. See [workload-identity.md](workload-identity.md). |
| `access.delegation.header` / `access.delegation.issuers` | string / list | `EinfachLLM-On-Behalf-Of` / `[]` | Stage B: the header that carries a person's access token, and the IdPs trusted for it. An issuer takes the workload issuer fields below plus `user_claim` (default `sub`), the claim holding the person's gateway user id. See [delegation.md](delegation.md). |
| `access.chains.header` / `access.chains.max_depth` / `access.chains.max_lifetime_seconds` | string / int / int | `EinfachLLM-Chain` / `4` / `3600` | Stage C: the header carrying a chain handle across an A2A hop, the deepest chain (1–16) and a chain node's longest life in seconds (60–86400). The header may be neither `Authorization` nor the delegation header. See [agent-chains.md](agent-chains.md). |

### Observability settings

All restart-only except `expose_content_in_admin` and the Langfuse
`include_content` switch.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `observability.audit` | block | keep forever, no feed | Audit-log lifecycle: `retention_days` and `inference_retention_days` (purge at startup + daily; a purge that deleted rows is audited), `redact_patterns` for captured inference content, the opt-in SIEM feed (`syslog` RFC 5424 udp/tcp, `http` JSON POST), and the opt-in `archive` block (scheduled upload to S3-compatible storage; with retention active, rows are never purged before they are archived). Restart-only, except `expose_content_in_admin` (whether the request browser may show captured content): it is read per request and applies on `POST /admin/reload`. See [compliance.md](compliance.md). |
| `observability.exporters.prometheus` | block | off | `enabled` (`false`), `token`, `require_auth` (`true`: without a `token`, `/metrics` answers 503). See [observability.md](observability.md#prometheus-metrics). |
| `observability.exporters.otel` | block | off | `enabled` (`false`), `endpoint`, `metrics` (`true`), `traces` (`false`), `propagate` (`false`). See [observability.md](observability.md#otlp--the-universal-bridge). |
| `observability.exporters.langfuse` | block | off | `enabled` (`false`), `host`, `public_key`, `secret_key`, `include_content` (`false`), `batch_size` (`50`), `max_queue` (`10000`). Set `host` for a self-hosted instance: the default is `https://cloud.langfuse.com`. See [observability.md](observability.md#langfuse). |
| `observability.server_timing` | bool | `false` | Send a `Server-Timing` header on `/v1` answers. See [observability.md](observability.md#latency-split). |
| `observability.alerts` | block | off | Budget threshold notifications via webhook (Slack-compatible JSON) and/or email through `runtime.smtp`; active only when a channel is configured. See [alerts.md](alerts.md). |
| `observability.usage_retention_days` | int ≥ 35 \| absent | absent | Delete usage rows older than this. Absent = keep forever. See [observability.md](observability.md#usage-rollups-and-retention). |
| `observability.rollup` | block | on | Hourly pre-aggregation of usage: `enabled` (`true`), `interval_seconds` (`300`, at least 10), `lag_seconds` (`900`). |
| `observability.s3_export` | block | off | Scheduled usage export to S3-compatible storage. See [observability.md](observability.md#scheduled-s3-usage-export). |
| `observability.usage`, `observability.audit_log`, `observability.inference_audit` | block | defaults | DB-sink tuning (`batch_size`, `max_queue`, `flush_interval_ms`, `stop_timeout_seconds`) and the block's `enabled` switch. In this binary **all of these are inert**: the three sinks always run with fixed constants (usage: 256/65 536/500 ms; audit and inference audit: 100/10 000/500 ms). See [observability.md](observability.md#sink-tuning). |

### Custom roles (`access.custom_roles`)

The builtin roles (`admin`, `member`, `team_admin`, `finops`,
`auditor`) are fixed in code (`rust/dataplane/core/src/rbac.rs`). `access.custom_roles` adds named roles
as config — for example a "model manager" who may edit and publish the routing
configuration but sees nothing else:

```yaml
# einfachllm.yaml -> access
custom_roles:
  model_manager:
    "config:write": all     # write the config document (API / `einfachllm admin config-set`); view the Config page
    "reload:write": all     # apply it (POST /admin/reload)
    "catalog:read": all
    "providers:read": all
```

Permission and scope strings are validated at load (typos abort startup);
names must not collide with builtin roles. Assign the role under `tenancy`
(`users[].role: model_manager`, or per team as an entry of `users[].teams`,
`{id: <team>, role: model_manager}`, or in a team file's `members[].role`) or
via an SSO group mapping (`sso_groups[].role`). The effective matrix — builtin
plus custom — is shown read-only on the Policies page ("Access" tab).

**A scope is only accepted where it is actually enforced.** Each permission
declares the scopes it can be narrowed to; anything else fails the load rather
than reading as a restriction while granting everything:

| Permission | Scopes |
| --- | --- |
| `keys:read`, `keys:write`, `costs:read` | `all`, `team`, `own` |
| `tenancy:read`, `policies:read`, `analytics:read`, `audit:read`, `users:write` | `all`, `team` |
| `providers:read`, `catalog:read`, `playground:use`, `config:write`, `reload:write`, `tenancy:write`, `policies:write` | `all` |

A `team`-scoped `audit:read` sees only rows carrying one of its teams — the
key-lifecycle events (mint / update / rotate / revoke / delete). Rows with no
team are org-level (a config reload, a failed login, a user disable spanning
teams) and stay visible only at `all` scope. The prompt-bearing inference-content
export (`/admin/api/audit/inference/export`) requires `all` regardless: that
disclosure is an org-wide auditor's job, not a team lead's.

`reports:read` was removed: no endpoint ever enforced it (the FOCUS chargeback
export it was reserved for is not implemented). A config still naming it fails
the load with that explanation — delete the line.

`config:write` (saving a draft on the admin pages, API or CLI) is separate from
`reload:write` (publishing it): builtin `admin` holds both; a role holding only
`reload:write` can apply but not edit.

## `upstreams.mcp`

Upstream [MCP](https://modelcontextprotocol.io) servers fronted by the
`/mcp` gateway (`POST /mcp` for JSON-RPC, `GET /mcp` for the notification
stream — see [api.md](api.md#mcp-gateway-mcp)). On a running gateway, add,
edit or remove servers on the admin UI's *MCP servers* page (or the
[structured config items API](api.md#structured-config-items-api), section
`mcp_servers`); saving publishes them without a restart. A static bearer
entered there goes to the local secret store when one exists. The Playground
can offer the reachable tools to a model (*Use MCP tools*): it lists and calls
them through `/mcp` with the playground API key, so that key's MCP scoping,
limits and budgets apply. The `servers` list is optional: when the section is
absent (or `servers` is empty) the `/mcp` route answers 404, like the other
optional surfaces. The `tools/list` answer is cached per pod for
`runtime.caches.mcp_tools_ttl_seconds` (default 30; 0 disables the cache) and
emptied early by an upstream `tools/list_changed` notification.

The gateway finds out by itself which MCP revision a server speaks. It asks for
`2026-07-28` first (`server/discover`) and shakes hands under `2025-06-18` when
the server does not know that; there is nothing to configure. Clients are
served in either revision, whatever the server speaks
([api.md](api.md#mcp-revisions)). A tool argument that a `2026-07-28` server
wants repeated in a request header (`x-mcp-header`) is sent by the gateway; the
client does not see the annotation. A tool that breaks the rules for it is left
out of the list, with a line in the gateway's log.

A dependency-free example upstream for local testing lives in
[`examples/mcp-starter/`](../examples/mcp-starter/README.md).

```yaml
servers:
  - id: filesystem            # tool namespace prefix: tools appear as "filesystem__<tool>"
    region: local             # local, eu or a continent — sovereignty, like providers
    base_url: http://mcp-fs:9000/mcp
  - id: web-search
    region: north_america     # reachable only for orgs with north_america open
    base_url: https://search.example.com/mcp
    api_key: ${SEARCH_TOKEN}  # optional static bearer for the upstream; keep it a ${...} ref
  - id: notion                # OAuth 2.1 upstream instead of a static bearer
    region: north_america
    base_url: https://mcp.notion.com/mcp
    auth:                     # mutually exclusive with api_key
      token_url: https://api.notion.com/v1/oauth/token
      client_id: ${NOTION_CLIENT_ID}
      client_secret: ${NOTION_CLIENT_SECRET}
      scope: mcp.read mcp.write   # optional
  - id: github                # user-delegated OAuth (GitHub has no M2M grant)
    region: north_america
    base_url: https://api.githubcopilot.com/mcp
    allowed_tools: [get_me, search_repositories]  # granular access; empty = all
    auth:
      flow: authorization_code
      authorization_url: https://github.com/login/oauth/authorize
      token_url: https://github.com/login/oauth/access_token
      client_id: ${GITHUB_OAUTH_CLIENT_ID}
      client_secret: ${GITHUB_OAUTH_CLIENT_SECRET}
      scope: public_repo user:email
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | — | Unique, `[a-z0-9][a-z0-9-]*` — it prefixes tool and prompt names, resource URIs and URI templates as `{id}__{name}`. |
| `region` | `local` \| `eu` \| `north_america` \| `south_america` \| `asia` \| `oceania` \| `africa` \| `unassigned` | — | Reachable only when the region is open to the caller's organization, as for providers. |
| `transport` | `streamable_http` \| `stdio` | `streamable_http` | `stdio` runs the server as this gateway's child process — see [The stdio transport](#the-stdio-transport); it is gated by `EINFACHLLM_ENABLE_MCP_STDIO=1` and forces `region: local`. |
| `base_url` | string | — | The upstream's MCP endpoint, an absolute `http(s)` URL (as are `auth.token_url`, `auth.authorization_url` and `auth.redirect_url`). Applies to `streamable_http` only. |
| `command` | string | — | `transport: stdio` only (required there): the process to run. `${...}` refs are resolved like every other config string. |
| `args` | list of strings | `[]` | `transport: stdio` only: the child's arguments. |
| `env` | map str → str | `{}` | `transport: stdio` only: the child's environment beyond the inherited basics (see below); values may be `${...}` refs, resolved at load. |
| `api_key` | string \| null | `null` | Static bearer sent to the upstream. Use a `${...}` secret reference. Mutually exclusive with `auth`. `streamable_http` only. |
| `allowed_tools` | list of strings | `[]` | **Deprecated** — the tool catalog (the server's Tools tab) supersedes this list; it stays enforced (catalog AND `allowed_tools`) until a later release removes it. Server-level granular tool access: bare upstream tool names the gateway exposes. Empty = every tool. Filters `tools/list`; a `tools/call` to anything else is denied like an unknown tool (and audited as `mcp.denied.tool`). Gates tools only — resources and prompts of a reachable server are not filtered by it, nor by a key's `allowed_mcp_tools`. On the first boot of a catalog-aware binary, a non-empty list is imported once: the listed names become approved catalog rows and `new_tools` becomes `pending` — exactly the semantics the list had. |
| `new_tools` | `allow` \| `pending` | `allow` | The approval state a newly discovered tool gets in the server's tool catalog. `allow` preserves today's behaviour (callable immediately); `pending` hides the tool from `tools/list` and refuses `tools/call` until an admin approves it on the Tools tab. The SPA's add-server form proposes `pending` for new servers; the schema default stays `allow`. |
| `on_tool_change` | `keep` \| `pending` | `keep` | What happens when an approved tool's fingerprint (the sha256 of its canonical description + inputSchema, and a second one of title + annotations + outputSchema) changes upstream. `keep` keeps the approval (the Tools tab shows a "changed" badge); `pending` sends the tool back to review — hidden and uncallable until re-approved. A changed definition is checked before the list is served, so an agent never sees it first; while the database cannot confirm a definition, the tool is left out. |
| `arg_rules` | list of rule objects | `[]` | Argument rules for `tools/call`, evaluated pre-dispatch — see [Argument rules](#argument-rules-arg_rules). |
| `tool_call_price` | float ≥ 0 \| null | `null` | Price (in the pricing currency) billed per successful `tools/call` on this server. Unset = free. |
| `tool_prices` | map tool → float ≥ 0 | `{}` | Per-tool price overrides (bare names, like `allowed_tools`); a tool not listed falls back to `tool_call_price`. With `allowed_tools` set, keys must be a subset (typos fail at load). |
| `limit_policy` | string \| null | `null` | Limit policy (Policies page) capping this upstream's `tools/call` rate across all keys. Only the policy's `rpm` dimension applies ("calls to this upstream"). Unknown names fail validation. |
| `auth` | object \| null | `null` | OAuth 2.1 upstream auth. Mutually exclusive with `api_key`. Sub-fields below. |
| `auth.flow` | `client_credentials` \| `authorization_code` | `client_credentials` | Which grant the gateway runs. `authorization_code` is for IdPs without an M2M grant (GitHub remote MCP): an admin authorizes once, see [Upstream OAuth](#upstream-oauth-auth). |
| `auth.token_url` | string | — | The upstream's OAuth token endpoint. |
| `auth.client_id` | string | — | OAuth client id. |
| `auth.client_secret` | string | — | OAuth client secret. Use a `${...}` secret reference. |
| `auth.scope` | string \| null | `null` | Optional space-delimited scope string. |
| `auth.authorization_url` | string \| null | `null` | `authorization_code` only (required there): the IdP's authorization endpoint the admin's browser is sent to. |
| `auth.redirect_url` | string \| null | `null` | `authorization_code` only: explicit callback URL (`https://<gateway>/admin/mcp/{id}/oauth/callback`). Required behind a TLS-terminating proxy; must match the redirect URL registered with the IdP. |

### High-risk tools

On the Tools tab (or `PATCH
/admin/api/mcp-servers/{id}/tools/{name}` with `{"high_risk": true}`,
`config:write`) an admin marks a catalog tool high risk; `false` clears it.
That is a hint for the agent, not a gate — blocking stays the way to forbid
a tool. The gateway then lists the tool with the MCP annotations
`destructiveHint: true` and `readOnlyHint: false` (whatever the upstream
claimed), so runtimes that read annotations ask before calling it, and every
result of the tool, buffered or streamed, carries
`_meta: {"einfachllm/risk": "high"}` next to whatever `_meta` the upstream
sent. The same PATCH takes `status` and `note` as before; at least one of
`status` and `high_risk` is required (422), and a tool the catalog does not
know is a 404. Marking and clearing are audited (`mcp.tool.risk_high`,
`mcp.tool.risk_cleared`) and apply cluster-wide at once, cached tool lists
included. Catalog rows carry `high_risk`.

### How agents reach the tools

Agents connect to `POST /mcp` with their normal einfachllm API key — there is
no separate MCP credential for them to refresh. The gateway aggregates each
upstream's `tools`, `resources` and `prompts` under one endpoint, namespaced
`{server}__…`. Which servers a key may reach is scoped at mint via
`allowed_mcp_servers` (`POST /admin/keys`; empty = all servers the tenant may
use), and `allowed_mcp_tools` narrows further to individual tools:
fnmatch patterns over the namespaced name, e.g. `github__search_*` — a tool
outside the patterns is absent from `tools/list` and a call to it is denied
exactly like an unknown tool. Both columns are **deprecated**: tool access
policies ([below](#tool-access-policies)) supersede them; they stay enforced as an extra conjunct
during the transition, and a one-time import copies each distinct non-empty
pair into an active `migrated-<hash8>` policy attached to its keys, so
effective access is unchanged. Every invocation (`tools/call`,
`resources/read`, `prompts/get`) is audited as `mcp.call` with the namespaced
*identifier* only — never arguments or results.

A refusal is audited as
`mcp.denied.<reason>`, where the reason is `allowlist` (server outside the
key's `allowed_mcp_servers`), `region` (server outside the sovereignty
ceiling), `catalog_pending` / `catalog_blocked` (tool not approved in the
server's catalog), `tool` (tool the server does not expose), `policy_ceiling`
(org or team tool access policy), `policy_personal` (the key/user/default
tool access policy) or `key_tool` (tool outside the key's `allowed_mcp_tools`).
A defensive `reach` slug exists for a configured server withheld by any future
filter. The caller always sees the same `unknown …` error, and an unconfigured
server id or a name without the separator is not audited at all — the reason
is for the auditor, not a probe oracle. The same reasons feed
`einfachllm_mcp_denied_total{reason}`.

### Upstream OAuth (`auth`)

An `auth` upstream needs no fixed token: the gateway obtains a short-lived
access token from `token_url`, caches it per pod, re-mints it on the next
call once it is within a minute of expiry, and re-mints on a 401 — refresh
happens in the gateway, never inside the agent. A mint that fails is not
retried for ten seconds; calls to that server fail fast meanwhile, so a wrong
secret does not turn every `tools/list` into a request to the IdP.

Under `flow: authorization_code` there is one human step: an admin (a
`config:write` principal) opens `GET /admin/mcp/{id}/oauth/authorize` — or
clicks **connect** on the admin UI's *MCP servers* page, which also shows each
server's connection status, reachability, tool allowlist, and per-call prices —
signs in at the IdP, and lands on `/admin/mcp/{id}/oauth/callback`, which
stores the access + refresh token in Postgres (`mcp_oauth_tokens` — tokens
rotate on refresh, so YAML/env cannot hold them). From then on the gateway
refreshes the token via the refresh-token grant, lazily, exactly like the
client-credentials path. `DELETE /admin/mcp/{id}/oauth/token` (the UI's
*disconnect*) removes the stored token. For GitHub: register an OAuth app
whose authorization callback URL is
`https://<gateway>/admin/mcp/{id}/oauth/callback`.

#### Per-user connections (`oauth/user/*`)

The admin connect is deployment-wide: one credential, and every key works one
shared upstream identity. A user who wants the tools to act as *themselves*
connects **their own** account: `GET /admin/mcp/{id}/oauth/user/authorize`
(or **connect own account** on the *MCP servers* page) runs the same flow
from any signed-in user session — no `config:write` — and stores the tokens
per user (`mcp_user_oauth_tokens`). At call time the requesting key's owner
row wins: a user who has connected uses their own credential, everyone else
keeps the deployment-wide one. The connect and refresh discipline is
identical (lazy refresh grant, rotation persisted per user row);
`DELETE /admin/mcp/{id}/oauth/user/token` (**disconnect own account**)
removes a user's row and falls them back to the shared credential. The IdP's
authorization callback URL is the same endpoint for both flows — the state
cookie carries which scope the tokens land in, so one registered callback
serves the admin and the per-user connect.

### Prices and rate limits of tool calls

Priced tool calls (`tool_call_price`, `tool_prices`) are billed like
LLM requests: each successful `tools/call` lands a token-free `usage_logs` row
(`model` = the namespaced `{server}__{tool}` name) and counts toward the
member, team and org budgets, budget alerts, and the same soft budget checks — an exhausted
budget denies further `tools/call`s (in-band JSON-RPC error `-32000`, audited
`mcp.budget.*`) while `tools/list` keeps working. Unpriced servers stay free
and analytics-only. Billing requires the usage sink (like all spend).

Tool calls are rate-limited on the same `rpm` counter as `/v1` traffic — the
`rpm` dimension of a limit policy attached to a team, its members,
the org, or the server itself (where it means calls to that
upstream, across all callers). One counter counts every metered request, so a
tool-heavy key and an LLM-heavy one share the same allowance. A denial is the
in-band JSON-RPC error `-32001` (with `data.retry_after`), audited
`mcp.ratelimit.*`. See
[budgets-and-rate-limits.md](budgets-and-rate-limits.md#mcp-tool-calls).

### The stdio transport

Many useful MCP servers ship as local programs (`npx @modelcontextprotocol/…`,
a filesystem server, a git server). `transport: stdio` runs one as this
gateway's child process and speaks JSON-RPC over its pipes:

```yaml
  - id: filesystem
    region: local             # stdio runs on this host, so the region is local
    transport: stdio
    command: npx              # `${...}` refs resolve like every config string
    args: ["-y", "@modelcontextprotocol/server-filesystem", /data]
    env:
      FS_DENY: "${FS_DENY_PATTERN}"
```

Rules of the road:

- **The gate.** Running configured programs is command execution, so the
  deployment owner consents once per process: without
  `EINFACHLLM_ENABLE_MCP_STDIO=1` in the gateway's environment, a stdio
  server is a config error — at load, in a draft, and at boot. A
  `config:write` principal cannot turn the transport on by themselves.
- **Who may change one.** With the gate on, adding, editing or removing a
  stdio server still takes the master key or a full admin session (every
  permission, global scope): an operator token or a narrower `config:write`
  role gets a 403, since the server's `command` runs as the gateway's own
  OS user. On Linux the gateway marks itself non-dumpable at startup
  (`PR_SET_DUMPABLE`), so a child under the same UID can neither read
  `/proc/<gateway pid>/environ` nor ptrace the gateway.
- **No bearer.** A stdio server takes no `api_key` and no `auth`; its trust
  boundary is the host it runs on (`region: local` is enforced).
- **A clean environment.** The child does not inherit the gateway's
  environment — that holds the master key, `DATABASE_URL`, `REDIS_URL` and
  provider credentials. It starts empty and receives only `PATH`, `HOME`,
  `TMPDIR`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `SSL_CERT_FILE` and
  `SSL_CERT_DIR` (each only when set) plus the server's own `env`. Anything
  else the program needs — an API token, `HTTPS_PROXY`, `NODE_OPTIONS` — goes
  on `env`, e.g. `HTTPS_PROXY: "${HTTPS_PROXY}"`.
- **Lifecycle.** One child per pod per server, spawned on first use and
  handshaken (`initialize`, then `notifications/initialized`; a child that
  refuses that is asked for MCP `2026-07-28`); a hot reload
  that changes the server's config drops the old child, and the next call
  runs the new command. A child that dies fails its in-flight calls and is
  respawned on the next one. Shutdown takes the children with the gateway.
- **What changes for callers.** Nothing: the same namespacing, allowlists,
  argument rules, prices, limits, budgets, audit and attribution apply —
  the transport is upstream-side only. A stdio `tools/call` is answered as
  one buffered JSON value (never an event stream), and server-to-client
  requests (sampling, elicitation) are refused on the child's stdin, like
  the HTTP path refuses them mid-stream. One exchange is bounded at ten
  minutes.

### Argument rules (`arg_rules`)

`allowed_mcp_tools` filters tool *names*. For coding agents the danger surface
is the *argument* — a `run_shell` whose `command` is `rm -rf`, a `write_file`
whose `path` points outside the workspace. `arg_rules` inspect the call's
`arguments` **before the call is dispatched** — the one point where a rule
can act on the argument instead of recording it afterwards:

```yaml
  - id: filesystem
    region: local
    base_url: http://mcp-fs:9000/mcp
    arg_rules:
      - tool: run_*            # fnmatch over the bare tool name
        argument: command      # dotted path into the call's `arguments`
        pattern: "rm\\s+-rf"   # regex, case-sensitive as written
        action: block          # block | log (block is the default)
      - tool: "*"
        argument: path
        pattern: "(?i)/etc/(passwd|shadow)"
        action: block
```

A rule matches when the fnmatch pattern matches the tool's bare (not
namespaced) name, the dotted `argument` path resolves inside the call's
`arguments` object to a **string** value, and the regex matches that string.
One call takes exactly one action, and **block wins**: a matching `block` rule
refuses the call wherever it sits in the list, and only when none matches does
the first matching `log` rule audit it. A `log` rule is therefore no exception
to a wider `block` one. A missing argument, a non-object
`arguments`, and a non-string value match nothing — array indices are not a
path segment.

| Action | Effect |
|---|---|
| `block` | the call is refused in-band (`-32002 tool call denied by argument policy`), before any rate limit, budget or upstream — a denied call spends nothing. Audited `mcp.arg.denied`. |
| `log` | the call proceeds unchanged. Audited `mcp.arg.log`. |

`tool` and `argument` and `pattern` are required; a `pattern` that does not
compile is a config error (a bad regex must fail the load, never the first
request). The audit rows carry the namespaced tool name only — never the
matched argument value, like every other MCP audit row. Only `tools/call` is
evaluated: `resources/read` and `prompts/get` name a locator, not an argument
object, and stay under their existing ceilings. The rules are a server-wide
ceiling like `allowed_tools`: they bind every key that may reach the server,
including the Playground's.

The MCP server form edits the rules as an ordered list — drag to reorder; the
order decides which of several rules with the same action is reported — and
offers the catalog's tool names and the
property paths of each tool's live `inputSchema` as suggestions; free
patterns and nested paths stay possible. A test panel runs
`POST /admin/api/mcp-servers/{id}/arg-rules/test` (`config:write`) with the
draft rules plus a sample `{tool, arguments}` and answers with the matched
rule's index and action, using the enforcement matcher itself: the browser's
RegExp flavour differs from the server's fancy-regex, so only the server can
answer truthfully. The sample arguments are never stored or logged.
Publishing still validates every regex, so a bad pattern fails the publish
with the same compile error.

### Tool access policies

The catalog decides which tools are approved for use at all; **tool access
policies** decide who may use them. They are versioned `policies` records of
`kind = "tool_access"` (the same storage, drafts, immutable versions and
activation as limit policies), authored on the Policies page's *Tool access*
tab. A body is two optional pattern sections:

```json
{
  "servers": { "allow": ["github", "filesystem"], "deny": [] },
  "tools":   { "allow": ["github__*", "filesystem__read_*"],
               "deny":  ["github__delete_*", "github__*_admin"] }
}
```

Patterns are fnmatch over the server id and the namespaced `server__tool`.
**Deny wins** within a section. An **absent** section does not restrict that
dimension; a section present with an **empty allow permits nothing** —
explicit `["*"]` is how to say "all". A pattern that matches no known catalog
entry is a warning in the write response, not an error (servers can be added
later).

Attachment is by name (`tool_policy`), one route per scope:

- **Ceilings** — the org's and the team's attachment. Every applicable ceiling
  must permit the call (conjunction, as limit policies). Attaching one needs
  global `policies:write` **and** reach on the target, so a team admin cannot
  swap their own team's ceiling for a looser one.
- **Personal** — the FIRST of the key's attachment → the user's → the
  `tool_access` scope default (`PUT /admin/api/policies/tool-access-default`).
  Exactly one applies; the reserved name `unlimited` opts out of the default.
  Attaching to a user or key needs team-wide `users:write` / `keys:write` with
  reach over the target — for a user, over every team they belong to, the
  attachment being person-wide; an own-scoped (self-service) caller is
  refused, exactly as for `limit_policy`.

The `servers` section fences the **whole server**, not only its tools: a
server any applicable layer refuses is outside the caller's reach for every
MCP method — `tools/*`, `resources/list`, `resources/templates/list`,
`resources/read`, `prompts/list`, `prompts/get` and the `GET /mcp`
notification stream — exactly like a server outside the key's
`allowed_mcp_servers`. A refused read is audited as
`mcp.denied.policy_ceiling` / `policy_personal`.

Effective permission for a namespaced tool `t` on server `s` is:
catalog(`s`, `t`) approved AND the server's `allowed_tools` ceiling AND every
ceiling policy AND the personal policy — with the legacy key columns still
conjoined during the transition. Evaluation is pure and in-memory (the
resolved names ride the authenticated principal, the validated pattern
strings the serving snapshot, interpreted by fnmatch per call); a denial is
indistinguishable from an unknown tool to the client. `GET /admin/api/keys/{id}/mcp-access` (`keys:read` with reach) shows
every catalog tool with allowed/denied and which layer decided; pending and
blocked rows are deployment configuration, shown only to readers with
`config:write`. See [api.md](api.md#tool-access-policies) for the routes.

#### Tools in `/v1` requests (`llm_tools`)

A third section, `llm_tools`, applies the same allow/deny patterns to the
tools of `/v1` requests: `llm_tool_mode` `filter` drops a declaration that is
not permitted, `reject` refuses the request with 403 `tool_access_denied`.
A built-in tool goes by its declared type (`shell`, `apply_patch`,
`web_search`, `mcp`). Tools handed over outside `tools[]` are held to the same
patterns: legacy `functions[]`, tools in Responses `additional_tools` and
`tool_search_output` items, Anthropic `mcp_servers` (as `mcp_toolset`) and
Chat `web_search_options` (as `web_search`). A tool configured inside a prompt
stored at the provider (`prompt.id`) is not visible to the gateway.

The calls the model makes are checked again on the response, with `arg_rules`
of scope `llm_tool`. For the calls a client executes itself, the rule's
`argument` is a field of the item's `action` or `operation`: `command` for
`local_shell` (its arguments joined by spaces) and for `shell` (each command
on its own), `path` and `diff` for `apply_patch`.

## `upstreams.a2a`

Upstream [A2A](https://a2a-protocol.org) agents fronted by the `/a2a` gateway.
The `agents` list is optional: when the section is absent (or `agents` is
empty) the `/a2a` routes answer 404, like the other optional surfaces.

Unlike `/mcp`, agents are **not** aggregated under one endpoint. A2A's
`message/send` carries no agent or skill selector, so each agent keeps its own
endpoint and Agent Card:

```
GET  /a2a/agents                            catalog of the agents a key may reach
GET  /a2a/{id}/.well-known/agent-card.json  the upstream card, rewritten
POST /a2a/{id}                              JSON-RPC 2.0 (+ SSE streaming)
```

```yaml
agents:
  - id: research
    region: eu                       # local, eu or a continent — sovereignty, like providers
    base_url: https://research-agent.example/a2a
    api_key: ${RESEARCH_TOKEN}       # optional static bearer; keep it a ${...} ref
    message_price: 0.02              # per successful send; unset = free
    limit_policy: a2a-guard          # caps this agent's sends across all keys
  - id: us-analyst
    region: north_america            # reachable only for orgs with north_america open
    base_url: https://analyst.example.com/a2a
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `id` | string | — | Unique, `[a-z0-9][a-z0-9-]*` — it is the `/a2a/{id}` path segment. |
| `region` | `local` \| `eu` \| `north_america` \| `south_america` \| `asia` \| `oceania` \| `africa` \| `unassigned` | — | Reachable only when the region is open to the caller's organization, as for providers. |
| `base_url` | string | — | The upstream's A2A JSON-RPC endpoint (its Agent Card `url`). |
| `card_url` | string \| null | `null` | Where the upstream publishes its card. Default: the A2A well-known URI at `base_url`'s origin (`https://host/.well-known/agent-card.json`). |
| `api_key` | string \| null | `null` | Static bearer sent to the upstream. Use a `${...}` secret reference. OAuth upstream auth is not supported for A2A agents. |
| `message_price` | float ≥ 0 \| null | `null` | Price (in the pricing currency) billed per successful message send. Unset = free. Task reads are always free. |
| `limit_policy` | string \| null | `null` | Limit policy (Policies page) capping this agent's sends across all keys. Only the policy's `rpm` dimension applies ("sends to this agent"). Unknown names fail validation. |

One gateway-wide setting sits beside the `agents` list:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `upstreams.a2a.public_base_url` | string \| null | `null` | Public origin (`https://gateway.example`) used to rewrite an upstream Agent Card's `url`/interfaces back to `/a2a/{id}`. Set it behind a TLS-terminating proxy; `null` derives it from the request (dev only). |

**The card is rewritten before it reaches a client.** Its `url` and its
interface list (`additionalInterfaces` in A2A 0.3, `supportedInterfaces` in
1.0) are replaced with a single JSONRPC entry pointing at the gateway, its
security schemes become the gateway's bearer scheme, per-skill `security` is
dropped, `capabilities.pushNotifications` is forced to `false`, and any JWS
`signatures` are removed (the rewrite invalidates them). Leaving an upstream
URL in the card would let a client route around auth, audit, budgets and region
enforcement, so interface lists are replaced wholesale, never merged.

**Tasks are bound to the tenant that created them.** A2A is stateful and
`tasks/get` returns a task's full message history and artifacts, while task ids
are a flat namespace across every tenant on a shared agent. Every task created
through the gateway is recorded in `a2a_tasks` (agent, task, team, creating
key, context; the creating key is cleared after
`observability.usage_retention_days`, the rest is kept as the ownership
record); a task-scoped call from another tenant answers `-32001
TaskNotFoundError` — deliberately indistinguishable from a genuinely unknown
id — and never reaches the upstream. Ownership is team-scoped: keys rotate and
several keys in a team legitimately work one task, but a task never crosses a
tenant boundary. `contextId` and `referenceTaskIds` on a send are checked the
same way — under their camelCase and their proto (`task_id`, `context_id`,
`reference_task_ids`) spellings alike, since the message is forwarded as it
came and a 1.0 upstream may honour either.

**Push-notification configs are refused**, not deferred:
`tasks/pushNotificationConfig/*` (and the 1.0 `*TaskPushNotificationConfig`
methods, and an inline `configuration.pushNotificationConfig` or
`taskPushNotificationConfig` on a send, in either spelling) answer
`-32003 PushNotificationNotSupportedError`. The callback would leave the
audited, region-checked path entirely and turn a client-supplied URL into an
SSRF vector aimed at the upstream's network. Use `message/stream` or
`tasks/resubscribe`, which stay inside the gateway. `ListTasks` (A2A 1.0) is
refused with `-32004` for the analogous reason: an upstream listing spans every
tenant on a shared agent.

**Both protocol vocabularies work, neither is translated.** The gateway
recognizes the A2A 0.3 methods (`message/send`, `tasks/get`, …) and the 1.0
methods (`SendMessage`, `GetTask`, …), forwards them verbatim, and passes the
`A2A-Version` header and the extensions header (`A2A-Extensions`, 0.3
`X-A2A-Extensions`) through — the only client headers that cross — so a
client negotiates version and extensions with the upstream, not with the
gateway. That keeps a runtime's human approval working end to end: an agent
that pauses a run (kagent's HITL extension) answers `input-required` with its
approval request, relayed untouched, and the client answers on the same task. A2A defines no
notifications: a request without an `id` is refused (`-32600`), never
silently accepted.

Every successful send writes a token-free `usage_logs` row and a
`tool_call_logs` row (`a2a:{agent}`), billed and rate-limited on the shared
`rpm` and budget policies (see
[budgets-and-rate-limits.md](budgets-and-rate-limits.md#a2a-message-sends)).

Agents connect with their normal einfachllm API key — there is no separate A2A
credential for them to refresh. Which agents a key may reach is scoped at mint
via `allowed_a2a_agents` (`POST /admin/keys`; empty = all agents the tenant may
use). There is deliberately **no** skill-level allowlist: A2A carries no skill
selector on the wire, so it could only filter the advertised card, never deny a
call. Every call is audited as `a2a.call` / `a2a.denied` / `a2a.refused` with
the agent id, the method and the task locator — never message parts, artifacts
or task history. A streamed send the client abandons mid-way is audited (and
billed, if the upstream had already delivered a result) by a guard that runs
when the stream is dropped.

## Sovereignty model (summary)

Every provider, MCP server, A2A agent and SaaS guardrail step names the
region it runs in: `local` (your own servers) or a continent (`eu`,
`north_america`, `south_america`, `asia`, `oceania`, `africa`). A request may
reach it only when that region is **open to the caller's organization**: the
org's own `allowed_regions` list if it has one, otherwise the deployment-wide
`governance.open_regions` (all seven openable regions by default, narrowable on
the Settings page). Targets in a closed region are dropped and no upstream call is made: for
model routing, if nothing eligible remains the request is refused with 403
`region_blocked`; A2A agents in a closed region return 404 `not_found_error`,
and MCP servers return an unknown-target JSON-RPC error.
`unassigned` (also what a legacy `other` becomes) is never open. There is no
per-key or per-model switch: the retired `allow_non_eu` field is refused with
a 422 on the admin API and ignored in a seed alias policy.

## Source IP & the IP allowlist

An API key may carry an `ip_allowlist` (set on mint via `POST /admin/keys` or
the Keys page) — a list of bare IPs or CIDRs the key is allowed to be used from.
A `/v1` request whose source is outside every entry is rejected with **403**
(`ip_not_allowed`) plus an `auth.fail.ip` audit event; an empty list (the default,
and every key that predates the feature) means no restriction.

The source is the **real TCP peer**, and the gateway **never** trusts a
client-supplied `X-Forwarded-For` header (a caller controls it, so honoring it
would let a leaked key be replayed from anywhere). The one exception is a proxy
the operator trusts: `serve` and `gateway` read the list from
`FORWARDED_ALLOW_IPS` (comma-separated addresses or CIDR networks; `*` as the
whole value trusts every peer, beside other entries it is a literal that matches
nothing) and always add loopback (`127.0.0.1` and `::1`); the bare binary form takes the
same list from `--trusted-proxies`. Only a trusted peer's `X-Forwarded-For` is
honoured, walked right-to-left to the first hop that is not a trusted proxy (the
rule lives in `rust/dataplane/core/src/clientip.rs`). When every hop is trusted,
the left-most one — the one the original client wrote — is taken, so a trusted
network must contain proxies only: listing a whole pod CIDR that also holds
callers lets a caller inside it name its own source address. This mirrors the
project rule that security decisions come only from server-verified facts.

The catch behind a proxy: if a reverse proxy, load balancer, or ingress sits in
front of the gateway, the TCP peer the app sees is **the proxy**, not the client —
so an `ip_allowlist` of real client CIDRs would reject everything. Make the proxy
preserve the true client address on the connection the gateway accepts:

- Kubernetes: set `externalTrafficPolicy: Local` on the LoadBalancer Service so
  the client IP is not SNAT'd away. The gateway does not speak the PROXY
  protocol, so a TCP-terminating ingress must forward the client address in
  `X-Forwarded-For` and be listed as a trusted proxy instead.
- Nginx / Envoy / HAProxy in front: list the proxy in the trusted set
  (`FORWARDED_ALLOW_IPS`, or `--trusted-proxies` for the bare form) so its
  `X-Forwarded-For` is honoured.

Only enable `ip_allowlist` once you have verified the gateway observes the client
IP you expect (check an `auth.fail.ip` audit target). The gateway reads
`X-Forwarded-For` only from the trusted peers above.

## Legacy split format

Deployments still using separate `providers.yaml`, `models.yaml`, `tenancy.yaml`,
`settings.yaml`, `mcp.yaml`, and `a2a.yaml` files keep working as long as
`einfachllm.yaml` is absent (having both in the same directory is refused at
startup). To merge into one file:

```bash
einfachllm admin config-merge --dir config   # writes config/einfachllm.yaml
rm config/{providers,models,tenancy,settings,mcp,a2a}.yaml
einfachllm admin config-validate --dir config
```
