# Providers

Which upstream LLM providers einfachllm can route to, what each one serves,
and how to connect it. The field-by-field reference is
[`routing.providers`](configuration.md#routingproviders) in the configuration
reference. This page is the support overview.

Providers and models are database records. Add them in the admin UI
(**Providers**, then **Models**) or through the admin API, then publish. No
restart is needed. The YAML snippets below show the fields of the record. As a
file, YAML is only seed input for a first start (see
[database metadata](database-metadata.md)).

## How support works

einfachllm does not keep a list of vendors. A provider is a `base_url`, a
credential and a **wire protocol**. Five protocols are built in:

| `protocol` | Talks to | Credential |
| --- | --- | --- |
| `openai` (default) | OpenAI and any server that speaks the OpenAI API under `<base_url>/v1/…` | `api_key`, sent as `Authorization: Bearer`. Leave it out for local servers that need none. |
| `anthropic` | The Anthropic Messages API (`<base_url>/v1/messages`) | `api_key`, sent as `x-api-key` |
| `azure` | Azure OpenAI and Microsoft Foundry (the v1 API) | `api_key`, or an Entra ID service principal |
| `vertex` | Google Vertex AI, through its OpenAI-compatible endpoint | `google_service_account_json` |
| `bedrock` | Amazon Bedrock Runtime, **Anthropic Claude models only** | `aws_region` and static AWS access keys (signed with SigV4) |

Models are not fixed either. A model record names a provider and an
`upstream_model` id, so any model the upstream serves can be routed to.

## What each protocol serves

| Client endpoint | `openai` | `azure` | `vertex` | `anthropic` | `bedrock` |
| --- | --- | --- | --- | --- | --- |
| `/v1/chat/completions` (buffered and streaming, tools) | ✅ native | ✅ native | ✅ native | ✅ translated | ✅ translated |
| `/v1/messages` (Anthropic shape) | ✅ translated | ✅ translated | ✅ translated | ✅ native | ✅ native |
| `/v1/messages/count_tokens` | estimate | estimate | estimate | ✅ native | estimate |
| `/v1/responses` | ✅ native¹ | ✅ native¹ | ✅ translated | ✅ translated | ✅ translated |
| `/v1/embeddings` | ✅² | ✅² | ✅² | ❌ | ❌ |
| `/v1/rerank` | ✅² | ✅² | ✅² | ❌ | ❌ |
| `/v1/audio/transcriptions` | ✅² | ✅² | ✅² | ❌ | ❌ |
| `/v1/images/generations` | ✅² | ✅² | ✅² | ❌ | ❌ |

- **native:** the request reaches the upstream in the client's own shape.
- **translated:** the gateway converts it (Chat Completions ↔ Messages, or
  Responses → Chat Completions) and converts the answer back.
- **estimate:** `count_tokens` answers with the gateway's own prompt estimate.
  Only an Anthropic-protocol target counts natively.
- ¹ Native when the model's `capabilities` are undeclared or include
  `responses`. Otherwise the request goes through the Responses → Chat
  translation.
- ² Only if the upstream actually serves that endpoint. Declare it in the
  model's `capabilities` (`embeddings`, `rerank`, `transcriptions`, `images`)
  so routing skips chat-only targets. See
  [model capabilities](configuration.md#model-capabilities). Endpoints the
  gateway does not mount at all, such as `/v1/audio/speech`, `/v1/files` and
  `/v1/batches`, are not served on any protocol.

For every protocol, usage metering, budgets, rate limits, guardrails, fallback
and retries work the same way.

## Sovereignty: set `region` honestly

Every provider carries a `region` tag: `local`, `eu` or `other`. A key or team
with `allow_non_eu: false` is never routed to an `other` provider. The tag is
taken as written: the gateway does not derive it from `base_url`. Only
Bedrock's `aws_region` is cross-checked. Tag a provider `eu` only when you know
that inference runs in the EU, for example a regional Azure deployment
(*Standard* or *Data Zone EU*) or a Vertex or Bedrock endpoint in an EU region.

## Native providers

### OpenAI

```yaml
providers:
  - id: openai
    type: cloud
    region: other
    base_url: https://api.openai.com
    api_key: ${OPENAI_API_KEY}
models:
  - name: gpt-4o
    provider: openai
    upstream_model: gpt-4o
```

`protocol` defaults to `openai`. Give `base_url` **without** `/v1`: the
gateway appends `/v1/chat/completions` and the other paths itself.

### Anthropic

```yaml
providers:
  - id: anthropic
    type: cloud
    region: other
    protocol: anthropic
    base_url: https://api.anthropic.com
    api_key: ${ANTHROPIC_API_KEY}
models:
  - name: claude-sonnet
    provider: anthropic
    upstream_model: claude-sonnet-4-5
```

OpenAI-shaped clients are served through the Chat Completions ↔ Messages
translation. Request parameters with no Messages equivalent (for example
`frequency_penalty`) are dropped. Anthropic-shaped clients such as Claude Code
use `/v1/messages` and reach the provider unchanged.

### Azure OpenAI and Microsoft Foundry

`protocol: azure`. `base_url` is the resource endpoint, and `upstream_model`
is the **deployment name**. Authenticate with a resource key or an Entra ID
service principal. Setup, sovereign clouds and an example are in
[Azure OpenAI](configuration.md#azure-openai).

### Google Vertex AI

`protocol: vertex` serves Gemini and the Model Garden models that Google offers
on its Chat Completions API. `base_url` is the project and location root, and
`upstream_model` is the publisher-prefixed id (`google/gemini-2.5-pro`).
Authentication uses a service-account key. Vertex has no Responses endpoint,
so Responses requests are translated. Claude on Vertex is **not** served,
because it uses a different (`rawPredict`) API. Details are in
[Google Vertex AI](configuration.md#google-vertex-ai).

### Amazon Bedrock

`protocol: bedrock` serves **Anthropic Claude** models on Bedrock Runtime with
static AWS keys. The AWS credential chain is not consulted. Other Bedrock model
families (Llama, Mistral, Titan, Nova and so on) are not supported on this
protocol. For a provider tagged `eu`, the loader refuses non-EU regions and
non-EU cross-region inference profiles. Details are in
[Amazon Bedrock](configuration.md#amazon-bedrock).

## Local and self-hosted servers

These all speak the OpenAI API under `/v1`, so they use the default `openai`
protocol with `type: local` and `region: local`. The setup wizard has presets
for Ollama and vLLM.

| Server | Typical `base_url` |
| --- | --- |
| Ollama | `http://localhost:11434` |
| vLLM | `http://localhost:8000` |
| LM Studio | `http://localhost:1234` |
| llama.cpp `llama-server` | `http://localhost:8080` |
| SGLang | `http://localhost:30000` |

```yaml
providers:
  - id: ollama
    type: local
    region: local
    base_url: http://localhost:11434
models:
  - name: qwen-local
    provider: ollama
    upstream_model: qwen3:8b
```

A local server sometimes answers with whatever model it has loaded.
`routing.upstream_model_check` (on by default as `warn`) logs and audits such
a mismatch.

## OpenAI-compatible cloud providers (not tested by the project)

Many hosted providers offer an OpenAI-compatible API. Any of them whose API
lives at `<host>/v1/chat/completions` works as a plain `openai`-protocol
provider: set `base_url` to everything **before** `/v1`. The project does not
test these providers against their live services. The base URLs below come
from each provider's public documentation; check them there before you rely on
one. Pick `region` from where the provider actually runs inference.

| Provider | `base_url` | Usual `region` |
| --- | --- | --- |
| Mistral AI | `https://api.mistral.ai` | `eu` |
| Scaleway Generative APIs | `https://api.scaleway.ai` | `eu` |
| IONOS AI Model Hub | `https://openai.inference.de-txl.ionos.com` | `eu` |
| OVHcloud AI Endpoints | `https://oai.endpoints.kepler.ai.cloud.ovh.net` | `eu` |
| Nebius AI Studio | `https://api.studio.nebius.com` | check the model's data centre |
| OpenRouter | `https://openrouter.ai/api` | `other` |
| Groq | `https://api.groq.com/openai` | `other` |
| Together AI | `https://api.together.xyz` | `other` |
| Fireworks AI | `https://api.fireworks.ai/inference` | `other` |
| DeepSeek | `https://api.deepseek.com` | `other` |
| xAI (Grok) | `https://api.x.ai` | `other` |
| Cerebras | `https://api.cerebras.ai` | `other` |
| Hugging Face Inference Providers | `https://router.huggingface.co` | `other` |
| Chutes AI | `https://llm.chutes.ai` | `other` |
| Moonshot AI (Kimi) | `https://api.moonshot.ai` | `other` |
| MiniMax | `https://api.minimax.io` | `other` |
| Cohere (Compatibility API) | `https://api.cohere.ai/compatibility` | `other` |
| Alibaba Cloud Model Studio (Bailian) | `https://dashscope-intl.aliyuncs.com/compatible-mode` | `other` |

```yaml
providers:
  - id: mistral
    type: cloud
    region: eu
    base_url: https://api.mistral.ai
    api_key: ${MISTRAL_API_KEY}
models:
  - name: mistral-large
    provider: mistral
    upstream_model: mistral-large-latest
    capabilities: [tools, json_schema]
```

On these providers:

- `/v1/responses` is sent natively unless the model declares `capabilities`
  without `responses`. Most of these providers serve only Chat Completions, so
  declare the model's capabilities (for example `[tools]`) and Responses
  requests are translated to Chat Completions.
- An upstream that returns a 400 for a parameter it does not know can be fixed
  per model with `parameter_drop` (see
  [`routing.models`](configuration.md#routingmodels-and-routingaliases)).
- Hand-entered prices (`input_price`, `output_price`) drive cost and budgets.
  The gateway does not fetch prices from the provider.

## Not supported

| Provider or feature | Why |
| --- | --- |
| ChatGPT subscription (Codex sign-in) | No flow uses a ChatGPT login instead of an API key. |
| GitHub Copilot | Needs a GitHub OAuth token exchange that the gateway does not implement. |
| Google Gemini with an AI Studio key (`GEMINI_API_KEY`) | Google's compatible API lives at `/v1beta/openai/chat/completions`, which doesn't fit `<base_url>/v1/…`. Use [Vertex AI](#google-vertex-ai). |
| DeepInfra, Z.ai, and other APIs whose compatible path isn't `<host>/v1/…` | DeepInfra serves `/v1/openai/chat/completions` and Z.ai serves `/api/paas/v4/chat/completions`. The gateway always appends `/v1/<endpoint>`, so these paths are unreachable. |
| Bedrock models other than Claude | `protocol: bedrock` speaks only the Anthropic body on Bedrock Runtime. |
| Claude on Vertex AI | Served by Vertex's `rawPredict` API, not the OpenAI-compatible endpoint. |
| Text-to-speech providers (for example ElevenLabs) | `/v1/audio/speech` is not mounted. |
| Files and Batches APIs | `/v1/files` and `/v1/batches` are not mounted. |

Adding a provider with a new wire protocol means writing an adapter, adding a
`protocol` value and adding golden test cases. See
[development](development.md).
