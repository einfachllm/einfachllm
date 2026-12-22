# First request

Goal: an answer from a model. The examples read the base URL and the key from
the two environment variables set in [Access and API key](./access). Replace
`mistral-large-eu` with a model your key may use; `GET /v1/models`
[lists them](./models).

## With curl

```bash
curl "$EINFACHLLM_BASE_URL/chat/completions" \
  -H "Authorization: Bearer $EINFACHLLM_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "mistral-large-eu",
    "messages": [{"role": "user", "content": "Explain rate limiting in two sentences."}]
  }'
```

If you get JSON back with `choices[0].message.content`, everything works: key,
model, network path.

## With the OpenAI SDK for Python

You do not need a dedicated SDK. The official OpenAI package talks to
einfachllm as soon as you set `base_url`.

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=os.environ["EINFACHLLM_BASE_URL"],  # https://…/v1
    api_key=os.environ["EINFACHLLM_API_KEY"],  # ein_…
)

answer = client.chat.completions.create(
    model="mistral-large-eu",
    messages=[{"role": "user", "content": "Explain rate limiting in two sentences."}],
)
print(answer.choices[0].message.content)
```

## With the OpenAI SDK for TypeScript

```ts
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: process.env.EINFACHLLM_BASE_URL,   // https://…/v1
  apiKey: process.env.EINFACHLLM_API_KEY,     // ein_…
});

const answer = await client.chat.completions.create({
  model: "mistral-large-eu",
  messages: [{ role: "user", content: "Explain rate limiting in two sentences." }],
});
console.log(answer.choices[0].message.content);
```

## Streaming

Streaming works unchanged — the gateway passes chunks through without buffering
them:

```python
stream = client.chat.completions.create(
    model="mistral-large-eu",
    messages=[{"role": "user", "content": "Count from 1 to 20."}],
    stream=True,
)
for chunk in stream:
    print(chunk.choices[0].delta.content or "", end="", flush=True)
```

## What else the gateway speaks

Alongside `/chat/completions` you get these endpoints:

| Endpoint | Purpose |
| --- | --- |
| `POST /v1/chat/completions` | chat, tool calls, streaming |
| `POST /v1/responses` | the newer Responses API |
| `POST /v1/messages` | the Anthropic API, for Claude Code and the Anthropic SDK |
| `POST /v1beta/models/{model}:generateContent` | the Gemini API, for Gemini CLI |
| `POST /v1/embeddings` | vectors for search in your own documents |
| `POST /v1/rerank` | reorder result lists |
| `GET /v1/models` | [what your key may use](./models) |

New OpenAI parameters are passed through unchanged to OpenAI-compatible
targets — you do not have to wait for the gateway to learn about them. For
targets with their own protocol (Anthropic or Bedrock, for instance) the request
is translated; a parameter can be dropped there.

## Attributing requests (optional)

If your application serves several end users or agents, you can say so. These
values show up in usage reporting and do not affect authentication:

```bash
-H "X-EinfachLLM-End-User: customer-4711" \
-H "X-EinfachLLM-Agent: invoice-bot" \
-H "X-EinfachLLM-Session: session-abc"
```

`X-EinfachLLM-End-User` and `X-EinfachLLM-Agent` are pure attribution tags.
`X-EinfachLLM-Session` can influence routing: if your operator enabled session
affinity for a model, requests from the same session stay on the same target.
The names are the defaults — your operator can rename them.

## When something goes wrong

Every response to a `/v1` call — including every error — carries an `X-Request-Id` header. Note
it down when reporting a problem; it lets your operator find the record of that
exact request.

```bash
curl -i "$EINFACHLLM_BASE_URL/models" -H "Authorization: Bearer $EINFACHLLM_API_KEY" | head -20
```

What the error codes mean is on [Error messages](./errors). If the request
worked, continue with [Connecting tools](./tools).
