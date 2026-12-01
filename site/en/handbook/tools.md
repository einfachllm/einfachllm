# Connecting tools

## The general rule

Any tool that lets you set a **custom OpenAI base URL** and uses the chat
completions API works with einfachllm. Look through its settings for a field
named one of:

> Base URL · API Base · `OPENAI_API_BASE` · `OPENAI_BASE_URL` · Custom Endpoint

and put in:

```
https://llm.your-org.example/v1
```

The API key is your `ein_…` key, the model name one from
[`GET /v1/models`](./models). That is all — streaming, tool calls and system
prompts behave as usual.

If there is no such field, the tool only supports OpenAI directly. Then you
need a different integration, or a different tool.

## Environment variables

Many command-line tools read the OpenAI variables. Some expect
`OPENAI_BASE_URL`, others `OPENAI_API_BASE` — set the one your tool documents:

```bash
export OPENAI_BASE_URL="https://llm.your-org.example/v1"   # e.g. OpenAI SDK, LangChain
export OPENAI_API_BASE="https://llm.your-org.example/v1"   # e.g. aider
export OPENAI_API_KEY="ein_…"
```

::: warning Know what you are redirecting
These variables apply to **every** tool in that shell. If you also work against
OpenAI directly, set them per project (`.env`) rather than globally in your
shell profile.
:::

## LangChain (Python)

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    base_url="https://llm.your-org.example/v1",
    api_key="ein_…",
    model="mistral-large-eu",
)
```

The same applies to `OpenAIEmbeddings` with an embedding model from your list.

## Editors and coding assistants

Tools like Continue, Cursor or aider all expose a setting for an
OpenAI-compatible endpoint. The pattern is the same everywhere — here as a
Continue configuration:

```json
{
  "models": [
    {
      "title": "einfachllm",
      "provider": "openai",
      "apiBase": "https://llm.your-org.example/v1",
      "apiKey": "ein_…",
      "model": "mistral-large-eu"
    }
  ]
}
```

For aider, `OPENAI_API_BASE` and `OPENAI_API_KEY` plus
`--model openai/mistral-large-eu` are enough.

## Chat frontends and automation

- **Open WebUI** and similar chat frontends: point `OPENAI_API_BASE_URL` at the
  gateway and store the key. The model picker then fills from `GET /v1/models`,
  so it shows exactly your allowlist.
- **n8n, Make, Zapier** and other automation tools: only if the tool allows a
  custom base URL for its OpenAI credential, enter it there; otherwise it cannot
  be connected.

## Before you roll it out to a team

If you configure a tool for a whole team, **do not hand out your personal
key**. It is attached to your budget and the spend is attributed to you. Ask
for a key issued to the team or the service instead — it can be limited
separately and revoked on its own.
