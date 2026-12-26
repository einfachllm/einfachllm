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

## Claude Code, Codex and Gemini CLI

The web UI has ready-made settings for these three, Cursor, Python and MCP: open
**Keys**, choose your key and copy the block under **Connect a client**. It also
appears right after you create a key. The key itself is not in the block; put it
in the environment variable `EINFACHLLM_API_KEY` first.

By hand:

```bash
# Claude Code
export ANTHROPIC_BASE_URL="https://llm.your-org.example"   # without /v1
export ANTHROPIC_AUTH_TOKEN="$EINFACHLLM_API_KEY"
export ANTHROPIC_MODEL="mistral-large-eu"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="mistral-large-eu"    # background tasks

# Claude Code with your own Claude plan (run /login in Claude Code first)
unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY
export ANTHROPIC_BASE_URL="https://llm.your-org.example"
export ANTHROPIC_CUSTOM_HEADERS="x-einfachllm-api-key: $EINFACHLLM_API_KEY"

# Gemini CLI
export GOOGLE_GEMINI_BASE_URL="https://llm.your-org.example"
export GEMINI_API_KEY="$EINFACHLLM_API_KEY"
gemini --model mistral-large-eu
```

Codex reads `~/.codex/config.toml`:

```toml
model = "mistral-large-eu"
model_provider = "einfachllm"

[model_providers.einfachllm]
name = "einfachllm"
base_url = "https://llm.your-org.example/v1"
env_key = "EINFACHLLM_API_KEY"
wire_api = "responses"
```

- **Your own Claude plan** works only for models your admin has set up for it,
  and only in Claude Code.
- **Gemini CLI** accepts plain `http://` only for localhost. Choose **Use Gemini
  API key** when it asks how to sign in.
- **Codex** works with local models too, including its file-editing tool. Tools
  that OpenAI runs itself, such as web search, are not available on models the
  gateway has to translate for.

## MCP tools

If your operator has connected MCP servers (external tools for AI assistants),
your key also opens them, at `/mcp` without `/v1`. In Claude Code:

```bash
claude mcp add --transport http einfachllm "https://llm.your-org.example/mcp" \
  --header "Authorization: Bearer $EINFACHLLM_API_KEY"
```

You see only the tools your key may use. Clients that speak MCP `2025-06-18` or
`2026-07-28` both work; there is nothing to configure.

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

::: warning Cursor goes through the internet
Cursor calls the gateway from its own servers. The gateway must be reachable
from the internet, and your prompts pass through Cursor. Ask your operator
before you use it.
:::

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
key**. It uses your budget and the spend is attributed to you. Ask for a key
issued to a service user instead — its spend is shown separately and it can be
revoked on its own.
