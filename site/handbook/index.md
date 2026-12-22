# User handbook

This handbook is for people who **use** einfachllm rather than run it. You were
handed an API key and want to talk to a language model — from your own code,
from a tool, or straight in the browser.

Setting the gateway up, configuring it and issuing keys is covered by the
[operator reference](/reference/).

## What you need

Three things, all from whoever runs your gateway:

| Item | Example | Purpose |
| --- | --- | --- |
| **Base URL** | `https://llm.your-org.example/v1` | where the gateway lives; ends in `/v1` |
| **API key** | `ein_a1b2c3…` | your authentication |
| **Model name** | `mistral-large-eu` | which model you are calling |

Without the base URL and the key you cannot get started — ask for them first.
The model names you can [look up yourself](./models).

The examples in this handbook use `llm.your-org.example` and
`mistral-large-eu`. Replace both with your own values.

## What einfachllm is, for you

A replacement for the OpenAI API address. Your application keeps speaking the
OpenAI protocol, with the same SDKs and the same parameters. It just points
somewhere else.

```
  your application ──▶ einfachllm ──▶ the model your organization allows
```

What the gateway adds without any work on your side:

- it checks that your key is valid and which models it may use;
- it enforces budgets and request limits;
- it refuses models that run in a region your organization has closed;
- it meters what your requests cost.

## Fastest path to a result

1. [Access and API key](./access) — obtain a key and keep it safe
2. [First request](./first-request) — one call to copy and paste
3. [Available models](./models) — find out what your key may use
4. [Connecting tools](./tools) — Claude Code, Codex, Gemini CLI, editors

If you have an account for the web UI, you can also
[try it in the browser](./playground), without code.

When something breaks, the answer is usually in
[Error messages](./errors).
