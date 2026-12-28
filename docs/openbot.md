# OpenBot

[OpenBot](https://github.com/CopilotKit/OpenBot) is CopilotKit's self-hosted
workspace for AI agents, which it calls Bots. This guide sends its model calls
through einfachllm, so they follow your model allowlists, regions, limits and
budgets.

| You want | Do this | einfachllm sees |
| --- | --- | --- |
| every Bot behind the gateway | [Connect OpenBot](#connect-openbot) | one agent, `openbot` |
| limits or costs for a single agent | [Run it separately](#give-an-agent-its-own-identity) with its own key | that agent |
| limits or costs per person | [Let people add their own key](#one-key-per-person) | each person |

Start with the first row and move only the agents that need their own limits.

## What was tested

Tested in December 2026 with einfachllm 0.6.0 and a small local model behind it.

| Part | Result |
| --- | --- |
| Default Bot engine (`agent-langgraph-ts`) of OpenBot 1.4.3, called directly | Answers, streaming and tool calls work on Chat Completions and on the Responses API |
| Built-in Bots, with the server code of OpenBot 1.0.3 | Model answers with tool calls work on both APIs |
| OpenBot's LangGraph and Mastra example Bots, each with its own key | Work; Mastra needs [one change](#mastra) |
| The complete OpenBot 1.4.3 server and its web app | **Not tested** |

OpenBot no longer publishes its server's source, and running the server needs a
CopilotKit account. Steps in its web app and settings that only the server reads
follow [OpenBot's documentation](https://github.com/CopilotKit/OpenBot/tree/main/docs).

## Connect OpenBot

### 1. Create the agent and its key

An agent needs an owner, a person who answers for it. A fresh
`einfachllm serve` install has no person yet: add one under **Users** first.

This call creates the agent `openbot`, a team of its own and its key. Replace
`acme`, `alice` and the model name:

```bash
curl -X PUT http://localhost:8000/admin/api/agents/openbot \
  -H "Authorization: Bearer $EINFACHLLM_MASTER_KEY" \
  -H "Content-Type: application/json" \
  -d '{"org": "acme", "owner": "alice",
       "key": {"name": "openbot", "allowed_models": ["my-model"]}}'
```

The answer shows the `ein_…` key once. In the console, the same takes three
steps: a team, a **Service account** marked **This service user is an agent**
in that team, and a key for it.

### 2. Point OpenBot at the gateway

In OpenBot's `.env`:

```bash
OPENAI_BASE_URL=https://gateway.example.com/v1
OPENAI_API_KEY=ein_…
BOT_MODEL=my-model
```

- `BOT_MODEL` is a model or alias name from einfachllm. OpenBot asks for the
  same name in the `default_model` of your tenant package's `model.yaml`.
- If einfachllm runs on the same machine as OpenBot's containers, use
  `http://host.docker.internal:8000/v1`. `localhost` is the container itself. On
  Linux, the gateway must listen on an address that containers can reach, not
  only on `127.0.0.1`.
- Choose a model that supports tool calls. Without them a Bot cannot use its
  browser or apps.

Restart OpenBot with `bash scripts/start.sh`.

### 3. Check it

Send a Bot a message, then open **Requests** in einfachllm. The call appears
under the user `openbot`.

**Which API is called.** OpenBot decides by the model's name. Newer
OpenAI names such as `gpt-5.6…` or `gpt-6…` go to `/v1/responses`, most others
to `/v1/chat/completions`.
einfachllm serves both. If you name a model that is not from OpenAI `gpt-6…` and
it has trouble, set `COPILOTKIT_OPENAI_API=chat`.

## Give an agent its own identity

All Bots above share one key. For an agent with its own models, budget and cost
line, run it as a separate service that calls einfachllm with its own key.
OpenBot talks to it over the AG-UI protocol.

### 1. Create its identity

Repeat the call from above with another id, for example `openbot-research`. It
gets its own team, so limits on that team count for this agent alone. For a
budget, create a budget policy under **Policies**, activate it and add it to the
call:

```json
"own_team": {"member_budget_policy": "research-monthly"}
```

### 2. Run the agent with its key

Give the agent's container its own settings, not OpenBot's:

```bash
OPENAI_BASE_URL=https://gateway.example.com/v1
OPENAI_API_KEY=ein_…            # the key of openbot-research
BOT_MODEL=my-model
```

#### LangGraph

OpenBot's [example](https://github.com/CopilotKit/OpenBot/tree/main/examples/langgraph-bot)
works with these variables as it is. Two options are worth adding to its model:

```ts
const model = new ChatOpenAI({
  model: MODEL,
  streaming: true,
  maxRetries: 1,
  configuration: {
    defaultHeaders: { "X-EinfachLLM-Session": input.threadId },
  },
});
```

- `maxRetries: 1` reports a used-up budget in about 2 seconds. With the default,
  the example retried for 85 seconds before it said so.
- The header groups each conversation under **Sessions** and makes
  [session budgets](budgets-and-rate-limits.md#session-budgets) work.

#### Mastra

OpenBot's [example](https://github.com/CopilotKit/OpenBot/tree/main/examples/mastra-bot)
**ignores `OPENAI_BASE_URL`** and calls `api.openai.com` instead. Set the address
in code before you start it:

```ts
import { createOpenAI } from "@ai-sdk/openai";

const openai = createOpenAI({ baseURL: process.env.OPENAI_BASE_URL });
```

When its budget is used up, this example gave no answer within 50 seconds. Check
**Requests** or the budget under **Policies** if it goes quiet.

### 3. Connect it to OpenBot

1. In OpenBot, open **Bots**, press **New Bot** and choose **Bring your own
   agent**.
2. Enter the agent's address, for example `http://research-agent:4300/ag-ui`.
3. If that address is private, list its host in OpenBot's `.env` first:
   `AGENT_ENDPOINT_ALLOWED_HOSTS=research-agent:4300`.

Keep **Use this OpenBot's models** off for this Bot. That switch is for agents
without a model key, and its calls would count as `openbot` again.

The two examples have no sign-in. Keep them on a private network, or have your
agent check a token and enter it as the Bot's **Key**.

## One key per person

With `OPENBOT_PERSONAL_AI=keys` in OpenBot's `.env`, people can add their own AI
under **Settings → AI providers → Your AI**. They choose **Any OpenAI-compatible
endpoint** and enter the gateway's `/v1` address with their own `ein_…` key.
Their Bots then use that key when they work for them. Anyone without one stays
on the shared key.

This follows OpenBot's
[documentation](https://github.com/CopilotKit/OpenBot/blob/main/docs/configuration.md#each-persons-own-ai)
and was not tested.

## When a call is refused

| einfachllm answers | Cause | Fix |
| --- | --- | --- |
| `403` `model_not_allowed` | the model is not on the key's list | add it to the key, or correct `BOT_MODEL` |
| `403` `access_suspended` | an admin stopped the team | **Resume access** on the team's page |
| `429` `insufficient_quota` | the budget is used up | raise the budget, or wait for the reset time in the message |

OpenBot's default engine passes the gateway's message on, but around it writes
that your "model provider" account is out of credit. That means the einfachllm
budget, not your provider's account.

## Related

- [Agents](api.md#agents): the fields of the provisioning call, and re-running it
- [Budgets & rate limits](budgets-and-rate-limits.md)
- [Workload identity](workload-identity.md): agents on Kubernetes without a stored key
