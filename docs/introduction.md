# What is einfachllm? An introduction for newcomers

This page is for someone who has heard the words "LLM gateway" or "AI
gateway" but never ran one — say, the CTO or lead engineer of a small company
deciding whether this is worth an afternoon. No prior knowledge of einfachllm
is assumed. When you are ready to try it, go to the
[Quickstart](quickstart.md).

## In one sentence

einfachllm is a single program you run on your own server that sits between
your company's applications and the AI models they use (OpenAI, Anthropic,
Mistral, a local Ollama, …), so that every AI request goes through **one
door** where you control who may use which model, how much they may spend, and
where the data is allowed to go.

## The problem it solves

A typical small company six months into using AI looks like this:

- Developers have personal OpenAI or Anthropic keys in `.env` files and CI
  secrets. Nobody knows how many keys exist or who has them.
- Someone uses Claude Code on the company credit card; someone else uses a
  different provider for the same job. The monthly bill is a surprise.
- An employee leaves. Their provider key keeps working until somebody
  remembers to rotate it.
- A customer asks whether their data leaves the EU. Nobody can prove it does
  not.
- You want to try a cheaper model, or a local one, but that means changing
  code in every application.

None of this is a model problem. It is an **access-control and bookkeeping**
problem, and it grows with every new team, tool and provider.

## What an LLM gateway is

A gateway is a reverse proxy that understands AI traffic. Instead of every
application talking to every provider directly, everything talks to the
gateway, and only the gateway holds the real provider credentials:

```text
Without a gateway: every app holds provider keys

  app A ─────── OpenAI key ───────▶ OpenAI
  app B ─────── Anthropic key ────▶ Anthropic
  Claude Code ─ company card ─────▶ Anthropic
  script ────── OpenAI key ───────▶ OpenAI

With einfachllm: one door, provider keys stay inside

  app A ───────┐                       ┌──▶ OpenAI
  app B ───────┤   ┌───────────────┐   ├──▶ Anthropic
  Claude Code ─┼──▶│  einfachllm   │───┼──▶ Mistral (EU)
  script ──────┘   │ (your server) │   └──▶ Ollama (on-prem)
     ein_… keys    └───────────────┘
                   limits, budgets, audit, region rules
```

Each application or person gets its own einfachllm key (it starts with
`ein_…`). Behind the door, einfachllm checks the key, applies your rules,
forwards the request to the right provider, streams the answer back and
records what it cost.

## What changes for your developers

Almost nothing. einfachllm speaks the same API as OpenAI (and, for Claude
Code and the Anthropic SDK, the same API as Anthropic). An application only
changes two settings — the address and the key:

```python
from openai import OpenAI

client = OpenAI(
    base_url="https://llm.your-company.example/v1",  # was: https://api.openai.com/v1
    api_key="ein_…",                                  # was: sk-…
)
```

Claude Code works the same way with `ANTHROPIC_BASE_URL` and
`ANTHROPIC_AUTH_TOKEN`. Which provider actually answers is then decided in the
gateway, not in the code — so switching from one provider to another, or to a
local model, is a configuration change in a web console.

## What you get on day one

Everything below is in the free, open-source version. You configure it in a
web console (the admin UI); no YAML editing is needed after the first start.

| Your question | What einfachllm does | Read more |
| --- | --- | --- |
| Who is using AI, and with which keys? | One `ein_…` key per app or person, stored hashed; revoke one without touching the others. Provider keys stay in the gateway. | [Admin login](admin-auth.md) · [Secrets](secrets.md) |
| How much are we spending? | Cost per key, person, team and model on a dashboard; budgets that stop requests when they run out; optional alerts by email or Slack before that. | [Budgets & rate limits](budgets-and-rate-limits.md) · [Alerts](alerts.md) |
| Can one runaway script burn the budget? | Rate limits (requests and tokens per minute) per team member, team or model. | [Budgets & rate limits](budgets-and-rate-limits.md) |
| A key leaked or an agent runs wild. What now? | Revoke the one key, or stop a whole team or organization with one button and resume it later. | [Emergency stop](operations.md#emergency-stop) |
| Where does our data go? | Every provider is marked with its region: on-prem or a continent. All regions are open by default. To keep data in the EU, for example, leave only on-prem and Europe open, for everyone or per organization; the gateway then refuses every other region, and no key can widen that. | [Configuration](configuration.md) |
| What happens when someone leaves? | Sign-in with your existing company login (Entra ID, Okta, Keycloak, …) via SSO; with SCIM, disabling the user in your directory revokes their keys. | [SSO](sso.md) · [SCIM](scim.md) |
| Can we prove who changed what? | A tamper-evident audit log of every security-relevant change. Prompt and response content is **not** logged by default. | [Compliance](compliance.md) |
| What if a provider is down? | Model aliases with fallback and retries across providers. | [Routing](routing.md) |
| Can we keep personal data out of prompts? | Optional guardrails that redact or block PII before it reaches a model. | [Guardrails](guardrails.md) |
| We are starting with AI agents and tools. | The same keys, limits and audit for MCP tool servers and A2A agents. | [API](api.md) |

## What einfachllm is not

- **Not a model.** It does not run or host model weights. You still need
  either a provider account (OpenAI, Anthropic, Mistral, Azure OpenAI, AWS
  Bedrock, Google Vertex, …) or a local model runtime such as Ollama or vLLM.
- **Not a SaaS.** There is no einfachllm cloud. You run it; nothing is sent to
  the project (no telemetry, no license server).
- **Not a chat app for all employees.** The admin console has a playground for
  trying models, but einfachllm's job is to sit behind your tools and
  applications. A chat front end that speaks the OpenAI API can use it as its
  backend.
- **Not a vector database or RAG framework.** It forwards embeddings and
  rerank calls; it does not store your documents.

## Is it a good fit?

**Probably yes**, if two or more of these are true:

- more than a handful of people or applications call AI models;
- you use more than one provider, or want to be able to switch;
- you need to show where data goes (GDPR, customer contracts, works council);
- you want spend limits per team or project instead of one shared bill;
- you want developers to use Claude Code or similar tools without handing out
  provider keys.

**Probably not yet**, if one developer calls one provider from one
application and nobody asks about cost or data residency. A gateway is one
more service to run; it pays off once there is something to govern.

## What it costs

- **Software:** free and open source under the AGPL-3.0 license. Using an
  unmodified einfachllm inside your company — or for your customers — carries
  no obligation to publish anything. The obligations start when you modify
  einfachllm itself and distribute it or offer it over a network; your own
  applications that call it over HTTP are not affected. Details:
  [Licensing](licensing.md).
- **Infrastructure:** for a small company, one small VM. The gateway itself is
  a single binary that uses very little memory; a team setup adds a Postgres
  database (included in the Docker Compose file).
- **Models:** you pay your providers as before — einfachllm adds no
  per-request fee.
- **Optional:** a commercial license (for example to ship a modified version
  without publishing it, or to white-label it) and paid support are available
  from the maintainer: info@levchenko-it.com.

## How to adopt it: three steps

| Step | Goal | Setup | Time |
| --- | --- | --- | --- |
| **1. Try it** | See the console, send one request | Your laptop or any server, one or two commands; local SQLite database | ~15 minutes |
| **2. Pilot** | One team uses it for real work | Docker Compose on one VM: gateway + Postgres + load balancer; add HTTPS in front | an afternoon |
| **3. Production** | Everyone uses it | Kubernetes (Helm chart) or Compose with a managed Postgres, SSO, backups and monitoring | a few days, mostly your own processes |

What you need before step 1:

- a Linux, macOS or Windows machine, or any machine with Docker;
- **either** a provider API key (for example from Mistral or OpenAI) **or** a
  local Ollama with one model pulled (`ollama pull llama3.2`).

Start here: **[Quickstart](quickstart.md)**. For step 3, see
[Going to production](quickstart.md#going-to-production).

## Common questions

**Does it slow requests down?** Barely. Answers are streamed through as they
arrive; the gateway's own overhead is around a millisecond in the project's
load tests — small next to the seconds a model takes to answer.

**Does einfachllm read or store our prompts?** It has to pass them through,
but it does not write prompt or response content to its logs or database by
default. A content audit trail exists for organizations that need one, and it
is off unless you turn it on ([Compliance](compliance.md)).

**What if the gateway goes down?** Your applications cannot reach the models
until it is back — the same as with any proxy. For anything beyond a pilot,
run two or more instances behind a load balancer; the Compose file and the
Helm chart are built for that.

**Can we leave again?** Yes. Because applications speak the standard OpenAI or
Anthropic API, leaving means pointing the base URL back at the provider and
using a provider key again.

**Who is behind it?** einfachllm is developed in Germany by Oleksandr
Levchenko and published as open source on GitHub. Bugs and feature requests:
[GitHub issues](https://github.com/einfachllm/einfachllm/issues);
security reports: [SECURITY.md](../SECURITY.md).

## Words you will meet in the docs

| Term | Meaning |
| --- | --- |
| **Provider** | Where models run: a cloud API (OpenAI, Anthropic, Mistral, Azure, Bedrock, Vertex) or your own runtime (Ollama, vLLM). |
| **Model** | A name your applications send (for example `mistral-large`), mapped by the gateway to a model at a provider. |
| **Alias** | One model name that points at several models, for fallback or load balancing. |
| **`ein_…` API key** | The key an application or person uses to call the gateway. Shown once, stored only as a hash. |
| **Master key** | The setup password for the very first sign-in to the console. Keep it out of application code; retire it once you have SSO or admin accounts. |
| **Organization / team / member** | Who belongs where. Limits and permissions apply down this chain and can only get stricter on the way down. |
| **Budget** | A spend limit (in money), in total or for a period, per team member, team or organization. |
| **Rate limit (RPM / TPM)** | Requests per minute / tokens per minute. |
| **Guardrail** | A check on prompts or answers, for example PII redaction. |
| **Region** | Where a provider runs: on-prem (`local`) or a continent. All regions are open by default; close them for the whole deployment, or give an organization its own list. |
| **SSO / OIDC** | Sign-in with your company's existing identity provider. |
| **SCIM** | Your identity provider tells einfachllm about new and departed users automatically. |
| **MCP** | Model Context Protocol: a standard way for AI tools such as Claude Code to call external tools. einfachllm can serve MCP tool servers behind the same keys. |
| **A2A** | Agent-to-agent: one AI agent calling another. einfachllm can sit in between and attribute and limit those calls. |
| **Admin console** | The web UI at `/admin/app` where you configure everything. |
