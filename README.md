<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/einfachllm-lockup-dark.svg">
  <img src="brand/einfachllm-lockup-light.png" alt="einfachllm" width="380">
</picture>

[![Release](https://img.shields.io/github/v/release/einfachllm/einfachllm?style=flat-square)](https://github.com/einfachllm/einfachllm/releases)
[![CI](https://github.com/einfachllm/einfachllm/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/einfachllm/einfachllm/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/einfachllm/einfachllm/badge)](https://scorecard.dev/viewer/?uri=github.com/einfachllm/einfachllm)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=flat-square)](LICENSE)
![Language](https://img.shields.io/badge/Rust-stable-orange?style=flat-square)

**Try the console:** open a page below, then click its picture to use it live in
your browser, on example data. Nothing to install.

<details name="demo" open>
<summary><b>Dashboard</b>: traffic, cost and health at a glance</summary>
<a href="https://einfachllm.github.io/einfachllm/live/"><img src="docs/readme-demo/dashboard.png" width="880" alt="einfachllm console, Dashboard page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Playground</b>: try and compare models</summary>
<a href="https://einfachllm.github.io/einfachllm/live/playground"><img src="docs/readme-demo/playground.png" width="880" alt="einfachllm console, Playground page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Teams</b>: their budgets and AI Act risk classes</summary>
<a href="https://einfachllm.github.io/einfachllm/live/teams"><img src="docs/readme-demo/teams.png" width="880" alt="einfachllm console, Teams page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Keys</b>: one key per person or application</summary>
<a href="https://einfachllm.github.io/einfachllm/live/keys"><img src="docs/readme-demo/keys.png" width="880" alt="einfachllm console, Keys page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Models</b>: local and cloud models in one list</summary>
<a href="https://einfachllm.github.io/einfachllm/live/models"><img src="docs/readme-demo/models.png" width="880" alt="einfachllm console, Models page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Policies</b>: budgets and rate limits</summary>
<a href="https://einfachllm.github.io/einfachllm/live/policies"><img src="docs/readme-demo/policies.png" width="880" alt="einfachllm console, Policies page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Audit</b>: who changed what, and when</summary>
<a href="https://einfachllm.github.io/einfachllm/live/audit"><img src="docs/readme-demo/audit.png" width="880" alt="einfachllm console, Audit page with example data. Click to launch the live console."></a>
</details>
<details name="demo">
<summary><b>Compliance</b>: EU AI Act overview per team</summary>
<a href="https://einfachllm.github.io/einfachllm/live/compliance"><img src="docs/readme-demo/compliance.png" width="880" alt="einfachllm console, Compliance page with example data. Click to launch the live console."></a>
</details>

**einfachllm is one front door for all of your company's AI traffic.** You run
it on your own server; your applications, scripts and tools such as Claude Code
send their AI requests to it instead of straight to OpenAI, Anthropic, Mistral
or a local model. In that one place you decide who may use which model, how
much they may spend, and which regions their data may go to — and you can see
what everything costs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/gateway-flow-dark.svg">
  <img src="docs/gateway-flow-light.svg" width="880" alt="Teams' apps, agents and tools such as Claude Code send their AI requests to einfachllm on your server. It checks keys, budgets, limits and region rules, writes the audit log, and routes each request to a local LLM (Ollama, vLLM) or a cloud LLM (Mistral, Azure OpenAI, Anthropic); a request over budget is blocked.">
</picture>

Your developers change two settings — the base URL and the key — and keep
using the OpenAI or Anthropic SDKs they already have. Open source (AGPL-3.0),
self-hosted, built in Germany, **no external dependencies and no telemetry**.

**New here?** Read **[What is einfachllm?](docs/introduction.md)** — a
ten-minute introduction for CTOs and team leads who have heard of AI gateways
but never run one: the problem it solves, what it costs, whether it fits, and
how to adopt it step by step.

**[Introduction](docs/introduction.md)** · **[Quickstart](docs/quickstart.md)** ·
**[Operator docs](docs/README.md)** · **[API reference](docs/api.md)** ·
**[Changelog](CHANGELOG.md)** · **[Security policy](SECURITY.md)**

## Is it for you?

einfachllm pays off once AI use in your company is more than one developer and
one provider. Typical signs:

- provider API keys are scattered across `.env` files, CI secrets and laptops,
  and nobody knows who has which;
- the monthly AI bill is a surprise, and you cannot say which team caused it;
- customers or your works council ask where prompts and data go, and you need
  to prove they stay in the EU;
- you want to switch providers, add a fallback or try a local model without
  changing code in every application;
- you want people to use Claude Code or other AI tools without handing out
  provider keys, and to cut access off when someone leaves.

You still need a model to talk to: a provider account (for example Mistral or
OpenAI) or a local runtime such as Ollama. einfachllm routes to models; it does
not host them.

## Why einfachllm

- **One binary, nothing to bolt on.** The `/v1` API, the admin API and SPA, the
  MCP and A2A gateways and the schema migrator ship in one Rust binary. SQLite
  for a single machine, Postgres for replicas. No telemetry, no phone-home.
- **OpenAI-compatible, plus the native shapes.** `/v1/chat/completions`,
  `/v1/responses`, Anthropic-native `/v1/messages`, the Gemini API's
  `generateContent` (Gemini CLI), embeddings and rerank —
  with fallback and retries across providers (OpenAI, Anthropic,
  AWS Bedrock, Azure OpenAI, Google Vertex AI, local Ollama).
- **Agents as first-class citizens.** Serve MCP servers (stdio and HTTP,
  OAuth, tool-access policies, argument rules) and A2A agents (agent identity,
  delegation chains, chain attribution) with the same governance as keys. MCP
  `2025-06-18` and `2026-07-28` work side by side, and Codex keeps its editing
  tools on local models.
- **Budgets and rate limits that bite.** Versioned limit policies per member,
  team and organization; calendar-period budgets with alerts before they blow.
  An emergency stop refuses every key of a team or organization at once.
- **Enterprise access, self-hosted.** OIDC single sign-on, SCIM provisioning,
  orgs and teams, RBAC with custom roles, invite flows — all database-owned,
  all in your instance.
- **Guardrails in the gateway.** Prompts, responses, tool calls, MCP
  arguments and results are inspected before they reach the model or the
  caller.
- **A tamper-evident audit log.** Every security-relevant change is recorded
  in a hash-chained, exportable trail.
- **You decide where data goes.** Every provider names its region (on-prem or a
  continent). All regions are open by default; close the ones you do not want
  for the whole deployment or per organization, and the gateway refuses to
  route there. Egress protection against cloud metadata and link-local
  addresses, on-prem models welcome.

## Quick start

Try it on one machine in about 15 minutes. You need Linux, macOS, Windows or
Docker, and either a provider API key or a local Ollama with one model pulled.
Pick one of the three options, then [sign in](#sign-in). The
[Quickstart guide](docs/quickstart.md) walks through every step, including
Windows and what to click in the setup wizard.

### 1. Local app (native binary, SQLite — no Docker)

On Linux or macOS, this installs the latest release binary (checksum verified,
no root, into `~/.local`) and launches the gateway with a local admin UI:

```bash
curl -fsSL https://raw.githubusercontent.com/einfachllm/einfachllm/main/install.sh | sh
einfachllm serve
```

The terminal shows the path of the `master-key` file. To choose the admin pages
and the first provider in the terminal, run `einfachllm init` before the first
`einfachllm serve`.

### 2. Docker (prebuilt image, SQLite — no repo checkout)

Runs the published image directly with a named volume for SQLite, config and
secrets:

```bash
docker run -d --name einfachllm -p 127.0.0.1:8000:8000 \
  -v einfachllm-data:/home/app \
  -e EINFACHLLM_CONFIG_DIR= \
  ghcr.io/einfachllm/einfachllm:latest \
  einfachllm serve --host 0.0.0.0 --port 8000 --no-browser
```

Read the generated master key from the container:

```bash
docker exec einfachllm cat /home/app/.local/share/einfachllm/master-key
```

### 3. Docker Compose (local build + Postgres + load balancer)

Clone the repository and build/start the stack locally — no files to copy:

```bash
git clone https://github.com/einfachllm/einfachllm.git
cd einfachllm
# 32+ random characters; shorter keys are refused at startup
grep -qs ^EINFACHLLM_MASTER_KEY= .env ||
  echo "EINFACHLLM_MASTER_KEY=$(head -c 32 /dev/urandom | base64)" >> .env
docker compose up --build
```

The master key is now in `.env`. Keep that file: later starts need the same key.
It is the only key you need to start. Once SSO or a personal admin login works,
we recommend adding a
[separate encryption key](docs/admin-auth.md#running-without-a-master-key), which
lets you turn the master key off. Both keys can also come
[from a vault](docs/secrets.md#keeping-the-gateways-keys-in-a-vault).

### Sign in

Open `http://localhost:8000/admin/app`, sign in with the master key, and follow
the setup wizard to connect a provider, pick a model, mint an `ein_…` API key,
and send a test request.

See the **[Quickstart guide](docs/quickstart.md)** for troubleshooting, your
first API call, and production prerequisites.

## Stack overview

![einfachllm Docker Compose stack](docs/compose-stack.svg)

The base Docker Compose stack runs `gateway-lb` (nginx on `:8000`), `gateway`
(horizontally scalable), and `postgres`. Optional overlays add Redis, a dev
Keycloak SSO stand-in (in production, connect your existing corporate OIDC IdP),
Prometheus + Grafana, HashiCorp Vault, and Langfuse v3 — see
[Docker Compose overlays](docs/operations.md#docker-compose-overlays) or run
them all together with `start-compose-stack.sh.example`. For multi-replica
production HA & high-load deployments, see the
**[Kubernetes HA architecture](docs/deploy-kubernetes.md#production-hardening)**.

## Where to find what

| You want to… | Start here |
| --- | --- |
| **Understand what einfachllm is and whether you need it** | [Introduction](docs/introduction.md) |
| **Use the gateway** (you received an `ein_…` key) | [User handbook](site/handbook/index.md) |
| **Deploy locally or with Docker** | [Quickstart](docs/quickstart.md) |
| **Deploy on Kubernetes** | [Kubernetes (Helm)](docs/deploy-kubernetes.md) |
| **Configure providers, models & policies** | [Configuration](docs/configuration.md) · [Budgets & rate limits](docs/budgets-and-rate-limits.md) · [Secrets](docs/secrets.md) |
| **Set up SSO, SCIM or admin login** | [Admin login](docs/admin-auth.md) · [SSO](docs/sso.md) · [SCIM](docs/scim.md) |
| **Run in production** (CLI, Compose overlays, backups, upgrades) | [Operations](docs/operations.md) · [Observability](docs/observability.md) · [Compliance](docs/compliance.md) |
| **Browse the full operator reference** | [docs/README.md](docs/README.md) (also served at `/docs` and `/llms.txt`) |
| **Build from source or contribute** | [Developer guide](docs/development.md) · [CONTRIBUTING.md](CONTRIBUTING.md) |

## Key API surfaces

- **LLM APIs:** `POST /v1/chat/completions`, `/v1/responses`, `/v1/messages` (Anthropic native / Claude Code), `/v1beta/models/{model}:generateContent` (Gemini native / Gemini CLI), `/v1/embeddings`, `/v1/rerank`, `GET /v1/models`
- **Agent gateways:** `/mcp` (MCP servers) and `/a2a/{agent}` (A2A agents)
- **Admin & ops:** `/admin/app` (SPA), `/admin/*` (API), `/health`, `/health/ready`, `/metrics`, `/docs`, `/llms.txt`

Full endpoint reference: [docs/api.md](docs/api.md).

## Community & support

- **Bugs and feature requests:** open a [GitHub issue](https://github.com/einfachllm/einfachllm/issues/new/choose).
- **Vulnerabilities:** never in a public issue — follow [SECURITY.md](SECURITY.md) (private reporting, 72-hour acknowledgement).
- **Questions, commercial license and support:** info@levchenko-it.com.

## Contributing

Bug reports with a reproduction, security reports, feature requests, 
and deployment/testing reports are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

Code is welcome only after the maintainer has accepted an issue for it, for bug
fixes as well as features. So open an issue first and wait for that before you
write the code; a pull request without an accepted issue is closed without a
review. The review bar here spans the golden suite, route-access and tenant-scope
tests and two SQL dialects, and one person reviews it all.

Need something that does not exist, on a deadline? Ask about sponsored
development: info@levchenko-it.com. The project follows the
[Code of Conduct](CODE_OF_CONDUCT.md); [docs/development.md](docs/development.md)
covers building from source and the test gates.

## Acknowledgements

Thank you to [LiteLLM](https://github.com/BerriAI/litellm),
[agentgateway](https://github.com/agentgateway/agentgateway) and
[New API](https://github.com/QuantumNous/new-api). Their great ideas inspired
einfachllm and motivated us to build it. They are strong projects, so take a
look at them too when you choose a gateway.

einfachllm is an independent project, not affiliated with or endorsed by them.

## License

einfachllm is [AGPL-3.0-only](LICENSE) — see [NOTICE](NOTICE) and
[docs/licensing.md](docs/licensing.md) for what that permits and requires. A
commercial license (including white-labeling) and support are available from
the licensor, Oleksandr Levchenko: info@levchenko-it.com.
