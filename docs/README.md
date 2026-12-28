# einfachllm documentation

einfachllm is a self-hostable, OpenAI-compatible LLM gateway:
one front door, on your own server, for all of your organization's AI traffic.

- **New to einfachllm?** Start with [What is einfachllm?](introduction.md) — what a gateway is, what problem it solves, whether it fits, and how to adopt it.
- **Using the gateway** (you were given an `ein_…` key)? Read the [end-user handbook](../site/handbook/index.md).
- **Deploying and operating the gateway?** Start with the grouped guides below.

## Start & deploy

| Doc | What it covers |
| --- | --- |
| [introduction.md](introduction.md) | Plain-language introduction for newcomers: what an LLM gateway is, what einfachllm solves, fit, cost, adoption path, glossary |
| [quickstart.md](quickstart.md) | Install (local binary, Docker Compose, or standalone image), optional terminal setup with `einfachllm init`, browser setup, first key, and first request |
| [deploy-kubernetes.md](deploy-kubernetes.md) | Production deployment with the Helm chart, external Postgres, HPA, Redis, and tenancy sync |

## Configure & govern

| Doc | What it covers |
| --- | --- |
| [configuration.md](configuration.md) | Configuration reference (`runtime`, `routing`, `governance`, `access`, `observability`, `upstreams`, `tenancy`) and sovereignty rules |
| [database-metadata.md](database-metadata.md) | How live metadata lives in the DB (draft/publish/reload) and why YAML is cold-start seed only |
| [secrets.md](secrets.md) | Supplying secrets via `${ENV_VAR}`, encrypted DB credentials, local store, or external secret managers |
| [routing.md](routing.md) | Aliases, routing strategies, fallback, session affinity and local-first overflow |
| [budgets-and-rate-limits.md](budgets-and-rate-limits.md) | Budget policies, RPM/TPM limit policies, enforcement semantics, and optional Redis sharing |
| [guardrails.md](guardrails.md) | On-prem PII redaction/DLP, MCP tool-call guardrails, and gated SaaS moderation |
| [response-cache.md](response-cache.md) | Opt-in exact-match response cache per team or key: cache policies, storage, purge, metrics |
| [stateful-responses.md](stateful-responses.md) | Opt-in: the gateway stores conversations for `previous_response_id` in the Responses API, encrypted |

## Access & identity

| Doc | What it covers |
| --- | --- |
| [admin-auth.md](admin-auth.md) | Passwords, invite links, TOTP 2FA, passkeys, and retiring the master key from UI login |
| [sso.md](sso.md) | OIDC single sign-on (ADFS, Keycloak, Entra, Okta), team group mappings, and JIT provisioning |
| [scim.md](scim.md) | SCIM 2.0 user provisioning and automatic key revocation on offboarding |

## Agents

| Doc | What it covers |
| --- | --- |
| [delegation.md](delegation.md) | Agent acting on behalf of a human (Entra OBO / Keycloak token exchange) |
| [agent-chains.md](agent-chains.md) | Agent-to-agent calls via `/a2a`, chain attribution, and chain-only attenuation |
| [workload-identity.md](workload-identity.md) | Authenticating Kubernetes agent pods with projected ServiceAccount tokens instead of static keys |
| [openbot.md](openbot.md) | Running CopilotKit's OpenBot through the gateway, with one shared identity or one per agent |

## Operate & observe

| Doc | What it covers |
| --- | --- |
| [operations.md](operations.md) | CLI commands, Docker Compose overlays/resets, backups, upgrades/rollbacks, key lifecycle, emergency stop, and health checks |
| [migrations.md](migrations.md) | Schema ledger (`einfachllm migrate`), Kubernetes init/job modes, and adding migrations |
| [observability.md](observability.md) | OTLP, Langfuse, Prometheus `/metrics`, latency split, rollups, and S3 usage export |
| [alerts.md](alerts.md) | Budget threshold notifications via Slack-compatible webhooks or SMTP email |
| [compliance.md](compliance.md) | Hash-chained audit log, retention, tamper-evident export, SIEM feed, and opt-in content audit |

## Reference & development

| Doc | What it covers |
| --- | --- |
| [api.md](api.md) | OpenAI-compatible `/v1`, `/mcp`, `/a2a`, admin, and stats APIs plus error envelopes |
| [architecture.md](architecture.md) | Request lifecycle, startup sequence, off-hot-path metering, and cross-pod consistency |
| [development.md](development.md) | Building from source, tests (golden, route-access, tenant-scope), load testing, and release packaging |
| [licensing.md](licensing.md) | AGPL-3.0 permissions and obligations, commercial license, trademark, and contributions (CLA) |
| [CHANGELOG.md](../CHANGELOG.md) | Release notes, newest first (Keep a Changelog) |

Contributor and coding-agent operating rules live in [`AGENTS.md`](../AGENTS.md).
