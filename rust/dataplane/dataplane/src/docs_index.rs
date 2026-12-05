//! `GET /llms.txt`: the machine-readable docs index.
//!
//! Follows the llms.txt convention: a short Markdown file pointing an agent at
//! the project's key docs and live endpoints, so it can evaluate the gateway
//! without crawling. Served verbatim and public, like the gateway's, and kept
//! as one constant for the same reason the gateway does — a checked-in file
//! would drift from what the server returns.

pub const LLMS_TXT: &str = r#"# einfachllm

> Sovereign, EU-first, OpenAI-compatible LLM gateway. Self-hostable on Kubernetes
> with no mandatory SaaS callbacks; provable no non-EU egress (a key's
> `allow_non_eu` is capped by its organization's); per-key/team/model rate limits,
> hierarchical budgets, hashed API keys, and content-free audit logging. Routing
> metadata lives in the database (YAML seeds an uninitialized store once); API
> keys live hashed in Postgres.

## Docs
- [Rendered documentation](docs): this gateway's handbook and operator reference, served at `/docs`
- [Introduction](https://github.com/einfachllm/einfachllm/blob/main/docs/introduction.md): what einfachllm is, the problem it solves, fit, cost, adoption path, glossary
- [Quickstart](https://github.com/einfachllm/einfachllm/blob/main/docs/quickstart.md): install (local, Docker Compose, standalone), browser setup, first request
- [Kubernetes deploy](https://github.com/einfachllm/einfachllm/blob/main/docs/deploy-kubernetes.md): Helm chart, external Postgres, HPA, Redis, tenancy sync
- [Configuration](https://github.com/einfachllm/einfachllm/blob/main/docs/configuration.md): every configuration field + sovereignty rules
- [Providers](https://github.com/einfachllm/einfachllm/blob/main/docs/providers.md): supported providers and protocols, per-protocol endpoint matrix, OpenAI-compatible and unsupported providers
- [Database metadata](https://github.com/einfachllm/einfachllm/blob/main/docs/database-metadata.md): DB-owned providers/models/tenancy and cold-start YAML seed
- [Secrets](https://github.com/einfachllm/einfachllm/blob/main/docs/secrets.md): `${ENV_VAR}`, encrypted DB credentials, local store, and secret managers
- [Budgets & rate limits](https://github.com/einfachllm/einfachllm/blob/main/docs/budgets-and-rate-limits.md): budgets, RPM/TPM, limit policies, optional Redis sharing
- [Guardrails](https://github.com/einfachllm/einfachllm/blob/main/docs/guardrails.md): on-prem PII redaction/DLP, MCP tool-call guardrails, gated SaaS moderation
- [Admin login](https://github.com/einfachllm/einfachllm/blob/main/docs/admin-auth.md): passwords, invite links, TOTP 2FA, passkeys
- [SSO](https://github.com/einfachllm/einfachllm/blob/main/docs/sso.md): OIDC/ADFS/Entra/Okta login, team group mappings, Keycloak dev setup
- [SCIM](https://github.com/einfachllm/einfachllm/blob/main/docs/scim.md): push-based user provisioning and key revocation on offboarding
- [Delegation](https://github.com/einfachllm/einfachllm/blob/main/docs/delegation.md): agent acting on behalf of a human (Entra OBO / Keycloak token exchange)
- [Agent chains](https://github.com/einfachllm/einfachllm/blob/main/docs/agent-chains.md): agent-to-agent `/a2a` chain attribution and chain-only attenuation
- [Workload identity](https://github.com/einfachllm/einfachllm/blob/main/docs/workload-identity.md): Kubernetes ServiceAccount tokens instead of static agent keys
- [Operations](https://github.com/einfachllm/einfachllm/blob/main/docs/operations.md): CLI commands, Compose overlays, backups, upgrades, key lifecycle
- [Migrations](https://github.com/einfachllm/einfachllm/blob/main/docs/migrations.md): schema ledger (`einfachllm migrate`) and migration workflow
- [Observability](https://github.com/einfachllm/einfachllm/blob/main/docs/observability.md): OTLP/Langfuse/Prometheus export, rollups, S3 usage export
- [Alerts](https://github.com/einfachllm/einfachllm/blob/main/docs/alerts.md): budget threshold notifications (webhook, SMTP email)
- [Compliance](https://github.com/einfachllm/einfachllm/blob/main/docs/compliance.md): audit log, retention, tamper-evident export, SIEM feed
- [API](https://github.com/einfachllm/einfachllm/blob/main/docs/api.md): OpenAI / MCP / A2A / admin / stats endpoints, error envelopes, 429 semantics
- [Architecture](https://github.com/einfachllm/einfachllm/blob/main/docs/architecture.md): request lifecycle, startup, off-hot-path metering, cross-pod model
- [Development](https://github.com/einfachllm/einfachllm/blob/main/docs/development.md): building from source, test/lint/fmt loop, extending, release packaging
- [Changelog](https://github.com/einfachllm/einfachllm/blob/main/CHANGELOG.md): release notes, newest first (Keep a Changelog)

## API
- [Health](health): liveness probe (`{"status": "ok", "version": ...}`)

## Endpoints
- `POST /v1/chat/completions`: OpenAI-compatible chat (streaming + non-streaming)
- `POST /v1/responses`: OpenAI Responses API (native or translated to chat)
- `POST /v1/messages`: Anthropic-compatible chat (streaming + non-streaming)
- `POST /v1/messages/count_tokens`: token count for an Anthropic-style request
- `POST /v1/embeddings`: OpenAI-compatible embeddings
- `POST /v1/rerank`: rerank documents against a query
- `GET /v1/models`: models visible to the calling key (allowlist-filtered)

## Repo
- [README](https://github.com/einfachllm/einfachllm/blob/main/README.md): overview, quick start, documentation map
"#;
