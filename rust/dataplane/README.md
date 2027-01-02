# `rust/dataplane/`

Cargo workspace for the single-binary `einfachllm` gateway.

- **Operator docs & CLI reference:** [`docs/operations.md`](../../docs/operations.md)
- **Architecture & request lifecycle:** [`docs/architecture.md`](../../docs/architecture.md)
- **Developer workflow, tests & adding providers:** [`docs/development.md`](../../docs/development.md)
- **Schema ledger & migrations:** [`docs/migrations.md`](../../docs/migrations.md)

## Workspace layout

- **`core/` (`einfachllm-core`)** — shared library: database pool & `dbx`, key auth & `LISTEN`/`NOTIFY` cache invalidation, RBAC/sessions/OIDC/WebAuthn/TOTP, config loader/schema/snapshot (`config/`), schema ledger (`schema`), errors, limits & Redis store (`limits/`), guardrails, metering, audit/inference-audit sinks, retention, alerts, SIEM, Langfuse, Prometheus metrics, stats/rollups, delegation, workload identity, and chains.
- **`dataplane/` (`einfachllm`)** — library (`lib.rs`, `extension.rs`) + thin binary (`main.rs`): CLI (`cli.rs`, `admin_cli.rs`), bootstrap (`bootstrap.rs`), hot reload (`reload.rs`), `/v1` proxy & protocol adapters (`proxy.rs`, `routing.rs`, `sse.rs`, `anthropic.rs`, `messages.rs`, `bedrock.rs`, `azure.rs`), MCP/A2A gateways (`mcp.rs`, `a2a.rs`), admin/identity APIs (`*_api.rs`), static SPA/docs handlers (`spa.rs`, `docs_site.rs`, `docs_index.rs`), and integration tests (`tests/{golden,route_access,tenant_scope,shared_config,extensions}.rs`).

## Quick commands

Run from `rust/dataplane/`:

```bash
cargo build --release --locked
cargo test --locked
cargo clippy --release --locked -- -D warnings
cargo fmt --check
```

Run locally without pre-writing config:

```bash
cargo run --release --bin einfachllm -- serve --no-browser
```

Re-record golden expectations after an intentional behavior change:

```bash
GOLDEN_RECORD=1 cargo test --test golden
```

## Server environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `EINFACHLLM_MASTER_KEY` | this or the next is required (`gateway`) | Break-glass admin bearer; encryption root when no encryption key is set (`serve` generates one) |
| `EINFACHLLM_ENCRYPTION_KEY` | — | Encryption root and session signing key; opens nothing |
| `DATABASE_URL` | `sqlite://./einfachllm.db` | SQLite (`sqlite://…`) or Postgres (`postgresql://…`) DSN |
| `EINFACHLLM_CONFIG_DIR` | `config` | Cold-start YAML seed directory (ignored once DB metadata exists) |
| `EINFACHLLM_HOME` | OS data dir | Data directory for `einfachllm serve` |
| `EINFACHLLM_SPA_DIR` | auto-discovered | Override path to built admin SPA (`frontend/dist`) |
| `EINFACHLLM_DOCS_DIR` | auto-discovered | Override path to built VitePress docs (`site/.vitepress/dist`) |
| `EINFACHLLM_SECRET_DIR` | — | Local file secret store (`${local:…}`) |
| `EINFACHLLM_CONFIG_EDITOR` | enabled | Set to `off` to disable metadata writes via API/UI |
| `FORWARDED_ALLOW_IPS` | loopback | Trusted proxy IPs/CIDRs for `X-Forwarded-*` (never `*`) |
| `EINFACHLLM_ADMIN_ALLOWED_IPS` | unset | Replaces `access.admin_allowed_ips` while set: a comma-separated list, or `*` for every address. The way back in when the list is wrong ([admin-auth.md](../../docs/admin-auth.md#allowed-addresses)). |
| `DP_DB_MAX_CONNECTIONS` | `8` | Max DB pool connections |
| `DP_DB_ACQUIRE_TIMEOUT_SECS` | `3` | Longest a request waits for a Postgres connection before it fails |
| `DP_MAX_RESPONSE_BYTES` | `67108864` | Max buffered non-streaming upstream response bytes |
| `DP_DRAIN_TIMEOUT_SECS` | `15` | Seconds open requests may finish after SIGTERM before they are ended and their usage recorded |
| `DP_HEADER_READ_TIMEOUT_SECS` | `75` | Seconds an inbound connection may take to send a complete request head; also how long an idle keep-alive connection is held. Keep it above your reverse proxy's upstream keep-alive idle timeout |
| `DP_LISTEN` | `127.0.0.1:18100` | Listen address for bare `einfachllm` invocation |

`EINFACHLLM_MASTER_KEY`, `EINFACHLLM_ENCRYPTION_KEY` and `DATABASE_URL` accept `${…}` secret references.
