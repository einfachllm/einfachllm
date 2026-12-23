# Developer guide

Building einfachllm from source, running the local test gates, extending
protocols/migrations, and packaging releases. Read this to build, test and
operate your own copy — AGPL users and testers need it, and no contribution is
required to.

What the project accepts from outside is narrower than what this guide covers:
bug reports and feature requests are welcome, bug-fix pull requests are accepted
after an issue confirms the problem, and pull requests that add features are not
accepted at all. [`CONTRIBUTING.md`](../CONTRIBUTING.md) states the policy and the
reasons; [`AGENTS.md`](../AGENTS.md) is the maintainer's own operating file and
documents the review bar every change is held to.

## Build from source

Prerequisites: Rust stable ([rustup](https://rustup.rs)) and Node 22 (only if
building the admin SPA or docs site).

```bash
# Optional static assets (both are gitignored build outputs):
(cd frontend && npm ci && npm run build)               # -> frontend/dist (admin UI)
(cd site && npm ci && SITE_BASE=/docs/ npm run build)  # -> site/.vitepress/dist (/docs)

# Gateway binary (cargo workspace root is rust/dataplane/):
(cd rust/dataplane && cargo build --release)           # -> target/release/einfachllm
```

The binary locates the SPA at the first existing path among
`EINFACHLLM_SPA_DIR`, `static/app` beside the executable, `frontend/dist`
relative to cwd, and `/app/static/app`. The docs site follows the same search
order (`EINFACHLLM_DOCS_DIR`, `static/docs`, `site/.vitepress/dist`,
`/app/static/docs`). Both are optional; without them `/admin/app` or `/docs`
return `404` and the APIs keep working.

## Running locally

Fastest loop (auto-seeded SQLite data dir outside the repo; see
[operations.md](operations.md#cli-commands)):

```bash
cargo run --manifest-path rust/dataplane/Cargo.toml --bin einfachllm -- serve --no-browser
```

Against a local `config/einfachllm.yaml` (copied from `.example`, gitignored —
every `${…}` placeholder must resolve):

```bash
cp config/einfachllm.yaml.example config/einfachllm.yaml
OPENAI_API_KEY=unused SSO_CLIENT_SECRET=unused \
  EINFACHLLM_CONFIG_DIR=config EINFACHLLM_MASTER_KEY="$(head -c 32 /dev/urandom | base64)" \
  cargo run --manifest-path rust/dataplane/Cargo.toml --bin einfachllm -- gateway --host 127.0.0.1
```

For live frontend development against a running gateway on `:8000`, run
`npm run dev` in `frontend/`.

## Test, lint & format gates

`.github/workflows/ci.yml` runs the cargo gates hermetically on every pull
request and push to `main` — `cargo fmt --check`, `cargo clippy --release
--locked` and `cargo test --locked`. CI is a net, not a substitute: run all four
from `rust/dataplane/` before pushing (`--locked` on the cargo subcommands that
accept it), since CI does not run the `--release` build:

```bash
cargo build --release --locked
cargo test --locked
cargo clippy --release --locked -- -D warnings
cargo fmt --check
```

Targeted runs while iterating:

```bash
cargo test -p einfachllm-core <name>
cargo test -p einfachllm --bin einfachllm <name>
cargo test --test golden
```

Service-gated tests (Redis shared rate limits, multipod, Postgres schema and
golden replay) are `#[ignore]`d and require live services — run the full
ignored set, not a single name filter:

```bash
REDIS_URL=redis://127.0.0.1:6379/0 \
POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
  cargo test -p einfachllm-core -- --ignored

POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres \
  cargo test -p einfachllm -- --ignored
```

Validate Markdown links after doc edits:

```bash
cargo run --manifest-path rust/dataplane/Cargo.toml --bin einfachllm -- docs check docs README.md rust/dataplane/README.md
```

### Test suites

- **Golden test (`dataplane/tests/golden.rs`):** Boots the real binary against
  a fresh SQLite DB and the in-process fake upstream
  (`tests/support/fake_upstream.rs`), replays the full scenario list, scrubs
  volatile fields, and diffs against `tests/golden_expected.json`.
  - After an **intended** behavior change, re-record in the same commit:
    `GOLDEN_RECORD=1 cargo test --test golden`, then run
    `cargo test --test golden` twice to verify determinism.
  - Never record from the ignored Postgres run — a Postgres-only diff is a
    dialect bug.
- **Route-access test (`dataplane/tests/route_access.rs`):** Reads
  `einfachllm routes` (`dataplane/src/routes.rs`) and probes every route ×
  method without credentials (must be `401`) and with a zero-permission session
  (`permission` routes must be `403`). A unit test forbids `.route(`/`.nest(`/`.merge(` outside `routes.rs`.
- **Tenant-scope test (`dataplane/tests/tenant_scope.rs`):** Seeds multiple
  orgs/teams and probes every tenant-scoped route and listing with foreign IDs
  and filters to verify zero cross-tenant reads or writes.
- **Load testing (`loadtest/`):** Reproducible k6 rig with pinned CPU/memory.
  See [loadtest/README.md](../loadtest/README.md).

## Layout

- `rust/dataplane/core/` (`einfachllm-core`): config, auth, RBAC, limits,
  guardrails, metering, audit, stats, schema ledger (`core/schema/`).
- `rust/dataplane/dataplane/` (`einfachllm`): HTTP handlers (`proxy.rs`,
  `*_api.rs`), MCP/A2A gateways, CLI (`cli.rs`, `admin_cli.rs`), bootstrap,
  reload, integration tests.
- `frontend/`: React + Vite + TS + Tailwind admin SPA.
- `site/`: VitePress landing page and end-user handbook (`handbook/`), English only.
- `config/`: Example first-start seed (`einfachllm.yaml.example`; a `teams/`
  subdirectory is an optional local seed — see
  [configuration.md](configuration.md#one-governance-file-per-team-teamsidyaml)).
- `deploy/helm/einfachllm/`: Helm chart.
- Do not hand-edit `Cargo.lock`, `core/schema/baseline_*.sql`, or `golden_expected.json`.

## Adding a provider, protocol, or migration

- **Provider / model / alias:** Add via the UI or structured metadata API and
  publish with `POST /admin/reload` — no code change for OpenAI, Anthropic,
  Bedrock, Azure OpenAI, or Vertex AI providers.
- **New wire protocol:** Add an adapter in `dataplane/src/` (or `core/src/config/`),
  add a `protocol` enum variant in `core/src/config/schema.rs`, and add golden
  cases covering chat, streaming, feature endpoints, and real credential checks
  in `fake_upstream.rs`.
- **New `SettingsConfig` field:** Also place it in the `LAYOUT` table of
  `core/src/config/layout.rs`.
- **Database migration:** Append a `Migration { id, sqlite, postgres }` to
  `MIGRATIONS` in `core/src/schema.rs` without editing baselines. Full
  workflow: [migrations.md](migrations.md#adding-a-migration).

## Release archives

Pushing a tag `v<version>` (matching the Cargo workspace version) runs
`.github/workflows/build-release.yml`, building Linux, macOS and Windows
archives (`x86_64` and `aarch64` each) and `ghcr.io/einfachllm/einfachllm:<version>` / `:latest`.

The workflow signs what it publishes with its GitHub OIDC identity (no key to
manage): build-provenance attestations for the archives and `SHA256SUMS`, a
cosign bundle `SHA256SUMS.sigstore.json`, and a cosign signature, provenance
attestation and SBOM on the image digest. `SECURITY.md` ("Verifying a
release") has the commands users run to check them.

To package an archive manually:

```bash
sh scripts/package-release.sh                # builds SPA, docs, binary (--locked), smoke-tests, writes dist/
sh scripts/test-install.sh                   # tests install.sh against a local fake release
```

Archives must be named
`einfachllm-<version>-<linux|macos>-<x86_64|aarch64>.tar.gz` or
`einfachllm-<version>-windows-<x86_64|aarch64>.zip` with one top-level
directory containing the binary and `static/`. Build Linux archives on the
oldest supported glibc (e.g. Debian bookworm) and macOS Intel archives with
`--target x86_64-apple-darwin`, then run
`sh scripts/package-release.sh --sums-only` across the combined `dist/`
directory before uploading with `dist/SHA256SUMS`.
