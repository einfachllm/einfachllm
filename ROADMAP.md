# Roadmap

This document tracks the planned scope for the next release of `einfachllm`
(**v0.5.0**, following `v0.4.0`). It is a living plan: priorities and sequencing
may adjust as issues are refined and tested.

## v0.5.0 themes

| # | Workstream | Current baseline (`v0.4.0`) | Target for `v0.5.0` |
| --- | --- | --- | --- |
| 1 | **Semantic & exact caching** | Exact-match DB cache on non-streamed `/v1/chat/completions` ([`docs/response-cache.md`](docs/response-cache.md)); L1 exact + semantic phase 1 in PR `#59` | Land `#59`, then ship `#58`: streamed cache writes, `/v1/embeddings` + `/v1/responses` + `/v1/messages` exact caching, and async write-behind |
| 2 | **Org, provider & region hierarchy** | Global `providers` table; `region` is `local \| eu \| other` with `allow_non_eu` on org/team/key | Clear hierarchical separation between platform infrastructure (providers, regions) and tenant governance, with org-level provider/model visibility and catalog scoping |
| 3 | **Broader provider support** | 5 wire protocols (`openai`, `anthropic`, `bedrock`, `azure`, `vertex`); basic fake-upstream coverage | Deep test coverage and production parity for AWS Bedrock (`#11`), Azure OpenAI (`#25`), and Vertex AI, plus cleaner onboarding for OpenAI-compatible EU/self-hosted providers |
| 4 | **Load testing & comparison** | Reproducible k6 rig in [`loadtest/`](loadtest/README.md) with 5 targets; [`docs/performance/v0.3.0.md`](docs/performance/v0.3.0.md) covers `01-chat-nonstream` (`small`); hot-path metering optimizations (`#62`) landed on `main` | Add cache-hit scenario, then run and publish `docs/performance/v0.5.0.md` across streaming, ramp-to-break, budget hot-path, and cache-hit scenarios |
| 5 | **Documentation** | 24 operator guides in [`docs/`](docs/README.md) + VitePress site and end-user handbook in [`site/`](site/README.md) | Bring operator docs, provider guides, performance reports, and `site/` in sync with `v0.5.0`, verified by `einfachllm docs check` |

---

## 1. Semantic and exact caching

Exact-match caching for `/v1/chat/completions` shipped in `v0.4.0` (encrypted
at rest in Postgres/SQLite, per-team/key cache policies, `Cache-Control`
support, cache dashboard).

### Planned for v0.5.0

1. **Finish L1 exact cache + semantic caching phase 1 (PR `#59`)**
   - In-memory L1 cache ahead of DB lookups for low-latency exact hits.
   - Opt-in semantic similarity lookup per cache policy (embedding-based match
     within the same team/key scope and routing fingerprint).
2. **Streamed response caching (`#58`)**
   - Accumulate SSE content deltas in memory up to `MAX_STORED_BYTES` on
     `stream: true` misses and store once the stream finishes cleanly with
     `finish_reason: "stop"`, no tool calls, and passing output guardrails.
   - Applies to both exact and semantic writes so streaming chat UIs and SDKs
     populate as well as read the cache.
3. **Additional endpoints (`#58`)**
   - Exact caching for `/v1/embeddings` (deterministic responses; directly cuts
     RAG embedding cost and avoids redundant embedding calls on semantic cache
     misses).
   - Extend exact response caching to `/v1/responses` and `/v1/messages` under
     the same policy, encryption-at-rest, and `Cache-Control` semantics.
4. **Async write-behind (`#58`)**
   - Move cache DB upserts, expiry cleanup, and `max_entries` eviction off the
     HTTP response path into a bounded background worker while keeping L1
     updates immediate and shedding writes under saturation.

### Deferred / optional (post-v0.5.0 unless needed earlier)

- Optional in-process embedding backend (for air-gapped single-binary
  deployments without Ollama/TEI).
- Optional `pgvector` HNSW index when a single team/key scope exceeds tens of
  thousands of live semantic entries.

---

## 2. Hierarchical separation of organizations, providers, and regions

Today, tenancy (`organizations` -> `teams` -> `users` / `keys`) is scoped,
while `providers`, `models`, and `model_aliases` are global and `region` is a
flat attribute (`local`, `eu`, `other`) checked against `allow_non_eu`.

### Planned for v0.5.0

1. **Org-level provider and model visibility (catalog scoping)**
   - Allow platform admins to restrict which providers and models/aliases an
     organization can see, bind to teams/keys, and invoke.
   - Enforce org-level visibility consistently across:
     - `/v1` admission and routing (never route an org's request to a
       disallowed provider or model, even via fallback),
     - `/v1/models` and Playground model selectors,
     - Admin SPA catalog and key/team policy pickers,
     - `tests/tenant_scope.rs` (prove scoped readers and callers cannot
       discover or reference providers/models outside their org's grant).
2. **Clearer separation of platform infrastructure vs. tenant governance**
   - Make the boundary explicit in API, RBAC, and Admin SPA navigation:
     - **Platform layer:** providers, regions, upstream credentials, model
       definitions, and routing aliases.
     - **Organization layer:** allowed providers/models/regions, org budgets
       and limits, SSO/SCIM integration.
     - **Team & key layer:** narrower allowlists, cache/limit/budget policies,
       and `allow_non_eu` attenuation (child scopes can only restrict, never
       widen).
3. **Consistent region enforcement**
   - Surface provider region classification (`local` / `eu` / `other`) clearly
     in org catalog views, alias target summaries, and routing diagnostics so
     operators can audit why a target is eligible or excluded for an org/team.
   - Ensure cloud-specific region pinning (e.g. Bedrock EU inference profiles
     and ARNs) is enforced at both config validation and routing time.

### Later considerations

- Org-owned (BYOK) providers and credentials isolated per organization.
- Finer-grained jurisdiction allowlists beyond `local` / `eu` / `other`
  (e.g. country/sovereignty tags).

---

## 3. Broader provider support and cloud parity

`einfachllm` supports 5 wire protocols (`openai`, `anthropic`, `bedrock`,
`azure`, `vertex`). Before adding more protocols, `v0.5.0` focuses on
production-grade depth and parity across the existing cloud providers.

### Planned for v0.5.0

1. **AWS Bedrock deep coverage (`#11`)**
   - Unit and golden coverage for event-stream decoding edge cases (malformed
     frames, checksum mismatches, mid-stream exceptions and drops), SigV4
     signing edge cases, ARN/inference-profile validation, Bedrock error
     envelope mapping, retry-on-429/timeout handling, and EU ARN pinning at
     routing time.
   - Gated live-AWS integration tests (`--ignored`, same convention as
     Postgres/Redis tests) covering buffered and streaming invocations on
     chat, messages, and responses.
2. **Azure OpenAI deep coverage (`#25`)**
   - Deep unit and golden tests against the in-process fake upstream covering
     request/response wire formats, streaming, deployment and `api-version`
     handling, error mapping, and auth variants (`api_key` vs. Entra service
     principal / managed identity).
3. **Google Vertex AI parity**
   - Bring Vertex AI test and feature parity in line with Bedrock and Azure
     (service-account token refresh edge cases, regional endpoint enforcement,
     streaming and error mapping, golden coverage).
4. **Provider onboarding quality**
   - Document and test verified configurations for common OpenAI-compatible
     EU and self-hosted providers (Mistral, Scaleway, IONOS, Ollama, vLLM) so
     operators have copy-pasteable setups without guesswork.

### Later considerations

- Additional native wire protocols where OpenAI-compatibility falls short
  (e.g. Gemini API / AI Studio, Cohere native).
- Additional modalities such as `POST /v1/audio/speech` (`#39`).

---

## 4. Load testing and gateway comparison

The load-test rig in [`loadtest/`](loadtest/README.md) pins each service to
dedicated CPU cores and hard memory caps across 5 targets (`einfachllm`,
`litellm`, `kong`, `new-api`, `portkey`). The last published report is
[`docs/performance/v0.3.0.md`](docs/performance/v0.3.0.md) (`01-chat-nonstream`,
`small` profile). Hot-path metering improvements (`#62`) are already merged on
`main`.

### Planned for v0.5.0

1. **Add cache-hit load scenario**
   - Add a k6 scenario in [`loadtest/scenarios/`](loadtest/scenarios/) measuring
     exact-hit and semantic-hit latency, throughput, and CPU/RAM under load
     (alongside existing `00`–`09` scenarios).
2. **Run and publish `docs/performance/v0.5.0.md`**
   - Re-run the comparison against `litellm`, `kong`, `new-api`, and `portkey`
     (3 repetitions per target, median reported, full provenance) across:
     - `01-chat-nonstream` (baseline comparison with `v0.3.0`),
     - `02-chat-stream` (SSE streaming throughput and TTFB),
     - `03-ramp-to-break` (sustainable RPS ceiling per gateway),
     - `09-budget-hotpath` (live budget enforcement overhead),
     - cache-hit scenario (exact vs. miss comparison on `einfachllm`).
   - Attach raw run artifacts to the `v0.5.0` release (`loadtest-v0.5.0.tar.gz`)
     and generate SVG charts via `loadtest/tools/charts.py` for the report and
     docs site.

---

## 5. Documentation

Operator docs live in [`docs/`](docs/README.md) and are mirrored into the
VitePress site in [`site/`](site/README.md) alongside the end-user handbook in
[`site/handbook/`](site/handbook/index.md).

### Planned for v0.5.0

1. **Feature documentation parity**
   - Update [`docs/response-cache.md`](docs/response-cache.md) for L1 cache,
     semantic caching, streamed writes, `/v1/embeddings` / `/v1/responses` /
     `/v1/messages`, and tuning knobs.
   - Document org-level provider/model visibility, catalog scoping, and
     platform vs. org/team hierarchy across
     [`docs/configuration.md`](docs/configuration.md),
     [`docs/database-metadata.md`](docs/database-metadata.md), and
     [`docs/api.md`](docs/api.md).
2. **Provider setup & troubleshooting guides**
   - Add concise, verified setup recipes for AWS Bedrock (EU inference
     profiles, IAM), Azure OpenAI (Entra vs. API key, deployments), Vertex AI
     (service accounts, EU locations), and OpenAI-compatible EU/local
     providers.
3. **Performance & site updates**
   - Publish `docs/performance/v0.5.0.md` and link it from
     [`docs/README.md`](docs/README.md) and [`site/`](site/index.md).
   - Keep `einfachllm docs check` clean across `README.md`, `ROADMAP.md`,
     `docs/`, and `site/`.

---

## Suggested execution order

1. **Stabilize in-flight foundation:** merge PR `#59` (L1 + semantic cache
   phase 1).
2. **Build core `v0.5.0` features in parallel:**
   - Caching phase 2 (`#58`: streamed writes, `/v1/embeddings` + `/v1/responses`
     + `/v1/messages`, async write-behind).
   - Org-level provider/model visibility & catalog scoping (schema migration,
     admission/routing enforcement, SPA, `tenant_scope` + golden tests).
   - Cloud provider deep coverage (`#11` Bedrock, `#25` Azure OpenAI, Vertex
     parity).
3. **Benchmark & compare:** add cache-hit k6 scenario, run the full `v0.5.0`
   load-test matrix, and publish `docs/performance/v0.5.0.md`.
4. **Finalize docs & release:** sync [`docs/`](docs/README.md) and
   [`site/`](site/README.md), verify `einfachllm docs check` + full test gate
   (including Postgres/Redis ignored suites), and cut `v0.5.0`.
