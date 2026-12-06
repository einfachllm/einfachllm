# Response cache

An opt-in, exact-match cache for `/v1/chat/completions`. When a team or key
with a cache policy sends exactly the same chat request again, the gateway
replays the stored answer and does not call the provider. It is meant for
applications whose users ask the same questions over and over ("how do I
reset my password?"), where every repeat would otherwise be paid for again.

Nothing is cached unless a cache policy is attached. With no attachment the
gateway behaves exactly as before: every admitted request reaches a provider.

## Turning it on

1. Create a policy of kind `cache` (Policies → New policy → type "Response cache" in the SPA, or
   the API):

   ```sh
   curl -X POST "$GW/admin/api/policies" -H "Authorization: Bearer $MASTER" \
     -d '{"name": "faq-cache", "kind": "cache",
          "ttl_seconds": 86400, "max_entries": 5000, "share": "team"}'
   curl -X POST "$GW/admin/api/policies/<id>/activate" -H "Authorization: Bearer $MASTER" -d '{}'
   ```

   - `ttl_seconds` — how long an answer is served: 60 s to 30 days.
   - `max_entries` — the most answers one sharing scope keeps, 1 to
     1,000,000; the oldest are dropped first.
   - `share` — `key` (default): answers stay with one application key and
     the keys it is rotated into. `team`: every key of the team shares them.
     Answers are never shared across teams.
   - `semantic` (optional) — enables two-stage **exact → semantic** matching
     on exact misses:
     - `embedding_model` — name or alias of an embedding model already
       configured in the gateway catalog (OpenAI-compatible `/v1/embeddings`
       wire protocol; honors `allow_non_eu` and provider cooldowns).
     - `similarity_threshold` — minimum cosine similarity in `0.70..=0.999`
       (default `0.95`).
     - `max_embed_chars` — skip semantic lookup/storage when the final user
       message exceeds this length (`16..=32768`, default `4000`, guards
       against long RAG prompts diluting similarity).
     - `max_temperature` — skip semantic lookup/storage when `temperature`
       exceeds this value (`0.0..=2.0`, default `0.3`).

   Like every policy kind it is versioned: edit a draft, activate it, roll
   back. An attached policy without an active version caches nothing.

2. Attach it to a team, a key, or both:

   - `PUT /admin/api/teams/{team_id}/cache-policy` `{"policy": "faq-cache"}` —
     caching for every key of the team. `policies:write` with reach on the
     team.
   - `PUT /admin/api/keys/{key_id}/cache-policy` `{"policy": "faq-cache"}` —
     the key's own setting, which wins over its team's. `{"policy": "off"}`
     opts one key out of its team's policy — use it for an application whose
     prompts carry personal data. Team- or org-wide `keys:write` with reach on
     the key; an own-scoped (self-service) caller is refused with 403.

   `{"policy": null}` detaches; a body without `policy` is refused with 422
   rather than read as a detach. The name `off` is reserved and cannot name a
   policy. A policy that is still attached cannot be deleted (409); an attach
   and a delete of the same policy are serialized on the policy row, so one
   of them always sees the other.

   A key's selector in the SPA reads its choices from
   `GET /admin/api/key-options` (`cache_policies`, `team_cache_policy`), so
   `keys:write` alone is enough to set a key's cache policy there.

## What is cached

- Only `/v1/chat/completions`, with `n` absent or 1.
- Only answers that were **not streamed**, finished with `finish_reason:
  "stop"`, carry no tool calls (nor a legacy `function_call`) and have plain
  text content. What is stored is the answer after the output guardrails: an
  answer they refuse is not stored, one they redact is stored redacted. A streamed
  request can still be **served** from an answer stored by an earlier
  non-streamed one: the replay is sent as server-sent events.
- **Stage 1 (exact match):** The key is the team, the sharing scope, the model
  name the client asked for, the model's routing, and the request body without
  `stream`, `stream_options`, `user` and `store`. The routing part covers how a
  target is chosen — `fallback`, `routing` strategy, `local_first`,
  `session_affinity`, the alias's and the caller's region ceiling — and every
  target's provider, base URL, region, kind, upstream model, protocol,
  parameter drops/overrides, weight, prices, context window and
  capabilities. Only the order of JSON object keys is ignored — every string,
  including its case and whitespace, must be the same. A routing change
  starts a new set of entries; answers stored under the old routing are no
  longer served and age out.
- **Stage 2 (semantic match, opt-in via `semantic`):** Runs only on an exact
  miss (so exact hits incur zero embedding calls). Everything except the final
  `user` message — system prompt, prior turns, model, routing fingerprint,
  `embedding_model`, and generation parameters — is hard-partitioned into
  `context_hash`. Only the final plain-text `user` message is embedded and
  compared via cosine similarity inside `(team_id, scope_kind, scope_id,
  context_hash)`. Requests with `tools`/`functions`/`tool_choice`, multimodal
  user content, `temperature > max_temperature`, or user text longer than
  `max_embed_chars` skip semantic matching. Any embedding failure fails open to
  a normal miss.
- Delegated (on-behalf-of) and agent-chain calls are never cached.

## What a hit does

A hit runs after authentication, admission (model allowlist, region ceiling,
rate limits, budgets) and the input guardrails, exactly like a miss — the
cache never lets a request skip a check. Then:

- The stored answer is returned with a fresh `id` (`chatcmpl-cache-…`), a
  fresh `created`, zero `usage` and the header `x-einfachllm-cache: hit`
  (exact) or `x-einfachllm-cache: semantic-hit` plus
  `x-einfachllm-cache-similarity: <score>` (semantic).
- Output guardrails run on the replay.
- No provider is called and no cost is booked: the budget hold is released
  and the usage row has no provider, no tokens and no cost, only what the
  hit saved ([Metrics](#metrics)). The request still counts toward `rpm` (and
  keeps its pre-request prompt `tpm` reservation; completion tokens are not
  charged).
- For a key or team with `audit_content`, the hit writes its inference-audit
  row like a miss does: the prompt, the replayed answer, zero tokens.

A request the cache applies to but that is not answered from it carries
`x-einfachllm-cache: miss` (or `bypass` when the client opted out, below).
Requests without a cache policy carry no such header.

## Client control

The client can opt out per request with the standard `Cache-Control` request
header:

- `Cache-Control: no-cache` — skip the lookup and ask the provider; the fresh
  answer is stored.
- `Cache-Control: no-store` — skip the lookup and do not store the answer.

## Storage and privacy

Answers are stored in the gateway's own database (table `response_cache`),
the same Postgres or SQLite that holds everything else — no external vector
database or new service. A bounded process-local L1 cache (4,096 entries) sits
in front of the database for sub-millisecond exact hits and in-memory semantic
cosine scans; on PostgreSQL, purges broadcast `response_cache.purge` over
`einfachllm_events` so peer pods evict their L1 immediately.

Each answer body is encrypted with AES-256-GCM under a key derived from
`EINFACHLLM_MASTER_KEY`, bound to its cache key. When semantic matching is
enabled, the L2-normalized `f32` embedding vector is likewise encrypted with
AES-256-GCM bound to `context_hash` before storage. The raw prompt text is not
stored. Rotating the master key makes every stored answer and embedding
unreadable; they are treated as misses and age out.

Stored answers are content. Enabling a cache policy means the gateway keeps
model output, which is a deliberate exception to the content-free default
([compliance.md](compliance.md)). Use `share: key` and the per-key `off`
switch to keep that exception narrow.

`ttl_seconds` is how long an answer is **served**, stamped when the answer
is written (shortening `ttl_seconds` applies to new writes; purge to remove
existing rows sooner). Expired answers are deleted by a sweep every ten
minutes, so while the gateway is running and sweeps succeed one can stay
stored (unreadable to requests) for up to `ttl_seconds` plus ten minutes; if
the gateway is stopped or a sweep fails, expired rows wait until the next
successful sweep. Each write trims its scope to `max_entries`, keeping the
answer it just wrote (on Postgres, concurrent writes to the same scope may
briefly exceed `max_entries` until the next write trims it). Deleting a team
deletes its stored answers.

## Clearing the cache

- `DELETE /admin/api/teams/{team_id}/response-cache` — every stored answer
  of the team (`policies:write`, team reach).
- `DELETE /admin/api/keys/{key_id}/response-cache` — the answers the key
  keeps on its own (`share: key`); answers it shares with its team are the
  team's (`keys:write`, team reach).

Both return `{"id": …, "removed": <n>}` and are audited as
`response_cache.purge`. A purge removes what is stored when it runs: a
request that was already waiting on its provider can still store its answer
afterwards (in the same scope). Detach the policy first, then purge, to be
sure nothing new is written. The team and key detail pages in the SPA have a
button for each. Attachment changes are audited as `team.cache_policy` and
`key.cache_policy`.

## Metrics

- `einfachllm_response_cache_total{model, result}` — `result` is `hit`,
  `semantic_hit`, `miss` (looked up, not found) or `stored` (an answer was
  written). A request that skipped the lookup (`Cache-Control`) counts no
  `miss`.
- `einfachllm_response_cache_saved_tokens_total{model}` and
  `einfachllm_response_cache_saved_cost_total{model}` — the tokens and cost
  the original answer took, counted again on every hit: what the cache saved.

Every hit is also a usage row: a served request (`status` `success`) with no
provider, no tokens and no cost, flagged `response_cache_hit` and carrying
the saved tokens and cost above. So hits count in the dashboard's requests
and latency, and `GET /admin/api/stats/summary` (and a key's detail) returns
`response_cache_hits`, `response_cache_saved_tokens` and
`response_cache_saved_cost` for the window, team-scoped like every other
figure. The dashboard shows them as one card — tokens served from the cache
vs. tokens from providers, with the cost saved — while there were hits.
Unlike the Prometheus counters these survive a restart and add up across
pods.

## Not (yet) covered

`/v1/messages`, `/v1/responses`, `/v1/embeddings`, and storing streamed
answers. Provider-side prompt caching is separate and unaffected — see
[api.md](api.md#caching).
