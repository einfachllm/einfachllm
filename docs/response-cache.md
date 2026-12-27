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
- Only answers that finished with `finish_reason: "stop"`, carry no tool
  calls (nor a legacy `function_call`), have plain text content and are at
  most 256 KiB. What is stored is the answer after the output guardrails: an
  answer they refuse is not stored, one they redact is stored redacted.
- Streamed and non-streamed requests share their entries: either kind stores,
  and either kind is served from what the other stored. A hit on a streamed
  request is sent as server-sent events.
- A **streamed** answer is copied while it is relayed and stored only once the
  stream reached its normal end (`finish_reason: "stop"`, then `[DONE]`). When
  the provider breaks off or reports an error, the client disconnects before
  the end, or a token limit cuts the answer off, nothing is stored. An answer
  that grows past the size limit stops being copied and keeps streaming. The
  events never wait for the cache; only the close of the finished response
  waits for the write. A stream carrying log probabilities, or delta fields
  the gateway does not know how to join, is relayed but not stored.
- The key is the team, the sharing scope, the model name the client asked
  for, the model's routing, and the request body without `stream`,
  `stream_options`, `user` and `store`. The routing part covers how a target
  is chosen — `fallback`, `routing` strategy, `local_first`,
  `session_affinity`, the alias's and the caller's region ceiling — and every
  target's provider, base URL, region, kind, upstream model, protocol,
  parameter drops/overrides, weight, context window and capabilities. The match is exact: only the order of JSON object keys is
  ignored — every string, including its case and whitespace, must be the
  same. So `How do I reset my password?` and `how do i reset my password?`
  are two entries. A routing change (`local_first` switched on, another
  upstream model, a parameter override …) starts a new set of entries;
  answers stored under the old routing are no longer served and age out.
  Live signals are not part of the key: with several eligible targets
  (fallback, load balancing, health demotion), a hit replays whichever of
  them answered first.
- Delegated (on-behalf-of) and agent-chain calls are never cached.

## What a hit does

A hit runs after authentication, admission (model allowlist, region ceiling,
rate limits, budgets) and the input guardrails, exactly like a miss — the
cache never lets a request skip a check. Then:

- The stored answer is returned with a fresh `id` (`chatcmpl-cache-…`), a
  fresh `created`, zero `usage` and the header `x-einfachllm-cache: hit`.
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
the same Postgres or SQLite that holds everything else — no new service.
Each answer body is encrypted with AES-256-GCM under a key derived from
`EINFACHLLM_MASTER_KEY`, bound to its cache key. The prompt itself is not
stored: the cache key is a SHA-256 hash. Rotating the master key makes every
stored answer unreadable; they are treated as misses and age out.

A bounded process-local L1 cache of decrypted answers sits in front of the
table, so a hot repeat skips the query and the AES-GCM open. The table stays
the source of truth: L1 holds only what the database returned or what this
pod just wrote, and it is bounded three ways:

- **Memory** — 64 MiB per process, each answer charged its exact plaintext
  size; eviction is scan-resistant (CLOCK-Pro), not insertion order.
- **Age** — an answer is served from L1 for at most 30 seconds (or less, if
  its row expires sooner), then re-read from the table. This bounds every way
  a pod can miss an update: a refresh (`Cache-Control: no-cache`) or an
  overwrite written by another pod, a listener connection that went half-open
  without an error, or a peer still running a release without L1 during a
  rolling upgrade. Within those 30 seconds a pod may serve the answer the row
  held when it read it — a valid answer to the identical request.
- **Purges** — an admin purge or a team deletion is never served from L1
  afterwards, on any pod. The deleting transaction broadcasts
  `response_cache.purge` on `einfachllm_events`, so peers evict exactly when
  the rows go away, and the publishing pod commits and evicts in a task a
  client disconnect cannot cancel. Each L1 entry remembers the invalidation
  epochs its read started under, so a read that was in flight during the
  purge can never republish the deleted answer.

On PostgreSQL a pod hears its peers' purges only through its `LISTEN`
connection, so L1 serves nothing until that subscription stands, stops
serving the moment the connection drops, and starts empty after the
resubscription. Writes broadcast nothing: a `NOTIFY` per cache write would
serialize every write's commit on PostgreSQL's notification-queue lock. On
SQLite there are no peers, and the local purge is the whole mechanism.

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

A purge also clears the process-local L1 of every pod, the publishing one
included (see [Storage and privacy](#storage-and-privacy)). Deleting a team
does the same, so a team recreated under the same id is not served the
deleted team's answers once its pods have received the purge event —
normally milliseconds after the commit.

## Metrics

- `einfachllm_response_cache_total{model, result}` — `result` is `hit`,
  `miss` (looked up, not found) or `stored` (an answer was written). A
  request that skipped the lookup (`Cache-Control`) counts no `miss`.
- `einfachllm_response_cache_saved_tokens_total{model}` and
  `einfachllm_response_cache_saved_cost_total{model}` — the tokens and cost
  the original answer took, counted again on every hit: what the cache saved.
- `einfachllm_response_cache_l1_total{result}` — the per-pod L1: `hit`,
  `miss`, `fill` (an answer published to L1) and `stale` (an entry or fill
  refused because a purge or the age bound overtook it). The table-level
  `hit` above counts L1 hits too.
- `einfachllm_response_cache_l1_entries`, `einfachllm_response_cache_l1_bytes`
  — what L1 holds; `einfachllm_response_cache_l1_enabled` — `0` while a
  PostgreSQL pod's peer listener is not subscribed and L1 is bypassed.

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

Semantic matching (answering paraphrases), `/v1/messages`, `/v1/responses`
and embeddings. Provider-side prompt caching is
separate and unaffected — see [api.md](api.md#caching).
