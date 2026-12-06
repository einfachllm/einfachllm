# Usage-sink behaviour under multi-pod load: investigation and a decoupled-reader prototype

Status: **experiment / prototype for review** — not a finished fix. Branch
`experiment/usage-sink-decoupled-reader`, based on
`bugfix/usage-sink-fanout-and-deadlocks` (`2985a5d`). The goal of this document
is to record what was measured, what the prototype changed, what it did **not**
fix, and what a full fix likely needs, so someone can review or propose a
better approach.

All numbers were measured with the OPenGatewayBench rig
(`opengatewaybench`, scenarios `15-team-budget` and `05-soak`) against images
built from this repository. Host: 20 logical CPUs, 124 GiB RAM, Docker 29.6.2.
The host was **not** isolated (an unrelated LLM server used CPU during two
runs); where that matters it is called out.

## TL;DR

- At **8k req/s across 5 pods** the `bugfix/usage-sink-fanout-and-deadlocks`
  branch already **fully fixes** the original problem: usage queue depth stays
  **0**, **0 rows dropped**, **0% accounting loss** (the pre-fix image dropped
  ~1% and left ~108k rows queued, letting a €0.50 budget spend ~€2).
- At **50k req/s across 5 pods** the queue still **overflows on a single pod**
  (~35k–60k events dropped per run). The victim pod **rotates** between runs.
- The drops are **not** traffic skew (CPU was even across pods) and **not** the
  load balancer. They are one pod's **flush transaction stalling on the shared
  `team.spend` row** for tens of seconds while the others proceed.
- The prototype here decouples the request-path channel from the flush
  (a forwarder task + larger backlog). It **delays and narrows** the overflow
  but does **not eliminate** it, because a ~40 s flush stall drains any finite
  backlog.

## Background: how usage is persisted

`metering::start` spawns one flusher task per process. `Meter::record` pushes
each `UsageEvent` onto a bounded `mpsc` channel (`QUEUE_CAPACITY = 65_536`);
the flusher batches up to `FLUSH_MAX_BATCH` (1024 on the bugfix branch) and
writes them in **one transaction** per batch (`write_batch`): bulk `INSERT`
into `usage_logs` / `tool_results` / `tool_call_logs`, then `UPDATE … spend =
spend + $1` for each key, team and org.

Two properties matter here:

1. **Budget accounting is done at enqueue, not flush.** `Meter::record`
   increments the in-process `pending` spend *before* `try_send`. If the
   channel is full, the row is dropped but the **money is still counted** —
   correct behaviour (a DB stall must not hand out free spend), but it means a
   dropped row is a **lost audit record**, not a lost budget charge.
2. **The flusher flushes inline on the task that reads the channel.** While
   `flush().await` waits on the database, the task is not calling `rx.recv()`.
   So a stall of N seconds lets the channel fill; once full, `record` drops.

## The original symptom (pre-bugfix, for reference)

At 8k req/s / 5 pods (scenario 15, €0.50 team budget, 30 s), the released
v0.4.0 image:

| metric | v0.4.0 |
|---|---|
| queue depth at load-stop | ~108,000 |
| rows dropped | ~1,024 (~1%) |
| accounting loss | ~11% |
| DB spend vs €0.50 ceiling | €2.05 (**311% over**) |
| budget 429s | ~126k |

The ledger lagged so far behind real spend that the budget check saw a stale
value and overserved ~4×.

## The bugfix branch already fixes the 8k case

Same test, image built from `bugfix/usage-sink-fanout-and-deadlocks`
(batch 1024, deterministic id-ordered bulk `UPDATE`s, contention retries):

| metric | bugfix branch |
|---|---|
| queue depth at load-stop | **0** |
| rows dropped | **0** |
| accounting loss | **0.00%** |
| DB spend vs €0.50 | €0.796 (**59% over**) |
| p50 / p99 | 62 ms / 615 ms |

The remaining ~59% overspend at 8k is **not** the sink anymore — it is the
**5-second budget spend-cache TTL** (a read-path freshness trade-off, tunable
via `budget_spend_cache_ttl_secs`), not a write-path problem.

To confirm the sink itself now keeps up: at 14.6k req/s in governance on one
pod the branch holds **p99 ≈ 5 ms** with the queue at 0.

## The 50k case: one pod's flush stalls

Scenario `05-soak` at **50k req/s offered across 5 pods** (constant arrival
rate, `r5-high` profile: gateway 5×2 small cores, Postgres 3 big cores, native
`oha` generator on big cores). The bugfix branch, per-pod usage queue depth and
dropped counts sampled once per second:

```
 t(s) | pod1     | pod2     | pod3            | pod4     | pod5
    0 |     0/0  |     0/0  |     0/0         |     0/0  |     0/0
   15 |    29/0  |   399/0  | 45429/0         |    56/0  |   331/0
   31 |     1/0  |     1/0  | 65536/36933     |     1/0  |     1/0
   49 |   310/0  |     1/0  | 65536/117200    |     1/0  |     0/0
```

- **One pod** (here pod 3) fills to `QUEUE_CAPACITY` and drops >100k events.
- The other four stay at **depth < 400, zero dropped**.
- **CPU is even** across all five pods (~193–205% of 200%), so it is **not**
  traffic imbalance.
- **The victim rotates**: across three runs it was pods {3,5}, {2,3}, and {5}
  in different runs. That is the signature of a **lock race**, not a fixed
  misconfiguration.

The mechanism: every key belongs to the **same team**, so every pod's batch
issues `UPDATE teams SET spend = spend + $1 WHERE id = $team`. Under 5-way
concurrent flush that one row serialises; the pod whose transaction loses the
lock race and exhausts its `CONTENTION_RETRIES` (8, jittered backoff) enters a
long wait — measured as the queue staying full for **~40 seconds straight**.
At ~14k events/s/pod, a 40 s stall overflows any bounded queue.

Total dropped in that 90 s soak: **59,835 events (0.71% of requests)**.

## The prototype: decouple the reader from the flusher

`rust/dataplane/core/src/metering.rs` (this branch):

- Add a second bounded channel, `BACKLOG_CAPACITY = 262_144`.
- A new **forwarder task** is the only reader of the request-path channel
  (`QUEUE_CAPACITY`); it moves messages into the backlog and **never touches
  the database**.
- The flusher now reads from the backlog instead of the request-path channel.

Effect: a flush that stalls for a few seconds is absorbed by the larger
backlog; the request path keeps draining into `QUEUE_CAPACITY` meanwhile, so
`record`'s `try_send` does not start dropping until the backlog itself is full.
Budget accounting is unchanged (`pending` is still incremented at enqueue), so
this is a pure buffering change.

### Measured effect (50k soak, same profile)

| run | total dropped | pods affected | overflow onset | note |
|---|---|---|---|---|
| bugfix branch (no prototype) | 59,835 | 2 pods | ~t=15 s | host ~2–6 load |
| **decoupled prototype** | **35,294** | **1 pod** | **~t=43 s** | host ~13 load (contaminated) |

The prototype **delayed** the overflow (15 s → 43 s) and **narrowed** it (2 pods
→ 1). It did **not** eliminate it: pod 5 still stalled long enough (~40 s at
queue-full, 9 consecutive samples) to fill even the 262k backlog. The host was
louder during the prototype run, so this is directional, not a clean A/B — but
the qualitative result (stall still happens, just later) is consistent with the
lock-race diagnosis.

## Why a bigger buffer alone will not fix it

The stall is **tens of seconds**, not milliseconds. No practical in-memory queue
absorbs that without either huge memory or eventually dropping. The buffer makes
the *common* case (a few-second stall) safe; the pathological 40 s stall needs
the **flush to stop stalling**, not to be buffered better.

## Candidate directions for a real fix (for review)

1. **Fail fast on lock contention instead of blocking.** Set a
   `statement_timeout` / `lock_timeout` (e.g. 1–2 s) on the flush transaction so
   a lock wait cannot run 40 s; on timeout, roll back and use the existing
   contention-retry path. This bounds the stall to the timeout, which a
   moderate backlog *can* absorb. Smallest, most targeted change.
2. **Stop serialising all pods on one `team.spend` row.** Accumulate spend
   deltas in an append-only staging table (or per-pod row) and fold them into
   `teams.spend` on a slower cadence, so concurrent flushes do not contend on
   the same row every batch.
3. **Jittered flush scheduling** so pods do not align on the same row at the
   same instant (reduces but does not remove contention).
4. **Per-pod shard/partition of the spend counter** keyed by pod, summed on
   read. More invasive; changes how `teams.spend` is read.

Directions 1 and 2 are complementary and likely sufficient; 1 is a guard-rail,
2 removes the root contention.

## Keeping the decoupled reader?

It is a genuine, safe improvement (common-case stalls no longer drop rows) and
composes with any of the above. The open question is whether the extra 262k
backlog is acceptable memory (~tens of MB at a few hundred bytes/event). A
reviewer may prefer a smaller backlog combined with direction 1 (so the stall
is bounded and the buffer only needs to cover the timeout window).

## Reproduce

Rig: `opengatewaybench`.

```
# 8k budget case (already fixed by the bugfix branch):
./run.sh run 15 -p x5-2c-big -t einfachllm -m governance --replicas 5 \
  -e RATE=8000 -e DURATION=30 -e MAX_VUS=12000 -e PRE_VUS=6000

# 50k multi-pod soak (shows the single-pod stall / drops):
./run.sh run 05 -p r5-high -g native -t einfachllm -m governance --replicas 5 \
  -e RATE=50000 -e DURATION=90 -e SLICES=6 -e SLO_P99_MS=50 -e SLO_ERROR_RATE=0.5
```

The rig scrapes `einfachllm_sink_queue_depth{sink="usage"}`,
`einfachllm_sink_dropped_total{sink="usage"}`, `einfachllm_stranded_spend` and
`einfachllm_requests_total` from every replica and records a per-pod time
series, which is how the rotating victim pod was identified. Run on a **quiet
host** for clean numbers.
