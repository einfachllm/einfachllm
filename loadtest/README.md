# Load testing the gateway

A reproducible load-test rig for `einfachllm`: the gateway under test,
Postgres and a deterministic fake LLM, each pinned to its own CPU cores with
hard CPU and memory caps, driven by k6 scenarios. Every run writes a
self-describing result directory, so a run can be repeated later and compared
with an earlier one.

```
loadtest/
  run.sh               the driver: check, build, up, logs, run, suite, report, compare, down
  compose.yaml         postgres + fake-llm (+ k6, + monitoring), shared by every target
  targets/einfachllm/  the einfachllm gateway: compose service, seed config, hooks
  profiles/*.env       resource profiles: cores, CPU quota, memory per service
  fake-llm/            the fake upstream (Rust) and its timing profiles
  scenarios/*.js       k6 scenarios 00-08 (+ lib/common.js)
  tools/report.py      reports, medians over repetitions, A/B comparison
  tools/charts.py      results index, SVG charts (series, bars, timelines)
  tools/native_gen.py  the `-g native` generator (oha), k6-shaped summaries
  monitoring/          Prometheus, Grafana dashboard, container-stats exporter (optional)
  results/             run output (gitignored), grouped <profile>/<target>/<run>
```

## Requirements

On the test machine: Docker Engine with the compose v2 plugin, `bash`, `curl`,
`python3` (3.8 or newer), and a checkout of this repository. Nothing is
installed on the host. k6 runs as a container (`grafana/k6:1.0.0`).

Use a dedicated machine with nothing else running on it. Background load
skews the numbers.

## Quick start

```bash
cd loadtest
./run.sh check -p small        # host, cores, memory, limits
./run.sh build                 # gateway image (docker/Dockerfile) + fake-llm, pull k6
./run.sh run 00 -p small       # the rig alone (k6 -> fake): its ceiling
./run.sh run 01 -p small       # non-streamed throughput through the gateway
./run.sh run 03 -p small       # ramp until it breaks: the sustainable maximum
./run.sh down                  # stop everything, drop volumes
```

Each `run` prints its report and leaves it in
`results/<profile>/<target>/<UTC time>_<scenario>_<target>_<profile>/report.md`.
The profile directory (`small`, `medium`, `x3-2c`, `x3-4c`, …) is the group: every
run of one machine size and replica count sits together, split by target.

## Limiting CPU and RAM

A resource profile (`profiles/<name>.env`) sets three things per service:

| key | docker setting | effect |
|---|---|---|
| `*_CPUSET` | `--cpuset-cpus` | which logical CPUs the container may run on |
| `*_CPUS` | `--cpus` (CFS quota) | how much CPU time it gets in total |
| `*_MEM` | `--memory` = `--memory-swap` | hard memory cap, no swap; above it the kernel OOM-kills the container |

The gateway, Postgres, the fake and k6 each get their own cores. That way you
measure exactly the budget the profile names, and the load generator never
takes CPU away from the system under test. `./run.sh check` refuses a profile
whose cores do not exist on the host or that shares a gateway core with
another service. It also refuses one whose memory caps do not fit in the
host's RAM. `meta.json` and `report.md` record the limits as Docker actually
applied them (`docker inspect`), not just the requested values.

| profile | gateway | postgres | fake | k6 | host needs |
|---|---|---|---|---|---|
| `small` | 1 CPU / 512 MiB | 1 / 1 GiB | 0.5 / 256 MiB | 1 / 1 GiB | 4 cores, 4 GiB |
| `medium` | 2 / 1 GiB | 2 / 2 GiB | 1 / 512 MiB | 2 / 2 GiB | 8 cores, 8 GiB |
| `large` | 4 / 2 GiB | 4 / 4 GiB | 2 / 1 GiB | 4 / 4 GiB | 16 cores, 16 GiB |

To get your own budget, copy a profile and run it with `-p profiles/mine.env`
(or `-p mine` once it is under `profiles/`). Things to keep in mind:

- **Physical cores.** With hyper-threading, logical CPUs 0 and 1 can be the
  same physical core. `lscpu -e` shows the mapping (the `CORE` column). Give
  the gateway whole physical cores, and do not split one core between the
  gateway and k6.
- **CPU quota and cpuset together.** `GATEWAY_CPUSET=0-1` with
  `GATEWAY_CPUS=1.5` means two cores to run on but only 1.5 cores of time. The
  Grafana panel "CPU throttling" shows when the quota is the limit.
- **Database connections.** `GATEWAY_DB_MAX_CONNECTIONS` sets the gateway's
  Postgres pool (`DP_DB_MAX_CONNECTIONS`). It must stay below
  `PG_MAX_CONNECTIONS`.
- **Open files.** Each connection needs a file descriptor, so the
  containers ask for `CONTAINER_NOFILE` (default 65536) open files. Docker
  cannot grant more than the daemon's own limit, and `./run.sh check` stops
  early if the default is too high. Raise `LimitNOFILE` for `docker.service`,
  or `export CONTAINER_NOFILE=<daemon limit>`. That value also caps
  concurrent streams in scenario 04.
- **Memory pressure** shows in `report.md` (memory first/last/max against the
  limit) and in `stats.csv`. An OOM kill shows as network errors and a gateway
  restart in `gateway.log`.
- **Limiting the whole machine** (instead of per service): boot with fewer
  CPUs (`maxcpus=`, or `chcpu -d`) or run the stack in a VM of the target
  size. The profiles still apply inside it.

## Scenarios

All scenarios take overrides as `-e KEY=VALUE`, for example
`./run.sh run 01 -e RATE=500 -e DURATION=300`. The header of each scenario
file lists its knobs and defaults.

| # | what it answers | model | load model |
|---|---|---|---|
| `00-baseline-fake` | the rig's own ceiling (k6 straight to the fake) | fake-fast | constant rate |
| `01-chat-nonstream` | throughput and per-request overhead | fake-fast | constant rate |
| `02-chat-stream` | time to first token and stream overhead | fake-realistic | constant rate |
| `03-ramp-to-break` | **maximum sustainable req/s** for the profile | fake-fast | stepped rate |
| `04-concurrency` | how many concurrent open streams it holds | fake-slow | stepped VUs |
| `05-soak` | leaks and drift over an hour | fake-realistic | constant rate, 6 windows |
| `06-spike` | 10× jump and recovery | fake-fast | rate before/spike/after |
| `07-limits` | per-model rate limit correctness under load | fake-limited | constant rate |
| `08-failover` | fallback with a 20%-failing first target | fake-failover | constant rate |
| `09-budgets` | per-model money budget correctness under load | fake-budget | constant rate |
| `10-hot-path` | the full admission path per request: auth, rpm, budget, guardrail, usage | fake-realistic | constant rate |

`./run.sh suite -p PROFILE` runs 00-04 and 06-09 one after another, each with
its defaults. Add `--with-soak` to include 05.

Why constant arrival rate: the rate scenarios start requests on a schedule,
no matter how fast the answers come back. If the gateway slows down, that
shows up as higher latency and *dropped iterations* instead of quietly
lowering the load (coordinated omission). The report warns when k6 dropped
iterations. Only `04` uses a fixed number of VUs, because there concurrency is
the variable.

### A production-like run

A single scenario isolates one property. A run that resembles a day in
production combines:

- **Topology.** `-p medium --replicas 3` puts the target's load balancer and
  three gateway pods in the path. For `einfachllm`, Redis then holds the exact
  rate and budget counters, so ceilings are enforced across pods instead of per
  pod.
- **Shape.** `02` (streaming, ~2.3 s answers), `06` (10× spike) and `05` (one
  hour, six windows) cover what a constant-rate run hides: time to first
  token, queueing after a spike, and drift or leaks.
- **Money.** Every request carries a key minted fresh for the run; limits and
  budgets come from the owner's policies, which the seed config attaches.
  `07` proves a hard per-model `rpm` ceiling, `09` a soft per-model budget.
- **The admission order** stays the client contract: auth, model allowlist,
  region ceiling, rate, budget, dispatch. A production-like suite shows 429
  from both a rate ceiling and a budget, and no 5xx.

```bash
./run.sh suite -p medium --replicas 3 --with-soak
```

`09-budgets` runs against `fake-budget`: a 10 EUR `day` window on the model
scope, priced at 120 EUR per 1M tokens on both sides. The fake prices the
request body at `bytes/4` prompt tokens plus one per completion chunk, so the
scenario derives the expected count from the body it sends — about 0.021 EUR
per request and ~470 answers for the default 512-byte prompt — and asserts
0.9–1.15× that count. The overshoot is the in-flight holds (bounded per pod),
not a broken ceiling. The price is a test precondition so the ceiling is
reachable inside a run - like New API's raised wallet - not a statement about
real prices. `report.md` shows the expected count next to the measured 2xx and
429 counts.

### The full request path (scenario 10)

Throughput scenarios keep the admission path short on purpose. `10-hot-path`
keeps it long: the key belongs to the `loadtest-hot` team, which the seed
config gives an rpm policy, a team and per-member money budget and an input
guardrail policy (regex for email/IBAN/credit card, redacting; plus a
denylist in `log` mode). Every request therefore walks

```
key lookup in Postgres -> model allowlist -> region ceiling -> Redis rpm
bucket -> Postgres budget spend read -> guardrail scan + redaction ->
upstream -> usage write
```

The prompt carries an email and an IBAN, so the regex step matches and
redacts on every request rather than only scanning; the hits land as
`guardrail.redact` audit rows. Answers come from `fake-realistic` over a
stream, so the run also holds open streams and reports time to first token.

```bash
LOADTEST_TEAM=loadtest-hot LOADTEST_USER=loadtest-hot-svc \
  ./run.sh run 10 -p medium --replicas 2
# compare with the same rate on the plain team:
./run.sh run 10 -p medium --replicas 2 -e RATE=50 -e ANSWER_SECONDS=2.5
```

Run it against the plain team when you want the price of the controls: same
scenario, same model, no guardrail, no budget, no team rpm. The plain
`loadtest` team stays free of policies so the throughput scenarios remain
comparable with earlier runs. `LOADTEST_TEAM` / `LOADTEST_USER` only change
whose key the rig mints; everything else is the seed config.

#### What the path costs (`small`, one repetition each)

| run | rate | p50 | p99 | gateway CPU | Postgres CPU | dropped |
|---|---|---:|---:|---:|---:|---:|
| `01`, plain team | 200 req/s | 0.61 ms | 1.71 ms | 6.4% | ~3% | 0 |
| `01`, `loadtest-guard`: guardrail + rpm only | 200 req/s | 0.89 ms | 1.86 ms | 8.4% | 3.5% | 0 |
| `01`, `loadtest-hot`: guardrail + rpm + budget | 200 req/s | 7,140 ms | 14,197 ms | 12.1% | 89% | 3,140 |
| `10`, `loadtest-hot`, streaming, realistic answers | 50 req/s | 2,421 ms | 2,434 ms | 24.2% | – | 0 |

The input guardrail and the Redis rpm bucket are cheap: +0.15 ms p99 and two
points of CPU at 200 req/s. The money budget is the control that costs
database capacity. Each budgeted scope reads its spend window live from
Postgres (no cache — by design), so a team budget plus a member budget is two
`sum(cost)` queries per request, each scanning the rows the window has
accumulated. At 200 req/s on the `small` profile one Postgres core saturates
and the gateway waits for it (12% gateway CPU, three seconds of queueing), so
those numbers describe the database, not the admission logic. At 50 req/s
with realistic answers the path is healthy: the gateway's own share is 3.7 ms
p50 / 7.1 ms p99, time to first token p99 309 ms, no errors.

### Guardrails, budgets and rate limits across targets

Only some of the measured gateways enforce all three controls in their OSS
build, and the scoping differs. Nothing here is inferred from marketing pages;
each row states what the target's own API accepted or refused.

| target | input guardrail | rpm / rate limit | money budget | enforced where |
|---|---|---|---|---|
| `einfachllm` | in-process regex, presidio or lakera step | Redis, exact across pods | team / member / model, spend read live from Postgres | team policy (seed) |
| `litellm` | presidio over HTTP (analyzer + anonymizer); **global only** | per key (Postgres) | per key, `budget_duration` (Postgres) | key; key-level guardrails answer 403 without a license |
| `bifrost` | not in the OSS build | per virtual key | per virtual key (`budgets`) | virtual key |
| `new-api` | sensitive-words filter, off by default | per token / channel | wallet quota | channel + token |
| `kong` | no (`ai-prompt-guard` is Enterprise) | `rate-limiting` plugin (OSS) | no (`ai-rate-limiting-advanced` is Enterprise) | plugin |
| `portkey` | built-in guardrails | no server-side counters | no (announced for 2.0, not in 1.15.2) | client headers |

`LOADTEST_HOT=1` turns the per-target controls on for `litellm`; `LOADTEST_TEAM`
selects the policy-bearing team for `einfachllm`. The other targets have no hot
path wired yet - their rows are the reason to say so instead of pretending the
comparison covers them.

### LiteLLM hot path (scenario 10)

```bash
LOADTEST_HOT=1 ./run.sh run 10 -p small -t litellm -e RATE=5 -e ANSWER_SECONDS=2.5
```

`target_pre_up` generates the mounted `config.yaml` from
`targets/litellm/config.yaml`: with the presidio block for a hot run, without
it otherwise, because LiteLLM OSS cannot scope a guardrail per key (`POST
/key/generate` with `guardrails: [...]` answers 403) and `default_on` applies
it to every key. A hot key also carries `max_budget: 10000`,
`budget_duration: "1d"` and `rpm_limit: 100000`. The two presidio containers
share `MON_CPUSET` and add ~1.25 GiB to the profile's memory total.

Measured on `small` (median over three fresh repetitions per cell, scenario
10, streaming, ~2.3 s answers, prompt with an email and an IBAN). The full
write-up, including the budget/database scaling and the suite regression, is
[`docs/performance/v0.3.0-hot-path.md`](../docs/performance/v0.3.0-hot-path.md).

At 20 req/s - a rate simplyllm holds comfortably and LiteLLM does not:

| run | achieved | p50 | p99 | TTFT p99 | gateway CPU | memory | dropped |
|---|---:|---:|---:|---:|---:|---:|---:|
| einfachllm, plain key | 20.0 req/s | 2,421 ms | 2,434 ms | 303 ms | 8.9% | 14 MiB | 0 |
| einfachllm, hot team | 20.0 req/s | 2,422 ms | 2,435 ms | 307 ms | 11.1% | 14 MiB | 0 |
| LiteLLM, plain key | 14.8 req/s | 30,781 ms | 57,423 ms | 9,198 ms | 99.8% | 1,393 MiB | 631 |
| LiteLLM, hot key | 13.6 req/s | 30,178 ms | 46,159 ms | 46,159 ms | 92.8% | 1,078 MiB | 538 |

At 5 req/s - the rate every measured target holds, so the controls' own cost
shows. Bifrost's hot key carries a budget and a rate limit only (no OSS input
guardrail); New API is the plain baseline.

| run | achieved | p50 | p99 | TTFT p99 | gateway CPU | memory | dropped |
|---|---:|---:|---:|---:|---:|---:|---:|
| einfachllm, plain key | 5.01 req/s | 2,425 ms | 2,438 ms | 304 ms | 3.9% | 7 MiB | 0 |
| einfachllm, hot team | 5.01 req/s | 2,426 ms | 2,441 ms | 306 ms | 4.5% | 8 MiB | 0 |
| LiteLLM, plain key | 5.01 req/s | 2,451 ms | 2,481 ms | 342 ms | 40.9% | 1,001 MiB | 0 |
| LiteLLM, hot key | 5.01 req/s | 2,513 ms | 2,565 ms | 2,565 ms | 41.0% | 1,004 MiB | 0 |
| Bifrost, plain key | 5.01 req/s | 2,428 ms | 2,439 ms | 325 ms | 7.9% | 220 MiB | 0 |
| Bifrost, hot key | 5.01 req/s | 2,429 ms | 2,444 ms | 325 ms | 8.0% | 206 MiB | 0 |
| New API, plain key | 5.01 req/s | 2,431 ms | 2,445 ms | 328 ms | 5.3% | 65 MiB | 0 |

- **The controls are cheap where they belong**, on simplyllm: the full path
  (guardrail, rpm, team and member budget) costs +0.6 points of CPU at 5 req/s
  (+2.2 at 20) and 1.7-4.8 ms of the gateway's own share; the 2.3 s upstream
  dominates both ends of the table, and nothing is dropped.
- **LiteLLM's limit at this profile is its streaming path, not the
  guardrail**: 100-chunk answers cost ~41% of one core at 5 req/s without any
  policy, and at 20 req/s the proxy queues (14.8 of 20 req/s, p50 31 s). The
  controls cut the saturated rate from 14.8 to 13.6 req/s and add 62.5 ms p50
  at 5 req/s.
- **The guardrail class differs and the numbers must be read that way**:
  simplyllm scans in-process (regex), LiteLLM calls presidio's analyzer and
  anonymizer over HTTP - ~47 ms of analyzer CPU per request, 785 MiB next to
  the proxy. That is LiteLLM's OSS-default PII path, not a rig artefact.
- **Bifrost's governance is in-memory**, so its hot key costs nothing
  measurable; it simply has no OSS guardrail to pay for.
- **Memory** follows the same split: 7-14 MiB against ~1 GiB (LiteLLM proxy
  alone), before presidio's 785 MiB.
- The tail (TTFT p99 2,565 ms for LiteLLM hot) is a stalled first byte from
  the external detector, not the median: p50 moved by 62.5 ms.

### Reading the maximum (scenario 03)

Each plateau is measured separately. A step meets the SLO when:

- p99 ≤ `SLO_P99_MS` (default 500),
- the error rate ≤ `SLO_ERROR_RATE` (default 1%),
- the achieved rate is ≥ 95% of the target.

The report names the highest step such that it and every step below it met
the SLO. That is the sustainable maximum for the profile. Example: on
`small`, start at 100 req/s and go up in steps of 100. If every step through
800 passes and 900 fails, the answer is 800 req/s ≈ 48,000 requests per
minute on one gateway core.

Always run `00` at the rate you found. If the rig alone cannot do it, the
limit is k6 or the fake, not the gateway. Give k6 more cores (`K6_CPUSET`,
`K6_CPUS`) or raise `MAX_VUS`.

## The fake LLM

`fake-llm/profiles.json` chooses how the fake behaves, by upstream model name:

| profile | time to first token | tokens × gap | total |
|---|---|---|---|
| `fake-fast` | 0 ms | 16 × 0 ms | ~0 ms |
| `fake-realistic` | 300 ms | 100 × 20 ms | ~2.3 s |
| `fake-slow` | 500 ms | 200 × 50 ms | ~10.5 s |
| `fake-flaky` | 20 ms | 16 × 0 ms, every 5th request answers 500 | |

The fake waits `ttft_ms` before it sends the response headers. Both the
gateway's upstream TTFB and the client's `http_req_waiting` therefore measure
time to first token. Error injection is deterministic: with
`error_rate: 0.2` exactly every fifth request fails, so repeated runs see the
same errors. The file is mounted into the container, so editing it takes
effect on the next `run` (each repetition restarts the fake). A new profile
name also needs a model entry in every target's config
(`targets/einfachllm/config/einfachllm.yaml`).

`GET http://127.0.0.1:9000/stats` counts requests and injected errors per
profile. Every run stores this before and after, so a report shows how many
requests actually reached the upstream (fallback, limits).

## What a run records

```
results/small/einfachllm/20261107T120000Z_03-ramp-to-break_einfachllm_small/
  report.md          median over repetitions (+ per-step table)
  figures.json       the same figures, machine-readable
  r1/
    report.md        this repetition: latency, rates, steps, containers, fake counts
    summary.json     k6's full summary + the scenario's resolved plan
    meta.json        target and its version, git commit (+ dirty flag), profile
                     values and environment overrides, scenario overrides, host
                     (CPU model, cores, RAM, kernel, docker), limits as applied
    k6.log           k6 output
    stats.jsonl/csv  docker stats every ~2 s (CPU % of one core, memory, PIDs)
    fake-stats-*.json, metrics-*.prom, gateway.log
```

The API key used for a run is minted fresh for it and kept in `.state/api_key`
only, never in a result directory.

Reproducibility rules the driver enforces:

- **Fresh state per repetition.** Gateway, Postgres (volume dropped) and the
  fake are recreated, so usage rows from an earlier run cannot slow down the
  next one. Use `--no-fresh` to keep the running stack, for example to watch a
  long session in Grafana.
- **Warm-up excluded.** The constant-rate scenarios run a warm-up phase
  first. Only the `phase:main` window is reported.
- **Smoke check.** Before each run, every model answers once through the
  gateway, so a broken config fails fast instead of producing a report full of
  errors.
- **Repetitions.** `--repeat 3` runs three times on fresh stacks and reports
  the median and every individual repetition.

## Adding a target

The system under test is a *target*: a directory under `targets/` with a
`compose.yaml` that defines the service `gateway`, and a `target.sh` with the
hooks `run.sh` needs:

| hook | purpose |
|---|---|
| `TARGET_HEALTH_PATH` | readiness endpoint `run.sh` waits for |
| `TARGET_START_TIMEOUT` | seconds to wait for the first healthy answer |
| `TARGET_METRICS_PATH` | endpoint snapshotted around each run (optional) |
| `target_build` | build or pull the image |
| `target_mint_key` | create the load-test key and print its secret |
| `target_version` | one line for `meta.json` |
| `target_pre_up` | one-shot step before the gateway starts (optional) |

Keep the service name `gateway`, port 8000 and the `GATEWAY_*` limits, map the
same model names onto the fake, and implement the hooks. Then `-t <name>`
selects the target:

```bash
./run.sh build -t <name>
./run.sh run 03 -p medium --repeat 3 -t <name>
```

## The load generator: k6 or native

Both generators write the same `summary.json`, so reports, `figures.json`,
charts and `index` are identical.

```bash
./run.sh run 03 -p x3-4c --repeat 1                       # k6 (default)
./run.sh run 03 -p x3-4c -g native -e START_RATE=20000 \
    -e STEP_RATE=4000 -e STEPS=5 -e HOLD=30               # oha
```

`-g native` runs `tools/native_gen.py`, which drives `oha` (Rust) in the
`gen` compose service: same cores, network and URL as k6, but ~0.03 core per
1k req/s instead of k6's ~0.16. On a 20-core box k6 tops out near 25k req/s
before the gateway is anywhere near its limit; the native generator leaves
those cores to the system under test. See
`results/charts/2026-11-26/ceiling-native-generator.md`.

Supported scenarios: `00`, `01`, `02`, `03`, `05`. The rest need k6 (checks
on the body, fallback state, VU semantics, per-model limits). Differences,
also written into `meta.json` (`GENERATOR=native`):

- No `Server-Timing` parsing: `gw p50/p99` and `ttfb` stay empty. Latency is
  end to end. The native generator cannot tell you the gateway's own share.
- No ramp between steps: each step jumps to its target rate. The measured
  window is the hold, exactly as with k6.
- No Prometheus remote write: `--monitoring` is refused.
- oha's "aborted due to deadline" is reported as `dropped_iterations` - the
  requests the generator could not finish inside its window.
- `p99` and `max` of the run-wide row come from the worst window; `p50`/`p95`
  are averaged over the windows (`loadtest_plan.aggregate_note`).

Only the rate scenarios are worth running above ~25k; for correctness
scenarios keep k6.

## More than one replica: the LB is in the path

With `--replicas N` for `N > 1`, the scenarios and the native generator are
pointed at the target's load balancer (`TARGET_LB_SERVICE`, nginx), not at the
`gateway` service name. That is the path a real client takes, and it spreads
load evenly.

Single-replica runs still talk to `gateway:8000` directly, so the older
one-replica baselines stay comparable. A multi-replica result therefore
includes one nginx hop; the LB config has one worker per core, `reuseport`,
`nofile 65536` and an upstream `keepalive` pool of 2048 so it does not cap the
system under test (a single worker with 1024 file descriptors capped the whole
stack at ~14k req/s).

## Targets

| target | image | health | key | notes |
|---|---|---|---|---|
| `einfachllm` | built from this checkout | `/health` | `POST /admin/keys` | seed config in `targets/einfachllm/config/` |
| `litellm` | `litellm/litellm@sha256:ce00096d…` (v1.111.0) | `/health/liveliness` | `POST /key/generate` | Prisma migrations before start; `LITELLM_MEM` defaults to 5g; overhead header differs — see `targets/litellm/target.sh` |
| `kong` | `kong@sha256:e9b87ddd0e60…` (3.9.5 OSS, EOL) | `/health` | static HS256 JWT from `target.sh` | DB-less; `ai-proxy` in `preserve` mode (not AI Gateway 2.x); `KONG_MEM` defaults to 1g; no overhead header |
| `bifrost` | `maximhq/bifrost@sha256:5d36913f…` (v2.7.0) | `/health` | static virtual key from `targets/bifrost/config.json` | one Go process; SQLite config store in the container (governance needs it), virtual-key auth, request logging off, bare model names pinned to `openai`; no overhead header |
| `new-api` | `calciumion/new-api@sha256:3015ce45…` (v1.0.0-rc.52) | `/api/status` | `POST /api/token/:id/key` | SQLite/Postgres store seeded via Admin API; `NEWAPI_MEM` defaults to 1g; global rate limits and wallet quota removed for the run; no overhead header |
| `portkey` | `portkeyai/gateway@sha256:97f094d9…` (v1.15.2) | `/` | none in OSS | Node/Hono; provider + upstream from client headers injected by `target.sh`; no inbound auth; `PORTKEY_MEM` defaults to 512m; no overhead header |

For another gateway product, copy `targets/litellm` as the template: pin the
image by digest, map every smoke model onto the fake, and record any difference
in overhead headers in `target.sh`.

## Comparing runs

```bash
./run.sh run 03 -p small --repeat 3          # before a change: baseline
# … change code, rebuild …
./run.sh build
./run.sh run 03 -p small --repeat 3          # candidate
./run.sh compare results/<profile>/<target>/<baseline> results/<profile>/<target>/<candidate>
```

`compare` prints each figure's median for A and B and the change in percent.
It marks with `!` any change of 10% or more in the worse direction, and warns
when the two runs differ in scenario, profile or overrides. To keep a
reference, copy the run directory aside; it stays local.

For a release-vs-competitor comparison, build the release from an isolated
worktree (`git worktree add … vX.Y.Z`) so no dirty working tree reaches
`meta.json`, and run every target with the same profile, scenario, knobs and
`--repeat` count. The overhead columns are different metrics — simplyllm's
`Server-Timing: gateway` measures arrival until the upstream request is sent,
LiteLLM's `x-litellm-overhead-duration-ms` measures all processing outside the
provider call — so compare end-to-end rate and latency, not those columns.

## Browsing and charting results

```bash
./run.sh index                               # rewrite results/README.md (table per group)
./run.sh chart series results/charts/p99.svg --metric p99_ms \
    results/x3-4c/einfachllm/<run-a> results/x3-4c/einfachllm/<run-b>
./run.sh chart bars results/charts/max.svg --metric best_step_target \
    results/x3-4c/einfachllm/<run-a> results/x3-4c/einfachllm/<run-b>
```

`series` draws one line per run over the step targets (the ramp curve);
`bars` draws one bar per run from the measured phase. Labels carry target,
profile, scenario and date, so a chart cannot be read as a comparison it is
not: check those fields before drawing a conclusion. Output is SVG; any
Markdown or browser renders it, and `google-chrome --headless --screenshot`
turns it into a PNG.

Charts live under `results/charts/<date>/` next to the data they came from.

## Live monitoring (optional)

```bash
./run.sh run 03 -p medium --monitoring
```

This starts Prometheus, Grafana at http://127.0.0.1:3000 with the dashboard
*einfachllm load test*, and a small exporter
(`monitoring/docker_stats_exporter.py`). The exporter reads per-container CPU,
throttling, memory and PIDs from the Docker API, because cAdvisor cannot
identify containers under Docker's containerd image store. Prometheus scrapes
the gateway's `/metrics` and the exporter. k6 pushes its client-side metrics to Prometheus by remote
write, tagged with the run id (`testid`). The dashboard shows client rate,
latency and errors, the gateway's own histograms (request duration, overhead,
time to first token, upstream TTFB), and per-container CPU, memory and CPU
throttling. The monitoring containers run on `MON_CPUSET`, never on the
gateway's cores. Prometheus keeps its data across runs (7 days) until
`./run.sh down`.

## Notes

- Every port binds to `127.0.0.1`. The master key (`loadtest-master-key-0123456789abcdef`)
  and the database password are fixed and not secret. Do not expose the
  stack.
- Each request writes a usage row, which also loads Postgres. At high rates
  Postgres can become the limit before the gateway does. Watch the
  `postgres` CPU in the report. That is a real-world finding, not a rig
  artefact.
- The fake and k6 must never be the bottleneck. Check their CPU in the
  report's container table (fake) and with scenario 00 (k6).
