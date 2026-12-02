#!/usr/bin/env bash
# einfachllm load-test driver. See loadtest/README.md.
#
#   ./run.sh check  [-p PROFILE] [-t TARGET]     verify host, cores, limits
#   ./run.sh build  [-t TARGET]                  build/pull gateway, fake, k6
#   ./run.sh up     [-p PROFILE] [-t TARGET] [--monitoring] [--replicas N]
#                                                start the stack (fresh DB)
#   ./run.sh logs   [-t TARGET]                  the gateway's recent log
#   ./run.sh down                                stop everything, drop volumes
#   ./run.sh run SCENARIO [-p PROFILE] [-t TARGET] [--repeat N] [--monitoring]
#                [--replicas N] [--no-fresh] [-g k6|native] [-e KEY=VALUE ...]
#                                                one scenario, N repetitions
#   ./run.sh suite [-p PROFILE] [-t TARGET] [--repeat N] [--monitoring]
#                [--replicas N] [--with-soak]
#   ./run.sh report  RESULT_DIR                  re-render a run's report
#   ./run.sh compare RESULT_DIR_A RESULT_DIR_B   A (baseline) vs B (candidate)
#   ./run.sh index                               rewrite results/README.md
#   ./run.sh chart series|bars OUTFILE --metric M [--title T] RESULT_DIR ...
#                                                SVG chart
#
# A run lands in results/<PROFILE>/<TARGET>/<UTC time>_<scenario>_<target>_<profile>/.
# SCENARIO is a file name prefix under scenarios/ ("01", "03-ramp", …).
# PROFILE is a name under profiles/ (small, medium, large) or a path to an
# .env file; default "small".
# TARGET is the system under test, a directory under targets/ (einfachllm);
# default "einfachllm".

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
RESULTS="$HERE/results"
STATE="$HERE/.state"
MASTER_KEY="${EINFACHLLM_MASTER_KEY:-loadtest-master-key-0123456789abcdef}"
GATEWAY_PORT="${GATEWAY_PORT:-8000}"
FAKE_PORT="${FAKE_PORT:-9000}"
export EINFACHLLM_MASTER_KEY="$MASTER_KEY" GATEWAY_PORT FAKE_PORT

PROFILE="small"
PROFILE_FILE=""
TARGET="einfachllm"
PROFILE_OVERRIDES=""
GENERATOR=k6
REPEAT=1
MONITORING=0
FRESH=1
WITH_SOAK=0
REPLICAS="${GATEWAY_REPLICAS:-1}"
K6_ENV=()

die() { echo "error: $*" >&2; exit 1; }
log() { echo "==> $*" >&2; }

need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not installed"; }

resolve_profile() {
  if [[ -f "$PROFILE" ]]; then
    PROFILE_FILE="$(cd "$(dirname "$PROFILE")" && pwd)/$(basename "$PROFILE")"
    PROFILE="$(basename "$PROFILE" .env)"
  elif [[ -f "$HERE/profiles/$PROFILE.env" ]]; then
    PROFILE_FILE="$HERE/profiles/$PROFILE.env"
  else
    die "unknown profile '$PROFILE' (profiles/: $(cd "$HERE/profiles" && ls ./*.env | sed 's|^\./||; s|\.env$||' | tr '\n' ' '))"
  fi
  # Load it into this shell too: check() and meta.json read the values. A
  # variable already set in the environment wins over the file (as it does
  # for docker compose), e.g. `GATEWAY_MEM=2g ./run.sh run 01 -t einfachllm`.
  local key overrides=()
  while IFS='=' read -r key _; do
    [[ "$key" =~ ^[A-Z0-9_]+$ ]] || continue
    if [[ -n "${!key+x}" ]]; then overrides+=("$key=${!key}"); fi
  done <"$PROFILE_FILE"
  set -a
  # shellcheck disable=SC1090
  source "$PROFILE_FILE"
  local kv
  for kv in "${overrides[@]}"; do export "$kv"; done
  set +a
  PROFILE_OVERRIDES="${overrides[*]}"
  if ((${#overrides[@]})); then
    log "profile values overridden from the environment: ${overrides[*]}"
  fi
}

# The target's hooks (targets/<name>/target.sh): health path, start timeout,
# build, key minting, version line. Sourced after the profile, so a target
# can derive settings from it (e.g. a worker count from GATEWAY_CPUS).
resolve_target() {
  [[ -f "$HERE/targets/$TARGET/target.sh" && -f "$HERE/targets/$TARGET/compose.yaml" ]] \
    || die "unknown target '$TARGET' (targets/: $(cd "$HERE/targets" && ls -d ./*/ | sed 's|^\./||; s|/$||' | tr '\n' ' '))"
  # shellcheck disable=SC1090
  source "$HERE/targets/$TARGET/target.sh"
}

compose() {
  local profiles=()
  [[ "$MONITORING" == 1 ]] && profiles+=(--profile monitoring)
  docker compose -f "$HERE/compose.yaml" -f "$HERE/targets/$TARGET/compose.yaml" \
    --project-directory "$HERE" --env-file "$PROFILE_FILE" "${profiles[@]}" "$@"
}

# The same invocation as a string, for tools/python drivers that shell out.
compose_string() {
  printf 'docker compose -f %q -f %q --project-directory %q --env-file %q --profile tools' \
    "$HERE/compose.yaml" "$HERE/targets/$TARGET/compose.yaml" "$HERE" "$PROFILE_FILE"
}

# --- cpusets -------------------------------------------------------------

# "0-3,8" -> "0 1 2 3 8"
expand_cpuset() {
  local out=() part a b i
  IFS=',' read -ra parts <<<"$1"
  for part in "${parts[@]}"; do
    if [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
      a="${BASH_REMATCH[1]}"; b="${BASH_REMATCH[2]}"
      ((a <= b)) || die "bad cpuset range '$part'"
      for ((i = a; i <= b; i++)); do out+=("$i"); done
    elif [[ "$part" =~ ^[0-9]+$ ]]; then
      out+=("$part")
    else
      die "bad cpuset '$1'"
    fi
  done
  echo "${out[*]}"
}

check() {
  need docker
  need curl
  need python3
  docker compose version >/dev/null 2>&1 || die "docker compose v2 plugin is required"
  docker info >/dev/null 2>&1 || die "the docker daemon is not reachable"

  local ncpu mem_kb
  ncpu="$(nproc --all)"
  mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
  log "host: $ncpu logical CPUs, $((mem_kb / 1024)) MiB RAM; profile '$PROFILE' ($PROFILE_FILE); target $(target_version)"

  local svc var cpus ok=1
  declare -A owner=()
  for svc in GATEWAY PG FAKE K6 MON; do
    var="${svc}_CPUSET"
    [[ -n "${!var:-}" ]] || die "$var is not set in $PROFILE_FILE"
    for cpus in $(expand_cpuset "${!var}"); do
      ((cpus < ncpu)) || die "$var=${!var} names CPU $cpus, but this host has only 0-$((ncpu - 1))"
      if [[ -n "${owner[$cpus]:-}" ]]; then
        if [[ "$svc" == GATEWAY || "${owner[$cpus]}" == GATEWAY ]]; then
          echo "  FAIL: CPU $cpus is shared by GATEWAY and ${owner[$cpus]/GATEWAY/$svc}: the system under test must have its cores to itself" >&2
          ok=0
        elif [[ "$svc" == K6 || "${owner[$cpus]}" == K6 ]]; then
          echo "  warn: CPU $cpus is shared by ${owner[$cpus]} and $svc (k6 should have its cores to itself)" >&2
        fi
      else
        owner[$cpus]="$svc"
      fi
    done
  done
  ((ok)) || die "fix the cpusets in $PROFILE_FILE"

  if ((REPLICAS > 1)) && [[ -z "${TARGET_LB_SERVICE:-}" ]]; then
    die "target '$TARGET' has no load balancer (TARGET_LB_SERVICE unset in targets/$TARGET/target.sh); --replicas needs one"
  fi
  local gw_set gw_cores
  gw_set="$(expand_cpuset "$GATEWAY_CPUSET")"
  gw_cores="$(wc -w <<<"$gw_set")"
  if awk -v r="$REPLICAS" -v c="$GATEWAY_CPUS" -v n="$gw_cores" 'BEGIN { exit !(r * c > n) }'; then
    log "warning: ${REPLICAS} replica(s) x ${GATEWAY_CPUS} CPU exceed the ${gw_cores} core(s) in GATEWAY_CPUSET; the replicas share cores and get throttled"
  fi

  # Memory: the sum of all hard caps must fit, with headroom for the host.
  to_mib() {
    local v="${1,,}"
    case "$v" in
      *g) echo $(( ${v%g} * 1024 )) ;;
      *m) echo "${v%m}" ;;
      *) die "memory '$1' must end in m or g" ;;
    esac
  }
  local total=$(( $(to_mib "$GATEWAY_MEM") * REPLICAS + $(to_mib "$PG_MEM") + $(to_mib "$FAKE_MEM") + $(to_mib "$K6_MEM") ))
  [[ "$MONITORING" == 1 ]] && total=$((total + 1792))
  if ((total > mem_kb / 1024 - 512)); then
    die "the memory caps add up to ${total} MiB; this host has $((mem_kb / 1024)) MiB (keep >= 512 MiB for the host)"
  fi
  log "limits: gateway ${GATEWAY_CPUS} CPU x ${REPLICAS} replica(s) on [${GATEWAY_CPUSET}] / ${GATEWAY_MEM} each; postgres ${PG_CPUS} on [${PG_CPUSET}] / ${PG_MEM}; fake ${FAKE_CPUS} on [${FAKE_CPUSET}] / ${FAKE_MEM}; k6 ${K6_CPUS} on [${K6_CPUSET}] / ${K6_MEM}; total ${total} MiB"
  # The containers ask for CONTAINER_NOFILE open files; runc cannot grant more
  # than the docker daemon's own hard limit.
  local want="${CONTAINER_NOFILE:-65536}" daemon_pid daemon_max
  daemon_pid="$(pgrep -xo dockerd 2>/dev/null || true)"
  if [[ -n "$daemon_pid" && -r "/proc/$daemon_pid/limits" ]]; then
    daemon_max="$(awk '/Max open files/ {print $5}' "/proc/$daemon_pid/limits")"
    if [[ "$daemon_max" =~ ^[0-9]+$ ]] && ((want > daemon_max)); then
      die "CONTAINER_NOFILE=$want exceeds the docker daemon's open-file limit ($daemon_max): raise LimitNOFILE for docker.service or export CONTAINER_NOFILE=$daemon_max (this caps concurrent connections)"
    fi
  fi
}

# --- stack lifecycle -----------------------------------------------------

build() {
  log "building images: gateway ($(target_version)), fake-llm, k6"
  target_build
  compose build fake-llm
  compose --profile tools pull k6
}

wait_gateway() {
  local i
  for ((i = 0; i < TARGET_START_TIMEOUT; i++)); do
    if curl -fsS "http://127.0.0.1:$GATEWAY_PORT$TARGET_HEALTH_PATH" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  compose logs --tail 50 gateway >&2 || true
  die "the gateway did not become healthy within $TARGET_START_TIMEOUT s"
}

# A fresh database and fresh fake counters for every repetition: usage rows
# from an earlier run would make the next one slower, so each starts equal.
fresh_stack() {
  log "fresh stack: removing all containers and the database volume"
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  up_stack
}

up_stack() {
  log "starting the stack (profile $PROFILE, target $TARGET, $REPLICAS gateway replica(s))"
  # Some targets need a one-shot step against the database before the gateway
  # starts (e.g. a schema step before the gateway is ready).
  if declare -F target_pre_up >/dev/null; then
    compose up -d --wait postgres >/dev/null
    target_pre_up
  fi
  compose up -d --wait --scale "gateway=$REPLICAS"
  if [[ -n "${TARGET_LB_SERVICE:-}" ]]; then
    # nginx resolves the replica set once at startup. Restart it after the
    # replicas are healthy so every replica ends up in the upstream pool.
    compose restart "$TARGET_LB_SERVICE" >/dev/null
  fi
  if [[ "$MONITORING" == 1 ]]; then
    log "monitoring: Grafana http://127.0.0.1:3000 (dashboard 'einfachllm load test'), Prometheus http://127.0.0.1:9090"
  fi
  wait_gateway
}

mint_key() {
  local key
  key="$(target_mint_key)"
  [[ -n "$key" ]] || die "no key in the mint response"
  mkdir -p "$STATE"
  # Never stored in a result directory.
  printf '%s' "$key" >"$STATE/api_key"
  chmod 600 "$STATE/api_key"
  echo "$key"
}

smoke() {
  local key="$1" model code
  local -a hdr_args=()
  if declare -p TARGET_SMOKE_HEADERS >/dev/null 2>&1; then
    hdr_args=("${TARGET_SMOKE_HEADERS[@]}")
  fi
  # Not fake-flaky itself: it fails every fifth request by design.
  for model in fake-fast fake-realistic fake-slow fake-limited fake-failover; do
    local -a args=(-s -o /dev/null -w '%{http_code}' -X POST
      "http://127.0.0.1:$GATEWAY_PORT/v1/chat/completions")
    if ((${#hdr_args[@]})); then
      local h
      for h in "${hdr_args[@]}"; do args+=(-H "$h"); done
    fi
    args+=(-H "Authorization: Bearer $key" -H 'Content-Type: application/json'
      -d "{\"model\":\"$model\",\"max_tokens\":4,\"messages\":[{\"role\":\"user\",\"content\":\"smoke\"}]}")
    code="$(curl "${args[@]}")"
    [[ "$code" == 200 ]] || die "smoke request to model '$model' answered $code"
  done
  log "smoke: every load-test model answers 200"
}

# --- one run -------------------------------------------------------------

# The gateway's Prometheus text, when the target exposes it without auth.
snapshot_metrics() {
  [[ -n "${TARGET_METRICS_PATH:-}" ]] || return 0
  curl -fsS "http://127.0.0.1:$GATEWAY_PORT$TARGET_METRICS_PATH" >"$1" || true
}

resolve_scenario() {
  local matches=()
  mapfile -t matches < <(cd "$HERE/scenarios" && ls -1 "$1"*.js 2>/dev/null || true)
  ((${#matches[@]} == 1)) || die "scenario '$1' matches ${#matches[@]} files in scenarios/ (${matches[*]:-none})"
  echo "${matches[0]}"
}

sample_stats() {
  # docker stats every ~1 s for the stack's containers, one JSON line each,
  # stamped with the host's UTC time. `compose ps` hides one-off containers,
  # so the running `compose run` containers (k6) are added by their project
  # label: a saturating load generator has to be visible in the report.
  local out="$1" ids proj
  local -a svcs
  read -ra svcs <<<"${TARGET_STAT_SERVICES:-gateway postgres fake-llm}"
  ids="$(compose ps -q "${svcs[@]}" | tr '\n' ' ')"
  proj="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' ${ids%% *} 2>/dev/null || true)"
  [[ -n "$proj" ]] || proj="einfachllm-loadtest"
  while true; do
    local ts oneoffs
    ts="$(date -u +%s.%N)"
    oneoffs="$(docker ps -q --filter "label=com.docker.compose.project=$proj" \
      --filter "label=com.docker.compose.oneoff=True" 2>/dev/null | tr '\n' ' ')"
    # shellcheck disable=SC2086
    docker stats --no-stream --format '{{json .}}' $ids $oneoffs 2>/dev/null \
      | sed "s/^{/{\"ts\":$ts,/" >>"$out" || true
    sleep 1
  done
}

container_limits() {
  local svc id
  local -a svcs ids
  read -ra svcs <<<"${TARGET_STAT_SERVICES:-gateway postgres fake-llm}"
  for svc in "${svcs[@]}"; do
    mapfile -t ids < <(compose ps -q "$svc")
    ((${#ids[@]})) || continue
    docker inspect --format "{\"service\":\"$svc\",\"image\":\"{{.Config.Image}}\",\"image_id\":\"{{.Image}}\",\"cpuset\":\"{{.HostConfig.CpusetCpus}}\",\"nano_cpus\":{{.HostConfig.NanoCpus}},\"memory\":{{.HostConfig.Memory}},\"memory_swap\":{{.HostConfig.MemorySwap}}}" "${ids[@]}"
  done
}

write_meta() {
  local dir="$1" scenario="$2" rep="$3" exit_code="$4" started="$5" finished="$6"
  container_limits >"$dir/limits.jsonl"
  { printf '%s\n' "${K6_ENV[@]}"; printf 'GENERATOR=%s\n' "$GENERATOR"; } >"$dir/.params"
  python3 - "$dir/meta.json" <<PY
import json, os, platform, subprocess, sys

def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None

def cpu_model():
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or None

profile = {}
for line in open("$PROFILE_FILE"):
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        profile[k.strip()] = v.strip()
overridden = {}
for kv in """$PROFILE_OVERRIDES""".split():
    k, _, v = kv.partition("=")
    overridden[k] = v
profile.update(overridden)

params = {}
for kv in open("$dir/.params").read().splitlines():
    if kv:
        k, _, v = kv.partition("=")
        params[k] = v

meta = {
    "scenario": "$scenario",
    "repetition": $rep,
    "profile": "$PROFILE",
    "profile_values": profile,
    "profile_overrides": overridden,
    "target": "$TARGET",
    "target_version": """$(target_version)""",
    "replicas": $REPLICAS,
    "params": params,
    "k6_exit_code": $exit_code,
    "thresholds_passed": $exit_code == 0,
    "started_utc": "$started",
    "finished_utc": "$finished",
    "git": {
        "commit": sh("git", "-C", "$REPO", "rev-parse", "HEAD"),
        "branch": sh("git", "-C", "$REPO", "rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(sh("git", "-C", "$REPO", "status", "--porcelain")),
    },
    "host": {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "cpu_model": cpu_model(),
        "logical_cpus": os.cpu_count(),
        "mem_total_mib": int(open("/proc/meminfo").read().split("MemTotal:")[1].split()[0]) // 1024,
        "docker": sh("docker", "version", "--format", "{{.Server.Version}}"),
    },
    "containers": [json.loads(l) for l in open("$dir/limits.jsonl") if l.strip()],
    "monitoring": $MONITORING == 1,
    "target_env": {
        "hot": (
            os.environ.get("LOADTEST_HOT") == "1"
            or os.environ.get("LOADTEST_TEAM", "loadtest") not in ("", "loadtest")
        ),
        "team": os.environ.get("LOADTEST_TEAM", "loadtest"),
    },
}
json.dump(meta, open(sys.argv[1], "w"), indent=2, sort_keys=True)
PY
  rm -f "$dir/limits.jsonl" "$dir/.params"
}

run_once() {
  local scenario_file="$1" run_dir="$2" rep="$3"
  local dir="$run_dir/r$rep" rel key
  mkdir -p "$dir"
  rel="${dir#"$RESULTS"/}"

  if [[ "$FRESH" == 1 ]]; then fresh_stack; else up_stack; fi
  key="$(mint_key)"
  smoke "$key"

  curl -fsS "http://127.0.0.1:$FAKE_PORT/stats" >"$dir/fake-stats-before.json"
  snapshot_metrics "$dir/metrics-before.prom"

  sample_stats "$dir/stats.jsonl" &
  local sampler=$!
  local started finished code=0 kv
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  log "running $scenario_file (repetition $rep, profile $PROFILE, target $TARGET, generator $GENERATOR) -> results/$rel"
  if [[ "$GENERATOR" == native ]]; then
    local -a native_args=(--scenario "$(basename "$scenario_file")" --dir "$dir" --compose "$(compose_string)" --key "$key")
    for kv in "${K6_ENV[@]}"; do native_args+=(-e "$kv"); done
    [[ -n "${TARGET_LB_SERVICE:-}" && "$REPLICAS" -gt 1 ]] \
      && native_args+=(-e "GATEWAY_URL=http://${TARGET_LB_SERVICE}:8000")
    set +e
    python3 "$HERE/tools/native_gen.py" "${native_args[@]}" 2>&1 | tee "$dir/generator.log"
    code="${PIPESTATUS[0]}"
    set -e
  else
    local -a k6_args=(run --quiet -e "API_KEY=$key" -e "SUMMARY_PATH=/results/$rel/summary.json" --tag "testid=$rel")
    # With more than one replica, traffic goes to the LB, as it does in a real
    # deployment.
    [[ -n "${TARGET_LB_SERVICE:-}" && "$REPLICAS" -gt 1 ]] \
      && k6_args+=(-e "GATEWAY_URL=http://${TARGET_LB_SERVICE}:8000")
    for kv in "${K6_ENV[@]}"; do k6_args+=(-e "$kv"); done
    [[ "$MONITORING" == 1 ]] && k6_args+=(-o experimental-prometheus-rw)
    k6_args+=("/scenarios/$scenario_file")
    set +e
    compose --profile tools run --rm -T k6 "${k6_args[@]}" 2>&1 | tee "$dir/k6.log"
    code="${PIPESTATUS[0]}"
    set -e
  fi
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  kill "$sampler" 2>/dev/null || true
  wait "$sampler" 2>/dev/null || true

  curl -fsS "http://127.0.0.1:$FAKE_PORT/stats" >"$dir/fake-stats-after.json" || true
  snapshot_metrics "$dir/metrics-after.prom"
  compose logs --no-color --since "$started" gateway >"$dir/gateway.log" 2>&1 || true
  write_meta "$dir" "$scenario_file" "$rep" "$code" "$started" "$finished"

  # 99 = thresholds crossed (an SLO miss: a result, not a failure of the rig).
  if [[ "$code" != 0 && "$code" != 99 ]]; then
    echo "  warn: k6 exited $code (not a threshold miss); see $dir/k6.log" >&2
  fi
  [[ -f "$dir/summary.json" ]] || die "$GENERATOR wrote no summary ($dir/k6.log, $dir/generator.log)"
  python3 "$HERE/tools/report.py" rep "$dir" >/dev/null
}

run_scenario() {
  local name="$1" scenario_file run_id run_dir rep
  scenario_file="$(resolve_scenario "$name")"
  if [[ -n "${TARGET_K6_ENV:-}" ]]; then K6_ENV+=("$TARGET_K6_ENV"); fi
  run_id="$(date -u +%Y%m%dT%H%M%SZ)_${scenario_file%.js}_${TARGET}_${PROFILE}"
  ((REPLICAS > 1)) && run_id+="_x${REPLICAS}"
  run_dir="$RESULTS/$PROFILE/$TARGET/$run_id"
  mkdir -p "$run_dir"
  for ((rep = 1; rep <= REPEAT; rep++)); do
    run_once "$scenario_file" "$run_dir" "$rep"
  done
  python3 "$HERE/tools/report.py" run "$run_dir"
  log "report: $run_dir/report.md"
}

# --- argument parsing ----------------------------------------------------

parse_opts() {
  while (($#)); do
    case "$1" in
      -p | --profile) PROFILE="${2:?}"; shift 2 ;;
      -t | --target) TARGET="${2:?}"; shift 2 ;;
      --repeat) REPEAT="${2:?}"; shift 2; [[ "$REPEAT" =~ ^[1-9][0-9]*$ ]] || die "--repeat needs a positive integer" ;;
      --replicas) REPLICAS="${2:?}"; shift 2; [[ "$REPLICAS" =~ ^[1-9][0-9]*$ ]] || die "--replicas needs a positive integer" ;;
      --monitoring) MONITORING=1; shift ;;
      -g | --generator) GENERATOR="${2:?}"; shift 2
        [[ "$GENERATOR" == k6 || "$GENERATOR" == native ]] || die "--generator must be k6 or native" ;;
      --no-fresh) FRESH=0; shift ;;
      --with-soak) WITH_SOAK=1; shift ;;
      -e) [[ "${2:-}" == *=* ]] || die "-e needs KEY=VALUE"; K6_ENV+=("$2"); shift 2 ;;
      *) die "unknown option '$1'" ;;
    esac
  done
}

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; }

cmd="${1:-}"
[[ -n "$cmd" ]] || { usage; exit 1; }
shift

case "$cmd" in
  check)
    parse_opts "$@"; resolve_profile; resolve_target; check ;;
  build)
    parse_opts "$@"; resolve_profile; resolve_target; need docker; build ;;
  up)
    parse_opts "$@"; resolve_profile; resolve_target; check; fresh_stack; mint_key >/dev/null
    log "API key in $STATE/api_key; gateway ($TARGET) http://127.0.0.1:$GATEWAY_PORT" ;;
  logs)
    parse_opts "$@"; resolve_profile; resolve_target
    compose logs --no-color --tail 200 gateway ;;
  down)
    # Every target shares the project name and the service names, so one
    # target's compose file brings down whichever is running.
    parse_opts "$@"; resolve_profile; resolve_target; MONITORING=1
    compose --profile tools down -v --remove-orphans ;;
  run)
    scenario="${1:-}"; [[ -n "$scenario" ]] || die "run needs a scenario (e.g. 01)"; shift
    parse_opts "$@"; resolve_profile; resolve_target; check
    [[ "$GENERATOR" == native && "$MONITORING" == 1 ]] && die "the native generator has no Prometheus remote write; drop --monitoring"
    run_scenario "$scenario" ;;
  suite)
    parse_opts "$@"; resolve_profile; resolve_target; check
    ((${#K6_ENV[@]} == 0)) || die "suite runs every scenario with its defaults; use 'run' for -e overrides"
    list=(00 01 02 03 04 06 07 08 09)
    [[ "$WITH_SOAK" == 1 ]] && list+=(05)
    for s in "${list[@]}"; do run_scenario "$s"; done ;;
  report)
    [[ -n "${1:-}" ]] || die "report needs a result directory"
    python3 "$HERE/tools/report.py" run "$1" ;;
  compare)
    [[ -n "${1:-}" && -n "${2:-}" ]] || die "compare needs two result directories"
    python3 "$HERE/tools/report.py" compare "$1" "$2" ;;
  index)
    python3 "$HERE/tools/charts.py" index "$RESULTS" ;;
  chart)
    kind="${1:-}"
    [[ "$kind" == "series" || "$kind" == "bars" ]] || die "chart needs a kind: chart series|bars OUTFILE ..."
    shift
    [[ -n "${1:-}" ]] || die "chart needs an output path (e.g. results/charts/x.svg)"
    python3 "$HERE/tools/charts.py" "$kind" "$@" ;;
  -h | --help | help)
    usage ;;
  *)
    usage; exit 1 ;;
esac
