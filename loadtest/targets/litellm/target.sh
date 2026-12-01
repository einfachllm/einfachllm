# shellcheck shell=bash
# Target "litellm", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the proxy serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around each run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description
#
# Caveat for reading reports: LiteLLM exposes
# `x-litellm-overhead-duration-ms` (all processing outside the provider
# call), einfachllm exposes `Server-Timing: gateway` (arrival until the
# upstream request is sent). The two overhead columns are not the same
# metric; compare end-to-end latency and rate instead.

TARGET_HEALTH_PATH=/health/liveliness
TARGET_START_TIMEOUT=180
TARGET_METRICS_PATH=""
TARGET_STAT_SERVICES="gateway postgres fake-llm presidio-analyzer presidio-anonymizer"

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_pre_up() {
  # The mounted config is generated from config.yaml: LiteLLM OSS scopes a
  # guardrail only globally (key-level `guardrails` answers 403 without a
  # license), so a hot-path run gets the presidio block and a plain run does
  # not. One source file, no drift.
  python3 - "$HERE/targets/litellm/config.yaml" "$HERE/targets/litellm/config-active.yaml" "${LOADTEST_HOT:-0}" <<'PY'
import os
import sys

src, dst, hot = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
text = open(src).read()
cut = text.find("\n# Hot path (LOADTEST_HOT=1)")
if cut >= 0 and not hot:
    text = text[:cut] + "\n"
open(dst, "w").write(text)
# The proxy runs as a non-root user and the umask keeps new files at 0600.
os.chmod(dst, 0o644)
PY
  # Virtual-key endpoints need LiteLLM's tables. `run` starts the profiled
  # service even without --profile tools.
  compose run --rm migrations
}

target_mint_key() {
  # Scenario 10 (`LOADTEST_HOT=1`) turns on the three controls this gateway
  # can enforce in OSS: a per-key money budget, a per-key rpm ceiling, and the
  # presidio input guardrail. A plain key keeps none of them, exactly like the
  # plain team in the einfachllm seed.
  local models='["fake-fast","fake-realistic","fake-slow","fake-limited","fake-failover"]'
  local payload="{\"models\":$models"
  if [[ "${LOADTEST_HOT:-0}" == 1 ]]; then
    # Budget and rpm are key-scoped. The input guardrail is NOT: LiteLLM
    # scopes guardrails per key/model only in the Enterprise build (the key
    # API answers 403), so `loadtest-pii` runs globally via `default_on` in
    # config.yaml for every key of this target.
    payload+=",\"max_budget\":10000,\"budget_duration\":\"1d\",\"rpm_limit\":100000"
  fi
  payload+="}"
  local resp
  resp="$(curl -fsS -X POST "http://127.0.0.1:$GATEWAY_PORT/key/generate" \
    -H "Authorization: Bearer $MASTER_KEY" -H 'Content-Type: application/json' \
    -d "$payload")" \
    || die "minting a LiteLLM key failed (did the migrations run?)"
  python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' <<<"$resp"
}

target_version() {
  if [[ "${LOADTEST_HOT:-0}" == 1 ]]; then
    echo "litellm v1.111.0 (litellm/litellm@sha256:ce00096d0127…), presidio PII guardrail (global), key budget + rpm"
  else
    echo "litellm v1.111.0 (litellm/litellm@sha256:ce00096d0127…)"
  fi
}
