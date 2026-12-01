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
TARGET_STAT_SERVICES="gateway postgres fake-llm"

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_pre_up() {
  # Virtual-key endpoints need LiteLLM's tables. `run` starts the profiled
  # service even without --profile tools.
  compose run --rm migrations
}

target_mint_key() {
  local resp
  resp="$(curl -fsS -X POST "http://127.0.0.1:$GATEWAY_PORT/key/generate" \
    -H "Authorization: Bearer $MASTER_KEY" -H 'Content-Type: application/json' \
    -d '{"models":["fake-fast","fake-realistic","fake-slow","fake-limited","fake-failover"]}')" \
    || die "minting a LiteLLM key failed (did the migrations run?)"
  python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' <<<"$resp"
}

target_version() {
  echo "litellm v1.111.0 (litellm/litellm@sha256:ce00096d0127…)"
}
