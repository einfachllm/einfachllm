# shellcheck shell=bash
# Target "portkey", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the gateway serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around each run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description
#
# Portkey OSS resolves the upstream from client headers, not from the body's
# `model` like the other targets. run.sh injects them into smoke() via
# TARGET_SMOKE_HEADERS and into k6 via TARGET_K6_ENV (-> EXTRA_HEADERS in
# scenarios/lib/common.js). There is no inbound auth in the OSS build: the
# bearer is forwarded as the upstream provider key, which fake-llm ignores.
# No overhead header; compare end-to-end rate and latency only.

TARGET_HEALTH_PATH=/
TARGET_START_TIMEOUT=60
TARGET_METRICS_PATH=""
TARGET_STAT_SERVICES="gateway fake-llm"

TARGET_SMOKE_HEADERS=(
  "x-portkey-provider: openai"
  "x-portkey-custom-host: http://fake-llm:9000/v1"
)
TARGET_K6_ENV='EXTRA_HEADERS={"x-portkey-provider":"openai","x-portkey-custom-host":"http://fake-llm:9000/v1"}'

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_mint_key() {
  # No inbound auth in OSS; a non-empty value keeps run.sh's key file valid.
  echo "portkey-oss-no-auth"
}

target_version() {
  echo "portkey v1.15.2 (portkeyai/gateway@sha256:97f094d9…), OSS, no inbound auth"
}
