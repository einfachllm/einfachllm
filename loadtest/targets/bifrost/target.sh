# shellcheck shell=bash
# Target "bifrost", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the gateway serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around each run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description
#
# Bifrost's /metrics is behind dashboard auth (it answers 403 until a
# setup_token and an admin account exist), so there is nothing to snapshot
# without opening the dashboard. No overhead header either: compare
# end-to-end rate and latency.
#
# The virtual key is a fixed, non-secret value in config.json - like Kong's
# JWT secret - because Bifrost has no unauthenticated API to mint one per run.

TARGET_HEALTH_PATH=/health
# First boot runs the config-store migrations (~15 s); be generous.
TARGET_START_TIMEOUT=180
TARGET_METRICS_PATH=""
TARGET_STAT_SERVICES="gateway fake-llm"

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_mint_key() {
  python3 - "$HERE/targets/bifrost/config.json" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
print(config["governance"]["virtual_keys"][0]["value"])
PY
}

target_version() {
  echo "bifrost v2.7.0 OSS (maximhq/bifrost@sha256:5d36913f…), single process, SQLite config store, virtual-key auth, request logging off"
}
