# shellcheck shell=bash
# Target "einfachllm", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the gateway serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around a run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description

TARGET_HEALTH_PATH=/health
TARGET_START_TIMEOUT=120
TARGET_METRICS_PATH=/metrics
# Replica setup: nginx LB + Redis.
TARGET_LB_SERVICE=gateway-lb
# k6 is sampled too: if the generator cores saturate, the achieved rate
# stops following the target and the gateway is no longer what is measured.
TARGET_STAT_SERVICES="gateway postgres fake-llm redis gateway-lb k6"

target_build() {
  compose build gateway
  compose pull redis gateway-lb
}

# Called by run.sh after Postgres is up and before the replicas start: seed the
# fresh database with a single replica, so three concurrent first starts cannot
# race the schema/seed transaction ("tables but no recorded schema version").
target_pre_up() {
  compose up -d --wait gateway
  compose rm -sf gateway >/dev/null
}

target_mint_key() {
  # Scenario 10 runs on the hot-path team; every other scenario stays on the
  # plain one, so a key's owner is part of the scenario, not of the rig.
  local team="${LOADTEST_TEAM:-loadtest}" user="${LOADTEST_USER:-loadtest-svc}"
  local resp
  resp="$(curl -fsS -X POST "http://127.0.0.1:$GATEWAY_PORT/admin/keys" \
    -H "Authorization: Bearer $MASTER_KEY" -H 'Content-Type: application/json' \
    -d "{\"team_id\":\"$team\",\"user_id\":\"$user\",\"name\":\"loadtest-$(date -u +%Y%m%dT%H%M%SZ)\"}")" \
    || die "minting an API key failed (is the tenancy seeded? see targets/einfachllm/config/einfachllm.yaml)"
  python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' <<<"$resp"
}

target_version() {
  echo "einfachllm $(git -C "$REPO" describe --always --dirty 2>/dev/null || echo unknown) (built from this checkout)"
}
