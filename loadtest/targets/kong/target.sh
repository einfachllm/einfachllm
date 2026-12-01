# shellcheck shell=bash
# Target "kong", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the gateway serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around each run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description
#
# Caveat for reading reports: Kong OSS exposes no Server-Timing and no
# x-litellm-overhead-duration-ms. The overhead columns stay empty; compare
# end-to-end latency and rate. This target measures plain Kong proxying with
# ai-proxy in "preserve" mode, not Kong AI Gateway 2.x (Konnect-only).

TARGET_HEALTH_PATH=/health
TARGET_START_TIMEOUT=120
TARGET_METRICS_PATH=""
TARGET_STAT_SERVICES="gateway fake-llm"

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_mint_key() {
  # Kong's jwt plugin reads Authorization: Bearer <token>, which is exactly
  # what the k6 scenarios send. HS256 with the Python standard library only.
  python3 - <<'PY'
import base64, hashlib, hmac, json, time

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
payload = b64(json.dumps({
    "iss": "loadtest-issuer",
    "sub": "loadtest",
    "exp": int(time.time()) + 86400,
}, separators=(",", ":")).encode())
signing_input = f"{header}.{payload}".encode()
signature = b64(hmac.new(b"loadtest-jwt-secret-for-kong-loadtest", signing_input, hashlib.sha256).digest())
print(f"{header}.{payload}.{signature}")
PY
}

target_version() {
  echo "kong 3.9.5 OSS (kong@sha256:e9b87ddd0e60…), DB-less, ai-proxy preserve"
}
