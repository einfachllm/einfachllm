# shellcheck shell=bash
# Target "new-api", sourced by run.sh. Contract for every target:
#   TARGET_HEALTH_PATH     GET path answering 200 once the gateway serves
#   TARGET_START_TIMEOUT   seconds to wait for it after `compose up`
#   TARGET_METRICS_PATH    Prometheus text to snapshot around each run ("" = none)
#   target_build           build or pull the gateway image
#   target_mint_key        print a fresh API key for the load-test traffic
#   target_version         print a one-line version/image description
#
# New API has no config file: a fresh SQLite database needs one OpenAI-type
# channel pointing at fake-llm and one user token. Both are created here via
# the Admin API after the gateway is up (target_mint_key runs before smoke).
# Caveat: no overhead header is exposed; compare end-to-end rate and latency.

TARGET_HEALTH_PATH=/api/status
TARGET_START_TIMEOUT=120
TARGET_METRICS_PATH=""
TARGET_STAT_SERVICES="gateway fake-llm"

target_build() {
  # Pinned by digest in compose.yaml; nothing to compile locally.
  compose pull gateway
}

target_mint_key() {
  local key
  key="$(python3 - <<'PY'
import json, os, time, urllib.error, urllib.request

base = "http://127.0.0.1:" + os.environ.get("GATEWAY_PORT", "8000")
models = "fake-fast,fake-realistic,fake-slow,fake-limited,fake-failover"
root_password = "loadtest-password-0123456789"


def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        result = json.load(response)
    if not result.get("success", False):
        raise RuntimeError(f"{method} {path}: {result.get('message', result)}")
    return result.get("data")


# The status endpoint is up before the schema/seed has settled.
for _ in range(60):
    try:
        call("GET", "/api/status")
        break
    except (urllib.error.URLError, OSError):
        time.sleep(1)
else:
    raise RuntimeError("new-api never became ready for seeding")

if not call("GET", "/api/status")["setup"]:
    call("POST", "/api/setup", {
        "username": "root",
        "password": root_password,
        "confirmPassword": root_password,
        "SelfUseModeEnabled": True,
        "DemoSiteEnabled": False,
    })

access = call("POST", "/api/user/login", {"username": "root", "password": root_password})["access_token"]

call("POST", "/api/channel/", {
    "mode": "single",
    "channel": {
        "name": "loadtest-fake",
        "type": 1,  # OpenAI-compatible
        "key": "fake-key",
        "base_url": "http://fake-llm:9000",
        "models": models,
        "group": "default",
        "status": 1,
    },
}, access)

name = "loadtest-" + str(int(time.time()))
call("POST", "/api/token/", {
    "name": name,
    "unlimited_quota": True,
    "remain_quota": 0,
    "expired_time": -1,
    "model_limits_enabled": False,
    "group": "default",
}, access)

page = call("GET", "/api/token/", token=access)
items = page["items"] if isinstance(page, dict) and "items" in page else page
token_id = [t["id"] for t in items if t.get("name") == name][-1]
key = call("POST", f"/api/token/{token_id}/key", {}, access)["key"]

# Channel abilities are synced into the in-memory cache asynchronously; a
# request immediately after creation can hit "no available channel".
body = json.dumps({
    "model": "fake-fast",
    "max_tokens": 1,
    "messages": [{"role": "user", "content": "ready"}],
}).encode()
for _ in range(60):
    request = urllib.request.Request(
        base + "/v1/chat/completions", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + key},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status == 200:
                break
    except (urllib.error.URLError, OSError):
        pass
    time.sleep(1)
else:
    raise RuntimeError("new-api never routed to the fake channel")

print(key)
PY
  )" || die "seeding new-api failed"
  # A virtual token with unlimited quota still spends from the root wallet.
  # Remove billing as a test variable, as the other targets do by omitting
  # limit policies.
  compose exec -T postgres psql -U einfachllm -d einfachllm \
    -c "UPDATE users SET quota = 1000000000000 WHERE id = 1;" >/dev/null 2>&1 \
    || die "raising the load-test wallet failed"
  printf '%s\n' "$key"
}

target_version() {
  echo "new-api v1.0.0-rc.52 (calciumion/new-api@sha256:3015ce453f9a…)"
}
