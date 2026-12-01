#!/usr/bin/env bash
# Retake the admin-UI screenshots under site/public/img/ (ui-*-{de,en}.png).
#
# Boots the real gateway on a throwaway SQLite database with the demo tenancy
# in demo.yaml (Muster AG / Produktteam, member "anna"), points both providers
# at a local fake upstream, sends a day's worth of traffic through /v1, spreads
# it over the last 24 hours and photographs the SPA with Playwright at 1180px,
# deviceScaleFactor 2. Nothing leaves the machine.
#
# Needs: cargo build --release (rust/dataplane), npm ci && npm run build
# (frontend), and curl. Run from anywhere:  site/scripts/screenshots/run.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
BIN="$REPO/rust/dataplane/target/release/einfachllm"
SPA="$REPO/frontend/dist"
OUT="${SCREENSHOT_OUT:-$REPO/site/public/img}"
PORT="${GATEWAY_PORT:-18000}"
BASE="http://127.0.0.1:$PORT"
MASTER="screenshots-master-key-0123456789-abcdefghij"
PASSWORD="Demo-Passwort-2026!x"

[ -x "$BIN" ] || { echo "missing $BIN — cargo build --release in rust/dataplane" >&2; exit 1; }
[ -f "$SPA/index.html" ] || { echo "missing $SPA — npm run build in frontend" >&2; exit 1; }

WORK="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

mkdir -p "$WORK/config" && cp "$HERE/demo.yaml" "$WORK/config/einfachllm.yaml"

node "$HERE/upstream.mjs" >"$WORK/upstream.log" 2>&1 &
PIDS+=($!)

start_gateway() {
  EINFACHLLM_CONFIG_DIR="$WORK/config" DATABASE_URL="sqlite://$WORK/demo.db" \
    EINFACHLLM_MASTER_KEY="$MASTER" EINFACHLLM_SPA_DIR="$SPA" DEMO_UPSTREAM_KEY=demo \
    "$BIN" gateway --host 127.0.0.1 --port "$PORT" >>"$WORK/gateway.log" 2>&1 &
  GATEWAY=$!
  PIDS+=("$GATEWAY")
  for _ in $(seq 60); do curl -sf "$BASE/admin/session" >/dev/null && return; sleep 0.5; done
  cat "$WORK/gateway.log" >&2; echo "gateway did not start" >&2; exit 1
}
admin() { curl -sf -H "Authorization: Bearer $MASTER" -H 'content-type: application/json' -d "$2" "$BASE$1"; }

start_gateway
admin /admin/api/users '{"id":"anna","org":"muster","type":"human","role":"member","email":"anna@muster.example","teams":{"produkt":null}}' >/dev/null
admin /admin/users/anna/password "{\"new_password\":\"$PASSWORD\"}" >/dev/null
KEY="$(admin /admin/keys '{"team_id":"produkt","user_id":"anna","name":"Laptop von A. Beispiel"}' \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).key))')"

# A day's traffic: 45 % large, 35 % small, 20 % local. "[bulk]" makes the fake
# upstream report document-sized token counts.
for i in $(seq 420); do
  r=$((i * 37 % 100))
  if [ $r -lt 45 ]; then echo mistral-large-eu; elif [ $r -lt 80 ]; then echo mistral-small-eu; else echo lokal-gemma; fi
done | xargs -P 8 -I{} curl -sf -o /dev/null -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"model":"{}","messages":[{"role":"user","content":"[bulk] Fasse den angehängten Bericht zusammen."}]}' \
  "$BASE/v1/chat/completions"

kill "$GATEWAY"; wait "$GATEWAY" 2>/dev/null || true
node --no-warnings "$HERE/backdate.mjs" "$WORK/demo.db"
start_gateway

mkdir -p "$OUT"
node "$HERE/capture.mjs" "$OUT" "$BASE" "$KEY" "$PASSWORD"
echo "screenshots written to $OUT"
