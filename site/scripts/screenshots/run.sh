#!/usr/bin/env bash
# Retake the admin-UI screenshots under site/public/img/ (ui-*-en.png).
#
# Boots the real gateway on a throwaway SQLite database with the demo tenancy
# in demo.yaml (Muster AG with four teams, member "anna", org admin "mara"),
# points both providers at a local fake upstream, sends two days' worth of
# traffic through /v1, spreads it over the last 48 hours and photographs the
# SPA with Playwright at deviceScaleFactor 2. Nothing leaves the machine.
#
# Needs: cargo build --release (rust/dataplane), npm ci && npm run build
# (frontend), and curl. RECORD_VIDEO=1 records the walkthrough video into
# site/public/video/ instead (record.mjs; needs ffmpeg): an animated intro on
# the problem the gateway solves, then a tour of the console.
# LIVE_PREVIEW_OUT=dir builds the website's clickable live preview there
# instead (../live-preview/build.mjs; SITE_BASE as for the site build).
# GATEWAY_BIN and SPA_DIR name another build, e.g. an unpacked release.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
BIN="${GATEWAY_BIN:-$REPO/rust/dataplane/target/release/einfachllm}"
SPA="${SPA_DIR:-$REPO/frontend/dist}"
OUT="${SCREENSHOT_OUT:-$REPO/site/public/img}"
PORT="${GATEWAY_PORT:-18000}"
BASE="http://127.0.0.1:$PORT"
# A fresh master key per run: only the gateway this run started accepts it, so
# if another instance took the port during the restart below, every admin call
# and the operator sign-in fail instead of photographing that instance.
MASTER="screenshots-$(node -e 'console.log(require("crypto").randomBytes(24).toString("hex"))')"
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
admin() { curl -sS --fail-with-body -H "Authorization: Bearer $MASTER" -H 'content-type: application/json' -d "$2" "$BASE$1"; }

start_gateway
admin /admin/api/users '{"id":"anna","org":"muster","type":"human","role":"member","email":"anna@muster.example","teams":{"produkt":null}}' >/dev/null
admin /admin/users/anna/password "{\"new_password\":\"$PASSWORD\"}" >/dev/null
KEY="$(admin /admin/keys '{"team_id":"produkt","user_id":"anna","name":"Laptop von A. Beispiel"}' \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).key))')"

# The org admin who sees the dashboard, and one application key per team.
admin /admin/api/users '{"id":"mara","org":"muster","type":"human","role":"admin","email":"mara@muster.example","teams":{}}' >/dev/null
admin /admin/users/mara/password "{\"new_password\":\"$PASSWORD\"}" >/dev/null
# team_key TEAM SERVICE-USER NAME: a service user in the team, and its key.
team_key() {
  admin /admin/api/users "{\"id\":\"$2\",\"org\":\"muster\",\"type\":\"service\",\"role\":\"member\",\"teams\":{\"$1\":null}}" >/dev/null
  admin /admin/keys "{\"team_id\":\"$1\",\"user_id\":\"$2\",\"name\":\"$3\"}" \
    | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).key))'
}
K_SERVICE="$(team_key service support-bot "Support-Assistent")"
K_RECHT="$(team_key recht vertrags-bot "Vertragsprüfung")"
K_DATA="$(team_key data report-pipeline "Report-Pipeline")"

# Two days of a mid-sized company's traffic, the second day busier (backdate.mjs spreads it): per
# team its own model mix. "[bulk]" makes the fake upstream report
# document-sized token counts.
for i in $(seq 5200); do
  t=$((i * 37 % 100)); m=$((i * 53 % 100))
  if [ $t -lt 30 ]; then key=$KEY
    if [ $m -lt 45 ]; then model=mistral-large-eu; elif [ $m -lt 80 ]; then model=mistral-small-eu; else model=lokal-gemma; fi
  elif [ $t -lt 70 ]; then key=$K_SERVICE
    if [ $m -lt 60 ]; then model=mistral-small-eu; elif [ $m -lt 85 ]; then model=lokal-gemma; else model=mistral-large-eu; fi
  elif [ $t -lt 80 ]; then key=$K_RECHT
    if [ $m -lt 70 ]; then model=lokal-llama-70b; else model=mistral-large-eu; fi
  else key=$K_DATA
    if [ $m -lt 50 ]; then model=lokal-llama-70b; elif [ $m -lt 80 ]; then model=mistral-large-eu; else model=lokal-gemma; fi
  fi
  # Every third request streams, as chat front ends do (TTFT on the dashboard).
  if [ $((i % 3)) -eq 0 ]; then stream=true; else stream=false; fi
  echo "$key $model $stream"
done | xargs -P 24 -L 1 sh -c 'curl -sf -o /dev/null -H "Authorization: Bearer $0" -H "content-type: application/json" \
  -d "{\"model\":\"$1\",\"stream\":$2,\"messages\":[{\"role\":\"user\",\"content\":\"[bulk] Fasse den angehängten Bericht zusammen.\"}]}" \
  "'"$BASE"'/v1/chat/completions"'

kill "$GATEWAY"; wait "$GATEWAY" 2>/dev/null || true
node --no-warnings "$HERE/backdate.mjs" "$WORK/demo.db"
start_gateway

if [ -n "${LIVE_PREVIEW_OUT:-}" ]; then
  SCREENSHOT_MASTER_KEY="$MASTER" node "$HERE/../live-preview/build.mjs" "$LIVE_PREVIEW_OUT" "$BASE" "$KEY" "$SPA"
  exit 0
fi
mkdir -p "$OUT"
if [ -n "${RECORD_VIDEO:-}" ]; then
  # The walkthrough video instead of the screenshots: one clip per scene,
  # joined and encoded to H.264 for every browser.
  VOUT="${VIDEO_OUT:-$REPO/site/public/video}"; mkdir -p "$VOUT" "$WORK/clips"
  SCREENSHOT_MASTER_KEY="$MASTER" node "$HERE/record.mjs" "$WORK/clips" "$BASE" "$KEY" "$PASSWORD"
  for f in "$WORK"/clips/walkthrough-*.webm; do echo "file '$f'"; done >"$WORK/clips/list.txt"
  ffmpeg -loglevel error -y -f concat -safe 0 -i "$WORK/clips/list.txt" -c:v libx264 -preset slow -crf 26 \
    -pix_fmt yuv420p -r 25 -movflags +faststart -an "$VOUT/walkthrough.mp4"
  ffmpeg -loglevel error -y -ss 3 -i "$VOUT/walkthrough.mp4" -frames:v 1 -q:v 3 "$VOUT/walkthrough-poster.jpg"
  echo "video written to $VOUT"; exit 0
fi
SCREENSHOT_MASTER_KEY="$MASTER" node "$HERE/capture.mjs" "$OUT" "$BASE" "$KEY" "$PASSWORD" "${SCREENSHOT_LANG:-}"
echo "screenshots written to $OUT"
