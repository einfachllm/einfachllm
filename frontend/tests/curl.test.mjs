// "Copy as curl" (src/lib/curl.ts): the copied command is run through bash
// with `curl` replaced by a recorder, so what is checked is what a shell
// really sends, not what the string looks like.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { metadataSpecs, secretVar, toCurl } from "../src/lib/curl.ts";

// Records each call's method, path and parsed body; exits 22 (curl's HTTP
// error code under --fail-with-body) for a path listed in FAIL_PATH.
const FAKE_CURL = `
curl() {
  local method="" url="" data=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -X) method="$2"; shift 2 ;;
      -d) data="$2"; shift 2 ;;
      -H) shift 2 ;;
      --fail-with-body|-sS) shift ;;
      *) url="$1"; shift ;;
    esac
  done
  local path="\${url#$EINFACHLLM_URL}"
  if [ -n "$data" ]; then
    printf '%s %s %s\\n' "$method" "$path" "$(printf '%s' "$data" | jq -c .)" >> "$LOG"
  else
    printf '%s %s\\n' "$method" "$path" >> "$LOG"
  fi
  [ "$path" = "$FAIL_PATH" ] && return 22
  return 0
}
`;

// "METHOD PATH BODY…": the body may hold spaces.
function parts(line) {
  const [method, path, ...rest] = line.split(" ");
  return [method, path, rest.join(" ")];
}

function run(command, env = {}) {
  const dir = mkdtempSync(join(tmpdir(), "curl-test-"));
  const log = join(dir, "calls.log");
  let status = 0;
  try {
    execFileSync("bash", ["-c", `${FAKE_CURL}\n${command}`], {
      env: { PATH: process.env.PATH, EINFACHLLM_URL: "http://gw", EINFACHLLM_ADMIN_TOKEN: "t", LOG: log, ...env },
      stdio: "pipe",
    });
  } catch (error) {
    status = error.status;
  }
  let calls = [];
  try {
    calls = readFileSync(log, "utf8").trim().split("\n").filter(Boolean);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  rmSync(dir, { recursive: true, force: true });
  return { status, calls };
}

test("a secret is filled in at run time as a JSON string, quotes and backslashes included", () => {
  const sa = '{"type":"service_account","private_key":"-----BEGIN KEY-----\\nabc\\n","q":"it\'s"}';
  const command = toCurl(
    metadataSpecs("providers", null, { entry: { id: "vertex" }, google_service_account_json: secretVar("vertex_SA_JSON") }, undefined),
  );
  assert.ok(!command.includes(sa), "the secret itself is never in the command");
  const { status, calls } = run(command, { VERTEX_SA_JSON: sa });
  assert.equal(status, 0);
  const [method, path, body] = parts(calls[0]);
  assert.equal(`${method} ${path}`, "POST /admin/api/config/items/providers");
  assert.equal(JSON.parse(body).google_service_account_json, sa);
  assert.equal(calls[1], "POST /admin/reload");
});

test("a refused write stops the chain before the publish", () => {
  const command = toCurl(metadataSpecs("mcp_servers", null, { entry: { id: "jira" } }, undefined));
  const { status, calls } = run(command, { FAIL_PATH: "/admin/api/config/items/mcp_servers" });
  assert.notEqual(status, 0);
  assert.equal(calls.length, 1, "no /admin/reload after the failed write");
});

test("an edit carries the revision it was filled from", () => {
  const command = toCurl(metadataSpecs("models", "llama", { entry: { name: "llama" }, remove: [] }, "rev-7"));
  const { calls } = run(command);
  const [method, path, body] = parts(calls[0]);
  assert.equal(`${method} ${path}`, "PATCH /admin/api/config/items/models/llama");
  assert.equal(JSON.parse(body).revision, "rev-7");
});
