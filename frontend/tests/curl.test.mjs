// "Copy as curl" (src/lib/curl.ts): the copied command is run through bash
// with `curl` replaced by a recorder, so what is checked is what a shell
// really sends, not what the string looks like. Needs `bash`, and `jq` for
// the secret stand-ins the command itself expands.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { metadataSpecs, secretVar, secretVarName, toCurl } from "../src/lib/curl.ts";

// Records each call as METHOD, PATH, BODY separated by tabs, NUL-terminated.
// Like curl, a path listed in FAIL_PATH fails with 22 only under
// --fail-with-body; without it an HTTP error still exits 0.
const FAKE_CURL = `
curl() {
  local method="" url="" data="" fail="" out=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -X) method="$2"; shift 2 ;;
      -d) data="$2"; shift 2 ;;
      -H) shift 2 ;;
      -o) out="$2"; shift 2 ;;
      --fail-with-body) fail=1; shift ;;
      -sS) shift ;;
      *) url="$1"; shift ;;
    esac
  done
  local path="\${url#$EINFACHLLM_URL}"
  printf '%s\\t%s\\t%s\\0' "$method" "$path" "$data" >> "$LOG"
  # The response, as curl writes it: to -o's file, else to standard output.
  # curl opens -o itself, untouched by the shell's noclobber: hence >|.
  if [ -n "$out" ]; then printf '{"key":"sk-minted"}' >| "$out"; else printf '{"key":"sk-minted"}'; fi
  [ "$path" = "$FAIL_PATH" ] && [ -n "$fail" ] && return 22
  return 0
}
`;

function run(command, env = {}, inspect = () => {}, prepare = () => {}) {
  const dir = mkdtempSync(join(tmpdir(), "curl-test-"));
  prepare(dir);
  const log = join(dir, "calls.log");
  let status = 0;
  let stdout = "";
  try {
    stdout = execFileSync("bash", ["-c", `umask 022\n${FAKE_CURL}\n${command}`], {
      cwd: dir,
      env: { PATH: process.env.PATH, EINFACHLLM_URL: "http://gw", EINFACHLLM_ADMIN_TOKEN: "t", LOG: log, ...env },
      stdio: "pipe",
      encoding: "utf8",
    });
  } catch (error) {
    status = error.status;
  }
  inspect(dir);
  let raw = "";
  try {
    raw = readFileSync(log, "utf8");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  rmSync(dir, { recursive: true, force: true });
  const calls = raw
    .split("\0")
    .filter(Boolean)
    .map((record) => {
      const [method, path, data] = record.split("\t");
      return { call: `${method} ${path}`, body: data ? JSON.parse(data) : undefined };
    });
  return { status, calls, stdout };
}

test("a secret is filled in at run time as a JSON string, quotes and backslashes included", () => {
  const sa = '{"type":"service_account","private_key":"-----BEGIN KEY-----\\nabc\\n","q":"it\'s"}';
  const command = toCurl(
    metadataSpecs("providers", null, { entry: { id: "vertex" }, google_service_account_json: secretVar("vertex_SA_JSON") }, undefined, true),
  );
  assert.ok(!command.includes(sa), "the secret itself is never in the command");
  const { status, calls } = run(command, { VERTEX_SA_JSON: sa });
  assert.equal(status, 0);
  assert.equal(calls[0].call, "POST /admin/api/config/items/providers");
  assert.equal(calls[0].body.google_service_account_json, sa);
  assert.equal(calls[1].call, "POST /admin/reload");
});

test("only a marked secret is substituted; typed text shaped like a marker is sent as typed", () => {
  const command = toCurl(
    metadataSpecs("providers", null, { entry: { id: "__ENV:USER__", name: "__SECRET_x:USER__" }, api_key: secretVar("p_API_KEY") }, undefined, true),
  );
  const { calls } = run(command, { USER: "someone", P_API_KEY: "k" });
  assert.equal(calls[0].body.entry.id, "__ENV:USER__");
  assert.equal(calls[0].body.entry.name, "__SECRET_x:USER__");
  assert.equal(calls[0].body.api_key, "k");
});

test("a secret variable never starts with a digit", () => {
  assert.equal(secretVarName("123_API_KEY"), "_123_API_KEY");
  const command = toCurl(metadataSpecs("providers", null, { entry: { id: "123" }, api_key: secretVar("123_API_KEY") }, undefined, true));
  const { calls } = run(command, { _123_API_KEY: "k" });
  assert.equal(calls[0].body.api_key, "k");
});

test("a refused write stops the chain before the publish", () => {
  const command = toCurl(metadataSpecs("mcp_servers", null, { entry: { id: "jira" } }, undefined, true));
  const { status, calls } = run(command, { FAIL_PATH: "/admin/api/config/items/mcp_servers" });
  assert.notEqual(status, 0);
  assert.equal(calls.length, 1, "no /admin/reload after the failed write");
});

test("without reload permission the command stores the draft only, as the form does", () => {
  const command = toCurl(metadataSpecs("mcp_servers", null, { entry: { id: "jira" } }, undefined, false));
  const { status, calls } = run(command);
  assert.equal(status, 0);
  assert.deepEqual(calls.map((c) => c.call), ["POST /admin/api/config/items/mcp_servers"]);
});

test("an edit carries the revision it was filled from", () => {
  const command = toCurl(metadataSpecs("models", "llama", { entry: { name: "llama" }, remove: [] }, "rev-7", true));
  const { calls } = run(command);
  assert.equal(calls[0].call, "PATCH /admin/api/config/items/models/llama");
  assert.equal(calls[0].body.revision, "rev-7");
});

test("a credential field holds a reference by the server's rule, anything else is a literal", async () => {
  const { isSecretReference } = await import("../src/lib/secretStorage.ts");
  for (const ok of ["${OPENAI_API_KEY}", "${local:abc}", "${vault:kv/app#token}"]) assert.ok(isSecretReference(ok), ok);
  for (const bad of ["sk-live-123", "${}", "${a{b}}", "${#field}", "${vault:kv/app#}", "x${KEY}", "${KEY}x"]) {
    assert.ok(!isSecretReference(bad), bad);
  }
});

test("a minted key goes to a file only its owner can read, never to standard output", () => {
  const command = toCurl([{ method: "POST", path: "/admin/keys", body: { name: "ci" }, saveAs: "einfachllm-key.json" }]);
  let mode = 0;
  let saved = "";
  const { status, stdout, calls } = run(command, {}, (dir) => {
    const file = join(dir, "einfachllm-key.json");
    mode = statSync(file).mode & 0o777;
    saved = readFileSync(file, "utf8");
  });
  assert.equal(status, 0);
  assert.equal(calls[0].call, "POST /admin/keys");
  assert.equal(stdout, "", "the key is not printed");
  assert.equal(saved, '{"key":"sk-minted"}');
  assert.equal(mode, 0o600);
});

test("an earlier key file is never overwritten: nothing is minted", () => {
  const command = toCurl([{ method: "POST", path: "/admin/keys", body: { name: "ci" }, saveAs: "einfachllm-key.json" }]);
  let saved = "";
  const { status, calls } = run(
    command,
    {},
    (dir) => { saved = readFileSync(join(dir, "einfachllm-key.json"), "utf8"); },
    (dir) => writeFileSync(join(dir, "einfachllm-key.json"), '{"key":"sk-earlier"}'),
  );
  assert.notEqual(status, 0);
  assert.equal(calls.length, 0, "no key is minted");
  assert.equal(saved, '{"key":"sk-earlier"}');
});
