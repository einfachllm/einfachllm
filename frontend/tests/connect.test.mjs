import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { CLIENTS, connectSnippets, needsHttps } from "../src/lib/connect.ts";

const origin = "https://llm.example.com";
const odd = `it's "$(id)" \\ odd`;

for (const client of CLIENTS) {
  const text = connectSnippets(client, origin, "team/model:7b").map((s) => s.code).join("\n");
  const urls = text.split(/['"\s]+/).filter((word) => word.includes("://"));
  assert.ok(urls.length > 0, client);
  assert.ok(urls.every((url) => ["", "/v1", "/mcp"].some((path) => url === origin + path)), `${client}: ${urls}`);
  assert.ok(client === "mcp" || text.includes("team/model:7b"), client);
}

// A model name reaches the client as itself, whatever it contains.
const claude = connectSnippets("claude", origin, odd)[0].code.replace(/\nclaude$/, "");
const env = execFileSync("sh", ["-c", `${claude}\nprintf '%s|%s' "$ANTHROPIC_MODEL" "$ANTHROPIC_AUTH_TOKEN"`], {
  env: { ...process.env, EINFACHLLM_API_KEY: "ein_x" },
}).toString();
assert.equal(env, `${odd}|ein_x`);
// The Claude plan snippet leaves Claude Code's own login in charge.
const plan = connectSnippets("claudePlan", origin, odd)[0].code.replace(/\nclaude$/, "");
const planEnv = execFileSync(
  "sh",
  ["-c", `${plan}\nprintf '%s|%s|%s' "$ANTHROPIC_CUSTOM_HEADERS" "$ANTHROPIC_AUTH_TOKEN" "$ANTHROPIC_API_KEY"`],
  { env: { ...process.env, EINFACHLLM_API_KEY: "ein_x", ANTHROPIC_AUTH_TOKEN: "old", ANTHROPIC_API_KEY: "old" } },
).toString();
assert.equal(planEnv, "x-einfachllm-api-key: ein_x||");
// A wildcard entry is no model to ask for: Claude Code picks its own.
assert.ok(plan.includes("ANTHROPIC_MODEL"));
assert.ok(!connectSnippets("claudePlan", origin, "claude-*")[0].code.includes("_MODEL"));
assert.ok(connectSnippets("codex", origin, odd)[0].code.startsWith(`model = ${JSON.stringify(odd)}\n`));

assert.equal(needsHttps("gemini", "http://llm.lan:8000"), true);
assert.equal(needsHttps("gemini", "http://localhost:8000"), false);
assert.equal(needsHttps("gemini", origin), false);
assert.equal(needsHttps("claude", "http://llm.lan:8000"), false);

console.log("connect: ok");
