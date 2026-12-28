// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));

const everything = { everything: true, own: false, own_in: [], teams: [] };
const READS = ["tenancy:read", "users:read", "keys:read", "providers:read", "policies:read", "catalog:read", "config:read"];
const WRITES = ["tenancy:write", "users:write", "keys:write", "config:write", "policies:write"];

const EMPTY = {
  "/admin/api/providers": { providers: [], models: [] },
  "/admin/api/providers/health": {},
  "/admin/api/hardware/reconcile": {},
  "/admin/api/hardware": {
    servers: [], unplaced_providers: [], usage_visible: true,
    totals: { servers: 0, gpus: 0, gpus_used: 0, memory_gb: 0, memory_gb_used: 0, deployments: 0 },
  },
  "/admin/api/policies": {
    budgets: [], limit_policies: [], budget_policies: [], limit_policy_defaults: {},
    tool_access_policies: [], tool_access_default: null, cache_policies: [], guardrail_policies: [], roles: {},
  },
  "/admin/api/skills": { skills: [] },
};

async function fixture(t, { write = true, fail = [], data = {} } = {}) {
  const granted = write ? [...READS, ...WRITES] : READS;
  const session = {
    authenticated: true, kind: "user", user_id: "admin",
    permissions: Object.fromEntries(granted.map((p) => [p, "all"])),
    permission_reach: Object.fromEntries(granted.map((p) => [p, everything])),
  };
  const server = createServer(async (req, res) => {
    const path = new URL(req.url, "http://localhost").pathname;
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/admin/session") return json(session);
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (fail.includes(path)) return json({ error: { message: "Database unavailable" } }, 503);
    if (path.startsWith("/admin/api/config/items/")) return json({ items: [], writable: true, reason: null, revision: "r1" });
    if (path.startsWith("/admin/api/")) return json(data[path] ?? EMPTY[path] ?? []);
    if (path.startsWith("/admin/app/")) {
      const file = path.slice("/admin/app/".length);
      const target = extname(file) ? resolve(dist, file) : resolve(dist, "index.html");
      try {
        const types = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml" };
        const content = await readFile(target);
        res.writeHead(200, { "Content-Type": types[extname(target)] ?? "application/octet-stream" });
        return res.end(content);
      } catch {
        res.writeHead(404);
        return res.end();
      }
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(async () => {
    await browser.close();
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  });
  const page = await browser.newPage({ locale: "en-US" });
  page.setDefaultTimeout(8_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  const goto = (path) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${path}`);
  return { page, goto };
}

const LISTS = [
  { path: "orgs", title: "No organizations yet.", hint: "Every team and user needs one.", add: "Add organization" },
  { path: "teams", title: "No teams yet.", hint: "A team brings together people", add: "Add team" },
  { path: "users", title: "No users yet.", hint: "A user is a person who signs in", add: "Add user" },
  { path: "providers", title: "No providers yet.", hint: "A provider is where models run", add: "Add provider" },
  { path: "models", title: "No models configured.", hint: "A model is a name that apps can ask for", add: "Add model" },
  { path: "hardware", title: "No servers recorded yet.", hint: "Add a server, then place", add: "Add server" },
  { path: "mcp", title: "No MCP servers yet.", hint: "An MCP server gives apps tools to use", add: "Add MCP server" },
  { path: "policies", title: "No policies of this type yet.", hint: "A policy is a set of rules", add: "New policy" },
];

test("an empty list says what goes there and offers the one Add button", async (t) => {
  const { page, goto } = await fixture(t);
  for (const { path, title, hint, add } of LISTS) {
    await goto(path);
    await page.getByText(title, { exact: true }).waitFor();
    await page.getByText(hint, { exact: false }).waitFor();
    const button = page.getByRole("button", { name: add, exact: true });
    assert.equal(await button.count(), 1, `${path}: one place to press`);
    await button.click();
    // The form is open, so nothing offers to open it a second time.
    await page.getByText(title, { exact: true }).locator("..").getByRole("button").waitFor({ state: "detached" });
  }
});

test("a reader who may not add gets the explanation without a button", async (t) => {
  const { page, goto } = await fixture(t, { write: false });
  for (const { path, title, add } of LISTS) {
    await goto(path);
    await page.getByText(title, { exact: true }).waitFor();
    assert.equal(await page.getByRole("button", { name: add, exact: true }).count(), 0, path);
  }
  await goto("keys");
  await page.getByText("An app sends its requests to the gateway with a key.", { exact: true }).waitFor();
});

test("a filter without matches is not an empty list, and neither is a failed read", async (t) => {
  const provider = { id: "local-vllm", base_url: "http://vllm.internal", region: "eu", api_key_env: null };
  const { page, goto } = await fixture(t, {
    data: { "/admin/api/providers": { providers: [provider], models: [] } },
    fail: ["/admin/api/model-catalog"],
  });
  await goto("providers?q=nothing-like-it");
  await page.getByText("No rows match the filter.", { exact: true }).waitFor();
  assert.equal(await page.getByText("No providers yet.", { exact: true }).count(), 0);
  assert.equal(await page.getByRole("button", { name: "Add provider", exact: true }).count(), 1);
  await goto("models");
  await page.getByText("Database unavailable", { exact: false }).first().waitFor();
  assert.equal(await page.getByText("No models configured.", { exact: true }).count(), 0);
});
