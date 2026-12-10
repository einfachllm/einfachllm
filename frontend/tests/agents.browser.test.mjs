// Run after npm run build. Agents (service users with an owner) against an
// isolated API fixture: marking them on the Users page, creating one with
// an owner, changing the owner, and the registered-agents usage tab.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.AGENTS_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));

const user = (id, fields) => ({
  id, email: null, type: "human", role: "member", org_id: "acme", teams: [], team_roles: {},
  source: "local", disabled: false, tool_policy: null, agent: false, owner: null,
  a2a_agent: null, agent_description: null, ...fields,
});
const people = [
  user("alice", { email: "alice@example.com" }),
  user("carol", { email: "carol@example.com" }),
  user("gone", { email: "gone@example.com", disabled: true }),
  user("bob", { email: "bob@other.example", org_id: "other" }),
  user("robot", { type: "service" }),
  user("bot", { type: "service", agent: true, owner: "alice", a2a_agent: "helpdesk",
    agent_description: "Answers support tickets" }),
  // An agent whose owner is outside the reader's teams: the API sends null.
  user("ghost", { type: "service", agent: true, owner: null }),
];

async function fixture(t) {
  const state = { bodies: [] };
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    let raw = "";
    for await (const chunk of req) raw += chunk;
    if (raw) state.bodies.push({ method: req.method, pathname, body: JSON.parse(raw) });
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (pathname === "/admin/session") {
      return json({ authenticated: true, kind: "master", user_id: null, role: "admin",
        permissions: { "tenancy:read": "all", "tenancy:write": "all", "users:write": "all", "costs:read": "all" },
        permission_reach: { "users:write": { everything: true, teams: [], own: false } } });
    }
    if (pathname === "/admin/setup-status") {
      return json({ first_run: false, master_key_configured: true, password_login: true });
    }
    if (pathname === "/admin/api/users" && req.method === "GET") return json(people);
    if (pathname === "/admin/api/users" && req.method === "POST") return json({ id: "new-bot" }, 201);
    if (pathname.startsWith("/admin/api/users/") && req.method === "PATCH") {
      return json({ id: pathname.split("/").pop() });
    }
    if (pathname === "/admin/api/orgs") return json([{ id: "acme" }, { id: "other" }]);
    if (pathname === "/admin/api/a2a-catalog") {
      return json([{ id: "helpdesk", region: "eu" }, { id: "planner", region: "eu" }]);
    }
    if (pathname === "/admin/api/stats/top/registered_agents") {
      return json({ dimension: "registered_agents", window: "24h", items: [
        { agent_id: "bot", requests: 7, tokens: 1400, tokens_in: 1000, tokens_out: 400, cached_tokens: 0,
          cache_write_tokens: 0, reasoning_tokens: 0, cost: 0.5, avg_latency_ms: 120, avg_ttft_ms: 0 },
      ] });
    }
    if (pathname === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (pathname.startsWith("/admin/api/")) return json([]);
    const relative = pathname.startsWith("/admin/app/assets/") ? pathname.slice("/admin/app/".length) : "index.html";
    const path = resolve(dist, relative);
    if (!path.startsWith(resolve(dist) + "/")) return res.writeHead(403).end();
    try {
      res.setHeader("Content-Type", { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[extname(path)] ?? "application/octet-stream");
      res.end(await readFile(path));
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise(done => server.listen(0, "127.0.0.1", done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const open = path => page.goto(`http://127.0.0.1:${server.address().port}/admin/app${path}`);
  return { page, open, state, errors };
}

test("the users page marks agents with their owner and filters to them", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("owner: alice", { exact: true }).waitFor();
  await f.page.getByText("owner outside your teams", { exact: true }).waitFor();
  await f.page.getByText("A2A: helpdesk", { exact: true }).waitFor();
  await f.page.getByText("Answers support tickets", { exact: true }).waitFor();
  assert.equal(await f.page.getByText("agent", { exact: true }).count(), 2);
  await f.page.getByRole("group", { name: "Quick filter" }).getByRole("button", { name: /^Agents/ }).click();
  await f.page.waitForURL(/view=agents/);
  await f.page.getByText("alice@example.com", { exact: true }).waitFor({ state: "detached" });
  const ids = await f.page.locator("tbody tr td:first-child").allTextContents();
  assert.deepEqual(ids, ["bot", "ghost"]);
  assert.deepEqual(f.errors, []);
});

test("an agent is created with an enabled human owner of its org", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("owner: alice", { exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Add user", exact: true }).click();
  await f.page.getByPlaceholder("e.g. alice").fill("new-bot");
  await f.page.getByRole("button", { name: "Service account", exact: true }).click();
  await f.page.getByLabel("This service user is an agent").check();
  const create = f.page.getByRole("button", { name: "Create user", exact: true });
  // No owner yet: submitting reveals the error and sends nothing.
  await create.click();
  const owner = f.page.getByLabel("Owner (answers for the agent)");
  await f.page.getByText("Required.", { exact: true }).waitFor();
  assert.equal(await owner.getAttribute("aria-invalid"), "true");
  assert.equal(f.state.bodies.filter(b => b.method === "POST").length, 0);
  // Humans of acme that are enabled: not bob (other org), gone (disabled),
  // robot or the agents (service users).
  const options = (await owner.locator("option").allTextContents()).slice(1);
  assert.deepEqual(options, ["alice", "carol"]);
  await f.page.getByText("put it in a team of its own", { exact: false }).waitFor();
  await owner.selectOption("carol");
  const answered = f.page.waitForResponse(r => r.request().method() === "POST" && r.url().endsWith("/admin/api/users"));
  await create.click();
  await answered;
  const posted = f.state.bodies.find(b => b.method === "POST" && b.pathname === "/admin/api/users");
  assert.ok(posted, JSON.stringify(f.state.bodies));
  assert.equal(posted.body.id, "new-bot");
  assert.equal(posted.body.type, "service");
  assert.equal(posted.body.agent, true);
  assert.equal(posted.body.owner, "carol");
  assert.deepEqual(f.errors, []);
});

test("an agent's owner is changed in place", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("owner: alice", { exact: true }).waitFor();
  // Only the two agents offer it.
  const ownerButtons = f.page.getByRole("button", { name: "Edit agent", exact: true });
  assert.equal(await ownerButtons.count(), 2);
  await ownerButtons.first().click();
  const save = f.page.getByRole("button", { name: "Save", exact: true });
  assert.ok(await save.isDisabled(), "unchanged owner");
  await f.page.getByLabel("Owner (answers for the agent)").selectOption("carol");
  await save.click();
  await save.waitFor({ state: "detached" });
  const patched = f.state.bodies.find(b => b.method === "PATCH");
  assert.deepEqual(patched, { method: "PATCH", pathname: "/admin/api/users/bot", body: { owner: "carol" } });
  assert.deepEqual(f.errors, []);
});

test("an agent's A2A link and description are changed in place", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("A2A: helpdesk", { exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Edit agent", exact: true }).first().click();
  const a2a = f.page.getByLabel("Reachable as A2A agent");
  assert.deepEqual(await a2a.locator("option").allTextContents(), ["— none —", "helpdesk", "planner"]);
  await a2a.selectOption("planner");
  await f.page.getByLabel("Description").fill("");
  const save = f.page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await save.waitFor({ state: "detached" });
  const patched = f.state.bodies.find(b => b.method === "PATCH");
  assert.deepEqual(patched, { method: "PATCH", pathname: "/admin/api/users/bot",
    body: { a2a_agent: "planner", clear_agent_description: true } });
  // Back to none clears the link.
  f.state.bodies.length = 0;
  await f.page.getByRole("button", { name: "Edit agent", exact: true }).first().click();
  await f.page.getByLabel("Reachable as A2A agent").selectOption("");
  await f.page.getByRole("button", { name: "Save", exact: true }).click();
  await f.page.getByRole("button", { name: "Save", exact: true }).waitFor({ state: "detached" });
  assert.deepEqual(f.state.bodies.find(b => b.method === "PATCH").body, { clear_a2a_agent: true });
  assert.deepEqual(f.errors, []);
});

test("the sessions page lists usage by registered agent", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/sessions?tab=registered");
  await f.page.getByText("Trusted, unlike the agent tag a client sends", { exact: false }).waitFor();
  const row = f.page.locator("tbody tr", { hasText: "bot" });
  await row.waitFor();
  assert.match(await row.textContent(), /7/);
  assert.deepEqual(f.errors, []);
});

test("an agent's delegation teams are set in place and shown", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("A2A: helpdesk", { exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Edit agent", exact: true }).first().click();
  await f.page.getByLabel("May delegate to it (teams)").fill("support, sales ,");
  const save = f.page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await save.waitFor({ state: "detached" });
  const patched = f.state.bodies.find(b => b.method === "PATCH");
  assert.deepEqual(patched, { method: "PATCH", pathname: "/admin/api/users/bot",
    body: { delegation_teams: ["support", "sales"] } });
  assert.deepEqual(f.errors, []);
});

test("delegation teams are listed under the agent", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  const bot = people.find(p => p.id === "bot");
  bot.delegation_teams = ["support"];
  t.after(() => { delete bot.delegation_teams; });
  await f.open("/users");
  await f.page.getByText("delegable by: support", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("an agent is made chain-only in place and shown as such", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("A2A: helpdesk", { exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Edit agent", exact: true }).first().click();
  await f.page.getByLabel("Acts only within a chain").check();
  const save = f.page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await save.waitFor({ state: "detached" });
  const patched = f.state.bodies.find(b => b.method === "PATCH");
  assert.deepEqual(patched, { method: "PATCH", pathname: "/admin/api/users/bot",
    body: { chain_only: true } });
  assert.deepEqual(f.errors, []);
});

test("a chain-only agent is labelled under the agent", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  const bot = people.find(p => p.id === "bot");
  bot.chain_only = true;
  t.after(() => { delete bot.chain_only; });
  await f.open("/users");
  await f.page.getByText("acts only within a chain", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("the users page summarises accounts and filters by quick chip", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByText("4 human · 3 service", { exact: true }).waitFor();
  await f.page.getByText("0 SSO/SCIM · 7 local", { exact: true }).waitFor();
  await f.page.getByText("7 of 7", { exact: true }).waitFor();
  // A service account without an email says why the cell is empty.
  const robot = f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "robot", exact: true }) });
  await robot.getByText("no email", { exact: true }).waitFor();
  const chips = f.page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(),
    ["All (7)", "Human (4)", "Service (3)", "Agents (2)", "SSO / SCIM (0)", "Local (7)", "Disabled (1)"]);
  await chips.getByRole("button", { name: "Disabled (1)" }).click();
  await f.page.waitForURL(/view=disabled/);
  await f.page.getByText("1 of 7", { exact: true }).waitFor();
  assert.deepEqual(await f.page.locator("tbody tr td:first-child").allTextContents(), ["gone"]);
  await chips.getByRole("button", { name: "All (7)" }).click();
  await f.page.getByText("7 of 7", { exact: true }).waitFor();
  if (process.env.USERS_SCREENSHOT) await f.page.screenshot({ path: process.env.USERS_SCREENSHOT, fullPage: true, animations: "disabled" });
  assert.deepEqual(f.errors, []);
});
