// Run after npm run build. Uses the production SPA with an isolated API fixture.
// Self-contained: the org CRUD contract (create 409/422, patch clear flag,
// delete refusal while teams/users remain) is exercised against a mutable
// in-memory tenancy, mirroring the access fixture's server/browser harness.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.ACCESS_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));

const orgs = [
  // `acme` carries the org-wide rate-policy attachment; the picker must show
  // it and patch it, and an org without one must clear it.
  { id: "acme", name: "Acme GmbH", allowed_regions: null, spend: 40, limit_policy: "org-cap",
    budget_policy: "org-budget" },
  { id: "empty-org", name: "empty-org", allowed_regions: null, spend: 0, limit_policy: null,
    budget_policy: null },
];
// Named rate policies the org picker offers.
const limitPolicies = [
  { id: "p1", name: "org-cap" },
  { id: "p2", name: "house-wide" },
];
// The money windows: `budget` policy records the org picker offers.
const budgetPolicies = [
  { id: "b1", name: "org-budget", windows: [{ amount: 100, period: "calendar_month" }], attachments: [] },
  { id: "b2", name: "house-budget", windows: [{ amount: 50, period: "day" }], attachments: [],
    is_default: true },
];
const teams = [
  { id: "team-a", name: "Team A", org_id: "acme", org_name: "Acme GmbH", use_case: "CV screening assistant", risk_class: "high", annex_iii: true, spend: 30, budget_limit: 50 },
  { id: "team-b", name: "Team B", org_id: "acme", org_name: "Acme GmbH", use_case: null, risk_class: null, annex_iii: false, spend: 10, budget_limit: null },
];
const users = [
  { id: "alice", email: "alice@example.test", type: "human", role: "member", org_id: "acme", teams: ["team-a"], team_roles: {}, source: "local", disabled: false },
  { id: "bob", email: "bob@example.test", type: "human", role: "member", org_id: "acme", teams: [], team_roles: {}, source: "local", disabled: false },
];
const keyBase = {
  prefix: "sk-test", user_id: "alice", user_label: "alice@example.test",
  team_id: "team-a", team_name: "Team A", spend: 5, budget_limit: null, limit_policy: null,
  allowed_models: [], allowed_mcp_servers: [], allowed_a2a_agents: [], ip_allowlist: [],
  audit_content: false, risk_class: null, use_case: null,
};
const keys = [
  { ...keyBase, id: "active-key", name: "Active key", revoked: false, expires_at: null },
  { ...keyBase, id: "revoked-key", name: "Revoked key", revoked: true, expires_at: null },
  { ...keyBase, id: "expired-key", name: "Expired key", revoked: false, expires_at: "2020-01-01T00:00:00Z" },
];
const adminPermissions = { "tenancy:read": "all", "tenancy:write": "all", "keys:read": "all" };
// The Budgets overview rows: windowed budgets with their spend (the bug the
// tab replaces showed a €50/day team as "no limit"), a member row inheriting
// the member default, and a reference that enforces nothing.
const window = (period, amount, spend) => ({ period, amount, spend, spent_share: spend == null ? null : spend / amount,
  remaining: spend == null ? null : Math.max(0, amount - spend), rolling: period === "day", lifetime: period === "lifetime",
  starts_at: period === "calendar_month" ? "2026-11-01T00:00:00Z" : null,
  resets_at: period === "calendar_month" ? "2026-12-01T00:00:00Z" : null });
const overview = [
  { level: "org", id: "acme", name: "Acme GmbH", policy: "org-budget", source: "attached",
    windows: [window("calendar_month", 100, 40)] },
  { level: "team", id: "team-a", name: "Team A", policy: "house-budget", source: "attached",
    windows: [window("day", 50, 45)] },
  { level: "member", id: "team-a/alice", name: "alice@example.test", team_id: "team-a", team_name: "Team A",
    user_id: "alice", service_user: false, policy: "house-budget", source: "default",
    windows: [window("day", 50, null)] },
  { level: "team", id: "team-b", name: "Team B", policy: "gone-budget", source: "dangling", windows: [] },
];

// Retry a read until it holds: the tenancy lists resolve in parallel, so a
// count sampled once can catch a half-loaded tree.
async function until(fn, timeout = 5000) {
  const start = Date.now();
  for (;;) {
    if (await fn()) return;
    if (Date.now() - start > timeout) throw new Error("condition not met within timeout");
    await new Promise(r => setTimeout(r, 50));
  }
}

async function fixture(t, permissions = adminPermissions) {
  const state = {
    orgs: orgs.map(o => ({ ...o })),
    teams: teams.map(tm => ({ ...tm })),
    users: users.map(u => ({ ...u })),
    keys: keys.map(k => ({ ...k })),
    budgetPolicies: budgetPolicies.map(b => ({ ...b })),
    writes: [], reads: [], dialogs: [], acceptDialogs: true,
    permissionReach: Object.fromEntries(Object.entries(permissions).map(([permission, scope]) => [permission, {
      everything: scope === "all", teams: scope === "team" ? ["team-a", "team-b"] : [], own: scope === "own",
    }])),
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const pathname = url.pathname;
    if (req.method === "GET") state.reads.push(pathname);
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (req.method !== "GET") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      state.writes.push({ path: pathname, method: req.method, body });
      // "Custom amount…": content-addressed find-or-create, 201 the first
      // time and 200 after.
      if (req.method === "POST" && pathname === "/admin/api/policies/budget-custom") {
        const name = `budget-${body.amount}-${body.period}`;
        const existing = state.budgetPolicies.find(b => b.name === name);
        if (existing) return json({ id: existing.id, name, created: false });
        state.budgetPolicies.push({ id: `c-${name}`, name, origin: "custom",
          windows: [{ amount: body.amount, period: body.period }], attachments: [] });
        return json({ id: `c-${name}`, name, created: true }, 201);
      }
      if (req.method === "POST" && pathname === "/admin/api/orgs") {
        if (state.orgs.some(o => o.id === body.id)) {
          return json({ error: { message: `organization "${body.id}" already exists` } }, 409);
        }
        state.orgs.push({ id: body.id, name: body.name, allowed_regions: body.allowed_regions ?? null, budget_policy: body.budget_policy ?? null, limit_policy: body.limit_policy ?? null, spend: 0 });
        return json({ id: body.id }, 201);
      }
      const orgMatch = pathname.match(/^\/admin\/api\/orgs\/([^/]+)$/);
      if (orgMatch) {
        const orgId = decodeURIComponent(orgMatch[1]);
        const org = state.orgs.find(o => o.id === orgId);
        if (req.method === "PATCH") {
          if (!org) return json({ error: { message: `organization "${orgId}" not found` } }, 404);
          if (body.name !== undefined) org.name = body.name;
          if (body.clear_allowed_regions) org.allowed_regions = null;
          else if (body.allowed_regions !== undefined) org.allowed_regions = body.allowed_regions;
          if (body.clear_budget_policy) org.budget_policy = null;
          else if (body.budget_policy !== undefined) org.budget_policy = body.budget_policy;
          return json({ id: org.id });
        }
        if (req.method === "DELETE") {
          if (!org) return json({ error: { message: `organization "${orgId}" not found` } }, 404);
          const teamCount = state.teams.filter(tm => tm.org_id === orgId).length;
          const userCount = state.users.filter(u => u.org_id === orgId).length;
          if (teamCount || userCount) {
            return json({ error: { message: `organization "${orgId}" still has ${teamCount} team(s) and ${userCount} user(s); delete or move them first` } }, 409);
          }
          state.orgs = state.orgs.filter(o => o.id !== orgId);
          return json({ id: orgId });
        }
      }
      return json({ id: body.id ?? "ok" });
    }
    if (pathname === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "alice", role: "admin", teams: ["team-a"], permissions, permission_reach: state.permissionReach });
    if (pathname === "/admin/api/meta") return json({ version: "test", currency: "EUR", open_regions: ["local", "eu"] });
    if (pathname === "/admin/setup-status") return json({ first_run: false });
    if (pathname === "/admin/api/orgs") return json(state.orgs);
    if (pathname === "/admin/api/teams") return json(state.teams);
    if (pathname === "/admin/api/users") return json(state.users);
    if (pathname === "/admin/api/keys") return json(state.keys);
    if (pathname === "/admin/api/policies") return json({ roles: { member: {} }, limit_policies: limitPolicies,
      budget_policies: state.budgetPolicies, guardrail_policies: [], tool_access_policies: [],
      limit_policy_defaults: { member: null, member_budget: "house-budget" }, budgets: overview });
    if (pathname === "/admin/api/audit") return json({ total: 0, items: [] });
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
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("dialog", dialog => {
    state.dialogs.push(dialog.message());
    return state.acceptDialogs ? dialog.accept() : dialog.dismiss();
  });
  const open = path => page.goto(`http://127.0.0.1:${server.address().port}/admin/app${path}`);
  return { page, open, state, errors };
}

test("organizations list shows hierarchy counts and opens the organization detail", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  const acmeRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Acme GmbH", exact: true }) });
  // teams=2, users=2, active keys=1 (revoked and expired do not count).
  await until(async () =>
    (await acmeRow.getByRole("cell", { name: "2", exact: true }).count()) === 2 &&
    (await acmeRow.getByRole("cell", { name: "1", exact: true }).count()) === 1
  );
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).click();
  await f.page.waitForURL(/\/orgs\/acme$/);
  await f.page.getByRole("heading", { name: "Acme GmbH", exact: true }).waitFor();
  // The keys KPI only renders once the session's keys:read grant is known.
  await f.page.locator(".kpi-label", { hasText: "Active keys" }).waitFor();
  assert.deepEqual(await f.page.locator(".kpi-label").allTextContents(), ["Spend", "Budget", "Teams", "Users", "Active keys"]);
  // The money ceiling is a policy reference now, so the detail shows its name
  // rather than a spend-vs-inline-limit percentage (that lives on the
  // Policies page's Budgets tab, which can read the windows).
  await f.page
    .locator(".kpi", { has: f.page.locator(".kpi-label", { hasText: "Budget" }) })
    .getByText("org-budget", { exact: true })
    .waitFor();
  await f.page.getByRole("link", { name: "Team A", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Teams (2)", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Users (2)", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Keys (3)", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Users (2)", exact: true }).click();
  await f.page.getByRole("link", { name: "alice", exact: true }).waitFor();
  await f.page.getByRole("link", { name: "bob", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Keys (3)", exact: true }).click();
  await f.page.getByRole("link", { name: "Active key", exact: true }).waitFor();
  await f.page.getByRole("link", { name: "Revoked key", exact: true }).waitFor();
  await f.page.getByRole("link", { name: "Expired key", exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("organization create validates the id and budget then posts", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Add organization", exact: true }).click();
  const idField = f.page.getByRole("textbox", { name: "Organization id", exact: true });
  const create = f.page.getByRole("button", { name: "Create organization", exact: true });
  await idField.fill("Bad ID");
  await create.click();
  assert.equal(await idField.getAttribute("aria-invalid"), "true", "an id with a space and uppercase reveals an inline error");
  assert.equal(f.state.writes.length, 0, "an id with a space and uppercase must not submit");
  await idField.fill("new-org");
  await f.page.getByRole("textbox", { name: "Display name", exact: true }).fill("New Org");
  // An own region list starts from the default and replaces it.
  await f.page.getByRole("radio", { name: "Own list", exact: true }).check();
  assert.equal(await f.page.getByRole("checkbox", { name: "Europe", exact: true }).isChecked(), true);
  await f.page.getByRole("checkbox", { name: "North America", exact: true }).check();
  // The money ceiling is a `budget` policy now; the form offers a picker and
  // no numeric box, and the retired inline column never reaches the body.
  assert.equal(await f.page.getByRole("spinbutton", { name: /Budget limit/ }).count(), 0);
  const budgetPicker = f.page.locator("select").filter({ hasText: "house-budget" });
  await budgetPicker.waitFor();
  await budgetPicker.selectOption("house-budget");
  // The org's rate-policy picker is offered and its choice is posted.
  const picker = f.page.locator("select").filter({ hasText: "house-wide" });
  await picker.waitFor();
  await picker.selectOption("house-wide");
  assert.equal(await create.isDisabled(), false);
  assert.equal(f.state.writes.length, 0);
  await Promise.all([
    f.page.waitForResponse(r => r.url().endsWith("/admin/api/orgs") && r.request().method() === "POST"),
    create.click(),
  ]);
  const write = f.state.writes.find(w => w.method === "POST" && w.path === "/admin/api/orgs");
  assert.deepEqual(write.body, {
    id: "new-org", name: "New Org", allowed_regions: ["local", "eu", "north_america"],
    budget_policy: "house-budget", limit_policy: "house-wide",
  });
  await f.page.getByRole("link", { name: "New Org", exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("organization edit patches name, budget and regions", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  const acmeRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Acme GmbH", exact: true }) });
  await acmeRow.getByRole("button", { name: "Edit", exact: true }).click();
  const nameField = f.page.getByRole("textbox", { name: "Display name", exact: true });
  await nameField.waitFor();
  assert.equal(await nameField.inputValue(), "Acme GmbH");
  await nameField.fill("Acme International");
  // The pickers start on the org's current attachments; clearing them is the
  // explicit clear flag, never a bare null.
  const budgetPicker = f.page.locator("select").filter({ hasText: "org-budget" });
  await budgetPicker.waitFor();
  assert.equal(await budgetPicker.inputValue(), "org-budget");
  await budgetPicker.selectOption("");
  const policyPicker = f.page.locator("select").filter({ hasText: "house-wide" });
  await policyPicker.waitFor();
  assert.equal(await policyPicker.inputValue(), "org-cap");
  await policyPicker.selectOption("");
  await Promise.all([
    f.page.waitForResponse(r => r.url().endsWith("/admin/api/orgs/acme") && r.request().method() === "PATCH"),
    f.page.getByRole("button", { name: "Save", exact: true }).click(),
  ]);
  const first = f.state.writes.find(w => w.method === "PATCH" && w.path === "/admin/api/orgs/acme");
  assert.deepEqual(first.body, {
    name: "Acme International", clear_allowed_regions: true, clear_budget_policy: true,
    clear_limit_policy: true,
  });
  // The rename lands in the list; reopen the (now renamed) org and give it
  // its own regions.
  await f.page.getByRole("link", { name: "Acme International", exact: true }).waitFor();
  const renamedRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Acme International", exact: true }) });
  await renamedRow.getByRole("button", { name: "Edit", exact: true }).click();
  await f.page.getByRole("radio", { name: "Own list", exact: true }).check();
  await f.page.getByRole("checkbox", { name: "On-prem", exact: true }).uncheck();
  await f.page.getByRole("checkbox", { name: "Asia", exact: true }).check();
  await Promise.all([
    f.page.waitForResponse(r => r.url().endsWith("/admin/api/orgs/acme") && r.request().method() === "PATCH"),
    f.page.getByRole("button", { name: "Save", exact: true }).click(),
  ]);
  // Reopening re-initialises the pickers from the org row. The fixture does
  // apply PATCHes, so the budget the first save cleared is still unset —
  // reported as the explicit clear flag, never a bare null.
  const second = f.state.writes.filter(w => w.method === "PATCH" && w.path === "/admin/api/orgs/acme").at(-1);
  assert.deepEqual(second.body, {
    name: "Acme International", allowed_regions: ["eu", "asia"],
    clear_budget_policy: true, limit_policy: "org-cap",
  });
  assert.deepEqual(f.errors, []);
});

test("organization delete is refused while teams or users remain, then removes an empty org", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  const acmeRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Acme GmbH", exact: true }) });
  await acmeRow.getByRole("button", { name: "Delete", exact: true }).click();
  // A delete that takes an organization asks for its ID to be typed first.
  const dialog = f.page.getByRole("dialog");
  assert.match(await dialog.getByRole("heading").textContent(), /Delete organization acme\?/);
  const confirmDelete = dialog.getByRole("button", { name: "Delete", exact: true });
  assert.equal(await confirmDelete.isDisabled(), true);
  await dialog.getByRole("textbox").fill("acm");
  assert.equal(await confirmDelete.isDisabled(), true);
  await dialog.getByRole("textbox").fill("acme");
  await confirmDelete.click();
  await f.page.getByRole("alert").getByText(/still has 2 team\(s\) and 2 user\(s\)/).waitFor();
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  const emptyRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "empty-org", exact: true }) });
  await emptyRow.getByRole("button", { name: "Delete", exact: true }).click();
  await dialog.getByRole("textbox").fill("empty-org");
  await dialog.getByRole("textbox").press("Enter");
  await f.page.getByRole("link", { name: "empty-org", exact: true }).waitFor({ state: "detached" });
  assert.deepEqual(f.errors, []);
});

test("read-only tenancy hides organization mutations but lists them", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "tenancy:read": "all" });
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Add organization", exact: true }).count(), 0);
  assert.equal(await f.page.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  assert.equal(await f.page.getByRole("button", { name: "Delete", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});
test("a budget picker's custom amount finds or creates the policy and attaches it", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all", "policies:write": "all" });
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  await f.page.getByRole("button", { name: "Add organization", exact: true }).click();
  await f.page.getByRole("textbox", { name: "Organization id", exact: true }).fill("custom-org");
  const budgetPicker = f.page.locator("select").filter({ hasText: "house-budget" });
  await budgetPicker.waitFor();
  // A named policy shows what it enforces inline.
  await budgetPicker.selectOption("house-budget");
  await f.page.getByText("€50.00 per day", { exact: true }).waitFor();
  // "Custom amount…" asks for an amount and a period, then attaches the
  // content-addressed policy it found or created.
  await budgetPicker.selectOption({ label: "Custom amount…" });
  const custom = f.page.getByTestId("custom-budget");
  await custom.getByRole("textbox", { name: "Custom amount", exact: true }).fill("-1");
  await custom.getByRole("button", { name: "Use", exact: true }).click();
  await f.page.getByText("Enter an amount of zero or more.", { exact: true }).waitFor();
  await custom.getByRole("textbox", { name: "Custom amount", exact: true }).fill("250");
  await custom.getByRole("combobox", { name: "Custom amount period", exact: true }).selectOption("calendar_month");
  await custom.getByRole("button", { name: "Use", exact: true }).click();
  await until(async () => (await budgetPicker.inputValue()) === "budget-250-calendar_month");
  await f.page.getByText("€250.00 per calendar month", { exact: true }).waitFor();
  // Custom policies are grouped apart from the named ones.
  assert.deepEqual(
    await budgetPicker.locator("optgroup").evaluateAll(groups => groups.map(g => g.label)),
    ["Custom amounts"],
  );
  await f.page.getByRole("button", { name: "Create organization", exact: true }).click();
  await until(() => f.state.writes.some(w => w.path === "/admin/api/orgs" && w.method === "POST"));
  const customWrite = f.state.writes.find(w => w.path === "/admin/api/policies/budget-custom");
  assert.deepEqual(customWrite.body, { amount: 250, period: "calendar_month" });
  const created = f.state.writes.find(w => w.path === "/admin/api/orgs" && w.method === "POST");
  assert.equal(created.body.budget_policy, "budget-250-calendar_month");
  assert.deepEqual(f.errors, []);
});

test("the budgets overview shows every window with its spend, source and reset", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all" });
  await f.open("/policies?tab=budget");
  const overview = f.page.getByTestId("budget-overview");
  await overview.waitFor();
  // Sorted by the fullest window: Team A's day window (90%) first.
  const first = overview.locator(":scope > div").first();
  await first.getByText("Team A", { exact: true }).waitFor();
  await first.getByText("€45.00 of €50.00 (90%)", { exact: true }).waitFor();
  await first.getByText("rolling", { exact: true }).waitFor();
  // The org's calendar month resets on a date; the member row names its team
  // and that its budget is the member default; an unread window is not 0.
  await overview.getByText("€40.00 of €100.00 (40%)", { exact: true }).waitFor();
  const member = overview.locator(":scope > div").filter({ hasText: "alice@example.test" });
  await member.getByText("in Team A", { exact: true }).waitFor();
  await member.getByText(/member default/).waitFor();
  await member.getByText("€50.00 · spend unavailable", { exact: true }).waitFor();
  // A dangling reference is listed, flagged as enforcing nothing.
  await overview.getByText("gone-budget enforces nothing (dangling)", { exact: true }).waitFor();
  // The scope filter narrows to one level.
  await f.page.getByLabel("Scope", { exact: true }).selectOption("member");
  await until(async () => (await overview.locator(":scope > div").count()) === 1);
  // The budget policies themselves are in the shared policy list, filtered
  // by type; the member default is marked there.
  await f.open("/policies?kind=budget");
  const houseRow = f.page.locator("tr[data-kind=budget]").filter({ hasText: "house-budget" });
  await houseRow.getByText("member default", { exact: true }).waitFor();
  // Only budget policies are listed under the budget filter.
  assert.equal(await f.page.locator("tbody tr:not([data-kind=budget])").count(), 0);
  assert.deepEqual(f.errors, []);
});

test("teams overview summarises spend and AI Act status and filters by quick chip", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/teams");
  await f.page.getByRole("link", { name: "Team A", exact: true }).waitFor();
  // KPI strip: two teams, €40 total, Team B is the one unclassified team.
  await f.page.getByText("1 unclassified", { exact: true }).waitFor();
  assert.equal(await f.page.getByText("€40.00", { exact: true }).count(), 1);
  // The unclassified team says so instead of a dash; its missing use case too.
  const teamB = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Team B", exact: true }) });
  await teamB.getByText("unclassified", { exact: true }).waitFor();
  await teamB.getByText("not documented", { exact: true }).waitFor();
  // Spend without any budget is flagged; Team A has neither budget nor flag-less spend.
  await teamB.getByText("no limit", { exact: true }).waitFor();
  const chips = f.page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(),
    ["All (2)", "Unclassified risk (1)", "High risk / Annex III (1)", "No budget (2)"]);
  await chips.getByRole("button", { name: "High risk / Annex III (1)" }).click();
  await f.page.waitForURL(/view=high_risk/);
  await until(async () => (await f.page.getByRole("link", { name: "Team B", exact: true }).count()) === 0);
  assert.equal(await f.page.getByRole("link", { name: "Team A", exact: true }).count(), 1);
  assert.equal(await chips.getByRole("button", { name: "High risk / Annex III (1)" }).getAttribute("aria-pressed"), "true");
  await chips.getByRole("button", { name: "All (2)" }).click();
  await f.page.getByRole("link", { name: "Team B", exact: true }).waitFor();
  if (process.env.TEAMS_SCREENSHOT) await f.page.screenshot({ path: `${process.env.TEAMS_SCREENSHOT}/teams-overview.png`, fullPage: true });
  assert.deepEqual(f.errors, []);
});

test("create-team form groups its fields, summarises the team and guards a cancel", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/teams");
  await f.page.getByRole("button", { name: "Add team", exact: true }).click();
  for (const heading of ["Team identity", "EU AI Act use case & compliance", "Budgets, guardrails & models", "SSO groups"]) {
    await f.page.getByText(heading, { exact: true }).waitFor();
  }
  await f.page.getByText("Enter a team ID to create the team.", { exact: true }).waitFor();
  // Submitting without an ID reveals the error on the field and focuses it.
  await f.page.getByRole("button", { name: "Create team", exact: true }).click();
  const idBox = f.page.getByRole("textbox", { name: "Team ID", exact: true });
  await until(async () => (await idBox.getAttribute("aria-invalid")) === "true");
  await until(async () => await idBox.evaluate(el => el === document.activeElement));
  await idBox.fill("windowsautomation");
  // Optional sections start folded; opening one shows its fields.
  const risk = f.page.getByRole("combobox", { name: "Risk class", exact: true });
  assert.equal(await risk.isVisible(), false);
  await f.page.getByText("EU AI Act use case & compliance", { exact: true }).click();
  await risk.selectOption("limited");
  // The switch keeps its label as name and the one-line hint as description.
  const annex = f.page.getByRole("checkbox", { name: "Annex III high-risk use", exact: true });
  assert.equal(await annex.getAttribute("aria-describedby") !== null, true);
  await annex.check();
  const footer = f.page.getByText("Ready to create", { exact: false });
  await until(async () => (await footer.textContent()).includes("windowsautomation · risk: limited · all models"));
  // An optional section folds away without losing what was entered.
  await f.page.getByText("EU AI Act use case & compliance", { exact: true }).click();
  assert.equal(await annex.isVisible(), false);
  await f.page.getByText("EU AI Act use case & compliance", { exact: true }).click();
  assert.equal(await annex.isChecked(), true);
  if (process.env.TEAMS_SCREENSHOT) await f.page.screenshot({ path: `${process.env.TEAMS_SCREENSHOT}/teams-create.png`, fullPage: true });
  // Cancel with input pending asks first; keeping edits keeps the form.
  await f.page.getByRole("button", { name: "Cancel", exact: true }).click();
  await f.page.getByRole("button", { name: "Keep editing", exact: true }).click();
  assert.equal(await idBox.inputValue(), "windowsautomation");
  await f.page.getByRole("button", { name: "Cancel", exact: true }).click();
  await f.page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await f.page.getByRole("button", { name: "Add team", exact: true }).waitFor();
  assert.equal(await idBox.count(), 0);
  assert.deepEqual(f.errors, []);
});

test("organizations list summarises regions and filters by quick chip", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/orgs");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  await f.page.locator(".kpi").getByText("all follow the default regions", { exact: true }).waitFor();
  const chips = f.page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(),
    ["All (2)", "No budget (1)", "Own region list (0)", "Without teams (1)"]);
  await chips.getByRole("button", { name: "Without teams (1)" }).click();
  await f.page.waitForURL(/view=no_teams/);
  await until(async () => (await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).count()) === 0);
  await f.page.getByRole("link", { name: "empty-org", exact: true }).waitFor();
  // An unknown or inherited key (an old link) reads as "all", never as a filter.
  await f.open("/orgs?view=constructor");
  await f.page.getByRole("link", { name: "Acme GmbH", exact: true }).waitFor();
  assert.equal(await chips.getByRole("button", { name: "All (2)" }).getAttribute("aria-pressed"), "true");
  assert.deepEqual(f.errors, []);
});

test("the compliance overview counts the AI Act gaps and names them instead of dashes", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/compliance");
  await f.page.locator(".kpi").filter({ hasText: "High risk" }).getByText("1", { exact: true }).waitFor();
  await f.page.locator(".kpi").filter({ hasText: "Annex III" }).getByText("1", { exact: true }).waitFor();
  await f.page.locator(".kpi").filter({ hasText: "Unclassified" }).getByText("1", { exact: true }).waitFor();
  // Team B has neither a use case nor an owner; Team A has no owner either.
  await f.page.getByText("not documented", { exact: true }).waitFor();
  assert.equal(await f.page.getByText("not assigned", { exact: true }).count(), 2);
  // Team names open the team.
  await f.page.getByRole("link", { name: "Team B", exact: true }).click();
  await f.page.waitForURL(/\/teams\/team-b$/);
  // On the org page an unclassified team says so too.
  await f.open("/orgs/acme");
  await f.page.getByRole("link", { name: "Team B", exact: true }).first().waitFor();
  assert.ok(await f.page.getByText("unclassified", { exact: true }).count() >= 1);
  assert.deepEqual(f.errors, []);
});
