// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.ACCESS_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));
const teams = [
  { id: "team-a", name: "Team A", org_id: "org-a", org_name: "Org A", spend: 0, budget_limit: null },
  { id: "team-b", name: "Team B", org_id: "org-a", org_name: "Org A", spend: 0, budget_limit: null },
  { id: "other-team", name: "Other team", org_id: "other-org", org_name: "Other org", spend: 0, budget_limit: null },
];
const users = [
  { id: "alice", email: "alice@example.test", disabled: false },
  { id: "disabled-user", email: "disabled@example.test", disabled: true },
].map(user => ({ ...user, type: "human", role: "member", org_id: "org-a", teams: ["team-a"], team_roles: {}, source: "local" }));
const key = {
  id: "expired-key", name: "Expired example", prefix: "sk-test", user_id: "alice", user_label: "alice@example.test",
  team_id: "team-a", team_name: "Team A", revoked: false, expires_at: "2020-01-01T00:00:00Z",
  spend: 0, budget_limit: null, limit_policy: null,
  allowed_models: [], allowed_mcp_servers: [], allowed_a2a_agents: [], ip_allowlist: [],
  audit_content: false, risk_class: null, use_case: null,
};
const adminPermissions = { "keys:read": "all", "keys:write": "all", "tenancy:read": "all", "tenancy:write": "all", "users:write": "all", "catalog:read": "all" };

async function fixture(t, permissions = adminPermissions) {
  const state = {
    failures: {}, writes: [], reads: [], dialogs: [], acceptDialogs: true,
    orgs: ["org-a", "empty-org"].map(id => ({ id, name: id, spend: 0, budget_limit: null, allowed_regions: null })),
    users: [...users], teams: [...teams], keys: [key], keyOwners: null, sso: undefined,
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
    if (state.failures[pathname]) return json({ error: { message: state.failures[pathname] } }, 503);
    if (req.method !== "GET") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      state.writes.push({ path: pathname, body });
      if (pathname === "/admin/api/users") state.users.push({ ...users[0], ...body, org_id: body.org, teams: Object.keys(body.teams ?? {}) });
      // Org writes mirror the backend's conflict rules: a duplicate id on
      // create, a still-referenced org on delete, an unknown id on patch.
      if (pathname === "/admin/api/orgs" && req.method === "POST") {
        if (state.orgs.some(org => org.id === body.id)) return json({ error: { message: `organization ${body.id} exists` } }, 409);
        state.orgs.push({ id: body.id, name: body.name, allowed_regions: body.allowed_regions ?? null, budget_limit: body.budget_limit ?? null, spend: 0 });
        return json({ id: body.id });
      }
      const stop = pathname.match(/^\/admin\/api\/teams\/([^/]+)\/(suspend|resume)$/);
      if (stop) {
        state.teams = state.teams.map(team => team.id === stop[1] ? { ...team, suspended: stop[2] === "suspend" } : team);
        return json({ id: stop[1], suspended: stop[2] === "suspend" });
      }
      const orgId = pathname.match(/^\/admin\/api\/orgs\/([^/]+)$/)?.[1];
      if (orgId !== undefined) {
        const org = state.orgs.find(o => o.id === decodeURIComponent(orgId));
        if (!org) return json({ error: { message: "organization not found" } }, 404);
        if (req.method === "PATCH") {
          if (body.name !== undefined) org.name = body.name;
          if (body.clear_allowed_regions) org.allowed_regions = null;
          else if (body.allowed_regions !== undefined) org.allowed_regions = body.allowed_regions;
          if (body.budget_limit !== undefined) org.budget_limit = body.budget_limit;
          if (body.clear_budget_limit) org.budget_limit = null;
          return json({ id: org.id });
        }
        if (req.method === "DELETE") {
          if (state.teams.some(team => team.org_id === org.id) || state.users.some(user => user.org_id === org.id))
            return json({ error: { message: "organization still has teams or users" } }, 409);
          state.orgs = state.orgs.filter(o => o.id !== org.id);
          return json({ id: org.id });
        }
      }
      if (body.workload) {
        return json({ id: "wl-created", prefix: "workload", name: body.name, credential: "workload", workload: body.workload });
      }
      return json({ id: body.id ?? "created", key: "test-secret", prefix: "sk-test", name: body.name ?? "created" });
    }
    if (pathname === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "alice", role: "member", teams: ["team-a", "team-b"], permissions, permission_reach: state.permissionReach });
    if (pathname === "/admin/api/meta") return json(state.meta ?? { version: "test", currency: "EUR" });
    if (pathname === "/admin/setup-status") return json({ first_run: false, sso_enabled: state.sso });
    if (pathname === "/admin/api/users") return json(state.users);
    if (pathname === "/admin/api/teams") return json(state.teams);
    if (pathname === "/admin/api/key-options") {
      const reach = state.permissionReach["keys:write"];
      if (!reach) return json({ error: { message: "forbidden" } }, 403);
      const available = teams.filter(team => reach.everything || reach.teams.includes(team.id) ||
        (reach.own && ["team-a", "team-b"].includes(team.id)));
      const selected = url.searchParams.get("team_id");
      const owners = (state.keyOwners ?? state.users).filter(user => !user.disabled && user.teams.includes(selected) &&
        (reach.everything || reach.teams.includes(selected) || (reach.own && user.id === "alice")));
      return json({ teams: available.map(({ id, name }) => ({ id, name })), users: owners.map(({ id }) => ({ id })) });
    }
    const membershipUser = state.users.find(user => pathname === `/admin/api/users/${user.id}/membership-options`);
    if (membershipUser) {
      const reach = state.permissionReach["users:write"];
      if (!reach) return json({ error: { message: "forbidden" } }, 403);
      return json(teams.filter(team => team.org_id === membershipUser.org_id &&
        (reach.everything || reach.teams.includes(team.id))).map(({ id, name }) => ({ id, name })));
    }
    if (pathname === "/admin/api/orgs") return json(state.orgs);
    if (pathname === "/v1/models") {
      const ids = req.headers.authorization === "Bearer test-secret" ? ["local-model", "team/model"] : [];
      return json({ data: ids.map(id => ({ id })) });
    }
    if (pathname === "/admin/api/keys") return json(state.keys);
    const detailKey = state.keys.find(key => pathname === `/admin/api/keys/${key.id}`);
    if (detailKey) return json({ ...detailKey, created_at: null, last_used: null, usage: { requests: 0, tokens: 0, cost: 0, avg_latency_ms: null } });
    if (pathname.endsWith("/timeseries")) return json({ points: [] });
    if (pathname.endsWith("/effective-limits")) {
      const none = { source: "none", name: null, rpm: null, tpm: null, successful_rpm: null };
      const scope = { policy: none, budget: { source: "none", name: null, windows: [] } };
      return json({ user_id: "alice", team_id: "team-a", key: { policy: null, budget: null },
        member: scope, team: scope, org: { ...scope, id: "acme" },
        binding: { rpm: null, tpm: null, successful_rpm: null, budget: null } });
    }
    // The members list: one member budget window with each member's spend.
    const memberLimitsTeam = pathname.match(/^\/admin\/api\/teams\/([^/]+)\/member-limits$/)?.[1];
    if (memberLimitsTeam) {
      const window = (spend) => ({ period: "calendar_month", amount: 50, spend, spent_share: spend / 50,
        remaining: 50 - spend, rolling: false, lifetime: false, starts_at: "2026-11-01T00:00:00Z",
        resets_at: "2026-12-01T00:00:00Z" });
      return json({ team_id: memberLimitsTeam,
        policy: { source: "default", name: "member-60", rpm: 60, tpm: null, successful_rpm: null },
        budget: { source: "attached", name: "budget-50-calendar_month" },
        members: state.users.filter(user => user.teams.includes(memberLimitsTeam)).map((user, i) => ({
          user_id: user.id, email: user.email ?? null, type: user.type ?? "human", team_role: null,
          windows: [window(i === 0 ? 12.5 : 0)] })) });
    }
    // The effective-access view the key detail renders since tool access
    // policies landed: a key with no attachments, every layer unrestricted.
    if (pathname.endsWith("/mcp-access")) return json({
      id: pathname.split("/")[4],
      layers: { org: { source: "none", name: null }, team: { source: "none", name: null }, personal: { source: "default", name: null } },
      tools: [],
    });
    // Limit policies are one record kind since the policy merge; the version
    // records (`active`, `draft`) are all-scope only, like the real endpoint.
    // One policy's record and versions, for the editor (all-scope readers).
    const policyId = req.method === "GET" && pathname.match(/^\/admin\/api\/policies\/([^/]+)$/)?.[1];
    if (policyId) {
      return json({ policy: { id: policyId, kind: "rate", name: policyId, description: null, origin: null,
        created_by: "admin", created_at: "2026-01-01T00:00:00Z", active: null, draft: null }, versions: [] });
    }
    const impactId = req.method === "GET" && pathname.match(/^\/admin\/api\/policies\/([^/]+)\/impact$/)?.[1];
    if (impactId) {
      return json({ policy_id: impactId, version: 1, body: {}, default_for: [],
        keys_total: 0,
        attachments: [{ scope: "team", id: `${impactId}-team`, name: null,
          current: {}, requests_last_minute: 7 }] });
    }
    if (pathname === "/admin/api/policies") {
      const withVersions = state.permissionReach["policies:read"]?.everything ?? false;
      const version = (n, status, body = {}) => ({ version: n, status, body, hash: `h${n}`, parent_version: null,
        created_by: "admin", created_at: "2026-01-01T00:00:00Z", activated_by: status === "active" ? "admin" : null,
        activated_at: status === "active" ? "2026-01-01T00:00:00Z" : null });
      const record = (id, active, draft) => ({ id, name: id, description: null, rpm: 60, tpm: null, cost: null,
        period: "month", mcp_rpm: null, a2a_rpm: null, attachments: state.policyAttachments?.[id] ?? [], key_count: 0,
        ...(withVersions ? { active, draft, created_by: "admin", created_at: "2026-01-01T00:00:00Z" } : {}) });
      return json({
        roles: { member: {} }, rate_limits: [], budgets: state.budgets ?? [],
        limit_policies: [
          record("pol-active", version(1, "active"), null),
          record("pol-draft", null, version(1, "draft", { rpm: 5 })),
          record("pol-idle", null, null),
        ],
        budget_policies: [
          { id: "b1", name: "team-budget", windows: [{ amount: 100, period: "calendar_month" }], attachments: [] },
        ],
        limit_policy_defaults: state.policyDefaults ?? { key: null, member: null },
        guardrail_policies: state.guardrails ?? [{ name: "default", is_default: true, steps: [], attachments: [] }],
        tool_access_policies: [
          { id: "t1", name: "mcp-readonly", description: null, attachments: [],
            body: { servers: { allow: ["github"], deny: [] }, tools: { allow: ["*"], deny: ["*delete*"] } } },
          { id: "t2", name: "mcp-open", description: null, attachments: [], body: {} },
        ],
        tool_access_default: null,
      });
    }
    if (pathname === "/admin/api/audit") return json({ total: 1, items: [{ id: 7, ts: "2026-01-02T03:04:05Z", actor: "alice", action: "key.create", target: "expired-key", team_id: "team-a" }] });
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

async function screenshot(page, name) {
  if (!process.env.ACCESS_SCREENSHOTS) return;
  await mkdir(process.env.ACCESS_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: resolve(process.env.ACCESS_SCREENSHOTS, `${name}.png`), fullPage: true, animations: "disabled" });
}

/** The mint form opens on demand once a key exists ("Add key"). */
async function openKeyForm(f) {
  await f.page.getByRole("button", { name: "Add key", exact: true }).click();
}

test("capture access baseline", { skip: !process.env.ACCESS_CAPTURE_BASELINE, timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all", "tenancy:read": "all", "users:write": "team" });
  await f.open("/keys");
  await f.page.getByRole("link", { name: "Expired example", exact: true }).waitFor();
  await screenshot(f.page, "keys-readonly-before");
  await f.open("/users");
  await f.page.getByRole("cell", { name: "alice", exact: true }).waitFor();
  await screenshot(f.page, "team-admin-users-before");
});

test("read-only key views hide mutations and correctly mark expiry in list and detail", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all" });
  await f.open("/keys");
  await f.page.getByText("Expired", { exact: true }).waitFor();
  assert.equal(await f.page.getByRole("heading", { name: "Create an API key" }).count(), 0);
  for (const name of ["Revoke", "Rotate", "Limits"]) assert.equal(await f.page.getByRole("button", { name, exact: true }).count(), 0);
  await screenshot(f.page, "keys-readonly");
  await f.page.getByRole("link", { name: "Expired example", exact: true }).click();
  await f.page.getByText("Expired", { exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});

test("organization without teams accepts a user and is available for the first team", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByRole("button", { name: "Add user", exact: true }).click();
  await f.page.getByRole("combobox", { name: "Organization", exact: true }).selectOption("empty-org");
  await f.page.getByRole("textbox", { name: "User ID", exact: true }).fill("new-person");
  // No email for a person: submitting reveals it and writes nothing.
  await f.page.getByRole("button", { name: "Create user", exact: true }).click();
  await f.page.getByText("A person needs an email to sign in.", { exact: true }).waitFor();
  assert.equal(f.state.writes.length, 0);
  await f.page.getByRole("textbox", { name: "Email", exact: true }).fill("new@example.test");
  // The ID was typed, so the email no longer overwrites it.
  assert.equal(await f.page.getByRole("textbox", { name: "User ID", exact: true }).inputValue(), "new-person");
  await screenshot(f.page, "user-empty-org");
  await f.page.getByRole("button", { name: "Create user", exact: true }).click();
  await f.page.getByRole("cell", { name: "new-person", exact: true }).waitFor();
  assert.equal(f.state.writes[0].body.org, "empty-org");
  await f.open("/teams");
  await f.page.getByRole("button", { name: "Add team", exact: true }).click();
  await f.page.getByRole("combobox", { name: "Organization", exact: true }).selectOption("empty-org");
  assert.deepEqual(f.errors, []);
});

test("the limit policy list says which policies enforce nothing and flags a referenced one", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all", "policies:write": "all" });
  f.state.policyAttachments = { "pol-idle": [{ scope: "default", id: "member" }] };
  await f.open("/policies");
  const row = name => f.page.locator("tr").filter({ has: f.page.locator("div.font-mono", { hasText: name }) });
  // Not active is a status of its own, not just a missing "active" badge.
  await row("pol-idle").getByText("not active", { exact: true }).waitFor();
  await row("pol-idle").getByText("enforces nothing", { exact: true }).waitFor();
  // Named as the member default while inactive: the warning says so.
  await row("pol-idle").getByText("Referenced, but enforces nothing: no active version.", { exact: true }).waitFor();
  assert.equal(await row("pol-active").getByText("not active", { exact: true }).count(), 0);
  assert.equal(await row("pol-active").getByRole("note").count(), 0);
  // A pending draft shows next to the live values — its own values, not a
  // second copy of the active ones (the row's top-level rpm is 60).
  const draftLine = row("pol-draft").getByText("draft:");
  await draftLine.waitFor();
  assert.match(await draftLine.textContent(), /draft:\s*5 req\/min/);
  // The selected policy is marked in the list. (The name itself links to the
  // policy page, so the row is selected through another cell.)
  await row("pol-idle").locator("td").nth(2).click();
  assert.equal(await row("pol-idle").getAttribute("aria-selected"), "true");
  assert.equal(await row("pol-active").getAttribute("aria-selected"), "false");
  // The editor says what an empty field means and why Activate is off.
  const activate = f.page.getByRole("button", { name: "Activate", exact: true });
  await activate.waitFor();
  assert.equal(await activate.getAttribute("title"), "Save a draft first: there is no draft to activate.");
  assert.equal(await f.page.locator("input[type=number]").first().getAttribute("placeholder"), "empty = no limit");
  // The long explanation is one line plus "more".
  await f.page.getByText("More", { exact: true }).waitFor();
  // A new name that differs only in letter case is flagged before creating.
  await f.page.getByRole("button", { name: "New policy", exact: true }).click();
  await f.page.locator("label", { hasText: "name" }).first().locator("input").fill("POL-ACTIVE");
  await f.page.getByText("A policy named “pol-active” already exists: this name differs only in upper/lower case.", { exact: true }).waitFor();
  // Every kind is in the one list, each row with its type; the filter narrows it.
  assert.equal(await row("mcp-readonly").getByText("Tool access", { exact: true }).count(), 1);
  assert.equal(await row("team-budget").getByText("Budget", { exact: true }).count(), 1);
  await f.page.getByLabel("Type", { exact: true }).selectOption("tool_access");
  await f.page.waitForURL(/kind=tool_access/);
  // The URL changes before the list re-renders: wait for the rows to go.
  await f.page.waitForFunction(() => !document.querySelector("tbody tr[data-kind]:not([data-kind=tool_access])"));
  assert.equal(await row("mcp-open").count(), 1);
  await screenshot(f.page, "policies-list");
  assert.deepEqual(f.errors, []);
});

test("each fallback saves only its own field and offers only active policies", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all", "policies:write": "all" });
  f.state.policyDefaults = { member: "pol-active", member_budget: null };
  await f.open("/policies");
  const rate = f.page.getByRole("combobox", { name: "Member rate fallback" });
  const budget = f.page.getByRole("combobox", { name: "Member budget fallback" });
  await rate.locator("option", { hasText: "pol-active" }).waitFor({ state: "attached" });
  assert.equal(await rate.inputValue(), "pol-active");
  // An inactive policy as a fallback would enforce nothing: not offered.
  const offered = await rate.locator("option").evaluateAll(options => options.map(o => o.value));
  assert.deepEqual(offered, ["", "pol-active"]);
  // Saving the budget fallback sends that field alone — never the rate
  // fallback it was rendered beside (the bug the patch semantics fix).
  await budget.selectOption("team-budget");
  await f.page.getByRole("button", { name: "Save", exact: true }).click();
  const deadline = Date.now() + 5_000;
  const defaultsWrites = () => f.state.writes.filter(w => w.path === "/admin/api/policies/defaults");
  while (defaultsWrites().length === 0 && Date.now() < deadline) await new Promise(r => setTimeout(r, 50));
  const writes = defaultsWrites();
  assert.deepEqual(writes.map(w => w.body), [{ member_budget: "team-budget" }]);
  assert.deepEqual(f.errors, []);
});

test("a stored fallback that is no longer active stays visible as not active", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all", "policies:write": "all" });
  f.state.policyDefaults = { member: "pol-idle", member_budget: null };
  await f.open("/policies");
  const rate = f.page.getByRole("combobox", { name: "Member rate fallback" });
  await rate.locator("option", { hasText: "pol-idle (not active)" }).waitFor({ state: "attached" });
  assert.equal(await rate.inputValue(), "pol-idle");
  assert.deepEqual(f.errors, []);
});

test("a team-scoped reader's policy page sends no per-policy read", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "policies:read": "team" });
  await f.open("/policies/pol-active");
  await f.page.getByRole("heading", { name: "pol-active" }).waitFor();
  // The definition is not withheld: it comes from the list row, which a
  // team-scoped reader gets in full. Only the version records are withheld.
  assert.equal(await f.page.getByTestId("policy-definition").textContent(), "60 req/min");
  assert.ok((await f.page.getByText("versions", { exact: false }).count()) > 0);
  assert.equal(f.state.reads.filter(p => p === "/admin/api/policies/pol-active").length, 0);
  assert.deepEqual(f.errors, []);
});

test("the member-default attachment has a translated scope label", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all" });
  f.state.policyAttachments = { "pol-active": [{ scope: "default", id: "member" }] };
  await f.open("/policies/pol-active");
  await f.page.getByRole("heading", { name: "pol-active" }).waitFor();
  assert.equal(await f.page.getByRole("cell", { name: "scope default", exact: true }).count(), 1);
  assert.deepEqual(f.errors, []);
});

test("navigating between policies clears the previous impact preview", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all" });
  f.state.policyAttachments = { "pol-active": [{ scope: "team", id: "team-a" }] };
  await f.open("/policies/pol-active");
  await f.page.getByRole("heading", { name: "pol-active" }).waitFor();
  await f.page.getByRole("button", { name: "Impact", exact: true }).click();
  await f.page.getByText("pol-active-team", { exact: true }).waitFor();
  await f.page.getByRole("link", { name: "← All policies" }).click();
  await f.page.getByRole("link", { name: "pol-draft", exact: true }).click();
  await f.page.getByRole("heading", { name: "pol-draft" }).waitFor();
  assert.equal(await f.page.getByText("pol-active-team", { exact: true }).count(), 0);
  await f.page.getByRole("button", { name: "Impact", exact: true }).click();
  await f.page.getByText("pol-draft-team", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("team limits panel saves budgets and policies via PATCH", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/teams/team-a");
  await f.page.getByRole("button", { name: "Edit", exact: true }).first().click();
  // Per-minute ceilings are policies: the panel offers no number for them.
  assert.equal(await f.page.getByLabel("Requests / min (optional)", { exact: true }).count(), 0);
  await f.page.getByRole("combobox", { name: "Limit policy", exact: true }).selectOption("unlimited");
  await Promise.all([
    f.page.waitForResponse(r => r.url().endsWith("/admin/api/teams/team-a") && r.request().method() === "PATCH"),
    f.page.getByRole("button", { name: "Save", exact: true }).click(),
  ]);
  const write = f.state.writes.find(w => w.path === "/admin/api/teams/team-a");
  assert.equal(write.body.rpm_limit, undefined);
  assert.equal(write.body.limit_policy, "unlimited");
  assert.ok(!write.body.clear.includes("rpm_limit"));
  // Unset knobs go through the explicit clear list; an empty model list is the
  // unrestricted state sent on every patch, never a clear. The money ceilings
  // are `budget` policy references now, so the retired inline column is not in
  // the body at all — it is refused by the API.
  assert.deepEqual(write.body.allowed_models, []);
  assert.equal(write.body.budget_limit, undefined);
  assert.equal(write.body.member_budget, undefined);
  assert.ok(write.body.clear.includes("budget_policy"));
  assert.ok(write.body.clear.includes("member_budget_policy"));
  assert.ok(!write.body.clear.includes("allowed_models"));
  assert.deepEqual(f.errors, []);
});

test("teams list sorts, picks columns and opens a team detail with members and keys", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  f.state.teams = teams.map((team, i) => ({ ...team, spend: [5, 50, 1][i], budget_limit: i === 1 ? 100 : null, allowed_models: [] }));
  await f.open("/teams");
  const names = () => f.page.locator("tbody tr td:first-child a").allTextContents();
  await f.page.getByRole("link", { name: "Team A", exact: true }).waitFor();
  assert.deepEqual(await names(), ["Other team", "Team A", "Team B"]);
  // Sorting is a header click and lives in the URL.
  // The rows re-render after the URL changes: wait for the order, don't sample it once.
  const order = async (expected) => {
    for (let i = 0; i < 50 && JSON.stringify(await names()) !== JSON.stringify(expected); i++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.deepEqual(await names(), expected);
  };
  const spendHeader = f.page.getByRole("button", { name: "spend / budget", exact: true });
  await spendHeader.click();
  await f.page.waitForURL(/sort=spend_budget$/);
  await order(["Other team", "Team A", "Team B"]);
  await spendHeader.click();
  await f.page.waitForURL(/sort=spend_budget&dir=desc/);
  await order(["Team B", "Team A", "Other team"]);
  // Column choice persists across a reload.
  assert.equal(await f.page.getByRole("button", { name: "limit policy", exact: true }).count(), 0);
  await f.page.getByRole("button", { name: "Columns", exact: true }).click();
  await f.page.getByRole("checkbox", { name: "limit policy", exact: true }).check();
  await f.page.getByRole("checkbox", { name: "use case", exact: true }).uncheck();
  await f.page.reload();
  await f.page.getByRole("button", { name: "limit policy", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "use case", exact: true }).count(), 0);
  // Members and keys counts come from the users and keys lists.
  const row = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Team A", exact: true }) });
  await screenshot(f.page, "teams-list");
  // A row click opens the team.
  await row.getByRole("cell").nth(1).click();
  await f.page.getByRole("heading", { name: "Team A", exact: true }).waitFor();
  assert.match(f.page.url(), /\/teams\/team-a$/);
  await f.page.getByText("Budget & limits", { exact: true }).waitFor();
  await screenshot(f.page, "team-detail");
  await f.page.getByRole("button", { name: "Members (2)", exact: true }).click();
  await f.page.getByRole("link", { name: "alice", exact: true }).waitFor();
  // Each member's effective rate and their own spend against the member
  // budget's window; where the member limits come from, once.
  const aliceRow = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "alice", exact: true }) });
  await aliceRow.getByText("€12.50 of €50.00 (25%)").waitFor();
  assert.equal(await aliceRow.getByRole("cell", { name: "60", exact: true }).count(), 1);
  await f.page.getByTestId("member-limits-source").getByText(/member-60 \(60 req\/min\)/).waitFor();
  await f.page.getByRole("button", { name: "Keys (1)", exact: true }).click();
  await f.page.getByRole("link", { name: "Expired example", exact: true }).click();
  assert.match(f.page.url(), /\/keys\/expired-key$/);
  await f.open("/teams/missing");
  await f.page.getByText("Team “missing” not found.", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("team administrators manage same-organization membership without global lifecycle controls", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "tenancy:read": "all", "users:write": "team" });
  await f.open("/users");
  await f.page.getByRole("cell", { name: "alice", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: /^(enable|disable)$/ }).count(), 0);
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  const choices = f.page.getByRole("combobox", { name: "Add “alice” to team", exact: true });
  await choices.selectOption("team-b");
  assert.deepEqual(await choices.locator("option").evaluateAll(options => options.map(option => option.value)), ["", "team-b"]);
  await screenshot(f.page, "team-admin-memberships");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/users/alice/teams/team-b")),
    f.page.getByRole("button", { name: "Add", exact: true }).click(),
  ]);
  assert.deepEqual(f.errors, []);
});

test("key issuance excludes disabled owners and failed revocation stays visible", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  const owners = f.page.getByRole("combobox", { name: "User", exact: true });
  await owners.selectOption("alice");
  assert.equal(await owners.locator('option[value="disabled-user"]').count(), 0);
  f.state.failures["/admin/keys/expired-key/revoke"] = "Revocation storage unavailable";
  await f.page.getByRole("button", { name: "Revoke", exact: true }).click();
  await f.page.getByRole("dialog").getByRole("button", { name: "Revoke", exact: true }).click();
  await f.page.getByRole("alert").getByText("Revocation storage unavailable", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("a key being minted cannot be cancelled away", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Held key");
  const cancel = f.page.getByRole("button", { name: "Cancel", exact: true });
  assert.ok(!(await cancel.isDisabled()), "cancel works before submitting");
  // Hold the mint so the form is observed while it is in flight.
  let release;
  const held = new Promise(done => { release = done; });
  await f.page.route("**/admin/keys", async route => {
    if (route.request().method() !== "POST") return route.fallback();
    await held;
    await route.fallback();
  });
  await f.page.getByRole("button", { name: "Create key", exact: true }).click();
  await f.page.getByRole("button", { name: "Creating…", exact: true }).waitFor();
  assert.ok(await cancel.isDisabled(), "cancel is off while the mint is in flight");
  assert.ok(await f.page.getByRole("button", { name: "Close", exact: true }).isDisabled(), "so is the header's Close");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/keys") && response.request().method() === "POST"),
    release(),
  ]);
  // The one-time secret reaches the page and the form closes.
  await f.page.getByRole("button", { name: "Copy", exact: true }).waitFor();
  assert.equal(await cancel.count(), 0);
  assert.deepEqual(f.errors, []);
});

test("own key writers can read other keys without receiving their write controls", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all", "keys:write": "own", "tenancy:read": "all", "catalog:read": "all" });
  f.state.keys.push({ ...key, id: "other-key", name: "Other person's key", user_id: "someone-else" });
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("link", { name: "Other person's key", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Revoke", exact: true }).count(), 1);
  assert.equal(await f.page.getByRole("textbox", { name: "User", exact: true }).inputValue(), "alice");
  assert.deepEqual(f.errors, []);
});

test("failed resource reads show the API error instead of an empty inventory", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  for (const resource of ["keys", "users", "teams"]) {
    f.state.failures[`/admin/api/${resource}`] = `${resource} storage unavailable`;
    await f.open(`/${resource}`);
    await f.page.getByRole("alert").getByText(`${resource} storage unavailable`, { exact: true }).first().waitFor();
  }
  assert.deepEqual(f.errors, []);
});

test("mixed team grants limit key controls and issuance to the backend reach", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all", "keys:write": "team", "tenancy:read": "all", "catalog:read": "all" });
  f.state.permissionReach["keys:write"] = { everything: false, teams: ["team-a"], own: false };
  f.state.keys.push({ ...key, id: "own-b", name: "Own key in readonly B", team_id: "team-b", team_name: "Team B" });
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("link", { name: "Own key in readonly B", exact: true }).waitFor();
  await screenshot(f.page, "mixed-team-key-reach");
  const row = f.page.getByRole("row").filter({ has: f.page.getByRole("link", { name: "Own key in readonly B", exact: true }) });
  assert.equal(await row.getByRole("button").count(), 0);
  assert.equal(await f.page.getByRole("button", { name: "Revoke", exact: true }).count(), 1);
  const teamSelect = f.page.getByRole("combobox", { name: "Team", exact: true });
  await teamSelect.selectOption("team-a");
  assert.equal(await teamSelect.locator('option[value="team-b"]').count(), 0);
  await f.page.getByRole("link", { name: "Own key in readonly B", exact: true }).click();
  // A team picked by hand is the operator's input: leaving asks first.
  await f.page.getByRole("dialog").getByRole("button", { name: "Discard changes", exact: true }).click();
  await f.page.getByRole("heading", { name: "Own key in readonly B", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  f.state.permissionReach["keys:write"].own = true;
  f.state.teams = [teams[0]];
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-b");
  assert.equal(await f.page.getByRole("textbox", { name: "User", exact: true }).inputValue(), "alice");
  assert.equal(await f.page.getByRole("button", { name: "Revoke", exact: true }).count(), 2);
  assert.deepEqual(f.errors, []);
});

test("membership controls do not infer writable teams from team membership", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "tenancy:read": "all", "users:write": "team" });
  f.state.permissionReach["users:write"] = { everything: false, teams: ["team-a"], own: false };
  f.state.users = [{ ...users[0], teams: ["team-a", "team-b"] }, { ...users[1], teams: [] }];
  await f.open("/users");
  const aliceRow = f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) });
  await aliceRow.getByRole("button", { name: "Teams", exact: true }).click();
  await f.page.getByRole("button", { name: "Refresh", exact: true }).click({ trial: true });
  assert.equal(await f.page.getByTitle("Remove from team-b").isDisabled(), true);
  assert.equal(await f.page.getByTitle("Remove from team-a").isDisabled(), false);
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "disabled-user", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  const teamsSelect = f.page.getByRole("combobox", { name: "Add “disabled-user” to team", exact: true });
  await teamsSelect.selectOption("team-a");
  assert.equal(await teamsSelect.locator('option[value="team-b"]').count(), 0);
  assert.deepEqual(f.errors, []);
});

test("membership writes remain available when team read reach omits the writable team", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "tenancy:read": "team", "users:write": "team" });
  f.state.permissionReach["tenancy:read"] = { everything: false, teams: ["team-a"], own: false };
  f.state.permissionReach["users:write"] = { everything: false, teams: ["team-b"], own: false };
  f.state.teams = [teams[0]];
  f.state.users = [{ ...users[0], teams: ["team-a", "team-b"] }, { ...users[1], teams: ["team-a"] }];
  await f.open("/users");
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  await f.page.getByRole("button", { name: "Refresh", exact: true }).click({ trial: true });
  await screenshot(f.page, "membership-write-without-read");
  assert.equal(await f.page.getByTitle("Remove from team-b").isDisabled(), false);
  assert.equal(await f.page.getByTitle("Remove from team-a").isDisabled(), true);
  await f.page.getByTitle("Remove from team-b").click();
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/users/alice/teams/team-b")),
    f.page.getByRole("dialog").getByRole("button", { name: "Remove", exact: true }).click(),
  ]);
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "disabled-user", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  const teamsSelect = f.page.getByRole("combobox", { name: "Add “disabled-user” to team", exact: true });
  await teamsSelect.selectOption("team-b");
  assert.deepEqual(await teamsSelect.locator("option").evaluateAll(options => options.map(option => option.value)), ["", "team-b"]);
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/users/disabled-user/teams/team-b")),
    f.page.getByRole("button", { name: "Add", exact: true }).click(),
  ]);
  assert.equal(f.state.writes.length, 2);
  assert.deepEqual(f.errors, []);
});

test("team creation picks budget policies and leaves the retired columns alone", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/teams");
  await f.page.getByRole("button", { name: "Add team", exact: true }).click();
  await f.page.getByRole("textbox", { name: "Team ID", exact: true }).fill("budget-team");
  const create = f.page.getByRole("button", { name: "Create team", exact: true });
  // Limits are an optional section, folded until opened.
  await f.page.getByText("Budgets, guardrails & models", { exact: true }).click();
  // The money ceilings are `budget` policies now: the form offers pickers and
  // no numeric boxes, because the inline columns are retired and the API
  // refuses them.
  assert.equal(
    await f.page.getByRole("spinbutton", { name: /Budget limit/ }).count(),
    0,
    "no inline budget box remains",
  );
  // `PolicySelect` wraps its select in a labelled `Field`; select by option,
  // which is unambiguous even with two budget pickers on the panel.
  await f.page.locator("select").filter({ hasText: "team-budget" }).first().selectOption("team-budget");
  await f.page.locator("select").filter({ hasText: "team-budget" }).nth(1).selectOption("team-budget");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/api/teams") && response.request().method() === "POST"),
    create.click(),
  ]);
  const created = f.state.writes.at(-1).body;
  assert.equal(created.budget_policy, "team-budget");
  assert.equal(created.member_budget_policy, "team-budget");
  assert.equal(created.budget_limit, undefined, "the retired inline column is never sent");
  assert.equal(created.member_budget, undefined);
  // An unset policy is an empty box, which the create body leaves out.
  await f.page.getByRole("button", { name: "Add team", exact: true }).click();
  await f.page.getByRole("textbox", { name: "Team ID", exact: true }).fill("unlimited-team");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/api/teams") && response.request().method() === "POST"),
    create.click(),
  ]);
  assert.equal(f.state.writes.at(-1).body.budget_policy, null);
  assert.deepEqual(f.errors, []);
});

test("key owners come from write options independently of tenancy reads", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "own", "keys:write": "team", "tenancy:read": "team", "catalog:read": "all" });
  f.state.permissionReach["keys:write"] = { everything: false, teams: ["team-b"], own: false };
  f.state.permissionReach["tenancy:read"] = { everything: false, teams: ["team-a"], own: false };
  f.state.teams = [teams[0]];
  f.state.keyOwners = [...users, { ...users[0], id: "peer-b", teams: ["team-b"] }];
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-b");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("peer-b");
  await screenshot(f.page, "key-owner-write-without-read");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Peer B key");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/keys")),
    f.page.getByRole("button", { name: "Create key", exact: true }).click(),
  ]);
  assert.equal(f.state.writes[0].body.user_id, "peer-b");
  assert.equal(f.state.writes[0].body.team_id, "team-b");
  assert.equal(f.state.reads.includes("/admin/api/users"), false);
  assert.equal(f.state.reads.includes("/admin/api/teams"), false);
  assert.deepEqual(f.errors, []);
});

test("global membership writes use full write options despite team-scoped reads", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "tenancy:read": "team", "users:write": "all" });
  f.state.teams = [teams[0]];
  f.state.users = [{ ...users[0], teams: ["team-a", "team-b"] }, { ...users[1], teams: ["team-a"] }];
  await f.open("/users");
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  await f.page.getByRole("button", { name: "Refresh", exact: true }).click({ trial: true });
  await screenshot(f.page, "membership-global-write-narrow-read");
  assert.equal(await f.page.getByTitle("Remove from team-b").isDisabled(), false);
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "disabled-user", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  const select = f.page.getByRole("combobox", { name: "Add “disabled-user” to team", exact: true });
  await select.selectOption("team-b");
  assert.equal(await select.locator('option[value="other-team"]').count(), 0);
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/users/disabled-user/teams/team-b")),
    f.page.getByRole("button", { name: "Add", exact: true }).click(),
  ]);
  assert.equal(f.state.writes.length, 1);
  assert.deepEqual(f.errors, []);
});

test("a workload key is bound to an issuer's subject, shows no secret and offers no rotation", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  f.state.meta = { version: "test", currency: "EUR", workload_issuers: ["prod-cluster"] };
  f.state.keys = [...f.state.keys, { ...f.state.keys[0], id: "wl-1", name: "Bot workload", prefix: "workload",
    credential: "workload", workload: { issuer: "https://oidc.prod.example", subject: "system:serviceaccount:agents:bot" } }];
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByText("workload: system:serviceaccount:agents:bot", { exact: true }).waitFor();
  const row = f.page.locator("tbody tr", { hasText: "Bot workload" });
  assert.equal(await row.getByRole("button", { name: "Rotate", exact: true }).count(), 0);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Agent workload");
  await f.page.getByRole("combobox", { name: "Credential", exact: true }).selectOption("workload");
  const create = f.page.getByRole("button", { name: "Create key", exact: true });
  // No issuer and subject yet: Create key names both and sends nothing.
  const writesBefore = f.state.writes.length;
  await create.click();
  assert.equal(await f.page.getByText("Required.", { exact: true }).count(), 2);
  assert.equal(f.state.writes.length, writesBefore);
  await f.page.getByRole("combobox", { name: "Workload issuer", exact: true }).selectOption("prod-cluster");
  await f.page.getByRole("textbox", { name: "Subject (the token's sub)", exact: true })
    .fill("system:serviceaccount:agents:agent");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/keys")),
    create.click(),
  ]);
  const minted = f.state.writes.find(w => w.path === "/admin/keys");
  assert.deepEqual(minted.body.workload, { issuer: "prod-cluster", subject: "system:serviceaccount:agents:agent" });
  await f.page.getByText("bound to system:serviceaccount:agents:agent", { exact: false }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Copy", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});

test("own-only key writers can mint without any tenancy read grant", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "own", "keys:write": "own", "catalog:read": "all" });
  f.state.failures["/admin/api/users"] = "Tenancy users must not be read";
  f.state.failures["/admin/api/teams"] = "Tenancy teams must not be read";
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Own key");
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/admin/keys")),
    f.page.getByRole("button", { name: "Create key", exact: true }).click(),
  ]);
  assert.equal(f.state.writes[0].body.user_id, "alice");
  assert.equal(f.state.reads.includes("/admin/api/users"), false);
  assert.equal(f.state.reads.includes("/admin/api/teams"), false);
  assert.deepEqual(f.errors, []);
});

test("failed write-option refreshes disable mutations until options recover", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/keys");
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Ready key");
  await f.page.getByRole("button", { name: "Create key", exact: true }).click({ trial: true });
  f.state.failures["/admin/api/key-options"] = "Key options unavailable";
  // Picking the team again re-reads its options, which now fail.
  const team = f.page.getByRole("combobox", { name: "Team", exact: true });
  await team.selectOption("");
  await team.selectOption("team-a");
  await f.page.getByRole("alert").getByText(/Key options unavailable/).waitFor();
  // Create key refuses to send while the options are unreadable.
  await f.page.getByRole("button", { name: "Create key", exact: true }).click();
  assert.equal(f.state.writes.length, 0);
  delete f.state.failures["/admin/api/key-options"];
  await f.page.getByRole("button", { name: "Refresh", exact: true }).click();
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("button", { name: "Create key", exact: true }).click({ trial: true });
  await f.open("/users");
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  await f.page.getByTitle("Remove from team-a").click({ trial: true });
  f.state.failures["/admin/api/users/alice/membership-options"] = "Membership options unavailable";
  await f.page.getByRole("button", { name: "Refresh", exact: true }).click();
  await f.page.getByRole("alert").getByText(/Membership options unavailable/).waitFor();
  assert.equal(await f.page.getByTitle("Remove from team-a").isDisabled(), true);
  assert.equal(await f.page.getByRole("button", { name: "Add", exact: true }).isDisabled(), true);
  assert.equal(f.state.writes.length, 0);
  assert.deepEqual(f.errors, []);
});

test("membership removal warns about revoked keys and cancellation does not mutate", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/users");
  await f.page.getByRole("row").filter({ has: f.page.getByRole("cell", { name: "alice", exact: true }) }).getByRole("button", { name: "Teams", exact: true }).click();
  const remove = f.page.getByTitle("Remove from team-a");
  await remove.click({ trial: true });
  await remove.click();
  const dialog = f.page.getByRole("dialog");
  const message = await dialog.getByRole("heading").textContent();
  assert.match(message, /alice.*team-a/);
  assert.match(message, /keys.*revoked/i);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  assert.equal(await dialog.count(), 0);
  assert.equal(f.state.writes.length, 0);
  await remove.click();
  await Promise.all([
    f.page.waitForResponse(response => response.url().endsWith("/users/alice/teams/team-a")),
    dialog.getByRole("button", { name: "Remove", exact: true }).click(),
  ]);
  assert.equal(f.state.writes.length, 1);
  assert.deepEqual(f.errors, []);
});

test("access & governance groups every access page and the overview counts what needs attention", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { ...adminPermissions, "policies:read": "all", "audit:read": "all" });
  await f.open("/governance");
  await f.page.getByRole("heading", { name: "Overview", exact: true }).waitFor();
  const nav = f.page.getByRole("navigation", { name: "Main navigation", exact: true });
  const group = nav.locator('[data-group-ink="access"]');
  await group.getByRole("button", { name: /Access & Governance/ }).waitFor();
  assert.deepEqual(await group.getByRole("link").allTextContents(),
    ["Overview", "Organizations", "Users", "Teams", "Keys", "Policies", "Audit", "Compliance"]);

  const line = (card, label) => card.locator("div").filter({ has: f.page.getByText(label, { exact: true }) }).locator("dd");

  const orgs = f.page.getByRole("region", { name: "Organizations", exact: true });
  await orgs.getByText("organizations", { exact: true }).waitFor();
  assert.equal(await orgs.getByText("organizations", { exact: true }).locator("..").textContent(), "2organizations");
  assert.equal(await line(orgs, "Without teams").textContent(), "1");
  assert.equal(await line(orgs, "Without budget").textContent(), "2");

  const users = f.page.getByRole("region", { name: "Users", exact: true });
  await users.getByText("users", { exact: true }).waitFor();
  assert.equal(await users.getByText("users", { exact: true }).locator("..").textContent(), "2users");
  assert.equal(await line(users, "Disabled").textContent(), "1");
  assert.equal(await line(users, "Disabled").getAttribute("data-warn"), "");
  assert.equal(await line(users, "Local").textContent(), "2");

  const keys = f.page.getByRole("region", { name: "Keys", exact: true });
  await keys.getByText("active keys", { exact: true }).waitFor();
  assert.equal(await line(keys, "Expired, not revoked").textContent(), "1");
  assert.equal(await line(keys, "Revoked").getAttribute("data-warn"), null);

  const teams = f.page.getByRole("region", { name: "Teams", exact: true });
  assert.equal(await line(teams, "Risk class unclassified").textContent(), "3");

  const policies = f.page.getByRole("region", { name: "Policies", exact: true });
  // The fixture defines one role: singular unit.
  await policies.getByText("role", { exact: true }).waitFor();
  assert.equal(await line(policies, "Active limit policies").textContent(), "1");
  assert.equal(await line(policies, "Limit policies with a draft").textContent(), "1");
  assert.equal(await line(policies, "Limit policies").textContent(), "3");
  assert.equal(await line(policies, "Guardrail policies").textContent(), "1");

  const audit = f.page.getByRole("region", { name: "Recent audit events", exact: true });
  await audit.getByRole("cell", { name: "key.create", exact: true }).waitFor();

  const structure = f.page.getByRole("region", { name: "Structure", exact: true });
  await structure.getByRole("link", { name: "org-a", exact: true }).waitFor();
  // Orgs start expanded: both teams hang under org-a, and the only org in the
  // fixture without a team is empty-org.
  assert.equal(await structure.getByRole("link", { name: "Team A", exact: true }).count(), 1);
  assert.equal(await structure.getByRole("link", { name: "Team B", exact: true }).count(), 1);
  assert.equal(await structure.getByText("no teams yet", { exact: true }).count(), 1);
  // Five cards share one balanced row; a missing use case and risk class say so.
  assert.equal(await f.page.locator("[data-cards]").getAttribute("data-cards"), "5");
  const teamBRow = structure.locator("div").filter({ has: f.page.getByRole("link", { name: "Team B", exact: true }) }).last();
  await teamBRow.getByText("unclassified", { exact: true }).waitFor();
  await teamBRow.getByText("not documented", { exact: true }).waitFor();

  await screenshot(f.page, "governance-overview");
  await users.getByRole("link", { name: "Open →", exact: true }).click();
  await f.page.getByRole("heading", { name: "Users", exact: true, level: 1 }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("governance structure tree expands organizations and links the hierarchy", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/governance");
  const structure = f.page.getByRole("region", { name: "Structure", exact: true });
  const teamA = structure.getByRole("link", { name: "Team A", exact: true });
  await teamA.waitFor();
  await structure.getByRole("button", { name: "Collapse org-a", exact: true }).click();
  await structure.getByRole("button", { name: "Expand org-a", exact: true }).waitFor();
  assert.equal(await teamA.count(), 0);
  await structure.getByRole("button", { name: "Expand org-a", exact: true }).click();
  await teamA.waitFor();
  await teamA.click();
  await f.page.waitForURL(/\/admin\/app\/teams\/team-a$/);
  await f.open("/governance");
  const orgLink = structure.getByRole("link", { name: "org-a", exact: true });
  await orgLink.waitFor();
  await orgLink.click();
  await f.page.waitForURL(/\/admin\/app\/orgs\/org-a$/);
  assert.deepEqual(f.errors, []);
});

test("the governance policy card shows a team-scoped reader totals only", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "policies:read": "team" });
  await f.open("/governance");
  const policies = f.page.getByRole("region", { name: "Policies", exact: true });
  // The fixture defines one role: singular unit.
  await policies.getByText("role", { exact: true }).waitFor();
  const line = (card, label) => card.locator("div").filter({ has: f.page.getByText(label, { exact: true }) }).locator("dd");
  assert.equal(await line(policies, "Limit policies").textContent(), "3");
  assert.equal(await line(policies, "Guardrail policies").textContent(), "1");
  // The version records are all-scope reads: a scoped reader must not be shown
  // a zero for something the server refuses to tell it.
  for (const label of ["Active limit policies", "Limit policies with a draft"])
    assert.equal(await policies.getByText(label, { exact: true }).count(), 0);
  assert.ok(f.state.reads.includes("/admin/api/policies"));
  assert.deepEqual(f.errors, []);
});

test("the governance overview shows only the cards a key reader may fetch and is never the landing page", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all" });
  await f.open("/");
  await f.page.getByRole("link", { name: "Expired example", exact: true }).waitFor();
  assert.equal(new URL(f.page.url()).pathname, "/admin/app/keys");
  await f.open("/governance");
  await f.page.getByRole("region", { name: "Keys", exact: true }).getByText("active keys", { exact: true }).waitFor();
  for (const name of ["Organizations", "Users", "Teams", "Structure", "Policies", "Recent audit events"])
    assert.equal(await f.page.getByRole("region", { name, exact: true }).count(), 0);
  for (const path of ["/admin/api/orgs", "/admin/api/users", "/admin/api/teams", "/admin/api/policies", "/admin/api/audit"])
    assert.ok(!f.state.reads.includes(path), `${path} must not be fetched without its permission`);
  assert.deepEqual(f.errors, []);
});

test("the key list counts lifecycle states and filters to the keys that need action", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { "keys:read": "all" });
  const soon = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000).toISOString();
  f.state.keys = [
    ...f.state.keys,
    { ...key, id: "soon-key", name: "Soon example", expires_at: soon },
    { ...key, id: "dead-key", name: "Revoked example", revoked: true },
  ];
  await f.open("/keys");
  await f.page.getByRole("link", { name: "Soon example", exact: true }).waitFor();
  await f.page.getByText("1 expiring", { exact: true }).waitFor();
  const chips = f.page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(),
    ["All (3)", "Active (1)", "Expiring < 30 days (1)", "Expired, not revoked (1)", "Revoked (1)", "Content audit (0)"]);
  // Revoked wins over a past date: the revoked key is not also "expired".
  await chips.getByRole("button", { name: "Expired, not revoked (1)" }).click();
  await f.page.waitForURL(/view=expired/);
  await f.page.getByText("1 of 3", { exact: true }).waitFor();
  assert.equal(await f.page.getByRole("link", { name: "Expired example", exact: true }).count(), 1);
  assert.equal(await f.page.getByRole("link", { name: "Revoked example", exact: true }).count(), 0);
  await screenshot(f.page, "keys-quick-filter");
  assert.deepEqual(f.errors, []);
});

test("Copy as curl refuses an empty \"Only these\" scope, as Save does", { timeout: 30_000 }, async t => {
  const f = await fixture(t);
  await f.open("/keys");
  await openKeyForm(f);
  // Everything else is complete, so the empty scope is the only reason left.
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("Scoped key");
  // Record every clipboard write, by either path copyText takes.
  await f.page.evaluate(() => {
    window.__copies = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: text => { window.__copies.push(text); return Promise.resolve(); } },
    });
    document.execCommand = () => { window.__copies.push("execCommand"); return true; };
  });
  const copies = () => f.page.evaluate(() => window.__copies.length);
  // "Only these" with nothing picked would serialize exactly like "All".
  await f.page.getByRole("button", { name: "Only these", exact: true }).first().click();
  const copy = f.page.getByRole("button", { name: "Copy as curl", exact: true });
  await copy.click();
  await f.page.getByText("Pick at least one, or choose “All models”.", { exact: true }).waitFor();
  assert.equal(await copies(), 0, "nothing is copied while the scope is empty");
  // The control: with "All models" the same form copies.
  await f.page.getByRole("button", { name: "All models", exact: true }).click();
  await copy.click();
  await f.page.waitForFunction(() => window.__copies.length === 1);
  assert.equal(f.state.writes.length, 0);
  assert.deepEqual(f.errors, []);
});

test("a team's access is stopped after a confirmation and resumed", async t => {
  const f = await fixture(t);
  await f.open("/teams/team-a");
  await f.page.getByRole("button", { name: "Stop access", exact: true }).click();
  const dialog = f.page.getByRole("dialog");
  await dialog.getByText("Stop all access for “Team A”?").waitFor();
  assert.equal(f.state.writes.length, 0, "nothing is stopped before the confirmation");
  await dialog.getByRole("button", { name: "Stop access", exact: true }).click();
  await f.page.getByText("Access is stopped", { exact: true }).waitFor();
  await screenshot(f.page, "team-stopped");
  await f.page.getByRole("button", { name: "Resume access", exact: true }).click();
  await f.page.getByText("Emergency stop", { exact: true }).waitFor();
  assert.deepEqual(f.state.writes.map(w => w.path), ["/admin/api/teams/team-a/suspend", "/admin/api/teams/team-a/resume"]);
  assert.deepEqual(f.errors, []);
});

test("a team-scoped admin sees a stop but cannot lift it", async t => {
  const f = await fixture(t, { "tenancy:read": "team", "tenancy:write": "team" });
  f.state.teams = [{ ...teams[0], suspended: true }];
  await f.open("/teams/team-a");
  await f.page.getByText("Access is stopped", { exact: true }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Resume access", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});

test("a new key and the key page show client settings without the key", async t => {
  const f = await fixture(t);
  f.state.keys = [{ ...key, id: "live-key", name: "Live", expires_at: null, credential: "secret", allowed_models: ["only-model"] }];
  await f.open("/keys");
  await f.page.evaluate(() => { window.__copied = []; navigator.clipboard.writeText = async text => { window.__copied.push(text); }; });
  await openKeyForm(f);
  await f.page.getByRole("combobox", { name: "Team", exact: true }).selectOption("team-a");
  await f.page.getByRole("combobox", { name: "User", exact: true }).selectOption("alice");
  await f.page.getByRole("textbox", { name: "Key name", exact: true }).fill("connect-me");
  await f.page.getByRole("button", { name: "Create key", exact: true }).click();

  const panel = f.page.getByRole("region", { name: "Connect a client" });
  await panel.getByRole("combobox", { name: "Model" }).selectOption("team/model");
  for (const client of ["Claude Code", "Claude Code (Claude plan)", "Codex", "Gemini CLI", "Cursor", "Python", "MCP"]) {
    await panel.getByRole("button", { name: client, exact: true }).click();
    await panel.getByRole("button", { name: /^(Copy settings|Copied)/ }).first().click();
  }
  const copied = await f.page.evaluate(() => window.__copied);
  assert.equal(copied.length, 7);
  assert.ok(copied.every(text => !text.includes("test-secret")), "a snippet carries the key");
  assert.ok(copied[0].includes("ANTHROPIC_MODEL='team/model'"), copied[0]);
  await panel.getByRole("button", { name: "Claude Code", exact: true }).click();
  await screenshot(f.page, "key-connect-client");

  await f.open("/keys/live-key");
  await panel.getByRole("button", { name: "Codex", exact: true }).click();
  assert.match(await panel.locator("pre").first().innerText(), /^model = "only-model"/);
});

test("SSO groups show only with SSO configured, or where a team already has mappings", async t => {
  const f = await fixture(t);
  const heading = f.page.getByRole("heading", { name: "SSO groups", exact: true });
  const stop = f.page.getByRole("button", { name: "Stop access", exact: true });
  f.state.sso = true;
  await f.open("/teams/team-a");
  await heading.waitFor();

  f.state.sso = false;
  await f.open("/teams/team-a");
  await stop.waitFor();
  await heading.waitFor({ state: "detached" });
  await f.open("/teams");
  await f.page.getByRole("button", { name: "Add team", exact: true }).click();
  await f.page.getByRole("button", { name: "Create team", exact: true }).waitFor();
  assert.equal(await f.page.getByText("SSO groups", { exact: true }).count(), 0);

  f.state.teams = f.state.teams.map(row => ({ ...row, sso_groups: [{ group: "IdP-A", role: null }] }));
  await f.open("/teams/team-a");
  await heading.waitFor();
  await f.page.getByText("IdP-A", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});
