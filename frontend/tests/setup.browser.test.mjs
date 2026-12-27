import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.SETUP_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));
const existingProvider = { id: "local", type: "local", region: "local", base_url: "http://localhost:11434", protocol: "openai" };
const existingModel = { name: "chat", provider: "local", upstream_model: "small-chat" };

async function fixture(t, overrides = {}) {
  const state = {
    fail: {}, writeFailures: {}, permissions: null, readonly: false, localSecrets: true, reloadFailures: 0, testStatus: 200, successful: false,
    probe: { status: "ok", models: ["small-chat"] }, revision: 1, writes: [], requests: [],
    providers: [], models: [], pendingProviders: [], pendingModels: [], optionTeams: null, optionUsers: null,
    readFailures: {}, reads: [], hidden: [], pendingHidden: null,
    orgs: [{ id: "seed", name: "Seed" }], teams: [{ id: "seed", name: "Seed", org_id: "seed" }],
    users: [{ id: "app", org_id: "seed", teams: ["seed"], type: "service", disabled: false }, { id: "disabled", org_id: "seed", teams: ["seed"], type: "service", disabled: true }],
    ...overrides,
  };
  const permissions = state.permissions ?? Object.fromEntries(["reload:write", "providers:read", "config:write", "keys:write", "tenancy:read", "tenancy:write", "catalog:read", "analytics:read"].map(p => [p, "all"]));
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    const json = (body, status = 200) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
    if (req.method === "GET") {
      state.reads.push(path);
      if (state.readFailures[path]) return json({ error: { message: state.readFailures[path] } }, 403);
    }
    if (state.fail[path]) return json({ error: { message: state.fail[path], request_id: "setup-support" } }, 503);
    if (req.method !== "GET") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      state.writes.push({ path, body });
      if (state.writeFailures[path] > 0) { state.writeFailures[path]--; return json({ error: { message: "Workspace write unavailable" } }, 503); }
      const inventory = { "/admin/api/orgs": state.orgs, "/admin/api/teams": state.teams, "/admin/api/users": state.users }[path];
      if (inventory?.some(row => row.id === body.id)) return json({ error: { message: `Workspace ID '${body.id}' already exists` } }, 409);
      if (path === "/admin/api/setup/provider") {
        state.pendingProviders.push(body.entry);
        state.revision++;
        return json({ status: "ok", key: body.entry.id });
      }
      if (path === "/admin/api/config/items/models") {
        state.pendingModels.push(body.entry);
        state.revision++;
        return json({ status: "ok", key: body.entry.name });
      }
      if (path === "/admin/api/config/values") {
        const key = "access.admin_ui.hidden_pages";
        state.pendingHidden = body.reset.includes(key) ? [] : body.values[key];
        state.revision++;
        return json({ status: "saved", name: "einfachllm" });
      }
      if (path === "/admin/reload") {
        if (state.reloadFailures > 0) { state.reloadFailures--; return json({ error: { message: "Activation failed" } }, 503); }
        state.hidden = state.pendingHidden ?? state.hidden;
        state.providers.push(...state.pendingProviders.splice(0));
        state.models.push(...state.pendingModels.splice(0));
        return json({ status: "ok", providers: state.providers.length, models: state.models.length });
      }
      if (path === "/admin/api/orgs") { state.orgs.push(body); return json({ id: body.id }); }
      if (req.method === "PATCH" && path.startsWith("/admin/api/orgs/")) {
        const id = decodeURIComponent(path.slice("/admin/api/orgs/".length));
        const org = state.orgs.find(o => o.id === id);
        if (org) Object.assign(org, body);
        return json({ id });
      }
      if (path === "/admin/api/teams") { state.teams.push({ ...body, org_id: body.org }); return json({ id: body.id }); }
      if (path === "/admin/api/users") { state.users.push({ ...body, org_id: body.org, teams: Object.keys(body.teams), disabled: false }); return json({ id: body.id }); }
      if (path === "/admin/keys") return json({ id: "first", key: "sk-application-only-secret", name: body.name, prefix: "sk-app" });
      if (path === "/v1/chat/completions") {
        state.requests.push({ body, authorization: req.headers.authorization, cookie: req.headers.cookie });
        if (state.testStatus !== 200) return json({ error: { message: "Test request refused", code: "permission_denied", request_id: "test-request-42" } }, state.testStatus);
        state.successful = !state.deferMetering;
        res.setHeader("x-request-id", "successful-request-42");
        return json({ model: body.model, choices: [{ message: { content: "Hello from the configured model." }, finish_reason: "stop" }] });
      }
      return json({});
    }
    if (path === "/admin/session") return json({ authenticated: true, kind: "master", hidden_pages: state.hidden, permissions, permission_reach: { ...Object.fromEntries(Object.keys(permissions).map(p => [p, { everything: true, teams: [], own: false }])), ...state.permissionReach } });
    if (path === "/admin/setup-status") return json({ first_run: !state.successful, master_key_configured: true });
    if (path === "/admin/api/setup") return json({ db_ok: true, db_dialect: "sqlite", schema_status: "ok", config_ok: true, master_key_configured: true, key_count: 0, version: "test", local_secrets_available: state.localSecrets, secret_storage: state.localSecrets ? "local" : null, successful_requests: state.successful });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR", open_regions: ["local", "eu"] });
    if (path === "/admin/api/providers") return json({ providers: state.providers, models: state.models });
    if (path.startsWith("/admin/api/providers/") && path.endsWith("/models")) return json(state.probe);
    if (path === "/admin/api/config/values") return json({ writable: !state.readonly, reason: null, revision: String(state.revision), values: [] });
    if (path.startsWith("/admin/api/config/items/")) return json({ writable: !state.readonly, reason: state.readonly ? "kubernetes" : null, revision: String(state.revision), items: [] });
    if (path === "/admin/api/key-options") {
      const teamId = url.searchParams.get("team_id");
      return json({ teams: state.optionTeams ?? state.teams, users: teamId ? (state.optionUsers ?? state.users).filter(u => !u.disabled && u.teams.includes(teamId)).map(u => ({ id: u.id })) : [] });
    }
    if (path === "/admin/api/orgs") return json(state.orgs);
    if (path === "/admin/api/teams") return json(state.teams);
    if (path === "/admin/api/users") return json(state.users);
    if (path.startsWith("/admin/api/")) return json({});
    const relative = path.startsWith("/admin/app/assets/") ? path.slice("/admin/app/".length) : "index.html";
    const filename = resolve(dist, relative);
    if (!filename.startsWith(resolve(dist) + "/")) return res.writeHead(403).end();
    try {
      res.setHeader("Content-Type", { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[extname(filename)] ?? "application/octet-stream");
      res.end(await readFile(filename));
    } catch { res.writeHead(404).end(); }
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  const origin = `http://127.0.0.1:${server.address().port}`;
  await page.context().addCookies([{ name: "admin_session", value: "must-not-reach-inference", url: origin }]);
  await page.addInitScript(() => localStorage.setItem("sidebar-open", "closed"));
  return { state, page, origin, goto: () => page.goto(`${origin}/admin/app/setup`) };
}

async function screenshot(page, name, waitForIdle = true) {
  if (!process.env.SETUP_SCREENSHOTS) return;
  if (waitForIdle) await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
  await mkdir(process.env.SETUP_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: resolve(process.env.SETUP_SCREENSHOTS, `${name}.png`), fullPage: true, animations: "disabled" });
}

async function accessStep(page) {
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  await page.getByRole("heading", { name: "Model", exact: true }).waitFor();
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
}

test("setup read failures remain visible and recover without writes", async t => {
  const { state, page, goto } = await fixture(t, { fail: { "/admin/api/providers": "Provider inventory unavailable" } });
  await goto();
  await page.getByRole("alert").getByText(/Provider inventory unavailable/).waitFor();
  assert.equal(await page.getByRole("button", { name: "Next →", exact: true }).isDisabled(), true);
  // A disabled Next says why.
  await page.getByText("Choose a provider, or save the new one, to continue.", { exact: true }).waitFor();
  await screenshot(page, "setup-read-error");
  delete state.fail["/admin/api/providers"];
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByRole("button", { name: "Save provider and continue", exact: true }).waitFor();
  assert.equal(state.writes.length, 0);
});

test("the usage set decides what the navigation shows, at once", async t => {
  const { state, page, goto } = await fixture(t);
  await page.addInitScript(() => localStorage.setItem("sidebar-open", "open"));
  await goto();
  const sets = page.getByRole("group", { name: "Who uses this gateway?" });
  const nav = page.getByRole("navigation", { name: "Main navigation" });
  // Its entry carries the "experimental" mark.
  const HARDWARE = /^Hardware/;
  const pressed = name => sets.locator('button[aria-pressed="true"]').getByText(name, { exact: true }).waitFor();
  await pressed("Enterprise");
  await nav.getByRole("link", { name: HARDWARE }).waitFor();
  await screenshot(page, "setup-usage-sets");

  await sets.getByRole("button", { name: /^Single/ }).click();
  await pressed("Single");
  await nav.getByRole("link", { name: HARDWARE }).waitFor({ state: "detached" });
  for (const name of ["Teams", "Organizations"]) await nav.getByRole("link", { name, exact: true }).waitFor({ state: "detached" });
  await nav.getByRole("link", { name: "Models", exact: true }).waitFor();
  await screenshot(page, "setup-usage-sets-single");

  await sets.getByRole("button", { name: /^Team/ }).click();
  await pressed("Team");
  await nav.getByRole("link", { name: "Teams", exact: true }).waitFor();
  assert.equal(await nav.getByRole("link", { name: HARDWARE }).count(), 0);

  await sets.getByRole("button", { name: /^Enterprise/ }).click();
  await pressed("Enterprise");
  await nav.getByRole("link", { name: HARDWARE }).waitFor();
  const writes = state.writes.filter(w => w.path === "/admin/api/config/values").map(w => w.body);
  assert.deepEqual(writes[1].values, { "access.admin_ui.hidden_pages": ["compliance", "hardware", "orgs"] });
  assert.deepEqual([writes[2].values, writes[2].reset], [{}, ["access.admin_ui.hidden_pages"]]);

  // A set that is saved but not published says so, and is not shown as in force.
  state.reloadFailures = 1;
  await sets.getByRole("button", { name: /^Single/ }).click();
  await page.getByRole("alert").getByText(/Activation failed/).waitFor();
  await pressed("Enterprise");
});

test("the usage set cannot be chosen on a read-only configuration", async t => {
  const { page, goto } = await fixture(t, { readonly: true });
  await goto();
  const single = page.getByRole("group", { name: "Who uses this gateway?" }).getByRole("button", { name: /^Single/ });
  await single.waitFor();
  assert.equal(await single.isDisabled(), true);
});

test("fresh provider to application connection uses only its key and never stores secrets", async t => {
  const { state, page, goto, origin } = await fixture(t);
  await goto();
  await page.getByLabel("Provider API key (optional for local runtimes)", { exact: true }).fill("private-provider-secret");
  await page.getByLabel("Provider URL (without /v1)", { exact: true }).fill("http://localhost:11434/v1/");
  await screenshot(page, "setup-provider");
  await page.getByRole("button", { name: "Save provider and continue", exact: true }).click();
  await page.getByRole("heading", { name: "Model", exact: true }).waitFor();
  state.probe = { status: "auth_error", http_status: 401, models: [] };
  await page.getByRole("button", { name: "Check connection and discover models", exact: true }).click();
  await page.getByText(/Check the provider URL, credentials and network/).waitFor();
  state.probe = { status: "ok", models: ["small-chat"] };
  await page.getByRole("button", { name: "Check connection and discover models", exact: true }).click();
  await page.getByText(/Choose a listed model/).waitFor();
  await page.getByLabel("Upstream model name", { exact: true }).fill("small-chat");
  await page.getByLabel("Gateway model name", { exact: true }).fill("my-chat");
  await page.getByRole("button", { name: "Save model and continue", exact: true }).click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
  assert.equal(await page.getByRole("option", { name: "disabled", exact: true }).count(), 0);
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  await page.getByText(/Application key created/).waitFor();
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  assert.equal(state.requests.length, 0, "test must be explicit");
  state.testStatus = 403;
  await page.getByRole("button", { name: "Send test request", exact: true }).click();
  await page.getByRole("alert").getByText(/403 permission_denied.*test-request-42/).waitFor();
  await page.getByText(/Check model access and organization/).waitFor();
  state.testStatus = 200;
  await page.getByRole("button", { name: "Send test request", exact: true }).click();
  await page.getByText("Your application connection works.", { exact: true }).waitFor();
  await page.getByText("Hello from the configured model.", { exact: true }).waitFor();
  await page.getByText(`${origin}/v1`, { exact: true }).waitFor();
  assert.equal(await page.locator("pre").getByText(/sk-application-only-secret|private-provider-secret/).count(), 0);
  assert.ok((await page.locator("pre").textContent()).includes("$EINFACHLLM_API_KEY"));
  assert.ok(state.requests.every(r => r.authorization === "Bearer sk-application-only-secret" && !r.cookie));
  assert.deepEqual(state.requests[0].body, { model: "my-chat", messages: [{ role: "user", content: "Say hello in one short sentence." }], max_tokens: 16, stream: false });
  const providerWrite = state.writes.find(w => w.path === "/admin/api/setup/provider").body;
  assert.equal(providerWrite.api_key, "private-provider-secret");
  assert.equal(providerWrite.entry.api_key, undefined);
  assert.equal(providerWrite.entry.base_url, "http://localhost:11434");
  assert.deepEqual(state.writes.find(w => w.path === "/admin/keys").body.allowed_models, ["my-chat"]);
  // A key carries no region switch: regions are opened per organization.
  assert.equal("allow_non_eu" in state.writes.find(w => w.path === "/admin/keys").body, false);
  const storage = await page.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }));
  assert.doesNotMatch(storage, /private-provider-secret|sk-application-only-secret/);
  await screenshot(page, "setup-connected");
  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await screenshot(page, "setup-connected-mobile");
  await page.reload();
  assert.equal(await page.getByText("sk-application-only-secret", { exact: true }).count(), 0);
});

test("dashboard waits for persisted metering and recovers status errors without repeating inference", async t => {
  const { state, page, goto, origin } = await fixture(t, {
    providers: [existingProvider], models: [existingModel], deferMetering: true,
    permissions: { "reload:write": "all", "providers:read": "all", "keys:write": "all" },
  });
  await goto();
  await accessStep(page);
  await page.getByRole("checkbox", { name: "Use an existing application key", exact: true }).check();
  await page.getByLabel("Application API key", { exact: true }).fill("sk-existing-app");
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  state.fail["/admin/setup-status"] = "Usage status unavailable";
  await page.getByRole("button", { name: "Send test request", exact: true }).click();
  await page.getByText("Your application connection works.", { exact: true }).waitFor();
  await page.getByText(/Waiting for usage to be recorded/).waitFor();
  await page.getByText(/Usage status unavailable/).waitFor();
  await screenshot(page, "setup-awaiting-metering", false);
  assert.equal(await page.getByRole("link", { name: "Open dashboard", exact: true }).count(), 0);
  delete state.fail["/admin/setup-status"];
  state.successful = true;
  await page.getByRole("link", { name: "Open dashboard", exact: true }).click();
  await page.waitForURL(`${origin}/admin/app/`);
  assert.equal(state.requests.length, 1, "waiting for metering must not send another paid request");
});

test("provider and model reload failures retry activation without duplicate writes", async t => {
  const { state, page, goto } = await fixture(t, { reloadFailures: 1 });
  await goto();
  await page.getByRole("button", { name: "Save provider and continue", exact: true }).click();
  await page.getByRole("alert").getByText("Activation failed", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Provider ID", { exact: true }).isDisabled(), true);
  await page.getByRole("button", { name: "Retry reload", exact: true }).click();
  await page.getByRole("heading", { name: "Model", exact: true }).waitFor();
  assert.equal(state.writes.filter(w => w.path === "/admin/api/setup/provider").length, 1);
  await page.getByLabel("Upstream model name", { exact: true }).fill("small-chat");
  await page.getByLabel("Gateway model name", { exact: true }).fill("chat");
  state.reloadFailures = 1;
  await page.getByRole("button", { name: "Save model and continue", exact: true }).click();
  await page.getByRole("alert").getByText("Activation failed", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Retry reload", exact: true }).click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
  assert.equal(state.writes.filter(w => w.path === "/admin/api/config/items/models").length, 1);
});

test("GitOps readonly setup reuses existing config and accepts an existing application key", async t => {
  const { state, page, goto } = await fixture(t, { readonly: true, localSecrets: false, providers: [existingProvider], models: [existingModel] });
  await goto();
  assert.equal(await page.getByRole("option", { name: "Add a provider…", exact: true }).count(), 0);
  await accessStep(page);
  await page.getByRole("checkbox", { name: "Use an existing application key", exact: true }).check();
  await page.getByLabel("Application API key", { exact: true }).fill("sk-existing-app");
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  await page.getByRole("button", { name: "Send test request", exact: true }).click();
  await page.getByText("Your application connection works.", { exact: true }).waitFor();
  assert.deepEqual(state.writes.map(w => w.path), ["/v1/chat/completions"]);
  assert.equal(state.requests[0].authorization, "Bearer sk-existing-app");
  assert.equal(state.requests[0].cookie, undefined);
});

test("workspace creation resumes completed DB stages and never puts tenancy into config", async t => {
  const { state, page, goto } = await fixture(t, { providers: [existingProvider], models: [existingModel], orgs: [], teams: [], users: [] });
  await goto();
  await accessStep(page);
  state.writeFailures["/admin/api/users"] = 1;
  await page.getByRole("button", { name: "Create workspace", exact: true }).click();
  await page.getByRole("alert").getByText(/Workspace write unavailable/).waitFor();
  assert.equal(await page.getByLabel("Workspace ID", { exact: true }).isDisabled(), true);
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByRole("combobox", { name: "Team", exact: true }).waitFor();
  await page.getByRole("button", { name: "Create workspace", exact: true }).click();
  await page.getByRole("combobox", { name: "Key owner", exact: true }).locator('option[value="personal-app"]').waitFor({ state: "attached" });
  assert.deepEqual(state.writes.map(w => w.path), ["/admin/api/orgs", "/admin/api/teams", "/admin/api/users", "/admin/api/users"]);
  assert.equal(state.users[0].type, "service");
  assert.deepEqual(state.users[0].teams, ["personal"]);
  // A default-open region: the new workspace follows the default.
  assert.equal(state.orgs[0].allowed_regions, null);
  assert.equal(state.reads.includes("/admin/api/users"), false);
});

test("setup visual baseline", { skip: process.env.SETUP_BASELINE !== "1" }, async t => {
  const { page, goto } = await fixture(t);
  await goto();
  await screenshot(page, "setup-before");
});

test("setup cannot start configuration writes without provider read permission", async t => {
  const { state, page, goto } = await fixture(t, { permissions: { "reload:write": "all", "config:write": "all" } });
  await goto();
  await page.getByText("Your session does not have permission for this action. Ask an administrator.", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Save provider and continue", exact: true }).count(), 0);
  assert.equal(await page.getByRole("button", { name: "Next →", exact: true }).isDisabled(), true);
  assert.equal(state.writes.length, 0);
});

test("setup key owners come from write options even when tenancy reads cannot see them", async t => {
  const { state, page, goto } = await fixture(t, {
    providers: [existingProvider], models: [existingModel],
    optionTeams: [{ id: "write-team", name: "Write-only team" }],
    optionUsers: [{ id: "write-owner", teams: ["write-team"], disabled: false }],
    fail: { "/admin/api/teams": "No tenancy read", "/admin/api/users": "No user read" },
  });
  await goto();
  await accessStep(page);
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  await page.getByText(/Application key created/).waitFor();
  const body = state.writes.find(w => w.path === "/admin/keys").body;
  assert.equal(body.team_id, "write-team");
  assert.equal(body.user_id, "write-owner");
});

test("cloud models require prices or explicit unpriced consent and reject invalid prices", async t => {
  const { state, page, goto } = await fixture(t, { providers: [{ ...existingProvider, type: "cloud", region: "eu" }] });
  await goto();
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  await page.getByLabel("Upstream model name", { exact: true }).fill("paid-model");
  await page.getByLabel("Gateway model name", { exact: true }).fill("priced-chat");
  const save = page.getByRole("button", { name: "Save model and continue", exact: true });
  await save.click();
  await page.getByText(/Enter prices, enable Subscription, or confirm continuing without prices/).waitFor();
  assert.equal(state.writes.length, 0);
  const input = page.getByLabel("Input price per 1M tokens (optional)", { exact: true });
  await input.fill("-1");
  await page.getByLabel("Output price per 1M tokens (optional)", { exact: true }).fill("2.5");
  await save.click();
  assert.equal(await input.getAttribute("aria-invalid"), "true");
  assert.equal(state.writes.length, 0);
  await input.fill("0");
  await save.click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
  const body = state.writes.find(w => w.path === "/admin/api/config/items/models").body.entry;
  assert.equal(body.input_price, 0);
  assert.equal(body.output_price, 2.5);
});

test("global workspace writers can create without tenancy read permission", async t => {
  const { state, page, goto } = await fixture(t, {
    providers: [existingProvider], models: [existingModel], orgs: [], teams: [], users: [],
    permissions: { "reload:write": "all", "providers:read": "all", "keys:write": "all", "tenancy:write": "all" },
    readFailures: { "/admin/api/orgs": "No organization read", "/admin/api/teams": "No team read", "/admin/api/users": "No user read" },
  });
  await goto();
  await accessStep(page);
  await screenshot(page, "setup-workspace-write-only");
  await page.getByRole("button", { name: "Create workspace", exact: true }).click();
  await page.getByRole("combobox", { name: "Key owner", exact: true }).locator('option[value="personal-app"]').waitFor({ state: "attached" });
  assert.deepEqual(state.writes.map(w => w.path), ["/admin/api/orgs", "/admin/api/teams", "/admin/api/users"]);
  assert.equal(state.reads.some(path => ["/admin/api/orgs", "/admin/api/teams", "/admin/api/users"].includes(path)), false);
});

for (const scope of ["own", "team"]) {
  test(`workspace creation cannot strand a ${scope}-scoped key writer`, async t => {
    const { state, page, goto } = await fixture(t, {
      providers: [existingProvider], models: [existingModel], orgs: [], teams: [], users: [],
      permissions: { "reload:write": "all", "providers:read": "all", "keys:write": scope, "tenancy:write": "all" },
      permissionReach: { "keys:write": { everything: false, teams: scope === "team" ? ["existing-team"] : [], own: scope === "own" } },
    });
    await goto();
    await accessStep(page);
    await page.getByRole("heading", { name: "Application access", exact: true }).locator("..").getByText(/^Last updated:/).waitFor();
    assert.equal(await page.getByRole("button", { name: "Create workspace", exact: true }).count(), 0);
    await page.getByText(/Ask an administrator/).waitFor();
    await screenshot(page, `setup-workspace-${scope}-key-writer`);
    assert.equal(state.writes.length, 0);
    await page.getByRole("checkbox", { name: "Use an existing application key", exact: true }).check();
    await page.getByLabel("Application API key", { exact: true }).fill("sk-existing-app");
    assert.equal(await page.getByRole("button", { name: "Next →", exact: true }).isEnabled(), true);
  });
}

for (const conflict of ["org", "team", "user"]) {
  test(`workspace ${conflict} conflicts never overwrite or adopt another resource`, async t => {
    const existing = conflict === "org" ? { id: "personal", name: "Someone else" }
      : conflict === "team" ? { id: "personal", name: "Other team", org_id: "other-org" }
      : { id: "personal-app", type: "service", org_id: "other-org", teams: [], disabled: false };
    const { state, page, goto } = await fixture(t, {
      providers: [existingProvider], models: [existingModel], optionTeams: [],
      orgs: conflict === "org" ? [existing] : [], teams: conflict === "team" ? [existing] : [], users: conflict === "user" ? [existing] : [],
    });
    await goto();
    await accessStep(page);
    const paths = ["/admin/api/orgs", "/admin/api/teams", "/admin/api/users"];
    const conflictIndex = ["org", "team", "user"].indexOf(conflict);
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = page.waitForResponse(r => r.url().endsWith(paths[conflictIndex]) && r.request().method() === "POST" && r.status() === 409);
      await page.getByRole("button", { name: "Create workspace", exact: true }).click();
      await response;
      await page.getByRole("alert").getByText(/already exists/).waitFor();
    }
    assert.deepEqual(state.writes.map(w => w.path), [...paths.slice(0, conflictIndex + 1), paths[conflictIndex]]);
    assert.deepEqual((conflict === "org" ? state.orgs : conflict === "team" ? state.teams : state.users).find(row => row.id === existing.id), existing);
    assert.equal(state.writes.some(w => w.path === "/admin/keys"), false);
  });
}

test("closing setup stops the dashboard redirect on a fresh install", async t => {
  const { page, origin } = await fixture(t, { providers: [existingProvider], models: [existingModel] });
  // Just enough of the dashboard's reads for it to render empty.
  const empty = {
    "/admin/api/stats/summary": { requests: 0, errors: 0, tokens: 0, tokens_in: 0, tokens_out: 0, cached_tokens: 0, tokens_local: 0, tokens_cloud: 0, cost: 0, error_rate: 0, avg_latency_ms: 0, avg_ttft_ms: 0, local_savings: 0 },
    "/admin/api/stats/series": { buckets: [], series: [], other: null, bucket: "hour" },
    "/admin/api/policies": { roles: {}, rate_limits: [], budgets: [], limit_policies: [] },
    "/admin/api/stats/denials": { total: 0, items: [] },
  };
  await page.route(/\/admin\/api\/(stats|policies)/, route => {
    const path = new URL(route.request().url()).pathname;
    const body = empty[path] ?? (path.startsWith("/admin/api/stats/top/") ? { items: [] } : null);
    return body ? route.fulfill({ json: body }) : route.continue();
  });
  // No successful request yet: the dashboard opens the wizard...
  await page.goto(`${origin}/admin/app/`);
  await page.waitForURL(`${origin}/admin/app/setup`);
  // ...which the admin can close.
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.waitForURL(/\/admin\/app\/?$/);
  await page.reload();
  await page.waitForLoadState("networkidle");
  assert.match(page.url(), /\/admin\/app\/?$/);
  // The wizard itself stays reachable on purpose.
  await page.goto(`${origin}/admin/app/setup`);
  await page.getByRole("button", { name: "Close", exact: true }).waitFor();
  assert.equal(page.url(), `${origin}/admin/app/setup`);
});

test("cloud subscription models save with subscription flag without requiring prices", async t => {
  const { state, page, goto } = await fixture(t, { providers: [{ ...existingProvider, id: "openai-sub", type: "cloud", region: "north_america" }] });
  await goto();
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  await page.getByRole("heading", { name: "Model", exact: true }).waitFor();
  await page.getByLabel("Upstream model name", { exact: true }).fill("gpt-sub");
  await page.getByLabel("Gateway model name", { exact: true }).fill("my-sub");
  const save = page.getByRole("button", { name: "Save model and continue", exact: true });
  await save.click();
  await page.getByText(/Enter prices, enable Subscription, or confirm continuing without prices/).waitFor();
  assert.equal(state.writes.length, 0);
  await page.getByRole("checkbox", { name: /Subscription \(flat rate\)/ }).check();
  await screenshot(page, "setup-model-subscription");
  await save.click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
  const body = state.writes.find(w => w.path === "/admin/api/config/items/models").body.entry;
  assert.equal(body.subscription, true);
  assert.equal(body.input_price, undefined);
  assert.equal(body.output_price, undefined);
});

test("a provider in a region closed by default offers to open it for the organization", async t => {
  const { state, page, goto } = await fixture(t, {
    providers: [{ id: "us-cloud", type: "cloud", region: "north_america", base_url: "https://api.example.com", protocol: "openai" }],
    models: [{ name: "us-chat", provider: "us-cloud", upstream_model: "us-chat" }],
    orgs: [{ id: "local", name: "Local", allowed_regions: null }],
    teams: [{ id: "default", name: "Default", org_id: "local" }],
    users: [{ id: "me", org_id: "local", teams: ["default"], type: "service", disabled: false }],
  });
  await goto();
  await accessStep(page);
  const optIn = page.getByRole("checkbox", { name: "Open North America for organization “Local” (it keeps its own region list from then on)", exact: true });
  await optIn.waitFor();
  assert.equal(await optIn.isChecked(), false);
  await screenshot(page, "setup-region-access");
  await optIn.check();
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  await page.getByText(/Application key created/).waitFor();
  // The org atomically merges this region on the server.
  const orgPatch = state.writes.find(w => w.path === "/admin/api/orgs/local");
  assert.deepEqual(orgPatch?.body, { add_allowed_regions: ["north_america"] });
  const keyWrite = state.writes.find(w => w.path === "/admin/keys");
  assert.equal("allow_non_eu" in keyWrite.body, false);
  assert.deepEqual(keyWrite.body.allowed_models, ["us-chat"]);
});

test("a closed region without tenancy:write warns instead of patching", async t => {
  const { state, page, goto } = await fixture(t, {
    providers: [{ id: "us-cloud", type: "cloud", region: "north_america", base_url: "https://api.example.com", protocol: "openai" }],
    models: [{ name: "us-chat", provider: "us-cloud", upstream_model: "us-chat" }],
    orgs: [{ id: "local", name: "Local", allowed_regions: null }],
    teams: [{ id: "default", name: "Default", org_id: "local" }],
    users: [{ id: "me", org_id: "local", teams: ["default"], type: "service", disabled: false }],
    permissions: { "reload:write": "all", "providers:read": "all", "keys:write": "all", "tenancy:read": "all" },
  });
  await goto();
  await accessStep(page);
  await page.getByText(/Local does not have North America open/).waitFor();
  assert.equal(await page.getByRole("checkbox", { name: /^Open North America/ }).count(), 0);
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  await page.getByText(/Application key created/).waitFor();
  assert.equal(state.writes.some(w => w.path.startsWith("/admin/api/orgs/")), false);
});

test("an organization whose own list includes the region needs no opt-in", async t => {
  const { state, page, goto } = await fixture(t, {
    providers: [{ id: "us-cloud", type: "cloud", region: "north_america", base_url: "https://api.example.com", protocol: "openai" }],
    models: [{ name: "us-chat", provider: "us-cloud", upstream_model: "us-chat" }],
    orgs: [{ id: "local", name: "Local", allowed_regions: ["eu", "north_america"] }],
    teams: [{ id: "default", name: "Default", org_id: "local" }],
    users: [{ id: "me", org_id: "local", teams: ["default"], type: "service", disabled: false }],
  });
  await goto();
  await accessStep(page);
  await page.getByRole("button", { name: "Create application key", exact: true }).waitFor();
  assert.equal(await page.getByText(/Region not open/).count(), 0);
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  await page.getByText(/Application key created/).waitFor();
  assert.equal(state.writes.some(w => w.path.startsWith("/admin/api/orgs/")), false);
});

