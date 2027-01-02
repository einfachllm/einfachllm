// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));

// The metadata store as far as the reload button sees it: an active version,
// a draft (equal unless a test edits it) and a reload counter.
async function fixture(t, { permissions, hidden = [], sidebar = "closed" }) {
  const active = {
    access: { login: { model_catalog: false } },
    routing: { providers: [{ id: "mistral", api_key: "${vault:secret/data/m#k}" }] },
  };
  const state = {
    active, draft: structuredClone(active), reloads: 0, dialogs: [], valueWrites: [],
    values: [
      { path: "governance.open_regions", value: ["local", "eu"], set_in_file: false, protected: true },
      { path: "access.admin_ui.hidden_pages", value: hidden, set_in_file: hidden.length > 0, protected: true },
      { path: "access.admin_allowed_ips", value: ["10.0.0.0/8"], set_in_file: true, protected: true },
      { path: "observability.alerts.admin_events", value: [], set_in_file: false, protected: true },
    ],
    overridden: false,
    hidden,
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/admin/session")
      return json({ authenticated: true, kind: "user", user_id: "admin", permissions, hidden_pages: state.hidden });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (path === "/admin/api/config/values" && req.method === "PATCH") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      state.valueWrites.push(body);
      for (const [p, value] of Object.entries(body.values)) {
        const row = state.values.find((v) => v.path === p);
        if (row) Object.assign(row, { value, set_in_file: true });
        if (p === "access.admin_ui.hidden_pages") state.hidden = value;
      }
      return json({ status: "saved", name: "einfachllm", reload_required: true });
    }
    if (path === "/admin/api/config/values")
      return json({ writable: true, reason: null, revision: "1", values: state.values,
        client_ip: "203.0.113.9", admin_allowed_ips_overridden: state.overridden });
    if (path === "/admin/api/config/export") {
      const draft = url.searchParams.get("draft") === "true";
      // Same content, different key order: not a pending change.
      const doc = draft ? { routing: state.draft.routing, access: state.draft.access } : state.active;
      return json({ content: JSON.stringify(doc, null, 2), revision: 1, active_version: 1, draft });
    }
    if (path === "/admin/reload") {
      state.reloads += 1;
      state.active = structuredClone(state.draft);
      return json({ status: "reloaded", providers: 1, models: 0, teams: 0, tenancy_warnings: [] });
    }
    if (path.startsWith("/admin/api/")) return json({});
    const relative = path.startsWith("/admin/app/assets/") ? path.slice("/admin/app/".length) : "index.html";
    const filename = resolve(dist, relative);
    if (!filename.startsWith(dist)) return res.writeHead(403).end();
    try {
      const data = await readFile(filename);
      res.setHeader(
        "Content-Type",
        { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[
          extname(filename)
        ] ?? "application/octet-stream",
      );
      res.end(data);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
  });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.addInitScript((open) => localStorage.setItem("sidebar-open", open), sidebar);
  return {
    state,
    page,
    goto: (path) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${path}`),
  };
}

const admin = { "config:write": "all", "reload:write": "all" };

test("reload secrets publishes at once when the draft holds nothing pending", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin });
  page.on("dialog", (dialog) => {
    state.dialogs.push(dialog.message());
    return dialog.dismiss();
  });
  await goto("settings");
  await page.getByRole("button", { name: "Reload secrets" }).click();
  await page.getByText("Secrets reloaded and applied.").waitFor();
  assert.equal(state.reloads, 1);
  assert.deepEqual(state.dialogs, []);
});

test("pending draft edits are named first; declining leaves everything unpublished", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin });
  state.draft.routing.providers[0].base_url = "https://edited.example";
  await goto("settings");
  const button = page.getByRole("button", { name: "Reload secrets" });
  await button.click();
  const dialog = page.getByRole("dialog");
  assert.match(await dialog.getByRole("heading").textContent(), /not applied yet/);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await button.waitFor();
  assert.equal(state.reloads, 0);
  await button.click();
  await dialog.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByText("Secrets reloaded and applied.").waitFor();
  assert.equal(state.reloads, 1);
  assert.equal(state.active.routing.providers[0].base_url, "https://edited.example");
});

test("without reload permission there is no button", async (t) => {
  const { page, goto } = await fixture(t, { permissions: { "config:write": "all" } });
  await goto("settings");
  await page.getByRole("heading", { name: "Gateway settings" }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Reload secrets" }).count(), 0);
});

// The integration map reads the *active* document and nothing else: what it
// lights is what is configured there, each node opens its page, and a
// publish redraws it.
test("the integration map shows what the active config wires up, and follows a publish", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin });
  // A draft-only change must not light anything until it is published.
  state.draft.access.scim = { enabled: true, token: "${vault:secret/data/scim#t}" };
  page.on("dialog", (dialog) => dialog.accept());
  await goto("settings");
  const map = page.getByTestId("integration-map");
  await map.getByRole("heading", { name: "Integrations" }).waitFor();
  const node = (id) => map.locator(`[data-integration="${id}"]`);
  assert.equal(await node("providers").getAttribute("data-on"), "true");
  assert.match(await node("providers").innerText(), /1/);
  assert.equal(await node("secrets").getAttribute("data-on"), "true");
  assert.match(await node("secrets").innerText(), /vault/);
  assert.equal(await node("sso").getAttribute("data-on"), "false");
  assert.equal(await node("scim").getAttribute("data-on"), "false");
  assert.equal(await node("grafana").getAttribute("data-on"), "false");
  assert.equal(await node("providers").getAttribute("href"), "/admin/app/providers");
  assert.equal(await node("sso").getAttribute("href"), "/admin/app/config");
  assert.equal(await node("grafana").getAttribute("href"), null, "Grafana is not einfachllm's to configure");
  // Wires are drawn on a wide screen, one per node.
  await page.waitForFunction(() => document.querySelectorAll('[data-testid="integration-map"] path[id^="wire-"]').length > 0);
  assert.equal(await map.locator('path[id^="wire-"]').count(), await map.locator("[data-integration]").count());

  await page.getByRole("button", { name: "Reload secrets" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByText("Secrets reloaded and applied.").waitFor();
  await page.waitForFunction(() => document.querySelector('[data-integration="scim"]')?.dataset.on === "true");

  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `horizontal overflow ${overflow}px`);
});

// The deployment's default regions: a checklist, saved as a list. Unchecking
// everything is a value (no region open), not a reset to the default.
test("the default open regions are a checklist saved as a list", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin });
  await goto("settings");
  const group = page.getByRole("group", { name: "Open regions (default)" });
  // Rendered before the values arrive: wait for the loaded default.
  await group.locator("input:checked").first().waitFor();
  assert.equal(await group.getByRole("checkbox", { name: "On-prem", exact: true }).isChecked(), true);
  assert.equal(await group.getByRole("checkbox", { name: "Europe", exact: true }).isChecked(), true);
  assert.equal(await group.getByRole("checkbox", { name: "Asia", exact: true }).isChecked(), false);
  await group.getByRole("checkbox", { name: "North America", exact: true }).check();
  const save = page.getByRole("button", { name: "Save and apply", exact: true });
  await save.click();
  for (let i = 0; i < 100 && state.reloads < 1; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[0].values, { "governance.open_regions": ["local", "eu", "north_america"] });
  assert.deepEqual(state.valueWrites[0].reset, []);
  assert.equal(state.reloads, 1);

  await group.getByRole("checkbox", { name: "North America", exact: true }).waitFor();
  for (const name of ["On-prem", "Europe", "North America"]) {
    await group.getByRole("checkbox", { name, exact: true }).uncheck();
  }
  await save.click();
  for (let i = 0; i < 100 && state.reloads < 2; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[1].values, { "governance.open_regions": [] });
  assert.deepEqual(state.valueWrites[1].reset, []);
});

test("navigation pages are a checklist of what shows; locked pages cannot be hidden", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin, hidden: ["orgs"], sidebar: "open" });
  await goto("settings");
  const group = page.getByRole("group", { name: "Pages in the navigation" });
  await group.getByRole("checkbox", { name: "Settings", exact: true }).waitFor();
  for (const name of ["Models", "Providers", "Keys", "Settings"]) {
    const box = group.getByRole("checkbox", { name, exact: true });
    assert.equal(await box.isChecked(), true, name);
    assert.equal(await box.isDisabled(), true, name);
  }
  assert.equal(await group.getByRole("checkbox", { name: "Organizations", exact: true }).isChecked(), false);
  const nav = page.getByRole("navigation", { name: "Main navigation" });
  await nav.getByRole("link", { name: "Config", exact: true }).waitFor();

  await group.getByRole("checkbox", { name: "Config", exact: true }).uncheck();
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  for (let i = 0; i < 100 && state.reloads < 1; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[0].values, { "access.admin_ui.hidden_pages": ["config", "orgs"] });
  // The session follows the publish: the sidebar drops the page at once.
  await nav.getByRole("link", { name: "Config", exact: true }).waitFor({ state: "detached" });
  await nav.getByRole("link", { name: "Settings", exact: true }).waitFor();

  // A hidden page's URL lands on the first visible page (Setup, with reload:write).
  await goto("config");
  await page.waitForURL(/\/admin\/app\/setup$/);
});

test("a usage set fills the page checklist and is saved with the form", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin, hidden: ["orgs"] });
  await goto("settings");
  const sets = page.getByRole("group", { name: "Who uses this gateway?" });
  await sets.locator("button:enabled").first().waitFor();
  assert.equal(await sets.locator('[aria-pressed="true"]').count(), 0, "a hand-made list is no set");
  await sets.getByRole("button", { name: /^Team/ }).click();
  const group = page.getByRole("group", { name: "Pages in the navigation" });
  assert.equal(await group.getByRole("checkbox", { name: "Hardware", exact: true }).isChecked(), false);
  assert.equal(state.valueWrites.length, 0, "nothing is written before Save");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  for (let i = 0; i < 100 && state.reloads < 1; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[0].values, {
    "access.admin_ui.hidden_pages": ["compliance", "hardware", "orgs"],
  });
});

test("admin addresses are typed as a list; admin alerts are a checklist", async (t) => {
  const { state, page, goto } = await fixture(t, { permissions: admin });
  await goto("settings");
  await page.getByText("Your address right now: 203.0.113.9").waitFor();
  const addresses = page.getByLabel("Addresses allowed to use the admin API");
  assert.equal(await addresses.inputValue(), "10.0.0.0/8");
  assert.equal(await page.getByText("replaces this list").count(), 0);
  await addresses.fill("10.0.0.0/8, 203.0.113.9 2001:db8::/32");
  const events = page.getByRole("group", { name: "Alerts for admin actions" });
  await events.getByRole("checkbox", { name: /failed attempts/ }).check();
  await events.getByRole("checkbox", { name: /moved to another address/ }).check();
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT, fullPage: true });
  const save = page.getByRole("button", { name: "Save and apply", exact: true });
  await save.click();
  for (let i = 0; i < 100 && state.reloads < 1; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[0].values, {
    "access.admin_allowed_ips": ["10.0.0.0/8", "203.0.113.9", "2001:db8::/32"],
    "observability.alerts.admin_events": ["address_changed", "master_key_attempts"],
  });

  // Emptied means everyone again: the key leaves the document.
  state.overridden = true;
  await page.reload();
  await page.getByText("replaces this list").waitFor();
  await addresses.fill("");
  await save.click();
  for (let i = 0; i < 100 && state.reloads < 2; i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(state.valueWrites[1].values, {});
  assert.deepEqual(state.valueWrites[1].reset, ["access.admin_allowed_ips"]);
});
