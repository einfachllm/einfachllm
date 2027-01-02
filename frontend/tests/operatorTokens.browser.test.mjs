// Run after npm run build. The operator-token card on the Security page, and
// the sign-in page of a gateway that runs without a master key.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const PERMISSIONS = ["analytics:read", "audit:read", "catalog:read", "config:write", "costs:read",
  "keys:read", "keys:write", "playground:use", "policies:read", "policies:write", "providers:read",
  "reload:write", "tenancy:read", "tenancy:write", "users:write"];

async function fixture(t, { authenticated = true, missing = [], sso = false, passwordLogin = true, firstRun = false } = {}) {
  const state = { reads: [], tokens: [], created: null };
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    state.reads.push(pathname);
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (pathname === "/admin/session") {
      if (!authenticated) return json({ authenticated: false });
      const held = PERMISSIONS.filter(permission => !missing.includes(permission));
      return json({ authenticated: true, kind: "user", user_id: "root", role: "admin",
        permissions: Object.fromEntries(held.map(p => [p, "all"])),
        permission_reach: Object.fromEntries(held.map(p => [p, { everything: true, teams: [], own: false }])) });
    }
    if (pathname === "/admin/setup-status") {
      return json({ first_run: firstRun, master_key_configured: false, master_key_login: false,
        password_login: passwordLogin, sso_enabled: sso });
    }
    if (pathname === "/admin/security") {
      return json({ master: false, password_set: true, totp_enrolled: false, passkeys: [], webauthn_enabled: false });
    }
    if (pathname === "/admin/operator-tokens") {
      if (req.method === "GET") return json(state.tokens);
      state.created = JSON.parse(raw);
      const row = { id: "t1", name: state.created.name, prefix: "ein_op_abcd", permissions: state.created.permissions,
        teams: state.created.teams ?? null, expires_at: "2099-01-01T00:00:00Z", revoked: false,
        created_at: "2026-12-29T00:00:00Z", revoked_at: null };
      state.tokens = [row];
      return json({ ...row, token: "ein_op_shown_once" }, 201);
    }
    if (pathname === "/admin/operator-tokens/t1" && req.method === "DELETE") {
      state.tokens = [{ ...state.tokens[0], revoked: true }];
      return json(state.tokens[0]);
    }
    if (pathname === "/admin/api/teams") {
      return json(["platform", "sales"].map(id => ({ id, name: id, org_id: "acme" })));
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
  await page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${authenticated ? "security" : ""}`);
  return { page, state, errors };
}

test("a full admin creates a token for one team, sees it once, and revokes it", { timeout: 30_000 }, async t => {
  const { page, state, errors } = await fixture(t);
  await page.getByText("No operator tokens yet.").waitFor();
  await page.getByRole("button", { name: "Add operator token" }).click();
  await page.getByLabel("Name", { exact: true }).fill("key provisioning");
  // Never offered: the server refuses it for every token.
  assert.equal(await page.getByRole("button", { name: "tenancy:write", exact: true }).count(), 0);
  await page.getByRole("button", { name: "keys:write", exact: true }).click();
  const create = page.getByRole("button", { name: "Create token" });
  await page.getByText("keys:write needs teams", { exact: false }).waitFor();
  assert.ok(await create.isDisabled());
  await page.getByRole("button", { name: "Only these" }).click();
  assert.ok(await create.isDisabled());
  await page.getByRole("button", { name: "platform", exact: true }).click();
  await page.getByRole("button", { name: "config:write", exact: true }).click();
  await page.getByText("config:write cannot be limited to teams.", { exact: false }).waitFor();
  assert.ok(await create.isDisabled());
  await page.getByRole("button", { name: "config:write", exact: true }).click();
  await create.click();
  await page.getByText("ein_op_shown_once", { exact: true }).waitFor();
  assert.deepEqual(state.created, { name: "key provisioning", permissions: ["keys:write"], teams: ["platform"], expires_in_days: 90 });
  await page.getByRole("button", { name: "Close", exact: true }).click();
  assert.equal(await page.getByText("ein_op_shown_once").count(), 0);
  await page.getByRole("button", { name: "Revoke", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Revoke", exact: true }).click();
  await page.getByText("revoked", { exact: true }).waitFor();
  assert.deepEqual(errors, []);
});

test("an admin without every permission gets no operator-token card", { timeout: 30_000 }, async t => {
  const { page, state, errors } = await fixture(t, { missing: ["audit:read"] });
  await page.getByPlaceholder("current password").first().waitFor();
  assert.equal(await page.getByText("Operator tokens", { exact: true }).count(), 0);
  assert.ok(!state.reads.includes("/admin/operator-tokens"));
  assert.deepEqual(errors, []);
});

test("without a master key the sign-in page asks for one only when there is no other way in", { timeout: 60_000 }, async t => {
  const missing = "Master key not configured";
  const sso = await fixture(t, { authenticated: false, sso: true, firstRun: true });
  await sso.page.locator('a[href="/admin/sso/login"]').waitFor();
  assert.equal(await sso.page.getByText(missing).count(), 0);
  assert.equal(await sso.page.getByPlaceholder("master key", { exact: true }).count(), 0);
  const personal = await fixture(t, { authenticated: false });
  await personal.page.locator('input[type="password"]').waitFor();
  assert.equal(await personal.page.getByText(missing).count(), 0);
  const fresh = await fixture(t, { authenticated: false, firstRun: true });
  await fresh.page.getByText(missing).waitFor();
});
