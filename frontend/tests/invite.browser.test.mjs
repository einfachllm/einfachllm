// Run after npm run build. Invite links against an isolated API fixture: the
// public page that redeems one, and the Users-page panel that mints one.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.INVITE_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));
const TOKEN = "tok-123";

const people = [
  { id: "alice", email: "alice@example.com", type: "human", role: "member", org_id: "acme", teams: [],
    team_roles: {}, source: "local", disabled: false },
  { id: "no-mail", email: null, type: "human", role: "member", org_id: "acme", teams: [],
    team_roles: {}, source: "local", disabled: false },
  { id: "idp-user", email: "idp@example.com", type: "human", role: "member", org_id: "acme", teams: [],
    team_roles: {}, source: "scim", disabled: false },
  { id: "robot", email: null, type: "service", role: "member", org_id: "acme", teams: [],
    team_roles: {}, source: "local", disabled: false },
];

async function fixture(t, { authenticated, passwordLogin = true }) {
  const state = { reads: [], bodies: {}, accepted: null };
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    state.reads.push(pathname);
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : null;
    state.bodies[pathname] = body;
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    const invalid = () => json({ error: { message: "invite link is invalid or has expired", type: "not_found_error" } }, 404);
    if (pathname === "/admin/session") {
      if (!authenticated) return json({ authenticated: false });
      return json({ authenticated: true, kind: "master", user_id: null, role: "admin",
        permissions: { "tenancy:read": "all", "tenancy:write": "all", "users:write": "all" },
        permission_reach: { "users:write": { everything: true, teams: [], own: false } } });
    }
    if (pathname === "/admin/setup-status") {
      return json({ first_run: false, master_key_configured: true, password_login: passwordLogin });
    }
    if (pathname === "/admin/invite/check") {
      return body?.token === TOKEN && !state.accepted
        ? json({ user_id: "alice", email: "alice@example.com", expires_at: "2026-10-21T09:30:00Z" })
        : invalid();
    }
    if (pathname === "/admin/invite/accept") {
      if (body?.token !== TOKEN || state.accepted) return invalid();
      state.accepted = body.new_password;
      return json({ status: "ok", user_id: "alice" });
    }
    const invited = people.find(user => pathname === `/admin/api/users/${user.id}/invite`);
    if (invited) {
      return json({ user_id: invited.id, url: `https://llm.example/admin/app/invite#minted-${invited.id}`,
        expires_at: "2026-10-21T09:30:00Z", email_sent: !!body?.send_email }, 201);
    }
    if (pathname === "/admin/api/users") return json(people);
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

test("an invite link sets the password once and drops the token from the address bar", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { authenticated: false });
  await f.open(`/invite#${TOKEN}`);
  await f.page.getByRole("heading", { name: "Set your password" }).waitFor();
  await f.page.getByText("Choose the password for “alice”", { exact: false }).waitFor();
  assert.equal(new URL(f.page.url()).hash, "");
  const submit = f.page.getByRole("button", { name: "Set password", exact: true });
  await f.page.getByPlaceholder("new password (at least 12 characters)").fill("short");
  assert.ok(await submit.isDisabled());
  await f.page.getByPlaceholder("new password (at least 12 characters)").fill("a long enough password");
  await f.page.getByPlaceholder("repeat the password").fill("a different password");
  await f.page.getByText("The passwords do not match.").waitFor();
  assert.ok(await submit.isDisabled());
  await f.page.getByPlaceholder("repeat the password").fill("a long enough password");
  await submit.click();
  await f.page.getByText("Your password is set. Sign in with the username “alice”.").waitFor();
  assert.equal(f.state.accepted, "a long enough password");
  // The token went in the body, never in a URL the server saw.
  assert.ok(f.state.reads.every(path => !path.includes(TOKEN)), f.state.reads.join(", "));
  // The page needs no session: it never asked for an admin resource.
  assert.ok(!f.state.reads.some(path => path.startsWith("/admin/api/")), f.state.reads.join(", "));
  assert.deepEqual(f.errors, []);
});

test("a spent or unknown invite link says so instead of offering the form", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { authenticated: false });
  await f.open("/invite#unknown");
  await f.page.getByText("This invite link is invalid or has expired.", { exact: false }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Set password", exact: true }).count(), 0);
  await f.open("/invite");
  await f.page.getByText("This invite link is invalid or has expired.", { exact: false }).waitFor();
  assert.ok(!f.state.reads.includes("/admin/invite/accept"));
  assert.deepEqual(f.errors, []);
});

test("the users page invites local humans only, by link or by email", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { authenticated: true });
  await f.open("/users");
  await f.page.getByText("alice@example.com", { exact: true }).waitFor();
  const inviteButtons = f.page.getByRole("button", { name: "invite", exact: true });
  // alice and no-mail; never the IdP-managed or the service user.
  assert.equal(await inviteButtons.count(), 2);

  await inviteButtons.first().click();
  const mail = f.page.getByLabel("also send it to alice@example.com");
  assert.ok(await mail.isChecked());
  await f.page.getByRole("button", { name: "Create invite link", exact: true }).click();
  await f.page.getByText("Sent to alice@example.com.", { exact: false }).waitFor();
  assert.equal(await f.page.getByLabel("Invite link").inputValue(), "https://llm.example/admin/app/invite#minted-alice");
  assert.deepEqual(f.state.bodies["/admin/api/users/alice/invite"], { send_email: true });
  await f.page.getByRole("button", { name: "close", exact: true }).click();

  await inviteButtons.nth(1).click();
  await f.page.getByText("no email address on file", { exact: false }).waitFor();
  await f.page.getByRole("button", { name: "Create invite link", exact: true }).click();
  await f.page.getByText("Pass this link on to the user", { exact: false }).waitFor();
  assert.deepEqual(f.state.bodies["/admin/api/users/no-mail/invite"], { send_email: false });
  assert.deepEqual(f.errors, []);
});

test("with password login off the users page offers no invites", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { authenticated: true, passwordLogin: false });
  await f.open("/users");
  await f.page.getByText("alice@example.com", { exact: true }).waitFor();
  await f.page.waitForResponse(r => r.url().endsWith("/admin/setup-status")).catch(() => {});
  assert.equal(await f.page.getByRole("button", { name: "invite", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});
