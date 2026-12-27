// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.PROVIDERS_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));
const mistral = { id: "mistral", type: "cloud", region: "eu", base_url: "https://api.mistral.ai", api_key: "${MISTRAL_API_KEY}" };
const permissions = { "providers:read": "all", "config:write": "all", "reload:write": "all" };

// The server keeps a draft and a published copy, like the metadata store: a
// save writes the draft and bumps its revision, a reload publishes it.
async function fixture(t, { localSecrets = false, storage = localSecrets ? "local" : null, providers = [mistral] } = {}) {
  const state = { draft: providers.map((p) => ({ ...p })), published: providers.map((p) => ({ ...p })), revision: 1, reloadError: null, writes: [], reloads: 0 };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "admin", permissions });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (path === "/admin/reload") {
      state.reloads += 1;
      if (state.reloadError) return json({ error: { message: state.reloadError } }, 400);
      state.published = structuredClone(state.draft);
      return json({ status: "reloaded", tenancy_warnings: [] });
    }
    const patched = state.draft.find((p) => path === `/admin/api/config/items/providers/${p.id}`);
    if (patched && req.method === "PATCH") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      state.writes.push(body);
      if (body.revision !== String(state.revision)) return json({ error: { message: "metadata changed; reload and retry" } }, 409);
      Object.assign(patched, body.entry);
      for (const field of body.remove ?? []) delete patched[field];
      if (body.api_key) patched.api_key = storage === "encrypted" ? "${enc:v1.0badc0de.bmV3}" : "${local:0123}";
      if (body.azure_client_secret) patched.azure_client_secret = storage === "encrypted" ? "${enc:v1.0badc0de.c2VjcmV0}" : "${local:0123}";
      state.revision += 1;
      return json({ status: "saved", key: patched.id });
    }
    if (path === "/admin/api/setup") return json({ local_secrets_available: storage === "local", secret_storage: storage });
    if (path === "/admin/api/config/items/providers" && req.method === "POST") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      state.writes.push(body);
      const entry = { ...body.entry };
      if (body.api_key) entry.api_key = storage === "encrypted" ? "${enc:v1.0badc0de.c2VjcmV0}" : "${local:0123}";
      if (body.azure_client_secret) entry.azure_client_secret = storage === "encrypted" ? "${enc:v1.0badc0de.c2VjcmV0}" : "${local:0123}";
      state.draft.push(entry);
      state.revision += 1;
      return json({ status: "created", key: entry.id });
    }
    if (path === "/admin/api/config/items/providers") {
      return json({ section: "providers", key_field: "id", writable: true, revision: String(state.revision), items: state.draft });
    }
    if (path === "/admin/api/providers") {
      return json({ providers: state.published.map((p) => ({ ...p, protocol: "openai", has_api_key: true, max_concurrency: null })), models: [] });
    }
    if (path === "/admin/api/catalog") return json([]);
    if (path.startsWith("/admin/api/")) return json({});
    const relative = path.startsWith("/admin/app/assets/") ? path.slice("/admin/app/".length) : "index.html";
    const filename = resolve(dist, relative);
    if (!filename.startsWith(dist)) return res.writeHead(403).end();
    try {
      const data = await readFile(filename);
      res.setHeader("Content-Type", { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[extname(filename)] ?? "application/octet-stream");
      res.end(data);
    } catch { res.writeHead(404).end(); }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.addInitScript(() => localStorage.setItem("sidebar-open", "closed"));
  return { state, page, goto: (path) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${path}`) };
}

async function until(predicate) {
  for (let i = 0; i < 100 && !predicate(); i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(predicate());
}

test("a refused publish says the edit is saved but not live, and the next save is not stale", async (t) => {
  const { state, page, goto } = await fixture(t);
  state.reloadError = "team 'platform': unknown allowed_models entries 'gone-model'";
  await goto("providers");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const baseUrl = page.getByLabel("Base URL", { exact: true });
  const save = page.getByRole("button", { name: "Save and apply", exact: true });

  await baseUrl.fill("https://first.example");
  await save.click();
  await page.getByText(/^Saved, but not applied — .*unknown allowed_models entries 'gone-model'/).waitFor();
  assert.equal(await page.getByText("https://api.mistral.ai", { exact: true }).count(), 1);

  // The refused publish still moved the draft revision; the form must pick it up.
  await baseUrl.fill("https://second.example");
  await save.click();
  await until(() => state.reloads === 2);
  await page.getByText(/^Saved, but not applied — /).waitFor();
  assert.deepEqual(state.writes.map((w) => w.revision), ["1", "2"]);
  assert.equal(state.draft[0].base_url, "https://second.example");

  state.reloadError = null;
  await save.click();
  await page.getByText("https://second.example", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Save and apply", exact: true }).count(), 0);
  assert.deepEqual(state.writes.map((w) => w.revision), ["1", "2", "3"]);
});

test("with a local secret store a new provider's key is sent for the store, never in the entry", async (t) => {
  const { state, page, goto } = await fixture(t, { localSecrets: true });
  await goto("providers");
  await page.getByRole("button", { name: "Add provider", exact: true }).click();
  await page.getByLabel("ID", { exact: true }).fill("tokenharbor");
  await page.getByLabel("Base URL", { exact: true }).fill("https://tokenharbor.example");
  assert.equal(await page.getByLabel("API key source").inputValue(), "local");
  await page.getByLabel("API key", { exact: true }).fill("sk-plain");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await page.getByText("https://tokenharbor.example", { exact: true }).waitFor();
  assert.equal(state.writes[0].api_key, "sk-plain");
  assert.equal(state.writes[0].entry.api_key, undefined);
  assert.equal(state.reloads, 1);
});

test("on shared PostgreSQL a pasted key is stored encrypted, and editing keeps it unless replaced", async (t) => {
  const { state, page, goto } = await fixture(t, { storage: "encrypted" });
  await goto("providers");
  await page.getByRole("button", { name: "Add provider", exact: true }).click();
  await page.getByLabel("ID", { exact: true }).fill("tokenharbor");
  await page.getByLabel("Base URL", { exact: true }).fill("https://tokenharbor.example");
  const source = page.getByLabel("API key source");
  assert.equal(await source.inputValue(), "local");
  assert.equal(await source.locator("option:checked").textContent(), "Encrypted in the database");
  await page.getByText(/only an \$\{enc:…\} reference/).waitFor();
  await page.getByLabel("API key", { exact: true }).fill("sk-plain");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await page.getByText("https://tokenharbor.example", { exact: true }).waitFor();
  assert.equal(state.writes[0].api_key, "sk-plain");
  assert.equal(state.writes[0].entry.api_key, undefined);

  // Editing: the ciphertext is never shown, an empty box keeps the key.
  const row = page.getByRole("row").filter({ hasText: "tokenharbor" });
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  const key = page.getByLabel("API key", { exact: true });
  assert.equal(await key.inputValue(), "");
  assert.equal(await key.getAttribute("placeholder"), "Leave empty to keep the stored key");
  await page.getByLabel("Base URL", { exact: true }).fill("https://moved.example");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await page.getByText("https://moved.example", { exact: true }).waitFor();
  const edit = state.writes[1];
  assert.equal(edit.api_key, undefined);
  assert.equal(edit.entry.api_key, undefined);
  assert.ok(!edit.remove.includes("api_key"));
  assert.equal(state.draft.find((p) => p.id === "tokenharbor").api_key, "${enc:v1.0badc0de.c2VjcmV0}");
});

test("without storage on this server a stored key survives an edit in reference mode", async (t) => {
  const stored = { ...mistral, id: "stored", api_key: "${enc:v1.0badc0de.c2VjcmV0}" };
  const { state, page, goto } = await fixture(t, { storage: null, providers: [stored] });
  await goto("providers");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  assert.equal(await page.getByLabel("API key source").count(), 0);
  // The reference box is empty rather than showing ciphertext…
  assert.equal(await page.getByPlaceholder("e.g. ${MISTRAL_API_KEY}").inputValue(), "");
  await page.getByLabel("Base URL", { exact: true }).fill("https://moved.example");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await until(() => state.writes.length === 1);
  // …and the stored reference goes back unchanged instead of being removed.
  assert.equal(state.writes[0].entry.api_key, "${enc:v1.0badc0de.c2VjcmV0}");
  assert.ok(!state.writes[0].remove.includes("api_key"));
});

test("an Azure provider signs in with Entra ID: the principal goes in the entry, the key is removed", async (t) => {
  const { state, page, goto } = await fixture(t, { localSecrets: true });
  await goto("providers");
  await page.getByRole("button", { name: "Add provider", exact: true }).click();
  await page.getByLabel("ID", { exact: true }).fill("azure-eu");
  await page.getByLabel(/^Protocol/).selectOption("azure");
  await page.getByLabel("Base URL", { exact: true }).fill("https://acme.openai.azure.com/openai/v1");
  // The resource key is the default, through the same secret store.
  assert.equal(await page.getByLabel("Azure sign-in").inputValue(), "key");
  assert.equal(await page.getByLabel("API key source").count(), 1);
  const save = page.getByRole("button", { name: "Save and apply", exact: true });

  await page.getByLabel("Azure sign-in").selectOption("entra");
  assert.equal(await page.getByLabel("API key source").count(), 0);
  // The client secret stages like the resource key: a source of its own,
  // defaulting to the secret store where one exists.
  assert.equal(await page.getByLabel("Client secret source").inputValue(), "local");
  // Incomplete principal: Save stays pressable, but saves nothing — it names
  // the missing field and moves the focus there instead.
  await page.getByLabel("Tenant ID").fill("11111111-2222-3333-4444-555555555555");
  await page.getByLabel("Client ID").fill("app-id");
  const writesBefore = state.writes?.length;
  await save.click();
  const secret = page.getByLabel("Client secret", { exact: true });
  await page.getByText("Required.", { exact: true }).waitFor();
  assert.equal(await secret.getAttribute("aria-invalid"), "true");
  assert.ok(await secret.evaluate((el) => el === document.activeElement));
  assert.equal(state.writes?.length, writesBefore);
  // References mode: the field itself is what the entry carries.
  await page.getByLabel("Client secret source").selectOption("reference");
  await page.getByLabel("Client secret reference").fill("${AZURE_CLIENT_SECRET}");
  await save.click();
  await page.getByText("https://acme.openai.azure.com/openai/v1", { exact: true }).waitFor();

  const write = state.writes[0];
  assert.equal(write.api_key, undefined);
  assert.equal(write.azure_client_secret, undefined);
  assert.equal(write.entry.protocol, "azure");
  assert.equal(write.entry.azure_tenant_id, "11111111-2222-3333-4444-555555555555");
  assert.equal(write.entry.azure_client_id, "app-id");
  assert.equal(write.entry.azure_client_secret, "${AZURE_CLIENT_SECRET}");
  assert.equal(write.entry.api_key, undefined);

  // Editing reopens on Entra ID with the principal filled in; a save keeps
  // it and drops any resource key, since the server refuses both at once.
  const row = page.getByRole("row").filter({ hasText: "azure-eu" });
  // The principal is the credential the list reports, not "none".
  await row.getByText("Entra ID", { exact: true }).waitFor();
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  assert.equal(await page.getByLabel("Azure sign-in").inputValue(), "entra");
  assert.equal(await page.getByLabel("Client ID").inputValue(), "app-id");
  await save.click();
  await until(() => state.writes.length === 2);
  assert.equal(state.writes[1].entry.azure_client_id, "app-id");
  assert.ok(state.writes[1].remove.includes("api_key"));
  assert.ok(state.writes[1].remove.includes("azure_authority_host"));

  // The other half: pasting the secret itself. It goes to the credential store
  // as a body param and the entry keeps only the reference the server wrote —
  // the typed reference is dropped, never left beside a stored secret.
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  assert.equal(await page.getByLabel("Client secret source").inputValue(), "reference");
  await page.getByLabel("Client secret source").selectOption("local");
  await page.getByLabel("Client secret", { exact: true }).fill("plain-client-secret");
  await save.click();
  await until(() => state.writes.length === 3);
  assert.equal(state.writes[2].azure_client_secret, "plain-client-secret");
  assert.equal(state.writes[2].entry.azure_client_secret, undefined);
  // An edit that pastes nothing keeps the stored secret instead of removing it:
  // no body secret, no entry field, and no removal of the field.
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  await save.click();
  await until(() => state.writes.length === 4);
  assert.equal(state.writes[3].azure_client_secret, undefined);
  assert.equal(state.writes[3].entry.azure_client_secret, undefined);
  assert.ok(!state.writes[3].remove.includes("azure_client_secret"));

  // Back to the resource key: the principal goes, the key is stored.
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Azure sign-in").selectOption("key");
  await page.getByLabel("API key", { exact: true }).fill("azure-plain");
  await save.click();
  await until(() => state.writes.length === 5);
  assert.equal(state.writes[4].api_key, "azure-plain");
  for (const field of ["azure_tenant_id", "azure_client_id", "azure_client_secret"]) {
    assert.ok(state.writes[4].remove.includes(field), field);
  }
});

test("a provider on each developer's Claude login has no key, and gets one back when switched off", async (t) => {
  const claude = { id: "claude", type: "cloud", region: "north_america", base_url: "https://api.anthropic.com", protocol: "anthropic", api_key: "${ANTHROPIC_API_KEY}" };
  const { state, page, goto } = await fixture(t, { localSecrets: true, providers: [claude] });
  await goto("providers");
  const row = page.getByRole("row").filter({ hasText: "api.anthropic.com" });
  const edit = row.getByRole("button", { name: "Edit", exact: true });
  const save = page.getByRole("button", { name: "Save and apply", exact: true });
  const login = page.getByLabel("Use each developer's own Claude login");

  await edit.click();
  await login.check();
  assert.equal(await page.getByLabel("API key", { exact: true }).count(), 0);
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT });
  await save.click();
  await row.getByText("Developer's Claude login", { exact: true }).waitFor();
  assert.equal(state.writes[0].entry.claude_login_passthrough, true);
  assert.equal(state.writes[0].entry.api_key, undefined);
  assert.ok(state.writes[0].remove.includes("api_key"));

  // Switched off, the field goes and the provider takes a key again.
  await edit.click();
  assert.equal(await login.isChecked(), true);
  await login.uncheck();
  await page.getByLabel("API key", { exact: true }).fill("sk-plain");
  await save.click();
  await until(() => state.writes.length === 2);
  assert.equal(state.writes[1].api_key, "sk-plain");
  assert.equal(state.writes[1].entry.claude_login_passthrough, undefined);
  assert.ok(state.writes[1].remove.includes("claude_login_passthrough"));
});
