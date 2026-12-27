// Run after npm run build. Providers and Models lists and their detail pages
// against an isolated API fixture: production SPA, no gateway.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.CATALOG_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));
const admin = { "catalog:read": "all", "providers:read": "all", "config:write": "all", "reload:write": "all", "analytics:read": "all", "costs:read": "all", "playground:use": "all" };

const providers = [
  { id: "mistral", type: "cloud", region: "eu", protocol: "openai", base_url: "https://api.mistral.ai", has_api_key: true, max_concurrency: null },
  { id: "scaleway", type: "cloud", region: "eu", protocol: "openai", base_url: "https://api.scaleway.ai", has_api_key: true, max_concurrency: 8 },
  { id: "ollama", type: "local", region: "local", protocol: "openai", base_url: "http://localhost:11434", has_api_key: false, max_concurrency: null },
];
const rawProviders = [
  { id: "mistral", type: "cloud", region: "eu", base_url: "https://api.mistral.ai", api_key: "${enc:v1.0badc0de.c2VjcmV0}" },
  { id: "scaleway", type: "cloud", region: "eu", base_url: "https://api.scaleway.ai", api_key: "${SCW_KEY}" },
  { id: "ollama", type: "local", region: "local", base_url: "http://localhost:11434" },
];
const providerModels = [
  { name: "mistral/large", provider: "mistral", upstream_model: "mistral-large-latest", input_price: 2, output_price: 6 },
  { name: "mistral-small", provider: "mistral", upstream_model: "mistral-small-latest", input_price: 0.2, output_price: 0.6 },
  { name: "llama-local", provider: "ollama", upstream_model: "llama3", input_price: 0, output_price: 0 },
];
const entry = (fields) => ({
  description: null, kind: "model", provider: null, region: "eu", protocol: "openai", input_price: null, output_price: null,
  cache_ratio: null, cached_input_price: null, cache_write_price: null, reasoning_output_price: null, context_length: null,
  max_output_tokens: null, capabilities: [], targets: [], routing: null, fallback: null, local_first: null, ...fields,
});
const catalog = [
  entry({ name: "mistral/large", provider: "mistral", input_price: 2, output_price: 6, context_length: 128000, capabilities: ["tools"], cache_ratio: 0.1 }),
  entry({ name: "mistral-small", provider: "mistral", input_price: 0.2, output_price: 0.6, context_length: 32000, capabilities: ["embeddings"] }),
  entry({ name: "llama-local", provider: "ollama", region: "local", input_price: 0, output_price: 0, capabilities: ["vision"] }),
  entry({ name: "smart", kind: "alias", region: null, protocol: null, routing: "balanced", fallback: true,
    local_first: false,
    targets: [{ model: "mistral/large", weight: 1 }, { model: "llama-local", weight: 1 }] }),
];
// The raw alias entry the edit form prefills from — the catalog view is derived,
// so only this one round-trips what a save writes. `session_affinity` is set
// here and nowhere else: the catalog does not carry it, which is exactly why
// the form has to read the stored entry.
const rawAliases = [
  { name: "smart", routing: "balanced", targets: ["mistral/large", "llama-local"],
    policy: { fallback: true, local_first: false, session_affinity: true } },
];
const usage = (key, name, requests, cost) => ({ [key]: name, requests, tokens: requests * 100, tokens_in: 0, tokens_out: 0, cached_tokens: 0,
  cache_write_tokens: 0, reasoning_tokens: 0, cost, avg_latency_ms: 300, avg_ttft_ms: 100 });

async function fixture(t, permissions = admin) {
  const state = { reads: [], writes: [], aliases: structuredClone(rawAliases), revision: 1, reloads: 0 };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    state.reads.push(path + url.search);
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "admin", permissions });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (path === "/admin/api/providers") return json({ providers, models: providerModels });
    if (path === "/admin/api/providers/health") return json({ mistral: { status: "ok", latency_ms: 80 }, scaleway: { status: "auth_error" }, ollama: { status: "unreachable" } });
    if (path === "/admin/api/providers/mistral/models") return json({ status: "ok", latency_ms: 90, models: ["mistral-large-latest", "mistral-medium-latest"] });
    if (path === "/admin/api/model-catalog") return json(catalog);
    if (path === "/admin/reload") {
      state.reloads += 1;
      return json({ status: "reloaded", tenancy_warnings: [] });
    }
    if (path === "/admin/api/config/items/providers") return json({ section: "providers", key_field: "id", writable: true, revision: "1", items: rawProviders });
    if (path === "/admin/api/config/items/aliases") {
      return json({ section: "aliases", key_field: "name", writable: true, revision: String(state.revision), items: state.aliases });
    }
    if (path === "/admin/api/config/items/aliases/smart" && req.method === "PATCH") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      state.writes.push(body);
      if (body.revision !== String(state.revision)) return json({ error: { message: "metadata changed; reload and retry" } }, 409);
      // The server merges `policy` one level deep, like config_api's items_update.
      const target = state.aliases[0];
      for (const [field, value] of Object.entries(body.entry)) {
        if (value && typeof value === "object" && !Array.isArray(value) && target[field]) Object.assign(target[field], value);
        else target[field] = value;
      }
      for (const field of body.remove ?? []) delete target[field];
      state.revision += 1;
      return json({ status: "saved", key: "smart" });
    }
    if (path.startsWith("/admin/api/config/items/")) return json({ writable: true, revision: "1", items: [] });
    if (path === "/admin/api/stats/top/providers") {
      if (!permissions["analytics:read"]) return json({ error: { message: "forbidden" } }, 403);
      return json({ dimension: "providers", items: [usage("provider_id", "mistral", 40, 1.5), usage("provider_id", "scaleway", 90, 0.25)] });
    }
    if (path === "/admin/api/stats/top/models") {
      return json({ dimension: "models", items: [usage("model", "mistral/large", 30, 1.25), usage("model", "mistral-small", 10, 0.25), usage("model", "smart", 5, 0.5)] });
    }
    if (path === "/admin/api/stats/performance") {
      const row = { requests: 40, p95_latency_ms: 420, error_rate: 0.05 };
      return json({ providers: [{ ...row, provider_id: url.searchParams.get("provider") ?? "mistral" }], models: [{ ...row, p95_latency_ms: 610, model: url.searchParams.get("model") ?? "mistral/large" }] });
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
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  return { state, page, goto: (p) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${p}`) };
}

async function screenshot(page, name) {
  if (!process.env.CATALOG_SCREENSHOTS) return;
  await mkdir(process.env.CATALOG_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: resolve(process.env.CATALOG_SCREENSHOTS, `${name}.png`), fullPage: true, animations: "disabled" });
}

// The rows re-render after a URL change: wait for the order, don't sample it once.
async function order(page, expected) {
  const names = () => page.locator("tbody tr td:first-child a").allTextContents();
  for (let i = 0; i < 50 && JSON.stringify(await names()) !== JSON.stringify(expected); i++) {
    await new Promise((done) => setTimeout(done, 50));
  }
  assert.deepEqual(await names(), expected);
}

// A write is a fetch the page does not wait on: poll for it rather than racing.
async function until(predicate) {
  for (let i = 0; i < 100 && !predicate(); i++) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(predicate());
}

test("providers list shows key source, models and usage, sorts, and opens a provider", async (t) => {
  const { page, goto, state } = await fixture(t);
  await goto("providers");
  const row = (id) => page.getByRole("row").filter({ has: page.getByRole("link", { name: id, exact: true }) });
  await row("mistral").getByText("stored (encrypted)", { exact: true }).waitFor();
  await row("scaleway").getByText("reference", { exact: true }).waitFor();
  await row("mistral").getByRole("cell", { name: "2", exact: true }).waitFor(); // two models
  await row("scaleway").getByRole("cell", { name: "90", exact: true }).waitFor(); // requests over 30d
  assert.ok(state.reads.some((r) => r.startsWith("/admin/api/stats/top/providers?") && r.includes("window=30d") && r.includes("limit=100")));
  await screenshot(page, "providers-list");
  const requests = page.getByRole("button", { name: "requests", exact: true });
  await requests.click();
  await requests.click();
  await page.waitForURL(/sort=requests&dir=desc/);
  // ollama has no traffic in a complete result: zero, sorted last.
  await order(page, ["scaleway", "mistral", "ollama"]);

  await row("mistral").getByRole("cell").nth(1).click();
  await page.getByRole("heading", { name: "mistral", exact: true }).waitFor();
  assert.match(page.url(), /\/providers\/mistral$/);
  await page.getByText("420 ms", { exact: true }).waitFor(); // p95
  await page.getByText("5.0 %", { exact: true }).waitFor(); // error rate
  await page.getByRole("link", { name: "Requests →", exact: true }).waitFor();
  await page.getByRole("button", { name: "Check now", exact: true }).click();
  await page.getByText("mistral-medium-latest", { exact: true }).waitFor();
  await screenshot(page, "provider-detail");
  await page.getByRole("link", { name: "mistral/large", exact: true }).click();
  await page.getByRole("heading", { name: "mistral/large", exact: true }).waitFor();
  assert.match(page.url(), /\/models\/mistral%2Flarge$/);
});

test("models list picks columns, sorts by cost, and opens model and alias details", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("models");
  await page.getByRole("link", { name: "smart", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "tokens", exact: true }).count(), 0);
  await page.getByRole("button", { name: "Columns", exact: true }).click();
  await page.getByRole("checkbox", { name: "tokens", exact: true }).check();
  await page.getByRole("button", { name: "tokens", exact: true }).waitFor();
  await page.keyboard.press("Escape");
  const cost = page.getByRole("button", { name: "cost", exact: true });
  await cost.click();
  await cost.click();
  await page.waitForURL(/sort=cost&dir=desc/);
  await order(page, ["mistral/large", "smart", "mistral-small", "llama-local"]);
  await screenshot(page, "models-list");

  // An alias opens its routing view; targets link on.
  await page.getByRole("link", { name: "smart", exact: true }).click();
  await page.getByText("Routing", { exact: true }).waitFor();
  await page.getByRole("cell", { name: "llama-local", exact: true }).waitFor();
  await screenshot(page, "alias-detail");
  await page.getByRole("link", { name: "mistral/large", exact: true }).click();
  await page.getByText("Pricing (per 1M tokens)", { exact: true }).waitFor();
  await page.getByText("mistral-large-latest", { exact: true }).waitFor(); // upstream model
  await page.getByText("610 ms", { exact: true }).waitFor(); // p95
  await page.getByRole("link", { name: "mistral", exact: true }).waitFor(); // provider link
  await page.getByRole("link", { name: "smart", exact: true }).waitFor(); // used by
  await screenshot(page, "model-detail");

  await goto("models/no-such-model");
  await page.getByText("Model “no-such-model” not found.", { exact: true }).waitFor();
});

test("an end user sees the catalog and details without usage, links or edit controls", async (t) => {
  const { page, goto, state } = await fixture(t, { "catalog:read": "all" });
  await goto("models");
  await page.getByRole("link", { name: "mistral-small", exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "requests", exact: true }).count(), 0);
  assert.ok((await page.getByRole("group", { name: "Model type" }).getByRole("button").count()) > 0);
  assert.equal(await page.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  await page.getByRole("link", { name: "mistral-small", exact: true }).click();
  await page.getByText("Pricing (per 1M tokens)", { exact: true }).waitFor();
  assert.ok((await page.getByText("needs analytics:read", { exact: true }).count()) > 0);
  assert.equal(await page.getByRole("link", { name: "Requests →", exact: true }).count(), 0);
  // The provider is plain text without providers:read.
  assert.equal(await page.getByRole("link", { name: "mistral", exact: true }).count(), 0);
  assert.ok(!state.reads.some((r) => r.startsWith("/admin/api/stats/")));
});

test("models and providers summarise the catalog and filter by quick chip", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("models");
  await page.locator(".kpi").getByText("3 models · 1 alias", { exact: true }).waitFor();
  assert.equal(await page.locator(".kpi").getByText("4 of 4 entries", { exact: true }).count(), 0);
  await page.locator(".kpi").getByText("€2.00", { exact: true }).waitFor();
  const typeTabs = page.getByRole("group", { name: "Model type" });
  assert.deepEqual(await typeTabs.getByRole("button").allTextContents(),
    ["All (4)", "Text Generation (2)", "Embeddings (1)", "Image (0)", "Audio (0)", "Video (0)", "Utility (2)"]);
  await typeTabs.getByRole("button", { name: "Embeddings (1)" }).click();
  await page.waitForURL(/type=embeddings/);
  await order(page, ["mistral-small"]);
  await typeTabs.getByRole("button", { name: "Utility (2)" }).click();
  await order(page, ["mistral/large", "smart"]);
  await typeTabs.getByRole("button", { name: "All (4)" }).click();
  const modelChips = page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await modelChips.getByRole("button").allTextContents(),
    ["All (4)", "Models (3)", "Aliases (1)", "No requests in window (1)"]);
  await modelChips.getByRole("button", { name: "No requests in window (1)" }).click();
  await page.waitForURL(/view=unused/);
  await order(page, ["llama-local"]);
  await screenshot(page, "models-quick-filter");

  await goto("providers");
  await page.locator(".kpi").getByText("2 regions · 0 unassigned", { exact: true }).waitFor();
  await page.locator(".kpi").getByText("2 need attention", { exact: true }).waitFor();
  const providerChips = page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await providerChips.getByRole("button").allTextContents(),
    ["All (3)", "Needs attention (2)", "On-prem (1)", "Europe (2)", "Other continents (0)", "Unassigned (0)"]);
  await providerChips.getByRole("button", { name: "Needs attention (2)" }).click();
  await page.waitForURL(/view=problems/);
  // The URL changes before the list re-renders: wait for the healthy one to go.
  await page.getByRole("link", { name: "mistral", exact: true }).waitFor({ state: "detached" });
  await page.getByRole("link", { name: "scaleway", exact: true }).waitFor();
  // A provider without a key says so instead of a dash.
  await page.getByText("no key", { exact: true }).waitFor();
  await screenshot(page, "providers-quick-filter");
});

test("without analytics the models list offers no usage-based filter", async (t) => {
  const { page, goto } = await fixture(t, { "catalog:read": "all" });
  await goto("models?view=unused");
  await page.getByRole("link", { name: "llama-local", exact: true }).waitFor();
  const chips = page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(),
    ["All (4)", "Models (3)", "Aliases (1)"]);
  // The URL's unknown filter reads as "all".
  assert.equal(await chips.getByRole("button", { name: "All (4)" }).getAttribute("aria-pressed"), "true");
});

test("add model form groups identity, policies, collapsible pricing, and capability chips", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("models");
  await page.getByRole("button", { name: "Add model", exact: true }).click();
  await page.getByRole("heading", { name: "Model identity", exact: true }).waitFor();
  await page.getByLabel("Public name", { exact: true }).fill("qwen3.8");
  await page.getByLabel("Upstream model", { exact: true }).fill("qwen3.8");
  // Pricing is folded until a price is set; open it.
  await page.getByText("Pricing (per 1M tokens)", { exact: true }).click();
  await page.getByRole("checkbox", { name: "Subscription (flat rate)", exact: true }).check();
  await page.getByRole("button", { name: "tools", exact: true }).click();
  await page.getByRole("button", { name: "vision", exact: true }).click();
  await page.getByRole("button", { name: "reasoning", exact: true }).click();
  await page.getByText("3 selected", { exact: true }).waitFor();
  await page.getByText("Provider: mistral · 3 capabilities", { exact: true }).waitFor();
  await screenshot(page, "add-model-form");
});

// The alias form carries session_affinity: it prefills from the stored entry
// and writes it back with the other flags.
test("the alias form round-trips session affinity", async (t) => {
  const { page, goto, state } = await fixture(t);
  await goto("models/smart");
  await page.getByText("Routing", { exact: true }).waitFor();

  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const pin = page.getByRole("checkbox", { name: "Session affinity", exact: true });
  await pin.waitFor();
  // Prefilled from the stored entry, not defaulted to off: an edit that
  // rendered it unchecked would silently switch the pin off on save.
  assert.equal(await pin.isChecked(), true);
  await screenshot(page, "alias-form-session-affinity");

  await pin.uncheck();
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  // The save and the publish are two calls: wait for both, not just the first.
  await until(() => state.writes.length === 1 && state.reloads === 1);
  // Written with the other flags, so the one-level-deep server merge keeps them.
  assert.deepEqual(state.writes[0].entry.policy, {
    fallback: true, local_first: false, session_affinity: false,
  });
  assert.deepEqual(state.aliases[0].policy, {
    fallback: true, local_first: false, session_affinity: false,
  });

  // Reopening shows the saved value, so the checkbox never lies about the pin.
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  assert.equal(await page.getByRole("checkbox", { name: "Session affinity", exact: true }).isChecked(), false);
  await page.getByRole("checkbox", { name: "Session affinity", exact: true }).check();
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await until(() => state.writes.length === 2 && state.reloads === 2);
  assert.equal(state.writes[1].entry.policy.session_affinity, true);
  // The revision moved with each save, so the second was never stale.
  assert.deepEqual(state.writes.map((w) => w.revision), ["1", "2"]);
});

// A new alias starts unpinned — the schema default — rather than inheriting
// whatever the previously edited entry had.
test("a new alias offers session affinity unchecked", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("models");
  await page.getByRole("button", { name: "Add alias", exact: true }).click();
  await page.getByLabel("Routing", { exact: false }).first().selectOption("balanced");
  const pin = page.getByRole("checkbox", { name: "Session affinity", exact: true });
  await pin.waitFor();
  assert.equal(await pin.isChecked(), false);
  await page.getByLabel("Routing", { exact: false }).first().selectOption("weighted");
  assert.equal(await pin.count(), 1);
});

// Four strategies, and affinity only where requests are spread: switching an
// affinity alias to priority drops the flag instead of keeping it hidden.
test("the alias form offers four strategies and drops affinity for priority", async (t) => {
  const { page, goto, state } = await fixture(t);
  await goto("models/smart");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const routing = page.getByLabel("Routing", { exact: false }).first();
  assert.deepEqual(await routing.locator("option").allTextContents(), ["Priority", "Balanced", "Weighted", "Decision model"]);
  await routing.selectOption("priority");
  assert.equal(await page.getByRole("checkbox", { name: "Session affinity", exact: true }).count(), 0);
  await screenshot(page, "alias-form-priority");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await until(() => state.writes.length === 1 && state.reloads === 1);
  const { entry, remove } = state.writes[0];
  // Priority is the schema default, so the stored name goes.
  assert.equal(entry.routing, undefined);
  assert.ok(remove.includes("routing"));
  assert.deepEqual(entry.policy, { fallback: true, local_first: false, session_affinity: false });
});

// Routing by a decision model needs a model, two targets and a description of
// each; local first is switched off with it, session affinity stays.
test("the alias form saves decision routing", async (t) => {
  const { page, goto, state } = await fixture(t);
  await goto("models/smart");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Routing", { exact: false }).first().selectOption("decision");
  assert.equal(await page.getByRole("checkbox", { name: "Local first", exact: true }).count(), 0);
  assert.equal(await page.getByRole("checkbox", { name: "Session affinity", exact: true }).isChecked(), true);
  await page.getByText("Keep a conversation on the target first picked for it").waitFor();
  await page.getByRole("textbox", { name: "Requests for target 1", exact: true }).fill("Complex coding");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await page.getByText("At least two targets, each with a model and a description of its requests").waitFor();
  assert.equal(state.writes.length, 0);

  await page.getByRole("textbox", { name: "Requests for target 2", exact: true }).fill("Simple questions");
  await page.getByLabel("Decision model", { exact: false }).last().selectOption("mistral-small");
  await page.getByLabel("Minimum confidence", { exact: false }).fill("0.4");
  await screenshot(page, "alias-form-decision");
  await page.getByRole("button", { name: "Save and apply", exact: true }).click();
  await until(() => state.writes.length === 1 && state.reloads === 1);
  const { entry } = state.writes[0];
  assert.equal(entry.routing, "decision");
  assert.deepEqual(entry.decision, { model: "mistral-small", min_confidence: 0.4 });
  assert.deepEqual(entry.targets, [
    { model: "mistral/large", when: "Complex coding" },
    { model: "llama-local", when: "Simple questions" },
  ]);
  assert.deepEqual(entry.policy, { fallback: true, local_first: false, session_affinity: true });
});
