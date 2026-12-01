// Run after npm run build. The self-service usage page against an isolated
// API fixture: the burn-down owns the row — the linear month forecast was
// removed, and the summary response no longer carries a `forecast` object.
// With USAGE_SCREENSHOTS set, also writes ui-usage-{en,de}.png from this
// fixture to that directory at 1180px wide, deviceScaleFactor 2 — a quick look
// at the layout. The site's images come from site/scripts/screenshots/run.sh,
// which photographs every page against one real demo gateway.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.USAGE_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));

// The demo tenancy the handbook screenshots have always shown.
// The budgets in the overview's row shape: the caller's own member share,
// the team's and the org's windows with their spend.
const window = (period, amount, spend) => ({ period, amount, spend, spent_share: spend / amount,
  remaining: amount - spend, rolling: period === "day", lifetime: period === "lifetime",
  starts_at: period === "calendar_month" ? "2026-11-01T00:00:00Z" : null,
  resets_at: period === "calendar_month" ? "2026-12-01T00:00:00Z" : null });
const budgets = [
  { level: "member", id: "team-1", name: "Produktteam · your share", policy: "budget-50-day",
    source: "default", windows: [window("day", 50, 0.01)] },
  { level: "team", id: "team-1", name: "Produktteam", policy: "budget-200-calendar_month",
    source: "attached", windows: [window("calendar_month", 200, 150)] },
  { level: "org", id: "org-1", name: "Muster AG", policy: "budget-500-lifetime",
    source: "attached", windows: [window("lifetime", 500, 0.01)] },
];
const summary = {
  requests: 44, errors: 0, tokens: 4048, tokens_in: 3200, tokens_out: 848,
  cached_tokens: 0, cache_write_tokens: 0, reasoning_tokens: 0, cost: 0.01,
  tool_calls: 0, avg_latency_ms: 67, avg_ttft_ms: 21, local_savings: 0,
  tokens_local: 0, tokens_cloud: 4048, error_rate: 0,
};
const modelRow = {
  model: "mistral-large", requests: 44, tokens: 4048, tokens_in: 3200,
  tokens_out: 848, cached_tokens: 0, cache_write_tokens: 0, reasoning_tokens: 0, cost: 0.01,
};

async function fixture(t) {
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "alice", role: "member", teams: ["team-1"], permissions: { "costs:read": "own", "keys:read": "own", "catalog:read": "all", "playground:use": "own" } });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR", session_header: "X-EinfachLLM-Session" });
    if (path.startsWith("/admin/api/usage/")) {
      const window = url.searchParams.get("window") ?? "30d";
      if (path === "/admin/api/usage/summary") return json({ scope: "own", window, summary, budgets });
      if (path === "/admin/api/usage/timeseries") return json({ window, bucket: "hour", points: [
        { bucket: "2026-11-10 09:00", requests: 20, tokens: 1800, cost: 0.004, avg_latency_ms: 60, errors: 0, error_rate: 0 },
        { bucket: "2026-11-10 10:00", requests: 24, tokens: 2248, cost: 0.006, avg_latency_ms: 72, errors: 0, error_rate: 0 },
      ] });
      if (path === "/admin/api/usage/models") return json({ window, items: [modelRow] });
      if (path === "/admin/api/usage/sessions") return json({ window, items: [] });
    }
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
  const errors = [];
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  return { browser, page, goto: (p) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${p}`) };
}

async function vignette(browser, port, locale, name) {
  const page = await browser.newPage({ viewport: { width: 1180, height: 520 }, deviceScaleFactor: 2, locale });
  page.setDefaultTimeout(10_000);
  await page.goto(`http://127.0.0.1:${port}/admin/app/usage?window=24h`);
  await page.getByRole("heading", { name: locale === "de-DE" ? "Budget-Verbrauch" : "Budget burn-down", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
  await mkdir(process.env.USAGE_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: resolve(process.env.USAGE_SCREENSHOTS, `${name}.png`), animations: "disabled" });
  await page.close();
}

test("the burn-down owns the row; the month forecast is gone", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("usage");
  await page.getByRole("heading", { name: "My usage", exact: true }).waitFor();
  const burn = page.getByRole("heading", { name: "Budget burn-down", exact: true });
  await burn.waitFor();
  // The name is a bare text node beside the level badge, so match by substring.
  for (const name of ["Produktteam · your share", "Muster AG"])
    await page.getByText(name, { exact: false }).waitFor();
  // Each window with its spend and reset: the team's calendar month at 75%.
  const team = page.getByTestId("usage-budget").filter({ hasText: "budget-200-calendar_month" });
  await team.getByText("€150.00 of €200.00 (75%)", { exact: true }).waitFor();
  await page.getByTestId("usage-budget").filter({ hasText: "budget-50-day" }).getByText(/rolling/).waitFor();
  // The removed card and every string it owned stay gone.
  for (const gone of ["This-month forecast", "Spent this month", "Projected month total", "Linear projection"])
    assert.equal(await page.getByText(gone, { exact: false }).count(), 0, gone);
  // Full content width, like the trend card below — not half of a two-card row.
  const trend = page.getByRole("heading", { name: "Spend trend", exact: true });
  await trend.waitFor();
  const a = await burn.boundingBox();
  const b = await trend.boundingBox();
  assert.ok(Math.abs(a.width - b.width) < 2, `burn-down ${a.width}px vs trend ${b.width}px`);
});

test("the trend names its bucket in the page's language", async (t) => {
  const { browser, page, goto } = await fixture(t);
  await goto("usage?window=24h");
  await page.getByText("Cost per hour", { exact: false }).waitFor();
  const de = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "de-DE" });
  t.after(() => de.close());
  await de.goto(page.url());
  await de.getByText("Kosten pro Stunde", { exact: false }).waitFor();
  assert.equal(await de.getByText("pro hour", { exact: false }).count(), 0);
});

test("handbook vignettes in both languages", async (t) => {
  const { browser, page, goto } = await fixture(t);
  await goto("usage?window=24h");
  await page.getByRole("heading", { name: "Budget burn-down", exact: true }).waitFor();
  if (!process.env.USAGE_SCREENSHOTS) return;
  const port = new URL(page.url()).port;
  await vignette(browser, port, "en-US", "ui-usage-en");
  await vignette(browser, port, "de-DE", "ui-usage-de");
});
