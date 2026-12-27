// Clicks through the built site's live preview the way a visitor does, on a
// static server that behaves like GitHub Pages. Fails when a page breaks, asks
// for something runtime.js does not answer, or sends anything anywhere.
//
// usage: node check.mjs <site dist dir>      env SITE_BASE (default /)
// Playwright comes from frontend/node_modules (npm ci there first).
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { extname, join, resolve } from "node:path";
const { chromium } = createRequire(new URL("../../../frontend/package.json", import.meta.url))("playwright");

const dist = resolve(process.argv[2]);
const base = process.env.SITE_BASE ?? "/";
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".woff2": "font/woff2", ".mp4": "video/mp4" };
const missing = [];
const server = http.createServer((req, res) => {
  const path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  const file = path.startsWith(base) ? join(dist, path.slice(base.length)) : "";
  const found = file.startsWith(dist) && [file, `${file}.html`, join(file, "index.html")].find((f) => existsSync(f) && statSync(f).isFile());
  if (!found) { missing.push(`${req.method} ${path}`); res.statusCode = 404; return res.end(); }
  res.setHeader("content-type", TYPES[extname(found)] ?? "application/octet-stream");
  res.end(readFileSync(found));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const origin = `http://127.0.0.1:${server.address().port}`;

const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE;
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "en-US" });
context.setDefaultTimeout(15_000);
const problems = [];
await context.route((url) => url.origin !== origin, (route) => { problems.push(`left the site: ${route.request().url()}`); return route.abort(); });
context.on("request", (r) => { if (r.method() !== "GET") problems.push(`sent ${r.method()} ${r.url()}`); });
const watch = (page) => page.on("pageerror", (e) => problems.push(`${page.url()}: ${e.message}`));
const expect = (ok, what) => { if (!ok) problems.push(what); };
const refused = (page) => page.evaluate(() => globalThis.einfachllmPreview.refused.splice(0));
const live = `${origin}${base}live`;

// Every page and every detail page linked from it, opened by its own address.
async function open(page, path) {
  await page.goto(live + path);
  await page.locator("main h1").first().waitFor();
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(250);
  for (const r of await refused(page)) problems.push(`${path}: not answered: ${r}`);
  return page.$$eval("main a[href]", (links) => links.map((a) => a.getAttribute("href")));
}
const PAGES = ["/", "/performance", "/usage", "/requests", "/sessions", "/sessions?tab=agents", "/sessions?tab=registered", "/sessions?tab=tools", "/models", "/providers", "/hardware", "/mcp", "/playground", "/governance", "/orgs", "/users", "/teams", "/keys", "/policies", "/audit", "/compliance", "/setup", "/skills", "/settings", "/config", "/security",
  "/?window=7d&metric=tokens&split=team", "/?window=1h", "/usage?window=7d", "/performance?window=all"];
const details = new Set();
async function each(paths, visit) {
  const queue = [...paths];
  await Promise.all(Array.from({ length: 4 }, async () => {
    const page = await context.newPage(); watch(page);
    while (queue.length) { const path = queue.shift(); await visit(page, path).catch((e) => problems.push(`${path}: ${e.message}`)); }
    await page.close();
  }));
}
await each(PAGES, async (page, path) => {
  for (const href of await open(page, path)) if (href.startsWith(`${base}live/`)) details.add(href.slice(base.length + 4).split("?")[0]);
});
const linked = [...details].filter((p) => p.split("/").length > 2);
expect(linked.length >= 10, `only ${linked.length} detail pages linked`);
await each(linked, open);

// The landing page: launch the console, then use it.
async function visit() {
  const page = await context.newPage(); watch(page);
  await page.goto(origin + base);
  await page.getByRole("button", { name: "Launch the live console" }).click();
  const app = page.frameLocator("iframe[title*='live preview']");
  await app.getByRole("heading", { name: "Dashboard" }).waitFor();
  const go = (name) => app.getByRole("link", { name, exact: true }).click();

  await go("Playground");
  const message = app.getByPlaceholder("Message…", { exact: true });
  await message.fill("Explain rate limiting in two sentences.");
  await message.press("Enter");
  await app.getByText(/HTTP 429|per unit of time|time window/).first().waitFor();
  await app.getByText(/\d+ → \d+ tok/).first().waitFor(); // the end of the stream: leaving earlier cancels the request
  const id = (await app.getByText(/^req [0-9a-f-]{36}$/).first().textContent()).slice(4);
  await go("Requests");
  await app.locator("main h1").waitFor();

  const inFrame = (path, init) => page.frames().find((f) => f.url().includes("/live")).evaluate(async ([p, i]) => { const r = await fetch(p, i); return { status: r.status, body: await r.json() }; }, [path, init]);
  expect((await inFrame(`/admin/api/usage/logs?window=24h&request_id=${id}`)).body.total === 1, `playground request ${id} is not in the request log`);
  const post = (body) => ({ method: "POST", body: JSON.stringify(body) });
  expect((await inFrame("/admin/api/teams", post({ id: "check", org: "muster", name: "Check team" }))).status === 200, "creating a team failed");
  expect((await inFrame("/admin/keys", post({ team_id: "check", user_id: "anna", name: "Check key" }))).body.key?.startsWith("ein_preview-"), "creating a key failed");
  const refusal = await inFrame("/admin/reload", post({}));
  expect(refusal.status === 403 && /live preview/.test(refusal.body.error.message), "an unsupported write is not refused with a message");
  await go("Teams");
  await app.getByText("Check team").first().waitFor();
  await go("Keys");
  await app.getByText("Check key").first().waitFor();
}
await visit().catch((e) => problems.push(`landing page: ${e.message}`));

for (const m of missing) problems.push(`404: ${m}`);
await browser.close();
server.close();
if (problems.length) { console.error([...new Set(problems)].join("\n")); process.exit(1); }
console.log(`live preview: ${PAGES.length + linked.length} pages opened, playground, teams and keys used; nothing left the page`);
