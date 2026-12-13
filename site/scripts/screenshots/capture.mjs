// Takes site/public/img/ui-*.png from the running demo gateway (run.sh).
//
// usage: node capture.mjs <out dir> <base url> <ein_ key> <password> [de|en]
// Playwright comes from frontend/node_modules (npm ci there first).
import { createRequire } from "node:module";
const require = createRequire(new URL("../../../frontend/package.json", import.meta.url));
const { chromium } = require("playwright");
const [out, origin, key, password, only] = process.argv.slice(2);
const BASE = `${origin}/admin/app`;
// The master key (run.sh exports it): signs in as the operator for the admin pages.
const master = process.env.SCREENSHOT_MASTER_KEY;
// [file-name part, SPA path] of each operator page photographed.
const ADMIN_PAGES = [
  ["teams", "/teams"], ["keys", "/keys"], ["models", "/models"],
  ["policies", "/policies"], ["audit", "/audit"], ["compliance", "/compliance"],
];
const L = {
  de: { locale: "de-DE", signIn: "Anmelden", keyLabel: "API-Schlüssel (ein_…)", master: "Master-Key", load: "Laden", add: "Weiteres Modell vergleichen",
        budget: "Budget-Verbrauch", byModel: "Nach Modell", trend: "Nutzungstrend", localCloud: "Lokale vs. Cloud-Tokens", prompt: "Erklär mir Rate-Limiting in zwei Sätzen." },
  en: { locale: "en-US", signIn: "Sign in", keyLabel: "API key (ein_…)", master: "Master key", load: "Load", add: "Compare another model",
        budget: "Budget burn-down", byModel: "By model", trend: "Usage trend", localCloud: "Local vs. cloud tokens", prompt: "Explain rate limiting in two sentences." },
};
const settle = async (pg) => { await pg.waitForLoadState("networkidle"); await pg.evaluate(() => document.fonts.ready); await pg.waitForTimeout(400); };

const b = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {});
const errors = [];
// The site is English only; pass `de` to photograph the console in German.
for (const lang of only ? [only] : ["en"]) {
  const t = L[lang];
  // Sign-in page, signed out.
  const anon = await b.newContext({ viewport: { width: 1180, height: 800 }, deviceScaleFactor: 2, locale: t.locale, reducedMotion: "reduce" });
  let pg = await anon.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
  await pg.goto(BASE + "/"); await pg.getByRole("button", { name: t.signIn }).waitFor(); await settle(pg);
  await pg.screenshot({ path: `${out}/ui-login-${lang}.png`, animations: "disabled" });
  await anon.close();
  // Dashboard, signed in as the org admin: every team, the last 24 hours
  // against the 24 before. Wide enough (xl) for the six KPI tiles in one row.
  const adm = await b.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2, locale: t.locale, reducedMotion: "reduce" });
  pg = await adm.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
  await pg.goto(BASE + "/");
  await pg.fill("#login-username", "mara"); await pg.fill("#login-password", password);
  await pg.getByRole("button", { name: t.signIn }).click(); await settle(pg);
  // Tokens split by model: every model shows, local ones included (they cost
  // nothing, so a cost split would hide them).
  await pg.goto(BASE + "/?window=24h&metric=tokens&split=model");
  await pg.getByRole("heading", { name: t.trend, exact: true }).waitFor(); await settle(pg);
  await pg.waitForTimeout(1500); await settle(pg);
  // Down to the end of the row under the trend chart, plus a margin.
  const row = pg.getByRole("heading", { name: t.localCloud, exact: true }).locator("xpath=../..");
  const end = Math.ceil((await row.boundingBox()).y + (await row.boundingBox()).height) + 14;
  await pg.setViewportSize({ width: 1440, height: Math.max(end, 1000) }); await settle(pg);
  await pg.screenshot({ path: `${out}/ui-dashboard-${lang}.png`, animations: "disabled", clip: { x: 0, y: 0, width: 1440, height: end } });
  console.log(lang, "dashboard height", end);
  await adm.close();
  // Signed in as the demo member.
  const ctx = await b.newContext({ viewport: { width: 1180, height: 520 }, deviceScaleFactor: 2, locale: t.locale, reducedMotion: "reduce" });
  pg = await ctx.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
  await pg.goto(BASE + "/");
  await pg.fill("#login-username", "anna"); await pg.fill("#login-password", password);
  await pg.getByRole("button", { name: t.signIn }).click(); await settle(pg);
  await pg.goto(BASE + "/usage?window=24h");
  await pg.getByRole("heading", { name: t.budget, exact: true }).waitFor(); await settle(pg);
  await pg.screenshot({ path: `${out}/ui-usage-${lang}.png`, animations: "disabled" });
  await pg.setViewportSize({ width: 1180, height: 1500 });
  const card = pg.getByRole("heading", { name: t.byModel, exact: true }).locator("xpath=..");
  await card.waitFor(); await settle(pg);
  await card.screenshot({ path: `${out}/ui-usage-models-${lang}.png`, animations: "disabled" });
  // Playground: two models answer the same prompt.
  await pg.setViewportSize({ width: 1180, height: 900 });
  await pg.goto(BASE + "/playground"); await settle(pg);
  await pg.getByLabel(t.keyLabel).fill(key);
  await pg.getByRole("button", { name: t.load, exact: true }).click();
  await pg.getByRole("button", { name: t.add }).click();
  const selects = pg.locator("main select").filter({ has: pg.locator("option", { hasText: "lokal-gemma" }) });
  await selects.nth(1).selectOption("lokal-gemma");
  await pg.getByPlaceholder(lang === "de" ? "Nachricht…" : "Message…", { exact: true }).fill(t.prompt);
  await pg.getByPlaceholder(lang === "de" ? "Nachricht…" : "Message…", { exact: true }).press("Enter");
  await pg.waitForTimeout(3000); await settle(pg);
  await pg.setViewportSize({ width: 1180, height: 1100 });
  await pg.evaluate(() => window.scrollTo(0, 0)); await pg.waitForTimeout(300);
  // Down to the end of the longer answer with its metrics, plus a margin.
  const ids = pg.getByText(/^(Anfrage|req) [0-9a-f-]{36}$/);
  await ids.nth(1).waitFor();
  const boxes = await ids.evaluateAll((els) => els.map((e) => e.getBoundingClientRect().bottom));
  if (boxes.length !== 2) throw new Error("expected two answers, got " + boxes.length);
  const bottom = Math.ceil(Math.max(...boxes)) + 28;
  await pg.screenshot({ path: `${out}/ui-playground-${lang}.png`, animations: "disabled", clip: { x: 0, y: 0, width: 1180, height: bottom } });
  console.log(lang, "playground height", bottom);
  await ctx.close();
  // Signed in with the master key: the operator's pages, one image each.
  if (master) {
    const op = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, locale: t.locale, reducedMotion: "reduce" });
    pg = await op.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
    await pg.goto(BASE + "/");
    await pg.getByRole("button", { name: t.master, exact: true }).click();
    await pg.fill("#login-master", master);
    await pg.getByRole("button", { name: t.signIn }).click(); await settle(pg);
    for (const [name, path] of ADMIN_PAGES) {
      await pg.setViewportSize({ width: 1440, height: 900 });
      await pg.goto(BASE + path); await pg.locator("main h1").waitFor(); await settle(pg);
      await pg.waitForTimeout(800); await settle(pg);
      // Down to the end of the page content plus a margin, 560..1400 px: a
      // short table is not followed by an empty page.
      await pg.setViewportSize({ width: 1440, height: 1400 }); await settle(pg);
      const end = await pg.evaluate(() => Math.ceil(Math.max(
        ...[...document.querySelectorAll("main *")].map((e) => e.getBoundingClientRect().bottom))));
      const height = Math.min(Math.max(end + 32, 560), 1400);
      await pg.screenshot({ path: `${out}/ui-admin-${name}-${lang}.png`, animations: "disabled", clip: { x: 0, y: 0, width: 1440, height } });
      console.log(lang, "admin", name, "height", height);
    }
    await op.close();
  }
}
await b.close();
if (errors.length) throw new Error("page errors: " + errors.join("; "));
