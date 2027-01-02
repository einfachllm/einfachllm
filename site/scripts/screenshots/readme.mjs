// Frames the console screenshots for the clickable demo at the top of the
// README: a window bar, the top 5:3 of the page and the launch button, as on
// the landing page. GitHub runs no script in a README, so each is a picture.
//
// usage: node readme.mjs      reads public/img, writes docs/readme-demo
// Playwright comes from frontend/node_modules (npm ci there first).
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const { chromium } = createRequire(new URL("../../../frontend/package.json", import.meta.url))("playwright");

const IMG = new URL("../../public/img/", import.meta.url);
const OUT = new URL("../../../docs/readme-demo/", import.meta.url);
const PAGES = {
  dashboard: ["Dashboard", "ui-dashboard-en"],
  playground: ["Playground", "ui-playground-en"],
  teams: ["Teams", "ui-admin-teams-en"],
  keys: ["Keys", "ui-admin-keys-en"],
  models: ["Models", "ui-admin-models-en"],
  policies: ["Policies", "ui-admin-policies-en"],
  audit: ["Audit", "ui-admin-audit-en"],
  compliance: ["Compliance", "ui-admin-compliance-en"],
};

mkdirSync(OUT, { recursive: true });
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE;
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const page = await browser.newPage({ viewport: { width: 900, height: 700 }, deviceScaleFactor: 2 });
for (const [name, [label, shot]] of Object.entries(PAGES)) {
  const src = `data:image/png;base64,${readFileSync(new URL(`${shot}.png`, IMG)).toString("base64")}`;
  await page.setContent(`<style>
    body { margin: 0; background: transparent; font: 500 14px Inter, sans-serif; }
    .window { position: relative; width: 880px; box-sizing: border-box; overflow: hidden; border: 1px solid #43484f; border-radius: 16px; background: #1b1d20; color: #fff; }
    .bar { display: flex; align-items: center; gap: 7px; height: 42px; padding: 0 16px; }
    i { width: 10px; height: 10px; border-radius: 50%; background: #5a6068; }
    .bar span { margin-left: 10px; }
    .shot { aspect-ratio: 5 / 3; overflow: hidden; background: linear-gradient(90deg, #eae9e9 14.86%, #f3f2f2 0); }
    img { display: block; width: 100%; }
    .launch { position: absolute; right: 22px; bottom: 22px; padding: 14px 22px; border-radius: 999px; background: #0c0d0f; font-size: 15px; font-weight: 600; }
  </style><div class="window"><div class="bar"><i></i><i></i><i></i><span>einfachllm · ${label}</span></div>
  <div class="shot"><img src="${src}"></div><div class="launch">Launch the live console</div></div>`);
  await page.locator("img").evaluate((img) => img.decode());
  await page.locator(".window").screenshot({ path: fileURLToPath(new URL(`${name}.png`, OUT)), omitBackground: true });
}
await browser.close();
