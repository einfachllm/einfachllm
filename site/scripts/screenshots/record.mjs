// Records the product walkthrough video (site/public/video/) from the running
// demo gateway (run.sh with RECORD_VIDEO=1): an animated intro on the problem
// an AI & agent gateway solves, then a tour of the real console on the demo
// data run.sh seeded. Captions, chapter bar, cursor, zoom and highlight ring
// are drawn into the page for the recording only.
//
// usage: node record.mjs <out dir> <base url> <ein_ key> <password>
// Writes <out>/walkthrough-*.webm per scene; run.sh joins and encodes them.
// Playwright comes from frontend/node_modules (npm ci there first).
import { createRequire } from "node:module";
const require = createRequire(new URL("../../../frontend/package.json", import.meta.url));
const { chromium } = require("playwright");
const [out, origin, key] = process.argv.slice(2);
const BASE = `${origin}/admin/app`;
const master = process.env.SCREENSHOT_MASTER_KEY;
if (!master) throw new Error("record.mjs needs SCREENSHOT_MASTER_KEY");
const W = 1440, H = 900;
const CHAPTERS = ["Dashboard", "Playground", "Teams & keys", "Models", "Policies", "Audit", "Compliance"];

// Drawn into every page: cursor, caption, chapter bar, highlight ring, and a
// zoom on the SPA root (#root), so the overlays themselves never scale.
const OVERLAY = (chapters) => {
  const css = `
    #__cur{position:fixed;z-index:2147483647;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;
      background:rgba(255,255,255,.55);border:2px solid #111;box-shadow:0 1px 6px rgba(0,0,0,.35);pointer-events:none;
      transition:transform .12s;left:-40px;top:-40px}
    #__cur.down{transform:scale(.65);background:rgba(14,165,233,.7)}
    #__cur::after{content:"";position:absolute;inset:-12px;border-radius:50%;border:3px solid rgba(14,165,233,.8);opacity:0}
    #__cur.down::after{animation:__ripple .5s ease-out}
    @keyframes __ripple{from{opacity:1;transform:scale(.4)}to{opacity:0;transform:scale(1.6)}}
    #__cap{position:fixed;z-index:2147483646;left:50%;bottom:30px;transform:translateX(-50%) translateY(24px);max-width:1150px;
      padding:14px 28px;border-radius:14px;background:rgba(15,23,42,.94);color:#fff;font:600 22px/1.35 Inter,system-ui,sans-serif;
      box-shadow:0 12px 34px rgba(0,0,0,.32);opacity:0;transition:opacity .3s,transform .4s cubic-bezier(.2,.9,.3,1.2);pointer-events:none;text-align:center;
      border-left:5px solid #0ea5e9}
    #__cap.on{opacity:1;transform:translateX(-50%)}
    #__cap small{display:block;font-weight:400;font-size:16px;color:#cbd5e1;margin-top:3px}
    #__bar{position:fixed;z-index:2147483646;top:0;left:0;right:0;height:34px;display:flex;gap:2px;background:rgba(15,23,42,.94);
      font:600 12px/34px Inter,system-ui,sans-serif;letter-spacing:.06em;text-transform:uppercase;pointer-events:none;
      transform:translateY(-100%);transition:transform .4s}
    #__bar.on{transform:none}
    #__bar div{flex:1;text-align:center;color:#64748b;position:relative}
    #__bar div.done{color:#94a3b8}
    #__bar div.cur{color:#fff}
    #__bar div.cur::after{content:"";position:absolute;left:0;right:0;bottom:0;height:3px;background:#0ea5e9}
    #__ring{position:fixed;z-index:2147483645;border:3px solid #0ea5e9;border-radius:12px;pointer-events:none;opacity:0;
      box-shadow:0 0 0 9999px rgba(15,23,42,.28),0 0 24px rgba(14,165,233,.6);transition:all .45s cubic-bezier(.2,.8,.2,1)}
    #__ring.on{opacity:1}
    #root{transition:transform .8s cubic-bezier(.4,0,.2,1)}
    body.__fade #root{animation:__in .45s ease-out}
    @keyframes __in{from{opacity:0;transform:translateY(14px)}to{opacity:1}}`;
  const boot = () => {
    if (document.getElementById("__cur") || !document.body) return;
    const s = document.createElement("style"); s.textContent = css; document.head.appendChild(s);
    for (const id of ["__cur", "__cap", "__bar", "__ring"]) { const d = document.createElement("div"); d.id = id; document.body.appendChild(d); }
    const bar = document.getElementById("__bar");
    for (const c of chapters) { const d = document.createElement("div"); d.textContent = c; bar.appendChild(d); }
  };
  const $ = (id) => { boot(); return document.getElementById(id); };
  addEventListener("mousemove", (e) => { const c = document.getElementById("__cur"); if (c) { c.style.left = e.clientX + "px"; c.style.top = e.clientY + "px"; } }, true);
  addEventListener("mousedown", () => { const c = document.getElementById("__cur"); if (c) { c.classList.remove("down"); void c.offsetWidth; c.classList.add("down"); } }, true);
  addEventListener("mouseup", () => setTimeout(() => document.getElementById("__cur")?.classList.remove("down"), 350), true);
  window.__cap = (title, sub) => {
    const c = $("__cap");
    if (!title) { c.classList.remove("on"); return; }
    c.classList.remove("on"); void c.offsetWidth;
    c.innerHTML = ""; c.append(title);
    if (sub) { const sm = document.createElement("small"); sm.textContent = sub; c.append(sm); }
    c.classList.add("on");
  };
  window.__chapter = (i) => {
    const bar = $("__bar"); bar.classList.toggle("on", i >= 0);
    [...bar.children].forEach((d, j) => { d.className = j < i ? "done" : j === i ? "cur" : ""; });
  };
  window.__ring = (r) => {
    const g = $("__ring");
    if (!r) { g.classList.remove("on"); return; }
    Object.assign(g.style, { left: r.x - 8 + "px", top: r.y - 8 + "px", width: r.width + 16 + "px", height: r.height + 16 + "px" });
    g.classList.add("on");
  };
  window.__zoom = (k, x, y) => {
    const root = document.getElementById("root"); if (!root) return;
    root.style.transformOrigin = `${x}px ${y}px`; root.style.transform = k === 1 ? "" : `scale(${k})`;
  };
  window.__fade = () => { document.body.classList.remove("__fade"); void document.body.offsetWidth; document.body.classList.add("__fade"); };
  if (document.body) boot(); else addEventListener("DOMContentLoaded", boot);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const settle = async (pg) => { await pg.waitForLoadState("networkidle"); await pg.evaluate(() => document.fonts.ready); await sleep(200); };
const ev = async (pg, fn, arg) => { await pg.waitForFunction(() => typeof window.__cap === "function"); return pg.evaluate(fn, arg); };
const cap = async (pg, title, sub, hold = 0) => { await ev(pg, ([a, b]) => window.__cap(a, b), [title, sub]); if (hold) await sleep(hold); };
const chapter = (pg, i) => ev(pg, (j) => window.__chapter(j), i);
const unring = (pg) => ev(pg, () => window.__ring(null));
async function ring(pg, loc, hold = 0) {
  const r = await loc.first().boundingBox();
  await ev(pg, (b) => window.__ring(b), r); if (hold) await sleep(hold);
}
// Zoom the SPA in on a locator's centre (k = scale), or back out with k = 1.
async function zoom(pg, loc, k) {
  if (k === 1) { await ev(pg, () => window.__zoom(1, 0, 0)); await sleep(850); return; }
  const b = await loc.first().boundingBox();
  await ev(pg, ([s, x, y]) => window.__zoom(s, x, y), [k, b.x + b.width / 2, b.y + b.height / 2]); await sleep(850);
}
async function moveTo(pg, loc) {
  await loc.scrollIntoViewIfNeeded();
  const b = await loc.boundingBox();
  await pg.mouse.move(b.x + Math.min(b.width / 2, 50), b.y + b.height / 2, { steps: 14 }); await sleep(120);
}
async function click(pg, loc) { await moveTo(pg, loc); await pg.mouse.down(); await sleep(70); await pg.mouse.up(); await sleep(220); }
async function scroll(pg, dy, ms = 1200) {
  const steps = Math.max(1, Math.round(ms / 30));
  for (let i = 0; i < steps; i++) { await pg.mouse.wheel(0, dy / steps); await sleep(30); }
}
// Navigate by the SPA's own sidebar link, with a quick fade-in of the new page.
async function nav(pg, path) {
  await unring(pg);
  const link = pg.locator(`a[href="/admin/app${path}"]:visible`).first();
  if (await link.count()) await click(pg, link); else await pg.goto(BASE + path);
  await pg.locator("main h1").first().waitFor(); await ev(pg, () => window.__fade());
  await settle(pg); await pg.evaluate(() => window.scrollTo(0, 0));
}

const b = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {});
const errors = [];
let scene = 0;
async function context() {
  const ctx = await b.newContext({
    viewport: { width: W, height: H }, deviceScaleFactor: 1, locale: "en-US",
    recordVideo: { dir: out, size: { width: W, height: H } },
    // The console's CSP refuses the overlay's injected <style>; recording only.
    bypassCSP: true,
  });
  await ctx.addInitScript(OVERLAY, CHAPTERS);
  const pg = await ctx.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
  return { ctx, pg };
}
async function finish({ ctx, pg }) {
  const v = pg.video(); await ctx.close();
  await v.saveAs(`${out}/walkthrough-${String(++scene).padStart(2, "0")}.webm`); await v.delete();
}

// ── Intro: what an AI & agent gateway is, and the problem it solves ───────────
// Self-contained motion graphic; the claims are the README's "Is it for you?".
const INTRO = `<!doctype html><html><head><style>
  *{box-sizing:border-box}
  body{margin:0;width:${W}px;height:${H}px;overflow:hidden;background:radial-gradient(ellipse at 50% 30%,#1e3a8a,#0b1020 70%);
    color:#fff;font-family:Inter,system-ui,sans-serif}
  .slide{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;opacity:0;
    transition:opacity .6s,transform .8s cubic-bezier(.2,.8,.2,1);transform:scale(1.04);text-align:center}
  .slide.on{opacity:1;transform:none}
  .k{font-size:17px;letter-spacing:.28em;text-transform:uppercase;color:#7dd3fc;font-weight:600;margin-bottom:18px}
  h1{font-size:92px;margin:0;font-weight:800;letter-spacing:-.03em}
  h2{font-size:50px;margin:0 0 10px;font-weight:800;letter-spacing:-.02em}
  p.t{font-size:28px;color:#cbd5e1;margin:16px 0 0;max-width:1000px;line-height:1.4}
  .grad{background:linear-gradient(90deg,#38bdf8,#a78bfa);-webkit-background-clip:text;color:transparent}
  #map{position:absolute;inset:0}
  .node{position:absolute;width:230px;padding:13px 16px;border-radius:12px;background:rgba(30,41,59,.92);border:1px solid #334155;
    font-size:18px;font-weight:600;text-align:center;opacity:0;transform:translateY(10px);transition:all .45s}
  .node.on{opacity:1;transform:none}
  .node small{display:block;font-weight:400;font-size:13px;color:#94a3b8}
  .l{left:90px}.r{right:90px}
  svg{position:absolute;inset:0}
  path{fill:none;stroke-width:2.5;stroke-dasharray:1400;stroke-dashoffset:1400;transition:stroke-dashoffset 1s ease-out,opacity .5s}
  path.on{stroke-dashoffset:0}
  path.mess{stroke:#f87171;opacity:.55}
  path.ok{stroke:#38bdf8}
  path.gone{opacity:0}
  .pain{position:absolute;padding:10px 16px;border-radius:10px;background:#7f1d1d;border:1px solid #f87171;font-size:19px;font-weight:600;
    box-shadow:0 10px 30px rgba(0,0,0,.4);opacity:0;transform:scale(.6);transition:all .35s cubic-bezier(.2,.9,.3,1.4)}
  .pain.on{opacity:1;transform:none}
  .pain.gone{opacity:0;transform:scale(.8)}
  #door{position:absolute;left:520px;top:200px;width:400px;height:520px;border-radius:22px;padding:22px 26px;
    background:linear-gradient(180deg,#0c4a6e,#0f172a);border:2px solid #38bdf8;box-shadow:0 0 60px rgba(56,189,248,.35);
    opacity:0;transform:scale(.85);transition:all .6s cubic-bezier(.2,.9,.3,1.2)}
  #door.on{opacity:1;transform:none}
  #door .n{font-size:34px;font-weight:800;text-align:center}
  #door .s{font-size:14px;color:#7dd3fc;text-align:center;letter-spacing:.16em;text-transform:uppercase;margin:4px 0 14px}
  .chk{display:flex;align-items:center;gap:12px;font-size:19px;padding:7px 10px;border-radius:9px;color:#64748b;transition:all .3s}
  .chk i{width:24px;height:24px;border-radius:50%;border:2px solid #475569;display:inline-flex;align-items:center;justify-content:center;font-style:normal;font-size:14px}
  .chk.on{color:#fff;background:rgba(56,189,248,.12)}
  .chk.on i{background:#22c55e;border-color:#22c55e}
  .chk.on i::before{content:"✓"}
  #head{position:absolute;top:58px;left:0;right:0;text-align:center;opacity:0;transition:opacity .5s}
  #head.on{opacity:1}
  #head h2{font-size:44px}
  #head p{font-size:22px;color:#cbd5e1;margin:6px 0 0}
</style></head><body>
<section class="slide" id="s1"><div class="k">AI &amp; Agent Gateway</div><h1>einfach<span class="grad">llm</span></h1>
  <p class="t">One front door for all of your company's AI traffic — apps, agents and Claude Code.</p></section>
<section class="slide" id="s2"><div class="k">Six months into AI, every company looks like this</div>
  <h2>Every team ships AI.<br>Nobody controls it.</h2></section>
<div id="map">
  <div id="head"><h2 id="ht"></h2><p id="hp"></p></div>
  <svg id="svg" width="${W}" height="${H}"></svg>
  <div class="node l" style="top:215px">Product app<small>OpenAI SDK</small></div>
  <div class="node l" style="top:315px">Support bot<small>chat assistant</small></div>
  <div class="node l" style="top:415px">Claude Code<small>developers</small></div>
  <div class="node l" style="top:515px">AI agents<small>MCP · A2A</small></div>
  <div class="node l" style="top:615px">Scripts &amp; CI<small>batch jobs</small></div>
  <div class="node r" style="top:215px">OpenAI<small>US cloud</small></div>
  <div class="node r" style="top:315px">Anthropic<small>US cloud</small></div>
  <div class="node r" style="top:415px">Mistral<small>EU cloud</small></div>
  <div class="node r" style="top:515px">Local LLM<small>Ollama · vLLM</small></div>
  <div class="node r" style="top:615px">MCP tools<small>GitHub · DBs · APIs</small></div>
  <div class="pain" style="left:470px;top:205px">🔑 Provider keys in .env files &amp; laptops</div>
  <div class="pain" style="left:560px;top:300px">💸 Surprise bill — which team?</div>
  <div class="pain" style="left:450px;top:395px">🇪🇺 Does data leave the EU? No proof.</div>
  <div class="pain" style="left:540px;top:490px">🚪 Ex-employee's key still works</div>
  <div class="pain" style="left:470px;top:585px">🤖 Agents call tools — no audit trail</div>
  <div id="door"><div class="n">einfach<span class="grad">llm</span></div><div class="s">one door · your server</div>
    <div class="chk"><i></i>Keys, SSO &amp; SCIM</div>
    <div class="chk"><i></i>Who may use which model</div>
    <div class="chk"><i></i>EU region ceiling</div>
    <div class="chk"><i></i>Rate limits</div>
    <div class="chk"><i></i>Budgets per team &amp; key</div>
    <div class="chk"><i></i>Guardrails &amp; PII redaction</div>
    <div class="chk"><i></i>Routing &amp; fallback</div>
    <div class="chk"><i></i>Tamper-evident audit</div>
  </div>
</div>
<section class="slide" id="s4"><div class="k">Self-hosted · EU-sovereign · no telemetry · open source</div>
  <h2>Apps change two settings:<br><span class="grad">base URL and key.</span></h2>
  <p class="t">Everything else happens in the gateway. Here it is — live.</p></section>
<script>
const $ = (q) => document.querySelector(q), $$ = (q) => [...document.querySelectorAll(q)];
const svg = $("#svg"), L = 320, R = ${W} - 320, ys = [237, 337, 437, 537, 637];
function line(x1, y1, x2, y2, cls) {
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  const m = (x1 + x2) / 2; p.setAttribute("d", \`M\${x1} \${y1} C\${m} \${y1} \${m} \${y2} \${x2} \${y2}\`);
  p.setAttribute("class", cls); svg.appendChild(p); return p;
}
window.step = (n) => ({
  s1: () => $("#s1").classList.add("on"),
  s2: () => { $("#s1").classList.remove("on"); $("#s2").classList.add("on"); },
  nodes: () => { $("#s2").classList.remove("on"); $("#ht").textContent = "Without a gateway"; $("#hp").textContent = "Every app talks to every provider — with its own key.";
    $("#head").classList.add("on"); $$(".node").forEach((e, i) => setTimeout(() => e.classList.add("on"), i * 60)); },
  mess: () => { const pairs = [[0,0],[0,2],[1,1],[1,0],[2,1],[2,0],[3,4],[3,1],[3,3],[4,0],[4,2],[0,4],[2,4]];
    pairs.forEach(([a, b], i) => { const p = line(L, ys[a], R, ys[b], "mess"); setTimeout(() => p.classList.add("on"), 40 + i * 70); }); },
  pain: (i) => $$(".pain")[i].classList.add("on"),
  fix: () => { $$(".pain").forEach((e) => e.classList.add("gone")); $$("path.mess").forEach((e) => e.classList.add("gone"));
    $("#ht").innerHTML = 'With an <span class="grad">AI &amp; agent gateway</span>'; $("#hp").textContent = "Every request through one door you run — provider keys never leave it.";
    setTimeout(() => { $("#door").classList.add("on");
      ys.forEach((y, i) => { const a = line(L, y, 520, 460, "ok"), b = line(920, 460, R, y, "ok");
        setTimeout(() => a.classList.add("on"), 300 + i * 90); setTimeout(() => b.classList.add("on"), 800 + i * 90); }); }, 500); },
  chk: (i) => $$(".chk")[i].classList.add("on"),
  s4: () => { $("#map").style.transition = "opacity .5s"; $("#map").style.opacity = 0; $("#s4").classList.add("on"); },
}[n]);
</script></body></html>`;

{
  const s = await context(); const pg = s.pg;
  await pg.setContent(INTRO);
  const step = async (n, arg, ms) => { await pg.evaluate(([a, b]) => window.step(a)(b), [n, arg]); await sleep(ms); };
  await step("s1", null, 3800);
  await step("s2", null, 2800);
  await step("nodes", null, 1300);
  await step("mess", null, 1500);
  for (let i = 0; i < 5; i++) await step("pain", i, 1150);
  await sleep(900);
  await step("fix", null, 2200);
  for (let i = 0; i < 8; i++) await step("chk", i, 380);
  await sleep(1700);
  await step("s4", null, 3600);
  await finish(s);
}

// ── The console, live ─────────────────────────────────────────────────────────
{
  const s = await context(); const pg = s.pg;
  await pg.goto(BASE + "/"); await settle(pg);
  await cap(pg, "The console — on the gateway itself", "Signed in as the operator of the demo company Muster AG: 4 teams, 2 days of traffic");
  await click(pg, pg.getByRole("button", { name: "Master key", exact: true }));
  await pg.locator("#login-master").pressSequentially(master.slice(0, 24), { delay: 12 });
  await pg.fill("#login-master", master);
  await click(pg, pg.getByRole("button", { name: "Sign in" }));
  await pg.goto(BASE + "/?window=24h&metric=cost&split=model");
  await pg.getByRole("heading", { name: "Usage trend", exact: true }).waitFor(); await settle(pg);

  // Dashboard
  await chapter(pg, 0);
  await cap(pg, "Every team's AI traffic at a glance", "Requests, cost, latency and tokens — against the previous day");
  // The KPI tiles: the grid in main that holds the "Requests" tile (not the sidebar link).
  const kpis = pg.locator("main").getByText("Requests", { exact: true }).first().locator("xpath=ancestor::div[contains(@class,'grid')][1]");
  await zoom(pg, kpis, 1.45); await ring(pg, kpis, 1600); await unring(pg); await zoom(pg, kpis, 1);
  const trend = pg.getByRole("heading", { name: "Usage trend", exact: true }).locator("xpath=../..");
  await trend.scrollIntoViewIfNeeded(); await sleep(300);
  await cap(pg, "Slice it any way: cost, requests, tokens", "By model, by provider, by team");
  for (const name of ["Requests", "Tokens"]) { await click(pg, trend.getByRole("button", { name, exact: true })); await sleep(650); }
  for (const name of ["Team", "Provider"]) { await click(pg, trend.getByRole("button", { name, exact: true })); await sleep(650); }
  await click(pg, trend.getByRole("button", { name: "Model", exact: true })); await sleep(400);
  const lc = pg.getByRole("heading", { name: "Local vs. cloud tokens", exact: true }).locator("xpath=..");
  await scroll(pg, 360, 700);
  await ring(pg, lc); await cap(pg, "How much already runs on-prem", "Local models cost nothing per token — and data never leaves the building", 2200);

  // Playground
  await nav(pg, "/playground"); await chapter(pg, 1);
  await cap(pg, "Try models side by side", "Same prompt, EU-cloud Mistral vs. a local Gemma — streamed through the gateway");
  await pg.getByLabel("API key (ein_…)").fill(key);
  await click(pg, pg.getByRole("button", { name: "Load", exact: true }));
  await click(pg, pg.getByRole("button", { name: "Compare another model" }));
  const selects = pg.locator("main select").filter({ has: pg.locator("option", { hasText: "lokal-gemma" }) });
  await moveTo(pg, selects.nth(1)); await selects.nth(1).selectOption("lokal-gemma"); await sleep(250);
  const box = pg.getByPlaceholder("Message…", { exact: true });
  await click(pg, box); await box.pressSequentially("Explain rate limiting in two sentences.", { delay: 22 }); await box.press("Enter");
  const ids = pg.getByText(/^req [0-9a-f-]{36}$/);
  await ids.nth(1).waitFor({ timeout: 20000 }); await sleep(300);
  const answers = ids.nth(0).locator("xpath=ancestor::div[.//*[text()='Assistant']][1]");
  await zoom(pg, answers, 1.3);
  await cap(pg, "Every answer metered", "Latency, time to first token, tokens and cost per request — prompts are not logged", 2200);
  await zoom(pg, answers, 1);

  // Teams & keys
  await nav(pg, "/teams"); await chapter(pg, 2);
  await cap(pg, "Organization → team → member → key", "Each team: its use case, EU AI Act risk class and spend against its budget");
  const teams = pg.locator("main table").first();
  await zoom(pg, teams, 1.3); await ring(pg, teams, 1800); await unring(pg); await zoom(pg, teams, 1);
  await nav(pg, "/keys");
  await cap(pg, "Keys per team or user — no provider keys handed out", "Hashed at rest · rotate or revoke in one click · access ends when someone leaves");
  const keys = pg.locator("main table").first();
  await ring(pg, keys, 1200);
  await ring(pg, keys.getByRole("button", { name: "Revoke" }).first().or(keys.getByText("Revoke").first()), 1500);

  // Models & providers
  await nav(pg, "/providers"); await chapter(pg, 3);
  await cap(pg, "Local, EU cloud, anything OpenAI- or Anthropic-compatible", "Every provider has a region — traffic only goes where the org allows");
  const reg = pg.locator("main table").first();
  await zoom(pg, reg, 1.4); await sleep(1500); await zoom(pg, reg, 1);
  await nav(pg, "/models");
  await cap(pg, "The model catalog — with prices and traffic", "Add a model or alias and publish: no restart, no code change in any app");
  await ring(pg, pg.locator("main table").first(), 2000);

  // Policies
  await nav(pg, "/policies"); await chapter(pg, 4);
  await cap(pg, "Named, versioned policies", "Rate limits, budgets, tool access and caching — attached to org, team or user");
  await click(pg, pg.getByText("budget-200-month", { exact: true }).first()); await settle(pg); await sleep(500);
  await cap(pg, "Budgets are reserved before the upstream call", "Over budget? The request is refused — the bill never surprises you", 2200);
  await scroll(pg, 300, 700); await sleep(600);

  // Audit
  await nav(pg, "/audit"); await chapter(pg, 5);
  await cap(pg, "Who did what, when", "Every sign-in, key and config change — content-free, exportable to SIEM or S3");
  await scroll(pg, 500, 900);
  const verify = pg.getByRole("button", { name: "Verify integrity" });
  await click(pg, verify);
  const ok = pg.getByText(/^Verified \d+ chained events\.$/); await ok.waitFor();
  await ring(pg, ok.locator("xpath=.."));
  await cap(pg, "Tamper-evident: a hash chain over every event", "Rewrite history and the check fails", 2200);

  // Compliance
  await nav(pg, "/compliance"); await chapter(pg, 6);
  await cap(pg, "EU AI Act overview per team", "Risk class, use case and accountable owner — gaps flagged");
  const gap = pg.getByText("not assigned").first();
  await zoom(pg, gap, 1.6); await ring(pg, gap, 1800); await unring(pg); await zoom(pg, gap, 1);
  await cap(pg); await chapter(pg, -1);

  // Outro, drawn over the console.
  await pg.evaluate(() => {
    const d = document.createElement("div");
    d.style.cssText = "position:fixed;inset:0;z-index:2147483640;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;" +
      "background:radial-gradient(ellipse at 50% 30%,#1e3a8a,#0b1020 70%);color:#fff;font-family:Inter,system-ui,sans-serif;opacity:0;transition:opacity .7s";
    d.innerHTML = '<div style="font-size:17px;letter-spacing:.28em;text-transform:uppercase;color:#7dd3fc;font-weight:600;margin-bottom:18px">AI &amp; Agent Gateway</div>' +
      '<div style="font-size:84px;font-weight:800;letter-spacing:-.03em">einfach<span style="background:linear-gradient(90deg,#38bdf8,#a78bfa);-webkit-background-clip:text;color:transparent">llm</span></div>' +
      '<div style="font-size:26px;color:#cbd5e1;margin-top:16px;max-width:1000px;line-height:1.45">One Rust binary on your own server. SQLite on a laptop, Postgres on Kubernetes.<br>Governance in the free open-source core — no telemetry, no cloud dependency.</div>' +
      '<div style="font-size:22px;margin-top:34px;color:#38bdf8;font-weight:600">github.com/einfachllm/einfachllm</div>';
    document.body.appendChild(d); requestAnimationFrame(() => (d.style.opacity = 1));
  });
  await sleep(5000);
  await finish(s);
}

await b.close();
if (errors.length) throw new Error("page errors: " + errors.join("; "));
