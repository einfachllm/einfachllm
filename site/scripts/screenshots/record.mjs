// Records the product walkthrough video (site/public/video/) from the running
// demo gateway (run.sh with RECORD_VIDEO=1). The real SPA, the real /v1 API and
// the demo data run.sh seeded; the captions and the cursor are drawn into the
// page for the recording only.
//
// usage: node record.mjs <out dir> <base url> <ein_ key> <password>
// Writes <out>/walkthrough-*.webm per scene; run.sh joins and encodes them.
// Playwright comes from frontend/node_modules (npm ci there first).
import { createRequire } from "node:module";
const require = createRequire(new URL("../../../frontend/package.json", import.meta.url));
const { chromium } = require("playwright");
const [out, origin, key, password] = process.argv.slice(2);
const BASE = `${origin}/admin/app`;
const master = process.env.SCREENSHOT_MASTER_KEY;
const W = 1440, H = 900;

// Drawn into every page: a cursor that follows the mouse, a caption bar and a
// full-screen title card. window.__cap / window.__card drive them.
const OVERLAY = () => {
  const css = `
    #__cur{position:fixed;z-index:2147483647;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;
      background:rgba(255,255,255,.55);border:2px solid #111;box-shadow:0 1px 6px rgba(0,0,0,.35);pointer-events:none;
      transition:transform .12s;left:-40px;top:-40px}
    #__cur.down{transform:scale(.7);background:rgba(37,99,235,.6)}
    #__cap{position:fixed;z-index:2147483646;left:50%;bottom:28px;transform:translateX(-50%) translateY(12px);max-width:1100px;
      padding:14px 26px;border-radius:14px;background:rgba(15,23,42,.92);color:#fff;font:500 20px/1.35 Inter,system-ui,sans-serif;
      box-shadow:0 10px 30px rgba(0,0,0,.3);opacity:0;transition:opacity .35s,transform .35s;pointer-events:none;text-align:center}
    #__cap.on{opacity:1;transform:translateX(-50%)}
    #__cap small{display:block;font-weight:400;font-size:15px;color:#cbd5e1;margin-top:3px}
    #__card{position:fixed;inset:0;z-index:2147483645;display:flex;flex-direction:column;align-items:center;justify-content:center;
      background:linear-gradient(135deg,#0f172a,#1e3a8a);color:#fff;font-family:Inter,system-ui,sans-serif;text-align:center;
      transition:opacity .6s;opacity:0;pointer-events:none}
    #__card.on{opacity:1}
    #__card h1{font-size:64px;font-weight:700;margin:0 0 14px;letter-spacing:-.02em}
    #__card p{font-size:26px;margin:0;color:#cbd5e1;max-width:1000px;line-height:1.4}
    #__card .k{font-size:16px;letter-spacing:.2em;text-transform:uppercase;color:#93c5fd;margin-bottom:18px}`;
  // Idempotent: setContent replaces the document the init script ran in.
  const boot = () => {
    if (document.getElementById("__cur") || !document.body) return;
    const s = document.createElement("style"); s.textContent = css; document.head.appendChild(s);
    const cur = document.createElement("div"); cur.id = "__cur"; document.body.appendChild(cur);
    const cap = document.createElement("div"); cap.id = "__cap"; document.body.appendChild(cap);
    const card = document.createElement("div"); card.id = "__card"; document.body.appendChild(card);
  };
  const cur = () => document.getElementById("__cur");
  addEventListener("mousemove", (e) => { const c = cur(); if (c) { c.style.left = e.clientX + "px"; c.style.top = e.clientY + "px"; } }, true);
  addEventListener("mousedown", () => cur()?.classList.add("down"), true);
  addEventListener("mouseup", () => cur()?.classList.remove("down"), true);
  window.__boot = boot;
  {
    const cap = () => document.getElementById("__cap"), card = () => document.getElementById("__card");
    window.__cap = (title, sub) => {
      boot(); const c = cap();
      if (!title) { c.classList.remove("on"); return; }
      c.innerHTML = ""; c.append(title);
      if (sub) { const sm = document.createElement("small"); sm.textContent = sub; c.append(sm); }
      c.classList.add("on");
    };
    window.__card = (kicker, title, sub) => {
      boot(); const k = card();
      if (!title) { k.classList.remove("on"); return; }
      k.innerHTML = "";
      for (const [tag, text, cls] of [["div", kicker, "k"], ["h1", title], ["p", sub]]) {
        if (!text) continue; const el = document.createElement(tag); el.textContent = text; if (cls) el.className = cls; k.append(el);
      }
      k.classList.add("on");
    };
  };
  if (document.body) boot(); else addEventListener("DOMContentLoaded", boot);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const settle = async (pg) => { await pg.waitForLoadState("networkidle"); await pg.evaluate(() => document.fonts.ready); await sleep(300); };
const ready = (pg) => pg.waitForFunction(() => typeof window.__cap === "function");
const cap = async (pg, title, sub, hold = 0) => { await ready(pg); await pg.evaluate(([a, b]) => window.__cap(a, b), [title, sub]); if (hold) await sleep(hold); };
const card = async (pg, kicker, title, sub, hold = 0) => { await ready(pg); await pg.evaluate(([a, b, c]) => window.__card(a, b, c), [kicker, title, sub]); if (hold) await sleep(hold); };
let mouse = { x: W / 2, y: H / 2 };
async function moveTo(pg, loc) {
  await loc.scrollIntoViewIfNeeded();
  const b = await loc.boundingBox();
  const x = b.x + Math.min(b.width / 2, 60), y = b.y + b.height / 2;
  await pg.mouse.move(x, y, { steps: 25 }); mouse = { x, y }; await sleep(250);
}
async function click(pg, loc) { await moveTo(pg, loc); await pg.mouse.down(); await sleep(90); await pg.mouse.up(); await sleep(300); }
async function type(pg, loc, text, delay = 45) { await click(pg, loc); await loc.pressSequentially(text, { delay }); }
// Smooth scroll of the main window by dy pixels over ms.
async function scroll(pg, dy, ms = 2500) {
  const steps = Math.max(1, Math.round(ms / 40));
  for (let i = 0; i < steps; i++) { await pg.mouse.wheel(0, dy / steps); await sleep(40); }
}
// Navigate the SPA by its own sidebar link when one is visible, else by URL.
async function nav(pg, path) {
  const link = pg.locator(`a[href="/admin/app${path}"]:visible`).first();
  if (await link.count()) await click(pg, link); else await pg.goto(BASE + path);
  await pg.locator("main h1").first().waitFor(); await settle(pg);
  await pg.evaluate(() => window.scrollTo(0, 0));
}

const b = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {});
const errors = [];
let scene = 0;
async function context() {
  const ctx = await b.newContext({
    viewport: { width: W, height: H }, deviceScaleFactor: 1, locale: "en-US",
    // The console's CSP refuses the overlay's injected <style>; recording only.
    bypassCSP: true,
    recordVideo: { dir: out, size: { width: W, height: H } },
  });
  await ctx.addInitScript(OVERLAY);
  const pg = await ctx.newPage(); pg.on("pageerror", (e) => errors.push(e.message));
  return { ctx, pg };
}
// Closing the context flushes the video; name it by scene order.
async function finish({ ctx, pg }) {
  const v = pg.video(); await ctx.close();
  await v.saveAs(`${out}/walkthrough-${String(++scene).padStart(2, "0")}.webm`); await v.delete();
}
async function signIn(pg, user) {
  await pg.goto(BASE + "/"); await pg.locator("#login-username").waitFor(); await settle(pg);
  await type(pg, pg.locator("#login-username"), user, 60);
  await type(pg, pg.locator("#login-password"), password, 15);
  await click(pg, pg.getByRole("button", { name: "Sign in" })); await settle(pg);
}

// The terminal: real requests against the running gateway, shown as a client sees them.
async function call(path, body, headers) {
  const r = await fetch(origin + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
}
const prompt = "Explain rate limiting in two sentences.";
const oa = await call("/v1/chat/completions", { model: "mistral-large-eu", messages: [{ role: "user", content: prompt }] }, { authorization: `Bearer ${key}` });
const an = await call("/v1/messages", { model: "lokal-gemma", max_tokens: 200, messages: [{ role: "user", content: prompt }] }, { "x-api-key": key, "anthropic-version": "2023-06-01" });
const bad = await call("/v1/chat/completions", { model: "mistral-large-eu", messages: [{ role: "user", content: "hi" }] }, { authorization: "Bearer ein_not-a-real-key" });
if (oa.status !== 200 || an.status !== 200 || bad.status !== 401) throw new Error(`unexpected statuses ${oa.status} ${an.status} ${bad.status}`);
const short = (o) => JSON.stringify(o, (k, v) => (typeof v === "string" && v.length > 90 ? v.slice(0, 88) + "…" : v), 2);
const TERM = [
  ["# 1 · OpenAI format: any OpenAI SDK, only the base URL changes", "c"],
  [`$ curl ${origin}/v1/chat/completions \\\n    -H "Authorization: Bearer ein_…" \\\n    -d '{"model":"mistral-large-eu","messages":[{"role":"user","content":"${prompt}"}]}'`, "k"],
  [short({ model: oa.json.model, choices: [{ message: oa.json.choices[0].message }], usage: oa.json.usage }), "o"],
  ["# 2 · Anthropic format: Claude Code and the Anthropic SDK, answered by a local model", "c"],
  [`$ curl ${origin}/v1/messages -H "x-api-key: ein_…" \\\n    -d '{"model":"lokal-gemma","max_tokens":200,"messages":[…]}'`, "k"],
  [short({ type: an.json.type, model: an.json.model, content: an.json.content, usage: an.json.usage }), "o"],
  ["# 3 · No valid key, no upstream call", "c"],
  [`$ curl ${origin}/v1/chat/completions -H "Authorization: Bearer ein_not-a-real-key" …`, "k"],
  [`HTTP ${bad.status}\n` + short(bad.json), "e"],
];

// Which scenes go into the video, in order of the code below. The published cut
// is the title slide and the operator's tour; WALKTHROUGH_SCENES=all records
// every scene (terminal, member, dashboard too).
const ALL = ["title", "terminal", "member", "dashboard", "operator"];
const SCENES = process.env.WALKTHROUGH_SCENES === "all" ? ALL : (process.env.WALKTHROUGH_SCENES || "title,operator").split(",");
for (const name of SCENES) if (!ALL.includes(name)) throw new Error(`unknown scene ${name}`);
const on = (name) => SCENES.includes(name);

// ── Title slide ───────────────────────────────────────────────────────────────
if (on("title")) {
  const s = await context(); const pg = s.pg;
  await pg.setContent(`<!doctype html><html><body style="margin:0;background:#0f172a"></body></html>`);
  await card(pg, "Product walkthrough · recorded live", "einfachllm", "The self-hosted LLM & agent gateway: one endpoint, every model, with limits, budgets, audit and SSO built in.", 5000);
  await finish(s);
}

// ── The API from a client's side ──────────────────────────────────────────────
if (on("terminal")) {
  const s = await context(); const pg = s.pg;
  await pg.setContent(`<!doctype html><html><head><style>
    body{margin:0;background:#0b1020;color:#e2e8f0;font:15px/1.5 "JetBrains Mono",ui-monospace,Menlo,monospace}
    .w{margin:40px auto;width:1240px;border-radius:12px;background:#111827;box-shadow:0 20px 60px rgba(0,0,0,.5);overflow:hidden}
    .bar{height:34px;background:#1f2937;display:flex;align-items:center;gap:8px;padding:0 14px}
    .bar i{width:12px;height:12px;border-radius:50%;background:#ef4444}.bar i+i{background:#f59e0b}.bar i+i+i{background:#22c55e}
    pre{margin:0;padding:22px 26px;white-space:pre-wrap;height:740px;overflow:hidden}
    .c{color:#7dd3fc}.k{color:#f8fafc}.o{color:#a7f3d0}.e{color:#fca5a5}</style></head>
    <body><div class="w"><div class="bar"><i></i><i></i><i></i></div><pre id="t"></pre></div></body></html>`);
  await sleep(500);
  await cap(pg, "One endpoint for every client", "Real requests against a running gateway — OpenAI and Anthropic formats, same key");
  for (const [text, cls] of TERM) {
    const fast = cls === "o" || cls === "e";
    await pg.evaluate(([c]) => { const s = document.createElement("span"); s.className = c; document.getElementById("t").append(s); }, [cls]);
    for (let i = 0; i < text.length; i += fast ? 24 : 3) {
      await pg.evaluate(([chunk]) => { const t = document.getElementById("t"); t.lastChild.textContent += chunk; t.scrollTop = t.scrollHeight; }, [text.slice(i, i + (fast ? 24 : 3))]);
      await sleep(fast ? 12 : 18);
    }
    await pg.evaluate(() => document.getElementById("t").lastChild.append("\n\n"));
    await sleep(cls === "c" ? 500 : 1100);
  }
  await sleep(1800);
  await finish(s);
}

// ── A member: sign-in, playground, own usage ─────────────────────────────────
if (on("member")) {
  const s = await context(); const pg = s.pg;
  await pg.goto(BASE + "/"); await pg.locator("#login-username").waitFor(); await settle(pg);
  await cap(pg, "Members sign in with SSO, password or passkey", "Here: Anna, a member of the product team — she sees only her own data", 2200);
  await signIn(pg, "anna");
  await nav(pg, "/playground");
  await cap(pg, "Playground: compare models side by side", "EU-cloud Mistral vs. a local Gemma — same prompt, streamed through the gateway");
  await type(pg, pg.getByLabel("API key (ein_…)"), key, 4);
  await click(pg, pg.getByRole("button", { name: "Load", exact: true }));
  await click(pg, pg.getByRole("button", { name: "Compare another model" }));
  const selects = pg.locator("main select").filter({ has: pg.locator("option", { hasText: "lokal-gemma" }) });
  await moveTo(pg, selects.nth(1)); await selects.nth(1).selectOption("lokal-gemma"); await sleep(600);
  const box = pg.getByPlaceholder("Message…", { exact: true });
  await type(pg, box, prompt, 40); await sleep(300); await box.press("Enter");
  await pg.getByText(/^req [0-9a-f-]{36}$/).nth(1).waitFor({ timeout: 20000 });
  await sleep(800);
  await cap(pg, "Every answer is metered", "Latency, time to first token, tokens and cost per request — prompts are not logged by default", 3500);
  await nav(pg, "/usage");
  await pg.goto(BASE + "/usage?window=24h"); await pg.getByRole("heading", { name: "Budget burn-down", exact: true }).waitFor(); await settle(pg);
  await cap(pg, "Her own spend, against her team's budget", "Budgets are enforced server-side — reserved before the upstream call", 2500);
  await scroll(pg, 650, 3000); await sleep(1800);
  await finish(s);
}

// ── The org admin's dashboard ───────────────────────────────────────────────
if (on("dashboard")) {
  const s = await context(); const pg = s.pg;
  await signIn(pg, "mara");
  await pg.goto(BASE + "/?window=24h&metric=tokens&split=model");
  await pg.getByRole("heading", { name: "Usage trend", exact: true }).waitFor(); await settle(pg); await sleep(800);
  await cap(pg, "The org admin's dashboard", "Muster AG: four teams, a day of traffic — requests, cost, latency and tokens vs. the previous day", 3500);
  await scroll(pg, 520, 3000);
  await cap(pg, "Tokens by model, budgets, local vs. cloud", "How much of the work already runs on-prem", 3000);
  await scroll(pg, 600, 3000); await sleep(1500);
  await finish(s);
}

// ── The operator ──────────────────────────────────────────────────────────────
if (on("operator")) {
  if (!master) throw new Error("the operator scene needs SCREENSHOT_MASTER_KEY");
  const s = await context(); const pg = s.pg;
  await pg.goto(BASE + "/"); await settle(pg);
  await click(pg, pg.getByRole("button", { name: "Master key", exact: true }));
  await pg.fill("#login-master", master);
  await click(pg, pg.getByRole("button", { name: "Sign in" })); await settle(pg);
  const STOPS = [
    ["/teams", "Teams: organization → team → member → key", "Each team with its use case, EU AI Act risk class and spend against its budget", 800],
    ["/keys", "Keys per team or user — hashed at rest", "Mint, rotate, revoke; only the prefix is ever shown again", 400],
    ["/providers", "Providers: local, EU cloud, anything OpenAI- or Anthropic-compatible", "Each with its region — traffic only goes where the organization allows", 400],
    ["/models", "The model catalog", "Region, provider, prices and traffic; changes publish without a restart", 600],
    ["/policies", "Named, versioned policies", "Rate limits, budgets, tool access and caching — attached to org, team or user", 700],
    ["/audit", "Tamper-evident audit trail", "Who did what, when — hash-chained, exportable to CSV, JSONL, S3 or a SIEM", 600],
    ["/compliance", "EU AI Act overview", "Teams by risk class, with gaps such as a missing owner flagged", 400],
  ];
  for (const [path, title, sub, dy] of STOPS) {
    await nav(pg, path); await sleep(400);
    await cap(pg, title, sub, 2600);
    if (dy) await scroll(pg, dy, 2200);
    await sleep(1200);
  }
  await cap(pg);
  await card(pg, "Self-hosted · EU-sovereign · no telemetry", "einfachllm", "One Rust binary. SQLite on a laptop, Postgres on Kubernetes. Governance is in the free AGPL core.", 5000);
  await finish(s);
}

await b.close();
if (errors.length) throw new Error("page errors: " + errors.join("; "));
