// Builds the website's live preview: the released admin SPA, clickable, with
// runtime.js answering its API calls from what a real gateway answered.
// Started by scripts/screenshots/run.sh with LIVE_PREVIEW_OUT set, once its
// demo gateway (Muster AG, two days of traffic) is up; see site/README.md.
//
// 1. adds what the screenshots do not need: an MCP server, a GPU server and a
//    few coding-agent sessions
// 2. records the gateway's answers and every request-log row
// 3. asks runtime.js and the gateway the same questions about the traffic and
//    fails when an answer differs
// 4. copies the SPA, moved from /admin/app to the preview's own path
//
// usage: node build.mjs <out dir> <base url> <ein_ key> <spa dir>
//        env SCREENSHOT_MASTER_KEY, SITE_BASE (default /)
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import "./runtime.js";

const { createGateway, canonical } = globalThis.einfachllmPreview;
const HERE = dirname(fileURLToPath(import.meta.url));
const [out, origin, key, spa] = process.argv.slice(2);
const master = process.env.SCREENSHOT_MASTER_KEY;
if (!out || !origin || !key || !spa || !master) throw new Error("usage: node build.mjs <out dir> <base url> <key> <spa dir>, with SCREENSHOT_MASTER_KEY");
const MOUNT = `${(process.env.SITE_BASE ?? "/").replace(/\/$/, "")}/live`;

// ---- the gateway -----------------------------------------------------------
async function call(path, { method = "GET", body, headers = {} } = {}) {
  const resp = await fetch(origin + path, {
    method, body: body === undefined ? undefined : JSON.stringify(body),
    headers: { "content-type": "application/json", "x-requested-with": "einfachllm", ...headers },
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error(`${method} ${path}: ${resp.status} ${text}`);
  return { text, headers: resp.headers };
}
const login = await call("/admin/login", { method: "POST", body: { master_key: master } });
const cookie = login.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const admin = async (path, init = {}) => (await call(path, { ...init, headers: { cookie } })).text;
const get = async (path) => JSON.parse(await admin(path));

// ---- 1. extras -------------------------------------------------------------
const text = (description) => ({ type: "string", description });
const TOOLS = [
  { name: "search_tickets", description: "Search support tickets by text, customer or status", inputSchema: { type: "object", properties: { query: text("Search text"), status: { type: "string", enum: ["open", "waiting", "closed"] } }, required: ["query"] } },
  { name: "get_ticket", description: "Read one ticket with its history", inputSchema: { type: "object", properties: { id: text("Ticket number") }, required: ["id"] } },
  { name: "reply_to_ticket", description: "Send a reply to the customer", inputSchema: { type: "object", properties: { id: text("Ticket number"), message: text("Reply text") }, required: ["id", "message"] } },
  { name: "delete_ticket", description: "Delete a ticket for good", inputSchema: { type: "object", properties: { id: text("Ticket number") }, required: ["id"] } },
];
const mcp = http.createServer(async (req, res) => {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  const { id, method, params } = JSON.parse(raw || "{}");
  res.setHeader("content-type", "application/json");
  if (id === undefined) { res.statusCode = 202; return res.end(); }
  const result = method === "initialize"
    ? { protocolVersion: params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "helpdesk", version: "1.0.0" } }
    : method === "tools/list" ? { tools: TOOLS } : method === "ping" ? {} : null;
  res.end(JSON.stringify({ jsonrpc: "2.0", id, ...(result ? { result } : { error: { code: -32601, message: "method not found" } }) }));
});
await new Promise((resolve) => mcp.listen(0, "127.0.0.1", resolve));
const mcpUrl = `http://127.0.0.1:${mcp.address().port}`;
await admin("/admin/api/config/items/mcp_servers", { method: "POST", body: { entry: { id: "helpdesk", region: "eu", transport: "streamable_http", base_url: `${mcpUrl}/mcp` } } });
await admin("/admin/reload", { method: "POST" });
await admin("/admin/api/mcp-servers/helpdesk/tools/refresh", { method: "POST", body: {} });
await admin("/admin/api/mcp-servers/helpdesk/tools/delete_ticket", { method: "PATCH", body: { status: "blocked", note: "Agents must not delete tickets" } });
await admin("/admin/api/mcp-servers/helpdesk/tools/reply_to_ticket", { method: "PATCH", body: { high_risk: true } });

await admin("/admin/api/hardware/servers", { method: "POST", body: { id: "gpu-01", location: "Frankfurt, rack 4", gpu_model: "NVIDIA L40S", gpu_count: 4, gpu_memory_gb: 48 } });
await admin("/admin/api/hardware/deployments/lokal", { method: "PUT", body: { server_id: "gpu-01", gpus: [0, 1], memory_gb: 80, engine: "Ollama" } });

const logged = async () => (await get("/admin/api/usage/logs?window=all&limit=1")).total;
const before = await logged();
const SESSIONS = [["claude-cli/2.1.0", "refactor-billing", "mistral-large-eu", 7], ["codex_cli_rs/0.40.0", "fix-login-tests", "mistral-large-eu", 4], ["opencode/1.0.0", "write-release-notes", "mistral-small-eu", 5], ["claude-cli/2.1.0", "review-export-api", "lokal-llama-70b", 6]];
await Promise.all(SESSIONS.map(async ([agent, session, model, turns]) => {
  for (let i = 0; i < turns; i++) {
    await call("/v1/chat/completions", { method: "POST", body: { model, messages: [{ role: "user", content: "[bulk] Continue with the task." }] }, headers: { authorization: `Bearer ${key}`, "user-agent": agent, "x-einfachllm-session": session } });
  }
}));

// ---- 2. record -------------------------------------------------------------
/** The gateway writes log rows, spend and audit entries in the background:
 * wait until every row is there and none of them has moved for three seconds. */
const expected = before + SESSIONS.reduce((n, s) => n + s[3], 0);
for (let last, still = 0, i = 0; still < 6; i++) {
  if (i > 120) throw new Error("the gateway does not come to rest");
  const [total, ...rest] = await Promise.all([logged(), admin("/admin/api/orgs"), admin("/admin/api/keys"), admin("/admin/api/audit?limit=1"), admin("/admin/api/stats/summary?window=all")]);
  const now = JSON.stringify([total, ...rest]);
  still = total >= expected && now === last ? still + 1 : 0;
  last = now;
  await new Promise((r) => setTimeout(r, 500));
}
const log = [];
for (let offset = 0, total = 1; offset < total; offset += 200) {
  const page = await get(`/admin/api/usage/logs?window=all&limit=200&offset=${offset}`);
  total = page.total;
  log.push(...page.items);
}
const rows = { length: log.length, columns: Object.keys(log[0]).map((name) => {
  const col = log.map((r) => r[name]);
  return [name, col.every((v) => v === col[0]) ? { all: col[0] } : col];
}) };

const ids = async (path) => (await get(path)).map((r) => r.id);
const [keys, teams, users] = await Promise.all(["keys", "teams", "users"].map((p) => ids(`/admin/api/${p}`)));
const { budgets, budget_policies: policies } = await get("/admin/api/policies");
const { models, providers } = await get("/admin/api/providers");
const windows = ["1h", "24h", "7d", "30d", "all"];
const paths = [
  "/admin/session", "/admin/setup-status", "/admin/security",
  ...["keys", "teams", "orgs", "users", "policies", "catalog", "model-catalog", "mcp-catalog", "a2a-catalog", "providers", "providers/health", "hardware",
    "hardware/reconcile", "mcp-servers", "mcp-servers?probe=true", "mcp-servers/helpdesk/tools", "meta", "setup", "skills", "config/values", "config/files",
    "config/export", "config/export?seed=true", "config/items/providers", "config/items/models", "config/items/aliases", "config/items/mcp_servers",
    "audit/verify", "audit/deleted?limit=50"].map((p) => `/admin/api/${p}`),
  ...["key", "team"].map((kind) => `/admin/api/audit/deleted?kind=${kind}&limit=50`),
  ...providers.map((p) => `/admin/api/providers/${p.id}/models`),
  ...policies.flatMap((p) => ["", "/impact", "/impact?version=1"].map((s) => `/admin/api/policies/${p.id}${s}`)),
  ...keys.flatMap((id) => ["", "/mcp-access"].map((s) => `/admin/api/keys/${id}${s}`)),
  ...windows.filter((w) => w !== "all").map((w) => `/admin/api/stats/denials?window=${w}`),
  ...windows.map((w) => `/admin/api/usage/sessions?window=${w}`),
  ...windows.flatMap((w) => ["", ...teams].flatMap((team) => {
    const q = `window=${w}${team ? `&team_id=${team}` : ""}`;
    return [
      ...["recent", "cost", "requests", "duration"].map((sort) => `/admin/api/sessions?${q}&sort=${sort}&limit=50`),
      `/admin/api/sessions/agents?${q}`, `/admin/api/sessions/tools?${q}&limit=200`, `/admin/api/stats/top/registered_agents?${q}&limit=100`,
    ];
  })),
  ...SESSIONS.map(([, id]) => `/admin/api/sessions/detail?session_id=${id}`),
  "/admin/api/audit?limit=200", // last: verifying the chain above is itself an entry
];
/** Addresses of this machine have no place on the website. */
const publicText = (s) => s.replaceAll(mcpUrl, "https://helpdesk.muster.example").replace(/http:\/\/127\.0\.0\.1:\d+/g, "https://models.muster.example");
const recorded = new Date().toISOString();
const bodies = [], index = new Map();
const store = (path, body) => {
  const s = publicText(body);
  if (!index.has(s)) index.set(s, bodies.push(s) - 1);
  return [canonical(path), index.get(s)];
};
const answers = [];
for (const path of paths) {
  // `/admin/api/audit` is asked in pages and filtered; the runtime does both.
  const body = await admin(path).catch((e) => { throw new Error(`recording ${path}: ${e.message}`); });
  answers.push(store(path.startsWith("/admin/api/audit?") ? "/admin/api/audit" : path, body));
}
answers.push(store("/v1/models", (await call("/v1/models", { headers: { authorization: `Bearer ${key}` } })).text));

const version = JSON.parse(await admin("/admin/api/meta")).version;
const data = {
  version, recorded, paths: answers, bodies, rows,
  sampleKey: (await get("/admin/api/keys")).find((k) => key.startsWith(k.prefix)).id,
  teamRoles: (await get("/admin/api/users/anna/membership-options"))[0].roles,
  answers: [{ match: "rate.?limit", text: {
    "mistral-large-eu": "Rate limiting caps how many requests a client may send within a time window, say 600 per minute. Requests above the limit are refused with HTTP 429, which keeps the service stable under load spikes and shares capacity fairly across teams.",
    "mistral-small-eu": "Rate limiting restricts how many requests a client can make in a given time. It protects a service from overload and keeps one caller from using everyone's share.",
    "lokal-gemma": "Rate limiting sets how often a user or application may call a service per unit of time. Anyone over the limit has to wait briefly before the next request is accepted.",
    "lokal-llama-70b": "Rate limiting is a ceiling on requests per time window for each client. Once it is reached, further requests are rejected until the window moves on.",
  } }],
};
const serialized = JSON.stringify(data);
for (const secret of [master, key, "127.0.0.1"]) if (serialized.includes(secret)) throw new Error("the recording contains a secret or a local address");

// ---- 3. compare ------------------------------------------------------------
/** Where two answers differ, or null. Floats up to rounding: sums are added in another order here. */
function difference(a, b, at = "") {
  if (typeof a === "number" && typeof b === "number" && Math.abs(a - b) <= 1e-6 * Math.max(1, Math.abs(a), Math.abs(b))) return null;
  if (a && b && typeof a === "object" && typeof b === "object" && Array.isArray(a) === Array.isArray(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const found = k in a && k in b ? difference(a[k], b[k], `${at}.${k}`) : `${at}.${k}: only in the ${k in a ? "gateway" : "preview"}'s answer`;
      if (found) return found;
    }
    return null;
  }
  return a === b ? null : `${at}: gateway ${JSON.stringify(a)}, preview ${JSON.stringify(b)}`;
}
/** Rankings are by requests; groups that tie have no defined order, so give them one. */
function ranked(answer) {
  for (const name of ["items", "providers", "models"]) {
    const list = answer?.[name];
    if (!Array.isArray(list) || !("avg_ttft_ms" in (list[0] ?? {}))) continue;
    if (list.some((row, i) => i && row.requests > list[i - 1].requests)) throw new Error("the gateway no longer ranks by requests");
    const id = (row) => row.model ?? row.provider_id ?? row.team_id;
    list.sort((a, b) => b.requests - a.requests || (id(a) < id(b) ? -1 : 1));
  }
  return answer;
}
const preview = createGateway(data);
const day = (n) => new Date(Date.parse(recorded) - n * 86_400_000).toISOString();
const ranges = [...windows.map((w) => `window=${w}`), `since=${day(1.5)}&until=${day(0.5)}`, `since=${day(1)}&until=${day(0.95)}`];
const questions = [
  ...ranges.flatMap((r) => ["", ...teams].flatMap((team) => {
    const q = r + (team ? `&team_id=${team}` : "");
    return [
      `stats/summary?${q}`, `stats/timeseries?${q}`, ...["models", "providers", "teams"].map((d) => `stats/top/${d}?${q}&limit=100`),
      ...["cost", "requests", "tokens"].flatMap((m) => ["model", "provider", "team"].map((g) => `stats/series?${q}&group_by=${g}&metric=${m}&limit=${g === "model" ? 2 : 6}`)),
    ];
  })),
  ...ranges.flatMap((r) => [`usage/summary?${r}`, `usage/timeseries?${r}`, `usage/models?${r}`, `usage/logs?${r}&limit=50`, `usage/logs?${r}&model=lokal-gemma&team_id=data&limit=20&offset=20`]),
  ...["1h", "24h", "7d", "30d"].map((w) => `stats/summary?window=${w}&previous=true`),
  ...windows.flatMap((w) => ["", ...models.map((m) => `&model=${m.name}`), ...providers.map((p) => `&provider=${p.id}`)].map((f) => `stats/performance?window=${w}${f}`)),
  ...keys.flatMap((id) => [`keys/${id}`, ...windows.map((w) => `keys/${id}/timeseries?window=${w}`), ...["", "?model=mistral-large-eu", "?model=lokal-gemma"].map((m) => `keys/${id}/effective-limits${m}`)]),
  ...teams.flatMap((id) => [`teams/${id}/member-limits`, `key-options?team_id=${id}`]),
  ...users.map((id) => `users/${id}/membership-options`),
  "key-options", "keys", "teams", "orgs", "users", "policies", "users/anna/teams/produkt/effective-limits", "audit?limit=8", "audit?action=key.mint&limit=50",
];
const differs = [];
await Promise.all(Array.from({ length: 8 }, async () => {
  for (let q; (q = questions.shift()); ) {
    const path = `/admin/api/${q}`;
    let found;
    // A row can leave a sliding window between the two answers: ask again.
    for (let attempt = 0; attempt < 3; attempt++) {
      found = difference(ranked(JSON.parse(publicText(await admin(path)))), ranked(preview.handle("GET", path)));
      if (!found) break;
    }
    if (found) differs.push(`${path} ${found}`);
  }
}));
mcp.close();
if (budgets.length === 0) throw new Error("the demo tenancy has no budgets");
if (differs.length) throw new Error(`runtime.js no longer answers like the gateway (${differs.length}):\n${differs.slice(0, 20).join("\n")}`);

// ---- 4. assemble -----------------------------------------------------------
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(spa, out, { recursive: true });
/** Replace in a bundle file and count: a release whose bundle changed shape must fail here. */
let mounts = 0, origins = 0;
for (const file of readdirSync(join(out, "assets"))) {
  if (!/\.(js|css)$/.test(file)) continue;
  const path = join(out, "assets", file);
  writeFileSync(path, readFileSync(path, "utf8")
    .replace(/\/admin\/app(?=[/`"'])/g, () => (mounts++, MOUNT))
    // Copy-and-paste snippets name the gateway's address, not this website's.
    .replace(/\$\{window\.location\.origin\}/g, () => (origins++, "https://llm.example.com"))
    .replace(/(?<![=!])=window\.location\.origin\b/g, () => (origins++, "=`https://llm.example.com`")));
}
if (!mounts || !origins) throw new Error("the SPA bundle does not look as expected: mount path or origin not found");
writeFileSync(join(out, "data.json"), serialized);
cpSync(join(HERE, "runtime.js"), join(out, "runtime.js"));
const html = readFileSync(join(out, "index.html"), "utf8");
const page = html
  .replaceAll("/admin/app/", `${MOUNT}/`)
  .replace("<title>", '<meta name="robots" content="noindex" />\n    <title>')
  .replace("</title>", `</title>\n    <script src="${MOUNT}/runtime.js" data-recording="${MOUNT}/data.json" data-key="ein_live-preview"></script>`);
if (!page.includes("runtime.js") || page.includes("/admin/app")) throw new Error("index.html does not look as expected");
writeFileSync(join(out, "index.html"), page);
// A static host has no SPA fallback: one copy per page, so a reload or a
// shared link inside the preview works.
const ROUTES = ["performance", "usage", "requests", "sessions", "models", "providers", "hardware", "mcp", "playground", "governance", "orgs", "users", "teams", "keys", "policies", "audit", "compliance", "setup", "skills", "settings", "config", "security"];
const details = [...keys.map((id) => `keys/${id}`), ...teams.map((id) => `teams/${id}`), "orgs/muster", ...models.map((m) => `models/${m.name}`), ...providers.map((p) => `providers/${p.id}`), ...policies.map((p) => `policies/${p.id}`), "mcp/helpdesk"];
for (const route of [...ROUTES, ...details]) {
  const file = join(out, `${route}.html`);
  mkdirSync(dirname(file), { recursive: true });
  if (existsSync(file)) throw new Error(`${file} exists`);
  writeFileSync(file, page);
}
console.log(`live preview of ${version}: ${log.length} requests, ${answers.length} answers, ${(serialized.length / 1024).toFixed(0)} KiB, in ${out} for ${MOUNT}/`);
