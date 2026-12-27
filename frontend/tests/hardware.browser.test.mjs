// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.HARDWARE_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));

function deployment(provider_id, server_id, gpus, extra = {}) {
  return {
    provider_id, server_id, gpus, memory_gb: null, engine: "vLLM", notes: null,
    provider_configured: true, models: [{ name: provider_id, upstream_model: provider_id }], aliases: [],
    inflight: 0, max_concurrency: 32,
    usage: { days: 7, requests: 700, tokens_in: 7_000_000, tokens_out: 7_000_000, tokens_per_day: 2_000_000, avg_ttft_ms: 210, teams: 2 },
    ...extra,
  };
}

function overview(servers, unplaced) {
  const deployments = servers.flatMap((s) => s.deployments);
  const used = servers.reduce((n, s) => n + new Set(s.deployments.flatMap((d) => d.gpus)).size, 0);
  return {
    servers, unplaced_providers: unplaced, usage_visible: true,
    totals: {
      servers: servers.length,
      gpus: servers.reduce((n, s) => n + s.gpu_count, 0),
      gpus_used: used,
      memory_gb: servers.reduce((n, s) => n + s.gpu_count * s.gpu_memory_gb, 0),
      memory_gb_used: deployments.reduce((n, d) => n + (d.memory_gb ?? 0), 0),
      deployments: deployments.length,
    },
  };
}

async function fixture(t, { permissions = { "providers:read": "all", "config:write": "all", "analytics:read": "all" } } = {}) {
  const state = {
    servers: [{
      id: "gpu-fra-01", location: "RZ Frankfurt · Rack B4", gpu_model: "NVIDIA H100", gpu_count: 4, gpu_memory_gb: 80, notes: null,
      deployments: [
        deployment("llama-70b", "gpu-fra-01", [0, 1], { memory_gb: 146, inflight: 60, max_concurrency: 64,
          aliases: ["chat-default"], models: [{ name: "llama-3.3-70b", upstream_model: "meta-llama/Llama-3.3-70B" }] }),
        deployment("qwen-coder", "gpu-fra-01", [2], { memory_gb: 72, inflight: 15,
          models: [{ name: "qwen-coder-32b", upstream_model: "Qwen/Qwen2.5-Coder-32B" }] }),
      ],
    }, {
      id: "ws-muc-01", location: "RZ München", gpu_model: "NVIDIA A100", gpu_count: 2, gpu_memory_gb: 40, notes: null,
      deployments: [
        deployment("ollama-muc", "ws-muc-01", [0], { memory_gb: 24, inflight: 2, max_concurrency: 8, engine: "Ollama",
          models: [{ name: "gemma-3-12b", upstream_model: "gemma3:12b" }] }),
      ],
    }],
    unplaced: ["vllm-new"],
    writes: [],
  };
  const reconcile = {
    "llama-70b": { status: "ok", configured: ["meta-llama/Llama-3.3-70B"], loaded: ["meta-llama/Llama-3.3-70B"], configured_not_loaded: [], loaded_not_configured: [] },
    "qwen-coder": { status: "ok", configured: ["Qwen/Qwen2.5-Coder-32B"], loaded: ["Qwen/Qwen2.5-Coder-32B"], configured_not_loaded: [], loaded_not_configured: [] },
    "ollama-muc": { status: "ok", configured: ["gemma3:12b"], loaded: ["gemma3:12b", "llama3.1:8b"], configured_not_loaded: [], loaded_not_configured: ["llama3.1:8b"] },
    "vllm-new": { status: "unreachable", configured: [] },
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const path = url.pathname;
    const json = (body, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const body = async () => {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      return raw ? JSON.parse(raw) : null;
    };
    if (path === "/admin/session") return json({ authenticated: true, kind: "user", user_id: "admin", permissions });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (path === "/admin/api/hardware") return json(overview(state.servers, state.unplaced));
    if (path === "/admin/api/hardware/reconcile") return json(reconcile);
    if (path === "/admin/api/hardware/servers" && req.method === "POST") {
      const input = await body();
      state.writes.push({ method: "POST", path, body: input });
      state.servers.push({ ...input, location: input.location ?? null, notes: input.notes ?? null, deployments: [] });
      return json(input, 201);
    }
    const placed = path.match(/^\/admin\/api\/hardware\/deployments\/(.+)$/);
    if (placed && req.method === "PUT") {
      const input = await body();
      const id = decodeURIComponent(placed[1]);
      state.writes.push({ method: "PUT", path, body: input });
      state.unplaced = state.unplaced.filter((p) => p !== id);
      state.servers.find((s) => s.id === input.server_id).deployments.push(deployment(id, input.server_id, input.gpus, { memory_gb: input.memory_gb, engine: input.engine }));
      return json({ provider_id: id, ...input });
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

test("the overview shows GPUs, free slots, the engine reconcile and a deployment at its limit", async (t) => {
  const { page, goto } = await fixture(t);
  await goto("hardware");
  await page.getByText("Servers & GPUs", { exact: true }).waitFor();
  // The page says it is experimental, next to its title.
  await page.locator("header", { has: page.getByRole("heading", { name: "Hardware" }) }).getByText("experimental", { exact: true }).waitFor();
  // A tensor-parallel deployment spans its GPUs in one tile; GPU 3 is free.
  await page.getByText("GPU 0–1", { exact: true }).first().waitFor();
  const freeTiles = () => page.evaluate(() => [...document.querySelectorAll("div")].filter((d) => d.textContent === "free").length);
  assert.equal(await freeTiles(), 2);
  // KPIs: 4 of 6 GPUs, the placed memory.
  await page.getByText("4 / 6", { exact: true }).waitFor();
  await page.getByText("242 / 400 GB", { exact: true }).waitFor();
  // The reconcile marks the engine that serves an unconfigured model.
  await page.getByText("loaded, not configured in einfachllm: llama3.1:8b", { exact: true }).waitFor();
  assert.equal(await page.getByText(/^● running as configured$/).count(), 2);
  await page.getByText("1 deviating", { exact: true }).waitFor();
  // 60 of 64 in flight is at the limit, and the hint names the free GPUs.
  await page.getByText("1 at the limit", { exact: true }).waitFor();
  await page.getByText(/^At the max_concurrency limit right now: llama-70b\. Free GPUs: gpu-fra-01 \(1× 80 GB\), ws-muc-01 \(1× 40 GB\)\.$/).waitFor();
  await page.getByText("Local providers without a server", { exact: true }).waitFor();
  if (process.env.HARDWARE_SCREENSHOT) await page.screenshot({ path: process.env.HARDWARE_SCREENSHOT, fullPage: true });
});

test("a server is created and a local provider placed on chosen GPUs", async (t) => {
  const { state, page, goto } = await fixture(t);
  await goto("hardware");
  await page.getByRole("button", { name: "Add server", exact: true }).click();
  await page.getByPlaceholder("gpu-fra-01", { exact: true }).fill("gpu-fra-02");
  await page.getByPlaceholder("NVIDIA H100", { exact: true }).fill("NVIDIA L40S");
  await page.getByLabel("Number of GPUs", { exact: true }).fill("4");
  await page.getByLabel("Memory per GPU (GB)", { exact: true }).fill("48");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByText("gpu-fra-02", { exact: true }).first().waitFor();
  assert.deepEqual(state.writes[0], {
    method: "POST",
    path: "/admin/api/hardware/servers",
    body: { id: "gpu-fra-02", location: null, gpu_model: "NVIDIA L40S", gpu_count: 4, gpu_memory_gb: 48, notes: null },
  });

  await page.getByRole("button", { name: "Place provider", exact: true }).click();
  // A select's accessible name includes its selected option, so find it by its label's caption.
  await page.locator("label", { hasText: /^Server/ }).locator("select").selectOption("gpu-fra-02");
  await page.getByLabel("GPU 2", { exact: true }).check();
  await page.getByLabel("GPU 3", { exact: true }).check();
  await page.getByLabel("VRAM used (GB, optional)", { exact: true }).fill("90");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByText("GPU 2–3", { exact: true }).first().waitFor();
  assert.deepEqual(state.writes[1], {
    method: "PUT",
    path: "/admin/api/hardware/deployments/vllm-new",
    body: { server_id: "gpu-fra-02", gpus: [2, 3], memory_gb: 90, engine: null, notes: null },
  });
});

test("a reader without config:write gets no edit controls", async (t) => {
  const { page, goto } = await fixture(t, { permissions: { "providers:read": "all" } });
  await goto("hardware");
  await page.getByText("Servers & GPUs", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Add server", exact: true }).count(), 0);
  assert.equal(await page.getByRole("button", { name: "Edit", exact: true }).count(), 0);
});
