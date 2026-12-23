// Run after npm run build. Uses the production SPA with an isolated API fixture.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const sse = (data) => `data: ${JSON.stringify(data)}\n\n`;

async function body(req) {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return JSON.parse(raw);
}

// A gateway stand-in: the MCP server list is a draft published by
// /admin/reload, and /mcp serves one tool; /v1/chat/completions asks for that
// tool once, then answers with what the tool returned.
async function fixture(t, { permissions, localSecrets = true } = {}) {
  const state = {
    draft: [],
    published: [],
    revision: 1,
    writes: [],
    reloads: 0,
    completions: [],
    mcp: [],
    argTests: [],
    toolPatches: [],
    highRisk: false,
  };
  const server = createServer(async (req, res) => {
    const path = new URL(req.url, "http://localhost").pathname;
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (path === "/admin/session")
      return json({ authenticated: true, kind: "user", user_id: "admin", permissions });
    if (path === "/admin/setup-status") return json({ first_run: false });
    if (path === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (path === "/admin/api/setup") return json({ local_secrets_available: localSecrets, secret_storage: localSecrets ? "local" : null });
    if (path === "/admin/reload") {
      state.reloads += 1;
      state.published = structuredClone(state.draft);
      return json({ status: "reloaded", tenancy_warnings: [] });
    }
    if (path === "/admin/api/config/items/mcp_servers") {
      if (req.method === "POST") {
        const write = await body(req);
        state.writes.push(write);
        const entry = { ...write.entry };
        if (write.api_key) entry.api_key = "${local:0123}";
        state.draft.push(entry);
        state.revision += 1;
        return json({ status: "created", key: entry.id });
      }
      return json({
        section: "mcp_servers",
        key_field: "id",
        writable: true,
        reason: null,
        revision: String(state.revision),
        items: state.draft,
      });
    }
    if (path === "/admin/api/mcp-servers")
      return json(
        state.published.map((s) => ({
          id: s.id,
          region: s.region,
          transport: "streamable_http",
          base_url: s.base_url,
          auth_mode: s.auth_mode ?? (s.api_key ? "api_key" : "none"),
          allowed_tools: s.allowed_tools ?? [],
          tool_call_price: null,
          tool_prices: {},
          connected: s.connected ?? null,
          token_expires_at: null,
          token_updated_at: null,
          reachable: s.reachable ?? true,
        })),
      );
    if (path === "/admin/api/model-catalog") return json([{ name: "alpha" }]);
    // The Tools tab endpoint the argument-rule editor shares: catalog rows
    // with the live inputSchema the argument picker offers.
    if (/^\/admin\/api\/mcp-servers\/[^/]+\/tools$/.test(path))
      return json({
        revision: 1,
        upstream: "ok",
        tools: [
          {
            name: "search",
            status: "approved",
            fingerprint: "f1",
            approved_fingerprint: "f1",
            first_seen_at: "2026-01-01T00:00:00Z",
            last_seen_at: "2026-01-01T00:00:00Z",
            decided_by: null,
            decided_at: null,
            note: null,
            high_risk: state.highRisk,
            changed: false,
            description: "Search the docs",
            inputSchema: {
              type: "object",
              properties: {
                q: { type: "string" },
                opts: { type: "object", properties: { limit: { type: "string" } } },
              },
            },
          },
        ],
      });
    // A catalog decision or risk mark on one tool: recorded, and the risk
    // mark reflected in the next list.
    if (/^\/admin\/api\/mcp-servers\/[^/]+\/tools\/[^/]+$/.test(path) && req.method === "PATCH") {
      const write = await body(req);
      state.toolPatches.push({ path, write });
      if (typeof write.high_risk === "boolean") state.highRisk = write.high_risk;
      return json({ tool: { name: "search", status: "approved", high_risk: state.highRisk } });
    }
    // The draft-rule test endpoint: record what the panel sent, answer like
    // the server (the matcher itself is golden-tested; here the UI is under
    // test).
    if (/^\/admin\/api\/mcp-servers\/[^/]+\/arg-rules\/test$/.test(path)) {
      state.argTests.push(await body(req));
      return json({ matched: true, rule_index: 0, action: "block" });
    }
    if (path.startsWith("/admin/api/config/items/mcp_servers/") && req.method === "PATCH") {
      const write = await body(req);
      state.writes.push(write);
      const id = decodeURIComponent(path.split("/").pop());
      const index = state.draft.findIndex((entry) => entry.id === id);
      const entry = { ...state.draft[index], ...write.entry };
      for (const field of write.remove ?? []) delete entry[field];
      if (write.api_key) entry.api_key = "${local:0123}";
      state.draft[index] = entry;
      state.revision += 1;
      return json({ status: "updated", key: id });
    }
    if (path === "/v1/models") return json({ data: [{ id: "alpha" }] });
    if (path === "/mcp") {
      const rpc = await body(req);
      state.mcp.push({ rpc, authorization: req.headers.authorization });
      if (rpc.method === "tools/list")
        return json({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: [
              {
                name: "docs__search",
                description: "Search the docs",
                inputSchema: { type: "object", properties: { q: { type: "string" } } },
              },
            ],
          },
        });
      return json({
        jsonrpc: "2.0",
        id: rpc.id,
        result: { content: [{ type: "text", text: `hits for ${rpc.params.arguments.q}` }] },
      });
    }
    if (path === "/v1/chat/completions") {
      const request = await body(req);
      state.completions.push(request);
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      const last = request.messages.at(-1);
      if (last.role === "tool") {
        res.write(sse({ choices: [{ delta: { content: `Answer: ${last.content}` } }] }));
        res.write(sse({ choices: [{ delta: {}, finish_reason: "stop" }] }));
      } else {
        res.write(
          sse({
            choices: [
              {
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: "call_1",
                      type: "function",
                      function: { name: "docs__search", arguments: '{"q":' },
                    },
                  ],
                },
              },
            ],
          }),
        );
        res.write(
          sse({ choices: [{ delta: { tool_calls: [{ index: 0, function: { arguments: '"eu"}' } }] } }] }),
        );
        res.write(sse({ choices: [{ delta: {}, finish_reason: "tool_calls" }] }));
      }
      return res.end("data: [DONE]\n\n");
    }
    if (path === "/admin/api/skills" && req.method === "GET") {
      return json({ skills: state.skills ?? [] });
    }
    const skillMatch = path.match(/^\/admin\/api\/skills\/([^/]+)$/);
    if (skillMatch && req.method === "PUT") {
      const id = decodeURIComponent(skillMatch[1]);
      const payload = await body(req);
      state.skills = state.skills ?? [];
      const row = {
        id,
        kind: payload.kind ?? "agent_skill",
        version: payload.version ?? "1",
        status: "pending",
        content_hash: payload.content_hash,
        approved_hash: null,
        changed: false,
        allowed_servers: payload.allowed_servers ?? null,
        allowed_tools: payload.allowed_tools ?? null,
        allowed_llm_tools: payload.allowed_llm_tools ?? null,
        decided_by: null,
        decided_at: null,
        note: payload.note ?? null,
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
      };
      state.skills = [...state.skills.filter((s) => s.id !== id), row];
      return json(row);
    }
    if (skillMatch && req.method === "DELETE") {
      const id = decodeURIComponent(skillMatch[1]);
      state.skills = (state.skills ?? []).filter((s) => s.id !== id);
      return json({ deleted: true, id });
    }
    const skillDecisionMatch = path.match(/^\/admin\/api\/skills\/([^/]+)\/decision$/);
    if (skillDecisionMatch && req.method === "PATCH") {
      const id = decodeURIComponent(skillDecisionMatch[1]);
      const payload = await body(req);
      const found = (state.skills ?? []).find((s) => s.id === id);
      if (!found) return res.writeHead(404).end();
      found.status = payload.status;
      if (payload.status === "approved") found.approved_hash = found.content_hash;
      return json(found);
    }
    if (path.startsWith("/admin/api/")) return json({});
    const relative = path.startsWith("/admin/app/assets/") ? path.slice("/admin/app/".length) : "index.html";
    const filename = resolve(dist, relative);
    if (!filename.startsWith(dist)) return res.writeHead(403).end();
    try {
      const data = await readFile(filename);
      res.setHeader(
        "Content-Type",
        { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[
          extname(filename)
        ] ?? "application/octet-stream",
      );
      res.end(data);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
  });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.addInitScript(() => {
    sessionStorage.setItem("einfachllm.playground_key", "browser-test-key");
    localStorage.setItem("sidebar-open", "closed");
  });
  return {
    state,
    page,
    goto: (path) => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/${path}`),
  };
}

test("an MCP server added on the page is stored with a local bearer and published", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  await goto("mcp");
  await page.getByRole("button", { name: "Add MCP server" }).click();
  await page.getByLabel("ID", { exact: true }).fill("docs");
  await page.getByLabel("MCP endpoint URL (Streamable HTTP)").fill("https://docs.example.eu/mcp");
  await page.getByLabel("Upstream auth").selectOption("api_key");
  await page.getByLabel("Bearer token", { exact: true }).fill("plain-token");
  await page.getByRole("button", { name: /Governance, pricing & rules/ }).click();
  await page.getByLabel("Allowed tools (deprecated)").fill("search, fetch");
  await page.getByRole("button", { name: "Save and apply" }).click();
  await page.getByRole("link", { name: /docs\.example\.eu/ }).waitFor();
  assert.deepEqual(state.writes, [
    {
      entry: {
        id: "docs",
        region: "eu",
        base_url: "https://docs.example.eu/mcp",
        allowed_tools: ["search", "fetch"],
        // A NEW server proposes the safe catalog defaults (the form's
        // documented behaviour since the tool catalog landed).
        new_tools: "pending",
        on_tool_change: "pending",
      },
      revision: "1",
      api_key: "plain-token",
    },
  ]);
  assert.equal(state.reloads, 1);
});

test("without a local secret store the bearer is a reference in the entry", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
    localSecrets: false,
  });
  await goto("mcp");
  await page.getByRole("button", { name: "Add MCP server" }).click();
  await page.getByLabel("ID", { exact: true }).fill("docs");
  await page.getByLabel("MCP endpoint URL (Streamable HTTP)").fill("https://docs.example.eu/mcp");
  await page.getByLabel("Upstream auth").selectOption("api_key");
  await page.getByLabel("Bearer token reference").fill("${DOCS_TOKEN}");
  await page.getByRole("button", { name: "Save and apply" }).click();
  await page.getByRole("link", { name: /docs\.example\.eu/ }).waitFor();
  assert.equal(state.writes[0].entry.api_key, "${DOCS_TOKEN}");
  assert.equal(state.writes[0].api_key, undefined);
});

test("the playground offers MCP tools only when enabled and runs the model's calls through /mcp", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "playground:use": "all", "catalog:read": "all" },
  });
  await goto("playground");
  await page.getByRole("combobox", { name: "Model 1", exact: true }).selectOption("alpha");
  // Loaded models fold the connection into its summary line; open it.
  await page.getByText("Configure connection", { exact: true }).click();
  await page.getByLabel("Use MCP tools (optional)").check();
  await page.getByText("1 of 1 tools selected").waitFor();
  await page.getByText("MCP tools: 1 selected", { exact: true }).waitFor();
  assert.equal(state.mcp[0].authorization, "Bearer browser-test-key");
  await page.getByRole("textbox", { name: "Message…" }).fill("find eu");
  await page.keyboard.press("Enter");
  await page.getByText("Answer: hits for eu").waitFor();
  await page.getByText("Tool call: docs__search").waitFor();
  assert.equal(state.completions.length, 2);
  assert.equal(state.completions[0].tools[0].function.name, "docs__search");
  const [assistant, tool] = state.completions[1].messages.slice(-2);
  assert.equal(assistant.tool_calls[0].function.arguments, '{"q":"eu"}');
  assert.deepEqual(tool, { role: "tool", tool_call_id: "call_1", content: "hits for eu" });
  assert.deepEqual(state.mcp[1].rpc.params, { name: "docs__search", arguments: { q: "eu" } });

  // Switched off, the model sees no tools.
  await page.getByLabel("Use MCP tools (optional)").uncheck();
  await page.getByRole("textbox", { name: "Message…" }).fill("again");
  await page.keyboard.press("Enter");
  for (let i = 0; i < 100 && state.completions.length < 3; i++)
    await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(state.completions.length, 3);
  assert.equal(state.completions[2].tools, undefined);
});

test("argument rules: ordered editor, schema suggestions and the server-side test panel", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  // A published server carrying two ordered rules.
  state.draft.push({
    id: "docs",
    region: "eu",
    base_url: "https://docs.example.eu/mcp",
    arg_rules: [
      { tool: "search", argument: "q", pattern: "audit", action: "log" },
      { tool: "*", argument: "q", pattern: ".*", action: "block" },
    ],
  });
  state.published = structuredClone(state.draft);
  await goto("mcp");
  await page.getByRole("link", { name: /docs\.example\.eu/ }).click();
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByText("Edit MCP server docs").waitFor();

  // The rows render in config order — order is semantics.
  const toolInputs = page.getByLabel("Tool pattern");
  assert.equal(await toolInputs.count(), 2);
  assert.equal(await toolInputs.nth(0).inputValue(), "search");
  assert.equal(await toolInputs.nth(1).inputValue(), "*");

  // The argument picker offers the live schema's dotted paths for the tool
  // named exactly (nested paths included). Datalist options are popup
  // suggestions — attached, never visible.
  await page.locator("datalist option[value='opts.limit']").waitFor({ state: "attached" });

  // Reorder with the arrow buttons (the keyboard path of drag-to-reorder).
  await page.getByRole("button", { name: "Move rule 2 up" }).click();
  assert.equal(await toolInputs.nth(0).inputValue(), "*");
  assert.equal(await toolInputs.nth(1).inputValue(), "search");

  // The test panel sends the DRAFT in its new order plus the sample call.
  await page.getByLabel("Tool name").fill("search");
  await page.getByLabel("Sample arguments (JSON)").fill('{"q": "audit-1"}');
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await page.getByText("Rule 1 matches — action: block.").waitFor();
  assert.equal(state.argTests.length, 1);
  assert.deepEqual(state.argTests[0].rules.map((rule) => rule.tool), ["*", "search"]);
  assert.deepEqual(state.argTests[0].tool, "search");
  assert.deepEqual(state.argTests[0].arguments, { q: "audit-1" });

  // Malformed sample JSON is refused in the panel, never sent.
  await page.getByLabel("Sample arguments (JSON)").fill("{not json");
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await page.getByText("Sample arguments must be valid JSON.").waitFor();
  assert.equal(state.argTests.length, 1);

  // Saving writes the reordered list back to the entry. The form detaches
  // only in onSuccess — after the write AND publish() resolved — so
  // synchronize on that instead.
  await page.getByLabel("Sample arguments (JSON)").fill('{"q": "audit-1"}');
  await page.getByRole("button", { name: "Save and apply" }).click();
  await page.getByText("Edit MCP server docs").waitFor({ state: "detached" });
  const write = state.writes.at(-1);
  assert.deepEqual(write.entry.arg_rules, [
    { tool: "*", argument: "q", pattern: ".*", action: "block" },
    { tool: "search", argument: "q", pattern: "audit", action: "log" },
  ]);
  assert.equal(state.reloads, 1);
});

test("an admin marks a catalog tool high risk and clears it again", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  state.draft.push({ id: "docs", region: "eu", base_url: "https://docs.example.eu/mcp" });
  state.published = structuredClone(state.draft);
  await goto("mcp");
  await page.getByRole("link", { name: /docs\.example\.eu/ }).click();
  await page.getByText("Search the docs").waitFor();
  assert.equal(await page.getByText("high risk", { exact: true }).count(), 0);
  await page.getByRole("button", { name: "mark high risk", exact: true }).click();
  await page.getByText("high risk", { exact: true }).waitFor();
  assert.deepEqual(state.toolPatches[0], {
    path: "/admin/api/mcp-servers/docs/tools/search",
    write: { high_risk: true },
  });
  await page.getByRole("button", { name: "clear high risk", exact: true }).click();
  await page.getByText("high risk", { exact: true }).waitFor({ state: "detached" });
  assert.deepEqual(state.toolPatches[1].write, { high_risk: false });
});

test("the MCP server list counts reachability and connections and filters to the unusable ones", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  state.published = [
    { id: "docs", region: "eu", base_url: "https://docs.example.eu/mcp" },
    { id: "crm", region: "eu", base_url: "https://crm.example.eu/mcp", reachable: false },
    { id: "drive", region: "eu", base_url: "https://drive.example.eu/mcp", auth_mode: "oauth_authorization_code", connected: false },
  ];
  await goto("mcp");
  await page.locator(".kpi").getByText("2/3 reachable", { exact: true }).waitFor();
  await page.locator(".kpi").getByText("1 not connected", { exact: true }).waitFor();
  const chips = page.getByRole("group", { name: "Quick filter" });
  assert.deepEqual(await chips.getByRole("button").allTextContents(), ["All (3)", "Unreachable (1)", "Not connected (1)"]);
  // Default grid view shows cards with auth status (no bare dash).
  await page.getByRole("link", { name: /docs\.example\.eu/ }).getByText(/none/).waitFor();
  await chips.getByRole("button", { name: "Unreachable (1)" }).click();
  await page.getByText("1 of 3", { exact: true }).waitFor();
  assert.equal(await page.getByRole("link", { name: /crm\.example\.eu/ }).count(), 1);
  assert.equal(await page.getByRole("link", { name: /docs\.example\.eu/ }).count(), 0);
  // Switching to the compact Table view keeps the same filtered result.
  await page.getByRole("button", { name: "Table", exact: true }).click();
  await page.getByRole("cell", { name: "crm", exact: true }).waitFor();
  assert.equal(await page.getByRole("cell", { name: "docs", exact: true }).count(), 0);
  await page.getByPlaceholder("filter by id / URL…").fill("nothing-matches");
  await page.getByText("No server matches the filter.", { exact: true }).waitFor();
});

test("popular MCP templates prefill the form without writing until saved", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  await goto("mcp");
  await page.getByRole("button", { name: /GitHub/ }).click();
  await page.getByText("Add MCP server").first().waitFor();
  assert.equal(await page.getByLabel("ID", { exact: true }).inputValue(), "github");
  assert.equal(
    await page.getByLabel("MCP endpoint URL (Streamable HTTP)").inputValue(),
    "https://api.githubcopilot.com/mcp/",
  );
  assert.equal(await page.getByLabel("Upstream auth").inputValue(), "api_key");
  // Entering a bearer for GitHub and switching to Stripe must clear the bearer.
  await page.getByLabel("Bearer token", { exact: true }).fill("ghp-secret-token");
  await page.getByRole("button", { name: "Stripe", exact: true }).click();
  assert.equal(await page.getByLabel("ID", { exact: true }).inputValue(), "stripe");
  assert.equal(await page.getByLabel("Bearer token", { exact: true }).inputValue(), "");
  // Without a bearer, Save names the missing field and focuses it — no write.
  await page.getByRole("button", { name: "Save and apply" }).click();
  await page.getByText("Required.", { exact: true }).waitFor();
  const bearer = page.getByLabel("Bearer token", { exact: true });
  assert.equal(await bearer.getAttribute("aria-invalid"), "true");
  assert.ok(await bearer.evaluate((el) => el === document.activeElement));
  // Switching to another template from the form's chip bar updates the draft.
  await page.getByRole("button", { name: "Self-hosted MCP", exact: true }).click();
  assert.equal(await page.getByLabel("ID", { exact: true }).inputValue(), "internal-mcp");
  assert.equal(await page.getByLabel("Upstream auth").inputValue(), "none");
  assert.equal(state.writes.length, 0);
  // The public documentation servers need no credential: prefilled, they save as they are.
  await page.getByRole("button", { name: "Microsoft Learn", exact: true }).click();
  assert.equal(await page.getByLabel("ID", { exact: true }).inputValue(), "microsoft-learn");
  assert.equal(await page.getByLabel("Upstream auth").inputValue(), "none");
  await page.getByRole("button", { name: "AWS Knowledge", exact: true }).click();
  assert.equal(await page.getByLabel("Upstream auth").inputValue(), "none");
  assert.equal(await page.getByLabel("Bearer token", { exact: true }).count(), 0);
  await page.getByRole("button", { name: "Save and apply" }).click();
  await page.getByRole("button", { name: "Save and apply" }).waitFor({ state: "detached" });
  const [write] = state.writes;
  assert.equal(write.entry.id, "aws-knowledge");
  assert.equal(write.entry.base_url, "https://knowledge-mcp.global.api.aws");
  assert.equal(write.entry.region, "north_america");
  assert.equal(write.entry.api_key, undefined);
  assert.equal(write.entry.auth, undefined);
});

test("a half-written argument rule in the folded section blocks the save and is shown", async (t) => {
  const { state, page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  await goto("mcp");
  await page.getByRole("button", { name: "Add MCP server" }).click();
  await page.getByLabel("ID", { exact: true }).fill("docs");
  await page.getByLabel("MCP endpoint URL (Streamable HTTP)").fill("https://docs.example.eu/mcp");
  const advanced = page.getByRole("button", { name: /Governance, pricing & rules/ });
  await advanced.click();
  await page.getByRole("button", { name: "Add rule" }).click();
  await page.getByLabel("Tool pattern").fill("search");
  // Fold the section with the rule still missing its argument, then save.
  await advanced.click();
  assert.equal(await page.getByLabel("Tool pattern").isVisible(), false);
  await page.getByRole("button", { name: "Save and apply" }).click();
  // Refused: the section opens on the rule, which is marked and focused.
  const argument = page.getByLabel("Argument path");
  await argument.waitFor();
  assert.equal(await argument.getAttribute("aria-invalid"), "true");
  assert.equal(await page.getByLabel("Tool pattern").evaluate(el => el === document.activeElement), true);
  assert.deepEqual(state.writes, []);
});

test("skills registry registers, approves, blocks and deletes a skill", async (t) => {
  const { page, goto } = await fixture(t, {
    permissions: { "providers:read": "all", "config:write": "all", "reload:write": "all" },
  });
  await goto("mcp");
  await page.getByRole("button", { name: "Register skill" }).click();
  await page.getByLabel("Skill ID").fill("code-review");
  await page.getByLabel("Content hash").fill("sha256:abc123");
  await page.getByLabel("Allowed LLM tools (comma-separated, optional)").fill("@file_read, grep");
  await page.getByRole("button", { name: "Save skill" }).click();
  await page.getByText("code-review").waitFor();
  await page.getByRole("button", { name: "Approve" }).click();
  await page.getByText("Approved").waitFor();
  await page.getByRole("button", { name: "Block" }).click();
  await page.getByText("Blocked").waitFor();
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByText("No skills registered yet.").waitFor();
});
