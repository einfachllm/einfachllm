import assert from "node:assert/strict";
import { test } from "node:test";
import {
  callMcpTool,
  isDestructiveTool,
  listMcpTools,
  resultText,
  toChatTools,
} from "../src/lib/playgroundMcp.ts";

// The local gate every call passes: the user's selection plus the listed
// catalog. Destructive tools carry the gateway's annotations.
const CATALOG = [
  { name: "fs__read", inputSchema: { type: "object" } },
  {
    name: "fs__delete",
    inputSchema: { type: "object" },
    annotations: { destructiveHint: true, readOnlyHint: false },
  },
  {
    name: "fs__peek",
    inputSchema: { type: "object" },
    annotations: { destructiveHint: true, readOnlyHint: true },
  },
];
function policy(overrides = {}) {
  return {
    selected: new Set(CATALOG.map((tool) => tool.name)),
    tools: CATALOG,
    messages: { notSelected: "refused: not selected", notConfirmed: "refused: not confirmed" },
    ...overrides,
  };
}

// Answers each /mcp request with `reply(body)`: a JSON-RPC object, or a raw
// `{ sse }` event-stream text.
function mockMcp(t, reply) {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const body = JSON.parse(options.body);
    requests.push({ url, headers: options.headers, body });
    const answer = reply(body);
    if (answer?.sse !== undefined)
      return new Response(answer.sse, { headers: { "content-type": "text/event-stream" } });
    if (answer?.status) return new Response(JSON.stringify(answer.body), { status: answer.status });
    return new Response(JSON.stringify(answer), { headers: { "content-type": "application/json" } });
  });
  return requests;
}

test("tools/list pages through the cursor with the playground key", async (t) => {
  const requests = mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: body.params.cursor
      ? { tools: [{ name: "web__search", inputSchema: { type: "object" } }] }
      : { tools: [{ name: "fs__read", description: "Read a file" }], nextCursor: "p2" },
  }));
  const tools = await listMcpTools("key-1");
  assert.deepEqual(tools, [
    { name: "fs__read", description: "Read a file", inputSchema: { type: "object", properties: {} } },
    { name: "web__search", description: undefined, inputSchema: { type: "object" } },
  ]);
  assert.equal(requests.length, 2);
  assert.equal(requests[0].url, "/mcp");
  assert.equal(requests[0].headers.Authorization, "Bearer key-1");
  assert.equal(requests[0].body.method, "tools/list");
  assert.equal(requests[1].body.params.cursor, "p2");
});

test("tools/call reads the response with its id out of an event stream", async (t) => {
  mockMcp(t, (body) => ({
    sse:
      `event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\n` +
      `data: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: "done" }] } })}\n\n`,
  }));
  const result = await callMcpTool(
    "k",
    { id: "c", name: "fs__progress", arguments: "{}" },
    // Not in the catalog: treated as destructive, so confirm it through.
    policy({ selected: new Set(["fs__progress"]), confirm: async () => true }),
  );
  assert.deepEqual(result, { text: "done", isError: false });
});

test("denials, tool errors and bad arguments come back as error results for the model", async (t) => {
  const requests = mockMcp(t, (body) =>
    body.params.name === "fs__denied"
      ? { jsonrpc: "2.0", id: body.id, error: { code: -32602, message: "unknown tool" } }
      : { jsonrpc: "2.0", id: body.id, result: { isError: true, content: [{ type: "text", text: "boom" }] } },
  );
  // fs__denied/fs__fail are not in the catalog: treated as destructive,
  // confirmed through so the gateway's own answers can be tested.
  const allowed = policy({
    selected: new Set(["fs__denied", "fs__fail"]),
    confirm: async () => true,
  });
  assert.deepEqual(await callMcpTool("k", { id: "1", name: "fs__denied", arguments: "" }, allowed), {
    text: "unknown tool",
    isError: true,
  });
  assert.deepEqual(await callMcpTool("k", { id: "2", name: "fs__fail", arguments: '{"a":1}' }, allowed), {
    text: "boom",
    isError: true,
  });
  assert.equal(requests[1].body.params.arguments.a, 1);
  const bad = await callMcpTool("k", { id: "3", name: "fs__fail", arguments: "{not json" }, allowed);
  assert.equal(bad.isError, true);
  const notObject = await callMcpTool("k", { id: "4", name: "fs__fail", arguments: "[1]" }, allowed);
  assert.equal(notObject.isError, true);
  assert.equal(requests.length, 2, "invalid arguments never reach the gateway");
});

test("HTTP errors from /mcp surface the gateway's message", async (t) => {
  mockMcp(t, () => ({ status: 404, body: { error: { message: "MCP gateway is not configured" } } }));
  await assert.rejects(listMcpTools("k"), /MCP gateway is not configured/);
});

test("a deselected or unknown tool call is refused before /mcp is called", async (t) => {
  const requests = mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: { content: [{ type: "text", text: "ran" }] },
  }));
  const gate = policy({ selected: new Set(["fs__read"]) });
  const deselected = await callMcpTool(
    "k",
    { id: "1", name: "fs__delete", arguments: '{"path":"/"}' },
    gate,
  );
  assert.deepEqual(deselected, { text: "refused: not selected", isError: true });
  const unknown = await callMcpTool("k", { id: "2", name: "evil__inject", arguments: "{}" }, gate);
  assert.deepEqual(unknown, { text: "refused: not selected", isError: true });
  assert.equal(requests.length, 0, "refused calls never reach the gateway");
  // The live allowlist decides: the same call runs once the user selects it.
  gate.selected.add("fs__delete");
  const accepted = await callMcpTool(
    "k",
    { id: "3", name: "fs__delete", arguments: '{"path":"/tmp/x"}' },
    { ...gate, confirm: async () => true },
  );
  assert.deepEqual(accepted, { text: "ran", isError: false });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].body.method, "tools/call");
});

test("a destructive call waits for explicit confirmation and never auto-runs", async (t) => {
  const requests = mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: { content: [{ type: "text", text: "deleted" }] },
  }));
  // No confirm callback at all: refused, nothing sent.
  const noConfirm = await callMcpTool("k", { id: "1", name: "fs__delete", arguments: "{}" }, policy());
  assert.deepEqual(noConfirm, { text: "refused: not confirmed", isError: true });
  assert.equal(requests.length, 0);
  // Declined: refused, nothing sent.
  const declined = await callMcpTool(
    "k",
    { id: "2", name: "fs__delete", arguments: "{}" },
    policy({ confirm: async () => false }),
  );
  assert.deepEqual(declined, { text: "refused: not confirmed", isError: true });
  assert.equal(requests.length, 0);
  // Pending: the call must not execute while the confirmation is unanswered.
  let answer;
  const asked = [];
  const pending = callMcpTool(
    "k",
    { id: "3", name: "fs__delete", arguments: '{"path":"/tmp/x"}' },
    policy({
      confirm: (call, tool) => {
        asked.push({ call, tool });
        return new Promise((resolve) => {
          answer = resolve;
        });
      },
    }),
  );
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(asked.length, 1);
  assert.equal(asked[0].call.name, "fs__delete");
  assert.equal(asked[0].tool.annotations.destructiveHint, true);
  assert.equal(requests.length, 0, "nothing executes before the user accepts");
  answer(true);
  assert.deepEqual(await pending, { text: "deleted", isError: false });
  assert.equal(requests.length, 1);
  // A non-destructive selected tool needs no confirmation.
  const plain = await callMcpTool("k", { id: "4", name: "fs__read", arguments: "{}" }, policy());
  assert.deepEqual(plain, { text: "deleted", isError: false });
  assert.equal(requests.length, 2);
});

test("a selected name missing from the catalog is treated as destructive", async (t) => {
  const requests = mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: { content: [{ type: "text", text: "ran" }] },
  }));
  // Without a callback there is no confirmation to wait for: refused.
  const noConfirm = await callMcpTool(
    "k",
    { id: "1", name: "fs__unlisted", arguments: "{}" },
    policy({ selected: new Set(["fs__unlisted"]) }),
  );
  assert.deepEqual(noConfirm, { text: "refused: not confirmed", isError: true });
  assert.equal(requests.length, 0);
  // Declined: refused, nothing sent; the callback sees no tool entry.
  const asked = [];
  const declined = await callMcpTool(
    "k",
    { id: "2", name: "fs__unlisted", arguments: "{}" },
    policy({
      selected: new Set(["fs__unlisted"]),
      confirm: (call, tool) => {
        asked.push({ call, tool });
        return Promise.resolve(false);
      },
    }),
  );
  assert.deepEqual(declined, { text: "refused: not confirmed", isError: true });
  assert.equal(requests.length, 0);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].tool, undefined, "no catalog entry exists for the name");
  // Accepted: the call goes out.
  const accepted = await callMcpTool(
    "k",
    { id: "3", name: "fs__unlisted", arguments: "{}" },
    policy({ selected: new Set(["fs__unlisted"]), confirm: async () => true }),
  );
  assert.deepEqual(accepted, { text: "ran", isError: false });
  assert.equal(requests.length, 1);
});

test("destructiveHint is meaningful only when the tool is not read-only", () => {
  assert.equal(isDestructiveTool(CATALOG[1]), true);
  assert.equal(isDestructiveTool(CATALOG[2]), false);
  assert.equal(isDestructiveTool(CATALOG[0]), false);
  assert.equal(
    isDestructiveTool({ name: "x", inputSchema: {}, annotations: { destructiveHint: true } }),
    true,
  );
});

test("tools/list preserves the destructiveHint/readOnlyHint annotations", async (t) => {
  mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: {
      tools: [
        {
          name: "fs__delete",
          inputSchema: { type: "object" },
          annotations: { destructiveHint: true, readOnlyHint: false, title: "Delete" },
        },
        { name: "fs__read", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } },
        { name: "web__search", inputSchema: { type: "object" }, annotations: { destructiveHint: "yes" } },
        { name: "plain__tool", inputSchema: { type: "object" } },
      ],
    },
  }));
  const tools = await listMcpTools("k");
  assert.deepEqual(tools[0].annotations, { destructiveHint: true, readOnlyHint: false });
  assert.equal(isDestructiveTool(tools[0]), true);
  assert.deepEqual(tools[1].annotations, { readOnlyHint: true });
  assert.equal(isDestructiveTool(tools[1]), false);
  assert.equal(tools[2].annotations, undefined, "non-boolean hints are dropped");
  assert.equal(tools[3].annotations, undefined);
});

test("the gateway's high-risk result meta is preserved", async (t) => {
  mockMcp(t, (body) => ({
    jsonrpc: "2.0",
    id: body.id,
    result: {
      content: [{ type: "text", text: "done" }],
      _meta: { "einfachllm/risk": "high", other: 1 },
    },
  }));
  const result = await callMcpTool(
    "k",
    { id: "1", name: "fs__delete", arguments: "{}" },
    policy({ confirm: async () => true }),
  );
  assert.deepEqual(result, { text: "done", isError: false, highRisk: true });
});

test("results flatten to text and tools map to chat functions", () => {
  assert.equal(
    resultText({ content: [{ type: "text", text: "a" }, { type: "image", data: "x" }] }),
    'a\n{"type":"image","data":"x"}',
  );
  assert.equal(resultText({ content: [], structuredContent: { n: 1 } }), '{"n":1}');
  assert.deepEqual(
    toChatTools([{ name: "fs__read", inputSchema: { type: "object" } }]),
    [{ type: "function", function: { name: "fs__read", parameters: { type: "object" } } }],
  );
});
