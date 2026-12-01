import assert from "node:assert/strict";
import { test } from "node:test";
import { streamCompletion } from "../src/lib/playgroundStream.ts";

const event = (data) => `data: ${JSON.stringify(data)}\n\n`;
const delta = (value) => ({ choices: [{ delta: value }] });

function fixture(t, text, { split = false, headers = {}, status = 200, open = false } = {}) {
  let cancelled = false;
  const bytes = new TextEncoder().encode(text);
  const stream = new ReadableStream({
    start(controller) {
      if (split) for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
      else controller.enqueue(bytes);
      if (!open) controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  let request;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    request = { url, ...options };
    return new Response(stream, { headers, status });
  });
  const updates = [];
  const controller = new AbortController();
  return {
    updates,
    controller,
    stream,
    request: () => request,
    cancelled: () => cancelled,
    run: (options = {}) =>
      streamCompletion({
        body: { model: "test", stream: true },
        apiKey: "test-key",
        signal: controller.signal,
        onUpdate: (value) => updates.push(value),
        ...options,
      }),
  };
}

test("SSE handles byte-split UTF-8, CRLF, multiline data, reasoning and trailing DONE", async (t) => {
  const text =
    ': keepalive\r\n\r\ndata: {"model":"served",\r\ndata: "choices":[{"delta":{"reasoning_content":"Überlegen 🧠"}}]}\r\n\r\n' +
    event(delta({ reasoning: " weiter" })) +
    event(delta({ content: "Hallo 🌍" })) +
    event({ choices: [{ delta: {}, finish_reason: "stop" }] }) +
    event({ choices: [], usage: { prompt_tokens: 7, completion_tokens: 9 } }) +
    "data: [DONE]";
  const f = fixture(t, text, { split: true, headers: { "x-request-id": "req-1" } });
  const result = await f.run();
  assert.equal(result.content, "Hallo 🌍");
  assert.equal(result.reasoning, "Überlegen 🧠 weiter");
  assert.equal(result.servedModel, "served");
  assert.equal(result.requestId, "req-1");
  assert.equal(result.tokensIn, 7);
  assert.equal(result.tokensOut, 9);
  assert.ok(result.ttftMs >= 0);
  assert.ok(result.latencyMs >= result.ttftMs);
  assert.equal(f.updates[0].content, "");
  assert.equal(f.updates[0].reasoning, "Überlegen 🧠");
  assert.equal(f.request().url, "/v1/chat/completions");
  assert.equal(f.request().headers.Authorization, "Bearer test-key");
  assert.equal(f.request().signal, f.controller.signal);
  assert.equal(f.stream.locked, false);
});

test("streamed tool calls assemble from fragments keyed by index", async (t) => {
  const call = (index, value) => delta({ tool_calls: [{ index, ...value }] });
  const f = fixture(
    t,
    event(call(0, { id: "call_a", type: "function", function: { name: "fs__read", arguments: "" } })) +
      event(call(1, { id: "call_b", type: "function", function: { name: "web__search", arguments: '{"q"' } })) +
      event(call(0, { function: { arguments: '{"path":' } })) +
      event(call(0, { function: { arguments: '"a.txt"}' } })) +
      event(call(1, { function: { arguments: ':"eu"}' } })) +
      event({ choices: [{ delta: {}, finish_reason: "tool_calls" }] }) +
      "data: [DONE]\n\n",
  );
  const result = await f.run();
  assert.equal(result.content, "");
  assert.deepEqual(result.toolCalls, [
    { id: "call_a", name: "fs__read", arguments: '{"path":"a.txt"}' },
    { id: "call_b", name: "web__search", arguments: '{"q":"eu"}' },
  ]);
});

test("a non-streamed reply lists its tool calls in the message", async (t) => {
  const f = fixture(
    t,
    JSON.stringify({
      choices: [
        {
          message: {
            content: null,
            tool_calls: [
              { id: "c1", type: "function", function: { name: "fs__read", arguments: "{}" } },
            ],
          },
          finish_reason: "tool_calls",
        },
      ],
    }),
  );
  const result = await f.run({ body: { model: "test", stream: false } });
  assert.deepEqual(result.toolCalls, [{ id: "c1", name: "fs__read", arguments: "{}" }]);
  assert.equal(result.content, "");
});

test("role and keepalive chunks do not count toward first token", async (t) => {
  const f = fixture(t, ": ping\n\n" + event(delta({ role: "assistant" })) + "data: [DONE]\n\n");
  const result = await f.run();
  assert.equal(result.ttftMs, undefined);
  assert.equal(f.updates[0].ttftMs, undefined);
});

test("finish reason accepts EOF and still receives final usage", async (t) => {
  const f = fixture(
    t,
    event(delta({ content: "answer" })) +
      event({ choices: [{ finish_reason: "stop" }] }) +
      'data: {"usage":{"prompt_tokens":2,"completion_tokens":3}}',
  );
  const result = await f.run();
  assert.equal(result.content, "answer");
  assert.equal(result.tokensOut, 3);
});

test("DONE cancels an open connection without waiting for EOF", async (t) => {
  const f = fixture(t, event(delta({ content: "answer" })) + "data: [DONE]\n\n", { open: true });
  assert.equal((await f.run()).content, "answer");
  assert.equal(f.cancelled(), true);
  assert.equal(f.stream.locked, false);
});

for (const [name, text, expected] of [
  ["truncated stream", event(delta({ content: "partial" })), /ended before completion/],
  ["malformed JSON", "data: {bad}\n\n", /Invalid completion stream event/],
  ["upstream error", event({ error: { message: "Provider overloaded" } }), /Provider overloaded/],
  [
    "named error",
    'event: error\ndata: {"message":"Provider unavailable"}\n\n',
    /Provider unavailable/,
  ],
]) {
  test(name, async (t) => {
    const f = fixture(t, text);
    await assert.rejects(f.run(), expected);
    assert.equal(f.stream.locked, false);
    if (name === "truncated stream") assert.equal(f.updates.at(-1).content, "partial");
  });
}

test("abort interrupts an open read and releases reader", async (t) => {
  const f = fixture(t, event(delta({ content: "partial" })), { open: true });
  const pending = f.run({ onUpdate: () => queueMicrotask(() => f.controller.abort()) });
  await assert.rejects(pending, { name: "AbortError" });
  assert.equal(f.cancelled(), true);
  assert.equal(f.stream.locked, false);
});

test("already aborted requests never call fetch", async (t) => {
  const f = fixture(t, "");
  f.controller.abort();
  await assert.rejects(f.run(), { name: "AbortError" });
  assert.equal(f.request(), undefined);
});

for (const field of ["reasoning", "reasoning_content"]) {
  test(`non-streaming responses include ${field} and usage`, async (t) => {
    const f = fixture(
      t,
      JSON.stringify({
        model: "served",
        choices: [{ message: { content: "answer", [field]: "thought" } }],
        usage: { prompt_tokens: 4, completion_tokens: 5 },
      }),
    );
    const result = await f.run({ body: { stream: false } });
    assert.equal(result.content, "answer");
    assert.equal(result.reasoning, "thought");
    assert.equal(result.tokensIn, 4);
    assert.equal(result.tokensOut, 5);
    assert.equal(result.ttftMs, undefined);
  });
}

test("HTTP errors preserve provider detail and request ID", async (t) => {
  const f = fixture(t, JSON.stringify({ error: { message: "Budget exceeded" } }), {
    status: 429,
    headers: { "x-request-id": "req-error" },
  });
  await assert.rejects(f.run(), /Budget exceeded \(request id: req-error\)/);
});

test("parallel models keep results independent when one fails", async (t) => {
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    const { model } = JSON.parse(options.body);
    const payload =
      model === "failed"
        ? event({ error: { message: "Unavailable" } })
        : event(delta({ reasoning: `${model} thought`, content: `${model} answer` })) +
          "data: [DONE]\n\n";
    return new Response(payload);
  });
  const results = await Promise.allSettled(
    ["first", "failed", "third"].map((model) =>
      streamCompletion({
        body: { model, stream: true },
        apiKey: "test-key",
        signal: new AbortController().signal,
        onUpdate() {},
      }),
    ),
  );
  assert.equal(results[0].status, "fulfilled");
  assert.equal(results[0].value.content, "first answer");
  assert.equal(results[1].status, "rejected");
  assert.match(results[1].reason.message, /Unavailable/);
  assert.equal(results[2].status, "fulfilled");
  assert.equal(results[2].value.reasoning, "third thought");
});
