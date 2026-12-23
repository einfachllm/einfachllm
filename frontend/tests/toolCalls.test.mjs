import assert from "node:assert/strict";
import { test } from "node:test";
import { rawToolCall } from "../src/lib/toolCalls.ts";

const expected = { call: 'bash\n{\n  "command": "ls"\n}', result: "a\nb" };

test("a call and its result are found in each wire format", () => {
  const chat = [
    { role: "assistant", tool_calls: [{ id: "x", function: { name: "other", arguments: "{}" } },
      { id: "c", function: { name: "bash", arguments: '{"command":"ls"}' } }] },
    { role: "tool", tool_call_id: "x", content: "no" },
    { role: "tool", tool_call_id: "c", content: "a\nb" },
  ];
  const messages = [
    { role: "assistant", content: [{ type: "tool_use", id: "c", name: "bash", input: { command: "ls" } }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "c",
      content: [{ type: "text", text: "a" }, { type: "text", text: "b" }] }] },
  ];
  const responses = [
    { type: "function_call", call_id: "c", name: "bash", arguments: '{"command":"ls"}' },
    { type: "function_call_output", call_id: "c", output: "a\nb" },
  ];
  for (const body of [chat, messages, responses]) assert.deepEqual(rawToolCall(JSON.stringify(body), "c"), expected);
});

test("what cannot be found is null, never another call", () => {
  const body = JSON.stringify([{ role: "assistant", tool_calls: [{ id: "x", function: { name: "bash", arguments: "{}" } }] }]);
  assert.equal(rawToolCall(body, "c"), null);
  assert.equal(rawToolCall(body, null), null);
  assert.equal(rawToolCall(body.slice(0, 20), "x"), null);
  assert.equal(rawToolCall(null, "x"), null);
  assert.deepEqual(rawToolCall(body, "x"), { call: "bash\n{}", result: null });
});
