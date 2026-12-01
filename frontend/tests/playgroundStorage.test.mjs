import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  readConversations,
  saveConversation,
  deleteConversation,
  clearConversations,
} from "../src/lib/playgroundStorage.ts";

const key = "einfachllm.playground.conversations.v1";
let values;
let legacyValues;
beforeEach(() => {
  values = new Map();
  legacyValues = new Map();
  globalThis.sessionStorage = {
    getItem: (k) => values.get(k) ?? null,
    setItem: (k, value) => values.set(k, value),
    removeItem: (k) => values.delete(k),
  };
  globalThis.localStorage = {
    getItem: (k) => legacyValues.get(k) ?? null,
    setItem: (k, value) => legacyValues.set(k, value),
    removeItem: (k) => legacyValues.delete(k),
  };
});

function fixture(id = "one", updatedAt = 1) {
  return {
    id,
    title: "Compare",
    updatedAt,
    system: "Be concise",
    stream: true,
    params: { temperature: "0.7", maxTokens: "1024", topP: "", stop: "", jsonMode: false },
    lanes: ["a", "b", "c"].map((model) => ({
      id: model,
      model,
      settings: {
        system: `Instruction for ${model}`,
        stream: model !== "b",
        params: {
          temperature: model === "a" ? "0" : "1",
          maxTokens: "2048",
          topP: "0.9",
          stop: "END",
          jsonMode: model === "c",
        },
      },
      messages: [
        { role: "user", content: "Hello" },
        {
          role: "assistant",
          content: `Answer ${model}`,
          reasoning: "Consider the question",
          sourceModel: model,
          status: "done",
          meta: {
            latencyMs: 12,
            ttftMs: 3,
            tokensIn: 1,
            tokensOut: 4,
            cost: 0.001,
            servedModel: model,
            requestId: "req-1",
          },
        },
      ],
    })),
  };
}

test("explicit save retains reasoning, independent model histories and settings; update and delete work", () => {
  assert.deepEqual(readConversations(), []);
  const item = fixture();
  assert.deepEqual(saveConversation(item), [item]);
  assert.deepEqual(readConversations(), [item]);
  const updated = { ...item, title: "Renamed", updatedAt: 3 };
  saveConversation(fixture("two", 2));
  assert.deepEqual(saveConversation(updated), [updated, fixture("two", 2)]);
  assert.deepEqual(deleteConversation("one"), [fixture("two", 2)]);
  assert.deepEqual(deleteConversation("two"), []);
});

test("runtime credential properties never enter persisted objects", () => {
  const item = fixture();
  item.apiKey = "secret";
  item.params.authorization = "secret";
  item.lanes[0].credential = "secret";
  item.lanes[0].settings.apiKey = "secret";
  item.lanes[0].settings.params.authorization = "secret";
  item.lanes[0].messages[1].token = "secret";
  item.lanes[0].messages[1].meta.apiKey = "secret";
  saveConversation(item);
  assert.equal(values.get(key).includes("secret"), false);
  assert.deepEqual(readConversations(), [fixture()]);
});

test("legacy lanes inherit global settings independently; explicit invalid settings and attribution are rejected", () => {
  const legacy = fixture();
  for (const lane of legacy.lanes) delete lane.settings;
  values.set(key, JSON.stringify({ version: 1, conversations: [legacy] }));
  const [restored] = readConversations();
  const expected = { system: legacy.system, stream: legacy.stream, params: legacy.params };
  for (const lane of restored.lanes) assert.deepEqual(lane.settings, expected);
  restored.lanes[0].settings.params.temperature = "2";
  assert.equal(restored.lanes[1].settings.params.temperature, "0.7");
  assert.equal(restored.params.temperature, "0.7");
  saveConversation(restored);
  assert.deepEqual(readConversations(), [restored]);
  for (const settings of [
    null,
    {},
    { ...expected, stream: "true" },
    { ...expected, params: { ...expected.params, maxTokens: 12 } },
  ]) {
    const invalid = fixture();
    invalid.lanes[0].settings = settings;
    assert.throws(() => saveConversation(invalid));
  }
  const invalid = fixture();
  invalid.lanes[0].messages[1].sourceModel = 12;
  assert.throws(() => saveConversation(invalid));
  assert.deepEqual(readConversations(), [restored]);
});

test("corrupt, unsupported or invalid stored data cannot be silently overwritten", () => {
  const invalid = fixture();
  invalid.lanes[0].messages[1].meta.latencyMs = "12";
  for (const raw of [
    "{",
    "null",
    JSON.stringify({ version: 2, conversations: [] }),
    JSON.stringify({ version: 1, conversations: [invalid] }),
  ]) {
    values.set(key, raw);
    assert.throws(readConversations);
    assert.throws(() => saveConversation(fixture()));
    assert.throws(() => deleteConversation("one"));
    assert.equal(values.get(key), raw);
  }
});

test("storage read and write failures propagate without claiming persistence", () => {
  globalThis.sessionStorage.getItem = () => {
    throw new Error("read denied");
  };
  assert.throws(readConversations, /read denied/);
  assert.throws(() => saveConversation(fixture()), /read denied/);
  globalThis.sessionStorage.getItem = () => null;
  globalThis.sessionStorage.setItem = () => {
    throw new Error("quota exceeded");
  };
  assert.throws(() => saveConversation(fixture()), /quota exceeded/);
  assert.throws(() => deleteConversation("one"), /quota exceeded/);
});

test("rejects exceeding 50 conversations and oversized saves without losing existing data", () => {
  const items = Array.from({ length: 50 }, (_, i) => fixture(String(i), i));
  values.set(key, JSON.stringify({ version: 1, conversations: items }));
  const atCapacity = values.get(key);
  assert.throws(() => saveConversation(fixture("new", 51)), /limit reached/);
  assert.equal(values.get(key), atCapacity);
  const saved = saveConversation(fixture("0", 51));
  assert.equal(saved.length, 50);
  assert.equal(saved[0].id, "0");
  const previous = values.get(key);
  const oversized = fixture("0", 52);
  oversized.lanes[0].messages[0].content = "x".repeat(4 * 1024 * 1024);
  assert.throws(() => saveConversation(oversized), /storage limit/);
  assert.equal(values.get(key), previous);
});

test("MCP tool steps round-trip as display data; malformed steps are rejected", () => {
  const item = fixture();
  item.lanes[0].messages[1].tools = [
    { name: "github__search", arguments: '{"q":"x"}', result: "found", isError: false },
    { name: "fs__read", arguments: "{}", result: "denied", isError: true },
  ];
  item.lanes[0].messages[1].tools[0].apiKey = "secret";
  saveConversation(item);
  assert.equal(values.get(key).includes("secret"), false);
  const [read] = readConversations();
  assert.deepEqual(read.lanes[0].messages[1].tools, [
    { name: "github__search", arguments: '{"q":"x"}', result: "found", isError: false },
    { name: "fs__read", arguments: "{}", result: "denied", isError: true },
  ]);
  const bad = fixture();
  bad.lanes[0].messages[1].tools = [{ name: 1, arguments: "{}" }];
  assert.throws(() => saveConversation(bad));
  bad.lanes[0].messages[1].tools = "github__search";
  assert.throws(() => saveConversation(bad));
});

test("reasoning effort round-trips; conversations saved without it still load unchanged", () => {
  const item = fixture();
  item.lanes[0].settings.params.reasoningEffort = "high";
  saveConversation(item);
  const [read] = readConversations();
  assert.equal(read.lanes[0].settings.params.reasoningEffort, "high");
  assert.equal("reasoningEffort" in read.lanes[1].settings.params, false);
  const bad = fixture();
  bad.lanes[0].settings.params.reasoningEffort = 3;
  assert.throws(() => saveConversation(bad));
});

test("clearConversations removes sessionStorage and any legacy localStorage history", () => {
  saveConversation(fixture());
  legacyValues.set(key, "legacy-data");
  assert.equal(values.has(key), true);
  assert.equal(legacyValues.has(key), true);
  clearConversations();
  assert.equal(values.has(key), false);
  assert.equal(legacyValues.has(key), false);
  assert.deepEqual(readConversations(), []);
});
