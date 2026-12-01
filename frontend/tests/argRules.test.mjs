import assert from "node:assert/strict";
import { test } from "node:test";
import {
  argRulesToEntry,
  emptyRule,
  moveRule,
  parseArgRules,
  pathsForTool,
  ruleComplete,
  schemaPaths,
} from "../src/lib/argRules.ts";

test("parseArgRules reads the config field defensively", () => {
  assert.deepEqual(parseArgRules(undefined), []);
  assert.deepEqual(parseArgRules(null), []);
  assert.deepEqual(parseArgRules("nope"), []);
  assert.deepEqual(parseArgRules({ tool: "t" }), []);
  const rules = parseArgRules([
    { tool: "run_*", argument: "command", pattern: "rm\\s+-rf", action: "block" },
    { tool: "fetch", argument: "doc", pattern: "audit-", action: "log" },
    // Malformed rows are dropped, not crashed on.
    null,
    "text",
    ["array"],
    // Missing fields default to empty strings; unknown action to block.
    { tool: "t" },
    { tool: "t", argument: "a", pattern: ".", action: "deny" },
  ]);
  assert.deepEqual(rules, [
    { tool: "run_*", argument: "command", pattern: "rm\\s+-rf", action: "block" },
    { tool: "fetch", argument: "doc", pattern: "audit-", action: "log" },
    { tool: "t", argument: "", pattern: "", action: "block" },
    { tool: "t", argument: "a", pattern: ".", action: "block" },
  ]);
});

test("argRulesToEntry trims tool/argument, keeps the regex verbatim and the order", () => {
  const rules = [
    { tool: " search ", argument: " q ", pattern: " audit ", action: "log" },
    { tool: "*", argument: "x", pattern: ".*", action: "block" },
  ];
  assert.deepEqual(argRulesToEntry(rules), [
    // Whitespace in a regex is semantically significant ('foo ' !== 'foo'):
    // the pattern is never trimmed — publish does not trim it either.
    { tool: "search", argument: "q", pattern: " audit ", action: "log" },
    { tool: "*", argument: "x", pattern: ".*", action: "block" },
  ]);
  assert.deepEqual(argRulesToEntry([]), []);
});

test("ruleComplete requires tool and argument, not a pattern", () => {
  assert.ok(ruleComplete({ tool: "t", argument: "a", pattern: "", action: "block" }));
  assert.ok(!ruleComplete({ ...emptyRule(), tool: "t" }));
  assert.ok(!ruleComplete({ ...emptyRule(), argument: "a" }));
  assert.ok(!ruleComplete({ tool: "  ", argument: "a", pattern: ".", action: "log" }));
});

test("moveRule reorders without sorting, and never mutates", () => {
  const rules = ["a", "b", "c", "d"];
  assert.deepEqual(moveRule(rules, 0, 2), ["b", "c", "a", "d"]);
  assert.deepEqual(moveRule(rules, 3, 0), ["d", "a", "b", "c"]);
  assert.deepEqual(moveRule(rules, 1, 2), ["a", "c", "b", "d"]);
  // No-op and out-of-range moves return a copy, unchanged.
  for (const [from, to] of [[1, 1], [-1, 2], [0, 4], [4, 0]]) {
    const moved = moveRule(rules, from, to);
    assert.deepEqual(moved, rules);
    assert.notEqual(moved, rules);
  }
  assert.deepEqual(rules, ["a", "b", "c", "d"]);
  assert.deepEqual(moveRule([], 0, 0), []);
});

test("schemaPaths offers dotted property paths, never array indices", () => {
  const schema = {
    type: "object",
    properties: {
      command: { type: "string" },
      opts: {
        type: "object",
        properties: {
          cwd: { type: "string" },
          env: { type: "object", properties: { HOME: { type: "string" } } },
        },
      },
      // The matcher cannot name array elements: items is not descended.
      list: { type: "array", items: { type: "object", properties: { x: { type: "string" } } } },
    },
  };
  assert.deepEqual(schemaPaths(schema), [
    "command",
    "list",
    "opts",
    "opts.cwd",
    "opts.env",
    "opts.env.HOME",
  ]);
  assert.deepEqual(schemaPaths(null), []);
  assert.deepEqual(schemaPaths({ type: "string" }), []);
  assert.deepEqual(schemaPaths({ properties: { a: null, b: { properties: {} } } }), ["a", "b"]);
});

test("schemaPaths is bounded on deep or hostile schemas", () => {
  // A self-referential schema must not recurse forever.
  const node = { type: "object", properties: {} };
  node.properties.child = node;
  const paths = schemaPaths(node);
  assert.ok(paths.length > 0 && paths.length <= 200);
  assert.ok(paths.every((p) => p.split(".").length <= 6));
  // A wide schema is capped too.
  const wide = { properties: Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`p${i}`, {}])) };
  assert.ok(schemaPaths(wide).length <= 200);
});

test("pathsForTool matches the tool name exactly — patterns get no schema", () => {
  const tools = [
    { name: "run_shell", inputSchema: { properties: { command: { type: "string" } } } },
    { name: "search", inputSchema: null },
  ];
  assert.deepEqual(pathsForTool(tools, "run_shell"), ["command"]);
  assert.deepEqual(pathsForTool(tools, "run_*"), []);
  assert.deepEqual(pathsForTool(tools, "search"), []);
  assert.deepEqual(pathsForTool(tools, "missing"), []);
  assert.deepEqual(pathsForTool([], "run_shell"), []);
});
