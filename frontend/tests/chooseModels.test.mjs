import assert from "node:assert/strict";
import { test } from "node:test";
import {
  RENDER_CAP,
  applySelectAll,
  filterModelIds,
  selectableIds,
  visibleSlice,
} from "../src/lib/chooseModels.ts";

test("filter is case-insensitive substring and trims the query", () => {
  const models = ["qwen-flash-next", "Qwen38-27b", "glm-5.3-flash", "local-small"];
  assert.deepEqual(filterModelIds(models, "QWEN"), ["qwen-flash-next", "Qwen38-27b"]);
  assert.deepEqual(filterModelIds(models, "  flash "), ["qwen-flash-next", "glm-5.3-flash"]);
  assert.deepEqual(filterModelIds(models, ""), models);
  assert.deepEqual(filterModelIds(models, "nope"), []);
});

test("selectable excludes already-configured names", () => {
  const filtered = ["a", "b", "c"];
  assert.deepEqual(selectableIds(filtered, new Set(["b"])), ["a", "c"]);
  assert.deepEqual(selectableIds(filtered, new Set()), ["a", "b", "c"]);
});

test("select all adds/removes the FULL filtered set, not a rendered slice", () => {
  const selectable = Array.from({ length: RENDER_CAP + 50 }, (_, i) => `m${i}`);
  const added = applySelectAll(new Set(["keep"]), selectable, true);
  assert.equal(added.size, selectable.length + 1);
  assert.ok(added.has("keep"));
  assert.ok(added.has(`m${RENDER_CAP + 49}`)); // beyond the render cap
  const removed = applySelectAll(added, selectable, false);
  assert.deepEqual([...removed], ["keep"]); // unrelated selection survives
});

test("select all on an empty selectable set is a no-op copy", () => {
  const before = new Set(["x"]);
  const after = applySelectAll(before, [], true);
  assert.deepEqual([...after], ["x"]);
  assert.notEqual(after, before);
});

test("visible slice caps rendering and reports the hidden remainder", () => {
  const list = Array.from({ length: RENDER_CAP + 10 }, (_, i) => i);
  const { shown, hidden } = visibleSlice(list);
  assert.equal(shown.length, RENDER_CAP);
  assert.equal(hidden, 10);
  const small = visibleSlice([1, 2, 3]);
  assert.deepEqual(small.shown, [1, 2, 3]);
  assert.equal(small.hidden, 0);
});
