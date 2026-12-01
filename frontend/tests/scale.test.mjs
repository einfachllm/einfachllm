import assert from "node:assert/strict";
import { test } from "node:test";
import { countScale, niceAxis } from "../src/lib/scale.ts";

test("ticks are multiples of a round step and the top covers the peak", () => {
  assert.deepEqual(niceAxis(5), { max: 6, ticks: [0, 2, 4, 6] });
  assert.deepEqual(niceAxis(100), { max: 100, ticks: [0, 25, 50, 75, 100] });
  assert.deepEqual(niceAxis(870).ticks, [0, 250, 500, 750, 1000]);
  assert.deepEqual(niceAxis(0.3).ticks, [0, 0.1, 0.2, 0.3]);
});

test("integer axes never get fractional ticks", () => {
  assert.deepEqual(niceAxis(1, { integer: true }), { max: 1, ticks: [0, 1] });
  assert.deepEqual(niceAxis(3, { integer: true }).ticks, [0, 1, 2, 3]);
  // 9 / 4 = 2.25 would pick a 2.5 step: 0, 2.5, 5 is not a count axis.
  assert.deepEqual(niceAxis(9, { integer: true }).ticks, [0, 5, 10]);
  assert.deepEqual(niceAxis(0.4, { integer: true }).ticks, [0, 1]);
});

test("an empty or broken series still yields a usable axis", () => {
  assert.deepEqual(niceAxis(0).ticks, [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(niceAxis(Number.NaN).ticks, [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(niceAxis(0, { integer: true }).ticks, [0, 1]);
});

test("count axes scale to the unit the tick step reaches", () => {
  assert.equal(countScale(niceAxis(870, { integer: true }).ticks), 1);
  assert.equal(countScale(niceAxis(9_000, { integer: true }).ticks), 1);
  assert.equal(countScale(niceAxis(80_000, { integer: true }).ticks), 1e3);
  // The reported case: a 0..1e9 token axis reads 0, 250, …, 1.000 Mio.
  const ticks = niceAxis(870_000_000, { integer: true }).ticks;
  assert.deepEqual(ticks, [0, 250e6, 500e6, 750e6, 1e9]);
  assert.equal(countScale(ticks), 1e6);
  assert.equal(countScale(niceAxis(9e9, { integer: true }).ticks), 1e9);
  assert.equal(countScale([0]), 1);
});
