import assert from "node:assert/strict";
import { test } from "node:test";
import { RATE_DIM_KEYS, RATE_DIM_ROWS, diffRows, emptyRateDims } from "../src/lib/policyDimRows.ts";

// The draft-vs-active diff must show every dimension the backend validates
// (LimitBody in core/src/policy/mod.rs: rpm, tpm, successful_rpm — money is a
// `budget` policy now, and a rate body naming cost/period is refused). Issue #155: successful_rpm was missing from the hand-written diff
// list, so a draft changing only that dimension rendered as identical to the
// active version while activating it changed enforcement. These cases pin
// completeness and order so a future dimension cannot be forgotten again.
//
// One counter since the rate unify: `mcp_rpm`/`a2a_rpm` are gone, and `rpm`
// counts `/v1`, MCP tool calls and A2A sends together.

const BODY_DIMENSIONS = ["rpm", "tpm", "successful_rpm"];

test("diffRows covers exactly the dimensions the backend validates", () => {
  assert.deepEqual(
    diffRows().map((row) => row.key),
    BODY_DIMENSIONS,
  );
});

test("successful_rpm is in the diff (regression for #155)", () => {
  const keys = diffRows().map((row) => row.key);
  assert.ok(keys.includes("successful_rpm"));
  // The rate dimensions keep the editor order, not alphabetical.
  assert.deepEqual(keys.slice(0, RATE_DIM_KEYS.length), [...RATE_DIM_KEYS]);
});

test("RATE_DIM_ROWS is derived from RATE_DIM_KEYS, with the i18n keys as labels", () => {
  assert.deepEqual(
    RATE_DIM_ROWS.map((row) => row.key),
    [...RATE_DIM_KEYS],
  );
  for (const row of RATE_DIM_ROWS) {
    assert.equal(row.label, `policies.field.${row.key}`);
  }
  // Every rate dimension reaches the diff; none is dropped or duplicated.
  for (const key of RATE_DIM_KEYS) {
    assert.equal(diffRows().filter((row) => row.key === key).length, 1);
  }
});

test("money is not a rate dimension: no cost or period row", () => {
  const keys = diffRows().map((row) => row.key);
  assert.ok(!keys.includes("cost"));
  assert.ok(!keys.includes("period"));
});

test("emptyRateDims blanks every rate dimension, so a fresh body stays complete", () => {
  const blank = emptyRateDims();
  assert.deepEqual(Object.keys(blank), [...RATE_DIM_KEYS]);
  for (const value of Object.values(blank)) assert.equal(value, null);
});
