import assert from "node:assert/strict";
import { test } from "node:test";
import { tokenCount } from "../src/lib/tokens.ts";

test("windows read at a glance", () => {
  assert.equal(tokenCount(512), "512");
  assert.equal(tokenCount(8192), "8.2k");
  assert.equal(tokenCount(128000), "128k");
  assert.equal(tokenCount(1048576), "1M");
  assert.equal(tokenCount(2_000_000), "2M");
});

test("a value that rounds up to a thousand k is a million", () => {
  assert.equal(tokenCount(999_499), "999k");
  assert.equal(tokenCount(999_999), "1M");
  assert.equal(tokenCount(9_999), "10k");
});
