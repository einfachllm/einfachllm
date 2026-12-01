import assert from "node:assert/strict";
import { test } from "node:test";
import { computeCost } from "../src/lib/computeCost.ts";

// The same worked examples the Rust test pins (core/src/metering.rs,
// `cost_matches_reference_formula`), so the two implementations of the receipt
// formula cannot drift apart silently.
test("mirrors the gateway cost formula", () => {
  // 1000 in (200 cached at ratio 0.1) + 500 out, 3.0/15.0 per 1M.
  const expected = (800 / 1e6) * 3.0 + (200 / 1e6) * 3.0 * 0.1 + (500 / 1e6) * 15.0;
  assert.ok(
    Math.abs(
      computeCost({
        inputPrice: 3.0,
        outputPrice: 15.0,
        cacheRatio: 0.1,
        tokensIn: 1000,
        tokensOut: 500,
        cachedTokens: 200,
      }) - expected,
    ) < 1e-12,
  );
  // Missing prices bill 0 for that side only.
  assert.equal(
    computeCost({
      inputPrice: null,
      outputPrice: 15.0,
      cacheRatio: 0.1,
      tokensIn: 1000,
      tokensOut: 0,
      cachedTokens: 0,
    }),
    0,
  );
  // Cached can never exceed prompt tokens.
  assert.ok(
    Math.abs(
      computeCost({
        inputPrice: 1.0,
        outputPrice: null,
        cacheRatio: 0.5,
        tokensIn: 10,
        tokensOut: 0,
        cachedTokens: 999,
      }) - (10 / 1e6) * 1.0 * 0.5,
    ) < 1e-12,
  );
  // Negative counts floor at 0, like the Rust side.
  assert.equal(
    computeCost({
      inputPrice: 3.0,
      outputPrice: 15.0,
      cacheRatio: 0.1,
      tokensIn: -1,
      tokensOut: -5,
      cachedTokens: 7,
    }),
    0,
  );
});

// The per-kind prices, pinned against the Rust test
// `per_kind_prices_replace_the_ratio_and_the_side_price`.
test("per-kind prices replace the ratio and the side price", () => {
  const usage = {
    tokensIn: 1000,
    tokensOut: 500,
    cachedTokens: 200,
    cacheWriteTokens: 100,
    reasoningTokens: 300,
  };
  const priced = computeCost({
    inputPrice: 3.0,
    outputPrice: 15.0,
    cacheRatio: 0.5,
    cachedInputPrice: 0.3,
    cacheWritePrice: 3.75,
    reasoningOutputPrice: 20.0,
    ...usage,
  });
  const expected =
    (700 / 1e6) * 3.0 +
    (200 / 1e6) * 0.3 +
    (100 / 1e6) * 3.75 +
    (200 / 1e6) * 15.0 +
    (300 / 1e6) * 20.0;
  assert.ok(Math.abs(priced - expected) < 1e-12);
  // Without them the same usage bills writes and reasoning at the plain
  // side price — the pre-existing formula.
  const plain = computeCost({ inputPrice: 3.0, outputPrice: 15.0, cacheRatio: 0.5, ...usage });
  const plainExpected = (800 / 1e6) * 3.0 + (200 / 1e6) * 3.0 * 0.5 + (500 / 1e6) * 15.0;
  assert.ok(Math.abs(plain - plainExpected) < 1e-12);
  // Subsets are clamped into their whole.
  const clamped = computeCost({
    inputPrice: 1.0,
    outputPrice: 1.0,
    cacheRatio: 1.0,
    cacheWritePrice: 2.0,
    reasoningOutputPrice: 2.0,
    tokensIn: 100,
    tokensOut: 50,
    cachedTokens: 80,
    cacheWriteTokens: 60,
    reasoningTokens: 90,
  });
  assert.ok(Math.abs(clamped - ((80 + 20 * 2 + 50 * 2) / 1e6)) < 1e-12);
});
