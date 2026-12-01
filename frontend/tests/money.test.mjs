import assert from "node:assert/strict";
import { test } from "node:test";
import { formatMoney } from "../src/lib/money.ts";

test("cents and up keep two decimals", () => {
  assert.equal(formatMoney("€", 0), "€0.00");
  assert.equal(formatMoney("€", 0.1), "€0.10");
  assert.equal(formatMoney("€", 1.5), "€1.50");
  assert.equal(formatMoney("€", 1234.567), "€1234.57");
  assert.equal(formatMoney("$", -2), "-$2.00");
});

test("a fraction of a cent is not rounded to zero", () => {
  assert.equal(formatMoney("€", 0.0003), "€0.0003");
  assert.equal(formatMoney("€", 0.00123), "€0.0012");
  assert.equal(formatMoney("€", 0.001), "€0.001");
  assert.equal(formatMoney("€", 0.0099), "€0.0099");
  assert.equal(formatMoney("€", -0.0004), "-€0.0004");
});

test("below a millionth says so instead of printing zero", () => {
  assert.equal(formatMoney("€", 3e-7), "<€0.000001");
  assert.equal(formatMoney("€", 0.000001), "€0.000001");
});
