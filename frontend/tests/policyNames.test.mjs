import assert from "node:assert/strict";
import { test } from "node:test";
import { caseTwin } from "../src/lib/policyNames.ts";

test("a name differing only in letter case is a twin", () => {
  assert.equal(caseTwin("modellimiter", ["Modellimiter", "team-models"]), "Modellimiter");
  assert.equal(caseTwin("  MODELLIMITER ", ["Modellimiter"]), "Modellimiter");
});

test("an exact match, an empty name or a distinct name is no twin", () => {
  assert.equal(caseTwin("Modellimiter", ["Modellimiter"]), null);
  assert.equal(caseTwin("   ", ["Modellimiter"]), null);
  assert.equal(caseTwin("model-limiter", ["Modellimiter"]), null);
});
