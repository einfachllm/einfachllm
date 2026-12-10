import assert from "node:assert/strict";
import { test } from "node:test";
import {
  canonicalRegions,
  effectiveRegions,
  normalizeRegion,
  regionLabelKey,
  regionOpen,
  OPENABLE_REGIONS,
} from "../src/lib/regions.ts";
import { MCP_TEMPLATES } from "../src/lib/mcpTemplates.ts";

const DEFAULT = ["local", "eu"];

test("an org without a list follows the deployment default", () => {
  assert.deepEqual(effectiveRegions(null, DEFAULT), ["local", "eu"]);
  assert.equal(regionOpen("eu", null, DEFAULT), true);
  assert.equal(regionOpen("north_america", null, DEFAULT), false);
});

test("an org's own list replaces the default, it does not extend it", () => {
  assert.deepEqual(effectiveRegions(["north_america", "eu"], DEFAULT), ["eu", "north_america"]);
  assert.equal(regionOpen("local", ["eu", "north_america"], DEFAULT), false);
  assert.equal(regionOpen("north_america", ["eu", "north_america"], DEFAULT), true);
  assert.deepEqual(effectiveRegions([], DEFAULT), []);
});

test("unassigned and the legacy other are never open", () => {
  const every = ["local", "eu", "north_america", "south_america", "asia", "oceania", "africa"];
  assert.equal(normalizeRegion("other"), "unassigned");
  assert.equal(regionOpen("other", every, DEFAULT), false);
  assert.equal(regionOpen("unassigned", every, DEFAULT), false);
  assert.equal(regionOpen(null, every, DEFAULT), false);
});

test("lists are canonical and labels fall back to unassigned", () => {
  assert.deepEqual(canonicalRegions(["asia", "eu", "asia", "mars"]), ["eu", "asia"]);
  assert.equal(regionLabelKey("oceania"), "region.oceania");
  assert.equal(regionLabelKey("other"), "region.unassigned");
  assert.equal(regionLabelKey("mars"), "region.unassigned");
  assert.equal(regionLabelKey("mixed"), "region.mixed");
});

test("every MCP template names a region the gateway accepts and can open", () => {
  for (const tpl of MCP_TEMPLATES) {
    assert.ok(
      OPENABLE_REGIONS.includes(tpl.region),
      `template ${tpl.id} has region ${tpl.region}`,
    );
  }
});
