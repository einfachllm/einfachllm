import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { auditActionKey } from "../src/lib/auditActions.ts";

test("an action has its own words, else those of its family, else none", () => {
  assert.equal(auditActionKey("key.mint"), "auditAction.key.mint");
  assert.equal(auditActionKey("model.denied.team"), "auditAction.model.denied.team");
  assert.equal(auditActionKey("ratelimit.rpm.team"), "auditAction.ratelimit.*");
  assert.equal(auditActionKey("mcp.ratelimit.policy.server"), "auditAction.mcp.ratelimit.*");
  assert.equal(auditActionKey("authz.denied.keys:write"), "auditAction.authz.denied.*");
  assert.equal(auditActionKey("auth.workload_expired"), "auditAction.auth.workload_*");
  assert.equal(auditActionKey("budget.threshold"), "auditAction.budget.threshold");
  assert.equal(auditActionKey("something.new"), null);
  assert.equal(auditActionKey("toString"), null);
});

test("every action the compliance page lists by name can be read in words", () => {
  const doc = readFileSync(new URL("../../docs/compliance.md", import.meta.url), "utf8");
  const table = doc.slice(doc.indexOf("### Audit actions"), doc.indexOf("## Retention"));
  const codes = [...table.matchAll(/`([a-z0-9_]+\.[a-z0-9_.]+)`/g)].map(([, code]) => code);
  const actions = codes.filter((code) => !code.endsWith(".md") && !code.startsWith("revoke."));
  assert.ok(actions.length > 40, `${actions.length} actions found`);
  for (const action of actions) assert.ok(auditActionKey(action), action);
});
