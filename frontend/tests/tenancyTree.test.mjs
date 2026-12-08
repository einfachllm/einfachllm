import assert from "node:assert/strict";
import { test } from "node:test";
import { buildOrgTree, isActiveKey } from "../src/lib/tenancyTree.ts";

// The hierarchy the governance overview and the org detail both render:
// organization → team → members / use cases / keys, derived from the flat
// tenancy lists. These cases pin the grouping, the active-key rule and the
// unreadable-keys contract (null, never a misleading zero).

const NOW = Date.parse("2026-11-11T12:00:00Z");
const org = (id, name = id) => ({ id, name, allowed_regions: null, budget_limit: null, spend: 0 });
const team = (id, orgId, name = id) => ({
  id, name, org_id: orgId, org_name: orgId, budget_limit: null, spend: 0,
  use_case: null, risk_class: null, annex_iii: false, owner: null, contact: null,
  audit_content: false, limit_policy: null, guardrail_policy: null, allowed_models: [],
  member_budget: null, member_budget_period: null, member_limit_policy: null, sso_groups: [],
});
const user = (id, orgId, teams = []) => ({
  id, email: null, type: "human", role: "member", org_id: orgId, teams,
  team_roles: {}, source: "local", disabled: false,
});
const key = (id, teamId, extra = {}) => ({
  id, team_id: teamId, revoked: false, expires_at: null, ...extra,
});

test("isActiveKey: revoked and expired keys do not authenticate", () => {
  assert.equal(isActiveKey(key("k", "t"), NOW), true);
  assert.equal(isActiveKey(key("k", "t", { revoked: true }), NOW), false);
  assert.equal(isActiveKey(key("k", "t", { expires_at: "2026-11-10T00:00:00Z" }), NOW), false);
  // Expiry exactly now is expired; a future expiry is active.
  assert.equal(isActiveKey(key("k", "t", { expires_at: "2026-11-11T12:00:00Z" }), NOW), false);
  assert.equal(isActiveKey(key("k", "t", { expires_at: "2026-11-12T00:00:00Z" }), NOW), true);
  // Revoked wins over a future date.
  assert.equal(isActiveKey(key("k", "t", { revoked: true, expires_at: "2027-01-01T00:00:00Z" }), NOW), false);
});

test("groups teams, members and active keys under their organization", () => {
  const tree = buildOrgTree(
    [org("acme", "Acme GmbH"), org("beta", "Beta AG")],
    [team("platform", "acme", "Platform Team"), team("research", "acme", "Research Team"), team("ops", "beta", "Ops")],
    [
      user("alice", "acme", ["platform", "research"]),
      user("bob", "acme", ["platform"]),
      user("carol", "beta", ["ops"]),
    ],
    [
      key("k1", "platform"),
      key("k2", "platform", { revoked: true }),
      key("k3", "research", { expires_at: "2020-01-01T00:00:00Z" }),
      key("k4", "ops"),
    ],
    NOW,
  );
  assert.deepEqual(tree.map((n) => n.org.id), ["acme", "beta"]); // by name
  const acme = tree[0];
  assert.deepEqual(acme.teams.map((t) => t.team.id), ["platform", "research"]); // by name
  assert.equal(acme.users, 2); // alice counts once for the org…
  assert.equal(acme.teams[0].members, 2); // …and in each of her teams
  assert.equal(acme.teams[1].members, 1);
  assert.equal(acme.teams[0].keys, 1); // revoked k2 excluded
  assert.equal(acme.teams[1].keys, 0); // expired k3 excluded
  assert.equal(acme.keys, 1); // org total across its teams
  assert.equal(acme.usersWithoutTeam, 0);
  assert.equal(tree[1].keys, 1);
});

test("an unreadable key list yields null counts, not zero", () => {
  const tree = buildOrgTree([org("acme")], [team("t", "acme")], [user("u", "acme", ["t"])], null, NOW);
  assert.equal(tree[0].keys, null);
  assert.equal(tree[0].teams[0].keys, null);
  assert.equal(tree[0].users, 1); // user counts do not depend on keys:read
});

test("empty orgs and users without a team stay visible", () => {
  const tree = buildOrgTree(
    [org("empty", "Empty Org"), org("acme")],
    [team("t", "acme")],
    [user("solo", "acme"), user("ghost", "empty")],
    [],
    NOW,
  );
  const empty = tree.find((n) => n.org.id === "empty");
  assert.deepEqual(empty.teams, []);
  assert.equal(empty.users, 1);
  assert.equal(empty.usersWithoutTeam, 1);
  assert.equal(empty.keys, 0);
  const acme = tree.find((n) => n.org.id === "acme");
  assert.equal(acme.usersWithoutTeam, 1); // solo has no membership
});

test("keys attach through their team, users through org_id", () => {
  // A key whose team belongs to another org must not leak into this org's
  // counts; a user listed with a foreign team membership still counts for
  // their own org only.
  const tree = buildOrgTree(
    [org("acme")],
    [team("t", "acme")],
    [user("u", "acme", ["foreign-team"])],
    [key("k", "foreign-team")],
    NOW,
  );
  assert.equal(tree[0].keys, 0);
  assert.equal(tree[0].users, 1);
  assert.equal(tree[0].usersWithoutTeam, 1);
});

test("name ties break by id and inputs are not mutated", () => {
  const orgs = [org("b", "Same"), org("a", "Same")];
  const teams = [team("z", "a", "Same"), team("y", "a", "Same")];
  const tree = buildOrgTree(orgs, teams, [], [], NOW);
  assert.deepEqual(tree.map((n) => n.org.id), ["a", "b"]);
  assert.deepEqual(tree[0].teams.map((t) => t.team.id), ["y", "z"]);
  assert.deepEqual(orgs.map((o) => o.id), ["b", "a"]); // original order intact
  assert.deepEqual(teams.map((t) => t.id), ["z", "y"]);
});