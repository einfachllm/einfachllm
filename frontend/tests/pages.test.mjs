import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ADMIN_PAGES, LOCKED_PAGES, USAGE_SETS, hiddenFor, hiddenPages, usageSetOf } from "../src/lib/pages.ts";
import { LANGS } from "../src/lib/prefs.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

// The server validates `access.admin_ui.hidden_pages` against its own lists:
// a page the SPA knows but the server refuses (or the reverse) is drift.
function rustList(source, name) {
  const match = source.match(new RegExp(`const ${name}: &\\[&str\\] = &\\[([^\\]]*)\\];`));
  assert.ok(match, `${name} not found`);
  return [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

test("the page ids match the server's lists", () => {
  const schema = read("../../rust/dataplane/core/src/config/schema.rs");
  assert.deepEqual([...ADMIN_PAGES], rustList(schema, "ADMIN_PAGES"));
  assert.deepEqual([...LOCKED_PAGES], rustList(schema, "LOCKED_ADMIN_PAGES"));
});

test("every page is a navigation entry with a label in every language", () => {
  const app = read("../src/App.tsx");
  const navIds = [...app.matchAll(/\bid: "([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...navIds].sort(), [...ADMIN_PAGES].sort());
  for (const locale of LANGS) {
    const messages = read(`../src/locales/${locale}.ts`);
    for (const page of ADMIN_PAGES) {
      assert.ok(messages.includes(`"nav.${page}":`), `${locale}: nav.${page}`);
    }
  }
});

test("hiddenPages ignores locked and unknown ids", () => {
  assert.deepEqual([...hiddenPages(null)], []);
  assert.deepEqual([...hiddenPages(["mcp", "settings", "keys", "nope", "orgs"])], ["mcp", "orgs"]);
});

test("hiding applies unless it would leave the principal no page", () => {
  const hidden = hiddenPages(["usage", "requests", "sessions", "orgs"]);
  // An admin keeps other pages: the list applies.
  assert.equal(hiddenFor(hidden, ["dashboard", "usage", "orgs", "keys"]), hidden);
  // A member whose only pages are all hidden: nothing is hidden for them.
  assert.deepEqual([...hiddenFor(hidden, ["usage", "requests", "sessions"])], []);
  // No permitted page at all stays the no-access case, not a fallback.
  assert.deepEqual([...hiddenFor(hidden, [])], []);
});

test("the usage sets match the terminal setup and build on each other", () => {
  const init = read("../../rust/dataplane/dataplane/src/init_cli.rs");
  assert.deepEqual([...USAGE_SETS.single], rustList(init, "SINGLE_HIDDEN"));
  assert.deepEqual([...USAGE_SETS.team], rustList(init, "TEAM_HIDDEN"));
  assert.deepEqual([...USAGE_SETS.enterprise], []);
  assert.ok(USAGE_SETS.team.every((page) => USAGE_SETS.single.includes(page)));
  for (const set of Object.values(USAGE_SETS)) assert.equal(hiddenPages(set).size, set.length);
});

test("usageSetOf names the set in force, whatever the order, and no hand-made one", () => {
  assert.equal(usageSetOf([]), "enterprise");
  assert.equal(usageSetOf(["orgs", "hardware", "compliance"]), "team");
  assert.equal(usageSetOf([...USAGE_SETS.single].reverse()), "single");
  assert.equal(usageSetOf(["orgs"]), null);
});
