import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { ADMIN_PAGES, LOCKED_PAGES, hiddenFor, hiddenPages } from "../src/lib/pages.ts";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

// The server validates `access.admin_ui.hidden_pages` against its own lists:
// a page the SPA knows but the server refuses (or the reverse) is drift.
function rustList(source, name) {
  const match = source.match(new RegExp(`pub const ${name}: &\\[&str\\] = &\\[([^\\]]*)\\];`));
  assert.ok(match, `${name} not found in schema.rs`);
  return [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

test("the page ids match the server's lists", () => {
  const schema = read("../../rust/dataplane/core/src/config/schema.rs");
  assert.deepEqual([...ADMIN_PAGES], rustList(schema, "ADMIN_PAGES"));
  assert.deepEqual([...LOCKED_PAGES], rustList(schema, "LOCKED_ADMIN_PAGES"));
});

test("every page is a navigation entry with a label in both languages", () => {
  const app = read("../src/App.tsx");
  const navIds = [...app.matchAll(/\bid: "([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...navIds].sort(), [...ADMIN_PAGES].sort());
  for (const locale of ["en", "de"]) {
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
