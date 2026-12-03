// node --test scripts/
import assert from "node:assert/strict";
import { test } from "node:test";
import { classify, render, splitPullRequest } from "./release-notes.mjs";

test("classifies conventional and area-prefixed subjects", () => {
  const cases = {
    "feat(cli): add a flag (#1)": "Features",
    "fix(proxy): keep the stream open": "Bug Fixes",
    "build(deps): bump hmac from 0.12.1 to 0.13.0 in /rust/dataplane": "Dependencies",
    "docs: plain-language introduction and newcomer onboarding (#32)": "Documentation",
    "ci: pin actions": "Other Changes",
    "proxy: send x-opencode-session on every protocol to opencode.ai (#29)": "Features",
    "docker: fix Trivy gate (apt upgrade) (#19)": "Other Changes",
    "frontend: fix the Vertex placeholder (#21)": "Bug Fixes",
    "frontend: prefix bug in names": "Features",
    "deps: drop rsa, sqlx 0.9 for patched SQLite (#26) (#27)": "Dependencies",
    "site: English only, English pages at the root (#35)": "Documentation",
    "security: rotate the signing key": "Security",
    "Bump the frontend-minor-patch group in /frontend with 5 updates (#2)": "Dependencies",
    "Feature/release supply chain (#23)": "Other Changes",
    "Merge commit from fork": "Other Changes",
    "constructor: initialize the client": "Features",
    "toString: fix the output": "Bug Fixes",
  };
  for (const [subject, group] of Object.entries(cases)) assert.equal(classify(subject), group, subject);
});

test("splits only the trailing pull request reference", () => {
  assert.deepEqual(splitPullRequest("deps: drop rsa (#26) (#27)"), { title: "deps: drop rsa (#26)", pr: 27 });
  assert.deepEqual(splitPullRequest("Initial commit"), { title: "Initial commit", pr: null });
});

test("renders grouped lines with commit and pull request links", () => {
  const sha = "d6096d9a".padEnd(40, "0");
  const notes = render({
    repo: "o/r",
    tag: "v0.4.0",
    previous: "v0.3.0",
    commits: [
      { sha, subject: "site: English only (#35)" },
      { sha: "a".repeat(40), subject: "proxy: new header (#29)" },
      { sha: "b".repeat(40), subject: "Merge commit from fork" },
    ],
  });
  assert.equal(
    notes,
    [
      "## Changelog",
      "",
      "### Features",
      "* [aaaaaaa](https://github.com/o/r/commit/" + "a".repeat(40) + ") proxy: new header ([#29](https://github.com/o/r/pull/29))",
      "",
      "### Documentation",
      `* [d6096d9](https://github.com/o/r/commit/${sha}) site: English only ([#35](https://github.com/o/r/pull/35))`,
      "",
      "### Other Changes",
      "* [bbbbbbb](https://github.com/o/r/commit/" + "b".repeat(40) + ") Merge commit from fork",
      "",
      "**Full Changelog**: [v0.3.0...v0.4.0](https://github.com/o/r/compare/v0.3.0...v0.4.0)",
      "",
    ].join("\n"),
  );
});

test("the first release links the tag's history", () => {
  const notes = render({ repo: "o/r", tag: "v0.1.0", previous: null, commits: [] });
  assert.match(notes, /No changes since the previous release\./);
  assert.match(notes, /\*\*Full Changelog\*\*: \[v0\.1\.0\]\(https:\/\/github\.com\/o\/r\/commits\/v0\.1\.0\)$/m);
});
