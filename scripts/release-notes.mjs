// Release notes for a tag: the commits since the previous v* tag, grouped
// (Features, Bug Fixes, Security, Dependencies, Documentation, Other Changes),
// each line the short commit hash and the subject, with the pull request
// linked, and a compare link at the end.
//
//   node scripts/release-notes.mjs v0.4.0 [--repo owner/name] > notes.md
//
// The repository defaults to $GITHUB_REPOSITORY. Needs the full history and
// the tags (actions/checkout with fetch-depth: 0).
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

export const GROUPS = ["Features", "Bug Fixes", "Security", "Dependencies", "Documentation", "Other Changes"];

const CONVENTIONAL = {
  feat: "Features",
  fix: "Bug Fixes",
  security: "Security",
  deps: "Dependencies",
  docs: "Documentation",
};
const OTHER_TYPES = new Set(["build", "chore", "ci", "perf", "refactor", "revert", "style", "test"]);

/** Splits a trailing pull request reference off a subject: "x (#12)" -> { title: "x", pr: 12 }. */
export function splitPullRequest(subject) {
  const match = subject.match(/^(.*?)\s*\(#(\d+)\)\s*$/);
  return match ? { title: match[1], pr: Number(match[2]) } : { title: subject, pr: null };
}

/**
 * The group a commit subject lands in. Conventional commits (`fix(proxy): …`,
 * `build(deps): …`) go by their type, area-prefixed subjects (`proxy: …`) by
 * their area and wording; a subject with neither is an Other Change.
 */
export function classify(subject) {
  const conventional = subject.match(/^(\w+)(?:\(([^)]*)\))?!?:\s/);
  if (conventional) {
    const [, type, scope = ""] = conventional;
    const kind = type.toLowerCase();
    if (scope.toLowerCase() === "deps") return "Dependencies";
    // Own keys only: `constructor: …` must not find Object's constructor.
    if (Object.hasOwn(CONVENTIONAL, kind)) return CONVENTIONAL[kind];
    if (OTHER_TYPES.has(kind)) return "Other Changes";
    // An area prefix (`proxy:`, `site:`), not a conventional type.
    if (kind === "site") return "Documentation";
    if (kind === "release" || kind === "docker") return "Other Changes";
    if (/\bfix(e[sd])?\b/i.test(subject.slice(conventional[0].length))) return "Bug Fixes";
    return "Features";
  }
  if (/^bump\s/i.test(subject)) return "Dependencies";
  return "Other Changes";
}

/** Markdown for commits [{ sha, subject }] (newest first) between `previous` (or null) and `tag`. */
export function render({ repo, tag, previous, commits }) {
  const base = `https://github.com/${repo}`;
  const groups = new Map(GROUPS.map(group => [group, []]));
  for (const { sha, subject } of commits) {
    const { title, pr } = splitPullRequest(subject);
    const link = pr === null ? "" : ` ([#${pr}](${base}/pull/${pr}))`;
    groups.get(classify(subject)).push(`* [${sha.slice(0, 7)}](${base}/commit/${sha}) ${title}${link}`);
  }
  const out = ["## Changelog", ""];
  for (const [group, lines] of groups) {
    if (lines.length === 0) continue;
    out.push(`### ${group}`, ...lines, "");
  }
  if (commits.length === 0) out.push("No changes since the previous release.", "");
  out.push(
    previous
      ? `**Full Changelog**: [${previous}...${tag}](${base}/compare/${previous}...${tag})`
      : `**Full Changelog**: [${tag}](${base}/commits/${tag})`,
  );
  return `${out.join("\n")}\n`;
}

function git(...args) {
  return execFileSync("git", args, { encoding: "utf8" }).trim();
}

function main(argv) {
  const args = argv.slice(2);
  let repo = process.env.GITHUB_REPOSITORY;
  let tag;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--repo") repo = args[++i];
    else if (!tag) tag = args[i];
    else throw new Error(`unexpected argument: ${args[i]}`);
  }
  if (!tag || !repo) throw new Error("usage: release-notes.mjs <tag> [--repo owner/name]");
  let previous = null;
  try {
    previous = git("describe", "--tags", "--abbrev=0", "--match", "v*", `${tag}^`);
  } catch {
    // The first release: every commit up to the tag.
  }
  const range = previous ? `${previous}..${tag}` : tag;
  const log = git("log", "--format=%H%x1f%s", range);
  const commits = log
    ? log.split("\n").map(line => {
        const [sha, subject] = line.split("\x1f");
        return { sha, subject };
      })
    : [];
  process.stdout.write(render({ repo, tag, previous, commits }));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv);
  } catch (error) {
    console.error(`release-notes: ${error.message}`);
    process.exit(1);
  }
}
