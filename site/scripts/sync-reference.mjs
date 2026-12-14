// Mirror the repo's operator reference (`docs/`) into the site as
// `reference/`, so the docs have exactly one source of truth: you edit
// `docs/*.md`, the site picks it up on the next build. The copy is generated
// and git-ignored — never edit `site/reference/` by hand.
//
// The only transformation is link fixing. Inside `docs/` the cross-links
// (`[api.md](api.md)`) already resolve, but links that escape the directory
// (`[AGENTS.md](../AGENTS.md)`, `[layout.rs](../rust/dataplane/core/src/config/layout.rs)`)
// point at repo files that are not part of the site. Those become absolute
// GitHub links; everything that still resolves inside the tree is left alone.
//
// The root `CHANGELOG.md` is mirrored in too, as `reference/changelog.md`
// (the site's release-notes page). Its links are repo-root relative, so they
// get their own rewrite: `docs/x.md` becomes the sibling `x.md` this script
// just generated, and anything else relative (`CLA.md`, `loadtest/README.md`)
// becomes an absolute GitHub link.
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO = resolve(SITE, "..");
const SRC = join(REPO, "docs");
const OUT = join(SITE, "reference");
const BLOB = "https://github.com/einfachllm/einfachllm/blob/main";

/** Every markdown file under `docs/`, as paths relative to `docs/`. */
async function markdownFiles(dir = SRC) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await markdownFiles(full)));
    else if (entry.name.endsWith(".md")) out.push(relative(SRC, full));
  }
  return out;
}

/**
 * Rewrite `](../…)` links that leave `docs/`. A parent link is kept when it
 * still resolves to a file inside `docs/`. The root changelog is the one
 * parent target that is part of the site: it lands next to the mirrored docs,
 * so the link becomes local.
 */
function fixLinks(markdown, relPath) {
  const fromDir = dirname(join(SRC, relPath));
  // docs/README.md becomes index.md below, so links pointing at it must follow.
  const withIndex = markdown.replace(/\]\((\.\/)?README\.md(#[^)]*)?\)/g, "](./index.md$2)");
  const withChangelog = withIndex.replace(/\]\(\.\.\/CHANGELOG\.md(#[^)]*)?\)/g, "](./changelog.md$1)");
  return withChangelog.replace(/\]\((\.\.\/[^)\s]+)\)/g, (match, target) => {
    const resolved = resolve(fromDir, target);
    if (resolved.startsWith(SRC + "/") && existsSync(resolved)) return match;
    const repoPath = relative(REPO, resolved).split("\\").join("/");
    return `](${BLOB}/${repoPath})`;
  });
}

/**
 * Rewrite the root `CHANGELOG.md`'s repo-root-relative links for its mirrored
 * home in `reference/`: `docs/x.md#y` → the sibling `x.md#y`, every other
 * relative target → an absolute GitHub link. External links are left alone.
 */
function fixChangelogLinks(markdown) {
  return markdown.replace(/\]\((?!https?:|mailto:|#|\/)([^)\s]+)\)/g, (match, target) => {
    const [path, hash] = target.split("#");
    const suffix = hash === undefined ? "" : `#${hash}`;
    if (path.startsWith("docs/")) return `](${path.slice("docs/".length)}${suffix})`;
    return `](${BLOB}/${path}${suffix})`;
  });
}

await rm(OUT, { recursive: true, force: true });
await mkdir(OUT, { recursive: true });

for (const relPath of await markdownFiles()) {
  const source = await readFile(join(SRC, relPath), "utf8");
  // docs/README.md is the reference's table of contents; VitePress only treats
  // index.md as a directory index, so it is renamed on the way in.
  const dest = join(OUT, relPath === "README.md" ? "index.md" : relPath);
  await mkdir(dirname(dest), { recursive: true });
  await writeFile(dest, fixLinks(source, relPath));
}

// The release-notes page. Fail loudly when the changelog is missing: a build
// context that forgot to provide it (the Dockerfile copies it explicitly)
// would otherwise publish a docs site with a dead sidebar entry.
const changelog = join(REPO, "CHANGELOG.md");
if (!existsSync(changelog)) {
  throw new Error(`${changelog} not found — the site build needs the root CHANGELOG.md next to docs/`);
}
const changelogText = await readFile(changelog, "utf8");
await writeFile(join(OUT, "changelog.md"), fixChangelogLinks(changelogText));

// The landing page's release umbrella reads .vitepress/theme/history.json. It
// must list exactly the changelog's releases, with the same dates, so a new
// release cannot ship with a history that stops one version short.
const released = [...changelogText.matchAll(/^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$/gm)]
  .map(([, version, date]) => `${version} ${date}`)
  .reverse();
const historyFile = join(SITE, ".vitepress", "theme", "history.json");
const history = JSON.parse(await readFile(historyFile, "utf8")).map((r) => `${r.version} ${r.date}`);
if (released.join("\n") !== history.join("\n")) {
  throw new Error(
    `${historyFile} is out of step with CHANGELOG.md: it lists [${history.join(", ")}], ` +
      `the changelog's releases (oldest first) are [${released.join(", ")}]. ` +
      `Add the new release's highlights to history.json.`
  );
}

// Non-markdown assets referenced by the docs (diagrams, sample configs).
for (const entry of await readdir(SRC, { withFileTypes: true })) {
  if (entry.isFile() && !entry.name.endsWith(".md")) {
    await cp(join(SRC, entry.name), join(OUT, entry.name));
  }
}

console.log(`synced docs/ + CHANGELOG.md → site/reference/`);
