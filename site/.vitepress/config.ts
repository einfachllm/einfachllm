import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitepress";

// GitHub Pages serves a project site under /<repo>/; the Pages workflow passes
// SITE_BASE. A custom domain (or `vitepress dev`) needs no base at all.
const base = process.env.SITE_BASE ?? "/";

const REPO = "https://github.com/einfachllm/einfachllm";

// Where the built site is published, without the base, e.g.
// https://einfachllm.github.io (the Pages workflow sets it). Link previews on
// X, LinkedIn or Slack need absolute URLs, so the og:/twitter: tags are only
// written when it is set; the copy the gateway serves at /docs has none.
const SITE_URL = (process.env.SITE_URL ?? "").replace(/\/$/, "");
// The release whose clickable console is published under live/ (the Pages
// workflow sets it; scripts/live-preview puts the files there after the build).
// Without it the landing page shows screenshots only: the copy the gateway
// serves at /docs has the real console next door.
const LIVE_PREVIEW = process.env.LIVE_PREVIEW ?? "";
// The repository's star count at build time, shown on the "Star on GitHub"
// buttons (the Pages workflow sets it). Without it they show no number.
const GITHUB_STARS = process.env.GITHUB_STARS ? Number(process.env.GITHUB_STARS) : null;
if (GITHUB_STARS !== null && !Number.isInteger(GITHUB_STARS)) {
  throw new Error(`GITHUB_STARS is not a number: ${process.env.GITHUB_STARS}`);
}
// The preview image when a page names none in its `image` frontmatter.
const DEFAULT_IMAGE = "/video/walkthrough-poster.jpg";

// The site is English only. The reference pages under /reference/ are
// generated from docs/ (scripts/sync-reference.mjs) — this mirrors docs/README.md.
const referenceSidebar = [
  {
    text: "Start & deploy",
    items: [
      { text: "Overview", link: "/reference/" },
      { text: "What is einfachllm?", link: "/reference/introduction" },
      { text: "Quickstart", link: "/reference/quickstart" },
      { text: "Deploy on Kubernetes", link: "/reference/deploy-kubernetes" },
    ],
  },
  {
    text: "Configure & govern",
    items: [
      { text: "Configuration", link: "/reference/configuration" },
      { text: "Database metadata", link: "/reference/database-metadata" },
      { text: "Secrets", link: "/reference/secrets" },
      { text: "Routing and fallback", link: "/reference/routing" },
      { text: "Budgets and rate limits", link: "/reference/budgets-and-rate-limits" },
      { text: "Guardrails", link: "/reference/guardrails" },
      { text: "Response cache", link: "/reference/response-cache" },
      { text: "Stateful responses", link: "/reference/stateful-responses" },
    ],
  },
  {
    text: "Access & identity",
    items: [
      { text: "Admin auth", link: "/reference/admin-auth" },
      { text: "SSO", link: "/reference/sso" },
      { text: "SCIM", link: "/reference/scim" },
    ],
  },
  {
    text: "Agents",
    items: [
      { text: "Delegation", link: "/reference/delegation" },
      { text: "Agent chains", link: "/reference/agent-chains" },
      { text: "Workload identity", link: "/reference/workload-identity" },
      { text: "OpenBot", link: "/reference/openbot" },
    ],
  },
  {
    text: "Operate & observe",
    items: [
      { text: "Operations", link: "/reference/operations" },
      { text: "Migrations", link: "/reference/migrations" },
      { text: "Observability", link: "/reference/observability" },
      { text: "Alerts", link: "/reference/alerts" },
      { text: "Compliance", link: "/reference/compliance" },
    ],
  },
  {
    text: "Reference & development",
    items: [
      { text: "API", link: "/reference/api" },
      { text: "Architecture", link: "/reference/architecture" },
      { text: "Development", link: "/reference/development" },
      { text: "Licensing", link: "/reference/licensing" },
      { text: "Changelog", link: "/reference/changelog" },
    ],
  },
];

const handbookSidebar = [
  {
    text: "Handbook",
    items: [
      { text: "Overview", link: "/handbook/" },
      { text: "Access and API key", link: "/handbook/access" },
      { text: "First request", link: "/handbook/first-request" },
      { text: "Available models", link: "/handbook/models" },
      { text: "Connecting tools", link: "/handbook/tools" },
      { text: "Try it in the browser", link: "/handbook/playground" },
      { text: "Cost and limits", link: "/handbook/cost-and-limits" },
      { text: "Error messages", link: "/handbook/errors" },
      { text: "Data protection", link: "/handbook/data-protection" },
    ],
  },
  {
    text: "For operators",
    items: [{ text: "Reference", link: "/reference/" }],
  },
];

// llms.txt for the public website. The gateway's `GET /llms.txt` is the single
// source (rust/dataplane/dataplane/src/docs_index.rs): this copies its summary,
// endpoint list and repo links verbatim and points the docs entries at the
// rendered pages here instead of GitHub. Only written when SITE_URL is set — the
// copy the gateway serves at /docs needs none, the gateway answers /llms.txt.
const DOCS_INDEX = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../rust/dataplane/dataplane/src/docs_index.rs"
);
const BLOB = `${REPO}/blob/main/`;

function siteLlmsTxt(abs: (p: string) => string): string {
  if (!existsSync(DOCS_INDEX)) {
    throw new Error(`${DOCS_INDEX} not found — the site's llms.txt is generated from the gateway's`);
  }
  const match = readFileSync(DOCS_INDEX, "utf8").match(/pub const LLMS_TXT: &str = r#"([\s\S]*?)"#;/);
  if (!match) throw new Error(`${DOCS_INDEX}: LLMS_TXT constant not found`);
  // Split into the preamble and `## ` sections, keyed by heading.
  const [preamble, ...rest] = match[1].split(/^(?=## )/m);
  const sections = new Map(rest.map((s) => [s.split("\n", 1)[0].slice(3), s]));
  for (const name of ["Docs", "API", "Endpoints", "Repo"]) {
    if (!sections.has(name)) throw new Error(`${DOCS_INDEX}: LLMS_TXT has no "## ${name}" section`);
  }
  // Docs entries: a GitHub docs/*.md or CHANGELOG.md link becomes the rendered
  // reference page; the gateway-relative "Rendered documentation" entry has no
  // meaning here and is replaced by the handbook.
  const docs = sections
    .get("Docs")!
    .split("\n")
    .filter((line) => !/^- \[[^\]]*\]\(docs\)/.test(line))
    .map((line) =>
      line
        .replace(`(${BLOB}CHANGELOG.md)`, `(${abs("/reference/changelog")})`)
        .replace(/\(https:\/\/github\.com\/einfachllm\/einfachllm\/blob\/main\/docs\/([^)]+)\.md\)/, (_, page) =>
          `(${abs(`/reference/${page}`)})`
        )
    );
  const leftover = docs.find((line) => line.includes(`${BLOB}docs/`));
  if (leftover) throw new Error(`llms.txt: docs link not rewritten: ${leftover}`);
  const handbook = handbookSidebar[0].items.map((i) => `- [${i.text}](${abs(i.link)})`);
  // "## API" only lists the gateway's own /health, which this site does not serve.
  return [
    preamble.trimEnd(),
    "",
    "## Handbook",
    ...handbook,
    "",
    docs.join("\n").trimEnd(),
    "",
    sections.get("Endpoints")!.trimEnd(),
    "",
    sections.get("Repo")!.trimEnd(),
    "",
  ].join("\n");
}

export default defineConfig({
  base,
  title: "einfachllm",
  cleanUrls: true,
  // site/README.md documents this directory for contributors; it is not a page.
  srcExclude: ["README.md"],
  // The generated reference links to source files and design notes that are not
  // part of the site; the sync script turns the escaping ones into GitHub URLs.
  ignoreDeadLinks: [/^\/reference\//],
  head: [
    ["meta", { name: "theme-color", content: "#1e5b4f" }],
    ["link", { rel: "icon", type: "image/svg+xml", href: `${base}favicon.svg` }],
  ],
  transformHead({ pageData, title, description }) {
    if (!SITE_URL) return [];
    const path = pageData.relativePath.replace(/(^|\/)index\.md$/, "$1").replace(/\.md$/, "");
    const abs = (p: string) => SITE_URL + base + p.replace(/^\//, "");
    const image = abs(pageData.frontmatter.image ?? DEFAULT_IMAGE);
    return [
      ["meta", { property: "og:type", content: "website" }],
      ["meta", { property: "og:site_name", content: "einfachllm" }],
      ["meta", { property: "og:title", content: title }],
      ["meta", { property: "og:description", content: description }],
      ["meta", { property: "og:url", content: abs(path) }],
      ["meta", { property: "og:image", content: image }],
      ["meta", { name: "twitter:card", content: "summary_large_image" }],
      ["meta", { name: "twitter:title", content: title }],
      ["meta", { name: "twitter:description", content: description }],
      ["meta", { name: "twitter:image", content: image }],
    ];
  },
  themeConfig: {
    livePreview: LIVE_PREVIEW,
    githubStars: GITHUB_STARS,
    logo: { light: "/logo-light.svg", dark: "/logo-dark.svg", alt: "EinfachLLM" },
    search: { provider: "local" },
    nav: [
      { text: "Demo", link: "/demo" },
      { text: "Handbook", link: "/handbook/" },
      { text: "Reference", link: "/reference/" },
      { text: "Editions", link: "/editions" },
      { text: "Blog", link: "/blog/" },
    ],
    sidebar: {
      "/handbook/": handbookSidebar,
      "/reference/": referenceSidebar,
    },
    editLink: {
      pattern: `${REPO}/edit/main/site/:path`,
      text: "Edit this page",
    },
    footer: {
      // The public site writes its own llms.txt (buildEnd); the copy the gateway
      // serves at /docs links to the gateway's, at the root.
      message: `AGPL-3.0 licensed. No tracking, no cookies. <a href="${
        SITE_URL ? `${base}llms.txt` : "/llms.txt"
      }">llms.txt</a>`,
      copyright: "einfachllm",
    },
  },
  buildEnd(siteConfig) {
    if (!SITE_URL) return;
    const abs = (p: string) => SITE_URL + base + p.replace(/^\//, "");
    writeFileSync(join(siteConfig.outDir, "llms.txt"), siteLlmsTxt(abs));
  },
  lang: "en-US",
  description:
    "Self-hosted LLM and agent gateway for OpenAI and Anthropic clients, MCP and A2A — with region control, open source.",
});
