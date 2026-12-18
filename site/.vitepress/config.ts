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
      { text: "Budgets and rate limits", link: "/reference/budgets-and-rate-limits" },
      { text: "Guardrails", link: "/reference/guardrails" },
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
      { text: "Try it in the browser", link: "/handbook/playground" },
      { text: "Cost and limits", link: "/handbook/cost-and-limits" },
      { text: "Error messages", link: "/handbook/errors" },
      { text: "Connecting tools", link: "/handbook/tools" },
      { text: "Data protection", link: "/handbook/data-protection" },
    ],
  },
  {
    text: "For operators",
    items: [{ text: "Reference", link: "/reference/" }],
  },
];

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
    logo: { light: "/logo-light.svg", dark: "/logo-dark.svg", alt: "EinfachLLM" },
    search: { provider: "local" },
    socialLinks: [{ icon: "github", link: REPO }],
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
      message: "AGPL-3.0 licensed. No tracking, no cookies.",
      copyright: "einfachllm",
    },
  },
  lang: "en-US",
  description:
    "Self-hosted LLM and agent gateway for OpenAI and Anthropic clients, MCP and A2A — EU-sovereign, open source.",
});
