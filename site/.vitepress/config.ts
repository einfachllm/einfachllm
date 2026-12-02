import { defineConfig } from "vitepress";

// GitHub Pages serves a project site under /<repo>/; the Pages workflow passes
// SITE_BASE. A custom domain (or `vitepress dev`) needs no base at all.
const base = process.env.SITE_BASE ?? "/";

const REPO = "https://github.com/einfachllm/einfachllm";

// German is the primary language for the end-user handbook (the audience is
// German-speaking organizations); the operator reference under /en/reference/
// is generated from the repo's English docs/ and is not translated.
const handbuchSidebar = [
  {
    text: "Handbuch",
    items: [
      { text: "Überblick", link: "/handbuch/" },
      { text: "Zugang und API-Key", link: "/handbuch/zugang" },
      { text: "Erste Anfrage", link: "/handbuch/erste-anfrage" },
      { text: "Verfügbare Modelle", link: "/handbuch/modelle" },
      { text: "Im Browser testen", link: "/handbuch/playground" },
      { text: "Kosten und Limits", link: "/handbuch/kosten-und-limits" },
      { text: "Fehlermeldungen", link: "/handbuch/fehlermeldungen" },
      { text: "Tools anbinden", link: "/handbuch/tools" },
      { text: "Datenschutz", link: "/handbuch/datenschutz" },
    ],
  },
  {
    text: "Für Betreiber",
    items: [{ text: "Referenz (englisch)", link: "/en/reference/" }],
  },
];

// The reference pages are generated from docs/ — this mirrors docs/README.md.
const referenceSidebar = [
  {
    text: "Start & deploy",
    items: [
      { text: "Overview", link: "/en/reference/" },
      { text: "What is einfachllm?", link: "/en/reference/introduction" },
      { text: "Quickstart", link: "/en/reference/quickstart" },
      { text: "Deploy on Kubernetes", link: "/en/reference/deploy-kubernetes" },
    ],
  },
  {
    text: "Configure & govern",
    items: [
      { text: "Configuration", link: "/en/reference/configuration" },
      { text: "Database metadata", link: "/en/reference/database-metadata" },
      { text: "Secrets", link: "/en/reference/secrets" },
      { text: "Budgets and rate limits", link: "/en/reference/budgets-and-rate-limits" },
      { text: "Guardrails", link: "/en/reference/guardrails" },
    ],
  },
  {
    text: "Access & identity",
    items: [
      { text: "Admin auth", link: "/en/reference/admin-auth" },
      { text: "SSO", link: "/en/reference/sso" },
      { text: "SCIM", link: "/en/reference/scim" },
    ],
  },
  {
    text: "Agents",
    items: [
      { text: "Delegation", link: "/en/reference/delegation" },
      { text: "Agent chains", link: "/en/reference/agent-chains" },
      { text: "Workload identity", link: "/en/reference/workload-identity" },
    ],
  },
  {
    text: "Operate & observe",
    items: [
      { text: "Operations", link: "/en/reference/operations" },
      { text: "Migrations", link: "/en/reference/migrations" },
      { text: "Observability", link: "/en/reference/observability" },
      { text: "Alerts", link: "/en/reference/alerts" },
      { text: "Compliance", link: "/en/reference/compliance" },
    ],
  },
  {
    text: "Reference & development",
    items: [
      { text: "API", link: "/en/reference/api" },
      { text: "Architecture", link: "/en/reference/architecture" },
      { text: "Development", link: "/en/reference/development" },
      { text: "Licensing", link: "/en/reference/licensing" },
      { text: "Changelog", link: "/en/reference/changelog" },
    ],
  },
];

const handbookSidebar = [
  {
    text: "Handbook",
    items: [
      { text: "Overview", link: "/en/handbook/" },
      { text: "Access and API key", link: "/en/handbook/access" },
      { text: "First request", link: "/en/handbook/first-request" },
      { text: "Available models", link: "/en/handbook/models" },
      { text: "Try it in the browser", link: "/en/handbook/playground" },
      { text: "Cost and limits", link: "/en/handbook/cost-and-limits" },
      { text: "Error messages", link: "/en/handbook/errors" },
      { text: "Connecting tools", link: "/en/handbook/tools" },
      { text: "Data protection", link: "/en/handbook/data-protection" },
    ],
  },
  {
    text: "For operators",
    items: [{ text: "Reference", link: "/en/reference/" }],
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
  ignoreDeadLinks: [/^\/en\/reference\//],
  head: [
    ["meta", { name: "theme-color", content: "#1e5b4f" }],
    ["link", { rel: "icon", type: "image/svg+xml", href: `${base}favicon.svg` }],
  ],
  themeConfig: {
    logo: { light: "/logo-light.svg", dark: "/logo-dark.svg", alt: "EinfachLLM" },
    search: { provider: "local" },
    socialLinks: [{ icon: "github", link: REPO }],
  },
  locales: {
    root: {
      label: "Deutsch",
      lang: "de-DE",
      description:
        "Selbst gehostetes LLM- und Agent-Gateway für OpenAI- und Anthropic-Clients, MCP und A2A — EU-souverän, Open Source.",
      themeConfig: {
        nav: [
          { text: "Handbuch", link: "/handbuch/" },
          { text: "Referenz", link: "/en/reference/" },
          { text: "Editionen", link: "/editionen" },
          { text: "Blog", link: "/blog/" },
        ],
        sidebar: { "/handbuch/": handbuchSidebar },
        outline: { label: "Auf dieser Seite" },
        docFooter: { prev: "Zurück", next: "Weiter" },
        darkModeSwitchLabel: "Darstellung",
        returnToTopLabel: "Nach oben",
        lastUpdatedText: "Zuletzt aktualisiert",
        editLink: {
          pattern: `${REPO}/edit/main/site/:path`,
          text: "Diese Seite bearbeiten",
        },
        footer: {
          message: "AGPL-3.0-Lizenz. Kein Tracking, keine Cookies.",
          copyright: "einfachllm",
        },
      },
    },
    en: {
      label: "English",
      lang: "en-US",
      link: "/en/",
      description:
        "Self-hosted LLM and agent gateway for OpenAI and Anthropic clients, MCP and A2A — EU-sovereign, open source.",
      themeConfig: {
        nav: [
          { text: "Handbook", link: "/en/handbook/" },
          { text: "Reference", link: "/en/reference/" },
          { text: "Editions", link: "/en/editions" },
          { text: "Blog", link: "/en/blog/" },
        ],
        sidebar: {
          "/en/handbook/": handbookSidebar,
          "/en/reference/": referenceSidebar,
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
    },
  },
});
