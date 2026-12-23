// Static remote Streamable HTTP MCP server templates for 1-click form prefill.
// Shipped with the SPA (zero external fetches); selecting one only populates
// the draft form and never writes config or probes until the admin saves.

import type { Region } from "./regions";

export type McpTemplateAuthMode =
  | "none"
  | "api_key"
  | "client_credentials"
  | "authorization_code";

export interface McpTemplate {
  id: string;
  name: string;
  base_url: string;
  // A region the gateway accepts: anything else is a 422 on save, while the
  // region select shows its first option instead of the stored value.
  region: Region;
  authMode: McpTemplateAuthMode;
  summary: string;
}

export const MCP_TEMPLATES: readonly McpTemplate[] = [
  {
    id: "github",
    name: "GitHub",
    base_url: "https://api.githubcopilot.com/mcp/",
    region: "north_america",
    authMode: "api_key",
    summary: "Repositories, issues, pull requests, and code search",
  },
  {
    id: "linear",
    name: "Linear",
    base_url: "https://mcp.linear.app/mcp",
    region: "north_america",
    authMode: "authorization_code",
    summary: "Issues, projects, cycles, and team workflows",
  },
  {
    id: "notion",
    name: "Notion",
    base_url: "https://mcp.notion.com/mcp",
    region: "north_america",
    authMode: "authorization_code",
    summary: "Pages, databases, and workspace search",
  },
  {
    id: "atlassian",
    name: "Atlassian (Jira & Confluence)",
    base_url: "https://mcp.atlassian.com/v1/mcp",
    region: "north_america",
    authMode: "authorization_code",
    summary: "Jira issues and Confluence documentation",
  },
  {
    id: "sentry",
    name: "Sentry",
    base_url: "https://mcp.sentry.dev/mcp",
    region: "north_america",
    authMode: "authorization_code",
    summary: "Error tracking, stack traces, and issue triage",
  },
  {
    id: "stripe",
    name: "Stripe",
    base_url: "https://mcp.stripe.com",
    region: "north_america",
    authMode: "api_key",
    summary: "Customers, invoices, subscriptions, and payments",
  },
  {
    id: "context7",
    name: "Context7",
    base_url: "https://mcp.context7.com/mcp",
    region: "north_america",
    authMode: "api_key",
    summary: "Up-to-date library and framework documentation",
  },
  {
    id: "microsoft-learn",
    name: "Microsoft Learn",
    base_url: "https://learn.microsoft.com/api/mcp",
    region: "north_america",
    authMode: "none",
    summary: "Search and fetch Microsoft and Azure documentation",
  },
  {
    id: "aws-knowledge",
    name: "AWS Knowledge",
    base_url: "https://knowledge-mcp.global.api.aws",
    region: "north_america",
    authMode: "none",
    summary: "AWS documentation and guidance",
  },
  {
    id: "internal-mcp",
    name: "Self-hosted MCP",
    base_url: "https://mcp.internal.example/mcp",
    region: "eu",
    authMode: "none",
    summary: "Private Streamable HTTP server inside your network",
  },
];
