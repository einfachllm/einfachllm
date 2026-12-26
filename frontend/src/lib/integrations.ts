// What the gateway is wired to, read from the active config document (the
// GET /admin/api/config/export body). Only what the document states: a node
// is "on" when its section is configured, never because it was reachable —
// the document carries no health, and the map must not claim any.
//
// Pure and dependency-free so the node unit tests can import it directly.

export type Side = "in" | "out" | "watch" | "ops";

export interface Integration {
  id: string;
  side: Side;
  /** Product or protocol name; never translated. */
  name: string;
  on: boolean;
  /** A count or variant worth showing next to "on" (e.g. "3", "vault"). */
  detail?: string;
  /** Second stage behind another node (Grafana reads Prometheus). */
  via?: string;
}

type Doc = Record<string, unknown>;

function at(doc: unknown, path: string): unknown {
  let cur: unknown = doc;
  for (const part of path.split(".")) {
    if (cur == null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    cur = (cur as Doc)[part];
  }
  return cur;
}

const truthy = (v: unknown) => v === true;
const filled = (v: unknown) => typeof v === "string" && v.trim() !== "";
const present = (v: unknown) => v != null && typeof v === "object";
function size(v: unknown): number {
  if (Array.isArray(v)) return v.length;
  if (v && typeof v === "object") return Object.keys(v).length;
  return 0;
}

/** Every `${scheme:…}` secret reference scheme used anywhere in the document.
 * A bare `${VAR}` is the env form; neither it nor the built-in `local` store
 * counts as an external secret manager. */
export function secretSchemes(doc: unknown): string[] {
  const found = new Set<string>();
  const walk = (v: unknown) => {
    if (typeof v === "string") {
      for (const m of v.matchAll(/\$\{([a-z][a-z0-9]*):/g)) found.add(m[1]);
    } else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.values(v).forEach(walk);
  };
  walk(doc);
  // `env` is the process environment and `local` the gateway's own secret
  // store (where the admin forms put pasted keys): neither is an integration.
  found.delete("env");
  found.delete("local");
  return [...found].sort();
}

/** Guardrail step types across all policies (`regex`, `presidio`, `lakera`, `nemo`).
 * The document keeps them as `governance.guardrails.policies: {name: {steps}}`. */
function guardrailTypes(doc: unknown): Set<string> {
  const types = new Set<string>();
  const policies = at(doc, "governance.guardrails.policies");
  if (!policies || typeof policies !== "object" || Array.isArray(policies)) return types;
  for (const policy of Object.values(policies)) {
    const steps = at(policy, "steps");
    if (!Array.isArray(steps)) continue;
    for (const step of steps) {
      const type = at(step, "type");
      if (typeof type === "string") types.add(type);
    }
  }
  return types;
}

const count = (n: number) => (n > 0 ? String(n) : undefined);

export function integrations(doc: unknown): Integration[] {
  const guards = guardrailTypes(doc);
  const schemes = secretSchemes(doc);
  const prometheus = truthy(at(doc, "observability.exporters.prometheus.enabled"));
  const providers = size(at(doc, "routing.providers"));
  const mcp = size(at(doc, "upstreams.mcp.servers"));
  const a2a = size(at(doc, "upstreams.a2a.agents"));
  const workload = size(at(doc, "access.workload_identity.issuers"));
  const delegation = size(at(doc, "access.delegation.issuers"));
  const policies = size(at(doc, "governance.guardrails.policies"));
  return [
    // Who comes in.
    { id: "sso", side: "in", name: "SSO · OIDC", on: filled(at(doc, "access.sso.issuer")) },
    { id: "scim", side: "in", name: "SCIM", on: truthy(at(doc, "access.scim.enabled")) },
    { id: "passkeys", side: "in", name: "Passkeys", on: filled(at(doc, "access.webauthn.rp_id")) },
    { id: "workload", side: "in", name: "Workload Identity", on: workload > 0, detail: count(workload) },
    { id: "delegation", side: "in", name: "Delegation", on: delegation > 0, detail: count(delegation) },
    // Where it goes.
    { id: "providers", side: "out", name: "LLM providers", on: providers > 0, detail: count(providers) },
    { id: "mcp", side: "out", name: "MCP", on: mcp > 0, detail: count(mcp) },
    { id: "a2a", side: "out", name: "A2A", on: a2a > 0, detail: count(a2a) },
    { id: "guardrails", side: "out", name: "Guardrails", on: policies > 0, detail: count(policies) },
    { id: "presidio", side: "out", name: "Presidio", on: guards.has("presidio") },
    { id: "lakera", side: "out", name: "Lakera", on: guards.has("lakera") },
    { id: "nemo", side: "out", name: "NeMo Guardrails", on: guards.has("nemo") },
    // Who watches.
    { id: "otel", side: "watch", name: "OpenTelemetry", on: truthy(at(doc, "observability.exporters.otel.enabled")) },
    { id: "langfuse", side: "watch", name: "Langfuse", on: truthy(at(doc, "observability.exporters.langfuse.enabled")) },
    { id: "prometheus", side: "watch", name: "Prometheus", on: prometheus },
    { id: "grafana", side: "watch", name: "Grafana", on: prometheus, via: "prometheus" },
    { id: "s3", side: "watch", name: "S3 export", on: truthy(at(doc, "observability.s3_export.enabled")) },
    // What it runs on and reports to.
    { id: "redis", side: "ops", name: "Redis", on: filled(at(doc, "routing.resilience.redis.url")) },
    { id: "secrets", side: "ops", name: "Vault · Secrets", on: schemes.length > 0, detail: schemes.join(", ") || undefined },
    { id: "syslog", side: "ops", name: "Syslog", on: present(at(doc, "observability.audit.syslog")) },
    { id: "siem", side: "ops", name: "SIEM · HTTP", on: present(at(doc, "observability.audit.http")) },
    { id: "archive", side: "ops", name: "Audit archive", on: truthy(at(doc, "observability.audit.archive.enabled")) },
    { id: "webhook", side: "ops", name: "Alert webhook", on: present(at(doc, "observability.alerts.webhook")) },
    { id: "email", side: "ops", name: "Email alerts", on: present(at(doc, "observability.alerts.email")) },
  ];
}
