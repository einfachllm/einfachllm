// Thin API client. Same-origin in prod; in dev Vite proxies these paths to the
// gateway. Always sends the session cookie (credentials: "include").

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, {
    credentials: "include",
    ...init,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "einfachllm",
      ...init?.headers,
    },
  });
  if (!resp.ok) {
    let detail = resp.statusText;
    try {
      const body = await resp.json();
      if (body && typeof body === "object") {
        detail = body.detail ?? body.error?.message ?? detail;
        // Correlation id from the gateway's error envelope — shown to the user
        // so support can find the matching log lines.
        if (body.error?.request_id) detail += ` (request id: ${body.error.request_id})`;
      }
    } catch {
      // non-JSON error body; keep the status text
    }
    throw new ApiError(resp.status, detail);
  }
  return (await resp.json()) as T;
}

export interface SessionStatus {
  authenticated: boolean;
  kind?: "master" | "user" | null;
  user_id?: string | null;
  role?: string | null;
  // The user's team ids (self-service key minting without tenancy:read).
  teams?: string[] | null;
  // team id -> the role that applies inside that team, where it differs from
  // `role` above (#7). Empty when one role applies everywhere.
  team_roles?: Record<string, string> | null;
  // {permission: scope} — drives which areas the SPA shows. Absent = denied.
  permissions?: Record<string, string> | null;
  // Exact backend reach; collapsed permission scopes above are navigation only.
  // `own` = the caller's own rows in any team; `own_in` = their own rows only
  // inside these teams (an `own` grant carried by a per-team role).
  permission_reach?: Record<string, { everything: boolean; teams: string[]; own: boolean; own_in?: string[] }> | null;
  // SSO-provisioned user: "Sign out" ends the IdP session too (RP-initiated).
  sso?: boolean;
  // Navigation pages the admin hid for the whole instance
  // (`access.admin_ui.hidden_pages`): display only, never a permission.
  hidden_pages?: string[] | null;
}

export function canWriteKey(session: SessionStatus | undefined, key: { user_id: string; team_id: string }): boolean {
  const reach = session?.permission_reach?.["keys:write"];
  return !!reach && (reach.everything || reach.teams.includes(key.team_id) ||
    ((reach.own || (reach.own_in ?? []).includes(key.team_id)) && session?.user_id === key.user_id));
}

/** True when the session's reach for `permission` covers `teamId`.
 * Uses `permission_reach` when present (falling back to collapsed `permissions`
 * only for simplified test fixtures that omit `permission_reach`). */
export function hasGlobalReach(session: SessionStatus | undefined, permission: string): boolean {
  const reaches = session?.permission_reach;
  return reaches ? !!reaches[permission]?.everything : session?.permissions?.[permission] === "all";
}

export function hasTeamReach(
  session: SessionStatus | undefined,
  permission: string,
  teamId: string,
): boolean {
  const reaches = session?.permission_reach;
  if (reaches) {
    const reach = reaches[permission];
    return !!reach && (reach.everything || reach.teams.includes(teamId) ||
      (reach.own && (session?.teams ?? []).includes(teamId)) ||
      (reach.own_in ?? []).includes(teamId));
  }
  return !!session?.permissions && permission in session.permissions;
}

export const PERMISSIONS = [
  "analytics:read", "audit:read", "catalog:read", "config:write", "costs:read",
  "keys:read", "keys:write", "playground:use", "policies:read", "policies:write",
  "providers:read", "reload:write", "tenancy:read", "tenancy:write", "users:write",
] as const;

/** Whether the session holds every permission for the whole instance: the only
 * reader the operator-token routes answer. */
export function isFullAdmin(session: SessionStatus | undefined): boolean {
  return PERMISSIONS.every((permission) => hasGlobalReach(session, permission));
}

/** A scoped machine credential for the admin API. */
export interface OperatorToken {
  id: string;
  name: string;
  prefix: string;
  permissions: string[];
  /** The teams it is limited to; null = the whole instance. */
  teams: string[] | null;
  expires_at: string | null;
  revoked: boolean;
  created_at: string | null;
  revoked_at: string | null;
}

// One alias target: model name + its share under `routing: weighted`.
export interface AliasTarget {
  model: string;
  weight: number;
}

// One requestable name in the end-user model catalog.
export interface ModelCatalogEntry {
  name: string;
  // The entry's catalog note; null when none.
  description: string | null;
  kind: "model" | "alias";
  provider: string | null;
  region: string | null; // lib/regions.ts; null for aliases
  protocol: string | null;
  input_price: number | null;
  output_price: number | null;
  // Effective cached-token billing ratio (provider override or the gateway
  // default); null for aliases, whose prices live on their targets.
  cache_ratio: number | null;
  // Per-token-kind prices; null where the entry sets none (the ratio / the
  // plain side price applies) and for aliases.
  cached_input_price: number | null;
  cache_write_price: number | null;
  reasoning_output_price: number | null;
  // Flat-rate marker: the model runs on a subscription, so its per-token
  // prices are typically 0. Informational only — never read by routing.
  subscription: boolean;
  // Counterfactual pay-as-you-go prices for the local-savings metric; null
  // when unset (and for aliases). Never feed budgets or spend.
  reference_input_price: number | null;
  reference_output_price: number | null;
  context_length: number | null;
  max_output_tokens: number | null;
  capabilities: string[];
  targets: AliasTarget[];
  routing: string | null; // alias routing strategy; null for models
  fallback: boolean | null;
  local_first: boolean | null;
}

interface StatsSummary {
  requests: number;
  tokens: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  cost: number;
  tool_calls: number;
  avg_latency_ms: number;
  // Mean time-to-first-token over streaming requests only (0 if none).
  avg_ttft_ms: number;
  // Local savings: estimated cloud-equivalent cost avoided by serving
  // on-prem, plus the local/cloud token split.
  local_savings: number;
  tokens_local: number;
  tokens_cloud: number;
  // Failed requests in the window and their share of all requests.
  // `requests` above counts successes only; `errors` is separate.
  errors: number;
  error_rate: number;
  // Requests the gateway's response cache answered itself (they count in
  // `requests` above, with no tokens and no cost), and what the replayed
  // answers cost when a provider first produced them. Absent on older
  // gateways.
  response_cache_hits?: number;
  response_cache_saved_tokens?: number;
  response_cache_saved_cost?: number;
}

interface TimeseriesPoint {
  bucket: string;
  requests: number;
  tokens: number;
  cost: number;
  avg_latency_ms: number;
  errors: number;
  error_rate: number;
}

interface TimeseriesResponse {
  window: string;
  bucket: string;
  points: TimeseriesPoint[];
}

// Columnar body for the stacked charts: one shared bucket axis, one value array
// per series, plus the folded remainder. Deliberately not TimeseriesResponse's
// shape — a stacked chart wants columns, and the flat point list has four other
// callers.
interface SeriesEntry {
  key: string;
  values: number[];
  total: number;
  // `group_by=team` only: the team's display name (null when it is gone).
  name?: string | null;
}

export type SeriesMetric =
  | "cost"
  | "requests"
  | "tokens"
  | "tokens_in"
  | "tokens_out"
  | "cached_tokens"
  | "cache_write_tokens"
  | "reasoning_tokens";

// `team` series are keyed by team id and carry the team's `name`.
type SeriesGroup = "model" | "provider" | "team";

interface SeriesResponse {
  window: string;
  bucket: string;
  group_by: SeriesGroup;
  metric: SeriesMetric;
  buckets: string[];
  series: SeriesEntry[];
  // Everything outside the top-N, as a per-bucket remainder. Null when there is
  // no tail. Computed server-side as total minus the plotted series, so it can
  // never disagree with the totals.
  other: SeriesEntry | null;
}

// Refusals per audit action (rate limits, budgets, allowlists, guardrails).
// Denials are audit rows and carry no usage row, so they appear nowhere else.
interface DenialsResponse {
  window: string;
  total: number;
  items: { action: string; count: number }[];
}

// Each row has metric fields plus one dimension-specific key (e.g. "model").
export type TopRow = {
  requests: number;
  tokens: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  cost: number;
  avg_latency_ms: number;
  avg_ttft_ms: number;
} & Record<string, string | number>;

interface TopResponse {
  dimension: string;
  window: string;
  items: TopRow[];
}

// A reporting time range: a named window ("24h", …, "all") or an explicit
// ISO since/until pair (the date-range picker). Explicit bounds win
// server-side, mirroring the API contract.
export interface RangeParams {
  window?: string;
  since?: string;
  until?: string;
}

// The team-insights filter on the stats and sessions reads: one team id in
// the caller's reach. It narrows server-side and never widens — a team out of
// reach answers like a team with no traffic.
function teamExtra(team?: string): Record<string, string> {
  return team ? { team_id: team } : {};
}

function rangeQuery(range: RangeParams, extra: Record<string, string> = {}): string {
  const q = new URLSearchParams();
  if (range.since) q.set("since", range.since);
  if (range.until) q.set("until", range.until);
  if (!range.since && !range.until && range.window) q.set("window", range.window);
  for (const [k, v] of Object.entries(extra)) q.set(k, v);
  const qs = q.toString();
  return qs ? "?" + qs : "";
}

// Performance page: per-provider / per-model latency percentiles and
// request rates. rps is null for the unbounded all-time window. Each row also
// carries its dimension key ("provider_id" or "model").
export type PerformanceRow = {
  requests: number;
  rps: number | null;
  avg_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  avg_ttft_ms: number;
  // Where the time went, averaged over the successes that measured it: the
  // gateway's own share before dispatch (auth, admission, guardrails,
  // routing) and the serving provider's wait to response headers. Null
  // when no row measured it.
  avg_gateway_overhead_ms: number | null;
  avg_upstream_ttfb_ms: number | null;
  // Observed decode throughput: total output tokens over total decode time
  // (latency minus TTFT), summed then divided. Null when the group has no
  // streaming traffic — nothing was measured, which is not "slow". Includes
  // client read time, so it is the rate the gateway observed rather than the
  // provider's raw decode rate.
  tokens_per_second: number | null;
  // Failed requests for this group and their share. `requests` is
  // the served (successful) count; percentiles are over successes only.
  // errors_4xx/errors_5xx split by returned HTTP status; errors without
  // a recorded status (legacy rows, broken 2xx streams) count only in `errors`.
  errors: number;
  errors_4xx: number;
  errors_5xx: number;
  error_rate: number;
} & Record<string, string | number | null>;

interface PerformanceResponse {
  window: string;
  window_seconds: number | null;
  // Active drill-down, echoed back: both groupings are narrowed to it, so with
  // `model` set `providers` is that model's per-provider split and `models`
  // holds its single totals row.
  model: string | null;
  provider: string | null;
  providers: PerformanceRow[];
  models: PerformanceRow[];
}

interface PerformanceFilters {
  model?: string;
  provider?: string;
}

export interface Provider {
  id: string;
  type: string;
  region: string;
  protocol: string;
  base_url: string;
  has_api_key: boolean;
  max_concurrency: number | null;
}

interface ModelRow {
  name: string;
  provider: string;
  upstream_model: string;
  input_price: number | null;
  output_price: number | null;
}

interface ProvidersResponse {
  providers: Provider[];
  models: ModelRow[];
}

// The probe calls the provider's `/v1/models` with its configured credential,
// so "auth_error" means that credential was refused. "not_probeable": the
// provider has no list endpoint the gateway can call (AWS Bedrock), so its
// absence of a result says nothing about its health.
export type HealthStatus = "ok" | "auth_error" | "error" | "unreachable" | "not_probeable";
export type HealthMap = Record<
  string,
  { status: HealthStatus; http_status?: number; latency_ms?: number }
>;

export interface HardwareUsage {
  days: number;
  requests: number;
  tokens_in: number;
  tokens_out: number;
  tokens_per_day: number;
  avg_ttft_ms: number | null;
  teams: number;
}

export interface HardwareDeployment {
  provider_id: string;
  server_id: string;
  gpus: number[];
  memory_gb: number | null;
  engine: string | null;
  notes: string | null;
  provider_configured: boolean;
  models: { name: string; upstream_model: string }[];
  aliases: string[];
  inflight: number;
  max_concurrency: number | null;
  // null when the caller lacks org-wide analytics:read (see usage_visible).
  usage: HardwareUsage | null;
}

export interface HardwareServer {
  id: string;
  location: string | null;
  gpu_model: string;
  gpu_count: number;
  gpu_memory_gb: number;
  notes: string | null;
  deployments: HardwareDeployment[];
}

interface HardwareOverview {
  servers: HardwareServer[];
  unplaced_providers: string[];
  totals: {
    servers: number;
    gpus: number;
    gpus_used: number;
    memory_gb: number;
    memory_gb_used: number;
    deployments: number;
  };
  usage_visible: boolean;
}

interface HardwareServerInput {
  location?: string | null;
  gpu_model: string;
  gpu_count: number;
  gpu_memory_gb: number;
  notes?: string | null;
}

interface HardwareDeploymentInput {
  server_id: string;
  gpus: number[];
  memory_gb?: number | null;
  engine?: string | null;
  notes?: string | null;
}

/** Per local provider: the engine's /v1/models against what the config routes to it. */
export type HardwareReconcile = Record<
  string,
  {
    status: HealthStatus;
    http_status?: number;
    latency_ms?: number;
    configured: string[];
    loaded?: string[];
    configured_not_loaded?: string[];
    loaded_not_configured?: string[];
  }
>;

// The upstream's own model list (`GET /admin/api/providers/{id}/models`): the
// same probe, with the ids it listed on `ok`.
interface ProviderModels {
  status: HealthStatus;
  http_status?: number;
  latency_ms?: number;
  models: string[];
}

// One configured MCP upstream. Credentials never appear — only the
// auth mode and, for delegated (authorization_code) servers, connection status.
export interface McpServerRow {
  id: string;
  region: string;
  transport: string;
  base_url: string;
  auth_mode: "none" | "api_key" | "oauth_client_credentials" | "oauth_authorization_code";
  allowed_tools: string[];
  new_tools: "allow" | "pending";
  on_tool_change: "keep" | "pending";
  tool_call_price: number | null;
  tool_prices: Record<string, number>;
  connected: boolean | null; // null unless auth_mode is oauth_authorization_code
  token_expires_at: string | null;
  token_updated_at: string | null;
  // The requesting user's own connection (null unless the caller is a user
  // session and the server is delegated).
  user_connected: boolean | null;
  user_token_expires_at: string | null;
  reachable: boolean | null; // null when the probe was not requested
}

// Server ids for the key form's allowed_mcp_servers picker (catalog:read).
interface McpCatalogEntry {
  id: string;
  region: string;
}

// One catalog row of an MCP server's Tools tab. The description and schema
// are live (a fresh tools/list), never stored; the table keeps only their
// fingerprint. `changed` is the diff hint: the fingerprint moved since the
// last approval.
export interface McpToolRow {
  name: string;
  status: "pending" | "approved" | "blocked";
  fingerprint: string;
  approved_fingerprint: string | null;
  first_seen_at: string;
  last_seen_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string | null;
  // Marked high risk by an admin: listed with destructiveHint, results carry
  // _meta["einfachllm/risk"] = "high". A hint, not a gate.
  high_risk: boolean;
  changed: boolean;
  description: string | null;
  inputSchema: unknown | null;
}

interface McpToolsView {
  revision: number;
  upstream: "ok" | "unavailable";
  tools: McpToolRow[];
}

// One argument rule of an MCP server (`arg_rules`), config order kept:
// a matching block rule wins, else the first matching log rule. `pattern` is a server-side fancy-regex — the test
// endpoint exists because the browser's RegExp flavour differs.
interface McpArgRule {
  tool: string;
  argument: string;
  pattern: string;
  action: "block" | "log";
}

// The draft-rule test answer: which rule (0-based index) takes the sample
// call, and its action — or no match. The sample arguments are never
// stored or logged server-side.
export interface McpArgRulesTestResult {
  matched: boolean;
  rule_index: number | null;
  action: "block" | "log" | null;
}

// Agent ids for the key form's allowed_a2a_agents picker (catalog:read).
interface A2aCatalogEntry {
  id: string;
  region: string;
}

export interface ApiKeyRow {
  id: string;
  prefix: string;
  name: string;
  team_id: string;
  team_name: string;
  user_id: string;
  user_label: string;
  allowed_models: string[];
  allowed_mcp_servers: string[]; // MCP servers reachable via /mcp; empty = all
  allowed_a2a_agents: string[]; // A2A agents reachable via /a2a; empty = all
  // A key carries no limits of its own (D4): its ceilings are its owner's
  // team-member policies.
  // The tool-access policy attached to the key (personal layer); null = the
  // user attachment or the tool_access scope default applies.
  tool_policy: string | null;
  // The key's response-cache attachment: a cache policy name, "off" (opt out
  // of the team's policy), or null (the team's setting applies).
  cache_policy?: string | null;
  spend: number;
  ip_allowlist: string[];
  audit_content: boolean; // opt-in full-content inference audit
  risk_class: string | null; // per-key AI Act class; null = inherits team
  use_case: string | null;
  revoked: boolean;
  expires_at: string | null;
  // "workload": no secret; the key is bound to a workload issuer's subject
  // and the workload's token (a Kubernetes ServiceAccount token) is its
  // credential.
  credential: "secret" | "workload";
  workload: { issuer: string; subject: string | null } | null;
  // Stage B: the agent's client id at a delegation issuer.
  delegation_client: { issuer: string; client_id: string } | null;
}

// The list row plus the fields the per-key detail view adds.
interface KeyDetail extends ApiKeyRow {
  created_at: string | null; // ISO 8601; null for keys predating the column
  last_used: string | null; // ISO 8601; null if never used (derived from usage logs)
  usage: StatsSummary;
}

// `GET /admin/api/keys/{id}/effective-limits`: what actually bounds a key,
// scope by scope. The key's own columns are only one rung of the ladder —
// a null there is not "unlimited" while a named policy, the team or the org
// still carries a ceiling, and the detail view used to claim otherwise.
export interface ResolvedPolicy {
  // "none" = nothing attached and no scope default; "unlimited" = the
  // sentinel policy, which suppresses the default and enforces nothing;
  // "dangling" = a name the running config no longer defines, which enforces
  // nothing either — the reason it is worth showing rather than hiding.
  source: "none" | "default" | "attached" | "unlimited" | "inactive" | "dangling";
  name: string | null;
  rpm: number | null;
  tpm: number | null;
  successful_rpm: number | null;
}

export type BudgetPeriod = "lifetime" | "day" | "week" | "month" | "calendar_month";

// A scope's `budget` policy with its provenance, the budget counterpart of
// ResolvedPolicy. `windows` is empty unless an active version applies; each
// carries the scope's spend in it.
export interface ResolvedBudget {
  source: "none" | "default" | "attached" | "unlimited" | "inactive" | "dangling";
  name: string | null;
  windows: BudgetWindowStatus[];
}

export interface EffectiveScope {
  policy: ResolvedPolicy | null;
  budget: ResolvedBudget | null;
}

// The scope a caller meets first per dimension: the smallest ceiling, or the
// budget window with the least money left. null = nothing applies.
export interface EffectiveBinding {
  rpm: { scope: string; value: number } | null;
  tpm: { scope: string; value: number } | null;
  successful_rpm: { scope: string; value: number } | null;
  budget: { scope: string; period: BudgetPeriod; amount: number; remaining: number } | null;
}

// Every limit on one membership (or one key: its owner's membership), per
// scope. A key carries none of its own (D4): its `key` entry is always empty.
// With `?model=` the model scope and every provider the name routes to.
export interface EffectiveLimits {
  id?: string;
  user_id: string;
  team_id: string;
  key: { policy: null; budget: null };
  member: EffectiveScope;
  team: EffectiveScope;
  org: EffectiveScope & { id: string | null };
  model?: EffectiveScope & { name: string };
  providers?: (EffectiveScope & { id: string })[];
  binding: EffectiveBinding;
}

// `GET /admin/api/teams/{id}/member-limits`: the members list. The rate and
// budget policies are the team's (no per-member overrides); the windows
// carry each member's own spend.
interface TeamMemberLimits {
  team_id: string;
  policy: ResolvedPolicy;
  budget: { source: ResolvedBudget["source"]; name: string | null };
  members: {
    user_id: string;
    email: string | null;
    type: string | null; // "human" | "service"
    team_role: string | null;
    windows: BudgetWindowStatus[];
  }[];
}

interface KeyCreationOptions {
  teams: { id: string; name: string }[];
  users: { id: string }[];
  // For a caller who may set a key's cache policy (team- or org-wide
  // keys:write): the attachable cache policies, and with `team_id` the
  // team's own attachment, which a key without one inherits.
  cache_policies?: { name: string; body: CacheBody | null }[];
  team_cache_policy?: string | null;
}

export interface CreateKeyInput {
  team_id: string;
  user_id: string;
  name: string;
  allowed_models?: string[];
  allowed_mcp_servers?: string[]; // empty = all servers the tenant may use
  allowed_a2a_agents?: string[]; // empty = all agents the tenant may use
  ip_allowlist?: string[]; // bare IPs / CIDRs; empty = no restriction
  audit_content?: boolean; // opt-in full-content inference audit
  risk_class?: string | null; // per-key AI Act class; null = inherits team
  use_case?: string | null;
  expires_at?: string | null; // ISO 8601, or null for no expiry
  // A workload binding instead of a secret: issuer id + the token's `sub`.
  workload?: { issuer: string; subject: string };
  // Stage B: the agent's client id at a delegation issuer (issuer id).
  delegation_client?: { issuer: string; client_id: string };
}


export interface CreatedKey {
  id: string;
  // The secret, shown once; absent for a workload key.
  key?: string;
  prefix: string;
  name: string;
  credential?: "workload";
  workload?: { issuer: string; subject: string };
}

interface RotatedKey extends CreatedKey {
  key: string;
  replaces: string;
  // When the old secret stops working; null = it was revoked immediately.
  previous_valid_until: string | null;
}

export interface Org {
  id: string;
  name: string;
  // The org's own region list; null = it follows the deployment default
  // (Meta.open_regions).
  allowed_regions: string[] | null;
  spend: number;
  // The money windows: a `budget` policy reference.
  budget_policy: string | null;
  // The org's rate-policy attachment (the outermost tenant ceiling); null =
  // no ceiling of its own.
  limit_policy: string | null;
  // The org-wide tool-access ceiling; null = no ceiling of its own.
  tool_policy: string | null;
  // The emergency stop: every credential of its teams is refused.
  suspended?: boolean;
}

export interface Team {
  id: string;
  name: string;
  org_id: string;
  org_name: string;
  spend: number; // lifetime running total
  // EU AI Act use-case registry. All optional; null/false = unclassified.
  use_case: string | null;
  risk_class: string | null; // high | limited | minimal
  annex_iii: boolean;
  owner: string | null;
  contact: string | null;
  audit_content: boolean; // opt-in full-content inference audit
  // The team's consent to export captured content to the Langfuse mirror.
  // Team-only (no key-level counterpart); capture alone never exports.
  allow_content_export_langfuse: boolean;
  // The remaining writable team knobs, readable too. limit_policy names a
  // limit policy (Policies page), guardrail_policy a definition in the
  // config's governance section; empty allowed_models = unrestricted.
  limit_policy: string | null;
  guardrail_policy: string | null;
  // The team-wide tool-access ceiling; null = no ceiling of its own.
  tool_policy: string | null;
  // The team's response-cache policy; null = nothing is cached.
  cache_policy?: string | null;
  // The emergency stop, its own and its organization's.
  suspended?: boolean;
  org_suspended?: boolean;
  allowed_models: string[];
  // The money windows: `budget` policy references, one for the team and one
  // for its members.
  budget_policy: string | null;
  member_budget_policy: string | null;
  member_limit_policy: string | null;
  // IdP group → team mappings. `role` applies inside this team only; null =
  // the SSO default role. Applied at the next login / SCIM sync, no reload.
  sso_groups: { group: string; role: string | null }[];
}

// POST /admin/api/users/{id}/invite: the link, shown once (only its hash is
// stored), and whether it also went out by email.
interface InviteLink {
  user_id: string;
  url: string;
  expires_at: string;
  email_sent: boolean;
}

// POST /admin/invite/check: whose invite a token is.
interface InviteInfo {
  user_id: string;
  email: string | null;
  expires_at: string;
}

export interface User {
  id: string;
  email: string | null;
  type: string;
  role: string;
  org_id: string;
  teams: string[];
  // Teams where a per-team role overrides `role`; absent teams use the base role.
  team_roles: Record<string, string>;
  // "local" (DB-authored: UI/API, or the one-time tenancy seed), "sso"
  // (JIT-provisioned at OIDC login), or "scim" (IdP-provisioned).
  source: string;
  // Blocked (user.disable / SCIM deactivate): sessions and keys rejected.
  disabled: boolean;
  // The user's tool-access attachment (personal layer, below the key's).
  tool_policy: string | null;
  // A service user marked as an agent; its keys are the agent's credentials.
  agent: boolean;
  // The human who answers for the agent. null for a non-agent, and for an
  // owner outside the reader's teams.
  owner: string | null;
  // The A2A agent record the agent is reachable as (at most one agent each).
  a2a_agent: string | null;
  agent_description: string | null;
  // Stage B: teams whose members may delegate to the agent (within the
  // reader's reach).
  delegation_teams: string[];
  // Stage C: the agent acts only within a chain (its rights narrowed by it).
  chain_only: boolean;
}

export interface CatalogEntry {
  id: string;
  name: string;
  country: string;
  region: string;
  base_url: string;
  note: string;
  snippet: string;
}

export interface Meta {
  version: string;
  currency: string;
  // Maximum key lifetime policy (settings.max_key_lifetime_days), if set:
  // omitted expiry defaults to it, a later expiry is rejected at mint.
  max_key_lifetime_days: number | null;
  // The configured session-attribution header (settings.session_header).
  session_header: string;
  // The regions open to every organization without its own list
  // (governance.open_regions).
  open_regions: string[];
  // Workload issuer ids a key can be bound to (access.workload_identity).
  workload_issuers?: string[];
  // Delegation issuer ids a key can be bound to (access.delegation).
  delegation_issuers?: string[];
  // Optional feature flags advertised by registered backend extensions.
  features?: string[];
}

// One window with its spend. `spend` (and the share/remaining derived from
// it) is null when the read failed — never shown as zero.
export interface BudgetWindowStatus {
  period: BudgetPeriod;
  amount: number;
  spend: number | null;
  spent_share: number | null;
  remaining: number | null;
  rolling: boolean;
  lifetime: boolean;
  starts_at: string | null;
  resets_at: string | null;
}

// One budgeted entity: the Budgets overview row.
export interface BudgetRow {
  level: "org" | "team" | "member" | "model" | "provider";
  id: string; // a member row: "<team>/<user>"
  name: string;
  // The budget-policy name and where it comes from; "inactive"/"dangling"
  // rows carry no windows: the budget an admin expects enforces nothing.
  policy: string | null;
  source: ResolvedBudget["source"];
  windows: BudgetWindowStatus[];
  // Member rows only.
  team_id?: string;
  team_name?: string;
  user_id?: string;
  service_user?: boolean;
}

export interface PolicyAttachment {
  // "team" | "member" | "default" | "provider" | "model" | "mcp_server" | "a2a_agent"
  scope: string;
  id: string;
}

export interface GuardrailStepView {
  type: string; // "regex" | "denylist" | "lakera" | "presidio"
  mode: string; // "block" | "redact" | "log"
  entities: string[];
  patterns: Record<string, string>;
  terms: string[];
  language: string | null;
  score_threshold: number | null;
  endpoint: string | null;
  // The key itself never leaves the gateway — only whether one is set.
  has_api_key: boolean;
}

export interface GuardrailPolicy {
  name: string;
  is_default: boolean;
  steps: GuardrailStepView[];
  attachments: PolicyAttachment[];
}

// A version body: the ceilings one version of a limit policy enforces.
export interface LimitPolicyBody {
  // Every metered request: `/v1`, MCP tool calls and A2A sends share one
  // counter. On an MCP server or A2A agent: calls to that upstream.
  rpm: number | null;
  // LLM tokens only.
  tpm: number | null;
  // Soft per-minute ceiling on successful requests, settled on a 2xx.
  successful_rpm: number | null;
  // Money is not a rate dimension: it is a `budget` policy.
}

export interface LimitPolicyVersion {
  version: number;
  status: string; // "draft" | "active" | "superseded" | "archived"
  body: LimitPolicyBody;
  hash: string;
  parent_version: number | null;
  created_by: string;
  created_at: string;
  activated_by: string | null;
  activated_at: string | null;
}

interface LimitPolicyRecord {
  id: string;
  kind: string;
  name: string;
  description: string | null;
  created_by: string;
  created_at: string;
  active: LimitPolicyVersion | null;
  draft: LimitPolicyVersion | null;
}

// One row of the policy list: the active version's values (null when none
// is active) and the entities that reference the policy by name. The version
// records are sent to all-scope readers only.
export interface LimitPolicy {
  id: string;
  name: string;
  description: string | null;
  rpm: number | null;
  tpm: number | null;
  successful_rpm: number | null;
  attachments: PolicyAttachment[];
  active?: LimitPolicyVersion | null;
  draft?: LimitPolicyVersion | null;
}

// The member defaults: the rate policy and the budget policy every team
// member inherits when the team names none of its own. There is no key
// default — a key carries no limits. Both fields are patches on the wire: an
// absent field keeps the stored default and an explicit `null` clears it, so
// saving one default never disturbs the other.
export interface LimitPolicyDefaults {
  member?: string | null;
  member_budget?: string | null;
}

// ---------------------------------------------------------------------------
// Tool access policies: who may use which approved MCP tools. Same versioned
// records as the limit policies, a pattern body instead of ceilings.
// ---------------------------------------------------------------------------

// One dimension's fnmatch patterns. A section that is ABSENT does not
// restrict that dimension; a section PRESENT with an empty allow permits
// nothing. Deny wins within a section.
export interface ToolAccessSection {
  allow: string[];
  deny: string[];
}

export type LlmToolMode = "filter" | "reject";
export type ArgRuleScope = "any" | "llm_tool" | "mcp_tool";

export interface ToolArgRule {
  scope?: ArgRuleScope;
  tool: string;
  argument: string;
  pattern: string;
  action: "block" | "log";
}

export interface ToolAccessBody {
  servers?: ToolAccessSection | null;
  tools?: ToolAccessSection | null;
  llm_tools?: ToolAccessSection | null;
  skills?: ToolAccessSection | null;
  llm_tool_mode?: LlmToolMode | null;
  arg_rules?: ToolArgRule[];
}

export interface SkillRow {
  id: string;
  kind: "agent_skill" | "a2a_skill";
  version: string;
  status: "pending" | "approved" | "blocked";
  content_hash: string;
  approved_hash: string | null;
  changed: boolean;
  allowed_servers: string[] | null;
  allowed_tools: string[] | null;
  allowed_llm_tools: string[] | null;
  decided_by: string | null;
  decided_at: string | null;
  note: string | null;
  created_at: string;
  updated_at: string;
}

interface UpsertSkillBody {
  kind?: "agent_skill" | "a2a_skill";
  version?: string;
  content_hash: string;
  allowed_servers?: string[] | null;
  allowed_tools?: string[] | null;
  allowed_llm_tools?: string[] | null;
  note?: string | null;
}

export interface ToolAccessVersion {
  version: number;
  status: string;
  body: ToolAccessBody;
  hash: string;
  parent_version: number | null;
  created_by: string;
  created_at: string;
  activated_by: string | null;
  activated_at: string | null;
}

interface ToolAccessRecord {
  id: string;
  kind: string;
  name: string;
  description: string | null;
  created_by: string;
  created_at: string;
  active: ToolAccessVersion | null;
  draft: ToolAccessVersion | null;
}

interface ToolAccessDetail {
  policy: ToolAccessRecord;
  versions: ToolAccessVersion[];
}

// One row of the tool-access list: the active body and the entities that
// reference the policy (org/team ceilings, user/key personal attachments).
export interface ToolAccessPolicy {
  id: string;
  name: string;
  description: string | null;
  body: ToolAccessBody | null;
  attachments: PolicyAttachment[];
  active?: ToolAccessVersion | null;
  draft?: ToolAccessVersion | null;
  created_by?: string;
  created_at?: string;
}

// The `cache` policy kind: exact-match response caching for a team or a key.
// `share: "key"` keeps answers per application key; `"team"` shares them
// across the team's keys. Answers never cross teams.
export type CacheShare = "key" | "team";

export interface CacheBody {
  ttl_seconds: number;
  max_entries: number;
  share: CacheShare;
}

export interface CacheVersion extends Omit<ToolAccessVersion, "body"> {
  body: CacheBody;
}

interface CacheRecord extends Omit<ToolAccessRecord, "active" | "draft"> {
  active: CacheVersion | null;
  draft: CacheVersion | null;
}

interface CacheDetail {
  policy: CacheRecord;
  versions: CacheVersion[];
}

export interface CachePolicy {
  id: string;
  name: string;
  description: string | null;
  body: CacheBody | null;
  attachments: PolicyAttachment[];
  active?: CacheVersion | null;
  draft?: CacheVersion | null;
  created_by?: string;
  created_at?: string;
}

// The reserved key attachment that opts a key out of its team's cache policy.
export const CACHE_OFF = "off";

interface BudgetVersion extends Omit<ToolAccessVersion, "body"> {
  body: BudgetPolicyBody;
}

// A version or record of any policy kind, as the shared create, draft and
// activate endpoints answer: the body is the kind's own.
type AnyPolicyVersion = LimitPolicyVersion | BudgetVersion | ToolAccessVersion | CacheVersion;

interface AnyPolicyRecord extends Omit<LimitPolicyRecord, "active" | "draft"> {
  active: AnyPolicyVersion | null;
  draft: AnyPolicyVersion | null;
}

// The effective-access view: which attachment won each layer, and every
// catalog tool with the layer that decided it.
export interface ToolAccessLayer {
  source: "attached" | "none" | "key" | "user" | "default" | "unlimited";
  name: string | null;
}

export interface McpAccessTool {
  server: string;
  name: string;
  tool: string;
  status: "pending" | "approved" | "blocked";
  allowed: boolean;
  layer: string | null;
  reason: string | null;
}

interface McpAccessResponse {
  id: string;
  layers: { org: ToolAccessLayer; team: ToolAccessLayer; personal: ToolAccessLayer };
  tools: McpAccessTool[];
}

interface PolicyDetail {
  policy: LimitPolicyRecord;
  versions: LimitPolicyVersion[];
}

export interface PolicyImpactRow {
  scope: string;
  id: string;
  name: string | null;
  // What the entity enforces besides the policy: inline ceilings for a
  // key/team, the global per-model ceiling for a model.
  current: Record<string, number | string | null>;
  requests_last_minute: number | null;
}

export interface PolicyImpact {
  policy_id: string;
  version: number;
  body: LimitPolicyBody | BudgetPolicyBody | ToolAccessBody | CacheBody;
  default_for: string[]; // "key" | "member"
  keys_total: number;
  attachments: PolicyImpactRow[];
}

// A `budget` policy: one or more money windows. A template — every entity
// naming it gets its own windows over its own spend.
export interface BudgetWindow {
  amount: number;
  period: "lifetime" | "day" | "week" | "month" | "calendar_month";
}

export interface BudgetPolicyBody {
  windows: BudgetWindow[];
}

export interface BudgetPolicy {
  id: string;
  name: string;
  description: string | null;
  // null = authored by name; "import" / "custom" = content-addressed, from
  // the upgrade import or a picker's "Custom amount…".
  origin: "import" | "custom" | null;
  windows: BudgetWindow[] | null; // the active version's; null = none active
  draft_windows?: BudgetWindow[] | null;
  is_default: boolean; // the member budget default
  attachments: PolicyAttachment[];
  active?: LimitPolicyVersion | null;
  draft?: LimitPolicyVersion | null;
}

export interface PoliciesResponse {
  budgets: BudgetRow[];
  limit_policies: LimitPolicy[];
  budget_policies: BudgetPolicy[];
  limit_policy_defaults: LimitPolicyDefaults;
  // The tool-access policies with their attachments, and the scope default
  // a caller without a key or user attachment inherits.
  tool_access_policies: ToolAccessPolicy[];
  tool_access_default: string | null;
  // The response-cache policies with the teams and keys that attach them
  // (absent from servers older than the cache policy kind).
  cache_policies?: CachePolicy[];
  guardrail_policies: GuardrailPolicy[];
  // Effective access matrix: role -> {permission: scope} (builtin + custom).
  roles: Record<string, Record<string, string>>;
}

// Self-service cost views — scoped server-side to the session principal.
// The budgets the principal burns against, in the Budgets overview's shape:
// the caller's own member share per team ("member"), the team's and the
// org's windows with their spend. Keys carry no limits of their own.
export type UsageBudgetLine = BudgetRow;

interface UsageSummaryResponse {
  scope: string; // "own" | "team" | "all"
  window: string;
  summary: StatsSummary;
  budgets: UsageBudgetLine[];
}

interface UsageModelsResponse {
  window: string;
  items: TopRow[];
}

// Per-session breakdown: one row per session-attribution tag in reach, plus
// the labeled per-agent bucket for served rows with no session tag but a
// known agent (`untagged`, `session_id` null, the agent on the row).
interface UsageSessionRow {
  session_id: string | null;
  agent?: string | null;
  untagged: boolean;
  requests: number;
  tokens: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  cost: number;
  avg_latency_ms: number;
  avg_ttft_ms: number;
}

interface UsageSessionsResponse {
  window: string;
  items: UsageSessionRow[];
}

// Agent-session analytics (/admin/api/sessions*): names, counts and
// timings only, scoped like the other cost views.
export interface SessionRow {
  session_id: string | null;
  agent: string | null;
  agents: number;
  // True for the labeled per-agent bucket of session-less agent rows; the
  // detail drill-down has nothing to open for it.
  untagged?: boolean;
  // The session's team (the smallest id when it spans several; `teams` says
  // how many). Null for team-less traffic such as the master key's.
  team_id?: string | null;
  teams?: number;
  first_ts: string | null;
  last_ts: string | null;
  duration_ms: number;
  requests: number;
  errors: number;
  error_rate: number;
  tokens: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  reasoning_tokens: number;
  cache_hit_ratio: number;
  cost: number;
  tool_calls: number;
  peak_context: number;
  models: number;
  tool_results?: number;
  tool_errors?: number;
  // Turns the gateway's response cache answered, and what they saved.
  response_cache_hits?: number;
  response_cache_saved_tokens?: number;
  response_cache_saved_cost?: number;
}

interface SessionListResponse {
  scope: string;
  window: string;
  total: number;
  items: SessionRow[];
}

export type SessionSort = "recent" | "cost" | "requests" | "duration";

interface SessionListParams extends RangeParams {
  agent?: string;
  team?: string;
  sort?: SessionSort;
  limit?: number;
  offset?: number;
}

export interface ToolOutcomeRow {
  tool_name: string;
  call_id: string | null;
  is_error: boolean;
  duration_ms: number | null;
  source: string | null;
  // What the call did, the most noteworthy first; empty for a tool the
  // gateway does not know.
  actions: string[];
  // How sure `actions` is.
  confidence: "high" | "medium" | "low" | null;
  // The shortened command: only for a key or team with content capture, and
  // only when `content_state` is visible.
  command: string | null;
}

export interface SessionTurn {
  ts: string | null;
  request_id: string;
  model: string;
  provider_id: string | null;
  agent: string | null;
  status: string;
  status_code: number | null;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  reasoning_tokens: number;
  cache_hit_ratio: number;
  cost: number;
  latency_ms: number;
  ttft_ms: number | null;
  finish_reason: string | null;
  tool_call_count: number;
  fallbacks: number;
  /** The client's time since the previous turn ended: tool execution plus
   * the agent's own work. Null on the first turn. */
  client_ms: number | null;
  tools_requested: { tool_name: string; calls: number }[];
  tool_results: ToolOutcomeRow[];
  // Answered by the gateway's own response cache: no provider, no tokens,
  // no cost. The saved figures are what the replayed answer cost when a
  // provider first produced it.
  response_cache_hit?: boolean;
  response_cache_saved_tokens?: number;
  response_cache_saved_cost?: number;
}

export interface ToolStatRow {
  tool_name: string;
  source: string | null;
  requested: number;
  results: number;
  errors: number;
  error_rate: number;
  /** Outcomes with a time attributable to this tool (single-tool turns). */
  timed: number;
  avg_duration_ms: number | null;
  max_duration_ms: number | null;
}

export interface SessionDetailResponse {
  session_id: string;
  scope: string;
  agents: string[];
  summary: {
    first_ts: string | null;
    last_ts: string | null;
    duration_ms: number;
    model_ms: number;
    client_ms: number;
    requests: number;
    errors: number;
    error_rate: number;
    tokens_in: number;
    tokens_out: number;
    tokens: number;
    cached_tokens: number;
    cache_hit_ratio: number;
    cost: number;
    tool_calls: number;
    tool_results: number;
    tool_errors: number;
    tool_error_rate: number;
    peak_context: number;
    fallbacks: number;
    // Turns the gateway's response cache answered, and what they saved.
    response_cache_hits?: number;
    response_cache_saved_tokens?: number;
    response_cache_saved_cost?: number;
  };
  models: { model: string; requests: number; tokens: number; cost: number }[];
  tools: ToolStatRow[];
  turns: SessionTurn[];
  truncated: boolean;
  // Whether commands were captured, and whether this viewer may see them.
  content_state: "none" | "hidden" | "visible";
}

export interface AgentStatRow {
  agent: string | null;
  sessions: number;
  requests: number;
  errors: number;
  error_rate: number;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cache_hit_ratio: number;
  cost: number;
  avg_session_cost: number;
  max_session_cost: number;
  avg_session_requests: number;
  avg_session_duration_ms: number;
  tool_calls: number;
  tool_results: number;
  tool_errors: number;
  tool_error_rate: number;
  top_tools: { tool_name: string; results: number; errors: number }[];
}

interface AgentStatsResponse {
  scope: string;
  window: string;
  items: AgentStatRow[];
}

interface ToolStatsResponse {
  scope: string;
  window: string;
  totals: { requested: number; results: number; errors: number; error_rate: number };
  items: ToolStatRow[];
}

export type AuditOutcome = "refused" | "failed";

// Audit-log viewer. Rows are content-free by construction.
export interface AuditRow {
  id: number;
  ts: string; // ISO 8601
  // The raw actor id the event was recorded with (a key id, a user id, …).
  actor: string;
  // What that id resolved to, so the viewer can name it instead of printing an
  // opaque id. "unknown" = the server could not resolve it.
  actor_kind: "master" | "operator" | "user" | "key" | "deleted_key" | "unknown";
  // The resolved name — a key name or deleted key name, and only within the
  // viewer's reach. Users are never named. Null when the actor cannot be
  // named (the raw id is all there is).
  actor_label: string | null;
  action: string;
  // How the event ended, when its action says so; null when it does not (a
  // tool call is recorded the same way whether or not it worked).
  outcome: AuditOutcome | null;
  target: string;
  // The name behind a key.* event's target, under the same rule as actor_label.
  target_label: string | null;
  // The team the event is about; null for an org-level event (a config reload,
  // a failed login). Only an org-wide viewer ever sees those.
  team_id: string | null;
  // Correlation id of the request that produced the event; empty when none.
  request_id: string;
  // Where an admin request came from. Null on data-plane events, on rows of an
  // older version, and for a reader who sees only their own teams.
  client_ip: string | null;
  // What the action and target leave out; which fields depends on the action.
  detail: AuditEventDetail | null;
}

export interface AuditEventDetail {
  // key.mint, key.rotate, operator_token.mint
  name?: string;
  expires_at?: string | null; // null = never
  // config.reload
  addresses?: { kind: string; id: string; from: string[] | null; to: string[] }[];
  admin_allowed_ips?: { from: string[]; to: string[] };
}

interface AuditListResponse {
  total: number;
  items: AuditRow[];
}

interface AuditVerification {
  ok: boolean;
  checked: number;
  pre_chain: number;
  head: string | null;
  first_break: { id: number; reason: string } | null;
}

// A hard-deleted key or team, as its id used to resolve. Read-only history:
// retained usage/audit rows keep the id, this says what it meant.
interface DeletedRow {
  id: number;
  kind: "key" | "team";
  entity_id: string;
  name: string;
  team_id: string | null;
  org_id: string | null;
  user_id: string | null;
  prefix: string | null;
  spend: number;
  deleted_by: string;
  deleted_at: string; // ISO 8601
}

interface DeletedListResponse {
  total: number;
  items: DeletedRow[];
}

interface AuditListParams {
  actor?: string;
  action?: string;
  outcome?: AuditOutcome;
  // Case-insensitive substring match on the target column.
  target?: string;
  // RFC3339 instants (the SPA anchors its local-time pickers to the viewer's
  // offset before sending). A naive bound is read as UTC; empty is ignored,
  // `until` is exclusive.
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

// One request as the request-log browser shows it. Content-free by design:
// prompt/response live behind the detail endpoint's own gate.
export interface RequestLogRow {
  id: number;
  ts: string; // ISO 8601
  // null on rows written before the correlation id was persisted.
  request_id: string | null;
  api_key_id: string;
  team_id: string | null;
  org_id: string | null;
  user_id: string | null;
  model: string;
  provider_id: string | null;
  upstream_model: string | null;
  protocol: string | null;
  provider_type: string | null;
  status: string;
  status_code: number | null;
  stream: boolean;
  tokens_in: number;
  tokens_out: number;
  cached_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  cost: number;
  estimated: boolean | null;
  // The cost receipt: the price rule behind `cost`, its currency and
  // config version, and the fallback chain. All null for rows written before
  // the receipt existed.
  price_input: number | null;
  price_output: number | null;
  price_cache_ratio: number | null;
  // The per-token-kind prices the row was settled with; null where the entry
  // set none and on rows written before they existed.
  price_cached_input: number | null;
  price_cache_write: number | null;
  price_reasoning_output: number | null;
  currency: string | null;
  config_hash: string | null;
  tried_targets: { provider_id: string; upstream_model: string; status: number }[] | null;
  latency_ms: number;
  ttft_ms: number | null;
  // Arrival until the first upstream request was sent; null when nothing
  // was dispatched (and on rows written before it was measured).
  gateway_overhead_ms: number | null;
  // The serving attempt's wait for response headers; null when no attempt
  // answered.
  upstream_ttfb_ms: number | null;
  finish_reason: string | null;
  tool_call_count: number;
  end_user: string | null;
  agent: string | null;
  session_id: string | null;
  // Answered by the gateway's own response cache: no provider, no tokens,
  // no cost. The saved figures are what the replayed answer cost when a
  // provider first produced it.
  response_cache_hit?: boolean;
  response_cache_saved_tokens?: number;
  response_cache_saved_cost?: number;
}

interface RequestLogListResponse {
  scope: string;
  total: number;
  items: RequestLogRow[];
}

interface RequestLogDetail {
  request_id: string;
  requests: RequestLogRow[];
  // Audit events emitted while serving the request — how a denied request
  // (which writes no usage row) shows up at all.
  audit_events: { id: number; ts: string; actor: string; action: string; target: string; team_id: string | null }[];
  // none = nothing captured; hidden = captured but not exposed here (the
  // deployment opted out, or the viewer is not an org-wide auditor);
  // visible = returned below.
  content_state: "none" | "hidden" | "visible";
  content: { prompt: string | null; response: string | null; finish_reason: string | null } | null;
}

interface RequestLogParams extends RangeParams {
  request_id?: string;
  model?: string;
  provider_id?: string;
  status?: string;
  team_id?: string;
  api_key_id?: string;
  end_user?: string;
  agent?: string;
  session_id?: string;
  limit?: number;
  offset?: number;
}

// Advanced metadata editor: generated JSON with secret references unresolved.
interface ConfigFilesResponse {
  dir: string;
  writable: boolean;
  reason: ConfigWriteBlock | null;
  // Generated metadata view; section permissions are enforced on save.
  files: { name: string; content: string; editable: boolean; revision: string }[];
}

// First-run setup. setup-status is unauthenticated (login banner);
// the detailed checks are reload:write-gated.
interface SetupStatus {
  first_run: boolean;
  master_key_configured: boolean;
  // A sso: block is configured — the login page shows the SSO button.
  sso_enabled: boolean;
  // False = access.login.password is off: no username/password or passkey
  // login and no invite links (SSO-only for people).
  password_login: boolean;
  // False = settings.master_key_login is off: hide the master-key tab.
  master_key_login: boolean;
  // webauthn_rp_id/origin configured: show the passkey login button.
  webauthn_enabled: boolean;
  // access.login.model_catalog: the login page lists the served models.
  model_catalog: boolean;
  // access.login.show_providers (with model_catalog): the catalog names the
  // providers, for the login page's map.
  show_providers?: boolean;
}

// GET /admin/public/models (unauthenticated, opt-in): specifications only —
// never prices or upstream model names; provider ids only under the second
// opt-in (access.login.show_providers).
export interface PublicModel {
  name: string;
  kind: "model" | "alias";
  description: string | null;
  // The single region every target runs in, or "mixed".
  region: string;
  // Every region a target of the model runs in (lib/regions.ts order).
  regions: string[];
  context_length: number | null;
  max_output_tokens: number | null;
  capabilities: string[];
  // Provider ids serving it, in target order (access.login.show_providers).
  providers?: string[];
}

export interface PublicProvider {
  id: string;
  region: string;
  latency_ms?: number | null;
}

export interface PublicRegionLatency {
  region: string;
  latency_ms: number | null;
}

interface PublicCatalog {
  models: PublicModel[];
  // The deployment default (governance.open_regions).
  open_regions?: string[];
  // Per-region recent EWMA TTFB latency across served providers.
  regions?: PublicRegionLatency[];
  // Every provider serving a listed model (access.login.show_providers).
  providers?: PublicProvider[];
}

// Per-admin credentials: own security status + enrolment.
interface PasskeyInfo {
  credential_id: string;
  label: string;
  created_at?: string | null;
}

interface SecurityStatus {
  password_set: boolean;
  totp_enrolled: boolean;
  passkeys: PasskeyInfo[];
  webauthn_available: boolean;
  // Master-key session: no password/passkeys, but TOTP can be enrolled.
  master: boolean;
}

export interface SetupChecks {
  db_ok: boolean;
  db_dialect: string | null;
  schema_status: "ok" | "behind" | "unknown";
  db_revision: string | null;
  head_revision: string | null;
  config_ok: boolean;
  config_error: string | null;
  master_key_configured: boolean;
  key_count: number;
  successful_requests: boolean;
  local_secrets_available: boolean;
  // Where a credential pasted into a form is stored: the private local store,
  // encrypted into the record (shared PostgreSQL), or nowhere (null).
  secret_storage: "local" | "encrypted" | null;
  version: string;
}

export interface ReloadSummary {
  status: string;
  providers: number;
  models: number;
  aliases: number;
  orgs: number;
  teams: number;
  users: number;
  added_providers: string[];
  removed_providers: string[];
  added_models: string[];
  removed_models: string[];
  rebuilt: string[];
  // Settings that a reload cannot swap in — the process has to be restarted.
  restart_required: string[];
  tenancy_warnings: string[];
}

// One editable database record: `${ENV_VAR}`
// references are served unresolved, so an edit form round-trips the reference
// instead of a secret.
export type ConfigItem = Record<string, unknown>;

/** Why config editing is off: turned off, in a cluster, or a read-only dir. */
export type ConfigWriteBlock = "disabled" | "kubernetes" | "read_only";

interface ConfigItemsResponse {
  section: string;
  key_field: string;
  writable: boolean;
  reason: ConfigWriteBlock | null;
  // Database revision; send it back on write so a
  // concurrent edit is refused instead of silently overwritten.
  revision: string;
  items: ConfigItem[];
}

// `mcp_servers` edits upstreams.mcp.servers; the other three routing lists.
type ConfigSection = "providers" | "models" | "aliases" | "mcp_servers";

export interface ConfigValue {
  path: string;
  value: unknown; // the value in force: the published value, else the default
  set_in_file: boolean;
  protected: boolean; // only a full admin session or the master key may change it
}

interface ConfigValuesResponse {
  writable: boolean;
  reason: ConfigWriteBlock | null;
  revision: string;
  values: ConfigValue[];
  // The address this request came from, as the gateway established it.
  client_ip: string | null;
  // EINFACHLLM_ADMIN_ALLOWED_IPS replaces the saved list of admin addresses.
  admin_allowed_ips_overridden: boolean;
}

export const api = {
  session: () => request<SessionStatus>("/admin/session"),
  configFiles: () => request<ConfigFilesResponse>("/admin/api/config/files"),
  // `draft: true` exports the unpublished draft instead of the active version.
  // `seed: true` exports a first-start bootstrap document that also restores
  // orgs, teams, SSO group mappings and limit policies on an empty database.
  exportConfig: (draft = false, seed = false) => {
    const params = new URLSearchParams();
    if (draft) params.set("draft", "true");
    if (seed) params.set("seed", "true");
    const qs = params.toString();
    return request<{
      content: string;
      revision: number;
      active_version: number;
      draft: boolean;
      seed: boolean;
    }>(`/admin/api/config/export${qs ? `?${qs}` : ""}`);
  },
  setupStatus: () => request<SetupStatus>("/admin/setup-status"),
  publicModels: () => request<PublicCatalog>("/admin/public/models"),
  setupChecks: () => request<SetupChecks>("/admin/api/setup"),
  setupProvider: (entry: ConfigItem, apiKey?: string, revision?: string) =>
    request<{ status: string; key: string }>("/admin/api/setup/provider", {
      method: "POST",
      body: JSON.stringify({ entry, api_key: apiKey, revision }),
    }),
  reload: () => request<ReloadSummary>("/admin/reload", { method: "POST" }),
  // Structured editing of one routing entry. The server splices it into the
  // database records after validating the complete metadata draft.
  configItems: (section: ConfigSection) =>
    request<ConfigItemsResponse>(`/admin/api/config/items/${section}`),
  configValues: () => request<ConfigValuesResponse>("/admin/api/config/values"),
  saveConfigValues: (
    values: Record<string, unknown>,
    reset: string[] = [],
    revision?: string,
  ) =>
    request<{ status: string; name: string }>("/admin/api/config/values", {
      method: "PATCH",
      body: JSON.stringify({ values, reset, revision }),
    }),
  // `apiKey` (providers and mcp_servers) is a plaintext key the server stores in the
  // local secret store, writing only its ${local:…} reference into the entry.
  // `azureClientSecret` (providers only) stages the same way into
  // `entry.azure_client_secret`.
  createConfigItem: (
    section: ConfigSection,
    entry: ConfigItem,
    revision?: string,
    apiKey?: string,
    googleServiceAccountJson?: string,
    azureClientSecret?: string,
  ) =>
    request<{ status: string; key: string }>(`/admin/api/config/items/${section}`, {
      method: "POST",
      body: JSON.stringify({
        entry,
        revision,
        api_key: apiKey,
        google_service_account_json: googleServiceAccountJson,
        azure_client_secret: azureClientSecret,
      }),
    }),
  // Bulk create: many entries in ONE draft revision (one save, one publish),
  // for the "Choose models" picker which can select hundreds of ids. The
  // server skips keys that already exist (or repeat within the batch) and
  // reports them, so a re-run is idempotent. No credential staging here: the
  // body carries only entries and revision, anything else is a 422.
  bulkCreateConfigItems: (section: ConfigSection, entries: ConfigItem[], revision?: string) =>
    request<{ status: string; section: string; created: string[]; skipped: string[]; reload_required: boolean }>(
      `/admin/api/config/items/${section}/bulk`,
      { method: "POST", body: JSON.stringify({ entries, revision }) },
    ),
  // Merges: the server keeps every field the form does not render (a model's
  // access_groups, a provider's aws_* credentials), so
  // `remove` is how a cleared field is actually cleared.
  updateConfigItem: (
    section: ConfigSection,
    key: string,
    entry: ConfigItem,
    remove: string[] = [],
    revision?: string,
    apiKey?: string,
    googleServiceAccountJson?: string,
    azureClientSecret?: string,
  ) =>
    request<{ status: string; key: string }>(
      `/admin/api/config/items/${section}/${encodeURIComponent(key)}`,
      { method: "PATCH", body: JSON.stringify({ entry, remove, revision, api_key: apiKey, google_service_account_json: googleServiceAccountJson, azure_client_secret: azureClientSecret }) },
    ),
  deleteConfigItem: (section: ConfigSection, key: string, revision?: string) =>
    request<{ status: string; key: string }>(
      `/admin/api/config/items/${section}/${encodeURIComponent(key)}` +
        (revision ? `?revision=${encodeURIComponent(revision)}` : ""),
      { method: "DELETE" },
    ),
  meta: () => request<Meta>("/admin/api/meta"),
  login: (
    credential:
      | { master_key: string; totp_code?: string }
      | { api_key: string; totp_code?: string }
      | { username: string; password: string; totp_code?: string },
  ) =>
    request<SessionStatus>("/admin/login", {
      method: "POST",
      body: JSON.stringify(credential),
    }),
  logout: () => request<SessionStatus>("/admin/logout", { method: "POST" }),
  ssoLogout: () => request<{ redirect_url: string }>("/admin/sso/logout", { method: "POST" }),
  // Per-admin credentials.
  security: () => request<SecurityStatus>("/admin/security"),
  setOwnPassword: (new_password: string, current_password?: string) =>
    request<{ status: string }>("/admin/security/password", {
      method: "POST",
      body: JSON.stringify({ new_password, current_password }),
    }),
  operatorTokens: () => request<OperatorToken[]>("/admin/operator-tokens"),
  createOperatorToken: (body: {
    name: string;
    permissions: string[];
    teams?: string[];
    expires_in_days: number;
  }) =>
    request<OperatorToken & { token: string }>("/admin/operator-tokens", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  revokeOperatorToken: (id: string) =>
    request<OperatorToken>(`/admin/operator-tokens/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // TOTP enrolment re-authenticates the primary factor (M-09): a human
  // session sends `{password}`, the master session sends nothing (the master
  // key already on the request is its re-authentication).
  totpSetup: (reauth?: { password?: string; totp_code?: string }) =>
    request<{ secret: string; otpauth_uri: string }>("/admin/security/totp/setup", {
      method: "POST",
      ...(reauth ? { body: JSON.stringify(reauth) } : {}),
    }),
  // `code` activates the pending secret; `reauth` proves the primary factor.
  totpConfirm: (code: string, reauth?: { password?: string; totp_code?: string }) =>
    request<{ status: string }>("/admin/security/totp/confirm", {
      method: "POST",
      body: JSON.stringify({ code, ...reauth }),
    }),
  totpDisable: (reauth: { password?: string; master_key?: string }) =>
    request<{ status: string }>("/admin/security/totp", {
      method: "DELETE",
      body: JSON.stringify(reauth),
    }),
  // Re-authenticates (password, plus TOTP when enrolled) before the browser
  // ceremony, so a wrong password never leaves a credential on the device.
  webauthnRegisterOptions: (reauth: { password: string; totp_code?: string }) =>
    request<Record<string, unknown>>("/admin/security/webauthn/register/options", {
      method: "POST",
      body: JSON.stringify(reauth),
    }),
  webauthnRegister: (credential: unknown, label: string) =>
    request<{ status: string }>("/admin/security/webauthn/register", {
      method: "POST",
      body: JSON.stringify({ credential, label }),
    }),
  // Removing a passkey re-authenticates the primary factor (M-09), with the
  // same `{password, totp_code}` body registration takes.
  webauthnDelete: (
    credentialId: string,
    reauth?: { password?: string; totp_code?: string },
  ) =>
    request<{ status: string }>(
      `/admin/security/webauthn/${encodeURIComponent(credentialId)}`,
      { method: "DELETE", ...(reauth ? { body: JSON.stringify(reauth) } : {}) },
    ),
  webauthnLoginOptions: (username: string) =>
    request<Record<string, unknown>>("/admin/login/webauthn/options", {
      method: "POST",
      body: JSON.stringify({ username }),
    }),
  webauthnLogin: (credential: unknown) =>
    request<SessionStatus>("/admin/login/webauthn", {
      method: "POST",
      body: JSON.stringify({ credential }),
    }),
  summary: (range: RangeParams = {}, previous = false, team?: string) =>
    request<StatsSummary>(
      `/admin/api/stats/summary${rangeQuery(range, {
        ...(previous ? { previous: "true" } : {}),
        ...teamExtra(team),
      })}`,
    ),
  timeseries: (range: RangeParams = {}, team?: string) =>
    request<TimeseriesResponse>(`/admin/api/stats/timeseries${rangeQuery(range, teamExtra(team))}`),
  series: (
    range: RangeParams = {},
    opts: { group_by?: SeriesGroup; metric?: SeriesMetric; limit?: number; team?: string } = {},
  ) => {
    const extra: Record<string, string> = teamExtra(opts.team);
    if (opts.group_by) extra.group_by = opts.group_by;
    if (opts.metric) extra.metric = opts.metric;
    if (opts.limit) extra.limit = String(opts.limit);
    return request<SeriesResponse>(`/admin/api/stats/series${rangeQuery(range, extra)}`);
  },
  denials: (window = "24h") =>
    request<DenialsResponse>(`/admin/api/stats/denials?window=${encodeURIComponent(window)}`),
  // `limit` defaults to the server's 10; the server caps it at 100.
  top: (dimension: string, range: RangeParams = {}, limit?: number, team?: string) =>
    request<TopResponse>(
      `/admin/api/stats/top/${dimension}${rangeQuery(range, {
        ...(limit != null ? { limit: String(limit) } : {}),
        ...teamExtra(team),
      })}`,
    ),
  performance: (window = "24h", filters: PerformanceFilters = {}) => {
    const params = new URLSearchParams({ window });
    if (filters.model) params.set("model", filters.model);
    if (filters.provider) params.set("provider", filters.provider);
    return request<PerformanceResponse>(`/admin/api/stats/performance?${params}`);
  },
  providers: () => request<ProvidersResponse>("/admin/api/providers"),
  modelCatalog: () => request<ModelCatalogEntry[]>("/admin/api/model-catalog"),
  providersHealth: () => request<HealthMap>("/admin/api/providers/health"),
  hardware: () => request<HardwareOverview>("/admin/api/hardware"),
  hardwareReconcile: () => request<HardwareReconcile>("/admin/api/hardware/reconcile"),
  createHardwareServer: (id: string, input: HardwareServerInput) =>
    request<HardwareServer>("/admin/api/hardware/servers", {
      method: "POST",
      body: JSON.stringify({ id, ...input }),
    }),
  replaceHardwareServer: (id: string, input: HardwareServerInput) =>
    request<HardwareServer>(`/admin/api/hardware/servers/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(input),
    }),
  deleteHardwareServer: (id: string) =>
    request<{ id: string; deleted: boolean }>(
      `/admin/api/hardware/servers/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  putHardwareDeployment: (providerId: string, input: HardwareDeploymentInput) =>
    request<HardwareDeployment>(
      `/admin/api/hardware/deployments/${encodeURIComponent(providerId)}`,
      { method: "PUT", body: JSON.stringify(input) },
    ),
  deleteHardwareDeployment: (providerId: string) =>
    request<{ provider_id: string; deleted: boolean }>(
      `/admin/api/hardware/deployments/${encodeURIComponent(providerId)}`,
      { method: "DELETE" },
    ),
  providerModels: (id: string) =>
    request<ProviderModels>(`/admin/api/providers/${encodeURIComponent(id)}/models`),
  mcpServers: (probe = false) =>
    request<McpServerRow[]>(`/admin/api/mcp-servers${probe ? "?probe=true" : ""}`),
  mcpCatalog: () => request<McpCatalogEntry[]>("/admin/api/mcp-catalog"),
  a2aCatalog: () => request<A2aCatalogEntry[]>("/admin/api/a2a-catalog"),
  mcpDisconnect: (id: string) =>
    request<{ status: string; id: string }>(
      `/admin/mcp/${encodeURIComponent(id)}/oauth/token`,
      { method: "DELETE" },
    ),
  mcpUserDisconnect: (id: string) =>
    request<{ status: string; id: string }>(
      `/admin/mcp/${encodeURIComponent(id)}/oauth/user/token`,
      { method: "DELETE" },
    ),
  mcpTools: (id: string) =>
    request<McpToolsView>(`/admin/api/mcp-servers/${encodeURIComponent(id)}/tools`),
  mcpToolPatch: (id: string, name: string, status: McpToolRow["status"], note?: string) =>
    request<{ tool: McpToolRow }>(
      `/admin/api/mcp-servers/${encodeURIComponent(id)}/tools/${encodeURIComponent(name)}`,
      { method: "PATCH", body: JSON.stringify({ status, ...(note !== undefined ? { note } : {}) }) },
    ),
  mcpToolRisk: (id: string, name: string, highRisk: boolean) =>
    request<{ tool: McpToolRow }>(
      `/admin/api/mcp-servers/${encodeURIComponent(id)}/tools/${encodeURIComponent(name)}`,
      { method: "PATCH", body: JSON.stringify({ high_risk: highRisk }) },
    ),
  mcpToolsBulk: (id: string, names: string[], status: McpToolRow["status"]) =>
    request<{ updated: string[]; status: string }>(
      `/admin/api/mcp-servers/${encodeURIComponent(id)}/tools/bulk`,
      { method: "POST", body: JSON.stringify({ names, status }) },
    ),
  mcpToolsRefresh: (id: string) =>
    request<McpToolsView>(
      `/admin/api/mcp-servers/${encodeURIComponent(id)}/tools/refresh`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  mcpArgRulesTest: (id: string, rules: McpArgRule[], tool: string, args: unknown) =>
    request<McpArgRulesTestResult>(
      `/admin/api/mcp-servers/${encodeURIComponent(id)}/arg-rules/test`,
      { method: "POST", body: JSON.stringify({ rules, tool, arguments: args }) },
    ),
  keys: () => request<ApiKeyRow[]>("/admin/api/keys"),
  keyOptions: (teamId = "") => request<KeyCreationOptions>(
    `/admin/api/key-options${teamId ? `?team_id=${encodeURIComponent(teamId)}` : ""}`,
  ),
  keyDetail: (id: string) => request<KeyDetail>(`/admin/api/keys/${encodeURIComponent(id)}`),
  keyTimeseries: (id: string, window = "all") =>
    request<TimeseriesResponse>(
      `/admin/api/keys/${encodeURIComponent(id)}/timeseries?window=${window}`,
    ),
  keyEffectiveLimits: (id: string, model?: string) =>
    request<EffectiveLimits>(
      `/admin/api/keys/${encodeURIComponent(id)}/effective-limits${
        model ? `?model=${encodeURIComponent(model)}` : ""
      }`,
    ),
  membershipEffectiveLimits: (userId: string, teamId: string, model?: string) =>
    request<EffectiveLimits>(
      `/admin/api/users/${encodeURIComponent(userId)}/teams/${encodeURIComponent(
        teamId,
      )}/effective-limits${model ? `?model=${encodeURIComponent(model)}` : ""}`,
    ),
  teamMemberLimits: (teamId: string) =>
    request<TeamMemberLimits>(
      `/admin/api/teams/${encodeURIComponent(teamId)}/member-limits`,
    ),
  createKey: (input: CreateKeyInput) =>
    request<CreatedKey>("/admin/keys", { method: "POST", body: JSON.stringify(input) }),
  rotateKey: (id: string, graceSeconds = 0) =>
    request<RotatedKey>(`/admin/keys/${encodeURIComponent(id)}/rotate`, {
      method: "POST",
      body: JSON.stringify({ grace_seconds: graceSeconds }),
    }),
  revokeKey: (id: string) =>
    request<{ status: string }>(`/admin/keys/${id}/revoke`, { method: "POST" }),
  deleteKey: (id: string) =>
    request<{ status: string }>(`/admin/keys/${encodeURIComponent(id)}`, { method: "DELETE" }),
  disableUser: (id: string) =>
    request<{ status: string }>(`/admin/users/${encodeURIComponent(id)}/disable`, {
      method: "POST",
    }),
  enableUser: (id: string) =>
    request<{ status: string }>(`/admin/users/${encodeURIComponent(id)}/enable`, {
      method: "POST",
    }),
  orgs: () => request<Org[]>("/admin/api/orgs"),
  teams: () => request<Team[]>("/admin/api/teams"),
  users: () => request<User[]>("/admin/api/users"),
  membershipOptions: (userId: string) => request<{ id: string; name: string; roles: string[]; default_allowed?: boolean }[]>(
    `/admin/api/users/${encodeURIComponent(userId)}/membership-options`,
  ),
  // Tenancy CRUD: the DB owns tenancy; these are its authoring surface.
  createOrg: (body: {
    id: string;
    name: string;
    allowed_regions?: string[] | null; // absent/null = follow the default
    budget_policy?: string | null;
    limit_policy?: string | null;
  }) =>
    request<{ id: string }>("/admin/api/orgs", { method: "POST", body: JSON.stringify(body) }),
  deleteOrg: (id: string) =>
    request<{ id: string }>(`/admin/api/orgs/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // PATCH /admin/api/orgs/{id}: an emptied budget goes through the explicit
  // clear flag (a JSON null is indistinguishable from absent there).
  patchOrg: (
    id: string,
    body: {
      name?: string;
      allowed_regions?: string[]; // the org's own list
      clear_allowed_regions?: boolean; // follow the default again
      add_allowed_regions?: string[]; // atomically merge regions into the org's ceiling
      budget_policy?: string;
      clear_budget_policy?: boolean;
      limit_policy?: string;
      clear_limit_policy?: boolean;
    },
  ) =>
    request<{ id: string }>(`/admin/api/orgs/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  setSuspended: (scope: "teams" | "orgs", id: string, suspended: boolean) =>
    request<{ id: string; suspended: boolean }>(
      `/admin/api/${scope}/${encodeURIComponent(id)}/${suspended ? "suspend" : "resume"}`,
      { method: "POST" },
    ),
  createTeam: (body: Record<string, unknown>) =>
    request<{ id: string }>("/admin/api/teams", { method: "POST", body: JSON.stringify(body) }),
  patchTeam: (id: string, body: Record<string, unknown>) =>
    request<{ id: string }>(`/admin/api/teams/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteTeam: (id: string, cascade: boolean) =>
    request<{ id: string; revoked_keys: number }>(
      `/admin/api/teams/${encodeURIComponent(id)}?cascade=${cascade}`,
      { method: "DELETE" },
    ),
  createUser: (body: {
    id: string;
    org: string;
    type: string;
    role?: string;
    email?: string | null;
    teams?: Record<string, string | null>;
    agent?: boolean;
    owner?: string | null;
    a2a_agent?: string;
    agent_description?: string;
    delegation_teams?: string[];
  }) => request<{ id: string }>("/admin/api/users", { method: "POST", body: JSON.stringify(body) }),
  patchUser: (
    id: string,
    body: {
      role?: string;
      email?: string;
      agent?: boolean;
      owner?: string;
      a2a_agent?: string;
      clear_a2a_agent?: boolean;
      agent_description?: string;
      clear_agent_description?: boolean;
      delegation_teams?: string[];
      chain_only?: boolean;
    },
  ) =>
    request<{ id: string }>(`/admin/api/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteUser: (id: string, cascade: boolean) =>
    request<{ id: string; revoked_keys: number }>(
      `/admin/api/users/${encodeURIComponent(id)}?cascade=${cascade}`,
      { method: "DELETE" },
    ),
  // Invite links: tenancy:write mints one, optionally mailed through the
  // shared SMTP relay; the invitee redeems it without a session.
  createInvite: (userId: string, sendEmail: boolean) =>
    request<InviteLink>(`/admin/api/users/${encodeURIComponent(userId)}/invite`, {
      method: "POST",
      body: JSON.stringify({ send_email: sendEmail }),
    }),
  checkInvite: (token: string) =>
    request<InviteInfo>("/admin/invite/check", { method: "POST", body: JSON.stringify({ token }) }),
  acceptInvite: (token: string, new_password: string) =>
    request<{ status: string; user_id: string }>("/admin/invite/accept", {
      method: "POST",
      body: JSON.stringify({ token, new_password }),
    }),
  addMembership: (userId: string, teamId: string, role: string | null) =>
    request<{ id: string; team: string }>(
      `/admin/api/users/${encodeURIComponent(userId)}/teams/${encodeURIComponent(teamId)}`,
      { method: "POST", body: JSON.stringify({ role }) },
    ),
  removeMembership: (userId: string, teamId: string) =>
    request<{ id: string; team: string; revoked_keys: number }>(
      `/admin/api/users/${encodeURIComponent(userId)}/teams/${encodeURIComponent(teamId)}`,
      { method: "DELETE" },
    ),
  catalog: () => request<CatalogEntry[]>("/admin/api/catalog"),
  policies: () => request<PoliciesResponse>("/admin/api/policies"),
  policy: (id: string) =>
    request<PolicyDetail>(`/admin/api/policies/${encodeURIComponent(id)}`),
  createPolicy: (
    body: { name: string; description?: string | null; kind?: string } & Partial<LimitPolicyBody> &
      ToolAccessBody & { windows?: BudgetWindow[] } & Partial<CacheBody>,
  ) =>
    request<AnyPolicyRecord & { warnings?: string[] }>("/admin/api/policies", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  savePolicyDraft: (
    id: string,
    body:
      | LimitPolicyBody
      | ({ kind: "tool_access" } & ToolAccessBody)
      | { kind: "budget"; windows: BudgetWindow[] }
      | ({ kind: "cache" } & CacheBody),
  ) =>
    request<{ policy_id: string; version: AnyPolicyVersion; warnings?: string[] }>(
      `/admin/api/policies/${encodeURIComponent(id)}/draft`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  toolAccessPolicy: (id: string) =>
    request<ToolAccessDetail>(`/admin/api/policies/${encodeURIComponent(id)}`),
  activatePolicy: (id: string, version?: number) =>
    request<{ policy_id: string; activated: AnyPolicyVersion; warnings?: string[] }>(
      `/admin/api/policies/${encodeURIComponent(id)}/activate`,
      { method: "POST", body: JSON.stringify(version == null ? {} : { version }) },
    ),
  deactivatePolicy: (id: string) =>
    request<{ policy_id: string; status: string }>(
      `/admin/api/policies/${encodeURIComponent(id)}/deactivate`,
      { method: "POST", body: "{}" },
    ),
  deletePolicy: (id: string) =>
    request<{ policy_id: string; name: string; deleted: boolean }>(
      `/admin/api/policies/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  policyImpact: (id: string, version?: number) =>
    request<PolicyImpact>(
      `/admin/api/policies/${encodeURIComponent(id)}/impact${
        version == null ? "" : `?version=${version}`
      }`,
    ),
  // "Custom amount…": find or create the content-addressed budget policy for
  // one amount and period; returns it (with `created`) to attach by name.
  customBudget: (amount: number, period: BudgetPeriod) =>
    request<LimitPolicyRecord & { created: boolean }>("/admin/api/policies/budget-custom", {
      method: "POST",
      body: JSON.stringify({ amount, period }),
    }),
  setPolicyDefaults: (defaults: LimitPolicyDefaults) =>
    request<LimitPolicyDefaults>("/admin/api/policies/defaults", {
      method: "PUT",
      body: JSON.stringify(defaults),
    }),
  setToolAccessDefault: (policy: string | null) =>
    request<{ policy: string | null }>("/admin/api/policies/tool-access-default", {
      method: "PUT",
      body: JSON.stringify({ policy }),
    }),
  // Attach (or detach with null) a tool_access policy by name. The org and
  // team ceilings need global policies:write; the user and key personal
  // attachments need team-wide users:write / keys:write with reach.
  attachToolPolicy: (
    scope: "orgs" | "teams" | "users" | "keys",
    id: string,
    policy: string | null,
  ) =>
    request<{ id: string; tool_policy: string | null }>(
      `/admin/api/${scope}/${encodeURIComponent(id)}/tool-policy`,
      { method: "PUT", body: JSON.stringify({ policy }) },
    ),
  cachePolicy: (id: string) =>
    request<CacheDetail>(`/admin/api/policies/${encodeURIComponent(id)}`),
  // Attach (or detach with null) a cache policy. Teams need policies:write
  // with reach on the team; keys need team-wide keys:write and also accept
  // CACHE_OFF.
  attachCachePolicy: (scope: "teams" | "keys", id: string, policy: string | null) =>
    request<{ id: string; cache_policy: string | null }>(
      `/admin/api/${scope}/${encodeURIComponent(id)}/cache-policy`,
      { method: "PUT", body: JSON.stringify({ policy }) },
    ),
  // Drop stored answers: a team's all, or the ones a key keeps on its own.
  purgeResponseCache: (scope: "teams" | "keys", id: string) =>
    request<{ id: string; removed: number }>(
      `/admin/api/${scope}/${encodeURIComponent(id)}/response-cache`,
      { method: "DELETE" },
    ),
  keyMcpAccess: (id: string) =>
    request<McpAccessResponse>(`/admin/api/keys/${encodeURIComponent(id)}/mcp-access`),
  skills: () => request<{ skills: SkillRow[] }>("/admin/api/skills"),
  upsertSkill: (id: string, body: UpsertSkillBody) =>
    request<SkillRow>(`/admin/api/skills/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  decideSkill: (
    id: string,
    status: SkillRow["status"],
    note?: string,
    expectedHash?: string,
  ) =>
    request<SkillRow>(`/admin/api/skills/${encodeURIComponent(id)}/decision`, {
      method: "PATCH",
      body: JSON.stringify({
        status,
        note: note || undefined,
        expected_hash: expectedHash || undefined,
      }),
    }),
  deleteSkill: (id: string) =>
    request<{ deleted: boolean; id: string }>(`/admin/api/skills/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  audit: (params: AuditListParams = {}) => {
    const q = new URLSearchParams();
    if (params.actor) q.set("actor", params.actor);
    if (params.action) q.set("action", params.action);
    if (params.outcome) q.set("outcome", params.outcome);
    if (params.target) q.set("target", params.target);
    if (params.since) q.set("since", params.since);
    if (params.until) q.set("until", params.until);
    if (params.limit != null) q.set("limit", String(params.limit));
    if (params.offset != null) q.set("offset", String(params.offset));
    const qs = q.toString();
    return request<AuditListResponse>(`/admin/api/audit${qs ? "?" + qs : ""}`);
  },
  verifyAudit: () => request<AuditVerification>("/admin/api/audit/verify"),
  deletedEntities: (params: { kind?: "key" | "team"; limit?: number; offset?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.kind) q.set("kind", params.kind);
    if (params.limit != null) q.set("limit", String(params.limit));
    if (params.offset != null) q.set("offset", String(params.offset));
    const qs = q.toString();
    return request<DeletedListResponse>(`/admin/api/audit/deleted${qs ? "?" + qs : ""}`);
  },
  usageSummary: (range: RangeParams = { window: "30d" }) =>
    request<UsageSummaryResponse>(`/admin/api/usage/summary${rangeQuery(range)}`),
  usageTimeseries: (range: RangeParams = { window: "30d" }) =>
    request<TimeseriesResponse>(`/admin/api/usage/timeseries${rangeQuery(range)}`),
  usageModels: (range: RangeParams = { window: "30d" }) =>
    request<UsageModelsResponse>(`/admin/api/usage/models${rangeQuery(range)}`),
  usageSessions: (range: RangeParams = { window: "30d" }) =>
    request<UsageSessionsResponse>(`/admin/api/usage/sessions${rangeQuery(range)}`),
  sessions: ({ window, since, until, agent, team, sort, limit, offset }: SessionListParams = {}) => {
    const extra: Record<string, string> = teamExtra(team);
    if (agent) extra.agent = agent;
    if (sort) extra.sort = sort;
    if (limit != null) extra.limit = String(limit);
    if (offset != null) extra.offset = String(offset);
    return request<SessionListResponse>(
      `/admin/api/sessions${rangeQuery({ window, since, until }, extra)}`,
    );
  },
  sessionDetail: (sessionId: string, team?: string) =>
    request<SessionDetailResponse>(
      `/admin/api/sessions/detail?${new URLSearchParams({ session_id: sessionId, ...teamExtra(team) })}`,
    ),
  sessionAgents: (range: RangeParams = { window: "30d" }, team?: string) =>
    request<AgentStatsResponse>(`/admin/api/sessions/agents${rangeQuery(range, teamExtra(team))}`),
  sessionTools: (range: RangeParams = { window: "30d" }, agent?: string, team?: string) =>
    request<ToolStatsResponse>(
      `/admin/api/sessions/tools${rangeQuery(range, {
        ...(agent ? { agent } : {}),
        limit: "200",
        ...teamExtra(team),
      })}`,
    ),
  requestLogs: ({ limit, offset, ...rest }: RequestLogParams = {}) => {
    const { window, since, until, ...filters } = rest;
    const extra: Record<string, string> = {};
    for (const [k, v] of Object.entries(filters)) if (v) extra[k] = String(v);
    if (limit != null) extra.limit = String(limit);
    if (offset != null) extra.offset = String(offset);
    return request<RequestLogListResponse>(
      `/admin/api/usage/logs${rangeQuery({ window, since, until }, extra)}`,
    );
  },
  requestLog: (requestId: string) =>
    request<RequestLogDetail>(`/admin/api/usage/logs/${encodeURIComponent(requestId)}`),
  // Browser-navigable download URL (session cookie auth; Content-Disposition
  // makes it save as a file). The export endpoint takes explicit bounds only,
  // so named windows are resolved to a since timestamp client-side.
  usageExportUrl: (range: RangeParams, format: "csv" | "jsonl"): string => {
    const q = new URLSearchParams({ format });
    let since = range.since;
    if (!since && range.window && range.window !== "all") {
      const ms: Record<string, number> = {
        "1h": 3600_000,
        "24h": 86_400_000,
        "7d": 604_800_000,
        "30d": 2_592_000_000,
      };
      const delta = ms[range.window];
      if (delta) since = new Date(Date.now() - delta).toISOString();
    }
    if (since) q.set("since", since);
    if (range.until) q.set("until", range.until);
    return `/admin/api/usage/export?${q.toString()}`;
  },
};

const SYMBOLS: Record<string, string> = {
  EUR: "€",
  USD: "$",
  GBP: "£",
  JPY: "¥",
  CHF: "CHF ",
};

export function currencySymbol(code: string): string {
  return SYMBOLS[code.toUpperCase()] ?? code + " ";
}
