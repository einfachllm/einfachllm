//! Data-plane configuration: the gateway's snapshot.
//!
//! There is one config — `config/einfachllm.yaml`. The loader parses and
//! validates it and resolves secrets; [`super::snapshot_builder`] expands
//! the aliases and derives this document from it
//! (`DpConfig::from_config`). This module validates the invariants the
//! dispatcher relies on and hands the document to the handlers. Every
//! public model name appears with its targets in config order and its alias
//! policy; `routing` runs the gateway's ordering pipeline over them.

use super::schema::MAX_DURATION_SECONDS;
use crate::region::RegionSet;
use std::collections::HashMap;

use serde::Deserialize;

/// The snapshot format this binary understands.
pub const SNAPSHOT_VERSION: u32 = 18;

/// One configured A2A agent (`A2aAgent`).
#[derive(serde::Deserialize, Debug, Clone, PartialEq)]
pub struct A2aAgent {
    pub id: String,
    /// A region of `crate::region::REGIONS`; reachable when the caller's
    /// organization has it open.
    pub region: String,
    pub base_url: String,
    #[serde(default)]
    pub card_url: Option<String>,
    /// The gateway's own bearer for this upstream — never the caller's key.
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub message_price: Option<f64>,
    #[serde(default)]
    pub limit_policy: Option<String>,
}

/// One configured MCP upstream (`McpServer`), credential included.
#[derive(serde::Deserialize, Debug, Clone, PartialEq)]
pub struct McpServer {
    pub id: String,
    /// A region of `crate::region::REGIONS`; reachable when the caller's
    /// organization has it open.
    pub region: String,
    /// `streamable_http` | `stdio`; the builder always emits it.
    #[serde(default)]
    pub transport: String,
    pub base_url: String,
    /// A static bearer, mutually exclusive with `auth`.
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub auth: Option<McpOAuth>,
    /// Server-wide tool ceiling: bare upstream names. Empty = every tool.
    /// Deprecated: the tool catalog supersedes it; still enforced.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// The status a newly discovered tool gets: `allow` | `pending`.
    /// Defaults to `allow`, which preserves today's behaviour.
    #[serde(default = "std_allow")]
    pub new_tools: String,
    /// What an approved tool's fingerprint change does: `keep` | `pending`.
    #[serde(default = "std_keep")]
    pub on_tool_change: String,
    #[serde(default)]
    pub tool_call_price: Option<f64>,
    #[serde(default)]
    pub tool_prices: HashMap<String, f64>,
    #[serde(default)]
    pub limit_policy: Option<String>,
    /// Argument rules for `tools/call`, config order kept.
    #[serde(default)]
    pub arg_rules: Vec<McpArgRule>,
    /// `transport: stdio` only: the process to run and its arguments.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// One `arg_rules` entry (`McpArgRule`), as the snapshot carries it. The
/// compiled pattern rides along: the config validator guarantees the pattern
/// compiles, so the snapshot compiles it once on first use instead of on
/// every `tools/call`.
#[derive(serde::Deserialize, Debug, Clone)]
pub struct McpArgRule {
    pub tool: String,
    pub argument: String,
    pub pattern: String,
    /// `block` | `log`.
    pub action: String,
    #[serde(skip)]
    pub compiled: std::sync::OnceLock<Result<fancy_regex::Regex, String>>,
}

impl McpArgRule {
    /// The compiled pattern, built at most once per rule per pod.
    pub(crate) fn compiled(&self) -> &Result<fancy_regex::Regex, String> {
        self.compiled
            .get_or_init(|| fancy_regex::Regex::new(&self.pattern).map_err(|err| err.to_string()))
    }
}

/// Equality for cache invalidation: what the config says, not the derived
/// compiled regex (a `Regex` cannot compare).
impl PartialEq for McpArgRule {
    fn eq(&self, other: &Self) -> bool {
        self.tool == other.tool
            && self.argument == other.argument
            && self.pattern == other.pattern
            && self.action == other.action
    }
}

impl McpServer {
    /// The price of one call to `tool` (bare name); 0.0 = free.
    pub fn tool_price(&self, tool: &str) -> f64 {
        self.tool_prices
            .get(tool)
            .copied()
            .or(self.tool_call_price)
            .unwrap_or(0.0)
    }
}

/// `McpOAuth` — OAuth 2.1 upstream auth. Under `client_credentials` the data
/// plane mints tokens itself; under `authorization_code` it reads and
/// refreshes the token an admin connected once, from `mcp_oauth_tokens`.
#[derive(serde::Deserialize, Debug, Clone, PartialEq)]
pub struct McpOAuth {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    #[serde(default)]
    pub scope: Option<String>,
    /// `client_credentials` | `authorization_code`.
    pub flow: String,
    /// `authorization_code` only: where the admin's browser is sent, and the
    /// callback URL registered with the IdP (`None` = derived from the
    /// request, a development convenience).
    #[serde(default)]
    pub authorization_url: Option<String>,
    #[serde(default)]
    pub redirect_url: Option<String>,
}

impl McpOAuth {
    pub fn delegated(&self) -> bool {
        self.flow == "authorization_code"
    }
}

/// `S3ExportConfig` / `AuditArchiveConfig` — one periodic archive. The two
/// differ only in their defaults, so one shape carries both.
#[derive(serde::Deserialize, Debug, Clone)]
pub struct S3Archive {
    pub enabled: bool,
    pub bucket: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    pub prefix: String,
    /// `jsonl` or `csv`.
    pub format: String,
    pub compress: bool,
    pub interval_seconds: f64,
    pub lag_seconds: f64,
}

fn std_true() -> bool {
    true
}

fn std_allow() -> String {
    "allow".to_owned()
}

fn std_keep() -> String {
    "keep".to_owned()
}

fn default_invite_ttl_hours() -> i64 {
    24
}

/// Wire protocol the upstream speaks, mirroring the gateway's
/// `ProviderProtocol`.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    #[serde(rename = "openai")]
    OpenAi,
    #[serde(rename = "anthropic")]
    Anthropic,
    /// Anthropic Messages inside the Bedrock Runtime envelope (SigV4, the
    /// model id in the URL, event-stream framing).
    #[serde(rename = "bedrock")]
    Bedrock,
    /// Bedrock Runtime's Converse API: one request and response shape for
    /// every model Bedrock serves (Mistral, Llama, Nova, Claude, …), with
    /// the same SigV4 signing and event-stream framing as `Bedrock`. The
    /// gateway reads its answer as Anthropic Messages after the adapter
    /// re-shapes it, so it shares that protocol's relay paths.
    #[serde(rename = "bedrock_converse")]
    BedrockConverse,
    /// Azure OpenAI's v1 API (also Microsoft Foundry): the OpenAI wire
    /// format under `/openai/v1`, authenticated with the resource's
    /// `api-key` header or a Microsoft Entra ID bearer token.
    #[serde(rename = "azure")]
    Azure,
    /// Google Vertex AI (Gemini and partner models): the OpenAI wire format
    /// under the `/openai/v1` compatibility path on the region's
    /// `aiplatform.googleapis.com` endpoint, authenticated with an OAuth2
    /// bearer minted from the provider's service-account key.
    #[serde(rename = "vertex")]
    Vertex,
}

impl Protocol {
    /// Whether the upstream speaks the OpenAI wire format (bodies, SSE
    /// chunks, usage blocks, feature endpoints): every protocol but the
    /// Anthropic Messages ones. Only URL and auth differ between these.
    pub fn openai_wire(self) -> bool {
        matches!(self, Protocol::OpenAi | Protocol::Azure | Protocol::Vertex)
    }
}

/// The alias's `routing` strategy (`RoutingStrategy`).
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    RoundRobin,
    Priority,
    Weighted,
    LeastBusy,
    Cost,
    Latency,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub provider_id: String,
    pub base_url: String,
    pub upstream_model: String,
    /// Provider region (`crate::region`): `local`, a continent or `unassigned`.
    pub region: String,
    /// Provider kind, the gateway's `ProviderType`: `local` | `cloud`; feeds
    /// `usage_logs.provider_type`, which the local-savings views filter on,
    /// and the `local_first` tiers.
    pub provider_type: String,
    pub protocol: Protocol,
    /// The provider's resolved credential; sent as a bearer token (openai) or
    /// `x-api-key` (anthropic). The caller's own bearer is never forwarded,
    /// except a Claude login to a `claude_login_passthrough` target.
    pub api_key: Option<String>,
    /// A `bedrock` / `bedrock_converse` provider's static AWS credentials (the loader requires
    /// the first three); the request is SigV4-signed with them.
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub aws_access_key_id: Option<String>,
    #[serde(default)]
    pub aws_secret_access_key: Option<String>,
    #[serde(default)]
    pub aws_session_token: Option<String>,
    /// An `azure` provider's Microsoft Entra ID service principal (the
    /// loader requires all three or none; none means `api_key`). The
    /// gateway mints and caches the bearer token with the
    /// client-credentials grant against `azure_authority_host`.
    #[serde(default)]
    pub azure_tenant_id: Option<String>,
    #[serde(default)]
    pub azure_client_id: Option<String>,
    #[serde(default)]
    pub azure_client_secret: Option<String>,
    #[serde(default)]
    pub azure_authority_host: Option<String>,
    /// A `vertex` provider's Google service-account key (the loader requires
    /// it and refuses `api_key`); the gateway mints and caches the OAuth2
    /// bearer with the JWT-bearer grant.
    #[serde(default)]
    pub google_service_account_json: Option<String>,
    /// The request goes out with the caller's own Claude login; the loader
    /// allows it on Anthropic's own host only and refuses `api_key` with it.
    #[serde(default)]
    pub claude_login_passthrough: bool,
    /// Per-1M-token prices of the model entry this target resolves to (an
    /// alias inherits its target's prices); a missing side bills 0.
    pub input_price: Option<f64>,
    pub output_price: Option<f64>,
    /// Per-token-kind prices (`cached_input_price`, `cache_write_price`,
    /// `reasoning_output_price`); `None` = the ratio / the plain side price.
    #[serde(default)]
    pub cached_input_price: Option<f64>,
    #[serde(default)]
    pub cache_write_price: Option<f64>,
    #[serde(default)]
    pub reasoning_output_price: Option<f64>,
    /// Cloud-equivalent prices for the local-savings estimate.
    pub reference_input_price: Option<f64>,
    pub reference_output_price: Option<f64>,
    /// Effective cached-token billing ratio (provider override or the
    /// gateway-wide `settings.cache_ratio`).
    pub cache_ratio: f64,
    /// Client params removed before dispatch, then params forced over the
    /// body (`_apply_route_params`): a key in both is forced, not removed.
    pub parameter_drop: Vec<String>,
    pub parameter_override: serde_json::Map<String, serde_json::Value>,
    /// Relative share under `routing: weighted` (1 elsewhere).
    pub weight: u32,
    /// The provider's fail-fast concurrency cap (`max_concurrency`).
    pub max_concurrency: Option<u32>,
    /// Per-provider bounds on the wait for response headers and on each
    /// body read; `None` = the gateway-wide setting / the shared client.
    pub first_byte_timeout_secs: Option<f64>,
    pub read_timeout_secs: Option<f64>,
    /// Time-to-first-byte above which the provider is demoted
    /// (`degraded_after_seconds`); `None` = never demoted on latency.
    pub degraded_after_secs: Option<f64>,
    /// The model entry's context window (tokens); `None` = unknown, never
    /// ruled out.
    pub context_length: Option<u64>,
    /// The model entry's completion ceiling (tokens), catalog metadata only.
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    /// Declared features (`schema::CAPABILITIES`); empty = undeclared, never
    /// demoted.
    pub capabilities: Vec<String>,
}

impl Target {
    /// The price rule this target settles under.
    pub fn prices(&self) -> crate::metering::Prices {
        crate::metering::Prices {
            input: self.input_price,
            output: self.output_price,
            cache_ratio: self.cache_ratio,
            cached_input: self.cached_input_price,
            cache_write: self.cache_write_price,
            reasoning_output: self.reasoning_output_price,
        }
    }
}

/// A wildcard entry: only on a provider that forwards the caller's own Claude
/// login (the loader refuses it elsewhere in that shape), so a `*` in any
/// other model name stays the literal it always was.
fn is_wildcard(name: &str, cfg: &ModelCfg) -> bool {
    cfg.direct && name.ends_with('*') && cfg.targets.iter().all(|t| t.claude_login_passthrough)
}

/// What a wildcard may match: a model id as Anthropic writes them. The name
/// goes into the usage row as the upstream model, so it stays short and plain.
fn is_plain_model_id(name: &str) -> bool {
    name.len() <= 100
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ModelCfg {
    /// A directly named model (not an alias); the admin provider catalog
    /// lists only these.
    #[serde(default)]
    pub direct: bool,
    /// The entry's catalog note (`description`), shown on its model card.
    #[serde(default)]
    pub description: Option<String>,
    /// `policy.fallback`: walk every eligible target, or serve the first
    /// eligible one only.
    pub fallback: bool,
    pub strategy: Strategy,
    /// `policy.local_first`: local providers lead, cloud is overflow.
    pub local_first: bool,
    /// `policy.session_affinity`: the session header picks the leader.
    pub session_affinity: bool,
    /// Targets in config order.
    pub targets: Vec<Target>,
}

/// One configured provider, as `/admin/api/providers` lists it (`ProviderOut`).
/// The admin catalog reports only whether a credential is configured; the
/// resolved credential itself is here for the gateway's own probes (health,
/// model discovery), the same way the targets carry it for dispatch.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ProviderCfg {
    pub id: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    pub region: String,
    pub protocol: Protocol,
    pub base_url: String,
    pub has_api_key: bool,
    #[serde(default)]
    pub api_key: Option<String>,
    pub max_concurrency: Option<u32>,
    /// An `azure` provider's Entra ID principal, as on its targets: the
    /// probe and the model list authenticate the way dispatch does.
    #[serde(default)]
    pub azure_tenant_id: Option<String>,
    #[serde(default)]
    pub azure_client_id: Option<String>,
    #[serde(default)]
    pub azure_client_secret: Option<String>,
    #[serde(default)]
    pub azure_authority_host: Option<String>,
    /// A `vertex` provider's Google service-account key, as on its targets:
    /// the probe and the model list authenticate the way dispatch does.
    #[serde(default)]
    pub google_service_account_json: Option<String>,
    /// As on its targets: there is no credential here to probe with.
    #[serde(default)]
    pub claude_login_passthrough: bool,
}

/// A trusted issuer of humans' tokens for delegation: the workload issuer's
/// fields (the key-set store reads them) plus the claim naming the human.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct DelegationIssuerSnapshot {
    #[serde(flatten)]
    pub issuer: WorkloadIssuerSnapshot,
    pub user_claim: String,
}

fn default_delegation_header() -> String {
    crate::config::schema::DEFAULT_DELEGATION_HEADER.to_owned()
}

fn default_chain_header() -> String {
    crate::config::schema::DEFAULT_CHAIN_HEADER.to_owned()
}

fn default_chain_max_depth() -> i64 {
    crate::config::schema::DEFAULT_CHAIN_MAX_DEPTH
}

fn default_chain_max_lifetime_seconds() -> i64 {
    crate::config::schema::DEFAULT_CHAIN_MAX_LIFETIME_SECONDS
}

/// A trusted issuer of workload tokens (`access.workload_identity.issuers`),
/// as the verifier reads it (`crate::workload`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct WorkloadIssuerSnapshot {
    pub id: String,
    pub issuer: String,
    pub audience: String,
    #[serde(default)]
    pub discovery: bool,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    pub algorithms: Vec<String>,
    pub max_token_lifetime_seconds: i64,
}

/// The SSO block: the admin surface serves the OIDC flow from these values,
/// never from client input. `None` = SSO off.
///
/// Group → team mappings are deliberately absent: they are tenancy records
/// (`core::sso_groups`), read from the database on every login and SCIM call.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SsoSnapshot {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default = "default_email_claim")]
    pub email_claim: String,
    #[serde(default = "default_sso_role")]
    pub default_role: String,
    /// `access.sso.require_email_verified`: when the username claim is
    /// `email`, the ID token's `email_verified` must be `true`. Defaults to
    /// `true`, so a snapshot from an older gateway (which does not emit the
    /// field) keeps the fail-closed behaviour.
    #[serde(default = "std_true")]
    pub require_email_verified: bool,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct OAuthSnapshot {
    #[serde(default)]
    pub enabled: bool,
    pub issuer: Option<String>,
    #[serde(default = "default_oauth_access_token_ttl")]
    pub access_token_ttl_seconds: i64,
    #[serde(default = "default_oauth_refresh_token_ttl")]
    pub refresh_token_ttl_seconds: i64,
    #[serde(default = "default_oauth_device_code_ttl")]
    pub device_code_ttl_seconds: i64,
    #[serde(default = "std_true")]
    pub allow_dynamic_registration: bool,
}

impl OAuthSnapshot {
    /// Resolve the gateway's public issuer URL from explicit config or the
    /// origin of `sso.redirect_url` — never from client-controlled `Host`
    /// headers. Either must be `https` (plain `http` only on loopback, for
    /// local development): token and refresh secrets are posted to the
    /// endpoints derived from it. `None` keeps OAuth closed.
    pub fn effective_issuer(&self, sso: Option<&SsoSnapshot>) -> Option<String> {
        if let Some(iss) = self.issuer.as_deref() {
            let trimmed = iss.trim_end_matches('/');
            if !trimmed.is_empty() {
                return crate::oauth::is_secure_or_loopback(trimmed).then(|| trimmed.to_owned());
            }
        }
        let redirect = sso?.redirect_url.as_deref()?;
        let parsed = url::Url::parse(redirect).ok()?;
        let origin = parsed.origin().ascii_serialization();
        (origin != "null" && crate::oauth::is_secure_or_loopback(&origin)).then_some(origin)
    }
}

fn default_oauth_access_token_ttl() -> i64 {
    86_400
}

fn default_oauth_refresh_token_ttl() -> i64 {
    2_592_000
}

fn default_oauth_device_code_ttl() -> i64 {
    600
}

fn default_username_claim() -> String {
    "upn".to_owned()
}

fn default_groups_claim() -> String {
    "groups".to_owned()
}

fn default_email_claim() -> String {
    "email".to_owned()
}

fn default_budget_spend_cache_ttl() -> f64 {
    5.0
}

fn default_responses_state_ttl() -> i64 {
    86_400
}

fn default_redis_timeout() -> f64 {
    0.25
}

fn default_cooldown_sync() -> f64 {
    1.0
}

fn default_sso_role() -> String {
    "member".to_owned()
}

/// An id with its region, as the MCP and A2A pickers render it.
#[derive(Deserialize, Clone, Debug, serde::Serialize)]
pub struct CatalogId {
    pub id: String,
    pub region: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct DpConfig {
    pub version: u32,
    /// Content hash the gateway computes; equal hashes mean nothing changed.
    pub config_hash: String,
    /// `DATABASE_URL` as configured; see `sqlx_database_url`.
    pub database_url: String,
    /// Breaker: consecutive failed dispatches before a target is skipped for
    /// `circuit_breaker_cooldown_secs` (`settings.circuit_breaker_*`), or —
    /// with `circuit_breaker_error_ratio` > 0 — that share of failures over
    /// the last `circuit_breaker_window_secs`.
    pub circuit_breaker_failures: u32,
    pub circuit_breaker_cooldown_secs: f64,
    pub circuit_breaker_error_ratio: f64,
    pub circuit_breaker_window_secs: f64,
    /// Ceiling on a 429 park (`settings.provider_cooldown_seconds`).
    pub provider_cooldown_secs: f64,
    pub retries_per_target: u32,
    pub retry_backoff_base_secs: f64,
    pub request_deadline_secs: Option<f64>,
    /// Gateway-wide bound on the wait for response headers (a provider's own
    /// `first_byte_timeout_secs` overrides it).
    pub first_byte_timeout_secs: Option<f64>,
    pub max_request_body_bytes: usize,
    /// Completion ceiling assumed when a request sets none (worst-case
    /// estimates for budget holds).
    pub tpm_default_max_completion_tokens: u64,
    /// How long a budget hold survives unsettled (`budget_hold_seconds`);
    /// 0 disables holds.
    pub budget_hold_secs: f64,
    /// The regions open to an organization that carries no list of its own
    /// (`settings.open_regions`).
    pub open_regions: Vec<String>,
    pub key_cache_ttl_secs: f64,
    /// How long a resolved admin principal (user or master revocation
    /// instant) is cached per pod (`settings.admin_principal_cache_ttl_seconds`);
    /// 0 disables the cache.
    pub admin_principal_cache_ttl_secs: f64,
    /// How long a budget scope's DB spend reading is cached per pod
    /// (`settings.budget_spend_cache_ttl_seconds`); 0 disables the TTL cache.
    #[serde(default = "default_budget_spend_cache_ttl")]
    pub budget_spend_cache_ttl_secs: f64,
    /// Shared rate-limit buckets: with a URL set every limiter meters through
    /// Redis, so a configured limit means one number across every replica —
    /// including during a rolling upgrade. Unset =
    /// per-pod buckets, and the ceiling scales with the pod count.
    #[serde(default)]
    pub rate_limit_redis_url: Option<String>,
    #[serde(default = "default_redis_timeout")]
    pub rate_limit_redis_timeout_secs: f64,
    /// How often a pod pulls peer-discovered provider cooldowns.
    #[serde(default = "default_cooldown_sync")]
    pub provider_cooldown_sync_secs: f64,
    /// Background provider probes (`settings.health_check_interval_seconds`):
    /// every pod probes each provider with its credential on this interval
    /// and skips one that fails until a probe passes again. `None` = off,
    /// health is learned from traffic alone.
    #[serde(default)]
    pub health_check_interval_secs: Option<f64>,
    /// `settings.upstream_model_check` is `warn`: log when a response names
    /// a different model than the one dispatched.
    pub upstream_model_check: bool,
    /// Attribution header names (`settings.*_header`), log tags only.
    pub end_user_header: String,
    pub agent_header: String,
    pub session_header: String,
    /// Configured access-group names: a team-entitlement entry naming one is
    /// expanded by the gateway, and a group name shadows a same-named model.
    pub access_groups: Vec<String>,
    /// Each access group's member models (`ModelMapping.access_groups`,
    /// inverted): a team entitlement naming a group expands to these, as the
    /// gateway's `TenancyService._expand` did.
    #[serde(default)]
    pub access_group_members: std::collections::BTreeMap<String, Vec<String>>,
    /// `governance.model_rate_limits`: the global per-model ceilings, keyed by
    /// the public model or alias name as dispatched.
    /// What the admin catalog reads render (`/admin/api/mcp-catalog`,
    /// `/a2a-catalog`, `/model-catalog`) — a different projection of the same
    /// YAML than the routing targets, carried explicitly rather than
    /// reconstructed.
    #[serde(default)]
    pub mcp_catalog: Vec<CatalogId>,
    #[serde(default)]
    pub a2a_catalog: Vec<CatalogId>,
    #[serde(default)]
    pub model_catalog: Vec<serde_json::Value>,
    /// `/admin/api/mcp-servers`: the operator view of `mcp.servers` — the
    /// auth *mode* and pricing, never a credential. Rendered whole, so it
    /// travels as records rather than being rebuilt from `mcp_servers`.
    #[serde(default)]
    pub mcp_server_detail: Vec<serde_json::Value>,
    /// Every policy name, active or not, sorted: the set references are
    /// validated against. A name absent from `limit_policies` has no active
    /// version and enforces nothing.
    #[serde(default)]
    pub limit_policy_order: Vec<String>,
    /// `governance.guardrails.default`: the policy a team without its own
    /// attachment inherits. `None` = no gateway-wide default.
    #[serde(default)]
    pub default_guardrail_policy: Option<String>,
    /// Every named policy, compiled for this binary's matchers.
    #[serde(default)]
    pub guardrail_runtime:
        std::collections::BTreeMap<String, crate::guardrails::pipeline::PolicySnapshot>,
    /// `governance.defaults`: the policy a NULL key or member attachment
    /// inherits (`unlimited` opts out). A name here always resolves — the
    /// schema rejects a default that is not a defined policy.
    /// `audit.expose_content_in_admin`: whether the request-log detail view
    /// may return captured prompt/response inline. The other half of the gate
    /// — org-wide `audit:read` — is per principal, not config.
    #[serde(default)]
    pub expose_content_in_admin: bool,
    /// `audit.redact_patterns`: applied to a captured prompt and response
    /// before storage. Compiled once when the sink starts, like the
    /// gateway's callback — a reload does not rebuild them there either.
    #[serde(default)]
    pub redact_patterns: Vec<String>,
    /// `observability.inference_audit.enabled`. Accepted but inert: the
    /// content sink always runs (docs/configuration.md).
    #[serde(default)]
    pub inference_audit_enabled: bool,
    /// Retention windows in days; `None` = keep forever. The audit one
    /// is additionally capped by the archive watermark when
    /// `audit_archive_enabled`, so no row is purged before it is shipped.
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
    #[serde(default)]
    pub inference_retention_days: Option<i64>,
    #[serde(default)]
    pub usage_retention_days: Option<i64>,
    /// `observability.server_timing`: answer a `Server-Timing` header on
    /// successful `/v1` responses. Read at boot, like the exporters.
    #[serde(default)]
    pub server_timing: bool,
    #[serde(default)]
    pub audit_archive_enabled: bool,
    /// The two periodic S3 archives, `None` when unconfigured. The
    /// credentials ride resolved, like the provider api_keys — the document
    /// is served only to the master key.
    #[serde(default)]
    pub s3_export: Option<S3Archive>,
    #[serde(default)]
    pub audit_archive: Option<S3Archive>,
    /// Budget threshold alerts. The dedup claim lives in `alert_states`, so
    /// every pod together fires exactly once.
    #[serde(default)]
    pub alerts: Option<crate::alerts::AlertsConfig>,
    /// `audit.syslog` / `audit.http`: every audit row is mirrored to
    /// these as well as stored.
    #[serde(default)]
    pub siem: crate::siem::SiemConfig,
    /// `observability.exporters.otel`: the OTLP push exporter. The
    /// Prometheus families this binary renders are unaffected — a deployment
    /// can run both.
    #[serde(default)]
    pub otel: Option<serde_json::Value>,
    /// `observability.exporters.langfuse`. Content-free by default — the
    /// body carries identifiers and counts, never a prompt — which is what
    /// lets an EU deployment use it at all. Content is attached only when
    /// all three switches are on for a request: capture (`audit_content`),
    /// the deployment's `include_content` (read live, so a reload flips it),
    /// and the team's `allow_content_export_langfuse` grant — see
    /// docs/observability.md, "Prompt/response content: three switches".
    #[serde(default)]
    pub langfuse: Option<crate::langfuse::LangfuseConfig>,
    #[serde(default)]
    pub default_limit_policy_member: Option<String>,
    /// The `budget` policy a team member inherits when the team names no
    /// `member_budget_policy` (`unlimited` there opts out).
    #[serde(default)]
    pub default_budget_policy_member: Option<String>,
    /// The policies with an active version, by name: what is enforced. The
    /// database records are folded into the config before the snapshot is
    /// built ([`crate::policy::overlay`]), so `config_hash` covers them and a
    /// policy-only change swaps the snapshot.
    #[serde(default)]
    pub limit_policies: std::collections::HashMap<String, crate::limits::scoped::LimitPolicy>,
    /// Which model and provider attaches which policy, by config name — the
    /// model and provider scopes of the conjunction.
    #[serde(default)]
    pub model_limit_policies: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub provider_limit_policies: std::collections::HashMap<String, String>,
    /// The active `budget` policies, by name: the money windows each attached
    /// entity enforces. A budget policy is a template — every entity naming it
    /// gets its own windows, so two teams sharing one spend independently.
    #[serde(default)]
    pub budget_policies: std::collections::HashMap<String, crate::policy::budget::BudgetBody>,
    /// Every budget-policy name, active or not: the set `budget_policy`
    /// references are validated against.
    #[serde(default)]
    pub budget_policy_order: Vec<String>,
    /// The active `cache` policies, by name (`crate::response_cache`), and
    /// every cache-policy name, active or not: the set a `cache_policy`
    /// attachment is validated against.
    #[serde(default)]
    pub cache_policies: std::collections::HashMap<String, crate::policy::cache::CacheBody>,
    #[serde(default)]
    pub cache_policy_order: Vec<String>,
    /// The model/alias and provider scopes of the budget conjunction.
    #[serde(default)]
    pub model_budget_policies: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub provider_budget_policies: std::collections::HashMap<String, String>,
    /// The active `tool_access` policies, by name: the validated pattern
    /// lists the MCP gate evaluates (fnmatch per call). Folded in from the
    /// database records like `limit_policies`, so `config_hash` covers them.
    #[serde(default)]
    pub tool_access_policies:
        std::collections::HashMap<String, crate::policy::tool_access::ToolAccessBody>,
    /// Every tool-access policy name, active or not: the set `tool_policy`
    /// references are validated against.
    #[serde(default)]
    pub tool_policy_order: Vec<String>,
    /// The `tool_access` scope default: the policy a caller without a key or
    /// user attachment inherits.
    #[serde(default)]
    pub default_tool_access_policy: Option<String>,
    #[serde(default)]
    pub guardrail_policies: Vec<String>,
    /// Configured MCP server ids (`mcp.servers`) and A2A agent ids
    /// (`a2a.agents`): a key's allowlists name them.
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub a2a_agents: Vec<String>,
    /// The MCP registry itself: the data plane serves `/mcp`, so it
    /// needs the upstreams whole, credential included. A delegated
    /// upstream's token is not here — it rotates, so it lives in Postgres.
    #[serde(default)]
    pub mcp_registry: Vec<McpServer>,
    /// `mcp_tools_list_ttl_seconds`: how long a pod may reuse one upstream's
    /// `tools/list`. 0 disables the cache.
    #[serde(default)]
    pub mcp_tools_list_ttl_secs: f64,
    /// The A2A registry itself: the data plane serves `/a2a/*`, so it
    /// needs the upstreams whole, credential included — the same terms the
    /// provider api_keys travel on.
    #[serde(default)]
    pub a2a_registry: Vec<A2aAgent>,
    /// `a2a_card_ttl_seconds` / `a2a_public_base_url`.
    #[serde(default)]
    pub a2a_card_ttl_secs: f64,
    #[serde(default)]
    pub a2a_public_base_url: Option<String>,
    /// `settings.custom_roles`: role name → `{permission: scope}` grants, an
    /// input of admin principal resolution ([`crate::rbac`]). The loader
    /// validates it; principal resolution compiles it through the same rules.
    /// Deserialized as an ordered object (`preserve_order`): the grants are
    /// converted to [`crate::rbac::CustomRoles`] at the consumers.
    #[serde(default)]
    pub custom_roles: serde_json::Map<String, serde_json::Value>,
    /// The SCIM static bearer token (`settings.scim`), present only when SCIM
    /// is enabled and configured; `None` means `/scim/v2` answers 404.
    #[serde(default)]
    pub scim_token: Option<String>,
    /// `settings.observability.exporters.prometheus.enabled`: whether
    /// `GET /metrics` serves at all. `false` means the endpoint answers 404,
    /// as it did while the route only existed for an enabled exporter.
    /// Defaults to false, so a snapshot predating the field does not serve.
    #[serde(default)]
    pub prometheus_enabled: bool,
    /// The Prometheus scrape token
    /// (`settings.observability.exporters.prometheus`), present only when the
    /// exporter is enabled and configured; `None` means unconfigured, which
    /// fails closed while `prometheus_require_auth` holds.
    #[serde(default)]
    pub prometheus_token: Option<String>,
    /// `settings.observability.exporters.prometheus.require_auth`: whether
    /// `GET /metrics` needs `Authorization: Bearer <token>`. `false` leaves
    /// the endpoint open for scrapers that send no auth (internal network
    /// only). Defaults to true, so snapshots predating the flag stay closed.
    #[serde(default = "std_true")]
    pub prometheus_require_auth: bool,
    /// Admin-surface display metadata (`/admin/api/meta`).
    #[serde(default)]
    pub gateway_version: String,
    #[serde(default)]
    pub currency: String,
    #[serde(default)]
    pub max_key_lifetime_days: Option<i64>,
    /// Trusted issuers of workload tokens (`crate::workload`).
    #[serde(default)]
    pub workload_issuers: Vec<WorkloadIssuerSnapshot>,
    /// Stage B: the header that carries a human's token
    /// (`docs/delegation.md`).
    #[serde(default = "default_delegation_header")]
    pub delegation_header: String,
    /// Trusted issuers of humans' tokens, with the claim naming the human.
    #[serde(default)]
    pub delegation_issuers: Vec<DelegationIssuerSnapshot>,
    /// Stage C: the header carrying a chain handle, the deepest chain and a
    /// node's longest life (`docs/agent-chains.md`).
    #[serde(default = "default_chain_header")]
    pub chain_header: String,
    #[serde(default = "default_chain_max_depth")]
    pub chain_max_depth: i64,
    #[serde(default = "default_chain_max_lifetime_seconds")]
    pub chain_max_lifetime_seconds: i64,
    /// The Config page's effective value for `access.login.session_cookie_secure`
    /// (`/admin/api/config/values`) — the one editable setting no other
    /// snapshot field carries.
    #[serde(default = "std_true")]
    pub session_cookie_secure: bool,
    /// Whether the admin UI accepts the shared master key
    /// (`access.login.master_key`) as a login method.
    #[serde(default = "std_true")]
    pub master_key_login: bool,
    /// `access.login.password`: username + password, passkeys and invite
    /// links. Read live, so a reload switches it.
    #[serde(default = "std_true")]
    pub password_login: bool,
    /// `access.login.model_catalog`: the login page lists the served models
    /// (`GET /admin/public/models`). Read live, so a reload switches it.
    #[serde(default)]
    pub login_model_catalog: bool,
    /// `access.login.show_providers`: the public catalog also names the
    /// provider ids behind each model. Read live, like the catalog itself.
    #[serde(default)]
    pub login_show_providers: bool,
    /// `access.admin_ui.hidden_pages`: admin-UI pages left out of every
    /// session's navigation. Read live, so a reload switches it.
    #[serde(default)]
    pub admin_hidden_pages: Vec<String>,
    /// Gateway-side response state for translated `/v1/responses` targets.
    #[serde(default)]
    pub responses_state_enabled: bool,
    #[serde(default = "default_responses_state_ttl")]
    pub responses_state_ttl_secs: i64,
    /// Whether an SSO block is configured (`settings.sso is not None`): the
    /// session's `sso` flag needs this plus an IdP-sourced user row.
    #[serde(default)]
    pub sso_configured: bool,
    /// The SSO block itself: issuer, client, claims and group
    /// mappings the OIDC handlers serve from. `None` = SSO off.
    #[serde(default)]
    pub sso: Option<SsoSnapshot>,
    /// Developer SSO Device Flow & client-facing MCP OAuth 2.1 settings.
    #[serde(default)]
    pub oauth: Option<OAuthSnapshot>,
    /// Whether passkey ceremonies are configured (`settings.webauthn_rp_id`
    /// and `settings.webauthn_origin` both set): the security status reports
    /// it as `webauthn_available`.
    #[serde(default)]
    pub webauthn_available: bool,
    /// The passkey relying-party identity (`settings.webauthn_rp_id` /
    /// `settings.webauthn_origin`): the admin surface verifies WebAuthn
    /// origins and rpIdHashes against these, never request headers. `None` =
    /// unconfigured, answered 503 like the gateway.
    #[serde(default)]
    pub webauthn_rp_id: Option<String>,
    #[serde(default)]
    pub webauthn_origin: Option<String>,
    /// The shared SMTP relay (`settings.smtp`): invite emails read it live
    /// from the snapshot, so a reload switches it. `None` = no email.
    #[serde(default)]
    pub smtp: Option<crate::mail::SmtpConfig>,
    /// `access.invites.ttl_hours`: how long a new invite link is valid.
    #[serde(default = "default_invite_ttl_hours")]
    pub invite_ttl_hours: i64,
    /// `access.invites.base_url`: the public origin invite links point at.
    /// Operator config, never the request's Host; `None` = no invite links.
    #[serde(default)]
    pub invite_base_url: Option<String>,
    /// The configured provider catalog in config order, as the admin read
    /// surface returns it. Carried whole rather than derived from the models'
    /// targets: a provider no model routes to is still configured.
    #[serde(default)]
    pub providers: Vec<ProviderCfg>,
    /// Config order of the direct models, which the admin read surface
    /// preserves (the `models` map cannot).
    #[serde(default)]
    pub model_order: Vec<String>,
    /// Config order of every catalog name — direct models then aliases —
    /// which `/v1/models` preserves (the gateway's `_catalog`; `model_order`
    /// covers the direct models only).
    #[serde(default)]
    pub catalog_order: Vec<String>,
    pub models: HashMap<String, ModelCfg>,
}

impl DpConfig {
    /// What `model` resolves to, as far as configuration and the caller can
    /// change which target answers or what it is sent: the selection policy
    /// (`fallback`, `strategy`, `local_first`, `session_affinity`), every
    /// target's provider, endpoint,
    /// region and kind, upstream model, protocol, parameter rewrites and the
    /// inputs its selection reads (weight, prices for `routing: cost`,
    /// context window, capabilities, Bedrock region), in config order, and
    /// the regions open to the caller. The response cache keys on it, so a
    /// published routing change, or a key that may reach other targets,
    /// never replays an answer another target produced. Credentials and
    /// timeouts are left out; live signals (health, latency, load,
    /// round-robin position) are not configuration and cannot be. An unknown
    /// model has an empty fingerprint.
    /// The model entry that serves `requested`: the entry of that name, else
    /// the longest wildcard (`claude-*`) it falls under, else the name
    /// itself, which no entry then serves. Access, limits, budgets and usage
    /// all go by the entry, so a wildcard is granted and counted as one model
    /// and a client cannot invent names to be counted under.
    pub fn entry_name<'a>(&'a self, requested: &'a str) -> &'a str {
        if self.models.contains_key(requested) || !is_plain_model_id(requested) {
            return requested;
        }
        self.models
            .iter()
            .filter(|(name, cfg)| {
                is_wildcard(name, cfg)
                    && requested
                        .strip_prefix(name.trim_end_matches('*'))
                        .is_some_and(|rest| !rest.is_empty())
            })
            .map(|(name, _)| name.as_str())
            .max_by_key(|name| name.len())
            .unwrap_or(requested)
    }

    /// The configuration `requested` is dispatched with: its entry's, where a
    /// wildcard's target asks the upstream for the requested model. `None`
    /// for an unknown name and for the wildcard itself, which is no model.
    pub fn serving(&self, requested: &str) -> Option<std::borrow::Cow<'_, ModelCfg>> {
        let entry = self.entry_name(requested);
        let cfg = self.models.get(entry)?;
        if !is_wildcard(entry, cfg) {
            return Some(std::borrow::Cow::Borrowed(cfg));
        }
        if entry == requested {
            return None;
        }
        let mut cfg = cfg.clone();
        for target in &mut cfg.targets {
            target.upstream_model = requested.to_owned();
        }
        Some(std::borrow::Cow::Owned(cfg))
    }

    pub fn route_fingerprint(&self, model: &str, caller_regions: RegionSet) -> String {
        use sha2::{Digest, Sha256};
        let Some(cfg) = self.models.get(model) else {
            return String::new();
        };
        let mut hasher = Sha256::new();
        let mut part = |value: serde_json::Value| {
            let bytes = value.to_string();
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes.as_bytes());
        };
        part(serde_json::json!([
            cfg.fallback,
            format!("{:?}", cfg.strategy),
            cfg.local_first,
            cfg.session_affinity,
            caller_regions.names(),
        ]));
        for target in &cfg.targets {
            part(serde_json::json!([
                target.provider_id,
                target.base_url,
                target.region,
                target.provider_type,
                target.upstream_model,
                format!("{:?}", target.protocol),
                target.parameter_drop,
                target.parameter_override,
                target.weight,
                target.input_price,
                target.output_price,
                target.context_length,
                target.capabilities,
                target.aws_region,
                target.claude_login_passthrough,
            ]));
        }
        hex::encode(hasher.finalize())
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let config: DpConfig =
            serde_json::from_str(text).map_err(|e| format!("cannot parse snapshot: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// Build the snapshot from a loaded config: the same document the
    /// gateway's `build_snapshot` produced, so `config_hash` and every field
    /// are what a fetch would have returned. `database_url` is the
    /// URL the deployment configures (`DATABASE_URL`).
    pub fn from_config(config: &super::schema::Config, database_url: &str) -> Result<Self, String> {
        let document = super::snapshot_builder::build_snapshot(config, database_url);
        let config: DpConfig = serde_json::from_value(document)
            .map_err(|e| format!("cannot parse the built snapshot: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// The deployment's default region set, read per request so a published
    /// settings change applies at once. An unknown name opens nothing.
    pub fn open_region_set(&self) -> RegionSet {
        RegionSet::parse(&self.open_regions).unwrap_or(RegionSet::EMPTY)
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != SNAPSHOT_VERSION {
            return Err(format!(
                "snapshot version {} is not the supported {SNAPSHOT_VERSION}",
                self.version
            ));
        }
        if self.max_request_body_bytes == 0 {
            return Err("max_request_body_bytes must be positive".to_owned());
        }
        if self.responses_state_ttl_secs <= 0 {
            return Err("responses_state_ttl_secs must be positive".to_owned());
        }
        for (secs, name) in [
            (
                self.circuit_breaker_cooldown_secs,
                "circuit_breaker_cooldown_secs",
            ),
            (self.provider_cooldown_secs, "provider_cooldown_secs"),
            (self.retry_backoff_base_secs, "retry_backoff_base_secs"),
            (self.key_cache_ttl_secs, "key_cache_ttl_secs"),
            (
                self.admin_principal_cache_ttl_secs,
                "admin_principal_cache_ttl_secs",
            ),
            (
                self.budget_spend_cache_ttl_secs,
                "budget_spend_cache_ttl_secs",
            ),
            (self.budget_hold_secs, "budget_hold_secs"),
            (
                self.circuit_breaker_error_ratio,
                "circuit_breaker_error_ratio",
            ),
        ] {
            if !secs.is_finite() || secs < 0.0 {
                return Err(format!("{name} must be a non-negative number"));
            }
        }
        if std::time::Duration::try_from_secs_f64(self.budget_spend_cache_ttl_secs).is_err()
            || self.budget_spend_cache_ttl_secs > 31_536_000.0
        {
            return Err(
                "budget_spend_cache_ttl_secs must be within 0..=31536000 seconds".to_owned(),
            );
        }
        if self.circuit_breaker_error_ratio > 1.0 {
            return Err("circuit_breaker_error_ratio must be within 0..=1".to_owned());
        }
        for (secs, name) in [
            (
                Some(self.circuit_breaker_window_secs),
                "circuit_breaker_window_secs",
            ),
            (self.request_deadline_secs, "request_deadline_secs"),
            (self.first_byte_timeout_secs, "first_byte_timeout_secs"),
        ] {
            if secs.is_some_and(|d| !d.is_finite() || d <= 0.0) {
                return Err(format!("{name} must be positive"));
            }
        }
        // Finite is not enough: each of these becomes a `Duration` (on the
        // request path, or at boot), which panics past ~1.8e19 seconds.
        for (secs, name) in [
            (
                Some(self.circuit_breaker_cooldown_secs),
                "circuit_breaker_cooldown_secs",
            ),
            (
                Some(self.circuit_breaker_window_secs),
                "circuit_breaker_window_secs",
            ),
            (Some(self.provider_cooldown_secs), "provider_cooldown_secs"),
            (Some(self.key_cache_ttl_secs), "key_cache_ttl_secs"),
            (
                Some(self.admin_principal_cache_ttl_secs),
                "admin_principal_cache_ttl_secs",
            ),
            (self.request_deadline_secs, "request_deadline_secs"),
            (self.first_byte_timeout_secs, "first_byte_timeout_secs"),
        ] {
            check_duration_ceiling(secs, name)?;
        }
        for (model, cfg) in &self.models {
            if cfg.targets.is_empty() {
                return Err(format!("model {model:?} has no targets"));
            }
            for target in &cfg.targets {
                validate_target(model, target)?;
            }
        }
        Ok(())
    }
}

/// Refuse a seconds value past [`MAX_DURATION_SECONDS`]: the schema's
/// ceiling, re-checked here for a snapshot that did not come through it.
fn check_duration_ceiling(secs: Option<f64>, name: &str) -> Result<(), String> {
    if secs.is_some_and(|d| d > MAX_DURATION_SECONDS) {
        return Err(format!(
            "{name} must be at most {MAX_DURATION_SECONDS} seconds"
        ));
    }
    Ok(())
}

fn validate_target(model: &str, target: &Target) -> Result<(), String> {
    if !crate::region::REGIONS.contains(&target.region.as_str()) {
        return Err(format!(
            "model {model:?} target {:?} has region {:?}, want one of {}",
            target.provider_id,
            target.region,
            crate::region::REGIONS.join("|")
        ));
    }
    if !matches!(target.provider_type.as_str(), "local" | "cloud") {
        return Err(format!(
            "model {model:?} target {:?} has provider_type {:?}, want local|cloud",
            target.provider_id, target.provider_type
        ));
    }
    for (side, price) in [
        ("input", target.input_price),
        ("output", target.output_price),
        ("cached_input", target.cached_input_price),
        ("cache_write", target.cache_write_price),
        ("reasoning_output", target.reasoning_output_price),
        ("reference input", target.reference_input_price),
        ("reference output", target.reference_output_price),
    ] {
        if price.is_some_and(|p| !p.is_finite() || p < 0.0) {
            return Err(format!("model {model:?} has a negative {side}_price"));
        }
    }
    if !target.cache_ratio.is_finite() || !(0.0..=1.0).contains(&target.cache_ratio) {
        return Err(format!("model {model:?} cache_ratio must be within 0..=1"));
    }
    if target.weight == 0 {
        return Err(format!("model {model:?} target weight must be at least 1"));
    }
    for (secs, name) in [
        (target.first_byte_timeout_secs, "first_byte_timeout_secs"),
        (target.read_timeout_secs, "read_timeout_secs"),
        (target.degraded_after_secs, "degraded_after_secs"),
    ] {
        if secs.is_some_and(|d| !d.is_finite() || d <= 0.0) {
            return Err(format!("model {model:?} target {name} must be positive"));
        }
    }
    for (secs, name) in [
        (target.first_byte_timeout_secs, "first_byte_timeout_secs"),
        (target.read_timeout_secs, "read_timeout_secs"),
    ] {
        check_duration_ceiling(secs, &format!("model {model:?} target {name}"))?;
    }
    if target.max_concurrency == Some(0) {
        return Err(format!(
            "model {model:?} target max_concurrency must be at least 1"
        ));
    }
    Ok(())
}

/// Normalize a target's base URL (no trailing slash) once at lookup time.
pub fn base_url(target: &Target) -> &str {
    target.base_url.trim_end_matches('/')
}

/// `DATABASE_URL` as sqlx reads it: `postgres://` or `postgresql://` for
/// Postgres, `sqlite://<path>` for SQLite — `sqlite://./x.db` is relative to
/// the working directory, `sqlite:///var/lib/x.db` absolute. The driver-suffixed
/// forms (`postgresql+asyncpg://`, `sqlite+aiosqlite://`, …) are refused with
/// the replacement named. Errors never echo the URL: it carries the password.
pub fn sqlx_database_url(url: &str) -> Result<String, String> {
    if let Some((scheme, _)) = url.split_once("://") {
        if let Some((base, _driver)) = scheme.split_once('+') {
            let replacement = if base == "sqlite" {
                "sqlite://./path.db (relative) or sqlite:///abs/path.db (absolute)"
            } else {
                "postgresql://user:pass@host:5432/db"
            };
            return Err(format!(
                "DATABASE_URL: the driver-suffixed scheme `{scheme}://` is not supported; \
                 use {replacement}"
            ));
        }
    }
    if let Some(rest) = url.strip_prefix("postgresql://") {
        return Ok(format!("postgres://{rest}"));
    }
    if url.starts_with("postgres://") {
        return Ok(url.to_owned());
    }
    if let Some(path) = url.strip_prefix("sqlite://") {
        if let Some(moved) = moved_sqlite_file(path) {
            return Err(moved);
        }
        return Ok(url.to_owned());
    }
    let scheme = url.split_once("://").map_or("", |(scheme, _)| scheme);
    Err(format!(
        "DATABASE_URL: unsupported scheme `{scheme}`; use postgresql:// or sqlite://"
    ))
}

/// `sqlite:///x.db` used to name the *relative* `x.db`; it now names `/x.db`.
/// When only the old reading exists, starting would silently open an empty
/// database beside the real one, so this says how to keep the old file.
fn moved_sqlite_file(url_path: &str) -> Option<String> {
    // The filesystem path only: `?mode=rwc` and the like are options.
    let path = url_path.split(['?', '#']).next().unwrap_or(url_path);
    let relative = path.strip_prefix('/')?;
    if relative.is_empty()
        || std::path::Path::new(path).exists()
        || !std::path::Path::new(relative).is_file()
    {
        return None;
    }
    Some(format!(
        "DATABASE_URL: `sqlite:///{relative}` is the absolute path /{relative}, which does \
         not exist, but the relative `{relative}` does; write `sqlite://{relative}` to keep \
         using it"
    ))
}

/// Snapshot fixtures shared with the binary crate's tests; compiled only for
/// tests (this crate's, and the binary's via the `test-util` feature).
#[cfg(any(test, feature = "test-util"))]
pub mod testutil {
    pub fn snapshot_json(models: &str) -> String {
        format!(
            r#"{{"version": 18, "config_hash": "h", "database_url": "sqlite://x.db",
                "circuit_breaker_failures": 5, "circuit_breaker_cooldown_secs": 30.0,
                "circuit_breaker_error_ratio": 0.0, "circuit_breaker_window_secs": 60.0,
                "provider_cooldown_secs": 60.0, "retries_per_target": 0,
                "retry_backoff_base_secs": 0.0, "request_deadline_secs": null,
                "first_byte_timeout_secs": null, "max_request_body_bytes": 10485760,
                "tpm_default_max_completion_tokens": 1024, "key_cache_ttl_secs": 30.0,
                "admin_principal_cache_ttl_secs": 30.0,
                "budget_hold_secs": 300.0,
                "open_regions": ["local", "eu", "north_america", "south_america", "asia", "oceania", "africa"],
                "upstream_model_check": true,
                "end_user_header": "X-EinfachLLM-End-User", "agent_header": "X-EinfachLLM-Agent",
                "session_header": "X-EinfachLLM-Session", "access_groups": [],
                "default_guardrail_policy": null,
                "inference_audit_enabled": true,
                "models": {models}}}"#
        )
    }

    /// A target JSON object; `extra` is appended verbatim after the defaults
    /// (new keys only — a duplicate key is a parse error; `.replace` a
    /// default to change it).
    pub fn target(provider: &str, region: &str, extra: &str) -> String {
        let provider_type = if region == "local" { "local" } else { "cloud" };
        format!(
            r#"{{"provider_id": "{provider}", "base_url": "http://{provider}:1/", "upstream_model": "up",
                "region": "{region}", "provider_type": "{provider_type}", "protocol": "openai",
                "api_key": null, "input_price": null, "output_price": null,
                "reference_input_price": null, "reference_output_price": null, "cache_ratio": 1.0,
                "parameter_drop": [], "parameter_override": {{}}, "weight": 1,
                "max_concurrency": null, "first_byte_timeout_secs": null, "read_timeout_secs": null,
                "degraded_after_secs": null, "context_length": null, "capabilities": []{extra}}}"#
        )
    }

    pub fn model(targets: &[String], extra: &str) -> String {
        format!(
            r#"{{"fallback": true,
                "strategy": "priority", "local_first": false, "session_affinity": false,
                "targets": [{}]{extra}}}"#,
            targets.join(",")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{model, snapshot_json, target};
    use super::*;

    #[test]
    fn parses_a_snapshot() {
        let priced =
            target("a", "eu", "").replace(r#""input_price": null"#, r#""input_price": 1.5"#);
        let json = snapshot_json(&format!(
            r#"{{"m": {}}}"#,
            model(&[priced, target("b", "local", "")], "")
        ));
        let cfg = DpConfig::from_json(&json).unwrap();
        assert_eq!(cfg.circuit_breaker_failures, 5);
        assert_eq!(cfg.provider_cooldown_secs, 60.0);
        assert_eq!(cfg.max_request_body_bytes, 10485760);
        assert!(cfg.upstream_model_check);
        let m = &cfg.models["m"];
        assert_eq!(m.targets.len(), 2);
        assert_eq!(base_url(&m.targets[0]), "http://a:1");
        assert_eq!(m.targets[0].input_price, Some(1.5));
        assert_eq!(m.targets[1].protocol, Protocol::OpenAi);
        assert_eq!(m.targets[1].provider_type, "local");
        assert!(m.fallback);
        assert_eq!(cfg.open_region_set(), RegionSet::all());
        assert_eq!(m.strategy, Strategy::Priority);
    }

    #[test]
    fn route_fingerprint_follows_target_selection() {
        let json = snapshot_json(&format!(
            r#"{{"m": {}}}"#,
            model(&[target("a", "eu", ""), target("b", "local", "")], "")
        ));
        let base = DpConfig::from_json(&json).unwrap();
        let eu = RegionSet::parse(&["local", "eu"]).unwrap();
        let print = |cfg: &DpConfig| cfg.route_fingerprint("m", eu);
        let changed = |edit: &dyn Fn(&mut ModelCfg)| {
            let mut cfg = base.clone();
            edit(cfg.models.get_mut("m").unwrap());
            print(&cfg)
        };
        let before = print(&base);
        assert_eq!(before, print(&base.clone()));
        // A cloud leader, no fallback: local_first moves the answer to the
        // local target, so it must start new entries.
        assert_ne!(before, changed(&|m| m.local_first = true));
        assert_ne!(before, changed(&|m| m.fallback = !m.fallback));
        assert_ne!(before, changed(&|m| m.strategy = Strategy::Cost));
        assert_ne!(before, changed(&|m| m.session_affinity = true));
        assert_ne!(before, changed(&|m| m.targets.swap(0, 1)));
        assert_ne!(before, changed(&|m| m.targets[0].region = "asia".into()));
        assert_ne!(
            before,
            changed(&|m| m.targets[1].provider_type = "cloud".into())
        );
        assert_ne!(before, changed(&|m| m.targets[0].weight = 7));
        assert_ne!(before, changed(&|m| m.targets[0].input_price = Some(9.0)));
        assert_ne!(before, changed(&|m| m.targets[0].context_length = Some(10)));
        assert_ne!(
            before,
            changed(&|m| m.targets[0].upstream_model = "other".into())
        );
        // The caller's region ceiling is an input of the selection.
        assert_ne!(before, base.route_fingerprint("m", RegionSet::all()));
        // A rotated credential or a timeout does not change the answer.
        assert_eq!(
            before,
            changed(&|m| m.targets[0].api_key = Some("rotated".into()))
        );
        assert_eq!(
            before,
            changed(&|m| m.targets[0].read_timeout_secs = Some(3.0))
        );
        assert_eq!(base.route_fingerprint("unknown", eu), "");
    }

    #[test]
    fn custom_roles_deserialize_in_config_order() {
        // The gateway exports `custom_roles` as a JSON object; a regression
        // here failed every snapshot fetch (the boot loop) because no
        // fixture carried the field.
        let json = snapshot_json("{}").replace(
            "\"default_guardrail_policy\": null,",
            "\"default_guardrail_policy\": null, \"custom_roles\": {\"model_manager\": {\"config:write\": \"all\", \"keys:read\": \"team\"}},",
        );
        let cfg = DpConfig::from_json(&json).expect("custom_roles object parses");
        let roles = crate::rbac::ordered_custom_roles(&cfg.custom_roles);
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].0, "model_manager");
        assert_eq!(
            roles[0].1,
            vec![
                ("config:write".to_string(), "all".to_string()),
                ("keys:read".to_string(), "team".to_string()),
            ]
        );
    }

    #[test]
    fn unknown_fields_and_bad_versions_are_rejected() {
        let ok = snapshot_json(r#"{}"#);
        assert!(DpConfig::from_json(&ok).is_ok());
        let typo = ok.replace(
            r#""default_guardrail_policy": null"#,
            r#""default_guardrail_polic": null"#,
        );
        assert!(DpConfig::from_json(&typo).is_err());
        let older = ok.replace(r#""version": 18"#, r#""version": 17"#);
        assert!(DpConfig::from_json(&older).is_err());
        let newer = ok.replace(r#""version": 18"#, r#""version": 19"#);
        assert!(DpConfig::from_json(&newer).is_err());
        let strategy = snapshot_json(&format!(
            r#"{{"m": {}}}"#,
            model(&[target("a", "eu", "")], "").replace("\"priority\"", "\"random\"")
        ));
        assert!(DpConfig::from_json(&strategy).is_err());
    }

    #[test]
    fn validation_catches_bad_targets() {
        let bad_region = snapshot_json(&format!(
            r#"{{"m": {}}}"#,
            model(&[target("a", "mars", "")], "")
        ));
        assert!(DpConfig::from_json(&bad_region).is_err());
        let no_targets = snapshot_json(&format!(r#"{{"m": {}}}"#, model(&[], "")));
        assert!(DpConfig::from_json(&no_targets).is_err());
        for (from, to) in [
            (r#""cache_ratio": 1.0"#, r#""cache_ratio": 1.5"#),
            (r#""output_price": null"#, r#""output_price": -1.0"#),
            (r#""weight": 1"#, r#""weight": 0"#),
            (r#""max_concurrency": null"#, r#""max_concurrency": 0"#),
            (
                r#""read_timeout_secs": null"#,
                r#""read_timeout_secs": 0.0"#,
            ),
        ] {
            let json = snapshot_json(&format!(
                r#"{{"m": {}}}"#,
                model(&[target("a", "eu", "").replace(from, to)], "")
            ));
            assert!(DpConfig::from_json(&json).is_err(), "accepted {to}");
        }
    }

    /// A finite duration past what a `Duration` can hold (`from_secs_f64`
    /// panics there, on the request path) is refused at load, at the top
    /// level and on a target; the schema's ceiling itself is accepted.
    #[test]
    fn durations_past_the_ceiling_are_refused() {
        let snapshot = |from: &str, to: &str, target_from: &str, target_to: &str| {
            let models = format!(
                r#"{{"m": {}}}"#,
                model(&[target("a", "eu", "").replace(target_from, target_to)], "")
            );
            DpConfig::from_json(&snapshot_json(&models).replace(from, to))
        };
        let ceiling = format!("{MAX_DURATION_SECONDS:.1}");
        for (from, field) in [
            (
                r#""circuit_breaker_cooldown_secs": 30.0"#,
                "circuit_breaker_cooldown_secs",
            ),
            (
                r#""circuit_breaker_window_secs": 60.0"#,
                "circuit_breaker_window_secs",
            ),
            (
                r#""provider_cooldown_secs": 60.0"#,
                "provider_cooldown_secs",
            ),
            (r#""key_cache_ttl_secs": 30.0"#, "key_cache_ttl_secs"),
            (
                r#""admin_principal_cache_ttl_secs": 30.0"#,
                "admin_principal_cache_ttl_secs",
            ),
            (r#""request_deadline_secs": null"#, "request_deadline_secs"),
            (
                r#""first_byte_timeout_secs": null, "max_request"#,
                "first_byte_timeout_secs",
            ),
        ] {
            let suffix = if from.ends_with("max_request") {
                ", \"max_request"
            } else {
                ""
            };
            let err = snapshot(from, &format!("\"{field}\": 1e300{suffix}"), "", "")
                .err()
                .unwrap_or_default();
            assert!(err.contains(field), "{field}: accepted 1e300 ({err:?})");
            assert!(
                snapshot(from, &format!("\"{field}\": {ceiling}{suffix}"), "", "").is_ok(),
                "{field}: the ceiling is allowed"
            );
        }
        for field in ["first_byte_timeout_secs", "read_timeout_secs"] {
            let from = format!("\"{field}\": null");
            let err = snapshot("", "", &from, &format!("\"{field}\": 1e300"))
                .err()
                .unwrap_or_default();
            assert!(
                err.contains(field),
                "target {field}: accepted 1e300 ({err:?})"
            );
            assert!(
                snapshot("", "", &from, &format!("\"{field}\": {ceiling}")).is_ok(),
                "target {field}: the ceiling is allowed"
            );
        }
    }

    #[test]
    fn bedrock_targets_carry_their_aws_credentials() {
        let bedrock = target(
            "aws",
            "eu",
            r#", "aws_region": "eu-central-1", "aws_access_key_id": "AKID",
                "aws_secret_access_key": "s", "aws_session_token": null"#,
        )
        .replace("\"openai\"", "\"bedrock\"");
        let served = snapshot_json(&format!(r#"{{"m": {}}}"#, model(&[bedrock], "")));
        let cfg = DpConfig::from_json(&served).unwrap();
        let t = &cfg.models["m"].targets[0];
        assert_eq!(t.protocol, Protocol::Bedrock);
        assert_eq!(t.aws_region.as_deref(), Some("eu-central-1"));
        assert_eq!(t.aws_access_key_id.as_deref(), Some("AKID"));
        assert_eq!(t.aws_secret_access_key.as_deref(), Some("s"));
        assert!(t.aws_session_token.is_none());
    }

    #[test]
    fn database_urls_translate_to_sqlx() {
        assert_eq!(
            sqlx_database_url("sqlite://./einfachllm.db").unwrap(),
            "sqlite://./einfachllm.db"
        );
        assert_eq!(
            sqlx_database_url("sqlite:///tmp/x.db").unwrap(),
            "sqlite:///tmp/x.db"
        );
        assert_eq!(
            sqlx_database_url("postgresql://u:p@db/e").unwrap(),
            "postgres://u:p@db/e"
        );
        assert_eq!(
            sqlx_database_url("postgres://u:p@db:5432/e").unwrap(),
            "postgres://u:p@db:5432/e"
        );
    }

    #[test]
    fn driver_suffixed_and_unknown_schemes_are_refused_without_the_password() {
        for url in [
            "postgresql+asyncpg://u:hunter2@db:5432/e",
            "postgresql+psycopg://u:hunter2@db/e",
            "sqlite+aiosqlite:///./einfachllm.db",
            "mysql://u:hunter2@db/e",
        ] {
            let err = sqlx_database_url(url).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
            assert!(err.starts_with("DATABASE_URL:"), "{err}");
        }
        assert!(sqlx_database_url("postgresql+asyncpg://u:p@db/e")
            .unwrap_err()
            .contains("use postgresql://"));
        assert!(sqlx_database_url("sqlite+aiosqlite:///x.db")
            .unwrap_err()
            .contains("sqlite://./path.db"));
    }

    #[test]
    fn a_sqlite_file_only_the_old_relative_reading_finds_is_not_replaced() {
        // Relative to the working directory, the way the old URL meant it.
        let dir = format!(
            "einfachllm-dsn-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::fs::create_dir_all(&dir).unwrap();
        let relative = format!("{dir}/legacy.db");
        std::fs::write(&relative, b"").unwrap();
        let err = sqlx_database_url(&format!("sqlite:///{relative}")).unwrap_err();
        // URI options do not hide the old file.
        let with_options =
            sqlx_database_url(&format!("sqlite:///{relative}?mode=rwc")).unwrap_err();
        assert!(with_options.contains(&format!("write `sqlite://{relative}`")));
        let absolute = std::fs::canonicalize(&relative).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            err.contains(&format!("write `sqlite://{relative}`")),
            "{err}"
        );
        assert!(moved_sqlite_file(&absolute.to_string_lossy()).is_none());
        assert!(moved_sqlite_file("/definitely/not/here.db").is_none());
    }
}
