//! Request handlers: `/v1/chat/completions` with the router's candidate
//! ordering, per-target health and fallback, `/v1/models`, `/metrics`,
//! `/health`, and the `/v1` 404 fallback.
//!
//! Mirrors the gateway's dispatch pipeline:
//!
//! - Admission order (the gateway's, so every client sees the same denial
//!   for the same request): per-key model allowlist (403), team entitlement
//!   (403), model lookup (404), the region ceiling (403), the named rate
//!   policies across every applicable scope (429), the soft budget check and
//!   the windowed cost policies (429) — model and region before any limit,
//!   rate before money. The key's and team's inline ceilings and the global
//!   per-model ones are rate policies since their imports, so they are part
//!   of that one policy check, not separate steps. The provider scope of a
//!   named policy is checked inside the dispatch loop, per candidate.
//! - Candidate order (`routing`): the alias strategy within local-first
//!   tiers, session affinity, `fallback: false` narrowing, then the health /
//!   context-window / capability demotions.
//! - Delivery health: a 429 parks the target for the
//!   upstream's `Retry-After` clamped to `provider_cooldown_secs`; transient
//!   failures (connect error, first-byte timeout, 5xx, 408/409, broken body)
//!   feed a circuit breaker that opens on a run of
//!   `circuit_breaker_failures` or on the error ratio over the window, with a
//!   half-open trial when the cooldown elapses; a provider at its
//!   `max_concurrency` is skipped fail-fast. Skipped targets are refused, not
//!   demoted-and-dispatched; each target is retried `retries_per_target`
//!   times with jittered exponential backoff before the next candidate, and
//!   `request_deadline_secs` stops the walk between candidates (504).
//! - Error rendering: auth failures carry the gateway's exact messages and
//!   types, terminal upstream 4xx bodies are rewrapped as a capped
//!   `upstream_error` (never relayed raw), and exhaustion answers 503 — or
//!   429 with the shortest remaining park when every target is throttled.
//! - One usage row is recorded per dispatched request (the final outcome);
//!   policy denials produce no usage row and no metrics, exactly like the
//!   gateway's exporters exclude them. Success responses carry the
//!   `X-EinfachLLM-Routed-Provider/-Model` headers (and, opted in,
//!   `Server-Timing`).
//! - Timing (`einfachllm_core::timing`): every request keeps a timeline —
//!   the gateway overhead up to the first upstream send, each attempt's wait
//!   for headers, and with traces on the phase spans and the `traceparent`
//!   sent upstream.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, TryStreamExt};

use crate::anthropic;
use crate::azure;
use crate::bedrock;
use crate::routing::{self, Signals};
use crate::sse::{names_by_index, SseTee};
use einfachllm_core::adminauth::{constant_time_eq, extract_bearer};
use einfachllm_core::audit::{Audit, AuditEvent};
use einfachllm_core::auth::{hash_bearer, AuthError, Db, KeyCache, Principal};
use einfachllm_core::chain::ChainError;
use einfachllm_core::config::schema::UNLIMITED_POLICY;
use einfachllm_core::config::vertex;
use einfachllm_core::config::{base_url, DecisionCfg, DpConfig, ModelCfg, Protocol, Target};
use einfachllm_core::delegation::DelegationError;
pub(crate) use einfachllm_core::errors::request_id;
use einfachllm_core::errors::{detail_response, error_response, rate_limit_response};
use einfachllm_core::guardrails::pipeline::Pipeline as GuardrailPipeline;
use einfachllm_core::inference_audit::InferenceAuditRecord;
use einfachllm_core::langfuse::Langfuse;
use einfachllm_core::limits::cooldowns::CooldownSync;
use einfachllm_core::limits::cost;
use einfachllm_core::limits::cost::ScopedCostExceeded;
use einfachllm_core::limits::scoped::{
    Attachments, PolicyCatalog, RateHeadroom, ScopedLimitExceeded, ScopedLimiter,
};
use einfachllm_core::limits::session_targets::{self, SessionTargets};
use einfachllm_core::metering::{
    compute_cost, compute_reference_cost, parse_usage, to_int, HoldGuard, Meter, ParsedUsage,
    TriedTarget, UsageEvent,
};
use einfachllm_core::metrics::{CallLabels, CallTiming, Metrics};
use einfachllm_core::oauth::Surface;
use einfachllm_core::region::RegionSet;
use einfachllm_core::timing::{millis, Timeline, TraceIds};
use einfachllm_core::tool_outcomes::{ToolOutcome, Wire};

pub struct AppState {
    /// The shared upstream client (the gateway's bounds: connect 10 s, read
    /// 600 s); `clients` holds one per distinct provider `read_timeout`.
    pub client: reqwest::Client,
    pub clients: Mutex<HashMap<u64, reqwest::Client>>,
    /// `settings.upstream_*`: the pool bounds every upstream client is built
    /// with (the gateway's httpx limits). Built once at boot, like the
    /// gateway's client — a reload reports a change as restart-only.
    pub upstream_pool: UpstreamPool,
    pub db: Arc<Db>,
    pub cache: Arc<KeyCache>,
    /// The live snapshot, shared with the Langfuse exporter (it reads
    /// `include_content` per batch): reload swaps the inner Arc, and the
    /// next batch follows without a restart.
    pub config: Arc<RwLock<Arc<DpConfig>>>,
    /// The loaded config the live snapshot was built from: the reload
    /// summary compares it with the next one.
    pub source: RwLock<Arc<einfachllm_core::config::schema::Config>>,
    pub config_version: std::sync::atomic::AtomicI64,
    /// The active rate-policy revision the live snapshot was built from.
    /// Bumped by every activation/deactivation, so a poll notices a policy
    /// change the metadata version does not carry.
    pub policy_revision: std::sync::atomic::AtomicI64,
    /// Whether an alert evaluator was started at boot (the gateway's
    /// `budget_alerts is not None`): the reload summary lists it as rebuilt.
    pub budget_alerts: bool,
    pub health: Mutex<Health>,
    /// Per-alias rotation cursor: a `balanced` alias rotates among equally
    /// busy targets per request, per process.
    pub rotation: Mutex<HashMap<String, u64>>,
    pub meter: Arc<Meter>,
    /// Named limit policies across the key, member, team, model and provider
    /// scopes (`settings.limit_policies`).
    pub scoped_limiter: ScopedLimiter,
    /// Short-TTL per-pod spend cache with singleflight coalescing and D8
    /// error fallback, shared with `meter` so committed flushes fold their
    /// cost deltas in before `pending` is cleared.
    pub spend_cache: Arc<cost::SpendCache>,
    /// Cross-pod replication of provider parks and breaker opens; `None`
    /// without a shared store, and cooldowns stay per-process.
    pub cooldowns: Option<Arc<CooldownSync>>,
    /// The target each conversation keeps on a decision alias with
    /// `session_affinity`.
    pub session_targets: SessionTargets,
    /// Denial audit rows (`audit_logs`), hash-chained like the gateway's.
    pub audit: Arc<Audit>,
    pub metrics: Arc<Metrics>,
    /// The notifier for admin actions, when an alert channel is configured.
    pub admin_alerts: Option<Arc<einfachllm_core::admin_alerts::AdminAlerts>>,
    /// The `/metrics` scrape gate, captured at boot like the registry it
    /// guards: `observability` is restart-only, so a reload must not move it.
    pub metrics_gate: MetricsGate,
    /// Buffered non-streaming responses larger than this count as a failed
    /// attempt instead of exhausting memory (`DP_MAX_RESPONSE_BYTES`).
    pub max_response_bytes: usize,
    /// Process start (epoch seconds): the stable `created` value of every
    /// `/v1/models` card.
    pub started_at_secs: u64,
    /// The master key (`EINFACHLLM_MASTER_KEY`), an admin credential. Empty
    /// when the deployment runs without one: compare with
    /// `adminauth::is_master_key`, which then accepts nothing.
    pub master_key: String,
    /// What this process encrypts and signs with: `EINFACHLLM_ENCRYPTION_KEY`,
    /// or the master key where no separate one is set.
    pub server_key: String,
    /// Serializes config saves and reloads — the gateway's
    /// `app.state.config_lock`, so two writes can never interleave into an
    /// invalid on-disk set.
    pub config_lock: tokio::sync::Mutex<()>,
    /// Per-pod TTL cache of resolved admin user principals.
    pub admin_principals: Arc<einfachllm_core::adminauth::PrincipalCache>,
    /// Per-pod brute-force counter for the admin login surface
    /// (`einfachllm_core::login_throttle`), shared by every login the pod
    /// serves. A shared store across pods is a follow-up, not this field.
    pub login_throttle: einfachllm_core::login_throttle::LoginThrottle,
    /// Per-pod request ceilings of the anonymous OAuth endpoints.
    pub oauth_throttle: einfachllm_core::limits::buckets::BucketStore,
    /// Per-pod TTL cache for the OIDC discovery document and JWKS: the SSO
    /// flow's `OidcCache`, shared by every login the pod serves.
    pub oidc: einfachllm_core::oidc::OidcCache,
    /// The workload issuers' key sets (`docs/workload-identity.md`):
    /// synced at boot and on every reload, refreshed in the background.
    pub workload: Arc<einfachllm_core::workload::WorkloadStore>,
    /// The delegation issuers' key sets (Stage B), kept like `workload`.
    pub delegation: Arc<einfachllm_core::workload::WorkloadStore>,
    /// The MCP gateway's per-pod state, all keyed by server id and all
    /// invalidated by config-snapshot equality, so a hot reload drops what it
    /// changed: the live upstream sessions, the minted OAuth tokens, the
    /// servers whose delegated token a 401 flagged stale, the namespaced
    /// `tools/list` cache, and the per-server mint locks that keep two
    /// concurrent calls from each running the refresh grant.
    pub mcp_sessions: Mutex<HashMap<String, crate::mcp::Upstream>>,
    pub mcp_tokens: Mutex<HashMap<String, crate::mcp::Token>>,
    pub mcp_token_force: Mutex<std::collections::HashSet<String>>,
    /// When a server's token mint last failed, for the mint backoff.
    pub mcp_token_failures: Mutex<HashMap<String, Instant>>,
    /// Per-user delegated tokens, keyed `(server id, user id)`. `None` is a
    /// negative entry — the user has no connected token and the deployment
    /// credential applies — held briefly so a key without one does not query
    /// the token store on every call; a connect clears it on the connecting
    /// pod and the entry expires on the peers.
    pub mcp_user_tokens: Mutex<HashMap<(String, String), crate::mcp::UserTokenEntry>>,
    pub mcp_user_token_force: Mutex<std::collections::HashSet<(String, String)>>,
    pub mcp_user_token_failures: Mutex<HashMap<(String, String), Instant>>,
    pub mcp_tools: Mutex<HashMap<String, crate::mcp::ToolsEntry>>,
    /// The tool arguments each server wants mirrored into request headers.
    pub mcp_param_headers: Mutex<HashMap<String, crate::mcp::ParamHeaders>>,
    /// The serving snapshot of the MCP tool catalog: a per-server
    /// `name → status` map, swapped when `mcp_catalog_state.revision` moves
    /// (the same reload paths `policy_state.revision` uses, so peer pods
    /// follow). Enforcement reads only this, never the database.
    pub mcp_catalog: std::sync::RwLock<Arc<einfachllm_core::mcp_catalog::Catalog>>,
    /// The bounded channel to the catalog discovery writer. A full channel
    /// drops and counts, like every sink; the request path never waits.
    pub mcp_catalog_tx: tokio::sync::mpsc::Sender<crate::mcp::CatalogDiscovery>,
    /// Discovery messages dropped because the channel was full.
    pub mcp_catalog_dropped: std::sync::atomic::AtomicU64,
    /// The pod's stdio upstream sessions, keyed by server id and replaced
    /// when the config snapshot changed. Dropping a session kills its child.
    pub mcp_stdio: Mutex<HashMap<String, Arc<crate::mcp::StdioSession>>>,
    pub mcp_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The connected `GET /mcp` clients and the per-server listeners feeding
    /// them. A listener runs only while a client can reach its server, so a
    /// pod nobody streams from holds no idle upstream connections.
    pub mcp_stream_clients: Mutex<HashMap<u64, crate::mcp::StreamClient>>,
    pub mcp_stream_next: std::sync::atomic::AtomicU64,
    pub mcp_notify_tasks: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// Minted Microsoft Entra ID tokens of `azure` providers, per provider.
    pub azure_tokens: azure::TokenCache,
    /// Minted Google OAuth2 tokens of `vertex` providers, per provider.
    pub vertex_tokens: einfachllm_core::config::vertex::TokenCache,
    /// Per-pod cache of upstream A2A agent cards, keyed by agent id and
    /// invalidated by config-snapshot equality, so a hot reload drops it.
    pub a2a_cards: Mutex<
        HashMap<
            String,
            (
                einfachllm_core::config::snapshot::A2aAgent,
                serde_json::Value,
                Instant,
            ),
        >,
    >,
    /// Opt-in prompt/response capture. Its own sink, not the audit
    /// chain: content rows carry no hashes and must not fork the chain the
    /// gateway's verifier walks.
    pub inference_audit: Arc<einfachllm_core::inference_audit::InferenceAudit>,
    /// The response-cache cipher (`einfachllm_core::response_cache`): `None`
    /// without a master key, and then nothing is cached — stored answers are
    /// never kept in the clear.
    pub response_cache: Option<Arc<einfachllm_core::response_cache::Cipher>>,
    /// The bounded process-local cache of decrypted answers in front of the
    /// `response_cache` table (`ResponseCacheL1`): every lookup and write
    /// passes through it, and purges reach it on every pod.
    pub response_cache_l1: Arc<einfachllm_core::response_cache::ResponseCacheL1>,
    /// The gateway-held Responses transcript cipher
    /// (`einfachllm_core::response_state`): `None` without a master key, and
    /// then stateful translated Responses fail closed rather than storing
    /// conversation content in the clear.
    pub response_state: Option<Arc<einfachllm_core::response_state::Cipher>>,
    /// The team each provider-held Responses id was handed to.
    pub response_owners: Arc<einfachllm_core::response_owner::ResponseOwners>,
    /// The SIEM forwarder, when configured — owned here alongside the audit
    /// sink that feeds it, so `/metrics` and `/health/ready` can report it.
    pub siem: Option<Arc<einfachllm_core::siem::Siem>>,
    /// The Langfuse exporter, when configured — also attached to the meter
    /// as a span sink; kept here for the sink-health series.
    pub langfuse: Option<Arc<Langfuse>>,
    /// The proxies whose `X-Forwarded-For` is believed when deriving the
    /// client address a key's `ip_allowlist` is checked against. Built
    /// from `--trusted-proxies`.
    pub trusted_hosts: einfachllm_core::clientip::TrustedHosts,
    /// The guardrail pipeline compiled from the live snapshot, rebuilt
    /// when the config hash changes. Compiling a policy means compiling its
    /// regexes, which is too expensive to redo per request and too stateful
    /// to hang off `DpConfig` (a plain deserialize).
    pub guardrails: Mutex<Option<(String, Arc<GuardrailPipeline>)>>,
    /// Whether the OTLP exporter exports spans: the request timeline then
    /// records its phases and carries trace ids. Fixed at boot with the
    /// exporter (`observability` is restart-only).
    pub traces: bool,
    /// `otel.propagate` (with `traces`): send `traceparent` upstream.
    pub trace_propagate: bool,
    /// `observability.server_timing`: answer `Server-Timing` on successful
    /// `/v1` responses.
    pub server_timing: bool,
    /// Feature flags advertised by registered extensions (`GET /admin/api/meta`).
    /// Empty in OSS builds.
    pub extension_features: Vec<String>,
}

/// The upstream connection-pool bounds (`settings.upstream_*`), as httpx's
/// `Limits` carried them: keepalive connections and their idle expiry.
/// `max_connections` has no reqwest equivalent — the pool is unbounded and
/// the per-provider `max_concurrency` caps are the concurrency bound.
#[derive(Clone, Copy, Debug)]
pub struct UpstreamPool {
    pub max_idle_per_host: usize,
    pub idle_timeout: Duration,
}

impl UpstreamPool {
    pub fn from_settings(settings: &einfachllm_core::config::schema::SettingsConfig) -> Self {
        UpstreamPool {
            max_idle_per_host: settings.upstream_max_keepalive_connections.max(0) as usize,
            idle_timeout: Duration::from_secs_f64(settings.upstream_keepalive_expiry_seconds),
        }
    }

    /// One upstream client: the gateway's connect bound (10 s), the given
    /// read bound, this pool, the egress guard (never the cloud metadata
    /// service) and redirects that may not leave the origin the operator
    /// configured (`einfachllm_core::egress`). Every config-aimed request —
    /// providers, MCP, A2A, guardrails, Azure tokens, SSO, MCP OAuth — goes
    /// out through a client built here.
    pub fn client(&self, read_timeout: Duration) -> reqwest::Result<reqwest::Client> {
        einfachllm_core::egress::guard(reqwest::Client::builder())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(read_timeout)
            .pool_max_idle_per_host(self.max_idle_per_host)
            .pool_idle_timeout(self.idle_timeout)
            .redirect(einfachllm_core::egress::redirect_policy())
            .build()
    }
}

impl AppState {
    pub fn session_keys(&self) -> einfachllm_core::session::SessionKeys<'_> {
        einfachllm_core::session::SessionKeys {
            server: &self.server_key,
            master: &self.master_key,
        }
    }

    /// Every key a stored value may be encrypted under, the current one first.
    pub fn read_keys(&self) -> [&str; 2] {
        [&self.server_key, &self.master_key]
    }

    /// The live snapshot, cloned once per read.
    pub fn current_config(&self) -> Arc<DpConfig> {
        self.config.read().expect("config lock").clone()
    }

    /// Authenticate a data-plane request: the key (secret or workload
    /// token), then its delegation header, if any (Stage B). An OAuth token
    /// is admitted only while `access.oauth` is enabled, and only on a
    /// `surface` its granted scope and resource cover.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        surface: Surface,
    ) -> Result<Arc<Principal>, AuthError> {
        let config = self.current_config();
        let delegator = einfachllm_core::delegation::Delegator {
            store: &self.delegation,
            issuers: &config.delegation_issuers,
            header: &config.delegation_header,
        };
        let chains = einfachllm_core::chain::ChainHeaders {
            header: &config.chain_header,
            delegation_header: &config.delegation_header,
        };
        let principal = einfachllm_core::auth::authenticate(
            &self.db,
            &self.cache,
            &self.workload,
            &delegator,
            &chains,
            headers,
        )
        .await?;
        if let Some(grant) = principal.oauth.as_ref() {
            // OAuth off (or without an issuer) closes the bearer path too:
            // a token issued before stops working, it is not merely no
            // longer issued.
            let issuer = config
                .oauth
                .as_ref()
                .filter(|o| o.enabled)
                .and_then(|o| o.effective_issuer(config.sso.as_ref()));
            let Some(issuer) = issuer else {
                return Err(AuthError::Invalid);
            };
            if !grant.admits(surface, Some(&issuer)) {
                return Err(AuthError::OAuthScope(principal.key_id.clone()));
            }
        }
        Ok(principal)
    }

    /// The guardrail pipeline for `cfg`, compiled on first use after a
    /// reload and shared by every request on the same snapshot.
    pub fn guardrail_pipeline(&self, cfg: &DpConfig) -> Arc<GuardrailPipeline> {
        let mut slot = self.guardrails.lock().expect("guardrail lock");
        if let Some((hash, pipeline)) = slot.as_ref() {
            if hash == &cfg.config_hash {
                return pipeline.clone();
            }
        }
        let pipeline = Arc::new(GuardrailPipeline::new(
            &cfg.guardrail_runtime,
            cfg.default_guardrail_policy.as_deref(),
        ));
        *slot = Some((cfg.config_hash.clone(), pipeline.clone()));
        pipeline
    }
}

/// Weight of the newest time-to-first-byte sample in the per-provider EWMA,
/// the sample floor before the estimate is trusted, and
/// how long an estimate lives without fresh samples.
const LATENCY_ALPHA: f64 = 0.3;
const LATENCY_MIN_SAMPLES: u32 = 3;
const LATENCY_SAMPLE_TTL: Duration = Duration::from_secs(60);

/// The breaker settings of the running snapshot.
#[derive(Clone, Copy)]
pub struct BreakerSettings {
    pub threshold: u32,
    pub cooldown: Duration,
    pub ratio: f64,
    pub window: Duration,
}

impl BreakerSettings {
    fn from_config(config: &DpConfig) -> Self {
        Self {
            threshold: config.circuit_breaker_failures,
            cooldown: Duration::from_secs_f64(config.circuit_breaker_cooldown_secs),
            ratio: config.circuit_breaker_error_ratio,
            window: Duration::from_secs_f64(config.circuit_breaker_window_secs),
        }
    }
}

#[derive(Default)]
struct Latency {
    ewma: f64,
    samples: u32,
    updated: Option<Instant>,
}

#[derive(Default)]
struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
    /// A half-open trial is in flight: its outcome closes or re-opens the
    /// breaker; a success from a request dispatched before the breaker
    /// opened must not.
    trial: bool,
    trial_generation: u64,
    /// Rolling outcomes in one-second buckets `(second, failures, successes)`
    /// for the error-ratio trigger.
    window: VecDeque<(u64, f64, f64)>,
}

/// What one model at one provider is known by in [`Health`] and in the shared
/// cooldown store.
fn health_key(target: &Target) -> String {
    format!("{}|{}", target.provider_id, target.upstream_model)
}

/// Every id a peer may have shared a cooldown for: the configured providers
/// and each of their models.
pub fn shared_cooldown_ids(config: &DpConfig) -> Vec<String> {
    let mut ids: Vec<String> = config.providers.iter().map(|p| p.id.clone()).collect();
    let targets = config.models.values().flat_map(|m| &m.targets);
    ids.extend(targets.map(health_key));
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Delivery health: 429 parks, a
/// consecutive-failure / error-ratio breaker with a half-open trial, fail-fast
/// concurrency caps, and the time-to-first-byte estimate the health
/// demotion reads.
///
/// Kept per model at a provider ([`health_key`]), so one throttled or broken
/// model does not take the provider's others out. Two things are the
/// provider's own and kept under its id: `max_concurrency`, and a breaker for
/// connections that could not be made. Per process; with a shared store
/// configured, parks and breaker opens found elsewhere arrive as parks
/// through `apply_shared_cooldown`, nothing else is shared.
pub struct Health {
    started: Instant,
    parked: HashMap<String, Instant>,
    breakers: HashMap<String, Breaker>,
    latency: HashMap<String, Latency>,
    /// Providers the background health check last found failing
    /// (`policies_api::spawn_health_checks`): skipped like an open breaker
    /// until a check passes. Nothing on the request path writes this.
    probe_down: std::collections::HashSet<String>,
    pub inflight: HashMap<String, u32>,
}

/// The half-open trials a slot took, by breaker id.
struct Acquisition {
    trials: Vec<(String, u64)>,
}

/// A held provider slot. Released when dropped, so a handler future that is
/// dropped mid-dispatch (the client went away, a panic) cannot leak the slot
/// or strand a half-open trial: a leaked slot shrinks `max_concurrency` by
/// one for good, and a leaked trial keeps the breaker half-open forever.
struct SlotGuard<'a> {
    health: &'a Mutex<Health>,
    provider_id: String,
    key: String,
    acquisition: Option<Acquisition>,
}

impl<'a> SlotGuard<'a> {
    fn acquire(health: &'a Mutex<Health>, target: &Target, cooldown: Duration) -> Option<Self> {
        let key = health_key(target);
        let acquisition = health.lock().expect("health lock").acquire_slot(
            &target.provider_id,
            &key,
            target.max_concurrency,
            cooldown,
        )?;
        Some(SlotGuard {
            health,
            provider_id: target.provider_id.clone(),
            key,
            acquisition: Some(acquisition),
        })
    }

    /// The response settled provider health; free the slot.
    fn release(mut self) {
        if self.acquisition.take().is_some() {
            self.health
                .lock()
                .expect("health lock")
                .release(&self.provider_id, &self.key);
        }
    }

    /// Nothing was learned about the provider (a policy refused before
    /// dispatch, a terminal 4xx, a 429): free the slot and hand a half-open
    /// trial back to the next request.
    fn cancel(mut self) {
        self.cancel_now();
    }

    /// A committed stream: its finalizer owns the release from here.
    fn handoff(mut self) {
        self.acquisition = None;
    }

    fn cancel_now(&mut self) {
        if let Some(acquisition) = self.acquisition.take() {
            self.health.lock().expect("health lock").cancel_acquire(
                &self.provider_id,
                &self.key,
                acquisition,
            );
        }
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.cancel_now();
    }
}

impl Default for Health {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            parked: HashMap::new(),
            breakers: HashMap::new(),
            latency: HashMap::new(),
            probe_down: std::collections::HashSet::new(),
            inflight: HashMap::new(),
        }
    }
}

impl Health {
    fn second(&self) -> u64 {
        Instant::now().duration_since(self.started).as_secs()
    }

    /// Reserve a slot for the model `key` at `provider`: `None` = skip this
    /// candidate. A parked target is refused before the breakers are
    /// consulted (an upstream throttle is not a failure); the capacity check
    /// comes before a half-open trial is committed, so a full provider cannot
    /// consume the trial without dispatching; on `Some` the caller owns one
    /// slot and releases it once.
    fn acquire_slot(
        &mut self,
        provider: &str,
        key: &str,
        limit: Option<u32>,
        cooldown: Duration,
    ) -> Option<Acquisition> {
        let now = Instant::now();
        if self.probe_down.contains(provider) {
            return None; // the health check found it down; wait for the next one
        }
        if self.parked_remaining(provider, key).is_some() {
            return None;
        }
        let mut half_open = Vec::new();
        for id in [provider, key] {
            let Some(until) = self.breakers.get(id).and_then(|b| b.open_until) else {
                continue;
            };
            if until > now {
                return None; // circuit open
            }
            if self.inflight.get(id).copied().unwrap_or(0) > 0 {
                return None; // wait until pre-breaker requests have drained
            }
            half_open.push(id);
        }
        let inflight = self.inflight.get(provider).copied().unwrap_or(0);
        if limit.is_some_and(|l| inflight >= l) {
            return None; // at capacity: fail fast
        }
        let mut trials = Vec::new();
        for id in half_open {
            // Re-arm so concurrent requests stay blocked until this single
            // trial reports its outcome.
            let breaker = self.breakers.get_mut(id).expect("found above");
            breaker.open_until = now.checked_add(cooldown);
            breaker.trial = true;
            breaker.trial_generation = breaker.trial_generation.wrapping_add(1);
            trials.push((id.to_owned(), breaker.trial_generation));
        }
        for id in [provider, key] {
            *self.inflight.entry(id.to_owned()).or_default() += 1;
        }
        Some(Acquisition { trials })
    }

    fn release(&mut self, provider: &str, key: &str) {
        for id in [provider, key] {
            if let Some(count) = self.inflight.get_mut(id) {
                *count = count.saturating_sub(1);
            }
        }
    }

    /// Undo an acquired slot when a local provider policy refuses before any
    /// upstream dispatch. A half-open breaker trial must remain available for
    /// the next request rather than being consumed by a policy decision.
    fn cancel_acquire(&mut self, provider: &str, key: &str, acquisition: Acquisition) {
        self.release(provider, key);
        for (id, generation) in acquisition.trials {
            if let Some(breaker) = self.breakers.get_mut(&id) {
                if breaker.trial && breaker.trial_generation == generation {
                    breaker.trial = false;
                    breaker.open_until = Some(Instant::now());
                }
            }
        }
    }

    /// One observed time to first byte (dispatch until response headers).
    fn record_latency(&mut self, id: &str, seconds: f64) {
        let now = Instant::now();
        let entry = self.latency.entry(id.to_owned()).or_default();
        if entry.samples > 0
            && entry
                .updated
                .is_some_and(|at| now.duration_since(at) > LATENCY_SAMPLE_TTL)
        {
            entry.ewma = 0.0;
            entry.samples = 0; // stale history, start over
        }
        entry.ewma = if entry.samples == 0 {
            seconds
        } else {
            LATENCY_ALPHA * seconds + (1.0 - LATENCY_ALPHA) * entry.ewma
        };
        entry.samples += 1;
        entry.updated = Some(now);
    }

    fn fresh_estimate(&self, id: &str) -> Option<f64> {
        let entry = self.latency.get(id)?;
        if entry.samples < LATENCY_MIN_SAMPLES {
            return None;
        }
        let updated = entry.updated?;
        if Instant::now().duration_since(updated) > LATENCY_SAMPLE_TTL {
            return None; // stale; re-probe rather than rank on a past it may have left
        }
        Some(entry.ewma)
    }

    /// Rounded EWMA time-to-first-byte in milliseconds for display (e.g. the
    /// public login map), available as soon as one sample has been observed
    /// within the last 5 minutes.
    pub fn observed_latency_ms(&self, id: &str) -> Option<u64> {
        const DISPLAY_TTL: Duration = Duration::from_secs(300);
        let entry = self.latency.get(id)?;
        if entry.samples == 0 {
            return None;
        }
        let updated = entry.updated?;
        if Instant::now().duration_since(updated) > DISPLAY_TTL {
            return None;
        }
        if !entry.ewma.is_finite() || entry.ewma < 0.0 {
            return None;
        }
        Some((entry.ewma * 1000.0).round().max(1.0) as u64)
    }

    /// The estimate when it is over `threshold`, else 0.0.
    fn degraded_for(&self, id: &str, threshold: Option<f64>) -> f64 {
        let Some(threshold) = threshold else {
            return 0.0;
        };
        match self.fresh_estimate(id) {
            Some(ewma) if ewma > threshold => ewma,
            _ => 0.0,
        }
    }

    fn record_success(&mut self, id: &str, settings: BreakerSettings) {
        let second = self.second();
        let breaker = self.breakers.entry(id.to_owned()).or_default();
        if breaker.open_until.is_some() && !breaker.trial {
            // A request dispatched before the breaker opened has just landed;
            // it says nothing about the provider's state now and must not cut
            // the cooldown short.
            Self::observe(breaker, settings, second, false);
            return;
        }
        if breaker.trial {
            // The trial succeeded: the failures that opened the breaker are
            // stale evidence for the ratio, too.
            breaker.window.clear();
            breaker.trial = false;
        }
        breaker.failures = 0;
        breaker.open_until = None;
        Self::observe(breaker, settings, second, false);
    }

    /// One failed dispatch (transport error, 5xx, broken body) — never a 429
    /// and never a terminal 4xx.
    ///
    /// Returns the cooldown when this failure is the one that opened the
    /// breaker, so the caller can share the finding with its peers. `None`
    /// while the breaker stays closed, or when it was already open.
    fn record_failure(&mut self, id: &str, settings: BreakerSettings) -> Option<Duration> {
        let second = self.second();
        let breaker = self.breakers.entry(id.to_owned()).or_default();
        let was_open = breaker.open_until.is_some();
        breaker.failures = breaker.failures.saturating_add(1);
        breaker.trial = false; // a trial that fails re-opens the breaker below
        Self::observe(breaker, settings, second, true);
        if Self::trips(breaker, settings) {
            breaker.open_until = Instant::now().checked_add(settings.cooldown);
            if !was_open {
                return Some(settings.cooldown);
            }
        }
        None
    }

    fn observe(breaker: &mut Breaker, settings: BreakerSettings, second: u64, failed: bool) {
        if settings.ratio <= 0.0 {
            return; // ratio trigger off — no bookkeeping nobody reads
        }
        // Buckets strictly inside the window: `window_secs` one-second
        // buckets, the current one always included (a sub-second window is
        // the current second).
        let buckets = (settings.window.as_secs_f64().ceil() as u64).max(1);
        let cutoff = second.checked_sub(buckets);
        while breaker
            .window
            .front()
            .is_some_and(|b| cutoff.is_some_and(|cutoff| b.0 <= cutoff))
        {
            breaker.window.pop_front();
        }
        if breaker.window.back().is_none_or(|b| b.0 != second) {
            breaker.window.push_back((second, 0.0, 0.0));
        }
        let bucket = breaker.window.back_mut().expect("pushed");
        if failed {
            bucket.1 += 1.0;
        } else {
            bucket.2 += 1.0;
        }
    }

    fn trips(breaker: &Breaker, settings: BreakerSettings) -> bool {
        if settings.threshold == 0 {
            return false; // breaker disabled outright
        }
        if breaker.failures >= settings.threshold {
            return true;
        }
        if settings.ratio <= 0.0 {
            return false;
        }
        let failures: f64 = breaker.window.iter().map(|b| b.1).sum();
        // The consecutive threshold doubles as the evidence floor.
        if failures < f64::from(settings.threshold) {
            return false;
        }
        let total = failures + breaker.window.iter().map(|b| b.2).sum::<f64>();
        total > 0.0 && failures / total >= settings.ratio
    }

    /// Park a 429'd target; the applied delay is already clamped by the
    /// caller. `Duration::ZERO` parks nothing.
    fn park(&mut self, id: &str, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        if let Some(until) = Instant::now().checked_add(delay) {
            self.parked.insert(id.to_owned(), until);
        }
    }

    /// Adopt a peer's cooldown: park-only and **never shortening**, so a
    /// peer that saw a shorter cooldown cannot cut short one this pod opened
    /// itself, and the adopted deadline expires on its own without touching
    /// local half-open trial state. `ceiling` is the longest cooldown this
    /// pod's own settings could open: a peer with a larger setting, a clock
    /// far behind, or a foreign writer on the key cannot park a provider
    /// here for longer than that (or panic the poll loop with a value no
    /// `Duration` holds).
    pub fn apply_shared_cooldown(&mut self, id: &str, seconds: f64, ceiling: f64) {
        if seconds.is_nan() || seconds <= 0.0 {
            return; // nothing to adopt (`min` below would read NaN as the ceiling)
        }
        let seconds = seconds.min(ceiling);
        let current = self
            .parked
            .get(id)
            .and_then(|until| until.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs_f64());
        if let Some(merged) = einfachllm_core::limits::cooldowns::merged_park(current, seconds) {
            if merged > current.unwrap_or(0.0) {
                if let Some(until) = Duration::try_from_secs_f64(merged)
                    .ok()
                    .and_then(|d| Instant::now().checked_add(d))
                {
                    self.parked.insert(id.to_owned(), until);
                }
            }
        }
    }

    /// How long `key` is still parked. A park under the provider's id covers
    /// all its models: a peer shares one when it cannot connect.
    fn parked_remaining(&self, provider: &str, key: &str) -> Option<Duration> {
        let until = [provider, key]
            .iter()
            .filter_map(|id| self.parked.get(*id))
            .max()?;
        let left = until.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// The background health check's verdict on a provider. Independent of
    /// the breaker: a provider the check brings back still carries whatever
    /// breaker state its own traffic earned.
    pub fn set_probe_down(&mut self, id: &str, down: bool) {
        if down {
            self.probe_down.insert(id.to_owned());
        } else {
            self.probe_down.remove(id);
        }
    }

    #[cfg(test)]
    fn is_open(&self, id: &str) -> bool {
        self.breakers
            .get(id)
            .and_then(|b| b.open_until)
            .is_some_and(|until| until > Instant::now())
    }
}

/// Seconds a client is told to wait when the database cannot verify its
/// credential.
const AUTH_BACKEND_RETRY_AFTER: &str = "5";

/// The credential could not be checked: a 503 the client may retry, never a
/// 401 that would tell it its key is wrong.
fn auth_backend_unavailable(request_id: &str) -> Response {
    let mut response = error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "api_error",
        "auth backend unavailable",
        request_id,
    );
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(AUTH_BACKEND_RETRY_AFTER),
    );
    response
}

/// Auth denials with the gateway's exact messages:
/// an expired credential must not read as a wrong one.
pub(crate) fn auth_error_response(err: AuthError, request_id: &str) -> Response {
    match err {
        AuthError::Malformed => error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "missing or malformed Authorization header",
            request_id,
        ),
        AuthError::Delegation(DelegationError::Invalid(_), _) => error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid delegation token",
            request_id,
        ),
        AuthError::Delegation(DelegationError::Unbound, _) => error_response(
            StatusCode::FORBIDDEN,
            "delegation_not_bound",
            "delegation not bound to this agent",
            request_id,
        ),
        AuthError::Delegation(DelegationError::Denied, _) => error_response(
            StatusCode::FORBIDDEN,
            "delegation_not_permitted",
            "delegation not permitted",
            request_id,
        ),
        AuthError::Delegation(DelegationError::Backend, _) => auth_backend_unavailable(request_id),
        // Stage C (C11): one message for every handle that does not resolve.
        AuthError::Chain(ChainError::Invalid, _) => error_response(
            StatusCode::FORBIDDEN,
            "chain_not_valid",
            "chain not valid for this agent",
            request_id,
        ),
        AuthError::Chain(ChainError::Required, _) => error_response(
            StatusCode::FORBIDDEN,
            "chain_required",
            "this agent acts only within a chain",
            request_id,
        ),
        AuthError::Chain(ChainError::Ambiguous, _) => error_response(
            StatusCode::FORBIDDEN,
            "chain_with_delegation",
            "a chain handle and a delegation token cannot be combined",
            request_id,
        ),
        AuthError::Chain(ChainError::Backend, _) => auth_backend_unavailable(request_id),
        AuthError::Invalid | AuthError::Disabled | AuthError::Workload(_) => error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid API key",
            request_id,
        ),
        AuthError::Suspended { .. } => error_response(
            StatusCode::FORBIDDEN,
            "access_suspended",
            "access for this team is suspended by an administrator",
            request_id,
        ),
        AuthError::Expired => error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "API key expired",
            request_id,
        ),
        AuthError::OAuthScope(_) => error_response(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "OAuth token scope does not cover this endpoint",
            request_id,
        ),
        AuthError::Backend => auth_backend_unavailable(request_id),
    }
}

/// A policy denial on the request path — an audit
/// row (actor = the key id, target = the model) plus the per-action metric.
pub(crate) fn audit_denial(
    state: &AppState,
    principal: &Principal,
    action: &str,
    target: &str,
    request_id: &str,
) {
    state.metrics.record_audit(action, "error");
    state.audit.record(
        AuditEvent::new_error(
            principal.key_id.clone(),
            action.to_owned(),
            target.to_owned(),
            request_id.to_owned(),
        )
        .for_team(&principal.team_id),
    );
}

/// Record a successful policy/PDP audit event without bumping error metrics.
pub(crate) fn audit_success(
    state: &AppState,
    principal: &Principal,
    action: &str,
    target: &str,
    request_id: &str,
) {
    state.metrics.record_audit(action, "success");
    let mut row = AuditEvent::new(
        principal.key_id.clone(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    )
    .for_team(&principal.team_id);
    row.status = "success";
    state.audit.record(row);
}

/// The actor is a non-reversible fingerprint of the
/// presented key (the first 8 hex chars of its hash), the target the path.
/// A malformed header is rejected before the gateway audits anything, and a
/// backend outage is not a credential failure — neither writes a row.
pub(crate) fn audit_auth_failure(
    state: &AppState,
    headers: &HeaderMap,
    err: &AuthError,
    path: &str,
    request_id: &str,
) {
    let action = match err {
        AuthError::Invalid => "auth.invalid_key",
        AuthError::Disabled => "auth.user_disabled",
        AuthError::Expired => "auth.expired",
        AuthError::Suspended { .. } => "auth.suspended",
        AuthError::Workload(refusal) => refusal.action(),
        AuthError::Delegation(DelegationError::Backend, _) => return,
        AuthError::Delegation(err, _) => err.action(),
        AuthError::Chain(ChainError::Backend, _) => return,
        AuthError::Chain(err, _) => err.action(),
        AuthError::OAuthScope(_) => "auth.oauth_scope",
        AuthError::Malformed | AuthError::Backend => return,
    };
    // A refused delegation or chain follows an authenticated key: the key
    // is the actor.
    let actor = match err {
        AuthError::Delegation(_, key_id)
        | AuthError::Chain(_, key_id)
        | AuthError::OAuthScope(key_id)
        | AuthError::Suspended { key_id, .. } => key_id.clone(),
        _ => hash_bearer(headers)
            .map(|hashed| hashed[..8].to_owned())
            .unwrap_or_else(|| "unknown".to_owned()),
    };
    state.metrics.record_audit(action, "error");
    let mut event = AuditEvent::new_error(
        actor,
        action.to_owned(),
        path.to_owned(),
        request_id.to_owned(),
    );
    if let AuthError::Suspended { team_id, .. } = err {
        event = event.for_team(team_id);
    }
    state.audit.record(event);
}

/// The request's content as the gateway serializes it for
/// the retained record — chat's `messages`, the Responses API's `input`,
/// `json.dumps(..., ensure_ascii=False)`. Embeddings and rerank capture
/// nothing: the gateway attaches the record only from its chat, Anthropic
/// and Responses relays, so those two never produce a row on either plane.
fn audit_prompt(payload: &serde_json::Value, endpoint: Endpoint) -> Option<String> {
    let field = match endpoint {
        Endpoint::Chat => "messages",
        // A Messages conversation carries its instructions in a top-level
        // `system` and echoes the model's earlier thinking back in its
        // assistant turns; the retained record keeps the prompt as the
        // chat translation used to present it — the system prompt as a
        // leading system message — and without the thinking, as the
        // gateway never stores thinking on any path.
        Endpoint::Messages => {
            let mut retained = Vec::new();
            if let Some(system) = payload.get("system").filter(|s| !s.is_null()) {
                retained.push(serde_json::json!({"role": "system", "content": system}));
            }
            if let Some(messages) = payload
                .get("messages")
                .map(strip_thinking_blocks)
                .and_then(|m| m.as_array().cloned())
            {
                retained.extend(messages);
            }
            return (!retained.is_empty()).then(|| {
                einfachllm_core::textfmt::json_spaced_utf8(&serde_json::Value::Array(retained))
            });
        }
        Endpoint::Responses => "input",
        // The feature endpoints carry no prompt to retain: embeddings and
        // rerank have no `messages`, and the audio/image passthroughs carry
        // an opaque `file`/`prompt`/`image` that is not audit content.
        Endpoint::Embeddings
        | Endpoint::Rerank
        | Endpoint::Transcriptions
        | Endpoint::Speech
        | Endpoint::Images => return None,
    };
    payload
        .get(field)
        .map(einfachllm_core::textfmt::json_spaced_utf8)
}

/// A copy of a Messages `messages` array without its `thinking` and
/// `redacted_thinking` blocks.
fn strip_thinking_blocks(messages: &serde_json::Value) -> serde_json::Value {
    let mut out = messages.clone();
    for message in out.as_array_mut().into_iter().flatten() {
        if let Some(blocks) = message.get_mut("content").and_then(|c| c.as_array_mut()) {
            blocks.retain(|block| {
                !matches!(
                    block.get("type").and_then(|t| t.as_str()),
                    Some("thinking") | Some("redacted_thinking")
                )
            });
        }
    }
    out
}

/// The client address the gateway authenticates against (see
/// `einfachllm_core::clientip`).
pub(crate) fn client_host(state: &AppState, peer: SocketAddr, headers: &HeaderMap) -> String {
    // Decoded as Latin-1: a header that is not valid UTF-8 must
    // still become *some* host that fails the trust check, never be skipped —
    // skipping it would promote the next hop to client.
    let forwarded: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|value| value.as_bytes().iter().map(|b| *b as char).collect())
        .collect();
    // A listener bound to `::` reports IPv4 peers as `::ffff:a.b.c.d`; the
    // allowlists and the proxy trust set are written as plain IPv4.
    einfachllm_core::clientip::client_host(
        &peer.ip().to_canonical().to_string(),
        &forwarded,
        &state.trusted_hosts,
    )
}

/// Middleware: hold the client address for the request's task, where the admin
/// authentication and the audit log read it (`einfachllm_core::admin_access`).
/// It decides nothing.
pub(crate) async fn with_caller(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied() else {
        return next.run(req).await;
    };
    let headers = req.headers();
    let from_trusted_proxy = state
        .trusted_hosts
        .contains(&peer.ip().to_canonical().to_string());
    let caller = einfachllm_core::admin_access::Caller::new(
        client_host(&state, peer, headers),
        headers.contains_key("x-forwarded-for") && !from_trusted_proxy,
        state.trusted_hosts.trusts_everyone(),
    );
    einfachllm_core::admin_access::scope(caller, next.run(req)).await
}

/// The key's source-IP allowlist, checked right
/// after authentication like the gateway's dependency. `None` = allowed.
///
/// The audit actor is the presented key's fingerprint, not its id: this is an
/// authentication failure, and the gateway records it as one.
#[allow(clippy::result_large_err)]
pub(crate) fn ip_denied(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    client: &str,
    path: &str,
    request_id: &str,
) -> Option<Response> {
    if principal.allowlist_unparseable {
        return Some(unreadable_allowlist(request_id));
    }
    if einfachllm_core::clientip::ip_allowed(client, &principal.ip_allowlist) {
        return None;
    }
    let actor = hash_bearer(headers)
        .map(|hashed| hashed[..8].to_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    state.metrics.record_audit("auth.fail.ip", "error");
    state.audit.record(
        AuditEvent::new_error(
            actor,
            "auth.fail.ip".to_owned(),
            path.to_owned(),
            request_id.to_owned(),
        )
        .for_team(&principal.team_id),
    );
    Some(error_response(
        StatusCode::FORBIDDEN,
        "ip_not_allowed",
        "source IP not permitted for this key",
        request_id,
    ))
}

/// The named-policy attachments for a principal, shared with the A2A and MCP
/// gateways so all three resolve the same scopes.
pub(crate) fn attachments(p: &Principal) -> Attachments<'_> {
    Attachments {
        user_id: &p.user_id,
        team_id: &p.team_id,
        org_id: p.org_id.as_deref().unwrap_or(""),
        team_policy: p.team_limit_policy.as_deref(),
        member_policy: p.member_limit_policy.as_deref(),
        org_policy: p.org_limit_policy.as_deref(),
    }
}

/// A route nothing mounts: the Google 404 error envelope under `/v1beta`, the
/// OpenAI 404 error envelope under `/v1`, a bare 404 elsewhere. No auth: the
/// answer leaks nothing.
pub async fn v1_fallback(headers: HeaderMap, uri: Uri) -> Response {
    let path = uri.path();
    if path == "/v1beta" || path.starts_with("/v1beta/") {
        crate::gemini::not_found(&request_id(&headers))
    } else if path.starts_with("/v1") {
        einfachllm_core::errors::detail_response(
            StatusCode::NOT_FOUND,
            "Not Found",
            &request_id(&headers),
        )
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// Everything a usage row needs that is known before dispatch.
#[derive(Clone)]
struct RequestCtx {
    principal: Arc<Principal>,
    model: String,
    request_id: String,
    started: Instant,
    ts: chrono::DateTime<chrono::Utc>,
    /// Client-supplied attribution tags (`X-EinfachLLM-*` headers, the
    /// gateway's defaults) — log tags only, never a security input.
    end_user: Option<String>,
    agent: Option<String>,
    session_id: Option<String>,
    /// The prompt-only estimate TPM took out of the bucket at admission.
    /// Settlement adds the rest, so the two together are what gets charged.
    tpm_reserve: i64,
    /// Prompt plus the completion ceiling. What TPM
    /// is charged in total when the upstream reports no usage at all.
    tpm_estimate: i64,
    /// The bearer's hash, the key the principal cache is read by: settlement
    /// re-reads the live key and team ceilings through it (`settle_rate_limits`).
    key_hash: Option<String>,
    /// Every completion ceiling the client named, in precedence order, and
    /// the deployment default. A target can drop a field before dispatch;
    /// whichever ceiling survives is the one the upstream is given, and only
    /// when all of them are dropped does the upstream apply its own.
    completion_ceilings: Vec<(&'static str, i64)>,
    completion_default: i64,
    /// The serialized prompt for an opted-in key,
    /// captured *after* guardrail redaction so the retained record matches
    /// what was dispatched. `None` when the key and its team did not opt in,
    /// which is what keeps content out of an ordinary request. `Arc` because
    /// `RequestCtx` is cloned per dispatch attempt and a prompt is not small.
    audit_prompt: Option<Arc<str>>,
    /// The cost receipt's deployment-wide parts: the accounting
    /// currency and the config hash that authored the prices, fixed at
    /// precheck so a mid-flight reload cannot split a receipt across two
    /// config versions.
    currency: String,
    config_hash: String,
    /// Candidates walked past before the one that served, in walk order —
    /// parked, policy-denied and transient-failed. The dispatch loops append;
    /// the event copies whatever has accumulated by settlement time.
    tried: Vec<TriedTarget>,
    /// The surface the request came in on: which completion-ceiling field
    /// the client could name, and what a target does with it, differ per
    /// surface (`honored_ceilings`).
    endpoint: Endpoint,
    /// Where the request's time went: the gateway overhead, the serving
    /// attempt's TTFB, and — while traces are on — the phase spans.
    timeline: Timeline,
    /// `observability.server_timing`, fixed at precheck.
    server_timing: bool,
    /// The tool results this request carries back for the model's previous
    /// turn (`tool_outcomes`), read before guardrails touch the body. Only a
    /// served row records them: a retried request carries the same results
    /// again, and an answer nobody got is not the turn they belong to.
    tool_results: Arc<Vec<ToolOutcome>>,
    /// Approved active skill resolved from `einfachllm-skill` at request
    /// precheck, carried into buffered and streaming response tool-call checks.
    active_skill: Option<Arc<einfachllm_core::skills::SkillRow>>,
    /// Where a stream's finalizer reports a success, for a streamed answer
    /// that is being copied for the response cache (`stream_cache`).
    stream_settled: Option<crate::stream_cache::SettledSlot>,
}

impl RequestCtx {
    /// The latency split for the metrics, measured the way `event` stores
    /// it.
    fn call_timing(&self, target: Option<&Target>) -> CallTiming {
        CallTiming {
            gateway_overhead_secs: self.timeline.gateway_overhead().map(|d| d.as_secs_f64()),
            upstream_ttfb_secs: target
                .and(self.timeline.upstream_ttfb())
                .map(|d| d.as_secs_f64()),
        }
    }

    /// The `Server-Timing` value for a successful response, when the
    /// deployment opted in: `gateway` is the overhead before dispatch,
    /// `upstream` the serving attempt's wait for headers, both in ms.
    fn server_timing(&self) -> Option<HeaderValue> {
        if !self.server_timing {
            return None;
        }
        server_timing_value(
            self.timeline.gateway_overhead(),
            self.timeline.upstream_ttfb(),
        )
    }

    /// A stream ended as a success: hand what it cost to the response cache's
    /// copy of the answer, when there is one.
    fn report_settled(&self, tokens_in: i64, tokens_out: i64, cost: f64) {
        if let Some(slot) = &self.stream_settled {
            let _ = slot.set(crate::stream_cache::Settled {
                tokens_in,
                tokens_out,
                cost,
            });
        }
    }

    /// Record one candidate the dispatch walked past without serving —
    /// parked, policy-denied or transient-failed — for the receipt's
    /// fallback chain. A terminal upstream error is not walked past:
    /// it is the event's own target, and its row carries the status itself.
    fn note_tried(&mut self, target: &Target, status: u16) {
        self.tried.push(TriedTarget {
            provider_id: target.provider_id.clone(),
            upstream_model: target.upstream_model.clone(),
            status,
        });
    }

    /// The content row for this request, or `None` when the key did not opt
    /// in. `response` is whatever the relay assembled: the buffered body's
    /// message text, or a stream's joined deltas.
    fn audit_row(
        &self,
        target: Option<&Target>,
        response: Option<String>,
        finish_reason: Option<String>,
        tokens_in: i64,
        tokens_out: i64,
    ) -> Option<InferenceAuditRecord> {
        if !self.principal.audit_content {
            return None;
        }
        Some(InferenceAuditRecord {
            api_key_id: self.principal.key_id.clone(),
            request_id: Some(self.request_id.clone()),
            team_id: Some(self.principal.team_id.clone()),
            org_id: self.principal.org_id.clone(),
            risk_class: self.principal.risk_class.clone(),
            use_case: self.principal.use_case.clone(),
            model: self.model.clone(),
            upstream_model: target.map(|t| t.upstream_model.clone()),
            protocol: target.map(|t| protocol_str(t).to_owned()),
            prompt: self.audit_prompt.as_ref().map(|p| p.to_string()),
            response,
            finish_reason,
            tokens_in,
            tokens_out,
            ts: self.ts,
        })
    }

    fn event(
        &self,
        target: Option<&Target>,
        status: &'static str,
        status_code: Option<i64>,
        stream: bool,
    ) -> UsageEvent {
        UsageEvent {
            key_id: self.principal.key_id.clone(),
            request_id: self.request_id.clone(),
            team_id: self.principal.team_id.clone(),
            org_id: self.principal.org_id.clone(),
            user_id: self.principal.user_id.clone(),
            delegator_id: self.principal.delegator_id(),
            chain_id: self.principal.chain.as_ref().map(|c| c.id.clone()),
            chain_depth: self.principal.chain.as_ref().map(|c| c.depth as i32),
            model: self.model.clone(),
            provider_id: target.map(|t| t.provider_id.clone()),
            upstream_model: target.map(|t| t.upstream_model.clone()),
            provider_type: target.map(|t| t.provider_type.clone()),
            protocol: target.map(protocol_str),
            status,
            status_code,
            stream,
            tokens_in: 0,
            tokens_out: 0,
            cached_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cost: 0.0,
            reference_cost: None,
            // The receipt: the price rule is the target's own — a row
            // with no target has no prices; currency and config hash come
            // from the config this request was admitted under.
            price_input: target.and_then(|t| t.input_price),
            price_output: target.and_then(|t| t.output_price),
            price_cache_ratio: target.map(|t| t.cache_ratio),
            price_cached_input: target.and_then(|t| t.cached_input_price),
            price_cache_write: target.and_then(|t| t.cache_write_price),
            price_reasoning_output: target.and_then(|t| t.reasoning_output_price),
            currency: Some(self.currency.clone()),
            config_hash: Some(self.config_hash.clone()),
            tried: self.tried.clone(),
            latency_ms: 0,
            ttft_ms: None,
            gateway_overhead_ms: self.timeline.gateway_overhead().map(millis),
            // The answering attempt's wait, on a row that names its target;
            // a walk that exhausted every candidate served nothing to time.
            upstream_ttfb_ms: target.and(self.timeline.upstream_ttfb()).map(millis),
            trace: self.timeline.trace(),
            finish_reason: None,
            end_user: self.end_user.clone(),
            agent: self.agent.clone(),
            session_id: self.session_id.clone(),
            tool_calls: Vec::new(),
            tool_results: if status == "success" {
                self.tool_results.as_ref().clone()
            } else {
                Vec::new()
            },
            usage_row: true,
            risk_class: self.principal.risk_class.clone(),
            use_case: self.principal.use_case.clone(),
            // Set by the finalizer that fills the tokens in, when it had to
            // fall back to the request estimate.
            estimated: false,
            response_cache_hit: false,
            response_cache_saved_tokens: 0,
            response_cache_saved_cost: 0.0,
            ts: self.ts,
        }
    }
}

/// A success response: upstream status and content type, the request id,
/// and the gateway's routed-target headers naming the target that
/// actually served — content-free metadata, set on success responses only.
/// `timing` is the opt-in `Server-Timing` value (`RequestCtx::server_timing`).
fn passthrough(
    status: StatusCode,
    content_type: &str,
    request_id: &str,
    routed: &Target,
    timing: Option<HeaderValue>,
    body: Body,
) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header("x-request-id", request_id);
    if let Ok(provider) = HeaderValue::from_str(&routed.provider_id) {
        builder = builder.header("x-einfachllm-routed-provider", provider);
    }
    if let Ok(model) = HeaderValue::from_str(&routed.upstream_model) {
        builder = builder.header("x-einfachllm-routed-model", model);
    }
    if let Some(timing) = timing {
        builder = builder.header("server-timing", timing);
    }
    builder.body(body).expect("static response parts are valid")
}

/// `gateway;dur=<ms>, upstream;dur=<ms>` with whichever was measured (the
/// W3C Server Timing syntax; milliseconds with one decimal).
fn server_timing_value(
    gateway: Option<Duration>,
    upstream: Option<Duration>,
) -> Option<HeaderValue> {
    let parts: Vec<String> = [("gateway", gateway), ("upstream", upstream)]
        .into_iter()
        .filter_map(|(name, d)| d.map(|d| format!("{name};dur={:.1}", d.as_secs_f64() * 1000.0)))
        .collect();
    if parts.is_empty() {
        return None;
    }
    HeaderValue::from_str(&parts.join(", ")).ok()
}

/// A relay body whose failure never swallows the content before it. Hyper
/// buffers a body frame and polls for the next one at once; when that one is
/// an error it closes the connection without flushing the buffer, so deltas
/// yielded right before a failure — an upstream `error` event, a transport
/// error — would never reach the client whenever the frames were already
/// waiting in the socket. One yield between the two lets the flush run first.
pub(crate) fn flushed_before_failing<S>(
    stream: S,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>>
where
    S: futures_util::Stream<Item = Result<Bytes, std::io::Error>>,
{
    stream.then(|item| async move {
        if item.is_err() {
            tokio::task::yield_now().await;
        }
        item
    })
}

/// Seconds from a `Retry-After` value: delay-seconds or the RFC HTTP-date
/// form.
fn parse_retry_after(value: &str) -> Option<Duration> {
    if let Ok(secs) = value.trim().parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let at = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    let delta = at.signed_duration_since(chrono::Utc::now());
    Some(Duration::from_secs(delta.num_seconds().max(0) as u64))
}

/// Exponential backoff with equal jitter: a random wait between half and all
/// of `base * 2**attempt`.
/// The longest one backoff sleep can be: `retries_per_target` has no upper
/// bound in the config, and `base * 2^attempt` overflows `Duration` (a
/// panic) long before that.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

fn backoff_delay(base: f64, attempt: u32) -> Duration {
    let fraction = routing::random_fraction();
    let full = base * 2f64.powi(attempt.min(24) as i32);
    Duration::try_from_secs_f64(full / 2.0 + fraction * full / 2.0)
        .unwrap_or(MAX_BACKOFF)
        .min(MAX_BACKOFF)
}

/// The deadline's own answer, as the outer loop also reports it.
fn deadline_exceeded() -> (u16, String) {
    (
        504,
        "request deadline exceeded before a provider answered".to_owned(),
    )
}

/// Whether the request has spent its `request_deadline_secs` budget. Checked
/// before starting another attempt or another candidate, never mid relay.
fn out_of_time(started: Instant, deadline: Option<Duration>) -> bool {
    deadline.is_some_and(|d| started.elapsed() >= d)
}

/// Read a response body with a hard cap: a non-streaming response is buffered
/// so a broken body can fall back to the next target — the cap keeps a
/// misbehaving upstream from exhausting memory instead.
async fn read_bounded(mut resp: reqwest::Response, cap: usize) -> Result<Bytes, ()> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| ())? {
        if body.len() + chunk.len() > cap {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(body))
}

/// The error detail for a non-2xx upstream response, carrying the provider's
/// own message when one can be extracted:
/// understands `{"error": {"message"|"detail"}}`, `{"error": "..."}` and the
/// flat `{"message"|"detail"}` variants; whitespace-collapsed and capped so a
/// hostile upstream cannot bloat responses; non-JSON bodies keep the generic
/// detail. Every path that relays an upstream failure to a client goes
/// through this instead of copying the body — the upstream is not trusted to
/// choose what the client's error says.
pub(crate) fn upstream_error_detail(provider_id: &str, body: &[u8]) -> String {
    const MAX_CHARS: usize = 256;
    let generic = format!("upstream error from provider '{provider_id}'");
    let Ok(obj) = serde_json::from_slice::<serde_json::Value>(body) else {
        return generic;
    };
    let message = match obj.get("error") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(err) if err.is_object() => err
            .get("message")
            .or_else(|| err.get("detail"))
            .and_then(|m| m.as_str())
            .map(str::to_owned),
        _ => obj
            .get("message")
            .or_else(|| obj.get("detail"))
            .and_then(|m| m.as_str())
            .map(str::to_owned),
    };
    let Some(message) = message.filter(|m| !m.trim().is_empty()) else {
        return generic;
    };
    let mut collapsed = message.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > MAX_CHARS {
        collapsed = format!("{}…", collapsed.chars().take(MAX_CHARS).collect::<String>());
    }
    format!("{generic}: {collapsed}")
}

/// A model or IP allowlist this process could not read as a list must not
/// be treated as "no restriction": the row is unreadable, and the answer is
/// a 500, never a served request.
pub(crate) fn unreadable_allowlist(request_id: &str) -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "this key's model or IP allowlist could not be read",
        request_id,
    )
}

/// Team entitlement: empty =
/// unrestricted; otherwise every entry is either a configured access group,
/// which expands to its member models, or a literal public name. An entry
/// naming a group is *replaced* by the group's members, so a group that
/// shadows a model name does not grant the model itself. Unknown entries
/// expand to nothing — a non-empty list of danglers denies everything.
pub(crate) fn team_entitlement(p: &Principal, cfg: &DpConfig, model: &str) -> bool {
    // Stage B: a delegated call is also bound by the delegating team's
    // entitlement (`docs/delegation.md`, B6).
    // Stage C: within a chain-only agent's chain, the team of every key
    // before it must be entitled too (C4).
    entitled(&p.team_allowed_models, cfg, model)
        && p.delegation
            .as_ref()
            .is_none_or(|d| entitled(&d.team_allowed_models, cfg, model))
        && p.chain_ancestors
            .iter()
            .all(|ancestor| team_entitlement(ancestor, cfg, model))
}

/// A team entitlement list (names and access groups) admits `model`;
/// empty = unrestricted.
fn entitled(entries: &[String], cfg: &DpConfig, model: &str) -> bool {
    entries.is_empty()
        || entries
            .iter()
            .any(|entry| match cfg.access_group_members.get(entry) {
                Some(members) => members.iter().any(|m| m == model),
                None => entry == model,
            })
}

/// Sovereignty rule: a target is reachable when its region is open to the
/// caller's organization — its own list, or the deployment's `open_regions`
/// (`open`) when it follows the default. `unassigned` never is.
fn region_eligible(p: &Principal, open: RegionSet, region: &str) -> bool {
    p.regions.allows(open, region)
}

/// Whether some organization could be given `region`: every region but
/// `unassigned`. The public login catalog describes models over this alone.
pub(crate) fn region_openable(region: &str) -> bool {
    einfachllm_core::region::OPENABLE.contains(&region)
}

/// What a model offers over the given targets: the narrowest context and
/// output window, the capabilities every declaring target shares, and where
/// its targets run — `regions` in display order, and `region` the one region
/// when they share it, else `mixed`. Shared by `/v1/models` and the public
/// login catalog so the two cannot describe a model differently.
pub(crate) struct ModelSpec {
    pub(crate) context_length: Option<u64>,
    pub(crate) max_output_tokens: Option<u64>,
    pub(crate) capabilities: Vec<String>,
    pub(crate) region: &'static str,
    pub(crate) regions: Vec<&'static str>,
}

pub(crate) fn model_spec(targets: &[&Target]) -> ModelSpec {
    let context_length = targets.iter().filter_map(|t| t.context_length).min();
    let max_output_tokens = targets.iter().filter_map(|t| t.max_output_tokens).min();
    let mut capabilities: Vec<String> = targets
        .iter()
        .filter(|t| !t.capabilities.is_empty())
        .map(|t| t.capabilities.clone())
        .reduce(|shared, next| shared.into_iter().filter(|c| next.contains(c)).collect())
        .unwrap_or_default();
    capabilities.sort();
    let regions: Vec<&'static str> = einfachllm_core::region::REGIONS
        .iter()
        .filter(|r| targets.iter().any(|t| t.region == **r))
        .copied()
        .collect();
    let region = match regions.as_slice() {
        [one] => one,
        [] => "unassigned",
        _ => "mixed",
    };
    ModelSpec {
        context_length,
        max_output_tokens,
        capabilities,
        region,
        regions,
    }
}

/// One `/v1/models` card: the OpenAI fields, plus what a client needs to
/// size a request and estimate its cost — the window, the completion
/// ceiling, the declared capabilities, the region and the price rule. Only
/// the caller's region-eligible targets contribute, so the card describes
/// what this key would actually be served.
///
/// An alias answers with the bounds its targets guarantee: the smallest
/// declared window and ceiling, the capabilities every declaring target
/// shares, and where its targets run (`regions`, and `region`: the one
/// region they share, else `mixed`). Prices are per target and an alias inherits its
/// serving target's, so an alias carries none — a client cannot know which
/// target will serve it.
fn model_card(
    name: &str,
    cfg: &ModelCfg,
    principal: &Principal,
    open: RegionSet,
    currency: &str,
    created: u64,
    responses_state_enabled: bool,
) -> serde_json::Value {
    let targets: Vec<&Target> = cfg
        .targets
        .iter()
        .filter(|t| region_eligible(principal, open, &t.region))
        .collect();
    let ModelSpec {
        context_length,
        max_output_tokens,
        capabilities,
        region,
        regions,
    } = model_spec(&targets);
    let mut card = serde_json::json!({
        "id": name,
        "object": "model",
        "created": created,
        "owned_by": "einfachllm",
        "kind": if cfg.direct { "model" } else { "alias" },
        "description": cfg.description,
        "region": region,
        "regions": regions,
        "context_length": context_length,
        "max_output_tokens": max_output_tokens,
        "capabilities": capabilities,
        "response_state": crate::responses_state::state_owner(&targets, responses_state_enabled),
        "input_price": serde_json::Value::Null,
        "output_price": serde_json::Value::Null,
        "cached_input_price": serde_json::Value::Null,
        "cache_write_price": serde_json::Value::Null,
        "reasoning_output_price": serde_json::Value::Null,
        "currency": currency,
    });
    if let (true, Some(target)) = (cfg.direct, targets.first()) {
        card["input_price"] = serde_json::json!(target.input_price);
        card["output_price"] = serde_json::json!(target.output_price);
        // The cached price as the row would bill it: the entry's own, else
        // the ratio applied to the input side (a client-side estimate
        // then mirrors the gateway's formula without knowing the ratio).
        card["cached_input_price"] = serde_json::json!(target
            .cached_input_price
            .or(target.input_price.map(|p| p * target.cache_ratio)));
        card["cache_write_price"] = serde_json::json!(target.cache_write_price);
        card["reasoning_output_price"] = serde_json::json!(target.reasoning_output_price);
    }
    card
}

/// A dispatch loop outcome: a fully buffered response, or a committed stream.
enum Picked<'a> {
    Buffered(&'a Target, StatusCode, String, Bytes),
    Streaming(&'a Target, reqwest::Response),
}

/// One candidate's dispatch: committed (return it to the client), a terminal
/// upstream error (rewrap and return — the request itself is bad, no
/// fallback), or transient (record `last` and try the next candidate).
enum Attempt<'a> {
    Picked(Picked<'a>),
    Terminal {
        target: &'a Target,
        status: StatusCode,
        /// The error object's `type`: `upstream_error` for a provider's own
        /// refusal, `invalid_request_error` for a body this side could not
        /// dispatch to the target at all.
        kind: &'static str,
        detail: String,
    },
    Transient {
        status: u16,
        detail: String,
    },
}

#[derive(Clone)]
enum ProviderPolicyDenied {
    Rate(ScopedLimitExceeded),
    Cost(ScopedCostExceeded),
}

/// The assembled completion of a buffered chat
/// response — `choices[0].message.content` when it is a string.
fn openai_message_text(parsed: &serde_json::Value) -> Option<String> {
    parsed
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .map(str::to_owned)
}

fn protocol_str(target: &Target) -> &'static str {
    match target.protocol {
        Protocol::OpenAi => "openai",
        Protocol::Anthropic => "anthropic",
        Protocol::Bedrock => "bedrock",
        Protocol::BedrockConverse => "bedrock_converse",
        Protocol::Azure => "azure",
        Protocol::Vertex => "vertex",
    }
}

/// Whether any message, content part, or tool definition carries an Anthropic
/// prompt-caching marker.
fn has_cache_control(payload: &serde_json::Value) -> bool {
    let marked = |v: &serde_json::Value| {
        v.as_object()
            .is_some_and(|o| o.contains_key("cache_control"))
    };
    let messages = payload.get("messages").and_then(|m| m.as_array());
    let in_messages = messages.into_iter().flatten().any(|m| {
        marked(m)
            || m.get("content")
                .and_then(|c| c.as_array())
                .into_iter()
                .flatten()
                .any(marked)
    });
    in_messages
        || payload
            .get("tools")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
            .any(marked)
}

/// Remove Anthropic prompt-caching markers before an OpenAI-protocol dispatch
/// (the gateway's `strip_cache_control`): a strict OpenAI-compatible server
/// may 400 on the unknown key. `None` when no marker is present — the hot
/// path, no copy; a marked body is cloned so an Anthropic target later in
/// the fallback order still sees the markers.
fn strip_cache_control(payload: &serde_json::Value) -> Option<serde_json::Value> {
    if !has_cache_control(payload) {
        return None;
    }
    let mut stripped = payload.clone();
    if let Some(messages) = stripped.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for message in messages.iter_mut() {
            let Some(obj) = message.as_object_mut() else {
                continue;
            };
            obj.remove("cache_control");
            if let Some(parts) = obj.get_mut("content").and_then(|c| c.as_array_mut()) {
                for part in parts.iter_mut() {
                    if let Some(part) = part.as_object_mut() {
                        part.remove("cache_control");
                    }
                }
            }
        }
    }
    if let Some(tools) = stripped.get_mut("tools").and_then(|t| t.as_array_mut()) {
        for tool in tools.iter_mut() {
            if let Some(tool) = tool.as_object_mut() {
                tool.remove("cache_control");
            }
        }
    }
    Some(stripped)
}

/// The body one target receives: the model entry's `parameter_drop` then
/// `parameter_override`, and — for OpenAI-protocol
/// upstreams — Anthropic caching markers stripped. `None` when nothing
/// changes (the hot path, no copy); the shared payload is never mutated, so
/// the next candidate starts from the client's body again, like the gateway's
/// per-candidate `dict(parsed)`.
///
/// A forced completion ceiling replaces the client's other spellings of it
/// (`route_ceiling_keys`): the adapters read `max_completion_tokens` before
/// `max_tokens`, so an override of the latter would otherwise ride along
/// unread beside a translated Responses or modern-SDK body's
/// `max_completion_tokens` while the accounting bills the override as
/// forced. Stripping the siblings makes the wire the figure that is billed.
fn upstream_body(
    payload: &serde_json::Value,
    target: &Target,
    endpoint: Endpoint,
) -> Option<serde_json::Value> {
    let mut body: Option<serde_json::Value> = None;
    if !target.parameter_drop.is_empty() || !target.parameter_override.is_empty() {
        let mut owned = payload.clone();
        if let Some(obj) = owned.as_object_mut() {
            for key in &target.parameter_drop {
                obj.remove(key);
            }
            let ceilings = route_ceiling_keys(target, endpoint);
            if ceilings
                .iter()
                .any(|key| target.parameter_override.contains_key(*key))
            {
                for key in ceilings {
                    obj.remove(*key);
                }
            }
            for (key, value) in &target.parameter_override {
                obj.insert(key.clone(), value.clone());
            }
        }
        body = Some(owned);
    }
    if target.protocol.openai_wire() {
        if let Some(stripped) = strip_cache_control(body.as_ref().unwrap_or(payload)) {
            body = Some(stripped);
        }
    }
    body
}

/// 408/409 are transient like 5xx, not the
/// client's fault: retry the same target, then fall back.
fn transient_status(code: u16) -> bool {
    code >= 500 || code == 408 || code == 409
}

/// The upstream client for a target: the shared one, or — for a provider
/// with its own `read_timeout_seconds` — one built with that bound, kept per
/// distinct value.
pub(crate) fn client_for(state: &AppState, target: &Target) -> reqwest::Client {
    let Some(secs) = target.read_timeout_secs else {
        return state.client.clone();
    };
    let key = (secs * 1000.0) as u64;
    let mut clients = state.clients.lock().expect("clients lock");
    clients
        .entry(key)
        .or_insert_with(|| {
            state
                .upstream_pool
                .client(Duration::from_secs_f64(secs))
                .unwrap_or_else(|_| state.client.clone())
        })
        .clone()
}

/// The gateway's upstream-model check (`settings.upstream_model_check:
/// warn`): a response naming a different model than the one dispatched is
/// logged and audited (`upstream.model_mismatch`, target
/// `provider: dispatched -> got`), never blocked — some local servers answer
/// with whatever is loaded. Content-free, like every row.
fn warn_model_mismatch(
    state: &AppState,
    config: &DpConfig,
    ctx: &RequestCtx,
    target: &Target,
    got: Option<&str>,
) {
    if !config.upstream_model_check {
        return;
    }
    // An empty `model` is an upstream saying nothing, not an upstream
    // naming another model: Azure v1's stream preface and some
    // OpenAI-compatible servers send one, and flagging it audits a
    // divergence (`... -> `) on every streamed request.
    if let Some(got) = got.filter(|got| !got.trim().is_empty()) {
        if routing::model_diverges(&target.upstream_model, got) {
            // The decision reads the raw value; only the log line and the
            // audit target carry the capped form below — the string is
            // upstream-controlled, and an unbounded one could fill a log line
            // or an audit row.
            let got = truncate_upstream_model(got);
            eprintln!(
                "provider {} answered with model {got:?} instead of the dispatched {:?} — the upstream is serving a different model than requested",
                target.provider_id, target.upstream_model
            );
            audit_denial(
                state,
                &ctx.principal,
                "upstream.model_mismatch",
                &format!("{}: {} -> {got}", target.provider_id, target.upstream_model),
                &ctx.request_id,
            );
        }
    }
}

/// A model id an upstream named, capped before it reaches a log line or an
/// audit row: a model id is a short token, so anything longer is not one, and
/// the value is chosen by the upstream. Characters are taken, not bytes, so a
/// multibyte id is never cut mid-character.
fn truncate_upstream_model(got: &str) -> String {
    const MAX_CHARS: usize = 64;
    if got.chars().count() <= MAX_CHARS {
        return got.to_owned();
    }
    format!("{}…", got.chars().take(MAX_CHARS).collect::<String>())
}

/// Dispatch to one candidate, retrying transient failures with jittered
/// exponential backoff, parking on 429 (no same-target retry — the upstream
/// said "later", not "broken"), and rewrapping terminal 4xx bodies. Health is
/// settled here for buffered outcomes; streaming settles in the finalizers
/// (a 2xx status line is not yet a delivered response). The caller owns the
/// provider slot. `asked` is true while the provider may be working on an
/// attempt it will bill (see [`UnansweredCall`]).
#[allow(clippy::too_many_arguments)]
async fn dispatch_target<'a>(
    state: &Arc<AppState>,
    payload: &mut serde_json::Value,
    target: &'a Target,
    endpoint: Endpoint,
    model: &str,
    config: &DpConfig,
    stream: bool,
    deadline: Option<Duration>,
    started: Instant,
    beta: Option<&HeaderValue>,
    timeline: &mut Timeline,
    propagate: bool,
    session: Option<&str>,
    request_id: &str,
    asked: &AtomicBool,
) -> Attempt<'a> {
    let retries = config.retries_per_target;
    let backoff = config.retry_backoff_base_secs;
    let breaker = BreakerSettings::from_config(config);
    let park_ceiling = Duration::from_secs_f64(config.provider_cooldown_secs);
    let first_byte = target
        .first_byte_timeout_secs
        .or(config.first_byte_timeout_secs)
        .map(Duration::from_secs_f64);
    let unreachable = || {
        (
            502u16,
            format!("provider '{}' unreachable", target.provider_id),
        )
    };
    let mut last = unreachable();
    // Whether the last attempt could not even connect: the provider's fault,
    // whichever model was asked for.
    let mut no_connection = false;
    let key = health_key(target);
    // A Messages request bound for an OpenAI-protocol target, and a
    // Responses request bound for any target that does not serve Responses
    // natively, are translated into the chat shape *before* the route
    // params and the cache-marker strip apply, so both see the shape they
    // are written for (a marker on an Anthropic `system` block would
    // otherwise survive into the chat body).
    let translate_responses = endpoint == Endpoint::Responses && !responses_native(target);
    // A message the translation has no form for is the client's error, not
    // something to leave out: the model would answer without it. (A Converse
    // target checks a Messages body where it re-shapes it.)
    let refused_role = match (endpoint, target.protocol.openai_wire()) {
        (Endpoint::Messages, true) => crate::messages::untranslatable_role(payload),
        (Endpoint::Chat, false) => anthropic::untranslatable_role(payload),
        _ => None,
    };
    if let Some(detail) = refused_role {
        return Attempt::Terminal {
            target,
            status: StatusCode::BAD_REQUEST,
            kind: "invalid_request_error",
            detail,
        };
    }
    let shaped: std::borrow::Cow<'_, serde_json::Value> =
        if endpoint == Endpoint::Messages && target.protocol.openai_wire() {
            std::borrow::Cow::Owned(crate::messages::messages_body_to_openai(payload))
        } else if translate_responses {
            match crate::responses_translate::responses_body_to_chat(payload) {
                Ok(mut chat) => {
                    if stream {
                        // The translation back reads the usage chunk into
                        // `response.completed`; billing reads it too.
                        chat["stream_options"] = serde_json::json!({"include_usage": true});
                    }
                    std::borrow::Cow::Owned(chat)
                }
                // The request itself cannot be served this way (a
                // `previous_response_id` this side keeps no state for): the
                // client's error, with no fallback to another target.
                Err(detail) => {
                    return Attempt::Terminal {
                        target,
                        status: StatusCode::BAD_REQUEST,
                        kind: "invalid_request_error",
                        detail,
                    }
                }
            }
        } else {
            std::borrow::Cow::Borrowed(payload)
        };
    let body = upstream_body(&shaped, target, endpoint);
    let body = body.as_ref().unwrap_or(&shaped);
    // A Converse target's body is built once: the Messages shape (the
    // client's own on the Messages ingress, the OpenAI translation
    // elsewhere) re-shaped for Converse. Content Converse has no form for is
    // the client's request, refused like an untranslatable Responses one.
    let converse_body = if target.protocol == Protocol::BedrockConverse {
        let messages_shape = if endpoint == Endpoint::Messages {
            std::borrow::Cow::Borrowed(body)
        } else {
            std::borrow::Cow::Owned(anthropic::openai_body_to_anthropic(body))
        };
        match crate::converse::messages_body_to_converse(&messages_shape) {
            Ok(converse) => Some(serde_json::to_vec(&converse).expect("serializable")),
            Err(detail) => {
                return Attempt::Terminal {
                    target,
                    status: StatusCode::BAD_REQUEST,
                    kind: "invalid_request_error",
                    detail,
                }
            }
        }
    } else {
        None
    };
    // The native passthrough: the Messages ingress reaches an Anthropic or
    // Bedrock target with the client's own body — thinking, betas, block
    // types this side has no name for, all as sent. Every other surface
    // reaches those targets through the OpenAI → Messages translation. (A
    // Converse target's body is built above; `native` still decides that its
    // answer, re-told as Messages, is relayed as Messages.)
    let native = endpoint == Endpoint::Messages;
    // The OpenAI-protocol path: a translated Responses request is a chat
    // completion on the wire.
    let openai_path = if translate_responses {
        Endpoint::Chat.path()
    } else {
        endpoint.openai_path()
    };
    let client = client_for(state, target);

    for attempt in 0..=retries {
        // A retry past the deadline would only add another timeout's worth
        // of waiting. This is the deadline's answer, not the last attempt's:
        // with no candidate left, `last` is what the client gets.
        if attempt > 0 && out_of_time(started, deadline) {
            last = deadline_exceeded();
            break;
        }
        let mut request = match target.protocol {
            Protocol::OpenAi => client
                .post(format!("{}{}", base_url(target), openai_path))
                .json(body),
            Protocol::Azure => {
                // The OpenAI body on Azure's v1 path, with the resource key
                // in `api-key` or a minted Entra ID bearer. A credential that
                // cannot be had is this target's failure: the next candidate
                // gets its turn.
                let credential =
                    match azure::auth_header(&state.azure_tokens, &state.client, target).await {
                        Ok(credential) => credential,
                        Err(detail) => {
                            last = (502, detail);
                            break;
                        }
                    };
                client
                    .post(azure::endpoint_url(base_url(target), openai_path))
                    .header(credential.0, credential.1)
                    .json(body)
            }
            Protocol::Vertex => {
                // The same OpenAI body on Vertex's /openai/v1 compatibility
                // path, with an OAuth2 bearer minted from the provider's
                // service-account key. A credential that cannot be minted is
                // this target's failure: the next candidate gets its turn.
                let Some(sa_json) = target.google_service_account_json.as_deref() else {
                    last = (
                        502,
                        format!(
                            "provider '{}' has no Vertex credentials",
                            target.provider_id
                        ),
                    );
                    break;
                };
                let credential =
                    match vertex::auth_header(&state.vertex_tokens, &state.client, target, sa_json)
                        .await
                    {
                        Ok(credential) => credential,
                        Err(detail) => {
                            last = (502, detail);
                            break;
                        }
                    };
                client
                    .post(vertex::openai_endpoint(base_url(target), openai_path))
                    .header(credential.0, credential.1)
                    .json(body)
            }
            Protocol::Anthropic => {
                // OpenAI → Messages body translation (or the client's own
                // Messages body, natively); auth is `x-api-key` plus the
                // pinned anthropic-version, not a bearer token. Only chat and
                // Messages reach an Anthropic target: the feature endpoints'
                // candidate filter removed them before dispatch.
                let request = client
                    .post(format!("{}{}", base_url(target), anthropic::MESSAGES_PATH))
                    .header("anthropic-version", anthropic::ANTHROPIC_VERSION);
                let request = match beta.filter(|_| native) {
                    Some(beta) => request.header("anthropic-beta", beta),
                    None => request,
                };
                if native {
                    request.json(body)
                } else {
                    request.json(&anthropic::openai_body_to_anthropic(body))
                }
            }
            Protocol::Bedrock => {
                // The same Messages body inside the Bedrock envelope: model
                // id in the URL, SigV4 over the exact bytes sent, and the
                // response encoding chosen by Accept (identity, so the frame
                // decoder reads the stream raw).
                let Some(creds) = bedrock::Credentials::of(target) else {
                    last = (
                        502,
                        format!("provider '{}' has no AWS credentials", target.provider_id),
                    );
                    break;
                };
                let url = bedrock::invoke_url(base_url(target), &target.upstream_model, stream);
                let envelope = if native {
                    bedrock::messages_body_to_bedrock(
                        body,
                        beta.and_then(|value| value.to_str().ok()),
                    )
                } else {
                    bedrock::openai_body_to_bedrock(body)
                };
                let bytes = serde_json::to_vec(&envelope).expect("serializable");
                let Some(signed_headers) =
                    bedrock::sigv4_headers(&url, &bytes, &creds, chrono::Utc::now())
                else {
                    last = (
                        502,
                        format!(
                            "provider '{}' has a base_url SigV4 cannot sign",
                            target.provider_id
                        ),
                    );
                    break;
                };
                let mut signed = client.post(&url);
                for (name, value) in signed_headers {
                    signed = signed.header(name, value);
                }
                signed
                    .header(
                        header::ACCEPT,
                        if stream {
                            "application/vnd.amazon.eventstream"
                        } else {
                            "application/json"
                        },
                    )
                    .header(header::ACCEPT_ENCODING, "identity")
                    .body(bytes)
            }
            Protocol::BedrockConverse => {
                // The Converse body, signed like InvokeModel; the stream
                // arrives in the same event-stream frames.
                let Some(creds) = bedrock::Credentials::of(target) else {
                    last = (
                        502,
                        format!("provider '{}' has no AWS credentials", target.provider_id),
                    );
                    break;
                };
                let url =
                    crate::converse::converse_url(base_url(target), &target.upstream_model, stream);
                let bytes = converse_body.clone().expect("built for this protocol");
                let Some(signed_headers) =
                    bedrock::sigv4_headers(&url, &bytes, &creds, chrono::Utc::now())
                else {
                    last = (
                        502,
                        format!(
                            "provider '{}' has a base_url SigV4 cannot sign",
                            target.provider_id
                        ),
                    );
                    break;
                };
                let mut signed = client.post(&url);
                for (name, value) in signed_headers {
                    signed = signed.header(name, value);
                }
                signed
                    .header(
                        header::ACCEPT,
                        if stream {
                            "application/vnd.amazon.eventstream"
                        } else {
                            "application/json"
                        },
                    )
                    .header(header::ACCEPT_ENCODING, "identity")
                    .body(bytes)
            }
        };
        if let Some(key) = &target.api_key {
            request = match target.protocol {
                Protocol::Anthropic => request.header("x-api-key", key),
                Protocol::OpenAi => request.bearer_auth(key),
                // The loader refuses `api_key` on a bedrock provider.
                Protocol::Bedrock | Protocol::BedrockConverse => request,
                // Already set as `api-key` (never a bearer: Azure reads it
                // there), or replaced by an Entra ID token.
                Protocol::Azure => request,
                // The loader refuses `api_key` on a vertex provider; the
                // credential is the minted bearer set above.
                Protocol::Vertex => request,
            };
        }
        // OpenCode Go refuses a request without its session header; the
        // header goes only to that host, never to other providers. Any wire
        // protocol: OpenCode serves its Claude models on the Messages shape.
        if !matches!(
            target.protocol,
            Protocol::Bedrock | Protocol::BedrockConverse
        ) {
            if let Some(value) = opencode_session_header(base_url(target), session, request_id) {
                request = request.header("x-opencode-session", value);
            }
        }
        let sent = Instant::now();
        let attempt_span = timeline.upstream_sending(sent);
        // The attempt's own span as the upstream's parent, so a provider that
        // traces joins this request's trace. Never on Bedrock: the request
        // is SigV4-signed as built, and AWS traces by its own header.
        if propagate
            && !matches!(
                target.protocol,
                Protocol::Bedrock | Protocol::BedrockConverse
            )
        {
            if let Some(traceparent) = attempt_span.and_then(|span| timeline.traceparent(span)) {
                request = request.header("traceparent", traceparent);
            }
        }
        // The wait for headers is bounded by the first-byte timeout and by
        // what is left of the request deadline, whichever ends first: an
        // attempt started just before the deadline must not hold the slot
        // for a whole provider timeout past it.
        let remaining = deadline.map(|d| d.saturating_sub(started.elapsed()));
        let wait = match (first_byte, remaining) {
            (Some(limit), Some(left)) => Some(limit.min(left)),
            (limit, None) => limit,
            (None, left) => left,
        };
        // Whether the deadline, not the provider's own timeout, is what
        // bounds this wait: running out then says nothing about the provider.
        let deadline_bound = matches!((first_byte, remaining),
            (Some(limit), Some(left)) if left < limit)
            || matches!((first_byte, remaining), (None, Some(_)));
        asked.store(true, Ordering::Relaxed);
        let outcome = match wait {
            Some(limit) => match tokio::time::timeout(limit, request.send()).await {
                Ok(result) => result.map_err(|err| err.is_connect()),
                Err(_) => Err(false), // first-byte timeout: a transport failure
            },
            None => request.send().await.map_err(|err| err.is_connect()),
        };
        no_connection = matches!(outcome, Err(true));
        let attributes = match attempt_span {
            Some(_) => vec![
                ("provider", target.provider_id.clone()),
                ("upstream_model", target.upstream_model.clone()),
                ("attempt", attempt.to_string()),
            ],
            None => Vec::new(),
        };
        // Only a 2xx is billed; its body is still to be read.
        if !matches!(&outcome, Ok(resp) if resp.status().is_success()) {
            asked.store(false, Ordering::Relaxed);
        }
        timeline.upstream_answered(
            sent,
            attempt_span,
            attributes,
            outcome.as_ref().ok().map(|resp| resp.status().as_u16()),
        );
        let resp = match outcome {
            Err(_) => {
                if out_of_time(started, deadline) {
                    if attempt == 0 && deadline_bound {
                        // The first attempt never got its provider timeout:
                        // an earlier candidate spent the deadline, and this
                        // one was cut off mid-wait. Not its failure, and not
                        // a consumed half-open trial (`settle_slot`).
                        let (status, detail) = deadline_exceeded();
                        return Attempt::Transient { status, detail };
                    }
                    last = deadline_exceeded();
                    break;
                }
                last = unreachable();
                continue_or_backoff(attempt, retries, backoff, started, deadline).await;
                continue;
            }
            Ok(resp) => resp,
        };
        // Time to first byte, on every headers arrival (`guard.record_latency`):
        // the model's for the demotion, the provider's for display. Any answer
        // proves the provider can be reached.
        {
            let seconds = sent.elapsed().as_secs_f64();
            let mut health = state.health.lock().expect("health lock");
            health.record_latency(&key, seconds);
            health.record_latency(&target.provider_id, seconds);
            health.record_success(&target.provider_id, breaker);
        }
        let code = resp.status().as_u16();
        if code == 401 && target.protocol == Protocol::Azure {
            // A revoked or rotated principal: the next request mints anew
            // rather than presenting the cached token until it expires.
            state.azure_tokens.forget(&target.provider_id);
        }
        if code == 401 && target.protocol == Protocol::Vertex {
            // A revoked or rotated service account: the next request mints
            // anew rather than presenting the cached token until it expires.
            state.vertex_tokens.forget(&target.provider_id);
        }
        if code == 429 {
            // Over its own quota: park it and hand the request to the next
            // candidate. Retrying the same target now would only 429 again.
            let hint = resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let detail = match read_bounded(resp, state.max_response_bytes).await {
                Ok(body) => upstream_error_detail(&target.provider_id, &body[..]),
                Err(()) => upstream_error_detail(&target.provider_id, &[]),
            };
            let delay = hint.map_or(park_ceiling, |d| d.min(park_ceiling));
            state.health.lock().expect("health lock").park(&key, delay);
            // Tell the peers: one pod discovering a throttled provider should
            // spare the others their own 429 (write-through, never awaited).
            if let Some(sync) = &state.cooldowns {
                sync.publish(&key, delay.as_secs_f64());
            }
            return Attempt::Transient {
                status: 429,
                detail,
            };
        }
        if transient_status(code) {
            let detail = match read_bounded(resp, state.max_response_bytes).await {
                Ok(body) => upstream_error_detail(&target.provider_id, &body[..]),
                Err(()) => upstream_error_detail(&target.provider_id, &[]),
            };
            last = (code, detail);
            continue_or_backoff(attempt, retries, backoff, started, deadline).await;
            continue;
        }
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status.is_success() && stream {
            // Committed: health settles when the relayed stream finishes.
            return Attempt::Picked(Picked::Streaming(target, resp));
        }
        let default_content_type = if endpoint == Endpoint::Speech {
            "application/octet-stream"
        } else {
            "application/json"
        };
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(default_content_type)
            .to_owned();
        match read_bounded(resp, state.max_response_bytes).await {
            Ok(bytes) => {
                if status.is_success() {
                    // A Converse answer is first re-shaped into the Messages
                    // object the model would have answered; from there it
                    // is one of the Messages protocols.
                    let bytes = if target.protocol == Protocol::BedrockConverse {
                        crate::converse::translate_buffered(&bytes, &target.upstream_model)
                            .map(Bytes::from)
                            .unwrap_or_default()
                    } else {
                        bytes
                    };
                    let bytes = if matches!(
                        target.protocol,
                        Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse
                    ) {
                        // A 2xx whose body is not a Messages object is a
                        // failed dispatch (the gateway's relay falls back the
                        // same way), not a success to relay. Bedrock's
                        // InvokeModel answers the model's native Messages
                        // object, so the one translation serves both — and
                        // the native ingress relays that object as it is.
                        let translated = if native {
                            serde_json::from_slice::<serde_json::Value>(&bytes)
                                .ok()
                                .filter(serde_json::Value::is_object)
                                .map(|_| bytes.clone())
                        } else {
                            anthropic::translate_buffered(&bytes, model).map(Bytes::from)
                        };
                        match translated {
                            Some(translated) => translated,
                            None => {
                                last = (
                                    502,
                                    format!(
                                        "provider '{}' returned an unusable response body",
                                        target.provider_id
                                    ),
                                );
                                break;
                            }
                        }
                    } else {
                        bytes
                    };
                    state
                        .health
                        .lock()
                        .expect("health lock")
                        .record_success(&key, breaker);
                    return Attempt::Picked(Picked::Buffered(target, status, content_type, bytes));
                }
                // Terminal upstream error (the request itself is bad): the
                // gateway rewraps it — detail capped, upstream body dropped —
                // and does not fall back; neither do we.
                let detail = upstream_error_detail(&target.provider_id, &bytes);
                return Attempt::Terminal {
                    target,
                    status,
                    kind: "upstream_error",
                    detail,
                };
            }
            Err(_) if status.is_success() => {
                // Broken body on a 2xx: a delivered-outcome failure (the
                // gateway's `guard.finish(ok=False)` rule) — retryable.
                last = (
                    502,
                    format!("provider '{}' broke the response body", target.provider_id),
                );
                asked.store(false, Ordering::Relaxed);
                continue_or_backoff(attempt, retries, backoff, started, deadline).await;
                continue;
            }
            Err(_) => {
                // Broken body on an error response: relay the status, rewrap
                // with the generic detail.
                let detail = upstream_error_detail(&target.provider_id, b"");
                return Attempt::Terminal {
                    target,
                    status,
                    kind: "upstream_error",
                    detail,
                };
            }
        }
    }
    settle_failure(state, target, breaker, no_connection);
    Attempt::Transient {
        status: last.0,
        detail: last.1,
    }
}

/// Free the slot the way the attempt's outcome calls for: a committed
/// stream keeps it until its finalizer runs; a terminal 4xx, a 429 or a
/// deadline cut-off said nothing about the provider's health, so a half-open
/// trial is handed back rather than consumed (an upstream-answered 504 has
/// already settled health, and cancelling after that is a plain release);
/// everything else settled health and just releases.
fn settle_slot(slot: SlotGuard, attempt: &Attempt<'_>) {
    match attempt {
        Attempt::Picked(Picked::Streaming(..)) => slot.handoff(),
        Attempt::Terminal { .. }
        | Attempt::Transient {
            status: 429 | 504, ..
        } => slot.cancel(),
        _ => slot.release(),
    }
}

/// A provider call whose answer has not come back yet. Dropped in that state,
/// because the client went away or the shutdown drain ended the request, it
/// records what the call is taken to have cost: the provider was asked and
/// bills it, and nobody will ever see the usage it reports. The estimate is the
/// one an answer without usage gets.
struct UnansweredCall {
    state: Arc<AppState>,
    ctx: RequestCtx,
    target: Target,
    endpoint: Endpoint,
    rerank_estimate: i64,
    stream: bool,
    hold: Option<HoldGuard>,
    /// Whether the provider has been asked and not yet refused.
    asked: AtomicBool,
}

impl UnansweredCall {
    fn new(
        state: &Arc<AppState>,
        ctx: &RequestCtx,
        target: &Target,
        endpoint: Endpoint,
        payload: &serde_json::Value,
        stream: bool,
        hold: Option<HoldGuard>,
    ) -> Self {
        let rerank_estimate = match endpoint {
            Endpoint::Rerank => estimate_rerank_tokens(payload),
            _ => 0,
        };
        Self {
            state: Arc::clone(state),
            ctx: ctx.clone(),
            target: target.clone(),
            endpoint,
            rerank_estimate,
            stream,
            hold,
            asked: AtomicBool::new(false),
        }
    }

    /// The dispatch came back, so the caller settles the request.
    fn answered(mut self) -> Option<HoldGuard> {
        self.asked.store(false, Ordering::Relaxed);
        self.hold.take()
    }
}

impl Drop for UnansweredCall {
    fn drop(&mut self) {
        if !self.asked.load(Ordering::Relaxed) {
            return;
        }
        let (ctx, target) = (&self.ctx, &self.target);
        // 499, "client closed request": an error, because nothing was served.
        let mut event = ctx.event(Some(target), "error", Some(499), self.stream);
        match self.endpoint {
            Endpoint::Chat | Endpoint::Messages | Endpoint::Responses => {
                meter_usage(&mut event, ctx, target, None, true);
            }
            endpoint => {
                meter_feature_usage(
                    &mut event,
                    target,
                    endpoint,
                    &[],
                    self.rerank_estimate,
                    ctx.tpm_reserve,
                );
            }
        }
        event.latency_ms = ctx.started.elapsed().as_millis() as i64;
        let (tokens_in, tokens_out) = (event.tokens_in, event.tokens_out);
        let cost = event.cost;
        self.state.meter.record_settling(event, self.hold.take());
        settle_rate_limits(
            &self.state,
            ctx,
            tokens_in,
            tokens_out,
            true,
            false,
            false,
            Some(target.provider_id.clone()),
        );
        self.state.metrics.record_call(
            &call_labels(ctx, Some(target)),
            "error",
            tokens_in,
            tokens_out,
            0,
            cost,
            ctx.started.elapsed().as_secs_f64(),
            None,
            ctx.call_timing(Some(target)),
        );
    }
}

/// `continue_or_backoff`: sleep the jittered backoff when another attempt
/// remains and the deadline has not passed (no-op otherwise).
async fn continue_or_backoff(
    attempt: u32,
    retries: u32,
    backoff: f64,
    started: Instant,
    deadline: Option<Duration>,
) {
    if attempt >= retries || out_of_time(started, deadline) {
        return;
    }
    if backoff > 0.0 {
        // Never sleep past the deadline: the loop answers 504 on waking,
        // and the slot is held for the whole wait.
        let mut delay = backoff_delay(backoff, attempt);
        if let Some(deadline) = deadline {
            delay = delay.min(deadline.saturating_sub(started.elapsed()));
        }
        tokio::time::sleep(delay).await;
    }
}

/// The request body, buffered against the live `max_request_body_bytes`
/// (the request pre-check's bound): over-limit bodies get the gateway's
/// exact 413, unreadable ones a 400.
#[allow(clippy::result_large_err)] // `Response` errors are the handler shape
pub async fn read_request_body(
    body: Body,
    max_bytes: usize,
    request_id: &str,
) -> Result<Bytes, Response> {
    axum::body::to_bytes(body, max_bytes).await.map_err(|err| {
        let over_limit = err
            .into_inner()
            .downcast_ref::<http_body_util::LengthLimitError>()
            .is_some();
        if over_limit {
            error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request_error",
                &format!("request body exceeds {max_bytes} bytes"),
                request_id,
            )
        } else {
            error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "request body could not be read",
                request_id,
            )
        }
    })
}

/// The most of a client attribution header that is kept: these are log tags
/// that land in usage rows and span sinks, and an uncapped value would let a
/// client write a prompt's worth of text into a record that must stay
/// content-free.
const HEADER_TAG_MAX_CHARS: usize = 256;

fn header_tag(headers: &HeaderMap, name: &str) -> Option<String> {
    let name = axum::http::HeaderName::from_bytes(name.as_bytes()).ok()?;
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(HEADER_TAG_MAX_CHARS).collect())
}

/// The config-owned half of the named policies, read off the live snapshot.
/// The gateway rebuilds its `ScopedLimiter` on reload; here the buckets live
/// in the limiter and only this table is rebuilt, which keeps a reload from
/// handing every scope a fresh full allowance.
pub(crate) fn policy_catalog(config: &DpConfig) -> PolicyCatalog {
    PolicyCatalog {
        policies: config.limit_policies.clone(),
        by_model: config.model_limit_policies.clone(),
        by_provider: config.provider_limit_policies.clone(),
        default_member: config.default_limit_policy_member.clone(),
        budgets: config.budget_policies.clone(),
        budget_by_model: config.model_budget_policies.clone(),
        budget_by_provider: config.provider_budget_policies.clone(),
        default_member_budget: config.default_budget_policy_member.clone(),
    }
}

/// Count one failed dispatch against the model that was asked for and, when no
/// connection could be made, against its provider as well, and tell the peers
/// what that opened.
fn settle_failure(
    state: &Arc<AppState>,
    target: &Target,
    breaker: BreakerSettings,
    no_connection: bool,
) {
    let key = health_key(target);
    let ids = [Some(&key), no_connection.then_some(&target.provider_id)];
    for id in ids.into_iter().flatten() {
        let opened = state
            .health
            .lock()
            .expect("health lock")
            .record_failure(id, breaker);
        share_cooldown(state, id, opened);
    }
}

/// Share a cooldown this pod just opened with its peers, when a shared store
/// is configured. A breaker open is replicated as a *park* on the receiving
/// side, so it expires on its own without touching that pod's half-open
/// trial state.
fn share_cooldown(state: &Arc<AppState>, id: &str, opened: Option<Duration>) {
    if let (Some(sync), Some(cooldown)) = (&state.cooldowns, opened) {
        sync.publish(id, cooldown.as_secs_f64());
    }
}

/// Whether there is anything to decide: a prompt endpoint with a choice of
/// targets. Every other request keeps config order.
fn decidable(endpoint: Endpoint, candidates: &[&Target]) -> bool {
    matches!(
        endpoint,
        Endpoint::Chat | Endpoint::Messages | Endpoint::Responses
    ) && candidates.len() > 1
}

/// The candidate a decision option names.
fn option_index(candidates: &[&Target], name: &str) -> Option<usize> {
    candidates.iter().position(|t| {
        t.decision_option
            .as_ref()
            .is_some_and(|option| option.name == name)
    })
}

/// [`decide`] with session affinity: the target the conversation was given
/// before, else a new decision, which is then remembered. Only a decision
/// that was followed is: one that failed or was not confident leaves the
/// conversation open for the next turn's.
#[allow(clippy::too_many_arguments)]
async fn decide_for_session(
    state: &Arc<AppState>,
    config: &DpConfig,
    principal: &Principal,
    session: &str,
    model: &str,
    decision: &DecisionCfg,
    endpoint: Endpoint,
    payload: &serde_json::Value,
    candidates: &[&Target],
) -> Option<usize> {
    let key = session_targets::key(&principal.team_id, &principal.lineage_id, model, session);
    let held = state.session_targets.get(&key).await;
    if let Some(name) = &held {
        if let Some(index) = option_index(candidates, name) {
            state
                .metrics
                .record_routing_decision(model, name, "remembered");
            return Some(index);
        }
    }
    let index = decide(
        state, config, principal, model, decision, endpoint, payload, candidates,
    )
    .await?;
    let name = &candidates[index].decision_option.as_ref()?.name;
    // Another request of the conversation may have decided meanwhile.
    let kept = state
        .session_targets
        .remember(&key, name, held.as_deref())
        .await;
    option_index(candidates, &kept).or(Some(index))
}

/// Ask a decision alias's model which of `candidates` should lead: the index
/// of its choice, or `None` for config order. Routing never fails on it — a
/// decision that cannot be made, is late or is not confident enough leaves
/// the alias's first target leading.
#[allow(clippy::too_many_arguments)]
async fn decide(
    state: &Arc<AppState>,
    config: &DpConfig,
    principal: &Principal,
    model: &str,
    decision: &DecisionCfg,
    endpoint: Endpoint,
    payload: &serde_json::Value,
    candidates: &[&Target],
) -> Option<usize> {
    let record = |target: &str, result: &str| {
        state.metrics.record_routing_decision(model, target, result);
    };
    let question = decidable(endpoint, candidates)
        .then(|| crate::decision::state(payload))
        .flatten();
    // The decider sees the prompt, so the caller's region ceiling holds for
    // it as for any target.
    let decider = config
        .models
        .get(&decision.model)
        .and_then(|m| m.targets.first())
        .filter(|t| region_eligible(principal, config.open_region_set(), &t.region));
    let (Some(question), Some(decider)) = (question, decider) else {
        record("", "skipped");
        return None;
    };
    let breaker = BreakerSettings::from_config(config);
    let Some(slot) = SlotGuard::acquire(&state.health, decider, breaker.cooldown) else {
        record("", "skipped");
        return None;
    };
    let body = crate::decision::body(decision, &decider.upstream_model, question, candidates);
    let mut request = client_for(state, decider)
        .post(format!("{}{}", base_url(decider), crate::decision::PATH))
        .json(&body);
    if let Some(key) = &decider.api_key {
        request = request.bearer_auth(key);
    }
    let no_connection = AtomicBool::new(false);
    let call = async {
        let response = match request.send().await {
            Ok(response) => response,
            Err(err) => {
                no_connection.store(err.is_connect(), Ordering::Relaxed);
                return Err((true, "unreachable"));
            }
        };
        state
            .health
            .lock()
            .expect("health lock")
            .record_success(&decider.provider_id, breaker);
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err((transient_status(status), "answered with an error status"));
        }
        read_bounded(response, 64 * 1024)
            .await
            .map_err(|()| (true, "sent an unreadable body"))
    };
    let answer = tokio::time::timeout(Duration::from_secs_f64(decision.timeout_secs), call)
        .await
        .unwrap_or(Err((true, "did not answer in time")));
    let read = match answer {
        Ok(bytes) => {
            state
                .health
                .lock()
                .expect("health lock")
                .record_success(&health_key(decider), breaker);
            slot.release();
            serde_json::from_slice(&bytes)
                .ok()
                .and_then(|answer| {
                    crate::decision::read(&answer, candidates, decision.min_confidence)
                })
                .ok_or("named none of the targets")
        }
        Err((true, reason)) => {
            let no_connection = no_connection.load(Ordering::Relaxed);
            settle_failure(state, decider, breaker, no_connection);
            slot.release();
            Err(reason)
        }
        // The server is up and refused this call (a 4xx): no breaker evidence.
        Err((false, reason)) => {
            slot.cancel();
            Err(reason)
        }
    };
    match read {
        Ok((index, confident)) => {
            let named = candidates[index]
                .decision_option
                .as_ref()
                .map_or("", |option| option.name.as_str());
            record(
                named,
                if confident {
                    "chosen"
                } else {
                    "low_confidence"
                },
            );
            confident.then_some(index)
        }
        Err(reason) => {
            eprintln!(
                "alias {model:?}: decision model {:?} {reason}; using config order",
                decision.model
            );
            record("", "failed");
            None
        }
    }
}

/// Every `budget` window that applies to one caller, read and checked before
/// dispatch: the one money check of the admission order.
///
/// A budget policy is a template: the numbers are the caller's own even when
/// another entity names the same policy, because each scope's spend is its
/// own. The member's windows come from the team's member policy or the
/// global member default; the team's and org's from their own attachments;
/// the model's on `/v1` only (the MCP and A2A gateways pass no model — a tool
/// call is not a model). The provider scope is read inside the dispatch loop,
/// once a candidate is chosen ([`check_provider_budget`]).
///
/// The returned reading is what the in-flight hold is placed with, so the
/// reservation re-checks exactly these windows under the holds lock.
/// The tightest per-session budget cap across the caller's member, team, and
/// org budget policies, if any declares a `"session"` window.
pub(crate) fn effective_session_budget_cap(catalog: &PolicyCatalog, p: &Principal) -> Option<f64> {
    let mut cap: Option<f64> = None;
    let mut consider = |body: Option<&einfachllm_core::policy::budget::BudgetBody>| {
        if let Some(win) = body.and_then(|b| b.session()) {
            cap = Some(cap.map_or(win.amount, |c| c.min(win.amount)));
        }
    };
    consider(catalog.member_budget(p.member_budget_policy.as_deref()));
    consider(catalog.budget(p.team_budget_policy.as_deref()));
    if p.org_id.as_deref().is_some_and(|org| !org.is_empty()) {
        consider(catalog.budget(p.org_budget_policy.as_deref()));
    }
    cap
}

/// Whether `target` has authored price rules (used to label `EinfachLLM-Pricing-Status`).
fn target_pricing_status(target: &Target) -> &'static str {
    if target.input_price.is_some() || target.output_price.is_some() {
        "exact"
    } else {
        "unpriced"
    }
}

tokio::task_local! {
    /// Per-request rate/budget headers assembled while the request is being
    /// admitted; `with_limit_headers` copies them onto the response after the
    /// handler (or its error-envelope wrapper) returns.
    static LIMIT_HEADERS: Arc<Mutex<Vec<(&'static str, String)>>>;
}

/// Middleware: install the per-request header slot and attach whatever
/// `push_limit_headers` recorded. Runs outside the handlers so streaming
/// responses and the Anthropic/Gemini error envelopes all carry the headers.
pub(crate) async fn with_limit_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let slot = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
    let mut response = LIMIT_HEADERS.scope(Arc::clone(&slot), next.run(req)).await;
    let pairs = slot.lock().expect("limit headers lock").clone();
    for (name, value) in pairs {
        if let Ok(value) = HeaderValue::from_str(&value) {
            response
                .headers_mut()
                .insert(HeaderName::from_static(name), value);
        }
    }
    response
}

fn push_limit_headers(pairs: Vec<(&'static str, String)>) {
    if pairs.is_empty() {
        return;
    }
    let _ = LIMIT_HEADERS.try_with(|slot| {
        slot.lock().expect("limit headers lock").extend(pairs);
    });
}

/// OpenAI's duration form for `x-ratelimit-reset-*`: `45s`, `1m5s`.
fn format_reset(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

fn headroom_headers(headroom: &RateHeadroom) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(h) = headroom.requests {
        out.push(("x-ratelimit-limit-requests", h.limit.to_string()));
        out.push(("x-ratelimit-remaining-requests", h.remaining.to_string()));
        out.push(("x-ratelimit-reset-requests", format_reset(h.reset_secs)));
    }
    if let Some(h) = headroom.tokens {
        out.push(("x-ratelimit-limit-tokens", h.limit.to_string()));
        out.push(("x-ratelimit-remaining-tokens", h.remaining.to_string()));
        out.push(("x-ratelimit-reset-tokens", format_reset(h.reset_secs)));
    }
    out
}

fn rate_denial_headers(err: &ScopedLimitExceeded) -> Vec<(&'static str, String)> {
    let (limit, remaining, reset) = match err.kind.as_str() {
        "rpm" => (
            "x-ratelimit-limit-requests",
            "x-ratelimit-remaining-requests",
            "x-ratelimit-reset-requests",
        ),
        "tpm" => (
            "x-ratelimit-limit-tokens",
            "x-ratelimit-remaining-tokens",
            "x-ratelimit-reset-tokens",
        ),
        _ => return Vec::new(),
    };
    vec![
        (limit, err.limit.to_string()),
        (remaining, "0".to_owned()),
        (reset, format_reset(err.retry_after.max(0.0).ceil() as u64)),
    ]
}

/// The tightest applicable budget window for this caller, from the same
/// reading the admission check used plus this pod's pending cost and holds.
fn budget_headroom(
    state: &AppState,
    reading: &cost::BudgetReading,
) -> Option<(&'static str, cost::Period, f64)> {
    let mut spent = state.meter.live_spend_many(reading).into_iter();
    let mut best: Option<(&'static str, cost::Period, f64)> = None;
    for scope in &reading.scopes {
        for window in &scope.windows {
            let spent = spent.next().expect("live spend count matches reading");
            let remaining = (window.window.limit - spent).max(0.0);
            if best.is_none_or(|(_, _, tightest)| remaining < tightest) {
                best = Some((scope.scope.label(), window.window.period, remaining));
            }
        }
    }
    best
}

fn budget_headers(
    scope: &'static str,
    period: cost::Period,
    remaining: f64,
    currency: &str,
) -> Vec<(&'static str, String)> {
    let mut out = vec![
        ("einfachllm-budget-remaining", format!("{remaining:.6}")),
        ("einfachllm-budget-scope", scope.to_owned()),
        ("einfachllm-budget-period", period.label().to_owned()),
    ];
    if let Some(at) = cost::resets_at(chrono::Utc::now(), period) {
        out.push((
            "einfachllm-budget-resets-at",
            einfachllm_core::textfmt::utc_timestamp(at),
        ));
    }
    if !currency.is_empty() {
        out.push(("einfachllm-currency", currency.to_owned()));
    }
    out
}

fn budget_exceeded_message(err: &ScopedCostExceeded, now: chrono::DateTime<chrono::Utc>) -> String {
    let mut message = format!("budget exceeded ({}, {})", err.scope, err.period.label());
    if let Some(at) = cost::resets_at(now, err.period) {
        message.push_str(&format!(
            "; resets at {}",
            einfachllm_core::textfmt::utc_timestamp(at)
        ));
    }
    message
}

/// Attach live exact cost & session pricing headers to a non-streamed `/v1` or
/// `/mcp` response:
/// - `einfachllm-request-cost` (when settled before headers are sent)
/// - `einfachllm-session-cost` (when `session_id` is present)
/// - `einfachllm-session-budget-remaining` (when a `"session"` budget cap applies)
/// - `einfachllm-currency`
/// - `einfachllm-pricing-status` (`"exact"` | `"unpriced"`)
pub(crate) async fn with_cost_headers(
    mut response: Response,
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    session_id: Option<&str>,
    request_cost: Option<f64>,
    pricing_status: &'static str,
) -> Response {
    let headers = response.headers_mut();
    if let Some(cost) = request_cost.filter(|c| c.is_finite()) {
        if let Ok(val) = axum::http::HeaderValue::from_str(&format!("{cost:.6}")) {
            headers.insert("einfachllm-request-cost", val);
        }
    }
    if let Ok(val) = axum::http::HeaderValue::from_str(&config.currency) {
        headers.insert("einfachllm-currency", val);
    }
    headers.insert(
        "einfachllm-pricing-status",
        axum::http::HeaderValue::from_static(pricing_status),
    );
    if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
        let scope = cost::BudgetScope::Session {
            key_id: principal.key_id.clone(),
            session_id: sid.to_owned(),
        };
        let now = chrono::Utc::now();
        let scope_reading = cost::read_scope(
            &state.db,
            &state.spend_cache,
            scope,
            &[cost::Window {
                limit: 0.0,
                period: cost::Period::Session,
            }],
            now,
        )
        .await;
        let session_total = scope_reading
            .windows
            .first()
            .map(|w| state.meter.reconciled_scope_spend(&scope_reading, w))
            .unwrap_or(0.0);
        if session_total.is_finite() {
            if let Ok(val) = axum::http::HeaderValue::from_str(&format!("{session_total:.6}")) {
                headers.insert("einfachllm-session-cost", val);
            }
            let catalog = policy_catalog(config);
            if let Some(cap) = effective_session_budget_cap(&catalog, principal) {
                let remaining = (cap - session_total).max(0.0);
                if let Ok(val) = axum::http::HeaderValue::from_str(&format!("{remaining:.6}")) {
                    headers.insert("einfachllm-session-budget-remaining", val);
                }
            }
        }
    }
    response
}

pub(crate) async fn check_budgets(
    state: &AppState,
    catalog: &PolicyCatalog,
    p: &Principal,
    model: &str,
    session_id: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<cost::BudgetReading, ScopedCostExceeded> {
    use cost::BudgetScope;
    let mut wanted: Vec<(BudgetScope, Vec<cost::Window>)> = Vec::new();
    let mut session_cap: Option<f64> = None;
    let mut push = |scope: BudgetScope,
                    body: Option<&einfachllm_core::policy::budget::BudgetBody>,
                    caller_scope: bool| {
        if let Some(body) = body {
            let mut windows = Vec::new();
            for win in cost::windows_of(body) {
                if win.period == cost::Period::Session {
                    if caller_scope {
                        session_cap = Some(session_cap.map_or(win.limit, |c| c.min(win.limit)));
                    }
                } else if win.period == cost::Period::Lifetime && !caller_scope {
                    // A lifetime window is only measurable on a caller-side
                    // scope with a running counter; never as an epoch-0 SUM
                    // over a model's whole ledger.
                } else {
                    windows.push(win);
                }
            }
            if !windows.is_empty() {
                wanted.push((scope, windows));
            }
        }
    };
    push(
        BudgetScope::Member {
            user: p.user_id.clone(),
            team: p.team_id.clone(),
        },
        catalog.member_budget(p.member_budget_policy.as_deref()),
        true,
    );
    push(
        BudgetScope::Team(p.team_id.clone()),
        catalog.budget(p.team_budget_policy.as_deref()),
        true,
    );
    // An org-less caller has no org window: summing `org_id = ''` would put
    // every org-less team's spend into one pot.
    if let Some(org_id) = p.org_id.as_deref().filter(|org| !org.is_empty()) {
        push(
            BudgetScope::Org(org_id.to_owned()),
            catalog.budget(p.org_budget_policy.as_deref()),
            true,
        );
    }
    if !model.is_empty() {
        push(
            BudgetScope::Model(model.to_owned()),
            catalog.budget_for_model(model),
            false,
        );
    }
    if let (Some(limit), Some(sid)) = (session_cap, session_id.filter(|s| !s.is_empty())) {
        wanted.push((
            BudgetScope::Session {
                key_id: p.key_id.clone(),
                session_id: sid.to_owned(),
            },
            vec![cost::Window {
                limit,
                period: cost::Period::Session,
            }],
        ));
    }
    let scopes = if wanted.len() <= 1 {
        let mut scopes = Vec::with_capacity(wanted.len());
        for (scope, windows) in wanted {
            scopes
                .push(cost::read_scope(&state.db, &state.spend_cache, scope, &windows, now).await);
        }
        scopes
    } else {
        futures_util::future::join_all(wanted.into_iter().map(|(scope, windows)| async move {
            cost::read_scope(&state.db, &state.spend_cache, scope, &windows, now).await
        }))
        .await
    };
    let reading = cost::BudgetReading { scopes };
    state.meter.admit(&reading)?;
    Ok(reading)
}

/// The provider scope of the budget conjunction, once per candidate: read,
/// checked with this pod's local spend, and — when admitted — added to the
/// request's hold, so concurrent requests see it in the provider's windows
/// too (D7).
pub(crate) async fn check_provider_budget(
    state: &AppState,
    catalog: &PolicyCatalog,
    provider_id: &str,
    now: chrono::DateTime<chrono::Utc>,
    hold: Option<&HoldGuard>,
) -> Result<(), ScopedCostExceeded> {
    let Some(body) = catalog.budget_for_provider(provider_id) else {
        return Ok(());
    };
    // A provider has no caller session identity and no lifetime spend counter:
    // a session/lifetime window here would become an epoch-0 global cap over
    // all callers and tenants, so it is never enforced as one.
    let windows: Vec<cost::Window> = cost::windows_of(body)
        .into_iter()
        .filter(|window| {
            !matches!(
                window.period,
                cost::Period::Session | cost::Period::Lifetime
            )
        })
        .collect();
    if windows.is_empty() {
        return Ok(());
    }
    let scope = cost::BudgetScope::Provider(provider_id.to_owned());
    let reading = cost::BudgetReading {
        scopes: vec![
            cost::read_scope(&state.db, &state.spend_cache, scope.clone(), &windows, now).await,
        ],
    };
    state.meter.extend_hold(hold, scope, &reading)
}

/// The provider scope of a named policy, once per provider per request: the
/// verdict is memoized, so an alias whose targets share a provider does not
/// consume that provider's RPM and reserve its prompt again for every
/// candidate it falls through.
async fn check_provider_policy(
    state: &AppState,
    provider_id: &str,
    reserve: i64,
    now: chrono::DateTime<chrono::Utc>,
    verdicts: &mut HashMap<String, Result<(), ProviderPolicyDenied>>,
    hold: Option<&HoldGuard>,
) -> Result<(), ProviderPolicyDenied> {
    if let Some(verdict) = verdicts.get(provider_id) {
        return verdict.clone();
    }
    // The catalog is read here rather than handed in: the dispatch loop can
    // sit in a connect or read timeout for seconds between candidates, and a
    // caller's copy from before that wait would size a live bucket with a
    // capacity the reload has already replaced.
    let catalog = policy_catalog(&state.config.read().expect("config lock").clone());
    // Cost first, because it decides without spending anything and the rate
    // check does not: it consumes this candidate's RPM token and reserves its
    // prompt. Spending those on a candidate the cost policy was about to
    // refuse would leave a provider that served nothing carrying the charge
    // until its bucket refills.
    // The provider's money: its `budget` windows. A denial skips the rate
    // check below, which would otherwise spend this candidate's RPM.
    let verdict = match check_provider_budget(state, &catalog, provider_id, now, hold).await {
        Err(cost) => Err(ProviderPolicyDenied::Cost(cost)),
        Ok(()) => {
            // The budget read above was awaited and this one consumes the
            // provider's RPM and reserves its prompt, so the capacity it sizes
            // that bucket with is read again rather than carried across.
            let live = policy_catalog(&state.config.read().expect("config lock").clone());
            state
                .scoped_limiter
                .check_provider(&live, provider_id, reserve)
                .await
                .map_err(ProviderPolicyDenied::Rate)
        }
    };
    verdicts.insert(provider_id.to_owned(), verdict.clone());
    verdict
}

/// Of two provider denials, the one a client should wait for: the shorter
/// `Retry-After` between two rate denials, else the later verdict.
fn sooner_denial(
    current: Option<ProviderPolicyDenied>,
    next: ProviderPolicyDenied,
) -> ProviderPolicyDenied {
    match (current, &next) {
        (Some(ProviderPolicyDenied::Rate(a)), ProviderPolicyDenied::Rate(b))
            if a.retry_after <= b.retry_after =>
        {
            ProviderPolicyDenied::Rate(a)
        }
        _ => next,
    }
}

fn provider_policy_denial_response(
    state: &AppState,
    ctx: &RequestCtx,
    denial: ProviderPolicyDenied,
) -> Response {
    match denial {
        ProviderPolicyDenied::Rate(err) => {
            audit_denial(
                state,
                &ctx.principal,
                &format!("ratelimit.{}.{}", err.kind, err.scope),
                &ctx.model,
                &ctx.request_id,
            );
            rate_limit_response(
                "rate_limit_exceeded",
                &format!("{} limit exceeded ({})", err.kind, err.scope),
                &ctx.request_id,
                Some(err.retry_after),
            )
        }
        ProviderPolicyDenied::Cost(err) => {
            audit_denial(
                state,
                &ctx.principal,
                &format!("budget.{}", err.scope),
                &ctx.model,
                &ctx.request_id,
            );
            push_limit_headers(budget_headers(err.scope, err.period, 0.0, &ctx.currency));
            error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "insufficient_quota",
                &budget_exceeded_message(&err, chrono::Utc::now()),
                &ctx.request_id,
            )
        }
    }
}

/// Settle the soft per-minute dimensions after a served request, like the
/// gateway does once the upstream has reported usage: TPM takes the real
/// token count (or the pre-request estimate when the upstream reported none),
/// and every `successful_rpm` ceiling in the path takes one.
///
/// Only served requests settle (`served`: a stream that ended on an upstream
/// error is not one, and neither charges the completion it never produced
/// nor counts against a `successful_rpm` ceiling). A stream the client
/// abandoned mid-way was served as far as it went: its tokens settle TPM,
/// but only a response relayed to its end (`complete`) counts against the
/// `successful_rpm` ceiling, or repeated cancellations would throttle everyone
/// else. `reported` says whether the upstream reported usage at all: a
/// reported zero is a zero, not a missing figure to estimate.
///
/// Read from the **live** snapshot, deliberately, even though the request was
/// admitted under a possibly older one — and read again right before each
/// bucket is touched, since an await between two settlements is long enough
/// for a reload. A bucket's capacity is part of its
/// identity: `BucketStore::refill` and `spend.lua` both treat a limit that
/// differs from the stored one as a new bucket and reset it to full. Settling
/// a stale ceiling into the live bucket would therefore not correct the old
/// request — it would erase every reservation recorded since the reload and
/// hand out the whole ceiling again. A reload has already discarded the
/// bucket the old request drew from; the live one is the only state there is
/// to settle against.
/// Whether this deployment has any named policy at all. Without one there is
/// nothing to settle, and the spawn below would only pay a principal lookup
/// for nothing.
fn anything_to_settle(config: &DpConfig) -> bool {
    !config.limit_policies.is_empty()
}

/// The key's, member's and team's policies as they are *now*, like the model
/// ceiling reads the live snapshot: a limit or policy changed while this
/// request was in flight has already reset its bucket, and settling the
/// admission-time figure into it would reset it again and forgive every
/// reservation taken since. Without a live principal (the key was revoked, or
/// the store is unreachable) those scopes settle nothing: their reservations
/// stay charged, and no stale capacity touches a live bucket.
async fn live_settlement_policies(
    state: &AppState,
    key_hash: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let live = match key_hash {
        Some(hashed) => einfachllm_core::auth::principal_by_hash(&state.db, &state.cache, hashed)
            .await
            .ok(),
        None => None,
    };
    match live.as_deref() {
        Some(p) => (
            p.team_limit_policy.clone(),
            p.member_limit_policy.clone(),
            p.org_limit_policy.clone(),
        ),
        // `None` here would read as "inherit the scope default", which is a
        // *different* policy than the one admission sized these buckets with —
        // settling into it resets them to that default's capacity and forgives
        // every reservation taken since. The explicit `unlimited` is the only
        // spelling that resolves to no policy at all, which is what the
        // comment above promises.
        None => (None, Some(UNLIMITED_POLICY.to_owned()), None),
    }
}

#[allow(clippy::too_many_arguments)]
fn settle_rate_limits(
    state: &Arc<AppState>,
    ctx: &RequestCtx,
    tokens_in: i64,
    tokens_out: i64,
    served: bool,
    complete: bool,
    reported: bool,
    provider_id: Option<String>,
) {
    if !served {
        return;
    }
    // What is left to charge after the prompt admission already reserved:
    // the real total when the upstream reported usage, else the conservative
    // estimate. Never negative — a served request costs at least its prompt,
    // and the debt clamp makes a refund unsound anyway (see `precheck`). The
    // two halves add up to the same total the gateway has always charged;
    // only the moment the prompt half lands has moved earlier.
    let tokens = if reported {
        (tokens_in.saturating_add(tokens_out) - ctx.tpm_reserve).max(0)
    } else {
        (ctx.tpm_estimate - ctx.tpm_reserve).max(0)
    };
    // Detached: the streaming finalizers that settle are synchronous, and a
    // settle must never sit in front of the client's last byte anyway — the
    // gateway records tokens after the response too.
    let state = Arc::clone(state);
    let model = ctx.model.clone();
    let admitted = Arc::clone(&ctx.principal);
    let key_hash = ctx.key_hash.clone();
    tokio::spawn(async move {
        let (team_policy, member_policy, org_policy) =
            live_settlement_policies(&state, key_hash.as_deref()).await;
        // The live snapshot, read anew immediately before each bucket it
        // sizes and never carried across an await (see `anything_to_settle`):
        // a reload that lands while an earlier settlement is awaited has
        // already reset the buckets it re-sized, and only its own figures
        // can be settled into them.
        let live_config = || state.config.read().expect("config lock").clone();
        if !anything_to_settle(&live_config()) {
            return;
        }
        let settlement_attachments = || Attachments {
            user_id: &admitted.user_id,
            team_id: &admitted.team_id,
            org_id: admitted.org_id.as_deref().unwrap_or(""),
            team_policy: team_policy.as_deref(),
            member_policy: member_policy.as_deref(),
            org_policy: org_policy.as_deref(),
        };
        if complete {
            let catalog = policy_catalog(&live_config());
            state
                .scoped_limiter
                .record_success(
                    &catalog,
                    &settlement_attachments(),
                    &model,
                    provider_id.as_deref(),
                )
                .await;
        }
        let catalog = policy_catalog(&live_config());
        state
            .scoped_limiter
            .record_tokens(
                &catalog,
                &settlement_attachments(),
                &model,
                provider_id.as_deref(),
                tokens,
            )
            .await;
    });
}

/// A response-cache hit is a request relayed to the client (2xx), so it must
/// settle the soft `successful_rpm` ceiling even though no provider was asked
/// and no completion tokens are charged. Detached like the normal settlement;
/// the prompt admission reservation stays as charged.
fn settle_cached_success(state: &Arc<AppState>, ctx: &RequestCtx) {
    let state = Arc::clone(state);
    let model = ctx.model.clone();
    let admitted = Arc::clone(&ctx.principal);
    let key_hash = ctx.key_hash.clone();
    tokio::spawn(async move {
        let (team_policy, member_policy, org_policy) =
            live_settlement_policies(&state, key_hash.as_deref()).await;
        let config = state.config.read().expect("config lock").clone();
        if !anything_to_settle(&config) {
            return;
        }
        let catalog = policy_catalog(&config);
        let attachments = Attachments {
            user_id: &admitted.user_id,
            team_id: &admitted.team_id,
            org_id: admitted.org_id.as_deref().unwrap_or(""),
            team_policy: team_policy.as_deref(),
            member_policy: member_policy.as_deref(),
            org_policy: org_policy.as_deref(),
        };
        state
            .scoped_limiter
            .record_success(&catalog, &attachments, &model, None)
            .await;
    });
}

/// Which `/v1` dispatch surface a request came in on: the shared pipeline
/// (`precheck`) gates, routes and holds identically for all of them; the
/// endpoint shapes the upstream path, the endpoint-specific candidate filter
/// (embeddings, rerank, transcriptions and images exist only on
/// OpenAI-protocol upstreams) and the body-field validation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endpoint {
    Chat,
    Embeddings,
    Rerank,
    Responses,
    /// `POST /v1/audio/transcriptions`: the audio passthrough. The gateway
    /// does not transcribe — it forwards the request to an upstream that does
    /// (OpenAI `/v1/audio/transcriptions`), which answers with a JSON
    /// transcription object. The body carries `model` and `file` (plus any
    /// upstream parameters) and is forwarded as sent, the same way chat is.
    Transcriptions,
    /// `POST /v1/audio/speech`: the text-to-speech passthrough. The gateway
    /// does not synthesise audio — it forwards the request to an upstream that
    /// does (OpenAI `/v1/audio/speech`) and relays the resulting audio bytes
    /// with the upstream's `Content-Type`. The body requires `model` and
    /// `input` (plus any upstream parameters such as `voice`,
    /// `response_format`, `speed`, `instructions`) and is forwarded as sent.
    Speech,
    /// `POST /v1/images/generations`: the image-generation passthrough. The
    /// gateway does not generate images — it forwards the request to an
    /// upstream that does, which answers with an OpenAI
    /// `image_generation` object. The body requires `prompt` and `model` and
    /// is forwarded as sent.
    Images,
    /// The Anthropic Messages ingress: the client's own body reaches an
    /// Anthropic or Bedrock target natively and is translated for an
    /// OpenAI-protocol one (`messages.rs`).
    Messages,
}

impl Endpoint {
    /// The path the request arrived on and — for an OpenAI-protocol target —
    /// the upstream path dispatched to. The feature endpoints never reach an
    /// Anthropic target (see `feature`); Messages reaches one natively.
    pub fn path(self) -> &'static str {
        match self {
            Endpoint::Chat => "/v1/chat/completions",
            Endpoint::Embeddings => "/v1/embeddings",
            Endpoint::Rerank => "/v1/rerank",
            Endpoint::Responses => "/v1/responses",
            Endpoint::Transcriptions => "/v1/audio/transcriptions",
            Endpoint::Speech => "/v1/audio/speech",
            Endpoint::Images => "/v1/images/generations",
            Endpoint::Messages => "/v1/messages",
        }
    }

    /// The OpenAI-protocol upstream path: the Messages ingress is served by
    /// a chat completion there, everything else by its own path.
    fn openai_path(self) -> &'static str {
        match self {
            Endpoint::Messages => Endpoint::Chat.path(),
            other => other.path(),
        }
    }

    /// The capability a target must declare (or leave undeclared) to serve
    /// this endpoint. Responses has none: an OpenAI-protocol target that
    /// serves `/v1/responses` natively gets the body as it is, and every
    /// other target is reached through the Responses ↔ Chat translation
    /// (`responses_native`), so no target is ever filtered out for it.
    fn feature(self) -> Option<&'static str> {
        match self {
            Endpoint::Chat | Endpoint::Messages | Endpoint::Responses => None,
            Endpoint::Embeddings => Some("embeddings"),
            Endpoint::Rerank => Some("rerank"),
            Endpoint::Transcriptions => Some("transcriptions"),
            Endpoint::Speech => Some("speech"),
            Endpoint::Images => Some("images"),
        }
    }

    /// Endpoint-specific body validation
    /// right after the model is known and before any budget check, so an
    /// endpoint 400 still precedes a 429. `(status, message)` on failure.
    fn validate_fields(self, payload: &serde_json::Value) -> Option<(u16, String)> {
        let missing = |field: &str| (400u16, format!("missing '{field}' in request body"));
        match self {
            Endpoint::Chat => None,
            // Anthropic's own 400s for a missing conversation or ceiling,
            // answered here so no target is dispatched to for a body that
            // cannot be a Messages request: an Anthropic target would refuse
            // it, and an OpenAI target would serve it under its own default
            // ceiling, so the same body must not change validity with the
            // protocol routing or fallback picks.
            Endpoint::Messages => {
                match payload.get("messages") {
                    Some(serde_json::Value::Array(a)) if !a.is_empty() => {}
                    _ => return Some(missing("messages")),
                }
                match payload.get("max_tokens") {
                    None | Some(serde_json::Value::Null) => Some(missing("max_tokens")),
                    Some(n) if n.as_i64().is_some_and(|n| n > 0) => None,
                    Some(_) => Some((400, "'max_tokens' must be a positive integer".to_owned())),
                }
            }
            // `input` in (None, "", []): null/absent, empty string, empty list.
            // A background response is answered at once and fetched later
            // with `GET /v1/responses/{id}`, which this gateway does not
            // serve: the client could never read it, and its tokens would
            // never be metered.
            Endpoint::Responses
                if payload
                    .get("background")
                    .is_some_and(|b| !b.is_null() && b != &serde_json::Value::Bool(false)) =>
            {
                Some((
                    400,
                    "'background' is not supported by this gateway: send the request without it"
                        .to_owned(),
                ))
            }
            Endpoint::Embeddings | Endpoint::Responses => match payload.get("input") {
                None | Some(serde_json::Value::Null) => Some(missing("input")),
                Some(serde_json::Value::String(s)) if s.is_empty() => Some(missing("input")),
                Some(serde_json::Value::Array(a)) if a.is_empty() => Some(missing("input")),
                _ => None,
            },
            // The audio passthrough's own field is `file` (the audio payload,
            // or the name of one the upstream already holds): absent, null or
            // an empty string means there is nothing to transcribe, and the
            // request is answered before any budget check so a 400 still
            // precedes a 429.
            Endpoint::Transcriptions => match payload.get("file") {
                None | Some(serde_json::Value::Null) => Some(missing("file")),
                Some(serde_json::Value::String(s)) if s.is_empty() => Some(missing("file")),
                _ => None,
            },
            // The text-to-speech passthrough's own field is `input` (the text
            // to synthesise): absent, null, non-string or empty means there is
            // nothing to speak, answered 400 before any budget check.
            Endpoint::Speech => match payload.get("input") {
                Some(serde_json::Value::String(s)) if !s.is_empty() => None,
                _ => Some(missing("input")),
            },
            // The image-generation passthrough's own field is `prompt`: a
            // description of what to draw, answered 400 like every other
            // missing-field case before dispatch.
            Endpoint::Images => match payload.get("prompt") {
                Some(serde_json::Value::String(s)) if !s.is_empty() => None,
                _ => Some(missing("prompt")),
            },
            Endpoint::Rerank => {
                match payload.get("query") {
                    Some(serde_json::Value::String(s)) if !s.is_empty() => {}
                    _ => return Some(missing("query")),
                }
                match payload.get("documents") {
                    Some(serde_json::Value::Array(a)) if !a.is_empty() => {}
                    _ => return Some(missing("documents")),
                }
                None
            }
        }
    }

    /// Whether this endpoint relays an upstream stream (chat and responses;
    /// embeddings and rerank are buffered, like the gateway's handlers).
    fn streams(self) -> bool {
        matches!(
            self,
            Endpoint::Chat | Endpoint::Responses | Endpoint::Messages
        )
    }
}

/// Everything the shared pipeline assembled for one request:
/// the authenticated caller, the validated body, the region- and
/// protocol-eligible candidates in router order, and the in-flight budget
/// hold every dispatch loop settles or releases.
struct Precheck {
    model: String,
    ctx: RequestCtx,
    /// Eligible candidates in the router's final order.
    candidates: Vec<Target>,
    payload: serde_json::Value,
    stream: bool,
    /// Chat only: whether the *client* asked for the usage chunk (the relay
    /// strips the forced one otherwise). Responses streams report usage
    /// natively; embeddings/rerank are buffered.
    client_wants_usage: bool,
    hold: Option<HoldGuard>,
    /// The snapshot the request was resolved on. The dispatch loop reads its
    /// retry, deadline and provider-policy settings from this one, so a
    /// reload landing between admission and dispatch cannot police targets
    /// from one snapshot with the settings of another.
    config: Arc<DpConfig>,
    /// Responses only: the gateway-held transcript plan for a translated
    /// target when `responses_state_enabled` is on (resolved previous id +
    /// reconstructed input, and whether the answer is persisted).
    responses_state: Option<crate::responses_state::ResponsesStatePlan>,
    /// Messages only: the client's `anthropic-beta` header, forwarded to an
    /// Anthropic-protocol target so the features a client negotiates (a
    /// larger context, fine-grained tool streaming, interleaved thinking)
    /// are the ones the upstream serves. A feature flag, never a security
    /// input: the upstream refuses a beta it does not know.
    beta: Option<HeaderValue>,
}

/// A principal a surface resolved before handing the request to `precheck`
/// (the Messages ingress authenticates before reading the body), with the
/// instant the request arrived — the start of its clock.
pub(crate) struct Authenticated {
    pub(crate) principal: Arc<Principal>,
    pub(crate) arrived: Instant,
}

/// The pre-dispatch pipeline shared by chat / embeddings / rerank / responses:
/// buffer + parse the body, extract the model,
/// enforce the fail-closed gates, the key allowlist and the team entitlement,
/// resolve region-eligible candidates, apply the endpoint's protocol filter,
/// run the soft budget check and reserve the in-flight hold. Order matches
/// the gateway's, so a client sees the same denial for the same request on
/// either plane.
/// Body handed into `precheck`: either a raw HTTP body (bounded by
/// `max_request_body_bytes` and parsed as JSON inside `precheck`) or a JSON
/// object already bounded, parsed and translated by a surface ingress
/// (`gemini.rs`).
pub(crate) enum InboundBody {
    Raw(Body),
    Translated(serde_json::Value, usize),
}

#[allow(clippy::result_large_err)] // `Response` errors are the handler shape
async fn precheck(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: InboundBody,
    endpoint: Endpoint,
    authenticated: Option<Authenticated>,
) -> Result<Precheck, Response> {
    // The request's clock starts at arrival: a surface that authenticated
    // first hands its arrival in, so its auth is timed like everyone's.
    let started = authenticated
        .as_ref()
        .map_or_else(Instant::now, |auth| auth.arrived);
    // A client's `traceparent` only names the trace these spans join — a
    // correlation tag, never a security input.
    let trace_ids = state.traces.then(|| {
        TraceIds::from_traceparent(headers.get("traceparent").and_then(|v| v.to_str().ok()))
    });
    let mut timeline = Timeline::new(started, trace_ids);
    if authenticated.is_some() {
        timeline.phase("auth", started);
    }
    let request_id = request_id(headers);
    // Authenticate and check the source-IP allowlist before buffering the
    // request body so unauthenticated or IP-denied callers cannot force up to
    // max_request_body_bytes of pre-auth memory allocation.
    let principal = match authenticated {
        Some(auth) => auth.principal,
        None => {
            let phase = Instant::now();
            let principal = match state.authenticate(headers, Surface::Llm).await {
                Ok(p) => p,
                Err(err) => {
                    audit_auth_failure(state, headers, &err, endpoint.path(), &request_id);
                    return Err(auth_error_response(err, &request_id));
                }
            };
            // The key's source-IP allowlist, immediately after authentication
            // like the gateway's dependency — before the body is even read.
            if let Some(denied) = ip_denied(
                state,
                &principal,
                headers,
                &client_host(state, peer, headers),
                endpoint.path(),
                &request_id,
            ) {
                return Err(denied);
            }
            timeline.phase("auth", phase);
            principal
        }
    };
    // Read here rather than taken from the handler, and read again at
    // settlement: every limit this decides feeds a bucket, and a bucket's
    // capacity is its identity. The freshest
    // snapshot is the one most likely to match the live bucket, so the reads
    // are deliberately not unified.
    let config = state.config.read().expect("config lock").clone();
    let phase = Instant::now();
    let (mut payload, body_len): (serde_json::Value, usize) = match body {
        InboundBody::Raw(body) => {
            let body =
                match read_request_body(body, config.max_request_body_bytes, &request_id).await {
                    Ok(body) => body,
                    Err(response) => return Err(response),
                };
            timeline.phase("read_body", phase);
            let len = body.len();
            let parsed = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    return Err(error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_request_error",
                        "invalid JSON request body",
                        &request_id,
                    ))
                }
            };
            (parsed, len)
        }
        InboundBody::Translated(payload, len) => {
            timeline.phase("read_body", phase);
            (payload, len)
        }
    };
    let admission = Instant::now();
    if !payload.is_object() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "request body must be a JSON object",
            &request_id,
        ));
    }
    let model = match payload.get("model").and_then(|m| m.as_str()) {
        Some(model) if !model.is_empty() => model.to_owned(),
        _ => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "could not determine 'model' in request body",
                &request_id,
            ))
        }
    };
    // Endpoint-specific body fields, before any limiter/budget check so an
    // endpoint 400 still precedes a 429.
    if let Some((status, message)) = endpoint.validate_fields(&payload) {
        let status = StatusCode::from_u16(status).expect("valid status");
        return Err(error_response(
            status,
            "invalid_request_error",
            &message,
            &request_id,
        ));
    }

    if principal.allowlist_unparseable {
        return Err(unreadable_allowlist(&request_id));
    }
    // Per-key model allowlist, before the model lookup (gateway order).
    if !principal.allowed_models.is_empty() && !principal.allowed_models.contains(&model) {
        audit_denial(state, &principal, "model.denied", &model, &request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            &format!("model '{model}' not allowed for this key"),
            &request_id,
        ));
    }
    // Team entitlement (a grant may name an access group, expanded here);
    // an unknown team is denied by the principal resolution already.
    if !team_entitlement(&principal, &config, &model) {
        audit_denial(state, &principal, "model.denied.team", &model, &request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            &format!("model '{model}' not available to your team"),
            &request_id,
        ));
    }
    let model_cfg = match config.models.get(&model) {
        Some(cfg) => cfg,
        None => {
            return Err(error_response(
                StatusCode::NOT_FOUND,
                "model_not_found",
                &format!("unknown model '{model}'"),
                &request_id,
            ))
        }
    };
    // Sovereignty ceiling before the budget check: a target is reachable
    // only in a region open to the caller's organization.
    let open = config.open_region_set();
    let eligible: Vec<&Target> = model_cfg
        .targets
        .iter()
        .filter(|t| region_eligible(&principal, open, &t.region))
        .collect();
    if eligible.is_empty() {
        let message = format!("no target of '{model}' runs in a region open to this organization");
        audit_denial(state, &principal, "region.denied", &model, &request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "region_blocked",
            &message,
            &request_id,
        ));
    }

    // The router's strategy order — including the `fallback: false` narrowing
    // to one leader — runs before the feature filter: a no-fallback alias serves exactly one target per
    // request, so the filter must see only what can actually lead, and the
    // alias's rotation cursor advances before the budget check, where the
    // gateway advances it.
    let session_id = header_tag(headers, &config.session_header)
        .or_else(|| infer_session(headers, &payload))
        .or_else(|| principal.chain.as_ref().and_then(|c| c.session_id.clone()));
    let pin = routing::session_pin(model_cfg, session_id.as_deref()).is_some();
    let state_targets: Vec<&Target> = if endpoint == Endpoint::Responses {
        eligible.clone()
    } else {
        Vec::new()
    };
    let narrowed: Vec<&Target> = {
        let health = state.health.lock().expect("health lock");
        let degraded = |t: &Target| health.degraded_for(&health_key(t), t.degraded_after_secs);
        let signals = Signals {
            inflight: &health.inflight,
            degraded: &degraded,
        };
        let mut cursors = state.rotation.lock().expect("rotation lock");
        let cursor = cursors.entry(model.clone()).or_default();
        routing::order_candidates(model_cfg, eligible, session_id.as_deref(), &signals, cursor)
    };

    // Embeddings/rerank/responses exist only on the OpenAI-compatible
    // protocol; a model served only by Anthropic providers is unsupported
    // (404), not a region error. The ceiling re-check asks the read-only
    // `targets_of` view with the caller's ceiling lifted but the alias's own
    // still applied: only the caller's
    // ceiling removing the last OpenAI-protocol target is a sovereignty
    // denial (403 + audit row). The alias ceiling or the no-fallback leader
    // rule removing it is a routing outcome — a 404, for a request no
    // sovereignty rule touched.
    let mut candidates: Vec<&Target> = narrowed;
    // The session's affinity target, if any: exempt from the health demotion
    // below only while it still leads (the protocol filter may remove it,
    // and its follower is not what the session is pinned to).
    let mut pinned_target = pin.then(|| candidates.first().copied()).flatten();
    if let Some(feature) = endpoint.feature() {
        // A target serves a feature endpoint when it speaks the protocol
        // and — for embeddings and rerank, which a chat model cannot answer
        // at all — when its declared capabilities include the feature.
        // Undeclared stays undeclared: an entry with no `capabilities`
        // is never ruled out, the same rule the chat demotions follow.
        // (Responses is no longer a feature: every target serves it, natively
        // or through the chat translation — see `responses_native`.)
        let serves = |t: &Target| {
            t.protocol.openai_wire()
                && (t.capabilities.is_empty() || t.capabilities.iter().any(|c| c == feature))
        };
        candidates.retain(|t| serves(t));
        if candidates.is_empty() {
            let unceilinged: Vec<&Target> = model_cfg.targets.iter().collect();
            let ceiling_removed = routing::targets_of(model_cfg, unceilinged)
                .iter()
                .any(|t| serves(t) && !region_eligible(&principal, open, &t.region));
            if ceiling_removed {
                audit_denial(state, &principal, "region.denied", &model, &request_id);
                return Err(error_response(
                    StatusCode::FORBIDDEN,
                    "region_blocked",
                    &format!("no target in a region open to this organization serves {feature}"),
                    &request_id,
                ));
            }
            return Err(error_response(
                StatusCode::NOT_FOUND,
                "model_not_found",
                &format!("model '{model}' does not support {feature}"),
                &request_id,
            ));
        }
    }

    // Gateway-held Responses state: resolve a translated `previous_response_id`
    // (and assemble the full transcript) before guardrails, token estimates,
    // budgets and context routing, so the reconstructed history is checked
    // and billed like any other input. Native-only targets keep the provider
    // passthrough; a mixed model refuses `previous_response_id` here.
    let mut responses_state = if endpoint == Endpoint::Responses {
        crate::responses_state::prepare(
            state,
            &config,
            &principal,
            &model,
            &state_targets,
            &mut payload,
            &request_id,
        )
        .await?
    } else {
        None
    };

    // Two token figures, both computed here so the checks below can spend
    // one of them. Computing them here puts them before guardrail redaction
    // rewrites the body, so they read the text the client sent; redaction
    // only substitutes placeholders, and the real usage corrects the rest.
    //
    // `tpm_reserve` is the prompt alone, at ~4 characters/token. TPM takes it
    // out of the bucket at admission, which is what stops a concurrent burst
    // from all reading the same allowance. The prompt is the right size for
    // that because it is very nearly a floor on what a served request costs,
    // so the settlement below only adds to it and never hands anything back.
    // That matters: debt is clamped at one capacity, so a consume can be
    // truncated, and refunding the nominal amount would return allowance the
    // request never took — an earlier version of this did exactly that and
    // served a request the limit should have refused. Knowing what a consume
    // really took would mean `admit.lua` reporting it, and that script's
    // bytes are its identity under EVALSHA across a rolling upgrade.
    //
    // Nearly, not exactly: characters over four is a heuristic, and guardrail
    // redaction can shrink the body after this point, so a request can end up
    // costing less than its estimate. The settlement clamps rather than
    // refunds, so those over-charge — by the error on the prompt alone, and
    // only until the bucket refills.
    //
    // `tpm_estimate` adds the completion ceiling, else the deployment
    // default. It is the conservative figure charged in total when the
    // upstream reports no usage at all.
    // Endpoint-aware, because the prompt is not in the same place on every
    // surface: chat sends `messages`, Responses and embeddings send `input`,
    // and rerank sends `query` plus `documents`. Sized from the chat
    // estimator alone the other surfaces reserve nothing, and their
    // concurrent bursts keep the check-only behaviour this is fixing.
    // The two audio/image passthrough endpoints carry their content in an
    // opaque field the token estimators do not know: a transcription's
    // `file` (base64 audio, or the name of one the upstream holds) and an
    // image generation's `prompt`/`image`. Sizing the reservation from the
    // rendered body would bill an audio upload by its byte width, so they
    // reserve nothing here — the upstream's own `usage` settles the real
    // figure, and a
    // request that reports none settles at the (zero) estimate like the
    // other feature endpoints.
    let tpm_reserve = match endpoint {
        Endpoint::Rerank => estimate_rerank_tokens(&payload),
        Endpoint::Messages => routing::estimate_messages_tokens(&payload) as i64,
        Endpoint::Transcriptions | Endpoint::Images => 0,
        _ => {
            (routing::estimate_prompt_tokens(&payload) + routing::estimate_input_tokens(&payload))
                as i64
        }
    };
    // Embeddings, rerank and the passthroughs have no completion side: their
    // estimate is the prompt alone, or a request that reported no usage would
    // be charged a completion ceiling it could never have produced.
    let tpm_estimate = match endpoint {
        Endpoint::Embeddings
        | Endpoint::Rerank
        | Endpoint::Transcriptions
        | Endpoint::Speech
        | Endpoint::Images => tpm_reserve,
        Endpoint::Chat | Endpoint::Responses | Endpoint::Messages => tpm_reserve.saturating_add(
            routing::completion_estimate(&payload, config.tpm_default_max_completion_tokens) as i64,
        ),
    };

    // Rate limits before budgets, like the gateway: RPM is hard (consumed
    // here, so an over-limit request never reaches a provider), TPM is soft
    // but reserved (the estimate comes out of the bucket now, so concurrent
    // requests cannot all read the same allowance, and `record_tokens`
    // settles only the difference once the upstream reports usage).
    // Read again, as the settlement side does: the snapshot above was taken
    // before the client upload and the authentication round-trip, so it is
    // not the freshest one available any more. From here the decisions feed
    // buckets, and a bucket's capacity is its identity.
    //
    // Named limit policies: every applicable scope must pass (member, team,
    // org, model — the provider scope is checked once a candidate is
    // chosen). A conjunction, not a precedence rule. The former global
    // per-model ceilings (`governance.model_rate_limits`) are model-scope
    // policies since their import, so this one check is all of them.
    let catalog = policy_catalog(&state.config.read().expect("config lock").clone());
    let attachments = Attachments {
        user_id: &principal.user_id,
        team_id: &principal.team_id,
        org_id: principal.org_id.as_deref().unwrap_or(""),
        team_policy: principal.team_limit_policy.as_deref(),
        member_policy: principal.member_limit_policy.as_deref(),
        org_policy: principal.org_limit_policy.as_deref(),
    };
    if let Err(err) = state
        .scoped_limiter
        .check(&catalog, &attachments, &model, tpm_reserve)
        .await
    {
        audit_denial(
            state,
            &principal,
            &format!("ratelimit.{}.{}", err.kind, err.scope),
            &model,
            &request_id,
        );
        push_limit_headers(rate_denial_headers(&err));
        return Err(rate_limit_response(
            "rate_limit_exceeded",
            &format!("{} limit exceeded ({})", err.kind, err.scope),
            &request_id,
            Some(err.retry_after),
        ));
    }
    // Report the tightest remaining allowance without consuming again. Read
    // the live snapshot first: a bucket's capacity is its identity, and a
    // reload between the check above and this read must not size it with the
    // old limit.
    let live = policy_catalog(&state.config.read().expect("config lock").clone());
    if let Some(headroom) = state
        .scoped_limiter
        .headroom(&live, &attachments, &model)
        .await
    {
        push_limit_headers(headroom_headers(&headroom));
    }

    // The money check: every `budget` window of the member, team, org and
    // model, with this pod's unflushed and in-flight spend — after model
    // resolution, the region gate and the rate checks, like the gateway. Soft:
    // the crossing request completes and the next one is refused.
    let budget = match check_budgets(
        state,
        &catalog,
        &principal,
        &model,
        session_id.as_deref(),
        chrono::Utc::now(),
    )
    .await
    {
        Ok(reading) => reading,
        Err(err) => {
            audit_denial(
                state,
                &principal,
                &format!("budget.{}", err.scope),
                &model,
                &request_id,
            );
            push_limit_headers(budget_headers(err.scope, err.period, 0.0, &config.currency));
            return Err(error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "insufficient_quota",
                &budget_exceeded_message(&err, chrono::Utc::now()),
                &request_id,
            ));
        }
    };

    timeline.phase("admission", admission);

    // Guardrails: PII redaction / DLP on the request body, resolved
    // from the authenticated key's team — never from client input. Redaction
    // rewrites `payload` here, before dispatch and before the token
    // estimates below, so every fallback candidate sees only the redacted
    // text.
    let mut tool_results = request_tool_results(&payload, endpoint);
    let phase = Instant::now();
    payload = apply_guardrails(
        state,
        &config,
        &principal,
        std::mem::take(&mut payload),
        &model,
        &request_id,
    )
    .await?;
    let mut active_skill = None;
    if matches!(
        endpoint,
        Endpoint::Chat | Endpoint::Messages | Endpoint::Responses
    ) {
        let (gated_payload, skill) = crate::tool_gate::gate_v1_request_tools(
            state,
            &config,
            &principal,
            headers,
            payload,
            &request_id,
        )
        .await?;
        payload = gated_payload;
        active_skill = skill;
    }
    if let Some(plan) = responses_state.as_mut() {
        crate::responses_state::refresh_input(plan, &payload);
    }
    timeline.phase("guardrails", phase);

    // The prompt is serialized here, after guardrail redaction and before
    // dispatch, so the retained record is the text the provider was sent.
    let audit_prompt = principal
        .audit_content
        .then(|| audit_prompt(&payload, endpoint))
        .flatten()
        .map(Arc::from);
    // A tool call's command is content like the prompt: kept only for a
    // caller that opted in, and only as the guardrails left it.
    let redacted = (principal.audit_content && !tool_results.is_empty())
        .then(|| request_tool_results(&payload, endpoint));
    einfachllm_core::tool_outcomes::keep_commands(&mut tool_results, redacted, |command| {
        state.inference_audit.redact(Some(command))
    });
    let tool_results = Arc::new(tool_results);
    let beta = (endpoint == Endpoint::Messages)
        .then(|| headers.get("anthropic-beta").cloned())
        .flatten();

    // The stored hash the settlement re-reads the live principal by: a
    // workload token's own hash is not it (`Principal::key_hash`).
    let key_hash = Some(principal.key_hash.clone());
    let mut ctx = RequestCtx {
        principal,
        model: model.clone(),
        request_id,
        started,
        ts: chrono::Utc::now(),
        end_user: header_tag(headers, &config.end_user_header),
        // A blank agent header is not a tag: it would otherwise end up as a
        // session-less bucket whose label renders empty, so it falls through
        // to the inferred agent (and stays a log tag either way).
        agent: header_tag(headers, &config.agent_header)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| infer_agent(headers)),
        session_id,
        tpm_reserve,
        tpm_estimate,
        key_hash,
        completion_ceilings: routing::completion_ceilings(&payload),
        completion_default: config.tpm_default_max_completion_tokens as i64,
        audit_prompt,
        currency: config.currency.clone(),
        config_hash: config.config_hash.clone(),
        tried: Vec::new(),
        endpoint,
        timeline,
        server_timing: state.server_timing,
        tool_results,
        active_skill,
        stream_settled: None,
    };

    // `routing: decision`: the decision model names the leader. Here, after
    // every refusal and after guardrails, so a refused request costs no
    // decision and the model reads the same redacted text a provider would.
    if let Some(decision) = &model_cfg.decision {
        let phase = Instant::now();
        let session = ctx.session_id.as_deref().filter(|s| {
            model_cfg.session_affinity && !s.trim().is_empty() && decidable(endpoint, &candidates)
        });
        let chosen = match session {
            Some(session) => {
                decide_for_session(
                    state,
                    &config,
                    &ctx.principal,
                    session,
                    &model,
                    decision,
                    endpoint,
                    &payload,
                    &candidates,
                )
                .await
            }
            None => {
                decide(
                    state,
                    &config,
                    &ctx.principal,
                    &model,
                    decision,
                    endpoint,
                    &payload,
                    &candidates,
                )
                .await
            }
        };
        if let Some(index) = chosen {
            let leader = candidates.remove(index);
            candidates.insert(0, leader);
            if session.is_some() {
                pinned_target = Some(leader);
            }
        }
        if !model_cfg.fallback {
            candidates.truncate(1);
        }
        ctx.timeline.phase("decision", phase);
    }

    // Suitability demotions on the surviving candidates, least-important
    // first — degraded providers, context-window fit, declared capabilities —
    // so the capability pass dominates.
    let route = Instant::now();
    let ordered: Vec<&Target> = {
        let health = state.health.lock().expect("health lock");
        let degraded = |t: &Target| health.degraded_for(&health_key(t), t.degraded_after_secs);
        let signals = Signals {
            inflight: &health.inflight,
            degraded: &degraded,
        };
        let pinned = routing::still_leads(pinned_target, &candidates);
        let ordered = routing::order_by_health(candidates, &signals, pinned);
        // The Messages shape keeps its prompt where the chat estimator does
        // not look (the top-level `system`, tool inputs and results): sized
        // by its own estimator, or a tool-heavy request would lead with a
        // target that cannot hold it.
        let needed = match endpoint {
            Endpoint::Messages => routing::estimate_messages_request_tokens(&payload),
            _ => routing::estimate_request_tokens(&payload),
        };
        let ordered = routing::order_by_context(ordered, needed);
        routing::order_by_capabilities(ordered, &routing::required_capabilities(&payload))
    };

    // Every check passed: reserve this request's worst-case cost for as long
    // as it is in flight, so concurrent requests see it instead of all
    // reading the same pre-request spend. The guard releases on every exit;
    // the real cost replaces it when the upstream reports usage. `body.len()`
    // is the raw length, like the gateway's `len(body)`.
    // The placement re-runs the budget predicate under the holds lock, so a
    // burst of concurrent requests cannot all pass the same pre-hold check.
    // A refusal here is the same answer the check above gives — same status,
    // message and audit action — because it *is* that check, just later and
    // atomic with the reservation.
    // The hold counts against every scope the request spends on — member,
    // team, org and model — so it is seen in every window of each (D7); the
    // provider joins it per candidate in the dispatch loop.
    let hold = match state.meter.reserve(
        &ctx.principal.key_id,
        einfachllm_core::metering::caller_scopes_with_session(
            &ctx.principal,
            &model,
            ctx.session_id.as_deref(),
        ),
        &budget,
        routing::estimate_max_cost(&ordered, hold_tokens(body_len, &ctx, &ordered)),
        config.budget_hold_secs,
    ) {
        Ok(hold) => hold,
        Err(err) => {
            audit_denial(
                state,
                &ctx.principal,
                &format!("budget.{}", err.scope),
                &model,
                &ctx.request_id,
            );
            push_limit_headers(budget_headers(err.scope, err.period, 0.0, &config.currency));
            return Err(error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "insufficient_quota",
                &budget_exceeded_message(&err, chrono::Utc::now()),
                &ctx.request_id,
            ));
        }
    };
    if let Some((scope, period, remaining)) = budget_headroom(state, &budget) {
        push_limit_headers(budget_headers(scope, period, remaining, &config.currency));
    }

    let stream = endpoint.streams()
        && payload
            .get("stream")
            .and_then(|s| s.as_bool())
            .unwrap_or(false);
    // Chat only: force the final usage chunk upstream on every stream —
    // budget settlement reads it, so client input must never be able to
    // switch billing off. When the client did not ask for it, the relay
    // strips exactly that chunk back out (see SseTee). The Responses stream
    // reports usage natively (the gateway injects nothing there).
    let client_wants_usage = if endpoint == Endpoint::Chat {
        let wants = payload
            .get("stream_options")
            .and_then(|o| o.get("include_usage"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if stream {
            let mut opts = payload
                .get("stream_options")
                .and_then(|o| o.as_object())
                .cloned()
                .unwrap_or_default();
            opts.insert("include_usage".to_owned(), serde_json::Value::Bool(true));
            payload["stream_options"] = serde_json::Value::Object(opts);
        }
        wants
    } else {
        // A Messages or Responses request served through the chat
        // translation is a chat stream on the wire, and its translation
        // back reads the usage chunk (the closing `message_delta`, the
        // `response.completed` usage): the relay must keep it. A native
        // Responses relay never sees the tee.
        matches!(endpoint, Endpoint::Messages | Endpoint::Responses)
    };

    let candidates: Vec<Target> = ordered.into_iter().cloned().collect();
    ctx.timeline.phase("route", route);
    Ok(Precheck {
        model,
        ctx,
        candidates,
        payload,
        stream,
        client_wants_usage,
        hold,
        config,
        beta,
        responses_state,
    })
}

/// The agents whose own `User-Agent` product token names them, when the
/// client sent no `X-EinfachLLM-Agent`: a coding agent never sets the
/// gateway's header, and without this the per-agent statistics stay empty
/// for exactly the traffic they were built for. Matched case-insensitively
/// against the first product token of the header (the text before the
/// version's `/`), mapped to the agent tag it aggregates under — `kilo` and
/// `Kilo-Code` are the two `User-Agent` shapes Kilo Code sends (its
/// installation UA on Anthropic targets, its `DEFAULT_HEADERS` override
/// elsewhere), so both land on one agent. Gemini CLI's own `User-Agent` is
/// `GeminiCLI/<version>/<model> (…)` — `GeminiCLI-<client>` when an
/// embedding surface names itself — so `geminicli` and its `geminicli-`
/// variants land on the `gemini-cli` tag too.
const KNOWN_AGENT_PRODUCTS: &[(&str, &str)] = &[
    ("claude-cli", "claude-cli"),
    ("codex_cli_rs", "codex_cli_rs"),
    ("opencode", "opencode"),
    ("deepseek-harness", "deepseek-harness"),
    ("kilo", "kilo-code"),
    ("kilo-code", "kilo-code"),
    ("cline", "cline"),
    ("aider", "aider"),
    ("gemini-cli", "gemini-cli"),
    ("geminicli", "gemini-cli"),
    ("roo-code", "roo-code"),
    ("goose", "goose"),
    ("openhands", "openhands"),
];

/// The agent tag inferred from the request when the attribution header is
/// absent: Codex's `originator` header, else a known coding agent's
/// `User-Agent` product. A log tag only, never a security input.
fn infer_agent(headers: &HeaderMap) -> Option<String> {
    if let Some(originator) = header_tag(headers, "originator").filter(|o| !o.trim().is_empty()) {
        return Some(originator.trim().to_owned());
    }
    let ua = headers.get(header::USER_AGENT)?.to_str().ok()?;
    let product = ua.split_whitespace().next()?.split('/').next()?;
    let lowered = product.to_ascii_lowercase();
    if lowered.starts_with("geminicli-") {
        return Some("gemini-cli".to_owned());
    }
    KNOWN_AGENT_PRODUCTS
        .iter()
        .find(|(product, _)| *product == lowered)
        .map(|(_, tag)| tag.to_string())
}

/// The tool outcomes a request body reports for the model's previous turn,
/// on the surfaces that carry a conversation.
fn request_tool_results(payload: &serde_json::Value, endpoint: Endpoint) -> Vec<ToolOutcome> {
    let wire = match endpoint {
        Endpoint::Chat => Wire::Chat,
        Endpoint::Messages => Wire::Messages,
        Endpoint::Responses => Wire::Responses,
        Endpoint::Embeddings
        | Endpoint::Rerank
        | Endpoint::Transcriptions
        | Endpoint::Speech
        | Endpoint::Images => return Vec::new(),
    };
    einfachllm_core::tool_outcomes::trailing_results(payload, wire)
}

/// The session headers coding agents send themselves, in precedence order.
/// The configured attribution header (`settings.session_header`) wins over
/// every one of these; they are the fallbacks that make per-session statistics
/// work for agents the operator cannot reconfigure. A log tag only (and the
/// `session_affinity` key), never a security input. Ordered so the more
/// specific/vendor headers are read last and the widely-shared shapes first.
const INFERRED_SESSION_HEADERS: &[&str] = &[
    // OpenAI Codex
    "session_id",
    // OpenCode and Kilo Code's OpenCode fork
    "x-session-id",
    "x-session-affinity",
    // Kilo Code
    "x-kilo-session",
    // OpenCode Go
    "x-opencode-session",
    // DeepSeek Harness (official DeepSeek adapter)
    "x-deepseek-harness-session-id",
];

/// The `x-opencode-session` value for an upstream on `opencode.ai`: the
/// agent's session, else the request id (the host rejects a request with no
/// session). `None` for every other host, so no session id leaves for a
/// provider that did not ask for it.
fn opencode_session_header(
    base_url: &str,
    session: Option<&str>,
    request_id: &str,
) -> Option<String> {
    let url = reqwest::Url::parse(base_url).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    if host != "opencode.ai" && !host.ends_with(".opencode.ai") {
        return None;
    }
    let value = session
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(request_id);
    (!value.is_empty()).then(|| value.to_owned())
}

/// The session tag inferred when the attribution header is absent, in
/// precedence order: the first session header the agent sent (Codex's
/// `session_id`, OpenCode's `x-session-id`/`x-session-affinity`, Kilo Code's
/// `x-kilo-session`, OpenCode Go's `x-opencode-session`, DeepSeek Harness's
/// `x-deepseek-harness-session-id`), then the session id Claude Code embeds
/// in the Anthropic `metadata.user_id` (see [`claude_code_session`]),
/// then the last-resort top-level `prompt_cache_key` some clients put on
/// chat and responses bodies. Feeds the usage row and — on an alias with
/// `session_affinity` — the routing pin, so an agent's conversation keeps
/// hitting the target that holds its prompt cache. Capped like the header.
fn infer_session(headers: &HeaderMap, payload: &serde_json::Value) -> Option<String> {
    for name in INFERRED_SESSION_HEADERS {
        if let Some(session) = header_tag(headers, name).filter(|s| !s.trim().is_empty()) {
            return Some(session.trim().to_owned());
        }
    }
    let user_id = payload
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(|u| u.as_str())
        .and_then(claude_code_session);
    user_id.or_else(|| {
        payload
            .get("prompt_cache_key")
            .and_then(|k| k.as_str())
            .and_then(session_tag)
    })
}

/// The session id in Claude Code's `metadata.user_id`: the `session_id` of the
/// JSON object newer versions send as a string, else what follows `session_`
/// in the older `user_…_account_…_session_<id>` form.
fn claude_code_session(user_id: &str) -> Option<String> {
    if let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(user_id) {
        return fields
            .get("session_id")
            .and_then(|s| s.as_str())
            .and_then(session_tag);
    }
    user_id
        .rsplit_once("session_")
        .and_then(|(_, s)| session_tag(s))
}

/// A session label taken from a body field: trimmed, without `\0` (a header
/// cannot carry one, a JSON string can, and the usage row is stored without
/// it, so the tag the session budget is checked under has to match), capped;
/// `None` when nothing is left.
fn session_tag(raw: &str) -> Option<String> {
    let clean = raw.replace('\0', "");
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.chars().take(HEADER_TAG_MAX_CHARS).collect())
}

/// What ties one gateway call (an MCP `tools/call`, an A2A send) to the run it
/// belongs to: the same session and agent tags `/v1` stamps on its usage row,
/// read the same way, and the call's own timeline in the client's trace. So a
/// run's LLM turns, tool calls and agent calls share a session id in the
/// usage facts and a trace id in the spans. Log tags and trace ids only —
/// never a security input, never request or response content.
#[derive(Clone)]
pub(crate) struct CallMeta {
    pub session_id: Option<String>,
    pub agent: Option<String>,
    pub timeline: Timeline,
}

/// Resolve a call's session tag from headers, inferred agent headers, protocol
/// context, or an active A2A chain node (so sub-agent calls roll up into the
/// root session automatically).
pub(crate) fn resolve_call_session(
    headers: &HeaderMap,
    config: &DpConfig,
    principal: &Principal,
    context: Option<&str>,
) -> Option<String> {
    header_tag(headers, &config.session_header)
        .or_else(|| infer_session(headers, &serde_json::Value::Null))
        .or_else(|| context.and_then(session_tag))
        .or_else(|| principal.chain.as_ref().and_then(|c| c.session_id.clone()))
}

impl CallMeta {
    /// `context` is a conversation id the protocol itself carries (A2A's
    /// `contextId`); it names the session only when no header does.
    pub(crate) fn new(
        state: &AppState,
        headers: &HeaderMap,
        config: &DpConfig,
        started: Instant,
        context: Option<&str>,
    ) -> CallMeta {
        CallMeta::build(state.traces, headers, config, started, context)
    }

    fn build(
        traced: bool,
        headers: &HeaderMap,
        config: &DpConfig,
        started: Instant,
        context: Option<&str>,
    ) -> CallMeta {
        let session_id = header_tag(headers, &config.session_header)
            .or_else(|| infer_session(headers, &serde_json::Value::Null))
            .or_else(|| context.and_then(session_tag));
        let agent = header_tag(headers, &config.agent_header)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| infer_agent(headers));
        let ids = traced.then(|| {
            TraceIds::from_traceparent(headers.get("traceparent").and_then(|v| v.to_str().ok()))
        });
        CallMeta {
            session_id,
            agent,
            timeline: Timeline::new(started, ids),
        }
    }

    /// Inherit the active A2A chain's root session when the hop sent none of
    /// its own, so sub-agent tool/model calls roll up into the root session.
    pub(crate) fn with_chain_session(mut self, principal: &Principal) -> Self {
        if self.session_id.is_none() {
            self.session_id = principal.chain.as_ref().and_then(|c| c.session_id.clone());
        }
        self
    }

    /// Stamp the tags and the exportable trace on the call's usage event.
    pub(crate) fn apply(&self, event: &mut einfachllm_core::metering::UsageEvent) {
        event.session_id = self.session_id.clone();
        event.agent = self.agent.clone();
        event.trace = self.timeline.trace();
    }

    /// An upstream attempt is about to be sent: the span id its
    /// `traceparent` names, and the header value when propagation is on.
    pub(crate) fn upstream_sending(
        &mut self,
        state: &AppState,
        sent: Instant,
    ) -> (Option<einfachllm_core::timing::SpanId>, Option<String>) {
        let span = self.timeline.upstream_sending(sent);
        let traceparent = span
            .filter(|_| state.trace_propagate)
            .and_then(|span| self.timeline.traceparent(span));
        (span, traceparent)
    }
}

/// The candidate walk shared by every `/v1` dispatch surface: each
/// region-eligible target in router order is refused (parked, breaker-open,
/// at capacity, denied by its provider policy) or dispatched to; the first
/// committed answer wins, a terminal upstream error is rewrapped without
/// fallback, and exhaustion answers the shortest remaining park (429) or the
/// last transient failure. Every error path records the usage row and the
/// metrics and releases the budget hold, which is why the hold travels
/// through here and comes back only with a served answer.
#[allow(clippy::too_many_arguments)]
async fn walk_candidates<'a>(
    state: &Arc<AppState>,
    config: &Arc<DpConfig>,
    ctx: &mut RequestCtx,
    candidates: &'a [Target],
    payload: &mut serde_json::Value,
    endpoint: Endpoint,
    model: &str,
    stream: bool,
    beta: Option<&HeaderValue>,
    mut hold: Option<HoldGuard>,
) -> Result<(Picked<'a>, Option<HoldGuard>), Response> {
    let started = ctx.started;
    let deadline = config.request_deadline_secs.map(Duration::from_secs_f64);
    let breaker = BreakerSettings::from_config(config);
    // The gateway walks candidates in order and *refuses* skipped targets
    // (parked, breaker-open, at capacity); with every target refused, the
    // answer is the rate limit it actually is.
    let mut last: (u16, String) = (503, "all fallback targets failed".to_owned());
    let policy_now = chrono::Utc::now();
    let mut provider_verdicts = HashMap::new();
    let mut provider_denied = 0usize;
    let mut last_provider_denial = None;
    for target in candidates {
        if out_of_time(started, deadline) {
            last = (
                504,
                "request deadline exceeded before a provider answered".to_owned(),
            );
            break;
        }
        let Some(slot) = SlotGuard::acquire(&state.health, target, breaker.cooldown) else {
            // A parked target yields 429 rather than a bare 503, so a request
            // that finds every target throttled is reported as such.
            let health = state.health.lock().expect("health lock");
            last = if health
                .parked_remaining(&target.provider_id, &health_key(target))
                .is_some()
            {
                ctx.note_tried(target, 429);
                (
                    429,
                    format!("provider '{}' is rate limited upstream", target.provider_id),
                )
            } else {
                ctx.note_tried(target, 503);
                (
                    503,
                    format!("provider '{}' unavailable", target.provider_id),
                )
            };
            continue;
        };
        if let Err(denial) = check_provider_policy(
            state,
            &target.provider_id,
            ctx.tpm_reserve,
            policy_now,
            &mut provider_verdicts,
            hold.as_ref(),
        )
        .await
        {
            slot.cancel();
            // Both denial kinds answer 429 (quota is a rate limit here).
            ctx.note_tried(target, 429);
            provider_denied += 1;
            last_provider_denial = Some(sooner_denial(last_provider_denial.take(), denial));
            continue;
        }
        payload["model"] = serde_json::Value::String(target.upstream_model.clone());
        let call = UnansweredCall::new(state, ctx, target, endpoint, payload, stream, hold);
        let attempt = dispatch_target(
            state,
            payload,
            target,
            endpoint,
            model,
            config,
            stream,
            deadline,
            started,
            beta,
            &mut ctx.timeline,
            state.trace_propagate,
            ctx.session_id.as_deref(),
            &ctx.request_id,
            &call.asked,
        )
        .await;
        hold = call.answered();
        // The slot is held for the whole response: a committed stream keeps
        // it until its finalizer runs, everything else frees it here.
        settle_slot(slot, &attempt);
        match attempt {
            Attempt::Picked(p) => return Ok((p, hold)),
            Attempt::Terminal {
                target,
                status,
                kind,
                detail,
            } => {
                // Nothing was billed: release the hold now instead of
                // reserving cost for a dead request until its TTL.
                drop(hold);
                let mut event =
                    ctx.event(Some(target), "error", Some(status.as_u16() as i64), stream);
                event.latency_ms = ctx.started.elapsed().as_millis() as i64;
                state.meter.record(event);
                state.metrics.record_call(
                    &call_labels(ctx, Some(target)),
                    "error",
                    0,
                    0,
                    0,
                    0.0,
                    started.elapsed().as_secs_f64(),
                    None,
                    ctx.call_timing(Some(target)),
                );
                return Err(error_response(status, kind, &detail, &ctx.request_id));
            }
            Attempt::Transient { status, detail } => {
                ctx.note_tried(target, status);
                last = (status, detail);
            }
        }
    }
    if provider_denied == candidates.len() {
        drop(hold);
        return Err(provider_policy_denial_response(
            state,
            ctx,
            last_provider_denial.expect("a denied candidate carries its reason"),
        ));
    }
    // Every candidate failed or was refused. A 429 is reported as the rate
    // limit it is, carrying the *shortest* remaining park across the
    // candidates. Nothing will bill: drop the hold.
    drop(hold);
    let mut event = ctx.event(None, "error", Some(last.0 as i64), stream);
    event.latency_ms = ctx.started.elapsed().as_millis() as i64;
    state.meter.record(event);
    state.metrics.record_call(
        &call_labels(ctx, None),
        "error",
        0,
        0,
        0,
        0.0,
        started.elapsed().as_secs_f64(),
        None,
        ctx.call_timing(None),
    );
    if last.0 == 429 {
        let min_park = {
            let health = state.health.lock().expect("health lock");
            candidates
                .iter()
                .filter_map(|t| health.parked_remaining(&t.provider_id, &health_key(t)))
                .min()
        };
        let mut resp = error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            &last.1,
            &ctx.request_id,
        );
        if let Some(delay) = min_park {
            let secs = delay.as_secs_f64().ceil().max(1.0);
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        return Err(resp);
    }
    let status = StatusCode::from_u16(last.0).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    Err(error_response(
        status,
        "upstream_error",
        &last.1,
        &ctx.request_id,
    ))
}

/// What a buffered 2xx told this side about itself, read by the surface
/// that understands the body's shape and settled by `finish_buffered`.
struct Buffered {
    /// The usage the upstream reported, `None` for none (the estimate then
    /// stands in for a recognized answer).
    usage: Option<ParsedUsage>,
    finish_reason: Option<String>,
    tool_calls: Vec<String>,
    /// The assembled completion text for an opted-in key's retained record.
    text: Option<String>,
    /// The model the upstream named, for the mismatch check.
    got_model: Option<String>,
}

/// Settle a fully delivered buffered answer: meter it (or the estimate),
/// settle the hold with the real cost as that lands, write the retained
/// record, settle the rate limits and the metrics. `None` is a 2xx body this
/// side could not recognize as a completion: nothing is metered for it and
/// TPM settles the estimate, exactly as the chat relay has always done.
fn finish_buffered(
    state: &Arc<AppState>,
    config: &Arc<DpConfig>,
    ctx: &RequestCtx,
    target: &Target,
    hold: Option<HoldGuard>,
    buffered: Option<Buffered>,
) -> (i64, i64, f64) {
    let mut event = ctx.event(Some(target), "success", None, false);
    let mut tokens = (0i64, 0i64, 0i64);
    let mut reported = false;
    if let Some(buffered) = buffered {
        if target.protocol.openai_wire() || buffered.got_model.is_some() {
            warn_model_mismatch(state, config, ctx, target, buffered.got_model.as_deref());
        }
        meter_usage(&mut event, ctx, target, buffered.usage, true);
        reported = !event.estimated;
        tokens = (event.tokens_in, event.tokens_out, event.cached_tokens);
        event.finish_reason = buffered.finish_reason;
        event.tool_calls = buffered.tool_calls;
        // The retained record for an opted-in key, off the body already
        // parsed here — the whole reason capture is nearly free on this path.
        if let Some(row) = ctx.audit_row(
            Some(target),
            buffered.text,
            event.finish_reason.clone(),
            event.tokens_in,
            event.tokens_out,
        ) {
            state.inference_audit.record(row);
        }
    }
    event.latency_ms = ctx.started.elapsed().as_millis() as i64;
    let cost = event.cost;
    let settle = (event.tokens_in, event.tokens_out, reported);
    let metered = (event.tokens_in, event.tokens_out, cost);
    state.meter.record_settling(event, hold);
    settle_rate_limits(
        state,
        ctx,
        settle.0,
        settle.1,
        true,
        true,
        settle.2,
        Some(target.provider_id.clone()),
    );
    state.metrics.record_call(
        &call_labels(ctx, Some(target)),
        "success",
        tokens.0,
        tokens.1,
        tokens.2,
        cost,
        ctx.started.elapsed().as_secs_f64(),
        None,
        ctx.call_timing(Some(target)),
    );
    metered
}

/// A buffered OpenAI chat completion, as the chat relay reads it.
fn buffered_chat(parsed: &serde_json::Value, protocol: Protocol) -> Buffered {
    let first_choice = parsed.get("choices").and_then(|c| c.get(0));
    Buffered {
        usage: reported_usage(parsed, protocol),
        finish_reason: first_choice
            .and_then(|c| c.get("finish_reason"))
            .and_then(|f| f.as_str())
            .map(str::to_owned),
        tool_calls: first_choice
            .and_then(|c| c.get("message"))
            .map(|m| names_by_index(m.get("tool_calls")))
            .unwrap_or_default()
            .into_values()
            .collect(),
        text: openai_message_text(parsed),
        // A translated body names the model this side echoed, not the one
        // the upstream served: only an OpenAI upstream's own answer is
        // checked here (the native relay reads the Messages object's).
        got_model: protocol
            .openai_wire()
            .then(|| parsed.get("model").and_then(|m| m.as_str()))
            .flatten()
            .map(str::to_owned),
    }
}

/// A buffered native Anthropic Messages object, read the same way.
fn buffered_message(parsed: &serde_json::Value) -> Buffered {
    Buffered {
        usage: anthropic::message_usage(parsed),
        finish_reason: anthropic::message_finish_reason(parsed).map(str::to_owned),
        tool_calls: anthropic::message_tool_names(parsed),
        text: anthropic::message_text(parsed),
        got_model: parsed
            .get("model")
            .and_then(|m| m.as_str())
            .map(str::to_owned),
    }
}

/// `POST /v1/chat/completions`: the shared pipeline, then the chat dispatch
/// loop (mixed-protocol fallback, streaming tee).
pub async fn chat_completions(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    serve_chat(state, peer, headers, InboundBody::Raw(body), None).await
}

/// The chat pipeline behind `/v1/chat/completions`, also entered by a
/// surface that translates its own wire format into a chat request
/// (`gemini.rs`). Such a surface authenticates — and checks the IP
/// allowlist — before it reads its body, and hands the principal in; the
/// chat route itself passes `None` and the precheck authenticates.
pub(crate) async fn serve_chat(
    state: Arc<AppState>,
    peer: SocketAddr,
    headers: HeaderMap,
    body: InboundBody,
    authenticated: Option<Authenticated>,
) -> Response {
    let mut pre = match precheck(&state, peer, &headers, body, Endpoint::Chat, authenticated).await
    {
        Ok(pre) => pre,
        Err(resp) => return resp,
    };
    let config = Arc::clone(&pre.config);
    let mut ctx = pre.ctx.clone();
    let model = pre.model.clone();
    let mut payload = std::mem::take(&mut pre.payload);
    let stream = pre.stream;
    let hold = pre.hold.take();
    let client_wants_usage = pre.client_wants_usage;
    // The response cache: after every admission check and the request
    // guardrails (the key hashes the redacted body), before any provider is
    // asked. A hit releases the budget hold and is answered from storage.
    let cache = cache_plan(&state, &config, &headers, &ctx.principal, &model, &payload);
    if let Some(plan) = cache.as_ref().filter(|plan| plan.read) {
        let cipher = state
            .response_cache
            .as_ref()
            .expect("a plan needs the cipher");
        match einfachllm_core::response_cache::lookup_with_l1(
            &state.db,
            Some(&state.response_cache_l1),
            cipher,
            &plan.scope,
            &plan.key,
            chrono::Utc::now().timestamp(),
        )
        .await
        {
            Ok(Some(stored)) => {
                drop(hold);
                return serve_cached(
                    &state,
                    &config,
                    &ctx,
                    &model,
                    stored,
                    stream,
                    client_wants_usage,
                )
                .await;
            }
            Ok(None) => state.metrics.record_response_cache(&model, "miss", None),
            // An unreadable cache is a miss, never a failed request.
            Err(_) => state.metrics.record_response_cache(&model, "miss", None),
        }
    }
    let cache_header = cache.as_ref().map(CachePlan::header);
    let candidates = std::mem::take(&mut pre.candidates);
    let (picked, hold) = match walk_candidates(
        &state,
        &config,
        &mut ctx,
        &candidates,
        &mut payload,
        Endpoint::Chat,
        &model,
        stream,
        None,
        hold,
    )
    .await
    {
        Ok(served) => served,
        Err(resp) => return resp,
    };

    let (target, status, content_type, bytes) = match picked {
        Picked::Streaming(target, upstream) => {
            let content_type = upstream
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/event-stream")
                .to_owned();
            let principal = Arc::clone(&ctx.principal);
            let active_skill = ctx.active_skill.clone();
            let request_id = ctx.request_id.clone();
            let write = cache.filter(|plan| plan.write);
            let settled = crate::stream_cache::SettledSlot::default();
            if write.is_some() {
                ctx.stream_settled = Some(settled.clone());
            }
            let resp = stream_response(
                state.clone(),
                config.clone(),
                ctx,
                target.clone(),
                upstream,
                content_type,
                client_wants_usage,
                hold,
            );
            let mut resp = crate::response_guard::guard_stream(
                resp,
                crate::response_guard::StreamWire::Chat,
                state.clone(),
                &config,
                principal,
                active_skill,
                model.clone(),
                request_id,
            );
            // Copied behind the guardrails, so only what they released is
            // stored, and only once the stream has ended normally.
            if let Some(plan) = write {
                resp = resp.map(|body| {
                    crate::stream_cache::record(body, settled, move |answer, spent| async move {
                        store_cached(
                            &state,
                            &plan,
                            &model,
                            &answer,
                            spent.tokens_in,
                            spent.tokens_out,
                            spent.cost,
                        )
                        .await;
                    })
                });
            }
            return with_cache_header(resp, cache_header);
        }
        Picked::Buffered(target, status, content_type, bytes) => {
            (target, status, content_type, bytes)
        }
    };

    // 2xx, fully delivered: meter it, settle the hold with the real cost as
    // that lands, relay it. The hold outlives the registration on purpose —
    // see `Meter::record_settling`.
    // A 2xx body that is not a JSON object is not a completion any surface
    // here can present: `/v1/messages` answers 502 for exactly this body
    // (`messages.rs`), so billing an estimate for it charges the caller for
    // an answer they provably never received. The estimate stands in for
    // missing *usage* on a recognizable answer, never for a body this side
    // could not recognize — the row stays at zero, as it did before the
    // estimate existed.
    let parsed = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .filter(serde_json::Value::is_object);
    let (tokens_in, tokens_out, cost) = finish_buffered(
        &state,
        &config,
        &ctx,
        target,
        hold,
        parsed.as_ref().map(|p| buffered_chat(p, target.protocol)),
    );
    let (body, released) = if let Some(parsed) = parsed {
        match crate::response_guard::guard_buffered(
            &state,
            &config,
            &ctx.principal,
            ctx.active_skill.as_deref(),
            parsed.clone(),
            einfachllm_core::guardrails::Extractor::ChatResponseToolCalls,
            &model,
            &ctx.request_id,
        )
        .await
        {
            Ok(guarded) if guarded == parsed => (Body::from(bytes), Some(guarded)),
            Ok(guarded) => (
                Body::from(serde_json::to_vec(&guarded).expect("serializable")),
                Some(guarded),
            ),
            Err(refusal) => return refusal,
        }
    } else {
        (Body::from(bytes), None)
    };
    // Only what the response guardrails released is kept: an answer they
    // refuse is never stored, and a redacted one is stored redacted.
    if let (Some(plan), Some(answer)) = (cache.filter(|plan| plan.write), released.as_ref()) {
        if status.is_success() && einfachllm_core::response_cache::cacheable_response(answer) {
            store_cached(&state, &plan, &model, answer, tokens_in, tokens_out, cost).await;
        }
    }
    let resp = with_cache_header(
        passthrough(
            status,
            &content_type,
            &ctx.request_id,
            target,
            ctx.server_timing(),
            body,
        ),
        cache_header,
    );
    with_cost_headers(
        resp,
        &state,
        &config,
        &ctx.principal,
        ctx.session_id.as_deref(),
        Some(cost),
        target_pricing_status(target),
    )
    .await
}

/// What the response cache does for one chat request
/// (`einfachllm_core::response_cache`): where it looks, under which key, and
/// whether the client let it read or write.
struct CachePlan {
    scope: einfachllm_core::response_cache::Scope,
    key: String,
    read: bool,
    write: bool,
}

impl CachePlan {
    /// The `x-einfachllm-cache` value of a response that was not a hit.
    fn header(&self) -> &'static str {
        if self.read {
            "miss"
        } else {
            "bypass"
        }
    }
}

/// The cache plan of a chat request, or `None` when nothing is cached for
/// it: no master key, no cache policy in force for the authenticated key,
/// or a request a stored answer cannot stand in for. The client's
/// `Cache-Control` can only narrow it: `no-cache` skips the lookup,
/// `no-store` skips both the lookup and the write. Never a way in — the
/// scope is the principal's.
fn cache_plan(
    state: &AppState,
    config: &DpConfig,
    headers: &HeaderMap,
    principal: &Principal,
    model: &str,
    payload: &serde_json::Value,
) -> Option<CachePlan> {
    state.response_cache.as_ref()?;
    let scope = einfachllm_core::response_cache::resolve(principal, &config.cache_policies)?;
    let routing =
        config.route_fingerprint(model, principal.regions.effective(config.open_region_set()));
    let key = einfachllm_core::response_cache::cache_key(&scope, model, &routing, payload)?;
    let directives: Vec<String> = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|directive| directive.trim().to_ascii_lowercase())
        .collect();
    let has = |name: &str| directives.iter().any(|d| d == name);
    let no_store = has("no-store");
    Some(CachePlan {
        scope,
        key,
        read: !no_store && !has("no-cache"),
        write: !no_store,
    })
}

/// Mark a response with the cache outcome, when a plan applied.
fn with_cache_header(mut response: Response, value: Option<&'static str>) -> Response {
    if let Some(value) = value {
        response
            .headers_mut()
            .insert("x-einfachllm-cache", HeaderValue::from_static(value));
    }
    response
}

/// Store an answer, so the next identical request finds it: a buffered one
/// before it is relayed, a streamed one after its last event. Only for a
/// team or key that opted in, and only on a miss. A failed write is a miss
/// next time, never an error now: the client gets its answer either way.
async fn store_cached(
    state: &Arc<AppState>,
    plan: &CachePlan,
    model: &str,
    answer: &serde_json::Value,
    tokens_in: i64,
    tokens_out: i64,
    cost: f64,
) {
    let Some(cipher) = state.response_cache.as_ref() else {
        return;
    };
    match einfachllm_core::response_cache::store_with_l1(
        &state.db,
        Some(&state.response_cache_l1),
        cipher,
        &plan.scope,
        model,
        &plan.key,
        answer,
        tokens_in,
        tokens_out,
        cost,
        chrono::Utc::now().timestamp(),
    )
    .await
    {
        Ok(()) => state.metrics.record_response_cache(model, "stored", None),
        Err(einfachllm_core::response_cache::StoreError::TooLarge) => {}
        Err(einfachllm_core::response_cache::StoreError::Db(err)) => {
            eprintln!("response cache write failed: {err}");
        }
    }
}

/// Answer a chat request from a stored answer: a fresh id and timestamp,
/// usage zero (no provider was asked), the response guardrails applied as
/// to any answer, and `x-einfachllm-cache: hit`. A streaming request gets
/// the answer as one content chunk, the finish chunk, the usage chunk when
/// the client asked for it, and `[DONE]`.
async fn serve_cached(
    state: &Arc<AppState>,
    config: &Arc<DpConfig>,
    ctx: &RequestCtx,
    model: &str,
    stored: einfachllm_core::response_cache::Stored,
    stream: bool,
    client_wants_usage: bool,
) -> Response {
    let id = format!("chatcmpl-cache-{}", ctx.request_id);
    let created = chrono::Utc::now().timestamp();
    let zero_usage =
        serde_json::json!({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0});
    let mut body = stored.body;
    body["id"] = serde_json::json!(id);
    body["created"] = serde_json::json!(created);
    body["usage"] = zero_usage.clone();
    // Run output guardrails before recording hit metrics or content audit,
    // and before framing SSE: the cached answer is already buffered in memory,
    // so both JSON and streaming replays get a clean refusal if a policy
    // blocks or fails closed.
    let guarded = match crate::response_guard::guard_buffered(
        state,
        config,
        &ctx.principal,
        ctx.active_skill.as_deref(),
        body,
        einfachllm_core::guardrails::Extractor::ChatResponseToolCalls,
        model,
        &ctx.request_id,
    )
    .await
    {
        Ok(guarded) => guarded,
        Err(refusal) => return refusal,
    };
    settle_cached_success(state, ctx);
    state.metrics.record_response_cache(
        model,
        "hit",
        Some((stored.tokens_in + stored.tokens_out, stored.cost)),
    );
    // A hit is a served request: its usage row has no provider, no tokens
    // and no cost, and carries what the replayed answer cost when it was
    // first served — the dashboard's "saved by the response cache".
    let mut event = ctx.event(None, "success", None, stream);
    event.latency_ms = ctx.started.elapsed().as_millis() as i64;
    event.finish_reason = Some("stop".to_owned());
    event.response_cache_hit = true;
    event.response_cache_saved_tokens = stored.tokens_in + stored.tokens_out;
    event.response_cache_saved_cost = stored.cost;
    state.meter.record(event);
    // A key or team that opted in to content audit keeps a record of every
    // covered request, a hit included: the prompt and the answer served from
    // storage. No provider was asked, so no upstream model, protocol or
    // tokens; the finish reason is the stored answer's (always `stop`).
    if let Some(row) = ctx.audit_row(
        None,
        Some(einfachllm_core::response_cache::answer_text(&guarded).to_owned()),
        Some("stop".to_owned()),
        0,
        0,
    ) {
        state.inference_audit.record(row);
    }
    let respond = |content_type: &str, payload: Body| {
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type)
            .header("x-request-id", ctx.request_id.as_str())
            .header("x-einfachllm-cache", "hit");
        if let Some(timing) = ctx.server_timing() {
            builder = builder.header("server-timing", timing);
        }
        builder
            .body(payload)
            .expect("static response parts are valid")
    };
    if !stream {
        return respond(
            "application/json",
            Body::from(serde_json::to_vec(&guarded).expect("serializable")),
        );
    }
    let chunk = |choices: serde_json::Value| {
        serde_json::json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": guarded.get("model").cloned().unwrap_or(serde_json::Value::Null),
            "choices": choices,
        })
    };
    let delta = einfachllm_core::response_cache::stream_delta(&guarded);
    let mut events = vec![
        chunk(serde_json::json!([{"index": 0,
            "delta": delta, "finish_reason": null}])),
        chunk(serde_json::json!([{"index": 0, "delta": {}, "finish_reason": "stop"}])),
    ];
    if client_wants_usage {
        let mut usage = chunk(serde_json::json!([]));
        usage["usage"] = zero_usage;
        events.push(usage);
    }
    let mut sse = String::new();
    for event in events {
        sse.push_str("data: ");
        sse.push_str(&event.to_string());
        sse.push_str("\n\n");
    }
    sse.push_str("data: [DONE]\n\n");
    respond("text/event-stream", Body::from(sse))
}

/// The usage an upstream actually reported in a buffered body, or `None`.
///
/// Presence is the answer for an OpenAI-protocol upstream: the block is its
/// own, so a block of zeros is a figure it gave and must be believed rather
/// than replaced by an estimate. It is not the answer for Anthropic or
/// Bedrock, because by this point the body is *our* translation of theirs and
/// the translator always writes a usage block, filling it from fields the
/// upstream may never have sent. A block of zeros there is the absence of a
/// report wearing the shape of one.
fn reported_usage(parsed: &serde_json::Value, protocol: Protocol) -> Option<ParsedUsage> {
    let usage = parsed
        .get("usage")
        .filter(|u| truthy_usage(u))
        .map(parse_usage)?;
    // `parse_usage` floors, so a translated block of *negatives* reaches this
    // check as zeros and is read the same way: as no report, billed at the
    // estimate. That is the intended reading — a negative count is no more a
    // measurement than a synthesized zero — and it is why this protocol bills
    // an estimate for the same block a Chat target bills at zero.
    if matches!(
        protocol,
        Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse
    ) && usage.tokens_in == 0
        && usage.tokens_out == 0
    {
        return None;
    }
    Some(usage)
}

/// The completion-ceiling field names the client could name on this
/// surface that the target actually reads, and the ceiling that applies
/// when none of them survives to the upstream.
///
/// A chat request names `max_completion_tokens` / `max_tokens` (and
/// `max_output_tokens`, which only an OpenAI upstream reads); the Anthropic
/// translation knows the first two and sends its own `DEFAULT_MAX_TOKENS`
/// when neither is named. A Responses request names `max_output_tokens`
/// alone: served natively it goes to the upstream as it is; translated, it
/// becomes the chat `max_completion_tokens` and reaches every target that
/// way (the Anthropic adapter's `max_tokens`), with the translator's default
/// standing in on an Anthropic or Bedrock target when it is absent. A
/// Messages request names `max_tokens`, which every target reads (natively,
/// or as the chat `max_tokens` after translation).
fn honored_ceilings(target: &Target, endpoint: Endpoint) -> (&'static [&'static str], Option<i64>) {
    match endpoint {
        Endpoint::Responses => {
            let translated_default = if responses_native(target) {
                None
            } else {
                match target.protocol {
                    Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse => {
                        Some(crate::anthropic::DEFAULT_MAX_TOKENS)
                    }
                    Protocol::OpenAi | Protocol::Azure | Protocol::Vertex => None,
                }
            };
            (&["max_output_tokens"], translated_default)
        }
        Endpoint::Messages => (&["max_tokens"], None),
        _ => match target.protocol {
            Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse => (
                &["max_completion_tokens", "max_tokens"],
                Some(crate::anthropic::DEFAULT_MAX_TOKENS),
            ),
            _ => (
                &["max_completion_tokens", "max_tokens", "max_output_tokens"],
                None,
            ),
        },
    }
}

/// The spellings a target's `parameter_drop` / `parameter_override` use for
/// the ceiling on this surface: the route params apply to the body as it is
/// dispatched, which for a translated Responses request is the chat shape.
fn route_ceiling_keys(target: &Target, endpoint: Endpoint) -> &'static [&'static str] {
    match endpoint {
        Endpoint::Responses if !responses_native(target) => {
            &["max_completion_tokens", "max_tokens"]
        }
        Endpoint::Messages => &["max_tokens"],
        _ => honored_ceilings(target, endpoint).0,
    }
}

/// A target's forced completion ceiling, when it overrides the client's.
fn forced_completion(target: &Target, endpoint: Endpoint) -> Option<i64> {
    route_ceiling_keys(target, endpoint).iter().find_map(|key| {
        target
            .parameter_override
            .get(*key)
            .and_then(serde_json::Value::as_i64)
            .filter(|n| *n > 0)
    })
}

/// The token count a budget hold is sized from: the larger of the two prompt
/// estimates plus the dearest completion ceiling any candidate could dispatch
/// under.
///
/// The byte-length prompt estimate is the usual worst case, but it
/// under-counts a pre-tokenized embedding input — `[1,1,1,...]` is two bytes
/// per token id, so the semantic count is the bigger figure and it is what
/// the request will be billed. The two prompt bounds and the two completion
/// bounds vary independently, so the maxima are added rather than the two
/// sums compared: a request whose prompt is worst by one measure and whose
/// completion is worst by the other clears a hold sized from either sum, and
/// a hold below the bill is not a hold.
fn hold_tokens(body_len: usize, ctx: &RequestCtx, targets: &[&Target]) -> u64 {
    routing::body_prompt_tokens(body_len).max(ctx.tpm_reserve as u64)
        + worst_case_completion(ctx, targets) as u64
}

/// The dearest completion ceiling any candidate could dispatch under, read
/// from the same function that bills it: a target forcing its own
/// `max_tokens` is billed at that figure, and one *dropping* the client's is
/// billed at the deployment default. Either can exceed the client's own
/// ceiling, so sizing a budget hold from the client's number alone would put
/// the hold below the bill and reopen the concurrency window it closes.
fn worst_case_completion(ctx: &RequestCtx, targets: &[&Target]) -> i64 {
    targets
        .iter()
        .map(|target| completion_ceiling(ctx, target))
        .max()
        .unwrap_or(ctx.tpm_estimate - ctx.tpm_reserve)
}

/// The completion ceiling this request was actually dispatched under.
///
/// `ctx.tpm_estimate` is sized from the client's body, but a target can force
/// its own `max_tokens` through `parameter_override`, and that is the ceiling
/// the upstream was given. Billing the client's figure for a target that
/// overrode it charges the wrong number in either direction — a target
/// forcing 4096 billed at the client's 16, or the reverse.
///
/// A target that *drops* the parameter leaves the upstream's own default,
/// which this side cannot know, so the deployment default stands.
fn completion_ceiling(ctx: &RequestCtx, target: &Target) -> i64 {
    if let Some(forced) = forced_completion(target, ctx.endpoint) {
        return forced;
    }
    // The first ceiling the target both reads and does not drop is the one
    // the upstream is actually given: a client naming both
    // `max_completion_tokens` and `max_tokens` against a target that drops
    // only the former still gets its `max_tokens` dispatched. When nothing
    // survives, the upstream applies a ceiling of its own — the translator's
    // for a translated target, and otherwise one this side cannot know, where
    // the deployment default stands in as it does for a request naming no
    // ceiling at all. A key listed in both `parameter_drop` and
    // `parameter_override` is forced, which the branch above already took.
    let (honored, translated_default) = honored_ceilings(target, ctx.endpoint);
    // The route params apply to the body as dispatched: a translated
    // Responses ceiling travels as the chat `max_completion_tokens`, so only
    // that spelling in `parameter_drop` drops it — a `max_output_tokens`
    // entry never meets the translated body and drops nothing.
    let translated_responses = ctx.endpoint == Endpoint::Responses && !responses_native(target);
    let dropped = |field: &str| {
        target.parameter_drop.iter().any(|key| {
            if translated_responses {
                key == "max_completion_tokens"
            } else {
                key == field
            }
        })
    };
    ctx.completion_ceilings
        .iter()
        .find(|(field, _)| honored.contains(field) && !dropped(field))
        .map_or(
            translated_default.unwrap_or(ctx.completion_default),
            |(_, c)| *c,
        )
}

/// Fill an event's tokens and cost from the upstream's own figures, or from
/// this request's estimate when it reported none, and say which. Before this
/// a missing `usage` block left the row at zero tokens and zero cost: the
/// request was served, the budget was never charged for it, and nothing
/// downstream could tell that apart from a genuinely free call.
///
/// The estimate is the same pair the admission checks were sized from — the
/// prompt at ~4 characters/token, plus the request's completion ceiling or
/// the deployment default. Deliberately generous, so a soft limit still
/// bites. `estimated` carries the fact, never the text it was derived from.
fn meter_usage(
    event: &mut UsageEvent,
    ctx: &RequestCtx,
    target: &Target,
    measured: Option<ParsedUsage>,
    delivered: bool,
) {
    // Presence decides, not the values. An upstream that reported a usage
    // block of zeros has told us something, and believing it is the whole
    // point of the flag below: the estimate stands in for a figure nobody
    // gave, never for one that was given and looked small.
    let usage = match measured {
        Some(usage) => usage,
        // Nothing reported and nothing delivered: a stream whose transport
        // failed before its first byte was not served, so it is billed like
        // any other request that never was. The estimate stands in for an
        // answer that reached the client, not for one that did not.
        None if !delivered => return,
        None => {
            event.estimated = true;
            ParsedUsage {
                tokens_in: ctx.tpm_reserve,
                tokens_out: completion_ceiling(ctx, target),
                ..ParsedUsage::default()
            }
        }
    };
    // Every path into this function builds its own `ParsedUsage` — the Chat
    // and Responses blocks, the Anthropic translator's running counters, and
    // the estimate above, whose completion ceiling is a number the client
    // named. Flooring here rather than at each of them is what makes a
    // negative count unreachable: it must never become a `usage_logs` row
    // (`limits::cost` sums that column over the window and a negative row
    // reopens a budget other requests closed) or a TPM settlement (which
    // would credit a bucket the request drew from).
    let usage = usage.floored();
    event.tokens_in = usage.tokens_in;
    event.tokens_out = usage.tokens_out;
    event.cached_tokens = usage.cached_tokens;
    event.reasoning_tokens = usage.reasoning_tokens;
    // Only the Anthropic translation reports cache writes; the field
    // is ignored on OpenAI upstreams.
    let usage = if matches!(
        target.protocol,
        Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse
    ) {
        event.cache_write_tokens = usage.cache_write_tokens;
        usage
    } else {
        ParsedUsage {
            cache_write_tokens: 0,
            ..usage
        }
    };
    event.cost = compute_cost(target.prices(), usage);
    event.reference_cost = compute_reference_cost(
        target.reference_input_price,
        target.reference_output_price,
        usage.tokens_in,
        usage.tokens_out,
    );
}

/// Rough token count for a rerank request (query + documents), ~4 chars/token:
/// rerank APIs rarely report an OpenAI-style
/// `usage` block, so this meters cost when the upstream reports none.
fn estimate_rerank_tokens(parsed: &serde_json::Value) -> i64 {
    // Characters, not bytes — a CJK body meters by its text length.
    let mut chars = parsed
        .get("query")
        .and_then(|q| q.as_str())
        .map(str_chars)
        .unwrap_or(0);
    if let Some(docs) = parsed.get("documents").and_then(|d| d.as_array()) {
        for doc in docs {
            chars += match doc {
                serde_json::Value::String(s) => str_chars(s),
                other => str_chars(&other.to_string()),
            };
        }
    }
    // Rounded up: a one-character query and one short document are still a
    // request, and a reservation of zero would put short rerank calls back on
    // the check-only path a concurrent burst can all pass.
    chars.div_ceil(4) as i64
}

fn str_chars(s: &str) -> u64 {
    s.chars().count() as u64
}

/// Whether an upstream `usage` value carries anything: an empty object does
/// not, so it must not be taken as the metering source.
fn truthy_usage(u: &serde_json::Value) -> bool {
    u.as_object().is_some_and(|m| !m.is_empty())
}

/// `(input, output, cached, reasoning)` from a Responses-API usage block
/// (`extract_responses_usage`): field names differ from Chat, and the stream
/// envelope nests the response object — one call handles both framings.
fn extract_responses_usage(obj: &serde_json::Value) -> (i64, i64, i64, i64) {
    let has_usage = |o: &serde_json::Value| o.get("usage").is_some_and(truthy_usage);
    let obj = match obj
        .get("response")
        .filter(|r| r.is_object() && has_usage(r))
    {
        Some(inner) => inner,
        None if has_usage(obj) => obj,
        _ => return (0, 0, 0, 0),
    };
    let usage = obj.get("usage").expect("checked");
    let cached = usage
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"));
    let reasoning = usage
        .get("output_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"));
    (
        to_int(usage.get("input_tokens")),
        to_int(usage.get("output_tokens")),
        to_int(cached),
        to_int(reasoning),
    )
}

/// The same block as a `ParsedUsage`, or `None` when the response carried
/// none — which is what tells `meter_usage` to fall back to the estimate.
fn responses_usage(obj: &serde_json::Value) -> Option<ParsedUsage> {
    // Presence, not values: `extract_responses_usage` answers zeros both for
    // a response that carried no usage and for one that reported zeros, and
    // only the first should fall back to the estimate.
    let has_usage = |o: &serde_json::Value| o.get("usage").is_some_and(truthy_usage);
    if !has_usage(obj)
        && !obj
            .get("response")
            .is_some_and(|r| r.is_object() && has_usage(r))
    {
        return None;
    }
    let (tokens_in, tokens_out, cached_tokens, reasoning_tokens) = extract_responses_usage(obj);
    Some(ParsedUsage {
        tokens_in,
        tokens_out,
        cached_tokens,
        reasoning_tokens,
        ..ParsedUsage::default()
    })
}

/// The Responses `status` field, normalised to the Chat `finish_reason`
/// vocabulary.
fn responses_finish_reason(
    status: Option<&str>,
    obj: &serde_json::Value,
    has_tool_calls: bool,
) -> Option<String> {
    match status {
        None | Some("") => has_tool_calls.then(|| "tool_calls".to_owned()),
        Some("completed") => Some(if has_tool_calls { "tool_calls" } else { "stop" }.to_owned()),
        Some("incomplete") => {
            let reason = obj
                .get("incomplete_details")
                .and_then(|d| d.get("reason"))
                .and_then(|r| r.as_str());
            Some(match reason {
                Some("max_output_tokens") => "length".to_owned(),
                Some(reason) if !reason.is_empty() => reason.to_owned(),
                _ => "incomplete".to_owned(),
            })
        }
        Some(other) => Some(other.to_owned()),
    }
}

/// Tool-call names, in `output[]` order, from a Responses response object.
/// The assembled completion of a buffered
/// Responses body — every `output[].content[]` part of type `output_text`,
/// concatenated in order.
fn responses_output_text(obj: &serde_json::Value) -> Option<String> {
    let output = obj.get("output").and_then(|o| o.as_array())?;
    let text: String = output
        .iter()
        .filter_map(|item| item.get("content").and_then(|c| c.as_array()))
        .flatten()
        .filter(|part| part.get("type").and_then(|t| t.as_str()) == Some("output_text"))
        .filter_map(|part| part.get("text").and_then(|t| t.as_str()))
        .collect();
    (!text.is_empty()).then_some(text)
}

fn responses_tool_calls(obj: Option<&serde_json::Value>) -> Vec<String> {
    let Some(obj) = obj else { return Vec::new() };
    obj.get("output")
        .and_then(|o| o.as_array())
        .map(|output| {
            output
                .iter()
                .filter(|item| {
                    matches!(
                        item.get("type").and_then(|t| t.as_str()),
                        Some("function_call" | "custom_tool_call")
                    )
                })
                .filter_map(|item| {
                    item.get("name")
                        .and_then(|n| n.as_str())
                        .filter(|n| !n.is_empty())
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Fill a feature endpoint's usage row from the buffered answer: the
/// reported input *and output* tokens — images and audio report a completion
/// side (`gpt-image-1`'s image tokens, `gpt-4o-transcribe`'s text tokens)
/// that embeddings and rerank do not — or an input-only estimate when the
/// upstream reported no usage at all. Returns `(tokens_in, tokens_out,
/// cached_tokens)` for the metrics call.
fn meter_feature_usage(
    event: &mut UsageEvent,
    target: &Target,
    endpoint: Endpoint,
    bytes: &[u8],
    rerank_estimate: i64,
    tpm_reserve: i64,
) -> (i64, i64, i64) {
    let mut usage = ParsedUsage::default();
    let mut reported = false;
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if let Some(u) = parsed.get("usage").filter(|u| truthy_usage(u)) {
            usage = parse_usage(u);
            reported = true;
        }
    }
    // No estimate has a completion side: rerank has its own
    // query-plus-documents estimator, embeddings fall back to the same
    // prompt estimate the limits were sized from, and the audio/image
    // passthroughs reserve nothing (their content is opaque to the
    // estimators). Embeddings used to bill nothing at all when an upstream
    // reported no usage, which is the whole point of this path.
    // Presence, not values: an upstream that reported zero has told us
    // something, and the estimate stands in only for a figure nobody gave.
    if !reported {
        usage.tokens_in = match endpoint {
            Endpoint::Rerank => rerank_estimate,
            _ => tpm_reserve,
        };
        // Not conditional on the count: an empty embedding input or a rerank
        // whose query and documents estimate to nothing still had no figure
        // reported, and a row that says `false` claims one was.
        event.estimated = true;
    }
    if usage.tokens_in > 0 || usage.tokens_out > 0 || usage.cached_tokens > 0 {
        event.tokens_in = usage.tokens_in;
        event.tokens_out = usage.tokens_out;
        event.cached_tokens = usage.cached_tokens;
        event.reasoning_tokens = usage.reasoning_tokens;
        // Only the Anthropic translation reports cache writes, like the chat
        // path (`meter_usage`); the feature endpoints serve OpenAI-protocol
        // targets, where the field is ignored.
        let usage = if matches!(
            target.protocol,
            Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse
        ) {
            event.cache_write_tokens = usage.cache_write_tokens;
            usage
        } else {
            ParsedUsage {
                cache_write_tokens: 0,
                ..usage
            }
        };
        event.cost = compute_cost(target.prices(), usage);
        event.reference_cost = compute_reference_cost(
            target.reference_input_price,
            target.reference_output_price,
            usage.tokens_in,
            usage.tokens_out,
        );
    }
    (usage.tokens_in, usage.tokens_out, usage.cached_tokens)
}

/// `POST /v1/embeddings`, `POST /v1/rerank`, `POST /v1/audio/transcriptions`,
/// `POST /v1/audio/speech` and `POST /v1/images/generations`: the shared
/// pipeline, then a buffered-only dispatch loop over the OpenAI-protocol
/// candidates. Falls back across targets on transient failures; a terminal
/// upstream 4xx is rewrapped, never relayed raw.
async fn feature_endpoint(
    State(state): State<Arc<AppState>>,
    peer: SocketAddr,
    headers: HeaderMap,
    body: Body,
    endpoint: Endpoint,
) -> Response {
    let mut pre = match precheck(
        &state,
        peer,
        &headers,
        InboundBody::Raw(body),
        endpoint,
        None,
    )
    .await
    {
        Ok(pre) => pre,
        Err(resp) => return resp,
    };
    let config = Arc::clone(&pre.config);
    let mut ctx = pre.ctx.clone();
    let model = pre.model.clone();
    let started = ctx.started;
    // The rerank token estimate reads the *request's* query/documents — the
    // dispatch payload gets its model substituted and route params applied.
    let rerank_estimate = if endpoint == Endpoint::Rerank {
        estimate_rerank_tokens(&pre.payload)
    } else {
        0
    };
    let mut payload = std::mem::take(&mut pre.payload);
    let hold = pre.hold.take();
    let candidates = std::mem::take(&mut pre.candidates);
    let (picked, hold) = match walk_candidates(
        &state,
        &config,
        &mut ctx,
        &candidates,
        &mut payload,
        endpoint,
        &model,
        false,
        None,
        hold,
    )
    .await
    {
        Ok(served) => served,
        Err(resp) => return resp,
    };
    let Picked::Buffered(target, status, content_type, bytes) = picked else {
        // Dispatched without `stream`, so a committed stream cannot come
        // back; answered rather than assumed.
        drop(hold);
        return error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "unexpected streaming response from provider",
            &ctx.request_id,
        );
    };

    // 2xx, fully buffered: meter and settle the hold together — the reported
    // input and output tokens, with an input-only estimate when the upstream
    // reported no usage at all.
    let mut event = ctx.event(Some(target), "success", None, false);
    let tokens = meter_feature_usage(
        &mut event,
        target,
        endpoint,
        &bytes,
        rerank_estimate,
        ctx.tpm_reserve,
    );
    event.latency_ms = ctx.started.elapsed().as_millis() as i64;
    let cost = event.cost;
    let settle = (event.tokens_in, event.tokens_out, !event.estimated);
    state.meter.record_settling(event, hold);
    settle_rate_limits(
        &state,
        &ctx,
        settle.0,
        settle.1,
        true,
        true,
        settle.2,
        Some(target.provider_id.clone()),
    );
    state.metrics.record_call(
        &call_labels(&ctx, Some(target)),
        "success",
        tokens.0,
        tokens.1,
        tokens.2,
        cost,
        started.elapsed().as_secs_f64(),
        None,
        ctx.call_timing(Some(target)),
    );
    passthrough(
        status,
        &content_type,
        &ctx.request_id,
        target,
        ctx.server_timing(),
        Body::from(bytes),
    )
}

/// `POST /v1/embeddings`.
pub async fn embeddings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    feature_endpoint(State(state), peer, headers, body, Endpoint::Embeddings).await
}

/// `POST /v1/rerank`.
pub async fn rerank(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    feature_endpoint(State(state), peer, headers, body, Endpoint::Rerank).await
}

/// `POST /v1/audio/transcriptions`: the audio passthrough. The gateway does
/// not transcribe — it routes the request to an upstream that does
/// (OpenAI `/v1/audio/transcriptions`) and relays its JSON answer. The body
/// requires `file` (the audio payload, or the name of one the upstream
/// holds) and `model`; the remaining body is forwarded as sent, `model`
/// substituted. Only OpenAI-protocol targets whose `capabilities` include
/// `transcriptions` (or that declare none) are eligible.
pub async fn transcriptions(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    feature_endpoint(State(state), peer, headers, body, Endpoint::Transcriptions).await
}

/// `POST /v1/audio/speech`: the text-to-speech passthrough. The gateway does
/// not synthesise speech — it routes the request to an upstream that does
/// (OpenAI `/v1/audio/speech`) and relays the resulting audio bytes with the
/// upstream's `Content-Type`. The body requires `input` (the text to speak)
/// and `model`; the remaining body (`voice`, `response_format`, `speed`,
/// `instructions`, etc.) is forwarded as sent, `model` substituted. Only
/// OpenAI-protocol targets whose `capabilities` include `speech` (or that
/// declare none) are eligible.
pub async fn speech(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    feature_endpoint(State(state), peer, headers, body, Endpoint::Speech).await
}

/// `POST /v1/images/generations`: the image-generation passthrough. The
/// gateway does not generate images — it routes the request to an upstream
/// that does and relays its OpenAI `image_generation` answer. The body
/// requires `prompt` (a description of what to draw) and `model`; the
/// remaining body is forwarded as sent, `model` substituted. Only
/// OpenAI-protocol targets whose `capabilities` include `images` (or that
/// declare none) are eligible.
pub async fn images(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    feature_endpoint(State(state), peer, headers, body, Endpoint::Images).await
}

/// `POST /v1/responses`: the shared pipeline, then a dispatch loop to the
/// upstream `/v1/responses` (OpenAI-protocol targets only). The body is
/// forwarded opaquely — only `model` is substituted, and unlike chat no
/// `stream_options` is injected: a Responses stream reports usage natively.
/// The relay taps the terminal `response.completed` event (or the buffered
/// body) for metering and passes everything through untouched.
pub async fn responses(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let mut pre = match precheck(
        &state,
        peer,
        &headers,
        InboundBody::Raw(body),
        Endpoint::Responses,
        None,
    )
    .await
    {
        Ok(pre) => pre,
        Err(resp) => return resp,
    };
    let config = Arc::clone(&pre.config);
    let mut ctx = pre.ctx.clone();
    let model = pre.model.clone();
    let mut payload = std::mem::take(&mut pre.payload);
    let hold = pre.hold.take();
    let candidates = std::mem::take(&mut pre.candidates);
    let stream = pre.stream;
    let state_plan = pre.responses_state;
    let show_state_header = config.responses_state_enabled || state_plan.is_some();
    let state_owner = if let Some(plan) = state_plan.as_ref() {
        if plan.persist {
            "gateway"
        } else {
            "none"
        }
    } else {
        let eligible: Vec<&Target> = config
            .models
            .get(&model)
            .map(|cfg| {
                cfg.targets
                    .iter()
                    .filter(|t| {
                        region_eligible(&ctx.principal, config.open_region_set(), &t.region)
                    })
                    .collect()
            })
            .unwrap_or_default();
        crate::responses_state::state_owner(&eligible, config.responses_state_enabled)
    };
    let (picked, hold) = match walk_candidates(
        &state,
        &config,
        &mut ctx,
        &candidates,
        &mut payload,
        Endpoint::Responses,
        &model,
        stream,
        None,
        hold,
    )
    .await
    {
        Ok(served) => served,
        Err(resp) => return resp,
    };

    // What the translated target was given, read from the body it was built
    // from (the tools a policy filtered out are gone from it).
    let mut tools = crate::responses_tools::ToolMap::of(&payload);
    let dropped = std::mem::take(&mut tools.dropped);
    match picked {
        Picked::Streaming(target, upstream) => {
            let content_type = upstream
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/event-stream")
                .to_owned();
            let principal = Arc::clone(&ctx.principal);
            let active_skill = ctx.active_skill.clone();
            let request_id = ctx.request_id.clone();
            let translated = !responses_native(target);
            let plan = state_plan;
            let persist_stream = plan.as_ref().is_some_and(|plan| plan.persist);
            let stream_state = Arc::clone(&state);
            let stream_config = Arc::clone(&config);
            let resp = if translated {
                // A chat stream on the wire (translated from an Anthropic
                // or Bedrock target, or an OpenAI-compatible one that does
                // not serve Responses): the chat relays meter it, usage
                // chunk kept, and the Responses translation rewrites it
                // into `response.*` events on the way to the client.
                let inner = match target.protocol {
                    Protocol::OpenAi | Protocol::Azure | Protocol::Vertex => stream_response(
                        state.clone(),
                        config.clone(),
                        ctx,
                        target.clone(),
                        upstream,
                        content_type,
                        true,
                        hold,
                    ),
                    _ => anthropic_stream_response(
                        state.clone(),
                        config.clone(),
                        ctx,
                        target.clone(),
                        upstream,
                        content_type,
                        true,
                        hold,
                        false,
                    ),
                };
                let translator = crate::responses_translate::ResponsesStreamTranslator::new(&model)
                    .with_tools(tools);
                let translator = match plan.as_ref() {
                    Some(plan) => {
                        translator.with_state(plan.persist, plan.previous_response_id.as_deref())
                    }
                    None => translator,
                };
                crate::responses_tools::with_dropped_tools(
                    crate::messages::translate_stream(inner, translator),
                    &dropped,
                )
            } else {
                responses_stream_response(
                    state.clone(),
                    config.clone(),
                    ctx,
                    target.clone(),
                    upstream,
                    content_type,
                    hold,
                )
            };
            let resp = crate::response_guard::guard_stream(
                resp,
                crate::response_guard::StreamWire::Responses,
                state,
                &config,
                principal,
                active_skill,
                model,
                request_id,
            );
            let resp = if persist_stream {
                match plan {
                    Some(plan) => crate::responses_state::persist_stream(
                        resp,
                        stream_state,
                        stream_config,
                        plan,
                    ),
                    None => resp,
                }
            } else {
                resp
            };
            if show_state_header {
                crate::responses_state::with_state_header(
                    resp,
                    if persist_stream {
                        "gateway"
                    } else {
                        state_owner
                    },
                )
            } else {
                resp
            }
        }
        Picked::Buffered(target, status, content_type, bytes) if !responses_native(target) => {
            // A chat completion (an Anthropic or Bedrock answer arrives
            // already translated to one), metered as the chat relay meters
            // it and translated into the Responses object for the client.
            let parsed = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .filter(serde_json::Value::is_object);
            let (_, _, cost) = finish_buffered(
                &state,
                &config,
                &ctx,
                target,
                hold,
                parsed.as_ref().map(|p| buffered_chat(p, target.protocol)),
            );
            let Some(chat) = parsed else {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "upstream returned a non-JSON body",
                    &ctx.request_id,
                );
            };
            let mut translated =
                crate::responses_translate::chat_response_to_responses(&chat, &model, &tools);
            let plan = state_plan;
            if let Some(plan) = plan.as_ref() {
                crate::responses_state::apply_response_fields(plan, &mut translated);
            }
            let mut guarded = match crate::response_guard::guard_buffered(
                &state,
                &config,
                &ctx.principal,
                ctx.active_skill.as_deref(),
                translated,
                einfachllm_core::guardrails::Extractor::ResponsesOutputToolCalls,
                &model,
                &ctx.request_id,
            )
            .await
            {
                Ok(guarded) => guarded,
                Err(refusal) => return refusal,
            };
            // Whether the snapshot is actually held: a store that failed (the
            // database, the size cap, an owner revoked meanwhile) answers
            // `store: false` and `none`, not a promise a follow-up would break.
            let stored = match plan.as_ref() {
                Some(plan) if plan.persist => {
                    let stored = crate::responses_state::store_from_response(
                        &state, &config, plan, &guarded,
                    )
                    .await;
                    if !stored {
                        guarded["store"] = serde_json::json!(false);
                    }
                    stored
                }
                _ => false,
            };
            let body = serde_json::to_vec(&guarded).expect("serializable");
            let _ = content_type;
            let resp = passthrough(
                status,
                "application/json",
                &ctx.request_id,
                target,
                ctx.server_timing(),
                Body::from(body),
            );
            let resp = crate::responses_tools::with_dropped_tools(resp, &dropped);
            let resp = with_cost_headers(
                resp,
                &state,
                &config,
                &ctx.principal,
                ctx.session_id.as_deref(),
                Some(cost),
                target_pricing_status(target),
            )
            .await;
            if show_state_header {
                crate::responses_state::with_state_header(
                    resp,
                    if stored { "gateway" } else { "none" },
                )
            } else {
                resp
            }
        }
        Picked::Buffered(target, status, content_type, bytes) => {
            // Buffered: the response object carries everything the tap needs.
            // Metered whether or not the body parsed: an unparseable 2xx is
            // still a delivered answer, and leaving it unmetered would let it
            // through free.
            let parsed = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            if let Some(response) = &parsed {
                state.response_owners.record(
                    &ctx.principal.team_id,
                    einfachllm_core::response_owner::ids_of(response),
                );
            }
            let (_, _, cost) = finish_buffered(
                &state,
                &config,
                &ctx,
                target,
                hold,
                Some(buffered_responses(parsed.as_ref())),
            );
            let body = if let Some(parsed) = parsed {
                match crate::response_guard::guard_buffered(
                    &state,
                    &config,
                    &ctx.principal,
                    ctx.active_skill.as_deref(),
                    parsed.clone(),
                    einfachllm_core::guardrails::Extractor::ResponsesOutputToolCalls,
                    &model,
                    &ctx.request_id,
                )
                .await
                {
                    Ok(guarded) if guarded == parsed => Body::from(bytes),
                    Ok(guarded) => Body::from(serde_json::to_vec(&guarded).expect("serializable")),
                    Err(refusal) => return refusal,
                }
            } else {
                Body::from(bytes)
            };
            let resp = passthrough(
                status,
                &content_type,
                &ctx.request_id,
                target,
                ctx.server_timing(),
                body,
            );
            let resp = with_cost_headers(
                resp,
                &state,
                &config,
                &ctx.principal,
                ctx.session_id.as_deref(),
                Some(cost),
                target_pricing_status(target),
            )
            .await;
            if show_state_header {
                crate::responses_state::with_state_header(resp, state_owner)
            } else {
                resp
            }
        }
    }
}

/// Whether a target serves `/v1/responses` on its own wire: an
/// OpenAI-protocol target that leaves its capabilities undeclared or
/// declares `responses`. Anything else — an Anthropic or Bedrock target, an
/// OpenAI-compatible server that declares what it serves and it is not
/// this, or a Vertex target (Vertex's OpenAI-compatible surface serves
/// Chat Completions, not Responses) — is reached through the Responses ↔
/// Chat translation, so a coding agent speaking Responses (Codex) gets every
/// configured model.
pub(crate) fn responses_native(target: &Target) -> bool {
    target.protocol.openai_wire()
        && target.protocol != Protocol::Vertex
        && (target.capabilities.is_empty() || target.capabilities.iter().any(|c| c == "responses"))
}

/// A buffered Responses object (or an unparseable body: nothing reported,
/// the model unknown), as the Responses relay reads it.
fn buffered_responses(parsed: Option<&serde_json::Value>) -> Buffered {
    let tool_calls = responses_tool_calls(parsed);
    Buffered {
        usage: parsed.and_then(responses_usage),
        finish_reason: parsed.and_then(|obj| {
            responses_finish_reason(
                obj.get("status").and_then(|s| s.as_str()),
                obj,
                !tool_calls.is_empty(),
            )
        }),
        tool_calls,
        text: parsed.and_then(responses_output_text),
        got_model: parsed
            .and_then(|p| p.get("model"))
            .and_then(|m| m.as_str())
            .map(str::to_owned),
    }
}

/// Metering state accumulated from one Responses stream:
/// the terminal `response.completed` event's object carries the usage, the
/// complete `output[]` and the status; the model rides any event until seen.
#[derive(Default)]
struct ResponsesTap {
    buf: Vec<u8>,
    /// An event above the 4 MiB tap cap disables metering for this response
    /// (the relay itself is unaffected), like the chat tee.
    disabled: bool,
    usage_src: Option<serde_json::Value>,
    model: Option<String>,
    /// Whether the stream carried an in-band error or `response.failed`
    /// event: a stream that answered 200 and then failed is settled as an
    /// error, never a success for the provider's health or a completion row.
    failed: bool,
    /// Assembled `response.output_text.delta` text for an opted-in key.
    /// `None` — the default — also keeps `parse_event`'s cheap prefilter in
    /// place; capture deliberately gives that up, exactly as the gateway
    /// parses every event once a request opts in.
    capture: Option<String>,
    /// The ids of the response object and its output items, for
    /// `response_owners`: the first event names the response, the terminal
    /// one its items too.
    ids: Vec<String>,
}

impl ResponsesTap {
    const MAX_TAP_BYTES: usize = 4 * 1024 * 1024;

    fn capture_content(&mut self) {
        self.capture = Some(String::new());
    }

    fn captured(&mut self) -> Option<String> {
        self.capture.take().filter(|text| !text.is_empty())
    }

    fn feed(&mut self, chunk: &[u8]) {
        if self.disabled {
            return;
        }
        if self.buf.len() + chunk.len() > Self::MAX_TAP_BYTES {
            self.disabled = true;
            self.buf.clear();
            return;
        }
        self.buf.extend_from_slice(chunk);
        // CRLF-normalized so a spec-conform upstream still hits the delimiter:
        // `\r\n\r\n` carries no adjacent `\n\n`, so without this the buffer
        // would grow to EOF and the terminal usage would never be parsed.
        crate::sse::normalise_crlf(&mut self.buf);
        while let Some(pos) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let event: Vec<u8> = self.buf.drain(..pos + 2).collect();
            self.parse_event(&event[..event.len() - 2]);
        }
    }

    fn finish(&mut self) {
        if self.disabled || self.buf.is_empty() {
            return;
        }
        let rest = std::mem::take(&mut self.buf);
        if rest.iter().any(|b| !b.is_ascii_whitespace()) {
            self.parse_event(&rest);
        }
    }

    fn parse_event(&mut self, event: &[u8]) {
        // Only events worth parsing carry usage, the model while it is still
        // unknown (the mismatch check), or a failure (`error` /
        // `response.failed`) — unless content is being captured, in which
        // case every event may carry a text delta.
        let text = String::from_utf8_lossy(event);
        let failure_has_text = text.contains("\"response.failed\"") || text.contains("\"error\"");
        if self.capture.is_none()
            && !text.contains("\"usage\"")
            && !failure_has_text
            && self.model.is_some()
        {
            return;
        }
        let data = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n");
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&data) else {
            return;
        };
        // Responses wraps its object in a stream envelope:
        // {"type": "response.completed", "response": {..., "usage": {...}}}.
        if matches!(
            parsed.get("type").and_then(|t| t.as_str()),
            Some("error" | "response.failed")
        ) {
            self.failed = true;
        }
        let src = match parsed.get("response") {
            Some(resp) if resp.is_object() => {
                self.ids = einfachllm_core::response_owner::ids_of(resp);
                resp
            }
            _ => &parsed,
        };
        if let Some(assembled) = self.capture.as_mut() {
            // Only this event type, only its `delta`.
            if parsed.get("type").and_then(|t| t.as_str()) == Some("response.output_text.delta") {
                if let Some(delta) = parsed.get("delta").and_then(|d| d.as_str()) {
                    crate::sse::push_capped(assembled, delta, crate::sse::MAX_CAPTURE_BYTES);
                }
            }
        }
        if src.get("usage").is_some_and(|u| !u.is_null()) {
            self.usage_src = Some(src.clone());
        }
        if self.model.is_none() {
            // An empty `model` is not a report (Azure's preface): keep
            // looking, or the mismatch check compares against nothing.
            self.model = crate::sse::reported_model(src);
        }
    }
}

/// Settles a Responses stream: meters the tapped usage and records the call.
/// A stream that died mid-body is an
/// error outcome that still carries the metered tokens/cost.
struct ResponsesFinalizer {
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    tap: Arc<Mutex<ResponsesTap>>,
    first_byte: Arc<Mutex<Option<Instant>>>,
    /// Whether any bytes were actually forwarded to the client. Not the same
    /// as `first_byte`, which is stamped when a chunk *arrives*: a partial
    /// frame produces no output, so a transport failure right after one would
    /// otherwise look like a delivered answer and be billed as one.
    delivered: Arc<AtomicBool>,
    upstream_errored: Arc<AtomicBool>,
    hold: Option<HoldGuard>,
    done: bool,
}

impl ResponsesFinalizer {
    fn finalize(&mut self, status: &'static str, relayed: bool) -> Vec<u8> {
        self.done = true;
        let mut status = status;
        let ttft_ms = self
            .first_byte
            .lock()
            .expect("first byte lock")
            .map(|at| (at - self.ctx.started).as_millis() as i64);
        let mut tap = self.tap.lock().expect("responses tap lock");
        tap.finish();
        // A failure the upstream reported in-band after its 200 is a failure:
        // settle it as an error, not a success with a fallback estimate.
        if tap.failed {
            status = "error";
        }
        self.state
            .response_owners
            .record(&self.ctx.principal.team_id, std::mem::take(&mut tap.ids));
        let captured = tap.captured();
        warn_model_mismatch(
            &self.state,
            &self.config,
            &self.ctx,
            &self.target,
            tap.model.as_deref(),
        );
        let mut event = self.ctx.event(Some(&self.target), status, None, true);
        // A stream that never carried a `completed` event has no usage
        // source at all; one that did may still have carried an empty block.
        // Both land on the estimate rather than on nothing.
        meter_usage(
            &mut event,
            &self.ctx,
            &self.target,
            tap.usage_src.as_ref().and_then(responses_usage),
            self.delivered.load(Ordering::Relaxed),
        );
        if let Some(src) = &tap.usage_src {
            let tool_calls = responses_tool_calls(Some(src));
            event.finish_reason = responses_finish_reason(
                src.get("status").and_then(|s| s.as_str()),
                src,
                !tool_calls.is_empty(),
            );
            event.tool_calls = tool_calls;
        }
        event.ttft_ms = ttft_ms;
        event.latency_ms = self.ctx.started.elapsed().as_millis() as i64;
        // The joined deltas, not the terminal object's `output[]`: the
        // gateway prefers the assembled stream text, which is also all there
        // is when the stream ended before `response.completed`.
        if status == "success" {
            if let Some(row) = self.ctx.audit_row(
                Some(&self.target),
                captured,
                event.finish_reason.clone(),
                event.tokens_in,
                event.tokens_out,
            ) {
                self.state.inference_audit.record(row);
            }
        }
        let (tokens_in, tokens_out, cached_tokens) =
            (event.tokens_in, event.tokens_out, event.cached_tokens);
        let cost = event.cost;
        let settle = (event.tokens_in, event.tokens_out, !event.estimated);
        self.state.meter.record_settling(event, self.hold.take());
        settle_rate_limits(
            &self.state,
            &self.ctx,
            settle.0,
            settle.1,
            status == "success",
            relayed,
            settle.2,
            Some(self.target.provider_id.clone()),
        );
        settle_stream(&self.state, &self.target, status, relayed);
        self.state.metrics.record_call(
            &call_labels(&self.ctx, Some(&self.target)),
            status,
            tokens_in,
            tokens_out,
            cached_tokens,
            cost,
            self.ctx.started.elapsed().as_secs_f64(),
            ttft_ms.map(|ms| ms as f64 / 1000.0),
            self.ctx.call_timing(Some(&self.target)),
        );
        Vec::new()
    }
}

impl Drop for ResponsesFinalizer {
    fn drop(&mut self) {
        if !self.done {
            self.finalize(dropped_status(&self.upstream_errored), false);
        }
    }
}

/// The Responses relay: chunks pass through untouched; the tap reads usage in
/// the background of the stream.
fn responses_stream_response(
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    upstream: reqwest::Response,
    content_type: String,
    hold: Option<HoldGuard>,
) -> Response {
    let tap = Arc::new(Mutex::new(ResponsesTap::default()));
    if ctx.principal.audit_content {
        tap.lock().expect("responses tap lock").capture_content();
    }
    let first_byte = Arc::new(Mutex::new(None::<Instant>));
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::OK);
    let feeder = tap.clone();
    let feeder_first_byte = first_byte.clone();
    let delivered = Arc::new(AtomicBool::new(false));
    let feeder_delivered = delivered.clone();
    let request_id = ctx.request_id.clone();
    let server_timing = ctx.server_timing();
    let routed = target.clone();
    let upstream_errored = Arc::new(AtomicBool::new(false));
    let errored = upstream_errored.clone();
    let mut finalizer = ResponsesFinalizer {
        state,
        config,
        ctx,
        target,
        tap,
        first_byte,
        delivered,
        upstream_errored,
        hold,
        done: false,
    };
    let byte_stream = upstream
        .bytes_stream()
        .map_ok(move |chunk| {
            let mut first = feeder_first_byte.lock().expect("first byte lock");
            if first.is_none() {
                *first = Some(Instant::now());
            }
            drop(first);
            feeder.lock().expect("responses tap lock").feed(&chunk);
            // Forwarded verbatim, so a non-empty chunk is a delivered chunk.
            feeder_delivered.fetch_or(!chunk.is_empty(), Ordering::Relaxed);
            chunk
        })
        .map_err(move |err| {
            errored.store(true, Ordering::Relaxed);
            std::io::Error::other(err)
        })
        .chain(futures_util::stream::once(async move {
            Ok(Bytes::from(finalizer.finalize("success", true)))
        }));
    passthrough(
        status,
        &content_type,
        &request_id,
        &routed,
        server_timing,
        Body::from_stream(flushed_before_failing(byte_stream)),
    )
}

/// `GET /v1/models/{model}`: one card, only for names this key may actually
/// request (`retrieve_model`) — an existing-but-forbidden name is a 404,
/// exactly like an unknown one, so the catalog leaks nothing the key is not
/// entitled to.
pub async fn retrieve_model(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    axum::extract::Path(model): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let request_id = request_id(&headers);
    let principal = match state.authenticate(&headers, Surface::Llm).await {
        Ok(p) => p,
        Err(err) => {
            audit_auth_failure(&state, &headers, &err, "/v1/models", &request_id);
            return auth_error_response(err, &request_id);
        }
    };
    if let Some(denied) = ip_denied(
        &state,
        &principal,
        &headers,
        &client_host(&state, peer, &headers),
        "/v1/models",
        &request_id,
    ) {
        return denied;
    }
    let config = state.current_config();
    if principal.allowlist_unparseable {
        return unreadable_allowlist(&request_id);
    }
    // An existing-but-forbidden name is a 404, like the gateway's: the card
    // answers only for what the key may use.
    if !team_entitlement(&principal, &config, &model) {
        return error_response(
            StatusCode::NOT_FOUND,
            "model_not_found",
            &format!("model '{model}' not found"),
            &request_id,
        );
    }
    if !model_requestable(&principal, &config, &model) {
        return error_response(
            StatusCode::NOT_FOUND,
            "model_not_found",
            &format!("model '{model}' not found"),
            &request_id,
        );
    }
    let cfg = config
        .models
        .get(&model)
        .expect("model_requestable found the entry");
    let card = model_card(
        &model,
        cfg,
        &principal,
        config.open_region_set(),
        &config.currency,
        state.started_at_secs,
        config.responses_state_enabled,
    );
    let mut resp = axum::Json(card).into_response();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", value);
    }
    resp
}

/// The catalog filter shared by the list and retrieve endpoints: the key's
/// allowlist, the team's (literal) entitlement and the sovereignty ceiling —
/// the same checks applied before dispatch, so listing and
/// dispatching agree.
/// The retrieve path's remaining checks — the key's allowlist and the
/// sovereignty ceiling; the team entitlement is fail-closed before this runs
/// (`retrieve_model`), so only literal grants get here.
pub(crate) fn model_requestable(principal: &Principal, config: &DpConfig, name: &str) -> bool {
    if !principal.allowed_models.is_empty() && !principal.allowed_models.iter().any(|m| m == name) {
        return false;
    }
    config.models.get(name).is_some_and(|cfg| {
        cfg.targets
            .iter()
            .any(|t| region_eligible(principal, config.open_region_set(), &t.region))
    })
}

fn call_labels(ctx: &RequestCtx, target: Option<&Target>) -> CallLabels {
    CallLabels {
        model: ctx.model.clone(),
        provider: target.map(|t| t.provider_id.clone()).unwrap_or_default(),
        protocol: target.map(protocol_str).unwrap_or(""),
        team: ctx.principal.team_id.clone(),
    }
}

/// The outcome of a stream that ended before its chained success finalizer
/// ran (the body future was dropped): an upstream transport error is a
/// delivered-outcome failure, metered as `error` and counted against the
/// breaker; a client disconnect is metered as `success` with the usage seen
/// so far and leaves the provider's health untouched (`settle_stream` with
/// `relayed` false) — exactly the gateway's relay, whose `finally` runs on a
/// disconnect with `upstream_broke` false.
fn dropped_status(upstream_errored: &AtomicBool) -> &'static str {
    if upstream_errored.load(Ordering::Relaxed) {
        "error"
    } else {
        "success"
    }
}

/// Settle a committed stream's delivery health and free its slot. A success
/// counts only when the stream was relayed in full: a client that went away
/// mid-stream learned nothing about the provider, so its slot is freed and
/// the breaker left as it was (a half-open trial then re-runs after the
/// cooldown rather than closing on an answer nobody saw through).
fn settle_stream(state: &Arc<AppState>, target: &Target, status: &str, relayed: bool) {
    let breaker = BreakerSettings::from_config(&state.config.read().expect("config lock"));
    let key = health_key(target);
    if status != "success" {
        settle_failure(state, target, breaker, false);
    }
    let mut health = state.health.lock().expect("health lock");
    if status == "success" && relayed {
        health.record_success(&key, breaker);
    }
    health.release(&target.provider_id, &key);
}

/// Streaming passthrough through an `SseTee`: forwards events as they
/// complete, withholds the forced usage-only chunk when the client did not ask
/// for it, and meters from the captured `usage` once the upstream stream ends.
/// A body dropped before completion still meters with the usage captured so
/// far — billing only what the upstream actually reported, exactly like the
/// gateway (see `dropped_status` for the success/error split).
struct StreamFinalizer {
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    tee: Arc<Mutex<SseTee>>,
    upstream_errored: Arc<AtomicBool>,
    /// The request's budget hold, settled (released) when the stream ends.
    hold: Option<HoldGuard>,
    done: bool,
}

impl StreamFinalizer {
    /// `yielded` says whether the caller will actually forward the bytes
    /// this returns. The chained end-of-stream does; `Drop` throws them away.
    fn finalize(&mut self, status: &'static str, yielded: bool) -> Vec<u8> {
        self.done = true;
        let mut status = status;
        // The chained path (`yielded`) is the only one that saw the stream
        // through; the drop path is a client that went away.
        let relayed = yielded;
        let (remainder, ttft_ms, usage, finish_reason, tool_calls, got_model, captured, delivered) = {
            let mut t = self.tee.lock().expect("sse tee lock");
            // A failure the upstream reported in-band after its 200 is as
            // much a failure as a broken transport: never a success row, a
            // retained completion, or a success for the provider's health.
            if t.in_band_error {
                status = "error";
            }
            let remainder = t.finish();
            // A buffered partial frame only counts as delivered if this
            // caller is going to forward it. On the drop path the return
            // value is discarded, so those bytes never reach the client.
            let delivered = t.emitted || (yielded && !remainder.is_empty());
            (
                remainder,
                t.first_byte
                    .map(|at| (at - self.ctx.started).as_millis() as i64),
                t.usage.take(),
                t.finish_reason.clone(),
                t.tool_calls(),
                t.model.clone(),
                t.captured(),
                delivered,
            )
        };
        warn_model_mismatch(
            &self.state,
            &self.config,
            &self.ctx,
            &self.target,
            got_model.as_deref(),
        );
        let mut event = self.ctx.event(Some(&self.target), status, None, true);
        event.finish_reason = finish_reason;
        event.tool_calls = tool_calls;
        meter_usage(
            &mut event,
            &self.ctx,
            &self.target,
            usage.filter(truthy_usage).map(|u| parse_usage(&u)),
            delivered,
        );
        event.ttft_ms = ttft_ms;
        event.latency_ms = self.ctx.started.elapsed().as_millis() as i64;
        let cost = event.cost;
        let settle = (event.tokens_in, event.tokens_out, !event.estimated);
        let metered = (event.tokens_in, event.tokens_out, event.cached_tokens);
        // The retained record. A stream the *upstream* broke is metered as
        // an error and writes nothing; a
        // stream the *client* abandoned is a success there and keeps the
        // partial text, which is what `dropped_status` already decides.
        if status == "success" {
            self.ctx
                .report_settled(event.tokens_in, event.tokens_out, cost);
            if let Some(row) = self.ctx.audit_row(
                Some(&self.target),
                captured,
                event.finish_reason.clone(),
                event.tokens_in,
                event.tokens_out,
            ) {
                self.state.inference_audit.record(row);
            }
        }
        self.state.meter.record_settling(event, self.hold.take());
        settle_rate_limits(
            &self.state,
            &self.ctx,
            settle.0,
            settle.1,
            status == "success",
            relayed,
            settle.2,
            Some(self.target.provider_id.clone()),
        );
        settle_stream(&self.state, &self.target, status, relayed);
        self.state.metrics.record_call(
            &call_labels(&self.ctx, Some(&self.target)),
            status,
            metered.0,
            metered.1,
            metered.2,
            cost,
            self.ctx.started.elapsed().as_secs_f64(),
            ttft_ms.map(|ms| ms as f64 / 1000.0),
            self.ctx.call_timing(Some(&self.target)),
        );
        remainder
    }
}

impl Drop for StreamFinalizer {
    fn drop(&mut self) {
        if !self.done {
            self.finalize(dropped_status(&self.upstream_errored), false);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_response(
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    upstream: reqwest::Response,
    content_type: String,
    client_wants_usage: bool,
    hold: Option<HoldGuard>,
) -> Response {
    match target.protocol {
        Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse => {
            return anthropic_stream_response(
                state,
                config.clone(),
                ctx,
                target,
                upstream,
                content_type,
                client_wants_usage,
                hold,
                false,
            );
        }
        Protocol::OpenAi | Protocol::Azure | Protocol::Vertex => {}
    }
    let tee = Arc::new(Mutex::new(SseTee::new(!client_wants_usage)));
    if ctx.principal.audit_content {
        tee.lock().expect("sse tee lock").capture_content();
    }

    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::OK);
    let feeder = tee.clone();
    let request_id = ctx.request_id.clone();
    let server_timing = ctx.server_timing();
    let routed = target.clone();
    let upstream_errored = Arc::new(AtomicBool::new(false));
    let errored = upstream_errored.clone();
    let mut finalizer = StreamFinalizer {
        state,
        config,
        ctx,
        target,
        tee,
        upstream_errored,
        hold,
        done: false,
    };
    let byte_stream = upstream
        .bytes_stream()
        .map_ok(move |chunk| Bytes::from(feeder.lock().expect("sse tee lock").feed(&chunk)))
        .map_err(move |err| {
            errored.store(true, Ordering::Relaxed);
            std::io::Error::other(err)
        })
        .chain(futures_util::stream::once(async move {
            Ok(Bytes::from(finalizer.finalize("success", true)))
        }));
    passthrough(
        status,
        &content_type,
        &request_id,
        &routed,
        server_timing,
        Body::from_stream(flushed_before_failing(byte_stream)),
    )
}

/// An Anthropic or Bedrock upstream stream, relayed through the shared
/// translator: translated into OpenAI chunks for the chat surface, or
/// forwarded as the Anthropic events they are (`native`) for the Messages
/// ingress. Bedrock's event-stream frames are unwrapped first either way,
/// so the client always gets SSE.
#[allow(clippy::too_many_arguments)]
fn anthropic_stream_response(
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    upstream: reqwest::Response,
    content_type: String,
    client_wants_usage: bool,
    hold: Option<HoldGuard>,
    native: bool,
) -> Response {
    match target.protocol {
        Protocol::Bedrock => {
            // The upstream body is AWS event-stream frames; the client gets
            // SSE either way, so the content type is ours.
            let mut decoder = bedrock::FrameDecoder::default();
            translated_stream_response(
                state,
                config,
                ctx,
                target,
                upstream,
                "text/event-stream".to_owned(),
                client_wants_usage,
                hold,
                native,
                move |chunk, translator| decoder.feed(chunk, translator),
            )
        }
        Protocol::BedrockConverse => {
            // The same frames, carrying Converse events: re-told as the
            // Anthropic events the translator reads.
            let mut decoder = crate::converse::StreamDecoder::new(&target.upstream_model);
            translated_stream_response(
                state,
                config,
                ctx,
                target,
                upstream,
                "text/event-stream".to_owned(),
                client_wants_usage,
                hold,
                native,
                move |chunk, translator| decoder.feed(chunk, translator),
            )
        }
        _ => translated_stream_response(
            state,
            config,
            ctx,
            target,
            upstream,
            content_type,
            client_wants_usage,
            hold,
            native,
            |chunk, translator| translator.feed(chunk),
        ),
    }
}

/// Anthropic-protocol streaming: the upstream byte stream is translated into
/// OpenAI chunks on the way through (`anthropic::StreamTranslator`), metering
/// reads the translator's tracked usage, and a client that asked for
/// `stream_options.include_usage` gets the synthesized usage chunk followed by
/// `[DONE]` — the same translated-stream shape the gateway's relay produces.
/// In `native` mode the same translator forwards the upstream's own events.
struct AnthropicFinalizer {
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    translator: Arc<Mutex<anthropic::StreamTranslator>>,
    client_wants_usage: bool,
    first_byte: Arc<Mutex<Option<Instant>>>,
    /// Whether any bytes were actually forwarded to the client. Not the same
    /// as `first_byte`, which is stamped when a chunk *arrives*: a partial
    /// frame produces no output, so a transport failure right after one would
    /// otherwise look like a delivered answer and be billed as one.
    delivered: Arc<AtomicBool>,
    upstream_errored: Arc<AtomicBool>,
    /// The classification of the failure the stream ended on (an `error`
    /// event, an oversized event), carried to the relay's tail so a
    /// translating surface can emit its own terminal failure event instead
    /// of a fabricated completion. Never the upstream's message.
    error: Option<String>,
    hold: Option<HoldGuard>,
    done: bool,
    /// The native Messages relay: the client speaks Anthropic SSE, whose
    /// stream ends on the upstream's own `message_stop` — no synthesized
    /// usage chunk and no `[DONE]` sentinel, which belong to the chat shape.
    native: bool,
}

impl AnthropicFinalizer {
    /// `yielded` says whether the caller will forward what this returns. The
    /// chained end of the stream does; `Drop` throws it away.
    fn finalize(&mut self, status: &'static str, yielded: bool) -> Vec<u8> {
        self.done = true;
        let relayed = yielded;
        let mut remainder = Vec::new();
        // Content this finalizer itself delivers. `feed` returns nothing for
        // a chunk carrying part of an event, so a stream ending on a complete
        // but unterminated one is translated here and forwarded from here —
        // delivered, though the feeder never saw it go.
        let mut finished_content = false;
        let mut status = status;
        let (ttft_ms, reported_model, usage, output_unreported) = {
            let mut translator = self.translator.lock().expect("anthropic translator lock");
            if status == "success" {
                match translator.finish() {
                    Ok(tail) => {
                        finished_content = yielded && !tail.is_empty();
                        remainder.extend(tail);
                        if !self.native {
                            if self.client_wants_usage {
                                remainder.extend(translator.usage_chunk());
                            }
                            // Gateway-generated, not upstream content: a
                            // client that received only this received no
                            // answer.
                            remainder.extend_from_slice(b"data: [DONE]\n\n");
                        }
                    }
                    // The stream closed on an `error` event with no
                    // delimiter after it: as much a failure as a delimited
                    // one, so no `[DONE]` and no success row.
                    Err(kind) => {
                        // `kind` is the error's fixed classification, not
                        // its message: no upstream content reaches the log.
                        eprintln!("request {}: {kind} at end of stream", self.ctx.request_id);
                        self.upstream_errored.store(true, Ordering::Relaxed);
                        self.error = Some(kind);
                        status = "error";
                    }
                }
            }
            let ttft = self
                .first_byte
                .lock()
                .expect("first byte lock")
                .map(|at| (at - self.ctx.started).as_millis() as i64);
            let usage = (
                translator.input_tokens,
                translator.output_tokens,
                translator.cached_tokens,
                translator.cache_creation_tokens,
                translator.finish_reason.map(str::to_owned),
                translator.tool_names.clone(),
                translator.captured(),
            );
            let reported_model = translator.reported_model.clone();
            let output_unreported = translator.content_seen && !translator.output_reported;
            (ttft, reported_model, usage, output_unreported)
        };
        let (tokens_in, tokens_out, cached, cache_write, finish_reason, tool_calls, captured) =
            usage;
        warn_model_mismatch(
            &self.state,
            &self.config,
            &self.ctx,
            &self.target,
            reported_model.as_deref(),
        );
        let mut event = self.ctx.event(Some(&self.target), status, None, true);
        event.finish_reason = finish_reason;
        event.tool_calls = tool_calls;
        // The translator's running counters. Unlike the JSON paths there is
        // no usage block to look for: the counters stay at zero both when the
        // stream ended before its `message_delta` arrived and when the answer
        // really was empty, and the two are not distinguishable here. All
        // zeros is read as nothing reported — floored first, so a stream that
        // counted only negatives is read as nothing reported too, the way
        // `reported_usage` reads a buffered block of negatives on this same
        // protocol.
        let counters = ParsedUsage {
            tokens_in,
            tokens_out,
            cached_tokens: cached,
            cache_write_tokens: cache_write,
            ..ParsedUsage::default()
        }
        .floored();
        let delivered = self.delivered.load(Ordering::Relaxed) || finished_content;
        let mut translated = (counters != ParsedUsage::default()).then_some(counters);
        // A stream cut short after `message_start` reported its prompt and
        // not its output. The prompt figure stands; the output is estimated
        // like any other the upstream never stated, or a client could read an
        // answer and close before its last event to have it for free.
        let output_estimated = output_unreported && delivered && translated.is_some();
        if let Some(usage) = translated.as_mut().filter(|_| output_estimated) {
            usage.tokens_out = completion_ceiling(&self.ctx, &self.target);
        }
        meter_usage(&mut event, &self.ctx, &self.target, translated, delivered);
        event.estimated |= output_estimated;
        event.ttft_ms = ttft_ms;
        event.latency_ms = self.ctx.started.elapsed().as_millis() as i64;
        let cost = event.cost;
        let settle = (event.tokens_in, event.tokens_out, !event.estimated);
        // What was actually metered, which is the estimate when the stream
        // carried no usage — otherwise the row and the budgets charge the
        // estimate while Prometheus reports zero for the same request.
        let metered = (event.tokens_in, event.tokens_out, event.cached_tokens);
        // The translated text, so the retained record reads the same whether
        // the request was served by an OpenAI or an Anthropic upstream.
        if status == "success" {
            self.ctx
                .report_settled(event.tokens_in, event.tokens_out, cost);
            if let Some(row) = self.ctx.audit_row(
                Some(&self.target),
                captured,
                event.finish_reason.clone(),
                event.tokens_in,
                event.tokens_out,
            ) {
                self.state.inference_audit.record(row);
            }
        }
        self.state.meter.record_settling(event, self.hold.take());
        settle_rate_limits(
            &self.state,
            &self.ctx,
            settle.0,
            settle.1,
            status == "success",
            relayed,
            settle.2,
            Some(self.target.provider_id.clone()),
        );
        settle_stream(&self.state, &self.target, status, relayed);
        self.state.metrics.record_call(
            &call_labels(&self.ctx, Some(&self.target)),
            status,
            metered.0,
            metered.1,
            metered.2,
            cost,
            self.ctx.started.elapsed().as_secs_f64(),
            ttft_ms.map(|ms| ms as f64 / 1000.0),
            self.ctx.call_timing(Some(&self.target)),
        );
        remainder
    }
}

impl Drop for AnthropicFinalizer {
    fn drop(&mut self) {
        if !self.done {
            self.finalize(dropped_status(&self.upstream_errored), false);
        }
    }
}

/// The Anthropic and Bedrock streaming relay: `feed` turns each upstream
/// chunk into OpenAI SSE bytes through the shared translator (SSE events
/// directly, or Bedrock frames unwrapped first); a feed error is the
/// upstream failing mid-answer and ends the stream as an error.
#[allow(clippy::too_many_arguments)]
fn translated_stream_response(
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    ctx: RequestCtx,
    target: Target,
    upstream: reqwest::Response,
    content_type: String,
    client_wants_usage: bool,
    hold: Option<HoldGuard>,
    native: bool,
    mut feed: impl FnMut(&[u8], &mut anthropic::StreamTranslator) -> Result<Vec<u8>, String>
        + Send
        + 'static,
) -> Response {
    let translator = Arc::new(Mutex::new(if native {
        anthropic::StreamTranslator::native(&ctx.model)
    } else {
        anthropic::StreamTranslator::new(&ctx.model)
    }));
    if ctx.principal.audit_content {
        translator
            .lock()
            .expect("anthropic translator lock")
            .capture_content();
    }
    let first_byte = Arc::new(Mutex::new(None::<Instant>));
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::OK);
    let feeder = translator.clone();
    let feeder_first_byte = first_byte.clone();
    let delivered = Arc::new(AtomicBool::new(false));
    let feeder_delivered = delivered.clone();
    let request_id = ctx.request_id.clone();
    let server_timing = ctx.server_timing();
    let routed = target.clone();
    let upstream_errored = Arc::new(AtomicBool::new(false));
    let errored = upstream_errored.clone();
    let mut finalizer = AnthropicFinalizer {
        state,
        config,
        ctx,
        target,
        translator,
        client_wants_usage,
        first_byte,
        delivered,
        upstream_errored,
        error: None,
        hold,
        done: false,
        native,
    };
    let byte_stream = upstream
        .bytes_stream()
        .map(move |chunk| {
            let chunk = chunk.map_err(|err| {
                errored.store(true, Ordering::Relaxed);
                std::io::Error::other(err)
            })?;
            let _ = feeder_first_byte
                .lock()
                .expect("first byte lock")
                .get_or_insert_with(Instant::now);
            let mut translator = feeder.lock().expect("anthropic translator lock");
            feed(&chunk, &mut translator)
                .map(|out| {
                    // The translated bytes, which are empty for a chunk that
                    // carried only part of an upstream event.
                    feeder_delivered.fetch_or(!out.is_empty(), Ordering::Relaxed);
                    Bytes::from(out)
                })
                .map_err(|message| {
                    errored.store(true, Ordering::Relaxed);
                    std::io::Error::other(message)
                })
        })
        .chain(futures_util::stream::once(async move {
            let tail = finalizer.finalize("success", true);
            // The stream ended on a failure the translator only reports at
            // finalize (a Bedrock `error` frame, an oversized event): surface
            // it as a broken body so a translating surface emits its own
            // terminal failure event rather than a fabricated completion.
            match finalizer.error.take() {
                Some(message) => Err(std::io::Error::other(message)),
                None => Ok(Bytes::from(tail)),
            }
        }));
    passthrough(
        status,
        &content_type,
        &request_id,
        &routed,
        server_timing,
        Body::from_stream(flushed_before_failing(byte_stream)),
    )
}

/// `POST /v1/messages`, the pipeline half (`messages.rs` owns the surface:
/// the `x-api-key` auth synthesis, the Anthropic error envelope, the
/// translations). The shared precheck admits the request on the Messages
/// endpoint, the shared walk dispatches it, and the answer comes back the
/// way the target speaks: an Anthropic or Bedrock target's own Messages
/// object or event stream, relayed as it is and metered off the wire; an
/// OpenAI-protocol target's chat completion, translated back into the
/// Messages shape. The surface authenticates (and checks the IP allowlist)
/// before the body is read and hands the principal in. An error is the
/// pipeline's OpenAI-style envelope, which the surface re-wraps.
pub(crate) async fn serve_messages(
    state: Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: Body,
    authenticated: Authenticated,
) -> Result<Response, Response> {
    let mut pre = precheck(
        &state,
        peer,
        headers,
        InboundBody::Raw(body),
        Endpoint::Messages,
        Some(authenticated),
    )
    .await?;
    let config = Arc::clone(&pre.config);
    let mut ctx = pre.ctx.clone();
    let model = pre.model.clone();
    let mut payload = std::mem::take(&mut pre.payload);
    let stream = pre.stream;
    let hold = pre.hold.take();
    let candidates = std::mem::take(&mut pre.candidates);
    let beta = pre.beta.take();
    let (picked, hold) = walk_candidates(
        &state,
        &config,
        &mut ctx,
        &candidates,
        &mut payload,
        Endpoint::Messages,
        &model,
        stream,
        beta.as_ref(),
        hold,
    )
    .await?;

    let (target, status, content_type, bytes) = match picked {
        Picked::Streaming(target, upstream) => {
            let content_type = upstream
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/event-stream")
                .to_owned();
            let principal = Arc::clone(&ctx.principal);
            let active_skill = ctx.active_skill.clone();
            let request_id = ctx.request_id.clone();
            let resp = match target.protocol {
                Protocol::Anthropic | Protocol::Bedrock | Protocol::BedrockConverse => {
                    anthropic_stream_response(
                        state.clone(),
                        config.clone(),
                        ctx,
                        target.clone(),
                        upstream,
                        content_type,
                        false,
                        hold,
                        true,
                    )
                }
                Protocol::OpenAi | Protocol::Azure | Protocol::Vertex => {
                    // The chat relay meters the OpenAI stream (usage chunk
                    // kept: `client_wants_usage` is forced on this endpoint);
                    // the Messages translation reads it into the closing
                    // `message_delta` on the way to the client.
                    let inner = stream_response(
                        state.clone(),
                        config.clone(),
                        ctx,
                        target.clone(),
                        upstream,
                        content_type,
                        true,
                        hold,
                    );
                    crate::responses_tools::with_dropped_tools(
                        crate::messages::translate_stream(
                            inner,
                            crate::messages::MessagesStreamTranslator::new(&model),
                        ),
                        &crate::messages::dropped_tools(&payload),
                    )
                }
            };
            return Ok(crate::response_guard::guard_stream(
                resp,
                crate::response_guard::StreamWire::Messages,
                state,
                &config,
                principal,
                active_skill,
                model,
                request_id,
            ));
        }
        Picked::Buffered(target, status, content_type, bytes) => {
            (target, status, content_type, bytes)
        }
    };

    // 2xx, fully delivered. The dispatch already refused a native body that
    // is not a JSON object; a chat body that is not one is the 502 the
    // surface has always answered, and nothing is metered for it.
    let parsed = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .filter(serde_json::Value::is_object);
    let (buffered, message_obj, raw_native) = match (target.protocol, parsed) {
        (protocol, Some(chat)) if protocol.openai_wire() => (
            Some(buffered_chat(&chat, target.protocol)),
            Some(crate::messages::openai_response_to_messages(&chat, &model)),
            false,
        ),
        (protocol, None) if protocol.openai_wire() => (None, None, false),
        (_, Some(message)) => (Some(buffered_message(&message)), Some(message), true),
        (_, None) => (None, None, false),
    };
    let (_, _, cost) = finish_buffered(&state, &config, &ctx, target, hold, buffered);
    let Some(message_obj) = message_obj else {
        return Err(error_response(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "upstream returned a non-JSON body",
            &ctx.request_id,
        ));
    };
    let guarded = crate::response_guard::guard_buffered(
        &state,
        &config,
        &ctx.principal,
        ctx.active_skill.as_deref(),
        message_obj.clone(),
        einfachllm_core::guardrails::Extractor::MessagesResponseToolCalls,
        &model,
        &ctx.request_id,
    )
    .await?;
    let body = if raw_native && guarded == message_obj {
        bytes.to_vec()
    } else {
        serde_json::to_vec(&guarded).expect("serializable")
    };
    let resp = passthrough(
        status,
        if target.protocol.openai_wire() {
            "application/json"
        } else {
            &content_type
        },
        &ctx.request_id,
        target,
        ctx.server_timing(),
        Body::from(body),
    );
    let resp = if target.protocol.openai_wire() {
        crate::responses_tools::with_dropped_tools(resp, &crate::messages::dropped_tools(&payload))
    } else {
        resp
    };
    Ok(with_cost_headers(
        resp,
        &state,
        &config,
        &ctx.principal,
        ctx.session_id.as_deref(),
        Some(cost),
        target_pricing_status(target),
    )
    .await)
}

/// The admission half every `/v1` read shares with the dispatch pipeline
/// after authentication — the key's model allowlist, the team entitlement,
/// the model lookup and the sovereignty ceiling — for a surface that
/// dispatches nothing billable (`/v1/messages/count_tokens`; the surface
/// authenticates and checks the IP allowlist before reading its body).
/// Answers the model's region-eligible targets after routing's read-only
/// narrowing (`local_first`, `fallback: false`, a fixed leader), or the same
/// denial the pipeline would give, with the same audit row. No rate limit,
/// budget or hold is touched: a count is free.
pub(crate) fn resolve_model(
    state: &Arc<AppState>,
    config: &DpConfig,
    principal: &Principal,
    payload: &serde_json::Value,
    request_id: &str,
) -> Result<Vec<Target>, Response> {
    let model = match payload.get("model").and_then(|m| m.as_str()) {
        Some(model) if !model.is_empty() => model.to_owned(),
        _ => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "could not determine 'model' in request body",
                request_id,
            ))
        }
    };
    if principal.allowlist_unparseable {
        return Err(unreadable_allowlist(request_id));
    }
    if !principal.allowed_models.is_empty() && !principal.allowed_models.contains(&model) {
        audit_denial(state, principal, "model.denied", &model, request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            &format!("model '{model}' not allowed for this key"),
            request_id,
        ));
    }
    if !team_entitlement(principal, config, &model) {
        audit_denial(state, principal, "model.denied.team", &model, request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            &format!("model '{model}' not available to your team"),
            request_id,
        ));
    }
    let Some(model_cfg) = config.models.get(&model) else {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "model_not_found",
            &format!("unknown model '{model}'"),
            request_id,
        ));
    };
    let eligible: Vec<&Target> = model_cfg
        .targets
        .iter()
        .filter(|t| region_eligible(principal, config.open_region_set(), &t.region))
        .collect();
    if eligible.is_empty() {
        audit_denial(state, principal, "region.denied", &model, request_id);
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "region_blocked",
            "no target of this model runs in a region open to this organization",
            request_id,
        ));
    }
    Ok(routing::targets_of(model_cfg, eligible)
        .into_iter()
        .cloned()
        .collect())
}

/// The guardrail step of admission, shared by the served surfaces and the
/// token count (which sends the prompt upstream too): the policy resolved
/// from the authenticated key's team — never from client input — applied to
/// `payload`, answering the body as the provider may see it (redacted) or
/// the refusal. Egress (SaaS) steps are gated by the same region ceiling as
/// provider routing (the step's `region`); a guardrail that cannot run
/// fails closed. Events carry category and count only, never content.
pub(crate) async fn apply_guardrails(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    mut payload: serde_json::Value,
    model: &str,
    request_id: &str,
) -> Result<serde_json::Value, Response> {
    let guardrails = state.guardrail_pipeline(config);
    let policies = match guardrails.resolve_all(principal.guardrail_policies()) {
        Ok(policies) if policies.is_empty() => return Ok(payload),
        Ok(policies) => policies,
        Err(name) => {
            // Fail closed: any participating team (own, delegating or chain
            // ancestor) pointing at a deleted policy is served nothing rather
            // than served unguarded.
            audit_denial(
                state,
                principal,
                "guardrail.misconfigured",
                &name,
                request_id,
            );
            return Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                &format!(
                    "guardrail policy {} is not defined",
                    einfachllm_core::textfmt::quote(&name)
                ),
                request_id,
            ));
        }
    };
    let open = config.open_region_set();
    if policies
        .iter()
        .any(|p| p.egress_blocked(|region| principal.regions.allows(open, region)))
    {
        audit_denial(
            state,
            principal,
            "guardrail.egress.denied",
            model,
            request_id,
        );
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "region_blocked",
            "external (SaaS) guardrail region is not open to this organization",
            request_id,
        ));
    }
    for policy in policies {
        let outcome = match GuardrailPipeline::apply(policy, payload, &state.client).await {
            Ok(outcome) => outcome,
            Err(message) => {
                audit_denial(state, principal, "guardrail.error", &message, request_id);
                return Err(error_response(
                    StatusCode::BAD_GATEWAY,
                    "api_error",
                    &message,
                    request_id,
                ));
            }
        };
        record_guardrail_events(state, principal, &outcome.events, request_id);
        if let Some(blocked) = outcome.blocked {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "content_policy_violation",
                &format!(
                    "request blocked by guardrail ({}: {})",
                    blocked.guardrail, blocked.category
                ),
                request_id,
            ));
        }
        payload = outcome.body;
    }
    Ok(payload)
}

/// One audit row (and metric) per guardrail hit: `guardrail.{block,redact,log}`
/// with target `guardrail:category:count`, never content. Shared by `/v1`
/// and the MCP gateway, so both write the same rows.
pub(crate) fn record_guardrail_events(
    state: &AppState,
    principal: &Principal,
    events: &[einfachllm_core::guardrails::pipeline::GuardrailEvent],
    request_id: &str,
) {
    for event in events {
        let status = if event.action == "guardrail.block" {
            "error"
        } else {
            "success"
        };
        state.metrics.record_audit(&event.action, status);
        let mut row = AuditEvent::new(
            principal.key_id.clone(),
            event.action.clone(),
            format!("{}:{}:{}", event.guardrail, event.category, event.count),
            request_id.to_owned(),
        )
        .for_team(&principal.team_id);
        row.status = status;
        state.audit.record(row);
    }
}

/// Enforce member, team, org and model RPM ceilings on
/// `/v1/messages/count_tokens` using the live config snapshot so buckets
/// always see the current capacity.
#[allow(clippy::result_large_err)]
pub(crate) async fn check_count_tokens_limits(
    state: &Arc<AppState>,
    principal: &Principal,
    model: &str,
    request_id: &str,
) -> Result<(), Response> {
    let catalog = policy_catalog(&state.config.read().expect("config lock").clone());
    let attached = attachments(principal);
    if let Err(err) = state
        .scoped_limiter
        .check_count_tokens(&catalog, &attached, model)
        .await
    {
        audit_denial(
            state,
            principal,
            &format!("ratelimit.{}.{}", err.kind, err.scope),
            model,
            request_id,
        );
        return Err(rate_limit_response(
            "rate_limit_exceeded",
            &format!("{} limit exceeded ({})", err.kind, err.scope),
            request_id,
            Some(err.retry_after),
        ));
    }
    Ok(())
}

/// Forward a `/v1/messages/count_tokens` body to an Anthropic target. Obeys
/// the provider's RPM policy, concurrency ceiling, open breaker and park,
/// without letting count_tokens errors or upstream 429s park or trip the
/// shared circuit breaker for inference across other tenants. A 2xx is
/// relayed as answered; a non-2xx is rewrapped through
/// [`upstream_error_detail`] (its arbitrary body never copied to the client),
/// and a transport failure or an unusable body is this side's 502.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn native_token_count(
    state: &Arc<AppState>,
    config: &DpConfig,
    principal: &Principal,
    target: &Target,
    body: &serde_json::Value,
    beta: Option<&HeaderValue>,
    request_id: &str,
) -> Result<(StatusCode, Bytes), Response> {
    let catalog = policy_catalog(&state.config.read().expect("config lock").clone());
    if let Err(err) = state
        .scoped_limiter
        .check_provider_rpm(&catalog, &target.provider_id)
        .await
    {
        audit_denial(
            state,
            principal,
            &format!("ratelimit.{}.{}", err.kind, err.scope),
            &target.provider_id,
            request_id,
        );
        return Err(rate_limit_response(
            "rate_limit_exceeded",
            &format!("{} limit exceeded ({})", err.kind, err.scope),
            request_id,
            Some(err.retry_after),
        ));
    }
    let breaker = BreakerSettings::from_config(config);
    let Some(slot) = SlotGuard::acquire(&state.health, target, breaker.cooldown) else {
        let parked = state
            .health
            .lock()
            .expect("health lock")
            .parked_remaining(&target.provider_id, &health_key(target))
            .is_some();
        let (status, kind, message) = if parked {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                format!("provider '{}' is rate limited upstream", target.provider_id),
            )
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_error",
                format!("provider '{}' unavailable", target.provider_id),
            )
        };
        return Err(error_response(status, kind, &message, request_id));
    };
    let mut request = client_for(state, target)
        .post(format!(
            "{}{}",
            einfachllm_core::config::base_url(target),
            crate::anthropic::COUNT_TOKENS_PATH
        ))
        .header("anthropic-version", crate::anthropic::ANTHROPIC_VERSION)
        .json(body);
    if let Some(beta) = beta {
        request = request.header("anthropic-beta", beta);
    }
    if let Some(key) = &target.api_key {
        request = request.header("x-api-key", key);
    }
    let resp = match request.send().await {
        Ok(resp) => resp,
        Err(_) => {
            slot.cancel();
            return Err(error_response(
                StatusCode::BAD_GATEWAY,
                "api_error",
                &format!("provider '{}' unreachable", target.provider_id),
                request_id,
            ));
        }
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let bytes = match axum::body::to_bytes(
        Body::from_stream(resp.bytes_stream()),
        state.max_response_bytes,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(_) => {
            slot.cancel();
            return Err(error_response(
                StatusCode::BAD_GATEWAY,
                "api_error",
                &format!("provider '{}' broke the response body", target.provider_id),
                request_id,
            ));
        }
    };
    // A count settles nothing about provider health: no park or breaker trip
    // on a 429/5xx (Anthropic meters count_tokens separately, and count
    // traffic must not DoS inference for other tenants), and no success
    // either. So the slot is always cancelled, never released: `release`
    // would leave a half-open trial this count happened to take unresolved
    // and re-armed, holding the breaker open for inference for another
    // cooldown; `cancel` hands the trial back to the next request.
    slot.cancel();
    Ok((status, bytes))
}

/// `GET /v1/models`: the configured models this key may use, OpenAI list shape.
pub async fn list_models(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let request_id = request_id(&headers);
    let principal = match state.authenticate(&headers, Surface::Llm).await {
        Ok(p) => p,
        Err(err) => {
            audit_auth_failure(&state, &headers, &err, "/v1/models", &request_id);
            return auth_error_response(err, &request_id);
        }
    };
    if let Some(denied) = ip_denied(
        &state,
        &principal,
        &headers,
        &client_host(&state, peer, &headers),
        "/v1/models",
        &request_id,
    ) {
        return denied;
    }
    let config = state.config.read().expect("config lock").clone();
    if principal.allowlist_unparseable {
        return unreadable_allowlist(&request_id);
    }
    // The catalog answers in the gateway's config order — direct models then
    // aliases (`catalog_order`; the `models` map cannot preserve it).
    let created = state.started_at_secs;
    let data: Vec<serde_json::Value> = config
        .catalog_order
        .iter()
        .filter_map(|m| config.models.get(m).map(|cfg| (m, cfg)))
        .filter(|(m, _)| {
            principal.allowed_models.is_empty() || principal.allowed_models.contains(m)
        })
        .filter(|(m, _)| team_entitlement(&principal, &config, m))
        // The catalog applies the same sovereignty rule as dispatch: a model
        // with no region-eligible target is not advertised.
        .filter(|(_, cfg)| {
            cfg.targets
                .iter()
                .any(|t| region_eligible(&principal, config.open_region_set(), &t.region))
        })
        .map(|(m, cfg)| {
            model_card(
                m,
                cfg,
                &principal,
                config.open_region_set(),
                &config.currency,
                created,
                config.responses_state_enabled,
            )
        })
        .collect();
    let mut resp = axum::Json(serde_json::json!({"object": "list", "data": data})).into_response();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", value);
    }
    resp
}

/// The `/metrics` scrape gate (`settings.observability.exporters.prometheus`),
/// read off the boot snapshot. `observability` is a restart-only section:
/// `reload::restart_required` reports a change there as pending, so the gate
/// must not move under a reload either — otherwise a reload the operator was
/// told to restart for would rotate the token, or open the endpoint, at once.
#[derive(Clone, Debug)]
pub struct MetricsGate {
    enabled: bool,
    token: Option<String>,
    require_auth: bool,
}

impl MetricsGate {
    pub fn from_config(config: &DpConfig) -> Self {
        Self {
            enabled: config.prometheus_enabled,
            token: config.prometheus_token.clone(),
            require_auth: config.prometheus_require_auth,
        }
    }
}

/// A disabled exporter answers 404, the documented contract for a surface
/// that is not configured (`require_scim_token` reads the same). Otherwise
/// `require_auth: false` leaves the endpoint open for scrapers that send no
/// auth (internal network only), and the token is required, a missing one
/// failing closed instead of serving openly.
fn metrics_auth(gate: &MetricsGate, headers: &HeaderMap, request_id: &str) -> Result<(), Response> {
    if !gate.enabled {
        return Err(detail_response(
            StatusCode::NOT_FOUND,
            "the prometheus exporter is not enabled",
            request_id,
        ));
    }
    if !gate.require_auth {
        return Ok(());
    }
    let Some(token) = gate.token.as_deref() else {
        return Err(detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics auth misconfigured",
            request_id,
        ));
    };
    let bearer = match extract_bearer(headers) {
        Ok(bearer) => bearer,
        Err(e) => return Err(detail_response(e.status, &e.detail, request_id)),
    };
    if !constant_time_eq(&bearer, token) {
        return Err(detail_response(
            StatusCode::UNAUTHORIZED,
            "invalid metrics token",
            request_id,
        ));
    }
    Ok(())
}

pub async fn metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let request_id = request_id(&headers);
    if let Err(denied) = metrics_auth(&state.metrics_gate, &headers, &request_id) {
        return denied;
    }
    let (depth, dropped) = state.meter.sink_stats();
    state
        .metrics
        .set_sink_stats(einfachllm_core::metrics::SINK_USAGE, depth, dropped);
    state
        .metrics
        .set_stranded_spend(state.meter.stranded_spend());
    state
        .metrics
        .set_budget_spend_cache_stats(state.spend_cache.stats());
    state
        .metrics
        .set_response_cache_l1_stats(state.response_cache_l1.stats());
    let (depth, dropped) = state.audit.sink_stats();
    state
        .metrics
        .set_sink_stats(einfachllm_core::metrics::SINK_AUDIT_LOGS, depth, dropped);
    let (depth, dropped) = state.inference_audit.sink_stats();
    state.metrics.set_sink_stats(
        einfachllm_core::metrics::SINK_INFERENCE_AUDIT,
        depth,
        dropped,
    );
    if let Some(siem) = &state.siem {
        let (depth, dropped) = siem.sink_stats();
        state
            .metrics
            .set_sink_stats(einfachllm_core::metrics::SINK_SIEM, depth, dropped);
    }
    if let Some(langfuse) = &state.langfuse {
        let (depth, dropped) = langfuse.sink_stats();
        state
            .metrics
            .set_sink_stats(einfachllm_core::metrics::SINK_LANGFUSE, depth, dropped);
    }
    if let Some((depth, dropped)) = state.meter.alerts_stats() {
        state
            .metrics
            .set_sink_stats(einfachllm_core::metrics::SINK_ALERTS, depth, dropped);
    }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
        .into_response()
}

pub async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // The gateway serves its package version here (`main.health`); the
    // snapshot carries it, so a front pod answers with the same field.
    let config = state.current_config();
    axum::Json(serde_json::json!({"status": "ok", "version": config.gateway_version}))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use einfachllm_core::auth::testutil::principal;

    #[test]
    fn an_unreachable_auth_backend_is_a_503_to_retry() {
        for err in [
            AuthError::Backend,
            AuthError::Delegation(DelegationError::Backend, String::new()),
            AuthError::Chain(ChainError::Backend, String::new()),
        ] {
            let response = auth_error_response(err, "req");
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[header::RETRY_AFTER], "5");
        }
    }

    /// The ceiling a request is billed at is the one the upstream was
    /// actually given, and a budget hold is sized from the dearest such
    /// ceiling across every candidate — anything smaller puts the hold below
    /// the bill. The golden test cannot see a hold (it runs its cases one at
    /// a time, and a hold is released before the next starts), so the sizing
    /// is pinned here.
    #[test]
    fn the_ceiling_billed_is_the_one_the_upstream_is_given() {
        use einfachllm_core::config::testutil::target;
        let plain: Target = serde_json::from_str(&target("p", "eu", "")).expect("target");
        let mut forcing = plain.clone();
        forcing.parameter_override = [("max_tokens".to_owned(), serde_json::json!(4096))]
            .into_iter()
            .collect();
        let mut dropping = plain.clone();
        dropping.parameter_drop = vec!["max_tokens".to_owned()];

        // A client that named `max_tokens: 16` against a deployment default
        // of 1024: the client's own ceiling is the smallest of the three.
        let ctx = ctx_with_ceiling(&[("max_tokens", 16)], 1024);
        assert_eq!(worst_case_completion(&ctx, &[&plain]), 16);
        // Forced: the upstream is given 4096 whatever the client asked.
        assert_eq!(worst_case_completion(&ctx, &[&plain, &forcing]), 4096);
        // Dropped: the upstream never sees 16 and applies its own ceiling,
        // which this side bills at the deployment default. Sizing the hold
        // from the client's 16 would leave it below that bill.
        assert_eq!(worst_case_completion(&ctx, &[&plain, &dropping]), 1024);
        // No candidates left at all: the client's own ceiling stands.
        assert_eq!(worst_case_completion(&ctx, &[]), 16);

        // A client naming two ceilings against a target that drops only the
        // first: `max_tokens` survives into the dispatched body, so that is
        // the ceiling the upstream applies — not the deployment default.
        let both = ctx_with_ceiling(&[("max_completion_tokens", 8), ("max_tokens", 32)], 1024);
        let mut drops_first = plain.clone();
        drops_first.parameter_drop = vec!["max_completion_tokens".to_owned()];
        assert_eq!(completion_ceiling(&both, &drops_first), 32);
        // Both dropped: nothing of the client's reaches the upstream and the
        // deployment default is all this side has.
        let mut drops_both = plain.clone();
        drops_both.parameter_drop =
            vec!["max_completion_tokens".to_owned(), "max_tokens".to_owned()];
        assert_eq!(completion_ceiling(&both, &drops_both), 1024);
        // A client naming none: the default, whatever the target drops.
        let none = ctx_with_ceiling(&[], 1024);
        assert_eq!(completion_ceiling(&none, &plain), 1024);
        assert_eq!(completion_ceiling(&none, &drops_both), 1024);

        // The hold combines the two independent maxima. `ctx.tpm_reserve` is
        // 8; a 400-byte body estimates 100 prompt tokens, so the body bound
        // wins there while `forcing`'s 4096 wins the completion. Comparing
        // the two *sums* — 100 + 16 against 8 + 4096 — would hold 4104 for a
        // request that can be billed 4196.
        assert_eq!(hold_tokens(400, &ctx, &[&plain, &forcing]), 100 + 4096);
        // The semantic prompt wins when the body is small: a pre-tokenized
        // embedding input is two bytes per token id.
        let dense = ctx_with_ceiling(&[("max_tokens", 16)], 1024);
        assert_eq!(hold_tokens(4, &dense, &[&plain]), 8 + 16);
    }

    #[test]
    fn the_responses_and_messages_ceilings_are_the_ones_dispatched() {
        use einfachllm_core::config::testutil::target;
        let openai: Target = serde_json::from_str(&target("p", "eu", "")).expect("target");
        let mut anthropic = openai.clone();
        anthropic.protocol = Protocol::Anthropic;
        let mut declared = openai.clone();
        declared.capabilities = vec!["tools".to_owned()];

        // A Responses client names `max_output_tokens` alone. Natively it is
        // dispatched as sent; translated it becomes the chat
        // `max_completion_tokens` (the Anthropic adapter's `max_tokens`), so
        // the same 50 is what every target is given.
        let mut ctx = ctx_with_ceiling(&[("max_output_tokens", 50)], 1024);
        ctx.endpoint = Endpoint::Responses;
        assert_eq!(completion_ceiling(&ctx, &openai), 50);
        assert_eq!(completion_ceiling(&ctx, &anthropic), 50);
        assert_eq!(completion_ceiling(&ctx, &declared), 50);
        // None named: the translator's own default on an Anthropic target,
        // the deployment default where the upstream applies its own.
        let mut none = ctx_with_ceiling(&[], 2048);
        none.endpoint = Endpoint::Responses;
        assert_eq!(completion_ceiling(&none, &anthropic), 1024);
        assert_eq!(completion_ceiling(&none, &openai), 2048);
        assert_eq!(completion_ceiling(&none, &declared), 2048);
        // A translated target dropping the chat spelling drops the client's
        // ceiling; a native one reads only the Responses spelling.
        let mut drops_chat = anthropic.clone();
        drops_chat.parameter_drop = vec!["max_completion_tokens".to_owned()];
        assert_eq!(completion_ceiling(&ctx, &drops_chat), 1024);
        let mut native_drops_chat = openai.clone();
        native_drops_chat.parameter_drop = vec!["max_completion_tokens".to_owned()];
        assert_eq!(completion_ceiling(&ctx, &native_drops_chat), 50);
        // A translated target dropping the *Responses* spelling drops
        // nothing: the dispatched body no longer carries that field, so the
        // upstream is still given 50 and 50 is what is billed.
        let mut translated_drops_responses = anthropic.clone();
        translated_drops_responses.parameter_drop = vec!["max_output_tokens".to_owned()];
        assert_eq!(completion_ceiling(&ctx, &translated_drops_responses), 50);
        // Natively the Responses spelling is the dispatched one: dropping it
        // leaves the upstream's own ceiling, which the deployment default
        // stands in for.
        let mut native_drops_responses = openai.clone();
        native_drops_responses.parameter_drop = vec!["max_output_tokens".to_owned()];
        assert_eq!(completion_ceiling(&ctx, &native_drops_responses), 1024);
        // A translated target forcing `max_tokens` on the chat body forces
        // the ceiling.
        let mut forcing = anthropic.clone();
        forcing.parameter_override = [("max_tokens".to_owned(), serde_json::json!(4096))]
            .into_iter()
            .collect();
        assert_eq!(completion_ceiling(&ctx, &forcing), 4096);

        // A Messages client names `max_tokens`, which every target reads.
        let mut messages = ctx_with_ceiling(&[("max_tokens", 16)], 1024);
        messages.endpoint = Endpoint::Messages;
        assert_eq!(completion_ceiling(&messages, &anthropic), 16);
        assert_eq!(completion_ceiling(&messages, &openai), 16);
    }

    fn ctx_with_ceiling(
        completion_ceilings: &[(&'static str, i64)],
        completion_default: i64,
    ) -> RequestCtx {
        let client_ceiling = completion_ceilings
            .first()
            .map_or(completion_default, |(_, n)| *n);
        RequestCtx {
            principal: Arc::new(principal()),
            model: "m".to_owned(),
            request_id: "r".to_owned(),
            started: Instant::now(),
            ts: chrono::Utc::now(),
            end_user: None,
            agent: None,
            session_id: None,
            tpm_reserve: 8,
            tpm_estimate: 8 + client_ceiling,
            key_hash: None,
            completion_ceilings: completion_ceilings.to_vec(),
            completion_default,
            audit_prompt: None,
            currency: "EUR".to_owned(),
            config_hash: "h".repeat(64),
            tried: Vec::new(),
            endpoint: Endpoint::Chat,
            timeline: Timeline::new(Instant::now(), None),
            server_timing: false,
            tool_results: Arc::new(Vec::new()),
            active_skill: None,
            stream_settled: None,
        }
    }

    #[test]
    fn settlement_only_runs_where_a_policy_exists() {
        // The policies are the only thing that can make a settlement happen
        // at all; a reload that raises a ceiling resets the bucket it sizes,
        // so the live snapshot is the only one worth settling into.
        let mut admitted = config(None, false);
        admitted.limit_policies.clear();
        assert!(!anything_to_settle(&admitted));
        admitted.limit_policies.insert(
            "house".to_owned(),
            einfachllm_core::limits::scoped::LimitPolicy {
                successful_rpm: Some(10),
                ..Default::default()
            },
        );
        assert!(anything_to_settle(&admitted));
        // A reload that swaps the catalog keeps something to settle: the
        // buckets were rebuilt under the new bodies, and the settlements
        // still read them live.
        let reloaded = config(None, false);
        assert!(anything_to_settle(&reloaded));
    }

    #[test]
    fn only_an_upstreams_own_zero_usage_counts_as_reported() {
        let zeros = serde_json::json!({"usage": {"prompt_tokens": 0, "completion_tokens": 0}});
        // An OpenAI-protocol upstream said zero, so zero it is: the estimate
        // stands in for a figure nobody gave, not for a small one.
        assert_eq!(
            reported_usage(&zeros, Protocol::OpenAi).map(|u| (u.tokens_in, u.tokens_out)),
            Some((0, 0))
        );
        // The same block on an Anthropic target is our translator's, written
        // whether or not the upstream reported anything, so it means nothing.
        assert_eq!(reported_usage(&zeros, Protocol::Anthropic), None);
        assert_eq!(reported_usage(&zeros, Protocol::Bedrock), None);
        // A translated body with real figures is still believed.
        let real = serde_json::json!({"usage": {"prompt_tokens": 7, "completion_tokens": 3}});
        assert_eq!(
            reported_usage(&real, Protocol::Anthropic).map(|u| u.tokens_in),
            Some(7)
        );
        // No block, and an empty one, are both nothing reported.
        assert_eq!(
            reported_usage(&serde_json::json!({}), Protocol::OpenAi),
            None
        );
        assert_eq!(
            reported_usage(&serde_json::json!({"usage": {}}), Protocol::OpenAi),
            None
        );
    }

    /// H-10: the feature endpoints bill the reported output side too —
    /// images and audio produce completion tokens (gpt-image-1's image
    /// tokens, gpt-4o-transcribe's text tokens), in either usage spelling.
    /// The estimate stays input-only, and a reported zero is still a report.
    #[test]
    fn feature_endpoints_bill_the_reported_output_tokens() {
        use einfachllm_core::config::testutil::target;
        let priced = target("p", "eu", "")
            .replace(r#""input_price": null"#, r#""input_price": 3.0"#)
            .replace(r#""output_price": null"#, r#""output_price": 15.0"#)
            .replace(
                r#""reference_input_price": null"#,
                r#""reference_input_price": 1.0"#,
            )
            .replace(
                r#""reference_output_price": null"#,
                r#""reference_output_price": 2.0"#,
            );
        let target: Target = serde_json::from_str(&priced).expect("target");
        let ctx = ctx_with_ceiling(&[], 1024);
        let mut event = ctx.event(Some(&target), "success", None, false);

        // The Responses-style block gpt-image-1 reports, cached detail and
        // all: the output side is billed, not dropped.
        let image = serde_json::json!({"usage": {
            "input_tokens": 32, "output_tokens": 4160, "total_tokens": 4192,
            "input_tokens_details": {"cached_tokens": 8}
        }});
        let tokens = meter_feature_usage(
            &mut event,
            &target,
            Endpoint::Images,
            image.to_string().as_bytes(),
            0,
            0,
        );
        assert_eq!(tokens, (32, 4160, 8));
        assert_eq!((event.tokens_in, event.tokens_out), (32, 4160));
        assert_eq!(event.cached_tokens, 8);
        assert!(!event.estimated);
        // cache_ratio 1.0 in the fixture: the cached 8 bill at the input price.
        let expected = 32.0 / 1e6 * 3.0 + 4160.0 / 1e6 * 15.0;
        assert!((event.cost - expected).abs() < 1e-12, "{}", event.cost);
        assert_eq!(
            event.reference_cost,
            Some(32.0 / 1e6 * 1.0 + 4160.0 / 1e6 * 2.0)
        );

        // The Chat spelling bills the same way (the fake upstream's shape).
        let mut event = ctx.event(Some(&target), "success", None, false);
        let chat = serde_json::json!({"usage": {"prompt_tokens": 16, "completion_tokens": 8}});
        let tokens = meter_feature_usage(
            &mut event,
            &target,
            Endpoint::Images,
            chat.to_string().as_bytes(),
            0,
            0,
        );
        assert_eq!(tokens, (16, 8, 0));
        assert_eq!(event.tokens_out, 8);
        let expected = 16.0 / 1e6 * 3.0 + 8.0 / 1e6 * 15.0;
        assert!((event.cost - expected).abs() < 1e-12);

        // Audio: an output-only report is a bill, not a zero row.
        let mut event = ctx.event(Some(&target), "success", None, false);
        let audio = serde_json::json!({"usage": {"input_tokens": 0, "output_tokens": 120}});
        let tokens = meter_feature_usage(
            &mut event,
            &target,
            Endpoint::Transcriptions,
            audio.to_string().as_bytes(),
            0,
            0,
        );
        assert_eq!(tokens, (0, 120, 0));
        assert_eq!(event.tokens_out, 120);
        assert!((event.cost - 120.0 / 1e6 * 15.0).abs() < 1e-12);

        // No usage: the input-only estimate, unchanged — no completion side
        // is invented for a request that reported nothing.
        let mut event = ctx.event(Some(&target), "success", None, false);
        let tokens = meter_feature_usage(&mut event, &target, Endpoint::Embeddings, b"{}", 0, 7);
        assert_eq!(tokens, (7, 0, 0));
        assert!(event.estimated);
        assert_eq!(event.tokens_out, 0);
        assert!((event.cost - 7.0 / 1e6 * 3.0).abs() < 1e-12);
        // Rerank uses its own estimator for the same fallback.
        let mut event = ctx.event(Some(&target), "success", None, false);
        let tokens = meter_feature_usage(&mut event, &target, Endpoint::Rerank, b"{}", 11, 7);
        assert_eq!(tokens, (11, 0, 0));
        assert!(event.estimated);

        // A reported zero is a figure: no estimate stands in for it.
        let mut event = ctx.event(Some(&target), "success", None, false);
        let zeros = serde_json::json!({"usage": {"prompt_tokens": 0, "completion_tokens": 0}});
        let tokens = meter_feature_usage(
            &mut event,
            &target,
            Endpoint::Embeddings,
            zeros.to_string().as_bytes(),
            0,
            7,
        );
        assert_eq!(tokens, (0, 0, 0));
        assert!(!event.estimated);
        assert_eq!(event.cost, 0.0);

        // Speech returns raw binary audio (non-UTF-8 MP3 frame header): no JSON
        // usage is present, so it falls back to the input-only token estimate.
        let mut event = ctx.event(Some(&target), "success", None, false);
        let mp3_bytes: &[u8] = &[0xff, 0xfb, 0x90, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let tokens = meter_feature_usage(&mut event, &target, Endpoint::Speech, mp3_bytes, 0, 12);
        assert_eq!(tokens, (12, 0, 0));
        assert!(event.estimated);
        assert_eq!(event.tokens_out, 0);
        assert!((event.cost - 12.0 / 1e6 * 3.0).abs() < 1e-12);
    }

    #[tokio::test]
    async fn speech_validate_and_binary_passthrough() {
        assert!(Endpoint::Speech
            .validate_fields(&serde_json::json!({"model": "tts-1", "input": "hello"}))
            .is_none());
        assert_eq!(
            Endpoint::Speech
                .validate_fields(&serde_json::json!({"model": "tts-1"}))
                .map(|(s, _)| s),
            Some(400)
        );
        assert_eq!(
            Endpoint::Speech
                .validate_fields(&serde_json::json!({"model": "tts-1", "input": ""}))
                .map(|(s, _)| s),
            Some(400)
        );
        assert_eq!(
            Endpoint::Speech
                .validate_fields(&serde_json::json!({"model": "tts-1", "input": 123}))
                .map(|(s, _)| s),
            Some(400)
        );

        let target: Target =
            serde_json::from_str(&einfachllm_core::config::testutil::target("p", "eu", ""))
                .expect("target");
        let raw_audio: Vec<u8> = vec![0xff, 0xfb, 0x90, 0x00, 0x01, 0x02, 0xfe, 0xff];
        let resp = passthrough(
            StatusCode::OK,
            "audio/mpeg",
            "req-speech",
            &target,
            None,
            Body::from(raw_audio.clone()),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("audio/mpeg")
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024)
            .await
            .expect("bytes");
        assert_eq!(body.as_ref(), raw_audio.as_slice());
    }

    /// `costed_default`: the deployment default names a policy carrying a
    /// cost budget, which is what still gates a NULL attachment (slice 4).
    ///
    /// `default_guardrail` names the deployment-wide guardrail policy. Two
    /// always exist in the runtime: `pii`, which this binary runs, and `ner`,
    /// which only the gateway can.
    fn config(default_guardrail: Option<&str>, costed_default: bool) -> DpConfig {
        use einfachllm_core::config::testutil::{model, snapshot_json, target};
        let models = format!(
            r#"{{
                "m": {},
                "defaulted": {}
            }}"#,
            model(&[target("p", "eu", "")], ""),
            model(&[target("p2", "unassigned", "")], "")
        );
        let json = snapshot_json(&models)
            .replace(
                r#""default_guardrail_policy": null"#,
                &format!(
                    r#""guardrail_runtime": {{
                         "pii": {{"steps": [{{"type": "denylist", "mode": "block",
                                             "terms": ["nuclear"]}}]}},
                         "ner": {{"steps": [{{"type": "regex", "mode": "block",
                                             "entities": ["email"]}}]}}
                       }},
                       "default_guardrail_policy": {}"#,
                    match default_guardrail {
                        Some(name) => format!("{name:?}"),
                        None => "null".to_owned(),
                    }
                ),
            )
            .replace(
                r#""default_guardrail_policy""#,
                &if costed_default {
                    r#""limit_policies": {"house": {"rpm": 10, "cost": 5.0}},
                      "default_limit_policy_key": "house",
                      "default_limit_policy_member": "house",
                      "default_guardrail_policy""#
                        .to_owned()
                } else {
                    r#""limit_policies": {"rate-only": {"rpm": 10}},
                      "default_guardrail_policy""#
                        .to_owned()
                },
            );
        DpConfig::from_json(&json).unwrap()
    }

    /// The model the health tests ask for, unless they compare two.
    const KEY: &str = "p|model";

    fn capped_target(provider: &str, limit: Option<u32>) -> Target {
        let json = einfachllm_core::config::testutil::target(provider, "local", "");
        let mut target: Target = serde_json::from_str(&json).unwrap();
        target.max_concurrency = limit;
        target
    }

    fn acquire(health: &mut Health, id: &str, limit: Option<u32>, cooldown: Duration) -> bool {
        health.acquire_slot(id, KEY, limit, cooldown).is_some()
    }

    fn settings(threshold: u32, ratio: f64) -> BreakerSettings {
        BreakerSettings {
            threshold,
            cooldown: Duration::from_secs(30),
            ratio,
            window: Duration::from_secs(60),
        }
    }

    #[test]
    fn route_params_drop_then_override_without_touching_the_shared_body() {
        let cfg = config(None, false);
        let mut target = cfg.models["m"].targets[0].clone();
        let payload = serde_json::json!({
            "model": "up", "logit_bias": {"1": 2}, "top_p": 0.1, "temperature": 1.0,
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert!(
            upstream_body(&payload, &target, Endpoint::Chat).is_none(),
            "no params: no copy"
        );
        target.parameter_drop = vec!["logit_bias".to_owned(), "top_p".to_owned()];
        target.parameter_override = serde_json::json!({"temperature": 0.2, "top_p": 0.95})
            .as_object()
            .cloned()
            .unwrap();
        let body = upstream_body(&payload, &target, Endpoint::Chat).expect("rewritten");
        assert!(body.get("logit_bias").is_none());
        assert_eq!(body["top_p"], 0.95); // dropped, then forced back by the override
        assert_eq!(body["temperature"], 0.2);
        assert_eq!(body["model"], "up");
        // The client's body is untouched for the next candidate.
        assert_eq!(payload["top_p"], 0.1);
        assert!(payload.get("logit_bias").is_some());
    }

    #[test]
    fn a_forced_ceiling_replaces_the_client_spelling_on_the_wire() {
        use einfachllm_core::config::testutil::target;
        let mut anthropic: Target = serde_json::from_str(&target("p", "eu", "")).expect("target");
        anthropic.protocol = Protocol::Anthropic;
        anthropic.parameter_override = [("max_tokens".to_owned(), serde_json::json!(4096))]
            .into_iter()
            .collect();
        // A translated Responses body carries the client's ceiling as
        // `max_completion_tokens`, which the adapter reads first: the
        // override strips it, so the wire carries the forced 4096 ...
        let chat = crate::responses_translate::responses_body_to_chat(&serde_json::json!({
            "model": "m", "input": "hi", "max_output_tokens": 50
        }))
        .expect("translated");
        assert_eq!(chat["max_completion_tokens"], 50);
        let body = upstream_body(&chat, &anthropic, Endpoint::Responses).expect("rewritten");
        assert!(body.get("max_completion_tokens").is_none());
        assert_eq!(body["max_tokens"], 4096);
        let wire = crate::anthropic::openai_body_to_anthropic(&body);
        assert_eq!(wire["max_tokens"], 4096);
        // ... which is the figure the accounting bills.
        let mut ctx = ctx_with_ceiling(&[("max_output_tokens", 50)], 1024);
        ctx.endpoint = Endpoint::Responses;
        assert_eq!(completion_ceiling(&ctx, &anthropic), 4096);
        // The same on the chat surface for a modern SDK's spelling.
        let modern = serde_json::json!({"model": "m", "max_completion_tokens": 50,
                                        "messages": [{"role": "user", "content": "hi"}]});
        let body = upstream_body(&modern, &anthropic, Endpoint::Chat).expect("rewritten");
        assert!(body.get("max_completion_tokens").is_none());
        assert_eq!(
            crate::anthropic::openai_body_to_anthropic(&body)["max_tokens"],
            4096
        );
        // An override in the Responses spelling never meets the translated
        // body: nothing is stripped, the client's ceiling is dispatched and
        // billed.
        let mut responses_spelling = anthropic.clone();
        responses_spelling.parameter_override =
            [("max_output_tokens".to_owned(), serde_json::json!(4096))]
                .into_iter()
                .collect();
        let body =
            upstream_body(&chat, &responses_spelling, Endpoint::Responses).expect("rewritten");
        assert_eq!(body["max_completion_tokens"], 50);
        assert_eq!(
            crate::anthropic::openai_body_to_anthropic(&body)["max_tokens"],
            50
        );
        assert_eq!(completion_ceiling(&ctx, &responses_spelling), 50);
    }

    #[test]
    fn cache_control_is_stripped_only_for_marked_bodies() {
        let plain = serde_json::json!({
            "model": "m",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
            "tools": [{"type": "function", "function": {"name": "f"}}]
        });
        assert!(strip_cache_control(&plain).is_none(), "no marker: no copy");
        let marked = serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "s", "cache_control": {"type": "ephemeral"}},
                {"role": "user", "content": [
                    {"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}
                ]}
            ],
            "tools": [{"type": "function", "function": {"name": "f"},
                       "cache_control": {"type": "ephemeral"}}]
        });
        let stripped = strip_cache_control(&marked).expect("marked body is copied");
        assert!(!has_cache_control(&stripped));
        assert_eq!(stripped["messages"][0]["content"], "s");
        assert_eq!(stripped["messages"][1]["content"][0]["text"], "hi");
        assert_eq!(stripped["tools"][0]["function"]["name"], "f");
        // The shared payload keeps its markers for an Anthropic candidate.
        assert!(has_cache_control(&marked));
    }

    #[test]
    fn request_ids_are_preserved_sanitized_or_generated() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "req-42.A_b".parse().unwrap());
        assert_eq!(request_id(&headers), "req-42.A_b");
        headers.insert("x-request-id", "bad\tid! with spaces".parse().unwrap());
        assert_eq!(request_id(&headers), "badidwithspaces");
        headers.insert("x-request-id", "!!!".parse().unwrap());
        assert_eq!(request_id(&headers).len(), 36); // fresh UUID
        assert_eq!(request_id(&HeaderMap::new()).len(), 36);
        headers.insert("x-request-id", "a".repeat(100).parse().unwrap());
        assert_eq!(request_id(&headers).len(), 64);
    }

    #[test]
    fn metrics_scrape_gate_matches_the_gateway() {
        use einfachllm_core::config::testutil::{model, snapshot_json, target};
        let json = snapshot_json(&format!(
            "{{\"m\": {}}}",
            model(&[target("p", "eu", "")], "")
        ));
        let config = DpConfig::from_json(&json).expect("fixture snapshot");
        // Fixture snapshots predate the fields: not serving, and closed.
        assert!(!config.prometheus_enabled);
        assert!(config.prometheus_require_auth);
        assert_eq!(config.prometheus_token, None);
        let mut config = MetricsGate::from_config(&config);
        let open = HeaderMap::new();
        // A disabled exporter is 404 whatever the gate says — it is not a
        // misconfigured one, and require_auth does not reopen it.
        assert_eq!(
            metrics_auth(&config, &open, "req-1").unwrap_err().status(),
            StatusCode::NOT_FOUND
        );
        config.require_auth = false;
        assert_eq!(
            metrics_auth(&config, &open, "req-1").unwrap_err().status(),
            StatusCode::NOT_FOUND
        );
        config.require_auth = true;
        config.enabled = true;
        // Enabled with no token: fails closed rather than serving openly.
        assert_eq!(
            metrics_auth(&config, &open, "req-1").unwrap_err().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        config.require_auth = false;
        assert!(metrics_auth(&config, &open, "req-1").is_ok());
        config.require_auth = true;
        config.token = Some("scrape-token".to_owned());
        assert_eq!(
            metrics_auth(&config, &open, "req-1").unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert_eq!(
            metrics_auth(&config, &headers, "req-1")
                .unwrap_err()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer scrape-token"),
        );
        assert!(metrics_auth(&config, &headers, "req-1").is_ok());
    }

    #[test]
    fn error_bodies_carry_request_id_and_header() {
        let resp = error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid API key",
            "req-1",
        );
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("x-request-id").unwrap(),
            HeaderValue::from_static("req-1")
        );
    }

    #[test]
    fn success_responses_name_the_routed_target() {
        let cfg = config(None, false);
        let target = &cfg.models["m"].targets[0];
        let resp = passthrough(
            StatusCode::OK,
            "application/json",
            "req-3",
            target,
            None,
            Body::empty(),
        );
        assert_eq!(resp.headers()["x-einfachllm-routed-provider"], "p");
        assert_eq!(resp.headers()["x-einfachllm-routed-model"], "up");
        assert_eq!(resp.headers()["x-request-id"], "req-3");
        assert!(resp.headers().get("server-timing").is_none());
    }

    /// `Server-Timing` is opt-in and names only what was measured: a
    /// request that never dispatched has no upstream wait to report.
    #[test]
    fn server_timing_is_opt_in_and_names_what_was_measured() {
        let value = server_timing_value(
            Some(Duration::from_micros(4_250)),
            Some(Duration::from_millis(312)),
        )
        .expect("measured");
        assert_eq!(value, "gateway;dur=4.2, upstream;dur=312.0");
        let gateway_only = server_timing_value(Some(Duration::from_millis(3)), None);
        assert_eq!(gateway_only.expect("measured"), "gateway;dur=3.0");
        assert!(server_timing_value(None, None).is_none());

        let mut ctx = ctx_with_ceiling(&[], 1024);
        let sent = Instant::now();
        ctx.timeline.upstream_sending(sent);
        ctx.timeline
            .upstream_answered(sent, None, Vec::new(), Some(200));
        assert!(ctx.server_timing().is_none(), "off unless configured");
        ctx.server_timing = true;
        let header = ctx.server_timing().expect("on");
        let header = header.to_str().expect("ascii");
        assert!(header.starts_with("gateway;dur="), "{header}");
        assert!(header.contains(", upstream;dur="), "{header}");
        let cfg = config(None, false);
        let target = &cfg.models["m"].targets[0];
        let resp = passthrough(
            StatusCode::OK,
            "application/json",
            "req-4",
            target,
            ctx.server_timing(),
            Body::empty(),
        );
        assert!(resp.headers()["server-timing"]
            .to_str()
            .unwrap()
            .starts_with("gateway;dur="));
    }

    /// With traces on, the exported spans are the request's: the request
    /// span continues the client's `traceparent`, every phase is its child,
    /// and an upstream attempt's span carries the very id its outbound
    /// `traceparent` named.
    #[test]
    fn exported_spans_follow_the_request_timeline() {
        use einfachllm_core::metering::SpanSink;
        use opentelemetry::trace::SpanKind;
        let client = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut ctx = ctx_with_ceiling(&[], 1024);
        let started = Instant::now();
        ctx.timeline = Timeline::new(started, Some(TraceIds::from_traceparent(Some(client))));
        ctx.timeline.phase("auth", started);
        ctx.timeline.phase("admission", started);
        let cfg = config(None, false);
        let target = &cfg.models["m"].targets[0];
        let sent = Instant::now();
        let failed = ctx.timeline.upstream_sending(sent).expect("traced");
        ctx.timeline.upstream_answered(
            sent,
            Some(failed),
            vec![("provider", "p".to_owned())],
            Some(503),
        );
        let sent = Instant::now();
        let served = ctx.timeline.upstream_sending(sent).expect("traced");
        let outbound = ctx.timeline.traceparent(served).expect("traced");
        ctx.timeline.upstream_answered(
            sent,
            Some(served),
            vec![("provider", "p".to_owned())],
            Some(200),
        );
        let mut event = ctx.event(Some(target), "success", None, false);
        event.latency_ms = 20;

        let (otel, collected) = crate::otel::collecting();
        otel.record(&event);
        let spans = collected.lock().unwrap();
        let request = spans
            .iter()
            .find(|s| s.span_kind == SpanKind::Server)
            .expect("request span");
        assert_eq!(
            format!("{:032x}", request.span_context.trace_id()),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            format!("{:016x}", request.parent_span_id),
            "00f067aa0ba902b7"
        );
        assert!(request.parent_span_is_remote);
        let ids = ctx.timeline.ids().expect("traced");
        assert_eq!(request.span_context.span_id().to_bytes(), ids.span_id);
        assert!(request
            .attributes
            .iter()
            .any(|kv| kv.key.as_str() == "gateway.overhead_ms"));
        let children: Vec<_> = spans
            .iter()
            .filter(|s| s.span_kind != SpanKind::Server)
            .collect();
        let names: Vec<_> = children.iter().map(|s| s.name.as_ref()).collect();
        assert_eq!(names, ["auth", "admission", "upstream", "upstream"]);
        for child in &children {
            assert_eq!(child.parent_span_id, request.span_context.span_id());
            assert!(!child.parent_span_is_remote);
            assert_eq!(
                child.span_context.trace_id(),
                request.span_context.trace_id()
            );
            assert!(child.start_time >= request.start_time);
        }
        assert_eq!(children[2].span_context.span_id().to_bytes(), failed);
        assert!(matches!(
            children[2].status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert_eq!(children[3].span_context.span_id().to_bytes(), served);
        assert_eq!(children[3].span_kind, SpanKind::Client);
        // The traceparent the upstream got names the exported attempt span.
        assert_eq!(
            outbound,
            format!(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-{}-01",
                einfachllm_core::timing::hex(&served)
            )
        );
    }

    /// The usage row's latency split comes off the timeline: the overhead
    /// on every row that dispatched, the upstream wait only on a row that
    /// names the target that answered.
    #[test]
    fn usage_rows_carry_the_latency_split() {
        let mut ctx = ctx_with_ceiling(&[], 1024);
        let cfg = config(None, false);
        let target = &cfg.models["m"].targets[0];
        let undispatched = ctx.event(Some(target), "error", Some(503), false);
        assert_eq!(undispatched.gateway_overhead_ms, None);
        assert_eq!(undispatched.upstream_ttfb_ms, None);
        assert!(undispatched.trace.is_none(), "tracing is off");
        let sent = Instant::now();
        ctx.timeline.upstream_sending(sent);
        ctx.timeline
            .upstream_answered(sent, None, Vec::new(), Some(200));
        let served = ctx.event(Some(target), "success", None, false);
        assert!(served.gateway_overhead_ms.is_some());
        assert!(served.upstream_ttfb_ms.is_some());
        let exhausted = ctx.event(None, "error", Some(503), false);
        assert!(exhausted.gateway_overhead_ms.is_some());
        assert_eq!(exhausted.upstream_ttfb_ms, None);
        let timing = ctx.call_timing(Some(target));
        assert!(timing.gateway_overhead_secs.is_some() && timing.upstream_ttfb_secs.is_some());
        assert_eq!(ctx.call_timing(None).upstream_ttfb_secs, None);
    }

    #[test]
    fn upstream_detail_extraction_is_capped_and_generic_fallback() {
        let openai = br#"{"error": {"message": "  bad   request  ", "code": "x"}}"#;
        assert_eq!(
            upstream_error_detail("fake", openai),
            "upstream error from provider 'fake': bad request"
        );
        let flat = br#"{"message": "nope"}"#;
        assert_eq!(
            upstream_error_detail("fake", flat),
            "upstream error from provider 'fake': nope"
        );
        let azure = br#"{"error": {"code": "401", "message": "Access denied due to invalid subscription key."}}"#;
        assert_eq!(
            upstream_error_detail("azure", azure),
            "upstream error from provider 'azure': Access denied due to invalid subscription key."
        );
        let azure_flat = br#"{"error": {"code": "429", "message": "  Too   many  "}}"#;
        assert_eq!(
            upstream_error_detail("azure", azure_flat),
            "upstream error from provider 'azure': Too many"
        );
        let long = format!("{{\"error\": \"{}\"}}", "x".repeat(400));
        let detail = upstream_error_detail("p", long.as_bytes());
        assert!(detail.starts_with("upstream error from provider 'p': "));
        assert_eq!(
            detail.chars().count(),
            "upstream error from provider 'p': ".chars().count() + 257
        ); // 256 + ellipsis
        assert_eq!(
            upstream_error_detail("p", b"<html>500</html>"),
            "upstream error from provider 'p'"
        );
        assert_eq!(
            upstream_error_detail("p", b"{\"error\": \"   \"}"),
            "upstream error from provider 'p'"
        );
    }

    #[test]
    fn breaker_opens_only_after_the_threshold_and_success_resets() {
        let mut health = Health::default();
        let s = settings(5, 0.0);
        let cooldown = s.cooldown;
        // Five consecutive failures trip the breaker; four do not.
        for _ in 0..4 {
            health.record_failure("p", s);
            assert!(
                acquire(&mut health, "p", None, cooldown),
                "still closed after 4 failures"
            );
            health.release("p", KEY);
        }
        health.record_failure("p", s);
        assert!(
            !acquire(&mut health, "p", None, cooldown),
            "open after the 5th failure"
        );
        // Elapsed cooldown: the next dispatch is the half-open trial, and it
        // re-arms the cooldown so concurrent requests stay out.
        health.breakers.get_mut("p").unwrap().open_until =
            Some(Instant::now() - Duration::from_secs(1));
        assert!(acquire(&mut health, "p", None, cooldown));
        assert!(health.breakers["p"].trial);
        assert!(
            !acquire(&mut health, "p", None, cooldown),
            "re-armed during the trial"
        );
        health.release("p", KEY);
        // A failed trial re-opens; a success closes and resets the count.
        health.record_failure("p", s);
        assert!(!acquire(&mut health, "p", None, cooldown));
        health.breakers.get_mut("p").unwrap().open_until =
            Some(Instant::now() - Duration::from_secs(1));
        assert!(acquire(&mut health, "p", None, cooldown));
        health.record_success("p", s);
        health.release("p", KEY);
        assert!(acquire(&mut health, "p", None, cooldown));
        health.release("p", KEY);
        assert!(health.breakers["p"].open_until.is_none());
        // A success from a dispatch that started before the breaker opened
        // does not cut the cooldown short.
        for _ in 0..5 {
            health.record_failure("p", s);
        }
        assert!(!acquire(&mut health, "p", None, cooldown)); // open
        health.record_success("p", s); // not the trial: ignored
        assert!(!acquire(&mut health, "p", None, cooldown));
        // Threshold 0 disables the breaker entirely.
        let mut off = Health::default();
        for _ in 0..10 {
            off.record_failure("p", settings(0, 0.0));
        }
        assert!(acquire(&mut off, "p", None, cooldown));
    }

    #[test]
    fn one_models_trouble_leaves_the_providers_others_in_rotation() {
        let s = settings(1, 0.0);
        let mut health = Health::default();
        health.park("p|a", Duration::from_secs(10));
        assert!(health.acquire_slot("p", "p|a", None, s.cooldown).is_none());
        assert!(health.acquire_slot("p", "p|b", None, s.cooldown).is_some());
        // A breaker, too; and its trial does not wait for the other model's
        // requests to drain.
        health.record_failure("p|c", s);
        assert!(health.acquire_slot("p", "p|c", None, s.cooldown).is_none());
        health.breakers.get_mut("p|c").unwrap().open_until = Some(Instant::now());
        assert_eq!(health.inflight["p"], 1);
        assert!(health.acquire_slot("p", "p|c", None, s.cooldown).is_some());
        // The concurrency cap counts the provider's models together.
        assert!(health
            .acquire_slot("p", "p|b", Some(2), s.cooldown)
            .is_none());
        // A provider nobody can connect to is out for every model.
        health.record_failure("p", s);
        assert!(health.acquire_slot("p", "p|b", None, s.cooldown).is_none());
    }

    #[test]
    fn error_ratio_trips_a_half_broken_provider() {
        // Every other request fails: the consecutive counter never reaches
        // the threshold, the ratio does (floor: at least `threshold` failures).
        let mut health = Health::default();
        let s = settings(3, 0.5);
        for _ in 0..2 {
            health.record_failure("p", s);
            health.record_success("p", s);
        }
        assert!(!health.is_open("p"), "2 failures: under the evidence floor");
        health.record_failure("p", s);
        // 3 failures / 5 total >= 0.5, and the floor of 3 is met -> open.
        assert!(health.is_open("p"));
        // A successful trial clears the window so one hiccup cannot re-trip.
        health.breakers.get_mut("p").unwrap().open_until =
            Some(Instant::now() - Duration::from_secs(1));
        assert!(acquire(&mut health, "p", None, s.cooldown));
        health.record_success("p", s);
        health.release("p", KEY);
        assert!(health.breakers["p"].window.iter().map(|b| b.1).sum::<f64>() == 0.0);
        // Ratio off: no bookkeeping, no ratio trip.
        let mut plain = Health::default();
        let s = settings(3, 0.0);
        for _ in 0..3 {
            plain.record_failure("q", s);
            plain.record_success("q", s);
        }
        assert!(plain.breakers["q"].window.is_empty());
        assert!(!plain.is_open("q"));
    }

    #[test]
    fn concurrency_caps_fail_fast_and_count_in_flight() {
        let mut health = Health::default();
        let cooldown = Duration::from_secs(30);
        assert!(acquire(&mut health, "p", Some(2), cooldown));
        assert!(acquire(&mut health, "p", Some(2), cooldown));
        assert!(!acquire(&mut health, "p", Some(2), cooldown), "at capacity");
        assert_eq!(health.inflight["p"], 2);
        health.release("p", KEY);
        assert!(acquire(&mut health, "p", Some(2), cooldown));
        assert!(
            acquire(&mut health, "p", None, cooldown),
            "no cap: unbounded"
        );
        health.release("p", KEY);
        health.release("p", KEY);
        health.release("p", KEY);
        assert_eq!(health.inflight["p"], 0);
        health.release("p", KEY);
        assert_eq!(health.inflight["p"], 0, "never negative");
    }

    #[test]
    fn cancelling_a_policy_denied_half_open_slot_preserves_the_trial() {
        let mut health = Health::default();
        let s = settings(1, 0.0);
        health.record_failure("p", s);
        health.breakers.get_mut("p").unwrap().open_until = Some(Instant::now());

        let trial = health.acquire_slot("p", KEY, None, s.cooldown).unwrap();
        assert!(health.breakers["p"].trial);
        health.cancel_acquire("p", KEY, trial);

        assert_eq!(health.inflight["p"], 0);
        assert!(!health.breakers["p"].trial);
        assert!(acquire(&mut health, "p", None, s.cooldown));
    }

    #[test]
    fn a_failed_health_check_skips_the_provider_until_one_passes() {
        let mut health = Health::default();
        let s = settings(5, 0.0);
        health.set_probe_down("p", true);
        assert!(!acquire(&mut health, "p", None, s.cooldown));
        // Independent of the breaker: nothing on the request path can lift
        // it, and a passing check restores the provider without touching
        // whatever breaker state its own traffic earned.
        health.record_success("p", s);
        assert!(!acquire(&mut health, "p", None, s.cooldown));
        health.set_probe_down("p", false);
        assert!(acquire(&mut health, "p", None, s.cooldown));
    }

    #[test]
    fn a_dropped_slot_guard_frees_the_slot_and_hands_back_the_trial() {
        let health = Mutex::new(Health::default());
        let s = settings(1, 0.0);
        let (capped, open) = (capped_target("p", Some(1)), capped_target("p", None));
        let other = capped_target("q", None);
        // A handler future dropped mid-dispatch: the guard goes with it.
        {
            let _slot = SlotGuard::acquire(&health, &capped, s.cooldown).expect("slot");
            assert!(SlotGuard::acquire(&health, &capped, s.cooldown).is_none());
        }
        assert_eq!(health.lock().unwrap().inflight["p"], 0);
        // The same drop during a half-open trial hands the trial back.
        {
            let mut h = health.lock().unwrap();
            h.record_failure("p", s);
            h.breakers.get_mut("p").unwrap().open_until = Some(Instant::now());
        }
        drop(SlotGuard::acquire(&health, &open, s.cooldown).expect("trial"));
        let h = health.lock().unwrap();
        assert_eq!(h.inflight["p"], 0);
        assert!(!h.breakers["p"].trial);
        drop(h);
        assert!(SlotGuard::acquire(&health, &open, s.cooldown).is_some());
        // A handoff leaves the slot to the finalizer.
        SlotGuard::acquire(&health, &other, s.cooldown)
            .expect("slot")
            .handoff();
        assert_eq!(health.lock().unwrap().inflight["q"], 1);
    }

    /// Frames yielded right before a relay fails reach the client. Without
    /// the yield, hyper buffers them, polls the error at once and closes the
    /// connection unflushed — the client gets nothing, not even the head.
    #[tokio::test]
    async fn content_before_a_relay_failure_is_delivered() {
        async fn failing_after_two() -> Response {
            let frames: Vec<Result<Bytes, std::io::Error>> = vec![
                Ok(Bytes::from_static(b"data: one\n\n")),
                Ok(Bytes::from_static(b"data: two\n\n")),
                Err(std::io::Error::other("upstream error")),
            ];
            Body::from_stream(flushed_before_failing(futures_util::stream::iter(frames)))
                .into_response()
        }
        let app = axum::Router::new().route("/", axum::routing::get(failing_after_two));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut resp = reqwest::get(format!("http://{addr}/"))
            .await
            .expect("head delivered");
        let mut got = Vec::new();
        let ended = loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                Ok(None) => break "eof",
                Err(_) => break "error",
            }
        };
        assert_eq!(got, b"data: one\n\ndata: two\n\n");
        // The failure still reaches the client as a broken body, not an EOF.
        assert_eq!(ended, "error");
    }

    #[tokio::test]
    async fn a_backoff_never_sleeps_past_the_deadline() {
        let started = Instant::now();
        continue_or_backoff(0, 3, 100.0, started, Some(Duration::from_millis(20))).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(out_of_time(started, Some(Duration::from_millis(20))));
    }

    #[test]
    fn backoff_delay_is_clamped_for_absurd_attempt_counts() {
        assert!(backoff_delay(1.0, 200) <= MAX_BACKOFF);
        assert!(backoff_delay(1e300, 3) <= MAX_BACKOFF);
        assert!(backoff_delay(0.5, 0) <= Duration::from_millis(500));
    }

    #[test]
    fn half_open_waits_for_pre_breaker_requests_to_drain() {
        let mut health = Health::default();
        let s = settings(1, 0.0);
        assert!(acquire(&mut health, "p", None, s.cooldown));
        health.record_failure("p", s);
        health.breakers.get_mut("p").unwrap().open_until = Some(Instant::now());

        assert!(!acquire(&mut health, "p", None, s.cooldown));
        health.release("p", KEY);
        assert!(acquire(&mut health, "p", None, s.cooldown));
        assert!(health.breakers["p"].trial);
    }

    #[test]
    fn latency_estimate_needs_three_fresh_samples() {
        let mut health = Health::default();
        health.record_latency("p", 2.0);
        health.record_latency("p", 2.0);
        assert_eq!(health.fresh_estimate("p"), None);
        assert_eq!(health.degraded_for("p", Some(1.0)), 0.0);
        health.record_latency("p", 2.0);
        assert_eq!(health.fresh_estimate("p"), Some(2.0));
        assert_eq!(health.degraded_for("p", Some(1.0)), 2.0);
        assert_eq!(health.degraded_for("p", Some(3.0)), 0.0);
        assert_eq!(
            health.degraded_for("p", None),
            0.0,
            "no threshold: never degraded"
        );
        // EWMA with alpha 0.3.
        health.record_latency("p", 12.0);
        assert!((health.fresh_estimate("p").unwrap() - 5.0).abs() < 1e-9);
        // Stale samples are discarded rather than trusted.
        health.latency.get_mut("p").unwrap().updated =
            Some(Instant::now() - Duration::from_secs(61));
        assert_eq!(health.fresh_estimate("p"), None);
        health.record_latency("p", 1.0); // starts over
        assert_eq!(health.latency["p"].samples, 1);
        assert_eq!(health.latency["p"].ewma, 1.0);
    }

    #[test]
    fn parks_are_refused_and_report_remaining() {
        let mut health = Health::default();
        health.park("p", Duration::from_secs(10));
        assert!(!acquire(&mut health, "p", None, Duration::from_secs(30)));
        let remaining = health.parked_remaining("p", KEY).unwrap();
        assert!(remaining <= Duration::from_secs(10) && remaining > Duration::ZERO);
        // A zero-length park parks nothing.
        health.park("q", Duration::ZERO);
        assert!(acquire(&mut health, "q", None, Duration::from_secs(30)));
        assert!(health.parked_remaining("q", KEY).is_none());
    }

    #[test]
    fn a_peer_cooldown_is_adopted_up_to_the_local_ceiling_and_never_panics() {
        let mut health = Health::default();
        // A hostile or foreign value: no `Duration` holds it, and the poll
        // loop must survive reading it.
        health.apply_shared_cooldown("p", f64::INFINITY, 60.0);
        let remaining = health.parked_remaining("p", KEY).unwrap();
        assert!(remaining <= Duration::from_secs(60) && remaining > Duration::from_secs(59));
        // A peer with a larger setting parks no longer than this pod would.
        health.apply_shared_cooldown("q", 3600.0, 30.0);
        assert!(health.parked_remaining("q", KEY).unwrap() <= Duration::from_secs(30));
        // Never shortening: a shorter peer value leaves a longer local park.
        health.park("r", Duration::from_secs(20));
        health.apply_shared_cooldown("r", 5.0, 60.0);
        assert!(health.parked_remaining("r", KEY).unwrap() > Duration::from_secs(19));
        // NaN parks nothing.
        health.apply_shared_cooldown("s", f64::NAN, 60.0);
        assert!(health.parked_remaining("s", KEY).is_none());
    }

    #[test]
    fn the_error_ratio_window_forgets_failures_older_than_the_window() {
        // Two failures, then the clock moves past the window: the third
        // failure stands alone under the evidence floor. Moved only 59 s,
        // all three are inside the window and the ratio trips.
        let s = settings(3, 0.5);
        for (shift, open) in [(61u64, false), (59, true)] {
            let mut health = Health {
                started: Instant::now() - Duration::from_secs(120),
                ..Health::default()
            };
            health.record_failure("p", s);
            health.record_failure("p", s);
            health.record_success("p", s);
            health.started -= Duration::from_secs(shift);
            health.record_failure("p", s);
            assert_eq!(health.is_open("p"), open, "shift {shift}");
        }
    }

    #[test]
    fn a_deadline_cut_off_hands_the_half_open_trial_back() {
        let health = Mutex::new(Health::default());
        let s = settings(1, 0.0);
        health.lock().unwrap().record_failure("p", s);
        health
            .lock()
            .unwrap()
            .breakers
            .get_mut("p")
            .unwrap()
            .open_until = Some(Instant::now() - Duration::from_secs(1));
        let slot =
            SlotGuard::acquire(&health, &capped_target("p", None), s.cooldown).expect("the trial");
        // The attempt never got its provider timeout: nothing learned.
        settle_slot(
            slot,
            &Attempt::Transient {
                status: 504,
                detail: String::new(),
            },
        );
        let mut guard = health.lock().unwrap();
        assert!(!guard.breakers["p"].trial);
        assert!(
            acquire(&mut guard, "p", None, s.cooldown),
            "the next request gets the trial"
        );
    }

    #[test]
    fn backoff_grows_exponentially_and_jitter_stays_within_half() {
        for attempt in 0..4u32 {
            for _ in 0..20 {
                let delay = backoff_delay(1.0, attempt).as_secs_f64();
                let full = 2f64.powi(attempt as i32);
                assert!(delay >= full / 2.0 - f64::EPSILON, "{delay} vs {full}");
                assert!(delay <= full + f64::EPSILON, "{delay} vs {full}");
            }
        }
    }

    #[test]
    fn park_ceiling_clamps_hostile_retry_after() {
        let hint = parse_retry_after("300").unwrap();
        assert_eq!(hint.min(Duration::from_secs(60)), Duration::from_secs(60));
        assert_eq!(parse_retry_after("5"), Some(Duration::from_secs(5)));
        assert_eq!(parse_retry_after("bogus"), None);
    }

    #[test]
    fn region_gate_reads_the_org_list_or_the_live_default() {
        use einfachllm_core::region::{RegionCeiling, RegionSet};
        let cfg = config(None, false);
        let open = cfg.open_region_set();
        assert_eq!(open, RegionSet::all());
        let mut p = principal();
        // Unset open_regions opens every openable region (local + all continents).
        assert!(region_eligible(&p, open, "eu"));
        assert!(region_eligible(&p, open, "local"));
        assert!(region_eligible(&p, open, "asia"));
        assert!(region_eligible(&p, open, "north_america"));
        // A narrowed deployment default restricts every org that follows it.
        let eu_only = RegionSet::parse(&["local", "eu"]).unwrap();
        assert!(region_eligible(&p, eu_only, "eu"));
        assert!(!region_eligible(&p, eu_only, "north_america"));
        // An org's own list replaces the default, in both directions.
        p.regions = RegionCeiling::own(RegionSet::parse(&["asia"]).unwrap());
        assert!(region_eligible(&p, eu_only, "asia"));
        assert!(!region_eligible(&p, eu_only, "eu"));
        // `unassigned` (the old `other`) opens for nobody.
        p.regions = RegionCeiling::own(RegionSet::all());
        assert!(!region_eligible(&p, open, "unassigned"));
        assert!(!region_eligible(&p, open, "other"));
    }

    #[test]
    fn team_entitlements_expand_access_groups() {
        let mut cfg = config(None, false);
        cfg.access_group_members
            .insert("eu-group".to_owned(), vec!["grouped-model".to_owned()]);
        let mut p = principal();
        assert!(team_entitlement(&p, &cfg, "m"));
        p.team_allowed_models = vec!["m".into(), "eu-group".into()];
        assert!(team_entitlement(&p, &cfg, "m"));
        // A group entry grants its members, not its own name.
        assert!(team_entitlement(&p, &cfg, "grouped-model"));
        assert!(!team_entitlement(&p, &cfg, "eu-group"));
        assert!(!team_entitlement(&p, &cfg, "other"));
        // A configured access group SHADOWING a model name: the entry is
        // replaced by the group's members, so the same-named model is not
        // granted by it.
        let mut shadowed = cfg.clone();
        shadowed.access_groups = vec!["m".to_owned()];
        shadowed
            .access_group_members
            .insert("m".to_owned(), vec!["grouped-model".to_owned()]);
        assert!(!team_entitlement(&p, &shadowed, "m"));
        // A dangling entry grants nothing.
        p.team_allowed_models = vec!["gone".into()];
        assert!(!team_entitlement(&p, &cfg, "m"));
    }

    /// Stage C: within a chain-only agent's chain, the team of every key
    /// before it must be entitled to the model too.
    #[test]
    fn a_key_before_the_agent_on_its_chain_narrows_the_team_entitlement() {
        let cfg = config(None, false);
        let mut p = principal();
        let mut ancestor = principal();
        ancestor.team_allowed_models = vec!["m".into()];
        p.chain_ancestors = vec![std::sync::Arc::new(ancestor)];
        assert!(team_entitlement(&p, &cfg, "m"));
        assert!(!team_entitlement(&p, &cfg, "other"), "the ancestor's team");
    }

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).expect("name"),
                HeaderValue::from_str(value).expect("value"),
            );
        }
        headers
    }

    #[test]
    fn agent_is_inferred_from_known_products_and_codex_originator() {
        let claude = headers_with(&[("user-agent", "claude-cli/2.1.0 (external, cli)")]);
        assert_eq!(infer_agent(&claude).as_deref(), Some("claude-cli"));
        let codex = headers_with(&[
            ("user-agent", "codex_cli_rs/0.40.0 (Linux)"),
            ("originator", "codex_cli_rs"),
        ]);
        assert_eq!(infer_agent(&codex).as_deref(), Some("codex_cli_rs"));
        // The User-Agent alone also names Codex — the originator header must
        // not be the only path to the tag.
        let codex_ua = headers_with(&[("user-agent", "codex_cli_rs/0.40.0 (Linux)")]);
        assert_eq!(infer_agent(&codex_ua).as_deref(), Some("codex_cli_rs"));
        // DeepSeek Harness names itself in its User-Agent, with the repo URL
        // as the comment; only the first product token counts.
        let dsh = headers_with(&[(
            "user-agent",
            "deepseek-harness/0.2.2-rc.1 (+https://github.com/deepseek-ai/deepseek-harness)",
        )]);
        assert_eq!(infer_agent(&dsh).as_deref(), Some("deepseek-harness"));
        // Kilo Code sends two User-Agent shapes: the installation UA on
        // Anthropic targets and its DEFAULT_HEADERS override elsewhere —
        // both aggregate under one agent tag.
        let kilo_installation = headers_with(&[("user-agent", "kilo/latest/4.0.0/cli")]);
        assert_eq!(
            infer_agent(&kilo_installation).as_deref(),
            Some("kilo-code")
        );
        let kilo_default = headers_with(&[("user-agent", "Kilo-Code/4.0.0")]);
        assert_eq!(infer_agent(&kilo_default).as_deref(), Some("kilo-code"));
        // OpenCode (and Kilo Code's OpenCode fork) likewise, in both shapes.
        let opencode_channel = headers_with(&[("user-agent", "opencode/latest/1.0.0/cli")]);
        assert_eq!(infer_agent(&opencode_channel).as_deref(), Some("opencode"));
        let opencode_plain = headers_with(&[("user-agent", "opencode/1.0.0")]);
        assert_eq!(infer_agent(&opencode_plain).as_deref(), Some("opencode"));
        // Case-insensitive on the product, but only a known agent: a
        // generic client stays untagged.
        let cline = headers_with(&[("user-agent", "Cline/3.0")]);
        assert_eq!(infer_agent(&cline).as_deref(), Some("cline"));
        // Gemini CLI: `GeminiCLI/<version>/<model> (…)`, or
        // `GeminiCLI-<client>/…` from an embedding surface.
        let gemini = headers_with(&[(
            "user-agent",
            "GeminiCLI/0.73.0/gemini-2.5-pro (linux; x64; terminal)",
        )]);
        assert_eq!(infer_agent(&gemini).as_deref(), Some("gemini-cli"));
        let gemini_client =
            headers_with(&[("user-agent", "GeminiCLI-a2a-server/0.73.0/m (linux)")]);
        assert_eq!(infer_agent(&gemini_client).as_deref(), Some("gemini-cli"));
        let curl = headers_with(&[("user-agent", "curl/8.4.0")]);
        assert_eq!(infer_agent(&curl), None);
        assert_eq!(infer_agent(&HeaderMap::new()), None);
        // An empty originator is not a name.
        let blank = headers_with(&[("originator", "  ")]);
        assert_eq!(infer_agent(&blank), None);
    }

    #[test]
    fn the_messages_audit_prompt_keeps_no_thinking() {
        let payload = serde_json::json!({"system": "be brief", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "private", "signature": "s"},
                {"type": "redacted_thinking", "data": "xx"},
                {"type": "text", "text": "hello"}
            ]}
        ]});
        let prompt = audit_prompt(&payload, Endpoint::Messages).expect("retained");
        assert!(
            !prompt.contains("private") && !prompt.contains("thinking"),
            "{prompt}"
        );
        assert!(prompt.contains("hello"), "{prompt}");
        // The system prompt was sent upstream too: retained as the leading
        // system message, the shape the chat translation used to give it.
        assert!(
            prompt.starts_with(r#"[{"role": "system", "content": "be brief"}"#),
            "{prompt}"
        );
        // The chat surface keeps its messages as sent.
        let chat = audit_prompt(&payload, Endpoint::Chat).expect("retained");
        assert!(chat.contains("private"));
    }

    #[test]
    fn a_gateway_call_is_tagged_like_a_v1_request_and_joins_the_clients_trace() {
        let cfg = config(None, false);
        let client = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let h = headers_with(&[
            ("x-session-id", "ses_run"),
            ("originator", "codex"),
            ("traceparent", client),
        ]);
        let meta = CallMeta::build(true, &h, &cfg, Instant::now(), Some("ctx-1"));
        // The inferred session header outranks the protocol's own context id.
        assert_eq!(meta.session_id.as_deref(), Some("ses_run"));
        assert_eq!(meta.agent.as_deref(), Some("codex"));
        let ids = meta.timeline.ids().expect("traced");
        assert_eq!(
            einfachllm_core::timing::hex(&ids.trace_id),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(
            einfachllm_core::timing::hex(&ids.parent_span_id.unwrap()),
            "00f067aa0ba902b7"
        );
    }

    #[test]
    fn an_a2a_context_id_names_the_session_only_when_no_header_does() {
        let cfg = config(None, false);
        let none = headers_with(&[]);
        let meta = CallMeta::build(false, &none, &cfg, Instant::now(), Some("ctx-1"));
        assert_eq!(meta.session_id.as_deref(), Some("ctx-1"));
        assert!(meta.timeline.ids().is_none(), "no ids while traces are off");
        let blank = CallMeta::build(false, &none, &cfg, Instant::now(), Some("  "));
        assert_eq!(blank.session_id, None, "a blank context is not a tag");
        let long = "x".repeat(HEADER_TAG_MAX_CHARS + 50);
        let capped = CallMeta::build(false, &none, &cfg, Instant::now(), Some(&long));
        assert_eq!(
            capped.session_id.unwrap().chars().count(),
            HEADER_TAG_MAX_CHARS
        );
    }

    #[test]
    fn session_is_inferred_from_agent_headers_metadata_or_body() {
        let codex = headers_with(&[("session_id", "abc-123")]);
        assert_eq!(
            infer_session(&codex, &serde_json::json!({})).as_deref(),
            Some("abc-123")
        );
        // Every coding-agent session header the gateway knows, each on its
        // own, must resolve.
        for (header, value) in [
            ("x-session-id", "ses_opencode"),
            ("x-session-affinity", "ses_affinity"),
            ("x-kilo-session", "ses_kilo"),
            ("x-opencode-session", "ses_opencode_go"),
            ("x-deepseek-harness-session-id", "ses_dsh"),
        ] {
            let headers = headers_with(&[(header, value)]);
            assert_eq!(
                infer_session(&headers, &serde_json::json!({})).as_deref(),
                Some(value),
                "{header} should be an inferred session"
            );
        }
        let claude = serde_json::json!({"metadata": {"user_id":
            "user_9f_account_11111111-2222-3333-4444-555555555555_session_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}});
        assert_eq!(
            infer_session(&HeaderMap::new(), &claude).as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        // Newer Claude Code sends `user_id` as a JSON object in a string.
        let claude_json = |user_id: serde_json::Value| {
            serde_json::json!({
                "metadata": {"user_id": user_id.to_string()},
                "prompt_cache_key": "ses_from_body"
            })
        };
        assert_eq!(
            infer_session(
                &HeaderMap::new(),
                &claude_json(serde_json::json!({
                    "device_id": "9f",
                    "account_uuid": "",
                    "session_id": "312d8073-e21b-4867-9b75-9287787400ba",
                    "cc_entrypoint": "cli"
                }))
            )
            .as_deref(),
            Some("312d8073-e21b-4867-9b75-9287787400ba")
        );
        // An object without a usable session id is no session, whatever its
        // other fields contain: the body fallback applies.
        for user_id in [
            serde_json::json!({"device_id": "session_9f"}),
            serde_json::json!({"session_id": " "}),
            serde_json::json!({"session_id": 42}),
        ] {
            assert_eq!(
                infer_session(&HeaderMap::new(), &claude_json(user_id)).as_deref(),
                Some("ses_from_body")
            );
        }
        // Last resort: the `prompt_cache_key` some clients put on chat and
        // responses bodies, read only when no header and no Claude metadata
        // offered a session.
        let cache_key = serde_json::json!({"prompt_cache_key": "ses_from_body"});
        assert_eq!(
            infer_session(&HeaderMap::new(), &cache_key).as_deref(),
            Some("ses_from_body")
        );
        // The `/v1/responses` body carries the same top-level field — the
        // fallback is shape-agnostic, and this pins the responses shape too.
        let responses = serde_json::json!({
            "model": "m",
            "input": [{"role": "user", "content": "hi"}],
            "prompt_cache_key": "ses_from_responses"
        });
        assert_eq!(
            infer_session(&HeaderMap::new(), &responses).as_deref(),
            Some("ses_from_responses")
        );
        assert_eq!(
            infer_session(
                &HeaderMap::new(),
                &serde_json::json!({
                    "prompt_cache_key": "ses_from_body",
                    "metadata": {"user_id": "user_x_account_y_session_ses_from_metadata"}
                })
            )
            .as_deref(),
            Some("ses_from_metadata"),
            "Claude metadata wins over the body fallback"
        );
        let header_and_body = headers_with(&[("x-session-id", "ses_from_header")]);
        assert_eq!(
            infer_session(&header_and_body, &cache_key).as_deref(),
            Some("ses_from_header"),
            "a session header wins over the body fallback"
        );
        // Blank and non-string body values are not a session.
        assert_eq!(
            infer_session(
                &HeaderMap::new(),
                &serde_json::json!({"prompt_cache_key": "   "})
            ),
            None
        );
        assert_eq!(
            infer_session(
                &HeaderMap::new(),
                &serde_json::json!({"prompt_cache_key": 42})
            ),
            None
        );
        // The body fallback is capped like a header tag.
        let long = "s".repeat(300);
        assert_eq!(
            infer_session(
                &HeaderMap::new(),
                &serde_json::json!({"prompt_cache_key": long})
            )
            .expect("capped")
            .chars()
            .count(),
            HEADER_TAG_MAX_CHARS
        );
        // The session goes upstream only to opencode.ai, falling back to the
        // request id; other hosts (and lookalikes) get nothing.
        let go = "https://opencode.ai/zen/go/v1";
        assert_eq!(
            opencode_session_header(go, Some("ses_1"), "req").as_deref(),
            Some("ses_1")
        );
        assert_eq!(
            opencode_session_header(go, None, "req").as_deref(),
            Some("req")
        );
        assert_eq!(
            opencode_session_header(go, Some("  "), "req").as_deref(),
            Some("req")
        );
        for other in [
            "https://api.openai.com/v1",
            "https://evilopencode.ai/v1",
            "https://opencode.ai.evil.com/v1",
            "not a url",
        ] {
            assert_eq!(opencode_session_header(other, Some("ses_1"), "req"), None);
        }
        // A blank session header is not a session.
        for header in ["session_id", "x-session-id", "x-kilo-session"] {
            let blank = headers_with(&[(header, "   ")]);
            assert_eq!(infer_session(&blank, &serde_json::json!({})), None);
        }
        // Neither a header nor a session marker in the body: nothing — and a
        // user id without a session marker is not a session.
        let plain = serde_json::json!({"metadata": {"user_id": "alice"}});
        assert_eq!(infer_session(&HeaderMap::new(), &plain), None);
        assert_eq!(
            infer_session(&HeaderMap::new(), &serde_json::json!({})),
            None
        );
        // The declared precedence is deterministic: Codex's `session_id`
        // before OpenCode's `x-session-id`, and any header before the body.
        let both = headers_with(&[("session_id", "codex"), ("x-session-id", "opencode")]);
        assert_eq!(infer_session(&both, &claude).as_deref(), Some("codex"));
        // A header wins over the body when both are present.
        assert_eq!(infer_session(&codex, &claude).as_deref(), Some("abc-123"));
    }

    #[test]
    fn responses_tap_detects_in_band_failures() {
        let mut tap = ResponsesTap::default();
        // Learn the model first so the cheap prefilter is active.
        tap.feed(b"data: {\"type\":\"response.created\",\"response\":{\"model\":\"m\"}}\n\n");
        assert_eq!(tap.model.as_deref(), Some("m"));
        tap.feed(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n");
        assert!(!tap.failed);
        tap.feed(b"data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\"}}\n\n");
        assert!(tap.failed);

        let mut error = ResponsesTap::default();
        error.feed(b"data: {\"type\":\"response.created\",\"response\":{\"model\":\"m\"}}\n\n");
        error.feed(
            b"data: {\"type\":\"error\",\"code\":\"upstream_error\",\"message\":\"boom\"}\n\n",
        );
        assert!(error.failed);
    }
}
