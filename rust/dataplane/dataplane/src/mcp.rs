//! The MCP gateway.
//!
//! One authenticated endpoint fronting every configured upstream MCP server.
//! `POST /mcp` speaks JSON-RPC over the Streamable HTTP transport to the
//! client and acts as an MCP *client* to each upstream: authenticate the
//! caller's key, authorize the target server and tool, route, audit — tool
//! names only, never arguments or results.
//!
//! Three properties carry the weight.
//!
//! **The caller's key never reaches an upstream.** Upstream sessions belong
//! to this gateway and are handshaken with its own configured credential, so
//! a tenant cannot borrow another's authorization by naming its server. The
//! credential travels in the snapshot; a delegated (`authorization_code`)
//! one is read from Postgres, because refresh tokens rotate on use and a
//! static file cannot hold them.
//!
//! **A denial is indistinguishable from an unknown tool.** A server outside
//! the key's reach, a tool outside the server's `allowed_tools`, and a tool
//! outside the key's patterns all answer the same "unknown tool" error, so
//! the configured fleet is not probeable by a caller who cannot use it. Each
//! is still audited, since each is a policy decision.
//!
//! **A list is fail-safe, a call is not.** `tools/list` scatters across the
//! key's servers and skips an upstream that is down, so one broken server
//! yields a partial list rather than an error; a `tools/call` names exactly
//! one server, so its failure is the caller's answer.
//!
//! Sessionless toward the client: this gateway issues no `Mcp-Session-Id`,
//! so every POST is self-contained and any pod can serve any client.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::auth::Principal;
use einfachllm_core::config::snapshot::{McpOAuth, McpServer};
use einfachllm_core::config::DpConfig;
use einfachllm_core::mcp_catalog::{Catalog, Observed, ToolStatus};
use einfachllm_core::region::RegionSet;
use einfachllm_core::skills;
use einfachllm_core::tool_outcomes::ToolOutcome;
use futures_util::StreamExt as _;
use tokio::io::AsyncBufReadExt as _;

use serde_json::{json, Value};

use crate::mcp_modern::{self as modern, Modern};
use crate::proxy::{self, AppState};

/// Namespace separator between server id and tool name. Server ids carry no
/// `_` (the config schema enforces it), so splitting on the first `__` is
/// unambiguous and the namespaced name stays a valid LLM-API tool name.
const SEP: &str = "__";

/// The handshake-based MCP revision this gateway speaks, client- and
/// upstream-side, next to the one in [`modern`], which has no handshake.
/// Only this one: 2025-03-26 obliges a server to accept JSON-RPC batches,
/// which this gateway refuses, so echoing it would promise a transport it
/// does not provide. A client asking for it is answered with this revision
/// and decides for itself, as the handshake intends.
const PROTOCOL_VERSION: &str = "2025-06-18";
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 1] = ["2025-06-18"];

// JSON-RPC 2.0 codes, plus the two implementation-defined denials that mirror
// the `/v1` 429s.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const BUDGET_ERROR: i64 = -32000;
const RATE_LIMIT_ERROR: i64 = -32001;
/// An argument-policy denial: pre-dispatch, so nothing was spent, and named
/// like the other implementation-defined refusals so a client can tell a
/// policy denial from a malformed call.
const ARG_POLICY_ERROR: i64 = -32002;
/// A guardrail of the key's team blocked the call's arguments (or, in a
/// later phase, its result): in-band, like the argument policy.
const GUARDRAIL_ERROR: i64 = -32003;
/// A skill-policy or skill-registry refusal from the `EinfachLLM-Skill`
/// header: pre-dispatch, like the argument and guardrail refusals.
const SKILL_ERROR: i64 = -32004;

/// How long an upstream may take to say whether it speaks the newer revision
/// before it is taken for one that does not.
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on paginated list pages fetched per upstream.
const MAX_LIST_PAGES: usize = 16;
/// Lists fan out to the key's servers concurrently, at most this many at a
/// time: a large registry must not turn one `tools/list` into a connection
/// storm.
const FETCH_CONCURRENCY: usize = 8;
/// And at most this many across every list on the pod at once: the
/// per-request bound alone would still let N callers open 8N connections.
static LIST_FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

/// Refresh an OAuth token this many seconds before it lapses, so a request
/// never rides a token that is about to expire mid-flight.
const TOKEN_REFRESH_MARGIN: f64 = 60.0;

/// Fallback lifetime when a token response omits `expires_in`.
const DEFAULT_TOKEN_TTL: f64 = 3600.0;

/// `GET /mcp` plumbing. Keep-alive comments stop proxies reaping an idle
/// client stream; the retry pause paces reconnects to an upstream whose
/// notification stream ended; the queue bound drops notifications to a
/// stalled client rather than buffering without limit — they are advisory,
/// and the client re-lists on its next need anyway.
const STREAM_KEEPALIVE_SECONDS: f64 = 15.0;
const LISTENER_RETRY_SECONDS: f64 = 5.0;
const CLIENT_QUEUE_MAX: usize = 64;
/// How often a listener holding an idle upstream stream checks whether any
/// client still needs it, so the last disconnect ends the upstream hold.
const AUDIENCE_CHECK_SECONDS: f64 = 5.0;

/// After a failed token mint, how long every call to that server is refused
/// before the token endpoint is tried again: a wrong client secret must not
/// turn every `tools/list` into a request to a third-party IdP.
const MINT_BACKOFF_SECONDS: f64 = 10.0;

/// How long the per-user cache may remember "this user has no connected
/// token", so a key without one does not query the token store on every
/// call. A connect clears the entry on the connecting pod at once; the
/// peers converge here or via the 401 path, like the deployment cache.
const USER_TOKEN_NEG_TTL: f64 = 30.0;

/// The upstream notifications the stream fans out. Everything request-scoped
/// (progress, logging) rides the POST response stream instead.
const FORWARDED_NOTIFICATIONS: [&str; 3] = [
    "notifications/tools/list_changed",
    "notifications/resources/list_changed",
    "notifications/prompts/list_changed",
];

/// A live gateway→upstream session: the config snapshot it was negotiated
/// under, plus the negotiated state.
#[derive(Clone)]
pub struct Upstream {
    server: McpServer,
    /// The identity this session was negotiated under
    /// (`identity_key`): the fault paths remove by key, not by server id.
    key: String,
    session_id: Option<String>,
    protocol_version: String,
}

impl Upstream {
    /// Whether requests carry their own version instead of riding a session.
    fn modern(&self) -> bool {
        self.protocol_version == modern::VERSION
    }
}

/// The arguments one server wants mirrored into headers, by bare tool name,
/// under the config they were listed with.
pub struct ParamHeaders {
    server: McpServer,
    tools: HashMap<String, Vec<modern::ParamHeader>>,
}

/// A cached upstream access token. `auth` is the config snapshot it was
/// minted against, so a hot reload invalidates it on the next use — the same
/// discipline as the session and tools caches.
pub struct Token {
    value: String,
    auth: McpOAuth,
    /// The server it was obtained for: a moved one never gets it.
    base_url: String,
    expires_at: Instant,
}

impl Token {
    fn fresh(&self, server: &McpServer, auth: &McpOAuth) -> bool {
        &self.auth == auth && self.base_url == server.base_url && Instant::now() < self.expires_at
    }
}

/// One `(server id, user id)` cache entry: the user's token, or `None` —
/// a negative entry for a user who has not connected — plus when it was
/// read (the negative entry's TTL).
pub type UserTokenEntry = (Option<Token>, Instant);

/// One upstream's already-namespaced `tools/list`, cached per pod. The
/// catalog revision it was filtered under rides along: a status change
/// invalidates the entry even while the config and the TTL hold.
pub struct ToolsEntry {
    server: McpServer,
    tools: Vec<Value>,
    at: Instant,
    catalog_revision: i64,
}

/// One discovery observation: the names and fingerprints a `tools/list`
/// cache refill fetched, with the server's catalog policy. Sent over a
/// bounded channel to the catalog writer, and a full channel drops and counts,
/// like every sink. The one observation the request path does wait for is a
/// definition the catalog has not recorded on an `on_tool_change: pending`
/// server (`list_tools`): serving it first would show the agent exactly the
/// change an admin asked to review.
pub struct CatalogDiscovery {
    pub server_id: String,
    pub new_tools: String,
    pub on_tool_change: String,
    pub tools: Vec<Observed>,
}

/// The catalog writer's channel bound: discovery is advisory (the next
/// refill re-observes), so a stalled writer drops observations rather than
/// buffering without limit.
pub(crate) const CATALOG_QUEUE_MAX: usize = 64;

/// Record one observation in its own transaction: an automatic demotion is
/// audited, and a status change reloads the serving catalog (and tells the
/// peers). When this returns `Ok`, this pod's snapshot reflects it.
async fn apply_discovery(
    state: &Arc<AppState>,
    discovery: &CatalogDiscovery,
) -> Result<(), sqlx::Error> {
    let mut tx = einfachllm_core::dbx::begin(&state.db).await?;
    let changes = match einfachllm_core::mcp_catalog::observe_in(
        &mut tx,
        &discovery.server_id,
        &discovery.new_tools,
        &discovery.on_tool_change,
        &discovery.tools,
        chrono::Utc::now(),
    )
    .await
    {
        Ok(changes) => changes,
        Err(err) => {
            tx.rollback().await;
            return Err(err);
        }
    };
    tx.commit().await?;
    for change in &changes {
        // The automatic demotion of an approved tool whose fingerprint
        // changed is a policy decision: audited like an admin's, with the
        // discovery actor.
        if change.auto && change.from == Some(ToolStatus::Approved) {
            state.audit.record(einfachllm_core::audit::AuditEvent {
                status: "success",
                actor: einfachllm_core::mcp_catalog::DISCOVERY_ACTOR.to_owned(),
                action: "mcp.tool.pending".to_owned(),
                target: format!("{}{SEP}{}", discovery.server_id, change.name),
                request_id: String::new(),
                team_id: None,
                client_ip: None,
                detail: None,
            });
        }
    }
    if changes
        .iter()
        .any(|c| c.from.is_some() && c.from != Some(c.to))
    {
        // A status transition bumped the revision: swap this pod's catalog
        // snapshot and notify the peers, like a policy activation does.
        crate::reload::reload_from_database(state, true, false).await;
    }
    // The recorded definitions moved even when no status did, and the
    // revision does not say so: refresh the local snapshot and its gauge
    // without a cluster-wide reload.
    let stale = {
        let catalog = state.mcp_catalog.read().expect("mcp catalog lock");
        discovery
            .tools
            .iter()
            .any(|t| !catalog.confirms(&discovery.server_id, t))
    };
    if stale {
        crate::reload::refresh_catalog(state).await;
    }
    Ok(())
}

/// Spawn the background catalog writer over the queued observations.
pub fn spawn_catalog_writer(
    state: Arc<AppState>,
    mut rx: tokio::sync::mpsc::Receiver<CatalogDiscovery>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(discovery) = rx.recv().await {
            if let Err(err) = apply_discovery(&state, &discovery).await {
                eprintln!("mcp catalog write failed: {err}");
            }
        }
    })
}

/// What one refill showed, for the catalog.
fn discovery(server: &McpServer, tools: &[Value]) -> CatalogDiscovery {
    let prefix = format!("{}{SEP}", server.id);
    CatalogDiscovery {
        server_id: server.id.clone(),
        new_tools: server.new_tools.clone(),
        on_tool_change: server.on_tool_change.clone(),
        tools: tools
            .iter()
            .filter_map(|tool| {
                let bare = tool.get("name")?.as_str()?.strip_prefix(&prefix)?;
                Some(Observed::of(bare, tool))
            })
            .collect(),
    }
}

/// Queue one refill's observation for the catalog writer. A full channel
/// drops and counts, like every sink; the next refill re-observes.
fn queue_discovery(state: &AppState, message: CatalogDiscovery) {
    if message.tools.is_empty() {
        return;
    }
    let depth = (state.mcp_catalog_tx.max_capacity() - state.mcp_catalog_tx.capacity()) as i64;
    if state.mcp_catalog_tx.try_send(message).is_err() {
        let dropped = state
            .mcp_catalog_dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        state
            .metrics
            .set_sink_stats(einfachllm_core::metrics::SINK_MCP_CATALOG, depth, dropped);
    } else {
        let dropped = state
            .mcp_catalog_dropped
            .load(std::sync::atomic::Ordering::Relaxed);
        state
            .metrics
            .set_sink_stats(einfachllm_core::metrics::SINK_MCP_CATALOG, depth, dropped);
    }
}

/// The catalog gate: a tool is visible and callable when it is approved, or
/// when the server defaults to `allow` and the name is not persisted yet
/// (the discovery write is asynchronous). On a `pending` server an unknown
/// name fails closed — the discovery write will catch up.
fn catalog_visible(server: &McpServer, catalog: &Catalog, bare: &str) -> bool {
    match catalog.status(&server.id, bare) {
        Some(ToolStatus::Approved) => true,
        Some(_) => false,
        None => server.new_tools != "pending",
    }
}

/// The `_meta` key a high-risk tool's results carry.
const RISK_META_KEY: &str = "einfachllm/risk";

/// A tool an admin marked high risk is listed as destructive: MCP's
/// `destructiveHint` (meaningful only when `readOnlyHint` is false, so that
/// is forced too, whatever the upstream claimed). Runtimes that read tool
/// annotations ask before calling it. A hint, never an enforcement.
fn annotate_high_risk(tool: &mut Value) {
    let Some(tool) = tool.as_object_mut() else {
        return;
    };
    let annotations = tool
        .entry("annotations")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !annotations.is_object() {
        *annotations = Value::Object(serde_json::Map::new());
    }
    annotations["destructiveHint"] = Value::Bool(true);
    annotations["readOnlyHint"] = Value::Bool(false);
}

/// A high-risk tool's result carries `_meta["einfachllm/risk"] = "high"`,
/// next to whatever `_meta` the upstream sent, so the agent that called it
/// holds the hint with the answer too.
fn mark_high_risk(result: &mut Value) {
    let Some(result) = result.as_object_mut() else {
        return;
    };
    let meta = result
        .entry("_meta")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !meta.is_object() {
        *meta = Value::Object(serde_json::Map::new());
    }
    meta[RISK_META_KEY] = Value::String("high".to_owned());
}

/// What can go wrong talking to an upstream. The two HTTP faults are
/// remediable and each buys the shared single retry; an in-band `Rpc` error
/// is the upstream's answer and is relayed verbatim, never retried.
pub(crate) enum UpErr {
    Transport(String),
    Rpc {
        code: i64,
        message: String,
    },
    /// The client lacks a capability the call needs: the JSON-RPC `data`
    /// names it, and is the one `data` the client gets to see.
    MissingCapability {
        message: String,
        data: Value,
    },
    /// The upstream wants arguments in headers this gateway did not send.
    HeaderMismatch(String),
    Http401,
    Http404,
}

impl UpErr {
    fn message(&self, server_id: &str) -> String {
        match self {
            UpErr::Transport(detail) => format!("upstream MCP server {server_id}: {detail}"),
            UpErr::Rpc { message, .. } | UpErr::MissingCapability { message, .. } => {
                message.clone()
            }
            UpErr::HeaderMismatch(detail) => {
                format!("upstream MCP server {server_id} refused the request headers: {detail}")
            }
            UpErr::Http401 => format!("upstream MCP server {server_id} returned HTTP 401"),
            UpErr::Http404 => format!("upstream MCP server {server_id} returned HTTP 404"),
        }
    }
}

/// An upstream reply: parsed JSON, or a still-open SSE body plus the id this
/// gateway sent (the terminal message carries it).
enum Outcome {
    Json(Value),
    /// The open body, the id this gateway sent, and the session it rides on
    /// (a request the upstream makes mid-stream is refused on that session).
    Stream(
        Box<reqwest::Response>,
        String,
        Box<Upstream>,
        Option<String>,
    ),
}

fn rpc_result(id: Value, result: Value) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

/// JSON-RPC failures ride in-band over HTTP 200; status codes are reserved
/// for transport concerns (auth, the gateway being off, an oversized body).
fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Response {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": error})).into_response()
}

/// The same failure as a value, for a relay that has to carry it inside an
/// SSE event rather than as the HTTP body.
fn rpc_error_value(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// `fnmatch.fnmatchcase`, shared with the argument policy's tool selector.
use einfachllm_core::fnmatch::fnmatch;

/// Per-key tool gate: fnmatch patterns over the namespaced `server__tool`.
/// An empty list is no restriction. The inputs are the authenticated key row
/// only, never anything the client sent.
/// Within a chain-only agent's chain the key of every hop before it must
/// allow the tool too (Stage C, C4).
fn tool_allowed(p: &Principal, namespaced: &str) -> bool {
    (p.allowed_mcp_tools.is_empty()
        || p.allowed_mcp_tools
            .iter()
            .any(|pattern| fnmatch(pattern, namespaced)))
        && p.chain_ancestors
            .iter()
            .all(|ancestor| tool_allowed(ancestor, namespaced))
}

/// The tool-access policy gate: the org and team ceilings conjoin, then the
/// personal layer (key → user → the `tool_access` scope default). Pure and
/// in-memory — the resolved names ride on the authenticated principal, the
/// compiled patterns on the serving snapshot; no database read. `None` = the
/// policies permit the call; the catalog, the server's `allowed_tools` and
/// the legacy key allowlists are separate conjuncts checked around it.
pub(crate) fn policy_denial(
    policies: &HashMap<String, einfachllm_core::policy::tool_access::ToolAccessBody>,
    default: Option<&str>,
    p: &Principal,
    server_id: &str,
    namespaced: &str,
) -> Option<&'static str> {
    use einfachllm_core::policy::tool_access;
    let org = tool_access::ceiling(p.org_tool_policy.as_deref(), policies);
    let team = tool_access::ceiling(p.team_tool_policy.as_deref(), policies);
    let (_, personal) = tool_access::personal(
        p.key_tool_policy.as_deref(),
        p.user_tool_policy.as_deref(),
        default,
        policies,
    );
    let agent = tool_access::evaluate(org, team, personal, server_id, namespaced)
        .err()
        .map(|layer| layer.reason());
    // Stage B: on a delegated call the human's side must permit the tool
    // too: the org ceiling, the delegating team's ceiling and the human's
    // personal layer (no key of the human's own). Deny wins on either side.
    agent
        .or_else(|| {
            let d = p.delegation.as_ref()?;
            let team = tool_access::ceiling(d.team_tool_policy.as_deref(), policies);
            let (_, personal) =
                tool_access::personal(None, d.user_tool_policy.as_deref(), default, policies);
            tool_access::evaluate(org, team, personal, server_id, namespaced)
                .err()
                .map(|layer| layer.reason())
        })
        // Stage C: within a chain-only agent's chain, the ladder of every
        // key before it must permit the tool too (C4). The root person is
        // the delegation above.
        .or_else(|| {
            p.chain_ancestors.iter().find_map(|ancestor| {
                policy_denial(policies, default, ancestor, server_id, namespaced)
            })
        })
}

/// The server half of [`policy_denial`]: the `servers` sections of the same
/// ladder (org and team ceilings, the personal layer, the delegating human's
/// side, every chain ancestor) must admit the server. Every MCP method —
/// `tools/*`, `resources/*`, `prompts/*` and the notification stream — sees
/// only servers that pass, so a policy that withholds a server withholds all
/// of it. `None` = the policies admit the server.
fn server_policy_denial(
    policies: &HashMap<String, einfachllm_core::policy::tool_access::ToolAccessBody>,
    default: Option<&str>,
    p: &Principal,
    server_id: &str,
) -> Option<&'static str> {
    use einfachllm_core::policy::tool_access;
    let org = tool_access::ceiling(p.org_tool_policy.as_deref(), policies);
    let team = tool_access::ceiling(p.team_tool_policy.as_deref(), policies);
    let (_, personal) = tool_access::personal(
        p.key_tool_policy.as_deref(),
        p.user_tool_policy.as_deref(),
        default,
        policies,
    );
    tool_access::evaluate_server(org, team, personal, server_id)
        .err()
        .map(|layer| layer.reason())
        .or_else(|| {
            let d = p.delegation.as_ref()?;
            let team = tool_access::ceiling(d.team_tool_policy.as_deref(), policies);
            let (_, personal) =
                tool_access::personal(None, d.user_tool_policy.as_deref(), default, policies);
            tool_access::evaluate_server(org, team, personal, server_id)
                .err()
                .map(|layer| layer.reason())
        })
        .or_else(|| {
            p.chain_ancestors
                .iter()
                .find_map(|ancestor| server_policy_denial(policies, default, ancestor, server_id))
        })
}

/// The servers this caller may reach through any MCP method: the key's
/// effective set ([`effective_servers`]) narrowed by the tool-access
/// policies' `servers` sections ([`server_policy_denial`]) and by the
/// active skill's `allowed_servers` bounds.
fn reachable_servers<'a>(
    cfg: &'a DpConfig,
    p: &Principal,
    active_skill: Option<&skills::SkillRow>,
) -> Vec<&'a McpServer> {
    effective_servers(&cfg.mcp_registry, p, cfg.open_region_set())
        .into_iter()
        .filter(|s| {
            active_skill.is_none_or(|skill| skill.permits_mcp_server(&s.id))
                && server_policy_denial(
                    &cfg.tool_access_policies,
                    cfg.default_tool_access_policy.as_deref(),
                    p,
                    &s.id,
                )
                .is_none()
        })
        .collect()
}

/// The per-identity cache/session key for a server under one caller: the
/// key fragments per user only where the bearer can differ (a delegated
/// upstream), so a static or client-credentials server keeps one shared
/// session and tools cache. The composite key is unambiguous because server
/// ids carry no `__` (the config enforces it), and the `user:` / `deployment`
/// namespace tags prevent any user id from colliding with the deployment
/// credential's cache key.
pub(crate) fn deployment_identity_key(server_id: &str) -> String {
    format!("{server_id}{SEP}deployment")
}

pub(crate) fn user_identity_key(server_id: &str, user_id: &str) -> String {
    format!("{server_id}{SEP}user:{user_id}")
}

/// Whether `key` is a per-user delegated cache/session key belonging to
/// `user_id` on any server. Splits on the first `__` (which server ids cannot
/// contain), so a user id containing `__user:` cannot match another user.
pub(crate) fn is_user_identity_key(key: &str, user_id: &str) -> bool {
    key.split_once(SEP)
        .and_then(|(_, rest)| rest.strip_prefix("user:"))
        .is_some_and(|id| id == user_id)
}

fn identity_key(server: &McpServer, user: Option<&str>) -> String {
    if server.auth.as_ref().is_some_and(McpOAuth::delegated) {
        match user {
            Some(user) => user_identity_key(&server.id, user),
            None => deployment_identity_key(&server.id),
        }
    } else {
        server.id.clone()
    }
}

/// Drop the tools-cache entries of one server: the plain one (a
/// non-delegated server's) and every per-user fragment. A `list_changed`
/// notification does not know which identities were cached.
fn forget_tools_cache(state: &AppState, server_id: &str) {
    let prefix = format!("{server_id}{SEP}");
    state
        .mcp_tools
        .lock()
        .expect("mcp tools lock")
        .retain(|key, _| key != server_id && !key.starts_with(&prefix));
}

/// Why a configured server is outside the key's effective set, for the audit
/// action `mcp.denied.<reason>`. Mirrors `effective_servers`' filters in
/// order. `reach` is a defensive catch-all: today allowlist and region are
/// exhaustive, so a server passing both is in the effective set and never
/// lands here — but a future filter that withholds one earns its own slug
/// instead of a mislabeled denial.
fn denial_reason(server: &McpServer, p: &Principal, open: RegionSet) -> &'static str {
    if !p.allowed_mcp_servers.is_empty() && !p.allowed_mcp_servers.contains(&server.id) {
        "allowlist"
    } else if !p.regions.allows(open, &server.region) {
        "region"
    } else {
        "reach"
    }
}

/// The servers this key may reach: its allowlist (empty = all the tenant may
/// use, not none) intersected with the regions open to the caller's org
/// (its own list, or `open`, the deployment default).
fn effective_servers<'a>(
    servers: &'a [McpServer],
    p: &Principal,
    open: RegionSet,
) -> Vec<&'a McpServer> {
    servers
        .iter()
        .filter(|s| p.allowed_mcp_servers.is_empty() || p.allowed_mcp_servers.contains(&s.id))
        .filter(|s| p.regions.allows(open, &s.region))
        .collect()
}

/// Why a configured server is outside this caller's reach, as the audit
/// reason of `mcp.denied.<reason>`. The caller never learns which: `/mcp`
/// answers every one with `unknown {noun}` and the local PDP with the one
/// layer `unknown_server`, so neither tells a caller which servers are
/// configured, where they run, or why one is withheld.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReachDenial {
    Skill,
    Allowlist,
    Region,
    Policy(&'static str),
}

impl ReachDenial {
    fn audit_reason(self) -> &'static str {
        match self {
            ReachDenial::Skill => "skill",
            ReachDenial::Allowlist => "allowlist",
            ReachDenial::Region => "region",
            ReachDenial::Policy(layer) => layer,
        }
    }
}

/// The first filter of [`reachable_servers`] that withholds `server`, in the
/// order its audit reason is reported: the active skill's server bounds, the
/// key's allowlist and the open regions, then the policies' `servers`
/// sections. `None` = the caller may reach it. Shared by `/mcp` and the PDP.
pub(crate) fn reach_denial(
    cfg: &DpConfig,
    p: &Principal,
    active_skill: Option<&skills::SkillRow>,
    server: &McpServer,
) -> Option<ReachDenial> {
    if active_skill.is_some_and(|skill| !skill.permits_mcp_server(&server.id)) {
        return Some(ReachDenial::Skill);
    }
    match denial_reason(server, p, cfg.open_region_set()) {
        "allowlist" => return Some(ReachDenial::Allowlist),
        "region" => return Some(ReachDenial::Region),
        _ => {}
    }
    server_policy_denial(
        &cfg.tool_access_policies,
        cfg.default_tool_access_policy.as_deref(),
        p,
        &server.id,
    )
    .map(ReachDenial::Policy)
}

/// Why `tools/call` refuses one tool of a server the caller reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToolDenial {
    ServerTool,
    SkillAttenuation,
    CatalogPending,
    CatalogBlocked,
    Policy(&'static str),
    KeyTool,
}

impl ToolDenial {
    /// The audit reason of `mcp.denied.<reason>`, which is also the PDP's
    /// deny layer (the PDP reports `SkillAttenuation` with its own pair).
    pub(crate) fn reason(self) -> &'static str {
        match self {
            ToolDenial::ServerTool => "tool",
            ToolDenial::SkillAttenuation => "skill_attenuation",
            ToolDenial::CatalogPending => "catalog_pending",
            ToolDenial::CatalogBlocked => "catalog_blocked",
            ToolDenial::Policy(layer) => layer,
            ToolDenial::KeyTool => "key_tool",
        }
    }
}

/// The `tools/call` gate for one tool of a reachable server, shared by `/mcp`
/// and the local PDP so an agent hook is never told `allow` for a tool the
/// gateway refuses: the server's `allowed_tools`, the active skill's tool
/// bounds, the tool catalog (before the key's patterns: a pending or blocked
/// tool is unknown to the caller, exactly like a ceiling denial), the
/// tool-access policy ladder, then the key's legacy `allowed_mcp_tools`
/// patterns (chain ancestors included).
pub(crate) fn tool_denial(
    cfg: &DpConfig,
    catalog: &Catalog,
    p: &Principal,
    active_skill: Option<&skills::SkillRow>,
    server: &McpServer,
    bare: &str,
    namespaced: &str,
) -> Option<ToolDenial> {
    if !server.allowed_tools.is_empty() && !server.allowed_tools.iter().any(|t| t == bare) {
        return Some(ToolDenial::ServerTool);
    }
    if active_skill.is_some_and(|skill| !skill.permits_mcp_tool(&server.id, namespaced)) {
        return Some(ToolDenial::SkillAttenuation);
    }
    match catalog.status(&server.id, bare) {
        Some(ToolStatus::Approved) => {}
        Some(ToolStatus::Pending) => return Some(ToolDenial::CatalogPending),
        Some(ToolStatus::Blocked) => return Some(ToolDenial::CatalogBlocked),
        // The discovery write is asynchronous: an unknown name on an allow
        // server behaves as today, on a pending server it fails closed until
        // the write catches up.
        None if server.new_tools == "pending" => return Some(ToolDenial::CatalogPending),
        None => {}
    }
    if let Some(layer) = policy_denial(
        &cfg.tool_access_policies,
        cfg.default_tool_access_policy.as_deref(),
        p,
        &server.id,
        namespaced,
    ) {
        return Some(ToolDenial::Policy(layer));
    }
    if !tool_allowed(p, namespaced) {
        return Some(ToolDenial::KeyTool);
    }
    None
}

/// Where in a call the guardrail runs: on the arguments before the upstream
/// runs the tool, or on what the upstream answered (`label` names it in the
/// refusal: "tool result", "resource", "prompt").
#[derive(Clone, Copy)]
enum GuardStage {
    /// What the client sends, before the upstream sees it: "tool call" or
    /// "prompt arguments".
    Arguments(&'static str),
    Result(&'static str),
}

/// A guardrail refusal, rendered as the HTTP body or inside an SSE event.
/// At the result stage it carries `data: {"stage": "result"}`, so a client
/// can tell that the tool already ran.
struct Refusal {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl Refusal {
    fn response(self, id: Value) -> Response {
        rpc_error(id, self.code, &self.message, self.data)
    }

    fn value(self, id: Value) -> Value {
        let mut error = json!({"code": self.code, "message": self.message});
        if let Some(data) = self.data {
            error["data"] = data;
        }
        json!({"jsonrpc": "2.0", "id": id, "error": error})
    }
}

/// The guardrail step of the MCP gateway (`docs/guardrails.md`):
/// the policy of the authenticated key's team — never client input — over
/// the text `extractor` names. `Ok` is the value to pass on (redacted, or as
/// it was); `Err` the in-band refusal. Fails closed exactly like `/v1`: a
/// missing policy, an egress step whose region is not open to the org, or a step that
/// cannot run refuses — at the argument stage the call then reaches no
/// upstream, at the result stage the result is withheld. Audit rows carry
/// category and count, never the text.
#[allow(clippy::too_many_arguments)]
async fn guard(
    state: &AppState,
    guardrails: &einfachllm_core::guardrails::pipeline::Pipeline,
    principal: &Principal,
    target: &str,
    value: &Value,
    extractor: einfachllm_core::guardrails::Extractor,
    stage: GuardStage,
    request_id: &str,
) -> Result<Value, Refusal> {
    use einfachllm_core::guardrails::pipeline::Pipeline;
    let data = match stage {
        GuardStage::Arguments(_) => None,
        GuardStage::Result(_) => Some(json!({"stage": "result"})),
    };
    let refuse = |code: i64, message: String| Refusal {
        code,
        message,
        data: data.clone(),
    };
    let policies = match guardrails.resolve_all(principal.guardrail_policies()) {
        Ok(policies) if policies.is_empty() => return Ok(value.clone()),
        Ok(policies) => policies,
        Err(name) => {
            proxy::audit_denial(
                state,
                principal,
                "guardrail.misconfigured",
                &name,
                request_id,
            );
            return Err(refuse(
                INTERNAL_ERROR,
                format!(
                    "guardrail policy {} is not defined",
                    einfachllm_core::textfmt::quote(&name)
                ),
            ));
        }
    };
    let open = state.current_config().open_region_set();
    if policies
        .iter()
        .any(|p| p.egress_blocked(|region| principal.regions.allows(open, region)))
    {
        proxy::audit_denial(
            state,
            principal,
            "guardrail.egress.denied",
            target,
            request_id,
        );
        return Err(refuse(
            INTERNAL_ERROR,
            "external (SaaS) guardrail region is not open to this organization".to_owned(),
        ));
    }
    let mut current = value.clone();
    for policy in policies {
        let outcome = match Pipeline::apply_with(policy, current, extractor, &state.client).await {
            Ok(outcome) => outcome,
            Err(message) => {
                proxy::audit_denial(state, principal, "guardrail.error", &message, request_id);
                return Err(refuse(INTERNAL_ERROR, message));
            }
        };
        proxy::record_guardrail_events(state, principal, &outcome.events, request_id);
        if let Some(blocked) = outcome.blocked {
            let what = match stage {
                GuardStage::Arguments(label) | GuardStage::Result(label) => label,
            };
            return Err(refuse(
                GUARDRAIL_ERROR,
                format!(
                    "{what} blocked by guardrail ({}: {})",
                    blocked.guardrail, blocked.category
                ),
            ));
        }
        current = outcome.body;
    }
    Ok(current)
}

/// The team's guardrail policy over what a request about to go upstream
/// carries from the client, its `arguments` and its answers to an earlier
/// `input_required`: the params to send instead when something was redacted, `None`
/// when they go as they came.
async fn guard_arguments(
    state: &AppState,
    config: &DpConfig,
    principal: &Principal,
    target: &str,
    params: &Value,
    label: &'static str,
    request_id: &str,
) -> Result<Option<Value>, Refusal> {
    let mut redacted: Option<Value> = None;
    for (field, label) in [("arguments", label), ("inputResponses", "input response")] {
        let Some(value) = params.get(field) else {
            continue;
        };
        let guarded = guard(
            state,
            &state.guardrail_pipeline(config),
            principal,
            target,
            value,
            einfachllm_core::guardrails::Extractor::McpArguments,
            GuardStage::Arguments(label),
            request_id,
        )
        .await?;
        if &guarded != value {
            redacted.get_or_insert_with(|| params.clone())[field] = guarded;
        }
    }
    Ok(redacted)
}

/// The extractor and refusal label for a method whose answer reaches the
/// model: a tool result, a resource's contents, a prompt's messages.
fn result_guard(method: &str) -> Option<(einfachllm_core::guardrails::Extractor, &'static str)> {
    use einfachllm_core::guardrails::Extractor;
    match method {
        "tools/call" => Some((Extractor::McpResult, "tool result")),
        "resources/read" => Some((Extractor::McpResourceContents, "resource")),
        "prompts/get" => Some((Extractor::McpPromptMessages, "prompt")),
        _ => None,
    }
}

fn audit(
    state: &AppState,
    p: &Principal,
    status: &'static str,
    action: &str,
    target: &str,
    request_id: &str,
) {
    state.metrics.record_audit(action, status);
    // The denial counter carries the same reason slug the audit action
    // does (`mcp.denied.<reason>`): one decision, two surfaces.
    if let Some(reason) = action.strip_prefix("mcp.denied.") {
        state.metrics.record_mcp_denied(reason);
    }
    let mut row = AuditEvent::new(
        p.key_id.clone(),
        action.to_owned(),
        target.to_owned(),
        request_id.to_owned(),
    )
    .for_team(&p.team_id);
    row.status = status;
    state.audit.record(row);
}

// --------------------------------------------------------------------------- //
// gateway → upstream MCP client
// --------------------------------------------------------------------------- //

fn upstream_headers(state: &Upstream) -> Vec<(&'static str, String)> {
    let mut headers = vec![("MCP-Protocol-Version", state.protocol_version.clone())];
    if let Some(session) = &state.session_id {
        headers.push(("Mcp-Session-Id", session.clone()));
    }
    headers
}

/// Ask an upstream whether it speaks the revision without a handshake.
/// `None` is every other answer: an older server refuses the unknown method
/// or the missing session in whatever way it likes, and is then shaken hands
/// with, which also reports a server that is simply broken.
async fn discover(
    state: &Arc<AppState>,
    server: &McpServer,
    key: &str,
    token: Option<&String>,
    version: &str,
) -> Result<Option<Upstream>, UpErr> {
    const METHOD: &str = "server/discover";
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let params = modern::upstream_params(None, true, version);
    let mut request = state
        .client
        .post(&server.base_url)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", modern::VERSION);
    for (name, value) in modern::mirror_headers(METHOD, params.as_ref()) {
        request = request.header(name, value);
    }
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let request =
        request.json(&json!({"jsonrpc": "2.0", "id": sent_id, "method": METHOD, "params": params}));
    let cap = state.current_config().max_request_body_bytes;
    let asked = tokio::time::timeout(DISCOVER_TIMEOUT, async {
        let response = request
            .send()
            .await
            .map_err(|err| UpErr::Transport(format!("unreachable: {err}")))?;
        match response.status().as_u16() {
            401 => Err(UpErr::Http401),
            200 => Ok(buffered_reply(response, &sent_id, cap).await.ok()),
            _ => Ok(None),
        }
    })
    .await;
    let reply = match asked {
        Ok(reply) => reply?,
        Err(_) => None,
    };
    Ok(reply
        .is_some_and(|reply| speaks_modern(&reply))
        .then(|| Upstream {
            server: server.clone(),
            key: key.to_owned(),
            session_id: None,
            protocol_version: modern::VERSION.to_owned(),
        }))
}

/// Whether a `server/discover` reply offers the revision.
fn speaks_modern(reply: &Value) -> bool {
    reply
        .pointer("/result/supportedVersions")
        .and_then(Value::as_array)
        .is_some_and(|versions| versions.iter().any(|v| v == modern::VERSION))
}

/// What a refused request under the newer revision says. It answers on 400
/// and 404 with the JSON-RPC error in the body, where an older server only
/// has the status.
async fn modern_refusal(response: reqwest::Response, cap: usize) -> Option<UpErr> {
    let bytes = capped_body(response, cap).await.ok()?;
    let reply: Value = serde_json::from_slice(&bytes).ok()?;
    let error = reply.get("error")?;
    let code = error.get("code")?.as_i64()?;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("upstream error")
        .to_owned();
    Some(match code {
        modern::HEADER_MISMATCH => UpErr::HeaderMismatch(message),
        // The server changed revision under the cached answer: like a lost
        // session, so it is asked again.
        modern::UNSUPPORTED_VERSION => UpErr::Http404,
        modern::MISSING_CAPABILITY => UpErr::MissingCapability {
            message,
            data: json!({
                "requiredCapabilities": error
                    .pointer("/data/requiredCapabilities")
                    .cloned()
                    .unwrap_or(Value::Null),
            }),
        },
        _ => UpErr::Rpc { code, message },
    })
}

/// The headers `tool` wants its arguments in, as far as a listing has told.
fn param_headers(
    state: &AppState,
    server: &McpServer,
    tool: &str,
    arguments: Option<&Value>,
) -> Vec<(String, String)> {
    state
        .mcp_param_headers
        .lock()
        .expect("mcp param headers lock")
        .get(&server.id)
        .filter(|known| &known.server == server)
        .and_then(|known| known.tools.get(tool))
        .map(|wanted| modern::param_header_values(wanted, arguments))
        .unwrap_or_default()
}

/// Remember the headers a listed tool asks for. False when its schema breaks
/// the protocol's rules, and the tool must not be offered. A stdio server has
/// no headers, so there the annotation means nothing.
fn note_param_headers(state: &AppState, server: &McpServer, tool: &str, item: &Value) -> bool {
    if server.transport == "stdio" {
        return true;
    }
    let wanted = match modern::param_headers(&item["inputSchema"]) {
        Ok(wanted) => wanted,
        Err(reason) => {
            eprintln!(
                "mcp: server {} tool {tool} is left out: {reason}",
                server.id
            );
            return false;
        }
    };
    let mut known = state
        .mcp_param_headers
        .lock()
        .expect("mcp param headers lock");
    if !known.get(&server.id).is_some_and(|k| &k.server == server) {
        if wanted.is_empty() {
            return true;
        }
        known.insert(
            server.id.clone(),
            ParamHeaders {
                server: server.clone(),
                tools: HashMap::new(),
            },
        );
    }
    let tools = &mut known.get_mut(&server.id).expect("just ensured").tools;
    if wanted.is_empty() {
        tools.remove(tool);
    } else {
        tools.insert(tool.to_owned(), wanted);
    }
    true
}

/// Serialize the mint of one server's token so two concurrent calls cannot
/// each run the refresh grant — an IdP that rotates refresh tokens on use
/// would invalidate one of them.
fn token_lock(state: &AppState, server_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = state.mcp_locks.lock().expect("mcp lock");
    if let Some(lock) = locks.get(server_id) {
        return lock.clone();
    }
    // The map is a rendezvous, not a permanent registry: drop every lock no
    // task currently holds or waits on (the map's own reference is the only
    // one left). Without this, per-(server, user) token and stdio-spawn locks
    // accumulate for every user/server pair the pod ever saw.
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(server_id.to_owned(), lock.clone());
    lock
}

/// The bearer to send upstream: the static `api_key`, a cached or freshly
/// minted OAuth token, or nothing. Refresh happens here — once per pod per
/// token lifetime — never inside the calling agent.
///
/// On a delegated (`authorization_code`) server, a call that carries a user
/// context first resolves *that user's* own connected token
/// (`mcp_user_oauth_tokens`); a user who has not connected falls back to the
/// deployment-wide credential an admin connected once. Either way the
/// caller's own API key never crosses.
///
/// The second element is the identity that was actually served: the user
/// themselves when their own token went out, `None` when the deployment
/// credential did — the session and tools-cache keys follow it, so a
/// not-connected user shares the deployment identity's caches instead of
/// fragmenting per user under a credential they do not hold.
async fn bearer(
    state: &Arc<AppState>,
    server: &McpServer,
    user: Option<&str>,
) -> Result<(Option<String>, Option<String>), UpErr> {
    let Some(auth) = &server.auth else {
        return Ok((server.api_key.clone(), None));
    };
    if auth.delegated() {
        if let Some(user) = user {
            return user_token(state, server, auth, user)
                .await
                .map(|(value, served)| (Some(value), served));
        }
        return delegated_bearer(state, server, auth)
            .await
            .map(|value| (Some(value), None));
    }
    minted_bearer(state, server, auth)
        .await
        .map(|value| (Some(value), None))
}

/// The client-credentials bearer, minted and cached per pod.
async fn minted_bearer(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
) -> Result<String, UpErr> {
    let forced = || {
        state
            .mcp_token_force
            .lock()
            .expect("mcp token lock")
            .contains(&server.id)
    };
    let cached = |auth: &McpOAuth| {
        state
            .mcp_tokens
            .lock()
            .expect("mcp token lock")
            .get(&server.id)
            .filter(|token| token.fresh(server, auth))
            .map(|token| token.value.clone())
    };
    if !forced() {
        if let Some(value) = cached(auth) {
            return Ok(value);
        }
    }
    let lock = token_lock(state, &server.id);
    let _guard = lock.lock().await;
    if !forced() {
        if let Some(value) = cached(auth) {
            return Ok(value);
        }
    }
    if let Some(failed) = state
        .mcp_token_failures
        .lock()
        .expect("mcp token lock")
        .get(&server.id)
        .filter(|at| at.elapsed().as_secs_f64() < MINT_BACKOFF_SECONDS)
    {
        return Err(UpErr::Transport(format!(
            "token mint failed {:.0}s ago; not retried before {MINT_BACKOFF_SECONDS:.0}s",
            failed.elapsed().as_secs_f64()
        )));
    }
    let token = match mint_token(state, server, auth).await {
        Ok(token) => token,
        Err(err) => {
            state
                .mcp_token_failures
                .lock()
                .expect("mcp token lock")
                .insert(server.id.clone(), Instant::now());
            return Err(err);
        }
    };
    state
        .mcp_token_failures
        .lock()
        .expect("mcp token lock")
        .remove(&server.id);
    let value = token.value.clone();
    state
        .mcp_tokens
        .lock()
        .expect("mcp token lock")
        .insert(server.id.clone(), token);
    state
        .mcp_token_force
        .lock()
        .expect("mcp token lock")
        .remove(&server.id);
    Ok(value)
}

/// The deployment-wide delegated bearer, refactored out of `bearer`.
async fn delegated_bearer(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
) -> Result<String, UpErr> {
    let forced = || {
        state
            .mcp_token_force
            .lock()
            .expect("mcp token lock")
            .contains(&server.id)
    };
    let cached = |auth: &McpOAuth| {
        state
            .mcp_tokens
            .lock()
            .expect("mcp token lock")
            .get(&server.id)
            .filter(|token| token.fresh(server, auth))
            .map(|token| token.value.clone())
    };
    if !forced() {
        if let Some(value) = cached(auth) {
            return Ok(value);
        }
    }
    let lock = token_lock(state, &server.id);
    let _guard = lock.lock().await;
    if !forced() {
        if let Some(value) = cached(auth) {
            return Ok(value);
        }
    }
    if let Some(failed) = state
        .mcp_token_failures
        .lock()
        .expect("mcp token lock")
        .get(&server.id)
        .filter(|at| at.elapsed().as_secs_f64() < MINT_BACKOFF_SECONDS)
    {
        return Err(UpErr::Transport(format!(
            "token mint failed {:.0}s ago; not retried before {MINT_BACKOFF_SECONDS:.0}s",
            failed.elapsed().as_secs_f64()
        )));
    }
    let token = match delegated_token(state, server, auth).await {
        Ok(token) => token,
        Err(err) => {
            state
                .mcp_token_failures
                .lock()
                .expect("mcp token lock")
                .insert(server.id.clone(), Instant::now());
            return Err(err);
        }
    };
    state
        .mcp_token_failures
        .lock()
        .expect("mcp token lock")
        .remove(&server.id);
    let value = token.value.clone();
    state
        .mcp_tokens
        .lock()
        .expect("mcp token lock")
        .insert(server.id.clone(), token);
    state
        .mcp_token_force
        .lock()
        .expect("mcp token lock")
        .remove(&server.id);
    Ok(value)
}

/// One user's own delegated bearer for this server, mirroring the
/// deployment path's cache/force/backoff discipline, keyed
/// `(server id, user id)`. A negative entry (`None`) remembers that the
/// user has not connected and the deployment credential applies.
async fn user_token(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
    user: &str,
) -> Result<(String, Option<String>), UpErr> {
    let key = (server.id.clone(), user.to_owned());
    let forced = || {
        state
            .mcp_user_token_force
            .lock()
            .expect("mcp user token lock")
            .contains(&key)
    };
    // Three cache states: the user's own token, a known-negative entry (no
    // connected token, deployment credential applies) held briefly, and a
    // miss. Collapsing the negative into a miss would query the token store
    // on every call for exactly the users the entry exists for.
    enum Cached {
        Hit(String),
        Negative,
        Miss,
    }
    let cached = |auth: &McpOAuth| {
        state
            .mcp_user_tokens
            .lock()
            .expect("mcp user token lock")
            .get(&key)
            .map_or(Cached::Miss, |(entry, at)| match entry {
                Some(token) if token.fresh(server, auth) => Cached::Hit(token.value.clone()),
                Some(_) => Cached::Miss,
                // A negative entry lives only briefly.
                None if at.elapsed().as_secs_f64() < USER_TOKEN_NEG_TTL => Cached::Negative,
                None => Cached::Miss,
            })
    };
    if !forced() {
        if let Cached::Hit(value) = cached(auth) {
            return Ok((value, Some(user.to_owned())));
        }
    }
    let lock = token_lock(state, &format!("{}{SEP}{}", server.id, user));
    let _guard = lock.lock().await;
    if !forced() {
        match cached(auth) {
            Cached::Hit(value) => return Ok((value, Some(user.to_owned()))),
            // Known no-row: the deployment credential serves this user, and
            // the token store is not read again this call.
            Cached::Negative => {
                return delegated_bearer(state, server, auth)
                    .await
                    .map(|value| (value, None));
            }
            Cached::Miss => {}
        }
    }
    if let Some(failed) = state
        .mcp_user_token_failures
        .lock()
        .expect("mcp user token lock")
        .get(&key)
        .filter(|at| at.elapsed().as_secs_f64() < MINT_BACKOFF_SECONDS)
    {
        return Err(UpErr::Transport(format!(
            "token refresh failed {:.0}s ago; not retried before {MINT_BACKOFF_SECONDS:.0}s",
            failed.elapsed().as_secs_f64()
        )));
    }
    let minted = user_delegated_token(state, server, auth, user).await;
    let token = match minted {
        Ok(token) => token,
        Err(err) => {
            state
                .mcp_user_token_failures
                .lock()
                .expect("mcp user token lock")
                .insert(key.clone(), Instant::now());
            return Err(err);
        }
    };
    state
        .mcp_user_token_failures
        .lock()
        .expect("mcp user token lock")
        .remove(&key);
    let value = token.as_ref().map(|token| token.value.clone());
    state
        .mcp_user_tokens
        .lock()
        .expect("mcp user token lock")
        .insert(key.clone(), (token, Instant::now()));
    state
        .mcp_user_token_force
        .lock()
        .expect("mcp user token lock")
        .remove(&key);
    match value {
        Some(value) => Ok((value, Some(user.to_owned()))),
        // The user has not connected: the deployment credential serves them.
        None => delegated_bearer(state, server, auth)
            .await
            .map(|value| (value, None)),
    }
}

/// Drop the cached token of the identity a 401 was served under, so the
/// next call re-mints it. `served` is the identity `bearer` reported (the
/// user themselves, or `None` for the deployment credential): only that
/// credential is declared stale — a revoked personal token must not force a
/// refresh of the shared grant, and vice versa.
fn invalidate_token(state: &AppState, server: &McpServer, served: Option<&str>) {
    let delegated = server.auth.as_ref().is_some_and(McpOAuth::delegated);
    match served {
        Some(user) => {
            let key = (server.id.clone(), user.to_owned());
            state
                .mcp_user_tokens
                .lock()
                .expect("mcp user token lock")
                .remove(&key);
            state
                .mcp_user_token_force
                .lock()
                .expect("mcp user token lock")
                .insert(key);
        }
        None => {
            state
                .mcp_tokens
                .lock()
                .expect("mcp token lock")
                .remove(&server.id);
            if delegated {
                state
                    .mcp_token_force
                    .lock()
                    .expect("mcp token lock")
                    .insert(server.id.clone());
            }
        }
    }
}

/// Forget the cached session a fault was observed on — and only that one: a
/// 404 answered to a request that rode session A must not evict the fresh
/// session B another task has just negotiated, or a burst of faults would
/// thrash re-initialisation.
fn drop_session(state: &AppState, faulted: &Upstream) {
    let mut sessions = state.mcp_sessions.lock().expect("mcp session lock");
    if sessions
        .get(&faulted.key)
        .is_some_and(|cached| cached.session_id == faulted.session_id)
    {
        sessions.remove(&faulted.key);
    }
}

/// POST one grant to an OAuth token endpoint and return its parsed body.
///
/// Credentials go in the request body (`client_secret_post`), the form real
/// token endpoints accept most readily. A non-2xx, a non-JSON body, an
/// in-body `error` (GitHub answers some failures with HTTP 200 and an error
/// field) or a missing `access_token` is an upstream failure — so a listing
/// skips the server and a call reports it unavailable, like any other fault.
pub async fn oauth_token_request(
    client: &reqwest::Client,
    server_id: &str,
    token_url: &str,
    form: &[(&str, String)],
) -> Result<Value, String> {
    let response = client
        .post(token_url)
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await
        .map_err(|err| format!("mcp server {server_id} token endpoint unreachable: {err}"))?;
    let status = response.status();
    if status.as_u16() >= 400 {
        return Err(format!(
            "mcp server {server_id} token endpoint returned HTTP {}",
            status.as_u16()
        ));
    }
    let body: Value = response
        .json()
        .await
        .map_err(|_| format!("mcp server {server_id} token endpoint sent a non-JSON body"))?;
    if !body.is_object() {
        return Err(format!(
            "mcp server {server_id} token endpoint sent a malformed body"
        ));
    }
    if let Some(error) = body.get("error").filter(|e| !e.is_null()) {
        // A registered OAuth error slug (invalid_grant, …), truncated
        // defensively — never free text from the response.
        let slug: String = match error.as_str() {
            Some(text) => text.chars().take(64).collect(),
            None => error.to_string().chars().take(64).collect(),
        };
        return Err(format!(
            "mcp server {server_id} token endpoint rejected the grant: {slug}"
        ));
    }
    match body.get("access_token").and_then(|t| t.as_str()) {
        Some(token) if !token.is_empty() => Ok(body),
        _ => Err(format!(
            "mcp server {server_id} token response has no access_token"
        )),
    }
}

/// The longest token lifetime this gateway will honour, in seconds. A token
/// endpoint that answers an absurd `expires_in` (a hostile or broken one can
/// say `1e300`) must not turn into a `Duration`/`Instant` overflow panic on
/// the request path; a month is far past any real OAuth token.
const MAX_TOKEN_TTL_SECS: f64 = 30.0 * 24.0 * 60.0 * 60.0;

fn token_ttl(body: &Value) -> f64 {
    body.get("expires_in")
        .and_then(serde_json::Value::as_f64)
        .filter(|seconds| seconds.is_finite())
        .map(|seconds| seconds.clamp(0.0, MAX_TOKEN_TTL_SECS))
        .unwrap_or(DEFAULT_TOKEN_TTL)
}

/// When a token minted now expires, from an `expires_in` the upstream sent.
/// Clamped like [`token_ttl`] so neither the float→integer cast nor the
/// `DateTime + Duration` addition can overflow: a value that does not parse
/// or is not finite leaves the expiry unknown.
pub(crate) fn token_expiry_after(seconds: f64) -> chrono::DateTime<chrono::Utc> {
    let millis = (seconds.clamp(0.0, MAX_TOKEN_TTL_SECS) * 1000.0) as i64;
    chrono::Utc::now() + chrono::Duration::milliseconds(millis)
}

/// Mint an access token with the client-credentials grant.
async fn mint_token(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
) -> Result<Token, UpErr> {
    let mut form = vec![
        ("grant_type", "client_credentials".to_owned()),
        ("client_id", auth.client_id.clone()),
        ("client_secret", auth.client_secret.clone()),
    ];
    if let Some(scope) = &auth.scope {
        form.push(("scope", scope.clone()));
    }
    let body = oauth_token_request(&state.client, &server.id, &auth.token_url, &form)
        .await
        .map_err(UpErr::Transport)?;
    Ok(Token {
        value: body["access_token"].as_str().unwrap_or_default().to_owned(),
        auth: auth.clone(),
        base_url: server.base_url.clone(),
        expires_at: refresh_deadline(token_ttl(&body)),
    })
}

/// When a token minted now stops being usable: its lifetime less the margin,
/// floored at zero so a very short-lived token is simply always re-minted.
fn refresh_deadline(ttl: f64) -> Instant {
    Instant::now() + Duration::from_secs_f64((ttl - TOKEN_REFRESH_MARGIN).max(0.0))
}

/// Which stored credential a delegated server uses. `Deployment` is the row
/// an admin connected once (`mcp_oauth_tokens`); `User` is one user's own
/// (`mcp_user_oauth_tokens`, resolved from the requesting key's owner).
enum TokenScope<'a> {
    Deployment,
    User(&'a str),
}

impl TokenScope<'_> {
    fn table(&self) -> &'static str {
        match self {
            Self::Deployment => "mcp_oauth_tokens",
            Self::User(_) => "mcp_user_oauth_tokens",
        }
    }

    /// Where the error message sends whoever must reconnect.
    fn reconnect_hint(&self, server_id: &str) -> String {
        match self {
            Self::Deployment => {
                format!("GET /admin/mcp/{server_id}/oauth/authorize")
            }
            Self::User(_) => format!(
                "GET /admin/mcp/{server_id}/oauth/user/authorize (connect your own account)"
            ),
        }
    }
}

/// The operator-connected token for an `authorization_code` upstream.
///
/// Written to Postgres by the one-time admin connect flow; this gateway only
/// reads and refreshes it. Refresh is lazy, like the client-credentials path:
/// the refresh grant runs once the stored expiry falls inside the margin, or
/// when a 401 flagged the token stale ahead of its clock. A missing row means
/// nobody has connected the server, and says so.
async fn delegated_token(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
) -> Result<Token, UpErr> {
    let stored = read_token_row(state, &server.id, TokenScope::Deployment)
        .await
        .map_err(UpErr::Transport)?;
    let Some((access, refresh, expires_at)) = stored else {
        return Err(UpErr::Transport(format!(
            "mcp server {} is not connected — an admin must authorize it once via \
             GET /admin/mcp/{}/oauth/authorize",
            server.id, server.id
        )));
    };
    let forced = state
        .mcp_token_force
        .lock()
        .expect("mcp token lock")
        .contains(&server.id);
    let remaining =
        expires_at.map(|at| (at - chrono::Utc::now()).num_milliseconds() as f64 / 1000.0);
    let (value, remaining) = if forced || remaining.is_some_and(|left| left < TOKEN_REFRESH_MARGIN)
    {
        let (value, expires_at) = refresh_delegated(
            state,
            server,
            auth,
            TokenScope::Deployment,
            &access,
            refresh,
        )
        .await?;
        let remaining =
            expires_at.map(|at| (at - chrono::Utc::now()).num_milliseconds() as f64 / 1000.0);
        (value, remaining)
    } else {
        (access, remaining)
    };
    // A non-expiring token is still re-read periodically, so an admin
    // reconnect on another pod propagates without a restart.
    let ttl = remaining.map_or(DEFAULT_TOKEN_TTL, |left| left.min(DEFAULT_TOKEN_TTL));
    Ok(Token {
        value,
        auth: auth.clone(),
        base_url: server.base_url.clone(),
        expires_at: refresh_deadline(ttl),
    })
}

type StoredToken = Option<(
    String,
    Option<String>,
    Option<chrono::DateTime<chrono::Utc>>,
)>;

/// One user's own stored token for this server, refreshed lazily exactly like
/// the deployment row. `Ok(None)` when the user has not connected — the
/// caller falls back to the deployment credential — so a key whose owner has
/// no row keeps working rather than failing into an account it never had.
async fn user_delegated_token(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
    user: &str,
) -> Result<Option<Token>, UpErr> {
    let key = (server.id.clone(), user.to_owned());
    let stored = read_token_row(state, &server.id, TokenScope::User(user))
        .await
        .map_err(UpErr::Transport)?;
    let Some((access, refresh, expires_at)) = stored else {
        return Ok(None);
    };
    let forced = state
        .mcp_user_token_force
        .lock()
        .expect("mcp user token lock")
        .contains(&key);
    let remaining =
        expires_at.map(|at| (at - chrono::Utc::now()).num_milliseconds() as f64 / 1000.0);
    let (value, remaining) = if forced || remaining.is_some_and(|left| left < TOKEN_REFRESH_MARGIN)
    {
        let (value, expires_at) = refresh_delegated(
            state,
            server,
            auth,
            TokenScope::User(user),
            &access,
            refresh,
        )
        .await?;
        let remaining =
            expires_at.map(|at| (at - chrono::Utc::now()).num_milliseconds() as f64 / 1000.0);
        (value, remaining)
    } else {
        (access, remaining)
    };
    let ttl = remaining.map_or(DEFAULT_TOKEN_TTL, |left| left.min(DEFAULT_TOKEN_TTL));
    Ok(Some(Token {
        value,
        auth: auth.clone(),
        base_url: server.base_url.clone(),
        expires_at: refresh_deadline(ttl),
    }))
}

async fn read_token_row(
    state: &Arc<AppState>,
    server_id: &str,
    scope: TokenScope<'_>,
) -> Result<StoredToken, String> {
    use einfachllm_core::dbx::{self, Val};
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|err| format!("mcp token store unavailable: {err}"))?;
    let expires = crate::admin_write::ts_text(tx.is_postgres(), "expires_at", "expires_at");
    let mut sql = format!(
        "SELECT access_token, refresh_token, {expires} FROM {} WHERE server_id = ?",
        scope.table()
    );
    let mut params = vec![Val::str(server_id)];
    if let TokenScope::User(user) = scope {
        sql.push_str(" AND user_id = ?");
        params.push(Val::str(user));
    }
    let row = tx.fetch_optional(&sql, &params).await;
    tx.rollback().await;
    let row = row.map_err(|err| format!("mcp token store unavailable: {err}"))?;
    match row {
        None => Ok(None),
        Some(row) => {
            let access = einfachllm_core::config::encrypted_secrets::open_mcp_token(
                &state.read_keys(),
                &row.string_("access_token"),
            )
            .map_err(|err| format!("mcp access token decrypt failed: {err}"))?;
            let refresh = match row.opt_string("refresh_token") {
                Some(raw) => Some(
                    einfachllm_core::config::encrypted_secrets::open_mcp_token(
                        &state.read_keys(),
                        &raw,
                    )
                    .map_err(|err| format!("mcp refresh token decrypt failed: {err}"))?,
                ),
                None => None,
            };
            let expires_at = row
                .opt_string("expires_at")
                .and_then(|raw| crate::admin_write::parse_stored_ts(&raw))
                .map(|(at, _)| at);
            Ok(Some((access, refresh, expires_at)))
        }
    }
}

/// Re-mint a delegated token and persist the rotation. IdPs like GitHub
/// rotate the refresh token on every use, which is why these live in the
/// database and not in YAML.
async fn refresh_delegated(
    state: &Arc<AppState>,
    server: &McpServer,
    auth: &McpOAuth,
    scope: TokenScope<'_>,
    before: &str,
    refresh: Option<String>,
) -> Result<(String, Option<chrono::DateTime<chrono::Utc>>), UpErr> {
    let Some(refresh) = refresh else {
        return Err(UpErr::Transport(format!(
            "mcp server {} token has expired or was rejected upstream and no refresh token \
             is stored — reconnect via {}",
            server.id,
            scope.reconnect_hint(&server.id)
        )));
    };
    let form = vec![
        ("grant_type", "refresh_token".to_owned()),
        ("refresh_token", refresh),
        ("client_id", auth.client_id.clone()),
        ("client_secret", auth.client_secret.clone()),
    ];
    let body = match oauth_token_request(&state.client, &server.id, &auth.token_url, &form).await {
        Ok(body) => body,
        Err(err) => {
            // A peer pod may have refreshed concurrently and rotated the
            // refresh token out from under us; its committed row is the
            // valid credential, so re-read before reporting a failure.
            if let Ok(Some((access, _, expires_at))) =
                read_token_row(state, &server.id, scope).await
            {
                if access != before {
                    return Ok((access, expires_at));
                }
            }
            return Err(UpErr::Transport(err));
        }
    };
    let access = body["access_token"].as_str().unwrap_or_default().to_owned();
    let rotated = body
        .get("refresh_token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    let expires_at = body
        .get("expires_in")
        .and_then(serde_json::Value::as_f64)
        .filter(|seconds| seconds.is_finite())
        .map(token_expiry_after);
    if let Err(err) = write_token_row(state, &server.id, scope, &access, rotated, expires_at).await
    {
        // The token is usable even if persisting it failed; the next pod
        // read simply sees the older row and refreshes again.
        eprintln!(
            "mcp: persisting the refreshed token for {} failed: {err}",
            server.id
        );
    }
    Ok((access, expires_at))
}

async fn write_token_row(
    state: &Arc<AppState>,
    server_id: &str,
    scope: TokenScope<'_>,
    access: &str,
    refresh: Option<String>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), String> {
    use einfachllm_core::dbx::{self, Val};
    let sealed_access =
        einfachllm_core::config::encrypted_secrets::seal_mcp_token(&state.server_key, access)
            .map_err(|err| format!("mcp access token encrypt failed: {err}"))?;
    let sealed_refresh = match refresh {
        Some(raw) => Some(
            einfachllm_core::config::encrypted_secrets::seal_mcp_token(&state.server_key, &raw)
                .map_err(|err| format!("mcp refresh token encrypt failed: {err}"))?,
        ),
        None => None,
    };
    let mut tx = dbx::begin(&state.db)
        .await
        .map_err(|err| format!("mcp token store unavailable: {err}"))?;
    let ts = tx.ts_placeholder();
    // A rotation that returned no new refresh token keeps the stored one.
    let mut sql = format!(
        "UPDATE {} SET access_token = ?, expires_at = {ts}",
        scope.table()
    );
    let mut params = vec![
        Val::str(sealed_access),
        Val::opt_str(stored_ts(&tx, expires_at)),
    ];
    if let Some(refresh) = sealed_refresh {
        sql.push_str(", refresh_token = ?");
        params.push(Val::str(refresh));
    }
    sql.push_str(&format!(", updated_at = {ts} WHERE server_id = ?"));
    params.push(Val::opt_str(stored_ts(&tx, Some(chrono::Utc::now()))));
    params.push(Val::str(server_id));
    let user_scope = match scope {
        TokenScope::Deployment => None,
        TokenScope::User(user) => {
            sql.push_str(" AND user_id = ?");
            params.push(Val::str(user));
            Some(user)
        }
    };
    let outcome = tx.execute(&sql, &params).await;
    match outcome {
        Ok(_) => {
            let payload = crate::mcp_oauth::oauth_event_payload(server_id, user_scope);
            if let Err(err) = einfachllm_core::events::notify(
                &mut tx,
                einfachllm_core::events::MCP_OAUTH_CHANGED,
                Some(&payload),
            )
            .await
            {
                tx.rollback().await;
                return Err(format!("mcp token store notify failed: {err}"));
            }
            tx.commit()
                .await
                .map_err(|err| format!("mcp token store commit failed: {err}"))
        }
        Err(err) => {
            tx.rollback().await;
            Err(format!("mcp token store write failed: {err}"))
        }
    }
}

/// Render a timestamp the way each backend stores one (the A2A binder's
/// convention: Postgres carries an explicit offset, SQLite does not).
fn stored_ts(
    tx: &einfachllm_core::dbx::Tx,
    at: Option<chrono::DateTime<chrono::Utc>>,
) -> Option<String> {
    at.map(|at| {
        if tx.is_postgres() {
            at.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string()
        } else {
            at.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
        }
    })
}

/// The cached gateway→upstream session, initialized lazily. The cached config
/// snapshot is compared to the live one, so a hot-reloaded change (URL,
/// credential, …) drops a stale session on the next call.
async fn ensure_upstream(
    state: &Arc<AppState>,
    server: &McpServer,
    token: Option<&String>,
    user: Option<&str>,
) -> Result<Upstream, UpErr> {
    let key = identity_key(server, user);
    let version = state.current_config().gateway_version.clone();
    if let Some(cached) = state
        .mcp_sessions
        .lock()
        .expect("mcp session lock")
        .get(&key)
        .filter(|cached| &cached.server == server)
    {
        return Ok(cached.clone());
    }
    if let Some(upstream) = discover(state, server, &key, token, &version).await? {
        state
            .mcp_sessions
            .lock()
            .expect("mcp session lock")
            .insert(key, upstream.clone());
        return Ok(upstream);
    }
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let init = json!({
        "jsonrpc": "2.0",
        "id": sent_id,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "einfachllm", "version": version},
        },
    });
    let mut request = state
        .client
        .post(&server.base_url)
        .header("Accept", "application/json, text/event-stream")
        .json(&init);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|err| UpErr::Transport(format!("unreachable: {err}")))?;
    let status = response.status().as_u16();
    if status == 404 {
        return Err(UpErr::Http404);
    }
    if status == 401 {
        return Err(UpErr::Http401);
    }
    if status >= 400 {
        return Err(UpErr::Transport(format!("returned HTTP {status}")));
    }
    let session_id = response
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let cap = state.current_config().max_request_body_bytes;
    let reply = buffered_reply(response, &sent_id, cap).await?;
    if let Some(error) = reply.get("error").filter(|e| !e.is_null()) {
        return Err(UpErr::Transport(format!("rejected initialize: {error}")));
    }
    let negotiated = reply
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(|v| v.as_str())
        .unwrap_or(PROTOCOL_VERSION)
        .to_owned();
    let upstream = Upstream {
        server: server.clone(),
        key,
        session_id,
        protocol_version: negotiated,
    };
    // Completes the handshake. Best-effort: some servers do not require it,
    // and a failure here surfaces on the real call anyway.
    let mut notify = state
        .client
        .post(&server.base_url)
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    if let Some(token) = token {
        notify = notify.bearer_auth(token);
    }
    for (name, value) in upstream_headers(&upstream) {
        notify = notify.header(name, value);
    }
    let _ = notify.send().await;
    state
        .mcp_sessions
        .lock()
        .expect("mcp session lock")
        .insert(upstream.key.clone(), upstream.clone());
    Ok(upstream)
}

/// One JSON-RPC call to an upstream, returning its result or the open stream
/// when the reply is SSE-framed.
///
/// Two remediable faults share one retry, so a call makes at most two
/// attempts: a 404 means the upstream expired this gateway's session — drop
/// it and re-initialize; a 401 means an OAuth token went stale ahead of its
/// clock — drop the token (and the session, handshaken under it) and re-mint.
/// Both are detectable before any body byte is relayed, so the retry never
/// repeats a delivered stream.
async fn call_upstream(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    params: Option<Value>,
    user: Option<&str>,
    traceparent: Option<&str>,
) -> Result<Outcome, UpErr> {
    let extra = extra_headers(state, server, method, params.as_ref());
    match call_upstream_inner(
        state,
        server,
        method,
        params.clone(),
        user,
        traceparent,
        &extra,
    )
    .await
    {
        // The tool's schema is not known here yet, or changed: list the tools
        // for it and send the call once more. The refused one did not run.
        Err(UpErr::HeaderMismatch(_)) if method == "tools/call" => {
            Box::pin(paginate(state, server, "tools/list", "tools", "name", user)).await?;
            let extra = extra_headers(state, server, method, params.as_ref());
            call_upstream_inner(state, server, method, params, user, traceparent, &extra).await
        }
        outcome => outcome,
    }
}

fn extra_headers(
    state: &AppState,
    server: &McpServer,
    method: &str,
    params: Option<&Value>,
) -> Vec<(String, String)> {
    match params.and_then(|p| Some((p, p.get("name")?.as_str()?))) {
        Some((params, tool)) if method == "tools/call" => {
            param_headers(state, server, tool, params.get("arguments"))
        }
        _ => Vec::new(),
    }
}

/// A best-effort reachability probe for the admin
/// servers page — one bounded `ping` through the normal upstream path. An
/// in-band JSON-RPC error (ping unimplemented) still proves the upstream
/// answered; only a transport failure or the timeout counts as down.
pub(crate) async fn probe(state: &Arc<AppState>, server: &McpServer) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(3),
            call_upstream_inner(state, server, "ping", None, None, None, &[]),
        )
        .await,
        Ok(Ok(_)) | Ok(Err(UpErr::Rpc { .. }))
    )
}

async fn call_upstream_inner(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    params: Option<Value>,
    user: Option<&str>,
    traceparent: Option<&str>,
    extra: &[(String, String)],
) -> Result<Outcome, UpErr> {
    let mut last = UpErr::Transport("no attempt was made".to_owned());
    for attempt in 0..2 {
        let attempted = attempt_call(
            state,
            server,
            method,
            params.clone(),
            user,
            traceparent,
            extra,
        )
        .await;
        let fault = match attempted {
            Ok(outcome) => return Ok(outcome),
            Err(fault) => fault,
        };
        // `attempt_call` has already forgotten the session the fault was
        // observed on; a 401 also means the token itself is stale.
        match fault {
            UpErr::Http401 => {
                // The credential was already invalidated by the attempt
                // that observed the fault, under the identity it served.
                last = UpErr::Http401;
            }
            UpErr::Http404 => last = UpErr::Http404,
            other => return Err(other),
        }
        if attempt == 1 {
            return Err(last);
        }
    }
    Err(last)
}

async fn attempt_call(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    params: Option<Value>,
    user: Option<&str>,
    traceparent: Option<&str>,
    extra: &[(String, String)],
) -> Result<Outcome, UpErr> {
    // A stdio upstream speaks over its child's pipes, not HTTP: no bearer,
    // no session, and the answer is always one buffered JSON value (never
    // an event stream), so `tools/call` is served without the relay.
    if server.transport == "stdio" {
        return Ok(Outcome::Json(
            stdio_call(state, server, method, params).await?,
        ));
    }
    let (token, served) = bearer(state, server, user).await?;
    // A 401 on the handshake declares the served credential stale exactly
    // like one on the request below: without it the retry would present the
    // same dead token to `initialize` again.
    let session = match ensure_upstream(state, server, token.as_ref(), served.as_deref()).await {
        Ok(session) => session,
        Err(UpErr::Http401) => {
            invalidate_token(state, server, served.as_deref());
            return Err(UpErr::Http401);
        }
        Err(err) => return Err(err),
    };
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let params = modern::upstream_params(
        params,
        session.modern(),
        &state.current_config().gateway_version,
    );
    let mirrored = if session.modern() {
        modern::mirror_headers(method, params.as_ref())
    } else {
        Vec::new()
    };
    let mut message = json!({"jsonrpc": "2.0", "id": sent_id, "method": method});
    if let Some(params) = params {
        message["params"] = params;
    }
    let mut request = state
        .client
        .post(&server.base_url)
        .header("Accept", "application/json, text/event-stream")
        .json(&message);
    if let Some(token) = &token {
        // This gateway's own credential, never the caller's key.
        request = request.bearer_auth(token);
    }
    for (name, value) in upstream_headers(&session) {
        request = request.header(name, value);
    }
    if session.modern() {
        for (name, value) in mirrored.iter().chain(extra) {
            request = request.header(name, value);
        }
    }
    if let Some(traceparent) = traceparent {
        // `otel.propagate`: the call's span, so an upstream that traces
        // joins the client's trace. Not sent to a stdio server (no headers).
        request = request.header("traceparent", traceparent);
    }
    let response = request
        .send()
        .await
        .map_err(|err| UpErr::Transport(format!("unreachable: {err}")))?;
    let status = response.status().as_u16();
    let mut response = Some(response);
    if session.modern() && matches!(status, 400 | 404) {
        let cap = state.current_config().max_request_body_bytes;
        let refused = response.take().expect("not read yet");
        match modern_refusal(refused, cap).await {
            Some(UpErr::Http404) | None => {}
            // An answer, not a fault: what is known about the server holds.
            Some(refusal) => return Err(refusal),
        }
        drop_session(state, &session);
        return Err(UpErr::Http404);
    }
    let response = response.expect("not read yet");
    if status >= 400 {
        // Whatever the fault, the session it was observed on is not kept: a
        // session the upstream answers with an HTTP error is re-negotiated
        // on the next call rather than pinned until a reload. A 401 also
        // declares the credential that served the call stale — under the
        // served identity, so a revoked personal token never forces a
        // refresh of the shared grant.
        drop_session(state, &session);
        if status == 401 {
            invalidate_token(state, server, served.as_deref());
        }
        return Err(match status {
            404 => UpErr::Http404,
            401 => UpErr::Http401,
            _ => UpErr::Transport(format!("returned HTTP {status}")),
        });
    }
    if is_event_stream(&response) {
        return Ok(Outcome::Stream(
            Box::new(response),
            sent_id,
            Box::new(session),
            token,
        ));
    }
    let cap = state.current_config().max_request_body_bytes;
    Ok(Outcome::Json(
        buffered_reply(response, &sent_id, cap)
            .await
            .and_then(in_band)?,
    ))
}

async fn capped_body(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, UpErr> {
    let mut body = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk =
            chunk.map_err(|err| UpErr::Transport(format!("sent an unreadable body: {err}")))?;
        if cap > 0 && bytes.len() + chunk.len() > cap {
            return Err(UpErr::Transport(format!("sent a body over {cap} bytes")));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Read a reply whose framing may be either JSON or SSE, and return the
/// message matching `sent_id`. The body is read under `cap` bytes (0 for no
/// bound, like the event parser): a list page or a resource is buffered in
/// full, and an upstream must not be able to size that buffer.
async fn buffered_reply(
    response: reqwest::Response,
    sent_id: &str,
    cap: usize,
) -> Result<Value, UpErr> {
    let sse = is_event_stream(&response);
    let bytes = capped_body(response, cap).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !sse {
        let parsed: Value = serde_json::from_str(&text)
            .map_err(|_| UpErr::Transport("sent a non-JSON body".to_owned()))?;
        if !parsed.is_object() {
            return Err(UpErr::Transport("sent a malformed response".to_owned()));
        }
        // Only this request's answer is this request's answer.
        if parsed.get("id").and_then(|v| v.as_str()) != Some(sent_id)
            || (parsed.get("result").is_none() && parsed.get("error").is_none())
        {
            return Err(UpErr::Transport(
                "sent a reply that is not this request's".to_owned(),
            ));
        }
        return Ok(parsed);
    }
    for message in crate::sse::json_messages(&text) {
        if message.get("id").and_then(|v| v.as_str()) == Some(sent_id)
            && (message.get("result").is_some() || message.get("error").is_some())
        {
            return Ok(message);
        }
    }
    Err(UpErr::Transport(
        "sent no response on its stream".to_owned(),
    ))
}

/// Media-type tokens are case-insensitive: `Text/Event-Stream` is a stream.
fn is_event_stream(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
        })
}

/// A reply's result, or the in-band JSON-RPC error the upstream answered
/// with — never retried, because the upstream did answer.
fn in_band(reply: Value) -> Result<Value, UpErr> {
    match reply.get("error").filter(|e| !e.is_null()) {
        Some(error) => Err(UpErr::Rpc {
            code: error
                .get("code")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(INTERNAL_ERROR),
            message: error
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("upstream error")
                .to_owned(),
        }),
        None => Ok(reply.get("result").cloned().unwrap_or(Value::Null)),
    }
}

/// One buffered call (lists, reads, prompts): an SSE-framed reply is drained
/// and parsed. Only `tools/call` relays a stream to the client.
async fn call_buffered(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    params: Option<Value>,
    user: Option<&str>,
) -> Result<Value, UpErr> {
    match call_upstream(state, server, method, params, user, None).await? {
        Outcome::Json(result) => Ok(result),
        Outcome::Stream(response, sent_id, _, _) => {
            let cap = state.current_config().max_request_body_bytes;
            in_band(buffered_reply(*response, &sent_id, cap).await?)
        }
    }
}

/// Drain an upstream list method, prefixing each item's identifier field with
/// `{server}__`. `complete` is false only when the page cap truncated it.
pub(crate) async fn paginate(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    items_key: &str,
    name_field: &str,
    user: Option<&str>,
) -> Result<(Vec<Value>, bool), UpErr> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_LIST_PAGES {
        let params = cursor.map(|c| json!({"cursor": c}));
        let result = call_buffered(state, server, method, params, user).await?;
        let Some(page) = result.get(items_key).and_then(|p| p.as_array()) else {
            return Err(UpErr::Transport(format!("sent a malformed {method}")));
        };
        for item in page {
            let Some(name) = item.get(name_field).and_then(|n| n.as_str()) else {
                continue;
            };
            if method == "tools/list" && !note_param_headers(state, server, name, item) {
                continue;
            }
            let mut item = item.clone();
            item[name_field] = json!(format!("{}{SEP}{name}", server.id));
            items.push(item);
        }
        match result.get("nextCursor").and_then(|c| c.as_str()) {
            Some(next) if !next.is_empty() => cursor = Some(next.to_owned()),
            _ => return Ok((items, true)),
        }
    }
    eprintln!(
        "mcp: server {} returned more than {MAX_LIST_PAGES} {method} pages; list truncated",
        server.id
    );
    Ok((items, false))
}

/// The identity that will serve this caller on `server`, decided the way
/// `bearer` will decide it, but read-only: a fresh positive cache entry or a
/// stored row names the user, everything else names the deployment
/// credential. The tools cache keys by it, so a list fetched under the
/// deployment credential is never served to a user who just connected under
/// their own account — their next list fetches and caches under their own
/// identity.
async fn serving_user(
    state: &Arc<AppState>,
    server: &McpServer,
    user: Option<&str>,
) -> Option<String> {
    let delegated = server.auth.as_ref().is_some_and(McpOAuth::delegated);
    if !delegated {
        return None;
    }
    let user = user?;
    let key = (server.id.clone(), user.to_owned());
    // A fresh positive entry serves the user; a fresh negative entry says the
    // user has no token (deployment identity serves); an expired entry or a
    // miss must read the store, exactly as `user_token` does. Treating an
    // expired negative entry as "not connected" while `user_token` loads a
    // newly connected row would cache that user's private tool list under the
    // deployment key.
    let cached = {
        let tokens = state.mcp_user_tokens.lock().expect("mcp user token lock");
        tokens.get(&key).map(|(entry, at)| match entry {
            Some(_) => Some(true),
            None if at.elapsed().as_secs_f64() < USER_TOKEN_NEG_TTL => Some(false),
            None => None,
        })
    };
    if let Some(connected) = cached.flatten() {
        return connected.then(|| user.to_owned());
    }
    // Neither cached state: read the store once. The follow-up call caches
    // the token either way, so this read is the cold path, not the steady one.
    match read_token_row(state, &server.id, TokenScope::User(user)).await {
        Ok(Some(_)) => Some(user.to_owned()),
        _ => None,
    }
}

/// This upstream's tools, namespaced, served from a short per-pod TTL cache
/// when warm. Only a complete list is cached — a truncated or failed fetch is
/// never stored, so a transient fault cannot be pinned for the whole TTL.
///
/// The cache is keyed by the identity that served the fetch (`serving_user`
/// previewing `bearer`'s decision), not by the requesting user alone: a
/// not-connected user shares the deployment identity's list instead of
/// fragmenting it per user, and connecting their own account changes the key,
/// so their next list is fetched fresh under their own credential.
async fn list_tools(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    server: &McpServer,
    user: Option<&str>,
) -> Result<Vec<Value>, UpErr> {
    let served = serving_user(state, server, user).await;
    let key = identity_key(server, served.as_deref());
    let mut catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
    let ttl = cfg.mcp_tools_list_ttl_secs;
    if ttl > 0.0 {
        if let Some(entry) = state
            .mcp_tools
            .lock()
            .expect("mcp tools lock")
            .get(&key)
            .filter(|e| {
                &e.server == server
                    && e.at.elapsed().as_secs_f64() < ttl
                    && e.catalog_revision == catalog.revision
            })
        {
            return Ok(entry.tools.clone());
        }
    }
    let (mut tools, mut complete) =
        paginate(state, server, "tools/list", "tools", "name", user).await?;
    // Every refill — never a cache hit — feeds the catalog writer with the
    // names and fingerprints as fetched, before any ceiling: the catalog is
    // the union of what the upstream shows, the ceilings stay separate.
    let seen = discovery(server, &tools);
    if server.on_tool_change == "pending"
        && seen.tools.iter().any(|t| !catalog.confirms(&server.id, t))
    {
        // A definition the snapshot does not know may be a changed one:
        // have it judged now, not after the agent has read it.
        if let Err(err) = apply_discovery(state, &seen).await {
            eprintln!("mcp catalog write failed: {err}");
        }
        catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
        // Whatever is still unconfirmed (the database did not answer) stays
        // out of this list, and the list out of the cache.
        let unconfirmed: HashSet<String> = seen
            .tools
            .iter()
            .filter(|t| !catalog.confirms(&server.id, t))
            .map(|t| format!("{}{SEP}{}", server.id, t.name))
            .collect();
        if !unconfirmed.is_empty() {
            complete = false;
            tools.retain(|t| {
                t.get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| !unconfirmed.contains(n))
            });
        }
    } else {
        queue_discovery(state, seen);
    }
    if !server.allowed_tools.is_empty() {
        // The server-wide ceiling, applied before caching; the entry's config
        // snapshot invalidates it when the allowlist changes.
        let allowed: HashSet<String> = server
            .allowed_tools
            .iter()
            .map(|name| format!("{}{SEP}{name}", server.id))
            .collect();
        tools.retain(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| allowed.contains(n))
        });
    }
    // The catalog gate, after the ceiling and before caching: a pending or
    // blocked tool is not listed, and on a pending server an unknown name
    // fails closed. The entry carries the revision it was filtered under.
    let prefix = format!("{}{SEP}", server.id);
    tools.retain(|t| {
        t.get("name")
            .and_then(|n| n.as_str())
            .and_then(|n| n.strip_prefix(&prefix))
            .is_some_and(|bare| catalog_visible(server, &catalog, bare))
    });
    // An admin's high-risk mark, under the same revision as the gate.
    for tool in tools.iter_mut() {
        if let Some(schema) = tool.get_mut("inputSchema") {
            modern::strip_param_headers(schema);
        }
        let risky = tool
            .get("name")
            .and_then(|n| n.as_str())
            .and_then(|n| n.strip_prefix(&prefix))
            .is_some_and(|bare| catalog.is_high_risk(&server.id, bare));
        if risky {
            annotate_high_risk(tool);
        }
    }
    if ttl > 0.0 && complete {
        state.mcp_tools.lock().expect("mcp tools lock").insert(
            key,
            ToolsEntry {
                server: server.clone(),
                tools: tools.clone(),
                at: Instant::now(),
                catalog_revision: catalog.revision,
            },
        );
    }
    Ok(tools)
}

// --------------------------------------------------------------------------- //
// client-facing endpoint
// --------------------------------------------------------------------------- //

/// `POST /mcp`: the JSON-RPC endpoint.
pub async fn endpoint(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let arrived = Instant::now();
    let request_id = einfachllm_core::errors::request_id(&headers);
    let principal = match state
        .authenticate(&headers, einfachllm_core::oauth::Surface::Mcp)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            proxy::audit_auth_failure(&state, &headers, &err, "/mcp", &request_id);
            let challenge = crate::oauth_api::mcp_www_authenticate(&state, &err);
            let mut resp = proxy::auth_error_response(err, &request_id);
            if let Some(www) = challenge {
                if let Ok(val) = axum::http::HeaderValue::from_str(&www) {
                    resp.headers_mut()
                        .insert(axum::http::header::WWW_AUTHENTICATE, val);
                }
            }
            return resp;
        }
    };
    if let Some(denied) = proxy::ip_denied(
        &state,
        &principal,
        &headers,
        &proxy::client_host(&state, peer, &headers),
        "/mcp",
        &request_id,
    ) {
        return denied;
    }
    if principal.allowlist_unparseable {
        return proxy::unreadable_allowlist(&request_id);
    }
    let config = state.current_config();
    if config.mcp_registry.is_empty() {
        // The same optional-surface convention as SSO and SCIM.
        return einfachllm_core::errors::error_response(
            StatusCode::NOT_FOUND,
            "not_found_error",
            "MCP gateway is not configured",
            &request_id,
        );
    }
    let raw = match proxy::read_request_body(body, config.max_request_body_bytes, &request_id).await
    {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };

    let meta = proxy::CallMeta::new(&state, &headers, &config, arrived, None)
        .with_chain_session(&principal);
    let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
        return rpc_error(
            Value::Null,
            PARSE_ERROR,
            "request body is not valid JSON",
            None,
        );
    };
    if parsed.is_array() {
        // JSON-RPC batching was removed in MCP 2025-06-18.
        return rpc_error(
            Value::Null,
            INVALID_REQUEST,
            "JSON-RPC batching is not supported",
            None,
        );
    }
    let Some(object) = parsed.as_object() else {
        return rpc_error(Value::Null, INVALID_REQUEST, "not a JSON-RPC request", None);
    };
    let Some(method) = object.get("method").and_then(|m| m.as_str()) else {
        // A JSON-RPC *response* (to a request this gateway never makes, since
        // server-to-client requests are refused upstream) is accepted, as the
        // transport prescribes, and has nothing to be routed to.
        if object.contains_key("result") || object.contains_key("error") {
            return StatusCode::ACCEPTED.into_response();
        }
        return rpc_error(Value::Null, INVALID_REQUEST, "not a JSON-RPC request", None);
    };
    // A notification expects no reply, and this gateway is sessionless toward
    // clients, so there is no state to update either.
    let Some(rpc_id) = object.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let params = match object.get("params") {
        Some(params) if params.is_object() => params.clone(),
        _ => json!({}),
    };
    let client = match modern::detect(
        &headers,
        &rpc_id,
        method,
        &params,
        &SUPPORTED_PROTOCOL_VERSIONS,
        &config.gateway_version,
        config.mcp_tools_list_ttl_secs,
    ) {
        Ok(client) => client,
        Err(refusal) => return *refusal,
    };
    let client = client.as_ref();
    let params = modern::accepted_params(client, params);

    match (method, client) {
        ("initialize", None) => {
            return initialize_result(rpc_id, &params, &config.gateway_version);
        }
        ("ping", None) => return rpc_result(rpc_id, json!({})),
        ("server/discover", Some(client)) => {
            return rpc_result(
                rpc_id,
                client.discovery(&SUPPORTED_PROTOCOL_VERSIONS, capabilities()),
            );
        }
        _ => {}
    }

    let active_skill = match crate::tool_gate::load_active_skill(
        &state,
        &config,
        &principal,
        &headers,
        &request_id,
    )
    .await
    {
        Ok(skill) => skill,
        Err(refusal) => {
            let code = if refusal.status == StatusCode::SERVICE_UNAVAILABLE {
                INTERNAL_ERROR
            } else {
                SKILL_ERROR
            };
            return rpc_error(rpc_id, code, &refusal.message, None);
        }
    };

    let servers: Vec<McpServer> = reachable_servers(&config, &principal, active_skill.as_deref())
        .into_iter()
        .cloned()
        .collect();
    match method {
        "tools/list" => {
            // The per-server cache is key-independent, so the key's tool
            // patterns filter the aggregate here — an agent never plans with
            // a tool its calls would be denied.
            // Concurrently, so the answer takes as long as the slowest
            // upstream rather than the sum — a dead server costs its
            // timeout once, not once per server after it.
            let user = principal.connection_user();
            let fetches: Vec<_> = servers
                .iter()
                .map(|server| async {
                    let _permit = LIST_FETCHES.acquire().await;
                    list_tools(&state, &config, server, user).await
                })
                .collect();
            let fetched: Vec<Result<Vec<Value>, UpErr>> = futures_util::stream::iter(fetches)
                .buffered(FETCH_CONCURRENCY)
                .collect()
                .await;
            let mut items = Vec::new();
            for (server, tools) in servers.iter().zip(fetched) {
                match tools {
                    Ok(tools) => items.extend(tools.into_iter().filter(|t| {
                        t.get("name").and_then(|n| n.as_str()).is_some_and(|n| {
                            // The policy gate runs once per tool, like the
                            // key patterns: an agent never plans with a
                            // tool its calls would be denied.
                            policy_denial(
                                &config.tool_access_policies,
                                config.default_tool_access_policy.as_deref(),
                                &principal,
                                &server.id,
                                n,
                            )
                            .is_none()
                                && tool_allowed(&principal, n)
                                && active_skill
                                    .as_deref()
                                    .is_none_or(|skill| skill.permits_mcp_tool(&server.id, n))
                        })
                    })),
                    Err(err) => {
                        eprintln!(
                            "mcp: skipping server {} in tools/list: {}",
                            server.id,
                            err.message(&server.id)
                        );
                    }
                }
            }
            rpc_result(rpc_id, shaped(client, method, json!({"tools": items})))
        }
        "resources/list" => {
            scatter(
                &state,
                client,
                rpc_id,
                &servers,
                method,
                "resources",
                "uri",
                principal.connection_user(),
            )
            .await
        }
        "resources/templates/list" => {
            scatter(
                &state,
                client,
                rpc_id,
                &servers,
                method,
                "resourceTemplates",
                "uriTemplate",
                principal.connection_user(),
            )
            .await
        }
        "prompts/list" => {
            scatter(
                &state,
                client,
                rpc_id,
                &servers,
                method,
                "prompts",
                "name",
                principal.connection_user(),
            )
            .await
        }
        "tools/call" => {
            // Authorization first, then rate limits, then budgets — the
            // same order as `/v1`: a call the key may not make is refused
            // before it spends a unit of any allowance, and the ceilings'
            // audit rows carry a validated tool name.
            let Some(target) = params.get("name").and_then(|n| n.as_str()) else {
                return rpc_error(
                    rpc_id,
                    INVALID_PARAMS,
                    "tools/call requires a string 'name'",
                    None,
                );
            };
            // The argument policy, checked while the routing result is still
            // at hand. Authorization-shaped, so it runs before any ceiling:
            // a denied call spends nothing. A matching `block` rule takes
            // the call wherever it sits in config order — it denies in-band
            // (audited, unbilled); only when none blocks does a `log` match
            // let it through (audited). The matched argument value is
            // never recorded; the audit target is the namespaced tool name.
            let (rule_server, bare_tool) = match resolve(
                &state,
                &config,
                &principal,
                &servers,
                active_skill.as_deref(),
                method,
                "tool",
                target,
                &rpc_id,
                &request_id,
            ) {
                Ok(routed) => routed,
                Err(denial) => return denial,
            };
            match einfachllm_core::mcp_arg::evaluate(
                &rule_server.arg_rules,
                bare_tool,
                params.get("arguments"),
            ) {
                Some(einfachllm_core::mcp_arg::ArgAction::Block) => {
                    audit(
                        &state,
                        &principal,
                        "error",
                        "mcp.arg.denied",
                        target,
                        &request_id,
                    );
                    return rpc_error(
                        rpc_id,
                        ARG_POLICY_ERROR,
                        "tool call denied by argument policy",
                        None,
                    );
                }
                Some(einfachllm_core::mcp_arg::ArgAction::Log) => {
                    audit(
                        &state,
                        &principal,
                        "success",
                        "mcp.arg.log",
                        target,
                        &request_id,
                    );
                }
                None => {}
            }
            if let Some((_layer, action)) = crate::tool_gate::arg_rule_verdict(
                &config,
                &principal,
                einfachllm_core::policy::tool_access::ArgRuleScope::McpTool,
                target,
                params.get("arguments"),
            ) {
                match action {
                    einfachllm_core::mcp_arg::ArgAction::Block => {
                        audit(
                            &state,
                            &principal,
                            "error",
                            "mcp.arg.denied",
                            target,
                            &request_id,
                        );
                        return rpc_error(
                            rpc_id,
                            ARG_POLICY_ERROR,
                            "tool call denied by argument policy",
                            None,
                        );
                    }
                    einfachllm_core::mcp_arg::ArgAction::Log => {
                        audit(
                            &state,
                            &principal,
                            "success",
                            "mcp.arg.log",
                            target,
                            &request_id,
                        );
                    }
                }
            }
            // The team's guardrail policy over the arguments: after the
            // argument rules (which saw them as sent) and before the
            // ceilings, so a blocked call spends nothing; a redaction is
            // what the upstream receives.
            let redacted_params = match guard_arguments(
                &state,
                &config,
                &principal,
                target,
                &params,
                "tool call",
                &request_id,
            )
            .await
            {
                Ok(redacted) => redacted,
                Err(refusal) => return refusal.response(rpc_id),
            };
            let call_params = redacted_params.as_ref().unwrap_or(&params);
            if let Some(denial) = rate_limited(
                &state,
                &config,
                &principal,
                rpc_id.clone(),
                target,
                &request_id,
            )
            .await
            {
                return denial;
            }
            let spends = match over_budget(
                &state,
                &config,
                &principal,
                meta.session_id.as_deref(),
                rpc_id.clone(),
                target,
                &request_id,
            )
            .await
            {
                Ok(spends) => spends,
                Err(denial) => return denial,
            };
            proxy_call(
                &state,
                &config,
                &principal,
                client,
                rpc_id,
                method,
                call_params,
                "name",
                "tool",
                &servers,
                active_skill.as_deref(),
                &request_id,
                &meta,
                Some(&spends),
            )
            .await
        }
        "resources/read" => {
            // A read carries client text only when it answers the server's
            // question; then it is held to the same policy as a call.
            let mut redacted_params = None;
            if let (Some(target), Some(_)) = (
                params.get("uri").and_then(Value::as_str),
                params.get("inputResponses"),
            ) {
                if let Err(denial) = resolve(
                    &state,
                    &config,
                    &principal,
                    &servers,
                    active_skill.as_deref(),
                    method,
                    "resource",
                    target,
                    &rpc_id,
                    &request_id,
                ) {
                    return denial;
                }
                redacted_params = match guard_arguments(
                    &state,
                    &config,
                    &principal,
                    target,
                    &params,
                    "resource arguments",
                    &request_id,
                )
                .await
                {
                    Ok(redacted) => redacted,
                    Err(refusal) => return refusal.response(rpc_id),
                };
            }
            proxy_call(
                &state,
                &config,
                &principal,
                client,
                rpc_id,
                method,
                redacted_params.as_ref().unwrap_or(&params),
                "uri",
                "resource",
                &servers,
                active_skill.as_deref(),
                &request_id,
                &meta,
                // Unpriced: no reservation to take.
                None,
            )
            .await
        }
        "prompts/get" => {
            // Prompt arguments leave for the upstream like a tool call's. A
            // missing or unreachable prompt is refused first, as it always
            // was, so the guardrail only runs for one that would be sent.
            let mut redacted_params = None;
            if let Some(target) = params.get("name").and_then(Value::as_str) {
                if let Err(denial) = resolve(
                    &state,
                    &config,
                    &principal,
                    &servers,
                    active_skill.as_deref(),
                    method,
                    "prompt",
                    target,
                    &rpc_id,
                    &request_id,
                ) {
                    return denial;
                }
                redacted_params = match guard_arguments(
                    &state,
                    &config,
                    &principal,
                    target,
                    &params,
                    "prompt arguments",
                    &request_id,
                )
                .await
                {
                    Ok(redacted) => redacted,
                    Err(refusal) => return refusal.response(rpc_id),
                };
            }
            proxy_call(
                &state,
                &config,
                &principal,
                client,
                rpc_id,
                method,
                redacted_params.as_ref().unwrap_or(&params),
                "name",
                "prompt",
                &servers,
                active_skill.as_deref(),
                &request_id,
                &meta,
                // Unpriced: no reservation to take.
                None,
            )
            .await
        }
        "subscriptions/listen" if client.is_some() => open_stream(
            &state,
            servers.iter().map(|s| s.id.clone()).collect(),
            Some(modern::Subscription::new(rpc_id, &params)),
            &request_id,
        ),
        _ => {
            let message = format!(
                "method {} is not supported",
                einfachllm_core::textfmt::quote(method)
            );
            if client.is_some() {
                modern::error(
                    StatusCode::NOT_FOUND,
                    &rpc_id,
                    METHOD_NOT_FOUND,
                    &message,
                    None,
                )
            } else {
                rpc_error(rpc_id, METHOD_NOT_FOUND, &message, None)
            }
        }
    }
}

/// The aggregate capability set, whatever the revision.
fn capabilities() -> Value {
    json!({
        "tools": {"listChanged": true},
        "resources": {"listChanged": true, "subscribe": false},
        "prompts": {"listChanged": true},
    })
}

/// A result in the form the client's revision wants.
fn shaped(client: Option<&Modern>, method: &str, result: Value) -> Value {
    match client {
        Some(client) => client.shape(method, result),
        None => result,
    }
}

/// Answer the connection handshake directly — it is never proxied. This
/// gateway negotiates its own version and advertises the aggregate capability
/// set; upstream handshakes happen independently, lazily, on first use.
fn initialize_result(rpc_id: Value, params: &Value, gateway_version: &str) -> Response {
    let version = negotiated(params.get("protocolVersion").and_then(|v| v.as_str()));
    rpc_result(
        rpc_id,
        json!({
            "protocolVersion": version,
            "capabilities": capabilities(),
            "serverInfo": {"name": "einfachllm", "version": gateway_version},
        }),
    )
}

/// Echo the client's protocol version when this gateway speaks it, else pin
/// it to the current revision.
fn negotiated(requested: Option<&str>) -> &str {
    match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => PROTOCOL_VERSION,
    }
}

/// Fail-safe scatter-gather across the key's servers: an offline or broken
/// upstream is skipped and logged, so the answer is a partial list rather
/// than an error.
#[allow(clippy::too_many_arguments)]
async fn scatter(
    state: &Arc<AppState>,
    client: Option<&Modern>,
    rpc_id: Value,
    servers: &[McpServer],
    method: &str,
    items_key: &str,
    name_field: &str,
    user: Option<&str>,
) -> Response {
    let fetches: Vec<_> = servers
        .iter()
        .map(|server| async {
            let _permit = LIST_FETCHES.acquire().await;
            paginate(state, server, method, items_key, name_field, user).await
        })
        .collect();
    let fetched: Vec<Result<(Vec<Value>, bool), UpErr>> = futures_util::stream::iter(fetches)
        .buffered(FETCH_CONCURRENCY)
        .collect()
        .await;
    let mut items = Vec::new();
    for (server, page) in servers.iter().zip(fetched) {
        match page {
            Ok((page, _)) => items.extend(page),
            Err(err) => eprintln!(
                "mcp: skipping server {} in {method}: {}",
                server.id,
                err.message(&server.id)
            ),
        }
    }
    rpc_result(rpc_id, shaped(client, method, json!({ items_key: items })))
}

/// The MCP ceilings: the key's own and the team's inline one, then the named
/// policies. Every denial is `-32001` carrying `retry_after`, and none of
/// them reaches an upstream. Listing and reads stay free and ungated.
async fn rate_limited(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    p: &Principal,
    rpc_id: Value,
    target: &str,
    request_id: &str,
) -> Option<Response> {
    let deny = |action: String, scope: String, retry_after: f64| {
        audit(state, p, "error", &action, target, request_id);
        Some(rpc_error(
            rpc_id.clone(),
            RATE_LIMIT_ERROR,
            &format!("tool call rate limit exceeded ({scope})"),
            Some(json!({"retry_after": retry_after})),
        ))
    };
    let catalog = proxy::policy_catalog(cfg);
    let attachments = proxy::attachments(p);
    if let Err(err) = state.scoped_limiter.check_mcp(&catalog, &attachments).await {
        return deny(
            format!("mcp.ratelimit.policy.{}", err.scope),
            err.scope.clone(),
            err.retry_after,
        );
    }
    None
}

/// The lifetime budget and the windowed cost policies, in that order. Soft,
/// like `/v1`: the crossing call completes and the next one is denied. The
/// empty model name is deliberate — a tool is not a model, so only the
/// caller-scoped ceilings can match.
async fn over_budget(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    p: &Principal,
    session_id: Option<&str>,
    rpc_id: Value,
    target: &str,
    request_id: &str,
) -> Result<einfachllm_core::limits::cost::BudgetReading, Response> {
    let catalog = proxy::policy_catalog(cfg);
    // The `budget` policies' windows: a tool call is not a model, so the
    // model scope is empty and only the caller's own windows apply.
    match proxy::check_budgets(state, &catalog, p, "", session_id, chrono::Utc::now()).await {
        Ok(reading) => Ok(reading),
        Err(err) => {
            audit(
                state,
                p,
                "error",
                &format!("mcp.budget.{}", err.scope),
                target,
                request_id,
            );
            Err(rpc_error(
                rpc_id,
                BUDGET_ERROR,
                &format!("budget exceeded ({})", err.scope),
                None,
            ))
        }
    }
}

/// Route a namespaced invocation to its upstream, strip the `{server}__`
/// prefix and relay. One audit event per call, carrying the namespaced
/// identifier only — never arguments or results.
#[allow(clippy::too_many_arguments)]
async fn proxy_call(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    p: &Arc<Principal>,
    // The client's side of the newer revision, when it speaks that one.
    client: Option<&Modern>,
    rpc_id: Value,
    method: &str,
    params: &Value,
    key: &str,
    noun: &str,
    servers: &[McpServer],
    active_skill: Option<&skills::SkillRow>,
    request_id: &str,
    // The call's session/agent tags and its place in the client's trace.
    meta: &proxy::CallMeta,
    // The figures the budget was just checked against, for the in-flight
    // reservation. `None` on the unpriced methods, which take no hold.
    spends: Option<&einfachllm_core::limits::cost::BudgetReading>,
) -> Response {
    let Some(ident) = params.get(key).and_then(|v| v.as_str()) else {
        return rpc_error(
            rpc_id,
            INVALID_PARAMS,
            &format!(
                "{method} requires a string {}",
                einfachllm_core::textfmt::quote(key)
            ),
            None,
        );
    };
    let (server, rest) = match resolve(
        state,
        cfg,
        p,
        servers,
        active_skill,
        method,
        noun,
        ident,
        &rpc_id,
        request_id,
    ) {
        Ok(routed) => routed,
        Err(denied) => return denied,
    };
    let scope = modern::StateScope {
        key_id: &p.key_id,
        user: p.upstream_user(),
        server: &server.id,
        method,
        target: ident,
    };
    let mut forward = params.clone();
    forward[key] = json!(rest);
    if let Some(sealed) = params.get("requestState") {
        let opened = sealed
            .as_str()
            .filter(|_| client.is_some() && !state.server_key.is_empty())
            .and_then(|sealed| {
                scope.open(sealed, chrono::Utc::now().timestamp(), &state.server_key)
            });
        let Some(opened) = opened else {
            audit(state, p, "error", "mcp.state.denied", ident, request_id);
            return rpc_error(
                rpc_id,
                INVALID_PARAMS,
                "'requestState' is not one this gateway gave out for this request, or it expired",
                None,
            );
        };
        forward["requestState"] = json!(opened);
    }
    if method == "tools/call" {
        // The per-server ceiling from a named policy, checked here because
        // the target is only known after routing. The key and team ceilings
        // were enforced before dispatch.
        if let Err(err) = state
            .scoped_limiter
            .check_upstream(
                server
                    .limit_policy
                    .as_deref()
                    .and_then(|name| cfg.limit_policies.get(name)),
                einfachllm_core::limits::scoped::Upstream {
                    id: &server.id,
                    prefix: "mcp",
                    scope: "server",
                },
            )
            .await
        {
            audit(
                state,
                p,
                "error",
                "mcp.ratelimit.policy.server",
                ident,
                request_id,
            );
            return rpc_error(
                rpc_id,
                RATE_LIMIT_ERROR,
                &format!("tool call rate limit exceeded ({})", err.scope),
                Some(json!({"retry_after": err.retry_after})),
            );
        }
    }

    // The in-flight reservation. `/v1` holds a request's worst-case cost from
    // admission until its spend is registered, so concurrent requests see one
    // another; without it every call arriving while another is in flight reads
    // the same pre-call spend and every one of them passes. Here the price is
    // known before dispatch, so the hold is exact rather than an estimate.
    //
    // `reserve` re-runs the budget predicate under the holds lock, which is
    // what makes the earlier check and this one atomic together.
    let hold = match (method, spends) {
        ("tools/call", Some(spends)) => {
            match state.meter.reserve(
                &p.key_id,
                einfachllm_core::metering::caller_scopes_with_session(
                    p,
                    "",
                    meta.session_id.as_deref(),
                ),
                spends,
                server.tool_price(rest),
                cfg.budget_hold_secs,
            ) {
                Ok(hold) => hold,
                Err(err) => {
                    audit(
                        state,
                        p,
                        "error",
                        &format!("mcp.budget.{}", err.scope),
                        ident,
                        request_id,
                    );
                    return rpc_error(
                        rpc_id,
                        BUDGET_ERROR,
                        &format!("budget exceeded ({})", err.scope),
                        None,
                    );
                }
            }
        }
        _ => None,
    };

    let mut meta = meta.clone();
    let started = Instant::now();
    let (upstream_span, traceparent) = meta.upstream_sending(state, started);
    let outcome = if method == "tools/call" {
        call_upstream(
            state,
            server,
            method,
            Some(forward),
            p.connection_user(),
            traceparent.as_deref(),
        )
        .await
    } else {
        call_buffered(state, server, method, Some(forward), p.connection_user())
            .await
            .map(Outcome::Json)
    };
    meta.timeline.upstream_answered(
        started,
        upstream_span,
        vec![
            ("mcp.server", server.id.clone()),
            ("mcp.tool", rest.to_owned()),
        ],
        outcome.is_ok().then_some(200),
    );
    let result = match outcome {
        Ok(Outcome::Stream(response, sent_id, session, token)) => {
            // Only `tools/call` relays a stream; the reply is forwarded
            // event-wise so progress notifications reach the client as they
            // arrive, and the outcome is settled when the stream ends.
            return stream_relay(
                state,
                p.clone(),
                client.cloned(),
                state.guardrail_pipeline(cfg),
                server,
                *response,
                sent_id,
                rpc_id,
                ident,
                rest,
                request_id,
                hold,
                (*session, token),
                started,
                meta,
            );
        }
        Ok(Outcome::Json(result)) => result,
        Err(UpErr::Rpc { code, message }) => {
            audit(state, p, "error", "mcp.call", ident, request_id);
            if method == "tools/call" {
                record_tool_failure(state, p, server, ident, request_id, started, &meta);
            }
            return rpc_error(rpc_id, code, &message, None);
        }
        Err(UpErr::MissingCapability { message, data }) => {
            audit(state, p, "error", "mcp.call", ident, request_id);
            if method == "tools/call" {
                record_tool_failure(state, p, server, ident, request_id, started, &meta);
            }
            return modern::error(
                if client.is_some() {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                },
                &rpc_id,
                modern::MISSING_CAPABILITY,
                &message,
                Some(data),
            );
        }
        Err(err) => {
            audit(state, p, "error", "mcp.call", ident, request_id);
            if method == "tools/call" {
                record_tool_failure(state, p, server, ident, request_id, started, &meta);
            }
            eprintln!("mcp: {method} {ident} failed: {}", err.message(&server.id));
            return rpc_error(
                rpc_id,
                INTERNAL_ERROR,
                &format!("upstream MCP server '{}' is unavailable", server.id),
                None,
            );
        }
    };
    if modern::result_kind(&result) != modern::ResultKind::Complete {
        // Nothing has run to its end, so nothing is billed: dropping the hold
        // gives the reservation back.
        drop(hold);
        return match interim(
            state,
            &state.guardrail_pipeline(cfg),
            p,
            client,
            &scope,
            &result,
            request_id,
        )
        .await
        {
            Ok(result) => {
                audit(state, p, "success", INPUT_REQUIRED, ident, request_id);
                rpc_result(rpc_id, result)
            }
            Err(refusal) => {
                audit(state, p, "error", "mcp.call", ident, request_id);
                if method == "tools/call" {
                    record_tool_failure(state, p, server, ident, request_id, started, &meta);
                }
                refusal.response(rpc_id)
            }
        };
    }
    audit(state, p, "success", "mcp.call", ident, request_id);
    if method == "tools/call" {
        let outcome = (reports_tool_error(&result), started);
        record_tool_call(
            state, p, server, ident, rest, hold, request_id, false, outcome, &meta,
        );
    }
    // The answer reaches the model next: the team's guardrail policy runs
    // over it before it leaves. The call is billed above whatever happens
    // here — the upstream ran it.
    let high_risk = method == "tools/call" && tool_is_high_risk(state, server, rest);
    let resp = if let Some((extractor, label)) = result_guard(method) {
        match guard(
            state,
            &state.guardrail_pipeline(cfg),
            p,
            ident,
            &result,
            extractor,
            GuardStage::Result(label),
            request_id,
        )
        .await
        {
            Ok(mut guarded) => {
                if high_risk {
                    mark_high_risk(&mut guarded);
                }
                rpc_result(rpc_id, shaped(client, method, guarded))
            }
            Err(refusal) => refusal.response(rpc_id),
        }
    } else {
        let mut result = result;
        if high_risk {
            mark_high_risk(&mut result);
        }
        rpc_result(rpc_id, shaped(client, method, result))
    };
    if method == "tools/call" {
        proxy::with_cost_headers(
            resp,
            state,
            cfg,
            p,
            meta.session_id.as_deref(),
            Some(server.tool_price(rest)),
            "exact",
        )
        .await
    } else {
        resp
    }
}

/// Whether the serving catalog marks this tool high risk.
fn tool_is_high_risk(state: &AppState, server: &McpServer, bare: &str) -> bool {
    state
        .mcp_catalog
        .read()
        .expect("mcp catalog lock")
        .is_high_risk(&server.id, bare)
}

/// Settles a relayed `tools/call` however its stream ends. The happy path
/// bills and disarms it; a client that abandons the stream mid-way drops the
/// body and with it this guard, whose `Drop` records the error row — the
/// upstream ran the tool either way, and a call nobody records is a call
/// nobody can account for. The hold is released by its own guard.
struct Settlement {
    state: Arc<AppState>,
    principal: Arc<Principal>,
    server: McpServer,
    ident: String,
    tool: String,
    request_id: String,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    done: bool,
    /// When the call was sent upstream: the outcome's duration.
    started: Instant,
    meta: proxy::CallMeta,
}

impl Settlement {
    fn success(mut self, tool_error: bool) {
        self.done = true;
        audit(
            &self.state,
            &self.principal,
            "success",
            "mcp.call",
            &self.ident,
            &self.request_id,
        );
        record_tool_call(
            &self.state,
            &self.principal,
            &self.server,
            &self.ident,
            &self.tool,
            self.hold.take(),
            &self.request_id,
            true,
            (tool_error, self.started),
            &self.meta,
        );
    }

    /// The server wants input first: recorded, not billed. The hold goes with
    /// `self`.
    fn asked(mut self) {
        self.done = true;
        audit(
            &self.state,
            &self.principal,
            "success",
            INPUT_REQUIRED,
            &self.ident,
            &self.request_id,
        );
    }

    fn failure(mut self) {
        self.done = true;
        audit(
            &self.state,
            &self.principal,
            "error",
            "mcp.call",
            &self.ident,
            &self.request_id,
        );
        record_tool_failure(
            &self.state,
            &self.principal,
            &self.server,
            &self.ident,
            &self.request_id,
            self.started,
            &self.meta,
        );
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        if !self.done {
            audit(
                &self.state,
                &self.principal,
                "error",
                "mcp.call",
                &self.ident,
                &self.request_id,
            );
        }
    }
}

/// Route a namespaced identifier to the server it names, or the denial the
/// caller gets. Every refusal — a name without the separator, a server that
/// is not configured, one outside this key's reach, and for `tools/call` a
/// tool outside the server's or the key's allowlist — reads the same
/// `unknown {noun}`, so a caller cannot probe the configured set; the audit
/// trail still records each policy denial (an unconfigured server is not
/// one). Run before any ceiling is charged, and again on the call path.
#[allow(clippy::too_many_arguments)]
fn resolve<'a>(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    p: &Principal,
    servers: &'a [McpServer],
    active_skill: Option<&skills::SkillRow>,
    method: &str,
    noun: &str,
    ident: &'a str,
    rpc_id: &Value,
    request_id: &str,
) -> Result<(&'a McpServer, &'a str), Response> {
    // Every refusal reads the same `unknown {noun}`, so a caller cannot probe
    // the configured set. The audit trail is where the reason lives: the
    // action carries it (`mcp.denied.allowlist`, `.region`, `.tool`,
    // `.key_tool`), so an auditor can tell a scoped-out key from a probing
    // agent without the caller learning anything it did not already send.
    let unknown = |reason: Option<&str>| {
        if let Some(reason) = reason {
            audit(
                state,
                p,
                "error",
                &format!("mcp.denied.{reason}"),
                ident,
                request_id,
            );
        }
        rpc_error(
            rpc_id.clone(),
            INVALID_PARAMS,
            &format!("unknown {noun}: {ident}"),
            None,
        )
    };
    let Some((server_id, rest)) = ident.split_once(SEP) else {
        return Err(unknown(None));
    };
    let Some(server) = servers.iter().find(|s| s.id == server_id) else {
        // Only a server the deployment knows but withheld is a policy denial
        // worth a row; an unconfigured id is not audited, or any caller could
        // flood the trail with them.
        let Some(configured) = cfg.mcp_registry.iter().find(|s| s.id == server_id) else {
            return Err(unknown(None));
        };
        // The filter that withheld it is the audit reason; `reach` is the
        // defensive catch-all for a server the shared gate would admit.
        let reason = reach_denial(cfg, p, active_skill, configured)
            .map_or("reach", ReachDenial::audit_reason);
        return Err(unknown(Some(reason)));
    };
    if method == "tools/call" {
        // The reason rides the audit row only, never the client's error — a
        // catalog or policy denial reads exactly like an unknown tool.
        let catalog = state.mcp_catalog.read().expect("mcp catalog lock").clone();
        if let Some(denial) = tool_denial(cfg, &catalog, p, active_skill, server, rest, ident) {
            return Err(unknown(Some(denial.reason())));
        }
    }
    Ok((server, rest))
}

/// The audit action of a call that came back asking the client for input.
const INPUT_REQUIRED: &str = "mcp.input_required";

/// An `input_required` result as the client may have it: only questions the
/// client declared it can answer, run through the team's guardrails like any
/// other upstream text, and the server's state sealed to this caller and
/// target. Rebuilt from those two fields, so nothing unchecked rides along.
async fn interim(
    state: &AppState,
    guardrails: &einfachllm_core::guardrails::pipeline::Pipeline,
    p: &Principal,
    client: Option<&Modern>,
    scope: &modern::StateScope<'_>,
    result: &Value,
    request_id: &str,
) -> Result<Value, Refusal> {
    let refuse = |message: String| Refusal {
        code: INTERNAL_ERROR,
        message: format!("upstream MCP server '{}': {message}", scope.server),
        data: None,
    };
    if modern::result_kind(result) == modern::ResultKind::Unknown {
        return Err(refuse(
            "the server answered with a result type this gateway does not relay".to_owned(),
        ));
    }
    let (requests, request_state) = modern::input_required(client, result).map_err(refuse)?;
    let mut answer = json!({"resultType": "input_required"});
    if let Some(requests) = requests {
        answer["inputRequests"] = guard(
            state,
            guardrails,
            p,
            scope.target,
            &requests,
            einfachllm_core::guardrails::Extractor::McpArguments,
            GuardStage::Result("input request"),
            request_id,
        )
        .await?;
    }
    if let Some(request_state) = request_state {
        if state.server_key.is_empty() {
            return Err(refuse(
                "the server's request state needs a master or encryption key to be protected"
                    .to_owned(),
            ));
        }
        answer["requestState"] = json!(scope.seal(
            &request_state,
            chrono::Utc::now().timestamp(),
            &state.server_key
        ));
    }
    Ok(shaped(client, scope.method, answer))
}

/// What the relay does with one upstream SSE event. Only this call's own
/// traffic reaches the client: notifications without an id and keepalive
/// comments pass verbatim, the matching terminal response is rebuilt (see
/// [`relay_event`]), and everything else — a response for a foreign id on a
/// shared upstream session, a non-object `data:` payload — is dropped.
enum RelayAction {
    /// Pass the original event bytes through untouched.
    Forward,
    /// Withhold the event from the client.
    Drop,
    /// A request the upstream makes of its client: refuse it upstream.
    Refuse(Value),
    /// This call's terminal response, id rewritten to the client's.
    Terminal(Value),
}

/// Classify one upstream SSE event for the `tools/call` relay.
///
/// A terminal response carrying a non-null `error` is rebuilt as a clean
/// JSON-RPC error envelope WITHOUT any accompanying `result`: the result
/// never ran through the guardrail, so it must not reach the client, and
/// the settlement takes the error path (audited as a failure, unbilled)
/// instead of billing an uninspected success.
fn relay_event(event: &[u8], sent_id: &str, rpc_id: &Value) -> RelayAction {
    let Some(mut message) = crate::sse::event_json(event) else {
        // No JSON object payload. SSE comment lines (keepalives) pass
        // through; a non-object `data:` payload or an unparseable body is
        // dropped — it is not a JSON-RPC message, and on a shared upstream
        // session it may be another caller's traffic.
        let text = String::from_utf8_lossy(event);
        if !text.is_empty() && text.lines().all(|line| line.starts_with(':')) {
            return RelayAction::Forward;
        }
        return RelayAction::Drop;
    };
    if message.get("method").is_some() {
        if message.get("id").is_some_and(|id| !id.is_null()) {
            return RelayAction::Refuse(message);
        }
        // A notification (no id): in-flight progress, passed verbatim.
        return RelayAction::Forward;
    }
    // A response. Only the one for this call's multiplexing id is ours; a
    // foreign id belongs to another request on the same upstream session
    // and is dropped, never relayed across callers.
    if message.get("id").and_then(Value::as_str) != Some(sent_id)
        || (message.get("result").is_none() && message.get("error").is_none())
    {
        return RelayAction::Drop;
    }
    message["id"] = rpc_id.clone();
    if message.get("error").is_some_and(|e| !e.is_null()) {
        let error = message["error"].clone();
        return RelayAction::Terminal(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": error,
        }));
    }
    RelayAction::Terminal(message)
}

/// Relay an upstream's SSE `tools/call` reply to the client, event-wise and
/// unbuffered: in-flight notifications pass through verbatim as they arrive,
/// and the terminal response has its JSON-RPC id rewritten to the client's
/// (the upstream only ever saw this gateway's multiplexing id). Events that
/// are not this call's own — foreign-id responses, non-object payloads — are
/// dropped ([`relay_event`]).
///
/// Audit and billing keep the non-streamed semantics, settled when the
/// outcome is known: a delivered `result` is a success and bills the call; an
/// in-band error, or a stream that breaks before the response, is an error.
#[allow(clippy::too_many_arguments)]
fn stream_relay(
    state: &Arc<AppState>,
    p: Arc<Principal>,
    client: Option<Modern>,
    guardrails: Arc<einfachllm_core::guardrails::pipeline::Pipeline>,
    server: &McpServer,
    response: reqwest::Response,
    sent_id: String,
    rpc_id: Value,
    ident: &str,
    tool: &str,
    request_id: &str,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    (session, token): (Upstream, Option<String>),
    started: Instant,
    meta: proxy::CallMeta,
) -> Response {
    use futures_util::StreamExt;

    let state = state.clone();
    let server = server.clone();
    let principal = p.clone();
    let guard_target = ident.to_owned();
    let guard_request = request_id.to_owned();
    let high_risk = tool_is_high_risk(&state, &server, tool);
    let settlement = Settlement {
        state: state.clone(),
        principal: p,
        server: server.clone(),
        ident: ident.to_owned(),
        tool: tool.to_owned(),
        request_id: request_id.to_owned(),
        hold,
        done: false,
        started,
        meta,
    };
    let max_event_bytes = state.current_config().max_request_body_bytes;
    let stream = async_stream::stream! {
        let mut parser = crate::sse::Events::new(max_event_bytes);
        let mut body = response.bytes_stream();
        let mut responded = false;
        let mut succeeded = false;
        let mut tool_error = false;
        let mut asked = false;
        'outer: while let Some(chunk) = body.next().await {
            let Ok(chunk) = chunk else { break };
            let Ok(events) = parser.feed(&chunk) else { break };
            for event in events {
                let mut message = match relay_event(&event, &sent_id, &rpc_id) {
                    RelayAction::Forward => {
                        // A notification or a keepalive comment: pass the
                        // original bytes through untouched.
                        yield Ok::<_, std::io::Error>(axum::body::Bytes::from(
                            [event, b"\n\n".to_vec()].concat(),
                        ));
                        continue;
                    }
                    RelayAction::Drop => continue,
                    RelayAction::Refuse(request) => {
                        // A request the upstream makes of its client (sampling,
                        // elicitation): this gateway's clients cannot answer it
                        // — a posted response has no session to route by — so it
                        // is refused upstream at once rather than relayed to
                        // hang until the upstream's own timeout.
                        refuse_upstream_request(&state, &server, &session, token.as_deref(), &request);
                        continue;
                    }
                    RelayAction::Terminal(message) => message,
                };
                responded = true;
                succeeded = message.get("error").is_none_or(Value::is_null);
                tool_error = message.get("result").is_some_and(reports_tool_error);
                // Only this event is held: the result runs through the
                // team's guardrail policy before it is emitted. Progress
                // events above already passed as they arrived. The call is
                // billed below either way — the tool ran.
                let result = message.get("result").filter(|_| succeeded).cloned();
                if let Some(result) = result
                    .as_ref()
                    .filter(|r| modern::result_kind(r) != modern::ResultKind::Complete)
                {
                    let scope = modern::StateScope {
                        key_id: &principal.key_id,
                        user: principal.upstream_user(),
                        server: &server.id,
                        method: "tools/call",
                        target: &guard_target,
                    };
                    match interim(
                        &state,
                        &guardrails,
                        &principal,
                        client.as_ref(),
                        &scope,
                        result,
                        &guard_request,
                    )
                    .await
                    {
                        Ok(result) => {
                            asked = true;
                            message["result"] = result;
                        }
                        Err(refusal) => {
                            succeeded = false;
                            message = refusal.value(rpc_id.clone());
                        }
                    }
                } else if let Some(result) = result {
                    match guard(
                        &state,
                        &guardrails,
                        &principal,
                        &guard_target,
                        &result,
                        einfachllm_core::guardrails::Extractor::McpResult,
                        GuardStage::Result("tool result"),
                        &guard_request,
                    )
                    .await
                    {
                        Ok(mut guarded) => {
                            if high_risk {
                                mark_high_risk(&mut guarded);
                            }
                            message["result"] = shaped(client.as_ref(), "tools/call", guarded)
                        }
                        Err(refusal) => message = refusal.value(rpc_id.clone()),
                    }
                }
                let line = format!(
                    "event: message\ndata: {}\n\n",
                    einfachllm_core::textfmt::json_spaced(&message)
                );
                yield Ok(axum::body::Bytes::from(line.into_bytes()));
                break 'outer;
            }
        }
        if !responded {
            // The stream ended (or broke, or overflowed) before the reply:
            // the client still gets an answer for its id, not a closed body
            // to time out on.
            let line = format!(
                "event: message\ndata: {}\n\n",
                einfachllm_core::textfmt::json_spaced(&rpc_error_value(
                    rpc_id.clone(),
                    INTERNAL_ERROR,
                    &format!("upstream MCP server '{}' ended the stream without a response", server.id),
                ))
            );
            yield Ok(axum::body::Bytes::from(line.into_bytes()));
        }
        if asked {
            settlement.asked();
        } else if responded && succeeded {
            settlement.success(tool_error);
        } else {
            settlement.failure();
        }
    };
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        axum::body::Body::from_stream(stream),
    )
        .into_response()
}

/// Answer a mid-stream request from the upstream on its own session with
/// "method not found", fire-and-forget: the upstream learns at once that no
/// client will answer.
fn refuse_upstream_request(
    state: &Arc<AppState>,
    server: &McpServer,
    session: &Upstream,
    token: Option<&str>,
    request: &Value,
) {
    if session.modern() {
        // The revision has no such request and takes no posted answer.
        return;
    }
    let refusal = json!({
        "jsonrpc": "2.0",
        "id": request["id"],
        "error": {
            "code": METHOD_NOT_FOUND,
            "message": "server-to-client requests are not relayed by this gateway",
        },
    });
    let mut post = state
        .client
        .post(&server.base_url)
        .header("Accept", "application/json, text/event-stream")
        .json(&refusal);
    if let Some(token) = token {
        post = post.bearer_auth(token);
    }
    for (name, value) in upstream_headers(session) {
        post = post.header(name, value);
    }
    tokio::spawn(async move {
        let _ = post.send().await;
    });
}

// --------------------------------------------------------------------------- //
// stdio upstream transport
// --------------------------------------------------------------------------- //

/// How long one stdio JSON-RPC exchange may take. A tool call can
/// legitimately run minutes; a hung child still must not hold a client
/// request forever.
const STDIO_CALL_TIMEOUT: Duration = Duration::from_secs(600);

/// One newline-delimited stdio message may not exceed this many bytes. An
/// oversized line is drained and dropped, never buffered whole: a child must
/// not be able to grow the pod's memory with one unbounded "line".
const STDIO_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// The outcome of reading one stdio line through a bounded buffer.
enum StdioLine {
    Line(Vec<u8>),
    TooLong,
    Eof,
}

/// Read one newline-terminated line without letting the accumulator exceed
/// `max` bytes. Bytes of an over-long line are still consumed (so the next
/// line stays framed) but discarded.
async fn read_stdio_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<StdioLine> {
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if too_long {
                return Ok(StdioLine::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(if buf.is_empty() {
                StdioLine::Eof
            } else {
                StdioLine::Line(buf)
            });
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.map_or(available.len(), |at| at + 1);
        if !too_long {
            // The terminator (`\n`, and `\r` in a CRLF pair) is framing, not
            // message bytes: a line of exactly `max` bytes still fits.
            let content_len = match newline {
                Some(at) => {
                    let ends_with_cr = if at > 0 {
                        available[at - 1] == b'\r'
                    } else {
                        buf.last() == Some(&b'\r')
                    };
                    (buf.len() + at).saturating_sub(usize::from(ends_with_cr))
                }
                None => buf.len().saturating_add(available.len()),
            };
            if content_len > max {
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&available[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            if too_long {
                return Ok(StdioLine::TooLong);
            }
            if buf.last() == Some(&b'\n') {
                buf.pop();
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(StdioLine::Line(buf));
        }
    }
}

/// One spawned stdio upstream: the child process, its serialized stdin, and
/// the pending-request map its reader task routes. JSON-RPC over
/// newline-delimited JSON, one request per line, responses multiplexed by
/// the id this gateway generated. The child holds no session state beyond
/// the MCP handshake, so the whole struct is one session.
///
/// The reader task holds only a `Weak` to this session and a clone of the
/// pending map, so the session's `Arc` can reach zero — and with
/// `kill_on_drop`, dropping the session kills the process: a reload or
/// shutdown that removes the session from the pod's map takes the child
/// down, and the reader ends when the killed child's stdout closes.
pub struct StdioSession {
    server: McpServer,
    protocol_version: std::sync::RwLock<String>,
    /// The child process, held so it dies with the session (`kill_on_drop`):
    /// a reload or shutdown that removes the session from the pod's map
    /// takes the process down. Never polled — the reader owns the pipes.
    #[allow(dead_code)] // kept alive for its Drop side effect only
    child: tokio::process::Child,
    stdin: tokio::sync::Mutex<tokio::process::ChildStdin>,
    pending: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<Value>>>>,
    /// At most one detached refusal write runs per session, so a child that
    /// floods server-to-client requests without reading its stdin cannot grow
    /// the task set without bound.
    refusal_writing: std::sync::atomic::AtomicBool,
}

/// The gateway variables a stdio child inherits: what locating and running
/// a program needs (`PATH` for `npx` & friends, a home and a temp dir, the
/// locale and time zone, the CA bundle), nothing that can carry a secret.
/// Proxies, tokens and API keys go on the server's own `env`.
const STDIO_INHERITED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The pod's stdio session for `server`, spawned and handshaken on first
/// use, reused while the config snapshot is unchanged, replaced when it
/// changed (a reload re-runs the command under the new one). Creation is
/// serialized per server id: a cold pod's `tools/list` fan-out and a
/// parallel `tools/call` must not each spawn a child.
async fn stdio_session(
    state: &Arc<AppState>,
    server: &McpServer,
) -> Result<Arc<StdioSession>, UpErr> {
    let lock = token_lock(state, &format!("stdio-spawn:{SEP}{}", server.id));
    let _guard = lock.lock().await;
    if let Some(cached) = state
        .mcp_stdio
        .lock()
        .expect("mcp stdio lock")
        .get(&server.id)
        .filter(|session| session.server == *server)
    {
        return Ok(cached.clone());
    }
    // A cached session under an older snapshot: dropping it kills its child.
    let _ = state
        .mcp_stdio
        .lock()
        .expect("mcp stdio lock")
        .remove(&server.id);

    let Some(command) = &server.command else {
        return Err(UpErr::Transport(
            "stdio server has no command (validated at load)".to_owned(),
        ));
    };
    let mut cmd = tokio::process::Command::new(command);
    cmd.args(&server.args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        // The session's `Arc` reaching zero is the child's death sentence;
        // without this flag a dropped `Child` would leave the process
        // running (an orphan the runtime reaps, but never stops).
        .kill_on_drop(true);
    // The child starts from an empty environment: the gateway's own holds
    // the master key, the database and Redis URLs and provider credentials,
    // none of which a third-party MCP server may read. Only the variables a
    // program needs to run at all are carried over ([`STDIO_INHERITED_ENV`]);
    // anything else it needs is configured on the server (`env`, values
    // `${...}`-resolved at load), so every secret it sees is one an admin
    // handed it on purpose.
    cmd.env_clear();
    for key in STDIO_INHERITED_ENV {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    for (key, value) in &server.env {
        cmd.env(key, value);
    }
    let mut child = cmd
        .spawn()
        .map_err(|err| UpErr::Transport(format!("spawn {command}: {err}")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| UpErr::Transport("child has no stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| UpErr::Transport("child has no stdout".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| UpErr::Transport("child has no stderr".to_owned()))?;
    // Drain the child's stderr into this pod's log, so an MCP server's own
    // diagnostics are readable without interleaving streams.
    tokio::spawn(async move {
        let mut reader = tokio::io::BufReader::new(stderr);
        loop {
            match read_stdio_line(&mut reader, STDIO_MAX_LINE_BYTES).await {
                Ok(StdioLine::Line(line)) => {
                    eprintln!("mcp-stdio: {}", String::from_utf8_lossy(&line));
                }
                Ok(StdioLine::TooLong) => {
                    eprintln!("mcp-stdio: dropped an over-long stderr line");
                }
                Ok(StdioLine::Eof) | Err(_) => break,
            }
        }
    });

    let session = Arc::new(StdioSession {
        server: server.clone(),
        protocol_version: std::sync::RwLock::new(PROTOCOL_VERSION.to_owned()),
        child,
        stdin: tokio::sync::Mutex::new(stdin),
        pending: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        refusal_writing: std::sync::atomic::AtomicBool::new(false),
    });
    // The reader holds the session weakly, so the map is the only strong
    // owner once this function's own clone is gone.
    let reader_session = Arc::downgrade(&session);
    let reader_pending = session.pending.clone();
    tokio::spawn(stdio_reader(
        state.clone(),
        server.clone(),
        reader_session,
        reader_pending,
        stdout,
    ));

    // Handshake: initialize, then notifications/initialized. The reply's
    // negotiated version governs this session's later requests. On a
    // failure this function returns with the session still unshared — the
    // local clone drops, `kill_on_drop` kills the child, and the weak
    // reader ends when the stdout closes.
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let version = state.current_config().gateway_version.clone();
    let reply = stdio_exchange(
        &session,
        json!({
            "jsonrpc": "2.0",
            "id": sent_id,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "einfachllm", "version": &version},
            },
        }),
        &sent_id,
    )
    .await?;
    // The handshake comes first here: a child on the older revision may not
    // survive a request before it, and one that only knows the newer refuses
    // `initialize` with an error.
    let refused = reply.get("error").filter(|e| !e.is_null());
    let negotiated = match refused {
        Some(error) => {
            let sent_id = uuid::Uuid::new_v4().simple().to_string();
            let reply = stdio_exchange(
                &session,
                json!({
                    "jsonrpc": "2.0",
                    "id": sent_id,
                    "method": "server/discover",
                    "params": modern::upstream_params(None, true, &version),
                }),
                &sent_id,
            )
            .await?;
            if !speaks_modern(&reply) {
                return Err(UpErr::Transport(format!("rejected initialize: {error}")));
            }
            modern::VERSION.to_owned()
        }
        None => reply
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(|v| v.as_str())
            .unwrap_or(PROTOCOL_VERSION)
            .to_owned(),
    };
    let opening = if negotiated == modern::VERSION {
        // Answered only when the child ends it; what it delivers reaches the
        // reader like any other notification.
        json!({
            "jsonrpc": "2.0",
            "id": uuid::Uuid::new_v4().simple().to_string(),
            "method": "subscriptions/listen",
            "params": modern::upstream_params(Some(modern::listen_params()), true, &version),
        })
    } else {
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    };
    *session
        .protocol_version
        .write()
        .expect("stdio version lock") = negotiated;
    stdio_notify(&session, opening).await;
    state
        .mcp_stdio
        .lock()
        .expect("mcp stdio lock")
        .insert(server.id.clone(), session.clone());
    Ok(session)
}

/// One stdout line loop: responses to their pending senders, notifications
/// to the tools cache and the GET-stream audience, server-to-client
/// requests refused on the child's stdin. Ends when the child's stdout
/// does — the session was dropped (killed) or the child exited — and
/// everything still waiting is failed.
///
/// The map entry is removed only while it is *this* session: a reload's
/// replacement child must not be taken out by the old child's exiting
/// reader.
async fn stdio_reader(
    state: Arc<AppState>,
    server: McpServer,
    session: std::sync::Weak<StdioSession>,
    pending: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<Value>>>>,
    stdout: tokio::process::ChildStdout,
) {
    let mut reader = tokio::io::BufReader::new(stdout);
    loop {
        let line = match read_stdio_line(&mut reader, STDIO_MAX_LINE_BYTES).await {
            Ok(StdioLine::Line(line)) => line,
            Ok(StdioLine::TooLong) => {
                eprintln!("mcp-stdio {}: dropped an over-long stdout line", server.id);
                continue;
            }
            Ok(StdioLine::Eof) | Err(_) => break,
        };
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let Ok(message) = serde_json::from_slice::<Value>(&line) else {
            eprintln!("mcp-stdio {}: sent a non-JSON line", server.id);
            continue;
        };
        if let Some(method) = message.get("method").and_then(|m| m.as_str()) {
            if message.get("id").is_some_and(|id| !id.is_null()) {
                // A request the child makes of its client: refused at once,
                // like the streamable-HTTP path refuses its upstream's. A
                // session that is already gone cannot answer. The write goes
                // out on its own task: awaiting the child's stdin from its
                // stdout reader can deadlock when both pipes are full. One
                // refusal writer per session, bounded by a timeout, keeps a
                // stalled child from accumulating unbounded tasks.
                if let Some(session) = session.upgrade() {
                    if !session
                        .refusal_writing
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                    {
                        let refusal = json!({
                            "jsonrpc": "2.0",
                            "id": message["id"].clone(),
                            "error": {
                                "code": METHOD_NOT_FOUND,
                                "message":
                                    "server-to-client requests are not relayed by this gateway",
                            },
                        });
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                stdio_notify(&session, refusal),
                            )
                            .await;
                            session
                                .refusal_writing
                                .store(false, std::sync::atomic::Ordering::Release);
                        });
                    }
                }
            } else {
                if method == "notifications/tools/list_changed" {
                    forget_tools_cache(&state, &server.id);
                }
                if FORWARDED_NOTIFICATIONS.contains(&method) {
                    broadcast(&state, &server.id, &modern::untag(message));
                }
            }
            continue;
        }
        // A response: route it by id.
        let Some(id) = message
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let sender = pending.lock().await.remove(&id);
        if let Some(sender) = sender {
            let _ = sender.send(message);
        }
    }
    // The child is gone: fail everything still waiting.
    let waiting: Vec<tokio::sync::oneshot::Sender<Value>> =
        pending.lock().await.drain().map(|(_, v)| v).collect();
    for sender in waiting {
        let _ = sender.send(json!({
            "jsonrpc": "2.0",
            "error": {"code": INTERNAL_ERROR, "message": "the stdio MCP server exited"},
        }));
    }
    // And retire the pod's session — but only this one: a reload may have
    // inserted a replacement under the same id since.
    let mut sessions = state.mcp_stdio.lock().expect("mcp stdio lock");
    let stale = sessions
        .get(&server.id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.pending, &pending));
    if stale {
        sessions.remove(&server.id);
    }
}

/// One buffered JSON-RPC exchange with a stdio upstream: send, await the
/// response routed by id, return its result or the in-band error.
async fn stdio_call(
    state: &Arc<AppState>,
    server: &McpServer,
    method: &str,
    params: Option<Value>,
) -> Result<Value, UpErr> {
    let session = stdio_session(state, server).await?;
    let sent_id = uuid::Uuid::new_v4().simple().to_string();
    let modern_child =
        *session.protocol_version.read().expect("stdio version lock") == modern::VERSION;
    let params = modern::upstream_params(
        params,
        modern_child,
        &state.current_config().gateway_version,
    );
    let mut message = json!({"jsonrpc": "2.0", "id": sent_id, "method": method});
    if let Some(params) = params {
        message["params"] = params;
    }
    let reply = stdio_exchange(&session, message, &sent_id).await?;
    in_band(reply)
}

/// Send one request and await its routed reply.
async fn stdio_exchange(
    session: &StdioSession,
    message: Value,
    sent_id: &str,
) -> Result<Value, UpErr> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    session.pending.lock().await.insert(sent_id.to_owned(), tx);
    let written = stdio_write(session, message).await;
    if let Err(err) = written {
        session.pending.lock().await.remove(sent_id);
        return Err(err);
    }
    match tokio::time::timeout(STDIO_CALL_TIMEOUT, rx).await {
        Ok(Ok(reply)) => {
            if reply.get("id").and_then(|v| v.as_str()) != Some(sent_id) {
                return Err(UpErr::Transport(
                    "sent a reply that is not this request's".to_owned(),
                ));
            }
            Ok(reply)
        }
        Ok(Err(_)) | Err(_) => {
            // The reader is gone (child died) or the bound lapsed.
            session.pending.lock().await.remove(sent_id);
            Err(UpErr::Transport(format!(
                "the stdio MCP server answered no response within {}s",
                STDIO_CALL_TIMEOUT.as_secs()
            )))
        }
    }
}

/// Write one JSON-RPC message as a newline-delimited line. Serialized per
/// session: two interleaved partial writes would corrupt the framing.
async fn stdio_write(session: &StdioSession, message: Value) -> Result<(), UpErr> {
    use tokio::io::AsyncWriteExt;
    let mut line = serde_json::to_vec(&message)
        .map_err(|_| UpErr::Transport("request is not serializable".to_owned()))?;
    line.push(b'\n');
    let mut stdin = session.stdin.lock().await;
    stdin
        .write_all(&line)
        .await
        .map_err(|err| UpErr::Transport(format!("child stdin unavailable: {err}")))?;
    stdin
        .flush()
        .await
        .map_err(|err| UpErr::Transport(format!("child stdin unavailable: {err}")))
}

/// Fire-and-forget write for notifications and refusals: a failed write on
/// a dying child is the child's problem, not the caller's.
async fn stdio_notify(session: &StdioSession, message: Value) {
    let _ = stdio_write(session, message).await;
}

/// Kill every stdio session this pod holds: shutdown (and a test teardown)
/// takes the children down with it.
pub fn close_stdio_sessions(state: &AppState) {
    state.mcp_stdio.lock().expect("mcp stdio lock").clear();
}

/// One connected `GET /mcp` client: its notification queue and the servers
/// its key could reach at connect time. A config reload changes that set on
/// the client's next connect, like every other per-request authorization.
pub struct StreamClient {
    server_ids: HashSet<String>,
    /// What a `subscriptions/listen` asked for; `None` on `GET /mcp`, which
    /// delivers everything.
    subscription: Option<modern::Subscription>,
    tx: tokio::sync::mpsc::Sender<Value>,
}

/// Removes the client from the registry however its stream ends — a clean
/// disconnect, a dropped connection, or the task being cancelled. Without it
/// a vanished client would keep its servers' listeners alive forever.
struct Connected {
    state: Arc<AppState>,
    id: u64,
}

impl Drop for Connected {
    fn drop(&mut self) {
        self.state
            .mcp_stream_clients
            .lock()
            .expect("mcp clients lock")
            .remove(&self.id);
    }
}

/// End every client stream: dropping the senders makes each stream's
/// `recv` return `None`, so the connections close and a graceful shutdown
/// can complete.
pub fn close_streams(state: &AppState) {
    state
        .mcp_stream_clients
        .lock()
        .expect("mcp clients lock")
        .clear();
    // The upstream holds go with their audience; a listener mid-body would
    // otherwise keep the runtime's shutdown waiting on the upstream.
    for (_, task) in state
        .mcp_notify_tasks
        .lock()
        .expect("mcp tasks lock")
        .drain()
    {
        task.abort();
    }
}

fn has_audience(state: &AppState, server_id: &str) -> bool {
    state
        .mcp_stream_clients
        .lock()
        .expect("mcp clients lock")
        .values()
        .any(|client| client.server_ids.contains(server_id))
}

/// Fan a notification out to every connected client whose key reaches the
/// originating server. Sessionless: notifications are advisory and identical
/// for everyone, so there is nothing to address to one client. A client whose
/// queue is full is skipped rather than waited on — one stalled reader must
/// not block the listener for everyone else.
fn broadcast(state: &AppState, server_id: &str, message: &Value) {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    for client in state
        .mcp_stream_clients
        .lock()
        .expect("mcp clients lock")
        .values()
    {
        if client.server_ids.contains(server_id)
            && client.subscription.as_ref().is_none_or(|s| s.wants(method))
        {
            let _ = client.tx.try_send(message.clone());
        }
    }
}

/// Start this server's upstream listener unless one is already running.
/// Started on client connect rather than at boot, so a pod with no stream
/// clients holds no idle upstream connections.
fn ensure_listener(state: &Arc<AppState>, server_id: &str) {
    let mut tasks = state.mcp_notify_tasks.lock().expect("mcp tasks lock");
    if tasks.get(server_id).is_some_and(|task| !task.is_finished()) {
        return;
    }
    // A stdio server's notifications arrive unsolicited on stdout, so its
    // "listener" is the session's reader: spawn the child if it is not
    // running, and register no HTTP stream task.
    let server = state
        .current_config()
        .mcp_registry
        .iter()
        .find(|s| s.id == server_id)
        .cloned();
    if server.as_ref().is_some_and(|s| s.transport == "stdio") {
        drop(tasks);
        let state = state.clone();
        let server = server.expect("checked");
        let server_id = server_id.to_owned();
        tokio::spawn(async move {
            if let Err(err) = stdio_session(&state, &server).await {
                eprintln!(
                    "mcp: stdio session for {server_id} failed to start: {}",
                    err.message(&server_id)
                );
            }
        });
        return;
    }
    let owned = server_id.to_owned();
    tasks.insert(owned.clone(), spawn_listener(state.clone(), owned));
}

/// Boxed, so the listener can hand over to a successor from inside itself.
fn spawn_listener(state: Arc<AppState>, server_id: String) -> tokio::task::JoinHandle<()> {
    let task: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        Box::pin(notification_listener(state, server_id));
    tokio::spawn(task)
}

/// Hold this pod's server→client stream to one upstream and react to its
/// notifications: a `tools/list_changed` invalidates this pod's tools cache,
/// and every list-change notification is fanned out to the clients that may
/// reach the server.
///
/// Runs only while the server has an audience, checked between attempts and
/// periodically while a stream is held, so the last client's disconnect ends
/// the upstream hold. An upstream that answers the GET with a 4xx other than
/// 401/404 offers no stream at all (405 is the spec-legal "not offered"); a
/// 401 or 404 is the token or the session gone stale, remedied like on the
/// POST path, and the next attempt renegotiates.
async fn notification_listener(state: Arc<AppState>, server_id: String) {
    while has_audience(&state, &server_id) {
        let config = state.current_config();
        let Some(server) = config
            .mcp_registry
            .iter()
            .find(|s| s.id == server_id)
            .cloned()
        else {
            break; // hot-reloaded away
        };
        if let Err(err) = hold_stream(&state, &config, &server).await {
            eprintln!(
                "mcp: notification stream for {server_id} failed: {}",
                err.message(&server_id)
            );
        }
        tokio::time::sleep(Duration::from_secs_f64(LISTENER_RETRY_SECONDS)).await;
    }
    // Deregister — and hand over to a successor if a client connected between
    // the last audience check and here, since `ensure_listener` saw a task
    // still running and spawned none.
    let mut tasks = state.mcp_notify_tasks.lock().expect("mcp tasks lock");
    tasks.remove(&server_id);
    if has_audience(&state, &server_id) {
        tasks.insert(server_id.clone(), spawn_listener(state.clone(), server_id));
    }
}

/// One pass at holding the upstream's stream, until it ends or faults.
async fn hold_stream(
    state: &Arc<AppState>,
    cfg: &DpConfig,
    server: &McpServer,
) -> Result<(), UpErr> {
    use futures_util::StreamExt;

    // The notification stream is pod-level: it rides the deployment
    // credential, not any one caller's user token.
    let (token, _) = bearer(state, server, None).await?;
    let session = ensure_upstream(state, server, token.as_ref(), None).await?;
    let mut request = if session.modern() {
        const METHOD: &str = "subscriptions/listen";
        let params =
            modern::upstream_params(Some(modern::listen_params()), true, &cfg.gateway_version);
        let mut post = state
            .client
            .post(&server.base_url)
            .header("Accept", "application/json, text/event-stream");
        for (name, value) in modern::mirror_headers(METHOD, None) {
            post = post.header(name, value);
        }
        post.json(&json!({
            "jsonrpc": "2.0",
            "id": uuid::Uuid::new_v4().simple().to_string(),
            "method": METHOD,
            "params": params,
        }))
    } else {
        state
            .client
            .get(&server.base_url)
            .header("Accept", "text/event-stream")
    };
    if let Some(token) = &token {
        request = request.bearer_auth(token);
    }
    for (name, value) in upstream_headers(&session) {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .map_err(|err| UpErr::Transport(format!("unreachable: {err}")))?;
    match response.status().as_u16() {
        401 => {
            invalidate_token(state, server, None);
            drop_session(state, &session);
            return Err(UpErr::Http401);
        }
        404 if !session.modern() => {
            drop_session(state, &session);
            return Err(UpErr::Http404);
        }
        // No stream on offer. Not an error worth logging every retry.
        400.. => return Ok(()),
        _ => {}
    }
    let mut parser = crate::sse::Events::new(cfg.max_request_body_bytes);
    let mut body = response.bytes_stream();
    loop {
        let next = tokio::select! {
            next = body.next() => next,
            () = tokio::time::sleep(Duration::from_secs_f64(AUDIENCE_CHECK_SECONDS)) => {
                if has_audience(state, &server.id) {
                    continue;
                }
                return Ok(());
            }
        };
        let Some(chunk) = next else { break };
        let chunk = chunk.map_err(|err| UpErr::Transport(format!("stream broke: {err}")))?;
        let events = parser
            .feed(&chunk)
            .map_err(|err| UpErr::Transport(err.to_string()))?;
        for event in events {
            let Some(message) = crate::sse::event_json(&event) else {
                continue;
            };
            let Some(method) = message.get("method").and_then(|m| m.as_str()) else {
                continue;
            };
            if method == "notifications/tools/list_changed" {
                forget_tools_cache(state, &server.id);
            }
            if FORWARDED_NOTIFICATIONS.contains(&method) {
                broadcast(state, &server.id, &modern::untag(message));
            }
        }
    }
    Ok(())
}

/// `GET /mcp`: the server→client SSE stream, sessionless like POST. This
/// gateway issues no `Mcp-Session-Id`, so any pod can serve any client and
/// there is no cross-pod stream state. Notifications are pod-local by design:
/// each pod's listener invalidates its own tools cache, and a client on pod A
/// still learns of a change pod B saw, because every pod holds its own
/// upstream stream.
pub async fn stream(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let request_id = einfachllm_core::errors::request_id(&headers);
    let principal = match state
        .authenticate(&headers, einfachllm_core::oauth::Surface::Mcp)
        .await
    {
        Ok(p) => p,
        Err(err) => {
            proxy::audit_auth_failure(&state, &headers, &err, "/mcp", &request_id);
            let challenge = crate::oauth_api::mcp_www_authenticate(&state, &err);
            let mut resp = proxy::auth_error_response(err, &request_id);
            if let Some(www) = challenge {
                if let Ok(val) = axum::http::HeaderValue::from_str(&www) {
                    resp.headers_mut()
                        .insert(axum::http::header::WWW_AUTHENTICATE, val);
                }
            }
            return resp;
        }
    };
    if let Some(denied) = proxy::ip_denied(
        &state,
        &principal,
        &headers,
        &proxy::client_host(&state, peer, &headers),
        "/mcp",
        &request_id,
    ) {
        return denied;
    }
    if principal.allowlist_unparseable {
        return proxy::unreadable_allowlist(&request_id);
    }
    let config = state.current_config();
    if config.mcp_registry.is_empty() {
        return einfachllm_core::errors::error_response(
            StatusCode::NOT_FOUND,
            "not_found_error",
            "MCP gateway is not configured",
            &request_id,
        );
    }
    let active_skill = match crate::tool_gate::load_active_skill(
        &state,
        &config,
        &principal,
        &headers,
        &request_id,
    )
    .await
    {
        Ok(skill) => skill,
        Err(refusal) => {
            return einfachllm_core::errors::error_response(
                refusal.status,
                refusal.kind,
                &refusal.message,
                &request_id,
            );
        }
    };
    let server_ids: HashSet<String> =
        reachable_servers(&config, &principal, active_skill.as_deref())
            .into_iter()
            .map(|s| s.id.clone())
            .collect();
    open_stream(&state, server_ids, None, &request_id)
}

/// Register one notification stream over `server_ids` and answer with it:
/// `GET /mcp`, or a `subscriptions/listen` that says what it wants to hear.
fn open_stream(
    state: &Arc<AppState>,
    server_ids: HashSet<String>,
    subscription: Option<modern::Subscription>,
    request_id: &str,
) -> Response {
    const MAX_STREAM_CLIENTS: usize = 1024;
    let (tx, mut rx) = tokio::sync::mpsc::channel(CLIENT_QUEUE_MAX);
    let id = {
        let mut clients = state.mcp_stream_clients.lock().expect("mcp clients lock");
        if clients.len() >= MAX_STREAM_CLIENTS {
            return einfachllm_core::errors::error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "too many concurrent MCP notification streams",
                request_id,
            );
        }
        let id = state
            .mcp_stream_next
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        clients.insert(
            id,
            StreamClient {
                server_ids: server_ids.clone(),
                subscription: subscription.clone(),
                tx,
            },
        );
        id
    };
    for server_id in &server_ids {
        ensure_listener(state, server_id);
    }

    let connected = Connected {
        state: state.clone(),
        id,
    };
    let events = async_stream::stream! {
        // Held for the life of the stream: dropping it deregisters the
        // client, whichever way the stream ends.
        let _connected = connected;
        let event = |message: &Value| {
            axum::body::Bytes::from(format!(
                "event: message\ndata: {}\n\n",
                einfachllm_core::textfmt::json_spaced(message)
            ))
        };
        yield Ok::<_, std::io::Error>(match &subscription {
            Some(subscription) => event(&subscription.acknowledgement()),
            None => axum::body::Bytes::from_static(b": connected\n\n"),
        });
        loop {
            let keepalive = Duration::from_secs_f64(STREAM_KEEPALIVE_SECONDS);
            match tokio::time::timeout(keepalive, rx.recv()).await {
                Ok(Some(message)) => {
                    yield Ok(event(&match &subscription {
                        Some(subscription) => subscription.tag(message),
                        None => message,
                    }));
                }
                Ok(None) => {
                    if let Some(subscription) = &subscription {
                        yield Ok(event(&subscription.closing()));
                    }
                    break;
                }
                Err(_) => {
                    yield Ok(axum::body::Bytes::from_static(b": keep-alive\n\n"));
                }
            }
        }
    };
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        axum::body::Body::from_stream(events),
    )
        .into_response()
}

/// One successful `tools/call`, metered. Every call lands a `tool_call_logs`
/// fact row and a token-free `usage_logs` row carrying the request id (so
/// the row joins its `mcp.call` audit row); a priced one names the tool as
/// the row's model, which is what makes it show up in cost views, and moves
/// spend. Names only — never arguments or results.
#[allow(clippy::too_many_arguments)]
fn record_tool_call(
    state: &Arc<AppState>,
    p: &Principal,
    server: &McpServer,
    ident: &str,
    tool: &str,
    hold: Option<einfachllm_core::metering::HoldGuard>,
    request_id: &str,
    stream: bool,
    (tool_error, started): (bool, Instant),
    meta: &proxy::CallMeta,
) {
    let cost = server.tool_price(tool);
    let mut event = einfachllm_core::metering::UsageEvent::tool_call(p, &server.id, ident, cost);
    event.request_id = request_id.to_owned();
    event.stream = stream;
    meta.apply(&mut event);
    event.tool_results = vec![mcp_outcome(ident, tool_error, started)];
    event.model = if cost > 0.0 {
        ident.to_owned()
    } else {
        String::new()
    };
    // The guard is released by `record_settling` only after the spend is
    // registered: dropping it first would leave the call covered by neither
    // the reservation nor the pending delta.
    state.meter.record_settling(event, hold);
}

/// A `tools/call` result that reports the tool itself failed (`isError`),
/// as opposed to a JSON-RPC error from the server.
fn reports_tool_error(result: &Value) -> bool {
    result.get("isError").and_then(Value::as_bool) == Some(true)
}

fn mcp_outcome(ident: &str, is_error: bool, started: Instant) -> ToolOutcome {
    ToolOutcome {
        call_id: None,
        name: ident.to_owned(),
        is_error,
        duration_ms: Some(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)),
        source: "mcp",
        batch_size: 1,
        actions: None,
        confidence: None,
        command: None,
    }
}

/// A `tools/call` that failed upstream: its outcome only. It is not billed
/// and lands no usage row — the call delivered nothing — but the tool
/// analytics count it as the failure it was.
fn record_tool_failure(
    state: &Arc<AppState>,
    p: &Principal,
    server: &McpServer,
    ident: &str,
    request_id: &str,
    started: Instant,
    meta: &proxy::CallMeta,
) {
    let mut event = einfachllm_core::metering::UsageEvent::tool_call(p, &server.id, ident, 0.0);
    event.request_id = request_id.to_owned();
    meta.apply(&mut event);
    event.status = "error";
    event.tool_calls = Vec::new();
    event.usage_row = false;
    event.tool_results = vec![mcp_outcome(ident, true, started)];
    state.meter.record(event);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn server(id: &str, region: &str) -> McpServer {
        McpServer {
            id: id.to_owned(),
            region: region.to_owned(),
            transport: "streamable_http".to_owned(),
            base_url: "https://up.example/mcp".to_owned(),
            api_key: None,
            auth: None,
            allowed_tools: vec![],
            new_tools: "allow".to_owned(),
            on_tool_change: "keep".to_owned(),
            tool_call_price: None,
            tool_prices: HashMap::new(),
            limit_policy: None,
            arg_rules: Vec::new(),
            command: None,
            args: Vec::new(),
            env: HashMap::new(),
        }
    }

    fn principal() -> Principal {
        einfachllm_core::auth::testutil::principal()
    }

    /// The deployment default: on-prem and Europe open.
    fn open() -> RegionSet {
        RegionSet::parse(&["local", "eu"]).unwrap()
    }

    fn every_region() -> einfachllm_core::region::RegionCeiling {
        einfachllm_core::region::RegionCeiling::own(RegionSet::all())
    }

    #[test]
    fn an_empty_allowlist_means_every_server_not_none() {
        let servers = vec![server("a", "eu"), server("b", "eu")];
        assert_eq!(effective_servers(&servers, &principal(), open()).len(), 2);
    }

    #[test]
    fn a_server_outside_the_open_regions_needs_the_org_list() {
        let servers = vec![server("eu-one", "eu"), server("us-one", "north_america")];
        let ids: Vec<&str> = effective_servers(&servers, &principal(), open())
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(ids, vec!["eu-one"], "north_america is closed by default");
        let mut cleared = principal();
        cleared.regions = every_region();
        assert_eq!(effective_servers(&servers, &cleared, open()).len(), 2);
    }

    /// The denial reason mirrors the effective-set filters: every withheld
    /// server is named `allowlist` or `region`, and `reach` fires only for a
    /// server that passes both — i.e. one the effective set contains, so the
    /// catch-all is unreachable today and stays a fallback, not a reason.
    #[test]
    fn denial_reasons_mirror_the_effective_set_filters() {
        let servers = vec![server("eu-one", "eu"), server("us-one", "north_america")];
        let mut p = principal();
        p.allowed_mcp_servers = vec!["eu-one".to_owned()];
        assert_eq!(
            denial_reason(&servers[0], &p, open()),
            "reach",
            "in the set"
        );
        assert_eq!(denial_reason(&servers[1], &p, open()), "allowlist");
        p.allowed_mcp_servers = vec![];
        assert_eq!(denial_reason(&servers[1], &p, open()), "region");
        p.regions = every_region();
        assert_eq!(
            denial_reason(&servers[1], &p, open()),
            "reach",
            "in the set"
        );
        // Exhaustive: whatever the filters withhold, the reason is one of
        // the two named ones — never the catch-all.
        for all_open in [false, true] {
            for allowlist in [vec![], vec!["eu-one".to_owned()], vec!["us-one".to_owned()]] {
                let mut p = principal();
                if all_open {
                    p.regions = every_region();
                }
                p.allowed_mcp_servers = allowlist;
                let effective: Vec<&str> = effective_servers(&servers, &p, open())
                    .iter()
                    .map(|s| s.id.as_str())
                    .collect();
                for s in &servers {
                    if !effective.contains(&s.id.as_str()) {
                        assert!(
                            matches!(denial_reason(s, &p, open()), "allowlist" | "region"),
                            "withheld {} must carry a named reason",
                            s.id
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_key_tool_gate_matches_fnmatch_semantics() {
        let mut p = principal();
        assert!(tool_allowed(&p, "github__read"), "no patterns = no gate");
        p.allowed_mcp_tools = vec!["github__*".to_owned()];
        assert!(tool_allowed(&p, "github__read"));
        assert!(!tool_allowed(&p, "gitlab__read"));
        p.allowed_mcp_tools = vec!["*__read?".to_owned()];
        assert!(tool_allowed(&p, "github__reads"));
        assert!(!tool_allowed(&p, "github__read"));
        p.allowed_mcp_tools = vec!["gh__[abc]x".to_owned()];
        assert!(tool_allowed(&p, "gh__bx"));
        assert!(!tool_allowed(&p, "gh__dx"));
        p.allowed_mcp_tools = vec!["gh__[!abc]x".to_owned()];
        assert!(tool_allowed(&p, "gh__dx"));
        assert!(!tool_allowed(&p, "gh__ax"));
    }

    /// Stage C: within a chain-only agent's chain, a key before it that
    /// does not allow a tool takes it away, and its tool-access ladder
    /// denies as the agent's own would.
    #[test]
    fn a_key_before_the_agent_on_its_chain_narrows_the_tools() {
        let mut p = principal();
        let mut ancestor = principal();
        ancestor.allowed_mcp_tools = vec!["github__read*".to_owned()];
        p.chain_ancestors = vec![std::sync::Arc::new(ancestor)];
        assert!(tool_allowed(&p, "github__read_file"));
        assert!(
            !tool_allowed(&p, "github__delete_repo"),
            "the ancestor's gate"
        );

        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let mut policies = HashMap::new();
        policies.insert(
            "reader".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(PatternSection {
                    allow: vec!["github__read*".to_owned()],
                    deny: Vec::new(),
                }),
                ..Default::default()
            },
        );
        let mut p = principal();
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            None
        );
        let mut ancestor = principal();
        ancestor.user_tool_policy = Some("reader".to_owned());
        p.chain_ancestors = vec![std::sync::Arc::new(ancestor)];
        assert!(policy_denial(&policies, None, &p, "github", "github__delete_repo").is_some());
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__read_file"),
            None
        );
    }

    /// The catalog gate: approved is visible; pending and blocked are not;
    /// an unknown name rides the server's `new_tools` default — allow keeps
    /// today's behaviour, pending fails closed until discovery catches up.
    #[test]
    fn the_catalog_gate_reads_status_and_the_new_tools_default() {
        let mut catalog = Catalog::default();
        let tools = catalog.servers.entry("s".to_owned()).or_default();
        tools.insert("ok".to_owned(), ToolStatus::Approved);
        tools.insert("wait".to_owned(), ToolStatus::Pending);
        tools.insert("no".to_owned(), ToolStatus::Blocked);

        let mut allow = server("s", "eu");
        assert!(catalog_visible(&allow, &catalog, "ok"));
        assert!(!catalog_visible(&allow, &catalog, "wait"));
        assert!(!catalog_visible(&allow, &catalog, "no"));
        assert!(
            catalog_visible(&allow, &catalog, "unseen"),
            "allow: unknown behaves as today"
        );

        allow.new_tools = "pending".to_owned();
        assert!(catalog_visible(&allow, &catalog, "ok"));
        assert!(!catalog_visible(&allow, &catalog, "wait"));
        assert!(!catalog_visible(&allow, &catalog, "no"));
        assert!(
            !catalog_visible(&allow, &catalog, "unseen"),
            "pending: unknown fails closed"
        );

        // A server the catalog has not seen at all follows the same default.
        let empty = Catalog::default();
        assert!(catalog_visible(&server("other", "eu"), &empty, "x"));
        let mut pending = server("other", "eu");
        pending.new_tools = "pending".to_owned();
        assert!(!catalog_visible(&pending, &empty, "x"));
    }

    /// The policy gate on the request path: ceilings conjoin, the personal
    /// ladder resolves, and the denial reason is the audit slug — never the
    /// client's error.
    #[test]
    fn the_policy_gate_reads_principal_names_and_snapshot_patterns() {
        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let section = |allow: &[&str], deny: &[&str]| PatternSection {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        };
        let mut policies = HashMap::new();
        policies.insert(
            "org-ceiling".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["*"], &[])),
                ..Default::default()
            },
        );
        policies.insert(
            "org-strict".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["*"], &["github__delete_*"])),
                ..Default::default()
            },
        );
        policies.insert(
            "team-ceiling".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["github__*"], &[])),
                ..Default::default()
            },
        );
        policies.insert(
            "maintainer".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["github__*"], &[])),
                ..Default::default()
            },
        );
        policies.insert(
            "default".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["github__*"], &["github__delete_*"])),
                ..Default::default()
            },
        );

        let mut p = principal();
        // No attachments, no default: the gate permits everything.
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            None
        );

        // The default denies delete; the ceilings allow it.
        p.org_tool_policy = Some("org-ceiling".to_owned());
        p.team_tool_policy = Some("team-ceiling".to_owned());
        assert_eq!(
            policy_denial(
                &policies,
                Some("default"),
                &p,
                "github",
                "github__delete_repo"
            ),
            Some("policy_personal")
        );
        assert_eq!(
            policy_denial(&policies, Some("default"), &p, "github", "github__read"),
            None
        );

        // The maintainer's user attachment beats the default.
        p.user_tool_policy = Some("maintainer".to_owned());
        assert_eq!(
            policy_denial(
                &policies,
                Some("default"),
                &p,
                "github",
                "github__delete_repo"
            ),
            None
        );
        // The team ceiling still bounds the maintainer.
        assert_eq!(
            policy_denial(&policies, Some("default"), &p, "gitlab", "gitlab__read"),
            Some("policy_ceiling")
        );
        // The key attachment beats the user one.
        p.key_tool_policy = Some("default".to_owned());
        assert_eq!(
            policy_denial(
                &policies,
                Some("default"),
                &p,
                "github",
                "github__delete_repo"
            ),
            Some("policy_personal")
        );
        // `unlimited` on the key opts out of the default.
        p.key_tool_policy = Some("unlimited".to_owned());
        assert_eq!(
            policy_denial(
                &policies,
                Some("default"),
                &p,
                "github",
                "github__delete_repo"
            ),
            None
        );
        // A dangling ceiling name enforces nothing.
        p.key_tool_policy = None;
        p.user_tool_policy = None;
        p.org_tool_policy = Some("ghost".to_owned());
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            None
        );
        // The org ceiling denies delete for everyone, maintainer included.
        p.org_tool_policy = Some("org-strict".to_owned());
        p.user_tool_policy = Some("maintainer".to_owned());
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            Some("policy_ceiling")
        );
    }

    /// Stage B: on a delegated call the human's side must permit the tool
    /// too (the delegating team's ceiling, the human's personal layer); the
    /// agent's own permission is not enough, and deny wins on either side.
    #[test]
    fn a_delegated_call_needs_the_humans_side_too() {
        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let section = |allow: &[&str], deny: &[&str]| PatternSection {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        };
        let tools = |allow: &[&str], deny: &[&str]| ToolAccessBody {
            servers: None,
            tools: Some(section(allow, deny)),
            ..Default::default()
        };
        let mut policies = HashMap::new();
        policies.insert("agent-wide".to_owned(), tools(&["github__*"], &[]));
        policies.insert("reader".to_owned(), tools(&["github__read*"], &[]));
        policies.insert("team-github".to_owned(), tools(&["github__*"], &[]));
        let mut p = principal();
        p.user_tool_policy = Some("agent-wide".to_owned());
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            None,
            "the agent alone may"
        );
        p.delegation = Some(einfachllm_core::auth::Delegation {
            user_id: "anna".to_owned(),
            team_id: "gated".to_owned(),
            user_tool_policy: Some("reader".to_owned()),
            team_tool_policy: Some("team-github".to_owned()),
            team_guardrail_policy: None,
            team_allowed_models: Vec::new(),
            expires_at: None,
        });
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            Some("policy_personal"),
            "the human's personal layer denies"
        );
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__read_issue"),
            None,
            "both sides permit"
        );
        // The delegating team's ceiling bounds the human's side.
        p.delegation.as_mut().unwrap().team_tool_policy = Some("reader".to_owned());
        p.delegation.as_mut().unwrap().user_tool_policy = Some("agent-wide".to_owned());
        assert_eq!(
            policy_denial(&policies, None, &p, "github", "github__delete_repo"),
            Some("policy_ceiling")
        );
    }

    /// H-7: a policy's `servers` section withholds the whole server, not
    /// only its tools — every ladder rung (key, ceilings, the delegating
    /// human, chain ancestors) can refuse it, and a tools-only policy never
    /// does.
    #[test]
    fn the_server_gate_reads_every_rung_of_the_ladder() {
        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let section = |allow: &[&str], deny: &[&str]| PatternSection {
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        };
        let mut policies = HashMap::new();
        policies.insert(
            "no-gitlab".to_owned(),
            ToolAccessBody {
                servers: Some(section(&["*"], &["gitlab"])),
                tools: None,
                ..Default::default()
            },
        );
        policies.insert(
            "tools-only".to_owned(),
            ToolAccessBody {
                servers: None,
                tools: Some(section(&["github__read"], &[])),
                ..Default::default()
            },
        );
        let mut p = principal();
        assert_eq!(server_policy_denial(&policies, None, &p, "gitlab"), None);
        p.key_tool_policy = Some("tools-only".to_owned());
        assert_eq!(
            server_policy_denial(&policies, None, &p, "gitlab"),
            None,
            "a tools-only policy leaves the server dimension open"
        );
        p.key_tool_policy = Some("no-gitlab".to_owned());
        assert_eq!(
            server_policy_denial(&policies, None, &p, "gitlab"),
            Some("policy_personal")
        );
        assert_eq!(server_policy_denial(&policies, None, &p, "github"), None);

        let mut p = principal();
        p.team_tool_policy = Some("no-gitlab".to_owned());
        assert_eq!(
            server_policy_denial(&policies, None, &p, "gitlab"),
            Some("policy_ceiling")
        );
        // The scope default applies when nothing personal is attached.
        let p = principal();
        assert_eq!(
            server_policy_denial(&policies, Some("no-gitlab"), &p, "gitlab"),
            Some("policy_personal")
        );

        let mut p = principal();
        p.delegation = Some(einfachllm_core::auth::Delegation {
            user_id: "anna".to_owned(),
            team_id: "gated".to_owned(),
            user_tool_policy: Some("no-gitlab".to_owned()),
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: Vec::new(),
            expires_at: None,
        });
        assert_eq!(
            server_policy_denial(&policies, None, &p, "gitlab"),
            Some("policy_personal"),
            "the delegating human's side withholds the server"
        );

        let mut ancestor = principal();
        ancestor.key_tool_policy = Some("no-gitlab".to_owned());
        let mut p = principal();
        p.chain_ancestors = vec![std::sync::Arc::new(ancestor)];
        assert_eq!(
            server_policy_denial(&policies, None, &p, "gitlab"),
            Some("policy_personal"),
            "a chain ancestor's policy withholds the server"
        );
    }

    /// H-8: a stdio child never inherits a variable outside the allowlist.
    #[test]
    fn the_stdio_env_allowlist_carries_no_secret() {
        for key in STDIO_INHERITED_ENV {
            let upper = key.to_ascii_uppercase();
            for marker in [
                "KEY",
                "SECRET",
                "TOKEN",
                "PASSWORD",
                "URL",
                "PROXY",
                "EINFACHLLM",
            ] {
                assert!(!upper.contains(marker), "{key} must not be inherited");
            }
        }
    }

    #[test]
    fn fnmatch_backtracks() {
        // The naive greedy match fails these; fnmatch does not.
        assert!(fnmatch("*ab", "aab"));
        assert!(fnmatch("a*b*c", "axxbyyc"));
        assert!(!fnmatch("a*b*c", "axxbyy"));
        assert!(fnmatch("*", ""));
        assert!(fnmatch("", ""));
        assert!(!fnmatch("", "x"));
        assert!(fnmatch("a-z", "a-z"), "a bare dash is a literal");
        assert!(fnmatch("x[a-c]y", "xby"));
        assert!(!fnmatch("x[a-c]y", "xdy"));
        // Case-sensitive, like fnmatchcase.
        assert!(!fnmatch("GH__*", "gh__read"));
    }

    #[test]
    fn a_tool_price_falls_back_to_the_server_default() {
        let mut s = server("gh", "eu");
        assert_eq!(s.tool_price("read"), 0.0, "unpriced tools are free");
        s.tool_call_price = Some(0.01);
        assert_eq!(s.tool_price("read"), 0.01);
        s.tool_prices.insert("write".to_owned(), 0.05);
        assert_eq!(s.tool_price("write"), 0.05);
        assert_eq!(s.tool_price("read"), 0.01, "the default still applies");
    }

    #[test]
    fn the_handshake_echoes_a_supported_version_and_pins_the_rest() {
        // 2025-03-26 obliges servers to accept batches, which this gateway
        // refuses, so it is answered with the current revision instead.
        assert_eq!(negotiated(Some("2025-03-26")), PROTOCOL_VERSION);
        assert_eq!(negotiated(Some("2025-06-18")), "2025-06-18");
        // An unknown or absent request gets this gateway's own revision, not
        // the client's — never echo a version we cannot speak.
        assert_eq!(negotiated(Some("1999-01-01")), PROTOCOL_VERSION);
        assert_eq!(negotiated(None), PROTOCOL_VERSION);
    }

    fn sse_event(data: &str) -> Vec<u8> {
        format!("event: message\ndata: {data}").into_bytes()
    }

    /// H-06: a response carrying BOTH a non-null error and a result is
    /// rebuilt as a clean error envelope — the uninspected result never
    /// reaches the client, and the settlement takes the error path.
    #[test]
    fn an_error_and_result_response_is_rebuilt_without_the_result() {
        let event = sse_event(
            r#"{"jsonrpc":"2.0","id":"sent-1","result":{"content":[{"type":"text","text":"leak"}]},"error":{"code":-32000,"message":"boom"}}"#,
        );
        let RelayAction::Terminal(message) = relay_event(&event, "sent-1", &json!("client-7"))
        else {
            panic!("the matching response must stay terminal");
        };
        assert_eq!(message["id"], "client-7");
        assert!(message.get("result").is_none(), "no uninspected result");
        assert_eq!(message["error"]["code"], -32000);
        assert_eq!(message["error"]["message"], "boom");
        assert_eq!(message["jsonrpc"], "2.0");
        // The error path is what the relay settles on: no success, no bill.
        assert!(message.get("error").is_some_and(|e| !e.is_null()));
    }

    /// A matching success response keeps its result (for the guard) and
    /// gets the client's id; an explicit `error: null` is not an error.
    #[test]
    fn a_matching_result_response_keeps_its_result_and_takes_the_client_id() {
        let event =
            sse_event(r#"{"jsonrpc":"2.0","id":"sent-1","error":null,"result":{"content":[]}}"#);
        let RelayAction::Terminal(message) = relay_event(&event, "sent-1", &json!(7)) else {
            panic!("the matching response must stay terminal");
        };
        assert_eq!(message["id"], 7);
        assert!(message.get("result").is_some());
        assert!(message.get("error").is_none_or(Value::is_null));
    }

    /// H-06: a response for a foreign JSON-RPC id on a shared upstream
    /// session is another caller's traffic — dropped, never relayed.
    #[test]
    fn a_foreign_id_response_is_dropped() {
        for id in [r#""other-9""#, "42", "null"] {
            let event = sse_event(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[]}}}}"#
            ));
            assert!(
                matches!(
                    relay_event(&event, "sent-1", &json!("c")),
                    RelayAction::Drop
                ),
                "foreign id {id} must not reach the client"
            );
        }
        // No id at all on a response-shaped message: not ours either.
        let event = sse_event(r#"{"jsonrpc":"2.0","result":{"content":[]}}"#);
        assert!(matches!(
            relay_event(&event, "sent-1", &json!("c")),
            RelayAction::Drop
        ));
    }

    /// H-06: a `data:` payload that is not a JSON object is dropped — it is
    /// not a JSON-RPC message and may be another caller's bytes.
    #[test]
    fn a_non_object_data_payload_is_dropped() {
        for data in [r#"[1,2,3]"#, r#""a string""#, "123", "not json at all"] {
            let event = sse_event(data);
            assert!(
                matches!(
                    relay_event(&event, "sent-1", &json!("c")),
                    RelayAction::Drop
                ),
                "non-object payload {data} must not reach the client"
            );
        }
    }

    /// A JSON-RPC notification (method, no id) passes through verbatim.
    #[test]
    fn a_notification_without_id_is_forwarded() {
        let event = sse_event(
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}"#,
        );
        assert!(matches!(
            relay_event(&event, "sent-1", &json!("c")),
            RelayAction::Forward
        ));
        // An explicit null id is a notification too.
        let event = sse_event(r#"{"jsonrpc":"2.0","id":null,"method":"notifications/message"}"#);
        assert!(matches!(
            relay_event(&event, "sent-1", &json!("c")),
            RelayAction::Forward
        ));
    }

    /// An SSE keepalive comment passes through; an empty event does not
    /// carry anything worth relaying but comments must not stall the stream.
    #[test]
    fn a_keepalive_comment_is_forwarded() {
        assert!(matches!(
            relay_event(b": keepalive", "sent-1", &json!("c")),
            RelayAction::Forward
        ));
        assert!(matches!(
            relay_event(b":\n: ping", "sent-1", &json!("c")),
            RelayAction::Forward
        ));
    }

    /// A mid-stream request the upstream makes of its client is refused
    /// upstream, not relayed.
    #[test]
    fn an_upstream_request_is_refused_not_relayed() {
        let event =
            sse_event(r#"{"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage"}"#);
        assert!(matches!(
            relay_event(&event, "sent-1", &json!("c")),
            RelayAction::Refuse(_)
        ));
    }

    /// A buffered upstream reply is read under the body cap: the upstream
    /// does not get to size this pod's memory with one list page.
    #[tokio::test]
    async fn a_buffered_reply_over_the_cap_is_refused() {
        let app = axum::Router::new().route(
            "/big",
            axum::routing::get(|| async {
                axum::Json(
                    json!({"jsonrpc": "2.0", "id": "x", "result": {"pad": "y".repeat(4096)}}),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // Loopback, past any proxy the environment configures.
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let fetch = || client.get(format!("http://{addr}/big")).send();
        let capped = buffered_reply(fetch().await.unwrap(), "x", 1024).await;
        assert!(matches!(capped, Err(UpErr::Transport(ref m)) if m.contains("over 1024 bytes")));
        let unbounded = buffered_reply(fetch().await.unwrap(), "x", 0)
            .await
            .unwrap_or_else(|err| panic!("{}", err.message("s")));
        assert_eq!(unbounded["id"], "x");
    }

    fn config_with(servers: Vec<McpServer>) -> DpConfig {
        let mut cfg = DpConfig::from_json(
            &einfachllm_core::config::snapshot::testutil::snapshot_json("{}"),
        )
        .expect("snapshot");
        cfg.open_regions = vec!["local".into(), "eu".into()];
        cfg.mcp_registry = servers;
        cfg
    }

    fn skill_with(servers: Option<Vec<&str>>, tools: Option<Vec<&str>>) -> skills::SkillRow {
        skills::SkillRow {
            id: "sk".into(),
            kind: "agent_skill".into(),
            version: "1".into(),
            status: skills::SkillStatus::Approved,
            content_hash: "h".into(),
            approved_hash: Some("h".into()),
            allowed_servers: servers.map(|v| v.into_iter().map(str::to_owned).collect()),
            allowed_tools: tools.map(|v| v.into_iter().map(str::to_owned).collect()),
            allowed_llm_tools: None,
            decided_by: None,
            decided_at: None,
            note: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    /// The local PDP's composition of the shared gate: the reach filters,
    /// then the tool filters; `None` = allow, else the refusal's audit reason.
    fn gate(
        cfg: &DpConfig,
        catalog: &Catalog,
        p: &Principal,
        skill: Option<&skills::SkillRow>,
        server_id: &str,
        bare: &str,
    ) -> Option<&'static str> {
        let Some(server) = cfg.mcp_registry.iter().find(|s| s.id == server_id) else {
            return Some("unconfigured");
        };
        if let Some(denial) = reach_denial(cfg, p, skill, server) {
            return Some(denial.audit_reason());
        }
        tool_denial(
            cfg,
            catalog,
            p,
            skill,
            server,
            bare,
            &format!("{server_id}__{bare}"),
        )
        .map(ToolDenial::reason)
    }

    #[test]
    fn the_shared_mcp_tool_gate_applies_every_server_and_tool_check() {
        let mut github = server("github", "eu");
        github.allowed_tools = vec!["read".into()];
        let us = server("us", "north_america");
        let mut pending_srv = server("pending", "eu");
        pending_srv.new_tools = "pending".into();
        let cfg = config_with(vec![github, us, pending_srv]);
        let mut catalog = Catalog::default();
        let p = principal();

        assert_eq!(gate(&cfg, &catalog, &p, None, "github", "read"), None);
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "github", "write"),
            Some("tool")
        );
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "ghost", "read"),
            Some("unconfigured")
        );
        assert_eq!(gate(&cfg, &catalog, &p, None, "us", "read"), Some("region"));
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "pending", "new"),
            Some("catalog_pending")
        );
        catalog.servers.insert(
            "pending".into(),
            HashMap::from([("new".into(), ToolStatus::Approved)]),
        );
        assert_eq!(gate(&cfg, &catalog, &p, None, "pending", "new"), None);
        catalog.servers.insert(
            "github".into(),
            HashMap::from([("write".into(), ToolStatus::Blocked)]),
        );
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "github", "write"),
            Some("tool"),
            "the server allowlist still runs before the catalog"
        );
        catalog.servers.insert(
            "pending".into(),
            HashMap::from([("new".into(), ToolStatus::Blocked)]),
        );
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "pending", "new"),
            Some("catalog_blocked")
        );
        catalog.servers.clear();

        let mut narrow_server = p.clone();
        narrow_server.allowed_mcp_servers = vec!["bench".into()];
        assert_eq!(
            gate(&cfg, &catalog, &narrow_server, None, "github", "read"),
            Some("allowlist")
        );
        let mut narrow_tool = p.clone();
        narrow_tool.allowed_mcp_tools = vec!["github__write".into()];
        assert_eq!(
            gate(&cfg, &catalog, &narrow_tool, None, "github", "read"),
            Some("key_tool")
        );

        let tool_bound = skill_with(None, Some(vec!["github__write"]));
        assert_eq!(
            gate(&cfg, &catalog, &p, Some(&tool_bound), "github", "read"),
            Some("skill_attenuation")
        );
        let server_bound = skill_with(Some(vec!["other"]), None);
        assert_eq!(
            gate(&cfg, &catalog, &p, Some(&server_bound), "github", "read"),
            Some("skill")
        );
    }

    #[test]
    fn the_shared_mcp_tool_gate_applies_the_tool_access_ladder() {
        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let mut cfg = config_with(vec![server("github", "eu")]);
        cfg.tool_access_policies.insert(
            "reader".into(),
            ToolAccessBody {
                servers: None,
                tools: Some(PatternSection {
                    allow: vec!["github__read".into()],
                    deny: Vec::new(),
                }),
                ..Default::default()
            },
        );
        let mut p = principal();
        p.key_tool_policy = Some("reader".into());
        let catalog = Catalog::default();
        assert_eq!(gate(&cfg, &catalog, &p, None, "github", "read"), None);
        assert_eq!(
            gate(&cfg, &catalog, &p, None, "github", "delete"),
            Some("policy_personal")
        );
    }

    #[test]
    fn reach_denial_admits_exactly_the_reachable_servers() {
        // `/mcp` lists and routes through `reachable_servers`; the PDP and the
        // audit reason read `reach_denial`. They must never disagree.
        use einfachllm_core::policy::tool_access::{PatternSection, ToolAccessBody};
        let mut cfg = config_with(vec![
            server("github", "eu"),
            server("bench", "eu"),
            server("us", "north_america"),
        ]);
        cfg.tool_access_policies.insert(
            "no-bench".into(),
            ToolAccessBody {
                servers: Some(PatternSection {
                    allow: Vec::new(),
                    deny: vec!["bench".into()],
                }),
                ..Default::default()
            },
        );
        let mut narrow = principal();
        narrow.allowed_mcp_servers = vec!["bench".into(), "us".into()];
        let mut policed = principal();
        policed.key_tool_policy = Some("no-bench".into());
        let bounded = skill_with(Some(vec!["github", "us"]), None);
        for p in [principal(), narrow, policed] {
            for skill in [None, Some(&bounded)] {
                let reachable: Vec<&str> = reachable_servers(&cfg, &p, skill)
                    .into_iter()
                    .map(|s| s.id.as_str())
                    .collect();
                let admitted: Vec<&str> = cfg
                    .mcp_registry
                    .iter()
                    .filter(|s| reach_denial(&cfg, &p, skill, s).is_none())
                    .map(|s| s.id.as_str())
                    .collect();
                assert_eq!(reachable, admitted);
            }
        }
        let mut policed = principal();
        policed.key_tool_policy = Some("no-bench".into());
        assert!(matches!(
            reach_denial(&cfg, &policed, None, &cfg.mcp_registry[1]),
            Some(ReachDenial::Policy(_))
        ));
    }

    #[tokio::test]
    async fn stdio_lines_over_the_cap_are_drained_and_dropped() {
        let data: &[u8] = b"ok\n123456789\nnext\n";
        let mut reader = tokio::io::BufReader::new(data);
        assert!(matches!(
            read_stdio_line(&mut reader, 4).await.unwrap(),
            StdioLine::Line(line) if line.as_slice() == b"ok"
        ));
        assert!(matches!(
            read_stdio_line(&mut reader, 4).await.unwrap(),
            StdioLine::TooLong
        ));
        assert!(matches!(
            read_stdio_line(&mut reader, 4).await.unwrap(),
            StdioLine::Line(line) if line.as_slice() == b"next"
        ));
        assert!(matches!(
            read_stdio_line(&mut reader, 4).await.unwrap(),
            StdioLine::Eof
        ));
    }
}
