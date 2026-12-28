//! Bearer-key authentication against the gateway's own tables.
//!
//! One query joins `api_keys` → `users` → `teams` → `organizations` so the
//! principal carries everything the data plane enforces on: validity
//! (`revoked`, `expires_at`, `users.disabled`), the model allowlist, and the
//! policy attachments (rate, budget, tool, guardrail) by name — never spend,
//! which budget checks read from the ledger. Valid principals are cached with
//! a TTL; on
//! Postgres a LISTEN task on `einfachllm_events` drops revoked keys from the
//! cache cross-pod, on SQLite staleness is bounded by the TTL alone.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use sqlx::postgres::PgListener;
use sqlx::Row;
use tokio::sync::RwLock;

pub enum Db {
    Sqlite(sqlx::SqlitePool),
    Postgres(sqlx::PgPool),
}

/// The reserved identity placeholder that names the deployment credential in
/// per-user MCP caches. User ids are operator/IdP-chosen, so every user
/// creation path must refuse this value; otherwise a user could collide with
/// the deployment identity.
pub const DEPLOYMENT_IDENTITY: &str = "<deployment>";

pub fn is_reserved_user_id(id: &str) -> bool {
    id == DEPLOYMENT_IDENTITY
}

/// Everything the data plane knows about an authenticated key.
#[derive(Clone)]
pub struct Principal {
    pub key_id: String,
    /// The key's stored `hashed_key`: the key cache's index and what a
    /// settlement re-reads the live principal by. For a secret key it is the
    /// bearer's hash; for a workload key the binding's (`crate::workload`),
    /// which no bearer hashes to.
    pub key_hash: String,
    /// The rotation-chain root (`lineage_id or id`). Named-policy buckets
    /// follow the chain, so rotating a key cannot hand its holder a fresh
    /// full allowance.
    pub lineage_id: String,
    pub team_id: String,
    pub user_id: String,
    pub org_id: Option<String>,
    pub allowed_models: Vec<String>,
    // Fields the fail-closed gate reads (see proxy::unsupported_reason):
    // features the gateway enforces that this data plane does not implement.
    pub team_limit_policy: Option<String>,
    /// The org's rate-policy attachment (the outermost tenant scope).
    pub org_limit_policy: Option<String>,
    /// The money-window attachments: a team's own, its members' and its
    /// org's. A key carries none (limits belong to the team member).
    pub team_budget_policy: Option<String>,
    pub member_budget_policy: Option<String>,
    pub org_budget_policy: Option<String>,
    /// The tool-access policy attachments, by name: the org and team
    /// ceilings, and the key and user inputs of the personal ladder
    /// (key → user → the `tool_access` scope default). The compiled
    /// patterns live in the serving snapshot; evaluation reads these names
    /// and that snapshot only, never the database on the request path.
    pub org_tool_policy: Option<String>,
    pub team_tool_policy: Option<String>,
    pub key_tool_policy: Option<String>,
    pub user_tool_policy: Option<String>,
    pub member_limit_policy: Option<String>,
    pub guardrail_policy: Option<String>,
    /// The response-cache attachment in force: the key's own, else its
    /// team's (`COALESCE`). The reserved `off` on a key opts it out
    /// (`crate::policy::cache`). Never set on a delegated or chained call.
    pub cache_policy: Option<String>,
    /// The key's A2A and MCP entitlements: empty = every agent/server
    /// the tenant may use, not none. `allowlist_unparseable` covers these
    /// too — a column this process cannot read is never "unrestricted".
    pub allowed_a2a_agents: Vec<String>,
    pub allowed_mcp_servers: Vec<String>,
    pub allowed_mcp_tools: Vec<String>,
    /// The key's source-IP allowlist (`ip_allowlist`), empty = unrestricted.
    /// Checked against the client address the gateway authenticates on — see
    /// `clientip`.
    pub ip_allowlist: Vec<String>,
    pub audit_content: bool, // key- or team-level content audit opt-in
    /// Team entitlement entries (literal names and/or config group names);
    /// empty = unrestricted.
    pub team_allowed_models: Vec<String>,
    /// The key's or team's `allowed_models` column could not be read as a
    /// JSON list of names. Never "unrestricted": the gate fails closed.
    pub allowlist_unparseable: bool,
    /// The regions this caller may reach (`crate::region`): its
    /// organization's own list, or the deployment's `open_regions` when the
    /// organization follows it. Checked against the live default per request.
    pub regions: crate::region::RegionCeiling,
    /// EU AI Act attribution, key override with team fallback —
    /// denormalized onto every usage row like the gateway does, so stats and
    /// exports keep their regulated-use filters when traffic moves here.
    pub risk_class: Option<String>,
    pub use_case: Option<String>,
    /// Stage B: the key's delegation binding, `(issuer, client id)`: a
    /// human's token must come from that issuer and name that client as its
    /// actor (`docs/delegation.md`).
    pub delegation_client: Option<(String, String)>,
    /// The teams whose members may delegate to this key's agent (empty:
    /// nobody, and for a key whose user is no agent).
    pub delegation_teams: Vec<String>,
    /// Set on a delegated call only: the human the agent acts for, and what
    /// narrows the agent's rights.
    pub delegation: Option<Delegation>,
    /// Stage C: set when the call's chain handle resolved for this key's
    /// identity (`crate::chain`).
    pub chain: Option<crate::chain::ChainRef>,
    /// The key's agent acts only within a chain (`agents.chain_only`): every
    /// call must present a live handle, and its rights are narrowed by it.
    pub chain_only: bool,
    /// Set on a chained call of a chain-only agent: the principals of the
    /// keys of every hop before this one, root first. Every check that cannot
    /// be folded into this principal's own fields asks each of them too
    /// (`docs/agent-chains.md`, C4).
    pub chain_ancestors: Vec<Arc<Principal>>,
    /// Set when the bearer is a first-class OAuth token (`oauth_tokens`):
    /// the scopes and resource it was granted. Admission checks them against
    /// the surface the token is presented to (`crate::oauth::Surface`).
    pub oauth: Option<crate::oauth::OAuthGrant>,
    /// The key's user is the one who was shown its secret
    /// (`api_keys.secret_holder`), or signed in for this OAuth token. Only
    /// such a credential may use the user's personal upstream connections:
    /// an administrator who mints or rotates a member's key holds its secret
    /// too. See [`Principal::connection_user`].
    pub held_by_user: bool,
}

/// The human a delegated call is made for, resolved from a verified token,
/// with the rights that narrow the agent's: the human's personal tool
/// policy and the delegating team's ceilings.
#[derive(Clone, Debug)]
pub struct Delegation {
    pub user_id: String,
    /// The delegation team the human is a member of (the first by id when
    /// several match).
    pub team_id: String,
    pub user_tool_policy: Option<String>,
    pub team_tool_policy: Option<String>,
    /// The delegating team's guardrail policy, if any (`teams.guardrail_policy`).
    pub team_guardrail_policy: Option<String>,
    /// The delegating team's model entitlement; empty = unrestricted.
    pub team_allowed_models: Vec<String>,
    /// The verified token's `exp` (epoch seconds): a chain node made under
    /// this delegation lives no longer (Stage C, C6).
    pub expires_at: Option<i64>,
}

impl Principal {
    /// All team guardrail-policy attachments that bind this call: the key's
    /// own team, the delegating person's team (Stage B / Stage C), and every
    /// ancestor on the agent chain (Stage C).
    pub fn guardrail_policies(&self) -> Vec<Option<&str>> {
        let mut policies = vec![self.guardrail_policy.as_deref()];
        if let Some(d) = &self.delegation {
            policies.push(d.team_guardrail_policy.as_deref());
        }
        for ancestor in &self.chain_ancestors {
            policies.push(ancestor.guardrail_policy.as_deref());
            if let Some(d) = &ancestor.delegation {
                policies.push(d.team_guardrail_policy.as_deref());
            }
        }
        policies
    }

    /// The user an upstream should see: the human on a delegated call, the
    /// key's user otherwise (MCP per-user delegated OAuth).
    pub fn upstream_user(&self) -> &str {
        self.delegation
            .as_ref()
            .map_or(self.user_id.as_str(), |d| d.user_id.as_str())
    }

    /// The user whose personal MCP connection this call may use, `None` for
    /// the deployment's credential: the human on a delegated call (their own
    /// token vouches for them), else the key's user, and only when that user
    /// alone was given the secret.
    pub fn connection_user(&self) -> Option<&str> {
        match &self.delegation {
            Some(d) => Some(d.user_id.as_str()),
            None => self.held_by_user.then_some(self.user_id.as_str()),
        }
    }

    /// The human a usage row names as the delegator: the delegating human
    /// on a delegated call, the chain's root human on a chained one.
    pub fn delegator_id(&self) -> Option<String> {
        self.delegation
            .as_ref()
            .map(|d| d.user_id.clone())
            .or_else(|| self.chain.as_ref().and_then(|c| c.delegator_id.clone()))
    }
}

/// Distinct denial reasons so the handler can render the gateway's exact
/// messages: a missing/malformed header, an unknown /
/// revoked key / disabled user ("invalid API key"), and an expired key
/// ("API key expired") — an expired credential must not read as a wrong one.
/// A disabled user's key answers exactly like an unknown one but is audited
/// as its own action (`auth.user_disabled`), like the gateway. An agent whose
/// owner is disabled counts as disabled: the owner answers for it, and a
/// disabled (or SCIM-deprovisioned) owner stops it the same way. Disabling a
/// user clears the key cache on every pod (`user.disable`), so this takes
/// effect at once.
pub enum AuthError {
    Malformed,
    Invalid,
    Disabled,
    Expired,
    Backend,
    /// A workload token from a configured issuer that was refused, or whose
    /// subject no live key is bound to. Answers like an unknown key.
    Workload(crate::workload::Refusal),
    /// The credential is good, but its team or organization is stopped
    /// (`suspended`). Unlike a disabled user's key this says so: the holder
    /// has proven the key, and needs to know it is not theirs to fix.
    Suspended {
        key_id: String,
        team_id: String,
    },
    /// The key authenticated, its delegation header did not
    /// (`crate::delegation`). Carries the key id for the audit row.
    Delegation(crate::delegation::DelegationError, String),
    /// The key authenticated, its chain handle did not resolve
    /// (`crate::chain`). Carries the key id for the audit row.
    Chain(crate::chain::ChainError, String),
    /// An OAuth token whose granted scope or resource does not cover the
    /// surface it was presented to. Carries the token id for the audit row.
    OAuthScope(String),
}

const SQLITE_QUERY: &str = "SELECT k.id, k.hashed_key, k.team_id, k.user_id, k.secret_holder, k.revoked, \
     (u.disabled OR COALESCE(ow.disabled, 0)) AS disabled, \
     COALESCE(k.expires_at IS NOT NULL AND julianday(k.expires_at) < julianday('now'), 1) AS expired, \
     CAST((julianday(k.expires_at) - julianday('now')) * 86400.0 AS REAL) AS expires_in, \
     (t.suspended OR COALESCE(o.suspended, 0)) AS suspended, \
     o.allowed_regions AS org_allowed_regions, \
     CAST(k.allowed_models AS TEXT) AS allowed_models, \
     t.org_id, \
     k.lineage_id, \
     t.limit_policy AS team_limit_policy, \
     o.limit_policy AS org_limit_policy, \
     t.budget_policy AS team_budget_policy, \
     t.member_budget_policy AS member_budget_policy, \
     o.budget_policy AS org_budget_policy, \
     o.tool_policy AS org_tool_policy, t.tool_policy AS team_tool_policy, \
     k.tool_policy AS key_tool_policy, u.tool_policy AS user_tool_policy, \
     t.member_limit_policy, \
     t.guardrail_policy, \
     COALESCE(k.cache_policy, t.cache_policy) AS cache_policy, \
     CAST(k.ip_allowlist AS TEXT) AS ip_allowlist, \
     CAST(k.allowed_a2a_agents AS TEXT) AS allowed_a2a_agents, CAST(k.allowed_mcp_servers AS TEXT) AS allowed_mcp_servers, CAST(k.allowed_mcp_tools AS TEXT) AS allowed_mcp_tools, \
     (k.audit_content OR t.audit_content) AS audit_content, \
     COALESCE(k.risk_class, t.risk_class) AS risk_class, \
     COALESCE(k.use_case, t.use_case) AS use_case, \
     CAST(t.allowed_models AS TEXT) AS team_allowed_models, \
     k.delegation_issuer, k.delegation_client_id, \
     CAST(ag.delegation_teams AS TEXT) AS delegation_teams, \
     COALESCE(ag.chain_only, 0) AS chain_only \
     FROM api_keys k \
     JOIN users u ON u.id = k.user_id \
     JOIN team_membership tm ON tm.user_id = k.user_id AND tm.team_id = k.team_id \
     LEFT JOIN agents ag ON ag.user_id = u.id \
     LEFT JOIN users ow ON ow.id = ag.owner_id \
     JOIN teams t ON t.id = k.team_id \
     LEFT JOIN organizations o ON o.id = t.org_id \
     WHERE k.hashed_key = ?1";

const SQLITE_OAUTH_QUERY: &str = "SELECT ot.id, ot.access_token_hash AS hashed_key, \
     ot.team_id, ot.user_id, ot.user_id AS secret_holder, ot.revoked, \
     ot.scope AS oauth_scope, ot.resource AS oauth_resource, \
     u.disabled AS disabled, \
     COALESCE(julianday(ot.expires_at) < julianday('now'), 1) AS expired, \
     CAST((julianday(ot.expires_at) - julianday('now')) * 86400.0 AS REAL) AS expires_in, \
     (t.suspended OR COALESCE(o.suspended, 0)) AS suspended, \
     o.allowed_regions AS org_allowed_regions, \
     '[]' AS allowed_models, \
     t.org_id, \
     ('oauth:' || ot.user_id || ':' || ot.team_id) AS lineage_id, \
     t.limit_policy AS team_limit_policy, \
     o.limit_policy AS org_limit_policy, \
     t.budget_policy AS team_budget_policy, \
     t.member_budget_policy AS member_budget_policy, \
     o.budget_policy AS org_budget_policy, \
     o.tool_policy AS org_tool_policy, t.tool_policy AS team_tool_policy, \
     NULL AS key_tool_policy, u.tool_policy AS user_tool_policy, \
     t.member_limit_policy, \
     t.guardrail_policy, \
     t.cache_policy AS cache_policy, \
     '[]' AS ip_allowlist, \
     '[]' AS allowed_a2a_agents, '[]' AS allowed_mcp_servers, '[]' AS allowed_mcp_tools, \
     t.audit_content AS audit_content, \
     t.risk_class AS risk_class, \
     t.use_case AS use_case, \
     CAST(t.allowed_models AS TEXT) AS team_allowed_models, \
     NULL AS delegation_issuer, NULL AS delegation_client_id, \
     NULL AS delegation_teams, \
     0 AS chain_only \
     FROM oauth_tokens ot \
     JOIN users u ON u.id = ot.user_id \
     JOIN team_membership tm ON tm.user_id = ot.user_id AND tm.team_id = ot.team_id \
     JOIN teams t ON t.id = ot.team_id \
     LEFT JOIN organizations o ON o.id = t.org_id \
     WHERE ot.access_token_hash = ?1";

const PG_OAUTH_QUERY: &str = "SELECT ot.id, ot.access_token_hash AS hashed_key, \
     ot.team_id, ot.user_id, ot.user_id AS secret_holder, ot.revoked, \
     ot.scope AS oauth_scope, ot.resource AS oauth_resource, \
     u.disabled AS disabled, \
     (ot.expires_at < now()) AS expired, \
     EXTRACT(EPOCH FROM (ot.expires_at - now()))::float8 AS expires_in, \
     (t.suspended OR COALESCE(o.suspended, false)) AS suspended, \
     o.allowed_regions AS org_allowed_regions, \
     '[]'::text AS allowed_models, \
     t.org_id, \
     ('oauth:' || ot.user_id || ':' || ot.team_id) AS lineage_id, \
     t.limit_policy AS team_limit_policy, \
     o.limit_policy AS org_limit_policy, \
     t.budget_policy AS team_budget_policy, \
     t.member_budget_policy AS member_budget_policy, \
     o.budget_policy AS org_budget_policy, \
     o.tool_policy AS org_tool_policy, t.tool_policy AS team_tool_policy, \
     NULL::text AS key_tool_policy, u.tool_policy AS user_tool_policy, \
     t.member_limit_policy, \
     t.guardrail_policy, \
     t.cache_policy AS cache_policy, \
     '[]'::text AS ip_allowlist, \
     '[]'::text AS allowed_a2a_agents, '[]'::text AS allowed_mcp_servers, '[]'::text AS allowed_mcp_tools, \
     t.audit_content AS audit_content, \
     t.risk_class AS risk_class, \
     t.use_case AS use_case, \
     t.allowed_models::text AS team_allowed_models, \
     NULL::text AS delegation_issuer, NULL::text AS delegation_client_id, \
     NULL::text AS delegation_teams, \
     false AS chain_only \
     FROM oauth_tokens ot \
     JOIN users u ON u.id = ot.user_id \
     JOIN team_membership tm ON tm.user_id = ot.user_id AND tm.team_id = ot.team_id \
     JOIN teams t ON t.id = ot.team_id \
     LEFT JOIN organizations o ON o.id = t.org_id \
     WHERE ot.access_token_hash = $1";

const PG_QUERY: &str = "SELECT k.id, k.hashed_key, k.team_id, k.user_id, k.secret_holder, k.revoked, \
     (u.disabled OR COALESCE(ow.disabled, false)) AS disabled, \
     (k.expires_at IS NOT NULL AND k.expires_at < now()) AS expired, \
     EXTRACT(EPOCH FROM (k.expires_at - now()))::float8 AS expires_in, \
     (t.suspended OR COALESCE(o.suspended, false)) AS suspended, \
     o.allowed_regions AS org_allowed_regions, \
     k.allowed_models::text AS allowed_models, \
     t.org_id, \
     k.lineage_id, \
     t.limit_policy AS team_limit_policy, \
     o.limit_policy AS org_limit_policy, \
     t.budget_policy AS team_budget_policy, \
     t.member_budget_policy AS member_budget_policy, \
     o.budget_policy AS org_budget_policy, \
     o.tool_policy AS org_tool_policy, t.tool_policy AS team_tool_policy, \
     k.tool_policy AS key_tool_policy, u.tool_policy AS user_tool_policy, \
     t.member_limit_policy, \
     t.guardrail_policy, \
     COALESCE(k.cache_policy, t.cache_policy) AS cache_policy, \
     k.ip_allowlist::text AS ip_allowlist, \
     k.allowed_a2a_agents::text AS allowed_a2a_agents, k.allowed_mcp_servers::text AS allowed_mcp_servers, k.allowed_mcp_tools::text AS allowed_mcp_tools, \
     (k.audit_content OR t.audit_content) AS audit_content, \
     COALESCE(k.risk_class, t.risk_class) AS risk_class, \
     COALESCE(k.use_case, t.use_case) AS use_case, \
     t.allowed_models::text AS team_allowed_models, \
     k.delegation_issuer, k.delegation_client_id, \
     ag.delegation_teams::text AS delegation_teams, \
     COALESCE(ag.chain_only, false) AS chain_only \
     FROM api_keys k \
     JOIN users u ON u.id = k.user_id \
     JOIN team_membership tm ON tm.user_id = k.user_id AND tm.team_id = k.team_id \
     LEFT JOIN agents ag ON ag.user_id = u.id \
     LEFT JOIN users ow ON ow.id = ag.owner_id \
     JOIN teams t ON t.id = k.team_id \
     LEFT JOIN organizations o ON o.id = t.org_id \
     WHERE k.hashed_key = $1";

/// A validated row: the principal plus seconds until the key expires
/// (`None` = never), which caps how long it may be cached.
fn principal_from_row(row: &impl RowLike) -> Result<(Arc<Principal>, Option<f64>), AuthError> {
    principal_from_row_with(row, None)
}

/// An `oauth_tokens` row: the same principal, carrying its grant.
fn principal_from_oauth_row(
    row: &impl RowLike,
) -> Result<(Arc<Principal>, Option<f64>), AuthError> {
    let grant = crate::oauth::OAuthGrant::from_columns(
        &row.opt_string("oauth_scope").unwrap_or_default(),
        row.opt_string("oauth_resource"),
    );
    principal_from_row_with(row, Some(grant))
}

fn principal_from_row_with(
    row: &impl RowLike,
    oauth: Option<crate::oauth::OAuthGrant>,
) -> Result<(Arc<Principal>, Option<f64>), AuthError> {
    if row.bool_("revoked") {
        return Err(AuthError::Invalid);
    }
    if row.bool_("disabled") {
        return Err(AuthError::Disabled);
    }
    if row.bool_("expired") {
        return Err(AuthError::Expired);
    }
    if row.bool_("suspended") {
        return Err(AuthError::Suspended {
            key_id: row.string_("id"),
            team_id: row.string_("team_id"),
        });
    }
    let (allowed, allowed_ok) = parse_allowlist(&row.string_("allowed_models"));
    let (team_allowed, team_ok) = parse_allowlist(&row.string_("team_allowed_models"));
    // The IP allowlist is read the same way, and an unreadable one is not
    // "unrestricted" either: it joins the fail-closed gate rather than
    // silently dropping the restriction the key was minted with.
    let (ip_allowlist, ip_ok) = parse_allowlist(&row.string_("ip_allowlist"));
    let (a2a_agents, a2a_ok) = parse_allowlist(&row.string_("allowed_a2a_agents"));
    let (mcp_servers, mcp_servers_ok) = parse_allowlist(&row.string_("allowed_mcp_servers"));
    let (mcp_tools, mcp_tools_ok) = parse_allowlist(&row.string_("allowed_mcp_tools"));
    let principal = Arc::new(Principal {
        key_id: row.string_("id"),
        key_hash: row.string_("hashed_key"),
        team_id: row.string_("team_id"),
        user_id: row.string_("user_id"),
        org_id: row.opt_string("org_id"),
        allowed_models: allowed,
        lineage_id: row
            .opt_string("lineage_id")
            .unwrap_or_else(|| row.string_("id")),
        team_limit_policy: row.opt_string("team_limit_policy"),
        org_limit_policy: row.opt_string("org_limit_policy"),
        team_budget_policy: row.opt_string("team_budget_policy"),
        member_budget_policy: row.opt_string("member_budget_policy"),
        org_budget_policy: row.opt_string("org_budget_policy"),
        org_tool_policy: row.opt_string("org_tool_policy"),
        team_tool_policy: row.opt_string("team_tool_policy"),
        key_tool_policy: row.opt_string("key_tool_policy"),
        user_tool_policy: row.opt_string("user_tool_policy"),
        member_limit_policy: row.opt_string("member_limit_policy"),
        guardrail_policy: row.opt_string("guardrail_policy"),
        cache_policy: row.opt_string("cache_policy"),
        ip_allowlist,
        allowed_a2a_agents: a2a_agents,
        allowed_mcp_servers: mcp_servers,
        allowed_mcp_tools: mcp_tools,
        audit_content: row.bool_("audit_content"),
        team_allowed_models: team_allowed,
        allowlist_unparseable: !(allowed_ok
            && team_ok
            && ip_ok
            && a2a_ok
            && mcp_servers_ok
            && mcp_tools_ok),
        regions: crate::region::RegionCeiling::from_column(
            row.opt_string("org_allowed_regions").as_deref(),
        ),
        risk_class: row.opt_string("risk_class"),
        use_case: row.opt_string("use_case"),
        delegation_client: row
            .opt_string("delegation_issuer")
            .zip(row.opt_string("delegation_client_id")),
        delegation_teams: row
            .opt_string("delegation_teams")
            .map(|text| parse_allowlist(&text).0)
            .unwrap_or_default(),
        delegation: None,
        chain: None,
        chain_only: row.bool_("chain_only"),
        chain_ancestors: Vec::new(),
        oauth,
        held_by_user: row.opt_string("secret_holder") == Some(row.string_("user_id")),
    });
    Ok((principal, row.opt_f64("expires_in")))
}

/// An `allowed_models` JSON column as the gateway reads it: a list of names
/// (empty = unrestricted). Anything else — malformed JSON, a non-list, a
/// non-string entry — is reported as unparseable so the caller fails closed
/// instead of treating it as "no restriction".
pub(crate) fn parse_allowlist(text: &str) -> (Vec<String>, bool) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return (Vec::new(), false);
    };
    // A JSON `null` column means "unrestricted" — not unreadable.
    if value.is_null() {
        return (Vec::new(), true);
    }
    let Some(list) = value.as_array() else {
        return (Vec::new(), false);
    };
    let names: Vec<String> = list
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let all_strings = names.len() == list.len();
    (names, all_strings)
}

/// The tiny row-access surface both backends share, so row mapping is written
/// once per query instead of per driver.
///
/// Each accessor names one Rust type, and sqlx's `Row::get` *panics* when the
/// column's wire type is not compatible with it — so the query, not the
/// mapping, has to produce a compatible type on both backends. In practice:
/// select an `integer` column (Postgres `INT4`) as `CAST(… AS BIGINT)` for
/// `opt_i64`, a JSON column as `CAST(… AS TEXT)`, and a
/// `DateTime(timezone=True)` (Postgres `timestamptz`) through a text
/// rendering, never as the bare column. The queries in this crate and in
/// `admin_api` do exactly that.
/// `Send + Sync` because the write surfaces hold rows across awaits inside a
/// transaction, and an axum handler's future has to stay `Send`.
pub trait RowLike: Send + Sync {
    fn bool_(&self, name: &str) -> bool;
    fn opt_bool(&self, name: &str) -> Option<bool>;
    fn string_(&self, name: &str) -> String;
    fn opt_string(&self, name: &str) -> Option<String>;
    fn opt_f64(&self, name: &str) -> Option<f64>;
    fn opt_i64(&self, name: &str) -> Option<i64>;
}

impl RowLike for sqlx::sqlite::SqliteRow {
    fn bool_(&self, name: &str) -> bool {
        self.get(name)
    }
    fn opt_bool(&self, name: &str) -> Option<bool> {
        self.get(name)
    }
    fn string_(&self, name: &str) -> String {
        self.get(name)
    }
    fn opt_string(&self, name: &str) -> Option<String> {
        self.get(name)
    }
    // SQLite types values, not columns: `SUM` over rows that all happen to
    // hold integers returns an INTEGER even from a REAL column, and the same
    // expression returns a REAL on other data. Decoding strictly would panic
    // on whichever half of the aggregates the fixture did not produce, so
    // both accessors fall back to the other storage class — which is what
    // the gateway's `float(row[i])` / `int(row[i])` do.
    fn opt_f64(&self, name: &str) -> Option<f64> {
        match self.try_get::<Option<f64>, _>(name) {
            Ok(value) => value,
            Err(_) => self
                .try_get::<Option<i64>, _>(name)
                .ok()
                .flatten()
                .map(|v| v as f64),
        }
    }
    fn opt_i64(&self, name: &str) -> Option<i64> {
        match self.try_get::<Option<i64>, _>(name) {
            Ok(value) => value,
            Err(_) => self
                .try_get::<Option<f64>, _>(name)
                .ok()
                .flatten()
                .map(|v| v as i64),
        }
    }
}

impl RowLike for sqlx::postgres::PgRow {
    fn bool_(&self, name: &str) -> bool {
        self.get(name)
    }
    fn opt_bool(&self, name: &str) -> Option<bool> {
        self.get(name)
    }
    fn string_(&self, name: &str) -> String {
        self.get(name)
    }
    fn opt_string(&self, name: &str) -> Option<String> {
        self.get(name)
    }
    // Postgres types columns, but an aggregate's type still depends on the
    // expression: `SUM` over an integer column is BIGINT (NUMERIC for
    // bigint), over a double is DOUBLE PRECISION, and `percentile_disc`
    // returns the input's type. The same widening as the SQLite impl keeps a
    // caller from having to know which.
    //
    // Plain `integer` columns (the rate limits, the audit and usage ids,
    // token counts) are INT4, which sqlx refuses to decode as i64. Reading
    // them strictly as BIGINT made every such value `None` — a rate limit
    // that was set read as "no limit" — so INT4 (and REAL) are accepted too.
    fn opt_f64(&self, name: &str) -> Option<f64> {
        if let Ok(value) = self.try_get::<Option<f64>, _>(name) {
            return value;
        }
        if let Ok(value) = self.try_get::<Option<f32>, _>(name) {
            return value.map(f64::from);
        }
        pg_integer(self, name).map(|v| v as f64)
    }
    fn opt_i64(&self, name: &str) -> Option<i64> {
        if let Some(value) = pg_integer(self, name) {
            return Some(value);
        }
        self.try_get::<Option<f64>, _>(name)
            .ok()
            .flatten()
            .map(|v| v as i64)
    }
}

/// An integer column of any Postgres width (BIGINT, INTEGER, SMALLINT).
fn pg_integer(row: &sqlx::postgres::PgRow, name: &str) -> Option<i64> {
    if let Ok(value) = row.try_get::<Option<i64>, _>(name) {
        return value;
    }
    if let Ok(value) = row.try_get::<Option<i32>, _>(name) {
        return value.map(i64::from);
    }
    row.try_get::<Option<i16>, _>(name)
        .ok()
        .flatten()
        .map(i64::from)
}

async fn lookup(db: &Db, hashed: &str) -> Result<(Arc<Principal>, Option<f64>), AuthError> {
    let key_hit = match db {
        Db::Sqlite(pool) => sqlx::query(SQLITE_QUERY)
            .bind(hashed)
            .fetch_optional(pool)
            .await
            .map_err(|_| AuthError::Backend)?
            .map(|r| principal_from_row(&r)),
        Db::Postgres(pool) => sqlx::query(PG_QUERY)
            .bind(hashed)
            .fetch_optional(pool)
            .await
            .map_err(|_| AuthError::Backend)?
            .map(|r| principal_from_row(&r)),
    };
    if let Some(res) = key_hit {
        return res;
    }
    // First-class OAuth tokens (`eoa_…`, stored hashed in `oauth_tokens`).
    match db {
        Db::Sqlite(pool) => sqlx::query(SQLITE_OAUTH_QUERY)
            .bind(hashed)
            .fetch_optional(pool)
            .await
            .map_err(|_| AuthError::Backend)?
            .map_or(Err(AuthError::Invalid), |r| principal_from_oauth_row(&r)),
        Db::Postgres(pool) => sqlx::query(PG_OAUTH_QUERY)
            .bind(hashed)
            .fetch_optional(pool)
            .await
            .map_err(|_| AuthError::Backend)?
            .map_or(Err(AuthError::Invalid), |r| principal_from_oauth_row(&r)),
    }
}

/// Same bound as the gateway's `KeyCache` maxsize.
const CACHE_MAX_ENTRIES: usize = 10_000;

pub struct KeyCache {
    /// Nanoseconds; settable, since a config reload that changes
    /// `key_cache_ttl_seconds` rebuilds the gateway's cache with the new TTL.
    ttl_nanos: AtomicU64,
    entries: RwLock<HashMap<String, (Instant, Arc<Principal>)>>,
    /// Bumped by every invalidation. A fill captured before an invalidation
    /// (the DB read raced a revocation or tenancy change) is discarded in
    /// `put` instead of resurrecting the stale snapshot for a full TTL — the
    /// same generation guard the budget spend cache uses.
    generation: AtomicU64,
}

impl KeyCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl_nanos: AtomicU64::new(ttl.as_nanos() as u64),
            entries: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    pub fn ttl(&self) -> Duration {
        Duration::from_nanos(self.ttl_nanos.load(Ordering::Relaxed))
    }

    /// Adopt a new TTL for entries cached from now on; the caller clears the
    /// existing ones (the gateway builds a fresh cache).
    pub fn set_ttl(&self, ttl: Duration) {
        self.ttl_nanos
            .store(ttl.as_nanos() as u64, Ordering::Relaxed);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) async fn get(&self, hashed: &str) -> Option<Arc<Principal>> {
        let entries = self.entries.read().await;
        let (expiry, principal) = entries.get(hashed)?;
        (*expiry > Instant::now()).then(|| principal.clone())
    }

    /// Cache a valid principal. The entry lives for the TTL, capped at the
    /// key's own expiry so a hit can never outlive the key (the gateway
    /// re-checks `expires_at` on every cache hit; the cap is our equivalent).
    pub(crate) async fn put(
        &self,
        hashed: String,
        principal: Arc<Principal>,
        expires_in: Option<f64>,
        read_generation: u64,
    ) {
        if self.generation.load(Ordering::Acquire) != read_generation {
            return; // an invalidation raced the DB read; don't cache the stale row
        }
        let mut lifetime = self.ttl();
        if let Some(secs) = expires_in {
            if secs <= 0.0 {
                return;
            }
            lifetime = lifetime.min(Duration::from_secs_f64(secs));
        }
        if lifetime.is_zero() {
            return;
        }
        let mut entries = self.entries.write().await;
        // Again under the lock. Every invalidation bumps the generation
        // *before* it takes this lock, so an invalidation that landed while
        // we waited for it is visible here — without the re-check it would
        // clear the map and this insert would put the stale row straight
        // back, for a full TTL.
        if self.generation.load(Ordering::Acquire) != read_generation {
            return;
        }
        // Bounded like the gateway's cache (maxsize 10k): sweep expired
        // entries at the cap, then shed arbitrary ones if genuinely full, so
        // many distinct or expiring keys cannot grow the map without bound.
        // Inserts happen only on cache misses, so the sweep is off the hot
        // path.
        if entries.len() >= CACHE_MAX_ENTRIES {
            let now = Instant::now();
            entries.retain(|_, (expiry, _)| *expiry > now);
            while entries.len() >= CACHE_MAX_ENTRIES {
                let victim = entries.keys().next().cloned().expect("non-empty map");
                entries.remove(&victim);
            }
        }
        entries.insert(hashed, (Instant::now() + lifetime, principal));
    }

    pub async fn invalidate(&self, hashed: &str) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.entries.write().await.remove(hashed);
    }

    pub async fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.entries.write().await.clear();
    }
}

/// The bearer token's SHA-256. The RFC 6750 scheme is matched case-insensitively and
/// the token is everything after the seven-character `bearer ` prefix —
/// untrimmed, so a token the gateway rejects (say, a doubled space) is not
/// quietly accepted here.
pub fn hash_bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    bearer_token(headers).map(|token| hex::encode(Sha256::digest(token.as_bytes())))
}

/// The bearer token itself, parsed as [`hash_bearer`] parses it.
fn bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    const PREFIX: &[u8] = b"bearer ";
    let bytes = value.as_bytes();
    if bytes.len() < PREFIX.len() || !bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    // The prefix is pure ASCII, so the byte offset is a char boundary.
    Some(&value[PREFIX.len()..])
}

/// Cache-first authentication; only valid principals are cached, so revoked /
/// expired / disabled / suspended and unknown keys hit the DB on every call.
///
/// A bearer that is a workload token (a JWT whose `iss` is a configured
/// workload issuer) is verified and resolved through the key bound to its
/// subject; a refusal is final and never falls through to the hashed lookup.
/// Anything else is hashed and looked up as a key.
pub async fn authenticate(
    db: &Db,
    cache: &KeyCache,
    workload: &crate::workload::WorkloadStore,
    delegator: &crate::delegation::Delegator<'_>,
    chains: &crate::chain::ChainHeaders<'_>,
    headers: &axum::http::HeaderMap,
) -> Result<Arc<Principal>, AuthError> {
    let principal = authenticate_key(db, cache, workload, headers).await?;
    let key_id = principal.key_id.clone();
    // The chain first: a handle with a delegation header is refused before
    // the delegation token is verified (C9).
    let principal = crate::chain::resolve(db, cache, principal, headers, chains)
        .await
        .map_err(|err| AuthError::Chain(err, key_id.clone()))?;
    // A chain-only agent acts only within a chain (C3): no handle, no call.
    if principal.chain_only && principal.chain.is_none() {
        return Err(AuthError::Chain(crate::chain::ChainError::Required, key_id));
    }
    crate::delegation::resolve(db, cache, delegator, principal, headers)
        .await
        .map_err(|err| AuthError::Delegation(err, key_id))
}

/// The key's own principal, before any delegation.
async fn authenticate_key(
    db: &Db,
    cache: &KeyCache,
    workload: &crate::workload::WorkloadStore,
    headers: &axum::http::HeaderMap,
) -> Result<Arc<Principal>, AuthError> {
    let token = bearer_token(headers).ok_or(AuthError::Malformed)?;
    if !workload.is_empty() {
        if let Some(verdict) = workload.verify(token).await {
            let verified = verdict.map_err(AuthError::Workload)?;
            return match principal_by_hash(db, cache, &verified.binding_hash()).await {
                // No live key holds the binding (none was created, or it was
                // revoked): the token is good, the subject is not let in.
                Err(AuthError::Invalid) => {
                    Err(AuthError::Workload(crate::workload::Refusal::Unbound))
                }
                other => other,
            };
        }
    }
    let hashed = hex::encode(Sha256::digest(token.as_bytes()));
    principal_by_hash(db, cache, &hashed).await
}

/// The live principal for an already-hashed key: the cache when it holds
/// one, the database otherwise. What a settlement reads to charge the key's
/// and team's *current* per-minute ceilings rather than the ones the request
/// was admitted under — a bucket's capacity is its identity, so settling a
/// stale limit into the live bucket would reset it.
pub async fn principal_by_hash(
    db: &Db,
    cache: &KeyCache,
    hashed: &str,
) -> Result<Arc<Principal>, AuthError> {
    if let Some(principal) = cache.get(hashed).await {
        return Ok(principal);
    }
    let read_generation = cache.generation();
    let (principal, expires_in) = lookup(db, hashed).await?;
    cache
        .put(
            hashed.to_owned(),
            principal.clone(),
            expires_in,
            read_generation,
        )
        .await;
    Ok(principal)
}

/// Callback invoked when a peer pod publishes a cache-invalidation event
/// (`Some(payload)`) or when the Postgres listener reconnects after a gap
/// (`None`, indicating a full cache flush).
pub type PeerEventHook = Arc<dyn Fn(Option<&str>) + Send + Sync>;

/// Cross-pod cache invalidation: LISTEN on the gateway's `einfachllm_events`
/// channel. `key.revoke` (payload = the hashed key) drops that entry;
/// `tenancy.changed` and `user.disable` clear the whole cache — team/org
/// policy or a disabled user can affect principals this process cannot map
/// back to hashes, and the cache is small, so a full re-read is the safe
/// move. `config.reload` wakes the snapshot refresh (`config_reload`), so a
/// config change made through the admin API reaches this process at once.
/// The admin principal cache follows the same events: `user.disable` drops
/// that user's console principal on every peer, `tenancy.changed` clears
/// the cache (roles and memberships may have moved). Events this process
/// published itself are skipped — it already acted on them locally.
/// Postgres only; reconnects with backoff, and a missed event degrades to
/// TTL staleness.
/// `response_cache.purge` evicts a purged team's or key's answers from the
/// response cache's L1, which serves only while this listener is subscribed
/// (`ResponseCacheL1::listener_up` / `listener_down`).
pub fn spawn_revocation_listener(
    db: &Db,
    cache: Arc<KeyCache>,
    principals: Arc<crate::adminauth::PrincipalCache>,
    pg_url: Option<String>,
    config_reload: Arc<tokio::sync::Notify>,
    on_mcp_oauth: PeerEventHook,
    response_cache_l1: Arc<crate::response_cache::ResponseCacheL1>,
) {
    let Db::Postgres(_) = db else { return };
    let Some(url) = pg_url else { return };
    tokio::spawn(async move {
        let mut connected_before = false;
        loop {
            match PgListener::connect(&url).await {
                Ok(mut listener) => {
                    // A lost connection surfaces as `Ok(None)` at once rather
                    // than after sqlx's own reconnect loop, so the response
                    // cache stops serving for the whole outage, not only
                    // after it.
                    listener.eager_reconnect(false);
                    if listener.listen(crate::events::CHANNEL).await.is_err() {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                    if connected_before {
                        dropped_connection(
                            &cache,
                            &principals,
                            &config_reload,
                            on_mcp_oauth.as_ref(),
                        )
                        .await;
                    }
                    connected_before = true;
                    // Subscribed: from here on a peer's purge reaches this
                    // pod, so the response cache may serve — after dropping
                    // whatever it was filled with while that was not so.
                    response_cache_l1.listener_up();
                    // `try_recv`, not `recv`: `recv` loops over `try_recv`
                    // internally and swallows a dropped connection, so the
                    // reconnect would be invisible here and the events sent
                    // during the gap lost in silence. With `eager_reconnect(false)`,
                    // `Ok(None)` signals that the connection dropped.
                    loop {
                        let event = match listener.try_recv().await {
                            Ok(Some(event)) => event,
                            Ok(None) => {
                                response_cache_l1.listener_down();
                                dropped_connection(
                                    &cache,
                                    &principals,
                                    &config_reload,
                                    on_mcp_oauth.as_ref(),
                                )
                                .await;
                                // Resubscribe through the outer loop, which
                                // re-enables the response cache once the
                                // `LISTEN` stands again.
                                break;
                            }
                            Err(_) => {
                                response_cache_l1.listener_down();
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                break;
                            }
                        };
                        match parse_event(event.payload()) {
                            Some(PeerEvent::KeyRevoke(hashed)) => cache.invalidate(&hashed).await,
                            Some(PeerEvent::UserDisable(user_id)) => {
                                cache.clear().await;
                                principals.invalidate(&user_id).await;
                            }
                            Some(PeerEvent::SessionRevoke(subject)) => {
                                if subject == "master" {
                                    principals.invalidate_master().await;
                                } else {
                                    // A bare id is what a pod still on the
                                    // parent version publishes: read it as
                                    // the user during a rolling upgrade.
                                    let user_id = subject.strip_prefix("u:").unwrap_or(&subject);
                                    principals.invalidate(user_id).await;
                                }
                            }
                            Some(PeerEvent::TenancyChanged) => {
                                cache.clear().await;
                                principals.clear().await;
                            }
                            Some(PeerEvent::ConfigReload) => config_reload.notify_one(),
                            Some(PeerEvent::McpOauthChanged(payload)) => {
                                on_mcp_oauth(Some(&payload))
                            }
                            Some(PeerEvent::ResponseCachePurge(payload)) => {
                                response_cache_l1.apply_peer_invalidation(&payload)
                            }
                            None => {}
                        }
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
    });
}

/// The listener lost its connection: every event published during the gap is
/// gone, so both caches are dropped rather than trusted. Dropping them *is*
/// the refresh — the next request re-reads the rows. The principal cache goes
/// too: a missed `user.disable`, `session.revoke` or `tenancy.changed` would
/// otherwise keep serving a disabled user, a logged-out session or a role the
/// operator has already taken away, for the whole of its own TTL.
/// A missed `config.reload` is the one event with no backstop: the caches
/// have TTLs, the config snapshot has none, so a pod that slept through the
/// notification would route and enforce the old policies until someone
/// reloads again. Re-reading from disk is cheap and an unchanged hash is a
/// no-op, so the reconnect simply asks for one.
async fn dropped_connection(
    cache: &KeyCache,
    principals: &crate::adminauth::PrincipalCache,
    config_reload: &tokio::sync::Notify,
    on_mcp_oauth: &(dyn Fn(Option<&str>) + Send + Sync),
) {
    cache.clear().await;
    principals.clear().await;
    on_mcp_oauth(None);
    config_reload.notify_one();
}

/// One `einfachllm_events` notification, as this process reacts to it.
#[derive(Debug, PartialEq)]
enum PeerEvent {
    KeyRevoke(String),
    UserDisable(String),
    SessionRevoke(String),
    TenancyChanged,
    ConfigReload,
    McpOauthChanged(String),
    ResponseCachePurge(String),
}

/// `None` for an unparseable payload, an unknown type, a `key.revoke` or
/// `user.disable` without its id, and anything this process published.
fn parse_event(payload: &str) -> Option<PeerEvent> {
    let msg = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    if msg.get("origin").and_then(|o| o.as_str()) == Some(crate::events::origin()) {
        return None;
    }
    let id = || {
        msg.get("payload")
            .and_then(|p| p.as_str())
            .map(str::to_owned)
    };
    match msg.get("type").and_then(|t| t.as_str())? {
        "key.revoke" => id().map(PeerEvent::KeyRevoke),
        "user.disable" => id().map(PeerEvent::UserDisable),
        "session.revoke" => id().map(PeerEvent::SessionRevoke),
        "tenancy.changed" => Some(PeerEvent::TenancyChanged),
        "config.reload" => Some(PeerEvent::ConfigReload),
        "mcp.oauth.changed" => id().map(PeerEvent::McpOauthChanged),
        "response_cache.purge" => id().map(PeerEvent::ResponseCachePurge),
        _ => None,
    }
}

#[cfg(test)]
mod peer_event_tests {
    use super::*;

    #[test]
    fn peer_events_dispatch_and_own_events_are_skipped() {
        let from_peer = |type_: &str, payload: Option<&str>| {
            serde_json::json!({"type": type_, "payload": payload, "origin": "0011223344556677"})
                .to_string()
        };
        assert_eq!(
            parse_event(&from_peer("key.revoke", Some("abc"))),
            Some(PeerEvent::KeyRevoke("abc".into()))
        );
        assert_eq!(
            parse_event(&from_peer("user.disable", Some("u1"))),
            Some(PeerEvent::UserDisable("u1".into()))
        );
        assert_eq!(
            parse_event(&from_peer("tenancy.changed", Some("t1"))),
            Some(PeerEvent::TenancyChanged)
        );
        assert_eq!(
            parse_event(&from_peer("config.reload", None)),
            Some(PeerEvent::ConfigReload)
        );
        assert_eq!(
            parse_event(&from_peer(
                "mcp.oauth.changed",
                Some(r#"{"server":"s1","user":"u1"}"#)
            )),
            Some(PeerEvent::McpOauthChanged(
                r#"{"server":"s1","user":"u1"}"#.into()
            ))
        );
        assert_eq!(parse_event(&from_peer("mcp.oauth.changed", None)), None);
        assert_eq!(
            parse_event(&from_peer("response_cache.purge", Some(r#"{"team":"t1"}"#))),
            Some(PeerEvent::ResponseCachePurge(r#"{"team":"t1"}"#.into()))
        );
        assert_eq!(parse_event(&from_peer("response_cache.purge", None)), None);
        assert_eq!(parse_event(&from_peer("key.revoke", None)), None);
        assert_eq!(parse_event(&from_peer("something.else", None)), None);
        assert_eq!(parse_event("not json"), None);
        let own = serde_json::json!({
            "type": "config.reload", "payload": null, "origin": crate::events::origin(),
        })
        .to_string();
        assert_eq!(parse_event(&own), None);
    }
}

/// Test fixtures shared with the binary crate's tests (via `test-util`).
#[cfg(any(test, feature = "test-util"))]
pub mod testutil {
    use super::*;

    /// A principal with no restrictions, no budgets and no gating features.
    pub fn principal() -> Principal {
        Principal {
            key_hash: "test-key-hash".into(),
            key_id: "k".into(),
            team_id: "t".into(),
            user_id: "u".into(),
            org_id: None,
            allowed_models: vec![],
            lineage_id: "k".to_owned(),
            team_limit_policy: None,
            org_limit_policy: None,
            team_budget_policy: None,
            member_budget_policy: None,
            org_budget_policy: None,
            org_tool_policy: None,
            team_tool_policy: None,
            key_tool_policy: None,
            user_tool_policy: None,
            member_limit_policy: None,
            guardrail_policy: None,
            cache_policy: None,
            ip_allowlist: vec![],
            allowed_a2a_agents: vec![],
            allowed_mcp_servers: vec![],
            allowed_mcp_tools: vec![],
            audit_content: false,
            team_allowed_models: vec![],
            allowlist_unparseable: false,
            regions: crate::region::RegionCeiling::DEFAULT,
            risk_class: None,
            use_case: None,
            delegation_client: None,
            delegation_teams: vec![],
            delegation: None,
            chain: None,
            chain_only: false,
            chain_ancestors: Vec::new(),
            oauth: None,
            held_by_user: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::principal;
    use super::{hash_bearer, parse_allowlist, KeyCache};
    use axum::http::{header, HeaderMap, HeaderValue};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn an_invalidation_racing_the_write_lock_is_not_written_back() {
        // The window a pre-lock generation check alone leaves open: the
        // authenticate path passes the check, then waits for the write lock
        // while a revoke bumps the generation and drops the entry. Held
        // deterministically by taking the lock first.
        let cache = Arc::new(KeyCache::new(Duration::from_secs(3600)));
        let read_generation = cache.generation.load(Ordering::Acquire);
        let guard = cache.entries.write().await;
        let writer = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                cache
                    .put(
                        "hash".to_owned(),
                        Arc::new(principal()),
                        None,
                        read_generation,
                    )
                    .await;
            })
        };
        while !writer.is_finished() {
            tokio::task::yield_now().await;
            if cache.generation.load(Ordering::Acquire) == read_generation {
                cache.generation.fetch_add(1, Ordering::AcqRel);
                break;
            }
        }
        drop(guard);
        writer.await.expect("writer");
        assert!(cache.get("hash").await.is_none());
    }

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        let canonical = hash_bearer(&headers("Bearer sekrit")).unwrap();
        assert_eq!(hash_bearer(&headers("bearer sekrit")).unwrap(), canonical);
        assert_eq!(hash_bearer(&headers("BEARER sekrit")).unwrap(), canonical);
        assert!(hash_bearer(&headers("Basic sekrit")).is_none());
        assert!(hash_bearer(&headers("Bearersekrit")).is_none());
        assert!(hash_bearer(&headers("Bearer")).is_none());
    }

    #[test]
    fn bearer_token_is_taken_verbatim_like_the_gateway() {
        // The token is sliced after "bearer " without trimming: a doubled
        // space hashes " sekrit", which no stored key matches. Trimming here
        // would serve a token the gateway rejects.
        let canonical = hash_bearer(&headers("Bearer sekrit")).unwrap();
        assert_ne!(hash_bearer(&headers("Bearer  sekrit")).unwrap(), canonical);
        // An empty token hashes (and then fails lookup), like the gateway.
        assert!(hash_bearer(&headers("Bearer ")).is_some());
    }

    #[test]
    fn allowlists_parse_only_as_lists_of_names() {
        assert_eq!(parse_allowlist("[]"), (vec![], true));
        assert_eq!(
            parse_allowlist(r#"["a", "b"]"#),
            (vec!["a".to_owned(), "b".to_owned()], true)
        );
        // A NULL column: unrestricted, not unreadable.
        assert_eq!(parse_allowlist("null"), (vec![], true));
        for bad in ["not json", r#"{"a": 1}"#, r#"["a", 1]"#, "\"a\""] {
            assert!(!parse_allowlist(bad).1, "{bad:?} must be unparseable");
        }
    }
}
