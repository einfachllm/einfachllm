//! Versioned policies.
//!
//! A policy is a named, admin-authored database record with immutable
//! versions. Exactly one version may be `active`; a mutable `draft` holds the
//! edit in progress. Activating swaps the pointer — the serving snapshot is
//! rebuilt and every pod picks the new revision up through the config-reload
//! paths.
//!
//! Four kinds share the storage: `rate` (limit policies), `tool_access`
//! (who may use which approved MCP tools, [`tool_access`]), `budget` (money
//! windows, [`budget`]) and `cache` (response caching, [`cache`]). Entities attach a
//! policy by name: a key, a team (and, per member, through the team's
//! `member_limit_policy`), a model, a provider, an MCP server or an A2A
//! agent for the rate kind; an org, a team, a user and a key for the
//! tool-access kind. Scope defaults (`key`, `member`, `tool_access`) cover
//! entities without their own attachment, and the reserved name `unlimited`
//! opts out of them. A policy is additive to every other ceiling: a request
//! must pass every applicable scope, so the effective ceiling is the
//! tightest one.
//!
//! The config document no longer carries policies. A pre-existing
//! `governance.limit_policies` / `governance.defaults` is imported once
//! ([`import`]) and only seeds an empty database afterwards.

use serde::{Deserialize, Serialize};

use crate::config::schema::{Config, DefaultLimitPolicies, LimitPolicy, UNLIMITED_POLICY};

pub mod budget;
pub mod budget_seed;
pub mod cache;
pub mod import;
pub mod key_allowlists;
pub mod modelrate;
pub mod scopes;
pub mod store;
pub mod tool_access;

/// The rate-limit policy kind.
pub const KIND_LIMIT: &str = "rate";

/// The tool-access policy kind: who may use which approved MCP tools. Same
/// storage and versioning as the rate kind, a different body and evaluator
/// ([`tool_access`]).
pub const KIND_TOOL_ACCESS: &str = "tool_access";

/// The money-window policy kind ([`budget`]).
pub const KIND_BUDGET: &str = budget::KIND_BUDGET;

/// The response-cache policy kind ([`cache`]).
pub const KIND_CACHE: &str = cache::KIND_CACHE;

/// The versioned half of a policy: its ceilings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LimitBody {
    #[serde(default)]
    pub rpm: Option<i64>,
    #[serde(default)]
    pub tpm: Option<i64>,
    /// A soft per-minute ceiling on *successful* requests, settled on a 2xx.
    #[serde(default)]
    pub successful_rpm: Option<i64>,
}

/// Upper bound on one per-minute dimension. Far above any real deployment,
/// low enough that `limit * retry` arithmetic in the bucket stores cannot
/// overflow.
pub const MAX_DIMENSION: i64 = 1_000_000_000;

impl LimitBody {
    pub fn dimensions(&self) -> impl Iterator<Item = (&'static str, i64)> + '_ {
        [
            ("rpm", self.rpm),
            ("tpm", self.tpm),
            ("successful_rpm", self.successful_rpm),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.map(|v| (name, v)))
    }

    pub fn has_ceiling(&self) -> bool {
        self.rpm.is_some() || self.tpm.is_some() || self.successful_rpm.is_some()
    }

    /// The body as the config schema's policy value.
    pub fn to_schema(&self) -> LimitPolicy {
        LimitPolicy {
            rpm: self.rpm,
            tpm: self.tpm,
            successful_rpm: self.successful_rpm,
        }
    }

    pub fn from_schema(policy: &LimitPolicy) -> Self {
        LimitBody {
            rpm: policy.rpm,
            tpm: policy.tpm,
            successful_rpm: policy.successful_rpm,
        }
    }
}

/// Reject a version before it can be stored. Returns the first problem, in a
/// form the SPA shows verbatim.
pub fn validate_body(body: &LimitBody) -> Result<(), String> {
    if !body.has_ceiling() {
        return Err("set at least one of rpm, tpm, successful_rpm".to_owned());
    }
    validate_values(body)
}

/// The value checks alone. The config import uses these: a config policy
/// with no dimension at all was legal there and must still import.
pub fn validate_values(body: &LimitBody) -> Result<(), String> {
    for (name, value) in body.dimensions() {
        if !(0..=MAX_DIMENSION).contains(&value) {
            return Err(format!("{name} must be between 0 and {MAX_DIMENSION}"));
        }
    }
    Ok(())
}

/// The canonical hash of a version body: what an activation diff and the
/// audit trail compare instead of re-serializing the body.
pub fn body_hash(body: &LimitBody) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(body).expect("a LimitBody always serializes");
    hex::encode(Sha256::digest(bytes))
}

/// The id a policy gets from its name. Deterministic on purpose: the name is
/// unique (a database index enforces it), a rename is not an operation, and a
/// stable id makes an authored policy addressable across a re-seed and a
/// recorded test run.
pub fn policy_id(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("rate-policy:{name}"));
    hex::encode(&digest[..16])
}

/// The id a `tool_access` policy gets from its name — the same scheme, a
/// kind-specific prefix so the two kinds never collide on one name.
pub fn tool_access_policy_id(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("tool-access-policy:{name}"));
    hex::encode(&digest[..16])
}

/// The id a `budget` policy gets from its name — kind-specific so the three
/// kinds never collide on one name.
pub fn budget_policy_id(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("budget-policy:{name}"));
    hex::encode(&digest[..16])
}

/// The id a `cache` policy gets from its name — kind-specific like the
/// others.
pub fn cache_policy_id(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("cache-policy:{name}"));
    hex::encode(&digest[..16])
}

/// A policy name: what the admin types, what entities reference and what the
/// audit line quotes.
pub fn validate_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("name must not be empty".to_owned());
    }
    if trimmed.len() > 64 {
        return Err("name must be at most 64 characters".to_owned());
    }
    if trimmed != name {
        return Err("name must not start or end with whitespace".to_owned());
    }
    if name == UNLIMITED_POLICY {
        return Err(format!(
            "{UNLIMITED_POLICY:?} is reserved: it opts an entity out of the scope default"
        ));
    }
    Ok(())
}

/// One active version, as the snapshot carries it. In-memory only: the
/// store parses each body against its policy's kind, so there is no
/// kind-blind serde round-trip.
#[derive(Clone, Debug)]
pub struct ActivePolicy {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub body: PolicyBody,
}

/// A policy's versioned body, one shape per kind. The kind is stored on the
/// policy row; the body parses against it, so a `tool_access` body is never
/// silently read as an empty rate policy (or the other way round).
#[derive(Clone, Debug, PartialEq)]
pub enum PolicyBody {
    Rate(LimitBody),
    /// The money windows ([`budget`]).
    Budget(budget::BudgetBody),
    ToolAccess(tool_access::ToolAccessBody),
    /// Response caching ([`cache`]).
    Cache(cache::CacheBody),
}

impl PolicyBody {
    pub fn kind(&self) -> &'static str {
        match self {
            PolicyBody::Rate(_) => KIND_LIMIT,
            PolicyBody::Budget(_) => KIND_BUDGET,
            PolicyBody::ToolAccess(_) => KIND_TOOL_ACCESS,
            PolicyBody::Cache(_) => KIND_CACHE,
        }
    }

    /// Parse a stored body against its policy's kind.
    pub fn parse(kind: &str, raw: &str) -> Result<Self, String> {
        match kind {
            KIND_LIMIT => serde_json::from_str::<LimitBody>(raw)
                .map(PolicyBody::Rate)
                .map_err(|err| format!("stored policy body is unreadable: {err}")),
            KIND_BUDGET => serde_json::from_str::<budget::BudgetBody>(raw)
                .map(PolicyBody::Budget)
                .map_err(|err| format!("stored policy body is unreadable: {err}")),
            KIND_TOOL_ACCESS => serde_json::from_str::<tool_access::ToolAccessBody>(raw)
                .map(PolicyBody::ToolAccess)
                .map_err(|err| format!("stored policy body is unreadable: {err}")),
            KIND_CACHE => serde_json::from_str::<cache::CacheBody>(raw)
                .map(PolicyBody::Cache)
                .map_err(|err| format!("stored policy body is unreadable: {err}")),
            other => Err(format!("stored policy has unknown kind {other:?}")),
        }
    }

    pub fn to_json(&self) -> String {
        match self {
            PolicyBody::Rate(body) => serde_json::to_string(body).expect("a LimitBody serializes"),
            PolicyBody::Budget(body) => {
                serde_json::to_string(body).expect("a BudgetBody serializes")
            }
            PolicyBody::ToolAccess(body) => {
                serde_json::to_string(body).expect("a ToolAccessBody serializes")
            }
            PolicyBody::Cache(body) => serde_json::to_string(body).expect("a CacheBody serializes"),
        }
    }

    /// The canonical hash of the body, kind-specific.
    pub fn hash(&self) -> String {
        match self {
            PolicyBody::Rate(body) => body_hash(body),
            PolicyBody::Budget(body) => budget::body_hash(body),
            PolicyBody::ToolAccess(body) => tool_access::body_hash(body),
            PolicyBody::Cache(body) => cache::body_hash(body),
        }
    }

    /// Reject a version before it can be stored (or re-validate one an
    /// older binary wrote, at activation).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            PolicyBody::Rate(body) => validate_body(body),
            PolicyBody::Budget(body) => budget::validate_body(body),
            PolicyBody::ToolAccess(body) => body.validate(),
            PolicyBody::Cache(body) => body.validate(),
        }
    }

    /// The value checks alone, for the config import: a rate policy with no
    /// dimension at all was legal in the config and must still import.
    pub fn validate_values(&self) -> Result<(), String> {
        match self {
            PolicyBody::Rate(body) => validate_values(body),
            PolicyBody::Budget(body) => budget::validate_body(body),
            PolicyBody::ToolAccess(body) => body.validate(),
            PolicyBody::Cache(body) => body.validate(),
        }
    }

    pub fn as_rate(&self) -> Option<&LimitBody> {
        match self {
            PolicyBody::Rate(body) => Some(body),
            _ => None,
        }
    }

    pub fn as_budget(&self) -> Option<&budget::BudgetBody> {
        match self {
            PolicyBody::Budget(body) => Some(body),
            _ => None,
        }
    }

    pub fn as_tool_access(&self) -> Option<&tool_access::ToolAccessBody> {
        match self {
            PolicyBody::ToolAccess(body) => Some(body),
            _ => None,
        }
    }

    pub fn as_cache(&self) -> Option<&cache::CacheBody> {
        match self {
            PolicyBody::Cache(body) => Some(body),
            _ => None,
        }
    }
}

/// Everything the serving snapshot needs from the policy tables, read in one
/// transaction.
#[derive(Clone, Debug, Default)]
pub struct PolicySnapshot {
    /// Active versions, by name.
    pub active: Vec<ActivePolicy>,
    /// Every rate-policy name, whatever its status: the set `limit_policy`
    /// references are validated against. A reference to a policy without an
    /// active version is legal and enforces nothing.
    pub names: Vec<String>,
    /// Every tool-access-policy name, whatever its status: the set
    /// `tool_policy` references are validated against.
    pub tool_access_names: Vec<String>,
    /// Every budget-policy name, whatever its status: the set `budget_policy`
    /// references are validated against.
    pub budget_names: Vec<String>,
    /// Every cache-policy name, whatever its status: the set `cache_policy`
    /// attachments are validated against.
    pub cache_names: Vec<String>,
    pub defaults: DefaultLimitPolicies,
    /// The `tool_access` scope default: the policy a caller without a key or
    /// user attachment inherits. `None` = no default.
    pub tool_access_default: Option<String>,
}

/// Fold the database policies into a loaded config, replacing whatever the
/// document carried. Every reader of the config — the snapshot builder, the
/// admin reference checks, the dangling-reference warnings — then sees the
/// database records.
pub fn overlay(config: &mut Config, snapshot: &PolicySnapshot) {
    let settings = &mut config.settings;
    settings.limit_policies = snapshot
        .active
        .iter()
        .filter_map(|policy| {
            policy
                .body
                .as_rate()
                .map(|body| (policy.name.clone(), body.to_schema()))
        })
        .collect();
    settings.tool_access_policies = snapshot
        .active
        .iter()
        .filter_map(|policy| {
            policy
                .body
                .as_tool_access()
                .map(|body| (policy.name.clone(), body.clone()))
        })
        .collect();
    settings.budget_policies = snapshot
        .active
        .iter()
        .filter_map(|policy| {
            policy
                .body
                .as_budget()
                .map(|body| (policy.name.clone(), body.clone()))
        })
        .collect();
    let mut names = snapshot.names.clone();
    names.sort();
    names.dedup();
    settings.limit_policy_names = names;
    let mut tool_names = snapshot.tool_access_names.clone();
    tool_names.sort();
    tool_names.dedup();
    settings.tool_policy_names = tool_names;
    let mut budget_names = snapshot.budget_names.clone();
    budget_names.sort();
    budget_names.dedup();
    settings.budget_policy_names = budget_names;
    settings.cache_policies = snapshot
        .active
        .iter()
        .filter_map(|policy| {
            policy
                .body
                .as_cache()
                .map(|body| (policy.name.clone(), body.clone()))
        })
        .collect();
    let mut cache_names = snapshot.cache_names.clone();
    cache_names.sort();
    cache_names.dedup();
    settings.cache_policy_names = cache_names;
    settings.default_limit_policies = snapshot.defaults.clone();
    settings.default_tool_access_policy = snapshot.tool_access_default.clone();
}

/// Every reference a config makes to a policy must name one that exists
/// (or the reserved opt-out). Models, providers, MCP servers and A2A agents
/// are metadata records; keys and teams are checked where they are written.
pub fn check_references(config: &Config) -> Result<(), String> {
    let known = |name: &str| {
        name == UNLIMITED_POLICY || config.settings.limit_policy_names.iter().any(|n| n == name)
    };
    let quote = crate::textfmt::quote;
    for provider in &config.providers.providers {
        if let Some(name) = provider.limit_policy.as_deref().filter(|n| !known(n)) {
            return Err(format!(
                "provider {} references unknown limit_policy {}",
                quote(&provider.id),
                quote(name)
            ));
        }
    }
    for model in &config.models.models {
        if let Some(name) = model.limit_policy.as_deref().filter(|n| !known(n)) {
            return Err(format!(
                "model {} references unknown limit_policy {}",
                quote(&model.name),
                quote(name)
            ));
        }
    }
    for alias in &config.models.aliases {
        if let Some(name) = alias.limit_policy.as_deref().filter(|n| !known(n)) {
            return Err(format!(
                "alias {} references unknown limit_policy {}",
                quote(&alias.name),
                quote(name)
            ));
        }
    }
    for server in &config.mcp.servers {
        if let Some(name) = server.limit_policy.as_deref().filter(|n| !known(n)) {
            return Err(format!(
                "mcp server {} references unknown limit_policy {}",
                quote(&server.id),
                quote(name)
            ));
        }
    }
    for agent in &config.a2a.agents {
        if let Some(name) = agent.limit_policy.as_deref().filter(|n| !known(n)) {
            return Err(format!(
                "a2a agent {} references unknown limit_policy {}",
                quote(&agent.id),
                quote(name)
            ));
        }
    }
    if let Some(name) = config
        .settings
        .default_limit_policies
        .member
        .as_deref()
        .filter(|n| !known(n))
    {
        return Err(format!(
            "the member default references unknown limit_policy {}",
            quote(name)
        ));
    }
    if let Some(name) = config
        .settings
        .default_tool_access_policy
        .as_deref()
        .filter(|n| {
            *n != UNLIMITED_POLICY && !config.settings.tool_policy_names.iter().any(|t| t == n)
        })
    {
        return Err(format!(
            "the tool_access default references unknown tool_policy {}",
            quote(name)
        ));
    }
    Ok(())
}

/// The dimension-fit half of a policy reference, for the entities a *config
/// document* attaches: models, aliases, providers, MCP servers, A2A agents
/// and the two scope defaults.
///
/// [`check_references`] proves a name resolves; this proves the named policy
/// does something at that scope. A policy whose dimensions are all inert
/// there is refused, one that merely loses a dimension comes back as a
/// warning naming it (`scopes::check_attachment`).
///
/// **Deliberately not part of [`check_references`].** That runs on every
/// boot and on every config load, so refusing there would brick a deployment
/// whose cold-start YAML carries an attachment that was silently useless
/// before this check existed. The admin write and publish paths call this
/// instead: an operator is told when they attach, and an existing
/// configuration keeps booting.
pub fn check_attachments(config: &Config) -> Result<Vec<String>, String> {
    let verdicts = attachment_verdicts(config);
    match verdicts.refused.into_iter().next() {
        Some(refusal) => Err(refusal),
        None => Ok(verdicts.warnings),
    }
}

/// Every attachment of the document that enforces nothing, or only part of
/// its policy, as warnings — the reload summary's view.
///
/// Unlike [`check_attachments`] this never stops at the first inert
/// attachment: a reload is permissive by design, so it reports *all* of them,
/// the wholly inert ones first, instead of swallowing them.
pub fn attachment_warnings(config: &Config) -> Vec<String> {
    let verdicts = attachment_verdicts(config);
    verdicts
        .refused
        .into_iter()
        .chain(verdicts.warnings)
        .collect()
}

/// One message per attachment of the document that enforces nothing at its
/// scope — the refusals [`check_attachments`] stops at, all of them.
pub fn inert_attachments(config: &Config) -> Vec<String> {
    attachment_verdicts(config).refused
}

/// Every `budget_policy` reference of the document that cannot work: a name
/// no budget policy carries, or a policy with a `lifetime` window on a model,
/// alias or provider (no counter, so the window would be an unbounded sum of
/// the whole ledger). One message per reference.
///
/// The authoring paths refuse the ones a save introduces; a reload reports
/// all of them, like the inert rate attachments.
pub fn budget_attachment_problems(config: &Config) -> Vec<String> {
    let quote = crate::textfmt::quote;
    let names = &config.settings.budget_policy_names;
    let bodies = &config.settings.budget_policies;
    let mut problems = Vec::new();
    let mut check = |entity: String, name: Option<&str>, scope: &str| {
        let Some(name) = name else { return };
        if !names.iter().any(|known| known == name) {
            problems.push(format!(
                "{entity}: unknown budget_policy {}: no budget policy of that name exists",
                quote(name)
            ));
            return;
        }
        if let Some((_, body)) = bodies.iter().find(|(policy, _)| policy == name) {
            if let Err(message) = budget::validate_for_scope(body, scope) {
                problems.push(format!(
                    "{entity}: budget policy {}: {message}",
                    quote(name)
                ));
            }
        }
    };
    for provider in &config.providers.providers {
        check(
            format!("provider {}", quote(&provider.id)),
            provider.budget_policy.as_deref(),
            "provider",
        );
    }
    for model in &config.models.models {
        check(
            format!("model {}", quote(&model.name)),
            model.budget_policy.as_deref(),
            "model",
        );
    }
    for alias in &config.models.aliases {
        check(
            format!("alias {}", quote(&alias.name)),
            alias.budget_policy.as_deref(),
            "model",
        );
    }
    problems
}

/// The attachments a document carries, judged against their scopes.
struct Verdicts {
    /// One message per attachment that enforces nothing at its scope.
    refused: Vec<String>,
    /// One message per dimension an otherwise effective attachment ignores.
    warnings: Vec<String>,
}

fn attachment_verdicts(config: &Config) -> Verdicts {
    let quote = crate::textfmt::quote;
    let body_of = |name: &str| -> Option<LimitBody> {
        config
            .settings
            .limit_policies
            .iter()
            .find(|(policy, _)| policy == name)
            .map(|(_, policy)| LimitBody::from_schema(policy))
    };
    let mut warnings = Vec::new();
    let mut refused = Vec::new();
    let mut check = |entity: &str, name: Option<&str>, scope: scopes::AttachScope| {
        let Some(name) = name.filter(|name| *name != UNLIMITED_POLICY) else {
            return;
        };
        // No active version = no body to judge; the reference is legal
        // and enforces nothing, which the resolver already documents.
        let Some(body) = body_of(name) else {
            return;
        };
        match scopes::check_attachment(name, &body, scope) {
            Ok(extra) => warnings.extend(
                extra
                    .into_iter()
                    .map(|warning| format!("{entity}: {warning}")),
            ),
            Err(message) => refused.push(format!("{entity}: {message}")),
        }
    };
    for provider in &config.providers.providers {
        check(
            &format!("provider {}", quote(&provider.id)),
            provider.limit_policy.as_deref(),
            scopes::AttachScope::Provider,
        );
    }
    for model in &config.models.models {
        check(
            &format!("model {}", quote(&model.name)),
            model.limit_policy.as_deref(),
            scopes::AttachScope::Model,
        );
    }
    for alias in &config.models.aliases {
        check(
            &format!("alias {}", quote(&alias.name)),
            alias.limit_policy.as_deref(),
            scopes::AttachScope::Model,
        );
    }
    for server in &config.mcp.servers {
        check(
            &format!("mcp server {}", quote(&server.id)),
            server.limit_policy.as_deref(),
            scopes::AttachScope::McpServer,
        );
    }
    for agent in &config.a2a.agents {
        check(
            &format!("a2a agent {}", quote(&agent.id)),
            agent.limit_policy.as_deref(),
            scopes::AttachScope::A2aAgent,
        );
    }
    check(
        "the member default",
        config.settings.default_limit_policies.member.as_deref(),
        scopes::AttachScope::Member,
    );
    Verdicts { refused, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_needs_one_ceiling() {
        assert_eq!(
            validate_body(&LimitBody::default()).unwrap_err(),
            "set at least one of rpm, tpm, successful_rpm"
        );
    }

    #[test]
    fn dimensions_are_bounded() {
        let large = LimitBody {
            rpm: Some(MAX_DIMENSION + 1),
            ..LimitBody::default()
        };
        assert!(validate_body(&large).unwrap_err().contains("rpm"));
        let negative = LimitBody {
            tpm: Some(-1),
            ..LimitBody::default()
        };
        assert!(validate_body(&negative).unwrap_err().contains("tpm"));
        // 0 is legal: a deliberate "deny every call" ceiling.
        assert!(validate_body(&LimitBody {
            rpm: Some(0),
            ..LimitBody::default()
        })
        .is_ok());
    }

    #[test]
    fn a_name_is_trimmed_bounded_and_not_the_opt_out() {
        assert!(validate_name("baseline").is_ok());
        assert_eq!(
            validate_name(" baseline").unwrap_err(),
            "name must not start or end with whitespace"
        );
        assert!(validate_name("  ").is_err());
        assert!(validate_name(&"n".repeat(65)).is_err());
        assert!(validate_name("unlimited").unwrap_err().contains("reserved"));
    }

    #[test]
    fn the_body_hash_is_stable_across_field_order() {
        let left = LimitBody {
            rpm: Some(5),
            tpm: Some(10),
            ..LimitBody::default()
        };
        let right: LimitBody = serde_json::from_str(r#"{"tpm":10,"rpm":5}"#).unwrap();
        assert_eq!(body_hash(&left), body_hash(&right));
        assert_ne!(
            body_hash(&left),
            body_hash(&LimitBody {
                rpm: Some(6),
                tpm: Some(10),
                ..LimitBody::default()
            })
        );
    }

    #[test]
    fn a_stored_body_with_legacy_attachments_still_reads() {
        // Rate-policy versions written before the merge carry `attachments`;
        // the import strips them, but a read must not fail on one first.
        let body: LimitBody =
            serde_json::from_str(r#"{"rpm":5,"attachments":[{"scope":"team","id":"t"}]}"#).unwrap();
        assert_eq!(body.rpm, Some(5));
    }

    #[test]
    fn a_document_attachment_is_judged_against_its_scope() {
        // An MCP server reads only `rpm` (calls to that upstream, across all
        // callers); a request-only policy is the silent no-op this check
        // exists to stop.
        let document = |policy: &str| {
            serde_json::json!({
                "routing": {
                    "providers": [{
                        "id": "p", "type": "local", "region": "local",
                        "base_url": "http://p:1/"
                    }],
                    "models": [{
                        "name": "m", "provider": "p", "upstream_model": "up"
                    }],
                    "aliases": []
                },
                "upstreams": {"mcp": {"servers": [{
                    "id": "fs", "region": "eu", "base_url": "http://fs:1/mcp",
                    "limit_policy": policy
                }]}},
                "governance": {"limit_policies": {
                    "rpm-only": {"rpm": 5},
                    "tokens-only": {"tpm": 5}
                }}
            })
        };
        let load = |policy: &str| {
            crate::config::loader::load_document(&document(policy))
                .expect("the document itself validates")
        };

        let refused = check_attachments(&load("tokens-only")).unwrap_err();
        assert!(refused.contains("mcp server"), "{refused}");
        assert!(refused.contains("tpm"), "{refused}");

        // The rpm policy is the right attachment there: accepted.
        assert_eq!(check_attachments(&load("rpm-only")), Ok(Vec::new()));

        // An unknown name has no body to judge; the dangling-reference
        // warning covers it separately, so this check stays quiet.
        assert_eq!(check_attachments(&load("not-a-policy")), Ok(Vec::new()));

        // The reserved opt-out is never judged either.
        assert_eq!(check_attachments(&load(UNLIMITED_POLICY)), Ok(Vec::new()));

        // The reload view reports the wholly inert attachment instead of
        // dropping it: that one is the case the warning exists for.
        let warnings = attachment_warnings(&load("tokens-only"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("mcp server"), "{warnings:?}");
        assert!(attachment_warnings(&load("rpm-only")).is_empty());
    }
}
