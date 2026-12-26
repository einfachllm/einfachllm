//! Stage C: delegation across agents (`docs/agent-chains.md`).
//!
//! When a caller sends to an A2A agent that has a linked identity
//! (`agents.a2a_agent_id`), the gateway writes a chain **node** before it
//! forwards the send, and hands the called agent a random **handle** in a
//! header. The agent echoes the handle on its own calls; this module turns
//! it back into the node:
//!
//! - the handle resolves only for a key of the node's identity (a leaked
//!   handle is useless without that agent's key), and only while the node is
//!   live (not ended, not expired);
//! - nothing in the handle is a claim: the root human, the path and the depth
//!   come from the node the gateway wrote;
//! - a handle together with a delegation header is refused (C9).
//!
//! A resolved chain names the node and its root human on usage rows and
//! spans (6b). For a **chain-only** agent (`agents.chain_only`, 6c) it also
//! narrows: every call must present a live handle, and the agent's rights
//! become the intersection of its own, those of every key before it on the
//! chain, and the root person's (`docs/agent-chains.md`, C3, C4).

use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use sha2::{Digest, Sha256};

use crate::auth::{AuthError, Db, KeyCache, Principal};
use crate::dbx::{self, Val};

/// The chain a call is made within: the node its handle resolved to.
#[derive(Clone, Debug, PartialEq)]
pub struct ChainRef {
    /// The node's public id, written on usage rows.
    pub id: String,
    /// 1 for a node made by a call outside any chain.
    pub depth: i64,
    /// The identities from the root caller to this hop, in order.
    pub path: Vec<String>,
    /// The root's human and delegating team (Stage B), if one delegated.
    pub delegator_id: Option<String>,
    pub delegation_team_id: Option<String>,
    /// The team of the root caller's key, when the chain was not rooted by a
    /// deployed delegation: a shared broker's sends belong to the chain root's
    /// team, never to the broker's own (`a2a::owning_team`, H-08). Resolved
    /// live at handle resolution; `None` only for legacy nodes that recorded
    /// no caller keys, or a root whose key row no longer exists.
    pub root_team_id: Option<String>,
    pub expires_at: DateTime<Utc>,
    /// The keys of every hop before this one, root first: the caller of the
    /// root send, then each agent that sent on.
    pub caller_keys: Vec<String>,
    /// The root caller's session tag, propagated across A2A hops so sub-agent
    /// calls roll up into the same session's cost and timeline.
    pub session_id: Option<String>,
}

/// Why a handle was refused. One client message for every
/// [`ChainError::Invalid`] case (C11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// Unknown, expired or ended, or the node of another identity: 403.
    Invalid,
    /// A handle and a delegation header on one call (C9): 403.
    Ambiguous,
    /// A chain-only agent's key without a handle (C3): 403.
    Required,
    /// The database could not be read.
    Backend,
}

impl ChainError {
    /// The audit action (and metric label).
    pub fn action(self) -> &'static str {
        match self {
            ChainError::Invalid => "auth.chain_invalid",
            ChainError::Ambiguous => "auth.chain_ambiguous",
            ChainError::Required => "auth.chain_required",
            ChainError::Backend => "auth.chain_backend",
        }
    }
}

/// Why a send could not extend the caller's chain (C5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintRefusal {
    /// The new node would be deeper than `max_depth`.
    Depth,
    /// The called identity is already on the path.
    Loop,
    /// The called agent is chain-only and in another org: no node can be
    /// made for it, and it acts only within one (C7).
    Foreign,
    /// The node could not be written (fail closed, T8).
    Backend,
}

impl MintRefusal {
    pub fn action(self) -> &'static str {
        match self {
            MintRefusal::Depth => "a2a.chain_depth",
            MintRefusal::Loop => "a2a.chain_loop",
            MintRefusal::Foreign => "a2a.chain_foreign",
            MintRefusal::Backend => "a2a.chain_backend",
        }
    }
}

/// What a request's handle is read from: the chain header, and the
/// delegation header it may not come with.
pub struct ChainHeaders<'a> {
    pub header: &'a str,
    pub delegation_header: &'a str,
}

/// The handle in `name`, trimmed; absent or empty is no handle.
pub fn handle<'h>(headers: &'h axum::http::HeaderMap, name: &str) -> Option<&'h str> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    (!value.is_empty()).then_some(value)
}

/// The stored form of a handle.
pub fn hash_handle(handle: &str) -> String {
    hex::encode(Sha256::digest(handle.as_bytes()))
}

/// A fresh handle: 256 random bits, URL-safe base64 without padding.
pub fn new_handle() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// An instant as the dialect binds it in a comparison: `(placeholder,
/// value)`, the same text `dbx::Tx::ts_value` stores.
fn ts_bind(db: &Db, ts: DateTime<Utc>) -> (&'static str, Val) {
    match db {
        Db::Sqlite(_) => (
            "?",
            Val::Str(ts.format("%Y-%m-%d %H:%M:%S%.6f").to_string()),
        ),
        Db::Postgres(_) => (
            "?::timestamptz",
            Val::Str(ts.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string()),
        ),
    }
}

/// `expires_at` as whole epoch seconds, per dialect.
fn expires_epoch_sql(db: &Db) -> &'static str {
    match db {
        Db::Sqlite(_) => "CAST(strftime('%s', expires_at) AS INTEGER)",
        Db::Postgres(_) => "CAST(EXTRACT(EPOCH FROM expires_at) AS BIGINT)",
    }
}

/// The principal a request runs under: unchanged without a handle, with its
/// chain when the handle resolves for this key's identity, or the refusal.
pub async fn resolve(
    db: &Db,
    cache: &KeyCache,
    principal: Arc<Principal>,
    headers: &axum::http::HeaderMap,
    names: &ChainHeaders<'_>,
) -> Result<Arc<Principal>, ChainError> {
    let Some(handle) = handle(headers, names.header) else {
        return Ok(principal);
    };
    if headers.contains_key(names.delegation_header) {
        return Err(ChainError::Ambiguous);
    }
    let (now_mark, now) = ts_bind(db, Utc::now());
    let handle_hash = hash_handle(handle);
    let sql = format!(
        "WITH RECURSIVE ancestors(id, parent_id, ended_at, expires_at) AS ( \
             SELECT id, parent_id, ended_at, expires_at FROM a2a_chains \
              WHERE handle_hash = ? AND agent_user_id = ? \
             UNION ALL \
             SELECT p.id, p.parent_id, p.ended_at, p.expires_at \
               FROM a2a_chains p \
               INNER JOIN ancestors a ON p.id = a.parent_id \
         ) \
         SELECT id, depth, CAST(path AS TEXT) AS path, delegator_id, delegation_team_id, \
                CAST(caller_keys AS TEXT) AS caller_keys, session_id, {epoch} AS expires_epoch \
           FROM a2a_chains \
          WHERE handle_hash = ? AND agent_user_id = ? \
            AND ended_at IS NULL AND expires_at > {now_mark} \
            AND NOT EXISTS ( \
                SELECT 1 FROM ancestors WHERE ended_at IS NOT NULL OR expires_at <= {now_mark} \
            )",
        epoch = expires_epoch_sql(db),
    );
    let rows = dbx::all_rows_with(
        db,
        &sql,
        &[
            Val::str(&handle_hash),
            Val::str(&principal.user_id),
            Val::str(&handle_hash),
            Val::str(&principal.user_id),
            now.clone(),
            now,
        ],
    )
    .await
    .map_err(|_| ChainError::Backend)?;
    let Some(row) = rows.first() else {
        return Err(ChainError::Invalid);
    };
    let expires_at = row
        .opt_i64("expires_epoch")
        .and_then(|epoch| Utc.timestamp_opt(epoch, 0).single())
        .ok_or(ChainError::Invalid)?;
    let mut chain = ChainRef {
        id: row.string_("id"),
        depth: row.opt_i64("depth").unwrap_or(1),
        path: dbx::parse_json_list(row.opt_string("path")),
        delegator_id: row.opt_string("delegator_id"),
        delegation_team_id: row.opt_string("delegation_team_id"),
        root_team_id: None,
        expires_at,
        caller_keys: dbx::parse_json_list(row.opt_string("caller_keys")),
        session_id: row.opt_string("session_id"),
    };
    if principal.chain_only {
        return narrow(db, cache, &principal, chain).await.map(Arc::new);
    }
    // A non-chain-only chained call is attribution only (its policy rights are
    // its own), but its task/context owner is still the chain root's team: a
    // shared broker serving several teams must not collapse every caller's
    // conversations onto its own team. Resolution reads the root key's team
    // live, without narrowing the broker by the ancestors.
    chain.root_team_id = match chain.caller_keys.first() {
        Some(key_id) => root_key_team(db, key_id)
            .await
            .map_err(|_| ChainError::Backend)?,
        None => None,
    };
    Ok(Arc::new(Principal {
        chain: Some(chain),
        ..(*principal).clone()
    }))
}

/// A list allowlist (empty = all) no entry of which names a real target:
/// what an intersection with nothing in common becomes, since an empty list
/// would read as "all".
const NOTHING: &str = "";

/// Two allowlists where empty means "all": what both admit.
fn intersect(own: &[String], other: &[String]) -> Vec<String> {
    if other.is_empty() {
        return own.to_vec();
    }
    if own.is_empty() {
        return other.to_vec();
    }
    let both: Vec<String> = own.iter().filter(|x| other.contains(x)).cloned().collect();
    if both.is_empty() {
        vec![NOTHING.to_owned()]
    } else {
        both
    }
}

/// The team of the root caller's key: API keys and OAuth tokens live in two
/// tables, so both are checked for the recorded key id.
async fn root_key_team(db: &Db, key_id: &str) -> Result<Option<String>, sqlx::Error> {
    let rows = dbx::all_rows_with(
        db,
        "SELECT team_id FROM api_keys WHERE id = ? \
         UNION ALL \
         SELECT team_id FROM oauth_tokens WHERE id = ?",
        &[Val::str(key_id), Val::str(key_id)],
    )
    .await?;
    Ok(rows.first().map(|row| row.string_("team_id")))
}

/// A chain-only agent's principal within its chain (C4): its own rights,
/// narrowed by the key of every hop before it and by the root person. What
/// folds into its own fields is folded (the sovereignty ceiling, the literal
/// model, MCP-server and A2A-agent allowlists); the rest (team entitlements,
/// tool patterns, the tool-access ladder) the checks ask of every
/// `chain_ancestors` entry. The root person becomes the call's delegation, so
/// Stage B's narrowing and its upstream identity (C8) apply as they do to a
/// delegated call. Every part is read live: a revoked key before this hop, a
/// disabled person or a person who left the delegating team refuses the call.
async fn narrow(
    db: &Db,
    cache: &KeyCache,
    principal: &Principal,
    chain: ChainRef,
) -> Result<Principal, ChainError> {
    // A node made before 6c recorded no keys: nothing to narrow by.
    if chain.caller_keys.is_empty() {
        return Err(ChainError::Invalid);
    }
    let marks = vec!["?"; chain.caller_keys.len()].join(", ");
    // A hop before this one may have authenticated with either an API key or
    // an OAuth access token (`oat_…`): both store the id and access hash
    // `principal_by_hash` resolves, under their own table.
    let mut params: Vec<Val> = chain.caller_keys.iter().map(Val::str).collect();
    params.extend(chain.caller_keys.iter().map(Val::str));
    let rows = dbx::all_rows_with(
        db,
        &format!(
            "SELECT id, hashed_key FROM api_keys WHERE id IN ({marks}) \
             UNION ALL \
             SELECT id, access_token_hash AS hashed_key FROM oauth_tokens WHERE id IN ({marks})"
        ),
        &params,
    )
    .await
    .map_err(|_| ChainError::Backend)?;
    let mut narrowed = Principal {
        chain: None,
        chain_ancestors: Vec::with_capacity(chain.caller_keys.len()),
        ..principal.clone()
    };
    for key_id in &chain.caller_keys {
        let Some(row) = rows.iter().find(|row| row.string_("id") == *key_id) else {
            return Err(ChainError::Invalid);
        };
        let ancestor =
            match crate::auth::principal_by_hash(db, cache, &row.string_("hashed_key")).await {
                Ok(ancestor) => ancestor,
                Err(AuthError::Backend) => return Err(ChainError::Backend),
                Err(_) => return Err(ChainError::Invalid),
            };
        if ancestor.org_id != principal.org_id {
            return Err(ChainError::Invalid);
        }
        narrowed.regions = narrowed.regions.narrow(ancestor.regions);
        narrowed.allowlist_unparseable |= ancestor.allowlist_unparseable;
        narrowed.allowed_models = intersect(&narrowed.allowed_models, &ancestor.allowed_models);
        narrowed.allowed_mcp_servers =
            intersect(&narrowed.allowed_mcp_servers, &ancestor.allowed_mcp_servers);
        narrowed.allowed_a2a_agents =
            intersect(&narrowed.allowed_a2a_agents, &ancestor.allowed_a2a_agents);
        narrowed.chain_ancestors.push(ancestor);
    }
    if let (Some(person), Some(team)) = (&chain.delegator_id, &chain.delegation_team_id) {
        let delegation = crate::delegation::lookup_member(
            db,
            principal.org_id.as_deref(),
            person,
            std::slice::from_ref(team),
        )
        .await
        .map_err(|err| match err {
            crate::delegation::DelegationError::Backend => ChainError::Backend,
            _ => ChainError::Invalid,
        })?;
        narrowed.delegation = Some(delegation);
    }
    let root_team_id = narrowed
        .chain_ancestors
        .first()
        .map(|ancestor| ancestor.team_id.clone());
    let mut narrowed_chain = chain;
    narrowed_chain.root_team_id = root_team_id;
    narrowed.chain = Some(narrowed_chain);
    Ok(narrowed)
}

/// The limits a new node is made under (`access.chains`).
pub struct MintLimits {
    pub max_depth: i64,
    pub max_lifetime_seconds: i64,
}

/// The node a send to `a2a_agent_id` creates, and its handle, or `None`
/// when the A2A agent has no linked identity in the caller's org (no hop:
/// the plan's rule since phase 1d, and no node across orgs, C7).
pub async fn mint(
    db: &Db,
    caller: &Principal,
    a2a_agent_id: &str,
    limits: &MintLimits,
    session_id: Option<&str>,
) -> Result<Option<(ChainRef, String)>, MintRefusal> {
    let rows = dbx::all_rows_with(
        db,
        "SELECT a.user_id, a.chain_only, u.org_id FROM agents a JOIN users u ON u.id = a.user_id \
         WHERE a.a2a_agent_id = ?",
        &[Val::str(a2a_agent_id)],
    )
    .await
    .map_err(|_| MintRefusal::Backend)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let agent_user_id = row.string_("user_id");
    if caller.org_id.as_deref() != Some(row.string_("org_id").as_str()) {
        // A chain-only agent acts only within a chain, and none crosses an
        // org: such a send reaches nothing it could act on (C7).
        if row.bool_("chain_only") {
            return Err(MintRefusal::Foreign);
        }
        return Ok(None);
    }
    let node = next_node(caller, &agent_user_id, limits, Utc::now(), session_id)?;
    let handle = new_handle();
    let mut tx = dbx::begin(db).await.map_err(|_| MintRefusal::Backend)?;
    let (ts, json) = (tx.ts_placeholder(), tx.json_placeholder());
    let sql = format!(
        "INSERT INTO a2a_chains (id, handle_hash, parent_id, depth, agent_user_id, \
         a2a_agent_id, caller_key_id, path, delegator_id, delegation_team_id, org_id, ts, \
         expires_at, ended_at, caller_keys, session_id) \
         VALUES (?, ?, ?, ?, ?, ?, ?, {json}, ?, ?, ?, {ts}, {ts}, NULL, {json}, ?)"
    );
    let params = [
        Val::str(&node.id),
        Val::str(hash_handle(&handle)),
        Val::opt_str(caller.chain.as_ref().map(|parent| parent.id.clone())),
        Val::OptI32(Some(node.depth as i32)),
        Val::str(&agent_user_id),
        Val::str(a2a_agent_id),
        Val::str(&caller.key_id),
        Val::str(dbx::json_list(&node.path)),
        Val::opt_str(node.delegator_id.clone()),
        Val::opt_str(node.delegation_team_id.clone()),
        Val::opt_str(caller.org_id.clone()),
        tx.ts_value(Utc::now()),
        tx.ts_value(node.expires_at),
        Val::str(dbx::json_list(&node.caller_keys)),
        Val::opt_str(node.session_id.clone()),
    ];
    if tx.execute(&sql, &params).await.is_err() {
        tx.rollback().await;
        return Err(MintRefusal::Backend);
    }
    tx.commit().await.map_err(|_| MintRefusal::Backend)?;
    Ok(Some((node, handle)))
}

/// The node a caller's send to `agent_user_id` would create: one deeper
/// than the caller's chain, its path extended, the root human copied down,
/// living no longer than the parent, the root delegation token or
/// `max_lifetime_seconds` (C5, C6).
fn next_node(
    caller: &Principal,
    agent_user_id: &str,
    limits: &MintLimits,
    now: DateTime<Utc>,
    session_id: Option<&str>,
) -> Result<ChainRef, MintRefusal> {
    let (
        mut path,
        depth,
        delegator_id,
        delegation_team_id,
        mut expires_at,
        mut caller_keys,
        parent_session_id,
    ) = match &caller.chain {
        Some(parent) => (
            parent.path.clone(),
            parent.depth + 1,
            parent.delegator_id.clone(),
            parent.delegation_team_id.clone(),
            parent.expires_at,
            parent.caller_keys.clone(),
            parent.session_id.clone(),
        ),
        None => (
            vec![caller.user_id.clone()],
            1,
            caller.delegation.as_ref().map(|d| d.user_id.clone()),
            caller.delegation.as_ref().map(|d| d.team_id.clone()),
            DateTime::<Utc>::MAX_UTC,
            Vec::new(),
            None,
        ),
    };
    let session_id = parent_session_id.or_else(|| {
        session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    caller_keys.push(caller.key_id.clone());
    if depth > limits.max_depth {
        return Err(MintRefusal::Depth);
    }
    if path.iter().any(|id| id == agent_user_id) {
        return Err(MintRefusal::Loop);
    }
    path.push(agent_user_id.to_owned());
    expires_at = expires_at.min(now + chrono::Duration::seconds(limits.max_lifetime_seconds));
    if let Some(exp) = caller
        .delegation
        .as_ref()
        .and_then(|d| d.expires_at)
        .and_then(|epoch| Utc.timestamp_opt(epoch, 0).single())
    {
        expires_at = expires_at.min(exp);
    }
    let root_team_id = match &caller.chain {
        Some(parent) => parent
            .root_team_id
            .clone()
            .or_else(|| parent.delegation_team_id.clone()),
        None => caller
            .delegation
            .as_ref()
            .map(|d| d.team_id.clone())
            .or_else(|| Some(caller.team_id.clone())),
    };
    Ok(ChainRef {
        id: uuid::Uuid::new_v4().simple().to_string(),
        depth,
        path,
        delegator_id,
        delegation_team_id,
        root_team_id,
        expires_at,
        caller_keys,
        session_id,
    })
}

/// Mark a node and every descendant node in its `parent_id` subtree ended.
/// Best effort: expiry is the bound that holds.
pub async fn end(db: &Db, node_id: &str) -> Result<(), sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let ts = tx.ts_placeholder();
    let now = tx.ts_value(Utc::now());
    tx.execute(
        &format!(
            "WITH RECURSIVE subtree(id) AS ( \
                 SELECT id FROM a2a_chains WHERE id = ? \
                 UNION ALL \
                 SELECT c.id FROM a2a_chains c INNER JOIN subtree s ON c.parent_id = s.id \
             ) \
             UPDATE a2a_chains SET ended_at = {ts} \
              WHERE id IN (SELECT id FROM subtree) AND ended_at IS NULL"
        ),
        &[Val::str(node_id), now],
    )
    .await?;
    tx.commit().await
}

/// A2A task states after which a node serves no further work.
pub fn is_terminal_state(state: &str) -> bool {
    matches!(
        state.to_ascii_lowercase().replace('_', "-").as_str(),
        "completed"
            | "failed"
            | "canceled"
            | "cancelled"
            | "rejected"
            | "task-state-completed"
            | "task-state-failed"
            | "task-state-canceled"
            | "task-state-rejected"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> MintLimits {
        MintLimits {
            max_depth: 2,
            max_lifetime_seconds: 3600,
        }
    }

    fn caller() -> Principal {
        let mut p = crate::auth::testutil::principal();
        p.user_id = "agent-a".into();
        p.key_id = "key-a".into();
        p
    }

    #[test]
    fn a_root_node_starts_the_path_at_the_caller() {
        let now = Utc::now();
        let node = next_node(&caller(), "agent-b", &limits(), now, Some("ses-root")).unwrap();
        assert_eq!(node.session_id.as_deref(), Some("ses-root"));
        assert_eq!(node.depth, 1);
        assert_eq!(node.path, vec!["agent-a", "agent-b"]);
        assert_eq!(node.delegator_id, None);
        assert_eq!(node.expires_at, now + chrono::Duration::seconds(3600));
        assert_eq!(node.caller_keys, vec!["key-a"]);
    }

    #[test]
    fn a_child_node_inherits_the_root_human_and_never_outlives_its_parent() {
        let now = Utc::now();
        let mut p = caller();
        p.chain = Some(ChainRef {
            id: "n1".into(),
            depth: 1,
            path: vec!["agent-a".into(), "agent-b".into()],
            delegator_id: Some("anna".into()),
            delegation_team_id: Some("support".into()),
            root_team_id: Some("support".into()),
            expires_at: now + chrono::Duration::seconds(60),
            caller_keys: vec!["key-a".into()],
            session_id: Some("ses-root".into()),
        });
        p.user_id = "agent-b".into();
        p.key_id = "key-b".into();
        let node = next_node(&p, "agent-c", &limits(), now, Some("ses-ignored")).unwrap();
        assert_eq!(node.session_id.as_deref(), Some("ses-root"));
        assert_eq!(node.depth, 2);
        assert_eq!(node.path, vec!["agent-a", "agent-b", "agent-c"]);
        assert_eq!(node.delegator_id.as_deref(), Some("anna"));
        assert_eq!(node.delegation_team_id.as_deref(), Some("support"));
        assert_eq!(node.expires_at, now + chrono::Duration::seconds(60));
        assert_eq!(node.caller_keys, vec!["key-a", "key-b"]);
        // One deeper than max_depth, and an identity already on the path.
        let mut deep = p.clone();
        deep.chain.as_mut().unwrap().depth = 2;
        assert_eq!(
            next_node(&deep, "agent-c", &limits(), now, None),
            Err(MintRefusal::Depth)
        );
        assert_eq!(
            next_node(&p, "agent-a", &limits(), now, None),
            Err(MintRefusal::Loop)
        );
    }

    #[test]
    fn the_root_delegation_token_caps_the_lifetime() {
        let now = Utc::now();
        let mut p = caller();
        p.delegation = Some(crate::auth::Delegation {
            user_id: "anna".into(),
            team_id: "support".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: vec![],
            expires_at: Some(now.timestamp() + 120),
        });
        let node = next_node(&p, "agent-b", &limits(), now, None).unwrap();
        assert_eq!(node.delegator_id.as_deref(), Some("anna"));
        assert_eq!(node.expires_at.timestamp(), now.timestamp() + 120);
    }

    #[test]
    fn handles_are_random_and_stored_hashed() {
        let (a, b) = (new_handle(), new_handle());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(hash_handle(&a).len(), 64);
        assert_ne!(hash_handle(&a), a);
    }

    #[test]
    fn terminal_states_in_both_spellings() {
        for state in [
            "completed",
            "failed",
            "canceled",
            "rejected",
            "TASK_STATE_COMPLETED",
        ] {
            assert!(is_terminal_state(state), "{state}");
        }
        for state in [
            "working",
            "input-required",
            "TASK_STATE_INPUT_REQUIRED",
            "submitted",
        ] {
            assert!(!is_terminal_state(state), "{state}");
        }
    }

    #[tokio::test]
    async fn a_minted_handle_resolves_for_the_hop_only_and_not_after_its_end() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        for stmt in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0.0)",
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('x', 'X', 0, 0.0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('anna', 'o', 'human', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-b', 'o', 'service', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-x', 'x', 'service', 'member', 0)",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id) VALUES ('agent-b', 'anna', 'b')",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id) VALUES ('agent-x', 'anna', 'xa')",
        ] {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let mut a = caller();
        a.org_id = Some("o".into());
        let limits = MintLimits {
            max_depth: 4,
            max_lifetime_seconds: 3600,
        };
        // No identity, and an identity of another org: no node.
        assert_eq!(mint(&db, &a, "nobody", &limits, None).await.unwrap(), None);
        assert_eq!(mint(&db, &a, "xa", &limits, None).await.unwrap(), None);
        let (node, handle) = mint(&db, &a, "b", &limits, Some("ses-a2a"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(node.session_id.as_deref(), Some("ses-a2a"));

        let cache = KeyCache::new(std::time::Duration::from_secs(60));
        let names = ChainHeaders {
            header: "einfachllm-chain",
            delegation_header: "einfachllm-on-behalf-of",
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("einfachllm-chain", handle.parse().unwrap());
        let mut b = crate::auth::testutil::principal();
        b.user_id = "agent-b".into();
        let resolved = resolve(&db, &cache, Arc::new(b.clone()), &headers, &names)
            .await
            .unwrap();
        let chain = resolved.chain.clone().unwrap();
        assert_eq!(chain.id, node.id);
        assert_eq!(chain.path, vec!["agent-a", "agent-b"]);
        assert_eq!(chain.expires_at.timestamp(), node.expires_at.timestamp());

        // Another identity's key, a handle nobody minted, and the handle
        // together with a delegation header.
        assert_eq!(
            resolve(&db, &cache, Arc::new(caller()), &headers, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
        let mut forged = axum::http::HeaderMap::new();
        forged.insert("einfachllm-chain", new_handle().parse().unwrap());
        assert_eq!(
            resolve(&db, &cache, Arc::new(b.clone()), &forged, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
        let mut both = headers.clone();
        both.insert("einfachllm-on-behalf-of", "x.y.z".parse().unwrap());
        assert_eq!(
            resolve(&db, &cache, Arc::new(b.clone()), &both, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Ambiguous
        );
        // No handle: the principal is returned as it came.
        let plain = resolve(
            &db,
            &cache,
            Arc::new(b.clone()),
            &axum::http::HeaderMap::new(),
            &names,
        )
        .await
        .unwrap();
        assert_eq!(plain.chain, None);

        end(&db, &node.id).await.unwrap();
        assert_eq!(
            resolve(&db, &cache, Arc::new(b), &headers, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
    }

    #[test]
    fn allowlists_intersect_with_empty_meaning_all() {
        let v = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(intersect(&v(&[]), &v(&[])), v(&[]));
        assert_eq!(intersect(&v(&["a", "b"]), &v(&[])), v(&["a", "b"]));
        assert_eq!(intersect(&v(&[]), &v(&["b"])), v(&["b"]));
        assert_eq!(intersect(&v(&["a", "b"]), &v(&["b", "c"])), v(&["b"]));
        // Nothing in common is nothing, never "all".
        assert_eq!(intersect(&v(&["a"]), &v(&["c"])), v(&[NOTHING]));
    }

    #[tokio::test]
    async fn a_chain_only_agent_is_narrowed_by_the_keys_before_it_and_the_root_person() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        for stmt in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 1, 0.0)",
            "INSERT INTO teams (id, org_id, name, spend, allowed_models) VALUES ('support', 'o', 'S', 0.0, '[]')",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('anna', 'o', 'human', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-b', 'o', 'service', 'member', 0)",
            "INSERT INTO team_membership (team_id, user_id) VALUES ('support', 'anna')",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id, chain_only) VALUES ('agent-b', 'anna', 'b', 1)",
        ] {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        // Key A's row; its principal is served from the key cache.
        sqlx::query(
            "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, allowed_models, \
             spend, allow_non_eu, revoked, created_at) VALUES ('key-a', 'support', 'agent-a', \
             'hash-a', 'ein_', 'a', '[]', 0.0, 0, 0, '2026-01-01 00:00:00')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let cache = KeyCache::new(std::time::Duration::from_secs(60));
        let mut a = caller();
        a.org_id = Some("o".into());
        a.regions =
            crate::region::RegionCeiling::own(crate::region::RegionSet::parse(&["eu"]).unwrap());
        a.allowed_models = vec!["m1".into(), "m2".into()];
        a.allowed_mcp_servers = vec!["github".into()];
        cache
            .put(
                "hash-a".into(),
                Arc::new(a.clone()),
                None,
                cache.generation(),
            )
            .await;
        a.delegation = Some(crate::auth::Delegation {
            user_id: "anna".into(),
            team_id: "support".into(),
            user_tool_policy: None,
            team_tool_policy: None,
            team_guardrail_policy: None,
            team_allowed_models: vec![],
            expires_at: None,
        });
        let limits = MintLimits {
            max_depth: 4,
            max_lifetime_seconds: 3600,
        };
        let (_, handle) = mint(&db, &a, "b", &limits, None).await.unwrap().unwrap();

        let names = ChainHeaders {
            header: "einfachllm-chain",
            delegation_header: "einfachllm-on-behalf-of",
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("einfachllm-chain", handle.parse().unwrap());
        let mut b = crate::auth::testutil::principal();
        b.user_id = "agent-b".into();
        b.org_id = Some("o".into());
        b.chain_only = true;
        b.regions = crate::region::RegionCeiling::own(crate::region::RegionSet::all());
        b.allowed_models = vec!["m2".into(), "m3".into()];
        b.allowed_mcp_servers = vec!["jira".into()];
        let narrowed = resolve(&db, &cache, Arc::new(b.clone()), &headers, &names)
            .await
            .unwrap();
        let open = crate::region::RegionSet::all();
        assert!(narrowed.regions.allows(open, "eu"));
        assert!(
            !narrowed.regions.allows(open, "north_america"),
            "A's ceiling binds B"
        );
        assert_eq!(narrowed.allowed_models, vec!["m2"]);
        assert_eq!(narrowed.allowed_mcp_servers, vec![NOTHING]);
        assert_eq!(narrowed.chain_ancestors.len(), 1);
        assert_eq!(narrowed.chain_ancestors[0].key_id, "key-a");
        let person = narrowed
            .delegation
            .as_ref()
            .expect("the root person narrows");
        assert_eq!(
            (person.user_id.as_str(), person.team_id.as_str()),
            ("anna", "support")
        );
        assert_eq!(narrowed.upstream_user(), "anna");

        // The person leaves the delegating team: the chain stops at once.
        sqlx::query("DELETE FROM team_membership WHERE user_id = 'anna'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            resolve(&db, &cache, Arc::new(b.clone()), &headers, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
        sqlx::query("INSERT INTO team_membership (team_id, user_id) VALUES ('support', 'anna')")
            .execute(&pool)
            .await
            .unwrap();
        // Key A is gone: the chain below it stops.
        sqlx::query("DELETE FROM api_keys WHERE id = 'key-a'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            resolve(&db, &cache, Arc::new(b), &headers, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
    }

    #[tokio::test]
    async fn a_chain_only_agent_is_narrowed_by_an_oauth_token_before_it() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        for stmt in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 1, 0.0)",
            "INSERT INTO teams (id, org_id, name, spend, allowed_models) VALUES ('support', 'o', 'S', 0.0, '[]')",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('anna', 'o', 'human', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-b', 'o', 'service', 'member', 0)",
            "INSERT INTO team_membership (team_id, user_id) VALUES ('support', 'anna')",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id, chain_only) VALUES ('agent-b', 'anna', 'b', 1)",
            "INSERT INTO oauth_tokens (id, grant_id, access_token_hash, client_id, user_id, \
             team_id, scope, expires_at, refresh_expires_at, created_at) VALUES \
             ('oat-root', 'oat-root', 'hash-oauth', 'client', 'anna', 'support', \
              'llm mcp a2a', '2099-01-01 00:00:00', '2099-01-01 00:00:00', \
              '2026-01-01 00:00:00')",
        ] {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let cache = KeyCache::new(std::time::Duration::from_secs(60));
        let mut a = caller();
        a.org_id = Some("o".into());
        a.user_id = "anna".into();
        a.team_id = "support".into();
        a.key_id = "oat-root".into();
        let limits = MintLimits {
            max_depth: 4,
            max_lifetime_seconds: 3600,
        };
        let (_, handle) = mint(&db, &a, "b", &limits, None).await.unwrap().unwrap();
        let names = ChainHeaders {
            header: "einfachllm-chain",
            delegation_header: "einfachllm-on-behalf-of",
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("einfachllm-chain", handle.parse().unwrap());
        let mut b = crate::auth::testutil::principal();
        b.user_id = "agent-b".into();
        b.org_id = Some("o".into());
        b.chain_only = true;
        let narrowed = resolve(&db, &cache, Arc::new(b), &headers, &names)
            .await
            .unwrap();
        assert_eq!(narrowed.chain_ancestors.len(), 1);
        assert_eq!(narrowed.chain_ancestors[0].key_id, "oat-root");
        assert_eq!(narrowed.chain_ancestors[0].team_id, "support");
        assert_eq!(
            narrowed
                .chain
                .as_ref()
                .and_then(|c| c.root_team_id.as_deref()),
            Some("support")
        );
        // A non-chain-only broker resolves without narrowing, but still names
        // the root key's team so its A2A tasks stay with the caller's team.
        let mut broker = crate::auth::testutil::principal();
        broker.user_id = "agent-b".into();
        broker.org_id = Some("o".into());
        broker.team_id = "broker".into();
        broker.chain_only = false;
        let chained = resolve(&db, &cache, Arc::new(broker), &headers, &names)
            .await
            .unwrap();
        assert!(chained.chain_ancestors.is_empty());
        assert_eq!(
            chained
                .chain
                .as_ref()
                .and_then(|c| c.root_team_id.as_deref()),
            Some("support")
        );
    }

    #[tokio::test]
    async fn a_chain_only_agent_of_another_org_cannot_be_sent_to() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        for stmt in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('x', 'X', 0, 0.0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('owner', 'x', 'human', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-x', 'x', 'service', 'member', 0)",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id, chain_only) VALUES ('agent-x', 'owner', 'xa', 1)",
        ] {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let mut a = caller();
        a.org_id = Some("o".into());
        let limits = MintLimits {
            max_depth: 4,
            max_lifetime_seconds: 3600,
        };
        assert_eq!(
            mint(&db, &a, "xa", &limits, None)
                .await
                .map(|_| ())
                .unwrap_err(),
            MintRefusal::Foreign
        );
    }

    #[tokio::test]
    async fn ending_a_parent_cascades_to_descendants_and_blocks_resolve() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        for stmt in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0.0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('owner', 'o', 'human', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-b', 'o', 'service', 'member', 0)",
            "INSERT INTO users (id, org_id, type, role, disabled) VALUES ('agent-c', 'o', 'service', 'member', 0)",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id, chain_only) VALUES ('agent-b', 'owner', 'b', 0)",
            "INSERT INTO agents (user_id, owner_id, a2a_agent_id, chain_only) VALUES ('agent-c', 'owner', 'c', 0)",
        ] {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let cache = KeyCache::new(std::time::Duration::from_secs(60));
        let limits = MintLimits {
            max_depth: 4,
            max_lifetime_seconds: 3600,
        };
        let mut a = caller();
        a.org_id = Some("o".into());
        let (node_b, handle_b) = mint(&db, &a, "b", &limits, Some("ses-cascade"))
            .await
            .unwrap()
            .unwrap();
        let names = ChainHeaders {
            header: "einfachllm-chain",
            delegation_header: "einfachllm-on-behalf-of",
        };
        let mut headers_b = axum::http::HeaderMap::new();
        headers_b.insert("einfachllm-chain", handle_b.parse().unwrap());
        let mut b = caller();
        b.user_id = "agent-b".into();
        b.key_id = "key-b".into();
        b.org_id = Some("o".into());
        let b_in_chain = resolve(&db, &cache, Arc::new(b), &headers_b, &names)
            .await
            .unwrap();
        let (node_c, handle_c) = mint(&db, &b_in_chain, "c", &limits, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(node_c.session_id.as_deref(), Some("ses-cascade"));
        let mut headers_c = axum::http::HeaderMap::new();
        headers_c.insert("einfachllm-chain", handle_c.parse().unwrap());
        let mut c = caller();
        c.user_id = "agent-c".into();
        c.org_id = Some("o".into());
        assert!(
            resolve(&db, &cache, Arc::new(c.clone()), &headers_c, &names)
                .await
                .is_ok()
        );
        // Ending parent node_b must cascade to descendant node_c immediately.
        end(&db, &node_b.id).await.unwrap();
        assert_eq!(
            resolve(&db, &cache, Arc::new(c), &headers_c, &names)
                .await
                .map(|_| ())
                .unwrap_err(),
            ChainError::Invalid
        );
    }
}
