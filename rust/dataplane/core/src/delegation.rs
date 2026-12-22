//! Stage B: an agent acting on behalf of a human (`docs/delegation.md`).
//!
//! A call may carry, next to the agent's own credential, an access token of
//! the human the agent acts for (Entra ID On-Behalf-Of, Keycloak token
//! exchange, any RFC 8693 IdP). This module turns that header into a
//! narrowed principal, or a refusal:
//!
//! 1. the token is verified against a configured delegation issuer (the
//!    workload key-set store and claim rules);
//! 2. its actor (`act.sub`, else `azp`, else `appid`) must be the client id
//!    bound to the presenting key for that issuer: a token minted for
//!    another client, or stolen from one, is refused;
//! 3. the human (the issuer's `user_claim`, lowercased like SSO) must be an
//!    existing, enabled human user of the agent's org and a member of one of
//!    the agent's delegation teams. Lookup only: nobody is provisioned.
//!
//! The human's part (the delegating team, the human's and the team's
//! policies) is cached in the key cache under a key no bearer hashes to
//! (`dg:` + the key's hash + the human), so `user.disable` and
//! `tenancy.changed` drop it on every pod. The key's own part is never taken
//! from that entry: it comes from the key's freshly authenticated principal
//! on every call, so a key update or revocation bites at once. The token
//! itself is verified on every call.

use std::sync::Arc;

use crate::auth::{Db, Delegation, KeyCache, Principal};
use crate::config::snapshot::DelegationIssuerSnapshot;
use crate::dbx::{self, Val};
use crate::workload::{Refusal, WorkloadStore};

/// Why a delegation was refused. The client reads one message per class;
/// the audit row names the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegationError {
    /// The token failed verification, or names no configured issuer: 401.
    Invalid(&'static str),
    /// A valid token whose actor is not the client bound to this key: 403.
    Unbound,
    /// The human may not delegate to this agent (unknown, disabled, another
    /// org, not in a delegation team): 403, one message for all.
    Denied,
    /// The database could not be read.
    Backend,
}

impl DelegationError {
    /// The audit action (and metric label).
    pub fn action(self) -> &'static str {
        match self {
            DelegationError::Invalid(reason) => reason,
            DelegationError::Unbound => "auth.delegation_unbound",
            DelegationError::Denied => "auth.delegation_denied",
            DelegationError::Backend => "auth.delegation_backend",
        }
    }
}

fn invalid(refusal: Refusal) -> DelegationError {
    DelegationError::Invalid(match refusal {
        Refusal::Algorithm => "auth.delegation_algorithm",
        Refusal::UnknownKid => "auth.delegation_unknown_kid",
        Refusal::Signature => "auth.delegation_signature",
        Refusal::Audience => "auth.delegation_audience",
        Refusal::Expired => "auth.delegation_expired",
        Refusal::Lifetime => "auth.delegation_lifetime",
        Refusal::Claims | Refusal::Unbound => "auth.delegation_claims",
        Refusal::IssuerUnavailable => "auth.delegation_issuer_unavailable",
    })
}

/// What a request's delegation is checked against: the store holding the
/// delegation issuers' key sets, the issuers, and the header name.
pub struct Delegator<'a> {
    pub store: &'a WorkloadStore,
    pub issuers: &'a [DelegationIssuerSnapshot],
    pub header: &'a str,
}

/// The token in the delegation header: the value itself, or after a
/// `Bearer ` prefix (matched case-insensitively).
fn header_token<'h>(headers: &'h axum::http::HeaderMap, name: &str) -> Option<&'h str> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    let token = match value.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => value[7..].trim(),
        _ => value,
    };
    Some(token)
}

/// The token's actor: RFC 8693 `act.sub` when present, else `azp` (Entra
/// v2, Keycloak), else `appid` (Entra v1).
pub fn actor(claims: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let text = |value: Option<&serde_json::Value>| {
        value
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    text(claims.get("act").and_then(|act| act.get("sub")))
        .or_else(|| text(claims.get("azp")))
        .or_else(|| text(claims.get("appid")))
}

/// The principal a request runs under: the key's own without a delegation
/// header, the narrowed one with a valid delegation, or the refusal.
pub async fn resolve(
    db: &Db,
    cache: &KeyCache,
    delegator: &Delegator<'_>,
    principal: Arc<Principal>,
    headers: &axum::http::HeaderMap,
) -> Result<Arc<Principal>, DelegationError> {
    let Some(token) = header_token(headers, delegator.header) else {
        return Ok(principal);
    };
    let (verified, claims) = match delegator.store.verify_claims(token).await {
        None => return Err(DelegationError::Invalid("auth.delegation_issuer")),
        Some(Err(refusal)) => return Err(invalid(refusal)),
        Some(Ok(verified)) => verified,
    };
    let Some(issuer) = delegator
        .issuers
        .iter()
        .find(|i| i.issuer.issuer == verified.issuer)
    else {
        return Err(DelegationError::Invalid("auth.delegation_issuer"));
    };
    let bound = actor(&claims).is_some_and(|actor| {
        principal
            .delegation_client
            .as_ref()
            .is_some_and(|(iss, client)| *iss == verified.issuer && *client == actor)
    });
    if !bound {
        return Err(DelegationError::Unbound);
    }
    let Some(user_id) = claims
        .get(&issuer.user_claim)
        .and_then(serde_json::Value::as_str)
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
    else {
        return Err(DelegationError::Denied);
    };
    if principal.delegation_teams.is_empty() {
        return Err(DelegationError::Denied);
    }
    let cache_key = format!("dg:{}\n{user_id}", principal.key_hash);
    // A cached human stands only while its team is still a delegation team
    // of this agent, as the fresh key principal lists them.
    let cached = cache.get(&cache_key).await.and_then(|entry| {
        entry
            .delegation
            .clone()
            .filter(|d| principal.delegation_teams.contains(&d.team_id))
    });
    let mut delegation = match cached {
        Some(delegation) => delegation,
        None => {
            let generation = cache.generation();
            let delegation = lookup_member(
                db,
                principal.org_id.as_deref(),
                &user_id,
                &principal.delegation_teams,
            )
            .await?;
            let entry = Arc::new(Principal {
                delegation: Some(delegation.clone()),
                ..(*principal).clone()
            });
            cache.put(cache_key, entry, None, generation).await;
            delegation
        }
    };
    // The cached part is the human's; the token's own expiry is this call's.
    delegation.expires_at = claims.get("exp").and_then(serde_json::Value::as_i64);
    Ok(Arc::new(Principal {
        delegation: Some(delegation),
        ..(*principal).clone()
    }))
}

/// The human, as a member of one of `teams`: an existing, enabled human
/// user of `org_id` (the agent's org). The first matching team by id that is
/// not stopped is the delegating team. Also what a chain-only agent's chain narrows by: the
/// chain's root person in the team they delegated through (Stage C).
pub(crate) async fn lookup_member(
    db: &Db,
    org_id: Option<&str>,
    user_id: &str,
    teams: &[String],
) -> Result<Delegation, DelegationError> {
    if teams.is_empty() {
        return Err(DelegationError::Denied);
    }
    let placeholders = vec!["?"; teams.len()].join(", ");
    let sql = format!(
        "SELECT u.org_id, u.type, u.disabled, u.tool_policy AS user_tool_policy, \
         m.team_id, t.tool_policy AS team_tool_policy, \
         t.guardrail_policy AS team_guardrail_policy, \
         CAST(t.allowed_models AS TEXT) AS team_allowed_models \
         FROM users u JOIN team_membership m ON m.user_id = u.id \
         JOIN teams t ON t.id = m.team_id \
         WHERE u.id = ? AND NOT t.suspended AND m.team_id IN ({placeholders}) ORDER BY m.team_id"
    );
    let mut params = vec![Val::str(user_id)];
    params.extend(teams.iter().map(Val::str));
    let rows = dbx::all_rows_with(db, &sql, &params)
        .await
        .map_err(|_| DelegationError::Backend)?;
    let Some(row) = rows.first() else {
        return Err(DelegationError::Denied);
    };
    let same_org = org_id == Some(row.string_("org_id").as_str());
    if !same_org || row.string_("type") != "human" || row.bool_("disabled") {
        return Err(DelegationError::Denied);
    }
    let (team_allowed_models, readable) = crate::auth::parse_allowlist(
        &row.opt_string("team_allowed_models")
            .unwrap_or_else(|| "[]".to_owned()),
    );
    // An entitlement this process cannot read is never "unrestricted".
    if !readable {
        return Err(DelegationError::Denied);
    }
    Ok(Delegation {
        user_id: user_id.to_owned(),
        team_id: row.string_("team_id"),
        user_tool_policy: row.opt_string("user_tool_policy"),
        team_tool_policy: row.opt_string("team_tool_policy"),
        team_guardrail_policy: row.opt_string("team_guardrail_policy"),
        team_allowed_models,
        expires_at: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn the_actor_is_act_sub_then_azp_then_appid() {
        assert_eq!(
            actor(&claims(
                json!({"act": {"sub": "agent-a"}, "azp": "client-b"})
            )),
            Some("agent-a".into())
        );
        assert_eq!(
            actor(&claims(json!({"azp": "client-b", "appid": "app-c"}))),
            Some("client-b".into())
        );
        assert_eq!(
            actor(&claims(json!({"appid": "app-c"}))),
            Some("app-c".into())
        );
        assert_eq!(actor(&claims(json!({"azp": ""}))), None);
        assert_eq!(actor(&claims(json!({"sub": "anna"}))), None);
    }

    #[test]
    fn the_header_takes_a_bare_token_or_a_bearer_one() {
        let mut headers = axum::http::HeaderMap::new();
        assert_eq!(header_token(&headers, "x-obo"), None);
        headers.insert("x-obo", "a.b.c".parse().unwrap());
        assert_eq!(header_token(&headers, "x-obo"), Some("a.b.c"));
        headers.insert("x-obo", "Bearer  a.b.c ".parse().unwrap());
        assert_eq!(header_token(&headers, "x-obo"), Some("a.b.c"));
    }
}
