//! Admin CRUD for tenancy: organizations, teams, users, memberships.
//!
//! The database owns tenancy; these endpoints are its authoring surface. Two
//! permissions divide it, and the split is a security property, not a
//! convenience:
//!
//! - `tenancy:write` (all-scope: an admin or the master key) shapes the
//!   structure — org and team lifecycle, user create/patch/delete.
//! - `users:write` at **team scope** (a team_admin) manages membership of the
//!   caller's own teams only. Every touched team must be inside
//!   `Principal::reach(users_write)`, and the write is filtered through the
//!   verified principal, never through request input.
//!
//! On top of that, a membership may never confer more than the caller holds
//! in that team — checked against exactly what the membership confers through
//! the [`membership_conferred`] / [`escalating_grants`] pair. A membership
//! carrying an override role takes its authority from that role alone (it
//! replaces the base role inside the team); without one, the base role's
//! `team`-scoped grants are what the membership hands out. There is no
//! exemption for an `all`-scoped grant: the master key and an `admin` pass the
//! check on their own merit, while a scoped operator token holding
//! `users:write` but not `keys:write` cannot confer a team_admin membership,
//! which is exactly the hole the check closes.
//!
//! Every mutation follows the same write ordering as the gateway: mutate rows
//! → queue the transactional `tenancy.changed` notify → commit → refresh this
//! pod's view → drop the affected principal caches → audit. IdP-sourced users
//! (`sso`/`scim`) refuse identity and membership edits with 409 — the IdP
//! would clobber them at its next sync; disable/enable/delete still work.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;

use einfachllm_core::config::schema::AGENT_DESCRIPTION_MAX;
use einfachllm_core::config::DpConfig;
use einfachllm_core::dbx::{self, Tx, Val};
use einfachllm_core::events;
use einfachllm_core::rbac::{
    compile_team_grants, escalating_grants, grants_for_role, is_builtin_role, membership_conferred,
    validate_team_role, Grants, Permission,
};

use einfachllm_core::textfmt::{quote, quote_list};

use crate::admin_write::{
    invalid_body, open, removed_limit_field, validate_allowed_models, validate_budget_policy,
    validate_guardrail_policy, validate_limit_policy, WriteCtx,
};
use crate::proxy::AppState;
use einfachllm_core::config::schema::{
    REMOVED_ORG_BUDGETS, REMOVED_TEAM_BUDGETS, REMOVED_TEAM_LIMITS,
};

/// `User.source` values for IdP-provisioned rows (`db/models.IDP_SOURCES`).
const IDP_SOURCES: [&str; 2] = ["sso", "scim"];

/// Team fields an explicit `clear` may null out. The
/// retired money columns are refused by name before this list is read.
const TEAM_CLEARABLE: [&str; 9] = [
    "limit_policy",
    "guardrail_policy",
    "budget_policy",
    "member_budget_policy",
    "member_limit_policy",
    "use_case",
    "risk_class",
    "owner",
    "contact",
];

/// A NULL bound for a cleared column, in that column's own type. Postgres
/// infers a parameter's type from its context, so a text NULL against an
/// REAL column (`budget_limit = $1`) is rejected with 42804 and the whole
/// statement fails — SQLite is dynamically typed and hides the mismatch.
fn cleared_value(_field: &str) -> Val {
    // Every clearable team column is text now; the REAL money columns are
    // retired and refused before a `clear` list is read.
    Val::OptStr(None)
}

// --------------------------------------------------------------------------- //
// shared plumbing
// --------------------------------------------------------------------------- //

/// A key revoked by a membership loss, kept for the post-commit cache and
/// audit pass.
#[derive(Clone)]
pub(crate) struct RevokedKey {
    pub(crate) id: String,
    pub(crate) team_id: String,
    pub(crate) hashed_key: String,
    pub(crate) lineage_id: String,
}

/// What the write ordering has to do after the rows are mutated: the
/// transactional notify → commit → this pod's tenancy refresh → cache drops →
/// audit.
///
/// There is no in-memory tenancy copy to refresh: the gateway reads
/// tenancy straight from the database behind the key cache, so dropping that
/// cache *is* the refresh — the next request re-reads the rows this
/// transaction just wrote.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finish(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    tx: Tx,
    action: &str,
    target: &str,
    team_id: Option<&str>,
    revoked: &[RevokedKey],
    principal_ids: &[String],
) -> Result<(), Response> {
    finish_purging(
        state,
        ctx,
        tx,
        action,
        target,
        team_id,
        revoked,
        principal_ids,
        None,
    )
    .await
}

/// [`finish`] for a write that also deleted stored response-cache answers:
/// their `response_cache.purge` event rides the same transaction, and the
/// commit together with this pod's local cache invalidations (L1, key and
/// principal caches) and audit writes run in a task a client disconnect cannot
/// cancel.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finish_purging(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    mut tx: Tx,
    action: &str,
    target: &str,
    team_id: Option<&str>,
    revoked: &[RevokedKey],
    principal_ids: &[String],
    purge: Option<einfachllm_core::response_cache::L1Purge>,
) -> Result<(), Response> {
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(target))
        .await
        .is_err()
    {
        tx.rollback().await;
        return Err(ctx.db_error());
    }
    if let Some(purge) = &purge {
        let payload = purge.payload();
        if events::notify(&mut tx, events::RESPONSE_CACHE_PURGE, Some(&payload))
            .await
            .is_err()
        {
            tx.rollback().await;
            return Err(ctx.db_error());
        }
    }
    let state = Arc::clone(state);
    let actor = ctx.principal.actor();
    let request_id = ctx.request_id.clone();
    let action = action.to_owned();
    let target = target.to_owned();
    let team_id = team_id.map(str::to_owned);
    let revoked = revoked.to_vec();
    let principal_ids = principal_ids.to_vec();
    let task = einfachllm_core::admin_access::spawn(async move {
        tx.commit().await?;
        if let Some(purge) = purge {
            purge.apply(&state.response_cache_l1);
        }
        state.cache.clear().await;
        for key in &revoked {
            state.cache.invalidate(&key.hashed_key).await;
            state.audit.record(einfachllm_core::audit::AuditEvent {
                status: "success",
                actor: actor.clone(),
                action: "key.revoke.membership_loss".to_owned(),
                target: format!("{} ({})", key.id, key.team_id),
                request_id: request_id.clone(),
                team_id: Some(key.team_id.clone()),
                client_ip: None,
                detail: None,
            });
        }
        for user_id in &principal_ids {
            state.admin_principals.invalidate(user_id).await;
        }
        state.audit.record(einfachllm_core::audit::AuditEvent {
            status: "success",
            actor,
            action,
            target,
            request_id,
            team_id,
            client_ip: None,
            detail: None,
        });
        Ok::<(), sqlx::Error>(())
    });
    match task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(ctx.db_error()),
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Err(_) => Err(ctx.db_error()),
    }
}

/// The custom-role table the RBAC helpers take, from the snapshot.
fn custom_roles(config: &DpConfig) -> einfachllm_core::rbac::CustomRoles {
    einfachllm_core::rbac::ordered_custom_roles(&config.custom_roles)
}

/// A role must be a builtin or a `settings.custom_roles` entry.
fn validate_role(config: &DpConfig, role: &str) -> Result<(), String> {
    if is_builtin_role(role) || config.custom_roles.iter().any(|(name, _)| name == role) {
        return Ok(());
    }
    Err(format!(
        "unknown role {}: not a builtin role and not in settings.custom_roles",
        quote(role)
    ))
}

/// The name must resolve, and a per-team
/// assignment must additionally be team-assignable.
fn validate_assignable_role(config: &DpConfig, role: &str, per_team: bool) -> Result<(), String> {
    validate_role(config, role)?;
    if per_team {
        let grants = role_grants(config, role);
        validate_team_role(role, &grants)?;
    }
    Ok(())
}

/// The permission grants behind a role name (custom roles first, then
/// builtin) — `validate_role` has already established that it resolves.
fn role_grants(config: &DpConfig, role: &str) -> Grants {
    grants_for_role(role, &custom_roles(config)).unwrap_or_default()
}

/// The team field checks, in a fixed order — the first failure is the
/// message the 422 carries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_team_fields(
    config: &DpConfig,
    limit_policy: Option<&str>,
    member_limit_policy: Option<&str>,
    budget_policy: Option<&str>,
    member_budget_policy: Option<&str>,
    guardrail_policy: Option<&str>,
    allowed_models: &[String],
    risk_class: Option<&str>,
) -> Result<(), String> {
    validate_limit_policy(config, limit_policy)?;
    validate_limit_policy(config, member_limit_policy)?;
    validate_budget_policy(config, budget_policy, "team")?;
    validate_budget_policy(config, member_budget_policy, "member")?;
    validate_guardrail_policy(config, guardrail_policy)?;
    validate_allowed_models(config, allowed_models)?;
    if let Some(risk) = risk_class {
        if !crate::admin_write::RISK_CLASSES.contains(&risk) {
            return Err(format!(
                "unknown risk_class {}: one of {} or null (unclassified)",
                quote(risk),
                // sorted(), which for the three values is their declared order.
                quote_list(&[
                    "high".to_owned(),
                    "limited".to_owned(),
                    "minimal".to_owned()
                ])
            ));
        }
    }
    Ok(())
}

/// The user row the membership routes work from.
struct UserRow {
    id: String,
    org_id: String,
    role: String,
    source: Option<String>,
    disabled: bool,
}

async fn load_user(tx: &mut Tx, user_id: &str) -> Result<Option<UserRow>, sqlx::Error> {
    Ok(tx
        .fetch_optional(
            "SELECT id, org_id, role, source, disabled FROM users WHERE id = ?",
            &[Val::str(user_id)],
        )
        .await?
        .map(|row| UserRow {
            id: row.string_("id"),
            org_id: row.string_("org_id"),
            role: row.string_("role"),
            source: row.opt_string("source"),
            disabled: row.bool_("disabled"),
        }))
}

/// An IdP-managed identity refuses local identity and
/// membership edits — the next sync would overwrite them.
fn require_idp_free(ctx: &WriteCtx, user: &UserRow, operation: &str) -> Option<Response> {
    let source = user.source.as_deref()?;
    if !IDP_SOURCES.contains(&source) {
        return None;
    }
    Some(ctx.detail(
        StatusCode::CONFLICT,
        &format!(
            "user {} is managed by the identity provider ({source}); {operation} it \
             there — the next IdP sync would overwrite a local edit",
            quote(&user.id)
        ),
    ))
}

/// Every touched team must be inside the caller's
/// `users:write` reach.
fn require_reach(ctx: &WriteCtx, teams: &BTreeSet<String>) -> Option<Response> {
    let reach = ctx.principal.reach(Permission::UsersWrite);
    if reach.everything {
        return None;
    }
    let outside: Vec<String> = teams
        .iter()
        .filter(|team| !reach.teams.contains(*team))
        .cloned()
        .collect();
    if outside.is_empty() {
        return None;
    }
    Some(ctx.detail(
        StatusCode::FORBIDDEN,
        &format!("not permitted for team(s): {}", outside.join(", ")),
    ))
}

/// Refuse a membership that would confer more than the
/// caller holds in that team.
///
/// Checked against exactly what the membership confers, which depends on the
/// membership itself: an explicit override role replaces the base role inside
/// that team, so the override's team grants count, plus any `own`/`all` grant
/// of it the base role does not already hold as widely; without one, the
/// target's **base role** applies there, so its `team`-scoped grants count
/// (`own` is personal and the global read-only exceptions carry no tenant
/// data — neither is team authority).
fn require_grantable(
    ctx: &WriteCtx,
    config: &DpConfig,
    team_id: &str,
    user: &UserRow,
    role: Option<&str>,
) -> Option<Response> {
    let override_grants = role.map(|role| compile_team_grants(&role_grants(config, role)));
    let conferred =
        membership_conferred(&role_grants(config, &user.role), override_grants.as_ref());
    let escalating = escalating_grants(&conferred, &ctx.principal.grants_in_team(team_id));
    if escalating.is_empty() {
        return None;
    }
    let what = match role {
        Some(role) => format!("role {}", quote(role)),
        None => format!("base role {}", quote(&user.role)),
    };
    Some(ctx.detail(
        StatusCode::FORBIDDEN,
        &format!(
            "cannot give {} this membership in team {}: their {what} grants {}, \
             which you do not hold there",
            quote(&user.id),
            quote(team_id),
            escalating.join(", ")
        ),
    ))
}

/// Refuse assigning a base role that grants permissions the caller does not
/// hold at least as widely.
fn require_role_grantable(ctx: &WriteCtx, config: &DpConfig, role: &str) -> Option<Response> {
    let escalating = escalating_grants(&role_grants(config, role), &ctx.principal.grants());
    if escalating.is_empty() {
        return None;
    }
    Some(ctx.detail(
        StatusCode::FORBIDDEN,
        &format!(
            "cannot assign role {}: it grants {}, which you do not hold",
            quote(role),
            escalating.join(", ")
        ),
    ))
}

/// Refuse an SSO group mapping whose team role confers more than the caller
/// holds in that team. A mapping is a deferred membership grant: every IdP
/// user in the group receives the role on their next login or SCIM sync, so
/// it passes the same ceiling as [`require_grantable`] — otherwise a
/// `tenancy:write` holder maps their own IdP group to `team_admin` and logs
/// in again with `keys:write`. A login's base role is always the SSO
/// `default_role` (`oidc::map_identity`), and its team-scoped grants ride
/// every membership a mapping creates — so a role-less mapping is checked
/// against that base role exactly like [`require_grantable`] checks one.
fn require_sso_groups_grantable(
    ctx: &WriteCtx,
    config: &DpConfig,
    team_id: &str,
    groups: &[(String, Option<String>)],
) -> Option<Response> {
    let held = ctx.principal.grants_in_team(team_id);
    let base_role = config
        .sso
        .as_ref()
        .map_or("member", |sso| sso.default_role.as_str());
    let base_grants = role_grants(config, base_role);
    for (group, role) in groups {
        let override_grants = role
            .as_deref()
            .map(|role| compile_team_grants(&role_grants(config, role)));
        let conferred = membership_conferred(&base_grants, override_grants.as_ref());
        let escalating = escalating_grants(&conferred, &held);
        if !escalating.is_empty() {
            let what = match role.as_deref() {
                Some(role) => format!("role {}", quote(role)),
                None => format!("the sso default role {}", quote(base_role)),
            };
            return Some(ctx.detail(
                StatusCode::FORBIDDEN,
                &format!(
                    "cannot map sso group {} with {what} in team {}: it grants {}, \
                     which you do not hold there",
                    quote(group),
                    quote(team_id),
                    escalating.join(", ")
                ),
            ));
        }
    }
    None
}

/// Which ceiling a user-targeting write answers to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TargetCeiling {
    /// Handing out a login credential: the target logs in as itself, so the
    /// whole reach the target inherits is what the caller hands over.
    Credential,
    /// A lifecycle write (disable, enable, edit, delete): confers no
    /// authority, so only grants that are authority *over other principals*
    /// count — personal `own` rows and the read-only baseline globals do not
    /// (`rbac::lifecycle_reach_beyond`). Without this a caller granted only
    /// `tenancy:write` could not administer an ordinary member, because every
    /// built-in role carries `catalog:read`/`playground:use`.
    Lifecycle,
}

impl TargetCeiling {
    fn beyond(
        self,
        target: &einfachllm_core::rbac::Principal,
        caller: &einfachllm_core::rbac::Principal,
    ) -> Vec<String> {
        match self {
            TargetCeiling::Credential => einfachllm_core::rbac::reach_beyond(target, caller),
            TargetCeiling::Lifecycle => {
                einfachllm_core::rbac::lifecycle_reach_beyond(target, caller)
            }
        }
    }
}

/// Refuse an operation on a user whose effective reach exceeds the caller's
/// own reach: issuing a login credential (password reset or invite link) and
/// every user lifecycle write (disable, enable, edit, delete), checked inside
/// the writing transaction against the CURRENT row — works for both active and
/// disabled users so a lower-privileged caller cannot prepare a credential for
/// a disabled higher-privileged account, nor re-enable, edit or delete one.
/// `ceiling` picks which comparison applies; see [`TargetCeiling`].
#[allow(clippy::result_large_err)]
pub(crate) async fn check_user_grant_ceiling_in_tx(
    tx: &mut Tx,
    config: &DpConfig,
    caller: &einfachllm_core::rbac::Principal,
    user_id: &str,
    action: &str,
    ceiling: TargetCeiling,
    request_id: &str,
) -> Result<(), Response> {
    let user_row = match tx
        .fetch_optional("SELECT role FROM users WHERE id = ?", &[Val::str(user_id)])
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return Ok(()),
        Err(_) => {
            return Err(einfachllm_core::errors::detail_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "database unavailable",
                request_id,
            ));
        }
    };
    let memberships = match tx
        .fetch_all(
            "SELECT team_id, role FROM team_membership WHERE user_id = ?",
            &[Val::str(user_id)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(_) => {
            return Err(einfachllm_core::errors::detail_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "database unavailable",
                request_id,
            ));
        }
    };
    let mut team_roles = BTreeMap::new();
    for row in memberships {
        team_roles.insert(row.string_("team_id"), row.opt_string("role"));
    }
    let target = einfachllm_core::adminauth::build_principal(
        user_id,
        &user_row.string_("role"),
        &team_roles,
        &custom_roles(config),
    );
    let beyond = ceiling.beyond(&target, caller);
    if beyond.is_empty() {
        return Ok(());
    }
    Err(einfachllm_core::errors::detail_response(
        StatusCode::FORBIDDEN,
        &format!(
            "cannot {action} {}: their role reaches {}, which you do not",
            quote(user_id),
            beyond.join(", ")
        ),
        request_id,
    ))
}

#[allow(clippy::result_large_err)]
pub(crate) async fn check_user_grant_ceiling(
    state: &Arc<AppState>,
    caller: &einfachllm_core::rbac::Principal,
    user_id: &str,
    action: &str,
    request_id: &str,
) -> Result<(), Response> {
    let mut tx = dbx::begin(&state.db).await.map_err(|_| {
        einfachllm_core::errors::detail_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "database unavailable",
            request_id,
        )
    })?;
    let config = state.current_config();
    let result = check_user_grant_ceiling_in_tx(
        &mut tx,
        &config,
        caller,
        user_id,
        action,
        TargetCeiling::Credential,
        request_id,
    )
    .await;
    tx.rollback().await;
    result
}

/// Replace `user_id`'s memberships
/// and revoke their keys in LOST teams, so offboarding bites now rather than
/// at some later login. One owner for the semantics SSO re-login, SCIM group
/// sync and this surface all need.
/// A JSON object as an order-preserving pair list (request order decides
/// which unknown team a multi-error body names first). A non-object or a
/// non-string role fails the parse (422).
fn ordered_team_roles<'de, D>(deserializer: D) -> Result<Vec<(String, Option<String>)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    map.into_iter()
        .map(|(team, role)| {
            let role =
                serde_json::from_value::<Option<String>>(role).map_err(serde::de::Error::custom)?;
            Ok((team, role))
        })
        .collect()
}

/// A `BTreeMap`-backed team→role view as the pair slice `replace_memberships`
/// takes — for the internal callers (SSO JIT, SCIM sync) whose map is
/// derived, not request-ordered.
pub(crate) fn btree_pairs(map: &BTreeMap<String, Option<String>>) -> Vec<(String, Option<String>)> {
    map.iter()
        .map(|(team, role)| (team.clone(), role.clone()))
        .collect()
}

pub(crate) async fn replace_memberships(
    tx: &mut Tx,
    user_id: &str,
    team_roles: &[(String, Option<String>)],
) -> Result<Vec<RevokedKey>, sqlx::Error> {
    let current: BTreeSet<String> = tx
        .fetch_all(
            "SELECT team_id FROM team_membership WHERE user_id = ?",
            &[Val::str(user_id)],
        )
        .await?
        .iter()
        .map(|row| row.string_("team_id"))
        .collect();
    let lost: Vec<String> = current
        .into_iter()
        .filter(|team| !team_roles.iter().any(|(name, _)| name == team))
        .collect();
    tx.execute(
        "DELETE FROM team_membership WHERE user_id = ?",
        &[Val::str(user_id)],
    )
    .await?;
    for (team_id, role) in team_roles {
        tx.execute(
            "INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, ?)",
            &[
                Val::str(team_id),
                Val::str(user_id),
                Val::opt_str(role.clone()),
            ],
        )
        .await?;
    }
    if lost.is_empty() {
        return Ok(Vec::new());
    }
    revoke_keys(tx, user_id, Some(&lost)).await
}

/// Revoke a user's non-revoked keys — every one of them (deprovision), or
/// only those in `teams` (membership loss). Each revoke queues its
/// `key.revoke` notify inside the transaction, so peers hear it exactly when
/// the revoke commits.
async fn revoke_keys(
    tx: &mut Tx,
    user_id: &str,
    teams: Option<&[String]>,
) -> Result<Vec<RevokedKey>, sqlx::Error> {
    // Before the listing: a key minted or rotated by a transaction still open
    // would be missing from it and outlive the membership.
    einfachllm_core::oauth::lock_user_credentials(tx, user_id).await?;
    let mut sql = "SELECT id, team_id, hashed_key, COALESCE(lineage_id, id) AS lineage_id \
         FROM api_keys WHERE user_id = ? AND revoked = ?"
        .to_owned();
    let mut params = vec![Val::str(user_id), Val::Bool(false)];
    if let Some(teams) = teams {
        // An empty team list matches nothing, which is what `IN ()` means.
        sql.push_str(" AND team_id IN (");
        sql.push_str(&vec!["?"; teams.len()].join(", "));
        sql.push(')');
        params.extend(teams.iter().map(Val::str));
    }
    let revoked: Vec<RevokedKey> = tx
        .fetch_all(&sql, &params)
        .await?
        .iter()
        .map(|row| RevokedKey {
            id: row.string_("id"),
            team_id: row.string_("team_id"),
            hashed_key: row.string_("hashed_key"),
            lineage_id: row.string_("lineage_id"),
        })
        .collect();
    // Lock every affected lineage before mutating or checking it (see
    // `revoke_key`): concurrent revokes and transcript stores serialize.
    let lineages: Vec<(&str, &str)> = revoked
        .iter()
        .map(|key| (key.team_id.as_str(), key.lineage_id.as_str()))
        .collect();
    einfachllm_core::response_state::lock_lineages(tx, &lineages).await?;
    for key in &revoked {
        tx.execute(
            "UPDATE api_keys SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str(&key.id)],
        )
        .await?;
        events::notify(tx, events::KEY_REVOKE, Some(&key.hashed_key)).await?;
    }
    // Gateway-held Responses transcripts go once a lineage has no live key
    // left; rotation keeps the new key live, so its conversation survives.
    for key in &revoked {
        einfachllm_core::response_state::purge_key_if_lineage_dead(
            tx,
            &key.team_id,
            &key.lineage_id,
        )
        .await?;
    }
    // The user's OAuth grants in the same teams go with the keys: a
    // membership restored later must not revive them.
    einfachllm_core::oauth::revoke_for_identity(tx, Some(user_id), teams).await?;
    Ok(revoked)
}

/// Revoke every non-revoked key of
/// `user_id` (SCIM deprovision). One owner with the membership-loss path
/// above: the same rows, the same transactional notifies.
pub(crate) async fn revoke_all_keys(
    tx: &mut Tx,
    user_id: &str,
) -> Result<Vec<RevokedKey>, sqlx::Error> {
    revoke_keys(tx, user_id, None).await
}

/// Revoke `user_id`'s non-revoked keys in one team (SCIM group removal). Same
/// rows and notifies as the membership-loss path.
pub(crate) async fn revoke_team_keys(
    tx: &mut Tx,
    user_id: &str,
    team_id: &str,
) -> Result<Vec<RevokedKey>, sqlx::Error> {
    revoke_keys(tx, user_id, Some(&[team_id.to_owned()])).await
}

/// `?cascade=true`: `true`/`false` and the usual spellings (`1`/`0`,
/// `yes`/`no`, `on`/`off`, `y`/`n`, `t`/`f`), case-insensitive.
#[derive(Deserialize, Default)]
pub struct Cascade {
    #[serde(default)]
    pub cascade: Option<String>,
}

impl Cascade {
    /// `None` = anything else, rejected with a 422.
    fn value(&self) -> Option<bool> {
        match self.cascade.as_deref() {
            None => Some(false),
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" | "y" | "t" => Some(true),
                "false" | "0" | "no" | "off" | "n" | "f" => Some(false),
                _ => None,
            },
        }
    }
}

// --------------------------------------------------------------------------- //
// organizations (tenancy:write)
// --------------------------------------------------------------------------- //

/// A tenancy id: `^[a-z0-9][a-z0-9-]*$`, 1..=64 characters.
pub(crate) fn valid_entity_id(id: &str) -> bool {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    id.chars().count() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgCreate {
    id: String,
    name: String,
    /// The regions open to this org's callers; absent or `null` follows the
    /// deployment default (`settings.open_regions`).
    #[serde(default)]
    allowed_regions: Option<Vec<String>>,
    /// The org's rate-policy attachment (the outermost tenant ceiling).
    #[serde(default)]
    limit_policy: Option<String>,
    /// The org's money windows, a `budget` policy reference.
    #[serde(default)]
    budget_policy: Option<String>,
}

/// An org's own region list as its `allowed_regions` column, or the 422 for
/// the first entry that is no openable region.
fn region_column(ctx: &WriteCtx, names: &[String]) -> Result<String, Response> {
    einfachllm_core::region::column_value(names).map_err(|bad| {
        ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "allowed_regions: {} is not a region an organization can open (one of {})",
                quote(&bad),
                einfachllm_core::region::OPENABLE.join(", ")
            ),
        )
    })
}

/// Read the active published `governance.open_regions` directly from the
/// metadata store inside the caller's transaction so multi-replica org region
/// merges never inherit stale in-memory defaults. Returns `Ok(None)` only
/// when the metadata store has not been initialized yet.
async fn published_open_regions(
    tx: &mut dbx::Tx,
) -> Result<Option<einfachllm_core::region::RegionSet>, sqlx::Error> {
    let row = tx
        .fetch_optional(
            "SELECT ms.attributes \
             FROM metadata_state st \
             LEFT JOIN metadata_sections ms \
               ON ms.version = st.active_version AND ms.name = 'governance' \
             WHERE st.id = 1",
            &[],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let default_set =
        einfachllm_core::region::RegionSet::parse(einfachllm_core::region::DEFAULT_OPEN)
            .unwrap_or(einfachllm_core::region::RegionSet::EMPTY);
    let Some(raw) = row.opt_string("attributes") else {
        return Ok(Some(default_set));
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(None);
    };
    let has_ref = doc
        .get("open_regions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains("${")))
        });
    let parsed = if has_ref {
        tokio::task::spawn_blocking(move || {
            einfachllm_core::config::loader::parse_published_open_regions(&doc)
        })
        .await
        .ok()
        .flatten()
    } else {
        einfachllm_core::config::loader::parse_published_open_regions(&doc)
    };
    Ok(parsed)
}

/// `POST /admin/api/orgs`.
pub async fn create_org(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    // The inline money column is retired: say where the ceiling went rather
    // than storing a number nothing reads.
    if let Some(resp) = crate::admin_write::removed_budget_field(&ctx, REMOVED_ORG_BUDGETS) {
        return resp;
    }
    if let Some(resp) = crate::admin_write::removed_region_field(&ctx) {
        return resp;
    }
    let Ok(body) = ctx.parse::<OrgCreate>() else {
        return invalid_body(&ctx);
    };
    if !valid_entity_id(&body.id) || body.name.is_empty() {
        return invalid_body(&ctx);
    }
    let allowed_regions = match body
        .allowed_regions
        .as_deref()
        .map(|names| region_column(&ctx, names))
        .transpose()
    {
        Ok(column) => column,
        Err(resp) => return resp,
    };
    // The org ceilings are deployment-wide, so naming one needs global
    // `policies:write`-grade reach: a team admin must not be able to loosen
    // (or tighten) the org their team sits in. Same rule as the org
    // tool-access ceiling.
    for (field, named) in [
        ("limit_policy", body.limit_policy.is_some()),
        ("budget_policy", body.budget_policy.is_some()),
    ] {
        if named && !ctx.principal.reach(Permission::PoliciesWrite).everything {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                &format!("{field} on an org requires global policies:write"),
            );
        }
    }
    let config = state.current_config();
    if let Err(detail) = validate_limit_policy(&config, body.limit_policy.as_deref())
        .and_then(|()| validate_budget_policy(&config, body.budget_policy.as_deref(), "org"))
    {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(&body.id)],
        )
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!("organization {} exists", quote(&body.id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if tx
        .execute(
            "INSERT INTO organizations (id, name, allow_non_eu, allowed_regions, spend, \
             limit_policy, budget_policy) VALUES (?, ?, ?, ?, 0.0, ?, ?)",
            &[
                Val::str(&body.id),
                Val::str(&body.name),
                // Retired column, kept NOT NULL; `allowed_regions` is read.
                Val::Bool(false),
                Val::opt_str(allowed_regions),
                Val::opt_str(body.limit_policy.clone()),
                Val::opt_str(body.budget_policy.clone()),
            ],
        )
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let Err(resp) = finish(&state, &ctx, tx, "org.create", &body.id, None, &[], &[]).await {
        return resp;
    }
    ctx.created(serde_json::json!({"id": body.id}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgPatch {
    #[serde(default)]
    name: Option<String>,
    /// A list gives the org its own regions; `clear_allowed_regions` makes
    /// it follow the deployment default again; `add_allowed_regions`
    /// atomically merges regions into the org's current ceiling.
    #[serde(default)]
    allowed_regions: Option<Vec<String>>,
    #[serde(default)]
    clear_allowed_regions: bool,
    #[serde(default)]
    add_allowed_regions: Option<Vec<String>>,
    /// A named policy attaches it; `clear_limit_policy` removes it. Naming
    /// needs global `policies:write`, like the org tool-access ceiling.
    #[serde(default)]
    limit_policy: Option<String>,
    #[serde(default)]
    clear_limit_policy: bool,
    /// The org's money windows, under the same rule.
    #[serde(default)]
    budget_policy: Option<String>,
    #[serde(default)]
    clear_budget_policy: bool,
}

/// `PATCH /admin/api/orgs/{org_id}`.
pub async fn patch_org(
    State(state): State<Arc<AppState>>,
    Path(org_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = crate::admin_write::removed_budget_field(&ctx, REMOVED_ORG_BUDGETS) {
        return resp;
    }
    if let Some(resp) = crate::admin_write::removed_region_field(&ctx) {
        return resp;
    }
    let Ok(body) = ctx.parse::<OrgPatch>() else {
        return invalid_body(&ctx);
    };
    let region_ops = usize::from(body.allowed_regions.is_some())
        + usize::from(body.clear_allowed_regions)
        + usize::from(body.add_allowed_regions.is_some());
    if body.name.as_deref().is_some_and(str::is_empty)
        || region_ops > 1
        || (body.limit_policy.is_some() && body.clear_limit_policy)
        || (body.budget_policy.is_some() && body.clear_budget_policy)
    {
        return invalid_body(&ctx);
    }
    // Clearing loosens the org exactly as much as naming a looser policy
    // would, so both directions need the same global grant.
    for (field, touched) in [
        (
            "limit_policy",
            body.limit_policy.is_some() || body.clear_limit_policy,
        ),
        (
            "budget_policy",
            body.budget_policy.is_some() || body.clear_budget_policy,
        ),
    ] {
        if touched && !ctx.principal.reach(Permission::PoliciesWrite).everything {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                &format!("{field} on an org requires global policies:write"),
            );
        }
    }
    let allowed_regions = match body
        .allowed_regions
        .as_deref()
        .map(|names| region_column(&ctx, names))
        .transpose()
    {
        Ok(column) => column,
        Err(resp) => return resp,
    };
    let add_regions = match body.add_allowed_regions.as_deref() {
        Some(names) => {
            if let Err(resp) = region_column(&ctx, names) {
                return resp;
            }
            Some(
                einfachllm_core::region::RegionSet::parse(names)
                    .unwrap_or(einfachllm_core::region::RegionSet::EMPTY),
            )
        }
        None => None,
    };
    let config = state.current_config();
    if let Err(detail) = validate_limit_policy(&config, body.limit_policy.as_deref())
        .and_then(|()| validate_budget_policy(&config, body.budget_policy.as_deref(), "org"))
    {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let lock = if add_regions.is_some() && tx.is_postgres() {
        " FOR UPDATE"
    } else {
        ""
    };
    let select_sql = format!("SELECT allowed_regions FROM organizations WHERE id = ?{lock}");
    let current_regions_col = match tx.fetch_optional(&select_sql, &[Val::str(&org_id)]).await {
        Ok(Some(row)) => row.opt_string("allowed_regions"),
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("organization {} not found", quote(&org_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let mut sets: Vec<&str> = Vec::new();
    let mut params: Vec<Val> = Vec::new();
    if let Some(name) = &body.name {
        sets.push("name = ?");
        params.push(Val::str(name));
    }
    if body.clear_allowed_regions {
        sets.push("allowed_regions = ?");
        params.push(Val::OptStr(None));
    } else if let Some(column) = allowed_regions {
        sets.push("allowed_regions = ?");
        params.push(Val::opt_str(Some(column)));
    } else if let Some(added) = add_regions {
        let defaults = if current_regions_col.is_none() {
            match published_open_regions(&mut tx).await {
                Ok(Some(set)) => set,
                Ok(None) => state.current_config().open_region_set(),
                Err(_) => {
                    tx.rollback().await;
                    return ctx.db_error();
                }
            }
        } else {
            einfachllm_core::region::RegionSet::EMPTY
        };
        let current =
            einfachllm_core::region::RegionCeiling::from_column(current_regions_col.as_deref())
                .effective(defaults);
        let merged = current.union(added);
        let column = serde_json::json!(merged.names()).to_string();
        sets.push("allowed_regions = ?");
        params.push(Val::opt_str(Some(column)));
    }
    // Sentinel-free: the explicit flag clears, a value sets, neither leaves it.
    if body.clear_budget_policy {
        sets.push("budget_policy = ?");
        params.push(Val::OptStr(None));
    } else if let Some(policy) = body.budget_policy.clone() {
        sets.push("budget_policy = ?");
        params.push(Val::opt_str(Some(policy)));
    }
    if body.clear_limit_policy {
        sets.push("limit_policy = ?");
        params.push(Val::OptStr(None));
    } else if let Some(policy) = body.limit_policy.clone() {
        sets.push("limit_policy = ?");
        params.push(Val::opt_str(Some(policy)));
    }
    if !sets.is_empty() {
        params.push(Val::str(&org_id));
        let sql = format!("UPDATE organizations SET {} WHERE id = ?", sets.join(", "));
        if tx.execute(&sql, &params).await.is_err() {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = finish(&state, &ctx, tx, "org.update", &org_id, None, &[], &[]).await {
        return resp;
    }
    ctx.json(serde_json::json!({"id": org_id}))
}

/// `DELETE /admin/api/orgs/{org_id}` — never a cascade: deleting a whole
/// organization's teams and people in one call is a mistake amplifier.
pub async fn delete_org(
    State(state): State<Arc<AppState>>,
    Path(org_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(&org_id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("organization {} not found", quote(&org_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let teams = match count(&mut tx, "teams", &org_id).await {
        Ok(n) => n,
        Err(()) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let users = match count(&mut tx, "users", &org_id).await {
        Ok(n) => n,
        Err(()) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if teams > 0 || users > 0 {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!(
                "organization {} still has {teams} team(s) and {users} user(s); \
                 delete or move them first",
                quote(&org_id)
            ),
        );
    }
    if einfachllm_core::metering::drain_scope_spend_deltas(&mut tx, "org", &org_id)
        .await
        .is_err()
        || tx
            .execute(
                "DELETE FROM organizations WHERE id = ?",
                &[Val::str(&org_id)],
            )
            .await
            .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let Err(resp) = finish(&state, &ctx, tx, "org.delete", &org_id, None, &[], &[]).await {
        return resp;
    }
    ctx.json(serde_json::json!({"id": org_id}))
}

async fn count(tx: &mut Tx, table: &str, org_id: &str) -> Result<i64, ()> {
    // `table` is one of two literals from this module, never client input.
    let sql = format!("SELECT COUNT(*) AS n FROM {table} WHERE org_id = ?");
    let row = tx
        .fetch_optional(&sql, &[Val::str(org_id)])
        .await
        .map_err(|_| ())?;
    Ok(row.map(|row| row.opt_i64("n").unwrap_or(0)).unwrap_or(0))
}

// --------------------------------------------------------------------------- //
// teams (tenancy:write)
// --------------------------------------------------------------------------- //

/// An SSO group → team mapping as the team API carries it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SsoGroupInput {
    group: String,
    #[serde(default)]
    role: Option<String>,
}

/// Validate a team's mapping list and normalize it. The group name is the
/// IdP's, so it is only trimmed and length-bounded; the role is a per-team
/// grant and goes through the same check as a membership role.
fn validate_sso_groups(
    config: &DpConfig,
    groups: &[SsoGroupInput],
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(groups.len());
    for entry in groups {
        let group = entry.group.trim();
        if group.is_empty() || group.chars().count() > 256 {
            return Err(format!(
                "sso group {:?} must be 1 to 256 characters",
                entry.group
            ));
        }
        if !seen.insert(group.to_owned()) {
            return Err(format!("sso group {} is listed twice", quote(group)));
        }
        if let Some(role) = entry.role.as_deref() {
            validate_assignable_role(config, role, true)?;
        }
        out.push((group.to_owned(), entry.role.clone()));
    }
    Ok(out)
}

/// The first group already mapped to a *different* team, as
/// (group, team). `team_id` is the team being written.
async fn sso_group_conflict(
    tx: &mut Tx,
    team_id: &str,
    groups: &[(String, Option<String>)],
) -> Result<Option<(String, String)>, ()> {
    if groups.is_empty() {
        return Ok(None);
    }
    let marks = vec!["?"; groups.len()].join(", ");
    let mut params: Vec<Val> = groups.iter().map(|(group, _)| Val::str(group)).collect();
    params.push(Val::str(team_id));
    let rows = tx
        .fetch_all(
            &format!(
                "SELECT group_name, team_id FROM team_sso_groups \
                 WHERE group_name IN ({marks}) AND team_id <> ? ORDER BY group_name"
            ),
            &params,
        )
        .await
        .map_err(|_| ())?;
    Ok(rows
        .first()
        .map(|row| (row.string_("group_name"), row.string_("team_id"))))
}

/// Replace one team's mapping rows. The caller has already validated them.
async fn replace_sso_groups(
    tx: &mut Tx,
    team_id: &str,
    groups: &[(String, Option<String>)],
) -> Result<(), ()> {
    tx.execute(
        "DELETE FROM team_sso_groups WHERE team_id = ?",
        &[Val::str(team_id)],
    )
    .await
    .map_err(|_| ())?;
    for (group, role) in groups {
        tx.execute(
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES (?, ?, ?)",
            &[
                Val::str(team_id),
                Val::str(group),
                Val::opt_str(role.clone()),
            ],
        )
        .await
        .map_err(|_| ())?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamCreate {
    id: String,
    org: String,
    name: String,
    #[serde(default)]
    limit_policy: Option<String>,
    #[serde(default)]
    guardrail_policy: Option<String>,
    #[serde(default)]
    allowed_models: Vec<String>,
    /// The team's own money windows, a `budget` policy reference.
    #[serde(default)]
    budget_policy: Option<String>,
    /// Every member's windows (D11: one member policy per team).
    #[serde(default)]
    member_budget_policy: Option<String>,
    #[serde(default)]
    member_limit_policy: Option<String>,
    #[serde(default)]
    use_case: Option<String>,
    #[serde(default)]
    risk_class: Option<String>,
    #[serde(default)]
    annex_iii: bool,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    contact: Option<String>,
    #[serde(default)]
    audit_content: bool,
    /// The team's consent to export captured content to Langfuse. Team-only:
    /// there is deliberately no key-level counterpart.
    #[serde(default)]
    allow_content_export_langfuse: bool,
    #[serde(default)]
    sso_groups: Vec<SsoGroupInput>,
}

/// `POST /admin/api/teams`.
pub async fn create_team(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = crate::admin_write::removed_budget_field(&ctx, REMOVED_TEAM_BUDGETS) {
        return resp;
    }
    if let Some(resp) = removed_limit_field(&ctx, REMOVED_TEAM_LIMITS) {
        return resp;
    }
    let Ok(body) = ctx.parse::<TeamCreate>() else {
        return invalid_body(&ctx);
    };
    if !valid_entity_id(&body.id) || body.name.is_empty() {
        return invalid_body(&ctx);
    }
    // Policy attachments on a team are platform-policy decisions: naming one
    // (including the `unlimited` opt-out) requires global `policies:write`,
    // like tool/cache policies and the org's rate/budget attachments.
    for (field, named) in [
        ("limit_policy", body.limit_policy.is_some()),
        ("member_limit_policy", body.member_limit_policy.is_some()),
        ("guardrail_policy", body.guardrail_policy.is_some()),
        ("budget_policy", body.budget_policy.is_some()),
        ("member_budget_policy", body.member_budget_policy.is_some()),
    ] {
        if named && !ctx.principal.reach(Permission::PoliciesWrite).everything {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                &format!("{field} on a team requires global policies:write"),
            );
        }
    }
    let config = state.current_config();
    if let Err(detail) = validate_team_fields(
        &config,
        body.limit_policy.as_deref(),
        body.member_limit_policy.as_deref(),
        body.budget_policy.as_deref(),
        body.member_budget_policy.as_deref(),
        body.guardrail_policy.as_deref(),
        &body.allowed_models,
        body.risk_class.as_deref(),
    ) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let sso_groups = match validate_sso_groups(&config, &body.sso_groups) {
        Ok(groups) => groups,
        Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    if let Some(resp) = require_sso_groups_grantable(&ctx, &config, &body.id, &sso_groups) {
        return resp;
    }

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists("SELECT id FROM teams WHERE id = ?", &[Val::str(&body.id)])
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!("team {} exists", quote(&body.id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(&body.org)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!("unknown organization {}", quote(&body.org)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let json = tx.json_placeholder();
    let sql = format!(
        "INSERT INTO teams (id, org_id, name, spend, use_case, risk_class, \
         annex_iii, owner, contact, audit_content, allow_content_export_langfuse, \
         allowed_models, limit_policy, guardrail_policy, budget_policy, \
         member_budget_policy, member_limit_policy) \
         VALUES (?, ?, ?, 0.0, ?, ?, ?, ?, ?, ?, ?, {json}, ?, ?, ?, ?, ?)"
    );
    let params = vec![
        Val::str(&body.id),
        Val::str(&body.org),
        Val::str(&body.name),
        Val::opt_str(body.use_case.clone()),
        Val::opt_str(body.risk_class.clone()),
        Val::Bool(body.annex_iii),
        Val::opt_str(body.owner.clone()),
        Val::opt_str(body.contact.clone()),
        Val::Bool(body.audit_content),
        Val::Bool(body.allow_content_export_langfuse),
        Val::str(dbx::json_list(&body.allowed_models)),
        Val::opt_str(body.limit_policy.clone()),
        Val::opt_str(body.guardrail_policy.clone()),
        Val::opt_str(body.budget_policy.clone()),
        Val::opt_str(body.member_budget_policy.clone()),
        Val::opt_str(body.member_limit_policy.clone()),
    ];
    if tx.execute(&sql, &params).await.is_err() {
        tx.rollback().await;
        return ctx.db_error();
    }
    match sso_group_conflict(&mut tx, &body.id, &sso_groups).await {
        Ok(None) => {}
        Ok(Some((group, team))) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "sso group {} already maps to team {}",
                    quote(&group),
                    quote(&team)
                ),
            );
        }
        Err(()) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if replace_sso_groups(&mut tx, &body.id, &sso_groups)
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "team.create",
        &body.id,
        Some(&body.id),
        &[],
        &[],
    )
    .await
    {
        return resp;
    }
    ctx.created(serde_json::json!({"id": body.id}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamPatch {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    limit_policy: Option<String>,
    #[serde(default)]
    guardrail_policy: Option<String>,
    #[serde(default)]
    allowed_models: Option<Vec<String>>,
    #[serde(default)]
    budget_policy: Option<String>,
    #[serde(default)]
    member_budget_policy: Option<String>,
    #[serde(default)]
    member_limit_policy: Option<String>,
    #[serde(default)]
    use_case: Option<String>,
    #[serde(default)]
    risk_class: Option<String>,
    #[serde(default)]
    annex_iii: Option<bool>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    contact: Option<String>,
    #[serde(default)]
    audit_content: Option<bool>,
    #[serde(default)]
    allow_content_export_langfuse: Option<bool>,
    /// Full replacement of the team's SSO group mappings; absent = unchanged.
    #[serde(default)]
    sso_groups: Option<Vec<SsoGroupInput>>,
    #[serde(default)]
    clear: Vec<String>,
}

/// `PATCH /admin/api/teams/{team_id}` — only provided fields change; the
/// explicit `clear` list nulls optional fields out (a JSON null is
/// indistinguishable from absent here).
pub async fn patch_team(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = crate::admin_write::removed_budget_field(&ctx, REMOVED_TEAM_BUDGETS) {
        return resp;
    }
    if let Some(resp) = removed_limit_field(&ctx, REMOVED_TEAM_LIMITS) {
        return resp;
    }
    let Ok(body) = ctx.parse::<TeamPatch>() else {
        return invalid_body(&ctx);
    };
    if body.name.as_deref().is_some_and(str::is_empty) {
        return invalid_body(&ctx);
    }
    let unknown: Vec<String> = {
        let mut unknown: Vec<String> = body
            .clear
            .iter()
            .filter(|field| !TEAM_CLEARABLE.contains(&field.as_str()))
            .cloned()
            .collect();
        unknown.sort();
        unknown.dedup();
        unknown
    };
    if !unknown.is_empty() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("not clearable: {}", unknown.join(", ")),
        );
    }
    // Setting *or clearing* a team policy field changes what the team
    // enforces, so both directions need global `policies:write`.
    for (field, touched) in [
        (
            "limit_policy",
            body.limit_policy.is_some() || body.clear.iter().any(|f| f == "limit_policy"),
        ),
        (
            "member_limit_policy",
            body.member_limit_policy.is_some()
                || body.clear.iter().any(|f| f == "member_limit_policy"),
        ),
        (
            "guardrail_policy",
            body.guardrail_policy.is_some() || body.clear.iter().any(|f| f == "guardrail_policy"),
        ),
        (
            "budget_policy",
            body.budget_policy.is_some() || body.clear.iter().any(|f| f == "budget_policy"),
        ),
        (
            "member_budget_policy",
            body.member_budget_policy.is_some()
                || body.clear.iter().any(|f| f == "member_budget_policy"),
        ),
    ] {
        if touched && !ctx.principal.reach(Permission::PoliciesWrite).everything {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                &format!("{field} on a team requires global policies:write"),
            );
        }
    }

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let row = match tx
        .fetch_optional(
            "SELECT limit_policy, guardrail_policy, member_limit_policy, budget_policy, \
             member_budget_policy, risk_class, CAST(allowed_models AS TEXT) AS allowed_models \
             FROM teams WHERE id = ?",
            &[Val::str(&team_id)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("team {} not found", quote(&team_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };

    // The gateway mutates the ORM object and validates the merged result, so
    // the check sees the row as it will be, not just the fields that moved.
    let cleared = |field: &str| body.clear.iter().any(|f| f == field);
    let merged = |field: &str, patched: Option<&str>| -> Option<String> {
        if cleared(field) && patched.is_none() {
            return None;
        }
        patched.map(str::to_owned).or_else(|| {
            if cleared(field) {
                None
            } else {
                row.opt_string(field)
            }
        })
    };
    let limit_policy = merged("limit_policy", body.limit_policy.as_deref());
    let guardrail_policy = merged("guardrail_policy", body.guardrail_policy.as_deref());
    let member_limit_policy = merged("member_limit_policy", body.member_limit_policy.as_deref());
    let budget_policy = merged("budget_policy", body.budget_policy.as_deref());
    let member_budget_policy = merged("member_budget_policy", body.member_budget_policy.as_deref());
    let risk_class = merged("risk_class", body.risk_class.as_deref());
    let allowed_models = body
        .allowed_models
        .clone()
        .unwrap_or_else(|| dbx::parse_json_list(row.opt_string("allowed_models")));
    if let Err(detail) = validate_team_fields(
        &state.current_config(),
        limit_policy.as_deref(),
        member_limit_policy.as_deref(),
        budget_policy.as_deref(),
        member_budget_policy.as_deref(),
        guardrail_policy.as_deref(),
        &allowed_models,
        risk_class.as_deref(),
    ) {
        tx.rollback().await;
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }

    let json = tx.json_placeholder();
    let mut sets: Vec<String> = Vec::new();
    let mut params: Vec<Val> = Vec::new();
    // `clear` first, then the provided values — the gateway's order, so a
    // field named in both ends up with the value, not the null.
    for field in &body.clear {
        sets.push(format!("{field} = ?"));
        params.push(cleared_value(field));
    }
    let mut set_str = |column: &str, value: Option<&String>| {
        if let Some(value) = value {
            sets.push(format!("{column} = ?"));
            params.push(Val::str(value));
        }
    };
    set_str("name", body.name.as_ref());
    set_str("limit_policy", body.limit_policy.as_ref());
    set_str("guardrail_policy", body.guardrail_policy.as_ref());
    set_str("budget_policy", body.budget_policy.as_ref());
    set_str("member_budget_policy", body.member_budget_policy.as_ref());
    set_str("member_limit_policy", body.member_limit_policy.as_ref());
    set_str("use_case", body.use_case.as_ref());
    set_str("risk_class", body.risk_class.as_ref());
    set_str("owner", body.owner.as_ref());
    set_str("contact", body.contact.as_ref());
    for (column, value) in [
        ("annex_iii", body.annex_iii),
        ("audit_content", body.audit_content),
        (
            "allow_content_export_langfuse",
            body.allow_content_export_langfuse,
        ),
    ] {
        if let Some(value) = value {
            sets.push(format!("{column} = ?"));
            params.push(Val::Bool(value));
        }
    }
    if let Some(models) = &body.allowed_models {
        sets.push(format!("allowed_models = {json}"));
        params.push(Val::str(dbx::json_list(models)));
    }
    if !sets.is_empty() {
        params.push(Val::str(&team_id));
        let sql = format!("UPDATE teams SET {} WHERE id = ?", sets.join(", "));
        if tx.execute(&sql, &params).await.is_err() {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Some(groups) = &body.sso_groups {
        let config = state.current_config();
        let groups = match validate_sso_groups(&config, groups) {
            Ok(groups) => groups,
            Err(detail) => {
                tx.rollback().await;
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
        };
        if let Some(resp) = require_sso_groups_grantable(&ctx, &config, &team_id, &groups) {
            tx.rollback().await;
            return resp;
        }
        match sso_group_conflict(&mut tx, &team_id, &groups).await {
            Ok(None) => {}
            Ok(Some((group, team))) => {
                tx.rollback().await;
                return ctx.detail(
                    StatusCode::CONFLICT,
                    &format!(
                        "sso group {} already maps to team {}",
                        quote(&group),
                        quote(&team)
                    ),
                );
            }
            Err(()) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
        if replace_sso_groups(&mut tx, &team_id, &groups)
            .await
            .is_err()
        {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "team.update",
        &team_id,
        Some(&team_id),
        &[],
        &[],
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({"id": team_id}))
}

/// `POST /admin/api/teams/{team_id}/suspend`.
pub async fn suspend_team(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    req: Request,
) -> Response {
    set_suspended(&state, req, StopScope::Team, &team_id, true).await
}

/// `POST /admin/api/teams/{team_id}/resume`.
pub async fn resume_team(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    req: Request,
) -> Response {
    set_suspended(&state, req, StopScope::Team, &team_id, false).await
}

/// `POST /admin/api/orgs/{org_id}/suspend`.
pub async fn suspend_org(
    State(state): State<Arc<AppState>>,
    Path(org_id): Path<String>,
    req: Request,
) -> Response {
    set_suspended(&state, req, StopScope::Org, &org_id, true).await
}

/// `POST /admin/api/orgs/{org_id}/resume`.
pub async fn resume_org(
    State(state): State<Arc<AppState>>,
    Path(org_id): Path<String>,
    req: Request,
) -> Response {
    set_suspended(&state, req, StopScope::Org, &org_id, false).await
}

#[derive(Clone, Copy)]
enum StopScope {
    Team,
    Org,
}

/// The emergency stop, on or off. It is read where a credential is
/// authenticated, so it covers every kind of one, and [`finish`] drops the
/// cached principals on every pod with the commit. Sessions of the admin UI
/// are not credentials of a team and keep working. Both directions need a
/// grant over everything: a team must not lift a stop put on it.
async fn set_suspended(
    state: &Arc<AppState>,
    req: Request,
    scope: StopScope,
    id: &str,
    suspended: bool,
) -> Response {
    let ctx = match open(state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::TenancyWrite).everything {
        return ctx.detail(
            StatusCode::FORBIDDEN,
            "suspend/resume requires global tenancy:write",
        );
    }
    let (table, noun, action, team_id) = match (scope, suspended) {
        (StopScope::Team, true) => ("teams", "team", "team.suspend", Some(id)),
        (StopScope::Team, false) => ("teams", "team", "team.resume", Some(id)),
        (StopScope::Org, true) => ("organizations", "organization", "org.suspend", None),
        (StopScope::Org, false) => ("organizations", "organization", "org.resume", None),
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let updated = tx
        .execute(
            &format!("UPDATE {table} SET suspended = ? WHERE id = ?"),
            &[Val::Bool(suspended), Val::str(id)],
        )
        .await;
    match updated {
        Ok(0) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("{noun} {} not found", quote(id)),
            );
        }
        Ok(_) => {}
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = finish(state, &ctx, tx, action, id, team_id, &[], &[]).await {
        return resp;
    }
    ctx.json(serde_json::json!({"id": id, "suspended": suspended}))
}

/// `DELETE /admin/api/teams/{team_id}` — usage and audit rows keep the team
/// id (no FK there, by design): the billing record outlives the org chart, so
/// a tombstone carries what the id meant.
pub async fn delete_team(
    State(state): State<Arc<AppState>>,
    Path(team_id): Path<String>,
    Query(query): Query<Cascade>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(cascade) = query.value() else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let team = match tx
        .fetch_optional(
            "SELECT id, org_id, name, spend FROM teams WHERE id = ?",
            &[Val::str(&team_id)],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("team {} not found", quote(&team_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    // Exclusive team lock: a transcript store in flight for this team (it
    // holds the shared form) commits before the purge below, and every later
    // store sees the team gone and writes nothing.
    if einfachllm_core::response_state::lock_team(&mut tx, &team_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    let live: Vec<RevokedKey> = match tx
        .fetch_all(
            "SELECT id, team_id, hashed_key, COALESCE(lineage_id, id) AS lineage_id \
             FROM api_keys WHERE team_id = ? AND revoked = ?",
            &[Val::str(&team_id), Val::Bool(false)],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|row| RevokedKey {
                id: row.string_("id"),
                team_id: row.string_("team_id"),
                hashed_key: row.string_("hashed_key"),
                lineage_id: row.string_("lineage_id"),
            })
            .collect(),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if !live.is_empty() && !cascade {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!(
                "team {} has {} unrevoked key(s); revoke them or pass ?cascade=true",
                quote(&team_id),
                live.len()
            ),
        );
    }
    // Acquire the fold lock and drain pending deltas *before* locking
    // `api_keys` rows in the cascade loop so our lock order
    // (`SPEND_FOLD_LOCK_KEY` -> `api_keys` -> `teams`) matches
    // `fold_spend_deltas` and cannot deadlock with it.
    let pending_spend = match einfachllm_core::metering::drain_scope_spend_deltas(
        &mut tx, "team", &team_id,
    )
    .await
    {
        Ok(delta) => delta,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    // Re-read base spend after acquiring the fold lock so any fold that
    // committed just before `drain_scope_spend_deltas` is included.
    let base_spend = match tx
        .fetch_optional(
            "SELECT spend FROM teams WHERE id = ?",
            &[Val::str(&team_id)],
        )
        .await
    {
        Ok(Some(row)) => row.opt_f64("spend").unwrap_or(0.0),
        Ok(None) => team.opt_f64("spend").unwrap_or(0.0),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    for key in &live {
        let revoked = tx
            .execute(
                "UPDATE api_keys SET revoked = ? WHERE id = ?",
                &[Val::Bool(true), Val::str(&key.id)],
            )
            .await
            .is_ok()
            && events::notify(&mut tx, events::KEY_REVOKE, Some(&key.hashed_key))
                .await
                .is_ok();
        if !revoked {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    let member_ids: Vec<String> = match tx
        .fetch_all(
            "SELECT user_id FROM team_membership WHERE team_id = ?",
            &[Val::str(&team_id)],
        )
        .await
    {
        Ok(rows) => rows.iter().map(|row| row.string_("user_id")).collect(),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let ts = tx.ts_placeholder();
    let tombstone = format!(
        "INSERT INTO deleted_entities (kind, entity_id, name, team_id, org_id, user_id, \
         prefix, lineage_id, spend, deleted_by, deleted_at) \
         VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, {ts})"
    );
    let params = vec![
        Val::str("team"),
        Val::str(&team_id),
        Val::str(team.string_("name")),
        // A team tombstone is scoped to itself.
        Val::str(&team_id),
        Val::str(team.string_("org_id")),
        Val::F64(base_spend + pending_spend),
        Val::str(ctx.principal.actor()),
        tx.ts_value(Utc::now()),
    ];
    let deleted = tx.execute(&tombstone, &params).await.is_ok()
        && tx
            .execute(
                "DELETE FROM team_membership WHERE team_id = ?",
                &[Val::str(&team_id)],
            )
            .await
            .is_ok()
        && tx
            .execute(
                "DELETE FROM team_sso_groups WHERE team_id = ?",
                &[Val::str(&team_id)],
            )
            .await
            .is_ok()
        // An operator token limited to the team loses it.
        && crate::admin_write::drop_team_from_operator_tokens(&mut tx, &team_id)
            .await
            .is_ok()
        // OAuth grants bound to the team end with it (a team id is reusable).
        && einfachllm_core::oauth::revoke_for_identity(
            &mut tx,
            None,
            Some(std::slice::from_ref(&team_id)),
        )
        .await
        .is_ok()
        // Stored answers go with the team: a team id can be reused, and a
        // new team of that id must never be served the old team's answers.
        && einfachllm_core::response_cache::purge_team(&mut tx, &team_id)
            .await
            .is_ok()
        // Gateway-held Responses transcripts go with the team too: a reused
        // team id must never expose another team's conversation state.
        && einfachllm_core::response_state::purge_team(&mut tx, &team_id)
            .await
            .is_ok()
        && einfachllm_core::response_owner::retire_team(&mut tx, &team_id)
            .await
            .is_ok()
        && tx
            .execute("DELETE FROM teams WHERE id = ?", &[Val::str(&team_id)])
            .await
            .is_ok();
    if !deleted {
        tx.rollback().await;
        return ctx.db_error();
    }
    let revoked_keys = live.len();
    if let Err(resp) = finish_purging(
        &state,
        &ctx,
        tx,
        "team.delete",
        &team_id,
        Some(&team_id),
        &live,
        &member_ids,
        Some(einfachllm_core::response_cache::L1Purge::Team(
            team_id.clone(),
        )),
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({"id": team_id, "revoked_keys": revoked_keys}))
}

// --------------------------------------------------------------------------- //
// users (tenancy:write for lifecycle)
// --------------------------------------------------------------------------- //

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserCreate {
    id: String,
    org: String,
    #[serde(rename = "type")]
    user_type: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    email: Option<String>,
    /// team → per-team role (`null` = the base role applies), in request
    /// order: a body with several unknown teams reports the first one the
    /// request names.
    #[serde(default, deserialize_with = "ordered_team_roles")]
    teams: Vec<(String, Option<String>)>,
    /// Marks a service user as an agent (agent identity, stage A).
    #[serde(default)]
    agent: bool,
    /// The human user of the same org who answers for the agent.
    #[serde(default)]
    owner: Option<String>,
    /// The A2A agent record the agent is reachable as.
    #[serde(default)]
    a2a_agent: Option<String>,
    #[serde(default)]
    agent_description: Option<String>,
    /// Stage B: the teams whose members may delegate to the agent.
    #[serde(default)]
    delegation_teams: Vec<String>,
    /// Stage C: the agent acts only within a chain (`agents.chain_only`).
    #[serde(default)]
    chain_only: bool,
}

fn default_role() -> String {
    "member".to_owned()
}

/// The agent fields as they will stand after a write: an agent is a service
/// user with an owner, and only an agent has one. The shape check needs no
/// database; [`check_owner`] then reads the owner row.
pub(crate) fn agent_shape(user_type: &str, agent: bool, owner: Option<&str>) -> Result<(), String> {
    if agent && user_type != "service" {
        return Err("an agent is a service user: set type to service".to_owned());
    }
    if agent && owner.is_none() {
        return Err("an agent needs an owner".to_owned());
    }
    if !agent && owner.is_some() {
        return Err("only an agent has an owner".to_owned());
    }
    Ok(())
}

/// An agent's optional fields as they will stand after a write: only an
/// agent has them, the A2A link names a configured A2A agent, and the
/// description is bounded text. [`check_a2a_link`] then reads the table.
pub(crate) fn agent_fields_shape(
    config: &DpConfig,
    agent: bool,
    a2a_agent: Option<&str>,
    description: Option<&str>,
) -> Result<(), String> {
    if !agent && (a2a_agent.is_some() || description.is_some()) {
        return Err("only an agent has an A2A link or a description".to_owned());
    }
    if let Some(a2a) = a2a_agent {
        if !config.a2a_agents.iter().any(|known| known == a2a) {
            return Err(format!("unknown A2A agent {}", quote(a2a)));
        }
    }
    if let Some(text) = description {
        if text.chars().count() > AGENT_DESCRIPTION_MAX
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(format!(
                "an agent description is at most {AGENT_DESCRIPTION_MAX} characters, \
                 without control characters other than line breaks"
            ));
        }
    }
    Ok(())
}

/// An A2A agent record is reachable as at most one agent: `Some(detail)`
/// when another agent already holds the link. The other agent is not named,
/// since it may sit outside the caller's reach.
pub(crate) async fn check_a2a_link(
    tx: &mut Tx,
    agent_id: &str,
    a2a_agent: &str,
) -> Result<Option<String>, sqlx::Error> {
    let taken = tx
        .exists(
            "SELECT user_id FROM agents WHERE a2a_agent_id = ? AND user_id <> ?",
            &[Val::str(a2a_agent), Val::str(agent_id)],
        )
        .await?;
    Ok(taken.then(|| format!("A2A agent {} is linked to another agent", quote(a2a_agent))))
}

/// Stage B: replace an agent's delegation teams (whose members may delegate
/// to it). Every team must exist in the agent's org: a 422 detail otherwise.
pub(crate) async fn set_delegation_teams(
    tx: &mut Tx,
    agent_id: &str,
    org_id: &str,
    teams: &[String],
) -> Result<Result<(), String>, sqlx::Error> {
    let mut sorted: Vec<String> = teams.to_vec();
    sorted.sort();
    sorted.dedup();
    for team in &sorted {
        let Some(row) = tx
            .fetch_optional("SELECT org_id FROM teams WHERE id = ?", &[Val::str(team)])
            .await?
        else {
            return Ok(Err(format!("unknown team {}", quote(team))));
        };
        if row.string_("org_id") != org_id {
            return Ok(Err(format!(
                "delegation team {} belongs to another organization",
                quote(team)
            )));
        }
    }
    let json = tx.json_placeholder();
    tx.execute(
        &format!("UPDATE agents SET delegation_teams = {json} WHERE user_id = ?"),
        &[Val::str(dbx::json_list(&sorted)), Val::str(agent_id)],
    )
    .await?;
    Ok(Ok(()))
}

/// Stage C: whether an agent acts only within a chain. Every key of a
/// chain-only agent must present a live chain handle, and its rights are
/// narrowed by the chain (`docs/agent-chains.md`).
pub(crate) async fn set_chain_only(
    tx: &mut Tx,
    agent_id: &str,
    chain_only: bool,
) -> Result<(), sqlx::Error> {
    tx.execute(
        "UPDATE agents SET chain_only = ? WHERE user_id = ?",
        &[Val::Bool(chain_only), Val::str(agent_id)],
    )
    .await
    .map(|_| ())
}

/// The `agents` row that marks a service user as an agent.
pub(crate) async fn insert_agent(
    tx: &mut Tx,
    agent_id: &str,
    owner: &str,
    a2a_agent: Option<&str>,
    description: Option<&str>,
) -> Result<(), sqlx::Error> {
    tx.execute(
        "INSERT INTO agents (user_id, owner_id, a2a_agent_id, description) VALUES (?, ?, ?, ?)",
        &[
            Val::str(agent_id),
            Val::str(owner),
            Val::opt_str(a2a_agent.map(str::to_owned)),
            Val::opt_str(description.map(str::to_owned)),
        ],
    )
    .await
    .map(|_| ())
}

/// The owner answers for the agent: an existing, enabled human user of the
/// agent's org, not the agent itself. A 422 naming the reason otherwise.
pub(crate) async fn check_owner(
    tx: &mut Tx,
    agent_id: &str,
    org_id: &str,
    owner: &str,
) -> Result<Result<(), String>, sqlx::Error> {
    if owner == agent_id {
        return Ok(Err("an agent cannot own itself".to_owned()));
    }
    let Some(row) = tx
        .fetch_optional(
            "SELECT org_id, type, disabled FROM users WHERE id = ?",
            &[Val::str(owner)],
        )
        .await?
    else {
        return Ok(Err(format!("unknown owner {}", quote(owner))));
    };
    if row.string_("org_id") != org_id {
        return Ok(Err(format!(
            "owner {} belongs to another organization",
            quote(owner)
        )));
    }
    if row.string_("type") != "human" {
        return Ok(Err(format!("owner {} is not a human user", quote(owner))));
    }
    if row.bool_("disabled") {
        return Ok(Err(format!("owner {} is disabled", quote(owner))));
    }
    Ok(Ok(()))
}

/// `POST /admin/api/users`.
pub async fn create_user(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<UserCreate>() else {
        return invalid_body(&ctx);
    };
    // A user id is a session subject (`u:{id}`) and an audit target (`{id}
    // -> {team}`): whitespace or a control character in it would let one id
    // read as another in the trail.
    if body.id.is_empty()
        || body.id.chars().count() > 128
        || body.id.chars().any(|c| c.is_whitespace() || c.is_control())
        || !matches!(body.user_type.as_str(), "human" | "service")
    {
        return invalid_body(&ctx);
    }
    // `<deployment>` is the MCP gateway's own synthetic identity for the
    // deployment credential (`mcp::identity_key`): a per-user token cache and
    // session key is `{server}__{user}` with the sentinel standing in for
    // "no user". A real user created with that id would share the deployment
    // credential's cache and session, so one of them could reuse the other's
    // upstream authorization. It is not a valid id for a user, ever.
    if einfachllm_core::auth::is_reserved_user_id(&body.id) {
        return invalid_body(&ctx);
    }
    let config = state.current_config();
    let mut validated = validate_assignable_role(&config, &body.role, false);
    if validated.is_ok() {
        for role in body.teams.iter().filter_map(|(_, role)| role.as_ref()) {
            validated = validate_assignable_role(&config, role, true);
            if validated.is_err() {
                break;
            }
        }
    }
    if let Err(detail) = validated {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    if body.user_type == "human" && body.email.as_deref().unwrap_or("").is_empty() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "human users need an email",
        );
    }
    if !body.agent && !body.delegation_teams.is_empty() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "only an agent has delegation teams",
        );
    }
    if !body.agent && body.chain_only {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "only an agent can act only within a chain",
        );
    }
    if let Err(detail) =
        agent_shape(&body.user_type, body.agent, body.owner.as_deref()).and_then(|()| {
            agent_fields_shape(
                &config,
                body.agent,
                body.a2a_agent.as_deref(),
                body.agent_description.as_deref(),
            )
        })
    {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists("SELECT id FROM users WHERE id = ?", &[Val::str(&body.id)])
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!("user {} exists", quote(&body.id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(&body.org)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!("unknown organization {}", quote(&body.org)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    for team_id in body.teams.iter().map(|(team, _)| team) {
        let row = match tx
            .fetch_optional(
                "SELECT org_id FROM teams WHERE id = ?",
                &[Val::str(team_id)],
            )
            .await
        {
            Ok(row) => row,
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        };
        let Some(row) = row else {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!("unknown team {}", quote(team_id)),
            );
        };
        let org_id = row.string_("org_id");
        if org_id != body.org {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!(
                    "team {} belongs to org {}, not {}",
                    quote(team_id),
                    quote(&org_id),
                    quote(&body.org)
                ),
            );
        }
    }
    // The grant ceiling, once the org and every team are known to exist (an
    // unknown team stays a 422, like on the membership endpoints): the base
    // role must not grant more than the caller holds, nor any membership more
    // than the caller holds in that team.
    if let Some(resp) = require_role_grantable(&ctx, &config, &body.role) {
        tx.rollback().await;
        return resp;
    }
    let pending_user = UserRow {
        id: body.id.clone(),
        org_id: body.org.clone(),
        role: body.role.clone(),
        source: None,
        disabled: false,
    };
    for (team_id, role) in &body.teams {
        if let Some(resp) =
            require_grantable(&ctx, &config, team_id, &pending_user, role.as_deref())
        {
            tx.rollback().await;
            return resp;
        }
    }
    if let Some(owner) = &body.owner {
        match check_owner(&mut tx, &body.id, &body.org, owner).await {
            Ok(Ok(())) => {}
            Ok(Err(detail)) => {
                tx.rollback().await;
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
    }
    if let Some(a2a) = &body.a2a_agent {
        match check_a2a_link(&mut tx, &body.id, a2a).await {
            Ok(None) => {}
            Ok(Some(detail)) => {
                tx.rollback().await;
                return ctx.detail(StatusCode::CONFLICT, &detail);
            }
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
    }
    let revoked_ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    let mut inserted = tx
        .execute(
            &format!(
                "INSERT INTO users (id, org_id, type, role, email, source, disabled, external_id, session_revoked_at) \
                 VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, {revoked_ts})"
            ),
            &[
                Val::str(&body.id),
                Val::str(&body.org),
                Val::str(&body.user_type),
                Val::str(&body.role),
                Val::opt_str(body.email.clone()),
                Val::Bool(false),
                now,
            ],
        )
        .await
        .is_ok();
    if inserted && body.agent {
        inserted = insert_agent(
            &mut tx,
            &body.id,
            body.owner.as_deref().unwrap_or_default(),
            body.a2a_agent.as_deref(),
            body.agent_description.as_deref(),
        )
        .await
        .is_ok();
    }
    if !inserted {
        tx.rollback().await;
        return ctx.db_error();
    }
    if body.agent && !body.delegation_teams.is_empty() {
        match set_delegation_teams(&mut tx, &body.id, &body.org, &body.delegation_teams).await {
            Ok(Ok(())) => {}
            Ok(Err(detail)) => {
                tx.rollback().await;
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
    }
    if body.chain_only && set_chain_only(&mut tx, &body.id, true).await.is_err() {
        tx.rollback().await;
        return ctx.db_error();
    }
    if !body.teams.is_empty()
        && replace_memberships(&mut tx, &body.id, &body.teams)
            .await
            .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.create",
        &body.id,
        None,
        &[],
        std::slice::from_ref(&body.id),
    )
    .await
    {
        return resp;
    }
    ctx.created(serde_json::json!({"id": body.id}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserPatch {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    clear_email: bool,
    /// Mark (or unmark) a service user as an agent; unmarking clears its
    /// owner.
    #[serde(default)]
    agent: Option<bool>,
    /// A new owner for an agent.
    #[serde(default)]
    owner: Option<String>,
    /// Link an agent to the A2A agent record it is reachable as.
    #[serde(default)]
    a2a_agent: Option<String>,
    #[serde(default)]
    clear_a2a_agent: bool,
    #[serde(default)]
    agent_description: Option<String>,
    #[serde(default)]
    clear_agent_description: bool,
    /// Stage B: replace the teams whose members may delegate to the agent.
    #[serde(default)]
    delegation_teams: Option<Vec<String>>,
    /// Stage C: set or clear `chain_only`.
    #[serde(default)]
    chain_only: Option<bool>,
}

/// An agent row as a patch leaves it.
struct AgentRow {
    owner: String,
    a2a_agent: Option<String>,
    description: Option<String>,
}

/// `PATCH /admin/api/users/{user_id}`.
pub async fn patch_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<UserPatch>() else {
        return invalid_body(&ctx);
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let user = match load_user(&mut tx, &user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("user {} not found", quote(&user_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if let Some(resp) = require_idp_free(&ctx, &user, "edit") {
        tx.rollback().await;
        return resp;
    }
    // Privilege dominance over the target's CURRENT effective grants (their
    // base role plus every per-team override), read inside this transaction
    // before any row is written: a `tenancy:write` holder must not edit an
    // account that reaches beyond them. Self-service passes — `reach_beyond`
    // is empty when target and caller are the same user.
    if let Err(resp) = check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &ctx.principal,
        &user_id,
        "edit",
        TargetCeiling::Lifecycle,
        &ctx.request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let mut sets: Vec<&str> = Vec::new();
    let mut params: Vec<Val> = Vec::new();
    let touches_agent = body.agent.is_some()
        || body.owner.is_some()
        || body.a2a_agent.is_some()
        || body.clear_a2a_agent
        || body.agent_description.is_some()
        || body.clear_agent_description
        || body.delegation_teams.is_some()
        || body.chain_only.is_some();
    if (body.a2a_agent.is_some() && body.clear_a2a_agent)
        || (body.agent_description.is_some() && body.clear_agent_description)
    {
        tx.rollback().await;
        return invalid_body(&ctx);
    }
    // What the agent row is to become: `None` removes it.
    let mut agent_write: Option<Option<AgentRow>> = None;
    let mut was_agent = false;
    if touches_agent {
        // The row was just loaded in this transaction.
        let current = match tx
            .fetch_optional(
                "SELECT u.type, a.user_id AS agent_id, a.owner_id, a.a2a_agent_id, a.description \
                 FROM users u LEFT JOIN agents a ON a.user_id = u.id WHERE u.id = ?",
                &[Val::str(&user_id)],
            )
            .await
        {
            Ok(Some(row)) => row,
            Ok(None) | Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        };
        was_agent = current.opt_string("agent_id").is_some();
        let agent = body.agent.unwrap_or(was_agent);
        // A field the body leaves alone keeps its value while the user stays
        // an agent; unmarking clears them all.
        let keep = |given: &Option<String>, clear: bool, column: &str| match (given, clear, agent) {
            (Some(value), _, _) => Some(value.clone()),
            (None, true, _) | (None, false, false) => None,
            (None, false, true) => current.opt_string(column),
        };
        let owner = keep(&body.owner, false, "owner_id");
        let a2a_agent = keep(&body.a2a_agent, body.clear_a2a_agent, "a2a_agent_id");
        let description = keep(
            &body.agent_description,
            body.clear_agent_description,
            "description",
        );
        let shaped =
            agent_shape(&current.string_("type"), agent, owner.as_deref()).and_then(|()| {
                agent_fields_shape(
                    &state.current_config(),
                    agent,
                    body.a2a_agent.as_deref(),
                    body.agent_description.as_deref(),
                )
            });
        let shaped = shaped.and_then(|()| {
            if !agent && body.delegation_teams.is_some() {
                Err("only an agent has delegation teams".to_owned())
            } else if !agent && body.chain_only == Some(true) {
                Err("only an agent can act only within a chain".to_owned())
            } else {
                Ok(())
            }
        });
        if let Err(detail) = shaped {
            tx.rollback().await;
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
        }
        if let Some(owner) = owner.as_deref().filter(|_| body.owner.is_some()) {
            match check_owner(&mut tx, &user_id, &user.org_id, owner).await {
                Ok(Ok(())) => {}
                Ok(Err(detail)) => {
                    tx.rollback().await;
                    return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
                }
                Err(_) => {
                    tx.rollback().await;
                    return ctx.db_error();
                }
            }
        }
        if let Some(a2a) = body.a2a_agent.as_deref() {
            match check_a2a_link(&mut tx, &user_id, a2a).await {
                Ok(None) => {}
                Ok(Some(detail)) => {
                    tx.rollback().await;
                    return ctx.detail(StatusCode::CONFLICT, &detail);
                }
                Err(_) => {
                    tx.rollback().await;
                    return ctx.db_error();
                }
            }
        }
        agent_write = Some(agent.then(|| AgentRow {
            owner: owner.unwrap_or_default(),
            a2a_agent,
            description,
        }));
    }
    // Whether the user stays (or becomes) an agent, for the teams below.
    let agent_write_kept: Option<Option<()>> =
        agent_write.as_ref().map(|row| row.as_ref().map(|_| ()));
    let agent_written = match agent_write {
        None => Ok(()),
        Some(None) if !was_agent => Ok(()),
        Some(None) => tx
            .execute(
                "DELETE FROM agents WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
            .map(|_| ()),
        Some(Some(row)) if !was_agent => {
            insert_agent(
                &mut tx,
                &user_id,
                &row.owner,
                row.a2a_agent.as_deref(),
                row.description.as_deref(),
            )
            .await
        }
        Some(Some(row)) => tx
            .execute(
                "UPDATE agents SET owner_id = ?, a2a_agent_id = ?, description = ? \
                 WHERE user_id = ?",
                &[
                    Val::str(&row.owner),
                    Val::opt_str(row.a2a_agent),
                    Val::opt_str(row.description),
                    Val::str(&user_id),
                ],
            )
            .await
            .map(|_| ()),
    };
    if agent_written.is_err() {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let (Some(chain_only), Some(Some(_))) = (body.chain_only, &agent_write_kept) {
        if set_chain_only(&mut tx, &user_id, chain_only).await.is_err() {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let (Some(teams), Some(Some(_))) = (&body.delegation_teams, &agent_write_kept) {
        match set_delegation_teams(&mut tx, &user_id, &user.org_id, teams).await {
            Ok(Ok(())) => {}
            Ok(Err(detail)) => {
                tx.rollback().await;
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
    }
    if let Some(role) = &body.role {
        let config = state.current_config();
        if let Err(detail) = validate_assignable_role(&config, role, false) {
            tx.rollback().await;
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
        }
        if let Some(resp) = require_role_grantable(&ctx, &config, role) {
            tx.rollback().await;
            return resp;
        }
        let memberships = match tx
            .fetch_all(
                "SELECT team_id, role FROM team_membership WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        };
        let updated_user = UserRow {
            role: role.clone(),
            ..user
        };
        for row in memberships {
            let team_id = row.string_("team_id");
            let override_role = row.opt_string("role");
            if let Some(resp) = require_grantable(
                &ctx,
                &config,
                &team_id,
                &updated_user,
                override_role.as_deref(),
            ) {
                tx.rollback().await;
                return resp;
            }
        }
        sets.push("role = ?");
        params.push(Val::str(role));
    }
    if body.clear_email {
        sets.push("email = ?");
        params.push(Val::OptStr(None));
    } else if let Some(email) = &body.email {
        sets.push("email = ?");
        params.push(Val::str(email));
    }
    if !sets.is_empty() {
        params.push(Val::str(&user_id));
        let sql = format!("UPDATE users SET {} WHERE id = ?", sets.join(", "));
        if tx.execute(&sql, &params).await.is_err() {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.update",
        &user_id,
        None,
        &[],
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({"id": user_id}))
}

/// `DELETE /admin/api/users/{user_id}/sso-identity` — forget which account at
/// the identity provider this user signs in with, so the next single sign-on
/// under the username binds a new one. It hands the account to whoever holds
/// the username then, hence the credential ceiling and the ended sign-ins.
pub async fn release_sso_identity(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    // Before any row lock, in the order a sign-in being approved takes them.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &user_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    match load_user(&mut tx, &user_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("user {} not found", quote(&user_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &ctx.principal,
        &user_id,
        "release the sign-in identity of",
        TargetCeiling::Credential,
        &ctx.request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    let released = tx
        .execute(
            "UPDATE users SET sso_provider = NULL, sso_subject = NULL WHERE id = ?",
            &[Val::str(&user_id)],
        )
        .await;
    let ended = match released {
        Ok(_) => crate::session_api::end_sign_ins_in_tx(&mut tx, &user_id).await,
        Err(err) => Err(err),
    };
    let ended = match ended {
        Ok(hashes) => hashes,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    crate::session_api::forget_sign_ins(&state, &user_id, &ended).await;
    ctx.audit(&state, "user.release_sso_identity", &user_id, None);
    ctx.json(serde_json::json!({"status": "released", "id": user_id}))
}

/// `DELETE /admin/api/users/{user_id}` — for offboarded people, not a
/// shortcut around disable: the user must already be disabled, and unrevoked
/// keys need `?cascade=true`. IdP-sourced rows may be deleted (the IdP has
/// already deprovisioned them, or the operator is cleaning up).
pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    Query(query): Query<Cascade>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(cascade) = query.value() else {
        return invalid_body(&ctx);
    };
    if ctx.principal.user_id.as_deref() == Some(user_id.as_str()) {
        return ctx.detail(StatusCode::CONFLICT, "refusing to delete your own user");
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let user = match load_user(&mut tx, &user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("user {} not found", quote(&user_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if !user.disabled {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!("user {} must be disabled before deletion", quote(&user_id)),
        );
    }
    // Privilege dominance over the target's CURRENT effective grants, read in
    // this transaction before anything is deleted: deleting an account that
    // reaches beyond the caller hands off (and hides) authority the caller
    // never held. Runs after the existence and disabled checks so a caller
    // still learns nothing about a user they cannot reach beyond that.
    if let Err(resp) = check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &ctx.principal,
        &user_id,
        "delete",
        TargetCeiling::Lifecycle,
        &ctx.request_id,
    )
    .await
    {
        tx.rollback().await;
        return resp;
    }
    // An agent's owner answers for it: deleting the owner would leave agents
    // nobody answers for. Disabling the owner already stops them.
    let owned: Vec<String> = match tx
        .fetch_all(
            "SELECT user_id AS id FROM agents WHERE owner_id = ? ORDER BY user_id",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(rows) => rows.iter().map(|row| row.string_("id")).collect(),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if !owned.is_empty() {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!(
                "user {} owns agent(s) {}; give them another owner first",
                quote(&user_id),
                quote_list(&owned)
            ),
        );
    }
    // Before the count: a key being minted right now must be seen here, or it
    // would stay live under an id that can be created again.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &user_id)
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    let live = match tx
        .fetch_all(
            "SELECT id FROM api_keys WHERE user_id = ? AND revoked = ?",
            &[Val::str(&user_id), Val::Bool(false)],
        )
        .await
    {
        Ok(rows) => rows.len(),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if live > 0 && !cascade {
        tx.rollback().await;
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!(
                "user {} has {live} unrevoked key(s); pass ?cascade=true",
                quote(&user_id)
            ),
        );
    }
    let revoked = if live > 0 {
        match revoke_keys(&mut tx, &user_id, None).await {
            Ok(revoked) => revoked,
            Err(_) => {
                tx.rollback().await;
                return ctx.db_error();
            }
        }
    } else {
        Vec::new()
    };
    // The ApiKey rows are kept (revoked): they are billing/audit records, and
    // the usage they attribute survives exactly like a hard-deleted key's.
    // The login credentials are not: a tenancy id is operator-chosen and
    // reusable, and both login paths resolve the credential by that id alone,
    // so a surviving password, TOTP secret, passkey or open invite link would
    // authenticate as whoever is created with the id next.
    let deleted = tx
        .execute(
            "DELETE FROM team_membership WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
        .is_ok()
        && tx
            .execute(
                "DELETE FROM admin_credentials WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
            .is_ok()
        && tx
            .execute(
                "DELETE FROM webauthn_credentials WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
            .is_ok()
        && tx
            .execute(
                "DELETE FROM user_invites WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
            .is_ok()
        && tx
            .execute(
                "DELETE FROM agents WHERE user_id = ?",
                &[Val::str(&user_id)],
            )
            .await
            .is_ok()
        && crate::mcp_oauth::purge_user_tokens_in_tx(&mut tx, &user_id)
            .await
            .is_ok()
        // Gateway OAuth grants too: a user recreated with this id must not
        // be able to refresh the old one's tokens.
        && einfachllm_core::oauth::revoke_for_identity(&mut tx, Some(&user_id), None)
            .await
            .is_ok()
        // OAuth-scoped Responses transcripts belong to the old identity too;
        // a recreated id must not resolve them with previous_response_id.
        && einfachllm_core::response_state::purge_oauth_user(&mut tx, &user_id)
            .await
            .is_ok()
        && tx
            .execute("DELETE FROM users WHERE id = ?", &[Val::str(&user_id)])
            .await
            .is_ok();
    if !deleted {
        tx.rollback().await;
        return ctx.db_error();
    }
    let revoked_keys = revoked.len();
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.delete",
        &user_id,
        None,
        &revoked,
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    crate::mcp_oauth::forget_all_user_cached(&state, &user_id);
    ctx.json(serde_json::json!({"id": user_id, "revoked_keys": revoked_keys}))
}

// --------------------------------------------------------------------------- //
// memberships (users:write — team-scoped via Principal::reach)
// --------------------------------------------------------------------------- //

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipsPut {
    /// Request order.
    #[serde(deserialize_with = "ordered_team_roles")]
    teams: Vec<(String, Option<String>)>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MembershipPatch {
    #[serde(default)]
    role: Option<String>,
}

/// Load the user a membership route names, or the gateway's 404/409.
async fn membership_user(ctx: &WriteCtx, tx: &mut Tx, user_id: &str) -> Result<UserRow, Response> {
    let not_found = || {
        ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("user {} not found", quote(user_id)),
        )
    };
    match load_user(tx, user_id).await {
        Ok(Some(user)) => {
            // A team-scoped caller's world is the organization its teams sit
            // in. A user of another organization is answered exactly like an
            // unknown one: a membership lookup must not confirm who exists
            // elsewhere, nor (through the org-mismatch refusal further down)
            // in which organization.
            let reach = ctx.principal.reach(Permission::UsersWrite);
            if !reach.everything {
                let visible = !reach.teams.is_empty()
                    && tx
                        .exists(
                            &format!(
                                "SELECT id FROM teams WHERE org_id = ? AND id IN ({})",
                                crate::admin_api::sql_team_list(&reach)
                            ),
                            &[Val::str(&user.org_id)],
                        )
                        .await
                        .map_err(|_| ctx.db_error())?;
                if !visible {
                    return Err(not_found());
                }
            }
            match require_idp_free(ctx, &user, "manage membership of") {
                Some(resp) => Err(resp),
                None => Ok(user),
            }
        }
        Ok(None) => Err(not_found()),
        Err(_) => Err(ctx.db_error()),
    }
}

/// The team a membership targets must exist and sit in the user's own org.
async fn membership_team(
    ctx: &WriteCtx,
    tx: &mut Tx,
    team_id: &str,
    user: &UserRow,
) -> Result<(), Response> {
    let row = tx
        .fetch_optional(
            "SELECT org_id FROM teams WHERE id = ?",
            &[Val::str(team_id)],
        )
        .await
        .map_err(|_| ctx.db_error())?;
    let Some(row) = row else {
        return Err(ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("unknown team {}", quote(team_id)),
        ));
    };
    let org_id = row.string_("org_id");
    if org_id != user.org_id {
        return Err(ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!(
                "team {} belongs to org {}, not the user's org {}",
                quote(team_id),
                quote(&org_id),
                quote(&user.org_id)
            ),
        ));
    }
    Ok(())
}

/// `GET /admin/api/users/{user_id}/membership-options` — minimal teams for
/// membership writes, independently of the caller's tenancy-read scope.
pub async fn membership_options(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    match membership_option_rows(&state.db, &ctx, &state.current_config(), &user_id).await {
        Ok(rows) => ctx.json(rows.into()),
        Err(resp) => resp,
    }
}

/// Existing writable memberships remain removable even when granting a new
/// membership would exceed the caller's ceiling. No general user data leaves
/// this selector; it only reports actionable teams for the named user.
async fn membership_option_rows(
    db: &einfachllm_core::auth::Db,
    ctx: &WriteCtx,
    config: &DpConfig,
    user_id: &str,
) -> Result<Vec<serde_json::Value>, Response> {
    let mut tx = dbx::begin(db).await.map_err(|_| ctx.db_error())?;
    let user = membership_user(ctx, &mut tx, user_id).await?;
    let reach = ctx.principal.reach(Permission::UsersWrite);
    let filter = if reach.everything {
        String::new()
    } else if reach.teams.is_empty() {
        " AND 1 = 0".to_owned()
    } else {
        format!(" AND t.id IN ({})", crate::admin_api::sql_team_list(&reach))
    };
    let rows = tx
        .fetch_all(
            &format!(
                "SELECT t.id, t.name, EXISTS(SELECT 1 FROM team_membership m \
             WHERE m.team_id = t.id AND m.user_id = ?) AS member \
             FROM teams t WHERE t.org_id = ?{filter} ORDER BY t.id"
            ),
            &[Val::str(user_id), Val::str(&user.org_id)],
        )
        .await
        .map_err(|_| ctx.db_error())?;
    tx.rollback().await;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let id = row.string_("id");
            // The roles the caller may give this user in this team: per-team
            // assignable and inside the caller's own ceiling there. An
            // override role replaces the base role inside the team, so a
            // `member` assignment can be offered where the base-role default
            // would escalate.
            let mut roles: Vec<String> = candidate_roles(config)
                .into_iter()
                .filter(|role| {
                    validate_assignable_role(config, role, true).is_ok()
                        && require_grantable(ctx, config, &id, &user, Some(role)).is_none()
                })
                .collect();
            roles.sort();
            // Offer the team when the user is already a member (removal stays
            // possible), when the base role may apply there, or when any
            // explicit role may be assigned.
            // `default_allowed` tells the client whether `role: null` (the
            // base role applies) is grantable here, so it does not offer a
            // default the write would refuse.
            let base_grantable = require_grantable(ctx, config, &id, &user, None).is_none();
            (row.bool_("member") || base_grantable || !roles.is_empty()).then(|| {
                serde_json::json!({
                    "id": id,
                    "name": row.string_("name"),
                    "roles": roles,
                    "default_allowed": base_grantable,
                })
            })
        })
        .collect())
}

/// Every role name a membership could carry: the builtin matrix plus
/// `settings.custom_roles`. Callers sort.
fn candidate_roles(config: &DpConfig) -> Vec<String> {
    let mut names: Vec<String> = einfachllm_core::config::schema::ROLE_VALUES
        .iter()
        .map(|&r| r.to_owned())
        .collect();
    names.extend(custom_roles(config).into_iter().map(|(name, _)| name));
    names
}

/// `PUT /admin/api/users/{user_id}/teams` — full membership replace. The
/// caller's reach must cover BOTH the teams being granted and the teams being
/// removed, or a team-scoped admin could silently strip memberships outside
/// their remit.
pub async fn put_memberships(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<MembershipsPut>() else {
        return invalid_body(&ctx);
    };
    let config = state.current_config();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let user = match membership_user(&ctx, &mut tx, &user_id).await {
        Ok(user) => user,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    let current: BTreeSet<String> = match tx
        .fetch_all(
            "SELECT team_id FROM team_membership WHERE user_id = ?",
            &[Val::str(&user_id)],
        )
        .await
    {
        Ok(rows) => rows.iter().map(|row| row.string_("team_id")).collect(),
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let touched: BTreeSet<String> = current
        .iter()
        .cloned()
        .chain(body.teams.iter().map(|(team, _)| team.clone()))
        .collect();
    if let Some(resp) = require_reach(&ctx, &touched) {
        tx.rollback().await;
        return resp;
    }
    for (team_id, role) in &body.teams {
        if let Err(resp) = membership_team(&ctx, &mut tx, team_id, &user).await {
            tx.rollback().await;
            return resp;
        }
        if let Some(role) = role {
            if let Err(detail) = validate_assignable_role(&config, role, true) {
                tx.rollback().await;
                return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
            }
        }
        if let Some(resp) = require_grantable(&ctx, &config, team_id, &user, role.as_deref()) {
            tx.rollback().await;
            return resp;
        }
    }
    let revoked = match replace_memberships(&mut tx, &user_id, &body.teams).await {
        Ok(revoked) => revoked,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let teams: Vec<String> = body.teams.iter().map(|(team, _)| team.clone()).collect();
    let revoked_keys = revoked.len();
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.memberships.replace",
        &user_id,
        None,
        &revoked,
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({
        "id": user_id,
        "teams": teams,
        "revoked_keys": revoked_keys,
    }))
}

/// `POST /admin/api/users/{user_id}/teams/{team_id}`.
pub async fn add_membership(
    State(state): State<Arc<AppState>>,
    Path((user_id, team_id)): Path<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse_optional::<MembershipPatch>() else {
        return invalid_body(&ctx);
    };
    let role = body.role.clone();
    if let Some(resp) = require_reach(&ctx, &BTreeSet::from([team_id.clone()])) {
        return resp;
    }
    let config = state.current_config();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let user = match membership_user(&ctx, &mut tx, &user_id).await {
        Ok(user) => user,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    if let Err(resp) = membership_team(&ctx, &mut tx, &team_id, &user).await {
        tx.rollback().await;
        return resp;
    }
    if let Some(role) = &role {
        if let Err(detail) = validate_assignable_role(&config, role, true) {
            tx.rollback().await;
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
        }
    }
    if let Some(resp) = require_grantable(&ctx, &config, &team_id, &user, role.as_deref()) {
        tx.rollback().await;
        return resp;
    }
    match tx
        .exists(
            "SELECT user_id FROM team_membership WHERE user_id = ? AND team_id = ?",
            &[Val::str(&user_id), Val::str(&team_id)],
        )
        .await
    {
        Ok(false) => {}
        Ok(true) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "user {} is already in team {}",
                    quote(&user_id),
                    quote(&team_id)
                ),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if tx
        .execute(
            "INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, ?)",
            &[
                Val::str(&team_id),
                Val::str(&user_id),
                Val::opt_str(role.clone()),
            ],
        )
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.membership.add",
        &format!("{user_id} -> {team_id}"),
        Some(&team_id),
        &[],
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    ctx.created(serde_json::json!({"id": user_id, "team": team_id}))
}

/// `PATCH /admin/api/users/{user_id}/teams/{team_id}` — set the per-team role.
pub async fn patch_membership(
    State(state): State<Arc<AppState>>,
    Path((user_id, team_id)): Path<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse::<MembershipPatch>() else {
        return invalid_body(&ctx);
    };
    if let Some(resp) = require_reach(&ctx, &BTreeSet::from([team_id.clone()])) {
        return resp;
    }
    let config = state.current_config();
    if let Some(role) = &body.role {
        if let Err(detail) = validate_assignable_role(&config, role, true) {
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
        }
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let user = match membership_user(&ctx, &mut tx, &user_id).await {
        Ok(user) => user,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    if let Some(resp) = require_grantable(&ctx, &config, &team_id, &user, body.role.as_deref()) {
        tx.rollback().await;
        return resp;
    }
    let updated = tx
        .execute(
            "UPDATE team_membership SET role = ? WHERE user_id = ? AND team_id = ?",
            &[
                Val::opt_str(body.role.clone()),
                Val::str(&user_id),
                Val::str(&team_id),
            ],
        )
        .await;
    match updated {
        Ok(0) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!(
                    "user {} is not in team {}",
                    quote(&user_id),
                    quote(&team_id)
                ),
            );
        }
        Ok(_) => {}
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.membership.role",
        &format!("{user_id} @ {team_id}"),
        Some(&team_id),
        &[],
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({"id": user_id, "team": team_id}))
}

/// `DELETE /admin/api/users/{user_id}/teams/{team_id}` — losing a team
/// revokes the user's keys in it, the same offboarding bite as SSO group loss.
pub async fn remove_membership(
    State(state): State<Arc<AppState>>,
    Path((user_id, team_id)): Path<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = require_reach(&ctx, &BTreeSet::from([team_id.clone()])) {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    if let Err(resp) = membership_user(&ctx, &mut tx, &user_id).await {
        tx.rollback().await;
        return resp;
    }
    match tx
        .exists(
            "SELECT team_id FROM team_membership WHERE user_id = ? AND team_id = ?",
            &[Val::str(&user_id), Val::str(&team_id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!(
                    "user {} is not in team {}",
                    quote(&user_id),
                    quote(&team_id)
                ),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if tx
        .execute(
            "DELETE FROM team_membership WHERE user_id = ? AND team_id = ?",
            &[Val::str(&user_id), Val::str(&team_id)],
        )
        .await
        .is_err()
    {
        tx.rollback().await;
        return ctx.db_error();
    }
    let revoked = match revoke_keys(&mut tx, &user_id, Some(std::slice::from_ref(&team_id))).await {
        Ok(revoked) => revoked,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    let revoked_keys = revoked.len();
    if let Err(resp) = finish(
        &state,
        &ctx,
        tx,
        "user.membership.remove",
        &format!("{user_id} -x- {team_id}"),
        Some(&team_id),
        &revoked,
        std::slice::from_ref(&user_id),
    )
    .await
    {
        return resp;
    }
    ctx.json(serde_json::json!({
        "id": user_id,
        "team": team_id,
        "revoked_keys": revoked_keys,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::rbac::{Principal, PrincipalKind, Scope};

    fn config() -> DpConfig {
        use einfachllm_core::config::testutil::{model, snapshot_json, target};
        let targets = [target("p", "eu", "")];
        let json = snapshot_json(&format!("{{\"m\": {}}}", model(&targets, "")));
        let mut config = DpConfig::from_json(&json).expect("fixture snapshot");
        config.limit_policies = [("strict".to_owned(), Default::default())].into();
        config.limit_policy_order = vec!["strict".to_owned()];
        config.guardrail_policies = vec!["pii".to_owned()];
        config
    }

    #[test]
    fn tenancy_ids_follow_the_gateways_pattern() {
        for good in ["a", "team-1", "0", "a-b-c", &"a".repeat(64)] {
            assert!(valid_entity_id(good), "{good}");
        }
        for bad in ["", "-x", "A", "a_b", "a b", &"a".repeat(65)] {
            assert!(!valid_entity_id(bad), "{bad}");
        }
    }

    #[test]
    fn team_field_validation_reports_the_gateways_messages_in_order() {
        let config = config();
        assert!(validate_team_fields(
            &config,
            Some("strict"),
            Some("unlimited"),
            None,
            // `unlimited` opts the members out of the member budget default.
            Some("unlimited"),
            Some("pii"),
            &["m".to_owned()],
            Some("high"),
        )
        .is_ok());
        // The limit policy is checked before the guardrail policy.
        assert_eq!(
            validate_team_fields(&config, Some("no"), None, None, None, Some("no"), &[], None),
            Err("unknown limit_policy 'no': no limit policy of that name exists".to_owned())
        );
        // A budget reference must name a budget policy, and the team's own
        // budget has no opt-out to name.
        assert_eq!(
            validate_team_fields(&config, None, None, Some("no"), None, None, &[], None),
            Err("unknown budget_policy 'no': no budget policy of that name exists".to_owned())
        );
        assert!(validate_team_fields(
            &config,
            None,
            None,
            Some("unlimited"),
            None,
            None,
            &[],
            None
        )
        .is_err());
        assert_eq!(
            validate_team_fields(&config, None, None, None, None, None, &[], Some("hoch")),
            Err(
                "unknown risk_class 'hoch': one of ['high', 'limited', 'minimal'] \
                 or null (unclassified)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn sso_group_lists_are_trimmed_unique_and_role_checked() {
        let config = config();
        assert_eq!(
            validate_sso_groups(
                &config,
                &[
                    SsoGroupInput {
                        group: " staff ".to_owned(),
                        role: Some("team_admin".to_owned()),
                    },
                    SsoGroupInput {
                        group: "ops".to_owned(),
                        role: None,
                    },
                ],
            )
            .unwrap(),
            vec![
                ("staff".to_owned(), Some("team_admin".to_owned())),
                ("ops".to_owned(), None),
            ]
        );
        assert_eq!(
            validate_sso_groups(
                &config,
                &[
                    SsoGroupInput {
                        group: "staff".to_owned(),
                        role: None,
                    },
                    SsoGroupInput {
                        group: " staff".to_owned(),
                        role: None,
                    },
                ],
            )
            .unwrap_err(),
            "sso group 'staff' is listed twice"
        );
        assert_eq!(
            validate_sso_groups(
                &config,
                &[SsoGroupInput {
                    group: "   ".to_owned(),
                    role: None,
                }],
            )
            .unwrap_err(),
            "sso group \"   \" must be 1 to 256 characters"
        );
        // A per-team mapping may not carry a role that is not team-relative
        // (`admin` is gateway-wide and turned down by `validate_team_role`).
        assert!(validate_sso_groups(
            &config,
            &[SsoGroupInput {
                group: "staff".to_owned(),
                role: Some("admin".to_owned()),
            }],
        )
        .is_err());
    }

    #[test]
    fn roles_must_resolve_and_per_team_roles_must_be_team_assignable() {
        let mut config = config();
        assert!(validate_assignable_role(&config, "team_admin", true).is_ok());
        assert_eq!(
            validate_assignable_role(&config, "nope", false),
            Err(
                "unknown role 'nope': not a builtin role and not in settings.custom_roles"
                    .to_owned()
            )
        );
        // `admin` grants config:write, which no endpoint filters by team, so a
        // per-team assignment would confer it gateway-wide.
        assert!(validate_assignable_role(&config, "admin", true).is_err());
        assert!(validate_assignable_role(&config, "admin", false).is_ok());
        // `member` is `own`-scoped only: personal key rights, which can ride
        // on a membership (that is how a base `team_admin` is demoted to
        // `member` in one team).
        assert!(validate_assignable_role(&config, "member", true).is_ok());
        // `enduser` is no longer a role.
        assert!(validate_assignable_role(&config, "enduser", true).is_err());
        // A custom role resolves through the snapshot.
        config.custom_roles.insert(
            "reviewer".to_owned(),
            serde_json::json!({"keys:read": "team"}),
        );
        assert!(validate_assignable_role(&config, "reviewer", true).is_ok());
    }

    fn team_admin_of(team: &str) -> Principal {
        let grants = compile_team_grants(&grants_for_role("team_admin", &Vec::new()).unwrap());
        Principal {
            kind: PrincipalKind::User,
            user_id: Some("ta".to_owned()),
            role: Some("member".to_owned()),
            teams: vec![team.to_owned()],
            team_grants: [(team.to_owned(), grants)].into_iter().collect(),
            ..Principal::default()
        }
    }

    fn ctx_for(principal: Principal) -> WriteCtx {
        let (parts, _) = axum::http::Request::builder()
            .uri("/admin/api/users/u/teams/t")
            .body(())
            .unwrap()
            .into_parts();
        WriteCtx {
            principal,
            request_id: "req".to_owned(),
            parts,
            body: axum::body::Bytes::new(),
        }
    }

    #[test]
    fn sso_group_mappings_pass_the_team_grant_ceiling() {
        let mut config = config();
        config.custom_roles.insert(
            "tenancy_writer".to_owned(),
            serde_json::json!({"tenancy:write": "all"}),
        );
        let writer = Principal {
            kind: PrincipalKind::User,
            user_id: Some("tw".to_owned()),
            role: Some("tenancy_writer".to_owned()),
            custom_grants: Some(grants_for_role("tenancy_writer", &custom_roles(&config)).unwrap()),
            ..Principal::default()
        };
        let staff = |role: &str| vec![("staff".to_owned(), Some(role.to_owned()))];
        // A tenancy writer cannot hand an IdP group `team_admin` (keys:write …).
        let resp = require_sso_groups_grantable(
            &ctx_for(writer.clone()),
            &config,
            "t1",
            &staff("team_admin"),
        )
        .expect("escalation refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // A role-less mapping confers only the sso default role's team
        // grants: `member` has none, so it passes ...
        assert!(require_sso_groups_grantable(
            &ctx_for(writer.clone()),
            &config,
            "t1",
            &[("ops".to_owned(), None)],
        )
        .is_none());
        // ... but a `team_admin` default role rides every role-less mapping.
        let mut admin_default = config.clone();
        admin_default.sso = Some(
            serde_json::from_value(serde_json::json!({
                "issuer": "https://idp.example",
                "client_id": "gw",
                "default_role": "team_admin",
            }))
            .unwrap(),
        );
        let resp = require_sso_groups_grantable(
            &ctx_for(writer),
            &admin_default,
            "t1",
            &[("ops".to_owned(), None)],
        )
        .expect("default-role escalation refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // A team admin may map a group to `team_admin` in their own team only.
        assert!(require_sso_groups_grantable(
            &ctx_for(team_admin_of("t1")),
            &config,
            "t1",
            &staff("team_admin"),
        )
        .is_none());
        assert!(require_sso_groups_grantable(
            &ctx_for(team_admin_of("t1")),
            &config,
            "t2",
            &staff("team_admin"),
        )
        .is_some());
    }

    #[tokio::test]
    async fn membership_options_use_write_reach_org_and_grant_ceiling() {
        let options = "sqlite::memory:"
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .unwrap()
            .foreign_keys(false);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        for (id, org) in [("read-a", "org"), ("write-b", "org"), ("foreign", "other")] {
            sqlx::query("INSERT INTO teams (id, org_id, name, spend) VALUES (?, ?, ?, 0)")
                .bind(id)
                .bind(org)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO users (id, org_id, type, role) VALUES ('target', 'org', 'human', 'member')")
            .execute(&pool).await.unwrap();
        let ctx = ctx_for(Principal {
            kind: PrincipalKind::User,
            user_id: Some("caller".into()),
            custom_grants: Some(Default::default()),
            team_grants: [
                (
                    "read-a".into(),
                    [(Permission::TenancyRead, Scope::Team)].into(),
                ),
                (
                    "write-b".into(),
                    [(Permission::UsersWrite, Scope::Team)].into(),
                ),
                (
                    "foreign".into(),
                    [(Permission::UsersWrite, Scope::Team)].into(),
                ),
            ]
            .into(),
            ..Principal::default()
        });
        let config = config();
        // `roles` lists only what this caller may grant here: a team-scoped
        // membership writer holds no team authority, so only the `own`-scoped
        // roles remain — enough to demote someone to a plain member.
        let expected = vec![serde_json::json!({
            "id": "write-b",
            "name": "write-b",
            "roles": ["member"],
            "default_allowed": true,
        })];
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "target")
                .await
                .unwrap(),
            expected
        );
        let global_writer = ctx_for(Principal {
            custom_grants: Some([(Permission::UsersWrite, Scope::All)].into()),
            ..ctx.principal.clone()
        });
        assert_eq!(
            membership_option_rows(&db, &global_writer, &config, "target")
                .await
                .unwrap(),
            vec![
                serde_json::json!({"id": "read-a", "name": "read-a", "roles": ["member"], "default_allowed": true}),
                serde_json::json!({"id": "write-b", "name": "write-b", "roles": ["member"], "default_allowed": true}),
            ]
        );
        // A caller who holds everything may hand out every per-team
        // assignable builtin: `admin` cannot ride on a membership
        // (global-only); `auditor`, `finops`, `team_admin` and the
        // `own`-scoped `member` can.
        let master_like = ctx_for(Principal {
            custom_grants: Some(Permission::ALL.iter().map(|p| (*p, Scope::All)).collect()),
            ..ctx.principal.clone()
        });
        assert_eq!(
            membership_option_rows(&db, &master_like, &config, "target")
                .await
                .unwrap(),
            vec![
                serde_json::json!({"id": "read-a", "name": "read-a", "roles": ["auditor", "finops", "member", "team_admin"], "default_allowed": true}),
                serde_json::json!({"id": "write-b", "name": "write-b", "roles": ["auditor", "finops", "member", "team_admin"], "default_allowed": true}),
            ]
        );
        // A newly conferred team-admin base role exceeds a membership-only
        // writer's ceiling, but the team stays selectable: an explicit
        // `member` role replaces the base role and is grantable. The default
        // (`role: null`) is not, and the row says so.
        sqlx::query("UPDATE users SET role = 'team_admin' WHERE id = 'target'")
            .execute(&pool)
            .await
            .unwrap();
        let expected = vec![serde_json::json!({
            "id": "write-b",
            "name": "write-b",
            "roles": ["member"],
            "default_allowed": false,
        })];
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "target")
                .await
                .unwrap(),
            expected
        );
        sqlx::query("INSERT INTO team_membership (team_id, user_id) VALUES ('write-b', 'target')")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "target")
                .await
                .unwrap(),
            expected
        );
        sqlx::query("UPDATE users SET source = 'scim' WHERE id = 'target'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "target")
                .await
                .unwrap_err()
                .status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "unknown")
                .await
                .unwrap_err()
                .status(),
            StatusCode::NOT_FOUND
        );
        pool.close().await;
        assert_eq!(
            membership_option_rows(&db, &ctx, &config, "target")
                .await
                .unwrap_err()
                .status(),
            StatusCode::BAD_GATEWAY
        );
    }

    fn user(role: &str) -> UserRow {
        UserRow {
            id: "target".to_owned(),
            org_id: "org".to_owned(),
            role: role.to_owned(),
            source: None,
            disabled: false,
        }
    }

    #[test]
    fn an_agent_is_a_service_user_with_an_owner_and_only_an_agent_has_one() {
        assert!(agent_shape("service", true, Some("owner")).is_ok());
        assert!(agent_shape("service", false, None).is_ok());
        assert!(agent_shape("human", false, None).is_ok());
        assert!(agent_shape("human", true, Some("owner")).is_err());
        assert!(agent_shape("service", true, None).is_err());
        assert!(agent_shape("service", false, Some("owner")).is_err());
        assert!(agent_shape("human", false, Some("owner")).is_err());
    }

    #[test]
    fn a_membership_may_not_confer_more_than_the_caller_holds_there() {
        let config = config();
        let ctx = ctx_for(team_admin_of("t"));
        // A plain member confers nothing the team_admin does not hold.
        assert!(require_grantable(&ctx, &config, "t", &user("member"), None).is_none());
        // An `all`-scoped base role confers nothing *by the membership*: it
        // already covered this team before the user joined it.
        assert!(require_grantable(&ctx, &config, "t", &user("admin"), None).is_none());
        // A team-scoped base role does, and it is the case with no override
        // to inspect — the hole the check closes.
        let mut config = config;
        config.custom_roles.insert(
            "config-editor".to_owned(),
            serde_json::json!({"config:write": "team"}),
        );
        let denied = require_grantable(&ctx, &config, "t", &user("config-editor"), None)
            .expect("a team-scoped base role the caller lacks escalates");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        // A base `team_admin` user added without a role hands out team_admin
        // in this team; the team_admin caller holds that, so it passes.
        assert!(require_grantable(&ctx, &config, "t", &user("team_admin"), None).is_none());
        // An override role that grants more than the caller holds there.
        assert!(
            require_grantable(&ctx, &config, "t", &user("member"), Some("team_admin")).is_none()
        );
        // The same base `team_admin` user, added *as* `member`, is a real
        // demotion: the override replaces the base role, so only a member's
        // personal grants remain and nothing escalates.
        assert!(
            require_grantable(&ctx, &config, "t", &user("team_admin"), Some("member")).is_none()
        );
        // Outside the caller's own team they hold nothing, so even the same
        // override escalates.
        assert!(
            require_grantable(&ctx, &config, "other", &user("member"), Some("team_admin"))
                .is_some()
        );
        // The master key holds everything at `all`, so it passes on merit.
        let master = ctx_for(Principal::master());
        assert!(require_grantable(&master, &config, "t", &user("admin"), None).is_none());
        // A scoped operator token with users:write but not keys:write cannot
        // apply the base role, but can demote it with an explicit `member`.
        let token = ctx_for(Principal {
            kind: PrincipalKind::Operator,
            user_id: Some("tok".to_owned()),
            custom_grants: Some([(Permission::UsersWrite, Scope::All)].into_iter().collect()),
            ..Principal::default()
        });
        assert!(require_grantable(&token, &config, "t", &user("team_admin"), None).is_some());
        assert!(
            require_grantable(&token, &config, "t", &user("team_admin"), Some("member")).is_none()
        );
        assert!(
            require_grantable(&token, &config, "t", &user("member"), Some("team_admin")).is_some()
        );
    }

    #[tokio::test]
    async fn role_assignment_and_credential_ceiling_block_privilege_escalation() {
        let config = config();
        let tenancy_only = Principal {
            kind: PrincipalKind::User,
            user_id: Some("tenancy-mgr".to_owned()),
            custom_grants: Some(
                [(Permission::TenancyWrite, Scope::All)]
                    .into_iter()
                    .collect(),
            ),
            ..Principal::default()
        };
        let ctx = ctx_for(tenancy_only.clone());
        // Cannot assign `admin` or `team_admin` when the caller only holds `tenancy:write`.
        assert_eq!(
            require_role_grantable(&ctx, &config, "admin")
                .expect("admin escalates")
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            require_role_grantable(&ctx, &config, "team_admin")
                .expect("team_admin escalates")
                .status(),
            StatusCode::FORBIDDEN
        );
        // Master key holds everything and passes.
        let master = ctx_for(Principal::master());
        assert!(require_role_grantable(&master, &config, "admin").is_none());

        // Credential grant ceiling (set_user_password / create_invite):
        // a `tenancy:write`-only caller cannot reset an `admin` user's password
        // or mint an invite for them (even if disabled), whereas master can.
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, spend, allow_non_eu) VALUES ('org', 'Org', 0, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, type, role, org_id, disabled) \
             VALUES ('superadmin', 'a@e.com', 'human', 'admin', 'org', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        let denied = check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &tenancy_only,
            "superadmin",
            "set a password for",
            TargetCeiling::Credential,
            "req-1",
        )
        .await
        .expect_err("tenancy-only caller must not reset an admin password");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &Principal::master(),
            "superadmin",
            "set a password for",
            TargetCeiling::Credential,
            "req-2",
        )
        .await
        .expect("master passes");
        tx.rollback().await;
    }

    /// A migrated in-memory db with the fixture org and two teams, for the
    /// user-ceiling tests: the rule reads `users.role` and every
    /// `team_membership` row, so both must be seedable.
    async fn user_ceiling_db() -> (sqlx::SqlitePool, einfachllm_core::auth::Db) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = einfachllm_core::auth::Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, spend, allow_non_eu) VALUES ('org', 'Org', 0, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        for team in ["a", "b"] {
            sqlx::query("INSERT INTO teams (id, org_id, name, spend) VALUES (?, 'org', ?, 0)")
                .bind(team)
                .bind(team)
                .execute(&pool)
                .await
                .unwrap();
        }
        (pool, db)
    }

    async fn insert_user_row(pool: &sqlx::SqlitePool, id: &str, role: &str, disabled: bool) {
        sqlx::query(
            "INSERT INTO users (id, email, type, role, org_id, disabled) \
             VALUES (?, ?, 'human', ?, 'org', ?)",
        )
        .bind(id)
        .bind(format!("{id}@e.com"))
        .bind(role)
        .bind(disabled)
        .execute(pool)
        .await
        .unwrap();
    }

    /// A membership row; `role = None` means the base role applies there.
    async fn insert_membership(
        pool: &sqlx::SqlitePool,
        team: &str,
        user_id: &str,
        role: Option<&str>,
    ) {
        sqlx::query("INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, ?)")
            .bind(team)
            .bind(user_id)
            .bind(role)
            .execute(pool)
            .await
            .unwrap();
    }

    /// A caller granted only global `tenancy:write` — the "user
    /// administrator" role an operator writes when it wants exactly that, and
    /// the shape the lifecycle ceiling must not break. It holds no read-only
    /// globals on purpose: `lifecycle_reach_beyond` ignores them, so this is
    /// the narrowest principal that can administer an ordinary member.
    fn tenancy_write_caller() -> Principal {
        Principal {
            kind: PrincipalKind::User,
            user_id: Some("tenancy-mgr".to_owned()),
            custom_grants: Some(
                [(Permission::TenancyWrite, Scope::All)]
                    .into_iter()
                    .collect(),
            ),
            ..Principal::default()
        }
    }

    /// A team lead, built the way a session builds one: base `member` plus a
    /// `team_admin` override on the membership in `team`.
    fn team_lead_of(team: &str) -> Principal {
        let team_roles: BTreeMap<String, Option<String>> =
            [(team.to_owned(), Some("team_admin".to_owned()))]
                .into_iter()
                .collect();
        einfachllm_core::adminauth::build_principal(
            "lead",
            "member",
            &team_roles,
            &einfachllm_core::rbac::CustomRoles::default(),
        )
    }

    /// A user's CURRENT role decides whether a `tenancy:write`-only caller may
    /// touch it: `admin` reaches every permission gateway-wide, so a caller
    /// who shapes tenancy but holds nothing else must not edit that account.
    #[tokio::test]
    async fn user_ceiling_refuses_a_tenancy_writer_once_the_current_role_is_admin() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        insert_user_row(&pool, "target", "admin", false).await;
        let mut tx = dbx::begin(&db).await.unwrap();
        let denied = check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &tenancy_write_caller(),
            "target",
            "edit",
            TargetCeiling::Lifecycle,
            "req-1",
        )
        .await
        .expect_err("tenancy:write alone must not dominate an admin");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        tx.rollback().await;
    }

    /// The same caller passes for a target whose current role is a plain
    /// `member`: a teamless member's remaining reach is `own`-scoped and names
    /// no team, so `reach_beyond` is empty — the ceiling rule, not
    /// `require_reach`, is what is being pinned here.
    #[tokio::test]
    async fn user_ceiling_passes_a_tenancy_writer_for_a_plain_member() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        insert_user_row(&pool, "member-target", "member", false).await;
        let caller = tenancy_write_caller();
        let mut tx = dbx::begin(&db).await.unwrap();
        check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &caller,
            "member-target",
            "edit",
            TargetCeiling::Lifecycle,
            "req-2",
        )
        .await
        .expect("a teamless member reaches nothing beyond a tenancy:write caller");
        tx.rollback().await;
    }

    /// The regression this rule exists for: the check must read the target's
    /// *effective* grants, not just `users.role`. The target is a base
    /// `member` — a `users.role`-only check would pass — but a per-team
    /// `team_admin` override in a team the caller does not lead reaches
    /// beyond them. Moving the same override into the caller's own team makes
    /// the same row pass.
    #[tokio::test]
    async fn user_ceiling_reads_per_team_role_overrides_not_just_the_users_role() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        insert_user_row(&pool, "target", "member", false).await;
        // Base `member`, `team_admin` inside team b.
        insert_membership(&pool, "b", "target", Some("team_admin")).await;
        let caller = team_lead_of("a");

        let mut tx = dbx::begin(&db).await.unwrap();
        let denied = check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &caller,
            "target",
            "edit",
            TargetCeiling::Lifecycle,
            "req-4",
        )
        .await
        .expect_err("a team_admin override in a team the caller does not lead reaches beyond");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(denied.into_body(), 1 << 16)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("users:write in team b"),
            "{parsed}"
        );
        tx.rollback().await;

        // The identical user, with the override inside the caller's own team.
        sqlx::query("UPDATE team_membership SET team_id = 'a' WHERE user_id = 'target'")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = dbx::begin(&db).await.unwrap();
        check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &caller,
            "target",
            "edit",
            TargetCeiling::Lifecycle,
            "req-5",
        )
        .await
        .expect("a team_admin override inside the caller's own team does not reach beyond");
        tx.rollback().await;
    }

    /// Self-service passes on identity alone: `reach_beyond` is empty when
    /// target and caller are the same user, whatever that user's role is, so
    /// nobody needs another permission to maintain their own account.
    #[tokio::test]
    async fn user_ceiling_allows_a_caller_to_target_their_own_row() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        // The row reaching farthest — and the caller still passes, because it
        // is their own row.
        insert_user_row(&pool, "tenancy-mgr", "admin", false).await;
        let caller = tenancy_write_caller();
        let mut tx = dbx::begin(&db).await.unwrap();
        check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &caller,
            "tenancy-mgr",
            "edit",
            TargetCeiling::Lifecycle,
            "req-6",
        )
        .await
        .expect("a caller always dominates their own account");
        tx.rollback().await;
    }

    /// A disabled row is still a row with grants: disabling is not a way
    /// around the ceiling, and re-enabling reaches the same current grants.
    #[tokio::test]
    async fn user_ceiling_still_applies_to_a_disabled_target() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        insert_user_row(&pool, "disabled-admin", "admin", true).await;
        let caller = tenancy_write_caller();
        for (action, request_id) in [
            ("disable", "req-7"),
            ("enable", "req-8"),
            ("delete", "req-9"),
        ] {
            let mut tx = dbx::begin(&db).await.unwrap();
            let denied = check_user_grant_ceiling_in_tx(
                &mut tx,
                &config,
                &caller,
                "disabled-admin",
                action,
                TargetCeiling::Lifecycle,
                request_id,
            )
            .await
            .expect_err("a disabled admin still reaches beyond a tenancy:write caller");
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            tx.rollback().await;
        }
    }

    /// The refusal is the admin error envelope: 403, the permission that
    /// reaches beyond named in the message, and the caller's request id
    /// echoed in both the body and `x-request-id`.
    #[tokio::test]
    async fn user_ceiling_refusal_names_the_reaching_permission_and_the_request_id() {
        let config = config();
        let (pool, db) = user_ceiling_db().await;
        insert_user_row(&pool, "target", "admin", false).await;
        let mut tx = dbx::begin(&db).await.unwrap();
        let denied = check_user_grant_ceiling_in_tx(
            &mut tx,
            &config,
            &tenancy_write_caller(),
            "target",
            "delete",
            TargetCeiling::Lifecycle,
            "conf-4_2_ab",
        )
        .await
        .expect_err("admin reaches beyond tenancy:write");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            denied
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok()),
            Some("conf-4_2_ab")
        );
        let body = axum::body::to_bytes(denied.into_body(), 1 << 16)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["type"], "permission_error");
        assert_eq!(parsed["error"]["request_id"], "conf-4_2_ab");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with("cannot delete 'target': their role reaches "),
            "{message}"
        );
        // Which permission, not just "some": an `all`-scoped grant is named as
        // such, so an operator can see why the write was refused.
        assert!(message.contains("keys:write:all"), "{message}");
        tx.rollback().await;
    }

    #[test]
    fn reach_gates_every_touched_team() {
        let ctx = ctx_for(team_admin_of("t"));
        assert!(require_reach(&ctx, &BTreeSet::from(["t".to_owned()])).is_none());
        let denied = require_reach(&ctx, &BTreeSet::from(["t".to_owned(), "x".to_owned()]))
            .expect("a team outside the reach is refused");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        // An all-scoped grant touches anything.
        assert!(require_reach(
            &ctx_for(Principal::master()),
            &BTreeSet::from(["x".to_owned()])
        )
        .is_none());
    }

    #[test]
    fn idp_managed_users_refuse_local_edits() {
        let ctx = ctx_for(Principal::master());
        let mut idp = user("member");
        idp.source = Some("scim".to_owned());
        let denied = require_idp_free(&ctx, &idp, "edit").expect("scim rows refuse edits");
        assert_eq!(denied.status(), StatusCode::CONFLICT);
        // A YAML-seeded (NULL) or locally created row is editable.
        assert!(require_idp_free(&ctx, &user("member"), "edit").is_none());
        let mut local = user("member");
        local.source = Some("local".to_owned());
        assert!(require_idp_free(&ctx, &local, "edit").is_none());
    }

    #[test]
    fn cascade_parses_bool_words() {
        let cascade = |raw: Option<&str>| {
            Cascade {
                cascade: raw.map(str::to_owned),
            }
            .value()
        };
        assert_eq!(cascade(None), Some(false));
        assert_eq!(cascade(Some("true")), Some(true));
        assert_eq!(cascade(Some("True")), Some(true));
        assert_eq!(cascade(Some("1")), Some(true));
        assert_eq!(cascade(Some("false")), Some(false));
        assert_eq!(cascade(Some("0")), Some(false));
        assert_eq!(cascade(Some("maybe")), None);
    }

    #[test]
    fn every_clearable_field_gets_a_null_of_its_own_type() {
        // `PATCH /admin/api/teams/{id}` with `{"clear":["rpm_limit"]}` answered
        // "database unavailable" on Postgres: the NULL was bound as text, and
        // `rpm_limit = $1` on an INTEGER column rejects it (42804). SQLite is
        // dynamically typed, so only a real Postgres run surfaced it. The
        // integer fields are gone; the REAL ones carry the same trap.
        // The money columns that were REAL are retired and refused by name;
        // every column left in the clearable set is text.
        let real: [&str; 0] = [];
        let text = [
            "limit_policy",
            "guardrail_policy",
            "budget_policy",
            "member_budget_policy",
            "member_limit_policy",
            "use_case",
            "risk_class",
            "owner",
            "contact",
        ];
        for field in text {
            assert!(matches!(cleared_value(field), Val::OptStr(None)), "{field}");
        }
        // The mapping is exhaustive over the clearable set, so a field added
        // later cannot silently fall back to the text NULL.
        let covered: Vec<&str> = real.iter().chain(text.iter()).copied().collect();
        assert_eq!(covered.len(), TEAM_CLEARABLE.len());
        for field in TEAM_CLEARABLE {
            assert!(covered.contains(&field), "{field} has no typed NULL");
        }
    }
}
