//! Agent provisioning for platforms: `PUT /admin/api/agents/{agent_id}`.
//!
//! An agent is a service user marked as one, with a human owner of its org
//! (`docs/api.md#agents`). A platform (a template, an
//! operator) creating agents needs one call it can re-run: this route creates
//! the agent, its team membership and its first key, or reports what already
//! stands. The identity is the org, the owner, the team and the A2A agent the
//! agent is reachable as (`a2a_agent`, held in the `agents` row). A re-run
//! with the same identity changes nothing and never mints a
//! second live key; a differing one is a 409 naming the fields, so a
//! reconciler changes them explicitly (`PATCH /admin/api/users/{id}`).
//!
//! The agent goes into a team of its own unless the body names an existing
//! team: under D11 an agent in a team of humans gets each human's full member
//! allowance, which is rarely what a platform wants.
//!
//! It needs global `tenancy:write` **and** global `keys:write`: it creates a
//! user and issues that user's key, and a caller that could do only one half
//! must not end up with the other. With both global, no scoped caller reaches
//! the route at all, so an existing agent's id is never confirmed to anyone
//! outside that reach.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use einfachllm_core::dbx::{self, Tx, Val};
use einfachllm_core::rbac::Permission;
use einfachllm_core::textfmt::quote;

use crate::admin_write::{
    bounded_expiry, insert_key, invalid_body, minted_key_json, open, resolve_delegation_client,
    resolve_workload, validate_key_scopes, workload_binding_taken, DelegationClientSpec, NewKey,
    WorkloadSpec, WriteCtx,
};
use crate::proxy::AppState;
use crate::tenancy_write::{
    agent_fields_shape, agent_shape, check_a2a_link, check_owner, finish, insert_agent,
    set_chain_only, set_delegation_teams, valid_entity_id, validate_team_fields,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentPut {
    org: String,
    owner: String,
    /// An existing team of the org to put the agent in.
    #[serde(default)]
    team: Option<String>,
    /// A team of its own, named after the agent (the default when `team` is
    /// absent).
    #[serde(default)]
    own_team: Option<OwnTeam>,
    /// The first key, applied when a key is minted.
    #[serde(default)]
    key: KeySpec,
    /// The A2A agent record the agent is reachable as. Part of the identity:
    /// a re-run compares it.
    #[serde(default)]
    a2a_agent: Option<String>,
    /// Applied when the agent is created; not compared on a re-run.
    #[serde(default)]
    description: Option<String>,
    /// Stage B: the teams whose members may delegate to the agent. Applied
    /// when the agent is created; not compared on a re-run.
    #[serde(default)]
    delegation_teams: Vec<String>,
    /// Stage C: the agent acts only within a chain. Applied when the agent
    /// is created; not compared on a re-run.
    #[serde(default)]
    chain_only: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OwnTeam {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    member_limit_policy: Option<String>,
    #[serde(default)]
    member_budget_policy: Option<String>,
    #[serde(default)]
    guardrail_policy: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct KeySpec {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    allowed_models: Vec<String>,
    #[serde(default)]
    allowed_mcp_servers: Vec<String>,
    #[serde(default)]
    allowed_mcp_tools: Vec<String>,
    #[serde(default)]
    allowed_a2a_agents: Vec<String>,
    #[serde(default)]
    ip_allowlist: Vec<String>,
    #[serde(default)]
    expires_at: Option<String>,
    /// A workload binding instead of a secret: the agent's workload token
    /// (a Kubernetes ServiceAccount token) is its credential.
    #[serde(default)]
    workload: Option<WorkloadSpec>,
    /// Stage B: the agent's client id at a delegation issuer.
    #[serde(default)]
    delegation_client: Option<DelegationClientSpec>,
}

/// The agent as it stands: what a re-run compares against.
struct Existing {
    is_agent: bool,
    org_id: String,
    owner: Option<String>,
    a2a_agent: Option<String>,
    member_of_team: bool,
}

/// What the body declares about the agent itself.
struct Declared<'a> {
    org: &'a str,
    owner: &'a str,
    a2a_agent: Option<&'a str>,
    description: Option<&'a str>,
    delegation_teams: &'a [String],
    chain_only: bool,
}

/// `PUT /admin/api/agents/{agent_id}` — create the agent, or report it.
pub async fn put_agent(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::TenancyWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::TenancyWrite).everything
        || !ctx.principal.reach(Permission::KeysWrite).everything
    {
        return ctx.detail(
            StatusCode::FORBIDDEN,
            "provisioning an agent requires global tenancy:write and keys:write",
        );
    }
    if let Some(resp) = crate::admin_write::removed_region_field(&ctx)
        .or_else(|| crate::admin_write::removed_nested_region_field(&ctx, "key"))
    {
        return resp;
    }
    let Ok(body) = ctx.parse::<AgentPut>() else {
        return invalid_body(&ctx);
    };
    if !valid_entity_id(&agent_id) {
        return invalid_body(&ctx);
    }
    if body.team.is_some() && body.own_team.is_some() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "name either team (an existing team) or own_team, not both",
        );
    }
    let own_team = match (&body.team, body.own_team) {
        (Some(_), _) => None,
        (None, own) => Some(own.unwrap_or_default()),
    };
    // A team of its own carries the agent's id.
    let team_id = body.team.clone().unwrap_or_else(|| agent_id.clone());
    let config = state.current_config();
    if let Err(detail) = agent_fields_shape(
        &config,
        true,
        body.a2a_agent.as_deref(),
        body.description.as_deref(),
    ) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let declared = Declared {
        org: &body.org,
        owner: &body.owner,
        a2a_agent: body.a2a_agent.as_deref(),
        description: body.description.as_deref(),
        delegation_teams: &body.delegation_teams,
        chain_only: body.chain_only,
    };
    if let Some(own) = &own_team {
        if let Err(detail) = validate_team_fields(
            &config,
            None,
            own.member_limit_policy.as_deref(),
            None,
            own.member_budget_policy.as_deref(),
            own.guardrail_policy.as_deref(),
            &[],
            None,
        ) {
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
        }
    }
    let key = &body.key;
    if let Err(detail) = validate_key_scopes(
        &config,
        Some(&key.allowed_models),
        Some(&key.allowed_mcp_servers),
        Some(&key.allowed_mcp_tools),
        Some(&key.allowed_a2a_agents),
        Some(&key.ip_allowlist),
    ) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail);
    }
    let now = Utc::now();
    let requested_expiry = match key.expires_at.as_deref() {
        None => None,
        Some(raw) => match crate::admin_write::parse_client_datetime(raw) {
            Some(at) => Some(at),
            None => return invalid_body(&ctx),
        },
    };
    let expires_at = match bounded_expiry(&config, requested_expiry, now) {
        Ok(at) => at,
        Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let workload = match key
        .workload
        .as_ref()
        .map(|spec| resolve_workload(&config, spec))
    {
        None => None,
        Some(Ok(binding)) => Some(binding),
        Some(Err(detail)) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let delegation_client = match key
        .delegation_client
        .as_ref()
        .map(|spec| resolve_delegation_client(&config, spec))
    {
        None => None,
        Some(Ok(binding)) => Some(binding),
        Some(Err(detail)) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let key_name = key.name.clone().unwrap_or_else(|| agent_id.clone());
    if key_name.is_empty() {
        return invalid_body(&ctx);
    }
    let new_key = NewKey {
        team_id: &team_id,
        user_id: &agent_id,
        name: &key_name,
        allowed_models: &key.allowed_models,
        allowed_mcp_servers: &key.allowed_mcp_servers,
        allowed_mcp_tools: &key.allowed_mcp_tools,
        allowed_a2a_agents: &key.allowed_a2a_agents,
        ip_allowlist: &key.ip_allowlist,
        audit_content: false,
        risk_class: None,
        use_case: None,
        expires_at,
        workload: workload
            .as_ref()
            .map(|(issuer, subject)| (issuer.as_str(), subject.as_str())),
        delegation_client: delegation_client
            .as_ref()
            .map(|(issuer, client)| (issuer.as_str(), client.as_str())),
        secret_holder: crate::admin_write::secret_holder(&ctx.principal),
    };

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    // Before the membership is read: a re-run may mint a key (see `create_key`).
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &agent_id)
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    let existing = match load_existing(&mut tx, &agent_id, &team_id).await {
        Ok(existing) => existing,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    if let Some(existing) = existing {
        return rerun(
            &state, &ctx, tx, &agent_id, &team_id, &declared, existing, &new_key,
        )
        .await;
    }
    match create(
        &state, &ctx, tx, &agent_id, &team_id, &declared, own_team, &new_key,
    )
    .await
    {
        Created::Done(resp) => resp,
        // A concurrent first call created the agent between the read and the
        // insert: answer as the re-run this call now is, not with a 500.
        Created::Raced => {
            let mut tx = match dbx::begin(&state.db).await {
                Ok(tx) => tx,
                Err(_) => return ctx.db_error(),
            };
            match load_existing(&mut tx, &agent_id, &team_id).await {
                Ok(Some(existing)) => {
                    rerun(
                        &state, &ctx, tx, &agent_id, &team_id, &declared, existing, &new_key,
                    )
                    .await
                }
                Ok(None) | Err(_) => abort(tx, ctx.db_error()).await,
            }
        }
    }
}

/// What `create` did: answered, or lost an insert to a concurrent call
/// (its transaction rolled back).
enum Created {
    Done(Response),
    Raced,
}

async fn abort(tx: Tx, resp: Response) -> Response {
    tx.rollback().await;
    resp
}

async fn abort_done(tx: Tx, resp: Response) -> Created {
    Created::Done(abort(tx, resp).await)
}

async fn load_existing(
    tx: &mut Tx,
    agent_id: &str,
    team_id: &str,
) -> Result<Option<Existing>, sqlx::Error> {
    let Some(row) = tx
        .fetch_optional(
            "SELECT u.org_id, a.user_id AS agent_id, a.owner_id, a.a2a_agent_id \
             FROM users u LEFT JOIN agents a ON a.user_id = u.id WHERE u.id = ?",
            &[Val::str(agent_id)],
        )
        .await?
    else {
        return Ok(None);
    };
    let member_of_team = tx
        .exists(
            "SELECT user_id FROM team_membership WHERE user_id = ? AND team_id = ?",
            &[Val::str(agent_id), Val::str(team_id)],
        )
        .await?;
    Ok(Some(Existing {
        is_agent: row.opt_string("agent_id").is_some(),
        org_id: row.string_("org_id"),
        owner: row.opt_string("owner_id"),
        a2a_agent: row.opt_string("a2a_agent_id"),
        member_of_team,
    }))
}

/// The agent exists: the same identity is a no-op that reports the live key
/// (or mints one when none is live any more); a differing one is a 409.
#[allow(clippy::too_many_arguments)]
async fn rerun(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    mut tx: Tx,
    agent_id: &str,
    team_id: &str,
    declared: &Declared<'_>,
    existing: Existing,
    new_key: &NewKey<'_>,
) -> Response {
    let (org, owner) = (declared.org, declared.owner);
    if !existing.is_agent {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                &format!("user {} exists and is not an agent", quote(agent_id)),
            ),
        )
        .await;
    }
    let mut differs: Vec<String> = Vec::new();
    if existing.org_id != org {
        differs.push(format!("org (is {})", quote(&existing.org_id)));
    }
    if existing.owner.as_deref() != Some(owner) {
        differs.push(format!(
            "owner (is {})",
            existing
                .owner
                .as_deref()
                .map_or_else(|| "none".to_owned(), quote)
        ));
    }
    if existing.a2a_agent.as_deref() != declared.a2a_agent {
        differs.push(format!(
            "a2a_agent (is {})",
            existing
                .a2a_agent
                .as_deref()
                .map_or_else(|| "none".to_owned(), quote)
        ));
    }
    if !existing.member_of_team {
        differs.push(format!("team (not a member of {})", quote(team_id)));
    }
    if !differs.is_empty() {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "agent {} exists and differs: {}; change it with PATCH /admin/api/users/{}",
                    quote(agent_id),
                    differs.join(", "),
                    agent_id
                ),
            ),
        )
        .await;
    }
    // While the owner is disabled the agent's keys do not authenticate:
    // reporting one as live, or minting one, would tell a reconciler the
    // agent works when it does not.
    let owner_disabled = match tx
        .fetch_optional(
            "SELECT disabled FROM users WHERE id = ?",
            &[Val::str(owner)],
        )
        .await
    {
        Ok(row) => row.is_some_and(|row| row.bool_("disabled")),
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    if owner_disabled {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                &format!(
                    "owner {} of agent {} is disabled, so its keys do not authenticate; \
                     enable the owner or give the agent another with PATCH /admin/api/users/{}",
                    quote(owner),
                    quote(agent_id),
                    agent_id
                ),
            ),
        )
        .await;
    }
    let now = Utc::now();
    let ts = tx.ts_placeholder();
    let live = match tx
        .fetch_optional(
            &format!(
                "SELECT id, prefix, name FROM api_keys WHERE user_id = ? AND team_id = ? \
                 AND revoked = ? AND (expires_at IS NULL OR expires_at > {ts}) \
                 ORDER BY created_at, id LIMIT 1"
            ),
            &[
                Val::str(agent_id),
                Val::str(team_id),
                Val::Bool(false),
                tx.ts_value(now),
            ],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    // `outcome` tells a reconciler what this call did: `unchanged` (the
    // live key is reported without its secret) or `key_issued`.
    let body = |outcome: &str, key: serde_json::Value| {
        json!({"id": agent_id, "org": org, "owner": owner, "team": team_id,
               "a2a_agent": declared.a2a_agent, "outcome": outcome, "key": key})
    };
    if let Some(row) = live {
        tx.rollback().await;
        return ctx.json(body(
            "unchanged",
            json!({
                "id": row.string_("id"),
                "prefix": row.string_("prefix"),
                "name": row.string_("name"),
            }),
        ));
    }
    // Every key was revoked or has expired: the agent gets a new one, shown
    // once like any mint.
    if let Some(resp) = binding_conflict(ctx, &mut tx, new_key).await {
        return abort(tx, resp).await;
    }
    let (key_id, secret) = match insert_key(&mut tx, new_key, now).await {
        Ok(minted) => minted,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(state, "key.mint", &key_id, Some(team_id));
    ctx.json(body(
        "key_issued",
        minted_key_json(&key_id, new_key.name, secret.as_deref(), new_key),
    ))
}

/// A workload key whose binding another key holds: the 409 to answer with.
async fn binding_conflict(ctx: &WriteCtx, tx: &mut Tx, new_key: &NewKey<'_>) -> Option<Response> {
    let (issuer, subject) = new_key.workload?;
    let hashed = einfachllm_core::workload::binding_hash(issuer, subject);
    match workload_binding_taken(tx, ctx, &hashed).await {
        Ok(None) => None,
        Ok(Some(detail)) => Some(ctx.detail(StatusCode::CONFLICT, &detail)),
        Err(_) => Some(ctx.db_error()),
    }
}

/// The agent does not exist: its team (when its own), the service user, the
/// membership and the first key, in one transaction.
#[allow(clippy::too_many_arguments)]
async fn create(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    mut tx: Tx,
    agent_id: &str,
    team_id: &str,
    declared: &Declared<'_>,
    own_team: Option<OwnTeam>,
    new_key: &NewKey<'_>,
) -> Created {
    let (org, owner) = (declared.org, declared.owner);
    match tx
        .exists(
            "SELECT id FROM organizations WHERE id = ?",
            &[Val::str(org)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return abort_done(
                tx,
                ctx.detail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("unknown organization {}", quote(org)),
                ),
            )
            .await
        }
        Err(_) => return abort_done(tx, ctx.db_error()).await,
    }
    // Shape first (an agent is a service user with an owner), then the owner.
    if let Err(detail) = agent_shape("service", true, Some(owner)) {
        return abort_done(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await;
    }
    match check_owner(&mut tx, agent_id, org, owner).await {
        Ok(Ok(())) => {}
        Ok(Err(detail)) => {
            return abort_done(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await
        }
        Err(_) => return abort_done(tx, ctx.db_error()).await,
    }
    if let Some(a2a) = declared.a2a_agent {
        match check_a2a_link(&mut tx, agent_id, a2a).await {
            Ok(None) => {}
            Ok(Some(detail)) => {
                return abort_done(tx, ctx.detail(StatusCode::CONFLICT, &detail)).await
            }
            Err(_) => return abort_done(tx, ctx.db_error()).await,
        }
    }
    let team_org = match tx
        .fetch_optional(
            "SELECT org_id FROM teams WHERE id = ?",
            &[Val::str(team_id)],
        )
        .await
    {
        Ok(row) => row.map(|row| row.string_("org_id")),
        Err(_) => return abort_done(tx, ctx.db_error()).await,
    };
    match (&own_team, team_org) {
        (Some(_), Some(_)) => {
            // A concurrent first call may have created the agent, and with
            // it this team, since this call found no agent: that call won the
            // race, and this one answers as a re-run. Only a team that is
            // not the agent's own creation is a conflict.
            match tx
                .exists("SELECT id FROM users WHERE id = ?", &[Val::str(agent_id)])
                .await
            {
                Ok(true) => {
                    tx.rollback().await;
                    return Created::Raced;
                }
                Ok(false) => {}
                Err(_) => return abort_done(tx, ctx.db_error()).await,
            }
            return abort_done(
                tx,
                ctx.detail(
                    StatusCode::CONFLICT,
                    &format!(
                        "team {} exists; name it as team to put the agent in it",
                        quote(team_id)
                    ),
                ),
            )
            .await;
        }
        (None, None) => {
            return abort_done(
                tx,
                ctx.detail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("unknown team {}", quote(team_id)),
                ),
            )
            .await
        }
        (None, Some(team_org)) if team_org != org => {
            return abort_done(
                tx,
                ctx.detail(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!(
                        "team {} belongs to org {}, not {}",
                        quote(team_id),
                        quote(&team_org),
                        quote(org)
                    ),
                ),
            )
            .await
        }
        _ => {}
    }
    if let Some(own) = &own_team {
        let json = tx.json_placeholder();
        let inserted = tx
            .execute(
                &format!(
                    "INSERT INTO teams (id, org_id, name, spend, annex_iii, audit_content, \
                     allow_content_export_langfuse, allowed_models, member_limit_policy, \
                     member_budget_policy, guardrail_policy) VALUES (?, ?, ?, 0.0, ?, ?, ?, {json}, ?, ?, ?)"
                ),
                &[
                    Val::str(team_id),
                    Val::str(org),
                    Val::str(own.name.as_deref().unwrap_or(agent_id)),
                    Val::Bool(false),
                    Val::Bool(false),
                    Val::Bool(false),
                    Val::str("[]"),
                    Val::opt_str(own.member_limit_policy.clone()),
                    Val::opt_str(own.member_budget_policy.clone()),
                    Val::opt_str(own.guardrail_policy.clone()),
                ],
            )
            .await
            .is_ok();
        if !inserted {
            tx.rollback().await;
            return Created::Raced;
        }
    }
    let revoked_ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    let inserted = tx
        .execute(
            &format!(
                "INSERT INTO users (id, org_id, type, role, email, source, disabled, external_id, session_revoked_at) \
                 VALUES (?, ?, ?, ?, NULL, NULL, ?, NULL, {revoked_ts})"
            ),
            &[
                Val::str(agent_id),
                Val::str(org),
                Val::str("service"),
                Val::str("member"),
                Val::Bool(false),
                now,
            ],
        )
        .await
        .is_ok()
        && insert_agent(
            &mut tx,
            agent_id,
            owner,
            declared.a2a_agent,
            declared.description,
        )
        .await
        .is_ok()
        && tx
            .execute(
                "INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, NULL)",
                &[Val::str(team_id), Val::str(agent_id)],
            )
            .await
            .is_ok();
    if !inserted {
        tx.rollback().await;
        return Created::Raced;
    }
    if !declared.delegation_teams.is_empty() {
        match set_delegation_teams(&mut tx, agent_id, org, declared.delegation_teams).await {
            Ok(Ok(())) => {}
            Ok(Err(detail)) => {
                return abort_done(tx, ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail)).await
            }
            Err(_) => return abort_done(tx, ctx.db_error()).await,
        }
    }
    if declared.chain_only && set_chain_only(&mut tx, agent_id, true).await.is_err() {
        return abort_done(tx, ctx.db_error()).await;
    }
    if let Some(resp) = binding_conflict(ctx, &mut tx, new_key).await {
        return abort_done(tx, resp).await;
    }
    let (key_id, secret) = match insert_key(&mut tx, new_key, Utc::now()).await {
        Ok(minted) => minted,
        Err(_) => return abort_done(tx, ctx.db_error()).await,
    };
    if let Err(resp) = finish(
        state,
        ctx,
        tx,
        "agent.provision",
        agent_id,
        Some(team_id),
        &[],
        &[agent_id.to_owned()],
    )
    .await
    {
        return Created::Done(resp);
    }
    if own_team.is_some() {
        ctx.audit(state, "team.create", team_id, Some(team_id));
    }
    ctx.audit(state, "user.create", agent_id, None);
    ctx.audit(state, "key.mint", &key_id, Some(team_id));
    Created::Done(ctx.created(json!({
        "id": agent_id, "org": org, "owner": owner, "team": team_id,
        "a2a_agent": declared.a2a_agent, "outcome": "created",
        "key": minted_key_json(&key_id, new_key.name, secret.as_deref(), new_key),
    })))
}
