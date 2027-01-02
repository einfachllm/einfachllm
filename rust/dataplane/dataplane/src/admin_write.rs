//! The admin **write** surface: API key lifecycle, user disable/enable and
//! operator tokens. Tenancy authoring lives
//! in the sibling [`crate::tenancy_write`] module and shares this module's
//! plumbing.
//!
//! Three properties decide whether the port is correct:
//!
//! - **Same rows.** A key minted here is a row the gateway would have
//!   written, byte for byte: `ein_` + 32 CSPRNG bytes url-safe, SHA-256
//!   stored, a 12-character display prefix, the JSON list columns spelled the
//!   way `json.dumps` spells them, so a key minted by the gateway keeps
//!   authenticating here.
//! - **Same events.** Every mutation queues its `pg_notify` *inside* the
//!   transaction, so a peer pod drops the key from its cache exactly when
//!   the write commits — no TTL wait, no lost notification (the
//!   post-commit variant would be rolled back with the session).
//! - **Same denials.** Authorization reads the verified principal's
//!   `reach()`, never a field of the request body, and the role-escalation
//!   rules are `membership_conferred` /
//!   `escalating_grants`, not a re-derivation.
//!
//! A body the request model rejects (an unknown field, a wrong type, a
//! violated `min_length`/`ge` bound) is answered 422 before any row is
//! written, so nothing is half-applied.

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::DpConfig;
use einfachllm_core::dbx::{self, Tx, Val};
use einfachllm_core::errors::detail_response;
use einfachllm_core::events;
use einfachllm_core::keys;
use einfachllm_core::policy::scopes;
use einfachllm_core::rbac::{Permission, Principal, PrincipalKind};
use einfachllm_core::textfmt::{quote, quote_list};

use crate::admin_api::{db_unavailable, json_response, require};
use crate::proxy::AppState;

/// The reserved opt-out from `settings.default_limit_policies`
/// (`schema.UNLIMITED_POLICY`): always a valid reference, never definable.
pub(crate) const UNLIMITED_POLICY: &str = "unlimited";

/// AI Act classifications a key or team may carry (`schema.RiskClass`).
pub(crate) const RISK_CLASSES: [&str; 3] = ["high", "limited", "minimal"];

// --------------------------------------------------------------------------- //
// shared plumbing
// --------------------------------------------------------------------------- //

/// One authenticated admin write request: the verified principal, the
/// request head and the buffered body.
pub(crate) struct WriteCtx {
    pub principal: Principal,
    pub request_id: String,
    pub parts: Parts,
    pub body: Bytes,
}

/// Authenticate, authorize and buffer the body — in that order: the
/// permission check runs before the body is looked at, so a caller without
/// the permission gets 403 whatever they sent.
pub(crate) async fn open(
    state: &Arc<AppState>,
    req: Request,
    permission: Permission,
) -> Result<WriteCtx, Response> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    let ctx = require(state, &parts.headers, &path, permission).await?;
    if einfachllm_core::adminauth::is_mutating_method(&parts.method) {
        crate::admin_api::enforce_cookie_csrf(
            state,
            &ctx.principal.actor(),
            ctx.from_cookie,
            &parts.headers,
            &path,
            &ctx.request_id,
        )?;
    }
    // Bounded like every other buffered body: any principal holding the
    // permission reaches this read, and an admin write is never larger than
    // a request body is allowed to be.
    let cap = state.current_config().max_request_body_bytes;
    let body = axum::body::to_bytes(body, cap).await.map_err(|_| {
        detail_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body unreadable or too large",
            &ctx.request_id,
        )
    })?;
    Ok(WriteCtx {
        principal: ctx.principal,
        request_id: ctx.request_id,
        parts,
        body,
    })
}

impl WriteCtx {
    /// Parse the body into its request model. `Err` is answered with a 422.
    pub(crate) fn parse<T: DeserializeOwned>(&self) -> Result<T, ()> {
        serde_json::from_slice(&self.body).map_err(|_| ())
    }

    /// Parse a body the gateway treats as optional (`body: Model | None =
    /// None`): absent or empty means the defaults apply.
    pub(crate) fn parse_optional<T: DeserializeOwned + Default>(&self) -> Result<T, ()> {
        if self.body.is_empty() {
            return Ok(T::default());
        }
        self.parse()
    }

    pub(crate) fn detail(&self, status: StatusCode, detail: &str) -> Response {
        detail_response(status, detail, &self.request_id)
    }

    pub(crate) fn json(&self, value: Value) -> Response {
        json_response(value, &self.request_id)
    }

    pub(crate) fn created(&self, value: Value) -> Response {
        let mut resp = json_response(value, &self.request_id);
        *resp.status_mut() = StatusCode::CREATED;
        resp
    }

    pub(crate) fn db_error(&self) -> Response {
        db_unavailable(&self.request_id)
    }

    /// Queue one error-status row: a refused
    /// reload — the same row, reported to a SIEM at warning severity.
    pub(crate) fn audit_error(&self, state: &AppState, action: &str, target: &str) {
        state.audit.record(AuditEvent::new_error(
            self.principal.actor(),
            action.to_owned(),
            target.to_owned(),
            self.request_id.clone(),
        ));
    }

    /// Queue one audit row.
    pub(crate) fn audit(&self, state: &AppState, action: &str, target: &str, team: Option<&str>) {
        state.audit.record(self.audit_event(action, target, team));
    }

    /// Queue one audit row that says more than its action and target.
    pub(crate) fn audit_with(
        &self,
        state: &AppState,
        action: &str,
        target: &str,
        team: Option<&str>,
        detail: &Value,
    ) {
        state
            .audit
            .record(self.audit_event(action, target, team).with_detail(detail));
    }

    /// A write that reached here succeeded.
    fn audit_event(&self, action: &str, target: &str, team: Option<&str>) -> AuditEvent {
        AuditEvent::new(
            self.principal.actor(),
            action.to_owned(),
            target.to_owned(),
            self.request_id.clone(),
        )
        .for_team(team.unwrap_or_default())
    }
}

/// What the audit log says about a new credential: its name and when it stops
/// working (`null` = never).
fn key_detail(name: &str, expires_at: Option<DateTime<Utc>>) -> Value {
    serde_json::json!({"name": name, "expires_at": expires_at.map(utc_timestamp)})
}

/// A body the request model cannot parse: 422 with a plain detail. Only
/// ever reached before a row is written.
/// The per-minute key fields an older release accepted. They are limit
/// policies now; see [`removed_limit_field`].
pub(crate) const REMOVED_KEY_LIMITS: &[&str] = &[
    "rate_limit",
    "tpm_limit",
    "mcp_rate_limit",
    "a2a_rate_limit",
];

/// A key's inline money column. Keys carry no budget any more (D4/D5):
/// limits belong to the team member, so the ceiling follows every key that
/// member mints instead of one key at a time.
pub(crate) const REMOVED_KEY_BUDGETS: &[&str] = &["budget_limit"];

/// A body naming a removed per-minute field gets a 422 that says where the
/// ceiling went, rather than the generic unknown-field refusal — a client
/// written against an older release learns what to change. A `clear` list
/// naming one (the tenancy sync's spelling of "set to null") counts too.
pub(crate) fn removed_limit_field(ctx: &WriteCtx, fields: &[&str]) -> Option<Response> {
    removed_field(
        ctx,
        fields,
        "per-minute ceilings are limit policies",
        "limit_policy",
    )
}

/// A key's own rate-policy reference. Keys carry no limits (D4): the
/// ceiling belongs to the team member, so a key could otherwise be given a
/// different allowance than its owner, one key at a time.
pub(crate) const REMOVED_KEY_POLICY: &[&str] = &["limit_policy"];

/// A body naming a key's retired `limit_policy` gets a 422 that points at the
/// team member's policies.
pub(crate) fn removed_key_policy_field(ctx: &WriteCtx) -> Option<Response> {
    removed_field(
        ctx,
        REMOVED_KEY_POLICY,
        "a key carries no limits, they belong to the team member",
        "the team's member_limit_policy and member_budget_policy",
    )
}

/// The inline money columns that became `budget` policies, with the field
/// that replaced each. The write paths refuse them so a client written
/// against an older release is told where the money went.
pub(crate) fn removed_budget_field(ctx: &WriteCtx, fields: &[&str]) -> Option<Response> {
    removed_field(
        ctx,
        fields,
        "money ceilings are budget policies",
        "budget_policy",
    )
}

/// One removed field, and where its ceiling lives now. `what` names the new
/// kind, `field` the reference that replaces it.
fn removed_field(ctx: &WriteCtx, fields: &[&str], what: &str, field: &str) -> Option<Response> {
    let body: Value = serde_json::from_slice(&ctx.body).ok()?;
    let object = body.as_object()?;
    let cleared = object
        .get("clear")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    let removed = fields
        .iter()
        .find(|name| object.contains_key(**name) || cleared.contains(name))?;
    Some(ctx.detail(
        StatusCode::UNPROCESSABLE_ENTITY,
        &format!("{removed} was removed: {what} — reference one with {field}"),
    ))
}

/// The retired `allow_non_eu` switch (on keys, agents and orgs): refused by
/// name, so a client written against an older release is told what replaced
/// it — an organization's region list, or the deployment default.
pub(crate) fn removed_region_field(ctx: &WriteCtx) -> Option<Response> {
    let body: Value = serde_json::from_slice(&ctx.body).ok()?;
    body.as_object()?.contains_key("allow_non_eu").then(|| {
        ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "allow_non_eu was removed: regions are opened per organization \
             (allowed_regions) or deployment-wide (settings open_regions)",
        )
    })
}

/// Same retired-field refusal for a nested object (e.g. `key.allow_non_eu`
/// on `PUT /admin/api/agents/{agent_id}`).
pub(crate) fn removed_nested_region_field(ctx: &WriteCtx, parent: &str) -> Option<Response> {
    let body: Value = serde_json::from_slice(&ctx.body).ok()?;
    body.get(parent)?
        .as_object()?
        .contains_key("allow_non_eu")
        .then(|| {
            ctx.detail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "allow_non_eu was removed: regions are opened per organization \
                 (allowed_regions) or deployment-wide (settings open_regions)",
            )
        })
}

pub(crate) fn invalid_body(ctx: &WriteCtx) -> Response {
    ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, "invalid request body")
}

pub(crate) use einfachllm_core::textfmt::utc_timestamp;

/// Read a `DateTime(timezone=True)` column back as an instant plus whether
/// the backend stored it with an offset. SQLite stores the zoneless
/// `YYYY-MM-DD HH:MM:SS[.ffffff]` string and reads it back naive; Postgres
/// stores `timestamptz` and reads it back aware.
pub(crate) fn parse_stored_ts(raw: &str) -> Option<(DateTime<Utc>, bool)> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    // Postgres, selected through `pg_ts_text`: an explicit UTC offset.
    if let Ok(parsed) = DateTime::parse_from_rfc3339(&text.replacen(' ', "T", 1)) {
        return Some((parsed.with_timezone(&Utc), true));
    }
    let naive = text.replacen(' ', "T", 1);
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(parsed) = chrono::NaiveDateTime::parse_from_str(&naive, format) {
            return Some((parsed.and_utc(), false));
        }
    }
    None
}

/// Select a `DateTime(timezone=True)` column as text this module can parse
/// back: SQLite's stored string as it is, Postgres rendered with its offset.
pub(crate) fn ts_text(postgres: bool, expr: &str, alias: &str) -> String {
    if postgres {
        format!(
            "to_char({expr} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US+00:00') AS {alias}"
        )
    } else {
        format!("{expr} AS {alias}")
    }
}

/// Parse a client-supplied datetime: ISO-8601, with or without an offset. A naive value is
/// read as UTC (naive datetimes are ambiguous on Postgres,
/// so the gateway pins them to UTC).
pub(crate) fn parse_client_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let text = raw.trim();
    if let Ok(parsed) = DateTime::parse_from_rfc3339(text) {
        return Some(parsed.with_timezone(&Utc));
    }
    let text = text.replacen(' ', "T", 1);
    if let Ok(parsed) = DateTime::parse_from_rfc3339(&text) {
        return Some(parsed.with_timezone(&Utc));
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"] {
        if let Ok(parsed) = chrono::NaiveDateTime::parse_from_str(&text, format) {
            return Some(parsed.and_utc());
        }
    }
    chrono::NaiveDate::parse_from_str(&text, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d| d.and_utc())
}

/// A field that may be absent, present-and-null, or present with a value —
/// the distinction the PATCH bodies need
/// (an absent field stays unchanged, an explicit `null` clears).
pub(crate) type Patch<T> = Option<Option<T>>;

pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Patch<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

// --------------------------------------------------------------------------- //
// config-reference validation
// --------------------------------------------------------------------------- //

/// A limit policy reference must name a policy record (active or not) or the
/// reserved opt-out.
pub(crate) fn validate_limit_policy(config: &DpConfig, name: Option<&str>) -> Result<(), String> {
    let Some(name) = name else { return Ok(()) };
    if name == UNLIMITED_POLICY || config.limit_policy_order.iter().any(|n| n == name) {
        return Ok(());
    }
    Err(format!(
        "unknown limit_policy {}: no limit policy of that name exists",
        quote(name)
    ))
}

/// A named `budget` policy must exist, and its windows must be measurable at
/// `scope` (`member` | `team` | `org` | `model` | `provider`): a lifetime
/// window needs a running counter or a period-less sum, which only the
/// tenancy scopes have. The reserved opt-out is accepted on the member scope
/// only, where it opts a team's members out of the member-budget default.
pub(crate) fn validate_budget_policy(
    config: &DpConfig,
    name: Option<&str>,
    scope: &str,
) -> Result<(), String> {
    let Some(name) = name else { return Ok(()) };
    if name == UNLIMITED_POLICY {
        return if scope == "member" {
            Ok(())
        } else {
            Err(format!(
                "{} opts members out of the member budget default; it is not a budget for {scope}",
                quote(UNLIMITED_POLICY)
            ))
        };
    }
    if !config.budget_policy_order.iter().any(|n| n == name) {
        return Err(format!(
            "unknown budget_policy {}: no budget policy of that name exists",
            quote(name)
        ));
    }
    match config.budget_policies.get(name) {
        Some(body) => einfachllm_core::policy::budget::validate_for_scope(body, scope)
            .map_err(|message| format!("budget policy {}: {message}", quote(name))),
        // No active version: legal, and it enforces nothing until one is.
        None => Ok(()),
    }
}

/// A rate policy may be attached at `scope`, and which of its dimensions the
/// scope ignores there.
///
/// `validate_limit_policy` already proved the name resolves; this adds the
/// part the admin cannot see for themselves: a policy whose dimensions are
/// all inert at that scope enforced nothing and is refused
/// ([`scopes::check_attachment`]), and one that merely loses some dimensions
/// comes back with a warning naming each. `None` and the `unlimited` opt-out
/// attach nothing and are always fine.
pub(crate) fn check_policy_attachment(
    config: &DpConfig,
    name: Option<&str>,
    scope: scopes::AttachScope,
) -> Result<Vec<String>, String> {
    let Some(name) = name.filter(|name| *name != UNLIMITED_POLICY) else {
        return Ok(Vec::new());
    };
    // A name without an active version enforces nothing, which the admin has
    // already been told by the resolver docs; there is no body to judge, so
    // the attachment is legal and carries no dimension warning.
    let Some(policy) = config.limit_policies.get(name) else {
        return Ok(Vec::new());
    };
    // The snapshot policy is the same record as the stored body; convert so
    // one function decides what a scope reads.
    let body = einfachllm_core::policy::LimitBody {
        rpm: policy.rpm,
        tpm: policy.tpm,
        successful_rpm: policy.successful_rpm,
    };
    scopes::check_attachment(name, &body, scope)
}

/// A named guardrail policy must exist in the config.
pub(crate) fn validate_guardrail_policy(
    config: &DpConfig,
    name: Option<&str>,
) -> Result<(), String> {
    let Some(name) = name else { return Ok(()) };
    if config.guardrail_policies.iter().any(|p| p == name) {
        return Ok(());
    }
    Err(format!(
        "unknown guardrail_policy {}: not defined in settings.guardrail_policies",
        quote(name)
    ))
}

/// Allowed-model entries must be access groups, model
/// names and alias names, which is exactly the snapshot's group list plus
/// every public name it carries.
pub(crate) fn validate_allowed_models(config: &DpConfig, entries: &[String]) -> Result<(), String> {
    let mut unknown: Vec<String> = entries
        .iter()
        .filter(|entry| {
            !config.models.contains_key(*entry) && !config.access_groups.contains(entry)
        })
        .cloned()
        .collect();
    unknown.sort();
    unknown.dedup();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(format!(
        "unknown allowed_models entries {}: each must be an access group, \
         model name, or alias name",
        unknown
            .iter()
            .map(|u| quote(u))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// One IP allowlist entry: a bare address or
/// a CIDR network, either family.
fn parse_cidr(entry: &str) -> Result<(), String> {
    // One message for every malformed form — a bad address, a bad prefix,
    // or trailing whitespace. Host bits may be set (`10.0.0.1/8`).
    let bad = || {
        format!(
            "invalid CIDR or IP {}: expected an IPv4 or IPv6 address or network",
            quote(entry)
        )
    };
    let Some((addr, prefix)) = entry.split_once('/') else {
        return entry.parse::<IpAddr>().map(|_| ()).map_err(|_| bad());
    };
    let addr: IpAddr = addr.parse().map_err(|_| bad())?;
    let bits = if addr.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = prefix.parse().map_err(|_| bad())?;
    if prefix > bits {
        return Err(bad());
    }
    Ok(())
}

/// The mint/PATCH allowlist checks, shared so the two authoring surfaces
/// cannot drift. `None` = the field is not being
/// set; an empty list is a real value ("all"). Returns the gateway's 400
/// detail string.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_key_scopes(
    config: &DpConfig,
    allowed_models: Option<&Vec<String>>,
    allowed_mcp_servers: Option<&Vec<String>>,
    allowed_mcp_tools: Option<&Vec<String>>,
    allowed_a2a_agents: Option<&Vec<String>>,
    ip_allowlist: Option<&Vec<String>>,
) -> Result<(), String> {
    if let Some(models) = allowed_models {
        // Fail loudly on typo'd model names rather than silently locking the
        // client out. Every public name is a snapshot key (models + aliases).
        let unknown: Vec<String> = models
            .iter()
            .filter(|m| !config.models.contains_key(*m))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "unknown models in allowed_models: {}",
                quote_list(&unknown)
            ));
        }
    }
    if let Some(servers) = allowed_mcp_servers {
        let unknown: Vec<String> = servers
            .iter()
            .filter(|s| !config.mcp_servers.contains(s))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "unknown MCP servers in allowed_mcp_servers: {}",
                quote_list(&unknown)
            ));
        }
    }
    if let Some(patterns) = allowed_mcp_tools {
        // A pattern without the `__` separator, or with a typo'd literal
        // server prefix, would silently match nothing — rejected like an
        // unknown model name.
        let bad: Vec<String> = patterns
            .iter()
            .filter(|pattern| match pattern.split_once("__") {
                None => true,
                Some((prefix, _)) => {
                    let literal = !prefix.contains(['*', '?', '[']);
                    literal && !config.mcp_servers.contains(&prefix.to_owned())
                }
            })
            .cloned()
            .collect();
        if !bad.is_empty() {
            return Err(format!(
                "invalid patterns in allowed_mcp_tools (want 'server__tool', with a \
                 configured server id before the '__'): {}",
                quote_list(&bad)
            ));
        }
    }
    if let Some(agents) = allowed_a2a_agents {
        let unknown: Vec<String> = agents
            .iter()
            .filter(|a| !config.a2a_agents.contains(a))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "unknown A2A agents in allowed_a2a_agents: {}",
                quote_list(&unknown)
            ));
        }
    }
    if let Some(entries) = ip_allowlist {
        for entry in entries {
            parse_cidr(entry)?;
        }
    }
    Ok(())
}

/// Normalize to UTC and bound by the lifetime policy
///. A missing expiry defaults to the maximum; one beyond the cap is
/// rejected, never silently clamped.
pub(crate) fn bounded_expiry(
    config: &DpConfig,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, String> {
    let Some(max_days) = config.max_key_lifetime_days else {
        return Ok(expires_at);
    };
    let latest = now + Duration::days(max_days);
    match expires_at {
        None => Ok(Some(latest)),
        Some(at) if at > latest => Err(format!(
            "expires_at exceeds the maximum key lifetime of {max_days} days"
        )),
        Some(at) => Ok(Some(at)),
    }
}

// --------------------------------------------------------------------------- //
// POST /admin/keys — mint
// --------------------------------------------------------------------------- //

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKeyRequest {
    team_id: String,
    user_id: String,
    name: String,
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
    audit_content: bool,
    #[serde(default)]
    risk_class: Option<String>,
    #[serde(default)]
    use_case: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    /// A workload binding instead of a secret.
    #[serde(default)]
    workload: Option<WorkloadSpec>,
    /// Stage B: the agent's client id at a delegation issuer.
    #[serde(default)]
    delegation_client: Option<DelegationClientSpec>,
}

/// `{"issuer": <delegation issuer id>, "client_id": <the agent's client id
/// there>}`: a human's token from that issuer must name that client as its
/// actor (`docs/delegation.md`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DelegationClientSpec {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
}

/// A delegation binding as stored: the delegation issuer's exact `iss` and
/// the client id, or a 422 detail.
pub(crate) fn resolve_delegation_client(
    config: &DpConfig,
    spec: &DelegationClientSpec,
) -> Result<(String, String), String> {
    let Some(issuer) = config
        .delegation_issuers
        .iter()
        .find(|i| i.issuer.id == spec.issuer)
    else {
        return Err(format!("unknown delegation issuer {}", quote(&spec.issuer)));
    };
    if spec.client_id.is_empty()
        || spec.client_id.chars().count() > 256
        || spec.client_id.chars().any(char::is_control)
    {
        return Err(
            "a delegation client_id is 1 to 256 characters without control characters".to_owned(),
        );
    }
    Ok((issuer.issuer.issuer.clone(), spec.client_id.clone()))
}

/// `{"issuer": <workload issuer id>, "subject": <the token's sub>}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkloadSpec {
    pub(crate) issuer: String,
    pub(crate) subject: String,
}

/// A workload binding as stored: the configured issuer's exact `iss` and
/// the subject, or a 422 detail.
pub(crate) fn resolve_workload(
    config: &DpConfig,
    spec: &WorkloadSpec,
) -> Result<(String, String), String> {
    let Some(issuer) = config.workload_issuers.iter().find(|i| i.id == spec.issuer) else {
        return Err(format!("unknown workload issuer {}", quote(&spec.issuer)));
    };
    if spec.subject.is_empty()
        || spec.subject.chars().count() > 512
        || spec.subject.chars().any(char::is_control)
    {
        return Err(
            "a workload subject is 1 to 512 characters without control characters".to_owned(),
        );
    }
    Ok((issuer.issuer.clone(), spec.subject.clone()))
}

/// One key per workload binding: `Some(detail)` when a key holds it already.
/// The holder is named only to a caller whose write reach covers it; a
/// revoked holder keeps the binding until it is deleted.
pub(crate) async fn workload_binding_taken(
    tx: &mut Tx,
    ctx: &WriteCtx,
    hashed: &str,
) -> Result<Option<String>, sqlx::Error> {
    let Some(row) = tx
        .fetch_optional(
            "SELECT id, team_id, user_id, revoked FROM api_keys WHERE hashed_key = ?",
            &[Val::str(hashed)],
        )
        .await?
    else {
        return Ok(None);
    };
    let reach = ctx.principal.reach(Permission::KeysWrite);
    if !reach.covers(&row.string_("team_id"), &row.string_("user_id")) {
        return Ok(Some(
            "this workload binding is held by another key".to_owned(),
        ));
    }
    let id = row.string_("id");
    Ok(Some(if row.bool_("revoked") {
        format!(
            "this workload binding is held by revoked key {}; delete that key first",
            quote(&id)
        )
    } else {
        format!("this workload binding is held by key {}", quote(&id))
    }))
}

/// The `key` part of a mint answer: the secret once, or the binding.
pub(crate) fn minted_key_json(
    id: &str,
    name: &str,
    secret: Option<&str>,
    key: &NewKey<'_>,
) -> Value {
    match (secret, key.workload) {
        (Some(secret), _) => serde_json::json!({
            "id": id,
            "key": secret,
            "prefix": keys::key_prefix(secret),
            "name": name,
        }),
        (None, workload) => serde_json::json!({
            "id": id,
            "prefix": WORKLOAD_PREFIX,
            "name": name,
            "credential": "workload",
            "workload": workload.map(|(issuer, subject)| {
                serde_json::json!({"issuer": issuer, "subject": subject})
            }),
        }),
    }
}

/// A key's delegation binding as the admin API renders it, or `null`.
pub(crate) fn delegation_client_json(row: &dyn einfachllm_core::auth::RowLike) -> Value {
    match (
        row.opt_string("delegation_issuer"),
        row.opt_string("delegation_client_id"),
    ) {
        (Some(issuer), Some(client_id)) => {
            serde_json::json!({"issuer": issuer, "client_id": client_id})
        }
        _ => Value::Null,
    }
}

/// The display prefix of a workload key, which has no secret to show.
pub(crate) const WORKLOAD_PREFIX: &str = "workload";

/// An optional team selection; owners are not fetched until one is chosen.
#[derive(Deserialize)]
pub struct KeyOptionsQuery {
    team_id: Option<String>,
}

/// Minimal issuance selectors use write reach independently of tenancy read.
pub async fn key_options(
    State(state): State<Arc<AppState>>,
    Query(query): Query<KeyOptionsQuery>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let reach = ctx.principal.reach(Permission::KeysWrite);
    let mut selectable = reach.clone();
    if reach.own {
        selectable.teams.extend(ctx.principal.teams.iter().cloned());
    }
    // A per-team role's `own` grant: self-service only inside that team.
    selectable.teams.extend(reach.own_in.iter().cloned());
    let filter = if selectable.everything {
        String::new()
    } else if selectable.teams.is_empty() {
        " WHERE 1 = 0".to_owned()
    } else {
        format!(
            " WHERE id IN ({})",
            crate::admin_api::sql_team_list(&selectable)
        )
    };
    let teams = match crate::admin_api::all_rows(
        &state.db,
        &format!("SELECT id, name FROM teams{filter} ORDER BY id"),
    )
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "id": row.string_("id"), "name": row.string_("name"),
                })
            })
            .collect::<Vec<_>>(),
        Err(_) => return ctx.db_error(),
    };
    let mut users = Vec::new();
    let mut out = serde_json::Map::new();
    // The key's cache_policy selector: the attachable cache policies, for a
    // caller who may set one (team- or org-wide keys:write; an own-scoped
    // caller is refused by the attach route), without policies:read.
    let config = state.current_config();
    if reach.everything || !reach.teams.is_empty() {
        let cache: Vec<serde_json::Value> = config
            .cache_policy_order
            .iter()
            .map(|name| serde_json::json!({"name": name, "body": config.cache_policies.get(name)}))
            .collect();
        out.insert("cache_policies".into(), cache.into());
    }
    if let Some(team) = query.team_id.as_deref().filter(|id| !id.is_empty()) {
        if !teams.iter().any(|row| row["id"].as_str() == Some(team)) {
            return ctx.detail(StatusCode::FORBIDDEN, "key outside your scope");
        }
        let mut tx = match dbx::begin(&state.db).await {
            Ok(tx) => tx,
            Err(_) => return ctx.db_error(),
        };
        // The team's cache policy, which a key without its own inherits.
        if reach.everything || reach.teams.contains(team) {
            match tx
                .fetch_optional(
                    "SELECT cache_policy FROM teams WHERE id = ?",
                    &[Val::str(team)],
                )
                .await
            {
                Ok(row) => {
                    let name = row.and_then(|row| row.opt_string("cache_policy"));
                    out.insert("team_cache_policy".into(), name.into());
                }
                Err(_) => {
                    tx.rollback().await;
                    return ctx.db_error();
                }
            }
        }
        let candidates = tx
            .fetch_all(
                "SELECT u.id FROM users u JOIN team_membership m ON m.user_id = u.id \
             WHERE m.team_id = ? AND NOT u.disabled ORDER BY u.id",
                &[Val::str(team)],
            )
            .await;
        tx.rollback().await;
        let candidates = match candidates {
            Ok(rows) => rows,
            Err(_) => return ctx.db_error(),
        };
        for row in candidates {
            let id = row.string_("id");
            if !reach.covers(team, &id) {
                continue;
            }
            match key_target_within_reach(&state, &ctx, &id).await {
                Ok(()) => users.push(serde_json::json!({"id": id})),
                Err(resp) if resp.status() == StatusCode::FORBIDDEN => {}
                Err(resp) => return resp,
            }
        }
    }
    out.insert("teams".into(), teams.into());
    out.insert("users".into(), users.into());
    ctx.json(serde_json::Value::Object(out))
}

/// `POST /admin/keys` — mint a key for an existing user/team; the secret is
/// returned exactly once.
pub async fn create_key(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = removed_limit_field(&ctx, REMOVED_KEY_LIMITS) {
        return resp;
    }
    // A key carries no money budget any more: limits belong to the team
    // member, so the ceiling is checked there for every key that member mints.
    if let Some(resp) = removed_budget_field(&ctx, REMOVED_KEY_BUDGETS) {
        return resp;
    }
    if let Some(resp) = removed_key_policy_field(&ctx) {
        return resp;
    }
    if let Some(resp) = removed_region_field(&ctx) {
        return resp;
    }
    let Ok(body) = ctx.parse::<CreateKeyRequest>() else {
        return invalid_body(&ctx);
    };
    // The same field bounds `update_key` enforces, so a key cannot be minted
    // into a state the next PATCH would refuse. A negative ceiling is not
    // merely untidy: the limits are compared as numbers everywhere, so a
    // negative budget makes `spend + delta >= limit` true from the first
    // request, and a negative bucket limit is not a shape the token-bucket
    // arithmetic is written for.
    if body.name.is_empty()
        || body
            .risk_class
            .as_deref()
            .is_some_and(|r| !RISK_CLASSES.contains(&r))
    {
        return invalid_body(&ctx);
    }
    let expires_at = match body.expires_at.as_deref() {
        None => None,
        Some(raw) => match parse_client_datetime(raw) {
            Some(parsed) => Some(parsed),
            None => return invalid_body(&ctx),
        },
    };

    // The scope check reads the session principal, never the request body.
    let reach = ctx.principal.reach(Permission::KeysWrite);
    let minting_for_self = ctx.principal.user_id.as_deref() == Some(body.user_id.as_str())
        && ctx.principal.teams.contains(&body.team_id);
    let team_in_reach = reach.everything || reach.teams.contains(&body.team_id);
    if !(team_in_reach || (reach.own_covers_team(&body.team_id) && minting_for_self)) {
        return ctx.detail(StatusCode::FORBIDDEN, "key outside your scope");
    }
    if !team_in_reach {
        if body.workload.is_some() {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                "self-service keys cannot bind a workload identity",
            );
        }
        if body.delegation_client.is_some() {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                "self-service keys cannot bind a delegation client",
            );
        }
        if body.risk_class.is_some() || body.use_case.is_some() {
            return ctx.detail(
                StatusCode::FORBIDDEN,
                "self-service keys cannot override team governance fields",
            );
        }
    }

    let config = state.current_config();
    if let Err(detail) = validate_key_scopes(
        &config,
        Some(&body.allowed_models),
        Some(&body.allowed_mcp_servers),
        Some(&body.allowed_mcp_tools),
        Some(&body.allowed_a2a_agents),
        Some(&body.ip_allowlist),
    ) {
        return ctx.detail(StatusCode::BAD_REQUEST, &detail);
    }
    let workload = match body
        .workload
        .as_ref()
        .map(|spec| resolve_workload(&config, spec))
    {
        None => None,
        Some(Ok(binding)) => Some(binding),
        Some(Err(detail)) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let delegation_client = match body
        .delegation_client
        .as_ref()
        .map(|spec| resolve_delegation_client(&config, spec))
    {
        None => None,
        Some(Ok(binding)) => Some(binding),
        Some(Err(detail)) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
    };
    let now = Utc::now();
    let expires_at = match bounded_expiry(&config, expires_at, now) {
        Ok(value) => value,
        Err(detail) => return ctx.detail(StatusCode::BAD_REQUEST, &detail),
    };
    if let Err(resp) = key_target_within_reach(&state, &ctx, &body.user_id).await {
        return resp;
    }

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    // Held until the commit, so a membership removal either precedes the
    // check below or finds the new key.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &body.user_id)
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    match tx
        .exists(
            "SELECT id FROM teams WHERE id = ?",
            &[Val::str(&body.team_id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("unknown team {}", quote(&body.team_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    match tx
        .exists(
            "SELECT id FROM users WHERE id = ?",
            &[Val::str(&body.user_id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::NOT_FOUND,
                &format!("unknown user {}", quote(&body.user_id)),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    // The key binds a user to a team; the membership keeps tenancy honest.
    match tx
        .exists(
            "SELECT user_id FROM team_membership WHERE team_id = ? AND user_id = ? LIMIT 1",
            &[Val::str(&body.team_id), Val::str(&body.user_id)],
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tx.rollback().await;
            return ctx.detail(
                StatusCode::BAD_REQUEST,
                &format!(
                    "user {} is not a member of team {}",
                    quote(&body.user_id),
                    quote(&body.team_id)
                ),
            );
        }
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    }
    if let Some((issuer, subject)) = &workload {
        let hashed = einfachllm_core::workload::binding_hash(issuer, subject);
        match workload_binding_taken(&mut tx, &ctx, &hashed).await {
            Ok(None) => {}
            Ok(Some(detail)) => return abort(tx, ctx.detail(StatusCode::CONFLICT, &detail)).await,
            Err(_) => return abort(tx, ctx.db_error()).await,
        }
    }

    let new_key = NewKey {
        team_id: &body.team_id,
        user_id: &body.user_id,
        name: &body.name,
        allowed_models: &body.allowed_models,
        allowed_mcp_servers: &body.allowed_mcp_servers,
        allowed_mcp_tools: &body.allowed_mcp_tools,
        allowed_a2a_agents: &body.allowed_a2a_agents,
        ip_allowlist: &body.ip_allowlist,
        audit_content: body.audit_content,
        risk_class: body.risk_class.as_deref(),
        use_case: body.use_case.as_deref(),
        expires_at,
        workload: workload
            .as_ref()
            .map(|(issuer, subject)| (issuer.as_str(), subject.as_str())),
        delegation_client: delegation_client
            .as_ref()
            .map(|(issuer, client)| (issuer.as_str(), client.as_str())),
        secret_holder: secret_holder(&ctx.principal),
    };
    let (id, secret) = match insert_key(&mut tx, &new_key, now).await {
        Ok(minted) => minted,
        Err(_) => {
            tx.rollback().await;
            return ctx.db_error();
        }
    };
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }

    ctx.audit_with(
        &state,
        "key.mint",
        &id,
        Some(&body.team_id),
        &key_detail(&body.name, expires_at),
    );
    ctx.json(minted_key_json(
        &id,
        &body.name,
        secret.as_deref(),
        &new_key,
    ))
}

/// The user who sees a secret this principal is answered; the master key and
/// an operator token are no user.
pub(crate) fn secret_holder(principal: &Principal) -> Option<&str> {
    match principal.kind {
        PrincipalKind::User => principal.user_id.as_deref(),
        PrincipalKind::Master | PrincipalKind::Operator => None,
    }
}

/// A key to mint: everything the row needs besides its id, secret and times.
/// The caller has validated the scopes, the expiry and the membership.
pub(crate) struct NewKey<'a> {
    pub(crate) team_id: &'a str,
    pub(crate) user_id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) allowed_models: &'a [String],
    pub(crate) allowed_mcp_servers: &'a [String],
    pub(crate) allowed_mcp_tools: &'a [String],
    pub(crate) allowed_a2a_agents: &'a [String],
    pub(crate) ip_allowlist: &'a [String],
    pub(crate) audit_content: bool,
    pub(crate) risk_class: Option<&'a str>,
    pub(crate) use_case: Option<&'a str>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    /// `(issuer, subject)`: a workload key, bound instead of holding a
    /// secret. The caller has resolved the issuer and checked the binding
    /// is free.
    pub(crate) workload: Option<(&'a str, &'a str)>,
    /// `(issuer, client id)`: the key's delegation binding (Stage B).
    pub(crate) delegation_client: Option<(&'a str, &'a str)>,
    /// The user this mint answers the secret to (or who binds the workload),
    /// `None` when the caller is no user (`Principal::connection_user`).
    pub(crate) secret_holder: Option<&'a str>,
}

/// Insert a fresh key row in the caller's transaction; returns `(id,
/// secret)`, the secret `None` for a workload key. The secret exists only in
/// this answer: the row stores its hash.
pub(crate) async fn insert_key(
    tx: &mut Tx,
    key: &NewKey<'_>,
    now: DateTime<Utc>,
) -> Result<(String, Option<String>), sqlx::Error> {
    let secret = key.workload.is_none().then(keys::generate_api_key);
    let (hashed, prefix) = match (&secret, key.workload) {
        (Some(secret), _) => (keys::hash_api_key(secret), keys::key_prefix(secret)),
        (None, Some((issuer, subject))) => (
            einfachllm_core::workload::binding_hash(issuer, subject),
            WORKLOAD_PREFIX.to_owned(),
        ),
        (None, None) => unreachable!("a key without a secret is a workload key"),
    };
    let id = uuid::Uuid::new_v4().simple().to_string();
    let json = tx.json_placeholder();
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
         allowed_models, allowed_mcp_servers, allowed_mcp_tools, allowed_a2a_agents, \
         spend, lineage_id, allow_non_eu, audit_content, \
         risk_class, use_case, ip_allowlist, expires_at, revoked, created_at, \
         credential, workload_issuer, workload_subject, delegation_issuer, \
         delegation_client_id, secret_holder) \
         VALUES (?, ?, ?, ?, ?, ?, {json}, {json}, {json}, {json}, 0.0, \
         NULL, ?, ?, ?, ?, {json}, {ts}, ?, {ts}, ?, ?, ?, ?, ?, ?)"
    );
    let params = vec![
        Val::str(&id),
        Val::str(key.team_id),
        Val::str(key.user_id),
        Val::str(hashed),
        Val::str(prefix),
        Val::str(key.name),
        Val::str(dbx::json_list(key.allowed_models)),
        Val::str(dbx::json_list(key.allowed_mcp_servers)),
        Val::str(dbx::json_list(key.allowed_mcp_tools)),
        Val::str(dbx::json_list(key.allowed_a2a_agents)),
        // Retired column, kept NOT NULL; the org's `allowed_regions` is read.
        Val::Bool(false),
        Val::Bool(key.audit_content),
        Val::opt_str(key.risk_class.map(str::to_owned)),
        Val::opt_str(key.use_case.map(str::to_owned)),
        Val::str(dbx::json_list(key.ip_allowlist)),
        match key.expires_at {
            Some(at) => tx.ts_value(at),
            None => Val::OptStr(None),
        },
        Val::Bool(false),
        tx.ts_value(now),
        Val::str(if key.workload.is_some() {
            "workload"
        } else {
            "secret"
        }),
        Val::opt_str(key.workload.map(|(issuer, _)| issuer.to_owned())),
        Val::opt_str(key.workload.map(|(_, subject)| subject.to_owned())),
        Val::opt_str(key.delegation_client.map(|(issuer, _)| issuer.to_owned())),
        Val::opt_str(key.delegation_client.map(|(_, client)| client.to_owned())),
        Val::opt_str(key.secret_holder.map(str::to_owned)),
    ];
    tx.execute(&sql, &params).await?;
    Ok((id, secret))
}

// --------------------------------------------------------------------------- //
// the key row a write handler works from
// --------------------------------------------------------------------------- //

struct KeyRow {
    id: String,
    team_id: String,
    user_id: String,
    hashed_key: String,
    name: String,
    lineage_id: Option<String>,
    spend: f64,
    prefix: String,
    revoked: bool,
    expires_at: Option<(DateTime<Utc>, bool)>,
    /// `secret` or `workload`.
    credential: String,
}

fn key_columns(tx: &Tx) -> String {
    format!(
        "SELECT id, team_id, user_id, hashed_key, prefix, name, lineage_id, \
         spend, revoked, credential, {} FROM api_keys WHERE id = ?",
        ts_text(tx.is_postgres(), "expires_at", "expires_at")
    )
}

fn read_key(row: &dyn einfachllm_core::auth::RowLike) -> KeyRow {
    KeyRow {
        id: row.string_("id"),
        team_id: row.string_("team_id"),
        user_id: row.string_("user_id"),
        hashed_key: row.string_("hashed_key"),
        name: row.string_("name"),
        lineage_id: row.opt_string("lineage_id"),
        spend: row.opt_f64("spend").unwrap_or(0.0),
        prefix: row.string_("prefix"),
        revoked: row.bool_("revoked"),
        expires_at: row
            .opt_string("expires_at")
            .and_then(|raw| parse_stored_ts(&raw)),
        credential: row.string_("credential"),
    }
}

/// Load a key the principal may write to, or the
/// gateway's 404/403. Reach, not scope — the writable set is a union of whole
/// teams and (for an `own` grant) the caller's own keys.
async fn key_in_write_reach(
    tx: &mut Tx,
    ctx: &WriteCtx,
    key_id: &str,
) -> Result<KeyRow, Result<Response, ()>> {
    let sql = key_columns(tx);
    let row = match tx.fetch_optional(&sql, &[Val::str(key_id)]).await {
        Ok(row) => row,
        Err(_) => return Err(Ok(ctx.db_error())),
    };
    let Some(row) = row else {
        return Err(Ok(ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("unknown key {}", quote(key_id)),
        )));
    };
    let key = read_key(row.as_ref());
    if !ctx
        .principal
        .reach(Permission::KeysWrite)
        .covers(&key.team_id, &key.user_id)
    {
        return Err(Ok(
            ctx.detail(StatusCode::FORBIDDEN, "key outside your scope")
        ));
    }
    Ok(key)
}

/// Roll the transaction back and answer.
async fn abort(tx: Tx, resp: Response) -> Response {
    tx.rollback().await;
    resp
}

// --------------------------------------------------------------------------- //
// PATCH /admin/keys/{key_id}
// --------------------------------------------------------------------------- //

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateKeyRequest {
    #[serde(default, deserialize_with = "present")]
    name: Patch<String>,
    #[serde(default, deserialize_with = "present")]
    allowed_models: Patch<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    allowed_mcp_servers: Patch<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    allowed_mcp_tools: Patch<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    allowed_a2a_agents: Patch<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    ip_allowlist: Patch<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    audit_content: Patch<bool>,
    #[serde(default, deserialize_with = "present")]
    risk_class: Patch<String>,
    #[serde(default, deserialize_with = "present")]
    use_case: Patch<String>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Patch<String>,
    /// Stage B: set (`{issuer, client_id}`) or clear (`null`) the key's
    /// delegation binding.
    #[serde(default, deserialize_with = "present")]
    delegation_client: Patch<DelegationClientSpec>,
}

/// Allowlists: `[]` means "all", so there is nothing to clear.
const KEY_LIST_FIELDS: [&str; 5] = [
    "allowed_models",
    "allowed_mcp_servers",
    "allowed_mcp_tools",
    "allowed_a2a_agents",
    "ip_allowlist",
];

impl UpdateKeyRequest {
    /// The names of the fields the request actually carried, sorted — the
    /// audit target quotes them (`model_fields_set`).
    fn fields_set(&self) -> Vec<&'static str> {
        let mut set: Vec<&'static str> = Vec::new();
        let mut push = |present: bool, name: &'static str| {
            if present {
                set.push(name);
            }
        };
        push(self.name.is_some(), "name");
        push(self.allowed_models.is_some(), "allowed_models");
        push(self.allowed_mcp_servers.is_some(), "allowed_mcp_servers");
        push(self.allowed_mcp_tools.is_some(), "allowed_mcp_tools");
        push(self.allowed_a2a_agents.is_some(), "allowed_a2a_agents");
        push(self.ip_allowlist.is_some(), "ip_allowlist");
        push(self.audit_content.is_some(), "audit_content");
        push(self.risk_class.is_some(), "risk_class");
        push(self.use_case.is_some(), "use_case");
        push(self.expires_at.is_some(), "expires_at");
        push(self.delegation_client.is_some(), "delegation_client");
        set.sort_unstable();
        set
    }

    /// The list fields the request sent as an explicit `null`.
    fn cleared_lists(&self) -> Vec<String> {
        let states = [
            (&self.allowed_models, KEY_LIST_FIELDS[0]),
            (&self.allowed_mcp_servers, KEY_LIST_FIELDS[1]),
            (&self.allowed_mcp_tools, KEY_LIST_FIELDS[2]),
            (&self.allowed_a2a_agents, KEY_LIST_FIELDS[3]),
            (&self.ip_allowlist, KEY_LIST_FIELDS[4]),
        ];
        let mut cleared: Vec<String> = states
            .iter()
            .filter(|(value, _)| matches!(value, Some(None)))
            .map(|(_, name)| (*name).to_owned())
            .collect();
        cleared.sort();
        cleared
    }
}

/// `PATCH /admin/keys/{key_id}` — update a key in place, so clients keep
/// their secret.
pub async fn update_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = removed_limit_field(&ctx, REMOVED_KEY_LIMITS) {
        return resp;
    }
    // A key carries no money budget any more: limits belong to the team
    // member, so the ceiling is checked there for every key that member mints.
    if let Some(resp) = removed_budget_field(&ctx, REMOVED_KEY_BUDGETS) {
        return resp;
    }
    if let Some(resp) = removed_key_policy_field(&ctx) {
        return resp;
    }
    let Ok(body) = ctx.parse::<UpdateKeyRequest>() else {
        return invalid_body(&ctx);
    };
    // Field bounds (a non-empty name, non-negative ceilings, a known risk
    // class): a violation is a 422 like an unparseable body.
    let name = body.name.clone().flatten();
    if name.as_deref().is_some_and(str::is_empty)
        || body
            .risk_class
            .clone()
            .flatten()
            .is_some_and(|r| !RISK_CLASSES.contains(&r.as_str()))
    {
        return invalid_body(&ctx);
    }

    let fields = body.fields_set();
    if fields.is_empty() {
        return ctx.detail(StatusCode::BAD_REQUEST, "no fields to update");
    }
    if matches!(body.name, Some(None)) {
        return ctx.detail(StatusCode::BAD_REQUEST, "name cannot be cleared");
    }
    let cleared = body.cleared_lists();
    if !cleared.is_empty() {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            &format!(
                "use [] (= no restriction) instead of null for: {}",
                quote_list(&cleared)
            ),
        );
    }
    if matches!(body.audit_content, Some(None)) {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            "audit_content cannot be cleared (use false)",
        );
    }
    if matches!(body.expires_at, Some(None)) {
        // An unbounded key would defeat the offboarding backstop.
        return ctx.detail(StatusCode::BAD_REQUEST, "expires_at cannot be cleared");
    }
    let expires_at = match body.expires_at.clone().flatten() {
        None => None,
        Some(raw) => match parse_client_datetime(&raw) {
            Some(parsed) => Some(parsed),
            None => return invalid_body(&ctx),
        },
    };

    let config = state.current_config();
    if let Err(detail) = validate_key_scopes(
        &config,
        body.allowed_models.as_ref().and_then(|v| v.as_ref()),
        body.allowed_mcp_servers.as_ref().and_then(|v| v.as_ref()),
        body.allowed_mcp_tools.as_ref().and_then(|v| v.as_ref()),
        body.allowed_a2a_agents.as_ref().and_then(|v| v.as_ref()),
        body.ip_allowlist.as_ref().and_then(|v| v.as_ref()),
    ) {
        return ctx.detail(StatusCode::BAD_REQUEST, &detail);
    }

    // `None`: untouched; `Some(None)`: cleared; `Some(Some(..))`: set.
    let delegation_client: Option<Option<(String, String)>> = match &body.delegation_client {
        None => None,
        Some(None) => Some(None),
        Some(Some(spec)) => match resolve_delegation_client(&config, spec) {
            Ok(binding) => Some(Some(binding)),
            Err(detail) => return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &detail),
        },
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let mut key = match key_in_write_reach(&mut tx, &ctx, &key_id).await {
        Ok(key) => key,
        Err(Ok(resp)) => return abort(tx, resp).await,
        Err(Err(())) => return abort(tx, ctx.db_error()).await,
    };
    let reach = ctx.principal.reach(Permission::KeysWrite);
    let team_in_reach = reach.everything || reach.teams.contains(&key.team_id);
    if !team_in_reach
        && (body.allowed_models.is_some()
            || body.allowed_mcp_servers.is_some()
            || body.allowed_mcp_tools.is_some()
            || body.allowed_a2a_agents.is_some()
            || body.ip_allowlist.is_some()
            || body.audit_content.is_some()
            || body.risk_class.is_some()
            || body.use_case.is_some()
            || body.expires_at.is_some()
            || body.delegation_client.is_some())
    {
        return abort(
            tx,
            ctx.detail(
                StatusCode::FORBIDDEN,
                "self-service callers can only rename their own keys",
            ),
        )
        .await;
    }

    let json = tx.json_placeholder();
    let ts = tx.ts_placeholder();
    let mut sets: Vec<String> = Vec::new();
    let mut params: Vec<Val> = Vec::new();
    let mut set = |column: &str, placeholder: &str, value: Val| {
        sets.push(format!("{column} = {placeholder}"));
        params.push(value);
    };
    for (value, column) in [
        (&body.allowed_models, KEY_LIST_FIELDS[0]),
        (&body.allowed_mcp_servers, KEY_LIST_FIELDS[1]),
        (&body.allowed_mcp_tools, KEY_LIST_FIELDS[2]),
        (&body.allowed_a2a_agents, KEY_LIST_FIELDS[3]),
        (&body.ip_allowlist, KEY_LIST_FIELDS[4]),
    ] {
        if let Some(Some(items)) = value {
            set(column, json, Val::str(dbx::json_list(items)));
        }
    }
    if let Some(value) = body.audit_content {
        set("audit_content", "?", Val::Bool(value.unwrap_or(false)));
    }
    if let Some(value) = body.use_case.clone() {
        set("use_case", "?", Val::OptStr(value));
    }
    if let Some(value) = name.clone() {
        key.name = value.clone();
        set("name", "?", Val::str(value));
    }
    if let Some(value) = body.risk_class.clone() {
        set("risk_class", "?", Val::OptStr(value));
    }
    if let Some(binding) = &delegation_client {
        set(
            "delegation_issuer",
            "?",
            Val::OptStr(binding.as_ref().map(|(issuer, _)| issuer.clone())),
        );
        set(
            "delegation_client_id",
            "?",
            Val::OptStr(binding.as_ref().map(|(_, client)| client.clone())),
        );
    }
    // Freshly bounded expiries are aware UTC values; an untouched one keeps
    // whatever the backend hands back.
    let mut expiry_out = key.expires_at;
    if body.expires_at.is_some() {
        let bounded = match bounded_expiry(&config, expires_at, Utc::now()) {
            Ok(value) => value,
            Err(detail) => {
                return abort(tx, ctx.detail(StatusCode::BAD_REQUEST, &detail)).await;
            }
        };
        expiry_out = bounded.map(|at| (at, true));
        set(
            "expires_at",
            ts,
            match bounded {
                Some(at) => tx.ts_value(at),
                None => Val::OptStr(None),
            },
        );
    }

    if !sets.is_empty() {
        params.push(Val::str(&key.id));
        let sql = format!("UPDATE api_keys SET {} WHERE id = ?", sets.join(", "));
        if tx.execute(&sql, &params).await.is_err() {
            return abort(tx, ctx.db_error()).await;
        }
    }
    // Peers only drop their cached copy on this event, so reusing key.revoke
    // as "this hash is stale" makes the new settings bite cluster-wide
    // without waiting out the TTL.
    if events::notify(&mut tx, events::KEY_REVOKE, Some(&key.hashed_key))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    let updated = match read_updated_key(&mut tx, &key.id, expiry_out).await {
        Ok(value) => value,
        Err(()) => return abort(tx, ctx.db_error()).await,
    };
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.cache.invalidate(&key.hashed_key).await;
    ctx.audit(
        &state,
        "key.update",
        &format!("{key_id} ({})", fields.join(", ")),
        Some(&key.team_id),
    );
    let mut out = serde_json::json!({"status": "updated", "id": key_id});
    if let (Some(map), Value::Object(updated)) = (out.as_object_mut(), updated) {
        map.extend(updated);
    }
    ctx.json(out)
}

/// The `updated` half of the PATCH response, read back inside the
/// transaction so an untouched column reports what the row holds.
async fn read_updated_key(
    tx: &mut Tx,
    key_id: &str,
    expiry: Option<(DateTime<Utc>, bool)>,
) -> Result<Value, ()> {
    // The JSON columns come back as text (see `RowLike`).
    let sql = "SELECT name, tool_policy, \
         CAST(allowed_models AS TEXT) AS allowed_models, \
         CAST(allowed_mcp_servers AS TEXT) AS allowed_mcp_servers, \
         CAST(allowed_mcp_tools AS TEXT) AS allowed_mcp_tools, \
         CAST(allowed_a2a_agents AS TEXT) AS allowed_a2a_agents, \
         CAST(ip_allowlist AS TEXT) AS ip_allowlist, audit_content, risk_class, use_case, \
         delegation_issuer, delegation_client_id \
         FROM api_keys WHERE id = ?";
    let row = tx
        .fetch_optional(sql, &[Val::str(key_id)])
        .await
        .map_err(|_| ())?
        .ok_or(())?;
    Ok(serde_json::json!({
        "name": row.string_("name"),
        "tool_policy": row.opt_string("tool_policy"),
        "allowed_models": crate::admin_api::json_list_column(row.opt_string("allowed_models")),
        "allowed_mcp_servers":
            crate::admin_api::json_list_column(row.opt_string("allowed_mcp_servers")),
        "allowed_mcp_tools":
            crate::admin_api::json_list_column(row.opt_string("allowed_mcp_tools")),
        "allowed_a2a_agents":
            crate::admin_api::json_list_column(row.opt_string("allowed_a2a_agents")),
        "ip_allowlist": crate::admin_api::json_list_column(row.opt_string("ip_allowlist")),
        "audit_content": row.bool_("audit_content"),
        "risk_class": row.opt_string("risk_class"),
        "use_case": row.opt_string("use_case"),
        "delegation_client": delegation_client_json(row.as_ref()),
        "expires_at": expiry
            .map(|(at, _)| Value::String(utc_timestamp(at)))
            .unwrap_or(Value::Null),
    }))
}

// --------------------------------------------------------------------------- //
// POST /admin/keys/{key_id}/revoke
// --------------------------------------------------------------------------- //

/// `POST /admin/keys/{key_id}/revoke` — subsequent requests with it are
/// rejected.
pub async fn revoke_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let key = match key_in_write_reach(&mut tx, &ctx, &key_id).await {
        Ok(key) => key,
        Err(Ok(resp)) => return abort(tx, resp).await,
        Err(Err(())) => return abort(tx, ctx.db_error()).await,
    };
    // The lineage lock serializes this revoke with the lineage's other
    // revokes, its rotations and its transcript stores, so the live-key check
    // below sees every one of them committed: two concurrent revokes of the
    // last two keys cannot each count the other as live, and a store admitted
    // before the revoke cannot land after its purge.
    let lineage = key.lineage_id.clone().unwrap_or_else(|| key.id.clone());
    if einfachllm_core::response_state::lock_lineages(&mut tx, &[(&key.team_id, &lineage)])
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx
        .execute(
            "UPDATE api_keys SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str(&key.id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Purge gateway-held Responses transcripts once this lineage has no live
    // key left (rotation leaves the new key live, so its state survives).
    if einfachllm_core::response_state::purge_key_if_lineage_dead(&mut tx, &key.team_id, &lineage)
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Queued inside this transaction: delivered to peers exactly when the
    // revoke commits. After the commit it would run in a fresh transaction
    // the session close rolls back, and the notification would never be sent.
    if events::notify(&mut tx, events::KEY_REVOKE, Some(&key.hashed_key))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.cache.invalidate(&key.hashed_key).await;
    ctx.audit(&state, "key.revoke", &key_id, Some(&key.team_id));
    ctx.json(serde_json::json!({"status": "revoked", "id": key_id}))
}

// --------------------------------------------------------------------------- //
// POST /admin/keys/{key_id}/rotate
// --------------------------------------------------------------------------- //

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RotateKeyRequest {
    #[serde(default)]
    grace_seconds: i64,
}

/// A key acts on `/v1` as its user, with everything that user reaches, so
/// minting or rotating one hands that reach out. Reach over the team is not
/// enough: an org admin can be a member of a team a team_admin manages, and
/// a lead of another team can be a member here. The caller must already
/// reach everything the key's user does, team by team; an unknown user is
/// left to the caller's own 404. A disabled user's principal does not
/// resolve — and a key minted for them now would work the day they are
/// re-enabled: refused outright.
async fn key_target_within_reach(
    state: &Arc<AppState>,
    ctx: &WriteCtx,
    user_id: &str,
) -> Result<(), Response> {
    let disabled = {
        let mut tx = match dbx::begin(&state.db).await {
            Ok(tx) => tx,
            Err(_) => return Err(ctx.db_error()),
        };
        let row = tx
            .fetch_optional(
                "SELECT disabled FROM users WHERE id = ?",
                &[Val::str(user_id)],
            )
            .await;
        tx.rollback().await;
        match row {
            Ok(None) => return Ok(()),
            Ok(Some(row)) => row.bool_("disabled"),
            Err(_) => return Err(ctx.db_error()),
        }
    };
    if disabled {
        return Err(ctx.detail(
            StatusCode::FORBIDDEN,
            &format!(
                "cannot mint a key for {}: the user is disabled, and a key logs in as its \
                 user once they are enabled again",
                quote(user_id)
            ),
        ));
    }
    let admin = einfachllm_core::adminauth::AdminConfig::from_snapshot(
        state.master_key.clone(),
        state.server_key.clone(),
        &state.current_config(),
    );
    let target = match einfachllm_core::adminauth::resolve_principal_any(
        &format!("u:{user_id}"),
        &state.db,
        &admin,
        &state.admin_principals,
    )
    .await
    {
        Ok(Some(target)) => target,
        Ok(None) => return Ok(()),
        Err(_) => return Err(ctx.db_error()),
    };
    let beyond = einfachllm_core::rbac::reach_beyond(&target, &ctx.principal.key_creator());
    if beyond.is_empty() {
        return Ok(());
    }
    Err(ctx.detail(
        StatusCode::FORBIDDEN,
        &format!(
            "cannot mint a key for {}: a key logs in as its user, and their role reaches {}, \
             which you do not",
            quote(user_id),
            beyond.join(", ")
        ),
    ))
}

/// `POST /admin/keys/{key_id}/rotate` — replace the secret, keep every
/// setting, keep the accumulated spend.
pub async fn rotate_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Ok(body) = ctx.parse_optional::<RotateKeyRequest>() else {
        return invalid_body(&ctx);
    };
    // `grace_seconds: int = Field(ge=0, le=7*24*3600)` — a rotation that
    // overlaps longer is not a rotation.
    if body.grace_seconds < 0 || body.grace_seconds > 7 * 24 * 3600 {
        return invalid_body(&ctx);
    }
    let grace = body.grace_seconds;
    let now = Utc::now();
    let config = state.current_config();
    let max_days = config.max_key_lifetime_days;

    // A rotation hands out a fresh secret for the key's user, so the same
    // ceiling as a mint applies — the user may have been promoted since.
    // The key must be within the caller's reach first: the ceiling check
    // names the owner and their teams when it refuses, which is no business
    // of a caller who may not touch the key at all (and an unknown key is
    // answered by the same 404 as before).
    let owner = {
        let mut tx = match dbx::begin(&state.db).await {
            Ok(tx) => tx,
            Err(_) => return ctx.db_error(),
        };
        let key = key_in_write_reach(&mut tx, &ctx, &key_id).await;
        tx.rollback().await;
        match key {
            Ok(key) => key.user_id,
            Err(Ok(resp)) => return resp,
            Err(Err(())) => return ctx.db_error(),
        }
    };
    if let Err(resp) = key_target_within_reach(&state, &ctx, &owner).await {
        return resp;
    }

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let old = match key_in_write_reach(&mut tx, &ctx, &key_id).await {
        Ok(key) => key,
        Err(Ok(resp)) => return abort(tx, resp).await,
        Err(Err(())) => return abort(tx, ctx.db_error()).await,
    };
    // A membership removal lists the keys to revoke under this lock: it either
    // revoked this key already (the re-read below sees it) or finds the
    // successor.
    if einfachllm_core::oauth::lock_user_credentials(&mut tx, &old.user_id)
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Under the lineage lock a concurrent revoke has either committed (and
    // the re-read below sees it) or waits for this rotation: a revoked key is
    // never rotated into a live successor, and the revoke's live-key check
    // counts the successor.
    let lineage = old.lineage_id.clone().unwrap_or_else(|| old.id.clone());
    if einfachllm_core::response_state::lock_lineages(&mut tx, &[(&old.team_id, &lineage)])
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Re-read under the lock (`old` was read before it); a key deleted
    // meanwhile was revoked first.
    let revoked = match tx
        .fetch_optional(
            "SELECT revoked FROM api_keys WHERE id = ?",
            &[Val::str(&old.id)],
        )
        .await
    {
        Ok(Some(row)) => row.bool_("revoked"),
        Ok(None) => true,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    if revoked {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                "key is revoked — mint a new one instead",
            ),
        )
        .await;
    }
    if old.credential == "workload" {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                "a workload key has no secret to rotate: its issuer rotates the token",
            ),
        )
        .await;
    }

    // An expired key is over: rotating it would hand out a live key that may
    // never expire.
    let old_expiry = old.expires_at.map(|(at, _)| at);
    if old_expiry.is_some_and(|at| at <= now) {
        return abort(
            tx,
            ctx.detail(
                StatusCode::CONFLICT,
                "key is expired — mint a new one instead",
            ),
        )
        .await;
    }
    // The new key's expiry is the old key's; without one the server lifetime
    // policy decides, and the cap always applies.
    let expires_at = match old_expiry {
        Some(at) => match max_days {
            Some(days) => Some(at.min(now + Duration::days(days))),
            None => Some(at),
        },
        None => max_days.map(|days| now + Duration::days(days)),
    };

    let secret = keys::generate_api_key();
    let new_id = uuid::Uuid::new_v4().simple().to_string();
    let ts = tx.ts_placeholder();
    // Every setting rides along, the spend included: a rotation must not hand
    // back a fresh budget, and the chain root keeps the windowed cost
    // counting the predecessor's usage rows.
    let sql = format!(
        "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
         allowed_models, allowed_mcp_servers, allowed_mcp_tools, allowed_a2a_agents, \
         spend, tool_policy, cache_policy, lineage_id, allow_non_eu, audit_content, \
         risk_class, use_case, ip_allowlist, expires_at, revoked, created_at, \
         delegation_issuer, delegation_client_id, secret_holder) \
         SELECT ?, team_id, user_id, ?, ?, name, allowed_models, allowed_mcp_servers, \
         allowed_mcp_tools, allowed_a2a_agents, spend, tool_policy, cache_policy, ?, \
         allow_non_eu, \
         audit_content, risk_class, use_case, ip_allowlist, {ts}, ?, {ts}, \
         delegation_issuer, delegation_client_id, ? \
         FROM api_keys WHERE id = ?"
    );
    let params = vec![
        Val::str(&new_id),
        Val::str(keys::hash_api_key(&secret)),
        Val::str(keys::key_prefix(&secret)),
        Val::str(&lineage),
        match expires_at {
            Some(at) => tx.ts_value(at),
            None => Val::OptStr(None),
        },
        Val::Bool(false),
        tx.ts_value(now),
        // The successor's secret is the caller's, whoever held the old one.
        Val::opt_str(secret_holder(&ctx.principal).map(str::to_owned)),
        Val::str(&old.id),
    ];
    if tx.execute(&sql, &params).await.is_err() {
        return abort(tx, ctx.db_error()).await;
    }

    // The old key is revoked at once, or kept alive for the overlap. The
    // grace window can only shorten an existing expiry, never extend it.
    let mut previous_valid_until: Option<DateTime<Utc>> = None;
    let outcome = if grace > 0 {
        let deadline = now + Duration::seconds(grace);
        let new_expiry = match old_expiry {
            Some(at) => at.min(deadline),
            None => deadline,
        };
        previous_valid_until = Some(new_expiry);
        tx.execute(
            &format!("UPDATE api_keys SET expires_at = {ts} WHERE id = ?"),
            &[tx.ts_value(new_expiry), Val::str(&old.id)],
        )
        .await
    } else {
        tx.execute(
            "UPDATE api_keys SET revoked = ? WHERE id = ?",
            &[Val::Bool(true), Val::str(&old.id)],
        )
        .await
    };
    if outcome.is_err() {
        return abort(tx, ctx.db_error()).await;
    }
    // The old key's new expiry (or its revocation) must bite cluster-wide.
    if events::notify(&mut tx, events::KEY_REVOKE, Some(&old.hashed_key))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.cache.invalidate(&old.hashed_key).await;
    let mut detail = key_detail(&old.name, expires_at);
    detail["new_key_id"] = new_id.as_str().into();
    ctx.audit_with(&state, "key.rotate", &key_id, Some(&old.team_id), &detail);
    ctx.json(serde_json::json!({
        "id": new_id,
        "key": secret,
        "prefix": keys::key_prefix(&secret),
        "name": old.name,
        "replaces": key_id,
        "previous_valid_until": previous_valid_until
            .map(|at| Value::String(utc_timestamp(at)))
            .unwrap_or(Value::Null),
    }))
}

// --------------------------------------------------------------------------- //
// DELETE /admin/keys/{key_id}
// --------------------------------------------------------------------------- //

/// `DELETE /admin/keys/{key_id}` — hard-delete a REVOKED key, leaving a
/// tombstone so the retained usage rows stay attributable.
pub async fn delete_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::KeysWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let key = match key_in_write_reach(&mut tx, &ctx, &key_id).await {
        Ok(key) => key,
        Err(Ok(resp)) => return abort(tx, resp).await,
        Err(Err(())) => return abort(tx, ctx.db_error()).await,
    };
    if !key.revoked {
        // Requiring the revoke first means the delete never races the key
        // cache: revoked keys are never cached.
        return abort(
            tx,
            ctx.detail(StatusCode::CONFLICT, "key must be revoked before deletion"),
        )
        .await;
    }
    // Read before the delete: afterwards the row, and its team, are gone.
    let org_id = match tx
        .fetch_optional(
            "SELECT org_id FROM teams WHERE id = ?",
            &[Val::str(&key.team_id)],
        )
        .await
    {
        Ok(row) => row.map(|row| row.string_("org_id")),
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let pending_spend =
        match einfachllm_core::metering::drain_scope_spend_deltas(&mut tx, "key", &key.id).await {
            Ok(delta) => delta,
            Err(_) => return abort(tx, ctx.db_error()).await,
        };
    // Re-read base spend after acquiring the fold lock so any fold that
    // committed just before `drain_scope_spend_deltas` is included.
    let base_spend = match tx
        .fetch_optional(
            "SELECT spend FROM api_keys WHERE id = ?",
            &[Val::str(&key.id)],
        )
        .await
    {
        Ok(Some(row)) => row.opt_f64("spend").unwrap_or(0.0),
        Ok(None) => key.spend,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let lineage = key.lineage_id.clone().unwrap_or_else(|| key.id.clone());
    // Written in the same transaction as the delete: an async write could be
    // dropped, and this is the last remaining copy of the key's name.
    let ts = tx.ts_placeholder();
    let tombstone = format!(
        "INSERT INTO deleted_entities (kind, entity_id, name, team_id, org_id, user_id, \
         prefix, lineage_id, spend, deleted_by, deleted_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, {ts})"
    );
    let params = vec![
        Val::str("key"),
        Val::str(&key.id),
        Val::str(&key.name),
        Val::str(&key.team_id),
        Val::OptStr(org_id),
        Val::str(&key.user_id),
        Val::str(&key.prefix),
        Val::str(&lineage),
        Val::F64(base_spend + pending_spend),
        Val::str(ctx.principal.actor()),
        tx.ts_value(Utc::now()),
    ];
    if tx.execute(&tombstone, &params).await.is_err() {
        return abort(tx, ctx.db_error()).await;
    }
    if tx
        .execute("DELETE FROM api_keys WHERE id = ?", &[Val::str(&key.id)])
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    // Defensive only — a revoked key is never cached.
    state.cache.invalidate(&key.hashed_key).await;
    ctx.audit(&state, "key.delete", &key_id, Some(&key.team_id));
    ctx.json(serde_json::json!({"status": "deleted", "id": key_id}))
}

// --------------------------------------------------------------------------- //
// POST /admin/users/{user_id}/disable | /enable
// --------------------------------------------------------------------------- //

/// `POST /admin/users/{user_id}/disable` — block a user without revoking
/// their keys, so a re-enable is lossless.
pub async fn disable_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    // users:write is team-scopable (membership management), but disable and
    // enable stay org-level: a team_admin must not lock a whole person out of
    // every team.
    if !ctx.principal.reach(Permission::UsersWrite).everything {
        return ctx.detail(
            StatusCode::FORBIDDEN,
            "disable/enable requires org-level users:write",
        );
    }
    if ctx.principal.user_id.as_deref() == Some(user_id.as_str()) {
        // The last admin disabling themselves would leave only the master key.
        return ctx.detail(StatusCode::BAD_REQUEST, "you cannot disable yourself");
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists("SELECT id FROM users WHERE id = ?", &[Val::str(&user_id)])
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return abort(
                tx,
                ctx.detail(
                    StatusCode::NOT_FOUND,
                    &format!("unknown user {}", quote(&user_id)),
                ),
            )
            .await
        }
        Err(_) => return abort(tx, ctx.db_error()).await,
    }
    // Privilege dominance: a caller must not disable/enable an account whose
    // current effective grants (base role plus per-team overrides) reach
    // beyond their own. Enabled and disabled users alike — the row exists
    // either way, and re-enabling a more privileged account is as much an
    // escalation as locking one out. Checked in this transaction against the
    // CURRENT row, before the mutation; self-target passes because
    // `reach_beyond` is empty when target and caller are the same user.
    if let Err(resp) = crate::tenancy_write::check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &ctx.principal,
        &user_id,
        "disable",
        crate::tenancy_write::TargetCeiling::Lifecycle,
        &ctx.request_id,
    )
    .await
    {
        return abort(tx, resp).await;
    }
    // Disabling also revokes the user's admin sessions: a cookie issued at
    // or before now stops authenticating, even on a peer pod once its
    // principal-cache entry expires.
    let revoked_ts = tx.ts_placeholder();
    if tx
        .execute(
            &format!(
                "UPDATE users SET disabled = ?, session_revoked_at = {revoked_ts} WHERE id = ?"
            ),
            &[
                Val::Bool(true),
                tx.ts_value(chrono::Utc::now()),
                Val::str(&user_id),
            ],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    let hashes = match tx
        .fetch_all(
            "SELECT hashed_key FROM api_keys WHERE user_id = ? AND revoked = ?",
            &[Val::str(&user_id), Val::Bool(false)],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| r.string_("hashed_key"))
            .collect::<Vec<_>>(),
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    // Peers only invalidate their key cache on this event — they never write
    // the DB — so reusing key.revoke for "user disabled, drop these hashes"
    // is safe. Transactional, like the revoke route.
    for hashed in &hashes {
        if events::notify(&mut tx, events::KEY_REVOKE, Some(hashed))
            .await
            .is_err()
        {
            return abort(tx, ctx.db_error()).await;
        }
    }
    if crate::mcp_oauth::purge_user_tokens_in_tx(&mut tx, &user_id)
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Drop the user's admin-session caches on every pod, so a disabled admin
    // cannot keep using a peer pod's console within the principal-cache TTL.
    if events::notify(&mut tx, events::USER_DISABLE, Some(&user_id))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    // An agent this user owns stops with them (its key lookup reads the
    // owner's `disabled`), and its keys are not the user's own: drop the
    // whole key cache, as every peer does on `user.disable`.
    state.cache.clear().await;
    state.admin_principals.invalidate(&user_id).await;
    crate::mcp_oauth::forget_all_user_cached(&state, &user_id);
    ctx.audit(&state, "user.disable", &user_id, None);
    ctx.json(serde_json::json!({"status": "disabled", "id": user_id}))
}

/// `POST /admin/users/{user_id}/enable` — sessions resolve and non-revoked
/// keys work again (nothing to heal: disabled keys were never cached).
pub async fn enable_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::UsersWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if !ctx.principal.reach(Permission::UsersWrite).everything {
        return ctx.detail(
            StatusCode::FORBIDDEN,
            "disable/enable requires org-level users:write",
        );
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    match tx
        .exists("SELECT id FROM users WHERE id = ?", &[Val::str(&user_id)])
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return abort(
                tx,
                ctx.detail(
                    StatusCode::NOT_FOUND,
                    &format!("unknown user {}", quote(&user_id)),
                ),
            )
            .await
        }
        Err(_) => return abort(tx, ctx.db_error()).await,
    }
    // Same privilege dominance as `disable_user`: re-enabling an account that
    // reaches beyond the caller restores authority they never held. Checked
    // against the CURRENT row, in this transaction, before the mutation;
    // self-target passes (`reach_beyond` is empty for self).
    if let Err(resp) = crate::tenancy_write::check_user_grant_ceiling_in_tx(
        &mut tx,
        &state.current_config(),
        &ctx.principal,
        &user_id,
        "enable",
        crate::tenancy_write::TargetCeiling::Lifecycle,
        &ctx.request_id,
    )
    .await
    {
        return abort(tx, resp).await;
    }
    if tx
        .execute(
            "UPDATE users SET disabled = ? WHERE id = ?",
            &[Val::Bool(false), Val::str(&user_id)],
        )
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    // Peers cache the disabled row too: the same "drop this user's cached
    // principal" event the disable sends, or a re-enabled admin stays locked
    // out of every other pod's console for the cache TTL.
    if events::notify(&mut tx, events::USER_DISABLE, Some(&user_id))
        .await
        .is_err()
    {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    state.admin_principals.invalidate(&user_id).await;
    ctx.audit(&state, "user.enable", &user_id, None);
    ctx.json(serde_json::json!({"status": "enabled", "id": user_id}))
}

// --------------------------------------------------------------------------- //
// /admin/operator-tokens
// --------------------------------------------------------------------------- //

/// The most teams one operator token names.
const OPERATOR_TOKEN_MAX_TEAMS: usize = 100;

/// Why an operator token may not hold these permissions, if it may not.
///
/// `tenancy:write` creates users and sets their passwords, which stays with
/// people and the master key. `keys:write`
/// needs `teams`: the token then creates keys for their ordinary members only
/// ([`Principal::key_creator`]).
fn refused_token_permissions(permissions: &[Permission], teams: bool) -> Option<String> {
    if permissions.contains(&Permission::TenancyWrite) {
        return Some("an operator token cannot hold tenancy:write".to_owned());
    }
    if !teams {
        return permissions.contains(&Permission::KeysWrite).then(|| {
            "keys:write needs teams: name the teams the token may create keys in".to_owned()
        });
    }
    let global: Vec<&str> = permissions
        .iter()
        .filter(|p| !einfachllm_core::rbac::team_assignable(**p))
        .map(|p| p.value())
        .collect();
    (!global.is_empty()).then(|| {
        format!(
            "{} cannot be limited to teams; leave out teams, or give it to a token of its own",
            global.join(", ")
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MintOperatorToken {
    name: String,
    permissions: Vec<String>,
    #[serde(default = "default_expiry_days")]
    expires_in_days: i64,
    /// Limit the token to these teams.
    #[serde(default)]
    teams: Option<Vec<String>>,
}

fn default_expiry_days() -> i64 {
    90
}

/// Operator tokens are managed by who already holds everything one could
/// carry: the master key or a signed-in full admin. An operator token can
/// exercise only its declared permissions, never mint a peer.
fn require_token_admin(ctx: &WriteCtx) -> Option<Response> {
    (!ctx.principal.is_full_admin()).then(|| {
        ctx.detail(
            StatusCode::FORBIDDEN,
            "operator-token management requires the master key or a full admin",
        )
    })
}

fn operator_token_json(row: &dyn einfachllm_core::auth::RowLike) -> Value {
    let render = |column: &str| {
        row.opt_string(column)
            .and_then(|raw| parse_stored_ts(&raw))
            .map(|(at, _)| Value::String(utc_timestamp(at)))
            .unwrap_or(Value::Null)
    };
    serde_json::json!({
        "id": row.string_("id"),
        "name": row.string_("name"),
        "prefix": row.string_("prefix"),
        "permissions": crate::admin_api::json_list_column(row.opt_string("permissions")),
        "teams": row.opt_string("team_ids").map(|raw| dbx::parse_json_list(Some(raw))),
        "expires_at": render("expires_at"),
        "revoked": row.bool_("revoked"),
        "created_at": render("created_at"),
        "revoked_at": render("revoked_at"),
    })
}

fn operator_token_select(postgres: bool) -> String {
    format!(
        "SELECT id, name, prefix, CAST(permissions AS TEXT) AS permissions, team_ids, revoked, {}, {}, {} \
         FROM operator_tokens",
        ts_text(postgres, "expires_at", "expires_at"),
        ts_text(postgres, "created_at", "created_at"),
        ts_text(postgres, "revoked_at", "revoked_at"),
    )
}

/// `POST /admin/operator-tokens` — mint a scoped machine credential.
pub async fn mint_operator_token(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open_authenticated(&state, req).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = require_token_admin(&ctx) {
        return resp;
    }
    let Ok(body) = ctx.parse::<MintOperatorToken>() else {
        return invalid_body(&ctx);
    };
    // Field bounds and the credential-administration rule: a violation is a
    // 422 like an unparseable body.
    let name = body.name.trim().to_owned();
    let permissions: Option<Vec<Permission>> = body
        .permissions
        .iter()
        .map(|p| Permission::parse(p))
        .collect();
    let Some(permissions) = permissions else {
        return invalid_body(&ctx);
    };
    if name.is_empty()
        || body.name.chars().count() > 100
        || permissions.is_empty()
        || !(1..=365).contains(&body.expires_in_days)
        || body
            .teams
            .as_ref()
            .is_some_and(|teams| teams.is_empty() || teams.len() > OPERATOR_TOKEN_MAX_TEAMS)
    {
        return invalid_body(&ctx);
    }
    if let Some(reason) = refused_token_permissions(&permissions, body.teams.is_some()) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &reason);
    }
    let teams: Option<Vec<String>> = body.teams.map(|teams| {
        teams
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    });

    let token = keys::generate_operator_token();
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let expires_at = now + Duration::days(body.expires_in_days);
    let mut sorted: Vec<String> = permissions
        .iter()
        .map(|p| p.value().to_owned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    sorted.sort();

    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    for team in teams.iter().flatten() {
        // Shared with a team delete, which takes the row for update: the
        // delete either sees this token or this sees the team gone.
        let lock = if tx.is_postgres() { " FOR SHARE" } else { "" };
        match tx
            .exists(
                &format!("SELECT id FROM teams WHERE id = ?{lock}"),
                &[Val::str(team)],
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                let detail = format!("unknown team {}", quote(team));
                return abort(tx, ctx.detail(StatusCode::NOT_FOUND, &detail)).await;
            }
            Err(_) => return abort(tx, ctx.db_error()).await,
        }
    }
    let json = tx.json_placeholder();
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO operator_tokens (id, name, hashed_token, prefix, permissions, \
         expires_at, revoked, created_at, revoked_at, team_ids) \
         VALUES (?, ?, ?, ?, {json}, {ts}, ?, {ts}, NULL, ?)"
    );
    let params = vec![
        Val::str(&id),
        Val::str(&name),
        Val::str(keys::hash_api_key(&token)),
        Val::str(keys::operator_prefix(&token)),
        Val::str(dbx::json_list(&sorted)),
        tx.ts_value(expires_at),
        Val::Bool(false),
        tx.ts_value(now),
        Val::opt_str(teams.as_deref().map(dbx::json_list)),
    ];
    if tx.execute(&sql, &params).await.is_err() {
        return abort(tx, ctx.db_error()).await;
    }
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    let mut detail = key_detail(&name, Some(expires_at));
    detail["permissions"] = serde_json::json!(sorted);
    detail["teams"] = serde_json::json!(teams);
    ctx.audit_with(&state, "operator_token.mint", &id, None, &detail);
    ctx.created(serde_json::json!({
        "id": id,
        "name": name,
        "prefix": keys::operator_prefix(&token),
        "permissions": sorted,
        "teams": teams,
        "expires_at": utc_timestamp(expires_at),
        "revoked": false,
        "created_at": utc_timestamp(now),
        "revoked_at": Value::Null,
        "token": token,
    }))
}

/// `GET /admin/operator-tokens`.
pub async fn list_operator_tokens(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open_authenticated(&state, req).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = require_token_admin(&ctx) {
        return resp;
    }
    let sql = format!(
        "{} ORDER BY created_at DESC",
        operator_token_select(matches!(
            state.db.as_ref(),
            einfachllm_core::auth::Db::Postgres(_)
        ))
    );
    // A plain read: a transaction here would take SQLite's write lock for a
    // GET and serialize it against every write.
    let rows = match crate::admin_api::all_rows(&state.db, &sql).await {
        Ok(rows) => rows,
        Err(_) => return ctx.db_error(),
    };
    let out: Vec<Value> = rows
        .iter()
        .map(|r| operator_token_json(r.as_ref()))
        .collect();
    ctx.json(out.into())
}

/// Take a deleted team out of the operator tokens limited to it, inside the
/// deleting transaction: a team id can be reused, and the token must not reach
/// the new team. A token left without a team reaches nothing.
pub(crate) async fn drop_team_from_operator_tokens(
    tx: &mut Tx,
    team_id: &str,
) -> Result<(), sqlx::Error> {
    let lock = if tx.is_postgres() { " FOR UPDATE" } else { "" };
    // First the team, so that a token being created for it is seen below.
    tx.fetch_optional(
        &format!("SELECT id FROM teams WHERE id = ?{lock}"),
        &[Val::str(team_id)],
    )
    .await?;
    let rows = tx
        .fetch_all(
            &format!("SELECT id, team_ids FROM operator_tokens WHERE team_ids IS NOT NULL{lock}"),
            &[],
        )
        .await?;
    for row in rows {
        let teams = dbx::parse_json_list(row.opt_string("team_ids"));
        if !teams.iter().any(|team| team == team_id) {
            continue;
        }
        let left: Vec<String> = teams.into_iter().filter(|team| team != team_id).collect();
        tx.execute(
            "UPDATE operator_tokens SET team_ids = ? WHERE id = ?",
            &[Val::str(dbx::json_list(&left)), Val::str(row.string_("id"))],
        )
        .await?;
    }
    Ok(())
}

/// `DELETE /admin/operator-tokens/{token_id}` — revoke, idempotently.
pub async fn revoke_operator_token(
    State(state): State<Arc<AppState>>,
    Path(token_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match open_authenticated(&state, req).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    if let Some(resp) = require_token_admin(&ctx) {
        return resp;
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return ctx.db_error(),
    };
    let select = format!("{} WHERE id = ?", operator_token_select(tx.is_postgres()));
    let row = match tx.fetch_optional(&select, &[Val::str(&token_id)]).await {
        Ok(row) => row,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let Some(row) = row else {
        return abort(
            tx,
            ctx.detail(StatusCode::NOT_FOUND, "operator token not found"),
        )
        .await;
    };
    if !row.bool_("revoked") {
        let ts = tx.ts_placeholder();
        let sql = format!("UPDATE operator_tokens SET revoked = ?, revoked_at = {ts} WHERE id = ?");
        let now = Utc::now();
        if tx
            .execute(
                &sql,
                &[Val::Bool(true), tx.ts_value(now), Val::str(&token_id)],
            )
            .await
            .is_err()
        {
            return abort(tx, ctx.db_error()).await;
        }
    }
    let row = match tx.fetch_optional(&select, &[Val::str(&token_id)]).await {
        Ok(Some(row)) => row,
        Ok(None) => return abort(tx, ctx.db_error()).await,
        Err(_) => return abort(tx, ctx.db_error()).await,
    };
    let out = operator_token_json(row.as_ref());
    if tx.commit().await.is_err() {
        return ctx.db_error();
    }
    ctx.audit(&state, "operator_token.revoke", &token_id, None);
    ctx.json(out)
}

/// Like [`open`], but gated by `current_principal` alone — the operator-token
/// routes authenticate first and then demand a full admin themselves
/// ([`require_token_admin`]), so there is no permission to check.
async fn open_authenticated(state: &Arc<AppState>, req: Request) -> Result<WriteCtx, Response> {
    use einfachllm_core::adminauth::{self, AdminConfig};
    let (parts, body) = req.into_parts();
    let request_id = einfachllm_core::errors::request_id(&parts.headers);
    let admin = AdminConfig::from_snapshot(
        state.master_key.clone(),
        state.server_key.clone(),
        &state.current_config(),
    );
    let (principal, from_cookie) = adminauth::current_principal_with_source(
        &state.db,
        &admin,
        &state.admin_principals,
        &parts.headers,
        &state.audit,
        &request_id,
        parts.uri.path(),
    )
    .await
    .map_err(|err| err.to_response(&request_id))?;
    if adminauth::is_mutating_method(&parts.method) {
        crate::admin_api::enforce_cookie_csrf(
            state,
            &principal.actor(),
            from_cookie,
            &parts.headers,
            parts.uri.path(),
            &request_id,
        )?;
    }
    let cap = state.current_config().max_request_body_bytes;
    let body = axum::body::to_bytes(body, cap).await.map_err(|_| {
        detail_response(
            StatusCode::BAD_REQUEST,
            "request body unreadable",
            &request_id,
        )
    })?;
    Ok(WriteCtx {
        principal,
        request_id,
        parts,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DpConfig {
        use einfachllm_core::config::testutil::{model, snapshot_json, target};
        let targets = [target("p", "eu", "")];
        let json = snapshot_json(&format!("{{\"m\": {}}}", model(&targets, "")));
        let mut config = DpConfig::from_json(&json).expect("fixture snapshot");
        config.limit_policies = [("strict".to_owned(), Default::default())].into();
        config.limit_policy_order = vec!["strict".to_owned()];
        config.guardrail_policies = vec!["pii".to_owned()];
        config.mcp_servers = vec!["github".to_owned()];
        config.a2a_agents = vec!["planner".to_owned()];
        config.access_groups = vec!["eu-only".to_owned()];
        config
    }

    #[test]
    fn stored_timestamps_round_trip_from_both_backends() {
        // SQLite's zoneless string is UTC.
        let (ts, aware) = parse_stored_ts("2026-09-02 10:00:00.123456").unwrap();
        assert!(!aware);
        assert_eq!(utc_timestamp(ts), "2026-09-02T10:00:00.123456Z");
        // Postgres, selected through `ts_text`.
        let (ts, aware) = parse_stored_ts("2026-09-02T10:00:00.123456+00:00").unwrap();
        assert!(aware);
        assert_eq!(utc_timestamp(ts), "2026-09-02T10:00:00.123456Z");
        assert_eq!(parse_stored_ts("").map(|(_, a)| a), None);
        // A whole second stored without a fraction.
        let (ts, _) = parse_stored_ts("2026-09-02 10:00:00").unwrap();
        assert_eq!(utc_timestamp(ts), "2026-09-02T10:00:00Z");
    }

    #[test]
    fn client_datetimes_parse_as_iso_8601() {
        for raw in [
            "2027-01-01T00:00:00Z",
            "2027-01-01T00:00:00+00:00",
            "2027-01-01T00:00:00",
            "2027-01-01 00:00:00",
            "2027-01-01",
        ] {
            let parsed = parse_client_datetime(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(parsed.format("%Y-%m-%d").to_string(), "2027-01-01");
        }
        assert!(parse_client_datetime("next tuesday").is_none());
        // A naive value is read as UTC, the gateway's rule for an ambiguous
        // datetime on Postgres.
        let naive = parse_client_datetime("2027-01-01T12:00:00").unwrap();
        assert_eq!(naive.format("%H").to_string(), "12");
    }

    #[test]
    fn key_scopes_reject_what_the_gateway_rejects() {
        let config = config();
        let known = vec!["m".to_owned()];
        let unknown = vec!["nope".to_owned()];
        assert!(validate_key_scopes(
            &config,
            Some(&known),
            Some(&vec!["github".to_owned()]),
            Some(&vec!["github__search_*".to_owned()]),
            Some(&vec!["planner".to_owned()]),
            Some(&vec!["10.0.0.0/8".to_owned(), "::1".to_owned()]),
        )
        .is_ok());
        assert_eq!(
            validate_key_scopes(&config, Some(&unknown), None, None, None, None),
            Err("unknown models in allowed_models: ['nope']".to_owned())
        );
        assert_eq!(
            validate_key_scopes(&config, None, Some(&unknown), None, None, None),
            Err("unknown MCP servers in allowed_mcp_servers: ['nope']".to_owned())
        );
        // No `__` separator, and a literal prefix naming no configured server.
        assert!(validate_key_scopes(
            &config,
            None,
            None,
            Some(&vec!["search".to_owned()]),
            None,
            None
        )
        .is_err());
        assert!(validate_key_scopes(
            &config,
            None,
            None,
            Some(&vec!["nope__x".to_owned()]),
            None,
            None
        )
        .is_err());
        // A glob in the server position is not resolvable, so it is accepted.
        assert!(validate_key_scopes(
            &config,
            None,
            None,
            Some(&vec!["gi*__x".to_owned()]),
            None,
            None
        )
        .is_ok());
        assert!(validate_key_scopes(
            &config,
            None,
            None,
            None,
            None,
            Some(&vec!["10.0.0.0/64".to_owned()]),
        )
        .is_err());
    }

    #[test]
    fn a_policy_can_be_judged_against_the_scope_it_attaches_to() {
        use einfachllm_core::limits::scoped::LimitPolicy;
        use einfachllm_core::policy::scopes::AttachScope;
        let mut config = config();
        config.limit_policies = [
            (
                "rpm-only".to_owned(),
                LimitPolicy {
                    rpm: Some(5),
                    ..LimitPolicy::default()
                },
            ),
            (
                "tokens-only".to_owned(),
                LimitPolicy {
                    tpm: Some(5),
                    ..LimitPolicy::default()
                },
            ),
            (
                "mixed".to_owned(),
                LimitPolicy {
                    rpm: Some(5),
                    tpm: Some(5),
                    ..LimitPolicy::default()
                },
            ),
        ]
        .into();

        // A request scope reads everything: no dimension is ignored.
        assert_eq!(
            check_policy_attachment(&config, Some("mixed"), AttachScope::Key),
            Ok(Vec::new())
        );
        // An MCP server reads only `rpm`, so `tpm` is inert there and
        // reported while `rpm` admits the attachment.
        let warnings =
            check_policy_attachment(&config, Some("mixed"), AttachScope::McpServer).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("tpm"), "{warnings:?}");
        // A request-only policy on an MCP server enforces nothing: refused.
        let refused = check_policy_attachment(&config, Some("tokens-only"), AttachScope::McpServer)
            .unwrap_err();
        assert!(refused.contains("an MCP server"), "{refused}");
        assert!(refused.contains("rpm"), "{refused}");
        // And the reserved opt-out attaches nothing, so it is never judged.
        assert_eq!(
            check_policy_attachment(&config, Some("unlimited"), AttachScope::McpServer),
            Ok(Vec::new())
        );
        // A name without an active version has no body to judge; the existing
        // dangling-reference handling covers it.
        assert_eq!(
            check_policy_attachment(&config, Some("draft-only"), AttachScope::McpServer),
            Ok(Vec::new())
        );
    }

    #[test]
    fn team_references_resolve_against_the_snapshot() {
        let config = config();
        assert!(validate_guardrail_policy(&config, Some("pii")).is_ok());
        assert_eq!(
            validate_guardrail_policy(&config, Some("nope")),
            Err(
                "unknown guardrail_policy 'nope': not defined in settings.guardrail_policies"
                    .to_owned()
            )
        );
        // Access groups and public model names both resolve.
        assert!(validate_allowed_models(&config, &["eu-only".to_owned(), "m".to_owned()]).is_ok());
        assert_eq!(
            validate_allowed_models(&config, &["zzz".to_owned(), "aaa".to_owned()]),
            Err(
                "unknown allowed_models entries 'aaa', 'zzz': each must be an access \
                 group, model name, or alias name"
                    .to_owned()
            )
        );
    }

    #[test]
    fn expiries_are_bounded_by_the_lifetime_policy() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-09-02T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut config = config();
        config.max_key_lifetime_days = None;
        assert_eq!(bounded_expiry(&config, None, now), Ok(None));
        config.max_key_lifetime_days = Some(30);
        // A missing expiry defaults to the maximum.
        assert_eq!(
            bounded_expiry(&config, None, now),
            Ok(Some(now + Duration::days(30)))
        );
        // Inside the cap: kept as authored. Beyond it: rejected, not clamped.
        let inside = now + Duration::days(10);
        assert_eq!(bounded_expiry(&config, Some(inside), now), Ok(Some(inside)));
        assert_eq!(
            bounded_expiry(&config, Some(now + Duration::days(31)), now),
            Err("expires_at exceeds the maximum key lifetime of 30 days".to_owned())
        );
    }

    #[test]
    fn patch_bodies_distinguish_absent_from_null() {
        let body: UpdateKeyRequest = serde_json::from_str(r#"{"name": "x"}"#).unwrap();
        assert_eq!(body.fields_set(), vec!["name"]);
        assert!(body.cleared_lists().is_empty());

        let body: UpdateKeyRequest =
            serde_json::from_str(r#"{"risk_class": null, "name": "y"}"#).unwrap();
        assert_eq!(body.fields_set(), vec!["name", "risk_class"]);
        assert_eq!(body.risk_class, Some(None));

        let body: UpdateKeyRequest =
            serde_json::from_str(r#"{"allowed_models": null, "ip_allowlist": null}"#).unwrap();
        assert_eq!(
            body.cleared_lists(),
            vec!["allowed_models".to_owned(), "ip_allowlist".to_owned()]
        );

        // An empty body sets nothing; an unknown field is `extra="forbid"`.
        let body: UpdateKeyRequest = serde_json::from_str("{}").unwrap();
        assert!(body.fields_set().is_empty());
        assert!(serde_json::from_str::<UpdateKeyRequest>(r#"{"team_id": "t"}"#).is_err());
    }

    #[test]
    fn cidr_entries_parse_with_one_message() {
        for good in ["10.0.0.1", "10.0.0.0/8", "::1", "fd00::/8", "0.0.0.0/0"] {
            assert!(parse_cidr(good).is_ok(), "{good}");
        }
        for bad in ["", "10.0.0.0/33", "nope", "10.0.0.0/x", "::1/129"] {
            assert!(parse_cidr(bad).is_err(), "{bad}");
        }
        // One uniform message for every malformed form.
        assert_eq!(
            parse_cidr("10.0.0.0/64"),
            Err(
                "invalid CIDR or IP '10.0.0.0/64': expected an IPv4 or IPv6 address or network"
                    .to_owned()
            )
        );
    }
}
