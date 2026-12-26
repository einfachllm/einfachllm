//! SCIM 2.0 provisioning.
//!
//! The IdP pushes joiner/mover/leaver events here, so offboarding no longer
//! waits for the user's next SSO login: a deactivation (`PATCH active: false`
//! or `DELETE`) disables the user AND revokes all their API keys in one
//! transaction, with the same cache invalidation as an explicit revoke.
//! Reactivation re-enables the user; revoked keys stay revoked (mint new
//! ones). Groups are the push channel for identities that never log
//! in: a Group's id IS the IdP group displayName, mapped to a team through
//! the `team_sso_groups` records the Teams surface owns, and the member diffs
//! resolve against `team_membership`.
//!
//! Auth is the dedicated SCIM bearer token (`require_scim_token`): every
//! route 404s when SCIM is unconfigured, and a wrong token 401s — both in
//! the gateway's OpenAI-style error envelope, never the SCIM one. SCIM-shaped
//! failures (`ScimError`: `{status, detail, scimType?}`) render as
//! `application/scim+json`, exactly like the gateway's handler.
//!
//! The membership and key-revoke SQL is not duplicated here: user/group sync
//! reuses `tenancy_write::{replace_memberships, revoke_all_keys,
//! revoke_team_keys}`, the same owner the SSO login and the admin API share.
//! Security decisions derive only from the DB and the snapshot, never from
//! client-controlled input.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::header::{HeaderValue, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use einfachllm_core::adminauth::{self, AdminConfig};
use einfachllm_core::audit::AuditEvent;
use einfachllm_core::config::SsoSnapshot;
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::errors::{detail_response, request_id, with_request_id};
use einfachllm_core::events;
use einfachllm_core::sso_groups::{self, GroupMapping};
use einfachllm_core::textfmt::quote;

use crate::proxy::AppState;
use crate::tenancy_write::{
    btree_pairs, replace_memberships, revoke_all_keys, revoke_team_keys, RevokedKey,
};

const SCIM_MEDIA_TYPE: &str = "application/scim+json";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// Largest page a list call returns; `count` above it is clamped, and the
/// ServiceProviderConfig advertises the same number.
const MAX_RESULTS: usize = 200;
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// Audit actor for all SCIM-driven writes (the caller is the IdP's machine
/// credential, not a tenancy user).
const ACTOR: &str = "scim";

/// `User.source` values for IdP-provisioned rows (`db/models.IDP_SOURCES`).
const IDP_SOURCES: [&str; 2] = ["sso", "scim"];

// --------------------------------------------------------------------------- //
// shared plumbing
// --------------------------------------------------------------------------- //

/// The gated request: SCIM is configured and the bearer checked, so the
/// handlers can serve from the snapshot's SSO block and the DB group
/// mappings.
struct ScimCtx {
    request_id: String,
    sso: SsoSnapshot,
    mappings: Vec<GroupMapping>,
}

/// `require_scim_token` first (404 unconfigured, 401 wrong token — the
/// gateway's OpenAI-style error envelope), then the SSO block and mappings the
/// payloads resolve against (`scim.enabled` requires the block, so its
/// absence is a 500).
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
async fn gate(state: &Arc<AppState>, headers: &HeaderMap, path: &str) -> Result<ScimCtx, Response> {
    let request_id = request_id(headers);
    let config = state.current_config();
    let admin = AdminConfig::from_snapshot(state.master_key.clone(), &config);
    adminauth::require_scim_token(&admin, headers, &state.audit, &request_id, path)?;
    let Some(sso) = config.sso.clone() else {
        return Err(detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SSO is not configured",
            &request_id,
        ));
    };
    let mappings = sso_groups::all(&state.db).await.map_err(|_| {
        detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "database unavailable",
            &request_id,
        )
    })?;
    Ok(ScimCtx {
        request_id,
        sso,
        mappings,
    })
}

/// A SCIM-shaped success body, the gateway's `_json`.
fn scim_json(status: StatusCode, value: Value, request_id: &str) -> Response {
    let mut resp = (status, axum::Json(value)).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(SCIM_MEDIA_TYPE));
    with_request_id(resp, request_id)
}

/// A database failure in a SCIM handler: plain-text `Internal Server Error`
/// with no `x-request-id` (cf. session_api's `unhandled_500`).
fn unhandled_500() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response()
}

/// A SCIM-shaped failure (`ScimError.response`): `{schemas, status, detail,
/// scimType?}` as `application/scim+json`.
fn scim_error(
    status: StatusCode,
    detail: &str,
    scim_type: Option<&str>,
    request_id: &str,
) -> Response {
    let mut body = serde_json::json!({
        "schemas": [ERROR_SCHEMA],
        "status": status.as_u16().to_string(),
        "detail": detail,
    });
    if let Some(scim_type) = scim_type {
        body["scimType"] = Value::String(scim_type.to_owned());
    }
    scim_json(status, body, request_id)
}

/// The request body as JSON (`_body`): unreadable means `invalidSyntax`, a
/// non-object means `invalidSyntax` too.
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
fn parse_body(bytes: &[u8], request_id: &str) -> Result<serde_json::Map<String, Value>, Response> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        scim_error(
            StatusCode::BAD_REQUEST,
            "request body is not valid JSON",
            Some("invalidSyntax"),
            request_id,
        )
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(scim_error(
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
            Some("invalidSyntax"),
            request_id,
        )),
    }
}

async fn read_body(
    state: &Arc<AppState>,
    body: axum::body::Body,
    request_id: &str,
) -> Result<serde_json::Map<String, Value>, Response> {
    let cap = state.current_config().max_request_body_bytes;
    let bytes = axum::body::to_bytes(body, cap).await.map_err(|_| {
        scim_error(
            StatusCode::BAD_REQUEST,
            "request body is not valid JSON",
            Some("invalidSyntax"),
            request_id,
        )
    })?;
    parse_body(&bytes, request_id)
}

fn audit(state: &AppState, action: &str, target: &str, team_id: Option<&str>, request_id: &str) {
    state.audit.record(AuditEvent {
        // A write that reached here succeeded.
        status: "success",
        actor: ACTOR.to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        request_id: request_id.to_owned(),
        team_id: team_id.map(str::to_owned),
    });
}

/// Post-commit bookkeeping for revoked keys: local cache drop + audit
/// (`_finish_revokes`).
async fn finish_revokes(state: &AppState, revoked: &[RevokedKey], action: &str, request_id: &str) {
    for key in revoked {
        state.cache.invalidate(&key.hashed_key).await;
        audit(
            state,
            action,
            &format!("{} ({})", key.id, key.team_id),
            None,
            request_id,
        );
    }
}

/// `attr eq "value"` with case-insensitive keywords; the value holds no `"`.
/// `None` = any other filter form.
fn eq_filter_value(filter: &str, attr: &str) -> Option<String> {
    let s = filter.trim();
    let head = s.get(..attr.len())?;
    if !head.eq_ignore_ascii_case(attr) {
        return None;
    }
    let mut rest = s.get(attr.len()..)?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    rest = rest.trim_start();
    // `get`, not a slice: two bytes need not be a char boundary, and a
    // filter is the IdP's text.
    if !rest.get(..2)?.eq_ignore_ascii_case("eq") {
        return None;
    }
    rest = rest.get(2..)?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let inner = rest.trim_start().strip_prefix('"')?;
    let end = inner.find('"')?;
    if !inner.get(end + 1..)?.trim().is_empty() {
        return None;
    }
    Some(inner[..end].to_owned())
}

/// `members[value eq "id"]`, keywords case-insensitive (`_MEMBER_PATH_RE`).
fn member_path_value(path: &str) -> Option<String> {
    let s = path.trim();
    let head = s.get(..7)?;
    if !head.eq_ignore_ascii_case("members") {
        return None;
    }
    let mut rest = s.get(7..)?.strip_prefix('[')?;
    rest = rest.trim_start();
    let head = rest.get(..5)?;
    if !head.eq_ignore_ascii_case("value") {
        return None;
    }
    rest = rest.get(5..)?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    rest = rest.trim_start();
    if !rest.get(..2)?.eq_ignore_ascii_case("eq") {
        return None;
    }
    rest = rest.get(2..)?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let inner = rest.trim_start().strip_prefix('"')?;
    let end = inner.find('"')?;
    let tail = inner.get(end + 1..)?.trim_start().strip_prefix(']')?;
    if !tail.trim().is_empty() {
        return None;
    }
    Some(inner[..end].to_owned())
}

/// The `active` flag across IdP dialects (`_coerce_active`): Entra sends the
/// *string* `"True"`/`"False"`, others a real boolean. `None` = unrecognized.
fn coerce_active(value: Option<&Value>) -> Option<bool> {
    match value {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => match s.trim().to_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a JSON value is set (for the `primary` marker): not null, false,
/// 0, "" or empty.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// First primary (else first) e-mail value from a SCIM `emails` list
/// (`_email_from`).
fn email_from(emails: Option<&Value>) -> Option<String> {
    let list = emails?.as_array()?;
    let mut first: Option<String> = None;
    for entry in list {
        let Value::Object(_) = entry else { continue };
        let Some(Value::String(value)) = entry.get("value") else {
            continue;
        };
        if entry.get("primary").is_some_and(truthy) {
            return Some(value.clone());
        }
        if first.is_none() {
            first = Some(value.clone());
        }
    }
    first
}

/// SCIM `groups` entries → ({team: role}, base role) via the DB mappings
/// (`_map_teams_role`): a mapping's role applies inside its own team only.
fn map_teams_role(
    mappings: &[GroupMapping],
    default_role: &str,
    raw_groups: Option<&Value>,
) -> (BTreeMap<String, Option<String>>, String) {
    let mut names = BTreeSet::new();
    if let Some(Value::Array(list)) = raw_groups {
        for entry in list {
            match entry {
                Value::String(s) => {
                    names.insert(s.clone());
                }
                Value::Object(_) => {
                    for field in ["display", "value"] {
                        if let Some(Value::String(s)) = entry.get(field) {
                            names.insert(s.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut team_roles: BTreeMap<String, Option<String>> = BTreeMap::new();
    for mapping in mappings {
        if names.contains(&mapping.group) {
            match team_roles.get(&mapping.team) {
                None => {
                    team_roles.insert(mapping.team.clone(), mapping.role.clone());
                }
                Some(None) => {
                    if mapping.role.is_some() {
                        team_roles.insert(mapping.team.clone(), mapping.role.clone());
                    }
                }
                Some(Some(_)) => {}
            }
        }
    }
    (team_roles, default_role.to_owned())
}

/// The single org the mapped teams belong to; without teams, the single org
/// in tenancy (`_org_for`).
async fn org_for(
    tx: &mut dbx::Tx,
    teams: &BTreeMap<String, Option<String>>,
    request_id: &str,
) -> Result<String, Response> {
    if !teams.is_empty() {
        let rows = tx
            .fetch_all("SELECT id, org_id FROM teams", &[])
            .await
            .map_err(|_| unhandled_500())?;
        let mut orgs = BTreeSet::new();
        for row in &rows {
            if teams.contains_key(&row.string_("id")) {
                orgs.insert(row.string_("org_id"));
            }
        }
        if orgs.len() != 1 {
            return Err(scim_error(
                StatusCode::BAD_REQUEST,
                "mapped teams span multiple organizations",
                Some("invalidValue"),
                request_id,
            ));
        }
        return Ok(orgs.into_iter().next().expect("checked"));
    }
    let rows = tx
        .fetch_all("SELECT id FROM organizations", &[])
        .await
        .map_err(|_| unhandled_500())?;
    if rows.len() != 1 {
        return Err(scim_error(
            StatusCode::BAD_REQUEST,
            "cannot determine the user's organization: tenancy has multiple \
             organizations and the payload carries no mappable groups",
            Some("invalidValue"),
            request_id,
        ));
    }
    Ok(rows[0].string_("id"))
}

/// One pagination parameter (RFC 7644 §3.4.2.4): absent means `default`; an
/// integer below `floor` is read as `floor` (a `startIndex` under 1 as 1, a
/// negative `count` as 0); one past the platform's range saturates; anything
/// that is not an integer is the caller's error.
fn page_param(
    query: &HashMap<String, String>,
    key: &str,
    floor: i64,
    default: usize,
) -> Result<usize, String> {
    let Some(raw) = query.get(key) else {
        return Ok(default);
    };
    let text = raw.trim();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{key} must be an integer"));
    }
    let n = text.parse::<i128>().unwrap_or(if text.starts_with('-') {
        i128::MIN
    } else {
        i128::MAX
    });
    Ok(n.clamp(i128::from(floor), usize::MAX as i128) as usize)
}

/// `startIndex` (default 1) and `count` (default 100, capped at the
/// `maxResults` the ServiceProviderConfig advertises).
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
fn pagination(
    query: &HashMap<String, String>,
    request_id: &str,
) -> Result<(usize, usize), Response> {
    let parsed = page_param(query, "startIndex", 1, 1)
        .and_then(|start| Ok((start, page_param(query, "count", 0, 100)?)));
    match parsed {
        Ok((start, count)) => Ok((start, count.min(MAX_RESULTS))),
        Err(detail) => Err(scim_error(
            StatusCode::BAD_REQUEST,
            &detail,
            Some("invalidValue"),
            request_id,
        )),
    }
}

// --------------------------------------------------------------------------- //
// Users
// --------------------------------------------------------------------------- //

/// One SCIM user row.
struct ScimUser {
    id: String,
    org_id: Option<String>,
    email: Option<String>,
    disabled: bool,
    external_id: Option<String>,
    source: Option<String>,
}

async fn load_scim_user(tx: &mut dbx::Tx, user_id: &str) -> Result<Option<ScimUser>, sqlx::Error> {
    Ok(tx
        .fetch_optional(
            "SELECT id, org_id, email, source, disabled, external_id FROM users WHERE id = ?",
            &[Val::str(user_id)],
        )
        .await?
        .map(|row| ScimUser {
            id: row.string_("id"),
            org_id: row.opt_string("org_id"),
            email: row.opt_string("email"),
            disabled: row.bool_("disabled"),
            external_id: row.opt_string("external_id"),
            source: row.opt_string("source"),
        }))
}

fn user_resource(user: &ScimUser) -> Value {
    let mut body = serde_json::json!({
        "schemas": [USER_SCHEMA],
        "id": user.id,
        "userName": user.id,
        "active": !user.disabled,
        "emails": [],
        "meta": {"resourceType": "User", "location": format!("/scim/v2/Users/{}", user.id)},
    });
    if let Some(email) = &user.email {
        body["emails"] = serde_json::json!([{"value": email, "primary": true}]);
    }
    if let Some(external_id) = &user.external_id {
        body["externalId"] = Value::String(external_id.clone());
    }
    body
}

fn user_visible(user: &ScimUser) -> bool {
    user.source
        .as_deref()
        .is_some_and(|s| IDP_SOURCES.contains(&s))
}

/// `GET /scim/v2/ServiceProviderConfig` (Entra probes this first).
pub async fn service_provider_config(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    scim_json(
        StatusCode::OK,
        serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": MAX_RESULTS},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "Bearer token",
                "description": "Dedicated SCIM bearer token (settings.scim.token)",
            }],
        }),
        &ctx.request_id,
    )
}

/// `GET /scim/v2/ResourceTypes`.
pub async fn resource_types(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    scim_json(
        StatusCode::OK,
        serde_json::json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": 2,
            "Resources": [
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "User",
                    "name": "User",
                    "endpoint": "/Users",
                    "schema": USER_SCHEMA,
                },
                {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                    "id": "Group",
                    "name": "Group",
                    "endpoint": "/Groups",
                    "schema": GROUP_SCHEMA,
                },
            ],
        }),
        &ctx.request_id,
    )
}

/// `GET /scim/v2/Schemas`: the attributes this server reads/writes.
pub async fn schemas(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    scim_json(
        StatusCode::OK,
        serde_json::json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": 1,
            "Resources": [{
                "id": USER_SCHEMA,
                "name": "User",
                "attributes": [
                    {"name": "userName", "type": "string", "required": true},
                    {"name": "active", "type": "boolean", "required": false},
                    {"name": "emails", "type": "complex", "multiValued": true},
                    {"name": "groups", "type": "complex", "multiValued": true},
                ],
            }],
        }),
        &ctx.request_id,
    )
}

/// `GET /scim/v2/Users`: only IdP-sourced rows are SCIM resources.
pub async fn list_users(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let (start, count) = match pagination(&query, &ctx.request_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let (sql, params);
    if let Some(filter) = query.get("filter") {
        if let Some(name) = eq_filter_value(filter, "userName") {
            sql = "SELECT id, email, source, disabled, external_id, org_id FROM users \
                   WHERE source IN ('sso', 'scim') AND id = ? ORDER BY id";
            params = vec![Val::str(name.trim().to_lowercase())];
        } else if let Some(external_id) = eq_filter_value(filter, "externalId") {
            // The anchor is matched verbatim.
            sql = "SELECT id, email, source, disabled, external_id, org_id FROM users \
                   WHERE source IN ('sso', 'scim') AND external_id = ? ORDER BY id";
            params = vec![Val::str(external_id)];
        } else {
            tx.rollback().await;
            return scim_error(
                StatusCode::BAD_REQUEST,
                "only the filters userName eq \"...\" and externalId eq \"...\" are supported",
                Some("invalidFilter"),
                &ctx.request_id,
            );
        }
    } else {
        sql = "SELECT id, email, source, disabled, external_id, org_id FROM users \
               WHERE source IN ('sso', 'scim') ORDER BY id";
        params = Vec::new();
    }
    let rows = match tx.fetch_all(sql, &params).await {
        Ok(rows) => rows,
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    tx.rollback().await;
    let users: Vec<ScimUser> = rows
        .iter()
        .map(|row| ScimUser {
            id: row.string_("id"),
            email: row.opt_string("email"),
            disabled: row.bool_("disabled"),
            external_id: row.opt_string("external_id"),
            source: row.opt_string("source"),
            org_id: row.opt_string("org_id"),
        })
        .collect();
    let total = users.len();
    let page: Vec<Value> = users
        .into_iter()
        .skip(start - 1)
        .take(count)
        .map(|user| user_resource(&user))
        .collect();
    let items = page.len();
    scim_json(
        StatusCode::OK,
        serde_json::json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": items,
            "Resources": page,
        }),
        &ctx.request_id,
    )
}

/// `GET /scim/v2/Users/{user_id}`.
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let user = match load_scim_user(&mut tx, &user_id.trim().to_lowercase()).await {
        Ok(user) => user,
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    tx.rollback().await;
    match user.filter(user_visible) {
        Some(user) => scim_json(StatusCode::OK, user_resource(&user), &ctx.request_id),
        None => scim_error(
            StatusCode::NOT_FOUND,
            "user not found",
            None,
            &ctx.request_id,
        ),
    }
}

/// `POST /scim/v2/Users`: new rows, or adoption of an SSO-JIT row (same IdP
/// identity) — SCIM takes lifecycle ownership either way.
pub async fn create_user(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let obj = match read_body(&state, body, &ctx.request_id).await {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let user_id = match obj.get("userName").and_then(Value::as_str) {
        Some(name) if !name.trim().is_empty() => name.trim().to_lowercase(),
        _ => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                "userName is required",
                Some("invalidValue"),
                &ctx.request_id,
            );
        }
    };
    if einfachllm_core::auth::is_reserved_user_id(&user_id) {
        return scim_error(
            StatusCode::BAD_REQUEST,
            "userName is reserved",
            Some("invalidValue"),
            &ctx.request_id,
        );
    }
    let active = match obj.get("active") {
        None => Some(true),
        Some(value) => coerce_active(Some(value)),
    };
    let has_groups = obj.contains_key("groups");
    let (team_roles, _) = if has_groups {
        map_teams_role(&ctx.mappings, &ctx.sso.default_role, obj.get("groups"))
    } else {
        (BTreeMap::new(), ctx.sso.default_role.clone())
    };
    // The anchor must be a non-empty string when carried; an explicit JSON
    // null is "not carried" (no validation), not a 400.
    let external_raw: Option<String> = match obj.get("externalId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                "externalId must be a non-empty string",
                Some("invalidValue"),
                &ctx.request_id,
            );
        }
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let existing = match load_scim_user(&mut tx, &user_id).await {
        Ok(user) => user,
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    if let Some(user) = &existing {
        if !user
            .source
            .as_deref()
            .is_some_and(|s| IDP_SOURCES.contains(&s))
        {
            tx.rollback().await;
            return scim_error(
                StatusCode::CONFLICT,
                "user id is managed locally by the gateway admin",
                Some("uniqueness"),
                &ctx.request_id,
            );
        }
        if user.source.as_deref() == Some("scim") {
            tx.rollback().await;
            return scim_error(
                StatusCode::CONFLICT,
                "user already exists",
                Some("uniqueness"),
                &ctx.request_id,
            );
        }
    }
    if let Some(raw) = &external_raw {
        let anchored = match tx
            .fetch_optional(
                "SELECT id FROM users WHERE external_id = ?",
                &[Val::str(raw)],
            )
            .await
        {
            Ok(row) => row,
            Err(_) => {
                tx.rollback().await;
                return unhandled_500();
            }
        };
        if let Some(row) = anchored {
            let anchored_id = row.string_("id");
            if anchored_id != user_id {
                tx.rollback().await;
                return scim_error(
                    StatusCode::CONFLICT,
                    &format!(
                        "externalId is anchored to user {}; userName renames are not supported — \
                         delete the old user or contact the gateway admin",
                        quote(&anchored_id),
                    ),
                    Some("uniqueness"),
                    &ctx.request_id,
                );
            }
        }
    }
    let created = existing.is_none();
    let org_id = match org_for(&mut tx, &team_roles, &ctx.request_id).await {
        Ok(org) => org,
        Err(resp) => {
            tx.rollback().await;
            return resp;
        }
    };
    let email = email_from(obj.get("emails"));
    let disabled = active == Some(false);
    let revoked_ts_set = format!("session_revoked_at = {}", tx.ts_placeholder());
    let mut deprovisioned: Vec<RevokedKey> = Vec::new();
    let external_id = external_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.as_ref().and_then(|u| u.external_id.clone()));
    // Adopting a row and deactivating it in one call is a deprovision: it
    // has to revoke the sessions and the keys like every other disable path,
    // or the user's live credentials keep authenticating on every pod until
    // the key cache expires.
    let deactivating = disabled && existing.as_ref().is_some_and(|u| !u.disabled);
    if created {
        // The base role is the sso default; a group mapping's role lands on
        // the membership row for its own team, not on the user.
        let revoked_ts = tx.ts_placeholder();
        let now = tx.ts_value(chrono::Utc::now());
        if tx
            .execute(
                &format!(
                    "INSERT INTO users (id, org_id, type, role, email, source, disabled, external_id, session_revoked_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, {revoked_ts})"
                ),
                &[
                    Val::str(&user_id),
                    Val::str(&org_id),
                    Val::str("human"),
                    Val::str(&ctx.sso.default_role),
                    Val::opt_str(email.clone()),
                    Val::str("scim"),
                    Val::Bool(disabled),
                    Val::opt_str(external_id.clone()),
                    now,
                ],
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return unhandled_500();
        }
    } else {
        let mut sets = vec![
            "source = ?",
            "type = ?",
            "email = ?",
            "disabled = ?",
            "org_id = ?",
        ];
        let mut params = vec![
            Val::str("scim"),
            Val::str("human"),
            Val::opt_str(email.clone()),
            Val::Bool(disabled),
            Val::str(&org_id),
        ];
        // Set and value together: the placeholder order is the binding order.
        if deactivating {
            sets.push(&revoked_ts_set);
            params.push(tx.ts_value(chrono::Utc::now()));
        }
        if external_raw.is_some() {
            sets.push("external_id = ?");
            params.push(Val::opt_str(external_id.clone()));
        }
        if has_groups {
            sets.push("role = ?");
            params.push(Val::str(&ctx.sso.default_role));
        }
        params.push(Val::str(&user_id));
        if tx
            .execute(
                &format!("UPDATE users SET {} WHERE id = ?", sets.join(", ")),
                &params,
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return unhandled_500();
        }
        if deactivating {
            match revoke_all_keys(&mut tx, &user_id).await {
                Ok(keys) => deprovisioned = keys,
                Err(_) => {
                    tx.rollback().await;
                    return unhandled_500();
                }
            }
            if crate::mcp_oauth::purge_user_tokens_in_tx(&mut tx, &user_id)
                .await
                .is_err()
            {
                tx.rollback().await;
                return unhandled_500();
            }
            if events::notify(&mut tx, events::USER_DISABLE, Some(&user_id))
                .await
                .is_err()
            {
                tx.rollback().await;
                return unhandled_500();
            }
        }
    }
    // New rows and group-carrying payloads resolve memberships now; without
    // groups a created user joins their teams at first login.
    let mut revoked: Vec<RevokedKey> = Vec::new();
    if has_groups {
        match replace_memberships(&mut tx, &user_id, &btree_pairs(&team_roles)).await {
            Ok(lost) => revoked = lost,
            Err(_) => {
                tx.rollback().await;
                return unhandled_500();
            }
        }
    }
    // The row and its memberships just changed: peers drop their caches
    // instead of serving this user's old role and teams until the TTL.
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(&user_id))
        .await
        .is_err()
    {
        tx.rollback().await;
        return unhandled_500();
    }
    if tx.commit().await.is_err() {
        return unhandled_500();
    }
    finish_revokes(&state, &revoked, "key.revoke.group_loss", &ctx.request_id).await;
    finish_revokes(
        &state,
        &deprovisioned,
        "key.revoke.scim_deprovision",
        &ctx.request_id,
    )
    .await;
    if !revoked.is_empty() {
        // Group loss can leave cached OAuth tokens and `dg:` delegation
        // entries naming a team the user has left; the per-key revoke above
        // cannot reach them. Drop the whole key cache like `patch_group`.
        state.cache.clear().await;
    }
    if deactivating {
        // An agent this user owns stops with them (its key lookup reads the
        // owner's `disabled`), and its keys are not the user's own: drop the
        // whole key cache, as every peer does on `user.disable`.
        state.cache.clear().await;
        crate::mcp_oauth::forget_all_user_cached(&state, &user_id);
    }
    state.admin_principals.invalidate(&user_id).await;
    audit(&state, "scim.user.create", &user_id, None, &ctx.request_id);
    scim_json(
        StatusCode::CREATED,
        user_resource(&ScimUser {
            id: user_id,
            email,
            disabled,
            external_id,
            source: Some("scim".to_owned()),
            org_id: Some(org_id),
        }),
        &ctx.request_id,
    )
}

/// Flat PUT/PATCH/DELETE updates (`_patch_updates` output + PUT mapping).
#[derive(Debug, Default)]
struct UserUpdates {
    email: Option<Option<String>>,
    external_id: Option<String>,
    groups: Option<Value>,
    active: Option<bool>,
}

/// RFC 7644 `Operations` → flat updates across the IdP dialects
/// (`_patch_updates`): Entra (`op: "Replace"`, `path: "active"`, string
/// booleans), Okta (no path, value object), Keycloak (real booleans,
/// `groups`).
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
fn patch_updates(
    obj: &serde_json::Map<String, Value>,
    request_id: &str,
) -> Result<UserUpdates, Response> {
    let mut updates = UserUpdates::default();
    let Some(Value::Array(operations)) = obj.get("Operations") else {
        return Err(scim_error(
            StatusCode::BAD_REQUEST,
            "PATCH body carries no Operations list",
            Some("invalidValue"),
            request_id,
        ));
    };
    for op in operations {
        let Some(op) = op.as_object() else { continue };
        let kind = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        if kind != "replace" && kind != "add" {
            continue;
        }
        match op.get("path") {
            None | Some(Value::Null) => {
                if let Some(Value::Object(fields)) = op.get("value") {
                    for (key, value) in fields {
                        collect_update(key, Some(value), &mut updates);
                    }
                }
            }
            Some(Value::String(path)) => {
                collect_update(path, op.get("value"), &mut updates);
            }
            Some(_) => {}
        }
    }
    Ok(updates)
}

fn collect_update(path: &str, value: Option<&Value>, updates: &mut UserUpdates) {
    let p = path.trim().to_lowercase();
    if p == "active" {
        if let Some(active) = coerce_active(value) {
            updates.active = Some(active);
        }
    } else if p == "emails" {
        updates.email = Some(email_from(value));
    } else if p.starts_with("emails") {
        // Entra path form: emails[type eq "work"].value with a plain string.
        if let Some(Value::String(s)) = value {
            updates.email = Some(Some(s.clone()));
        }
    } else if p == "groups" {
        updates.groups = Some(value.cloned().unwrap_or(Value::Null));
    } else if p == "externalid" {
        if let Some(Value::String(s)) = value {
            if !s.trim().is_empty() {
                updates.external_id = Some(s.trim().to_owned());
            }
        }
    }
}

/// Shared PUT/PATCH/DELETE core (`_apply_updates`): email/groups/active
/// transitions. Deactivation revokes ALL the user's keys; reactivation only
/// re-enables the user.
#[allow(clippy::result_large_err)] // `Response` errors are this module's shape
async fn apply_updates(
    state: &Arc<AppState>,
    ctx: &ScimCtx,
    user_id: &str,
    updates: &UserUpdates,
) -> Result<ScimUser, Response> {
    let request_id = &ctx.request_id;
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return Err(unhandled_500()),
    };
    let uid = user_id.trim().to_lowercase();
    let existing = match load_scim_user(&mut tx, &uid).await {
        Ok(user) => user,
        Err(_) => {
            tx.rollback().await;
            return Err(unhandled_500());
        }
    };
    let Some(current) = existing.filter(user_visible) else {
        tx.rollback().await;
        return Err(scim_error(
            StatusCode::NOT_FOUND,
            "user not found",
            None,
            request_id,
        ));
    };
    let mut email = current.email.clone();
    let mut disabled = current.disabled;
    let mut external_id = current.external_id.clone();
    let mut org_id = current.org_id.clone();
    let mut group_lost: Vec<RevokedKey> = Vec::new();
    let mut deprovisioned: Vec<RevokedKey> = Vec::new();
    let mut actions: Vec<&str> = Vec::new();
    if let Some(next) = &updates.email {
        email = next.clone();
        if tx
            .execute(
                "UPDATE users SET email = ? WHERE id = ?",
                &[Val::opt_str(email.clone()), Val::str(&uid)],
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return Err(unhandled_500());
        }
    }
    if let Some(next) = &updates.external_id {
        let anchored = match tx
            .fetch_optional(
                "SELECT id FROM users WHERE external_id = ?",
                &[Val::str(next)],
            )
            .await
        {
            Ok(row) => row,
            Err(_) => {
                tx.rollback().await;
                return Err(unhandled_500());
            }
        };
        if let Some(row) = anchored {
            let anchored_id = row.string_("id");
            if anchored_id != uid {
                tx.rollback().await;
                return Err(scim_error(
                    StatusCode::CONFLICT,
                    &format!("externalId is anchored to user {}", quote(&anchored_id),),
                    Some("uniqueness"),
                    request_id,
                ));
            }
        }
        external_id = Some(next.clone());
        if tx
            .execute(
                "UPDATE users SET external_id = ? WHERE id = ?",
                &[Val::str(next), Val::str(&uid)],
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return Err(unhandled_500());
        }
    }
    if let Some(groups) = &updates.groups {
        let (team_roles, base_role) =
            map_teams_role(&ctx.mappings, &ctx.sso.default_role, Some(groups));
        match replace_memberships(&mut tx, &uid, &btree_pairs(&team_roles)).await {
            Ok(lost) => group_lost = lost,
            Err(_) => {
                tx.rollback().await;
                return Err(unhandled_500());
            }
        }
        if !team_roles.is_empty() {
            let resolved_org = match org_for(&mut tx, &team_roles, request_id).await {
                Ok(org) => org,
                Err(resp) => {
                    tx.rollback().await;
                    return Err(resp);
                }
            };
            if tx
                .execute(
                    "UPDATE users SET role = ?, org_id = ? WHERE id = ?",
                    &[
                        Val::str(&base_role),
                        Val::str(&resolved_org),
                        Val::str(&uid),
                    ],
                )
                .await
                .is_err()
            {
                tx.rollback().await;
                return Err(unhandled_500());
            }
            org_id = Some(resolved_org);
        }
    }
    if let Some(active) = updates.active {
        if !active && !disabled {
            disabled = true;
            // Deactivation also revokes the user's admin sessions, like the
            // admin disable path does.
            let revoked_ts = tx.ts_placeholder();
            if tx
                .execute(
                    &format!(
                        "UPDATE users SET disabled = ?, session_revoked_at = {revoked_ts} \
                         WHERE id = ?"
                    ),
                    &[
                        Val::Bool(true),
                        tx.ts_value(chrono::Utc::now()),
                        Val::str(&uid),
                    ],
                )
                .await
                .is_err()
            {
                tx.rollback().await;
                return Err(unhandled_500());
            }
            match revoke_all_keys(&mut tx, &uid).await {
                Ok(keys) => deprovisioned = keys,
                Err(_) => {
                    tx.rollback().await;
                    return Err(unhandled_500());
                }
            }
            if crate::mcp_oauth::purge_user_tokens_in_tx(&mut tx, &uid)
                .await
                .is_err()
            {
                tx.rollback().await;
                return Err(unhandled_500());
            }
            if events::notify(&mut tx, events::USER_DISABLE, Some(&uid))
                .await
                .is_err()
            {
                tx.rollback().await;
                return Err(unhandled_500());
            }
            actions.push("scim.user.deactivate");
        } else if active && disabled {
            disabled = false;
            if tx
                .execute(
                    "UPDATE users SET disabled = ? WHERE id = ?",
                    &[Val::Bool(false), Val::str(&uid)],
                )
                .await
                .is_err()
            {
                tx.rollback().await;
                return Err(unhandled_500());
            }
            actions.push("scim.user.activate");
        }
    }
    // Memberships, role or email may have moved: peers drop their caches
    // rather than serving the old reach until the principal TTL.
    if events::notify(&mut tx, events::TENANCY_CHANGED, Some(&uid))
        .await
        .is_err()
    {
        tx.rollback().await;
        return Err(unhandled_500());
    }
    if tx.commit().await.is_err() {
        return Err(unhandled_500());
    }
    finish_revokes(state, &group_lost, "key.revoke.group_loss", request_id).await;
    finish_revokes(
        state,
        &deprovisioned,
        "key.revoke.scim_deprovision",
        request_id,
    )
    .await;
    if !group_lost.is_empty() {
        // Group loss can leave cached OAuth tokens and `dg:` delegation
        // entries naming a team the user has left; the per-key revoke above
        // cannot reach them. Drop the whole key cache like `patch_group`.
        state.cache.clear().await;
    }
    if actions.contains(&"scim.user.deactivate") {
        // An agent this user owns stops with them (its key lookup reads the
        // owner's `disabled`), and its keys are not the user's own: drop the
        // whole key cache, as every peer does on `user.disable`.
        state.cache.clear().await;
        crate::mcp_oauth::forget_all_user_cached(state, &uid);
    }
    state.admin_principals.invalidate(&uid).await;
    if actions.is_empty() {
        audit(state, "scim.user.update", &uid, None, request_id);
    } else {
        for action in &actions {
            audit(state, action, &uid, None, request_id);
        }
    }
    Ok(ScimUser {
        id: uid,
        email,
        disabled,
        external_id,
        source: Some("scim".to_owned()),
        org_id,
    })
}

/// `PUT /scim/v2/Users/{user_id}`: full replace. A differing userName is a
/// rename on the IdP side — rejected loudly, never forked.
pub async fn replace_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let obj = match read_body(&state, body, &ctx.request_id).await {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    if let Some(Value::String(name)) = obj.get("userName") {
        if name.trim().to_lowercase() != user_id.trim().to_lowercase() {
            return scim_error(
                StatusCode::CONFLICT,
                &format!(
                    "userName {} does not match user {}; renames are not supported — delete \
                     and re-provision, or contact the gateway admin",
                    quote(name),
                    quote(&user_id),
                ),
                Some("mutability"),
                &ctx.request_id,
            );
        }
    }
    let mut updates = UserUpdates::default();
    if let Some(Value::String(s)) = obj.get("externalId") {
        if !s.trim().is_empty() {
            updates.external_id = Some(s.trim().to_owned());
        }
    }
    if obj.contains_key("active") {
        if let Some(active) = coerce_active(obj.get("active")) {
            updates.active = Some(active);
        }
    }
    if obj.contains_key("emails") {
        updates.email = Some(email_from(obj.get("emails")));
    }
    if let Some(groups) = obj.get("groups") {
        updates.groups = Some(groups.clone());
    }
    match apply_updates(&state, &ctx, &user_id, &updates).await {
        Ok(user) => scim_json(StatusCode::OK, user_resource(&user), &ctx.request_id),
        Err(resp) => resp,
    }
}

/// `PATCH /scim/v2/Users/{user_id}`: the three IdP dialects.
pub async fn patch_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let obj = match read_body(&state, body, &ctx.request_id).await {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let updates = match patch_updates(&obj, &ctx.request_id) {
        Ok(updates) => updates,
        Err(resp) => return resp,
    };
    match apply_updates(&state, &ctx, &user_id, &updates).await {
        Ok(user) => scim_json(StatusCode::OK, user_resource(&user), &ctx.request_id),
        Err(resp) => resp,
    }
}

/// `DELETE /scim/v2/Users/{user_id}` = deprovision: disable + revoke keys.
/// The row is kept so history stays attributable.
pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<String>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let updates = UserUpdates {
        active: Some(false),
        ..UserUpdates::default()
    };
    match apply_updates(&state, &ctx, &user_id, &updates).await {
        Ok(_) => with_request_id(StatusCode::NO_CONTENT.into_response(), &ctx.request_id),
        Err(resp) => resp,
    }
}

// --------------------------------------------------------------------------- //
// Groups: group push for identities that never log in interactively
// --------------------------------------------------------------------------- //

/// (team_id, role) for an IdP group name, or None when unmapped.
fn group_mapping(
    mappings: &[GroupMapping],
    display_name: &str,
) -> Option<(String, Option<String>)> {
    mappings
        .iter()
        .find(|m| m.group == display_name)
        .map(|m| (m.team.clone(), m.role.clone()))
}

/// IdP-sourced member ids of the mapped team, stable order.
async fn group_members(tx: &mut dbx::Tx, team_id: &str) -> Result<Vec<String>, sqlx::Error> {
    Ok(tx
        .fetch_all(
            "SELECT team_membership.user_id AS user_id FROM team_membership \
             JOIN users ON users.id = team_membership.user_id \
             WHERE team_membership.team_id = ? AND users.source IN ('sso', 'scim') \
             ORDER BY team_membership.user_id",
            &[Val::str(team_id)],
        )
        .await?
        .iter()
        .map(|row| row.string_("user_id"))
        .collect())
}

fn group_resource(display_name: &str, members: &[String]) -> Value {
    serde_json::json!({
        "schemas": [GROUP_SCHEMA],
        "id": display_name,
        "displayName": display_name,
        "members": members.iter().map(|uid| serde_json::json!({
            "value": uid,
            "$ref": format!("/scim/v2/Users/{uid}"),
            "type": "User",
        })).collect::<Vec<_>>(),
        "meta": {"resourceType": "Group", "location": format!("/scim/v2/Groups/{display_name}")},
    })
}

/// `GET /scim/v2/Groups`.
pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let (start, count) = match pagination(&query, &ctx.request_id) {
        Ok(page) => page,
        Err(resp) => return resp,
    };
    let mut names: Vec<String> = ctx.mappings.iter().map(|m| m.group.clone()).collect();
    if let Some(filter) = query.get("filter") {
        match eq_filter_value(filter, "displayName") {
            Some(wanted) => names.retain(|n| *n == wanted),
            None => {
                return scim_error(
                    StatusCode::BAD_REQUEST,
                    "only the filter displayName eq \"...\" is supported",
                    Some("invalidFilter"),
                    &ctx.request_id,
                );
            }
        }
    }
    let total = names.len();
    let page_names: Vec<String> = names.into_iter().skip(start - 1).take(count).collect();
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let mut resources = Vec::with_capacity(page_names.len());
    for name in &page_names {
        let members = match group_mapping(&ctx.mappings, name) {
            Some((team_id, _)) => match group_members(&mut tx, &team_id).await {
                Ok(members) => members,
                Err(_) => {
                    tx.rollback().await;
                    return unhandled_500();
                }
            },
            None => Vec::new(),
        };
        resources.push(group_resource(name, &members));
    }
    tx.rollback().await;
    let items = resources.len();
    scim_json(
        StatusCode::OK,
        serde_json::json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": items,
            "Resources": resources,
        }),
        &ctx.request_id,
    )
}

/// `GET /scim/v2/Groups/{display_name}`: unmapped groups read back empty.
pub async fn get_group(
    State(state): State<Arc<AppState>>,
    Path(display_name): Path<String>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some((team_id, _)) = group_mapping(&ctx.mappings, &display_name) else {
        return scim_json(
            StatusCode::OK,
            group_resource(&display_name, &[]),
            &ctx.request_id,
        );
    };
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let members = match group_members(&mut tx, &team_id).await {
        Ok(members) => members,
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    tx.rollback().await;
    scim_json(
        StatusCode::OK,
        group_resource(&display_name, &members),
        &ctx.request_id,
    )
}

/// `POST /scim/v2/Groups`: Okta "Push Groups" creates the group before
/// pushing members. Nothing to store — the team mapping is config — so this
/// echoes the resource.
pub async fn create_group(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let obj = match read_body(&state, body, &ctx.request_id).await {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let display_name = match obj.get("displayName").and_then(Value::as_str) {
        Some(name) if !name.trim().is_empty() => name.to_owned(),
        _ => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                "displayName is required",
                Some("invalidValue"),
                &ctx.request_id,
            );
        }
    };
    audit(
        &state,
        "scim.group.link",
        &display_name,
        None,
        &ctx.request_id,
    );
    scim_json(
        StatusCode::CREATED,
        group_resource(display_name.trim(), &[]),
        &ctx.request_id,
    )
}

/// An operation's path: unset values (null, false, 0, empty containers) are
/// the empty path, anything else its text.
fn op_path(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "true".to_owned(),
        Some(Value::Number(n)) => {
            if n.as_f64().is_some_and(|f| f == 0.0) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(Value::Array(a)) if a.is_empty() => String::new(),
        Some(Value::Object(o)) if o.is_empty() => String::new(),
        Some(other) => other.to_string(),
    }
}

/// Member ids from a PATCH value: [{value: id}] (Okta/Entra) or [id]
/// (`_member_ids`).
fn member_ids(value: Option<&Value>) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    if let Some(Value::Array(list)) = value {
        for entry in list {
            match entry {
                Value::String(s) => {
                    if !s.trim().is_empty() {
                        ids.insert(s.trim().to_lowercase());
                    }
                }
                Value::Object(_) => {
                    if let Some(Value::String(s)) = entry.get("value") {
                        ids.insert(s.trim().to_lowercase());
                    }
                }
                _ => {}
            }
        }
    }
    ids
}

/// `PATCH /scim/v2/Groups/{display_name}`: add/remove/replace members.
/// Removing a member revokes their keys in the lost team — the same
/// offboarding bite as an SSO re-login or a SCIM group change.
pub async fn patch_group(
    State(state): State<Arc<AppState>>,
    Path(display_name): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let ctx = match gate(&state, &parts.headers, parts.uri.path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let obj = match read_body(&state, body, &ctx.request_id).await {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let Some(Value::Array(operations)) = obj.get("Operations") else {
        return scim_error(
            StatusCode::BAD_REQUEST,
            "PATCH body carries no Operations list",
            Some("invalidValue"),
            &ctx.request_id,
        );
    };
    let Some((team_id, team_role)) = group_mapping(&ctx.mappings, &display_name) else {
        // Unmapped group: accepted and ignored — Okta pushes every group it
        // manages, most of which mean nothing to the gateway.
        return scim_json(
            StatusCode::OK,
            group_resource(&display_name, &[]),
            &ctx.request_id,
        );
    };
    let mut add_ids: BTreeSet<String> = BTreeSet::new();
    let mut remove_ids: BTreeSet<String> = BTreeSet::new();
    let mut replace_ids: Option<BTreeSet<String>> = None;
    for op in operations {
        let Some(op) = op.as_object() else { continue };
        let kind = op
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        // `str(op.get("path") or "")`, then stripped.
        let path = op_path(op.get("path"));
        let path = path.trim().to_owned();
        let member_match = member_path_value(&path);
        if kind == "add" && (path.eq_ignore_ascii_case("members") || path.is_empty()) {
            add_ids.extend(member_ids(op.get("value")));
        } else if kind == "remove" && member_match.is_some() {
            remove_ids.insert(member_match.expect("checked").trim().to_lowercase());
        } else if kind == "remove" && path.eq_ignore_ascii_case("members") {
            remove_ids.extend(member_ids(op.get("value")));
        } else if kind == "replace" && (path.eq_ignore_ascii_case("members") || path.is_empty()) {
            replace_ids = Some(member_ids(op.get("value")));
        }
    }
    let mut tx = match dbx::begin(&state.db).await {
        Ok(tx) => tx,
        Err(_) => return unhandled_500(),
    };
    let current: BTreeSet<String> = match group_members(&mut tx, &team_id).await {
        Ok(members) => members.into_iter().collect(),
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    if let Some(replace) = &replace_ids {
        add_ids.extend(replace.difference(&current).cloned());
        remove_ids.extend(current.difference(replace).cloned());
    }
    let team_org: Option<String> = match tx
        .fetch_optional(
            "SELECT org_id FROM teams WHERE id = ?",
            &[Val::str(&team_id)],
        )
        .await
    {
        Ok(Some(row)) => row.opt_string("org_id"),
        Ok(None) => {
            tx.rollback().await;
            return scim_error(
                StatusCode::NOT_FOUND,
                &format!("mapped team {} does not exist", quote(&team_id)),
                None,
                &ctx.request_id,
            );
        }
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    let mut revoked: Vec<RevokedKey> = Vec::new();
    let mut touched: Vec<String> = Vec::new();
    let mut member_removed = false;
    for uid in sorted_difference(&add_ids, &current) {
        let user = match load_scim_user(&mut tx, &uid).await {
            Ok(user) => user,
            Err(_) => {
                tx.rollback().await;
                return unhandled_500();
            }
        };
        let Some(user) = user else {
            tx.rollback().await;
            return scim_error(
                StatusCode::NOT_FOUND,
                &format!("member {} is not a SCIM user", quote(&uid)),
                Some("invalidValue"),
                &ctx.request_id,
            );
        };
        if !user_visible(&user) {
            tx.rollback().await;
            return scim_error(
                StatusCode::CONFLICT,
                &format!(
                    "member {} is managed locally by the gateway admin",
                    quote(&uid),
                ),
                Some("mutability"),
                &ctx.request_id,
            );
        }
        if user.org_id != team_org {
            tx.rollback().await;
            return scim_error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "member {} belongs to a different organization than team {}",
                    quote(&uid),
                    quote(&team_id),
                ),
                Some("invalidValue"),
                &ctx.request_id,
            );
        }
        if tx
            .execute(
                "INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, ?)",
                &[
                    Val::str(&team_id),
                    Val::str(&uid),
                    Val::opt_str(team_role.clone()),
                ],
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return unhandled_500();
        }
        touched.push(uid);
    }
    for uid in sorted_intersection(&remove_ids, &current) {
        if tx
            .execute(
                "DELETE FROM team_membership WHERE team_id = ? AND user_id = ?",
                &[Val::str(&team_id), Val::str(&uid)],
            )
            .await
            .is_err()
        {
            tx.rollback().await;
            return unhandled_500();
        }
        match revoke_team_keys(&mut tx, &uid, &team_id).await {
            Ok(keys) => revoked.extend(keys),
            Err(_) => {
                tx.rollback().await;
                return unhandled_500();
            }
        }
        member_removed = true;
        touched.push(uid);
    }
    if !touched.is_empty()
        && events::notify(
            &mut tx,
            events::TENANCY_CHANGED,
            Some(&format!("group:{display_name}")),
        )
        .await
        .is_err()
    {
        tx.rollback().await;
        return unhandled_500();
    }
    let members = match group_members(&mut tx, &team_id).await {
        Ok(members) => members,
        Err(_) => {
            tx.rollback().await;
            return unhandled_500();
        }
    };
    if tx.commit().await.is_err() {
        return unhandled_500();
    }
    finish_revokes(&state, &revoked, "key.revoke.group_loss", &ctx.request_id).await;
    if member_removed {
        // The same offboarding bite as the SSO login path: a group removal
        // can leave a `dg:` delegation entry naming a human who is no longer
        // in the team, and those are cached by key hash — the per-key
        // revoke above cannot reach them. Only on an actual removal, never
        // on every group write.
        state.cache.clear().await;
    }
    for uid in &touched {
        state.admin_principals.invalidate(uid).await;
    }
    if !touched.is_empty() {
        audit(
            &state,
            "scim.group.members",
            &format!("{display_name} ({} changed)", touched.len()),
            Some(&team_id),
            &ctx.request_id,
        );
    }
    scim_json(
        StatusCode::OK,
        group_resource(&display_name, &members),
        &ctx.request_id,
    )
}

fn sorted_difference(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Vec<String> {
    a.difference(b).cloned().collect()
}

fn sorted_intersection(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Vec<String> {
    a.intersection(b).cloned().collect()
}

/// `DELETE /scim/v2/Groups/{display_name}`: unlinking a pushed group. The
/// team and its memberships are NOT touched — deleting a group link must not
/// offboard a team.
pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    Path(display_name): Path<String>,
    req: Request,
) -> Response {
    let ctx = match gate(&state, req.headers(), req.uri().path()).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    audit(
        &state,
        "scim.group.unlink",
        &display_name,
        None,
        &ctx.request_id,
    );
    with_request_id(StatusCode::NO_CONTENT.into_response(), &ctx.request_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_filters_match_what_entra_sends() {
        assert_eq!(
            eq_filter_value(r#"userName eq "Bob@acme.example""#, "userName"),
            Some("Bob@acme.example".to_owned())
        );
        assert_eq!(
            eq_filter_value(r#"  USERNAME  EQ  "x"  "#, "userName"),
            Some("x".to_owned())
        );
        assert_eq!(
            eq_filter_value(r#"externalId eq "entra-obj-123""#, "externalId"),
            Some("entra-obj-123".to_owned())
        );
        assert_eq!(
            eq_filter_value(r#"userName eq """#, "userName"),
            Some(String::new())
        );
        for bad in [
            r#"emails co "acme""#,
            r#"userName eq Bob"#,
            r#"userName eq "a" extra"#,
            r#"userName ne "a""#,
            "userName",
            r#"displayName eq "x""#,
        ] {
            assert_eq!(eq_filter_value(bad, "userName"), None, "{bad}");
            assert_eq!(eq_filter_value(bad, "externalId"), None, "{bad}");
        }
        // The attribute name is keyword-matched, the value verbatim.
        assert_eq!(
            eq_filter_value(r#"externalId eq "  spaced  ""#, "externalId"),
            Some("  spaced  ".to_owned())
        );
    }

    #[test]
    fn group_filters_and_member_paths_match() {
        assert_eq!(
            eq_filter_value(r#"displayName eq "LLM-Platform""#, "displayName"),
            Some("LLM-Platform".to_owned())
        );
        assert_eq!(eq_filter_value(r#"userName eq "x""#, "displayName"), None);
        assert_eq!(
            member_path_value(r#"members[value eq "svc-bot@acme.example"]"#),
            Some("svc-bot@acme.example".to_owned())
        );
        assert_eq!(
            member_path_value(r#"Members[Value EQ "A@x"]"#),
            Some("A@x".to_owned())
        );
        assert_eq!(member_path_value("members"), None);
        assert_eq!(member_path_value(r#"members[value eq "a" extra]"#), None);
    }

    #[test]
    fn filters_with_non_ascii_text_do_not_panic() {
        // Two bytes after the attribute need not be a char boundary.
        for filter in ["userName €", "userName é", "userName \u{1F600}"] {
            assert_eq!(eq_filter_value(filter, "userName"), None, "{filter}");
        }
        for path in ["members[€", "members[value €", "members[value é]"] {
            assert_eq!(member_path_value(path), None, "{path}");
        }
        assert_eq!(
            eq_filter_value(r#"userName eq "Zoë@acme.example""#, "userName"),
            Some("Zoë@acme.example".to_owned())
        );
    }

    #[test]
    fn active_coerces_entra_string_booleans() {
        assert_eq!(coerce_active(Some(&Value::Bool(true))), Some(true));
        assert_eq!(
            coerce_active(Some(&Value::String("True".to_owned()))),
            Some(true)
        );
        assert_eq!(
            coerce_active(Some(&Value::String("False".to_owned()))),
            Some(false)
        );
        assert_eq!(
            coerce_active(Some(&Value::String(" false ".to_owned()))),
            Some(false)
        );
        assert_eq!(coerce_active(Some(&Value::String("yes".to_owned()))), None);
        assert_eq!(coerce_active(Some(&Value::from(1))), None);
        assert_eq!(coerce_active(None), None);
    }

    #[test]
    fn emails_prefer_the_primary_entry() {
        let list = serde_json::json!([
            {"value": "a@x", "primary": false},
            {"value": "b@x", "primary": true},
        ]);
        assert_eq!(email_from(Some(&list)), Some("b@x".to_owned()));
        let list = serde_json::json!([{"value": "a@x"}]);
        assert_eq!(email_from(Some(&list)), Some("a@x".to_owned()));
        // Malformed entries are skipped, not fatal (gateway `_email_from`).
        let list = serde_json::json!([{}, {"value": 5}, {"value": "a@b.c", "primary": true}]);
        assert_eq!(email_from(Some(&list)), Some("a@b.c".to_owned()));
        let list = serde_json::json!([{}, {"value": 5}, {"value": "first@x"}, {"value": "b@x"}]);
        assert_eq!(email_from(Some(&list)), Some("first@x".to_owned()));
        assert_eq!(email_from(Some(&Value::String("a@x".to_owned()))), None);
        assert_eq!(email_from(None), None);
    }

    #[test]
    fn patch_updates_cover_the_three_idp_dialects() {
        let entra = serde_json::json!({
            "Operations": [{"op": "Replace", "path": "active", "value": "False"}],
        });
        let updates = patch_updates(entra.as_object().unwrap(), "req").unwrap();
        assert_eq!(updates.active, Some(false));

        let okta = serde_json::json!({
            "Operations": [{"op": "replace", "value": {"active": true}}],
        });
        let updates = patch_updates(okta.as_object().unwrap(), "req").unwrap();
        assert_eq!(updates.active, Some(true));

        // Explicit null path behaves like an omitted path (gateway
        // `_patch_updates`): fields are collected from the value object.
        let null_path = serde_json::json!({
            "Operations": [{"op": "replace", "path": null, "value": {"active": false}}],
        });
        let updates = patch_updates(null_path.as_object().unwrap(), "req").unwrap();
        assert_eq!(updates.active, Some(false));

        let multi = serde_json::json!({
            "Operations": [
                {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "b@x"},
                {"op": "Replace", "path": "active", "value": "False"},
            ],
        });
        let updates = patch_updates(multi.as_object().unwrap(), "req").unwrap();
        assert_eq!(updates.active, Some(false));
        assert_eq!(updates.email, Some(Some("b@x".to_owned())));

        let missing = serde_json::json!({"schemas": []});
        let err = patch_updates(missing.as_object().unwrap(), "req").unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // Unknown ops are skipped, like the gateway.
        let remove = serde_json::json!({
            "Operations": [{"op": "remove", "path": "active"}],
        });
        let updates = patch_updates(remove.as_object().unwrap(), "req").unwrap();
        assert_eq!(updates.active, None);
    }

    #[test]
    fn pagination_follows_rfc_7644() {
        let page = |pairs: &[(&str, &str)]| {
            let query: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            pagination(&query, "req")
        };
        // Absent params take the defaults.
        assert_eq!(page(&[]).unwrap(), (1, 100));
        assert_eq!(
            page(&[("startIndex", " 7 "), ("count", "+3")]).unwrap(),
            (7, 3)
        );
        // Below the floor reads as the floor; count is capped at maxResults.
        assert_eq!(
            page(&[("startIndex", "0"), ("count", "-1")]).unwrap(),
            (1, 0)
        );
        assert_eq!(page(&[("startIndex", "-5")]).unwrap(), (1, 100));
        assert_eq!(
            page(&[("count", "99999999999999999999999999999999999999999")]).unwrap(),
            (1, MAX_RESULTS)
        );
        // Not an integer: SCIM's own 400 invalidValue.
        for bad in ["", "abc", "1.5", "1.0", "1e3", "0x10", "1_0", "+", "--1"] {
            let err = page(&[("startIndex", bad)]).unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad:?}");
        }
    }

    #[test]
    fn db_failures_answer_a_plain_500() {
        let resp = unhandled_500();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get("x-request-id").is_none());
    }

    #[test]
    fn member_ids_accept_both_shapes() {
        let value = serde_json::json!([{"value": "A@x"}, "b@x", "  ", {"value": "  C@x "}]);
        let ids = member_ids(Some(&value));
        assert_eq!(
            ids.into_iter().collect::<Vec<_>>(),
            vec!["a@x".to_owned(), "b@x".to_owned(), "c@x".to_owned()]
        );
        assert!(member_ids(None).is_empty());
        assert!(member_ids(Some(&Value::String("a".to_owned()))).is_empty());
    }
}
