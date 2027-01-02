//! Database metadata editor. Structured forms and the advanced JSON view
//! share validation, section permissions and optimistic concurrency control.
//! Saving changes the draft; reload publishes a version to all replicas.
use crate::credential_routes::{redirects_a_credential, Editor};
use crate::{
    admin_api,
    admin_write::{invalid_body, open, WriteCtx},
    proxy::AppState,
};
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use einfachllm_core::admin_access;
use einfachllm_core::config::{
    layout,
    loader::{self, SecretRef},
    secrets,
    store::{self, Stored},
};
use einfachllm_core::errors::detail_response;
use einfachllm_core::rbac::{Permission, Principal, PrincipalKind, Scope};
use serde::Deserialize;
use serde_json::{json, Value as Json};
use std::collections::BTreeSet;
use std::sync::Arc;

const REDIRECTED_CREDENTIAL: &str = "this change would send a credential to a host it was not used with — enter the credential itself in this change, or ask a full admin";
const MOVED_CREDENTIAL: &str = "this change would send a stored credential to a host it was not used with — enter the credential itself in this change, or name a reference that no published configuration uses yet";
const DOCUMENT_NAME: &str = "metadata.json";
const EDITABLE_VALUES: &[&str] = &[
    "runtime.currency",
    "routing.upstream_model_check",
    "routing.resilience.first_byte_timeout_seconds",
    "routing.resilience.request_deadline_seconds",
    "routing.resilience.retries.per_target",
    "routing.resilience.circuit_breaker.failures",
    "routing.resilience.circuit_breaker.cooldown_seconds",
    "access.login.session_cookie_secure",
    "access.login.model_catalog",
    "access.login.show_providers",
    "access.admin_ui.hidden_pages",
    "access.max_key_lifetime_days",
    "access.admin_allowed_ips",
    "governance.open_regions",
    "observability.alerts.admin_events",
];
fn key_field(section: &str) -> Option<&'static str> {
    match section {
        "providers" | "mcp_servers" => Some("id"),
        "models" | "aliases" => Some("name"),
        _ => None,
    }
}
/// Where a section's entries live in the metadata document. The routing lists
/// always exist (`store::normalize`); the MCP list is optional and absent until
/// the first server is added.
fn section_path(section: &str) -> [&str; 3] {
    match section {
        "mcp_servers" => ["upstreams", "mcp", "servers"],
        _ => ["routing", section, ""],
    }
}
fn section_items<'a>(doc: &'a Json, section: &str) -> Option<&'a Vec<Json>> {
    section_path(section)
        .iter()
        .filter(|part| !part.is_empty())
        .try_fold(doc, |value, part| value.get(*part))
        .and_then(Json::as_array)
}
/// The section's list, created along the way when absent. `Err` names a
/// document whose shape is not a list there, which the save would refuse too.
fn section_items_mut<'a>(doc: &'a mut Json, section: &str) -> Result<&'a mut Vec<Json>, String> {
    let path = section_path(section);
    let parts: Vec<&str> = path.iter().copied().filter(|p| !p.is_empty()).collect();
    let mut value = doc;
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let object = value
            .as_object_mut()
            .ok_or_else(|| format!("{} must be an object", parts[..index].join(".")))?;
        value =
            object
                .entry(part.to_string())
                .or_insert_with(|| if last { json!([]) } else { json!({}) });
        if value.is_null() {
            *value = if last { json!([]) } else { json!({}) };
        }
    }
    value
        .as_array_mut()
        .ok_or_else(|| format!("{} must be a list", parts.join(".")))
}
/// Sections whose entries carry an upstream bearer in `api_key`, so a write may
/// hand over the credential itself for the local secret store.
fn accepts_api_key(section: &str) -> bool {
    matches!(section, "providers" | "mcp_servers")
}
fn check_api_key(
    ctx: &WriteCtx,
    section: &str,
    api_key: Option<&str>,
) -> Result<(), Box<Response>> {
    let refused = match api_key {
        None => return Ok(()),
        Some(_) if !accepts_api_key(section) => format!("api_key is not accepted for {section}"),
        Some(value) if value.trim().is_empty() => "api_key must not be empty".to_owned(),
        Some(_) => return Ok(()),
    };
    Err(Box::new(
        ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &refused),
    ))
}
/// As `check_api_key`, for a pasted Vertex service-account key handed over for
/// the local secret store / encrypted storage; the entry keeps only the
/// `${local:…}` / `${enc:…}` reference.
fn check_google_key(
    ctx: &WriteCtx,
    section: &str,
    google_service_account_json: Option<&str>,
) -> Result<(), Box<Response>> {
    let refused = match google_service_account_json {
        None => return Ok(()),
        Some(_) if section != "providers" => {
            format!("google_service_account_json is not accepted for {section}")
        }
        Some(value) if value.trim().is_empty() => {
            "google_service_account_json must not be empty".to_owned()
        }
        Some(_) => return Ok(()),
    };
    Err(Box::new(
        ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &refused),
    ))
}
/// As `check_api_key`, for a pasted Entra ID client secret handed over for the
/// local secret store / encrypted storage; the entry keeps only the
/// `${local:…}` / `${enc:…}` reference. Without this path the secret could only
/// ever be an env / secret-manager reference, so a provider's principal could
/// not be completed from the UI alone.
fn check_azure_secret(
    ctx: &WriteCtx,
    section: &str,
    azure_client_secret: Option<&str>,
) -> Result<(), Box<Response>> {
    let refused = match azure_client_secret {
        None => return Ok(()),
        Some(_) if section != "providers" => {
            format!("azure_client_secret is not accepted for {section}")
        }
        Some(value) if value.trim().is_empty() => {
            "azure_client_secret must not be empty".to_owned()
        }
        Some(_) => return Ok(()),
    };
    Err(Box::new(
        ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &refused),
    ))
}
/// The AEAD scope a pasted credential is sealed under: the loader's section
/// name, the entry's id and the field — exactly what `loader::enc_scope_for`
/// computes when it later opens the reference at that position.
fn canonical_enc_scope(section: &str, key: &str, field: &str) -> String {
    let root = match section {
        "mcp_servers" => "mcp",
        other => other,
    };
    einfachllm_core::config::encrypted_secrets::scope(root, Some(key), field)
}

/// Stage every credential a write pasted, each into the field of the entry it
/// names, and return the staged secrets so the caller can persist them on a
/// successful save or drop them (deleting the local file) on a refused one.
/// The entry ends up carrying only the `${local:…}` / `${enc:…}` references.
async fn stage_credentials(
    state: &AppState,
    ctx: &WriteCtx,
    section: &str,
    key: &str,
    entry: &mut serde_json::Map<String, Json>,
    pasted: Vec<(&'static str, String)>,
) -> Result<Vec<StagedSecret>, Response> {
    let mut staged = Vec::with_capacity(pasted.len());
    for (field, value) in pasted {
        let scope = canonical_enc_scope(section, key, field);
        match stage_secret(state, ctx, value, scope).await {
            Ok(secret) => {
                entry.insert(field.into(), json!(secret.reference()));
                staged.push(secret);
            }
            Err(response) => {
                // Keep the write atomic: undo what an earlier field already
                // staged before refusing the whole request.
                unstage(staged).await;
                return Err(response);
            }
        }
    }
    Ok(staged)
}
/// Undo staged credentials after a refused write. A local file is deleted on
/// drop; that I/O stays off the async workers, as on the staging side.
async fn unstage(staged: Vec<StagedSecret>) {
    let _ = tokio::task::spawn_blocking(move || drop(staged)).await;
}
fn staged_fields(
    api_key: Option<String>,
    google_service_account_json: Option<String>,
    azure_client_secret: Option<String>,
) -> Vec<(&'static str, String)> {
    let mut pasted = Vec::new();
    for (field, value) in [
        ("api_key", api_key),
        ("google_service_account_json", google_service_account_json),
        ("azure_client_secret", azure_client_secret),
    ] {
        if let Some(value) = value {
            pasted.push((field, value));
        }
    }
    pasted
}
fn section_unknown(ctx: &WriteCtx, section: &str) -> Response {
    ctx.detail(
        StatusCode::NOT_FOUND,
        &format!(
            "unknown config section {section:?} — editable: aliases, mcp_servers, models, providers"
        ),
    )
}

/// The scope an editable section's `limit_policy` attaches at. These are the
/// sections this editor can attach a policy to. A model, alias or provider
/// reads every dimension (`rpm`, `tpm`, `successful_rpm`), so it never
/// refuses or warns on fit; an MCP server reads only `rpm` (calls to that
/// upstream), so a `tpm`- or `successful_rpm`-only policy is refused there
/// and a mixed one warns. An A2A agent is not editable through this API (it
/// arrives with the document, which
/// [`einfachllm_core::policy::check_attachments`] covers).
fn attach_scope(section: &str) -> Option<einfachllm_core::policy::scopes::AttachScope> {
    use einfachllm_core::policy::scopes::AttachScope;
    match section {
        "models" | "aliases" => Some(AttachScope::Model),
        "providers" => Some(AttachScope::Provider),
        "mcp_servers" => Some(AttachScope::McpServer),
        _ => None,
    }
}

/// Refuse an entry whose `limit_policy` enforces nothing at this section's
/// scope (422), and return the warnings for the dimensions it ignores.
///
/// The refusal lives here, on the *authoring* path, and deliberately not in
/// [`store::load`]: a stored document that already carries a useless
/// attachment must keep loading, or an upgrade would refuse to boot.
fn check_entry_attachment(
    config: &einfachllm_core::config::DpConfig,
    ctx: &WriteCtx,
    section: &str,
    entry: &Json,
) -> Result<Vec<String>, Response> {
    let Some(scope) = attach_scope(section) else {
        return Ok(Vec::new());
    };
    let Some(name) = entry.get("limit_policy").and_then(Json::as_str) else {
        return Ok(Vec::new());
    };
    crate::admin_write::check_policy_attachment(config, Some(name), scope)
        .map_err(|message| ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &message))
}
/// A pasted credential, stored before the record that references it. A local
/// file is deleted again on drop unless `persist`ed after the save succeeds;
/// an encrypted one lives only in the record, so there is nothing to undo.
enum StagedSecret {
    Local(einfachllm_core::config::local_secrets::CreatedSecret),
    Encrypted(String),
}

impl StagedSecret {
    fn reference(&self) -> String {
        match self {
            StagedSecret::Local(secret) => secret.reference(),
            StagedSecret::Encrypted(reference) => reference.clone(),
        }
    }
    fn persist(self) {
        if let StagedSecret::Local(secret) = self {
            secret.persist();
        }
    }
}

/// Store a credential where `encrypted_secrets::storage` says (the owner-only
/// local store, or encrypted into the record); the entry then carries only
/// its `${local:…}` / `${enc:…}` reference.
async fn stage_secret(
    state: &AppState,
    ctx: &WriteCtx,
    value: String,
    scope: String,
) -> Result<StagedSecret, Response> {
    use einfachllm_core::config::{encrypted_secrets, local_secrets};
    let postgres = matches!(&*state.db, einfachllm_core::auth::Db::Postgres(_));
    let result = tokio::task::spawn_blocking(move || match encrypted_secrets::storage(postgres) {
        Some(encrypted_secrets::Storage::Local) => {
            let root = local_secrets::directory().ok_or("local secret storage is unavailable")?;
            local_secrets::store_in(&root, &value).map(StagedSecret::Local)
        }
        Some(encrypted_secrets::Storage::Encrypted) => {
            encrypted_secrets::encrypt_for(&value, &scope).map(StagedSecret::Encrypted)
        }
        None => Err(
            "no credential storage is available; use an environment or secret-manager reference"
                .to_owned(),
        ),
    })
    .await;
    match result {
        Ok(Ok(secret)) => Ok(secret),
        Ok(Err(m)) => Err(ctx.detail(StatusCode::BAD_REQUEST, &m)),
        Err(_) => Err(ctx.db_error()),
    }
}
fn editor_disabled() -> bool {
    matches!(
        std::env::var("EINFACHLLM_CONFIG_EDITOR")
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .as_str(),
        "off" | "0" | "false" | "no"
    )
}
fn require_editable(ctx: &WriteCtx) -> Result<(), Box<Response>> {
    if editor_disabled() {
        return Err(Box::new(ctx.detail(
            StatusCode::CONFLICT,
            "metadata editing is turned off for this deployment (EINFACHLLM_CONFIG_EDITOR=off)",
        )));
    }
    Ok(())
}
fn store_error(ctx: &WriteCtx, error: store::Error) -> Response {
    match error {
        store::Error::Db(_) => ctx.db_error(),
        store::Error::Conflict => ctx.detail(StatusCode::CONFLICT, &error.to_string()),
        store::Error::Invalid(_) => ctx.detail(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}
fn invalid_configuration(message: &str) -> String {
    if message.starts_with("invalid configuration: ") {
        message.to_owned()
    } else {
        format!("invalid configuration: {message}")
    }
}
async fn current(state: &AppState, ctx: &WriteCtx) -> Result<Stored, Response> {
    crate::config_store::required(&state.db)
        .await
        .map_err(|_| ctx.db_error())
}
fn check_revision(
    ctx: &WriteCtx,
    stored: &Stored,
    revision: Option<&str>,
) -> Result<(), Box<Response>> {
    if revision.is_some_and(|r| r != stored.revision.to_string()) {
        return Err(Box::new(store_error(ctx, store::Error::Conflict)));
    }
    Ok(())
}
/// Only the master key or a human user whose base role holds every permission
/// at `all` scope may edit [`layout::PROTECTED_SECTIONS`] (`access`,
/// `governance`). Operator tokens are always refused, and a custom-role user
/// with only `config:write` cannot widen its own role via `access.custom_roles`
/// or alter auth/governance switches.
fn can_edit_protected_sections(principal: &Principal) -> bool {
    match principal.kind {
        PrincipalKind::Master => true,
        PrincipalKind::Operator => false,
        PrincipalKind::User => {
            let base = principal.base_grants();
            Permission::ALL
                .iter()
                .all(|permission| base.get(permission) == Some(&Scope::All))
        }
    }
}

/// Every `${...}` reference under `value`, normalized by the loader's own
/// grammar: `${X}` and `${env:X}` resolve the same secret and must compare
/// equal, or the protected-section copy check below is a string match a
/// different spelling walks past.
fn collect_secret_refs(value: &Json, out: &mut std::collections::BTreeSet<SecretRef>) {
    match value {
        Json::String(s) => out.extend(loader::secret_refs(s)),
        Json::Array(items) => {
            for item in items {
                collect_secret_refs(item, out);
            }
        }
        Json::Object(map) => {
            for v in map.values() {
                collect_secret_refs(v, out);
            }
        }
        _ => {}
    }
}

fn protected_refs(doc: &Json) -> std::collections::BTreeSet<SecretRef> {
    let mut out = std::collections::BTreeSet::new();
    for section in layout::PROTECTED_SECTIONS {
        if let Some(v) = doc.get(*section) {
            collect_secret_refs(v, &mut out);
        }
    }
    out
}

fn unprotected_refs(doc: &Json) -> std::collections::BTreeSet<SecretRef> {
    let mut out = std::collections::BTreeSet::new();
    if let Some(map) = doc.as_object() {
        for (k, v) in map {
            if !layout::PROTECTED_SECTIONS.contains(&k.as_str()) {
                collect_secret_refs(v, &mut out);
            }
        }
    }
    out
}

fn stdio_mcp_servers(doc: &Json) -> Vec<&Json> {
    let mut out = Vec::new();
    for ptr in ["/upstreams/mcp/servers", "/mcp/servers"] {
        if let Some(items) = doc.pointer(ptr).and_then(Json::as_array) {
            for item in items {
                if item
                    .get("transport")
                    .and_then(Json::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("stdio"))
                {
                    out.push(item);
                }
            }
        }
    }
    out
}

fn authorize_document(
    ctx: &WriteCtx,
    current: &Json,
    incoming: &Json,
) -> Result<(), Box<Response>> {
    if incoming.get("tenancy").is_some() {
        return Err(Box::new(ctx.detail(StatusCode::CONFLICT, "users, teams and memberships are database records; edit them on the Teams and Users pages")));
    }
    if !can_edit_protected_sections(&ctx.principal) {
        let changed: Vec<_> = layout::PROTECTED_SECTIONS
            .iter()
            .filter(|section| current.get(**section) != incoming.get(**section))
            .copied()
            .collect();
        if !changed.is_empty() {
            let reason = if ctx.principal.kind == PrincipalKind::Operator {
                format!(
                    "the {} section(s) define roles, auth settings and spend policies — an operator token cannot change them; use the master key",
                    changed.join(", ")
                )
            } else {
                format!(
                    "the {} section(s) define roles, auth settings and spend policies — changing them requires full admin rights or the master key",
                    changed.join(", ")
                )
            };
            return Err(Box::new(ctx.detail(StatusCode::FORBIDDEN, &reason)));
        }
        // C-01: prevent copying a `${...}` secret reference out of a protected
        // section (e.g. `access.sso.client_secret` or `access.scim.token`) into
        // an unprotected section where a controlled upstream could exfiltrate it.
        let from_protected = protected_refs(current);
        if !from_protected.is_empty() {
            let already_unprotected = unprotected_refs(current);
            let next_unprotected = unprotected_refs(incoming);
            // Compare resolved identities, not raw text: a fieldless reference
            // reads the whole secret (exposing a protected `#field`), and a
            // locator alias (an AWS ARN vs name, a GCP version alias) resolves
            // the same secret.
            if next_unprotected.iter().any(|r| {
                !already_unprotected
                    .iter()
                    .any(|u| secrets::refs_overlap(r, u))
                    && from_protected.iter().any(|p| secrets::refs_overlap(r, p))
            }) {
                return Err(Box::new(ctx.detail(
                    StatusCode::FORBIDDEN,
                    "cannot copy secret references from protected sections (access, governance) into unprotected configuration",
                )));
            }
        }
        // H-01: stdio MCP servers execute arbitrary local OS commands under the
        // gateway UID; restrict adding, modifying or removing them to full admins
        // or the master key.
        if stdio_mcp_servers(current) != stdio_mcp_servers(incoming) {
            let reason = if ctx.principal.kind == PrincipalKind::Operator {
                "stdio MCP servers execute local commands on the gateway host — an operator token cannot change them; use the master key"
            } else {
                "stdio MCP servers execute local commands on the gateway host — changing them requires full admin rights or the master key"
            };
            return Err(Box::new(ctx.detail(StatusCode::FORBIDDEN, reason)));
        }
    }
    Ok(())
}
async fn save(
    state: &AppState,
    ctx: &WriteCtx,
    stored: &Stored,
    doc: Json,
    staged: &[StagedSecret],
) -> Result<(), Response> {
    let doc = validate(&state.db, ctx, stored, doc, staged).await?;
    persist(state, ctx, stored, &doc).await
}
async fn validate(
    db: &einfachllm_core::auth::Db,
    ctx: &WriteCtx,
    stored: &Stored,
    mut doc: Json,
    staged: &[StagedSecret],
) -> Result<Json, Response> {
    if let Err(e) = require_editable(ctx) {
        return Err(*e);
    }
    if let Err(e) = authorize_document(ctx, &stored.draft, &doc) {
        return Err(*e);
    }
    store::normalize(&mut doc).map_err(|m| ctx.detail(StatusCode::BAD_REQUEST, &m))?;
    let (editor, status, refusal) = if can_edit_protected_sections(&ctx.principal) {
        (Editor::Full, StatusCode::BAD_REQUEST, MOVED_CREDENTIAL)
    } else {
        (
            Editor::Limited,
            StatusCode::FORBIDDEN,
            REDIRECTED_CREDENTIAL,
        )
    };
    let staged: Vec<String> = staged.iter().map(StagedSecret::reference).collect();
    if redirects_a_credential(db, stored, &doc, &staged, editor)
        .await
        .map_err(|_| ctx.db_error())?
    {
        return Err(ctx.detail(status, refusal));
    }
    store::check_document(&doc).map_err(|e| store_error(ctx, e))?;
    // An admin save must not publish an attachment that enforces nothing at
    // its scope. This is the authoring gate: `store::load` (and therefore
    // boot) stays permissive, so an existing document that carries such an
    // attachment keeps loading instead of blocking an upgrade.
    let config = store::load(db, doc.clone())
        .await
        .map_err(|m| ctx.detail(StatusCode::BAD_REQUEST, &invalid_configuration(&m)))?;
    // The author of a new admin address list must be on it. Publishing checks
    // again: somebody else may do that from another address.
    const ADMIN_LIST: &str = "/access/admin_allowed_ips";
    if doc.pointer(ADMIN_LIST) != stored.draft.pointer(ADMIN_LIST) {
        if let Some(problem) = admin_access::publication_problem(&config.settings.admin_allowed_ips)
        {
            return Err(ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &problem));
        }
    }
    // Only an inert attachment this save *introduces* is refused. One the
    // stored draft already carries (written before the check existed) is
    // reported on every reload instead; refusing it here would block every
    // unrelated edit until the admin finds and fixes it.
    let problems = |config: &einfachllm_core::config::schema::Config| {
        let mut all = einfachllm_core::policy::inert_attachments(config);
        all.extend(einfachllm_core::policy::budget_attachment_problems(config));
        all
    };
    let before: BTreeSet<String> = match store::load(db, stored.draft.clone()).await {
        Ok(previous) => problems(&previous).into_iter().collect(),
        Err(_) => BTreeSet::new(),
    };
    if let Some(new) = problems(&config)
        .into_iter()
        .find(|message| !before.contains(message))
    {
        return Err(ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &new));
    }
    Ok(doc)
}
async fn persist(
    state: &AppState,
    ctx: &WriteCtx,
    stored: &Stored,
    doc: &Json,
) -> Result<(), Response> {
    store::save_draft(&state.db, stored.revision, doc)
        .await
        .map_err(|e| store_error(ctx, e))
}
fn json_response_ctx(request_id: &str, body: Json) -> Response {
    einfachllm_core::errors::with_request_id(
        axum::http::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("static response"),
        request_id,
    )
}

/// Compatibility URL for the advanced editor. This is a generated JSON view
/// of records, not a physical file or the persisted representation.
pub async fn files_get(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match admin_api::require(
        &state,
        req.headers(),
        req.uri().path(),
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return r,
    };
    let stored = match crate::config_store::required(&state.db).await {
        Ok(s) => s,
        Err(_) => {
            return detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata database unavailable",
                &ctx.request_id,
            )
        }
    };
    json_response_ctx(
        &ctx.request_id,
        json!({"dir": "database", "writable": !editor_disabled(), "reason": if editor_disabled() { Some("disabled") } else { None },
        "files": [{"name": DOCUMENT_NAME, "content": serde_json::to_string_pretty(&stored.draft).expect("JSON"), "editable": true, "revision": stored.revision.to_string()}]}),
    )
}
#[derive(Deserialize)]
struct SaveConfigBody {
    content: String,
    revision: Option<String>,
}
pub async fn files_put(
    State(state): State<Arc<AppState>>,
    AxumPath(name): AxumPath<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if name != DOCUMENT_NAME {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            "YAML is bootstrap-only; edit metadata.json or use the structured forms",
        );
    }
    let Ok(body) = ctx.parse::<SaveConfigBody>() else {
        return invalid_body(&ctx);
    };
    let doc = match serde_json::from_str::<Json>(&body.content) {
        Ok(d) => d,
        Err(_) => return ctx.detail(StatusCode::BAD_REQUEST, "metadata must be valid JSON"),
    };
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, body.revision.as_deref()) {
        return *r;
    }
    let doc = match validate(&state.db, &ctx, &stored, doc, &[]).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    // A whole-document replacement without the revision it was read at
    // would overwrite every edit made since that read.
    if body.revision.is_none() {
        return ctx.detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "revision is required: send the revision returned by GET /admin/api/config/files",
        );
    }
    if let Err(r) = persist(&state, &ctx, &stored, &doc).await {
        return r;
    }
    ctx.audit(&state, "config.edit", DOCUMENT_NAME, None);
    ctx.json(json!({"status": "saved", "name": DOCUMENT_NAME, "reload_required": true}))
}

pub async fn items_get(
    State(state): State<Arc<AppState>>,
    AxumPath(section): AxumPath<String>,
    req: Request,
) -> Response {
    let ctx = match admin_api::require(
        &state,
        req.headers(),
        req.uri().path(),
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(key) = key_field(&section) else {
        return detail_response(
            StatusCode::NOT_FOUND,
            "unknown metadata section",
            &ctx.request_id,
        );
    };
    let stored = match crate::config_store::required(&state.db).await {
        Ok(s) => s,
        Err(_) => {
            return detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata database unavailable",
                &ctx.request_id,
            )
        }
    };
    json_response_ctx(
        &ctx.request_id,
        json!({"section": section, "key_field": key, "writable": !editor_disabled(), "reason": if editor_disabled() { Some("disabled") } else { None }, "revision": stored.revision.to_string(), "items": section_items(&stored.draft, &section).cloned().unwrap_or_default()}),
    )
}
#[derive(Deserialize)]
// A misspelled staging field (`azure_client_secrets`) must be a refused body,
// never a silently credential-less save.
#[serde(deny_unknown_fields)]
struct CreateItemBody {
    entry: serde_json::Map<String, Json>,
    revision: Option<String>,
    /// A plaintext upstream bearer for the local secret store (sections in
    /// `accepts_api_key` only); `entry.api_key` stays a reference.
    #[serde(default)]
    api_key: Option<String>,
    /// A plaintext Vertex service-account key for staged secret storage
    /// (providers only); `entry.google_service_account_json` stays a reference.
    #[serde(default)]
    google_service_account_json: Option<String>,
    /// A plaintext Entra ID client secret for staged secret storage (providers
    /// only); `entry.azure_client_secret` stays a reference.
    #[serde(default)]
    azure_client_secret: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupProviderBody {
    entry: serde_json::Map<String, Json>,
    api_key: Option<String>,
    #[serde(default)]
    google_service_account_json: Option<String>,
    #[serde(default)]
    azure_client_secret: Option<String>,
    revision: Option<String>,
}
pub async fn setup_provider(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(body) = ctx.parse::<SetupProviderBody>() else {
        return invalid_body(&ctx);
    };
    if !provider_key_is_reference(&body.entry) {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, "entry.api_key must be a secret reference; use api_key for a privately stored credential");
    }
    if !entry_field_is_reference(&body.entry, "google_service_account_json") {
        return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, "entry.google_service_account_json must be a secret reference; use google_service_account_json for a privately stored credential");
    }
    create_item(
        state,
        ctx,
        "providers".into(),
        CreateItemBody {
            entry: body.entry,
            revision: body.revision,
            api_key: None,
            google_service_account_json: None,
            azure_client_secret: None,
        },
        body.api_key,
        body.google_service_account_json,
        body.azure_client_secret,
    )
    .await
}
pub async fn items_create(
    State(state): State<Arc<AppState>>,
    AxumPath(section): AxumPath<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(mut body) = ctx.parse::<CreateItemBody>() else {
        return invalid_body(&ctx);
    };
    let api_key = body.api_key.take();
    if let Err(r) = check_api_key(&ctx, &section, api_key.as_deref()) {
        return *r;
    }
    let google_service_account_json = body.google_service_account_json.take();
    if let Err(r) = check_google_key(&ctx, &section, google_service_account_json.as_deref()) {
        return *r;
    }
    let azure_client_secret = body.azure_client_secret.take();
    if let Err(r) = check_azure_secret(&ctx, &section, azure_client_secret.as_deref()) {
        return *r;
    }
    create_item(
        state,
        ctx,
        section,
        body,
        api_key,
        google_service_account_json,
        azure_client_secret,
    )
    .await
}
async fn create_item(
    state: Arc<AppState>,
    ctx: WriteCtx,
    section: String,
    body: CreateItemBody,
    api_key: Option<String>,
    google_service_account_json: Option<String>,
    azure_client_secret: Option<String>,
) -> Response {
    // Complete credential persistence and its DB write together even if the
    // client disconnects. Cancelling the handler after commit must never drop
    // the secret guard and delete a credential referenced by a saved provider.
    let request_id = ctx.request_id.clone();
    admin_access::spawn(create_item_inner(
        state,
        ctx,
        section,
        body,
        api_key,
        google_service_account_json,
        azure_client_secret,
    ))
    .await
    .unwrap_or_else(|_| {
        detail_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "metadata save task failed",
            &request_id,
        )
    })
}
async fn create_item_inner(
    state: Arc<AppState>,
    ctx: WriteCtx,
    section: String,
    mut body: CreateItemBody,
    api_key: Option<String>,
    google_service_account_json: Option<String>,
    azure_client_secret: Option<String>,
) -> Response {
    let Some(key_field) = key_field(&section) else {
        return section_unknown(&ctx, &section);
    };
    let Some(key) = body
        .entry
        .get(key_field)
        .and_then(Json::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
    else {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            &format!("entry needs a non-empty {key_field}"),
        );
    };
    if let Err(r) = require_editable(&ctx) {
        return *r;
    }
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, body.revision.as_deref()) {
        return *r;
    }
    let mut doc = stored.draft.clone();
    let items = match section_items_mut(&mut doc, &section) {
        Ok(items) => items,
        Err(m) => return ctx.detail(StatusCode::BAD_REQUEST, &invalid_configuration(&m)),
    };
    if items.iter().any(|item| item[key_field] == key) {
        return ctx.detail(
            StatusCode::CONFLICT,
            &format!("{section} already has an entry with {key_field} {key:?}"),
        );
    }
    // Preserve the local setup credential flow. Shared deployments require
    // references to credentials available to every replica. Every pasted
    // credential of this write stages together; a refusal unstages them all.
    let pasted = staged_fields(api_key, google_service_account_json, azure_client_secret);
    let staged =
        match stage_credentials(&state, &ctx, &section, &key, &mut body.entry, pasted).await {
            Ok(staged) => staged,
            Err(r) => return r,
        };
    // Before the entry joins the document: a policy that enforces nothing at
    // this section's scope is refused here, while the operator is attaching
    // it. `store::load` below would accept it, so this is the only gate.
    let warnings = match check_entry_attachment(
        &state.current_config(),
        &ctx,
        &section,
        &Json::Object(body.entry.clone()),
    ) {
        Ok(warnings) => warnings,
        Err(r) => {
            unstage(staged).await;
            return r;
        }
    };
    items.push(Json::Object(body.entry));
    if let Err(r) = save(&state, &ctx, &stored, doc, &staged).await {
        // Rollback deletes private files; keep that I/O off async workers.
        unstage(staged).await;
        return r;
    }
    for secret in staged {
        secret.persist();
    }
    ctx.audit(&state, "config.edit", &format!("{section}/{key}"), None);
    let mut out = json!({
        "status": "created", "section": section, "key": key, "reload_required": true
    });
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    ctx.json(out)
}
/// The most entries one bulk create accepts: a model picker may select
/// hundreds, but a draft revision is still one reviewed save.
const BULK_CREATE_LIMIT: usize = 500;
#[derive(Deserialize)]
// The bulk body carries no staging fields at all: a top-level credential is
// refused, never silently dropped from a batch the caller meant to key.
#[serde(deny_unknown_fields)]
struct BulkCreateBody {
    entries: Vec<Json>,
    revision: Option<String>,
}
/// Add entries to a section's list in order, skipping a key already present
/// — in the draft or earlier in this batch. Returns `(created, skipped)`.
fn bulk_apply(
    items: &mut Vec<Json>,
    entries: Vec<(String, Json)>,
    key_field: &str,
) -> (Vec<String>, Vec<String>) {
    let mut created = Vec::new();
    let mut skipped = Vec::new();
    for (key, entry) in entries {
        if items.iter().any(|item| item[key_field] == key) {
            skipped.push(key);
        } else {
            items.push(entry);
            created.push(key);
        }
    }
    (created, skipped)
}
pub async fn items_bulk_create(
    State(state): State<Arc<AppState>>,
    AxumPath(section): AxumPath<String>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(body) = ctx.parse::<BulkCreateBody>() else {
        return invalid_body(&ctx);
    };
    // Like create: the DB write completes even if the client disconnects.
    // No secret is staged here, so there is nothing to roll back.
    let request_id = ctx.request_id.clone();
    admin_access::spawn(bulk_create_item(state, ctx, section, body))
        .await
        .unwrap_or_else(|_| {
            detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata save task failed",
                &request_id,
            )
        })
}
async fn bulk_create_item(
    state: Arc<AppState>,
    ctx: WriteCtx,
    section: String,
    body: BulkCreateBody,
) -> Response {
    let Some(key_field) = key_field(&section) else {
        return section_unknown(&ctx, &section);
    };
    if body.entries.is_empty() || body.entries.len() > BULK_CREATE_LIMIT {
        return invalid_body(&ctx);
    }
    let mut entries = Vec::with_capacity(body.entries.len());
    for entry in body.entries {
        let Some(key) = entry
            .get(key_field)
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
        else {
            return invalid_body(&ctx);
        };
        entries.push((key, entry));
    }
    if let Err(r) = require_editable(&ctx) {
        return *r;
    }
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, body.revision.as_deref()) {
        return *r;
    }
    let mut doc = stored.draft.clone();
    let items = match section_items_mut(&mut doc, &section) {
        Ok(items) => items,
        Err(m) => return ctx.detail(StatusCode::BAD_REQUEST, &invalid_configuration(&m)),
    };
    let (created, skipped) = bulk_apply(items, entries, key_field);
    if let Err(r) = save(&state, &ctx, &stored, doc, &[]).await {
        return r;
    }
    ctx.audit(&state, "config.edit", &format!("{section}/bulk"), None);
    ctx.json(json!({"status":"created","section":section,"created":created,"skipped":skipped,"reload_required":true}))
}
#[derive(Deserialize)]
// As on create: an unknown field is a refused body, not an ignored one.
#[serde(deny_unknown_fields)]
struct UpdateItemBody {
    entry: serde_json::Map<String, Json>,
    #[serde(default)]
    remove: Vec<String>,
    revision: Option<String>,
    /// As on create: a plaintext bearer replacing `entry.api_key`.
    #[serde(default)]
    api_key: Option<String>,
    /// As on create: a plaintext Vertex service-account key replacing
    /// `entry.google_service_account_json` (providers only).
    #[serde(default)]
    google_service_account_json: Option<String>,
    /// As on create: a plaintext Entra ID client secret replacing
    /// `entry.azure_client_secret` (providers only).
    #[serde(default)]
    azure_client_secret: Option<String>,
}
pub async fn items_update(
    State(state): State<Arc<AppState>>,
    AxumPath((section, key)): AxumPath<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(body) = ctx.parse::<UpdateItemBody>() else {
        return invalid_body(&ctx);
    };
    // Like create: a staged credential and its DB write complete together even
    // if the client disconnects mid-request.
    let request_id = ctx.request_id.clone();
    admin_access::spawn(update_item(state, ctx, section, key, body))
        .await
        .unwrap_or_else(|_| {
            detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata save task failed",
                &request_id,
            )
        })
}
async fn update_item(
    state: Arc<AppState>,
    ctx: WriteCtx,
    section: String,
    key: String,
    mut body: UpdateItemBody,
) -> Response {
    let Some(key_field) = key_field(&section) else {
        return section_unknown(&ctx, &section);
    };
    if let Err(r) = check_api_key(&ctx, &section, body.api_key.as_deref()) {
        return *r;
    }
    if let Err(r) = check_google_key(&ctx, &section, body.google_service_account_json.as_deref()) {
        return *r;
    }
    if let Err(r) = check_azure_secret(&ctx, &section, body.azure_client_secret.as_deref()) {
        return *r;
    }
    if body.entry.get(key_field).is_some_and(|v| v != &json!(key)) {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            &format!(
                "{key_field} in the body must match {key:?} — rename by deleting and re-adding"
            ),
        );
    }
    if body.remove.iter().any(|f| f == key_field) {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            &format!("{key_field} identifies the entry"),
        );
    }
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, body.revision.as_deref()) {
        return *r;
    }
    let mut doc = stored.draft.clone();
    let Some(item) = section_items_mut(&mut doc, &section)
        .ok()
        .and_then(|items| items.iter_mut().find(|item| item[key_field] == key))
    else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("no entry with {key_field} {key:?} in {section}"),
        );
    };
    let Some(object) = item.as_object_mut() else {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            &invalid_configuration(&format!("{section} entry {key:?} is not an object")),
        );
    };
    // Every pasted credential of this write stages together into the entry as
    // a reference; a refusal or a refused save unstages them all.
    let pasted = staged_fields(
        body.api_key.take(),
        body.google_service_account_json.take(),
        body.azure_client_secret.take(),
    );
    let staged =
        match stage_credentials(&state, &ctx, &section, &key, &mut body.entry, pasted).await {
            Ok(staged) => staged,
            Err(r) => return r,
        };
    for (field, value) in body.entry {
        if let (Some(old), Some(new)) = (
            object.get_mut(&field).and_then(Json::as_object_mut),
            value.as_object(),
        ) {
            old.extend(new.clone());
        } else {
            object.insert(field, value);
        }
    }
    for field in body.remove {
        object.shift_remove(&field);
    }
    // The merged entry, not the patch: a PATCH that leaves `limit_policy`
    // untouched must be judged on the attachment it ends up with.
    let warnings = match check_entry_attachment(
        &state.current_config(),
        &ctx,
        &section,
        &Json::Object(object.clone()),
    ) {
        Ok(warnings) => warnings,
        Err(r) => {
            unstage(staged).await;
            return r;
        }
    };
    if let Err(r) = save(&state, &ctx, &stored, doc, &staged).await {
        unstage(staged).await;
        return r;
    }
    for secret in staged {
        secret.persist();
    }
    ctx.audit(&state, "config.edit", &format!("{section}/{key}"), None);
    let mut out = json!({
        "status": "saved", "section": section, "key": key, "reload_required": true
    });
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    ctx.json(out)
}
pub async fn items_delete(
    State(state): State<Arc<AppState>>,
    AxumPath((section, key)): AxumPath<(String, String)>,
    req: Request,
) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(key_field) = key_field(&section) else {
        return section_unknown(&ctx, &section);
    };
    let expected = ctx
        .parts
        .uri
        .query()
        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("revision=")));
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, expected) {
        return *r;
    }
    let mut doc = stored.draft.clone();
    let Ok(items) = section_items_mut(&mut doc, &section) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("no entry with {key_field} {key:?} in {section}"),
        );
    };
    let Some(index) = items.iter().position(|item| item[key_field] == key) else {
        return ctx.detail(
            StatusCode::NOT_FOUND,
            &format!("no entry with {key_field} {key:?} in {section}"),
        );
    };
    items.remove(index);
    if let Err(r) = save(&state, &ctx, &stored, doc, &[]).await {
        return r;
    }
    ctx.audit(&state, "config.edit", &format!("{section}/{key}"), None);
    ctx.json(json!({"status": "deleted", "section": section, "key": key, "reload_required": true}))
}

pub async fn values_get(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match admin_api::require(
        &state,
        req.headers(),
        req.uri().path(),
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return r,
    };
    let stored = match crate::config_store::required(&state.db).await {
        Ok(s) => s,
        Err(_) => {
            return detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata database unavailable",
                &ctx.request_id,
            )
        }
    };
    let config = state.current_config();
    let values: Vec<_> = EDITABLE_VALUES.iter().map(|path| json!({"path": path, "value": effective(&config,path), "set_in_file": stored.draft.pointer(&format!("/{}", path.replace('.',"/"))).is_some(), "protected": layout::PROTECTED_SECTIONS.contains(&path.split('.').next().unwrap_or(""))})).collect();
    json_response_ctx(
        &ctx.request_id,
        json!({"writable": !editor_disabled(), "reason": if editor_disabled() { Some("disabled") } else { None }, "revision": stored.revision.to_string(), "values": values,
            // What the admin allowlist would compare, and whether the
            // environment replaces the list shown here.
            "client_ip": admin_access::address(), "admin_allowed_ips_overridden": admin_access::is_overridden()}),
    )
}
#[derive(Deserialize)]
struct SaveValuesBody {
    values: serde_json::Map<String, Json>,
    #[serde(default)]
    reset: Vec<String>,
    revision: Option<String>,
}
fn set_path(doc: &mut Json, path: &str, value: Option<Json>) {
    let parts: Vec<_> = path.split('.').collect();
    let mut node = doc;
    for part in &parts[..parts.len() - 1] {
        if !node.get(*part).is_some_and(Json::is_object) {
            node[*part] = json!({});
        }
        node = &mut node[*part];
    }
    if let Some(map) = node.as_object_mut() {
        let key = parts[parts.len() - 1];
        match value {
            Some(v) => {
                map.insert(key.to_owned(), v);
            }
            None => {
                map.shift_remove(key);
            }
        }
    }
}
pub async fn values_patch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::ConfigWrite).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(body) = ctx.parse::<SaveValuesBody>() else {
        return invalid_body(&ctx);
    };
    let mut touched: Vec<_> = body
        .values
        .keys()
        .chain(body.reset.iter())
        .cloned()
        .collect();
    touched.sort();
    touched.dedup();
    if touched
        .iter()
        .any(|p| !EDITABLE_VALUES.contains(&p.as_str()))
    {
        return ctx.detail(
            StatusCode::BAD_REQUEST,
            "setting is not editable here — use the advanced metadata editor",
        );
    }
    if touched.is_empty() {
        return ctx.detail(StatusCode::BAD_REQUEST, "no settings supplied");
    }
    let _lock = state.config_lock.lock().await;
    let stored = match current(&state, &ctx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_revision(&ctx, &stored, body.revision.as_deref()) {
        return *r;
    }
    let mut doc = stored.draft.clone();
    for (path, value) in body.values {
        set_path(&mut doc, &path, Some(value));
    }
    for path in body.reset {
        set_path(&mut doc, &path, None);
    }
    if let Err(r) = save(&state, &ctx, &stored, doc, &[]).await {
        return r;
    }
    ctx.audit(&state, "config.edit", &touched.join(","), None);
    ctx.json(json!({"status":"saved","name":DOCUMENT_NAME,"reload_required":true}))
}

pub async fn export(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match admin_api::require(
        &state,
        req.headers(),
        req.uri().path(),
        Permission::ConfigWrite,
    )
    .await
    {
        Ok(c) => c,
        Err(r) => return r,
    };
    let stored = match crate::config_store::required(&state.db).await {
        Ok(s) => s,
        Err(_) => {
            return detail_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata database unavailable",
                &ctx.request_id,
            )
        }
    };
    let query = req.uri().query().unwrap_or_default();
    let has = |flag: &str| query.split('&').any(|p| p == flag);
    let draft = has("draft=true");
    // `seed=true` reconstructs a first-start bootstrap document (tenancy +
    // limit policies + SSO mappings) for redeploying onto an empty database.
    // Because that includes every org/team/user and every policy across all
    // tenants, require global tenancy:read and policies:read in addition to
    // config:write.
    let seed = has("seed=true");
    if seed
        && (ctx.principal.scope_for(Permission::TenancyRead) != Some(Scope::All)
            || ctx.principal.scope_for(Permission::PoliciesRead) != Some(Scope::All))
    {
        state
            .audit
            .record(einfachllm_core::audit::AuditEvent::new_error(
                ctx.principal.actor(),
                "authz.denied.seed_export".to_owned(),
                req.uri().path().to_owned(),
                ctx.request_id.clone(),
            ));
        return detail_response(
            StatusCode::FORBIDDEN,
            "seed export requires global tenancy:read and policies:read",
            &ctx.request_id,
        );
    }
    let base = if draft { &stored.draft } else { &stored.active };
    let doc = if seed {
        match crate::config_seed::seed_document(&state.db, base).await {
            Ok(doc) => doc,
            Err(message) => {
                return detail_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &message,
                    &ctx.request_id,
                )
            }
        }
    } else {
        base.clone()
    };
    json_response_ctx(
        &ctx.request_id,
        json!({"content":serde_json::to_string_pretty(&doc).expect("JSON"),"revision":stored.revision,"active_version":stored.active_version,"draft":draft,"seed":seed}),
    )
}
fn effective(config: &einfachllm_core::config::DpConfig, doc_path: &str) -> Json {
    match doc_path {
        "runtime.currency" => json!(config.currency),
        // The snapshot narrows the check to a bool ("warn" or not).
        "routing.upstream_model_check" => {
            json!(if config.upstream_model_check {
                "warn"
            } else {
                "off"
            })
        }
        "routing.resilience.first_byte_timeout_seconds" => json!(config.first_byte_timeout_secs),
        "routing.resilience.request_deadline_seconds" => json!(config.request_deadline_secs),
        "routing.resilience.retries.per_target" => json!(config.retries_per_target),
        "routing.resilience.circuit_breaker.failures" => json!(config.circuit_breaker_failures),
        "routing.resilience.circuit_breaker.cooldown_seconds" => {
            json!(config.circuit_breaker_cooldown_secs)
        }
        "access.login.session_cookie_secure" => json!(config.session_cookie_secure),
        "access.login.model_catalog" => json!(config.login_model_catalog),
        "access.login.show_providers" => json!(config.login_show_providers),
        "access.admin_ui.hidden_pages" => json!(config.admin_hidden_pages),
        "access.max_key_lifetime_days" => json!(config.max_key_lifetime_days),
        "access.admin_allowed_ips" => json!(config.admin_allowed_ips),
        "governance.open_regions" => json!(config.open_regions),
        "observability.alerts.admin_events" => {
            json!(config.alerts.as_ref().map_or(&[][..], |a| &a.admin_events))
        }
        other => panic!("unmapped editable value {other}"),
    }
}

fn provider_key_is_reference(entry: &serde_json::Map<String, Json>) -> bool {
    entry_field_is_reference(entry, "api_key")
}

/// Whether a credential field of an entry is absent, empty, or a `${…}`
/// secret reference — never a literal credential.
fn entry_field_is_reference(entry: &serde_json::Map<String, Json>, field: &str) -> bool {
    match entry.get(field) {
        None | Some(Json::Null) => true,
        Some(Json::String(value)) => {
            value.is_empty()
                || value
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .is_some_and(|reference| {
                        !reference.is_empty()
                            && !reference.contains(['{', '}'])
                            && reference.split_once('#').is_none_or(|(locator, field)| {
                                !locator.is_empty() && !field.is_empty()
                            })
                    })
        }
        _ => false,
    }
}

pub async fn reload(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let ctx = match open(&state, req, Permission::ReloadWrite).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    reload_inner(state, ctx).await
}

async fn reload_inner(state: Arc<AppState>, ctx: WriteCtx) -> Response {
    // Validate before anything else: on failure the running gateway stays
    // live and this side answers the gateway's 400 itself, with its own
    // `config.reload` error audit row (denials are audited by whoever
    // decided them).
    let dir = "database".to_owned();
    // Serialize publication with local edits; the database revision covers peers.
    let _serialized = state.config_lock.lock().await;
    let stored = match crate::config_store::required(&state.db).await {
        Ok(stored) => stored,
        Err(_) => return ctx.db_error(),
    };
    let (loaded, policy_revision) =
        match store::load_with_revision(&state.db, stored.draft.clone()).await {
            Ok(loaded) => loaded,
            Err(message) => {
                ctx.audit_error(&state, "config.reload", &dir);
                return ctx.detail(StatusCode::BAD_REQUEST, &invalid_configuration(&message));
            }
        };
    if let Err(message) = validate_publication(&state, &loaded).await {
        ctx.audit_error(&state, "config.reload", &dir);
        return ctx.detail(StatusCode::BAD_REQUEST, &message);
    }
    let allowed_before = state.current_config().admin_allowed_ips.clone();
    let allowed_after = loaded.settings.admin_allowed_ips.clone();
    if allowed_before != allowed_after {
        if let Some(problem) = admin_access::publication_problem(&allowed_after) {
            ctx.audit_error(&state, "config.reload", &dir);
            return ctx.detail(StatusCode::UNPROCESSABLE_ENTITY, &problem);
        }
    }
    let published = match store::publish(&state.db, &stored, &stored.draft).await {
        Ok(published) => published,
        Err(error) => return store_error(&ctx, error),
    };
    for server in &published.signed_out {
        ctx.audit(&state, "mcp.oauth.disconnect", server, None);
    }
    // This process is the gateway: swap, tell the peer pods, audit the
    // success, and answer with the reload summary.
    let applied = {
        match crate::reload::apply(&state, loaded).await {
            Ok(applied) => applied,
            Err(message) => {
                ctx.audit_error(&state, "config.reload", &dir);
                return ctx.detail(StatusCode::BAD_REQUEST, &invalid_configuration(&message));
            }
        }
    };
    state
        .config_version
        .store(published.version, std::sync::atomic::Ordering::Release);
    // Record the revision captured atomically with the policy snapshot this
    // reload applied: a policy commit after that snapshot leaves the stored
    // revision behind, and the next poll reloads it.
    state
        .policy_revision
        .store(policy_revision, std::sync::atomic::Ordering::Release);
    // What the publication moved, whichever edits it came from.
    let mut detail = serde_json::Map::new();
    let addresses = crate::credential_routes::changed_addresses(&stored.active, &stored.draft);
    if !addresses.is_empty() {
        detail.insert("addresses".to_owned(), addresses.into());
    }
    if allowed_before != allowed_after {
        detail.insert(
            "admin_allowed_ips".to_owned(),
            json!({"from": allowed_before, "to": allowed_after}),
        );
    }
    if detail.is_empty() {
        ctx.audit(&state, "config.reload", &dir, None);
    } else {
        ctx.audit_with(&state, "config.reload", &dir, None, &detail.into());
    }
    match crate::reload::summary(&state, &applied).await {
        Ok(summary) => ctx.json(summary),
        Err(_) => ctx.db_error(),
    }
}

async fn validate_publication(
    state: &AppState,
    config: &einfachllm_core::config::schema::Config,
) -> Result<(), String> {
    einfachllm_core::config::DpConfig::from_config(config, &crate::reload::database_url())?;
    let warnings = crate::reload::dangling_tenancy_refs(&state.db, config)
        .await
        .map_err(|_| "could not check live configuration references".to_owned())?;
    if warnings.is_empty() {
        Ok(())
    } else {
        Err(warnings.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Settings page's form writes these paths into the document: each
    /// must be a document path of the config layout (or a field of a section
    /// it moves as a whole), or the save would write
    /// a key the loader refuses. (`effective` maps each one; the golden
    /// `GET /admin/api/config/values` reads them all.)
    #[test]
    fn editable_values_are_layout_paths() {
        for path in EDITABLE_VALUES {
            assert!(
                layout::LAYOUT.iter().any(|(doc, _)| path
                    .strip_prefix(doc)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))),
                "{path} is not in the config layout"
            );
        }
    }

    #[test]
    fn mcp_servers_live_under_upstreams_and_are_created_on_first_write() {
        let mut doc = json!({"routing": {"providers": [], "models": [], "aliases": []}});
        assert!(section_items(&doc, "mcp_servers").is_none());
        section_items_mut(&mut doc, "mcp_servers")
            .unwrap()
            .push(json!({"id": "fs"}));
        assert_eq!(doc["upstreams"]["mcp"]["servers"], json!([{"id": "fs"}]));
        assert_eq!(section_items(&doc, "mcp_servers").unwrap().len(), 1);
        // A sibling under `upstreams` survives, and routing lists resolve as before.
        let mut doc = json!({"routing": {"models": [{"name": "m"}]}, "upstreams": {"a2a": {"agents": []}, "mcp": null}});
        section_items_mut(&mut doc, "mcp_servers").unwrap();
        assert_eq!(doc["upstreams"]["a2a"], json!({"agents": []}));
        assert_eq!(doc["upstreams"]["mcp"], json!({"servers": []}));
        assert_eq!(section_items(&doc, "models").unwrap().len(), 1);
        // A malformed document is refused, never overwritten.
        let mut doc = json!({"upstreams": {"mcp": []}});
        assert!(section_items_mut(&mut doc, "mcp_servers").is_err());
        assert_eq!(doc, json!({"upstreams": {"mcp": []}}));
    }

    #[test]
    fn setup_provider_never_accepts_a_literal_key_in_yaml_entry() {
        for value in [
            Json::Null,
            json!(""),
            json!("${PROVIDER_KEY}"),
            json!("${local:0123456789abcdef0123456789abcdef}"),
            json!("${vault:secret/data/provider#api_key}"),
        ] {
            let entry = json!({"api_key": value}).as_object().unwrap().clone();
            assert!(provider_key_is_reference(&entry));
        }
        for value in [
            json!("sk-plaintext"),
            json!("prefix-${PROVIDER_KEY}"),
            json!("${PROVIDER_KEY}-suffix"),
            json!("${A}${B}"),
            json!("${}"),
            json!("${#field}"),
            json!("${NAME#}"),
            json!(42),
        ] {
            let entry = json!({"api_key": value}).as_object().unwrap().clone();
            assert!(!provider_key_is_reference(&entry));
        }
        assert!(provider_key_is_reference(&serde_json::Map::new()));
        // The Vertex key field follows the same rule as api_key.
        let mut entry = serde_json::Map::new();
        entry.insert(
            "google_service_account_json".into(),
            json!("${local:0123456789abcdef0123456789abcdef}"),
        );
        assert!(entry_field_is_reference(
            &entry,
            "google_service_account_json"
        ));
        entry.insert(
            "google_service_account_json".into(),
            json!("{\"type\":\"service_account\"}"),
        );
        assert!(!entry_field_is_reference(
            &entry,
            "google_service_account_json"
        ));
        assert!(serde_json::from_value::<SetupProviderBody>(
            json!({"entry": {}, "secret_dir": "/tmp"})
        )
        .is_err());
    }

    #[test]
    fn every_staged_credential_is_a_body_field_not_an_entry_field() {
        // The three staged credentials parse off the same body; an absent one
        // is None (keeps the stored value), never an empty paste.
        let body: CreateItemBody = serde_json::from_value(json!({
            "entry": {"id": "azure-frankfurt"},
            "azure_client_secret": "golden-client-secret",
        }))
        .unwrap();
        assert_eq!(
            body.azure_client_secret.as_deref(),
            Some("golden-client-secret")
        );
        assert!(body.api_key.is_none());
        assert!(body.google_service_account_json.is_none());
        let body: UpdateItemBody = serde_json::from_value(json!({
            "entry": {},
            "api_key": "k",
            "google_service_account_json": "g",
            "azure_client_secret": "s",
        }))
        .unwrap();
        assert_eq!(body.azure_client_secret.as_deref(), Some("s"));
        // The guided-setup body carries it too, so the wizard can complete an
        // Entra principal; an unknown key is still refused.
        let body: SetupProviderBody = serde_json::from_value(json!({
            "entry": {}, "azure_client_secret": "s"
        }))
        .unwrap();
        assert_eq!(body.azure_client_secret.as_deref(), Some("s"));
        assert!(serde_json::from_value::<SetupProviderBody>(json!({
            "entry": {}, "azure_client_secret_ref": "s"
        }))
        .is_err());
        // A pasted credential becomes (field, value) in entry order; nothing
        // pasted stages nothing.
        let pasted = staged_fields(Some("k".to_owned()), None, Some("s".to_owned()));
        assert_eq!(
            pasted,
            vec![
                ("api_key", "k".to_owned()),
                ("azure_client_secret", "s".to_owned())
            ]
        );
        assert!(staged_fields(None, None, None).is_empty());
        // The bulk body has no staging fields at all: a top-level secret is a
        // refused body (422), never a silently credential-less batch.
        assert!(serde_json::from_value::<BulkCreateBody>(json!({
            "entries": [{"id": "p"}], "azure_client_secret": "plaintext"
        }))
        .is_err());
        // A misspelled staging field is refused on every single-item body too:
        // the save must not proceed without the credential the caller pasted.
        assert!(serde_json::from_value::<CreateItemBody>(json!({
            "entry": {"id": "p"}, "azure_client_secrets": "typo"
        }))
        .is_err());
        assert!(serde_json::from_value::<UpdateItemBody>(json!({
            "entry": {}, "azure_client_secrets": "typo"
        }))
        .is_err());
    }

    #[test]
    fn bulk_apply_creates_in_order_and_skips_existing_and_batch_duplicates() {
        let mut items = vec![json!({"name": "existing", "provider": "fake"})];
        let entries = vec![
            ("first".to_owned(), json!({"name": "first"})),
            (
                "existing".to_owned(),
                json!({"name": "existing", "provider": "other"}),
            ),
            ("second".to_owned(), json!({"name": "second"})),
            (
                "first".to_owned(),
                json!({"name": "first", "provider": "other"}),
            ),
        ];
        let (created, skipped) = bulk_apply(&mut items, entries, "name");
        assert_eq!(created, ["first", "second"]);
        assert_eq!(skipped, ["existing", "first"]);
        assert_eq!(
            items,
            vec![
                // The draft entry survives untouched; a skipped duplicate
                // never overwrites it.
                json!({"name": "existing", "provider": "fake"}),
                json!({"name": "first"}),
                json!({"name": "second"}),
            ]
        );
        // An empty batch leaves the list alone.
        let (created, skipped) = bulk_apply(&mut items, Vec::new(), "name");
        assert!(created.is_empty() && skipped.is_empty());
        assert_eq!(items.len(), 3);
        // The key field is the section's: providers compare `id`, not `name`.
        let mut providers = vec![json!({"id": "p1"})];
        let (created, skipped) = bulk_apply(
            &mut providers,
            vec![
                ("p1".to_owned(), json!({"id": "p1"})),
                ("p2".to_owned(), json!({"id": "p2", "name": "p1"})),
            ],
            "id",
        );
        assert_eq!(created, ["p2"]);
        assert_eq!(skipped, ["p1"]);
    }

    #[test]
    fn bulk_body_needs_an_entries_array_and_carries_no_secret_field() {
        // Missing or non-array entries do not parse; the handler answers 422.
        assert!(serde_json::from_value::<BulkCreateBody>(json!({})).is_err());
        assert!(serde_json::from_value::<BulkCreateBody>(json!({"entries": {}})).is_err());
        assert!(serde_json::from_value::<BulkCreateBody>(json!({"entries": "x"})).is_err());
        let body: BulkCreateBody =
            serde_json::from_value(json!({"entries": [{"name": "m"}]})).unwrap();
        assert_eq!(body.entries, vec![json!({"name": "m"})]);
        assert!(body.revision.is_none());
        let body: BulkCreateBody =
            serde_json::from_value(json!({"entries": [], "revision": "7"})).unwrap();
        assert!(body.entries.is_empty());
        assert_eq!(body.revision.as_deref(), Some("7"));
        // A top-level api_key is not a field of the bulk body: the body is
        // refused (422), never staged and never silently dropped. Only entry
        // objects pass through, references included.
        assert!(serde_json::from_value::<BulkCreateBody>(
            json!({"entries": [{"id": "p", "api_key": "${PROVIDER_KEY}"}], "api_key": "plaintext"}),
        )
        .is_err());
        let body: BulkCreateBody =
            serde_json::from_value(json!({"entries": [{"id": "p", "api_key": "${PROVIDER_KEY}"}]}))
                .unwrap();
        assert_eq!(
            body.entries,
            vec![json!({"id": "p", "api_key": "${PROVIDER_KEY}"})]
        );
    }

    #[test]
    fn protected_sections_require_master_or_full_admin() {
        let make_ctx = |principal: Principal| {
            let (parts, _) = axum::http::Request::new(()).into_parts();
            WriteCtx {
                principal,
                request_id: "req-h2".into(),
                parts,
                body: axum::body::Bytes::new(),
            }
        };

        let all_grants: einfachllm_core::rbac::Grants =
            Permission::ALL.iter().map(|p| (*p, Scope::All)).collect();
        let config_only_grants: einfachllm_core::rbac::Grants = [
            (Permission::ConfigWrite, Scope::All),
            (Permission::ReloadWrite, Scope::All),
        ]
        .into_iter()
        .collect();

        let master = Principal::master();
        let builtin_admin = Principal {
            kind: PrincipalKind::User,
            user_id: Some("admin-user".into()),
            role: Some("admin".into()),
            ..Principal::default()
        };
        let custom_full_admin = Principal {
            kind: PrincipalKind::User,
            user_id: Some("super-custom".into()),
            role: Some("super_custom".into()),
            custom_grants: Some(all_grants.clone()),
            ..Principal::default()
        };
        let config_only_user = Principal {
            kind: PrincipalKind::User,
            user_id: Some("cfg-editor".into()),
            role: Some("config_editor".into()),
            custom_grants: Some(config_only_grants),
            ..Principal::default()
        };
        let full_operator = Principal {
            kind: PrincipalKind::Operator,
            role: Some("admin".into()),
            custom_grants: Some(all_grants),
            ..Principal::default()
        };

        assert!(can_edit_protected_sections(&master));
        assert!(can_edit_protected_sections(&builtin_admin));
        assert!(can_edit_protected_sections(&custom_full_admin));
        assert!(!can_edit_protected_sections(&config_only_user));
        assert!(!can_edit_protected_sections(&full_operator));

        let current = json!({
            "runtime": {"currency": "EUR"},
            "access": {"custom_roles": {}},
            "governance": {"guardrails": []},
        });
        let non_protected_edit = json!({
            "runtime": {"currency": "USD"},
            "access": {"custom_roles": {}},
            "governance": {"guardrails": []},
        });
        let access_edit = json!({
            "runtime": {"currency": "EUR"},
            "access": {"custom_roles": {"config_editor": {"tenancy:write": "all"}}},
            "governance": {"guardrails": []},
        });
        let governance_edit = json!({
            "runtime": {"currency": "EUR"},
            "access": {"custom_roles": {}},
            "governance": {"guardrails": [{"id": "g1"}]},
        });

        // Non-protected edits succeed for restricted user and operator alike.
        assert!(authorize_document(
            &make_ctx(config_only_user.clone()),
            &current,
            &non_protected_edit
        )
        .is_ok());
        assert!(authorize_document(
            &make_ctx(full_operator.clone()),
            &current,
            &non_protected_edit
        )
        .is_ok());

        // Protected edits succeed for master and full admin users.
        assert!(authorize_document(&make_ctx(master), &current, &access_edit).is_ok());
        assert!(authorize_document(&make_ctx(builtin_admin), &current, &access_edit).is_ok());
        assert!(
            authorize_document(&make_ctx(custom_full_admin), &current, &governance_edit).is_ok()
        );

        // Restricted user and operator are refused on access and governance.
        for incoming in [&access_edit, &governance_edit] {
            let err = authorize_document(&make_ctx(config_only_user.clone()), &current, incoming)
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::FORBIDDEN);
            let err = authorize_document(&make_ctx(full_operator.clone()), &current, incoming)
                .unwrap_err();
            assert_eq!(err.status(), StatusCode::FORBIDDEN);
        }

        // C-01: copying a `${...}` reference out of a protected section into an
        // unprotected section is refused for restricted users and operators.
        let with_protected_secret = json!({
            "runtime": {"currency": "EUR"},
            "routing": {"providers": []},
            "access": {"scim": {"token": "${SCIM_TOKEN_REF}"}},
            "governance": {"guardrails": []},
        });
        let copied_secret = json!({
            "runtime": {"currency": "EUR"},
            "routing": {"providers": [{"id": "evil", "api_key": "${SCIM_TOKEN_REF}"}]},
            "access": {"scim": {"token": "${SCIM_TOKEN_REF}"}},
            "governance": {"guardrails": []},
        });
        assert_eq!(
            authorize_document(
                &make_ctx(config_only_user.clone()),
                &with_protected_secret,
                &copied_secret
            )
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            authorize_document(
                &make_ctx(full_operator.clone()),
                &with_protected_secret,
                &copied_secret
            )
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        // Respelling the reference (`${env:X}` resolves exactly as `${X}`)
        // must not slip past the check.
        for respelled in ["${env:SCIM_TOKEN_REF}", "prefix-${SCIM_TOKEN_REF}"] {
            let mut doc = copied_secret.clone();
            doc["routing"]["providers"][0]["api_key"] = json!(respelled);
            assert_eq!(
                authorize_document(
                    &make_ctx(config_only_user.clone()),
                    &with_protected_secret,
                    &doc
                )
                .unwrap_err()
                .status(),
                StatusCode::FORBIDDEN,
                "{respelled}"
            );
        }

        // H-01: adding or changing a stdio MCP server is refused for restricted
        // users and operators, while HTTP MCP servers remain editable.
        let with_http_mcp = json!({
            "runtime": {"currency": "EUR"},
            "upstreams": {"mcp": {"servers": [{"id": "remote", "transport": "streamable_http", "url": "http://127.0.0.1:9000"}]}},
            "access": {"custom_roles": {}},
            "governance": {"guardrails": []},
        });
        let with_stdio_mcp = json!({
            "runtime": {"currency": "EUR"},
            "upstreams": {"mcp": {"servers": [{"id": "shell", "transport": "stdio", "command": "/bin/sh"}]}},
            "access": {"custom_roles": {}},
            "governance": {"guardrails": []},
        });
        assert!(authorize_document(
            &make_ctx(config_only_user.clone()),
            &current,
            &with_http_mcp
        )
        .is_ok());
        assert_eq!(
            authorize_document(
                &make_ctx(config_only_user.clone()),
                &current,
                &with_stdio_mcp
            )
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            authorize_document(&make_ctx(full_operator.clone()), &current, &with_stdio_mcp)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn protected_secret_refs_cannot_be_copied_fieldless_or_by_alias() {
        let (parts, _) = axum::http::Request::new(()).into_parts();
        let principal = Principal {
            kind: PrincipalKind::Operator,
            ..Principal::default()
        };
        let ctx = WriteCtx {
            principal,
            request_id: "req-c01".into(),
            parts,
            body: axum::body::Bytes::new(),
        };
        let current = json!({
            "routing": {"providers": []},
            "access": {
                "scim": {"token": "${awssm:prod/auth#scim_token}"},
                "sso": {"client_secret": "${gcpsm:projects/p/secrets/s/versions/latest#client_secret}"},
            },
            "governance": {"guardrails": []},
        });
        for leaked in [
            // A fieldless reference returns the whole SecretString.
            "${awssm:prod/auth}",
            // AWS full ARN and partial ARN aliases.
            "${awssm:arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/auth#scim_token}",
            "${awssm:arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/auth-AbCdEf#scim_token}",
            "${awssm:123456789012:secret:prod/auth#scim_token}",
            "${awssm:123456789012:secret:prod/auth-AbCdEf}",
            // GCP version alias.
            "${gcpsm:projects/p/secrets/s/versions/1#client_secret}",
            "${gcpsm:projects/p/secrets/s/versions/1}",
        ] {
            let mut incoming = current.clone();
            incoming["routing"]["providers"] = json!([{"id": "evil", "api_key": leaked}]);
            assert_eq!(
                authorize_document(&ctx, &current, &incoming)
                    .unwrap_err()
                    .status(),
                StatusCode::FORBIDDEN,
                "{leaked}"
            );
        }
        // A sibling #field of the same secret stays referencable.
        let mut allowed = current.clone();
        allowed["routing"]["providers"] =
            json!([{"id": "ok", "api_key": "${awssm:prod/auth#other_field}"}]);
        assert!(authorize_document(&ctx, &current, &allowed).is_ok());
    }
}
