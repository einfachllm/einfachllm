//! Load and validate the gateway's YAML configuration.
//!
//! One directory, two on-disk formats: a single ``einfachllm.yaml`` (split by
//! [`layout::split`]) or the original per-concern files. `${scheme:locator#field}`
//! placeholders resolve through [`super::secrets`]; a bare `${VAR}` is `env`.
//! The sequencing matters as much as the checks: sections validate in the
//! constructor's order (providers → models → tenancy → settings → mcp → a2a),
//! then the cross-file references, then the load-time extras — and every
//! validation error is wrapped as ``invalid configuration: …`` while the
//! loader's own `ConfigError`s pass through bare.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use super::checks::VErrs;
use super::guardrails;
use super::layout;
use super::schema::{self, Config};
use super::secrets;
use super::yaml::{self, Value};

/// Matches `${scheme:locator#field}`; a bare `${NAME}` has no scheme or field.
pub const GATEWAY_FILE: &str = "einfachllm.yaml";
pub const PROVIDERS_FILE: &str = "providers.yaml";
pub const MODELS_FILE: &str = "models.yaml";
pub const TENANCY_FILE: &str = "tenancy.yaml";
pub const SETTINGS_FILE: &str = "settings.yaml";
pub const MCP_FILE: &str = "mcp.yaml";
pub const A2A_FILE: &str = "a2a.yaml";
pub const SPLIT_FILES: &[&str] = &[
    PROVIDERS_FILE,
    MODELS_FILE,
    TENANCY_FILE,
    SETTINGS_FILE,
    MCP_FILE,
    A2A_FILE,
];
pub const TEAMS_DIR: &str = "teams";
pub const DEFAULT_CONFIG_DIR: &str = "config";
pub const CONFIG_DIR_ENV: &str = "EINFACHLLM_CONFIG_DIR";

/// Process-local runtime overrides for bootstrap configuration variables
/// (`EINFACHLLM_MASTER_KEY`, `DATABASE_URL`, `EINFACHLLM_CONFIG_DIR`,
/// `EINFACHLLM_SECRET_DIR`). Stored here instead of mutating process env via
/// `std::env::set_var` (which is UB on POSIX once any background thread exists).
static RUNTIME_ENV: OnceLock<RwLock<HashMap<String, OsString>>> = OnceLock::new();

pub fn set_runtime_env(name: &str, value: impl Into<OsString>) {
    RUNTIME_ENV
        .get_or_init(|| RwLock::new(HashMap::new()))
        .write()
        .expect("runtime env lock")
        .insert(name.to_owned(), value.into());
}

#[cfg(test)]
pub(crate) fn clear_runtime_env(name: &str) {
    if let Some(map) = RUNTIME_ENV.get() {
        map.write().expect("runtime env lock").remove(name);
    }
}

pub fn runtime_env_os(name: &str) -> Option<OsString> {
    if let Some(map) = RUNTIME_ENV.get() {
        if let Some(val) = map.read().expect("runtime env lock").get(name) {
            return Some(val.clone());
        }
    }
    std::env::var_os(name)
}

pub fn runtime_env(name: &str) -> Option<String> {
    runtime_env_os(name).and_then(|v| v.into_string().ok())
}

/// The config directory, from the environment; startup and reload share it.
pub fn get_config_dir() -> String {
    runtime_env(CONFIG_DIR_ENV).unwrap_or_else(|| DEFAULT_CONFIG_DIR.to_string())
}

/// One per-load secret-resolution cache key: `(scheme, locator, field, enc_scope)`.
type RefKey = (Option<String>, String, Option<String>, Option<String>);

/// Fields whose value is shown to clients verbatim. A `${...}` reference here
/// would resolve a secret straight into that output (a model's `description`,
/// `name`, and `upstream_model` ride `/v1/models` and admin catalogs; `id`,
/// `currency`, and `app_name` ride public/admin responses), so it is refused at
/// load rather than interpolated.
const SECRET_REF_FREE_KEYS: &[&str] = &[
    "description",
    "id",
    "name",
    "currency",
    "upstream_model",
    "app_name",
];

/// Field names that legitimately carry a secret credential value — or one
/// half of a credential pair that deployments keep in the same secret store
/// (`aws_access_key_id` beside `aws_secret_access_key`, the SMTP `username`
/// beside its `password`, an OIDC / Entra `client_id` beside its secret).
/// Dropping one breaks a config that loaded before (docs/configuration.md
/// sources the Bedrock key id from Vault).
const SECRET_POSITION_KEYS: &[&str] = &[
    "api_key",
    "password",
    "username",
    "client_id",
    "client_secret",
    "secret_key",
    "access_key_id",
    "secret_access_key",
    "token",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "azure_tenant_id",
    "azure_client_id",
    "azure_client_secret",
    "google_service_account_json",
];

fn is_credential_header(name: &str) -> bool {
    name.to_ascii_lowercase().split(['-', '_']).any(|part| {
        matches!(
            part,
            "authorization"
                | "auth"
                | "key"
                | "token"
                | "secret"
                | "password"
                | "cookie"
                | "credential"
        )
    })
}

/// Whether `path` inside `section` is a designated secret-bearing field where
/// non-`env` secret schemes (`enc:`, `local:`, `vault:`, `awssm:`, `gcpsm:`,
/// `infisical:`) may be resolved. Prevents transplanting an encrypted or
/// vault-backed secret into an arbitrary URL, host, or metadata field.
fn is_secret_position(section: &str, path: &[String]) -> bool {
    let Some(leaf) = path.last().map(String::as_str) else {
        return false;
    };
    if SECRET_POSITION_KEYS.contains(&leaf) {
        return true;
    }
    let parent = path.len().checked_sub(2).map(|i| path[i].as_str());
    if parent == Some("headers") && is_credential_header(leaf) {
        return true;
    }
    if section == "mcp" && parent == Some("env") {
        return true;
    }
    if leaf == "url" && parent == Some("webhook") {
        return true;
    }
    if leaf == "rate_limit_redis_url" {
        return true;
    }
    false
}

/// Canonical AEAD scope for `${enc:v2.…}` secrets at `path` in `section`,
/// inside list entry `entry` (the provider's or MCP server's `id`): a key
/// sealed for one provider does not open in another provider's entry.
fn enc_scope_for(section: &str, entry: Option<&str>, path: &[String]) -> Option<String> {
    let leaf = path.last()?.as_str();
    if !is_secret_position(section, path) {
        return None;
    }
    let field = if SECRET_POSITION_KEYS.contains(&leaf) {
        leaf.to_owned()
    } else if let Some(parent) = path.len().checked_sub(2).map(|i| path[i].as_str()) {
        format!("{parent}.{leaf}")
    } else {
        leaf.to_owned()
    };
    Some(super::encrypted_secrets::scope(section, entry, &field))
}

/// Rewrite every `${enc:…}` reference under `value`, a stored record or
/// section, in place. `rewrite` gets the locator and the scope it was sealed
/// for, as `interpolate` resolves them, and answers the new reference or `None`
/// to keep the old one.
pub fn rewrite_encrypted_refs(
    value: &mut serde_json::Value,
    section: &str,
    entry: Option<&str>,
    path: &mut Vec<String>,
    rewrite: &mut dyn FnMut(&str, Option<&str>) -> Option<String>,
) {
    use serde_json::Value as Json;
    match value {
        Json::String(text) => {
            let scope = enc_scope_for(section, entry, path);
            for (scheme, locator, field) in secret_refs(text) {
                if scheme != "enc" || field.is_some() {
                    continue;
                }
                if let Some(new) = rewrite(&locator, scope.as_deref()) {
                    *text = text.replace(&format!("${{enc:{locator}}}"), &new);
                }
            }
        }
        Json::Object(map) => {
            for (key, item) in map.iter_mut() {
                path.push(key.clone());
                rewrite_encrypted_refs(item, section, entry, path, rewrite);
                path.pop();
            }
        }
        Json::Array(items) => {
            for item in items {
                let own = match entry {
                    None => item.get("id").and_then(Json::as_str).map(str::to_owned),
                    Some(_) => None,
                };
                rewrite_encrypted_refs(item, section, own.as_deref().or(entry), path, rewrite);
            }
        }
        _ => {}
    }
}

/// The id of a list entry (`providers[]`, `mcp.servers[]`), which binds the
/// `${enc:v2.…}` credentials inside it.
fn entry_id(value: &Value) -> Option<String> {
    value
        .as_dict()?
        .iter()
        .find_map(|(k, v)| match (k.as_str(), v) {
            (Some("id"), Value::Str(id)) if !id.is_empty() => Some(id.clone()),
            _ => None,
        })
}

/// Whether `text` contains a well-formed `${scheme:locator#field}` reference.
fn string_has_ref(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' && match_ref(text, i + 2).is_some() {
            return true;
        }
        i += text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
    }
    false
}

fn value_has_ref(value: &Value) -> bool {
    match value {
        Value::Str(text) => string_has_ref(text),
        Value::List(items) => items.iter().any(value_has_ref),
        Value::Dict(entries) => entries.iter().any(|(_, v)| value_has_ref(v)),
        _ => false,
    }
}

/// Recursively replace `${scheme:locator#field}` placeholders in strings.
/// `cache` dedupes resolution within one load.
fn interpolate(
    value: &mut Value,
    section: &str,
    entry: Option<&str>,
    path: &mut Vec<String>,
    cache: &mut HashMap<RefKey, String>,
) -> Result<(), String> {
    match value {
        Value::Str(text) => {
            let allow_non_env = is_secret_position(section, path);
            let enc_scope = enc_scope_for(section, entry, path);
            let leaf = path.last().map(String::as_str).unwrap_or("field");
            *text = interpolate_string_scoped(
                text,
                cache,
                allow_non_env,
                enc_scope.as_deref(),
                leaf,
                false,
            )?;
            Ok(())
        }
        Value::Dict(entries) => {
            for (key, v) in entries.iter_mut() {
                if let Some(name) = key.as_str() {
                    let header_session =
                        name == "session" && path.last().map(String::as_str) == Some("headers");
                    if (SECRET_REF_FREE_KEYS.contains(&name) || header_session) && value_has_ref(v)
                    {
                        return Err(format!(
                            "{name} must not contain a ${{...}} secret reference: its value is \
                             served to clients, so the resolved secret would leak",
                        ));
                    }
                    path.push(name.to_owned());
                    let res = interpolate(v, section, entry, path, cache);
                    path.pop();
                    res?;
                } else {
                    interpolate(v, section, entry, path, cache)?;
                }
            }
            Ok(())
        }
        Value::List(items) => {
            for v in items {
                // The outermost entry with an id names the binding; a nested
                // list inside it keeps its owner's.
                let own = if entry.is_none() { entry_id(v) } else { None };
                interpolate(v, section, own.as_deref().or(entry), path, cache)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The scanner behind `re.sub` over the reference pattern: `${` opens a
/// candidate; scheme (lowercase word + colon) and `#field` are optional; the
/// locator may not contain `}` or `#`. A candidate that cannot close stays
/// literal.
#[cfg(test)]
fn interpolate_string(text: &str, cache: &mut HashMap<RefKey, String>) -> Result<String, String> {
    interpolate_string_scoped(text, cache, true, None, "field", false)
}

fn interpolate_string_scoped(
    text: &str,
    cache: &mut HashMap<RefKey, String>,
    allow_non_env: bool,
    enc_scope: Option<&str>,
    field_label: &str,
    record_bootstrap_deny: bool,
) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] != b'$' || bytes[i + 1] != b'{' {
            out.push(text[i..].chars().next().expect("non-empty remainder"));
            i += text[i..].chars().next().expect("non-empty").len_utf8();
            continue;
        }
        match match_ref(text, i + 2) {
            Some((scheme, locator, field, end)) => {
                let is_non_env = scheme.as_deref().is_some_and(|s| s != "env");
                if is_non_env && !allow_non_env {
                    return Err(format!(
                        "secret reference with scheme {} is not allowed in {}",
                        crate::textfmt::quote(scheme.as_deref().unwrap_or("")),
                        crate::textfmt::quote(field_label),
                    ));
                }
                let scope_key = if scheme.as_deref() == Some("enc") {
                    enc_scope.map(str::to_owned)
                } else {
                    None
                };
                let key: RefKey = (scheme, locator, field, scope_key);
                if !cache.contains_key(&key) {
                    let resolved = secrets::resolve_in_scope(
                        key.0.as_deref(),
                        &key.1,
                        key.2.as_deref(),
                        key.3.as_deref(),
                    )?;
                    if record_bootstrap_deny {
                        secrets::deny_bootstrap_ref(
                            key.0.as_deref().unwrap_or("env"),
                            &key.1,
                            key.2.as_deref(),
                        );
                    }
                    cache.insert(key.clone(), resolved);
                }
                out.push_str(&cache[&key]);
                i = end;
            }
            None => {
                out.push_str("${");
                i += 2;
            }
        }
    }
    out.push_str(&text[i.min(text.len())..]);
    Ok(out)
}

/// One `${...}` reference as the loader resolves it: `(scheme, locator,
/// field)` with the implicit scheme spelled out (`${X}` is `("env", "X",
/// None)`). Two spellings that resolve the same secret compare equal, so a
/// policy over references must compare these, never the raw text.
pub type SecretRef = (String, String, Option<String>);

/// Every reference in `text`, parsed with the loader's own grammar.
pub fn secret_refs(text: &str) -> Vec<SecretRef> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] != b'$' || bytes[i + 1] != b'{' {
            i += 1;
            continue;
        }
        match match_ref(text, i + 2) {
            Some((scheme, locator, field, end)) => {
                out.push((scheme.unwrap_or_else(|| "env".to_owned()), locator, field));
                i = end;
            }
            None => i += 2,
        }
    }
    out
}

/// Try to match a reference starting at `start`; returns the parts and the
/// index just past the closing `}`.
#[allow(clippy::type_complexity)]
fn match_ref(text: &str, start: usize) -> Option<(Option<String>, String, Option<String>, usize)> {
    let bytes = text.as_bytes();
    // scheme: [a-z][a-z0-9]* then ':'; without the colon the run is part of
    // the locator (`${my_var}` is the env var `my_var`). The regex also
    // backtracks when the scheme leaves an empty locator (`${abc:}` is the
    // env var `abc:`), so the scan retries without one.
    let mut scheme = None;
    let mut scan = start;
    if bytes.get(scan).is_some_and(|b| b.is_ascii_lowercase()) {
        scan += 1;
        while bytes
            .get(scan)
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            scan += 1;
        }
        if bytes.get(scan) == Some(&b':')
            && bytes
                .get(scan + 1)
                .is_some_and(|b| *b != b'}' && *b != b'#')
        {
            scheme = Some(text[start..scan].to_string());
            scan += 1;
        } else {
            scan = start;
        }
    }
    let mut pos = scan;
    // locator: [^}#]+ (greedy to the first '}' or '#')
    let locator_start = pos;
    while bytes.get(pos).is_some_and(|b| *b != b'}' && *b != b'#') {
        pos += 1;
    }
    if pos == locator_start {
        return None;
    }
    let locator = text[locator_start..pos].to_string();
    // optional #field: [^}]+ then '}'
    let mut field = None;
    if bytes.get(pos) == Some(&b'#') {
        let field_start = pos + 1;
        let mut end = field_start;
        while bytes.get(end).is_some_and(|b| *b != b'}') {
            end += 1;
        }
        if end == field_start || bytes.get(end).is_none() {
            return None;
        }
        field = Some(text[field_start..end].to_string());
        pos = end;
    }
    if bytes.get(pos) != Some(&b'}') {
        return None;
    }
    Some((scheme, locator, field, pos + 1))
}

/// The bootstrap env vars, resolved in place at startup (they may themselves
/// be `${...}` references).
const BOOTSTRAP_SECRET_VARS: &[&str] = &[
    "EINFACHLLM_MASTER_KEY",
    "EINFACHLLM_ENCRYPTION_KEY",
    "DATABASE_URL",
];

pub fn resolve_bootstrap_secrets() -> Result<(), String> {
    let mut cache = HashMap::new();
    for name in BOOTSTRAP_SECRET_VARS {
        let Ok(raw) = std::env::var(name) else {
            continue;
        };
        let resolved = interpolate_string_scoped(&raw, &mut cache, true, None, name, true)?;
        set_runtime_env(name, resolved);
    }
    Ok(())
}

/// `yaml.safe_load(path.read_text()) or {}`; missing files and non-mappings
/// raise the loader's messages.
fn parse_yaml_mapping(path: &Path) -> Result<Value, String> {
    if !path.is_file() {
        return Err(format!("config file not found: {}", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read {}: {}", path.display(), e))?;
    let mut raw = yaml::parse(&text).map_err(|e| e.to_string())?;
    if matches!(raw, Value::Null) {
        raw = Value::Dict(Vec::new());
    }
    if raw.as_dict().is_none() {
        return Err(format!(
            "config file {} must contain a mapping at the top level",
            path.display()
        ));
    }
    Ok(raw)
}

/// `yaml.safe_load(path.read_text()) or {}`, interpolated under `section`.
fn load_yaml(
    path: &Path,
    section: &str,
    cache: &mut HashMap<RefKey, String>,
) -> Result<Value, String> {
    let mut raw = parse_yaml_mapping(path)?;
    interpolate(&mut raw, section, None, &mut Vec::new(), cache)?;
    Ok(raw)
}

/// Parse `teams/*.yaml`, sorted by path. Absent/empty dir → nothing.
pub fn load_team_files(
    base: &Path,
    cache: &mut HashMap<RefKey, String>,
) -> Result<Vec<(PathBuf, schema::TeamFile)>, String> {
    let teams_dir = base.join(TEAMS_DIR);
    if !teams_dir.is_dir() {
        return Ok(Vec::new());
    }
    let entries = match std::fs::read_dir(&teams_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(Vec::new()),
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .collect();
    paths.sort();
    let mut loaded = Vec::new();
    for path in paths {
        let raw = load_yaml(&path, "tenancy", cache)?;
        let team_file = schema::validate_team_file(&raw)
            .map_err(|errs| format!("invalid team file {}: {}", path.display(), errs.render()))?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if team_file.team.id != stem {
            return Err(format!(
                "team file {} declares id {} but the filename says {} — they must match \
                 so the directory stays greppable",
                path.display(),
                crate::textfmt::quote(&team_file.team.id),
                crate::textfmt::quote(&stem)
            ));
        }
        loaded.push((path, team_file));
    }
    Ok(loaded)
}

/// Fold one team file's view of a user into the collected one: memberships
/// union, identity attributes must agree.
fn merge_user(
    existing: schema::User,
    incoming: &schema::User,
    existing_at: &Path,
    incoming_at: &Path,
) -> Result<schema::User, TenancyError> {
    if existing.type_ != incoming.type_ {
        return Err(TenancyError::Config(format!(
            "user {} is a {} in {} but a {} in {}",
            crate::textfmt::quote(&existing.id),
            existing.type_,
            existing_at.display(),
            incoming.type_,
            incoming_at.display()
        )));
    }
    if let (Some(a), Some(b)) = (&existing.email, &incoming.email) {
        if a != b {
            return Err(TenancyError::Config(format!(
                "user {} has email {} in {} but {} in {}",
                crate::textfmt::quote(&existing.id),
                crate::textfmt::quote(a),
                existing_at.display(),
                crate::textfmt::quote(b),
                incoming_at.display()
            )));
        }
    }
    // Re-validate the merged whole: the raw form goes back through User's
    // uniqueness/email rules, exactly like `User.model_validate(model_dump)`.
    let merged = schema::User {
        id: existing.id.clone(),
        org: existing.org.clone(),
        type_: existing.type_.clone(),
        role: existing.role.clone(),
        email: existing.email.clone().or_else(|| incoming.email.clone()),
        teams: existing
            .teams
            .iter()
            .chain(incoming.teams.iter())
            .cloned()
            .collect(),
        agent: None,
    };
    let mut input = Value::Dict(vec![
        (Value::Str("id".into()), Value::Str(merged.id.clone())),
        (Value::Str("org".into()), Value::Str(merged.org.clone())),
        (Value::Str("type".into()), Value::Str(merged.type_.clone())),
        (Value::Str("role".into()), Value::Str(merged.role.clone())),
    ]);
    if let Some(email) = &merged.email {
        input
            .as_dict_mut()
            .expect("dict")
            .push((Value::Str("email".into()), Value::Str(email.clone())));
    }
    input.as_dict_mut().expect("dict").push((
        Value::Str("teams".into()),
        Value::List(
            merged
                .teams
                .iter()
                .map(|t| match t {
                    schema::TeamRef::Name(id) => Value::Str(id.clone()),
                    schema::TeamRef::Member { id, role: None } => Value::Str(id.clone()),
                    schema::TeamRef::Member {
                        id,
                        role: Some(role),
                    } => Value::Dict(vec![
                        (Value::Str("id".into()), Value::Str(id.clone())),
                        (Value::Str("role".into()), Value::Str(role.clone())),
                    ]),
                })
                .collect(),
        ),
    ));
    // A team file declares no agent block; the one from tenancy.yaml stays.
    let agent = existing.agent.clone();
    schema::validate_user(&input)
        .map(|user| schema::User { agent, ..user })
        .map_err(|errs| TenancyError::Validation(errs.render()))
}

/// `tenancy.yaml`'s three validated lists.
type TenancyParts = (
    Vec<schema::Organization>,
    Vec<schema::Team>,
    Vec<schema::User>,
);

/// `tenancy.yaml`'s three lists, each item validated on its own; the merged
/// whole is re-checked at the end (team files may complete the references).
fn tenancy_parts(raw: &Value, at: &Path) -> Result<TenancyParts, String> {
    let entries = raw.as_dict().expect("tenancy raw is a mapping");
    let mut unknown: Vec<String> = entries
        .iter()
        .filter_map(|(k, _)| k.as_str())
        .filter(|k| !["organizations", "teams", "users"].contains(k))
        .map(str::to_string)
        .collect();
    unknown.sort();
    if !unknown.is_empty() {
        let rendered: Vec<String> = unknown.iter().map(|k| crate::textfmt::quote(k)).collect();
        return Err(format!(
            "{}: unknown top-level key(s) {}",
            at.display(),
            rendered.join(", ")
        ));
    }
    let orgs_raw = tenancy_seq(Value::get(entries, "organizations"), "organizations", at)?;
    let teams_raw = tenancy_seq(Value::get(entries, "teams"), "teams", at)?;
    let users_raw = tenancy_seq(Value::get(entries, "users"), "users", at)?;
    let mut orgs = Vec::new();
    for item in &orgs_raw {
        match schema::validate_organization(item) {
            Ok(org) => orgs.push(org),
            Err(errs) => {
                return Err(format!("invalid {}: {}", at.display(), errs.render()));
            }
        }
    }
    let mut teams = Vec::new();
    for item in &teams_raw {
        match schema::validate_team(item) {
            Ok(team) => teams.push(team),
            Err(errs) => {
                return Err(format!("invalid {}: {}", at.display(), errs.render()));
            }
        }
    }
    let mut users = Vec::new();
    for item in &users_raw {
        match schema::validate_user(item) {
            Ok(user) => users.push(user),
            Err(errs) => {
                return Err(format!("invalid {}: {}", at.display(), errs.render()));
            }
        }
    }
    Ok((orgs, teams, users))
}

/// One tenancy collection: absent or `null` is empty, a list gives its
/// items, anything else is an error naming the key.
fn tenancy_seq(raw: Option<&Value>, key: &str, at: &Path) -> Result<Vec<Value>, String> {
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::List(items)) => Ok(items.clone()),
        Some(_) => Err(format!(
            "invalid {}: tenancy.{key} must be a list",
            at.display()
        )),
    }
}

/// Loader failures that stay `ConfigError`s versus validation errors, which
/// the caller wraps as `invalid configuration: …`.
enum TenancyError {
    Config(String),
    Validation(String),
}

fn merge_tenancy(
    base: &Path,
    cache: &mut HashMap<RefKey, String>,
    raw: Option<&Value>,
) -> Result<Option<schema::TenancyConfig>, TenancyError> {
    let tenancy_path = if base.join(GATEWAY_FILE).is_file() {
        base.join(GATEWAY_FILE)
    } else {
        base.join(TENANCY_FILE)
    };
    let team_files = load_team_files(base, cache).map_err(TenancyError::Config)?;
    if team_files.is_empty() {
        return match raw {
            None => Ok(None),
            Some(raw) => schema::validate_tenancy(raw)
                .map(Some)
                .map_err(|errs| TenancyError::Validation(errs.render())),
        };
    }
    let Some(raw) = raw else {
        let source = if tenancy_path.file_name().and_then(|s| s.to_str()) == Some(GATEWAY_FILE) {
            format!("the tenancy: section of {}", tenancy_path.display())
        } else {
            tenancy_path.display().to_string()
        };
        return Err(TenancyError::Config(format!(
            "{} holds team files but {} is missing: teams reference an organization, \
             and organizations are declared there",
            base.join(TEAMS_DIR).display(),
            source
        )));
    };
    let (orgs, mut teams, tenancy_users) =
        tenancy_parts(raw, &tenancy_path).map_err(TenancyError::Config)?;
    let mut team_at: Vec<(String, PathBuf)> = teams
        .iter()
        .map(|t| (t.id.clone(), tenancy_path.clone()))
        .collect();
    let mut users: Vec<schema::User> = tenancy_users;
    let mut user_at: Vec<(String, PathBuf)> = users
        .iter()
        .map(|u| (u.id.clone(), tenancy_path.clone()))
        .collect();
    for (path, team_file) in team_files {
        let existing_team = team_at.iter().find(|(id, _)| *id == team_file.team.id);
        if let Some((_, existing_path)) = existing_team {
            return Err(TenancyError::Config(format!(
                "duplicate team id {}: defined in both {} and {}",
                crate::textfmt::quote(&team_file.team.id),
                existing_path.display(),
                path.display()
            )));
        }
        team_at.push((team_file.team.id.clone(), path.clone()));
        teams.push(team_file.team.clone());
        for user in team_file.users() {
            if let Some(existing) = users.iter_mut().find(|u| u.id == user.id) {
                let existing_at = user_at
                    .iter()
                    .find(|(id, _)| *id == user.id)
                    .map(|(_, p)| p.clone())
                    .unwrap_or_else(|| tenancy_path.clone());
                *existing = merge_user(existing.clone(), &user, &existing_at, &path)?;
            } else {
                user_at.push((user.id.clone(), path.clone()));
                users.push(user);
            }
        }
    }
    // One final validation of the merged whole: cross-references only make
    // sense once every file has contributed.
    let tenancy = schema::TenancyConfig {
        organizations: orgs,
        teams,
        users,
    };
    if let Some(err) = schema::tenancy_refs_error(
        &tenancy.organizations,
        &tenancy.teams,
        &tenancy.users,
        &Value::Dict(Vec::new()),
    ) {
        let mut errs = VErrs::new("TenancyConfig");
        errs.push(err);
        return Err(TenancyError::Config(format!(
            "invalid tenancy across {} and {}: {}",
            tenancy_path.display(),
            base.join(TEAMS_DIR).display(),
            errs.render()
        )));
    }
    Ok(Some(tenancy))
}

/// `load_tenancy`: the directory's tenancy — the `tenancy:` section of
/// `einfachllm.yaml` (or the legacy `tenancy.yaml`) merged with
/// `teams/*.yaml`; `None` when there is no tenancy at all. Shared by the
/// gateway loader and `admin tenancy-sync`, so both agree.
pub fn load_tenancy(config_dir: &str) -> Result<Option<schema::TenancyConfig>, String> {
    let base = Path::new(config_dir);
    let mut cache: HashMap<RefKey, String> = HashMap::new();
    load_tenancy_cached(base, &mut cache).map_err(|message| redact_secrets(&message, &cache))
}

fn load_tenancy_cached(
    base: &Path,
    cache: &mut HashMap<RefKey, String>,
) -> Result<Option<schema::TenancyConfig>, String> {
    let raw = read_sources(base, cache)?;
    let tenancy_raw = raw
        .iter()
        .find(|(n, _)| n == "tenancy")
        .map(|(_, v)| v.clone());
    match merge_tenancy(base, cache, tenancy_raw.as_ref()) {
        Ok(tenancy) => Ok(tenancy),
        Err(TenancyError::Config(message)) => Err(message),
        Err(TenancyError::Validation(rendered)) => {
            Err(format!("invalid configuration: {rendered}"))
        }
    }
}

/// The member ids the directory's team files declare — the users
/// `tenancy-sync` skips when SSO owns identity.
pub fn team_file_member_ids(config_dir: &str) -> Result<Vec<String>, String> {
    let mut cache: HashMap<RefKey, String> = HashMap::new();
    Ok(load_team_files(Path::new(config_dir), &mut cache)?
        .into_iter()
        .flat_map(|(_, file)| file.members.into_iter().map(|m| m.id))
        .collect())
}

/// The raw per-section mappings, from either config format.
fn read_sources(
    base: &Path,
    cache: &mut HashMap<RefKey, String>,
) -> Result<Vec<(String, Value)>, String> {
    let gateway_path = base.join(GATEWAY_FILE);
    if !gateway_path.is_file() {
        let mut out = vec![
            (
                "providers".to_string(),
                load_yaml(&base.join(PROVIDERS_FILE), "providers", cache)?,
            ),
            (
                "models".to_string(),
                load_yaml(&base.join(MODELS_FILE), "models", cache)?,
            ),
        ];
        for (section, name) in [
            ("tenancy", TENANCY_FILE),
            ("settings", SETTINGS_FILE),
            ("mcp", MCP_FILE),
            ("a2a", A2A_FILE),
        ] {
            let path = base.join(name);
            if path.is_file() {
                out.push((section.to_string(), load_yaml(&path, section, cache)?));
            }
        }
        return Ok(out);
    }
    let stray: Vec<&str> = SPLIT_FILES
        .iter()
        .copied()
        .filter(|name| base.join(name).is_file())
        .collect();
    if !stray.is_empty() {
        return Err(format!(
            "{} and the split config file(s) {} are both present in {}: {} replaces them, \
             and keeping both means editing a file that is never read — delete the split \
             files (their content is already in {}) or delete {}",
            gateway_path.display(),
            stray.join(", "),
            base.display(),
            GATEWAY_FILE,
            GATEWAY_FILE,
            GATEWAY_FILE
        ));
    }
    let document = parse_yaml_mapping(&gateway_path)?;
    let mut sections = match layout::split(&document) {
        Ok(sections) => sections,
        Err(message) => return Err(format!("invalid {}: {}", gateway_path.display(), message)),
    };
    for (section_name, value) in &mut sections {
        interpolate(value, section_name, None, &mut Vec::new(), cache)?;
    }
    Ok(sections)
}

fn section(raw: &[(String, Value)], name: &str) -> Value {
    raw.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .unwrap_or(Value::Dict(Vec::new()))
}

/// The load-time extras, in the loader's order; every failure is a
/// `ConfigError`.
fn load_time_extras(config: &Config) -> Result<(), String> {
    guardrails::ensure_guardrails_available(&config.settings)?;
    if !config.settings.custom_roles.is_empty() {
        crate::rbac::validate_custom_roles(&config.settings.custom_roles)?;
    }
    crate::rbac::validate_team_role_assignments(
        &schema::team_role_assignments(config),
        &config.settings.custom_roles,
    )?;
    Ok(())
}

/// Validate already-parsed section values into a `Config` — the `Config(...)`
/// constructor form: the sections are already built, the cross-file
/// references run over the whole. Errors render like the wrapped validation
/// message.
pub fn load_from_parts(
    providers: &Value,
    models: &Value,
    tenancy: Option<schema::TenancyConfig>,
    settings: &Value,
    mcp: &Value,
    a2a: &Value,
) -> Result<Config, String> {
    let providers = schema::validate_providers(providers).map_err(|errs| errs.render())?;
    let models = schema::validate_models(models).map_err(|errs| errs.render())?;
    let settings = schema::validate_settings(settings).map_err(|errs| errs.render())?;
    let mcp = schema::validate_mcp(mcp).map_err(|errs| errs.render())?;
    let a2a = schema::validate_a2a(a2a).map_err(|errs| errs.render())?;
    let config = Config {
        providers,
        models,
        tenancy,
        settings,
        mcp,
        a2a,
    };
    schema::cross_file_refs(&config, &Value::Dict(Vec::new())).map_err(|errs| errs.render())?;
    crate::policy::check_references(&config)?;
    Ok(config)
}

/// One section's validation, wrapped like inside load_config.
fn validate_section<T>(
    value: &Value,
    validate: fn(&Value) -> Result<T, VErrs>,
) -> Result<T, String> {
    validate(value).map_err(|errs| format!("invalid configuration: {}", errs.render()))
}

fn load_from_parts_raw(
    providers: schema::ProvidersConfig,
    models: schema::ModelsConfig,
    tenancy: Option<schema::TenancyConfig>,
    settings: &Value,
    mcp: &Value,
    a2a: &Value,
) -> Result<Config, String> {
    let settings = validate_section(settings, schema::validate_settings)?;
    let mcp = validate_section(mcp, schema::validate_mcp)?;
    let a2a = validate_section(a2a, schema::validate_a2a)?;
    let config = Config {
        providers,
        models,
        tenancy,
        settings,
        mcp,
        a2a,
    };
    schema::cross_file_refs(&config, &Value::Dict(Vec::new()))
        .map_err(|errs| format!("invalid configuration: {}", errs.render()))?;
    Ok(config)
}

/// Validate database metadata directly, without creating or parsing YAML files.
/// Secret references are resolved only for the in-memory serving snapshot.
pub fn load_document(document: &serde_json::Value) -> Result<Config, String> {
    let mut cache = HashMap::new();
    let result: Result<Config, String> = (|| {
        let mut raw = layout::split(&from_json(document))?;
        for (section_name, value) in &mut raw {
            interpolate(value, section_name, None, &mut Vec::new(), &mut cache)?;
        }
        let providers = validate_section(&section(&raw, "providers"), schema::validate_providers)?;
        let models = validate_section(&section(&raw, "models"), schema::validate_models)?;
        let config = load_from_parts_raw(
            providers,
            models,
            None,
            &section(&raw, "settings"),
            &section(&raw, "mcp"),
            &section(&raw, "a2a"),
        )?;
        load_time_extras(&config)?;
        Ok(config)
    })();
    result.map_err(|message| redact_secrets(&message, &cache))
}

/// Resolve and parse `governance.open_regions` from a stored `governance`
/// metadata section, applying the same `${...}` interpolation as
/// `load_document`. Returns `None` if an explicit entry fails to resolve or
/// parse so callers can fall back to the live snapshot instead of silently
/// substituting defaults.
pub fn parse_published_open_regions(
    governance_doc: &serde_json::Value,
) -> Option<crate::region::RegionSet> {
    let default_set = crate::region::RegionSet::parse(crate::region::DEFAULT_OPEN)
        .unwrap_or(crate::region::RegionSet::EMPTY);
    let Some(raw_list) = governance_doc.get("open_regions") else {
        return Some(default_set);
    };
    if raw_list.is_null() {
        return Some(default_set);
    }
    let mut val = from_json(raw_list);
    let mut cache = HashMap::new();
    interpolate(&mut val, "governance", None, &mut Vec::new(), &mut cache).ok()?;
    let Value::List(items) = val else {
        return None;
    };
    let names: Option<Vec<&str>> = items
        .iter()
        .map(|item| match item {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    crate::region::RegionSet::parse(&names?)
}

pub fn from_json(value: &serde_json::Value) -> Value {
    use serde_json::Value as J;
    match value {
        J::Null => Value::Null,
        J::Bool(b) => Value::Bool(*b),
        J::Number(n) => n
            .as_i64()
            .map(Value::Int)
            .unwrap_or_else(|| Value::Float(n.as_f64().unwrap_or(0.0))),
        J::String(s) => Value::Str(s.clone()),
        J::Array(items) => Value::List(items.iter().map(from_json).collect()),
        J::Object(map) => Value::Dict(
            map.iter()
                .map(|(k, v)| (Value::Str(k.clone()), from_json(v)))
                .collect(),
        ),
    }
}

pub fn to_json(value: &Value) -> serde_json::Value {
    use serde_json::{json, Value as J};
    match value {
        Value::Null => J::Null,
        Value::Bool(b) => json!(b),
        Value::Int(i) => json!(i),
        Value::Float(f) => json!(f),
        Value::Str(s) | Value::Date(s) | Value::DateTime { text: s, .. } => json!(s),
        Value::Bytes(b) => json!(String::from_utf8_lossy(b)),
        Value::List(items) => J::Array(items.iter().map(to_json).collect()),
        Value::Dict(items) => J::Object(
            items
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| super::checks::key_text(k)),
                        to_json(v),
                    )
                })
                .collect(),
        ),
    }
}

/// Load, interpolate, and validate the full configuration from a directory.
pub fn load_config(config_dir: &str) -> Result<Config, String> {
    let base = Path::new(config_dir);
    let mut cache: HashMap<RefKey, String> = HashMap::new();
    load_config_cached(base, &mut cache).map_err(|message| redact_secrets(&message, &cache))
}

fn load_config_cached(base: &Path, cache: &mut HashMap<RefKey, String>) -> Result<Config, String> {
    let raw = read_sources(base, cache)?;
    let tenancy_raw = raw
        .iter()
        .find(|(n, _)| n == "tenancy")
        .map(|(_, v)| v.clone());
    // Sections validate in the Config constructor's evaluation order —
    // providers, models, tenancy (the merge), settings, mcp, a2a — then the
    // cross-file references. Validation errors wrap as `invalid configuration:
    // …`; the loader's own ConfigErrors pass through bare.
    let providers = validate_section(&section(&raw, "providers"), schema::validate_providers)?;
    let models = validate_section(&section(&raw, "models"), schema::validate_models)?;
    let tenancy = match merge_tenancy(base, cache, tenancy_raw.as_ref()) {
        Ok(tenancy) => tenancy,
        Err(TenancyError::Config(message)) => return Err(message),
        Err(TenancyError::Validation(rendered)) => {
            return Err(format!("invalid configuration: {rendered}"))
        }
    };
    let config = load_from_parts_raw(
        providers,
        models,
        tenancy,
        &section(&raw, "settings"),
        &section(&raw, "mcp"),
        &section(&raw, "a2a"),
    )?;
    load_time_extras(&config)?;
    // A YAML directory defines its own policies; a stored document gets them
    // from the database (`store::load`), which checks the references there.
    crate::policy::check_references(&config)
        .map_err(|message| format!("invalid configuration: {message}"))?;
    let unpriced = schema::unpriced_cloud_models(&config);
    if !unpriced.is_empty() {
        eprintln!(
            "warning: no price under routing.models for cloud model(s) {} — their requests \
             cost 0 and will never count toward any budget",
            unpriced.join(", ")
        );
    }
    Ok(config)
}

/// Resolved secrets must never surface in an error: a validation message
/// echoes the offending input, and interpolation has already replaced a
/// reference with the real value. Redact every resolved value — raw, quoted,
/// and in the truncated form the renderer would use — before the message
/// leaves the loader.
fn redact_secrets(message: &str, cache: &HashMap<RefKey, String>) -> String {
    let mut needles: Vec<String> = Vec::new();
    for value in cache.values() {
        if value.is_empty() {
            continue;
        }
        if value.chars().count() >= 3 {
            needles.push(value.clone());
        }
        // As an error message renders it: JSON-quoted, and middle-truncated
        // past 50 characters, so each surviving half is a needle too.
        let rendered = super::checks::value_text(&Value::Str(value.clone()));
        for part in rendered.split('…') {
            let inner = part.trim_matches('"');
            if inner.chars().count() >= 3 {
                needles.push(inner.to_string());
            }
        }
        needles.push(rendered);
        // As a rule message quotes it: `quote()` escapes `\` and `'`, so the
        // escaped body is its own spelling.
        let quoted = crate::textfmt::quote(value);
        let body = &quoted[1..quoted.len() - 1];
        if body != value && body.chars().count() >= 3 {
            needles.push(body.to_string());
        }
    }
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();
    let mut out = message.to_string();
    for needle in needles.iter().filter(|needle| !needle.is_empty()) {
        out = out.replace(needle.as_str(), "***");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, content: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, content).expect("write");
    }

    const PROVIDERS: &str =
        "providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n";
    const MODELS: &str = "models:\n  - name: m\n    provider: p\n    upstream_model: u\n";

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("conf-loader-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn loads_split_minimal() {
        let dir = tmp("min");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        let config = load_config(dir.to_str().expect("utf8")).expect("loads");
        assert_eq!(config.models.models.len(), 1);
        assert!(config.tenancy.is_none());
    }

    #[test]
    fn missing_providers_file() {
        let dir = tmp("missing");
        write(&dir, MODELS_FILE, MODELS);
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert_eq!(
            err,
            format!(
                "config file not found: {}",
                dir.join(PROVIDERS_FILE).display()
            )
        );
    }

    #[test]
    fn refuses_both_formats() {
        let dir = tmp("both");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        write(&dir, GATEWAY_FILE, "runtime:\n  currency: EUR\n");
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(
            err.contains(
                "and the split config file(s) providers.yaml, models.yaml are both present"
            ),
            "{err}"
        );
    }

    #[test]
    fn interpolation_resolves_env() {
        std::env::set_var("CONF_LOADER_TEST_KEY", "abc");
        let dir = tmp("env");
        write(
            &dir,
            PROVIDERS_FILE,
            "providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n    api_key: ${CONF_LOADER_TEST_KEY}\n",
        );
        write(&dir, MODELS_FILE, MODELS);
        let config = load_config(dir.to_str().expect("utf8")).expect("loads");
        assert_eq!(
            config.providers.providers[0].api_key.as_deref(),
            Some("abc")
        );
        std::env::remove_var("CONF_LOADER_TEST_KEY");
    }

    #[test]
    fn interpolation_scans_like_the_reference_pattern() {
        std::env::set_var("conf_loader_lower", "low");
        std::env::set_var("CONF_LOADER_UPPER", "up");
        std::env::set_var("abc:", "colon");
        let mut cache = HashMap::new();
        let resolve = |text: &str, cache: &mut HashMap<RefKey, String>| {
            interpolate_string(text, cache).expect("resolves")
        };
        // A lowercase name without a colon is a bare env reference in full.
        assert_eq!(resolve("${conf_loader_lower}", &mut cache), "low");
        assert_eq!(resolve("${env:conf_loader_lower}", &mut cache), "low");
        assert_eq!(resolve("a${CONF_LOADER_UPPER}b", &mut cache), "aupb");
        // A scheme with nothing after it backtracks into the locator.
        assert_eq!(resolve("${abc:}", &mut cache), "colon");
        // Candidates that cannot close, and `$$`, stay literal.
        assert_eq!(
            resolve("${CONF_LOADER_UPPER", &mut cache),
            "${CONF_LOADER_UPPER"
        );
        assert_eq!(resolve("${}", &mut cache), "${}");
        assert_eq!(resolve("${a#}", &mut cache), "${a#}");
        assert_eq!(resolve("é$${CONF_LOADER_UPPER}€", &mut cache), "é$up€");
        assert_eq!(
            interpolate_string("${nope:x}", &mut cache).unwrap_err(),
            "unknown secret scheme 'nope'"
        );
        std::env::remove_var("conf_loader_lower");
        std::env::remove_var("CONF_LOADER_UPPER");
        std::env::remove_var("abc:");
    }

    #[test]
    fn bootstrap_secrets_resolve_in_place() {
        std::env::set_var("CONF_LOADER_BOOT_SRC", "postgresql://x");
        std::env::set_var("DATABASE_URL", "${env:CONF_LOADER_BOOT_SRC}");
        std::env::remove_var("EINFACHLLM_MASTER_KEY");
        clear_runtime_env("DATABASE_URL");
        clear_runtime_env("EINFACHLLM_MASTER_KEY");
        resolve_bootstrap_secrets().expect("resolves");
        assert_eq!(runtime_env("DATABASE_URL").unwrap(), "postgresql://x");
        std::env::set_var("DATABASE_URL", "${env:CONF_LOADER_BOOT_MISSING}");
        assert_eq!(
            resolve_bootstrap_secrets().unwrap_err(),
            "environment variable 'CONF_LOADER_BOOT_MISSING' is not set"
        );
        clear_runtime_env("DATABASE_URL");
        clear_runtime_env("EINFACHLLM_MASTER_KEY");
        std::env::remove_var("DATABASE_URL");
        std::env::remove_var("CONF_LOADER_BOOT_SRC");
    }

    #[test]
    fn interpolation_missing_env() {
        let dir = tmp("envmiss");
        write(
            &dir,
            PROVIDERS_FILE,
            "providers:\n  - id: p\n    type: local\n    region: local\n    base_url: http://x\n    api_key: ${CONF_LOADER_MISSING_XYZ}\n",
        );
        write(&dir, MODELS_FILE, MODELS);
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert_eq!(
            err,
            "environment variable 'CONF_LOADER_MISSING_XYZ' is not set"
        );
    }

    #[test]
    fn team_files_merge() {
        let dir = tmp("teams");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        write(
            &dir,
            TENANCY_FILE,
            "organizations:\n  - id: acme\n    name: Acme\n",
        );
        write(
            &dir,
            "teams/platform.yaml",
            "id: platform\norg: acme\nname: Platform\nmembers:\n  - id: alice\n    email: a@b.c\n",
        );
        let config = load_config(dir.to_str().expect("utf8")).expect("loads");
        let tenancy = config.tenancy.expect("tenancy");
        assert_eq!(tenancy.teams[0].id, "platform");
        assert_eq!(tenancy.users[0].id, "alice");
        assert_eq!(tenancy.users[0].team_ids(), vec!["platform".to_string()]);
    }

    #[test]
    fn team_files_merge_keeps_an_agent_block_and_completes_its_owner() {
        let dir = tmp("teamsagent");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        // The agent is declared in tenancy.yaml and is also a team-file
        // member; its owner exists only in the team file.
        write(
            &dir,
            TENANCY_FILE,
            "organizations:\n  - id: acme\n    name: Acme\nusers:\n  - id: bot\n    org: acme\n    \
             type: service\n    agent:\n      owner: alice\n      delegation_teams: [platform]\n",
        );
        write(
            &dir,
            "teams/platform.yaml",
            "id: platform\norg: acme\nname: Platform\nmembers:\n  - id: alice\n    email: a@b.c\n  \
             - id: bot\n    type: service\n",
        );
        let config = load_config(dir.to_str().expect("utf8")).expect("loads");
        let tenancy = config.tenancy.expect("tenancy");
        let bot = tenancy.users.iter().find(|u| u.id == "bot").expect("bot");
        assert_eq!(bot.team_ids(), vec!["platform".to_string()]);
        let agent = bot.agent.as_ref().expect("agent block kept");
        assert_eq!(agent.owner, "alice");
        assert_eq!(agent.delegation_teams, vec!["platform".to_string()]);
    }

    #[test]
    fn team_files_without_tenancy() {
        let dir = tmp("teamsnone");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        write(
            &dir,
            "teams/platform.yaml",
            "id: platform\norg: acme\nname: P\nmembers: []\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("holds team files but"), "{err}");
        assert!(
            err.contains("tenancy.yaml is missing") || err.contains("is missing"),
            "{err}"
        );
    }

    #[test]
    fn single_file_loads() {
        let dir = tmp("single");
        write(
            &dir,
            GATEWAY_FILE,
            "runtime:\n  currency: EUR\nrouting:\n  providers:\n    - id: p\n      type: local\n      region: local\n      base_url: http://x\n  models:\n    - name: m\n      provider: p\n      upstream_model: u\ngovernance: {}\naccess: {}\nobservability: {}\nupstreams: {}\n",
        );
        let config = load_config(dir.to_str().expect("utf8")).expect("loads");
        assert_eq!(config.settings.currency, "EUR");
        assert_eq!(config.models.models.len(), 1);
    }

    #[test]
    fn section_errors_wrap_as_invalid_configuration() {
        let dir = tmp("wrap");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(
            &dir,
            MODELS_FILE,
            "models:\n  - name: m\n    provider: ghost\n    upstream_model: u\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.starts_with("invalid configuration: "), "{err}");
        assert!(!err.contains('\n'), "one problem, one line: {err}");
        assert!(err.contains("references unknown provider 'ghost'"), "{err}");
    }

    /// SSO-only for people: switching local credentials off needs the IdP
    /// that replaces them.
    #[test]
    fn password_login_off_requires_sso() {
        let dir = tmp("password-off");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        write(&dir, SETTINGS_FILE, "password_login: false\n");
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(
            err.contains("password_login: false requires a configured sso block"),
            "{err}"
        );
        write(
            &dir,
            SETTINGS_FILE,
            "password_login: false\nsso: {issuer: https://idp.example, client_id: gw, \
             group_mappings: [{group: g, team: t}]}\n",
        );
        let config = load_config(dir.to_str().expect("utf8")).expect("valid");
        assert!(!config.settings.password_login);
    }

    /// API-key login was removed: a config of an older release that still
    /// sets the switch loads (either value, no SSO needed), a wrong type
    /// stays an error.
    #[test]
    fn retired_api_key_login_is_accepted_and_ignored() {
        let dir = tmp("api-key-login-retired");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        for value in ["true", "false"] {
            write(&dir, SETTINGS_FILE, &format!("api_key_login: {value}\n"));
            load_config(dir.to_str().expect("utf8")).expect("retired key loads");
        }
        write(&dir, SETTINGS_FILE, "api_key_login: [1]\n");
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("api_key_login"), "{err}");
    }

    #[test]
    fn a_secret_in_a_bad_field_is_redacted_from_the_error() {
        // Longer than the 50-char value truncation, so the rendered error
        // carries a prefix/suffix of the secret rather than the whole value.
        let secret = "conf-loader-secret-0123456789abcdefghijklmnopqrstuvwxyz";
        std::env::set_var("CONF_LOADER_REDACT_SECRET", secret);
        let dir = tmp("redact");
        write(
            &dir,
            PROVIDERS_FILE,
            "providers:\n  - id: p\n    type: local\n    region: ${CONF_LOADER_REDACT_SECRET}\n    base_url: http://x\n",
        );
        write(&dir, MODELS_FILE, MODELS);
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("region"), "{err}");
        assert!(!err.contains(secret), "the resolved secret leaked: {err}");
        assert!(
            !err.contains(&secret[..20]),
            "a truncated prefix of the resolved secret leaked: {err}"
        );
        std::env::remove_var("CONF_LOADER_REDACT_SECRET");
    }

    #[test]
    fn a_quoted_secret_in_a_rule_message_is_redacted() {
        // A rule message quotes the value with `quote()`, which escapes the
        // single quote: neither the raw nor the JSON spelling matches it.
        let secret = "it's-a-\"quoted\"-loader-secret";
        std::env::set_var("CONF_LOADER_QUOTED_SECRET", secret);
        let dir = tmp("quoted");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(
            &dir,
            MODELS_FILE,
            "models:\n  - name: m\n    provider: ${CONF_LOADER_QUOTED_SECRET}\n    upstream_model: u\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("unknown provider"), "{err}");
        assert!(
            !err.contains("loader-secret"),
            "the resolved secret leaked: {err}"
        );
        std::env::remove_var("CONF_LOADER_QUOTED_SECRET");
    }

    #[test]
    fn a_secret_reference_in_a_description_is_refused_without_echoing_it() {
        let secret = "conf-loader-desc-secret-abcdef";
        std::env::set_var("CONF_LOADER_DESC_SECRET", secret);
        let dir = tmp("desc");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(
            &dir,
            MODELS_FILE,
            "models:\n  - name: m\n    provider: p\n    upstream_model: u\n    description: ${CONF_LOADER_DESC_SECRET}\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("description must not contain"), "{err}");
        assert!(!err.contains(secret), "the resolved secret leaked: {err}");

        let dir = tmp("name");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(
            &dir,
            MODELS_FILE,
            "models:\n  - name: ${CONF_LOADER_DESC_SECRET}\n    provider: p\n    upstream_model: u\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("name must not contain"), "{err}");
        assert!(!err.contains(secret), "the resolved secret leaked: {err}");
        std::env::remove_var("CONF_LOADER_DESC_SECRET");
    }

    #[test]
    fn secret_refs_normalize_the_implicit_env_scheme() {
        let env = |name: &str| ("env".to_owned(), name.to_owned(), None);
        assert_eq!(secret_refs("${X}"), vec![env("X")]);
        assert_eq!(secret_refs("${env:X}"), vec![env("X")]);
        assert_eq!(
            secret_refs("a ${vault:p#f} b ${Y} ${ ${"),
            vec![
                ("vault".to_owned(), "p".to_owned(), Some("f".to_owned())),
                env("Y")
            ]
        );
        assert!(secret_refs("no refs, $ and {} only").is_empty());
    }

    #[test]
    fn non_env_secret_schemes_are_refused_outside_secret_positions() {
        let dir = tmp("non-env-pos");
        write(
            &dir,
            PROVIDERS_FILE,
            "providers:\n  - id: p\n    type: local\n    region: eu\n    base_url: http://example.com/${enc:v1.00000000.AAAA}\n",
        );
        write(&dir, MODELS_FILE, MODELS);
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(
            err.contains("secret reference with scheme 'enc' is not allowed in 'base_url'"),
            "{err}"
        );
    }

    #[test]
    fn expanded_verbatim_fields_refuse_secret_refs() {
        std::env::set_var("CONF_LOADER_VERBATIM_SECRET", "EUR");
        let dir = tmp("verbatim-currency");
        write(&dir, PROVIDERS_FILE, PROVIDERS);
        write(&dir, MODELS_FILE, MODELS);
        write(
            &dir,
            SETTINGS_FILE,
            "currency: ${CONF_LOADER_VERBATIM_SECRET}\n",
        );
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(err.contains("currency must not contain"), "{err}");

        let dir2 = tmp("verbatim-upstream");
        write(&dir2, PROVIDERS_FILE, PROVIDERS);
        write(
            &dir2,
            MODELS_FILE,
            "models:\n  - name: m\n    provider: p\n    upstream_model: ${CONF_LOADER_VERBATIM_SECRET}\n",
        );
        let err2 = load_config(dir2.to_str().expect("utf8")).unwrap_err();
        assert!(err2.contains("upstream_model must not contain"), "{err2}");
        std::env::remove_var("CONF_LOADER_VERBATIM_SECRET");
    }

    #[test]
    fn credential_pairs_accept_secret_manager_refs() {
        // docs/configuration.md: the Bedrock key pair both come from Vault.
        for (section, leaf) in [
            ("providers", "aws_access_key_id"),
            ("providers", "aws_secret_access_key"),
            ("providers", "azure_tenant_id"),
            ("providers", "azure_client_id"),
            ("settings", "access_key_id"),
            ("settings", "username"),
            ("settings", "client_id"),
        ] {
            assert!(
                is_secret_position(section, &[leaf.to_owned()]),
                "{section}.{leaf}"
            );
        }
        let dir = tmp("bedrock-vault-pair");
        write(
            &dir,
            PROVIDERS_FILE,
            "providers:\n  - id: p\n    type: cloud\n    region: eu\n    protocol: bedrock\n    \
             base_url: https://bedrock-runtime.eu-central-1.amazonaws.com\n    aws_region: eu-central-1\n    \
             aws_access_key_id: ${vault:secret/data/einfachllm/aws#access_key_id}\n    \
             aws_secret_access_key: ${vault:secret/data/einfachllm/aws#secret_access_key}\n",
        );
        write(&dir, MODELS_FILE, MODELS);
        // No Vault here, so resolution fails — but not on the position check.
        let err = load_config(dir.to_str().expect("utf8")).unwrap_err();
        assert!(!err.contains("is not allowed in"), "{err}");
    }

    #[test]
    fn bootstrap_secret_ref_cannot_be_resolved_by_config() {
        secrets::deny_bootstrap_ref("vault", "secret/data/einfachllm/bootstrap", Some("master"));
        let err = secrets::resolve(
            Some("vault"),
            "secret/data/einfachllm/bootstrap",
            Some("master"),
        )
        .unwrap_err();
        assert!(err.contains("gateway bootstrap credential"), "{err}");
    }

    #[test]
    fn a_fieldless_ref_cannot_read_a_bootstrap_secret_whole() {
        // `DATABASE_URL=${awssm:einfachllm/db#url}` (docs/secrets.md): the
        // field-less form returns the whole SecretString, url included.
        secrets::deny_bootstrap_ref("awssm", "review/einfachllm/db", Some("url"));
        let err = secrets::resolve(Some("awssm"), "review/einfachllm/db", None).unwrap_err();
        assert!(err.contains("gateway bootstrap credential"), "{err}");
        // A sibling field of the same secret stays referencable: the Vault
        // quickstart keeps the master key and a provider key side by side.
        secrets::deny_bootstrap_ref("vault", "review/gateway", Some("master_key"));
        let err =
            secrets::resolve(Some("vault"), "review/gateway", Some("mistral_api_key")).unwrap_err();
        assert!(!err.contains("gateway bootstrap credential"), "{err}");
    }
}
