//! Database-owned metadata. Each provider, model and alias has its own row;
//! other configuration sections are JSON objects. YAML is read only at bootstrap.
//! Version 0 is the editable draft; published versions are immutable snapshots.
use super::{layout, loader, schema::Config, yaml};
use crate::auth::Db;
use crate::dbx::{self, Tx, Val};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub type Document = Value;
#[derive(Clone, Debug)]
pub struct Stored {
    pub revision: i64,
    pub active_version: i64,
    pub draft: Document,
    pub active: Document,
}
#[derive(Debug)]
pub enum Error {
    Db(sqlx::Error),
    Invalid(String),
    Conflict,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(_) => write!(f, "metadata database unavailable"),
            Self::Invalid(message) => write!(f, "{message}"),
            Self::Conflict => write!(f, "metadata changed; reload and retry"),
        }
    }
}
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}
fn number(n: i64) -> Val {
    Val::OptI64(Some(n))
}

pub async fn read(db: &Db) -> Result<Option<Stored>, Error> {
    let mut tx = dbx::begin(db).await?;
    let stored = read_locked(&mut tx, "FOR SHARE").await?;
    tx.commit().await?;
    Ok(stored)
}

/// `read` inside a writer's transaction: the singleton row is locked for
/// update, so a `publish_in` later in the same transaction cannot lose a
/// race to a peer's publish.
pub async fn read_in(tx: &mut Tx) -> Result<Option<Stored>, Error> {
    read_locked(tx, "FOR UPDATE").await
}

async fn read_locked(tx: &mut Tx, lock: &str) -> Result<Option<Stored>, Error> {
    // Keep draft rows and their revision consistent, including on PostgreSQL's
    // READ COMMITTED isolation level. Writers take this same singleton lock.
    let sql = if tx.is_postgres() {
        format!("SELECT revision, active_version FROM metadata_state WHERE id = 1 {lock}")
    } else {
        "SELECT revision, active_version FROM metadata_state WHERE id = 1".to_owned()
    };
    let Some(row) = tx.fetch_optional(&sql, &[]).await? else {
        return Ok(None);
    };
    let revision = row
        .opt_i64("revision")
        .ok_or_else(|| Error::Invalid("missing metadata revision".into()))?;
    let active_version = row
        .opt_i64("active_version")
        .ok_or_else(|| Error::Invalid("missing metadata version".into()))?;
    let draft = read_document(tx, 0).await?;
    let active = read_document(tx, active_version).await?;
    Ok(Some(Stored {
        revision,
        active_version,
        draft,
        active,
    }))
}

async fn read_document(tx: &mut Tx, version: i64) -> Result<Document, Error> {
    let mut doc = json!({});
    for row in tx
        .fetch_all(
            "SELECT name, attributes FROM metadata_sections WHERE version = ? ORDER BY name",
            &[number(version)],
        )
        .await?
    {
        let name = row
            .opt_string("name")
            .ok_or_else(|| Error::Invalid("missing section name".into()))?;
        doc[&name] = serde_json::from_str(&row.opt_string("attributes").unwrap_or_default())
            .map_err(|_| Error::Invalid("invalid metadata section".into()))?;
    }
    for (table, section, key) in [
        ("providers", "providers", "id"),
        ("models", "models", "name"),
        ("model_aliases", "aliases", "name"),
    ] {
        let mut items = Vec::new();
        let columns = if table == "models" {
            "name, provider_id, attributes"
        } else if table == "providers" {
            "id, attributes"
        } else {
            "name, attributes"
        };
        for row in tx
            .fetch_all(
                &format!("SELECT {columns} FROM {table} WHERE version = ? ORDER BY position"),
                &[number(version)],
            )
            .await?
        {
            let mut item: Value =
                serde_json::from_str(&row.opt_string("attributes").unwrap_or_default())
                    .map_err(|_| Error::Invalid("invalid metadata record".into()))?;
            item[key] = json!(row
                .opt_string(key)
                .ok_or_else(|| Error::Invalid("missing metadata identifier".into()))?);
            if table == "models" {
                item["provider"] = json!(row
                    .opt_string("provider_id")
                    .ok_or_else(|| Error::Invalid("missing model provider".into()))?);
            }
            items.push(item);
        }
        doc["routing"][section] = Value::Array(items);
    }
    Ok(doc)
}

async fn write_document(tx: &mut Tx, version: i64, document: &Document) -> Result<(), Error> {
    // All mutations are inside the singleton CAS transaction. FK ordering
    // prevents orphan models, even for direct database writes.
    for table in ["models", "model_aliases", "providers", "metadata_sections"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE version = ?"),
            &[number(version)],
        )
        .await?;
    }
    for (table, section, key) in [
        ("providers", "providers", "id"),
        ("models", "models", "name"),
        ("model_aliases", "aliases", "name"),
    ] {
        if let Some(items) = document
            .pointer(&format!("/routing/{section}"))
            .and_then(Value::as_array)
        {
            for (position, item) in items.iter().enumerate() {
                let id = item
                    .get(key)
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::Invalid(format!("{section} needs {key}")))?;
                let mut attributes = item.clone();
                attributes
                    .as_object_mut()
                    .ok_or_else(|| Error::Invalid("metadata record must be an object".into()))?
                    .shift_remove(key);
                if table == "models" {
                    attributes
                        .as_object_mut()
                        .expect("record object")
                        .shift_remove("provider");
                }
                let mut params = vec![
                    number(version),
                    Val::str(id),
                    number(position as i64),
                    Val::str(attributes.to_string()),
                ];
                if table == "models" {
                    let provider = item["provider"]
                        .as_str()
                        .ok_or_else(|| Error::Invalid("model needs provider".into()))?;
                    params.push(Val::str(provider));
                    tx.execute("INSERT INTO models (version, name, position, attributes, provider_id) VALUES (?, ?, ?, ?, ?)", &params).await?;
                } else {
                    tx.execute(&format!("INSERT INTO {table} (version, {key}, position, attributes) VALUES (?, ?, ?, ?)"), &params).await?;
                }
            }
        }
    }
    let mut sections = document.clone();
    if let Some(routing) = sections.get_mut("routing").and_then(Value::as_object_mut) {
        for key in ["providers", "models", "aliases"] {
            routing.shift_remove(key);
        }
    }
    for (name, value) in sections
        .as_object()
        .ok_or_else(|| Error::Invalid("metadata must be an object".into()))?
    {
        tx.execute(
            "INSERT INTO metadata_sections (version, name, attributes) VALUES (?, ?, ?)",
            &[number(version), Val::str(name), Val::str(value.to_string())],
        )
        .await?;
    }
    Ok(())
}

pub async fn active_version(db: &Db) -> Result<i64, Error> {
    dbx::all_rows(db, "SELECT active_version FROM metadata_state WHERE id = 1")
        .await?
        .first()
        .and_then(|r| r.opt_i64("active_version"))
        .ok_or_else(|| Error::Invalid("metadata has not been initialized".into()))
}

/// Every provider record and section, over all published versions and, with
/// `draft`, the draft too, that names a `${...}` reference. Identical ones
/// appear once.
pub async fn credential_history(db: &Db, draft: bool) -> Result<Vec<Value>, sqlx::Error> {
    // The draft is stored as version 0.
    let from = number(if draft { 0 } else { 1 });
    Ok(dbx::all_rows_with(
        db,
        "SELECT attributes FROM providers WHERE attributes LIKE '%${%' AND version >= ? \
         UNION SELECT attributes FROM metadata_sections \
         WHERE attributes LIKE '%${%' AND version >= ?",
        &[from.clone(), from],
    )
    .await?
    .iter()
    .filter_map(|row| serde_json::from_str(&row.opt_string("attributes")?).ok())
    .collect())
}

/// Called in the same transaction as the one-time users/teams seed.
pub async fn initialize(tx: &mut Tx, document: &Document) -> Result<bool, Error> {
    check_document(document)?;
    check_shared_secrets(tx.is_postgres(), document)?;
    let inserted = tx.execute("INSERT INTO metadata_state (id, revision, active_version) VALUES (1, 1, 1) ON CONFLICT (id) DO NOTHING", &[]).await?;
    if inserted == 0 {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO metadata_versions (version) VALUES (0), (1)",
        &[],
    )
    .await?;
    write_document(tx, 0, document).await?;
    write_document(tx, 1, document).await?;
    Ok(true)
}

pub async fn save_draft(db: &Db, expected: i64, document: &Document) -> Result<(), Error> {
    check_document(document)?;
    check_shared_secrets(matches!(db, Db::Postgres(_)), document)?;
    let mut tx = dbx::begin(db).await?;
    let changed = tx
        .execute(
            "UPDATE metadata_state SET revision = revision + 1 WHERE id = 1 AND revision = ?",
            &[number(expected)],
        )
        .await?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    write_document(&mut tx, 0, document).await?;
    tx.commit().await?;
    Ok(())
}

/// What a publish did.
#[derive(Debug)]
pub struct Published {
    pub version: i64,
    /// The MCP servers whose stored sign-ins it removed.
    pub signed_out: Vec<String>,
}

/// The host part of a destination field: scheme and authority of a URL, the
/// whole text of anything else. Compared as written, so a spelling a URL parser
/// would read differently is a new destination, never a known one.
pub fn destination(text: &str) -> String {
    match text.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => text.to_owned(),
    }
}

/// The hosts that receive an MCP server's stored sign-ins: `base_url` the
/// access token, `token_url` the refresh token.
pub type SignInHosts = (String, String);

/// Every MCP server of a document that uses stored sign-ins, by id.
pub fn sign_in_hosts(document: &Document) -> BTreeMap<String, SignInHosts> {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(destination);
    document
        .pointer("/upstreams/mcp/servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|server| {
            server.pointer("/auth/flow").and_then(Value::as_str) == Some("authorization_code")
        })
        .filter_map(|server| {
            let id = server.get("id")?.as_str()?.to_owned();
            let hosts = (
                text(server.get("base_url")).unwrap_or_default(),
                text(server.pointer("/auth/token_url")).unwrap_or_default(),
            );
            Some((id, hosts))
        })
        .collect()
}

/// Delete the stored sign-ins of every MCP server that `next` does not reach
/// at the hosts `previous` did: a sign-in was given to one host, and is stored
/// under the server's id only. Returns the servers that had any.
async fn drop_moved_sign_ins(
    tx: &mut Tx,
    previous: &Document,
    next: &Document,
) -> Result<Vec<String>, Error> {
    let (previous, next) = (sign_in_hosts(previous), sign_in_hosts(next));
    let stored = tx
        .fetch_all(
            "SELECT server_id FROM mcp_oauth_tokens \
             UNION SELECT server_id FROM mcp_user_oauth_tokens ORDER BY server_id",
            &[],
        )
        .await?;
    let mut dropped = Vec::new();
    for row in stored {
        let id = row.string_("server_id");
        if next
            .get(&id)
            .is_some_and(|hosts| previous.get(&id) == Some(hosts))
        {
            continue;
        }
        for table in ["mcp_oauth_tokens", "mcp_user_oauth_tokens"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE server_id = ?"),
                &[Val::str(&id)],
            )
            .await?;
        }
        dropped.push(id);
    }
    Ok(dropped)
}

/// Whether `version` is the published one, holding off a publish until the
/// caller's transaction ends.
pub async fn is_active_in(tx: &mut Tx, version: i64) -> Result<bool, sqlx::Error> {
    let lock = if tx.is_postgres() { " FOR SHARE" } else { "" };
    let row = tx
        .fetch_optional(
            &format!("SELECT active_version FROM metadata_state WHERE id = 1{lock}"),
            &[],
        )
        .await?;
    Ok(row.and_then(|row| row.opt_i64("active_version")) == Some(version))
}

pub async fn publish(db: &Db, expected: &Stored, document: &Document) -> Result<Published, Error> {
    let mut tx = dbx::begin(db).await?;
    let published = publish_in(&mut tx, expected, document, None).await?;
    tx.commit().await?;
    Ok(published)
}

/// `publish` inside the caller's transaction, so a change that must land
/// together with database rows (an import and the references it writes into
/// the document) commits or rolls back as one. `draft` replaces the draft
/// slot afterwards — the caller's unpublished edits, rewritten the same way;
/// `None` leaves the draft equal to the published document.
pub async fn publish_in(
    tx: &mut Tx,
    expected: &Stored,
    document: &Document,
    draft: Option<&Document>,
) -> Result<Published, Error> {
    check_document(document)?;
    check_shared_secrets(tx.is_postgres(), document)?;
    if let Some(draft) = draft {
        check_document(draft)?;
        check_shared_secrets(tx.is_postgres(), draft)?;
    }
    let version = expected.active_version + 1;
    let changed = tx.execute("UPDATE metadata_state SET revision = revision + 1, active_version = ? WHERE id = 1 AND revision = ?", &[number(version), number(expected.revision)]).await?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    tx.execute(
        "INSERT INTO metadata_versions (version) VALUES (?)",
        &[number(version)],
    )
    .await?;
    write_document(tx, version, document).await?;
    write_document(tx, 0, draft.unwrap_or(document)).await?;
    let signed_out = drop_moved_sign_ins(tx, &expected.active, document).await?;
    crate::events::notify(tx, crate::events::CONFIG_RELOAD, None).await?;
    Ok(Published {
        version,
        signed_out,
    })
}

/// Validate a stored document and fold the database policies into it: the
/// document carries no limit policies, and every reference it makes to one
/// is checked against the policy records.
pub async fn load(db: &Db, document: Document) -> Result<Config, String> {
    let config = parse(document).await?;
    let policies = crate::policy::store::snapshot(db).await;
    with_policies(config, policies)
}

/// [`load`] plus the policy revision captured alongside the policy snapshot.
/// The revision is read *before* the snapshot: under Postgres READ COMMITTED
/// an activation committed between the two then leaves the recorded revision
/// behind the snapshot (a harmless extra poll), never ahead of it (which
/// would skip the activation for good).
pub async fn load_with_revision(db: &Db, document: Document) -> Result<(Config, i64), String> {
    let config = parse(document).await?;
    let mut tx = dbx::begin(db)
        .await
        .map_err(|err| format!("cannot load limit policies: {err}"))?;
    let revision = tx
        .fetch_optional("SELECT revision FROM policy_state WHERE id = 1", &[])
        .await;
    let snapshot = crate::policy::store::snapshot_in(&mut tx).await;
    let _ = tx.rollback().await;
    let policies = snapshot.map_err(|err| format!("cannot load limit policies: {err}"))?;
    let revision = match revision {
        Ok(Some(row)) => row.opt_i64("revision").unwrap_or(0),
        Ok(None) => 0,
        Err(err) => return Err(format!("cannot load limit policies: {err}")),
    };
    let config = with_policies(config, Ok(policies))?;
    Ok((config, revision))
}

/// [`load`] inside the caller's transaction, against the policy records it
/// has written so far.
pub async fn load_in(tx: &mut Tx, document: Document) -> Result<Config, String> {
    let config = parse(document).await?;
    let policies = crate::policy::store::snapshot_in(tx).await;
    with_policies(config, policies)
}

fn with_policies(
    mut config: Config,
    policies: Result<crate::policy::PolicySnapshot, crate::policy::store::PolicyError>,
) -> Result<Config, String> {
    let policies = policies.map_err(|err| format!("cannot load limit policies: {err}"))?;
    crate::policy::overlay(&mut config, &policies);
    crate::policy::check_references(&config)
        .map_err(|message| format!("invalid configuration: {message}"))?;
    Ok(config)
}

/// The document as it stands, without the database policies — what the
/// one-time policy import reads a pre-merge document with.
pub async fn parse(document: Document) -> Result<Config, String> {
    tokio::task::spawn_blocking(move || loader::load_document(&document))
        .await
        .map_err(|_| "metadata validation task failed".to_owned())?
}

/// The config sections the policy records replaced. A document still
/// carrying one is a pre-merge document the import has not rewritten yet.
pub const POLICY_SECTIONS: &[&str] = &[
    "/governance/limit_policies",
    "/governance/defaults",
    "/governance/model_rate_limits",
];

/// The only YAML-to-metadata adapter; used before the singleton exists.
/// Tenancy, including team files, is independently seeded into its DB tables.
pub fn read_bootstrap(path: &Path) -> Result<Document, String> {
    let single = path.join(loader::GATEWAY_FILE);
    let raw = if single.is_file() {
        yaml::parse(&std::fs::read_to_string(single).map_err(|e| e.to_string())?)?
    } else {
        let mut parts = Vec::new();
        for name in loader::SPLIT_FILES {
            match std::fs::read_to_string(path.join(name)) {
                Ok(content) => parts.push((
                    name.trim_end_matches(".yaml").to_owned(),
                    yaml::parse(&content)?,
                )),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if parts.is_empty() {
            return Err("no bootstrap configuration found".into());
        }
        layout::merge(&parts)?
    };
    let mut doc = loader::to_json(&raw);
    let map = doc
        .as_object_mut()
        .ok_or("bootstrap configuration must be a mapping")?;
    map.shift_remove("tenancy");
    // Limit policies seed the policy records (the import reads them off the
    // YAML config); the stored document never carries them — the per-model
    // ceilings included, which the `model_rate_limits` import moves.
    if let Some(governance) = map.get_mut("governance").and_then(Value::as_object_mut) {
        governance.shift_remove("limit_policies");
        governance.shift_remove("defaults");
        governance.shift_remove("model_rate_limits");
    }
    normalize(&mut doc)?;
    check_document(&doc).map_err(|e| e.to_string())?;
    Ok(doc)
}

pub fn normalize(document: &mut Document) -> Result<(), String> {
    if !document.is_object() {
        return Err("metadata must be an object".into());
    }
    if document.get("routing").is_none() {
        document["routing"] = json!({});
    }
    let routing = document["routing"]
        .as_object_mut()
        .ok_or("routing must be an object")?;
    for section in ["providers", "models", "aliases"] {
        routing.entry(section).or_insert_with(|| json!([]));
    }
    Ok(())
}

pub fn check_document(document: &Document) -> Result<(), Error> {
    if !document.is_object() {
        return Err(Error::Invalid("metadata must be an object".into()));
    }
    if document.get("tenancy").is_some() {
        return Err(Error::Invalid("users and teams are managed through the tenancy API; YAML seeds them only on first startup".into()));
    }
    if POLICY_SECTIONS
        .iter()
        .any(|pointer| document.pointer(pointer).is_some())
    {
        return Err(Error::Invalid("limit policies and their scope defaults and per-model rate ceilings are managed on the Policies page (/admin/api/policies); YAML seeds them only on first startup".into()));
    }
    // A webhook URL (Slack `/services/...`, Teams, ntfy) is itself the bearer
    // credential, not just its userinfo.
    if let Some(url) = document
        .pointer("/observability/alerts/webhook/url")
        .and_then(Value::as_str)
    {
        if !url.is_empty() && !is_reference(url) {
            return Err(Error::Invalid(
                "observability.alerts.webhook.url is a bearer credential; use an environment or secret-manager reference".into(),
            ));
        }
    }
    check_secrets(document, "", Keys::Fields)
}
/// Where a string sits, which decides how its key is read.
#[derive(Clone, Copy, PartialEq)]
enum Keys {
    /// Keys are schema field names.
    Fields,
    /// Keys are operator-chosen labels (a guardrail pattern named `token`),
    /// never field names; objects below a label are schema objects again.
    Labels,
    /// Keys are HTTP header names.
    Headers,
}
/// Maps whose keys the operator names.
const LABEL_MAPS: &[&str] = &[
    "patterns",
    "custom_roles",
    "parameter_override",
    "tool_prices",
    "model_rate_limits",
    "limit_policies",
    "guardrail_policies",
];
const SECRET_FIELDS: &[&str] = &[
    "api_key",
    "password",
    "client_secret",
    "secret_key",
    "secret_access_key",
    "token",
    "aws_secret_access_key",
    "aws_session_token",
    "azure_client_secret",
    "google_service_account_json",
];
/// A header carrying a credential: `Authorization`, `X-Api-Key`,
/// `Private-Token`, `X-Auth-Token`, `Cookie`, ... Matched on the name's
/// `-`/`_`-delimited components, so `X-Author` or `X-Monkey` stay plain.
fn credential_header(name: &str) -> bool {
    name.split(['-', '_']).any(|part| {
        matches!(
            part,
            "authorization"
                | "auth"
                | "token"
                | "key"
                | "apikey"
                | "secret"
                | "password"
                | "passwd"
                | "cookie"
                | "credential"
                | "credentials"
                | "signature"
        )
    })
}
fn check_secrets(value: &Value, field: &str, keys: Keys) -> Result<(), Error> {
    match value {
        Value::Object(entries) => {
            let inner = match keys {
                Keys::Fields if field == "headers" => Keys::Headers,
                Keys::Fields if LABEL_MAPS.contains(&field) => Keys::Labels,
                _ => Keys::Fields,
            };
            for (key, value) in entries {
                check_secrets(value, key, inner)?;
            }
        }
        Value::Array(items) => {
            for value in items {
                check_secrets(value, field, keys)?;
            }
        }
        Value::String(text) if !text.is_empty() => {
            let key = field.to_ascii_lowercase();
            let (sensitive, reference) = match keys {
                Keys::Fields => (SECRET_FIELDS.contains(&key.as_str()), text.as_str()),
                Keys::Labels => (false, text.as_str()),
                // A header value may carry its (non-secret) scheme:
                // `Bearer ${TOKEN}`, `Splunk ${HEC_TOKEN}`.
                Keys::Headers => (
                    credential_header(&key),
                    match text.split_once(' ') {
                        Some((scheme, rest))
                            if !scheme.is_empty()
                                && scheme
                                    .chars()
                                    .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)) =>
                        {
                            rest
                        }
                        _ => text,
                    },
                ),
            };
            if sensitive && !is_reference(reference) {
                return Err(Error::Invalid(format!(
                    "{field} must use an environment or secret-manager reference"
                )));
            }
            if keys == Keys::Fields
                && key.ends_with("url")
                && url_password(text).is_some_and(|p| !p.is_empty() && !is_reference(p))
            {
                return Err(Error::Invalid(format!(
                    "{field} contains credentials; use a secret reference"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}
/// The whole value is one `${...}` reference.
fn is_reference(text: &str) -> bool {
    text.strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|s| !s.is_empty() && !s.contains(['{', '}']))
}
/// The raw password of a `scheme://user:password@host/...` URL. Characters
/// inside `${...}` are never delimiters, so a reference holding `/`, `#` or
/// `@` (a secret-manager path) stays one password.
fn url_password(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once("://")?;
    let mut depth = 0usize;
    let (mut at, mut end) = (None, rest.len());
    let bytes = rest.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'{' if i > 0 && bytes[i - 1] == b'$' => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            b'@' if depth == 0 => at = Some(i),
            b'/' | b'?' | b'#' if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    let userinfo = &rest[..at.filter(|&a| a < end)?];
    let mut depth = 0usize;
    for (i, &b) in userinfo.as_bytes().iter().enumerate() {
        match b {
            b'{' if i > 0 && userinfo.as_bytes()[i - 1] == b'$' => depth += 1,
            b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => return Some(&userinfo[i + 1..]),
            _ => {}
        }
    }
    None
}
fn check_shared_secrets(postgres: bool, doc: &Document) -> Result<(), Error> {
    if postgres && doc.to_string().contains("${local:") {
        return Err(Error::Invalid("shared PostgreSQL metadata requires environment or secret-manager references; local secret files are not shared between replicas".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn document() -> Value {
        json!({"routing": {"providers": [{"id":"p","type":"local","region":"local","base_url":"http://localhost:1"}],
            "models": [{"name":"m","provider":"p","upstream_model":"m"}], "aliases":[]}, "runtime":{"currency":"EUR"}})
    }
    #[tokio::test]
    async fn a_publish_keeps_sign_ins_only_where_the_hosts_stay() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        let server = |id: &str, base_url: &str, token_url: &str| {
            json!({"id": id, "region": "eu", "base_url": base_url, "auth": {
                "flow": "authorization_code", "token_url": token_url,
                "authorization_url": "https://idp.example/authorize",
                "redirect_url": "https://gw.example/cb",
                "client_id": "c", "client_secret": ""}})
        };
        let with = |servers: Vec<Value>| {
            let mut doc = document();
            doc["upstreams"] = json!({"mcp": {"servers": servers}});
            doc
        };
        let (base, token) = ("https://mcp.example/mcp", "https://idp.example/token");
        let before = with(
            ["same", "path", "server", "issuer", "gone"]
                .map(|id| server(id, base, token))
                .into(),
        );
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(initialize(&mut tx, &before).await.unwrap());
        tx.commit().await.unwrap();
        for id in ["same", "path", "server", "issuer", "gone"] {
            for sql in [
                "INSERT INTO mcp_oauth_tokens (server_id, access_token, updated_at) \
                 VALUES (?, 't', '2026-01-01')",
                "INSERT INTO mcp_user_oauth_tokens (server_id, user_id, access_token, updated_at) \
                 VALUES (?, 'u', 't', '2026-01-01')",
            ] {
                sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
            }
        }
        let after = with(vec![
            server("same", base, token),
            server("path", "https://mcp.example/v2", token),
            server("server", "https://other.example/mcp", token),
            server("issuer", base, "https://other.example/token"),
        ]);
        let stored = read(&db).await.unwrap().unwrap();
        let published = publish(&db, &stored, &after).await.unwrap();
        assert_eq!(published.signed_out, ["gone", "issuer", "server"]);
        for table in ["mcp_oauth_tokens", "mcp_user_oauth_tokens"] {
            let left: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT server_id FROM {table} ORDER BY server_id"
            )))
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(left, ["path", "same"], "{table}");
        }
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(!is_active_in(&mut tx, stored.active_version).await.unwrap());
        assert!(is_active_in(&mut tx, published.version).await.unwrap());
        tx.rollback().await;
    }
    #[tokio::test]
    async fn metadata_rows_drafts_cas_and_foreign_keys() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        crate::schema::migrate(&db).await.unwrap();
        let doc = document();
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(initialize(&mut tx, &doc).await.unwrap());
        tx.commit().await.unwrap();
        let stored = read(&db).await.unwrap().unwrap();
        assert_eq!(stored.active, doc);
        assert_eq!(stored.draft, doc);
        let mut changed = doc.clone();
        changed["routing"]["models"][0]["upstream_model"] = json!("new-upstream");
        save_draft(&db, stored.revision, &changed).await.unwrap();
        assert!(matches!(
            save_draft(&db, stored.revision, &doc).await,
            Err(Error::Conflict)
        ));
        assert!(matches!(
            publish(&db, &stored, &doc).await,
            Err(Error::Conflict)
        ));
        let saved = read(&db).await.unwrap().unwrap();
        assert_eq!(saved.active, doc);
        assert_eq!(saved.draft, changed);
        assert_eq!(publish(&db, &saved, &changed).await.unwrap().version, 2);
        assert_eq!(read(&db).await.unwrap().unwrap().active, changed);
        let attributes: String =
            sqlx::query_scalar("SELECT attributes FROM models WHERE version = 2 AND name = 'm'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&attributes).unwrap()["upstream_model"],
            "new-upstream"
        );
        let section: String = sqlx::query_scalar(
            "SELECT attributes FROM metadata_sections WHERE version = 2 AND name = 'routing'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&section).unwrap(), json!({}));
        assert!(
            sqlx::query("DELETE FROM providers WHERE version = 2 AND id = 'p'")
                .execute(&pool)
                .await
                .is_err()
        );
        let mut tx = dbx::begin(&db).await.unwrap();
        assert!(!initialize(&mut tx, &doc).await.unwrap());
        tx.commit().await.unwrap();
        assert_eq!(read(&db).await.unwrap().unwrap().active, changed);
        let mut invalid = changed.clone();
        invalid["routing"]["models"][0]["provider"] = json!("missing");
        let current = read(&db).await.unwrap().unwrap();
        assert!(save_draft(&db, current.revision, &invalid).await.is_err());
        let unchanged = read(&db).await.unwrap().unwrap();
        assert_eq!(unchanged.revision, current.revision);
        assert_eq!(unchanged.draft, changed);
    }
    #[test]
    fn metadata_validation_keeps_secrets_unresolved_and_rejects_tenancy() {
        let mut doc = document();
        doc["tenancy"] = json!({"users":[]});
        assert!(check_document(&doc).is_err());
        doc.as_object_mut().unwrap().shift_remove("tenancy");
        for secret in ["literal-secret", "prefix-${ENV}", "${A}${B}"] {
            doc["routing"]["providers"][0]["api_key"] = json!(secret);
            let error = check_document(&doc).unwrap_err().to_string();
            assert!(!error.contains(secret));
        }
        doc["routing"]["providers"][0]["api_key"] = json!("${ENV}");
        check_document(&doc).unwrap();
        doc["routing"]["providers"][0]["api_key"] = json!("${local:abc}");
        assert!(check_shared_secrets(true, &doc).is_err());
    }
    #[test]
    fn a_document_carrying_limit_policies_is_refused() {
        // Policies are records now; the document only seeded them once. The
        // per-model ceilings moved with them.
        for doc in [
            json!({"governance": {"limit_policies": {"p": {"rpm": 1}}}}),
            json!({"governance": {"defaults": {"key": "p"}}}),
            json!({"governance": {"model_rate_limits": {"m": {"total": 1}}}}),
        ] {
            let err = check_document(&doc).unwrap_err();
            assert!(err.to_string().contains("Policies page"), "{err}");
        }
    }
    #[test]
    fn authorization_schemes_and_url_passwords_must_hold_one_reference() {
        let check = |field: &str, value: &str| check_document(&json!({ field: value }));
        let header = |name: &str, value: &str| {
            check_document(
                &json!({"observability": {"audit": {"http": {"url": "https://siem", "headers": { name: value }}}}}),
            )
        };
        for ok in [
            "${TOKEN}",
            "Bearer ${TOKEN}",
            "Splunk ${SPLUNK_HEC_TOKEN}",
            "Basic ${vault:kv/data/hec#auth}",
        ] {
            header("Authorization", ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "Bearer plain",
            "Splunk plain-${X}",
            "Bearer ${A} ${B}",
            "Bad:Scheme ${X}",
        ] {
            assert!(header("Authorization", bad).is_err(), "{bad}");
        }
        // Any credential-bearing header, not only Authorization.
        for name in ["Private-Token", "X-Auth-Token", "X-Api-Key", "Cookie"] {
            assert!(header(name, "XyZzY-literal").is_err(), "{name}");
            header(name, "${HEADER_SECRET}").unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        header("Content-Type", "application/json").unwrap();
        header("X-Author", "reports-service").unwrap();
        header("X-Monkey", "enabled").unwrap();
        assert!(header("Proxy-Authorization", "Basic plain").is_err());
        assert!(header("X-ApiKey", "plain").is_err());
        header("X-Splunk-Request-Channel", "0f6c1e1a").unwrap();
        // An operator-named label is not a field name.
        check_document(&json!({"governance": {"guardrail_policies": {"strict": {
            "patterns": {"token": "tok_[0-9]+", "password": "pw=\\S+"}}}}}))
        .unwrap();
        check_document(&json!({"guardrail_policies": {"token": {"api_key": "plain"}}}))
            .unwrap_err();
        for ok in [
            "postgres://user:${DB_PASSWORD}@db:5432/app",
            "postgres://user:${vault:db/creds#pass@word}@db/app",
            "postgres://user@db/app",
            "postgres://${DB_USER}@db/app?password_file=/run/x",
            "https://collector.example/path?user=a:b@c",
        ] {
            check("database_url", ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "postgres://user:plain@db/app",
            "postgres://user:plain-${SUFFIX}@db/app",
            "postgres://user:plain@${DB_HOST}/app",
            "postgres://${DB_USER}:plain@db/${DB_NAME}",
        ] {
            assert!(check("database_url", bad).is_err(), "{bad}");
        }
        let webhook = |url: &str| {
            check_document(&json!({"observability": {"alerts": {"webhook": {"url": url}}}}))
        };
        webhook("${ALERT_WEBHOOK_URL}").unwrap();
        let error = webhook("https://hooks.slack.com/services/T0/B0/XyZzY")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("XyZzY"), "{error}");
        assert!(webhook("https://hooks.example/${TOKEN}").is_err());
        for (section, path) in [
            ("s3_export", "/observability/s3_export/secret_access_key"),
            (
                "audit archive",
                "/observability/audit/archive/secret_access_key",
            ),
        ] {
            let mut doc = json!({});
            let (parent, field) = path.rsplit_once('/').unwrap();
            let mut node = &mut doc;
            for part in parent.split('/').skip(1) {
                node = &mut node[part];
            }
            node[field] = json!("XyZzY-literal");
            let error = check_document(&doc).unwrap_err().to_string();
            assert!(!error.contains("XyZzY"), "{section}: {error}");
            node = doc.pointer_mut(parent).unwrap();
            node[field] = json!("${S3_SECRET_ACCESS_KEY}");
            check_document(&doc).unwrap_or_else(|e| panic!("{section}: {e}"));
        }
    }
}
