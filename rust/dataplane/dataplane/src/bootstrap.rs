//! First-run bootstrap and the `serve` banner.
//!
//! `serve` is the one command that has to work on a machine with nothing on
//! it: it picks a per-user data directory, writes a seed config routed to
//! whatever local models answer, mints a master key, creates the database,
//! seeds the tenancy the config describes and mints one API key against it —
//! then prints what it did and starts the gateway. Every step is idempotent
//! and none of them rewrites what a user already has: an existing config is
//! never touched, an existing master key is read, a database with keys mints
//! nothing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use einfachllm_core::auth::Db;
use einfachllm_core::config::loader::{GATEWAY_FILE, SPLIT_FILES};
use einfachllm_core::config::schema::{SsoConfig, TenancyConfig};
use einfachllm_core::dbx::{self, Val};
use einfachllm_core::keys;

pub const HOME_ENV: &str = "EINFACHLLM_HOME";
pub const MASTER_KEY_FILE: &str = "master-key";
pub const DB_FILE: &str = "einfachllm.db";
pub const OLLAMA_URL: &str = "http://localhost:11434";
pub const PLACEHOLDER_MODEL: &str = "llama3.2";
pub const MISTRAL_KEY_ENV: &str = "MISTRAL_API_KEY";
pub const MISTRAL_MODEL: &str = "mistral-small-latest";
pub const LOOPBACK: &str = "127.0.0.1";
/// The IPv6 loopback, which a `::1`/`::`-bound listener dials itself on. The
/// trust set canonicalizes mapped IPv4 (`::ffff:127.0.0.1`), but `::1` is a
/// distinct address and must be listed on its own.
pub const LOOPBACK_V6: &str = "::1";
const FORWARDED_ALLOW_IPS_ENV: &str = "FORWARDED_ALLOW_IPS";

/// The tenancy-reconcile advisory lock: two pods seeding an empty database
/// serialize.
const RECONCILE_LOCK_KEY: i64 = 0x7265_6E63;

/// Per-user data directory: `$EINFACHLLM_HOME`, else the OS convention.
pub fn default_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return expand_user(&PathBuf::from(home));
    }
    if cfg!(target_os = "windows") {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_home().join("AppData").join("Roaming"));
        return base.join("einfachllm");
    }
    if cfg!(target_os = "macos") {
        return user_home()
            .join("Library")
            .join("Application Support")
            .join("einfachllm");
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| user_home().join(".local").join("share"));
    base.join("einfachllm")
}

fn user_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// `Path.expanduser()`: a leading `~` is the home directory.
pub fn expand_user(path: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => user_home().join(rest),
        Err(_) => path.to_path_buf(),
    }
}

/// Read the master key from `path`, generating it on first run. Returns
/// `(key, created)`. The file is the local stand-in for the Secret
/// Kubernetes mounts into `EINFACHLLM_MASTER_KEY`: mode 0600, and outside
/// the config directory, which is meant to be editable and shareable.
pub fn ensure_master_key(path: &Path) -> std::io::Result<(String, bool)> {
    if path.is_file() {
        let existing = std::fs::read_to_string(path)?.trim().to_owned();
        if !existing.is_empty() {
            // A key file an earlier run or an operator left world-readable is
            // tightened here: reading it is the only moment every command
            // that needs it passes through.
            tighten_private_file(path)?;
            return Ok((existing, false));
        }
    }
    let key = keys::token_urlsafe(32);
    // Created owner-only from the first byte, never 0644-then-chmod; an
    // existing (blank) file is tightened to the same mode.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    use std::io::Write;
    writeln!(file, "{key}")?;
    Ok((key, true))
}

/// The shortest master key this build starts with.
///
/// The key is the admin surface's whole authentication and the root of the
/// credential-encryption HKDF, so it has to be unguessable: a placeholder
/// (`secret`, `token`, `changeme`) makes every admin endpoint world-open to
/// whoever can reach the port. Thirty-two characters is the length
/// `keys::token_urlsafe(32)` produces, and what `docs/secrets.md` already
/// recommends; a shorter key is refused at startup rather than silently
/// accepted, because nothing later re-reads it.
pub const MIN_MASTER_KEY_CHARS: usize = 32;

/// Whether a master key is too weak to start with, and why.
///
/// Two rules, both cheap and deterministic: a minimum length, and a floor on
/// distinct characters (so `aaaa…` past the length is still refused). It
/// deliberately does not judge "real" entropy — a 32-character passphrase is
/// fine and not this code's to grade — only the placeholders and truncations
/// that are obviously not a secret.
pub fn weak_master_key(key: &str) -> Option<String> {
    key_weakness(
        "EINFACHLLM_MASTER_KEY",
        "a master key",
        "it authenticates the whole admin surface",
        key,
    )
}

/// The same rules for the separate encryption key.
pub fn weak_encryption_key(key: &str) -> Option<String> {
    key_weakness(
        einfachllm_core::server_keys::ENCRYPTION_KEY_ENV,
        "an encryption key",
        "it protects every stored credential and signs every session",
        key,
    )
}

fn key_weakness(name: &str, what: &str, why: &str, key: &str) -> Option<String> {
    let chars = key.chars().count();
    if chars < MIN_MASTER_KEY_CHARS {
        return Some(format!(
            "{name} is {chars} characters, but {what} must be at \
             least {MIN_MASTER_KEY_CHARS} ({why}). \
             Generate one with `head -c 32 /dev/urandom | base64`."
        ));
    }
    let distinct = key
        .chars()
        .collect::<std::collections::HashSet<char>>()
        .len();
    if distinct < 8 {
        return Some(format!(
            "{name} has only {distinct} distinct characters — that is not \
             a secret. Generate one with `head -c 32 /dev/urandom | base64`."
        ));
    }
    None
}

/// `create_dir_all`, but a directory this creates is the owner's alone.
///
/// The data directory holds the master key, the SQLite database (hashed
/// keys, the audit chain) and the config, whose provider blocks may carry
/// upstream API keys in the clear. The master key file is written 0600; the
/// rest inherit the process umask, so on a shared machine every local
/// account could read them. Only the directories this call creates are
/// tightened — one that already exists is the operator's, left as they
/// made it.
pub fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_private(parent)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        // A peer (or the operator) created it first: their mode stands.
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

/// The model names a local Ollama reports, or nothing when it does not
/// answer — silence, not an error, since not running Ollama is normal.
pub async fn detect_ollama_models(base_url: &str) -> Vec<String> {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(1))
        .build()
    {
        Ok(client) => client,
        Err(_) => return Vec::new(),
    };
    let Ok(response) = client
        .get(format!("{}/api/tags", base_url.trim_end_matches('/')))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(payload) = response.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    payload
        .get("models")
        .and_then(|m| m.as_array())
        .map(|models| {
            models
                .iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

// The seed document: the file is the user's
// from the moment it exists, so its comments are part of the product.

const HEADER_YAML: &str =
    "# einfachllm configuration — one document, sections grouped by the question
# each answers (docs/configuration.md is the full reference):
#
#   runtime        how the process runs
#   routing        where a request goes      (providers, models, aliases)
#   governance     who may spend how much
#   access         who gets in
#   observability  what is visible afterwards
#   upstreams      the non-LLM upstreams     (MCP, A2A)
#   tenancy        who exists                (seed for an empty DB only)
#
# Only what a local install needs is written below; every other key keeps its
# default. Unknown keys fail the load, so a typo is caught at startup rather
# than silently ignored. This file is yours from the moment it exists —
# `einfachllm serve` never rewrites it, so edits survive restarts and upgrades.

routing:
  # Upstream LLM providers. `region` says where a provider runs: local (your
  # own servers), eu, north_america, south_america, asia, oceania or africa.
  # A request reaches it only if its organization has that region open
  # (governance.open_regions, all regions open by default). Never write a literal API
  # key here — reference an environment variable as ${MY_API_KEY}
  # (docs/secrets.md).
  providers:
";

const OLLAMA_PROVIDER_YAML: &str = "    - id: ollama
      type: local
      region: local
      base_url: http://localhost:11434

  # A cloud provider is one more entry, for example:
  #
  #   - id: mistral
  #     type: cloud
  #     region: eu
  #     base_url: https://api.mistral.ai
  #     api_key: ${MISTRAL_API_KEY}
";

const MISTRAL_PROVIDER_YAML: &str = "    - id: mistral
      type: cloud
      region: eu
      base_url: https://api.mistral.ai
      api_key: ${MISTRAL_API_KEY}

  # Seeded from MISTRAL_API_KEY because no local model runtime answered when
  # this file was written. The key stays in the environment: the reference
  # above is resolved at startup, so nothing secret is stored here. Add
  # input_price / output_price to the model below to track spend — an unpriced
  # cloud model costs 0 and never counts toward a budget.
";

const MODELS_HEADER_YAML: &str = "
  # Public model names -> provider + upstream model. `aliases` (not shown) map
  # one intent name onto several targets with fallback. Prices are per 1M
  # tokens in `runtime.currency`; local models stay unpriced.
  models:
";

const OLLAMA_PLACEHOLDER_NOTE: &str = "
  # No local model answered when this file was written. Pull one
  # (`ollama pull llama3.2`) or replace the entry above with a model
  # you have — `ollama list` prints their names.
";

const ACCESS_YAML: &str = "
access:
  login:
    # The admin UI is served over plain http:// on localhost, where the browser
    # discards a cookie marked Secure — so the session cookie must not be. Set
    # this to true (the default) before serving the gateway over TLS.
    session_cookie_secure: false
";

const TENANCY_YAML: &str = "
tenancy:
  # One-time seed for an empty database. Organizations, teams and users live in
  # the database and are edited in the admin UI; this section is read only
  # while the database has no organization yet, and ignored on every later
  # start.
  organizations:
    - id: local
      name: Local
      # No `allowed_regions`: this organization follows the deployment's
      # governance.open_regions (all regions open unless narrowed).

  teams:
    - id: default
      org: local
      name: Default

  users:
    - id: me
      org: local
      type: service
      role: admin
      teams:
        - default
";

/// A model name as a YAML scalar this file can be read back with.
///
/// The names come from whatever Ollama reports, and they are written into a
/// config the very next step loads. Plain interpolation makes some of them
/// unreadable — `a: b` and `- z` end the mapping, `#x` and `[y]` parse as
/// something else, `*a` is an alias reference, and `no` is YAML 1.1's
/// `false` — so `serve` would write a config on first run and then fail on
/// it. Double-quoted, every name survives as itself.
pub fn yaml_scalar(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for ch in name.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// The document header through the end of its `routing` section, routing to
/// the detected local models, to an EU cloud provider when a key for one is
/// in the environment, or to the Ollama template.
fn render_routing(models: &[String]) -> String {
    if models.is_empty()
        && std::env::var(MISTRAL_KEY_ENV)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    {
        return format!(
            "{HEADER_YAML}{MISTRAL_PROVIDER_YAML}{MODELS_HEADER_YAML}    - name: {MISTRAL_MODEL}\n      provider: mistral\n      upstream_model: {MISTRAL_MODEL}\n"
        );
    }
    let placeholder = [PLACEHOLDER_MODEL.to_owned()];
    let names: &[String] = if models.is_empty() {
        &placeholder
    } else {
        models
    };
    let entries: String = names
        .iter()
        .map(|name| {
            let name = yaml_scalar(name);
            format!("    - name: {name}\n      provider: ollama\n      upstream_model: {name}\n")
        })
        .collect();
    let note = if models.is_empty() {
        OLLAMA_PLACEHOLDER_NOTE
    } else {
        ""
    };
    format!("{HEADER_YAML}{OLLAMA_PROVIDER_YAML}{MODELS_HEADER_YAML}{entries}{note}")
}

/// The seed config, as `serve` would write it.
pub fn seed_config(models: &[String]) -> String {
    format!("{}{ACCESS_YAML}{TENANCY_YAML}", render_routing(models))
}

/// The seed document `init` writes: the same frame as `seed_config`, with the
/// chosen provider, models, hidden admin pages and price currency.
pub fn render_seed(
    provider: &str,
    models: &str,
    hidden_pages: &[&str],
    currency: Option<&str>,
) -> String {
    let mut out = format!("{HEADER_YAML}{provider}{MODELS_HEADER_YAML}{models}{ACCESS_YAML}");
    if !hidden_pages.is_empty() {
        out.push_str(&format!(
            "  admin_ui:\n    # Pages left out of the navigation; change them under Settings.\n    \
             hidden_pages: [{}]\n",
            hidden_pages.join(", ")
        ));
    }
    if let Some(currency) = currency {
        out.push_str(&format!(
            "\nruntime:\n  # The currency of every price above.\n  currency: {currency}\n"
        ));
    }
    out.push_str(TENANCY_YAML);
    out
}

/// Where a local install keeps its config: `$EINFACHLLM_CONFIG_DIR`, else
/// below the data directory.
pub fn config_dir(data_dir: &Path) -> PathBuf {
    env_dir("EINFACHLLM_CONFIG_DIR").unwrap_or_else(|| data_dir.join("config"))
}

/// Where a local install keeps pasted provider keys: `$EINFACHLLM_SECRET_DIR`,
/// else below the data directory.
pub fn secrets_dir(data_dir: &Path) -> PathBuf {
    env_dir("EINFACHLLM_SECRET_DIR").unwrap_or_else(|| data_dir.join("secrets"))
}

fn env_dir(name: &str) -> Option<PathBuf> {
    einfachllm_core::config::loader::runtime_env_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Write the seed config when `config_dir` has no config yet; returns the
/// names of the files created. An existing config is never touched, and a
/// directory left from the superseded split format counts as existing —
/// seeding beside it would make the loader refuse to start.
pub fn ensure_config(config_dir: &Path, models: &[String]) -> std::io::Result<Vec<&'static str>> {
    create_dir_private(config_dir)?;
    let path = config_dir.join(GATEWAY_FILE);
    if path.exists()
        || SPLIT_FILES
            .iter()
            .any(|name| config_dir.join(name).is_file())
    {
        // The config carries provider API keys in the clear; a file seeded
        // before this check existed (or by an operator) is tightened, never
        // rewritten. `EINFACHLLM_CONFIG_DIR` may be the operator's own
        // directory (read-only mount, another owner), so a refused chmod is a
        // warning, not a reason to stop.
        tighten_private_file_or_warn(&path);
        for name in SPLIT_FILES {
            tighten_private_file_or_warn(&config_dir.join(name));
        }
        return Ok(Vec::new());
    }
    // The seed carries provider credentials in the clear; create it
    // owner-only from the first byte, never 0644-then-chmod.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    use std::io::Write;
    file.write_all(seed_config(models).as_bytes())?;
    Ok(vec![GATEWAY_FILE])
}

/// The `config_imports` marker for the one-time SSO mapping import.
const SSO_MAPPING_IMPORT: &str = "sso_group_mappings";

/// Copy a pre-migration deployment's `access.sso.group_mappings` into
/// `team_sso_groups` exactly once.
///
/// The YAML/DB config is now only the seed for these records: teams own their
/// mappings. The marker row is written even when nothing was copied, so a
/// restart never resurrects a mapping an admin deleted. Mappings naming a
/// team that does not exist are skipped and returned for a boot warning —
/// their config entry can no longer take effect, and the team page is the
/// place to fix them.
pub async fn import_sso_mappings(
    db: &Db,
    sso: Option<&SsoConfig>,
) -> Result<Vec<String>, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[Val::OptI64(Some(RECONCILE_LOCK_KEY))],
        )
        .await?;
    }
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(SSO_MAPPING_IMPORT)],
        )
        .await?
    {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    let mut skipped = Vec::new();
    for mapping in sso.map(|sso| sso.group_mappings.as_slice()).unwrap_or(&[]) {
        if !tx
            .exists(
                "SELECT id FROM teams WHERE id = ?",
                &[Val::str(&mapping.team)],
            )
            .await?
        {
            skipped.push(mapping.group.clone());
            continue;
        }
        tx.execute(
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES (?, ?, ?) \
             ON CONFLICT DO NOTHING",
            &[
                Val::str(&mapping.team),
                Val::str(&mapping.group),
                Val::opt_str(mapping.role.clone()),
            ],
        )
        .await?;
    }
    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(SSO_MAPPING_IMPORT)],
    )
    .await?;
    tx.commit().await?;
    Ok(skipped)
}

/// Tighten an existing data file to owner-only, where the platform has the
/// mode bits for it. Created files get their mode from the umask, and a data
/// directory seeded by an earlier run (or by an operator) may already hold a
/// database, config or key written 0644 — on a shared machine every local
/// account could then read the master key, the hashed keys and the audit
/// chain. A missing file is not an error: the caller is about to write it.
#[cfg(unix)]
pub fn tighten_private_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// [`tighten_private_file`] for the platforms without unix mode bits (the
/// file ACL is the OS's to set there).
#[cfg(not(unix))]
pub fn tighten_private_file(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// [`tighten_private_file`] for a file this command did not create and may
/// not own: an operator-supplied config directory or database can sit on a
/// read-only mount (EROFS) or belong to another account (EPERM). Failing to
/// tighten such a file is reported on stderr and the start goes on — the
/// operator chose its permissions, and refusing to serve would turn a
/// hardening step into an outage.
pub fn tighten_private_file_or_warn(path: &Path) {
    if let Err(err) = tighten_private_file(path) {
        eprintln!(
            "einfachllm: warning: cannot restrict {} to owner-only ({err}); \
             check its permissions",
            path.display()
        );
    }
}

/// The files a `sqlite://` database URL keeps on disk: the database and its
/// `-wal` / `-shm` siblings, which hold recently written rows. The query and
/// fragment (`?mode=rwc`) are connection options, not part of the path. Any
/// other scheme has no local file.
pub fn sqlite_files(database_url: &str) -> Vec<PathBuf> {
    let Some(rest) = database_url.strip_prefix("sqlite://") else {
        return Vec::new();
    };
    let path = rest.split(['?', '#']).next().unwrap_or(rest);
    if path.is_empty() || path == ":memory:" {
        return Vec::new();
    }
    ["", "-wal", "-shm"]
        .iter()
        .map(|suffix| PathBuf::from(format!("{path}{suffix}")))
        .collect()
}

/// The `config_imports` marker for the one-time reset of per-team roles that
/// resolve to no role.
const STALE_TEAM_ROLE_RESET: &str = "stale_team_roles";

/// What [`reset_stale_team_roles`] cleared on upgrade.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StaleTeamRolesReset {
    /// `(team_id, user_id, role)` cleared from `team_membership`.
    pub memberships: Vec<(String, String, String)>,
    /// `(team_id, group_name, role)` cleared from `team_sso_groups`.
    pub sso_groups: Vec<(String, String, String)>,
}

/// Reset every membership and SSO group mapping whose per-team role names no
/// role (neither a builtin nor a `custom_roles` entry) to `role = NULL`,
/// exactly once.
///
/// A per-team role now *replaces* the base role inside its team, and a name
/// that resolves to nothing replaces it with nothing. Before, such a row was
/// skipped and the base role applied, so upgraded deployments would silently
/// lose team rights (and a stale `team_sso_groups` row would write the unknown
/// role back into `team_membership` on the next SSO login or SCIM sync). This
/// hands those existing rows the default (the base role) once; the marker is
/// written even when nothing changed, so a custom role deleted later is not
/// undone on the next boot.
pub async fn reset_stale_team_roles(
    db: &Db,
    custom_roles: &einfachllm_core::rbac::CustomRoles,
) -> Result<StaleTeamRolesReset, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[Val::OptI64(Some(RECONCILE_LOCK_KEY))],
        )
        .await?;
    }
    if tx
        .exists(
            "SELECT name FROM config_imports WHERE name = ?",
            &[Val::str(STALE_TEAM_ROLE_RESET)],
        )
        .await?
    {
        tx.commit().await?;
        return Ok(StaleTeamRolesReset::default());
    }
    let rows = tx
        .fetch_all(
            "SELECT team_id, user_id, role FROM team_membership \
             WHERE role IS NOT NULL ORDER BY team_id, user_id",
            &[],
        )
        .await?;
    let mut reset = StaleTeamRolesReset::default();
    for row in rows {
        let role = row.string_("role");
        if einfachllm_core::rbac::grants_for_role(&role, custom_roles).is_some() {
            continue;
        }
        let (team_id, user_id) = (row.string_("team_id"), row.string_("user_id"));
        tx.execute(
            "UPDATE team_membership SET role = NULL WHERE team_id = ? AND user_id = ?",
            &[Val::str(&team_id), Val::str(&user_id)],
        )
        .await?;
        reset.memberships.push((team_id, user_id, role));
    }
    let sso_rows = tx
        .fetch_all(
            "SELECT team_id, group_name, role FROM team_sso_groups \
             WHERE role IS NOT NULL ORDER BY team_id, group_name",
            &[],
        )
        .await?;
    for row in sso_rows {
        let role = row.string_("role");
        if einfachllm_core::rbac::grants_for_role(&role, custom_roles).is_some() {
            continue;
        }
        let (team_id, group_name) = (row.string_("team_id"), row.string_("group_name"));
        tx.execute(
            "UPDATE team_sso_groups SET role = NULL WHERE team_id = ? AND group_name = ?",
            &[Val::str(&team_id), Val::str(&group_name)],
        )
        .await?;
        reset.sso_groups.push((team_id, group_name, role));
    }
    tx.execute(
        "INSERT INTO config_imports (name) VALUES (?) ON CONFLICT DO NOTHING",
        &[Val::str(STALE_TEAM_ROLE_RESET)],
    )
    .await?;
    tx.commit().await?;
    Ok(reset)
}

/// `seed_tenancy_if_empty`: reconcile the config's tenancy into a database
/// that has no organization yet; a database that has one keeps what it has.
/// Returns whether anything was seeded.
pub async fn seed_tenancy_if_empty(
    db: &Db,
    tenancy: Option<&TenancyConfig>,
) -> Result<bool, sqlx::Error> {
    let mut tx = dbx::begin(db).await?;
    let seeded = seed_tenancy_in_transaction(&mut tx, tenancy).await?;
    tx.commit().await?;
    Ok(seeded)
}

pub async fn seed_tenancy_in_transaction(
    tx: &mut dbx::Tx,
    tenancy: Option<&TenancyConfig>,
) -> Result<bool, sqlx::Error> {
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[Val::OptI64(Some(RECONCILE_LOCK_KEY))],
        )
        .await?;
    }
    let populated = tx
        .fetch_optional("SELECT id FROM organizations LIMIT 1", &[])
        .await?
        .is_some();
    let Some(tenancy) = tenancy.filter(|_| !populated) else {
        return Ok(false);
    };
    reconcile(tx, tenancy).await?;
    Ok(true)
}

/// Upsert organizations, teams and users, then replace
/// the reconciled users' memberships in one delete plus one insert.
async fn reconcile(tx: &mut dbx::Tx, tenancy: &TenancyConfig) -> Result<(), sqlx::Error> {
    for org in &tenancy.organizations {
        tx.execute(
            "INSERT INTO organizations (id, name, allow_non_eu, allowed_regions, budget_policy, \
             limit_policy, spend) VALUES (?, ?, ?, ?, ?, ?, 0.0) ON CONFLICT (id) DO UPDATE SET \
             name = excluded.name, allowed_regions = excluded.allowed_regions, \
             budget_policy = excluded.budget_policy, limit_policy = excluded.limit_policy",
            &[
                Val::str(&org.id),
                Val::str(&org.name),
                // Retired column, kept NOT NULL; `allowed_regions` is read.
                Val::Bool(false),
                Val::opt_str(
                    org.allowed_regions
                        .as_deref()
                        .and_then(|names| einfachllm_core::region::column_value(names).ok()),
                ),
                Val::opt_str(org.budget_policy.clone()),
                Val::opt_str(org.limit_policy.clone()),
            ],
        )
        .await?;
    }
    let json = tx.json_placeholder();
    for team in &tenancy.teams {
        let sql = format!(
            "INSERT INTO teams (id, org_id, name, spend, use_case, risk_class, \
             annex_iii, owner, contact, audit_content, allow_content_export_langfuse, \
             allowed_models, limit_policy, guardrail_policy, \
             member_limit_policy, budget_policy, member_budget_policy) \
             VALUES (?, ?, ?, 0.0, ?, ?, ?, ?, ?, ?, ?, {json}, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET org_id = excluded.org_id, name = excluded.name, \
             use_case = excluded.use_case, \
             risk_class = excluded.risk_class, annex_iii = excluded.annex_iii, \
             owner = excluded.owner, contact = excluded.contact, \
             audit_content = excluded.audit_content, \
             allow_content_export_langfuse = excluded.allow_content_export_langfuse, \
             allowed_models = excluded.allowed_models, \
             limit_policy = excluded.limit_policy, guardrail_policy = excluded.guardrail_policy, \
             member_limit_policy = excluded.member_limit_policy, \
             budget_policy = excluded.budget_policy, \
             member_budget_policy = excluded.member_budget_policy"
        );
        tx.execute(
            &sql,
            &[
                Val::str(&team.id),
                Val::str(&team.org),
                Val::str(&team.name),
                Val::opt_str(team.use_case.clone()),
                Val::opt_str(team.risk_class.clone()),
                Val::Bool(team.annex_iii),
                Val::opt_str(team.owner.clone()),
                Val::opt_str(team.contact.clone()),
                Val::Bool(team.audit_content),
                Val::Bool(team.allow_content_export_langfuse),
                Val::str(dbx::json_list(&team.allowed_models)),
                Val::opt_str(team.limit_policy.clone()),
                Val::opt_str(team.guardrail_policy.clone()),
                Val::opt_str(team.member_limit_policy.clone()),
                Val::opt_str(team.budget_policy.clone()),
                Val::opt_str(team.member_budget_policy.clone()),
            ],
        )
        .await?;
    }
    let mut memberships: Vec<(String, String, Option<String>)> = Vec::new();
    let revoked_ts = tx.ts_placeholder();
    let now = tx.ts_value(chrono::Utc::now());
    for user in &tenancy.users {
        tx.execute(
            &format!(
                "INSERT INTO users (id, org_id, type, role, email, source, disabled, external_id, session_revoked_at) \
                 VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, {revoked_ts}) ON CONFLICT (id) DO UPDATE SET \
                 org_id = excluded.org_id, type = excluded.type, role = excluded.role, \
                 email = excluded.email"
            ),
            &[
                Val::str(&user.id),
                Val::str(&user.org),
                Val::str(&user.type_),
                Val::str(&user.role),
                Val::opt_str(user.email.clone()),
                Val::Bool(false),
                now.clone(),
            ],
        )
        .await?;
        // `team_roles()`: keyed by team id, so a team named twice collapses
        // to one membership; a `None` role means the base role applies.
        let mut roles: BTreeMap<String, Option<String>> = BTreeMap::new();
        for team in &user.teams {
            let role = team.role().map(str::to_owned);
            let entry = roles.entry(team.id().to_owned()).or_insert(None);
            if role.is_some() {
                *entry = role;
            }
        }
        for (team_id, role) in roles {
            memberships.push((team_id, user.id.clone(), role));
        }
    }
    if !tenancy.users.is_empty() {
        let marks = vec!["?"; tenancy.users.len()].join(", ");
        let params: Vec<Val> = tenancy.users.iter().map(|u| Val::str(&u.id)).collect();
        tx.execute(
            &format!("DELETE FROM team_membership WHERE user_id IN ({marks})"),
            &params,
        )
        .await?;
    }
    for (team_id, user_id, role) in memberships {
        tx.execute(
            "INSERT INTO team_membership (team_id, user_id, role) VALUES (?, ?, ?)",
            &[Val::str(team_id), Val::str(user_id), Val::opt_str(role)],
        )
        .await?;
    }
    // Agent rows last: the owner is a user of the same file (the schema's
    // cross references), so every user exists by now.
    let json = tx.json_placeholder();
    for user in &tenancy.users {
        let Some(agent) = &user.agent else {
            continue;
        };
        let mut delegation_teams = agent.delegation_teams.clone();
        delegation_teams.sort();
        tx.execute(
            &format!(
                "INSERT INTO agents (user_id, owner_id, a2a_agent_id, description, \
                 delegation_teams, chain_only) VALUES (?, ?, ?, ?, {json}, ?) \
                 ON CONFLICT (user_id) DO UPDATE \
                 SET owner_id = excluded.owner_id, a2a_agent_id = excluded.a2a_agent_id, \
                 description = excluded.description, \
                 delegation_teams = excluded.delegation_teams, \
                 chain_only = excluded.chain_only"
            ),
            &[
                Val::str(&user.id),
                Val::str(&agent.owner),
                Val::opt_str(agent.a2a_agent.clone()),
                Val::opt_str(agent.description.clone()),
                Val::str(dbx::json_list(&delegation_teams)),
                Val::Bool(agent.chain_only),
            ],
        )
        .await?;
    }
    Ok(())
}

/// Seed tenancy, then mint one key — but only into a database with none.
///
/// A gateway whose first run ends at a master key is a gateway that cannot
/// answer a request yet: the master key administers, it never calls `/v1`.
/// "Already has one" is the same first-run test the setup wizard uses, which
/// is what keeps this safe when `DATABASE_URL` points at an existing
/// deployment. An empty database with no tenancy at all mints nothing
/// either — there would be no team to bind the key to.
pub async fn ensure_first_key(
    db: &Db,
    tenancy: Option<&TenancyConfig>,
) -> Result<Option<String>, sqlx::Error> {
    seed_tenancy_if_empty(db, tenancy).await?;
    let mut tx = dbx::begin(db).await?;
    // Under the seed's own lock: this is a check-then-insert, and the seed
    // above releases its lock at commit. Two `serve` processes booting
    // against one database would otherwise both find no key and both mint
    // one.
    if tx.is_postgres() {
        tx.execute(
            "SELECT pg_advisory_xact_lock(?)",
            &[Val::OptI64(Some(RECONCILE_LOCK_KEY))],
        )
        .await?;
    }
    if tx
        .fetch_optional("SELECT id FROM api_keys LIMIT 1", &[])
        .await?
        .is_some()
    {
        tx.rollback().await;
        return Ok(None);
    }
    let Some(member) = tx
        .fetch_optional(
            "SELECT user_id, team_id FROM team_membership ORDER BY user_id, team_id LIMIT 1",
            &[],
        )
        .await?
    else {
        tx.rollback().await;
        return Ok(None);
    };
    let (user_id, team_id) = (member.string_("user_id"), member.string_("team_id"));
    let secret = keys::generate_api_key();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let json = tx.json_placeholder();
    let ts = tx.ts_placeholder();
    let sql = format!(
        "INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, \
         allowed_models, allowed_mcp_servers, allowed_mcp_tools, allowed_a2a_agents, \
         spend, lineage_id, allow_non_eu, audit_content, \
         risk_class, use_case, ip_allowlist, expires_at, revoked, created_at, secret_holder) \
         VALUES (?, ?, ?, ?, ?, 'local', {json}, {json}, {json}, {json}, 0.0, NULL, \
         ?, ?, NULL, NULL, {json}, NULL, ?, {ts}, ?)"
    );
    let empty = dbx::json_list(&[]);
    tx.execute(
        &sql,
        &[
            Val::str(&id),
            Val::str(&team_id),
            Val::str(&user_id),
            Val::str(keys::hash_api_key(&secret)),
            Val::str(keys::key_prefix(&secret)),
            Val::str(&empty),
            Val::str(&empty),
            Val::str(&empty),
            Val::str(&empty),
            Val::Bool(false),
            Val::Bool(false),
            Val::str(&empty),
            Val::Bool(false),
            tx.ts_value(chrono::Utc::now()),
            // A local gateway's one person is this user, and reads the key.
            Val::str(&user_id),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(Some(secret))
}

/// `preferred` when it is free, else a port the OS picks: a local gateway
/// competing with whatever else uses 8000 would fail on the one command
/// that is supposed to just work.
pub fn pick_port(host: &str, preferred: u16) -> u16 {
    if preferred != 0 && std::net::TcpListener::bind((host, preferred)).is_ok() {
        return preferred;
    }
    // Port 0 always binds: the port is whatever the OS handed out, never 0.
    std::net::TcpListener::bind((host, 0))
        .and_then(|probe| probe.local_addr())
        .map(|addr| addr.port())
        .unwrap_or(preferred)
}

/// `(first model name, routes to Ollama)` — what the banner needs to say,
/// read from the loaded (database) metadata.
pub fn banner_facts(config: &einfachllm_core::config::schema::Config) -> (Option<String>, bool) {
    let uses_ollama = config
        .providers
        .providers
        .iter()
        .any(|p| p.type_ == "local" && p.base_url.trim_end_matches('/') == OLLAMA_URL);
    (
        config.models.models.first().map(|m| m.name.clone()),
        uses_ollama,
    )
}

/// The database URL as the banner prints it: a password — in the userinfo or
/// as a `password` query parameter — is masked, since stdout ends up in the
/// service journal and in `docker logs`.
pub fn display_database_url(database_url: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(database_url) else {
        return database_url.to_owned();
    };
    let mut masked = false;
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
        masked = true;
    }
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.iter().any(|(k, _)| k == "password") {
        parsed.query_pairs_mut().clear().extend_pairs(
            pairs
                .iter()
                .map(|(k, v)| (k.as_str(), if k == "password" { "***" } else { v.as_str() })),
        );
        masked = true;
    }
    if masked {
        parsed.to_string()
    } else {
        database_url.to_owned()
    }
}

/// The front plus whatever the operator trusts in front of it.
pub fn trusted_proxies() -> Vec<String> {
    let loopback = [LOOPBACK, LOOPBACK_V6];
    let mut out: Vec<String> = loopback.iter().map(|ip| (*ip).to_owned()).collect();
    if let Ok(raw) = std::env::var(FORWARDED_ALLOW_IPS_ENV) {
        // `*` is a wildcard only as the whole value (the trust set's rule),
        // so the loopback prepended here must not demote it to a literal
        // that trusts nobody. In a mixed list it stays the literal the trust
        // set reads it as: never a wildcard smuggled in beside real entries.
        if raw.trim() == "*" {
            return vec!["*".to_owned()];
        }
        for entry in raw.split(',').map(str::trim) {
            if !entry.is_empty() && !loopback.contains(&entry) {
                out.push(entry.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::config::schema::SsoGroupMapping;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "einfachllm-bootstrap-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_weak_master_key_is_refused_at_startup() {
        // Placeholders and truncations: the key authenticates the whole admin
        // surface, so a guessable one is a deployment left open.
        for weak in [
            "secret",
            "token",
            "",
            "changeme",
            "short-master-key",                     // 16 characters
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // long, but not a secret
            "abcabcabcabcabcabcabcabcabcabcabcabc",
        ] {
            assert!(weak_master_key(weak).is_some(), "{weak:?} must be refused");
        }
        // Real keys pass: 32+ characters with a normal spread.
        for strong in [
            "route-access-master-key-0123456789",
            "golden-master-not-a-real-deployment-key",
            "tenant-scope-master-key-0123456789",
            &"0123456789abcdefghijklmnopqrstuvwxyzABCDEF"[..32],
        ] {
            assert!(weak_master_key(strong).is_none(), "{strong:?} must start");
        }
    }

    #[test]
    fn the_banner_masks_a_database_password() {
        assert_eq!(
            display_database_url("postgres://einfachllm:s3cret@db:5432/einfachllm"),
            "postgres://einfachllm:***@db:5432/einfachllm"
        );
        assert_eq!(
            display_database_url("postgresql://u:p%40ss@db/x?sslmode=require"),
            "postgresql://u:***@db/x?sslmode=require"
        );
        assert_eq!(
            display_database_url("postgres://u@db/x"),
            "postgres://u@db/x"
        );
        assert_eq!(
            display_database_url("postgresql://db.example/app?user=svc&password=s3cret"),
            "postgresql://db.example/app?user=svc&password=***"
        );
        assert_eq!(
            display_database_url("sqlite:///home/me/einfachllm.db"),
            "sqlite:///home/me/einfachllm.db"
        );
    }

    #[test]
    fn the_seeded_config_is_valid_and_routes_to_ollama() {
        let dir = scratch("seed");
        assert_eq!(ensure_config(&dir, &[]).unwrap(), vec![GATEWAY_FILE]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join(GATEWAY_FILE))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let config = einfachllm_core::config::loader::load_config(&dir.to_string_lossy())
            .expect("the seed loads through the same validator as any config");
        let providers: Vec<&str> = config
            .providers
            .providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(providers, vec!["ollama"]);
        let models: Vec<&str> = config
            .models
            .models
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(models, vec![PLACEHOLDER_MODEL]);
        let tenancy = config.tenancy.expect("the seed carries a tenancy");
        let orgs: Vec<&str> = tenancy
            .organizations
            .iter()
            .map(|o| o.id.as_str())
            .collect();
        assert_eq!(orgs, vec!["local"]);
        // Second run: nothing created, nothing rewritten.
        std::fs::write(
            dir.join(GATEWAY_FILE),
            "routing:\n  providers: []\n  models: []\n",
        )
        .unwrap();
        assert!(ensure_config(&dir, &[]).unwrap().is_empty());
        assert_eq!(
            std::fs::read_to_string(dir.join(GATEWAY_FILE)).unwrap(),
            "routing:\n  providers: []\n  models: []\n"
        );
    }

    #[test]
    fn detected_models_and_a_split_directory_shape_the_seed() {
        let dir = scratch("models");
        let models = ["llama3.2:3b".to_owned(), "qwen3:8b".to_owned()];
        ensure_config(&dir, &models).unwrap();
        let config = einfachllm_core::config::loader::load_config(&dir.to_string_lossy()).unwrap();
        let names: Vec<&str> = config
            .models
            .models
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, vec!["llama3.2:3b", "qwen3:8b"]);
        assert!(config.models.models.iter().all(|m| m.provider == "ollama"));
        assert!(!seed_config(&models).contains("No local model answered"));
        assert!(seed_config(&[]).contains("No local model answered"));

        let split = scratch("split");
        std::fs::write(split.join("providers.yaml"), "providers: []\n").unwrap();
        assert!(ensure_config(&split, &[]).unwrap().is_empty());
        assert!(
            !split.join(GATEWAY_FILE).exists(),
            "never seeded beside a split config"
        );
    }

    /// The names come from Ollama, and the file is loaded a step later by
    /// the same command that wrote it: a name YAML reads as anything but
    /// itself would make `serve` fail on its own seed.
    #[test]
    fn a_detected_model_name_survives_the_seed_whatever_it_is() {
        for name in [
            "a: b",
            "#x",
            "[y]",
            "- z",
            "\"q\"",
            "*a",
            "no",
            "llama3.2:3b",
        ] {
            let dir = scratch("hostile");
            std::fs::write(dir.join(GATEWAY_FILE), seed_config(&[name.to_owned()])).unwrap();
            let config = einfachllm_core::config::loader::load_config(&dir.to_string_lossy())
                .unwrap_or_else(|err| panic!("{name:?} did not load: {err}"));
            let names: Vec<&str> = config
                .models
                .models
                .iter()
                .map(|m| m.name.as_str())
                .collect();
            assert_eq!(names, vec![name], "{name:?} did not survive");
            assert_eq!(config.models.models[0].upstream_model, name);
        }
    }

    #[test]
    fn the_master_key_is_generated_once_and_owner_only() {
        let path = scratch("key").join(MASTER_KEY_FILE);
        let (key, created) = ensure_master_key(&path).unwrap();
        assert!(created);
        assert!(key.len() >= 32);
        assert_eq!(ensure_master_key(&path).unwrap(), (key.clone(), false));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // A blank file is regenerated rather than read as an empty key, and
        // a loose mode it was left with is tightened.
        std::fs::write(&path, "  \n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let (fresh, created) = ensure_master_key(&path).unwrap();
        assert!(created);
        assert!(!fresh.trim().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    /// A data dir an earlier run (or an operator) seeded may hold files the
    /// umask made 0644: the database, the config with provider keys, the
    /// master key. Every command that passes them tightens them to 0600.
    #[test]
    fn a_seeded_data_file_is_tightened_to_owner_only() {
        let dir = scratch("tighten");
        let db = dir.join(DB_FILE);
        let config = dir.join("config");
        let key = dir.join(MASTER_KEY_FILE);
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(&db, b"db").unwrap();
        std::fs::write(config.join(GATEWAY_FILE), "runtime: {}\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&db, &key, &config.join(GATEWAY_FILE)] {
                std::fs::write(path, b"x").unwrap();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        // ensure_master_key reads the existing key, `ensure_config` keeps the
        // existing config: both still tighten.
        std::fs::write(&key, "existing-key\n").unwrap();
        let (value, created) = ensure_master_key(&key).unwrap();
        assert_eq!(value, "existing-key");
        assert!(!created);
        assert!(ensure_config(&config, &[]).unwrap().is_empty());
        tighten_private_file(&db).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&db, &key, &config.join(GATEWAY_FILE)] {
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{} not tightened",
                    path.display()
                );
            }
        }
        // A missing file is not an error.
        tighten_private_file(&dir.join("absent")).unwrap();
    }

    /// The database URL's options are not part of the path, and the WAL/SHM
    /// siblings (recent rows) are tightened with the database.
    #[test]
    fn sqlite_files_strip_options_and_include_wal_and_shm() {
        assert_eq!(
            sqlite_files("sqlite:///srv/e.db?mode=rwc"),
            vec![
                PathBuf::from("/srv/e.db"),
                PathBuf::from("/srv/e.db-wal"),
                PathBuf::from("/srv/e.db-shm"),
            ]
        );
        assert_eq!(sqlite_files("sqlite://./e.db")[0], PathBuf::from("./e.db"));
        assert!(sqlite_files("postgres://u:p@h/db").is_empty());
        assert!(sqlite_files("sqlite://:memory:").is_empty());
    }

    /// A config file the process cannot chmod (read-only mount, other owner)
    /// does not stop `ensure_config`: it is the operator's, and only warned
    /// about.
    #[cfg(unix)]
    #[test]
    fn an_unchmoddable_config_does_not_stop_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("tighten-readonly");
        std::fs::create_dir_all(&dir).unwrap();
        // A path whose metadata fails with something other than NotFound:
        // a component that is a file, not a directory (ENOTDIR). Runs as
        // root in CI-like containers too, where a 0444 file would still chmod.
        let not_a_dir = dir.join("file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        std::fs::set_permissions(&not_a_dir, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(tighten_private_file(&not_a_dir.join(GATEWAY_FILE)).is_err());
        tighten_private_file_or_warn(&not_a_dir.join(GATEWAY_FILE));
    }

    #[test]
    fn trusted_proxies_are_loopback_plus_the_operators() {
        std::env::set_var("FORWARDED_ALLOW_IPS", "10.0.0.1, 127.0.0.1,10.0.0.2");
        assert_eq!(
            trusted_proxies(),
            vec!["127.0.0.1", "::1", "10.0.0.1", "10.0.0.2"]
        );
        // The IPv6 loopback the operator names is not duplicated either.
        std::env::set_var("FORWARDED_ALLOW_IPS", "10.0.0.1, ::1");
        assert_eq!(trusted_proxies(), vec!["127.0.0.1", "::1", "10.0.0.1"]);
        std::env::set_var("FORWARDED_ALLOW_IPS", " * ");
        assert_eq!(trusted_proxies(), vec!["*"]);
        // Beside real entries the star is a literal the trust set never
        // matches, exactly as `TrustedHosts` reads it.
        std::env::set_var("FORWARDED_ALLOW_IPS", "10.0.0.1, *");
        assert_eq!(trusted_proxies(), vec!["127.0.0.1", "::1", "10.0.0.1", "*"]);
        std::env::remove_var("FORWARDED_ALLOW_IPS");
        assert_eq!(trusted_proxies(), vec!["127.0.0.1", "::1"]);
        // Both loopback families are in the set the gateway actually builds.
        let trusted = einfachllm_core::clientip::TrustedHosts::new(&trusted_proxies());
        assert!(trusted.contains("127.0.0.1"));
        assert!(trusted.contains("::1"));
        assert!(trusted.contains("::ffff:127.0.0.1"));
    }

    #[test]
    fn a_zero_port_preference_yields_a_real_port() {
        assert_ne!(pick_port(LOOPBACK, 0), 0);
        let taken = std::net::TcpListener::bind((LOOPBACK, 0)).unwrap();
        let busy = taken.local_addr().unwrap().port();
        assert_ne!(
            pick_port(LOOPBACK, busy),
            busy,
            "a taken port is not returned"
        );
    }

    #[test]
    fn the_data_dir_prefers_the_home_env() {
        std::env::set_var(HOME_ENV, "/srv/einfachllm");
        assert_eq!(default_data_dir(), PathBuf::from("/srv/einfachllm"));
        std::env::remove_var(HOME_ENV);
        assert!(default_data_dir().ends_with("einfachllm"));
    }

    #[tokio::test]
    async fn an_empty_database_is_seeded_and_mints_one_key_only_once() {
        let db = Db::Sqlite(sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        let dir = scratch("tenancy");
        ensure_config(&dir, &[]).unwrap();
        let config = einfachllm_core::config::loader::load_config(&dir.to_string_lossy()).unwrap();
        let secret = ensure_first_key(&db, config.tenancy.as_ref())
            .await
            .unwrap()
            .expect("a first key");
        assert!(secret.starts_with("ein_"));
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let (team, user, name): (String, String, String) =
            sqlx::query_as("SELECT team_id, user_id, name FROM api_keys")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(
            (team.as_str(), user.as_str(), name.as_str()),
            ("default", "me", "local")
        );
        let hashed: String = sqlx::query_scalar("SELECT hashed_key FROM api_keys")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(hashed, keys::hash_api_key(&secret));
        // Second run: the database has a key, so nothing is minted; the
        // tenancy is not re-seeded either.
        assert_eq!(
            ensure_first_key(&db, config.tenancy.as_ref())
                .await
                .unwrap(),
            None
        );
        let orgs: i64 = sqlx::query_scalar("SELECT count(*) FROM organizations")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(orgs, 1);
    }

    fn sso_config(mappings: Vec<SsoGroupMapping>) -> SsoConfig {
        SsoConfig {
            issuer: "https://idp.test".to_owned(),
            client_id: "gateway".to_owned(),
            client_secret: None,
            redirect_url: None,
            scopes: vec!["openid".to_owned()],
            username_claim: "upn".to_owned(),
            groups_claim: "groups".to_owned(),
            email_claim: "email".to_owned(),
            default_role: "member".to_owned(),
            require_email_verified: true,
            group_mappings: mappings,
        }
    }

    /// An agent declared in the tenancy seed is created with its row: owner,
    /// A2A link, description and delegation teams.
    #[tokio::test]
    async fn the_seed_creates_a_declared_agent() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        // The agent comes before its owner in the file.
        let tenancy = einfachllm_core::config::schema::validate_tenancy(
            &einfachllm_core::config::yaml::parse(
                "organizations:\n  - {id: o, name: O}\nteams:\n  - {id: t, org: o, name: T}\n\
                 users:\n  - id: bot\n    org: o\n    type: service\n    teams: [t]\n    agent:\n      \
                 owner: alice\n      a2a_agent: support\n      description: Bot\n      \
                 delegation_teams: [t]\n      chain_only: true\n  \
                 - {id: alice, org: o, type: human, email: a@example.com}\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(seed_tenancy_if_empty(&db, Some(&tenancy)).await.unwrap());
        let row: (String, String, Option<String>, Option<String>, String) = sqlx::query_as(
            "SELECT user_id, owner_id, a2a_agent_id, description, \
             CAST(delegation_teams AS TEXT) FROM agents",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "bot".to_owned(),
                "alice".to_owned(),
                Some("support".to_owned()),
                Some("Bot".to_owned()),
                "[\"t\"]".to_owned()
            )
        );
        let chain_only: bool = sqlx::query_scalar("SELECT chain_only FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(chain_only);
        let agents: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(agents, 1);
    }

    /// The config copy is imported once; the marker is what stops a restart
    /// from resurrecting a mapping an admin deleted afterwards.
    #[tokio::test]
    async fn sso_mappings_import_once_and_never_resurrect() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0.0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO teams (id, org_id, name, spend) VALUES ('t', 'o', 'T', 0.0)")
            .execute(&pool)
            .await
            .unwrap();

        let sso = sso_config(vec![
            SsoGroupMapping {
                group: "staff".to_owned(),
                team: "t".to_owned(),
                role: Some("team_admin".to_owned()),
            },
            SsoGroupMapping {
                group: "lost".to_owned(),
                team: "missing".to_owned(),
                role: None,
            },
        ]);
        // The unknown team is reported, not silently dropped.
        assert_eq!(
            import_sso_mappings(&db, Some(&sso)).await.unwrap(),
            vec!["lost".to_owned()]
        );
        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT team_id, group_name, role FROM team_sso_groups ORDER BY group_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![(
                "t".to_owned(),
                "staff".to_owned(),
                Some("team_admin".to_owned())
            )]
        );

        // An admin removes the mapping. A restart (another import) must not
        // bring it back: the marker was written with the first import.
        sqlx::query("DELETE FROM team_sso_groups")
            .execute(&pool)
            .await
            .unwrap();
        assert!(import_sso_mappings(&db, Some(&sso))
            .await
            .unwrap()
            .is_empty());
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM team_sso_groups")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn stale_team_roles_fall_back_to_the_base_role_once() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let db = Db::Sqlite(pool.clone());
        einfachllm_core::schema::migrate(&db).await.unwrap();
        for sql in [
            "INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('o', 'O', 0, 0.0)",
            "INSERT INTO teams (id, org_id, name, spend) VALUES ('t', 'o', 'T', 0.0)",
            "INSERT INTO users (id, org_id, type, role) VALUES ('gone', 'o', 'human', 'team_admin')",
            "INSERT INTO users (id, org_id, type, role) VALUES ('kept', 'o', 'human', 'team_admin')",
            "INSERT INTO users (id, org_id, type, role) VALUES ('custom', 'o', 'human', 'team_admin')",
            "INSERT INTO users (id, org_id, type, role) VALUES ('plain', 'o', 'human', 'team_admin')",
            "INSERT INTO team_membership (team_id, user_id, role) VALUES ('t', 'gone', 'lead')",
            "INSERT INTO team_membership (team_id, user_id, role) VALUES ('t', 'kept', 'member')",
            "INSERT INTO team_membership (team_id, user_id, role) VALUES ('t', 'custom', 'viewer')",
            "INSERT INTO team_membership (team_id, user_id, role) VALUES ('t', 'plain', NULL)",
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES ('t', 'grp-gone', 'lead')",
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES ('t', 'grp-kept', 'member')",
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES ('t', 'grp-custom', 'viewer')",
            "INSERT INTO team_sso_groups (team_id, group_name, role) VALUES ('t', 'grp-plain', NULL)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let custom_roles = vec![(
            "viewer".to_owned(),
            vec![("costs:read".to_owned(), "team".to_owned())],
        )];
        // Only the roles that resolve to nothing are reset and reported.
        assert_eq!(
            reset_stale_team_roles(&db, &custom_roles).await.unwrap(),
            StaleTeamRolesReset {
                memberships: vec![("t".to_owned(), "gone".to_owned(), "lead".to_owned())],
                sso_groups: vec![("t".to_owned(), "grp-gone".to_owned(), "lead".to_owned())],
            }
        );
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT user_id, role FROM team_membership ORDER BY user_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            rows,
            vec![
                ("custom".to_owned(), Some("viewer".to_owned())),
                ("gone".to_owned(), None),
                ("kept".to_owned(), Some("member".to_owned())),
                ("plain".to_owned(), None),
            ]
        );
        let sso_rows: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT group_name, role FROM team_sso_groups ORDER BY group_name")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            sso_rows,
            vec![
                ("grp-custom".to_owned(), Some("viewer".to_owned())),
                ("grp-gone".to_owned(), None),
                ("grp-kept".to_owned(), Some("member".to_owned())),
                ("grp-plain".to_owned(), None),
            ]
        );
        // Once only: a custom role deleted after the upgrade keeps replacing
        // the base role (with nothing) instead of handing it back.
        assert_eq!(
            reset_stale_team_roles(&db, &Vec::new()).await.unwrap(),
            StaleTeamRolesReset::default()
        );
        let viewer: Option<String> =
            sqlx::query_scalar("SELECT role FROM team_membership WHERE user_id = 'custom'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(viewer.as_deref(), Some("viewer"));
        let sso_viewer: Option<String> =
            sqlx::query_scalar("SELECT role FROM team_sso_groups WHERE group_name = 'grp-custom'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(sso_viewer.as_deref(), Some("viewer"));
    }
}
