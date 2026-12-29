//! `einfachllm admin …`: manage a running gateway over HTTP.
//!
//! The gateway is at `EINFACHLLM_BASE_URL` (default `http://localhost:8000`)
//! and authorizes with `EINFACHLLM_MASTER_KEY`, or with a scoped
//! `EINFACHLLM_OPERATOR_TOKEN` on the audit reads that accept one. Every
//! failure is one `error: …` line on stderr and exit code 1.
//!
//! Four commands never dial the gateway: `models`, `config-show` and
//! `config-merge` read the config directory raw — deliberately without
//! secret interpolation, so no resolved secret is ever printed — and
//! `config-validate` runs the real loader. `tenancy-sync` validates its
//! desired-state file before the first request, so a bad file makes zero
//! calls.
//!
//! The commands take their transport as a trait so the tests drive them
//! against a recorder.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use einfachllm_core::config::layout;
use einfachllm_core::config::loader::{self, GATEWAY_FILE};
use einfachllm_core::config::schema::{self, Organization, Team, User, UserAgent};
use einfachllm_core::config::yaml::{self, Value as Yaml};
use einfachllm_core::textfmt::{json_indent, quote};
use serde_json::{json, Map, Value};

const REDACTED: &str = "***redacted***";

#[derive(Args)]
pub struct AdminArgs {
    #[command(subcommand)]
    pub command: AdminCommand,
}

#[derive(Subcommand)]
pub enum AdminCommand {
    /// gateway health
    Health,
    /// inspect models and aliases in a cold-start seed directory
    Models {
        /// config directory (default: config)
        #[arg(long, default_value = "config")]
        dir: String,
    },
    /// inspect cold-start seed files with secrets redacted
    ConfigShow {
        /// config directory (default: config)
        #[arg(long, default_value = "config")]
        dir: String,
    },
    /// validate cold-start YAML without starting the gateway
    ConfigValidate {
        /// config directory (default: config)
        #[arg(long, default_value = "config")]
        dir: String,
    },
    /// merge a split config directory into one einfachllm.yaml
    ConfigMerge {
        /// config directory (default: config)
        #[arg(long, default_value = "config")]
        dir: String,
        /// print instead of writing the file
        #[arg(long)]
        stdout: bool,
        /// overwrite an existing einfachllm.yaml
        #[arg(long)]
        force: bool,
    },
    /// validate and activate the shared database draft
    Reload,
    /// export active metadata as JSON (no users, issued keys or resolved secrets)
    ConfigExport {
        /// export the saved draft instead of the active configuration
        #[arg(long)]
        draft: bool,
        /// export a first-start seed that also restores orgs, teams, SSO group
        /// mappings and limit policies on an empty database (not a backup)
        #[arg(long)]
        seed: bool,
    },
    /// reconcile live orgs/teams/users with a desired-state file
    TenancySync {
        /// desired-state YAML, same shape as tenancy.yaml
        #[arg(long, conflicts_with = "dir")]
        file: Option<String>,
        /// config dir: tenancy.yaml plus the optional teams/<id>.yaml files
        #[arg(long, conflicts_with = "file")]
        dir: Option<String>,
    },
    /// list the generated database metadata views, or print one
    ConfigGet {
        /// file name; omitted = list
        name: Option<String>,
    },
    /// replace the database draft from a metadata.json view
    ConfigSet {
        /// file name
        name: String,
        /// read new content from this path
        #[arg(long)]
        file: Option<String>,
        /// read new content from stdin
        #[arg(long)]
        stdin: bool,
    },
    /// edit a config file in $EDITOR
    ConfigEdit {
        /// file name
        name: String,
    },
    /// mint an API key
    Mint {
        #[arg(long)]
        team: String,
        #[arg(long)]
        user: String,
        #[arg(long)]
        name: String,
        /// retired: a key carries no money budget (refused with the replacement)
        #[arg(long, hide = true)]
        budget: Option<String>,
        /// retired: a key carries no rate policy (refused with the replacement)
        #[arg(long, hide = true)]
        limit_policy: Option<String>,
        #[arg(long, default_value = "")]
        allowed_models: String,
    },
    /// disable or re-enable a key (a key carries no limits of its own)
    Update {
        #[arg(long)]
        id: String,
        /// new display name
        #[arg(long)]
        name: Option<String>,
        /// retired: a key carries no money budget (refused with the replacement)
        #[arg(long, hide = true)]
        budget: Option<String>,
        /// retired: a key carries no rate policy (refused with the replacement)
        #[arg(long, hide = true)]
        limit_policy: Option<String>,
    },
    /// revoke an API key
    Revoke {
        #[arg(long)]
        id: String,
    },
    /// rotate an API key's secret
    Rotate {
        #[arg(long)]
        id: String,
        /// keep the old secret alive this long (0 = revoke it at once, max 7 days)
        #[arg(long, default_value_t = 0)]
        grace_seconds: i64,
    },
    /// delete an API key
    Delete {
        #[arg(long)]
        id: String,
    },
    /// mint a scoped operator token
    OperatorTokenMint {
        #[arg(long)]
        name: String,
        /// comma-separated, e.g. 'analytics:read,costs:read'; keys:write needs --teams, tenancy:write is refused by the server
        #[arg(long)]
        permissions: String,
        /// 1-365, default 90
        #[arg(long, default_value_t = 90)]
        expires_in_days: i64,
        /// limit the token to these teams, comma-separated ids
        #[arg(long)]
        teams: Option<String>,
    },
    /// list operator tokens
    OperatorTokenList,
    /// revoke an operator token
    OperatorTokenRevoke {
        #[arg(long)]
        id: String,
    },
    /// read the audit log
    Audit {
        /// case-insensitive substring
        #[arg(long)]
        actor: Option<String>,
        /// case-insensitive substring
        #[arg(long)]
        action: Option<String>,
        /// only events whose action says so
        #[arg(long, value_parser = ["refused", "failed"])]
        outcome: Option<String>,
        /// ISO 8601 timestamp
        #[arg(long)]
        since: Option<String>,
        /// ISO 8601 timestamp
        #[arg(long)]
        until: Option<String>,
        /// 1-200, server default 50
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        offset: Option<i64>,
    },
    /// verify the audit chain
    AuditVerify,
    /// export the audit log
    AuditExport {
        /// ISO 8601 timestamp
        #[arg(long)]
        since: Option<String>,
        /// ISO 8601 timestamp
        #[arg(long)]
        until: Option<String>,
        #[arg(long, value_parser = ["jsonl", "csv"])]
        format: Option<String>,
        /// write here instead of stdout
        #[arg(long)]
        out: Option<String>,
    },
}

/// The message after `error: `; the caller prints and exits 1.
#[derive(Debug, PartialEq)]
pub struct Die(pub String);

/// `--budget` / `--limit-policy` on a key: refused with where the ceiling
/// lives now, like the API's 422 (D4/D5).
fn retired_key_limits(budget: Option<&str>, limit_policy: Option<&str>) -> Result<(), Die> {
    if budget.is_some() {
        return die(
            "--budget was removed: a key carries no money budget — set the team's \
             member_budget_policy (or budget_policy) instead",
        );
    }
    if limit_policy.is_some() {
        return die(
            "--limit-policy was removed: a key carries no limits — set the team's \
             member_limit_policy instead",
        );
    }
    Ok(())
}

fn die<T>(message: impl Into<String>) -> Result<T, Die> {
    Err(Die(message.into()))
}

/// The gateway transport, injectable so the commands are testable.
pub trait Requester {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        master: bool,
        allow_operator: bool,
    ) -> Result<Value, Die>;

    /// Stream an export endpoint (JSONL/CSV, possibly larger than memory).
    fn download(&mut self, path: &str) -> Result<Box<dyn Read>, Die>;
}

/// The credential for one call: the scoped operator token where the endpoint
/// is known to accept one, else the master key. Without a master key it is the
/// token everywhere, and the gateway decides what that token may do.
pub fn credential(allow_operator: bool) -> Result<String, Die> {
    let non_empty = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let token = non_empty("EINFACHLLM_OPERATOR_TOKEN");
    let master = non_empty("EINFACHLLM_MASTER_KEY");
    let chosen = if allow_operator {
        token.or(master)
    } else {
        master.or(token)
    };
    match chosen {
        Some(credential) => Ok(credential),
        None => die("EINFACHLLM_OPERATOR_TOKEN or EINFACHLLM_MASTER_KEY must be set"),
    }
}

pub struct Http {
    base: String,
    client: reqwest::blocking::Client,
}

impl Http {
    pub fn from_env() -> Result<Self, Die> {
        let base = std::env::var("EINFACHLLM_BASE_URL")
            .unwrap_or_else(|_| "http://localhost:8000".to_owned())
            .trim_end_matches('/')
            .to_owned();
        let client = reqwest::blocking::Client::builder()
            .build()
            .map_err(|err| Die(format!("cannot build an HTTP client: {err}")))?;
        Ok(Http { base, client })
    }
}

impl Requester for Http {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        master: bool,
        allow_operator: bool,
    ) -> Result<Value, Die> {
        let url = format!("{}{path}", self.base);
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| Die(format!("bad method {method}")))?;
        let mut request = self
            .client
            .request(method, &url)
            .timeout(std::time::Duration::from_secs(10))
            .header("Content-Type", "application/json");
        if master {
            request = request.bearer_auth(credential(allow_operator)?);
        }
        if let Some(body) = body {
            request = request.body(einfachllm_core::textfmt::json_spaced(body));
        }
        let response = match request.send() {
            Ok(response) => response,
            Err(err) => return die(format!("cannot reach {url}: {err}")),
        };
        let status = response.status().as_u16();
        let text = response
            .text()
            .map_err(|err| Die(format!("cannot read the reply from {path}: {err}")))?;
        if status >= 400 {
            let detail: String = text.chars().take(500).collect();
            return die(format!("HTTP {status} from {path}: {detail}"));
        }
        if text.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_str(&text).map_err(|err| Die(format!("invalid JSON from {path}: {err}")))
    }

    fn download(&mut self, path: &str) -> Result<Box<dyn Read>, Die> {
        let url = format!("{}{path}", self.base);
        let response = self
            .client
            .get(&url)
            .timeout(std::time::Duration::from_secs(60))
            .bearer_auth(credential(true)?)
            .send()
            .map_err(|err| Die(format!("cannot reach {url}: {err}")))?;
        let status = response.status().as_u16();
        if status >= 400 {
            let detail: String = response
                .text()
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect();
            return die(format!("HTTP {status} from {path}: {detail}"));
        }
        Ok(Box::new(response))
    }
}

/// Append the set parameters, drop the unset ones (`urlencode`
/// spells a space as `+`).
fn query(path: &str, params: &[(&str, Option<String>)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    let mut any = false;
    for (key, value) in params {
        if let Some(value) = value {
            serializer.append_pair(key, value);
            any = true;
        }
    }
    if any {
        format!("{path}?{}", serializer.finish())
    } else {
        path.to_owned()
    }
}

/// An I/O failure without Rust's `(os error N)` suffix: `No such file or
/// directory`.
fn io_error_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    text.split(" (os error ").next().unwrap_or(&text).to_owned()
}

fn dump(value: &Value) -> String {
    json_indent(value)
}

/// Read the YAML config WITHOUT env interpolation, so `${SECRET}`
/// placeholders stay literal. Either format: the single `einfachllm.yaml`
/// (ungrouped back into the per-concern shape these commands print) or the
/// legacy split files.
fn load_raw_yaml(config_dir: &str) -> Result<Vec<(String, Yaml)>, Die> {
    let base = Path::new(config_dir);
    let gateway = base.join(GATEWAY_FILE);
    let read = |path: &Path| -> Result<Yaml, Die> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| Die(format!("cannot read {}: {err}", path.display())))?;
        let parsed = yaml::parse(&text).map_err(Die)?;
        Ok(if matches!(parsed, Yaml::Null) {
            Yaml::Dict(Vec::new())
        } else {
            parsed
        })
    };
    if gateway.is_file() {
        let sections = layout::split(&read(&gateway)?).map_err(Die)?;
        return Ok(["providers", "models", "settings"]
            .iter()
            .filter_map(|name| {
                sections
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(n, v)| (n.clone(), v.clone()))
            })
            .collect());
    }
    let mut out = Vec::new();
    for name in ["providers", "models", "settings"] {
        let path = base.join(format!("{name}.yaml"));
        if path.is_file() {
            out.push((name.to_owned(), read(&path)?));
        }
    }
    Ok(out)
}

/// `yaml.safe_load`'s objects as JSON, for `json.dumps`.
fn yaml_to_json(value: &Yaml) -> Value {
    match value {
        Yaml::Null => Value::Null,
        Yaml::Bool(b) => Value::Bool(*b),
        Yaml::Int(i) => Value::from(*i),
        Yaml::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Yaml::Date(text) | Yaml::DateTime { text, .. } => Value::String(text.clone()),
        Yaml::Str(s) => Value::String(s.clone()),
        Yaml::Bytes(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        Yaml::List(items) => Value::Array(items.iter().map(yaml_to_json).collect()),
        Yaml::Dict(entries) => Value::Object(
            entries
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        Yaml::Str(s) => s.clone(),
                        other => yaml_to_json(other).to_string().trim_matches('"').to_owned(),
                    };
                    (key, yaml_to_json(v))
                })
                .collect(),
        ),
    }
}

/// Redact anything secret-shaped (a literal `api_key`; a
/// `${ENV}` reference is not a secret).
fn sanitize(raw: &mut Value) {
    if let Some(providers) = raw
        .get_mut("providers")
        .and_then(|p| p.get_mut("providers"))
        .and_then(|p| p.as_array_mut())
    {
        for provider in providers {
            let literal = provider
                .get("api_key")
                .map(|k| match k {
                    Value::Null | Value::Bool(false) => false,
                    Value::String(s) => !s.is_empty() && !s.contains("${"),
                    other => !other.to_string().contains("${"),
                })
                .unwrap_or(false);
            if literal {
                provider["api_key"] = Value::String(REDACTED.to_owned());
            }
        }
    }
}

// --------------------------------------------------------------------------- //
// the commands
// --------------------------------------------------------------------------- //

pub fn run(command: AdminCommand, req: &mut dyn Requester, out: &mut dyn Write) -> Result<(), Die> {
    let w = |out: &mut dyn Write, text: &str| -> Result<(), Die> {
        writeln!(out, "{text}").map_err(|err| Die(format!("cannot write: {err}")))
    };
    match command {
        AdminCommand::Health => {
            let resp = req.request("GET", "/health", None, false, false)?;
            w(out, &dump(&resp))
        }
        AdminCommand::Models { dir } => {
            let raw = load_raw_yaml(&dir)?;
            let Some(models) = raw
                .iter()
                .find(|(n, _)| n == "models")
                .and_then(|(_, v)| v.as_dict())
            else {
                return Ok(());
            };
            let items = |key: &str| -> Vec<&Yaml> {
                Yaml::get(models, key)
                    .and_then(|v| v.as_list())
                    .map(|l| l.iter().collect())
                    .unwrap_or_default()
            };
            let text = |entries: &[(Yaml, Yaml)], key: &str| -> String {
                Yaml::get(entries, key)
                    .map(|v| match v {
                        Yaml::Str(s) => s.clone(),
                        Yaml::Null => "-".to_owned(),
                        other => yaml_to_json(other).to_string(),
                    })
                    .unwrap_or_else(|| "-".to_owned())
            };
            for model in items("models") {
                let Some(entries) = model.as_dict() else {
                    continue;
                };
                let name = Yaml::get(entries, "name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                w(
                    out,
                    &format!(
                        "  model  {name:<24} -> {}:{}",
                        text(entries, "provider"),
                        text(entries, "upstream_model")
                    ),
                )?;
            }
            for alias in items("aliases") {
                let Some(entries) = alias.as_dict() else {
                    continue;
                };
                let name = Yaml::get(entries, "name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                // A target is a bare model name or a `{model, weight}` entry.
                let targets: Vec<String> = Yaml::get(entries, "targets")
                    .and_then(|v| v.as_list())
                    .map(|l| {
                        l.iter()
                            .filter_map(|t| match t {
                                Yaml::Str(s) => Some(s.clone()),
                                Yaml::Dict(d) => Some(
                                    Yaml::get(d, "model")
                                        .map(|m| {
                                            text(
                                                std::slice::from_ref(&(
                                                    Yaml::Str("model".into()),
                                                    m.clone(),
                                                )),
                                                "model",
                                            )
                                        })
                                        .unwrap_or_default(),
                                ),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                w(
                    out,
                    &format!("  alias  {name:<24} -> {}", targets.join(", ")),
                )?;
            }
            Ok(())
        }
        AdminCommand::ConfigShow { dir } => {
            let raw = load_raw_yaml(&dir)?;
            let mut json = Value::Object(
                raw.iter()
                    .map(|(n, v)| (n.clone(), yaml_to_json(v)))
                    .collect::<Map<String, Value>>(),
            );
            sanitize(&mut json);
            w(out, &dump(&json))
        }
        AdminCommand::ConfigValidate { dir } => {
            let config =
                loader::load_config(&dir).map_err(|err| Die(format!("invalid config: {err}")))?;
            let summary = match &config.tenancy {
                Some(t) => format!(
                    "{} orgs, {} teams, {} users",
                    t.organizations.len(),
                    t.teams.len(),
                    t.users.len()
                ),
                None => "no tenancy seed".to_owned(),
            };
            w(
                out,
                &format!(
                    "OK: {} providers, {} models, {summary}",
                    config.providers.providers.len(),
                    config.models.models.len()
                ),
            )
        }
        AdminCommand::ConfigMerge { dir, stdout, force } => config_merge(&dir, stdout, force, out),
        AdminCommand::Reload => {
            let resp = req.request("POST", "/admin/reload", None, true, false)?;
            w(out, &dump(&resp))
        }
        AdminCommand::ConfigExport { draft, seed } => {
            let mut params = Vec::new();
            if draft {
                params.push("draft=true");
            }
            if seed {
                params.push("seed=true");
            }
            let path = if params.is_empty() {
                "/admin/api/config/export".to_string()
            } else {
                format!("/admin/api/config/export?{}", params.join("&"))
            };
            let response = req.request("GET", &path, None, true, false)?;
            let content = response
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| Die("invalid config export response".into()))?;
            out.write_all(content.as_bytes())
                .map_err(|e| Die(e.to_string()))
        }
        AdminCommand::TenancySync { file, dir } => tenancy_sync(file, dir, req, out),
        AdminCommand::ConfigGet { name } => {
            let resp = req.request("GET", "/admin/api/config/files", None, true, false)?;
            let files = resp
                .get("files")
                .and_then(|f| f.as_array())
                .cloned()
                .unwrap_or_default();
            let Some(name) = name else {
                let writable = if resp
                    .get("writable")
                    .and_then(|w| w.as_bool())
                    .unwrap_or(false)
                {
                    "writable"
                } else {
                    "READ-ONLY (edit via Git)"
                };
                w(
                    out,
                    &format!(
                        "config dir: {} [{writable}]",
                        display_value(resp.get("dir"))
                    ),
                )?;
                for file in &files {
                    let lines = file
                        .get("content")
                        .map(|c| display_value(Some(c)))
                        .unwrap_or_default()
                        .lines()
                        .count();
                    w(
                        out,
                        &format!("  {:<24} {lines:>4} lines", display_value(file.get("name"))),
                    )?;
                }
                return Ok(());
            };
            let Some(file) = files
                .iter()
                .find(|f| f.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
            else {
                return die(format!("unknown config file {}", quote(&name)));
            };
            let content = file
                .get("content")
                .map(|c| display_value(Some(c)))
                .unwrap_or_default();
            out.write_all(content.as_bytes())
                .map_err(|err| Die(format!("cannot write: {err}")))
        }
        AdminCommand::ConfigSet { name, file, stdin } => {
            let content = if stdin {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|err| Die(format!("cannot read stdin: {err}")))?;
                buf
            } else if let Some(path) = file {
                std::fs::read_to_string(&path)
                    .map_err(|err| Die(format!("cannot read {path}: {}", io_error_text(&err))))?
            } else {
                return die("config-set needs --file PATH or --stdin");
            };
            // config-set replaces the document as given: it saves over the
            // current revision, read immediately before the write.
            let listing = req.request("GET", "/admin/api/config/files", None, true, false)?;
            let revision = file_revision(&listing, &name);
            let resp = req.request(
                "PUT",
                &format!("/admin/api/config/files/{name}"),
                Some(&json!({"content": content, "revision": revision})),
                true,
                false,
            )?;
            w(out, &dump(&resp))?;
            if resp.get("reload_required").map(truthy).unwrap_or(false) {
                w(
                    out,
                    "saved to disk — run `einfachllm admin reload` to apply it to the gateway",
                )?;
            }
            Ok(())
        }
        AdminCommand::ConfigEdit { name } => {
            let resp = req.request("GET", "/admin/api/config/files", None, true, false)?;
            // Saved against the revision it was read at, so an edit made
            // meanwhile is refused (409) instead of overwritten.
            let revision = file_revision(&resp, &name);
            let current = resp
                .get("files")
                .and_then(|f| f.as_array())
                .and_then(|files| {
                    files
                        .iter()
                        .find(|f| f.get("name").and_then(|n| n.as_str()) == Some(name.as_str()))
                })
                .map(|f| {
                    f.get("content")
                        .map(|c| display_value(Some(c)))
                        .unwrap_or_default()
                });
            let Some(current) = current else {
                return die(format!("unknown config file {}", quote(&name)));
            };
            let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".to_owned());
            let suffix = name.rsplit('.').next().unwrap_or("yaml");
            let tmp = std::env::temp_dir().join(format!(
                "einfachllm-edit-{}.{suffix}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::write(&tmp, &current)
                .map_err(|err| Die(format!("cannot write {}: {err}", tmp.display())))?;
            let status = std::process::Command::new(&editor).arg(&tmp).status();
            let edited = std::fs::read_to_string(&tmp);
            let _ = std::fs::remove_file(&tmp);
            match status {
                Ok(status) if status.success() => {}
                Ok(status) => return die(format!("{editor} exited with {status}")),
                Err(err) => return die(format!("cannot run {editor}: {err}")),
            }
            let new_content = edited.map_err(|err| Die(format!("cannot read the edit: {err}")))?;
            if new_content == current {
                return w(out, "no changes");
            }
            let saved = req.request(
                "PUT",
                &format!("/admin/api/config/files/{name}"),
                Some(&json!({"content": new_content, "revision": revision})),
                true,
                false,
            )?;
            w(out, &dump(&saved))?;
            w(
                out,
                "saved to disk — run `einfachllm admin reload` to apply it to the gateway",
            )
        }
        AdminCommand::Mint {
            team,
            user,
            name,
            budget,
            limit_policy,
            allowed_models,
        } => {
            retired_key_limits(budget.as_deref(), limit_policy.as_deref())?;
            let mut body = json!({"team_id": team, "user_id": user, "name": name});
            let models: Vec<String> = allowed_models
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_owned)
                .collect();
            if !allowed_models.is_empty() {
                body["allowed_models"] = json!(models);
            }
            let resp = req.request("POST", "/admin/keys", Some(&body), true, false)?;
            w(
                out,
                &format!(
                    "created key id={} prefix={} name={}",
                    display_value(resp.get("id")),
                    display_value(resp.get("prefix")),
                    display_value(resp.get("name"))
                ),
            )?;
            w(
                out,
                "\n  SECRET (shown once — store it now, it cannot be retrieved again):",
            )?;
            w(out, &format!("    {}\n", display_value(resp.get("key"))))
        }
        AdminCommand::Update {
            id,
            name,
            budget,
            limit_policy,
        } => {
            retired_key_limits(budget.as_deref(), limit_policy.as_deref())?;
            let mut body = Map::new();
            if let Some(name) = name {
                body.insert("name".to_owned(), Value::String(name));
            }
            if body.is_empty() {
                return die("nothing to update: pass --name");
            }
            let resp = req.request(
                "PATCH",
                &format!("/admin/keys/{id}"),
                Some(&Value::Object(body)),
                true,
                false,
            )?;
            w(out, &dump(&resp))
        }
        AdminCommand::Revoke { id } => {
            let resp = req.request(
                "POST",
                &format!("/admin/keys/{id}/revoke"),
                None,
                true,
                false,
            )?;
            w(out, &dump(&resp))
        }
        AdminCommand::Rotate { id, grace_seconds } => {
            let resp = req.request(
                "POST",
                &format!("/admin/keys/{id}/rotate"),
                Some(&json!({"grace_seconds": grace_seconds})),
                true,
                false,
            )?;
            w(
                out,
                &format!(
                    "rotated key id={} replaces={}",
                    display_value(resp.get("id")),
                    display_value(resp.get("replaces"))
                ),
            )?;
            match resp.get("previous_valid_until").filter(|v| truthy(v)) {
                Some(until) => w(
                    out,
                    &format!("  old secret valid until {}", display_value(Some(until))),
                )?,
                None => w(out, "  old secret revoked immediately")?,
            }
            w(
                out,
                "\n  NEW SECRET (shown once — store it now, it cannot be retrieved again):",
            )?;
            w(out, &format!("    {}\n", display_value(resp.get("key"))))
        }
        AdminCommand::Delete { id } => {
            let resp = req.request("DELETE", &format!("/admin/keys/{id}"), None, true, false)?;
            w(out, &dump(&resp))
        }
        AdminCommand::OperatorTokenMint {
            name,
            permissions,
            expires_in_days,
            teams,
        } => {
            let list = |raw: String| -> Vec<String> {
                raw.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            let permissions = list(permissions);
            if permissions.is_empty() {
                return die(
                    "--permissions must list at least one permission, e.g. 'analytics:read,costs:read'",
                );
            }
            let mut body = json!({"name": name, "permissions": permissions, "expires_in_days": expires_in_days});
            if let Some(teams) = teams {
                body["teams"] = json!(list(teams));
            }
            let resp = req.request("POST", "/admin/operator-tokens", Some(&body), true, false)?;
            w(
                out,
                &format!(
                    "created operator token id={} name={}",
                    display_value(resp.get("id")),
                    display_value(resp.get("name"))
                ),
            )?;
            let granted: Vec<String> = resp
                .get("permissions")
                .and_then(|p| p.as_array())
                .map(|p| p.iter().map(|v| display_value(Some(v))).collect())
                .unwrap_or_default();
            w(out, &format!("  permissions: {}", granted.join(", ")))?;
            w(
                out,
                &format!("  expires at:  {}", display_value(resp.get("expires_at"))),
            )?;
            w(
                out,
                "\n  TOKEN (shown once — store it now, it cannot be retrieved again):",
            )?;
            w(out, &format!("    {}\n", display_value(resp.get("token"))))
        }
        AdminCommand::OperatorTokenList => {
            let resp = req.request("GET", "/admin/operator-tokens", None, true, false)?;
            w(out, &dump(&resp))
        }
        AdminCommand::OperatorTokenRevoke { id } => {
            let resp = req.request(
                "DELETE",
                &format!("/admin/operator-tokens/{id}"),
                None,
                true,
                false,
            )?;
            w(out, &dump(&resp))
        }
        AdminCommand::Audit {
            actor,
            action,
            outcome,
            since,
            until,
            limit,
            offset,
        } => {
            let path = query(
                "/admin/api/audit",
                &[
                    ("actor", actor),
                    ("action", action),
                    ("outcome", outcome),
                    ("since", since),
                    ("until", until),
                    ("limit", limit.map(|v| v.to_string())),
                    ("offset", offset.map(|v| v.to_string())),
                ],
            );
            let resp = req.request("GET", &path, None, true, true)?;
            w(out, &dump(&resp))
        }
        AdminCommand::AuditVerify => {
            let resp = req.request("GET", "/admin/api/audit/verify", None, true, true)?;
            w(out, &dump(&resp))?;
            if !resp.get("ok").map(truthy).unwrap_or(true) {
                if resp.get("checked").and_then(Value::as_i64) == Some(0)
                    && resp.get("first_break").is_some_and(Value::is_null)
                {
                    return die("audit integrity is UNVERIFIABLE — no hashed events are available");
                }
                return die("audit chain verification FAILED — see first_break above");
            }
            Ok(())
        }
        AdminCommand::AuditExport {
            since,
            until,
            format,
            out: destination,
        } => {
            let path = query(
                "/admin/api/audit/export",
                &[("since", since), ("until", until), ("format", format)],
            );
            download(req, &path, destination.as_deref(), out)
        }
    }
}

/// A JSON value in CLI output: `-` for absent or null, the bare text for a
/// string, `true`/`false`, numbers as digits, anything else as JSON.
fn display_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "true".to_owned(),
        Some(Value::Bool(false)) => "false".to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => einfachllm_core::textfmt::json_spaced(other),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Bool(true) => true,
    }
}

/// Stream an export to a file or stdout. A file destination is
/// written atomically — into a temporary sibling that replaces the target
/// only once the copy completes — so a mid-stream disconnect leaves any
/// previous archive intact.
fn download(
    req: &mut dyn Requester,
    path: &str,
    destination: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Die> {
    let mut body = req.download(path)?;
    let Some(destination) = destination else {
        std::io::copy(&mut body, out).map_err(|err| Die(format!("cannot write: {err}")))?;
        return Ok(());
    };
    let target = PathBuf::from(destination);
    let absolute = std::path::absolute(&target).unwrap_or_else(|_| target.clone());
    let directory = absolute.parent().map(Path::to_path_buf).unwrap_or_default();
    let file_name = absolute
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = directory.join(format!(".{file_name}.{}", uuid::Uuid::new_v4().simple()));
    let copied = std::fs::File::create(&tmp)
        .map_err(|err| format!("{err}"))
        .and_then(|mut file| std::io::copy(&mut body, &mut file).map_err(|err| format!("{err}")))
        .and_then(|_| std::fs::rename(&tmp, &absolute).map_err(|err| format!("{err}")));
    if let Err(err) = copied {
        let _ = std::fs::remove_file(&tmp);
        return die(format!(
            "export failed mid-stream, {destination} left unchanged: {err}"
        ));
    }
    eprintln!("wrote {destination}");
    Ok(())
}

// --------------------------------------------------------------------------- //
// config-merge
// --------------------------------------------------------------------------- //

fn config_merge(dir: &str, to_stdout: bool, force: bool, out: &mut dyn Write) -> Result<(), Die> {
    let base = Path::new(dir);
    let target = base.join(GATEWAY_FILE);
    if target.exists() && !force {
        return die(format!(
            "{} already exists (use --force to overwrite)",
            target.display()
        ));
    }
    let mut sources = Vec::new();
    let mut files = Vec::new();
    for name in loader::SPLIT_FILES {
        let path = base.join(name);
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|err| Die(format!("cannot read {}: {err}", path.display())))?;
        let parsed = yaml::parse(&text).map_err(Die)?;
        let section = name.trim_end_matches(".yaml").to_owned();
        sources.push((*name).to_owned());
        files.push((
            section,
            if matches!(parsed, Yaml::Null) {
                Yaml::Dict(Vec::new())
            } else {
                parsed
            },
        ));
    }
    if sources.is_empty() {
        return die(format!("no split config files in {dir} — nothing to merge"));
    }
    let document = layout::merge(&files).map_err(Die)?;
    let body = dump_yaml(&document);
    if to_stdout {
        return out
            .write_all(body.as_bytes())
            .map_err(|err| Die(format!("cannot write: {err}")));
    }
    std::fs::write(&target, &body)
        .map_err(|err| Die(format!("cannot write {}: {err}", target.display())))?;
    let lines = [
        format!("wrote {} from {}", target.display(), sources.join(", ")),
        "comments were NOT carried over — re-add them before committing".to_owned(),
        format!(
            "then delete {}: the gateway refuses to start with both formats",
            sources.join(", ")
        ),
    ];
    for line in lines {
        writeln!(out, "{line}").map_err(|err| Die(format!("cannot write: {err}")))?;
    }
    Ok(())
}

/// `yaml.safe_dump(value, sort_keys=False, allow_unicode=True, width=100)`
/// for the shapes a config holds: block mappings and sequences, plain or
/// single-quoted scalars, YAML 1.1 quoting and folding at the width.
pub fn dump_yaml(value: &Yaml) -> String {
    let mut out = String::new();
    match value {
        Yaml::Dict(entries) if !entries.is_empty() => emit_mapping(entries, 0, &mut out),
        Yaml::List(items) if !items.is_empty() => emit_sequence(items, 0, &mut out),
        other => {
            let mut column = 0;
            emit_scalar(other, 0, &mut column, &mut out);
            out.push('\n');
        }
    }
    out
}

const WIDTH: usize = 100;

fn emit_mapping(entries: &[(Yaml, Yaml)], indent: usize, out: &mut String) {
    for (key, value) in entries {
        let pad = " ".repeat(indent);
        out.push_str(&pad);
        let mut column = indent;
        // An empty key is not a simple key: it takes the explicit form.
        if matches!(key, Yaml::Str(s) if s.is_empty()) {
            out.push_str("? ''\n");
            out.push_str(&pad);
            out.push(':');
            column = indent + 1;
        } else {
            emit_scalar(key, indent, &mut column, out);
            out.push(':');
            column += 1;
        }
        emit_value(value, indent, column, out);
    }
}

fn emit_sequence(items: &[Yaml], indent: usize, out: &mut String) {
    for item in items {
        out.push_str(&" ".repeat(indent));
        out.push('-');
        match item {
            Yaml::Dict(entries) if !entries.is_empty() => {
                // The first entry shares the dash's line; the rest align
                // under it.
                out.push(' ');
                let (first, rest) = entries.split_first().expect("non-empty");
                let mut column = indent + 2;
                emit_scalar(&first.0, indent + 2, &mut column, out);
                out.push(':');
                emit_value(&first.1, indent + 2, column + 1, out);
                emit_mapping(rest, indent + 2, out);
            }
            Yaml::List(nested) if !nested.is_empty() => {
                out.push(' ');
                let mut first = true;
                for inner in nested {
                    if !first {
                        out.push_str(&" ".repeat(indent + 2));
                    }
                    first = false;
                    emit_sequence_item(inner, indent + 2, out);
                }
            }
            other => {
                out.push(' ');
                let mut column = indent + 2;
                emit_scalar(other, indent, &mut column, out);
                out.push('\n');
            }
        }
    }
}

/// One item of a nested sequence whose dash is already written by the
/// caller's layout: `- - 3` / `  - 4`.
fn emit_sequence_item(item: &Yaml, indent: usize, out: &mut String) {
    let one = std::slice::from_ref(item);
    let mut inner = String::new();
    emit_sequence(one, indent, &mut inner);
    // The caller placed the cursor after `- `; drop the indent the nested
    // emitter wrote for its first line.
    out.push_str(inner.trim_start_matches(' '));
}

/// A mapping value after `key:` — inline for scalars, on following lines for
/// containers (sequences indentless under their key).
fn emit_value(value: &Yaml, indent: usize, column: usize, out: &mut String) {
    match value {
        Yaml::Dict(entries) if !entries.is_empty() => {
            out.push('\n');
            emit_mapping(entries, indent + 2, out);
        }
        Yaml::List(items) if !items.is_empty() => {
            out.push('\n');
            emit_sequence(items, indent, out);
        }
        other => {
            out.push(' ');
            let mut column = column + 1;
            emit_scalar(other, indent, &mut column, out);
            out.push('\n');
        }
    }
}

fn emit_scalar(value: &Yaml, indent: usize, column: &mut usize, out: &mut String) {
    let text = match value {
        Yaml::Null => "null".to_owned(),
        Yaml::Bool(true) => "true".to_owned(),
        Yaml::Bool(false) => "false".to_owned(),
        Yaml::Int(i) => i.to_string(),
        Yaml::Float(f) => yaml_float(*f),
        Yaml::Date(text) | Yaml::DateTime { text, .. } => text.clone(),
        Yaml::Bytes(bytes) => format!("!!binary {}", String::from_utf8_lossy(bytes)),
        Yaml::Dict(_) => "{}".to_owned(),
        Yaml::List(_) => "[]".to_owned(),
        Yaml::Str(s) => {
            emit_string(s, indent, column, out);
            return;
        }
    };
    *column += text.chars().count();
    out.push_str(&text);
}

/// A float in YAML: [`float_text`](einfachllm_core::textfmt::float_text),
/// `.inf`/`.nan`, and an exponent form spelled with a `.0` mantissa.
fn yaml_float(f: f64) -> String {
    if f.is_nan() {
        return ".nan".to_owned();
    }
    if f.is_infinite() {
        return if f > 0.0 { ".inf" } else { "-.inf" }.to_owned();
    }
    let repr = einfachllm_core::textfmt::float_text(f).to_lowercase();
    if !repr.contains('.') && repr.contains('e') {
        repr.replacen('e', ".0e", 1)
    } else {
        repr
    }
}

/// Plain when it reads back as the same string, else single-quoted; both fold at
/// a space once the line runs past the width.
fn emit_string(s: &str, indent: usize, column: &mut usize, out: &mut String) {
    if plain_allowed(s) {
        write_folded(s, indent, column, out, false);
    } else {
        out.push('\'');
        *column += 1;
        write_folded(&s.replace('\'', "''"), indent, column, out, true);
        out.push('\'');
        *column += 1;
    }
}

/// Folding: at a space, when
/// the column already exceeds the width, the space becomes a line break
/// (indented); a newline inside a quoted scalar becomes a blank line.
fn write_folded(s: &str, indent: usize, column: &mut usize, out: &mut String, quoted: bool) {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' {
            let next_is_space = chars.get(i + 1) == Some(&' ');
            if *column > WIDTH && !next_is_space && i > 0 && chars[i - 1] != ' ' {
                out.push('\n');
                out.push_str(&" ".repeat(indent + 2));
                *column = indent + 2;
            } else {
                out.push(' ');
                *column += 1;
            }
        } else if ch == '\n' && quoted {
            out.push_str("\n\n");
            out.push_str(&" ".repeat(indent + 2));
            *column = indent + 2;
        } else {
            out.push(ch);
            *column += 1;
        }
        i += 1;
    }
}

/// Whether `s` may be written as a plain scalar: not empty, no leading
/// or trailing space, no indicator in first position, no `: ` or ` #`, no
/// newline, and not something the YAML 1.1 resolvers would read back as a
/// bool, number, null or timestamp.
fn plain_allowed(s: &str) -> bool {
    if s.is_empty() || s.starts_with(' ') || s.ends_with(' ') || s.ends_with(':') {
        return false;
    }
    if s.contains('\n') || s.contains(": ") || s.contains(" #") {
        return false;
    }
    let first = s.chars().next().expect("non-empty");
    if "#,[]{}&*!|>'\"%@`".contains(first) {
        return false;
    }
    if matches!(first, '-' | '?' | ':') {
        let second = s.chars().nth(1);
        if second.is_none() || second == Some(' ') {
            return false;
        }
    }
    !resolves_as_other_type(s)
}

fn resolves_as_other_type(s: &str) -> bool {
    const BOOLS: [&str; 18] = [
        "yes", "Yes", "YES", "no", "No", "NO", "true", "True", "TRUE", "false", "False", "FALSE",
        "on", "On", "ON", "off", "Off", "OFF",
    ];
    if BOOLS.contains(&s) || ["~", "null", "Null", "NULL", "="].contains(&s) || s == "<<" {
        return true;
    }
    let body = s.strip_prefix(['-', '+']).unwrap_or(s);
    let digits = |t: &str, ok: fn(char) -> bool| !t.is_empty() && t.chars().all(ok);
    // int: 0b…, 0…, decimal, 0x…, sexagesimal
    if let Some(bin) = body.strip_prefix("0b") {
        if digits(bin, |c| c == '0' || c == '1' || c == '_') {
            return true;
        }
    }
    if let Some(hex) = body.strip_prefix("0x") {
        if digits(hex, |c| c.is_ascii_hexdigit() || c == '_') {
            return true;
        }
    }
    if digits(body, |c| c.is_ascii_digit() || c == '_') && !body.starts_with('_') {
        return true;
    }
    if body.contains(':')
        && body
            .split(':')
            .all(|p| digits(p, |c| c.is_ascii_digit() || c == '_'))
    {
        return true;
    }
    // float: digits '.' digits [e[+-]digits], '.' digits, .inf/.nan
    if [".inf", ".Inf", ".INF", ".nan", ".NaN", ".NAN"].contains(&body) {
        return true;
    }
    if let Some((mantissa, exponent)) = body.split_once(['e', 'E']) {
        let exp_ok = exponent
            .strip_prefix(['-', '+'])
            .map(|e| digits(e, |c| c.is_ascii_digit()))
            .unwrap_or(false);
        if exp_ok && float_mantissa(mantissa) {
            return true;
        }
    } else if float_mantissa(body) {
        return true;
    }
    // timestamp: YYYY-MM-DD, optionally with a time part
    let date: Vec<&str> = s.splitn(3, '-').collect();
    date.len() == 3
        && date[0].len() == 4
        && date[0].chars().all(|c| c.is_ascii_digit())
        && date[1].len() == 2
        && date[1].chars().all(|c| c.is_ascii_digit())
        && date[2].len() >= 2
        // Bytes, not a `[..2]` slice: a multi-byte character there would
        // panic the slice, and no byte of one is an ASCII digit.
        && date[2].as_bytes()[..2].iter().all(u8::is_ascii_digit)
        && (date[2].len() == 2 || matches!(date[2].as_bytes()[2], b'T' | b't' | b' '))
}

/// `[0-9][0-9_]*\.[0-9_]*` or `\.[0-9_]+`: a float needs a dot.
fn float_mantissa(t: &str) -> bool {
    let Some((int_part, frac)) = t.split_once('.') else {
        return false;
    };
    let ok = |p: &str| p.chars().all(|c| c.is_ascii_digit() || c == '_');
    if int_part.is_empty() {
        return !frac.is_empty() && ok(frac);
    }
    int_part.chars().next().is_some_and(|c| c.is_ascii_digit()) && ok(int_part) && ok(frac)
}

// --------------------------------------------------------------------------- //
// tenancy-sync
// --------------------------------------------------------------------------- //

#[derive(Default)]
struct Stats {
    created: usize,
    updated: usize,
    unchanged: usize,
    skipped: usize,
}

fn tenancy_sync(
    file: Option<String>,
    dir: Option<String>,
    req: &mut dyn Requester,
    out: &mut dyn Write,
) -> Result<(), Die> {
    let (desired, member_ids) = match (file, dir) {
        (_, Some(dir)) => {
            let desired = loader::load_tenancy(&dir).map_err(Die)?;
            let member_ids = loader::team_file_member_ids(&dir).map_err(Die)?;
            let Some(desired) = desired else {
                return die(format!(
                    "no tenancy.yaml (and no teams/) under {dir}: nothing to reconcile"
                ));
            };
            (desired, member_ids)
        }
        (Some(file), None) => {
            let text = std::fs::read_to_string(&file)
                .map_err(|err| Die(format!("cannot read {file}: {}", io_error_text(&err))))?;
            let parsed = yaml::parse(&text).map_err(Die)?;
            let desired = schema::validate_tenancy(&parsed)
                .map_err(|errs| Die(format!("invalid tenancy file {file}:\n{}", errs.render())))?;
            (desired, Vec::new())
        }
        (None, None) => return die("tenancy-sync needs --file or --dir"),
    };
    // Members declared in team files are identities; when SSO owns identity
    // they are skipped rather than created.
    let sso_enabled = !member_ids.is_empty()
        && req
            .request("GET", "/admin/setup-status", None, false, false)?
            .get("sso_enabled")
            .map(truthy)
            .unwrap_or(false);

    let by_id = |list: Value| -> Map<String, Value> {
        list.as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.get("id")
                            .and_then(|i| i.as_str())
                            .map(|id| (id.to_owned(), item.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let live_orgs = by_id(req.request("GET", "/admin/api/orgs", None, true, false)?);
    let live_teams = by_id(req.request("GET", "/admin/api/teams", None, true, false)?);
    let live_users = by_id(req.request("GET", "/admin/api/users", None, true, false)?);

    let mut stats = Stats::default();
    let w = |out: &mut dyn Write, text: String| -> Result<(), Die> {
        writeln!(out, "{text}").map_err(|err| Die(format!("cannot write: {err}")))
    };
    for org in &desired.organizations {
        sync_org(org, live_orgs.get(&org.id), &mut stats, req, out)?;
    }
    for team in &desired.teams {
        sync_team(team, live_teams.get(&team.id), &mut stats, req, out)?;
    }
    // Agents after everyone else: an agent's owner is a user of the file and
    // must exist before the agent names it.
    let (agents, people): (Vec<&User>, Vec<&User>) =
        desired.users.iter().partition(|u| u.agent.is_some());
    for user in people.into_iter().chain(agents) {
        if sso_enabled && member_ids.contains(&user.id) {
            w(
                out,
                format!(
                    "  user {}: skipped (SSO is enabled — the IdP owns identity)",
                    user.id
                ),
            )?;
            stats.skipped += 1;
            continue;
        }
        sync_user(user, live_users.get(&user.id), &mut stats, req, out)?;
    }
    w(
        out,
        format!(
            "tenancy-sync: {} created, {} updated, {} unchanged, {} skipped (IdP-managed)",
            stats.created, stats.updated, stats.unchanged, stats.skipped
        ),
    )
}

fn sync_org(
    org: &Organization,
    current: Option<&Value>,
    stats: &mut Stats,
    req: &mut dyn Requester,
    out: &mut dyn Write,
) -> Result<(), Die> {
    let Some(current) = current else {
        req.request(
            "POST",
            "/admin/api/orgs",
            Some(&json!({
                "id": org.id, "name": org.name, "allowed_regions": org.allowed_regions,
                "budget_policy": org.budget_policy, "limit_policy": org.limit_policy,
            })),
            true,
            false,
        )?;
        writeln!(out, "  org {}: created", org.id).ok();
        stats.created += 1;
        return Ok(());
    };
    let mut patch = Map::new();
    if current.get("name") != Some(&json!(org.name)) {
        patch.insert("name".to_owned(), json!(org.name));
    }
    // Compared in the API's canonical form (display order, no duplicates),
    // so a seed listing `[eu, local]` is not a change every run.
    let wanted = org.allowed_regions.as_deref().map(|names| {
        einfachllm_core::region::RegionSet::parse(names)
            .unwrap_or_default()
            .names()
    });
    if current.get("allowed_regions") != Some(&json!(wanted)) {
        match wanted {
            None => patch.insert("clear_allowed_regions".to_owned(), json!(true)),
            Some(names) => patch.insert("allowed_regions".to_owned(), json!(names)),
        };
    }
    // The money ceiling is a `budget` policy reference now, cleared by its
    // own explicit flag (a JSON null is indistinguishable from absent here).
    if current.get("budget_policy") != Some(&json!(org.budget_policy)) {
        match org.budget_policy.clone() {
            None => patch.insert("clear_budget_policy".to_owned(), json!(true)),
            Some(reference) => patch.insert("budget_policy".to_owned(), json!(reference)),
        };
    }
    if current.get("limit_policy") != Some(&json!(org.limit_policy)) {
        match org.limit_policy.clone() {
            None => patch.insert("clear_limit_policy".to_owned(), json!(true)),
            Some(reference) => patch.insert("limit_policy".to_owned(), json!(reference)),
        };
    }
    if patch.is_empty() {
        stats.unchanged += 1;
        return Ok(());
    }
    let mut changed: Vec<&String> = patch.keys().collect();
    changed.sort();
    let changed: Vec<String> = changed.into_iter().cloned().collect();
    req.request(
        "PATCH",
        &format!("/admin/api/orgs/{}", org.id),
        Some(&Value::Object(patch)),
        true,
        false,
    )?;
    writeln!(out, "  org {}: updated ({})", org.id, changed.join(", ")).ok();
    stats.updated += 1;
    Ok(())
}

/// A reference as JSON: `None` becomes an explicit null (the API's clear
/// spelling is a separate flag).
fn opt_str(v: &Option<String>) -> Value {
    v.as_ref().map(|s| json!(s)).unwrap_or(Value::Null)
}

/// Inequality of the live JSON and the desired value: numbers by
/// value, everything else structurally.
fn differs(live: Option<&Value>, desired: &Value) -> bool {
    match (live, desired) {
        (Some(Value::Number(a)), Value::Number(b)) => a.as_f64() != b.as_f64(),
        (None, Value::Null) => false,
        (Some(a), b) => a != b,
        (None, _) => true,
    }
}

fn sync_team(
    team: &Team,
    current: Option<&Value>,
    stats: &mut Stats,
    req: &mut dyn Requester,
    out: &mut dyn Write,
) -> Result<(), Die> {
    // The money ceilings are `budget` policy references now; the inline
    // columns they replaced are retired and refused by the API.
    let fields: Vec<(&str, Value)> = vec![
        ("name", json!(team.name)),
        ("limit_policy", opt_str(&team.limit_policy)),
        ("guardrail_policy", opt_str(&team.guardrail_policy)),
        ("allowed_models", json!(team.allowed_models)),
        ("budget_policy", opt_str(&team.budget_policy)),
        ("member_budget_policy", opt_str(&team.member_budget_policy)),
        ("member_limit_policy", opt_str(&team.member_limit_policy)),
        ("use_case", opt_str(&team.use_case)),
        ("risk_class", opt_str(&team.risk_class)),
        ("annex_iii", json!(team.annex_iii)),
        ("owner", opt_str(&team.owner)),
        ("contact", opt_str(&team.contact)),
        ("audit_content", json!(team.audit_content)),
        (
            "allow_content_export_langfuse",
            json!(team.allow_content_export_langfuse),
        ),
    ];
    let Some(current) = current else {
        let mut body = Map::new();
        body.insert("id".to_owned(), json!(team.id));
        body.insert("org".to_owned(), json!(team.org));
        for (field, value) in &fields {
            body.insert((*field).to_owned(), value.clone());
        }
        req.request(
            "POST",
            "/admin/api/teams",
            Some(&Value::Object(body)),
            true,
            false,
        )?;
        writeln!(out, "  team {}: created", team.id).ok();
        stats.created += 1;
        return Ok(());
    };
    let live_org = current.get("org_id").and_then(|o| o.as_str()).unwrap_or("");
    if live_org != team.org {
        return die(format!(
            "team {} moved from org {} to {} in the desired file — moving a team between \
             orgs is not supported by the API; delete and recreate it by hand",
            quote(&team.id),
            quote(live_org),
            quote(&team.org)
        ));
    }
    let mut patch = Map::new();
    let mut clear: Vec<String> = Vec::new();
    for (field, value) in &fields {
        match *field {
            "allowed_models" => {
                let mut live: Vec<String> = current
                    .get(field)
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().map(|m| display_value(Some(m))).collect())
                    .unwrap_or_default();
                let mut want = team.allowed_models.clone();
                live.sort();
                want.sort();
                if live != want {
                    patch.insert((*field).to_owned(), value.clone());
                }
            }
            "annex_iii" | "audit_content" | "allow_content_export_langfuse" => {
                if differs(current.get(field), value) {
                    patch.insert((*field).to_owned(), value.clone());
                }
            }
            _ => {
                if differs(current.get(field), value) {
                    if value.is_null() {
                        clear.push((*field).to_owned());
                    } else {
                        patch.insert((*field).to_owned(), value.clone());
                    }
                }
            }
        }
    }
    if !clear.is_empty() {
        patch.insert("clear".to_owned(), json!(clear));
    }
    if patch.is_empty() {
        stats.unchanged += 1;
        return Ok(());
    }
    let mut changed: Vec<String> = patch.keys().filter(|k| *k != "clear").cloned().collect();
    changed.sort();
    changed.extend(clear);
    req.request(
        "PATCH",
        &format!("/admin/api/teams/{}", team.id),
        Some(&Value::Object(patch)),
        true,
        false,
    )?;
    writeln!(out, "  team {}: updated ({})", team.id, changed.join(", ")).ok();
    stats.updated += 1;
    Ok(())
}

/// `User.team_roles()`: keyed by team id, a role from a membership entry
/// overriding a bare name's `None`.
fn team_roles(user: &User) -> Map<String, Value> {
    let mut roles = Map::new();
    for team in &user.teams {
        roles.insert(team.id().to_owned(), Value::Null);
    }
    for team in &user.teams {
        if let Some(role) = team.role() {
            roles.insert(team.id().to_owned(), json!(role));
        }
    }
    roles
}

fn sync_user(
    user: &User,
    current: Option<&Value>,
    stats: &mut Stats,
    req: &mut dyn Requester,
    out: &mut dyn Write,
) -> Result<(), Die> {
    let roles = team_roles(user);
    let Some(current) = current else {
        let mut body = json!({
            "id": user.id, "org": user.org, "type": user.type_, "role": user.role,
            "email": user.email, "teams": roles,
        });
        if let Some(agent) = &user.agent {
            let fields = body.as_object_mut().expect("object");
            fields.insert("agent".to_owned(), json!(true));
            fields.insert("owner".to_owned(), json!(agent.owner));
            fields.insert("a2a_agent".to_owned(), opt_str(&agent.a2a_agent));
            fields.insert("agent_description".to_owned(), opt_str(&agent.description));
            fields.insert("delegation_teams".to_owned(), json!(agent.delegation_teams));
            fields.insert("chain_only".to_owned(), json!(agent.chain_only));
        }
        req.request("POST", "/admin/api/users", Some(&body), true, false)?;
        writeln!(out, "  user {}: created", user.id).ok();
        stats.created += 1;
        return Ok(());
    };
    let live_org = current.get("org_id").and_then(|o| o.as_str()).unwrap_or("");
    if live_org != user.org {
        return die(format!(
            "user {} moved from org {} to {} in the desired file — moving a user between \
             orgs is not supported by the API; delete and recreate it by hand",
            quote(&user.id),
            quote(live_org),
            quote(&user.org)
        ));
    }
    let live_type = current.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if live_type != user.type_ {
        return die(format!(
            "user {} changed type ({} -> {}) — type is immutable; delete and recreate it by hand",
            quote(&user.id),
            quote(live_type),
            quote(&user.type_)
        ));
    }
    if let Some(source) = current.get("source").filter(|s| !s.is_null()) {
        let source = display_value(Some(source));
        // "yaml" is the label an older gateway reports for these rows.
        if !matches!(source.as_str(), "local" | "yaml") {
            writeln!(
                out,
                "  user {}: skipped (managed by {source}, not this file)",
                user.id
            )
            .ok();
            stats.skipped += 1;
            return Ok(());
        }
    }
    let mut patch = Map::new();
    if current.get("role").and_then(|r| r.as_str()) != Some(user.role.as_str()) {
        patch.insert("role".to_owned(), json!(user.role));
    }
    if differs(current.get("email"), &opt_str(&user.email)) {
        match &user.email {
            None => patch.insert("clear_email".to_owned(), json!(true)),
            Some(email) => patch.insert("email".to_owned(), json!(email)),
        };
    }
    if let Some(agent) = &user.agent {
        agent_patch(agent, current, &mut patch);
    }
    let mut changed = !patch.is_empty();
    if !patch.is_empty() {
        req.request(
            "PATCH",
            &format!("/admin/api/users/{}", user.id),
            Some(&Value::Object(patch)),
            true,
            false,
        )?;
    }
    // Absent teams use the base role, matching team_roles()'s None.
    let live_roles = current.get("team_roles").cloned().unwrap_or(json!({}));
    let mut current_teams = Map::new();
    for team in current
        .get("teams")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let id = display_value(Some(&team));
        current_teams.insert(
            id.clone(),
            live_roles.get(&id).cloned().unwrap_or(Value::Null),
        );
    }
    if current_teams != roles {
        req.request(
            "PUT",
            &format!("/admin/api/users/{}/teams", user.id),
            Some(&json!({"teams": roles})),
            true,
            false,
        )?;
        changed = true;
    }
    if changed {
        writeln!(out, "  user {}: updated", user.id).ok();
        stats.updated += 1;
    } else {
        stats.unchanged += 1;
    }
    Ok(())
}

/// The fields of a `PATCH /admin/api/users/{id}` that bring a live user to
/// the declared agent block. A user that is not an agent yet is marked with
/// every field; an agent gets only what differs, an absent optional field
/// cleared. Unmarking is never done here: a file without an agent block
/// leaves the mark alone, like every other deletion the sync does not do.
fn agent_patch(agent: &UserAgent, current: &Value, patch: &mut Map<String, Value>) {
    let is_agent = current.get("agent").map(truthy).unwrap_or(false);
    let mut want_teams = agent.delegation_teams.clone();
    want_teams.sort();
    if !is_agent {
        patch.insert("agent".to_owned(), json!(true));
        patch.insert("owner".to_owned(), json!(agent.owner));
        if let Some(a2a) = &agent.a2a_agent {
            patch.insert("a2a_agent".to_owned(), json!(a2a));
        }
        if let Some(text) = &agent.description {
            patch.insert("agent_description".to_owned(), json!(text));
        }
        if !want_teams.is_empty() {
            patch.insert("delegation_teams".to_owned(), json!(want_teams));
        }
        if agent.chain_only {
            patch.insert("chain_only".to_owned(), json!(true));
        }
        return;
    }
    if current.get("chain_only").map(truthy).unwrap_or(false) != agent.chain_only {
        patch.insert("chain_only".to_owned(), json!(agent.chain_only));
    }
    if differs(current.get("owner"), &json!(agent.owner)) {
        patch.insert("owner".to_owned(), json!(agent.owner));
    }
    for (live, set, clear, want) in [
        (
            "a2a_agent",
            "a2a_agent",
            "clear_a2a_agent",
            &agent.a2a_agent,
        ),
        (
            "agent_description",
            "agent_description",
            "clear_agent_description",
            &agent.description,
        ),
    ] {
        if differs(current.get(live), &opt_str(want)) {
            match want {
                Some(value) => patch.insert(set.to_owned(), json!(value)),
                None => patch.insert(clear.to_owned(), json!(true)),
            };
        }
    }
    let mut live_teams: Vec<String> = current
        .get("delegation_teams")
        .and_then(Value::as_array)
        .map(|teams| teams.iter().map(|t| display_value(Some(t))).collect())
        .unwrap_or_default();
    live_teams.sort();
    if live_teams != want_teams {
        patch.insert("delegation_teams".to_owned(), json!(want_teams));
    }
}

/// The `revision` of the named entry in a `GET /admin/api/config/files` listing.
fn file_revision(listing: &Value, name: &str) -> Option<String> {
    listing
        .get("files")?
        .as_array()?
        .iter()
        .find(|f| f.get("name").and_then(Value::as_str) == Some(name))?
        .get("revision")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use einfachllm_core::config::schema::TenancyConfig;

    type AnswerFn = Box<dyn Fn(&str, &str) -> Value>;

    /// A recording transport with canned answers.
    struct Fake {
        calls: Vec<(String, String, Option<Value>, bool)>,
        answers: AnswerFn,
    }

    impl Fake {
        fn new(answers: impl Fn(&str, &str) -> Value + 'static) -> Self {
            Fake {
                calls: Vec::new(),
                answers: Box::new(answers),
            }
        }
        fn writes(&self) -> Vec<(String, String, Option<Value>)> {
            self.calls
                .iter()
                .filter(|(m, _, _, _)| m != "GET")
                .map(|(m, p, b, _)| (m.clone(), p.clone(), b.clone()))
                .collect()
        }
    }

    impl Requester for Fake {
        fn request(
            &mut self,
            method: &str,
            path: &str,
            body: Option<&Value>,
            master: bool,
            _allow_operator: bool,
        ) -> Result<Value, Die> {
            self.calls
                .push((method.to_owned(), path.to_owned(), body.cloned(), master));
            Ok((self.answers)(method, path))
        }
        fn download(&mut self, _path: &str) -> Result<Box<dyn Read>, Die> {
            Ok(Box::new(std::io::Cursor::new(b"{\"id\":1}\n".to_vec())))
        }
    }

    fn run_out(command: AdminCommand, fake: &mut Fake) -> Result<String, Die> {
        let mut out = Vec::new();
        run(command, fake, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn files_resp() -> Value {
        json!({
            "dir": "/app/config", "writable": true,
            "files": [
                {"name": "providers.yaml", "content": "providers:\n  - id: x\n"},
                {"name": "models.yaml", "content": "models: []\n"},
            ]
        })
    }

    #[test]
    fn config_get_prints_the_raw_file_and_lists_files() {
        let mut fake = Fake::new(|_, _| files_resp());
        let out = run_out(
            AdminCommand::ConfigGet {
                name: Some("providers.yaml".into()),
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(out, "providers:\n  - id: x\n");
        assert_eq!(
            fake.calls,
            vec![("GET".into(), "/admin/api/config/files".into(), None, true)]
        );
        let mut fake = Fake::new(|_, _| files_resp());
        let out = run_out(AdminCommand::ConfigGet { name: None }, &mut fake).unwrap();
        assert_eq!(
            out,
            "config dir: /app/config [writable]\n  providers.yaml              2 lines\n  models.yaml                 1 lines\n"
        );
        let mut fake = Fake::new(|_, _| files_resp());
        let err = run_out(
            AdminCommand::ConfigGet {
                name: Some("nope.yaml".into()),
            },
            &mut fake,
        )
        .unwrap_err();
        assert_eq!(err, Die("unknown config file 'nope.yaml'".into()));
    }

    #[test]
    fn config_set_puts_the_content_and_hints_reload() {
        let dir = std::env::temp_dir().join(format!("admin-cli-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("models.yaml");
        std::fs::write(&path, "models:\n  - name: m\n").unwrap();
        let mut fake = Fake::new(|method, _| match method {
            "GET" => json!({"files": [{"name": "models.yaml", "content": "", "revision": "7"}]}),
            _ => json!({"saved": true, "reload_required": true}),
        });
        let out = run_out(
            AdminCommand::ConfigSet {
                name: "models.yaml".into(),
                file: Some(path.to_string_lossy().into_owned()),
                stdin: false,
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.writes(),
            vec![(
                "PUT".into(),
                "/admin/api/config/files/models.yaml".into(),
                Some(json!({"content": "models:\n  - name: m\n", "revision": "7"})),
            )]
        );
        assert!(out.contains("einfachllm admin reload"));
    }

    #[test]
    fn update_sends_only_the_given_name_and_refuses_an_empty_call() {
        // A key carries no limits of its own any more (D4/D5), so `update`
        // renames and does nothing else.
        let mut fake = Fake::new(|_, _| json!({}));
        run_out(
            AdminCommand::Update {
                id: "k1".into(),
                name: Some("renamed".into()),
                budget: None,
                limit_policy: None,
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.calls,
            vec![(
                "PATCH".into(),
                "/admin/keys/k1".into(),
                Some(json!({"name": "renamed"})),
                true
            )]
        );
        let err = run_out(
            AdminCommand::Update {
                id: "k1".into(),
                name: None,
                budget: None,
                limit_policy: None,
            },
            &mut Fake::new(|_, _| json!({})),
        )
        .unwrap_err();
        assert!(err.0.contains("nothing to update"));
        // The retired flags are refused with the replacement, before any
        // request is sent.
        let mut fake = Fake::new(|_, _| json!({}));
        let err = run_out(
            AdminCommand::Update {
                id: "k1".into(),
                name: None,
                budget: Some("5".into()),
                limit_policy: None,
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(err.0.contains("member_budget_policy"), "{}", err.0);
        let err = run_out(
            AdminCommand::Update {
                id: "k1".into(),
                name: None,
                budget: None,
                limit_policy: Some("house".into()),
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(err.0.contains("member_limit_policy"), "{}", err.0);
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn query_drops_unset_params_and_spells_a_space_as_plus() {
        assert_eq!(query("/p", &[("a", None), ("b", None)]), "/p");
        assert_eq!(
            query(
                "/p",
                &[
                    ("a", Some("1".into())),
                    ("b", None),
                    ("c", Some("x y".into()))
                ]
            ),
            "/p?a=1&c=x+y"
        );
    }

    #[test]
    fn rotate_shows_the_new_secret_once_and_the_grace() {
        let mut fake = Fake::new(|_, _| {
            json!({"id": "key-new", "replaces": "key-old", "key": "ein_brandnew",
                   "previous_valid_until": "2026-08-27T12:00:00Z"})
        });
        let out = run_out(
            AdminCommand::Rotate {
                id: "key-old".into(),
                grace_seconds: 3600,
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.calls,
            vec![(
                "POST".into(),
                "/admin/keys/key-old/rotate".into(),
                Some(json!({"grace_seconds": 3600})),
                true
            )]
        );
        assert!(out.contains("replaces=key-old"));
        assert!(out.contains("old secret valid until 2026-08-27T12:00:00Z"));
        assert_eq!(out.matches("ein_brandnew").count(), 1);
        let mut fake = Fake::new(
            |_, _| json!({"id": "n", "replaces": "o", "key": "k", "previous_valid_until": null}),
        );
        let out = run_out(
            AdminCommand::Rotate {
                id: "o".into(),
                grace_seconds: 0,
            },
            &mut fake,
        )
        .unwrap();
        assert!(out.contains("old secret revoked immediately"));
    }

    #[test]
    fn operator_token_mint_splits_permissions_and_refuses_an_empty_list() {
        let mut fake = Fake::new(|_, _| {
            json!({"id": "t1", "name": "ci", "permissions": ["analytics:read", "costs:read"],
                   "expires_at": "2026-12-01T00:00:00Z", "token": "ein_op_secret"})
        });
        let out = run_out(
            AdminCommand::OperatorTokenMint {
                name: "ci".into(),
                permissions: " analytics:read , costs:read ".into(),
                expires_in_days: 90,
                teams: Some("a, b".into()),
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.calls[0].2,
            Some(
                json!({"name": "ci", "permissions": ["analytics:read", "costs:read"], "expires_in_days": 90, "teams": ["a", "b"]})
            )
        );
        assert_eq!(out.matches("ein_op_secret").count(), 1);
        let mut fake = Fake::new(|_, _| json!({}));
        assert!(run_out(
            AdminCommand::OperatorTokenMint {
                name: "ci".into(),
                permissions: " , ".into(),
                expires_in_days: 90,
                teams: None,
            },
            &mut fake,
        )
        .is_err());
        assert!(fake.calls.is_empty(), "nothing reached the gateway");
    }

    #[test]
    fn audit_sends_only_the_given_filters_and_verify_fails_on_a_break() {
        let mut fake = Fake::new(|_, _| json!({"items": []}));
        run_out(
            AdminCommand::Audit {
                actor: Some("alice".into()),
                action: None,
                outcome: Some("refused".into()),
                since: None,
                until: None,
                limit: Some(10),
                offset: None,
            },
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.calls[0].1,
            "/admin/api/audit?actor=alice&outcome=refused&limit=10"
        );
        let mut fake = Fake::new(|_, _| json!({"ok": false, "first_break": 7}));
        let err = run_out(AdminCommand::AuditVerify, &mut fake).unwrap_err();
        assert!(err.0.contains("verification FAILED"));
        let mut fake = Fake::new(|_, _| json!({"ok": false, "checked": 0, "first_break": null}));
        let err = run_out(AdminCommand::AuditVerify, &mut fake).unwrap_err();
        assert!(err.0.contains("UNVERIFIABLE"));
        let mut fake = Fake::new(|_, _| json!({"ok": true, "rows": 3}));
        let out = run_out(AdminCommand::AuditVerify, &mut fake).unwrap();
        assert!(out.contains("\"ok\": true"));
    }

    fn tenancy(text: &str) -> TenancyConfig {
        schema::validate_tenancy(&yaml::parse(text).unwrap()).unwrap()
    }

    const DESIRED: &str = "\
organizations:
  - id: acme
    name: ACME GmbH
teams:
  - id: platform
    org: acme
    name: Platform
users:
  - id: alice
    org: acme
    type: human
    role: member
    email: alice@example.com
    teams: [platform]
";

    const DESIRED_TWO_TEAMS: &str = "\
organizations:
  - id: acme
    name: ACME GmbH
teams:
  - id: platform
    org: acme
    name: Platform
  - id: research
    org: acme
    name: Research
users:
  - id: alice
    org: acme
    type: human
    role: member
    email: alice@example.com
    teams: [platform, research]
";

    fn org_out() -> Value {
        json!({"id": "acme", "name": "ACME GmbH", "allowed_regions": null,
               "budget_policy": null, "limit_policy": null, "spend": 0.0})
    }

    fn team_out() -> Value {
        json!({
            "id": "platform", "org_id": "acme", "name": "Platform",
            "limit_policy": null, "budget_policy": null, "member_budget_policy": null,
            "guardrail_policy": null, "allowed_models": [],
            "member_limit_policy": null, "use_case": null,
            "risk_class": null, "annex_iii": false, "owner": null, "contact": null,
            "audit_content": false, "allow_content_export_langfuse": false, "spend": 0.0
        })
    }

    fn user_out() -> Value {
        json!({"id": "alice", "email": "alice@example.com", "type": "human", "role": "member", "org_id": "acme",
               "teams": ["platform"], "team_roles": {"platform": null}, "source": null, "disabled": false})
    }

    fn sync_file(desired: &str, live: impl Fn(&str, &str) -> Value + 'static) -> (Fake, String) {
        let dir = std::env::temp_dir().join(format!("tsync-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tenancy.yaml");
        std::fs::write(&file, desired).unwrap();
        let mut fake = Fake::new(live);
        let out = run_out(
            AdminCommand::TenancySync {
                file: Some(file.to_string_lossy().into_owned()),
                dir: None,
            },
            &mut fake,
        )
        .unwrap();
        (fake, out)
    }

    #[test]
    fn tenancy_sync_creates_everything_missing() {
        let (fake, out) = sync_file(DESIRED, |_, _| json!([]));
        let writes = fake.writes();
        let posts: Vec<&str> = writes.iter().map(|(_, p, _)| p.as_str()).collect();
        assert_eq!(
            posts,
            vec!["/admin/api/orgs", "/admin/api/teams", "/admin/api/users"]
        );
        assert_eq!(
            writes[0].2,
            Some(
                json!({"id": "acme", "name": "ACME GmbH", "allowed_regions": null,
                       "budget_policy": null, "limit_policy": null})
            )
        );
        assert_eq!(
            writes[2].2.as_ref().unwrap()["teams"],
            json!({"platform": null})
        );
        assert!(out.contains("3 created, 0 updated, 0 unchanged, 0 skipped"));
    }

    #[test]
    fn tenancy_sync_is_idempotent_when_nothing_differs() {
        let (fake, _) = sync_file(DESIRED, |_, path| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => json!([team_out()]),
            "/admin/api/users" => json!([user_out()]),
            _ => json!({}),
        });
        assert!(fake.writes().is_empty());
    }

    #[test]
    fn tenancy_sync_patches_only_the_changed_fields_and_clears_with_null() {
        let desired = DESIRED
            .replace(
                "name: ACME GmbH",
                "name: ACME GmbH\n    budget_policy: org-cap",
            )
            .replace(
                "name: Platform",
                "name: Platform\n    limit_policy: house\n    allowed_models: [llama3-local]",
            );
        let (fake, _) = sync_file(&desired, |_, path| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => json!([team_out()]),
            "/admin/api/users" => json!([user_out()]),
            _ => json!({}),
        });
        let writes = fake.writes();
        assert_eq!(writes[0].2, Some(json!({"budget_policy": "org-cap"})));
        assert_eq!(
            writes[1].2,
            Some(json!({"limit_policy": "house", "allowed_models": ["llama3-local"]}))
        );
        assert!(!writes.iter().any(|(_, p, _)| p.contains("/users/alice")));

        // The other direction: a live value the file no longer sets is cleared.
        let (fake, _) = sync_file(DESIRED, |_, path| match path {
            "/admin/api/orgs" => {
                let mut o = org_out();
                o["budget_policy"] = json!("org-cap");
                json!([o])
            }
            "/admin/api/teams" => {
                let mut t = team_out();
                t["limit_policy"] = json!("house");
                json!([t])
            }
            "/admin/api/users" => json!([user_out()]),
            _ => json!({}),
        });
        let writes = fake.writes();
        assert_eq!(writes[0].2, Some(json!({"clear_budget_policy": true})));
        assert_eq!(writes[1].2, Some(json!({"clear": ["limit_policy"]})));
    }

    #[test]
    fn tenancy_sync_replaces_memberships_and_skips_idp_users() {
        let (fake, _) = sync_file(DESIRED_TWO_TEAMS, |_, path| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => {
                let mut research = team_out();
                research["id"] = json!("research");
                research["name"] = json!("Research");
                json!([team_out(), research])
            }
            "/admin/api/users" => json!([user_out()]),
            _ => json!({}),
        });
        let put = fake
            .writes()
            .into_iter()
            .find(|(m, _, _)| m == "PUT")
            .expect("a membership replacement");
        assert_eq!(put.1, "/admin/api/users/alice/teams");
        assert_eq!(
            put.2,
            Some(json!({"teams": {"platform": null, "research": null}}))
        );

        let (fake, out) = sync_file(DESIRED, |_, path| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => json!([team_out()]),
            "/admin/api/users" => {
                let mut u = user_out();
                u["source"] = json!("scim");
                u["role"] = json!("admin");
                json!([u])
            }
            _ => json!({}),
        });
        assert!(!fake.writes().iter().any(|(_, p, _)| p.contains("/users/")));
        assert!(out.contains("skipped"));
    }

    #[test]
    fn tenancy_sync_refuses_an_org_move_and_a_type_change() {
        let dir = std::env::temp_dir().join(format!("tsync-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tenancy.yaml");
        std::fs::write(&file, DESIRED).unwrap();
        let moved = |_: &str, path: &str| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => {
                let mut t = team_out();
                t["org_id"] = json!("other");
                json!([t])
            }
            _ => json!([]),
        };
        let mut fake = Fake::new(moved);
        let err = run_out(
            AdminCommand::TenancySync {
                file: Some(file.to_string_lossy().into_owned()),
                dir: None,
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(
            err.0.contains("moved from org 'other' to 'acme'"),
            "{}",
            err.0
        );
        let retyped = |_: &str, path: &str| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => json!([team_out()]),
            "/admin/api/users" => {
                let mut u = user_out();
                u["type"] = json!("service");
                json!([u])
            }
            _ => json!([]),
        };
        let mut fake = Fake::new(retyped);
        let err = run_out(
            AdminCommand::TenancySync {
                file: Some(file.to_string_lossy().into_owned()),
                dir: None,
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(
            err.0.contains("changed type ('service' -> 'human')"),
            "{}",
            err.0
        );
    }

    /// An agent declared before its owner, so the sync's ordering is tested.
    const DESIRED_AGENT: &str = "\
organizations:
  - id: acme
    name: ACME GmbH
teams:
  - id: platform
    org: acme
    name: Platform
users:
  - id: support-bot
    org: acme
    type: service
    teams: [platform]
    agent:
      owner: alice
      a2a_agent: support
      description: Answers tickets
      delegation_teams: [platform]
  - id: alice
    org: acme
    type: human
    role: member
    email: alice@example.com
    teams: [platform]
";

    fn agent_out() -> Value {
        json!({"id": "support-bot", "email": null, "type": "service", "role": "member",
               "org_id": "acme", "teams": ["platform"], "team_roles": {"platform": null},
               "source": null, "disabled": false, "agent": true, "owner": "alice",
               "a2a_agent": "support", "agent_description": "Answers tickets",
               "delegation_teams": ["platform"]})
    }

    fn live_with(users: Vec<Value>) -> impl Fn(&str, &str) -> Value {
        move |_, path| match path {
            "/admin/api/orgs" => json!([org_out()]),
            "/admin/api/teams" => json!([team_out()]),
            "/admin/api/users" => json!(users),
            _ => json!({}),
        }
    }

    #[test]
    fn tenancy_sync_creates_an_agent_after_its_owner() {
        let (fake, out) = sync_file(DESIRED_AGENT, |_, _| json!([]));
        let users: Vec<Value> = fake
            .writes()
            .into_iter()
            .filter(|(_, p, _)| p == "/admin/api/users")
            .map(|(_, _, b)| b.unwrap())
            .collect();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0]["id"], "alice");
        assert!(users[0].get("agent").is_none());
        let agent = &users[1];
        assert_eq!(agent["id"], "support-bot");
        assert_eq!(agent["agent"], true);
        assert_eq!(agent["owner"], "alice");
        assert_eq!(agent["a2a_agent"], "support");
        assert_eq!(agent["agent_description"], "Answers tickets");
        assert_eq!(agent["delegation_teams"], json!(["platform"]));
        assert!(out.contains("4 created"), "{out}");
    }

    #[test]
    fn tenancy_sync_leaves_a_matching_agent_alone() {
        let (fake, _) = sync_file(DESIRED_AGENT, live_with(vec![agent_out(), user_out()]));
        assert!(fake.writes().is_empty(), "{:?}", fake.writes());
    }

    #[test]
    fn tenancy_sync_patches_an_agent_and_clears_what_the_file_drops() {
        let desired = DESIRED_AGENT
            .replace("      a2a_agent: support\n", "")
            .replace("description: Answers tickets", "description: Triage");
        let mut live = agent_out();
        live["delegation_teams"] = json!([]);
        let (fake, out) = sync_file(&desired, live_with(vec![live, user_out()]));
        let writes = fake.writes();
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!(writes[0].1, "/admin/api/users/support-bot");
        assert_eq!(
            writes[0].2,
            Some(
                json!({"clear_a2a_agent": true, "agent_description": "Triage",
                        "delegation_teams": ["platform"]})
            )
        );
        assert!(out.contains("user support-bot: updated"), "{out}");
    }

    #[test]
    fn tenancy_sync_sets_and_clears_chain_only() {
        let desired = DESIRED_AGENT.replace(
            "      delegation_teams: [platform]\n",
            "      delegation_teams: [platform]\n      chain_only: true\n",
        );
        let (fake, _) = sync_file(&desired, live_with(vec![agent_out(), user_out()]));
        let writes = fake.writes();
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!(writes[0].2, Some(json!({"chain_only": true})));
        // The block without it: the live flag is cleared, like any optional
        // field the block leaves out.
        let mut live = agent_out();
        live["chain_only"] = json!(true);
        let (fake, _) = sync_file(DESIRED_AGENT, live_with(vec![live, user_out()]));
        assert_eq!(fake.writes()[0].2, Some(json!({"chain_only": false})));
    }

    #[test]
    fn tenancy_sync_marks_an_existing_service_user_as_an_agent() {
        let mut live = agent_out();
        for field in ["owner", "a2a_agent", "agent_description"] {
            live[field] = Value::Null;
        }
        live["agent"] = json!(false);
        live["delegation_teams"] = json!([]);
        let (fake, _) = sync_file(DESIRED_AGENT, live_with(vec![live, user_out()]));
        let writes = fake.writes();
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!(
            writes[0].2,
            Some(
                json!({"agent": true, "owner": "alice", "a2a_agent": "support",
                        "agent_description": "Answers tickets",
                        "delegation_teams": ["platform"]})
            )
        );
    }

    #[test]
    fn tenancy_sync_without_an_agent_block_never_unmarks_an_agent() {
        let desired = DESIRED_AGENT.replace(
            "    agent:\n      owner: alice\n      a2a_agent: support\n      description: Answers tickets\n      delegation_teams: [platform]\n",
            "",
        );
        assert!(!desired.contains("agent:"));
        let (fake, _) = sync_file(&desired, live_with(vec![agent_out(), user_out()]));
        assert!(fake.writes().is_empty(), "{:?}", fake.writes());
    }

    #[test]
    fn tenancy_sync_dies_on_an_invalid_or_missing_file_before_any_call() {
        let dir = std::env::temp_dir().join(format!("tsync-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.yaml");
        std::fs::write(&bad, "organizations: []\noops: true\n").unwrap();
        let mut fake = Fake::new(|_, _| json!([]));
        let err = run_out(
            AdminCommand::TenancySync {
                file: Some(bad.to_string_lossy().into_owned()),
                dir: None,
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(err.0.starts_with("invalid tenancy file"), "{}", err.0);
        assert!(fake.calls.is_empty());
        let err = run_out(
            AdminCommand::TenancySync {
                file: Some(dir.join("missing.yaml").to_string_lossy().into_owned()),
                dir: None,
            },
            &mut fake,
        )
        .unwrap_err();
        assert!(err.0.starts_with("cannot read"), "{}", err.0);
    }

    #[test]
    fn the_desired_tenancy_parses_the_way_the_tests_expect() {
        let t = tenancy(DESIRED);
        assert_eq!(t.users[0].teams.len(), 1);
    }

    #[test]
    fn sanitize_redacts_a_literal_secret_but_keeps_an_env_placeholder() {
        let mut raw = json!({"providers": {"providers": [
            {"id": "a", "api_key": "sk-literal"},
            {"id": "b", "api_key": "${MISTRAL_API_KEY}"},
            {"id": "c"},
        ]}});
        sanitize(&mut raw);
        let providers = raw["providers"]["providers"].as_array().unwrap();
        assert_eq!(providers[0]["api_key"], REDACTED);
        assert_eq!(providers[1]["api_key"], "${MISTRAL_API_KEY}");
        assert!(providers[2].get("api_key").is_none());
    }

    #[test]
    fn download_replaces_the_archive_only_after_a_complete_copy() {
        let dir = std::env::temp_dir().join(format!("dl-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("audit.jsonl");
        let mut fake = Fake::new(|_, _| json!({}));
        let mut sink = Vec::new();
        download(
            &mut fake,
            "/admin/api/audit/export",
            Some(&out_path.to_string_lossy()),
            &mut sink,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&out_path).unwrap(), "{\"id\":1}\n");
        let siblings: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(
            siblings.len(),
            1,
            "no temporary file left beside the archive"
        );
    }

    /// Pinned against `yaml.safe_dump(value, sort_keys=False, allow_unicode=True, width=100)`.
    fn y(text: &str) -> Yaml {
        yaml::parse(text).unwrap()
    }

    #[test]
    fn dump_yaml_renders_nested_documents() {
        let doc = y("routing:\n  providers:\n    - id: ollama\n      type: local\n      base_url: http://localhost:11434\n      api_key: ${MISTRAL_API_KEY}\n  models:\n    - name: llama3.2\n      provider: ollama\n      upstream_model: llama3.2\n      input_price: 0.5\n      n: 3\n      flag: true\n      none: null\naccess:\n  login:\n    session_cookie_secure: false\n");
        assert_eq!(
            dump_yaml(&doc),
            "routing:\n  providers:\n  - id: ollama\n    type: local\n    base_url: http://localhost:11434\n    api_key: ${MISTRAL_API_KEY}\n  models:\n  - name: llama3.2\n    provider: ollama\n    upstream_model: llama3.2\n    input_price: 0.5\n    n: 3\n    flag: true\n    none: null\naccess:\n  login:\n    session_cookie_secure: false\n"
        );
        assert_eq!(
            dump_yaml(&y("a: {}\nb: []\nc: ''\n")),
            "a: {}\nb: []\nc: ''\n"
        );
        assert_eq!(
            dump_yaml(&y("teams:\n- id: t\n  members:\n  - id: u\n    role: null\ndeep:\n  a:\n    b:\n      c:\n      - 1\n      - 2\n      - - 3\n        - 4\n      - d: e\n")),
            "teams:\n- id: t\n  members:\n  - id: u\n    role: null\ndeep:\n  a:\n    b:\n      c:\n      - 1\n      - 2\n      - - 3\n        - 4\n      - d: e\n"
        );
    }

    #[test]
    fn dump_yaml_quotes_ambiguous_scalars() {
        let items = [
            "yes",
            "no",
            "123",
            "1.5",
            "null",
            "~",
            "a: b",
            "#x",
            " lead",
            "trail ",
            "-dash",
            "*star",
            "&amp",
            "@at",
            "on",
            "True",
            "2024-01-30",
            "plain text",
            "x:y",
            "a #b",
            "it's",
            "say \"hi\"",
            "über",
            "multi\nline",
            "1e3",
            "0x1f",
            "[a]",
            "{b}",
            "key: ",
            "a,b",
            "?q",
            "!bang",
            "|pipe",
            ">gt",
            "%pct",
            "`tick",
            "'quoted'",
            "--",
            "-",
        ];
        let list = Yaml::Dict(vec![(
            Yaml::Str("k".into()),
            Yaml::List(items.iter().map(|s| Yaml::Str((*s).to_owned())).collect()),
        )]);
        assert_eq!(
            dump_yaml(&list),
            "k:\n- 'yes'\n- 'no'\n- '123'\n- '1.5'\n- 'null'\n- '~'\n- 'a: b'\n- '#x'\n- ' lead'\n- 'trail '\n- -dash\n- '*star'\n- '&amp'\n- '@at'\n- 'on'\n- 'True'\n- '2024-01-30'\n- plain text\n- x:y\n- 'a #b'\n- it's\n- say \"hi\"\n- über\n- 'multi\n\n  line'\n- 1e3\n- '0x1f'\n- '[a]'\n- '{b}'\n- 'key: '\n- a,b\n- ?q\n- '!bang'\n- '|pipe'\n- '>gt'\n- '%pct'\n- '`tick'\n- '''quoted'''\n- --\n- '-'\n"
        );
    }

    /// A date-shaped value whose day part holds a multi-byte character is
    /// not a timestamp, and judging it must not slice through the character.
    #[test]
    fn dump_yaml_judges_non_ascii_date_shapes_without_panicking() {
        let list = Yaml::Dict(vec![(
            Yaml::Str("k".into()),
            Yaml::List(
                ["2026-01-1é", "2026-01-é", "2026-01-01"]
                    .iter()
                    .map(|s| Yaml::Str((*s).to_owned()))
                    .collect(),
            ),
        )]);
        assert_eq!(
            dump_yaml(&list),
            "k:\n- 2026-01-1é\n- 2026-01-é\n- '2026-01-01'\n"
        );
    }

    #[test]
    fn dump_yaml_folds_long_scalars_and_renders_floats() {
        let doc = Yaml::Dict(vec![
            (Yaml::Str("desc".into()), Yaml::Str("word ".repeat(30))),
            (
                Yaml::Str("url".into()),
                Yaml::Str(format!("https://example.com/{}", "a".repeat(120))),
            ),
            (
                Yaml::Str("spaced".into()),
                Yaml::Str(format!("{} {}", "x".repeat(60), "y".repeat(60))),
            ),
        ]);
        assert_eq!(
            dump_yaml(&doc),
            format!(
                "desc: 'word word word word word word word word word word word word word word word word word word word\n  word word word word word word word word word word word '\nurl: https://example.com/{}\nspaced: {} {}\n",
                "a".repeat(120), "x".repeat(60), "y".repeat(60)
            )
        );
        let floats = Yaml::Dict(vec![(
            Yaml::Str("f".into()),
            Yaml::List(vec![
                Yaml::Float(1.0),
                Yaml::Float(0.1),
                Yaml::Float(1e-7),
                Yaml::Float(1e21),
                Yaml::Float(f64::INFINITY),
                Yaml::Float(-0.0),
                Yaml::Float(100.0),
                Yaml::Float(12345678.9),
            ]),
        )]);
        assert_eq!(
            dump_yaml(&floats),
            "f:\n- 1.0\n- 0.1\n- 1.0e-07\n- 1.0e+21\n- .inf\n- -0.0\n- 100.0\n- 12345678.9\n"
        );
        let keys = Yaml::Dict(vec![
            (Yaml::Int(123), Yaml::Str("int-key".into())),
            (Yaml::Str("yes".into()), Yaml::Str("bool-like key".into())),
            (Yaml::Str("a b".into()), Yaml::Str("spaced key".into())),
            (Yaml::Str("".into()), Yaml::Str("empty key".into())),
        ]);
        assert_eq!(
            dump_yaml(&keys),
            "123: int-key\n'yes': bool-like key\na b: spaced key\n? ''\n: empty key\n"
        );
    }
}
