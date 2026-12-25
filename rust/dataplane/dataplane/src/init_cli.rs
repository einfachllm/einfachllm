//! `einfachllm init`: a guided first setup for a local install.
//!
//! It asks two things — which admin-UI pages to show and which one provider to
//! connect — and writes the seed document `serve` imports on its first start.
//! It never edits an existing setup: the seed is read once, so changing it
//! afterwards would look like it worked and do nothing.
//!
//! Every answer has a flag. Without a terminal a missing answer is an error
//! that names the flag, never a guess. A provider key is not one of the flags:
//! argv is readable by every local process and lands in the shell history. It
//! is typed unechoed or read from a named environment variable, checked
//! against the provider, and kept in the owner-only local secret store.

use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use einfachllm_core::config::loader::{self, GATEWAY_FILE, SPLIT_FILES};
use einfachllm_core::config::local_secrets;
use einfachllm_core::config::schema::{ADMIN_PAGES, LOCKED_ADMIN_PAGES};

use crate::bootstrap;
use crate::cli::InitArgs;

/// What the "single" set leaves out: everything about other people, and the
/// hardware inventory. The admin UI offers the same sets (`USAGE_SETS` in
/// `frontend/src/lib/pages.ts`; its test reads these lists).
const SINGLE_HIDDEN: &[&str] = &[
    "hardware",
    "governance",
    "orgs",
    "users",
    "teams",
    "policies",
    "audit",
    "compliance",
];
/// What the "team" set leaves out: what one team on one machine rarely needs.
const TEAM_HIDDEN: &[&str] = &["hardware", "orgs", "compliance"];

/// Matches of a search shown at once; the providers list hundreds of models.
const SHOWN: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Catalog {
    /// Ollama's own `/api/tags`.
    Ollama,
    /// The OpenAI list shape: ids only.
    OpenAi,
    /// OpenRouter: ids with prices in USD per token.
    OpenRouter,
    /// OpenCode: ids with prices in USD per 1M tokens, and per model the
    /// protocols it is served over.
    OpenCode,
}

struct Preset {
    id: &'static str,
    label: &'static str,
    region: &'static str,
    /// Provider base URL, without `/v1` like every provider record.
    base_url: &'static str,
    catalog: Catalog,
    catalog_path: &'static str,
    /// Where a key is checked without spending anything. `None` = no key.
    key_path: Option<&'static str>,
}

const PRESETS: &[Preset] = &[
    Preset {
        id: "ollama",
        label: "Ollama",
        region: "local",
        base_url: bootstrap::OLLAMA_URL,
        catalog: Catalog::Ollama,
        catalog_path: "/api/tags",
        key_path: None,
    },
    Preset {
        id: "lmstudio",
        label: "LM Studio",
        region: "local",
        base_url: "http://localhost:1234",
        catalog: Catalog::OpenAi,
        catalog_path: "/v1/models",
        key_path: None,
    },
    Preset {
        id: "openrouter",
        label: "OpenRouter",
        region: "north_america",
        base_url: "https://openrouter.ai/api",
        catalog: Catalog::OpenRouter,
        catalog_path: "/v1/models",
        key_path: Some("/v1/key"),
    },
    Preset {
        id: "opencode",
        label: "OpenCode Zen",
        region: "north_america",
        base_url: "https://opencode.ai/inference/openai",
        catalog: Catalog::OpenCode,
        // The catalog sits beside the per-protocol roots, not below them.
        catalog_path: "/../v1/models",
        key_path: Some("/v1/models"),
    },
];

impl Preset {
    fn local(&self) -> bool {
        self.region == "local"
    }
}

/// One model the provider offers, with what its catalog says about it.
#[derive(Clone, Debug, Default, PartialEq)]
struct Model {
    id: String,
    input_price: Option<f64>,
    output_price: Option<f64>,
    /// Declared only where leaving it out would route wrongly.
    capabilities: Vec<&'static str>,
}

/// USD per 1M tokens, without binary noise; a negative price means "varies".
fn price(value: f64) -> Option<f64> {
    (value.is_finite() && value >= 0.0).then(|| (value * 1e6).round() / 1e6)
}

fn parse_catalog(catalog: Catalog, payload: &Value) -> Vec<Model> {
    let list = match catalog {
        Catalog::Ollama => payload.get("models"),
        _ => payload.get("data"),
    };
    let items = list.and_then(Value::as_array).cloned().unwrap_or_default();
    let mut models: Vec<Model> = items
        .iter()
        .filter_map(|item| {
            let id = item
                .get(if catalog == Catalog::Ollama {
                    "name"
                } else {
                    "id"
                })?
                .as_str()
                .filter(|id| !id.is_empty())?
                .to_owned();
            let number = |pointer: &str| item.pointer(pointer).and_then(Value::as_f64);
            let per_token = |pointer: &str| {
                item.pointer(pointer)?
                    .as_str()?
                    .parse::<f64>()
                    .ok()
                    .and_then(|usd| price(usd * 1e6))
            };
            Some(match catalog {
                Catalog::Ollama | Catalog::OpenAi => Model {
                    id,
                    ..Model::default()
                },
                Catalog::OpenRouter => {
                    let text = item
                        .pointer("/architecture/output_modalities")
                        .and_then(Value::as_array)
                        .is_none_or(|out| out.iter().any(|m| m == "text"));
                    if !text {
                        return None;
                    }
                    Model {
                        id,
                        input_price: per_token("/pricing/prompt"),
                        output_price: per_token("/pricing/completion"),
                        capabilities: Vec::new(),
                    }
                }
                Catalog::OpenCode => {
                    // Claude, Gemini and GPT models are served over other
                    // protocols on other roots; offering them here would seed
                    // a model that can only fail.
                    item.pointer("/api/chat-completions")?;
                    if item.get("type").and_then(Value::as_str) != Some("chat") {
                        return None;
                    }
                    let mut capabilities = Vec::new();
                    for (pointer, name) in [
                        ("/capabilities/tools/supported", "tools"),
                        ("/capabilities/structured_output", "json_schema"),
                        ("/capabilities/reasoning/supported", "reasoning"),
                    ] {
                        if item.pointer(pointer) == Some(&Value::Bool(true)) {
                            capabilities.push(name);
                        }
                    }
                    if item
                        .pointer("/modalities/input")
                        .and_then(Value::as_array)
                        .is_some_and(|input| input.iter().any(|m| m == "image"))
                    {
                        capabilities.push("vision");
                    }
                    Model {
                        id,
                        input_price: number("/cost/text/input/price").and_then(price),
                        output_price: number("/cost/text/output/price").and_then(price),
                        capabilities,
                    }
                }
            })
        })
        .collect();
    models.sort_by(|a, b| a.id.cmp(&b.id));
    models.dedup_by(|a, b| a.id == b.id);
    models
}

fn client(timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        // A redirect must not carry the key to another host.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("cannot build the HTTP client: {err}"))
}

fn fetch_models(preset: &Preset, base_url: &str, timeout: Duration) -> Result<Vec<Model>, String> {
    let url = format!("{base_url}{}", preset.catalog_path);
    let failed = |why: String| format!("{} did not list its models at {url}: {why}", preset.label);
    let response = client(timeout)?
        .get(&url)
        .send()
        .map_err(|err| failed(err.without_url().to_string()))?;
    if !response.status().is_success() {
        return Err(failed(format!("HTTP {}", response.status().as_u16())));
    }
    let payload: Value = response
        .json()
        .map_err(|_| failed("the answer is not JSON".to_owned()))?;
    Ok(parse_catalog(preset.catalog, &payload))
}

/// Whether the provider takes this key. `Ok(false)`: it did not refuse it,
/// but did not confirm it either.
fn check_key(preset: &Preset, base_url: &str, path: &str, key: &str) -> Result<bool, String> {
    let mut bearer = reqwest::header::HeaderValue::from_str(&format!("Bearer {key}"))
        .map_err(|_| "the key contains characters no provider key has".to_owned())?;
    bearer.set_sensitive(true);
    let status = client(Duration::from_secs(15))?
        .get(format!("{base_url}{path}"))
        .header(reqwest::header::AUTHORIZATION, bearer)
        .send()
        .map_err(|err| format!("{} is not reachable: {}", preset.label, err.without_url()))?
        .status();
    match status.as_u16() {
        401 | 403 => Err(format!("{} refused this key", preset.label)),
        _ => Ok(status.is_success()),
    }
}

/// The terminal, or its absence.
struct Terminal {
    interactive: bool,
}

impl Terminal {
    /// Ask one line; without a terminal, the error names the flag to pass.
    fn ask(&self, question: &str, flag: &str) -> Result<String, String> {
        self.require(flag)?;
        eprint!("{question} ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        let read = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("cannot read the answer: {err}"))?;
        if read == 0 {
            return Err("cancelled; nothing was written".to_owned());
        }
        Ok(line.trim().to_owned())
    }

    fn require(&self, flag: &str) -> Result<(), String> {
        if self.interactive {
            Ok(())
        } else {
            Err(format!("not a terminal: pass {flag}"))
        }
    }
}

/// Read one line without echoing it. Signals are taken as characters while
/// echo is off, so Ctrl-C cannot leave the shell with a silent terminal.
#[cfg(unix)]
fn read_secret(question: &str) -> Result<String, String> {
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restores the attributes read from this descriptor.
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.0) };
        }
    }
    eprint!("{question} ");
    let _ = std::io::stderr().flush();
    // SAFETY: termios is plain data that tcgetattr fills before it is read.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) } != 0 {
        return Err("cannot hide the input on this terminal; pass --provider-key-env".to_owned());
    }
    let restore = Restore(term);
    term.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
    term.c_cc[libc::VMIN] = 1;
    term.c_cc[libc::VTIME] = 0;
    // SAFETY: a valid descriptor and the attributes prepared above.
    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &term) } != 0 {
        return Err("cannot hide the input on this terminal; pass --provider-key-env".to_owned());
    }
    let mut secret = Vec::new();
    let outcome = loop {
        let mut byte = 0u8;
        // SAFETY: reads at most one byte into a one-byte buffer.
        let n = unsafe { libc::read(libc::STDIN_FILENO, (&raw mut byte).cast(), 1) };
        match (n, byte) {
            (1, b'\n' | b'\r') => break Ok(()),
            // Ctrl-C and Ctrl-D.
            (1, 3 | 4) => break Err("cancelled; nothing was written".to_owned()),
            // Backspace and Ctrl-U.
            (1, 8 | 127) => {
                secret.pop();
            }
            (1, 21) => secret.clear(),
            (1, _) => secret.push(byte),
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => break Err("cannot read the key".to_owned()),
        }
    };
    drop(restore);
    eprintln!();
    outcome?;
    String::from_utf8(secret)
        .map(|s| s.trim().to_owned())
        .map_err(|_| "the key is not valid text".to_owned())
}

#[cfg(not(unix))]
fn read_secret(_question: &str) -> Result<String, String> {
    Err("typing a key is not supported on this system; pass --provider-key-env NAME".to_owned())
}

fn hideable() -> impl Iterator<Item = &'static str> {
    ADMIN_PAGES
        .iter()
        .copied()
        .filter(|page| !LOCKED_ADMIN_PAGES.contains(page))
}

/// `--pages`: a set (`personal` and `everything` are the earlier names), or the pages to show as a comma-separated list.
fn hidden_pages(choice: &str) -> Result<Vec<&'static str>, String> {
    match choice {
        "single" | "personal" => return Ok(SINGLE_HIDDEN.to_vec()),
        "team" => return Ok(TEAM_HIDDEN.to_vec()),
        "enterprise" | "everything" => return Ok(Vec::new()),
        _ => {}
    }
    let shown: Vec<&str> = choice
        .split(',')
        .map(str::trim)
        .filter(|page| !page.is_empty())
        .collect();
    if let Some(unknown) = shown.iter().find(|page| !ADMIN_PAGES.contains(page)) {
        return Err(format!(
            "unknown page '{unknown}': use single, team, enterprise, or a list of {}",
            ADMIN_PAGES.join(", ")
        ));
    }
    Ok(hideable().filter(|page| !shown.contains(page)).collect())
}

fn choose_pages(term: &Terminal, flag: Option<&str>) -> Result<Vec<&'static str>, String> {
    if let Some(choice) = flag {
        return hidden_pages(choice);
    }
    if !term.interactive {
        return Ok(Vec::new());
    }
    eprintln!("Who uses this gateway? This sets the pages the admin UI shows.");
    eprintln!("You can change it later in Settings.");
    eprintln!("  1) Single       just you: models, keys, usage and playground");
    eprintln!("  2) Team         one team: adds users, teams, policies, governance and audit");
    eprintln!(
        "  3) Enterprise   everything: adds organizations, compliance and hardware (default)"
    );
    eprintln!("  4) Pick         page by page");
    loop {
        match term.ask("Pages [3]:", "--pages")?.as_str() {
            "1" => return hidden_pages("single"),
            "2" => return hidden_pages("team"),
            "" | "3" => return hidden_pages("enterprise"),
            "4" => break,
            _ => eprintln!("Enter 1, 2, 3 or 4."),
        }
    }
    let mut hidden = Vec::new();
    for page in hideable() {
        loop {
            match term
                .ask(&format!("  Show {page}? [Y/n]"), "--pages")?
                .to_lowercase()
                .as_str()
            {
                "" | "y" | "yes" => break,
                "n" | "no" => {
                    hidden.push(page);
                    break;
                }
                _ => eprintln!("  Enter y or n."),
            }
        }
    }
    Ok(hidden)
}

fn choose_provider(term: &Terminal, flag: Option<&str>) -> Result<&'static Preset, String> {
    let ids = || PRESETS.iter().map(|p| p.id).collect::<Vec<_>>().join(", ");
    if let Some(id) = flag {
        return PRESETS
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("unknown provider '{id}': use one of {}", ids()));
    }
    term.require(&format!("--provider ({})", ids()))?;
    eprintln!("\nWhich provider should the gateway use first? Add more later in the admin UI.");
    for (i, preset) in PRESETS.iter().enumerate() {
        let note = if preset.local() {
            match fetch_models(preset, preset.base_url, Duration::from_secs(1)) {
                Ok(models) => format!("local, running, {} model(s)", models.len()),
                Err(_) => "local, not running".to_owned(),
            }
        } else {
            "cloud in North America, needs a key".to_owned()
        };
        eprintln!("  {}) {:<13} {note}", i + 1, preset.label);
    }
    loop {
        let answer = term.ask("Provider:", "--provider")?;
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| PRESETS.get(n.checked_sub(1)?))
            .or_else(|| PRESETS.iter().find(|p| p.id == answer));
        match picked {
            Some(preset) => return Ok(preset),
            None => eprintln!("Enter a number from 1 to {}.", PRESETS.len()),
        }
    }
}

/// The key and, where this system has no local secret store, the environment
/// reference that stands in for it.
fn obtain_key(
    term: &Terminal,
    args: &InitArgs,
    preset: &Preset,
    base_url: &str,
    path: &str,
) -> Result<String, String> {
    let check = |key: &str| -> Result<(), String> {
        if !check_key(preset, base_url, path, key)? {
            eprintln!(
                "{} accepted the request but did not confirm the key.",
                preset.label
            );
        }
        Ok(())
    };
    if let Some(name) = &args.provider_key_env {
        let key = std::env::var(name)
            .ok()
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .ok_or_else(|| format!("the environment variable {name} is not set"))?;
        check(&key)?;
        return Ok(key);
    }
    term.require("--provider-key-env NAME")?;
    loop {
        let key = read_secret(&format!("{} API key (hidden):", preset.label))?;
        if key.is_empty() {
            eprintln!("The key is empty. Press Ctrl-C to cancel.");
            continue;
        }
        match check(&key) {
            Ok(()) => return Ok(key),
            Err(err) => eprintln!("{err}. Try again, or press Ctrl-C to cancel."),
        }
    }
}

fn describe(model: &Model) -> String {
    match (model.input_price, model.output_price) {
        (Some(input), Some(output)) => {
            format!("{}  (${input} in, ${output} out per 1M tokens)", model.id)
        }
        _ => model.id.clone(),
    }
}

/// What one line typed into the model picker selects: numbers of the list
/// last shown, or one exact id. `None` = a search.
fn picked<'a>(answer: &str, shown: &[&'a Model], all: &'a [Model]) -> Option<Vec<&'a Model>> {
    if let Some(model) = all.iter().find(|m| m.id == answer) {
        return Some(vec![model]);
    }
    let mut models = Vec::new();
    for part in answer
        .split([',', ' '])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        models.push(*shown.get(part.parse::<usize>().ok()?.checked_sub(1)?)?);
    }
    (!models.is_empty()).then_some(models)
}

fn choose_models(
    term: &Terminal,
    args: &InitArgs,
    preset: &Preset,
    all: &[Model],
) -> Result<Vec<Model>, String> {
    if !args.models.is_empty() {
        let mut chosen: Vec<Model> = Vec::new();
        for id in &args.models {
            let model = all.iter().find(|m| &m.id == id).ok_or_else(|| {
                format!("{} does not offer '{id}' over this protocol", preset.label)
            })?;
            if !chosen.contains(model) {
                chosen.push(model.clone());
            }
        }
        return Ok(chosen);
    }
    if preset.local() && !term.interactive {
        return Ok(all.to_vec());
    }
    term.require("--model ID (repeatable)")?;
    eprintln!("\n{} offers {} model(s).", preset.label, all.len());
    let mut shown: Vec<&Model> = all.iter().take(SHOWN).collect();
    let mut total = all.len();
    let mut chosen: Vec<Model> = Vec::new();
    loop {
        for (i, model) in shown.iter().enumerate() {
            eprintln!("  {:>2}) {}", i + 1, describe(model));
        }
        if total > shown.len() {
            eprintln!("      … {} more: type part of a name", total - shown.len());
        }
        loop {
            let hint = match (chosen.is_empty(), preset.local()) {
                (true, true) => "Numbers, or Enter for all:",
                (true, false) => "Numbers, or text to search:",
                (false, _) => "More numbers or text, Enter when done:",
            };
            let answer = term.ask(hint, "--model")?;
            if answer.is_empty() {
                if !chosen.is_empty() {
                    return Ok(chosen);
                }
                if preset.local() {
                    return Ok(all.to_vec());
                }
                eprintln!("Pick at least one model.");
                continue;
            }
            if let Some(models) = picked(&answer, &shown, all) {
                for model in models {
                    if !chosen.contains(model) {
                        chosen.push(model.clone());
                    }
                }
                let ids: Vec<&str> = chosen.iter().map(|m| m.id.as_str()).collect();
                eprintln!("Selected: {}", ids.join(", "));
                continue;
            }
            let needle = answer.to_lowercase();
            let hits: Vec<&Model> = all
                .iter()
                .filter(|m| m.id.to_lowercase().contains(&needle))
                .collect();
            if hits.is_empty() {
                eprintln!("No model matches '{answer}'.");
                continue;
            }
            total = hits.len();
            shown = hits.into_iter().take(SHOWN).collect();
            break;
        }
    }
}

/// The seed document for these answers.
fn render(
    preset: &Preset,
    base_url: &str,
    key_reference: Option<&str>,
    models: &[Model],
    hidden: &[&str],
) -> String {
    let quote = bootstrap::yaml_scalar;
    let mut provider = format!(
        "    - id: {}\n      type: {}\n      region: {}\n      base_url: {}\n",
        preset.id,
        if preset.local() { "local" } else { "cloud" },
        preset.region,
        quote(base_url)
    );
    if let Some(reference) = key_reference {
        let _ = writeln!(provider, "      api_key: {}", quote(reference));
    }
    let mut entries = String::new();
    for model in models {
        let id = quote(&model.id);
        let _ = write!(
            entries,
            "    - name: {id}\n      provider: {}\n      upstream_model: {id}\n",
            preset.id
        );
        for (field, value) in [
            ("input_price", model.input_price),
            ("output_price", model.output_price),
        ] {
            if let Some(value) = value {
                let _ = writeln!(entries, "      {field}: {value}");
            }
        }
        if !model.capabilities.is_empty() {
            let _ = writeln!(
                entries,
                "      capabilities: [{}]",
                model.capabilities.join(", ")
            );
        }
    }
    let priced = models.iter().any(|m| m.input_price.is_some());
    bootstrap::render_seed(&provider, &entries, hidden, priced.then_some("USD"))
}

fn refuse_existing(data_dir: &Path, config_dir: &Path) -> Result<(), String> {
    if loader::runtime_env("DATABASE_URL").is_some_and(|url| !url.is_empty()) {
        return Err(
            "init sets up a local install with its own SQLite database, but DATABASE_URL is \
             set. Unset it, or start the gateway and use the setup page of the admin UI."
                .to_owned(),
        );
    }
    let existing = std::iter::once(config_dir.join(GATEWAY_FILE))
        .chain(SPLIT_FILES.iter().map(|name| config_dir.join(name)))
        .chain(std::iter::once(data_dir.join(bootstrap::DB_FILE)))
        .find(|path| path.exists());
    match existing {
        Some(path) => Err(format!(
            "already set up: {} exists, and init never changes an existing setup.\n\
             Run `einfachllm serve` and add providers in the admin UI, or pass --data-dir \
             for a separate install.",
            path.display()
        )),
        None => Ok(()),
    }
}

/// Write the seed and prove it loads. A file this call created is removed
/// again if it does not, so a retry finds the directory as it was.
fn write_seed(config_dir: &Path, document: &str) -> Result<PathBuf, String> {
    bootstrap::create_dir_private(config_dir)
        .map_err(|err| format!("cannot create {}: {err}", config_dir.display()))?;
    let path = config_dir.join(GATEWAY_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
    let written = file
        .write_all(document.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("cannot write {}: {err}", path.display()))
        .and_then(|()| loader::load_config(&config_dir.to_string_lossy()).map(|_| ()));
    if let Err(err) = written {
        let _ = std::fs::remove_file(&path);
        return Err(err);
    }
    Ok(path)
}

pub fn run(args: &InitArgs) -> Result<(), String> {
    let data_dir = args
        .data_dir
        .as_deref()
        .map(bootstrap::expand_user)
        .unwrap_or_else(bootstrap::default_data_dir);
    let config_dir = bootstrap::config_dir(&data_dir);
    refuse_existing(&data_dir, &config_dir)?;
    let term = Terminal {
        interactive: std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
    };

    let hidden = choose_pages(&term, args.pages.as_deref())?;
    let preset = choose_provider(&term, args.provider.as_deref())?;
    let base_url = match &args.provider_url {
        Some(_) if !preset.local() => {
            return Err("--provider-url applies to ollama and lmstudio only".to_owned());
        }
        Some(url) => {
            let url = url.trim_end_matches('/');
            url.strip_suffix("/v1").unwrap_or(url).to_owned()
        }
        None => preset.base_url.to_owned(),
    };
    let key = match preset.key_path {
        Some(path) => Some(obtain_key(&term, args, preset, &base_url, path)?),
        None if args.provider_key_env.is_some() => {
            return Err(format!("{} takes no key here", preset.label));
        }
        None => None,
    };
    let all = fetch_models(preset, &base_url, Duration::from_secs(15)).map_err(|err| {
        if preset.local() {
            format!("{err}\nStart {} and run init again.", preset.label)
        } else {
            err
        }
    })?;
    if all.is_empty() {
        return Err(format!(
            "{} has no model yet: load one there, then run init again",
            preset.label
        ));
    }
    let models = choose_models(&term, args, preset, &all)?;

    bootstrap::create_dir_private(&data_dir)
        .map_err(|err| format!("cannot create {}: {err}", data_dir.display()))?;
    let secrets_dir = bootstrap::secrets_dir(&data_dir);
    loader::set_runtime_env("EINFACHLLM_SECRET_DIR", &secrets_dir);
    // Rolled back when dropped, so a failed write leaves no orphaned key.
    let mut stored = None;
    let reference = match &key {
        None => None,
        Some(key) if cfg!(unix) => {
            bootstrap::create_dir_private(&secrets_dir)
                .map_err(|err| format!("cannot create {}: {err}", secrets_dir.display()))?;
            let secret = local_secrets::store_in(&secrets_dir, key)?;
            let reference = secret.reference();
            stored = Some(secret);
            Some(reference)
        }
        // No owner-only store here: the key stays in the environment.
        Some(_) => args
            .provider_key_env
            .as_ref()
            .map(|name| format!("${{{name}}}")),
    };
    let document = render(preset, &base_url, reference.as_deref(), &models, &hidden);
    let path = write_seed(&config_dir, &document)?;
    if let Some(secret) = stored {
        secret.persist();
    }

    println!("Created {}", path.display());
    println!("  provider  {} ({})", preset.label, preset.region);
    println!("  models    {}", models.len());
    if key.is_some() && cfg!(unix) {
        println!("  key       stored in {}", secrets_dir.display());
    }
    if models.iter().any(|m| m.input_price.is_some()) {
        println!("  prices    from the provider's list, in USD; check them on the Models page");
    }
    let suffix = match &args.data_dir {
        Some(dir) => format!(" --data-dir {}", dir.display()),
        None => String::new(),
    };
    println!("\nStart the gateway with:\n  einfachllm serve{suffix}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn opencode_offers_only_what_chat_completions_serves() {
        let models = parse_catalog(
            Catalog::OpenCode,
            &json!({"data": [
                {"id": "claude", "type": "chat", "api": {"messages": {}}},
                {"id": "clip", "type": "video", "api": {"chat-completions": {}}},
                {"id": "open", "type": "chat", "api": {"chat-completions": {}},
                 "capabilities": {"tools": {"supported": true}, "structured_output": false},
                 "modalities": {"input": ["text", "image"]},
                 "cost": {"text": {"input": {"price": 1.74}, "output": {"price": 3.48}}}}
            ]}),
        );
        assert_eq!(
            models,
            vec![Model {
                id: "open".into(),
                input_price: Some(1.74),
                output_price: Some(3.48),
                capabilities: vec!["tools", "vision"],
            }]
        );
    }

    #[test]
    fn openrouter_prices_become_per_million_and_a_variable_price_stays_open() {
        let models = parse_catalog(
            Catalog::OpenRouter,
            &json!({"data": [
                {"id": "b", "pricing": {"prompt": "0.000000084", "completion": "0.00000024"}},
                {"id": "a", "pricing": {"prompt": "-1", "completion": "-1"}},
                {"id": "img", "architecture": {"output_modalities": ["image"]}}
            ]}),
        );
        assert_eq!(models.len(), 2);
        assert_eq!((models[0].id.as_str(), models[0].input_price), ("a", None));
        assert_eq!(models[1].input_price, Some(0.084));
        assert_eq!(models[1].output_price, Some(0.24));
    }

    #[test]
    fn a_cloud_seed_loads_with_its_key_reference_prices_and_hidden_pages() {
        let dir = std::env::temp_dir().join(format!("einfachllm-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let preset = PRESETS.iter().find(|p| p.id == "opencode").unwrap();
        let model = Model {
            id: "open".into(),
            input_price: Some(1.74),
            output_price: Some(3.48),
            capabilities: vec!["tools"],
        };
        // HOME stands in for a secret reference that resolves everywhere.
        let document = render(
            preset,
            preset.base_url,
            Some("${HOME}"),
            &[model],
            SINGLE_HIDDEN,
        );
        let path = write_seed(&dir, &document).expect("loads");
        assert!(write_seed(&dir, &document).is_err(), "never overwrites");
        let config = loader::load_config(&dir.to_string_lossy()).expect("config");
        assert_eq!(config.settings.currency, "USD");
        let mut hidden = SINGLE_HIDDEN.to_vec();
        hidden.sort_unstable();
        assert_eq!(config.settings.admin_hidden_pages, hidden);
        assert_eq!(config.models.models[0].input_price, Some(1.74));
        assert!(std::fs::read_to_string(path).unwrap().contains("${HOME}"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn page_choices_never_hide_a_locked_page() {
        for preset in ["single", "team", "enterprise", "dashboard", "models"] {
            let hidden = hidden_pages(preset).expect(preset);
            assert!(hidden.iter().all(|p| ADMIN_PAGES.contains(p)), "{preset}");
            assert!(
                hidden.iter().all(|p| !LOCKED_ADMIN_PAGES.contains(p)),
                "{preset}"
            );
        }
        // Each set contains the one before it, and the earlier names still work.
        let single = hidden_pages("single").unwrap();
        assert!(TEAM_HIDDEN.iter().all(|page| single.contains(page)));
        assert!(hidden_pages("enterprise").unwrap().is_empty());
        assert_eq!(hidden_pages("personal").unwrap(), single);
        assert_eq!(hidden_pages("everything").unwrap(), Vec::<&str>::new());
        assert!(!hidden_pages("dashboard, mcp").unwrap().contains(&"mcp"));
        assert!(hidden_pages("dashboard,nope").unwrap_err().contains("nope"));
    }

    #[test]
    fn the_picker_takes_numbers_and_exact_ids_and_leaves_the_rest_to_search() {
        let all: Vec<Model> = ["a", "b", "4"]
            .iter()
            .map(|id| Model {
                id: (*id).to_owned(),
                ..Model::default()
            })
            .collect();
        let shown: Vec<&Model> = all.iter().take(2).collect();
        let ids = |answer: &str| {
            picked(answer, &shown, &all).map(|m| m.iter().map(|m| m.id.clone()).collect::<Vec<_>>())
        };
        assert_eq!(ids("1, 2"), Some(vec!["a".into(), "b".into()]));
        assert_eq!(ids("4"), Some(vec!["4".into()]));
        assert_eq!(ids("3"), None);
        assert_eq!(ids("0"), None);
        assert_eq!(ids("mist"), None);
    }
}
