//! The binary's command line.
//!
//! Two shapes share one parser. The bare form — `einfachllm --listen ADDR`
//! — serves a database someone else prepared (the golden test starts it
//! that way). The subcommands are the operator's: `serve`, `gateway`,
//! `migrate`, `admin`, `rollup`, `snapshot`, `health`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "einfachllm",
    version,
    about = "Self-hosted, OpenAI-compatible LLM gateway.",
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub front: FrontArgs,
}

/// The bare form's arguments: where to listen, and which peers to trust.
#[derive(Args)]
pub struct FrontArgs {
    #[arg(long, env = "DP_LISTEN", default_value = "127.0.0.1:18100")]
    pub listen: String,
    /// Peers whose X-Forwarded-* headers are kept (addresses or CIDR networks; `*` = every peer).
    #[arg(long, value_delimiter = ',')]
    pub trusted_proxies: Vec<String>,
}

#[derive(Subcommand)]
pub enum Command {
    /// bring DATABASE_URL to this binary's schema (no gateway needed)
    Migrate,
    /// move stored credentials from EINFACHLLM_MASTER_KEY to EINFACHLLM_ENCRYPTION_KEY (needs DATABASE_URL and both keys)
    Rekey,
    /// set up a local install step by step: pages to show, first provider, models
    Init(InitArgs),
    /// run the gateway locally (creates config, database and master key on first run)
    Serve(ServeArgs),
    /// run the gateway from an existing environment (containers): migrates, seeds, serves
    Gateway(GatewayArgs),
    /// manage a running gateway: keys, config, tenancy, audit
    #[command(long_about = "Admin CLI for a running einfachllm gateway.")]
    Admin(crate::admin_cli::AdminArgs),
    /// print the routing snapshot built from the config (sorted JSON; secrets resolved)
    Snapshot(SnapshotArgs),
    /// exit 0 when a running gateway answers /health (the container healthcheck)
    Health(HealthArgs),
    /// fold the closed hours of usage into the rollup table once (what the server does every interval)
    Rollup(RollupArgs),
    /// check the repository's Markdown documentation
    Docs(DocsArgs),
    /// print every route, its methods and the access class it enforces (JSON)
    Routes,
    /// sign in to a running gateway via OAuth Device Authorization (for coding agents and CLIs)
    Login(LoginArgs),
    /// print a valid OAuth access token for a gateway (auto-refreshes; compatible with Claude Code apiKeyHelper)
    Token(TokenArgs),
    /// revoke and clear the stored OAuth token for a gateway
    Logout(LogoutArgs),
    /// show the signed-in identity, effective limits and budgets
    Status(StatusArgs),
    /// list the models this credential may use
    Models(ModelsArgs),
    /// show recent usage and remaining budgets
    Usage(UsageArgs),
    /// bridge a local stdio MCP client to a remote einfachllm gateway over Streamable HTTP
    McpBridge(McpBridgeArgs),
}

#[derive(Args)]
pub struct LoginArgs {
    /// gateway base URL (e.g. https://gateway.example.com)
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// OAuth client identifier
    #[arg(long, default_value = "einfachllm-cli")]
    pub client_id: String,
    /// requested OAuth scopes
    #[arg(long, default_value = "llm mcp")]
    pub scope: String,
    /// do not automatically open the verification URL in a browser
    #[arg(long)]
    pub no_browser: bool,
}

#[derive(Args)]
pub struct TokenArgs {
    /// gateway base URL (e.g. https://gateway.example.com)
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
}

#[derive(Args)]
pub struct StatusArgs {
    /// gateway base URL
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// static API key (overrides stored OAuth token from `einfachllm login`)
    #[arg(long, env = "EINFACHLLM_API_KEY")]
    pub api_key: Option<String>,
    /// print the API response as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct ModelsArgs {
    /// gateway base URL
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// static API key (overrides stored OAuth token from `einfachllm login`)
    #[arg(long, env = "EINFACHLLM_API_KEY")]
    pub api_key: Option<String>,
    /// print the API response as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct UsageArgs {
    /// gateway base URL
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// static API key (overrides stored OAuth token from `einfachllm login`)
    #[arg(long, env = "EINFACHLLM_API_KEY")]
    pub api_key: Option<String>,
    /// usage window: 1h, 24h, 7d, 30d or all
    #[arg(long, default_value = "24h")]
    pub window: String,
    /// print the API response as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct LogoutArgs {
    /// gateway base URL (e.g. https://gateway.example.com)
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// forget the stored credential even if the gateway did not confirm its revocation
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct McpBridgeArgs {
    /// gateway base URL or full /mcp endpoint URL (e.g. https://gateway.example.com)
    #[arg(long, env = "EINFACHLLM_URL", default_value = "http://127.0.0.1:8000")]
    pub url: String,
    /// static API key (overrides stored OAuth token from `einfachllm login`)
    #[arg(long, env = "EINFACHLLM_API_KEY")]
    pub api_key: Option<String>,
    /// optional session ID forwarded as X-EinfachLLM-Session
    #[arg(long, env = "EINFACHLLM_SESSION")]
    pub session: Option<String>,
    /// optional skill identifier forwarded as EinfachLLM-Skill
    #[arg(long, env = "EINFACHLLM_SKILL")]
    pub skill: Option<String>,
    /// extra HTTP headers as "Name: Value" (repeatable)
    #[arg(long = "header")]
    pub headers: Vec<String>,
    /// disable the background GET /mcp server-notification SSE stream
    #[arg(long)]
    pub no_sse: bool,
    /// per-request HTTP timeout in seconds
    #[arg(long, default_value_t = 300)]
    pub timeout_secs: u64,
}

#[derive(Args)]
pub struct DocsArgs {
    #[command(subcommand)]
    pub command: DocsCommand,
}

#[derive(Subcommand)]
pub enum DocsCommand {
    /// report relative links that point at nothing and `#anchors` with no heading
    Check(DocsCheckArgs),
}

#[derive(Args)]
pub struct DocsCheckArgs {
    /// Markdown files or directories to check (default: docs)
    pub paths: Vec<PathBuf>,
}

#[derive(Args)]
pub struct HealthArgs {
    /// the health URL to probe
    #[arg(long, default_value = "http://127.0.0.1:8000/health")]
    pub url: String,
}

#[derive(Args)]
pub struct RollupArgs {
    /// margin behind now that stays raw (default: the config's `rollup.lag_seconds`)
    #[arg(long)]
    pub lag_seconds: Option<f64>,
}

#[derive(Args)]
pub struct SnapshotArgs {
    /// config directory (default: $EINFACHLLM_CONFIG_DIR or ./config)
    #[arg(long)]
    pub config_dir: Option<String>,
}

#[derive(Args)]
pub struct InitArgs {
    /// admin-UI pages: single, team, enterprise, or a comma-separated list to show
    #[arg(long)]
    pub pages: Option<String>,
    /// first provider: ollama, lmstudio, openrouter or opencode
    #[arg(long)]
    pub provider: Option<String>,
    /// where ollama or lmstudio listens, when it is not on its default port
    #[arg(long)]
    pub provider_url: Option<String>,
    /// environment variable that holds the provider key (never pass a key itself)
    #[arg(long, value_name = "NAME")]
    pub provider_key_env: Option<String>,
    /// model to add, by the provider's id (repeatable; default for a local provider: all)
    #[arg(long = "model", value_name = "ID")]
    pub models: Vec<String>,
    /// config, database and master key location (default: per-user OS path)
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
}

#[derive(Args)]
pub struct ServeArgs {
    /// bind address (default 127.0.0.1)
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// bind port (default 8000)
    #[arg(long, default_value_t = 8000)]
    pub port: u16,
    /// config, database and master key location (default: per-user OS path)
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// do not open the admin UI
    #[arg(long)]
    pub no_browser: bool,
}

#[derive(Args)]
pub struct GatewayArgs {
    /// bind address (default 0.0.0.0)
    #[arg(long, default_value = "0.0.0.0")]
    pub host: String,
    /// bind port (default 8000)
    #[arg(long, default_value_t = 8000)]
    pub port: u16,
}
