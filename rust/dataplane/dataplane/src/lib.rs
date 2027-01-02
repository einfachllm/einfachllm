//! einfachllm — the self-hosted, OpenAI-compatible LLM gateway, as one
//! binary. Serves the `/v1` surface, the MCP and A2A gateways, the admin API
//! and SPA, `/metrics` and `/health`, against one SQLite or Postgres
//! database. See the sibling modules for the pieces: `auth` (principal +
//! cache + LISTEN invalidation), `config` (the loaded config and the
//! snapshot built from it), `anthropic` (Messages-protocol translation),
//! `metering` (write-behind usage + budgets), `proxy` (handlers, streaming
//! tee), `metrics`, `reload` (hot reload). rust/dataplane/README.md carries
//! scope and results.
//!
//! Ways to run it:
//!
//! - **`serve`**: the local first run — data directory, seeded config,
//!   master key, schema, first API key, the banner — then the server.
//! - **`gateway`**: the container entry point — the schema is created or
//!   upgraded and an empty database's tenancy seeded, then the server.
//! - **`migrate`**: bring `DATABASE_URL` to this binary's schema and exit.
//! - **`admin …`**: the operator CLI against a running gateway.
//! - **`rollup`**, **`snapshot`**, **`docs check`**: one aggregator cycle; one
//!   snapshot build; the Markdown docs' links checked on disk.
//! - The bare form `einfachllm --listen ADDR` serves a database someone
//!   else prepared (what the golden test starts).
//!
//! There is one config: `config/einfachllm.yaml` (`EINFACHLLM_CONFIG_DIR`).
//! The loader validates it and resolves secrets, `DpConfig::from_config`
//! derives the snapshot the handlers read (resolved routes, prices,
//! credentials), and `DATABASE_URL` names the database. It is re-read on
//! `POST /admin/reload`, on SIGHUP and on a peer's `config.reload` event
//! (Postgres LISTEN), and swapped in only when its content hash changed.
//!
//! Arguments and environment:
//! - `--listen ADDR` / `DP_LISTEN`               (bare form; default `127.0.0.1:18100`)
//! - `--trusted-proxies a,b` / `FORWARDED_ALLOW_IPS` peers (addresses or CIDR
//!   networks) whose `X-Forwarded-*` headers are kept; `*` trusts every peer
//! - `EINFACHLLM_ENCRYPTION_KEY`                  encrypts stored credentials
//!   and signs sessions; without it the master key does both
//! - `EINFACHLLM_MASTER_KEY`                      required without it: the admin
//!   surface authenticates against it
//! - `EINFACHLLM_CONFIG_DIR` / `DATABASE_URL`     the config directory
//!   (default `config`) and the database (default a local SQLite file)
//! - `EINFACHLLM_SPA_DIR`                         the admin SPA build
//!   (default `frontend/dist`, `/app/static/app` in the image)
//! - `EINFACHLLM_DOCS_DIR`                        the documentation site build
//!   (default `site/.vitepress/dist`, `/app/static/docs` in the image)
//! - `DP_DB_MAX_CONNECTIONS`                      DB pool size (default 8)
//! - `DP_DB_ACQUIRE_TIMEOUT_SECS`                 longest wait for a Postgres connection (default 3)
//! - `DP_MAX_RESPONSE_BYTES`                      buffered non-streaming
//!   response cap (default 67108864)

mod a2a;

/// The delegation issuers' key-set fields, which the workload store reads.
pub(crate) fn delegation_issuer_keys(
    config: &einfachllm_core::config::DpConfig,
) -> Vec<einfachllm_core::config::snapshot::WorkloadIssuerSnapshot> {
    config
        .delegation_issuers
        .iter()
        .map(|issuer| issuer.issuer.clone())
        .collect()
}
pub mod admin_api;
mod admin_cli;
mod admin_write;
mod agents_api;
mod anthropic;
mod archive;
mod audit_api;
mod azure;
mod bedrock;
mod bootstrap;
mod budget_view;
mod cache_policy_api;
mod catalog;
mod cli;
mod client_cli;
mod config_api;
mod config_seed;
mod config_store;
mod converse;
mod costs_api;
mod credential_routes;
mod decision;
mod docs_check;
mod docs_index;
mod docs_site;
mod export_api;
pub mod extension;
mod gemini;
mod hardware_api;
mod init_cli;
mod invite_api;
mod keys_api;
mod login_cli;
mod mcp;
mod mcp_arg_api;
mod mcp_bridge;
mod mcp_modern;
mod mcp_oauth;
mod mcp_tools_api;
mod me_api;
mod messages;
mod oauth_api;
mod otel;
mod policies_api;
pub mod proxy;
mod reload;
mod response_guard;
mod responses_state;
mod responses_tools;
mod responses_translate;
pub mod route_probe;
pub mod routes;
mod routing;
mod scim_api;
mod security_headers;
mod serve;
mod session_api;
mod sessions_api;
mod setup_api;
mod skills_api;
mod spa;
mod sse;
mod sso_api;
mod stats_api;
mod stream_cache;
mod tenancy_write;
mod tool_gate;
mod tool_policy_api;

// The shared core: the pool, the snapshot, the sinks and the error envelopes
// moved into the `einfachllm-core` crate (workspace member `core`).
use einfachllm_core::auth::{spawn_revocation_listener, Db, KeyCache};
use einfachllm_core::config::{sqlx_database_url, DpConfig};
use einfachllm_core::limits::cooldowns::CooldownSync;
use einfachllm_core::limits::redis_store::RedisBucketStore;
use einfachllm_core::limits::scoped::ScopedLimiter;
use einfachllm_core::limits::session_targets::SessionTargets;
use einfachllm_core::limits::store::{AsyncBucketStore, MemoryBucketStore, ResilientBucketStore};
use einfachllm_core::{audit, metering, metrics};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio::sync::Notify;

use crate::proxy::AppState;

struct Args {
    /// The addresses the listener may bind, tried in order: one for an IP,
    /// every resolution of a hostname.
    listen: Vec<SocketAddr>,
    trusted_proxies: Vec<String>,
    /// Create or upgrade the schema and seed an empty database's tenancy
    /// before serving (`gateway`); the bare form serves a database someone
    /// else prepared.
    bootstrap_db: bool,
}

fn front_args(front: cli::FrontArgs) -> Result<Args, String> {
    Ok(Args {
        listen: vec![front
            .listen
            .parse()
            .map_err(|e| format!("bad listen address {:?}: {e}", front.listen))?],
        trusted_proxies: front
            .trusted_proxies
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        bootstrap_db: false,
    })
}

/// One limiter's store: the shared one behind the gateway's fail-open
/// wrapper, or a private per-pod map when no Redis is configured.
fn limiter_store(shared: &Option<Arc<RedisBucketStore>>) -> Box<dyn AsyncBucketStore> {
    match shared {
        None => Box::new(MemoryBucketStore::new()),
        Some(store) => Box::new(ResilientBucketStore::new(
            Box::new(SharedRef(Arc::clone(store))),
            Box::new(MemoryBucketStore::new()),
        )),
    }
}

/// Lets the three limiters share one connection to the store.
struct SharedRef(Arc<RedisBucketStore>);

impl AsyncBucketStore for SharedRef {
    fn admit<'a>(
        &'a self,
        checks: &'a [einfachllm_core::limits::store::Check],
    ) -> einfachllm_core::limits::store::BoxFuture<'a, Option<einfachllm_core::limits::store::Denial>>
    {
        self.0.admit(checks)
    }

    fn spend<'a>(
        &'a self,
        debits: &'a [einfachllm_core::limits::store::Debit],
    ) -> einfachllm_core::limits::store::BoxFuture<
        'a,
        Result<(), einfachllm_core::limits::store::StoreError>,
    > {
        self.0.spend(debits)
    }

    fn peek<'a>(
        &'a self,
        buckets: &'a [(String, i64)],
    ) -> einfachllm_core::limits::store::BoxFuture<
        'a,
        Result<Vec<f64>, einfachllm_core::limits::store::StoreError>,
    > {
        self.0.peek(buckets)
    }
}

async fn connect_db(url: &str, create_if_missing: bool) -> Result<Db, String> {
    let max_connections: u32 = env_or("DP_DB_MAX_CONNECTIONS", "8")
        .parse()
        .map_err(|e| format!("bad DP_DB_MAX_CONNECTIONS: {e}"))?;
    if url.starts_with("sqlite") {
        // Foreign keys off: SQLite's `foreign_keys` pragma defaults to OFF
        // but sqlx turns it ON, and the schema relies on OFF (a team delete
        // keeps its revoked keys as billing records, which reference the row
        // being deleted). Postgres enforces the constraints either way.
        let options = url
            .parse::<SqliteConnectOptions>()
            .map_err(|e| format!("bad sqlite URL {url:?}: {e}"))?
            .foreign_keys(false)
            .create_if_missing(create_if_missing);
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .connect_with(options)
            .await
            .map_err(|e| format!("sqlite connect failed: {e}"))?;
        Ok(Db::Sqlite(pool))
    } else if url.starts_with("postgres") {
        let raw = env_or("DP_DB_ACQUIRE_TIMEOUT_SECS", "3");
        let acquire_timeout = raw
            .parse()
            .ok()
            .filter(|secs| *secs > 0)
            .map(std::time::Duration::from_secs)
            .ok_or_else(|| format!("bad DP_DB_ACQUIRE_TIMEOUT_SECS: {raw:?}"))?;
        // The database may still be starting next to this process, so boot
        // waits for it with sqlx's own 30 s; only then does a request's
        // short limit apply.
        connect_pg_pool(url, 1).await?.close().await;
        Ok(Db::Postgres(request_pg_pool(
            pg_connect_options(url)?,
            max_connections,
            acquire_timeout,
        )))
    } else {
        Err(format!("unsupported database URL scheme in {url:?}"))
    }
}

fn pg_connect_options(url: &str) -> Result<PgConnectOptions, String> {
    // Every session in UTC: `date_trunc` and `to_char` render a
    // timestamptz in the session's zone, and the rollup's bucket keys,
    // its watermark and the stats windows are all UTC. A server whose
    // `timezone` is anything else would key rolled-up hours two hours
    // off the raw tail and merge them wrong.
    let mut options = url
        .parse::<PgConnectOptions>()
        .map_err(|e| format!("bad postgres URL: {e}"))?
        .options([("TimeZone", "UTC")]);
    // Optional override for PgBouncer < 1.21 in transaction-pooling mode
    // (`DP_DB_STATEMENT_CACHE_CAPACITY=0`).
    if let Ok(raw) = std::env::var("DP_DB_STATEMENT_CACHE_CAPACITY") {
        let cap: usize = raw
            .parse()
            .map_err(|e| format!("bad DP_DB_STATEMENT_CACHE_CAPACITY: {e}"))?;
        options = options.statement_cache_capacity(cap);
    }
    Ok(options)
}

async fn connect_pg_pool(url: &str, max_connections: u32) -> Result<sqlx::PgPool, String> {
    let options = pg_connect_options(url)?;
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .map_err(|e| format!("postgres connect failed: {e}"))
}

/// The pool requests share. `acquire_timeout` bounds how long one waits for a
/// connection, a new one being opened included: while the database is down
/// every request that needs it fails after this long instead of piling up.
fn request_pg_pool(
    options: PgConnectOptions,
    max_connections: u32,
    acquire_timeout: std::time::Duration,
) -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout)
        .connect_lazy_with(options)
}

/// Dedicated small Postgres pool for the background writers (usage, spend
/// deltas, audit, retained content, response owners) so request-path read
/// spikes on the main pool cannot starve `pool.begin()`. It keeps sqlx's 30 s
/// acquire timeout: a writer drops its batch after three failed attempts, and
/// must outlast an outage a request should not wait for.
/// SQLite reuses the shared pool (a second SQLite pool to the same file risks
/// `SQLITE_BUSY` and breaks `:memory:` databases).
async fn connect_metering_db(url: &str, shared: &Arc<Db>) -> Result<Arc<Db>, String> {
    match shared.as_ref() {
        Db::Sqlite(_) => Ok(shared.clone()),
        Db::Postgres(_) => {
            let max_connections: u32 = env_or("DP_DB_METERING_CONNECTIONS", "2")
                .parse()
                .map_err(|e| format!("bad DP_DB_METERING_CONNECTIONS: {e}"))?;
            if max_connections == 0 {
                return Ok(shared.clone());
            }
            Ok(Arc::new(Db::Postgres(
                connect_pg_pool(url, max_connections).await?,
            )))
        }
    }
}

fn env_or(name: &str, default: &str) -> String {
    einfachllm_core::config::loader::runtime_env(name).unwrap_or_else(|| default.to_owned())
}

/// The S3 client the archives PUT through.
///
/// Credentials are optional on purpose: the gateway passes them to boto3 only
/// when *both* are set and otherwise lets boto3 resolve the ambient chain, so
/// a deployment on an instance role configures no keys in YAML and must keep
/// working here too.
async fn s3_client(cfg: &einfachllm_core::config::snapshot::S3Archive) -> aws_sdk_s3::Client {
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
    if let Some(region) = cfg.region.clone() {
        loader = loader.region(aws_config::Region::new(region));
    }
    if let (Some(key), Some(secret)) = (cfg.access_key_id.clone(), cfg.secret_access_key.clone()) {
        loader = loader.credentials_provider(aws_sdk_s3::config::Credentials::new(
            key,
            secret,
            None,
            None,
            "einfachllm-config",
        ));
    }
    let shared = loader.load().await;
    let mut builder = aws_sdk_s3::config::Builder::from(&shared);
    if let Some(endpoint) = cfg.endpoint_url.clone() {
        // A MinIO/Ceph endpoint needs path-style addressing; AWS ignores it.
        builder = builder.endpoint_url(endpoint).force_path_style(true);
    }
    aws_sdk_s3::Client::from_conf(builder.build())
}

/// The retention windows the snapshot configures, as the gateway builds them
///: the chained audit table by id prefix and capped by the
/// archive watermark, everything else by plain timestamp.
fn retention_policies(cfg: &DpConfig) -> Vec<einfachllm_core::retention::Policy> {
    use einfachllm_core::retention::Policy;
    let mut policies = Vec::new();
    if let Some(days) = cfg.audit_retention_days {
        policies.push(Policy {
            table: "audit_logs",
            purge_action: "audit.purge",
            retention_days: days,
            prefix_by_id: true,
            archive_watermark: cfg.audit_archive_enabled.then_some("s3_audit_archive"),
            pseudonymize: None,
        });
    }
    if let Some(days) = cfg.inference_retention_days {
        policies.push(Policy {
            table: "inference_audit",
            purge_action: "inference_audit.purge",
            retention_days: days,
            prefix_by_id: false,
            archive_watermark: None,
            pseudonymize: None,
        });
        // The commands of an opted-in caller's tool calls are content too.
        policies.push(Policy {
            table: "tool_results",
            purge_action: "tool_results.clear_commands",
            retention_days: days,
            prefix_by_id: false,
            archive_watermark: None,
            pseudonymize: Some(einfachllm_core::retention::Pseudonymize {
                column: "command",
                ts_column: "ts",
                key: "id",
                own_lock: true,
            }),
        });
    }
    if let Some(days) = cfg.usage_retention_days {
        // One window for every usage fact table.
        // Chain nodes too (Stage C, C10): their ids and handles are
        // gateway-random, so deleting one reopens nothing.
        for (table, purge_action) in [
            ("usage_logs", "usage.purge"),
            ("tool_call_logs", "tool_calls.purge"),
            ("tool_results", "tool_results.purge"),
            ("a2a_chains", "a2a_chains.purge"),
        ] {
            policies.push(Policy {
                table,
                purge_action,
                retention_days: days,
                prefix_by_id: false,
                archive_watermark: None,
                pseudonymize: None,
            });
        }
        // The A2A task ledger is the ownership record and is never deleted;
        // on the same window its creating key, the personal part, goes.
        policies.push(Policy {
            table: "a2a_tasks",
            purge_action: "a2a_tasks.pseudonymize",
            retention_days: days,
            prefix_by_id: false,
            archive_watermark: None,
            pseudonymize: Some(einfachllm_core::retention::Pseudonymize {
                column: "api_key_id",
                ts_column: "created_at",
                key: "agent_id, task_id",
                own_lock: false,
            }),
        });
    }
    policies
}

/// Re-read the config on SIGHUP and on a peer's `config.reload` event
/// (Postgres LISTEN); `POST /admin/reload` applies inline. A config that
/// fails to load keeps the running one; an unchanged hash is a no-op.
fn spawn_config_reload(state: Arc<AppState>, reload_signal: Arc<Notify>) {
    tokio::spawn(async move {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // A pod that cannot register the signal handler still has to serve
        // the peer events: losing this task would leave it on its boot config
        // for the life of the process, with no TTL to fall back on.
        let mut hangup = hangup_signal();
        loop {
            // SIGHUP reloads the cluster, a peer's event only this pod.
            let (broadcast, force) = match hangup.as_mut() {
                Some(hangup) => tokio::select! {
                    _ = hangup.recv() => (true, true),
                    _ = reload_signal.notified() => (false, true),
                    _ = poll.tick() => (false, false),
                },
                None => tokio::select! {
                    _ = reload_signal.notified() => (false, true),
                    _ = poll.tick() => (false, false),
                },
            };
            reload::reload_from_database(&state, broadcast, force).await;
        }
    });
}

#[cfg(unix)]
fn hangup_signal() -> Option<tokio::signal::unix::Signal> {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(hangup) => Some(hangup),
        Err(err) => {
            eprintln!("SIGHUP handler unavailable ({err}); peer reloads still apply");
            None
        }
    }
}

/// No SIGHUP off unix: `POST /admin/reload` and peer events still apply.
/// The receiver type only lends the `recv` the reload loop selects on.
#[cfg(not(unix))]
fn hangup_signal() -> Option<tokio::sync::mpsc::UnboundedReceiver<()>> {
    None
}

/// `einfachllm migrate`: bring `DATABASE_URL` to this binary's schema
///. Needs no config — it is what the migrations init container,
/// `serve` and `gateway` run before anything else.
async fn migrate_command(extensions: &extension::Extensions) -> Result<(), String> {
    let raw = env_or("DATABASE_URL", reload::DEFAULT_DATABASE_URL);
    let db = connect_db(&sqlx_database_url(&raw)?, true).await?;
    match einfachllm_core::schema::migrate(&db).await {
        Ok(einfachllm_core::schema::Outcome::Created) => {
            println!(
                "schema: created at revision {}",
                einfachllm_core::schema::revision()
            );
        }
        Ok(einfachllm_core::schema::Outcome::UpToDate) => {
            println!("schema: up to date");
        }
        Ok(einfachllm_core::schema::Outcome::Applied(ids)) => {
            println!(
                "schema: applied {} migration(s), now at revision {}",
                ids.len(),
                ids.last().unwrap_or(&"")
            );
        }
        Err(err) => return Err(format!("schema: {err}")),
    }
    extensions.migrate(&db).await?;
    if !extensions.is_empty() {
        println!("extensions: migrated {}", extensions.ids().join(", "));
    }
    Ok(())
}

/// `einfachllm rekey`: encrypt everything stored under the master key with
/// `EINFACHLLM_ENCRYPTION_KEY` instead. An error when something in use could
/// not be moved: then the master key must stay.
async fn rekey_command() -> Result<(), String> {
    use einfachllm_core::server_keys;
    let (Some(master), Some(encryption)) =
        (server_keys::master_key(), server_keys::encryption_key())
    else {
        return Err(
            "rekey needs both EINFACHLLM_MASTER_KEY (the key the values are stored under) and \
             EINFACHLLM_ENCRYPTION_KEY (the key to move them to)"
                .to_owned(),
        );
    };
    start_keys()?;
    let db = connect_db(&sqlx_database_url(&reload::database_url())?, false).await?;
    let report =
        einfachllm_core::rekey::run(&db, &master, &encryption, chrono::Utc::now().timestamp())
            .await
            .map_err(|err| format!("rekey: {err}"))?;
    println!(
        "rekey: moved {} credential(s), {} MCP sign-in(s), {} second factor(s) and {} stored \
         conversation(s) to EINFACHLLM_ENCRYPTION_KEY",
        report.credentials, report.mcp_sign_ins, report.second_factors, report.conversations
    );
    if report.old_versions_unreadable > 0 {
        println!(
            "  {} credential(s) in superseded configuration versions open with neither key; \
             nothing uses them",
            report.old_versions_unreadable
        );
    }
    if report.conversations_unreadable > 0 {
        println!(
            "  {} stored conversation(s) open with neither key; they expire by themselves",
            report.conversations_unreadable
        );
    }
    if report.unreadable.is_empty() {
        println!("  nothing in use needs EINFACHLLM_MASTER_KEY any more");
        return Ok(());
    }
    Err(format!(
        "rekey: these open with neither key, enter or connect them again:\n  {}",
        report.unreadable.join("\n  ")
    ))
}

/// `einfachllm rollup`: one aggregator cycle against `DATABASE_URL` — what
/// the server runs every `rollup.interval_seconds`, runnable on its own
/// (a cron).
async fn rollup_command(args: cli::RollupArgs) -> Result<u64, String> {
    let db = connect_db(&sqlx_database_url(&reload::database_url())?, false).await?;
    let lag = match args.lag_seconds {
        Some(seconds) => seconds,
        None => configured_rollup_lag(&db).await,
    };
    // The flag is not validated by the config schema: a negative, NaN or
    // absurd value must be an error, not a `from_secs_f64` panic.
    let lag = Duration::try_from_secs_f64(lag)
        .ok()
        .filter(|lag| lag.as_secs_f64() <= einfachllm_core::config::schema::MAX_DURATION_SECONDS)
        .ok_or_else(|| {
            format!(
                "rollup: lag_seconds must be between 0 and {} seconds",
                einfachllm_core::config::schema::MAX_DURATION_SECONDS
            )
        })?;
    einfachllm_core::stats::aggregator::run_once(&db, lag)
        .await
        .map_err(|err| format!("rollup: {err}"))
}

/// The `rollup.lag_seconds` the gateway's own config carries, so a cron
/// cycle keeps the same tail raw as the server's loop does. Reading the
/// flag's default from a constant instead would fold hours an operator
/// configured to stay raw.
///
/// A config that does not load is not fatal: this command needs the
/// database, not the routing, and a cron is not the place to discover a
/// typo in a provider block. It says so and takes the shipped default.
async fn configured_rollup_lag(db: &Db) -> f64 {
    let default = einfachllm_core::config::schema::RollupConfig::default().lag_seconds;
    match config_store::active(db).await {
        Ok(config) => config.settings.observability.rollup.lag_seconds,
        Err(err) => {
            eprintln!("rollup: config not read ({err}); using lag_seconds {default}");
            default
        }
    }
}

/// The server's arguments for a `serve`/`gateway` run: the public listener
/// and the proxies the operator trusts in front of it.
fn listen_args(host: &str, port: u16, bootstrap_db: bool) -> Result<Args, String> {
    Ok(Args {
        listen: listen_addrs(host, port)?,
        trusted_proxies: bootstrap::trusted_proxies(),
        bootstrap_db,
    })
}

/// `--host` accepts a hostname as well as an IP: every address it resolves
/// to is a bind candidate, in resolution order, so a dual-stack `localhost`
/// whose IPv6 port is taken still binds the IPv4 one that `pick_port`
/// probed.
fn listen_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("bad listen address {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "bad listen address {host}:{port}: resolves to nothing"
        ));
    }
    Ok(addrs)
}

/// `http://host:port` with an IPv6 literal bracketed, as a URL requires.
fn http_origin(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    }
}

/// The master key (empty when none is set) and the key this process encrypts
/// and signs with, or why it must not start with them.
fn start_keys() -> Result<(String, String), String> {
    use einfachllm_core::server_keys;
    let master = server_keys::master_key();
    let encryption = server_keys::encryption_key();
    if let Some(reason) = master.as_deref().and_then(bootstrap::weak_master_key) {
        return Err(reason);
    }
    if let Some(reason) = encryption
        .as_deref()
        .and_then(bootstrap::weak_encryption_key)
    {
        return Err(reason);
    }
    if encryption.is_some() && encryption == master {
        return Err(
            "EINFACHLLM_ENCRYPTION_KEY and EINFACHLLM_MASTER_KEY must be two different secrets"
                .to_owned(),
        );
    }
    let server = encryption.or_else(|| master.clone()).ok_or(
        "EINFACHLLM_MASTER_KEY must be set to run the gateway, or EINFACHLLM_ENCRYPTION_KEY \
         alone to run it without a master key",
    )?;
    Ok((master.unwrap_or_default(), server))
}

/// `einfachllm gateway`: the container entry point — no data
/// directory, no seeded config, no browser; the environment is complete.
/// The schema is created or upgraded and an empty database's tenancy seeded
/// at boot: a fresh database needs no migrate job first.
fn gateway_command(args: cli::GatewayArgs) -> Result<Args, String> {
    // A placeholder key leaves every admin endpoint open to whoever can reach
    // the port; refuse it here, before anything starts, rather than serve
    // with it.
    if let Err(reason) = start_keys() {
        eprintln!("einfachllm: {reason}");
        std::process::exit(2);
    }
    listen_args(&args.host, args.port, true)
}

/// Where `serve` got the master key it is about to run with — the three
/// cases the banner has to tell apart.
enum MasterKey {
    /// Written to the key file just now; printed once, here.
    Generated,
    /// Read from the key file a previous run wrote.
    Stored,
    /// Supplied by `EINFACHLLM_MASTER_KEY`; no file was read or written.
    Environment,
}

/// `einfachllm serve`: one command from nothing to a gateway
/// open in the browser. Every step is idempotent.
/// `serve`'s schema refusal names the database it refused and, for one a
/// newer build wrote, the ways out: a first-time user meets this after
/// trying a development build and has no other place to learn them.
fn serve_schema_error(err: &einfachllm_core::schema::SchemaError, database_url: &str) -> String {
    let mut message = format!(
        "schema: {err}\n  database  {}",
        bootstrap::display_database_url(database_url)
    );
    if matches!(err, einfachllm_core::schema::SchemaError::Unknown(_)) {
        message.push_str(
            "\n\nTo go on, either:\n  \
             - install a newer einfachllm, which opens this database as it is, or\n  \
             - start fresh elsewhere: einfachllm serve --data-dir <empty directory>, or\n  \
             - move the database file aside (its data is then no longer used) and run \
             einfachllm serve again",
        );
    }
    message
}

async fn serve_command(
    args: cli::ServeArgs,
    extensions: &extension::Extensions,
) -> Result<Args, String> {
    let data_dir = args
        .data_dir
        .as_deref()
        .map(bootstrap::expand_user)
        .unwrap_or_else(bootstrap::default_data_dir);
    bootstrap::create_dir_private(&data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    // An explicit environment always wins: this command is also a convenient
    // way to run against an existing config directory or Postgres database.
    let config_dir = bootstrap::config_dir(&data_dir);
    let database_url = einfachllm_core::config::loader::runtime_env("DATABASE_URL")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            format!(
                "sqlite://{}",
                data_dir
                    .join(bootstrap::DB_FILE)
                    .to_string_lossy()
                    .replace('\\', "/")
            )
        });
    let master_key_path = data_dir.join(bootstrap::MASTER_KEY_FILE);
    let (master_key, key_source) =
        match einfachllm_core::config::loader::runtime_env("EINFACHLLM_MASTER_KEY")
            .filter(|v| !v.is_empty())
        {
            Some(key) => {
                // The key this command would serve with: a placeholder refuses
                // the start. A generated or previously stored key is
                // `token_urlsafe(32)` and passes.
                if let Some(reason) = bootstrap::weak_master_key(&key) {
                    return Err(reason);
                }
                (key, MasterKey::Environment)
            }
            None => {
                let (key, created) = bootstrap::ensure_master_key(&master_key_path)
                    .map_err(|e| format!("cannot write {}: {e}", master_key_path.display()))?;
                (
                    key,
                    if created {
                        MasterKey::Generated
                    } else {
                        MasterKey::Stored
                    },
                )
            }
        };
    // Store bootstrap overrides in the thread-safe runtime env map rather than
    // mutating process env via `std::env::set_var` while Tokio threads exist.
    einfachllm_core::config::loader::set_runtime_env("EINFACHLLM_CONFIG_DIR", &config_dir);
    einfachllm_core::config::loader::set_runtime_env("DATABASE_URL", &database_url);
    einfachllm_core::config::loader::set_runtime_env("EINFACHLLM_MASTER_KEY", &master_key);
    let secrets_dir = bootstrap::secrets_dir(&data_dir);
    bootstrap::create_dir_private(&secrets_dir)
        .map_err(|e| format!("cannot create private provider credential directory: {e}"))?;
    einfachllm_core::config::loader::set_runtime_env("EINFACHLLM_SECRET_DIR", secrets_dir);

    let db = connect_db(&sqlx_database_url(&database_url)?, true).await?;
    // The local SQLite file is created with the process umask; it holds the
    // hashed keys, the audit chain and the usage ledger, so it is tightened
    // to owner-only once it exists, with its WAL/SHM siblings. A Postgres URL
    // has no file here. An operator's `DATABASE_URL` may name a file this
    // process cannot chmod; that is a warning, not a refused start.
    for file in bootstrap::sqlite_files(&database_url) {
        bootstrap::tighten_private_file_or_warn(&file);
    }
    einfachllm_core::schema::migrate(&db)
        .await
        .map_err(|err| serve_schema_error(&err, &database_url))?;
    extensions.migrate(&db).await?;
    let (seeded_models, created) = if einfachllm_core::config::store::read(&db)
        .await
        .map_err(|e| e.to_string())?
        .is_none()
    {
        let models = bootstrap::detect_ollama_models(bootstrap::OLLAMA_URL).await;
        let created = bootstrap::ensure_config(&config_dir, &models)
            .map_err(|e| format!("cannot write {}: {e}", config_dir.display()))?;
        (Some(models), created)
    } else {
        (None, Vec::new())
    };

    // The gateway would seed this at startup anyway; doing it here first
    // means there is a team and a user to mint against a moment later.
    let (_, config) =
        config_store::bootstrap(&db, config_dir.to_string_lossy().into_owned()).await?;
    // The banner describes the metadata the gateway will serve (the
    // database's), and asks Ollama on every start, not only the first.
    let (model, uses_ollama) = bootstrap::banner_facts(&config);
    let local_models = match seeded_models {
        Some(models) => models,
        None if uses_ollama => bootstrap::detect_ollama_models(bootstrap::OLLAMA_URL).await,
        None => Vec::new(),
    };
    let tenancy = config.tenancy;
    let api_key = bootstrap::ensure_first_key(&db, tenancy.as_ref())
        .await
        .map_err(|err| format!("cannot mint the first API key: {err}"))?;
    drop(db);

    let port = bootstrap::pick_port(&args.host, args.port);
    let base_url = http_origin(&args.host, port);
    let has_spa = spa::spa_dir().is_some();

    println!("einfachllm {}", env!("CARGO_PKG_VERSION"));
    println!("  data      {}", data_dir.display());
    let created_note = if created.is_empty() {
        String::new()
    } else {
        format!("  (created {})", created.join(", "))
    };
    println!("  config    {}{created_note}", config_dir.display());
    println!(
        "  database  {}",
        bootstrap::display_database_url(&database_url)
    );
    println!("  API       {base_url}/v1   (OpenAI-compatible base URL)");
    if has_spa {
        println!("  admin UI  {base_url}/admin/app");
        println!("  setup     {base_url}/admin/app/setup — guided connection and test");
    } else {
        println!("  admin UI  missing — use the complete release archive, or build frontend/ with `npm ci && npm run build`");
    }
    // The master key is never written to stdout: it is in a 0600 file, and a
    // key echoed to a terminal leaks through scrollback, shell history pipes
    // and CI logs. The path is what an operator needs to open it.
    match key_source {
        MasterKey::Generated | MasterKey::Stored => {
            println!("\n  master key  {}", master_key_path.display());
            println!("  sign in to the admin UI with the key this file holds");
        }
        // Naming the file would name one this command never wrote.
        MasterKey::Environment => println!("\n  master key  from EINFACHLLM_MASTER_KEY"),
    }
    // The API key is the one secret with no file behind it: it is stored
    // hashed and can never be read back, so it is printed exactly once, on
    // the run that mints it, or the operator would have no key at all.
    if let Some(api_key) = &api_key {
        println!("\n  API key     {api_key}");
        println!("  shown once — mint more in the admin UI or with `einfachllm admin mint`");
        if let Some(model) = &model {
            // The model sits inside a single-quoted shell argument: close the
            // quote, escape an apostrophe and reopen it before interpolating.
            let model = model.replace('\'', "'\\''");
            println!("\n  Try it:");
            println!("    curl {base_url}/v1/chat/completions \\");
            println!("      -H \"Authorization: Bearer {api_key}\" \\");
            println!("      -H 'content-type: application/json' \\");
            println!("      -d '{{\"model\": \"{model}\", \"messages\":");
            println!("           [{{\"role\": \"user\", \"content\": \"hello\"}}]}}'");
        }
    }
    if uses_ollama && local_models.is_empty() {
        println!(
            "\n  ! Ollama is not answering at {}, so no model can serve that",
            bootstrap::OLLAMA_URL
        );
        println!("    request yet. Start it and pull a model:");
        println!(
            "        ollama serve   #  then:  ollama pull {}",
            bootstrap::PLACEHOLDER_MODEL
        );
        println!("    Or open {base_url}/admin/app/setup to connect another provider.");
    }
    println!();

    if has_spa && !args.no_browser {
        // After a short delay so the server is accepting connections by the
        // time the browser asks; a failed open is not worth aborting for.
        let url = format!("{base_url}/admin/app");
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            let opener = if cfg!(target_os = "macos") {
                "open"
            } else if cfg!(target_os = "windows") {
                "explorer"
            } else {
                "xdg-open"
            };
            let _ = std::process::Command::new(opener).arg(url).spawn();
        });
    }
    listen_args(&args.host, port, false)
}

/// Run the gateway CLI and server with the given extensions registered.
///
/// The OSS `einfachllm` binary calls this with [`extension::Extensions::new`];
/// out-of-tree / enterprise wrappers register their extensions here.
pub fn run_with_extensions(extensions: extension::Extensions) -> Result<(), String> {
    use clap::Parser;
    // Not dumpable: the gateway's environment holds EINFACHLLM_MASTER_KEY and
    // the database URL, and every process it spawns (stdio MCP servers) runs
    // under the same UID. A non-dumpable process's /proc/<pid>/{environ,mem}
    // are root-owned and it cannot be ptrace-attached by a same-UID peer, so
    // a spawned child cannot lift the master key out of its parent. Children
    // regain their own dumpability on execve; core dumps are off too.
    #[cfg(target_os = "linux")]
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) touches only this process's flags.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    let cli = cli::Cli::parse();
    // The admin CLI is a synchronous client: no runtime.
    if let Some(cli::Command::Admin(admin)) = cli.command {
        let mut http = match admin_cli::Http::from_env() {
            Ok(http) => http,
            Err(admin_cli::Die(message)) => {
                eprintln!("error: {message}");
                std::process::exit(1);
            }
        };
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        if let Err(admin_cli::Die(message)) = admin_cli::run(admin.command, &mut http, &mut out) {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // `health`: the container healthcheck, a blocking GET with a short bound.
    if let Some(cli::Command::Health(args)) = &cli.command {
        let ok = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .and_then(|client| client.get(&args.url).send())
            .map(|resp| resp.status().is_success())
            .unwrap_or(false);
        std::process::exit(if ok { 0 } else { 1 });
    }
    // The snapshot is a pure function of the config on disk; the loader is
    // synchronous (secret backends block), so it runs before the runtime too.
    if let Some(cli::Command::Snapshot(args)) = &cli.command {
        if let Err(message) = snapshot_command(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // `routes`: the route table and the access class of each route, static.
    if let Some(cli::Command::Routes) = &cli.command {
        let inventory = routes::inventory_with(&extensions);
        println!(
            "{}",
            serde_json::to_string_pretty(&inventory).expect("serializable")
        );
        return Ok(());
    }
    if let Some(cli::Command::Init(args)) = &cli.command {
        if let Err(message) = init_cli::run(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Login(args)) = &cli.command {
        if let Err(message) = login_cli::run_login(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Token(args)) = &cli.command {
        if let Err(message) = login_cli::run_token(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Logout(args)) = &cli.command {
        if let Err(message) = login_cli::run_logout(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Status(args)) = &cli.command {
        if let Err(message) = client_cli::run_status(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Models(args)) = &cli.command {
        if let Err(message) = client_cli::run_models(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(cli::Command::Usage(args)) = &cli.command {
        if let Err(message) = client_cli::run_usage(args) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // `docs check` scans Markdown on disk: no config, no database, no runtime.
    if let Some(cli::Command::Docs(docs)) = &cli.command {
        match &docs.command {
            cli::DocsCommand::Check(args) => {
                let paths = if args.paths.is_empty() {
                    vec![std::path::PathBuf::from("docs")]
                } else {
                    args.paths.clone()
                };
                match docs_check::check(&paths) {
                    Ok(report) => {
                        print!("{}", docs_check::render(&report));
                        if !report.is_clean() {
                            std::process::exit(1);
                        }
                    }
                    Err(message) => {
                        eprintln!("error: {message}");
                        std::process::exit(1);
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some(cli::Command::McpBridge(args)) = &cli.command {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("cannot start the runtime: {err}"))?;
        if let Err(message) = runtime.block_on(mcp_bridge::run(args)) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // Bootstrap secrets (the two keys, DATABASE_URL) may themselves be
    // `${...}` references: resolved once, before any command reads them —
    // `serve` and `migrate` included. A second pass would re-interpolate a
    // resolved secret that happens to contain `${`. Before the runtime starts:
    // the secret backends use a blocking client, which panics inside one.
    einfachllm_core::config::loader::resolve_bootstrap_secrets()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("cannot start the runtime: {err}"))?;
    runtime.block_on(server_main(cli, extensions))
}

/// `einfachllm snapshot`: the document `DpConfig::from_config`
/// builds, rendered as the gateway's `json.dumps(sort_keys=True)` so two
/// builds of one config — or the gateway's own — diff byte for byte.
fn snapshot_command(args: &cli::SnapshotArgs) -> Result<(), String> {
    einfachllm_core::config::loader::resolve_bootstrap_secrets()?;
    let config_dir = args
        .config_dir
        .clone()
        .unwrap_or_else(einfachllm_core::config::loader::get_config_dir);
    let config = einfachllm_core::config::loader::load_config(&config_dir)?;
    let database_url = env_or("DATABASE_URL", reload::DEFAULT_DATABASE_URL);
    let document =
        einfachllm_core::config::snapshot_builder::build_snapshot(&config, &database_url);
    println!("{}", einfachllm_core::textfmt::json_sorted(&document));
    Ok(())
}

async fn server_main(cli: cli::Cli, extensions: extension::Extensions) -> Result<(), String> {
    let args = match cli.command {
        Some(cli::Command::Migrate) => {
            // An operator reads this line in an init container's log: the
            // message, not Rust's quoted Debug rendering of it.
            if let Err(err) = migrate_command(&extensions).await {
                eprintln!("{err}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Some(cli::Command::Rekey) => {
            if let Err(err) = rekey_command().await {
                eprintln!("{err}");
                std::process::exit(1);
            }
            return Ok(());
        }
        Some(cli::Command::Serve(serve)) => match serve_command(serve, &extensions).await {
            Ok(args) => args,
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        },
        Some(cli::Command::Gateway(gateway)) => match gateway_command(gateway) {
            Ok(args) => args,
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        },
        Some(cli::Command::Rollup(rollup)) => {
            match rollup_command(rollup).await {
                Ok(hours) => println!("rollup: {hours} hour(s) advanced"),
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(1);
                }
            }
            return Ok(());
        }
        Some(
            cli::Command::Init(_)
            | cli::Command::Admin(_)
            | cli::Command::Snapshot(_)
            | cli::Command::Health(_)
            | cli::Command::Routes
            | cli::Command::Docs(_)
            | cli::Command::Login(_)
            | cli::Command::Token(_)
            | cli::Command::Logout(_)
            | cli::Command::Status(_)
            | cli::Command::Models(_)
            | cli::Command::Usage(_)
            | cli::Command::McpBridge(_),
        ) => {
            unreachable!("handled before the runtime starts")
        }
        None => front_args(cli.front)?,
    };
    // The bare server form takes the keys from the environment alone; the
    // gateway command has checked them already.
    let (master_key, server_key) = start_keys()?;
    let db_url = sqlx_database_url(&reload::database_url())?;
    let db = Arc::new(connect_db(&db_url, args.bootstrap_db).await?);
    if args.bootstrap_db {
        einfachllm_core::schema::migrate(&db)
            .await
            .map_err(|err| format!("schema: {err}"))?;
        extensions.migrate(&db).await?;
    }
    session_api::seal_stored_totp(&db, &server_key).await?;
    if master_key.is_empty() {
        for warning in einfachllm_core::rekey::warnings_without_master_key(&db, &server_key)
            .await
            .map_err(|err| format!("cannot check the sign-ins: {err}"))?
        {
            eprintln!("einfachllm: warning: {warning}");
        }
    }
    einfachllm_core::admin_access::init_override()?;
    let (stored, source) = config_store::bootstrap(&db, config_store::bootstrap_dir()).await?;
    // `source` already carries the database policies (`store::load`); a read
    // failure there aborted the boot rather than serving without them.
    let dp_config = DpConfig::from_config(&source, &reload::database_url())?;
    let policy_revision = einfachllm_core::policy::store::revision(&db)
        .await
        .map_err(|err| format!("cannot load the policy revision: {err}"))?;
    // The serving catalog snapshot, loaded once at boot like the policies;
    // every later swap rides the reload paths.
    let mcp_catalog = einfachllm_core::mcp_catalog::load(&db)
        .await
        .map_err(|err| format!("cannot load the mcp tool catalog: {err}"))?;
    let (mcp_catalog_tx, mcp_catalog_rx) =
        tokio::sync::mpsc::channel::<mcp::CatalogDiscovery>(mcp::CATALOG_QUEUE_MAX);
    let cache = Arc::new(KeyCache::new(Duration::from_secs_f64(
        dp_config.key_cache_ttl_secs,
    )));
    let reload_signal = Arc::new(Notify::new());
    let admin_principals = Arc::new(einfachllm_core::adminauth::PrincipalCache::with_ttl(
        Duration::from_secs_f64(dp_config.admin_principal_cache_ttl_secs),
    ));
    let metering_db = connect_metering_db(&db_url, &db).await?;
    let meter = metering::start(metering_db.clone());
    let audit = audit::start(metering_db.clone());
    // The redaction patterns are compiled once here, like the gateway's
    // callback, which is built in the lifespan and not rebuilt on reload.
    let inference_audit =
        einfachllm_core::inference_audit::start(metering_db.clone(), &dp_config.redact_patterns);
    // Row retention. Every pod runs the purges; on Postgres the
    // advisory lock makes all but one a no-op, and a purge that deleted
    // nothing is not audited, so the overlap costs a query rather than a
    // duplicate event.
    einfachllm_core::retention::spawn(db.clone(), audit.clone(), retention_policies(&dp_config));
    // Expired response-cache rows (`einfachllm_core::response_cache`).
    einfachllm_core::response_cache::spawn_sweeper(db.clone());
    // Expired gateway-held Responses transcripts (`response_state`).
    einfachllm_core::response_state::spawn_sweeper(db.clone());
    // Which team a provider-held Responses id belongs to (`response_owners`).
    let response_owners = einfachllm_core::response_owner::start(metering_db);
    einfachllm_core::response_owner::spawn_sweeper(db.clone());
    // The usage rollup aggregator: closed hours of usage_logs folded
    // into usage_rollup_hourly, so the dashboard aggregates read hours, not
    // rows.
    let rollup = &source.settings.observability.rollup;
    if rollup.enabled {
        einfachllm_core::stats::aggregator::spawn(
            db.clone(),
            Duration::from_secs_f64(rollup.interval_seconds),
            Duration::from_secs_f64(rollup.lag_seconds),
        );
    }
    // Periodic S3 archives. One client for both, built from the first
    // configured archive: the two share a deployment's credentials, and an
    // archive naming neither falls back to the ambient chain, like boto3.
    // The OTLP push exporter: a second destination for the same
    // measurements the Prometheus families carry.
    let app_metrics = Arc::new(metrics::Metrics::default());
    audit.set_metrics(app_metrics.clone());
    let mut span_sinks: Vec<Arc<dyn einfachllm_core::metering::SpanSink>> = Vec::new();
    let otel_cfg: Option<otel::OtelConfig> = match dp_config.otel.clone() {
        Some(raw) => match serde_json::from_value(raw) {
            Ok(cfg) => Some(cfg),
            Err(err) => {
                eprintln!("otel config invalid, exporter disabled: {err}");
                None
            }
        },
        None => None,
    };
    let mut otel_exporter: Option<Arc<otel::Otel>> = None;
    let mut traces = false;
    let mut trace_propagate = false;
    // Either signal alone is enough to build the exporter: traces are an
    // opt-in of their own, not a rider on metrics.
    if let Some(otel_cfg) = otel_cfg.filter(|c| c.enabled && (c.metrics || c.traces)) {
        match otel::start(&otel_cfg, env!("CARGO_PKG_VERSION")) {
            Ok(exporter) => {
                let exporter = Arc::new(exporter);
                if otel_cfg.metrics {
                    app_metrics.set_sink(exporter.clone());
                }
                otel_exporter = Some(exporter.clone());
                // Spans come off the completed usage event, which carries the
                // request id and the timings the metrics hook does not.
                if otel_cfg.traces {
                    span_sinks.push(exporter);
                    traces = true;
                    trace_propagate = otel_cfg.propagate;
                }
            }
            Err(err) => eprintln!("otel exporter disabled: {err}"),
        }
    }
    // Langfuse: the same completed events, as traces and generations.
    // The live snapshot handle is created before the exporter starts and
    // shared with AppState below: the exporter reads include_content from
    // it per batch, so POST /admin/reload switches the content mirror
    // without a restart (docs/observability.md, "three switches").
    let live_config = Arc::new(std::sync::RwLock::new(Arc::new(dp_config.clone())));
    let mut langfuse: Option<Arc<einfachllm_core::langfuse::Langfuse>> = None;
    if let Some(langfuse_cfg) = dp_config.langfuse.clone().filter(|c| c.enabled) {
        let exporter = einfachllm_core::langfuse::start(
            langfuse_cfg,
            einfachllm_core::egress::client(),
            db.clone(),
            live_config.clone(),
        );
        span_sinks.push(exporter.clone());
        langfuse = Some(exporter);
    }
    if !span_sinks.is_empty() {
        meter.set_spans(span_sinks);
    }
    // SIEM forwarding: the audit sink mirrors every row it records.
    let mut siem: Option<Arc<einfachllm_core::siem::Siem>> = None;
    if dp_config.siem.configured() {
        let forwarder = einfachllm_core::siem::start(
            dp_config.siem.clone(),
            einfachllm_core::siem::http_client(),
        );
        audit.set_siem(forwarder.clone());
        siem = Some(forwarder);
    }
    // Budget threshold alerts: a usage flush notifies the evaluator,
    // and a periodic sweep covers scopes no traffic touched this cycle.
    let budget_alerts = dp_config.alerts.as_ref().is_some_and(|c| c.has_channel());
    let mut alert_evaluator: Option<Arc<einfachllm_core::alerts::Alerts>> = None;
    let mut admin_alerts: Option<Arc<einfachllm_core::admin_alerts::AdminAlerts>> = None;
    if let Some(alerts_cfg) = dp_config.alerts.clone().filter(|c| c.has_channel()) {
        let admin_events = alerts_cfg.admin_events.clone();
        let alerts = einfachllm_core::alerts::start(
            db.clone(),
            alerts_cfg,
            einfachllm_core::egress::client(),
        );
        meter.set_alerts(alerts.clone());
        // Admin actions go to the same channels. Started whatever is asked for
        // now, so a reload can switch the kinds on.
        let notifier = einfachllm_core::admin_alerts::start(alerts.clone(), admin_events);
        audit.set_admin_alerts(notifier.clone());
        admin_alerts = Some(notifier);
        alert_evaluator = Some(alerts);
    }
    let archives = archive::tasks(&dp_config);
    if !archives.is_empty() {
        let mut with_clients = Vec::with_capacity(archives.len());
        for task in archives {
            let client = s3_client(&task.cfg).await;
            with_clients.push((task, client));
        }
        archive::spawn(db.clone(), audit.clone(), with_clients);
    }

    // The shared bucket store, when the deployment configures one. It is
    // built from the URL alone and connects on first use, so a Redis that is
    // down at boot is the same case as one that goes away later: the
    // resilient wrapper falls open to the per-pod maps and its probe
    // reconnects. An unreachable Redis degrades the limits to per-replica, it
    // never refuses to start the gateway and never leaves them per-replica
    // for good.
    // The cooldown sync shares one connection with the bucket store: same
    // Redis, different keyspace (`einfachllm:cd:` vs `einfachllm:rl:`). That
    // one is bound at boot, so breaker and park sharing does need a Redis
    // that answers at startup (docs/operations.md).
    let mut cooldown_sync: Option<Arc<CooldownSync>> = None;
    let shared_buckets: Option<Arc<RedisBucketStore>> = match &dp_config.rate_limit_redis_url {
        None => None,
        Some(url) => {
            let timeout = Duration::from_secs_f64(dp_config.rate_limit_redis_timeout_secs);
            let store = RedisBucketStore::open(url, timeout)?;
            match store.dial().await {
                Ok(conn) => cooldown_sync = Some(Arc::new(CooldownSync::new(conn))),
                Err(err) => eprintln!(
                    "warning: shared rate-limit store unreachable at boot ({err}); enforcing \
                     per-pod limits until it answers, and provider cooldowns are not shared \
                     until the gateway is restarted"
                ),
            }
            Some(Arc::new(store))
        }
    };

    // Mirror the gateway's upstream client bounds (connect=10s, read=600s)
    // instead of reqwest's no-timeouts default: a black-holed target must
    // cost one connect timeout and fall back, not hang the dispatch loop, and
    // a mid-stream stall must error (and be metered) instead of pinning the
    // connection forever. The pool bounds are `settings.upstream_*`.
    let upstream_pool = proxy::UpstreamPool::from_settings(&source.settings);
    let client = upstream_pool
        .client(Duration::from_secs(600))
        .map_err(|e| format!("http client build failed: {e}"))?;
    let max_response_bytes: usize = env_or("DP_MAX_RESPONSE_BYTES", "67108864")
        .parse()
        .map_err(|e| format!("bad DP_MAX_RESPONSE_BYTES: {e}"))?;
    let header_read_timeout = match std::env::var("DP_HEADER_READ_TIMEOUT_SECS") {
        Err(_) => serve::HEADER_READ_TIMEOUT,
        Ok(raw) => raw
            .parse::<f64>()
            .ok()
            .filter(|secs| secs.is_finite() && *secs > 0.0)
            .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
            .ok_or_else(|| {
                format!("bad DP_HEADER_READ_TIMEOUT_SECS: {raw:?} (want seconds > 0)")
            })?,
    };
    let drain_timeout = match std::env::var("DP_DRAIN_TIMEOUT_SECS") {
        Err(_) => serve::DRAIN_TIMEOUT,
        Ok(raw) => raw
            .parse::<f64>()
            .ok()
            .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
            .ok_or_else(|| format!("bad DP_DRAIN_TIMEOUT_SECS: {raw:?} (want seconds >= 0)"))?,
    };
    let metrics_gate = proxy::MetricsGate::from_config(&dp_config);
    let server_timing = dp_config.server_timing;
    // One scrypt at boot, so a login miss never pays for two.
    session_api::warm_timing_hash();
    let workload = Arc::new(einfachllm_core::workload::WorkloadStore::new(
        client.clone(),
    ));
    let delegation = Arc::new(einfachllm_core::workload::WorkloadStore::new(
        client.clone(),
    ));
    let spend_cache = Arc::new(einfachllm_core::limits::cost::SpendCache::new(
        Duration::try_from_secs_f64(dp_config.budget_spend_cache_ttl_secs)
            .map_err(|_| "budget_spend_cache_ttl_secs must be a valid Duration".to_owned())?,
    ));
    meter.set_spend_cache(spend_cache.clone());
    let state = Arc::new(AppState {
        client,
        clients: std::sync::Mutex::new(HashMap::new()),
        upstream_pool,
        db,
        cache,
        config: live_config,
        source: std::sync::RwLock::new(Arc::new(source)),
        config_version: std::sync::atomic::AtomicI64::new(stored.active_version),
        policy_revision: std::sync::atomic::AtomicI64::new(policy_revision),
        budget_alerts,
        health: std::sync::Mutex::new(proxy::Health::default()),
        rotation: std::sync::Mutex::new(HashMap::new()),
        meter,
        // With `rate_limit_redis_url` the limiter shares one Redis keyspace —
        // the same one the gateway's pods use — wrapped fail-open around a
        // per-pod fallback. Without it it keeps its own map, as the gateway's
        // do, and the effective ceiling scales with the replica count. The
        // scope-id namespaces (`key:`/`team:`/`model:`/`provider:`) keep the
        // scopes disjoint either way.
        scoped_limiter: ScopedLimiter::new(limiter_store(&shared_buckets)),
        spend_cache,
        cooldowns: cooldown_sync.clone(),
        session_targets: SessionTargets::new(shared_buckets.clone()),
        audit,
        metrics: app_metrics,
        admin_alerts: admin_alerts.clone(),
        metrics_gate,
        max_response_bytes,
        started_at_secs: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        master_key: master_key.clone(),
        server_key: server_key.clone(),
        admin_principals,
        login_throttle: einfachllm_core::login_throttle::LoginThrottle::new(),
        oauth_throttle: einfachllm_core::limits::buckets::BucketStore::new(),
        oidc: einfachllm_core::oidc::OidcCache::new(),
        workload,
        delegation,
        config_lock: tokio::sync::Mutex::new(()),
        mcp_sessions: std::sync::Mutex::new(HashMap::new()),
        mcp_tokens: std::sync::Mutex::new(HashMap::new()),
        azure_tokens: Default::default(),
        vertex_tokens: Default::default(),
        mcp_token_force: std::sync::Mutex::new(std::collections::HashSet::new()),
        mcp_token_failures: std::sync::Mutex::new(HashMap::new()),
        mcp_user_tokens: std::sync::Mutex::new(HashMap::new()),
        mcp_user_token_force: std::sync::Mutex::new(std::collections::HashSet::new()),
        mcp_user_token_failures: std::sync::Mutex::new(HashMap::new()),
        mcp_tools: std::sync::Mutex::new(HashMap::new()),
        mcp_param_headers: std::sync::Mutex::new(HashMap::new()),
        mcp_catalog: std::sync::RwLock::new(Arc::new(mcp_catalog)),
        mcp_catalog_tx,
        mcp_catalog_dropped: std::sync::atomic::AtomicU64::new(0),
        mcp_stdio: std::sync::Mutex::new(HashMap::new()),
        mcp_locks: std::sync::Mutex::new(HashMap::new()),
        mcp_stream_clients: std::sync::Mutex::new(HashMap::new()),
        mcp_stream_next: std::sync::atomic::AtomicU64::new(0),
        mcp_notify_tasks: std::sync::Mutex::new(HashMap::new()),
        a2a_cards: std::sync::Mutex::new(HashMap::new()),
        inference_audit: inference_audit.clone(),
        response_cache: einfachllm_core::response_cache::Cipher::from_env().map(Arc::new),
        // On PostgreSQL the L1 serves only once the peer listener below has
        // subscribed: until then a peer pod's purge could not reach it.
        response_cache_l1: Arc::new(if db_url.starts_with("postgres") {
            einfachllm_core::response_cache::ResponseCacheL1::awaiting_listener()
        } else {
            einfachllm_core::response_cache::ResponseCacheL1::default()
        }),
        response_owners,
        response_state: einfachllm_core::response_state::Cipher::from_env().map(Arc::new),
        siem,
        langfuse,
        trusted_hosts: einfachllm_core::clientip::TrustedHosts::new(&args.trusted_proxies),
        guardrails: std::sync::Mutex::new(None),
        traces,
        trace_propagate,
        server_timing,
        extension_features: extensions.features(),
    });
    let state_for_events = Arc::clone(&state);
    spawn_revocation_listener(
        &state.db,
        state.cache.clone(),
        state.admin_principals.clone(),
        db_url.starts_with("postgres").then(|| db_url.clone()),
        reload_signal.clone(),
        Arc::new(move |payload| mcp_oauth::apply_peer_invalidation(&state_for_events, payload)),
        Arc::clone(&state.response_cache_l1),
    );
    // Workload issuers' key sets before the first request: an issuer that
    // cannot be fetched now refuses its tokens until a refresh succeeds.
    let issuers = state.current_config().workload_issuers.clone();
    state.workload.sync(&issuers).await;
    state.workload.spawn_refresher();
    // Stage B: the delegation issuers' key sets, the same way.
    let delegation_issuers = delegation_issuer_keys(&state.current_config());
    state.delegation.sync(&delegation_issuers).await;
    state.delegation.spawn_refresher();
    spawn_config_reload(state.clone(), reload_signal);
    // The catalog discovery writer: every tools/list refill feeds it over a
    // bounded channel; the request path never waits on the write.
    state
        .metrics
        .set_mcp_catalog_tools(state.mcp_catalog.read().expect("mcp catalog lock").counts());
    mcp::spawn_catalog_writer(state.clone(), mcp_catalog_rx);

    // The request-body cap is the snapshot's `max_request_body_bytes`,
    // enforced by the /v1 handlers against the live config (over-limit
    // bodies get the gateway's 413; the admin routes are uncapped, like the
    // gateway's), so axum's extractor default is switched off.
    // Pull peer-discovered cooldowns on an interval rather than per request:
    // the hot path stays a map lookup and the Redis cost is fixed per pod.
    // Staleness is bounded by the interval, the same trade the rate-limit and
    // budget trackers already make.
    if let Some(sync) = state.cooldowns.clone() {
        let poll_state = Arc::clone(&state);
        // Read once: a reload does not change the poll period (documented
        // as restart-only), but the ceiling below follows the live config.
        let interval = Duration::from_secs_f64(
            poll_state
                .config
                .read()
                .expect("config lock")
                .provider_cooldown_sync_secs,
        );
        tokio::spawn(async move {
            loop {
                // Sleep first, like the gateway's loop: a pod has nothing to
                // adopt at boot.
                tokio::time::sleep(interval).await;
                let (ids, ceiling) = {
                    let config = poll_state.config.read().expect("config lock");
                    let ids = proxy::shared_cooldown_ids(&config);
                    // The longest park or breaker open this pod would open
                    // itself; a peer's finding is adopted up to that.
                    let ceiling = config
                        .provider_cooldown_secs
                        .max(config.circuit_breaker_cooldown_secs);
                    (ids, ceiling)
                };
                let Some(found) = sync.poll(&ids).await else {
                    continue; // fail-open: keep the local cooldowns
                };
                if found.is_empty() {
                    continue;
                }
                let mut health = poll_state.health.lock().expect("health lock");
                for (id, seconds) in found {
                    health.apply_shared_cooldown(&id, seconds, ceiling);
                }
            }
        });
    }

    // Active provider health: read once at boot, like the cooldown poll
    // above (a change to the interval is restart-only); the providers it
    // probes follow the live config on every round.
    if let Some(secs) = state
        .config
        .read()
        .expect("config lock")
        .health_check_interval_secs
    {
        policies_api::spawn_health_checks(Arc::clone(&state), Duration::from_secs_f64(secs));
    }

    // Every route comes from the table in `routes.rs`, each with the access
    // class it must enforce; `tests/route_access.rs` proves the classes
    // against this binary.
    let app = routes::router_with(&extensions)
        .method_not_allowed_fallback(proxy::v1_fallback)
        .fallback(proxy::v1_fallback)
        .layer(axum::extract::DefaultBodyLimit::disable())
        // nosniff on every answer, HSTS over TLS; the HTML surfaces add
        // their own policy (`security_headers`).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security_headers::baseline,
        ))
        .layer(axum::middleware::from_fn(proxy::with_limit_headers))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            proxy::with_caller,
        ))
        .with_state(state.clone());

    let mut listener = None;
    let mut bind_error = String::new();
    for addr in &args.listen {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(bound) => {
                listener = Some(bound);
                break;
            }
            Err(e) => bind_error = format!("bind {addr} failed: {e}"),
        }
    }
    let Some(listener) = listener else {
        return Err(bind_error);
    };
    let bound = listener
        .local_addr()
        .map_err(|e| format!("listener address: {e}"))?;
    // Start extension background workers only once every listener bind has
    // succeeded: a failed bind exits without leaving half-started workers.
    extensions.on_start(&state);
    println!("einfachllm listening on {bound}");

    // Kubernetes terminates pods with SIGTERM; a terminal Ctrl-C is SIGINT.
    // Graceful shutdown waits for every open connection, and an `/mcp` SSE
    // stream never ends on its own: close them first, or the pod sits out
    // its grace period and the drains below never run.
    let shutdown = {
        let state = state.clone();
        async move {
            #[cfg(unix)]
            {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("SIGTERM handler installs on unix");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            // Windows has no SIGTERM: Ctrl-C (or Ctrl-Break) in the console.
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
            mcp::close_streams(&state);
            mcp::close_stdio_sessions(&state);
        }
    };
    // Not `axum::serve`: it leaves hyper's header-read timeout unarmed, so a
    // peer that never finishes a request head held its socket forever.
    serve::serve(listener, app, header_read_timeout, drain_timeout, shutdown).await;
    // Persist queued write-behind usage and audit rows before exiting, then
    // the sinks those flushes feed: an audit flush mirrors rows into the
    // SIEM forwarder and a usage flush notifies the alert evaluator, so
    // they drain second. Bounded so a wedged DB or collector cannot hold
    // the pod past its termination grace period.
    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            state.meter.drain(),
            state.audit.drain(),
            state.inference_audit.drain(),
            state.response_owners.drain()
        );
        tokio::join!(
            async {
                if let Some(siem) = &state.siem {
                    siem.drain().await;
                }
            },
            async {
                if let Some(langfuse) = &state.langfuse {
                    langfuse.drain().await;
                }
            },
            async {
                if let Some(alerts) = &alert_evaluator {
                    alerts.drain().await;
                }
                if let Some(alerts) = &admin_alerts {
                    alerts.drain().await;
                }
            },
            async {
                if let Some(otel) = otel_exporter.clone() {
                    let _ = tokio::task::spawn_blocking(move || otel.flush()).await;
                }
            },
            extensions.on_shutdown(&state),
        );
    })
    .await;
    if drained.is_err() {
        eprintln!("shutdown: sinks did not drain within 10s; queued events were dropped");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// sqlx keeps retrying a refused connection for the whole acquire
    /// timeout, 30 s unless set, and every request would wait that out.
    #[tokio::test]
    async fn a_request_does_not_wait_out_a_database_that_is_down() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let options = pg_connect_options(&format!("postgres://u:p@127.0.0.1:{port}/db")).unwrap();
        let pool = request_pg_pool(options, 2, std::time::Duration::from_millis(200));
        let started = std::time::Instant::now();
        assert!(matches!(
            pool.acquire().await,
            Err(sqlx::Error::PoolTimedOut)
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_listen_host_may_be_a_name_or_an_address() {
        assert_eq!(
            listen_addrs("127.0.0.1", 8000).unwrap(),
            vec!["127.0.0.1:8000".parse::<SocketAddr>().unwrap()]
        );
        let local = listen_addrs("localhost", 8000).unwrap();
        assert!(!local.is_empty() && local.iter().all(|a| a.ip().is_loopback()));
        assert!(listen_addrs("::1", 0).unwrap()[0].ip().is_loopback());
        assert!(listen_addrs("no such host", 8000).is_err());
    }

    /// A collector that redirects is a delivery failure, counted as a drop:
    /// the forwarder's client follows no hops, so the event is not quietly
    /// turned into a GET on another URL and reported as delivered.
    #[tokio::test]
    async fn a_redirecting_collector_is_a_failed_delivery() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use einfachllm_core::siem::{http_client, start, Event, HttpConfig, SiemConfig};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let moved_hits = Arc::new(AtomicUsize::new(0));
        let hits = moved_hits.clone();
        let app = axum::Router::new()
            .route(
                "/events",
                axum::routing::post(|| async {
                    axum::response::Redirect::to("/moved").into_response()
                }),
            )
            .route(
                "/moved",
                axum::routing::any(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    async { StatusCode::OK }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let siem = start(
            SiemConfig {
                syslog: None,
                http: Some(HttpConfig {
                    url: format!("http://{addr}/events"),
                    headers: Default::default(),
                    timeout_seconds: 5.0,
                }),
            },
            http_client(),
        );
        siem.record(Event {
            ts: chrono::Utc::now(),
            status: "success",
            actor: "a".to_owned(),
            action: "key.mint".to_owned(),
            target: "t".to_owned(),
            team_id: None,
            request_id: None,
            client_ip: None,
            detail: None,
        });
        siem.drain().await;
        assert_eq!(siem.sink_stats().1, 1, "the redirect was not a failure");
        assert_eq!(
            moved_hits.load(Ordering::SeqCst),
            0,
            "the redirect was followed"
        );
    }

    #[test]
    fn the_banner_origin_brackets_ipv6() {
        assert_eq!(http_origin("127.0.0.1", 8000), "http://127.0.0.1:8000");
        assert_eq!(http_origin("localhost", 8001), "http://localhost:8001");
        assert_eq!(http_origin("::1", 8000), "http://[::1]:8000");
    }
}
