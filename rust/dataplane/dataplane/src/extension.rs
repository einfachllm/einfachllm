//! Extension hooks for out-of-tree and enterprise editions.
//!
//! OSS `einfachllm` boots with an empty [`Extensions`] registry. A wrapper
//! binary (for example a private enterprise edition) depends on the
//! `einfachllm` library crate, registers one or more [`Extension`]
//! implementations, and calls [`crate::run_with_extensions`]. Wrapper binaries
//! should also install `#[global_allocator] static ALLOCATOR: mimalloc::MiMalloc`
//! (just like OSS `src/main.rs`) to keep the gateway's allocator behavior.
//!
//! Every method on [`Extension`] other than [`Extension::id`] has a default
//! no-op implementation so future extension points (for example custom
//! guardrail backends or gateway admission checks) can be added without
//! breaking existing extensions.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use einfachllm_core::auth::Db;

use crate::proxy::AppState;
use crate::routes::Route;

/// Boxed future returned by async [`Extension`] hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One pluggable extension registered into the gateway binary.
pub trait Extension: Send + Sync {
    /// Stable unique identifier (e.g. `"finops-reporting"`).
    fn id(&self) -> &'static str;

    /// Feature flags advertised through `GET /admin/api/meta` so the admin
    /// SPA can unlock matching UI surfaces. Enforcing entitlements remains
    /// the extension's own handler responsibility.
    fn features(&self) -> &'static [&'static str] {
        &[]
    }

    /// Additional HTTP routes mounted through the central route table
    /// (`routes::table_with`), using the same [`crate::routes::Access`]
    /// contract as built-in routes.
    fn routes(&self) -> Vec<Route> {
        Vec::new()
    }

    /// Extension-owned schema migrations, run after built-in OSS migrations
    /// during `einfachllm migrate` and server bootstrap (`gateway` / `serve`).
    ///
    /// Extensions must keep their own ledger/tables separate from OSS
    /// `MIGRATIONS` (for example `ee_*` tables). Note that this runs outside
    /// OSS's `pg_advisory_xact_lock`, so in multi-pod `gateway` rollouts
    /// concurrent replicas invoke `migrate` simultaneously — implementations
    /// must be idempotent and serialize DDL with their own advisory lock.
    fn migrate<'a>(&'a self, _db: &'a Db) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    /// Startup hook invoked once after [`AppState`] is constructed and before
    /// the HTTP listener starts accepting traffic (e.g. to spawn background
    /// workers or report schedulers).
    fn on_start(&self, _state: Arc<AppState>) {}

    /// Graceful shutdown hook invoked during the server's 10-second shutdown
    /// drain after the HTTP listener stops accepting requests (e.g. to cancel
    /// background workers or flush buffered work).
    fn on_shutdown<'a>(&'a self, _state: Arc<AppState>) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Ordered collection of registered [`Extension`]s.
#[derive(Default)]
pub struct Extensions {
    items: Vec<Box<dyn Extension>>,
}

impl Extensions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, extension: impl Extension + 'static) -> Self {
        self.register(extension);
        self
    }

    pub fn register(&mut self, extension: impl Extension + 'static) {
        let id = extension.id();
        assert!(
            !self.items.iter().any(|existing| existing.id() == id),
            "duplicate extension id: {id}"
        );
        self.items.push(Box::new(extension));
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn ids(&self) -> Vec<&'static str> {
        self.items.iter().map(|ext| ext.id()).collect()
    }

    /// Deduplicated, sorted feature names advertised by all extensions.
    pub fn features(&self) -> Vec<String> {
        let mut features: Vec<String> = self
            .items
            .iter()
            .flat_map(|ext| ext.features().iter().map(|f| (*f).to_owned()))
            .collect();
        features.sort();
        features.dedup();
        features
    }

    pub fn routes(&self) -> Vec<Route> {
        self.items.iter().flat_map(|ext| ext.routes()).collect()
    }

    pub async fn migrate(&self, db: &Db) -> Result<(), String> {
        for ext in &self.items {
            ext.migrate(db)
                .await
                .map_err(|err| format!("extension {}: {err}", ext.id()))?;
        }
        Ok(())
    }

    pub fn on_start(&self, state: &Arc<AppState>) {
        for ext in &self.items {
            ext.on_start(Arc::clone(state));
        }
    }

    pub async fn on_shutdown(&self, state: &Arc<AppState>) {
        for ext in &self.items {
            ext.on_shutdown(Arc::clone(state)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::Response;
    use einfachllm_core::auth::KeyCache;
    use einfachllm_core::config::DpConfig;
    use einfachllm_core::dbx;
    use einfachllm_core::rbac::Permission;

    use crate::admin_api::{enforce_cookie_csrf, json_response, require};
    use crate::proxy;
    use crate::routes::{self, Access};

    struct DummyHttpExtension {
        started: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
    }

    async fn dummy_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
        let ctx = match require(
            &state,
            &headers,
            "/admin/api/ext/dummy/ping",
            Permission::CostsRead,
        )
        .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
        let count = dbx::all_rows(&state.db, "SELECT COUNT(*) AS c FROM ee_dummy_probe")
            .await
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.opt_i64("c")))
            .unwrap_or(-1);
        json_response(
            serde_json::json!({
                "extension": "dummy-finops",
                "probe_rows": count,
            }),
            &ctx.request_id,
        )
    }

    async fn dummy_write_handler(
        State(state): State<Arc<AppState>>,
        headers: HeaderMap,
    ) -> Response {
        let ctx = match require(
            &state,
            &headers,
            "/admin/api/ext/dummy/ping",
            Permission::ConfigWrite,
        )
        .await
        {
            Ok(ctx) => ctx,
            Err(resp) => return resp,
        };
        if let Err(resp) = enforce_cookie_csrf(
            &state,
            &ctx.principal.actor(),
            ctx.from_cookie,
            &headers,
            "/admin/api/ext/dummy/ping",
            &ctx.request_id,
        ) {
            return resp;
        }
        json_response(serde_json::json!({ "ok": true }), &ctx.request_id)
    }

    impl Extension for DummyHttpExtension {
        fn id(&self) -> &'static str {
            "dummy-finops"
        }

        fn features(&self) -> &'static [&'static str] {
            &["finops_reporting"]
        }

        fn routes(&self) -> Vec<Route> {
            vec![Route::get(
                "/admin/api/ext/dummy/ping",
                Access::Permission,
                dummy_handler,
            )
            .and_post(dummy_write_handler)]
        }

        fn migrate<'a>(&'a self, db: &'a Db) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                let mut tx = dbx::begin(db).await.map_err(|err| err.to_string())?;
                tx.execute(
                    "CREATE TABLE IF NOT EXISTS ee_dummy_probe (id INTEGER PRIMARY KEY)",
                    &[],
                )
                .await
                .map_err(|err| err.to_string())?;
                tx.execute(
                    "INSERT INTO ee_dummy_probe (id) VALUES (1) ON CONFLICT(id) DO NOTHING",
                    &[],
                )
                .await
                .map_err(|err| err.to_string())?;
                tx.commit().await.map_err(|err| err.to_string())?;
                Ok(())
            })
        }

        fn on_start(&self, _state: Arc<AppState>) {
            self.started.store(true, Ordering::SeqCst);
        }

        fn on_shutdown<'a>(&'a self, _state: Arc<AppState>) -> BoxFuture<'a, ()> {
            let stopped = Arc::clone(&self.stopped);
            Box::pin(async move {
                stopped.store(true, Ordering::SeqCst);
            })
        }
    }

    async fn test_state(db: Arc<Db>, extension_features: Vec<String>) -> Arc<AppState> {
        let source = einfachllm_core::config::loader::load_document(&serde_json::json!({
            "routing": {
                "providers": [{"id": "p", "type": "local", "region": "local", "base_url": "http://x"}],
                "models": [{"name": "m", "provider": "p", "upstream_model": "u"}]
            }
        }))
        .expect("source config");
        let cfg = DpConfig::from_config(&source, "sqlite::memory:").expect("dp config");
        let client = reqwest::Client::new();
        let (catalog_tx, _catalog_rx) = tokio::sync::mpsc::channel::<crate::mcp::CatalogDiscovery>(
            crate::mcp::CATALOG_QUEUE_MAX,
        );
        Arc::new(AppState {
            client: client.clone(),
            clients: std::sync::Mutex::new(HashMap::new()),
            upstream_pool: proxy::UpstreamPool {
                max_idle_per_host: 1,
                idle_timeout: Duration::from_secs(1),
            },
            db: db.clone(),
            cache: Arc::new(KeyCache::new(Duration::from_secs(30))),
            config: Arc::new(std::sync::RwLock::new(Arc::new(cfg.clone()))),
            source: std::sync::RwLock::new(Arc::new(source)),
            config_version: AtomicI64::new(1),
            policy_revision: AtomicI64::new(1),
            budget_alerts: false,
            health: std::sync::Mutex::new(proxy::Health::default()),
            rotation: std::sync::Mutex::new(HashMap::new()),
            meter: einfachllm_core::metering::start(db.clone()),
            scoped_limiter: einfachllm_core::limits::scoped::ScopedLimiter::new(Box::new(
                einfachllm_core::limits::store::MemoryBucketStore::new(),
            )),
            spend_cache: Arc::new(einfachllm_core::limits::cost::SpendCache::default()),
            cooldowns: None,
            session_targets: einfachllm_core::limits::session_targets::SessionTargets::new(None),
            audit: einfachllm_core::audit::start(db.clone()),
            metrics: einfachllm_core::metrics::Metrics::default(),
            metrics_gate: proxy::MetricsGate::from_config(&cfg),
            max_response_bytes: 1 << 20,
            started_at_secs: 0,
            master_key: "test-master-key-0123456789abcdef".to_owned(),
            config_lock: tokio::sync::Mutex::new(()),
            admin_principals: Arc::new(einfachllm_core::adminauth::PrincipalCache::new()),
            login_throttle: einfachllm_core::login_throttle::LoginThrottle::new(),
            oauth_throttle: einfachllm_core::limits::buckets::BucketStore::new(),
            oidc: einfachllm_core::oidc::OidcCache::new(),
            workload: Arc::new(einfachllm_core::workload::WorkloadStore::new(
                client.clone(),
            )),
            delegation: Arc::new(einfachllm_core::workload::WorkloadStore::new(client)),
            mcp_sessions: std::sync::Mutex::new(HashMap::new()),
            mcp_tokens: std::sync::Mutex::new(HashMap::new()),
            azure_tokens: Default::default(),
            vertex_tokens: Default::default(),
            mcp_token_force: std::sync::Mutex::new(HashSet::new()),
            mcp_token_failures: std::sync::Mutex::new(HashMap::new()),
            mcp_user_tokens: std::sync::Mutex::new(HashMap::new()),
            mcp_user_token_force: std::sync::Mutex::new(HashSet::new()),
            mcp_user_token_failures: std::sync::Mutex::new(HashMap::new()),
            mcp_tools: std::sync::Mutex::new(HashMap::new()),
            mcp_param_headers: std::sync::Mutex::new(HashMap::new()),
            mcp_catalog: std::sync::RwLock::new(Arc::new(
                einfachllm_core::mcp_catalog::Catalog::default(),
            )),
            mcp_catalog_tx: catalog_tx,
            mcp_catalog_dropped: AtomicU64::new(0),
            mcp_stdio: std::sync::Mutex::new(HashMap::new()),
            mcp_locks: std::sync::Mutex::new(HashMap::new()),
            mcp_stream_clients: std::sync::Mutex::new(HashMap::new()),
            mcp_stream_next: AtomicU64::new(0),
            mcp_notify_tasks: std::sync::Mutex::new(HashMap::new()),
            a2a_cards: std::sync::Mutex::new(HashMap::new()),
            inference_audit: einfachllm_core::inference_audit::start(db.clone(), &[]),
            response_cache: None,
            response_cache_l1: Arc::new(einfachllm_core::response_cache::ResponseCacheL1::default()),
            response_owners: einfachllm_core::response_owner::start(db.clone()),
            response_state: None,
            siem: None,
            langfuse: None,
            trusted_hosts: einfachllm_core::clientip::TrustedHosts::new(&[]),
            guardrails: std::sync::Mutex::new(None),
            traces: false,
            trace_propagate: false,
            server_timing: false,
            extension_features,
        })
    }

    async fn spawn_router(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn dummy_extension_serves_route_meta_features_and_startup_hook() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        let db = Arc::new(Db::Sqlite(pool));
        einfachllm_core::schema::migrate(&db)
            .await
            .expect("oss schema");

        let started = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicBool::new(false));
        let extensions = Extensions::new().with(DummyHttpExtension {
            started: Arc::clone(&started),
            stopped: Arc::clone(&stopped),
        });
        extensions.migrate(&db).await.expect("ee migrate");

        let state = test_state(db.clone(), extensions.features()).await;
        assert!(!started.load(Ordering::SeqCst));
        assert!(!stopped.load(Ordering::SeqCst));
        extensions.on_start(&state);
        assert!(started.load(Ordering::SeqCst));

        let app = routes::router_with(&extensions).with_state(state.clone());
        let base = spawn_router(app).await;
        let http = reqwest::Client::new();

        // Unauthenticated request to the extension route is rejected with 401.
        let unauth = http
            .get(format!("{base}/admin/api/ext/dummy/ping"))
            .send()
            .await
            .expect("unauth request");
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Authenticated request returns the extension's DB-backed payload.
        let ok = http
            .get(format!("{base}/admin/api/ext/dummy/ping"))
            .bearer_auth(&state.master_key)
            .send()
            .await
            .expect("auth request");
        assert_eq!(ok.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = ok.json().await.expect("json");
        assert_eq!(
            body,
            serde_json::json!({ "extension": "dummy-finops", "probe_rows": 1 })
        );

        // Mutating extension route succeeds with bearer auth and rejects
        // cookie-authenticated writes missing the CSRF header (`X-Requested-With`).
        let write_ok = http
            .post(format!("{base}/admin/api/ext/dummy/ping"))
            .bearer_auth(&state.master_key)
            .send()
            .await
            .expect("write request");
        assert_eq!(write_ok.status(), reqwest::StatusCode::OK);

        let csrf_denied = enforce_cookie_csrf(
            &state,
            "master",
            true,
            &HeaderMap::new(),
            "/admin/api/ext/dummy/ping",
            "req-csrf-test",
        )
        .expect_err("missing X-Requested-With must be rejected");
        assert_eq!(csrf_denied.status(), axum::http::StatusCode::FORBIDDEN);

        // `/admin/api/meta` advertises registered extension features.
        let meta: serde_json::Value = http
            .get(format!("{base}/admin/api/meta"))
            .bearer_auth(&state.master_key)
            .send()
            .await
            .expect("meta request")
            .json()
            .await
            .expect("meta json");
        assert_eq!(meta["features"], serde_json::json!(["finops_reporting"]));

        // Shutdown hook runs cleanly.
        extensions.on_shutdown(&state).await;
        assert!(stopped.load(Ordering::SeqCst));

        // OSS state (no extensions) omits `"features"` from `/admin/api/meta`.
        let oss_state = test_state(db, Vec::new()).await;
        let oss_app = routes::router().with_state(oss_state.clone());
        let oss_base = spawn_router(oss_app).await;
        let oss_meta: serde_json::Value = http
            .get(format!("{oss_base}/admin/api/meta"))
            .bearer_auth(&oss_state.master_key)
            .send()
            .await
            .expect("oss meta request")
            .json()
            .await
            .expect("oss meta json");
        assert!(oss_meta.get("features").is_none());
    }
}
