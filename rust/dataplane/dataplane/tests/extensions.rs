//! Proves that an out-of-tree crate (such as a private enterprise wrapper)
//! can implement `einfachllm::extension::Extension` using only `einfachllm`'s
//! public library API: registering permission-gated read and mutating routes
//! with CSRF protection, advertising feature flags, and running extension-owned
//! migrations without modifying OSS tables or routes.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use einfachllm::admin_api::{enforce_cookie_csrf, json_response, require};
use einfachllm::extension::{BoxFuture, Extension, Extensions};
use einfachllm::proxy::AppState;
use einfachllm::routes::{self, Access, Route};
use einfachllm_core::auth::Db;
use einfachllm_core::dbx;
use einfachllm_core::rbac::Permission;

struct DummyFinOpsExtension;

async fn dummy_ping(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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
    json_response(
        serde_json::json!({ "extension": "dummy-finops" }),
        &ctx.request_id,
    )
}

async fn dummy_write(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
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
    json_response(serde_json::json!({ "updated": true }), &ctx.request_id)
}

impl Extension for DummyFinOpsExtension {
    fn id(&self) -> &'static str {
        "dummy-finops"
    }

    fn features(&self) -> &'static [&'static str] {
        &["finops_reporting", "dummy_extension"]
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::get("/admin/api/ext/dummy/ping", Access::Permission, dummy_ping)
                .and_post(dummy_write),
        ]
    }

    fn migrate<'a>(&'a self, db: &'a Db) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = dbx::begin(db)
                .await
                .map_err(|err| format!("begin ee_dummy_probe: {err}"))?;
            tx.execute(
                "CREATE TABLE IF NOT EXISTS ee_dummy_probe (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",
                &[],
            )
            .await
            .map_err(|err| format!("create ee_dummy_probe: {err}"))?;
            tx.execute(
                "INSERT INTO ee_dummy_probe (id, label) VALUES (1, 'ready') ON CONFLICT(id) DO NOTHING",
                &[],
            )
            .await
            .map_err(|err| format!("seed ee_dummy_probe: {err}"))?;
            tx.commit()
                .await
                .map_err(|err| format!("commit ee_dummy_probe: {err}"))?;
            Ok(())
        })
    }
}

#[tokio::test]
async fn external_extension_registers_routes_features_and_migrations() {
    let extensions = Extensions::new().with(DummyFinOpsExtension);
    assert_eq!(extensions.ids(), vec!["dummy-finops"]);
    assert_eq!(
        extensions.features(),
        vec!["dummy_extension".to_owned(), "finops_reporting".to_owned()]
    );

    // Built-in OSS inventory does not include extension routes; inventory_with does.
    let oss_inventory = routes::inventory();
    let ext_inventory = routes::inventory_with(&extensions);
    let oss_paths: Vec<&str> = oss_inventory
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|row| row["path"].as_str())
        .collect();
    assert!(!oss_paths.contains(&"/admin/api/ext/dummy/ping"));

    let entry = ext_inventory
        .as_array()
        .expect("array")
        .iter()
        .find(|row| row["path"] == "/admin/api/ext/dummy/ping")
        .expect("extension route in inventory_with");
    assert_eq!(entry["access"], "permission");
    assert_eq!(entry["methods"], serde_json::json!(["get", "post"]));

    // Extension migrations run cleanly after OSS migrations and are idempotent.
    let pool = sqlx::SqlitePool::connect("sqlite::memory:")
        .await
        .expect("sqlite memory");
    let db = Db::Sqlite(pool);
    einfachllm_core::schema::migrate(&db)
        .await
        .expect("oss schema");
    extensions.migrate(&db).await.expect("first ee migrate");
    extensions.migrate(&db).await.expect("second ee migrate");

    let rows = dbx::all_rows(&db, "SELECT COUNT(*) AS c FROM ee_dummy_probe")
        .await
        .expect("probe count");
    assert_eq!(rows[0].opt_i64("c"), Some(1));
}

#[test]
#[should_panic(expected = "duplicate extension id")]
fn duplicate_extension_id_is_rejected() {
    let _ = Extensions::new()
        .with(DummyFinOpsExtension)
        .with(DummyFinOpsExtension);
}

#[test]
#[should_panic(expected = "collides with built-in route")]
fn colliding_extension_route_path_is_rejected() {
    struct CollidingExtension;
    impl Extension for CollidingExtension {
        fn id(&self) -> &'static str {
            "colliding"
        }
        fn routes(&self) -> Vec<Route> {
            vec![Route::get("/health", Access::Permission, dummy_ping)]
        }
    }
    let extensions = Extensions::new().with(CollidingExtension);
    let _ = routes::table_with(&extensions);
}

#[test]
#[should_panic(expected = "a public route needs a reason")]
fn empty_public_route_reason_is_rejected() {
    struct EmptyPublicReasonExtension;
    impl Extension for EmptyPublicReasonExtension {
        fn id(&self) -> &'static str {
            "empty-public-reason"
        }
        fn routes(&self) -> Vec<Route> {
            vec![Route::get(
                "/admin/api/ext/public-without-reason",
                Access::Public("   "),
                dummy_ping,
            )]
        }
    }
    let extensions = Extensions::new().with(EmptyPublicReasonExtension);
    let _ = routes::table_with(&extensions);
}

#[test]
#[should_panic(expected = "Overlapping method route")]
fn duplicate_method_on_extension_route_is_rejected() {
    struct DuplicateMethodExtension;
    impl Extension for DuplicateMethodExtension {
        fn id(&self) -> &'static str {
            "dup-method"
        }
        fn routes(&self) -> Vec<Route> {
            vec![
                Route::get("/admin/api/ext/dup", Access::Permission, dummy_ping)
                    .and_get(dummy_ping),
            ]
        }
    }
    let extensions = Extensions::new().with(DuplicateMethodExtension);
    let _ = routes::table_with(&extensions);
}

#[test]
#[should_panic(expected = "mounted more than once")]
fn duplicate_extension_route_path_across_extensions_is_rejected() {
    struct ExtA;
    impl Extension for ExtA {
        fn id(&self) -> &'static str {
            "ext-a"
        }
        fn routes(&self) -> Vec<Route> {
            vec![Route::get(
                "/admin/api/ext/shared",
                Access::Permission,
                dummy_ping,
            )]
        }
    }
    struct ExtB;
    impl Extension for ExtB {
        fn id(&self) -> &'static str {
            "ext-b"
        }
        fn routes(&self) -> Vec<Route> {
            vec![Route::post(
                "/admin/api/ext/shared",
                Access::Permission,
                dummy_write,
            )]
        }
    }
    let extensions = Extensions::new().with(ExtA).with(ExtB);
    let _ = routes::table_with(&extensions);
}

#[tokio::test]
async fn failing_extension_migration_includes_extension_id() {
    struct FailingMigrationExtension;
    impl Extension for FailingMigrationExtension {
        fn id(&self) -> &'static str {
            "failing-finops"
        }
        fn migrate<'a>(&'a self, _db: &'a Db) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Err("boom".to_owned()) })
        }
    }

    let pool = sqlx::SqlitePool::connect("sqlite::memory:")
        .await
        .expect("sqlite memory");
    let db = Db::Sqlite(pool);
    let extensions = Extensions::new().with(FailingMigrationExtension);
    let err = extensions
        .migrate(&db)
        .await
        .expect_err("migration should fail");
    assert_eq!(err, "extension failing-finops: boom");
}
