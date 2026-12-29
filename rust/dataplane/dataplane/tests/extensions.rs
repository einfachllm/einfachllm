//! Proves that an out-of-tree crate (such as a private enterprise wrapper)
//! can implement `einfachllm::extension::Extension` using only `einfachllm`'s
//! public library API: registering a permission-gated route, a feature flag,
//! and an extension-owned migration without modifying OSS tables or routes.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use einfachllm::admin_api::json_response;
use einfachllm::extension::{BoxFuture, Extension, Extensions};
use einfachllm::proxy::AppState;
use einfachllm::routes::{self, Access, Route};
use einfachllm_core::adminauth::{self, AdminConfig};
use einfachllm_core::auth::Db;
use einfachllm_core::dbx;
use einfachllm_core::errors::request_id;
use einfachllm_core::rbac::Permission;

struct DummyFinOpsExtension;

async fn dummy_ping(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let rid = request_id(&headers);
    let admin = AdminConfig::from_snapshot(state.master_key.clone(), &state.current_config());
    let _principal = match adminauth::require_permission(
        &state.db,
        &admin,
        &state.admin_principals,
        &headers,
        &state.audit,
        &rid,
        "/admin/api/ext/dummy/ping",
        Permission::CostsRead,
    )
    .await
    {
        Ok(principal) => principal,
        Err(resp) => return resp,
    };
    json_response(serde_json::json!({ "extension": "dummy-finops" }), &rid)
}

impl Extension for DummyFinOpsExtension {
    fn id(&self) -> &'static str {
        "dummy-finops"
    }

    fn features(&self) -> &'static [&'static str] {
        &["finops_reporting", "dummy_extension"]
    }

    fn routes(&self) -> Vec<Route> {
        vec![Route {
            path: "/admin/api/ext/dummy/ping",
            access: Access::Permission,
            methods: &["get"],
            router: get(dummy_ping),
        }]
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
    assert_eq!(entry["methods"], serde_json::json!(["get"]));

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
