//! Real gateways sharing entity records. Proves CRUD, draft isolation,
//! replica refresh and restart without YAML, including the tenancy seed.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
#[path = "support/pg_url.rs"]
mod pg_url;
const MASTER: &str = "shared-config-integration-master";
const INITIAL: &str = "runtime:\n  currency: EUR\nrouting:\n  providers:\n    - id: initial\n      type: local\n      region: local\n      base_url: http://127.0.0.1:1\n      api_key: ${SHARED_TEST_SECRET}\n  models:\n    - name: initial\n      provider: initial\n      upstream_model: initial\ntenancy:\n  organizations:\n    - id: org\n      name: Original org\n  teams:\n    - id: team\n      name: Original team\n      org: org\n  users:\n    - id: user\n      email: original@example.com\n      org: org\n      teams: [team]\n";
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("einfachllm-metadata-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Server {
    child: Child,
    base: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn server(dir: &Path, db: &str) -> Server {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(env!("CARGO_BIN_EXE_einfachllm"))
        .args([
            "gateway",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .env("DATABASE_URL", db)
        .env("EINFACHLLM_CONFIG_DIR", dir)
        .env("EINFACHLLM_MASTER_KEY", MASTER)
        .env("EINFACHLLM_CONFIG_EDITOR", "on")
        .env("SHARED_TEST_SECRET", "never-store-this-resolved-secret")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    Server {
        child,
        base: format!("http://127.0.0.1:{port}"),
    }
}
async fn healthy(client: &reqwest::Client, server: &mut Server) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            server.child.try_wait().unwrap().is_none(),
            "server exited before readiness"
        );
        if client
            .get(format!("{}/health", server.base))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
async fn get(client: &reqwest::Client, server: &Server, path: &str) -> Value {
    client
        .get(format!("{}{path}", server.base))
        .bearer_auth(MASTER)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}
async fn write(
    client: &reqwest::Client,
    server: &Server,
    method: &str,
    path: &str,
    body: Value,
    expected: u16,
) -> Value {
    let response = client
        .request(method.parse().unwrap(), format!("{}{path}", server.base))
        .bearer_auth(MASTER)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    assert_eq!(status, expected, "{method} {path}: {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}
#[tokio::test]
async fn entities_live_in_database_and_yaml_only_seeds_once() {
    let root = Directory::new();
    std::fs::write(root.0.join("einfachllm.yaml"), INITIAL).unwrap();
    let db = format!("sqlite://{}", root.0.join("shared.db").display());
    let client = reqwest::Client::new();
    let mut first = server(&root.0, &db);
    healthy(&client, &mut first).await;
    let pool =
        sqlx::SqlitePool::connect(&format!("sqlite://{}", root.0.join("shared.db").display()))
            .await
            .unwrap();
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetch_all(&pool)
            .await
            .unwrap();
    for table in ["providers", "models", "teams", "users"] {
        assert!(tables.iter().any(|t| t == table));
    }
    assert!(!tables.iter().any(|t| t == "config_state"));
    let raw: String =
        sqlx::query_scalar("SELECT attributes FROM providers WHERE version = 1 AND id = 'initial'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap()["api_key"],
        "${SHARED_TEST_SECRET}"
    );
    assert!(!raw.contains("never-store-this-resolved-secret"));
    let operator = write(
        &client,
        &first,
        "POST",
        "/admin/operator-tokens",
        json!({"name":"metadata-editor","permissions":["config:write"]}),
        201,
    )
    .await;
    let token = operator["token"].as_str().unwrap();
    let baseline = get(&client, &first, "/admin/api/config/export").await;
    let mut protected: Value = serde_json::from_str(baseline["content"].as_str().unwrap()).unwrap();
    protected["access"] = json!({"login":{"master_key":false}});
    let denied = client
        .put(format!(
            "{}/admin/api/config/files/metadata.json",
            first.base
        ))
        .bearer_auth(token)
        .json(&json!({"content":protected.to_string()}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let denied = client
        .patch(format!("{}/admin/api/config/values", first.base))
        .bearer_auth(token)
        .json(&json!({"values":{"access.max_key_lifetime_days":10}}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    assert_eq!(
        get(&client, &first, "/admin/api/config/export").await,
        baseline
    );
    let other = Directory::new();
    std::fs::write(other.0.join("einfachllm.yaml"), "invalid: [yaml").unwrap();
    let mut second = server(&other.0, &db);
    healthy(&client, &mut second).await;
    write(
        &client,
        &first,
        "PATCH",
        "/admin/api/teams/team",
        json!({"name":"Edited team"}),
        200,
    )
    .await;
    write(
        &client,
        &first,
        "PATCH",
        "/admin/api/users/user",
        json!({"email":"edited@example.com"}),
        200,
    )
    .await;
    let models = get(&client, &first, "/admin/api/config/items/models").await;
    write(
        &client,
        &first,
        "PATCH",
        "/admin/api/config/items/models/initial",
        json!({"entry":{"upstream_model":"edited"},"revision":models["revision"]}),
        200,
    )
    .await;
    let peer = get(&client, &second, "/admin/api/config/items/models").await;
    assert_eq!(peer["items"][0]["upstream_model"], "edited");
    let active = get(&client, &second, "/admin/api/config/export").await;
    assert_eq!(
        serde_json::from_str::<Value>(active["content"].as_str().unwrap()).unwrap()["routing"]
            ["models"][0]["upstream_model"],
        "initial"
    );
    write(
        &client,
        &second,
        "PATCH",
        "/admin/api/config/items/models/initial",
        json!({"entry":{"upstream_model":"stale"},"revision":models["revision"]}),
        409,
    )
    .await;
    write(
        &client,
        &second,
        "DELETE",
        "/admin/api/config/items/providers/initial",
        json!({}),
        400,
    )
    .await;
    write(&client,&first,"POST","/admin/api/config/items/providers",json!({"entry":{"id":"new","type":"local","region":"local","base_url":"http://127.0.0.1:2"}}),200).await;
    write(
        &client,
        &first,
        "POST",
        "/admin/api/config/items/models",
        json!({"entry":{"name":"new","provider":"new","upstream_model":"new"}}),
        200,
    )
    .await;
    write(&client,&first,"POST","/admin/api/config/items/providers",json!({"entry":{"id":"new","type":"local","region":"local","base_url":"http://127.0.0.1:2"}}),409).await;
    write(
        &client,
        &first,
        "PATCH",
        "/admin/api/config/values",
        json!({"values":{"runtime.currency":"USD"}}),
        200,
    )
    .await;
    write(&client, &first, "POST", "/admin/reload", json!({}), 200).await;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let values = get(&client, &second, "/admin/api/config/values").await;
        if values["values"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["path"] == "runtime.currency" && v["value"] == "USD")
        {
            break;
        }
        assert!(Instant::now() < deadline, "peer never refreshed metadata");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        std::fs::read_to_string(root.0.join("einfachllm.yaml")).unwrap(),
        INITIAL
    );
    let mut incoming = serde_json::from_str::<Value>(
        get(&client, &first, "/admin/api/config/export").await["content"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    incoming["tenancy"] = json!({"users":[]});
    write(
        &client,
        &first,
        "PUT",
        "/admin/api/config/files/metadata.json",
        json!({"content":incoming.to_string()}),
        409,
    )
    .await;
    write(
        &client,
        &first,
        "PUT",
        "/admin/api/config/files/einfachllm.yaml",
        json!({"content":INITIAL}),
        404,
    )
    .await;
    drop(second);
    drop(first);
    std::fs::remove_file(root.0.join("einfachllm.yaml")).unwrap();
    let mut restarted = server(&root.0.join("nonexistent"), &db);
    healthy(&client, &mut restarted).await;
    let models = get(&client, &restarted, "/admin/api/config/items/models").await;
    assert_eq!(models["items"].as_array().unwrap().len(), 2);
    assert_eq!(models["items"][0]["upstream_model"], "edited");
    let name: String = sqlx::query_scalar("SELECT name FROM teams WHERE id = 'team'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = 'user'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(name, "Edited team");
    assert_eq!(email, "edited@example.com");
    drop(restarted);
    // Even a valid changed seed cannot overwrite DB records on later boots.
    std::fs::write(
        root.0.join("einfachllm.yaml"),
        INITIAL.replace("initial", "replacement"),
    )
    .unwrap();
    let mut changed_seed = server(&root.0, &db);
    healthy(&client, &mut changed_seed).await;
    assert_eq!(
        get(&client, &changed_seed, "/admin/api/config/items/models").await,
        models
    );
    drop(changed_seed);
    pool.close().await;
}
/// `POST /admin/reload` reads the teams' JSON `allowed_models` column; on
/// Postgres that column is `json`, not text, and must be cast like every
/// other reader of it. The SQLite goldens cannot see the difference.
#[tokio::test]
#[ignore = "needs POSTGRES_URL"]
async fn reload_publishes_on_postgres() {
    let base = std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set");
    let name = format!("reload_test_{}", uuid::Uuid::new_v4().simple());
    let admin = sqlx::PgPool::connect(&base).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let root = Directory::new();
    std::fs::write(root.0.join("einfachllm.yaml"), INITIAL).unwrap();
    let client = reqwest::Client::new();
    let mut gateway = server(&root.0, &pg_url::with_database(&base, &name));
    healthy(&client, &mut gateway).await;
    write(&client,&gateway,"POST","/admin/api/config/items/providers",json!({"entry":{"id":"new","type":"local","region":"local","base_url":"http://127.0.0.1:2"}}),200).await;
    write(&client, &gateway, "POST", "/admin/reload", json!({}), 200).await;
    let active = get(&client, &gateway, "/admin/api/config/export").await;
    let providers = serde_json::from_str::<Value>(active["content"].as_str().unwrap()).unwrap()
        ["routing"]["providers"]
        .clone();
    assert!(providers
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["id"] == "new"));
    drop(gateway);
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await;
}
