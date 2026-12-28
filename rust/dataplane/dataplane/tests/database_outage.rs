//! What a client sees while Postgres is unreachable: an answer within seconds
//! that says to retry, and normal service again once the database is back.
//! The binary reaches `POSTGRES_URL` through a forwarder the test can cut.

#[path = "support/gateway.rs"]
mod gateway;
#[path = "support/pg_url.rs"]
mod pg_url;

use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const MASTER_KEY: &str = "database-outage-master-key-0123456789";

const CONFIG: &str = r#"
routing:
  providers:
    - {id: mock, type: local, region: local, base_url: "http://127.0.0.1:9"}
  models:
    - {name: chat, provider: mock, upstream_model: mock}
"#;

/// Accept on `listener` and copy to `target` while `up`; while not, every
/// connection, open or new, is closed.
fn forward(listener: TcpListener, target: String, up: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.expect("accept");
            let (target, mut up) = (target.clone(), up.clone());
            tokio::spawn(async move {
                if !*up.borrow() {
                    // Held open without an answer, as a dead host does.
                    let _ = up.wait_for(|up| *up).await;
                    return;
                }
                let mut server = TcpStream::connect(target).await.expect("postgres");
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    _ = up.wait_for(|up| !*up) => {}
                }
            });
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs POSTGRES_URL"]
async fn requests_fail_fast_while_postgres_is_down_and_recover() {
    let server = std::env::var("POSTGRES_URL").expect("POSTGRES_URL must be set");
    let name = format!("outage_{}", uuid::Uuid::new_v4().simple());
    let admin = sqlx::PgPool::connect(&server).await.expect("connect");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .expect("create the database");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut url = reqwest::Url::parse(&pg_url::with_database(&server, &name)).expect("url");
    let target = format!(
        "{}:{}",
        url.host_str().expect("host"),
        url.port().unwrap_or(5432)
    );
    url.set_host(Some("127.0.0.1")).expect("host");
    url.set_port(Some(listener.local_addr().expect("addr").port()))
        .expect("port");
    let (up, up_rx) = watch::channel(true);
    forward(listener, target, up_rx);

    let gateway = gateway::boot(
        "database-outage",
        CONFIG,
        MASTER_KEY,
        &[("DATABASE_URL", url.to_string())],
    );
    let client = gateway::client();
    gateway::wait_health(&client, &gateway.base).await;
    // An unknown key, so each request has to ask the database.
    let models = || async {
        let started = Instant::now();
        let response = client
            .get(format!("{}/v1/models", gateway.base))
            .bearer_auth("sk-unknown")
            .send()
            .await
            .expect("answer");
        (response, started.elapsed())
    };
    assert_eq!(models().await.0.status(), 401);

    up.send(false).expect("forwarder");
    let (response, took) = models().await;
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["retry-after"], "5");
    assert!(took < Duration::from_secs(10), "answered after {took:?}");
    let started = Instant::now();
    let ready = client
        .get(format!("{}/health/ready", gateway.base))
        .send()
        .await
        .expect("answer");
    assert_eq!(ready.status(), 503);
    assert!(started.elapsed() < Duration::from_secs(10));

    up.send(true).expect("forwarder");
    assert_eq!(models().await.0.status(), 401);

    drop(gateway);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await
    .expect("drop the database");
}
