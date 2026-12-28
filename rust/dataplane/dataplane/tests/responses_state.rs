#![allow(dead_code)]
//! End-to-end gateway-held `/v1/responses` state on translated targets.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

#[path = "support/fake_upstream.rs"]
mod fake_upstream;

const MASTER_KEY: &str = "response-state-test-master-key-0123456789";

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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

fn run(cmd: &mut Command, what: &str) -> String {
    let out = cmd.output().expect(what);
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn env_for(config_dir: &Path, database_url: &str, upstream: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "EINFACHLLM_CONFIG_DIR",
            config_dir.to_string_lossy().into_owned(),
        ),
        ("DATABASE_URL", database_url.to_owned()),
        ("EINFACHLLM_MASTER_KEY", MASTER_KEY.to_owned()),
        ("FAKE_UPSTREAM_URL", upstream.to_owned()),
    ]
}

fn start_server(config_dir: &Path, database_url: &str, upstream: &str) -> Server {
    let env = env_for(config_dir, database_url, upstream);
    let _ = run(
        Command::new(env!("CARGO_BIN_EXE_einfachllm"))
            .arg("migrate")
            .envs(env.iter().cloned()),
        "migrate",
    );
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_einfachllm"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .envs(env.iter().cloned())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start gateway");
    Server {
        child,
        base: format!("http://127.0.0.1:{port}"),
    }
}

async fn wait_health(client: &reqwest::Client, base: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(Instant::now() < deadline, "gateway did not become healthy");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn mint(client: &reqwest::Client, base: &str, name: &str) -> Value {
    mint_for(client, base, name, "team-a").await
}

async fn mint_for(client: &reqwest::Client, base: &str, name: &str, team: &str) -> Value {
    let resp = client
        .post(format!("{base}/admin/keys"))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"team_id": team, "user_id": "user-a", "name": name}))
        .send()
        .await
        .expect("mint");
    assert!(resp.status().is_success(), "mint: {}", resp.status());
    resp.json().await.expect("mint json")
}

fn sse_terminal(text: &str) -> Value {
    for event in text.split("\n\n") {
        let data = event
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join("\n");
        let Ok(parsed) = serde_json::from_str::<Value>(&data) else {
            continue;
        };
        if matches!(
            parsed.get("type").and_then(Value::as_str),
            Some("response.completed" | "response.incomplete")
        ) {
            return parsed["response"].clone();
        }
    }
    panic!("no terminal Responses event in stream: {text}");
}

/// A gateway on a fresh SQLite database with a translated alias, a mixed
/// alias and a native model, gateway state on; returns the config/data dir,
/// the server and the database URL.
async fn start_gateway() -> (PathBuf, Server, String) {
    let upstream = fake_upstream::start().await;
    let dir = std::env::temp_dir().join(format!(
        "einfachllm-response-state-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("providers.yaml"),
        "providers:\n  - id: fake\n    type: cloud\n    region: local\n    base_url: ${FAKE_UPSTREAM_URL}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("models.yaml"),
        "models:\n  \
         - name: chat-model\n    provider: fake\n    upstream_model: bench-model\n    capabilities: [tools]\n  \
         - name: native-model\n    provider: fake\n    upstream_model: responses-model\n    capabilities: [responses]\n\
         aliases:\n  \
         - name: translated\n    targets: [chat-model]\n  \
         - name: mixed\n    targets: [chat-model, native-model]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("settings.yaml"),
        "responses_state_enabled: true\nresponses_state_ttl_seconds: 3600\nopen_regions: [local, eu]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("tenancy.yaml"),
        "organizations:\n  - id: org-a\n    name: Org A\nteams:\n  - id: team-a\n    org: org-a\n    name: Team A\n  - id: team-b\n    org: org-a\n    name: Team B\nusers:\n  - id: user-a\n    org: org-a\n    type: service\n    role: member\n    teams:\n      - team-a\n      - team-b\n",
    )
    .unwrap();
    let database_url = format!("sqlite://{}", dir.join("state.db").display());
    let server = start_server(&dir, &database_url, &upstream);
    (dir, server, database_url)
}

async fn turn(client: &reqwest::Client, base: &str, key: &str, body: Value) -> reqwest::Response {
    client
        .post(format!("{base}/v1/responses"))
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .expect("responses request")
}

async fn stored_rows(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM response_state WHERE team_id = 'team-a'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn translated_previous_response_id_round_trip_owner_and_purge() {
    let (dir, server, database_url) = start_gateway().await;
    let client = reqwest::Client::new();
    wait_health(&client, &server.base).await;

    let first = mint(&client, &server.base, "first").await;
    let first_key = first["key"].as_str().expect("key").to_owned();
    let second = mint(&client, &server.base, "second").await;
    let second_key = second["key"].as_str().expect("key").to_owned();

    // Turn 1: translated target, store true/default → gateway owns the state.
    let resp = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({
            "model": "translated",
            "input": fake_upstream::ECHO_CHAT_REQUEST_PROMPT,
            "store": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("gateway")
    );
    let turn1: Value = resp.json().await.unwrap();
    let id = turn1["id"].as_str().expect("id").to_owned();
    assert!(id.starts_with("resp_"), "{id}");
    assert_eq!(turn1["store"], json!(true));

    // Stored content is ciphertext, not the prompt.
    let pool = sqlx::SqlitePool::connect(&database_url).await.unwrap();
    let body: String = sqlx::query_scalar("SELECT body FROM response_state WHERE response_id = ?")
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(body.starts_with("v1."), "{body}");
    assert!(!body.contains(fake_upstream::ECHO_CHAT_REQUEST_PROMPT));

    // Turn 2: the reconstructed input carries prior user + assistant output +
    // the new user turn to the translated upstream (the fake echoes the chat
    // request body when it sees the marker).
    let turn2: Value = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({
            "model": "translated",
            "input": "second turn",
            "previous_response_id": id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(turn2["previous_response_id"], json!(id));
    assert_eq!(turn2["store"], json!(true));
    let text = turn2["output"][0]["content"][0]["text"]
        .as_str()
        .expect("echoed request");
    assert!(
        text.contains(fake_upstream::ECHO_CHAT_REQUEST_PROMPT),
        "{text}"
    );
    assert!(
        text.contains("\"role\":\"assistant\""),
        "prior assistant output missing: {text}"
    );
    assert!(text.contains("second turn"), "{text}");

    // Foreign owner (another key lineage in the same team) gets 403.
    let foreign = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&second_key)
        .json(&json!({
            "model": "translated",
            "input": "steal",
            "previous_response_id": id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), 403);

    // Mixed native/translated alias refuses previous_response_id explicitly.
    let mixed = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({
            "model": "mixed",
            "input": "hello",
            "previous_response_id": id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mixed.status(), 400);
    let mixed_body: Value = mixed.json().await.unwrap();
    assert!(
        mixed_body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("mixes native Responses and translated targets"),
        "{mixed_body}"
    );

    // store:false keeps nothing; the follow-up is a clear unknown/expired 400.
    let no_store_resp = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({"model": "translated", "input": "ephemeral", "store": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        no_store_resp
            .headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("none")
    );
    let no_store: Value = no_store_resp.json().await.unwrap();
    assert_eq!(no_store["store"], json!(false));
    let no_store_follow = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({
            "model": "translated",
            "input": "again",
            "previous_response_id": no_store["id"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_store_follow.status(), 400);

    // Streaming persists the terminal guarded response before the client sees it.
    let stream_resp = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({"model": "translated", "input": "stream me", "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), 200);
    assert_eq!(
        stream_resp
            .headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("gateway")
    );
    let stream_text = stream_resp.text().await.unwrap();
    let terminal = sse_terminal(&stream_text);
    let stream_id = terminal["id"].as_str().expect("stream id").to_owned();
    assert_eq!(terminal["store"], json!(true));
    let stream_follow = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({
            "model": "translated",
            "input": "after stream",
            "previous_response_id": stream_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_follow.status(), 200);

    // Native-only targets keep the provider passthrough and report provider.
    let native = client
        .post(format!("{}/v1/responses", server.base))
        .bearer_auth(&first_key)
        .json(&json!({"model": "native-model", "input": "hello",
                      "previous_response_id": "resp_provider"}))
        .send()
        .await
        .unwrap();
    assert_eq!(native.status(), 200);
    assert_eq!(
        native
            .headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("provider")
    );

    // Revoking the only live key of the lineage purges its stored transcripts.
    let key_id = first["id"].as_str().expect("key id");
    let revoked = client
        .post(format!("{}/admin/keys/{key_id}/revoke", server.base))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .unwrap();
    assert!(
        revoked.status().is_success(),
        "revoke: {}",
        revoked.status()
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM response_state WHERE team_id = 'team-a'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0, "key revocation must purge lineage state");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rotation keeps a lineage's conversation; a predecessor whose grace
/// expiry has passed does not count as live, so revoking the successor
/// purges the lineage (the same expiry boundary as authentication).
#[tokio::test]
async fn an_expired_predecessor_does_not_keep_a_lineage_alive() {
    let (dir, server, database_url) = start_gateway().await;
    let client = reqwest::Client::new();
    wait_health(&client, &server.base).await;
    let pool = sqlx::SqlitePool::connect(&database_url).await.unwrap();

    let old = mint(&client, &server.base, "rotating").await;
    let old_id = old["id"].as_str().expect("key id").to_owned();
    let first = turn(
        &client,
        &server.base,
        old["key"].as_str().expect("key"),
        json!({"model": "translated", "input": "hello"}),
    )
    .await;
    assert_eq!(first.status(), 200);
    let first: Value = first.json().await.unwrap();

    let rotated: Value = client
        .post(format!("{}/admin/keys/{old_id}/rotate", server.base))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"grace_seconds": 600}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_key = rotated["key"].as_str().expect("rotated key").to_owned();
    let new_id = rotated["id"].as_str().expect("rotated id").to_owned();
    // The successor continues the predecessor's conversation.
    let follow = turn(
        &client,
        &server.base,
        &new_key,
        json!({"model": "translated", "input": "again", "previous_response_id": first["id"]}),
    )
    .await;
    assert_eq!(follow.status(), 200);
    assert_eq!(stored_rows(&pool).await, 2);

    // The predecessor's grace window has passed: it is no longer live.
    sqlx::query("UPDATE api_keys SET expires_at = '2000-01-01 00:00:00.000000' WHERE id = ?")
        .bind(&old_id)
        .execute(&pool)
        .await
        .unwrap();
    let revoked = client
        .post(format!("{}/admin/keys/{new_id}/revoke", server.base))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .unwrap();
    assert!(
        revoked.status().is_success(),
        "revoke: {}",
        revoked.status()
    );
    assert_eq!(
        stored_rows(&pool).await,
        0,
        "an expired predecessor must not keep the lineage's state"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A snapshot that cannot be stored is not reported as stored: a buffered
/// answer says `store: false` with `X-EinfachLLM-Response-State: none`; a
/// stream, whose header and lifecycle events are already sent, says
/// `store: false` on its terminal event. A follow-up gets the unknown-id 400.
#[tokio::test]
async fn a_failed_store_is_reported_as_not_stored() {
    let (dir, server, database_url) = start_gateway().await;
    let client = reqwest::Client::new();
    wait_health(&client, &server.base).await;
    let pool = sqlx::SqlitePool::connect(&database_url).await.unwrap();
    let minted = mint(&client, &server.base, "unstored").await;
    let key = minted["key"].as_str().expect("key").to_owned();

    // Every store now fails at the database.
    sqlx::query("ALTER TABLE response_state RENAME TO response_state_off")
        .execute(&pool)
        .await
        .unwrap();

    let buffered = turn(
        &client,
        &server.base,
        &key,
        json!({"model": "translated", "input": "hello"}),
    )
    .await;
    assert_eq!(buffered.status(), 200);
    assert_eq!(
        buffered
            .headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("none")
    );
    let buffered: Value = buffered.json().await.unwrap();
    assert_eq!(buffered["store"], json!(false));

    let stream = turn(
        &client,
        &server.base,
        &key,
        json!({"model": "translated", "input": "hello", "stream": true}),
    )
    .await;
    assert_eq!(stream.status(), 200);
    assert_eq!(
        stream
            .headers()
            .get("x-einfachllm-response-state")
            .and_then(|v| v.to_str().ok()),
        Some("gateway"),
        "the stream's header is sent before the store runs"
    );
    let terminal = sse_terminal(&stream.text().await.unwrap());
    assert_eq!(terminal["store"], json!(false));

    sqlx::query("ALTER TABLE response_state_off RENAME TO response_state")
        .execute(&pool)
        .await
        .unwrap();
    for id in [&buffered["id"], &terminal["id"]] {
        let follow = turn(
            &client,
            &server.base,
            &key,
            json!({"model": "translated", "input": "again", "previous_response_id": id}),
        )
        .await;
        assert_eq!(follow.status(), 400, "{id} was never stored");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every team shares the provider's account, which serves any id it knows: the
/// gateway refuses the ids it handed to another team.
#[tokio::test]
async fn a_native_response_id_stays_with_the_team_it_was_handed_to() {
    let (dir, server, database_url) = start_gateway().await;
    let client = reqwest::Client::new();
    wait_health(&client, &server.base).await;
    let key = |minted: Value| minted["key"].as_str().expect("key").to_owned();
    let a = key(mint_for(&client, &server.base, "a", "team-a").await);
    let a2 = key(mint_for(&client, &server.base, "a2", "team-a").await);
    let b = key(mint_for(&client, &server.base, "b", "team-b").await);
    let pool = sqlx::SqlitePool::connect(&database_url).await.unwrap();
    let known = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM response_owners")
            .fetch_one(&pool)
            .await
            .unwrap()
    };

    for stream in [false, true] {
        sqlx::query("DELETE FROM response_owners")
            .execute(&pool)
            .await
            .unwrap();
        let body = json!({"model": "native-model", "input": "hello", "stream": stream});
        let answer = turn(&client, &server.base, &a, body).await;
        assert_eq!(answer.status(), 200);
        let text = answer.text().await.unwrap();
        let response: Value = if stream {
            sse_terminal(&text)
        } else {
            serde_json::from_str(&text).unwrap()
        };
        let id = response["id"].as_str().expect("id").to_owned();
        let item = response["output"][0]["id"].as_str().expect("item id");
        let deadline = Instant::now() + Duration::from_secs(10);
        while known().await < 2 {
            assert!(Instant::now() < deadline, "ids never recorded");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for (what, reference) in [
            (
                "previous",
                json!({"previous_response_id": id, "input": "more"}),
            ),
            (
                "item",
                json!({"input": [{"type": "item_reference", "id": item}]}),
            ),
        ] {
            let mut body = reference;
            body["model"] = json!("native-model");
            // Refused first: an answer would hand team B the fake's fixed id.
            let foreign = turn(&client, &server.base, &b, body.clone()).await;
            assert_eq!(foreign.status(), 403, "{what}, stream {stream}");
            let error: Value = foreign.json().await.unwrap();
            assert_eq!(error["error"]["type"], "permission_error");
            for own in [&a, &a2] {
                let served = turn(&client, &server.base, own, body.clone()).await;
                assert_eq!(served.status(), 200, "{what}, stream {stream}");
            }
        }
    }

    // An id the gateway never handed out is the provider's to judge.
    let body = json!({"model": "native-model", "input": "hi",
                      "previous_response_id": "resp_never_seen"});
    assert_eq!(turn(&client, &server.base, &b, body).await.status(), 200);

    // The check fails closed.
    sqlx::query("DROP TABLE response_owners")
        .execute(&pool)
        .await
        .unwrap();
    let body = json!({"model": "native-model", "input": "hi",
                      "previous_response_id": "resp_never_seen"});
    assert_eq!(turn(&client, &server.base, &b, body).await.status(), 503);
    let _ = std::fs::remove_dir_all(&dir);
}
