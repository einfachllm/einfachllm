//! A gateway that starts with a master key, moves to a separate encryption
//! key and then runs without the master key, against the real binary: what
//! was stored stays readable, nothing accepts the master key any more, and
//! setting one again is the way back in.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::{Arc, Mutex};

use axum::http::HeaderMap;
use axum::{Json, Router};
use einfachllm_core::session::{issue_session, SessionKeys, MASTER_SUBJECT};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};

const MASTER_KEY: &str = "first-master-key-0123456789abcdefgh";
const NEW_MASTER_KEY: &str = "second-master-key-0123456789abcdefg";
const ENCRYPTION_KEY: &str = "separate-encryption-key-0123456789ab";
const PROVIDER_KEY: &str = "sk-pasted-provider-key";

const CONFIG: &str = r#"
routing:
  providers:
    - {id: seed, type: local, region: local, base_url: "http://127.0.0.1:1"}
  models:
    - {name: seed-model, provider: seed, upstream_model: m}
access:
  login:
    session_cookie_secure: false
tenancy:
  organizations:
    - {id: acme, name: Acme}
  teams:
    - {id: eng, org: acme, name: Engineering}
    - {id: ops, org: acme, name: Operations}
  users:
    - {id: root, org: acme, type: human, email: root@acme.example, role: admin, teams: [eng]}
    - {id: alice, org: acme, type: human, email: alice@acme.example, role: member, teams: [eng]}
    - {id: bob, org: acme, type: human, email: bob@acme.example, role: member, teams: [ops]}
    - {id: carol, org: acme, type: human, email: carol@acme.example, role: member, teams: [eng, ops]}
"#;

/// Who a request comes from.
#[derive(Clone, Copy)]
enum As<'a> {
    Bearer(&'a str),
    Cookie(&'a str),
}

async fn call(
    client: &Client,
    who: As<'_>,
    method: Method,
    url: String,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = client
        .request(method, url)
        .header("x-requested-with", "XMLHttpRequest");
    request = match who {
        As::Bearer(token) => request.header("authorization", format!("Bearer {token}")),
        As::Cookie(cookie) => request.header("cookie", cookie),
    };
    if let Some(body) = body {
        request = request.json(&body);
    }
    let answer = request.send().await.expect("answer");
    let status = answer.status();
    (status, answer.json().await.unwrap_or(Value::Null))
}

/// A provider that keeps the credentials it was called with.
async fn upstream() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = Router::new().fallback(move |headers: HeaderMap| {
        let auth = headers.get("authorization").cloned();
        log.lock()
            .unwrap()
            .push(auth.map_or(String::new(), |v| v.to_str().unwrap().to_owned()));
        async {
            Json(json!({
                "id": "c1", "object": "chat.completion", "created": 1, "model": "m",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": "hi"}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, seen)
}

/// A Vault that holds both keys, on a thread of its own: the test waits for
/// the binary's commands without yielding.
fn vault() -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let body = json!({"data": {"data": {
        "master_key": MASTER_KEY, "encryption_key": ENCRYPTION_KEY}}})
    .to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    base
}

async fn login(client: &Client, base: &str, body: Value) -> StatusCode {
    let answer = client
        .post(format!("{base}/admin/login"))
        .json(&body)
        .send()
        .await
        .expect("login");
    answer.status()
}

#[tokio::test]
async fn the_master_key_can_be_retired_and_brought_back() {
    let (provider, seen) = upstream().await;
    let client = gateway::client();
    let mut gw = gateway::boot("without-master", CONFIG, MASTER_KEY, &[]);
    gateway::wait_health(&client, &gw.base).await;

    // Set up with the master key: a pasted provider key, an admin, an API key.
    let url = |gw: &gateway::Gateway, path: &str| format!("{}{path}", gw.base);
    for (path, body) in [
        (
            "/admin/api/config/items/providers",
            json!({"entry": {"id": "pasted", "type": "local", "region": "local",
                             "base_url": provider}, "api_key": PROVIDER_KEY}),
        ),
        (
            "/admin/api/config/items/models",
            json!({"entry": {"name": "pasted-model", "provider": "pasted", "upstream_model": "m"}}),
        ),
        ("/admin/reload", json!({})),
    ] {
        let (status, answer) = call(
            &client,
            As::Bearer(MASTER_KEY),
            Method::POST,
            url(&gw, path),
            Some(body),
        )
        .await;
        assert_eq!(status, 200, "{path}: {answer}");
    }
    let (_, key) = call(
        &client,
        As::Bearer(MASTER_KEY),
        Method::POST,
        url(&gw, "/admin/keys"),
        Some(json!({"team_id": "eng", "user_id": "alice", "name": "app"})),
    )
    .await;
    let api_key = key["key"].as_str().expect("an API key").to_owned();
    let password = format!("Root-{}!2026", uuid::Uuid::new_v4());
    gateway::sign_in(&client, &gw.base, MASTER_KEY, "root", &password).await;
    let chat = |gw: &gateway::Gateway| {
        let (client, api_key) = (client.clone(), api_key.clone());
        let (url, seen) = (url(gw, "/v1/chat/completions"), seen.clone());
        async move {
            seen.lock().unwrap().clear();
            let body = json!({"model": "pasted-model",
                              "messages": [{"role": "user", "content": "hello"}]});
            let (status, answer) =
                call(&client, As::Bearer(&api_key), Method::POST, url, Some(body)).await;
            assert_eq!(status, 200, "{answer}");
            assert_eq!(*seen.lock().unwrap(), [format!("Bearer {PROVIDER_KEY}")]);
        }
    };
    chat(&gw).await;

    assert!(
        !gw.command(&["rekey"]).status.success(),
        "rekey needs both keys"
    );
    // Dropping the master key before the move is refused with the reason.
    gw.set_env("EINFACHLLM_ENCRYPTION_KEY", ENCRYPTION_KEY);
    gw.set_env("EINFACHLLM_MASTER_KEY", "");
    let early = gw.command(&["gateway", "--host", "127.0.0.1", "--port", "0"]);
    let reason = String::from_utf8_lossy(&early.stderr).into_owned();
    assert!(
        !early.status.success() && reason.contains("different key"),
        "{reason}"
    );
    gw.set_env("EINFACHLLM_MASTER_KEY", MASTER_KEY);

    // Both keys, now read from a vault: what the plain master key encrypted
    // still opens.
    gw.set_env("VAULT_ADDR", &vault());
    gw.set_env("VAULT_TOKEN", "test-token");
    for (name, field) in [
        ("EINFACHLLM_MASTER_KEY", "master_key"),
        ("EINFACHLLM_ENCRYPTION_KEY", "encryption_key"),
    ] {
        let reference = format!("${{vault:secret/data/einfachllm/gateway#{field}}}");
        gw.set_env(name, &reference);
    }
    gw.restart();
    gateway::wait_health(&client, &gw.base).await;
    chat(&gw).await;

    // Move, twice: the second run finds nothing left to do.
    for moved in ["moved 2 credential(s)", "moved 0 credential(s)"] {
        let out = gw.command(&["rekey"]);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains(moved), "{text}");
        assert!(!text.contains(PROVIDER_KEY));
    }

    // The draft and the published version still name the same credential.
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT attributes FROM providers WHERE id = 'pasted'")
            .fetch_all(&gw.database().await)
            .await
            .unwrap();
    assert_eq!(stored.len(), 1, "{stored:?}");

    // No master key any more.
    gw.set_env("EINFACHLLM_MASTER_KEY", "");
    gw.restart();
    gateway::wait_health(&client, &gw.base).await;
    chat(&gw).await;
    let keys = url(&gw, "/admin/api/keys");
    let signed_as_master = |master| {
        let keys = SessionKeys {
            server: ENCRYPTION_KEY,
            master,
        };
        format!(
            "einfachllm_admin={}",
            issue_session(keys, MASTER_SUBJECT, None)
        )
    };
    let with_encryption_key_only = format!(
        "einfachllm_admin={}",
        issue_session(ENCRYPTION_KEY, MASTER_SUBJECT, None)
    );
    for who in [
        As::Bearer(MASTER_KEY),
        As::Bearer(""),
        As::Bearer(ENCRYPTION_KEY),
        As::Cookie(&signed_as_master(MASTER_KEY)),
        As::Cookie(&signed_as_master("")),
        As::Cookie(&with_encryption_key_only),
    ] {
        let (status, _) = call(&client, who, Method::GET, keys.clone(), None).await;
        assert_eq!(status, 401);
    }
    for value in [MASTER_KEY, "", ENCRYPTION_KEY] {
        let status = login(&client, &gw.base, json!({"master_key": value})).await;
        assert_eq!(status, 403, "{value:?}");
    }
    let status: Value = client
        .get(url(&gw, "/admin/setup-status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["master_key_configured"], false);
    assert_eq!(status["master_key_login"], false);

    // The admin signs in as themselves and hands a script a limited token.
    let signed_in = client
        .post(url(&gw, "/admin/login"))
        .json(&json!({"username": "root", "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(signed_in.status(), 200);
    let admin = signed_in.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let tokens = url(&gw, "/admin/operator-tokens");
    let mint = |who, body: Value| call(&client, who, Method::POST, tokens.clone(), Some(body));
    for (body, expected) in [
        // Not without teams, not with more than a team can hold.
        (json!({"name": "t", "permissions": ["keys:write"]}), 422),
        (
            json!({"name": "t", "permissions": ["keys:write"], "teams": []}),
            422,
        ),
        (
            json!({"name": "t", "permissions": ["keys:write", "config:write"], "teams": ["eng"]}),
            422,
        ),
        (
            json!({"name": "t", "permissions": ["tenancy:write"], "teams": ["eng"]}),
            422,
        ),
        (
            json!({"name": "t", "permissions": ["keys:write"], "teams": ["nope"]}),
            404,
        ),
    ] {
        let (status, answer) = mint(As::Cookie(&admin), body.clone()).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let (status, minted) = mint(
        As::Cookie(&admin),
        json!({"name": "portal", "permissions": ["keys:write", "keys:read"], "teams": ["eng"]}),
    )
    .await;
    assert_eq!(status, 201, "{minted}");
    assert_eq!(minted["teams"], json!(["eng"]));
    let token = minted["token"].as_str().unwrap().to_owned();

    // It creates keys for ordinary members of its team and for nobody else.
    let new_keys = url(&gw, "/admin/keys");
    for (team, user, expected) in [
        ("eng", "alice", 200),
        ("eng", "root", 403),
        // Also in a team the token does not have.
        ("eng", "carol", 403),
        ("ops", "bob", 403),
    ] {
        let body = json!({"team_id": team, "user_id": user, "name": "by-token"});
        let (status, answer) = call(
            &client,
            As::Bearer(&token),
            Method::POST,
            new_keys.clone(),
            Some(body),
        )
        .await;
        assert_eq!(status, expected, "{user} in {team}: {answer}");
    }
    // It sees its own team's keys only and manages no tokens.
    call(
        &client,
        As::Cookie(&admin),
        Method::POST,
        new_keys.clone(),
        Some(json!({"team_id": "ops", "user_id": "bob", "name": "foreign"})),
    )
    .await;
    let (status, listed) = call(&client, As::Bearer(&token), Method::GET, keys.clone(), None).await;
    assert_eq!(status, 200);
    assert!(listed.to_string().contains("by-token"));
    assert!(!listed.to_string().contains("foreign"), "{listed}");
    let body = json!({"name": "peer", "permissions": ["keys:read"]});
    assert_eq!(mint(As::Bearer(&token), body).await.0, 403);

    // A deleted team takes the token's reach with it, also for its successor.
    let team = url(&gw, "/admin/api/teams/eng?cascade=true");
    let (status, answer) = call(&client, As::Cookie(&admin), Method::DELETE, team, None).await;
    assert_eq!(status, 200, "{answer}");
    let (_, left) = call(
        &client,
        As::Cookie(&admin),
        Method::GET,
        tokens.clone(),
        None,
    )
    .await;
    assert_eq!(left[0]["teams"], json!([]));

    // The way back in: any new master key, not the old one.
    gw.set_env("EINFACHLLM_MASTER_KEY", NEW_MASTER_KEY);
    gw.restart();
    gateway::wait_health(&client, &gw.base).await;
    let keys = url(&gw, "/admin/api/keys");
    for (master, expected) in [(NEW_MASTER_KEY, 200), (MASTER_KEY, 401)] {
        let (status, _) = call(&client, As::Bearer(master), Method::GET, keys.clone(), None).await;
        assert_eq!(status, expected);
        assert_eq!(
            login(&client, &gw.base, json!({"master_key": master})).await,
            expected
        );
    }
    let (status, _) = call(&client, As::Cookie(&admin), Method::GET, keys, None).await;
    assert_eq!(status, 200, "a new master key signs nobody out");
}

#[tokio::test]
async fn the_gateway_refuses_keys_it_should_not_start_with() {
    let mut gw = gateway::boot("start-keys", CONFIG, MASTER_KEY, &[]);
    for (master, encryption, reason) in [
        ("", "", "must be set"),
        (MASTER_KEY, MASTER_KEY, "two different secrets"),
        ("", "too-short", "EINFACHLLM_ENCRYPTION_KEY is 9 characters"),
        (
            "too-short",
            ENCRYPTION_KEY,
            "EINFACHLLM_MASTER_KEY is 9 characters",
        ),
    ] {
        gw.set_env("EINFACHLLM_MASTER_KEY", master);
        gw.set_env("EINFACHLLM_ENCRYPTION_KEY", encryption);
        let out = gw.command(&["gateway", "--host", "127.0.0.1", "--port", "0"]);
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && text.contains(reason), "{text}");
    }
}
