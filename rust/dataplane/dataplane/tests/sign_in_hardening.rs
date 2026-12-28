//! Who may sign in as whom, against the real binary: a single sign-on is
//! bound to the account at the identity provider, somebody else's failed
//! logins keep nobody out, and TOTP secrets are stored encrypted.

#[path = "support/gateway.rs"]
mod gateway;

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

const MASTER_KEY: &str = "sign-in-test-master-key-0123456789ab";
const LEGACY_TOTP: &str = "JBSWY3DPEHPK3PXP";

/// A throwaway P-256 pair the fake identity provider signs with.
const IDP_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbZfrk5CrHLQ0uHsU
b2+hQjXGl1vVnRWjvw34vKtPVhihRANCAARlkh5HRV7WVDoD8Kuy183bulW+kpdL
fRc8XSt4XllsBoL7H56YjvlHJOkccbg+p6S7iMWgbnR7GX3h394eiq9l
-----END PRIVATE KEY-----";

struct Idp {
    issuer: String,
    /// The claims of the next ID token.
    claims: Mutex<Value>,
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let issuer = &idp.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    }))
}

async fn jwks() -> Json<Value> {
    Json(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "idp-1",
        "x": "ZZIeR0Ve1lQ6A_CrstfN27pVvpKXS30XPF0reF5ZbAY",
        "y": "gvsfnpiO-Uck6RxxuD6npLuIxaBudHsZfeHf3h6Kr2U",
    }]}))
}

async fn token(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("idp-1".to_owned());
    let key = jsonwebtoken::EncodingKey::from_ec_pem(IDP_KEY.as_bytes()).expect("key");
    let claims = idp.claims.lock().expect("claims").clone();
    let id_token = jsonwebtoken::encode(&header, &claims, &key).expect("sign");
    Json(json!({"id_token": id_token, "token_type": "Bearer"}))
}

async fn start_idp() -> Arc<Idp> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let idp = Arc::new(Idp {
        issuer: format!("http://{}", listener.local_addr().expect("addr")),
        claims: Mutex::new(Value::Null),
    });
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    idp
}

/// One single sign-on as `name` from the provider's account `subject`: `Ok`, or
/// the `sso_error` the browser is sent back with.
async fn single_sign_on(
    client: &reqwest::Client,
    gw: &gateway::Gateway,
    idp: &Idp,
    client_id: &str,
    subject: &str,
    name: &str,
) -> Result<(), String> {
    let start = client
        .get(format!("{}/admin/sso/login", gw.base))
        .send()
        .await
        .expect("sso login");
    let location = start.headers()["location"].to_str().expect("location");
    let target = url::Url::parse(location).unwrap_or_else(|_| panic!("not the IdP: {location}"));
    let param = |wanted: &str| {
        let found = target.query_pairs().find(|(key, _)| key == wanted);
        found.expect("parameter").1.into_owned()
    };
    let cookie = start.headers()["set-cookie"].to_str().expect("cookie");
    let cookie = cookie.split(';').next().expect("pair").to_owned();
    *idp.claims.lock().expect("claims") = json!({
        "iss": idp.issuer, "aud": client_id, "nonce": param("nonce"),
        "exp": chrono::Utc::now().timestamp() + 300,
        "sub": subject, "upn": name, "groups": ["staff"],
    });
    let done = client
        .get(format!("{}/admin/sso/callback", gw.base))
        .query(&[("code", "any"), ("state", &param("state"))])
        .header("Cookie", cookie)
        .send()
        .await
        .expect("callback");
    match done.headers().get("location") {
        None => {
            assert_eq!(done.status(), 200);
            Ok(())
        }
        Some(location) => {
            let location = location.to_str().expect("location");
            Err(location.split_once("sso_error=").expect("error").1.into())
        }
    }
}

fn config(sso: &str) -> String {
    format!(
        r#"
routing:
  providers:
    - id: local-test
      type: local
      region: local
      base_url: http://127.0.0.1:1
  models:
    - name: test-model
      provider: local-test
      upstream_model: m
access:
  login:
    session_cookie_secure: false
{sso}
tenancy:
  organizations:
    - id: acme
      name: Acme
  teams:
    - id: eng
      org: acme
      name: Engineering
  users:
    - id: alice
      org: acme
      type: human
      email: alice@acme.example
      role: member
      teams: [eng]
    - id: bob
      org: acme
      type: human
      email: bob@acme.example
      role: member
      teams: [eng]
"#
    )
}

fn password() -> String {
    format!("Sign-In-{}!2026", uuid::Uuid::new_v4())
}

async fn login(client: &reqwest::Client, base: &str, body: Value) -> reqwest::Response {
    client
        .post(format!("{base}/admin/login"))
        .json(&body)
        .send()
        .await
        .expect("login")
}

#[tokio::test]
async fn a_single_sign_on_stays_with_the_account_it_was_first_used_by() {
    let idp = start_idp().await;
    let sso = format!(
        "  sso:\n    issuer: {}\n    client_id: gateway\n    \
         redirect_url: http://127.0.0.1/admin/sso/callback\n    \
         group_mappings: [{{group: staff, team: eng}}]\n",
        idp.issuer
    );
    let gw = gateway::boot("sso-identity", &config(&sso), MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;
    let sign_on = |subject, name| single_sign_on(&client, &gw, &idp, "gateway", subject, name);

    assert_eq!(sign_on("idp-1", "carol").await, Ok(()));
    assert_eq!(sign_on("idp-1", "Carol").await, Ok(()));
    // The provider gave the name to somebody else.
    let mismatch = Err("identity_mismatch".to_owned());
    assert_eq!(sign_on("idp-2", "carol").await, mismatch);
    assert_eq!(sign_on("idp-1", "carol").await, Ok(()));
    // An administrator hands the account over.
    let released = client
        .delete(format!("{}/admin/api/users/carol/sso-identity", gw.base))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .expect("release");
    assert_eq!(released.status(), 200);
    assert_eq!(sign_on("idp-2", "carol").await, Ok(()));
    assert_eq!(sign_on("idp-1", "carol").await, mismatch);
    // Without the claim nobody can be told apart.
    assert_eq!(sign_on("", "carol").await, Err("claims_invalid".to_owned()));
}

/// Linux answers on all of 127.0.0.0/8, which gives the test a second client
/// address.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn failures_from_elsewhere_do_not_lock_an_account_where_it_signed_in() {
    let gw = gateway::boot("login-lockout", &config(""), MASTER_KEY, &[]);
    let from = |ip: [u8; 4]| {
        reqwest::Client::builder()
            .no_proxy()
            .local_address(std::net::IpAddr::from(ip))
            .build()
            .expect("client")
    };
    let home = from([127, 0, 0, 1]);
    gateway::wait_health(&home, &gw.base).await;
    let secret = password();
    gateway::sign_in(&home, &gw.base, MASTER_KEY, "alice", &secret).await;

    let right = json!({"username": "alice", "password": secret});
    let wrong = json!({"username": "alice", "password": password()});
    let elsewhere = from([127, 0, 0, 2]);
    for _ in 0..5 {
        let refused = login(&elsewhere, &gw.base, wrong.clone()).await;
        assert_eq!(refused.status(), 401);
    }
    // The account is blocked for any address it never signed in from...
    let stranger = from([127, 0, 0, 3]);
    assert_eq!(
        login(&stranger, &gw.base, right.clone()).await.status(),
        429
    );
    // ...but not where its owner sits, and that does not lift the block.
    assert_eq!(login(&home, &gw.base, right.clone()).await.status(), 200);
    assert_eq!(login(&stranger, &gw.base, right).await.status(), 429);
    // Guessing from the known address is limited by that address.
    for _ in 0..5 {
        let refused = login(&home, &gw.base, wrong.clone()).await;
        assert_eq!(refused.status(), 401);
    }
    assert_eq!(login(&home, &gw.base, wrong).await.status(), 429);
}

#[tokio::test]
async fn totp_secrets_are_stored_encrypted() {
    let mut gw = gateway::boot("totp-at-rest", &config(""), MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;
    let database = std::env::temp_dir().join(format!(
        "einfachllm-totp-at-rest-{}/gateway.db",
        std::process::id()
    ));
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", database.display()))
        .await
        .expect("database");
    let stored = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT totp_secret FROM admin_credentials WHERE user_id = 'alice'",
        )
        .fetch_one(&pool)
        .await
        .expect("stored secret")
    };

    let secret = password();
    let cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", &secret).await;
    let change = |path: &str, body: Value| {
        client
            .post(format!("{}/admin/security/totp/{path}", gw.base))
            .header("Cookie", cookie.clone())
            .header("X-Requested-With", "test")
            .json(&body)
            .send()
    };
    let setup = change("setup", json!({"password": secret}))
        .await
        .expect("setup");
    let setup: Value = setup.json().await.expect("setup body");
    let totp = setup["secret"].as_str().expect("secret").to_owned();
    let sealed = stored().await.expect("a secret");
    assert!(sealed.starts_with("enc:v1.") && !sealed.contains(&totp));
    let code =
        |secret: &str, step: i64| einfachllm_core::totp::code_for(secret, step).expect("code");
    let confirmed = change(
        "confirm",
        json!({"password": secret, "code": code(&totp, 0)}),
    )
    .await
    .expect("confirm");
    assert_eq!(confirmed.status(), 200);
    let with = |code: String| json!({"username": "alice", "password": secret, "totp_code": code});
    assert_eq!(
        login(&client, &gw.base, with(code(&totp, 1)))
            .await
            .status(),
        200
    );

    // Another account's value does not open here, and the second factor is
    // refused rather than skipped, until an administrator resets the sign-in.
    let foreign =
        einfachllm_core::config::encrypted_secrets::seal_totp_secret(MASTER_KEY, "u:bob", &totp)
            .expect("seal");
    sqlx::query("UPDATE admin_credentials SET totp_secret = ? WHERE user_id = 'alice'")
        .bind(&foreign)
        .execute(&pool)
        .await
        .expect("swap");
    let refused = login(&client, &gw.base, with(code(&totp, 1))).await;
    assert_eq!(refused.status(), 503);
    gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", &secret).await;
    assert_eq!(stored().await, None);

    // What an earlier release stored in plain text is encrypted at boot.
    sqlx::query(
        "UPDATE admin_credentials SET totp_secret = ?, totp_confirmed = 1, \
         totp_last_counter = 0 WHERE user_id = 'alice'",
    )
    .bind(LEGACY_TOTP)
    .execute(&pool)
    .await
    .expect("legacy");
    gw.restart();
    gateway::wait_health(&client, &gw.base).await;
    let sealed = stored().await.expect("a secret");
    assert!(sealed.starts_with("enc:v1."), "{sealed}");
    assert_eq!(
        login(&client, &gw.base, with(code(LEGACY_TOTP, 0)))
            .await
            .status(),
        200
    );
    pool.close().await;
}
