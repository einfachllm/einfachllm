//! End-to-end integration tests for Developer SSO Device Flow (RFC 8628),
//! Claude Code Gateway discovery, and client-facing MCP OAuth 2.1 (RFC 9728,
//! RFC 8414, PKCE S256, RFC 7591 DCR) against the real `einfachllm` binary.

#[path = "support/gateway.rs"]
mod gateway;

use serde_json::{json, Value};

const MASTER_KEY: &str = "oauth-test-master-key-0123456789abcdef";
const PASSWORD: &str = "OAuth-Test-Passw0rd!2026";
const ISSUER: &str = "https://gateway.oauth-test.example";

const CONFIG_ENABLED: &str = r#"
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
upstreams:
  mcp:
    servers:
      - id: demo
        region: local
        base_url: http://127.0.0.1:1/mcp
access:
  login:
    session_cookie_secure: false
  oauth:
    enabled: true
    issuer: https://gateway.oauth-test.example
    access_token_ttl_seconds: 3600
    refresh_token_ttl_seconds: 86400
    device_code_ttl_seconds: 300
    allow_dynamic_registration: true
tenancy:
  organizations:
    - id: acme
      name: Acme
  teams:
    - id: eng
      org: acme
      name: Engineering
    - id: other
      org: acme
      name: Other Team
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
      teams: [other]
"#;

const CONFIG_DISABLED: &str = r#"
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
"#;

#[tokio::test]
async fn oauth_disabled_by_default_fails_closed() {
    let gw = gateway::boot("oauth-off", CONFIG_DISABLED, MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;

    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/claude_code_gateway/.well-known/oauth-authorization-server",
    ] {
        let resp = client
            .get(format!("{}{path}", gw.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path} must 404 when OAuth is disabled");
    }

    let mcp = client
        .post(format!("{}/mcp", gw.base))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp.status(), 401);
    assert!(
        mcp.headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .is_none(),
        "no WWW-Authenticate when OAuth is disabled"
    );
}

#[tokio::test]
async fn device_flow_and_mcp_oauth_pkce_end_to_end() {
    let gw = gateway::boot("oauth-on", CONFIG_ENABLED, MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;

    // 1. RFC 9728 + RFC 8414 + Claude Code Gateway discovery metadata
    let prm: Value = client
        .get(format!("{}/.well-known/oauth-protected-resource", gw.base))
        .header("Host", "spoofed-attacker.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], format!("{ISSUER}/mcp"));
    assert_eq!(prm["authorization_servers"], json!([ISSUER]));

    for path in [
        "/.well-known/oauth-authorization-server",
        "/claude_code_gateway/.well-known/oauth-authorization-server",
    ] {
        let as_meta: Value = client
            .get(format!("{}{path}", gw.base))
            .header("Host", "spoofed-attacker.example")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(as_meta["issuer"], ISSUER);
        assert_eq!(as_meta["token_endpoint"], format!("{ISSUER}/oauth/token"));
        assert_eq!(
            as_meta["device_authorization_endpoint"],
            format!("{ISSUER}/oauth/device/authorize")
        );
        assert_eq!(
            as_meta["registration_endpoint"],
            format!("{ISSUER}/oauth/register")
        );
    }

    // 2. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate header
    let mcp_401 = client
        .post(format!("{}/mcp", gw.base))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_401.status(), 401);
    let www = mcp_401
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .expect("WWW-Authenticate header on /mcp 401");
    assert!(
        www.contains(&format!("{ISSUER}/.well-known/oauth-protected-resource")),
        "unexpected WWW-Authenticate: {www}"
    );

    // Sign Alice in to obtain a session cookie.
    let alice_cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", PASSWORD).await;

    // 3. RFC 8628 Device Flow (Claude Code /login & einfachllm login)
    let dev_init: Value = client
        .post(format!("{}/oauth/device/authorize", gw.base))
        .form(&[("client_id", "claude-code"), ("scope", "llm mcp")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let device_code = dev_init["device_code"].as_str().expect("device_code");
    let user_code = dev_init["user_code"].as_str().expect("user_code");
    assert_eq!(
        dev_init["verification_uri"],
        format!("{ISSUER}/oauth/device")
    );

    // Polling before approval -> authorization_pending
    let pending = client
        .post(format!("{}/oauth/token", gw.base))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", "claude-code"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(pending.status(), 400);
    let pending_body: Value = pending.json().await.unwrap();
    assert_eq!(pending_body["error"], "authorization_pending");

    // Alice tries to approve for a team she is NOT in -> 403
    let wrong_team = client
        .post(format!("{}/oauth/device", gw.base))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("user_code", user_code),
            ("team_id", "other"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_team.status(), 403);

    // Missing CSRF token & X-Requested-With -> 403
    let no_csrf = client
        .post(format!("{}/oauth/device", gw.base))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .form(&[
            ("user_code", user_code),
            ("team_id", "eng"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);

    // Alice approves for her own team `eng` -> 200
    let approved = client
        .post(format!("{}/oauth/device", gw.base))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("user_code", user_code),
            ("team_id", "eng"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), 200);

    // Poll succeeds and returns eoa_ + eor_
    let tok_resp = client
        .post(format!("{}/oauth/token", gw.base))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", "claude-code"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok: Value = tok_resp.json().await.unwrap();
    let access_1 = tok["access_token"].as_str().expect("access_token");
    let refresh_1 = tok["refresh_token"].as_str().expect("refresh_token");
    assert!(access_1.starts_with("eoa_"));
    assert!(refresh_1.starts_with("eor_"));

    // Data plane accepts the OAuth token on /v1/models, /claude_code_gateway/v1/models, and /mcp
    for path in ["/v1/models", "/claude_code_gateway/v1/models"] {
        let m = client
            .get(format!("{}{path}", gw.base))
            .bearer_auth(access_1)
            .send()
            .await
            .unwrap();
        assert_eq!(m.status(), 200, "{path} must accept OAuth access token");
    }
    let mcp_ok = client
        .post(format!("{}/mcp", gw.base))
        .bearer_auth(access_1)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_ok.status(), 200);

    // Refresh rotates tokens and invalidates old access token immediately
    let ref_resp = client
        .post(format!("{}/oauth/token", gw.base))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_1),
            ("client_id", "claude-code"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ref_resp.status(), 200);
    let ref_tok: Value = ref_resp.json().await.unwrap();
    let access_2 = ref_tok["access_token"]
        .as_str()
        .expect("rotated access_token");
    assert_ne!(access_2, access_1);

    let old_rejected = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(access_1)
        .send()
        .await
        .unwrap();
    assert_eq!(
        old_rejected.status(),
        401,
        "rotated-out access token must be rejected"
    );

    let new_ok = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(access_2)
        .send()
        .await
        .unwrap();
    assert_eq!(new_ok.status(), 200);

    // Admin list & revoke
    let listed: Value = client
        .get(format!("{}/admin/api/oauth-tokens", gw.base))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tokens = listed["tokens"].as_array().expect("tokens array");
    assert_eq!(tokens.len(), 1);
    let token_id = tokens[0]["id"].as_str().expect("token id");

    let rev = client
        .post(format!(
            "{}/admin/api/oauth-tokens/{token_id}/revoke",
            gw.base
        ))
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), 200);

    let after_revoke = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(access_2)
        .send()
        .await
        .unwrap();
    assert_eq!(
        after_revoke.status(),
        401,
        "admin-revoked OAuth token must be rejected"
    );

    // 4. OAuth 2.1 + PKCE + Dynamic Client Registration (MCP client flow)
    let bad_reg = client
        .post(format!("{}/oauth/register", gw.base))
        .json(&json!({
            "client_name": "Evil",
            "redirect_uris": ["http://evil.example/cb"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_reg.status(), 400);

    let reg = client
        .post(format!("{}/oauth/register", gw.base))
        .json(&json!({
            "client_name": "Cursor MCP",
            "redirect_uris": ["http://127.0.0.1:43210/callback"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), 201);
    let reg_body: Value = reg.json().await.unwrap();
    let client_id = reg_body["client_id"].as_str().expect("client_id");

    let verifier = "einfachllm_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = einfachllm_core::oidc::pkce_challenge(verifier);

    let authz = client
        .post(format!("{}/oauth/authorize", gw.base))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "mcp"),
            ("state", "xyz-state"),
            ("team_id", "eng"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(authz.status(), 302);
    let loc = authz
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect location");
    let parsed_loc = url::Url::parse(loc).expect("valid redirect URL");
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code param");
    let st = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state param");
    assert_eq!(st, "xyz-state");

    // Wrong PKCE verifier rejected
    let bad_pkce = client
        .post(format!("{}/oauth/token", gw.base))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            (
                "code_verifier",
                "wrong_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pkce.status(), 400);

    // Correct PKCE verifier succeeds
    let pkce_ok = client
        .post(format!("{}/oauth/token", gw.base))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(pkce_ok.status(), 200);
    let pkce_tok: Value = pkce_ok.json().await.unwrap();
    let mcp_access = pkce_tok["access_token"].as_str().expect("mcp access_token");

    let check = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(mcp_access)
        .send()
        .await
        .unwrap();
    assert_eq!(check.status(), 200);

    // Self-revocation (RFC 7009)
    let self_rev = client
        .post(format!("{}/oauth/revoke", gw.base))
        .form(&[("token", mcp_access)])
        .send()
        .await
        .unwrap();
    assert_eq!(self_rev.status(), 200);

    let after_self_rev = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(mcp_access)
        .send()
        .await
        .unwrap();
    assert_eq!(after_self_rev.status(), 401);
}
