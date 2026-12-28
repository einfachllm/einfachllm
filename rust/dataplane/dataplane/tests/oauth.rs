//! End-to-end integration tests for Developer SSO Device Flow (RFC 8628),
//! Claude Code Gateway discovery, and client-facing MCP OAuth 2.1 (RFC 9728,
//! RFC 8414, PKCE S256, RFC 7591 DCR) against the real `einfachllm` binary.

#[path = "support/gateway.rs"]
mod gateway;

use serde_json::{json, Value};

const MASTER_KEY: &str = "oauth-test-master-key-0123456789abcdef";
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
    trusted_redirect_hosts: [Trusted.example]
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

    // Sign Alice in to obtain a session cookie. A browser sends it only to
    // paths under its `Path` attribute, so the consent pages must live there.
    let password = format!("OAuth-Test-{}!2026", uuid::Uuid::new_v4());
    let alice_cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", &password).await;
    let login = client
        .post(format!("{}/admin/login", gw.base))
        .json(&json!({"username": "alice", "password": &password}))
        .send()
        .await
        .unwrap();
    let set_cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("session Set-Cookie")
        .to_owned();
    let cookie_path = set_cookie
        .split(';')
        .map(str::trim)
        .find_map(|attr| attr.strip_prefix("Path="))
        .expect("cookie Path");
    for consent in ["/admin/oauth/device", "/admin/oauth/authorize"] {
        assert!(
            consent.starts_with(cookie_path),
            "the session cookie (Path={cookie_path}) must reach {consent}"
        );
    }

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

    // The advertised verification URI hands over to the consent page under
    // the cookie's path, keeping the query.
    let handover = client
        .get(format!("{}/oauth/device?user_code={user_code}", gw.base))
        .send()
        .await
        .unwrap();
    assert_eq!(handover.status(), 200);
    let handover_html = handover.text().await.unwrap();
    assert!(
        handover_html.contains(&format!("url=/admin/oauth/device?user_code={user_code}")),
        "{handover_html}"
    );
    let consent_page = client
        .get(format!(
            "{}/admin/oauth/device?user_code={user_code}",
            gw.base
        ))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(consent_page.status(), 200);
    // The page names what is being approved, and says the name proves nothing.
    let consent_html = consent_page.text().await.unwrap();
    for expected in [
        "action=\"/admin/oauth/device\"",
        "Authorize claude-code",
        "<code>llm mcp</code>",
        user_code,
        "Unverified app.",
        "value=\"approve\"",
    ] {
        assert!(
            consent_html.contains(expected),
            "{expected}: {consent_html}"
        );
    }
    // Without a code that can be approved there is nothing to approve.
    for (query, rejected) in [("", false), ("?user_code=BBBB-BBBB", true)] {
        let page = client
            .get(format!("{}/admin/oauth/device{query}", gw.base))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(page.status(), 200);
        let html = page.text().await.unwrap();
        assert!(html.contains("method=\"GET\""), "{html}");
        assert!(!html.contains("value=\"approve\""), "{html}");
        assert_eq!(html.contains("not valid or has expired"), rejected);
    }

    // An unsupported scope is refused at initiation.
    let bad_scope = client
        .post(format!("{}/oauth/device/authorize", gw.base))
        .form(&[("client_id", "claude-code"), ("scope", "admin")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_scope.status(), 400);
    let bad_scope_body: Value = bad_scope.json().await.unwrap();
    assert_eq!(bad_scope_body["error"], "invalid_scope");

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
        .post(format!("{}/admin/oauth/device", gw.base))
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
        .post(format!("{}/admin/oauth/device", gw.base))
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
        .post(format!("{}/admin/oauth/device", gw.base))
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
    // Anyone can register under any name, so a website receives codes only
    // when an administrator listed its host, matched exactly.
    for uri in [
        "https://evil.example/cb",
        "https://trusted.example.evil.example/cb",
        "https://sub.trusted.example/cb",
        "https://trusted.example@evil.example/cb",
    ] {
        let refused = client
            .post(format!("{}/oauth/register", gw.base))
            .json(&json!({"client_name": "Claude Code", "redirect_uris": [uri]}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 400, "{uri}");
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"], "invalid_redirect_uri", "{uri}");
    }
    let web_reg = client
        .post(format!("{}/oauth/register", gw.base))
        .json(&json!({
            "client_name": "Web Client",
            "redirect_uris": ["https://trusted.example/cb"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(web_reg.status(), 201);
    let web_reg: Value = web_reg.json().await.unwrap();
    // A client registered before the list existed is held to it as well.
    let db = std::env::temp_dir().join(format!(
        "einfachllm-oauth-on-{}/gateway.db",
        std::process::id()
    ));
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, \
         token_endpoint_auth_method, created_at) VALUES ('oac_old', 'Claude Code', \
         '[\"https://evil.example/cb\"]', '[\"authorization_code\"]', 'none', '2026-01-01 00:00:00')",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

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

    // The consent page allows its form to be redirected to the callback
    // (Chromium applies form-action to the post's redirect).
    let consent = client
        .get(format!("{}/admin/oauth/authorize", gw.base))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "mcp"),
            ("state", "xyz-state"),
        ])
        .header(reqwest::header::COOKIE, &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(consent.status(), 200);
    let csp = consent
        .headers()
        .get(reqwest::header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        csp.contains("form-action 'self' http://127.0.0.1:43210"),
        "{csp}"
    );
    let page = consent.text().await.unwrap();
    assert!(page.contains("Unverified app."), "{page}");
    assert!(page.contains("a program running on <strong>this device</strong>"));

    let approval = |client_id: String, redirect_uri: &'static str| {
        let params = [
            ("response_type", "code".to_owned()),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri.to_owned()),
            ("code_challenge", challenge.clone()),
            ("code_challenge_method", "S256".to_owned()),
            ("scope", "mcp".to_owned()),
            ("team_id", "eng".to_owned()),
            ("decision", "approve".to_owned()),
        ];
        let url = format!("{}/admin/oauth/authorize", gw.base);
        let page = client.get(&url).query(&params);
        let submit = client
            .post(&url)
            .header("X-Requested-With", "einfachllm")
            .form(&params);
        [page, submit].map(|req| req.header(reqwest::header::COOKIE, &alice_cookie).send())
    };
    let web_id = web_reg["client_id"].as_str().unwrap().to_owned();
    let [page, _] = approval(web_id, "https://trusted.example/cb");
    let page = page.await.unwrap();
    assert_eq!(page.status(), 200);
    let page = page.text().await.unwrap();
    assert!(
        page.contains("the website <strong>trusted.example</strong>"),
        "{page}"
    );
    for refused in approval("oac_old".to_owned(), "https://evil.example/cb") {
        let refused = refused.await.unwrap();
        assert_eq!(refused.status(), 400);
        assert!(refused.headers().get(reqwest::header::LOCATION).is_none());
    }

    // Once client and callback are verified, request errors go to the
    // callback with the client's state.
    let no_pkce = client
        .get(format!("{}/admin/oauth/authorize", gw.base))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("state", "s1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(no_pkce.status(), 302);
    let no_pkce_loc = url::Url::parse(
        no_pkce
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        no_pkce_loc.origin().ascii_serialization(),
        "http://127.0.0.1:43210"
    );
    let pairs: std::collections::HashMap<_, _> = no_pkce_loc.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("error").map(String::as_str),
        Some("invalid_request")
    );
    assert_eq!(pairs.get("state").map(String::as_str), Some("s1"));

    let authz = client
        .post(format!("{}/admin/oauth/authorize", gw.base))
        .header(reqwest::header::COOKIE, &alice_cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "mcp"),
            ("state", "xyz-state"),
            ("resource", "https://gateway.oauth-test.example/mcp/"),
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
    assert!(
        pkce_tok["refresh_token"].as_str().is_some(),
        "the client registered the refresh_token grant by default"
    );

    // An MCP-only token bound to the MCP resource reaches /mcp and nothing
    // else: the LLM surface answers 403 insufficient_scope.
    let llm_refused = client
        .get(format!("{}/v1/models", gw.base))
        .bearer_auth(mcp_access)
        .send()
        .await
        .unwrap();
    assert_eq!(llm_refused.status(), 403);
    let llm_refused_body: Value = llm_refused.json().await.unwrap();
    assert_eq!(llm_refused_body["error"]["type"], "insufficient_scope");
    let mcp_allowed = client
        .post(format!("{}/mcp", gw.base))
        .bearer_auth(mcp_access)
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
    assert_eq!(mcp_allowed.status(), 200);

    // Self-revocation (RFC 7009)
    let self_rev = client
        .post(format!("{}/oauth/revoke", gw.base))
        .form(&[("token", mcp_access)])
        .send()
        .await
        .unwrap();
    assert_eq!(self_rev.status(), 200);

    let after_self_rev = client
        .post(format!("{}/mcp", gw.base))
        .bearer_auth(mcp_access)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_self_rev.status(), 401);
}

/// Sign a device in as `cookie`'s user; the access and the refresh token.
async fn device_login(client: &reqwest::Client, base: &str, cookie: &str) -> (String, String) {
    let init: Value = client
        .post(format!("{base}/oauth/device/authorize"))
        .form(&[("client_id", "claude-code")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let approved = client
        .post(format!("{base}/admin/oauth/device"))
        .header(reqwest::header::COOKIE, cookie)
        .header("X-Requested-With", "einfachllm")
        .form(&[
            ("user_code", init["user_code"].as_str().unwrap()),
            ("team_id", "eng"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(approved.status(), 200);
    let token: Value = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", init["device_code"].as_str().unwrap()),
            ("client_id", "claude-code"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (
        token["access_token"].as_str().expect("access").to_owned(),
        token["refresh_token"].as_str().expect("refresh").to_owned(),
    )
}

/// Whoever knew the old password must not stay in through a device they
/// approved with it, whichever way the password is changed.
#[tokio::test]
async fn a_new_password_ends_the_users_device_logins() {
    let config = CONFIG_ENABLED.replace(
        "access:\n",
        "access:\n  invites:\n    base_url: https://gateway.oauth-test.example\n",
    );
    let gw = gateway::boot("oauth-password", &config, MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;
    let passwords: Vec<String> = (0..4)
        .map(|_| format!("OAuth-Test-{}!2026", uuid::Uuid::new_v4()))
        .collect();
    let mut cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", &passwords[0]).await;

    for (n, how) in [(1, "own"), (2, "admin"), (3, "invite")] {
        let (access, refresh) = device_login(&client, &gw.base, &cookie).await;
        let works = || async {
            client
                .get(format!("{}/v1/models", gw.base))
                .bearer_auth(&access)
                .send()
                .await
                .unwrap()
                .status()
        };
        assert_eq!(works().await, 200, "{how}: before");
        let changed = match how {
            "own" => client
                .post(format!("{}/admin/security/password", gw.base))
                .header(reqwest::header::COOKIE, &cookie)
                .header("X-Requested-With", "einfachllm")
                .json(&json!({"current_password": passwords[0], "new_password": passwords[n]})),
            "admin" => client
                .post(format!("{}/admin/users/alice/password", gw.base))
                .bearer_auth(MASTER_KEY)
                .json(&json!({"new_password": passwords[n]})),
            _ => {
                let invite: Value = client
                    .post(format!("{}/admin/api/users/alice/invite", gw.base))
                    .bearer_auth(MASTER_KEY)
                    .json(&json!({}))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let url = invite["url"]
                    .as_str()
                    .unwrap_or_else(|| panic!("invite: {invite}"));
                let token = url.split_once('#').expect("token").1;
                client
                    .post(format!("{}/admin/invite/accept", gw.base))
                    .json(&json!({"token": token, "new_password": passwords[n]}))
            }
        }
        .send()
        .await
        .unwrap();
        assert_eq!(changed.status(), 200, "{how}: change");
        assert_eq!(works().await, 401, "{how}: access token");
        let refreshed = client
            .post(format!("{}/oauth/token", gw.base))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("client_id", "claude-code"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(refreshed.status(), 400, "{how}: refresh token");
        cookie = gateway::sign_in(&client, &gw.base, MASTER_KEY, "alice", &passwords[n]).await;
    }
}

/// Both endpoints write a row for anyone who asks, so each client address gets
/// a bounded number a minute.
#[tokio::test]
async fn anonymous_registrations_and_device_requests_are_limited() {
    let gw = gateway::boot("oauth-limits", CONFIG_ENABLED, MASTER_KEY, &[]);
    let client = gateway::client();
    gateway::wait_health(&client, &gw.base).await;
    for (path, limit) in [("register", 20), ("device/authorize", 60)] {
        let ask = || async {
            let request = client.post(format!("{}/oauth/{path}", gw.base));
            let request = match path {
                "register" => {
                    request.json(&json!({"redirect_uris": ["http://127.0.0.1:43210/callback"]}))
                }
                _ => request.form(&[("client_id", "claude-code")]),
            };
            request.send().await.unwrap()
        };
        for n in 0..limit {
            let status = ask().await.status();
            assert!(status.is_success(), "{path} request {n}: {status}");
        }
        // The bucket refills while it is emptied: a few more may pass.
        let mut refused = ask().await;
        for _ in 0..limit {
            if refused.status() == 429 {
                break;
            }
            refused = ask().await;
        }
        assert_eq!(refused.status(), 429, "{path}");
        assert!(refused.headers().contains_key("retry-after"), "{path}");
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["error"], "temporarily_unavailable", "{path}");
    }
}
