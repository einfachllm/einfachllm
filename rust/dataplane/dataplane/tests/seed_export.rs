//! The combined seed export round-trips: a deployment's routing, orgs/teams
//! (with governance), SSO group mappings and limit policies export to a
//! first-start document that rebuilds the same state on an empty database.
//!
//! Boots the real binary twice — once from a hand-written seed, once from the
//! exported seed — and proves the second deployment reconstructs the first.
//! Also pins that the *default* export stays the pure document (no tenancy or
//! limit policies), so the editor/CLI round-trip is unchanged.

#[path = "support/gateway.rs"]
mod gateway;

use serde_json::Value as Json;

const MASTER_KEY: &str = "seed-export-master-key-0123456789";

/// A source deployment with everything the seed must carry: an org with a
/// budget policy, teams with limit/guardrail/member policies and an allowlist,
/// SSO group mappings, limit and budget policies with a scope default, and a
/// guardrail policy.
const CONFIG: &str = r#"
runtime:
  currency: EUR
routing:
  providers:
    - id: local
      type: local
      region: local
      base_url: http://127.0.0.1:1
  models:
    - name: m
      provider: local
      upstream_model: m
governance:
  model_rate_limits:
    m:
      total: 600
      successful: 500
  limit_policies:
    team-rpm:
      rpm: 3
    member-rate:
      rpm: 10
  budget_policies:
    org-lifetime:
      windows:
        - amount: 100.0
          period: lifetime
    member-daily:
      windows:
        - amount: 5.0
          period: day
  defaults:
    member: team-rpm
  guardrails:
    policies:
      block-email:
        steps:
          - type: regex
            mode: block
            entities: [email]
access:
  sso:
    issuer: http://127.0.0.1:1/realms/test
    client_id: test-client
    group_mappings:
      - group: G-Admins
        team: alpha
        role: team_admin
      - group: G-Users
        team: alpha
tenancy:
  organizations:
    - id: acme
      name: Acme
      allowed_regions: [eu, local]
      budget_policy: org-lifetime
  teams:
    - id: alpha
      org: acme
      name: Alpha
      limit_policy: team-rpm
      guardrail_policy: block-email
      allowed_models: [m]
      member_limit_policy: member-rate
      member_budget_policy: member-daily
    - id: beta
      org: acme
      name: Beta
"#;

async fn export(client: &reqwest::Client, base: &str, seed: bool) -> Json {
    let url = if seed {
        format!("{base}/admin/api/config/export?seed=true")
    } else {
        format!("{base}/admin/api/config/export")
    };
    let resp = client
        .get(url)
        .bearer_auth(MASTER_KEY)
        .send()
        .await
        .expect("export request");
    assert!(
        resp.status().is_success(),
        "export status: {}",
        resp.status()
    );
    let body: Json = resp.json().await.expect("export JSON");
    assert_eq!(body["seed"].as_bool(), Some(seed), "seed flag echoed");
    serde_json::from_str(body["content"].as_str().expect("content string"))
        .expect("content is JSON")
}

#[tokio::test]
async fn seed_export_round_trips_tenancy_policies_and_sso() {
    let client = gateway::client();

    // Source deployment.
    let a = gateway::boot("seed-export-a", CONFIG, MASTER_KEY, &[]);
    gateway::wait_health(&client, &a.base).await;
    let seed_a = export(&client, &a.base, true).await;

    // The seed carries the structure the pure document never does.
    let tenancy = &seed_a["tenancy"];
    assert_eq!(tenancy["organizations"][0]["id"], "acme");
    // The money ceiling is a budget-policy reference now, not an inline
    // column (D4/D5).
    assert_eq!(tenancy["organizations"][0]["budget_policy"], "org-lifetime");
    // The org's own region list, in display order.
    assert_eq!(
        tenancy["organizations"][0]["allowed_regions"],
        serde_json::json!(["local", "eu"])
    );
    let teams = tenancy["teams"].as_array().expect("teams array");
    assert_eq!(teams.len(), 2);
    let alpha = teams.iter().find(|t| t["id"] == "alpha").expect("alpha");
    assert_eq!(alpha["org"], "acme");
    assert_eq!(alpha["limit_policy"], "team-rpm");
    assert_eq!(alpha["guardrail_policy"], "block-email");
    assert_eq!(alpha["member_limit_policy"], "member-rate");
    // The member budget is a reference of its own.
    assert_eq!(alpha["member_budget_policy"], "member-daily");
    assert_eq!(alpha["allowed_models"][0], "m");
    // Users are left to SSO/SCIM, never exported.
    assert_eq!(tenancy["users"].as_array().expect("users").len(), 0);
    // Limit policies and the scope default ride along.
    assert_eq!(seed_a["governance"]["limit_policies"]["team-rpm"]["rpm"], 3);
    // A rate policy carries rate dimensions only.
    let member_cost = &seed_a["governance"]["limit_policies"]["member-rate"];
    assert_eq!(member_cost["rpm"], 10);
    assert_eq!(seed_a["governance"]["defaults"]["member"], "team-rpm");
    // The budget policies ride along with their windows.
    assert_eq!(
        seed_a["governance"]["budget_policies"]["org-lifetime"]["windows"][0]["amount"],
        100.0
    );
    assert_eq!(
        seed_a["governance"]["budget_policies"]["member-daily"]["windows"][0]["period"],
        "day"
    );
    // Per-model ceilings became limit policies attached to the model (#120):
    // the seed carries the derived policy (including successful_rpm) and the
    // model's reference, so the ceiling survives a redeploy.
    let model_m = seed_a["routing"]["models"]
        .as_array()
        .expect("models")
        .iter()
        .find(|m| m["name"] == "m")
        .expect("model m");
    let m_policy = model_m["limit_policy"]
        .as_str()
        .expect("model m has a limit_policy");
    assert_eq!(seed_a["governance"]["limit_policies"][m_policy]["rpm"], 600);
    assert_eq!(
        seed_a["governance"]["limit_policies"][m_policy]["successful_rpm"],
        500
    );
    // Guardrail policies stay in the document.
    assert!(seed_a["governance"]["guardrails"]["policies"]["block-email"]["steps"].is_array());
    // SSO mappings rebuilt from the team records.
    let mappings = seed_a["access"]["sso"]["group_mappings"]
        .as_array()
        .expect("group_mappings");
    assert_eq!(mappings.len(), 2);
    assert!(mappings
        .iter()
        .any(|m| m["group"] == "G-Admins" && m["role"] == "team_admin"));

    // The default export is still the pure document: no tenancy, no policies.
    let pure = export(&client, &a.base, false).await;
    assert!(
        pure.get("tenancy").is_none(),
        "pure export must omit tenancy"
    );
    assert!(
        pure["governance"].get("limit_policies").is_none(),
        "pure export must omit limit policies"
    );
    assert!(
        pure["governance"].get("model_rate_limits").is_none(),
        "pure export must omit model rate limits"
    );

    // Redeploy: a fresh database started from the exported seed alone.
    let seed_text = serde_json::to_string_pretty(&seed_a).expect("serialize seed");
    let b = gateway::boot("seed-export-b", &seed_text, MASTER_KEY, &[]);
    gateway::wait_health(&client, &b.base).await;

    // The redeployed deployment reconstructs the same seed from its database.
    let seed_b = export(&client, &b.base, true).await;
    assert_eq!(
        seed_a, seed_b,
        "redeployed seed differs from the source seed"
    );
}
