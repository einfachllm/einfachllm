#[path = "support/gateway.rs"]
mod gateway;

use serde_json::{json, Value};

const MASTER_KEY: &str = "bedrock-live-master-key-0123456789";

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} must be set for the ignored Bedrock live test"))
}

fn provider_region(region: &str) -> &'static str {
    match region.split('-').next().unwrap_or("") {
        "eu" => "eu",
        "us" | "ca" => "north_america",
        "sa" => "south_america",
        "ap" | "me" => "asia",
        "af" => "africa",
        _ => "north_america",
    }
}

async fn call(
    http: &reqwest::Client,
    base: &str,
    key: &str,
    path: &str,
    body: Value,
) -> reqwest::Response {
    http.post(format!("{base}{path}"))
        .bearer_auth(key)
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await
        .expect("live request")
}

#[tokio::test]
#[ignore = "needs BEDROCK_TEST_AWS_REGION, BEDROCK_TEST_AWS_ACCESS_KEY_ID, BEDROCK_TEST_AWS_SECRET_ACCESS_KEY and BEDROCK_TEST_MODEL_ID"]
async fn live_bedrock_serves_chat_messages_and_responses_buffered_and_streamed() {
    let region = required("BEDROCK_TEST_AWS_REGION");
    let access_key = required("BEDROCK_TEST_AWS_ACCESS_KEY_ID");
    let secret_key = required("BEDROCK_TEST_AWS_SECRET_ACCESS_KEY");
    let model = required("BEDROCK_TEST_MODEL_ID");
    let model_yaml = serde_json::to_string(&model).expect("model yaml");
    let region_kind = provider_region(&region);
    let config = format!(
        r#"routing:
  providers:
    - id: live-bedrock
      type: cloud
      region: {region_kind}
      protocol: bedrock
      base_url: https://bedrock-runtime.{region}.amazonaws.com
      aws_region: {region}
      aws_access_key_id: ${{BEDROCK_TEST_AWS_ACCESS_KEY_ID}}
      aws_secret_access_key: ${{BEDROCK_TEST_AWS_SECRET_ACCESS_KEY}}
  models:
    - name: live-model
      provider: live-bedrock
      upstream_model: {model_yaml}
tenancy:
  organizations:
    - id: org-live
      name: Live Org
  teams:
    - id: team-live
      org: org-live
      name: Live Team
  users:
    - id: live-user
      org: org-live
      type: service
      role: member
      teams: [team-live]
"#
    );
    let env = [
        ("BEDROCK_TEST_AWS_REGION", region),
        ("BEDROCK_TEST_AWS_ACCESS_KEY_ID", access_key),
        ("BEDROCK_TEST_AWS_SECRET_ACCESS_KEY", secret_key),
    ];
    let gw = gateway::boot("bedrock-live", &config, MASTER_KEY, &env);
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let mint = http
        .post(format!("{}/admin/keys", gw.base))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"team_id": "team-live", "user_id": "live-user", "name": "live"}))
        .send()
        .await
        .expect("mint key");
    assert!(mint.status().is_success(), "mint: {}", mint.status());
    let mint: Value = mint.json().await.expect("mint json");
    let key = mint["key"].as_str().expect("key").to_owned();

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/chat/completions",
        json!({"model": "live-model", "max_tokens": 8,
               "messages": [{"role": "user", "content": "Say hi."}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("chat body");
    assert!(body["choices"][0]["message"].is_object(), "{body}");

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/chat/completions",
        json!({"model": "live-model", "max_tokens": 8, "stream": true,
               "messages": [{"role": "user", "content": "Say hi."}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.expect("chat stream");
    assert!(text.contains("data: [DONE]"), "{text}");

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/messages",
        json!({"model": "live-model", "max_tokens": 8,
               "messages": [{"role": "user", "content": "Say hi."}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("messages body");
    assert_eq!(body["type"], "message");

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/messages",
        json!({"model": "live-model", "max_tokens": 8, "stream": true,
               "messages": [{"role": "user", "content": "Say hi."}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.expect("messages stream");
    assert!(text.contains("message_stop"), "{text}");

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/responses",
        json!({"model": "live-model", "max_output_tokens": 8, "input": "Say hi."}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("responses body");
    assert!(body["output"].is_array(), "{body}");

    let resp = call(
        &http,
        &gw.base,
        &key,
        "/v1/responses",
        json!({"model": "live-model", "max_output_tokens": 8, "input": "Say hi.",
               "stream": true}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.expect("responses stream");
    assert!(text.contains("response."), "{text}");
}
