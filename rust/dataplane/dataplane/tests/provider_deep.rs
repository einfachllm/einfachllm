#[path = "support/gateway.rs"]
mod gateway;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Json, Router};
use serde_json::{json, Value};

const MASTER_KEY: &str = "provider-deep-master-key-0123456789";
const AZURE_KEY: &str = "deep-azure-key";
const AZURE_SECRET: &str = "deep-azure-secret";
const FALLBACK_KEY: &str = "deep-fallback-key";

#[derive(Default)]
struct Mock {
    mints: AtomicUsize,
    azure_key_calls: AtomicUsize,
    azure_entra_calls: AtomicUsize,
    azure_throttle_calls: AtomicUsize,
    bedrock_retry_calls: AtomicUsize,
    bedrock_throttle_calls: AtomicUsize,
    bedrock_timeout_calls: AtomicUsize,
    fallback_calls: AtomicUsize,
}

const TENANCY: &str = r#"tenancy:
  organizations:
    - id: org-deep
      name: Deep Org
  teams:
    - id: team-deep
      org: org-deep
      name: Deep Team
  users:
    - id: deep-user
      org: org-deep
      type: service
      role: member
      teams: [team-deep]
"#;

fn azure_error(
    status: StatusCode,
    code: &'static str,
    message: &str,
    retry_after: Option<&'static str>,
) -> Response {
    let mut resp = (
        status,
        Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response();
    if let Some(value) = retry_after {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static(value));
    }
    resp
}

fn chat_body(model: &str, content: &str) -> Value {
    json!({
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": 1_700_000_000,
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
}

fn azure_stream(model: &str) -> Response {
    let chunk = |delta: Value, finish: Option<&str>| {
        format!(
            "data: {}\n\n",
            json!({
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "created": 1_700_000_000,
                "model": model,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            })
        )
    };
    let mut body = format!(
        "data: {}\n\n",
        json!({
            "choices": [],
            "created": 0,
            "id": "",
            "model": "",
            "object": "",
            "prompt_filter_results": [{"prompt_index": 0, "content_filter_results": {}}],
        })
    );
    body.push_str(&chunk(json!({"role": "assistant"}), None));
    body.push_str(&chunk(json!({"content": "ok"}), None));
    body.push_str(&chunk(json!({}), Some("stop")));
    body.push_str("data: [DONE]\n\n");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(body))
        .expect("stream response")
}

fn bedrock_error(status: StatusCode, kind: &'static str, message: &str) -> Response {
    let mut resp = (status, Json(json!({"message": message}))).into_response();
    resp.headers_mut()
        .insert("x-amzn-errortype", HeaderValue::from_static(kind));
    resp
}

fn bedrock_message(model: &str) -> Value {
    json!({
        "id": "msg_mock",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 5, "output_tokens": 2}
    })
}

async fn entra_token(
    State(state): State<Arc<Mock>>,
    Path(tenant): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let field = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    if tenant != "11111111-2222-3333-4444-555555555555"
        || field("grant_type") != "client_credentials"
        || field("client_id") != "deep-client"
        || field("client_secret") != AZURE_SECRET
        || field("scope") != "https://cognitiveservices.azure.com/.default"
    {
        return azure_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "bad token request",
            None,
        );
    }
    let n = state.mints.fetch_add(1, Ordering::SeqCst) + 1;
    Json(json!({
        "token_type": "Bearer",
        "expires_in": 3599,
        "access_token": format!("deep-token-{n}"),
    }))
    .into_response()
}

async fn azure_key_chat(
    State(state): State<Arc<Mock>>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.azure_key_calls.fetch_add(1, Ordering::SeqCst);
    if uri.query().is_some() {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "UnexpectedQuery",
            "api-version query is not part of the Azure v1 request",
            None,
        );
    }
    if headers.get("api-key").and_then(|v| v.to_str().ok()) != Some(AZURE_KEY)
        || headers.contains_key(header::AUTHORIZATION)
    {
        return azure_error(
            StatusCode::UNAUTHORIZED,
            "401",
            "Access denied due to invalid subscription key.",
            None,
        );
    }
    if body.get("model").and_then(Value::as_str) != Some("deployment-key") {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "DeploymentNotFound",
            "the body did not carry the deployment name",
            None,
        );
    }
    let prompt = body
        .get("messages")
        .map(Value::to_string)
        .unwrap_or_default();
    if prompt.contains("azure-error-400") {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "BadRequest",
            "upstream-private-detail: bad deployment",
            None,
        );
    }
    if body.get("stream").and_then(Value::as_bool) == Some(true) {
        return azure_stream("deployment-key");
    }
    Json(chat_body("deployment-key", "ok")).into_response()
}

async fn azure_entra_chat(
    State(state): State<Arc<Mock>>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.azure_entra_calls.fetch_add(1, Ordering::SeqCst);
    if uri.query().is_some() {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "UnexpectedQuery",
            "api-version query is not part of the Azure v1 request",
            None,
        );
    }
    if headers.contains_key("api-key") {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "UnexpectedApiKey",
            "resource key sent with Entra provider",
            None,
        );
    }
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some("Bearer deep-token-2")
    {
        return azure_error(
            StatusCode::UNAUTHORIZED,
            "InvalidAuthenticationToken",
            "token revoked",
            None,
        );
    }
    if body.get("model").and_then(Value::as_str) != Some("deployment-entra") {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "DeploymentNotFound",
            "the body did not carry the deployment name",
            None,
        );
    }
    Json(chat_body("deployment-entra", "entra-ok")).into_response()
}

async fn azure_throttle_chat(
    State(state): State<Arc<Mock>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.azure_throttle_calls.fetch_add(1, Ordering::SeqCst);
    if headers.get("api-key").and_then(|v| v.to_str().ok()) != Some(AZURE_KEY)
        || headers.contains_key(header::AUTHORIZATION)
    {
        return azure_error(
            StatusCode::UNAUTHORIZED,
            "401",
            "Access denied due to invalid subscription key.",
            None,
        );
    }
    if body.get("model").and_then(Value::as_str) != Some("deployment-throttle") {
        return azure_error(
            StatusCode::BAD_REQUEST,
            "DeploymentNotFound",
            "the body did not carry the deployment name",
            None,
        );
    }
    azure_error(
        StatusCode::TOO_MANY_REQUESTS,
        "TooManyRequests",
        "slow down",
        Some("7"),
    )
}

async fn bedrock_invoke(
    State(state): State<Arc<Mock>>,
    uri: Uri,
    headers: HeaderMap,
    Path(model): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if uri.query().is_some() {
        return bedrock_error(
            StatusCode::BAD_REQUEST,
            "ValidationException",
            "unexpected query",
        );
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("AWS4-HMAC-SHA256 Credential=GOLDENKEY/")
        || !auth.contains("/eu-central-1/bedrock/aws4_request")
        || !auth.contains("SignedHeaders=content-type;host;x-amz-date")
        || headers.get("x-amz-date").is_none()
    {
        return bedrock_error(
            StatusCode::FORBIDDEN,
            "AccessDeniedException",
            "bad SigV4 headers",
        );
    }
    if body.get("anthropic_version").and_then(Value::as_str) != Some("bedrock-2023-05-31")
        || body.get("model").is_some()
        || body.get("stream").is_some()
    {
        return bedrock_error(
            StatusCode::BAD_REQUEST,
            "ValidationException",
            "bad InvokeModel envelope",
        );
    }
    match model.as_str() {
        "retry-model" => {
            let n = state.bedrock_retry_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                return bedrock_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerException",
                    "try again",
                );
            }
            Json(bedrock_message(&model)).into_response()
        }
        "throttle-model" => {
            state.bedrock_throttle_calls.fetch_add(1, Ordering::SeqCst);
            let mut resp = bedrock_error(
                StatusCode::TOO_MANY_REQUESTS,
                "ThrottlingException",
                "slow down",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
            resp
        }
        "timeout-model" => {
            state.bedrock_timeout_calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(2)).await;
            Json(bedrock_message(&model)).into_response()
        }
        _ => Json(bedrock_message(&model)).into_response(),
    }
}

async fn fallback_chat(State(state): State<Arc<Mock>>, Json(body): Json<Value>) -> Response {
    state.fallback_calls.fetch_add(1, Ordering::SeqCst);
    if body.get("model").and_then(Value::as_str) != Some("fallback-upstream") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": {"message": "unexpected fallback model"}})),
        )
            .into_response();
    }
    Json(chat_body("fallback-upstream", "fallback")).into_response()
}

async fn start_mock() -> (String, Arc<Mock>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mock::default());
    let app = Router::new()
        .route("/entra/{tenant}/oauth2/v2.0/token", post(entra_token))
        .route(
            "/azure-key/openai/v1/chat/completions",
            post(azure_key_chat),
        )
        .route(
            "/azure-entra/openai/v1/chat/completions",
            post(azure_entra_chat),
        )
        .route(
            "/azure-throttle/openai/v1/chat/completions",
            post(azure_throttle_chat),
        )
        .route("/bedrock/model/{model}/invoke", post(bedrock_invoke))
        .route("/fallback/v1/chat/completions", post(fallback_chat))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("mock addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state, handle)
}

async fn boot_and_key(
    name: &str,
    config: &str,
    env: &[(&str, String)],
) -> (gateway::Gateway, String, reqwest::Client) {
    let gw = gateway::boot(name, config, MASTER_KEY, env);
    let http = gateway::client();
    gateway::wait_health(&http, &gw.base).await;
    let resp = http
        .post(format!("{}/admin/keys", gw.base))
        .bearer_auth(MASTER_KEY)
        .json(&json!({"team_id": "team-deep", "user_id": "deep-user", "name": "deep"}))
        .send()
        .await
        .expect("mint key");
    assert!(
        resp.status().is_success(),
        "mint key failed: {}",
        resp.status()
    );
    let body: Value = resp.json().await.expect("mint json");
    let key = body["key"].as_str().expect("key").to_owned();
    (gw, key, http)
}

async fn chat(http: &reqwest::Client, base: &str, key: &str, body: Value) -> reqwest::Response {
    http.post(format!("{base}/v1/chat/completions"))
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .expect("chat request")
}

fn streamed_content(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if let Some(content) = value
            .pointer("/choices/0/delta/content")
            .and_then(Value::as_str)
        {
            out.push_str(content);
        }
    }
    out
}

#[tokio::test]
async fn azure_error_mapping_entra_refresh_and_stream_preface() {
    let (mock, state, mock_handle) = start_mock().await;
    let config = format!(
        r#"routing:
  providers:
    - id: azure-key
      type: cloud
      region: eu
      protocol: azure
      base_url: {mock}/azure-key/openai/v1
      api_key: ${{AZURE_TEST_KEY}}
    - id: azure-entra
      type: cloud
      region: eu
      protocol: azure
      base_url: {mock}/azure-entra/openai
      azure_tenant_id: 11111111-2222-3333-4444-555555555555
      azure_client_id: deep-client
      azure_client_secret: ${{AZURE_TEST_SECRET}}
      azure_authority_host: {mock}/entra
    - id: azure-throttle
      type: cloud
      region: eu
      protocol: azure
      base_url: {mock}/azure-throttle/openai
      api_key: ${{AZURE_TEST_KEY}}
  models:
    - name: azure-key-model
      provider: azure-key
      upstream_model: deployment-key
    - name: azure-entra-model
      provider: azure-entra
      upstream_model: deployment-entra
    - name: azure-throttle-model
      provider: azure-throttle
      upstream_model: deployment-throttle
{TENANCY}"#
    );
    let (gw, key, http) = boot_and_key(
        "provider-deep-azure",
        &config,
        &[
            ("AZURE_TEST_KEY", AZURE_KEY.to_owned()),
            ("AZURE_TEST_SECRET", AZURE_SECRET.to_owned()),
        ],
    )
    .await;

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-key-model",
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "ok");
    assert_eq!(state.azure_key_calls.load(Ordering::SeqCst), 1);

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-key-model",
               "messages": [{"role": "user", "content": "azure-error-400"}]}),
    )
    .await;
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "upstream_error");
    assert_eq!(
        body["error"]["message"],
        "upstream error from provider 'azure-key': upstream-private-detail: bad deployment"
    );
    assert_eq!(state.azure_key_calls.load(Ordering::SeqCst), 2);

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-throttle-model",
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 429);
    assert_eq!(
        resp.headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "rate_limit_exceeded");
    assert_eq!(
        body["error"]["message"],
        "upstream error from provider 'azure-throttle': slow down"
    );
    assert_eq!(state.azure_throttle_calls.load(Ordering::SeqCst), 1);

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-key-model", "stream": true,
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_eq!(streamed_content(&text), "ok");
    assert!(text.contains("data: [DONE]"));
    assert_eq!(state.azure_key_calls.load(Ordering::SeqCst), 3);

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-entra-model",
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "upstream_error");
    assert_eq!(
        body["error"]["message"],
        "upstream error from provider 'azure-entra': token revoked"
    );
    assert_eq!(state.mints.load(Ordering::SeqCst), 1);

    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "azure-entra-model",
               "messages": [{"role": "user", "content": "second"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "entra-ok");
    assert_eq!(state.mints.load(Ordering::SeqCst), 2);
    assert_eq!(state.azure_entra_calls.load(Ordering::SeqCst), 2);
    mock_handle.abort();
}

#[tokio::test]
async fn bedrock_retries_transient_failures_on_the_same_target() {
    let (mock, state, mock_handle) = start_mock().await;
    let config = format!(
        r#"routing:
  providers:
    - id: bedrock-retry
      type: cloud
      region: eu
      protocol: bedrock
      base_url: {mock}/bedrock
      aws_region: eu-central-1
      aws_access_key_id: GOLDENKEY
      aws_secret_access_key: ${{AWS_SECRET}}
  resilience:
    retries:
      per_target: 1
  models:
    - name: bedrock-retry-model
      provider: bedrock-retry
      upstream_model: retry-model
{TENANCY}"#
    );
    let (gw, key, http) = boot_and_key(
        "provider-deep-bedrock-retry",
        &config,
        &[("AWS_SECRET", "golden-secret".to_owned())],
    )
    .await;
    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "bedrock-retry-model",
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "ok");
    assert_eq!(state.bedrock_retry_calls.load(Ordering::SeqCst), 2);
    mock_handle.abort();
}

#[tokio::test]
async fn bedrock_429_parks_the_target_and_falls_back_without_same_target_retry() {
    let (mock, state, mock_handle) = start_mock().await;
    let config = format!(
        r#"routing:
  providers:
    - id: bedrock-throttle
      type: cloud
      region: eu
      protocol: bedrock
      base_url: {mock}/bedrock
      aws_region: eu-central-1
      aws_access_key_id: GOLDENKEY
      aws_secret_access_key: ${{AWS_SECRET}}
    - id: fallback
      type: cloud
      region: eu
      base_url: {mock}/fallback
      api_key: ${{FALLBACK_KEY}}
  resilience:
    retries:
      per_target: 1
  models:
    - name: bedrock-throttle-model
      provider: bedrock-throttle
      upstream_model: throttle-model
    - name: fallback-model
      provider: fallback
      upstream_model: fallback-upstream
  aliases:
    - name: bedrock-fallback-alias
      targets: [bedrock-throttle-model, fallback-model]
      routing: priority
      policy:
        fallback: true
{TENANCY}"#
    );
    let (gw, key, http) = boot_and_key(
        "provider-deep-bedrock-fallback",
        &config,
        &[
            ("AWS_SECRET", "golden-secret".to_owned()),
            ("FALLBACK_KEY", FALLBACK_KEY.to_owned()),
        ],
    )
    .await;
    let req = json!({"model": "bedrock-fallback-alias",
                     "messages": [{"role": "user", "content": "hello"}]});
    let resp = chat(&http, &gw.base, &key, req.clone()).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "fallback");
    assert_eq!(state.bedrock_throttle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.fallback_calls.load(Ordering::SeqCst), 1);

    let resp = chat(&http, &gw.base, &key, req).await;
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "fallback");
    assert_eq!(state.bedrock_throttle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.fallback_calls.load(Ordering::SeqCst), 2);
    mock_handle.abort();
}

#[tokio::test]
async fn bedrock_first_byte_timeout_returns_promptly() {
    let (mock, state, mock_handle) = start_mock().await;
    let config = format!(
        r#"routing:
  providers:
    - id: bedrock-timeout
      type: cloud
      region: eu
      protocol: bedrock
      base_url: {mock}/bedrock
      aws_region: eu-central-1
      aws_access_key_id: GOLDENKEY
      aws_secret_access_key: ${{AWS_SECRET}}
      first_byte_timeout_seconds: 0.2
  models:
    - name: bedrock-timeout-model
      provider: bedrock-timeout
      upstream_model: timeout-model
{TENANCY}"#
    );
    let (gw, key, http) = boot_and_key(
        "provider-deep-bedrock-timeout",
        &config,
        &[("AWS_SECRET", "golden-secret".to_owned())],
    )
    .await;
    let started = Instant::now();
    let resp = chat(
        &http,
        &gw.base,
        &key,
        json!({"model": "bedrock-timeout-model",
               "messages": [{"role": "user", "content": "hello"}]}),
    )
    .await;
    assert_eq!(resp.status(), 502);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "upstream_error");
    assert_eq!(
        body["error"]["message"],
        "provider 'bedrock-timeout' unreachable"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "elapsed {:?}",
        started.elapsed()
    );
    assert_eq!(state.bedrock_timeout_calls.load(Ordering::SeqCst), 1);
    mock_handle.abort();
}
