//! End-to-end integration tests for `einfachllm mcp-bridge` (stdio ↔ Streamable
//! HTTP MCP proxy) running the compiled binary against an in-process mock gateway.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Json, Router};
use chrono::Utc;
use serde_json::{json, Value};

#[derive(Default)]
struct MockState {
    expected_token: Mutex<String>,
    refreshed_token: Mutex<Option<String>>,
    refresh_calls: Mutex<usize>,
    captured_headers: Mutex<Vec<HashMap<String, String>>>,
    sse_push: Mutex<Option<String>>,
    released_streams: Mutex<usize>,
}

/// Counts a subscription the client let go of.
struct HeldStream(Arc<MockState>);

impl Drop for HeldStream {
    fn drop(&mut self) {
        *self.0.released_streams.lock().unwrap() += 1;
    }
}

async fn mock_mcp_post(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().unwrap().clone();
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {expected}") {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }

    let mut hdr_map = HashMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            hdr_map.insert(k.as_str().to_owned(), s.to_owned());
        }
    }
    state.captured_headers.lock().unwrap().push(hdr_map);

    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    let id = body.get("id").cloned();

    match method {
        // MCP 2026-07-28: acknowledged, then open until the client lets go.
        "subscriptions/listen" => {
            let ack = json!({
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": { "_meta": { "io.modelcontextprotocol/subscriptionId": id } }
            });
            let held = HeldStream(Arc::clone(&state));
            let stream = async_stream::stream! {
                let _held = held;
                yield Ok::<_, std::convert::Infallible>(format!("data: {ack}\n\n"));
                tokio::time::sleep(Duration::from_secs(60)).await;
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .unwrap()
        }
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "initialize" => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("mcp-session-id", "sess-server-42")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "mock-gateway", "version": "0.1.0" }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
        "tools/list" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": {
                    "tools": [{ "name": "demo__ping", "description": "ping" }]
                }
            })),
        )
            .into_response(),
        "tools/call" => {
            // Streamable HTTP SSE response: progress notification followed by final result.
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": { "progress": 1, "total": 1 }
            });
            let result = json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": {
                    "content": [{ "type": "text", "text": "pong" }]
                }
            });
            let payload = format!(
                ": keepalive\n\nevent: message\ndata: {notif}\n\nevent: message\ndata: {result}\n\n"
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .body(Body::from(payload))
                .unwrap()
        }
        "trigger/http500" => {
            (StatusCode::INTERNAL_SERVER_ERROR, "upstream exploded").into_response()
        }
        _ => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32601, "message": "method not found" }
            })),
        )
            .into_response(),
    }
}

async fn mock_mcp_get(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let expected = state.expected_token.lock().unwrap().clone();
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {expected}") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(msg) = state.sse_push.lock().unwrap().clone() else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };
    let stream = async_stream::stream! {
        yield Ok::<_, std::convert::Infallible>(format!("event: message\ndata: {msg}\n\n"));
        // Keep open until client disconnects.
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn mock_oauth_token(
    State(state): State<Arc<MockState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response();
    }
    *state.refresh_calls.lock().unwrap() += 1;
    let next_token = state
        .refreshed_token
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "fresh-token".to_owned());
    *state.expected_token.lock().unwrap() = next_token.clone();
    (
        StatusCode::OK,
        Json(json!({
            "access_token": next_token,
            "refresh_token": "refresh-2",
            "token_type": "Bearer",
            "expires_in": 3600
        })),
    )
        .into_response()
}

async fn spawn_mock_gateway(state: Arc<MockState>) -> String {
    let app = Router::new()
        .route("/mcp", post(mock_mcp_post).get(mock_mcp_get))
        .route("/oauth/token", post(mock_oauth_token))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_einfachllm")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_api_key_roundtrip_json_sse_headers_and_errors() {
    let state = Arc::new(MockState::default());
    *state.expected_token.lock().unwrap() = "ein_test_static_key".to_owned();
    let base_url = spawn_mock_gateway(Arc::clone(&state)).await;

    let mut child = Command::new(bin_path())
        .args([
            "mcp-bridge",
            "--url",
            &base_url,
            "--api-key",
            "ein_test_static_key",
            "--session",
            "sess-cli-99",
            "--skill",
            "code-review",
            "--header",
            "X-Trace-Id: trace-abc",
            "--no-sse",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn einfachllm mcp-bridge");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let send_and_read = |stdin: &mut std::process::ChildStdin,
                         reader: &mut BufReader<std::process::ChildStdout>,
                         msg: Value|
     -> Value {
        writeln!(stdin, "{}", msg).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid JSON {line:?}: {e}"))
    };

    // 1. initialize (JSON response + Mcp-Session-Id capture)
    let init_resp = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }
        }),
    );
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");

    // 2. notifications/initialized (202 Accepted -> no stdout line)
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. tools/list (JSON response, verifying forwarded headers)
    let list_resp = send_and_read(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    assert_eq!(list_resp["id"], 2);
    assert_eq!(list_resp["result"]["tools"][0]["name"], "demo__ping");

    // 4. tools/call (SSE response: 1 notification + 1 result)
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "demo__ping", "arguments": {} } })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut sse_line1 = String::new();
    let mut sse_line2 = String::new();
    reader.read_line(&mut sse_line1).unwrap();
    reader.read_line(&mut sse_line2).unwrap();
    let v1: Value = serde_json::from_str(&sse_line1).unwrap();
    let v2: Value = serde_json::from_str(&sse_line2).unwrap();
    assert_eq!(v1["method"], "notifications/progress");
    assert_eq!(v2["id"], 3);
    assert_eq!(v2["result"]["content"][0]["text"], "pong");

    // 5. HTTP 500 -> synthesized JSON-RPC error with matching id
    let err_resp = send_and_read(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 4, "method": "trigger/http500" }),
    );
    assert_eq!(err_resp["id"], 4);
    assert_eq!(err_resp["error"]["code"], -32603);
    assert!(err_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("500"));

    // Close stdin -> bridge must exit cleanly.
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp-bridge exited with {status}");

    // Verify headers captured on tools/list (index 2: initialize, notification, tools/list).
    let captured = state.captured_headers.lock().unwrap();
    assert!(captured.len() >= 3);
    let list_hdrs = &captured[2];
    assert_eq!(
        list_hdrs.get("x-einfachllm-session").map(String::as_str),
        Some("sess-cli-99")
    );
    assert_eq!(
        list_hdrs.get("einfachllm-skill").map(String::as_str),
        Some("code-review")
    );
    assert_eq!(
        list_hdrs.get("x-trace-id").map(String::as_str),
        Some("trace-abc")
    );
    assert_eq!(
        list_hdrs.get("mcp-protocol-version").map(String::as_str),
        Some("2025-06-18")
    );
    assert_eq!(
        list_hdrs.get("mcp-session-id").map(String::as_str),
        Some("sess-server-42")
    );
}

/// A client on MCP 2026-07-28 has no handshake: the bridge sets the headers
/// that repeat each body, closes a cancelled subscription, and does not wait
/// for an open one when the client goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_carries_requests_that_describe_themselves() {
    let state = Arc::new(MockState::default());
    *state.expected_token.lock().unwrap() = "ein_test_static_key".to_owned();
    let base_url = spawn_mock_gateway(Arc::clone(&state)).await;
    let mut child = Command::new(bin_path())
        .args(["mcp-bridge", "--url", &base_url])
        .args(["--api-key", "ein_test_static_key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn einfachllm mcp-bridge");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let request = |id: &str, method: &str, params: Value| {
        let mut params = params;
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    };
    let mut read = || -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid JSON {line:?}: {e}"))
    };

    writeln!(
        stdin,
        "{}",
        request("call", "tools/call", json!({ "name": "demo__größe" }))
    )
    .unwrap();
    assert_eq!(read()["method"], "notifications/progress");
    assert_eq!(read()["id"], "call");

    let released = |state: &MockState| *state.released_streams.lock().unwrap();
    writeln!(
        stdin,
        "{}",
        request("s-1", "subscriptions/listen", json!({}))
    )
    .unwrap();
    assert_eq!(
        read()["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        "s-1"
    );
    assert_eq!(released(&state), 0);
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "s-1" } })
    )
    .unwrap();
    for _ in 0..100 {
        if released(&state) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(released(&state), 1, "the cancelled subscription is closed");

    writeln!(
        stdin,
        "{}",
        request("s-2", "subscriptions/listen", json!({}))
    )
    .unwrap();
    read();
    let closed = std::time::Instant::now();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    assert!(
        closed.elapsed() < Duration::from_secs(20),
        "an open subscription must not hold the bridge"
    );

    let captured = state.captured_headers.lock().unwrap();
    let header = |i: usize, name: &str| captured[i].get(name).cloned().unwrap_or_default();
    assert_eq!(header(0, "mcp-protocol-version"), "2026-07-28");
    assert_eq!(header(0, "mcp-method"), "tools/call");
    assert_eq!(header(0, "mcp-name"), "=?base64?ZGVtb19fZ3LDtsOfZQ==?=");
    assert_eq!(header(1, "mcp-method"), "subscriptions/listen");
    // The cancellation itself is not a request of this revision.
    assert_eq!(captured.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_oauth_refreshes_on_401_and_persists_token() {
    let state = Arc::new(MockState::default());
    // Gateway rejects the stale token and expects the refreshed one after /oauth/token.
    *state.expected_token.lock().unwrap() = "already-rotated-on-server".to_owned();
    *state.refreshed_token.lock().unwrap() = Some("oauth-fresh-token-999".to_owned());
    let base_url = spawn_mock_gateway(Arc::clone(&state)).await;

    let tmp_dir = std::env::temp_dir().join(format!(
        "einfachllm-mcp-bridge-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let auth_path = tmp_dir.join("auth.json");
    let auth_doc = json!({
        "gateways": {
            base_url.clone(): {
                "access_token": "stale-token-111",
                "refresh_token": "refresh-1",
                "expires_at_epoch": Utc::now().timestamp() + 3600,
                "client_id": "einfachllm-cli",
                "token_endpoint": format!("{base_url}/oauth/token"),
                "revocation_endpoint": null
            }
        }
    });
    std::fs::write(&auth_path, serde_json::to_string_pretty(&auth_doc).unwrap()).unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "mcp-bridge",
            "--url",
            &format!("{base_url}/mcp"),
            "--no-sse",
        ])
        .env("EINFACHLLM_AUTH_FILE", &auth_path)
        .env_remove("EINFACHLLM_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn einfachllm mcp-bridge");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["id"], 7);
    assert_eq!(resp["result"]["tools"][0]["name"], "demo__ping");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    assert_eq!(*state.refresh_calls.lock().unwrap(), 1);

    let persisted: Value =
        serde_json::from_str(&std::fs::read_to_string(&auth_path).unwrap()).unwrap();
    assert_eq!(
        persisted["gateways"][&base_url]["access_token"],
        "oauth-fresh-token-999"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_forwards_background_get_sse_notifications() {
    let state = Arc::new(MockState::default());
    *state.expected_token.lock().unwrap() = "ein_sse_key".to_owned();
    *state.sse_push.lock().unwrap() = Some(
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        })
        .to_string(),
    );
    let base_url = spawn_mock_gateway(Arc::clone(&state)).await;

    let mut child = Command::new(bin_path())
        .args(["mcp-bridge", "--url", &base_url, "--api-key", "ein_sse_key"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn einfachllm mcp-bridge");

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let notif: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(notif["method"], "notifications/tools/list_changed");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn bridge_fails_fast_when_not_signed_in() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "einfachllm-mcp-bridge-empty-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let auth_path = tmp_dir.join("auth.json");

    let output = Command::new(bin_path())
        .args(["mcp-bridge", "--url", "http://127.0.0.1:19999", "--no-sse"])
        .env("EINFACHLLM_AUTH_FILE", &auth_path)
        .env_remove("EINFACHLLM_API_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("run einfachllm mcp-bridge");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("einfachllm login"),
        "expected login hint on stderr, got: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty on startup error"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
