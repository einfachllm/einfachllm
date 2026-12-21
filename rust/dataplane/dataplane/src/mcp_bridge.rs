//! Local stdio-to-Streamable-HTTP MCP bridge (`einfachllm mcp-bridge`).
//!
//! Lets stdio-only desktop/IDE coding agents (Claude Desktop, older IDE MCP
//! runners, local scripts) talk to a remote `einfachllm` gateway over
//! Streamable HTTP (`POST /mcp` + optional `GET /mcp` SSE notifications).
//!
//! All governance (`tool_access`, `arg_rules`, region ceilings, guardrails,
//! audit logs, session cost metering) stays on the gateway. Credentials come
//! either from `--api-key` / `EINFACHLLM_API_KEY` or from the auto-refreshing
//! developer SSO token store populated by `einfachllm login`.
//!
//! Stdout is reserved exclusively for newline-delimited JSON-RPC 2.0 messages;
//! all diagnostics go to stderr.

use std::collections::HashMap;
use std::io::{BufRead as _, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Mutex, RwLock, Semaphore};
use tokio::task::JoinSet;

use crate::cli::McpBridgeArgs;
use crate::login_cli;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_CONCURRENT_REQUESTS: usize = 64;
const SSE_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const SSE_MAX_BACKOFF: Duration = Duration::from_secs(30);

const PARSE_ERROR: i64 = -32700;
const INTERNAL_ERROR: i64 = -32603;

/// Resolved target endpoints derived from `--url`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TargetUrls {
    /// Base gateway URL used as key in `~/.config/einfachllm/auth.json`.
    gateway_base: String,
    /// Full Streamable HTTP MCP endpoint URL (`.../mcp` or `.../mcp/...`).
    mcp_endpoint: String,
}

fn resolve_target_urls(raw: &str) -> Result<TargetUrls, String> {
    let trimmed = login_cli::normalize_url(raw.trim());
    if trimmed.is_empty() {
        return Err("gateway URL cannot be empty".to_owned());
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(format!(
            "gateway URL must start with http:// or https:// (got {raw:?})"
        ));
    }

    // Separate scheme + authority from path so we detect `/mcp` or `/mcp/...`.
    let scheme_end = trimmed.find("://").expect("checked above") + 3;
    let path_start = trimmed[scheme_end..]
        .find('/')
        .map(|i| scheme_end + i)
        .unwrap_or(trimmed.len());
    let path = &trimmed[path_start..];

    if path == "/mcp" || path.starts_with("/mcp/") {
        let gateway_base = trimmed[..path_start].to_owned();
        Ok(TargetUrls {
            gateway_base,
            mcp_endpoint: trimmed,
        })
    } else if let Some(idx) = path.find("/mcp") {
        let after = &path[idx + 4..];
        if after.is_empty() || after.starts_with('/') {
            let gateway_base = trimmed[..path_start + idx].to_owned();
            Ok(TargetUrls {
                gateway_base,
                mcp_endpoint: trimmed,
            })
        } else {
            Ok(TargetUrls {
                gateway_base: trimmed.clone(),
                mcp_endpoint: format!("{trimmed}/mcp"),
            })
        }
    } else {
        Ok(TargetUrls {
            gateway_base: trimmed.clone(),
            mcp_endpoint: format!("{trimmed}/mcp"),
        })
    }
}

fn parse_extra_headers(
    raw_headers: &[String],
    session: Option<&str>,
    skill: Option<&str>,
) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    let mut parsed = Vec::new();
    for raw in raw_headers {
        let Some((name_raw, value_raw)) = raw.split_once(':') else {
            return Err(format!("invalid --header {raw:?}: expected 'Name: Value'"));
        };
        let name_str = name_raw.trim();
        let value_str = value_raw.trim();
        if name_str.is_empty() {
            return Err(format!("invalid --header {raw:?}: header name is empty"));
        }
        let lower = name_str.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization" | "content-type" | "accept" | "host" | "content-length"
        ) {
            return Err(format!(
                "invalid --header {raw:?}: cannot override reserved header '{name_str}'"
            ));
        }
        let name = HeaderName::from_bytes(name_str.as_bytes())
            .map_err(|e| format!("invalid header name {name_str:?}: {e}"))?;
        let value = HeaderValue::from_str(value_str)
            .map_err(|e| format!("invalid header value for {name_str:?}: {e}"))?;
        parsed.push((name, value));
    }

    if let Some(s) = session.map(str::trim).filter(|s| !s.is_empty()) {
        let val =
            HeaderValue::from_str(s).map_err(|e| format!("invalid --session header value: {e}"))?;
        parsed.push((HeaderName::from_static("x-einfachllm-session"), val));
    }
    if let Some(sk) = skill.map(str::trim).filter(|s| !s.is_empty()) {
        let val =
            HeaderValue::from_str(sk).map_err(|e| format!("invalid --skill header value: {e}"))?;
        parsed.push((HeaderName::from_static("einfachllm-skill"), val));
    }
    Ok(parsed)
}

enum AuthMode {
    StaticKey(String),
    OAuthStore {
        gateway_base: String,
        /// Serializes forced refreshes so concurrent 401s do not race.
        refresh_lock: Mutex<()>,
    },
}

impl AuthMode {
    async fn bearer_token(&self) -> Result<String, String> {
        match self {
            Self::StaticKey(key) => Ok(key.clone()),
            Self::OAuthStore { gateway_base, .. } => {
                let base = gateway_base.clone();
                tokio::task::spawn_blocking(move || login_cli::resolve_access_token(&base))
                    .await
                    .map_err(|e| format!("token lookup task failed: {e}"))?
            }
        }
    }

    async fn refresh_after_unauthorized(
        &self,
        failed_token: &str,
    ) -> Result<Option<String>, String> {
        match self {
            Self::StaticKey(_) => Ok(None),
            Self::OAuthStore {
                gateway_base,
                refresh_lock,
            } => {
                let _guard = refresh_lock.lock().await;
                // Another task may have already refreshed while we waited on the lock.
                let base_check = gateway_base.clone();
                let current = tokio::task::spawn_blocking(move || {
                    login_cli::resolve_access_token(&base_check)
                })
                .await
                .map_err(|e| format!("token lookup task failed: {e}"))?;
                if let Ok(tok) = current {
                    if tok != failed_token {
                        return Ok(Some(tok));
                    }
                }
                let base_refresh = gateway_base.clone();
                let fresh = tokio::task::spawn_blocking(move || {
                    login_cli::force_refresh_access_token(&base_refresh)
                })
                .await
                .map_err(|e| format!("token refresh task failed: {e}"))??;
                Ok(Some(fresh))
            }
        }
    }
}

struct BridgeState {
    client: reqwest::Client,
    sse_client: reqwest::Client,
    urls: TargetUrls,
    auth: AuthMode,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    protocol_version: RwLock<String>,
    mcp_session_id: RwLock<Option<String>>,
    /// Set once the client sends a request that states its own protocol
    /// version. Such a client subscribes to what it wants to hear, so the
    /// unasked notifications of the GET stream are not for it.
    self_describing: AtomicBool,
    /// The self-describing requests in flight, by JSON id: over HTTP a
    /// request is cancelled by closing it, not by a message.
    cancellable: std::sync::Mutex<HashMap<String, tokio::task::AbortHandle>>,
    stdout_tx: mpsc::Sender<String>,
}

impl BridgeState {
    async fn build_headers(
        &self,
        token: &str,
        accept: &'static str,
        include_content_type: bool,
    ) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        let auth_val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| format!("invalid authorization token: {e}"))?;
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        if include_content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        let proto = self.protocol_version.read().await.clone();
        if let Ok(val) = HeaderValue::from_str(&proto) {
            headers.insert(HeaderName::from_static("mcp-protocol-version"), val);
        }
        if let Some(sid) = self.mcp_session_id.read().await.as_deref() {
            if let Ok(val) = HeaderValue::from_str(sid) {
                headers.insert(HeaderName::from_static("mcp-session-id"), val);
            }
        }
        for (k, v) in &self.extra_headers {
            headers.insert(k.clone(), v.clone());
        }
        Ok(headers)
    }

    async fn emit_json_value(&self, value: &Value) {
        if let Ok(line) = serde_json::to_string(value) {
            let _ = self.stdout_tx.send(line).await;
        }
    }

    async fn emit_json_str(&self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => {
                self.capture_negotiated_protocol(&val).await;
                self.emit_json_value(&val).await;
            }
            Err(err) => {
                eprintln!("mcp-bridge: ignoring non-JSON payload from gateway: {err}");
            }
        }
    }

    async fn capture_negotiated_protocol(&self, response: &Value) {
        if let Some(ver) = response
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            if !ver.is_empty() {
                let mut guard = self.protocol_version.write().await;
                *guard = ver.to_owned();
            }
        }
    }

    async fn capture_session_header(&self, headers: &HeaderMap) {
        if let Some(val) = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            let mut guard = self.mcp_session_id.write().await;
            *guard = Some(val.to_owned());
        }
    }
}

/// Incremental SSE event parser supporting LF and CRLF line endings and
/// multi-line `data:` blocks.
#[derive(Default)]
struct SseParser {
    line_buf: Vec<u8>,
    data_lines: Vec<String>,
}

impl SseParser {
    fn feed(&mut self, chunk: &[u8]) -> Vec<String> {
        let mut events = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                if let Some(ev) = self.process_line(&line) {
                    events.push(ev);
                }
            } else {
                self.line_buf.push(byte);
            }
        }
        events
    }

    fn finish(&mut self) -> Vec<String> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        if !self.data_lines.is_empty() {
            events.push(self.data_lines.join("\n"));
            self.data_lines.clear();
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<String> {
        if line.is_empty() {
            if self.data_lines.is_empty() {
                return None;
            }
            let joined = self.data_lines.join("\n");
            self.data_lines.clear();
            return Some(joined);
        }
        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.strip_prefix(' ').unwrap_or(rest);
            self.data_lines.push(payload.to_owned());
        }
        None
    }
}

/// The protocol version a request states about itself (MCP 2026-07-28 and
/// later, which has no `initialize`).
fn stated_version(message: &Value) -> Option<&str> {
    message
        .pointer("/params/_meta")?
        .get(crate::mcp_modern::META_VERSION)?
        .as_str()
}

/// What `run` has to know about a line before it is forwarded.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// Forwarded and answered in its own time; `Some` is the id under which
    /// it can be cancelled.
    Request(Option<String>),
    /// A subscription: answered for as long as the client listens.
    Subscription(String),
    /// Cancels the request with this id, if it is a cancellable one.
    Cancel(String),
}

fn classify(line: &str) -> Line {
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return Line::Request(None);
    };
    let method = message.get("method").and_then(Value::as_str);
    if method == Some("notifications/cancelled") {
        if let Some(id) = message.pointer("/params/requestId") {
            return Line::Cancel(id.to_string());
        }
    }
    match (stated_version(&message), message.get("id")) {
        (Some(_), Some(id)) if method == Some("subscriptions/listen") => {
            Line::Subscription(id.to_string())
        }
        (Some(_), Some(id)) => Line::Request(Some(id.to_string())),
        _ => Line::Request(None),
    }
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

async fn forward_request(state: Arc<BridgeState>, line: String) {
    let parsed: Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("mcp-bridge: invalid JSON on stdin: {err}");
            state
                .emit_json_value(&jsonrpc_error(
                    Value::Null,
                    PARSE_ERROR,
                    format!("parse error: {err}"),
                ))
                .await;
            return;
        }
    };

    // If this is an initialize request specifying a protocol version, adopt it
    // for the outbound MCP-Protocol-Version header (the gateway's response may
    // negotiate a different version which we then capture).
    if parsed.get("method").and_then(Value::as_str) == Some("initialize") {
        if let Some(ver) = parsed
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            if !ver.is_empty() {
                let mut guard = state.protocol_version.write().await;
                *guard = ver.to_owned();
            }
        }
    }

    // A request that states its version is mirrored into headers the gateway
    // compares with the body; over stdio the client had no headers to set.
    let mirrored: Vec<(String, String)> = match stated_version(&parsed) {
        Some(version) => {
            let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
            std::iter::once(("MCP-Protocol-Version".to_owned(), version.to_owned()))
                .chain(crate::mcp_modern::mirror_headers(
                    method,
                    parsed.get("params"),
                ))
                .collect()
        }
        None => Vec::new(),
    };
    let endless = parsed.get("method").and_then(Value::as_str) == Some("subscriptions/listen");

    let request_id = parsed.get("id").cloned();
    let body = match serde_json::to_vec(&parsed) {
        Ok(b) => b,
        Err(err) => {
            if let Some(id) = request_id {
                state
                    .emit_json_value(&jsonrpc_error(
                        id,
                        INTERNAL_ERROR,
                        format!("serialization error: {err}"),
                    ))
                    .await;
            }
            return;
        }
    };

    let token = match state.auth.bearer_token().await {
        Ok(t) => t,
        Err(err) => {
            eprintln!("mcp-bridge: auth error: {err}");
            if let Some(id) = request_id {
                state
                    .emit_json_value(&jsonrpc_error(id, INTERNAL_ERROR, err))
                    .await;
            }
            return;
        }
    };

    let mut resp = match send_post(&state, &token, body.clone(), &mirrored, endless).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("mcp-bridge: HTTP request failed: {err}");
            if let Some(id) = request_id {
                state
                    .emit_json_value(&jsonrpc_error(id, INTERNAL_ERROR, err))
                    .await;
            }
            return;
        }
    };

    // If using OAuth and the gateway rejected the token with 401, force a
    // refresh once and retry transparently.
    if resp.status() == StatusCode::UNAUTHORIZED {
        match state.auth.refresh_after_unauthorized(&token).await {
            Ok(Some(fresh)) => match send_post(&state, &fresh, body, &mirrored, endless).await {
                Ok(r) => resp = r,
                Err(err) => {
                    eprintln!("mcp-bridge: retry after token refresh failed: {err}");
                    if let Some(id) = request_id {
                        state
                            .emit_json_value(&jsonrpc_error(id, INTERNAL_ERROR, err))
                            .await;
                    }
                    return;
                }
            },
            Ok(None) => {}
            Err(err) => {
                eprintln!("mcp-bridge: token refresh after 401 failed: {err}");
                if let Some(id) = request_id {
                    state
                        .emit_json_value(&jsonrpc_error(id, INTERNAL_ERROR, err))
                        .await;
                }
                return;
            }
        }
    }

    state.capture_session_header(resp.headers()).await;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT {
        return;
    }

    if content_type.starts_with("text/event-stream") {
        let mut parser = SseParser::default();
        let mut stream = resp.bytes_stream();
        let mut emitted_any = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => {
                    for event in parser.feed(&chunk) {
                        emitted_any = true;
                        state.emit_json_str(&event).await;
                    }
                }
                Err(err) => {
                    eprintln!("mcp-bridge: SSE response stream error: {err}");
                    if !emitted_any {
                        if let Some(id) = request_id.clone() {
                            state
                                .emit_json_value(&jsonrpc_error(
                                    id,
                                    INTERNAL_ERROR,
                                    format!("stream interrupted: {err}"),
                                ))
                                .await;
                        }
                    }
                    return;
                }
            }
        }
        for event in parser.finish() {
            state.emit_json_str(&event).await;
        }
        return;
    }

    let text = match resp.text().await {
        Ok(t) => t,
        Err(err) => {
            eprintln!("mcp-bridge: failed to read gateway response: {err}");
            if let Some(id) = request_id {
                state
                    .emit_json_value(&jsonrpc_error(
                        id,
                        INTERNAL_ERROR,
                        format!("failed to read gateway response: {err}"),
                    ))
                    .await;
            }
            return;
        }
    };

    if status.is_success() {
        if !text.trim().is_empty() {
            state.emit_json_str(&text).await;
        }
        return;
    }

    // Non-2xx: if the gateway already returned a JSON-RPC error object, pass it
    // straight through; otherwise synthesize one for requests that expect a reply.
    if let Ok(val) = serde_json::from_str::<Value>(&text) {
        if val.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
            state.emit_json_value(&val).await;
            return;
        }
    }
    eprintln!(
        "mcp-bridge: gateway returned HTTP {status}: {}",
        text.trim()
    );
    if let Some(id) = request_id {
        let msg = if text.trim().is_empty() {
            format!("gateway returned HTTP {status}")
        } else {
            format!("gateway returned HTTP {status}: {}", text.trim())
        };
        state
            .emit_json_value(&jsonrpc_error(id, INTERNAL_ERROR, msg))
            .await;
    }
}

async fn send_post(
    state: &BridgeState,
    token: &str,
    body: Vec<u8>,
    mirrored: &[(String, String)],
    endless: bool,
) -> Result<reqwest::Response, String> {
    let mut headers = state
        .build_headers(token, "application/json, text/event-stream", true)
        .await?;
    for (name, value) in mirrored {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| format!("{name} cannot be sent as an HTTP header"))?;
        headers.insert(name, value);
    }
    // A subscription outlives any request timeout.
    let client = if endless {
        &state.sse_client
    } else {
        &state.client
    };
    client
        .post(&state.urls.mcp_endpoint)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("failed to reach {}: {e}", state.urls.mcp_endpoint))
}

async fn run_sse_listener(state: Arc<BridgeState>, mut cancel: watch::Receiver<bool>) {
    let mut backoff = SSE_INITIAL_BACKOFF;
    loop {
        if *cancel.borrow() {
            return;
        }
        let token = match state.auth.bearer_token().await {
            Ok(t) => t,
            Err(err) => {
                eprintln!("mcp-bridge: SSE listener auth error: {err}");
                tokio::select! {
                    _ = cancel.changed() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
                continue;
            }
        };

        let headers = match state
            .build_headers(&token, "text/event-stream", false)
            .await
        {
            Ok(h) => h,
            Err(err) => {
                eprintln!("mcp-bridge: SSE header error: {err}");
                return;
            }
        };

        let resp = tokio::select! {
            _ = cancel.changed() => return,
            res = state.sse_client.get(&state.urls.mcp_endpoint).headers(headers).send() => res,
        };

        let resp = match resp {
            Ok(r) => r,
            Err(err) => {
                eprintln!("mcp-bridge: SSE connect error: {err}");
                tokio::select! {
                    _ = cancel.changed() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
                continue;
            }
        };

        let status = resp.status();
        if status == StatusCode::METHOD_NOT_ALLOWED {
            // Remote server does not offer GET SSE notifications; stop quietly.
            return;
        }
        if status == StatusCode::UNAUTHORIZED {
            let _ = state.auth.refresh_after_unauthorized(&token).await;
            tokio::select! {
                _ = cancel.changed() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
            continue;
        }
        if !status.is_success() {
            eprintln!("mcp-bridge: SSE stream returned HTTP {status}");
            tokio::select! {
                _ = cancel.changed() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
            continue;
        }

        backoff = SSE_INITIAL_BACKOFF;
        let mut parser = SseParser::default();
        let mut stream = resp.bytes_stream();
        loop {
            let next_chunk = tokio::select! {
                _ = cancel.changed() => return,
                item = stream.next() => item,
            };
            match next_chunk {
                Some(Ok(chunk)) => {
                    let events = parser.feed(&chunk);
                    if state.self_describing.load(Ordering::Relaxed) {
                        continue;
                    }
                    for event in events {
                        state.emit_json_str(&event).await;
                    }
                }
                Some(Err(err)) => {
                    eprintln!("mcp-bridge: SSE stream read error: {err}");
                    break;
                }
                None => {
                    for event in parser.finish() {
                        state.emit_json_str(&event).await;
                    }
                    break;
                }
            }
        }

        tokio::select! {
            _ = cancel.changed() => return,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
    }
}

pub async fn run(args: &McpBridgeArgs) -> Result<(), String> {
    let urls = resolve_target_urls(&args.url)?;
    let extra_headers = parse_extra_headers(
        &args.headers,
        args.session.as_deref(),
        args.skill.as_deref(),
    )?;

    let auth = match args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        Some(key) => AuthMode::StaticKey(key.to_owned()),
        None => {
            let mode = AuthMode::OAuthStore {
                gateway_base: urls.gateway_base.clone(),
                refresh_lock: Mutex::new(()),
            };
            // Fail fast at startup if the user has not signed in yet.
            mode.bearer_token().await?;
            mode
        }
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(args.timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;
    let sse_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build SSE HTTP client: {e}"))?;

    let (stdout_tx, mut stdout_rx) = mpsc::channel::<String>(256);
    let writer_handle = tokio::task::spawn_blocking(move || {
        let mut stdout = std::io::stdout().lock();
        while let Some(line) = stdout_rx.blocking_recv() {
            if stdout.write_all(line.as_bytes()).is_err() {
                break;
            }
            if stdout.write_all(b"\n").is_err() {
                break;
            }
            if stdout.flush().is_err() {
                break;
            }
        }
    });

    let state = Arc::new(BridgeState {
        client,
        sse_client,
        urls,
        auth,
        extra_headers,
        protocol_version: RwLock::new(DEFAULT_PROTOCOL_VERSION.to_owned()),
        mcp_session_id: RwLock::new(None),
        self_describing: AtomicBool::new(false),
        cancellable: std::sync::Mutex::new(HashMap::new()),
        stdout_tx,
    });

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let sse_handle = if args.no_sse {
        None
    } else {
        Some(tokio::spawn(run_sse_listener(
            Arc::clone(&state),
            cancel_rx,
        )))
    };

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<String>(64);
    let _stdin_handle = tokio::task::spawn_blocking(move || {
        let stdin = std::io::stdin();
        let reader = std::io::BufReader::new(stdin.lock());
        for line in reader.lines() {
            match line {
                Ok(text) => {
                    if stdin_tx.blocking_send(text).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    eprintln!("mcp-bridge: stdin read error: {err}");
                    break;
                }
            }
        }
    });

    let concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    let mut in_flight = JoinSet::new();
    // Subscriptions end with stdin, and hold no slot a request could need.
    let mut subscriptions = JoinSet::new();

    while let Some(line) = stdin_rx.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        let cancel_id = match classify(&line) {
            Line::Cancel(id) => {
                let running = state.cancellable.lock().expect("bridge lock").remove(&id);
                if let Some(running) = running {
                    running.abort();
                    continue;
                }
                None
            }
            Line::Subscription(id) => {
                state.self_describing.store(true, Ordering::Relaxed);
                let st = Arc::clone(&state);
                let task = subscriptions.spawn(async move { forward_request(st, line).await });
                state
                    .cancellable
                    .lock()
                    .expect("bridge lock")
                    .insert(id, task);
                while subscriptions.try_join_next().is_some() {}
                continue;
            }
            Line::Request(id) => id,
        };
        if cancel_id.is_some() {
            state.self_describing.store(true, Ordering::Relaxed);
        }
        let permit = match Arc::clone(&concurrency).acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let st = Arc::clone(&state);
        let task = in_flight.spawn(async move {
            forward_request(st, line).await;
            drop(permit);
        });
        if let Some(id) = cancel_id {
            let mut cancellable = state.cancellable.lock().expect("bridge lock");
            cancellable.retain(|_, running| !running.is_finished());
            cancellable.insert(id, task);
        }
        // Reap completed tasks so JoinSet stays bounded on long sessions.
        while in_flight.try_join_next().is_some() {}
    }

    subscriptions.shutdown().await;
    // Drain in-flight requests, stop the SSE listener, and flush stdout.
    while in_flight.join_next().await.is_some() {}
    let _ = cancel_tx.send(true);
    if let Some(handle) = sse_handle {
        let _ = handle.await;
    }
    drop(state);
    let _ = writer_handle.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_base_and_mcp_urls() {
        assert_eq!(
            resolve_target_urls("https://gw.example.com").unwrap(),
            TargetUrls {
                gateway_base: "https://gw.example.com".to_owned(),
                mcp_endpoint: "https://gw.example.com/mcp".to_owned(),
            }
        );
        assert_eq!(
            resolve_target_urls("https://gw.example.com/").unwrap(),
            TargetUrls {
                gateway_base: "https://gw.example.com".to_owned(),
                mcp_endpoint: "https://gw.example.com/mcp".to_owned(),
            }
        );
        assert_eq!(
            resolve_target_urls("https://gw.example.com/mcp").unwrap(),
            TargetUrls {
                gateway_base: "https://gw.example.com".to_owned(),
                mcp_endpoint: "https://gw.example.com/mcp".to_owned(),
            }
        );
        assert_eq!(
            resolve_target_urls("https://gw.example.com/mcp/github/").unwrap(),
            TargetUrls {
                gateway_base: "https://gw.example.com".to_owned(),
                mcp_endpoint: "https://gw.example.com/mcp/github".to_owned(),
            }
        );
        assert_eq!(
            resolve_target_urls("https://gw.example.com/prefix/mcp").unwrap(),
            TargetUrls {
                gateway_base: "https://gw.example.com/prefix".to_owned(),
                mcp_endpoint: "https://gw.example.com/prefix/mcp".to_owned(),
            }
        );
        assert!(resolve_target_urls("gw.example.com").is_err());
        assert!(resolve_target_urls("").is_err());
    }

    #[test]
    fn parses_sse_events_across_chunks_and_crlf() {
        let mut p = SseParser::default();
        assert!(p.feed(b": keepalive\r\n").is_empty());
        assert!(p.feed(b"event: message\r\ndata: {\"a\":1}").is_empty());
        let evs = p.feed(b"\r\n\r\ndata: line1\ndata: line2\n\n");
        assert_eq!(evs, vec!["{\"a\":1}", "line1\nline2"]);
        let tail = p.feed(b"data: trailing");
        assert!(tail.is_empty());
        assert_eq!(p.finish(), vec!["trailing"]);
    }

    #[test]
    fn tells_self_describing_requests_apart() {
        let modern = |id: Value, method: &str| {
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {
                "_meta": {crate::mcp_modern::META_VERSION: crate::mcp_modern::VERSION}}})
            .to_string()
        };
        assert_eq!(
            classify(&modern(json!(1), "tools/list")),
            Line::Request(Some("1".into()))
        );
        assert_eq!(
            classify(&modern(json!("a"), "subscriptions/listen")),
            Line::Subscription("\"a\"".into())
        );
        assert_eq!(
            classify(r#"{"method":"notifications/cancelled","params":{"requestId":"a"}}"#),
            Line::Cancel("\"a\"".into())
        );
        assert_eq!(
            classify(r#"{"id":1,"method":"tools/list"}"#),
            Line::Request(None)
        );
        assert_eq!(classify("not json"), Line::Request(None));
    }

    #[test]
    fn validates_extra_headers() {
        let h = parse_extra_headers(
            &["X-Custom: foo:bar".to_owned()],
            Some("sess-1"),
            Some("skill-a"),
        )
        .unwrap();
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].0.as_str(), "x-custom");
        assert_eq!(h[0].1.to_str().unwrap(), "foo:bar");
        assert_eq!(h[1].0.as_str(), "x-einfachllm-session");
        assert_eq!(h[1].1.to_str().unwrap(), "sess-1");
        assert_eq!(h[2].0.as_str(), "einfachllm-skill");
        assert_eq!(h[2].1.to_str().unwrap(), "skill-a");

        assert!(parse_extra_headers(&["Authorization: Bearer x".to_owned()], None, None).is_err());
        assert!(parse_extra_headers(&["Content-Type: text/plain".to_owned()], None, None).is_err());
        assert!(parse_extra_headers(&["NoColonHere".to_owned()], None, None).is_err());
    }
}
