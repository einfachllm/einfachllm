//! A deterministic, OpenAI-compatible fake LLM for load tests.
//!
//! The gateway sends its `upstream_model` as the request's `model`; that name
//! selects a *profile* (timing, length, error injection) from a JSON file, so
//! one fake serves fast, realistic, slow and flaky models side by side.
//!
//! Timing model (both modes):
//! - `ttft_ms`: wait before the response headers. The gateway's upstream TTFB
//!   and a client's time-to-first-byte therefore measure "time to first token".
//! - `tokens` x `inter_token_ms`: the generation. A stream sends one chunk per
//!   token at that pace; a non-streamed answer waits the same total and then
//!   sends the whole body.
//!
//! Errors are injected deterministically: with `error_rate = 0.2` exactly every
//! fifth request of that profile fails, so repeated runs see the same error
//! count. Nothing is logged per request, and no request content is kept.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    /// Wait before the response headers, in ms.
    #[serde(default)]
    ttft_ms: u64,
    /// Wait between two tokens, in ms.
    #[serde(default)]
    inter_token_ms: u64,
    /// Completion length in tokens (= stream chunks).
    #[serde(default = "default_tokens")]
    tokens: u64,
    /// Fraction of requests answered with `error_status` (0.0 - 1.0).
    #[serde(default)]
    error_rate: f64,
    /// The status an injected error answers with (500, 429, 503, ...).
    #[serde(default = "default_error_status")]
    error_status: u16,
}

fn default_tokens() -> u64 {
    16
}
fn default_error_status() -> u16 {
    500
}

struct Counters {
    requests: AtomicU64,
    errors: AtomicU64,
}

struct ProfileState {
    profile: Profile,
    counters: Counters,
}

struct AppState {
    /// Sorted, so `/stats` is stable and diffable.
    profiles: BTreeMap<String, ProfileState>,
    /// The profile an unknown model name falls back to.
    default: String,
    unknown: AtomicU64,
}

const BUILTIN_PROFILES: &str = r#"{
  "default": "fake-fast",
  "profiles": {
    "fake-fast":      {"ttft_ms": 0,   "inter_token_ms": 0,  "tokens": 16},
    "fake-realistic": {"ttft_ms": 300, "inter_token_ms": 20, "tokens": 100},
    "fake-slow":      {"ttft_ms": 500, "inter_token_ms": 50, "tokens": 200},
    "fake-flaky":     {"ttft_ms": 20,  "inter_token_ms": 0,  "tokens": 16, "error_rate": 0.2, "error_status": 500}
  }
}"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    default: String,
    profiles: BTreeMap<String, Profile>,
}

fn load_profiles() -> Result<ProfileFile, String> {
    let path = std::env::var("FAKE_PROFILES").ok();
    let raw = match &path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?,
        None => BUILTIN_PROFILES.to_owned(),
    };
    let file: ProfileFile =
        serde_json::from_str(&raw).map_err(|e| format!("parse profiles: {e}"))?;
    if !file.profiles.contains_key(&file.default) {
        return Err(format!("default profile {:?} is not defined", file.default));
    }
    for (name, p) in &file.profiles {
        if !(0.0..=1.0).contains(&p.error_rate) {
            return Err(format!("{name}: error_rate must be within 0.0..=1.0"));
        }
        if StatusCode::from_u16(p.error_status).is_err() {
            return Err(format!("{name}: bad error_status {}", p.error_status));
        }
    }
    Ok(file)
}

impl AppState {
    fn profile(&self, model: &str) -> &ProfileState {
        match self.profiles.get(model) {
            Some(p) => p,
            None => {
                self.unknown.fetch_add(1, Ordering::Relaxed);
                &self.profiles[&self.default]
            }
        }
    }
}

/// Deterministic error injection: request `n` (0-based) fails when the
/// running total `floor((n + 1) * rate)` steps up, i.e. evenly spread and
/// exactly `rate` of all requests over any whole multiple of `1 / rate`.
fn injects_error(n: u64, rate: f64) -> bool {
    if rate <= 0.0 {
        return false;
    }
    ((n + 1) as f64 * rate).floor() > (n as f64 * rate).floor()
}

fn usage(prompt_tokens: u64, completion_tokens: u64) -> Value {
    json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    })
}

fn chunk(model: &str, delta: Value, finish: Option<&str>) -> Bytes {
    let obj = json!({
        "id": "chatcmpl-fake",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000,
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    });
    Bytes::from(format!("data: {obj}\n\n"))
}

async fn chat_completions(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let request: Value =
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return (
                StatusCode::BAD_REQUEST,
                Json(
                    json!({"error": {"message": "invalid JSON", "type": "invalid_request_error"}}),
                ),
            )
                .into_response(),
        };
    let model = request
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let stream = request
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_usage = request
        .get("stream_options")
        .and_then(|o| o.get("include_usage"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // ~4 bytes per token: close enough for a fake, and proportional to the
    // prompt size a scenario sends.
    let prompt_tokens = (body.len() as u64 / 4).max(1);

    let ps = state.profile(&model);
    let p = ps.profile.clone();
    let n = ps.counters.requests.fetch_add(1, Ordering::Relaxed);

    if p.ttft_ms > 0 {
        tokio::time::sleep(Duration::from_millis(p.ttft_ms)).await;
    }
    if injects_error(n, p.error_rate) {
        ps.counters.errors.fetch_add(1, Ordering::Relaxed);
        let status =
            StatusCode::from_u16(p.error_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut resp = (
            status,
            Json(json!({"error": {"message": "injected upstream error", "type": "server_error"}})),
        )
            .into_response();
        if status == StatusCode::TOO_MANY_REQUESTS {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        return resp;
    }

    if !stream {
        if p.tokens > 0 && p.inter_token_ms > 0 {
            tokio::time::sleep(Duration::from_millis(p.tokens * p.inter_token_ms)).await;
        }
        let content = "tok ".repeat(p.tokens as usize);
        return Json(json!({
            "id": "chatcmpl-fake",
            "object": "chat.completion",
            "created": 1_700_000_000,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }],
            "usage": usage(prompt_tokens, p.tokens),
        }))
        .into_response();
    }

    // Stream: role chunk, one chunk per token, finish chunk, optional usage
    // chunk, [DONE]. Index i of the unfold: 0 = role, 1..=tokens = tokens.
    let total = p.tokens;
    let inter = Duration::from_millis(p.inter_token_ms);
    let events = futures_util::stream::unfold(0u64, move |i| {
        let model = model.clone();
        async move {
            let frame = if i == 0 {
                chunk(&model, json!({"role": "assistant"}), None)
            } else if i <= total {
                if !inter.is_zero() {
                    tokio::time::sleep(inter).await;
                }
                chunk(&model, json!({"content": "tok "}), None)
            } else if i == total + 1 {
                chunk(&model, json!({}), Some("stop"))
            } else if i == total + 2 && include_usage {
                let obj = json!({
                    "id": "chatcmpl-fake",
                    "object": "chat.completion.chunk",
                    "created": 1_700_000_000,
                    "model": model,
                    "choices": [],
                    "usage": usage(prompt_tokens, total),
                });
                Bytes::from(format!("data: {obj}\n\n"))
            } else if i == total + 2 || (i == total + 3 && include_usage) {
                Bytes::from_static(b"data: [DONE]\n\n")
            } else {
                return None;
            };
            Some((Ok::<_, Infallible>(frame), i + 1))
        }
    });
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Body::from_stream(events),
    )
        .into_response()
}

async fn models(State(state): State<Arc<AppState>>) -> Json<Value> {
    let data: Vec<Value> = state
        .profiles
        .keys()
        .map(|id| json!({"id": id, "object": "model", "created": 1_700_000_000, "owned_by": "fake-llm"}))
        .collect();
    Json(json!({"object": "list", "data": data}))
}

/// Per-profile request and injected-error counts since start: lets a run
/// prove how many requests actually reached the upstream (failover, limits).
async fn stats(State(state): State<Arc<AppState>>) -> Json<Value> {
    let mut profiles = serde_json::Map::new();
    for (name, ps) in &state.profiles {
        profiles.insert(
            name.clone(),
            json!({
                "requests": ps.counters.requests.load(Ordering::Relaxed),
                "errors": ps.counters.errors.load(Ordering::Relaxed),
            }),
        );
    }
    Json(json!({
        "profiles": profiles,
        "unknown_model_requests": state.unknown.load(Ordering::Relaxed),
    }))
}

async fn health() -> &'static str {
    "ok"
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

#[tokio::main]
async fn main() {
    let file = match load_profiles() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("fake-llm: {e}");
            std::process::exit(2);
        }
    };
    let port: u16 = std::env::var("FAKE_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9000);
    for (name, p) in &file.profiles {
        eprintln!("fake-llm: profile {name}: {p:?}");
    }
    let state = Arc::new(AppState {
        profiles: file
            .profiles
            .into_iter()
            .map(|(name, profile)| {
                (
                    name,
                    ProfileState {
                        profile,
                        counters: Counters {
                            requests: AtomicU64::new(0),
                            errors: AtomicU64::new(0),
                        },
                    },
                )
            })
            .collect(),
        default: file.default,
        unknown: AtomicU64::new(0),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/models", get(models))
        .route("/stats", get(stats))
        .route("/health", get(health))
        .with_state(state);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    eprintln!("fake-llm: listening on {addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_injection_is_exact_and_spread() {
        let fails: Vec<u64> = (0..20).filter(|&n| injects_error(n, 0.2)).collect();
        assert_eq!(fails, vec![4, 9, 14, 19]);
        assert_eq!((0..1000).filter(|&n| injects_error(n, 0.37)).count(), 370);
        assert!(!(0..100).any(|n| injects_error(n, 0.0)));
        assert!((0..100).all(|n| injects_error(n, 1.0)));
    }

    #[test]
    fn builtin_profiles_parse() {
        let f: ProfileFile = serde_json::from_str(BUILTIN_PROFILES).unwrap();
        assert!(f.profiles.contains_key(&f.default));
    }
}
