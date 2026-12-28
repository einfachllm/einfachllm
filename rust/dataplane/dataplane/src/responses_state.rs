//! Gateway-side state for `/v1/responses` on translated Chat-Completions
//! targets (`previous_response_id`).
//!
//! The rejection in `responses_translate` is bypassed only when the model's
//! eligible targets are all translated and `settings.responses_state_enabled`
//! is on. A model mixing native-Responses and translated targets refuses
//! `previous_response_id`: one state owner per model. Native-only targets
//! keep the provider-owned passthrough; an id known to belong to another team
//! is refused.
//!
//! For a translated model the plan resolves the previous id before
//! guardrails/limits/context routing, reconstructs the raw `input` array from
//! the stored transcript, and records the final guarded output after the
//! response is served. The response object carries `store` (and the echoed
//! `previous_response_id`), and the HTTP response gets
//! `X-EinfachLLM-Response-State: gateway|none`.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::StreamExt;
use serde_json::{json, Value};

use einfachllm_core::auth::Principal;
use einfachllm_core::config::DpConfig;
use einfachllm_core::errors::error_response;
use einfachllm_core::response_owner;
use einfachllm_core::response_state::{self, Lookup, Scope, StoreError, Transcript};

use crate::proxy::AppState;

pub(crate) const RESPONSE_STATE_HEADER: &str = "x-einfachllm-response-state";

const MIXED_PREVIOUS_UNSUPPORTED: &str = "previous_response_id is not supported for a model that \
mixes native Responses and translated targets: send the full conversation in input or use a \
dedicated model";

/// A resolved gateway-state plan for one translated `/v1/responses` request.
pub(crate) struct ResponsesStatePlan {
    pub(crate) scope: Scope,
    pub(crate) model: String,
    pub(crate) input: Vec<Value>,
    pub(crate) persist: bool,
    pub(crate) previous_response_id: Option<String>,
}

/// Raw Responses `input` as an item array. A string becomes a user message
/// item; arrays are cloned; null/empty is empty.
pub(crate) fn input_items(input: Option<&Value>) -> Vec<Value> {
    match input {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::String(text)) if !text.is_empty() => {
            vec![json!({"type": "message", "role": "user", "content": text})]
        }
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

/// Resolve `previous_response_id` and/or capture the input to store for a
/// translated Responses request. Returns `None` for native-only models, for
/// the feature being disabled, and for mixed models without a previous id.
pub(crate) async fn prepare(
    state: &Arc<AppState>,
    config: &DpConfig,
    principal: &Principal,
    model: &str,
    targets: &[&einfachllm_core::config::Target],
    payload: &mut Value,
    request_id: &str,
) -> Result<Option<ResponsesStatePlan>, Response> {
    if targets.is_empty() {
        return Ok(None);
    }
    let previous = payload
        .get("previous_response_id")
        .filter(|v| !v.is_null())
        .cloned();
    let native = targets
        .iter()
        .filter(|t| crate::proxy::responses_native(t))
        .count();
    let translated = targets.len() - native;
    if previous.is_some() && native > 0 && translated > 0 {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            MIXED_PREVIOUS_UNSUPPORTED,
            request_id,
        ));
    }
    if native > 0 {
        refuse_foreign_ids(state, principal, payload, request_id).await?;
    }
    if !config.responses_state_enabled || translated == 0 || native > 0 {
        return Ok(None);
    }

    let previous_id = match previous {
        None => None,
        Some(Value::String(id)) if !id.is_empty() => Some(id),
        Some(Value::String(_)) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "previous_response_id must be a non-empty string",
                request_id,
            ));
        }
        Some(_) => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "previous_response_id must be a string",
                request_id,
            ));
        }
    };
    let store_requested = payload
        .get("store")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let needs_cipher = previous_id.is_some() || store_requested;
    let cipher = state.response_state.as_ref();
    if needs_cipher && cipher.is_none() {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "stateful responses are enabled but no master key is configured",
            request_id,
        ));
    }

    let scope = response_state::scope_for(principal);
    let combined = if let Some(prev) = &previous_id {
        let cipher = cipher.expect("checked above");
        match response_state::lookup(
            &state.db,
            cipher,
            &scope,
            prev,
            chrono::Utc::now().timestamp(),
        )
        .await
        {
            Ok(Lookup::Owned(transcript)) => {
                let mut combined = transcript.input;
                combined.extend(transcript.output);
                combined.extend(input_items(payload.get("input")));
                combined
            }
            Ok(Lookup::Foreign) => {
                return Err(error_response(
                    StatusCode::FORBIDDEN,
                    "permission_error",
                    "previous_response_id is not available to this key",
                    request_id,
                ));
            }
            Ok(Lookup::Missing) => {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_error",
                    "previous_response_id not found or expired: send the full conversation in input",
                    request_id,
                ));
            }
            Err(err) => {
                eprintln!("response state lookup failed: {err}");
                return Err(error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "could not load response state",
                    request_id,
                ));
            }
        }
    } else {
        input_items(payload.get("input"))
    };

    if let Some(object) = payload.as_object_mut() {
        object.remove("previous_response_id");
    }
    payload["input"] = Value::Array(combined.clone());
    // Guardrails run after this; the stored input is refreshed from the
    // redacted payload before dispatch.
    Ok(Some(ResponsesStatePlan {
        scope,
        model: model.to_owned(),
        input: combined,
        persist: store_requested,
        previous_response_id: previous_id,
    }))
}

/// Refuse a native request that names a response or stored item of another
/// team. All teams share the provider's account, so the provider would serve it.
async fn refuse_foreign_ids(
    state: &AppState,
    principal: &Principal,
    payload: &Value,
    request_id: &str,
) -> Result<(), Response> {
    let ids = response_owner::referenced_ids(payload);
    if ids.is_empty() {
        return Ok(());
    }
    match response_owner::any_foreign(&state.db, &principal.team_id, &ids).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(error_response(
            StatusCode::FORBIDDEN,
            "permission_error",
            "a stored response or item named in this request is not available to this key",
            request_id,
        )),
        Err(err) => {
            eprintln!("response owner lookup failed: {err}");
            Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "could not check who owns the stored response",
                request_id,
            ))
        }
    }
}

/// Refresh the stored input from the final (post-guardrail) payload.
pub(crate) fn refresh_input(plan: &mut ResponsesStatePlan, payload: &Value) {
    plan.input = input_items(payload.get("input"));
}

/// Store one completed guarded response under its id. Best effort: the
/// answer is served either way, and a follow-up naming an unstored id gets
/// the explicit unknown/expired 400. Returns whether the snapshot was stored,
/// so the caller can report `store: false` instead of a promise it did not
/// keep; `false` also when the plan does not persist.
pub(crate) async fn store_from_response(
    state: &Arc<AppState>,
    config: &DpConfig,
    plan: &ResponsesStatePlan,
    response: &Value,
) -> bool {
    if !plan.persist {
        return false;
    }
    let Some(response_id) = response
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    else {
        return false;
    };
    let output = response
        .get("output")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(cipher) = state.response_state.as_ref() else {
        return false;
    };
    let transcript = Transcript {
        model: plan.model.clone(),
        input: plan.input.clone(),
        output,
    };
    match response_state::store(
        &state.db,
        cipher,
        &plan.scope,
        response_id,
        &transcript,
        config.responses_state_ttl_secs,
        chrono::Utc::now().timestamp(),
    )
    .await
    {
        Ok(()) => return true,
        Err(StoreError::TooLarge) => {
            eprintln!("response state for {response_id} exceeded the storage cap; not stored")
        }
        Err(StoreError::OwnerGone) => eprintln!(
            "response state for {response_id} not stored: the key lineage or team was \
             revoked or deleted while the request ran"
        ),
        Err(StoreError::Db(err)) => {
            eprintln!("response state store failed for {response_id}: {err}")
        }
    }
    false
}

/// Apply `store` / `previous_response_id` to a buffered Responses object.
pub(crate) fn apply_response_fields(plan: &ResponsesStatePlan, response: &mut Value) {
    response["store"] = json!(plan.persist);
    if let Some(prev) = &plan.previous_response_id {
        response["previous_response_id"] = json!(prev);
    }
}

/// Attach the state-owner header when the feature is in play.
pub(crate) fn with_state_header(mut response: Response, owner: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(owner) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(RESPONSE_STATE_HEADER), value);
    }
    response
}

/// Parse one complete SSE frame (with delimiter) for a terminal Responses
/// event and return its `response` object.
fn terminal_response_object(raw: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(raw);
    let data = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n");
    let parsed = serde_json::from_str::<Value>(&data).ok()?;
    let kind = parsed.get("type").and_then(Value::as_str)?;
    if !matches!(kind, "response.completed" | "response.incomplete") {
        return None;
    }
    parsed.get("response").filter(|r| r.is_object()).cloned()
}

/// Rewrite one complete terminal SSE frame (with its delimiter) so its
/// `response.store` reads `false`: the snapshot it promised could not be
/// stored. The event's other fields and the frame's other lines are kept;
/// `None` if the frame is not a terminal event.
fn mark_not_stored(raw: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(raw).ok()?;
    let body = text.trim_end_matches(['\r', '\n']);
    let delimiter = &text[body.len()..];
    let newline = if delimiter.starts_with('\r') {
        "\r\n"
    } else {
        "\n"
    };
    let data = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n");
    let mut event = serde_json::from_str::<Value>(&data).ok()?;
    let kind = event.get("type").and_then(Value::as_str)?;
    if !matches!(kind, "response.completed" | "response.incomplete") {
        return None;
    }
    event.get_mut("response").filter(|r| r.is_object())?["store"] = json!(false);
    let mut lines: Vec<String> = Vec::new();
    let mut wrote_data = false;
    for line in body.lines() {
        if line.starts_with("data:") {
            if !wrote_data {
                lines.push(format!("data: {event}"));
                wrote_data = true;
            }
        } else {
            lines.push(line.to_owned());
        }
    }
    let mut out = lines.join(newline);
    out.push_str(delimiter);
    Some(out.into_bytes())
}

/// Find the next SSE frame delimiter, returning `(start_of_delimiter,
/// delimiter_len)` while preserving the bytes.
fn find_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == b'\r'
            && buf.get(i + 1) == Some(&b'\n')
            && buf.get(i + 2) == Some(&b'\r')
            && buf.get(i + 3) == Some(&b'\n')
        {
            return Some((i, 4));
        }
        if buf[i] == b'\n' && buf.get(i + 1) == Some(&b'\n') {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

/// Wrap a guarded Responses stream so the terminal guarded object is stored
/// before the terminal frame reaches the client. When the store fails, the
/// terminal frame reports `store: false` (the header and the earlier
/// lifecycle events are already on the wire and cannot be taken back). The
/// stream's framing and bytes are otherwise untouched.
pub(crate) fn persist_stream(
    response: Response,
    state: Arc<AppState>,
    config: Arc<DpConfig>,
    plan: ResponsesStatePlan,
) -> Response {
    let (parts, body) = response.into_parts();
    let mut upstream = body.into_data_stream();
    let output = async_stream::stream! {
        let mut buf: Vec<u8> = Vec::new();
        let mut stored = false;
        loop {
            match upstream.next().await {
                Some(Ok(chunk)) => {
                    buf.extend_from_slice(&chunk);
                    while let Some((at, len)) = find_delimiter(&buf) {
                        let mut raw: Vec<u8> = buf.drain(..at + len).collect();
                        if !stored {
                            if let Some(object) = terminal_response_object(&raw) {
                                if !store_from_response(&state, &config, &plan, &object).await {
                                    if let Some(rewritten) = mark_not_stored(&raw) {
                                        raw = rewritten;
                                    }
                                }
                                stored = true;
                            }
                        }
                        yield Ok::<Bytes, axum::Error>(Bytes::from(raw));
                    }
                }
                Some(Err(err)) => {
                    if !buf.is_empty() {
                        yield Ok(Bytes::from(std::mem::take(&mut buf)));
                    }
                    yield Err(err);
                    break;
                }
                None => {
                    if !buf.is_empty() {
                        yield Ok(Bytes::from(std::mem::take(&mut buf)));
                    }
                    break;
                }
            }
        }
    };
    Response::from_parts(parts, Body::from_stream(output))
}

/// What `/v1/models` reports for a model over its caller-eligible targets.
pub(crate) fn state_owner(
    targets: &[&einfachllm_core::config::Target],
    enabled: bool,
) -> &'static str {
    if targets.is_empty() {
        return "none";
    }
    let native = targets
        .iter()
        .filter(|t| crate::proxy::responses_native(t))
        .count();
    if native == targets.len() {
        "provider"
    } else if native == 0 && enabled {
        "gateway"
    } else {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A terminal frame whose snapshot was not stored reads `store: false`;
    /// its event line, other fields, field order and delimiter are kept, and
    /// a non-terminal frame is left alone.
    #[test]
    fn an_unstored_terminal_frame_reports_store_false() {
        let frame = "event: response.completed\ndata: {\"type\":\"response.completed\",\
                     \"sequence_number\":7,\"response\":{\"id\":\"resp_1\",\"status\":\
                     \"completed\",\"store\":true,\"previous_response_id\":\"resp_0\"}}\n\n";
        let out = String::from_utf8(mark_not_stored(frame.as_bytes()).expect("terminal")).unwrap();
        assert_eq!(
            out,
            "event: response.completed\ndata: {\"type\":\"response.completed\",\
             \"sequence_number\":7,\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\
             \"store\":false,\"previous_response_id\":\"resp_0\"}}\n\n"
        );
        let crlf = "event: response.incomplete\r\ndata: {\"type\":\"response.incomplete\",\
                    \"response\":{\"store\":true}}\r\n\r\n";
        let out = String::from_utf8(mark_not_stored(crlf.as_bytes()).expect("terminal")).unwrap();
        assert_eq!(
            out,
            "event: response.incomplete\r\ndata: {\"type\":\"response.incomplete\",\
             \"response\":{\"store\":false}}\r\n\r\n"
        );
        let delta = "event: response.output_text.delta\ndata: {\"type\":\
                     \"response.output_text.delta\",\"delta\":\"x\"}\n\n";
        assert!(mark_not_stored(delta.as_bytes()).is_none());
    }
}
