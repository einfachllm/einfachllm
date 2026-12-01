//! Request ids and the error envelopes.
//!
//! Every error on `/v1`, the admin API and the stats API is the OpenAI error
//! envelope that clients and alerting parse, carrying the request's
//! correlation id. The Messages surface (`/v1/messages`,
//! `/v1/messages/count_tokens`) uses the Anthropic envelope; a path that
//! matches no route at all is a bare 404 outside `/v1`.

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

/// The request's correlation id: a client-supplied `X-Request-Id` is a log tag only — strip anything
/// outside `[A-Za-z0-9._-]`, cap at 64 chars, and fall back to a fresh UUID
/// when absent or empty after sanitizing.
pub fn request_id(headers: &HeaderMap) -> String {
    let sanitized: String = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if sanitized.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        sanitized
    }
}

/// Attach the echoed `X-Request-Id` header to a response.
pub fn with_request_id(mut resp: Response, request_id: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        resp.headers_mut().insert("x-request-id", value);
    }
    resp
}

/// `{"error": {"message", "type", "request_id"}}` plus the `x-request-id`
/// header on every response — the gateway's error envelope
///, which clients and alerting parse.
pub fn error_response(
    status: StatusCode,
    err_type: &str,
    message: &str,
    request_id: &str,
) -> Response {
    let body = serde_json::json!({
        "error": {"message": message, "type": err_type, "request_id": request_id}
    });
    with_request_id((status, axum::Json(body)).into_response(), request_id)
}

/// A 429 carrying the gateway's `Retry-After`.
///
/// The header is `max(1, ceil(seconds))` — always a whole second, never zero —
/// and is *omitted* when the hint is falsy, since the gateway builds it only
/// `if retry_after`. A `Some(0.0)` must therefore not produce a header, or a
/// client would see a difference between the planes.
pub fn rate_limit_response(
    err_type: &str,
    message: &str,
    request_id: &str,
    retry_after: Option<f64>,
) -> Response {
    let mut response = error_response(StatusCode::TOO_MANY_REQUESTS, err_type, message, request_id);
    if let Some(seconds) = retry_after.filter(|s| *s != 0.0) {
        let whole = (seconds.ceil() as i64).max(1);
        if let Ok(value) = axum::http::HeaderValue::from_str(&whole.to_string()) {
            response.headers_mut().insert("retry-after", value);
        }
    }
    response
}

/// An admin-surface error: the same OpenAI-style error object the `/v1` path
/// uses, with the type derived from the status. A body or query the handler
/// rejects is a 422 in this shape with one message.
pub fn detail_response(status: StatusCode, detail: &str, request_id: &str) -> Response {
    error_response(status, http_error_type(status), detail, request_id)
}

/// The OpenAI-style error type per status, with
/// `"error"` for everything the map does not name.
fn http_error_type(status: StatusCode) -> &'static str {
    match status.as_u16() {
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        503 => "service_unavailable",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_sanitized_like_the_gateway() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "conf-1_2_py".parse().unwrap());
        assert_eq!(request_id(&headers), "conf-1_2_py");
        // Slashes and spaces are stripped, not rejected; the value is capped.
        headers.insert("x-request-id", "a b/c\"d".parse().unwrap());
        assert_eq!(request_id(&headers), "abcd");
        let long = "x".repeat(100);
        headers.insert("x-request-id", long.parse().unwrap());
        assert_eq!(request_id(&headers).len(), 64);
        // Absent or fully-stripped ids fall back to a fresh UUID.
        assert_eq!(request_id(&HeaderMap::new()).len(), 36);
        headers.insert("x-request-id", "   ".parse().unwrap());
        assert_eq!(request_id(&headers).len(), 36);
    }

    #[test]
    fn envelopes_carry_the_echoed_request_id() {
        let resp = error_response(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "no",
            "r-1",
        );
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("x-request-id").unwrap(),
            HeaderValue::from_static("r-1")
        );
        let resp = detail_response(StatusCode::FORBIDDEN, "missing permission 'x'", "r-2");
        assert_eq!(resp.headers().get("x-request-id").unwrap(), "r-2");
        // The admin surface answers the OpenAI-style envelope, not a bare
        // `{"detail": …}`; the type comes from the status.
        assert_eq!(
            http_error_type(StatusCode::UNAUTHORIZED),
            "authentication_error"
        );
        assert_eq!(http_error_type(StatusCode::FORBIDDEN), "permission_error");
        assert_eq!(http_error_type(StatusCode::NOT_FOUND), "not_found_error");
        assert_eq!(
            http_error_type(StatusCode::SERVICE_UNAVAILABLE),
            "service_unavailable"
        );
        assert_eq!(http_error_type(StatusCode::CONFLICT), "error");
        assert_eq!(http_error_type(StatusCode::UNPROCESSABLE_ENTITY), "error");
    }
}
