//! A developer's own Claude subscription, carried through to Anthropic.
//!
//! Claude Code signed in to a Claude plan sends that login in
//! `Authorization`. With the gateway key in a header of its own
//! ([`GATEWAY_KEY_HEADER`]) the gateway can authenticate the caller by the
//! key and hand the login on to a provider marked
//! `claude_login_passthrough` — which the config refuses on any host but
//! Anthropic's own (or loopback) and beside a provider `api_key`.
//!
//! The login belongs to one request: it is never stored, logged or audited,
//! never reaches a provider without the mark, and never decides anything
//! here — access, limits and region follow the gateway key alone. What
//! Anthropic answers about the login (its limits, its errors) is the
//! caller's own business, so it is relayed as it is and says nothing about
//! the provider's health for anybody else.

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use einfachllm_core::config::Target;

/// The gateway key's own header on the Messages surface, for a client whose
/// `Authorization` carries a Claude login.
pub(crate) const GATEWAY_KEY_HEADER: &str = "x-einfachllm-api-key";

/// What a Claude plan's OAuth access token starts with. Nothing else is
/// taken for a login, so a gateway key or another vendor's token sent by
/// mistake is not handed to Anthropic.
const LOGIN_PREFIX: &str = "Bearer sk-ant-oat";

/// The client's own headers that describe it to Anthropic: the request is
/// Claude Code's, and says so.
const CLIENT_HEADERS: [&str; 2] = ["user-agent", "x-app"];

/// The caller's Claude login, for this request only. Deliberately neither
/// `Debug` nor `Serialize`.
#[derive(Clone)]
pub(crate) struct ClaudeLogin {
    authorization: HeaderValue,
    client: Vec<(HeaderName, HeaderValue)>,
}

impl ClaudeLogin {
    /// The login beside a gateway key; `None` when the key did not come in
    /// its own header or `Authorization` is no Claude login.
    pub(crate) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        headers.get(GATEWAY_KEY_HEADER)?;
        let mut authorization = headers.get(header::AUTHORIZATION)?.clone();
        if !authorization.to_str().ok()?.starts_with(LOGIN_PREFIX) {
            return None;
        }
        authorization.set_sensitive(true);
        let client = CLIENT_HEADERS
            .into_iter()
            .filter_map(|name| {
                let value = headers.get(name)?.clone();
                Some((HeaderName::from_static(name), value))
            })
            .collect();
        Some(ClaudeLogin {
            authorization,
            client,
        })
    }

    /// The login on a request bound for `target`; any target without the
    /// mark gets the request back untouched.
    pub(crate) fn apply(
        login: Option<&Self>,
        target: &Target,
        mut request: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        let Some(login) = login.filter(|_| target.claude_login_passthrough) else {
            return request;
        };
        request = request.header(header::AUTHORIZATION, login.authorization.clone());
        for (name, value) in &login.client {
            request = request.header(name, value);
        }
        request
    }
}

/// Narrow the candidates to the ones this caller can be served by. A request
/// with a login stays on the login's targets — it never spills over to a
/// provider somebody else pays for — and one without a login cannot use
/// them. A model with no such target is left alone. `Err` is the 400's
/// message when nothing is left.
pub(crate) fn narrow(
    candidates: &mut Vec<&Target>,
    login: bool,
    model: &str,
) -> Result<(), String> {
    if !candidates.iter().any(|t| t.claude_login_passthrough) {
        return Ok(());
    }
    candidates.retain(|t| t.claude_login_passthrough == login);
    if candidates.is_empty() {
        return Err(format!(
            "model '{model}' runs on the caller's own Claude subscription: use Claude Code signed \
             in to a Claude plan, with the gateway key in the '{GATEWAY_KEY_HEADER}' header"
        ));
    }
    Ok(())
}

/// The answer headers that tell the client about its own plan and request.
pub(crate) fn answer_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter(|(name, _)| {
            name.as_str().starts_with("anthropic-ratelimit-")
                || matches!(
                    name.as_str(),
                    "retry-after" | "request-id" | "x-should-retry"
                )
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// Marks a response as Anthropic's own words to the login's owner: the
/// surface sends it on without re-wrapping it.
#[derive(Clone)]
pub(crate) struct Relayed;

/// Anthropic's refusal, body and all: Claude Code reads its fields (a plan
/// limit's reset, an expired login) to decide what to do next.
pub(crate) fn relay(
    status: StatusCode,
    content_type: Option<HeaderValue>,
    request_id: &str,
    body: Bytes,
) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        content_type.unwrap_or(HeaderValue::from_static("application/json")),
    );
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response.extensions_mut().insert(Relayed);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_str(value).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn only_a_claude_login_beside_a_gateway_key_is_one() {
        let login = |pairs: &[(&'static str, &str)]| ClaudeLogin::from_headers(&headers(pairs));
        let token = ("authorization", "Bearer sk-ant-oat01-x");
        let key = (GATEWAY_KEY_HEADER, "ein_k");
        assert!(login(&[token, key]).is_some());
        assert!(login(&[token]).is_none());
        assert!(login(&[key]).is_none());
        for other in ["Bearer ein_k", "Bearer sk-ant-api03-x", "Basic abc"] {
            assert!(login(&[("authorization", other), key]).is_none(), "{other}");
        }
    }
}
