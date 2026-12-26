//! The NeMo Guardrails step, served by an NVIDIA NeMo Guardrails server the
//! operator runs (0.23 or newer) and called over its check-only endpoint,
//! `POST /v1/checks`: the server runs the input rails of one of its configs
//! and answers with a verdict, never a completion.
//!
//! Not an egress guardrail, for the same reason as `presidio`: the endpoint
//! is operator config. Which models the rails themselves call is decided in
//! the server's own config, out of this gateway's sight.
//!
//! Detection-only: a rail that rewrites the text reports the new text but no
//! spans, so the registry restricts this type to `block` and `log`.

use futures_util::{StreamExt, TryStreamExt};

use super::Finding;

/// Rails usually ask a model, so this is longer than the other guardrails'.
const TIMEOUT_SECS: u64 = 30;
/// Checks in flight for one request.
const CONCURRENCY: usize = 8;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub struct NemoGuardrail {
    url: String,
    config_id: String,
    api_key: Option<String>,
}

impl NemoGuardrail {
    pub fn new(endpoint: &str, config_id: &str, api_key: Option<&str>) -> Self {
        NemoGuardrail {
            url: format!("{}/v1/checks", endpoint.trim_end_matches('/')),
            config_id: config_id.to_owned(),
            api_key: api_key.filter(|k| !k.is_empty()).map(str::to_owned),
        }
    }

    /// One check per segment: the server judges only the last user message of
    /// a request, so segments sent together would pass unread. Any transport
    /// error, non-200 or answer without a known status fails closed.
    pub async fn inspect(
        &self,
        texts: &[String],
        client: &reqwest::Client,
    ) -> Result<Vec<Vec<Finding>>, String> {
        futures_util::stream::iter(texts)
            .map(|text| self.check(text, client))
            .buffered(CONCURRENCY)
            .try_collect()
            .await
    }

    async fn check(&self, text: &str, client: &reqwest::Client) -> Result<Vec<Finding>, String> {
        let mut request = client
            .post(&self.url)
            .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
            .json(&self.request_body(text));
        if let Some(key) = &self.api_key {
            request = request.bearer_auth(key);
        }
        let mut response = request.send().await.map_err(|err| {
            let kind = if err.is_timeout() {
                "ReadTimeout"
            } else {
                "ConnectError"
            };
            format!("guardrail 'nemo' unavailable ({kind})")
        })?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "guardrail 'nemo' returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "guardrail 'nemo' unavailable (ReadError)".to_owned())?
        {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err("guardrail 'nemo' unavailable (ResponseTooLarge)".to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        let data: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| "guardrail 'nemo' unavailable (DecodingError)".to_owned())?;
        verdict(&data).ok_or_else(|| "guardrail 'nemo' unavailable (UnexpectedResponse)".to_owned())
    }

    /// `model` is a required field of the server's API and a non-empty value
    /// replaces the main model of the rails config; empty keeps the config's.
    /// `rail_types` is explicit so a config without input rails is a 422
    /// rather than a pass.
    fn request_body(&self, text: &str) -> serde_json::Value {
        serde_json::json!({
            "model": "",
            "messages": [{"role": "user", "content": text}],
            "guardrails": {"config_id": self.config_id, "rail_types": ["input"]},
        })
    }
}

/// The answer -> findings: the blocking rail's name as the category, or
/// `modified` when a rail rewrote the text — it found something, and the text
/// about to be dispatched is still the original. `None` without a known
/// status: that is no verdict, and reading it as "passed" would switch the
/// guardrail off without notice. `content` and `reason` can quote the prompt,
/// so neither is read.
fn verdict(data: &serde_json::Value) -> Option<Vec<Finding>> {
    match data.get("status")?.as_str()? {
        "passed" => Some(Vec::new()),
        "modified" => Some(vec![Finding::new("modified", None)]),
        "blocked" => {
            let rail = data
                .get("rail")
                .and_then(|r| r.as_str())
                .filter(|r| !r.is_empty())
                .unwrap_or("blocked");
            Some(vec![Finding::new(rail, None)])
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn each_status_maps_to_its_finding() {
        assert_eq!(
            verdict(&json!({"status": "passed", "content": "hi"})),
            Some(Vec::new())
        );
        assert_eq!(
            verdict(&json!({"status": "modified", "content": "call <PERSON>"})),
            Some(vec![Finding::new("modified", None)])
        );
        assert_eq!(
            verdict(&json!({"status": "blocked", "content": "no", "rail": "self check input"})),
            Some(vec![Finding::new("self check input", None)])
        );
        assert_eq!(
            verdict(&json!({"status": "blocked", "content": "no"})),
            Some(vec![Finding::new("blocked", None)])
        );
    }

    #[test]
    fn a_body_that_is_no_verdict_is_not_a_clean_one() {
        for body in [
            json!({"error": {"message": "x"}}),
            json!({"status": null}),
            json!({"status": "success"}),
            json!([]),
            json!(null),
        ] {
            assert_eq!(verdict(&body), None, "{body}");
        }
    }

    #[test]
    fn the_request_runs_input_rails_of_the_named_config_on_its_own_model() {
        let g = NemoGuardrail::new("http://nemo:8000/", "safety", Some(""));
        assert_eq!(g.url, "http://nemo:8000/v1/checks");
        assert_eq!(g.api_key, None);
        assert_eq!(
            g.request_body("hi"),
            json!({
                "model": "",
                "messages": [{"role": "user", "content": "hi"}],
                "guardrails": {"config_id": "safety", "rail_types": ["input"]},
            })
        );
    }
}
