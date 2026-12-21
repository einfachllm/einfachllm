//! The Lakera Guard SaaS guardrail — the
//! one built-in that sends request content off-box.
//!
//! The sovereignty ceiling around it is the security-relevant half: the
//! step's `region` says where the content goes, and the request path runs
//! the policy only for a caller whose organization has that region open,
//! exactly like provider routing. A step with no region is `unassigned`.
//!
//! Detection-only: the verdict carries no spans, so the registry restricts
//! this type to `block` and `log` and the redactor never sees it.

use super::Finding;

const DEFAULT_ENDPOINT: &str = "https://api.lakera.ai";
const TIMEOUT_SECS: u64 = 10;

pub struct LakeraGuardrail {
    url: String,
    api_key: String,
}

impl LakeraGuardrail {
    pub fn new(endpoint: Option<&str>, api_key: Option<&str>) -> Self {
        let base = endpoint
            .filter(|e| !e.is_empty())
            .unwrap_or(DEFAULT_ENDPOINT);
        LakeraGuardrail {
            url: format!("{}/v2/guard", base.trim_end_matches('/')),
            api_key: api_key.unwrap_or_default().to_owned(),
        }
    }

    /// One call for the whole request, like the gateway's: the verdict is
    /// per-request, so it is attached to the first segment and the rest come
    /// back empty. Any transport error or non-200 fails closed.
    pub async fn inspect(
        &self,
        texts: &[String],
        client: &reqwest::Client,
    ) -> Result<Vec<Vec<Finding>>, String> {
        let messages: Vec<serde_json::Value> = texts
            .iter()
            .map(|t| serde_json::json!({"role": "user", "content": t}))
            .collect();
        let response = client
            .post(&self.url)
            .bearer_auth(&self.api_key)
            .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
            .json(&serde_json::json!({"messages": messages}))
            .send()
            .await
            .map_err(|err| {
                // The gateway names httpx's exception class here. reqwest's
                // error taxonomy is coarser, so only the two cases that can
                // be told apart are named; the message is diagnostic either
                // way and carries no content or credential.
                let kind = if err.is_timeout() {
                    "ReadTimeout"
                } else {
                    "ConnectError"
                };
                format!("guardrail 'lakera' unavailable ({kind})")
            })?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!(
                "guardrail 'lakera' returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "guardrail 'lakera' unavailable (ReadError)".to_owned())?
        {
            if body.len().saturating_add(chunk.len()) > 4 * 1024 * 1024 {
                return Err("guardrail 'lakera' unavailable (ResponseTooLarge)".to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        let data: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| "guardrail 'lakera' unavailable (DecodingError)".to_owned())?;
        verdict(&data, texts.len())
            .ok_or_else(|| "guardrail 'lakera' unavailable (UnexpectedResponse)".to_owned())
    }
}

/// The response body -> per-segment findings, split out so the parsing is
/// testable without a server. `None` without a boolean `flagged`: that is no
/// verdict, and reading it as "not flagged" would switch the guardrail off
/// without notice.
fn verdict(data: &serde_json::Value, segments: usize) -> Option<Vec<Vec<Finding>>> {
    let empty = || vec![Vec::new(); segments];
    if !data.get("flagged")?.as_bool()? {
        return Some(empty());
    }
    // Detector types only. The API's `payload` echoes matched content, so it
    // is ignored on purpose — a finding must never be able to leak a prompt
    // into the audit trail.
    let mut categories: Vec<String> = match data.get("breakdown").and_then(|b| b.as_array()) {
        Some(entries) => {
            let mut names: Vec<String> = entries
                .iter()
                .filter(|e| e.is_object() && truthy(e.get("detected")))
                .filter_map(|e| e.get("detector_type"))
                .filter_map(display_value)
                .filter(|s| !s.is_empty())
                .collect();
            names.sort();
            names.dedup();
            names
        }
        None => Vec::new(),
    };
    if categories.is_empty() {
        categories.push("flagged".to_owned());
    }
    let mut out = empty();
    if segments == 0 {
        return Some(out);
    }
    out[0] = categories
        .into_iter()
        .map(|c| Finding::new(c, None))
        .collect();
    Some(out)
}

/// Whether a JSON flag is set: `false`, `null`, `0`, `""` and empty
/// containers all count as unset.
fn truthy(value: Option<&serde_json::Value>) -> bool {
    match value {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(serde_json::Value::String(s)) => !s.is_empty(),
        Some(serde_json::Value::Array(a)) => !a.is_empty(),
        Some(serde_json::Value::Object(o)) => !o.is_empty(),
    }
}

/// A detector type as text: a string itself, anything else its JSON text.
fn display_value(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Null => Some("null".to_owned()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        other => Some(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unflagged_verdict_finds_nothing() {
        let out = verdict(&serde_json::json!({"flagged": false}), 3).expect("a verdict");
        assert_eq!(out, vec![Vec::new(), Vec::new(), Vec::new()]);
    }

    #[test]
    fn detected_breakdown_entries_become_sorted_categories_on_the_first_segment() {
        let data = serde_json::json!({
            "flagged": true,
            "breakdown": [
                {"detector_type": "prompt_injection", "detected": true},
                {"detector_type": "pii", "detected": true},
                {"detector_type": "moderated_content", "detected": false},
            ],
        });
        let out = verdict(&data, 2).expect("a verdict");
        let categories: Vec<&str> = out[0].iter().map(|f| f.category.as_str()).collect();
        assert_eq!(categories, vec!["pii", "prompt_injection"]);
        assert!(
            out[0].iter().all(|f| f.span.is_none()),
            "spans must stay absent"
        );
        assert!(
            out[1].is_empty(),
            "the verdict is per-request, not per-segment"
        );
    }

    #[test]
    fn a_flagged_verdict_without_a_breakdown_falls_back_to_flagged() {
        let out = verdict(&serde_json::json!({"flagged": true}), 1).expect("a verdict");
        let categories: Vec<&str> = out[0].iter().map(|f| f.category.as_str()).collect();
        assert_eq!(categories, vec!["flagged"]);
    }

    #[test]
    fn a_body_that_is_no_verdict_is_not_a_clean_one() {
        for body in [
            serde_json::json!({"error": "upstream timeout"}),
            serde_json::json!({"flagged": null}),
            serde_json::json!({"flagged": "no"}),
            serde_json::json!([]),
            serde_json::json!(null),
        ] {
            assert_eq!(verdict(&body, 1), None, "{body}");
        }
    }

    #[test]
    fn the_endpoint_override_is_normalised_like_the_gateways() {
        let g = LakeraGuardrail::new(Some("https://guard.example/"), Some("k"));
        assert_eq!(g.url, "https://guard.example/v2/guard");
        let d = LakeraGuardrail::new(None, Some("k"));
        assert_eq!(d.url, "https://api.lakera.ai/v2/guard");
    }
}
