//! The Presidio PII guardrail, served by a Presidio Analyzer service the
//! operator runs (the official `presidio-analyzer` image) and called over
//! its REST API. The analyzer is a separate service, third-party software the
//! operator
//! places — in-cluster, next to the gateway — and the guardrail is one HTTP
//! call per text segment, like the other network guardrail.
//!
//! Not an egress guardrail: the endpoint is operator config, so where the
//! text goes is the operator's placement of the analyzer, not a SaaS.
//! Findings carry the entity type and the character span, so every mode
//! works, `redact` included.

use super::Finding;

const TIMEOUT_SECS: u64 = 10;

pub struct PresidioGuardrail {
    url: String,
    language: String,
    score_threshold: f64,
    entities: Vec<String>,
}

impl PresidioGuardrail {
    pub fn new(endpoint: &str, language: &str, score_threshold: f64, entities: &[String]) -> Self {
        PresidioGuardrail {
            url: format!("{}/analyze", endpoint.trim_end_matches('/')),
            language: language.to_owned(),
            score_threshold,
            entities: entities.to_vec(),
        }
    }

    /// One `POST /analyze` per segment, like the gateway's per-text
    /// `analyze` call. Any transport error, non-200 or
    /// answer that is not a result list fails closed.
    pub async fn inspect(
        &self,
        texts: &[String],
        client: &reqwest::Client,
    ) -> Result<Vec<Vec<Finding>>, String> {
        let mut out = Vec::with_capacity(texts.len());
        for text in texts {
            let mut request = serde_json::json!({
                "text": text,
                "language": self.language,
                "score_threshold": self.score_threshold,
            });
            // An empty list means "everything the analyzer knows"; the API
            // reads an explicit empty list as "nothing", so it is omitted.
            if !self.entities.is_empty() {
                request["entities"] = serde_json::json!(self.entities);
            }
            let response = client
                .post(&self.url)
                .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
                .json(&request)
                .send()
                .await
                .map_err(|err| {
                    let kind = if err.is_timeout() {
                        "ReadTimeout"
                    } else {
                        "ConnectError"
                    };
                    format!("guardrail 'presidio' unavailable ({kind})")
                })?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(format!(
                    "guardrail 'presidio' returned HTTP {}",
                    response.status().as_u16()
                ));
            }
            let mut body = Vec::new();
            let mut response = response;
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| "guardrail 'presidio' unavailable (ReadError)".to_owned())?
            {
                if body.len().saturating_add(chunk.len()) > 4 * 1024 * 1024 {
                    return Err("guardrail 'presidio' unavailable (ResponseTooLarge)".to_owned());
                }
                body.extend_from_slice(&chunk);
            }
            let data: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|_| "guardrail 'presidio' unavailable (DecodingError)".to_owned())?;
            out.push(
                findings(&data, self.score_threshold)
                    .ok_or("guardrail 'presidio' unavailable (UnexpectedResponse)")?,
            );
        }
        Ok(out)
    }
}

/// The analyzer's result list -> findings: entity type as the category, the
/// `[start, end)` character span, only results at or above the threshold
/// (the analyzer filters too; the check here keeps the contract local).
/// `None` for anything that is not such a list, an entry missing one of the
/// four fields included: it is no verdict, and reading it as "nothing found"
/// would switch the guardrail off without notice.
fn findings(data: &serde_json::Value, score_threshold: f64) -> Option<Vec<Finding>> {
    let mut found = Vec::new();
    for result in data.as_array()? {
        let entity = result.get("entity_type")?.as_str()?;
        let start = result.get("start")?.as_u64()? as usize;
        let end = result.get("end")?.as_u64()? as usize;
        let score = result.get("score")?.as_f64()?;
        if entity.is_empty() {
            return None;
        }
        if end > start && score >= score_threshold {
            found.push(Finding::new(entity, Some((start, end))));
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_become_spanned_findings_above_the_threshold() {
        let data = serde_json::json!([
            {"entity_type": "PERSON", "start": 5, "end": 8, "score": 0.85},
            {"entity_type": "DATE_TIME", "start": 12, "end": 16, "score": 0.3},
            {"entity_type": "PHONE_NUMBER", "start": 20, "end": 31, "score": 0.5},
            {"entity_type": "LOCATION", "start": 9, "end": 9, "score": 0.9},
        ]);
        let found = findings(&data, 0.5).expect("a verdict");
        assert_eq!(
            found,
            vec![
                Finding::new("PERSON", Some((5, 8))),
                Finding::new("PHONE_NUMBER", Some((20, 31))),
            ],
            "below-threshold and empty results are dropped"
        );
    }

    #[test]
    fn a_body_that_is_no_verdict_is_not_a_clean_one() {
        for body in [
            serde_json::json!({"error": "x"}),
            serde_json::json!(null),
            serde_json::json!(["PERSON"]),
            serde_json::json!([{"start": 0, "end": 1, "score": 0.9}]),
            serde_json::json!([{"entity_type": "PERSON", "start": 0, "end": 1}]),
        ] {
            assert_eq!(findings(&body, 0.5), None, "{body}");
        }
        assert_eq!(findings(&serde_json::json!([]), 0.5), Some(Vec::new()));
    }

    #[test]
    fn the_endpoint_is_normalised_to_the_analyze_route() {
        let g = PresidioGuardrail::new("http://presidio:3000/", "en", 0.5, &[]);
        assert_eq!(g.url, "http://presidio:3000/analyze");
    }
}
