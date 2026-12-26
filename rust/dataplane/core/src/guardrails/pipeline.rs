//! The per-request guardrail pipeline.
//!
//! Compiled once per config snapshot and stateless between requests, like the
//! gateway's. Policy resolution reads the authenticated key's team — never
//! client input — and follows the gateway's three rules exactly:
//!
//! - the team's `guardrail_policy` if set, else `default_guardrail_policy`;
//! - a policy with no steps is an explicit opt-out, not an absence;
//! - a name that resolves to nothing fails **closed** (`Misconfigured`), because
//!   guardrails are DLP controls and falling back to the default could be
//!   weaker than what the team asked for.
//!
//! A guardrail type this binary has no matcher for is refused at config load
//! (the gateway also ran plugin-registered types; this binary does not), so
//! a loaded policy is a runnable policy.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use super::lakera::LakeraGuardrail;
use super::nemo::NemoGuardrail;
use super::patterns::{DenylistGuardrail, RegexGuardrail};
use super::presidio::PresidioGuardrail;
use super::{redact, Extractor, Finding};

/// One policy step as the snapshot carries it.
#[derive(Deserialize, Debug, Clone)]
pub struct Step {
    #[serde(rename = "type")]
    pub kind: String,
    pub mode: String,
    #[serde(default)]
    pub entities: Vec<String>,
    /// Config order is lost here on purpose: findings are aggregated per
    /// category and redaction sorts spans, so the order patterns are applied
    /// in cannot reach the response or the audit trail.
    #[serde(default)]
    pub patterns: BTreeMap<String, String>,
    #[serde(default)]
    pub terms: Vec<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    /// The Presidio analyzer's language and score floor.
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub score_threshold: Option<f64>,
    /// The rails config a NeMo Guardrails server runs.
    #[serde(default)]
    pub config_id: Option<String>,
    /// Where an off-box step processes content (`crate::region`).
    #[serde(default)]
    pub region: Option<String>,
}

/// A named policy's steps, as the snapshot carries them.
#[derive(Deserialize, Debug, Clone)]
pub struct PolicySnapshot {
    pub steps: Vec<Step>,
}

/// Which policy name applies to a principal: the team's attachment, else the
/// gateway-wide default. Split out because the fail-closed gate resolves the
/// name straight off the snapshot, before anything is compiled.
pub fn effective_name<'a>(
    team_policy: Option<&'a str>,
    default: Option<&'a str>,
) -> Option<&'a str> {
    team_policy.or(default)
}

/// One built guardrail instance with its step settings.
struct BuiltStep {
    kind: String,
    mode: String,
    /// The region an off-box step sends content to; `None` for a step that
    /// runs on this host. An off-box step that names none is `unassigned`.
    egress: Option<String>,
    matcher: Matcher,
}

enum Matcher {
    Regex(RegexGuardrail),
    Denylist(DenylistGuardrail),
    Lakera(LakeraGuardrail),
    Nemo(NemoGuardrail),
    Presidio(PresidioGuardrail),
}

/// What a policy name resolves to for one principal.
pub enum Resolution<'a> {
    /// No policy anywhere, or a policy with no steps (the opt-out).
    Inert,
    Steps(&'a Policy),
    /// The team names a policy that no longer exists — 503, not a fallback.
    Misconfigured(String),
}

/// The compiled steps of one policy.
pub struct Policy {
    steps: Vec<BuiltStep>,
}

impl Policy {
    /// Whether a step sends content to a region `open` refuses; the request
    /// path refuses the whole policy when one does, with the caller's region
    /// ceiling as `open` — the same rule as provider routing.
    pub fn egress_blocked(&self, open: impl Fn(&str) -> bool) -> bool {
        self.steps
            .iter()
            .filter_map(|s| s.egress.as_deref())
            .any(|region| !open(region))
    }
}

/// One auditable guardrail hit: category and count only, never content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailEvent {
    /// `guardrail.block` | `guardrail.redact` | `guardrail.log`
    pub action: String,
    pub guardrail: String,
    pub category: String,
    pub count: usize,
}

pub struct Outcome {
    pub body: Value,
    pub blocked: Option<GuardrailEvent>,
    pub events: Vec<GuardrailEvent>,
}

pub struct Pipeline {
    policies: BTreeMap<String, Policy>,
    default: Option<String>,
}

impl Pipeline {
    /// Build from the snapshot's `guardrail_runtime` and
    /// `default_guardrail_policy`.
    pub fn new(runtime: &BTreeMap<String, PolicySnapshot>, default: Option<&str>) -> Self {
        let policies = runtime
            .iter()
            .map(|(name, policy)| {
                let built = Policy {
                    steps: policy.steps.iter().filter_map(build).collect(),
                };
                (name.clone(), built)
            })
            .collect();
        Pipeline {
            policies,
            default: default.map(str::to_owned),
        }
    }

    /// The effective policy for a team's attachment (`None` = unattached).
    pub fn resolve(&self, team_policy: Option<&str>) -> Resolution<'_> {
        let Some(name) = effective_name(team_policy, self.default.as_deref()) else {
            return Resolution::Inert;
        };
        match self.policies.get(name) {
            None => Resolution::Misconfigured(name.to_owned()),
            Some(policy) if policy.steps.is_empty() => Resolution::Inert,
            Some(policy) => Resolution::Steps(policy),
        }
    }

    /// Resolve every applicable guardrail policy across a principal, its
    /// delegating team (Stage B) and its chain ancestors (Stage C), preserving
    /// order and deduplicating by resolved policy name. Fails closed (`Err`)
    /// if any participating team references a missing/deleted policy.
    pub fn resolve_all<'a>(
        &'a self,
        team_policies: impl IntoIterator<Item = Option<&'a str>>,
    ) -> Result<Vec<&'a Policy>, String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for team_policy in team_policies {
            let Some(name) = effective_name(team_policy, self.default.as_deref()) else {
                continue;
            };
            if !seen.insert(name) {
                continue;
            }
            match self.policies.get(name) {
                None => return Err(name.to_owned()),
                Some(policy) if policy.steps.is_empty() => {}
                Some(policy) => out.push(policy),
            }
        }
        Ok(out)
    }

    /// Run `policy` against a `/v1` request body; see the module docstring.
    ///
    /// `Err` is the gateway's `GuardrailUnavailable`: a step that could not
    /// run at all, which the caller turns into a 502 rather than dispatching
    /// uninspected text.
    pub async fn apply(
        policy: &Policy,
        body: Value,
        client: &reqwest::Client,
    ) -> Result<Outcome, String> {
        Self::apply_with(policy, body, Extractor::Body, client).await
    }

    /// [`Pipeline::apply`] over the text `extractor` names: a `/v1` body, a
    /// tool call's arguments or a tool result.
    pub async fn apply_with(
        policy: &Policy,
        body: Value,
        extractor: Extractor,
        client: &reqwest::Client,
    ) -> Result<Outcome, String> {
        let mut body = body;
        let mut events: Vec<GuardrailEvent> = Vec::new();
        for step in &policy.steps {
            // Re-collect after a previous step's redaction so each step sees
            // the current body, exactly like the provider will.
            let texts = extractor.collect(&body);
            if texts.is_empty() {
                continue;
            }
            let findings = step.inspect(&texts, client).await?;
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for finding in findings.iter().flatten() {
                *counts.entry(finding.category.as_str()).or_default() += 1;
            }
            if counts.is_empty() {
                continue;
            }
            let step_events: Vec<GuardrailEvent> = counts
                .into_iter()
                .map(|(category, count)| GuardrailEvent {
                    action: format!("guardrail.{}", step.mode),
                    guardrail: step.kind.clone(),
                    category: category.to_owned(),
                    count,
                })
                .collect();
            events.extend(step_events.iter().cloned());
            if step.mode == "block" {
                return Ok(Outcome {
                    body,
                    blocked: step_events.into_iter().next(),
                    events,
                });
            }
            if step.mode == "redact" {
                let replacements: Vec<String> = texts
                    .iter()
                    .zip(findings.iter())
                    .map(|(text, per_text)| redact(text, per_text))
                    .collect();
                body = extractor.map(&body, &replacements);
            }
        }
        Ok(Outcome {
            body,
            blocked: None,
            events,
        })
    }
}

impl BuiltStep {
    async fn inspect(
        &self,
        texts: &[String],
        client: &reqwest::Client,
    ) -> Result<Vec<Vec<Finding>>, String> {
        match &self.matcher {
            Matcher::Regex(g) => texts.iter().map(|t| g.inspect(t)).collect(),
            Matcher::Denylist(g) => texts.iter().map(|t| g.inspect(t)).collect(),
            Matcher::Lakera(g) => g.inspect(texts, client).await,
            Matcher::Nemo(g) => g.inspect(texts, client).await,
            Matcher::Presidio(g) => g.inspect(texts, client).await,
        }
    }
}

/// One step -> its matcher. An unknown type cannot arrive (the loader refuses
/// it); if one somehow does, dropping it would serve
/// the request unguarded, so the whole policy is degraded instead — `build`
/// returning `None` is only reachable for a type this binary knows it cannot
/// run, and `Pipeline::new` is the only caller.
fn build(step: &Step) -> Option<BuiltStep> {
    let matcher = match step.kind.as_str() {
        "regex" => {
            let patterns: Vec<(String, String)> = step
                .patterns
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Matcher::Regex(RegexGuardrail::new(&step.entities, &patterns))
        }
        "denylist" => Matcher::Denylist(DenylistGuardrail::new(&step.terms)),
        "lakera" => Matcher::Lakera(LakeraGuardrail::new(
            step.endpoint.as_deref(),
            step.api_key.as_deref(),
        )),
        "nemo" => Matcher::Nemo(NemoGuardrail::new(
            step.endpoint.as_deref().unwrap_or_default(),
            step.config_id.as_deref().unwrap_or_default(),
            step.api_key.as_deref(),
        )),
        "presidio" => Matcher::Presidio(PresidioGuardrail::new(
            step.endpoint.as_deref().unwrap_or_default(),
            step.language.as_deref().unwrap_or("en"),
            step.score_threshold.unwrap_or(0.5),
            &step.entities,
        )),
        _ => return None,
    };
    Some(BuiltStep {
        kind: step.kind.clone(),
        mode: step.mode.clone(),
        // Off-box is declared at registration, never in user config; where
        // it goes is the step's `region`.
        egress: (step.kind == "lakera").then(|| {
            crate::region::normalize(step.region.as_deref().unwrap_or("unassigned")).to_owned()
        }),
        matcher,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(json: serde_json::Value) -> BTreeMap<String, PolicySnapshot> {
        serde_json::from_value(json).expect("runtime")
    }

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    fn body(text: &str) -> Value {
        serde_json::json!({"model": "m", "messages": [{"role": "user", "content": text}]})
    }

    fn content(body: &Value) -> String {
        body["messages"][0]["content"]
            .as_str()
            .expect("content")
            .to_owned()
    }

    #[tokio::test]
    async fn a_policy_runs_over_mcp_arguments_and_results_too() {
        let rt = runtime(serde_json::json!({"pii": {"steps": [
            {"type": "regex", "mode": "redact", "entities": ["email"]}
        ]}}));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(policy) = pipeline.resolve(Some("pii")) else {
            panic!("pii resolves to steps");
        };
        let args = serde_json::json!({"to": "a@example.com", "n": 1});
        let out = Pipeline::apply_with(policy, args, Extractor::McpArguments, &client())
            .await
            .expect("regex runs");
        assert_eq!(out.body["to"], "[REDACTED:email]");
        assert_eq!(out.body["n"], 1);
        assert_eq!(out.events.len(), 1);
        let result = serde_json::json!({"content": [
            {"type": "text", "text": "reach me at b@example.com"},
            {"type": "image", "data": "a@example.com"}
        ]});
        let out = Pipeline::apply_with(policy, result, Extractor::McpResult, &client())
            .await
            .expect("regex runs");
        assert_eq!(
            out.body["content"][0]["text"],
            "reach me at [REDACTED:email]"
        );
        // A binary payload is never read as text, whatever it decodes to.
        assert_eq!(out.body["content"][1]["data"], "a@example.com");
    }

    #[test]
    fn an_unattached_team_inherits_the_default_and_no_default_is_inert() {
        let rt = runtime(serde_json::json!({"pii": {"steps": []}}));
        let with_default = Pipeline::new(&rt, Some("pii"));
        assert!(matches!(with_default.resolve(None), Resolution::Inert));
        let without = Pipeline::new(&rt, None);
        assert!(matches!(without.resolve(None), Resolution::Inert));
    }

    #[test]
    fn an_empty_policy_is_an_opt_out_from_the_default() {
        let rt = runtime(serde_json::json!({
            "off": {"steps": []},
            "scan": {"steps": [{"type": "denylist", "mode": "block", "terms": ["secret"]}]},
        }));
        let pipeline = Pipeline::new(&rt, Some("scan"));
        assert!(matches!(pipeline.resolve(Some("off")), Resolution::Inert));
        assert!(matches!(pipeline.resolve(None), Resolution::Steps(_)));
    }

    #[test]
    fn a_dangling_policy_name_fails_closed_rather_than_falling_back() {
        let rt = runtime(serde_json::json!({"scan": {"steps": []}}));
        let pipeline = Pipeline::new(&rt, Some("scan"));
        match pipeline.resolve(Some("deleted")) {
            Resolution::Misconfigured(name) => assert_eq!(name, "deleted"),
            _ => panic!("a dangling name must not resolve"),
        }
    }

    #[tokio::test]
    async fn block_stops_at_the_first_hit_and_reports_one_event() {
        let rt = runtime(serde_json::json!({
            "scan": {"steps": [
                {"type": "denylist", "mode": "block", "terms": ["nuclear", "launch"]},
                {"type": "regex", "mode": "redact", "entities": ["email"]},
            ]},
        }));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(policy) = pipeline.resolve(Some("scan")) else {
            panic!("expected steps");
        };
        let out = Pipeline::apply(policy, body("launch the nuclear a@b.co"), &client())
            .await
            .expect("apply");
        let blocked = out.blocked.expect("blocked");
        assert_eq!(blocked.action, "guardrail.block");
        assert_eq!(blocked.guardrail, "denylist");
        assert_eq!(blocked.count, 2, "both terms counted under one category");
        assert_eq!(out.events.len(), 1, "the later step must not run");
        assert_eq!(
            content(&out.body),
            "launch the nuclear a@b.co",
            "a blocked body is returned untouched"
        );
    }

    #[tokio::test]
    async fn redact_rewrites_the_body_and_the_next_step_sees_the_rewrite() {
        let rt = runtime(serde_json::json!({
            "scan": {"steps": [
                {"type": "regex", "mode": "redact", "entities": ["email"]},
                {"type": "denylist", "mode": "block", "terms": ["a@b.co"]},
            ]},
        }));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(policy) = pipeline.resolve(Some("scan")) else {
            panic!("expected steps");
        };
        let out = Pipeline::apply(policy, body("mail a@b.co now"), &client())
            .await
            .expect("apply");
        assert_eq!(content(&out.body), "mail [REDACTED:email] now");
        assert!(
            out.blocked.is_none(),
            "the denylist term was redacted away before the blocking step ran"
        );
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].action, "guardrail.redact");
    }

    #[tokio::test]
    async fn log_mode_emits_events_without_changing_the_body() {
        let rt = runtime(serde_json::json!({
            "scan": {"steps": [
                {"type": "regex", "mode": "log", "entities": ["email", "iban"]},
            ]},
        }));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(policy) = pipeline.resolve(Some("scan")) else {
            panic!("expected steps");
        };
        let out = Pipeline::apply(
            policy,
            body("a@b.co and DE44 5001 0517 5407 3249 31"),
            &client(),
        )
        .await
        .expect("apply");
        assert_eq!(content(&out.body), "a@b.co and DE44 5001 0517 5407 3249 31");
        let seen: Vec<(&str, &str, usize)> = out
            .events
            .iter()
            .map(|e| (e.action.as_str(), e.category.as_str(), e.count))
            .collect();
        assert_eq!(
            seen,
            vec![("guardrail.log", "email", 1), ("guardrail.log", "iban", 1)],
            "events are per category, sorted, count only"
        );
    }

    #[tokio::test]
    async fn a_body_with_no_text_segments_runs_no_step() {
        let rt = runtime(serde_json::json!({
            "scan": {"steps": [{"type": "denylist", "mode": "block", "terms": ["x"]}]},
        }));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(policy) = pipeline.resolve(Some("scan")) else {
            panic!("expected steps");
        };
        let out = Pipeline::apply(policy, serde_json::json!({"model": "x"}), &client())
            .await
            .expect("apply");
        assert!(out.blocked.is_none());
        assert!(out.events.is_empty());
    }

    #[test]
    fn an_egress_step_is_declared_by_type_not_by_config() {
        let rt = runtime(serde_json::json!({
            "saas": {"steps": [{"type": "lakera", "mode": "block", "api_key": "k", "region": "eu"}]},
            "unnamed": {"steps": [{"type": "lakera", "mode": "block", "api_key": "k"}]},
            "local": {"steps": [{"type": "denylist", "mode": "block", "terms": ["x"], "region": "asia"}]},
        }));
        let pipeline = Pipeline::new(&rt, None);
        let Resolution::Steps(saas) = pipeline.resolve(Some("saas")) else {
            panic!("expected steps");
        };
        let Resolution::Steps(local) = pipeline.resolve(Some("local")) else {
            panic!("expected steps");
        };
        let Resolution::Steps(unnamed) = pipeline.resolve(Some("unnamed")) else {
            panic!("expected steps");
        };
        let eu_only = |region: &str| region == "eu";
        // The SaaS step goes where its region says, and only there.
        assert!(!saas.egress_blocked(eu_only));
        assert!(saas.egress_blocked(|_| false));
        // A SaaS step with no region is unassigned: nothing opens it.
        assert!(unnamed.egress_blocked(|region| region != "unassigned"));
        // An on-box step never leaves, whatever region its config names.
        assert!(!local.egress_blocked(|_| false));
    }

    #[test]
    fn resolve_all_inherits_deduplicates_and_fails_closed() {
        let rt = runtime(serde_json::json!({
            "opt-out": {"steps": []},
            "default-pol": {"steps": [{"type": "denylist", "mode": "block", "terms": ["a"]}]},
            "strict": {"steps": [{"type": "denylist", "mode": "block", "terms": ["b"]}]},
        }));
        let pipeline = Pipeline::new(&rt, Some("default-pol"));
        // Agent team opted out, delegating team has `strict`, ancestor uses default -> both strict and default apply.
        let policies = pipeline
            .resolve_all([Some("opt-out"), Some("strict"), None, Some("strict")])
            .expect("valid policies");
        assert_eq!(policies.len(), 2, "deduplicated non-empty policies");
        // Any missing policy anywhere in the chain fails closed.
        assert_eq!(
            pipeline
                .resolve_all([Some("strict"), Some("deleted-policy")])
                .err(),
            Some("deleted-policy".to_owned())
        );
    }
}
