//! The guardrail registry's load-time checks: the loader fails the
//! config at load/reload when a step names an unknown type, an unsupported
//! mode, or fails its per-type validation.

use super::schema::{GuardrailStep, SettingsConfig};

struct Spec {
    modes: &'static [&'static str],
    validate: fn(&GuardrailStep) -> Option<String>,
}

fn validate_regex(step: &GuardrailStep) -> Option<String> {
    const BUILTINS: &[&str] = &["iban", "credit_card", "email"];
    let unknown: Vec<String> = step
        .entities
        .iter()
        .filter(|e| !BUILTINS.contains(&e.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        let mut sorted = unknown;
        sorted.sort();
        let mut builtins: Vec<String> = BUILTINS.iter().map(|b| crate::textfmt::quote(b)).collect();
        builtins.sort();
        let unknowns: Vec<String> = sorted.iter().map(|u| crate::textfmt::quote(u)).collect();
        let builtins: Vec<String> = builtins
            .iter()
            .map(|b| b.trim_matches('\'').to_string())
            .collect();
        let unknowns: Vec<String> = unknowns
            .iter()
            .map(|u| u.trim_matches('\'').to_string())
            .collect();
        return Some(format!(
            "unknown entities {} (built-in: {})",
            crate::textfmt::quote_list(&unknowns),
            crate::textfmt::quote_list(&builtins)
        ));
    }
    for (name, expr) in &step.patterns {
        // Operator-supplied patterns may use lookarounds and backreferences:
        // fancy-regex accepts them, plain `regex` would not.
        if fancy_regex::Regex::new(expr).is_err() {
            return Some(format!(
                "invalid regex for pattern {}: (regex parse error)",
                crate::textfmt::quote(name)
            ));
        }
    }
    if step.entities.is_empty() && step.patterns.is_empty() {
        return Some("needs at least one of 'entities' or 'patterns'".to_string());
    }
    None
}

fn validate_denylist(step: &GuardrailStep) -> Option<String> {
    if step.terms.is_empty() {
        return Some("needs at least one entry in 'terms'".to_string());
    }
    if step.terms.iter().any(|t| t.trim().is_empty()) {
        return Some("'terms' must not contain empty or whitespace-only entries".to_string());
    }
    None
}

fn validate_lakera(step: &GuardrailStep) -> Option<String> {
    if step.api_key.as_deref().unwrap_or("").is_empty() {
        return Some(
            "requires 'api_key' (use a ${...} secret reference, never a literal)".to_string(),
        );
    }
    None
}

/// The analyzer is a service the operator runs; the step must say where.
fn validate_presidio(step: &GuardrailStep) -> Option<String> {
    if step.endpoint.as_deref().unwrap_or("").is_empty() {
        return Some(
            "requires 'endpoint' (the base URL of a Presidio Analyzer service)".to_string(),
        );
    }
    None
}

/// Like the analyzer, a service the operator runs, holding named configs.
fn validate_nemo(step: &GuardrailStep) -> Option<String> {
    if step.endpoint.as_deref().unwrap_or("").is_empty() {
        return Some("requires 'endpoint' (the base URL of a NeMo Guardrails server)".to_string());
    }
    if step.config_id.as_deref().unwrap_or("").is_empty() {
        return Some(
            "requires 'config_id' (the rails config the NeMo Guardrails server runs)".to_string(),
        );
    }
    None
}

fn spec_of(type_: &str) -> Option<Spec> {
    match type_ {
        "regex" => Some(Spec {
            modes: &["block", "redact", "log"],
            validate: validate_regex,
        }),
        "denylist" => Some(Spec {
            modes: &["block", "redact", "log"],
            validate: validate_denylist,
        }),
        "lakera" => Some(Spec {
            modes: &["block", "log"],
            validate: validate_lakera,
        }),
        "nemo" => Some(Spec {
            modes: &["block", "log"],
            validate: validate_nemo,
        }),
        "presidio" => Some(Spec {
            modes: &["block", "redact", "log"],
            validate: validate_presidio,
        }),
        _ => None,
    }
}

/// Every registered type name, sorted — the `unknown guardrail type` message
/// enumerates them.
fn registered() -> Vec<String> {
    let mut names: Vec<String> = ["denylist", "lakera", "nemo", "presidio", "regex"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    names.sort();
    names
}

/// The values sorted, quoted as a list.
fn sorted_quote_list(values: &[&str]) -> String {
    let mut sorted: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    sorted.sort();
    crate::textfmt::quote_list(&sorted)
}

/// The loader's ``ensure_guardrails_available``: every step of every named
/// policy must check out, or the config fails with the gateway's message.
pub fn ensure_guardrails_available(settings: &SettingsConfig) -> Result<(), String> {
    let specs = registered();
    for (policy_name, steps) in &settings.guardrail_policies {
        for step in steps {
            let Some(spec) = spec_of(&step.type_) else {
                return Err(format!(
                    "guardrail policy {}: unknown guardrail type {} (registered: {})",
                    crate::textfmt::quote(policy_name),
                    crate::textfmt::quote(&step.type_),
                    crate::textfmt::quote_list(&specs)
                ));
            };
            if !spec.modes.contains(&step.mode.as_str()) {
                return Err(format!(
                    "guardrail policy {}: guardrail {} does not support mode {} (supported: {})",
                    crate::textfmt::quote(policy_name),
                    crate::textfmt::quote(&step.type_),
                    crate::textfmt::quote(&step.mode),
                    sorted_quote_list(spec.modes)
                ));
            }
            if let Some(message) = (spec.validate)(step) {
                return Err(format!(
                    "guardrail policy {}: {}: {}",
                    crate::textfmt::quote(policy_name),
                    crate::textfmt::quote(&step.type_),
                    message
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::yaml;

    fn steps(yaml_text: &str) -> Vec<GuardrailStep> {
        let doc = yaml::parse(yaml_text).expect("yaml");
        let policies = crate::config::schema::validate_settings(&doc).expect("settings");
        policies
            .guardrail_policies
            .into_iter()
            .flat_map(|(_, s)| s)
            .collect()
    }

    #[test]
    fn unknown_type() {
        let policy = steps("guardrail_policies:\n  scan:\n    steps:\n      - type: magic\n");
        let settings = settings_with(policy);
        let err = ensure_guardrails_available(&settings).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': unknown guardrail type 'magic' \
             (registered: ['denylist', 'lakera', 'nemo', 'presidio', 'regex'])"
        );
    }

    #[test]
    fn unsupported_mode() {
        let policy = steps(
            "guardrail_policies:\n  scan:\n    steps:\n      - type: lakera\n        mode: redact\n        api_key: k\n",
        );
        let err = ensure_guardrails_available(&settings_with(policy)).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': guardrail 'lakera' does not support mode 'redact' \
             (supported: ['block', 'log'])"
        );
    }

    #[test]
    fn lakera_needs_key() {
        let policy = steps("guardrail_policies:\n  scan:\n    steps:\n      - type: lakera\n");
        let err = ensure_guardrails_available(&settings_with(policy)).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': 'lakera': requires 'api_key' \
             (use a ${...} secret reference, never a literal)"
        );
    }

    #[test]
    fn presidio_needs_an_endpoint() {
        let policy = steps("guardrail_policies:\n  scan:\n    steps:\n      - type: presidio\n");
        let err = ensure_guardrails_available(&settings_with(policy)).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': 'presidio': requires 'endpoint' \
             (the base URL of a Presidio Analyzer service)"
        );
        let policy = steps(
            "guardrail_policies:\n  scan:\n    steps:\n      - type: presidio\n        mode: redact\n        endpoint: http://presidio:3000\n",
        );
        assert!(ensure_guardrails_available(&settings_with(policy)).is_ok());
    }

    #[test]
    fn nemo_needs_an_endpoint_and_a_config_and_cannot_redact() {
        let check = |fields: &str| {
            let policy = steps(&format!(
                "guardrail_policies:\n  scan:\n    steps:\n      - type: nemo\n{fields}"
            ));
            ensure_guardrails_available(&settings_with(policy))
        };
        assert_eq!(
            check("").unwrap_err(),
            "guardrail policy 'scan': 'nemo': requires 'endpoint' \
             (the base URL of a NeMo Guardrails server)"
        );
        assert_eq!(
            check("        endpoint: http://nemo:8000\n").unwrap_err(),
            "guardrail policy 'scan': 'nemo': requires 'config_id' \
             (the rails config the NeMo Guardrails server runs)"
        );
        let full = "        endpoint: http://nemo:8000\n        config_id: safety\n";
        assert!(check(full).is_ok());
        assert_eq!(
            check(&format!("{full}        mode: redact\n")).unwrap_err(),
            "guardrail policy 'scan': guardrail 'nemo' does not support mode 'redact' \
             (supported: ['block', 'log'])"
        );
    }

    #[test]
    fn regex_validations() {
        let policy = steps("guardrail_policies:\n  scan:\n    steps:\n      - type: regex\n");
        let err = ensure_guardrails_available(&settings_with(policy)).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': 'regex': needs at least one of 'entities' or 'patterns'"
        );

        let policy =
            steps("guardrail_policies:\n  scan:\n    steps:\n      - type: regex\n        entities: [ibanx]\n");
        let err = ensure_guardrails_available(&settings_with(policy)).unwrap_err();
        assert_eq!(
            err,
            "guardrail policy 'scan': 'regex': unknown entities ['ibanx'] \
             (built-in: ['credit_card', 'email', 'iban'])"
        );
    }

    fn settings_with(steps: Vec<GuardrailStep>) -> SettingsConfig {
        let empty = crate::config::yaml::parse("{}").expect("mapping");
        let mut settings =
            crate::config::schema::validate_settings(&empty).expect("empty settings");
        settings.guardrail_policy_names = vec!["scan".to_string()];
        settings.guardrail_policies = vec![("scan".to_string(), steps)];
        settings
    }
}
