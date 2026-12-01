//! The dependency-free guardrails:
//! `regex` over built-in entities and operator patterns, and `denylist` over
//! literal terms.
//!
//! Both use `fancy-regex`, not the `regex` crate, for one reason: operator
//! patterns may use lookarounds and backreferences, which are valid config.
//! `config::guardrails` already validates them with the same engine, so a
//! pattern that loads is a pattern that runs.
//!
//! **Offsets are converted from bytes to characters here.** `fancy-regex`
//! reports byte offsets, and `super::redact` works in character offsets. Handing byte
//! offsets to the redactor would misplace every span in a body containing a
//! non-ASCII character — silently, since the text would still redact, just in
//! the wrong place.

use super::Finding;

/// `_ENTITY_PATTERNS`, byte for byte. Deliberately heuristic — no checksum
/// validation — because a false positive costs a placeholder while a false
/// negative is what the presidio guardrail is for.
pub const ENTITY_PATTERNS: &[(&str, &str)] = &[
    (
        "iban",
        r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
    ),
    ("credit_card", r"\b(?:\d{4}[ -]?){3}\d{2,4}\b"),
    (
        "email",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    ),
];

pub fn entity_pattern(name: &str) -> Option<&'static str> {
    ENTITY_PATTERNS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
}

/// A compiled `(category, pattern)` pair.
struct Compiled {
    category: String,
    regex: fancy_regex::Regex,
}

/// The `regex` guardrail: built-in entities plus operator-supplied patterns.
pub struct RegexGuardrail {
    patterns: Vec<Compiled>,
}

impl RegexGuardrail {
    /// `entities` names built-ins; `patterns` are `(category, expression)` in
    /// config order. Both are validated at config load, so an unknown entity
    /// or an uncompilable expression cannot reach here — they are skipped
    /// rather than panicking if they somehow do.
    pub fn new(entities: &[String], patterns: &[(String, String)]) -> Self {
        let mut compiled = Vec::new();
        for name in entities {
            if let Some(expr) = entity_pattern(name) {
                if let Ok(regex) = fancy_regex::Regex::new(expr) {
                    compiled.push(Compiled {
                        category: name.clone(),
                        regex,
                    });
                }
            }
        }
        for (category, expr) in patterns {
            if let Ok(regex) = fancy_regex::Regex::new(expr) {
                compiled.push(Compiled {
                    category: category.clone(),
                    regex,
                });
            }
        }
        RegexGuardrail { patterns: compiled }
    }

    /// A pattern that exhausts the backtracking budget on this text is an
    /// error, never a clean pass: a body crafted to blow the budget before
    /// the PII span would otherwise slip through a block/redact policy.
    pub fn inspect(&self, text: &str) -> Result<Vec<Finding>, String> {
        let offsets = CharOffsets::new(text);
        let mut findings = Vec::new();
        for compiled in &self.patterns {
            for m in compiled.regex.find_iter(text) {
                let m = m.map_err(|err| format!("pattern '{}': {err}", compiled.category))?;
                findings.push(Finding::new(
                    compiled.category.clone(),
                    Some((offsets.chars_at(m.start()), offsets.chars_at(m.end()))),
                ));
            }
        }
        Ok(findings)
    }
}

/// The `denylist` guardrail: literal terms, case-insensitive, every finding
/// under the single category `denylist`.
pub struct DenylistGuardrail {
    regex: Option<fancy_regex::Regex>,
}

impl DenylistGuardrail {
    pub fn new(terms: &[String]) -> Self {
        // `"|".join(re.escape(t) for t in terms)` with `re.IGNORECASE`. An
        // empty term list is rejected at config load; here it simply matches
        // nothing rather than compiling an empty alternation, which would
        // match at every position.
        if terms.is_empty() {
            return DenylistGuardrail { regex: None };
        }
        let alternation = terms
            .iter()
            .map(|t| fancy_regex::escape(t).into_owned())
            .collect::<Vec<_>>()
            .join("|");
        DenylistGuardrail {
            regex: fancy_regex::Regex::new(&format!("(?i){alternation}")).ok(),
        }
    }

    pub fn inspect(&self, text: &str) -> Result<Vec<Finding>, String> {
        let Some(regex) = &self.regex else {
            return Ok(Vec::new());
        };
        let offsets = CharOffsets::new(text);
        regex
            .find_iter(text)
            .map(|m| {
                let m = m.map_err(|err| format!("denylist: {err}"))?;
                Ok(Finding::new(
                    "denylist",
                    Some((offsets.chars_at(m.start()), offsets.chars_at(m.end()))),
                ))
            })
            .collect()
    }
}

/// Byte offset -> character offset for one text, built once per inspection.
///
/// The redactor expects character offsets; every regex engine here reports
/// bytes. ASCII-only text makes the two identical,
/// which is exactly why this is easy to get wrong and never notice.
struct CharOffsets {
    /// Byte offset of each character, plus the end sentinel.
    bounds: Vec<usize>,
}

impl CharOffsets {
    fn new(text: &str) -> Self {
        CharOffsets {
            bounds: text
                .char_indices()
                .map(|(i, _)| i)
                .chain(std::iter::once(text.len()))
                .collect(),
        }
    }

    fn chars_at(&self, byte: usize) -> usize {
        match self.bounds.binary_search(&byte) {
            Ok(chars) => chars,
            // A byte offset inside a character cannot come from a match
            // boundary; clamp rather than panic.
            Err(chars) => chars.saturating_sub(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(findings: &[Finding]) -> Vec<(String, (usize, usize))> {
        findings
            .iter()
            .map(|f| (f.category.clone(), f.span.expect("span")))
            .collect()
    }

    #[test]
    fn builtin_entities_match_reference_cases() {
        let g = RegexGuardrail::new(&["email".to_string()], &[]);
        // Character offsets: what `redact` will slice with.
        assert_eq!(
            spans(&g.inspect("mail a@example.com now").unwrap()),
            vec![("email".to_string(), (5, 18))]
        );
    }

    #[test]
    fn offsets_are_characters_not_bytes() {
        // "é" is two bytes. A byte-offset span would start one past the
        // address and redact the wrong run — and this is the only kind of
        // test that catches it, since ASCII text makes the two identical.
        let g = RegexGuardrail::new(&["email".to_string()], &[]);
        let text = "héllo a@example.com";
        let found = spans(&g.inspect(text).unwrap());
        assert_eq!(found, vec![("email".to_string(), (6, 19))]);
        assert_eq!(
            super::super::redact(text, &g.inspect(text).unwrap()),
            "héllo [REDACTED:email]"
        );
    }

    #[test]
    fn custom_patterns_keep_their_dialect() {
        // A lookahead: rejected by the plain `regex` crate, accepted by
        // fancy-regex. Operator config may contain one.
        let g = RegexGuardrail::new(&[], &[("secret".to_string(), r"foo(?=bar)".to_string())]);
        assert_eq!(
            spans(&g.inspect("foobar foobaz").unwrap()),
            vec![("secret".to_string(), (0, 3))]
        );
    }

    #[test]
    fn denylist_is_literal_and_case_insensitive() {
        let g = DenylistGuardrail::new(&["Secret".to_string(), "c++".to_string()]);
        let found = spans(&g.inspect("a SECRET and c++ here").unwrap());
        // `c++` must be escaped, not read as a repetition of `c`.
        assert_eq!(
            found,
            vec![
                ("denylist".to_string(), (2, 8)),
                ("denylist".to_string(), (13, 16)),
            ]
        );
    }

    #[test]
    fn iban_and_credit_card_entities_are_wired() {
        let g = RegexGuardrail::new(&["iban".to_string(), "credit_card".to_string()], &[]);
        let found = g
            .inspect("DE44 5001 0517 5407 3249 31 and 4111 1111 1111 1111")
            .unwrap();
        let categories: Vec<&str> = found.iter().map(|f| f.category.as_str()).collect();
        assert!(categories.contains(&"iban"), "no iban finding: {found:?}");
        assert!(
            categories.contains(&"credit_card"),
            "no credit_card finding: {found:?}"
        );
    }

    #[test]
    fn a_backtrack_limit_exhaustion_is_an_error_not_a_clean_pass() {
        // Lookaround routes the pattern to the backtracking engine; the
        // nested quantifier makes a non-matching text exponential.
        let g = RegexGuardrail::new(&[], &[("boom".to_string(), "((?!z)a+)+b".to_string())]);
        let text = format!("{}c", "a".repeat(28));
        let err = g.inspect(&text).unwrap_err();
        assert!(err.starts_with("pattern 'boom':"), "{err}");
        assert_eq!(g.inspect("aab").unwrap().len(), 1);
    }
}
