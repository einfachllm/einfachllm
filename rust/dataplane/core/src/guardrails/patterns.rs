//! The dependency-free guardrails:
//! `regex` over built-in entities and operator patterns, and `denylist` over
//! literal terms.
//!
//! `RegexGuardrail` uses `fancy-regex`, not the `regex` crate, because
//! operator patterns may use lookarounds and backreferences, which are valid
//! config (`config::guardrails` validates them with the same engine).
//! `DenylistGuardrail` uses a case-folded literal prefix trie so large term
//! lists scan in linear time without regex size-limit fail-open.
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

#[derive(Default)]
struct TrieNode {
    children: std::collections::HashMap<char, usize>,
    terminal: bool,
}

/// The `denylist` guardrail: literal terms, case-insensitive, every finding
/// under the single category `denylist`.
///
/// Uses a case-folded literal prefix trie instead of a regex alternation so
/// large term lists scan in O(text_chars * max_match_depth) without hitting a
/// regex size limit and failing open.
pub struct DenylistGuardrail {
    nodes: Vec<TrieNode>,
}

impl DenylistGuardrail {
    pub fn new(terms: &[String]) -> Self {
        let mut nodes = vec![TrieNode::default()];
        for term in terms.iter().filter(|t| !t.trim().is_empty()) {
            let mut cur = 0;
            let mut inserted = false;
            for ch in term.chars().flat_map(char::to_lowercase) {
                inserted = true;
                let next = if let Some(&idx) = nodes[cur].children.get(&ch) {
                    idx
                } else {
                    let idx = nodes.len();
                    nodes.push(TrieNode::default());
                    nodes[cur].children.insert(ch, idx);
                    idx
                };
                cur = next;
            }
            if inserted {
                nodes[cur].terminal = true;
            }
        }
        DenylistGuardrail { nodes }
    }

    pub fn inspect(&self, text: &str) -> Result<Vec<Finding>, String> {
        if self.nodes[0].children.is_empty() || text.is_empty() {
            return Ok(Vec::new());
        }
        let mut lower = Vec::with_capacity(text.len());
        let mut orig_idx = Vec::with_capacity(text.len());
        for (ci, ch) in text.chars().enumerate() {
            for lc in ch.to_lowercase() {
                lower.push(lc);
                orig_idx.push(ci);
            }
        }
        let mut findings = Vec::new();
        let mut pos = 0;
        while pos < lower.len() {
            let cur_orig = orig_idx[pos];
            // Only start a match on an original-character boundary so a
            // multi-char lowercase expansion (e.g. `'İ'` -> `['i', '\u{0307}']`)
            // cannot be matched mid-character.
            let mut cur = 0;
            let mut best_end: Option<usize> = None;
            let mut i = pos;
            while i < lower.len() {
                let Some(&next) = self.nodes[cur].children.get(&lower[i]) else {
                    break;
                };
                cur = next;
                i += 1;
                if self.nodes[cur].terminal
                    && (i == orig_idx.len() || orig_idx[i] != orig_idx[i - 1])
                {
                    best_end = Some(i);
                }
            }
            if let Some(end) = best_end {
                let start_char = orig_idx[pos];
                let end_char = orig_idx[end - 1] + 1;
                findings.push(Finding::new("denylist", Some((start_char, end_char))));
                pos = end;
            } else {
                while pos < orig_idx.len() && orig_idx[pos] == cur_orig {
                    pos += 1;
                }
            }
        }
        Ok(findings)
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
    fn denylist_ignores_empty_terms_and_never_fails_open_on_large_lists() {
        let g = DenylistGuardrail::new(&["".to_string(), "   ".to_string(), "needle".to_string()]);
        assert_eq!(
            spans(&g.inspect("find NEEDLE here").unwrap()),
            vec![("denylist".to_string(), (5, 11))]
        );
        // Previously a large alternation overflowed fancy_regex's size limit
        // and silently turned into `None` (fail-open).
        let mut big: Vec<String> = (0..10_000)
            .map(|i| format!("term-number-{i:06}-padding-to-exceed-regex-limit"))
            .collect();
        big.push("final-secret-needle".to_string());
        let big_guard = DenylistGuardrail::new(&big);
        assert_eq!(
            spans(&big_guard.inspect("x final-secret-needle y").unwrap()),
            vec![("denylist".to_string(), (2, 21))]
        );
    }

    #[test]
    fn denylist_respects_unicode_lowercase_expansion_boundaries() {
        // `'İ'` (U+0130) lowercases to `['i', '\u{0307}']`. Neither half of
        // the expanded character should match as a standalone term.
        let half = DenylistGuardrail::new(&["i".to_string(), "\u{0307}".to_string()]);
        assert_eq!(spans(&half.inspect("İ").unwrap()), vec![]);
        let full = DenylistGuardrail::new(&["İ".to_string()]);
        assert_eq!(
            spans(&full.inspect("aİb").unwrap()),
            vec![("denylist".to_string(), (1, 2))]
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
