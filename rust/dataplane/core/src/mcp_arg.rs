//! Argument rules for MCP `tools/call` — the per-server `arg_rules`.
//!
//! `allowed_mcp_tools` filters tool *names*; for coding agents the danger
//! surface is the *argument* (`rm -rf`, a path outside the workspace, a
//! `curl | sh`). A rule matches a call when
//!
//! * the fnmatch pattern matches the tool's **bare** (not namespaced) name,
//! * the dotted `argument` path resolves inside the call's `arguments`
//!   object to a **string** value, and
//! * the regex matches that string.
//!
//! Every rule is evaluated and **`block` takes precedence over `log`**: if
//! any matching rule blocks, the call is blocked; otherwise the first
//! matching `log` rule (config order) audits it. A `log` rule can never
//! shadow a later `block` one — a caller must not slip past a block by
//! supplying an extra argument an earlier log rule happens to match. The
//! matched *value* is never recorded anywhere: the audit rows carry the
//! namespaced tool name only, per the no-content rule.
//!
//! When the regex engine itself fails at match time (fancy-regex reports a
//! runtime error, e.g. a caller-crafted input that exceeds the backtrack
//! limit), the rule fails **closed**: a `block` rule treats the call as
//! matched and refuses it, a `log` rule matches nothing. A security control
//! must not turn into a silent allow because its matcher gave up.
//!
//! Only `tools/call` is evaluated — `resources/read` and `prompts/get` name
//! a locator, not an argument object, and their server-level ceilings are
//! the existing ones. A call whose `arguments` are missing or not an object
//! matches nothing.

use serde_json::Value;

use crate::fnmatch::fnmatch;

/// What a matched rule does to the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgAction {
    /// Refuse the call before any dispatch, ceiling or billing.
    Block,
    /// Let the call through, audited.
    Log,
}

impl ArgAction {
    pub fn parse(action: &str) -> Option<Self> {
        match action {
            "block" => Some(Self::Block),
            "log" => Some(Self::Log),
            _ => None,
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Log => "log",
        }
    }

    /// The audit action the outcome is recorded under.
    pub fn audit_action(self) -> &'static str {
        match self {
            Self::Block => "mcp.arg.denied",
            Self::Log => "mcp.arg.log",
        }
    }
}

/// One configured rule, config order kept.
#[derive(Debug, Clone, PartialEq)]
pub struct ArgRule {
    /// fnmatch pattern over the bare upstream tool name.
    pub tool: String,
    /// Dotted path into the call's `arguments` object.
    pub argument: String,
    /// Regex the string value must match.
    pub pattern: String,
    pub action: ArgAction,
}

/// The fields `evaluate` reads, so both rule types — the config validator's
/// and the snapshot's — can be evaluated without one depending on the other.
pub trait ArgRuleLike {
    fn rule_tool(&self) -> &str;
    fn rule_argument(&self) -> &str;
    fn rule_pattern(&self) -> &str;
    fn rule_action(&self) -> Option<ArgAction>;
    /// The pattern compiled once, for types that can cache it (the snapshot
    /// type does; `None` makes `evaluate` compile per call, which is fine
    /// for tests).
    fn rule_compiled(&self) -> Option<&Result<fancy_regex::Regex, String>> {
        None
    }
}

/// Load-time compile check for a rule's `pattern` (the config validator calls
/// this; a bad regex is a config error, never a first-request surprise).
pub fn compile_check(pattern: &str) -> Result<(), String> {
    fancy_regex::Regex::new(pattern)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

/// The action of the first rule the call matches, or `None` when no rule
/// matches (the call proceeds like an unregulated one).
pub fn evaluate<R: ArgRuleLike>(
    rules: &[R],
    tool: &str,
    arguments: Option<&Value>,
) -> Option<ArgAction> {
    evaluate_indexed(rules, tool, arguments).map(|(_, action)| action)
}

/// [`evaluate`] with the matched rule's index in config order alongside the
/// action. The admin draft-rule test endpoint answers with it, so the editor
/// can show *which* rule takes a call — enforcement and the test panel run
/// this one loop, block precedence over log, never two matchers that can
/// drift.
pub fn evaluate_indexed<R: ArgRuleLike>(
    rules: &[R],
    tool: &str,
    arguments: Option<&Value>,
) -> Option<(usize, ArgAction)> {
    let arguments = arguments?;
    if !arguments.is_object() {
        return None;
    }
    // Block precedence: a matching block rule takes the call wherever it
    // sits in config order; only when none matches does the first matching
    // log rule (config order) audit it. An earlier log match never shadows
    // a later block — that would let a caller bypass the block by adding
    // an argument the log rule matches.
    let mut first_log = None;
    for (index, rule) in rules.iter().enumerate() {
        if !fnmatch(rule.rule_tool(), tool) {
            continue;
        }
        let Some(Value::String(text)) = lookup(arguments, rule.rule_argument()) else {
            continue;
        };
        // Patterns are compile-checked at load, so a published rule
        // compiles: the snapshot type carries it compiled once. A match
        // engine error (backtrack limit on a caller-crafted input) fails
        // closed: the action of a block rule is taken, a log rule matches
        // nothing — never a silent allow.
        let outcome = match rule.rule_compiled() {
            Some(Ok(re)) => re.is_match(text).map_err(|_| ()),
            Some(Err(_)) => Err(()),
            None => fancy_regex::Regex::new(rule.rule_pattern())
                .map_err(|_| ())
                .and_then(|re| re.is_match(text).map_err(|_| ())),
        };
        match outcome {
            Ok(true) => match rule.rule_action() {
                Some(ArgAction::Block) => return Some((index, ArgAction::Block)),
                // The first log match in config order audits the call, but
                // only when no block rule matches anywhere.
                Some(ArgAction::Log) if first_log.is_none() => {
                    first_log = Some((index, ArgAction::Log))
                }
                Some(ArgAction::Log) | None => {}
            },
            Ok(false) => continue,
            Err(()) => {
                if rule.rule_action() == Some(ArgAction::Block) {
                    return Some((index, ArgAction::Block));
                }
            }
        }
    }
    first_log
}

/// Evaluate preselected argument rules without re-matching `rule_tool()`
/// against a tool name (used when the caller already matched the tool name
/// via its own matcher, preventing literal glob metacharacters in a tool name
/// from bypassing argument checks).
pub fn evaluate_preselected<R: ArgRuleLike>(
    rules: &[R],
    arguments: Option<&Value>,
) -> Option<(usize, ArgAction)> {
    let arguments = arguments?;
    if !arguments.is_object() {
        return None;
    }
    let mut first_log = None;
    for (index, rule) in rules.iter().enumerate() {
        let Some(Value::String(text)) = lookup(arguments, rule.rule_argument()) else {
            continue;
        };
        let outcome = match rule.rule_compiled() {
            Some(Ok(re)) => re.is_match(text).map_err(|_| ()),
            Some(Err(_)) => Err(()),
            None => fancy_regex::Regex::new(rule.rule_pattern())
                .map_err(|_| ())
                .and_then(|re| re.is_match(text).map_err(|_| ())),
        };
        match outcome {
            Ok(true) => match rule.rule_action() {
                Some(ArgAction::Block) => return Some((index, ArgAction::Block)),
                Some(ArgAction::Log) if first_log.is_none() => {
                    first_log = Some((index, ArgAction::Log))
                }
                Some(ArgAction::Log) | None => {}
            },
            Ok(false) => continue,
            Err(()) => {
                if rule.rule_action() == Some(ArgAction::Block) {
                    return Some((index, ArgAction::Block));
                }
            }
        }
    }
    first_log
}

/// Resolve a dotted path (`a.b`) through nested objects. Array indices are
/// not a v1 path segment — an argument that lives in an array cannot be
/// named, and a rule that tries matches nothing.
fn lookup<'a>(arguments: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = arguments;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

impl ArgRuleLike for ArgRule {
    fn rule_tool(&self) -> &str {
        &self.tool
    }
    fn rule_argument(&self) -> &str {
        &self.argument
    }
    fn rule_pattern(&self) -> &str {
        &self.pattern
    }
    fn rule_action(&self) -> Option<ArgAction> {
        Some(self.action)
    }
}

impl ArgRuleLike for crate::config::snapshot::McpArgRule {
    fn rule_tool(&self) -> &str {
        &self.tool
    }
    fn rule_argument(&self) -> &str {
        &self.argument
    }
    fn rule_pattern(&self) -> &str {
        &self.pattern
    }
    fn rule_action(&self) -> Option<ArgAction> {
        ArgAction::parse(&self.action)
    }
    fn rule_compiled(&self) -> Option<&Result<fancy_regex::Regex, String>> {
        Some(self.compiled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(tool: &str, argument: &str, pattern: &str, action: ArgAction) -> ArgRule {
        ArgRule {
            tool: tool.to_owned(),
            argument: argument.to_owned(),
            pattern: pattern.to_owned(),
            action,
        }
    }

    #[test]
    fn a_matching_rule_takes_its_action() {
        let rules = vec![rule("run_*", "command", r"rm\s+-rf", ArgAction::Block)];
        let args = json!({"command": "rm -rf /"});
        assert_eq!(
            evaluate(&rules, "run_shell", Some(&args)),
            Some(ArgAction::Block)
        );
        // A different tool, a different argument, a non-matching value.
        assert_eq!(
            evaluate(&rules, "run_shell", Some(&json!({"command": "ls"}))),
            None
        );
        assert_eq!(evaluate(&rules, "list_dir", Some(&args)), None);
        assert_eq!(evaluate(&rules, "run_shell", Some(&json!({}))), None);
        // The regex is case-sensitive as written; `(?i)` opts into folding.
        assert_eq!(
            evaluate(
                &[rule("t", "q", "FORBIDDEN", ArgAction::Block)],
                "t",
                Some(&json!({"q": "forbidden"}))
            ),
            None
        );
        assert_eq!(
            evaluate(
                &[rule("t", "q", "(?i)forbidden", ArgAction::Block)],
                "t",
                Some(&json!({"q": "forbidden"}))
            ),
            Some(ArgAction::Block)
        );
    }

    /// H-07: a matching block rule takes the call wherever it sits in
    /// config order — an earlier log match must not shadow it, or a caller
    /// could bypass the block by supplying an extra logged argument.
    #[test]
    fn block_takes_precedence_over_log_in_either_order() {
        // Log first, Block second, BOTH match the same call: blocked.
        let rules = vec![
            rule("search", "q", "audit", ArgAction::Log),
            rule("*", "q", ".*", ArgAction::Block),
        ];
        let args = json!({"q": "audit-1"});
        assert_eq!(
            evaluate(&rules, "search", Some(&args)),
            Some(ArgAction::Block)
        );
        // Block first, Log second: still blocked.
        let reversed = vec![
            rule("*", "q", ".*", ArgAction::Block),
            rule("search", "q", "audit", ArgAction::Log),
        ];
        assert_eq!(
            evaluate(&reversed, "search", Some(&args)),
            Some(ArgAction::Block)
        );
        // Log only: logged, not blocked.
        let log_only = vec![rule("search", "q", "audit", ArgAction::Log)];
        assert_eq!(
            evaluate(&log_only, "search", Some(&args)),
            Some(ArgAction::Log)
        );
        // The wildcard tool pattern applies to any tool; `argument` is a
        // concrete path, not a pattern.
        let rules = vec![
            rule("search", "q", "audit", ArgAction::Log),
            rule("*", "x", "audit", ArgAction::Block),
        ];
        assert_eq!(
            evaluate(&rules, "other", Some(&json!({"x": "audit"}))),
            Some(ArgAction::Block)
        );
        assert_eq!(
            evaluate(&rules, "other", Some(&json!({"y": "audit"}))),
            None
        );
    }

    #[test]
    fn the_index_of_the_taking_rule_is_reported() {
        // The draft-rule test endpoint answers with the index, so the
        // editor can highlight the rule that takes the call: the FIRST
        // matching block in config order, else the first matching log.
        // `evaluate` (the enforcement path) must agree with
        // `evaluate_indexed` on every outcome.
        let rules = vec![
            rule("search", "q", "audit", ArgAction::Log),
            rule("*", "x", "audit", ArgAction::Block),
            rule("*", "y", ".*", ArgAction::Block),
        ];
        let args = json!({"q": "audit-1", "x": "audit"});
        // Both the log rule (0) and the block rule (1) match: the block
        // takes the call, with its own index.
        assert_eq!(
            evaluate_indexed(&rules, "search", Some(&args)),
            Some((1, ArgAction::Block))
        );
        // Log only (the block rules' paths do not resolve): first log.
        assert_eq!(
            evaluate_indexed(&rules, "search", Some(&json!({"q": "audit-1"}))),
            Some((0, ArgAction::Log))
        );
        assert_eq!(
            evaluate_indexed(&rules, "other", Some(&args)),
            Some((1, ArgAction::Block))
        );
        assert_eq!(
            evaluate_indexed(&rules, "other", Some(&json!({"y": "z"}))),
            Some((2, ArgAction::Block))
        );
        assert_eq!(evaluate_indexed(&rules, "other", None), None);
        for (tool, arguments) in [
            ("search", Some(&args)),
            ("search", Some(&json!({"q": "audit-1"}))),
            ("other", Some(&args)),
            ("other", Some(&json!({"y": "z"}))),
            ("other", None),
        ] {
            assert_eq!(
                evaluate(&rules, tool, arguments),
                evaluate_indexed(&rules, tool, arguments).map(|(_, action)| action),
                "the two entry points must never disagree ({tool})"
            );
        }
    }

    #[test]
    fn only_string_values_match() {
        let rules = vec![rule("t", "n", "1", ArgAction::Block)];
        assert_eq!(evaluate(&rules, "t", Some(&json!({"n": 1}))), None);
        assert_eq!(
            evaluate(&rules, "t", Some(&json!({"n": "1"}))),
            Some(ArgAction::Block)
        );
    }

    #[test]
    fn missing_or_non_object_arguments_match_nothing() {
        let rules = vec![rule("*", "*", ".*", ArgAction::Block)];
        assert_eq!(evaluate(&rules, "t", None), None);
        assert_eq!(evaluate(&rules, "t", Some(&json!("text"))), None);
    }

    #[test]
    fn dotted_paths_descend_and_dead_ends_do_not_panic() {
        let rules = vec![rule("t", "a.b.c", "hit", ArgAction::Block)];
        assert_eq!(
            evaluate(&rules, "t", Some(&json!({"a": {"b": {"c": "hit"}}}))),
            Some(ArgAction::Block)
        );
        assert_eq!(evaluate(&rules, "t", Some(&json!({"a": {"b": {}}}))), None);
        // Array indices are not a v1 path segment.
        assert_eq!(
            evaluate(
                &[rule("t", "list.0", "x", ArgAction::Block)],
                "t",
                Some(&json!({"list": ["x"]}))
            ),
            None
        );
    }

    #[test]
    fn compile_check_rejects_bad_regexes() {
        assert!(compile_check(r"rm\s+-rf").is_ok());
        assert!(compile_check("(").is_err());
    }

    /// A rule whose engine fails at match time: fancy-regex reports a
    /// runtime `Err` (e.g. a backtrack limit) for patterns the default
    /// engine cannot linearize. A rule type can carry such a failure in
    /// `rule_compiled`, which is exactly what this test drives.
    struct BrokenRule(ArgAction);

    impl ArgRuleLike for BrokenRule {
        fn rule_tool(&self) -> &str {
            "t"
        }
        fn rule_argument(&self) -> &str {
            "q"
        }
        fn rule_pattern(&self) -> &str {
            "(a+)+b"
        }
        fn rule_action(&self) -> Option<ArgAction> {
            Some(self.0)
        }
        fn rule_compiled(&self) -> Option<&Result<fancy_regex::Regex, String>> {
            // A compile error cannot occur in a published rule (validated at
            // load), but a match-time error and a failed compile are both
            // engine failures: both must fail closed.
            static BROKEN: std::sync::OnceLock<Result<fancy_regex::Regex, String>> =
                std::sync::OnceLock::new();
            Some(BROKEN.get_or_init(|| Err("backtrack limit exceeded".to_owned())))
        }
    }

    #[test]
    fn an_engine_error_fails_a_block_rule_closed() {
        // An engine error on a caller-controlled input must never become a
        // silent allow: a block rule treats it as matched and refuses, a
        // log rule matches nothing.
        let args = json!({"q": "a".repeat(100_000)});
        assert_eq!(
            evaluate(&[BrokenRule(ArgAction::Block)], "t", Some(&args)),
            Some(ArgAction::Block)
        );
        assert_eq!(
            evaluate(&[BrokenRule(ArgAction::Log)], "t", Some(&args)),
            None
        );
    }

    #[test]
    fn an_engine_error_reports_the_failing_rules_index() {
        // The fail-closed block is attributed to the rule that failed, not
        // to the earlier one whose engine error matched nothing (log).
        let rules = vec![BrokenRule(ArgAction::Log), BrokenRule(ArgAction::Block)];
        let args = json!({"q": "a".repeat(100_000)});
        assert_eq!(
            evaluate_indexed(&rules, "t", Some(&args)),
            Some((1, ArgAction::Block))
        );
    }
}
