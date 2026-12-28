//! What an audit row's action says about how the event ended.
//!
//! `audit_logs` stores no status: the row is part of the tamper-evidence hash
//! chain as it stands. The action name is what is left to read it from, and
//! most names say it (`model.denied`, `auth.invalid_key`, `guardrail.error`).
//! A name shared by both ends does not: an `mcp.call` row looks the same
//! whether the tool answered or not, so its outcome is unknown, never "fine".
//!
//! One list of patterns answers both questions asked of it: the outcome of a
//! row already read ([`outcome_of`]) and the `WHERE` fragment that finds such
//! rows ([`AuditOutcome::sql`]), so a row is never labelled one way and
//! filtered another.

/// How an event ended, as far as its action name tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Turned away: a credential, a permission, a policy, a limit or a budget.
    Refused,
    /// Broke: an unreachable service, a misconfiguration, a lost record.
    Failed,
}

enum Pattern {
    Is(&'static str),
    Starts(&'static str),
    Ends(&'static str),
    Contains(&'static str),
}

use Pattern::{Contains, Ends, Is, Starts};

const FAILED: &[Pattern] = &[
    Ends(".error"),
    Is("auth.sso_error"),
    Ends("_issuer_unavailable"),
    // The database could not be asked, so the caller was not judged at all.
    Ends("_backend"),
    Is("guardrail.misconfigured"),
    Is("audit.events_lost"),
];

const REFUSED: &[Pattern] = &[
    // Every `auth.*` name is a refusal except the ones in `SUCCEEDED`, so a
    // new refusal reason is found here without being listed.
    Starts("auth."),
    Ends(".denied"),
    Contains(".denied."),
    Starts("ratelimit."),
    Contains(".ratelimit."),
    Starts("budget."),
    Contains(".budget."),
    Is("a2a.refused"),
    Starts("a2a.chain_"),
    Is("guardrail.block"),
    Is("llm.tool.filtered"),
    Is("pdp.tool.deny"),
    Is("skill.not_approved"),
];

/// Names a `REFUSED` pattern catches although nothing was refused.
const SUCCEEDED: &[Pattern] = &[
    Is("auth.invite_accepted"),
    Is("auth.login"),
    Is("auth.passkey_registered"),
    Is("auth.passkey_removed"),
    Is("auth.password_set"),
    Is("auth.sso_login"),
    Is("auth.sso_logout"),
    Is("auth.totp_disabled"),
    Is("auth.totp_enrolled"),
    Is("budget.threshold"),
];

impl Pattern {
    fn matches(&self, action: &str) -> bool {
        match self {
            Is(text) => action == *text,
            Starts(text) => action.starts_with(text),
            Ends(text) => action.ends_with(text),
            Contains(text) => action.contains(text),
        }
    }

    /// The same test in SQL. The text is one of the constants above, so it is
    /// written as a literal; only LIKE's own `_` needs escaping.
    fn sql(&self) -> String {
        let like = |text: &str| text.replace('_', "\\_");
        match self {
            Is(text) => format!("action = '{text}'"),
            Starts(text) => format!("action LIKE '{}%' ESCAPE '\\'", like(text)),
            Ends(text) => format!("action LIKE '%{}' ESCAPE '\\'", like(text)),
            Contains(text) => format!("action LIKE '%{}%' ESCAPE '\\'", like(text)),
        }
    }
}

fn any(patterns: &[Pattern], action: &str) -> bool {
    patterns.iter().any(|pattern| pattern.matches(action))
}

fn any_sql(patterns: &[Pattern]) -> String {
    let tests: Vec<String> = patterns.iter().map(Pattern::sql).collect();
    format!("({})", tests.join(" OR "))
}

/// The outcome an action name states, or `None` when it states none.
pub fn outcome_of(action: &str) -> Option<AuditOutcome> {
    if any(FAILED, action) {
        Some(AuditOutcome::Failed)
    } else if any(REFUSED, action) && !any(SUCCEEDED, action) {
        Some(AuditOutcome::Refused)
    } else {
        None
    }
}

impl AuditOutcome {
    pub fn parse(value: &str) -> Option<AuditOutcome> {
        match value {
            "refused" => Some(AuditOutcome::Refused),
            "failed" => Some(AuditOutcome::Failed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AuditOutcome::Refused => "refused",
            AuditOutcome::Failed => "failed",
        }
    }

    /// The condition on the `action` column that finds rows with this outcome.
    pub fn sql(self) -> String {
        match self {
            AuditOutcome::Failed => any_sql(FAILED),
            AuditOutcome::Refused => format!(
                "({} AND NOT {} AND NOT {})",
                any_sql(REFUSED),
                any_sql(SUCCEEDED),
                any_sql(FAILED)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: &[(&str, Option<AuditOutcome>)] = &[
        ("auth.invalid_key", Some(AuditOutcome::Refused)),
        ("auth.fail.ip", Some(AuditOutcome::Refused)),
        ("auth.login_throttled", Some(AuditOutcome::Refused)),
        ("auth.workload_expired", Some(AuditOutcome::Refused)),
        ("authz.denied.keys:write", Some(AuditOutcome::Refused)),
        ("model.denied", Some(AuditOutcome::Refused)),
        ("model.denied.team", Some(AuditOutcome::Refused)),
        ("region.denied", Some(AuditOutcome::Refused)),
        ("mcp.denied.allowlist", Some(AuditOutcome::Refused)),
        ("llm.tool.arg.denied", Some(AuditOutcome::Refused)),
        ("ratelimit.rpm.team", Some(AuditOutcome::Refused)),
        ("mcp.ratelimit.policy.server", Some(AuditOutcome::Refused)),
        ("budget.team", Some(AuditOutcome::Refused)),
        ("a2a.budget.key", Some(AuditOutcome::Refused)),
        ("a2a.refused", Some(AuditOutcome::Refused)),
        ("guardrail.block", Some(AuditOutcome::Refused)),
        ("skill.not_approved", Some(AuditOutcome::Refused)),
        ("pdp.tool.deny", Some(AuditOutcome::Refused)),
        ("guardrail.error", Some(AuditOutcome::Failed)),
        ("mcp.oauth.user.error", Some(AuditOutcome::Failed)),
        ("auth.sso_error", Some(AuditOutcome::Failed)),
        (
            "auth.workload_issuer_unavailable",
            Some(AuditOutcome::Failed),
        ),
        ("audit.events_lost", Some(AuditOutcome::Failed)),
        ("auth.chain_backend", Some(AuditOutcome::Failed)),
        ("a2a.chain_backend", Some(AuditOutcome::Failed)),
        ("a2a.chain_loop", Some(AuditOutcome::Refused)),
        ("auth.login", None),
        ("auth.sso_logout", None),
        ("auth.password_set", None),
        ("budget.threshold", None),
        ("guardrail.log", None),
        ("guardrail.redact", None),
        ("key.mint", None),
        ("mcp.call", None),
        // The answer arrived, only from another model than the one asked.
        ("upstream.model_mismatch", None),
        ("mcp.tool.block", None),
        ("oauth.device_deny", None),
    ];

    #[test]
    fn an_action_name_states_its_outcome() {
        for (action, expected) in CASES {
            assert_eq!(outcome_of(action), *expected, "{action}");
        }
    }

    #[tokio::test]
    async fn the_filter_finds_exactly_the_rows_labelled_so() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for outcome in [AuditOutcome::Refused, AuditOutcome::Failed] {
            for (action, expected) in CASES {
                let sql = format!("SELECT {} FROM (SELECT ? AS action)", outcome.sql());
                let found: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                    .bind(*action)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(found, *expected == Some(outcome), "{action} {outcome:?}");
            }
        }
    }
}
