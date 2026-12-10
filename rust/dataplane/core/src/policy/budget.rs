//! The `budget` policy kind: one or more money windows.
//!
//! A budget policy is a template, not a shared pot. Each entity that names it
//! gets its own windows — "€100 per month *each*" — exactly as a rate
//! policy's `cost` dimension behaved. That is why one policy can be attached
//! to a team and to a model without either spending the other's allowance.
//!
//! Every window the policy declares must hold. `period` is
//! `lifetime` | `day` | `week` | `month` | `calendar_month`; at most one
//! window per period, because two windows of the same length would be the
//! same measurement stated twice and the tighter one would silently win.
//!
//! `lifetime` is accepted only where a running spend counter or a period-less
//! sum exists — a team, a team member and an org. It is refused on a model or
//! a provider, which have neither: a lifetime window there would be an
//! unbounded `SUM` over the whole usage ledger on every request.

use crate::textfmt::quote;

/// The policy kind tag, on the policy row and in the API.
pub const KIND_BUDGET: &str = "budget";

/// A money window's period, in the order the API and the UI list them.
pub const PERIODS: &[&str] = &[
    "session",
    "lifetime",
    "day",
    "week",
    "month",
    "calendar_month",
];

/// One money window: an amount over a period.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetWindow {
    /// The ceiling in the deployment's currency. Finite and >= 0.
    pub amount: f64,
    /// One of [`PERIODS`].
    pub period: String,
}

/// The versioned half of a `budget` policy.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetBody {
    /// The windows. An empty list is refused.
    #[serde(default)]
    pub windows: Vec<BudgetWindow>,
}

impl BudgetBody {
    /// The one window for `period`, if the policy declares it.
    pub fn window(&self, period: &str) -> Option<&BudgetWindow> {
        self.windows.iter().find(|window| window.period == period)
    }

    /// The lifetime window, if any.
    pub fn lifetime(&self) -> Option<&BudgetWindow> {
        self.window("lifetime")
    }

    /// The per-session window, if any.
    pub fn session(&self) -> Option<&BudgetWindow> {
        self.window("session")
    }

    /// Every declared period, in `PERIODS` order.
    pub fn periods(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .windows
            .iter()
            .map(|window| window.period.as_str())
            .collect();
        out.sort_by_key(|period| {
            PERIODS
                .iter()
                .position(|p| p == period)
                .unwrap_or(usize::MAX)
        });
        out
    }
}

/// The scopes a lifetime window may be declared on. Every other scope reads
/// only windowed `SUM`s over `usage_logs`, where a lifetime window would be
/// the unbounded total.
pub fn lifetime_allowed_on(scope: &str) -> bool {
    matches!(scope, "member" | "team" | "org")
}

/// The scopes a per-session window may be declared on: caller-side policies
/// (`member`, `team`, `org`) bound each `(key_id, session_id)` run. Models and
/// providers have no caller session identity.
pub fn session_allowed_on(scope: &str) -> bool {
    matches!(scope, "member" | "team" | "org")
}

/// Reject a budget body before it can be stored. Returns the first problem in
/// the form the SPA shows verbatim.
pub fn validate_body(body: &BudgetBody) -> Result<(), String> {
    if body.windows.is_empty() {
        return Err(format!(
            "set at least one window: {{amount, period}} with period one of {}",
            PERIODS.join(", ")
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for window in &body.windows {
        if !PERIODS.contains(&window.period.as_str()) {
            return Err(format!(
                "unknown period {}: one of {}",
                quote(&window.period),
                PERIODS.join(", ")
            ));
        }
        if !window.amount.is_finite() || window.amount < 0.0 {
            return Err("a window's amount must be a finite, non-negative number".to_owned());
        }
        if seen.contains(&window.period.as_str()) {
            return Err(format!(
                "duplicate window for period {}: at most one window per period",
                quote(&window.period)
            ));
        }
        seen.push(&window.period);
    }
    Ok(())
}

/// Refuse a lifetime window where the scope cannot measure one.
pub fn validate_for_scope(body: &BudgetBody, scope: &str) -> Result<(), String> {
    validate_body(body)?;
    if body.lifetime().is_some() && !lifetime_allowed_on(scope) {
        return Err(format!(
            "a lifetime window is not allowed on {scope}: it has no spend counter or \
             period-less sum, so the window would be an unbounded total — use day, week, \
             month or calendar_month there"
        ));
    }
    if body.session().is_some() && !session_allowed_on(scope) {
        return Err(format!(
            "a session window is not allowed on {scope}: per-session caps apply only to \
             member, team or org policies"
        ));
    }
    Ok(())
}

/// The canonical hash of a body.
pub fn body_hash(body: &BudgetBody) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(body).expect("a BudgetBody always serializes");
    hex::encode(Sha256::digest(bytes))
}

/// The content-addressed name of a window set: readably long, hash-suffixed
/// when the readable form would exceed the name limit. Two entities naming the
/// same windows share one policy, which shares no allowance (windows are per
/// entity).
pub fn policy_name(body: &BudgetBody) -> String {
    let mut parts: Vec<String> = body
        .windows
        .iter()
        .map(|window| format!("{}-{}", trim_amount(window.amount), window.period))
        .collect();
    parts.sort();
    let stem = format!("budget-{}", parts.join("+"));
    if stem.len() <= 64 {
        return stem;
    }
    format!("budget-{}", &body_hash(body)[..12])
}

/// An amount as it reads in a policy name: no trailing zeros, no exponent.
fn trim_amount(amount: f64) -> String {
    let mut text = format!("{amount}");
    if text.contains('.') {
        text = text.trim_end_matches('0').trim_end_matches('.').to_owned();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(amount: f64, period: &str) -> BudgetWindow {
        BudgetWindow {
            amount,
            period: period.to_owned(),
        }
    }

    #[test]
    fn a_body_needs_windows_with_known_periods() {
        assert!(validate_body(&BudgetBody::default())
            .unwrap_err()
            .contains("at least one window"));
        let bad = BudgetBody {
            windows: vec![window(1.0, "year")],
        };
        assert!(validate_body(&bad).unwrap_err().contains("unknown period"));
        let negative = BudgetBody {
            windows: vec![window(-1.0, "day")],
        };
        assert!(validate_body(&negative)
            .unwrap_err()
            .contains("non-negative"));
        let infinite = BudgetBody {
            windows: vec![window(f64::INFINITY, "day")],
        };
        assert!(validate_body(&infinite).unwrap_err().contains("finite"));
    }

    #[test]
    fn at_most_one_window_per_period() {
        let duplicate = BudgetBody {
            windows: vec![window(1.0, "day"), window(2.0, "day")],
        };
        let err = validate_body(&duplicate).unwrap_err();
        assert!(err.contains("duplicate window"), "{err}");
        assert!(validate_body(&BudgetBody {
            windows: vec![window(1.0, "day"), window(5.0, "calendar_month")],
        })
        .is_ok());
    }

    #[test]
    fn a_lifetime_window_is_refused_where_it_cannot_be_measured() {
        let body = BudgetBody {
            windows: vec![window(100.0, "lifetime")],
        };
        for scope in ["member", "team", "org"] {
            assert!(validate_for_scope(&body, scope).is_ok(), "{scope}");
        }
        for scope in ["key", "model", "provider", "mcp_server", "a2a_agent"] {
            let err = validate_for_scope(&body, scope).unwrap_err();
            assert!(err.contains("lifetime window is not allowed"), "{err}");
            assert!(err.contains(scope), "{err}");
        }
        // A windowed-only body is fine anywhere.
        let windowed = BudgetBody {
            windows: vec![window(10.0, "calendar_month")],
        };
        for scope in ["key", "model", "provider"] {
            assert!(validate_for_scope(&windowed, scope).is_ok(), "{scope}");
        }
    }

    #[test]
    fn the_name_is_readable_and_content_addressed() {
        let body = BudgetBody {
            windows: vec![window(100.0, "calendar_month")],
        };
        assert_eq!(policy_name(&body), "budget-100-calendar_month");
        let two = BudgetBody {
            windows: vec![window(150.0, "lifetime"), window(100.0, "calendar_month")],
        };
        assert_eq!(policy_name(&two), "budget-100-calendar_month+150-lifetime");
        // Body order does not change the name.
        let reversed = BudgetBody {
            windows: vec![window(100.0, "calendar_month"), window(150.0, "lifetime")],
        };
        assert_eq!(policy_name(&two), policy_name(&reversed));
        assert_eq!(
            policy_name(&BudgetBody {
                windows: vec![window(12.5, "day")],
            }),
            "budget-12.5-day"
        );
        // A set too long for a readable name falls back to the hash.
        let many = BudgetBody {
            windows: (0..5)
                .map(|i| window(1000.0 + i as f64, PERIODS[i % PERIODS.len()]))
                .collect(),
        };
        let name = policy_name(&many);
        assert!(name.len() <= 64, "{name} is {} chars", name.len());
        assert!(name.starts_with("budget-"), "{name}");
    }

    #[test]
    fn periods_report_in_fixed_order() {
        let body = BudgetBody {
            windows: vec![
                window(1.0, "month"),
                window(2.0, "lifetime"),
                window(3.0, "day"),
                window(0.5, "session"),
            ],
        };
        assert_eq!(body.periods(), ["session", "lifetime", "day", "month"]);
        assert!(body.lifetime().is_some());
        assert!(body.session().is_some());
        assert!(body.window("week").is_none());
    }

    #[test]
    fn a_session_window_is_allowed_only_on_caller_scopes() {
        let body = BudgetBody {
            windows: vec![window(2.5, "session")],
        };
        for scope in ["member", "team", "org"] {
            assert!(validate_for_scope(&body, scope).is_ok(), "{scope}");
        }
        for scope in ["key", "model", "provider", "mcp_server", "a2a_agent"] {
            let err = validate_for_scope(&body, scope).unwrap_err();
            assert!(err.contains("session window is not allowed"), "{err}");
            assert!(err.contains(scope), "{err}");
        }
    }
}
