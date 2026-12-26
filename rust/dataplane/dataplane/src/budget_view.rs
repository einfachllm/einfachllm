//! The read side of limits and budgets: how a policy reference resolves, each
//! budget window with its spend, share and reset instant, and the binding
//! scope per dimension — what the effective-limits views, the team members
//! list and the Budgets overview render.
//!
//! Every spend figure is read with the same scope predicate and window
//! enforcement uses ([`cost::window_spend`], [`cost::member_spend_by_user`]),
//! so a view and the check agree by construction. A read that fails renders
//! `spend: null` instead of a zero: an overview that claims a budget is
//! untouched while the database is unreachable would lie.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use einfachllm_core::auth::Db;
use einfachllm_core::config::DpConfig;
use einfachllm_core::limits::cost::{self, BudgetScope, Period};
use einfachllm_core::limits::scoped::{LimitPolicy, UNLIMITED_POLICY};
use einfachllm_core::policy::budget::BudgetBody;
use einfachllm_core::textfmt::utc_timestamp;

/// A `budget` reference resolved against the snapshot.
pub(crate) struct ResolvedBudget<'a> {
    /// `attached` / `default` / `unlimited` / `inactive` / `dangling` / `none`.
    pub source: &'static str,
    pub name: Option<&'a str>,
    /// The active windows; `None` when nothing applies.
    pub body: Option<&'a BudgetBody>,
}

/// Resolve a budget reference with provenance: the attached name, else the
/// scope default; `unlimited` opts out; a name with no active version is
/// `inactive`, one the records do not know `dangling` — both enforce nothing.
pub(crate) fn resolve_budget<'a>(
    attached: Option<&'a str>,
    default: Option<&'a str>,
    snapshot: &'a DpConfig,
) -> ResolvedBudget<'a> {
    let (source, name) = match attached {
        None => match default {
            Some(name) => ("default", name),
            None => {
                return ResolvedBudget {
                    source: "none",
                    name: None,
                    body: None,
                }
            }
        },
        Some(UNLIMITED_POLICY) => {
            return ResolvedBudget {
                source: "unlimited",
                name: Some(UNLIMITED_POLICY),
                body: None,
            }
        }
        Some(name) => ("attached", name),
    };
    match snapshot.budget_policies.get(name) {
        Some(body) => ResolvedBudget {
            source,
            name: Some(name),
            body: Some(body),
        },
        None if snapshot.budget_policy_order.iter().any(|n| n == name) => ResolvedBudget {
            source: "inactive",
            name: Some(name),
            body: None,
        },
        None => ResolvedBudget {
            source: "dangling",
            name: Some(name),
            body: None,
        },
    }
}

/// A resolved rate reference with provenance, the rate counterpart of
/// [`resolve_budget`], rendered: `{source, name, rpm, tpm, successful_rpm}`.
pub(crate) fn resolved_policy(
    attached: Option<&str>,
    default: Option<&str>,
    policies: &std::collections::HashMap<String, LimitPolicy>,
    names: &[String],
) -> Value {
    let (source, name) = match attached {
        None => match default {
            None => {
                return json!({"source": "none", "name": null, "rpm": null, "tpm": null,
                              "successful_rpm": null})
            }
            Some(default) => ("default", default),
        },
        Some(UNLIMITED_POLICY) => {
            return json!({"source": "unlimited", "name": UNLIMITED_POLICY, "rpm": null,
                          "tpm": null, "successful_rpm": null})
        }
        Some(attached) => ("attached", attached),
    };
    match policies.get(name) {
        None if names.iter().any(|n| n == name) => json!({"source": "inactive", "name": name,
                       "rpm": null, "tpm": null, "successful_rpm": null}),
        None => json!({"source": "dangling", "name": name, "rpm": null, "tpm": null,
                       "successful_rpm": null}),
        Some(pol) => json!({
            "source": source,
            "name": name,
            "rpm": pol.rpm,
            "tpm": pol.tpm,
            "successful_rpm": pol.successful_rpm,
        }),
    }
}

/// One window as every view renders it. `spent: None` is a failed read.
///
/// `starts_at` / `resets_at` are set for a `calendar_month` only: a rolling
/// lookback (`day`, `week`, `month` = 30 days) has no reset instant, and
/// `lifetime` never resets.
pub(crate) fn window_json(
    amount: f64,
    period: Period,
    label: &str,
    spent: Option<f64>,
    now: DateTime<Utc>,
) -> Value {
    let calendar = period == Period::CalendarMonth;
    let share = spent.map(|spent| {
        if amount > 0.0 {
            spent / amount
        } else {
            // A zero amount refuses every request: it is spent already.
            1.0
        }
    });
    json!({
        "period": label,
        "amount": amount,
        "spend": spent,
        "spent_share": share,
        "remaining": spent.map(|spent| (amount - spent).max(0.0)),
        "rolling": matches!(period, Period::Day | Period::Week | Period::Month),
        "lifetime": period == Period::Lifetime,
        "starts_at": if calendar {
            json!(utc_timestamp(cost::window_start(now, Some(period))))
        } else {
            Value::Null
        },
        "resets_at": cost::resets_at(now, period).map(utc_timestamp),
    })
}

/// Every window of one scope's budget with its spend, read one window at a
/// time with the enforcement read; `include_spend` false renders the
/// amounts and periods with `spend`, `spent_share` and `remaining` `null`
/// and runs no spend read — used to keep a tenant-scoped reader from seeing
/// org/model/provider totals.
pub(crate) async fn scope_windows_with_spend(
    db: &Db,
    scope: &BudgetScope,
    body: &BudgetBody,
    now: DateTime<Utc>,
    include_spend: bool,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(body.windows.len());
    for window in &body.windows {
        let Some(period) = Period::parse(&window.period) else {
            continue;
        };
        let spent = if !include_spend || period == Period::Session {
            None
        } else {
            match cost::window_spend(db, scope, period, now).await {
                Ok(spent) => Some(spent),
                Err(err) => {
                    eprintln!(
                        "warning: budget view: spend read failed for {} ({:?}): {err}",
                        scope.label(),
                        period
                    );
                    None
                }
            }
        };
        out.push(window_json(
            window.amount,
            period,
            &window.period,
            spent,
            now,
        ));
    }
    out
}

/// Grouped spend for many scopes read by the budget overviews: per period,
/// a successful read's spend by scope id. A failed read is `None` and renders
/// `spend: null` for every window of that period, never 0; an id absent from
/// a successful map spent 0.0. A `session` window is never read.
pub(crate) type GroupedSpend = HashMap<Period, Option<HashMap<String, f64>>>;

/// A scope kind read in bulk for the budget overviews; the label names it in
/// a failed-read warning.
#[derive(Clone, Copy)]
pub(crate) enum GroupedScope<'a> {
    Team,
    Org,
    Member { user: &'a str },
    Model,
    Provider,
}

impl GroupedScope<'_> {
    fn label(self) -> &'static str {
        match self {
            GroupedScope::Team => "team",
            GroupedScope::Org => "org",
            GroupedScope::Member { .. } => "member",
            GroupedScope::Model => "model",
            GroupedScope::Provider => "provider",
        }
    }
}

/// Load one grouped read per period for `ids`, instead of one per scope.
pub(crate) async fn load_grouped_spend(
    db: &Db,
    kind: GroupedScope<'_>,
    ids: &[String],
    periods: &BTreeSet<Period>,
    now: DateTime<Utc>,
) -> GroupedSpend {
    let mut out = GroupedSpend::new();
    for &period in periods {
        let read = match kind {
            GroupedScope::Team => cost::team_spend_by_team(db, ids, period, now).await,
            GroupedScope::Org => cost::org_spend_by_org(db, ids, period, now).await,
            GroupedScope::Member { user } => {
                cost::member_spend_by_team(db, user, ids, period, now).await
            }
            GroupedScope::Model => cost::model_spend_by_model(db, ids, period, now).await,
            GroupedScope::Provider => cost::provider_spend_by_provider(db, ids, period, now).await,
        };
        match read {
            Ok(by_id) => {
                out.insert(period, Some(by_id));
            }
            Err(err) => {
                eprintln!(
                    "warning: budget view: {} spend read failed ({period:?}): {err}",
                    kind.label()
                );
                out.insert(period, None);
            }
        }
    }
    out
}

/// Every member's grouped spend by period, team id then user id, for the
/// budgets overview. `None` for a failed period renders `spend: null` for
/// every member window of that period.
pub(crate) type MemberSpendByTeam = HashMap<Period, Option<HashMap<String, HashMap<String, f64>>>>;

pub(crate) async fn load_members_spend(
    db: &Db,
    team_ids: &[String],
    periods: &BTreeSet<Period>,
    now: DateTime<Utc>,
) -> MemberSpendByTeam {
    let mut out = MemberSpendByTeam::new();
    for &period in periods {
        match cost::members_spend_by_team(db, team_ids, period, now).await {
            Ok(by_team) => {
                out.insert(period, Some(by_team));
            }
            Err(err) => {
                eprintln!("warning: budget view: member spend read failed ({period:?}): {err}");
                out.insert(period, None);
            }
        }
    }
    out
}

/// One scope's spend for a window from a [`GroupedSpend`]: `None` for a
/// `session` window, a failed read, or a period that was not loaded.
fn grouped_spend(spend: &GroupedSpend, period: Period, id: &str) -> Option<f64> {
    if period == Period::Session {
        return None;
    }
    spend
        .get(&period)?
        .as_ref()
        .map(|by_id| by_id.get(id).copied().unwrap_or(0.0))
}

/// One member's spend for a window from a [`MemberSpendByTeam`]: `None` for
/// a `session` window or a failed read; a member absent from a successful
/// group spent 0.0.
pub(crate) fn grouped_member_spend(
    spend: &MemberSpendByTeam,
    period: Period,
    team: &str,
    user: &str,
) -> Option<f64> {
    if period == Period::Session {
        return None;
    }
    spend.get(&period)?.as_ref().map(|by_team| {
        by_team
            .get(team)
            .and_then(|users| users.get(user))
            .copied()
            .unwrap_or(0.0)
    })
}

/// The non-`session` periods a resolved budget enforces: what its grouped
/// spend read loads.
pub(crate) fn collect_periods(resolved: &ResolvedBudget<'_>, periods: &mut BTreeSet<Period>) {
    for window in resolved
        .body
        .map(|body| body.windows.as_slice())
        .unwrap_or_default()
    {
        if let Some(period) = Period::parse(&window.period) {
            if period != Period::Session {
                periods.insert(period);
            }
        }
    }
}

/// The windows of `body` with spend read from a grouped map by `id`: the
/// synchronous counterpart of [`scope_windows_with_spend`] for an overview
/// that read every scope in one query per period.
pub(crate) fn scope_windows_from_grouped(
    body: &BudgetBody,
    id: &str,
    spend: &GroupedSpend,
    now: DateTime<Utc>,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(body.windows.len());
    for window in &body.windows {
        let Some(period) = Period::parse(&window.period) else {
            continue;
        };
        let spent = grouped_spend(spend, period, id);
        out.push(window_json(
            window.amount,
            period,
            &window.period,
            spent,
            now,
        ));
    }
    out
}

/// `{source, name, windows}` for one scope built from grouped spend read by
/// `id`, the shape of [`budget_json_with_spend`].
pub(crate) fn budget_json_from_grouped(
    resolved: &ResolvedBudget<'_>,
    id: &str,
    spend: &GroupedSpend,
    now: DateTime<Utc>,
) -> Value {
    let windows = match resolved.body {
        Some(body) => scope_windows_from_grouped(body, id, spend, now),
        None => Vec::new(),
    };
    json!({"source": resolved.source, "name": resolved.name, "windows": windows})
}

/// `{source, name, windows}` for one scope with spend disclosure control;
/// see [`scope_windows_with_spend`].
pub(crate) async fn budget_json_with_spend(
    db: &Db,
    scope: &BudgetScope,
    resolved: &ResolvedBudget<'_>,
    now: DateTime<Utc>,
    include_spend: bool,
) -> Value {
    let windows = match resolved.body {
        Some(body) => scope_windows_with_spend(db, scope, body, now, include_spend).await,
        None => Vec::new(),
    };
    json!({"source": resolved.source, "name": resolved.name, "windows": windows})
}

/// The binding scope per dimension: for `rpm`, `tpm` and `successful_rpm`
/// the scope with the smallest ceiling, for `budget` the window with the
/// least money left. Every scope must hold (the conjunction), so the
/// smallest is the one a caller meets first. `null` where nothing applies.
pub(crate) fn binding(scopes: &[(&str, &Value)]) -> Value {
    let mut out = serde_json::Map::new();
    for dim in ["rpm", "tpm", "successful_rpm"] {
        let mut best: Option<(&str, i64)> = None;
        for (scope, entry) in scopes {
            if let Some(value) = entry["policy"][dim].as_i64() {
                if best.is_none_or(|(_, b)| value < b) {
                    best = Some((scope, value));
                }
            }
        }
        out.insert(
            dim.to_owned(),
            best.map_or(
                Value::Null,
                |(scope, value)| json!({"scope": scope, "value": value}),
            ),
        );
    }
    let mut tightest: Option<(&str, &Value, f64)> = None;
    for (scope, entry) in scopes {
        for window in entry["budget"]["windows"].as_array().into_iter().flatten() {
            let Some(remaining) = window["remaining"].as_f64() else {
                continue;
            };
            if tightest.is_none_or(|(_, _, r)| remaining < r) {
                tightest = Some((scope, window, remaining));
            }
        }
    }
    out.insert(
        "budget".to_owned(),
        tightest.map_or(Value::Null, |(scope, window, remaining)| {
            json!({
                "scope": scope,
                "period": window["period"],
                "amount": window["amount"],
                "remaining": remaining,
            })
        }),
    );
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 18, 10, 0, 0).unwrap()
    }

    #[test]
    fn a_window_renders_its_share_remaining_and_reset() {
        let month = window_json(
            100.0,
            Period::CalendarMonth,
            "calendar_month",
            Some(25.0),
            now(),
        );
        assert_eq!(month["spent_share"], 0.25);
        assert_eq!(month["remaining"], 75.0);
        assert_eq!(month["rolling"], false);
        assert_eq!(month["starts_at"], "2026-11-01T00:00:00Z");
        assert_eq!(month["resets_at"], "2026-12-01T00:00:00Z");

        let day = window_json(5.0, Period::Day, "day", Some(7.0), now());
        assert_eq!(day["rolling"], true);
        assert_eq!(day["remaining"], 0.0, "overspend clamps to zero left");
        assert_eq!(day["resets_at"], Value::Null);

        let life = window_json(0.0, Period::Lifetime, "lifetime", Some(0.0), now());
        assert_eq!(life["lifetime"], true);
        assert_eq!(life["spent_share"], 1.0, "a zero amount is spent already");
    }

    #[test]
    fn a_failed_read_renders_no_figure_rather_than_zero() {
        let window = window_json(100.0, Period::Day, "day", None, now());
        assert_eq!(window["spend"], Value::Null);
        assert_eq!(window["spent_share"], Value::Null);
        assert_eq!(window["remaining"], Value::Null);
    }

    #[test]
    fn the_binding_scope_is_the_tightest_one() {
        let member = json!({
            "policy": {"rpm": 60, "tpm": null, "successful_rpm": null},
            "budget": {"windows": [{"period": "day", "amount": 5.0, "remaining": 4.0}]},
        });
        let team = json!({
            "policy": {"rpm": 600, "tpm": 1000, "successful_rpm": null},
            "budget": {"windows": [
                {"period": "calendar_month", "amount": 500.0, "remaining": 1.5},
                {"period": "lifetime", "amount": 900.0, "remaining": null},
            ]},
        });
        let out = binding(&[("member", &member), ("team", &team)]);
        assert_eq!(out["rpm"], json!({"scope": "member", "value": 60}));
        assert_eq!(out["tpm"], json!({"scope": "team", "value": 1000}));
        assert_eq!(out["successful_rpm"], Value::Null);
        assert_eq!(out["budget"]["scope"], "team");
        assert_eq!(out["budget"]["period"], "calendar_month");
        assert_eq!(out["budget"]["remaining"], 1.5);
    }
}
