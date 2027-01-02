//! Budget threshold alerts (`alerts/`): one notification the first time a
//! scope's spend crosses a configured fraction of its budget.
//!
//! Two things make this more than a comparison.
//!
//! **Dedup is a database claim, not memory.** Every pod evaluates the same
//! scopes, so "has this already fired" has to be decided somewhere both can
//! see. The `alert_states` unique key `(scope, scope_id, threshold_pct,
//! period)` is that decision: an insert that wins fires, an insert that
//! conflicts does not, and exactly one pod wins. The claim is committed
//! *before* the send, which makes delivery at-most-once — a crash between
//! the two loses a notification rather than sending it twice, and for a
//! budget warning that is the right way round.
//!
//! **A changed limit re-arms.** Raising a budget and crossing the same
//! fraction again is a new fact, so the second statement is a
//! compare-and-swap on `limit_value`: it matches only when the stored limit
//! differs from the current one, which fires once more and records the new
//! limit. Reverting a limit re-arms too, by the same rule.
//!
//! Every window of a scope's `budget` policy is evaluated on its own, the
//! lifetime one included.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::auth::Db;
use crate::dbx::{all_rows, Val};

const MAX_RETRIES: u32 = 3;
const RETRY_BACKOFF: Duration = Duration::from_secs(1);
/// One scope that may have crossed something.
///
/// `id` is the entity's id, except for a team member, where it is
/// `{user_id}/{team_id}` — a member's spend is per (user, team), so both ids
/// are part of the scope's identity and of the dedup key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Scope {
    pub kind: &'static str,
    pub id: String,
}

/// What a channel is handed.
#[derive(Clone, Debug)]
pub struct Payload {
    pub scope: &'static str,
    pub scope_id: String,
    pub name: String,
    pub limit: f64,
    pub spend: f64,
    pub threshold: f64,
    pub period: &'static str,
    /// Where the window this alert is about starts. Part of the dedup key, so
    /// a windowed budget alerts again in its next window instead of once
    /// forever.
    pub window_start: String,
}

impl Payload {
    fn percentage(&self) -> f64 {
        self.spend / self.limit * 100.0
    }

    /// The one-line text, em-dash included — it is the Slack-visible
    /// line, so the wording is part of the contract.
    pub fn text(&self) -> String {
        format!(
            "einfachllm budget alert: {} '{}' ({}) reached {}% of its {} budget — \
             spend {:.2} of {:.2} ({:.1}%).",
            self.scope,
            self.name,
            self.scope_id,
            round_half_even(self.threshold * 100.0),
            self.period,
            self.spend,
            self.limit,
            self.percentage()
        )
    }

    /// The JSON payload. The key order is the JSON body's order, and
    /// `id` (not `scope_id`) plus the 1-decimal `percentage` are the two
    /// easy ones to get wrong.
    pub fn as_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "event": "budget.threshold",
            "text": self.text(),
            "scope": self.scope,
            "id": self.scope_id,
            "name": self.name,
            "limit": self.limit,
            "spend": self.spend,
            "percentage": round1(self.percentage()),
            "threshold": self.threshold,
            "period": self.period,
            // Which window this alert is about: a windowed budget alerts
            // again in its next window, and the consumer needs to tell them
            // apart.
            "window_start": self.window_start,
        })
    }
}

/// Round to one decimal, half to even — Rust's `round()` would round an
/// exact .05 tie away from zero.
fn round1(value: f64) -> f64 {
    let scaled = value * 10.0;
    let rounded = if (scaled.fract().abs() - 0.5).abs() < f64::EPSILON {
        let floor = scaled.floor();
        if (floor as i64) % 2 == 0 {
            floor
        } else {
            floor + 1.0
        }
    } else {
        scaled.round()
    };
    rounded / 10.0
}

/// Round to an integer, half to even (banker's rounding).
fn round_half_even(value: f64) -> i64 {
    let rounded = if (value.fract().abs() - 0.5).abs() < f64::EPSILON {
        let floor = value.floor();
        if (floor as i64) % 2 == 0 {
            floor
        } else {
            floor + 1.0
        }
    } else {
        value.round()
    };
    rounded as i64
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    pub timeout_seconds: f64,
}

/// The email channel: the recipients and the relay they are reached
/// through (the shared `settings.smtp`, or a legacy inline one).
#[derive(Clone, Debug, serde::Deserialize)]
pub struct EmailConfig {
    #[serde(flatten)]
    pub smtp: crate::mail::SmtpConfig,
    pub to: Vec<String>,
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct AlertsConfig {
    pub thresholds: Vec<f64>,
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
    #[serde(default)]
    pub email: Option<EmailConfig>,
    pub sweep_interval_seconds: f64,
    /// Which admin actions go to the same channels ([`crate::admin_alerts`]).
    #[serde(default)]
    pub admin_events: Vec<String>,
}

impl AlertsConfig {
    pub fn has_channel(&self) -> bool {
        self.webhook.is_some() || self.email.is_some()
    }
}

pub struct Alerts {
    db: Arc<Db>,
    cfg: AlertsConfig,
    client: reqwest::Client,
    tx: tokio::sync::mpsc::Sender<Msg>,
    dropped: AtomicU64,
}

enum Msg {
    Flushed(BTreeSet<Scope>),
    Drain(tokio::sync::oneshot::Sender<()>),
}

impl Alerts {
    /// The usage writer's flush hook: which scopes a flushed batch
    /// touched. Non-blocking and cheap — no DB work happens here, exactly
    /// like the gateway's, so a slow evaluation cannot back up a flush. A
    /// full queue drops the notification and counts it
    /// (`einfachllm_sink_dropped_total{sink="alerts"}`); the periodic sweep
    /// re-evaluates every budgeted scope, so a dropped notification is
    /// delayed, not lost.
    pub fn notify_flush(&self, scopes: BTreeSet<Scope>) {
        if scopes.is_empty() {
            return;
        }
        if self.tx.try_send(Msg::Flushed(scopes)).is_err() {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!("alert queue full; dropping notification ({dropped} dropped so far)");
            }
        }
    }

    /// Send one message to every configured channel, each retried
    /// independently, so one broken channel cannot suppress a working one.
    /// Whether any channel took it.
    pub(crate) async fn deliver(
        &self,
        subject: &str,
        body: &str,
        payload: &serde_json::Value,
    ) -> bool {
        let mut delivered = false;
        if let Some(cfg) = &self.cfg.webhook {
            delivered |= with_retries(|| post_webhook(&self.client, cfg, payload)).await;
        }
        if let Some(cfg) = &self.cfg.email {
            delivered |=
                with_retries(|| crate::mail::send(&cfg.smtp, &cfg.to, subject, body)).await;
        }
        delivered
    }

    /// Count one notification that reached nobody.
    pub(crate) fn count_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Evaluate every notification queued so far and wait for it (shutdown):
    /// a threshold the last flush crossed is delivered, not lost.
    pub async fn drain(&self) {
        let (ack, done) = tokio::sync::oneshot::channel();
        if self.tx.send(Msg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// (queued evaluations, evaluations lost) for the sink-health series:
    /// full-queue drops plus claimed alerts no channel delivered — the claim
    /// is persisted before the send, so a later sweep never redelivers one,
    /// and a total delivery failure is a permanent loss, not a delay.
    pub fn sink_stats(&self) -> (i64, u64) {
        let depth = self.tx.max_capacity() - self.tx.capacity();
        (depth as i64, self.dropped.load(Ordering::Relaxed))
    }
}

/// Start the evaluator: a queue fed by usage flushes, plus a periodic sweep
/// that covers scopes no traffic touched.
pub fn start(db: Arc<Db>, cfg: AlertsConfig, client: reqwest::Client) -> Arc<Alerts> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(1024);
    let alerts = Arc::new(Alerts {
        db: db.clone(),
        cfg: cfg.clone(),
        client: client.clone(),
        tx,
        dropped: AtomicU64::new(0),
    });
    let worker = alerts.clone();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let mut scopes = match msg {
                Msg::Flushed(scopes) => scopes,
                Msg::Drain(ack) => {
                    let _ = ack.send(());
                    continue;
                }
            };
            // Drain whatever else is queued into one evaluation, like the
            // gateway's batcher with no size cap.
            let mut drain: Option<tokio::sync::oneshot::Sender<()>> = None;
            while let Ok(more) = rx.try_recv() {
                match more {
                    Msg::Flushed(more) => scopes.extend(more),
                    Msg::Drain(ack) => {
                        drain = Some(ack);
                        break;
                    }
                }
            }
            evaluate(&worker, scopes).await;
            if let Some(ack) = drain {
                let _ = ack.send(());
            }
        }
    });
    if cfg.sweep_interval_seconds > 0.0 {
        let sweeper = alerts.clone();
        tokio::spawn(async move {
            let interval = Duration::from_secs_f64(sweeper.cfg.sweep_interval_seconds);
            loop {
                tokio::time::sleep(interval).await;
                match budgeted_scopes(&sweeper.db).await {
                    Ok(scopes) => evaluate(&sweeper, scopes).await,
                    Err(err) => eprintln!("alert sweep failed: {err}"),
                }
            }
        });
    }
    alerts
}

/// The active `budget` policies, by name: what the alert evaluation resolves
/// a scope's reference against. A scope naming a policy with no active version
/// enforces nothing, so it has no windows and nothing alerts on it.
async fn active_budget_policies(
    db: &Db,
) -> Result<std::collections::HashMap<String, crate::policy::budget::BudgetBody>, sqlx::Error> {
    let mut out = std::collections::HashMap::new();
    for row in all_rows(
        db,
        "SELECT p.name, v.body FROM policies p \
         JOIN policy_versions v ON v.policy_id = p.id AND v.status = 'active' \
         WHERE p.kind = 'budget'",
    )
    .await?
    {
        let name = row.opt_string("name").unwrap_or_default();
        let Ok(body) =
            serde_json::from_str::<crate::policy::budget::BudgetBody>(&row.string_("body"))
        else {
            continue;
        };
        out.insert(name, body);
    }
    Ok(out)
}

/// The member budget default (`policy_defaults` scope `member_budget`): what a
/// team member inherits when the team names no `member_budget_policy`.
async fn member_budget_default(db: &Db) -> Result<Option<String>, sqlx::Error> {
    Ok(all_rows(
        db,
        "SELECT policy FROM policy_defaults WHERE scope = 'member_budget'",
    )
    .await?
    .first()
    .and_then(|row| row.opt_string("policy")))
}

/// Every scope carrying a budget — what the sweep evaluates, so a crossing on
/// a scope with no traffic this cycle still fires.
///
/// A team's own `budget_policy` and its members' budget are separate scopes;
/// a member scope enumerates the memberships, because a member's spend is per
/// (user, team). A member's budget is the team's `member_budget_policy`, or
/// the member default when it names none — the enforcement's ladder; a team
/// that opted out (`unlimited`) has no member scopes.
async fn budgeted_scopes(db: &Db) -> Result<BTreeSet<Scope>, sqlx::Error> {
    let mut scopes = BTreeSet::new();
    for (kind, sql) in [
        (
            "team",
            "SELECT id FROM teams WHERE budget_policy IS NOT NULL ORDER BY id",
        ),
        (
            "org",
            "SELECT id FROM organizations WHERE budget_policy IS NOT NULL ORDER BY id",
        ),
    ] {
        for row in all_rows(db, sql).await? {
            if let Some(id) = row.opt_string("id") {
                scopes.insert(Scope { kind, id });
            }
        }
    }
    let members = if member_budget_default(db).await?.is_some() {
        "SELECT tm.user_id, tm.team_id FROM team_membership tm \
         JOIN teams t ON t.id = tm.team_id \
         WHERE t.member_budget_policy IS NULL OR t.member_budget_policy <> 'unlimited' \
         ORDER BY tm.team_id, tm.user_id"
    } else {
        "SELECT tm.user_id, tm.team_id FROM team_membership tm \
         JOIN teams t ON t.id = tm.team_id \
         WHERE t.member_budget_policy IS NOT NULL AND t.member_budget_policy <> 'unlimited' \
         ORDER BY tm.team_id, tm.user_id"
    };
    for row in all_rows(db, members).await? {
        let (Some(user), Some(team)) = (row.opt_string("user_id"), row.opt_string("team_id"))
        else {
            continue;
        };
        scopes.insert(Scope {
            kind: "member",
            id: format!("{user}/{team}"),
        });
    }
    Ok(scopes)
}

/// A rolling window re-arms once its spend has fallen this far (a share of
/// the amount) below a threshold: without the margin, spend hovering at the
/// threshold as old usage ages out would alert on every sweep.
const ROLLING_REARM_MARGIN: f64 = 0.05;

async fn evaluate(alerts: &Alerts, scopes: BTreeSet<Scope>) {
    // The active `budget` policies and the member default, read once per
    // evaluation: alerting is off the hot path, and one query beats one per
    // scope. The claim re-reads the live amount before it re-arms.
    let policies = match active_budget_policies(&alerts.db).await {
        Ok(policies) => policies,
        Err(err) => {
            eprintln!("alert evaluation could not read budget policies: {err}");
            return;
        }
    };
    let member_default = match member_budget_default(&alerts.db).await {
        Ok(default) => default,
        Err(err) => {
            eprintln!("alert evaluation could not read the member budget default: {err}");
            return;
        }
    };
    let now = chrono::Utc::now();
    for scope in scopes {
        let windows = match load_windows(
            &alerts.db,
            &policies,
            member_default.as_deref(),
            &scope,
            now,
        )
        .await
        {
            Ok(windows) => windows,
            Err(err) => {
                eprintln!(
                    "alert evaluation of {}:{} failed: {err}",
                    scope.kind, scope.id
                );
                continue;
            }
        };
        for window in windows {
            if window.rolling {
                release(&alerts.db, &alerts.cfg.thresholds, &scope, &window).await;
            }
            for payload in crossings(&alerts.cfg.thresholds, &scope, &window) {
                match claim(&alerts.db, &payload).await {
                    Ok(true) => dispatch(alerts, &payload).await,
                    Ok(false) => {}
                    Err(err) => {
                        // A crossing nobody could claim is an alert nobody
                        // sent: counted as a drop, so the sink series shows it.
                        alerts.dropped.fetch_add(1, Ordering::Relaxed);
                        eprintln!("alert claim failed: {err}");
                    }
                }
            }
        }
    }
}

/// Re-arm a rolling window's thresholds its spend has fallen back below
/// (by [`ROLLING_REARM_MARGIN`]): a rolling lookback has no reset instant,
/// so the next crossing is a new fact only once the old one has passed.
async fn release(db: &Db, thresholds: &[f64], scope: &Scope, window: &WindowState) {
    let thresholds: Vec<i64> = thresholds
        .iter()
        .filter(|threshold| window.spend < ((*threshold - ROLLING_REARM_MARGIN) * window.limit))
        .map(|threshold| round_half_even(threshold * 100.0))
        .collect();
    if thresholds.is_empty() {
        return;
    }
    let placeholders = vec!["?"; thresholds.len()].join(", ");
    let result = async {
        let mut tx = crate::dbx::begin(db).await?;
        let mut binds = vec![
            Val::str(scope.kind),
            Val::str(&scope.id),
            Val::str(window.period),
        ];
        binds.extend(thresholds.iter().map(|pct| Val::OptI64(Some(*pct))));
        tx.execute(
            &format!(
                "DELETE FROM alert_states WHERE scope = ? AND scope_id = ? \
                 AND period = ? AND window_start = '' AND threshold_pct IN ({placeholders})"
            ),
            &binds,
        )
        .await?;
        tx.commit().await
    }
    .await;
    if let Err(err) = result {
        eprintln!("alert re-arm of {}:{} failed: {err}", scope.kind, scope.id);
    }
}

/// One resolved money window with its spend: what `crossings` compares.
struct WindowState {
    name: String,
    limit: f64,
    spend: f64,
    period: &'static str,
    /// The dedup key's window: see [`window_key`].
    window_start: String,
    /// A rolling lookback (`day`, `week`, `month`): re-armed by [`release`].
    rolling: bool,
}

/// The window an alert is about, as its dedup key spells it: the month's first
/// instant for a `calendar_month`, which resets on it; empty for `lifetime`
/// (it never resets) and for a rolling lookback, whose start moves with every
/// sweep — keying on that would fire once per sweep.
fn window_key(period: crate::limits::cost::Period, now: chrono::DateTime<chrono::Utc>) -> String {
    use crate::limits::cost::{window_start, Period};
    match period {
        Period::CalendarMonth => {
            crate::textfmt::utc_timestamp(window_start(now, Some(Period::CalendarMonth)))
        }
        Period::Lifetime | Period::Session | Period::Day | Period::Week | Period::Month => {
            String::new()
        }
    }
}

/// A scope's budget reference, its display name and the enforcement scope
/// whose spend its windows read. `None` when the entity is gone or carries no
/// budget (a member of a team that opted out with `unlimited`).
struct ResolvedScope {
    reference: String,
    name: String,
    scope: crate::limits::cost::BudgetScope,
}

async fn resolve_scope(
    db: &Db,
    member_default: Option<&str>,
    scope: &Scope,
) -> Result<Option<ResolvedScope>, sqlx::Error> {
    use crate::limits::cost::BudgetScope;
    let first = |rows: Vec<Box<dyn crate::auth::RowLike>>| rows.into_iter().next();
    let resolved = match scope.kind {
        "team" => first(
            crate::dbx::all_rows_with(
                db,
                "SELECT name, budget_policy FROM teams WHERE id = ?",
                &[Val::str(&scope.id)],
            )
            .await?,
        )
        .and_then(|row| {
            Some(ResolvedScope {
                reference: row.opt_string("budget_policy")?,
                name: row.opt_string("name").unwrap_or_default(),
                scope: BudgetScope::Team(scope.id.clone()),
            })
        }),
        "member" => {
            let Some((user, team)) = scope.id.split_once('/') else {
                return Ok(None);
            };
            let Some(row) = first(
                crate::dbx::all_rows_with(
                    db,
                    "SELECT member_budget_policy FROM teams WHERE id = ?",
                    &[Val::str(team)],
                )
                .await?,
            ) else {
                return Ok(None);
            };
            let reference = row
                .opt_string("member_budget_policy")
                .or_else(|| member_default.map(str::to_owned))
                .filter(|name| name != crate::config::schema::UNLIMITED_POLICY);
            let Some(reference) = reference else {
                return Ok(None);
            };
            let email = first(
                crate::dbx::all_rows_with(
                    db,
                    "SELECT email FROM users WHERE id = ?",
                    &[Val::str(user)],
                )
                .await?,
            )
            .and_then(|row| row.opt_string("email"));
            Some(ResolvedScope {
                reference,
                name: email.unwrap_or_else(|| user.to_owned()),
                scope: BudgetScope::Member {
                    user: user.to_owned(),
                    team: team.to_owned(),
                },
            })
        }
        _ => first(
            crate::dbx::all_rows_with(
                db,
                "SELECT name, budget_policy FROM organizations WHERE id = ?",
                &[Val::str(&scope.id)],
            )
            .await?,
        )
        .and_then(|row| {
            Some(ResolvedScope {
                reference: row.opt_string("budget_policy")?,
                name: row.opt_string("name").unwrap_or_default(),
                scope: BudgetScope::Org(scope.id.clone()),
            })
        }),
    };
    Ok(resolved)
}

/// Every money window a scope enforces, with its spend in that window.
///
/// The windows come from the `budget` policy the scope resolves to (a
/// template, so the numbers are the scope's own). A scope whose policy has no
/// active version enforces nothing, so there is nothing to alert on. The
/// spend is the enforcement's own read ([`crate::limits::cost::scope_spend`]:
/// the running counter for a team's or org's lifetime). A window whose spend
/// cannot be read is skipped — alerting on a guessed zero would be silence
/// dressed up as "fine".
async fn load_windows(
    db: &Db,
    policies: &std::collections::HashMap<String, crate::policy::budget::BudgetBody>,
    member_default: Option<&str>,
    scope: &Scope,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<WindowState>, sqlx::Error> {
    use crate::limits::cost::{self, Period};
    let Some(resolved) = resolve_scope(db, member_default, scope).await? else {
        return Ok(Vec::new());
    };
    let Some(body) = policies.get(&resolved.reference) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for window in &body.windows {
        let Some(period) = Period::parse(&window.period) else {
            continue;
        };
        if period == Period::Session {
            // Per-session caps apply to individual sessions, not aggregate team/org/member alerts.
            continue;
        }
        let spend = match cost::scope_spend(db, &resolved.scope, period, now).await {
            Ok(spend) => spend,
            Err(err) => {
                eprintln!(
                    "alert evaluation of {}:{} ({}) could not read its spend: {err}",
                    scope.kind,
                    scope.id,
                    period_name(period)
                );
                continue;
            }
        };
        out.push(WindowState {
            name: resolved.name.clone(),
            limit: window.amount,
            spend,
            period: period_name(period),
            window_start: window_key(period, now),
            rolling: matches!(period, Period::Day | Period::Week | Period::Month),
        });
    }
    Ok(out)
}

/// The amount one window of a scope carries *now*, re-resolved from the
/// database: the reference (member default included) and the policy's active
/// version. What the claim compares against before it re-arms.
async fn live_amount(db: &Db, payload: &Payload) -> Result<Option<f64>, sqlx::Error> {
    let default = member_budget_default(db).await?;
    let scope = Scope {
        kind: payload.scope,
        id: payload.scope_id.clone(),
    };
    let Some(resolved) = resolve_scope(db, default.as_deref(), &scope).await? else {
        return Ok(None);
    };
    let rows = crate::dbx::all_rows_with(
        db,
        "SELECT v.body FROM policies p \
         JOIN policy_versions v ON v.policy_id = p.id AND v.status = 'active' \
         WHERE p.name = ? AND p.kind = 'budget'",
        &[Val::str(&resolved.reference)],
    )
    .await?;
    Ok(rows
        .first()
        .and_then(|row| {
            serde_json::from_str::<crate::policy::budget::BudgetBody>(&row.string_("body")).ok()
        })
        .and_then(|body| {
            body.windows
                .into_iter()
                .find(|window| window.period == payload.period)
                .map(|window| window.amount)
        }))
}

/// The period's stored spelling, which is also part of the dedup key.
fn period_name(period: crate::limits::cost::Period) -> &'static str {
    use crate::limits::cost::Period;
    match period {
        Period::Lifetime => "lifetime",
        Period::Session => "session",
        Period::Day => "day",
        Period::Week => "week",
        Period::Month => "month",
        Period::CalendarMonth => "calendar_month",
    }
}

/// Every configured threshold this window's spend is at or past.
/// A single flush that jumps several fires one payload per threshold — dedup,
/// not the comparison, is what makes each fire once.
fn crossings(thresholds: &[f64], scope: &Scope, window: &WindowState) -> Vec<Payload> {
    if window.limit <= 0.0 {
        return Vec::new();
    }
    thresholds
        .iter()
        .filter(|threshold| window.spend >= *threshold * window.limit)
        .map(|threshold| Payload {
            scope: scope.kind,
            scope_id: scope.id.clone(),
            name: window.name.clone(),
            limit: window.limit,
            spend: window.spend,
            threshold: *threshold,
            period: window.period,
            window_start: window.window_start.clone(),
        })
        .collect()
}

/// The claim. Returns whether *this* pod should deliver.
///
/// The first claim of a (scope, threshold, window) inserts its dedup row.
/// Already claimed, it re-arms only if the amount itself changed — a raised
/// or lowered budget is a new fact about the same threshold — and only with
/// the amount that is live *now*, re-read from the database at this point: a
/// pod that evaluated before an edit must not re-arm with its stale figure,
/// or two pods on either side of the edit would take turns re-arming with
/// each other's number and fire once per turn.
async fn claim(db: &Db, payload: &Payload) -> Result<bool, sqlx::Error> {
    let pct = round_half_even(payload.threshold * 100.0);
    let now = chrono::Utc::now();
    let ts = match db {
        Db::Sqlite(_) => now.format("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        Db::Postgres(_) => now.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string(),
    };
    let inserted = insert_claim(db, payload, pct, &ts).await?;
    if inserted > 0 {
        return Ok(true);
    }
    let live = live_amount(db, payload).await?;
    if live.is_none_or(|amount| (amount - payload.limit).abs() > f64::EPSILON) {
        return Ok(false);
    }
    Ok(rearm(db, payload, pct, &ts).await? > 0)
}

async fn insert_claim(db: &Db, payload: &Payload, pct: i64, ts: &str) -> Result<u64, sqlx::Error> {
    let sql = "INSERT INTO alert_states \
         (scope, scope_id, threshold_pct, period, window_start, limit_value, \
          spend_at_fire, fired_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING";
    let sqlite = sql.replace("$1,$2,$3,$4,$5,$6,$7,$8", "?1,?2,?3,?4,?5,?6,?7,?8");
    Ok(match db {
        Db::Sqlite(pool) => sqlx::query(crate::dbx::audited(&sqlite))
            .bind(payload.scope)
            .bind(&payload.scope_id)
            .bind(pct)
            .bind(payload.period)
            .bind(&payload.window_start)
            .bind(payload.limit)
            .bind(payload.spend)
            .bind(ts)
            .execute(pool)
            .await?
            .rows_affected(),
        Db::Postgres(pool) => {
            sqlx::query(crate::dbx::audited(&sql.replace("$8", "$8::timestamptz")))
                .bind(payload.scope)
                .bind(&payload.scope_id)
                .bind(pct)
                .bind(payload.period)
                .bind(&payload.window_start)
                .bind(payload.limit)
                .bind(payload.spend)
                .bind(ts)
                .execute(pool)
                .await?
                .rows_affected()
        }
    })
}

async fn rearm(db: &Db, payload: &Payload, pct: i64, ts: &str) -> Result<u64, sqlx::Error> {
    // Re-arm on the *window's* limit, not a column: `payload.limit` was read
    // from the live policy in this evaluation, so comparing the stored value
    // with it is already the "did the limit change" test. A window that
    // re-appears with the same amount therefore fires once, and one whose
    // amount an admin edited fires again.
    let sql = "UPDATE alert_states SET limit_value = $6, spend_at_fire = $7, fired_at = $8 \
         WHERE scope = $1 AND scope_id = $2 AND threshold_pct = $3 AND period = $4 \
         AND window_start = $5 AND limit_value != $6";
    let sqlite = sql
        .replace("$1", "?1")
        .replace("$2", "?2")
        .replace("$3", "?3")
        .replace("$4", "?4")
        .replace("$5", "?5")
        .replace("$6", "?6")
        .replace("$7", "?7")
        .replace("$8", "?8");
    Ok(match db {
        Db::Sqlite(pool) => sqlx::query(crate::dbx::audited(&sqlite))
            .bind(payload.scope)
            .bind(&payload.scope_id)
            .bind(pct)
            .bind(payload.period)
            .bind(&payload.window_start)
            .bind(payload.limit)
            .bind(payload.spend)
            .bind(ts)
            .execute(pool)
            .await?
            .rows_affected(),
        Db::Postgres(pool) => {
            sqlx::query(crate::dbx::audited(&sql.replace("$8", "$8::timestamptz")))
                .bind(payload.scope)
                .bind(&payload.scope_id)
                .bind(pct)
                .bind(payload.period)
                .bind(&payload.window_start)
                .bind(payload.limit)
                .bind(payload.spend)
                .bind(ts)
                .execute(pool)
                .await?
                .rows_affected()
        }
    })
}

async fn dispatch(alerts: &Alerts, payload: &Payload) {
    let delivered = alerts
        .deliver(
            &email_subject(payload),
            &email_body(payload),
            &payload.as_dict(),
        )
        .await;
    if alerts.cfg.has_channel() && !delivered {
        // Claimed and never delivered: the sweep will not redeliver it, so
        // it counts as a lost evaluation like a full-queue drop.
        alerts.count_drop();
        eprintln!(
            "alert for {}:{} at {}% was not delivered by any channel",
            payload.scope,
            payload.scope_id,
            round_half_even(payload.threshold * 100.0)
        );
    }
}

async fn with_retries<F, Fut>(mut attempt: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    for n in 0..MAX_RETRIES {
        match attempt().await {
            Ok(()) => return true,
            Err(err) => {
                if n + 1 < MAX_RETRIES {
                    tokio::time::sleep(RETRY_BACKOFF * (n + 1)).await;
                } else {
                    eprintln!("alert channel failed after {MAX_RETRIES} attempts: {err}");
                }
            }
        }
    }
    false
}

async fn post_webhook(
    client: &reqwest::Client,
    cfg: &WebhookConfig,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let mut request = client
        .post(&cfg.url)
        .timeout(Duration::from_secs_f64(cfg.timeout_seconds))
        .json(payload);
    for (name, value) in &cfg.headers {
        request = request.header(name, value);
    }
    // Without the URL: an incoming-webhook URL is a bearer secret, and the
    // error's default rendering would print it on every failed delivery.
    let response = request
        .send()
        .await
        .map_err(|err| err.without_url().to_string())?;
    if !response.status().is_success() {
        return Err(format!("webhook returned {}", response.status().as_u16()));
    }
    Ok(())
}

/// The one-line summary, a blank line, then
/// every `as_dict()` entry except `text`.
fn email_body(payload: &Payload) -> String {
    let mut lines = vec![payload.text(), String::new()];
    if let serde_json::Value::Object(fields) = payload.as_dict() {
        for (key, value) in &fields {
            if key == "text" {
                continue;
            }
            lines.push(format!("{key}: {}", display_value(value)));
        }
    }
    lines.join("\n")
}

/// A value in an alert's text: a bare string, a float with its fraction
/// (`10.0`, not `10`).
fn display_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => match number.as_f64() {
            Some(float) if number.is_f64() => {
                if float.fract() == 0.0 && float.abs() < 1e16 {
                    format!("{float:.1}")
                } else {
                    format!("{float}")
                }
            }
            _ => number.to_string(),
        },
        other => other.to_string(),
    }
}

/// The subject is one SMTP header line: a CR/LF in a name an admin (or a
/// member's own email address) supplied would start another header, so every
/// control character is dropped rather than folded into the line.
fn email_subject(payload: &Payload) -> String {
    format!(
        "einfachllm budget alert: {} '{}' at {}% of budget",
        payload.scope,
        subject_text(&payload.name),
        round_half_even(payload.threshold * 100.0)
    )
}

/// A value made safe for the subject line. Control characters are removed;
/// a tab is a control character too, but as a header value it merely
/// collapses to whitespace, so it becomes a space and the words stay apart.
fn subject_text(value: &str) -> String {
    value
        .chars()
        .filter_map(|ch| match ch {
            '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The old lifetime period, still a valid window spelling.
    const LIFETIME: &str = "lifetime";

    fn payload(threshold: f64, spend: f64, limit: f64) -> Payload {
        Payload {
            scope: "key",
            scope_id: "key-1".to_owned(),
            name: "prod".to_owned(),
            limit,
            spend,
            threshold,
            period: LIFETIME,
            window_start: "1970-01-01T00:00:00Z".to_owned(),
        }
    }

    /// One resolved window for the crossings tests.
    fn window(limit: f64, spend: f64, period: &'static str) -> WindowState {
        WindowState {
            name: "n".to_owned(),
            limit,
            spend,
            period,
            window_start: "2026-11-01T00:00:00Z".to_owned(),
            rolling: false,
        }
    }

    #[test]
    fn the_alert_text_is_the_gateways_wording() {
        assert_eq!(
            payload(0.8, 8.5, 10.0).text(),
            "einfachllm budget alert: key 'prod' (key-1) reached 80% of its lifetime \
             budget — spend 8.50 of 10.00 (85.0%)."
        );
    }

    #[test]
    fn the_body_keys_are_the_closed_set_in_order() {
        let dict = payload(0.8, 8.5, 10.0).as_dict();
        let keys: Vec<&str> = dict
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec![
                "event",
                "text",
                "scope",
                "id",
                "name",
                "limit",
                "spend",
                "percentage",
                "threshold",
                "period",
                "window_start",
            ],
            "`id`, not `scope_id`; order is the JSON body's order"
        );
        assert_eq!(dict["percentage"], 85.0);
        assert_eq!(dict["event"], "budget.threshold");
    }

    #[test]
    fn a_jump_crosses_every_threshold_below_it() {
        let scope = Scope {
            kind: "key",
            id: "k".to_owned(),
        };
        let state = window(10.0, 12.0, "lifetime");
        let fired: Vec<f64> = crossings(&[0.8, 1.0], &scope, &state)
            .iter()
            .map(|p| p.threshold)
            .collect();
        assert_eq!(fired, vec![0.8, 1.0]);
    }

    #[test]
    fn a_scope_with_no_usable_limit_never_crosses() {
        let scope = Scope {
            kind: "team",
            id: "t".to_owned(),
        };
        // A zero or negative limit is not "always exceeded" — it is not a
        // budget, and firing on it would alert every team that has none.
        assert!(crossings(&[0.8], &scope, &window(0.0, 999.0, "lifetime")).is_empty());
        assert!(crossings(&[0.8], &scope, &window(-1.0, 999.0, "lifetime")).is_empty());
    }

    #[test]
    fn the_email_body_is_the_summary_then_every_field_but_text() {
        let body = email_body(&payload(1.0, 10.0, 10.0));
        let lines: Vec<&str> = body.split('\n').collect();
        assert!(lines[0].starts_with("einfachllm budget alert:"));
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "event: budget.threshold");
        assert!(
            !body.contains("text:"),
            "the summary is not repeated as a field"
        );
        assert_eq!(
            email_subject(&payload(1.0, 10.0, 10.0)),
            "einfachllm budget alert: key 'prod' at 100% of budget"
        );
    }

    /// The subject is one SMTP header line: a name carrying a CR/LF would
    /// start another header, so control characters never reach it.
    #[test]
    fn the_email_subject_cannot_carry_a_header_break() {
        let mut hostile = payload(1.0, 10.0, 10.0);
        hostile.name = "prod\r\nBcc: attacker@example.com".to_owned();
        let subject = email_subject(&hostile);
        assert!(
            !subject.contains('\r') && !subject.contains('\n'),
            "{subject}"
        );
        assert_eq!(
            subject,
            "einfachllm budget alert: key 'prodBcc: attacker@example.com' at 100% of budget"
        );
        // A tab is whitespace in a header value, not a break: the words stay
        // apart instead of running together.
        let mut tabs = payload(1.0, 10.0, 10.0);
        tabs.name = "prod\tteam".to_owned();
        assert!(email_subject(&tabs).contains("'prod team'"));
    }

    /// A ledger with the tables the evaluation reads: tenancy, the policy
    /// records with their active versions, the defaults, usage and the dedup
    /// rows.
    async fn ledger(statements: &[&str]) -> Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE teams (id TEXT PRIMARY KEY, name TEXT, budget_policy TEXT, \
             member_budget_policy TEXT, spend REAL NOT NULL DEFAULT 0)",
            "CREATE TABLE organizations (id TEXT PRIMARY KEY, name TEXT, budget_policy TEXT, \
             spend REAL NOT NULL DEFAULT 0)",
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT)",
            "CREATE TABLE team_membership (team_id TEXT, user_id TEXT)",
            "CREATE TABLE policies (id TEXT PRIMARY KEY, kind TEXT, name TEXT UNIQUE)",
            "CREATE TABLE policy_versions (policy_id TEXT, version INTEGER, status TEXT, body TEXT)",
            "CREATE TABLE policy_defaults (scope TEXT PRIMARY KEY, policy TEXT)",
            "CREATE TABLE usage_logs (user_id TEXT, team_id TEXT, org_id TEXT, model TEXT, \
             provider_id TEXT, cost REAL, ts TEXT, shadow INTEGER)",
            "CREATE TABLE alert_states (id INTEGER PRIMARY KEY AUTOINCREMENT, \
             scope TEXT NOT NULL, scope_id TEXT NOT NULL, threshold_pct INTEGER NOT NULL, \
             period TEXT NOT NULL, window_start TEXT NOT NULL, limit_value REAL NOT NULL, \
             spend_at_fire REAL NOT NULL, fired_at TEXT NOT NULL, \
             UNIQUE (scope, scope_id, threshold_pct, period, window_start))",
        ]
        .iter()
        .chain(statements)
        {
            sqlx::query(sqlx::AssertSqlSafe(*sql)).execute(&pool).await.unwrap();
        }
        Db::Sqlite(pool)
    }

    fn member(id: &str) -> Scope {
        Scope {
            kind: "member",
            id: id.to_owned(),
        }
    }

    /// A member's budget is the team's member policy, else the member
    /// default; `unlimited` opts the team's members out — the enforcement's
    /// ladder. A calendar month is keyed by its month, a rolling window by
    /// nothing (its start moves every sweep).
    #[tokio::test]
    async fn a_member_scope_resolves_the_enforcements_ladder() {
        let db = ledger(&[
            "INSERT INTO teams (id, name, member_budget_policy) VALUES \
             ('t', 'Team', 'monthly'), ('d', 'Defaulted', NULL), ('x', 'Opted out', 'unlimited')",
            "INSERT INTO users VALUES ('u', 'alice@example.com')",
            "INSERT INTO team_membership VALUES ('t', 'u'), ('d', 'u'), ('x', 'u')",
            "INSERT INTO policies VALUES ('p1', 'budget', 'monthly'), ('p2', 'budget', 'daily')",
            r#"INSERT INTO policy_versions VALUES ('p1', 1, 'active', '{"windows":[{"amount":10.0,"period":"calendar_month"}]}'), ('p2', 1, 'active', '{"windows":[{"amount":2.0,"period":"day"}]}')"#,
            "INSERT INTO policy_defaults VALUES ('member_budget', 'daily')",
        ])
        .await;
        let policies = active_budget_policies(&db).await.unwrap();
        let default = member_budget_default(&db).await.unwrap();
        assert_eq!(default.as_deref(), Some("daily"));
        let now = chrono::Utc::now();

        let own = load_windows(&db, &policies, default.as_deref(), &member("u/t"), now)
            .await
            .unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].name, "alice@example.com", "named by the user");
        assert_eq!((own[0].limit, own[0].period), (10.0, "calendar_month"));
        assert!(!own[0].rolling);
        assert_eq!(
            own[0].window_start,
            crate::textfmt::utc_timestamp(crate::limits::cost::window_start(
                now,
                Some(crate::limits::cost::Period::CalendarMonth)
            ))
        );

        let inherited = load_windows(&db, &policies, default.as_deref(), &member("u/d"), now)
            .await
            .unwrap();
        assert_eq!(inherited.len(), 1, "the member default applies");
        assert_eq!((inherited[0].limit, inherited[0].period), (2.0, "day"));
        assert!(inherited[0].rolling);
        assert_eq!(
            inherited[0].window_start, "",
            "a rolling window has no moving key"
        );

        let opted_out = load_windows(&db, &policies, default.as_deref(), &member("u/x"), now)
            .await
            .unwrap();
        assert!(opted_out.is_empty(), "unlimited opts the members out");

        // A team naming no budget of its own has no team windows.
        let team = Scope {
            kind: "team",
            id: "t".to_owned(),
        };
        assert!(load_windows(&db, &policies, default.as_deref(), &team, now)
            .await
            .unwrap()
            .is_empty());

        // The sweep enumerates exactly the budgeted memberships.
        let scopes: Vec<String> = budgeted_scopes(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|s| format!("{}:{}", s.kind, s.id))
            .collect();
        assert_eq!(scopes, ["member:u/d", "member:u/t"]);
    }

    fn team_payload(limit: f64, period: &'static str, window_start: &str) -> Payload {
        Payload {
            scope: "team",
            scope_id: "t".to_owned(),
            name: "t".to_owned(),
            limit,
            spend: limit,
            threshold: 0.8,
            period,
            window_start: window_start.to_owned(),
        }
    }

    /// The dedup ledger: one delivery per (window, threshold); a calendar
    /// month's next month is a new window; an amount an admin changed re-arms
    /// once — and only with the amount live in the database at claim time, so
    /// a pod holding the old figure never re-arms the row.
    #[tokio::test]
    async fn the_claim_dedups_per_window_and_rearms_on_the_live_amount() {
        let db = ledger(&[
            "INSERT INTO teams (id, name, budget_policy) VALUES ('t', 'Team', 'b')",
            "INSERT INTO policies VALUES ('p', 'budget', 'b')",
            r#"INSERT INTO policy_versions VALUES ('p', 1, 'active', '{"windows":[{"amount":10.0,"period":"calendar_month"}]}')"#,
        ])
        .await;
        let month = |limit, start| team_payload(limit, "calendar_month", start);
        assert!(claim(&db, &month(10.0, "2026-11-01")).await.unwrap());
        assert!(!claim(&db, &month(10.0, "2026-11-01")).await.unwrap());
        // The next month is a new window: it fires again at the same amount.
        assert!(claim(&db, &month(10.0, "2026-12-01")).await.unwrap());
        assert!(!claim(&db, &month(10.0, "2026-12-01")).await.unwrap());

        // An admin raises the amount: the live evaluation re-arms once.
        let Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        sqlx::query(
            r#"UPDATE policy_versions SET body = '{"windows":[{"amount":20.0,"period":"calendar_month"}]}'"#,
        )
        .execute(pool)
        .await
        .unwrap();
        assert!(claim(&db, &month(20.0, "2026-12-01")).await.unwrap());
        assert!(!claim(&db, &month(20.0, "2026-12-01")).await.unwrap());
        // A pod that evaluated before the edit (its payload says 10) never
        // re-arms: the database says 20.
        assert!(!claim(&db, &month(10.0, "2026-12-01")).await.unwrap());
        // Nor does it re-arm for a scope that no longer carries the budget.
        sqlx::query("UPDATE teams SET budget_policy = NULL")
            .execute(pool)
            .await
            .unwrap();
        assert!(!claim(&db, &month(30.0, "2026-12-01")).await.unwrap());
    }

    /// A rolling window has no reset instant: its threshold re-arms once the
    /// spend has fallen back below it by the margin, and not while it hovers
    /// just under.
    #[tokio::test]
    async fn a_rolling_window_rearms_when_its_spend_falls_back() {
        let db = ledger(&[
            "INSERT INTO teams (id, name, budget_policy) VALUES ('t', 'Team', 'b')",
            "INSERT INTO policies VALUES ('p', 'budget', 'b')",
            r#"INSERT INTO policy_versions VALUES ('p', 1, 'active', '{"windows":[{"amount":10.0,"period":"day"}]}')"#,
        ])
        .await;
        let scope = Scope {
            kind: "team",
            id: "t".to_owned(),
        };
        let state = |spend| WindowState {
            name: "t".to_owned(),
            limit: 10.0,
            spend,
            period: "day",
            window_start: String::new(),
            rolling: true,
        };
        let day = team_payload(10.0, "day", "");
        assert!(claim(&db, &day).await.unwrap());
        assert!(!claim(&db, &day).await.unwrap(), "fires once while above");
        // Just under the threshold (7.9 of 8.0): still within the margin.
        release(&db, &[0.8], &scope, &state(7.9)).await;
        assert!(!claim(&db, &day).await.unwrap());
        // Well below it (7.0 < 7.5): re-armed, the next crossing fires.
        release(&db, &[0.8], &scope, &state(7.0)).await;
        assert!(claim(&db, &day).await.unwrap());
    }

    #[tokio::test]
    async fn release_batches_multiple_thresholds() {
        let db = ledger(&[
            "INSERT INTO teams (id, name, budget_policy) VALUES ('t', 'Team', 'b')",
            "INSERT INTO policies VALUES ('p', 'budget', 'b')",
            r#"INSERT INTO policy_versions VALUES ('p', 1, 'active', '{"windows":[{"amount":10.0,"period":"day"}]}')"#,
        ])
        .await;
        let scope = Scope {
            kind: "team",
            id: "t".to_owned(),
        };
        let state = WindowState {
            name: "t".to_owned(),
            limit: 10.0,
            spend: 4.0,
            period: "day",
            window_start: String::new(),
            rolling: true,
        };
        let day = team_payload(10.0, "day", "");
        let mut half = day.clone();
        half.threshold = 0.5;
        assert!(claim(&db, &day).await.unwrap());
        assert!(claim(&db, &half).await.unwrap());
        assert!(!claim(&db, &day).await.unwrap());
        assert!(!claim(&db, &half).await.unwrap());
        release(&db, &[0.8, 0.5], &scope, &state).await;
        assert!(claim(&db, &day).await.unwrap());
        assert!(claim(&db, &half).await.unwrap());
    }

    #[test]
    fn percentages_round_half_to_even() {
        // Half to even: 0.125 * 100 = 12.5 → 12, not 13.
        assert_eq!(round_half_even(12.5), 12);
        assert_eq!(round_half_even(13.5), 14);
        assert_eq!(round_half_even(80.0), 80);
        assert_eq!(round1(85.05), 85.0);
        assert_eq!(round1(85.04), 85.0);
        assert_eq!(round1(85.06), 85.1);
    }
}
