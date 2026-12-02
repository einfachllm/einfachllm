//! Money budgets: the windows of `budget` policies, read per scope.
//!
//! A budget policy is a template of windows (`lifetime`, `day`, `week`,
//! `month`, `calendar_month`). Every scope that names one — a team member,
//! a team, an org, a model, a provider — gets its own windows over its own
//! spend. Unlike the per-minute dimensions these are read from the database
//! on every applicable request: the ledger is shared across replicas and a
//! stale read is spend that escapes. They are soft: the request that crosses
//! the line completes and the next one is refused, so the comparison is
//! `spent >= limit`, not `>`.
//!
//! This module reads the spend ([`read_scope`]) and decides ([`over`]); the
//! meter adds what this pod has charged but not flushed and what is still in
//! flight (`metering::Meter::reserve`), so a burst cannot all pass on one
//! pre-request figure. A failed read falls back to the last figure this pod
//! saw for that scope and window ([`SpendCache`]); a window this pod never
//! read is judged on the pod's local spend alone — with a warning counted —
//! so a database outage cannot exempt spend this pod already knows about.

use crate::auth::RowLike;

/// A refused request: which scope's money ceiling it crossed. No retry hint —
/// unlike a rate limit, a cost window does not refill on a schedule the
/// gateway can name.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedCostExceeded {
    /// `"key"` | `"member"` | `"team"` | `"model"` | `"provider"`.
    pub scope: &'static str,
}

/// The window a budget is measured over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Period {
    /// The whole lifetime: the epoch as the window start. Accepted only on the
    /// scopes with a period-less sum (`policy::budget::lifetime_allowed_on`).
    Lifetime,
    Day,
    Week,
    Month,
    CalendarMonth,
}

impl Period {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "lifetime" => Some(Self::Lifetime),
            "day" => Some(Self::Day),
            "week" => Some(Self::Week),
            "month" => Some(Self::Month),
            "calendar_month" => Some(Self::CalendarMonth),
            _ => None,
        }
    }
}

/// `window_start`: where the window this spend is measured over begins.
///
/// `None` is the lifetime window (only reachable through a `member_budget`
/// with no period) and starts at the epoch. `calendar_month` is the only one
/// that resets on a wall-clock instant — the 1st of the *UTC* month, since the
/// gateway converts to UTC before truncating. The rest are **rolling**
/// lookbacks, and `month` is 30 days, not a calendar month.
pub fn window_start(now: jiff::Timestamp, period: Option<Period>) -> jiff::Timestamp {
    match period {
        None | Some(Period::Lifetime) => jiff::Timestamp::UNIX_EPOCH,
        Some(Period::CalendarMonth) => {
            let civil = crate::clock::civil(now);
            crate::clock::utc(civil.year().into(), civil.month() as u32, 1, 0, 0, 0)
                .expect("first of the month")
        }
        Some(Period::Day) => now - jiff::SignedDuration::from_hours(24),
        Some(Period::Week) => now - jiff::SignedDuration::from_hours(24 * 7),
        Some(Period::Month) => now - jiff::SignedDuration::from_hours(24 * 30),
    }
}

/// Timestamps go into the query in the gateway's stored form: SQLite keeps
/// naive UTC strings, Postgres a timestamptz.
fn bound(db: &crate::auth::Db, since: jiff::Timestamp) -> String {
    match db {
        crate::auth::Db::Sqlite(_) => since.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        crate::auth::Db::Postgres(_) => crate::textfmt::rfc3339(since),
    }
}

/// `SELECT coalesce(sum(cost), 0.0) ... WHERE <scope> AND ts >= since AND
/// shadow IS NOT TRUE`. Legacy shadow-mirror rows (written by the removed
/// alias experiment) are excluded everywhere: they never spent a tenant's
/// budget.
async fn sum_cost(
    db: &crate::auth::Db,
    scope_sql: &str,
    binds: &[&str],
    since: jiff::Timestamp,
) -> Result<f64, sqlx::Error> {
    let since = bound(db, since);
    match db {
        crate::auth::Db::Sqlite(pool) => {
            let sql = format!(
                "SELECT coalesce(sum(cost), 0.0) AS spent FROM usage_logs \
                 WHERE {scope_sql} AND ts >= ? AND (shadow IS NULL OR shadow = 0)"
            );
            let mut query = sqlx::query(crate::dbx::audited(&sql));
            for bind in binds {
                query = query.bind(*bind);
            }
            let row = query.bind(&since).fetch_one(pool).await?;
            Ok(row.opt_f64("spent").unwrap_or(0.0))
        }
        crate::auth::Db::Postgres(pool) => {
            let mut sql =
                String::from("SELECT coalesce(sum(cost), 0.0) AS spent FROM usage_logs WHERE ");
            // `?` placeholders are numbered on Postgres; the scope SQL is
            // built with `{n}` markers the caller left for us.
            let mut n = 1;
            let mut rendered = String::new();
            for ch in scope_sql.chars() {
                if ch == '?' {
                    rendered.push_str(&format!("${n}"));
                    n += 1;
                } else {
                    rendered.push(ch);
                }
            }
            sql.push_str(&rendered);
            sql.push_str(&format!(
                " AND ts >= ${n}::timestamptz AND shadow IS NOT TRUE"
            ));
            let mut query = sqlx::query(crate::dbx::audited(&sql));
            for bind in binds {
                query = query.bind(*bind);
            }
            let row = query.bind(&since).fetch_one(pool).await?;
            Ok(row.opt_f64("spent").unwrap_or(0.0))
        }
    }
}

/// One scope a budget window is measured over. The id is part of the
/// identity: two teams naming one policy spend independently.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BudgetScope {
    /// A team member: per (user, team), however many keys they mint.
    Member {
        user: String,
        team: String,
    },
    Team(String),
    Org(String),
    Model(String),
    Provider(String),
}

impl BudgetScope {
    /// The label a denial and its audit event name.
    pub fn label(&self) -> &'static str {
        match self {
            BudgetScope::Member { .. } => "member",
            BudgetScope::Team(_) => "team",
            BudgetScope::Org(_) => "org",
            BudgetScope::Model(_) => "model",
            BudgetScope::Provider(_) => "provider",
        }
    }

    /// The `usage_logs` predicate and its binds: the same one the budgets
    /// view and the alerts sum, so all three agree by construction.
    pub fn predicate(&self) -> (&'static str, Vec<&str>) {
        match self {
            BudgetScope::Member { user, team } => (
                "usage_logs.user_id = ? AND usage_logs.team_id = ?",
                vec![user.as_str(), team.as_str()],
            ),
            BudgetScope::Team(id) => ("usage_logs.team_id = ?", vec![id.as_str()]),
            BudgetScope::Org(id) => ("usage_logs.org_id = ?", vec![id.as_str()]),
            BudgetScope::Model(name) => ("usage_logs.model = ?", vec![name.as_str()]),
            BudgetScope::Provider(id) => ("usage_logs.provider_id = ?", vec![id.as_str()]),
        }
    }

    /// The running spend counter a lifetime window reads instead of an
    /// unbounded `SUM`, where the scope has one. A team's and an org's
    /// `spend` columns are bumped on every flush and never pruned — the
    /// usage-retention sweep would otherwise forget old spend and loosen a
    /// lifetime ceiling over time.
    fn lifetime_counter(&self) -> Option<(&'static str, &str)> {
        match self {
            BudgetScope::Team(id) => Some(("SELECT spend FROM teams WHERE id = ?", id)),
            BudgetScope::Org(id) => Some(("SELECT spend FROM organizations WHERE id = ?", id)),
            _ => None,
        }
    }
}

/// One money window resolved for one scope: the amount and its period.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Window {
    pub limit: f64,
    pub period: Period,
}

/// A window with the spend read for it. `spent: None` means the read failed
/// and this pod has no last known figure: the window is judged on this pod's
/// local spend alone (`BudgetReading::over`), which can refuse on its own.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowReading {
    pub window: Window,
    pub spent: Option<f64>,
}

/// Every window of one scope with its spend.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeReading {
    pub scope: BudgetScope,
    pub windows: Vec<WindowReading>,
}

/// Every budgeted scope of one request. Empty when nothing is budgeted —
/// the fast path, where the meter has nothing to compare.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BudgetReading {
    pub scopes: Vec<ScopeReading>,
}

impl BudgetReading {
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// The first scope whose window is spent: persisted spend plus `local`
    /// (this pod's unflushed and in-flight cost for that scope) at or past the
    /// amount. A failed read (`spent: None`) counts as zero persisted spend,
    /// not as an exemption: the local spend alone can cross the window, so a
    /// database outage cannot hand out spend this pod already knows about.
    /// An empty [`BudgetReading`] admits.
    pub fn over(&self, local: impl Fn(&BudgetScope) -> f64) -> Option<ScopedCostExceeded> {
        for scope in &self.scopes {
            let local = local(&scope.scope);
            for reading in &scope.windows {
                if reading.spent.unwrap_or(0.0) + local >= reading.window.limit {
                    return Some(ScopedCostExceeded {
                        scope: scope.scope.label(),
                    });
                }
            }
        }
        None
    }
}

/// The last successfully read spend per `(scope, period, window anchor)`.
///
/// The plan's D8 fallback: when a window read fails, the pod compares against
/// the last figure it saw for that scope and window instead of failing open.
/// The scope's id is part of the key — one team's figure is never another's.
/// A rolling window (`day`, `week`, `month`) is keyed by its period alone:
/// its start moves every second, and the last figure for the same lookback is
/// the closest honest number. A `calendar_month` is keyed by its month, so a
/// figure from last month never stands in for this one.
#[derive(Debug, Default)]
pub struct SpendCache {
    seen: std::sync::Mutex<std::collections::HashMap<(BudgetScope, Period, i64), f64>>,
    /// Windows whose read failed with no last known figure, so the window is
    /// judged on this pod's local spend alone (admitted or denied by
    /// `BudgetReading::over`): the metric the plan asks for.
    unread_reads: std::sync::atomic::AtomicU64,
}

impl SpendCache {
    fn anchor(period: Period, since: jiff::Timestamp) -> i64 {
        match period {
            Period::Lifetime | Period::CalendarMonth => since.as_second(),
            Period::Day | Period::Week | Period::Month => 0,
        }
    }

    /// Record a successful read.
    pub fn record(&self, scope: &BudgetScope, period: Period, since: jiff::Timestamp, spent: f64) {
        let mut seen = self.seen.lock().expect("spend cache lock");
        seen.insert((scope.clone(), period, Self::anchor(period, since)), spent);
    }

    /// The last figure for this scope and window, or `None` when this pod
    /// never read it.
    pub fn get(&self, scope: &BudgetScope, period: Period, since: jiff::Timestamp) -> Option<f64> {
        let seen = self.seen.lock().expect("spend cache lock");
        seen.get(&(scope.clone(), period, Self::anchor(period, since)))
            .copied()
    }

    /// How many windows were judged unread (no DB figure, no last known
    /// spend) since the start.
    pub fn unread_reads(&self) -> u64 {
        self.unread_reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The spend one scope has accumulated in one window, as enforcement reads
/// it: the running counter for a team's or org's lifetime, the windowed
/// `SUM` over `usage_logs` otherwise.
pub async fn scope_spend(
    db: &crate::auth::Db,
    scope: &BudgetScope,
    period: Period,
    now: jiff::Timestamp,
) -> Result<f64, sqlx::Error> {
    if period == Period::Lifetime {
        if let Some((sql, id)) = scope.lifetime_counter() {
            let rows = crate::dbx::all_rows_with(db, sql, &[crate::dbx::Val::str(id)]).await?;
            return Ok(rows
                .first()
                .and_then(|row| row.opt_f64("spend"))
                .unwrap_or(0.0));
        }
    }
    let (predicate, binds) = scope.predicate();
    sum_cost(db, predicate, &binds, window_start(now, Some(period))).await
}

/// Read every window of one scope, falling back to the last known spend when
/// a read fails (D8).
pub async fn read_scope(
    db: &crate::auth::Db,
    cache: &SpendCache,
    scope: BudgetScope,
    windows: &[Window],
    now: jiff::Timestamp,
) -> ScopeReading {
    let mut out = Vec::with_capacity(windows.len());
    for window in windows {
        let since = window_start(now, Some(window.period));
        let spent = match scope_spend(db, &scope, window.period, now).await {
            Ok(spent) => {
                cache.record(&scope, window.period, since, spent);
                Some(spent)
            }
            Err(err) => match cache.get(&scope, window.period, since) {
                Some(spent) => {
                    eprintln!(
                        "warning: budget window read failed for {} ({:?}), using the last \
                         known spend {spent:.6}: {err}",
                        scope.label(),
                        window.period
                    );
                    Some(spent)
                }
                None => {
                    cache
                        .unread_reads
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    eprintln!(
                        "warning: budget window read failed for {} ({:?}) and this pod has \
                         no last known spend, judging the window on its local spend: {err}",
                        scope.label(),
                        window.period
                    );
                    None
                }
            },
        };
        out.push(WindowReading {
            window: *window,
            spent,
        });
    }
    ScopeReading {
        scope,
        windows: out,
    }
}

/// The spend one scope has accumulated in one window: what the budgets
/// overview renders next to each window's amount. The same read enforcement
/// makes, so the view and the check agree by construction.
pub async fn window_spend(
    db: &crate::auth::Db,
    scope: &BudgetScope,
    period: Period,
    now: jiff::Timestamp,
) -> Result<f64, sqlx::Error> {
    scope_spend(db, scope, period, now).await
}

/// Every member's spend in one team over one window, by user id: the read the
/// team's members list and the budgets overview make instead of one `SUM`
/// per member. The same rows and filters as a member scope's
/// [`scope_spend`] (`usage_logs.user_id = ? AND usage_logs.team_id = ?`,
/// shadow rows excluded), grouped, so the list and the check agree.
pub async fn member_spend_by_user(
    db: &crate::auth::Db,
    team: &str,
    period: Period,
    now: jiff::Timestamp,
) -> Result<std::collections::HashMap<String, f64>, sqlx::Error> {
    let since = bound(db, window_start(now, Some(period)));
    let rows = match db {
        crate::auth::Db::Sqlite(pool) => sqlx::query(
            "SELECT user_id, coalesce(sum(cost), 0.0) AS spent FROM usage_logs \
                 WHERE team_id = ? AND ts >= ? AND (shadow IS NULL OR shadow = 0) \
                 GROUP BY user_id",
        )
        .bind(team)
        .bind(&since)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|row| (row.opt_string("user_id"), row.opt_f64("spent")))
        .collect::<Vec<_>>(),
        crate::auth::Db::Postgres(pool) => sqlx::query(
            "SELECT user_id, coalesce(sum(cost), 0.0) AS spent FROM usage_logs \
             WHERE team_id = $1 AND ts >= $2::timestamptz AND shadow IS NOT TRUE \
             GROUP BY user_id",
        )
        .bind(team)
        .bind(&since)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|row| (row.opt_string("user_id"), row.opt_f64("spent")))
        .collect::<Vec<_>>(),
    };
    Ok(rows
        .into_iter()
        .filter_map(|(user, spent)| Some((user?, spent.unwrap_or(0.0))))
        .collect())
}

/// When a window's spend resets: the first instant of the next UTC month for
/// a `calendar_month`; `None` for a rolling lookback (`day`/`week`/`month`),
/// which has no reset instant, and for `lifetime`, which never resets.
pub fn resets_at(now: jiff::Timestamp, period: Period) -> Option<jiff::Timestamp> {
    match period {
        Period::CalendarMonth => {
            let civil = crate::clock::civil(now);
            let (year, month) = if civil.month() == 12 {
                (i32::from(civil.year()) + 1, 1)
            } else {
                (i32::from(civil.year()), civil.month() as u32 + 1)
            };
            crate::clock::utc(year, month, 1, 0, 0, 0)
        }
        Period::Lifetime | Period::Day | Period::Week | Period::Month => None,
    }
}

/// A budget body's windows in enforcement form. A period that does not parse
/// cannot be stored (the body is validated), so it is skipped rather than
/// guessed.
pub fn windows_of(body: &crate::policy::budget::BudgetBody) -> Vec<Window> {
    body.windows
        .iter()
        .filter_map(|window| {
            Period::parse(&window.period).map(|period| Window {
                limit: window.amount,
                period,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ledger the budget reads can sum, plus the two lifetime counters.
    async fn ledger() -> crate::auth::Db {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE usage_logs (user_id TEXT, team_id TEXT, org_id TEXT, model TEXT, \
             provider_id TEXT, cost REAL NOT NULL, ts TEXT NOT NULL, shadow INTEGER NOT NULL)",
            "CREATE TABLE teams (id TEXT PRIMARY KEY, spend REAL NOT NULL)",
            "CREATE TABLE organizations (id TEXT PRIMARY KEY, spend REAL NOT NULL)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        crate::auth::Db::Sqlite(pool)
    }

    async fn spend(db: &crate::auth::Db, team: &str, model: &str, cost: f64, at: jiff::Timestamp) {
        let crate::auth::Db::Sqlite(pool) = db else {
            unreachable!("sqlite")
        };
        sqlx::query(
            "INSERT INTO usage_logs (user_id, team_id, org_id, model, provider_id, cost, ts, \
             shadow) VALUES ('u', ?, 'o', ?, 'p', ?, ?, 0)",
        )
        .bind(team)
        .bind(model)
        .bind(cost)
        .bind(at.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string())
        .execute(pool)
        .await
        .unwrap();
    }

    async fn exec(db: &crate::auth::Db, sql: &str) {
        let crate::auth::Db::Sqlite(pool) = db else {
            unreachable!("sqlite")
        };
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    }

    fn now() -> jiff::Timestamp {
        crate::clock::utc(2026, 9, 4, 12, 30, 0).unwrap()
    }

    fn model(name: &str) -> BudgetScope {
        BudgetScope::Model(name.to_owned())
    }

    async fn reading(
        db: &crate::auth::Db,
        cache: &SpendCache,
        scope: BudgetScope,
        windows: &[Window],
        at: jiff::Timestamp,
    ) -> BudgetReading {
        BudgetReading {
            scopes: vec![read_scope(db, cache, scope, windows, at).await],
        }
    }

    /// The grouped member read equals the per-member scope read the check
    /// makes, user by user, and skips shadow rows and other teams.
    #[tokio::test]
    async fn member_spend_by_user_matches_the_member_scope() {
        let db = ledger().await;
        let at = now() - jiff::SignedDuration::from_hours(1);
        let ts = at.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string();
        for (user, team, cost, shadow) in [
            ("alice", "t", 2.0, 0),
            ("alice", "t", 1.5, 0),
            ("bob", "t", 4.0, 0),
            ("bob", "t", 9.0, 1),
            ("alice", "other", 7.0, 0),
        ] {
            exec(
                &db,
                &format!(
                    "INSERT INTO usage_logs (user_id, team_id, org_id, model, provider_id, \
                     cost, ts, shadow) VALUES ('{user}', '{team}', 'o', 'm', 'p', {cost}, \
                     '{ts}', {shadow})"
                ),
            )
            .await;
        }
        let grouped = member_spend_by_user(&db, "t", Period::Day, now())
            .await
            .unwrap();
        for user in ["alice", "bob"] {
            let scope = BudgetScope::Member {
                user: user.to_owned(),
                team: "t".to_owned(),
            };
            let one = scope_spend(&db, &scope, Period::Day, now()).await.unwrap();
            assert_eq!(grouped.get(user).copied(), Some(one), "{user}");
        }
        assert_eq!(grouped.get("alice"), Some(&3.5));
        assert_eq!(grouped.get("bob"), Some(&4.0));
    }

    #[test]
    fn only_a_calendar_month_has_a_reset_instant() {
        let at = crate::clock::utc(2026, 12, 15, 8, 0, 0).unwrap();
        assert_eq!(
            resets_at(at, Period::CalendarMonth),
            crate::clock::utc(2027, 1, 1, 0, 0, 0)
        );
        assert_eq!(
            resets_at(now(), Period::CalendarMonth),
            crate::clock::utc(2026, 10, 1, 0, 0, 0)
        );
        for period in [Period::Lifetime, Period::Day, Period::Week, Period::Month] {
            assert_eq!(resets_at(now(), period), None, "{period:?}");
        }
    }

    /// Every window must hold: crossing the tighter of two refuses, while
    /// neither alone would.
    #[tokio::test]
    async fn every_budget_window_must_hold() {
        let db = ledger().await;
        let cache = SpendCache::default();
        let windows = [
            Window {
                limit: 150.0,
                period: Period::Lifetime,
            },
            Window {
                limit: 100.0,
                period: Period::CalendarMonth,
            },
        ];
        spend(
            &db,
            "t",
            "m",
            85.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let read = reading(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(read.over(|_| 0.0), None, "85 is under both");
        spend(
            &db,
            "t",
            "m",
            15.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let read = reading(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(
            read.over(|_| 0.0),
            Some(ScopedCostExceeded { scope: "model" }),
            "100 in the month crosses the monthly window, not the lifetime one"
        );
    }

    /// A windowed window ignores spend outside it; the lifetime one does not.
    #[tokio::test]
    async fn windowed_and_lifetime_windows_see_different_spend() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(
            &db,
            "t",
            "m",
            200.0,
            now() - jiff::SignedDuration::from_hours(24 * 60),
        )
        .await;
        let month = [Window {
            limit: 100.0,
            period: Period::CalendarMonth,
        }];
        let read = reading(&db, &cache, model("m"), &month, now()).await;
        assert_eq!(read.over(|_| 0.0), None, "old spend is outside the month");
        let lifetime = [Window {
            limit: 100.0,
            period: Period::Lifetime,
        }];
        let read = reading(&db, &cache, model("m"), &lifetime, now()).await;
        assert!(read.over(|_| 0.0).is_some(), "lifetime sees it");
    }

    /// The pod's own unflushed and in-flight spend counts: a burst that has
    /// not reached the ledger must not slip under a window.
    #[tokio::test]
    async fn local_spend_counts_against_a_window() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(
            &db,
            "t",
            "m",
            90.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let windows = [Window {
            limit: 100.0,
            period: Period::CalendarMonth,
        }];
        let read = reading(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(read.over(|_| 0.0), None);
        assert!(read.over(|_| 15.0).is_some());
    }

    /// A team's and an org's lifetime window read the running counter, not
    /// the ledger: usage retention prunes `usage_logs`, and a `SUM` over it
    /// would forget old spend and loosen the ceiling.
    #[tokio::test]
    async fn lifetime_reads_the_running_counter_for_team_and_org() {
        let db = ledger().await;
        let cache = SpendCache::default();
        exec(&db, "INSERT INTO teams VALUES ('t', 120.0)").await;
        exec(&db, "INSERT INTO organizations VALUES ('o', 5.0)").await;
        // The ledger kept only 10 of the team's spend; the counter has 120.
        spend(
            &db,
            "t",
            "m",
            10.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let lifetime = [Window {
            limit: 100.0,
            period: Period::Lifetime,
        }];
        let read = reading(&db, &cache, BudgetScope::Team("t".into()), &lifetime, now()).await;
        assert_eq!(read.scopes[0].windows[0].spent, Some(120.0));
        assert!(read.over(|_| 0.0).is_some());
        let read = reading(&db, &cache, BudgetScope::Org("o".into()), &lifetime, now()).await;
        assert_eq!(read.scopes[0].windows[0].spent, Some(5.0));
        // A member's lifetime is the period-less sum: it has no counter.
        let member = BudgetScope::Member {
            user: "u".into(),
            team: "t".into(),
        };
        let read = reading(&db, &cache, member, &lifetime, now()).await;
        assert_eq!(read.scopes[0].windows[0].spent, Some(10.0));
    }

    /// D8: a failed read compares against the last figure this pod saw *for
    /// that scope*, a rolling window included; a scope never read admits.
    #[tokio::test]
    async fn a_failed_read_falls_back_to_the_scopes_own_last_spend() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(
            &db,
            "t",
            "a",
            500.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let month = [Window {
            limit: 100.0,
            period: Period::CalendarMonth,
        }];
        let day = [Window {
            limit: 100.0,
            period: Period::Day,
        }];
        assert!(reading(&db, &cache, model("a"), &month, now())
            .await
            .over(|_| 0.0)
            .is_some());
        assert!(reading(&db, &cache, model("a"), &day, now())
            .await
            .over(|_| 0.0)
            .is_some());
        assert!(reading(&db, &cache, model("b"), &month, now())
            .await
            .over(|_| 0.0)
            .is_none());
        exec(&db, "DROP TABLE usage_logs").await;
        let later = now() + jiff::SignedDuration::from_secs(5);
        // Scope a still refuses on its own figure, the rolling window too.
        assert!(reading(&db, &cache, model("a"), &month, later)
            .await
            .over(|_| 0.0)
            .is_some());
        assert!(reading(&db, &cache, model("a"), &day, later)
            .await
            .over(|_| 0.0)
            .is_some());
        // Scope b is judged on *its* figure (0), never on a's.
        assert!(reading(&db, &cache, model("b"), &month, later)
            .await
            .over(|_| 0.0)
            .is_none());
        // A scope never read has no persisted figure, but its local spend
        // still counts: the unread window is judged on that alone, and the
        // unread admit is counted.
        let unread = reading(&db, &cache, model("c"), &month, later).await;
        assert_eq!(unread.scopes[0].windows[0].spent, None);
        assert!(unread.over(|_| 1000.0).is_some());
        assert_eq!(cache.unread_reads(), 1);
    }

    /// H-10: a failed read must not fail open. With `spent: None` the window
    /// is judged on this pod's local spend alone — at or past the limit
    /// refuses, below admits — and a known figure plus local spend is judged
    /// on the sum.
    #[test]
    fn an_unread_window_is_judged_on_local_spend_alone() {
        let reading = BudgetReading {
            scopes: vec![ScopeReading {
                scope: model("m"),
                windows: vec![WindowReading {
                    window: Window {
                        limit: 100.0,
                        period: Period::CalendarMonth,
                    },
                    spent: None,
                }],
            }],
        };
        assert_eq!(
            reading.over(|_| 100.0),
            Some(ScopedCostExceeded { scope: "model" }),
            "local spend at the limit trips the window even with no DB figure"
        );
        assert!(reading.over(|_| 150.0).is_some());
        assert_eq!(reading.over(|_| 99.99), None, "below the limit admits");
        assert_eq!(reading.over(|_| 0.0), None);
    }

    /// The persisted figure and the local spend are one sum: neither alone
    /// crosses the window, together they do.
    #[test]
    fn persisted_and_local_spend_cross_the_window_together() {
        let reading = |spent: Option<f64>| BudgetReading {
            scopes: vec![ScopeReading {
                scope: model("m"),
                windows: vec![WindowReading {
                    window: Window {
                        limit: 100.0,
                        period: Period::CalendarMonth,
                    },
                    spent,
                }],
            }],
        };
        assert_eq!(reading(Some(90.0)).over(|_| 0.0), None);
        assert_eq!(reading(Some(90.0)).over(|_| 9.0), None);
        assert_eq!(
            reading(Some(90.0)).over(|_| 10.0),
            Some(ScopedCostExceeded { scope: "model" })
        );
    }

    /// Next month's calendar window never borrows last month's figure.
    #[tokio::test]
    async fn a_calendar_month_figure_does_not_carry_into_the_next_month() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(
            &db,
            "t",
            "a",
            500.0,
            now() - jiff::SignedDuration::from_hours(1),
        )
        .await;
        let month = [Window {
            limit: 100.0,
            period: Period::CalendarMonth,
        }];
        assert!(reading(&db, &cache, model("a"), &month, now())
            .await
            .over(|_| 0.0)
            .is_some());
        exec(&db, "DROP TABLE usage_logs").await;
        let next_month = crate::clock::utc(2026, 10, 1, 0, 0, 1).unwrap();
        let read = reading(&db, &cache, model("a"), &month, next_month).await;
        assert_eq!(read.scopes[0].windows[0].spent, None);
    }

    /// Shadow rows never spent a budget, and a provider counts only its own.
    #[tokio::test]
    async fn provider_spend_counts_only_served_rows_for_that_provider() {
        let db = ledger().await;
        let crate::auth::Db::Sqlite(pool) = &db else {
            unreachable!()
        };
        let at = (now() - jiff::SignedDuration::from_hours(1))
            .strftime("%Y-%m-%d %H:%M:%S%.6f")
            .to_string();
        for (provider, cost, shadow) in [("pa", 2.0, 0), ("pa", 7.0, 1), ("pb", 3.0, 0)] {
            sqlx::query(
                "INSERT INTO usage_logs (provider_id, cost, ts, shadow) VALUES (?, ?, ?, ?)",
            )
            .bind(provider)
            .bind(cost)
            .bind(&at)
            .bind(shadow)
            .execute(pool)
            .await
            .unwrap();
        }
        let spent = window_spend(&db, &BudgetScope::Provider("pa".into()), Period::Day, now())
            .await
            .unwrap();
        assert_eq!(spent, 2.0);
    }

    #[test]
    fn lifetime_window_starts_at_the_epoch() {
        let now = crate::clock::utc(2026, 9, 4, 12, 30, 0).unwrap();
        assert_eq!(window_start(now, None).as_second(), 0);
        assert_eq!(window_start(now, Some(Period::Lifetime)).as_second(), 0);
    }

    #[test]
    fn calendar_month_resets_on_the_first_utc() {
        let now = crate::clock::utc(2026, 9, 4, 12, 30, 45).unwrap();
        let start = window_start(now, Some(Period::CalendarMonth));
        assert_eq!(start, crate::clock::utc(2026, 9, 1, 0, 0, 0).unwrap());
    }

    #[test]
    fn rolling_windows_are_plain_lookbacks_and_month_is_thirty_days() {
        let now = crate::clock::utc(2026, 9, 4, 12, 30, 0).unwrap();
        assert_eq!(
            window_start(now, Some(Period::Day)),
            crate::clock::utc(2026, 9, 3, 12, 30, 0).unwrap()
        );
        assert_eq!(
            window_start(now, Some(Period::Week)),
            crate::clock::utc(2026, 8, 28, 12, 30, 0).unwrap()
        );
        // 30 days back from 4 September is 5 August, not 4 August: `month`
        // is a rolling 30 days, never a calendar month.
        assert_eq!(
            window_start(now, Some(Period::Month)),
            crate::clock::utc(2026, 8, 5, 12, 30, 0).unwrap()
        );
    }

    #[test]
    fn periods_parse_like_the_gateways_enum() {
        assert_eq!(Period::parse("day"), Some(Period::Day));
        assert_eq!(Period::parse("lifetime"), Some(Period::Lifetime));
        assert_eq!(Period::parse("calendar_month"), Some(Period::CalendarMonth));
        assert_eq!(Period::parse("fortnight"), None);
    }
}
