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

use std::collections::HashMap;

use chrono::{DateTime, Datelike, TimeZone, Utc};

use crate::auth::RowLike;

/// A refused request: which scope's money ceiling it crossed. No retry hint —
/// unlike a rate limit, a cost window does not refill on a schedule the
/// gateway can name.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedCostExceeded {
    /// `"key"` | `"member"` | `"team"` | `"org"` | `"model"` | `"provider"` | `"session"`.
    pub scope: &'static str,
    /// The window that was spent; `calendar_month` has a reset instant.
    pub period: Period,
}

/// The window a budget is measured over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Period {
    /// The whole lifetime: the epoch as the window start. Accepted only on the
    /// scopes with a period-less sum (`policy::budget::lifetime_allowed_on`).
    Lifetime,
    /// Per `(key_id, session_id)` run: bounded by the session's own rows.
    Session,
    Day,
    Week,
    Month,
    CalendarMonth,
}

impl Period {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "lifetime" => Some(Self::Lifetime),
            "session" => Some(Self::Session),
            "day" => Some(Self::Day),
            "week" => Some(Self::Week),
            "month" => Some(Self::Month),
            "calendar_month" => Some(Self::CalendarMonth),
            _ => None,
        }
    }

    /// The wire name of the window, as a policy and the header carry it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Lifetime => "lifetime",
            Self::Session => "session",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::CalendarMonth => "calendar_month",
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
pub fn window_start(now: DateTime<Utc>, period: Option<Period>) -> DateTime<Utc> {
    match period {
        None | Some(Period::Lifetime) | Some(Period::Session) => {
            Utc.timestamp_opt(0, 0).single().expect("epoch")
        }
        Some(Period::CalendarMonth) => Utc
            .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
            .single()
            .expect("first of the month"),
        Some(Period::Day) => now - chrono::Duration::days(1),
        Some(Period::Week) => now - chrono::Duration::days(7),
        Some(Period::Month) => now - chrono::Duration::days(30),
    }
}

/// Timestamps go into the query in the gateway's stored form: SQLite keeps
/// naive UTC strings, Postgres a timestamptz.
fn bound(db: &crate::auth::Db, since: DateTime<Utc>) -> String {
    match db {
        crate::auth::Db::Sqlite(_) => since.format("%Y-%m-%d %H:%M:%S%.6f").to_string(),
        crate::auth::Db::Postgres(_) => since.to_rfc3339(),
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
    since: DateTime<Utc>,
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
    /// One caller session: per `(key_id, session_id)` so two keys reusing a
    /// session label never share a budget pot.
    Session {
        key_id: String,
        session_id: String,
    },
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
            BudgetScope::Session { .. } => "session",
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
            BudgetScope::Session { key_id, session_id } => (
                "usage_logs.api_key_id = ? AND usage_logs.session_id = ?",
                vec![key_id.as_str(), session_id.as_str()],
            ),
        }
    }

    /// The running spend counter a lifetime window reads instead of an
    /// unbounded `SUM`, where the scope has one. A team's and an org's
    /// `spend` columns are folded from `spend_deltas` and never pruned — the
    /// usage-retention sweep would otherwise forget old spend and loosen a
    /// lifetime ceiling over time. Summing any not-yet-folded rows in
    /// `spend_deltas` keeps the reading exact between fold ticks.
    fn lifetime_counter(&self) -> Option<(&'static str, &str)> {
        match self {
            BudgetScope::Team(id) => Some((
                "SELECT t.spend + COALESCE((SELECT SUM(delta) FROM spend_deltas \
                 WHERE scope = 'team' AND scope_id = t.id), 0.0) AS spend FROM teams t WHERE t.id = ?",
                id,
            )),
            BudgetScope::Org(id) => Some((
                "SELECT o.spend + COALESCE((SELECT SUM(delta) FROM spend_deltas \
                 WHERE scope = 'org' AND scope_id = o.id), 0.0) AS spend FROM organizations o WHERE o.id = ?",
                id,
            )),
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
    /// `SpendCache::commit_seq` at which this window's spend was observed, so
    /// `Meter::admit` and `Meter::reserve` reconcile each window at its own
    /// exact generation.
    pub commit_seq: u64,
    /// If this observation overlapped a specific active flush, its `flush_id`.
    /// Journal replay never skips it: an overlapping observation may predate
    /// the commit, so its batch is replayed (fail-closed) alongside later
    /// flushes.
    pub ambiguous_flush_id: Option<u64>,
}

/// Every window of one scope with its spend.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeReading {
    pub scope: BudgetScope,
    pub windows: Vec<WindowReading>,
    /// Wall-clock instant this reading was evaluated at, used to check window
    /// cutoffs when reconciling against `SpendCache`.
    pub read_at: DateTime<Utc>,
}

/// One locally committed spend event from a flushed usage batch, carrying its
/// scope, event timestamp and cost so `SpendCache` can apply it only to
/// windows whose SQL cutoff (`since`) includes `ts`.
#[derive(Clone, Debug)]
pub struct CommittedDelta {
    pub scope: BudgetScope,
    pub ts: DateTime<Utc>,
    pub cost: f64,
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
        self.over_with(|_, reading| reading.spent, local)
    }

    /// Same as [`over`], allowing the caller (`Meter`) to supply a reconciled
    /// persisted figure when a flush committed after this reading was taken.
    pub fn over_with(
        &self,
        persisted: impl Fn(&ScopeReading, &WindowReading) -> Option<f64>,
        local: impl Fn(&BudgetScope) -> f64,
    ) -> Option<ScopedCostExceeded> {
        for scope in &self.scopes {
            let local = local(&scope.scope);
            for reading in &scope.windows {
                if persisted(scope, reading).unwrap_or(0.0) + local >= reading.window.limit {
                    return Some(ScopedCostExceeded {
                        scope: scope.scope.label(),
                        period: reading.window.period,
                    });
                }
            }
        }
        None
    }
}

/// Snapshot of [`SpendCache`] lookup outcomes for Prometheus exposition and
/// tests. Every budget window evaluation increments exactly one counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpendCacheStats {
    /// Served fresh from the in-memory TTL cache (0 DB queries).
    pub hits: u64,
    /// Cache miss/expiry that executed a DB query and succeeded.
    pub misses: u64,
    /// Waited on an in-flight singleflight DB query that succeeded (0 extra DB queries).
    pub coalesced: u64,
    /// DB query failed (or in error cooldown) and served the last known cached spend.
    pub stale_fallbacks: u64,
    /// DB query failed with no last known spend (judged on local spend alone).
    pub unread_reads: u64,
}

type CacheKey = (BudgetScope, Period, i64);

/// Maximum cached `(scope, period, anchor)` entries per pod before stale and
/// oldest entries are evicted.
const SPEND_CACHE_MAX_ENTRIES: usize = 50_000;

/// Maximum recent committed batches retained for reconciling in-flight
/// `BudgetReading`s if a flush commits between `read_scope` and `admit`/`reserve`.
const RECENT_COMMITS_MAX: usize = 256;

/// Maximum error-fallback cooldown so a DB outage does not trigger a retry
/// storm on every request while still recovering promptly when Postgres returns.
const ERROR_COOLDOWN_MAX: std::time::Duration = std::time::Duration::from_secs(1);

/// Maximum time an overlapping cold read waits for an active flush to finish
/// before doing its clean post-commit retry.
const ACTIVE_FLUSH_WAIT_MAX: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
struct CacheEntry {
    /// Last successfully fetched spend, plus any locally committed flush deltas
    /// applied since `fetched_at`.
    spent: f64,
    /// The SQL `ts >= since` cutoff of the cached query, so committed events
    /// older than this window's cutoff are not added to `spent`.
    query_since: DateTime<Utc>,
    /// When `spent` was last fetched from the database.
    fetched_at: std::time::Instant,
    /// When a refresh failed while this entry was stale, serve `spent` without
    /// re-querying until `retry_after`.
    retry_after: Option<std::time::Instant>,
    /// The `commit_seq` at which this entry was cleanly fetched or updated.
    commit_seq: u64,
    /// When `true`, this entry must NOT be served as a fresh TTL hit (e.g.
    /// invalidated by `reconcile` or read during an active flush), while still
    /// preserving `spent` as the D8 error fallback and receiving later commits.
    stale: bool,
    /// If this entry was captured while a specific flush was active, its
    /// `flush_id`; that batch is still replayed on top (fail-closed) and the
    /// entry stays stale for a fresh DB read.
    ambiguous_flush_id: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum FlightOutcome {
    Ok(f64, u64, Option<u64>),
    Stale(f64, u64, Option<u64>),
    Unread(u64),
}

struct InFlight {
    tx: tokio::sync::watch::Sender<Option<FlightOutcome>>,
}

impl std::fmt::Debug for InFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlight").finish()
    }
}

#[derive(Debug, Default)]
struct CacheState {
    seen: std::collections::HashMap<CacheKey, CacheEntry>,
    in_flight: std::collections::HashMap<CacheKey, InFlight>,
    /// Monotonic counter incremented on every `apply_committed_deltas` or
    /// `invalidate_scopes`, mirrored into `SpendCache::commit_seq`.
    commit_seq: u64,
    /// Next unique id for `begin_flush`.
    next_flush_id: u64,
    /// Currently active flush ids executing `write_batch` / `after_commit`.
    active_flushes: Vec<u64>,
    /// Bounded journal of recently committed batches `(commit_seq, flush_id, deltas)`
    /// so `reconciled_spent` reconciles every retained reading at its exact
    /// cutoff and commit generation, independent of cache state.
    recent_commits: std::collections::VecDeque<(u64, Option<u64>, Vec<CommittedDelta>)>,
    /// Highest `commit_seq` that has been evicted from `recent_commits`. If a
    /// retained reading's `commit_seq < evicted_through_seq`, reconciliation
    /// fails closed instead of silently omitting evicted deltas.
    evicted_through_seq: u64,
}

/// Marks a usage-batch flush as active against [`SpendCache`] from before
/// `write_batch` until `after_commit` finishes (or the flush fails).
pub struct FlushGuard<'a> {
    cache: &'a SpendCache,
    flush_id: u64,
    start_seq: u64,
    active: bool,
}

impl FlushGuard<'_> {
    /// Unique id of this flush attempt.
    pub fn flush_id(&self) -> u64 {
        self.flush_id
    }

    /// The cache's `commit_seq` when this flush started.
    pub fn start_seq(&self) -> u64 {
        self.start_seq
    }
}

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let wake = if let Ok(mut state) = self.cache.state.lock() {
            state.active_flushes.retain(|id| *id != self.flush_id);
            state.active_flushes.is_empty()
        } else {
            false
        };
        if wake {
            self.cache.flush_done.notify_waiters();
        }
    }
}

/// Removes an in-flight singleflight entry if the leader future is dropped
/// (cancelled or timed out) before publishing its outcome, so waiters wake up
/// immediately and never hang.
struct FlightGuard<'a> {
    cache: &'a SpendCache,
    key: &'a CacheKey,
    tx: &'a tokio::sync::watch::Sender<Option<FlightOutcome>>,
    armed: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.cache.state.lock() {
            if state
                .in_flight
                .get(self.key)
                .is_some_and(|flight| flight.tx.same_channel(self.tx))
            {
                state.in_flight.remove(self.key);
            }
        }
    }
}

/// Short-TTL per-pod spend cache with in-flight coalescing (singleflight) and
/// D8 error fallback, keyed by `(scope, period, window anchor)`.
///
/// The scope's id is part of the key — one team's figure is never another's.
/// A rolling window (`day`, `week`, `month`) is keyed by its period alone:
/// its start moves every second, and the last figure for the same lookback is
/// the closest honest number. A `calendar_month` is keyed by its month, so a
/// figure from last month never stands in for this one.
///
/// When `ttl == Duration::ZERO` (the `Default` for unit tests and when
/// `budget_spend_ttl_seconds: 0`), every lookup queries the database live while
/// still retaining the last known value for D8 error fallback.
#[derive(Debug)]
pub struct SpendCache {
    ttl_nanos: std::sync::atomic::AtomicU64,
    commit_seq: std::sync::atomic::AtomicU64,
    max_entries: usize,
    state: std::sync::Mutex<CacheState>,
    flush_done: tokio::sync::Notify,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
    coalesced: std::sync::atomic::AtomicU64,
    stale_fallbacks: std::sync::atomic::AtomicU64,
    /// Windows whose read failed with no last known figure, so the window is
    /// judged on this pod's local spend alone (admitted or denied by
    /// `BudgetReading::over`).
    unread_reads: std::sync::atomic::AtomicU64,
}

impl Default for SpendCache {
    fn default() -> Self {
        Self::new(std::time::Duration::ZERO)
    }
}

impl SpendCache {
    /// Build a cache with the given TTL (`Duration::ZERO` disables TTL hits).
    pub fn new(ttl: std::time::Duration) -> Self {
        Self::with_capacity(ttl, SPEND_CACHE_MAX_ENTRIES)
    }

    fn with_capacity(ttl: std::time::Duration, max_entries: usize) -> Self {
        Self {
            ttl_nanos: std::sync::atomic::AtomicU64::new(Self::encode_ttl(ttl)),
            commit_seq: std::sync::atomic::AtomicU64::new(0),
            max_entries: max_entries.max(1),
            state: std::sync::Mutex::new(CacheState::default()),
            flush_done: tokio::sync::Notify::new(),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
            coalesced: std::sync::atomic::AtomicU64::new(0),
            stale_fallbacks: std::sync::atomic::AtomicU64::new(0),
            unread_reads: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn encode_ttl(ttl: std::time::Duration) -> u64 {
        u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX)
    }

    /// Current TTL.
    pub fn ttl(&self) -> std::time::Duration {
        std::time::Duration::from_nanos(self.ttl_nanos.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Update the TTL live on config reload without losing D8 fallback figures.
    pub fn set_ttl(&self, ttl: std::time::Duration) {
        self.ttl_nanos
            .store(Self::encode_ttl(ttl), std::sync::atomic::Ordering::Relaxed);
    }

    /// Current committed-flush generation (lock-free atomic load).
    pub fn commit_seq(&self) -> u64 {
        self.commit_seq.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Mark a usage-batch flush as active so concurrent DB refreshes know a
    /// commit is in flight and will not cache an ambiguous snapshot or be
    /// double-counted by `apply_committed_deltas`.
    pub fn begin_flush(&self) -> FlushGuard<'_> {
        let mut state = self.state.lock().expect("spend cache lock");
        state.next_flush_id += 1;
        let flush_id = state.next_flush_id;
        state.active_flushes.push(flush_id);
        FlushGuard {
            cache: self,
            flush_id,
            start_seq: state.commit_seq,
            active: true,
        }
    }

    fn anchor(period: Period, since: DateTime<Utc>) -> i64 {
        match period {
            Period::Lifetime | Period::Session | Period::CalendarMonth => since.timestamp(),
            Period::Day | Period::Week | Period::Month => 0,
        }
    }

    fn insert_entry(
        seen: &mut std::collections::HashMap<CacheKey, CacheEntry>,
        max_entries: usize,
        ttl: std::time::Duration,
        key: CacheKey,
        entry: CacheEntry,
    ) {
        if !seen.contains_key(&key) && seen.len() >= max_entries {
            let now_inst = entry.fetched_at;
            let stale_cutoff = ttl
                .saturating_mul(4)
                .max(std::time::Duration::from_secs(300));
            seen.retain(|_, existing| {
                now_inst.saturating_duration_since(existing.fetched_at) < stale_cutoff
            });
            if seen.len() >= max_entries {
                let drop_count = (max_entries / 10).max(1);
                let mut by_age: Vec<(CacheKey, std::time::Instant)> = seen
                    .iter()
                    .map(|(k, v)| (k.clone(), v.fetched_at))
                    .collect();
                by_age.sort_by_key(|(_, fetched_at)| *fetched_at);
                for (old_key, _) in by_age.into_iter().take(drop_count) {
                    seen.remove(&old_key);
                }
            }
        }
        seen.insert(key, entry);
    }

    fn push_recent_commit(
        state: &mut CacheState,
        seq: u64,
        flush_id: Option<u64>,
        deltas: &[CommittedDelta],
    ) {
        let valid: Vec<CommittedDelta> = deltas
            .iter()
            .filter(|d| d.cost > 0.0 && d.cost.is_finite())
            .cloned()
            .collect();
        if valid.is_empty() {
            return;
        }
        if state.recent_commits.len() >= RECENT_COMMITS_MAX {
            if let Some((evicted_seq, _, _)) = state.recent_commits.pop_front() {
                state.evicted_through_seq = state.evicted_through_seq.max(evicted_seq);
            }
        }
        state.recent_commits.push_back((seq, flush_id, valid));
    }

    fn event_in_window(period: Period, since: DateTime<Utc>, event_ts: DateTime<Utc>) -> bool {
        if event_ts < since {
            return false;
        }
        if period == Period::CalendarMonth {
            let event_month = window_start(event_ts, Some(Period::CalendarMonth)).timestamp();
            return event_month == since.timestamp();
        }
        true
    }

    /// Record a successful read.
    pub fn record(&self, scope: &BudgetScope, period: Period, since: DateTime<Utc>, spent: f64) {
        let mut state = self.state.lock().expect("spend cache lock");
        let ttl = self.ttl();
        let seq = state.commit_seq;
        Self::insert_entry(
            &mut state.seen,
            self.max_entries,
            ttl,
            (scope.clone(), period, Self::anchor(period, since)),
            CacheEntry {
                spent,
                query_since: since,
                fetched_at: std::time::Instant::now(),
                retry_after: None,
                commit_seq: seq,
                stale: false,
                ambiguous_flush_id: None,
            },
        );
    }

    /// The last figure for this scope and window, or `None` when this pod
    /// never read it.
    pub fn get(&self, scope: &BudgetScope, period: Period, since: DateTime<Utc>) -> Option<f64> {
        let state = self.state.lock().expect("spend cache lock");
        state
            .seen
            .get(&(scope.clone(), period, Self::anchor(period, since)))
            .map(|entry| entry.spent)
    }

    /// Reconcile a retained window reading against every flush that committed
    /// after `window.commit_seq` whose timestamp falls inside the window at
    /// `scope_reading.read_at`. Fast path is a single atomic load when no
    /// flush intervened.
    ///
    /// Always replays from the commit journal so the result depends strictly
    /// on the reading's own cutoff and generation (never on cache eviction or
    /// rolling-window drift). If the journal has evicted batches newer than
    /// `window.commit_seq`, fails closed so committed spend is never omitted.
    pub fn reconciled_spent(
        &self,
        scope_reading: &ScopeReading,
        window: &WindowReading,
    ) -> Option<f64> {
        if self.commit_seq() <= window.commit_seq {
            return window.spent;
        }
        let since = window_start(scope_reading.read_at, Some(window.window.period));
        let state = self.state.lock().expect("spend cache lock");
        if state.evicted_through_seq > window.commit_seq {
            return Some(window.window.limit);
        }
        let mut added = 0.0;
        for (seq, _flush_id, batch) in &state.recent_commits {
            if *seq <= window.commit_seq {
                continue;
            }
            for delta in batch {
                if delta.scope == scope_reading.scope
                    && Self::event_in_window(window.window.period, since, delta.ts)
                {
                    added += delta.cost;
                }
            }
        }
        if added > 0.0 {
            Some(window.spent.unwrap_or(0.0) + added)
        } else {
            window.spent
        }
    }

    /// Add locally committed spend deltas (from a just-flushed usage batch) to
    /// cached entries fetched at or before `flush_start_seq`, without
    /// extending their `fetched_at` TTL or making a `stale` error fallback
    /// eligible for a fresh TTL hit.
    ///
    /// Entries observed during `flush_id` replay this batch too (an ambiguous
    /// observation may predate the commit, so dropping it would fail open)
    /// and clear `ambiguous_flush_id` / stay stale, while still receiving all
    /// *subsequent* committed batches.
    pub fn apply_committed_deltas(
        &self,
        flush_id: u64,
        flush_start_seq: u64,
        deltas: &[CommittedDelta],
    ) {
        if deltas.is_empty() {
            return;
        }
        let mut state = self.state.lock().expect("spend cache lock");
        state.commit_seq += 1;
        let new_seq = state.commit_seq;
        self.commit_seq
            .store(new_seq, std::sync::atomic::Ordering::Release);
        Self::push_recent_commit(&mut state, new_seq, Some(flush_id), deltas);

        // Aggregate per actual CacheKey first so a batch spanning a month
        // boundary never updates the same rolling/lifetime key twice.
        let mut per_key: std::collections::HashMap<CacheKey, f64> =
            std::collections::HashMap::new();
        let mut to_stale: Vec<CacheKey> = Vec::new();
        for delta in deltas {
            if delta.cost <= 0.0 || !delta.cost.is_finite() {
                continue;
            }
            let month_anchor = window_start(delta.ts, Some(Period::CalendarMonth)).timestamp();
            for (period, anchor) in [
                (Period::Lifetime, 0),
                (Period::Session, 0),
                (Period::Day, 0),
                (Period::Week, 0),
                (Period::Month, 0),
                (Period::CalendarMonth, month_anchor),
            ] {
                let key = (delta.scope.clone(), period, anchor);
                if let Some(entry) = state.seen.get(&key) {
                    // An entry observed while this flush was active may or
                    // may not include its rows, so replay its deltas on top
                    // (fail-closed) and keep the entry stale for a fresh DB
                    // read instead of dropping the batch.
                    if entry.commit_seq <= flush_start_seq
                        || entry.ambiguous_flush_id == Some(flush_id)
                    {
                        if entry.ambiguous_flush_id == Some(flush_id) && !to_stale.contains(&key) {
                            to_stale.push(key.clone());
                        }
                        if Self::event_in_window(period, entry.query_since, delta.ts) {
                            *per_key.entry(key).or_default() += delta.cost;
                        }
                    } else if !to_stale.contains(&key) {
                        to_stale.push(key);
                    }
                }
            }
        }
        for key in to_stale {
            if let Some(entry) = state.seen.get_mut(&key) {
                entry.stale = true;
                entry.retry_after = None;
                if entry.ambiguous_flush_id == Some(flush_id) {
                    entry.ambiguous_flush_id = None;
                }
            }
        }
        for (key, sum) in per_key {
            if let Some(entry) = state.seen.get_mut(&key) {
                entry.spent += sum;
                entry.commit_seq = new_seq;
            }
        }
    }

    /// Mark cached entries for scopes touched by a delayed `reconcile`
    /// confirmation as stale: the batch may already have been included in a
    /// prior DB refresh, so marking stale forces the next lookup to query the
    /// DB without double-counting while still retaining the last known spend
    /// for D8 error fallback. Also journals `deltas` in `recent_commits` so
    /// already-retained `BudgetReading`s still account for them.
    pub fn invalidate_scopes(&self, scopes: &[BudgetScope], deltas: &[CommittedDelta]) {
        if scopes.is_empty() {
            return;
        }
        let mut state = self.state.lock().expect("spend cache lock");
        state.commit_seq += 1;
        let new_seq = state.commit_seq;
        self.commit_seq
            .store(new_seq, std::sync::atomic::Ordering::Release);
        Self::push_recent_commit(&mut state, new_seq, None, deltas);
        for ((scope, _, _), entry) in state.seen.iter_mut() {
            if scopes.contains(scope) {
                entry.stale = true;
                entry.retry_after = None;
            }
        }
    }

    /// How many windows were judged unread (no DB figure, no last known
    /// spend) since the start.
    pub fn unread_reads(&self) -> u64 {
        self.unread_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Snapshot of all lookup outcome counters for Prometheus exposition.
    pub fn stats(&self) -> SpendCacheStats {
        use std::sync::atomic::Ordering::Relaxed;
        SpendCacheStats {
            hits: self.hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
            coalesced: self.coalesced.load(Relaxed),
            stale_fallbacks: self.stale_fallbacks.load(Relaxed),
            unread_reads: self.unread_reads.load(Relaxed),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_stale_fallback(
        state: &mut CacheState,
        max_entries: usize,
        ttl: std::time::Duration,
        key: CacheKey,
        spent: f64,
        query_since: DateTime<Utc>,
        now_inst: std::time::Instant,
        retry_after: Option<std::time::Instant>,
        commit_seq: u64,
        ambiguous_flush_id: Option<u64>,
    ) {
        if let Some(existing) = state.seen.get(&key) {
            let existing_fresh =
                !existing.stale && now_inst.saturating_duration_since(existing.fetched_at) < ttl;
            if existing_fresh && existing.commit_seq >= commit_seq {
                return;
            }
        }
        Self::insert_entry(
            &mut state.seen,
            max_entries,
            ttl,
            key,
            CacheEntry {
                spent,
                query_since,
                fetched_at: now_inst,
                retry_after,
                commit_seq,
                stale: true,
                ambiguous_flush_id,
            },
        );
    }

    /// Add committed batches newer than `after_seq` that fall in this window
    /// to a freshly fetched figure, so a cached D8 fallback carries spend
    /// committed while its query was in flight.
    fn replay_after_seq(
        state: &CacheState,
        scope: &BudgetScope,
        period: Period,
        since: DateTime<Utc>,
        after_seq: u64,
        spent: f64,
    ) -> f64 {
        let mut added = 0.0;
        for (seq, _flush_id, batch) in &state.recent_commits {
            if *seq <= after_seq {
                continue;
            }
            for delta in batch {
                if delta.scope == *scope && Self::event_in_window(period, since, delta.ts) {
                    added += delta.cost;
                }
            }
        }
        spent + added
    }

    async fn get_or_fetch<F, Fut>(
        &self,
        scope: &BudgetScope,
        period: Period,
        since: DateTime<Utc>,
        fetch: F,
    ) -> (Option<f64>, u64, Option<u64>)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<f64, String>>,
    {
        use std::sync::atomic::Ordering::Relaxed;
        let key = (scope.clone(), period, Self::anchor(period, since));
        let ttl = self.ttl();

        // TTL == 0 disables cache hits, error cooldown and coalescing: live DB
        // query on every call, preserving D8 fallback on error without letting
        // an overlapping flush inflate the fallback figure.
        if ttl.is_zero() {
            let (start_seq, started_during_flush) = {
                let state = self.state.lock().expect("spend cache lock");
                (state.commit_seq, !state.active_flushes.is_empty())
            };
            return match fetch().await {
                Ok(spent) => {
                    self.misses.fetch_add(1, Relaxed);
                    let mut state = self.state.lock().expect("spend cache lock");
                    let cur_seq = state.commit_seq;
                    let ambiguous_flush_id = state.active_flushes.last().copied();
                    let overlapped = started_during_flush
                        || ambiguous_flush_id.is_some()
                        || cur_seq != start_seq;
                    let stored = if overlapped {
                        Self::replay_after_seq(&state, scope, period, since, start_seq, spent)
                    } else {
                        spent
                    };
                    Self::insert_entry(
                        &mut state.seen,
                        self.max_entries,
                        ttl,
                        key,
                        CacheEntry {
                            spent: stored,
                            query_since: since,
                            fetched_at: std::time::Instant::now(),
                            retry_after: None,
                            commit_seq: cur_seq,
                            // Keep the last known figure for D8 error fallback
                            // but force a fresh read; its observation is
                            // anchored at `start_seq` so every concurrently
                            // committed batch is replayed, never dropped.
                            stale: overlapped,
                            ambiguous_flush_id,
                        },
                    );
                    // An overlapping observation may predate commits that
                    // landed while its query ran: relax its cutoff to the
                    // query's start so `reconciled_spent` replays them.
                    let observed_seq = if overlapped { start_seq } else { cur_seq };
                    (Some(spent), observed_seq, ambiguous_flush_id)
                }
                Err(err) => {
                    let cached = {
                        let state = self.state.lock().expect("spend cache lock");
                        state
                            .seen
                            .get(&key)
                            .map(|e| (e.spent, e.commit_seq, e.ambiguous_flush_id))
                            .ok_or(state.commit_seq)
                    };
                    match cached {
                        Ok((spent, seq, amb)) => {
                            self.stale_fallbacks.fetch_add(1, Relaxed);
                            eprintln!(
                                "warning: budget window read failed for {} ({:?}), using the last \
                                 known spend {spent:.6}: {err}",
                                scope.label(),
                                period
                            );
                            (Some(spent), seq, amb)
                        }
                        Err(seq) => {
                            self.unread_reads.fetch_add(1, Relaxed);
                            eprintln!(
                                "warning: budget window read failed for {} ({:?}) and this pod has \
                                 no last known spend, judging the window on its local spend: {err}",
                                scope.label(),
                                period
                            );
                            (None, seq, None)
                        }
                    }
                }
            };
        }

        loop {
            enum Action {
                Hit(f64, u64),
                StaleCooldown(f64, u64, Option<u64>),
                Wait(tokio::sync::watch::Receiver<Option<FlightOutcome>>),
                Lead {
                    tx: tokio::sync::watch::Sender<Option<FlightOutcome>>,
                    start_seq: u64,
                    started_during_flush: bool,
                },
            }

            let action = {
                let mut state = self.state.lock().expect("spend cache lock");
                let now_inst = std::time::Instant::now();
                let seq = state.commit_seq;
                if let Some(entry) = state.seen.get(&key) {
                    if !entry.stale && now_inst.saturating_duration_since(entry.fetched_at) < ttl {
                        Action::Hit(entry.spent, seq)
                    } else if entry.retry_after.is_some_and(|until| now_inst < until) {
                        Action::StaleCooldown(
                            entry.spent,
                            entry.commit_seq,
                            entry.ambiguous_flush_id,
                        )
                    } else if let Some(flight) = state.in_flight.get(&key) {
                        Action::Wait(flight.tx.subscribe())
                    } else {
                        let (tx, _rx) = tokio::sync::watch::channel(None);
                        let started_during_flush = !state.active_flushes.is_empty();
                        state
                            .in_flight
                            .insert(key.clone(), InFlight { tx: tx.clone() });
                        Action::Lead {
                            tx,
                            start_seq: seq,
                            started_during_flush,
                        }
                    }
                } else if let Some(flight) = state.in_flight.get(&key) {
                    Action::Wait(flight.tx.subscribe())
                } else {
                    let (tx, _rx) = tokio::sync::watch::channel(None);
                    let started_during_flush = !state.active_flushes.is_empty();
                    state
                        .in_flight
                        .insert(key.clone(), InFlight { tx: tx.clone() });
                    Action::Lead {
                        tx,
                        start_seq: seq,
                        started_during_flush,
                    }
                }
            };

            match action {
                Action::Hit(spent, seq) => {
                    self.hits.fetch_add(1, Relaxed);
                    return (Some(spent), seq, None);
                }
                Action::StaleCooldown(spent, seq, amb) => {
                    self.stale_fallbacks.fetch_add(1, Relaxed);
                    return (Some(spent), seq, amb);
                }
                Action::Wait(mut rx) => match rx.wait_for(|v| v.is_some()).await {
                    Ok(val) => {
                        let outcome = (*val).expect("wait_for guarantees Some");
                        return match outcome {
                            FlightOutcome::Ok(spent, seq, amb) => {
                                self.coalesced.fetch_add(1, Relaxed);
                                (Some(spent), seq, amb)
                            }
                            FlightOutcome::Stale(spent, seq, amb) => {
                                self.stale_fallbacks.fetch_add(1, Relaxed);
                                (Some(spent), seq, amb)
                            }
                            FlightOutcome::Unread(seq) => {
                                self.unread_reads.fetch_add(1, Relaxed);
                                (None, seq, None)
                            }
                        };
                    }
                    Err(_) => {
                        // Leader was cancelled before publishing; retry so a
                        // remaining waiter becomes the new leader.
                        continue;
                    }
                },
                Action::Lead {
                    tx,
                    mut start_seq,
                    mut started_during_flush,
                } => {
                    let mut guard = FlightGuard {
                        cache: self,
                        key: &key,
                        tx: &tx,
                        armed: true,
                    };
                    let mut retried = false;
                    let mut first_ok: Option<(f64, u64, Option<u64>)> = None;
                    let outcome = loop {
                        match fetch().await {
                            Ok(spent) => {
                                enum LeadStep {
                                    RetryNow,
                                    WaitFlush,
                                    Done(FlightOutcome),
                                }
                                // Register notified future before checking
                                // `active_flushes` so a concurrent flush drop
                                // cannot miss our waiter.
                                let flush_wait = self.flush_done.notified();
                                let step = {
                                    let mut state = self.state.lock().expect("spend cache lock");
                                    let overlapped = started_during_flush
                                        || !state.active_flushes.is_empty()
                                        || state.commit_seq != start_seq;
                                    if overlapped && !retried {
                                        if state.active_flushes.is_empty() {
                                            let adjusted = Self::replay_after_seq(
                                                &state, scope, period, since, start_seq, spent,
                                            );
                                            first_ok = Some((adjusted, state.commit_seq, None));
                                            retried = true;
                                            start_seq = state.commit_seq;
                                            started_during_flush = false;
                                            LeadStep::RetryNow
                                        } else {
                                            LeadStep::WaitFlush
                                        }
                                    } else {
                                        self.misses.fetch_add(1, Relaxed);
                                        let now_inst = std::time::Instant::now();
                                        let cur_seq = state.commit_seq;
                                        let ambiguous_flush_id =
                                            state.active_flushes.last().copied();
                                        state.in_flight.remove(&key);
                                        if !overlapped {
                                            Self::insert_entry(
                                                &mut state.seen,
                                                self.max_entries,
                                                ttl,
                                                key.clone(),
                                                CacheEntry {
                                                    spent,
                                                    query_since: since,
                                                    fetched_at: now_inst,
                                                    retry_after: None,
                                                    commit_seq: cur_seq,
                                                    stale: false,
                                                    ambiguous_flush_id: None,
                                                },
                                            );
                                            LeadStep::Done(FlightOutcome::Ok(spent, cur_seq, None))
                                        } else {
                                            let stored = Self::replay_after_seq(
                                                &state, scope, period, since, start_seq, spent,
                                            );
                                            Self::store_stale_fallback(
                                                &mut state,
                                                self.max_entries,
                                                ttl,
                                                key.clone(),
                                                stored,
                                                since,
                                                now_inst,
                                                None,
                                                cur_seq,
                                                ambiguous_flush_id,
                                            );
                                            LeadStep::Done(FlightOutcome::Ok(
                                                spent,
                                                start_seq,
                                                ambiguous_flush_id,
                                            ))
                                        }
                                    }
                                };
                                match step {
                                    LeadStep::RetryNow => continue,
                                    LeadStep::WaitFlush => {
                                        let _ =
                                            tokio::time::timeout(ACTIVE_FLUSH_WAIT_MAX, flush_wait)
                                                .await;
                                        let mut state =
                                            self.state.lock().expect("spend cache lock");
                                        if state.active_flushes.is_empty() {
                                            let adjusted = Self::replay_after_seq(
                                                &state, scope, period, since, start_seq, spent,
                                            );
                                            first_ok = Some((adjusted, state.commit_seq, None));
                                            retried = true;
                                            start_seq = state.commit_seq;
                                            started_during_flush = false;
                                            continue;
                                        }
                                        // Flush still stalled past the wait cap:
                                        // preserve this observation as a stale
                                        // D8 fallback, replaying any batch that
                                        // committed while the query ran.
                                        self.misses.fetch_add(1, Relaxed);
                                        let now_inst = std::time::Instant::now();
                                        let cur_seq = state.commit_seq;
                                        let ambiguous_flush_id =
                                            state.active_flushes.last().copied();
                                        state.in_flight.remove(&key);
                                        let stored = Self::replay_after_seq(
                                            &state, scope, period, since, start_seq, spent,
                                        );
                                        Self::store_stale_fallback(
                                            &mut state,
                                            self.max_entries,
                                            ttl,
                                            key.clone(),
                                            stored,
                                            since,
                                            now_inst,
                                            None,
                                            cur_seq,
                                            ambiguous_flush_id,
                                        );
                                        break FlightOutcome::Ok(
                                            spent,
                                            start_seq,
                                            ambiguous_flush_id,
                                        );
                                    }
                                    LeadStep::Done(outcome) => break outcome,
                                }
                            }
                            Err(err) => {
                                let cooldown = ttl.min(ERROR_COOLDOWN_MAX);
                                let now_inst = std::time::Instant::now();
                                let (stale, cur_seq) = {
                                    let mut state = self.state.lock().expect("spend cache lock");
                                    state.in_flight.remove(&key);
                                    let cur_seq = state.commit_seq;
                                    let stale = if let Some((spent, seq, amb)) = first_ok {
                                        Self::store_stale_fallback(
                                            &mut state,
                                            self.max_entries,
                                            ttl,
                                            key.clone(),
                                            spent,
                                            since,
                                            now_inst,
                                            Some(now_inst + cooldown),
                                            seq,
                                            amb,
                                        );
                                        Some((spent, seq, amb))
                                    } else if let Some(entry) = state.seen.get_mut(&key) {
                                        entry.retry_after = Some(now_inst + cooldown);
                                        Some((
                                            entry.spent,
                                            entry.commit_seq,
                                            entry.ambiguous_flush_id,
                                        ))
                                    } else {
                                        None
                                    };
                                    (stale, cur_seq)
                                };
                                break match stale {
                                    Some((spent, seq, amb)) => {
                                        self.stale_fallbacks.fetch_add(1, Relaxed);
                                        eprintln!(
                                            "warning: budget window read failed for {} ({:?}), using the last \
                                             known spend {spent:.6}: {err}",
                                            scope.label(),
                                            period
                                        );
                                        FlightOutcome::Stale(spent, seq, amb)
                                    }
                                    None => {
                                        self.unread_reads.fetch_add(1, Relaxed);
                                        eprintln!(
                                            "warning: budget window read failed for {} ({:?}) and this pod has \
                                             no last known spend, judging the window on its local spend: {err}",
                                            scope.label(),
                                            period
                                        );
                                        FlightOutcome::Unread(cur_seq)
                                    }
                                };
                            }
                        }
                    };
                    guard.armed = false;
                    let _ = tx.send(Some(outcome));
                    return match outcome {
                        FlightOutcome::Ok(spent, seq, amb)
                        | FlightOutcome::Stale(spent, seq, amb) => (Some(spent), seq, amb),
                        FlightOutcome::Unread(seq) => (None, seq, None),
                    };
                }
            }
        }
    }
}

/// The spend one scope has accumulated in one window, as enforcement reads
/// it: the running counter for a team's or org's lifetime, the windowed
/// `SUM` over `usage_logs` otherwise.
pub async fn scope_spend(
    db: &crate::auth::Db,
    scope: &BudgetScope,
    period: Period,
    now: DateTime<Utc>,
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

/// Read every window of one scope — served from [`SpendCache`] when fresh,
/// coalesced across concurrent callers on cold reads, parallelized across
/// windows, and falling back to the last known spend when a read fails (D8).
pub async fn read_scope(
    db: &crate::auth::Db,
    cache: &SpendCache,
    scope: BudgetScope,
    windows: &[Window],
    now: DateTime<Utc>,
) -> ScopeReading {
    let out = if windows.len() <= 1 {
        let mut out = Vec::with_capacity(windows.len());
        for window in windows {
            let since = window_start(now, Some(window.period));
            let (spent, commit_seq, ambiguous_flush_id) = cache
                .get_or_fetch(&scope, window.period, since, || async {
                    scope_spend(db, &scope, window.period, now)
                        .await
                        .map_err(|err| err.to_string())
                })
                .await;
            out.push(WindowReading {
                window: *window,
                spent,
                commit_seq,
                ambiguous_flush_id,
            });
        }
        out
    } else {
        futures_util::future::join_all(windows.iter().copied().map(|window| {
            let scope_ref = &scope;
            async move {
                let since = window_start(now, Some(window.period));
                let (spent, commit_seq, ambiguous_flush_id) = cache
                    .get_or_fetch(scope_ref, window.period, since, || async {
                        scope_spend(db, scope_ref, window.period, now)
                            .await
                            .map_err(|err| err.to_string())
                    })
                    .await;
                WindowReading {
                    window,
                    spent,
                    commit_seq,
                    ambiguous_flush_id,
                }
            }
        }))
        .await
    };
    ScopeReading {
        scope,
        windows: out,
        read_at: now,
    }
}

/// The spend one scope has accumulated in one window: what the budgets
/// overview renders next to each window's amount. The same read enforcement
/// makes, so the view and the check agree by construction.
pub async fn window_spend(
    db: &crate::auth::Db,
    scope: &BudgetScope,
    period: Period,
    now: DateTime<Utc>,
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
    now: DateTime<Utc>,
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

/// The grouped `usage_logs` read behind the scope-kind helpers below: one
/// `GROUP BY` for a list of ids, with the same shadow and timestamp
/// predicates as [`sum_cost`].
#[derive(Clone, Copy)]
enum GroupedKind<'a> {
    Team,
    Org,
    MemberForUser(&'a str),
    MembersByTeam,
    Model,
    Provider,
}

async fn grouped_usage_spend(
    db: &crate::auth::Db,
    kind: GroupedKind<'_>,
    ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<Vec<(String, Option<String>, f64)>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (column, group_by_user, user) = match kind {
        GroupedKind::Team => ("team_id", false, None),
        GroupedKind::Org => ("org_id", false, None),
        GroupedKind::MemberForUser(user) => ("team_id", false, Some(user)),
        GroupedKind::MembersByTeam => ("team_id", true, None),
        GroupedKind::Model => ("model", false, None),
        GroupedKind::Provider => ("provider_id", false, None),
    };
    let since = bound(db, window_start(now, Some(period)));
    let marks = vec!["?"; ids.len()].join(", ");
    let user_filter = if user.is_some() {
        "user_id = ? AND "
    } else {
        ""
    };
    let user_select = if group_by_user { "user_id, " } else { "" };
    let user_group = if group_by_user { ", user_id" } else { "" };
    let (ts, shadow) = match db {
        crate::auth::Db::Sqlite(_) => ("?", "(shadow IS NULL OR shadow = 0)"),
        crate::auth::Db::Postgres(_) => ("?::timestamptz", "shadow IS NOT TRUE"),
    };
    let sql = format!(
        "SELECT {column} AS id, {user_select}coalesce(sum(cost), 0.0) AS spent \
         FROM usage_logs WHERE {user_filter}{column} IN ({marks}) AND ts >= {ts} \
         AND {shadow} GROUP BY {column}{user_group}"
    );
    let mut params: Vec<crate::dbx::Val> = Vec::with_capacity(ids.len() + 2);
    if let Some(user) = user {
        params.push(crate::dbx::Val::str(user));
    }
    params.extend(ids.iter().map(crate::dbx::Val::str));
    params.push(crate::dbx::Val::str(since));
    let rows = crate::dbx::all_rows_with(db, &sql, &params).await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let id = row.opt_string("id")?;
            let user = if group_by_user {
                row.opt_string("user_id")
            } else {
                None
            };
            Some((id, user, row.opt_f64("spent").unwrap_or(0.0)))
        })
        .collect())
}

/// The running-counter read behind [`team_spend_by_team`] and
/// [`org_spend_by_org`] lifetime windows: the same expression
/// [`BudgetScope::lifetime_counter`] evaluates, grouped across the ids.
async fn lifetime_spend_by_id(
    db: &crate::auth::Db,
    table: &'static str,
    scope: &'static str,
    ids: &[String],
) -> Result<HashMap<String, f64>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let marks = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "SELECT t.id AS id, t.spend + COALESCE((SELECT SUM(delta) FROM spend_deltas \
         WHERE scope = '{scope}' AND scope_id = t.id), 0.0) AS spend \
         FROM {table} t WHERE t.id IN ({marks})"
    );
    let params: Vec<crate::dbx::Val> = ids.iter().map(crate::dbx::Val::str).collect();
    let rows = crate::dbx::all_rows_with(db, &sql, &params).await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| Some((row.opt_string("id")?, row.opt_f64("spend")?)))
        .collect())
}

/// Spend for each of `team_ids` in one window: one grouped read instead of
/// one `SUM` per team. A lifetime window reads the running counter
/// (`teams.spend` plus pending `spend_deltas`), like [`scope_spend`]; every
/// other period sums `usage_logs` with the same shadow and timestamp
/// predicate as the check. An id missing from the map spent 0.0.
pub async fn team_spend_by_team(
    db: &crate::auth::Db,
    team_ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    if period == Period::Lifetime {
        return lifetime_spend_by_id(db, "teams", "team", team_ids).await;
    }
    Ok(
        grouped_usage_spend(db, GroupedKind::Team, team_ids, period, now)
            .await?
            .into_iter()
            .map(|(id, _, spent)| (id, spent))
            .collect(),
    )
}

/// Spend for each of `org_ids` in one window: the org counterpart of
/// [`team_spend_by_team`], with the org lifetime counter
/// (`organizations.spend` plus pending `spend_deltas`) and the
/// `usage_logs.org_id` predicate.
pub async fn org_spend_by_org(
    db: &crate::auth::Db,
    org_ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    if period == Period::Lifetime {
        return lifetime_spend_by_id(db, "organizations", "org", org_ids).await;
    }
    Ok(
        grouped_usage_spend(db, GroupedKind::Org, org_ids, period, now)
            .await?
            .into_iter()
            .map(|(id, _, spent)| (id, spent))
            .collect(),
    )
}

/// One member's spend across `team_ids` in one window, by team id: the
/// member-share counterpart of [`team_spend_by_team`], with the same
/// `user_id`/`team_id` predicate as a member scope's check.
pub async fn member_spend_by_team(
    db: &crate::auth::Db,
    user: &str,
    team_ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    Ok(
        grouped_usage_spend(db, GroupedKind::MemberForUser(user), team_ids, period, now)
            .await?
            .into_iter()
            .map(|(id, _, spent)| (id, spent))
            .collect(),
    )
}

/// Every member's spend across `team_ids` in one window, by team id then
/// user id: one grouped read instead of one per team (the budgets
/// overview). The same rows and filters as [`member_spend_by_user`], which
/// reads one team.
pub async fn members_spend_by_team(
    db: &crate::auth::Db,
    team_ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, HashMap<String, f64>>, sqlx::Error> {
    let mut out: HashMap<String, HashMap<String, f64>> = HashMap::new();
    for (team, user, spent) in
        grouped_usage_spend(db, GroupedKind::MembersByTeam, team_ids, period, now).await?
    {
        if let Some(user) = user {
            out.entry(team).or_default().insert(user, spent);
        }
    }
    Ok(out)
}

/// Spend for each of `model_names` in one window, grouped by the exact
/// `usage_logs.model` value a model scope's check sums.
pub async fn model_spend_by_model(
    db: &crate::auth::Db,
    model_names: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    Ok(
        grouped_usage_spend(db, GroupedKind::Model, model_names, period, now)
            .await?
            .into_iter()
            .map(|(id, _, spent)| (id, spent))
            .collect(),
    )
}

/// Spend for each of `provider_ids` in one window, grouped by the exact
/// `usage_logs.provider_id` value a provider scope's check sums.
pub async fn provider_spend_by_provider(
    db: &crate::auth::Db,
    provider_ids: &[String],
    period: Period,
    now: DateTime<Utc>,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    Ok(
        grouped_usage_spend(db, GroupedKind::Provider, provider_ids, period, now)
            .await?
            .into_iter()
            .map(|(id, _, spent)| (id, spent))
            .collect(),
    )
}

/// When a window's spend resets: the first instant of the next UTC month for
/// a `calendar_month`; `None` for a rolling lookback (`day`/`week`/`month`),
/// which has no reset instant, and for `lifetime`, which never resets.
pub fn resets_at(now: DateTime<Utc>, period: Period) -> Option<DateTime<Utc>> {
    match period {
        Period::CalendarMonth => {
            let (year, month) = if now.month() == 12 {
                (now.year() + 1, 1)
            } else {
                (now.year(), now.month() + 1)
            };
            Utc.with_ymd_and_hms(year, month, 1, 0, 0, 0).single()
        }
        Period::Lifetime | Period::Session | Period::Day | Period::Week | Period::Month => None,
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
            "CREATE TABLE spend_deltas (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, \
             scope_id TEXT NOT NULL, delta REAL NOT NULL)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        crate::auth::Db::Sqlite(pool)
    }

    async fn spend(db: &crate::auth::Db, team: &str, model: &str, cost: f64, at: DateTime<Utc>) {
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
        .bind(at.format("%Y-%m-%d %H:%M:%S%.6f").to_string())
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

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 4, 12, 30, 0).unwrap()
    }

    fn model(name: &str) -> BudgetScope {
        BudgetScope::Model(name.to_owned())
    }

    async fn reading(
        db: &crate::auth::Db,
        cache: &SpendCache,
        scope: BudgetScope,
        windows: &[Window],
        at: DateTime<Utc>,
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
        let at = now() - chrono::Duration::hours(1);
        let ts = at.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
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

    /// The grouped scope reads the budget overviews use equal the per-scope
    /// check for every scope kind, including the running lifetime counters
    /// and the shadow filter.
    #[tokio::test]
    async fn grouped_scope_spend_matches_the_scope_check() {
        let db = ledger().await;
        let at = now() - chrono::Duration::hours(1);
        let ts = at.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
        let old = (now() - chrono::Duration::days(2))
            .format("%Y-%m-%d %H:%M:%S%.6f")
            .to_string();
        for (user, team, org, model_name, provider, cost, when, shadow) in [
            ("alice", "t1", "o1", "m1", "p1", 2.0, &ts, 0),
            ("bob", "t1", "o1", "m1", "p1", 1.5, &ts, 0),
            ("alice", "t2", "o2", "m2", "p2", 3.0, &ts, 0),
            ("alice", "t1", "o1", "m1", "p1", 9.0, &ts, 1),
            ("alice", "t2", "o2", "m2", "p2", 5.0, &old, 0),
        ] {
            exec(
                &db,
                &format!(
                    "INSERT INTO usage_logs (user_id, team_id, org_id, model, \
                     provider_id, cost, ts, shadow) VALUES ('{user}', '{team}', \
                     '{org}', '{model_name}', '{provider}', {cost}, '{when}', {shadow})"
                ),
            )
            .await;
        }
        for sql in [
            "INSERT INTO teams (id, spend) VALUES ('t1', 4.0), ('t2', 6.0)",
            "INSERT INTO organizations (id, spend) VALUES ('o1', 7.0), ('o2', 8.0)",
            "INSERT INTO spend_deltas (scope, scope_id, delta) VALUES ('team', 't1', 0.5), ('org', 'o2', 0.25)",
        ] {
            exec(&db, sql).await;
        }

        let teams = ["t1".to_owned(), "t2".to_owned(), "t3".to_owned()];
        let team_day = team_spend_by_team(&db, &teams, Period::Day, now())
            .await
            .unwrap();
        let team_life = team_spend_by_team(&db, &teams, Period::Lifetime, now())
            .await
            .unwrap();
        assert_eq!(team_day.get("t1"), Some(&3.5));
        assert_eq!(team_day.get("t2"), Some(&3.0));
        assert!(!team_day.contains_key("t3"));
        assert_eq!(team_life.get("t1"), Some(&4.5));
        assert_eq!(team_life.get("t2"), Some(&6.0));
        for (id, period, grouped) in [
            ("t1", Period::Day, &team_day),
            ("t2", Period::Day, &team_day),
            ("t3", Period::Day, &team_day),
            ("t1", Period::Lifetime, &team_life),
            ("t2", Period::Lifetime, &team_life),
        ] {
            let one = scope_spend(&db, &BudgetScope::Team(id.to_owned()), period, now())
                .await
                .unwrap();
            assert_eq!(
                grouped.get(id).copied().unwrap_or(0.0),
                one,
                "team {id} {period:?}"
            );
        }

        let orgs = ["o1".to_owned(), "o2".to_owned()];
        let org_day = org_spend_by_org(&db, &orgs, Period::Day, now())
            .await
            .unwrap();
        let org_life = org_spend_by_org(&db, &orgs, Period::Lifetime, now())
            .await
            .unwrap();
        assert_eq!(org_day.get("o1"), Some(&3.5));
        assert_eq!(org_day.get("o2"), Some(&3.0));
        assert_eq!(org_life.get("o1"), Some(&7.0));
        assert_eq!(org_life.get("o2"), Some(&8.25));
        for (id, period, grouped) in [
            ("o1", Period::Day, &org_day),
            ("o2", Period::Day, &org_day),
            ("o1", Period::Lifetime, &org_life),
            ("o2", Period::Lifetime, &org_life),
        ] {
            let one = scope_spend(&db, &BudgetScope::Org(id.to_owned()), period, now())
                .await
                .unwrap();
            assert_eq!(
                grouped.get(id).copied().unwrap_or(0.0),
                one,
                "org {id} {period:?}"
            );
        }

        let member_day = member_spend_by_team(&db, "alice", &teams, Period::Day, now())
            .await
            .unwrap();
        let member_life = member_spend_by_team(&db, "alice", &teams, Period::Lifetime, now())
            .await
            .unwrap();
        assert_eq!(member_day.get("t1"), Some(&2.0));
        assert_eq!(member_day.get("t2"), Some(&3.0));
        assert_eq!(member_life.get("t1"), Some(&2.0));
        assert_eq!(member_life.get("t2"), Some(&8.0));
        for (team, period, grouped) in [
            ("t1", Period::Day, &member_day),
            ("t2", Period::Day, &member_day),
            ("t1", Period::Lifetime, &member_life),
            ("t2", Period::Lifetime, &member_life),
        ] {
            let one = scope_spend(
                &db,
                &BudgetScope::Member {
                    user: "alice".to_owned(),
                    team: team.to_owned(),
                },
                period,
                now(),
            )
            .await
            .unwrap();
            assert_eq!(
                grouped.get(team).copied().unwrap_or(0.0),
                one,
                "member {team} {period:?}"
            );
        }
        let all_members = members_spend_by_team(&db, &teams, Period::Day, now())
            .await
            .unwrap();
        for (team, user, expected) in [
            ("t1", "alice", 2.0),
            ("t1", "bob", 1.5),
            ("t2", "alice", 3.0),
        ] {
            assert_eq!(
                all_members.get(team).and_then(|by_user| by_user.get(user)),
                Some(&expected),
                "member {team}/{user}"
            );
            let one = member_spend_by_user(&db, team, Period::Day, now())
                .await
                .unwrap();
            assert_eq!(one.get(user), Some(&expected));
        }

        let models = ["m1".to_owned(), "m2".to_owned()];
        let model_day = model_spend_by_model(&db, &models, Period::Day, now())
            .await
            .unwrap();
        assert_eq!(model_day.get("m1"), Some(&3.5));
        assert_eq!(model_day.get("m2"), Some(&3.0));
        for (id, grouped) in [("m1", &model_day), ("m2", &model_day)] {
            let one = scope_spend(&db, &BudgetScope::Model(id.to_owned()), Period::Day, now())
                .await
                .unwrap();
            assert_eq!(grouped.get(id).copied().unwrap_or(0.0), one, "model {id}");
        }

        let providers = ["p1".to_owned(), "p2".to_owned()];
        let provider_day = provider_spend_by_provider(&db, &providers, Period::Day, now())
            .await
            .unwrap();
        assert_eq!(provider_day.get("p1"), Some(&3.5));
        assert_eq!(provider_day.get("p2"), Some(&3.0));
        for (id, grouped) in [("p1", &provider_day), ("p2", &provider_day)] {
            let one = scope_spend(
                &db,
                &BudgetScope::Provider(id.to_owned()),
                Period::Day,
                now(),
            )
            .await
            .unwrap();
            assert_eq!(
                grouped.get(id).copied().unwrap_or(0.0),
                one,
                "provider {id}"
            );
        }
    }

    #[test]
    fn only_a_calendar_month_has_a_reset_instant() {
        let at = Utc.with_ymd_and_hms(2026, 12, 15, 8, 0, 0).unwrap();
        assert_eq!(
            resets_at(at, Period::CalendarMonth),
            Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).single()
        );
        assert_eq!(
            resets_at(now(), Period::CalendarMonth),
            Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).single()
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
        spend(&db, "t", "m", 85.0, now() - chrono::Duration::hours(1)).await;
        let read = reading(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(read.over(|_| 0.0), None, "85 is under both");
        spend(&db, "t", "m", 15.0, now() - chrono::Duration::hours(1)).await;
        let read = reading(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(
            read.over(|_| 0.0),
            Some(ScopedCostExceeded {
                scope: "model",
                period: Period::CalendarMonth
            }),
            "100 in the month crosses the monthly window, not the lifetime one"
        );
    }

    /// A windowed window ignores spend outside it; the lifetime one does not.
    #[tokio::test]
    async fn windowed_and_lifetime_windows_see_different_spend() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(&db, "t", "m", 200.0, now() - chrono::Duration::days(60)).await;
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
        spend(&db, "t", "m", 90.0, now() - chrono::Duration::hours(1)).await;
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
        spend(&db, "t", "m", 10.0, now() - chrono::Duration::hours(1)).await;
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
        spend(&db, "t", "a", 500.0, now() - chrono::Duration::hours(1)).await;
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
        let later = now() + chrono::Duration::seconds(5);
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
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: DateTime::UNIX_EPOCH,
            }],
        };
        assert_eq!(
            reading.over(|_| 100.0),
            Some(ScopedCostExceeded {
                scope: "model",
                period: Period::CalendarMonth
            }),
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
                    commit_seq: 0,
                    ambiguous_flush_id: None,
                }],
                read_at: DateTime::UNIX_EPOCH,
            }],
        };
        assert_eq!(reading(Some(90.0)).over(|_| 0.0), None);
        assert_eq!(reading(Some(90.0)).over(|_| 9.0), None);
        assert_eq!(
            reading(Some(90.0)).over(|_| 10.0),
            Some(ScopedCostExceeded {
                scope: "model",
                period: Period::CalendarMonth
            })
        );
    }

    /// Next month's calendar window never borrows last month's figure.
    #[tokio::test]
    async fn a_calendar_month_figure_does_not_carry_into_the_next_month() {
        let db = ledger().await;
        let cache = SpendCache::default();
        spend(&db, "t", "a", 500.0, now() - chrono::Duration::hours(1)).await;
        let month = [Window {
            limit: 100.0,
            period: Period::CalendarMonth,
        }];
        assert!(reading(&db, &cache, model("a"), &month, now())
            .await
            .over(|_| 0.0)
            .is_some());
        exec(&db, "DROP TABLE usage_logs").await;
        let next_month = Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 1).unwrap();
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
        let at = (now() - chrono::Duration::hours(1))
            .format("%Y-%m-%d %H:%M:%S%.6f")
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
        let now = Utc.with_ymd_and_hms(2026, 9, 4, 12, 30, 0).unwrap();
        assert_eq!(window_start(now, None).timestamp(), 0);
        assert_eq!(window_start(now, Some(Period::Lifetime)).timestamp(), 0);
    }

    #[test]
    fn calendar_month_resets_on_the_first_utc() {
        let now = Utc.with_ymd_and_hms(2026, 9, 4, 12, 30, 45).unwrap();
        let start = window_start(now, Some(Period::CalendarMonth));
        assert_eq!(start, Utc.with_ymd_and_hms(2026, 9, 1, 0, 0, 0).unwrap());
    }

    #[test]
    fn rolling_windows_are_plain_lookbacks_and_month_is_thirty_days() {
        let now = Utc.with_ymd_and_hms(2026, 9, 4, 12, 30, 0).unwrap();
        assert_eq!(
            window_start(now, Some(Period::Day)),
            Utc.with_ymd_and_hms(2026, 9, 3, 12, 30, 0).unwrap()
        );
        assert_eq!(
            window_start(now, Some(Period::Week)),
            Utc.with_ymd_and_hms(2026, 8, 28, 12, 30, 0).unwrap()
        );
        // 30 days back from 4 September is 5 August, not 4 August: `month`
        // is a rolling 30 days, never a calendar month.
        assert_eq!(
            window_start(now, Some(Period::Month)),
            Utc.with_ymd_and_hms(2026, 8, 5, 12, 30, 0).unwrap()
        );
    }

    #[test]
    fn periods_parse_like_the_gateways_enum() {
        assert_eq!(Period::parse("day"), Some(Period::Day));
        assert_eq!(Period::parse("lifetime"), Some(Period::Lifetime));
        assert_eq!(Period::parse("calendar_month"), Some(Period::CalendarMonth));
        assert_eq!(Period::parse("fortnight"), None);
    }

    #[tokio::test]
    async fn ttl_hit_avoids_db_query_and_refreshes_after_expiry() {
        let db = ledger().await;
        let cache = SpendCache::new(std::time::Duration::from_millis(40));
        let windows = [Window {
            limit: 100.0,
            period: Period::Day,
        }];
        spend(&db, "t", "m", 10.0, now() - chrono::Duration::hours(1)).await;
        let first = read_scope(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(first.windows[0].spent, Some(10.0));
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().hits, 0);

        // Mutate the DB: within TTL the cached value is served with 0 DB hits.
        spend(&db, "t", "m", 25.0, now() - chrono::Duration::hours(1)).await;
        let second = read_scope(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(second.windows[0].spent, Some(10.0));
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().hits, 1);

        // After TTL expires, the fresh DB sum is read.
        tokio::time::sleep(std::time::Duration::from_millis(55)).await;
        let third = read_scope(&db, &cache, model("m"), &windows, now()).await;
        assert_eq!(third.windows[0].spent, Some(35.0));
        assert_eq!(cache.stats().misses, 2);
        assert_eq!(cache.stats().hits, 1);
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses_into_one_fetch() {
        let cache = std::sync::Arc::new(SpendCache::new(std::time::Duration::from_secs(5)));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..16 {
            let cache = cache.clone();
            let calls = calls.clone();
            let entered = entered.clone();
            let release = release.clone();
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_fetch(&model("hot"), Period::Day, now(), || {
                        let calls = calls.clone();
                        let entered = entered.clone();
                        let release = release.clone();
                        async move {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            entered.notify_one();
                            release.notified().await;
                            Ok(42.5)
                        }
                    })
                    .await
                    .0
            }));
        }

        // Wait until the single leader is inside fetch, let waiters queue, then release.
        entered.notified().await;
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        release.notify_waiters();

        for h in handles {
            assert_eq!(h.await.unwrap(), Some(42.5));
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let stats = cache.stats();
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.coalesced, 15);
        assert_eq!(stats.hits, 0);
    }

    #[tokio::test]
    async fn singleflight_recovers_when_leader_is_cancelled() {
        let cache = std::sync::Arc::new(SpendCache::new(std::time::Duration::from_secs(5)));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let leader_started = std::sync::Arc::new(tokio::sync::Notify::new());

        // Leader blocks forever until aborted.
        let leader = {
            let cache = cache.clone();
            let calls = calls.clone();
            let leader_started = leader_started.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&model("cancel"), Period::Day, now(), || {
                        let calls = calls.clone();
                        let leader_started = leader_started.clone();
                        async move {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            leader_started.notify_one();
                            std::future::pending::<Result<f64, String>>().await
                        }
                    })
                    .await
                    .0
            })
        };

        leader_started.notified().await;

        // Waiter subscribes to the leader's in-flight channel.
        let waiter = {
            let cache = cache.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&model("cancel"), Period::Day, now(), || {
                        let calls = calls.clone();
                        async move {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            Ok(19.0)
                        }
                    })
                    .await
                    .0
            })
        };

        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        leader.abort();
        let _ = leader.await;

        // Waiter must wake up, become the new leader, and succeed.
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("waiter must not hang after leader cancellation")
            .unwrap();
        assert_eq!(result, Some(19.0));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn error_fallback_cooldown_avoids_hammering_db_on_outage() {
        let cache = SpendCache::new(std::time::Duration::from_millis(30));
        let since = window_start(now(), Some(Period::Day));
        cache.record(&model("outage"), Period::Day, since, 50.0);
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        let attempts = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..5 {
            let (spent, _, _) = cache
                .get_or_fetch(&model("outage"), Period::Day, since, || async {
                    attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Err("db down".to_owned())
                })
                .await;
            assert_eq!(spent, Some(50.0));
        }
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "error cooldown should prevent re-querying Postgres on every request"
        );
        assert_eq!(cache.stats().stale_fallbacks, 5);
    }

    #[tokio::test]
    async fn apply_committed_deltas_keeps_cached_spend_continuous_across_flush() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("t".into());
        let day_since = window_start(now(), Some(Period::Day));
        let month_since = window_start(now(), Some(Period::CalendarMonth));
        let next_month_since = window_start(
            Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 1).unwrap(),
            Some(Period::CalendarMonth),
        );

        cache.record(&scope, Period::Day, day_since, 10.0);
        cache.record(&scope, Period::CalendarMonth, month_since, 10.0);
        cache.record(&scope, Period::CalendarMonth, next_month_since, 0.0);

        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 2.5,
            }],
        );
        drop(flush);

        let (day, _, _) = cache
            .get_or_fetch(&scope, Period::Day, day_since, || async {
                panic!("should hit cache without querying DB")
            })
            .await;
        let (month, _, _) = cache
            .get_or_fetch(&scope, Period::CalendarMonth, month_since, || async {
                panic!("should hit cache without querying DB")
            })
            .await;
        let (next_month, _, _) = cache
            .get_or_fetch(&scope, Period::CalendarMonth, next_month_since, || async {
                panic!("should hit cache without querying DB")
            })
            .await;

        assert_eq!(day, Some(12.5));
        assert_eq!(month, Some(12.5));
        assert_eq!(
            next_month,
            Some(0.0),
            "other calendar months stay untouched"
        );
        assert_eq!(cache.stats().hits, 3);
    }

    #[tokio::test]
    async fn cold_miss_overlapping_flush_retries_and_sees_committed_spend() {
        let cache = std::sync::Arc::new(SpendCache::new(std::time::Duration::from_secs(60)));
        let scope = BudgetScope::Team("cold-race".into());
        let since = window_start(now(), Some(Period::Day));

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let call_num = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Cold miss (no cached baseline): first DB read returns pre-commit 100.0,
        // while a flush commits 20.0. Retry observes post-commit 120.0.
        let fetch_task = {
            let cache = cache.clone();
            let scope = scope.clone();
            let entered = entered.clone();
            let release = release.clone();
            let call_num = call_num.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&scope, Period::Day, since, || {
                        let entered = entered.clone();
                        let release = release.clone();
                        let call_num = call_num.clone();
                        async move {
                            let n = call_num.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                entered.notify_one();
                                release.notified().await;
                                Ok(100.0)
                            } else {
                                Ok(120.0)
                            }
                        }
                    })
                    .await
                    .0
            })
        };

        entered.notified().await;
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 20.0,
            }],
        );
        drop(flush);
        release.notify_one();

        assert_eq!(fetch_task.await.unwrap(), Some(120.0));
        assert_eq!(call_num.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Subsequent hit sees the cleanly cached 120.0 (neither 100.0 nor 140.0).
        let (cached, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                panic!("should hit cache")
            })
            .await;
        assert_eq!(cached, Some(120.0));
    }

    #[tokio::test]
    async fn refresh_during_active_flush_preserves_stale_fallback_and_replays_flushing_batch() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("active-flush".into());
        let since = window_start(now(), Some(Period::Day));

        // A flush is active (write_batch already committed 14.0, after_commit
        // has not run yet).
        let flush1 = cache.begin_flush();
        let (spent, commit_seq, ambiguous_flush_id) = cache
            .get_or_fetch(&scope, Period::Day, since, || async { Ok(14.0) })
            .await;
        assert_eq!(spent, Some(14.0));
        assert_eq!(ambiguous_flush_id, Some(flush1.flush_id()));
        let retained = ScopeReading {
            scope: scope.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent,
                commit_seq,
                ambiguous_flush_id,
            }],
            read_at: now(),
        };

        // flush1 commits +4.0: the overlapping observation was taken before
        // its rows were visible, so the batch is replayed on the retained
        // reading and the stale fallback (14.0 + 4.0), and the entry stays
        // stale so the next healthy lookup queries the DB.
        cache.apply_committed_deltas(
            flush1.flush_id(),
            flush1.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 4.0,
            }],
        );
        drop(flush1);

        assert_eq!(cache.get(&scope, Period::Day, since), Some(18.0));
        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(18.0)
        );

        // A later flush2 commits +3.0: MUST update both the stale fallback and
        // the retained reading to 21.0, without making the entry a fresh hit.
        let flush2 = cache.begin_flush();
        cache.apply_committed_deltas(
            flush2.flush_id(),
            flush2.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 3.0,
            }],
        );
        drop(flush2);

        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(21.0)
        );
        // Entry stays stale: a DB failure falls back to 21.0 (not None or 14.0).
        let (fallback, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                Err("db down".to_owned())
            })
            .await;
        assert_eq!(fallback, Some(21.0));
        assert_eq!(cache.stats().unread_reads, 0);
    }

    #[tokio::test]
    async fn zero_cost_overlapping_flush_does_not_suppress_replaying_subsequent_flush() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("zero-cost-flush".into());
        let since = window_start(now(), Some(Period::Day));

        // flush1 is active while we fetch, then finishes with zero cost (no
        // apply_committed_deltas call, so commit_seq stays 0).
        let flush1 = cache.begin_flush();
        let (spent, commit_seq, ambiguous_flush_id) = cache
            .get_or_fetch(&scope, Period::Day, since, || async { Ok(90.0) })
            .await;
        drop(flush1);
        let retained = ScopeReading {
            scope: scope.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent,
                commit_seq,
                ambiguous_flush_id,
            }],
            read_at: now(),
        };

        // flush2 commits +10.0 (first commit_seq bump, seq=1). Exact flush_id
        // matching must replay flush2 rather than skipping seq=1.
        let flush2 = cache.begin_flush();
        cache.apply_committed_deltas(
            flush2.flush_id(),
            flush2.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 10.0,
            }],
        );
        drop(flush2);

        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(100.0)
        );
    }

    #[tokio::test]
    async fn reconcile_invalidation_preserves_d8_fallback_while_forcing_db_refresh() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("reconcile".into());
        let since = window_start(now(), Some(Period::Day));
        cache.record(&scope, Period::Day, since, 90.0);
        let reading = ScopeReading {
            scope: scope.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent: Some(90.0),
                commit_seq: cache.commit_seq(),
                ambiguous_flush_id: None,
            }],
            read_at: now(),
        };
        cache.invalidate_scopes(
            std::slice::from_ref(&scope),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 10.0,
            }],
        );
        assert_eq!(cache.commit_seq(), 1);
        // Already-retained reading still reconciles the committed +10.0.
        assert_eq!(
            cache.reconciled_spent(&reading, &reading.windows[0]),
            Some(100.0)
        );
        // Next lookup MUST hit the DB (stale), but if DB fails, D8 fallback
        // still preserves 90.0 rather than dropping to None/0.
        let (fallback, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                Err("db down".to_owned())
            })
            .await;
        assert_eq!(fallback, Some(90.0));
        assert_eq!(cache.stats().unread_reads, 0);
    }

    #[tokio::test]
    async fn read_whose_query_raced_a_commit_reconciles_the_committed_batch() {
        let cache = SpendCache::new(std::time::Duration::ZERO);
        let scope = BudgetScope::Team("raced-commit".into());
        let since = window_start(now(), Some(Period::Day));

        let flush = cache.begin_flush();
        let (spent, commit_seq, ambiguous) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                // The query ran before the commit, but the commit landed
                // while the future was still executing.
                cache.apply_committed_deltas(
                    flush.flush_id(),
                    flush.start_seq(),
                    &[CommittedDelta {
                        scope: scope.clone(),
                        ts: now(),
                        cost: 4.0,
                    }],
                );
                Ok(14.0)
            })
            .await;
        drop(flush);
        let retained = ScopeReading {
            scope: scope.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent,
                commit_seq,
                ambiguous_flush_id: ambiguous,
            }],
            read_at: now(),
        };
        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(18.0)
        );
        assert_eq!(cache.get(&scope, Period::Day, since), Some(18.0));
    }

    #[tokio::test]
    async fn zero_ttl_read_during_active_flush_replays_committed_batch() {
        let cache = SpendCache::new(std::time::Duration::ZERO);
        let scope = BudgetScope::Team("zero-ttl".into());
        let since = window_start(now(), Some(Period::Day));

        let flush1 = cache.begin_flush();
        let (spent, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async { Ok(14.0) })
            .await;
        assert_eq!(spent, Some(14.0));
        cache.apply_committed_deltas(
            flush1.flush_id(),
            flush1.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 4.0,
            }],
        );
        drop(flush1);

        // The observation predates the batch commit, so the committed +4.0 is
        // replayed rather than dropped; if the next live DB read fails the
        // fallback is 18.0, not 14.0.
        let (fallback, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                Err("db down".to_owned())
            })
            .await;
        assert_eq!(fallback, Some(18.0));

        // A subsequent flush2 (+3.0) DOES update the stale D8 fallback to 21.0.
        let flush2 = cache.begin_flush();
        cache.apply_committed_deltas(
            flush2.flush_id(),
            flush2.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now(),
                cost: 3.0,
            }],
        );
        drop(flush2);

        let (fallback2, _, _) = cache
            .get_or_fetch(&scope, Period::Day, since, || async {
                Err("db down".to_owned())
            })
            .await;
        assert_eq!(fallback2, Some(21.0));
    }

    #[test]
    fn reconciled_spent_uses_reading_cutoff_independent_of_newer_cache_entry() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("rolling-cutoff".into());
        let t0 = now();
        let t1 = t0 + chrono::Duration::minutes(10);
        // Retained reading taken at t0 (day window starts at t0 - 24h).
        let retained = ScopeReading {
            scope: scope.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent: Some(90.0),
                commit_seq: cache.commit_seq(),
                ambiguous_flush_id: None,
            }],
            read_at: t0,
        };
        // A newer cache entry at t1 has a later rolling-window cutoff (t1 - 24h).
        cache.record(
            &scope,
            Period::Day,
            window_start(t1, Some(Period::Day)),
            90.0,
        );

        // An event timestamped between (t0 - 24h) and (t1 - 24h) falls inside
        // `retained`'s window even though it is excluded from the newer cache entry.
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: t0 - chrono::Duration::hours(24) + chrono::Duration::minutes(5),
                cost: 10.0,
            }],
        );
        drop(flush);

        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(100.0),
            "reconciled_spent must replay at retained.read_at, not the newer cache entry's cutoff"
        );
    }

    #[test]
    fn journal_eviction_fails_closed_for_uncovered_retained_reading() {
        let cache = SpendCache::with_capacity(std::time::Duration::from_secs(60), 2);
        let team = BudgetScope::Team("journal-overflow".into());
        let retained = ScopeReading {
            scope: team.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent: Some(90.0),
                commit_seq: 0,
                ambiguous_flush_id: None,
            }],
            read_at: now(),
        };
        // Commit more than RECENT_COMMITS_MAX batches so seq 1 is evicted.
        for _ in 0..(RECENT_COMMITS_MAX + 2) {
            let flush = cache.begin_flush();
            cache.apply_committed_deltas(
                flush.flush_id(),
                flush.start_seq(),
                &[CommittedDelta {
                    scope: BudgetScope::Team("other".into()),
                    ts: now(),
                    cost: 1.0,
                }],
            );
            drop(flush);
        }
        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(100.0),
            "uncovered journal gap must fail closed at window limit"
        );
    }

    #[test]
    fn month_boundary_batch_updates_rolling_window_once_without_eviction() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("boundary".into());
        let at = Utc.with_ymd_and_hms(2026, 10, 1, 0, 5, 0).unwrap();
        let day_since = window_start(at, Some(Period::Day));
        let sep_since = window_start(
            Utc.with_ymd_and_hms(2026, 9, 30, 23, 55, 0).unwrap(),
            Some(Period::CalendarMonth),
        );
        let oct_since = window_start(at, Some(Period::CalendarMonth));

        cache.record(&scope, Period::Day, day_since, 90.0);
        cache.record(&scope, Period::CalendarMonth, sep_since, 90.0);
        cache.record(&scope, Period::CalendarMonth, oct_since, 0.0);

        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[
                CommittedDelta {
                    scope: scope.clone(),
                    ts: Utc.with_ymd_and_hms(2026, 9, 30, 23, 59, 0).unwrap(),
                    cost: 6.0,
                },
                CommittedDelta {
                    scope: scope.clone(),
                    ts: Utc.with_ymd_and_hms(2026, 10, 1, 0, 1, 0).unwrap(),
                    cost: 5.0,
                },
            ],
        );
        drop(flush);

        assert_eq!(cache.get(&scope, Period::Day, day_since), Some(101.0));
        assert_eq!(
            cache.get(&scope, Period::CalendarMonth, sep_since),
            Some(96.0)
        );
        assert_eq!(
            cache.get(&scope, Period::CalendarMonth, oct_since),
            Some(5.0)
        );
    }

    #[test]
    fn out_of_window_committed_event_is_excluded_from_rolling_cache() {
        let cache = SpendCache::new(std::time::Duration::from_secs(60));
        let scope = BudgetScope::Team("old-ts".into());
        let day_since = window_start(now(), Some(Period::Day));
        let life_since = window_start(now(), Some(Period::Lifetime));
        cache.record(&scope, Period::Day, day_since, 90.0);
        cache.record(&scope, Period::Lifetime, life_since, 90.0);

        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: scope.clone(),
                ts: now() - chrono::Duration::hours(25),
                cost: 15.0,
            }],
        );
        drop(flush);

        assert_eq!(cache.get(&scope, Period::Day, day_since), Some(90.0));
        assert_eq!(cache.get(&scope, Period::Lifetime, life_since), Some(105.0));
    }

    #[test]
    fn evicted_entry_still_reconciles_committed_delta_for_retained_reading() {
        let cache = SpendCache::with_capacity(std::time::Duration::from_secs(60), 2);
        let team = BudgetScope::Team("evicted".into());
        let since = window_start(now(), Some(Period::Day));
        cache.record(&team, Period::Day, since, 90.0);
        let retained = ScopeReading {
            scope: team.clone(),
            windows: vec![WindowReading {
                window: Window {
                    limit: 100.0,
                    period: Period::Day,
                },
                spent: Some(90.0),
                commit_seq: cache.commit_seq(),
                ambiguous_flush_id: None,
            }],
            read_at: now(),
        };
        // Evict `team` before the flush commits.
        for i in 0..5 {
            cache.record(&model(&format!("evict-{i}")), Period::Day, since, 1.0);
        }
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: team.clone(),
                ts: now(),
                cost: 10.0,
            }],
        );
        drop(flush);

        assert_eq!(
            cache.reconciled_spent(&retained, &retained.windows[0]),
            Some(100.0)
        );
    }

    #[tokio::test]
    async fn retry_failure_retains_first_successful_observation_as_stale() {
        let cache = std::sync::Arc::new(SpendCache::new(std::time::Duration::from_secs(60)));
        let scope = BudgetScope::Team("retry-fail".into());
        let since = window_start(now(), Some(Period::Day));

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let call_num = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let fetch_task = {
            let cache = cache.clone();
            let scope = scope.clone();
            let entered = entered.clone();
            let release = release.clone();
            let call_num = call_num.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&scope, Period::Day, since, || {
                        let entered = entered.clone();
                        let release = release.clone();
                        let call_num = call_num.clone();
                        async move {
                            let n = call_num.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                entered.notify_one();
                                release.notified().await;
                                Ok(100.0)
                            } else {
                                Err("db blip on retry".to_owned())
                            }
                        }
                    })
                    .await
            })
        };

        entered.notified().await;
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: BudgetScope::Team("unrelated".into()),
                ts: now(),
                cost: 5.0,
            }],
        );
        drop(flush);
        release.notify_one();

        let (spent, seq, amb) = fetch_task.await.unwrap();
        assert_eq!(spent, Some(100.0));
        assert_eq!(seq, 1);
        assert_eq!(amb, None);
        assert_eq!(cache.stats().unread_reads, 0);
        assert_eq!(cache.stats().stale_fallbacks, 1);
    }

    #[tokio::test]
    async fn retry_failure_prefers_first_ok_over_older_expired_cache_entry() {
        let cache = std::sync::Arc::new(SpendCache::new(std::time::Duration::from_millis(25)));
        let scope = BudgetScope::Team("prefer-first-ok".into());
        let since = window_start(now(), Some(Period::Day));
        cache.record(&scope, Period::Day, since, 10.0);
        tokio::time::sleep(std::time::Duration::from_millis(35)).await;

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let call_num = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let fetch_task = {
            let cache = cache.clone();
            let scope = scope.clone();
            let entered = entered.clone();
            let release = release.clone();
            let call_num = call_num.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch(&scope, Period::Day, since, || {
                        let entered = entered.clone();
                        let release = release.clone();
                        let call_num = call_num.clone();
                        async move {
                            let n = call_num.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                entered.notify_one();
                                release.notified().await;
                                Ok(50.0)
                            } else {
                                Err("db blip on retry".to_owned())
                            }
                        }
                    })
                    .await
            })
        };

        entered.notified().await;
        let flush = cache.begin_flush();
        cache.apply_committed_deltas(
            flush.flush_id(),
            flush.start_seq(),
            &[CommittedDelta {
                scope: BudgetScope::Team("unrelated".into()),
                ts: now(),
                cost: 1.0,
            }],
        );
        drop(flush);
        release.notify_one();

        let (spent, _, _) = fetch_task.await.unwrap();
        assert_eq!(
            spent,
            Some(50.0),
            "retry failure must prefer fresher first_ok over older expired entry"
        );
        assert_eq!(cache.get(&scope, Period::Day, since), Some(50.0));
    }

    #[test]
    fn cache_evicts_oldest_entries_past_capacity() {
        let cache = SpendCache::with_capacity(std::time::Duration::from_secs(60), 10);
        let since = window_start(now(), Some(Period::Day));
        for i in 0..15 {
            cache.record(&model(&format!("m{i}")), Period::Day, since, i as f64);
        }
        let state = cache.state.lock().unwrap();
        assert!(state.seen.len() <= 10, "len was {}", state.seen.len());
    }
}
