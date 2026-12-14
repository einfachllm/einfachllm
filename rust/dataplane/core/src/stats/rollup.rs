//! The rollup read path: every cost and stats aggregate
//! answered from `usage_rollup_hourly` for the hours the aggregator has
//! closed, and from `usage_logs` for everything else.
//!
//! The merge is **exact, not approximate**. A window is split at the
//! watermark: whole hours inside `[ceil_hour(since), min(mark,
//! floor_hour(until)))` come from the rollup, the partial boundary hours and
//! the un-rolled tail from raw rows, and the two are added as *sums* — which
//! is why the rollup stores `latency_ms_sum` / `ttft_count` rather than
//! averages. Averaging is the last step, over the merged sums, so a window
//! that straddles the watermark cannot average an average.
//!
//! Three details are load-bearing and easy to lose:
//!
//! * **`""` is the rollup's NULL sentinel.** The raw side excludes NULL
//!   groups (`column IS NOT NULL`); the rollup side must exclude `''` or a
//!   group would appear or vanish exactly at the watermark boundary.
//! * **`requests` counts successes only** in the summary, the timeseries and
//!   the grouped series — errors are their own figure — but `_top_usage` is
//!   already success-filtered, so there it is the whole count.
//! * **The rollup does not carry `api_key_id` or `user_id`.** A per-key or
//!   per-member scope falls back to the raw query wholesale; so do minute
//!   buckets, which the rollup (closed hours only) cannot answer.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};

use crate::auth::{Db, RowLike};

/// The single watermark row the usage aggregator maintains.
pub const WATERMARK_NAME: &str = "usage_hourly";
/// The rollup's bucket key: a lexically-ordered UTC string, compared as text.
const BUCKET_FMT: &str = "%Y-%m-%d %H:00";

/// `_fmt`: an instant as a rollup bucket key.
pub fn fmt_bucket(at: DateTime<Utc>) -> String {
    at.format(BUCKET_FMT).to_string()
}

/// `_parse`: a bucket key back to its instant. The stored form is
/// `%Y-%m-%d %H:00`, which `_parse` reads with `%Y-%m-%d %H:%M`.
fn parse_bucket(raw: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M")
        .ok()
        .and_then(|naive| Utc.from_utc_datetime(&naive).into())
}

fn floor_hour(at: DateTime<Utc>) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(at.year(), at.month(), at.day(), at.hour(), 0, 0)
        .single()
        .unwrap_or(at)
}

fn ceil_hour(at: DateTime<Utc>) -> DateTime<Utc> {
    let floored = floor_hour(at);
    if floored == at {
        floored
    } else {
        floored + Duration::hours(1)
    }
}

/// `watermark()`: how far the aggregator has closed, or `None` when it has
/// never run (rollup disabled, or the first cycle still pending) — in which
/// case every read falls back to raw.
pub async fn watermark(db: &Db) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let sql = format!("SELECT watermark FROM rollup_watermarks WHERE name = '{WATERMARK_NAME}'");
    let rows = crate::dbx::all_rows(db, &sql).await?;
    Ok(rows
        .first()
        .and_then(|row| row.opt_string("watermark"))
        .as_deref()
        .and_then(parse_bucket))
}

/// One raw range of a split: `[lo, hi)`, either bound open.
pub type RawRange = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);

/// A window split at the watermark. `rollup_hi == None` means no rollup part
/// at all and the whole window reads raw.
#[derive(Debug, PartialEq)]
pub struct Split {
    pub rollup_lo: Option<DateTime<Utc>>,
    pub rollup_hi: Option<DateTime<Utc>>,
    pub raw_ranges: Vec<RawRange>,
}

impl Split {
    /// The whole window read raw — what a deployment with no watermark gets.
    pub fn all_raw(since: Option<DateTime<Utc>>, until: Option<DateTime<Utc>>) -> Self {
        Split {
            rollup_lo: None,
            rollup_hi: None,
            raw_ranges: vec![(since, until)],
        }
    }
}

/// `_split`.
pub fn split(
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    mark: DateTime<Utc>,
) -> Split {
    let lo = since.map(ceil_hour);
    let hi = match until {
        Some(until) => mark.min(floor_hour(until)),
        None => mark,
    };
    if let Some(lo) = lo {
        if hi <= lo {
            return Split::all_raw(since, until);
        }
    }
    let mut raw: Vec<RawRange> = Vec::new();
    if let (Some(since), Some(lo)) = (since, lo) {
        if since < lo {
            raw.push((Some(since), Some(lo))); // partial leading hour
        }
    }
    match until {
        None => raw.push((Some(hi), None)), // partial trailing hour + un-rolled tail
        Some(until) if hi < until => raw.push((Some(hi), Some(until))),
        Some(_) => {}
    }
    Split {
        rollup_lo: lo,
        rollup_hi: Some(hi),
        raw_ranges: raw,
    }
}

/// `_EMPTY_SUMS`: the mergeable form of the summary's aggregates — sums and
/// counts only, so two parts add.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Sums {
    pub requests: i64,
    pub tokens: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cached_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost: f64,
    pub tool_calls: i64,
    pub latency_sum: f64,
    pub ttft_sum: f64,
    pub ttft_count: i64,
    pub local_savings: f64,
    pub tokens_local: i64,
    pub tokens_cloud: i64,
    pub errors: i64,
    pub response_cache_hits: i64,
    pub response_cache_saved_tokens: i64,
    pub response_cache_saved_cost: f64,
}

impl Sums {
    fn add(&mut self, other: &Sums) {
        self.requests += other.requests;
        self.tokens += other.tokens;
        self.tokens_in += other.tokens_in;
        self.tokens_out += other.tokens_out;
        self.cached_tokens += other.cached_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
        self.reasoning_tokens += other.reasoning_tokens;
        self.cost += other.cost;
        self.tool_calls += other.tool_calls;
        self.latency_sum += other.latency_sum;
        self.ttft_sum += other.ttft_sum;
        self.ttft_count += other.ttft_count;
        self.local_savings += other.local_savings;
        self.tokens_local += other.tokens_local;
        self.tokens_cloud += other.tokens_cloud;
        self.errors += other.errors;
        self.response_cache_hits += other.response_cache_hits;
        self.response_cache_saved_tokens += other.response_cache_saved_tokens;
        self.response_cache_saved_cost += other.response_cache_saved_cost;
    }

    fn from_row(row: &dyn RowLike) -> Sums {
        Sums {
            requests: row.opt_i64("requests").unwrap_or(0),
            tokens: row.opt_i64("tokens").unwrap_or(0),
            tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
            tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
            cached_tokens: row.opt_i64("cached_tokens").unwrap_or(0),
            cache_write_tokens: row.opt_i64("cache_write_tokens").unwrap_or(0),
            reasoning_tokens: row.opt_i64("reasoning_tokens").unwrap_or(0),
            cost: row.opt_f64("cost").unwrap_or(0.0),
            tool_calls: row.opt_i64("tool_calls").unwrap_or(0),
            latency_sum: row.opt_f64("latency_sum").unwrap_or(0.0),
            ttft_sum: row.opt_f64("ttft_sum").unwrap_or(0.0),
            ttft_count: row.opt_i64("ttft_count").unwrap_or(0),
            local_savings: row.opt_f64("local_savings").unwrap_or(0.0),
            tokens_local: row.opt_i64("tokens_local").unwrap_or(0),
            tokens_cloud: row.opt_i64("tokens_cloud").unwrap_or(0),
            errors: row.opt_i64("errors").unwrap_or(0),
            response_cache_hits: row.opt_i64("response_cache_hits").unwrap_or(0),
            response_cache_saved_tokens: row.opt_i64("response_cache_saved_tokens").unwrap_or(0),
            response_cache_saved_cost: row.opt_f64("response_cache_saved_cost").unwrap_or(0.0),
        }
    }

    /// The summary's nineteen fields, averaged last: `avg_latency_ms` over the
    /// success count, `avg_ttft_ms` over the rows that carried a TTFT.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "requests": self.requests,
            "tokens": self.tokens,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "cached_tokens": self.cached_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cost": self.cost,
            "tool_calls": self.tool_calls,
            "avg_latency_ms": if self.requests > 0 {
                self.latency_sum / self.requests as f64
            } else {
                0.0
            },
            "avg_ttft_ms": if self.ttft_count > 0 {
                self.ttft_sum / self.ttft_count as f64
            } else {
                0.0
            },
            "local_savings": self.local_savings,
            "tokens_local": self.tokens_local,
            "tokens_cloud": self.tokens_cloud,
            "errors": self.errors,
            "error_rate": super::error_rate(self.requests, self.errors),
            "response_cache_hits": self.response_cache_hits,
            "response_cache_saved_tokens": self.response_cache_saved_tokens,
            "response_cache_saved_cost": self.response_cache_saved_cost,
        })
    }
}

/// The raw-side window predicate for one part of a split.
fn raw_window(db: &Db, lo: Option<DateTime<Utc>>, hi: Option<DateTime<Utc>>) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(lo) = lo {
        parts.push(format!(
            "usage_logs.ts >= {}",
            super::lit(&super::windows::sql_instant(db, lo))
        ));
    }
    if let Some(hi) = hi {
        parts.push(format!(
            "usage_logs.ts < {}",
            super::lit(&super::windows::sql_instant(db, hi))
        ));
    }
    parts
}

/// `_rollup_range`: the rollup's bucket predicate, a text comparison.
fn rollup_window(lo: Option<DateTime<Utc>>, hi: DateTime<Utc>) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(lo) = lo {
        parts.push(format!("r.bucket >= {}", super::lit(&fmt_bucket(lo))));
    }
    parts.push(format!("r.bucket < {}", super::lit(&fmt_bucket(hi))));
    parts
}

fn where_clause(parts: &[String]) -> String {
    if parts.is_empty() {
        "1 = 1".to_owned()
    } else {
        parts.join(" AND ")
    }
}

/// `_raw_summary_sums`. Note the two deliberate differences from
/// `queries.summary`'s SQL: `latency` is a **sum over successes** rather than
/// an average, and `ttft` is a sum plus a count, so the parts can be merged.
fn raw_summary_sql(db: &Db, filters: &[String]) -> String {
    let mut parts = vec![super::is_served(db).to_owned()];
    parts.extend(filters.iter().cloned());
    format!(
        "SELECT \
         coalesce(sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END), 0) AS requests, \
         coalesce(sum(usage_logs.tokens_in + usage_logs.tokens_out), 0) AS tokens, \
         coalesce(sum(usage_logs.tokens_in), 0) AS tokens_in, \
         coalesce(sum(usage_logs.tokens_out), 0) AS tokens_out, \
         coalesce(sum(usage_logs.cached_tokens), 0) AS cached_tokens, \
         coalesce(sum(usage_logs.cache_write_tokens), 0) AS cache_write_tokens, \
         coalesce(sum(usage_logs.reasoning_tokens), 0) AS reasoning_tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         coalesce(sum(usage_logs.tool_call_count), 0) AS tool_calls, \
         CAST(coalesce(sum(CASE WHEN usage_logs.status = 'success' \
           THEN usage_logs.latency_ms ELSE 0.0 END), 0.0) AS DOUBLE PRECISION) AS latency_sum, \
         CAST(coalesce(sum(usage_logs.ttft_ms), 0.0) AS DOUBLE PRECISION) AS ttft_sum, \
         count(usage_logs.ttft_ms) AS ttft_count, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'local' \
           THEN coalesce(usage_logs.reference_cost, 0.0) - usage_logs.cost ELSE 0.0 END), 0.0) \
           AS local_savings, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'local' \
           THEN usage_logs.tokens_in + usage_logs.tokens_out ELSE 0 END), 0) AS tokens_local, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'cloud' \
           THEN usage_logs.tokens_in + usage_logs.tokens_out ELSE 0 END), 0) AS tokens_cloud, \
         coalesce(sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END), 0) AS errors, \
         coalesce(sum({hits}), 0) AS response_cache_hits, \
         CAST(coalesce(sum(usage_logs.response_cache_saved_tokens), 0) AS BIGINT) \
           AS response_cache_saved_tokens, \
         coalesce(sum(usage_logs.response_cache_saved_cost), 0.0) AS response_cache_saved_cost \
         FROM usage_logs WHERE {}",
        where_clause(&parts),
        hits = super::cache_hit_count(db, "usage_logs.response_cache_hit"),
    )
}

/// `_rollup_summary_sums`. The integer aggregates are cast to `BIGINT`
/// because Postgres `sum(bigint)` is `NUMERIC`, which `RowLike` cannot
/// decode; SQLite reads `BIGINT` as its own integer.
fn rollup_summary_sql(filters: &[String]) -> String {
    format!(
        "SELECT \
         CAST(coalesce(sum(CASE WHEN r.status = 'success' THEN r.requests ELSE 0 END), 0) AS BIGINT) AS requests, \
         CAST(coalesce(sum(r.tokens_in + r.tokens_out), 0) AS BIGINT) AS tokens, \
         CAST(coalesce(sum(r.tokens_in), 0) AS BIGINT) AS tokens_in, \
         CAST(coalesce(sum(r.tokens_out), 0) AS BIGINT) AS tokens_out, \
         CAST(coalesce(sum(r.cached_tokens), 0) AS BIGINT) AS cached_tokens, \
         CAST(coalesce(sum(r.cache_write_tokens), 0) AS BIGINT) AS cache_write_tokens, \
         CAST(coalesce(sum(r.reasoning_tokens), 0) AS BIGINT) AS reasoning_tokens, \
         coalesce(sum(r.cost), 0.0) AS cost, \
         CAST(coalesce(sum(r.tool_calls), 0) AS BIGINT) AS tool_calls, \
         coalesce(sum(CASE WHEN r.status = 'success' THEN r.latency_ms_sum ELSE 0.0 END), 0.0) \
           AS latency_sum, \
         coalesce(sum(r.ttft_ms_sum), 0.0) AS ttft_sum, \
         CAST(coalesce(sum(r.ttft_count), 0) AS BIGINT) AS ttft_count, \
         coalesce(sum(r.local_savings), 0.0) AS local_savings, \
         CAST(coalesce(sum(r.tokens_local), 0) AS BIGINT) AS tokens_local, \
         CAST(coalesce(sum(r.tokens_cloud), 0) AS BIGINT) AS tokens_cloud, \
         CAST(coalesce(sum(CASE WHEN r.status = 'error' THEN r.requests ELSE 0 END), 0) AS BIGINT) AS errors, \
         CAST(coalesce(sum(r.response_cache_hits), 0) AS BIGINT) AS response_cache_hits, \
         CAST(coalesce(sum(r.response_cache_saved_tokens), 0) AS BIGINT) \
           AS response_cache_saved_tokens, \
         coalesce(sum(r.response_cache_saved_cost), 0.0) AS response_cache_saved_cost \
         FROM usage_rollup_hourly r WHERE {}",
        where_clause(filters)
    )
}

/// How a caller's visibility is expressed on each side. `raw` restricts
/// `usage_logs`, `rollup` restricts `usage_rollup_hourly`; a scope the rollup
/// cannot express (a key, a member) sets `rollup_capable = false` and the
/// whole read falls back to raw.
#[derive(Clone, Default)]
pub struct Scope {
    pub raw: Vec<String>,
    pub rollup: Vec<String>,
    pub rollup_capable: bool,
}

impl Scope {
    /// Everything, on both sides.
    pub fn everything() -> Scope {
        Scope {
            raw: Vec::new(),
            rollup: Vec::new(),
            rollup_capable: true,
        }
    }

    /// A team-restricted scope: expressible on both sides.
    pub fn teams(team_ids: &[String]) -> Scope {
        Scope {
            raw: vec![super::in_list("usage_logs.team_id", team_ids)],
            rollup: vec![super::in_list("r.team_id", team_ids)],
            rollup_capable: true,
        }
    }

    /// A scope only `usage_logs` carries (a key id, a member's user id).
    pub fn raw_only(raw: Vec<String>) -> Scope {
        Scope {
            raw,
            rollup: Vec::new(),
            rollup_capable: false,
        }
    }
}

/// `rollup.summary`: the nineteen-field summary, rollup-merged.
pub async fn summary(
    db: &Db,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    scope: &Scope,
) -> Result<Sums, sqlx::Error> {
    let split = plan(db, since, until, scope).await?;
    let mut sums = Sums::default();
    if let Some(hi) = split.rollup_hi {
        let mut filters = rollup_window(split.rollup_lo, hi);
        filters.extend(scope.rollup.iter().cloned());
        let rows = crate::dbx::all_rows(db, &rollup_summary_sql(&filters)).await?;
        if let Some(row) = rows.first() {
            sums.add(&Sums::from_row(row.as_ref()));
        }
    }
    for (lo, hi) in &split.raw_ranges {
        let mut filters = raw_window(db, *lo, *hi);
        filters.extend(scope.raw.iter().cloned());
        let rows = crate::dbx::all_rows(db, &raw_summary_sql(db, &filters)).await?;
        if let Some(row) = rows.first() {
            sums.add(&Sums::from_row(row.as_ref()));
        }
    }
    Ok(sums)
}

/// The split a read should use: raw wholesale when the scope is not
/// expressible in the rollup or the aggregator has never run.
async fn plan(
    db: &Db,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    scope: &Scope,
) -> Result<Split, sqlx::Error> {
    if !scope.rollup_capable {
        return Ok(Split::all_raw(since, until));
    }
    match watermark(db).await? {
        Some(mark) => Ok(split(since, until, mark)),
        None => Ok(Split::all_raw(since, until)),
    }
}

/// One timeseries cell's mergeable sums.
#[derive(Debug, Default, Clone)]
pub struct Cell {
    pub requests: i64,
    pub tokens: i64,
    pub cost: f64,
    pub latency_sum: f64,
    pub errors: i64,
}

impl Cell {
    fn add(&mut self, other: &Cell) {
        self.requests += other.requests;
        self.tokens += other.tokens;
        self.cost += other.cost;
        self.latency_sum += other.latency_sum;
        self.errors += other.errors;
    }

    fn from_row(row: &dyn RowLike) -> Cell {
        Cell {
            requests: row.opt_i64("requests").unwrap_or(0),
            tokens: row.opt_i64("tokens").unwrap_or(0),
            cost: row.opt_f64("cost").unwrap_or(0.0),
            latency_sum: row.opt_f64("latency_sum").unwrap_or(0.0),
            errors: row.opt_i64("errors").unwrap_or(0),
        }
    }

    pub fn to_json(&self, bucket: &str) -> serde_json::Value {
        serde_json::json!({
            "bucket": bucket,
            "requests": self.requests,
            "tokens": self.tokens,
            "cost": self.cost,
            "avg_latency_ms": if self.requests > 0 {
                self.latency_sum / self.requests as f64
            } else {
                0.0
            },
            "errors": self.errors,
            "error_rate": super::error_rate(self.requests, self.errors),
        })
    }
}

fn raw_timeseries_sql(db: &Db, bucket: &str, filters: &[String]) -> String {
    let expr = super::bucket_expr(db, bucket);
    let mut parts = vec![super::is_served(db).to_owned()];
    parts.extend(filters.iter().cloned());
    format!(
        "SELECT {expr} AS bucket, \
         coalesce(sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END), 0) AS requests, \
         coalesce(sum(usage_logs.tokens_in + usage_logs.tokens_out), 0) AS tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         CAST(coalesce(sum(CASE WHEN usage_logs.status = 'success' \
           THEN usage_logs.latency_ms ELSE 0.0 END), 0.0) AS DOUBLE PRECISION) AS latency_sum, \
         coalesce(sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END), 0) AS errors \
         FROM usage_logs WHERE {} GROUP BY {expr}",
        where_clause(&parts)
    )
}

/// The rollup's bucket key at the requested granularity. An hour bucket is
/// the stored key; a day bucket is its first ten characters, which is why the
/// key format is lexically sortable.
fn rollup_bucket_expr(bucket: &str) -> &'static str {
    if bucket == "hour" {
        "r.bucket"
    } else {
        "substr(r.bucket, 1, 10)"
    }
}

fn rollup_timeseries_sql(bucket: &str, filters: &[String]) -> String {
    let expr = rollup_bucket_expr(bucket);
    format!(
        "SELECT {expr} AS bucket, \
         CAST(coalesce(sum(CASE WHEN r.status = 'success' THEN r.requests ELSE 0 END), 0) AS BIGINT) AS requests, \
         CAST(coalesce(sum(r.tokens_in + r.tokens_out), 0) AS BIGINT) AS tokens, \
         coalesce(sum(r.cost), 0.0) AS cost, \
         coalesce(sum(CASE WHEN r.status = 'success' THEN r.latency_ms_sum ELSE 0.0 END), 0.0) \
           AS latency_sum, \
         CAST(coalesce(sum(CASE WHEN r.status = 'error' THEN r.requests ELSE 0 END), 0) AS BIGINT) AS errors \
         FROM usage_rollup_hourly r WHERE {} GROUP BY {expr}",
        where_clause(filters)
    )
}

/// `rollup.timeseries`: per-bucket cells, oldest first. Minute buckets read
/// raw wholesale — the rollup holds closed hours only.
pub async fn timeseries(
    db: &Db,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    bucket: &str,
    scope: &Scope,
) -> Result<Vec<(String, Cell)>, sqlx::Error> {
    let split = if bucket == "minute" {
        Split::all_raw(since, until)
    } else {
        plan(db, since, until, scope).await?
    };
    let mut merged: BTreeMap<String, Cell> = BTreeMap::new();
    if let Some(hi) = split.rollup_hi {
        let mut filters = rollup_window(split.rollup_lo, hi);
        filters.extend(scope.rollup.iter().cloned());
        for row in crate::dbx::all_rows(db, &rollup_timeseries_sql(bucket, &filters)).await? {
            merged
                .entry(row.string_("bucket"))
                .or_default()
                .add(&Cell::from_row(row.as_ref()));
        }
    }
    for (lo, hi) in &split.raw_ranges {
        let mut filters = raw_window(db, *lo, *hi);
        filters.extend(scope.raw.iter().cloned());
        for row in crate::dbx::all_rows(db, &raw_timeseries_sql(db, bucket, &filters)).await? {
            merged
                .entry(row.string_("bucket"))
                .or_default()
                .add(&Cell::from_row(row.as_ref()));
        }
    }
    Ok(merged.into_iter().collect())
}

/// One top-N group's mergeable sums.
#[derive(Debug, Default, Clone)]
pub struct TopSums {
    pub requests: i64,
    pub tokens: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cached_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost: f64,
    pub latency_sum: f64,
    pub ttft_sum: f64,
    pub ttft_count: i64,
}

impl TopSums {
    fn add(&mut self, other: &TopSums) {
        self.requests += other.requests;
        self.tokens += other.tokens;
        self.tokens_in += other.tokens_in;
        self.tokens_out += other.tokens_out;
        self.cached_tokens += other.cached_tokens;
        self.cache_write_tokens += other.cache_write_tokens;
        self.reasoning_tokens += other.reasoning_tokens;
        self.cost += other.cost;
        self.latency_sum += other.latency_sum;
        self.ttft_sum += other.ttft_sum;
        self.ttft_count += other.ttft_count;
    }

    fn from_row(row: &dyn RowLike) -> TopSums {
        TopSums {
            requests: row.opt_i64("requests").unwrap_or(0),
            tokens: row.opt_i64("tokens").unwrap_or(0),
            tokens_in: row.opt_i64("tokens_in").unwrap_or(0),
            tokens_out: row.opt_i64("tokens_out").unwrap_or(0),
            cached_tokens: row.opt_i64("cached_tokens").unwrap_or(0),
            cache_write_tokens: row.opt_i64("cache_write_tokens").unwrap_or(0),
            reasoning_tokens: row.opt_i64("reasoning_tokens").unwrap_or(0),
            cost: row.opt_f64("cost").unwrap_or(0.0),
            latency_sum: row.opt_f64("latency_sum").unwrap_or(0.0),
            ttft_sum: row.opt_f64("ttft_sum").unwrap_or(0.0),
            ttft_count: row.opt_i64("ttft_count").unwrap_or(0),
        }
    }

    pub fn to_json(&self, key: &str, group: &str) -> serde_json::Value {
        serde_json::json!({
            key: group,
            "requests": self.requests,
            "tokens": self.tokens,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "cached_tokens": self.cached_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cost": self.cost,
            "avg_latency_ms": if self.requests > 0 {
                self.latency_sum / self.requests as f64
            } else {
                0.0
            },
            "avg_ttft_ms": if self.ttft_count > 0 {
                self.ttft_sum / self.ttft_count as f64
            } else {
                0.0
            },
        })
    }
}

fn raw_top_sql(db: &Db, column: &str, filters: &[String]) -> String {
    let mut parts = vec![
        format!("{column} IS NOT NULL"),
        "usage_logs.status = 'success'".to_owned(),
        super::is_served(db).to_owned(),
    ];
    parts.extend(filters.iter().cloned());
    format!(
        "SELECT {column} AS grp, count(usage_logs.id) AS requests, \
         coalesce(sum(usage_logs.tokens_in + usage_logs.tokens_out), 0) AS tokens, \
         coalesce(sum(usage_logs.tokens_in), 0) AS tokens_in, \
         coalesce(sum(usage_logs.tokens_out), 0) AS tokens_out, \
         coalesce(sum(usage_logs.cached_tokens), 0) AS cached_tokens, \
         coalesce(sum(usage_logs.cache_write_tokens), 0) AS cache_write_tokens, \
         coalesce(sum(usage_logs.reasoning_tokens), 0) AS reasoning_tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         CAST(coalesce(sum(usage_logs.latency_ms), 0.0) AS DOUBLE PRECISION) AS latency_sum, \
         CAST(coalesce(sum(usage_logs.ttft_ms), 0.0) AS DOUBLE PRECISION) AS ttft_sum, \
         count(usage_logs.ttft_ms) AS ttft_count \
         FROM usage_logs WHERE {} GROUP BY {column}",
        where_clause(&parts)
    )
}

fn rollup_top_sql(column: &str, filters: &[String]) -> String {
    // `''` is the rollup's NULL sentinel: excluding it here is what makes the
    // group set identical either side of the watermark.
    let mut parts = vec![format!("{column} != ''"), "r.status = 'success'".to_owned()];
    parts.extend(filters.iter().cloned());
    format!(
        "SELECT {column} AS grp, \
         CAST(coalesce(sum(r.requests), 0) AS BIGINT) AS requests, \
         CAST(coalesce(sum(r.tokens_in + r.tokens_out), 0) AS BIGINT) AS tokens, \
         CAST(coalesce(sum(r.tokens_in), 0) AS BIGINT) AS tokens_in, \
         CAST(coalesce(sum(r.tokens_out), 0) AS BIGINT) AS tokens_out, \
         CAST(coalesce(sum(r.cached_tokens), 0) AS BIGINT) AS cached_tokens, \
         CAST(coalesce(sum(r.cache_write_tokens), 0) AS BIGINT) AS cache_write_tokens, \
         CAST(coalesce(sum(r.reasoning_tokens), 0) AS BIGINT) AS reasoning_tokens, \
         coalesce(sum(r.cost), 0.0) AS cost, \
         coalesce(sum(r.latency_ms_sum), 0.0) AS latency_sum, \
         coalesce(sum(r.ttft_ms_sum), 0.0) AS ttft_sum, \
         CAST(coalesce(sum(r.ttft_count), 0) AS BIGINT) AS ttft_count \
         FROM usage_rollup_hourly r WHERE {} GROUP BY {column}",
        where_clause(&parts)
    )
}

/// `_top_usage`: the merged groups, highest `requests` first, capped at
/// `limit`.
///
/// Ties are ordered by group name (the merge map is sorted, the sort stable).
pub async fn top_usage(
    db: &Db,
    raw_column: &str,
    rollup_column: &str,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: i64,
    scope: &Scope,
) -> Result<Vec<(String, TopSums)>, sqlx::Error> {
    let split = plan(db, since, until, scope).await?;
    let mut merged: BTreeMap<String, TopSums> = BTreeMap::new();
    if let Some(hi) = split.rollup_hi {
        let mut filters = rollup_window(split.rollup_lo, hi);
        filters.extend(scope.rollup.iter().cloned());
        for row in crate::dbx::all_rows(db, &rollup_top_sql(rollup_column, &filters)).await? {
            merged
                .entry(row.string_("grp"))
                .or_default()
                .add(&TopSums::from_row(row.as_ref()));
        }
    }
    for (lo, hi) in &split.raw_ranges {
        let mut filters = raw_window(db, *lo, *hi);
        filters.extend(scope.raw.iter().cloned());
        for row in crate::dbx::all_rows(db, &raw_top_sql(db, raw_column, &filters)).await? {
            merged
                .entry(row.string_("grp"))
                .or_default()
                .add(&TopSums::from_row(row.as_ref()));
        }
    }
    let mut top: Vec<(String, TopSums)> = merged.into_iter().collect();
    top.sort_by_key(|entry| std::cmp::Reverse(entry.1.requests));
    top.truncate(limit.max(0) as usize);
    Ok(top)
}

// --------------------------------------------------------------------------- //
// grouped series (`grouped_series`) — the stacked dashboard charts
// --------------------------------------------------------------------------- //

/// A metric's summable expression on each side. `requests` counts successes
/// only, deliberately matching `timeseries` — every other metric sums over
/// all served rows. A grouped series that summed differently from the totals
/// it is subtracted from would make `other` negative.
pub fn series_metric(metric: &str) -> Option<(&'static str, &'static str)> {
    Some(match metric {
        "requests" => (
            "CAST(sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END) AS BIGINT)",
            "CAST(sum(CASE WHEN r.status = 'success' THEN r.requests ELSE 0 END) AS BIGINT)",
        ),
        "tokens" => (
            "CAST(sum(usage_logs.tokens_in + usage_logs.tokens_out) AS BIGINT)",
            "CAST(sum(r.tokens_in + r.tokens_out) AS BIGINT)",
        ),
        "cost" => ("sum(usage_logs.cost)", "sum(r.cost)"),
        "tokens_in" => (
            "CAST(sum(usage_logs.tokens_in) AS BIGINT)",
            "CAST(sum(r.tokens_in) AS BIGINT)",
        ),
        "tokens_out" => (
            "CAST(sum(usage_logs.tokens_out) AS BIGINT)",
            "CAST(sum(r.tokens_out) AS BIGINT)",
        ),
        "cached_tokens" => (
            "CAST(sum(usage_logs.cached_tokens) AS BIGINT)",
            "CAST(sum(r.cached_tokens) AS BIGINT)",
        ),
        "cache_write_tokens" => (
            "CAST(sum(usage_logs.cache_write_tokens) AS BIGINT)",
            "CAST(sum(r.cache_write_tokens) AS BIGINT)",
        ),
        "reasoning_tokens" => (
            "CAST(sum(usage_logs.reasoning_tokens) AS BIGINT)",
            "CAST(sum(r.reasoning_tokens) AS BIGINT)",
        ),
        _ => return None,
    })
}

/// A group dimension's column on each side.
pub fn series_group(group_by: &str) -> Option<(&'static str, &'static str)> {
    match group_by {
        "model" => Some(("usage_logs.model", "r.model")),
        "provider" => Some(("usage_logs.provider_id", "r.provider_id")),
        "team" => Some(("usage_logs.team_id", "r.team_id")),
        _ => None,
    }
}

/// A stacked chart is buckets x series cells. `resolve_bucket` bounds the
/// bucket count on its own; this bounds the product, so a fine bucket and a
/// wide series cap cannot combine into a response nobody can render.
pub const MAX_SERIES_CELLS: usize = 20_000;

/// `_series_group_totals`: the window total per group, with no bucket
/// dimension — used to pick the top-N series before the far wider bucketed
/// query runs.
async fn series_group_totals(
    db: &Db,
    metric: &str,
    group_by: &str,
    split: &Split,
    scope: &Scope,
) -> Result<BTreeMap<String, f64>, sqlx::Error> {
    let (raw_metric, rollup_metric) = series_metric(metric).expect("validated metric");
    let (raw_col, rollup_col) = series_group(group_by).expect("validated group");
    let mut totals: BTreeMap<String, f64> = BTreeMap::new();
    if let Some(hi) = split.rollup_hi {
        let mut filters = rollup_window(split.rollup_lo, hi);
        filters.extend(scope.rollup.iter().cloned());
        // `''` is the rollup's NULL sentinel; excluding it matches the raw
        // side's IS NOT NULL, so a group cannot appear or vanish at the
        // watermark boundary.
        filters.push(format!("{rollup_col} != ''"));
        let sql = format!(
            "SELECT {rollup_col} AS grp, coalesce({rollup_metric}, 0) AS value              FROM usage_rollup_hourly r WHERE {} GROUP BY {rollup_col}",
            where_clause(&filters)
        );
        for row in crate::dbx::all_rows(db, &sql).await? {
            *totals.entry(row.string_("grp")).or_default() += row.opt_f64("value").unwrap_or(0.0);
        }
    }
    for (lo, hi) in &split.raw_ranges {
        let mut filters = vec![super::is_served(db).to_owned()];
        filters.extend(raw_window(db, *lo, *hi));
        filters.extend(scope.raw.iter().cloned());
        filters.push(format!("{raw_col} IS NOT NULL"));
        let sql = format!(
            "SELECT {raw_col} AS grp, coalesce({raw_metric}, 0) AS value              FROM usage_logs WHERE {} GROUP BY {raw_col}",
            where_clause(&filters)
        );
        for row in crate::dbx::all_rows(db, &sql).await? {
            *totals.entry(row.string_("grp")).or_default() += row.opt_f64("value").unwrap_or(0.0);
        }
    }
    Ok(totals)
}

/// `_series_cells`: per-(bucket, group) metric sums. `group_by = None`
/// returns per-bucket totals under the group key `""` — the same code path,
/// so a chart's `other` band can never diverge from its series.
async fn series_cells(
    db: &Db,
    metric: &str,
    group_by: Option<&str>,
    keys: Option<&[String]>,
    bucket: &str,
    split: &Split,
    scope: &Scope,
) -> Result<BTreeMap<(String, String), f64>, sqlx::Error> {
    let (raw_metric, rollup_metric) = series_metric(metric).expect("validated metric");
    let mut cells: BTreeMap<(String, String), f64> = BTreeMap::new();

    if let Some(hi) = split.rollup_hi {
        let mut filters = rollup_window(split.rollup_lo, hi);
        filters.extend(scope.rollup.iter().cloned());
        let key_expr = rollup_bucket_expr(bucket);
        let sql = match group_by.and_then(series_group) {
            Some((_, col)) => {
                filters.push(format!("{col} != ''"));
                if let Some(keys) = keys {
                    filters.push(super::in_list(col, keys));
                }
                format!(
                    "SELECT {key_expr} AS bucket, {col} AS grp,                      coalesce({rollup_metric}, 0) AS value FROM usage_rollup_hourly r                      WHERE {} GROUP BY {key_expr}, {col}",
                    where_clause(&filters)
                )
            }
            None => format!(
                "SELECT {key_expr} AS bucket, '' AS grp, coalesce({rollup_metric}, 0) AS value                  FROM usage_rollup_hourly r WHERE {} GROUP BY {key_expr}",
                where_clause(&filters)
            ),
        };
        for row in crate::dbx::all_rows(db, &sql).await? {
            *cells
                .entry((row.string_("bucket"), row.string_("grp")))
                .or_default() += row.opt_f64("value").unwrap_or(0.0);
        }
    }

    for (lo, hi) in &split.raw_ranges {
        let mut filters = vec![super::is_served(db).to_owned()];
        filters.extend(raw_window(db, *lo, *hi));
        filters.extend(scope.raw.iter().cloned());
        let key_expr = super::bucket_expr(db, bucket);
        let sql = match group_by.and_then(series_group) {
            Some((col, _)) => {
                filters.push(format!("{col} IS NOT NULL"));
                if let Some(keys) = keys {
                    filters.push(super::in_list(col, keys));
                }
                format!(
                    "SELECT {key_expr} AS bucket, {col} AS grp,                      coalesce({raw_metric}, 0) AS value FROM usage_logs                      WHERE {} GROUP BY {key_expr}, {col}",
                    where_clause(&filters)
                )
            }
            None => format!(
                "SELECT {key_expr} AS bucket, '' AS grp, coalesce({raw_metric}, 0) AS value                  FROM usage_logs WHERE {} GROUP BY {key_expr}",
                where_clause(&filters)
            ),
        };
        for row in crate::dbx::all_rows(db, &sql).await? {
            *cells
                .entry((row.string_("bucket"), row.string_("grp")))
                .or_default() += row.opt_f64("value").unwrap_or(0.0);
        }
    }
    Ok(cells)
}

/// What a stacked-chart request asks for, past its window and scope.
pub struct SeriesQuery<'a> {
    pub bucket: &'a str,
    pub group_by: &'a str,
    pub metric: &'a str,
    pub limit: i64,
}

/// `grouped_series`: one metric, bucketed and split into the top-`limit`
/// groups plus an `other` band.
///
/// `other` is the per-bucket total minus the plotted series rather than a
/// third grouped query, so the band can never disagree with the totals — and,
/// because both halves come from `series_cells` with identical filters, it
/// can never go meaningfully negative either. Buckets are dense: a bucket with
/// traffic in any group is present in every series, so a caller can index the
/// arrays positionally.
pub async fn grouped_series(
    db: &Db,
    window: (Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    q: &SeriesQuery<'_>,
    scope: &Scope,
) -> Result<Result<serde_json::Value, String>, sqlx::Error> {
    let (since, until) = window;
    let SeriesQuery {
        bucket,
        group_by,
        metric,
        limit,
    } = *q;
    if series_metric(metric).is_none() {
        return Ok(Err(format!(
            "unknown metric {}",
            crate::textfmt::quote(metric)
        )));
    }
    if series_group(group_by).is_none() {
        return Ok(Err(format!(
            "unknown group_by {}",
            crate::textfmt::quote(group_by)
        )));
    }
    // Minute buckets are the live-tail view; the rollup holds closed hours
    // only, so they read raw wholesale — the same discipline as `timeseries`.
    let split = if bucket == "minute" {
        Split::all_raw(since, until)
    } else {
        plan(db, since, until, scope).await?
    };

    let totals = series_group_totals(db, metric, group_by, &split, scope).await?;
    // Secondary sort on the key: with tied totals the order — and therefore
    // the ink each series is drawn in — would otherwise vary between
    // refreshes and between dialects, so a model could change colour on a
    // reload.
    let mut ranked: Vec<(String, f64)> = totals.into_iter().collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked.truncate(limit.max(0) as usize);
    let keys: Vec<String> = ranked.into_iter().map(|(group, _)| group).collect();

    let total_cells = series_cells(db, metric, None, None, bucket, &split, scope).await?;
    let buckets: Vec<String> = {
        let mut labels: Vec<String> = total_cells.keys().map(|(label, _)| label.clone()).collect();
        labels.dedup();
        labels
    };
    if buckets.len() * (keys.len() + 1) > MAX_SERIES_CELLS {
        return Ok(Err(format!(
            "bucket {} with {limit} series is too fine for this window              ({} buckets); widen the bucket or lower the limit",
            crate::textfmt::quote(bucket),
            buckets.len()
        )));
    }
    let series_cells_map = if keys.is_empty() {
        BTreeMap::new()
    } else {
        series_cells(
            db,
            metric,
            Some(group_by),
            Some(&keys),
            bucket,
            &split,
            scope,
        )
        .await?
    };

    let mut series = Vec::new();
    let mut plotted = vec![0.0f64; buckets.len()];
    for group in &keys {
        let values: Vec<f64> = buckets
            .iter()
            .map(|label| {
                *series_cells_map
                    .get(&(label.clone(), group.clone()))
                    .unwrap_or(&0.0)
            })
            .collect();
        for (i, value) in values.iter().enumerate() {
            plotted[i] += value;
        }
        let total: f64 = values.iter().sum();
        series.push(serde_json::json!({
            "key": group, "values": values, "total": total
        }));
    }
    // Float sums of the same rows in a different order can leave a negative
    // dust value; clamp so a stacked band never renders below the baseline.
    let other_values: Vec<f64> = buckets
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let total = *total_cells
                .get(&(label.clone(), String::new()))
                .unwrap_or(&0.0);
            let value = total - plotted[i];
            if value > 1e-9 {
                value
            } else {
                0.0
            }
        })
        .collect();
    let other = if other_values.iter().any(|v| *v != 0.0) {
        let total: f64 = other_values.iter().sum();
        serde_json::json!({"key": "other", "values": other_values, "total": total})
    } else {
        serde_json::Value::Null
    };
    Ok(Ok(serde_json::json!({
        "bucket": bucket,
        "group_by": group_by,
        "metric": metric,
        "buckets": buckets,
        "series": series,
        "other": other,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn split_carves_the_partial_hours_out_of_the_rollup() {
        let mark = at("2026-03-02T12:00:00Z");
        // A window starting mid-hour: the leading partial hour reads raw, the
        // whole hours from the rollup, and the tail past the watermark raw.
        let s = split(Some(at("2026-03-02T09:30:00Z")), None, mark);
        assert_eq!(s.rollup_lo, Some(at("2026-03-02T10:00:00Z")));
        assert_eq!(s.rollup_hi, Some(mark));
        assert_eq!(
            s.raw_ranges,
            vec![
                (
                    Some(at("2026-03-02T09:30:00Z")),
                    Some(at("2026-03-02T10:00:00Z"))
                ),
                (Some(mark), None),
            ]
        );
    }

    #[test]
    fn a_window_inside_one_hour_reads_raw_whole() {
        let mark = at("2026-03-02T12:00:00Z");
        let s = split(
            Some(at("2026-03-02T09:10:00Z")),
            Some(at("2026-03-02T09:50:00Z")),
            mark,
        );
        assert_eq!(s.rollup_hi, None);
        assert_eq!(
            s.raw_ranges,
            vec![(
                Some(at("2026-03-02T09:10:00Z")),
                Some(at("2026-03-02T09:50:00Z"))
            )]
        );
    }

    #[test]
    fn an_hour_aligned_window_needs_no_raw_part() {
        let mark = at("2026-03-02T12:00:00Z");
        let s = split(
            Some(at("2026-03-02T09:00:00Z")),
            Some(at("2026-03-02T11:00:00Z")),
            mark,
        );
        assert_eq!(s.rollup_lo, Some(at("2026-03-02T09:00:00Z")));
        assert_eq!(s.rollup_hi, Some(at("2026-03-02T11:00:00Z")));
        assert!(s.raw_ranges.is_empty());
    }

    #[test]
    fn a_window_entirely_past_the_watermark_reads_raw() {
        let mark = at("2026-03-02T12:00:00Z");
        let s = split(Some(at("2026-03-02T13:00:00Z")), None, mark);
        assert_eq!(s.rollup_hi, None);
        assert_eq!(s.raw_ranges, vec![(Some(at("2026-03-02T13:00:00Z")), None)]);
    }

    #[test]
    fn all_time_reads_the_rollup_up_to_the_watermark() {
        let mark = at("2026-03-02T12:00:00Z");
        let s = split(None, None, mark);
        assert_eq!(s.rollup_lo, None);
        assert_eq!(s.rollup_hi, Some(mark));
        assert_eq!(s.raw_ranges, vec![(Some(mark), None)]);
    }

    #[test]
    fn bucket_keys_round_trip() {
        let at = at("2026-03-02T09:41:07Z");
        assert_eq!(fmt_bucket(at), "2026-03-02 09:00");
        assert_eq!(parse_bucket("2026-03-02 09:00"), Some(floor_hour(at)));
        // A day bucket is the key's first ten characters, so the format has
        // to be lexically sortable for `substr` to group correctly.
        assert_eq!(&fmt_bucket(at)[..10], "2026-03-02");
    }

    /// Postgres `sum(bigint)` is `NUMERIC`, which `RowLike` cannot decode.
    /// Every rollup integer aggregate must therefore be cast to a type the
    /// row mapping reads (SQLite treats the cast as its native integer).
    #[test]
    fn rollup_integer_aggregates_are_cast_for_postgres_sum_types() {
        let summary = rollup_summary_sql(&[]);
        for column in [
            "requests",
            "tokens",
            "tokens_in",
            "tokens_out",
            "cached_tokens",
            "cache_write_tokens",
            "reasoning_tokens",
            "tool_calls",
            "ttft_count",
            "tokens_local",
            "tokens_cloud",
            "errors",
            "response_cache_hits",
            "response_cache_saved_tokens",
        ] {
            assert!(
                summary.contains(&format!("AS BIGINT) AS {column}")),
                "summary.{column} is not cast to BIGINT: {summary}"
            );
        }

        let timeseries = rollup_timeseries_sql("hour", &[]);
        for column in ["requests", "tokens", "errors"] {
            assert!(
                timeseries.contains(&format!("AS BIGINT) AS {column}")),
                "timeseries.{column} is not cast to BIGINT: {timeseries}"
            );
        }

        let top = rollup_top_sql("r.model", &[]);
        for column in [
            "requests",
            "tokens",
            "tokens_in",
            "tokens_out",
            "cached_tokens",
            "cache_write_tokens",
            "reasoning_tokens",
            "ttft_count",
        ] {
            assert!(
                top.contains(&format!("AS BIGINT) AS {column}")),
                "top.{column} is not cast to BIGINT: {top}"
            );
        }

        for metric in [
            "requests",
            "tokens",
            "tokens_in",
            "tokens_out",
            "cached_tokens",
            "cache_write_tokens",
            "reasoning_tokens",
        ] {
            let (raw, rollup) = series_metric(metric).expect("known metric");
            assert!(raw.contains("AS BIGINT"), "series {metric} raw: {raw}");
            assert!(
                rollup.contains("AS BIGINT"),
                "series {metric} rollup: {rollup}"
            );
        }
    }
}
