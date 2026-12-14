//! The usage rollup aggregator:
//! folds closed hours of served usage into `usage_rollup_hourly`, each hour
//! exactly once, in the same transaction that advances the watermark the
//! read path in [`super::rollup`] splits at.
//!
//! Runs at startup and then every `interval`; `lag` keeps a safety margin
//! behind now, since the usage writer flushes asynchronously and an hour is
//! rolled up only once stragglers have had time to land (the raw tail serves
//! reads meanwhile, so nothing goes missing). Backfill-safe: the first run
//! starts at the earliest raw row and works forward in 24-hour steps, one
//! transaction each, so years of history never become one giant
//! transaction. Every step re-takes the gateway's non-blocking advisory
//! lock and re-reads the watermark, so pods cooperate instead of racing;
//! SQLite takes no lock — there is one writer. Raw rows are left in place
//! (retention owns deletion); the rollup is a query accelerator, not a data
//! mover.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};

use super::rollup::{fmt_bucket, WATERMARK_NAME};
use crate::auth::Db;
use crate::dbx::{self, Val};

/// `crc32(b"rollup:usage_hourly") & 0x7FFF_FFFF`: one key for every version,
/// so old and new pods exclude each other during a rolling upgrade.
pub fn lock_key() -> i64 {
    (crate::retention::crc32(b"rollup:usage_hourly") & 0x7FFF_FFFF) as i64
}

/// Hours aggregated per transaction during backfill (`_BACKFILL_STEP`).
const BACKFILL_STEP: chrono::Duration = chrono::Duration::hours(24);

fn floor_hour(at: DateTime<Utc>) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(at.year(), at.month(), at.day(), at.hour(), 0, 0)
        .single()
        .unwrap_or(at)
}

/// `_parse`: a watermark back to its instant.
fn parse_bucket(raw: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M")
        .ok()
        .map(|naive| Utc.from_utc_datetime(&naive))
}

/// A stored `usage_logs.ts` (zoneless UTC text on SQLite, the UTC
/// text `to_char` renders on Postgres) back to an instant.
fn parse_instant(raw: &str) -> Option<DateTime<Utc>> {
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

/// Start the aggregator: one cycle now, then one every `interval`.
pub fn spawn(db: Arc<Db>, interval: Duration, lag: Duration) {
    tokio::spawn(async move {
        loop {
            if let Err(err) = run_once(&db, lag).await {
                // One failed cycle must not kill the loop.
                eprintln!("usage rollup aggregation failed; retrying next interval: {err}");
            }
            tokio::time::sleep(interval).await;
        }
    });
}

/// Aggregate every closed hour up to `now - lag`; returns the hours advanced.
pub async fn run_once(db: &Db, lag: Duration) -> Result<u64, sqlx::Error> {
    let target = floor_hour(Utc::now() - chrono::Duration::from_std(lag).unwrap_or_default());
    run_until(db, target).await
}

/// `run_once` with the target hour given — every step is one transaction.
pub async fn run_until(db: &Db, target: DateTime<Utc>) -> Result<u64, sqlx::Error> {
    let mut hours = 0u64;
    loop {
        let mut tx = dbx::begin(db).await?;
        if !try_lock(&mut tx).await? {
            tx.rollback().await;
            return Ok(hours);
        }
        let stored = tx
            .fetch_optional(
                "SELECT watermark FROM rollup_watermarks WHERE name = ?",
                &[Val::str(WATERMARK_NAME)],
            )
            .await?
            .and_then(|row| row.opt_string("watermark"));
        let Some(stored) = stored else {
            // First run: start at the earliest served row (or at the target
            // when there is none), never past the target.
            let first_sql = format!(
                "SELECT {} AS first FROM usage_logs WHERE {}",
                min_ts_expr(db),
                super::is_served(db)
            );
            let first = tx
                .fetch_optional(&first_sql, &[])
                .await?
                .and_then(|row| row.opt_string("first"))
                .as_deref()
                .and_then(parse_instant);
            let start = first.map(floor_hour).unwrap_or(target).min(target);
            tx.execute(
                "INSERT INTO rollup_watermarks (name, watermark) VALUES (?, ?)",
                &[Val::str(WATERMARK_NAME), Val::Str(fmt_bucket(start))],
            )
            .await?;
            tx.commit().await?;
            continue;
        };
        let mark = parse_bucket(&stored).ok_or_else(|| {
            sqlx::Error::Protocol(format!("unreadable rollup watermark {stored:?}"))
        })?;
        if mark >= target {
            tx.rollback().await;
            return Ok(hours);
        }
        let step_end = (mark + BACKFILL_STEP).min(target);
        aggregate(db, &mut tx, mark, step_end).await?;
        tx.execute(
            "UPDATE rollup_watermarks SET watermark = ? WHERE name = ?",
            &[Val::Str(fmt_bucket(step_end)), Val::str(WATERMARK_NAME)],
        )
        .await?;
        tx.commit().await?;
        hours += ((step_end - mark).num_seconds() / 3600).max(0) as u64;
        tokio::task::yield_now().await;
    }
}

/// `_try_lock`: the non-blocking transaction-scoped advisory lock; always
/// held on SQLite.
async fn try_lock(tx: &mut dbx::Tx) -> Result<bool, sqlx::Error> {
    if !tx.is_postgres() {
        return Ok(true);
    }
    let row = tx
        .fetch_optional(
            "SELECT pg_try_advisory_xact_lock(?) AS held",
            &[Val::OptI64(Some(lock_key()))],
        )
        .await?;
    Ok(row.map(|r| r.bool_("held")).unwrap_or(false))
}

/// `min(ts)` rendered as the stored text on both dialects.
fn min_ts_expr(db: &Db) -> &'static str {
    match db {
        Db::Sqlite(_) => "min(usage_logs.ts)",
        Db::Postgres(_) => {
            "to_char(min(usage_logs.ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US')"
        }
    }
}

/// A sum over an integer column as a float, so both dialects hand back a
/// double where the gateway's `float(...)` conversion did.
fn float_sum(db: &Db, expr: &str) -> String {
    match db {
        Db::Sqlite(_) => format!("CAST(coalesce(sum({expr}), 0) AS REAL)"),
        Db::Postgres(_) => format!("CAST(coalesce(sum({expr}), 0) AS DOUBLE PRECISION)"),
    }
}

/// `_aggregate`: fold raw served rows with `ts` in `[lo, hi)` into rollup
/// rows, one per (hour, team, model, provider, status).
async fn aggregate(
    db: &Db,
    tx: &mut dbx::Tx,
    lo: DateTime<Utc>,
    hi: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let bucket = super::bucket_expr(db, "hour");
    let ts = tx.ts_placeholder();
    let sql = format!(
        "SELECT {bucket} AS bucket, \
         coalesce(usage_logs.team_id, '') AS team_id, \
         usage_logs.model AS model, \
         coalesce(usage_logs.provider_id, '') AS provider_id, \
         usage_logs.status AS status, \
         count(*) AS requests, \
         coalesce(sum(usage_logs.tokens_in), 0) AS tokens_in, \
         coalesce(sum(usage_logs.tokens_out), 0) AS tokens_out, \
         coalesce(sum(usage_logs.cached_tokens), 0) AS cached_tokens, \
         coalesce(sum(usage_logs.cache_write_tokens), 0) AS cache_write_tokens, \
         coalesce(sum(usage_logs.reasoning_tokens), 0) AS reasoning_tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         coalesce(sum(usage_logs.tool_call_count), 0) AS tool_calls, \
         {latency} AS latency_ms_sum, \
         {ttft} AS ttft_ms_sum, \
         count(usage_logs.ttft_ms) AS ttft_count, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'local' \
           THEN coalesce(usage_logs.reference_cost, 0.0) - usage_logs.cost ELSE 0.0 END), 0.0) \
           AS local_savings, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'local' \
           THEN usage_logs.tokens_in + usage_logs.tokens_out ELSE 0 END), 0) AS tokens_local, \
         coalesce(sum(CASE WHEN usage_logs.provider_type = 'cloud' \
           THEN usage_logs.tokens_in + usage_logs.tokens_out ELSE 0 END), 0) AS tokens_cloud, \
         coalesce(sum({hits}), 0) AS response_cache_hits, \
         CAST(coalesce(sum(usage_logs.response_cache_saved_tokens), 0) AS BIGINT) \
           AS response_cache_saved_tokens, \
         coalesce(sum(usage_logs.response_cache_saved_cost), 0.0) AS response_cache_saved_cost \
         FROM usage_logs \
         WHERE {served} AND usage_logs.ts >= {ts} AND usage_logs.ts < {ts} \
         GROUP BY {bucket}, coalesce(usage_logs.team_id, ''), usage_logs.model, \
           coalesce(usage_logs.provider_id, ''), usage_logs.status",
        latency = float_sum(db, "usage_logs.latency_ms"),
        ttft = float_sum(db, "usage_logs.ttft_ms"),
        served = super::is_served(db),
        hits = super::cache_hit_count(db, "usage_logs.response_cache_hit"),
    );
    let rows = tx
        .fetch_all(&sql, &[tx.ts_value(lo), tx.ts_value(hi)])
        .await?;
    for row in rows {
        tx.execute(
            "INSERT INTO usage_rollup_hourly (bucket, team_id, model, provider_id, status, \
             requests, tokens_in, tokens_out, cached_tokens, cache_write_tokens, \
             reasoning_tokens, cost, tool_calls, latency_ms_sum, ttft_ms_sum, ttft_count, \
             local_savings, tokens_local, tokens_cloud, response_cache_hits, \
             response_cache_saved_tokens, response_cache_saved_cost) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Val::Str(row.string_("bucket")),
                Val::Str(row.string_("team_id")),
                Val::Str(row.string_("model")),
                Val::Str(row.string_("provider_id")),
                Val::Str(row.string_("status")),
                Val::OptI64(row.opt_i64("requests").or(Some(0))),
                Val::OptI64(row.opt_i64("tokens_in").or(Some(0))),
                Val::OptI64(row.opt_i64("tokens_out").or(Some(0))),
                Val::OptI64(row.opt_i64("cached_tokens").or(Some(0))),
                Val::OptI64(row.opt_i64("cache_write_tokens").or(Some(0))),
                Val::OptI64(row.opt_i64("reasoning_tokens").or(Some(0))),
                Val::OptF64(row.opt_f64("cost").or(Some(0.0))),
                Val::OptI64(row.opt_i64("tool_calls").or(Some(0))),
                Val::OptF64(row.opt_f64("latency_ms_sum").or(Some(0.0))),
                Val::OptF64(row.opt_f64("ttft_ms_sum").or(Some(0.0))),
                Val::OptI64(row.opt_i64("ttft_count").or(Some(0))),
                Val::OptF64(row.opt_f64("local_savings").or(Some(0.0))),
                Val::OptI64(row.opt_i64("tokens_local").or(Some(0))),
                Val::OptI64(row.opt_i64("tokens_cloud").or(Some(0))),
                Val::OptI64(row.opt_i64("response_cache_hits").or(Some(0))),
                Val::OptI64(row.opt_i64("response_cache_saved_tokens").or(Some(0))),
                Val::OptF64(row.opt_f64("response_cache_saved_cost").or(Some(0.0))),
            ],
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An in-memory database with the schema, foreign keys off like the
    /// server's pool (the fixture rows name no api_keys row).
    async fn memory() -> Db {
        let options = "sqlite::memory:"
            .parse::<sqlx::sqlite::SqliteConnectOptions>()
            .unwrap()
            .foreign_keys(false);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let db = Db::Sqlite(pool);
        crate::schema::migrate(&db).await.expect("schema");
        db
    }

    async fn usage(db: &Db, ts: &str, model: &str, status: &str, tokens: i64, cost: f64) {
        let sql = format!(
            "INSERT INTO usage_logs (api_key_id, team_id, model, provider_id, status, \
             tokens_in, tokens_out, cost, latency_ms, ttft_ms, ts, provider_type, \
             reference_cost, shadow, stream, tool_call_count) VALUES \
             ('k', 't', '{model}', 'p', '{status}', {tokens}, {tokens}, {cost}, 100, \
             {ttft}, '{ts}', 'local', {reference}, 0, 0, 1)",
            ttft = if status == "success" { "40" } else { "NULL" },
            reference = cost * 2.0,
        );
        let mut tx = dbx::begin(db).await.unwrap();
        tx.execute(&sql, &[]).await.unwrap();
        tx.commit().await.unwrap();
    }

    fn at(text: &str) -> DateTime<Utc> {
        parse_instant(text).unwrap()
    }

    #[test]
    fn the_lock_key_is_the_gateways() {
        assert_eq!(lock_key(), 1_502_750_039);
    }

    #[tokio::test]
    async fn folds_closed_hours_and_advances_in_steps() {
        let db = memory().await;
        // Three days of rows, two per hour in the first hour, a shadow row
        // that must be ignored, and an error row.
        usage(&db, "2026-09-01 10:15:00.000000", "m", "success", 10, 0.5).await;
        usage(&db, "2026-09-01 10:45:00.000000", "m", "success", 20, 1.0).await;
        usage(&db, "2026-09-01 10:50:00.000000", "m", "error", 0, 0.0).await;
        usage(&db, "2026-09-03 08:00:00.000000", "n", "success", 5, 0.25).await;
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute("UPDATE usage_logs SET shadow = 1 WHERE model = 'n'", &[])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        usage(&db, "2026-09-03 09:30:00.000000", "n", "success", 7, 0.7).await;

        // Backfill from the earliest row to the target in 24-hour steps.
        let target = at("2026-09-03 12:00:00");
        let hours = run_until(&db, target).await.unwrap();
        assert_eq!(hours, 50); // 2026-09-01 10:00 .. 2026-09-03 12:00
        let rows = dbx::all_rows(
            &db,
            "SELECT bucket, model, status, requests, tokens_in, cost, latency_ms_sum, \
             ttft_ms_sum, ttft_count, local_savings, tokens_local, tokens_cloud \
             FROM usage_rollup_hourly ORDER BY bucket, model, status",
        )
        .await
        .unwrap();
        type RollupCell = (
            String,
            String,
            String,
            i64,
            i64,
            f64,
            f64,
            f64,
            i64,
            f64,
            i64,
            i64,
        );
        let cells: Vec<RollupCell> = rows
            .iter()
            .map(|r| {
                (
                    r.string_("bucket"),
                    r.string_("model"),
                    r.string_("status"),
                    r.opt_i64("requests").unwrap(),
                    r.opt_i64("tokens_in").unwrap(),
                    r.opt_f64("cost").unwrap(),
                    r.opt_f64("latency_ms_sum").unwrap(),
                    r.opt_f64("ttft_ms_sum").unwrap(),
                    r.opt_i64("ttft_count").unwrap(),
                    r.opt_f64("local_savings").unwrap(),
                    r.opt_i64("tokens_local").unwrap(),
                    r.opt_i64("tokens_cloud").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            cells,
            vec![
                (
                    "2026-09-01 10:00".into(),
                    "m".into(),
                    "error".into(),
                    1,
                    0,
                    0.0,
                    100.0,
                    0.0,
                    0,
                    0.0,
                    0,
                    0
                ),
                (
                    "2026-09-01 10:00".into(),
                    "m".into(),
                    "success".into(),
                    2,
                    30,
                    1.5,
                    200.0,
                    80.0,
                    2,
                    1.5,
                    60,
                    0
                ),
                (
                    "2026-09-03 09:00".into(),
                    "n".into(),
                    "success".into(),
                    1,
                    7,
                    0.7,
                    100.0,
                    40.0,
                    1,
                    0.7,
                    14,
                    0
                ),
            ]
        );
        let mark = super::super::rollup::watermark(&db).await.unwrap();
        assert_eq!(mark, Some(target));
        // A second cycle at the same target is a no-op; a later target
        // advances by exactly the new hours and rolls up nothing.
        assert_eq!(run_until(&db, target).await.unwrap(), 0);
        assert_eq!(run_until(&db, at("2026-09-03 14:00:00")).await.unwrap(), 2);
        let count = dbx::all_rows(&db, "SELECT count(*) AS n FROM usage_rollup_hourly")
            .await
            .unwrap();
        assert_eq!(count[0].opt_i64("n"), Some(3));
    }

    /// Response-cache hits (`response_cache_hit`, the saved tokens and cost)
    /// read the same from the rollup as from the raw rows, and a window
    /// straddling the watermark adds both parts.
    #[tokio::test]
    async fn response_cache_hits_survive_the_rollup() {
        let db = memory().await;
        usage(&db, "2026-09-01 10:15:00.000000", "m", "success", 10, 0.5).await;
        usage(&db, "2026-09-01 10:20:00.000000", "m", "success", 0, 0.0).await;
        usage(&db, "2026-09-01 12:20:00.000000", "m", "success", 0, 0.0).await;
        let mut tx = dbx::begin(&db).await.unwrap();
        tx.execute(
            "UPDATE usage_logs SET response_cache_hit = 1, provider_id = NULL, \
             response_cache_saved_tokens = 20, response_cache_saved_cost = 0.5 \
             WHERE tokens_in = 0",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let everything = super::super::rollup::Scope::everything();
        let window = (Some(at("2026-09-01 00:00:00")), None);
        let raw = super::super::rollup::summary(&db, window.0, window.1, &everything)
            .await
            .unwrap();
        assert_eq!(raw.requests, 3);
        assert_eq!(raw.response_cache_hits, 2);
        assert_eq!(raw.response_cache_saved_tokens, 40);
        assert_eq!(raw.response_cache_saved_cost, 1.0);
        // Close 10:00 and 11:00 only: the 12:20 hit stays raw.
        run_until(&db, at("2026-09-01 12:00:00")).await.unwrap();
        let merged = super::super::rollup::summary(&db, window.0, window.1, &everything)
            .await
            .unwrap();
        assert_eq!(merged, raw);
    }

    #[tokio::test]
    async fn an_empty_table_starts_the_watermark_at_the_target() {
        let db = memory().await;
        let target = at("2026-09-03 12:00:00");
        assert_eq!(run_until(&db, target).await.unwrap(), 0);
        assert_eq!(
            super::super::rollup::watermark(&db).await.unwrap(),
            Some(target)
        );
    }
}
