//! The usage aggregates behind the cost and stats read surfaces
//!.
//!
//! Three things here are easy to get subtly wrong and are therefore written
//! out rather than inferred:
//!
//! * **`error_rate`'s denominator is `requests + errors`**, not `requests` —
//!   `requests` already counts successes only, so the denominator is the
//!   total recorded rows.
//! * **Averages skip NULLs the way SQL's `AVG` does.** `avg_latency_ms`
//!   averages over success rows only (the `CASE` has no `ELSE`, so error rows
//!   contribute neither numerator nor denominator); `avg_ttft_ms` averages
//!   over rows that *have* a TTFT, i.e. streaming ones.
//! * **`_IS_SERVED` is `shadow IS false`**, not `= false` — NULL-safe, and
//!   deliberately different from the windowed cost sums, which use
//!   `shadow IS NOT true` and therefore *include* NULL-shadow rows.

pub mod aggregator;
pub mod rollup;
pub mod windows;

use crate::auth::{Db, RowLike};

/// `_IS_SERVED`: rows flagged `shadow` are excluded from every aggregate.
/// They are traffic mirrored by the removed alias `shadow` experiment — the
/// gateway writes none any more, but databases keep the ones it did, and
/// they were never client requests.
pub fn is_served(db: &Db) -> &'static str {
    match db {
        Db::Sqlite(_) => "usage_logs.shadow IS 0",
        Db::Postgres(_) => "usage_logs.shadow IS false",
    }
}

/// A row answered from the response cache, as a 0/1 for `sum`: the flag is
/// a BOOLEAN, which Postgres will not add up.
pub fn cache_hit_count(db: &Db, column: &str) -> String {
    match db {
        Db::Sqlite(_) => format!("CASE WHEN {column} IS 1 THEN 1 ELSE 0 END"),
        Db::Postgres(_) => format!("CASE WHEN {column} IS true THEN 1 ELSE 0 END"),
    }
}

/// `_HAS_DECODE`: a row that streamed and spent measurable time decoding.
pub const HAS_DECODE: &str =
    "usage_logs.ttft_ms IS NOT NULL AND usage_logs.latency_ms > usage_logs.ttft_ms";

/// `_error_rate`: errors over *all* recorded rows, `0.0` when there are none.
pub fn error_rate(requests: i64, errors: i64) -> f64 {
    let total = requests + errors;
    if total == 0 {
        0.0
    } else {
        errors as f64 / total as f64
    }
}

/// A SQL string literal from a client-supplied value.
pub fn lit(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// `id IN (...)` over internal ids; an empty list yields a predicate that
/// matches nothing, which is the fail-closed answer rather than an
/// unrestricted one.
pub fn in_list(column: &str, values: &[String]) -> String {
    if values.is_empty() {
        return "1 = 0".to_owned();
    }
    let items: Vec<String> = values.iter().map(|v| lit(v)).collect();
    format!("{column} IN ({})", items.join(", "))
}

/// The bucket expression per dialect. Both render the same canonical label,
/// so a client cannot tell which database answered.
pub fn bucket_expr(db: &Db, bucket: &str) -> String {
    match db {
        Db::Sqlite(_) => {
            let fmt = match bucket {
                "minute" => "%Y-%m-%d %H:%M",
                "day" => "%Y-%m-%d",
                _ => "%Y-%m-%d %H:00",
            };
            format!("strftime('{fmt}', usage_logs.ts)")
        }
        Db::Postgres(_) => {
            // Rendered to the canonical string here rather than in the
            // mapper, so both dialects return the same type.
            let (trunc, fmt) = match bucket {
                "minute" => ("minute", "YYYY-MM-DD HH24:MI"),
                "day" => ("day", "YYYY-MM-DD"),
                _ => ("hour", "YYYY-MM-DD HH24:\"00\""),
            };
            format!("to_char(date_trunc('{trunc}', usage_logs.ts), '{fmt}')")
        }
    }
}

/// The summary: sixteen fields in the gateway's order, then the three
/// response-cache figures.
pub fn summary_json(row: &dyn RowLike) -> serde_json::Value {
    let requests = row.opt_i64("requests").unwrap_or(0);
    let errors = row.opt_i64("errors").unwrap_or(0);
    serde_json::json!({
        "requests": requests,
        "tokens": row.opt_i64("tokens").unwrap_or(0),
        "tokens_in": row.opt_i64("tokens_in").unwrap_or(0),
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": row.opt_i64("cached_tokens").unwrap_or(0),
        "cache_write_tokens": row.opt_i64("cache_write_tokens").unwrap_or(0),
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        "tool_calls": row.opt_i64("tool_calls").unwrap_or(0),
        "avg_latency_ms": row.opt_f64("avg_latency_ms").unwrap_or(0.0),
        "avg_ttft_ms": row.opt_f64("avg_ttft_ms").unwrap_or(0.0),
        "local_savings": row.opt_f64("local_savings").unwrap_or(0.0),
        "tokens_local": row.opt_i64("tokens_local").unwrap_or(0),
        "tokens_cloud": row.opt_i64("tokens_cloud").unwrap_or(0),
        "errors": errors,
        "error_rate": error_rate(requests, errors),
        "response_cache_hits": row.opt_i64("response_cache_hits").unwrap_or(0),
        "response_cache_saved_tokens": row.opt_i64("response_cache_saved_tokens").unwrap_or(0),
        "response_cache_saved_cost": row.opt_f64("response_cache_saved_cost").unwrap_or(0.0),
    })
}

/// `queries.summary`: one row of nineteen aggregates over the served rows the
/// caller can see.
pub fn summary_sql(db: &Db, filters: &[String]) -> String {
    let served = is_served(db);
    let mut where_parts = vec![served.to_owned()];
    where_parts.extend(filters.iter().cloned());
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
         CAST(coalesce(avg(CASE WHEN usage_logs.status = 'success' THEN usage_logs.latency_ms END), 0.0) \
           AS DOUBLE PRECISION) AS avg_latency_ms, \
         CAST(coalesce(avg(usage_logs.ttft_ms), 0.0) AS DOUBLE PRECISION) AS avg_ttft_ms, \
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
        where_parts.join(" AND "),
        hits = cache_hit_count(db, "usage_logs.response_cache_hit"),
    )
}

/// `queries.timeseries`: per-bucket counters, capped at
/// `_MAX_TIMESERIES_BUCKETS` so a fine bucket over a wide window cannot
/// return an unbounded result.
pub fn timeseries_sql(db: &Db, bucket: &str, filters: &[String]) -> String {
    let expr = bucket_expr(db, bucket);
    let served = is_served(db);
    let mut where_parts = vec![served.to_owned()];
    where_parts.extend(filters.iter().cloned());
    format!(
        "SELECT {expr} AS bucket, \
         coalesce(sum(CASE WHEN usage_logs.status = 'success' THEN 1 ELSE 0 END), 0) AS requests, \
         coalesce(sum(usage_logs.tokens_in + usage_logs.tokens_out), 0) AS tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         CAST(coalesce(avg(CASE WHEN usage_logs.status = 'success' THEN usage_logs.latency_ms END), 0) \
           AS DOUBLE PRECISION) AS avg_latency_ms, \
         coalesce(sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END), 0) AS errors \
         FROM usage_logs WHERE {} GROUP BY {expr} ORDER BY {expr} LIMIT 5000",
        where_parts.join(" AND ")
    )
}

pub fn timeseries_json(row: &dyn RowLike) -> serde_json::Value {
    let requests = row.opt_i64("requests").unwrap_or(0);
    let errors = row.opt_i64("errors").unwrap_or(0);
    serde_json::json!({
        "bucket": row.string_("bucket"),
        "requests": requests,
        "tokens": row.opt_i64("tokens").unwrap_or(0),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        // `float(r.avg_latency_ms or 0.0)`: a falsy value, including a
        // genuine 0, becomes 0.0.
        "avg_latency_ms": row.opt_f64("avg_latency_ms").unwrap_or(0.0),
        "errors": errors,
        "error_rate": error_rate(requests, errors),
    })
}

/// The byte-order tie-break for a text column, deterministic across
/// dialects: SQLite orders text bytes (BINARY) by default, Postgres uses the
/// database's collation, which ignores punctuation (`-` vs `_`) and would
/// order equal-count rows differently from the recorded golden. `COLLATE
/// "C"` pins Postgres to the same byte order.
pub fn byte_order(db: &Db, expr: &str) -> String {
    match db {
        Db::Postgres(_) => format!("{expr} COLLATE \"C\""),
        Db::Sqlite(_) => expr.to_owned(),
    }
}

/// `_top_usage`: the 11-field top row over success rows, grouped by one
/// column. The group column's NULLs are excluded, and `requests` is a plain
/// `COUNT(id)` because the whole query is already success-filtered.
pub fn top_sql(db: &Db, column: &str, filters: &[String], limit: i64) -> String {
    let served = is_served(db);
    let mut where_parts = vec![
        format!("{column} IS NOT NULL"),
        "usage_logs.status = 'success'".to_owned(),
        served.to_owned(),
    ];
    where_parts.extend(filters.iter().cloned());
    format!(
        "SELECT {column} AS grp, count(usage_logs.id) AS requests, \
         coalesce(sum(usage_logs.tokens_in + usage_logs.tokens_out), 0) AS tokens, \
         coalesce(sum(usage_logs.tokens_in), 0) AS tokens_in, \
         coalesce(sum(usage_logs.tokens_out), 0) AS tokens_out, \
         coalesce(sum(usage_logs.cached_tokens), 0) AS cached_tokens, \
         coalesce(sum(usage_logs.cache_write_tokens), 0) AS cache_write_tokens, \
         coalesce(sum(usage_logs.reasoning_tokens), 0) AS reasoning_tokens, \
         coalesce(sum(usage_logs.cost), 0.0) AS cost, \
         CAST(coalesce(avg(usage_logs.latency_ms), 0.0) AS DOUBLE PRECISION) AS avg_latency_ms, \
         CAST(coalesce(avg(usage_logs.ttft_ms), 0.0) AS DOUBLE PRECISION) AS avg_ttft_ms \
         FROM usage_logs WHERE {} GROUP BY {column} \
         ORDER BY count(usage_logs.id) DESC, {byte_order} ASC LIMIT {limit}",
        where_parts.join(" AND "),
        byte_order = byte_order(db, column)
    )
}

pub fn top_json(row: &dyn RowLike, key: &str) -> serde_json::Value {
    serde_json::json!({
        key: row.opt_string("grp"),
        "requests": row.opt_i64("requests").unwrap_or(0),
        "tokens": row.opt_i64("tokens").unwrap_or(0),
        "tokens_in": row.opt_i64("tokens_in").unwrap_or(0),
        "tokens_out": row.opt_i64("tokens_out").unwrap_or(0),
        "cached_tokens": row.opt_i64("cached_tokens").unwrap_or(0),
        "cache_write_tokens": row.opt_i64("cache_write_tokens").unwrap_or(0),
        "reasoning_tokens": row.opt_i64("reasoning_tokens").unwrap_or(0),
        "cost": row.opt_f64("cost").unwrap_or(0.0),
        "avg_latency_ms": row.opt_f64("avg_latency_ms").unwrap_or(0.0),
        "avg_ttft_ms": row.opt_f64("avg_ttft_ms").unwrap_or(0.0),
    })
}

/// `top_tools`: the only aggregate over `tool_call_logs`. No shadow filter —
/// the table has no such column.
pub fn top_tools_sql(db: &Db, filters: &[String], limit: i64) -> String {
    let clause = if filters.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", filters.join(" AND "))
    };
    format!(
        "SELECT tool_call_logs.tool_name AS tool_name, \
         coalesce(sum(tool_call_logs.count), 0) AS calls \
         FROM tool_call_logs{clause} GROUP BY tool_call_logs.tool_name \
         ORDER BY coalesce(sum(tool_call_logs.count), 0) DESC, {byte_order} ASC \
         LIMIT {limit}",
        byte_order = byte_order(db, "tool_call_logs.tool_name")
    )
}

/// `denials_by_action`: the audit actions that mean a request was refused.
pub const DENIAL_PREFIXES: &[&str] = &[
    "ratelimit.",
    "rate_limit.",
    "budget.",
    "model.denied",
    "region.denied",
    "guardrail.block",
    "guardrail.egress.denied",
    // The gateway surfaces prefix their own slugs.
    "mcp.denied",
    "mcp.ratelimit.",
    "mcp.budget.",
    "a2a.denied",
    "a2a.refused",
    "a2a.ratelimit.",
    "a2a.budget.",
];

pub fn denials_sql(filters: &[String]) -> String {
    let prefixes: Vec<String> = DENIAL_PREFIXES
        .iter()
        .map(|p| format!("audit_logs.action LIKE '{p}%'"))
        .collect();
    let mut where_parts = vec![format!("({})", prefixes.join(" OR "))];
    where_parts.extend(filters.iter().cloned());
    format!(
        "SELECT audit_logs.action AS action, count(audit_logs.id) AS n FROM audit_logs \
         WHERE {} GROUP BY audit_logs.action \
         ORDER BY count(audit_logs.id) DESC, audit_logs.action ASC",
        where_parts.join(" AND ")
    )
}

/// `_DECODE_TOKENS` / `_DECODE_MS`: the decode phase of a streamed response
/// — output tokens and the milliseconds after first token. Zero for a row
/// that did not stream, so a non-streaming group reports no throughput rather
/// than an infinite one.
const DECODE_TOKENS: &str =
    "CASE WHEN usage_logs.ttft_ms IS NOT NULL AND usage_logs.latency_ms > usage_logs.ttft_ms      THEN usage_logs.tokens_out ELSE 0 END";
const DECODE_MS: &str =
    "CASE WHEN usage_logs.ttft_ms IS NOT NULL AND usage_logs.latency_ms > usage_logs.ttft_ms      THEN usage_logs.latency_ms - usage_logs.ttft_ms ELSE 0 END";

/// A note on the float aggregates above and in `rollup.rs`: on Postgres an
/// `avg` over an integer column, or a `sum` over one `coalesce`d with `0.0`,
/// is NUMERIC, which the row mapping cannot decode (`opt_f64` reads FLOAT8
/// or INT8 and answers 0 for anything else). Every such expression is cast
/// to DOUBLE PRECISION, which SQLite reads as REAL — the same number either
/// way, and the one the mapping can read.
/// `_performance_query`: per-group latency percentiles, busiest group first.
///
/// Dialect-branched for the same reason the gateway branches it, and to the
/// same values:
///
/// * Postgres uses `percentile_disc(p) WITHIN GROUP` — one aggregate pass,
///   no ranked subquery to materialize. `_disc`, not `_cont`, so the result
///   is a value that actually occurred, at rank `ceil(p * count)`.
/// * SQLite ranks rows by latency inside each group with a window function
///   and takes the latency at the first rank `>= p * count` (a MIN over the
///   qualifying rows — latency is monotone in rank). That first rank is
///   exactly `ceil(p * count)`, so both branches agree.
pub fn performance_sql(db: &Db, column: &str, filters: &[String], limit: i64) -> String {
    let mut where_parts = vec![
        format!("{column} IS NOT NULL"),
        "usage_logs.status = 'success'".to_owned(),
        is_served(db).to_owned(),
    ];
    where_parts.extend(filters.iter().cloned());
    let where_clause = where_parts.join(" AND ");
    match db {
        Db::Postgres(_) => format!(
            "SELECT {column} AS grp, count(*) AS requests,              CAST(coalesce(avg(usage_logs.latency_ms), 0.0) AS DOUBLE PRECISION) AS avg_latency_ms,              percentile_disc(0.50) WITHIN GROUP (ORDER BY usage_logs.latency_ms) AS p50,              percentile_disc(0.95) WITHIN GROUP (ORDER BY usage_logs.latency_ms) AS p95,              percentile_disc(0.99) WITHIN GROUP (ORDER BY usage_logs.latency_ms) AS p99,              CAST(coalesce(avg(usage_logs.ttft_ms), 0.0) AS DOUBLE PRECISION) AS avg_ttft_ms,              CAST(avg(usage_logs.gateway_overhead_ms) AS DOUBLE PRECISION) AS avg_overhead_ms,              CAST(avg(usage_logs.upstream_ttfb_ms) AS DOUBLE PRECISION) AS avg_upstream_ttfb_ms,              coalesce(sum({DECODE_TOKENS}), 0) AS decode_tokens,              CAST(coalesce(sum({DECODE_MS}), 0.0) AS DOUBLE PRECISION) AS decode_ms              FROM usage_logs WHERE {where_clause} GROUP BY {column}              ORDER BY count(*) DESC LIMIT {limit}"
        ),
        Db::Sqlite(_) => format!(
            "SELECT sub.grp AS grp, count(*) AS requests,              coalesce(avg(sub.lat), 0.0) AS avg_latency_ms,              min(CASE WHEN sub.rn >= sub.cnt * 0.5 THEN sub.lat END) AS p50,              min(CASE WHEN sub.rn >= sub.cnt * 0.95 THEN sub.lat END) AS p95,              min(CASE WHEN sub.rn >= sub.cnt * 0.99 THEN sub.lat END) AS p99,              coalesce(avg(sub.ttft), 0.0) AS avg_ttft_ms,              avg(sub.overhead) AS avg_overhead_ms,              avg(sub.upstream_ttfb) AS avg_upstream_ttfb_ms,              coalesce(sum(sub.dec_tok), 0) AS decode_tokens,              coalesce(sum(sub.dec_ms), 0.0) AS decode_ms FROM (                SELECT {column} AS grp, usage_logs.latency_ms AS lat,                usage_logs.ttft_ms AS ttft, usage_logs.gateway_overhead_ms AS overhead,                usage_logs.upstream_ttfb_ms AS upstream_ttfb, {DECODE_TOKENS} AS dec_tok, {DECODE_MS} AS dec_ms,                row_number() OVER (PARTITION BY {column} ORDER BY usage_logs.latency_ms) AS rn,                count(*) OVER (PARTITION BY {column}) AS cnt                FROM usage_logs WHERE {where_clause}              ) sub GROUP BY sub.grp ORDER BY count(*) DESC LIMIT {limit}"
        ),
    }
}

pub fn performance_json(row: &dyn RowLike, key: &str) -> serde_json::Value {
    let decode_ms = row.opt_f64("decode_ms").unwrap_or(0.0);
    let decode_tokens = row.opt_f64("decode_tokens").unwrap_or(0.0);
    serde_json::json!({
        key: row.opt_string("grp"),
        "requests": row.opt_i64("requests").unwrap_or(0),
        "avg_latency_ms": row.opt_f64("avg_latency_ms").unwrap_or(0.0),
        "p50_latency_ms": row.opt_f64("p50").unwrap_or(0.0) as i64,
        "p95_latency_ms": row.opt_f64("p95").unwrap_or(0.0) as i64,
        "p99_latency_ms": row.opt_f64("p99").unwrap_or(0.0) as i64,
        "avg_ttft_ms": row.opt_f64("avg_ttft_ms").unwrap_or(0.0),
        // The latency split over the rows that measured it; `null`, not 0,
        // when none did (nothing measured is not "fast").
        "avg_gateway_overhead_ms": row.opt_f64("avg_overhead_ms"),
        "avg_upstream_ttfb_ms": row.opt_f64("avg_upstream_ttfb_ms"),
        // A ratio of sums, not an average of per-row rates: that is what
        // throughput means. `null`, not 0, when nothing streamed — nothing
        // was measured, which is not "slow".
        "tokens_per_second": if decode_ms > 0.0 {
            serde_json::json!(decode_tokens / (decode_ms / 1000.0))
        } else {
            serde_json::Value::Null
        },
    })
}

/// Select the busiest served groups, including complete outages. Error
/// classes exclude missing status codes and broken 2xx streams, while the
/// error total includes them. Stable ties make pagination reproducible.
pub fn performance_groups_sql(db: &Db, column: &str, filters: &[String], limit: i64) -> String {
    let mut where_parts = vec![
        format!("{column} IS NOT NULL"),
        "usage_logs.status IN ('success', 'error')".to_owned(),
        is_served(db).to_owned(),
    ];
    where_parts.extend(filters.iter().cloned());
    format!(
        "SELECT {column} AS grp, \
         sum(CASE WHEN usage_logs.status = 'error' THEN 1 ELSE 0 END) AS n, \
         sum(CASE WHEN usage_logs.status = 'error' AND usage_logs.status_code BETWEEN 400 AND 499 THEN 1 ELSE 0 END) AS n4, \
         sum(CASE WHEN usage_logs.status = 'error' AND usage_logs.status_code BETWEEN 500 AND 599 THEN 1 ELSE 0 END) AS n5 \
         FROM usage_logs WHERE {} GROUP BY {column} \
         ORDER BY count(*) DESC, {column} ASC LIMIT {limit}",
        where_parts.join(" AND ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_rate_denominator_is_every_recorded_row() {
        // requests already counts successes only, so 1 success + 1 error is
        // a 50% error rate, not 100%.
        assert_eq!(error_rate(1, 1), 0.5);
        assert_eq!(error_rate(3, 1), 0.25);
        assert_eq!(error_rate(0, 0), 0.0);
        assert_eq!(error_rate(0, 2), 1.0);
    }

    #[test]
    fn an_empty_scope_matches_nothing_rather_than_everything() {
        assert_eq!(in_list("usage_logs.team_id", &[]), "1 = 0");
        assert_eq!(
            in_list("usage_logs.team_id", &["a".into(), "b'c".into()]),
            "usage_logs.team_id IN ('a', 'b''c')"
        );
    }
}
