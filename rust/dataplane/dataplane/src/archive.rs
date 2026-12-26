//! Periodic S3 archives: usage rows on an
//! hourly cadence and audit rows on a daily one, each a single object per
//! window with a watermark advanced only after the object lands.
//!
//! The bytes are the contract. An operator verifies an archive with
//! `head -n -1 file | sha256sum`, so a differing separator produces a file
//! that no longer verifies with nothing failing at the time. The
//! serialization is therefore the *same* code the on-demand admin exports
//! use (`core::export`), pinned byte for byte by its tests:
//! JSONL rows in UTF-8, a trailer with `\uXXXX` escapes, and RFC 4180 CSV
//! (CRLF, minimal quoting) with no trailer at all.
//!
//! Two things are archive-specific and both matter for idempotency. The
//! object key is a pure function of the window, so a crash between the PUT
//! and the watermark commit re-PUTs the identical key next cycle instead of
//! duplicating rows — and for that re-PUT to be a true overwrite the gzip
//! output must be deterministic, which is why the header MTIME is zeroed.
//!
//! The audit archive additionally gates the audit purge: `retention` reads
//! the watermark this writes and refuses to delete rows the archive has not
//! shipped.

use std::sync::Arc;
use std::time::Duration;

use chrono::Timelike;
use einfachllm_core::audit::{Audit, AuditEvent};
use einfachllm_core::auth::Db;
use einfachllm_core::config::snapshot::S3Archive;
use einfachllm_core::dbx::all_rows;
use einfachllm_core::export::{csv_row, JsonlExport};
use einfachllm_core::retention::{crc32, format_watermark, parse_watermark};
use serde_json::Value;

use crate::export_api::{ArchiveSpec, AUDIT_ARCHIVE, USAGE_ARCHIVE};

/// `BATCH_SIZE` — the keyset page size the gateway walks with.
const BATCH_SIZE: i64 = 1000;

/// One configured archive.
pub struct Task {
    pub spec: &'static ArchiveSpec,
    pub cfg: S3Archive,
    /// `audit.archive` for the audit archive; the usage export runs
    /// unaudited, like the gateway's.
    pub audit_action: Option<&'static str>,
}

impl Task {
    /// `zlib.crc32(f"s3_export:{name}") & 0x7FFF_FFFF`. Deliberately a
    /// different salt from retention's, so an export and a purge of the same
    /// table never contend for one lock.
    fn lock_key(&self) -> i64 {
        (crc32(format!("s3_export:{}", self.spec.lock_name).as_bytes()) & 0x7FFF_FFFF) as i64
    }
}

/// Run every archive with the client built from *its own* configuration —
/// the usage export and the audit archive may name different endpoints,
/// regions and credentials, and one shared client would ship the audit trail
/// to the usage export's bucket host with the usage export's keys.
/// A DNS resolver that applies the gateway's egress rule at connect time:
/// every address returned is vetted, and the SDK dials exactly that address
/// (never resolving the name a second time), so a rebinding answer cannot
/// slip a metadata or link-local target between check and connect.
#[derive(Clone, Debug, Default)]
struct GuardedDnsResolver;

impl aws_smithy_runtime_api::client::dns::ResolveDns for GuardedDnsResolver {
    fn resolve_dns<'a>(
        &'a self,
        name: &'a str,
    ) -> aws_smithy_runtime_api::client::dns::DnsFuture<'a> {
        let name = name.to_owned();
        aws_smithy_runtime_api::client::dns::DnsFuture::new(async move {
            let bare = name.trim_start_matches('[').trim_end_matches(']');
            let addrs: Vec<std::net::IpAddr> = tokio::net::lookup_host((bare, 0))
                .await
                .map_err(aws_smithy_runtime_api::client::dns::ResolveDnsError::new)?
                .map(|addr| addr.ip())
                .collect();
            if addrs.is_empty() {
                return Err(aws_smithy_runtime_api::client::dns::ResolveDnsError::new(
                    format!("{name} resolves to no address"),
                ));
            }
            if let Some(bad) = addrs
                .iter()
                .find(|ip| einfachllm_core::egress::forbidden(**ip))
            {
                return Err(aws_smithy_runtime_api::client::dns::ResolveDnsError::new(
                    format!(
                        "egress to {name} refused: it resolves to {bad}, a cloud metadata or \
                         link-local address"
                    ),
                ));
            }
            Ok(addrs)
        })
    }
}

/// An AWS HTTP client using [`GuardedDnsResolver`]. The SDK's default client
/// is replaced on each archive task's config; credentials, region and endpoint
/// already configured on it stay intact.
fn guarded_http_client() -> aws_sdk_s3::config::SharedHttpClient {
    let builder = aws_smithy_http_client::Builder::new().tls_provider(
        aws_smithy_http_client::tls::Provider::Rustls(
            aws_smithy_http_client::tls::rustls_provider::CryptoMode::AwsLc,
        ),
    );
    builder.build_with_resolver(GuardedDnsResolver)
}

pub fn spawn(db: Arc<Db>, audit: Arc<Audit>, tasks: Vec<(Task, aws_sdk_s3::Client)>) {
    for (task, client) in tasks {
        let db = db.clone();
        let audit = audit.clone();
        let config = client
            .config()
            .to_builder()
            .http_client(guarded_http_client())
            .build();
        let client = aws_sdk_s3::Client::from_conf(config);
        tokio::spawn(async move {
            let interval = Duration::from_secs_f64(task.cfg.interval_seconds);
            loop {
                // The client was built with the guarded DNS resolver, so the
                // address it actually dials is the one vetted at resolve time;
                // the pre-cycle endpoint check stays as an early clear error.
                let result = match endpoint_allowed(&task.cfg).await {
                    Ok(()) => run_once(&db, &audit, &client, &task).await,
                    Err(err) => Err(err),
                };
                if let Err(err) = result {
                    eprintln!(
                        "s3 archive of {} failed; retrying next interval: {err}",
                        task.spec.table
                    );
                }
                tokio::time::sleep(interval).await;
            }
        });
    }
}

/// The egress verdict on an archive's custom `endpoint_url` (MinIO, Ceph):
/// never the cloud metadata service. No endpoint means AWS's own. The actual
/// connection is additionally guarded by [`GuardedDnsResolver`] at resolve
/// time, so a name that changes between this check and the PUT is still
/// checked before its address is dialed.
pub async fn endpoint_allowed(cfg: &S3Archive) -> Result<(), String> {
    let Some(endpoint) = cfg.endpoint_url.as_deref() else {
        return Ok(());
    };
    let url = url::Url::parse(endpoint).map_err(|e| format!("invalid endpoint_url: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("endpoint_url must be an http(s) URL".to_owned());
    }
    let host = url.host_str().ok_or("endpoint_url has no host")?;
    let port = url.port_or_known_default().unwrap_or(443);
    einfachllm_core::egress::resolve_allowed(host, port)
        .await
        .map(|_| ())
}

/// One cycle. The order is load-bearing: lock, resolve the window, serialize,
/// PUT, *then* advance the watermark — so a crash anywhere before the last
/// step repeats the same window rather than skipping it.
async fn run_once(
    db: &Db,
    audit: &Audit,
    client: &aws_sdk_s3::Client,
    task: &Task,
) -> Result<(), String> {
    // `lag_seconds` keeps the window clear of rows still being written, and
    // the truncation to whole seconds is what makes the key reproducible.
    let upper = (chrono::Utc::now()
        - chrono::Duration::milliseconds((task.cfg.lag_seconds * 1000.0) as i64))
    .with_nanosecond(0)
    .unwrap_or_else(chrono::Utc::now);

    // Held until this cycle returns: the lock is transaction-scoped, so the
    // transaction has to outlive the work it guards.
    let Some(_lock) = try_lock(db, task.lock_key()).await? else {
        return Ok(());
    };
    let start = match watermark(db, task.spec.watermark_name).await? {
        Some(start) => start,
        None => {
            // First run: start where the data does, and persist that before
            // doing any work so a crash cannot re-archive from the beginning.
            let start = earliest(db, task.spec.table).await?.unwrap_or(upper);
            insert_watermark(db, task.spec.watermark_name, start).await?;
            start
        }
    };
    if start >= upper {
        return Ok(());
    }

    let (body, count) = serialize(db, task, start, upper).await?;
    if count == 0 {
        // No object, but the watermark still moves: the next window stays
        // small instead of re-scanning an empty stretch forever.
        advance(db, task.spec.watermark_name, upper).await?;
        return Ok(());
    }
    let key = object_key(&task.cfg, task.spec.basename, start, upper);
    client
        .put_object()
        .bucket(&task.cfg.bucket)
        .key(&key)
        .content_type(content_type(&task.cfg))
        .body(body.into())
        .send()
        .await
        .map_err(|err| format!("s3 put_object failed: {err}"))?;
    advance(db, task.spec.watermark_name, upper).await?;
    if let Some(action) = task.audit_action {
        audit.record(AuditEvent::new(
            "system".to_owned(),
            action.to_owned(),
            format!("s3://{}/{key} rows={count}", task.cfg.bucket),
            uuid::Uuid::new_v4().to_string(),
        ));
    }
    Ok(())
}

/// The window's rows, serialized and (optionally) gzipped. Returns the bytes
/// and the row count.
async fn serialize(
    db: &Db,
    task: &Task,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
) -> Result<(Vec<u8>, u64), String> {
    let spec = task.spec;
    let csv = task.cfg.format == "csv";
    let mut body: Vec<u8> = Vec::new();
    let mut jsonl = JsonlExport::new();
    if csv {
        let header: Vec<String> = spec.fields.iter().map(|f| (*f).to_owned()).collect();
        body.extend_from_slice(csv_row(&header).as_bytes());
    }
    let mut count = 0u64;
    let mut last_id: i64 = 0;
    loop {
        // `[start, end)` and ascending id — the gateway's keyset walk, so a
        // row that lands mid-cycle is picked up by the next window, never
        // skipped and never duplicated.
        let sql = format!(
            "{} WHERE {table}.id > {last_id} AND {ts} >= {since} AND {ts} < {until} \
             ORDER BY {table}.id LIMIT {BATCH_SIZE}",
            (spec.select)(db),
            table = spec.table,
            ts = format!("{}.ts", spec.table),
            since = einfachllm_core::stats::lit(&einfachllm_core::stats::windows::sql_instant(
                db, start
            )),
            until =
                einfachllm_core::stats::lit(&einfachllm_core::stats::windows::sql_instant(db, end)),
        );
        let rows = all_rows(db, &sql).await.map_err(|err| err.to_string())?;
        if rows.is_empty() {
            break;
        }
        last_id = rows
            .last()
            .and_then(|row| row.opt_i64("id"))
            .unwrap_or(last_id);
        let records: Vec<Value> = rows.iter().map(|row| (spec.record)(row.as_ref())).collect();
        count += records.len() as u64;
        if csv {
            for record in &records {
                let values: Vec<String> = spec
                    .fields
                    .iter()
                    .map(|field| crate::export_api::csv_value(&record[*field]))
                    .collect();
                body.extend_from_slice(csv_row(&values).as_bytes());
            }
        } else {
            body.extend_from_slice(&jsonl.rows(&records));
        }
    }
    if !csv {
        body.extend_from_slice(&jsonl.trailer());
    }
    if count == 0 {
        return Ok((Vec::new(), 0));
    }
    if task.cfg.compress {
        body = gzip(&body).map_err(|err| format!("gzip failed: {err}"))?;
    }
    Ok((body, count))
}

/// gzip at level 9 with a zeroed header MTIME, so re-archiving the same
/// window produces the same object.
fn gzip(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Write;
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        // OS=3 (Unix); flate2 defaults to 0xff ("unknown"). With it set, the
        // object is byte-identical for the same rows on every platform.
        .operating_system(3)
        .write(Vec::new(), flate2::Compression::new(9));
    encoder.write_all(raw)?;
    encoder.finish()
}

/// `<prefix><YYYY>/<MM>/<DD>/<basename>-<start>-<end>.<fmt>[.gz]`, partitioned
/// by the window's *start*. A pure function of the window, which is what
/// makes a repeated cycle an overwrite rather than a duplicate.
fn object_key(
    cfg: &S3Archive,
    basename: &str,
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
) -> String {
    let stamp = |at: chrono::DateTime<chrono::Utc>| at.format("%Y%m%dT%H%M%S").to_string();
    let suffix = if cfg.compress {
        format!(".{}.gz", cfg.format)
    } else {
        format!(".{}", cfg.format)
    };
    format!(
        "{}{}/{basename}-{}-{}{suffix}",
        cfg.prefix,
        start.format("%Y/%m/%d"),
        stamp(start),
        stamp(end)
    )
}

fn content_type(cfg: &S3Archive) -> &'static str {
    if cfg.compress {
        "application/gzip"
    } else if cfg.format == "csv" {
        "text/csv"
    } else {
        "application/x-ndjson"
    }
}

/// The cycle's lock. On Postgres it lives exactly as long as the transaction
/// it was taken in, so the transaction rides along and is dropped — rolled
/// back, nothing was written through it — when the cycle ends. SQLite has one
/// writer and needs none.
struct Lock {
    _tx: Option<sqlx::Transaction<'static, sqlx::Postgres>>,
}

/// Postgres-only: one pod archives a given table per cycle. SQLite has one
/// writer, so the lock is skipped there exactly as the gateway skips it. The
/// lock is transaction-scoped, so it is taken inside a transaction that the
/// caller keeps open for the cycle: taken on the pool's autocommit it would
/// be released the moment the statement returned, and every pod would
/// archive every cycle.
async fn try_lock(db: &Db, key: i64) -> Result<Option<Lock>, String> {
    match db {
        Db::Sqlite(_) => Ok(Some(Lock { _tx: None })),
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|err| err.to_string())?;
            let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                .bind(key)
                .fetch_one(&mut *tx)
                .await
                .map_err(|err| err.to_string())?;
            Ok(held.then_some(Lock { _tx: Some(tx) }))
        }
    }
}

async fn watermark(db: &Db, name: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    let raw: Option<String> = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar("SELECT watermark FROM rollup_watermarks WHERE name = ?1")
                .bind(name)
                .fetch_optional(pool)
                .await
                .map_err(|err| err.to_string())?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar("SELECT watermark FROM rollup_watermarks WHERE name = $1")
                .bind(name)
                .fetch_optional(pool)
                .await
                .map_err(|err| err.to_string())?
        }
    };
    Ok(raw.and_then(|text| parse_watermark(&text)))
}

async fn insert_watermark(
    db: &Db,
    name: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<(), String> {
    let value = format_watermark(at);
    match db {
        Db::Sqlite(pool) => {
            sqlx::query("INSERT INTO rollup_watermarks (name, watermark) VALUES (?1, ?2)")
                .bind(name)
                .bind(&value)
                .execute(pool)
                .await
                .map(|_| ())
        }
        Db::Postgres(pool) => {
            sqlx::query("INSERT INTO rollup_watermarks (name, watermark) VALUES ($1, $2)")
                .bind(name)
                .bind(&value)
                .execute(pool)
                .await
                .map(|_| ())
        }
    }
    .map_err(|err| err.to_string())
}

async fn advance(db: &Db, name: &str, at: chrono::DateTime<chrono::Utc>) -> Result<(), String> {
    let value = format_watermark(at);
    match db {
        Db::Sqlite(pool) => {
            sqlx::query("UPDATE rollup_watermarks SET watermark = ?2 WHERE name = ?1")
                .bind(name)
                .bind(&value)
                .execute(pool)
                .await
                .map(|_| ())
        }
        Db::Postgres(pool) => {
            sqlx::query("UPDATE rollup_watermarks SET watermark = $2 WHERE name = $1")
                .bind(name)
                .bind(&value)
                .execute(pool)
                .await
                .map(|_| ())
        }
    }
    .map_err(|err| err.to_string())
}

/// `SELECT MIN(ts)` — where a first run starts. Rendered through
/// `ts_column` because a Postgres `timestamptz` cannot be read back as text
/// without it.
async fn earliest(db: &Db, table: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    let sql = format!(
        "SELECT {} FROM {table}",
        crate::admin_api::ts_column(db, "MIN(ts)", "ts")
    );
    let rows = all_rows(db, &sql).await.map_err(|err| err.to_string())?;
    Ok(rows
        .first()
        .and_then(|row| row.opt_string("ts"))
        .and_then(|raw| parse_db_ts(&raw)))
}

/// A `ts` as either backend renders it above: SQLite's naive
/// `YYYY-MM-DD HH:MM:SS[.ffffff]`, or the `YYYY-MM-DDTHH:MM:SS.ffffffZ`
/// `to_char` produces on Postgres.
fn parse_db_ts(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let text = raw.trim_end_matches('Z').replace('T', " ");
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(&text, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// The two configured archives, as the gateway builds them.
pub fn tasks(cfg: &einfachllm_core::config::DpConfig) -> Vec<Task> {
    let mut tasks = Vec::new();
    if let Some(usage) = cfg.s3_export.clone().filter(|c| c.enabled) {
        tasks.push(Task {
            spec: &USAGE_ARCHIVE,
            cfg: usage,
            audit_action: None,
        });
    }
    if let Some(archive) = cfg.audit_archive.clone().filter(|c| c.enabled) {
        tasks.push(Task {
            spec: &AUDIT_ARCHIVE,
            cfg: archive,
            audit_action: Some("audit.archive"),
        });
    }
    tasks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(format: &str, compress: bool) -> S3Archive {
        S3Archive {
            enabled: true,
            bucket: "b".to_owned(),
            endpoint_url: None,
            region: None,
            access_key_id: None,
            secret_access_key: None,
            prefix: "usage/".to_owned(),
            format: format.to_owned(),
            compress,
            interval_seconds: 3600.0,
            lag_seconds: 900.0,
        }
    }

    fn at(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .expect("ts")
            .with_timezone(&chrono::Utc)
    }

    #[tokio::test]
    async fn the_dns_resolver_refuses_metadata_and_allows_loopback() {
        use aws_smithy_runtime_api::client::dns::ResolveDns;
        let resolver = GuardedDnsResolver;
        assert!(resolver.resolve_dns("169.254.169.254").await.is_err());
        assert!(resolver.resolve_dns("[fd00:ec2::254]").await.is_err());
        let ok = resolver
            .resolve_dns("127.0.0.1")
            .await
            .expect("loopback is allowed");
        assert_eq!(
            ok,
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))]
        );
    }

    #[tokio::test]
    async fn a_metadata_endpoint_is_refused_before_any_put() {
        let mut c = cfg("jsonl", false);
        assert!(endpoint_allowed(&c).await.is_ok());
        for denied in [
            "http://169.254.169.254/",
            "http://[fd00:ec2::23]:80",
            "http://[::ffff:169.254.170.2]/",
        ] {
            c.endpoint_url = Some(denied.to_owned());
            assert!(endpoint_allowed(&c).await.is_err(), "{denied}");
        }
        c.endpoint_url = Some("http://127.0.0.1:9000".to_owned());
        assert!(endpoint_allowed(&c).await.is_ok());
    }

    #[test]
    fn the_object_key_is_a_pure_function_of_the_window() {
        let start = at("2026-09-05T13:00:00Z");
        let end = at("2026-09-05T14:00:00Z");
        assert_eq!(
            object_key(&cfg("jsonl", true), "usage", start, end),
            "usage/2026/09/05/usage-20260905T130000-20260905T140000.jsonl.gz"
        );
        // Uncompressed drops the .gz; csv changes only the format suffix.
        assert_eq!(
            object_key(&cfg("csv", false), "usage", start, end),
            "usage/2026/09/05/usage-20260905T130000-20260905T140000.csv"
        );
    }

    #[test]
    fn the_date_partition_comes_from_the_start_not_the_end() {
        // A window that crosses midnight files under the day it opened, so a
        // reader listing a day's prefix sees every window that began in it.
        let key = object_key(
            &cfg("jsonl", false),
            "audit",
            at("2026-09-05T23:30:00Z"),
            at("2026-09-06T00:30:00Z"),
        );
        assert!(key.starts_with("usage/2026/09/05/"), "{key}");
        assert!(
            key.ends_with("audit-20260905T233000-20260906T003000.jsonl"),
            "{key}"
        );
    }

    #[test]
    fn content_type_lets_compression_win_over_format() {
        assert_eq!(content_type(&cfg("csv", true)), "application/gzip");
        assert_eq!(content_type(&cfg("csv", false)), "text/csv");
        assert_eq!(content_type(&cfg("jsonl", false)), "application/x-ndjson");
    }

    #[test]
    fn gzip_output_is_byte_identical_across_runs() {
        // The idempotency property: a re-PUT after a crash must overwrite,
        // not produce a second distinct object. A non-zero header MTIME
        // would break that silently.
        let raw = b"{\"id\": 1}\n{\"id\": 2}\n";
        let a = gzip(raw).expect("gzip");
        let b = gzip(raw).expect("gzip");
        assert_eq!(a, b);
        assert_eq!(&a[4..8], &[0, 0, 0, 0], "header MTIME must be zeroed");
        // And identical to a reference gzip of the same rows, byte for
        // byte, including the OS field. Identity across versions is not strictly
        // required (only a crash between the PUT and the watermark can make
        // two planes write one key, and that repeat is a correct overwrite
        // either way), but it is cheap to have and makes a diff of two
        // archives meaningful.
        let reference: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xab, 0x56, 0xca, 0x4c,
            0x51, 0xb2, 0x52, 0x30, 0xac, 0xe5, 0xaa, 0x86, 0xb0, 0x8c, 0x6a, 0xb9, 0x00, 0x32,
            0xee, 0x19, 0x85, 0x14, 0x00, 0x00, 0x00,
        ];
        assert_eq!(a, reference);
    }

    #[test]
    fn the_export_and_purge_locks_never_collide() {
        let usage = Task {
            spec: &USAGE_ARCHIVE,
            cfg: cfg("jsonl", true),
            audit_action: None,
        };
        let audit = Task {
            spec: &AUDIT_ARCHIVE,
            cfg: cfg("jsonl", true),
            audit_action: Some("audit.archive"),
        };
        assert_eq!(usage.lock_key(), 2_101_787_689);
        assert_eq!(audit.lock_key(), 1_068_834_080);
        // The retention keys for the same tables, from a different salt.
        assert_ne!(usage.lock_key(), 934_736_429);
        assert_ne!(audit.lock_key(), 985_402_930);
    }
}
