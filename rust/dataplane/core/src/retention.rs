//! Row retention: a startup purge, then one a
//! day, per table that configures a retention window.
//!
//! Seven tables have one, and they differ in ways that matter:
//!
//! - `audit_logs` is purged by an **id prefix**, not by timestamp. The rows
//!   are hash-chained in id order, so deleting strictly by `ts` could — under
//!   cross-pod clock skew — leave an older-id row standing between two
//!   deleted neighbours, which reads as tampering on verify. The purge finds
//!   the highest id whose `ts` has expired and deletes everything at or below
//!   it, which sweeps up a few rows inside the skew window on purpose.
//! - `audit_logs` is additionally capped by the **archive watermark** when
//!   the S3 audit archive is enabled: a row is never purged before the
//!   archive has shipped it, and a missing watermark purges *nothing*.
//! - `inference_audit`, `usage_logs`, `tool_call_logs`, `tool_results` and
//!   `a2a_chains` (Stage C chain nodes, on the usage window) use the plain
//!   `ts < cutoff` form.
//! - `a2a_tasks` is not deleted at all: it is the record of which team owns
//!   a task or context, and a context nobody remembers would read as a new
//!   conversation another tenant could join. Its personal part, the
//!   creating key, is cleared instead ([`Pseudonymize`]) on the usage
//!   window.
//! - `tool_results.command` is content, so it is cleared the same way on the
//!   inference window, while its row lives on the usage window.
//!
//! On Postgres each cycle takes a transaction-scoped advisory lock so only one
//! pod purges a given table, old and new versions alike during a rolling
//! upgrade. SQLite takes no lock —
//! there is one writer.
//!
//! A purge that deleted nothing is deliberately not audited; one that deleted
//! something emits exactly one event, not one per chunk.

use std::time::Duration;

use crate::audit::{Audit, AuditEvent};
use crate::auth::Db;

/// The per-transaction delete cap (`_CHUNK_ROWS`): a backlog is purged in
/// bounded transactions rather than one long one.
const CHUNK_ROWS: i64 = 10_000;
const DAY: Duration = Duration::from_secs(86_400);

/// One table's retention policy.
pub struct Policy {
    pub table: &'static str,
    /// The audit action a non-empty purge records (`audit.purge`,
    /// `inference_audit.purge`, `usage.purge`, `tool_calls.purge`,
    /// `tool_results.purge`, `tool_results.clear_commands`,
    /// `a2a_chains.purge`, `a2a_tasks.pseudonymize`).
    pub purge_action: &'static str,
    pub retention_days: i64,
    /// Delete by id prefix rather than by timestamp (the hash-chained table).
    pub prefix_by_id: bool,
    /// A `rollup_watermarks.name` that caps the cutoff, or `None`.
    pub archive_watermark: Option<&'static str>,
    /// Clear a column on expired rows instead of deleting them.
    pub pseudonymize: Option<Pseudonymize>,
}

/// Expired rows keep standing with `column` set to NULL: the row's purpose
/// outlives the window, the personal data in it does not.
pub struct Pseudonymize {
    pub column: &'static str,
    /// The row's timestamp column.
    pub ts_column: &'static str,
    /// The primary key, as a column list (`agent_id, task_id`).
    pub key: &'static str,
    /// Take a lock of its own: set when another policy deletes from the same
    /// table, so the two do not make each other skip a day.
    pub own_lock: bool,
}

impl Policy {
    /// `zlib.crc32(f"retention:{table}") & 0x7FFF_FFFF` — the gateway's key.
    pub fn lock_key(&self) -> i64 {
        let name = match &self.pseudonymize {
            Some(p) if p.own_lock => format!("retention:{}.{}", self.table, p.column),
            _ => format!("retention:{}", self.table),
        };
        (crc32(name.as_bytes()) & 0x7FFF_FFFF) as i64
    }
}

/// CRC-32 (IEEE, the polynomial `zlib.crc32` uses), computed bitwise so the
/// lock keys need no dependency. Only ever run over short table names.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Start one background task per configured policy. Each purges once
/// immediately, then every 24 h — the gateway's order, so a deployment that
/// restarts often still purges.
pub fn spawn(db: std::sync::Arc<Db>, audit: std::sync::Arc<Audit>, policies: Vec<Policy>) {
    for policy in policies {
        let db = db.clone();
        let audit = audit.clone();
        tokio::spawn(async move {
            loop {
                if let Err(err) = purge_once(&db, &audit, &policy).await {
                    // Logged and swallowed: the loop must survive a DB blip.
                    eprintln!(
                        "retention purge of {} failed; retrying next interval: {err}",
                        policy.table
                    );
                }
                tokio::time::sleep(DAY).await;
            }
        });
    }
}

/// One purge cycle. Returns the number of rows deleted.
pub async fn purge_once(db: &Db, audit: &Audit, policy: &Policy) -> Result<i64, sqlx::Error> {
    let mut cutoff = chrono::Utc::now() - chrono::Duration::days(policy.retention_days);
    if let Some(name) = policy.archive_watermark {
        match archived_up_to(db, name).await? {
            // Fail closed: with no watermark the archive has shipped nothing,
            // so purging would destroy rows that were never externalized.
            None => {
                eprintln!(
                    "retention: {} has no archive watermark yet; skipping this cycle",
                    policy.table
                );
                return Ok(0);
            }
            Some(archived) => cutoff = cutoff.min(archived),
        }
    }
    let deleted = match &policy.pseudonymize {
        Some(pseudonymize) => clear_chunks(db, policy, pseudonymize, cutoff).await?,
        None => delete_chunks(db, policy, cutoff).await?,
    };
    if deleted > 0 {
        audit.record(AuditEvent::new(
            "system".to_owned(),
            policy.purge_action.to_owned(),
            format!(
                "{}={deleted} cutoff={}",
                // A pseudonymizing policy deletes nothing: say what it did.
                if policy.pseudonymize.is_some() {
                    "cleared"
                } else {
                    "deleted"
                },
                crate::textfmt::utc_timestamp(cutoff)
            ),
            // A system purge has no request to correlate with; the gateway
            // puts a fresh uuid4 here.
            uuid::Uuid::new_v4().to_string(),
        ));
    }
    Ok(deleted)
}

/// `DELETE ... WHERE id IN (SELECT id ... LIMIT n)`, one transaction per
/// chunk. The subquery form is deliberate: neither dialect supports
/// `DELETE ... LIMIT` portably.
async fn delete_chunks(
    db: &Db,
    policy: &Policy,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<i64, sqlx::Error> {
    let mut deleted = 0i64;
    loop {
        let chunk = match db {
            Db::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                let ts = cutoff.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
                let selector = chunk_selector(policy, "?1");
                let sql = format!("DELETE FROM {} WHERE id IN ({selector})", policy.table);
                let result = sqlx::query(crate::dbx::audited(&sql))
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                result.rows_affected() as i64
            }
            Db::Postgres(pool) => {
                let mut tx = pool.begin().await?;
                // Transaction-scoped: released on commit, so the next chunk
                // re-acquires and a stalled pod cannot hold the table.
                let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                    .bind(policy.lock_key())
                    .fetch_one(&mut *tx)
                    .await?;
                if !held {
                    eprintln!(
                        "retention: another pod is purging {}; skipping this cycle",
                        policy.table
                    );
                    // Break, not return: chunks already deleted are audited.
                    break;
                }
                let selector = chunk_selector(policy, "$1::timestamptz");
                let sql = format!("DELETE FROM {} WHERE id IN ({selector})", policy.table);
                let ts = cutoff.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
                let result = sqlx::query(crate::dbx::audited(&sql))
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                result.rows_affected() as i64
            }
        };
        deleted += chunk;
        if chunk < CHUNK_ROWS {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(deleted)
}

/// `UPDATE ... SET column = NULL WHERE (key) IN (SELECT key ... LIMIT n)`,
/// one transaction per chunk, under the same Postgres advisory lock as a
/// delete. Only rows still carrying the column are selected, so a cycle
/// over an already cleared backlog touches nothing.
async fn clear_chunks(
    db: &Db,
    policy: &Policy,
    pseudonymize: &Pseudonymize,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<i64, sqlx::Error> {
    let mut cleared = 0i64;
    loop {
        let chunk = match db {
            Db::Sqlite(pool) => {
                let mut tx = pool.begin().await?;
                let ts = cutoff.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
                let sql = clear_sql(policy.table, pseudonymize, "?1");
                let result = sqlx::query(crate::dbx::audited(&sql))
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                result.rows_affected() as i64
            }
            Db::Postgres(pool) => {
                let mut tx = pool.begin().await?;
                let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
                    .bind(policy.lock_key())
                    .fetch_one(&mut *tx)
                    .await?;
                if !held {
                    eprintln!(
                        "retention: another pod is pseudonymizing {}; skipping this cycle",
                        policy.table
                    );
                    break;
                }
                let sql = clear_sql(policy.table, pseudonymize, "$1::timestamptz");
                let ts = cutoff.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
                let result = sqlx::query(crate::dbx::audited(&sql))
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                result.rows_affected() as i64
            }
        };
        cleared += chunk;
        if chunk < CHUNK_ROWS {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(cleared)
}

fn clear_sql(table: &str, p: &Pseudonymize, placeholder: &str) -> String {
    format!(
        "UPDATE {table} SET {column} = NULL WHERE ({key}) IN \
         (SELECT {key} FROM {table} WHERE {column} IS NOT NULL AND {ts} < {placeholder} \
         LIMIT {CHUNK_ROWS})",
        column = p.column,
        key = p.key,
        ts = p.ts_column,
    )
}

/// The chunk's id subquery. `placeholder` is the dialect's bind for the
/// cutoff, which appears once either way.
fn chunk_selector(policy: &Policy, placeholder: &str) -> String {
    if policy.prefix_by_id {
        // Everything at or below the newest expired id — the chain-safe form.
        format!(
            "SELECT id FROM {table} WHERE id <= \
             (SELECT max(id) FROM {table} WHERE ts < {placeholder}) ORDER BY id LIMIT {CHUNK_ROWS}",
            table = policy.table
        )
    } else {
        format!(
            "SELECT id FROM {} WHERE ts < {placeholder} LIMIT {CHUNK_ROWS}",
            policy.table
        )
    }
}

/// `rollup_watermarks.watermark` for `name`, in the archive's own format
/// (`%Y-%m-%dT%H:%M:%S`, always UTC, no offset and no subseconds — the one
/// string the archive and the purge agree on).
async fn archived_up_to(
    db: &Db,
    name: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    let sql = "SELECT watermark FROM rollup_watermarks WHERE name = ?1";
    let raw: Option<String> = match db {
        Db::Sqlite(pool) => {
            sqlx::query_scalar(sql)
                .bind(name)
                .fetch_optional(pool)
                .await?
        }
        Db::Postgres(pool) => {
            sqlx::query_scalar("SELECT watermark FROM rollup_watermarks WHERE name = $1")
                .bind(name)
                .fetch_optional(pool)
                .await?
        }
    };
    Ok(raw.and_then(|text| parse_watermark(&text)))
}

pub fn parse_watermark(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S")
        .ok()
        .map(|naive| naive.and_utc())
}

/// `_fmt`: how the archive writes a watermark back.
pub fn format_watermark(ts: chrono::DateTime<chrono::Utc>) -> String {
    ts.format("%Y-%m-%dT%H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(table: &'static str, prefix_by_id: bool) -> Policy {
        Policy {
            table,
            purge_action: "x.purge",
            retention_days: 30,
            prefix_by_id,
            archive_watermark: None,
            pseudonymize: None,
        }
    }

    fn a2a_policy() -> Policy {
        Policy {
            table: "a2a_tasks",
            purge_action: "a2a_tasks.pseudonymize",
            retention_days: 30,
            prefix_by_id: false,
            archive_watermark: None,
            pseudonymize: Some(Pseudonymize {
                column: "api_key_id",
                ts_column: "created_at",
                key: "agent_id, task_id",
                own_lock: false,
            }),
        }
    }

    #[test]
    fn a_pseudonymizing_policy_clears_the_column_of_expired_rows_only() {
        let sql = clear_sql(
            "a2a_tasks",
            a2a_policy().pseudonymize.as_ref().unwrap(),
            "?1",
        );
        assert_eq!(
            sql,
            "UPDATE a2a_tasks SET api_key_id = NULL WHERE (agent_id, task_id) IN \
             (SELECT agent_id, task_id FROM a2a_tasks WHERE api_key_id IS NOT NULL \
             AND created_at < ?1 LIMIT 10000)"
        );
    }

    /// A command is content: it goes on its own window while the outcome row
    /// stays, and under its own lock, so the row purge never skips it.
    #[tokio::test]
    async fn expired_commands_are_cleared_and_their_outcomes_stay() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = std::sync::Arc::new(Db::Sqlite(pool.clone()));
        crate::schema::migrate(&db).await.unwrap();
        for (request, days) in [("old", 400), ("new", 0)] {
            sqlx::query(
                "INSERT INTO tool_results (ts, request_id, api_key_id, model, source, tool_name, \
                 is_error, batch_size, actions, confidence, command) \
                 VALUES (?1, ?2, 'k', 'm', 'llm', 'Bash', 0, 1, 'runs_script', 'high', 'python fix.py')",
            )
            .bind(
                (chrono::Utc::now() - chrono::Duration::days(days))
                    .format("%Y-%m-%d %H:%M:%S%.6f")
                    .to_string(),
            )
            .bind(request)
            .execute(&pool)
            .await
            .unwrap();
        }
        let mut commands = policy("tool_results", false);
        commands.pseudonymize = Some(Pseudonymize {
            column: "command",
            ts_column: "ts",
            key: "id",
            own_lock: true,
        });
        assert_ne!(
            commands.lock_key(),
            policy("tool_results", false).lock_key()
        );
        let audit = crate::audit::start(db.clone());
        assert_eq!(purge_once(&db, &audit, &commands).await.unwrap(), 1);
        let rows: Vec<(String, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT request_id, actions, command FROM tool_results ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        let label = || Some("runs_script".to_owned());
        assert_eq!(
            rows,
            vec![
                ("old".to_owned(), label(), None),
                ("new".to_owned(), label(), Some("python fix.py".to_owned())),
            ]
        );
    }

    #[tokio::test]
    async fn expired_a2a_tasks_lose_their_key_and_keep_their_owner() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let db = std::sync::Arc::new(Db::Sqlite(pool.clone()));
        crate::schema::migrate(&db).await.unwrap();
        let old = (chrono::Utc::now() - chrono::Duration::days(400))
            .format("%Y-%m-%d %H:%M:%S%.6f")
            .to_string();
        let new = chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S%.6f")
            .to_string();
        for (task, at) in [("t-old", &old), ("t-new", &new)] {
            sqlx::query(
                "INSERT INTO a2a_tasks (agent_id, task_id, api_key_id, team_id, org_id, \
                 context_id, created_at) VALUES ('agent', ?1, 'key-1', 'team-a', 'org', 'ctx', ?2)",
            )
            .bind(task)
            .bind(at)
            .execute(&pool)
            .await
            .unwrap();
        }
        let audit = crate::audit::start(db.clone());
        assert_eq!(purge_once(&db, &audit, &a2a_policy()).await.unwrap(), 1);
        let rows: Vec<(String, Option<String>, String)> =
            sqlx::query_as("SELECT task_id, api_key_id, team_id FROM a2a_tasks ORDER BY task_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            rows,
            vec![
                (
                    "t-new".to_owned(),
                    Some("key-1".to_owned()),
                    "team-a".to_owned()
                ),
                ("t-old".to_owned(), None, "team-a".to_owned()),
            ]
        );
        // A second cycle finds nothing left to clear.
        assert_eq!(purge_once(&db, &audit, &a2a_policy()).await.unwrap(), 0);
        // One audit row, for the cycle that cleared something, saying what
        // it did: cleared, not deleted.
        audit.drain().await;
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT action, target FROM audit_logs")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "a2a_tasks.pseudonymize");
        assert!(rows[0].1.starts_with("cleared=1 cutoff="), "{}", rows[0].1);
    }

    /// The values `zlib.crc32(...) & 0x7FFF_FFFF` produces for the four
    /// tables, and the audit chain's key as an independent check that this
    /// CRC is the one the gateway uses (`audit::CHAIN_LOCK_KEY`).
    #[test]
    fn lock_keys_match_zlib_crc32() {
        assert_eq!(policy("audit_logs", true).lock_key(), 985_402_930);
        assert_eq!(policy("inference_audit", false).lock_key(), 1_909_530_681);
        assert_eq!(policy("usage_logs", false).lock_key(), 934_736_429);
        assert_eq!(policy("tool_call_logs", false).lock_key(), 349_703_296);
        assert_eq!(
            crc32(b"audit-chain:audit_logs") & 0x7FFF_FFFF,
            1_229_763_999
        );
        assert_eq!(crc32(b"s3_export:usage") & 0x7FFF_FFFF, 2_101_787_689);
        assert_eq!(crc32(b"s3_export:audit") & 0x7FFF_FFFF, 1_068_834_080);
    }

    #[test]
    fn the_chained_table_deletes_by_id_prefix() {
        let sql = chunk_selector(&policy("audit_logs", true), "?1");
        assert!(
            sql.contains("id <= (SELECT max(id) FROM audit_logs WHERE ts < ?1)"),
            "{sql}"
        );
        assert!(sql.ends_with("LIMIT 10000"), "{sql}");
        assert!(
            sql.contains("ORDER BY id LIMIT"),
            "each chunk must be an id prefix"
        );
    }

    #[test]
    fn every_other_table_deletes_by_timestamp() {
        let sql = chunk_selector(&policy("usage_logs", false), "?1");
        assert_eq!(
            sql, "SELECT id FROM usage_logs WHERE ts < ?1 LIMIT 10000",
            "a plain cutoff, no max(id) subquery"
        );
    }

    #[test]
    fn the_watermark_format_round_trips_and_rejects_other_shapes() {
        let ts = chrono::DateTime::parse_from_rfc3339("2026-09-05T13:45:07Z")
            .expect("ts")
            .with_timezone(&chrono::Utc);
        assert_eq!(format_watermark(ts), "2026-09-05T13:45:07");
        assert_eq!(parse_watermark("2026-09-05T13:45:07"), Some(ts));
        // The rollup's own watermark shares this column but not this format;
        // reading it as an archive watermark must fail rather than mis-parse.
        assert_eq!(parse_watermark("2026-09-05 13:00"), None);
        assert_eq!(parse_watermark("2026-09-05T13:45:07+00:00"), None);
    }
}
