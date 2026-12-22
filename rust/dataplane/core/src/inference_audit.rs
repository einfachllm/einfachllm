//! Opt-in prompt and response capture.
//!
//! This is the one sink that stores content, and it stores it only for a key
//! or team that asked for it (`api_keys.audit_content OR teams.audit_content`,
//! already folded into `Principal::audit_content` by the auth query). The rows
//! are a legally-retained record under the EU AI Act attribution the same
//! request denormalizes onto `usage_logs`, which is why the writer is
//! deliberately conservative: it drops rather than blocks, it counts what it
//! drops, and shutdown drains it.
//!
//! Two things are *not* here on purpose. There is no hash chain — content rows
//! are not part of the tamper-evidence chain `audit_logs` carries, and mixing
//! them in would fork the chain the gateway's verifier walks. And there is no
//! size cap: the gateway stores prompt and response verbatim at whatever
//! length they arrived, so capping here would silently produce a shorter
//! record than the plane the operator is migrating from.
//!
//! Redaction patterns come from `audit.redact_patterns` and are compiled once
//! at start, like the gateway's callback — a config reload does not rebuild
//! them there either.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::auth::Db;

const BATCH_SIZE: usize = 100;
const QUEUE_CAPACITY: usize = 10_000;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const FLUSH_RETRIES: usize = 3;
const FLUSH_RETRY_BACKOFF: Duration = Duration::from_secs(1);
/// `inference_audit._REDACTED`.
const REDACTED: &str = "[REDACTED]";

/// The flat shape that lands in `inference_audit` (`InferenceAuditRecord`).
/// Every field but `prompt` and `response` is already on the usage row for
/// the same request; the two are joined on `request_id`.
pub struct InferenceAuditRecord {
    pub api_key_id: String,
    pub request_id: Option<String>,
    pub team_id: Option<String>,
    pub org_id: Option<String>,
    pub risk_class: Option<String>,
    pub use_case: Option<String>,
    pub model: String,
    pub upstream_model: Option<String>,
    pub protocol: Option<String>,
    pub prompt: Option<String>,
    pub response: Option<String>,
    pub finish_reason: Option<String>,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub ts: chrono::DateTime<chrono::Utc>,
}

impl InferenceAuditRecord {
    /// Remove `\0` from every text field: Postgres refuses the byte, and one
    /// refused row would fail the whole flush, other tenants' records
    /// included. Prompt and response are client and upstream text.
    fn strip_nul(&mut self) {
        use crate::textfmt::strip_nul;
        strip_nul(&mut self.api_key_id);
        strip_nul(&mut self.model);
        for text in [
            &mut self.request_id,
            &mut self.team_id,
            &mut self.org_id,
            &mut self.risk_class,
            &mut self.use_case,
            &mut self.upstream_model,
            &mut self.protocol,
            &mut self.prompt,
            &mut self.response,
            &mut self.finish_reason,
        ]
        .into_iter()
        .flatten()
        {
            strip_nul(text);
        }
    }
}

/// The prompt and response a request captured, exactly as `inference_audit`
/// stores them — already post-redaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedContent {
    pub prompt: Option<String>,
    pub response: Option<String>,
}

enum Msg {
    Record(Box<InferenceAuditRecord>),
    Drain(oneshot::Sender<()>),
}

pub struct InferenceAudit {
    tx: mpsc::Sender<Msg>,
    dropped: AtomicU64,
    redactors: Vec<fancy_regex::Regex>,
}

impl InferenceAudit {
    /// Queue one record, redacting first so the content never sits in the
    /// queue unredacted. A full queue drops it and counts the drop: the
    /// request path never blocks on this sink.
    pub fn record(&self, mut record: InferenceAuditRecord) {
        record.prompt = self.redact(record.prompt);
        record.response = self.redact(record.response);
        record.strip_nul();
        if let Err(
            mpsc::error::TrySendError::Full(Msg::Record(record))
            | mpsc::error::TrySendError::Closed(Msg::Record(record)),
        ) = self.tx.try_send(Msg::Record(Box::new(record)))
        {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!(
                    "inference-audit queue unavailable; dropping record for key {} \
                     ({dropped} dropped so far)",
                    record.api_key_id
                );
            }
        }
    }

    /// `_redact`: every configured pattern's matches become `[REDACTED]`, in
    /// config order. A pattern that fails to match anything leaves the text
    /// untouched. A pattern the engine cannot finish on this text (the
    /// backtrack limit, on a pathological pattern over long content) fails
    /// closed: the whole field is stored as `[REDACTED]`, because retaining
    /// content the operator asked to redact is the one outcome this sink
    /// must not produce — and the infallible `replace_all` would panic on
    /// the request path instead.
    pub fn redact(&self, text: Option<String>) -> Option<String> {
        let mut text = text?;
        for (index, pattern) in self.redactors.iter().enumerate() {
            text = match pattern.try_replacen(&text, 0, |_: &fancy_regex::Captures<str>| {
                REDACTED.to_owned()
            }) {
                Ok(replaced) => replaced.into_owned(),
                Err(err) => {
                    eprintln!(
                        "inference-audit: redact pattern #{index} failed, field stored redacted: {err}"
                    );
                    return Some(REDACTED.to_owned());
                }
            };
        }
        Some(text)
    }

    /// Flush everything queued so far and wait for it (shutdown).
    pub async fn drain(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(Msg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// (queued records, records dropped) for the sink-health series.
    pub fn sink_stats(&self) -> (i64, u64) {
        let depth = self.tx.max_capacity() - self.tx.capacity();
        (depth as i64, self.dropped.load(Ordering::Relaxed))
    }
}

/// The content stored for one request, read back at delivery time so the
/// Langfuse mirror can never carry more than the table holds. `request_id`
/// is the client's sanitized X-Request-Id — a log tag, not unique and not an
/// identity — so the row is pinned to the event's own key AND team: a
/// colliding id from another tenant, or a key that moved teams since
/// capture, must never pull a foreign row into the mirror. Oldest row first,
/// like the admin content view. `None` when nothing was captured for this
/// identity (or the row is unreadable) — the mirror fails closed.
pub async fn captured_content(
    db: &Db,
    request_id: &str,
    api_key_id: &str,
    team_id: &str,
) -> Result<Option<CapturedContent>, sqlx::Error> {
    let rows = crate::dbx::all_rows_with(
        db,
        "SELECT prompt, response FROM inference_audit WHERE request_id = ? \
         AND api_key_id = ? AND team_id = ? ORDER BY id ASC LIMIT 1",
        &[
            crate::dbx::Val::str(request_id),
            crate::dbx::Val::str(api_key_id),
            crate::dbx::Val::str(team_id),
        ],
    )
    .await?;
    Ok(rows.first().map(|row| CapturedContent {
        prompt: row.opt_string("prompt"),
        response: row.opt_string("response"),
    }))
}

/// `redact_patterns` are compiled by the config loader with this same engine,
/// so one that does not compile here cannot have passed validation; it is
/// reported and skipped rather than failing start-up all the same.
pub fn start(db: std::sync::Arc<Db>, redact_patterns: &[String]) -> std::sync::Arc<InferenceAudit> {
    let mut redactors = Vec::new();
    for pattern in redact_patterns {
        match fancy_regex::Regex::new(pattern) {
            Ok(compiled) => redactors.push(compiled),
            Err(err) => eprintln!("inference-audit: skipping redact pattern {pattern:?}: {err}"),
        }
    }
    let (tx, mut rx) = mpsc::channel::<Msg>(QUEUE_CAPACITY);
    let sink = std::sync::Arc::new(InferenceAudit {
        tx,
        dropped: AtomicU64::new(0),
        redactors,
    });
    let flusher = sink.clone();
    tokio::spawn(async move {
        let mut batch: Vec<InferenceAuditRecord> = Vec::new();
        let mut tick = tokio::time::interval(FLUSH_INTERVAL);
        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Some(Msg::Record(record)) => {
                        batch.push(*record);
                        if batch.len() >= BATCH_SIZE {
                            flush(&db, &flusher, &mut batch).await;
                        }
                    }
                    Some(Msg::Drain(ack)) => {
                        flush(&db, &flusher, &mut batch).await;
                        let _ = ack.send(());
                    }
                    None => return,
                },
                _ = tick.tick() => {
                    if !batch.is_empty() {
                        flush(&db, &flusher, &mut batch).await;
                    }
                }
            }
        }
    });
    sink
}

async fn flush(db: &Db, sink: &InferenceAudit, batch: &mut Vec<InferenceAuditRecord>) {
    let records = std::mem::take(batch);
    if records.is_empty() {
        return;
    }
    for attempt in 0..FLUSH_RETRIES {
        match write_batch(db, &records).await {
            Ok(()) => return,
            Err(err) if attempt + 1 < FLUSH_RETRIES => {
                eprintln!(
                    "inference-audit flush attempt {} failed, retrying: {err}",
                    attempt + 1
                );
                tokio::time::sleep(FLUSH_RETRY_BACKOFF * (attempt as u32 + 1)).await;
            }
            Err(err) => {
                // These rows left the queue, so the full-queue counter never
                // saw them: count them here or a DB outage loses retained
                // records while the drop metric reads zero.
                sink.dropped
                    .fetch_add(records.len() as u64, Ordering::Relaxed);
                eprintln!(
                    "inference-audit flush failed for {} records: {err}",
                    records.len()
                );
            }
        }
    }
}

const COLUMNS: &str = "api_key_id, request_id, team_id, org_id, risk_class, use_case, model, \
     upstream_model, protocol, prompt, response, finish_reason, tokens_in, tokens_out, ts";

async fn write_batch(db: &Db, records: &[InferenceAuditRecord]) -> Result<(), sqlx::Error> {
    match db {
        Db::Sqlite(pool) => {
            let mut tx = pool.begin().await?;
            let sql = format!(
                "INSERT INTO inference_audit ({COLUMNS}) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"
            );
            for row in records {
                // Stored naive; the gateway treats SQLite datetimes as UTC.
                let ts = row.ts.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
                bind_row(sqlx::query(crate::dbx::audited(&sql)), row)
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            let sql = format!(
                "INSERT INTO inference_audit ({COLUMNS}) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::timestamptz)"
            );
            for row in records {
                let ts = row.ts.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
                bind_row(sqlx::query(crate::dbx::audited(&sql)), row)
                    .bind(&ts)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        }
    }
}

/// The fourteen non-timestamp binds, shared so the two dialects cannot drift
/// in column order.
fn bind_row<'q, DB>(
    query: sqlx::query::Query<'q, DB, DB::Arguments>,
    row: &'q InferenceAuditRecord,
) -> sqlx::query::Query<'q, DB, DB::Arguments>
where
    DB: sqlx::Database,
    &'q str: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    Option<&'q str>: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
    i64: sqlx::Encode<'q, DB> + sqlx::Type<DB>,
{
    query
        .bind(row.api_key_id.as_str())
        .bind(row.request_id.as_deref())
        .bind(row.team_id.as_deref())
        .bind(row.org_id.as_deref())
        .bind(row.risk_class.as_deref())
        .bind(row.use_case.as_deref())
        .bind(row.model.as_str())
        .bind(row.upstream_model.as_deref())
        .bind(row.protocol.as_deref())
        .bind(row.prompt.as_deref())
        .bind(row.response.as_deref())
        .bind(row.finish_reason.as_deref())
        .bind(row.tokens_in)
        .bind(row.tokens_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_queue_counts_lost_records() {
        let sink = sink(&[]);
        for _ in 0..2 {
            sink.record(InferenceAuditRecord {
                api_key_id: "key".into(),
                request_id: None,
                team_id: None,
                org_id: None,
                risk_class: None,
                use_case: None,
                model: "model".into(),
                upstream_model: None,
                protocol: None,
                prompt: None,
                response: None,
                finish_reason: None,
                tokens_in: 0,
                tokens_out: 0,
                ts: chrono::Utc::now(),
            });
        }
        assert_eq!(sink.sink_stats(), (0, 2));
    }

    fn sink(patterns: &[&str]) -> InferenceAudit {
        let redactors = patterns
            .iter()
            .map(|p| fancy_regex::Regex::new(p).expect("pattern"))
            .collect();
        InferenceAudit {
            tx: mpsc::channel::<Msg>(1).0,
            dropped: AtomicU64::new(0),
            redactors,
        }
    }

    /// Reference expectations for these patterns and inputs — `\w` is
    /// Unicode-aware, which the last case depends on.
    #[test]
    fn redaction_replaces_every_match() {
        let s = sink(&[r"[\w.+-]+@[\w-]+\.[\w.]+", r"\bsk-[A-Za-z0-9]{8,}\b"]);
        for (input, expected) in [
            (
                "ask anna@example.de and bob@x.co",
                "ask [REDACTED] and [REDACTED]",
            ),
            ("token sk-ABCDEFGH12345 here", "token [REDACTED] here"),
            ("plain text", "plain text"),
            ("ünïcode ä@ö.de tail", "ünïcode [REDACTED] tail"),
        ] {
            assert_eq!(
                s.redact(Some(input.to_owned())).as_deref(),
                Some(expected),
                "{input:?}"
            );
        }
    }

    #[test]
    fn patterns_apply_in_config_order_and_none_stays_none() {
        // The second pattern sees what the first left behind, so a pattern
        // matching the placeholder itself would compound — config order is
        // part of the contract.
        let s = sink(&[r"secret", r"\[REDACTED\] key"]);
        assert_eq!(
            s.redact(Some("the secret key".to_owned())).as_deref(),
            Some("the [REDACTED]")
        );
        assert_eq!(s.redact(None), None);
    }

    /// A pattern the engine cannot finish on the text stores the field as
    /// `[REDACTED]` — never the content as it came, and never a panic on the
    /// request path.
    #[test]
    fn an_unfinishable_pattern_stores_the_field_redacted() {
        // A backtracking pattern under a tiny limit stands in for the
        // pathological operator pattern on long content.
        let s = InferenceAudit {
            tx: mpsc::channel::<Msg>(1).0,
            dropped: AtomicU64::new(0),
            redactors: vec![fancy_regex::RegexBuilder::new(r"(a|a)*\1b")
                .backtrack_limit(10)
                .build()
                .expect("pattern")],
        };
        let text = "a".repeat(40);
        assert_eq!(s.redact(Some(text)).as_deref(), Some(REDACTED));
        assert_eq!(s.redact(Some("x".to_owned())).as_deref(), Some("x"));
    }

    #[test]
    fn no_patterns_leaves_content_verbatim() {
        let s = sink(&[]);
        let text = "  spaced\ttext\nwith\r\nnewlines  ";
        assert_eq!(s.redact(Some(text.to_owned())).as_deref(), Some(text));
    }

    #[test]
    fn there_is_no_length_cap() {
        // The gateway stores prompt and response verbatim at any length; a
        // cap here would quietly produce a shorter legal record than the
        // plane being migrated from.
        let s = sink(&[r"needle"]);
        let long = format!("{}needle{}", "a".repeat(200_000), "b".repeat(200_000));
        let out = s.redact(Some(long)).expect("some");
        assert_eq!(out.len(), 400_000 + REDACTED.len());
        assert!(out.contains(REDACTED));
    }
}
