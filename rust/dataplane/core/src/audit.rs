//! Denial audit rows, written the way the gateway writes them.
//!
//! Every policy outcome the gateway records on the `/v1` path — an auth
//! failure, a model or region denial, a budget block, an upstream model
//! mismatch — lands in `audit_logs` from here too, so the compliance trail
//! does not thin out when traffic moves to the data plane. Rows carry no
//! prompt or response content and no secrets: an actor (the key id, or a
//! non-reversible 8-hex-char fingerprint of an unknown key), an action, a
//! target and the request's correlation id.
//!
//! Every flushed row extends the gateway's tamper-evidence hash chain. Rows
//! written by this release carry a self-describing `v2:<hex>` hash:
//! `sha256("einfachllm-audit-chain:v2" ‖ field(prev_hash) ‖ field(ts) ‖
//! field(actor) ‖ field(action) ‖ field(target) ‖ field(team_id) ‖
//! field(request_id))`, where `field(v)` is `<byte length>:<bytes>` and an
//! absent value is a single `-`. The length prefixes make the concatenation
//! injective, so no field content can shift a boundary (the old newline join
//! let `"a\nb","c"` and `"a","b\nc"` hash alike), and `request_id` is
//! covered. `\r`, `\n` and `\0` are stripped from every recorded field
//! *before* it is hashed and stored, so the stored text cannot split either;
//! the verifier hashes stored values verbatim, which is why the write
//! boundary is the only place stripping may happen.
//!
//! An admin event also stores where the caller came from (`client_ip`) and
//! what the action name leaves out (`detail`, a JSON object: a new key's name
//! and expiry, the addresses a publication moved). Such a row carries a
//! `v3:<hex>` hash: the v2 fields under the v3 domain, followed by
//! `field(client_ip) ‖ field(detail)`. A row with neither stays v2, so data-plane
//! rows are what they were, and a v2 row that shows either value fails
//! verification: its hash does not cover them.
//!
//! The timestamp is canonicalized as UTC `%Y-%m-%dT%H:%M:%S.%f`
//! (microseconds, always present — so the value is truncated to microseconds
//! *before* it is hashed and stored), a missing team/request id is encoded as
//! absent rather than as the empty string. Rows from an older release carry a
//! bare-hex `row_hash` produced by the legacy newline-joined encoding over the
//! same fields *without* `request_id`; the verifier re-derives those with that
//! legacy encoding, so existing chains keep verifying with no migration. A
//! bare hash whose predecessor is a v2 hash is a downgrade, not a legacy row,
//! and fails verification. Read-head + append
//! is one atomic step per writer: on Postgres the gateway's transaction-scoped
//! advisory lock serializes this process with every other pod; on SQLite
//! `BEGIN IMMEDIATE` takes the write lock before the head is read, so a
//! second process sharing the file cannot fork the chain either.
//! `GET /admin/api/audit/verify` walks rows from every writer as one chain.
//!
//! Same queue + batch-flush shape as the usage writer: a
//! bounded queue, a flusher that retries a failed batch three times with a
//! growing backoff and then drops-and-counts, so a DB outage never wedges a
//! request and never loses events silently (`einfachllm_sink_dropped_total
//! {sink="audit_logs"}`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Timelike;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::auth::Db;

/// `zlib.crc32(b"audit-chain:audit_logs") & 0x7FFF_FFFF` — the gateway's
/// advisory-lock key.
const CHAIN_LOCK_KEY: i64 = 1_229_763_999;
/// `sha256(b"einfachllm-audit-chain-genesis")`.
pub const GENESIS: &str = "1df0356ba28727282abf51cd532805b946e6998ee9aebbf89cb97f8a9a20983f";

/// Domain separator of the v2 canonical encoding. It opens the hashed
/// material, so a v2 digest can never be confused with a legacy one computed
/// over text that happens to look like length-prefixed fields.
const HASH_V2_DOMAIN: &[u8] = b"einfachllm-audit-chain:v2";
/// The self-describing prefix a v2 `row_hash` carries. A stored hash without
/// it is a legacy row and is verified with the old newline encoding.
const HASH_V2_PREFIX: &str = "v2:";

/// The same for a row that carries a client address or a detail.
const HASH_V3_DOMAIN: &[u8] = b"einfachllm-audit-chain:v3";
const HASH_V3_PREFIX: &str = "v3:";

const BATCH_SIZE: usize = 100;
const QUEUE_CAPACITY: usize = 10_000;
const FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const FLUSH_RETRIES: usize = 3;
const FLUSH_RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// The flat shape that lands in `audit_logs`. `team_id` is
/// NULL on the request path — the gateway's denial emitters pass none — and
/// carries the team on the admin write surface, where key and tenancy
/// lifecycle rows are team-scoped. Either way it is part of the hash.
pub struct AuditEvent {
    /// `success` or `error`. Not a stored column — the row carries no status
    /// — but the SIEM forwarder derives a syslog severity from it, so it
    /// travels with the event rather than being reconstructed downstream.
    pub status: &'static str,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub request_id: String,
    pub team_id: Option<String>,
    /// Where an admin request came from. Filled in by [`Audit::record`] from
    /// the running request; always `None` on the data plane.
    pub client_ip: Option<String>,
    /// What the action and target leave out, as a JSON object. Never a secret,
    /// never prompt or response content.
    pub detail: Option<String>,
}

impl AuditEvent {
    /// An event with no team. `success` is the default because most emitters
    /// are admin writes that succeeded; the denial paths use `new_error`.
    /// An event about a caller's own request names their team
    /// (`for_team`), or the team's admins cannot see it.
    pub fn new(actor: String, action: String, target: String, request_id: String) -> AuditEvent {
        AuditEvent {
            status: "success",
            actor,
            action,
            target,
            request_id,
            team_id: None,
            client_ip: None,
            detail: None,
        }
    }

    /// A refusal: the same row, reported to a SIEM at warning severity.
    pub fn new_error(
        actor: String,
        action: String,
        target: String,
        request_id: String,
    ) -> AuditEvent {
        AuditEvent {
            status: "error",
            ..AuditEvent::new(actor, action, target, request_id)
        }
    }

    /// The same event, attributed to a team (empty = none).
    pub fn for_team(mut self, team_id: &str) -> AuditEvent {
        self.team_id = (!team_id.is_empty()).then(|| team_id.to_owned());
        self
    }

    /// The same event with a [`detail`](AuditEvent::detail).
    pub fn with_detail(mut self, detail: &serde_json::Value) -> AuditEvent {
        self.detail = Some(detail.to_string());
        self
    }

    /// The event with `\r`, `\n` and `\0` removed from every recorded text
    /// field. Applied at the write boundary, *before* the field is hashed and
    /// stored (and before the SIEM mirror), so the stored value is exactly
    /// the hashed value and no field can inject a record separator into a
    /// downstream log format. `team_id` is free-form on the admin surface, so
    /// it is stripped too.
    pub fn sanitized(&self) -> AuditEvent {
        AuditEvent {
            status: self.status,
            actor: strip_control_chars(&self.actor),
            action: strip_control_chars(&self.action),
            target: strip_control_chars(&self.target),
            request_id: strip_control_chars(&self.request_id),
            team_id: self.team_id.as_deref().map(strip_control_chars),
            client_ip: self.client_ip.as_deref().map(strip_control_chars),
            detail: self.detail.as_deref().map(strip_control_chars),
        }
    }
}

/// Remove `\r`, `\n` and `\0` — the three bytes that can split a stored
/// value across records in the text formats an audit trail travels through
/// (newline-joined hash material, JSONL export, syslog). Idempotent.
fn strip_control_chars(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

enum AuditMsg {
    Event(Box<AuditEvent>),
    Drain(oneshot::Sender<()>),
}

pub struct Audit {
    tx: mpsc::Sender<AuditMsg>,
    dropped: AtomicU64,
    /// The SIEM forwarder, when one is configured. Fed at `record` rather
    /// than at flush: on the gateway the writer and the forwarder are two
    /// independent callbacks over one payload, so an event still reaches a
    /// collector when the database write fails — which is the direction a
    /// compliance trail wants.
    siem: std::sync::OnceLock<std::sync::Arc<crate::siem::Siem>>,
    /// Notifications about admin actions, when a deployment asks for them. Fed
    /// at `record` for the same reason.
    admin_alerts: std::sync::OnceLock<std::sync::Arc<crate::admin_alerts::AdminAlerts>>,
    metrics: std::sync::OnceLock<std::sync::Arc<crate::metrics::Metrics>>,
}

impl Audit {
    /// Queue one event. A full queue drops it and counts the drop, like the
    /// gateway's batcher: the request path never blocks on the audit sink.
    /// Control characters are stripped here, before the SIEM mirror sees the
    /// event, so the forwarded record and the stored row carry the same text.
    pub fn record(&self, event: AuditEvent) {
        let mut event = event.sanitized();
        if event.client_ip.is_none() {
            event.client_ip = crate::admin_access::admin_address();
            // The data plane counts its own outcomes where it decides them.
            if let (Some(_), Some(metrics)) = (&event.client_ip, self.metrics.get()) {
                let refused = crate::audit_outcome::outcome_of(&event.action).is_some();
                metrics.record_audit(&event.action, if refused { "error" } else { event.status });
            }
        }
        if let Some(alerts) = self.admin_alerts.get() {
            alerts.observe(&event);
        }
        if let Some(siem) = self.siem.get() {
            siem.record(crate::siem::Event::from_audit(&event, chrono::Utc::now()));
        }
        if let Err(
            mpsc::error::TrySendError::Full(AuditMsg::Event(event))
            | mpsc::error::TrySendError::Closed(AuditMsg::Event(event)),
        ) = self.tx.try_send(AuditMsg::Event(Box::new(event)))
        {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!(
                    "audit queue unavailable; dropping {} by {} ({dropped} dropped so far)",
                    event.action, event.actor
                );
            }
        }
    }

    /// Flush everything queued so far and wait for it (shutdown).
    pub async fn drain(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(AuditMsg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// Attach the SIEM forwarder every flushed row is mirrored to.
    pub fn set_siem(&self, siem: std::sync::Arc<crate::siem::Siem>) {
        let _ = self.siem.set(siem);
    }

    /// Attach the metrics that count the admin events.
    pub fn set_metrics(&self, metrics: std::sync::Arc<crate::metrics::Metrics>) {
        let _ = self.metrics.set(metrics);
    }

    /// Attach the notifier that watches the events for admin actions.
    pub fn set_admin_alerts(&self, alerts: std::sync::Arc<crate::admin_alerts::AdminAlerts>) {
        let _ = self.admin_alerts.set(alerts);
    }

    /// (queued events, events dropped) for the sink-health series.
    pub fn sink_stats(&self) -> (i64, u64) {
        let depth = self.tx.max_capacity() - self.tx.capacity();
        (depth as i64, self.dropped.load(Ordering::Relaxed))
    }
}

pub fn start(db: std::sync::Arc<Db>) -> std::sync::Arc<Audit> {
    let (tx, mut rx) = mpsc::channel::<AuditMsg>(QUEUE_CAPACITY);
    let audit = std::sync::Arc::new(Audit {
        tx,
        dropped: AtomicU64::new(0),
        siem: std::sync::OnceLock::new(),
        admin_alerts: std::sync::OnceLock::new(),
        metrics: std::sync::OnceLock::new(),
    });
    let flusher = audit.clone();
    tokio::spawn(async move {
        let mut batch: Vec<AuditEvent> = Vec::new();
        let mut reported = 0;
        let mut tick = tokio::time::interval(FLUSH_INTERVAL);
        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Some(AuditMsg::Event(event)) => {
                        batch.push(*event);
                        if batch.len() >= BATCH_SIZE {
                            flush(&db, &flusher, &mut batch, &mut reported).await;
                        }
                    }
                    Some(AuditMsg::Drain(ack)) => {
                        flush(&db, &flusher, &mut batch, &mut reported).await;
                        let _ = ack.send(());
                    }
                    None => return,
                },
                _ = tick.tick() => {
                    flush(&db, &flusher, &mut batch, &mut reported).await;
                }
            }
        }
    });
    audit
}

/// Write the batch. `reported` is how many lost events the trail already names:
/// the hash chain only proves that no stored row changed, so events that never
/// became a row leave a row saying how many are missing.
async fn flush(db: &Db, audit: &Audit, batch: &mut Vec<AuditEvent>, reported: &mut u64) {
    let mut events = std::mem::take(batch);
    let lost = audit.dropped.load(Ordering::Relaxed);
    let marked = lost > *reported;
    if marked {
        events.push(AuditEvent::new_error(
            "system".to_owned(),
            "audit.events_lost".to_owned(),
            format!("lost={}", lost - *reported),
            uuid::Uuid::new_v4().to_string(),
        ));
    }
    if events.is_empty() {
        return;
    }
    for attempt in 0..FLUSH_RETRIES {
        match write_batch(db, &events).await {
            Ok(()) => {
                *reported = lost;
                return;
            }
            Err(err) if attempt + 1 < FLUSH_RETRIES => {
                eprintln!(
                    "audit flush attempt {} failed, retrying: {err}",
                    attempt + 1
                );
                tokio::time::sleep(FLUSH_RETRY_BACKOFF * (attempt as u32 + 1)).await;
            }
            Err(err) => {
                // These rows left the queue, so the full-queue counter never
                // saw them: count them here or a DB outage loses compliance
                // events while the drop metric reads zero.
                audit
                    .dropped
                    .fetch_add(events.len() as u64 - u64::from(marked), Ordering::Relaxed);
                eprintln!("audit flush failed for {} records: {err}", events.len());
            }
        }
    }
}

/// The timestamp exactly as it participates in the hash (`canonical_ts`).
fn canonical_ts(ts: &chrono::DateTime<chrono::Utc>) -> String {
    ts.format("%Y-%m-%dT%H:%M:%S%.6f").to_string()
}

/// `now()` at the precision the row stores: Postgres `timestamptz` and the
/// gateway's SQLite strings both carry microseconds, and the hashed value
/// must be exactly the stored value.
fn now_micros() -> chrono::DateTime<chrono::Utc> {
    let now = chrono::Utc::now();
    now.with_nanosecond(now.nanosecond() / 1000 * 1000)
        .unwrap_or(now)
}

/// Recompute a *stored* row's hash for verification.
///
/// The timestamp arrives as the string the row holds — a SQLite text column
/// or a Postgres timestamptz rendered by the driver — and has to be reduced
/// to the same canonical form the writer hashed. Keeping that here rather
/// than at the call site means the reader cannot drift from the writer.
///
/// The encoding is chosen from the row's *own* stored hash, so the walk never
/// has to guess a writer version from position: `v2:<hex>` is recomputed with
/// the length-prefixed v2 encoding (which covers `request_id`), a bare hex
/// hash with the legacy newline encoding (which never covered `request_id`).
/// Stored values are hashed verbatim, never re-stripped: the writer strips
/// control characters before hashing and storing, so a stored value that
/// still contains one is not a value the writer could have produced — and
/// legacy rows, written without stripping, only re-derive if their stored
/// bytes are used exactly as they are.
///
/// Only a v3 hash covers `client_ip` and `detail`. An older row that shows one
/// was changed after it was written, so it has no valid hash: the empty string
/// matches nothing.
pub fn stored_row_hash(stored_hash: &str, row: &StoredRow<'_>) -> String {
    let ts = canonical_stored_ts(row.ts);
    if stored_hash.starts_with(HASH_V3_PREFIX) {
        return v3_hash(&[
            Some(row.prev_hash),
            Some(&ts),
            Some(row.actor),
            Some(row.action),
            Some(row.target),
            row.team_id,
            row.request_id,
            row.client_ip,
            row.detail,
        ]);
    }
    if row.client_ip.is_some() || row.detail.is_some() {
        return String::new();
    }
    if stored_hash.starts_with(HASH_V2_PREFIX) {
        let material = v2_material(&[
            Some(row.prev_hash),
            Some(&ts),
            Some(row.actor),
            Some(row.action),
            Some(row.target),
            row.team_id,
            row.request_id,
        ]);
        format!("{HASH_V2_PREFIX}{}", hex::encode(Sha256::digest(material)))
    } else {
        legacy_hash(
            row.prev_hash,
            &ts,
            row.actor,
            row.action,
            row.target,
            row.team_id,
        )
    }
}

/// A stored audit row's covered fields, as the verifier reads them back.
/// Grouped rather than passed one by one: the writer and the verifier must
/// cover the same set, and a struct makes a missing field a compile error
/// instead of a silently-shorter hash.
pub struct StoredRow<'a> {
    pub prev_hash: &'a str,
    pub ts: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub team_id: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub client_ip: Option<&'a str>,
    pub detail: Option<&'a str>,
}

/// A stored timestamp in the writer's canonical form: `T` separator, six
/// fractional digits, no timezone suffix.
fn canonical_stored_ts(stored: &str) -> String {
    let trimmed = stored.trim_end_matches("+00:00").trim_end_matches('Z');
    let replaced = trimmed.replacen(' ', "T", 1);
    match replaced.split_once('.') {
        Some((head, frac)) => {
            let mut micros = frac
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .to_owned();
            micros.truncate(6);
            while micros.len() < 6 {
                micros.push('0');
            }
            format!("{head}.{micros}")
        }
        None => format!("{replaced}.000000"),
    }
}

/// One field of the v2 canonical encoding: `<length>:<bytes>`, or a lone `-`
/// for an absent value. The length prefix makes the concatenation injective:
/// no byte of a field's content can move a boundary, so
/// `("a\nb", "c")` and `("a", "b\nc")` no longer collide. `-` cannot be
/// confused with a length prefix, which always starts with a digit.
fn push_v2_field(material: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            material.extend_from_slice(value.len().to_string().as_bytes());
            material.push(b':');
            material.extend_from_slice(value.as_bytes());
        }
        None => material.push(b'-'),
    }
}

/// The hashed material of a v2 row, in order: the domain separator, then the
/// fields. The separator is inside the hash, so a v2 digest cannot be
/// confused with a legacy digest over text that happens to look like the v2
/// framing.
fn v2_material(fields: &[Option<&str>]) -> Vec<u8> {
    material(HASH_V2_DOMAIN, fields)
}

fn v3_hash(fields: &[Option<&str>; 9]) -> String {
    let material = material(HASH_V3_DOMAIN, fields);
    format!("{HASH_V3_PREFIX}{}", hex::encode(Sha256::digest(material)))
}

fn material(domain: &[u8], fields: &[Option<&str>]) -> Vec<u8> {
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(domain);
    for field in fields {
        push_v2_field(&mut material, *field);
    }
    material
}

/// The legacy encoding: newline-joined fields, no `request_id`, a missing
/// team as the empty string. Kept only to re-derive hashes written by an
/// older release; new rows never use it.
fn legacy_hash(
    prev_hash: &str,
    canonical_ts: &str,
    actor: &str,
    action: &str,
    target: &str,
    team_id: Option<&str>,
) -> String {
    let material = [
        prev_hash,
        canonical_ts,
        actor,
        action,
        target,
        team_id.unwrap_or(""),
    ]
    .join("\n");
    hex::encode(Sha256::digest(material.as_bytes()))
}

/// `chain_hash`: the v2 self-describing hash of a new row.
fn chain_hash(
    prev_hash: &str,
    ts: &chrono::DateTime<chrono::Utc>,
    actor: &str,
    action: &str,
    target: &str,
    team_id: Option<&str>,
    request_id: &str,
) -> String {
    let canonical_ts = canonical_ts(ts);
    let material = v2_material(&[
        Some(prev_hash),
        Some(&canonical_ts),
        Some(actor),
        Some(action),
        Some(target),
        team_id,
        Some(request_id),
    ]);
    format!("{HASH_V2_PREFIX}{}", hex::encode(Sha256::digest(material)))
}

const HEAD_SQL: &str = "SELECT row_hash FROM audit_logs WHERE row_hash IS NOT NULL \
     ORDER BY id DESC LIMIT 1";

struct ChainedRow<'a> {
    event: &'a AuditEvent,
    ts: chrono::DateTime<chrono::Utc>,
    prev_hash: String,
    row_hash: String,
}

/// Extend the chain from `head` over `events`, in order. `head` is the last
/// stored `row_hash` — possibly a legacy bare-hex value, which a v2 row then
/// names as its `prev_hash`; that is deliberate, the link stays exact.
fn chain_rows<'a>(head: Option<String>, events: &'a [AuditEvent]) -> Vec<ChainedRow<'a>> {
    let mut prev = head.unwrap_or_else(|| GENESIS.to_owned());
    events
        .iter()
        .map(|event| {
            let ts = now_micros();
            let row_hash = if event.client_ip.is_some() || event.detail.is_some() {
                v3_hash(&[
                    Some(&prev),
                    Some(&canonical_ts(&ts)),
                    Some(&event.actor),
                    Some(&event.action),
                    Some(&event.target),
                    event.team_id.as_deref(),
                    Some(&event.request_id),
                    event.client_ip.as_deref(),
                    event.detail.as_deref(),
                ])
            } else {
                chain_hash(
                    &prev,
                    &ts,
                    &event.actor,
                    &event.action,
                    &event.target,
                    event.team_id.as_deref(),
                    &event.request_id,
                )
            };
            ChainedRow {
                event,
                ts,
                prev_hash: std::mem::replace(&mut prev, row_hash.clone()),
                row_hash,
            }
        })
        .collect()
}

/// Whether a stored `row_hash` is a self-describing one (v2 or v3). Used by the
/// verifier to refuse a downgrade: a bare (legacy) hash appended after a versioned
/// row would otherwise let a tampered row re-derive under the legacy encoding
/// and still match its own stored hash. Chaining catches it everywhere but the
/// last row; this catch covers that one too.
pub fn is_versioned_hash(stored_hash: &str) -> bool {
    stored_hash.starts_with(HASH_V2_PREFIX) || stored_hash.starts_with(HASH_V3_PREFIX)
}

async fn write_batch(db: &Db, events: &[AuditEvent]) -> Result<(), sqlx::Error> {
    // The write boundary strips control characters itself, not only in
    // `record`: the stored value must be exactly the hashed value whether the
    // event arrived through the queue or straight from a caller.
    let events: Vec<AuditEvent> = events.iter().map(AuditEvent::sanitized).collect();
    match db {
        Db::Sqlite(pool) => {
            // BEGIN IMMEDIATE: the write lock is taken *before* the head is
            // read, so no other writer can append between read and insert.
            // `begin_with`, not a hand-rolled `BEGIN IMMEDIATE` on a pooled
            // connection: sqlx tracks a transaction it opened and rolls it
            // back when the guard is dropped. A raw `BEGIN` is invisible to
            // that bookkeeping, so a dropped flush future would hand the
            // connection back to the pool still inside a write transaction,
            // holding SQLite's RESERVED lock against every other writer.
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            let result = async {
                let head = sqlx::query_scalar::<_, String>(HEAD_SQL)
                    .fetch_optional(&mut *tx)
                    .await?;
                for row in chain_rows(head, &events) {
                    // Stored naive; the gateway treats SQLite datetimes as UTC.
                    let ts = row.ts.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
                    sqlx::query(
                        "INSERT INTO audit_logs (actor, action, target, request_id, team_id, \
                         ts, prev_hash, row_hash, client_ip, detail) \
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    )
                    .bind(&row.event.actor)
                    .bind(&row.event.action)
                    .bind(&row.event.target)
                    .bind(&row.event.request_id)
                    .bind(&row.event.team_id)
                    .bind(&ts)
                    .bind(&row.prev_hash)
                    .bind(&row.row_hash)
                    .bind(&row.event.client_ip)
                    .bind(&row.event.detail)
                    .execute(&mut *tx)
                    .await?;
                }
                Ok::<(), sqlx::Error>(())
            }
            .await;
            match result {
                Ok(()) => tx.commit().await,
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(err)
                }
            }
        }
        Db::Postgres(pool) => {
            let mut tx = pool.begin().await?;
            // The gateway's lock: released on commit or rollback, so a retried
            // flush re-reads the head and cannot fork the chain.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(CHAIN_LOCK_KEY)
                .execute(&mut *tx)
                .await?;
            let head = sqlx::query_scalar::<_, String>(HEAD_SQL)
                .fetch_optional(&mut *tx)
                .await?;
            for row in chain_rows(head, &events) {
                let ts = row.ts.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
                sqlx::query(
                    "INSERT INTO audit_logs (actor, action, target, request_id, team_id, \
                     ts, prev_hash, row_hash, client_ip, detail) \
                     VALUES ($1,$2,$3,$4,$5,$6::timestamptz,$7,$8,$9,$10)",
                )
                .bind(&row.event.actor)
                .bind(&row.event.action)
                .bind(&row.event.target)
                .bind(&row.event.request_id)
                .bind(&row.event.team_id)
                .bind(&ts)
                .bind(&row.prev_hash)
                .bind(&row.row_hash)
                .bind(&row.event.client_ip)
                .bind(&row.event.detail)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use sqlx::Row;

    #[test]
    fn closed_queue_counts_lost_events() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let audit = Audit {
            tx,
            dropped: AtomicU64::new(0),
            siem: std::sync::OnceLock::new(),
            admin_alerts: std::sync::OnceLock::new(),
            metrics: std::sync::OnceLock::new(),
        };
        for _ in 0..2 {
            audit.record(AuditEvent::new(
                "actor".into(),
                "action".into(),
                "target".into(),
                "id".into(),
            ));
        }
        assert_eq!(audit.sink_stats(), (0, 2));
    }

    /// Rows the flusher wrote: (action, target, ts, prev_hash, row_hash).
    async fn rows(pool: &sqlx::SqlitePool) -> Vec<(String, String, String, String, String)> {
        sqlx::query(
            "SELECT actor, action, target, request_id, ts, prev_hash, row_hash \
             FROM audit_logs ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .expect("read audit rows")
        .into_iter()
        .map(|r| {
            (
                r.get::<String, _>("action"),
                r.get::<String, _>("target"),
                r.get::<String, _>("ts"),
                r.get::<String, _>("prev_hash"),
                r.get::<String, _>("row_hash"),
            )
        })
        .collect()
    }

    #[test]
    fn chain_hash_matches_the_v2_reference() {
        // A reference v2 hash: prev "abc", 2026-09-01T12:00:00.123456Z,
        // "conf-1", "model.denied", target "m", no team, request "req-1".
        let ts = chrono::Utc.with_ymd_and_hms(2026, 9, 1, 12, 0, 0).unwrap();
        let ts = ts.with_nanosecond(123_456_000).unwrap();
        assert_eq!(canonical_ts(&ts), "2026-09-01T12:00:00.123456");
        // `sha256(b"einfachllm-audit-chain:v2" ++ "3:abc" ++
        // "26:2026-09-01T12:00:00.123456" ++ "6:conf-1" ++
        // "12:model.denied" ++ "1:m" ++ "-" ++ "5:req-1")` — an absent team
        // is the bare `-`, not an empty field, so absent and `""` differ.
        assert_eq!(
            chain_hash("abc", &ts, "conf-1", "model.denied", "m", None, "req-1"),
            "v2:e301dd1b318834f0e763e02ce64461473e774669ae9eb842f663c591d1b5282f"
        );
        assert_ne!(
            chain_hash("abc", &ts, "conf-1", "model.denied", "m", None, "req-1"),
            chain_hash("abc", &ts, "conf-1", "model.denied", "m", Some(""), "req-1")
        );
        assert_eq!(
            GENESIS,
            hex::encode(Sha256::digest(b"einfachllm-audit-chain-genesis"))
        );
        // The legacy encoding is still re-derivable for old rows, and it is
        // what the bare-hex reference value was produced with.
        assert_eq!(
            legacy_hash(
                "abc",
                "2026-09-01T12:00:00.123456",
                "conf-1",
                "model.denied",
                "m",
                None
            ),
            "58d07e894377896411f42634ef7662f132ea1f53a2d95d49a802e4ab4477bd55"
        );
    }

    /// The old newline join was ambiguous: `("a\nb","c")` and `("a","b\nc")`
    /// hashed the same material. The v2 length prefixes make that impossible.
    #[test]
    fn delimiter_shift_cannot_reuse_a_hash() {
        let ts = chrono::Utc.with_ymd_and_hms(2026, 9, 1, 12, 0, 0).unwrap();
        let ts = ts.with_nanosecond(0).unwrap();
        let shifted = chain_hash("abc", &ts, "a\nb", "c", "m", None, "r");
        let plain = chain_hash("abc", &ts, "a", "b\nc", "m", None, "r");
        assert_ne!(shifted, plain);
        // The legacy encoding still collides on that input — which is exactly
        // why new rows never use it. Kept as documentation of the flaw.
        assert_eq!(
            legacy_hash("abc", "2026-09-01T12:00:00.000000", "a\nb", "c", "m", None),
            legacy_hash("abc", "2026-09-01T12:00:00.000000", "a", "b\nc", "m", None)
        );
    }

    /// `request_id` is inside the covered material: a row's hash changes when
    /// only the correlation id changes.
    #[test]
    fn request_id_is_covered_by_the_hash() {
        let ts = chrono::Utc.with_ymd_and_hms(2026, 9, 1, 12, 0, 0).unwrap();
        let ts = ts.with_nanosecond(0).unwrap();
        assert_ne!(
            chain_hash("abc", &ts, "conf-1", "a", "m", None, "req-1"),
            chain_hash("abc", &ts, "conf-1", "a", "m", None, "req-2")
        );
        let v2 = chain_hash("abc", &ts, "conf-1", "a", "m", None, "req-1");
        // And the verifier agrees with the writer over the stored row.
        assert_eq!(
            stored_row_hash(
                &v2,
                &StoredRow {
                    prev_hash: "abc",
                    ts: "2026-09-01 12:00:00.000000",
                    actor: "conf-1",
                    action: "a",
                    target: "m",
                    team_id: None,
                    request_id: Some("req-1"),
                    client_ip: None,
                    detail: None
                }
            ),
            v2
        );
        assert_ne!(
            stored_row_hash(
                &v2,
                &StoredRow {
                    prev_hash: "abc",
                    ts: "2026-09-01 12:00:00.000000",
                    actor: "conf-1",
                    action: "a",
                    target: "m",
                    team_id: None,
                    request_id: Some("req-2"),
                    client_ip: None,
                    detail: None
                }
            ),
            v2
        );
    }

    /// A row written by an older release (bare hex, no `request_id` covered)
    /// still verifies, using the legacy encoding, with no migration.
    #[test]
    fn legacy_rows_still_verify() {
        let legacy = legacy_hash(
            "abc",
            "2026-09-01T12:00:00.123456",
            "conf-1",
            "model.denied",
            "m",
            None,
        );
        assert_eq!(
            stored_row_hash(
                &legacy,
                &StoredRow { prev_hash: "abc", ts: "2026-09-01 12:00:00.123456", actor: "conf-1", action: "model.denied", target: "m", team_id: None, request_id: // A legacy row was written before `request_id` was covered:
                // the stored value is ignored by the legacy encoding.
                Some("req-1"), client_ip: None, detail: None }
            ),
            legacy
        );
        // Tampering with a legacy row still breaks it.
        assert_ne!(
            stored_row_hash(
                &legacy,
                &StoredRow {
                    prev_hash: "abc",
                    ts: "2026-09-01 12:00:00.123456",
                    actor: "conf-1",
                    action: "model.allowed",
                    target: "m",
                    team_id: None,
                    request_id: None,
                    client_ip: None,
                    detail: None
                }
            ),
            legacy
        );
    }

    #[test]
    fn control_characters_are_stripped_before_hashing_and_storage() {
        let dirty = AuditEvent::new(
            "ac\ntor".to_owned(),
            "act\rion".to_owned(),
            "tar\0get".to_owned(),
            "req\nid".to_owned(),
        );
        let clean = dirty.sanitized();
        assert_eq!(clean.actor, "actor");
        assert_eq!(clean.action, "action");
        assert_eq!(clean.target, "target");
        assert_eq!(clean.request_id, "reqid");
        // Stripping is idempotent, so what is stored is what is hashed.
        assert_eq!(clean.sanitized().actor, clean.actor);
        let team = AuditEvent {
            team_id: Some("te\nam".to_owned()),
            ..dirty
        }
        .sanitized();
        assert_eq!(team.team_id.as_deref(), Some("team"));
    }

    #[test]
    fn timestamps_are_truncated_to_the_stored_precision() {
        let ts = now_micros();
        assert_eq!(ts.nanosecond() % 1000, 0);
        assert_eq!(canonical_ts(&ts).len(), "2026-09-01T12:00:00.123456".len());
    }

    fn event(action: &str) -> AuditEvent {
        AuditEvent::new(
            "conf-1".to_owned(),
            action.to_owned(),
            "m".to_owned(),
            "req".to_owned(),
        )
    }

    #[tokio::test]
    async fn lost_events_leave_one_row_that_counts_them() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite");
        let db = Db::Sqlite(pool.clone());
        let audit = Audit {
            tx: mpsc::channel(1).0,
            dropped: AtomicU64::new(3),
            siem: std::sync::OnceLock::new(),
            admin_alerts: std::sync::OnceLock::new(),
            metrics: std::sync::OnceLock::new(),
        };
        let mut reported = 0;
        // Without a table the write fails: nothing is reported yet, and the
        // marker itself does not count as a lost event.
        flush(&db, &audit, &mut vec![event("a")], &mut reported).await;
        assert_eq!((audit.sink_stats().1, reported), (4, 0));
        crate::schema::migrate(&db).await.expect("migrate");
        flush(&db, &audit, &mut vec![event("b")], &mut reported).await;
        flush(&db, &audit, &mut Vec::new(), &mut reported).await;
        let written: Vec<(String, String)> = rows(&pool)
            .await
            .into_iter()
            .map(|row| (row.0, row.1))
            .collect();
        let expected = [("b", "m"), ("audit.events_lost", "lost=4")]
            .map(|(action, target)| (action.to_owned(), target.to_owned()));
        assert_eq!(written, expected);
    }

    #[test]
    fn rows_link_from_the_head_or_genesis() {
        let events = [event("a"), event("b")];
        let rows = chain_rows(None, &events);
        assert_eq!(rows[0].prev_hash, GENESIS);
        assert_eq!(rows[1].prev_hash, rows[0].row_hash);
        assert_eq!(
            rows[1].row_hash,
            chain_hash(
                &rows[0].row_hash,
                &rows[1].ts,
                "conf-1",
                "b",
                "m",
                None,
                "req"
            )
        );
        let rows = chain_rows(Some("head".to_owned()), &events);
        assert_eq!(rows[0].prev_hash, "head");
    }

    async fn sqlite() -> sqlx::SqlitePool {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query(
            "CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, \
             action TEXT NOT NULL, target TEXT NOT NULL, request_id TEXT, team_id TEXT, \
             ts DATETIME NOT NULL, prev_hash TEXT, row_hash TEXT, client_ip TEXT, detail TEXT)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn batches_extend_the_stored_chain() {
        let pool = sqlite().await;
        let db = Db::Sqlite(pool.clone());
        write_batch(&db, &[event("model.denied")]).await.unwrap();
        write_batch(&db, &[event("budget.key"), event("region.denied")])
            .await
            .unwrap();
        let rows = rows(&pool).await;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].3, GENESIS);
        // Each row's prev_hash is its predecessor's row_hash — across
        // batches, because the second batch read the first's head.
        assert_eq!(rows[1].3, rows[0].4);
        assert_eq!(rows[2].3, rows[1].4);
        // And the stored ts re-hashes to the stored row_hash, exactly like
        // the gateway's verifier (naive SQLite string, treated as UTC).
        for row in &rows {
            let ts = chrono::NaiveDateTime::parse_from_str(&row.2, "%Y-%m-%d %H:%M:%S%.f")
                .unwrap()
                .and_utc();
            assert_eq!(
                chain_hash(&row.3, &ts, "conf-1", &row.0, &row.1, None, "req"),
                row.4
            );
            // Every newly written hash is self-describing.
            assert!(row.4.starts_with("v2:"), "{}", row.4);
            assert!(is_versioned_hash(&row.4));
        }
    }

    /// A row with a client address or a detail is hashed over both, one without
    /// keeps the v2 hash, and neither value can be added, changed or removed
    /// later without breaking the row.
    #[tokio::test]
    async fn the_client_address_and_the_detail_are_covered_by_the_hash() {
        let pool = sqlite().await;
        let db = Db::Sqlite(pool.clone());
        let mut admin = event("key.mint").with_detail(&serde_json::json!({"name": "ci"}));
        admin.client_ip = Some("203.0.113.9".to_owned());
        write_batch(&db, &[event("model.denied"), admin])
            .await
            .unwrap();
        let rows = rows(&pool).await;
        assert!(rows[0].4.starts_with("v2:"));
        assert!(rows[1].4.starts_with("v3:"));
        assert_eq!(rows[1].3, rows[0].4);
        let hash = |row: usize, client_ip, detail| {
            let row = &rows[row];
            stored_row_hash(
                &row.4,
                &StoredRow {
                    prev_hash: &row.3,
                    ts: &row.2,
                    actor: "conf-1",
                    action: &row.0,
                    target: &row.1,
                    team_id: None,
                    request_id: Some("req"),
                    client_ip,
                    detail,
                },
            )
        };
        let detail = Some(r#"{"name":"ci"}"#);
        assert_eq!(hash(1, Some("203.0.113.9"), detail), rows[1].4);
        assert_ne!(hash(1, Some("203.0.113.8"), detail), rows[1].4);
        assert_ne!(hash(1, None, detail), rows[1].4);
        assert_ne!(hash(1, Some("203.0.113.9"), None), rows[1].4);
        assert_eq!(hash(0, None, None), rows[0].4);
        assert_ne!(hash(0, Some("203.0.113.9"), None), rows[0].4);
        assert_ne!(hash(0, None, detail), rows[0].4);
    }

    #[tokio::test]
    async fn queue_drains_through_the_flusher() {
        let pool = sqlite().await;
        let audit = start(std::sync::Arc::new(Db::Sqlite(pool.clone())));
        audit.record(event("auth.invalid_key"));
        audit.drain().await;
        assert_eq!(rows(&pool).await.len(), 1);
        assert_eq!(audit.sink_stats(), (0, 0));
    }
}
