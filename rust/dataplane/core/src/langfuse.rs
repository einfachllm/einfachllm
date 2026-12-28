//! The Langfuse exporter.
//!
//! Content-free by default: the ingestion body carries identifiers, timings,
//! token counts and cost, and never a prompt or a completion. Content is
//! attached only when all three switches are on for a request — capture
//! (`audit_content` on the key or team), the deployment's `include_content`,
//! and the team's `allow_content_export_langfuse` grant (docs/observability.md,
//! "Prompt/response content: three switches"). The default content-free
//! property is what lets an EU-first deployment use a SaaS observability
//! backend at all, so the test below asserts the generation body's key set is
//! exactly the allowlist rather than merely "contains what we expect".
//!
//! Each request expands into two events — a trace and a generation — posted
//! together as one `{"batch": [...]}`. A 207 is a partial success whose
//! `errors` array names the rejected event ids; the drop count is in
//! *payloads*, not events, because one rejected generation still means that
//! request did not land.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::auth::Db;
use crate::inference_audit::CapturedContent;
use crate::metering::UsageEvent;

const BATCH_SIZE: usize = 50;
const QUEUE_CAPACITY: usize = 10_000;
/// How long one batch waits for the capture sink to write its rows. Longer than
/// a write that fails twice and is retried (0.5 s + 1 s + 2 s): giving up
/// earlier posts the generation without its content, and nothing sends it later.
const CAPTURE_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, serde::Deserialize)]
pub struct LangfuseConfig {
    pub enabled: bool,
    pub host: String,
    pub public_key: String,
    pub secret_key: String,
    pub batch_size: usize,
    pub max_queue: usize,
    /// The deployment's switch for the content mirror. Even with it on, a
    /// generation carries content only when that request captured some and
    /// its team granted the export.
    #[serde(default)]
    pub include_content: bool,
}

enum Msg {
    Event(Box<UsageEvent>),
    Drain(tokio::sync::oneshot::Sender<()>),
}

pub struct Langfuse {
    tx: tokio::sync::mpsc::Sender<Msg>,
    dropped: Arc<AtomicU64>,
}

impl crate::metering::SpanSink for Langfuse {
    fn record(&self, event: &UsageEvent) {
        if self
            .tx
            .try_send(Msg::Event(Box::new(event.clone())))
            .is_err()
        {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!("langfuse queue full; dropping event ({dropped} dropped so far)");
            }
        }
    }
}

impl Langfuse {
    /// Deliver everything queued so far and wait for it (shutdown).
    pub async fn drain(&self) {
        let (ack, done) = tokio::sync::oneshot::channel();
        if self.tx.send(Msg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }

    /// (queued events, events dropped) for the sink-health series.
    pub fn sink_stats(&self) -> (i64, u64) {
        let depth = self.tx.max_capacity() - self.tx.capacity();
        (depth as i64, self.dropped.load(Ordering::Relaxed))
    }
}

/// How many queued payloads a 207 partial-success body rejected: the
/// distinct source payloads behind its `errors` ids, via the id map the
/// batch was posted with. An entry that names no known id still counts one
/// payload — it is a rejection this side cannot attribute, not a success.
/// Unparseable means uncountable — the caller treats the batch as lost
/// rather than guessing.
fn rejected_payloads(body: &serde_json::Value, owners: &HashMap<String, String>) -> Option<usize> {
    let errors = body.get("errors")?.as_array()?;
    let mut payloads = HashSet::new();
    let mut unmapped = 0;
    for error in errors {
        match error
            .get("id")
            .and_then(|id| id.as_str())
            .and_then(|id| owners.get(id))
        {
            Some(request_id) => {
                payloads.insert(request_id.clone());
            }
            None => unmapped += 1,
        }
    }
    Some(payloads.len() + unmapped)
}

/// `live_config` is the serving state's snapshot handle: the exporter reads
/// `include_content` from it per batch, so `POST /admin/reload` switches the
/// content mirror without a restart. `cfg` itself stays the startup contract
/// (enabled/host/keys are restart-only, like every exporter).
pub fn start(
    cfg: LangfuseConfig,
    client: reqwest::Client,
    db: Arc<Db>,
    live_config: Arc<std::sync::RwLock<Arc<crate::config::DpConfig>>>,
) -> Arc<Langfuse> {
    let capacity = cfg.max_queue.clamp(1, QUEUE_CAPACITY);
    let batch_size = cfg.batch_size.clamp(1, BATCH_SIZE);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(capacity);
    let dropped = Arc::new(AtomicU64::new(0));
    let task_dropped = dropped.clone();
    let url = format!("{}/api/public/ingestion", cfg.host.trim_end_matches('/'));
    tokio::spawn(async move {
        loop {
            let first = match rx.recv().await {
                Some(Msg::Event(event)) => *event,
                Some(Msg::Drain(ack)) => {
                    let _ = ack.send(());
                    continue;
                }
                None => return,
            };
            let mut batch = vec![first];
            // A drain behind queued events is answered once they are posted.
            let mut drain: Option<tokio::sync::oneshot::Sender<()>> = None;
            while batch.len() < batch_size {
                match rx.try_recv() {
                    Ok(Msg::Event(event)) => batch.push(*event),
                    Ok(Msg::Drain(ack)) => {
                        drain = Some(ack);
                        break;
                    }
                    Err(_) => break,
                }
            }
            // Read the deployment's content switch from the live snapshot
            // per batch, not once at start: a reload flips it immediately.
            let include_content = live_include_content(&live_config);
            // One shared flush deadline for the whole batch: a batch whose
            // capture rows never land costs one wait, not one per event.
            let flush_deadline = Instant::now() + CAPTURE_WAIT;
            let mut bodies = Vec::new();
            // Which queued payload each posted event came from: a 207 names
            // rejected *events*, but the drop count is in payloads.
            let mut owners: HashMap<String, String> = HashMap::new();
            for usage in &batch {
                // Resolve at delivery, not enqueue: a grant revoked while the
                // batch sat in the queue must already be in effect, and a
                // purge that removed the row means no content leaves.
                let content = content_for_export(&db, usage, include_content, flush_deadline).await;
                for (id, body) in events_with_ids(usage, content.as_ref()) {
                    owners.insert(id, usage.request_id.clone());
                    bodies.push(body);
                }
            }
            let response = client
                .post(&url)
                .basic_auth(&cfg.public_key, Some(&cfg.secret_key))
                .timeout(Duration::from_secs(10))
                .json(&serde_json::json!({"batch": bodies}))
                .send()
                .await;
            match response {
                Ok(resp) if resp.status().as_u16() == 207 => {
                    match resp.json::<serde_json::Value>().await {
                        Ok(body) => match rejected_payloads(&body, &owners) {
                            Some(0) => {}
                            Some(lost) => {
                                task_dropped.fetch_add(lost as u64, Ordering::Relaxed);
                                eprintln!(
                                    "langfuse partially rejected {lost} of {} payloads (HTTP 207)",
                                    batch.len()
                                );
                            }
                            None => {
                                task_dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
                                eprintln!(
                                    "langfuse 207 response has no errors array; \
                                     dropping batch of {}",
                                    batch.len()
                                );
                            }
                        },
                        Err(err) => {
                            task_dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
                            eprintln!(
                                "langfuse 207 response unreadable, dropping batch of {}: {err}",
                                batch.len()
                            );
                        }
                    }
                }
                // A 3xx is a failure, not a hop to follow.
                Ok(resp) if !resp.status().is_success() => {
                    task_dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    eprintln!(
                        "langfuse rejected a batch of {} with HTTP {}",
                        batch.len(),
                        resp.status().as_u16()
                    );
                }
                Err(err) => {
                    task_dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    eprintln!("langfuse delivery failed: {err}");
                }
                Ok(_) => {}
            }
            if let Some(ack) = drain {
                let _ = ack.send(());
            }
        }
    });
    Arc::new(Langfuse { tx, dropped })
}

/// The deployment's content switch, read from the live snapshot at delivery
/// time: `POST /admin/reload` swaps the snapshot and the next batch follows
/// it — no restart. An absent langfuse section fails closed.
fn live_include_content(live_config: &std::sync::RwLock<Arc<crate::config::DpConfig>>) -> bool {
    live_config
        .read()
        .expect("config lock")
        .langfuse
        .as_ref()
        .is_some_and(|c| c.include_content)
}

/// What this request may mirror: the captured row's content, but only when
/// the deployment switch is on and the delivery-time team grant holds. The
/// switch check comes first so an off deployment performs no lookup at all;
/// every lookup failure fails closed (no content) rather than dropping the
/// generation. `flush_deadline` is shared by the whole batch, so the bounded
/// wait for the capture sink costs [`CAPTURE_WAIT`] per batch, not per event.
async fn content_for_export(
    db: &Db,
    event: &UsageEvent,
    include_content: bool,
    flush_deadline: Instant,
) -> Option<CapturedContent> {
    if !include_content {
        return None;
    }
    // The grant and the capture opt-in are read together, at delivery, so a
    // revoke (or a key disabled for capture) applies to an already-queued
    // batch. The gate is anchored to the REQUEST's team: a key that moved
    // teams since capture matches no row here and fails closed, so the old
    // team's content never leaves under the new team's grant. No capture
    // opt-in means no wait and no content.
    let (grant, captured) = match crate::dbx::all_rows_with(
        db,
        "SELECT t.allow_content_export_langfuse AS grant, \
         (k.audit_content OR t.audit_content) AS captured \
         FROM api_keys k JOIN teams t ON t.id = k.team_id \
         WHERE k.id = ? AND k.team_id = ?",
        &[
            crate::dbx::Val::str(&event.key_id),
            crate::dbx::Val::str(&event.team_id),
        ],
    )
    .await
    {
        Ok(rows) => match rows.first() {
            Some(row) => (row.bool_("grant"), row.bool_("captured")),
            None => return None,
        },
        Err(err) => {
            eprintln!(
                "langfuse content gate lookup failed for key {}: {err}",
                event.key_id
            );
            return None;
        }
    };
    if !grant || !captured {
        return None;
    }
    // The capture sink and this exporter are two queues fed by the same
    // finalizer: the row is usually still in the capture batch when the
    // generation is ready to post. Wait for its flush until the batch's
    // shared deadline rather than ship a content-free generation for a
    // request that did capture; a row that never lands still fails closed,
    // content-free. The lookup is pinned to the event's own key and team —
    // request_id alone is a client-controlled log tag, not an identity.
    loop {
        match crate::inference_audit::captured_content(
            db,
            &event.request_id,
            &event.key_id,
            &event.team_id,
        )
        .await
        {
            Ok(Some(content)) => return Some(content),
            Ok(None) if Instant::now() < flush_deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok(None) => return None,
            Err(err) => {
                eprintln!(
                    "langfuse content lookup failed for request {}: {err}",
                    event.request_id
                );
                return None;
            }
        }
    }
}

/// The trace and the generation for one request, in that order.
pub fn events_for(event: &UsageEvent) -> Vec<serde_json::Value> {
    events_for_content(event, None)
}

/// [`events_for`] with the captured content to attach to the generation.
pub fn events_for_content(
    event: &UsageEvent,
    content: Option<&CapturedContent>,
) -> Vec<serde_json::Value> {
    events_with_ids(event, content)
        .into_iter()
        .map(|(_, body)| body)
        .collect()
}

/// The same pair with each event's ingestion id, so a 207's rejected ids
/// map back to the queued payload they came from.
fn events_with_ids(
    event: &UsageEvent,
    content: Option<&CapturedContent>,
) -> Vec<(String, serde_json::Value)> {
    let start = crate::textfmt::utc_timestamp(event.ts);
    let end = crate::textfmt::utc_timestamp(
        event.ts + chrono::Duration::milliseconds(event.latency_ms.max(0)),
    );
    let mut trace_meta = serde_json::Map::new();
    trace_meta.insert("team_id".into(), event.team_id.clone().into());
    if let Some(org) = &event.org_id {
        trace_meta.insert("org_id".into(), org.clone().into());
    }
    trace_meta.insert("api_key_id".into(), event.key_id.clone().into());
    if let Some(protocol) = event.protocol {
        trace_meta.insert("protocol".into(), protocol.into());
    }
    let mut trace = serde_json::json!({
        "id": event.request_id,
        "timestamp": start,
        "name": call_type(event),
        "metadata": trace_meta,
    });
    if let Some(user) = &event.end_user {
        trace["userId"] = user.clone().into();
    }
    if let Some(session) = &event.session_id {
        trace["sessionId"] = session.clone().into();
    }
    if let Some(agent) = &event.agent {
        trace["tags"] = serde_json::json!([agent]);
    }

    let mut generation = serde_json::json!({
        "id": format!("{}-generation", event.request_id),
        "traceId": event.request_id,
        "name": call_type(event),
        "startTime": start,
        "endTime": end,
        "model": event.model,
        "level": if event.status == "error" { "ERROR" } else { "DEFAULT" },
        "usage": {
            "input": event.tokens_in,
            "output": event.tokens_out,
            "unit": "TOKENS",
            "totalCost": event.cost,
        },
        "metadata": {
            "provider": event.provider_id,
            "protocol": event.protocol,
            "stream": event.stream,
            "cached_tokens": event.cached_tokens,
        },
    });
    if let Some(ttft) = event.ttft_ms {
        generation["completionStartTime"] =
            crate::textfmt::utc_timestamp(event.ts + chrono::Duration::milliseconds(ttft)).into();
    }
    if let Some(reason) = &event.finish_reason {
        generation["metadata"]["finish_reason"] = reason.clone().into();
    }
    // The mirror is exactly what `inference_audit` holds — redaction already
    // applied at capture — never a fuller copy. A row with only one side
    // present attaches only that side.
    if let Some(content) = content {
        if let Some(prompt) = &content.prompt {
            generation["input"] = prompt.clone().into();
        }
        if let Some(response) = &content.response {
            generation["output"] = response.clone().into();
        }
    }
    vec![
        wrap("trace-create", &start, trace),
        wrap("generation-create", &end, generation),
    ]
}

fn wrap(kind: &str, timestamp: &str, body: serde_json::Value) -> (String, serde_json::Value) {
    let id = uuid::Uuid::new_v4().to_string();
    (
        id.clone(),
        serde_json::json!({
            "id": id,
            "type": kind,
            "timestamp": timestamp,
            "body": body,
        }),
    )
}

fn call_type(event: &UsageEvent) -> &'static str {
    match event.protocol {
        Some("anthropic") => "messages",
        _ => "chat.completions",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metering::SpanSink;

    fn event() -> UsageEvent {
        let mut event = UsageEvent::blank();
        event.request_id = "req-1".to_owned();
        event.model = "m".to_owned();
        event.team_id = "t".to_owned();
        event.key_id = "k".to_owned();
        event.tokens_in = 20;
        event.tokens_out = 10;
        event.cost = 0.5;
        event.latency_ms = 1500;
        event
    }

    #[test]
    fn one_request_is_a_trace_then_a_generation() {
        let events = events_for(&event());
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["type"], "trace-create");
        assert_eq!(events[1]["type"], "generation-create");
        assert_eq!(events[1]["body"]["traceId"], "req-1");
        assert_eq!(events[1]["body"]["id"], "req-1-generation");
    }

    /// The sovereignty property: this exporter is the one place request data
    /// can leave an EU deployment, so its body is an allowlist, not a filter.
    #[test]
    fn the_generation_body_carries_no_content() {
        let events = events_for(&event());
        let body = events[1]["body"].as_object().expect("object");
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "endTime",
                "id",
                "level",
                "metadata",
                "model",
                "name",
                "startTime",
                "traceId",
                "usage",
            ]
        );
        let rendered = serde_json::to_string(&events).expect("json");
        assert!(!rendered.contains("prompt"), "{rendered}");
        assert!(!rendered.contains("completion\""), "{rendered}");
        assert!(!rendered.contains("input\":\""), "no text under input");
    }

    #[test]
    fn ttft_becomes_the_completion_start_time() {
        let mut with = event();
        with.ttft_ms = Some(80);
        let events = events_for(&with);
        // start + 80ms, not the end time.
        assert_eq!(
            events[1]["body"]["completionStartTime"],
            crate::textfmt::utc_timestamp(with.ts + chrono::Duration::milliseconds(80))
        );
        assert!(
            events_for(&event())[1]["body"]
                .get("completionStartTime")
                .is_none(),
            "absent without a measured TTFT"
        );
    }

    #[test]
    fn an_error_raises_the_level() {
        let mut failed = event();
        failed.status = "error";
        assert_eq!(events_for(&failed)[1]["body"]["level"], "ERROR");
        assert_eq!(events_for(&event())[1]["body"]["level"], "DEFAULT");
    }

    #[test]
    fn a_207_body_counts_payloads_not_events() {
        // One queued payload expands into two events; rejecting both still
        // loses one payload. Unknown ids count one each — a rejection this
        // side cannot attribute, not a success.
        let owners = [("e1".to_owned(), "req-1".to_owned())]
            .into_iter()
            .collect();
        let both = serde_json::json!({"errors": [{"id": "e1"}, {"id": "e1"}]});
        assert_eq!(rejected_payloads(&both, &owners), Some(1));
        let unknown = serde_json::json!({"errors": [{"id": "e9"}, {}]});
        assert_eq!(rejected_payloads(&unknown, &owners), Some(2));
        assert_eq!(
            rejected_payloads(&serde_json::json!({"errors": []}), &owners),
            Some(0)
        );
        assert_eq!(
            rejected_payloads(&serde_json::json!({"success": []}), &owners),
            None
        );
    }

    #[test]
    fn a_full_queue_drops_and_counts() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Msg>(1);
        let sink = Langfuse {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        sink.record(&event());
        assert_eq!(sink.sink_stats(), (1, 0));
        sink.record(&event());
        assert_eq!(sink.sink_stats(), (1, 1));
    }

    #[tokio::test]
    async fn drain_waits_for_the_queued_batch() {
        // Nothing listens on port 1: delivery fails fast, and the drain
        // returns only once that attempt has been made and counted.
        let sink = start(
            LangfuseConfig {
                enabled: true,
                host: "http://127.0.0.1:1".to_owned(),
                public_key: "pk".to_owned(),
                secret_key: "sk".to_owned(),
                batch_size: 10,
                max_queue: 10,
                include_content: false,
            },
            reqwest::Client::new(),
            memory().await,
            Arc::new(std::sync::RwLock::new(snapshot_with(Some(false)))),
        );
        sink.record(&event());
        sink.record(&event());
        sink.drain().await;
        assert_eq!(sink.sink_stats(), (0, 2));
        sink.drain().await;
    }

    async fn memory() -> Arc<Db> {
        let db = Db::Sqlite(
            sqlx::SqlitePool::connect("sqlite::memory:")
                .await
                .expect("in-memory sqlite"),
        );
        crate::schema::migrate(&db).await.expect("schema");
        Arc::new(db)
    }

    async fn seed_team(db: &Db, id: &str, grant: bool) {
        let Db::Sqlite(pool) = db else {
            unreachable!("tests are sqlite")
        };
        sqlx::query(
            "INSERT OR IGNORE INTO organizations (id, name, spend, allow_non_eu) \
             VALUES ('o', 'Org', 0.0, false)",
        )
        .execute(pool)
        .await
        .expect("org");
        sqlx::query(
            "INSERT INTO teams (id, org_id, name, spend, allow_content_export_langfuse) \
             VALUES (?, 'o', ?, 0.0, ?)",
        )
        .bind(id)
        .bind(id)
        .bind(grant)
        .execute(pool)
        .await
        .expect("team");
    }

    async fn seed_key(db: &Db, id: &str, team: &str, audit_content: bool) {
        let Db::Sqlite(pool) = db else {
            unreachable!("tests are sqlite")
        };
        sqlx::query(
            "INSERT INTO api_keys \
             (id, team_id, user_id, hashed_key, prefix, name, allowed_models, spend, \
              allow_non_eu, revoked, audit_content) \
             VALUES (?, ?, 'u', ?, 'p', ?, '[]', 0.0, false, false, ?)",
        )
        .bind(id)
        .bind(team)
        .bind(format!("hash-{id}"))
        .bind(id)
        .bind(audit_content)
        .execute(pool)
        .await
        .expect("key");
    }

    async fn seed_content(
        db: &Db,
        key_id: &str,
        team_id: &str,
        request_id: &str,
        prompt: &str,
        response: &str,
    ) {
        let Db::Sqlite(pool) = db else {
            unreachable!("tests are sqlite")
        };
        sqlx::query(
            "INSERT INTO inference_audit \
             (api_key_id, team_id, model, prompt, response, tokens_in, tokens_out, ts, request_id) \
             VALUES (?, ?, 'm', ?, ?, 1, 1, '2026-01-01 00:00:00.000000', ?)",
        )
        .bind(key_id)
        .bind(team_id)
        .bind(prompt)
        .bind(response)
        .bind(request_id)
        .execute(pool)
        .await
        .expect("audit row");
    }

    /// The batch's shared flush deadline; rows that exist are found on the
    /// first lookup, so tests that seed content never actually wait.
    fn deadline() -> Instant {
        Instant::now() + Duration::from_millis(1_000)
    }

    /// A short deadline for the fail-closed paths, so a test that must wait
    /// out a row that never lands stays fast.
    fn short_deadline() -> Instant {
        Instant::now() + Duration::from_millis(50)
    }

    /// A live snapshot like the serving state holds: `None` leaves the
    /// langfuse section out entirely (the fail-closed case).
    fn snapshot_with(include_content: Option<bool>) -> Arc<crate::config::DpConfig> {
        let mut cfg = crate::config::DpConfig::from_json(
            &crate::config::snapshot::testutil::snapshot_json("{}"),
        )
        .expect("snapshot");
        cfg.langfuse = include_content.map(|include_content| LangfuseConfig {
            enabled: true,
            host: "http://127.0.0.1:1".to_owned(),
            public_key: "pk".to_owned(),
            secret_key: "sk".to_owned(),
            batch_size: 10,
            max_queue: 10,
            include_content,
        });
        Arc::new(cfg)
    }

    /// All three switches on is the only state that mirrors content. Each one
    /// missing leaves the generation's key set exactly as the default path.
    #[tokio::test]
    async fn content_needs_all_three_switches() {
        let db = memory().await;
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        seed_content(&db, "k", "t", "req-1", "hello prompt", "hello response").await;

        let mirrored = content_for_export(&db, &event(), true, deadline())
            .await
            .expect("captured and granted");
        assert_eq!(
            mirrored,
            CapturedContent {
                prompt: Some("hello prompt".to_owned()),
                response: Some("hello response".to_owned()),
            }
        );
        let events = events_for_content(&event(), Some(&mirrored));
        assert_eq!(events[1]["body"]["input"], "hello prompt");
        assert_eq!(events[1]["body"]["output"], "hello response");

        // Capture off: the key did not opt in, so there is no row to wait
        // for.
        seed_key(&db, "k-uncaptured", "t", false).await;
        let mut uncaptured = event();
        uncaptured.key_id = "k-uncaptured".to_owned();
        uncaptured.request_id = "req-uncaptured".to_owned();
        assert_eq!(
            content_for_export(&db, &uncaptured, true, deadline()).await,
            None
        );
        assert!(events_for_content(&uncaptured, None)[1]["body"]
            .get("input")
            .is_none());

        // Grant off: captured, but the team has not consented.
        seed_team(&db, "ungranted-team", false).await;
        seed_key(&db, "k-ungranted", "ungranted-team", true).await;
        seed_content(
            &db,
            "k-ungranted",
            "ungranted-team",
            "req-ungranted",
            "prompt",
            "response",
        )
        .await;
        let mut ungranted = event();
        ungranted.key_id = "k-ungranted".to_owned();
        ungranted.team_id = "ungranted-team".to_owned();
        ungranted.request_id = "req-ungranted".to_owned();
        assert_eq!(
            content_for_export(&db, &ungranted, true, deadline()).await,
            None
        );
        let body = events_for_content(&ungranted, None)[1]["body"]
            .as_object()
            .expect("object")
            .clone();
        assert!(!body.contains_key("input") && !body.contains_key("output"));

        // Deployment switch off: no lookup at all, even when capture and the
        // grant hold.
        assert_eq!(
            content_for_export(&db, &event(), false, deadline()).await,
            None
        );
    }

    /// The mirror carries exactly the stored row — post-redaction — never the
    /// raw prompt that entered the capture sink.
    #[tokio::test]
    async fn the_mirror_carries_the_redacted_row_not_the_raw_prompt() {
        let db = memory().await;
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        let sink =
            crate::inference_audit::start(db.clone(), &[r"[\w.+-]+@[\w-]+\.[\w.]+".to_owned()]);
        sink.record(crate::inference_audit::InferenceAuditRecord {
            api_key_id: "k".into(),
            request_id: Some("req-redacted".into()),
            team_id: Some("t".into()),
            org_id: None,
            risk_class: None,
            use_case: None,
            model: "m".into(),
            upstream_model: None,
            protocol: None,
            prompt: Some("mail anna@example.de".into()),
            response: Some("sent to anna@example.de".into()),
            finish_reason: None,
            tokens_in: 1,
            tokens_out: 1,
            ts: chrono::Utc::now(),
        });
        sink.drain().await;

        let stored = crate::inference_audit::captured_content(&db, "req-redacted", "k", "t")
            .await
            .expect("read")
            .expect("captured");
        assert_eq!(stored.prompt.as_deref(), Some("mail [REDACTED]"));
        assert_eq!(stored.response.as_deref(), Some("sent to [REDACTED]"));

        let mirror = content_for_export(&db, &event_with_request("req-redacted"), true, deadline())
            .await
            .expect("captured and granted");
        assert_eq!(mirror, stored, "the mirror must be the stored row");
        let body =
            &events_for_content(&event_with_request("req-redacted"), Some(&mirror))[1]["body"];
        assert_eq!(body["input"], "mail [REDACTED]");
        assert_eq!(body["output"], "sent to [REDACTED]");
        let rendered = serde_json::to_string(body).expect("json");
        assert!(!rendered.contains("anna@example.de"), "{rendered}");
    }

    /// request_id is a client-controlled log tag, not an identity: a foreign
    /// row sharing it — even a NEWER one — must never ride out on this
    /// event's generation, and a request with no row of its own mirrors
    /// nothing rather than the foreign content.
    #[tokio::test]
    async fn a_colliding_request_id_never_mirrors_a_foreign_row() {
        let db = memory().await;
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        seed_team(&db, "victim-team", true).await;
        seed_key(&db, "victim-key", "victim-team", true).await;
        // The event's own row lands first; the foreign row is newer.
        seed_content(&db, "k", "t", "req-collide", "own prompt", "own response").await;
        seed_content(
            &db,
            "victim-key",
            "victim-team",
            "req-collide",
            "victim prompt",
            "victim response",
        )
        .await;
        let mirrored = content_for_export(
            &db,
            &event_with_request("req-collide"),
            true,
            short_deadline(),
        )
        .await
        .expect("own row captured and granted");
        assert_eq!(mirrored.prompt.as_deref(), Some("own prompt"));
        assert_eq!(mirrored.response.as_deref(), Some("own response"));

        // Only the foreign row exists for this id: the event's own row has
        // not landed (or was never captured), so nothing leaves.
        seed_content(
            &db,
            "victim-key",
            "victim-team",
            "req-foreign-only",
            "victim prompt",
            "victim response",
        )
        .await;
        assert_eq!(
            content_for_export(
                &db,
                &event_with_request("req-foreign-only"),
                true,
                short_deadline()
            )
            .await,
            None
        );
    }

    /// The gate is anchored to the request's team: a key that moved teams
    /// since capture exports nothing — the old team's content never leaves
    /// under the new team's grant, in either direction.
    #[tokio::test]
    async fn a_key_that_moved_teams_exports_nothing() {
        let db = memory().await;
        seed_team(&db, "old-team", true).await;
        seed_team(&db, "new-team", true).await;
        // The key sits in new-team now; the row was captured under old-team.
        seed_key(&db, "k", "new-team", true).await;
        seed_content(
            &db,
            "k",
            "old-team",
            "req-moved",
            "old prompt",
            "old response",
        )
        .await;

        // The request happened under the old team: the key is no longer in
        // that team, so the gate fails closed even though old-team granted.
        let mut old_request = event_with_request("req-moved");
        old_request.team_id = "old-team".to_owned();
        assert_eq!(
            content_for_export(&db, &old_request, true, short_deadline()).await,
            None
        );

        // A request under the new team passes the gate, but the old team's
        // row is not this request's content either.
        let mut new_request = event_with_request("req-moved");
        new_request.team_id = "new-team".to_owned();
        assert_eq!(
            content_for_export(&db, &new_request, true, short_deadline()).await,
            None
        );
    }

    /// Captured and granted, but the capture sink's row never lands (dropped
    /// under load, say): the wait is bounded by the batch's shared deadline
    /// and the generation ships content-free.
    #[tokio::test]
    async fn a_row_that_never_lands_fails_closed_after_the_bounded_wait() {
        let db = memory().await;
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        let started = Instant::now();
        let flush_deadline = started + Duration::from_millis(60);
        assert_eq!(
            content_for_export(&db, &event(), true, flush_deadline).await,
            None
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(60),
            "must wait for the flush: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_000),
            "the wait stays bounded: {elapsed:?}"
        );
    }

    /// The capture sink retries a failed write after a second, so a row can land
    /// later than its usual half second: its content is still exported.
    #[tokio::test]
    async fn a_row_written_on_the_sinks_second_attempt_is_exported() {
        let db = Arc::new(memory().await);
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        let writer = db.clone();
        let late = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1_600)).await;
            seed_content(&writer, "k", "t", "req-late", "prompt", "response").await;
        });
        let content = content_for_export(
            &db,
            &event_with_request("req-late"),
            true,
            Instant::now() + CAPTURE_WAIT,
        )
        .await;
        late.await.expect("writer");
        assert!(content.is_some(), "the late row must be exported");
    }

    /// include_content is read from the live snapshot per batch: swapping
    /// the snapshot — what POST /admin/reload does — flips the mirror
    /// without restarting the exporter, in both directions. An absent
    /// langfuse section fails closed.
    #[tokio::test]
    async fn include_content_flips_with_the_live_snapshot_without_restart() {
        let db = memory().await;
        seed_team(&db, "t", true).await;
        seed_key(&db, "k", "t", true).await;
        seed_content(&db, "k", "t", "req-1", "hello prompt", "hello response").await;

        let live = Arc::new(std::sync::RwLock::new(snapshot_with(Some(false))));
        assert_eq!(
            content_for_export(&db, &event(), live_include_content(&live), deadline()).await,
            None
        );

        // off -> on: the same handle, a new snapshot — the next resolution
        // attaches content with no restart.
        *live.write().expect("config lock") = snapshot_with(Some(true));
        let mirrored = content_for_export(&db, &event(), live_include_content(&live), deadline())
            .await
            .expect("the flip attaches without a restart");
        assert_eq!(mirrored.prompt.as_deref(), Some("hello prompt"));
        assert_eq!(mirrored.response.as_deref(), Some("hello response"));

        // on -> off: the next resolution stops attaching.
        *live.write().expect("config lock") = snapshot_with(Some(false));
        assert_eq!(
            content_for_export(&db, &event(), live_include_content(&live), deadline()).await,
            None
        );

        // A snapshot without the langfuse section fails closed.
        *live.write().expect("config lock") = snapshot_with(None);
        assert!(!live_include_content(&live));
        assert_eq!(
            content_for_export(&db, &event(), live_include_content(&live), deadline()).await,
            None
        );
    }

    fn event_with_request(request_id: &str) -> UsageEvent {
        let mut event = event();
        event.request_id = request_id.to_owned();
        event
    }
}
