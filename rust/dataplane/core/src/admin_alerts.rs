//! Notifications about admin actions: a key was created, an upstream moved,
//! somebody tries master keys, the admin address list matters.
//!
//! The source is the audit stream ([`crate::audit::Audit::record`]), so an
//! alert can only say what the audit log says, and no handler has to remember
//! to send one. The channels are the ones of the budget alerts
//! (`observability.alerts`), and `admin_events` picks the [`KINDS`]; none is on
//! by default.
//!
//! The first event goes out at once. Everything that follows within
//! [`PACE`] is collected into one message, so a script that creates a thousand
//! keys costs a few messages, not a thousand. Failed attempts are counted per
//! pod and reported once per [`QUIET`].

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::admin_access::DENIED_ACTION;
use crate::alerts::Alerts;
use crate::audit::AuditEvent;

const KEY_CREATED: &str = "key_created";
const ADDRESS_CHANGED: &str = "address_changed";
const MASTER_KEY_ATTEMPTS: &str = "master_key_attempts";
const ADMIN_ADDRESS_LIST: &str = "admin_address_list";

/// The values of `observability.alerts.admin_events`.
pub const KINDS: [&str; 4] = [
    ADDRESS_CHANGED,
    ADMIN_ADDRESS_LIST,
    KEY_CREATED,
    MASTER_KEY_ATTEMPTS,
];

/// Failed attempts within [`WINDOW`] that make an alert. The login throttle
/// blocks an account at the same count.
const ATTEMPTS: usize = 5;
const WINDOW: Duration = Duration::from_secs(10 * 60);
/// The least time between two alerts about the same kind of attempt.
const QUIET: Duration = Duration::from_secs(60 * 60);
/// The least time between two messages.
const PACE: Duration = Duration::from_secs(30);
const QUEUE_CAPACITY: usize = 1024;
/// Events one message lists in its text, and in its `items`.
const MAX_LINES: usize = 20;
const MAX_ITEMS: usize = 100;

/// One thing to tell somebody.
#[derive(Clone, Debug)]
struct Notice {
    kind: &'static str,
    text: String,
    item: Value,
}

impl Notice {
    fn new(kind: &'static str, text: String, event: &AuditEvent) -> Notice {
        let detail = detail_of(event);
        // One event is one line, whatever characters a name holds.
        let text = text.replace(char::is_control, " ");
        Notice {
            kind,
            item: json!({
                "kind": kind,
                "text": text,
                "ts": crate::textfmt::utc_timestamp(chrono::Utc::now()),
                "actor": event.actor,
                "action": event.action,
                "target": event.target,
                "team_id": event.team_id,
                "client_ip": event.client_ip,
                "request_id": event.request_id,
                "detail": detail,
            }),
            text,
        }
    }
}

fn detail_of(event: &AuditEvent) -> Value {
    event
        .detail
        .as_deref()
        .and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or(Value::Null)
}

/// What the attempts so far amount to.
#[derive(Default)]
struct Attempts {
    failures: VecDeque<Instant>,
    failures_reported: Option<Instant>,
    blocked_reported: Option<Instant>,
}

fn due(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|at| now.duration_since(at) < QUIET) {
        return false;
    }
    *last = Some(now);
    true
}

/// "by the master key from 203.0.113.9".
fn origin(event: &AuditEvent) -> String {
    let who = match event.actor.split_once(':') {
        _ if event.actor == "master" => "the master key".to_owned(),
        Some(("user", id)) => format!("user {id}"),
        Some(("operator", id)) => format!("operator token {id}"),
        _ => event.actor.clone(),
    };
    match &event.client_ip {
        Some(address) => format!("by {who} from {address}"),
        None => format!("by {who}"),
    }
}

fn is_master_key_failure(event: &AuditEvent) -> bool {
    match event.action.as_str() {
        "auth.master_invalid" => true,
        "auth.login_invalid" => {
            event.target == "master" || (event.actor == "master" && event.target == "totp")
        }
        "auth.login_throttled" => event.actor == crate::login_throttle::account_key("master"),
        _ => false,
    }
}

fn joined(value: &Value, empty: &str) -> String {
    let entries: Vec<&str> = value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if entries.is_empty() {
        empty.to_owned()
    } else {
        entries.join(", ")
    }
}

/// The notices one audit event is worth, whatever the deployment asked for.
fn notices(event: &AuditEvent, attempts: &mut Attempts, now: Instant) -> Vec<Notice> {
    let detail = detail_of(event);
    let by = origin(event);
    let mut out = Vec::new();
    match event.action.as_str() {
        "key.mint" | "key.rotate" | "operator_token.mint" => {
            let what = match event.action.as_str() {
                "key.mint" => "API key created",
                "key.rotate" => "API key replaced by a new one",
                _ => "Operator token created",
            };
            let team = event
                .team_id
                .as_ref()
                .map(|team| format!(", team {team}"))
                .unwrap_or_default();
            let expiry = match detail["expires_at"].as_str() {
                Some(at) => format!("expires {at}"),
                None => "never expires".to_owned(),
            };
            out.push(Notice::new(
                KEY_CREATED,
                format!(
                    "{what}: '{}' ({}){team}, {expiry}, {by}.",
                    detail["name"].as_str().unwrap_or(""),
                    event.target
                ),
                event,
            ));
        }
        "config.reload" => {
            for change in detail["addresses"].as_array().into_iter().flatten() {
                let entry = format!(
                    "{} '{}'",
                    change["kind"].as_str().unwrap_or("entry"),
                    change["id"].as_str().unwrap_or("")
                );
                let to = joined(&change["to"], "its default address");
                let text = if change["from"].is_null() {
                    format!("New {entry} uses {to}, published {by}.")
                } else {
                    format!(
                        "Address changed: {entry} now uses {to} (before: {}), published {by}.",
                        joined(&change["from"], "its default address")
                    )
                };
                out.push(Notice::new(ADDRESS_CHANGED, text, event));
            }
            if let Some(change) = detail.get("admin_allowed_ips") {
                out.push(Notice::new(
                    ADMIN_ADDRESS_LIST,
                    format!(
                        "Addresses allowed to use the admin API: now {} (before: {}), \
                         published {by}.",
                        joined(&change["to"], "every address"),
                        joined(&change["from"], "every address")
                    ),
                    event,
                ));
            }
        }
        DENIED_ACTION if event.actor == "master" => {
            if due(&mut attempts.blocked_reported, now) {
                out.push(Notice::new(
                    ADMIN_ADDRESS_LIST,
                    format!(
                        "The correct master key was used from {}, which is not an allowed admin \
                         address. The request was refused. If this was not you, replace the \
                         master key.",
                        event.client_ip.as_deref().unwrap_or("an unknown address")
                    ),
                    event,
                ));
            }
        }
        _ if is_master_key_failure(event) => {
            attempts.failures.push_back(now);
            while attempts
                .failures
                .front()
                .is_some_and(|at| now.duration_since(*at) > WINDOW)
                || attempts.failures.len() > ATTEMPTS
            {
                attempts.failures.pop_front();
            }
            if attempts.failures.len() >= ATTEMPTS && due(&mut attempts.failures_reported, now) {
                out.push(Notice::new(
                    MASTER_KEY_ATTEMPTS,
                    format!(
                        "{ATTEMPTS} failed attempts to use the master key within {} minutes, the \
                         last from {}.",
                        WINDOW.as_secs() / 60,
                        event.client_ip.as_deref().unwrap_or("an unknown address")
                    ),
                    event,
                ));
            }
        }
        _ => {}
    }
    out
}

enum Msg {
    Notice(Box<Notice>),
    Drain(oneshot::Sender<()>),
}

pub struct AdminAlerts {
    wanted: RwLock<Vec<String>>,
    attempts: Mutex<Attempts>,
    tx: mpsc::Sender<Msg>,
    /// The channels, and the drop counter of the `alerts` sink.
    channels: Arc<Alerts>,
}

impl AdminAlerts {
    /// Look at one audit event. Non-blocking: a full queue drops the notice and
    /// counts it (`einfachllm_sink_dropped_total{sink="alerts"}`).
    pub fn observe(&self, event: &AuditEvent) {
        let found = {
            let mut attempts = self.attempts.lock().expect("admin alert attempts lock");
            notices(event, &mut attempts, Instant::now())
        };
        if found.is_empty() {
            return;
        }
        let wanted = self.wanted.read().expect("admin alert kinds lock");
        for notice in found {
            if wanted.iter().any(|kind| kind == notice.kind)
                && self.tx.try_send(Msg::Notice(Box::new(notice))).is_err()
            {
                self.channels.count_drop();
            }
        }
    }

    /// Follow a reload of `admin_events`.
    pub fn set_wanted(&self, wanted: Vec<String>) {
        *self.wanted.write().expect("admin alert kinds lock") = wanted;
    }

    /// Deliver what is queued and wait for it (shutdown).
    pub async fn drain(&self) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(Msg::Drain(ack)).await.is_ok() {
            let _ = done.await;
        }
    }
}

/// One message for a batch: subject, text and webhook payload. `total` counts
/// events the batch no longer holds, too.
fn message(batch: &[Notice], total: usize) -> (String, String, Value) {
    let subject = match batch {
        [one] if total == 1 => match one.kind {
            KEY_CREATED => "einfachllm admin alert: key created".to_owned(),
            ADDRESS_CHANGED => "einfachllm admin alert: upstream address changed".to_owned(),
            MASTER_KEY_ATTEMPTS => "einfachllm admin alert: failed master key attempts".to_owned(),
            _ => "einfachllm admin alert: admin address list".to_owned(),
        },
        _ => format!("einfachllm admin alert: {total} events"),
    };
    let mut lines: Vec<String> = Vec::new();
    if total > 1 {
        lines.push(format!("einfachllm admin alert: {total} events"));
        lines.extend(
            batch
                .iter()
                .take(MAX_LINES)
                .map(|notice| format!("- {}", notice.text)),
        );
        if total > MAX_LINES {
            lines.push(format!(
                "- and {} more, see the audit log",
                total - MAX_LINES
            ));
        }
    } else {
        lines.extend(
            batch
                .iter()
                .map(|notice| format!("einfachllm admin alert: {}", notice.text)),
        );
    }
    let text = lines.join("\n");
    let payload = json!({
        "event": "admin.activity",
        "text": text,
        "total": total,
        "items": batch.iter().take(MAX_ITEMS).map(|notice| &notice.item).collect::<Vec<_>>(),
    });
    (subject, text, payload)
}

/// Start the notifier for the kinds in `wanted`.
pub fn start(channels: Arc<Alerts>, wanted: Vec<String>) -> Arc<AdminAlerts> {
    start_paced(channels, wanted, PACE)
}

fn start_paced(channels: Arc<Alerts>, wanted: Vec<String>, pace: Duration) -> Arc<AdminAlerts> {
    let (tx, mut rx) = mpsc::channel::<Msg>(QUEUE_CAPACITY);
    let sender = channels.clone();
    tokio::spawn(async move {
        let mut next = Instant::now();
        while let Some(first) = rx.recv().await {
            let mut batch = Vec::new();
            let mut total = 0;
            let mut ack = None;
            let mut received = Some(first);
            // Collect until the pace allows the next message; a drain ends the
            // wait.
            while let Some(msg) = received {
                match msg {
                    Msg::Notice(notice) => {
                        total += 1;
                        if batch.len() < MAX_ITEMS {
                            batch.push(*notice);
                        }
                    }
                    Msg::Drain(done) => {
                        ack = Some(done);
                        break;
                    }
                }
                received = tokio::time::timeout_at(next, rx.recv())
                    .await
                    .unwrap_or(None);
            }
            if total > 0 {
                let (subject, text, payload) = message(&batch, total);
                if !sender.deliver(&subject, &text, &payload).await {
                    sender.count_drop();
                    eprintln!("an admin alert was not delivered by any channel");
                }
                next = Instant::now() + pace;
            }
            if let Some(ack) = ack {
                let _ = ack.send(());
            }
        }
    });
    Arc::new(AdminAlerts {
        wanted: RwLock::new(wanted),
        attempts: Mutex::new(Attempts::default()),
        tx,
        channels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(actor: &str, action: &str, target: &str, detail: Value) -> AuditEvent {
        let mut event = AuditEvent::new(
            actor.to_owned(),
            action.to_owned(),
            target.to_owned(),
            "req".to_owned(),
        );
        event.client_ip = Some("203.0.113.9".to_owned());
        if !detail.is_null() {
            event = event.with_detail(&detail);
        }
        event
    }

    fn texts(event: &AuditEvent, attempts: &mut Attempts, now: Instant) -> Vec<String> {
        notices(event, attempts, now)
            .into_iter()
            .map(|notice| format!("{}: {}", notice.kind, notice.text))
            .collect()
    }

    #[test]
    fn a_new_key_names_its_expiry_its_creator_and_the_address() {
        let mut attempts = Attempts::default();
        let minted = event(
            "master",
            "key.mint",
            "k1",
            json!({"name": "ci", "expires_at": null}),
        )
        .for_team("ops");
        assert_eq!(
            texts(&minted, &mut attempts, Instant::now()),
            [
                "key_created: API key created: 'ci' (k1), team ops, never expires, by the master \
              key from 203.0.113.9."
            ]
        );
        let multiline = event("master", "key.mint", "k2", json!({"name": "a\r\n- b"}));
        let text = &texts(&multiline, &mut attempts, Instant::now())[0];
        assert!(text.contains("'a  - b'"), "{text}");
        let revoked = event("master", "key.revoke", "k1", Value::Null);
        assert!(texts(&revoked, &mut attempts, Instant::now()).is_empty());
    }

    #[test]
    fn a_publication_reports_each_moved_upstream_and_the_address_list() {
        let published = event(
            "user:ada",
            "config.reload",
            "database",
            json!({
                "addresses": [
                    {"kind": "provider", "id": "p", "from": ["https://a"], "to": ["https://b"]},
                    {"kind": "MCP server", "id": "m", "from": null, "to": ["https://c"]},
                ],
                "admin_allowed_ips": {"from": ["10.0.0.0/8"], "to": []},
            }),
        );
        assert_eq!(
            texts(&published, &mut Attempts::default(), Instant::now()),
            [
                "address_changed: Address changed: provider 'p' now uses https://b (before: \
                 https://a), published by user ada from 203.0.113.9.",
                "address_changed: New MCP server 'm' uses https://c, published by user ada from \
                 203.0.113.9.",
                "admin_address_list: Addresses allowed to use the admin API: now every address \
                 (before: 10.0.0.0/8), published by user ada from 203.0.113.9.",
            ]
        );
        let plain = event("user:ada", "config.reload", "database", Value::Null);
        assert!(texts(&plain, &mut Attempts::default(), Instant::now()).is_empty());
    }

    #[test]
    fn repeated_failures_make_one_alert_an_hour() {
        let mut attempts = Attempts::default();
        let start = Instant::now();
        let wrong = event("unknown", "auth.master_invalid", "/admin/keys", Value::Null);
        for n in 0..4 {
            assert!(texts(&wrong, &mut attempts, start + Duration::from_secs(n)).is_empty());
        }
        assert_eq!(
            texts(&wrong, &mut attempts, start + Duration::from_secs(5)).len(),
            1
        );
        assert!(texts(&wrong, &mut attempts, start + Duration::from_secs(6)).is_empty());
        let later = start + QUIET + Duration::from_secs(5);
        for n in 0..4 {
            assert!(texts(&wrong, &mut attempts, later + Duration::from_secs(n)).is_empty());
        }
        assert_eq!(
            texts(&wrong, &mut attempts, later + Duration::from_secs(5)).len(),
            1
        );
    }

    #[test]
    fn slow_failures_and_other_accounts_are_not_reported() {
        let mut attempts = Attempts::default();
        let start = Instant::now();
        let wrong = event("unknown", "auth.login_invalid", "master", Value::Null);
        for n in 0..20 {
            let at = start + Duration::from_secs(n * 200);
            assert!(texts(&wrong, &mut attempts, at).is_empty());
        }
        let user = event("unknown", "auth.login_invalid", "password", Value::Null);
        for _ in 0..20 {
            assert!(texts(&user, &mut attempts, start).is_empty());
        }
    }

    #[test]
    fn only_the_right_master_key_from_a_wrong_address_is_reported() {
        let mut attempts = Attempts::default();
        let now = Instant::now();
        let stranger = event("unknown", DENIED_ACTION, "/admin/keys", Value::Null);
        assert!(texts(&stranger, &mut attempts, now).is_empty());
        let holder = event("master", DENIED_ACTION, "/admin/keys", Value::Null);
        assert_eq!(texts(&holder, &mut attempts, now).len(), 1);
        assert!(texts(&holder, &mut attempts, now).is_empty());
    }

    /// A burst is the first event at once, then one message for the rest, and
    /// a shutdown does not wait for the pace.
    #[tokio::test]
    async fn a_burst_becomes_few_messages() {
        let received: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = received.clone();
        let app = axum::Router::new().route(
            "/hook",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push(body);
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let channels = crate::alerts::start(
            Arc::new(crate::auth::Db::Sqlite(pool)),
            serde_json::from_value(json!({
                "thresholds": [1.0],
                "webhook": {"url": url, "timeout_seconds": 5.0},
                "sweep_interval_seconds": 0.0,
            }))
            .unwrap(),
            crate::egress::client(),
        );
        let alerts = start_paced(
            channels.clone(),
            vec![KEY_CREATED.to_owned()],
            Duration::from_secs(3600),
        );
        let minted = event("master", "key.mint", "k", json!({"name": "n"}));
        alerts.observe(&minted);
        for _ in 0..200 {
            if !received.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for _ in 0..150 {
            alerts.observe(&minted);
        }
        // Not asked for, so never sent.
        alerts.observe(&event("master", DENIED_ACTION, "/admin", Value::Null));
        alerts.drain().await;
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0]["event"], "admin.activity");
        assert_eq!(received[0]["total"], 1);
        assert_eq!(received[0]["items"][0]["client_ip"], "203.0.113.9");
        assert_eq!(received[1]["total"], 150);
        assert_eq!(received[1]["items"].as_array().unwrap().len(), MAX_ITEMS);
        let text = received[1]["text"].as_str().unwrap();
        assert!(text.ends_with("and 130 more, see the audit log"), "{text}");
        assert_eq!(channels.sink_stats().1, 0);
    }
}
