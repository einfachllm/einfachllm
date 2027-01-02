//! SIEM forwarding: every audit event, mirrored to
//! a syslog collector and/or an HTTP endpoint.
//!
//! The frame is the contract: RFC 5424 with a fixed facility (13, log audit) and a severity
//! that is the event's status — informational for a success, warning for a
//! refusal — which is why the audit event carries a status at all. There is
//! no MSG part: the frame ends at the structured-data element, and the
//! content lives entirely in that element's parameters.
//!
//! The two syslog transports differ in framing, not in content: UDP sends one
//! datagram per event with no prefix, TCP uses RFC 6587 octet counting
//! (`<length> <frame>`, concatenated, no newline anywhere).
//!
//! Escaping matters more than it looks. A control character in an
//! operator-visible field — a `target` a client influenced, say — could
//! otherwise inject a newline and forge a second syslog line, so every
//! character below 0x20 becomes a space *before* the RFC's own `\`, `"` and
//! `]` escapes are applied.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditEvent;

/// `13 * 8 + 6` and `13 * 8 + 4`: facility 13 (log audit), severity 6
/// (informational) or 4 (warning).
const PRI_SUCCESS: u16 = 110;
const PRI_ERROR: u16 = 108;
/// The private enterprise number the SD element is keyed by.
const SD_ID: &str = "einfachllm@32473";
const QUEUE_CAPACITY: usize = 10_000;
const BATCH_SIZE: usize = 100;

#[derive(Clone, Debug, serde::Deserialize)]
pub struct SyslogConfig {
    pub host: String,
    pub port: u16,
    /// `udp` or `tcp`.
    pub transport: String,
    pub app_name: String,
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct HttpConfig {
    pub url: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    pub timeout_seconds: f64,
}

#[derive(Clone, Debug, serde::Deserialize, Default)]
pub struct SiemConfig {
    #[serde(default)]
    pub syslog: Option<SyslogConfig>,
    #[serde(default)]
    pub http: Option<HttpConfig>,
}

impl SiemConfig {
    pub fn configured(&self) -> bool {
        self.syslog.is_some() || self.http.is_some()
    }
}

/// One audit event as the forwarder sees it, with the timestamp the row was
/// stamped with.
#[derive(Clone, Debug)]
pub struct Event {
    pub ts: chrono::DateTime<chrono::Utc>,
    pub status: &'static str,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub team_id: Option<String>,
    pub request_id: Option<String>,
    pub client_ip: Option<String>,
    pub detail: Option<String>,
}

impl Event {
    pub fn from_audit(event: &AuditEvent, ts: chrono::DateTime<chrono::Utc>) -> Event {
        Event {
            ts,
            status: event.status,
            actor: event.actor.clone(),
            action: event.action.clone(),
            target: event.target.clone(),
            team_id: event.team_id.clone(),
            request_id: Some(event.request_id.clone()),
            client_ip: event.client_ip.clone(),
            detail: event.detail.clone(),
        }
    }
}

enum Msg {
    Event(Box<Event>),
    Drain(tokio::sync::oneshot::Sender<()>),
}

pub struct Siem {
    tx: tokio::sync::mpsc::Sender<Msg>,
    dropped: Arc<AtomicU64>,
}

impl Siem {
    /// Queue one event. Drops rather than blocks: the audit flusher must not
    /// wait on a collector. A full queue drops the event and counts it, like
    /// the audit sink — `einfachllm_sink_dropped_total{sink="siem"}`.
    pub fn record(&self, event: Event) {
        if let Err(
            tokio::sync::mpsc::error::TrySendError::Full(Msg::Event(event))
            | tokio::sync::mpsc::error::TrySendError::Closed(Msg::Event(event)),
        ) = self.tx.try_send(Msg::Event(Box::new(event)))
        {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                eprintln!(
                    "siem queue unavailable; dropping {} ({dropped} dropped so far)",
                    event.action
                );
            }
        }
    }

    /// Forward everything queued so far and wait for it (shutdown).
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

pub fn start(cfg: SiemConfig, client: reqwest::Client) -> Arc<Siem> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let task_dropped = dropped.clone();
    let hostname = hostname();
    tokio::spawn(async move {
        let mut tcp: Option<tokio::net::TcpStream> = None;
        let mut udp: Option<tokio::net::UdpSocket> = None;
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
            // A drain behind queued events is answered once they are sent.
            let mut drain: Option<tokio::sync::oneshot::Sender<()>> = None;
            while batch.len() < BATCH_SIZE {
                match rx.try_recv() {
                    Ok(Msg::Event(event)) => batch.push(*event),
                    Ok(Msg::Drain(ack)) => {
                        drain = Some(ack);
                        break;
                    }
                    Err(_) => break,
                }
            }
            if let Some(syslog) = &cfg.syslog {
                let frames: Vec<Vec<u8>> = batch
                    .iter()
                    .map(|event| format_rfc5424(event, &hostname, &syslog.app_name))
                    .collect();
                let lost = if syslog.transport == "tcp" {
                    send_tcp(&mut tcp, syslog, &frames).await
                } else {
                    send_udp(&mut udp, syslog, &frames).await
                };
                if lost > 0 {
                    task_dropped.fetch_add(lost as u64, Ordering::Relaxed);
                    eprintln!("siem syslog delivery failed; dropping {lost} events");
                }
            }
            if let Some(http) = &cfg.http {
                for event in &batch {
                    if let Err(err) = post(&client, http, event).await {
                        task_dropped.fetch_add(1, Ordering::Relaxed);
                        eprintln!("siem http delivery failed: {err}");
                    }
                }
            }
            if let Some(ack) = drain {
                let _ = ack.send(());
            }
        }
    });
    Arc::new(Siem { tx, dropped })
}

/// `socket.gethostname()`, snapshotted once like the gateway's.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "-".to_owned())
}

/// The whole wire format. No MSG part and no trailing newline: the frame ends
/// at the structured-data element.
pub fn format_rfc5424(event: &Event, hostname: &str, app_name: &str) -> Vec<u8> {
    let pri = if event.status == "success" {
        PRI_SUCCESS
    } else {
        PRI_ERROR
    };
    // RFC 5424 caps MSGID at 32 characters; an empty action becomes the
    // nil value rather than an empty field.
    let msgid: String = event.action.chars().take(32).collect();
    let msgid = if msgid.is_empty() {
        "-".to_owned()
    } else {
        msgid
    };
    let mut sd = format!("[{SD_ID}");
    let params: [(&str, Option<&str>); 8] = [
        ("status", Some(event.status)),
        ("actor", Some(event.actor.as_str())),
        ("action", Some(event.action.as_str())),
        ("target", Some(event.target.as_str())),
        ("team_id", event.team_id.as_deref()),
        ("request_id", event.request_id.as_deref()),
        ("client_ip", event.client_ip.as_deref()),
        ("detail", event.detail.as_deref()),
    ];
    for (name, value) in params {
        // An absent optional parameter is omitted entirely, not sent empty —
        // a collector must be able to tell "no team" from "empty team".
        if let Some(value) = value {
            sd.push_str(&format!(" {name}=\"{}\"", sd_escape(value)));
        }
    }
    sd.push(']');
    // PROCID is the nil value: the gateway never sends a pid.
    format!(
        "<{pri}>1 {} {hostname} {} - {msgid} {sd}",
        crate::textfmt::utc_timestamp(event.ts),
        header_field(app_name)
    )
    .into_bytes()
}

/// One RFC 5424 header field (APP-NAME). A space ends the field and a control
/// character ends the frame, so both become `-` here too: config validation
/// refuses them, and this keeps a caller that builds the value directly from
/// turning one audit event into a forged header or a second syslog line.
fn header_field(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch == ' ' || (ch as u32) < 0x20 || ch as u32 == 0x7F {
                '-'
            } else {
                ch
            }
        })
        .collect()
}

/// Control characters first — so an injected newline cannot
/// forge a second frame — then the RFC's own three escapes, in this order.
fn sd_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let ch = if (ch as u32) < 0x20 || ch as u32 == 0x7F {
            ' '
        } else {
            ch
        };
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out
}

/// One datagram per frame, no framing prefix — fire and forget. Returns the
/// number of frames that were not delivered, so the caller can count them.
async fn send_udp(
    socket: &mut Option<tokio::net::UdpSocket>,
    cfg: &SyslogConfig,
    frames: &[Vec<u8>],
) -> usize {
    if socket.is_none() {
        // The collector address comes from editable config: resolve it
        // through the egress guard and connect to the vetted address only.
        match crate::egress::resolve_allowed(&cfg.host, cfg.port).await {
            Ok(addrs) => {
                let addr = addrs[0];
                let bind = if addr.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                match tokio::net::UdpSocket::bind(bind).await {
                    Ok(sock) => {
                        if sock.connect(addr).await.is_ok() {
                            *socket = Some(sock);
                        }
                    }
                    Err(err) => eprintln!("siem udp bind failed: {err}"),
                }
            }
            Err(err) => eprintln!("siem udp: {err}"),
        }
    }
    let Some(sock) = socket.as_ref() else {
        return frames.len();
    };
    for (i, frame) in frames.iter().enumerate() {
        if let Err(err) = sock.send(frame).await {
            eprintln!("siem udp send failed: {err}");
            *socket = None;
            return frames.len() - i;
        }
    }
    0
}

/// RFC 6587 octet counting: `<byte length> <frame>`, back to back, no
/// newline. One write and one flush for the whole batch. Returns the number
/// of frames that were not delivered, so the caller can count them.
async fn send_tcp(
    stream: &mut Option<tokio::net::TcpStream>,
    cfg: &SyslogConfig,
    frames: &[Vec<u8>],
) -> usize {
    use tokio::io::AsyncWriteExt;
    if stream.is_none() {
        let addrs = match crate::egress::resolve_allowed(&cfg.host, cfg.port).await {
            Ok(addrs) => addrs,
            Err(err) => {
                eprintln!("siem tcp: {err}");
                return frames.len();
            }
        };
        match tokio::net::TcpStream::connect(&addrs[..]).await {
            Ok(sock) => *stream = Some(sock),
            Err(err) => {
                eprintln!("siem tcp connect failed: {err}");
                return frames.len();
            }
        }
    }
    let Some(sock) = stream.as_mut() else {
        return frames.len();
    };
    let mut buf = Vec::new();
    for frame in frames {
        buf.extend_from_slice(format!("{} ", frame.len()).as_bytes());
        buf.extend_from_slice(frame);
    }
    if let Err(err) = sock.write_all(&buf).await {
        eprintln!("siem tcp write failed: {err}");
        // Reconnect on the next batch rather than wedging on a dead socket.
        *stream = None;
        return frames.len();
    }
    if sock.flush().await.is_err() {
        eprintln!("siem tcp flush failed");
        *stream = None;
    }
    0
}

/// One POST per event, flat JSON. Unlike the syslog element, the optional
/// fields are present as `null` rather than omitted.
async fn post(client: &reqwest::Client, cfg: &HttpConfig, event: &Event) -> Result<(), String> {
    let body = serde_json::json!({
        "ts": crate::textfmt::utc_timestamp(event.ts),
        "status": event.status,
        "actor": event.actor,
        "action": event.action,
        "target": event.target,
        "team_id": event.team_id,
        "request_id": event.request_id,
        "client_ip": event.client_ip,
        "detail": event.detail,
    });
    let mut request = client
        .post(&cfg.url)
        .timeout(Duration::from_secs_f64(cfg.timeout_seconds))
        .json(&body);
    for (name, value) in &cfg.headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .map_err(|err| err.without_url().to_string())?;
    // A redirect is a delivery failure, not a hop to follow: a collector that
    // moved should be reconfigured, not silently followed to a new host —
    // which needs a client built by `http_client`, since reqwest's default
    // follows ten hops and would turn the POST into a GET on the way.
    if !response.status().is_success() {
        return Err(format!("collector returned {}", response.status().as_u16()));
    }
    Ok(())
}

/// The HTTP client the forwarder posts with: no redirects, so a moved
/// collector is a logged failure and the configured headers (the collector's
/// token among them) are never re-sent to a host the operator did not name;
/// and the egress guard, so the collector URL can never be the cloud
/// metadata service.
pub fn http_client() -> reqwest::Client {
    // Never `unwrap_or_default()`: the default client carries neither the
    // guard nor the no-redirect policy, so a build failure would silently
    // unguard the collector path.
    crate::egress::guard(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("egress-guarded SIEM HTTP client must build")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(status: &'static str, target: &str) -> Event {
        Event {
            ts: chrono::DateTime::parse_from_rfc3339("2026-07-17T12:00:00Z")
                .expect("ts")
                .with_timezone(&chrono::Utc),
            status,
            actor: "a".to_owned(),
            action: "key.mint".to_owned(),
            target: target.to_owned(),
            team_id: None,
            request_id: None,
            client_ip: None,
            detail: None,
        }
    }

    #[test]
    fn the_frame_is_rfc5424() {
        let frame = format_rfc5424(&event("success", "k1"), "pod-1", "einfachllm");
        assert_eq!(
            String::from_utf8(frame).expect("utf8"),
            "<110>1 2026-07-17T12:00:00Z pod-1 einfachllm - key.mint \
             [einfachllm@32473 status=\"success\" actor=\"a\" action=\"key.mint\" target=\"k1\"]"
        );
    }

    #[test]
    fn a_refusal_lowers_the_severity() {
        let frame = format_rfc5424(&event("error", "k1"), "pod-1", "einfachllm");
        assert!(String::from_utf8(frame)
            .expect("utf8")
            .starts_with("<108>1 "));
    }

    #[test]
    fn control_characters_cannot_forge_a_second_line() {
        // The injection this escaping exists to stop: a CRLF in a field the
        // client influenced would otherwise end the frame and start another.
        let frame = format_rfc5424(
            &event("success", "gpt-4\r\n<110>1 forged-second-line"),
            "pod-1",
            "einfachllm",
        );
        let text = String::from_utf8(frame).expect("utf8");
        assert!(!text.contains('\r') && !text.contains('\n'), "{text}");
        assert!(
            text.contains("target=\"gpt-4  <110>1 forged-second-line\""),
            "{text}"
        );
    }

    /// APP-NAME is a header field: a space would end it and a control
    /// character would end the frame. Config validation refuses both, and
    /// the frame builder keeps a directly-built value from forging one.
    #[test]
    fn the_app_name_cannot_forge_a_header_field() {
        let frame = format_rfc5424(&event("success", "k1"), "pod-1", "app\r\n<110>1 forged");
        let text = String::from_utf8(frame).expect("utf8");
        assert!(!text.contains('\r') && !text.contains('\n'), "{text}");
        assert!(
            text.starts_with("<110>1 2026-07-17T12:00:00Z pod-1 app--<110>1-forged - key.mint ["),
            "{text}"
        );
        let framed = format_rfc5424(&event("success", "k1"), "pod-1", "app name");
        let text = String::from_utf8(framed).expect("utf8");
        assert!(text.contains(" pod-1 app-name - "), "{text}");
    }

    #[test]
    fn the_rfcs_own_escapes_apply_after_the_control_sweep() {
        let frame = format_rfc5424(&event("success", "a\"b\\c]d"), "h", "app");
        let text = String::from_utf8(frame).expect("utf8");
        assert!(text.contains(r#"target="a\"b\\c\]d""#), "{text}");
    }

    #[test]
    fn absent_optional_params_are_omitted_not_empty() {
        let text =
            String::from_utf8(format_rfc5424(&event("success", "t"), "h", "app")).expect("utf8");
        assert!(!text.contains("team_id"), "{text}");
        assert!(!text.contains("request_id"), "{text}");
        let mut with = event("success", "t");
        with.team_id = Some("platform".to_owned());
        with.request_id = Some("req-42".to_owned());
        let text = String::from_utf8(format_rfc5424(&with, "h", "app")).expect("utf8");
        assert!(text.contains(r#"team_id="platform""#), "{text}");
        assert!(text.contains(r#"request_id="req-42""#), "{text}");
    }

    #[test]
    fn the_msgid_is_capped_and_never_empty() {
        let mut long = event("success", "t");
        long.action = "a".repeat(40);
        let text = String::from_utf8(format_rfc5424(&long, "h", "app")).expect("utf8");
        assert!(text.contains(&format!(" - {} ", "a".repeat(32))), "{text}");
        let mut empty = event("success", "t");
        empty.action = String::new();
        let text = String::from_utf8(format_rfc5424(&empty, "h", "app")).expect("utf8");
        assert!(text.contains(" - - ["), "{text}");
    }

    #[test]
    fn a_full_queue_drops_and_counts() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Msg>(1);
        let siem = Siem {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        siem.record(event("success", "t"));
        assert_eq!(siem.sink_stats(), (1, 0));
        siem.record(event("error", "t"));
        assert_eq!(siem.sink_stats(), (1, 1));
    }

    #[test]
    fn closed_queue_counts_lost_events() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let siem = Siem {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        siem.record(event("success", "t"));
        siem.record(event("error", "t"));
        assert_eq!(siem.sink_stats(), (0, 2));
    }

    #[tokio::test]
    async fn drain_waits_for_the_queued_batch() {
        let siem = start(
            SiemConfig {
                syslog: None,
                http: Some(HttpConfig {
                    url: "http://127.0.0.1:1/events".to_owned(),
                    headers: Default::default(),
                    timeout_seconds: 5.0,
                }),
            },
            reqwest::Client::new(),
        );
        siem.record(event("success", "key"));
        siem.record(event("success", "key"));
        siem.drain().await;
        assert_eq!(siem.sink_stats(), (0, 2));
        siem.drain().await;
    }
}
