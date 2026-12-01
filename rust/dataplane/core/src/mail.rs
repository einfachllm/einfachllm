//! Outbound email through the operator's SMTP relay (`settings.smtp`).
//!
//! One relay for everything that mails: budget-alert emails and user
//! invites. Plain text only, never prompt or response content. The only
//! egress is to the configured relay; with no `smtp` block nothing is sent.

use std::time::Duration;

/// The relay as the snapshot carries it (`settings.smtp`, validated).
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub starttls: bool,
    pub from_addr: String,
    pub timeout_seconds: f64,
}

/// Send one plain-text message to `to`. `Err` carries the relay's (or the
/// address parser's) reason; it never contains the body.
pub async fn send(
    cfg: &SmtpConfig,
    to: &[String],
    subject: &str,
    body: &str,
) -> Result<(), String> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncTransport, Message};

    let mut builder = Message::builder()
        .from(
            cfg.from_addr
                .parse()
                .map_err(|e| format!("bad from_addr: {e}"))?,
        )
        .subject(subject)
        // Without it a reader assumes US-ASCII and garbles every umlaut (and
        // the alert text's em dash): the body is UTF-8.
        .header(ContentType::TEXT_PLAIN);
    for to in to {
        builder = builder.to(to.parse().map_err(|e| format!("bad to address: {e}"))?);
    }
    let message = builder
        .body(body.to_owned())
        .map_err(|err| err.to_string())?;

    // The relay host comes from editable config: resolve it through the
    // egress guard once and dial the vetted address, never the name again
    // (a rebinding answer cannot swap in the metadata service). The
    // configured name stays the TLS server name, so the certificate is still
    // verified against it.
    let addr = crate::egress::resolve_allowed(&cfg.host, cfg.port).await?[0];
    let dial = addr.ip().to_string();
    // STARTTLS only, like the gateway — implicit TLS on 465 is deliberately
    // unsupported there, so supporting it here would be a divergence.
    let transport = if cfg.starttls {
        use lettre::transport::smtp::client::{Tls, TlsParameters};
        let tls = TlsParameters::new(cfg.host.clone()).map_err(|err| err.to_string())?;
        lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::builder_dangerous(dial)
            .tls(Tls::Required(tls))
    } else {
        lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::builder_dangerous(dial)
    }
    .port(addr.port())
    .timeout(Some(Duration::from_secs_f64(cfg.timeout_seconds)));
    // Credentials only when both halves are set, like `smtp.login`'s guard.
    let transport = match (&cfg.username, &cfg.password) {
        (Some(user), Some(pass)) => {
            transport.credentials(Credentials::new(user.clone(), pass.clone()))
        }
        _ => transport,
    }
    .build();
    transport
        .send(message)
        .await
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// A minimal plaintext SMTP server on a free loopback port that accepts
    /// one message and hands back its DATA section.
    pub(crate) async fn fake_relay() -> (SmtpConfig, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"220 fake ESMTP\r\n").await.unwrap();
            let mut data = String::new();
            let mut in_data = false;
            while let Some(line) = lines.next_line().await.unwrap() {
                if in_data {
                    if line == "." {
                        in_data = false;
                        write.write_all(b"250 queued\r\n").await.unwrap();
                    } else {
                        data.push_str(&line);
                        data.push('\n');
                    }
                    continue;
                }
                let verb = line.split(' ').next().unwrap_or("").to_ascii_uppercase();
                let reply: &[u8] = match verb.as_str() {
                    "EHLO" | "HELO" => b"250 fake\r\n",
                    "DATA" => {
                        in_data = true;
                        b"354 go ahead\r\n"
                    }
                    "QUIT" => {
                        write.write_all(b"221 bye\r\n").await.unwrap();
                        break;
                    }
                    _ => b"250 ok\r\n",
                };
                write.write_all(reply).await.unwrap();
            }
            data
        });
        let cfg = SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port,
            username: None,
            password: None,
            starttls: false,
            from_addr: "gateway@example.com".to_owned(),
            timeout_seconds: 5.0,
        };
        (cfg, server)
    }

    #[tokio::test]
    async fn a_message_reaches_the_relay() {
        let (cfg, server) = fake_relay().await;
        send(
            &cfg,
            &["alice@example.com".to_owned()],
            "Hello",
            "line one\nline two",
        )
        .await
        .expect("sent");
        let data = server.await.expect("server");
        assert!(data.contains("Subject: Hello"), "{data}");
        assert!(data.contains("To: alice@example.com"), "{data}");
        assert!(data.contains("From: gateway@example.com"), "{data}");
        assert!(data.contains("line one"), "{data}");
        assert!(
            data.contains("Content-Type: text/plain; charset=utf-8"),
            "{data}"
        );
    }

    #[tokio::test]
    async fn a_bad_recipient_is_refused_before_connecting() {
        let cfg = SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: 1,
            username: None,
            password: None,
            starttls: false,
            from_addr: "gateway@example.com".to_owned(),
            timeout_seconds: 1.0,
        };
        let err = send(&cfg, &["not an address".to_owned()], "s", "b")
            .await
            .expect_err("refused");
        assert!(err.starts_with("bad to address"), "{err}");
    }

    #[tokio::test]
    async fn a_metadata_relay_is_refused_by_the_egress_guard() {
        for host in ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.170.2"] {
            let cfg = SmtpConfig {
                host: host.to_owned(),
                port: 25,
                username: None,
                password: None,
                starttls: true,
                from_addr: "gateway@example.com".to_owned(),
                timeout_seconds: 1.0,
            };
            let err = send(&cfg, &["alice@example.com".to_owned()], "s", "b")
                .await
                .expect_err("refused");
            assert!(err.contains("egress"), "{host}: {err}");
        }
    }
}
