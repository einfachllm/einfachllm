//! Outbound HTTP the configuration can aim: one guard and one redirect rule
//! for every client whose destination comes from metadata an admin edits.
//!
//! A principal holding `config:write` decides where the gateway connects —
//! a provider's or MCP server's `base_url`, an A2A agent, a guardrail SaaS,
//! the SSO issuer, the alert webhook, the SIEM collector, Langfuse. The one
//! destination none of them may ever be is the cloud instance-metadata
//! service: on a VM or pod it answers the node's own IAM credentials, so an
//! upstream pointed at it turns a config edit into the cloud account. Private
//! networks are *not* refused here — an on-prem gateway reaches its models on
//! private addresses by design, and narrowing those belongs to the
//! deployment's NetworkPolicy, not to this binary.
//!
//! The check runs on the address the connection actually reached, after the
//! TCP connect and before a single byte of the request is written. That one
//! choke point covers an IP-literal URL (which never touches DNS), a hostname
//! that resolves to the metadata address, every hop of a redirect chain (each
//! hop connects anew) and DNS rebinding (the address checked is the one
//! connected, not one resolved earlier). Behind an HTTP(S) proxy the address
//! is the proxy's, and the proxy resolves the target: that path is the
//! proxy's to police.
//!
//! The secret-manager backends (`config::secrets`) are deliberately outside
//! this guard: they reach the metadata service on purpose, to fetch the
//! gateway's own AWS/GCP credentials, and their endpoints come from the
//! process environment, not from editable metadata.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper_util::client::legacy::connect::{Connection, HttpInfo};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// reqwest's own default for a chain it will follow.
const MAX_REDIRECTS: usize = 10;

/// Alibaba Cloud's metadata service, outside the link-local range.
const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// Whether `v6` lies in `fd00:ec2::/32`, AWS's IPv6 link-local service range:
/// the instance-metadata endpoint (`fd00:ec2::254`), the EKS Pod Identity
/// credential agent (`fd00:ec2::23`) and the Route 53 resolver all live there.
fn aws_service_v6(s: &[u16; 8]) -> bool {
    s[0] == 0xfd00 && s[1] == 0x0ec2
}

/// Whether an outbound connection to `ip` is refused: the instance-metadata
/// services and the link-local ranges they live in (`169.254.0.0/16` holds
/// AWS, GCP, Azure, Oracle, OpenStack and DigitalOcean metadata and the ECS
/// credential agent; `fe80::/10` is its IPv6 counterpart; `fd00:ec2::/32`
/// holds AWS's IPv6 metadata and EKS Pod Identity agent). An IPv4 address
/// written as IPv4-mapped IPv6 or embedded in the NAT64 well-known prefix is
/// judged as the IPv4 address it reaches. The local-use NAT64 prefix
/// `64:ff9b:1::/48` (RFC 8215) embeds its IPv4 address at an offset only the
/// deployment knows, so the whole range is refused rather than guessed at.
pub fn forbidden(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // 64:ff9b::/96 (RFC 6052): the last 32 bits are an IPv4 address
            // a NAT64 gateway forwards to.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return forbidden_v4(Ipv4Addr::new(a, b, c, d));
            }
            if s[..3] == [0x64, 0xff9b, 0x0001] {
                return true;
            }
            (s[0] & 0xffc0) == 0xfe80 || aws_service_v6(&s)
        }
    }
}

/// Resolve `host:port` for a client this module cannot wrap with [`guard`]
/// (SMTP, syslog, Redis) and refuse it when *any* address is forbidden or
/// none resolves. Callers connect to the returned addresses — never resolve
/// the name a second time — so a rebinding DNS answer cannot slip a
/// forbidden address in between the check and the connect.
pub async fn resolve_allowed(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("cannot resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host}:{port} resolves to no address"));
    }
    if let Some(bad) = addrs.iter().find(|a| forbidden(a.ip())) {
        return Err(format!(
            "egress to {host}:{port} refused: it resolves to {}, a cloud metadata or link-local address",
            bad.ip()
        ));
    }
    Ok(addrs)
}

/// A synchronous check of a host an unwrappable client dials: an IP literal
/// is judged directly; a name is left to [`resolve_allowed`] at connect time.
pub fn check_host(host: &str) -> Result<(), String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare.parse::<IpAddr>() {
        Ok(ip) if forbidden(ip) => Err(format!(
            "egress to {ip} refused: cloud metadata and link-local addresses are never an upstream"
        )),
        _ => Ok(()),
    }
}

fn forbidden_v4(v4: Ipv4Addr) -> bool {
    v4.is_link_local() || v4 == ALIBABA_METADATA
}

/// Put the metadata guard on a client builder. Every client whose
/// destination the configuration names is built through this.
pub fn guard(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    guard_with(builder, forbidden)
}

fn guard_with(builder: reqwest::ClientBuilder, deny: fn(IpAddr) -> bool) -> reqwest::ClientBuilder {
    builder.connector_layer(GuardLayer { deny })
}

/// The redirect rule every guarded client shares: at most ten hops, none
/// that leaves the origin the configuration named.
///
/// reqwest strips `authorization` and the cookie headers on a cross-host
/// hop, but not the credentials this gateway sends by other names —
/// Anthropic's `x-api-key`, Bedrock's `x-amz-security-token` (a live STS
/// credential), Azure's `api-key` — nor a body it re-sends on a 307/308: the
/// whole prompt, or an OIDC token request carrying the client secret. A
/// redirect within one origin is the upstream's own business and is
/// followed; one that leaves it is refused.
///
/// `error`, not `stop`: `stop` hands the 30x back as a successful response,
/// which the dispatch loop reads as a terminal upstream answer and relays
/// instead of falling back. A refused redirect is a transport failure, and
/// the next candidate gets its turn.
pub fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many upstream redirects");
        }
        match attempt.previous().last() {
            Some(from) if !same_origin(from, attempt.url()) => {
                attempt.error("upstream redirect leaves the configured origin")
            }
            _ => attempt.follow(),
        }
    })
}

/// Whether a redirect stays on the origin the configuration named.
fn same_origin(from: &reqwest::Url, to: &reqwest::Url) -> bool {
    from.scheme() == to.scheme()
        && from.host_str() == to.host_str()
        && from.port_or_known_default() == to.port_or_known_default()
}

/// A guarded client with the shared redirect rule and reqwest's defaults
/// otherwise — for the sinks (alerts, Langfuse) that need nothing else.
pub fn client() -> reqwest::Client {
    guard(reqwest::Client::builder())
        .redirect(redirect_policy())
        .build()
        .expect("egress-guarded HTTP client must build")
}

/// A boot-time check for an endpoint a third-party exporter dials with a
/// client this module cannot wrap (the OTLP exporter brings its own). An IP
/// literal is judged directly; a hostname is resolved once, and refused when
/// any address it resolves to is forbidden. Weaker than [`guard`] — a name
/// that resolves differently later is not seen — so it is only for those
/// clients. Blocking DNS: call it at startup, never on the request path.
pub fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let url = url::Url::parse(endpoint).map_err(|e| format!("invalid endpoint URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("endpoint {endpoint} must be an http(s) URL"));
    }
    let refused = |ip: IpAddr| {
        format!("endpoint {endpoint} targets {ip}, a cloud metadata or link-local address")
    };
    match url.host() {
        Some(url::Host::Ipv4(ip)) if forbidden(IpAddr::V4(ip)) => Err(refused(IpAddr::V4(ip))),
        Some(url::Host::Ipv6(ip)) if forbidden(IpAddr::V6(ip)) => Err(refused(IpAddr::V6(ip))),
        Some(url::Host::Domain(name)) => {
            let port = url.port_or_known_default().unwrap_or(80);
            // An unresolvable name is not this check's verdict: the exporter
            // reports its own connection failures.
            let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(name, port)) else {
                return Ok(());
            };
            match addrs.map(|a| a.ip()).find(|ip| forbidden(*ip)) {
                Some(ip) => Err(refused(ip)),
                None => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

/// The connector layer behind [`guard`].
#[derive(Clone)]
struct GuardLayer {
    deny: fn(IpAddr) -> bool,
}

impl<S> tower::Layer<S> for GuardLayer {
    type Service = Guard<S>;

    fn layer(&self, inner: S) -> Guard<S> {
        Guard {
            inner,
            deny: self.deny,
        }
    }
}

#[derive(Clone)]
struct Guard<S> {
    inner: S,
    deny: fn(IpAddr) -> bool,
}

impl<S, R> tower::Service<R> for Guard<S>
where
    S: tower::Service<R, Error = BoxError>,
    S::Response: Connection + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: R) -> Self::Future {
        let connecting = self.inner.call(request);
        let deny = self.deny;
        Box::pin(async move {
            let conn = connecting.await?;
            let mut extras = http::Extensions::new();
            conn.connected().get_extras(&mut extras);
            // Fail closed: a connection that cannot say where it went is
            // not one the guard can let through. Every TCP connection —
            // plain or TLS — reports its peer.
            let Some(info) = extras.get::<HttpInfo>() else {
                return Err("egress refused: the connection reports no remote address".into());
            };
            let ip = info.remote_addr().ip();
            if deny(ip) {
                // Dropping `conn` closes it; nothing of the request was sent.
                return Err(format!(
                    "egress to {ip} refused: cloud metadata and link-local addresses are never an upstream"
                )
                .into());
            }
            Ok(conn)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn metadata_and_link_local_addresses_are_forbidden() {
        for denied in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.0.1",
            "100.100.100.200",
            "fe80::1",
            "febf::1",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd00:ec2::1:2",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:a9fe:a9fe::",
            // The same IPv4 targets in IPv6 clothing.
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::6464:64c8",
        ] {
            assert!(forbidden(ip(denied)), "{denied} must be refused");
        }
        // Loopback and private networks are where on-prem models live.
        for allowed in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "100.100.100.201",
            "fd00::1",
            "fec0::1",
            "8.8.8.8",
            "2001:db8::1",
            "64:ff9b::808:808",
        ] {
            assert!(!forbidden(ip(allowed)), "{allowed} must stay reachable");
        }
    }

    /// One counting HTTP server on 127.0.0.1, so a test can tell whether a
    /// request reached it.
    async fn counting_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        let app = axum::Router::new().fallback(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            async { "ok" }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr, hits)
    }

    fn client_denying(deny: fn(IpAddr) -> bool) -> reqwest::Client {
        guard_with(reqwest::Client::builder().no_proxy(), deny)
            .redirect(redirect_policy())
            .build()
            .expect("client")
    }

    /// The guard runs on the connected address before the request is
    /// written: with loopback denied, a loopback server never sees the
    /// request — reached by IP literal or by a name that resolves to it.
    #[tokio::test]
    async fn a_denied_address_is_refused_before_the_request_is_sent() {
        let (addr, hits) = counting_server().await;
        let client = client_denying(|ip| ip.is_loopback());
        for url in [
            format!("http://{addr}/v1/models"),
            format!("http://localhost:{}/v1/models", addr.port()),
        ] {
            let err = client.get(&url).send().await.expect_err(&url);
            let chain = format!("{err:?}");
            assert!(chain.contains("egress to"), "{url}: {chain}");
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a request reached the server"
        );
    }

    #[tokio::test]
    async fn an_allowed_address_is_served() {
        let (addr, hits) = counting_server().await;
        // The production predicate: loopback is allowed.
        let client = client_denying(forbidden);
        let resp = client
            .get(format!("http://{addr}/x"))
            .send()
            .await
            .expect("loopback is reachable");
        assert!(resp.status().is_success());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// A redirect is a new connection, so it passes the guard again: a
    /// same-origin hop to an allowed server is followed, and the hop is
    /// refused as soon as its address is denied.
    #[tokio::test]
    async fn each_redirect_hop_passes_the_guard() {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        let app = axum::Router::new()
            .route(
                "/start",
                axum::routing::get(|| async { axum::response::Redirect::temporary("/end") }),
            )
            .route(
                "/end",
                axum::routing::get(move || {
                    seen.fetch_add(1, Ordering::SeqCst);
                    async { "end" }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let resp = client_denying(forbidden)
            .get(format!("http://{addr}/start"))
            .send()
            .await
            .expect("same-origin redirect is followed");
        assert_eq!(resp.text().await.unwrap(), "end");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn only_same_origin_redirects_are_followed() {
        let url = |s: &str| reqwest::Url::parse(s).expect("url");
        let from = url("https://api.example.com/v1/messages");
        for same in [
            "https://api.example.com/v2/messages",
            "https://api.example.com:443/v1/messages",
        ] {
            assert!(same_origin(&from, &url(same)), "{same}");
        }
        for other in [
            "https://attacker.example/v1/messages",
            "http://api.example.com/v1/messages",
            "https://api.example.com:8443/v1/messages",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            assert!(!same_origin(&from, &url(other)), "{other}");
        }
    }

    #[test]
    fn boot_time_endpoint_check() {
        for denied in [
            "http://169.254.169.254:4318",
            "http://[fd00:ec2::254]/v1/traces",
            "http://[::ffff:169.254.169.254]:4318",
            // The URL parser normalizes the decimal form to 169.254.169.254.
            "http://2852039166:4318",
        ] {
            assert!(check_endpoint(denied).is_err(), "{denied}");
        }
        for allowed in [
            "http://127.0.0.1:4318",
            "http://localhost:4318",
            "http://10.0.0.7:4318",
        ] {
            assert!(check_endpoint(allowed).is_ok(), "{allowed}");
        }
        assert!(check_endpoint("not a url").is_err());
        assert!(check_endpoint("file:///etc/passwd").is_err());
        assert!(check_endpoint("gopher://127.0.0.1:4318").is_err());
    }

    #[tokio::test]
    async fn unwrapped_clients_resolve_through_the_guard() {
        assert!(resolve_allowed("169.254.169.254", 80).await.is_err());
        assert!(resolve_allowed("[fd00:ec2::23]", 80).await.is_err());
        assert!(resolve_allowed("::ffff:169.254.169.254", 25).await.is_err());
        let ok = resolve_allowed("127.0.0.1", 6379).await.expect("loopback");
        assert_eq!(ok, vec!["127.0.0.1:6379".parse().unwrap()]);
        assert!(resolve_allowed("localhost", 25).await.is_ok());
        assert!(check_host("169.254.169.254").is_err());
        assert!(check_host("[fd00:ec2::254]").is_err());
        assert!(check_host("10.0.0.1").is_ok());
        assert!(check_host("smtp.example.org").is_ok());
    }
}
