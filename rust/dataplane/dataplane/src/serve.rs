//! The inbound HTTP server: the accept loop in front of the router.
//!
//! `axum::serve` builds hyper's connection without a timer, which silently
//! disables hyper's HTTP/1 header-read timeout: a client that connects and
//! never finishes its request head, or parks an idle keep-alive connection,
//! holds a socket and a task until the kernel gives up on the peer. With
//! thousands of agents dropping off mid-session, that is a file-descriptor
//! leak with no ceiling. This loop is `axum::serve` plus two bounds:
//!
//! - hyper's HTTP/1 `header_read_timeout`, armed whenever the connection
//!   waits for a request head — the first one, every one after it on a
//!   keep-alive connection, and a head trickled in byte by byte;
//! - a deadline on the connection's first request, because the HTTP/1-vs-h2
//!   sniff (`auto::Builder`'s preface read) runs before hyper's HTTP/1 state
//!   machine and has no timeout of its own: a peer that connects and sends
//!   nothing, or stalls inside the h2 preface, is closed at the same deadline.
//!
//! Neither bound touches a request once its head is in: a slow handler, a
//! long upload or an hours-long `/mcp` SSE stream runs as before.

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{extract::ConnectInfo, http::Request, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto::Builder, graceful::GracefulShutdown},
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, sync::Notify};

/// How long a connection may take to deliver a complete request head, and
/// how long an idle keep-alive connection is held (`DP_HEADER_READ_TIMEOUT_SECS`
/// overrides it). hyper ties the two together, so the default sits above the
/// 60 s upstream idle timeout of nginx, ingress-nginx and AWS ALB: a proxy
/// must retire an idle connection before the gateway does, or it can send a
/// request down a socket the gateway just closed and answer 502.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(75);

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting
/// and wait for the open connections to finish, as `axum::serve`'s graceful
/// shutdown does. Each request carries `ConnectInfo<SocketAddr>`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    header_timeout: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout);
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    accept_error(err).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let _ = stream.set_nodelay(true);
        let first = Arc::new(Notify::new());
        let service = TowerToHyperService::new(ConnService {
            router: app.clone(),
            peer,
            first: first.clone(),
        });
        let conn = graceful.watch(
            builder
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .into_owned(),
        );
        tokio::spawn(async move {
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => return,
                opened = tokio::time::timeout(header_timeout, first.notified()) => {
                    if opened.is_err() {
                        // No request within the deadline: dropping the
                        // connection closes the socket.
                        return;
                    }
                }
            }
            let _ = conn.await;
        });
    }
    drop(listener);
    graceful.shutdown().await;
}

/// `axum::serve`'s accept-error handling: a peer that reset before accept is
/// skipped; anything else (`EMFILE` above all) is logged and backed off for a
/// second, so a full descriptor table does not spin the loop.
async fn accept_error(err: std::io::Error) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    if matches!(
        err.kind(),
        ConnectionRefused | ConnectionAborted | ConnectionReset
    ) {
        return;
    }
    eprintln!("accept error: {err}");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// The router as one connection sees it: every request gets the peer's
/// address (what `into_make_service_with_connect_info` provided) and marks
/// the connection as having opened a request.
#[derive(Clone)]
struct ConnService {
    router: Router,
    peer: SocketAddr,
    first: Arc<Notify>,
}

impl<B> tower_service::Service<Request<B>> for ConnService
where
    Router: tower_service::Service<Request<B>, Error = Infallible>,
{
    type Response = <Router as tower_service::Service<Request<B>>>::Response;
    type Error = Infallible;
    type Future = <Router as tower_service::Service<Request<B>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        tower_service::Service::<Request<B>>::poll_ready(&mut self.router, cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        req.extensions_mut().insert(ConnectInfo(self.peer));
        self.first.notify_one();
        tower_service::Service::<Request<B>>::call(&mut self.router, req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const TIMEOUT: Duration = Duration::from_millis(300);

    struct Server {
        addr: SocketAddr,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        done: tokio::task::JoinHandle<()>,
    }

    async fn start() -> Server {
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(TIMEOUT * 3).await;
                    "done"
                }),
            )
            .route(
                "/peer",
                get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let done = tokio::spawn(serve(listener, app, TIMEOUT, async {
            let _ = stopped.await;
        }));
        Server {
            addr,
            stop: Some(stop),
            done,
        }
    }

    /// Read until the server closes the connection; panics if it is still
    /// open after `limit`. Returns what was read and when the close came.
    async fn read_to_close(stream: &mut TcpStream, started: Instant) -> (String, Duration) {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(TIMEOUT * 10, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Err(_) => panic!("connection still open after {:?}", TIMEOUT * 10),
            }
        }
        (
            String::from_utf8_lossy(&out).into_owned(),
            started.elapsed(),
        )
    }

    /// Read one response whose body ends with `body`.
    async fn read_response(stream: &mut TcpStream, body: &str) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let tail = format!("\r\n\r\n{body}");
        while !String::from_utf8_lossy(&out).ends_with(&tail) {
            let n = tokio::time::timeout(TIMEOUT * 10, stream.read(&mut buf))
                .await
                .expect("response in time")
                .expect("read");
            assert!(
                n > 0,
                "closed before the response: {:?}",
                String::from_utf8_lossy(&out)
            );
            out.extend_from_slice(&buf[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn get_req(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n")
    }

    #[tokio::test]
    async fn silent_connection_is_closed_at_the_deadline() {
        let server = start().await;
        let started = Instant::now();
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        let (_, after) = read_to_close(&mut stream, started).await;
        assert!(
            after >= TIMEOUT - Duration::from_millis(50),
            "closed early: {after:?}"
        );
    }

    #[tokio::test]
    async fn trickled_request_head_is_closed_at_the_deadline() {
        let server = start().await;
        let started = Instant::now();
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        // One byte every 50 ms: each read is quick, but the head would take
        // far longer than the deadline. The bound is on the whole head.
        let head = b"GET / HTTP/1.1\r\nHost: test\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        let mut buf = [0u8; 4096];
        let mut closed_at = None;
        for byte in head {
            if stream.write_all(&[*byte]).await.is_err() {
                closed_at = Some(started.elapsed());
                break;
            }
            match tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf)).await {
                Err(_) => {}
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed_at = Some(started.elapsed());
                    break;
                }
                Ok(Ok(n)) => {
                    // hyper may answer 408 before closing; never a 200.
                    let reply = String::from_utf8_lossy(&buf[..n]).into_owned();
                    assert!(!reply.starts_with("HTTP/1.1 200"), "served: {reply}");
                }
            }
        }
        let after = closed_at.expect("the trickled head was never cut off");
        assert!(
            after >= TIMEOUT - Duration::from_millis(50),
            "closed early: {after:?}"
        );
        assert!(after < TIMEOUT * 3, "closed late: {after:?}");
    }

    #[tokio::test]
    async fn stalled_h2_preface_is_closed_at_the_deadline() {
        let server = start().await;
        let started = Instant::now();
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        // A prefix of the HTTP/2 preface keeps the HTTP/1-vs-h2 sniff waiting.
        stream.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();
        let (_, after) = read_to_close(&mut stream, started).await;
        assert!(
            after >= TIMEOUT - Duration::from_millis(50),
            "closed early: {after:?}"
        );
    }

    #[tokio::test]
    async fn idle_keep_alive_is_closed_and_reuse_within_it_works() {
        let server = start().await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(get_req("/").as_bytes()).await.unwrap();
        assert!(read_response(&mut stream, "ok")
            .await
            .starts_with("HTTP/1.1 200"));
        // A second request on the same connection, inside the deadline.
        tokio::time::sleep(TIMEOUT / 3).await;
        stream.write_all(get_req("/").as_bytes()).await.unwrap();
        assert!(read_response(&mut stream, "ok")
            .await
            .starts_with("HTTP/1.1 200"));
        // Then idle: closed at the deadline.
        let started = Instant::now();
        let (rest, after) = read_to_close(&mut stream, started).await;
        assert!(!rest.contains("HTTP/1.1 200"), "unexpected bytes: {rest}");
        assert!(
            after >= TIMEOUT - Duration::from_millis(50),
            "closed early: {after:?}"
        );
    }

    #[tokio::test]
    async fn a_request_in_flight_outlives_the_deadline() {
        let server = start().await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream.write_all(get_req("/slow").as_bytes()).await.unwrap();
        let reply = read_response(&mut stream, "done").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }

    #[tokio::test]
    async fn requests_carry_the_peer_address() {
        let server = start().await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        let local = stream.local_addr().unwrap().to_string();
        stream.write_all(get_req("/peer").as_bytes()).await.unwrap();
        read_response(&mut stream, &local).await;
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_and_returns() {
        let mut server = start().await;
        server.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(TIMEOUT * 10, &mut server.done)
            .await
            .expect("serve returned")
            .unwrap();
        assert!(TcpStream::connect(server.addr).await.is_err());
    }
}
