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
//!
//! Shutdown has a bound of its own ([`DRAIN_TIMEOUT`]): open requests get that
//! long to finish, then they are dropped. Dropping is what settles them — a
//! relayed stream records its usage when its body is dropped — so the process
//! must do it itself, before the orchestrator's SIGKILL does it unrecorded.

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{extract::ConnectInfo, http::Request, Router};
use hyper::rt::Executor;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::{conn::auto::Builder, graceful::GracefulShutdown},
    service::TowerToHyperService,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch, Notify},
};

/// How long a connection may take to deliver a complete request head, and
/// how long an idle keep-alive connection is held (`DP_HEADER_READ_TIMEOUT_SECS`
/// overrides it). hyper ties the two together, so the default sits above the
/// 60 s upstream idle timeout of nginx, ingress-nginx and AWS ALB: a proxy
/// must retire an idle connection before the gateway does, or it can send a
/// request down a socket the gateway just closed and answer 502.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(75);

/// How long open requests may run on after the shutdown signal
/// (`DP_DRAIN_TIMEOUT_SECS` overrides it). With the 10 s the sinks get to
/// flush afterwards this stays inside Kubernetes' default 30 s grace period.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs every task of the server: the connections, and the per-request tasks
/// hyper spawns on an HTTP/2 connection, which outlive a dropped connection.
/// Each one ends when `cut` fires, and holds a clone of `alive`, so the
/// channel closing means all of them are gone.
#[derive(Clone)]
struct Tasks {
    cut: watch::Receiver<bool>,
    alive: mpsc::Sender<()>,
}

impl<F> Executor<F> for Tasks
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    fn execute(&self, task: F) {
        let Tasks { mut cut, alive } = self.clone();
        tokio::spawn(async move {
            // Declared before the task is polled, so it is dropped after it.
            let _alive = alive;
            tokio::select! {
                _ = task => {}
                _ = cut.wait_for(|cut| *cut) => {}
            }
        });
    }
}

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting
/// and give the open connections `drain_timeout` to finish. What still runs
/// then is dropped, and every request has settled once this returns. Each
/// request carries `ConnectInfo<SocketAddr>`.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    header_timeout: Duration,
    drain_timeout: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let (cut, cut_rx) = watch::channel(false);
    let (alive, mut all_done) = mpsc::channel(1);
    let tasks = Tasks { cut: cut_rx, alive };
    let mut builder = Builder::new(tasks.clone());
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
        tasks.execute(async move {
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
    // The builder holds a handle too; only the running tasks may keep one.
    drop((builder, tasks));
    let drained = tokio::time::timeout(drain_timeout, async {
        graceful.shutdown().await;
        // Nothing is ever sent: this resolves when the last task is gone.
        all_done.recv().await;
    });
    if drained.await.is_err() {
        eprintln!(
            "shutdown: ending the requests still open after {}s",
            drain_timeout.as_secs_f64()
        );
        let _ = cut.send(true);
        all_done.recv().await;
    }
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
    use std::sync::atomic::{AtomicBool, Ordering};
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
                "/brief",
                get(|| async {
                    tokio::time::sleep(TIMEOUT / 2).await;
                    "brief"
                }),
            )
            .route(
                "/peer",
                get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let done = tokio::spawn(serve(listener, app, TIMEOUT, TIMEOUT, async {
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

    /// A router whose `/stream` sends one chunk and then never ends, with the
    /// flag its body raises when it is dropped (what settles a real stream).
    fn endless() -> (Router, Arc<AtomicBool>) {
        struct Settle(Arc<AtomicBool>);
        impl Drop for Settle {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let settled = Arc::new(AtomicBool::new(false));
        let flag = settled.clone();
        let app = Router::new().route(
            "/stream",
            get(move || async move {
                let settle = Settle(flag);
                axum::body::Body::from_stream(async_stream::stream! {
                    let _settle = settle;
                    yield Ok::<_, Infallible>("chunk");
                    std::future::pending::<()>().await;
                })
            }),
        );
        (app, settled)
    }

    #[tokio::test]
    async fn a_stream_open_past_the_drain_is_settled_before_serve_returns() {
        for http2 in [false, true] {
            let (app, settled) = endless();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let done = tokio::spawn(serve(listener, app, TIMEOUT, TIMEOUT, async {
                let _ = stopped.await;
            }));
            let mut stream = TcpStream::connect(addr).await.unwrap();
            // Whatever keeps the client side open until the server is done.
            let client: Box<dyn std::any::Any> = if http2 {
                let (mut send, conn) = h2::client::handshake(stream).await.unwrap();
                tokio::spawn(conn);
                let request = Request::get(format!("http://{addr}/stream"))
                    .body(())
                    .unwrap();
                let (reply, _) = send.send_request(request, true).unwrap();
                let mut body = reply.await.unwrap().into_body();
                assert_eq!(&body.data().await.unwrap().unwrap()[..], b"chunk");
                Box::new((send, body))
            } else {
                stream
                    .write_all(get_req("/stream").as_bytes())
                    .await
                    .unwrap();
                let mut buf = [0u8; 4096];
                let mut out = String::new();
                while !out.contains("chunk\r\n") {
                    let n = stream.read(&mut buf).await.unwrap();
                    assert!(n > 0, "closed early: {out}");
                    out.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                Box::new(stream)
            };
            let started = Instant::now();
            stop.send(()).unwrap();
            tokio::time::timeout(TIMEOUT * 10, done)
                .await
                .expect("serve returned")
                .unwrap();
            assert!(started.elapsed() >= TIMEOUT, "http2={http2}: cut early");
            assert!(settled.load(Ordering::SeqCst), "http2={http2}: unsettled");
            drop(client);
        }
    }

    #[tokio::test]
    async fn a_request_that_finishes_within_the_drain_is_answered() {
        let mut server = start().await;
        let mut stream = TcpStream::connect(server.addr).await.unwrap();
        stream
            .write_all(get_req("/brief").as_bytes())
            .await
            .unwrap();
        tokio::time::sleep(TIMEOUT / 6).await;
        server.stop.take().unwrap().send(()).unwrap();
        let reply = read_response(&mut stream, "brief").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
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
