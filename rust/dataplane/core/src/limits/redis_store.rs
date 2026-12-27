//! Shared rate-limit buckets in Redis.
//!
//! Without this every replica keeps its own buckets, so a configured limit
//! means `limit x pod_count` in practice. With it, one bucket per scope is
//! shared — including across a rolling upgrade, where two versions run side
//! by side. That is why the Lua scripts (`lua/*.lua`) are pinned by their
//! digests: a script's SHA1 is its identity under `EVALSHA`, so one changed
//! character means two separate scripts silently maintaining two separate
//! views of the same key.
//!
//! The layout: one hash per scope under
//! `einfachllm:rl:<scope_id>` with fields `c` (capacity), `l` (level) and `u`
//! (updated); the *calling pod's* wall clock passed as `ARGV[1]`, never
//! Redis's own `TIME`, so every pod agrees about elapsed time;
//! and a TTL sized to the refill so an idle scope evicts itself.

use redis::aio::ConnectionManager;
use redis::Script;
use std::net::SocketAddr;

use super::store::{
    AsyncBucketStore, BoxFuture, Check, Debit, Denial, StoreError, STORE_ERROR_TAG,
};

/// How long a failed dial answers for the callers behind it. Short enough
/// never to delay a reconnect — the resilient wrapper probes every five
/// seconds — and long enough to cover the three limiters one request walks
/// through, plus any burst arriving with it.
const DIAL_COOLDOWN: std::time::Duration = std::time::Duration::from_millis(500);

/// The cached connection, the generation it belongs to (so a command that
/// fails clears only its own), and when the last dial failed.
#[derive(Default)]
struct ConnState {
    conn: Option<ConnectionManager>,
    generation: u64,
    failed_at: Option<std::time::Instant>,
    /// Every real connection attempt, so a test can prove that one dial
    /// answered a burst rather than inferring it from timing.
    dials: u64,
}

/// The key prefix. Not configurable: every pod must land on the same keys.
const KEY_PREFIX: &str = "einfachllm:rl:";

const ADMIT_LUA: &str = include_str!("lua/admit.lua");
const SPEND_LUA: &str = include_str!("lua/spend.lua");
const PEEK_LUA: &str = include_str!("lua/peek.lua");

pub struct RedisBucketStore {
    client: redis::Client,
    config: redis::aio::ConnectionManagerConfig,
    conn: tokio::sync::RwLock<ConnState>,
    admit: Script,
    spend: Script,
    peek: Script,
    now: fn() -> f64,
}

/// The TCP host and port a client dials (`None` for a unix socket), for the
/// egress guard: the redis crate opens its own sockets, which
/// `egress::guard` cannot wrap.
fn tcp_target(client: &redis::Client) -> Option<(String, u16)> {
    match client.get_connection_info().addr() {
        redis::ConnectionAddr::Tcp(host, port) => Some((host.clone(), *port)),
        redis::ConnectionAddr::TcpTls { host, port, .. } => Some((host.clone(), *port)),
        _ => None,
    }
}

impl RedisBucketStore {
    /// Prepare the store. Only a malformed URL fails here: the connection is
    /// established on first use, so a Redis that is down at boot is not a
    /// different case from one that goes away later. Both are the resilient
    /// wrapper's `mark_down`, and its probe drives the reconnect.
    pub fn open(url: &str, timeout: std::time::Duration) -> Result<Self, String> {
        let client = redis::Client::open(url).map_err(|e| format!("redis url: {e}"))?;
        // `settings.rate_limit_redis_url` is editable config: unix sockets
        // cannot be guarded or pinned by the egress check, so only TCP URLs
        // are accepted. An IP literal aimed at the metadata service is
        // refused here, a name at dial time.
        let Some((host, _)) = tcp_target(&client) else {
            return Err(
                "redis url must use a TCP scheme (redis://, rediss://, valkey:// or valkeys://); \
                 unix sockets are not allowed"
                    .to_owned(),
            );
        };
        crate::egress::check_host(&host).map_err(|e| format!("redis url: {e}"))?;
        Ok(Self {
            client,
            // One attempt per call, not six with a growing backoff: a probe
            // sits in front of a request, and the wrapper's own retry cadence
            // is what paces the reconnect. So a dead server costs one
            // connection timeout, never a multi-second stall.
            config: redis::aio::ConnectionManagerConfig::new()
                .set_number_of_retries(0)
                .set_response_timeout(Some(timeout))
                .set_connection_timeout(Some(timeout)),
            conn: tokio::sync::RwLock::new(ConnState::default()),
            admit: Script::new(ADMIT_LUA),
            spend: Script::new(SPEND_LUA),
            peek: Script::new(PEEK_LUA),
            now: super::buckets::wall_clock,
        })
    }

    /// Connect now and hand the connection out, so boot can report whether
    /// the server answered and the provider-cooldown sync can share it rather
    /// than opening a second one to the same server. Not required for the
    /// limits themselves: `admit` and `spend` connect on demand.
    pub async fn dial(&self) -> Result<ConnectionManager, String> {
        self.connect()
            .await
            .map(|(conn, _)| conn)
            .map_err(|e| e.to_string())
    }

    /// The connection and the generation it belongs to, establishing it if
    /// this is the first use or if every earlier attempt failed.
    ///
    /// One dial answers everything that meets the same outage. Serializing on
    /// the lock is not enough: each waiter would find the slot still empty
    /// and repeat the attempt, so N callers meeting a black-holed server
    /// would wait N connection timeouts end to end before any of them fell
    /// back — the optional shared store turned into a gateway outage. And
    /// they are not only concurrent. The three limiters share this store and
    /// consult it one after another, so a single request walks through here
    /// three times before any of their wrappers has latched.
    ///
    /// So a failure is remembered with the moment it happened, and a caller
    /// arriving inside `DIAL_COOLDOWN` of it takes that failure as its own.
    /// The window is far shorter than the wrapper's probe interval, so it
    /// suppresses the repeats without ever delaying a recovery.
    pub(super) async fn connect(&self) -> Result<(ConnectionManager, u64), redis::RedisError> {
        let cached =
            |state: &ConnState| -> Option<Result<(ConnectionManager, u64), redis::RedisError>> {
                if let Some(conn) = state.conn.as_ref() {
                    return Some(Ok((conn.clone(), state.generation)));
                }
                if state
                    .failed_at
                    .is_some_and(|at| at.elapsed() < DIAL_COOLDOWN)
                {
                    return Some(Err(redis::RedisError::from((
                        redis::ErrorKind::Io,
                        "shared rate-limit store unreachable",
                        "an attempt to reach it had just failed".to_owned(),
                    ))));
                }
                None
            };
        {
            let state = self.conn.read().await;
            if let Some(result) = cached(&state) {
                return result;
            }
        }
        let mut state = self.conn.write().await;
        if let Some(result) = cached(&state) {
            return result;
        }
        state.dials += 1;
        let addr = self.client.get_connection_info().addr();
        let (host, port) = match addr {
            redis::ConnectionAddr::Tcp(host, port) => (host.as_str(), *port),
            // TLS hostname verification needs the configured hostname, which
            // cannot be replaced with a pinned IP; the crate accepts no TLS
            // feature today, so this is a defensive refusal rather than an
            // unpinned dial.
            redis::ConnectionAddr::TcpTls { .. } => {
                state.failed_at = Some(std::time::Instant::now());
                return Err(redis::RedisError::from((
                    redis::ErrorKind::Client,
                    "shared rate-limit store URL uses TLS, which cannot be pinned",
                )));
            }
            redis::ConnectionAddr::Unix(_) => {
                state.failed_at = Some(std::time::Instant::now());
                return Err(redis::RedisError::from((
                    redis::ErrorKind::Client,
                    "shared rate-limit store URL is a unix socket, which is not allowed",
                )));
            }
            _ => {
                state.failed_at = Some(std::time::Instant::now());
                return Err(redis::RedisError::from((
                    redis::ErrorKind::Client,
                    "shared rate-limit store URL uses an unsupported connection address",
                )));
            }
        };
        let addrs = match crate::egress::resolve_allowed(host, port).await {
            Ok(addrs) => addrs,
            Err(err) => {
                state.failed_at = Some(std::time::Instant::now());
                return Err(redis::RedisError::from((
                    redis::ErrorKind::Io,
                    "shared rate-limit store refused by the egress guard",
                    err,
                )));
            }
        };
        // Dial a vetted address from this resolution, never re-resolving the
        // name in the Redis client (a rebinding answer cannot slip in between
        // the guard and the connect).
        let mut last_err = None;
        for addr in addrs {
            let pinned = match pin_client(&self.client, addr) {
                Ok(client) => client,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            match ConnectionManager::new_with_config(pinned, self.config.clone()).await {
                Ok(conn) => {
                    state.generation += 1;
                    state.conn = Some(conn.clone());
                    state.failed_at = None;
                    return Ok((conn, state.generation));
                }
                Err(err) => last_err = Some(err),
            }
        }
        state.failed_at = Some(std::time::Instant::now());
        Err(last_err.unwrap_or_else(|| {
            redis::RedisError::from((
                redis::ErrorKind::Io,
                "shared rate-limit store resolved to no usable address",
            ))
        }))
    }

    /// Drop the cached connection after a command failed on it, so the next
    /// call dials afresh and *awaits* that dial.
    ///
    /// Without this the manager answers a probe with a stale error. On a
    /// failure it swaps in a new shared connection future and starts it in
    /// the background without waiting; when that background attempt fails
    /// too, the future stays cached as an error, and the next command
    /// resolves it immediately, gets the old error, and only then starts
    /// another background attempt. So each probe reports the result of the
    /// attempt before it: a Redis that came back during one interval is not
    /// noticed until the interval after, and the limits stay per-replica for
    /// an extra round for no reason.
    ///
    /// Only the generation that failed is cleared. Commands in flight when a
    /// server drops fail one after another, and a probe between two of them
    /// can already have installed a healthy replacement; clearing
    /// unconditionally would throw that away and cost another dial.
    pub(super) async fn drop_connection(&self, generation: u64) {
        let mut state = self.conn.write().await;
        if state.generation == generation {
            state.conn = None;
        }
    }

    /// How many real connection attempts this store has made.
    #[cfg(test)]
    async fn dials(&self) -> u64 {
        self.conn.read().await.dials
    }

    /// `ARGV` is `[now, limit1, consume1, limit2, consume2, ...]`, positional
    /// against `KEYS`, exactly as the gateway builds it.
    fn args(&self, pairs: impl Iterator<Item = (i64, f64)>) -> Vec<String> {
        let mut args = vec![fmt_num((self.now)())];
        for (limit, amount) in pairs {
            args.push(limit.to_string());
            args.push(fmt_num(amount));
        }
        args
    }
}

/// A client whose connection address is `addr` (a vetted IP from the egress
/// resolution), preserving the credentials and database selection of `client`.
fn pin_client(
    client: &redis::Client,
    addr: SocketAddr,
) -> Result<redis::Client, redis::RedisError> {
    let info = client
        .get_connection_info()
        .clone()
        .set_addr(redis::ConnectionAddr::Tcp(
            addr.ip().to_string(),
            addr.port(),
        ));
    redis::Client::open(info)
}

/// A float as sent to Redis: an integral
/// value keeps its `.0`, everything else is the shortest round-trip form.
fn fmt_num(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

impl AsyncBucketStore for RedisBucketStore {
    fn admit<'a>(&'a self, checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>> {
        Box::pin(async move {
            if checks.is_empty() {
                return None;
            }
            let mut invocation = self.admit.prepare_invoke();
            for check in checks {
                invocation.key(format!("{KEY_PREFIX}{}", check.scope_id));
            }
            for arg in self.args(checks.iter().map(|c| (c.limit, c.consume))) {
                invocation.arg(arg);
            }
            // No connection means the same thing to the caller as a refused
            // command: the wrapper latches and falls back to the per-pod
            // buckets, and its next probe is the next reconnect attempt.
            let Ok((mut conn, generation)) = self.connect().await else {
                return Some(Denial {
                    tag: STORE_ERROR_TAG.to_owned(),
                    retry_after: 0.0,
                    limit: 0,
                });
            };
            // The script answers `nil` on admission, or `{index, retry}` with
            // a 1-based index and the retry as a *string* (Redis truncates
            // Lua numbers to integers, which would round a sub-second hint to
            // zero).
            match invocation
                .invoke_async::<Option<(usize, String)>>(&mut conn)
                .await
            {
                Ok(None) => None,
                Ok(Some((index, retry))) => {
                    checks.get(index.saturating_sub(1)).map(|check| Denial {
                        tag: check.tag.clone(),
                        retry_after: retry.parse().unwrap_or(60.0),
                        limit: check.limit,
                    })
                }
                // Not a denial: the caller's resilient wrapper turns this into
                // a fallback to the per-pod buckets.
                Err(_) => {
                    self.drop_connection(generation).await;
                    Some(Denial {
                        tag: STORE_ERROR_TAG.to_owned(),
                        retry_after: 0.0,
                        limit: 0,
                    })
                }
            }
        })
    }

    fn spend<'a>(&'a self, debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if debits.is_empty() {
                return Ok(());
            }
            let mut invocation = self.spend.prepare_invoke();
            for debit in debits {
                invocation.key(format!("{KEY_PREFIX}{}", debit.scope_id));
            }
            for arg in self.args(debits.iter().map(|d| (d.limit, d.amount))) {
                invocation.arg(arg);
            }
            let (mut conn, generation) = self.connect().await.map_err(|_| StoreError)?;
            // Reported, not dropped: the resilient wrapper turns a failure
            // into the same debits on the per-pod buckets. The response is
            // long delivered either way — settlement runs detached.
            match invocation.invoke_async::<()>(&mut conn).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    self.drop_connection(generation).await;
                    Err(StoreError)
                }
            }
        })
    }

    fn peek<'a>(
        &'a self,
        buckets: &'a [(String, i64)],
    ) -> BoxFuture<'a, Result<Vec<f64>, StoreError>> {
        Box::pin(async move {
            if buckets.is_empty() {
                return Ok(Vec::new());
            }
            let mut invocation = self.peek.prepare_invoke();
            for (scope_id, _) in buckets {
                invocation.key(format!("{KEY_PREFIX}{scope_id}"));
            }
            invocation.arg(fmt_num((self.now)()));
            for (_, limit) in buckets {
                invocation.arg(limit.to_string());
            }
            let (mut conn, generation) = self.connect().await.map_err(|_| StoreError)?;
            match invocation.invoke_async::<Vec<String>>(&mut conn).await {
                Ok(levels) => Ok(levels
                    .into_iter()
                    .map(|level| level.parse::<f64>().unwrap_or(0.0))
                    .collect()),
                Err(_) => {
                    self.drop_connection(generation).await;
                    Err(StoreError)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lua_is_the_gateways_bytes() {
        // The SHA1 of the exact script text is its identity under EVALSHA, so
        // a stray edit here would silently fork the shared bucket. These are
        // the digests of the admit / spend scripts.
        use sha1::{Digest, Sha1};
        let sha = |text: &str| hex::encode(Sha1::digest(text.as_bytes()));
        assert_eq!(sha(ADMIT_LUA), "48704905d80c796f11edd930e39586fa70b68917");
        assert_eq!(sha(SPEND_LUA), "4a406e75a116cbd51be2acfd284b49c7a93422e0");
        assert_eq!(sha(PEEK_LUA), "aaa23d9805304dd4196642634f3e260226d9af83");
        // The leading newline is part of those digests.
        assert!(ADMIT_LUA.starts_with('\n'));
        assert!(SPEND_LUA.starts_with('\n'));
        assert!(PEEK_LUA.starts_with('\n'));
    }

    #[test]
    fn numbers_render_like_redis_pys_repr() {
        assert_eq!(fmt_num(1.0), "1.0");
        assert_eq!(fmt_num(0.0), "0.0");
        assert_eq!(fmt_num(150.5), "150.5");
    }

    // ---- with no Redis at all -------------------------------------------

    /// A port nothing is listening on, so a connection attempt is refused
    /// rather than hanging: bind an ephemeral port, then let it go.
    fn closed_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port()
    }

    #[test]
    fn unix_socket_redis_urls_are_refused() {
        for url in [
            "redis+unix:///tmp/redis.sock",
            "unix:///tmp/redis.sock?db=0",
            "valkey+unix:///tmp/redis.sock",
        ] {
            let err = RedisBucketStore::open(url, Duration::from_secs(1))
                .err()
                .expect("unix socket refused");
            assert!(err.contains("unix"), "{url}: {err}");
        }
    }

    #[test]
    fn a_metadata_redis_url_is_refused() {
        for url in [
            "redis://169.254.169.254:6379/0",
            "redis://[fd00:ec2::254]:6379/0",
        ] {
            let err = RedisBucketStore::open(url, Duration::from_secs(1))
                .err()
                .expect("refused");
            assert!(err.contains("egress"), "{url}: {err}");
        }
        assert!(RedisBucketStore::open("redis://10.0.0.5:6379/0", Duration::from_secs(1)).is_ok());
    }

    #[tokio::test]
    async fn an_unreachable_redis_still_enforces_limits_per_pod() {
        use super::super::store::{Check, ResilientBucketStore};

        // Opening the store cannot fail on an unreachable server: the URL is
        // all it needs, the connection comes on first use. Before this, boot
        // gave up here and built a bare per-pod store with no wrapper around
        // it, which could never reconnect.
        let url = format!("redis://127.0.0.1:{}/0", closed_port());
        let primary = RedisBucketStore::open(&url, Duration::from_secs(1)).expect("opens");

        // Down looks the same on both halves of the trait: a denial carrying
        // the reserved tag, and an error.
        let scope_id = scope("unreachable");
        let check = Check::hard(scope_id.clone(), 1, "key:rpm");
        let denial = primary
            .admit(std::slice::from_ref(&check))
            .await
            .expect("store error");
        assert_eq!(denial.tag, STORE_ERROR_TAG);
        assert!(primary
            .spend(&[Debit {
                scope_id: scope_id.clone(),
                limit: 1,
                amount: 1.0,
            }])
            .await
            .is_err());

        // Wrapped the way boot wraps it, one request per minute is still one
        // request per minute — enforced per pod, and denied under its own tag
        // rather than the store's.
        let store = ResilientBucketStore::new(
            Box::new(primary),
            Box::new(MemoryBucketStore::with_clock(Box::new(|| 1_000_000.0))),
        );
        assert!(store.admit(std::slice::from_ref(&check)).await.is_none());
        let denial = store.admit(&[check]).await.expect("second is denied");
        assert_eq!(denial.tag, "key:rpm");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_meeting_a_dead_server_dials_it_once() {
        // The lock serializes these, and without the shared failure each
        // waiter would wake to an empty slot and repeat the dial: sixteen
        // requests would wait sixteen connection timeouts end to end before
        // any of them fell back to the per-pod buckets.
        let url = format!("redis://127.0.0.1:{}/0", closed_port());
        let store = Arc::new(RedisBucketStore::open(&url, Duration::from_secs(1)).expect("opens"));
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                store.dial().await.is_err()
            }));
        }
        for task in tasks {
            assert!(task.await.expect("task"), "every caller sees the failure");
        }
        // One real attempt for the whole burst, and none for the callers that
        // follow it: the three limiters consult this store one after another,
        // so a request walks through here three times before any wrapper has
        // latched, and a per-caller dial would cost three timeouts for that
        // one request.
        for _ in 0..3 {
            assert!(store.dial().await.is_err());
        }
        assert_eq!(store.dials().await, 1, "one dial answered all nineteen");
    }

    // ---- against a real Redis ------------------------------------------
    //
    // `REDIS_URL` names the server (locally
    // `redis-server --port 6390` and `REDIS_URL=redis://127.0.0.1:6390/0`).
    // Ignored by default so a plain `cargo test` needs no Redis:
    // `cargo test -p einfachllm-core redis_store -- --ignored`.

    use super::super::store::{AsyncBucketStore, Debit, MemoryBucketStore};
    use std::sync::Arc;
    use std::time::Duration;

    async fn store() -> RedisBucketStore {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL names the Redis to test against");
        let store = RedisBucketStore::open(&url, Duration::from_secs(2)).expect("REDIS_URL parses");
        store.dial().await.expect("connect to REDIS_URL");
        store
    }

    /// A scope no other test or run has touched.
    fn scope(label: &str) -> String {
        format!("test:{label}:{}", uuid::Uuid::new_v4().simple())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs REDIS_URL"]
    async fn concurrent_admits_never_double_admit() {
        // One request per minute, thirty-two arriving at once: the Lua
        // script verifies and consumes in one invocation, so exactly one
        // passes. This is the shape the in-memory store must match (its
        // verify and consume passes take the lock separately).
        let store = Arc::new(store().await);
        let scope_id = scope("rpm1");
        let tasks: Vec<_> = (0..32)
            .map(|_| {
                let store = Arc::clone(&store);
                let scope_id = scope_id.clone();
                tokio::spawn(
                    async move { store.admit(&[Check::hard(scope_id, 1, "key:rpm")]).await },
                )
            })
            .collect();
        let mut admitted = 0;
        for task in tasks {
            match task.await.expect("task") {
                None => admitted += 1,
                Some(denial) => {
                    assert_eq!(denial.tag, "key:rpm");
                    assert!(denial.retry_after > 0.0, "{denial:?}");
                }
            }
        }
        assert_eq!(admitted, 1);
    }

    #[tokio::test]
    #[ignore = "needs REDIS_URL"]
    async fn a_denied_batch_consumes_nothing() {
        // The team check fails, so the key allowance in front of it stays
        // untouched: five more key-only admits pass, the sixth is refused.
        let store = store().await;
        let key = scope("key");
        let team = scope("team");
        let denial = store
            .admit(&[
                Check::hard(&key, 5, "key:rpm"),
                Check::hard(&team, 0, "team:rpm"),
            ])
            .await
            .expect("the zero team limit refuses");
        assert_eq!(denial.tag, "team:rpm");
        assert_eq!(denial.retry_after, 60.0);
        for _ in 0..5 {
            assert_eq!(store.admit(&[Check::hard(&key, 5, "key:rpm")]).await, None);
        }
        let sixth = store
            .admit(&[Check::hard(&key, 5, "key:rpm")])
            .await
            .expect("the sixth is over the key allowance");
        assert_eq!(sixth.tag, "key:rpm");
    }

    #[tokio::test]
    #[ignore = "needs REDIS_URL"]
    async fn a_soft_debit_matches_the_memory_store() {
        // A soft dimension is verified, served, then settled: a settle past
        // the allowance leaves the bucket in debt (clamped at one capacity)
        // and the next verify is refused. The shared store must answer the
        // per-pod store's verdicts, or a pod would behave differently under
        // Redis than without it.
        let redis = store().await;
        let memory = MemoryBucketStore::new();
        let scope_id = scope("tpm");
        let check = [Check::soft(&scope_id, 10, "key:tpm")];
        let debit = [Debit {
            scope_id: scope_id.clone(),
            limit: 10,
            amount: 25.0,
        }];
        for store in [&redis as &dyn AsyncBucketStore, &memory] {
            assert_eq!(store.admit(&check).await, None);
            store.spend(&debit).await.expect("settled");
        }
        let shared = redis.admit(&check).await.expect("in debt");
        let local = memory.admit(&check).await.expect("in debt");
        assert_eq!(shared.tag, local.tag);
        // -10 clamped, refilling at 10/60 per second: 66 s to reach 1.
        assert!(
            (shared.retry_after - local.retry_after).abs() < 1.0,
            "{shared:?} vs {local:?}"
        );
        assert!((65.0..=66.0).contains(&shared.retry_after), "{shared:?}");
    }
}
