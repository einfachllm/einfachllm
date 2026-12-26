//! The store contract every limiter meters through.
//!
//! One batch of `Check`s is admitted atomically: every check must have at
//! least one token, and nothing is consumed unless all of them pass — so a
//! team-level rejection never drains the key's RPM allowance, and two
//! requests racing for one allowance cannot both be admitted. The first
//! failing check *in list order* is the denial, which makes the caller's
//! ordering the denial precedence.
//!
//! Soft dimensions are verified here against the debt earlier requests left
//! and settled afterwards through `spend`, which may drive a bucket negative.
//! Two flavours: the model `successful` ceiling is check-only
//! (`Check::soft`, `consume == 0.0`), while TPM reserves the request's token
//! estimate up front (`Check::reserving`) and settles only the difference.
//! Without that reservation a burst of concurrent requests all read the same
//! allowance and the overshoot is the whole burst rather than one request.
//! A settlement that cannot reach the shared store is not dropped: `spend`
//! reports the failure so the resilient wrapper can latch and put the same
//! debits on the per-pod buckets instead.

use std::future::Future;
use std::pin::Pin;

use super::buckets::BucketStore;

/// One bucket to verify, and how much to take from it when the whole batch
/// passes. `tag` is what the caller decodes the denial back into
/// (`"{scope}:{kind}"`, or a bare kind for the model ceilings).
#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    pub scope_id: String,
    pub limit: i64,
    pub tag: String,
    pub consume: f64,
}

impl Check {
    /// A hard check: verified now, consumed now.
    pub fn hard(scope_id: impl Into<String>, limit: i64, tag: impl Into<String>) -> Self {
        Self {
            scope_id: scope_id.into(),
            limit,
            tag: tag.into(),
            consume: 1.0,
        }
    }

    /// A soft check: verified now, settled later through `spend`.
    pub fn soft(scope_id: impl Into<String>, limit: i64, tag: impl Into<String>) -> Self {
        Self {
            scope_id: scope_id.into(),
            limit,
            tag: tag.into(),
            consume: 0.0,
        }
    }

    /// A soft check that reserves an estimate: verified like `soft` — one
    /// token is enough, so a single request whose estimate dwarfs the limit
    /// still passes an idle bucket — but it takes the estimate out of the
    /// bucket now. The settlement then applies only what the request cost
    /// beyond the reserve, `(actual - reserve).max(0)` — a generous estimate
    /// is never refunded, because the debt clamp can have truncated the
    /// consume (see `precheck` in the binary's `proxy.rs`). That is what
    /// bounds a concurrent burst: the second of two simultaneous requests
    /// reads a bucket the first has already drawn on.
    pub fn reserving(
        scope_id: impl Into<String>,
        limit: i64,
        tag: impl Into<String>,
        reserve: i64,
    ) -> Self {
        Self {
            scope_id: scope_id.into(),
            limit,
            tag: tag.into(),
            consume: reserve.max(0) as f64,
        }
    }
}

/// The refused check's tag plus how long until a retry can succeed, and the
/// ceiling of the bucket that refused it.
#[derive(Clone, Debug, PartialEq)]
pub struct Denial {
    pub tag: String,
    pub retry_after: f64,
    pub limit: i64,
}

/// A post-response soft debit.
#[derive(Clone, Debug, PartialEq)]
pub struct Debit {
    pub scope_id: String,
    pub limit: i64,
    pub amount: f64,
}

/// Boxed future alias: the trait is object-safe so the limiters can hold
/// either the per-pod store or the Redis-backed one.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A store could not answer. Carries no detail: the only decision it drives
/// is the fallback, and the wrapper logs the outage once when it latches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreError;

pub trait AsyncBucketStore: Send + Sync {
    /// Admit a batch atomically. `None` = admitted.
    fn admit<'a>(&'a self, checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>>;
    /// Settle soft dimensions after the response. `Err` means the debits did
    /// not land, so the caller (in practice `ResilientBucketStore`) can put
    /// them somewhere that holds.
    fn spend<'a>(&'a self, debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Refilled levels of the given `(scope_id, limit)` buckets, without
    /// consuming or writing. Used only for response headers; a store that
    /// cannot answer returns `Err` and the caller omits the headers.
    fn peek<'a>(
        &'a self,
        _buckets: &'a [(String, i64)],
    ) -> BoxFuture<'a, Result<Vec<f64>, StoreError>> {
        Box::pin(async { Err(StoreError) })
    }
}

/// Per-pod buckets: the default, and the fail-open fallback under Redis.
pub struct MemoryBucketStore {
    store: BucketStore,
}

impl MemoryBucketStore {
    pub fn new() -> Self {
        Self {
            store: BucketStore::new(),
        }
    }

    pub fn with_clock(now: super::buckets::Clock) -> Self {
        Self {
            store: BucketStore::with_clock(now),
        }
    }

    /// One bucket's current allowance, for assertions about what a batch did
    /// and did not consume.
    pub fn level(&self, scope_id: &str, limit: i64) -> f64 {
        self.store.level(scope_id, limit)
    }
}

impl Default for MemoryBucketStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncBucketStore for MemoryBucketStore {
    fn admit<'a>(&'a self, checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>> {
        // Verify and consume under one lock: two requests racing for the
        // last token must not both be admitted.
        Box::pin(async move { self.store.admit_batch(checks) })
    }

    fn spend<'a>(&'a self, debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            for debit in debits {
                self.store
                    .consume(&debit.scope_id, debit.limit, debit.amount);
            }
            // Per-pod buckets are in this process; there is nothing to fail.
            Ok(())
        })
    }

    fn peek<'a>(
        &'a self,
        buckets: &'a [(String, i64)],
    ) -> BoxFuture<'a, Result<Vec<f64>, StoreError>> {
        Box::pin(async move {
            Ok(buckets
                .iter()
                .map(|(scope_id, limit)| self.store.level(scope_id, *limit))
                .collect())
        })
    }
}

/// Seconds a failing shared store is skipped before the next request probes
/// it again (`ResilientBucketStore._RETRY_SECONDS`).
const RETRY_SECONDS: f64 = 5.0;

/// Fail-open wrapper: while the shared store errors, limits are enforced
/// per-pod rather than not at all, and the outage never becomes an outage of
/// the gateway. The down-latch runs on a *monotonic* clock (the gateway's
/// `time.monotonic`), unlike the buckets themselves.
pub struct ResilientBucketStore {
    primary: Box<dyn AsyncBucketStore>,
    fallback: Box<dyn AsyncBucketStore>,
    state: std::sync::Mutex<ResilientState>,
    now: fn() -> f64,
}

struct ResilientState {
    down_until: f64,
    down: bool,
}

/// `time.monotonic()`: seconds from an arbitrary origin, never stepped.
fn monotonic() -> f64 {
    use std::sync::OnceLock;
    static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
    ORIGIN
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs_f64()
}

impl ResilientBucketStore {
    pub fn new(primary: Box<dyn AsyncBucketStore>, fallback: Box<dyn AsyncBucketStore>) -> Self {
        Self::with_clock(primary, fallback, monotonic)
    }

    pub fn with_clock(
        primary: Box<dyn AsyncBucketStore>,
        fallback: Box<dyn AsyncBucketStore>,
        now: fn() -> f64,
    ) -> Self {
        Self {
            primary,
            fallback,
            state: std::sync::Mutex::new(ResilientState {
                down_until: 0.0,
                down: false,
            }),
            now,
        }
    }

    /// Whether the latch is still holding the primary out.
    fn latched(&self) -> bool {
        (self.now)() < self.state.lock().expect("resilient lock").down_until
    }

    fn mark_down(&self, phase: &str) {
        let mut state = self.state.lock().expect("resilient lock");
        state.down_until = (self.now)() + RETRY_SECONDS;
        if !state.down {
            state.down = true;
            eprintln!(
                "warning: shared rate-limit store unreachable during {phase}; enforcing per-pod \
                 limits until it recovers (limits are temporarily per-replica)"
            );
        }
    }

    fn mark_up(&self) {
        let mut state = self.state.lock().expect("resilient lock");
        if state.down {
            state.down = false;
            eprintln!("shared rate-limit store recovered; cross-pod limits restored");
        }
    }
}

impl AsyncBucketStore for ResilientBucketStore {
    fn admit<'a>(&'a self, checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>> {
        Box::pin(async move {
            if self.latched() {
                return self.fallback.admit(checks).await;
            }
            // The primary reports its own failure as a `Denial` with the
            // reserved tag below; a real denial passes straight through.
            match self.primary.admit(checks).await {
                Some(denial) if denial.tag == STORE_ERROR_TAG => {
                    self.mark_down("admit");
                    self.fallback.admit(checks).await
                }
                result => {
                    self.mark_up();
                    result
                }
            }
        })
    }

    fn spend<'a>(&'a self, debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if self.latched() {
                return self.fallback.spend(debits).await;
            }
            match self.primary.spend(debits).await {
                Ok(()) => {
                    self.mark_up();
                    Ok(())
                }
                // A settlement is the second half of an admission that has
                // already happened: dropping it would forgive the debt (TPM
                // overshoot, the model `successful` ceiling) for as long as
                // the outage lasts. Latch, and put the same batch on the
                // per-pod buckets exactly once instead.
                //
                // The replay is at-least-once, not exactly-once: a reply lost
                // after the script ran counts that one request's debt twice,
                // once in Redis and once in this pod's fallback. Deliberate.
                // Exactly-once would need a settlement id inside the Lua, and
                // the script's bytes are its identity under EVALSHA — the
                // gateway's pods run the same SHA against the same keys, so
                // it cannot be edited from here. Between the two errors, the
                // limiter takes the conservative one: a duplicated debit
                // throttles a little early and refills within the minute, a
                // dropped one lets the ceiling be exceeded for the whole
                // outage.
                Err(_) => {
                    self.mark_down("spend");
                    self.fallback.spend(debits).await
                }
            }
        })
    }

    fn peek<'a>(
        &'a self,
        buckets: &'a [(String, i64)],
    ) -> BoxFuture<'a, Result<Vec<f64>, StoreError>> {
        Box::pin(async move {
            if self.latched() {
                return self.fallback.peek(buckets).await;
            }
            match self.primary.peek(buckets).await {
                Ok(levels) => {
                    self.mark_up();
                    Ok(levels)
                }
                Err(_) => {
                    self.mark_down("peek");
                    self.fallback.peek(buckets).await
                }
            }
        })
    }
}

/// How a shared store signals "I could not answer" through the infallible
/// trait: a denial carrying this reserved tag, which only the resilient
/// wrapper ever sees (it converts it into a fallback call, never a 429).
pub const STORE_ERROR_TAG: &str = "\u{0}store-unavailable";

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A shared store that either serves everything or is down, counting the
    /// calls it receives.
    struct Primary {
        down: AtomicBool,
        admits: AtomicUsize,
        spends: AtomicUsize,
    }

    impl Primary {
        fn up() -> Arc<Self> {
            Arc::new(Self {
                down: AtomicBool::new(false),
                admits: AtomicUsize::new(0),
                spends: AtomicUsize::new(0),
            })
        }
    }

    impl AsyncBucketStore for Primary {
        fn admit<'a>(&'a self, _checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>> {
            Box::pin(async move {
                self.admits.fetch_add(1, Ordering::SeqCst);
                if self.down.load(Ordering::SeqCst) {
                    Some(Denial {
                        tag: STORE_ERROR_TAG.to_owned(),
                        retry_after: 0.0,
                        limit: 0,
                    })
                } else {
                    None
                }
            })
        }

        fn spend<'a>(&'a self, _debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>> {
            Box::pin(async move {
                self.spends.fetch_add(1, Ordering::SeqCst);
                if self.down.load(Ordering::SeqCst) {
                    Err(StoreError)
                } else {
                    Ok(())
                }
            })
        }
    }

    /// Admit the same batch from `tasks` tasks at once and count the
    /// admissions. The tasks wait on a barrier so they reach the store
    /// together, which is what makes a non-atomic verify-then-consume show
    /// up. Shared with the Redis store's own race test.
    async fn admitted_racing(
        store: Arc<dyn AsyncBucketStore>,
        checks: Vec<Check>,
        tasks: usize,
    ) -> usize {
        let gate = Arc::new(tokio::sync::Barrier::new(tasks));
        let admitted = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(tasks);
        for _ in 0..tasks {
            let store = Arc::clone(&store);
            let checks = checks.clone();
            let gate = Arc::clone(&gate);
            let admitted = Arc::clone(&admitted);
            handles.push(tokio::spawn(async move {
                gate.wait().await;
                if store.admit(&checks).await.is_none() {
                    admitted.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for handle in handles {
            handle.await.expect("task");
        }
        admitted.load(Ordering::SeqCst)
    }

    /// A store whose clock stands still, so a race is decided by the
    /// admissions alone and no bucket refills underneath the assertions.
    fn frozen_store() -> MemoryBucketStore {
        MemoryBucketStore::with_clock(Box::new(|| 1_000_000.0))
    }

    /// Rounds the race runs. The window a verify-then-consume pair leaves
    /// open is nanoseconds wide, so one round catches it only now and then:
    /// measured against the two-pass implementation this replaces, 8 tasks
    /// over-admitted in about one round in seventy. Five hundred rounds turn
    /// that into a near-certain failure while costing a fraction of a second.
    const RACE_ROUNDS: usize = 500;

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn one_allowance_admits_exactly_one_racing_request() {
        for round in 0..RACE_ROUNDS {
            let store: Arc<dyn AsyncBucketStore> = Arc::new(frozen_store());
            let checks = vec![Check::hard("key:race:rpm", 1, "key:rpm")];
            let admitted = admitted_racing(store, checks, 8).await;
            assert_eq!(admitted, 1, "round {round} admitted {admitted} of one");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_batch_denied_late_drains_no_earlier_bucket_under_a_race() {
        let store = Arc::new(frozen_store());
        let checks = vec![
            Check::hard("key:race:rpm", 32, "key:rpm"),
            Check::hard("team:race:rpm", 1, "team:rpm"),
        ];
        let admitted =
            admitted_racing(Arc::clone(&store) as Arc<dyn AsyncBucketStore>, checks, 32).await;
        // The team allows one, so exactly one batch may consume — and the 31
        // refused ones must not have taken the key's tokens on the way.
        assert_eq!(admitted, 1);
        assert_eq!(store.level("key:race:rpm", 32), 31.0);
    }

    #[tokio::test]
    async fn peek_reads_levels_without_consuming() {
        let store = MemoryBucketStore::with_clock(Box::new(|| 1_000_000.0));
        let check = [Check::hard("k:peek:rpm", 5, "key:rpm")];
        assert_eq!(store.admit(&check).await, None);
        let buckets = vec![("k:peek:rpm".to_owned(), 5)];
        let levels = store.peek(&buckets).await.expect("peek");
        assert_eq!(levels, vec![4.0]);
        // Peeking did not spend another token.
        assert_eq!(store.admit(&check).await, None);
    }

    #[tokio::test]
    async fn a_denied_batch_leaves_the_earlier_buckets_untouched() {
        let store = MemoryBucketStore::new();
        // The team's only token, spent on its own.
        let team = [Check::hard("team:t:rpm", 1, "team:rpm")];
        assert_eq!(store.admit(&team).await, None);

        let batch = [
            Check::hard("key:k:rpm", 5, "key:rpm"),
            Check::hard("team:t:rpm", 1, "team:rpm"),
        ];
        let denial = store.admit(&batch).await.expect("the team is out");
        // The first failing check in list order is the denial, and it says
        // when a retry can succeed.
        assert_eq!(denial.tag, "team:rpm");
        assert!(denial.retry_after > 0.0 && denial.retry_after <= 60.0);
        assert_eq!(store.level("key:k:rpm", 5), 5.0);
    }

    // The wrapper takes a `fn` clock, which cannot close over per-test state,
    // so each test that steps time gets its own static. Sharing one would be
    // a race: `cargo test` runs these two in parallel threads of one process,
    // and each would read the other's steps.
    static LATCH_CLOCK: AtomicU64 = AtomicU64::new(0);
    fn latch_clock() -> f64 {
        LATCH_CLOCK.load(Ordering::SeqCst) as f64
    }

    static SETTLE_CLOCK: AtomicU64 = AtomicU64::new(0);
    fn settle_clock() -> f64 {
        SETTLE_CLOCK.load(Ordering::SeqCst) as f64
    }

    #[tokio::test]
    async fn a_failing_primary_is_latched_out_and_probed_again() {
        let primary = Primary::up();
        primary.down.store(true, Ordering::SeqCst);
        let fallback = MemoryBucketStore::new();
        let store = ResilientBucketStore::with_clock(
            Box::new(Shared(Arc::clone(&primary))),
            Box::new(fallback),
            latch_clock,
        );
        let check = [Check::hard("k:1:rpm", 1, "key:rpm")];

        // Down: the fallback admits (its fresh bucket has one token) and the
        // primary is latched out for RETRY_SECONDS.
        LATCH_CLOCK.store(100, Ordering::SeqCst);
        assert_eq!(store.admit(&check).await, None);
        assert_eq!(primary.admits.load(Ordering::SeqCst), 1);
        assert!(store.latched());
        // Inside the latch the primary is not asked; the fallback's bucket
        // is now empty and refuses.
        LATCH_CLOCK.store(102, Ordering::SeqCst);
        let denial = store.admit(&check).await.expect("fallback refuses");
        assert_eq!(denial.tag, "key:rpm");
        assert_eq!(primary.admits.load(Ordering::SeqCst), 1);

        // Past the latch the primary is probed; still down, it latches again.
        LATCH_CLOCK.store(106, Ordering::SeqCst);
        store.admit(&check).await;
        assert_eq!(primary.admits.load(Ordering::SeqCst), 2);
        assert!(store.latched());

        // Recovered: the next probe admits through the primary and the
        // latch clears.
        primary.down.store(false, Ordering::SeqCst);
        LATCH_CLOCK.store(112, Ordering::SeqCst);
        assert_eq!(store.admit(&check).await, None);
        assert_eq!(primary.admits.load(Ordering::SeqCst), 3);
        assert!(!store.latched());
        assert_eq!(store.admit(&check).await, None);
        assert_eq!(primary.admits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_settlement_the_primary_refuses_lands_on_the_fallback() {
        let primary = Primary::up();
        let fallback = Arc::new(frozen_store());
        let store = ResilientBucketStore::with_clock(
            Box::new(Shared(Arc::clone(&primary))),
            Box::new(Shared(Arc::clone(&fallback))),
            settle_clock,
        );
        let check = [Check::soft("k:tpm", 100, "key:tpm")];
        let debits = [Debit {
            scope_id: "k:tpm".to_owned(),
            limit: 100,
            amount: 40.0,
        }];

        // Admitted through a healthy primary: the per-pod bucket is untouched,
        // because a soft check consumes nothing.
        SETTLE_CLOCK.store(200, Ordering::SeqCst);
        assert_eq!(store.admit(&check).await, None);
        assert_eq!(fallback.level("k:tpm", 100), 100.0);

        // The store goes down between admission and settlement — the window
        // that used to lose the debit silently.
        primary.down.store(true, Ordering::SeqCst);
        assert_eq!(store.spend(&debits).await, Ok(()));
        assert!(store.latched());
        assert_eq!(fallback.level("k:tpm", 100), 60.0);

        // Inside the latch the primary is not asked again and the debits go
        // straight to the per-pod buckets.
        SETTLE_CLOCK.store(202, Ordering::SeqCst);
        let spends = primary.spends.load(Ordering::SeqCst);
        assert_eq!(store.spend(&debits).await, Ok(()));
        assert_eq!(primary.spends.load(Ordering::SeqCst), spends);
        assert_eq!(fallback.level("k:tpm", 100), 20.0);

        // Past the latch a recovered primary takes the settlement again, the
        // fallback is left alone, and the latch clears.
        primary.down.store(false, Ordering::SeqCst);
        SETTLE_CLOCK.store(206, Ordering::SeqCst);
        assert_eq!(store.spend(&debits).await, Ok(()));
        assert_eq!(primary.spends.load(Ordering::SeqCst), spends + 1);
        assert_eq!(fallback.level("k:tpm", 100), 20.0);
        assert!(!store.latched());
    }

    /// `Box<dyn AsyncBucketStore>` from a shared handle, so the test keeps
    /// its own view of the store the wrapper owns.
    struct Shared<T>(Arc<T>);

    impl<T: AsyncBucketStore> AsyncBucketStore for Shared<T> {
        fn admit<'a>(&'a self, checks: &'a [Check]) -> BoxFuture<'a, Option<Denial>> {
            self.0.admit(checks)
        }

        fn spend<'a>(&'a self, debits: &'a [Debit]) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.spend(debits)
        }
    }
}
