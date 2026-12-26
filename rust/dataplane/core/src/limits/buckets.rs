//! Continuous-refill token buckets, the mechanic under every per-minute limit
//!.
//!
//! Each scope×dimension (a key's RPM, a model's ceiling, a named policy's
//! bucket) gets a bucket whose capacity is the configured per-minute limit,
//! refilled at `limit / 60` per second. Steady-state throughput equals a fixed
//! 60 s window's, but a burst cannot double up across a window boundary, and a
//! rejection knows exactly how long until a retry succeeds.
//!
//! Soft dimensions (TPM, the model `successful` ceiling) consume *after* the
//! response, so a bucket can go negative — debt that must refill before the
//! next request passes. The debt is clamped at one full capacity, so a huge
//! overshoot blocks for at most ~one extra minute rather than locking the
//! scope out, mirroring the gateway.

use std::collections::HashMap;
use std::sync::Mutex;

/// One scope×dimension allowance. `limit` is both the capacity and the
/// per-minute refill amount; a negative `level` is soft-overshoot debt.
#[derive(Clone, Copy)]
struct Bucket {
    limit: i64,
    level: f64,
    updated: f64,
}

/// Seconds between prune sweeps (`BucketStore._PRUNE_INTERVAL`).
const PRUNE_INTERVAL: f64 = 60.0;

/// The wall clock, seconds since the epoch as a float. Wall clock and not a
/// monotonic instant on purpose — the Redis store passes this same value into
/// its Lua scripts as the pod clock, so every pod must read the same kind of
/// number.
pub fn wall_clock() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Per-scope token buckets keyed by an opaque scope id.
///
/// Buckets are created full on first use (a fresh scope may burst its whole
/// per-minute allowance at once). A changed `limit` for a known scope (a
/// config reload, a key PATCH) resets its bucket to full under the new limit,
/// rather than mixing allowances from two different limits.
pub struct BucketStore {
    state: Mutex<State>,
    now: Clock,
}

/// The store's time source. Boxed rather than a `fn` pointer so each test can
/// drive its own clock — the tests run in parallel, and a process-global one
/// would make them race.
pub type Clock = Box<dyn Fn() -> f64 + Send + Sync>;

struct State {
    buckets: HashMap<String, Bucket>,
    last_prune: f64,
}

impl BucketStore {
    pub fn new() -> Self {
        Self::with_clock(Box::new(wall_clock))
    }

    /// A store on an injected clock, for tests (the gateway's `time_fn`).
    pub fn with_clock(now: Clock) -> Self {
        Self {
            state: Mutex::new(State {
                buckets: HashMap::new(),
                last_prune: now(),
            }),
            now,
        }
    }

    /// The scope's refilled allowance right now, without consuming.
    pub fn level(&self, scope_id: &str, limit: i64) -> f64 {
        let mut state = self.state.lock().expect("bucket lock");
        Self::refill(&mut state, (self.now)(), scope_id, limit).level
    }

    /// Subtract `amount` from the scope's allowance. Debt is clamped at one
    /// full capacity.
    pub fn consume(&self, scope_id: &str, limit: i64, amount: f64) {
        let mut state = self.state.lock().expect("bucket lock");
        let now = (self.now)();
        let bucket = Self::refill(&mut state, now, scope_id, limit);
        bucket.level = (bucket.level - amount).max(-(limit as f64));
    }

    /// Seconds until the scope's allowance refills to `needed`.
    pub fn retry_after(&self, scope_id: &str, limit: i64, needed: f64) -> f64 {
        if limit <= 0 {
            // A zero limit never refills; hint a minute, like the gateway.
            return 60.0;
        }
        Self::wait_for(limit, self.level(scope_id, limit), needed)
    }

    /// The same arithmetic against a level the caller already holds, so a
    /// batch can answer under the lock it is already holding.
    fn wait_for(limit: i64, level: f64, needed: f64) -> f64 {
        if limit <= 0 {
            return 60.0;
        }
        ((needed - level) * 60.0 / limit as f64).max(0.0)
    }

    /// Verify every check and, only if all of them pass, consume them — all
    /// under one lock.
    ///
    /// The two passes are the gateway's: a later denial must leave no earlier
    /// bucket drained. Holding the lock across both is what makes the batch
    /// atomic, so two callers racing for the last token cannot both see it
    /// (the Redis store gets this from its Lua script; this is the per-pod
    /// equivalent). The first failing check in list order is the denial, which
    /// makes the caller's ordering the denial precedence.
    pub fn admit_batch(&self, checks: &[super::store::Check]) -> Option<super::store::Denial> {
        let mut state = self.state.lock().expect("bucket lock");
        let now = (self.now)();
        for check in checks {
            let level = Self::refill(&mut state, now, &check.scope_id, check.limit).level;
            if level < 1.0 {
                return Some(super::store::Denial {
                    tag: check.tag.clone(),
                    retry_after: Self::wait_for(check.limit, level, 1.0),
                    limit: check.limit,
                });
            }
        }
        for check in checks {
            if check.consume != 0.0 {
                let bucket = Self::refill(&mut state, now, &check.scope_id, check.limit);
                bucket.level = (bucket.level - check.consume).max(-(check.limit as f64));
            }
        }
        None
    }

    /// Refill (and create, or reset on a changed limit) one bucket, returning
    /// a handle to it. Runs the prune sweep first, like the gateway's
    /// `_refill`, so the sweep is driven by access rather than a timer task.
    fn refill<'a>(state: &'a mut State, now: f64, scope_id: &str, limit: i64) -> &'a mut Bucket {
        Self::prune(state, now);
        let stale = match state.buckets.get(scope_id) {
            Some(b) => b.limit != limit,
            None => true,
        };
        if stale {
            state.buckets.insert(
                scope_id.to_owned(),
                Bucket {
                    limit,
                    level: limit as f64,
                    updated: now,
                },
            );
            return state.buckets.get_mut(scope_id).expect("just inserted");
        }
        let bucket = state.buckets.get_mut(scope_id).expect("checked above");
        // A wall-clock step back (NTP) must neither drain nor overfill.
        let elapsed = (now - bucket.updated).max(0.0);
        bucket.level = (bucket.level + elapsed * limit as f64 / 60.0).min(limit as f64);
        bucket.updated = now;
        bucket
    }

    /// Drop buckets that have refilled to full: an idle scope carries no state
    /// worth keeping (a full bucket is indistinguishable from no bucket), so
    /// memory stays bounded by the scopes active in the last sweep interval.
    fn prune(state: &mut State, now: f64) {
        if now - state.last_prune < PRUNE_INTERVAL {
            return;
        }
        state.last_prune = now;
        state.buckets.retain(|_, b| {
            b.level + (now - b.updated).max(0.0) * b.limit as f64 / 60.0 < b.limit as f64
        });
    }
}

impl Default for BucketStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    /// A settable clock per test.
    #[derive(Clone, Default)]
    struct TestClock(Arc<AtomicU64>);

    impl TestClock {
        fn set(&self, t: f64) {
            self.0.store(t.to_bits(), Ordering::SeqCst);
        }

        fn clock(&self) -> Clock {
            let bits = Arc::clone(&self.0);
            Box::new(move || f64::from_bits(bits.load(Ordering::SeqCst)))
        }
    }

    fn store() -> (BucketStore, TestClock) {
        let clock = TestClock::default();
        (BucketStore::with_clock(clock.clock()), clock)
    }

    #[test]
    fn fresh_bucket_allows_a_full_burst() {
        let (s, _clock) = store();
        assert_eq!(s.level("s", 60), 60.0);
        s.consume("s", 60, 60.0);
        assert_eq!(s.level("s", 60), 0.0);
    }

    #[test]
    fn no_double_burst_across_a_minute_boundary() {
        // The fixed-window flaw this store replaces: 60 at t=59 plus 60 at
        // t=61 would be 120 in two seconds. Continuous refill gives back
        // ~2 requests' allowance instead.
        let (s, clock) = store();
        clock.set(59.0);
        s.consume("s", 60, 60.0);
        clock.set(61.0);
        assert!((s.level("s", 60) - 2.0).abs() < 1e-9);
    }

    #[test]
    fn refill_caps_at_capacity() {
        let (s, clock) = store();
        s.consume("s", 10, 5.0);
        clock.set(3600.0);
        assert_eq!(s.level("s", 10), 10.0);
    }

    #[test]
    fn debt_is_clamped_at_one_capacity() {
        let (s, _clock) = store();
        s.consume("s", 100, 1_000_000.0);
        assert_eq!(s.level("s", 100), -100.0);
    }

    #[test]
    fn retry_after_is_refill_time() {
        let (s, _clock) = store();
        s.consume("s", 60, 60.0);
        assert!((s.retry_after("s", 60, 1.0) - 1.0).abs() < 1e-9);
        assert!((s.retry_after("s", 60, 30.0) - 30.0).abs() < 1e-9);
    }

    #[test]
    fn retry_after_zero_limit_hints_a_minute() {
        let (s, _clock) = store();
        assert_eq!(s.retry_after("s", 0, 1.0), 60.0);
    }

    #[test]
    fn changed_limit_resets_the_bucket() {
        // A config reload or key PATCH changes the limit: start fresh under
        // the new capacity rather than mixing two allowances.
        let (s, _clock) = store();
        s.consume("s", 10, 10.0);
        assert_eq!(s.level("s", 10), 0.0);
        assert_eq!(s.level("s", 20), 20.0);
    }

    #[test]
    fn clock_step_back_does_not_drain_or_overfill() {
        let clock = TestClock::default();
        clock.set(100.0);
        let s = BucketStore::with_clock(clock.clock());
        s.consume("s", 60, 30.0);
        clock.set(40.0); // NTP step back
        assert_eq!(s.level("s", 60), 30.0);
    }

    #[test]
    fn prune_drops_idle_full_buckets() {
        let (s, clock) = store();
        s.consume("idle", 60, 1.0);
        s.consume("busy", 60, 60.0);
        clock.set(61.0);
        s.level("busy", 60); // any access past the sweep interval prunes
        let state = s.state.lock().expect("lock");
        assert!(!state.buckets.contains_key("idle"));
        assert!(state.buckets.contains_key("busy"));
    }
}
