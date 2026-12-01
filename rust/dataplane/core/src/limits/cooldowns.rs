//! Cross-pod replication of provider cooldowns.
//!
//! The provider guard is per-pod, so with N replicas a broken upstream costs
//! N failed requests per cooldown instead of one, and a provider that 429s
//! one pod keeps taking traffic from the others. This shares the finding
//! without putting Redis on the request path:
//!
//! - **Write-through, off the hot path.** Opening a cooldown fires a
//!   `SET key <expiry> PX <cooldown>` as a detached task. The request never
//!   awaits it, and a failed publish only costs the peers a little
//!   rediscovery.
//! - **Read by poll.** One `MGET` over every provider key per interval,
//!   merged into the local guard. The hot path stays a map lookup and the
//!   Redis cost is fixed per pod rather than proportional to traffic.
//!
//! The value is an absolute wall-clock expiry and the TTL matches the
//! cooldown, so a reader computes the *remaining* duration against its own
//! clock and an expired key is simply absent — modest skew between pods
//! shortens or lengthens a peer's cooldown slightly instead of breaking it.
//! Fail-open throughout: an unreachable Redis degrades to per-pod cooldowns.

use std::sync::Arc;

use redis::AsyncCommands;

/// The gateway's key prefix. Distinct from the rate-limit buckets'
/// (`einfachllm:rl:`) so the two never collide in one Redis.
pub const KEY_PREFIX: &str = "einfachllm:cd:";

#[derive(Clone)]
pub struct CooldownSync {
    conn: redis::aio::ConnectionManager,
}

impl CooldownSync {
    pub fn new(conn: redis::aio::ConnectionManager) -> Self {
        Self { conn }
    }

    /// Share a cooldown this pod just opened. Detached: never awaited on the
    /// request path.
    pub fn publish(self: &Arc<Self>, provider_id: &str, seconds: f64) {
        if seconds <= 0.0 {
            return;
        }
        let this = Arc::clone(self);
        let key = format!("{KEY_PREFIX}{provider_id}");
        // Absolute wall-clock expiry.
        let expiry = super::buckets::wall_clock() + seconds;
        let px = ((seconds * 1000.0).ceil() as i64).max(1);
        tokio::spawn(async move {
            let mut conn = this.conn.clone();
            // SET key <expiry> PX <ms>, the gateway's exact write: the TTL
            // matches the cooldown, so an expired key is simply absent.
            let result: Result<(), redis::RedisError> = redis::cmd("SET")
                .arg(&key)
                .arg(expiry.to_string())
                .arg("PX")
                .arg(px)
                .query_async(&mut conn)
                .await;
            if let Err(err) = result {
                eprintln!(
                    "warning: shared provider-cooldown store unreachable during publish; \
                     provider cooldowns are per-pod until it recovers: {err}"
                );
            }
        });
    }

    /// One poll: read every provider's key and return the remaining duration
    /// per provider, for the caller to merge into its guard.
    pub async fn poll(&self, provider_ids: &[String]) -> Option<Vec<(String, f64)>> {
        if provider_ids.is_empty() {
            return Some(Vec::new());
        }
        let keys: Vec<String> = provider_ids
            .iter()
            .map(|id| format!("{KEY_PREFIX}{id}"))
            .collect();
        let mut conn = self.conn.clone();
        let values: Vec<Option<String>> = match conn.mget(&keys).await {
            Ok(values) => values,
            Err(_) => return None,
        };
        let now = super::buckets::wall_clock();
        Some(
            provider_ids
                .iter()
                .zip(values)
                .filter_map(|(id, raw)| {
                    // A foreign writer on our prefix is ignored, not fatal.
                    let expiry: f64 = raw?.parse().ok()?;
                    let remaining = expiry - now;
                    (remaining > 0.0).then(|| (id.clone(), remaining))
                })
                .collect(),
        )
    }
}

/// Merge a peer's finding into a local park deadline: **monotonic, never
/// shortening**. A peer that saw a shorter cooldown must not cut short one
/// this pod opened itself, and the merge lands on the park map rather than
/// the breaker so it expires on its own without touching local half-open
/// trial state — a peer's breaker open is adopted as a *park*.
pub fn merged_park(current: Option<f64>, peer_seconds: f64) -> Option<f64> {
    if peer_seconds <= 0.0 {
        return current;
    }
    match current {
        Some(existing) if existing >= peer_seconds => Some(existing),
        _ => Some(peer_seconds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_never_shortens_a_local_park() {
        // The rule that matters: adopting a peer's finding may only extend.
        assert_eq!(merged_park(Some(30.0), 10.0), Some(30.0));
        assert_eq!(merged_park(Some(10.0), 30.0), Some(30.0));
        assert_eq!(merged_park(None, 15.0), Some(15.0));
    }

    #[test]
    fn an_expired_peer_cooldown_parks_nothing() {
        assert_eq!(merged_park(None, 0.0), None);
        assert_eq!(merged_park(None, -5.0), None);
        assert_eq!(merged_park(Some(4.0), -5.0), Some(4.0));
    }

    #[test]
    fn the_prefix_is_distinct_from_the_bucket_keyspace() {
        assert_eq!(KEY_PREFIX, "einfachllm:cd:");
        assert_ne!(KEY_PREFIX, "einfachllm:rl:");
    }
}
