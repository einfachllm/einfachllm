//! Which target a conversation was given on a `routing: decision` alias with
//! `policy.session_affinity`.
//!
//! Every other strategy can derive a session's target from its id alone; a
//! decision depends on the prompt, so the first one is remembered here. The
//! memory is this process's own, and with a Redis configured it is shared:
//! Redis is then read first, so every pod keeps a conversation on the same
//! target. Fail-open: an unreachable Redis leaves each pod with its own
//! memory, and a lost entry only costs a new decision.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::redis_store::RedisBucketStore;

/// Distinct from the rate-limit buckets' and the cooldowns' prefixes.
const KEY_PREFIX: &str = "einfachllm:st:";

/// How long an idle conversation keeps its target. Every request starts it
/// again. After an hour without one, providers have usually dropped the
/// prompt cache, so a new decision costs nothing.
const TTL: Duration = Duration::from_secs(3600);

/// Conversations one process remembers; the least useful are dropped first.
const CAPACITY: usize = 50_000;

/// How long a failed Redis is left alone, as the rate limiter does.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The entry for one conversation. The session id is client-controlled, so
/// the owner is part of the key: a caller can only ever reach the choices of
/// its own key lineage. Hashed, because no session id needs to be in Redis.
pub fn key(team_id: &str, lineage_id: &str, alias: &str, session: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [team_id, lineage_id, alias, session] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

struct Entry {
    target: String,
    expires: Instant,
}

pub struct SessionTargets {
    local: Mutex<quick_cache::unsync::Cache<String, Entry>>,
    shared: Option<Arc<RedisBucketStore>>,
    down_until: Mutex<Option<Instant>>,
    ttl: Duration,
}

impl SessionTargets {
    pub fn new(shared: Option<Arc<RedisBucketStore>>) -> Self {
        Self {
            local: Mutex::new(quick_cache::unsync::Cache::new(CAPACITY)),
            shared,
            down_until: Mutex::new(None),
            ttl: TTL,
        }
    }

    /// The remembered target, whose time starts again.
    pub async fn get(&self, key: &str) -> Option<String> {
        let mut pipe = redis::pipe();
        let name = format!("{KEY_PREFIX}{key}");
        pipe.get(&name)
            .pexpire(&name, self.ttl.as_millis() as i64)
            .ignore();
        match self.query(&pipe).await {
            Some(Some(target)) => {
                self.keep(key, &target);
                Some(target)
            }
            Some(None) => {
                // Redis answered but does not know it (restarted, or down
                // when it was stored): give it back what this pod knows.
                let target = self.local(key)?;
                Some(self.remember(key, &target, None).await)
            }
            None => {
                let target = self.local(key)?;
                self.keep(key, &target);
                Some(target)
            }
        }
    }

    /// Remember `target` and return the one that holds: when two requests of
    /// a new conversation decide at once, the first stored wins for both.
    /// `stale` is a remembered target that can no longer serve; only that
    /// one is replaced.
    pub async fn remember(&self, key: &str, target: &str, stale: Option<&str>) -> String {
        let name = format!("{KEY_PREFIX}{key}");
        let mut pipe = redis::pipe();
        let set = pipe.cmd("SET").arg(&name).arg(target);
        if stale.is_none() {
            set.arg("NX");
        }
        set.arg("PX").arg(self.ttl.as_millis() as i64).ignore();
        pipe.get(&name);
        let held = match self.query(&pipe).await {
            Some(held) => held,
            None => self.local(key).filter(|held| Some(held.as_str()) != stale),
        }
        .unwrap_or_else(|| target.to_owned());
        self.keep(key, &held);
        held
    }

    fn local(&self, key: &str) -> Option<String> {
        let local = self.local.lock().expect("session targets lock");
        local
            .get(key)
            .filter(|entry| entry.expires > Instant::now())
            .map(|entry| entry.target.clone())
    }

    fn keep(&self, key: &str, target: &str) {
        self.local.lock().expect("session targets lock").insert(
            key.to_owned(),
            Entry {
                target: target.to_owned(),
                expires: Instant::now() + self.ttl,
            },
        );
    }

    /// Run a pipeline whose one reply is the key's value. `None` = no Redis,
    /// or one that did not answer.
    async fn query(&self, pipe: &redis::Pipeline) -> Option<Option<String>> {
        let shared = self.shared.as_ref()?;
        let down = *self.down_until.lock().expect("session targets lock");
        if down.is_some_and(|until| until > Instant::now()) {
            return None;
        }
        let result = match shared.connect().await {
            Ok((mut conn, generation)) => {
                let reply: Result<(Option<String>,), _> = pipe.query_async(&mut conn).await;
                if reply.is_err() {
                    shared.drop_connection(generation).await;
                }
                reply
            }
            Err(err) => Err(err),
        };
        match result {
            Ok((value,)) => Some(value),
            Err(err) => {
                eprintln!(
                    "warning: shared session-target store unreachable; conversations on \
                     decision aliases are kept per pod until it recovers: {err}"
                );
                *self.down_until.lock().expect("session targets lock") =
                    Some(Instant::now() + RETRY_AFTER);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_belongs_to_one_owner_alias_and_session() {
        let base = key("team", "lineage", "auto", "s1");
        for other in [
            key("team2", "lineage", "auto", "s1"),
            key("team", "lineage2", "auto", "s1"),
            key("team", "lineage", "auto2", "s1"),
            key("team", "lineage", "auto", "s2"),
            key("teaml", "ineage", "auto", "s1"),
        ] {
            assert_ne!(base, other);
        }
        assert!(!base.contains("s1"));
    }

    #[tokio::test]
    async fn the_first_choice_holds_until_it_goes_stale() {
        let targets = SessionTargets::new(None);
        assert_eq!(targets.get("k").await, None);
        assert_eq!(targets.remember("k", "small", None).await, "small");
        assert_eq!(targets.remember("k", "large", None).await, "small");
        assert_eq!(targets.get("k").await.as_deref(), Some("small"));
        assert_eq!(targets.remember("k", "large", Some("small")).await, "large");
        assert_eq!(targets.get("k").await.as_deref(), Some("large"));
    }

    #[tokio::test]
    async fn an_idle_conversation_is_forgotten_and_a_busy_one_is_not() {
        let mut targets = SessionTargets::new(None);
        targets.ttl = Duration::from_millis(400);
        targets.remember("busy", "small", None).await;
        targets.remember("idle", "small", None).await;
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(targets.get("busy").await.as_deref(), Some("small"));
        }
        assert_eq!(targets.get("idle").await, None);
    }

    #[tokio::test]
    async fn an_unreachable_redis_leaves_the_pod_its_own_memory() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port();
        let store = RedisBucketStore::open(
            &format!("redis://127.0.0.1:{port}/0"),
            Duration::from_millis(200),
        )
        .expect("a valid URL");
        let targets = SessionTargets::new(Some(Arc::new(store)));
        assert_eq!(targets.remember("k", "small", None).await, "small");
        assert_eq!(targets.get("k").await.as_deref(), Some("small"));
    }
}
