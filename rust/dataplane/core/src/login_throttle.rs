//! Brute-force protection for the admin login surface
//! (`POST /admin/login`, `POST /admin/login/webauthn/options`,
//! `POST /admin/login/webauthn`) and the credential re-authentication of a
//! signed-in user (`POST /admin/security/webauthn/register/options`,
//! `POST /admin/security/password`, `DELETE /admin/security/totp`).
//!
//! A failure counter with exponential backoff, keyed two ways: by client IP
//! and by login account (the lowercased username, `"master"`, or the
//! passkey-login username). Five failures inside a 15-minute window block the
//! key for 60 seconds; every further failure while blocked doubles the block,
//! capped at one hour. A success clears only the authenticated account's key —
//! never the shared IP key, or any valid credential would reset the spray
//! protection for every other account behind the same address.
//!
//! An account's block would let anyone who knows a username keep its owner out
//! from any address. So an address the account signed in from before
//! ([`LoginThrottle::knows`]) skips the account key and is held by its IP key
//! alone, which has the same limits.
//!
//! In-memory per pod (`RwLock` map, bounded with a sweep). A shared Redis
//! store across pods is a follow-up, not this module.
//!
//! Only credential failures (a login's 401s, a re-authentication's 403s) feed
//! the counter — never 400/422, and never a success. The SSO callback stays outside on purpose: the IdP
//! protects that flow.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Failures inside [`WINDOW`] before a key is blocked.
pub const MAX_FAILURES: u32 = 5;
/// The window failures are counted in.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
/// The first block; every further failure while blocked doubles it.
pub const BASE_BLOCK: Duration = Duration::from_secs(60);
/// The block never grows past this.
pub const MAX_BLOCK: Duration = Duration::from_secs(60 * 60);
/// Bound so distinct keys cannot grow the map without bound.
const MAX_ENTRIES: usize = 10_000;
/// How long an address stays known to an account it signed in to.
const KNOWN_FOR: Duration = Duration::from_secs(30 * 24 * 60 * 60);

struct Entry {
    failures: u32,
    window_start: Instant,
    blocked_until: Option<Instant>,
    block: Duration,
    /// Attempts admitted but not yet settled. Counted toward the threshold
    /// so a concurrent batch cannot all slip through before the first
    /// failure lands — with the slow scrypt KDF every request of a batch
    /// would otherwise pass the read-only gate before any of them records.
    in_flight: u32,
}

impl Entry {
    fn fresh(now: Instant) -> Self {
        Entry {
            failures: 0,
            window_start: now,
            blocked_until: None,
            block: Duration::ZERO,
            in_flight: 0,
        }
    }

    fn live(&self, now: Instant) -> bool {
        self.in_flight > 0
            || self.blocked_until.is_some_and(|until| until > now)
            || now.duration_since(self.window_start) < WINDOW
    }
}

/// The map key for a client IP. A parseable address is canonicalized first:
/// a listener bound to `::` reports an IPv4 peer as `::ffff:a.b.c.d`, and
/// without this the mapped form of a blocked address would get a bucket of
/// its own — defeating the block in one direction and splitting the count in
/// the other. Unparseable values (a unix socket path, an empty host) are kept
/// verbatim, since there is nothing to canonicalize.
///
/// A genuine IPv6 peer is keyed by its /64 prefix, not the full address: a
/// /64 is the smallest block a host or VPS is routed, so its holder chooses
/// any of 2^64 source addresses and would otherwise get a fresh IP bucket
/// per attempt — spraying passwords across accounts without ever tripping
/// the IP key.
pub fn ip_key(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) => match addr.to_canonical() {
            std::net::IpAddr::V4(v4) => format!("ip:{v4}"),
            std::net::IpAddr::V6(v6) => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                format!("ip:{}/64", std::net::Ipv6Addr::from(prefix))
            }
        },
        Err(_) => format!("ip:{ip}"),
    }
}

/// The map key for a login account. The identifier is client-supplied — a
/// username of up to the request-body limit — so it is hashed to a
/// fixed-size key instead of stored verbatim: distinct usernames must not
/// retain megabytes per entry. Case-folded: an attempt is admitted under
/// the name as typed, while its success is settled under the user id it
/// resolved to, and `Bob` and `bob` are one account to a guesser.
pub fn account_key(account: &str) -> String {
    format!(
        "account:{}",
        hex::encode(Sha256::digest(account.to_lowercase().as_bytes()))
    )
}

/// How an admitted attempt finished (see [`LoginThrottle::settle`]).
pub enum Outcome {
    /// Credential failure: the reservation converts into a counted failure.
    Failed,
    /// A session was issued for this key's account: drop the whole entry.
    Succeeded,
    /// Anything else (a blocked account releasing an admitted IP key, an
    /// early return after admission): drop the reservation, keep history.
    Released,
}

pub struct LoginThrottle {
    entries: RwLock<HashMap<String, Entry>>,
    /// `(account key, IP key)` of successful sign-ins, with their time.
    known: RwLock<HashMap<(String, String), Instant>>,
}

impl LoginThrottle {
    pub fn new() -> Self {
        LoginThrottle {
            entries: RwLock::new(HashMap::new()),
            known: RwLock::new(HashMap::new()),
        }
    }

    /// Whether `account` signed in from `ip` recently (both as throttle keys).
    pub fn knows(&self, account: &str, ip: &str, now: Instant) -> bool {
        let known = self.known.read().expect("throttle lock");
        known
            .get(&(account.to_owned(), ip.to_owned()))
            .is_some_and(|at| now.duration_since(*at) < KNOWN_FOR)
    }

    /// Remember that `account` signed in from `ip`. Only a sign-in adds an
    /// entry, so nobody without a credential can push another one out.
    pub fn remember(&self, account: &str, ip: &str, now: Instant) {
        let mut known = self.known.write().expect("throttle lock");
        if known.len() >= MAX_ENTRIES {
            known.retain(|_, at| now.duration_since(*at) < KNOWN_FOR);
            if known.len() >= MAX_ENTRIES {
                if let Some(oldest) = known
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(key, _)| key.clone())
                {
                    known.remove(&oldest);
                }
            }
        }
        known.insert((account.to_owned(), ip.to_owned()), now);
    }

    /// The block remaining on `key`, if any. An expired block reads as
    /// unblocked; the entry is reaped on the next failure.
    pub fn check(&self, key: &str, now: Instant) -> Option<Duration> {
        let entries = self.entries.read().expect("throttle lock");
        let entry = entries.get(key)?;
        let until = entry.blocked_until?;
        until.checked_duration_since(now)
    }

    /// Count one credential failure on `key`. Returns the block remaining
    /// afterwards, if the key is (now) blocked.
    pub fn record_failure(&self, key: &str, now: Instant) -> Option<Duration> {
        let mut entries = self.entries.write().expect("throttle lock");
        Self::sweep(&mut entries, now);
        let entry = entries
            .entry(key.to_owned())
            .or_insert_with(|| Entry::fresh(now));
        Self::refresh(entry, now);
        Self::fail_entry(entry, now)
    }

    /// Admit one attempt on `key`, reserving it: returns the block remaining
    /// when the key is already blocked, or when this attempt reaches the
    /// threshold together with the failures and reservations in flight. A
    /// blocked attempt reserves nothing; every admitted attempt must finish
    /// with [`Self::settle`], or its reservation lingers until the sweep.
    ///
    /// Half-open admission: once a block has expired but its failures are
    /// still inside the window, exactly one probe is let through — without
    /// it an attacker who keeps the counter at the threshold locks the
    /// victim (and the victim's own account key) out forever, because no
    /// legitimate attempt ever gets to clear the history. The probe is a
    /// normal reservation (so a concurrent batch still sees at most one),
    /// and one slot is enough: a probe that fails escalates the block via
    /// [`Self::fail_entry`], a probe that returns without a credential
    /// verdict is released and re-opens the same single slot, and a probe
    /// that succeeds removes the entry entirely. There is deliberately no
    /// `MAX_PROBES` counter: more than one concurrent probe would let an
    /// attacker keep several verifications in flight per expired window,
    /// which is exactly the batch this gate exists to cap.
    pub fn admit(&self, key: &str, now: Instant) -> Option<Duration> {
        let mut entries = self.entries.write().expect("throttle lock");
        Self::sweep(&mut entries, now);
        let entry = entries
            .entry(key.to_owned())
            .or_insert_with(|| Entry::fresh(now));
        Self::refresh(entry, now);
        if let Some(until) = entry.blocked_until {
            return until.checked_duration_since(now);
        }
        if entry.failures >= MAX_FAILURES && entry.in_flight == 0 {
            // Block expired, window still carries the failures: let exactly
            // one probe verify a credential. Every further attempt while it
            // is in flight falls through to the threshold refusal below.
            entry.in_flight += 1;
            return None;
        }
        if entry.failures + entry.in_flight >= MAX_FAILURES {
            // Threshold reached with this attempt counted: report the block
            // it carries without reserving again.
            return Some(entry.block.max(BASE_BLOCK));
        }
        entry.in_flight += 1;
        None
    }

    /// Finish an admitted attempt.
    pub fn settle(&self, key: &str, outcome: Outcome, now: Instant) {
        let mut entries = self.entries.write().expect("throttle lock");
        match outcome {
            Outcome::Succeeded => {
                // The session proves its holder knows this account's
                // credential: drop the whole entry. (Only ever called with
                // the authenticated account's key — never the shared IP key.)
                entries.remove(key);
            }
            Outcome::Released => {
                if let Some(entry) = entries.get_mut(key) {
                    entry.in_flight = entry.in_flight.saturating_sub(1);
                }
            }
            Outcome::Failed => {
                if let Some(entry) = entries.get_mut(key) {
                    entry.in_flight = entry.in_flight.saturating_sub(1);
                    Self::refresh(entry, now);
                    Self::fail_entry(entry, now);
                } else {
                    // Evicted mid-flight: count the failure on a fresh entry.
                    let entry = entries
                        .entry(key.to_owned())
                        .or_insert_with(|| Entry::fresh(now));
                    Self::fail_entry(entry, now);
                }
            }
        }
    }

    fn sweep(entries: &mut HashMap<String, Entry>, now: Instant) {
        if entries.len() >= MAX_ENTRIES {
            entries.retain(|_, entry| entry.live(now));
            // Still full of live entries: evict a settled one instead of
            // growing without bound — unauthenticated traffic mints keys
            // for free. Reservations in flight are never dropped; a fully
            // reserved map admits one extra key rather than losing track.
            if entries.len() >= MAX_ENTRIES {
                // Never evict an actively blocked entry while an unblocked idle
                // entry exists (otherwise flooding fresh keys could reset a
                // victim's backoff). Among unblocked entries evict the fewest
                // failures / oldest window; if every idle entry is blocked,
                // evict the one whose block expires soonest.
                if let Some(victim) = entries
                    .iter()
                    .filter(|(_, entry)| entry.in_flight == 0)
                    .min_by_key(|(_, entry)| {
                        let active_block = entry.blocked_until.filter(|until| *until > now);
                        (
                            active_block.is_some(),
                            active_block,
                            entry.failures,
                            entry.window_start,
                        )
                    })
                    .map(|(key, _)| key.clone())
                {
                    entries.remove(&victim);
                }
            }
        }
    }

    /// Clear an expired block and restart a fully quiet window, block
    /// history included: the doubling punishes a continuous attack, not one
    /// failure per quarter hour.
    fn refresh(entry: &mut Entry, now: Instant) {
        if entry.blocked_until.is_some_and(|until| until <= now) {
            entry.blocked_until = None;
        }
        if entry.blocked_until.is_none() && now.duration_since(entry.window_start) >= WINDOW {
            entry.failures = 0;
            entry.window_start = now;
            entry.block = Duration::ZERO;
        }
    }

    /// Count one failure on a refreshed entry (its reservation already
    /// released): escalate the block past the threshold, double it while
    /// blocked, and report what remains.
    fn fail_entry(entry: &mut Entry, now: Instant) -> Option<Duration> {
        if entry.blocked_until.is_some() {
            let next = (entry.block * 2).clamp(BASE_BLOCK, MAX_BLOCK);
            entry.block = next;
            entry.blocked_until = Some(now + next);
        } else {
            entry.failures += 1;
            if entry.failures >= MAX_FAILURES {
                let next = if entry.block.is_zero() {
                    BASE_BLOCK
                } else {
                    (entry.block * 2).min(MAX_BLOCK)
                };
                entry.block = next;
                entry.blocked_until = Some(now + next);
            }
        }
        entry
            .blocked_until
            .and_then(|until| until.checked_duration_since(now))
    }

    /// Clear `key`: a session was issued, so the failures were guesses from
    /// someone who then proved they know the credential. Only ever called
    /// with the authenticated account's key — never the shared IP key.
    pub fn record_success(&self, key: &str) {
        self.settle(key, Outcome::Succeeded, Instant::now());
    }
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn five_failures_in_window_block_for_a_minute() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..4 {
            assert_eq!(throttle.record_failure("ip:1.2.3.4", start), None);
        }
        assert_eq!(
            throttle.record_failure("ip:1.2.3.4", start),
            Some(BASE_BLOCK)
        );
        assert_eq!(throttle.check("ip:1.2.3.4", start), Some(BASE_BLOCK));
        assert_eq!(throttle.check("unknown", start), None);
    }

    #[test]
    fn an_account_knows_only_the_addresses_it_signed_in_from() {
        let throttle = LoginThrottle::new();
        let start = now();
        throttle.remember("account:ada", "ip:1.2.3.4", start);
        assert!(throttle.knows("account:ada", "ip:1.2.3.4", start));
        assert!(!throttle.knows("account:ada", "ip:5.6.7.8", start));
        assert!(!throttle.knows("account:grace", "ip:1.2.3.4", start));
        assert!(!throttle.knows("account:ada", "ip:1.2.3.4", start + KNOWN_FOR));
        for i in 0..MAX_ENTRIES {
            throttle.remember("account:grace", &format!("ip:{i}"), start + BASE_BLOCK);
        }
        assert!(!throttle.knows("account:ada", "ip:1.2.3.4", start));
        assert_eq!(throttle.known.read().expect("lock").len(), MAX_ENTRIES);
    }

    #[test]
    fn an_expired_window_starts_a_fresh_cycle() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..4 {
            throttle.record_failure("ip:1.2.3.4", start);
        }
        // Four old failures past the window: the next one counts as the
        // first, not the fifth.
        let later = start + WINDOW + Duration::from_secs(1);
        assert_eq!(throttle.record_failure("ip:1.2.3.4", later), None);
        assert_eq!(throttle.check("ip:1.2.3.4", later), None);
    }

    #[test]
    fn the_block_expires_on_its_own() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        assert!(throttle.check("account:ada", start).is_some());
        assert_eq!(
            throttle.check("account:ada", start + BASE_BLOCK + Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn further_failures_double_the_block_up_to_the_cap() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("ip:1.2.3.4", start);
        }
        let mut block = BASE_BLOCK;
        let mut at = start;
        while block < MAX_BLOCK {
            block = (block * 2).min(MAX_BLOCK);
            assert_eq!(throttle.record_failure("ip:1.2.3.4", at), Some(block));
            at += Duration::from_millis(1);
        }
        // Past the cap the block stays put.
        for _ in 0..3 {
            assert_eq!(throttle.record_failure("ip:1.2.3.4", at), Some(MAX_BLOCK));
            at += Duration::from_millis(1);
        }
    }

    #[test]
    fn a_block_after_expiry_doubles_again_inside_the_window() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("ip:1.2.3.4", start);
        }
        // The block lapses but the window does not: the next failure
        // re-blocks at double, not at base.
        let later = start + BASE_BLOCK + Duration::from_secs(1);
        assert_eq!(
            throttle.record_failure("ip:1.2.3.4", later),
            Some(BASE_BLOCK * 2)
        );
    }

    #[test]
    fn success_clears_the_key() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        assert!(throttle.check("account:ada", start).is_some());
        throttle.record_success("account:ada");
        assert_eq!(throttle.check("account:ada", start), None);
        // And the count restarts: four more failures do not block.
        for _ in 0..4 {
            assert_eq!(throttle.record_failure("account:ada", start), None);
        }
    }

    #[test]
    fn an_ipv4_mapped_address_shares_its_plain_key() {
        // A `::`-bound listener reports an IPv4 peer mapped; the same client
        // must not get a second bucket (or a second block).
        assert_eq!(ip_key("::ffff:127.0.0.1"), ip_key("127.0.0.1"));
        assert_eq!(ip_key("::FFFF:1.2.3.4"), ip_key("1.2.3.4"));
        assert_eq!(ip_key("::ffff:1.2.3.4"), "ip:1.2.3.4");
        // Genuine IPv6 and unparseable values keep their own identity.
        assert_ne!(ip_key("::1"), ip_key("127.0.0.1"));
        assert_eq!(ip_key("::1"), "ip:::/64");
        assert_eq!(ip_key("/run/gateway.sock"), "ip:/run/gateway.sock");
        // A block recorded under either spelling stops the other.
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure(&ip_key("1.2.3.4"), start);
        }
        assert!(throttle.check(&ip_key("::ffff:1.2.3.4"), start).is_some());
    }

    #[test]
    fn ipv6_peers_share_one_key_per_64_prefix() {
        // Every address of one routed /64 is one client to the throttle.
        assert_eq!(ip_key("2001:db8:1:2::1"), "ip:2001:db8:1:2::/64");
        assert_eq!(
            ip_key("2001:db8:1:2:ffff:ffff:ffff:ffff"),
            ip_key("2001:db8:1:2::1")
        );
        assert_eq!(ip_key("2001:DB8:1:2::abcd"), ip_key("2001:db8:1:2::1"));
        // The neighbouring /64 is a different client.
        assert_ne!(ip_key("2001:db8:1:3::1"), ip_key("2001:db8:1:2::1"));
        // Rotating the interface identifier does not escape a block.
        let throttle = LoginThrottle::new();
        let start = now();
        for i in 0..MAX_FAILURES {
            throttle.record_failure(&ip_key(&format!("2001:db8:1:2::{:x}", i + 1)), start);
        }
        assert!(throttle
            .check(&ip_key("2001:db8:1:2:dead:beef:0:1"), start)
            .is_some());
        assert!(throttle.check(&ip_key("2001:db8:1:3::1"), start).is_none());
    }

    #[test]
    fn account_keys_are_fixed_size_and_distinct() {
        let short = account_key("ada");
        let long = account_key(&"a".repeat(10_000_000));
        assert_eq!(short.len(), "account:".len() + 64);
        assert_eq!(long.len(), short.len());
        assert_ne!(short, long);
        assert_ne!(account_key("ada"), account_key("grace"));
        assert_eq!(account_key("Ada"), account_key("ada"));
    }

    #[test]
    fn a_full_map_of_live_entries_evicts_instead_of_growing() {
        let throttle = LoginThrottle::new();
        let start = now();
        for i in 0..MAX_ENTRIES {
            throttle.record_failure(&format!("ip:10.1.{i}"), start);
        }
        assert_eq!(
            throttle.entries.read().expect("throttle lock").len(),
            MAX_ENTRIES
        );
        // Every entry is live, so the sweep frees nothing: the newcomer
        // evicts one instead of growing past the bound.
        throttle.record_failure("ip:9.9.9.9", start);
        let entries = throttle.entries.read().expect("throttle lock");
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(entries.contains_key("ip:9.9.9.9"));
    }

    #[test]
    fn admission_caps_a_concurrent_batch_at_the_threshold() {
        let throttle = LoginThrottle::new();
        let start = now();
        // Five slow verifications in flight: the sixth attempt is blocked
        // even though no failure has landed yet.
        for _ in 0..MAX_FAILURES {
            assert_eq!(throttle.admit("account:ada", start), None);
        }
        assert_eq!(
            throttle.admit("account:ada", start),
            Some(BASE_BLOCK),
            "a full in-flight batch blocks"
        );
        // The batch settles as failures: the block stands on history now.
        for _ in 0..MAX_FAILURES {
            throttle.settle("account:ada", Outcome::Failed, start);
        }
        assert_eq!(throttle.check("account:ada", start), Some(BASE_BLOCK));
    }

    #[test]
    fn an_expired_block_admits_exactly_one_probe() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        // The block lapses while the failures are still inside the window:
        // the victim gets a probe instead of a permanent lockout.
        let later = start + BASE_BLOCK + Duration::from_secs(1);
        assert_eq!(throttle.admit("account:ada", later), None);
        // Only one probe at a time: a concurrent attempt is still refused
        // while the probe's verification is in flight.
        assert!(
            throttle.admit("account:ada", later).is_some(),
            "a second concurrent attempt must not get a probe slot"
        );
        // Releasing the probe re-opens the slot without counting a failure.
        throttle.settle("account:ada", Outcome::Released, later);
        assert_eq!(throttle.admit("account:ada", later), None);
        throttle.settle("account:ada", Outcome::Released, later);
        assert_eq!(throttle.check("account:ada", later), None);
    }

    #[test]
    fn a_failed_probe_escalates_the_block_and_a_later_expiry_probes_again() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        let first_expiry = start + BASE_BLOCK + Duration::from_secs(1);
        assert_eq!(throttle.admit("account:ada", first_expiry), None);
        throttle.settle("account:ada", Outcome::Failed, first_expiry);
        // The probe's failure re-blocks at double, never permanently.
        assert_eq!(
            throttle.check("account:ada", first_expiry),
            Some(BASE_BLOCK * 2)
        );
        // During the escalated block nothing is admitted.
        assert!(throttle
            .admit("account:ada", first_expiry + BASE_BLOCK)
            .is_some());
        // Once that block expires too, the next window admits a probe again.
        let second_expiry = first_expiry + BASE_BLOCK * 2 + Duration::from_secs(1);
        assert_eq!(throttle.admit("account:ada", second_expiry), None);
        throttle.settle("account:ada", Outcome::Succeeded, second_expiry);
        assert_eq!(throttle.check("account:ada", second_expiry), None);
    }

    #[test]
    fn a_successful_probe_clears_the_entry() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        let later = start + BASE_BLOCK + Duration::from_secs(1);
        assert_eq!(throttle.admit("account:ada", later), None);
        throttle.settle("account:ada", Outcome::Succeeded, later);
        assert_eq!(throttle.check("account:ada", later), None);
        // And the history is gone: four more failures do not block.
        for _ in 0..4 {
            assert_eq!(throttle.record_failure("account:ada", later), None);
        }
    }

    #[test]
    fn an_unexpired_block_admits_no_probe() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:ada", start);
        }
        // Still blocked: refused for the remaining block, no probe slot.
        let mid = start + Duration::from_secs(1);
        let remaining = throttle.admit("account:ada", mid).expect("still blocked");
        assert!(remaining <= BASE_BLOCK && remaining > Duration::ZERO);
        assert_eq!(
            throttle.check("account:ada", mid),
            Some(BASE_BLOCK - Duration::from_secs(1))
        );
    }

    #[test]
    fn settle_released_keeps_history_and_frees_the_reservation() {
        let throttle = LoginThrottle::new();
        let start = now();
        assert_eq!(throttle.admit("ip:1.2.3.4", start), None);
        throttle.settle("ip:1.2.3.4", Outcome::Released, start);
        // Four more admissions still fit: the released reservation freed
        // its slot without counting a failure.
        for _ in 0..4 {
            assert_eq!(throttle.admit("ip:1.2.3.4", start), None);
            throttle.settle("ip:1.2.3.4", Outcome::Released, start);
        }
        assert_eq!(throttle.check("ip:1.2.3.4", start), None);
    }

    #[test]
    fn settle_succeeded_clears_reservations_and_history() {
        let throttle = LoginThrottle::new();
        let start = now();
        for _ in 0..4 {
            throttle.record_failure("account:ada", start);
        }
        assert_eq!(throttle.admit("account:ada", start), None);
        throttle.settle("account:ada", Outcome::Succeeded, start);
        assert_eq!(throttle.check("account:ada", start), None);
        assert_eq!(throttle.admit("account:ada", start), None);
    }

    #[test]
    fn eviction_never_drops_reservations_in_flight() {
        let throttle = LoginThrottle::new();
        let start = now();
        for i in 0..MAX_ENTRIES {
            throttle.record_failure(&format!("ip:10.2.{i}"), start);
        }
        // One key holds a reservation; the newcomer must evict a settled
        // entry instead.
        assert_eq!(throttle.admit("ip:10.2.0", start), None);
        throttle.record_failure("ip:9.9.9.9", start);
        let entries = throttle.entries.read().expect("throttle lock");
        assert_eq!(entries.len(), MAX_ENTRIES);
        assert!(entries.contains_key("ip:9.9.9.9"));
    }

    #[test]
    fn the_map_stays_bounded() {
        let throttle = LoginThrottle::new();
        let old = now() - WINDOW - Duration::from_secs(1);
        for i in 0..MAX_ENTRIES {
            throttle.record_failure(&format!("ip:10.0.{i}"), old);
        }
        // Every entry is stale, so the next failure sweeps them instead of
        // growing past the bound.
        let at = now();
        throttle.record_failure("ip:9.9.9.9", at);
        assert!(throttle.entries.read().expect("throttle lock").len() <= MAX_ENTRIES);
        assert_eq!(throttle.check("ip:10.0.0", at), None);
    }

    #[test]
    fn flooding_fresh_keys_never_evicts_an_actively_blocked_entry() {
        let throttle = LoginThrottle::new();
        let start = now();
        // Block the victim account.
        for _ in 0..MAX_FAILURES {
            throttle.record_failure("account:victim", start);
        }
        assert!(throttle.check("account:victim", start).is_some());
        // Flood MAX_ENTRIES + 50 fresh keys with single failures.
        for i in 0..(MAX_ENTRIES + 50) {
            throttle.record_failure(&format!("account:noise-{i}"), start);
        }
        assert!(
            throttle.check("account:victim", start).is_some(),
            "flooding unblocked entries must never evict an actively blocked victim"
        );
    }
}
