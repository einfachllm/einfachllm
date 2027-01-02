//! The client address the gateway authenticates against, and the per-key
//! source-IP allowlist checked with it.
//!
//! `ip_allowed` is trivial. The address it is given is not: it is **not**
//! always the TCP peer — it is rewritten from `X-Forwarded-For` whenever the
//! immediate peer is in the trusted set. Get that rule wrong and the
//! allowlist is bypassed in one direction or the other: a stricter rule
//! locks out legitimate callers, a looser one admits a spoofed header. The
//! rule, exactly:
//!
//! - only the *whole* list being `*` means "trust everyone"; a `*` sitting
//!   among other entries is not a wildcard there, it is a literal that
//!   matches no address at all;
//! - an entry that is neither an address nor a network is kept as a literal
//!   and compared as a string (a unix socket path, say), not discarded;
//! - the walk is right-to-left — each proxy appends — and returns the first
//!   *untrusted* host; if every hop is trusted the leftmost wins.
//!
//! The list is `FORWARDED_ALLOW_IPS` for `serve` and `gateway` (which always
//! add loopback), and `--trusted-proxies` for the bare form (loopback is not
//! added there).

use std::collections::HashSet;
use std::net::IpAddr;

use crate::net::Cidr;

/// The trusted proxy set: addresses, networks, literals, or everyone.
pub struct TrustedHosts {
    always_trust: bool,
    hosts: HashSet<IpAddr>,
    networks: Vec<Cidr>,
    literals: HashSet<String>,
}

impl TrustedHosts {
    pub fn new(entries: &[String]) -> Self {
        // `trusted_hosts in ("*", ["*"])`: the whole list, not any member.
        if entries.len() == 1 && entries[0] == "*" {
            return TrustedHosts {
                always_trust: true,
                hosts: HashSet::new(),
                networks: Vec::new(),
                literals: HashSet::new(),
            };
        }
        let mut trusted = TrustedHosts {
            always_trust: false,
            hosts: HashSet::new(),
            networks: Vec::new(),
            literals: HashSet::new(),
        };
        for entry in entries {
            if entry.contains('/') {
                match Cidr::parse(entry) {
                    Some(net) => trusted.networks.push(net),
                    None => {
                        trusted.literals.insert(entry.clone());
                    }
                }
            } else {
                match entry.parse::<IpAddr>() {
                    Ok(ip) => {
                        // A `::`-bound listener reports IPv4 peers mapped
                        // (`::ffff:a.b.c.d`); storing the canonical form is
                        // what makes both spellings one trust decision.
                        trusted.hosts.insert(ip.to_canonical());
                    }
                    Err(_) => {
                        trusted.literals.insert(entry.clone());
                    }
                }
            }
        }
        trusted
    }

    /// Whether every peer is trusted (`*`), so any client can name its address.
    pub fn trusts_everyone(&self) -> bool {
        self.always_trust
    }

    /// Whether `host` is a trusted proxy.
    pub fn contains(&self, host: &str) -> bool {
        if self.always_trust {
            return true;
        }
        if host.is_empty() {
            return false;
        }
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                let canonical = ip.to_canonical();
                self.hosts.contains(&canonical)
                    || self.networks.iter().any(|n| n.contains(canonical))
                    || self.networks.iter().any(|n| n.contains(ip))
            }
            Err(_) => self.literals.contains(host),
        }
    }

    /// The first untrusted hop, right to left.
    /// The hop is canonicalized before it is returned, so a mapped IPv4 hop
    /// is handed on in the form the allowlists are written with.
    fn trusted_client_address(&self, forwarded: &str) -> String {
        let hops: Vec<&str> = forwarded.split(',').map(str::trim).collect();
        let leftmost = host_of(hops.first().copied().unwrap_or(""));
        if self.always_trust {
            return canonical_host(leftmost);
        }
        for hop in hops.iter().rev() {
            let host = host_of(hop);
            if !self.contains(host) {
                return canonical_host(host);
            }
        }
        canonical_host(leftmost)
    }
}

/// An IP in the plain form: `::ffff:a.b.c.d` becomes `a.b.c.d`, everything
/// else is unchanged. A non-IP value (a literal entry, a malformed hop) is
/// returned as-is.
fn canonical_host(value: &str) -> String {
    match value.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => value.to_owned(),
    }
}

/// The host half of a forwarded value: a bracketed IPv6 literal,
/// an `address:port` pair with exactly one colon, or the value as-is. A
/// malformed bracketed value is returned untouched, so it fails the trust check instead of being normalised into something
/// that might pass it.
fn host_of(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return value;
        };
        let host = &rest[..end];
        let remainder = &rest[end + 1..];
        if remainder.is_empty() {
            return host;
        }
        let Some(port) = remainder.strip_prefix(':') else {
            return value;
        };
        // `int(...)` failing still yields the host, only the port is lost.
        let _ = port;
        return host;
    }
    if value.matches(':').count() == 1 {
        if let Some((host, _port)) = value.rsplit_once(':') {
            return host;
        }
    }
    value
}

/// `ProxyHeadersMiddleware.__call__` reduced to the value the gateway will
/// authenticate against.
///
/// `peer` is the TCP peer as the server sees it; `forwarded` is every
/// `X-Forwarded-For` header value in order (joined with `", "` before
/// splitting). An untrusted peer is the client, header or no header —
/// and a header list that resolves to an empty host leaves the peer in place,
/// rather than trusting a blank address.
pub fn client_host(peer: &str, forwarded: &[String], trusted: &TrustedHosts) -> String {
    if !trusted.contains(peer) || forwarded.is_empty() {
        return canonical_host(peer);
    }
    let joined = forwarded.join(", ");
    let host = trusted.trusted_client_address(&joined);
    if host.is_empty() {
        return canonical_host(peer);
    }
    host
}

/// Whether the client may use the key. An empty allowlist is unrestricted; an
/// unparseable client address or a malformed stored entry never grants
/// access — the restriction denies rather than leaks when it cannot be
/// evaluated.
pub fn ip_allowed(client_host: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let Ok(addr) = client_host.parse::<IpAddr>() else {
        return false;
    };
    // Both spellings are tried: an allowlist written as plain IPv4 matches a
    // mapped client (and a mapped range still matches a mapped host).
    let canonical = addr.to_canonical();
    allowlist
        .iter()
        .filter_map(|entry| Cidr::parse_loose(entry))
        .any(|net| net.contains(canonical) || net.contains(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(entries: &[&str]) -> TrustedHosts {
        TrustedHosts::new(&entries.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn a_mapped_ipv4_matches_its_plain_form_both_ways() {
        // A `::`-bound listener reports IPv4 peers mapped. Trust written as
        // plain IPv4 must cover the mapped peer and vice versa.
        let plain = hosts(&["127.0.0.1", "10.0.0.0/8"]);
        assert!(plain.contains("::ffff:127.0.0.1"));
        assert!(plain.contains("::ffff:10.0.0.7"));
        let mapped = hosts(&["::ffff:127.0.0.1"]);
        assert!(mapped.contains("127.0.0.1"));
        // The resolved client is handed on in plain form, so the allowlist
        // written as plain IPv4 matches a mapped XFF hop.
        let t = hosts(&["127.0.0.1"]);
        let forwarded = ["::ffff:203.0.113.9".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "203.0.113.9");
        // ... and a mapped peer that trusts itself.
        assert_eq!(
            client_host("::ffff:127.0.0.1", &["::ffff:1.1.1.1".to_owned()], &t),
            "1.1.1.1"
        );
        // A mapped peer means the same as the plain one to the allowlist.
        assert!(ip_allowed("203.0.113.9", &["203.0.113.0/24".to_owned()]));
        assert!(ip_allowed(
            "::ffff:203.0.113.9",
            &["203.0.113.0/24".to_owned()]
        ));
        // A mapped network entry still matches its mapped host.
        assert!(ip_allowed(
            "::ffff:203.0.113.9",
            &["::ffff:203.0.113.0/120".to_owned()]
        ));
        // Loopback v6 is not a mapped IPv4 and keeps its own identity.
        assert!(!t.contains("::1"));
    }

    #[test]
    fn an_untrusted_peer_is_the_client_whatever_it_claims() {
        let t = hosts(&["10.0.0.1"]);
        assert_eq!(
            client_host("203.0.113.9", &["1.1.1.1".to_owned()], &t),
            "203.0.113.9"
        );
    }

    #[test]
    fn a_trusted_peer_hands_over_the_first_untrusted_hop_from_the_right() {
        let t = hosts(&["127.0.0.1", "10.0.0.0/8"]);
        // client -> edge (untrusted) -> ingress (trusted) -> front
        let forwarded = ["1.1.1.1, 203.0.113.9, 10.0.0.7".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "203.0.113.9");
    }

    #[test]
    fn every_hop_trusted_falls_back_to_the_leftmost() {
        let t = hosts(&["127.0.0.1", "10.0.0.0/8"]);
        let forwarded = ["10.0.0.4, 10.0.0.7".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "10.0.0.4");
    }

    #[test]
    fn repeated_headers_are_joined_before_the_walk() {
        let t = hosts(&["127.0.0.1"]);
        let forwarded = ["1.1.1.1".to_owned(), "2.2.2.2".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "2.2.2.2");
    }

    #[test]
    fn a_star_among_other_entries_is_a_literal_not_a_wildcard() {
        // The launcher always prepends loopback, so
        // `FORWARDED_ALLOW_IPS=*` reaches the child as "127.0.0.1,*" and
        // trusts nothing but loopback. Widening it here would admit a
        // spoofed X-Forwarded-For the gateway rejects.
        let t = hosts(&["127.0.0.1", "*"]);
        assert!(!t.contains("203.0.113.9"));
        let forwarded = ["1.1.1.1, 203.0.113.9".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "203.0.113.9");
        // The whole list being `*` is the real wildcard.
        let all = hosts(&["*"]);
        assert!(all.contains("203.0.113.9"));
        assert_eq!(client_host("203.0.113.9", &forwarded, &all), "1.1.1.1");
    }

    #[test]
    fn ports_are_stripped_from_both_address_families() {
        let t = hosts(&["127.0.0.1"]);
        let v4 = ["1.1.1.1:4567".to_owned()];
        assert_eq!(client_host("127.0.0.1", &v4, &t), "1.1.1.1");
        let v6 = ["[2001:db8::1]:4567".to_owned()];
        assert_eq!(client_host("127.0.0.1", &v6, &t), "2001:db8::1");
        // A bare IPv6 address has more than one colon and keeps every one.
        let bare = ["2001:db8::1".to_owned()];
        assert_eq!(client_host("127.0.0.1", &bare, &t), "2001:db8::1");
    }

    #[test]
    fn an_empty_forwarded_value_leaves_the_peer_in_place() {
        let t = hosts(&["127.0.0.1"]);
        assert_eq!(client_host("127.0.0.1", &["".to_owned()], &t), "127.0.0.1");
    }

    #[test]
    fn a_trailing_empty_hop_leaves_the_peer_in_place() {
        // The rightmost hop is untrusted *and* empty: the resolved host is
        // empty, so the peer stays the client.
        let t = hosts(&["127.0.0.1"]);
        assert_eq!(
            client_host("127.0.0.1", &["1.1.1.1, ".to_owned()], &t),
            "127.0.0.1"
        );
    }

    #[test]
    fn a_trusted_entry_with_host_bits_set_is_a_literal_not_a_network() {
        // `ipaddress.ip_network` is strict there, so "10.0.0.5/24" never
        // parses and lands in the literal set — 10.0.0.5 is not trusted by it.
        let t = hosts(&["127.0.0.1", "10.0.0.5/24"]);
        assert!(!t.contains("10.0.0.5"));
        let forwarded = ["10.0.0.5, 1.1.1.1".to_owned()];
        assert_eq!(client_host("127.0.0.1", &forwarded, &t), "1.1.1.1");
    }

    #[test]
    fn a_non_address_entry_is_kept_as_a_literal() {
        let t = hosts(&["/run/gateway.sock"]);
        assert!(t.contains("/run/gateway.sock"));
        assert!(!t.contains("127.0.0.1"));
    }

    #[test]
    fn an_empty_allowlist_is_unrestricted_and_a_bad_peer_is_not() {
        assert!(ip_allowed("203.0.113.9", &[]));
        assert!(!ip_allowed("not-an-ip", &["0.0.0.0/0".to_owned()]));
    }

    #[test]
    fn allowlist_entries_accept_bare_addresses_and_host_bits() {
        let list = ["10.0.0.5/24".to_owned(), "192.168.1.7".to_owned()];
        assert!(ip_allowed("10.0.0.99", &list), "host bits are not strict");
        assert!(ip_allowed("192.168.1.7", &list), "a bare address is a /32");
        assert!(!ip_allowed("192.168.1.8", &list));
    }

    #[test]
    fn a_malformed_entry_is_skipped_never_granted() {
        let list = ["nonsense".to_owned(), "10.0.0.0/8".to_owned()];
        assert!(ip_allowed("10.1.2.3", &list));
        assert!(!ip_allowed("11.1.2.3", &list));
        assert!(!ip_allowed("11.1.2.3", &["nonsense".to_owned()]));
    }

    #[test]
    fn ipv6_allowlists_work_and_do_not_cross_families() {
        let list = ["2001:db8::/32".to_owned()];
        assert!(ip_allowed("2001:db8::5", &list));
        assert!(!ip_allowed("10.0.0.1", &list));
    }
}
