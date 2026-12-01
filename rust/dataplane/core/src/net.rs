//! IP networks for the two places the gateway parses them: the trusted-proxy
//! set (strict: no host bits) and a key's source-IP allowlist (host bits
//! allowed).
//!
//! Kept apart from `front::Trusted`, which parses the same CLI flag for a
//! different decision (whether to keep a peer's `X-Forwarded-*` headers) and
//! deliberately treats a `*` among other entries as a wildcard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address range: a single address is a full-width prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// `ipaddress.ip_network(entry)` — strict: an entry with host bits set is
    /// a `ValueError` there, and `None` here.
    pub fn parse(entry: &str) -> Option<Cidr> {
        let cidr = Cidr::parse_loose(entry)?;
        // Strict means the entry names the network itself: any host bit set
        // is a `ValueError` there, so the masked form must equal the input.
        (parse_addr(entry.split('/').next()?)? == cidr.network).then_some(cidr)
    }

    /// `ipaddress.ip_network(entry, strict=False)` — host bits are masked off
    /// rather than rejected, and a bare address is a single-host network.
    pub fn parse_loose(entry: &str) -> Option<Cidr> {
        let Some((addr, suffix)) = entry.split_once('/') else {
            let addr = parse_addr(entry)?;
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            return Some(Cidr {
                network: addr,
                prefix,
            });
        };
        let addr = parse_addr(addr)?;
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match suffix.parse::<u8>() {
            Ok(prefix) => prefix,
            // `ip_network` also accepts IPv4's dotted netmask form.
            Err(_) => netmask_prefix(suffix, addr.is_ipv4())?,
        };
        if prefix > bits {
            return None;
        }
        Some(Cidr {
            network: mask(addr, prefix),
            prefix,
        })
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask(addr, self.prefix) == self.network
            }
            _ => false,
        }
    }
}

/// `ipaddress` rejects the leading zeros an `IpAddr` parse would too, so the
/// standard parser is the same acceptance set for our purposes.
fn parse_addr(text: &str) -> Option<IpAddr> {
    text.parse().ok()
}

fn netmask_prefix(suffix: &str, ipv4: bool) -> Option<u8> {
    if !ipv4 {
        return None;
    }
    let mask: Ipv4Addr = suffix.parse().ok()?;
    let bits = u32::from(mask);
    // A netmask is contiguous ones followed by contiguous zeros.
    let prefix = bits.leading_ones();
    (bits.count_ones() == prefix).then_some(prefix as u8)
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & bits))
        }
        IpAddr::V6(v6) => {
            let bits = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & bits))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("addr")
    }

    #[test]
    fn a_bare_address_is_a_single_host_network() {
        let cidr = Cidr::parse_loose("192.168.1.7").expect("parsed");
        assert!(cidr.contains(ip("192.168.1.7")));
        assert!(!cidr.contains(ip("192.168.1.8")));
    }

    #[test]
    fn strict_rejects_host_bits_and_loose_masks_them() {
        assert!(Cidr::parse("10.0.0.5/24").is_none());
        let loose = Cidr::parse_loose("10.0.0.5/24").expect("parsed");
        assert!(loose.contains(ip("10.0.0.99")));
        assert!(!loose.contains(ip("10.0.1.1")));
        assert!(Cidr::parse("10.0.0.0/24").is_some());
    }

    #[test]
    fn the_zero_and_full_prefixes_are_the_edges() {
        assert!(Cidr::parse("0.0.0.0/0")
            .expect("any")
            .contains(ip("8.8.8.8")));
        let host = Cidr::parse("8.8.8.8/32").expect("host");
        assert!(host.contains(ip("8.8.8.8")));
        assert!(!host.contains(ip("8.8.8.9")));
    }

    #[test]
    fn families_never_cross() {
        let v4 = Cidr::parse("0.0.0.0/0").expect("any v4");
        assert!(!v4.contains(ip("::1")));
        let v6 = Cidr::parse("::/0").expect("any v6");
        assert!(!v6.contains(ip("1.2.3.4")));
    }

    #[test]
    fn the_dotted_netmask_form_is_accepted_like_ipaddress() {
        let cidr = Cidr::parse("10.0.0.0/255.0.0.0").expect("parsed");
        assert!(cidr.contains(ip("10.9.9.9")));
        assert!(!cidr.contains(ip("11.0.0.1")));
        // Non-contiguous masks are not netmasks.
        assert!(Cidr::parse("10.0.0.0/255.0.255.0").is_none());
    }

    #[test]
    fn nonsense_never_parses() {
        for entry in ["", "nonsense", "10.0.0.0/33", "10.0.0.0/-1", "999.1.1.1"] {
            assert!(Cidr::parse_loose(entry).is_none(), "{entry}");
        }
    }
}
