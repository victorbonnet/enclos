//! The host's own addresses and the networks it is attached to (ADR 0082).
//!
//! The ranges in [`super::addr`] say what an address is anywhere. They cannot
//! say that a globally routable address is this host's, or belongs to a
//! device on the same link. Both are read here from the host's interfaces,
//! each time the proxy checks an address, so an address the host gains after
//! the proxy started counts too.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use nix::ifaddrs::getifaddrs;

use super::addr::{AddrClass, carried_v4, classify};

/// One address of an interface, and how many of its leading bits name the
/// network the interface is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Attachment {
    address: IpAddr,
    prefix: u32,
}

impl Attachment {
    /// A mask of no bits would make every address a neighbour, which no
    /// interface means: such an address counts for itself alone.
    fn new(address: IpAddr, prefix: Option<u32>) -> Attachment {
        let whole = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix {
            Some(bits) if bits > 0 && bits <= whole => bits,
            _ => whole,
        };
        Attachment { address, prefix }
    }

    fn holds(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(own), IpAddr::V4(ip)) => {
                let mask = u32::MAX << (32 - self.prefix);
                u32::from(own) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(own), IpAddr::V6(ip)) => {
                let mask = u128::MAX << (128 - self.prefix);
                u128::from(own) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// The addresses of the host's interfaces, as read at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached(Vec<Attachment>);

impl Attached {
    /// Reads every interface's addresses, up or down: an address of an
    /// interface that is down is still the host's.
    pub fn read() -> io::Result<Attached> {
        let mut list = Vec::new();
        for interface in getifaddrs()? {
            let Some(address) = interface.address.as_ref().and_then(ip_of) else {
                continue;
            };
            let prefix = interface.netmask.as_ref().and_then(ip_of).map(prefix_of);
            list.push(Attachment::new(address, prefix));
        }
        Ok(Attached(list))
    }

    #[cfg(test)]
    fn of(list: &[(&str, u32)]) -> Attached {
        Attached(
            list.iter()
                .map(|(address, prefix)| Attachment::new(address.parse().unwrap(), Some(*prefix)))
                .collect(),
        )
    }

    #[cfg(test)]
    pub(crate) fn addresses(&self) -> Vec<IpAddr> {
        self.0.iter().map(|a| a.address).collect()
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|a| a.address == ip)
    }

    fn is_neighbour(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|a| a.holds(ip))
    }

    /// What `ip` is on this host: what its range says, except that an
    /// address of the host itself is never reachable, and a global address
    /// on a network the host is attached to is private. An IPv6 form that
    /// carries an IPv4 address is judged by that address too, as its range
    /// is.
    pub fn classify(&self, ip: IpAddr) -> AddrClass {
        let class = classify(ip);
        if matches!(class, AddrClass::Blocked(_)) {
            return class;
        }
        let mut forms = vec![ip];
        if let IpAddr::V6(v6) = ip {
            forms.extend(carried_v4(v6).into_iter().map(IpAddr::V4));
        }
        if forms.iter().any(|form| self.is_own(*form)) {
            return AddrClass::Blocked("host's own");
        }
        if forms.iter().any(|form| self.is_neighbour(*form)) {
            return AddrClass::Private;
        }
        class
    }
}

fn ip_of(address: &nix::sys::socket::SockaddrStorage) -> Option<IpAddr> {
    if let Some(v4) = address.as_sockaddr_in() {
        return Some(IpAddr::V4(v4.ip()));
    }
    address.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip()))
}

fn prefix_of(mask: IpAddr) -> u32 {
    match mask {
        IpAddr::V4(mask) => u32::from(mask).leading_ones(),
        IpAddr::V6(mask) => u128::from(mask).leading_ones(),
    }
}

/// [`Attached::classify`] against the host's interfaces as they are now: the
/// proxy's address check. When the interfaces cannot be read, nothing is
/// reachable, since any address could then be the host's.
pub fn classify_on_host(ip: IpAddr) -> AddrClass {
    static SAID: AtomicBool = AtomicBool::new(false);
    match Attached::read() {
        Ok(attached) => {
            SAID.store(false, Ordering::Relaxed);
            attached.classify(ip)
        }
        Err(e) => {
            // Once until a read works again, not for every connection.
            if !SAID.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "enclos proxy: cannot read the host's network interfaces ({e}); every destination is refused as blocked-address until it can"
                );
            }
            AddrClass::Blocked("unchecked")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(attached: &Attached, ip: &str) -> AddrClass {
        attached.classify(ip.parse().unwrap())
    }

    #[test]
    fn the_hosts_own_addresses_are_blocked_whatever_their_range() {
        let host = Attached::of(&[
            ("203.0.114.7", 24),
            ("192.168.1.5", 24),
            ("100.101.102.103", 32),
            ("2a01:e0a:1:2::5", 64),
            ("fd7a:115c:a1e0::1", 128),
        ]);
        for ip in [
            "203.0.114.7",
            "192.168.1.5",
            "100.101.102.103",
            "2a01:e0a:1:2::5",
            "fd7a:115c:a1e0::1",
        ] {
            assert_eq!(class(&host, ip), AddrClass::Blocked("host's own"), "{ip}");
        }
    }

    #[test]
    fn a_global_address_on_an_attached_network_is_private() {
        let host = Attached::of(&[("203.0.114.7", 24), ("2a01:e0a:1:2::5", 64)]);
        // A printer or a router on the same link, by its global address.
        assert_eq!(class(&host, "2a01:e0a:1:2::99"), AddrClass::Private);
        assert_eq!(class(&host, "203.0.114.200"), AddrClass::Private);
        // The next network over is the internet.
        assert_eq!(class(&host, "2a01:e0a:1:3::99"), AddrClass::Global);
        assert_eq!(class(&host, "203.0.115.1"), AddrClass::Global);
        assert_eq!(class(&host, "1.1.1.1"), AddrClass::Global);
    }

    #[test]
    fn what_the_range_says_still_holds() {
        let host = Attached::of(&[("192.168.1.5", 24), ("127.0.0.1", 8)]);
        assert_eq!(class(&host, "192.168.1.20"), AddrClass::Private);
        assert_eq!(class(&host, "10.0.0.1"), AddrClass::Private);
        assert_eq!(class(&host, "127.0.0.1"), AddrClass::Blocked("loopback"));
        assert_eq!(
            class(&host, "169.254.169.254"),
            AddrClass::Blocked("link-local")
        );
    }

    #[test]
    fn ipv6_forms_carrying_one_of_the_hosts_ipv4_addresses_are_judged_by_it() {
        let host = Attached::of(&[("203.0.114.7", 24)]);
        // Mapped, the well-known NAT64 prefix, 6to4.
        for ip in [
            "::ffff:203.0.114.7",
            "64:ff9b::cb00:7207",
            "2002:cb00:7207::",
        ] {
            assert_eq!(class(&host, ip), AddrClass::Blocked("host's own"), "{ip}");
        }
        assert_eq!(class(&host, "::ffff:203.0.114.9"), AddrClass::Private);
        assert_eq!(class(&host, "::ffff:1.1.1.1"), AddrClass::Global);
    }

    #[test]
    fn a_mask_of_no_bits_names_the_address_alone() {
        let host = Attached::of(&[("203.0.114.7", 0), ("2a01:e0a:1:2::5", 0)]);
        assert_eq!(
            class(&host, "203.0.114.7"),
            AddrClass::Blocked("host's own")
        );
        assert_eq!(class(&host, "1.1.1.1"), AddrClass::Global);
        assert_eq!(class(&host, "2606:4700::1111"), AddrClass::Global);
    }

    #[test]
    fn the_hosts_interfaces_are_read() {
        // Every host the tests run on has a loopback interface.
        let attached = Attached::read().unwrap();
        assert!(
            attached.is_own("127.0.0.1".parse().unwrap()),
            "{attached:?}"
        );
        // And each of its other addresses is refused by the proxy's check.
        for a in &attached.0 {
            assert!(
                matches!(classify_on_host(a.address), AddrClass::Blocked(_)),
                "{a:?}"
            );
        }
    }
}
