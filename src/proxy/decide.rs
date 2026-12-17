//! The proxy's decisions, as pure functions (ADRs 0007, 0017): whether a
//! destination is on the allowlist, and which of its resolved addresses may
//! be connected to.

use std::net::IpAddr;

use crate::model::net::Reason;
use crate::model::policy::Policy;
use crate::net::addr::AddrClass;
use crate::net::host::{AllowEntry, normalize_host};

/// A destination as the client asked for it, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// A lowercase host name, or an IP address in its usual text form.
    pub host: String,
    pub ip: Option<IpAddr>,
    pub port: u16,
}

impl Destination {
    /// A policy request names one host and port, with 443 implied.
    pub(crate) fn parse_target(target: &str) -> Option<Destination> {
        let (host, port) = crate::net::host::split_port(target.trim()).ok()?;
        Self::parse(host, port).ok()
    }

    pub fn parse(host: &str, port: u16) -> Result<Destination, Reason> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Destination {
                host: ip.to_string(),
                ip: Some(ip),
                port,
            });
        }
        let host = normalize_host(host).map_err(|_| Reason::BadRequest)?;
        Ok(Destination {
            host,
            ip: None,
            port,
        })
    }
}

/// Whether the policy lets the sandbox reach `dest`: in public mode any
/// destination on a web port, or on any port when the policy opens them all
/// (ADR 0058), and in either mode what the allowlist lists. Its addresses
/// are checked after this, the same way in both modes.
pub fn allowed(policy: &Policy, dest: &Destination) -> bool {
    let public = policy
        .net
        .public_reach()
        .is_some_and(|ports| ports.open(dest.port));
    public
        || policy
            .net
            .allow
            .iter()
            .filter_map(|entry| AllowEntry::parse(entry).ok())
            .any(|entry| entry.matches(&dest.host, dest.port))
}

/// The addresses the proxy may connect to, in the order given: global ones,
/// and private ones only when the policy opts in for this host. When none
/// remains, why.
pub fn validated(
    policy: &Policy,
    dest: &Destination,
    resolved: &[IpAddr],
    classify: fn(IpAddr) -> AddrClass,
) -> Result<Vec<IpAddr>, Reason> {
    let opted_in = policy.net.private.contains(&dest.host);
    let mut saw_private = false;
    let ok: Vec<IpAddr> = resolved
        .iter()
        .copied()
        .filter(|ip| match classify(*ip) {
            AddrClass::Global => true,
            AddrClass::Private => {
                saw_private = true;
                opted_in
            }
            AddrClass::Blocked(_) => false,
        })
        .collect();
    match (ok.is_empty(), saw_private) {
        (false, _) => Ok(ok),
        (true, true) => Err(Reason::PrivateAddress),
        (true, false) => Err(Reason::BlockedAddress),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::policy::NetMode;
    use crate::net::addr::classify;

    fn policy(allow: &[&str], private: &[&str]) -> Policy {
        let mut p = Policy::default();
        p.net.allow = allow.iter().map(|s| s.to_string()).collect();
        p.net.private = private.iter().map(|s| s.to_string()).collect();
        p
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn only_listed_destinations_and_ports_are_allowed() {
        let p = policy(
            &[
                "api.example.com",
                "*.cdn.example.net",
                "files.example.org:8443",
            ],
            &[],
        );
        let dest = |h: &str, port| Destination::parse(h, port).unwrap();
        assert!(allowed(&p, &dest("API.example.com.", 443)));
        assert!(allowed(&p, &dest("a.cdn.example.net", 443)));
        assert!(allowed(&p, &dest("files.example.org", 8443)));
        assert!(!allowed(&p, &dest("api.example.com", 80)));
        assert!(!allowed(&p, &dest("evil.example.com", 443)));
        assert!(!allowed(&p, &dest("cdn.example.net", 443)));
    }

    #[test]
    fn public_mode_opens_the_web_ports_to_any_destination_and_no_more() {
        let mut p = policy(&["files.example.org:8443"], &[]);
        p.net.mode = NetMode::Public;
        let dest = |h: &str, port| Destination::parse(h, port).unwrap();
        assert!(allowed(&p, &dest("weather.example.com", 443)));
        assert!(allowed(&p, &dest("weather.example.com", 80)));
        assert!(allowed(&p, &dest("93.184.216.34", 443)));
        assert!(!allowed(&p, &dest("weather.example.com", 22)));
        assert!(allowed(&p, &dest("files.example.org", 8443)));
        // Its addresses are still checked: never loopback or metadata, and
        // private ones only with the opt-in, which needs the allowlist.
        let any = dest("rebind.example.com", 443);
        assert_eq!(
            validated(&p, &any, &ips(&["127.0.0.1", "169.254.169.254"]), classify),
            Err(Reason::BlockedAddress)
        );
        assert_eq!(
            validated(&p, &any, &ips(&["192.168.1.20"]), classify),
            Err(Reason::PrivateAddress)
        );
    }

    #[test]
    fn public_mode_on_every_port_opens_any_port_and_still_checks_addresses() {
        let mut p = policy(&[], &[]);
        p.net.mode = NetMode::Public;
        p.net.public_ports = crate::model::policy::PublicPorts::Any;
        let dest = |h: &str, port| Destination::parse(h, port).unwrap();
        assert!(allowed(&p, &dest("weather.example.com", 443)));
        assert!(allowed(&p, &dest("git.example.com", 22)));
        assert!(allowed(&p, &dest("files.example.org", 8443)));
        let any = dest("rebind.example.com", 22);
        assert_eq!(
            validated(&p, &any, &ips(&["127.0.0.1", "169.254.169.254"]), classify),
            Err(Reason::BlockedAddress)
        );
        assert_eq!(
            validated(&p, &any, &ips(&["192.168.1.20"]), classify),
            Err(Reason::PrivateAddress)
        );
        // An address literal too: what the IPv6 loopback probe asks for when
        // every port is open, which the proxy still refuses.
        let literal = dest("127.0.0.1", 8443);
        assert!(allowed(&p, &literal));
        assert_eq!(
            validated(&p, &literal, &ips(&["127.0.0.1"]), classify),
            Err(Reason::BlockedAddress)
        );
        // In allowlist mode the setting opens nothing.
        p.net.mode = NetMode::Allowlist;
        assert!(!allowed(&p, &dest("git.example.com", 22)));
    }

    #[test]
    fn a_name_resolving_to_blocked_addresses_is_refused() {
        let p = policy(&["rebind.example.com"], &[]);
        let dest = Destination::parse("rebind.example.com", 443).unwrap();
        let blocked = ips(&["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"]);
        assert_eq!(
            validated(&p, &dest, &blocked, classify),
            Err(Reason::BlockedAddress)
        );
        // Mixed answers keep only the global addresses, in order.
        let mixed = ips(&["127.0.0.1", "93.184.216.34", "10.0.0.1", "2606:4700::1111"]);
        assert_eq!(
            validated(&p, &dest, &mixed, classify),
            Ok(ips(&["93.184.216.34", "2606:4700::1111"]))
        );
    }

    #[test]
    fn private_answers_need_the_opt_in_for_that_host() {
        let dest = Destination::parse("printer.lan", 443).unwrap();
        let answer = ips(&["192.168.1.20"]);
        let without = policy(&["printer.lan"], &[]);
        assert_eq!(
            validated(&without, &dest, &answer, classify),
            Err(Reason::PrivateAddress)
        );
        let with = policy(&["printer.lan"], &["printer.lan"]);
        assert_eq!(
            validated(&with, &dest, &answer, classify),
            Ok(answer.clone())
        );
        // The opt-in never unlocks loopback.
        assert_eq!(
            validated(&with, &dest, &ips(&["127.0.0.1"]), classify),
            Err(Reason::BlockedAddress)
        );
    }
}
