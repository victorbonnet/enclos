//! Ports for tests' own listeners, kept clear of enclos's proxy range.
//!
//! Linux's ephemeral range holds the proxy range, so a bind on port 0 can
//! land on a port a test sandbox's proxy wants, or one the engine refuses as
//! a service's. Whatever binds on port 0 in a test comes through here: Rust
//! through [`tcp_listener`] (or [`tcp_listener_free_at`] and
//! [`tcp_listener_kept_at`], for a port free at another address too) or
//! [`clear_of_proxies`], the stand-ins through
//! [`perl_listener`] or [`python_listener`], each with the same rule. A port
//! rejected stays held while the next is asked for, so the system gives
//! another; it is let go at the end.

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;

use crate::model::sandbox::{PORT_FIRST, PORT_LAST};

/// How many ports are tried before giving up.
const TRIES: usize = 64;

/// The first of what `next` gives, each with its port, whose port is outside
/// the proxy range. Panics after [`TRIES`].
pub(crate) fn clear_of_proxies<T>(next: impl FnMut() -> (T, u16)) -> T {
    try_clear_of_proxies(next)
        .unwrap_or_else(|| panic!("no port outside {PORT_FIRST} to {PORT_LAST} in {TRIES} tries"))
}

/// [`clear_of_proxies`], or `None` after [`TRIES`] ports inside the range.
fn try_clear_of_proxies<T>(mut next: impl FnMut() -> (T, u16)) -> Option<T> {
    let mut rejected = Vec::new();
    for _ in 0..TRIES {
        let (held, port) = next();
        if !(PORT_FIRST..=PORT_LAST).contains(&port) {
            return Some(held);
        }
        rejected.push(held);
    }
    None
}

/// A TCP listener at `address`, on a port the system chooses.
pub(crate) fn tcp_listener(address: impl Into<IpAddr>) -> TcpListener {
    let address = address.into();
    // The system's choice first. Should it keep to the proxy range (a host
    // whose ephemeral range is mostly inside it), ask for ports by number
    // from just above the range, which a test cannot be given by chance.
    try_clear_of_proxies(|| {
        let listener = TcpListener::bind((address, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    })
    .or_else(|| (PORT_LAST + 1..=u16::MAX).find_map(|port| TcpListener::bind((address, port)).ok()))
    .unwrap_or_else(|| panic!("no port outside {PORT_FIRST} to {PORT_LAST} to listen on"))
}

/// A TCP listener at `address`, as [`tcp_listener`] gives, on a port free at
/// `other` too. The port is chosen at `other`, then taken at `address`, not
/// the other way round: on Linux, a port the system gives `[::1]` may be one
/// another test holds on 127.0.0.1. The port is free at `other` when this
/// returns, and not held there; another test may bind it from then on: to
/// keep it, use [`tcp_listener_kept_at`].
pub(crate) fn tcp_listener_free_at(
    address: impl Into<IpAddr>,
    other: impl Into<IpAddr>,
) -> TcpListener {
    tcp_listener_kept_at(address, other).0
}

/// [`tcp_listener_free_at`], with the port at `other` [kept](Kept) from
/// every other bind until the caller lets it go.
pub(crate) fn tcp_listener_kept_at(
    address: impl Into<IpAddr>,
    other: impl Into<IpAddr>,
) -> (TcpListener, Kept) {
    let other = other.into();
    at_kept_port(address.into(), || keep(other))
}

/// A listener at `address` on the port of the first of what `next` keeps
/// that is free at `address` too, and that port, kept. Panics after
/// [`TRIES`].
fn at_kept_port(address: IpAddr, mut next: impl FnMut() -> Kept) -> (TcpListener, Kept) {
    let mut rejected = Vec::new();
    for _ in 0..TRIES {
        let kept = next();
        if let Ok(listener) = TcpListener::bind((address, kept.port())) {
            return (listener, kept);
        }
        rejected.push(kept);
    }
    panic!("no port free at {address} too in {TRIES} tries")
}

/// A port at an address that no other socket can bind until the test lets
/// it go with [`Kept::release`], held by a listener without `SO_REUSEADDR`.
/// Nothing binds beside it, the engine's probe included, so a test lets it
/// go just before such a bind.
///
/// A child another test starts meanwhile has a copy of each of this
/// process's sockets until it runs its program, `FD_CLOEXEC` or not, so a
/// socket closed here can stay held a moment longer. On Linux, a listener
/// whose port the system chose gives the port back when shut down for
/// reading, in every copy at once; elsewhere, and for a port asked for by
/// number, it is let go when the last copy is closed. Having never
/// connected, it leaves no `TIME-WAIT`.
#[must_use = "a port not kept may be taken by another test"]
pub(crate) struct Kept(TcpListener);

impl Kept {
    /// The port kept.
    pub(crate) fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    /// Let go of the port, now free to bind, and say at which address.
    pub(crate) fn release(self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        // Refused where a listener cannot be shut down (macOS): there, the
        // close that follows lets the port go.
        let _ = rustix::net::shutdown(&self.0, rustix::net::Shutdown::Read);
    }
}

/// A port at `address` [kept](Kept), outside the proxy range, that a bind
/// without `SO_REUSEADDR` could take: nothing there holds it, a socket that
/// shares it with `SO_REUSEADDR` or a connection in `TIME-WAIT` included,
/// though `TcpListener::bind` would bind beside either. The system chooses
/// it; should the system keep to the proxy range, one is asked for by number
/// from just above it, as [`tcp_listener`] does.
pub(crate) fn keep(address: impl Into<IpAddr>) -> Kept {
    let address = address.into();
    kept_as_the_system_chooses(address)
        .or_else(|| kept_by_number(address))
        .unwrap_or_else(|| panic!("no port outside {PORT_FIRST} to {PORT_LAST} to keep"))
}

/// A port at `address` [kept](Kept), bound on port 0 so the system chooses
/// it, outside the proxy range; `None` after [`TRIES`] inside it.
fn kept_as_the_system_chooses(address: IpAddr) -> Option<Kept> {
    try_clear_of_proxies(|| {
        let kept = Kept(listening((address, 0).into()).unwrap());
        let port = kept.port();
        (kept, port)
    })
}

/// The first port above the proxy range free at `address`, asked for by
/// number and [kept](Kept); `None` if none is free.
fn kept_by_number(address: IpAddr) -> Option<Kept> {
    (PORT_LAST + 1..=u16::MAX).find_map(|port| listening((address, port).into()).ok().map(Kept))
}

/// A listener at `addr` without `SO_REUSEADDR`.
fn listening(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = unshared_socket(addr);
    rustix::net::bind(&socket, &addr)?;
    rustix::net::listen(&socket, 1)?;
    Ok(TcpListener::from(socket))
}

/// The address family of `addr`.
fn family(addr: SocketAddr) -> rustix::net::AddressFamily {
    match addr {
        SocketAddr::V4(_) => rustix::net::AddressFamily::INET,
        SocketAddr::V6(_) => rustix::net::AddressFamily::INET6,
    }
}

/// A TCP socket for `addr`'s family, created with `FD_CLOEXEC` so that a
/// stand-in another test starts does not hold its port for as long as it
/// runs.
#[cfg(not(target_vendor = "apple"))]
fn unshared_socket(addr: SocketAddr) -> OwnedFd {
    rustix::net::socket_with(
        family(addr),
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap()
}

/// A TCP socket for `addr`'s family, created with `FD_CLOEXEC` so that a
/// stand-in another test starts does not hold its port for as long as it
/// runs.
#[cfg(target_vendor = "apple")]
fn unshared_socket(addr: SocketAddr) -> OwnedFd {
    let socket = rustix::net::socket(family(addr), rustix::net::SocketType::STREAM, None).unwrap();
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC).unwrap();
    socket
}

/// Perl defining `listener($address, $port, $reuse)`: a listening socket at
/// a packed address, on `$port` or else one the system chooses, shared with
/// `SO_REUSEPORT` when `$reuse` is true.
pub(crate) fn perl_listener() -> String {
    format!(
        r#"use Socket qw(:all);
sub clear {{ my ($next) = @_; my @rejected; for (1..{TRIES}) {{ my ($held, $port) = $next->(); return $held if $port < {PORT_FIRST} || $port > {PORT_LAST}; push @rejected, $held; }} die "no port outside {PORT_FIRST} to {PORT_LAST} in {TRIES} tries\n"; }}
sub listener {{ my ($at, $port, $reuse) = @_; my $s = clear(sub {{ socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!\n"; if ($reuse) {{ setsockopt($s, SOL_SOCKET, SO_REUSEPORT, 1) or die "setsockopt: $!\n"; }} bind($s, sockaddr_in($port // 0, $at)) or die "bind: $!\n"; ($s, (sockaddr_in(getsockname($s)))[0]) }}); listen($s, 1) or die "listen: $!\n"; $s }}
"#
    )
}

/// Python defining `listener()`: a listening socket at 127.0.0.1, on a port
/// the system chooses.
#[cfg(target_os = "linux")]
pub(crate) fn python_listener() -> String {
    format!(
        r#"import socket
def clear(next_one):
    rejected = []
    for _ in range({TRIES}):
        held, port = next_one()
        if not {PORT_FIRST} <= port <= {PORT_LAST}:
            return held
        rejected.append(held)
    raise SystemExit("no port outside {PORT_FIRST} to {PORT_LAST} in {TRIES} tries")
def bound():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    return s, s.getsockname()[1]
def listener():
    s = clear(bound)
    s.listen()
    return s
"#
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::process::Command;
    #[cfg(target_os = "linux")]
    use std::process::Output;

    use super::*;

    /// The ports a stand-in is given: the range's edges and middle first.
    const IN_RANGE_FIRST: [u16; 4] = [PORT_FIRST, 41500, PORT_LAST, PORT_FIRST - 1];

    /// Counts its drops, to show what is held while the next port is asked for.
    struct Held<'a>(&'a RefCell<usize>);

    impl Drop for Held<'_> {
        fn drop(&mut self) {
            *self.0.borrow_mut() += 1;
        }
    }

    #[test]
    fn a_port_in_the_range_is_held_while_the_next_is_asked_for_then_let_go() {
        let dropped = RefCell::new(0);
        let mut ports = IN_RANGE_FIRST.into_iter();
        let mut asked = 0;
        let held = clear_of_proxies(|| {
            assert_eq!(*dropped.borrow(), 0);
            asked += 1;
            (Held(&dropped), ports.next().unwrap())
        });
        assert_eq!(asked, 4);
        assert_eq!(*dropped.borrow(), 3);
        drop(held);
    }

    #[test]
    fn the_ports_next_to_the_range_are_outside_it() {
        for port in [PORT_FIRST - 1, PORT_LAST + 1] {
            assert_eq!(clear_of_proxies(|| (port, port)), port);
        }
    }

    #[test]
    #[should_panic(expected = "no port outside 41000 to 41999 in 64 tries")]
    fn a_source_of_nothing_but_the_range_fails_loudly() {
        clear_of_proxies(|| ((), PORT_FIRST));
    }

    #[test]
    fn a_listener_is_on_a_port_outside_the_range() {
        let listener = tcp_listener(Ipv4Addr::LOCALHOST);
        let port = listener.local_addr().unwrap().port();
        assert!(!(PORT_FIRST..=PORT_LAST).contains(&port), "{port}");
    }

    /// Whether `addr` binds without `SO_REUSEADDR`, as the engine's probe
    /// binds it, let go at once.
    fn binds_as_the_probe(addr: SocketAddr) -> bool {
        rustix::net::bind(unshared_socket(addr), &addr).is_ok()
    }

    #[test]
    fn a_port_held_at_the_address_is_passed_over() {
        // First a port kept at 127.0.0.1 that `[::1]` holds, then the system's.
        let first = keep(Ipv4Addr::LOCALHOST);
        let taken = first.port();
        let held = TcpListener::bind((Ipv6Addr::LOCALHOST, taken)).unwrap();
        assert_eq!(held.local_addr().unwrap().port(), taken);
        let mut first = Some(first);
        let (listener, kept) = at_kept_port(Ipv6Addr::LOCALHOST.into(), || {
            first.take().unwrap_or_else(|| keep(Ipv4Addr::LOCALHOST))
        });
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, taken);
        assert_eq!(kept.release(), (Ipv4Addr::LOCALHOST, port).into());
        drop(held);
    }

    /// The port kept at the other address stays free until the test lets it
    /// go: another test's bind meanwhile is refused, with `SO_REUSEADDR` as
    /// `TcpListener::bind` sets it, with it and never listening as a stand-in
    /// that listens later, or without it as the engine's probe. Let go, it
    /// binds without `SO_REUSEADDR`.
    #[test]
    fn the_port_kept_at_the_other_address_is_refused_to_other_binds_until_let_go() {
        let (listener, kept) = tcp_listener_kept_at(Ipv6Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, listener.local_addr().unwrap().port()));
        let refused = TcpListener::bind(at).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse, "{refused}");
        let sharing = unshared_socket(at);
        rustix::net::sockopt::set_socket_reuseaddr(&sharing, true).unwrap();
        let refused = rustix::net::bind(&sharing, &at).unwrap_err();
        assert_eq!(refused, rustix::io::Errno::ADDRINUSE);
        assert!(!binds_as_the_probe(at));
        assert_eq!(kept.release(), at);
        assert!(binds_as_the_probe(at));
    }

    /// A child another test starts has a copy of each of this process's
    /// sockets until it runs its program. The control: a listener closed
    /// here while such a copy is open still holds its port, as the socket
    /// that found a port free used to. A port the system chose, kept and let
    /// go, does not. Where the system gives only ports inside the proxy
    /// range, [`keep`] never keeps such a port, and that half is skipped;
    /// the next test covers the port it keeps instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_port_the_system_chose_kept_and_let_go_is_free_while_a_copy_is_open() {
        let closed = tcp_listener(Ipv4Addr::LOCALHOST);
        let at = closed.local_addr().unwrap();
        let copy = closed.try_clone().unwrap();
        drop(closed);
        assert!(!binds_as_the_probe(at), "the control");
        drop(copy);

        let Some(kept) = kept_as_the_system_chooses(Ipv4Addr::LOCALHOST.into()) else {
            eprintln!(
                "skipped: the system gave no port outside {PORT_FIRST} to {PORT_LAST} in {TRIES} tries"
            );
            return;
        };
        let copy = kept.0.try_clone().unwrap();
        let at = kept.release();
        assert!(binds_as_the_probe(at));
        drop(copy);
    }

    /// A port kept by number, as [`keep`] does where the system gives only
    /// ports inside the proxy range, is not given back on shutdown: let go
    /// while a copy is open, it stays held until that last copy is closed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_port_kept_by_number_and_let_go_is_held_until_its_last_copy_is_closed() {
        let kept = kept_by_number(Ipv4Addr::LOCALHOST.into())
            .unwrap_or_else(|| panic!("no port above {PORT_LAST} free to keep"));
        let copy = kept.0.try_clone().unwrap();
        let at = kept.release();
        assert!(at.port() > PORT_LAST, "{at}");
        assert!(!binds_as_the_probe(at), "held by the copy");
        drop(copy);
        assert!(binds_as_the_probe(at), "let go with the last copy");
    }

    #[cfg(target_os = "linux")]
    fn python(program: &str) -> Output {
        Command::new("/usr/bin/python3")
            .args(["-I", "-c", program])
            .output()
            .unwrap()
    }

    #[test]
    fn perl_takes_the_first_port_outside_the_range() {
        let ports = IN_RANGE_FIRST.map(|p| p.to_string()).join(", ");
        let out = Command::new("/usr/bin/perl")
            .args([
                "-e",
                &format!(
                    "{}my @ports = ({ports}); print clear(sub {{ my $p = shift @ports; ($p, $p) }});",
                    perl_listener()
                ),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, (PORT_FIRST - 1).to_string().as_bytes());
    }

    #[test]
    fn perl_fails_loudly_on_nothing_but_the_range() {
        let out = Command::new("/usr/bin/perl")
            .args([
                "-e",
                &format!("{}clear(sub {{ (0, {PORT_FIRST}) }});", perl_listener()),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("in 64 tries"), "{said}");
    }

    /// A real socket, sharing its port when asked: what the stand-ins use.
    #[test]
    fn a_perl_listener_says_a_port_outside_the_range() {
        let out = Command::new("/usr/bin/perl")
            .args([
                "-e",
                &format!(
                    "{}my $s = listener(INADDR_LOOPBACK, undef, 1); print((sockaddr_in(getsockname($s)))[0]);",
                    perl_listener()
                ),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let port: u16 = String::from_utf8_lossy(&out.stdout).parse().unwrap();
        assert!(!(PORT_FIRST..=PORT_LAST).contains(&port), "{port}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_takes_the_first_port_outside_the_range() {
        let ports = IN_RANGE_FIRST.map(|p| p.to_string()).join(", ");
        let out = python(&format!(
            "{}ports = iter([{ports}])\ndef offered():\n    p = next(ports)\n    return p, p\nprint(clear(offered), end='')\n",
            python_listener()
        ));
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, (PORT_FIRST - 1).to_string().as_bytes());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_fails_loudly_on_nothing_but_the_range() {
        let out = python(&format!(
            "{}clear(lambda: (0, {PORT_FIRST}))\n",
            python_listener()
        ));
        assert!(!out.status.success(), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("in 64 tries"), "{said}");
    }
}
