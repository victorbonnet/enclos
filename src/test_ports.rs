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

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};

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
/// The listener is held by a process of its own, the holder, never by this
/// one. A child another test starts has a copy of each of this process's
/// descriptors until it runs its program, `FD_CLOEXEC` or not, and on macOS
/// one may keep a descriptor for as long as it runs, if it starts between a
/// socket's creation and the `FD_CLOEXEC` set after it. Where a listener
/// cannot be shut down (macOS), any such copy would hold the port after the
/// test let it go. The holder starts nothing, so its listener has no copy:
/// let go, the holder is ended and reaped, and its port goes with it. Having
/// never connected, the listener leaves no `TIME-WAIT`.
#[must_use = "a port not kept may be taken by another test"]
pub(crate) struct Kept {
    holder: Child,
    at: SocketAddr,
}

impl Kept {
    /// The port kept.
    pub(crate) fn port(&self) -> u16 {
        self.at.port()
    }

    /// Let go of the port, free to bind once this returns, and say at which
    /// address. Panics if the holder ended before: the port was not kept.
    pub(crate) fn release(mut self) -> SocketAddr {
        let at = self.at;
        if let Some(status) = self.holder.try_wait().unwrap() {
            panic!("the holder of {at} ended before it was let go: {status}");
        }
        drop(self);
        at
    }
}

impl Drop for Kept {
    /// Ends the holder and waits for it: a process's descriptors are closed
    /// before it can be waited for, so its listener is closed on return.
    fn drop(&mut self) {
        let _ = self.holder.kill();
        let _ = self.holder.wait();
    }
}

/// A port at `address` [kept](Kept), outside the proxy range, that a bind
/// without `SO_REUSEADDR` could take: nothing there holds it, a socket that
/// shares it with `SO_REUSEADDR` or a connection in `TIME-WAIT` included,
/// though `TcpListener::bind` would bind beside either. The system chooses
/// it; should the system keep to the proxy range, one is asked for by number
/// from just above it, as [`tcp_listener`] does.
pub(crate) fn keep(address: impl Into<IpAddr>) -> Kept {
    kept(address.into(), false)
}

/// A port at `address` [kept](Kept) by a holder started here, which binds
/// as [`keep`] says, asking for one by number from the start if `by_number`.
fn kept(address: IpAddr, by_number: bool) -> Kept {
    let family = if address.is_ipv6() { "6" } else { "4" };
    let mut holder = Command::new("/usr/bin/perl")
        .args(["-e", &holder(), family, &address.to_string()])
        .arg(if by_number { "1" } else { "0" })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    BufReader::new(holder.stdout.take().unwrap())
        .read_line(&mut said)
        .unwrap();
    match said.trim().parse() {
        Ok(port) => Kept {
            holder,
            at: (address, port).into(),
        },
        Err(_) => {
            let out = holder.wait_with_output().unwrap();
            panic!(
                "no port kept at {address}: {}",
                String::from_utf8_lossy(&out.stderr)
            )
        }
    }
}

/// Perl for the holder of a [kept](Kept) port, given the address family
/// (`4` or `6`), the address and whether to ask by number. It listens
/// without `SO_REUSEADDR` on a port outside the proxy range, as [`keep`]
/// says, prints it, and holds it until ended, or until its input closes,
/// should the test process end first.
fn holder() -> String {
    let above = u16::MAX - PORT_LAST;
    format!(
        r#"use Socket qw(:all);
my ($six, $host, $by_number) = @ARGV;
my $family = $six == 6 ? AF_INET6 : AF_INET;
my $ip = inet_pton($family, $host) // die "not an address: $host\n";
sub at {{ my ($port) = @_; socket(my $s, $family, SOCK_STREAM, 0) or die "socket: $!\n"; bind($s, $six == 6 ? pack_sockaddr_in6($port, $ip) : pack_sockaddr_in($port, $ip)) or return; listen($s, 1) or die "listen: $!\n"; $s }}
sub port {{ my ($s) = @_; my $name = getsockname($s); ($six == 6 ? unpack_sockaddr_in6($name) : unpack_sockaddr_in($name))[0] }}
my ($kept, @rejected);
unless ($by_number) {{ for (1..{TRIES}) {{ my $s = at(0) or die "bind: $!\n"; my $p = port($s); if ($p < {PORT_FIRST} || $p > {PORT_LAST}) {{ $kept = $s; last }} push @rejected, $s; }} }}
unless ($kept) {{ for my $p ({PORT_LAST} + 1 .. {PORT_LAST} + {above}) {{ $kept = at($p) and last; }} }}
$kept or die "no port outside {PORT_FIRST} to {PORT_LAST} to keep\n";
@rejected = ();
$| = 1;
print port($kept), "\n";
sysread(STDIN, my $nothing, 1);
"#
    )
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

    /// Why a [kept](Kept) port is not held here: a listener closed here while
    /// a copy of it is open, as a child another test starts has one, still
    /// holds its port until that copy is closed.
    #[test]
    fn a_listener_closed_here_while_a_copy_is_open_still_holds_its_port() {
        let closed = tcp_listener(Ipv4Addr::LOCALHOST);
        let at = closed.local_addr().unwrap();
        let copy = closed.try_clone().unwrap();
        drop(closed);
        assert!(!binds_as_the_probe(at), "held by the copy");
        drop(copy);
    }

    /// A port kept by number, as [`keep`] does where the system gives only
    /// ports inside the proxy range, is above the range, refused to the
    /// probe's bind while kept, and binds once let go.
    #[test]
    fn a_port_kept_by_number_is_above_the_range_and_held_until_let_go() {
        let kept = kept(Ipv4Addr::LOCALHOST.into(), true);
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, kept.port()));
        assert!(at.port() > PORT_LAST, "{at}");
        assert!(!binds_as_the_probe(at), "held while kept");
        assert_eq!(kept.release(), at);
        assert!(binds_as_the_probe(at), "let go");
    }

    /// A holder that ended before the test let its port go did not keep it
    /// all along: letting go says so rather than pass for a kept port.
    #[test]
    #[should_panic(expected = "ended before it was let go")]
    fn letting_go_of_a_port_whose_holder_ended_fails_loudly() {
        let mut kept = keep(Ipv4Addr::LOCALHOST);
        kept.holder.kill().unwrap();
        kept.holder.wait().unwrap();
        kept.release();
    }

    /// A port kept at `[::1]` is refused there while kept and binds once
    /// let go.
    #[test]
    fn a_port_kept_at_ipv6_loopback_is_held_until_let_go() {
        if !binds_as_the_probe(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))) {
            eprintln!("skipped: no IPv6 loopback");
            return;
        }
        let kept = keep(Ipv6Addr::LOCALHOST);
        let at = SocketAddr::from((Ipv6Addr::LOCALHOST, kept.port()));
        assert!(!(PORT_FIRST..=PORT_LAST).contains(&at.port()), "{at}");
        assert!(!binds_as_the_probe(at), "held while kept");
        assert_eq!(kept.release(), at);
        assert!(binds_as_the_probe(at), "let go");
    }

    /// The inode of the socket listening at `at`, an IPv4 address, as
    /// `/proc/net/tcp` lists it.
    #[cfg(target_os = "linux")]
    fn listening_inode(at: SocketAddr) -> u64 {
        let IpAddr::V4(ip) = at.ip() else {
            panic!("{at} is not IPv4")
        };
        let local = format!("{:08X}:{:04X}", u32::from_ne_bytes(ip.octets()), at.port());
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        table
            .lines()
            .skip(1)
            .find_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                // `0A` is LISTEN; the tenth field is the socket's inode.
                (fields[1] == local && fields[3] == "0A").then(|| fields[9].parse().unwrap())
            })
            .unwrap_or_else(|| panic!("nothing listens at {at}"))
    }

    /// The inodes of the sockets this process has a descriptor for.
    #[cfg(target_os = "linux")]
    fn sockets_held_here() -> std::collections::HashSet<u64> {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter_map(|link| {
                link.to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse()
                    .ok()
            })
            .collect()
    }

    /// A child another test starts has a copy of each of this process's
    /// descriptors until it runs its program, and where a listener cannot be
    /// shut down (macOS) a copy holds its port until it is closed: a port
    /// held here could stay held after it is let go. The port kept is held
    /// by no descriptor of this process, so no such copy holds it. The
    /// control: a listener of this process is seen among its descriptors.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_port_kept_is_held_by_no_descriptor_of_this_process() {
        let control = tcp_listener(Ipv4Addr::LOCALHOST);
        let here = listening_inode(control.local_addr().unwrap());
        assert!(sockets_held_here().contains(&here), "the control");

        let kept = keep(Ipv4Addr::LOCALHOST);
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, kept.port()));
        let holder = listening_inode(at);
        assert!(!sockets_held_here().contains(&holder), "{at} is held here");
        assert_eq!(kept.release(), at);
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
