//! A connection once it is open: the bytes each way, how long it may stay
//! quiet, and a tunnel's server name check (design §6).

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::hello::{self, FirstBytes};
use super::stream::Stream;
use crate::model::net::{NameSeen, Reason};

/// Runs `$call`, a step of a relay on `$stream` (a read, a write or a
/// shutdown). Test builds also record its start and end in the [`probe`]
/// trace installed on the thread, if any; other builds only run it.
#[cfg(test)]
macro_rules! traced {
    ($role:expr, $op:expr, $stream:expr, $call:expr) => {{
        let started = probe::start($role, probe::side_of($stream), $op);
        let result = $call;
        probe::end(started, &result);
        result
    }};
}

#[cfg(not(test))]
macro_rules! traced {
    ($role:expr, $op:expr, $stream:expr, $call:expr) => {
        $call
    };
}

/// Whether this relay runs as it did before it told a half-closed client
/// it was done writing and read from the client in [`READ_SLICE`]s: only
/// in test builds, under the half-closed client probe's baseline
/// ([`probe::Variant::Baseline`]). Every other relay runs as production.
#[cfg(test)]
fn as_before() -> bool {
    probe::baseline()
}

#[cfg(not(test))]
fn as_before() -> bool {
    false
}

/// What a relay moved, whether the proxy ended it for the idle limit, and
/// what the server name check made of the tunnel.
pub(super) struct Relayed {
    pub(super) up: u64,
    pub(super) down: u64,
    pub(super) went_idle: bool,
    pub(super) checked: Option<Checked>,
}

/// The server name check of a tunnel (design §6): the host it was opened
/// for, and the client's first bytes so far.
pub(super) struct NameCheck {
    pub(super) host: String,
    pub(super) held: Vec<u8>,
}

/// What the server name check made of a tunnel's first bytes, and why it
/// closed the tunnel, when it did.
pub(super) struct Checked {
    pub(super) seen: NameSeen,
    pub(super) refused: Option<Reason>,
}

impl Checked {
    /// What `hello`, read from the client's first bytes, says about a
    /// tunnel opened for `host`; none while it is incomplete.
    fn of(hello: FirstBytes, host: &str) -> Option<Checked> {
        let checked = |seen, refused| Some(Checked { seen, refused });
        match hello {
            FirstBytes::Incomplete { .. } => None,
            FirstBytes::NotTls => checked(NameSeen::NotTls, None),
            FirstBytes::Unreadable => checked(NameSeen::Unreadable, Some(Reason::HelloUnreadable)),
            // Compared whether or not the hello carries ECH: browsers send
            // an ECH extension of no use (GREASE) with the name they ask for.
            FirstBytes::ClientHello {
                server_name: Some(name),
                ..
            } if hello::same_host(&name, host) => {
                checked(NameSeen::Name(NameSeen::shown(&name)), None)
            }
            // Under ECH the name shown is the public name of the server
            // that decrypts the real one: the name asked for cannot be
            // compared, so the tunnel is closed, as one that only claims ECH
            // to skip the check is (design §6).
            FirstBytes::ClientHello {
                server_name,
                encrypted: true,
            } => checked(
                NameSeen::Encrypted {
                    public: server_name.as_deref().map(NameSeen::shown),
                },
                Some(Reason::EncryptedHello),
            ),
            FirstBytes::ClientHello {
                server_name: Some(name),
                ..
            } => checked(
                NameSeen::Name(NameSeen::shown(&name)),
                Some(Reason::NameMismatch),
            ),
            // A client names no server for an address, and a tunnel opened
            // for a host name that names none would reach whichever site the
            // address serves by default (design §6).
            FirstBytes::ClientHello {
                server_name: None, ..
            } => checked(
                NameSeen::NoName,
                (!is_address(host)).then_some(Reason::NoServerName),
            ),
        }
    }
}

/// Whether a tunnel's host is an address (`10.1.2.3`, `[::1]`), for which
/// a client names no server, rather than a host name.
fn is_address(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// How long a tunnel's first bytes may take to show what server it asks
/// for, however they trickle in: a ClientHello comes as the connection
/// opens, and a client that keeps sending a byte now and then must not hold
/// the check open, its bytes and its log record, for days.
const HELLO_WAIT: Duration = Duration::from_secs(30);

/// The longest one read from the client waits before the copy up looks
/// again at the idle limit, the check's deadline and whether the copy down
/// ended. Neither limit changes: a read that comes back empty only lets the
/// loop wait again for what is left of them. The relay ends the client side
/// once the copy down ends, which should wake that read, but macOS can leave
/// a read blocked on a client that is already done (the half-closed client
/// probe, `proxy::tests::halfclose_probe`), and the relay waits for the copy
/// up before it returns.
const READ_SLICE: Duration = Duration::from_millis(250);

/// Which way a copy goes: up, from the client, whose reads wait at most
/// [`READ_SLICE`] each and stop waiting once the copy down ended; or down,
/// to it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Up,
    Down,
}

/// When bytes last moved through a connection, either way, as both copies
/// of a relay see it, whether one of them closed it for the idle limit, and
/// whether the copy down ended.
struct Activity {
    start: Instant,
    /// Milliseconds from `start` to the last move.
    last: AtomicU64,
    went_idle: AtomicBool,
    down_ended: AtomicBool,
}

impl Activity {
    fn new() -> Activity {
        Activity {
            start: Instant::now(),
            last: AtomicU64::new(0),
            went_idle: AtomicBool::new(false),
            down_ended: AtomicBool::new(false),
        }
    }

    /// The copy down ended: the relay is ending, and the copy up has
    /// nothing more to wait for.
    fn end_down(&self) {
        self.down_ended.store(true, Ordering::Relaxed);
    }

    fn down_ended(&self) -> bool {
        self.down_ended.load(Ordering::Relaxed)
    }

    fn moved(&self) {
        let at = self.start.elapsed().as_millis() as u64;
        self.last.fetch_max(at, Ordering::Relaxed);
    }

    /// How long nothing has moved.
    fn quiet(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }

    fn close_idle(&self) {
        self.went_idle.store(true, Ordering::Relaxed);
    }

    fn went_idle(&self) -> bool {
        self.went_idle.load(Ordering::Relaxed)
    }
}

/// Copies bytes both ways. When the client is done, the server is told so
/// and may still answer; when the server is done, the client is told so and
/// the connection ends, without waiting on a client still sending; when
/// it hits the idle limit, both sides are closed, and a client that got no
/// byte back is first sent `unanswered`, when given. At most `room` bytes
/// go up, when given.
///
/// With `check`, the client's bytes go up only once its first ones show
/// what server it asks for, and not at all when the check refuses them or
/// never decides: both sides are then closed. A client done before it sent
/// anything is as any client done. The server's bytes come down from the
/// start, so a protocol in which the server speaks first works.
pub(super) fn relay(
    client: &Stream,
    upstream: &Stream,
    limit: Duration,
    unanswered: Option<&str>,
    room: Option<u64>,
    check: Option<NameCheck>,
) -> Relayed {
    #[cfg(test)]
    let trace = probe::Relay::begin(client, upstream);
    let activity = Activity::new();
    thread::scope(|s| {
        let up = thread::Builder::new().spawn_scoped(s, || {
            #[cfg(test)]
            let _trace = trace.enter();
            // Whether the client's bytes go on up, and whether the client
            // was done before the check could see anything.
            let (checked, mut moved, go_on, done) = match check {
                None => (None, 0, true, false),
                Some(check) => {
                    match check_name(client, upstream, check, &activity, limit, HELLO_WAIT) {
                        Held::Decided {
                            checked,
                            sent,
                            passed,
                        } => {
                            let go_on = passed && checked.refused.is_none();
                            (Some(checked), sent, go_on, false)
                        }
                        Held::ClientDone => (None, 0, false, true),
                        Held::Stopped { held } => {
                            let checked = held.then_some(Checked {
                                seen: NameSeen::Incomplete,
                                refused: None,
                            });
                            (checked, 0, false, false)
                        }
                    }
                }
            };
            if go_on {
                moved += copy(client, upstream, &activity, limit, room, Way::Up);
            }
            // The server is told the client is done, and may still answer,
            // unless the proxy ends the tunnel.
            let refused = !(go_on || done);
            let how = if activity.went_idle() || refused {
                Shutdown::Both
            } else {
                Shutdown::Write
            };
            let _ = traced!(
                "relay:up",
                probe::shutdown_op(how),
                upstream,
                upstream.shutdown(how)
            );
            if refused {
                // Ends the copy down too: nothing of this tunnel goes on. An
                // idle one is ended below, once a plain-HTTP client was told.
                let _ = traced!(
                    "relay:up",
                    "shutdown(Both)",
                    client,
                    client.shutdown(Shutdown::Both)
                );
            }
            (moved, checked)
        });
        let down = match up {
            Ok(_) => copy(upstream, client, &activity, limit, None, Way::Down),
            Err(_) => 0,
        };
        // The copy up stops waiting on the client at its next look.
        activity.end_down();
        // Nothing went down yet, so the client's send buffer is empty and
        // this short answer does not wait on the client.
        if let Some(answer) = unanswered
            && down == 0
            && activity.went_idle()
        {
            let _ = (&*client).write_all(answer.as_bytes());
        }
        // Tells the client the relay is done writing, before closing it:
        // macOS can leave a client that half-closed its own side with no
        // end of file from the shutdown both ways alone.
        if !as_before() {
            let _ = traced!(
                "relay",
                "shutdown(Write)",
                client,
                client.shutdown(Shutdown::Write)
            );
        }
        // Ends the client side too, which also ends the copy reading it.
        let _ = traced!(
            "relay",
            "shutdown(Both)",
            client,
            client.shutdown(Shutdown::Both)
        );
        #[cfg(test)]
        let joining = probe::start("relay", probe::Side::Neither, "join(up)");
        let (up, checked) = match up {
            Err(_) => (0, None),
            Ok(up) => up.join().unwrap_or_else(|_| {
                eprintln!("enclos proxy: the copy of a tunnel's bytes to its server failed");
                (0, None)
            }),
        };
        #[cfg(test)]
        probe::end(joining, &up);
        let relayed = Relayed {
            up,
            down,
            went_idle: activity.went_idle(),
            checked,
        };
        #[cfg(test)]
        trace.end(&relayed);
        relayed
    })
}

/// How the server name check of a tunnel ended.
enum Held {
    /// It decided: what it made of the first bytes, how many of them went
    /// up, and whether all that were to go did.
    Decided {
        checked: Checked,
        sent: u64,
        passed: bool,
    },
    /// The client was done before it sent anything.
    ClientDone,
    /// The client stopped, failed or went idle first; `held` says whether
    /// it had sent anything, none of which went up.
    Stopped { held: bool },
}

/// Reads the client's first bytes until they show what server it asks
/// for, or [`hello::MAX_HELLO`] of them do not, and sends them upstream
/// unless the check refuses them; stopped, as idle, at `deadline` (the
/// proxy's is [`HELLO_WAIT`]) whatever moved. Each read waits at most
/// [`READ_SLICE`]; once the copy down ended, the first that finds nothing
/// stops the check, as the client's end does.
fn check_name(
    mut client: &Stream,
    upstream: &Stream,
    check: NameCheck,
    activity: &Activity,
    limit: Duration,
    deadline: Duration,
) -> Held {
    let NameCheck { host, mut held } = check;
    let began = Instant::now();
    let mut buf = [0u8; 16 * 1024];
    // Read again only once as many bytes as it waits for have come.
    let mut needed = 0;
    loop {
        if held.len() >= needed {
            let hello = match hello::parse(&held) {
                // One that would need more than the most held is unreadable
                // now, not once that much came.
                FirstBytes::Incomplete { needed }
                    if needed > hello::MAX_HELLO || held.len() >= hello::MAX_HELLO =>
                {
                    FirstBytes::Unreadable
                }
                FirstBytes::Incomplete { needed: more } => {
                    needed = more;
                    FirstBytes::Incomplete { needed: more }
                }
                hello => hello,
            };
            if let Some(checked) = Checked::of(hello, &host) {
                let mut sent = 0;
                let mut passed = true;
                if checked.refused.is_none()
                    && let Err(e) = write_counted(upstream, &held, activity, &mut sent)
                {
                    // As in `copy`: a write that times out is a server that
                    // stopped reading.
                    if timed_out(&e) {
                        activity.close_idle();
                    }
                    passed = false;
                }
                return Held::Decided {
                    checked,
                    sent,
                    passed,
                };
            }
        }
        let stopped = Held::Stopped {
            held: !held.is_empty(),
        };
        let quiet = activity.quiet();
        let left = deadline.saturating_sub(began.elapsed());
        if quiet >= limit || left.is_zero() {
            activity.close_idle();
            #[cfg(test)]
            probe::note(
                "check_name",
                probe::side_of(client),
                "idle",
                format!("quiet={quiet:?} left={left:?}"),
            );
            return stopped;
        }
        let before = as_before();
        // As `copy` waits: at most until the connection would turn idle, and
        // never past the check's own deadline, nor longer than a slice.
        let mut wait = (limit - quiet).min(left);
        if !before {
            wait = wait.min(READ_SLICE);
        }
        let waits = client.set_read_timeout(Some(wait));
        #[cfg(test)]
        if let Err(e) = &waits {
            probe::note(
                "check_name",
                probe::side_of(client),
                "set_read_timeout",
                format!("{e:?}"),
            );
        }
        if let Err(e) = waits
            && e.kind() != io::ErrorKind::InvalidInput
        {
            eprintln!("enclos proxy: cannot wait on the client of a tunnel to {host}: {e}");
            return stopped;
        }
        // No more than the most it holds.
        let room = hello::MAX_HELLO
            .saturating_sub(held.len())
            .clamp(1, buf.len());
        match traced!("check_name", "read", client, client.read(&mut buf[..room])) {
            Ok(0) if held.is_empty() => return Held::ClientDone,
            Ok(0) => return stopped,
            Ok(read) => {
                activity.moved();
                held.extend_from_slice(&buf[..read]);
            }
            // Nothing to read and the relay is ending: stops waiting, as
            // at the end the relay gives the client side.
            Err(e) if timed_out(&e) && !before && activity.down_ended() => {
                #[cfg(test)]
                probe::note(
                    "check_name",
                    probe::side_of(client),
                    "down ended",
                    format!("held={}", held.len()),
                );
                return if held.is_empty() {
                    Held::ClientDone
                } else {
                    stopped
                };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted || timed_out(&e) => {}
            Err(e) => {
                if !matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) {
                    eprintln!("enclos proxy: lost the client of a tunnel to {host}: {e}");
                }
                return stopped;
            }
        }
    }
}

/// Copies until the reader ends, either side fails, or the connection hits
/// the idle limit: nothing moved either way for `limit`, or `to` read
/// nothing for that long. Returns the bytes that reached `to`, also when an
/// error, such as a reset, ended it.
///
/// With `room`, only that many bytes reach `to`. Once `from` sends more, a
/// plain-HTTP client's second request, which could name another site on the
/// same address, `to` is told the client is done, and still answers the
/// first; what `from` sends from then on is read and dropped, and is no
/// activity. Read, so that closing `from` later does not reset it and lose
/// the answer on its way.
///
/// Up, from the client, each read waits at most [`READ_SLICE`]; once the
/// copy down ended, the first that finds nothing ends the copy, as the
/// client's end does.
fn copy(
    mut from: &Stream,
    to: &Stream,
    activity: &Activity,
    limit: Duration,
    mut room: Option<u64>,
    way: Way,
) -> u64 {
    let sliced = way == Way::Up && !as_before();
    let mut buf = [0u8; 16 * 1024];
    let mut moved = 0;
    // Whether `to` was told the client is done.
    let mut told = false;
    loop {
        let quiet = activity.quiet();
        if quiet >= limit {
            activity.close_idle();
            #[cfg(test)]
            probe::note(
                "copy",
                probe::side_of(from),
                "idle",
                format!("quiet={quiet:?}"),
            );
            return moved;
        }
        // Waits at most until the connection would turn idle; if the other
        // copy moved bytes meanwhile, the next turn of the loop waits again.
        // Up, no longer than a slice either.
        // macOS refuses the option once the connection is closed both ways
        // (EINVAL), while what it received can still be read, and a read
        // then cannot wait: stopping here would lose a server's answer.
        let mut wait = limit - quiet;
        if sliced {
            wait = wait.min(READ_SLICE);
        }
        let waits = from.set_read_timeout(Some(wait));
        #[cfg(test)]
        if let Err(e) = &waits {
            probe::note(
                "copy",
                probe::side_of(from),
                "set_read_timeout",
                format!("{e:?}"),
            );
        }
        if let Err(e) = waits
            && e.kind() != io::ErrorKind::InvalidInput
        {
            return moved;
        }
        match traced!("copy", "read", from, from.read(&mut buf)) {
            Ok(0) => return moved,
            Ok(read) => {
                let n = match &mut room {
                    Some(room) => {
                        let n = read.min(usize::try_from(*room).unwrap_or(usize::MAX));
                        *room -= n as u64;
                        n
                    }
                    None => read,
                };
                if n > 0 {
                    activity.moved();
                    if let Err(e) = write_counted(to, &buf[..n], activity, &mut moved) {
                        // A write times out after the limit: `to` stopped reading.
                        if timed_out(&e) {
                            activity.close_idle();
                        }
                        return moved;
                    }
                }
                if n < read && !told {
                    let _ = traced!("copy", "shutdown(Write)", to, to.shutdown(Shutdown::Write));
                    told = true;
                }
            }
            // Nothing to read and the relay is ending: stops waiting.
            Err(e) if timed_out(&e) && sliced && activity.down_ended() => {
                #[cfg(test)]
                probe::note(
                    "copy",
                    probe::side_of(from),
                    "down ended",
                    format!("moved={moved}"),
                );
                return moved;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted || timed_out(&e) => {}
            Err(_) => return moved,
        }
    }
}

/// Writes all of `buf`, adding to `moved` what each write sent, so a write
/// cut short still counts what got through. Each write is activity, so the
/// other copy does not count the time a slow write took as quiet.
fn write_counted(
    mut to: &Stream,
    mut buf: &[u8],
    activity: &Activity,
    moved: &mut u64,
) -> io::Result<()> {
    while !buf.is_empty() {
        match traced!("write_counted", "write", to, to.write(buf)) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                *moved += n as u64;
                activity.moved();
                buf = &buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether a read or write failed only because its timeout passed.
fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Test builds only: a trace of what a relay does, step by step, and the
/// switch for the half-closed client probe's baseline
/// (`proxy::tests::halfclose_probe`). A relay is traced only when the
/// thread that calls it installed a trace with [`probe::install`]; the
/// relay passes it on to its copy up. Every other relay, in production and
/// in every other test, runs as production does.
#[cfg(test)]
pub(super) mod probe {
    use std::cell::RefCell;
    use std::fmt::Debug;
    use std::net::Shutdown;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{Relayed, Stream};

    /// How the relay ends its client, and how long its reads from the
    /// client wait.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::proxy) enum Variant {
        /// As the relay was before the half-closed client fix: at its end,
        /// it shuts the client down both ways only, and each read from the
        /// client waits all that is left of the idle limit or the check's
        /// deadline, whether or not the copy down ended.
        Baseline,
        /// As production: at its end, it shuts the client down for
        /// writing, then both ways; each read from the client waits at most
        /// [`super::READ_SLICE`], and the copy up stops once the copy down
        /// ended.
        Candidate,
    }

    /// The connection a step is on: the relay's client or its upstream,
    /// whichever end of it acts, or neither.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::proxy) enum Side {
        Client,
        Upstream,
        Neither,
    }

    impl Side {
        fn name(self) -> &'static str {
            match self {
                Side::Client => "client",
                Side::Upstream => "upstream",
                Side::Neither => "-",
            }
        }
    }

    /// One step: when, who took it (a part of the relay, or the test's
    /// `app`, `server` or `probe`), on which connection, and what. A step
    /// with no `result` is a start; one with a result is an end, and an end
    /// the relay traced also says how long the step took.
    struct Step {
        at: Duration,
        role: &'static str,
        side: Side,
        op: &'static str,
        took: Option<Duration>,
        result: Option<String>,
    }

    /// The steps of one probe iteration, timed from its start.
    pub(in crate::proxy) struct Trace {
        t0: Instant,
        /// The addresses of the relay's client and upstream streams, which
        /// say which connection a step is on.
        sides: Mutex<Option<(usize, usize)>>,
        steps: Mutex<Vec<Step>>,
    }

    impl Trace {
        pub(in crate::proxy) fn new(t0: Instant) -> Trace {
            Trace {
                t0,
                sides: Mutex::new(None),
                steps: Mutex::new(Vec::with_capacity(64)),
            }
        }

        /// Notes a step; `result` is none at its start.
        pub(in crate::proxy) fn note(
            &self,
            role: &'static str,
            side: Side,
            op: &'static str,
            result: Option<String>,
        ) {
            self.push(role, side, op, None, result);
        }

        fn push(
            &self,
            role: &'static str,
            side: Side,
            op: &'static str,
            took: Option<Duration>,
            result: Option<String>,
        ) {
            // Timed under the lock, so the steps are in time order.
            let mut steps = self.steps.lock().unwrap();
            steps.push(Step {
                at: self.t0.elapsed(),
                role,
                side,
                op,
                took,
                result,
            });
        }

        fn side_of(&self, stream: &Stream) -> Side {
            let at = address(stream);
            match *self.sides.lock().unwrap() {
                Some((client, _)) if client == at => Side::Client,
                Some((_, upstream)) if upstream == at => Side::Upstream,
                _ => Side::Neither,
            }
        }

        /// Every step, one a line.
        pub(in crate::proxy) fn dump(&self) -> String {
            let steps = self.steps.lock().unwrap();
            let lines: Vec<String> = steps
                .iter()
                .map(|s| {
                    let phase = match (&s.result, s.took) {
                        (None, _) => "start".to_owned(),
                        (Some(r), None) => format!("end {r}"),
                        (Some(r), Some(took)) => format!("end +{}us {r}", took.as_micros()),
                    };
                    format!(
                        "    {:>9}us {:<13} {:<8} {:<16} {phase}",
                        s.at.as_micros(),
                        s.role,
                        s.side.name(),
                        s.op,
                    )
                })
                .collect();
            lines.join("\n")
        }

        /// How many steps `op` that `role` started on `side`.
        pub(in crate::proxy) fn starts(&self, role: &str, side: Side, op: &str) -> usize {
            let steps = self.steps.lock().unwrap();
            steps
                .iter()
                .filter(|s| s.role == role && s.side == side && s.op == op && s.result.is_none())
                .count()
        }

        /// Whether `role` took a step `op` on `side`.
        #[cfg(not(target_os = "macos"))]
        pub(in crate::proxy) fn has(&self, role: &str, side: Side, op: &str) -> bool {
            self.first(role, side, op, false).is_some()
        }

        /// Where in time order the first start (or, with `ended`, end) of
        /// a step `op` that `role` took on `side` is.
        #[cfg(not(target_os = "macos"))]
        pub(in crate::proxy) fn first(
            &self,
            role: &str,
            side: Side,
            op: &str,
            ended: bool,
        ) -> Option<usize> {
            let steps = self.steps.lock().unwrap();
            steps.iter().position(|s| {
                s.role == role && s.side == side && s.op == op && (!ended || s.result.is_some())
            })
        }
    }

    fn address(stream: &Stream) -> usize {
        stream as *const Stream as usize
    }

    /// A trace installed on a thread, and the variant its relay runs.
    #[derive(Clone)]
    struct Probe {
        trace: Arc<Trace>,
        variant: Variant,
    }

    thread_local! {
        static CURRENT: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    fn current() -> Option<Probe> {
        CURRENT.with(|c| c.borrow().clone())
    }

    /// While held, relays this thread calls are traced in its trace and run
    /// its variant.
    pub(in crate::proxy) struct Installed {
        previous: Option<Probe>,
    }

    impl Drop for Installed {
        fn drop(&mut self) {
            let previous = self.previous.take();
            CURRENT.with(|c| *c.borrow_mut() = previous);
        }
    }

    fn put(probe: Option<Probe>) -> Installed {
        let previous = CURRENT.with(|c| std::mem::replace(&mut *c.borrow_mut(), probe));
        Installed { previous }
    }

    /// Traces the relays this thread calls in `trace`, running `variant`,
    /// until the result is dropped.
    pub(in crate::proxy) fn install(trace: Arc<Trace>, variant: Variant) -> Installed {
        put(Some(Probe { trace, variant }))
    }

    /// The probe of one relay call, if its thread installed one.
    pub(super) struct Relay(Option<Probe>);

    impl Relay {
        /// Notes the relay's start, and which stream is which connection.
        pub(super) fn begin(client: &Stream, upstream: &Stream) -> Relay {
            let probe = current();
            if let Some(p) = &probe {
                *p.trace.sides.lock().unwrap() = Some((address(client), address(upstream)));
                p.trace.note("relay", Side::Neither, "relay", None);
            }
            Relay(probe)
        }

        /// Installs the relay's probe on the thread of its copy up.
        pub(super) fn enter(&self) -> Installed {
            put(self.0.clone())
        }

        /// Notes the relay's end and what it returns.
        pub(super) fn end(&self, relayed: &Relayed) {
            if let Some(p) = &self.0 {
                let checked = relayed
                    .checked
                    .as_ref()
                    .map(|c| format!("{:?}/{:?}", c.seen, c.refused));
                p.trace.note(
                    "relay",
                    Side::Neither,
                    "relay",
                    Some(format!(
                        "up={} down={} went_idle={} checked={checked:?} variant={:?}",
                        relayed.up, relayed.down, relayed.went_idle, p.variant
                    )),
                );
            }
        }
    }

    /// Whether the relay this thread runs is the probe's baseline, as the
    /// relay was before the half-closed client fix.
    pub(super) fn baseline() -> bool {
        current().is_some_and(|p| p.variant == Variant::Baseline)
    }

    /// The connection `stream` is in the relay this thread traces.
    pub(super) fn side_of(stream: &Stream) -> Side {
        current().map_or(Side::Neither, |p| p.trace.side_of(stream))
    }

    /// A step started, to be ended with [`end`].
    pub(super) struct Started {
        trace: Arc<Trace>,
        role: &'static str,
        side: Side,
        op: &'static str,
        began: Instant,
    }

    /// Notes the start of a step, when the thread traces.
    pub(super) fn start(role: &'static str, side: Side, op: &'static str) -> Option<Started> {
        let p = current()?;
        p.trace.note(role, side, op, None);
        Some(Started {
            trace: p.trace,
            role,
            side,
            op,
            began: Instant::now(),
        })
    }

    /// Notes the end of a step, how long it took and its result.
    pub(super) fn end<T: Debug>(started: Option<Started>, result: &T) {
        if let Some(s) = started {
            let took = s.began.elapsed();
            s.trace.push(
                s.role,
                s.side,
                s.op,
                Some(took),
                Some(format!("{result:?}")),
            );
        }
    }

    /// Notes a step that has no start, such as going idle.
    pub(super) fn note(role: &'static str, side: Side, op: &'static str, result: String) {
        if let Some(p) = current() {
            p.trace.note(role, side, op, Some(result));
        }
    }

    pub(super) fn shutdown_op(how: Shutdown) -> &'static str {
        match how {
            Shutdown::Read => "shutdown(Read)",
            Shutdown::Write => "shutdown(Write)",
            Shutdown::Both => "shutdown(Both)",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Stream;

    /// What a hello naming no server, or under ECH another, comes to: for
    /// a host name, closed; for an address, which a client names no server
    /// for, no name is no refusal.
    #[test]
    fn no_name_is_refused_for_a_host_name_and_not_for_an_address() {
        use super::{Checked, FirstBytes, Reason};
        let no_name = || FirstBytes::ClientHello {
            server_name: None,
            encrypted: false,
        };
        let refused = |hello, host| Checked::of(hello, host).unwrap().refused;
        assert_eq!(
            refused(no_name(), "api.example.com"),
            Some(Reason::NoServerName)
        );
        assert_eq!(refused(no_name(), "93.184.215.14"), None);
        assert_eq!(refused(no_name(), "[2606:4700::1]"), None);
        let ech = |name: &str| FirstBytes::ClientHello {
            server_name: Some(name.to_owned()),
            encrypted: true,
        };
        assert_eq!(
            refused(ech("public.example.net"), "api.example.com"),
            Some(Reason::EncryptedHello)
        );
        assert_eq!(refused(ech("api.example.com"), "api.example.com"), None);
        // ECH with no visible name: the name asked for is all inside, so it
        // is closed, for an address too.
        let ech_no_name = || FirstBytes::ClientHello {
            server_name: None,
            encrypted: true,
        };
        for host in ["93.184.215.14", "api.example.com"] {
            assert_eq!(
                refused(ech_no_name(), host),
                Some(Reason::EncryptedHello),
                "{host}"
            );
        }
        // A tunnel opened for an address matches no host name.
        let named = |name: &str| FirstBytes::ClientHello {
            server_name: Some(name.to_owned()),
            encrypted: false,
        };
        for host in ["93.184.215.14", "[2606:4700::1]"] {
            assert_eq!(
                refused(named("evil.example.com"), host),
                Some(Reason::NameMismatch),
                "{host}"
            );
        }
    }

    /// A client that keeps sending a byte now and then, never a whole
    /// hello, is stopped at the check's deadline, though never idle.
    #[test]
    fn a_hello_trickled_in_is_stopped_at_the_deadline() {
        use std::io::Write;
        use std::net::TcpStream;
        use std::time::{Duration, Instant};

        let pair = || {
            let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
            let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (far, _) = listener.accept().unwrap();
            (Stream::from(near), Stream::from(far))
        };
        let (mut client, proxied) = pair();
        let (upstream, _server) = pair();
        let trickle = std::thread::spawn(move || {
            // A TLS record header saying more is to come, then a byte at a
            // time.
            let _ = client.write_all(&[0x16, 3, 1, 0x40, 0]);
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(100));
                if client.write_all(&[1]).is_err() {
                    break;
                }
            }
        });
        let activity = super::Activity::new();
        let check = super::NameCheck {
            host: "api.example.com".into(),
            held: Vec::new(),
        };
        let began = Instant::now();
        let held = super::check_name(
            &proxied,
            &upstream,
            check,
            &activity,
            Duration::from_secs(10),
            Duration::from_secs(1),
        );
        assert!(matches!(held, super::Held::Stopped { held: true }));
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
        drop(proxied);
        trickle.join().unwrap();
    }

    /// A server that answered and closed after the proxy told it the client
    /// was done: its connection is closed both ways, and its answer is
    /// still copied.
    #[test]
    fn an_answer_from_a_connection_closed_both_ways_is_copied() {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpStream};
        use std::time::Duration;

        let pair = || {
            let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
            let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (far, _) = listener.accept().unwrap();
            (Stream::from(near), Stream::from(far))
        };
        let (upstream, mut server) = pair();
        let (client, mut reader) = pair();
        upstream.shutdown(Shutdown::Write).unwrap();
        server.write_all(b"answer").unwrap();
        drop(server);
        // Time for the server's end to arrive: on macOS, the socket then
        // refuses a read timeout.
        std::thread::sleep(Duration::from_millis(100));

        let activity = super::Activity::new();
        let moved = super::copy(
            &upstream,
            &client,
            &activity,
            Duration::from_secs(5),
            None,
            super::Way::Down,
        );
        assert_eq!(moved, 6);
        drop(client);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"answer");
    }

    /// A Unix connection's two ends, as the proxy holds them.
    fn unix_pair() -> (std::os::unix::net::UnixStream, Stream) {
        let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
        (near, Stream::Unix(far))
    }

    /// A client that half-closed its side gets the server's answer and its
    /// end of file as soon as the copy down ends, while the copy up is still
    /// held, writing the client's first bytes to a server that reads none
    /// of them: the relay tells the client it is done writing without
    /// waiting for the copy up. Linux delivers that end from the shutdown
    /// both ways as well; that macOS did not, sometimes, is what the
    /// half-closed client probe measured (`proxy::tests::halfclose_probe`).
    #[test]
    fn a_half_closed_client_gets_its_end_while_the_copy_up_is_held() {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        const BANNER: &[u8] = b"220 banner\r\n";
        let (mut app, client) = unix_pair();
        let (mut server, upstream) = unix_pair();
        app.shutdown(Shutdown::Write).unwrap();
        app.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // The server speaks first and is done, and never reads.
        server.write_all(BANNER).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        // First bytes that are not TLS, so they go up at once, and far more
        // than a Unix connection buffers, so their write is held.
        let held = vec![b'x'; 8 << 20];
        let returned = AtomicBool::new(false);
        std::thread::scope(|s| {
            let relay = s.spawn(|| {
                let relayed = super::relay(
                    &client,
                    &upstream,
                    Duration::from_secs(60),
                    None,
                    None,
                    Some(super::NameCheck {
                        host: "mail.example.com".into(),
                        held,
                    }),
                );
                returned.store(true, Ordering::SeqCst);
                relayed
            });
            let mut got = Vec::new();
            let read = app.read_to_end(&mut got);
            let still_held = !returned.load(Ordering::SeqCst);
            // Lets the write up fail, so the relay returns.
            drop(server);
            let relayed = relay.join().unwrap();
            read.expect("the client gets its end of file");
            assert_eq!(got, BANNER);
            assert!(still_held, "the copy up was still held");
            assert_eq!(relayed.down, BANNER.len() as u64);
            assert!(!relayed.went_idle);
        });
    }

    /// What a read from the client that stopped once the copy down ended
    /// is compared with: the idle limit and the check's deadline, both far
    /// past any of this test's waits.
    const FAR: std::time::Duration = std::time::Duration::from_secs(60);
    /// How long the copy down takes to end in these tests, and how much
    /// longer than that a read from the client may outlive it: a few
    /// [`super::READ_SLICE`]s, with room for a slow machine, and still far
    /// short of [`FAR`].
    const DOWN_ENDS: std::time::Duration = std::time::Duration::from_millis(100);
    const OUTLIVES: std::time::Duration = std::time::Duration::from_secs(5);

    /// A client that sends nothing and never closes, as one whose end the
    /// proxy does not see: the check of its first bytes stops waiting once
    /// the copy down ended, well before the idle limit or its deadline, and
    /// the connection did not go idle.
    #[test]
    fn the_name_check_stops_reading_the_client_once_the_copy_down_ended() {
        use std::time::Instant;

        let (_app, client) = unix_pair();
        let (_server, upstream) = unix_pair();
        let activity = super::Activity::new();
        let began = Instant::now();
        let held = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(DOWN_ENDS);
                activity.end_down();
            });
            super::check_name(
                &client,
                &upstream,
                super::NameCheck {
                    host: "mail.example.com".into(),
                    held: Vec::new(),
                },
                &activity,
                FAR,
                FAR,
            )
        });
        let took = began.elapsed();
        assert!(took >= DOWN_ENDS, "{took:?}");
        assert!(took < DOWN_ENDS + OUTLIVES, "{took:?}");
        // As at a client's end before it sent anything.
        assert!(matches!(held, super::Held::ClientDone));
        assert!(!activity.went_idle());
    }

    /// As for the name check: the copy up stops reading a client that sends
    /// nothing once the copy down ended.
    #[test]
    fn the_copy_up_stops_reading_the_client_once_the_copy_down_ended() {
        use std::time::Instant;

        let (_app, client) = unix_pair();
        let (_server, upstream) = unix_pair();
        let activity = super::Activity::new();
        let began = Instant::now();
        let moved = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(DOWN_ENDS);
                activity.end_down();
            });
            super::copy(&client, &upstream, &activity, FAR, None, super::Way::Up)
        });
        let took = began.elapsed();
        assert!(took >= DOWN_ENDS, "{took:?}");
        assert!(took < DOWN_ENDS + OUTLIVES, "{took:?}");
        assert_eq!(moved, 0);
        assert!(!activity.went_idle());
    }

    /// Reading the client in slices changes neither limit: a client that
    /// sends nothing is still stopped, as idle, at the idle limit or the
    /// check's deadline, not sooner, and not much later, after more than
    /// one read. The copy down never ends here.
    #[test]
    fn reads_in_slices_still_stop_at_the_idle_limit_and_the_deadline() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use super::probe::{self, Side, Trace, Variant};

        const SHORT: Duration = Duration::from_millis(700);
        let check = |limit, deadline| {
            let (_app, client) = unix_pair();
            let (_server, upstream) = unix_pair();
            let trace = Arc::new(Trace::new(Instant::now()));
            // Production's reads, traced.
            let installed = probe::install(Arc::clone(&trace), Variant::Candidate);
            let began = Instant::now();
            let activity = super::Activity::new();
            let held = super::check_name(
                &client,
                &upstream,
                super::NameCheck {
                    host: "mail.example.com".into(),
                    held: Vec::new(),
                },
                &activity,
                limit,
                deadline,
            );
            let took = began.elapsed();
            drop(installed);
            assert!(matches!(held, super::Held::Stopped { held: false }));
            assert!(activity.went_idle());
            assert!(took >= SHORT, "{took:?}");
            assert!(took < SHORT + OUTLIVES, "{took:?}");
            // A read waits at most a slice, shorter than either limit, so it
            // took more than one; one waiting it all out would be one.
            let reads = trace.starts("check_name", Side::Neither, "read");
            assert!(reads >= 2, "{reads}\n{}", trace.dump());
        };
        check(SHORT, FAR);
        check(FAR, SHORT);

        let (_app, client) = unix_pair();
        let (_server, upstream) = unix_pair();
        let began = Instant::now();
        let activity = super::Activity::new();
        let moved = super::copy(&client, &upstream, &activity, SHORT, None, super::Way::Up);
        let took = began.elapsed();
        assert_eq!(moved, 0);
        assert!(activity.went_idle());
        assert!(took >= SHORT, "{took:?}");
        assert!(took < SHORT + OUTLIVES, "{took:?}");
    }

    /// The half-closed client probe's baseline reads as the relay did
    /// before the fix: it keeps waiting on a client that sends nothing
    /// after the copy down ended, until the idle limit, so the probe still
    /// compares the two on macOS.
    #[test]
    fn the_probe_baseline_reads_the_client_as_before() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use super::probe::{self, Trace, Variant};

        const SHORT: Duration = Duration::from_millis(700);
        let (_app, client) = unix_pair();
        let (_server, upstream) = unix_pair();
        let trace = Arc::new(Trace::new(Instant::now()));
        let installed = probe::install(trace, Variant::Baseline);
        let began = Instant::now();
        let activity = super::Activity::new();
        activity.end_down();
        let held = super::check_name(
            &client,
            &upstream,
            super::NameCheck {
                host: "mail.example.com".into(),
                held: Vec::new(),
            },
            &activity,
            SHORT,
            FAR,
        );
        let took = began.elapsed();
        drop(installed);
        assert!(matches!(held, super::Held::Stopped { held: false }));
        assert!(activity.went_idle());
        assert!(took >= SHORT, "{took:?}");
    }
}
