//! Serving connections: one thread per client connection, two while a
//! connection relays bytes, and one for each name lookup. Every connection the
//! proxy decides on gets one network log record, written at the decision.
//! If that write fails, once it waited its turn for as long as the log's
//! store lets it, the proxy refuses the connection with `503`, whatever it
//! decided, and says so on its standard error (ADR 0027).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::Proxy;
use super::decide::{Destination, allowed, validated};
use super::request::{Request, origin_head, parse, read_head};
use super::stream::{Listener, Stream};
use super::tunnel::{NameCheck, relay};
use crate::model::net::{NetEvent, Reason, Verdict, destination};
use crate::model::now;
use crate::net::budget::Slot;
use crate::state::StateError;

/// How long a client has to send its whole request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to wait before accepting again after accepting failed, such as
/// when the process is out of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The answer to a connection over the proxy's limit.
const BUSY: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 56\r\nConnection: close\r\n\r\nenclos: too many connections at once from this sandbox.\n";

/// Tells [`until_one_ends`] that a thread ended, however it ended. A panic
/// unwinds past any code after `work`, so only a drop signals it; without
/// that, the other listeners would go on serving while the dead one's
/// address at the port is free for another program to take.
struct Ended(mpsc::Sender<()>);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Runs `work` on each item, each on its own accept thread, and returns
/// once any of them ends, by returning or by panicking, or a thread cannot
/// start.
pub(super) fn until_one_ends<T: Send + 'static>(
    items: Vec<T>,
    work: impl Fn(T) + Clone + Send + 'static,
) -> io::Error {
    let (ended, any_ended) = mpsc::channel();
    for item in items {
        let ended = Ended(ended.clone());
        let work = work.clone();
        let started = thread::Builder::new()
            .name("enclos-proxy-accept".into())
            .spawn(move || {
                let _ended = ended;
                work(item);
            });
        if let Err(e) = started {
            return e;
        }
    }
    drop(ended);
    let _ = any_ended.recv();
    io::Error::other("it stopped accepting connections")
}

impl Proxy {
    /// Serves every listener the same way, with one connection limit, until
    /// the process ends. Returns only if one of them stopped accepting, or
    /// an accept thread could not start: an error, so the service manager
    /// starts the proxy again.
    pub fn serve_all(self: &Arc<Self>, listeners: Vec<Listener>) -> io::Error {
        let proxy = Arc::clone(self);
        until_one_ends(listeners, move |listener| proxy.accept(listener))
    }

    /// Accepts connections on `listener`, each on its own thread.
    fn accept(self: &Arc<Self>, listener: Listener) {
        loop {
            let Ok(mut client) = listener.accept() else {
                thread::sleep(ACCEPT_BACKOFF);
                continue;
            };
            let Some(slot) = Slot::take(&self.open, self.max_connections) else {
                let _ = client.write_all(BUSY);
                continue;
            };
            let proxy = Arc::clone(self);
            let started = thread::Builder::new().spawn(move || {
                let _slot = slot;
                proxy.handle(client)
            });
            if let Err(e) = started {
                eprintln!("enclos proxy: cannot start a thread for a connection: {e}");
            }
        }
    }

    fn handle(&self, mut client: Stream) {
        let started = Instant::now();
        let mut event = NetEvent {
            at: now(),
            sandbox: self.sandbox.clone(),
            host: String::new(),
            port: 0,
            method: String::new(),
            address: None,
            verdict: Verdict::Denied,
            reason: Some(Reason::BadRequest),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
            name_seen: None,
        };
        let mut probe_tag = None;
        match self.open(&client, &mut event, &mut probe_tag) {
            Err(reason) => {
                event.reason = Some(reason);
                event.duration_ms = started.elapsed().as_millis() as u64;
                // Logged before the answer, so whoever is refused already finds
                // the refusal in `enclos net denied`.
                let answer = match self.record(&event, probe_tag.as_deref()) {
                    Ok(_) => refusal(&event, reason),
                    Err(e) => unrecorded(&event, &e),
                };
                let _ = client.write_all(answer.as_bytes());
            }
            Ok((upstream, request, early)) => {
                // Logged as it opens, so a long tunnel shows while it lasts,
                // and before any of the client's bytes goes upstream: what
                // cannot be logged is not served.
                let row = match self.record(&event, probe_tag.as_deref()) {
                    Ok(row) => row,
                    Err(e) => {
                        drop(upstream);
                        let _ = client.write_all(unrecorded(&event, &e).as_bytes());
                        return;
                    }
                };
                forward(
                    &client,
                    &upstream,
                    request,
                    &early,
                    self.idle_timeout,
                    &mut event,
                );
                event.duration_ms = started.elapsed().as_millis() as u64;
                if let Some(row) = row
                    && let Err(e) = self.log.finish(row, &event)
                {
                    // Its record says it was allowed and open: what became
                    // of it is said here instead.
                    eprintln!(
                        "enclos proxy: could not log the end of a connection to {}: {e}; it was {}{}, {} up, {} down",
                        event.host,
                        match event.verdict {
                            Verdict::Allowed => "allowed",
                            Verdict::Denied => "denied",
                        },
                        event.reason.map(|r| format!(" ({r})")).unwrap_or_default(),
                        event.bytes_up,
                        event.bytes_down,
                    );
                }
            }
        }
    }

    /// Records `event`; returns its row, or none when there was nothing to
    /// record. An error once the store gave up on the write: the connection
    /// is then refused.
    fn record(&self, event: &NetEvent, probe_tag: Option<&str>) -> Result<Option<i64>, StateError> {
        // A request that never said where it was going is not worth a row.
        if event.host.is_empty() {
            return Ok(None);
        }
        self.log
            .record_probe(event, probe_tag)
            .map(Some)
            .inspect_err(|e| {
                eprintln!(
                    "enclos proxy: could not log a connection to {}, so it is refused: {e}",
                    destination(&event.host, event.port),
                )
            })
    }

    /// Reads the request and decides on it. When allowed, returns the
    /// upstream connection, the request, and any bytes the client sent after
    /// the head.
    fn open(
        &self,
        client: &Stream,
        event: &mut NetEvent,
        probe_tag: &mut Option<String>,
    ) -> Result<(Stream, Request, Vec<u8>), Reason> {
        let mut slow = Until {
            stream: client,
            deadline: Instant::now() + HEAD_TIMEOUT,
        };
        let (head, early) = read_head(&mut slow).map_err(|_| Reason::BadRequest)?;
        let request = parse(&head).ok_or(Reason::BadRequest)?;
        *probe_tag = super::request::probe_tag(&head);
        let (host, port) = match &request {
            Request::Connect { host, port } => (host, *port),
            Request::Http { host, port, .. } => (host, *port),
        };
        event.method = match &request {
            Request::Connect { .. } => "CONNECT".to_owned(),
            Request::Http { method, .. } => method.clone(),
        };
        event.port = port;
        let dest = Destination::parse(host, port).inspect_err(|_| {
            event.host = loggable_host(host);
        })?;
        event.host = dest.host.clone();

        let policy = self.policy.policy().map_err(|e| {
            eprintln!("enclos proxy: cannot read the active policy, denying: {e}");
            Reason::PolicyUnreadable
        })?;
        if !allowed(&policy, &dest) {
            return Err(Reason::NotAllowed);
        }
        // Refused once the destination is known, so the refusal is recorded.
        if let Request::Http { body: None, .. } = request {
            return Err(Reason::BadRequest);
        }
        // From here on the policy allows the destination: a failure to reach
        // it is not a refusal.
        event.verdict = Verdict::Allowed;
        // Resolving and connecting share one deadline.
        let deadline = Instant::now() + self.connect_timeout;
        let resolved = match dest.ip {
            Some(ip) => vec![ip],
            None => self
                .lookup(&dest.host, dest.port, deadline)
                .map_err(|failed| {
                    self.report(&dest.host, failed);
                    Reason::ResolveFailed
                })?,
        };
        let addrs = validated(&policy, &dest, &resolved, self.classify).inspect_err(|_| {
            event.verdict = Verdict::Denied;
        })?;
        let upstream = self.connect(&addrs, dest.port, deadline, event)?;
        event.reason = None;
        Ok((upstream, request, early))
    }

    /// Resolves the name on a thread of its own and stops waiting at
    /// `deadline`, since the resolver has no deadline of its own. A lookup
    /// given up on keeps its place among the lookups until it returns, so
    /// names that never resolve cannot pile up threads: while `max_lookups`
    /// are running, the next one fails right away.
    fn lookup(
        &self,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<Vec<IpAddr>, LookupFailed> {
        let place = Slot::take(&self.lookups, self.max_lookups).ok_or(LookupFailed::Full)?;
        self.lookups_full.store(false, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let resolver = Arc::clone(&self.resolver);
        let name = host.to_owned();
        thread::Builder::new()
            .name("enclos-proxy-resolve".into())
            .spawn(move || {
                let _place = place;
                let _ = tx.send(resolver.resolve(&name, port));
            })
            .map_err(LookupFailed::NoThread)?;
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(answer) => answer.map_err(|_| LookupFailed::Resolver),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(LookupFailed::TimedOut),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(LookupFailed::Lost),
        }
    }

    /// Says on the proxy's stderr why a lookup failed, when the cause is on
    /// the host rather than the name: the network log records all of them
    /// alike, as `resolve-failed`.
    fn report(&self, host: &str, failed: LookupFailed) {
        match failed {
            // The resolver's own answer, such as no such name.
            LookupFailed::Resolver => {}
            LookupFailed::Full => {
                // Once until a lookup starts again, not for every connection.
                if !self.lookups_full.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "enclos proxy: {} lookups are still waiting on the host's resolver; new lookups fail as resolve-failed until one returns",
                        self.max_lookups
                    );
                }
            }
            LookupFailed::NoThread(e) => {
                eprintln!("enclos proxy: cannot start a thread to look up {host}: {e}");
            }
            LookupFailed::TimedOut => eprintln!(
                "enclos proxy: the host's resolver did not answer for {host} within {:?}",
                self.connect_timeout
            ),
            LookupFailed::Lost => {
                eprintln!("enclos proxy: the lookup of {host} ended without an answer");
            }
        }
    }

    /// Connects to the first validated address that answers, by address, so
    /// nothing resolves the name again behind the check (ADR 0017). The two
    /// address families take turns and all tries share what is left until
    /// `deadline`, so dead addresses of one family cannot hold up a working
    /// one for long.
    fn connect(
        &self,
        addrs: &[IpAddr],
        port: u16,
        deadline: Instant,
        event: &mut NetEvent,
    ) -> Result<Stream, Reason> {
        let order = interleaved(addrs);
        for (i, ip) in order.iter().enumerate() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // What is left, shared among the addresses not tried yet.
            let budget = left / (order.len() - i) as u32;
            let addr = SocketAddr::new(*ip, port);
            if let Ok(stream) = TcpStream::connect_timeout(&addr, budget) {
                event.address = Some(ip.to_string());
                return Ok(stream.into());
            }
        }
        Err(Reason::ConnectFailed)
    }
}

/// What the network log keeps of a host the proxy could not parse: the
/// text after the last `@` and before the first `/`, `\`, `?` or `#`. A
/// user and password, a path, a query or a fragment may hold a secret, so
/// they are dropped. Nothing is kept when an `@` comes after that cut,
/// since the user part may not end where it seems, or when the host holds
/// a `%`, since percent-encoding can hide any of these delimiters and no
/// host name or address contains one. The result is shown later in a
/// terminal on the host, so nothing the client wrote may reach it
/// unescaped.
fn loggable_host(host: &str) -> String {
    if host.contains('%') {
        return "<invalid>".to_owned();
    }
    let end = host.find(['/', '\\', '?', '#']).unwrap_or(host.len());
    let (authority, rest) = host.split_at(end);
    let name = authority
        .rsplit_once('@')
        .map_or(authority, |(_, name)| name);
    if name.is_empty() || rest.contains('@') {
        return "<invalid>".to_owned();
    }
    name.escape_default().take(255).collect()
}

/// Why a lookup gave no addresses.
enum LookupFailed {
    /// The resolver answered with an error, such as no such name.
    Resolver,
    /// `max_lookups` lookups are still running, so this one never started.
    Full,
    /// No thread could be started for it.
    NoThread(io::Error),
    /// The resolver did not answer before the deadline.
    TimedOut,
    /// Its thread ended without an answer.
    Lost,
}

/// Reads from a client until a deadline, however slowly it sends.
pub(super) struct Until<'a> {
    pub(super) stream: &'a Stream,
    pub(super) deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // A Unix peer gone already refuses it on macOS, and what it sent
        // is still there to read.
        if let Err(e) = self.stream.set_read_timeout(Some(left))
            && e.kind() != io::ErrorKind::InvalidInput
        {
            return Err(e);
        }
        let mut stream = self.stream;
        stream.read(buf)
    }
}

/// The addresses with the two families taking turns, each in the order
/// given, starting with the family of the first.
pub(super) fn interleaved(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let first_v6 = addrs.first().is_some_and(IpAddr::is_ipv6);
    let (first, second): (Vec<IpAddr>, Vec<IpAddr>) =
        addrs.iter().partition(|ip| ip.is_ipv6() == first_v6);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut order = Vec::with_capacity(addrs.len());
    loop {
        match (first.next(), second.next()) {
            (None, None) => return order,
            (a, b) => order.extend(a.into_iter().chain(b)),
        }
    }
}

/// Sends upstream what the client asked for, then relays both ways until
/// the connection ends or hits the idle limit: no byte moved either way, or
/// a peer read nothing, for `limit`. A tunnel's first bytes, those sent with
/// its request included, are held for the server name check first. Adds to
/// `event` the bytes moved, the reason `idle` when the proxy closed it for
/// that, and what the check made of it.
fn forward(
    client: &Stream,
    upstream: &Stream,
    request: Request,
    early: &[u8],
    limit: Duration,
    event: &mut NetEvent,
) {
    // A peer that stops reading holds up a write no longer than the limit.
    // One gone already, which refuses this as a Unix socket on macOS, holds
    // up nothing.
    for stream in [client, upstream] {
        if let Err(e) = stream.set_write_timeout(Some(limit))
            && e.kind() != io::ErrorKind::InvalidInput
        {
            eprintln!(
                "enclos proxy: cannot set a timeout on a connection to {}: {e}",
                event.host
            );
            return;
        }
    }
    // A plain-HTTP client closed on before any answer is told why; a
    // tunnel's client already had its `200`.
    let mut unanswered = None;
    // How much more of the client's bytes go upstream: a tunnel's all of
    // them, a plain-HTTP request's only its body, which `open` made sure
    // the head gives.
    let mut room = None;
    // A tunnel's first bytes, held for the server name check: those the
    // client sent with its request, to which `check_name` adds what follows.
    let mut held = None;
    let mut first = match request {
        Request::Connect { .. } => {
            let mut client = client;
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .is_err()
            {
                return;
            }
            held = Some(early.to_vec());
            Vec::new()
        }
        Request::Http {
            method,
            path,
            version,
            headers,
            body,
            ..
        } => {
            room = Some(body.unwrap_or(0));
            let dest = destination(&event.host, event.port);
            unanswered = Some(response(
                "504 Gateway Timeout",
                &format!(
                    "enclos: {dest} sent no answer within the proxy's idle limit, so the proxy closed the connection (idle).\n"
                ),
            ));
            let body = body.unwrap_or(0);
            origin_head(
                &method,
                &path,
                &version,
                &headers,
                &event.host,
                event.port,
                body,
            )
            .into_bytes()
        }
    };
    // Sent with the head, past the body: the client is done already.
    let done = room.is_some_and(|room| early.len() as u64 > room);
    if let Some(room) = &mut room {
        let body = early
            .len()
            .min(usize::try_from(*room).unwrap_or(usize::MAX));
        *room -= body as u64;
        first.extend_from_slice(&early[..body]);
    }
    let mut writer = upstream;
    if writer.write_all(&first).is_err() {
        return;
    }
    event.bytes_up += first.len() as u64;
    if done {
        let _ = upstream.shutdown(Shutdown::Write);
    }
    let check = held.map(|held| NameCheck {
        host: event.host.clone(),
        held,
    });
    let relayed = relay(client, upstream, limit, unanswered.as_deref(), room, check);
    event.bytes_up += relayed.up;
    event.bytes_down += relayed.down;
    if relayed.went_idle {
        event.reason = Some(Reason::Idle);
    }
    if let Some(checked) = relayed.checked {
        if let Some(reason) = checked.refused {
            event.verdict = Verdict::Denied;
            event.reason = Some(reason);
            // Said here too, so the proxy's log keeps it should its record
            // not be written.
            let name = checked.seen.name().unwrap_or("none");
            eprintln!(
                "enclos proxy: closed a tunnel to {}: {} ({reason})",
                destination(&event.host, event.port),
                match reason {
                    Reason::NameMismatch => format!("its TLS hello asks for {name}"),
                    Reason::NoServerName => "its TLS hello names no server".to_owned(),
                    Reason::EncryptedHello => {
                        format!(
                            "its TLS hello hides the name it asks for under ECH, public name {name}"
                        )
                    }
                    _ => "its TLS hello cannot be read".to_owned(),
                }
            );
        }
        event.name_seen = Some(checked.seen);
    }
}

/// The answer to a connection whose record could not be written, whatever
/// the proxy decided on it. A `503`, not a `403`: it says nothing of the
/// policy, and trying again later can work.
fn unrecorded(event: &NetEvent, error: &StateError) -> String {
    response(
        "503 Service Unavailable",
        &format!(
            "enclos: the proxy could not record this connection to {} in the network log ({}), so it refused it: nothing leaves this sandbox without a record. This is not the policy's answer; try again later. From the host, `enclos logs {}` says more.\n",
            destination(&event.host, event.port),
            error.why_not_written(),
            event.sandbox,
        ),
    )
}

/// The answer to a connection the proxy refused, or could not make.
fn refusal(event: &NetEvent, reason: Reason) -> String {
    let dest = destination(&event.host, event.port);
    let (status, body) = match (event.verdict, reason) {
        (Verdict::Allowed, _) => (
            "502 Bad Gateway",
            format!("enclos: could not reach {dest} ({reason}).\n"),
        ),
        (_, Reason::BadRequest) => (
            "400 Bad Request",
            "enclos: the proxy cannot serve this request. It serves CONNECT host:port, and plain-HTTP requests with an absolute URL, header lines of the form `Name: value` and, for a body, one Content-Length (no Transfer-Encoding).\n".to_owned(),
        ),
        (_, Reason::PolicyUnreadable) => {
            let sandbox = &event.sandbox;
            (
                "403 Forbidden",
                format!(
                    "enclos: the proxy cannot read this sandbox's policy, so it refuses every destination for now, {dest} included. There is nothing to allow: see why from the host with `enclos logs {sandbox}`.\n"
                ),
            )
        }
        _ => (
            "403 Forbidden",
            format!(
                "enclos: this sandbox's policy does not allow {dest} ({reason}). Allow it from the host with `enclos policy allow`.\n"
            ),
        ),
    };
    response(status, &body)
}

/// A whole plain-text HTTP response, after which the proxy closes.
fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::loggable_host;

    #[test]
    fn a_bad_host_keeps_only_what_can_be_a_host() {
        let long = "a".repeat(300);
        let cases = [
            ("user:secret@api.example.com", "api.example.com"),
            ("token@api.example.com", "api.example.com"),
            ("user:p@ss@api.example.com", "api.example.com"),
            ("api.example.com?token=secret", "api.example.com"),
            ("api.example.com#secret", "api.example.com"),
            ("api.example.com/secret", "api.example.com"),
            ("api.example.com\\secret", "api.example.com"),
            ("user:secret@::1", "::1"),
            ("user:secret@evil\x1bhost/secret", "evil\\u{1b}host"),
            (&format!("{long}?secret"), &long[..255]),
            // Nothing that could be a host is left: a fixed placeholder.
            ("user:secret@", "<invalid>"),
            ("?token=secret", "<invalid>"),
            // Where the user part ends is unclear: none of it is kept.
            ("user:se/cret@api.example.com", "<invalid>"),
            ("api.example.com?to@ken=secret", "<invalid>"),
            // Percent-encoding can hide any delimiter, and no host holds a `%`.
            ("user%3Asecret%40api.example.com", "<invalid>"),
            ("token%40api.example.com", "<invalid>"),
            ("api.example.com%3Ftoken%3Dsecret", "<invalid>"),
        ];
        for (host, logged) in cases {
            assert_eq!(loggable_host(host), logged, "{host}");
            assert!(!loggable_host(host).contains("secret"), "{host}");
        }
    }
}
