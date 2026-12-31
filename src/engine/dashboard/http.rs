//! The dashboard's URL capability and HTTP gate, held by the host process,
//! the URL it prints, and the proxied runtime's `X-Forwarded-Prefix`. Each
//! HTTP connection checks its URL capability, loopback `Host`, and loopback
//! `Origin`, rewrites its first request, and asks the runtime to close. Only
//! a confirmed WebSocket 101 response turns the connection into a byte relay;
//! a plain exchange relays the final response and its body one way, then
//! closes, so no later request reaches the runtime without its own
//! capability, `Host` and `Origin` check. Interim `1xx` responses are
//! forwarded and the final response still gets `Referrer-Policy: no-referrer`.
//! The request body is uploaded while the runtime's responses are read, so
//! a runtime may answer before, during or without reading the body.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, Scope, ScopedJoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADERS: usize = 64 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const HEADER_WAIT: Duration = Duration::from_secs(5);
/// How long the upload waits on a socket before it looks whether `begin` has
/// stopped it. This bounds how long a final response waits for the upload to
/// give the client back to `carry`.
const UPLOAD_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Body {
    /// No body follows the headers.
    None,
    /// This many body bytes still have to be moved from the client.
    Length(u64),
    /// A chunked body; relay until the terminating zero-length chunk.
    Chunked,
    /// Framing the proxy cannot bound (conflicting `Content-Length`, a
    /// transfer coding other than chunked): relay nothing and leave the
    /// exchange to the runtime.
    Unknown,
}

pub(super) struct Request {
    pub bytes: Vec<u8>,
    pub upgrade: bool,
    pub body: Body,
}

/// Generates a random 256-bit URL capability prefix (`/<64-hex>/`).
pub(super) fn random_prefix() -> io::Result<String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let capability: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("/{capability}/"))
}

pub(super) fn authorize(client: &mut TcpStream, prefix: &str) -> io::Result<Request> {
    client.set_read_timeout(Some(HEADER_WAIT))?;
    let bytes = read_headers(client)?;
    let end = header_end(&bytes).expect("read_headers found the terminator");
    let request = rewrite(&bytes, end, prefix)?;
    client.set_read_timeout(None)?;
    Ok(request)
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .map(|n| n + 4)
}

fn read_headers(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    read_headers_after(stream, Vec::new())
}

fn read_headers_after(stream: &mut impl Read, mut bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    loop {
        if header_end(&bytes).is_some() {
            return Ok(bytes);
        }
        if bytes.len() >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "dashboard headers exceed 64 KiB",
            ));
        }
        let mut part = [0; 4096];
        let left = part.len().min(MAX_HEADERS - bytes.len());
        let n = stream.read(&mut part[..left])?;
        if n == 0 {
            return Err(invalid());
        }
        bytes.extend_from_slice(&part[..n]);
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid dashboard request")
}

fn tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn strip_capability<'a>(target: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    let expected = prefix.trim_end_matches('/').as_bytes();
    if target.len() < expected.len() {
        return None;
    }
    let diff = expected
        .iter()
        .zip(&target[..expected.len()])
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    (diff == 0).then_some(&target[expected.len()..])
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|value| value != 0)
}

/// Parses an exact (untrimmed) loopback `host[:port]` into its canonical
/// lowercase host and port (defaulting to 80 for plain HTTP).
fn parse_loopback_host(value: &[u8]) -> Option<(&'static str, u16)> {
    let text = std::str::from_utf8(value).ok()?;
    if let Some(rest) = text.strip_prefix("[::1]") {
        let port = if rest.is_empty() {
            80
        } else {
            let port = rest.strip_prefix(':')?;
            if !is_valid_port(port) {
                return None;
            }
            port.parse().ok()?
        };
        return Some(("[::1]", port));
    }
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => {
            if !is_valid_port(port) {
                return None;
            }
            (host, port.parse().ok()?)
        }
        None => (text, 80),
    };
    if host == "127.0.0.1" {
        Some(("127.0.0.1", port))
    } else if host.eq_ignore_ascii_case("localhost") {
        Some(("localhost", port))
    } else {
        None
    }
}

/// Parses a loopback `http://host[:port]` `Origin` header value.
/// Operates on bytes first so non-ASCII UTF-8 never panics on slice boundaries,
/// and forbids whitespace after `http://`.
fn parse_loopback_origin(value: &[u8]) -> Option<(&'static str, u16)> {
    let trimmed = value.trim_ascii();
    let scheme = trimmed.get(..7)?;
    if !scheme.eq_ignore_ascii_case(b"http://") {
        return None;
    }
    parse_loopback_host(&trimmed[7..])
}

fn has_token(value: &[u8], expected: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(expected))
}

fn has_upgrade_token(value: &[u8]) -> bool {
    has_token(value, b"upgrade")
}

fn rewrite(bytes: &[u8], headers_end: usize, prefix: &str) -> io::Result<Request> {
    let mut lines = bytes[..headers_end - 2].split(|byte| *byte == b'\n');
    let first = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r"))
        .ok_or_else(invalid)?;
    let words: Vec<_> = first.split(|byte| *byte == b' ').collect();
    if words.len() != 3
        || words[0].is_empty()
        || !words[0].iter().copied().all(tchar)
        || !matches!(words[2], b"HTTP/1.1" | b"HTTP/1.0")
        || !words[1].iter().all(|byte| (0x21..=0x7e).contains(byte))
    {
        return Err(invalid());
    }
    let suffix = strip_capability(words[1], prefix).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dashboard capability required",
        )
    })?;
    let mut path = Vec::new();
    match suffix.first() {
        None | Some(b'?') => path.push(b'/'),
        Some(b'/') => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dashboard capability required",
            ));
        }
    }
    path.extend_from_slice(suffix);
    let mut result = Vec::new();
    result.extend_from_slice(words[0]);
    result.push(b' ');
    result.extend_from_slice(&path);
    result.push(b' ');
    result.extend_from_slice(words[2]);
    result.extend_from_slice(b"\r\n");
    let mut upgrade_websocket = false;
    let mut upgrade_count = 0usize;
    let mut connection_upgrade = false;
    let mut content_length: Option<u64> = None;
    let mut content_length_invalid = false;
    let mut transfer_encoding_chunked: Option<bool> = None;
    let mut host: Option<(&'static str, u16)> = None;
    let mut origin: Option<(&'static str, u16)> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let line = line.strip_suffix(b"\r").ok_or_else(invalid)?;
        if line.is_empty() {
            continue;
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(invalid)?;
        let (key, value) = (&line[..colon], &line[colon + 1..]);
        if key.is_empty()
            || !key.iter().copied().all(tchar)
            || value
                .iter()
                .any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
        {
            return Err(invalid());
        }
        if key.eq_ignore_ascii_case(b"host") {
            if host.is_some() {
                return Err(invalid());
            }
            host = Some(parse_loopback_host(value.trim_ascii()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "dashboard host refused")
            })?);
        }
        if key.eq_ignore_ascii_case(b"origin") {
            if origin.is_some() {
                return Err(invalid());
            }
            origin = Some(parse_loopback_origin(value).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "dashboard origin refused")
            })?);
        }
        if key.eq_ignore_ascii_case(b"connection") && has_upgrade_token(value) {
            connection_upgrade = true;
        }
        if key.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() || content_length_invalid {
                content_length_invalid = true;
            } else {
                let trimmed = value.trim_ascii();
                let parsed = (!trimmed.is_empty() && trimmed.iter().all(u8::is_ascii_digit))
                    .then(|| {
                        std::str::from_utf8(trimmed)
                            .ok()
                            .and_then(|s| s.parse().ok())
                    })
                    .flatten();
                match parsed {
                    Some(length) => content_length = Some(length),
                    None => content_length_invalid = true,
                }
            }
        }
        if key.eq_ignore_ascii_case(b"transfer-encoding") {
            let last = value
                .split(|byte| *byte == b',')
                .next_back()
                .map(<[u8]>::trim_ascii)
                .unwrap_or_default();
            transfer_encoding_chunked = Some(last.eq_ignore_ascii_case(b"chunked"));
        }
        if key.eq_ignore_ascii_case(b"upgrade") {
            upgrade_count += 1;
            if upgrade_count > 1 {
                return Err(invalid());
            }
            upgrade_websocket = value.trim_ascii().eq_ignore_ascii_case(b"websocket");
            continue;
        }
        if ![
            b"connection".as_slice(),
            b"proxy-connection",
            b"x-forwarded-prefix",
        ]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
        {
            result.extend_from_slice(line);
            result.extend_from_slice(b"\r\n");
        }
    }
    if host.is_none() {
        return Err(invalid());
    }
    if let Some(origin) = origin
        && host != Some(origin)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dashboard origin refused",
        ));
    }
    let upgrade =
        words[0] == b"GET" && words[2] == b"HTTP/1.1" && upgrade_websocket && connection_upgrade;
    if upgrade {
        result.extend_from_slice(b"Upgrade: websocket\r\n");
    }
    result.extend_from_slice(
        format!(
            "X-Forwarded-Prefix: {}\r\nConnection: {}\r\n\r\n",
            prefix.trim_end_matches('/'),
            if upgrade { "Upgrade" } else { "close" }
        )
        .as_bytes(),
    );
    let already_read = bytes[headers_end..].len() as u64;
    let body = if let Some(chunked) = transfer_encoding_chunked {
        if chunked {
            // Refuse malformed chunk bytes read with the headers here, before
            // anything reaches the runtime: once forwarded, the upload would
            // fail before a final response the runtime sent could be read.
            ChunkedScanner::new().feed(&bytes[headers_end..])?;
            Body::Chunked
        } else {
            Body::Unknown
        }
    } else if content_length_invalid {
        Body::Unknown
    } else if let Some(length) = content_length {
        Body::Length(length.saturating_sub(already_read))
    } else {
        Body::None
    };
    result.extend_from_slice(&bytes[headers_end..]);
    Ok(Request {
        bytes: result,
        upgrade,
        body,
    })
}

pub(super) fn reject(client: &mut TcpStream, error: &io::Error) {
    let status = match error.kind() {
        io::ErrorKind::PermissionDenied => "403 Forbidden",
        io::ErrorKind::FileTooLarge => "431 Request Header Fields Too Large",
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "408 Request Timeout",
        _ => "400 Bad Request",
    };
    respond(client, status);
}

fn respond(client: &mut TcpStream, status: &str) {
    let body = format!("{status}\n");
    let _ = client.set_write_timeout(Some(HEADER_WAIT));
    let _ = write!(
        client,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    fin_and_drain(client);
}

/// Sends FIN, then drains briefly within a fixed byte budget. Closing with
/// unread request bytes resets TCP on macOS and can erase a response already
/// written before the browser sees it; the drained bytes are discarded,
/// never relayed.
fn fin_and_drain(client: &mut TcpStream) {
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
    let mut remaining = MAX_HEADERS;
    let mut bytes = [0; 4096];
    let deadline = std::time::Instant::now() + Duration::from_millis(200);
    while remaining > 0 && std::time::Instant::now() < deadline {
        let limit = remaining.min(bytes.len());
        match client.read(&mut bytes[..limit]) {
            Ok(0) | Err(_) => break,
            Ok(n) => remaining -= n,
        }
    }
}

fn response_status_code(block: &[u8]) -> Option<u16> {
    let end = header_end(block)?;
    let line = block[..end - 2]
        .split(|byte| *byte == b'\n')
        .next()?
        .strip_suffix(b"\r")?;
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if rest.get(3).is_some_and(|byte| *byte != b' ') {
        return None;
    }
    if !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

fn is_interim_status(code: u16) -> bool {
    (100..=199).contains(&code) && code != 101
}

/// Strips any upstream `Referrer-Policy` header and appends
/// `Referrer-Policy: no-referrer` to a final response so the URL capability
/// path is never sent in outgoing `Referer` headers. `begin` forwards `1xx`
/// interim blocks before calling this; any `1xx` block passed directly is
/// still left untouched.
fn with_no_referrer(answer: &[u8]) -> Vec<u8> {
    let Some(end) = header_end(answer) else {
        return answer.to_vec();
    };
    let mut lines = answer[..end - 2].split(|byte| *byte == b'\n');
    let Some(status) = lines.next().and_then(|line| line.strip_suffix(b"\r")) else {
        return answer.to_vec();
    };
    if status.starts_with(b"HTTP/1.1 1") || status.starts_with(b"HTTP/1.0 1") {
        return answer.to_vec();
    }
    let mut out = Vec::with_capacity(answer.len() + 32);
    out.extend_from_slice(status);
    out.extend_from_slice(b"\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some(line) = line.strip_suffix(b"\r") else {
            return answer.to_vec();
        };
        if line.is_empty() {
            continue;
        }
        let is_referrer_policy = line
            .iter()
            .position(|byte| *byte == b':')
            .is_some_and(|colon| line[..colon].eq_ignore_ascii_case(b"referrer-policy"));
        if !is_referrer_policy {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"Referrer-Policy: no-referrer\r\n\r\n");
    out.extend_from_slice(&answer[end..]);
    out
}

enum SizePart {
    Digits,
    Bws,
    Ext,
}

enum ChunkState {
    Size {
        size: u64,
        has_digits: bool,
        part: SizePart,
        expect_lf: bool,
        line_len: usize,
    },
    Data {
        remaining: u64,
    },
    DataEnd {
        expect_lf: bool,
    },
    Trailer {
        line_len: usize,
        expect_lf: bool,
    },
    Done,
}

/// Incremental HTTP/1.1 chunked transfer-coding scanner. Reports `Ok(true)`
/// once the terminating zero-length chunk, any trailer lines, and the final
/// empty line have been seen.
struct ChunkedScanner {
    state: ChunkState,
}

impl ChunkedScanner {
    fn new() -> Self {
        Self {
            state: Self::size_state(),
        }
    }

    fn size_state() -> ChunkState {
        ChunkState::Size {
            size: 0,
            has_digits: false,
            part: SizePart::Digits,
            expect_lf: false,
            line_len: 0,
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> io::Result<bool> {
        let mut pos = 0;
        while pos < bytes.len() {
            match &mut self.state {
                ChunkState::Done => return Ok(true),
                ChunkState::Data { remaining } => {
                    let skip = (*remaining).min((bytes.len() - pos) as u64) as usize;
                    pos += skip;
                    *remaining -= skip as u64;
                    if *remaining == 0 {
                        self.state = ChunkState::DataEnd { expect_lf: false };
                    }
                }
                ChunkState::DataEnd { expect_lf } => {
                    let byte = bytes[pos];
                    pos += 1;
                    if *expect_lf {
                        if byte != b'\n' {
                            return Err(invalid());
                        }
                        self.state = Self::size_state();
                    } else if byte == b'\r' {
                        *expect_lf = true;
                    } else if byte == b'\n' {
                        self.state = Self::size_state();
                    } else {
                        return Err(invalid());
                    }
                }
                ChunkState::Size {
                    size,
                    has_digits,
                    part,
                    expect_lf,
                    line_len,
                } => {
                    let byte = bytes[pos];
                    pos += 1;
                    if *expect_lf {
                        if byte != b'\n' {
                            return Err(invalid());
                        }
                        if !*has_digits || matches!(part, SizePart::Bws) {
                            return Err(invalid());
                        }
                        self.state = if *size == 0 {
                            ChunkState::Trailer {
                                line_len: 0,
                                expect_lf: false,
                            }
                        } else {
                            ChunkState::Data { remaining: *size }
                        };
                        continue;
                    }
                    if byte == b'\r' {
                        *expect_lf = true;
                    } else if byte == b'\n' {
                        if !*has_digits || matches!(part, SizePart::Bws) {
                            return Err(invalid());
                        }
                        self.state = if *size == 0 {
                            ChunkState::Trailer {
                                line_len: 0,
                                expect_lf: false,
                            }
                        } else {
                            ChunkState::Data { remaining: *size }
                        };
                    } else {
                        *line_len += 1;
                        if *line_len > MAX_HEADERS {
                            return Err(invalid());
                        }
                        match part {
                            SizePart::Ext => {}
                            SizePart::Bws => match byte {
                                b' ' | b'\t' => {}
                                b';' => *part = SizePart::Ext,
                                _ => return Err(invalid()),
                            },
                            SizePart::Digits => match byte {
                                b'0'..=b'9' => {
                                    *size = size
                                        .checked_mul(16)
                                        .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                                        .ok_or_else(invalid)?;
                                    *has_digits = true;
                                }
                                b'a'..=b'f' => {
                                    *size = size
                                        .checked_mul(16)
                                        .and_then(|n| n.checked_add(u64::from(byte - b'a' + 10)))
                                        .ok_or_else(invalid)?;
                                    *has_digits = true;
                                }
                                b'A'..=b'F' => {
                                    *size = size
                                        .checked_mul(16)
                                        .and_then(|n| n.checked_add(u64::from(byte - b'A' + 10)))
                                        .ok_or_else(invalid)?;
                                    *has_digits = true;
                                }
                                b';' if *has_digits => *part = SizePart::Ext,
                                b' ' | b'\t' if *has_digits => *part = SizePart::Bws,
                                _ => return Err(invalid()),
                            },
                        }
                    }
                }
                ChunkState::Trailer {
                    line_len,
                    expect_lf,
                } => {
                    let byte = bytes[pos];
                    pos += 1;
                    if *expect_lf {
                        if byte != b'\n' {
                            return Err(invalid());
                        }
                        if *line_len == 0 {
                            self.state = ChunkState::Done;
                            return Ok(true);
                        }
                        *line_len = 0;
                        *expect_lf = false;
                        continue;
                    }
                    if byte == b'\r' {
                        *expect_lf = true;
                    } else if byte == b'\n' {
                        if *line_len == 0 {
                            self.state = ChunkState::Done;
                            return Ok(true);
                        }
                        *line_len = 0;
                    } else {
                        *line_len += 1;
                        if *line_len > MAX_HEADERS {
                            return Err(invalid());
                        }
                    }
                }
            }
        }
        Ok(matches!(self.state, ChunkState::Done))
    }
}

/// The upload ends alone, as in `carry`: the runtime sees the body end short,
/// and `begin` still reads and forwards the final response the runtime has
/// sent or sends, such as a `413` refusing the body unread. A runtime that
/// only closes still fails `begin`, so no response reaches the client.
fn end_short_upload(upstream: &UnixStream) {
    // The runtime may already have closed; its buffered answer still counts.
    let _ = upstream.shutdown(Shutdown::Write);
}

/// What is left of a request body after the bytes read with its headers.
enum Upload {
    Length(u64),
    Chunked(ChunkedScanner),
}

impl Upload {
    /// The body left once `forwarded` went with the headers, or `None` when
    /// none is left or its framing cannot be bounded (`Body::Unknown`, left to
    /// `carry`). A malformed chunked prefix is an error.
    fn after(body: &Body, forwarded: &[u8]) -> io::Result<Option<Self>> {
        match body {
            Body::None | Body::Unknown | Body::Length(0) => Ok(None),
            Body::Length(left) => Ok(Some(Self::Length(*left))),
            Body::Chunked => {
                let mut scanner = ChunkedScanner::new();
                Ok((!scanner.feed(forwarded)?).then_some(Self::Chunked(scanner)))
            }
        }
    }

    /// How many bytes the next read from the client may take.
    fn limit(&self, room: usize) -> usize {
        match self {
            Self::Length(left) => (*left).min(room as u64) as usize,
            Self::Chunked(_) => room,
        }
    }

    /// Accounts for `bytes` read from the client; whether the body is complete.
    fn take(&mut self, bytes: &[u8]) -> io::Result<bool> {
        match self {
            Self::Length(left) => {
                *left -= bytes.len() as u64;
                Ok(*left == 0)
            }
            Self::Chunked(scanner) => scanner.feed(bytes),
        }
    }
}

/// What is left of a final response's body once its head reached the
/// client. The mirror of `Upload`, one way: from the runtime to the
/// client, never back, so a second request on the connection is never
/// relayed; the caller closes the exchange when it ends.
enum Download {
    /// This many body bytes still have to be moved from the runtime.
    Length(u64),
    /// A chunked body; relay until the terminating zero-length chunk.
    Chunked(ChunkedScanner),
    /// Framing that ends only at the runtime's close: no length, or a
    /// transfer coding this proxy cannot count. Relay until it closes.
    Close,
}

impl Download {
    /// The body left once the head's over-run reached the client, or `None`
    /// when there is none: a HEAD request, a status that carries no body,
    /// or a body already read in full with the head. `answer` is the final
    /// response block as written to the client: head, then over-run.
    fn after(answer: &[u8], head_only: bool) -> io::Result<Option<Self>> {
        let Some(end) = header_end(answer) else {
            return Ok(None);
        };
        let head = &answer[..end];
        let forwarded = &answer[end..];
        let code = response_status_code(head);
        // Only 1xx, 204 and 304 are unconditionally bodyless: a 205 may
        // still carry its framing (a zero-length chunk, say), which the
        // client needs to see the body end.
        if head_only || code.is_some_and(|c| (100..200).contains(&c) || c == 204 || c == 304) {
            return Ok(None);
        }
        let mut length: Option<u64> = None;
        let mut transfer: Option<bool> = None;
        for line in head.split(|byte| *byte == b'\n').skip(1) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };
            let (key, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            if key.eq_ignore_ascii_case(b"transfer-encoding") {
                transfer = Some(
                    value
                        .split(|byte| *byte == b',')
                        .next_back()
                        .map(<[u8]>::trim_ascii)
                        .is_some_and(|last| last.eq_ignore_ascii_case(b"chunked")),
                );
            } else if key.eq_ignore_ascii_case(b"content-length") {
                let parsed = (!value.is_empty() && value.iter().all(u8::is_ascii_digit))
                    .then(|| std::str::from_utf8(value).ok().and_then(|s| s.parse().ok()))
                    .flatten();
                match (length, parsed) {
                    (None, Some(n)) => length = Some(n),
                    (Some(a), Some(b)) if a == b => {}
                    // A length that is malformed or disagrees with an
                    // earlier one bounds the body ambiguously: a wrong
                    // bound would cut the response short or wait for bytes
                    // that never come, so the exchange fails rather than
                    // guess.
                    _ => return Err(invalid()),
                }
            }
        }
        if let Some(chunked) = transfer {
            if !chunked {
                return Ok(Some(Self::Close));
            }
            let mut scanner = ChunkedScanner::new();
            if scanner.feed(forwarded)? {
                return Ok(None);
            }
            return Ok(Some(Self::Chunked(scanner)));
        }
        match length {
            Some(n) => {
                let left = n.saturating_sub(forwarded.len() as u64);
                Ok((left > 0).then_some(Self::Length(left)))
            }
            // No length: close-delimited, ending at the runtime's close.
            None => Ok(Some(Self::Close)),
        }
    }

    /// Relays what is left from the runtime to the client, ending at the
    /// body's end, the runtime's close, or the read timeout `begin` set.
    fn relay(&mut self, client: &TcpStream, upstream: &UnixStream) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        loop {
            let limit = match self {
                Self::Length(left) => (*left).min(buf.len() as u64) as usize,
                _ => buf.len(),
            };
            let mut from = upstream;
            let n = from.read(&mut buf[..limit])?;
            if n == 0 {
                return Ok(());
            }
            let mut to = client;
            to.write_all(&buf[..n])?;
            match self {
                Self::Length(left) => {
                    *left -= n as u64;
                    if *left == 0 {
                        return Ok(());
                    }
                }
                Self::Chunked(scanner) => {
                    if scanner.feed(&buf[..n])? {
                        return Ok(());
                    }
                }
                Self::Close => {}
            }
        }
    }
}

/// Whether the request is a HEAD, whose response carries no body however
/// its headers read.
fn head_only(request: &Request) -> bool {
    request.bytes.split(|byte| *byte == b' ').next() == Some(b"HEAD".as_slice())
}

/// How an upload failed, which decides what becomes of the runtime connection.
enum UploadFailure {
    /// The runtime refused or stalled the body: the upload ends alone and
    /// `begin` still forwards a final response the runtime sent.
    Runtime(io::Error),
    /// The client failed or sent a malformed body: the runtime connection is
    /// shut down so `begin` stops waiting for an answer that will not come.
    Client(io::Error),
}

/// Whether a socket wait only used up its slice.
fn waited(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Uploads the rest of the request body from the client to the runtime while
/// `begin` reads the runtime's responses. It ends at the end of the body; when
/// the client closes short of it (see `end_short_upload`); or once `stop` is
/// set because the client has its final response, leaving what the client
/// still sends to `carry`. Bytes already read from the client are written
/// first, for at most `HEADER_WAIT` after `stop`, so `carry` relays the rest
/// in order; a runtime that neither reads them nor closes in that time has its
/// upload ended.
fn upload_body(
    mut left: Upload,
    client: &TcpStream,
    upstream: &UnixStream,
    stop: &AtomicBool,
) -> io::Result<()> {
    match relay_upload(&mut left, client, upstream, stop) {
        Ok(()) => Ok(()),
        Err(UploadFailure::Runtime(error)) => {
            end_short_upload(upstream);
            Err(error)
        }
        Err(UploadFailure::Client(error)) => {
            let _ = upstream.shutdown(Shutdown::Both);
            Err(error)
        }
    }
}

fn relay_upload(
    left: &mut Upload,
    mut client: &TcpStream,
    mut upstream: &UnixStream,
    stop: &AtomicBool,
) -> Result<(), UploadFailure> {
    // Each wait lasts one slice so the upload sees `stop` promptly. A client
    // whose timeout cannot be set is not read at all: a read without a timeout
    // could not be stopped.
    client
        .set_read_timeout(Some(UPLOAD_SLICE))
        .map_err(UploadFailure::Runtime)?;
    upstream
        .set_write_timeout(Some(UPLOAD_SLICE))
        .map_err(UploadFailure::Runtime)?;
    let idle = crate::proxy::IDLE_TIMEOUT;
    let mut buf = [0u8; 8192];
    let mut active = Instant::now();
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if active.elapsed() >= idle {
            return Err(UploadFailure::Client(io::Error::new(
                io::ErrorKind::TimedOut,
                "dashboard request body stalled",
            )));
        }
        let limit = left.limit(buf.len());
        let n = match client.read(&mut buf[..limit]) {
            Ok(n) => n,
            Err(error) if waited(&error) => continue,
            Err(error) => return Err(UploadFailure::Client(error)),
        };
        if n == 0 {
            end_short_upload(upstream);
            return Ok(());
        }
        active = Instant::now();
        let complete = left.take(&buf[..n]).map_err(UploadFailure::Client)?;
        let mut sent = 0;
        let mut stopped: Option<Instant> = None;
        while sent < n {
            match upstream.write(&buf[sent..n]) {
                Ok(0) => {
                    return Err(UploadFailure::Runtime(io::ErrorKind::WriteZero.into()));
                }
                Ok(written) => {
                    sent += written;
                    active = Instant::now();
                }
                Err(error) if waited(&error) => {
                    let late = if stop.load(Ordering::Acquire) {
                        stopped.get_or_insert_with(Instant::now).elapsed() >= HEADER_WAIT
                    } else {
                        active.elapsed() >= idle
                    };
                    if late {
                        return Err(UploadFailure::Runtime(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "dashboard stopped reading the request body",
                        )));
                    }
                }
                Err(error) => return Err(UploadFailure::Runtime(error)),
            }
        }
        if complete {
            return Ok(());
        }
    }
}

/// Starts uploading what is left of `request`'s body, if anything is.
fn start_upload<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    request: &'env Request,
    client: &'env TcpStream,
    upstream: &'env UnixStream,
    stop: &'env AtomicBool,
) -> io::Result<Option<ScopedJoinHandle<'scope, io::Result<()>>>> {
    let forwarded_start = header_end(&request.bytes).expect("rewrite wrote the header terminator");
    let Some(left) = Upload::after(&request.body, &request.bytes[forwarded_start..])? else {
        return Ok(None);
    };
    thread::Builder::new()
        .spawn_scoped(scope, move || upload_body(left, client, upstream, stop))
        .map(Some)
}

/// Sets `stop` when dropped, so that leaving the scope early, even by a
/// panic, never waits on an upload for longer than its slice.
struct StopUpload<'a>(&'a AtomicBool);

impl Drop for StopUpload<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Forwards interim responses until the runtime's final response, which it
/// returns with `Referrer-Policy: no-referrer`, or `None` after too many
/// interim responses. The body upload starts at once, even when the client
/// asked for a `100` first (`Expect: 100-continue`): such a client may send
/// its body before the `100`, and a runtime may wait for that body without
/// ever sending one. A client that does wait simply sends nothing until the
/// `100` is forwarded here, or until the final response stops the upload.
fn await_final<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    request: &'env Request,
    mut client: &'env TcpStream,
    mut upstream: &'env UnixStream,
    stop: &'env AtomicBool,
    upload: &mut Option<ScopedJoinHandle<'scope, io::Result<()>>>,
) -> io::Result<Option<Vec<u8>>> {
    *upload = start_upload(scope, request, client, upstream, stop)?;
    let mut pending = Vec::new();
    let mut interim_count = 0usize;
    loop {
        let answer = read_headers_after(&mut upstream, pending)?;
        let end = header_end(&answer).expect("read_headers_after found the terminator");
        if !response_status_code(&answer).is_some_and(is_interim_status) {
            return Ok(Some(with_no_referrer(&answer)));
        }
        interim_count += 1;
        if interim_count > MAX_INTERIM_RESPONSES {
            return Ok(None);
        }
        client.write_all(&answer[..end])?;
        pending = answer[end..].to_vec();
    }
}

/// Relays one ordinary HTTP exchange through the final response and its
/// body, uploading the request body alongside. Whether the final response
/// reached the client (`false` after too many interim responses).
///
/// The final response is written while the upload still runs, so neither
/// waits on the other; the upload is then stopped and joined. Once the client
/// has a final response, a failed upload, such as a runtime that refused the
/// body, does not take it back. Without one, any failure is an error.
fn exchange(client: &TcpStream, upstream: &UnixStream, request: &Request) -> io::Result<bool> {
    let stop = AtomicBool::new(false);
    let (answered, uploaded) =
        thread::scope(|scope| {
            let _stop = StopUpload(&stop);
            let mut upload = None;
            let answered = await_final(scope, request, client, upstream, &stop, &mut upload)
                .and_then(|answer| match answer {
                    Some(answer) => {
                        let mut client = client;
                        client.write_all(&answer)?;
                        // The head is with the client; its body still
                        // belongs to the runtime's socket. Relay it one
                        // way — never back — so the exchange forwards the
                        // whole response and no second request.
                        if let Some(mut left) = Download::after(&answer, head_only(request))? {
                            // A streaming body may pause between chunks and
                            // a client may read slowly: the body relay waits
                            // on the idle timeout, not the header wait the
                            // head needed. A refused change (macOS, peer
                            // closed) must not lose a response already read.
                            let _ = upstream.set_read_timeout(Some(crate::proxy::IDLE_TIMEOUT));
                            let _ = client.set_write_timeout(Some(crate::proxy::IDLE_TIMEOUT));
                            left.relay(client, upstream)?;
                        }
                        Ok(true)
                    }
                    None => Ok(false),
                });
            stop.store(true, Ordering::Release);
            if !matches!(answered, Ok(true)) {
                // Nothing more goes through: wake an upload blocked on the runtime.
                let _ = upstream.shutdown(Shutdown::Both);
            }
            let uploaded = upload.map_or(Ok(()), |upload| {
                upload
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("dashboard upload panicked")))
            });
            (answered, uploaded)
        });
    // The upload's slice must not outlive it: `carry` reads without one.
    let _ = client.set_read_timeout(None);
    match answered {
        Ok(answered) => Ok(answered),
        Err(error) => Err(uploaded.err().unwrap_or(error)),
    }
}

/// What `begin` made of the connection.
pub(super) enum Begin {
    /// A confirmed WebSocket 101 response: the connection is a byte relay,
    /// for `carry` to take over.
    Upgrade,
    /// A plain HTTP exchange, complete through its final response's body:
    /// to be closed with `close_exchange`, never relayed, so a runtime
    /// that keeps the connection alive cannot receive a later request
    /// without its own capability, `Host` and `Origin` check.
    Exchange,
}

/// Closes a plain HTTP connection whose exchange `begin` completed: the
/// runtime connection is shut down and the client gets FIN after its final
/// response, then a brief bounded drain. No byte is relayed either way.
pub(super) fn close_exchange(client: &mut TcpStream, upstream: &mut UnixStream) {
    let _ = upstream.shutdown(Shutdown::Both);
    fin_and_drain(client);
}

/// Do not tunnel an Upgrade attempt until the runtime actually switches.
/// A rejected handshake gets a complete error response and closes, even if
/// the runtime tries to keep that connection alive. Ordinary HTTP responses
/// always receive `Referrer-Policy: no-referrer` so the URL capability stays
/// out of outgoing navigation headers on both Linux and macOS.
///
/// `Ok(Begin::Upgrade)` is returned only after a confirmed 101, when the
/// caller may relay bytes. A plain exchange returns `Ok(Begin::Exchange)`:
/// the caller must close the connection rather than relay it.
pub(super) fn begin(
    client: &mut TcpStream,
    upstream: &mut UnixStream,
    request: Request,
) -> io::Result<Begin> {
    // Both runtime limits are set before the runtime has the request, so no
    // `upstream` option change whose error `begin` returns follows its
    // delivery. Once the runtime has the request it may answer and close at
    // once, and macOS can reject a later option change on a socket whose peer
    // has closed with `EINVAL`. That ordering window is one possible
    // explanation for an `EINVAL` seen from `begin` on macOS CI; the failure
    // did not show which call failed.
    let wait = if request.upgrade {
        HEADER_WAIT
    } else {
        crate::proxy::IDLE_TIMEOUT
    };
    upstream.set_write_timeout(Some(HEADER_WAIT))?;
    upstream.set_read_timeout(Some(wait))?;
    upstream.write_all(&request.bytes)?;
    if request.upgrade {
        let answer = read_headers(upstream)?;
        let status = answer
            .split(|byte| *byte == b'\n')
            .next()
            .unwrap_or_default();
        if !status.starts_with(b"HTTP/1.1 101 ") {
            respond(client, "502 Bad Gateway");
            return Err(io::Error::other("dashboard refused WebSocket upgrade"));
        }
        client.set_write_timeout(Some(HEADER_WAIT))?;
        client.write_all(&answer)?;
        // macOS refuses a timeout change once the peer has closed. That must
        // not lose a response already written, and `carry` sets the limits it
        // needs.
        let _ = upstream.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        Ok(Begin::Upgrade)
    } else {
        client.set_write_timeout(Some(HEADER_WAIT))?;
        if !exchange(client, upstream, &request)? {
            respond(client, "502 Bad Gateway");
            return Err(io::Error::other(
                "dashboard received too many interim responses",
            ));
        }
        // See the upgrade branch: a response already relayed survives a
        // refused timeout reset.
        let _ = upstream.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        Ok(Begin::Exchange)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &[u8]) -> io::Result<Vec<u8>> {
        let end = text
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        rewrite(text, end, "/capability/").map(|request| request.bytes)
    }

    #[test]
    fn the_capability_is_required_before_any_request_is_forwarded() {
        for path in [
            "/",
            "/api/auth/me",
            "/wrong/",
            "/capability-wrong/",
            "http://127.0.0.1/capability/",
        ] {
            assert!(
                request(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn legal_header_names_and_opaque_values_are_preserved() {
        let out = request(
            b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX_Trace.Id!#$%&'*+^`|~: \xff\r\n\r\n",
        )
        .unwrap();
        let field = b"X_Trace.Id!#$%&'*+^`|~: \xff\r\n";
        assert!(out.windows(field.len()).any(|part| part == field));
    }

    #[test]
    fn large_localhost_cookies_are_accepted_and_header_limits_are_explicit() {
        let text = format!(
            "GET /capability/ HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
            "x".repeat(32 * 1024)
        );
        assert!(request(text.as_bytes()).is_ok());
        let too_large = vec![b'x'; MAX_HEADERS + 1];
        assert_eq!(
            read_headers(&mut io::Cursor::new(too_large))
                .unwrap_err()
                .kind(),
            io::ErrorKind::FileTooLarge
        );
        for text in [
            b"GET /capability/ HTTP/1.1\r\nHost: localhost\r\nBad Name: x\r\n\r\n".as_slice(),
            b"GET /capability/ HTTP/1.1\r\nHost: localhost\r\nGood: bad\x01value\r\n\r\n",
        ] {
            assert_eq!(
                request(text).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        for (kind, status) in [
            (io::ErrorKind::InvalidData, "400 Bad Request"),
            (
                io::ErrorKind::FileTooLarge,
                "431 Request Header Fields Too Large",
            ),
        ] {
            let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
            let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            reject(&mut server, &io::Error::new(kind, "invalid"));
            drop(server);
            let mut answer = String::new();
            browser.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with(&format!("HTTP/1.1 {status}\r\n")));
            assert!(answer.ends_with(&format!("{status}\n")));
        }
    }

    #[test]
    fn a_rejected_upgrade_cannot_relay_a_later_request() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            runtime
                .write_all(
                    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
            let mut later = Vec::new();
            runtime.read_to_end(&mut later).unwrap();
            assert!(
                later.is_empty(),
                "relayed a request after a rejected upgrade"
            );
        });
        let bytes =
            b"GET /capability/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        browser
            .write_all(b"GET /capability/later HTTP/1.1\r\n\r\n")
            .unwrap();
        assert!(begin(&mut client, &mut upstream, request).is_err());
        drop(upstream);
        let _ = client.shutdown(std::net::Shutdown::Both);
        drop(client);
        let mut answer = String::new();
        let _ = browser.read_to_string(&mut answer);
        assert!(answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        server.join().unwrap();
    }

    #[test]
    fn a_plain_exchange_cannot_relay_a_later_request() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            // A keep-alive runtime: it answers and holds the connection open.
            runtime
                .write_all(
                    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
                )
                .unwrap();
            let mut later = Vec::new();
            runtime.read_to_end(&mut later).unwrap();
            assert!(
                later.is_empty(),
                "relayed a request after a plain exchange: {later:?}"
            );
        });
        let bytes = b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        assert!(!request.upgrade);
        // Relays the connection as the dashboard listener does.
        let proxy =
            std::thread::spawn(
                move || match begin(&mut client, &mut upstream, request).unwrap() {
                    Begin::Upgrade => crate::relay::carry(&client, &upstream, HEADER_WAIT),
                    Begin::Exchange => close_exchange(&mut client, &mut upstream),
                },
            );
        // A second request on the same connection, sent while the first
        // exchange runs: it must never reach the runtime.
        browser
            .write_all(b"GET /capability/later HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        browser.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
        assert!(answer.ends_with("\r\n\r\nok"), "{answer:?}");
        proxy.join().unwrap();
        server.join().unwrap();
    }

    /// A body that follows its head in a later write, as a server that
    /// writes the two separately sends it: the client gets the whole
    /// response, and the exchange closes at the body's end even though the
    /// runtime holds the connection open.
    #[test]
    fn a_plain_exchange_relays_a_body_behind_its_head_and_closes_at_its_end() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            runtime
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n",
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            runtime.write_all(b"later").unwrap();
            // The runtime keeps the connection open; the exchange must
            // still end at the body's end, and nothing may flow back.
            let mut later = Vec::new();
            runtime.read_to_end(&mut later).unwrap();
            assert!(
                later.is_empty(),
                "relayed a request after a plain exchange: {later:?}"
            );
        });
        let bytes = b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        let proxy =
            std::thread::spawn(
                move || match begin(&mut client, &mut upstream, request).unwrap() {
                    Begin::Upgrade => crate::relay::carry(&client, &upstream, HEADER_WAIT),
                    Begin::Exchange => close_exchange(&mut client, &mut upstream),
                },
            );
        let mut answer = String::new();
        browser.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
        assert!(answer.ends_with("\r\n\r\nlater"), "{answer:?}");
        proxy.join().unwrap();
        server.join().unwrap();
    }

    /// The body a final head leaves, by its framing: no body for a HEAD or
    /// a status that carries none, a 205 keeping its framing, a length net
    /// of the head's over-run, close-delimited without one, and a malformed
    /// or conflicting length refused rather than guessed.
    #[test]
    fn a_download_is_bound_by_its_framing() {
        let after = |answer: &[u8], head_only: bool| Download::after(answer, head_only);
        // A HEAD and the bodyless statuses leave nothing, however the head
        // reads.
        assert!(
            after(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", true)
                .unwrap()
                .is_none()
        );
        for head in [
            &b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n"[..],
            b"HTTP/1.1 304 Not Modified\r\n\r\n",
            b"HTTP/1.1 199 Miscellaneous\r\n\r\n",
        ] {
            assert!(after(head, false).unwrap().is_none(), "{head:?}");
        }
        // A 205 is not unconditionally bodyless: its framing is relayed.
        assert!(matches!(
            after(
                b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n",
                false
            )
            .unwrap(),
            Some(Download::Chunked(_))
        ));
        // A length nets out the bytes the head's read already delivered.
        assert!(matches!(
            after(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", false).unwrap(),
            Some(Download::Length(2))
        ));
        assert!(
            after(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", false)
                .unwrap()
                .is_none()
        );
        // No length: close-delimited.
        assert!(matches!(
            after(b"HTTP/1.1 200 OK\r\n\r\n", false).unwrap(),
            Some(Download::Close)
        ));
        // Repeated identical lengths are fine; a malformed or disagreeing
        // one fails the exchange rather than guess a bound.
        assert!(matches!(
            after(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                false
            )
            .unwrap(),
            Some(Download::Length(5))
        ));
        assert!(
            after(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
                false
            )
            .is_err()
        );
        assert!(after(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", false).is_err());
    }

    /// A HEAD whose response head carries a length: the client gets the
    /// head and the close at once, not a wait for body bytes that never
    /// come, while the runtime holds the connection open.
    #[test]
    fn a_plain_exchange_answers_a_head_without_waiting_for_a_body() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let request = read_headers(&mut runtime).unwrap();
            assert!(request.starts_with(b"HEAD "), "{request:?}");
            runtime
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n",
                )
                .unwrap();
            let mut later = Vec::new();
            runtime.read_to_end(&mut later).unwrap();
            assert!(later.is_empty(), "relayed after a HEAD: {later:?}");
        });
        let bytes = b"HEAD /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        let proxy =
            std::thread::spawn(
                move || match begin(&mut client, &mut upstream, request).unwrap() {
                    Begin::Upgrade => crate::relay::carry(&client, &upstream, HEADER_WAIT),
                    Begin::Exchange => close_exchange(&mut client, &mut upstream),
                },
            );
        let mut answer = String::new();
        browser.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
        assert!(answer.ends_with("\r\n\r\n"), "{answer:?}");
        proxy.join().unwrap();
        server.join().unwrap();
    }

    /// A chunked body, also written behind its head: relayed through its
    /// last chunk, then closed while the runtime still holds the connection.
    #[test]
    fn a_plain_exchange_relays_a_chunked_body_to_its_last_chunk() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            runtime
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            runtime
                .write_all(b"2\r\nok\r\n5\r\nlater\r\n0\r\nX-T: v\r\n\r\n")
                .unwrap();
            let mut later = Vec::new();
            runtime.read_to_end(&mut later).unwrap();
            assert!(
                later.is_empty(),
                "relayed a request after a plain exchange: {later:?}"
            );
        });
        let bytes = b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        let proxy =
            std::thread::spawn(
                move || match begin(&mut client, &mut upstream, request).unwrap() {
                    Begin::Upgrade => crate::relay::carry(&client, &upstream, HEADER_WAIT),
                    Begin::Exchange => close_exchange(&mut client, &mut upstream),
                },
            );
        let mut answer = String::new();
        browser.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer:?}");
        assert!(
            answer.ends_with("2\r\nok\r\n5\r\nlater\r\n0\r\nX-T: v\r\n\r\n"),
            "{answer:?}"
        );
        proxy.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn an_oversized_request_receives_431_despite_its_unread_remainder() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let error = authorize(&mut client, "/capability/")
                .err()
                .expect("oversized");
            reject(&mut client, &error);
        });
        let request = format!(
            "GET /capability/ HTTP/1.1\r\nCookie: {}\r\n\r\n",
            "x".repeat(70000)
        );
        let _ = browser.write_all(request.as_bytes());
        let mut response = String::new();
        browser.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
        server.join().unwrap();
    }

    #[test]
    fn a_browser_can_refresh_the_basename_without_a_trailing_slash() {
        for path in ["/capability", "/capability?profile=default"] {
            let out = request(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .unwrap();
            let target = if path.contains('?') {
                "/?profile=default"
            } else {
                "/"
            };
            assert!(
                String::from_utf8(out)
                    .unwrap()
                    .starts_with(&format!("GET {target} HTTP/1.1\r\n"))
            );
        }
    }

    #[test]
    fn paths_and_proxy_headers_are_rewritten_without_losing_query_body_or_websocket_upgrade() {
        let out = request(b"POST /capability/api/chat?profile=default HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Prefix: /forged\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nabc").unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("POST /api/chat?profile=default HTTP/1.1\r\n"));
        assert!(out.contains("X-Forwarded-Prefix: /capability\r\nConnection: close\r\n"));
        assert!(!out.contains("forged") && !out.contains("keep-alive"));
        assert!(out.ends_with("\r\n\r\nabc"));
        let out = request(
            b"GET /capability/api/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Connection: Upgrade\r\n")
        );
    }

    #[test]
    fn non_loopback_host_and_cross_origin_requests_are_refused() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:41003",
            "localhost",
            "LOCALHOST:8080",
            "[::1]",
            "[::1]:41003",
        ] {
            assert!(
                request(format!("GET /capability/ HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
                    .is_ok(),
                "expected loopback host {host} to be accepted"
            );
        }
        for host in [
            "evil.example",
            "evil.example:41003",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
            "[::1]:0",
            "",
        ] {
            assert_eq!(
                request(format!("GET /capability/ HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "expected non-loopback host {host:?} to be refused"
            );
        }
        assert_eq!(
            request(b"GET /capability/ HTTP/1.1\r\n\r\n")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
            "HTTP/1.1 without Host must be rejected"
        );
        assert_eq!(
            request(b"GET /capability/ HTTP/1.0\r\n\r\n")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
            "HTTP/1.0 without Host must be rejected"
        );
        assert!(
            request(b"GET /capability/ HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").is_ok(),
            "HTTP/1.0 with loopback Host must be accepted"
        );
        assert_eq!(
            request(b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\n\r\n")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
            "duplicate Host must be rejected"
        );
        for (host, origin) in [
            ("127.0.0.1:41003", "http://127.0.0.1:41003"),
            ("localhost:8080", "http://LOCALHOST:8080"),
            ("[::1]:41003", "http://[::1]:41003"),
            ("127.0.0.1", "HTTP://127.0.0.1"),
            ("127.0.0.1:80", "http://127.0.0.1"),
        ] {
            assert!(
                request(
                    format!(
                        "GET /capability/ HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\r\n"
                    )
                    .as_bytes()
                )
                .is_ok(),
                "expected matching loopback origin {origin} for host {host} to be accepted"
            );
        }
        for origin in [
            "http://evil.example",
            "https://evil.example",
            "https://127.0.0.1:41003",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.1:41003/path",
            "http:// 127.0.0.1:41003",
            "http://127.0.0.1:3000",
            "http://localhost:41003",
            "éééé",
            "null",
            "",
        ] {
            assert_eq!(
                request(
                    format!(
                        "GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nOrigin: {origin}\r\n\r\n"
                    )
                    .as_bytes()
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::PermissionDenied,
                "expected cross-origin {origin:?} to be refused"
            );
        }
        assert_eq!(
            request(
                b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nOrigin: http://127.0.0.1:41003\r\nOrigin: http://127.0.0.1:41003\r\n\r\n"
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData,
            "duplicate Origin must be rejected"
        );
        assert_eq!(
            request(
                b"GET /capability/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nOrigin: https://evil.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied,
            "cross-origin WebSocket upgrade must be refused"
        );
        assert_eq!(
            request(
                b"GET /capability/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: other\r\n\r\n"
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData,
            "duplicate Upgrade must be rejected"
        );
        // Non-GET or missing Connection: Upgrade must not trigger upgrade relay.
        let post_upgrade = b"POST /capability/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let out = rewrite(post_upgrade, post_upgrade.len(), "/capability/").unwrap();
        assert!(!out.upgrade);
        let text = String::from_utf8(out.bytes).unwrap();
        assert!(!text.contains("Upgrade:"));
        assert!(text.contains("Connection: close\r\n"));
    }

    #[test]
    fn responses_always_carry_no_referrer_policy() {
        let rewritten = with_no_referrer(
            b"HTTP/1.1 200 OK\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nok",
        );
        let text = String::from_utf8(rewritten).unwrap();
        assert!(!text.contains("unsafe-url"));
        assert!(text.contains("Referrer-Policy: no-referrer\r\n\r\nok"));
        assert_eq!(
            text.matches("Referrer-Policy:").count(),
            1,
            "must replace existing Referrer-Policy"
        );
    }

    #[test]
    fn interim_responses_are_forwarded_and_final_response_gets_no_referrer() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            runtime
                .write_all(
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nok",
                )
                .unwrap();
        });
        let bytes = b"POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nExpect: 100-continue\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        begin(&mut client, &mut upstream, request).unwrap();
        drop(upstream);
        let _ = client.shutdown(std::net::Shutdown::Both);
        drop(client);
        let mut answer = String::new();
        browser.read_to_string(&mut answer).unwrap();
        let rest = answer
            .strip_prefix("HTTP/1.1 100 Continue\r\n\r\n")
            .expect("client must receive 100 Continue block first");
        assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!rest.contains("unsafe-url"));
        assert_eq!(
            rest.matches("Referrer-Policy: no-referrer\r\n").count(),
            1,
            "final response must contain exactly one Referrer-Policy: no-referrer"
        );
        assert!(rest.ends_with("\r\n\r\nok"));
        server.join().unwrap();
    }

    /// A runtime may answer and close as soon as it has the request, and
    /// macOS can reject later socket option changes with `EINVAL`. `begin`
    /// must not need one after that point: the runtime sees both limits
    /// already set.
    #[test]
    fn runtime_limits_are_set_before_the_runtime_has_the_request() {
        let cookie = "x".repeat(48 * 1024);
        for (head, reply, read_limit) in [
            (
                "POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nExpect: 100-continue\r\n",
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    .as_slice(),
                crate::proxy::IDLE_TIMEOUT,
            ),
            (
                "GET /capability/ws HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                HEADER_WAIT,
            ),
        ] {
            let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
            let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let (mut client, _) = listener.accept().unwrap();
            let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
            // Small buffers and a large request keep `begin` in `write_all`
            // while the runtime looks, so a limit set after the write is seen
            // as missing rather than winning a race.
            rustix::net::sockopt::set_socket_send_buffer_size(&upstream, 4096).unwrap();
            rustix::net::sockopt::set_socket_recv_buffer_size(&runtime, 4096).unwrap();
            // Same socket as `upstream`: its options are what `begin` set.
            let seen = upstream.try_clone().unwrap();
            let server = std::thread::spawn(move || {
                runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
                let mut first = vec![0; 16];
                runtime.read_exact(&mut first).unwrap();
                let limits = (seen.read_timeout().unwrap(), seen.write_timeout().unwrap());
                let _request = read_headers_after(&mut runtime, first).unwrap();
                runtime.write_all(reply).unwrap();
                limits
            });
            let bytes = format!("{head}Cookie: {cookie}\r\n\r\n");
            let bytes = bytes.as_bytes();
            let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
            begin(&mut client, &mut upstream, request).unwrap();
            assert_eq!(
                server.join().unwrap(),
                (Some(read_limit), Some(HEADER_WAIT)),
                "runtime limits must be in place before the request is written"
            );
            drop(upstream);
            let _ = client.shutdown(std::net::Shutdown::Both);
            drop(client);
            let mut answer = String::new();
            browser.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with(std::str::from_utf8(&reply[..12]).unwrap()));
        }
    }

    #[test]
    fn excessive_interim_responses_are_rejected_with_502() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            let interim = "HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM_RESPONSES + 1);
            let _ = runtime.write_all(interim.as_bytes());
        });
        let bytes = b"GET /capability/ HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n\r\n";
        let request = rewrite(bytes, bytes.len(), "/capability/").unwrap();
        assert!(begin(&mut client, &mut upstream, request).is_err());
        drop(upstream);
        let _ = client.shutdown(std::net::Shutdown::Both);
        drop(client);
        let mut answer = String::new();
        let _ = browser.read_to_string(&mut answer);
        assert!(answer.contains("HTTP/1.1 502 Bad Gateway\r\n"));
        server.join().unwrap();
    }

    #[test]
    fn a_client_that_waits_for_the_interim_100_gets_its_body_relayed() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        browser.set_write_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        let proxy = std::thread::spawn(move || {
            let request = authorize(&mut client, "/capability/").unwrap();
            begin(&mut client, &mut upstream, request).unwrap();
            drop(upstream);
            let _ = client.shutdown(std::net::Shutdown::Both);
            drop(client);
        });
        let server = std::thread::spawn(move || {
            runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
            runtime.set_write_timeout(Some(HEADER_WAIT)).unwrap();
            let request = read_headers(&mut runtime).unwrap();
            let end = header_end(&request).unwrap();
            let mut body = request[end..].to_vec();
            runtime.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            while body.len() < 5 {
                let mut part = [0u8; 5];
                let need = 5 - body.len();
                let n = runtime.read(&mut part[..need]).unwrap();
                assert!(n > 0, "runtime saw EOF before 5 body bytes");
                body.extend_from_slice(&part[..n]);
            }
            runtime
                .write_all(
                    b"HTTP/1.1 200 OK\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nok",
                )
                .unwrap();
            body
        });
        browser
            .write_all(
                b"POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            )
            .unwrap();
        let interim = read_headers(&mut browser).unwrap();
        let interim_end = header_end(&interim).unwrap();
        assert_eq!(&interim[..interim_end], b"HTTP/1.1 100 Continue\r\n\r\n");
        browser.write_all(b"abcde").unwrap();
        let mut tail = interim[interim_end..].to_vec();
        browser.read_to_end(&mut tail).unwrap();
        let final_response = String::from_utf8(tail).unwrap();
        assert!(final_response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!final_response.contains("unsafe-url"));
        assert_eq!(
            final_response
                .matches("Referrer-Policy: no-referrer\r\n")
                .count(),
            1,
            "final response must contain exactly one Referrer-Policy: no-referrer"
        );
        assert!(final_response.ends_with("\r\n\r\nok"));
        proxy.join().unwrap();
        assert_eq!(server.join().unwrap(), b"abcde");
    }

    #[test]
    fn a_final_response_sent_before_the_body_survives_a_short_client_upload() {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        browser.set_write_timeout(Some(HEADER_WAIT)).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let (mut upstream, mut runtime) = UnixStream::pair().unwrap();
        runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        // The runtime answers 100 and then 413 before reading any body: both
        // are already buffered when `begin` first reads the runtime.
        runtime
            .write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 413 Content Too Large\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nno",
            )
            .unwrap();
        runtime.shutdown(std::net::Shutdown::Write).unwrap();
        // The upload may stop at the 413 before it reads the short body;
        // the exchange is then closed, as the dashboard listener does.
        let proxy = std::thread::spawn(move || {
            let request = authorize(&mut client, "/capability/").unwrap();
            let result = begin(&mut client, &mut upstream, request);
            if let Ok(Begin::Exchange) = &result {
                close_exchange(&mut client, &mut upstream);
            }
            drop(upstream);
            let _ = client.shutdown(std::net::Shutdown::Both);
            drop(client);
            result
        });
        browser
            .write_all(
                b"POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            )
            .unwrap();
        // The 100 reaching the browser means the proxy is relaying the body.
        let interim = read_headers(&mut browser).unwrap();
        let interim_end = header_end(&interim).unwrap();
        assert_eq!(&interim[..interim_end], b"HTTP/1.1 100 Continue\r\n\r\n");
        browser.write_all(b"ab").unwrap();
        browser.shutdown(std::net::Shutdown::Write).unwrap();
        let mut tail = interim[interim_end..].to_vec();
        browser.read_to_end(&mut tail).unwrap();
        let final_response = String::from_utf8(tail).unwrap();
        assert!(
            final_response.starts_with("HTTP/1.1 413 Content Too Large\r\n"),
            "{final_response:?}"
        );
        assert!(!final_response.contains("unsafe-url"));
        assert_eq!(
            final_response
                .matches("Referrer-Policy: no-referrer\r\n")
                .count(),
            1,
            "final response must contain exactly one Referrer-Policy: no-referrer"
        );
        assert!(final_response.ends_with("\r\n\r\nno"));
        proxy.join().unwrap().unwrap();
        // The runtime saw the request headers. The short body reaches it
        // only when the upload relayed it before the early final response
        // stopped the upload; nothing beyond the declared body is ever
        // relayed now that the exchange is closed rather than carried.
        let mut seen = Vec::new();
        runtime.read_to_end(&mut seen).unwrap();
        let end = header_end(&seen).unwrap();
        assert!(seen[end..].len() <= 2, "{seen:?}");
    }

    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    const EARLY_413: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 413 Content Too Large\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nno";
    const OK: &[u8] =
        b"HTTP/1.1 200 OK\r\nReferrer-Policy: unsafe-url\r\nContent-Length: 2\r\n\r\nok";

    /// Each request body framing, with a five-byte body split in two parts.
    const FRAMINGS: [(&str, &[u8], &[u8]); 2] = [
        ("Content-Length: 5", b"ab", b"cde"),
        (
            "Transfer-Encoding: chunked",
            b"5\r\nab",
            b"cde\r\n0\r\n\r\n",
        ),
    ];

    /// A browser, the proxy's ends of its connection and of the runtime's,
    /// and the runtime; the test's ends wait at most `HEADER_WAIT`.
    fn connected() -> (TcpStream, TcpStream, UnixStream, UnixStream) {
        let listener = crate::test_ports::tcp_listener(std::net::Ipv4Addr::LOCALHOST);
        let browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        browser.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        browser.set_write_timeout(Some(HEADER_WAIT)).unwrap();
        let (client, _) = listener.accept().unwrap();
        let (upstream, runtime) = UnixStream::pair().unwrap();
        runtime.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        runtime.set_write_timeout(Some(HEADER_WAIT)).unwrap();
        (browser, client, upstream, runtime)
    }

    /// Relays one connection as the dashboard listener does.
    fn proxy(
        mut client: TcpStream,
        mut upstream: UnixStream,
    ) -> thread::JoinHandle<io::Result<()>> {
        thread::spawn(move || {
            let request = authorize(&mut client, "/capability/")?;
            match begin(&mut client, &mut upstream, request)? {
                Begin::Upgrade => crate::relay::carry(&client, &upstream, HEADER_WAIT),
                Begin::Exchange => close_exchange(&mut client, &mut upstream),
            }
            Ok(())
        })
    }

    #[test]
    fn malformed_initial_chunked_prefix_is_rejected_before_forwarding() {
        let (mut browser, mut client, upstream, mut runtime) = connected();
        let proxy = thread::spawn(move || {
            let result = authorize(&mut client, "/capability/");
            if let Err(error) = &result {
                reject(&mut client, error);
            }
            drop(upstream);
            result.map(|_| ())
        });
        browser
            .write_all(
                b"POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n",
            )
            .unwrap();

        let mut response = read_headers(&mut browser).unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "{response:?}"
        );
        browser.read_to_end(&mut response).unwrap();
        assert!(response.ends_with(b"400 Bad Request\n"), "{response:?}");
        assert!(proxy.join().unwrap().is_err());
        let mut forwarded = Vec::new();
        runtime.read_to_end(&mut forwarded).unwrap();
        assert!(
            forwarded.is_empty(),
            "malformed request was forwarded: {forwarded:?}"
        );
    }

    fn upload_headers(framing: &str, expect_continue: bool) -> Vec<u8> {
        let expect = if expect_continue {
            "Expect: 100-continue\r\n"
        } else {
            ""
        };
        format!(
            "POST /capability/upload HTTP/1.1\r\nHost: 127.0.0.1:41003\r\n{expect}{framing}\r\n\r\n"
        )
        .into_bytes()
    }

    /// Reads `stream` until what it read ends with `end`.
    fn read_until(stream: &mut impl Read, end: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(end) {
            let mut part = [0u8; 4096];
            let n = stream.read(&mut part).unwrap();
            assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&bytes));
            bytes.extend_from_slice(&part[..n]);
        }
        bytes
    }

    fn assert_final(response: &[u8], status: &str, body: &str) {
        let response = std::str::from_utf8(response).unwrap();
        assert!(response.starts_with(status), "{response:?}");
        assert!(!response.contains("unsafe-url"), "{response:?}");
        assert_eq!(
            response.matches("Referrer-Policy: no-referrer\r\n").count(),
            1,
            "final response must contain exactly one Referrer-Policy: no-referrer"
        );
        assert!(
            response.ends_with(&format!("\r\n\r\n{body}")),
            "{response:?}"
        );
    }

    #[test]
    fn an_early_final_response_survives_a_runtime_that_stopped_reading_the_body() {
        for (framing, first, _) in FRAMINGS {
            let (mut browser, client, upstream, mut runtime) = connected();
            let proxy = proxy(client, upstream);
            browser.write_all(&upload_headers(framing, true)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            runtime.write_all(EARLY_413).unwrap();
            // The runtime stops reading before the browser sends any body, so
            // a write of the body to it fails with a broken pipe.
            runtime.shutdown(std::net::Shutdown::Read).unwrap();
            browser.write_all(first).unwrap();
            browser.shutdown(std::net::Shutdown::Write).unwrap();
            runtime.shutdown(std::net::Shutdown::Write).unwrap();
            let mut answer = Vec::new();
            browser.read_to_end(&mut answer).unwrap();
            let response = answer
                .strip_prefix(CONTINUE)
                .unwrap_or_else(|| panic!("{framing}: {answer:?}"));
            assert_final(response, "HTTP/1.1 413 Content Too Large\r\n", "no");
            proxy.join().unwrap().unwrap();
        }
    }

    #[test]
    fn an_early_final_response_does_not_wait_for_the_rest_of_the_upload() {
        for (framing, first, rest) in FRAMINGS {
            let (mut browser, client, upstream, mut runtime) = connected();
            let proxy = proxy(client, upstream);
            browser.write_all(&upload_headers(framing, true)).unwrap();
            let request = read_headers(&mut runtime).unwrap();
            let end = header_end(&request).unwrap();
            runtime.write_all(EARLY_413).unwrap();
            // The browser keeps its upload open until it has the response.
            browser.write_all(first).unwrap();
            let answer = read_until(&mut browser, b"\r\n\r\nno");
            let response = answer
                .strip_prefix(CONTINUE)
                .unwrap_or_else(|| panic!("{framing}: {answer:?}"));
            assert_final(response, "HTTP/1.1 413 Content Too Large\r\n", "no");
            // The exchange is complete and closed once the browser has its
            // final response: the rest of the body is never relayed, and no
            // later byte reaches the runtime.
            let mut tail = Vec::new();
            browser.read_to_end(&mut tail).unwrap();
            assert!(tail.is_empty(), "{framing}: {tail:?}");
            let _ = browser.write_all(rest);
            let _ = browser.shutdown(std::net::Shutdown::Write);
            // `close_exchange` already shuts down `upstream`; a second
            // runtime-side shutdown can race with the peer close on macOS.
            let mut body = request[end..].to_vec();
            runtime.read_to_end(&mut body).unwrap();
            // At most the first slice arrived, relayed by the upload before
            // the final response stopped it; the rest was drained, not relayed.
            assert!(
                body.len() <= request.len() - end + first.len(),
                "{framing}: {body:?}"
            );
            proxy.join().unwrap().unwrap();
        }
    }

    #[test]
    fn a_short_upload_ends_the_runtime_read_before_the_final_response() {
        for (framing, first, _) in FRAMINGS {
            let (mut browser, client, upstream, mut runtime) = connected();
            let proxy = proxy(client, upstream);
            browser.write_all(&upload_headers(framing, true)).unwrap();
            let request = read_headers(&mut runtime).unwrap();
            let end = header_end(&request).unwrap();
            runtime.write_all(CONTINUE).unwrap();
            assert_eq!(read_until(&mut browser, CONTINUE), CONTINUE);
            browser.write_all(first).unwrap();
            browser.shutdown(std::net::Shutdown::Write).unwrap();
            // `begin` still awaits the final response, so only its upload
            // can end the runtime's read of the body.
            let mut body = request[end..].to_vec();
            runtime.read_to_end(&mut body).unwrap();
            assert_eq!(body, first, "{framing}");
            runtime.write_all(OK).unwrap();
            runtime.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = Vec::new();
            browser.read_to_end(&mut response).unwrap();
            assert_final(&response, "HTTP/1.1 200 OK\r\n", "ok");
            proxy.join().unwrap().unwrap();
        }
    }

    #[test]
    fn a_complete_upload_is_answered_while_the_browser_keeps_its_connection_open() {
        for (framing, first, rest) in FRAMINGS {
            let whole = [first, rest].concat();
            for expect_continue in [true, false] {
                let (mut browser, client, upstream, mut runtime) = connected();
                let proxy = proxy(client, upstream);
                browser
                    .write_all(&upload_headers(framing, expect_continue))
                    .unwrap();
                let request = read_headers(&mut runtime).unwrap();
                let end = header_end(&request).unwrap();
                let mut body = request[end..].to_vec();
                if expect_continue {
                    runtime.write_all(CONTINUE).unwrap();
                    assert_eq!(read_until(&mut browser, CONTINUE), CONTINUE);
                }
                // The body follows the headers the runtime already has, and
                // the runtime answers only once it has read all of it.
                browser.write_all(&whole).unwrap();
                body.extend(read_until(&mut runtime, rest));
                assert_eq!(body, whole, "{framing}");
                runtime.write_all(OK).unwrap();
                let response = read_until(&mut browser, b"\r\n\r\nok");
                let response = response.strip_prefix(CONTINUE).unwrap_or(&response);
                assert_final(response, "HTTP/1.1 200 OK\r\n", "ok");
                browser.shutdown(std::net::Shutdown::Write).unwrap();
                // No `runtime.shutdown` here: `close_exchange` ends `upstream`
                // itself, and on macOS a second end can fail with `ENOTCONN`.
                let mut more = Vec::new();
                runtime.read_to_end(&mut more).unwrap();
                assert!(more.is_empty(), "{framing}: {more:?}");
                proxy.join().unwrap().unwrap();
            }
        }
    }

    #[test]
    fn a_body_sent_before_the_100_reaches_a_runtime_that_waits_for_it() {
        for (framing, first, rest) in FRAMINGS {
            for late_continue in [false, true] {
                let (mut browser, client, upstream, mut runtime) = connected();
                let proxy = proxy(client, upstream);
                // The browser asks for a 100 but does not wait for it, and the
                // runtime reads the whole body before it sends anything.
                browser
                    .write_all(&[upload_headers(framing, true).as_slice(), first].concat())
                    .unwrap();
                let request = read_headers(&mut runtime).unwrap();
                let end = header_end(&request).unwrap();
                let mut body = request[end..].to_vec();
                browser.write_all(rest).unwrap();
                body.extend(read_until(&mut runtime, rest));
                assert_eq!(body, [first, rest].concat(), "{framing}");
                // A 100 sent after the body is still forwarded, before the
                // final response.
                if late_continue {
                    runtime.write_all(CONTINUE).unwrap();
                }
                runtime.write_all(OK).unwrap();
                let answer = read_until(&mut browser, b"\r\n\r\nok");
                let response = if late_continue {
                    answer
                        .strip_prefix(CONTINUE)
                        .unwrap_or_else(|| panic!("{framing}: {answer:?}"))
                } else {
                    &answer
                };
                assert_final(response, "HTTP/1.1 200 OK\r\n", "ok");
                browser.shutdown(std::net::Shutdown::Write).unwrap();
                // `close_exchange` already shuts down `upstream`, so reading
                // `runtime` observes EOF without a redundant `runtime.shutdown`
                // that can race into `ENOTCONN` on macOS.
                let mut more = Vec::new();
                runtime.read_to_end(&mut more).unwrap();
                assert!(more.is_empty(), "{framing}: {more:?}");
                proxy.join().unwrap().unwrap();
            }
        }
    }

    #[test]
    fn a_client_waiting_for_a_100_gets_the_final_response_sent_instead() {
        for (framing, _, _) in FRAMINGS {
            let (mut browser, client, upstream, mut runtime) = connected();
            let proxy = proxy(client, upstream);
            browser.write_all(&upload_headers(framing, true)).unwrap();
            let _request = read_headers(&mut runtime).unwrap();
            // The runtime refuses the body without a 100, so the browser,
            // still waiting for one, never sends it.
            runtime.write_all(&EARLY_413[CONTINUE.len()..]).unwrap();
            let response = read_until(&mut browser, b"\r\n\r\nno");
            assert_final(&response, "HTTP/1.1 413 Content Too Large\r\n", "no");
            browser.shutdown(std::net::Shutdown::Write).unwrap();
            runtime.shutdown(std::net::Shutdown::Write).unwrap();
            let mut more = Vec::new();
            runtime.read_to_end(&mut more).unwrap();
            assert!(more.is_empty(), "{framing}: {more:?}");
            proxy.join().unwrap().unwrap();
        }
    }

    #[test]
    fn an_upload_refused_by_the_runtime_leaves_its_answer_readable() {
        let (mut browser, client, upstream, mut runtime) = connected();
        upstream.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        // The runtime answers and closes without reading the body, so the
        // first write of the body to it is refused rather than left waiting.
        runtime.write_all(&EARLY_413[CONTINUE.len()..]).unwrap();
        drop(runtime);
        browser.write_all(b"ab").unwrap();
        let stop = AtomicBool::new(false);
        let error = upload_body(Upload::Length(5), &client, &upstream, &stop).unwrap_err();
        assert!(!waited(&error), "{error:?}");
        let answer = read_headers(&mut &upstream).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 413 "), "{answer:?}");
    }

    /// A refused upload ends only the runtime's read of the body: the runtime
    /// can still answer afterwards. Linux refuses a write to a Unix socket
    /// whose peer shut down reading; macOS accepts it, so the upload there
    /// would wait for the rest of the body instead of failing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_runtime_that_stopped_reading_can_answer_after_refusing_the_upload() {
        let (mut browser, client, upstream, mut runtime) = connected();
        upstream.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        runtime.shutdown(std::net::Shutdown::Read).unwrap();
        browser.write_all(b"ab").unwrap();
        let stop = AtomicBool::new(false);
        let error = upload_body(Upload::Length(5), &client, &upstream, &stop).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        runtime.write_all(&EARLY_413[CONTINUE.len()..]).unwrap();
        let answer = read_headers(&mut &upstream).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 413 "), "{answer:?}");
    }

    #[test]
    fn a_stopped_upload_returns_within_its_slice_and_leaves_the_rest_unread() {
        let (mut browser, client, upstream, mut runtime) = connected();
        let stop = AtomicBool::new(false);
        let (ended, wait_end) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let _ = ended.send(upload_body(Upload::Length(5), &client, &upstream, &stop));
            });
            browser.write_all(b"ab").unwrap();
            let mut seen = [0u8; 2];
            runtime.read_exact(&mut seen).unwrap();
            assert_eq!(&seen, b"ab");
            stop.store(true, Ordering::Release);
            let result = wait_end.recv_timeout(HEADER_WAIT);
            if result.is_err() {
                // Wake the upload so the scope can end and report the failure.
                let _ = client.shutdown(std::net::Shutdown::Both);
            }
            result.expect("a stopped upload returns").unwrap();
        });
        // The rest of the body is still the client's to read, and the
        // runtime's write half is still open for `carry`.
        browser.write_all(b"cde").unwrap();
        client.set_read_timeout(Some(HEADER_WAIT)).unwrap();
        let mut rest = [0u8; 3];
        (&client).read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"cde");
        (&upstream).write_all(b"x").unwrap();
        let mut next = [0u8; 1];
        runtime.read_exact(&mut next).unwrap();
        assert_eq!(&next, b"x");
    }

    #[test]
    fn a_chunked_upload_ends_at_its_last_chunk_while_the_client_stays() {
        let (mut browser, client, upstream, mut runtime) = connected();
        let body = b"5;x=1\r\nabcde\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let left = Upload::after(&Body::Chunked, b"").unwrap().unwrap();
        let stop = AtomicBool::new(false);
        let (ended, wait_end) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let _ = ended.send(upload_body(left, &client, &upstream, &stop));
            });
            for part in body.chunks(4) {
                browser.write_all(part).unwrap();
            }
            let result = wait_end.recv_timeout(HEADER_WAIT);
            // Without its end the upload would wait for more: stop it.
            stop.store(true, Ordering::Release);
            result
                .expect("a complete chunked body ends the upload")
                .unwrap();
        });
        let mut seen = vec![0u8; body.len()];
        runtime.read_exact(&mut seen).unwrap();
        assert_eq!(seen, body);
    }

    #[test]
    fn chunked_scanner_handles_arbitrary_splits_trailers_and_rejects_malformed_input() {
        let payload = b"5;ext=1\r\nhello\r\na ;foo=bar\r\n0123456789\r\n00;done\r\nX-Trailer: yes\r\nX-More: ok\r\n\r\n";
        for step in [1usize, 2, 3, 7, payload.len()] {
            let mut scanner = ChunkedScanner::new();
            let mut offset = 0;
            while offset < payload.len() {
                let end = (offset + step).min(payload.len());
                let done = scanner.feed(&payload[offset..end]).unwrap();
                if end < payload.len() {
                    assert!(!done, "finished early at offset {end} (step {step})");
                } else {
                    assert!(done, "did not finish at terminator (step {step})");
                }
                offset = end;
            }
        }
        // Bare LF line endings and pipelined bytes after terminator.
        let mut scanner = ChunkedScanner::new();
        assert!(scanner.feed(b"1\na\n0\nX-End: 1\n\nGET /next").unwrap());

        for bad in [
            b"\r\n".as_slice(),
            b"zz\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"10000000000000000\r\n",
            b"2\r\nabXX",
            b"1\ra\r\n0\r\n\r\n",
            b"1\r\na\r0\r\n\r\n",
            b"0\r\nX-Trailer: a\rb\r\n\r\n",
        ] {
            let mut scanner = ChunkedScanner::new();
            assert_eq!(
                scanner.feed(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "expected malformed chunked input {bad:?} to fail"
            );
        }
        let mut oversized_size = vec![b'0'; 1];
        oversized_size.push(b';');
        oversized_size.resize(MAX_HEADERS + 2, b'a');
        assert_eq!(
            ChunkedScanner::new()
                .feed(&oversized_size)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut oversized_trailer = b"0\r\n".to_vec();
        oversized_trailer.resize(oversized_trailer.len() + MAX_HEADERS + 1, b'x');
        assert_eq!(
            ChunkedScanner::new()
                .feed(&oversized_trailer)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn request_framing_records_body() {
        let parsed = |raw: &[u8]| {
            let end = header_end(raw).unwrap();
            rewrite(raw, end, "/capability/").unwrap()
        };
        let r = parsed(b"GET /capability/ HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(r.body, Body::None);

        // `Expect` does not change the framing and is passed on as sent.
        let r = parsed(
            b"POST /capability/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nExpect: 100-Continue\r\n\r\nab",
        );
        assert_eq!(r.body, Body::Length(3));
        let expect: &[u8] = b"\r\nExpect: 100-Continue\r\n";
        assert!(
            r.bytes.windows(expect.len()).any(|line| line == expect),
            "{:?}",
            String::from_utf8_lossy(&r.bytes)
        );

        let r = parsed(
            b"POST /capability/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
        );
        assert_eq!(r.body, Body::Unknown);

        let r =
            parsed(b"POST /capability/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n");
        assert_eq!(r.body, Body::Unknown);

        let r = parsed(
            b"POST /capability/ HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n",
        );
        assert_eq!(r.body, Body::Chunked);

        let r = parsed(
            b"POST /capability/ HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        );
        assert_eq!(r.body, Body::Unknown);
    }
}
