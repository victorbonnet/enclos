//! The dashboard's URL capability and HTTP gate, held by the host process,
//! the URL it prints, and the proxied runtime's `X-Forwarded-Prefix`. Each
//! HTTP connection checks its URL capability, loopback `Host`, and loopback
//! `Origin`, rewrites its first request, and asks the runtime to close. Only
//! a confirmed WebSocket 101 response turns the connection into a byte relay.
//! Interim `1xx` responses are forwarded and the final response still gets
//! `Referrer-Policy: no-referrer`.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const MAX_HEADERS: usize = 64 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const HEADER_WAIT: Duration = Duration::from_secs(5);

pub(super) struct Request {
    pub bytes: Vec<u8>,
    pub upgrade: bool,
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

fn has_upgrade_token(value: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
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
    result.extend_from_slice(&bytes[headers_end..]);
    Ok(Request {
        bytes: result,
        upgrade,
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
    // Closing with unread request bytes resets TCP on macOS and can erase
    // the response before the browser sees it. Send FIN, then drain briefly
    // within a fixed byte budget; an error response never becomes a relay.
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

/// Do not tunnel an Upgrade attempt until the runtime actually switches.
/// A rejected handshake gets a complete error response and closes, even if
/// the runtime tries to keep that connection alive. Ordinary HTTP responses
/// always receive `Referrer-Policy: no-referrer` so the URL capability stays
/// out of outgoing navigation headers on both Linux and macOS.
pub(super) fn begin(
    client: &mut TcpStream,
    upstream: &mut UnixStream,
    request: Request,
) -> io::Result<()> {
    upstream.set_write_timeout(Some(HEADER_WAIT))?;
    upstream.write_all(&request.bytes)?;
    if request.upgrade {
        upstream.set_read_timeout(Some(HEADER_WAIT))?;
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
    } else {
        upstream.set_read_timeout(Some(crate::proxy::IDLE_TIMEOUT))?;
        client.set_write_timeout(Some(HEADER_WAIT))?;
        let mut pending = Vec::new();
        let mut interim_count = 0usize;
        loop {
            let answer = read_headers_after(upstream, pending)?;
            let end = header_end(&answer).expect("read_headers_after found the terminator");
            if response_status_code(&answer).is_some_and(is_interim_status) {
                interim_count += 1;
                if interim_count > MAX_INTERIM_RESPONSES {
                    respond(client, "502 Bad Gateway");
                    return Err(io::Error::other(
                        "dashboard received too many interim responses",
                    ));
                }
                client.write_all(&answer[..end])?;
                pending = answer[end..].to_vec();
                continue;
            }
            let rewritten = with_no_referrer(&answer);
            client.write_all(&rewritten)?;
            break;
        }
        // See the upgrade branch: a response already relayed survives a
        // refused timeout reset.
        let _ = upstream.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
    }
    Ok(())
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
}
