//! Browser access to a held task's runtime board, on the bridge's HTTPS origin.
use super::*;
use crate::bridge::transport;
use crate::engine::{Engine, TaskBoardUpstream};
use crate::model::{audit::Actor, sandbox::SandboxName};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::{Condvar, Weak};
use std::time::Instant;

const OPEN: &str = "/task-board/open";
const VIEW: &str = "/task-board/view/";
const TICKET_LIFE: Duration = Duration::from_secs(60);
const SESSION_LIFE: Duration = Duration::from_secs(15 * 60);
const READ_PEER_LIFE: Duration = Duration::from_secs(10);
const START_WAIT: Duration = Duration::from_secs(24);
const MAX_TICKETS: usize = 32;
const MAX_SESSIONS: usize = 8;
const MAX_BROWSER_REQUESTS: usize = 24;
const MAX_HEAD: u64 = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;
const COOKIE: &str = "enclos_board";
const BOOT: &str = include_str!("task_board_open.html");
const ACCESS_DENIED: &str =
    "Open the board again from Enclos while connected to the host's network.";

fn token() -> io::Result<String> {
    random_bytes(32).map(|bytes| BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn valid_token(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn board_slug(task: &str) -> Option<&str> {
    let (board, id) = task.split_once('/').unwrap_or(("default", task));
    (!board.is_empty()
        && board.len() <= 64
        && board
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        && !id.is_empty()
        && !id.contains('/'))
    .then_some(board)
}

#[derive(Clone)]
struct Grant {
    device: Device,
    request: held_tasks::ResumeRequest,
    endpoint: AgentEndpoint,
    sandbox: SandboxName,
    board: String,
    /// The task board of the agent's runtime, as it declares it.
    surface: &'static crate::runtime::task_board::RuntimeTaskBoard,
}

impl Grant {
    fn matches_peer(&self, caller: &Caller) -> bool {
        self.device.node.as_deref() == Some(caller.node_id.as_str())
            && self.device.person == caller.login
    }

    fn still_paired(&self, hub: &Hub, store: &Store, caller: &Caller) -> bool {
        self.matches_peer(caller)
            && hub
                .host_authority(store, &self.device, &caller.login)
                .is_ok()
            && hub.agents().contains(&self.endpoint)
    }
}

struct Ticket {
    grant: Grant,
    until: Instant,
}

struct BrowserPeer {
    address: String,
    caller: Caller,
    until: Instant,
}

impl BrowserPeer {
    fn lookup(hub: &Hub, login: &str, address: &str) -> Option<Self> {
        let caller = (hub.whois)(address).ok()?;
        (caller.login == login).then(|| Self {
            address: address.to_owned(),
            caller,
            until: Instant::now() + READ_PEER_LIFE,
        })
    }
}

#[derive(Clone)]
struct BrowserSession {
    grant: Grant,
    until: Instant,
    authority: String,
    cookie: String,
    dashboard: Arc<Dashboard>,
    read_peer: Arc<Mutex<BrowserPeer>>,
}

impl BrowserSession {
    fn read_caller(&self, hub: &Hub, login: &str, address: &str) -> Option<Caller> {
        // One lookup per session at a time, even when a page requests assets
        // in parallel. Only the bound node is allowed to refresh the cache.
        let mut cached = self
            .read_peer
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        if cached.until > Instant::now()
            && cached.address == address
            && cached.caller.login == login
        {
            return Some(cached.caller.clone());
        }
        let peer = BrowserPeer::lookup(hub, login, address)?;
        if !self.grant.matches_peer(&peer.caller) {
            return None;
        }
        *cached = peer;
        Some(cached.caller.clone())
    }
}

#[derive(Default)]
struct Records {
    tickets: HashMap<String, Ticket>,
    sessions: HashMap<String, BrowserSession>,
    dashboards: HashMap<String, Weak<Dashboard>>,
}

impl Records {
    fn sweep(&mut self, now: Instant) {
        self.tickets.retain(|_, ticket| ticket.until > now);
        self.sessions.retain(|_, session| session.until > now);
        self.dashboards
            .retain(|_, running| running.strong_count() > 0);
    }
}

#[cfg(test)]
type AuthorityResolver =
    Arc<dyn Fn(u16) -> Result<Vec<String>, transport::ServedAuthorityError> + Send + Sync>;

#[derive(Default)]
pub(super) struct TaskBoards {
    records: Mutex<Records>,
    requests: AtomicUsize,
    #[cfg(test)]
    authority_resolver: Mutex<Option<AuthorityResolver>>,
}

impl TaskBoards {
    #[cfg(test)]
    fn set_authority_resolver(&self, resolver: AuthorityResolver) {
        *self
            .authority_resolver
            .lock()
            .unwrap_or_else(crate::bridge::poisoned) = Some(resolver);
    }

    pub(super) fn sweep(&self) {
        self.records
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .sweep(Instant::now());
    }

    fn has_ticket(&self, key: &str) -> bool {
        let mut records = self.records.lock().unwrap_or_else(crate::bridge::poisoned);
        records.sweep(Instant::now());
        records.tickets.contains_key(key)
    }

    fn issue(&self, ticket: String, grant: Grant) -> bool {
        let mut records = self.records.lock().unwrap_or_else(crate::bridge::poisoned);
        let now = Instant::now();
        records.sweep(now);
        // A repeated tap replaces this device's unused ticket for this board.
        records.tickets.retain(|_, old| {
            old.grant.device.id != grant.device.id
                || old.grant.sandbox != grant.sandbox
                || old.grant.board != grant.board
        });
        if records.tickets.len() >= MAX_TICKETS {
            return false;
        }
        records.tickets.insert(
            ticket,
            Ticket {
                grant,
                until: now + TICKET_LIFE,
            },
        );
        true
    }

    /// Wrong callers leave the ticket available for the intended browser.
    fn redeem(&self, key: &str, check: impl FnOnce(&Grant) -> bool) -> Option<Grant> {
        let mut records = self.records.lock().unwrap_or_else(crate::bridge::poisoned);
        records.sweep(Instant::now());
        let grant = &records.tickets.get(key)?.grant;
        // The closure only compares the transport identity, with no I/O.
        if !check(grant) {
            return None;
        }
        Some(records.tickets.remove(key)?.grant)
    }

    fn open(
        &self,
        hub: &Hub,
        grant: Grant,
        authority: String,
        peer: BrowserPeer,
    ) -> Option<(String, BrowserSession)> {
        let id = token().ok()?;
        let cookie = token().ok()?;
        let mut records = self.records.lock().unwrap_or_else(crate::bridge::poisoned);
        let now = Instant::now();
        records.sweep(now);
        let key = grant.sandbox.as_str().to_owned();
        let running = records
            .dashboards
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|dashboard| !dashboard.ended());
        records.sessions.retain(|_, old| {
            old.grant.device.id != grant.device.id
                || old.grant.request.task != grant.request.task
                || old.grant.request.agent != grant.request.agent
        });
        if records.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let dashboard = running.unwrap_or_else(|| {
            let actor = authority::device_actor(&grant.device.person, &grant.device.id, None);
            let dashboard = Dashboard::start(hub.layout.clone(), grant.sandbox.clone(), actor);
            records.dashboards.insert(key, Arc::downgrade(&dashboard));
            dashboard
        });
        let session = BrowserSession {
            grant,
            until: now + SESSION_LIFE,
            authority,
            cookie,
            dashboard,
            read_peer: Arc::new(Mutex::new(peer)),
        };
        records.sessions.insert(id.clone(), session.clone());
        Some((id, session))
    }

    fn session(&self, id: &str) -> Option<BrowserSession> {
        let mut records = self.records.lock().unwrap_or_else(crate::bridge::poisoned);
        records.sweep(Instant::now());
        records.sessions.get(id).cloned()
    }

    fn forget(&self, id: &str) {
        self.records
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .sessions
            .remove(id);
    }
}

/// The last browser session drops this guard and ends the private dashboard.
struct Dashboard {
    stop: Arc<AtomicBool>,
    startup: Mutex<Startup>,
    changed: Condvar,
}

enum Startup {
    Starting,
    Ready(TaskBoardUpstream),
    Ended,
}

impl Dashboard {
    fn start(layout: crate::layout::Layout, sandbox: SandboxName, actor: Actor) -> Arc<Self> {
        let dashboard = Arc::new(Self {
            stop: Arc::new(AtomicBool::new(false)),
            startup: Mutex::new(Startup::Starting),
            changed: Condvar::new(),
        });
        let stop = Arc::clone(&dashboard.stop);
        let state = Arc::downgrade(&dashboard);
        std::thread::spawn(move || {
            let engine = Engine::open(layout, crate::state::Wait::Background);
            let result =
                engine.task_board_until(&actor, &sandbox, &stop, SESSION_LIFE, &mut |upstream| {
                    if let Some(state) = state.upgrade() {
                        *state.startup.lock().unwrap_or_else(crate::bridge::poisoned) =
                            Startup::Ready(upstream);
                        state.changed.notify_all();
                    }
                });
            if let Some(state) = state.upgrade() {
                *state.startup.lock().unwrap_or_else(crate::bridge::poisoned) = Startup::Ended;
                state.changed.notify_all();
            }
            if let Err(error) = result {
                eprintln!("enclos app: task board for {sandbox}: {error}");
            }
        });
        dashboard
    }

    fn ended(&self) -> bool {
        matches!(
            *self.startup.lock().unwrap_or_else(crate::bridge::poisoned),
            Startup::Ended
        )
    }

    fn upstream(&self, wait: Duration) -> Option<TaskBoardUpstream> {
        let state = self.startup.lock().unwrap_or_else(crate::bridge::poisoned);
        let (state, _) = self
            .changed
            .wait_timeout_while(state, wait, |state| matches!(state, Startup::Starting))
            .unwrap_or_else(crate::bridge::poisoned);
        match &*state {
            Startup::Ready(upstream) => Some(upstream.clone()),
            _ => None,
        }
    }
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Hub {
    pub(super) fn task_board_link(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        of: MessageId,
        request: held_tasks::ResumeRequest,
    ) -> Result<ToDevice, ErrorBody> {
        let error = |code, message: &str| ErrorBody {
            of: Some(of.clone()),
            code,
            message: message.into(),
        };
        self.held_task_authority(store, device, person, &request)
            .map_err(|(code, why)| error(code, &why))?;
        let agents = self.agents();
        // The runtime's name is the sandbox's recorded one (`served`), never
        // what a plugin says of itself.
        let (endpoint, surface) = agents
            .iter()
            .find(|agent| agent.name == request.agent)
            .and_then(|agent| {
                Some((
                    agent,
                    crate::runtime::task_board::task_board(&agent.runtime)?,
                ))
            })
            .ok_or_else(|| {
                error(
                    ErrorCode::Unsupported,
                    "This agent has no task board the bridge can open.",
                )
            })?;
        let sandbox = endpoint
            .name
            .split_once('/')
            .and_then(|(sandbox, _)| sandbox.parse().ok())
            .ok_or_else(|| error(ErrorCode::NotFound, "No such task board."))?;
        let board = board_slug(request.task.as_str())
            .ok_or_else(|| {
                error(
                    ErrorCode::Unsupported,
                    "This task has a board name the bridge cannot open.",
                )
            })?
            .to_owned();
        if device.node.is_none() {
            return Err(error(
                ErrorCode::NotAllowed,
                "This device has no recorded transport identity.",
            ));
        }
        let ticket = token().map_err(|_| {
            error(
                ErrorCode::Internal,
                "The bridge could not open the task board. Try again.",
            )
        })?;
        store
            .log(
                Some(&device.id),
                Some(person),
                "held_task.board",
                Some(&format!("{} {}", request.agent, request.task)),
            )
            .map_err(|_| {
                error(
                    ErrorCode::Internal,
                    "The bridge could not record the board request. Try again.",
                )
            })?;
        if !self.task_boards.issue(
            ticket.clone(),
            Grant {
                device: device.clone(),
                request,
                endpoint: endpoint.clone(),
                sandbox,
                board,
                surface,
            },
        ) {
            return Err(error(
                ErrorCode::Busy,
                "Too many board links are waiting. Try again shortly.",
            ));
        }
        Ok(ToDevice::HeldTaskBoardLink {
            of,
            path: format!("{OPEN}#{ticket}"),
        })
    }

    pub(super) fn serve_task_board(
        &self,
        mut client: TcpStream,
        waiting: Waiting,
        deadline: Sender<()>,
    ) {
        let Ok(request) = BrowserRequest::read(&client) else {
            let _ = write_response(
                &mut client,
                "400 Bad Request",
                "text/plain",
                "The board request cannot be read.",
                "",
            );
            return;
        };
        drop(deadline);
        drop(waiting);
        if self.task_boards.requests.fetch_add(1, Ordering::Relaxed) >= MAX_BROWSER_REQUESTS {
            self.task_boards.requests.fetch_sub(1, Ordering::Relaxed);
            let _ = write_response(
                &mut client,
                "503 Service Unavailable",
                "text/plain",
                "The bridge is busy. Try again.",
                "",
            );
            return;
        }
        let _request_slot = RequestSlot(&self.task_boards.requests);
        let _ = client.set_write_timeout(Some(WRITE_WAIT));
        let _ = self.serve_board_request(&mut client, request);
    }

    fn resolve_board_authorities(
        &self,
        client: &TcpStream,
    ) -> Result<Vec<String>, transport::ServedAuthorityError> {
        let port = client
            .local_addr()
            .map(|addr| addr.port())
            .map_err(|e| transport::ServedAuthorityError::Unavailable(e.to_string()))?;
        #[cfg(test)]
        let resolved = if let Some(resolver) = self
            .task_boards
            .authority_resolver
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .clone()
        {
            resolver(port)
        } else {
            self.transport.served_authorities(port)
        };
        #[cfg(not(test))]
        let resolved = self.transport.served_authorities(port);
        let raw_authorities = resolved?;
        if raw_authorities.is_empty() {
            return Err(transport::ServedAuthorityError::NotServed);
        }
        let mut canonical = Vec::with_capacity(raw_authorities.len());
        for authority in raw_authorities {
            canonical.push(transport::canonical_https_authority(&authority)?);
        }
        Ok(canonical)
    }

    fn serve_board_request(
        &self,
        client: &mut TcpStream,
        request: BrowserRequest,
    ) -> io::Result<()> {
        let deny = |client: &mut TcpStream| {
            write_response(client, "403 Forbidden", "text/plain", ACCESS_DENIED, "")
        };
        if request.method == "GET" && request.target == OPEN {
            return write_response(
                client,
                "200 OK",
                "text/html",
                BOOT,
                "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\n",
            );
        }
        let Some(host_authority) = request.host_authority() else {
            return deny(client);
        };
        let require_origin =
            !matches!(request.method.as_str(), "GET" | "HEAD") || request.has_header("upgrade");
        match request.origin_authority() {
            OriginHeader::Authority(origin_authority) => {
                if origin_authority != host_authority {
                    return deny(client);
                }
            }
            OriginHeader::Absent if !require_origin => {}
            OriginHeader::Absent | OriginHeader::Invalid => return deny(client),
        }
        let Some((login, address)) = self.browser_identity(&request) else {
            return deny(client);
        };
        let Ok(store) = self.store() else {
            return deny(client);
        };
        if request.method == "POST" && request.target == OPEN {
            let Ok(ticket) = std::str::from_utf8(&request.body) else {
                return deny(client);
            };
            if !valid_token(ticket) || !self.task_boards.has_ticket(ticket) {
                return deny(client);
            }
            let Ok(authorities) = self.resolve_board_authorities(client) else {
                return deny(client);
            };
            let Some(canonical_authority) = authorities
                .into_iter()
                .find(|authority| authority == &host_authority)
            else {
                return deny(client);
            };
            let Some(peer) = BrowserPeer::lookup(self, login, &address) else {
                return deny(client);
            };
            let Some(grant) = self
                .task_boards
                .redeem(ticket, |g| g.matches_peer(&peer.caller))
            else {
                return deny(client);
            };
            if !grant.still_paired(self, &store, &peer.caller)
                || self
                    .held_task_authority(&store, &grant.device, login, &grant.request)
                    .is_err()
            {
                return deny(client);
            }
            let unavailable = |client: &mut TcpStream| {
                write_response(
                    client,
                    "503 Service Unavailable",
                    "text/plain",
                    "The task board is unavailable. Return to Enclos and try again.",
                    "",
                )
            };
            let caller = peer.caller.clone();
            let Some((id, session)) = self
                .task_boards
                .open(self, grant, canonical_authority, peer)
            else {
                return unavailable(client);
            };
            if session.dashboard.upstream(START_WAIT).is_none() {
                self.task_boards.forget(&id);
                return unavailable(client);
            }
            if !session.grant.still_paired(self, &store, &caller)
                || self
                    .held_task_authority(
                        &store,
                        &session.grant.device,
                        &caller.login,
                        &session.grant.request,
                    )
                    .is_err()
            {
                self.task_boards.forget(&id);
                return deny(client);
            }
            let prefix = format!("{VIEW}{id}/");
            let cookie = format!(
                "Set-Cookie: {COOKIE}={}; Path={prefix}; Max-Age={}; Secure; HttpOnly; SameSite=Strict\r\n",
                session.cookie,
                SESSION_LIFE.as_secs()
            );
            return write_response(
                client,
                "200 OK",
                "text/plain",
                &format!("{prefix}{}", session.grant.surface.page),
                &cookie,
            );
        }
        let Some((id, path)) = request
            .target
            .strip_prefix(VIEW)
            .and_then(|suffix| suffix.split_once('/'))
        else {
            return deny(client);
        };
        if !valid_token(id) {
            return deny(client);
        }
        let Some(session) = self.task_boards.session(id) else {
            return deny(client);
        };
        if host_authority != session.authority || !request.has_session_cookie(&session.cookie) {
            return deny(client);
        }
        if request.method == "GET"
            && session
                .read_caller(self, login, &address)
                .is_none_or(|caller| !session.grant.still_paired(self, &store, &caller))
        {
            return deny(client);
        }
        let Some(upstream) = session.dashboard.upstream(Duration::ZERO) else {
            self.task_boards.forget(id);
            return write_response(
                client,
                "503 Service Unavailable",
                "text/plain",
                "The board has closed. Open it again from Enclos.",
                "",
            );
        };
        let _due = close_at(
            client,
            session.until.min(Instant::now() + Duration::from_secs(30)),
        )
        .map_err(io::Error::other)?;
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        let task = session.grant.request.task.as_str();
        let native_task = task.split_once('/').map_or(task, |(_, id)| id);
        task_board_proxy::forward(
            client,
            session.grant.surface,
            &upstream,
            &request.method,
            &format!("/{path}"),
            &headers,
            &request.body,
            &format!("{VIEW}{id}/"),
            &session.grant.board,
            native_task,
            |route| {
                let peer = BrowserPeer::lookup(self, login, &address)
                    .filter(|peer| session.grant.still_paired(self, &store, &peer.caller))
                    .ok_or(("403 Forbidden", ACCESS_DENIED))?;
                authorize_board_write(&store, &session.grant, &peer.caller, &request.method, route)
            },
        )
    }

    fn browser_identity<'a>(&self, request: &'a BrowserRequest) -> Option<(&'a str, String)> {
        let login = std::str::from_utf8(request.header(self.transport.login_header())?).ok()?;
        let addresses =
            std::str::from_utf8(request.header(self.transport.address_header())?).ok()?;
        Some((login, caller_address(addresses)?))
    }
}

fn authorize_board_write(
    store: &Store,
    grant: &Grant,
    caller: &Caller,
    method: &str,
    route: &str,
) -> Result<(), (&'static str, &'static str)> {
    const UNAVAILABLE: (&str, &str) = (
        "503 Service Unavailable",
        "The bridge could not check or record the task change. Try again later.",
    );
    held_tasks::current_held_task(store, &caller.login, &grant.request).map_err(|(code, _)| {
        if code == ErrorCode::Internal {
            UNAVAILABLE
        } else {
            (
                "409 Conflict",
                "This task is no longer held. Refresh the board to see its current state.",
            )
        }
    })?;
    let reason = format!(
        "Request from sandbox-served board content in a paired browser session (human intent unverified): {} {} {method} {route}",
        grant.request.agent, grant.request.task
    );
    store
        .log(
            Some(&grant.device.id),
            Some(&caller.login),
            "held_task.board.write",
            Some(&reason),
        )
        .map_err(|e| {
            eprintln!("enclos app: cannot audit a task board change: {e}");
            UNAVAILABLE
        })
}

struct RequestSlot<'a>(&'a AtomicUsize);

impl Drop for RequestSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum OriginHeader {
    Absent,
    Authority(String),
    Invalid,
}

struct BrowserRequest {
    method: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl BrowserRequest {
    fn read(client: &TcpStream) -> io::Result<Self> {
        use tungstenite::http::{HeaderName, HeaderValue, Method, Uri};

        fn invalid() -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, "invalid board request")
        }

        let mut reader = BufReader::new(client);
        let mut header = (&mut reader).take(MAX_HEAD);
        let mut line = Vec::new();
        header.read_until(b'\n', &mut line)?;
        let line_text = std::str::from_utf8(line.strip_suffix(b"\r\n").ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let mut fields = line_text.split(' ');
        let method = fields
            .next()
            .and_then(|method| method.parse::<Method>().ok())
            .ok_or_else(invalid)?
            .to_string();
        let target = fields
            .next()
            .filter(|target| target.starts_with('/') && !target.starts_with("//"))
            .and_then(|target| target.parse::<Uri>().ok())
            .ok_or_else(invalid)?;
        if fields.next() != Some("HTTP/1.1")
            || fields.next().is_some()
            || target.authority().is_some()
        {
            return Err(invalid());
        }
        let mut request = Self {
            method,
            target: target.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        loop {
            line.clear();
            header.read_until(b'\n', &mut line)?;
            let value = line.strip_suffix(b"\r\n").ok_or_else(invalid)?;
            if value.is_empty() {
                break;
            }
            let i = value.iter().position(|&b| b == b':').ok_or_else(invalid)?;
            let name = HeaderName::from_bytes(&value[..i]).map_err(|_| invalid())?;
            let value = value[i + 1..].trim_ascii();
            HeaderValue::from_bytes(value).map_err(|_| invalid())?;
            request
                .headers
                .push((name.as_str().to_owned(), value.to_vec()));
        }
        if request
            .headers
            .iter()
            .any(|(name, _)| name == "transfer-encoding")
        {
            return Err(invalid());
        }
        let mut lengths = request
            .headers
            .iter()
            .filter(|(name, _)| name == "content-length");
        if let Some((_, bytes)) = lengths.next() {
            let length: usize = std::str::from_utf8(bytes)
                .ok()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|text| text.parse().ok())
                .filter(|n| *n <= MAX_BODY)
                .ok_or_else(invalid)?;
            if lengths.next().is_some() {
                return Err(invalid());
            }
            request.body.resize(length, 0);
            reader.read_exact(&mut request.body)?;
        }
        Ok(request)
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(name))
    }

    fn header(&self, name: &str) -> Option<&[u8]> {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice());
        let first = values.next()?;
        values.next().is_none().then_some(first)
    }

    fn host_authority(&self) -> Option<String> {
        let host = std::str::from_utf8(self.header("host")?).ok()?;
        transport::canonical_https_authority(host).ok()
    }

    fn origin_authority(&self) -> OriginHeader {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("origin"))
            .map(|(_, value)| value.as_slice());
        let Some(first) = values.next() else {
            return OriginHeader::Absent;
        };
        if values.next().is_some() {
            return OriginHeader::Invalid;
        }
        let Some(raw) = std::str::from_utf8(first).ok() else {
            return OriginHeader::Invalid;
        };
        match transport::canonical_https_origin_authority(raw) {
            Ok(authority) => OriginHeader::Authority(authority),
            Err(_) => OriginHeader::Invalid,
        }
    }

    /// Whether the request holds the session cookie `expected`, once. The
    /// digests are compared, not the secrets: how long that takes tells
    /// nothing of how much of a guess was right.
    fn has_session_cookie(&self, expected: &str) -> bool {
        let Some(raw) = self
            .header("cookie")
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            return false;
        };
        let mut matching = raw.split(';').filter_map(|cookie| {
            let (name, value) = cookie.trim().split_once('=')?;
            (name == COOKIE).then_some(value)
        });
        let digest = |value: &str| crate::policy::sha256_hex(value.as_bytes());
        matching.next().map(digest) == Some(digest(expected)) && matching.next().is_none()
    }
}

/// Peek without consuming the device's handshake. The existing first-request
/// deadline also bounds a fragmented browser header and body.
pub(super) fn requested(stream: &TcpStream) -> bool {
    let saved = stream.read_timeout().ok().flatten();
    let result = peek(stream);
    let _ = stream.set_read_timeout(saved);
    result
}

fn peek(stream: &TcpStream) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    let prefix = b"/task-board/";
    let mut bytes = [0u8; 64];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        let Ok(count) = stream.peek(&mut bytes) else {
            return false;
        };
        if count == 0 {
            return false;
        }
        let mut fields = bytes[..count].splitn(3, |byte| *byte == b' ');
        let _ = fields.next();
        if let Some(target) = fields.next() {
            if target.starts_with(prefix) {
                return true;
            }
            if !prefix.starts_with(target) || fields.next().is_some() {
                return false;
            }
        }
        if count == bytes.len() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn write_response(
    client: &mut TcpStream,
    status: &str,
    content: &str,
    body: &str,
    headers: &str,
) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status}\r\nContent-Type: {content}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n{headers}Connection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::transport;
    use enclos_protocol::HeldTaskId;

    fn grant() -> Grant {
        Grant {
            device: Device {
                id: "phone".into(),
                name: "Pixel".into(),
                person: "owner@example.com".into(),
                noise_key: vec![],
                device_key: vec![],
                push_key: vec![],
                push_token: None,
                paired: 0,
                seen: None,
                node: Some("node-1".into()),
            },
            request: held_tasks::ResumeRequest {
                agent: "lab/main".into(),
                task: HeldTaskId::new("review/t1").unwrap(),
                revision: 1,
            },
            endpoint: AgentEndpoint {
                name: "lab/main".into(),
                runtime: "hermes".into(),
                socket: PathBuf::from("plugin.sock"),
                token: "test".into(),
            },
            sandbox: "lab".parse().unwrap(),
            board: "review".into(),
            surface: crate::runtime::task_board::task_board("hermes").unwrap(),
        }
    }

    #[test]
    fn a_ticket_is_single_use_and_a_wrong_node_cannot_consume_it() {
        let boards = TaskBoards::default();
        let ticket = token().unwrap();
        assert!(valid_token(&ticket));
        assert!(boards.issue(ticket.clone(), grant()));
        assert!(
            boards
                .redeem(&ticket, |g| g.device.node.as_deref() == Some("node-2"))
                .is_none()
        );
        assert!(
            boards
                .redeem(&ticket, |g| g.device.node.as_deref() == Some("node-1"))
                .is_some()
        );
        assert!(boards.redeem(&ticket, |_| true).is_none());
    }

    #[test]
    fn a_ticket_expires_and_a_new_tap_replaces_the_old_ticket() {
        let boards = TaskBoards::default();
        let first = token().unwrap();
        let second = token().unwrap();
        assert!(boards.issue(first.clone(), grant()));
        assert!(boards.issue(second.clone(), grant()));
        assert!(boards.redeem(&first, |_| true).is_none());
        boards
            .records
            .lock()
            .unwrap()
            .sweep(Instant::now() + TICKET_LIFE);
        assert!(boards.redeem(&second, |_| true).is_none());
    }

    fn request(bytes: &[u8]) -> io::Result<BrowserRequest> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        sender.write_all(bytes).unwrap();
        sender.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(requested(&receiver));
        BrowserRequest::read(&receiver)
    }

    #[test]
    fn the_browser_exchange_has_one_bounded_request_body() {
        let valid = request(b"POST /task-board/open HTTP/1.1\r\nHost: enclos.test:443\r\nOrigin: https://enclos.test\r\nContent-Length: 3\r\n\r\nabc").unwrap();
        assert_eq!(valid.body, b"abc");
        assert_eq!(valid.host_authority().as_deref(), Some("enclos.test"));
        assert_eq!(
            valid.origin_authority(),
            OriginHeader::Authority("enclos.test".into())
        );
        for headers in [
            "Transfer-Encoding: chunked",
            "Content-Length: 3\r\nContent-Length: 3",
            "Content-Length: 10000000",
            "Content-Length: 4",
        ] {
            assert!(
                request(
                    format!("POST {OPEN} HTTP/1.1\r\nHost: enclos.test\r\n{headers}\r\n\r\nabc")
                        .as_bytes()
                )
                .is_err(),
                "{headers}"
            );
        }
    }

    #[test]
    fn board_routes_and_session_cookies_are_exact() {
        assert_eq!(board_slug("review/t_1"), Some("review"));
        assert_eq!(board_slug("t_1"), Some("default"));
        assert_eq!(board_slug("../t_1"), None);
        assert_eq!(board_slug("review/other/t_1"), None);
        let request_with_cookie = |cookie| {
            request(format!("GET {VIEW}session/kanban HTTP/1.1\r\nHost: enclos.test\r\nCookie: {cookie}\r\n\r\n").as_bytes()).unwrap()
        };
        assert!(request_with_cookie("other=one; enclos_board=abc").has_session_cookie("abc"));
        assert!(!request_with_cookie("other=abc").has_session_cookie("abc"));
        assert!(
            !request_with_cookie("enclos_board=abc; enclos_board=abc").has_session_cookie("abc")
        );
    }

    #[test]
    fn paired_browser_reads_with_cached_identity_and_must_authorize_each_change() {
        use enclos_protocol::held_task::HeldTask;
        use std::os::unix::net::UnixListener;

        let folder = tempfile::tempdir().unwrap();
        let mut grant = grant();
        grant.endpoint.socket = folder.path().join("plugin.sock");
        let lookups = Arc::new(AtomicUsize::new(0));
        let trusted = Arc::new(AtomicBool::new(true));
        let whois_count = Arc::clone(&lookups);
        let node_unchanged = Arc::clone(&trusted);
        let hub = Hub::new(
            Transport::Tailscale,
            Arc::new(move |addr| {
                whois_count.fetch_add(1, Ordering::Relaxed);
                Ok(Caller {
                    login: "owner@example.com".into(),
                    node_id: if addr == "100.64.0.1" && node_unchanged.load(Ordering::Relaxed) {
                        "node-1"
                    } else {
                        "node-2"
                    }
                    .into(),
                    node: "Pixel".into(),
                })
            }),
            folder.path().join("app.db"),
            crate::layout::Layout::at(folder.path().join("enclos")),
            vec![],
            vec![grant.endpoint.clone()],
            None,
            SILENCE,
        );
        let store = hub.store().unwrap();
        let authority_checks = Arc::new(AtomicUsize::new(0));
        let checks = Arc::clone(&authority_checks);
        hub.task_boards.set_authority_resolver(Arc::new(move |port| {
            checks.fetch_add(1, Ordering::Relaxed);
            let settings = format!(
                r#"{{"TCP":{{"443":{{"HTTPS":true}}}},"Web":{{"enclos.test:443":{{"Handlers":{{"/":{{"Proxy":"http://127.0.0.1:{port}"}}}}}}}}}}"#
            );
            transport::serve_https_authorities(settings.as_bytes(), port)
        }));
        store.set_host(&grant.device.person).unwrap();
        store.add_device(&grant.device).unwrap();
        store
            .conversation("held-board", "lab", "main", &grant.device.person)
            .unwrap();
        let mut task: HeldTask = serde_json::from_value(serde_json::json!({
            "task":"review/t1", "title":"Review", "reason":"Decide",
            "since":1, "revision":"e:1", "resume":"Use the board", "resumable":false
        }))
        .unwrap();
        store
            .report_held_tasks("lab/main", "held-board", std::slice::from_ref(&task))
            .unwrap();
        grant.request.revision = store
            .held_task("lab/main", "review/t1")
            .unwrap()
            .unwrap()
            .info
            .revision;

        let socket = folder.path().join("private-dashboard.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let dashboard = Arc::new(Dashboard {
            stop: Arc::new(AtomicBool::new(false)),
            startup: Mutex::new(Startup::Ready(TaskBoardUpstream::test_socket(socket))),
            changed: Condvar::new(),
        });
        hub.task_boards
            .records
            .lock()
            .unwrap()
            .dashboards
            .insert("lab".into(), Arc::downgrade(&dashboard));
        let upstream = std::thread::spawn(move || {
            for (start, body) in [
                (
                    "GET /kanban HTTP/1.0\r\n",
                    "<html><head></head><body>test board</body></html>",
                ),
                (
                    "PATCH /api/plugins/kanban/tasks/t1?board=review HTTP/1.0\r\n",
                    "{}",
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = BufReader::new(&stream);
                let mut text = String::new();
                request.read_line(&mut text).unwrap();
                assert_eq!(text, start);
                // Read the full request before replying and closing the socket.
                loop {
                    text.clear();
                    assert_ne!(request.read_line(&mut text).unwrap(), 0);
                    if text == "\r\n" {
                        break;
                    }
                }
                if start.starts_with("PATCH") {
                    let mut patch = [0; 2];
                    request.read_exact(&mut patch).unwrap();
                    assert_eq!(&patch, b"{}");
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });

        let browser = |method: &str,
                       target: &str,
                       addr: &str,
                       origin: &str,
                       cookie: &str,
                       body: &str| {
            let req = request(format!("{method} {target} HTTP/1.1\r\nHost: enclos.test\r\nOrigin: {origin}\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: {addr}\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let (mut server, _) = listener.accept().unwrap();
            hub.serve_board_request(&mut server, req).unwrap();
            drop(server);
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };
        let ticket = token().unwrap();
        assert!(hub.task_boards.issue(ticket.clone(), grant));
        let exchange = |addr, origin| browser("POST", OPEN, addr, origin, "", &ticket);
        assert!(exchange("100.64.0.2", "https://enclos.test").starts_with("HTTP/1.1 403"));
        assert!(exchange("100.64.0.1", "https://other.test").starts_with("HTTP/1.1 403"));
        let response = exchange("100.64.0.1", "https://enclos.test");
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("Secure; HttpOnly; SameSite=Strict"));
        let cookie = response
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let target = response.split_once("\r\n\r\n").unwrap().1;
        let checks_after_exchange = authority_checks.load(Ordering::Relaxed);
        assert!(checks_after_exchange >= 1);
        assert!(exchange("100.64.0.1", "https://enclos.test").starts_with("HTTP/1.1 403"));
        let get = |cookie| {
            browser(
                "GET",
                target,
                "100.64.0.1",
                "https://enclos.test",
                cookie,
                "",
            )
        };
        assert!(get("").starts_with("HTTP/1.1 403"));
        let before = lookups.load(Ordering::Relaxed);
        assert!(get(cookie).contains("test board"));
        assert_eq!(lookups.load(Ordering::Relaxed), before);
        // Subsequent session requests must reuse the snapshotted authority and
        // never re-query the transport command.
        assert_eq!(
            authority_checks.load(Ordering::Relaxed),
            checks_after_exchange
        );
        assert!(
            browser(
                "GET",
                target,
                "100.64.0.2",
                "https://enclos.test",
                cookie,
                ""
            )
            .starts_with("HTTP/1.1 403")
        );

        let write = |task: &str| {
            let path = target.strip_suffix("kanban").unwrap();
            browser(
                "PATCH",
                &format!("{path}api/plugins/kanban/tasks/{task}?board=other"),
                "100.64.0.1",
                "https://enclos.test",
                cookie,
                "{}",
            )
        };
        trusted.store(false, Ordering::Relaxed);
        assert!(write("t1").starts_with("HTTP/1.1 403"));
        trusted.store(true, Ordering::Relaxed);
        assert!(write("t2").starts_with("HTTP/1.1 404"));

        let audit_db = rusqlite::Connection::open(folder.path().join("app.db")).unwrap();
        audit_db.execute_batch(
            "CREATE TRIGGER reject_board_audit BEFORE INSERT ON log WHEN NEW.event='held_task.board.write' BEGIN SELECT RAISE(ABORT, 'test audit failure'); END;",
        ).unwrap();
        assert!(write("t1").starts_with("HTTP/1.1 503"));
        audit_db
            .execute_batch("DROP TRIGGER reject_board_audit")
            .unwrap();

        task.title = "Still held at a new revision".into();
        store
            .report_held_tasks("lab/main", "held-board", &[task])
            .unwrap();
        assert!(write("t1").starts_with("HTTP/1.1 200"));
        upstream.join().unwrap();
        store
            .report_held_tasks("lab/main", "held-board", &[])
            .unwrap();
        assert!(write("t1").starts_with("HTTP/1.1 409"));
        let writes: Vec<_> = store
            .log_lines(20)
            .unwrap()
            .into_iter()
            .filter(|line| line.event == "held_task.board.write")
            .collect();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].device.as_deref(), Some("phone"));
        assert_eq!(writes[0].person.as_deref(), Some("owner@example.com"));
        assert_eq!(
            writes[0].reason.as_deref(),
            Some(
                "Request from sandbox-served board content in a paired browser session (human intent unverified): lab/main review/t1 PATCH /api/plugins/kanban/tasks/t1"
            )
        );
        store.remove_device("phone").unwrap();
        assert!(get(cookie).starts_with("HTTP/1.1 403"));
        assert_eq!(
            authority_checks.load(Ordering::Relaxed),
            checks_after_exchange
        );
    }

    fn test_hub_with_held_task(
        folder: &tempfile::TempDir,
        lookups: &Arc<AtomicUsize>,
    ) -> (Hub, Grant, std::os::unix::net::UnixListener, Arc<Dashboard>) {
        use enclos_protocol::held_task::HeldTask;
        use std::os::unix::net::UnixListener;

        let mut grant = grant();
        grant.endpoint.socket = folder.path().join("plugin.sock");
        let whois_count = Arc::clone(lookups);
        let hub = Hub::new(
            Transport::Tailscale,
            Arc::new(move |addr| {
                whois_count.fetch_add(1, Ordering::Relaxed);
                Ok(Caller {
                    login: "owner@example.com".into(),
                    node_id: if addr == "100.64.0.1" {
                        "node-1"
                    } else {
                        "node-2"
                    }
                    .into(),
                    node: "Pixel".into(),
                })
            }),
            folder.path().join("app.db"),
            crate::layout::Layout::at(folder.path().join("enclos")),
            vec![],
            vec![grant.endpoint.clone()],
            None,
            SILENCE,
        );
        let store = hub.store().unwrap();
        store.set_host(&grant.device.person).unwrap();
        store.add_device(&grant.device).unwrap();
        store
            .conversation("held-board", "lab", "main", &grant.device.person)
            .unwrap();
        let task: HeldTask = serde_json::from_value(serde_json::json!({
            "task":"review/t1", "title":"Review", "reason":"Decide",
            "since":1, "revision":"e:1", "resume":"Use the board", "resumable":false
        }))
        .unwrap();
        store
            .report_held_tasks("lab/main", "held-board", std::slice::from_ref(&task))
            .unwrap();
        grant.request.revision = store
            .held_task("lab/main", "review/t1")
            .unwrap()
            .unwrap()
            .info
            .revision;
        let socket = folder.path().join("private-dashboard.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let dashboard = Arc::new(Dashboard {
            stop: Arc::new(AtomicBool::new(false)),
            startup: Mutex::new(Startup::Ready(TaskBoardUpstream::test_socket(socket))),
            changed: Condvar::new(),
        });
        hub.task_boards
            .records
            .lock()
            .unwrap()
            .dashboards
            .insert("lab".into(), Arc::downgrade(&dashboard));
        (hub, grant, listener, dashboard)
    }

    fn send_board_raw(hub: &Hub, raw_request: &str) -> String {
        let req = request(raw_request.as_bytes()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (mut server, _) = listener.accept().unwrap();
        hub.serve_board_request(&mut server, req).unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn origin_hardening_rejects_mismatched_spoofed_malformed_and_duplicate_headers_before_ticket_consumption()
     {
        let folder = tempfile::tempdir().unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let (hub, grant, listener, _dashboard) = test_hub_with_held_task(&folder, &lookups);
        let authority_checks = Arc::new(AtomicUsize::new(0));
        let checks = Arc::clone(&authority_checks);
        hub.task_boards.set_authority_resolver(Arc::new(move |port| {
            checks.fetch_add(1, Ordering::Relaxed);
            let settings = format!(
                r#"{{"TCP":{{"443":{{"HTTPS":true}}}},"Web":{{"enclos.test:443":{{"Handlers":{{"/":{{"Proxy":"http://127.0.0.1:{port}"}}}}}}}}}}"#
            );
            transport::serve_https_authorities(settings.as_bytes(), port)
        }));

        let upstream = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "GET /kanban HTTP/1.0\r\n");
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let body = "<html><head></head><body>ok</body></html>";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let ticket = token().unwrap();
        assert!(hub.task_boards.issue(ticket.clone(), grant));

        let post = |extra_headers: &str| {
            format!(
                "POST {OPEN} HTTP/1.1\r\n{extra_headers}Tailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nContent-Length: {}\r\n\r\n{ticket}",
                ticket.len()
            )
        };

        // Wrong Host, wrong Origin, attacker matching Host+Origin (even with
        // forwarded headers), missing Origin, malformed Host/Origin, and
        // duplicate Host/Origin must all be refused BEFORE whois or ticket
        // consumption.
        let rejected_cases = [
            (
                "wrong host",
                "Host: evil.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "wrong origin",
                "Host: enclos.test\r\nOrigin: https://evil.test\r\n",
            ),
            (
                "attacker matching host+origin",
                "Host: evil.test\r\nOrigin: https://evil.test\r\n",
            ),
            (
                "attacker matching host+origin with forwarded headers",
                "Host: evil.test\r\nOrigin: https://evil.test\r\nX-Forwarded-Host: enclos.test\r\nForwarded: host=enclos.test\r\n",
            ),
            ("missing origin", "Host: enclos.test\r\n"),
            (
                "malformed host userinfo",
                "Host: user@enclos.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "malformed host port 0",
                "Host: enclos.test:0\r\nOrigin: https://enclos.test:0\r\n",
            ),
            (
                "malformed origin scheme http",
                "Host: enclos.test\r\nOrigin: http://enclos.test\r\n",
            ),
            (
                "malformed origin null",
                "Host: enclos.test\r\nOrigin: null\r\n",
            ),
            (
                "malformed origin path",
                "Host: enclos.test\r\nOrigin: https://enclos.test/\r\n",
            ),
            (
                "duplicate host",
                "Host: enclos.test\r\nHost: evil.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "duplicate identical host",
                "Host: enclos.test\r\nHost: enclos.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "duplicate origin",
                "Host: enclos.test\r\nOrigin: https://enclos.test\r\nOrigin: https://evil.test\r\n",
            ),
            (
                "duplicate identical origin",
                "Host: enclos.test\r\nOrigin: https://enclos.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "wrong non-default port",
                "Host: enclos.test:8443\r\nOrigin: https://enclos.test:8443\r\n",
            ),
        ];
        for (label, headers) in rejected_cases {
            let resp = send_board_raw(&hub, &post(headers));
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "{label} should be 403, got: {resp}"
            );
            assert!(
                hub.task_boards.has_ticket(&ticket),
                "{label} must not consume ticket"
            );
        }
        // None of the refused requests should have reached peer lookup.
        assert_eq!(lookups.load(Ordering::Relaxed), 0);

        // Now the legitimate browser redeems the SAME ticket with explicit :443
        // on Host and canonical Origin without :443.
        let ok = send_board_raw(
            &hub,
            &post("Host: enclos.test:443\r\nOrigin: https://enclos.test\r\n"),
        );
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(!hub.task_boards.has_ticket(&ticket));
        let cookie = ok
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let target = ok.split_once("\r\n\r\n").unwrap().1;
        let checks_after_open = authority_checks.load(Ordering::Relaxed);

        // Subsequent session requests must enforce the snapshotted authority
        // without re-querying the transport.
        let session_req = |method: &str, extra_headers: &str| {
            format!(
                "{method} {target} HTTP/1.1\r\n{extra_headers}Tailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nCookie: {cookie}\r\n\r\n"
            )
        };
        for (label, method, headers) in [
            ("session wrong host", "GET", "Host: evil.test\r\n"),
            (
                "session wrong origin on GET",
                "GET",
                "Host: enclos.test\r\nOrigin: https://evil.test\r\n",
            ),
            (
                "session attacker matching host+origin",
                "GET",
                "Host: evil.test\r\nOrigin: https://evil.test\r\n",
            ),
            (
                "session duplicate origin on GET",
                "GET",
                "Host: enclos.test\r\nOrigin: https://enclos.test\r\nOrigin: https://enclos.test\r\n",
            ),
            (
                "session missing origin on upgrade",
                "GET",
                "Host: enclos.test\r\nUpgrade: websocket\r\n",
            ),
            (
                "session duplicate upgrade missing origin",
                "GET",
                "Host: enclos.test\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n",
            ),
            (
                "session missing origin on PATCH",
                "PATCH",
                "Host: enclos.test\r\n",
            ),
        ] {
            let resp = send_board_raw(&hub, &session_req(method, headers));
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "{label} should be 403, got: {resp}"
            );
        }

        // Legitimate GET without Origin (normal browser navigation) succeeds.
        let resp = send_board_raw(&hub, &session_req("GET", "Host: enclos.test\r\n"));
        assert!(resp.contains("ok"), "{resp}");
        assert_eq!(
            authority_checks.load(Ordering::Relaxed),
            checks_after_open,
            "session requests must not re-query transport serve status"
        );
        upstream.join().unwrap();
    }

    #[test]
    fn non_default_served_https_port_is_preserved_and_required() {
        let folder = tempfile::tempdir().unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let (hub, grant, _listener, _dashboard) = test_hub_with_held_task(&folder, &lookups);
        hub.task_boards.set_authority_resolver(Arc::new(move |port| {
            let settings = format!(
                r#"{{"TCP":{{"8443":{{"HTTPS":true}}}},"Web":{{"enclos.test:8443":{{"Handlers":{{"/":{{"Proxy":"http://127.0.0.1:{port}"}}}}}}}}}}"#
            );
            transport::serve_https_authorities(settings.as_bytes(), port)
        }));
        let ticket = token().unwrap();
        assert!(hub.task_boards.issue(ticket.clone(), grant));

        // Port-443 Host/Origin must be refused when served on :8443, without consuming ticket.
        let wrong_port = format!(
            "POST {OPEN} HTTP/1.1\r\nHost: enclos.test\r\nOrigin: https://enclos.test\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nContent-Length: {}\r\n\r\n{ticket}",
            ticket.len()
        );
        assert!(send_board_raw(&hub, &wrong_port).starts_with("HTTP/1.1 403"));
        assert!(hub.task_boards.has_ticket(&ticket));

        // Exact non-default port :8443 succeeds.
        let right_port = format!(
            "POST {OPEN} HTTP/1.1\r\nHost: enclos.test:8443\r\nOrigin: https://enclos.test:8443\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nContent-Length: {}\r\n\r\n{ticket}",
            ticket.len()
        );
        assert!(send_board_raw(&hub, &right_port).starts_with("HTTP/1.1 200"));
        assert!(!hub.task_boards.has_ticket(&ticket));
    }

    #[test]
    fn unavailable_or_invalid_configured_authority_fails_closed_without_consuming_ticket() {
        use transport::ServedAuthorityError;

        let folder = tempfile::tempdir().unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let (hub, grant, _listener, _dashboard) = test_hub_with_held_task(&folder, &lookups);
        let ticket = token().unwrap();
        assert!(hub.task_boards.issue(ticket.clone(), grant));

        let exchange = format!(
            "POST {OPEN} HTTP/1.1\r\nHost: enclos.test\r\nOrigin: https://enclos.test\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nContent-Length: {}\r\n\r\n{ticket}",
            ticket.len()
        );

        let failures: Vec<(&str, Result<Vec<String>, ServedAuthorityError>)> = vec![
            (
                "unavailable",
                Err(ServedAuthorityError::Unavailable("no daemon".into())),
            ),
            ("not served", Err(ServedAuthorityError::NotServed)),
            (
                "unsafe funnel exposure",
                Err(ServedAuthorityError::UnsafeExposure("funnel".into())),
            ),
            (
                "malformed authority error",
                Err(ServedAuthorityError::MalformedAuthority("bad host".into())),
            ),
            ("empty authorities", Ok(vec![])),
            (
                "malformed authority in Ok list",
                Ok(vec!["user@enclos.test".into()]),
            ),
        ];

        for (label, outcome) in failures {
            hub.task_boards
                .set_authority_resolver(Arc::new(move |_| outcome.clone()));
            let resp = send_board_raw(&hub, &exchange);
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "{label} must fail closed with 403, got: {resp}"
            );
            assert!(
                hub.task_boards.has_ticket(&ticket),
                "{label} must not consume ticket"
            );
        }
        assert_eq!(lookups.load(Ordering::Relaxed), 0);

        // Once trusted authority becomes available, the unconsumed ticket still works.
        hub.task_boards
            .set_authority_resolver(Arc::new(|_| Ok(vec!["enclos.test".into()])));
        let ok = send_board_raw(&hub, &exchange);
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(!hub.task_boards.has_ticket(&ticket));
    }

    #[test]
    fn incomplete_or_malformed_serve_json_fails_closed_at_request_gate_before_ticket_consumption_or_forwarding()
     {
        let folder = tempfile::tempdir().unwrap();
        let lookups = Arc::new(AtomicUsize::new(0));
        let (hub, grant, listener, _dashboard) = test_hub_with_held_task(&folder, &lookups);
        listener.set_nonblocking(true).unwrap();

        let ticket = token().unwrap();
        assert!(hub.task_boards.issue(ticket.clone(), grant.clone()));

        let exchange = |host: &str, origin: &str, tok: &str| {
            format!(
                "POST {OPEN} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nContent-Length: {}\r\n\r\n{tok}",
                tok.len()
            )
        };

        let rejected_configs = [
            (
                "missing TCP",
                "enclos.test",
                "https://enclos.test",
                r#"{"Web":{"enclos.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "malformed non-object TCP",
                "enclos.test",
                "https://enclos.test",
                r#"{"TCP":"bad","Web":{"enclos.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "empty TCP object",
                "enclos.test",
                "https://enclos.test",
                r#"{"TCP":{},"Web":{"enclos.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "explicit HTTP on port 80",
                "enclos.test:80",
                "https://enclos.test:80",
                r#"{"TCP":{"80":{"HTTP":true}},"Web":{"enclos.test:80":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "explicit HTTP on port 8080",
                "enclos.test:8080",
                "https://enclos.test:8080",
                r#"{"TCP":{"8080":{"HTTP":true}},"Web":{"enclos.test:8080":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "non-object root",
                "enclos.test",
                "https://enclos.test",
                r#"[]"#,
            ),
            (
                "malformed Foreground",
                "enclos.test",
                "https://enclos.test",
                r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"enclos.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}},"Foreground":"bad"}"#,
            ),
            (
                "missing TCP in Foreground",
                "fg.test",
                "https://fg.test",
                r#"{"TCP":{"443":{"HTTPS":true}},"Foreground":{"s1":{"Web":{"fg.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}}}"#,
            ),
            (
                "missing TCP in Services",
                "svc.test",
                "https://svc.test",
                r#"{"TCP":{"443":{"HTTPS":true}},"Services":{"svc:bridge":{"Web":{"svc.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}}}"#,
            ),
            (
                "malformed Web authority",
                "enclos.test",
                "https://enclos.test",
                r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"user@enclos.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
            (
                "canonicalized funnel match",
                "enclos.test",
                "https://enclos.test",
                r#"{"TCP":{"443":{"HTTPS":true}},"AllowFunnel":{"enclos.test":true},"Web":{"ENCLOS.TEST:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}"#,
            ),
        ];

        for (label, host, origin, template) in rejected_configs {
            let template = template.to_owned();
            hub.task_boards
                .set_authority_resolver(Arc::new(move |port| {
                    let settings = template.replace("{PORT}", &port.to_string());
                    transport::serve_https_authorities(settings.as_bytes(), port)
                }));
            let resp = send_board_raw(&hub, &exchange(host, origin, &ticket));
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "{label} must be refused with 403, got: {resp}"
            );
            assert!(
                hub.task_boards.has_ticket(&ticket),
                "{label} must not consume ticket"
            );
            assert_eq!(
                lookups.load(Ordering::Relaxed),
                0,
                "{label} must fail before whois lookup"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "{label} must not forward to upstream"
            );
        }

        // Positive control 1: valid root HTTPS config admits the still-unconsumed ticket
        // and forwards an authenticated GET to upstream.
        hub.task_boards.set_authority_resolver(Arc::new(move |port| {
            let settings = format!(
                r#"{{"TCP":{{"443":{{"HTTPS":true}}}},"Web":{{"enclos.test:443":{{"Handlers":{{"/":{{"Proxy":"http://127.0.0.1:{port}"}}}}}}}}}}"#
            );
            transport::serve_https_authorities(settings.as_bytes(), port)
        }));
        let ok = send_board_raw(
            &hub,
            &exchange("enclos.test", "https://enclos.test", &ticket),
        );
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(!hub.task_boards.has_ticket(&ticket));

        let cookie = ok
            .lines()
            .find_map(|line| line.strip_prefix("Set-Cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let target = ok.split("\r\n\r\n").nth(1).unwrap().to_owned();

        listener.set_nonblocking(false).unwrap();
        let upstream = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "GET /kanban HTTP/1.0\r\n");
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let body = "<html><head></head><body>ok</body></html>";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let get = format!(
            "GET {target} HTTP/1.1\r\nHost: enclos.test\r\nTailscale-User-Login: owner@example.com\r\nX-Forwarded-For: 100.64.0.1\r\nCookie: {cookie}\r\n\r\n"
        );
        let board_resp = send_board_raw(&hub, &get);
        assert!(board_resp.contains("ok"), "{board_resp}");
        upstream.join().unwrap();

        // Positive controls 2 & 3: valid Foreground and Services HTTPS layouts also succeed.
        for (host, origin, template) in [
            (
                "fg.test",
                "https://fg.test",
                r#"{"Foreground":{"s1":{"TCP":{"443":{"HTTPS":true}},"Web":{"fg.test:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}}}"#,
            ),
            (
                "svc.test:9443",
                "https://svc.test:9443",
                r#"{"Services":{"svc:bridge":{"TCP":{"9443":{"HTTPS":true}},"Web":{"svc.test:9443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:{PORT}"}}}}}}}"#,
            ),
        ] {
            let next_ticket = token().unwrap();
            assert!(hub.task_boards.issue(next_ticket.clone(), grant.clone()));
            let template = template.to_owned();
            hub.task_boards
                .set_authority_resolver(Arc::new(move |port| {
                    let settings = template.replace("{PORT}", &port.to_string());
                    transport::serve_https_authorities(settings.as_bytes(), port)
                }));
            let resp = send_board_raw(&hub, &exchange(host, origin, &next_ticket));
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "{host} should succeed, got: {resp}"
            );
            assert!(!hub.task_boards.has_ticket(&next_ticket));
        }
    }
}
