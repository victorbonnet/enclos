//! One private inherited stream per explicitly requested session. The parent
//! persists the marker, checks the hold, then continues once. Only a matching
//! final confirmation proves the coordinator accepted that continue.
use super::*;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

mod host;
mod supervisor;
pub(super) use host::*;
pub use supervisor::supervise;
#[cfg(test)]
mod tests;

const VERSION: &str = "enclos-checkpoint-v2";
const PROBE: &str = "--test-update-checkpoint-capability";

/// Answer only a standalone probe, before CLI setup or command dispatch.
pub fn checkpoint_capability() -> bool {
    if !std::env::args_os().skip(1).eq([PROBE]) {
        return false;
    }
    println!("{VERSION}");
    true
}

const LIMIT: usize = 64 * 1024;
const SELECTOR: &str = "ENCLOS_TEST_UPDATE_CHECKPOINT";
const PLAN: Duration = Duration::from_secs(60);
// Migration alone permits ten minutes, then health can take two more.
const MARKER: Duration = Duration::from_secs(30 * 60);
const HOLD: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, clap::ValueEnum, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Case {
    Stop,
    CopyBinary,
    Replace,
    Start,
    Health,
    RestoreBinary,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: u32,
    parent: u32,
    uid: u32,
    boot: String,
    ticks: u64,
    device: u64,
    inode: u64,
    sha256: String,
}

fn invalid() -> io::Error {
    io::Error::other("invalid updater checkpoint")
}

// Linux pins the running executable against writes. Recheck its device and
// inode along with birth and parent, even after the installed name changes.
fn process(pid: u32, sha256: &str) -> io::Result<Process> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let stat = fs::read_to_string(root.join("stat"))?;
    // comm can contain spaces and closing parentheses. State is field 3.
    let mut fields = stat
        .rsplit_once(')')
        .ok_or_else(invalid)?
        .1
        .split_whitespace();
    let parent = fields
        .nth(1)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let ticks = fields
        .nth(17)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let meta = root.join("exe").metadata()?;
    Ok(Process {
        pid,
        parent,
        ticks,
        uid: root.metadata()?.uid(),
        boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned(),
        device: meta.dev(),
        inode: meta.ino(),
        sha256: sha256.into(),
    })
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan {
    version: String,
    case: Case,
    nonce: String,
    process: Process,
    binary: PathBuf,
    data: PathBuf,
}

impl Plan {
    fn recheck(&self) -> io::Result<()> {
        if self.process != process(self.process.pid, &self.process.sha256)? {
            return Err(invalid());
        }
        Ok(())
    }

    fn validate(
        &self,
        actual: &Process,
        binary: &Path,
        data: &Path,
        recover: bool,
    ) -> io::Result<()> {
        if self.version != VERSION
            || !recovery::digest(&self.nonce)
            || self.nonce.bytes().all(|b| b == b'0')
            || self.process != *actual
            || actual.boot.is_empty()
            || actual.ticks == 0
            || actual.uid != rustix::process::geteuid().as_raw()
            || !binary.is_absolute()
            || self.binary != binary
            || self.data != data
            || !data.is_absolute()
            || recover != (self.case == Case::RestoreBinary)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    plan: Plan,
    sequence: u8,
    transaction: String,
    challenge: String,
    detail: serde_json::Value,
}

fn frame(value: &impl Serialize) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    if body.len() > LIMIT {
        return Err(invalid());
    }
    let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
    bytes.extend(body);
    Ok(bytes)
}

fn retry_until<T>(
    deadline: Instant,
    mut op: impl FnMut(Duration) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        match op(remaining) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn send(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = retry_until(deadline, |remaining| {
            stream.set_write_timeout(Some(remaining))?;
            stream.write(bytes)
        })?;
        if n == 0 {
            return Err(invalid());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

fn receive_until(stream: &mut UnixStream, last: bool, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut read = |buf: &mut [u8]| {
        retry_until(deadline, |remaining| {
            stream.set_read_timeout(Some(remaining))?;
            stream.read(buf)
        })
    };
    let mut exact = |mut buf: &mut [u8]| {
        while !buf.is_empty() {
            let n = read(buf)?;
            if n == 0 {
                return Err(invalid());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    };
    let mut header = [0; 4];
    exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=LIMIT).contains(&len) {
        return Err(invalid());
    }
    let mut bytes = header.to_vec();
    bytes.resize(4 + len, 0);
    exact(&mut bytes[4..])?;
    if last && read(&mut [0])? != 0 {
        return Err(invalid());
    }
    Ok(bytes)
}

fn reply(kind: &str, nonce: &str, bytes: &[u8]) -> io::Result<Vec<u8>> {
    frame(&(VERSION, kind, nonce, hex(&Sha256::digest(bytes))))
}

struct Session {
    stream: UnixStream,
    plan: Plan,
}

impl Session {
    fn inherited(binary: &Path, data: &Path, recover: bool) -> Result<Self, PortError> {
        use rustix::net::{AddressFamily, SocketType, sockopt};
        let stdin = io::stdin();
        let mut stream =
            UnixStream::from(rustix::io::fcntl_dupfd_cloexec(&stdin, 3).map_err(error)?);
        let peer = sockopt::socket_peercred(&stream).map_err(error)?;
        if sockopt::socket_domain(&stream).map_err(error)? != AddressFamily::UNIX
            || sockopt::socket_type(&stream).map_err(error)? != SocketType::STREAM
            || !stream.local_addr().map_err(error)?.is_unnamed()
            || !stream.peer_addr().map_err(error)?.is_unnamed()
            || Some(peer.pid) != rustix::process::getppid()
            || peer.uid != rustix::process::geteuid()
        {
            return Err(error(invalid()));
        }
        // Drop the original reference now. On any failure, including a
        // timeout followed by rollback, the parent sees the last end close.
        rustix::stdio::dup2_stdin(File::open("/dev/null").map_err(error)?).map_err(error)?;
        let bytes = receive_until(&mut stream, false, Instant::now() + PLAN).map_err(error)?;
        let plan: Plan = serde_json::from_slice(&bytes[4..]).map_err(error)?;
        let executable = File::open("/proc/self/exe").map_err(error)?;
        let hash = supervisor::hash(executable).map_err(error)?;
        let actual = process(std::process::id(), &hash).map_err(error)?;
        plan.validate(&actual, binary, data, recover)
            .map_err(error)?;
        Ok(Self { stream, plan })
    }

    // Consume the endpoint before doing I/O, including on failure. The fresh
    // challenge prevents an advance acknowledgement of a predictable event.
    fn pause(mut self, transaction: &str, detail: serde_json::Value) -> io::Result<()> {
        self.plan.recheck()?;
        if !recovery::digest(transaction) {
            return Err(invalid());
        }
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| invalid())?;
        let marker = Marker {
            plan: self.plan,
            sequence: 1,
            transaction: transaction.into(),
            challenge: hex(&challenge),
            detail,
        };
        let bytes = frame(&marker)?;
        exchange(
            &mut self.stream,
            &marker.plan.nonce,
            &bytes,
            Instant::now() + HOLD,
        )
    }
}

fn exchange(
    stream: &mut UnixStream,
    nonce: &str,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    send(stream, bytes, deadline)?;
    if receive_until(stream, false, deadline)? != reply("probe", nonce, bytes)? {
        return Err(invalid());
    }
    send(stream, &reply("held", nonce, bytes)?, deadline)?;
    if receive_until(stream, true, deadline)? != reply("continue", nonce, bytes)? {
        return Err(invalid());
    }
    send(stream, &reply("continued", nonce, bytes)?, deadline)?;
    stream.shutdown(Shutdown::Write)
}

// Only the selected executable backup takes a different copy path. Require a
// full first write, then leave the rest (and all other files) to io::copy.
fn partial(source: &mut File, target: &mut File, old: &BinaryIdentity) -> io::Result<u64> {
    let before = source.metadata()?;
    if before.len() < 2
        || before.len() != old.size
        || before.dev() != old.device
        || before.ino() != old.inode
        || target.metadata()?.len() != 0
    {
        return Err(invalid());
    }
    let mut buf = [0; 8192];
    let len = (old.size - 1).min(buf.len() as u64) as usize;
    source.read_exact(&mut buf[..len])?;
    if target.write(&buf[..len])? != len || target.metadata()?.len() != len as u64 {
        return Err(invalid());
    }
    let after = source.metadata()?;
    if after.len() != before.len()
        || after.modified()? != before.modified()?
        || after.dev() != before.dev()
        || after.ino() != before.ino()
    {
        return Err(invalid());
    }
    Ok(len as u64)
}
