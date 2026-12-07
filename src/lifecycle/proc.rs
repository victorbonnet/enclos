//! How enclos looks at processes on Linux: from `/proc`, with no `unsafe`
//! code (ADR 0012). Processes come from their `stat` (`processes`), the files
//! they map from `exe` and `maps` (`programs`), markers' holders and
//! listeners from each process's descriptors (`descriptors`) and network
//! tables (`net`), the ephemeral ports from `ip_local_port_range`. `ps` and
//! `lsof` give the same on macOS; `lifecycle` picks one of the two as `host`.

mod net;
mod processes;
mod programs;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use super::descriptors::{self, Descriptors, PROC};
use super::listeners::ListenersError;
use super::marker::{Held, MarkerError};
use super::process::{Proc, PsError, Seen};
use super::programs::ProgramsError;

pub use programs::program_name;

/// Every running process but zombies.
pub fn processes() -> Result<Vec<Proc>, PsError> {
    processes::processes_under(Path::new(PROC), rustix::param::clock_ticks_per_second())
}

/// Whether `pid` is a zombie and when it started, or `None` when it is gone.
pub fn seen(pid: u32) -> Result<Option<Seen>, PsError> {
    processes::seen_under(
        Path::new(PROC),
        pid,
        rustix::param::clock_ticks_per_second(),
    )
}

/// The process group of `pid`, or `None` when it is gone.
pub fn group_of(pid: u32) -> Result<Option<u32>, PsError> {
    processes::group_under(Path::new(PROC), pid)
}

/// The executable and mapped files of each process this user can read, by
/// pid, each named as [`program_name`] writes a path.
pub fn program_files() -> Result<BTreeMap<u32, Vec<String>>, ProgramsError> {
    programs::program_files_under(Path::new(PROC))
}

/// The TCP addresses each of `pids` listens on, with the pid that holds it,
/// each read in its own network namespace.
pub fn tcp_listeners_of(pids: &[u32]) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    listeners_of_under(Path::new(PROC), pids, Tables::Own)
}

/// Every process `/proc` shows listening on TCP at 127.0.0.1 port `port`,
/// in this process's network namespace.
pub fn tcp_listeners_at(port: u16) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    listeners_at_under(Path::new(PROC), port, Tables::Own)
}

pub fn all_tcp_listeners() -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    let proc = Path::new(PROC);
    let net = proc.join("self/net");
    let sockets = net::listening_sockets(&net)?
        .ok_or_else(|| proc_error(format!("{} shows no TCP table", net.display())))?;
    let processes = descriptors::every_process(proc).map_err(proc_error)?;
    Ok(processes
        .into_iter()
        .flat_map(|(pid, open)| {
            open.into_iter()
                .filter_map(|d| {
                    sockets
                        .get(&socket_inode(&d.target)?)
                        .map(|addr| (pid, *addr))
                })
                .collect::<Vec<_>>()
        })
        .collect())
}

/// The TCP addresses each of `pids` listens on in the network namespace of
/// `namespace`, a process in it, with the pid that holds it: a socket of
/// theirs outside that namespace is not one.
pub fn tcp_listeners_in(
    namespace: u32,
    pids: &[u32],
) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    listeners_of_under(Path::new(PROC), pids, Tables::Of(namespace))
}

/// Every process `/proc` shows listening on TCP at 127.0.0.1 port `port` in
/// the network namespace of `namespace`, a process in it.
pub fn tcp_listeners_at_in(
    namespace: u32,
    port: u16,
) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    listeners_at_under(Path::new(PROC), port, Tables::Of(namespace))
}

/// The program that `root` started in a PID namespace of its own: the
/// process below it numbered 2 there, the first that the namespace's first
/// process started. That first process is a child of `root` or of a child
/// of `root` in `root`'s own namespace. Under bubblewrap, `root` is `enclos
/// holder join`, its child bubblewrap's outer process, the namespace's first
/// is `enclos inside`, and the second is the session's command
/// (`inside::command`). None when no such process runs, as before the
/// command starts.
pub fn program_in_pid_namespace(root: u32) -> Result<Option<u32>, ListenersError> {
    program_under(Path::new(PROC), root)
}

/// Whether processes `a` and `b` are in the same network namespace. An
/// error when either cannot be read, as when it is gone.
pub fn same_network(a: u32, b: u32) -> Result<bool, ListenersError> {
    same_network_under(Path::new(PROC), a, b)
}

/// The user owning the socket at `client` connected to `server`, both
/// TCP addresses in this process's network namespace, from the kernel's
/// tables: none unless they give exactly one, as when the client has closed
/// its end already. A table that cannot be read is an error; `tcp6` is
/// missing on a kernel without IPv6.
pub fn tcp_client_owner(
    client: SocketAddr,
    server: SocketAddr,
) -> Result<Option<u32>, ListenersError> {
    let net = Path::new(PROC).join("self/net");
    let mut tables = Vec::new();
    for table in ["tcp", "tcp6"] {
        let path = net.join(table);
        match std::fs::read_to_string(&path) {
            Ok(text) => tables.push(text),
            Err(e) if table == "tcp6" && e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(proc_error(format!("{}: {e}", path.display()))),
        }
    }
    Ok(net::client_owner(&tables, client, server))
}

/// The first and last port the system picks from for a bind on port 0.
pub fn ephemeral_ports() -> Result<(u16, u16), String> {
    let path = "/proc/sys/net/ipv4/ip_local_port_range";
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    net::port_range(&text).ok_or_else(|| format!("{path} gave `{}`", text.trim()))
}

/// The processes holding each marker in `dir` whose file name `keep`
/// picks, whose `entries` are what the folder shows now.
pub fn marker_holders(
    dir: &Path,
    entries: std::fs::ReadDir,
    keep: fn(&str) -> bool,
) -> Result<Held, MarkerError> {
    marker_holders_where(Path::new(PROC), dir, entries, keep)
}

/// Which processes may hold a pipe ([`pipe_holders`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipeHolders {
    /// The processes other than this one seen holding either end of it.
    pub seen: BTreeSet<u32>,
    /// The processes of this user whose descriptors cannot be read, as one
    /// that is not dumpable, that are not zombies and did not start before
    /// the pipe's maker did: each may hold it unseen.
    pub unseen: BTreeSet<u32>,
}

/// When this process started, in clock ticks since boot, from its `stat`:
/// a process that started before it cannot have inherited a pipe it made.
pub fn started_ticks() -> Result<u64, String> {
    let me = std::process::id();
    let stat = Path::new(PROC).join(me.to_string()).join("stat");
    let text = std::fs::read(&stat).map_err(|e| format!("{}: {e}", stat.display()))?;
    begun(&String::from_utf8_lossy(&text))
        .map(|b| b.ticks)
        .ok_or_else(|| format!("{} does not read", stat.display()))
}

/// Who may hold either end of the pipe whose inode is `inode`, made by a
/// process that started at `after` (clock ticks since boot, as
/// [`started_ticks`] gives it), or at any time when `None`: those `/proc`
/// shows holding it, other than this process, and those of this user it
/// cannot show ([`PipeHolders::unseen`]).
pub fn pipe_holders(inode: u64, after: Option<u64>) -> Result<PipeHolders, String> {
    let uid = rustix::process::getuid().as_raw();
    pipe_holders_under(Path::new(PROC), inode, after, uid)
}

/// [`pipe_holders`] under `proc`, for the user `uid`.
fn pipe_holders_under(
    proc: &Path,
    inode: u64,
    after: Option<u64>,
    uid: u32,
) -> Result<PipeHolders, String> {
    let pipe = std::path::PathBuf::from(format!("pipe:[{inode}]"));
    let me = std::process::id();
    let listing = descriptors::every_process_and_unread(proc).map_err(|e| e.to_string())?;
    let seen = listing
        .open
        .into_iter()
        .filter(|(pid, open)| *pid != me && open.iter().any(|d| d.target == pipe))
        .map(|(pid, _)| pid)
        .collect();
    let mut unseen = BTreeSet::new();
    for pid in listing.unread {
        if may_hold_unseen(proc, pid, after, uid)? {
            unseen.insert(pid);
        }
    }
    Ok(PipeHolders { seen, unseen })
}

/// Whether `pid`, a process under `proc` whose descriptors cannot be read,
/// may hold a pipe made by a process that started at `after`. Not when it
/// is gone or a zombie, which holds nothing; nor when it started before
/// `after`, so before the pipe was made, and inherited none of it; nor when
/// no uid of it (real, effective, saved, file system) is `uid`, another
/// user's process, which got none of this user's descriptors unless one was
/// passed to it. One whose `stat` or `status` is refused, as another user's
/// on a `/proc` mounted with `hidepid`, is taken for another user's: this
/// user's own that is not dumpable is refused there too, and so not told.
fn may_hold_unseen(proc: &Path, pid: u32, after: Option<u64>, uid: u32) -> Result<bool, String> {
    let folder = proc.join(pid.to_string());
    let read = |file: &str| {
        let path = folder.join(file);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(e) if descriptors::is_gone(&e) || e.kind() == io::ErrorKind::PermissionDenied => {
                Ok(None)
            }
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    };
    let Some(stat) = read("stat")? else {
        return Ok(false);
    };
    let begun = begun(&stat).ok_or_else(|| format!("{}/stat does not read", folder.display()))?;
    if begun.over || after.is_some_and(|after| begun.ticks < after) {
        return Ok(false);
    }
    let Some(status) = read("status")? else {
        return Ok(false);
    };
    let uids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .map(|ids| {
            ids.split_whitespace()
                .map(|id| id.parse::<u32>().ok())
                .collect::<Option<Vec<u32>>>()
        })
        .and_then(|ids| ids.filter(|ids| !ids.is_empty()))
        .ok_or_else(|| format!("{}/status shows no uid", folder.display()))?;
    Ok(uids.contains(&uid))
}

/// What a process's `stat` says of when it started and whether it is over.
struct Begun {
    /// When it started, in clock ticks since boot.
    ticks: u64,
    /// A zombie, or dead, with no other thread left: it holds nothing.
    over: bool,
}

/// [`Begun`] from a `stat`, whose name is between the first `(` and the
/// last `)`, and whose state, thread count and start follow it.
fn begun(text: &str) -> Option<Begun> {
    let (_, rest) = text.trim_end().rsplit_once(')')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let state = fields.first()?.chars().next()?;
    let threads: u64 = fields.get(17)?.parse().ok()?;
    Some(Begun {
        ticks: fields.get(19)?.parse().ok()?,
        over: matches!(state, 'Z' | 'X') && threads <= 1,
    })
}

/// The command that names the program listening at `port`.
pub fn port_holders_command(port: u16) -> String {
    format!("ss -ltnp sport = :{port}")
}

fn proc_error(e: impl std::fmt::Display) -> ListenersError {
    ListenersError::Proc(e.to_string())
}

/// The listening sockets `pid` sees, under `proc`: through its own folder, or
/// through a thread's when its main thread exited and others run on. `None`
/// only when no thread answers, so the process is gone.
fn tables_of(proc: &Path, pid: u32) -> Result<Option<BTreeMap<u64, SocketAddr>>, ListenersError> {
    if let Some(sockets) = net::listening_sockets(&proc.join(pid.to_string()).join("net"))? {
        return Ok(Some(sockets));
    }
    for thread in descriptors::other_threads(proc, pid).map_err(proc_error)? {
        if let Some(sockets) = net::listening_sockets(&thread.join("net"))? {
            return Ok(Some(sockets));
        }
    }
    Ok(None)
}

/// The inode of a descriptor's target, when it is a socket.
fn socket_inode(target: &Path) -> Option<u64> {
    target
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Which network tables a look reads.
#[derive(Debug, Clone, Copy)]
enum Tables {
    /// Each process's own, so a process in another network namespace is
    /// read in its own; this process's for a look at a port.
    Own,
    /// Those of the network namespace this process is in.
    Of(u32),
}

/// What `pids` listen on, under `proc`, in the network tables `tables` says.
fn listeners_of_under(
    proc: &Path,
    pids: &[u32],
    tables: Tables,
) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    let namespace = match tables {
        Tables::Own => None,
        Tables::Of(namespace) => Some(namespace_tables(proc, namespace)?),
    };
    let mut found = BTreeSet::new();
    for &pid in pids {
        let own;
        let sockets = match &namespace {
            Some(sockets) => sockets,
            None => match tables_of(proc, pid)? {
                Some(sockets) => {
                    own = sockets;
                    &own
                }
                None => continue,
            },
        };
        match descriptors::of(proc, pid).map_err(proc_error)? {
            Descriptors::Open(open) => found.extend(
                open.iter()
                    .filter_map(|d| sockets.get(&socket_inode(&d.target)?))
                    .map(|addr| (pid, *addr)),
            ),
            Descriptors::Gone => {}
            // It exited since its tables were read, or it is one that cannot
            // be read: a look that could not happen is not "no listener".
            Descriptors::Unreadable if tables_of(proc, pid)?.is_none() => {}
            Descriptors::Unreadable => {
                return Err(proc_error(format!("pid {pid} cannot be read")));
            }
        }
    }
    Ok(found.into_iter().collect())
}

/// The listening sockets of the network namespace `namespace` is in; an
/// error when it is gone, as nothing else shows that namespace's tables.
fn namespace_tables(
    proc: &Path,
    namespace: u32,
) -> Result<BTreeMap<u64, SocketAddr>, ListenersError> {
    tables_of(proc, namespace)?.ok_or_else(|| {
        proc_error(format!(
            "pid {namespace}, whose network namespace was to be read, is gone"
        ))
    })
}

/// Every process under `proc` listening at 127.0.0.1 port `port`, in this
/// process's network namespace, or the one `tables` names.
fn listeners_at_under(
    proc: &Path,
    port: u16,
    tables: Tables,
) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listening = || {
        let sockets = match tables {
            Tables::Own => {
                let net: PathBuf = proc.join("self").join("net");
                net::listening_sockets(&net)?
                    .ok_or_else(|| proc_error(format!("{} shows no TCP table", net.display())))?
            }
            Tables::Of(namespace) => namespace_tables(proc, namespace)?,
        };
        Ok(sockets
            .into_iter()
            .filter_map(|(inode, addr)| (addr == at).then_some(inode))
            .collect())
    };
    let held = || {
        let processes = descriptors::every_process(proc).map_err(proc_error)?;
        Ok(processes
            .into_iter()
            .map(|(pid, open)| {
                let sockets = open.iter().filter_map(|d| socket_inode(&d.target));
                (pid, sockets.collect())
            })
            .collect())
    };
    holders_among(at, listening, held)
}

/// A process's parent and its pid in each PID namespace from `proc`'s down
/// to its own, from the `PPid` and `NSpid` lines of its `status`.
fn parse_status(text: &str) -> Option<(u32, Vec<u32>)> {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    };
    let parent = field("PPid")?.parse().ok()?;
    let pids = field("NSpid")?
        .split_whitespace()
        .map(|word| word.parse().ok())
        .collect::<Option<Vec<u32>>>()?;
    (!pids.is_empty()).then_some((parent, pids))
}

/// What [`parse_status`] reads of `pid` under `proc`, or `None` when it is
/// gone. One whose `status` is refused is an error of kind
/// `PermissionDenied`.
fn lineage_of(proc: &Path, pid: u32) -> io::Result<Option<(u32, Vec<u32>)>> {
    let status = proc.join(pid.to_string()).join("status");
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", status.display()));
    let text = match std::fs::read_to_string(&status) {
        Err(e) if descriptors::is_gone(&e) => return Ok(None),
        text => text.map_err(named)?,
    };
    parse_status(&text)
        .map(Some)
        .ok_or_else(|| io::Error::other(format!("{} does not read", status.display())))
}

/// What [`parse_status`] reads of every process under `proc`, by pid. A
/// process that exits meanwhile is left out; so is one `/proc` refuses,
/// which is another user's on a `/proc` mounted with `hidepid=1`, as the
/// process listing leaves it out.
fn lineages(proc: &Path) -> Result<BTreeMap<u32, (u32, Vec<u32>)>, ListenersError> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(proc).map_err(proc_error)? {
        let entry = entry.map_err(proc_error)?;
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        match lineage_of(proc, pid) {
            Ok(Some(lineage)) => {
                found.insert(pid, lineage);
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(proc_error(e)),
        }
    }
    Ok(found)
}

/// [`program_in_pid_namespace`] under `proc`. The root's own `status`
/// refused is an error: a look that could not happen, not a session whose
/// program has not started.
fn program_under(proc: &Path, root: u32) -> Result<Option<u32>, ListenersError> {
    let Some((_, root_pids)) = lineage_of(proc, root).map_err(proc_error)? else {
        return Ok(None);
    };
    let depth = root_pids.len();
    let every = lineages(proc)?;
    // The children of `parent` `levels` PID namespaces below the root's,
    // numbered `inside` in theirs.
    let below = |parent: u32, levels: usize, inside: Option<u32>| {
        every.iter().filter_map(move |(pid, (ppid, pids))| {
            let nested = pids.len() == depth + levels
                && inside.is_none_or(|inside| pids.last() == Some(&inside));
            (*ppid == parent && nested).then_some(*pid)
        })
    };
    Ok(std::iter::once(root)
        .chain(below(root, 0, None))
        .flat_map(|outer| below(outer, 1, Some(1)))
        .find_map(|first| below(first, 1, Some(2)).next()))
}

fn same_network_under(proc: &Path, a: u32, b: u32) -> Result<bool, ListenersError> {
    let namespace = |pid: u32| {
        let link = proc.join(pid.to_string()).join("ns/net");
        std::fs::read_link(&link).map_err(|e| proc_error(format!("{}: {e}", link.display())))
    };
    Ok(namespace(a)? == namespace(b)?)
}

/// The processes `held`, each with its sockets, that hold a socket `listening`
/// gives at `at`. A socket no process shown holds, and that still listens
/// after the look, is a process that cannot be read: a look that could not
/// happen is not a port with fewer holders.
fn holders_among(
    at: SocketAddr,
    listening: impl Fn() -> Result<BTreeSet<u64>, ListenersError>,
    held: impl FnOnce() -> Result<Vec<(u32, BTreeSet<u64>)>, ListenersError>,
) -> Result<Vec<(u32, SocketAddr)>, ListenersError> {
    let sockets = listening()?;
    if sockets.is_empty() {
        return Ok(Vec::new());
    }
    let mut found = BTreeSet::new();
    let mut matched = BTreeSet::new();
    for (pid, open) in held()? {
        let shared: Vec<u64> = open.intersection(&sockets).copied().collect();
        if !shared.is_empty() {
            found.insert((pid, at));
            matched.extend(shared);
        }
    }
    let unmatched: BTreeSet<u64> = sockets.difference(&matched).copied().collect();
    if !unmatched.is_empty() && !unmatched.is_disjoint(&listening()?) {
        return Err(proc_error(format!(
            "a listener at {at} belongs to a process that cannot be read"
        )));
    }
    Ok(found.into_iter().collect())
}

/// The processes under `proc` holding each named marker in `dir`.
#[cfg(test)]
fn marker_holders_under(
    proc: &Path,
    dir: &Path,
    entries: std::fs::ReadDir,
) -> Result<Held, MarkerError> {
    marker_holders_where(proc, dir, entries, super::marker::is_named)
}

/// The processes under `proc` holding each marker in `dir` that `keep`
/// picks, whose `entries` are what the folder shows now: as with `lsof +d`,
/// a file already removed from it is not listed, and a process working in
/// it holds nothing.
fn marker_holders_where(
    proc: &Path,
    dir: &Path,
    entries: std::fs::ReadDir,
    keep: fn(&str) -> bool,
) -> Result<Held, MarkerError> {
    let folder_error = |e: io::Error| MarkerError::Folder(format!("{}: {e}", dir.display()));
    let mut markers = BTreeSet::new();
    for entry in entries {
        if let Some(name) = entry.map_err(folder_error)?.file_name().to_str()
            && keep(name)
        {
            markers.insert(name.to_owned());
        }
    }
    let mut held = Held::new();
    if markers.is_empty() {
        return Ok(held);
    }
    // `/proc` writes real paths, and `dir` may not be one.
    let real = dir.canonicalize().map_err(folder_error)?;
    let processes =
        descriptors::every_process(proc).map_err(|e| MarkerError::Proc(e.to_string()))?;
    for (pid, open) in processes {
        for descriptor in open {
            let target = &descriptor.target;
            if target.parent() == Some(real.as_path())
                && let Some(name) = target.file_name().and_then(|n| n.to_str())
                && markers.contains(name)
                && descriptor
                    .opens()
                    .map_err(|e| MarkerError::Proc(e.to_string()))?
            {
                held.entry(name.to_owned()).or_default().insert(pid);
            }
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests;
