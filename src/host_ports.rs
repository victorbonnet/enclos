//! The turn tests take to start proxies on this host's ports. Shared, by
//! path, between the library's tests, `tests/cli.rs`, and `tests/host_ports.rs`,
//! so that each takes the same turn.
//!
//! Proxy ports are the host's. Every test's enclos folder reserves them from
//! the same range, and so does every other `cargo test` of enclos running on
//! this host at the same time (another worktree, another target folder): two
//! of them reserve the same free port, and the second proxy to start cannot
//! listen. So tests that start proxies take turns through a lock on a file,
//! which, unlike a mutex, other processes see too.
//!
//! The file is in `/tmp`, fixed, and never in the run's `TMPDIR`, so that
//! runs of one user given different `TMPDIR`s (a sandbox or a harness may set
//! its own) still take the same turn. It is named for the effective user:
//! only runs of that user that take the turn are kept apart. Nothing here
//! coordinates with other users, or keeps a process that takes no turn from
//! binding a port, even between a test's check that the port is free and its
//! proxy's bind.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::LockResult;
use std::time::{Duration, Instant};

/// The file lock tests take turns through; each test file keeps one as its
/// `HOST_PORTS` static.
pub struct HostPorts;

/// The turn, held until dropped, also when the test panics; its process
/// ending passes it on too. Std opens the file close-on-exec, so a program
/// a test starts lets go of its copy once it runs; but a child forked by
/// another test's thread holds a copy of the descriptor until then, and
/// `flock` holds the turn while any copy is open. So dropping the turn
/// unlocks the file, not only closes it.
pub struct Turn {
    pub(super) file: File,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl HostPorts {
    /// Waits for the turn, saying so when another run holds it. Panics when
    /// the file cannot be opened or locked.
    ///
    /// It has the shape of [`std::sync::Mutex::lock`], which these tests
    /// took before the turn was a file, so every test, written before or
    /// after, takes it the same way: `HOST_PORTS.lock().unwrap_or_else(|e|
    /// e.into_inner())`. The result is never an error: a test that failed
    /// already passed the turn on.
    pub fn lock(&self) -> LockResult<Turn> {
        let path = path();
        let file = open(&path);
        // Tests of one run wait for each other briefly; a long wait means a
        // test, maybe of another run, is stuck holding the turn.
        let started = Instant::now();
        let locked = loop {
            match file.try_lock() {
                Ok(()) => break Ok(()),
                Err(TryLockError::Error(e)) => break Err(e),
                Err(TryLockError::WouldBlock) if started.elapsed() < SAY_AFTER => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => {
                    // Straight to stderr: libtest captures only `eprintln!`.
                    let _ = writeln!(
                        std::io::stderr(),
                        "still waiting for the turn on {0}: a test holds it, maybe in another run; `lsof {0}` names its process",
                        path.display()
                    );
                    break file.lock();
                }
            }
        };
        locked.unwrap_or_else(|e| panic!("cannot lock {}: {e}", path.display()));
        Ok(Turn { file })
    }
}

/// How long a test waits for the turn before saying what it waits for.
const SAY_AFTER: Duration = Duration::from_secs(60);

/// The same file for every run of the same user, whatever its worktree,
/// target folder or `TMPDIR`. It is left in place: removed while held, it
/// would let another run make it anew and take the turn too.
pub(super) fn path() -> PathBuf {
    let me = rustix::process::geteuid().as_raw();
    Path::new("/tmp").join(format!("enclos-tests-host-ports-{me}.lock"))
}

/// Opens the turn's file, made if missing, or fails the test saying why it
/// cannot. There is no other file to fall back to: other runs would not look
/// there. A link is never followed, and what was opened is checked through
/// its descriptor, so an entry swapped meanwhile is not taken.
pub(super) fn open(path: &Path) -> File {
    use rustix::fs::OFlags;
    let needs = "tests take turns through this file, shared by every run of this user \
                 whatever its TMPDIR; it must be a regular file this user owns and may \
                 write, or missing from a folder this user may write";
    // `NONBLOCK` so that a FIFO there fails the test rather than hanging it.
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .custom_flags(flags as i32)
        .open(path)
        .unwrap_or_else(|e| panic!("cannot open {}: {e}: {needs}", path.display()));
    let meta = file
        .metadata()
        .unwrap_or_else(|e| panic!("cannot read {}: {e}: {needs}", path.display()));
    assert!(
        meta.is_file(),
        "{} is not a regular file: {needs}",
        path.display()
    );
    assert!(
        meta.uid() == rustix::process::geteuid().as_raw(),
        "{} is owned by another user: {needs}",
        path.display()
    );
    file
}
