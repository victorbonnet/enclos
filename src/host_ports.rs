//! The turn tests take to start proxies on this host's ports. Shared, by
//! path, between the library's tests and `tests/cli.rs`, so that both take
//! the same turn.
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
    file: File,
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
fn path() -> PathBuf {
    let me = rustix::process::geteuid().as_raw();
    Path::new("/tmp").join(format!("enclos-tests-host-ports-{me}.lock"))
}

/// Opens the turn's file, made if missing, or fails the test saying why it
/// cannot. There is no other file to fall back to: other runs would not look
/// there. A link is never followed, and what was opened is checked through
/// its descriptor, so an entry swapped meanwhile is not taken.
fn open(path: &Path) -> File {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;

    /// Set for [`takes_the_turn_as_another_run`] when the test below runs it.
    const ANOTHER_RUN: &str = "ENCLOS_TEST_HOST_PORTS_ANOTHER_RUN";

    /// Run again by the test below, as a process of its own: says whether
    /// the turn is held, waits for it, says it has it, and holds it until its
    /// input ends. In a run of the suite, without [`ANOTHER_RUN`], it does
    /// nothing; it starts no process either way.
    #[test]
    fn takes_the_turn_as_another_run() {
        if std::env::var_os(ANOTHER_RUN).is_none() {
            return;
        }
        // A turn too, so that a lock it gets is let go at once.
        let probe = Turn {
            file: open(&path()),
        };
        match probe.file.try_lock() {
            Ok(()) => println!("turn: free"),
            Err(TryLockError::WouldBlock) => println!("turn: held"),
            Err(TryLockError::Error(e)) => panic!("cannot lock {}: {e}", path().display()),
        }
        drop(probe);
        let turn = HostPorts.lock().unwrap();
        println!("turn: taken");
        let _ = std::io::read_to_string(std::io::stdin());
        drop(turn);
    }

    /// Another run, and what it says of the turn. It is killed when this is
    /// dropped, as when the test fails, so it never keeps the turn, and one
    /// still waiting for it is not waited for.
    struct Run {
        child: Child,
        said: mpsc::Receiver<String>,
    }

    impl Run {
        fn start(tmp: &Path) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "--nocapture",
                    "host_ports::tests::takes_the_turn_as_another_run",
                ])
                .env(ANOTHER_RUN, "1")
                .env("TMPDIR", tmp)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let out = BufReader::new(child.stdout.take().unwrap());
            let (say, said) = mpsc::channel();
            std::thread::spawn(move || {
                for line in out.lines().map_while(Result::ok) {
                    // libtest may print its own words before the first.
                    if let Some((_, word)) = line.split_once("turn: ") {
                        let _ = say.send(word.to_owned());
                    }
                }
            });
            Self { child, said }
        }

        /// What it says next. It may first wait for tests of this or another
        /// run that hold the turn, so there is no time limit.
        fn says(&self) -> String {
            self.said
                .recv()
                .expect("the other run ended without a word; its error is above")
        }

        /// Lets go of the turn, and ends well.
        fn end(mut self) {
            drop(self.child.stdin.take());
            assert!(self.child.wait().unwrap().success());
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// A run waits while another holds the turn, with one temporary folder or
    /// each its own, as when each is given another `TMPDIR`. Both cases always
    /// run: the second is the one a file in `TMPDIR` fails.
    #[test]
    fn runs_with_other_temporary_folders_take_the_same_turn() {
        // Each run below runs only the one test, by its exact name; this
        // keeps it from ever running this test and starting runs of its own.
        assert!(
            std::env::var_os(ANOTHER_RUN).is_none(),
            "{ANOTHER_RUN} is set: only takes_the_turn_as_another_run runs as another run"
        );
        let one = tempfile::TempDir::new().unwrap();
        let other = tempfile::TempDir::new().unwrap();
        for (case, second_tmp) in [("one folder", &one), ("two folders", &other)] {
            let first = Run::start(one.path());
            // Whether other tests held it as it looked does not matter.
            while first.says() != "taken" {}
            let second = Run::start(second_tmp.path());
            assert_eq!(second.says(), "held", "{case}");
            // The lock was refused above; this is that `lock` waits for it.
            let early = second.said.recv_timeout(Duration::from_millis(300));
            assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout), "{case}");
            first.end();
            assert_eq!(second.says(), "taken", "{case}");
            second.end();
        }
    }

    /// Only a regular file this user may write gives the turn: any other
    /// entry there fails the test, and a link is not followed.
    #[test]
    fn a_file_that_cannot_give_the_turn_fails_the_test() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("turn");
        let failure = || {
            let failed = std::panic::catch_unwind(|| open(&path));
            *failed.unwrap_err().downcast::<String>().unwrap()
        };

        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        std::os::unix::fs::symlink(&file, &path).unwrap();
        let why = failure();
        assert!(why.contains("cannot open"), "{why}");
        std::fs::remove_file(&path).unwrap();

        // The same file, there by its own name, opens.
        std::fs::rename(&file, &path).unwrap();
        drop(open(&path));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        // Root writes it all the same.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let why = failure();
        assert!(why.contains("cannot open"), "{why}");
    }

    #[test]
    fn a_second_open_of_the_file_cannot_take_the_turn() {
        let _turn = HostPorts.lock().unwrap();
        // `flock` locks each open of a file apart, even within one process,
        // so this open stands in for another `cargo test`'s.
        let other = File::open(path()).unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
    }
}
