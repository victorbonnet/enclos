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
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::{Arc, Mutex, mpsc};

    /// Set for the three tests that invoke [`takes_the_turn_as_another_run`].
    const ANOTHER_RUN: &str = "ENCLOS_TEST_HOST_PORTS_ANOTHER_RUN";
    // A turn may be held by other suites; this stays bounded without failing
    // ordinary contention. Startup and child cleanup have shorter limits.
    const TURN_TIMEOUT: Duration = Duration::from_secs(600);
    const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
    const EXIT_TIMEOUT: Duration = Duration::from_secs(30);
    const REAP_TIMEOUT: Duration = Duration::from_secs(5);

    /// Run by the coordination test and its stalled/early-exit controls as a
    /// process of its own. In ordinary suite runs, it does nothing and starts
    /// no process.
    #[test]
    fn takes_the_turn_as_another_run() {
        match std::env::var(ANOTHER_RUN).as_deref() {
            Ok("stall") => {
                println!("turn: ready");
                // Ignore stdin closing, but still stop if the parent disappears.
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            Ok("exit") => {
                println!("leaving before the turn");
                return;
            }
            Ok("1") => {}
            _ => return,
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
        output: Arc<Mutex<String>>,
    }

    impl Run {
        fn start(tmp: &Path, mode: &str) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "--nocapture",
                    "host_ports::tests::takes_the_turn_as_another_run",
                ])
                .env(ANOTHER_RUN, mode)
                .env("TMPDIR", tmp)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let out = BufReader::new(child.stdout.take().unwrap());
            let (say, said) = mpsc::channel();
            let output = Arc::new(Mutex::new(String::new()));
            let run = Self {
                child,
                said,
                output: output.clone(),
            };
            std::thread::spawn(move || {
                for line in out.lines().map_while(Result::ok) {
                    output.lock().unwrap().push_str(&format!("{line}\n"));
                    // libtest may print its own words before the first.
                    if let Some((_, word)) = line.split_once("turn: ") {
                        let _ = say.send(word.to_owned());
                    }
                }
            });
            run
        }

        fn status_within(&mut self, timeout: Duration) -> std::io::Result<Option<ExitStatus>> {
            let start = Instant::now();
            loop {
                let status = self.child.try_wait()?;
                if status.is_some() || start.elapsed() >= timeout {
                    return Ok(status);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn failure(&mut self, action: &str, reason: &str) -> String {
            let status = match self.child.try_wait() {
                Ok(Some(status)) => status.to_string(),
                Ok(None) => "still running".to_owned(),
                Err(e) => e.to_string(),
            };
            format!(
                "{action}: {reason} ({status}); stdout: {:?}; child stderr is above",
                self.output.lock().unwrap()
            )
        }

        fn message(&mut self, action: &str, timeout: Duration) -> Result<Option<String>, String> {
            match self.said.recv_timeout(timeout) {
                Ok(word) => Ok(Some(word)),
                Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    // EOF can precede the exit status by a moment.
                    let _ = self.status_within(REAP_TIMEOUT);
                    Err(self.failure(action, "output ended early"))
                }
            }
        }

        fn says(&mut self, action: &str, timeout: Duration) -> Result<String, String> {
            self.message(action, timeout)?
                .ok_or_else(|| self.failure(action, &format!("timed out after {timeout:?}")))
        }

        /// Lets go of the turn, and ends well.
        fn end(mut self, action: &str, timeout: Duration) -> Result<(), String> {
            drop(self.child.stdin.take());
            match self.status_within(timeout) {
                Ok(Some(status)) if status.success() => Ok(()),
                Ok(Some(_)) => Err(self.failure(action, "child failed")),
                Ok(None) => Err(self.failure(action, &format!("timed out after {timeout:?}"))),
                Err(e) => Err(self.failure(action, &e.to_string())),
            }
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            if !matches!(self.child.try_wait(), Ok(Some(_))) {
                let killed = self.child.kill();
                if !matches!(self.status_within(REAP_TIMEOUT), Ok(Some(_))) {
                    let _ = writeln!(
                        std::io::stderr(),
                        "could not reap child {} after kill: {killed:?}",
                        self.child.id()
                    );
                }
            }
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
            let mut first = Run::start(one.path(), "1");
            // Whether other tests held it as it looked does not matter.
            let probe = first
                .says("first probe", STARTUP_TIMEOUT)
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert!(matches!(probe.as_str(), "free" | "held"), "{case}: {probe}");
            assert_eq!(
                first
                    .says("first taking turn", TURN_TIMEOUT)
                    .unwrap_or_else(|e| panic!("{case}: {e}")),
                "taken",
                "{case}"
            );
            let mut second = Run::start(second_tmp.path(), "1");
            assert_eq!(
                second
                    .says("second probe", STARTUP_TIMEOUT)
                    .unwrap_or_else(|e| panic!("{case}: {e}")),
                "held",
                "{case}"
            );
            // The lock was refused above; this is that `lock` waits for it.
            let early = second
                .message("second waiting for release", Duration::from_millis(300))
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(early, None, "{case}");
            first
                .end("first exiting", EXIT_TIMEOUT)
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(
                second
                    .says("second taking turn", TURN_TIMEOUT)
                    .unwrap_or_else(|e| panic!("{case}: {e}")),
                "taken",
                "{case}"
            );
            second
                .end("second exiting", EXIT_TIMEOUT)
                .unwrap_or_else(|e| panic!("{case}: {e}"));
        }
    }

    #[test]
    fn stalled_run_times_out_on_message_and_exit() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut run = Run::start(tmp.path(), "stall");
        assert_eq!(run.says("starting", STARTUP_TIMEOUT).unwrap(), "ready");
        let short = Duration::from_millis(50);
        let why = run.says("taking turn", short).unwrap_err();
        assert!(
            why.contains("taking turn: timed out after 50ms") && why.contains("turn: ready"),
            "{why}"
        );
        let why = run.end("exiting", short).unwrap_err();
        assert!(
            why.contains("exiting: timed out after 50ms") && why.contains("still running"),
            "{why}"
        );
    }

    #[test]
    fn early_exit_reports_status_and_output() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut run = Run::start(tmp.path(), "exit");
        let why = run.says("probing", STARTUP_TIMEOUT).unwrap_err();
        assert!(
            why.contains("probing: output ended early")
                && why.contains("exit status: 0")
                && why.contains("leaving before the turn"),
            "{why}"
        );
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
