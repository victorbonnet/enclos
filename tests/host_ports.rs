//! Cargo runs test binaries serially, but libtest runs tests within each in
//! parallel. Keep the bounded two-process handoff out of the library and CLI
//! binaries, where proxy tests can hold the same turn throughout a session.

#[path = "../src/host_ports.rs"]
mod host_ports;

mod tests {
    use super::host_ports::{HostPorts, Turn, open, path};
    use std::fs::{File, TryLockError};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    /// Set for the three tests that invoke [`host_ports_takes_the_turn_as_another_run`].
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
    fn host_ports_takes_the_turn_as_another_run() {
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
                    "tests::host_ports_takes_the_turn_as_another_run",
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
    fn host_ports_runs_with_other_temporary_folders_take_the_same_turn() {
        // Each run below runs only the one test, by its exact name; this
        // keeps it from ever running this test and starting runs of its own.
        assert!(
            std::env::var_os(ANOTHER_RUN).is_none(),
            "{ANOTHER_RUN} is set: only host_ports_takes_the_turn_as_another_run runs as another run"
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
    fn host_ports_stalled_run_times_out_on_message_and_exit() {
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
    fn host_ports_early_exit_reports_status_and_output() {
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
    fn host_ports_a_file_that_cannot_give_the_turn_fails_the_test() {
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
    fn host_ports_a_second_open_of_the_file_cannot_take_the_turn() {
        let _turn = HostPorts.lock().unwrap();
        // `flock` locks each open of a file apart, even within one process,
        // so this open stands in for another `cargo test`'s.
        let other = File::open(path()).unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
    }
}
