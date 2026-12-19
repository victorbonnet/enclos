//! A test-only feasibility fixture for the prototype slice of the proposed
//! ADR 0093 (an update that runs as a service of its own and restores the
//! host): can CI's hosted macOS runners load a real launchd service, see
//! its life in the user's GUI domain, and remove it again, with nothing of
//! enclos installed? See `prototype/mac-ci-update-fixture/README.md`.
//!
//! Everything here is the test's own: a label under `LABEL_PREFIX`, never
//! enclos's `enclos.` prefix; a job file in a temporary folder, never in
//! `~/Library/LaunchAgents`; two `ENCLOS_HOME` folders of its own; and a
//! `/bin/sh` helper that writes only in the first one's `update/` folder.
//! No enclos binary, secret or network is used, and no production code is
//! exercised: the job file only copies the restart contract of
//! `src/service/launchd.rs` (restart after a crash, never after exit 0).
//!
//! The launchd test runs only on a GitHub-hosted runner whose job asks for
//! the host-service probes (`ENCLOS_HOST_SERVICE_PROBES=1`, which CI's
//! `test` job sets); there a missing prerequisite fails rather than skips.
//! It interrupts the helper twice, no more: one SIGKILL, one SIGTERM.
//! Lifecycle summaries go straight to stderr, which the test harness does not
//! capture, so a passing run's log shows it too.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The fixture's labels: not enclos's `enclos.<install>.` prefix, so no
/// enclos command lists or removes them, nor this test one of enclos's.
const LABEL_PREFIX: &str = "test.enclos-fixture.mac-ci.";
/// `launchctl print` of a service the domain does not have.
const NOT_FOUND: i32 = 113;
/// `launchctl bootout` of a service launchd is still ending.
const IN_PROGRESS: i32 = 36;
/// How long any one step of the service's life may take.
const STEP: Duration = Duration::from_secs(30);

/// The service's program: it records each start and each SIGTERM in the
/// install's update journal, its pid, and a heartbeat every second, and
/// answers SIGTERM with exit 0.
const HELPER: &str = r#"#!/bin/sh
# Test-owned helper of tests/mac_ci_update_fixture.rs: no enclos, no network.
set -u
dir="$ENCLOS_HOME/update"
trap 'echo "term $$" >>"$dir/journal"; exit 0' TERM
echo "start $$" >>"$dir/journal"
echo "$$" >"$dir/pid.new"
mv "$dir/pid.new" "$dir/pid"
while :; do
  date +%s >"$dir/heartbeat"
  sleep 1
done
"#;

/// Only report fixed descriptions and status summaries. Command output
/// can contain user identifiers, environment variables and paths.
fn report(text: &str) {
    let _ = writeln!(std::io::stderr().lock(), "[mac-ci-fixture] {text}");
}

fn prerequisite_absent(what: &str) -> ! {
    report(&format!("FAIL: prerequisite absent: {what}"));
    panic!("prerequisite absent");
}

/// The temporary folder that holds everything the fixture makes.
struct Fixture {
    dir: tempfile::TempDir,
    /// `dir`, its links resolved, as launchd and Seatbelt see it.
    root: PathBuf,
    label: String,
    helper: PathBuf,
    job_file: PathBuf,
    /// The `ENCLOS_HOME` of the install whose update the service plays.
    home_a: PathBuf,
    /// Another install's `ENCLOS_HOME`, which nothing may touch.
    home_b: PathBuf,
    /// The service's `HOME`.
    user_home: PathBuf,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::Builder::new()
            .prefix("enclos-mac-ci-fixture-")
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let label = format!("{LABEL_PREFIX}{}.{nanos}", std::process::id());
        let home_a = root.join("enclos-a");
        let home_b = root.join("enclos-b");
        let user_home = root.join("user");
        for folder in [
            home_a.join("update"),
            home_b.join("update"),
            user_home.clone(),
            root.join("bin"),
            root.join("job"),
        ] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let helper = root.join("bin/update-helper.sh");
        std::fs::write(&helper, HELPER).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = Fixture {
            job_file: root.join("job").join(format!("{label}.plist")),
            dir,
            root,
            label,
            helper,
            home_a,
            home_b,
            user_home,
        };
        std::fs::write(&f.job_file, f.job_file_text()).unwrap();
        f
    }

    fn update(&self) -> PathBuf {
        self.home_a.join("update")
    }

    /// The job file: the restart contract of enclos's own (restart after a
    /// crash, not after exit 0), with a one-second throttle so the test
    /// does not wait launchd's default ten.
    fn job_file_text(&self) -> String {
        let s = |p: &Path| {
            let text = p.display().to_string();
            assert!(!text.contains(['<', '>', '&']), "{text}");
            text
        };
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>{helper}</string></array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>ENCLOS_HOME</key><string>{home}</string>
    <key>HOME</key><string>{user_home}</string>
    <key>PATH</key><string>/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>1</integer>
  <key>ExitTimeOut</key><integer>5</integer>
</dict>
</plist>
"#,
            label = self.label,
            helper = s(&self.helper),
            home = s(&self.home_a),
            user_home = s(&self.user_home),
        )
    }

    /// Seatbelt rules of the test's own, not an enclos compiled policy:
    /// everything allowed but the install's update folder.
    fn seatbelt_rules(&self) -> String {
        let update = self.update().display().to_string();
        assert!(!update.contains(['"', '\\']), "{update}");
        format!(
            "(version 1)\n(allow default)\n(deny file-read* file-write* (subpath \"{update}\"))\n"
        )
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.update().join(name)).unwrap_or_default()
    }

    /// The other install's update folder, which must stay empty.
    fn other_install_untouched(&self) -> bool {
        std::fs::read_dir(self.home_b.join("update"))
            .unwrap()
            .next()
            .is_none()
    }
}

fn run(program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| prerequisite_absent(&format!("cannot run {program}: {e}")))
}

fn launchctl(args: &[&str]) -> Output {
    run("/bin/launchctl", args)
}

fn manager_name(stdout: &[u8]) -> &'static str {
    match stdout.trim_ascii() {
        b"Aqua" => "Aqua",
        b"Background" => "Background",
        b"LoginWindow" => "LoginWindow",
        b"System" => "System",
        _ => "unknown",
    }
}

/// A `key = value` line of `launchctl print`'s service block.
fn field(print: &str, key: &str) -> Option<String> {
    print.lines().find_map(|l| {
        l.trim()
            .strip_prefix(key)
            .and_then(|rest| rest.trim_start().strip_prefix('='))
            .map(|v| v.trim().to_owned())
    })
}

fn job_pid(print: &str) -> Option<u32> {
    field(print, "pid").and_then(|p| p.parse().ok())
}

fn alive(pid: u32) -> bool {
    run("/bin/kill", &["-0", &pid.to_string()]).status.success()
}

/// Polls `check` until it answers, failing with `what` after `STEP`.
fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + STEP;
    loop {
        if let Some(answer) = check() {
            return answer;
        }
        if Instant::now() >= deadline {
            report(&format!("FAIL: not within {} s: {what}", STEP.as_secs()));
            panic!("not within {} s: {what}", STEP.as_secs());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Whether this run may load a launchd service: only on a GitHub-hosted
/// runner whose job asks for the host-service probes by name.
fn on_a_hosted_runner() -> bool {
    let asked = std::env::var("ENCLOS_HOST_SERVICE_PROBES").as_deref() == Ok("1");
    let actions = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true");
    if !asked {
        assert!(
            !actions,
            "CI runs the host-service probes: ENCLOS_HOST_SERVICE_PROBES=1 is missing"
        );
        report("SKIP: launchd fixture not run: CI's test job sets ENCLOS_HOST_SERVICE_PROBES=1");
        return false;
    }
    if !actions {
        report(
            "SKIP: launchd fixture not run: it loads a real launchd service, so only on a GitHub-hosted runner",
        );
        return false;
    }
    let environment = std::env::var("RUNNER_ENVIRONMENT").unwrap_or_default();
    assert_eq!(
        environment, "github-hosted",
        "the launchd fixture loads a real service only on a throwaway GitHub-hosted runner"
    );
    true
}

/// Keep the uid-bearing domain private to launchctl arguments.
fn discover_gui_domain() -> String {
    let id = run("/usr/bin/id", &["-u"]);
    let uid = String::from_utf8_lossy(&id.stdout).trim().to_owned();
    if !id.status.success() || uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        prerequisite_absent("cannot determine user ID");
    }
    let domain = format!("gui/{uid}");
    let manager = launchctl(&["managername"]);
    if manager.status.success() {
        report(&format!(
            "launchd manager: {}",
            manager_name(&manager.stdout)
        ));
    } else {
        report(&format!("launchctl managername: {}", manager.status));
    }
    let print = launchctl(&["print", &domain]);
    if !print.status.success() {
        prerequisite_absent(&format!("GUI domain unavailable: {}", print.status));
    }
    report("launchd GUI domain present");
    domain
}

/// Boots the fixture's own label out if the test ends before it did.
struct Loaded {
    target: String,
    removed: bool,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        if !self.removed {
            let out = launchctl(&["bootout", &self.target]);
            report(&format!("cleanup after failure: bootout: {}", out.status));
        }
    }
}

/// Waits for the service to run a helper other than `previous` that has
/// recorded its start, and gives its pid.
fn wait_running(f: &Fixture, target: &str, previous: Option<u32>) -> u32 {
    wait_for(
        "the service runs a new helper that recorded its start",
        || {
            let out = launchctl(&["print", target]);
            let print = String::from_utf8_lossy(&out.stdout);
            let pid = job_pid(&print).filter(|_| out.status.success())?;
            let recorded = f.read("pid").trim() == pid.to_string()
                && f.read("journal").contains(&format!("start {pid}"))
                && f.update().join("heartbeat").exists();
            (Some(pid) != previous && recorded).then_some(pid)
        },
    )
}

/// A launchd service of the fixture's own in the user's GUI domain: loaded,
/// seen running, killed and started again by launchd, ended with exit 0
/// and not started again, booted out, and nothing of it left.
#[cfg(target_os = "macos")]
#[test]
fn a_test_owned_launchd_service_runs_restarts_stops_and_leaves_nothing_in_the_gui_domain() {
    if !on_a_hosted_runner() {
        return;
    }
    let f = Fixture::new();
    let domain = discover_gui_domain();
    let target = format!("{domain}/{}", f.label);
    let job_file = f.job_file.display().to_string();

    let free = launchctl(&["print", &target]);
    assert_eq!(free.status.code(), Some(NOT_FOUND), "label free");
    let lint = run("/usr/bin/plutil", &["-lint", &job_file]);
    assert!(lint.status.success(), "plutil -lint: {}", lint.status);

    let mut loaded = Loaded {
        target: target.clone(),
        removed: false,
    };
    let boot = launchctl(&["bootstrap", &domain, &job_file]);
    report(&format!("bootstrap: {}", boot.status));
    assert!(boot.status.success(), "bootstrap failed");

    let first = wait_running(&f, &target, None);
    report("helper started at load");
    assert!(
        f.other_install_untouched(),
        "the other install's update folder"
    );

    // Interruption 1 of 2: a crash, which launchd answers by starting the
    // service again.
    let kill = run("/bin/kill", &["-KILL", &first.to_string()]);
    assert!(kill.status.success(), "kill -KILL: {}", kill.status);
    let second = wait_running(&f, &target, Some(first));
    wait_for("the killed helper is gone", || {
        (!alive(first)).then_some(())
    });
    report("launchd restarted the helper after SIGKILL");

    // Interruption 2 of 2: SIGTERM, which the helper answers with exit 0:
    // launchd keeps the service loaded and does not start it again.
    let term = run("/bin/kill", &["-TERM", &second.to_string()]);
    assert!(term.status.success(), "kill -TERM: {}", term.status);
    wait_for(
        "the service is loaded and not running after SIGTERM",
        || {
            let out = launchctl(&["print", &target]);
            let print = String::from_utf8_lossy(&out.stdout);
            let ended = out.status.success()
                && job_pid(&print).is_none()
                && field(&print, "last exit code").as_deref() == Some("0")
                && f.read("journal").contains(&format!("term {second}"));
            ended.then_some(())
        },
    );
    report("after SIGTERM: loaded and stopped, exit 0 observed");
    // Past launchd's default ten-second throttle, in case it does not
    // honour the job file's one second: a restart would have come by then.
    std::thread::sleep(Duration::from_secs(12));
    let later = launchctl(&["print", &target]);
    let later_print = String::from_utf8_lossy(&later.stdout);
    assert!(
        later.status.success() && job_pid(&later_print).is_none(),
        "expected stopped service 12 s after SIGTERM, launchctl print: {}",
        later.status
    );
    assert!(f.read("pid").trim() == second.to_string(), "helper changed");
    assert_eq!(f.read("journal").matches("start ").count(), 2);
    report("no restart observed for 12 s after SIGTERM");

    let out = launchctl(&["bootout", &target]);
    report(&format!("bootout: {}", out.status));
    assert!(
        out.status.success() || out.status.code() == Some(IN_PROGRESS),
        "bootout failed"
    );
    wait_for("launchd no longer has the service", || {
        (launchctl(&["print", &target]).status.code() == Some(NOT_FOUND)).then_some(())
    });
    loaded.removed = true;

    // Nothing of the fixture is left: no process, no service in the domain,
    // no file.
    for pid in [first, second] {
        wait_for("each helper is gone", || (!alive(pid)).then_some(()));
    }
    let domain_print = launchctl(&["print", &domain]);
    assert!(
        domain_print.status.success(),
        "GUI domain unavailable after cleanup"
    );
    assert!(
        !String::from_utf8_lossy(&domain_print.stdout).contains(&f.label),
        "the domain still names the fixture"
    );
    assert!(
        f.other_install_untouched(),
        "the other install's update folder"
    );
    let root = f.root.clone();
    f.dir.close().unwrap();
    assert!(!root.exists(), "fixture directory remains");
    report("PASS: cleanup verified: service absent, both helpers gone, fixture directory removed");
}

/// The install's update folder: the host reads and writes it, and a
/// process under Seatbelt rules that deny it can neither read, list nor
/// write it, while it still writes elsewhere.
#[cfg(target_os = "macos")]
#[test]
fn seatbelt_refuses_the_fixture_update_folder_that_the_host_reads_and_writes() {
    let sandbox_exec = "/usr/bin/sandbox-exec";
    if !Path::new(sandbox_exec).exists() {
        prerequisite_absent(sandbox_exec);
    }
    let f = Fixture::new();
    let update = f.update();
    let journal = update.join("journal");
    // The host-positive control: the same read, listing and write.
    std::fs::write(&journal, "copies complete\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        "copies complete\n"
    );
    assert_eq!(std::fs::read_dir(&update).unwrap().count(), 1);
    std::fs::write(update.join("host-write"), "x").unwrap();
    std::fs::remove_file(update.join("host-write")).unwrap();

    let allowed = f.root.join("allowed");
    std::fs::create_dir(&allowed).unwrap();
    let rules = f.root.join("deny-update.sb");
    std::fs::write(&rules, f.seatbelt_rules()).unwrap();
    let denied = f.root.join("denied");
    std::fs::create_dir(&denied).unwrap();
    let script = r#"echo RAN
(/bin/cat "$1/journal" >/dev/null 2>"$3/read.err"); echo "read=$?"
(/bin/ls "$1" >/dev/null 2>"$3/list.err"); echo "list=$?"
(echo x >"$1/planted") 2>"$3/write.err"; echo "write=$?"
(echo x >"$2/out"); echo "elsewhere=$?""#;
    let out = Command::new(sandbox_exec)
        .arg("-f")
        .arg(&rules)
        .args(["/bin/sh", "-c", script, "sh"])
        .arg(&update)
        .arg(&allowed)
        .arg(&denied)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let status = out.status;
    report(&format!("sandbox-exec: {status}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("RAN\n"), "sandbox-exec: {status}");
    for (name, operation) in [
        ("read.err", "read"),
        ("list.err", "list"),
        ("write.err", "write"),
    ] {
        let error = std::fs::read_to_string(denied.join(name)).unwrap_or_default();
        assert!(
            stdout
                .lines()
                .any(|line| line.starts_with(&format!("{operation}=")) && !line.ends_with("=0")),
            "{operation} was not refused: sandbox-exec: {status}"
        );
        assert!(
            error.contains("Operation not permitted"),
            "{operation}: expected Operation not permitted, sandbox-exec: {status}"
        );
    }
    assert!(stdout.contains("elsewhere=0"), "sandbox-exec: {status}");
    // What the host sees after: nothing written, nothing changed.
    assert!(!update.join("planted").exists());
    assert_eq!(
        std::fs::read_to_string(&journal).unwrap(),
        "copies complete\n"
    );
    assert!(allowed.join("out").exists());
    let root = f.root.clone();
    f.dir.close().unwrap();
    assert!(!root.exists(), "fixture directory remains");
    report(
        "PASS: host read, listed and wrote the update folder; Seatbelt refused all three (Operation not permitted) and allowed a write elsewhere; cleanup verified",
    );
}

/// On every system, without launchd or Seatbelt: the fixture names only
/// labels and paths of its own, and reads `launchctl print`'s fields.
#[test]
fn the_fixture_names_only_its_own_label_and_paths() {
    let f = Fixture::new();
    assert!(f.label.starts_with(LABEL_PREFIX) && !f.label.starts_with("enclos."));
    assert_ne!(f.home_a, f.home_b);
    let text = f.job_file_text();
    for path in text
        .split("<string>")
        .filter_map(|s| s.split("</string>").next())
    {
        if path.starts_with('/') && path != "/bin/sh" && path != "/usr/bin:/bin" {
            assert!(Path::new(path).starts_with(&f.root), "{path}");
        }
    }
    assert!(text.contains(&format!(
        "<key>ENCLOS_HOME</key><string>{}</string>",
        f.home_a.display()
    )));
    assert!(!text.contains(&f.home_b.display().to_string()));
    assert!(
        !f.job_file
            .to_string_lossy()
            .contains("Library/LaunchAgents")
    );
    assert!(f.job_file.starts_with(&f.root) && f.helper.starts_with(&f.root));
    assert!(
        f.seatbelt_rules()
            .contains(&format!("(subpath \"{}\")", f.update().display()))
    );

    let print = "test.enclos-fixture.mac-ci.1.2 = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n\truns = 2\n\tlast terminating signal = Killed: 9\n}\n";
    assert_eq!(job_pid(print), Some(4242));
    assert_eq!(field(print, "runs").as_deref(), Some("2"));
    assert_eq!(
        field(print, "last terminating signal").as_deref(),
        Some("Killed: 9")
    );
    let ended = "x = {\n\tstate = not running\n\truns = 2\n\tlast exit code = 0\n}\n";
    assert_eq!(job_pid(ended), None);
    assert_eq!(field(ended, "last exit code").as_deref(), Some("0"));

    let root = f.root.clone();
    f.dir.close().unwrap();
    assert!(!root.exists());
}

#[test]
fn manager_diagnostics_only_use_known_names() {
    assert_eq!(manager_name(b"Aqua\n"), "Aqua");
    assert_eq!(manager_name(b"Aqua\ngui/12345"), "unknown");
    assert_eq!(manager_name(b"12345"), "unknown");
}
