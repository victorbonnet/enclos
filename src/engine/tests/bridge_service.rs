//! The bridge as a service (ADR 0042), with a service manager that runs
//! nothing: a listener of the test stands in for the bridge's.

use std::cell::RefCell;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;
use std::time::Duration;

use super::*;
use crate::engine::{BridgeService, BridgeStarted};
use crate::service::Owner;
use crate::service::fake::FakeServices;

const SOON: Duration = Duration::from_millis(300);

struct World {
    _dir: TempDir,
    engine: Engine,
    fake: Rc<FakeServices>,
    /// What listens for the bridge, once the fake started it. On
    /// [`World::deaf`]'s port, nothing does.
    listener: Rc<RefCell<Option<Serves>>>,
    deaf: Rc<RefCell<Option<u16>>>,
    /// The claims on the ports [`World::free_port`] gave, let go last.
    ports: RefCell<Vec<Claim>>,
}

/// What stands in for a bridge: its port, and its turn as the only one.
type Serves = (TcpListener, Claim);

/// The fake bridge's claim on the serving file, let go when it stops.
///
/// It unlocks rather than only closing: a child of this process that was
/// forked while the claim was open keeps a copy of the descriptor, and
/// `flock` holds the lock while any copy is open. Closing alone would leave
/// the claim standing until that child runs its own program, and the next
/// [`serves`] would find it held.
#[derive(Debug)]
struct Claim(std::fs::File);

impl Drop for Claim {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The process the fake runs for the service.
const PID: u32 = 4242;

/// Says as process `pid` that it is the install's bridge, as one does.
fn serves(layout: &crate::layout::Layout, pid: u32, port: u16, stage: &str) -> Serves {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let path = layout.run_dir().join("app-bridge.serving");
    let said = serde_json::json!({
        "pid": pid, "stage": stage, "port": port, "transport": "tailscale",
    });
    std::fs::create_dir_all(layout.run_dir()).unwrap();
    std::fs::write(&path, said.to_string()).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    file.try_lock().unwrap();
    (listener, Claim(file))
}

/// The ports these tests give their bridges: below Linux's (32768-60999)
/// and macOS's (49152-65535) ephemeral ranges, so the kernel gives none of
/// them unasked to a socket bound to port 0 or connecting out; and apart
/// from the sandbox proxies' 41000-41999.
const TEST_PORTS: std::ops::RangeInclusive<u16> = 23000..=23999;

/// The folder of the files these tests lock to claim ports: `/tmp`, fixed,
/// and never the run's `TMPDIR`, so that runs of one user given different
/// `TMPDIR`s (a sandbox or a harness may set its own) still see each
/// other's claims. Test-only: nothing outside these tests uses it.
///
/// - Scope: runs of one user that use these claims. Each file is named for
///   the effective user, so another user's runs neither meet nor block
///   these; nothing here coordinates with other users or keeps a process
///   that ignores the claims from binding a port.
/// - Ownership: `/tmp` is sticky on Linux and macOS, so only its owner
///   removes or renames a claim file. A regular file of that name that this
///   user may not write, as another user's may be, is left alone and its
///   port passed over; [`open_claim`] fails when it can write one that is
///   another user's.
/// - Cleanup: the files (empty, at most one per port of [`TEST_PORTS`])
///   are left in place. A claim file removed while held would let another
///   run make it anew and claim the same port; one removed while free,
///   as by a cleaner of old files, is only made again.
/// - Portability: Unix only, as this module is. The claim is `flock` on a
///   file in `/tmp`, which Linux and macOS both have (on macOS, a link to
///   `/private/tmp`); only Linux has run these tests.
///
/// There is no fallback: where `/tmp` takes no claim file, as in a
/// sandbox that denies writing there, [`open_claim`] fails the test with
/// what it needs, rather than claiming ports where other runs do not look.
const PORT_CLAIMS: &str = "/tmp";

/// The file a test locks to hold `port` of [`TEST_PORTS`] as its own.
fn port_claim(port: u16) -> std::path::PathBuf {
    port_claim_in(std::path::Path::new(PORT_CLAIMS), port)
}

/// [`port_claim`], in the folder `claims`.
fn port_claim_in(claims: &std::path::Path, port: u16) -> std::path::PathBuf {
    let me = rustix::process::geteuid().as_raw();
    claims.join(format!("enclos-tests-bridge-port-{me}-{port}.lock"))
}

/// Opens a claim file, made if missing, for [`Claim`] to lock, or fails
/// the test saying why the claim cannot be made.
///
/// `None` only for a regular file that is there and that this user may not
/// write: that port cannot be claimed, but another can. A folder that takes
/// no new file is no such case, nor is a link (wherever it leads) or any
/// other entry that is no regular file, denied or not, nor any other error:
/// those fail the test. A link is never followed, and what was opened is
/// checked through its descriptor, so an entry swapped meanwhile is not taken.
fn open_claim(claims: &std::path::Path, port: u16) -> Option<std::fs::File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = port_claim_in(claims, port);
    let claims = claims.display();
    let needs = format!(
        "these tests claim ports through files in {claims}, shared by \
         every run of this user whatever its TMPDIR; give the run a \
         {claims} it may write"
    );
    // `NONBLOCK` so that a FIFO there fails the test rather than hanging it.
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits();
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .custom_flags(flags as i32)
        .open(&path)
    {
        Ok(file) => file,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && path.symlink_metadata().is_ok_and(|meta| meta.is_file()) =>
        {
            return None;
        }
        Err(e) => panic!("cannot open claim file for port {port} in {claims}: {e}: {needs}"),
    };
    let meta = file.metadata().unwrap_or_else(|e| {
        panic!("cannot read claim file for port {port} in {claims}: {e}: {needs}")
    });
    assert!(
        meta.is_file(),
        "claim file for port {port} in {claims} is not a regular file: {needs}"
    );
    let me = rustix::process::geteuid().as_raw();
    assert!(
        meta.uid() == me,
        "claim file for port {port} in {claims} is owned by another user, not this user: {needs}"
    );
    Some(file)
}

/// The first port of [`TEST_PORTS`], looking from the `first`th on, that is
/// claimed for no one and that nothing listens on, with its claim.
fn claim_port(first: usize) -> (u16, Claim) {
    let (low, high) = (*TEST_PORTS.start(), *TEST_PORTS.end());
    let len = usize::from(high - low) + 1;
    let ports = (0..len).map(|i| low + u16::try_from((first + i) % len).unwrap());
    claim_port_in(std::path::Path::new(PORT_CLAIMS), ports, |port| {
        TcpListener::bind(("127.0.0.1", port)).is_ok()
    })
}

/// The first of `ports` that is claimed for no one in the folder `claims`
/// and that `is_free` once claimed, with its claim. Fails the test when there
/// is none, saying how many this user could not claim.
fn claim_port_in(
    claims: &std::path::Path,
    ports: impl Iterator<Item = u16>,
    is_free: impl Fn(u16) -> bool,
) -> (u16, Claim) {
    let mut denied = 0;
    for port in ports {
        let Some(file) = open_claim(claims, port) else {
            denied += 1;
            continue;
        };
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(e)) => {
                panic!(
                    "cannot lock claim file for port {port} in {}: {e}",
                    claims.display()
                )
            }
        }
        let claim = Claim(file);
        if is_free(port) {
            return (port, claim);
        }
    }
    panic!(
        "no port of {TEST_PORTS:?} is free; {denied} have a claim file in {} \
         that this user may not write",
        claims.display()
    );
}

impl World {
    /// A port nothing listens on now, this test's own until its world ends.
    ///
    /// Not one the kernel picked and this let go (`bind(0)`, then close):
    /// until the fake bridge listens on it, the kernel may give that port
    /// to any other socket of the host, such as another test's, and the
    /// engine or the fake would find it taken. A port of [`TEST_PORTS`] is
    /// given to no one unasked, and is claimed through a file lock, which
    /// another thread or another run of these tests sees too, before it is
    /// checked free.
    fn free_port(&self) -> u16 {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // Runs and tests start apart, so they rarely look at the same port.
        let first = (std::process::id() as usize)
            .wrapping_mul(97)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let (port, claim) = claim_port(first);
        self.ports.borrow_mut().push(claim);
        port
    }

    /// A bridge the fake starts listens on the port its unit names when
    /// `listens`, until it is stopped.
    fn new(listens: bool) -> World {
        let (dir, engine) = engine();
        done(engine.init(&alice(), Confirm::Yes).unwrap());
        let fake = Rc::new(FakeServices::default());
        let engine = engine.with_services(Box::new(Rc::clone(&fake)));
        let listener: Rc<RefCell<Option<Serves>>> = Rc::default();
        let deaf: Rc<RefCell<Option<u16>>> = Rc::default();
        if listens {
            let (units, open) = (Rc::downgrade(&fake), Rc::clone(&listener));
            let (deaf, layout) = (Rc::clone(&deaf), engine.layout.clone());
            *fake.on_start.borrow_mut() = Some(Box::new(move |_| {
                let units = units.upgrade().unwrap();
                let started = units.started.borrow();
                let port = started.last().unwrap().args[3].to_str().unwrap();
                let port = port.parse().unwrap();
                units.pids.borrow_mut().clear();
                units.pids.borrow_mut().extend([PID; 64]);
                if *deaf.borrow() != Some(port) {
                    open.borrow_mut().take();
                    *open.borrow_mut() = Some(serves(&layout, PID, port, "ready"));
                }
            }));
            let open = Rc::clone(&listener);
            *fake.on_stop.borrow_mut() = Some(Box::new(move |_| {
                open.borrow_mut().take();
            }));
        }
        World {
            _dir: dir,
            engine,
            fake,
            listener,
            deaf,
            ports: RefCell::default(),
        }
    }

    fn start(&self, port: u16) -> Result<BridgeStarted> {
        self.engine
            .start_bridge_within(&alice(), port, "tailscale", SOON)
    }

    /// The last audit entry: its command, how it ended, and what it says.
    fn last_entry(&self) -> (String, AuditResult, String) {
        let entry = self.engine.audit(None).unwrap().pop().unwrap();
        let outcome = entry.finished.unwrap().outcome;
        (entry.intent.command, outcome.result, outcome.message)
    }
}

/// A port a test is given stays its own: not one the kernel gives another
/// socket unasked, nor one another test or run of these tests can claim.
#[test]
fn a_port_given_to_a_test_is_its_own_until_it_ends() {
    let w = World::new(false);
    let (first, second) = (w.free_port(), w.free_port());
    assert_ne!(first, second);
    for port in [first, second] {
        assert!(TEST_PORTS.contains(&port), "{port}");
        // `flock` locks each open apart, so this one stands in for
        // another run's.
        let other = std::fs::File::open(port_claim(port)).unwrap();
        assert!(
            matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "{port}"
        );
    }
    // Where the host says which ports it gives out unasked, none is ours.
    if let Ok(text) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
        let range: Vec<u16> = text
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let [low, high] = range[..] else {
            panic!("{text}")
        };
        assert!(
            *TEST_PORTS.end() < low || high < *TEST_PORTS.start(),
            "the host's ephemeral ports {low}-{high} meet {TEST_PORTS:?}"
        );
    }
}

/// Two ports for the tests of [`claim_port_in`] below, which only name claim
/// files in a folder of the test's own. Neither is of [`TEST_PORTS`], and
/// nothing binds them: [`claim_made_up`] takes them as free.
const MADE_UP_PORTS: [u16; 2] = [1, 2];

/// [`claim_port_in`] with every port of `ports` taken as free.
fn claim_made_up(claims: &std::path::Path, ports: &[u16]) -> (u16, Claim) {
    claim_port_in(claims, ports.iter().copied(), |_| true)
}

/// Why [`claim_made_up`] fails the test, given `claims` and `ports`.
fn claim_failure(claims: &std::path::Path, ports: &[u16]) -> String {
    let failed = std::panic::catch_unwind(|| claim_made_up(claims, ports));
    *failed.unwrap_err().downcast::<String>().unwrap()
}

/// A folder with less access than its owner needs, given it back when this
/// is dropped, so that a test that fails still removes its folders.
struct Restricted<'a>(&'a std::path::Path);

impl<'a> Restricted<'a> {
    fn to(folder: &'a std::path::Path, mode: u32) -> Self {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
        Self(folder)
    }
}

impl Drop for Restricted<'_> {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// A claim file this user may not write costs its port, not the test.
#[test]
fn a_claim_file_this_user_may_not_write_is_passed_over() {
    let [one, two] = MADE_UP_PORTS;
    let dir = TempDir::new().unwrap();
    let file = port_claim_in(dir.path(), one);
    let is_held = |port: u16| {
        // A claim too, so that a lock it gets is let go at once.
        let other = Claim(std::fs::File::open(port_claim_in(dir.path(), port)).unwrap());
        matches!(other.0.try_lock(), Err(std::fs::TryLockError::WouldBlock))
    };

    // One it may write is claimed, and stays so until it is let go.
    std::fs::write(&file, "").unwrap();
    let (got, claim) = claim_made_up(dir.path(), &[one, two]);
    assert_eq!(got, one);
    assert!(is_held(one));
    drop(claim);
    assert!(!is_held(one));

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
    // Root writes it all the same.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (got, claim) = claim_made_up(dir.path(), &[one, two]);
    assert_eq!(got, two);
    assert!(is_held(two));
    assert!(!is_held(one));
    drop(claim);

    // With no other port to go to, there is none to give.
    let why = claim_failure(dir.path(), &[one]);
    assert!(why.contains("is free; 1 have a claim file"), "{why}");
}

/// Only a regular file is passed over when denied: a link to one, a link
/// that leads where this user may not look, or a socket fails the test,
/// though the next port could be claimed.
#[test]
fn a_denied_claim_that_is_no_regular_file_fails_the_test() {
    // Root is denied none of these.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let [one, two] = MADE_UP_PORTS;
    let dir = TempDir::new().unwrap();
    let entry = port_claim_in(dir.path(), one);
    let read_only = |path: &std::path::Path| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
    };
    let is_denied = || {
        let opened = std::fs::OpenOptions::new().write(true).open(&entry);
        opened.unwrap_err().kind() == std::io::ErrorKind::PermissionDenied
    };

    // The regular file itself, denied, is passed over.
    std::fs::write(&entry, "").unwrap();
    read_only(&entry);
    assert!(is_denied());
    assert_eq!(claim_made_up(dir.path(), &[one, two]).0, two);

    // The same file, reached through a link, is not.
    let file = dir.path().join("file");
    std::fs::rename(&entry, &file).unwrap();
    std::os::unix::fs::symlink(&file, &entry).unwrap();
    assert!(is_denied());
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");
    std::fs::remove_file(&entry).unwrap();

    // Nor is a link into a folder this user may not look in.
    let closed = dir.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::write(closed.join("file"), "").unwrap();
    std::os::unix::fs::symlink(closed.join("file"), &entry).unwrap();
    {
        let _closed = Restricted::to(&closed, 0o000);
        assert!(is_denied());
        let why = claim_failure(dir.path(), &[one, two]);
        assert!(why.contains("cannot open claim file"), "{why}");
    }
    std::fs::remove_file(&entry).unwrap();

    // Nor is a socket. It is bound by a short name, as its address must be
    // short. Systems differ in the error, so that it is denied is not asked.
    let short = dir.path().join("s");
    let _socket = std::os::unix::net::UnixListener::bind(&short).unwrap();
    std::fs::rename(&short, &entry).unwrap();
    read_only(&entry);
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");
}

/// A link fails the test even when it leads to a regular file this user owns
/// and may write, or to nothing yet: it is never followed, so neither is
/// locked or made in its place.
#[test]
fn a_claim_that_is_a_link_this_user_may_write_through_fails_the_test() {
    let [one, two] = MADE_UP_PORTS;
    let dir = TempDir::new().unwrap();
    let entry = port_claim_in(dir.path(), one);
    let file = dir.path().join("file");
    std::os::unix::fs::symlink(&file, &entry).unwrap();

    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");
    assert!(!file.exists());

    std::fs::write(&file, "").unwrap();
    // Followed, the link would open: only its being a link is wrong.
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&entry)
            .unwrap(),
    );
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");

    // The same file, there by its own name, is claimed.
    std::fs::rename(&file, &entry).unwrap();
    assert_eq!(claim_made_up(dir.path(), &[one, two]).0, one);
}

/// An entry that opens for writing but is no regular file fails the test: a
/// FIFO this user owns, which opens as something reads it.
#[test]
fn a_claim_that_opens_but_is_no_regular_file_fails_the_test() {
    use std::os::unix::fs::OpenOptionsExt;
    let [one, two] = MADE_UP_PORTS;
    let dir = TempDir::new().unwrap();
    let entry = port_claim_in(dir.path(), one);
    let made = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&entry)
        .status()
        .unwrap();
    assert!(made.success());
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(&entry)
        .unwrap();
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("is not a regular file"), "{why}");
}

/// Only a file that is there and denied is passed over: any other failure to
/// open one fails the test, though the next port could be claimed.
#[test]
fn a_claim_file_that_cannot_be_opened_otherwise_fails_the_test() {
    let [one, two] = MADE_UP_PORTS;
    let dir = TempDir::new().unwrap();
    let not_a_file = port_claim_in(dir.path(), one);
    std::fs::create_dir(&not_a_file).unwrap();
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");
    std::fs::remove_dir(&not_a_file).unwrap();

    // Root makes files in the folder all the same.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let _restricted = Restricted::to(dir.path(), 0o500);
    let why = claim_failure(dir.path(), &[one, two]);
    assert!(why.contains("cannot open claim file"), "{why}");
}

/// Set for [`holds_a_port_as_another_run`] when the test below runs it.
const HOLDER: &str = "ENCLOS_TEST_BRIDGE_PORT_HOLDER";

/// Run again by the test below, as a process of its own: claims a port
/// looking from the first of [`TEST_PORTS`] on, says which, and holds it
/// until its input ends. In a run of the suite, without [`HOLDER`], it does
/// nothing; it starts no process either way.
#[test]
fn holds_a_port_as_another_run() {
    if std::env::var_os(HOLDER).is_none() {
        return;
    }
    let (port, claim) = claim_port(0);
    println!("claimed {port}");
    let _ = std::io::read_to_string(std::io::stdin());
    drop(claim);
}

/// Two runs that look at the same port first get two ports, with one
/// temporary folder or each its own, as when each is given another
/// `TMPDIR`. Both cases always run: the second is the one a claim folder
/// taken from `TMPDIR` fails.
#[test]
fn runs_with_other_temporary_folders_claim_ports_apart() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    // Each run below runs only the holder, by its exact name; this keeps a
    // holder from ever running this test and starting runs of its own.
    assert!(
        std::env::var_os(HOLDER).is_none(),
        "{HOLDER} is set: only holds_a_port_as_another_run runs as a holder"
    );
    let run = |tmp: &TempDir| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "--nocapture",
                "engine::tests::bridge_service::holds_a_port_as_another_run",
            ])
            .env(HOLDER, "1")
            .env("TMPDIR", tmp.path());
        command
    };
    let claimed = |said: &mut dyn BufRead| -> u16 {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                said.read_line(&mut line).unwrap(),
                0,
                "the holder said no port; its error is above"
            );
            if let Some(port) = line.trim().strip_prefix("claimed ") {
                return port.parse().unwrap();
            }
        }
    };
    let (one, other) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    for (case, second_tmp) in [("one folder", &one), ("two folders", &other)] {
        let mut holder = run(&one)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = std::io::BufReader::new(holder.stdout.take().unwrap());
        let held = claimed(&mut said);
        // The second looks while the first holds its port.
        let second = run(second_tmp).stdin(Stdio::null()).output().unwrap();
        assert!(second.status.success(), "{case}: {second:?}");
        let got = claimed(&mut second.stdout.as_slice());
        drop(holder.stdin.take());
        assert!(holder.wait().unwrap().success(), "{case}");
        for port in [held, got] {
            assert!(TEST_PORTS.contains(&port), "{case}: {port}");
        }
        assert_ne!(held, got, "{case}: both runs claimed port {held}");
    }
}

#[test]
fn app_start_installs_the_bridge_and_app_stop_removes_it() {
    let w = World::new(true);
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::NotInstalled
    );
    let port = w.free_port();
    let started = w.start(port).unwrap();
    assert!(!started.replaced);
    let install = w.engine.layout.install_id().unwrap();
    assert_eq!(started.label.as_str(), format!("enclos.{install}.bridge"));
    {
        let units = w.fake.started.borrow();
        let [unit] = units.as_slice() else {
            panic!("{units:?}")
        };
        assert_eq!(unit.owner, Owner::Install);
        let port = port.to_string();
        let args = ["app", "serve", "--port", &port, "--transport", "tailscale"];
        assert_eq!(unit.args, args);
        let home = w.engine.layout.data().display().to_string();
        assert!(unit.env.contains(&("ENCLOS_HOME".to_owned(), home)));
        assert_eq!(unit.log, started.log);
    }
    let mode = std::fs::metadata(&started.log)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::Running { pid: PID }
    );
    assert_eq!(
        w.last_entry(),
        (
            "app start".to_owned(),
            AuditResult::Ok,
            format!("the bridge listens on 127.0.0.1:{port}")
        )
    );

    assert!(w.engine.stop_bridge(&alice()).unwrap());
    assert!(w.fake.started.borrow().is_empty());
    assert_eq!(w.last_entry().0, "app stop");
    // Asked again, there is nothing to stop.
    assert!(!w.engine.stop_bridge(&alice()).unwrap());
    assert_eq!(w.last_entry().2, "no bridge service to remove");
}

#[test]
fn app_start_again_replaces_the_service_on_the_same_port_or_another() {
    let w = World::new(true);
    let (first, second) = (w.free_port(), w.free_port());
    w.start(first).unwrap();
    for port in [first, second] {
        assert!(w.start(port).unwrap().replaced);
        let units = w.fake.started.borrow();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].args[3], port.to_string().as_str());
    }
}

/// As with a bridge in a terminal: nothing is installed beside it, and the
/// person is told what to do.
#[test]
fn app_start_is_refused_while_something_else_has_the_port() {
    let w = World::new(false);
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = w.start(other.local_addr().unwrap().port()).unwrap_err();
    assert!(error.to_string().contains("enclos app serve"), "{error}");
    assert!(error.to_string().contains("Nothing was changed"), "{error}");
    assert!(w.fake.started.borrow().is_empty());
    assert!(!w.engine.bridge_log().exists());
    assert_eq!(w.last_entry().1, AuditResult::Failed);
    assert!(w.start(0).is_err());
}

/// Port 0 is rejected directly by the engine before querying or mutating
/// the service manager.
#[test]
fn app_start_rejects_port_zero_before_service_actions() {
    let w = World::new(false);
    *w.fake.refuse_available.borrow_mut() = true;
    let error = w.engine.start_bridge(&alice(), 0, "tailscale").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("give --port a number from 1 to 65535"),
        "{error}"
    );
    assert!(w.fake.started.borrow().is_empty());
    assert!(w.fake.stopped.borrow().is_empty());
    assert!(!w.engine.bridge_log().exists());
    assert!(Engine::validate_bridge_port(0).is_err());
    assert!(Engine::validate_bridge_port(1).is_ok());
}

/// One that never listens, or that the manager refuses, is not left to fail
/// at each login.
#[test]
fn a_bridge_that_does_not_come_to_listen_is_removed() {
    let w = World::new(false);
    let error = w.start(w.free_port()).unwrap_err().to_string();
    assert!(error.contains("did not listen"), "{error}");
    assert!(error.contains("app-bridge.log"), "{error}");
    assert!(w.fake.started.borrow().is_empty());

    let w = World::new(true);
    *w.fake.refuse.borrow_mut() = Some(".bridge".to_owned());
    let error = w.start(w.free_port()).unwrap_err().to_string();
    assert!(error.contains("refused enclos."), "{error}");
    assert!(w.listener.borrow().is_none());
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::NotInstalled
    );
}

/// What the person had keeps running, or is put back, whichever way the
/// new one fails.
#[test]
fn a_replacement_that_fails_leaves_the_bridge_that_ran() {
    let w = World::new(true);
    let first = w.free_port();
    w.start(first).unwrap();
    let port_of = |w: &World| {
        let units = w.fake.started.borrow();
        assert_eq!(units.len(), 1);
        units[0].args[3].to_str().unwrap().to_owned()
    };

    // The port asked for is taken: the one that runs is not even stopped.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = w.start(other.local_addr().unwrap().port()).unwrap_err();
    assert!(error.to_string().contains("Nothing was changed"), "{error}");
    assert!(w.fake.stopped.borrow().is_empty());
    assert_eq!(port_of(&w), first.to_string());

    // The new one never listens: the one before runs again.
    let second = w.free_port();
    *w.deaf.borrow_mut() = Some(second);
    let error = w.start(second).unwrap_err().to_string();
    assert!(
        error.contains(&format!("runs again, on 127.0.0.1:{first}")),
        "{error}"
    );
    assert_eq!(port_of(&w), first.to_string());
    assert!(w.listener.borrow().is_some());

    // On the same port, as after a new enclos: its service stays.
    *w.deaf.borrow_mut() = Some(first);
    let error = w.start(first).unwrap_err().to_string();
    assert!(error.contains("left installed"), "{error}");
    assert_eq!(port_of(&w), first.to_string());
}

/// Other commands go on while the bridge is waited for; another `app start`
/// is refused.
#[test]
fn the_state_lock_is_free_while_the_bridge_starts() {
    let w = World::new(true);
    let free = Rc::new(RefCell::new(None));
    let (layout, seen) = (w.engine.layout.clone(), Rc::clone(&free));
    let started = w.fake.on_start.borrow_mut().take().unwrap();
    *w.fake.on_start.borrow_mut() = Some(Box::new(move |label| {
        let held = |path| {
            let file = std::fs::File::open(path).unwrap();
            file.try_lock().is_err()
        };
        *seen.borrow_mut() = Some((
            held(layout.state_lock()),
            held(layout.run_dir().join("app-bridge.lock")),
        ));
        started(label);
    }));
    w.start(w.free_port()).unwrap();
    assert_eq!(*free.borrow(), Some((false, true)));
}

/// With the manager's own short `PATH`, the warning of a request to write
/// in a folder of the person's would be lost.
#[test]
fn the_bridge_runs_with_the_persons_path() {
    let w = World::new(true);
    w.start(w.free_port()).unwrap();
    let path = ("PATH".to_owned(), std::env::var("PATH").unwrap());
    assert!(w.fake.started.borrow()[0].env.contains(&path));
}

/// A manager that looks for units elsewhere than this process, as systemd's
/// with another `XDG_CONFIG_HOME`, may run the bridge though none is listed
/// here: whether it is a service is not known, not absent. One whose
/// listing can be trusted still finds none, or the one installed.
#[test]
fn a_bridge_unlisted_by_a_manager_looking_elsewhere_is_not_known_to_be_absent() {
    let w = World::new(true);
    *w.fake.refuse_list.borrow_mut() = true;
    let err = w.engine.bridge_service().unwrap_err();
    assert!(err.to_string().contains("looks elsewhere"), "{err}");

    *w.fake.refuse_list.borrow_mut() = false;
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::NotInstalled
    );
    w.start(w.free_port()).unwrap();
    *w.fake.refuse_list.borrow_mut() = true;
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::Running { pid: PID },
        "one listed is asked of the manager itself"
    );
}

/// A sandbox may be called `bridge`: its services and the bridge's are
/// never taken for each other.
#[test]
fn a_sandbox_named_bridge_has_labels_of_its_own() {
    let w = World::new(true);
    let mine = w.engine.bridge_label().unwrap();
    w.fake.seed(&format!("{mine}.proxy"));
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::NotInstalled
    );
    assert!(!w.engine.stop_bridge(&alice()).unwrap());
    assert_eq!(w.fake.started.borrow().len(), 1);
}

/// Another program on the port, or a bridge that is not the service's
/// process, is not taken for the one just started.
#[test]
fn only_the_process_the_manager_runs_is_taken_for_ready() {
    for (pid, stage) in [(PID + 1, "ready"), (PID, "listening"), (PID, "begun")] {
        let w = World::new(false);
        let (units, layout) = (Rc::downgrade(&w.fake), w.engine.layout.clone());
        let held = Rc::clone(&w.listener);
        *w.fake.on_start.borrow_mut() = Some(Box::new(move |_| {
            let units = units.upgrade().unwrap();
            let port = units.started.borrow()[0].args[3].to_str().unwrap().parse();
            units.pids.borrow_mut().extend([PID; 64]);
            *held.borrow_mut() = Some(serves(&layout, pid, port.unwrap(), stage));
        }));
        let error = w.start(w.free_port()).unwrap_err().to_string();
        assert!(error.contains("The service was removed"), "{error}");
    }
}

/// An agent takes one bridge at a time: beside one in a terminal, a service
/// on another port would serve nobody.
#[test]
fn a_bridge_in_a_terminal_refuses_the_service_and_another_bridge() {
    let w = World::new(true);
    let port = w.free_port();
    let turn = w.engine.serve_alone(port, "tailscale").unwrap();
    turn.listening().unwrap();
    let error = w.start(w.free_port()).unwrap_err().to_string();
    let me = std::process::id();
    let said = format!("runs already, process {me} on 127.0.0.1:{port}");
    assert!(error.contains(&said), "{error}");
    assert!(error.contains("Nothing was changed"), "{error}");
    assert!(w.fake.started.borrow().is_empty());
    let error = w
        .engine
        .serve_alone(w.free_port(), "tailscale")
        .unwrap_err();
    assert!(error.to_string().contains(&said), "{error}");
    // Its turn ends with it, whatever it left written.
    drop(turn);
    w.start(w.free_port()).unwrap();
}

/// What the bridge was started with may be lost: one that runs still says
/// its port, and is put back there.
#[test]
fn a_lost_record_costs_no_bridge() {
    let w = World::new(true);
    let first = w.free_port();
    w.start(first).unwrap();
    let record = w.engine.layout.run_dir().join("app-bridge.json");
    std::fs::remove_file(&record).unwrap();

    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = w.start(other.local_addr().unwrap().port()).unwrap_err();
    assert!(error.to_string().contains("Nothing was changed"), "{error}");
    assert!(w.fake.stopped.borrow().is_empty());

    let second = w.free_port();
    *w.deaf.borrow_mut() = Some(second);
    let error = w.start(second).unwrap_err().to_string();
    let again = format!("runs again, on 127.0.0.1:{first}");
    assert!(error.contains(&again), "{error}");
    let kept = std::fs::read_to_string(&record).unwrap();
    assert!(kept.contains(&first.to_string()), "{kept}");

    // One that cannot be kept is refused before anything is stopped.
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    let stops = w.fake.stopped.borrow().len();
    w.start(w.free_port()).unwrap_err();
    assert_eq!(w.fake.stopped.borrow().len(), stops);
    assert!(w.listener.borrow().is_some());
}

/// A stop that ended the bridge, then failed: it is put back, not left out.
#[test]
fn a_stop_that_fails_halfway_puts_the_bridge_back() {
    for change_port in [true, false] {
        let w = World::new(true);
        let first = w.free_port();
        w.start(first).unwrap();
        *w.fake.remove_then_fail.borrow_mut() = Some(".bridge".to_owned());
        let (open, failing) = (Rc::clone(&w.listener), Rc::downgrade(&w.fake));
        *w.fake.on_failed_stop.borrow_mut() = Some(Box::new(move |_| {
            open.borrow_mut().take();
            let fake = failing.upgrade().unwrap();
            fake.pids.borrow_mut().clear();
        }));
        let asked = if change_port { w.free_port() } else { first };
        let error = w.start(asked).unwrap_err().to_string();
        assert!(error.contains("could not be replaced"), "{error}");
        let units = w.fake.started.borrow();
        assert_eq!(units.len(), 1, "{error}");
        assert_eq!(units[0].args[3], first.to_string().as_str());
        assert!(w.listener.borrow().is_some());
    }
}

/// A manager that refuses the new unit may have written it and not enabled
/// it, so no retry is promised from the file alone.
#[test]
fn a_service_the_manager_refuses_is_not_said_to_be_tried_again() {
    // Run both starts alone so a concurrent test cannot fork with the
    // first start's lock still open and keep it held across the second.
    const CHILD: &str = "ENCLOS_TEST_BRIDGE_MANAGER_REFUSAL";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine::tests::bridge_service::a_service_the_manager_refuses_is_not_said_to_be_tried_again",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        // An exact filter matching no tests also exits successfully.
        assert!(child.status.success(), "{child:?}");
        assert!(
            String::from_utf8_lossy(&child.stdout).contains("refusal checked"),
            "{child:?}"
        );
        return;
    }

    let w = World::new(true);
    let port = w.free_port();
    w.start(port).unwrap();
    *w.fake.refuse.borrow_mut() = Some(".bridge".to_owned());
    let error = w.start(port).unwrap_err().to_string();
    assert!(error.contains("did not take it again"), "{error}");
    assert!(error.contains("run `enclos app start` again"), "{error}");
    println!("refusal checked");
}

/// Run again by the test below, as a process of its own to end.
#[test]
fn told_to_end_while_a_session_starts() {
    if std::env::var_os("ENCLOS_TEST_TOLD_AT_START").is_none() {
        return;
    }
    crate::signals::end_when_free().unwrap();
    let held = crate::signals::Held::new();
    signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    // Still here, and the session's wait hears what came before it.
    let waiting = crate::engine::session::KeepWaiting::new().unwrap();
    assert_eq!(waiting.received().len(), 1);
    println!("recorded");
    drop(waiting);
    drop(held);
    println!("it goes on");
}

/// A program just started is recorded before the process ends.
#[test]
fn a_signal_between_a_sessions_start_and_its_record_waits() {
    use std::os::unix::process::ExitStatusExt;
    let ended = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "engine::tests::bridge_service::told_to_end_while_a_session_starts",
        ])
        .env("ENCLOS_TEST_TOLD_AT_START", "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&ended.stdout);
    assert!(said.contains("recorded"), "{ended:?}");
    assert!(!said.contains("it goes on"), "{ended:?}");
    assert_eq!(
        ended.status.signal(),
        Some(signal_hook::consts::SIGTERM),
        "{ended:?}"
    );
}

/// Run again by the test below, as a process of its own to end.
#[test]
fn told_to_end_beside_a_session() {
    use super::runtime::Lab;
    use crate::model::plan::Confirm;
    use std::time::Instant;
    let Ok(case) = std::env::var("ENCLOS_TEST_TOLD_BESIDE") else {
        return;
    };
    crate::signals::end_when_free().unwrap();
    let _ports = crate::host_ports::HostPorts
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lab = Lab::new();
    let exec = |script: &str| {
        let command = ["/bin/sh", "-c", script].map(Into::into).to_vec();
        lab.engine.exec(&alice(), &lab.name, command, Confirm::Yes)
    };
    let tell = || signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
    if case == "waiting for its turn" {
        // As a runtime update holds it, for as long as it takes.
        let _turn = lab.engine.lifecycle_turn(&lab.name).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            tell();
            std::thread::sleep(Duration::from_secs(5));
            println!("it goes on");
            std::process::exit(0);
        });
        let _ = exec("exit 0");
        println!("it ran");
        return;
    }
    let held = crate::signals::Held::new();
    let up = lab.home.join("up");
    let begun = Instant::now();
    std::thread::spawn({
        let up = up.clone();
        move || {
            while !up.exists() && begun.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(20));
            }
            tell();
        }
    });
    let end = exec("trap '' TERM; : > \"$HOME/up\"; while :; do sleep 0.1; done").unwrap();
    let crate::model::plan::Planned::Done(end) = end else {
        panic!("a plan");
    };
    assert_eq!(end.signal, Some(9), "{end:?}");
    assert!(begun.elapsed() < super::super::bridge_service::STOP_TIMEOUT);
    // None starts while the process stays for another.
    let refused = exec("exit 0").unwrap_err().to_string();
    assert!(refused.contains("told to end"), "{refused}");
    println!("recorded");
    drop(held);
    println!("it goes on");
}

/// A program that ignores TERM, or a session that waits behind another
/// command, does not keep the bridge until its service manager kills it.
#[test]
fn a_bridge_told_to_end_does_not_wait_for_a_program_or_a_turn() {
    use std::os::unix::process::ExitStatusExt;
    for case in ["waiting for its turn", "ignoring TERM"] {
        let ended = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "engine::tests::bridge_service::told_to_end_beside_a_session",
            ])
            .env("ENCLOS_TEST_TOLD_BESIDE", case)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ended.stdout);
        assert_eq!(
            ended.status.signal(),
            Some(signal_hook::consts::SIGTERM),
            "{case}: {ended:?}"
        );
        assert!(!said.contains("it goes on"), "{case}: {ended:?}");
        assert!(!said.contains("it ran"), "{case}: {ended:?}");
        assert_eq!(said.contains("recorded"), case == "ignoring TERM");
    }
}
