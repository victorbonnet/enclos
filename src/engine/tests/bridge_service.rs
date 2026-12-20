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

/// TEMPORARY diagnostic, test-only: what the fake bridge's serving lock
/// meets around the old owner's drop and the new acquisition. macOS CI saw
/// `serves` get `WouldBlock`, with no owner named. Each event is one
/// `serving-lock` line on stderr. The test harness shows it only for a
/// failing test or with `--nocapture`. It never prints what a file says.
mod serving_lock_trace {
    use std::cell::Cell;
    use std::fs::{File, TryLockError};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// How long a lock found held is watched for its release, before the
    /// caller fails as it always did.
    pub(super) const OBSERVE: Duration = Duration::from_secs(2);
    const OBSERVE_POLL: Duration = Duration::from_millis(10);

    thread_local! {
        static SEQ: Cell<u32> = const { Cell::new(0) };
    }

    /// A process with the serving file open, and its lock if that
    /// descriptor holds one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Holder {
        pub pid: u32,
        pub fd: String,
        pub comm: String,
        /// The kind of lock the kernel lists for this descriptor, and the
        /// process that took it.
        pub lock: Option<(String, String)>,
    }

    impl std::fmt::Display for Holder {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let me = self.pid == std::process::id();
            write!(
                f,
                "pid={} fd={} comm={} self={me}",
                self.pid, self.fd, self.comm
            )?;
            match &self.lock {
                Some((kind, creator)) => write!(f, " lock={kind} lock_creator={creator}"),
                None => write!(f, " lock=none"),
            }
        }
    }

    /// One acquisition, as it went.
    #[derive(Debug)]
    pub(super) struct Acquired {
        /// The first attempt, which decides what the caller does.
        pub first: Result<(), TryLockError>,
        pub attempted: Instant,
        /// Who had the file open when the first attempt would block.
        pub holders: Vec<Holder>,
        /// When the lock was got after all, within [`OBSERVE`].
        pub released: Option<Instant>,
    }

    /// Prints one event of this thread's trace.
    pub(super) fn event(phase: &str, detail: std::fmt::Arguments<'_>) {
        let seq = SEQ.with(|s| {
            s.set(s.get() + 1);
            s.get()
        });
        let thread = std::thread::current();
        eprintln!(
            "serving-lock seq={seq} phase={phase} pid={} thread={:?} thread_name={} {detail}",
            std::process::id(),
            thread.id(),
            thread.name().unwrap_or("-"),
        );
    }

    fn id(of: &str, meta: std::io::Result<std::fs::Metadata>) -> String {
        match meta {
            Ok(m) => format!("{of}_dev={} {of}_ino={}", m.dev(), m.ino()),
            Err(e) => format!("{of}_dev=? {of}_ino=? {of}_error={:?}", e.kind()),
        }
    }

    /// The canonical path with its dev/inode by name, and the handle's by
    /// descriptor: the two differ if the file was replaced.
    fn identity(path: &Path, file: &File) -> String {
        let canonical = std::fs::canonicalize(path).map_or_else(
            |e| format!("?({:?})", e.kind()),
            |p| p.display().to_string(),
        );
        format!(
            "path={canonical} {} {}",
            id("path", std::fs::metadata(path)),
            id("handle", file.metadata()),
        )
    }

    fn outcome(attempt: &Result<(), TryLockError>) -> String {
        match attempt {
            Ok(()) => "ok".to_owned(),
            Err(TryLockError::WouldBlock) => "would-block".to_owned(),
            Err(TryLockError::Error(e)) => {
                format!("error(kind={:?} os={:?})", e.kind(), e.raw_os_error())
            }
        }
    }

    /// Tries `file`'s exclusive lock as the fake bridge does, once. If that
    /// would block, names who has the file open and watches, for at most
    /// [`OBSERVE`], when the lock comes free. The caller decides on
    /// `first` alone, so a lock found held still fails as it did before.
    pub(super) fn acquire(phase: &str, path: &Path, file: &File) -> Acquired {
        let attempted = Instant::now();
        let first = file.try_lock();
        let ids = identity(path, file);
        event(phase, format_args!("{ids} outcome={}", outcome(&first)));
        if !matches!(first, Err(TryLockError::WouldBlock)) {
            return Acquired {
                first,
                attempted,
                holders: Vec::new(),
                released: None,
            };
        }
        let holders = scan_holders(path, file);
        say_holders(phase, &holders);
        let released = loop {
            match file.try_lock() {
                Ok(()) => break Some(Instant::now()),
                Err(TryLockError::WouldBlock) if attempted.elapsed() < OBSERVE => {
                    std::thread::sleep(OBSERVE_POLL);
                }
                Err(TryLockError::WouldBlock) => break None,
                Err(retry) => {
                    event(
                        phase,
                        format_args!("retry outcome={}", outcome(&Err(retry))),
                    );
                    break None;
                }
            }
        };
        match released {
            Some(at) => event(
                phase,
                format_args!("released_after_ms={}", (at - attempted).as_millis()),
            ),
            None => {
                let ms = attempted.elapsed().as_millis();
                event(phase, format_args!("still_held_after_ms={ms}"));
                say_holders(phase, &scan_holders(path, file));
            }
        }
        Acquired {
            first,
            attempted,
            holders,
            released,
        }
    }

    fn say_holders(phase: &str, holders: &[Holder]) {
        if holders.is_empty() {
            event(phase, format_args!("holder none_found"));
        }
        for holder in holders {
            event(phase, format_args!("holder {holder}"));
        }
    }

    /// The old owner of the serving lock, dropped, with its identity.
    pub(super) fn drop_owner(phase: &str, old: Option<File>) {
        match old {
            Some(file) => {
                let handle = id("handle", file.metadata());
                drop(file);
                event(phase, format_args!("old_owner=dropped {handle}"));
            }
            None => event(phase, format_args!("old_owner=none")),
        }
    }

    /// Every descriptor, of any process this one can see, on the same
    /// dev/inode as `file`. Only those are read: `/proc/<pid>/fd`, the
    /// lock lines of their `fdinfo`, and their `comm`.
    #[cfg(target_os = "linux")]
    fn scan_holders(_path: &Path, file: &File) -> Vec<Holder> {
        let Ok(me) = file.metadata() else {
            return Vec::new();
        };
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for proc_dir in procs.flatten() {
            let name = proc_dir.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(proc_dir.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let same = std::fs::metadata(fd.path())
                    .is_ok_and(|m| m.dev() == me.dev() && m.ino() == me.ino());
                if !same {
                    continue;
                }
                let fd = fd.file_name().to_string_lossy().into_owned();
                let info = proc_dir.path().join("fdinfo").join(&fd);
                let info = std::fs::read_to_string(info).unwrap_or_default();
                // `lock:\t1: FLOCK  ADVISORY  WRITE <pid> <dev:ino> 0 EOF`
                let lock = info.lines().find_map(|line| {
                    let fields: Vec<_> = line.strip_prefix("lock:")?.split_whitespace().collect();
                    Some((fields.get(1..4)?.join("/"), (*fields.get(4)?).to_owned()))
                });
                let comm = std::fs::read_to_string(proc_dir.path().join("comm"))
                    .map_or_else(|_| "?".to_owned(), |c| c.trim().to_owned());
                found.push(Holder {
                    pid,
                    fd,
                    comm,
                    lock,
                });
            }
        }
        found.sort_by(|a, b| (a.pid, &a.fd).cmp(&(b.pid, &b.fd)));
        found
    }

    /// Without `/proc`, as on macOS: `lsof` asked for that absolute path
    /// alone, its process, command, descriptor and lock fields. Run only
    /// once a lock would block. It starts a process of its own, which the
    /// Linux scan does not. Not compiled or exercised on Linux.
    #[cfg(not(target_os = "linux"))]
    fn scan_holders(path: &Path, _file: &File) -> Vec<Holder> {
        let Ok(out) = std::process::Command::new("lsof")
            .args(["-n", "-F", "pcfl"])
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        let (mut found, mut pid, mut comm) = (Vec::<Holder>::new(), 0, String::new());
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut chars = line.chars();
            let (tag, value) = (chars.next(), chars.as_str());
            match tag {
                Some('p') => pid = value.parse().unwrap_or(0),
                Some('c') => comm = value.to_owned(),
                Some('f') => found.push(Holder {
                    pid,
                    fd: value.to_owned(),
                    comm: comm.clone(),
                    lock: None,
                }),
                Some('l') if !value.trim().is_empty() => {
                    if let Some(last) = found.last_mut() {
                        last.lock = Some((value.to_owned(), "?".to_owned()));
                    }
                }
                _ => {}
            }
        }
        found
    }
}

struct World {
    _dir: TempDir,
    engine: Engine,
    fake: Rc<FakeServices>,
    /// What listens for the bridge, once the fake started it. On
    /// [`World::deaf`]'s port, nothing does.
    listener: Rc<RefCell<Option<Serves>>>,
    deaf: Rc<RefCell<Option<u16>>>,
}

/// What stands in for a bridge: its port, and its turn as the only one.
type Serves = (TcpListener, std::fs::File);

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
    // TEMPORARY diagnostic: traced. A first attempt that would block still
    // fails with the same panic, after at most `OBSERVE` of watching.
    serving_lock_trace::acquire("serves", &path, &file)
        .first
        .unwrap();
    (listener, file)
}

/// A port nothing listens on now.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

impl World {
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
                serving_lock_trace::event("on_start", format_args!("begin"));
                let units = units.upgrade().unwrap();
                let started = units.started.borrow();
                let port = started.last().unwrap().args[3].to_str().unwrap();
                let port = port.parse().unwrap();
                units.pids.borrow_mut().clear();
                units.pids.borrow_mut().extend([PID; 64]);
                if *deaf.borrow() != Some(port) {
                    let old = open.borrow_mut().take();
                    serving_lock_trace::drop_owner("on_start", old.map(|(_, file)| file));
                    *open.borrow_mut() = Some(serves(&layout, PID, port, "ready"));
                }
                serving_lock_trace::event("on_start", format_args!("end"));
            }));
            let open = Rc::clone(&listener);
            *fake.on_stop.borrow_mut() = Some(Box::new(move |_| {
                serving_lock_trace::event("on_stop", format_args!("begin"));
                let old = open.borrow_mut().take();
                serving_lock_trace::drop_owner("on_stop", old.map(|(_, file)| file));
                serving_lock_trace::event("on_stop", format_args!("end"));
            }));
        }
        World {
            _dir: dir,
            engine,
            fake,
            listener,
            deaf,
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

#[test]
fn app_start_installs_the_bridge_and_app_stop_removes_it() {
    let w = World::new(true);
    assert_eq!(
        w.engine.bridge_service().unwrap(),
        BridgeService::NotInstalled
    );
    let port = free_port();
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
    let (first, second) = (free_port(), free_port());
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
    let error = w.start(free_port()).unwrap_err().to_string();
    assert!(error.contains("did not listen"), "{error}");
    assert!(error.contains("app-bridge.log"), "{error}");
    assert!(w.fake.started.borrow().is_empty());

    let w = World::new(true);
    *w.fake.refuse.borrow_mut() = Some(".bridge".to_owned());
    let error = w.start(free_port()).unwrap_err().to_string();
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
    let first = free_port();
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
    let second = free_port();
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
    w.start(free_port()).unwrap();
    assert_eq!(*free.borrow(), Some((false, true)));
}

/// With the manager's own short `PATH`, the warning of a request to write
/// in a folder of the person's would be lost.
#[test]
fn the_bridge_runs_with_the_persons_path() {
    let w = World::new(true);
    w.start(free_port()).unwrap();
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
    w.start(free_port()).unwrap();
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
        let error = w.start(free_port()).unwrap_err().to_string();
        assert!(error.contains("The service was removed"), "{error}");
    }
}

/// An agent takes one bridge at a time: beside one in a terminal, a service
/// on another port would serve nobody.
#[test]
fn a_bridge_in_a_terminal_refuses_the_service_and_another_bridge() {
    let w = World::new(true);
    let port = free_port();
    let turn = w.engine.serve_alone(port, "tailscale").unwrap();
    turn.listening().unwrap();
    let error = w.start(free_port()).unwrap_err().to_string();
    let me = std::process::id();
    let said = format!("runs already, process {me} on 127.0.0.1:{port}");
    assert!(error.contains(&said), "{error}");
    assert!(error.contains("Nothing was changed"), "{error}");
    assert!(w.fake.started.borrow().is_empty());
    let error = w.engine.serve_alone(free_port(), "tailscale").unwrap_err();
    assert!(error.to_string().contains(&said), "{error}");
    // Its turn ends with it, whatever it left written.
    drop(turn);
    w.start(free_port()).unwrap();
}

/// What the bridge was started with may be lost: one that runs still says
/// its port, and is put back there.
#[test]
fn a_lost_record_costs_no_bridge() {
    let w = World::new(true);
    let first = free_port();
    w.start(first).unwrap();
    let record = w.engine.layout.run_dir().join("app-bridge.json");
    std::fs::remove_file(&record).unwrap();

    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = w.start(other.local_addr().unwrap().port()).unwrap_err();
    assert!(error.to_string().contains("Nothing was changed"), "{error}");
    assert!(w.fake.stopped.borrow().is_empty());

    let second = free_port();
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
    w.start(free_port()).unwrap_err();
    assert_eq!(w.fake.stopped.borrow().len(), stops);
    assert!(w.listener.borrow().is_some());
}

/// A stop that ended the bridge, then failed: it is put back, not left out.
#[test]
fn a_stop_that_fails_halfway_puts_the_bridge_back() {
    for change_port in [true, false] {
        let w = World::new(true);
        let first = free_port();
        w.start(first).unwrap();
        *w.fake.remove_then_fail.borrow_mut() = Some(".bridge".to_owned());
        let (open, failing) = (Rc::clone(&w.listener), Rc::downgrade(&w.fake));
        *w.fake.on_failed_stop.borrow_mut() = Some(Box::new(move |_| {
            open.borrow_mut().take();
            let fake = failing.upgrade().unwrap();
            fake.pids.borrow_mut().clear();
        }));
        let asked = if change_port { free_port() } else { first };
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
    let port = free_port();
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

/// TEMPORARY diagnostic control. The trace does not change how the
/// fake bridge fails. A serving lock held for good, here by another handle
/// of this test, still fails `serves` with the original `WouldBlock` panic,
/// after its holders are named.
#[test]
fn serves_still_fails_on_a_serving_lock_held_throughout() {
    let w = World::new(false);
    let layout = w.engine.layout.clone();
    std::fs::create_dir_all(layout.run_dir()).unwrap();
    let path = layout.run_dir().join("app-bridge.serving");
    let holder = std::fs::File::create(&path).unwrap();
    holder.try_lock().unwrap();
    let port = free_port();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serves(&layout, PID, port, "ready")
    }))
    .unwrap_err();
    let said = failed
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| failed.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(said.contains("WouldBlock"), "{said}");
    drop(holder);
}

/// Set for the process that holds what it is handed, below.
const SERVING_HOLDER: &str = "ENCLOS_TEST_SERVING_LOCK_HOLDER";

/// TEMPORARY diagnostic. Run again by the test below as a process that
/// keeps the descriptor it gets as its stdin, and so its lock, until it is
/// killed.
#[test]
fn holds_the_serving_lock_it_is_handed() {
    if std::env::var_os(SERVING_HOLDER).is_none() {
        return;
    }
    println!("serving-lock holder ready");
    // Killed by the test that started it. The sleep bounds it in case nobody does.
    std::thread::sleep(Duration::from_secs(30));
}

/// TEMPORARY diagnostic control. A process keeps the old owner's
/// lock after the old owner drops it, as a child forked with a copy of the
/// descriptor would, until it is killed at a known instant. The trace names
/// that process and sees the lock come free after the kill. The same drop
/// and acquisition with no other holder succeed at once.
#[test]
fn the_serving_lock_trace_names_a_short_lived_holder_and_its_release() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use serving_lock_trace::{OBSERVE, acquire, drop_owner};

    const ALONE: &str = "ENCLOS_TEST_SERVING_LOCK_TRACE_ALONE";
    const HOLD: Duration = Duration::from_millis(300);
    const ME: &str = "engine::tests::bridge_service::the_serving_lock_trace_names_a_short_lived_holder_and_its_release";
    const HOLDER: &str = "engine::tests::bridge_service::holds_the_serving_lock_it_is_handed";
    // Alone, so no concurrent test's fork adds a holder of its own.
    if std::env::var_os(ALONE).is_none() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", ME, "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        // Its trace alone, shown as this test's own.
        for line in String::from_utf8_lossy(&child.stderr).lines() {
            if line.starts_with("serving-lock ") {
                eprintln!("{line}");
            }
        }
        // An exact filter matching no tests also exits successfully.
        assert!(child.status.success(), "{child:?}");
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(said.contains("serving-lock controls checked"), "{child:?}");
        return;
    }

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("app-bridge.serving");
    std::fs::write(&path, "{}").unwrap();

    // Held: the holder's stdin is the old owner's own lock.
    let old = std::fs::File::open(&path).unwrap();
    acquire("control-held-old", &path, &old).first.unwrap();
    let mut holder = {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", HOLDER, "--nocapture"])
            .env(SERVING_HOLDER, "1")
            .stdin(Stdio::from(old.try_clone().unwrap()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command.spawn().unwrap()
    };
    let pid = holder.id();
    let mut said = BufReader::new(holder.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("serving-lock holder ready") {
        line.clear();
        assert_ne!(said.read_line(&mut line).unwrap(), 0, "the holder ended");
    }
    drop_owner("control-held-drop", Some(old));
    let killer = std::thread::spawn(move || {
        std::thread::sleep(HOLD);
        let killed = Instant::now();
        holder.kill().unwrap();
        holder.wait().unwrap();
        killed
    });
    let new = std::fs::File::open(&path).unwrap();
    let held = acquire("control-held-new", &path, &new);
    let killed = killer.join().unwrap();
    assert!(
        matches!(held.first, Err(std::fs::TryLockError::WouldBlock)),
        "{held:?}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        held.holders
            .iter()
            .any(|h| h.pid == pid && h.fd == "0" && h.lock.is_some()),
        "holder {pid} not named: {held:?}"
    );
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
    let released = held.released.expect("released within the observation");
    assert!(released >= killed, "{held:?}");
    assert!(released - held.attempted < OBSERVE, "{held:?}");
    drop(new);

    // No holder: the same drop and acquisition.
    let old = std::fs::File::open(&path).unwrap();
    acquire("control-free-old", &path, &old).first.unwrap();
    drop_owner("control-free-drop", Some(old));
    let new = std::fs::File::open(&path).unwrap();
    let free = acquire("control-free-new", &path, &new);
    assert!(free.first.is_ok(), "{free:?}");
    assert!(
        free.holders.is_empty() && free.released.is_none(),
        "{free:?}"
    );
    println!("serving-lock controls checked");
}
