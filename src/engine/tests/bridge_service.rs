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
    listener: Rc<RefCell<Option<TcpListener>>>,
    deaf: Rc<RefCell<Option<u16>>>,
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
        let listener: Rc<RefCell<Option<TcpListener>>> = Rc::default();
        let deaf: Rc<RefCell<Option<u16>>> = Rc::default();
        if listens {
            let (units, open) = (Rc::downgrade(&fake), Rc::clone(&listener));
            let deaf = Rc::clone(&deaf);
            *fake.on_start.borrow_mut() = Some(Box::new(move |_| {
                let units = units.upgrade().unwrap();
                let started = units.started.borrow();
                let port = started.last().unwrap().args[3].to_str().unwrap().to_owned();
                if deaf.borrow().is_some_and(|d| d.to_string() == port) {
                    return;
                }
                *open.borrow_mut() = Some(TcpListener::bind(format!("127.0.0.1:{port}")).unwrap());
                units.pids.borrow_mut().extend([4242; 8]);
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
        BridgeService::Running { pid: 4242 }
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

/// Run again by the test below, as a process of its own to end.
#[test]
fn told_to_end_after_a_session() {
    if std::env::var_os("ENCLOS_TEST_TOLD_TO_END").is_none() {
        return;
    }
    crate::engine::end_when_told().unwrap();
    // As reading usage does: its handler stays installed, doing nothing.
    drop(crate::engine::session::KeepWaiting::new().unwrap());
    signal_hook::low_level::raise(signal_hook::consts::SIGTERM).unwrap();
    std::thread::sleep(Duration::from_secs(20));
}

/// Else `app stop` after one look at usage would wait, then kill it.
#[test]
fn a_bridge_that_waited_for_a_session_still_ends_when_told() {
    use std::os::unix::process::ExitStatusExt;
    let ended = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "engine::tests::bridge_service::told_to_end_after_a_session",
        ])
        .env("ENCLOS_TEST_TOLD_TO_END", "1")
        .output()
        .unwrap();
    assert_eq!(
        ended.status.signal(),
        Some(signal_hook::consts::SIGTERM),
        "{ended:?}"
    );
}
