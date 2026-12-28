//! What an update of enclos asks of the services, over the fake service
//! manager. What says that a service serves is made by the test: the state
//! database's sessions and the bridge's own file are real, no service is.

use std::rc::Rc;
use std::time::Duration;

use super::sandbox::{Sleeping, gone_process, put, session_of};
use super::services::sandbox_with_services;
use super::*;
use crate::engine::service::Unit;
use crate::lifecycle::process::reference;
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::SandboxName;
use crate::model::session::{ProcessRef, SessionKind, SessionRecord};
use crate::runtime::ServiceName;
use crate::service::ServiceLabel;
use crate::service::fake::FakeServices;

const NOW: Duration = Duration::ZERO;

/// This process, which the fake manager says it runs for every unit.
fn me() -> u32 {
    std::process::id()
}

struct World {
    _dir: TempDir,
    engine: Engine,
    fake: Rc<FakeServices>,
    name: SandboxName,
}

impl World {
    fn new() -> World {
        let (dir, engine, fake, name) = sandbox_with_services(Some(RuntimeKind::Hermes));
        World {
            _dir: dir,
            engine,
            fake,
            name,
        }
    }

    /// Installs a unit under `label`; the manager runs it as this process.
    fn install(&self, label: ServiceLabel) -> ServiceLabel {
        self.fake.seed(label.as_str());
        self.runs_as(me());
        label
    }

    fn runs_as(&self, pid: u32) {
        let mut pids = self.fake.pids.borrow_mut();
        pids.clear();
        pids.extend([pid; 256]);
    }

    fn unit(&self, unit: Unit) -> ServiceLabel {
        self.install(self.engine.label(&self.name, unit).unwrap())
    }

    fn serves(&self, label: &ServiceLabel) -> std::result::Result<(), String> {
        self.engine
            .services_serve(std::slice::from_ref(label), NOW, NOW)
            .map_err(|e| e.to_string())
    }
}

/// The session `enclos launch` records of the runtime's program `root`.
fn gateway(w: &World, root: ProcessRef) -> SessionRecord {
    let mut session = session_of(&w.engine, &w.name, root);
    session.kind = SessionKind::Service;
    session.service = Some("gateway".into());
    session
}

#[test]
fn a_bridge_serves_once_the_process_of_its_unit_says_it_is_ready() {
    let w = World::new();
    let bridge = w.install(w.engine.bridge_label().unwrap());
    // Run by the manager, which is not enough.
    assert!(w.serves(&bridge).unwrap_err().contains("not said"));
    let turn = w.engine.serve_alone(23999, "tailscale").unwrap();
    assert!(w.serves(&bridge).is_err());
    turn.listening().unwrap();
    assert!(w.serves(&bridge).is_err());
    turn.ready().unwrap();
    w.serves(&bridge).unwrap();
    // Said by another process than the unit's.
    w.runs_as(me() + 1);
    assert!(w.serves(&bridge).is_err());
    w.runs_as(me());
    // What one that ended said is still written, and no longer counts.
    drop(turn);
    assert!(w.serves(&bridge).is_err());
    w.fake.pids.borrow_mut().clear();
    assert!(w.serves(&bridge).unwrap_err().contains("does not run"));
}

#[test]
fn a_proxy_serves_once_the_process_of_its_unit_recorded_itself() {
    let w = World::new();
    let proxy = w.unit(Unit::Proxy);
    assert!(w.serves(&proxy).unwrap_err().contains("not said"));
    let mut session = session_of(&w.engine, &w.name, reference(me()).unwrap().unwrap());
    session.kind = SessionKind::Proxy;
    put(&w.engine, &session);
    w.serves(&proxy).unwrap();
    w.runs_as(me() + 1);
    assert!(w.serves(&proxy).is_err());
}

#[test]
fn a_runtime_service_serves_once_its_launch_started_a_program_that_runs() {
    let w = World::new();
    let label = w.unit(Unit::Runtime(ServiceName::new("gateway")));
    assert!(w.serves(&label).unwrap_err().contains("not said"));
    // Its program ended.
    let id = put(&w.engine, &gateway(&w, gone_process()));
    assert!(w.serves(&label).is_err());
    let lock = w.engine.state.lock().unwrap();
    w.engine.state.end_session(&lock, id).unwrap();
    drop(lock);
    // A child of this process, which stands in for `launch`.
    let program = Sleeping::new();
    put(&w.engine, &gateway(&w, program.process()));
    w.serves(&label).unwrap();
    // The unit runs as another process.
    w.runs_as(1);
    assert!(w.serves(&label).is_err());
}

#[test]
fn every_open_session_of_a_service_is_looked_at() {
    let w = World::new();
    let label = w.unit(Unit::Runtime(ServiceName::new("gateway")));
    put(&w.engine, &gateway(&w, gone_process()));
    assert!(w.serves(&label).is_err());
    let program = Sleeping::new();
    put(&w.engine, &gateway(&w, program.process()));
    w.serves(&label).unwrap();
}

/// Only a session that a running service of the install runs passes.
#[test]
fn a_service_session_passes_only_with_its_running_unit() {
    let w = World::new();
    let check = || {
        w.engine
            .check_before_host_update()
            .map_err(|e| e.to_string())
    };
    let refused = || {
        let why = check().unwrap_err();
        assert!(
            why.contains("(service)") && why.contains("no service of this install"),
            "{why}"
        );
    };
    let program = Sleeping::new();
    let id = put(&w.engine, &gateway(&w, program.process()));
    // No unit is installed.
    refused();
    // Its unit is, and runs it.
    let label = w.unit(Unit::Runtime(ServiceName::new("gateway")));
    check().unwrap();
    // The unit runs as another process, or does not run.
    w.runs_as(1);
    refused();
    w.fake.pids.borrow_mut().clear();
    refused();

    // Every session is checked, not only the unit's own.
    w.runs_as(me());
    let mut other = gateway(&w, program.process());
    other.service = Some("no longer declared".into());
    let other = put(&w.engine, &other);
    refused();
    let end = |id| {
        let lock = w.engine.state.lock().unwrap();
        w.engine.state.end_session(&lock, id).unwrap();
    };
    end(other);
    check().unwrap();
    // One whose recorded process ended passes.
    end(id);
    put(&w.engine, &gateway(&w, gone_process()));
    w.fake.started.borrow_mut().retain(|u| u.label != label);
    check().unwrap();
}

#[test]
fn what_is_not_a_service_of_the_install_or_its_state_cannot_be_read_does_not_serve() {
    let w = World::new();
    let other = ServiceLabel::parse("enclos.deadbeef.home.proxy").unwrap();
    w.install(other.clone());
    assert!(w.serves(&other).unwrap_err().contains("not a service of"));
    // Asked about none, the state database is read all the same.
    w.engine.services_serve(&[], NOW, NOW).unwrap();
    let db = rusqlite::Connection::open(w.engine.layout.state_db()).unwrap();
    db.pragma_update(None, "user_version", 999).unwrap();
    assert!(w.engine.services_serve(&[], NOW, NOW).is_err());
    // Without one, none is made.
    let (_dir, engine) = engine();
    engine.services_serve(&[], NOW, NOW).unwrap();
    assert!(!engine.layout.state_db().exists());
}

/// A service that is started again while it is watched is another process.
#[test]
fn a_service_that_restarts_has_not_served_steadily() {
    let w = World::new();
    let bridge = w.install(w.engine.bridge_label().unwrap());
    let turn = w.engine.serve_alone(23998, "tailscale").unwrap();
    turn.ready().unwrap();
    let steady = Duration::from_millis(300);
    // Keep the real bridge file and PID observations. Advance only the
    // polling clock, independently of filesystem and scheduler latency.
    let ask = |pids: &[u32], first_probe: Duration, expected: Duration| {
        use std::cell::Cell;
        use std::time::Instant;

        *w.fake.pids.borrow_mut() = pids.iter().copied().collect();
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let result = w.engine.services_serve_with(
            std::slice::from_ref(&bridge),
            steady,
            steady,
            || {
                let at = start + elapsed.get();
                // The first clock read starts the overall deadline.
                if elapsed.get().is_zero() {
                    elapsed.set(first_probe);
                }
                at
            },
            |poll| {
                assert_eq!(poll, Duration::from_millis(200));
                assert!(elapsed.get() < steady + steady);
                elapsed.set(elapsed.get() + poll);
            },
        );
        assert_eq!(elapsed.get(), expected);
        assert!(w.fake.pids.borrow().is_empty());
        result
    };
    ask(&[me(); 3], NOW, Duration::from_millis(400)).unwrap();
    // Every other probe sees a PID that doesn't own the ready file.
    let deadline = steady + steady;
    assert!(ask(&[me(), me() + 1, me(), me() + 1], NOW, deadline).is_err());
    // Synthetic example of a stable service missing the same deadline:
    // only 200 ms separate its first and last successful observations.
    let why = ask(&[me(); 2], Duration::from_millis(400), deadline)
        .unwrap_err()
        .to_string();
    assert!(why.contains("not yet for 0.3 seconds"), "{why}");
}

/// One that serves too late to be watched long enough did not start again,
/// and is not said to have.
#[test]
fn a_service_that_serves_late_is_not_said_to_have_started_again() {
    let w = World::new();
    let bridge = w.install(w.engine.bridge_label().unwrap());
    let turn = w.engine.serve_alone(23996, "tailscale").unwrap();
    turn.ready().unwrap();
    // The first two looks find another process; what is left of the time is
    // too short.
    let mut pids = w.fake.pids.borrow_mut();
    pids.clear();
    pids.extend([me() + 1; 2]);
    pids.extend([me(); 64]);
    drop(pids);
    let why = w
        .engine
        .services_serve(&[bridge], NOW, Duration::from_secs(2))
        .unwrap_err()
        .to_string();
    assert!(why.contains("not yet for 2 seconds"), "{why}");
}

#[test]
fn what_uses_the_install_outside_its_services_refuses_an_update_first() {
    let w = World::new();
    let check = || {
        w.engine
            .check_before_host_update()
            .map_err(|e| e.to_string())
    };
    check().unwrap();

    // A bridge in a terminal, until it ends.
    let turn = w.engine.serve_alone(23997, "tailscale").unwrap();
    assert!(check().unwrap_err().contains("Ctrl-C"));
    // The service's own does not.
    w.install(w.engine.bridge_label().unwrap());
    check().unwrap();
    w.fake.started.borrow_mut().clear();
    drop(turn);
    check().unwrap();

    // A session that ended without saying so keeps nothing.
    let end = |id| {
        let lock = w.engine.state.lock().unwrap();
        w.engine.state.end_session(&lock, id).unwrap();
    };
    end(put(
        &w.engine,
        &session_of(&w.engine, &w.name, gone_process()),
    ));
    let gone = put(&w.engine, &session_of(&w.engine, &w.name, gone_process()));
    check().unwrap();
    end(gone);

    let program = Sleeping::new();
    for kind in [
        SessionKind::Interactive,
        SessionKind::Exec,
        SessionKind::Proxy,
    ] {
        let mut session = session_of(&w.engine, &w.name, program.process());
        session.kind = kind;
        let id = put(&w.engine, &session);
        let why = check().unwrap_err();
        assert!(
            why.contains("still runs") && why.contains(kind.as_str()),
            "{why}"
        );
        end(id);
        check().unwrap();
    }

    // The proxy its own unit runs is stopped with it.
    w.unit(Unit::Proxy);
    w.runs_as(program.process().pid);
    let mut session = session_of(&w.engine, &w.name, program.process());
    session.kind = SessionKind::Proxy;
    put(&w.engine, &session);
    check().unwrap();
}
