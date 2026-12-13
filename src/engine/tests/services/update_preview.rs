//! A runtime update confirmed from its preview (ADR 0074, proposed): what
//! the person was shown is what the update may interrupt, in the sandbox
//! it was read from, attributed to whom it was shown, and nothing else.
//! The updater is the stand-in of the update's other tests; every other
//! step is the engine's own.

use super::*;
use crate::model::sandbox::SandboxRecord;

/// The words a confirmed update is refused with when the sandbox is not as
/// its plan was read.
const STALE: &str = "changed after the update's plan was shown (its runtime, its active policy, its state, its services or its open sessions), so it was not updated and nothing was changed";

/// A second Hermes sandbox `name` beside the first, never started, its runtime's
/// files there, made as [`hermes_with_services`] makes it.
fn another_hermes(engine: &Engine, name: &str) -> SandboxName {
    let other: SandboxName = name.parse().unwrap();
    let spec = crate::engine::SandboxSpec {
        name: other.clone(),
        backend: BackendKind::Seatbelt,
        template: "assistant".parse().unwrap(),
    };
    done(engine.create_sandbox(&alice(), spec, Confirm::Yes).unwrap());
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(&other)?.unwrap();
                record.runtime = Some(RuntimeKind::Hermes);
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
    let home = engine.layout.sandbox_home(other.as_str());
    std::fs::create_dir_all(home.join(".hermes/hermes-agent")).unwrap();
    other
}

fn bob() -> Actor {
    Actor {
        user: "bob".into(),
        host: "mac".into(),
    }
}

/// What a test compares to tell nothing of the sandbox changed: its state,
/// its services, its open sessions, its update log, its update mark and the
/// audit log.
#[derive(Debug, PartialEq)]
struct Untouched {
    state: SandboxState,
    installed: Vec<ServiceLabel>,
    sessions: Vec<SessionId>,
    log: bool,
    mark: bool,
    audit: Vec<AuditEntry>,
}

fn untouched(engine: &Engine, name: &SandboxName) -> Untouched {
    Untouched {
        state: state_of(engine, name),
        installed: engine.installed_labels(name).unwrap(),
        sessions: open_sessions(engine, name),
        log: engine.update_log(name).exists(),
        mark: engine
            .layout
            .run_dir()
            .join(format!("{name}.update.running"))
            .exists(),
        audit: engine.audit(None).unwrap(),
    }
}

/// The preview reads what the update would interrupt and changes nothing;
/// its confirmation updates the sandbox it was read from, attributed to
/// whom it was shown, under the time limit the host gave it, and takes
/// nothing else: no sandbox, actor, command or argument of its own.
#[test]
fn a_confirmed_preview_updates_its_sandbox_as_whom_it_was_shown_to() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let before = untouched(&engine, &name);

    let preview = engine.preview_runtime_update(&bob(), &name, None).unwrap();
    assert_eq!(preview.sandbox(), &name);
    assert_eq!(preview.preflight().kind, RuntimeKind::Hermes);
    assert_eq!(
        preview.preflight().running_work,
        crate::engine::RunningWork::Count {
            count: 0,
            agents: Vec::new()
        }
    );
    assert!(
        preview
            .plan()
            .changes
            .iter()
            .any(|c| c.contains("sandbox home")),
        "{:?}",
        preview.plan()
    );
    assert_eq!(
        untouched(&engine, &name),
        before,
        "a preview changes nothing"
    );
    assert!(fake.stopped.borrow().is_empty());

    let end = done(engine.confirm_runtime_update(preview).unwrap());
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(spawned.get(), 1);
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    let entry = engine
        .audit(None)
        .unwrap()
        .into_iter()
        .rfind(|e| e.intent.command == "runtime update")
        .expect("a runtime update entry");
    assert_eq!(entry.intent.by, bob());
    assert_eq!(entry.intent.target.as_deref(), Some("home hermes"));
}

/// The time limit is the host's, given with the preview: an updater still
/// running at it is stopped, and the result says after how long.
#[test]
fn a_confirmed_preview_stops_its_updater_at_the_limit_the_host_gave() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "exec sleep 30", &spawned, |_| {});
    let limit = Duration::from_secs(1);
    let preview = engine
        .preview_runtime_update(&alice(), &name, Some(limit))
        .unwrap();

    let end = done(engine.confirm_runtime_update(preview).unwrap());
    assert_eq!(spawned.get(), 1);
    assert!(!end.succeeded, "{end:?}");
    assert_eq!(end.stopped_after, Some(limit), "{end:?}");
}

/// Declining is dropping the preview: nothing of the sandbox changed, no
/// update turn is left held, and a preview read afterwards is confirmed.
#[test]
fn a_declined_preview_changes_nothing_and_holds_nothing() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let before = untouched(&engine, &name);
    let started = fake.started.borrow().len();

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    drop(preview);
    assert_eq!(untouched(&engine, &name), before);
    assert_eq!(spawned.get(), 0);
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(fake.started.borrow().len(), started);

    let again = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let end = done(engine.confirm_runtime_update(again).unwrap());
    assert!(end.succeeded, "{end:?}");
    assert_eq!(spawned.get(), 1);
}

/// Confirms `preview` after `drift` changed one thing it was read from, and
/// checks the update was refused with `expected`, nothing stopped, started,
/// run, logged, marked or recorded since the drift.
fn refused_after(
    engine: &mut Engine,
    fake: &FakeServices,
    name: &SandboxName,
    drift: impl FnOnce(&Engine),
    expected: &str,
) {
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(engine, "echo updated", &spawned, |_| {});
    let preview = engine.preview_runtime_update(&alice(), name, None).unwrap();
    drift(engine);
    fake.stopped.borrow_mut().clear();
    let (before, started) = (untouched(engine, name), fake.started.borrow().len());

    let said = engine
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    assert!(said.contains(expected), "{said}");
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started, "nothing started");
    assert_eq!(untouched(engine, name), before);
}

fn rewrite_record(engine: &Engine, name: &SandboxName, change: impl Fn(&mut SandboxRecord)) {
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let mut record = engine.state.get(name)?.unwrap();
                change(&mut record);
                Ok(engine.state.put(lock, &record)?)
            },
        )
        .unwrap();
}

/// Each thing the preview was read from, changed alone between the preview
/// and its confirmation, refuses the update with nothing changed.
#[test]
fn a_preview_whose_runtime_changed_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let drift = |engine: &Engine| {
        rewrite_record(engine, &"home".parse().unwrap(), |r| {
            r.runtime = Some(RuntimeKind::OpenClaw)
        })
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
}

#[test]
fn a_preview_whose_policy_changed_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, "0.23.1");
    let drift = |engine: &Engine| {
        let name = "home".parse().unwrap();
        done(
            engine
                .policy_allow(&alice(), &name, "example.org", Confirm::Yes)
                .unwrap(),
        );
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
}

#[test]
fn a_preview_whose_state_changed_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, "0.23.1");
    let drift = |engine: &Engine| {
        rewrite_record(engine, &"home".parse().unwrap(), |r| {
            r.state = SandboxState::Stopped
        })
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
}

#[test]
fn a_preview_whose_services_changed_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let proxy = engine.label(&name, Unit::Proxy).unwrap();
    let older = ServiceLabel::parse(&proxy.as_str().replace(".proxy", ".mail")).unwrap();
    let seeded = Rc::clone(&fake);
    let drift = move |_: &Engine| seeded.seed(older.as_str());
    refused_after(&mut engine, &fake, &name, drift, STALE);
    assert!(
        engine
            .installed_labels(&name)
            .unwrap()
            .iter()
            .any(|l| l.as_str().ends_with(".mail")),
        "the drift is a service installed"
    );
}

/// The sandbox removed and created again under the same name between the
/// preview and its confirmation, alike in all else the preview reads (the
/// runtime, the policy version, the state, no service, no session): it is
/// another sandbox, and the update is refused with nothing changed.
#[test]
fn a_preview_of_a_sandbox_removed_and_created_again_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, "0.23.1");
    let first = engine.state.get(&name).unwrap().unwrap();
    let again = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&again);
    let drift = move |engine: &Engine| {
        let name: SandboxName = "home".parse().unwrap();
        done(
            engine
                .remove_sandbox(&alice(), &name, false, Confirm::Yes)
                .unwrap(),
        );
        another_hermes(engine, "home");
        write_stamp(engine, &name, "0.23.1");
        *kept.borrow_mut() = Some(engine.state.get(&name).unwrap().unwrap());
    };
    refused_after(
        &mut engine,
        &fake,
        &name,
        drift,
        "sandbox home was removed and created again after the update's plan was shown, so it was not updated and nothing was changed",
    );
    let again = again.borrow_mut().take().expect("created again");
    assert_ne!(again.instance_id, first.instance_id, "another sandbox");
    assert_eq!(
        (again.runtime, again.state),
        (first.runtime, first.state),
        "alike in what else the preview reads"
    );
}

/// A preview read by one enclos install (its data folder) is no answer in
/// another, though both have a sandbox of that name alike in all else: the
/// other's update is refused before anything of it is read or claimed.
#[test]
fn a_preview_read_by_another_install_updates_nothing_there() {
    let (_dir, shown_by, _, name) = hermes_with_services();
    write_stamp(&shown_by, &name, "0.23.1");
    let (_other_dir, mut other, fake, same) = hermes_with_services();
    write_stamp(&other, &same, "0.23.1");
    assert_eq!(name, same);
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut other, "echo updated", &spawned, |_| {});
    let preview = shown_by
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let (before, started) = (untouched(&other, &same), fake.started.borrow().len());

    let said = other
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("was shown by another enclos install"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started, "nothing started");
    assert_eq!(untouched(&other, &same), before);
}

/// A policy change that applies at once (an allowed destination, which
/// restarts nothing) made after the confirmation's last look and before
/// step 6. Read as it is, not endorsed: a policy change takes the state
/// lock, not the lifecycle turn the update holds from its last look, so it
/// is not held off there. Step 6 stops what the preview said it interrupts;
/// the updater does not start under the policy nobody was shown, the
/// services are put back, and the run is in the audit log as failed. The
/// interruption happens with no update.
#[test]
fn a_policy_applied_after_the_last_look_interrupts_and_updates_nothing() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let applied = Rc::new(Cell::new(None));
    let kept = Rc::clone(&applied);
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::StepSix && kept.get().is_none() {
            let name: SandboxName = "home".parse().unwrap();
            let done = done(
                engine
                    .policy_allow(&alice(), &name, "example.org", Confirm::Yes)
                    .unwrap(),
            );
            kept.set(Some(done.version.version));
        }
    });
    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let shown = engine.policy(&name).unwrap().version.version;

    let said = engine
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    let applied = applied.get().expect("a policy applied at step 6");
    assert_ne!(applied, shown, "a new active version");
    assert!(
        said.contains(&format!(
            "policy v{applied} of sandbox home went in force after its runtime update began under v{shown}, so the updater did not start"
        )),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert_eq!(
        *fake.stopped.borrow(),
        [gateway.clone(), proxy.clone()],
        "step 6 stopped what the preview said it interrupts"
    );
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        installed.contains(&gateway) && installed.contains(&proxy),
        "put back: {installed:?}"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(!running_mark(&engine).exists());
}

/// Records an open `exec` session of `name` whose process is `job`.
fn record_session(engine: &Engine, name: &SandboxName, job: &std::process::Child) -> SessionId {
    let root = crate::lifecycle::process::reference_of_child(job).unwrap();
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| {
                let (version, snapshot) = engine.state.active_policy(name)?.unwrap();
                let session = SessionRecord {
                    id: SessionId(0),
                    sandbox: name.clone(),
                    kind: SessionKind::Exec,
                    service: None,
                    version: version.version,
                    snapshot: snapshot.id,
                    compiled: None,
                    pgid: None,
                    root: root.clone(),
                    cgroup: None,
                    tracked: Vec::new(),
                    started_at: crate::model::now(),
                    ended_at: None,
                };
                Ok(engine.state.put_session(lock, &session)?)
            },
        )
        .unwrap()
}

fn end_session(engine: &Engine, id: SessionId) {
    engine
        .write(
            &alice(),
            "test",
            None,
            |_| String::new(),
            |lock| Ok(engine.state.end_session(lock, id)?),
        )
        .unwrap();
}

/// A session opened since the preview, its process a `sleep` of the test's
/// so that nothing that stopped it would stop the test.
#[test]
fn a_preview_whose_sessions_changed_is_refused_with_nothing_changed() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let mut job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let opened = Cell::new(None);
    let drift = |engine: &Engine| {
        let name = "home".parse().unwrap();
        opened.set(Some(record_session(engine, &name, &job)));
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
    end_session(&engine, opened.get().expect("a session opened"));
    job.kill().unwrap();
    job.wait().unwrap();
}

/// A session opened after the confirmation's first look and before step 6,
/// while the update got ready: refused at its second look, nothing stopped
/// and no updater run, and the run is in the audit log as failed.
#[test]
fn a_session_opened_while_a_confirmed_preview_got_ready_stops_nothing() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let job = Rc::new(RefCell::new(
        spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap(),
    ));
    let opened = Rc::new(Cell::new(None));
    let (child, kept) = (Rc::clone(&job), Rc::clone(&opened));
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::Ready && kept.get().is_none() {
            let name = "home".parse().unwrap();
            kept.set(Some(record_session(engine, &name, &child.borrow())));
        }
    });
    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let (installed, started) = (
        engine.installed_labels(&name).unwrap(),
        fake.started.borrow().len(),
    );

    let said = engine
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("changed while the update got ready"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started);
    assert_eq!(engine.installed_labels(&name).unwrap(), installed);
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    let opened = opened.get().expect("a session opened");
    assert!(open_sessions(&engine, &name).contains(&opened));
    assert!(!running_mark(&engine).exists());
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    end_session(&engine, opened);
    job.borrow_mut().kill().unwrap();
    job.borrow_mut().wait().unwrap();
}

/// While a confirmed preview's update runs its updater, the sandbox's
/// update turn is held: a new preview of it is refused, and so is the
/// confirmation of one read before, nothing changed by either; another
/// sandbox is not held back.
#[test]
fn a_confirmed_preview_holds_its_sandbox_against_another_update() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    another_hermes(&engine, "other");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let earlier = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let earlier = Rc::new(RefCell::new(Some(earlier)));
    let said = Rc::new(RefCell::new(Vec::new()));
    let (pending, kept, manager) = (Rc::clone(&earlier), Rc::clone(&said), Rc::downgrade(&fake));
    at_each_step(&mut engine, move |engine, at| {
        if at != UpdateAt::Command(0) {
            return;
        }
        let (name, other): (SandboxName, SandboxName) =
            ("home".parse().unwrap(), "other".parse().unwrap());
        let fake = manager.upgrade().unwrap();
        std::fs::write(engine.update_log(&name), "the first update's output\n").unwrap();
        let (stopped, started) = (fake.stopped.borrow().clone(), fake.started.borrow().len());
        let (state, sessions) = (state_of(engine, &name), open_sessions(engine, &name));
        let mut said = kept.borrow_mut();
        said.push(
            engine
                .preview_runtime_update(&alice(), &name, None)
                .unwrap_err()
                .to_string(),
        );
        let earlier = pending.borrow_mut().take().unwrap();
        said.push(
            engine
                .confirm_runtime_update(earlier)
                .unwrap_err()
                .to_string(),
        );
        assert!(
            engine
                .preview_runtime_update(&alice(), &other, None)
                .is_ok()
        );
        assert_eq!(
            std::fs::read_to_string(engine.update_log(&name)).unwrap(),
            "the first update's output\n"
        );
        assert_eq!(*fake.stopped.borrow(), stopped);
        assert_eq!(fake.started.borrow().len(), started);
        assert_eq!(state_of(engine, &name), state);
        assert_eq!(open_sessions(engine, &name), sessions);
    });

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let end = done(engine.confirm_runtime_update(preview).unwrap());
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(spawned.get(), 1, "one updater ran");
    let said = said.borrow();
    assert_eq!(said.len(), 2);
    for said in said.iter() {
        assert!(
            said.contains("a runtime update of sandbox home is already running, so this one did not start and nothing was changed"),
            "{said}"
        );
    }
}

/// A host pause of the sandbox asked while a confirmed preview's updater
/// runs is recorded, and step 9 leaves the gateway it holds down, owed to
/// it, while the result says the services started again.
#[test]
fn a_pause_during_a_confirmed_preview_keeps_the_gateway_down() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let asked = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&asked);
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::Command(0) {
            let home = crate::engine::PauseScope::Names(vec!["home".parse().unwrap()]);
            *kept.borrow_mut() = Some(
                engine
                    .pause_sandboxes(&alice(), home, None)
                    .map(|p| p.any_failed())
                    .map_err(|e| e.to_string()),
            );
        }
    });

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let end = done(engine.confirm_runtime_update(preview).unwrap());
    assert_eq!(asked.borrow_mut().take(), Some(Ok(false)), "paused");
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    // Read as it is, not endorsed: the result says the services started
    // again though the pause keeps the gateway down, so `ServicesAfter`
    // alone does not tell a caller every service runs.
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        !installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?} {end:?}"
    );
    assert!(units_of(&fake, &gateway).is_empty(), "not installed again");
    let row = engine.state.sandbox_pause(&name).unwrap().unwrap();
    assert!(
        row.released.is_none() && row.labels.contains(&gateway.to_string()),
        "owed: {row:?}"
    );
}

/// A host pause recorded before the preview, and its `sandbox resume`
/// asked while the confirmed preview's updater runs (#416's second item):
/// the resume says it failed and to run it again, its pause is released
/// all the same, and step 9 installs the gateway.
#[test]
fn a_host_resume_during_a_confirmed_preview_is_refused() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let home = || crate::engine::PauseScope::Names(vec!["home".parse().unwrap()]);
    let paused = engine.pause_sandboxes(&alice(), home(), None).unwrap();
    assert!(!paused.any_failed(), "{paused:?}");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let resumed = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&resumed);
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::Command(0) {
            let resumed = engine.resume_sandboxes(&alice(), home(), None).unwrap();
            *kept.borrow_mut() = Some(resumed.sandboxes[0].error.clone());
        }
    });

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let end = done(engine.confirm_runtime_update(preview).unwrap());
    let refused = resumed.borrow_mut().take().expect("a resume ran");
    let refused = refused.expect("the resume failed");
    assert!(
        refused.contains("a runtime update of sandbox home runs or did not end")
            && refused.contains("Run `enclos sandbox resume home` to try again"),
        "{refused}"
    );
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    // Read as it is, not endorsed (#416): the refused resume released its
    // pause all the same, and step 9 then installed the gateway it had
    // said was not installed. What runs afterwards is read from the
    // services, not from the resume's answer.
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
    assert_eq!(units_of(&fake, &gateway).len(), 1);
    let row = engine.state.sandbox_pause(&name).unwrap().unwrap();
    assert!(row.released.is_some(), "{row:?}");
}

/// The confirmation finds the sandbox changed while it got ready (an
/// agent's command paused the gateway, its resume refused and left to the
/// update) and ends before stopping anything: it installs that gateway
/// again itself; a pause and resume right after it ended install it too.
#[test]
fn a_confirmed_preview_that_ends_early_leaves_no_paused_service_down() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let gateway = engine.label(&name, Unit::Runtime(GATEWAY)).unwrap();
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let resumed = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&resumed);
    at_each_step(&mut engine, move |engine, at| {
        let name: SandboxName = "home".parse().unwrap();
        match at {
            UpdateAt::Ready => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                let _ = engine.resume_runtime(&alice(), &name, gone).unwrap_err();
            }
            UpdateAt::Ended if kept.borrow().is_none() => {
                let gone = engine.pause_runtime(&alice(), &name, "for a test").unwrap();
                *kept.borrow_mut() = Some(
                    engine
                        .resume_runtime(&alice(), &name, gone)
                        .map_err(|e| e.to_string()),
                );
            }
            _ => {}
        }
    });

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let said = engine
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("changed while the update got ready"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert_eq!(resumed.borrow_mut().take(), Some(Ok(())));
    assert!(engine.installed_labels(&name).unwrap().contains(&gateway));
    assert!(!engine.layout.run_dir().join("home.update.paused").exists());
    assert!(!running_mark(&engine).exists());
}

/// Step 6 of a confirmed preview's update removes the gateway, then the
/// proxy refuses its stop: no updater runs, the gateway is installed
/// again, the sandbox stays running, and the run is in the audit log as
/// failed.
#[test]
fn a_confirmed_preview_whose_step_six_fails_runs_no_updater_and_says_so() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let [proxy, gateway] =
        [Unit::Proxy, Unit::Runtime(GATEWAY)].map(|u| engine.label(&name, u).unwrap());
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    *fake.refuse_stop.borrow_mut() = Some(proxy.as_str().to_owned());
    *fake.refuse_stop_once.borrow_mut() = true;

    let said = engine
        .confirm_runtime_update(preview)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("its services and sessions could not be stopped"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert_eq!(*fake.stopped.borrow(), std::slice::from_ref(&gateway));
    assert_eq!(units_of(&fake, &gateway).len(), 1, "the gateway is back");
    let installed = engine.installed_labels(&name).unwrap();
    assert!(
        installed.contains(&gateway) && installed.contains(&proxy),
        "{installed:?}"
    );
    assert_eq!(state_of(&engine, &name), SandboxState::Running);
    let (result, message) = last_update_entry(&engine);
    assert_eq!(result, AuditResult::Failed, "{message}");
    assert!(!running_mark(&engine).exists());
}

/// A confirmed preview's update whose own audit entry cannot be written:
/// what it did stands and is given (the versions, the services), and why
/// the entry is missing is given beside it, never dropped.
#[test]
fn a_confirmed_preview_whose_audit_entry_is_unrecorded_says_so() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let stamp = stamp_path(&engine, &name);
    let script: &'static str = Box::leak(
        format!(
            "printf '{{\"baseVersion\": \"0.23.2\"}}' > '{}'",
            stamp.display()
        )
        .into_boxed_str(),
    );
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, script, &spawned, |_| {});
    let armed = refusing_entry(&mut engine, "runtime update");
    at_each_step(&mut engine, move |_, at| {
        if at == UpdateAt::Reconcile {
            armed.set(true);
        }
    });

    let preview = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let end = done(engine.confirm_runtime_update(preview).unwrap());
    assert!(end.succeeded && end.updated, "{end:?}");
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    assert_eq!(
        end.after.as_ref().unwrap().as_ref().unwrap().to_string(),
        "0.23.2"
    );
    assert!(
        end.unrecorded.as_deref().unwrap().contains("disk full"),
        "{end:?}"
    );
}

/// Read as it is: the installed version is not among what a preview is
/// held to. A preview read before another update of the sandbox ran to its
/// end, which left the same state, services and open sessions, is still
/// confirmed afterwards, and runs the updater again. A caller that must
/// not do so keeps a preview to one answer and refuses a stale one itself.
#[test]
fn a_preview_read_before_another_update_ended_is_still_confirmed() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let stale = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    let fresh = engine
        .preview_runtime_update(&alice(), &name, None)
        .unwrap();
    assert!(done(engine.confirm_runtime_update(fresh).unwrap()).succeeded);
    assert_eq!(spawned.get(), 1);

    let end = done(engine.confirm_runtime_update(stale).unwrap());
    assert!(end.succeeded, "{end:?}");
    assert_eq!(spawned.get(), 2, "the updater ran again");
}

/// A plan read for one sandbox is no answer for another, however alike the
/// two are: two Hermes sandboxes never started, no service, no session, the same
/// policy version. The update of the other is refused with nothing changed:
/// no updater, no stop, no start, no log, no mark, no audit entry.
#[test]
fn a_plan_shown_for_one_sandbox_confirms_no_update_of_another() {
    let (_dir, mut engine, fake, home) = hermes_with_services();
    let other = another_hermes(&engine, "other");
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(&mut engine, "echo updated", &spawned, |_| {});
    let state = state_of(&engine, &home);
    for name in [&home, &other] {
        assert_eq!(state_of(&engine, name), state);
        assert!(engine.installed_labels(name).unwrap().is_empty());
        assert!(open_sessions(&engine, name).is_empty());
    }
    assert_eq!(
        engine.policy(&home).unwrap().version.version,
        engine.policy(&other).unwrap().version.version
    );
    let (_, seen) = engine.update_plan(&home).unwrap();
    let (started, entries) = (fake.started.borrow().len(), engine.audit(None).unwrap());

    let said = engine
        .update_runtime_confirmed(&alice(), &other, &seen, None)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("was shown for sandbox home, not other, so sandbox other was not updated and nothing was changed"),
        "{said}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(fake.started.borrow().len(), started);
    assert_eq!(state_of(&engine, &other), state);
    assert!(!engine.update_log(&other).exists());
    assert!(
        !engine
            .layout
            .run_dir()
            .join("other.update.running")
            .exists()
    );
    assert_eq!(engine.audit(None).unwrap(), entries);
}
