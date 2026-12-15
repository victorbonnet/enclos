//! A runtime update's preview for a host caller (ADR 0074, proposed), and
//! its check: a reading of what the update would interrupt, and a second
//! reading compared to it. These tests show that neither, whatever it
//! answers, starts the updater, stops or starts a service through the
//! fake service manager, ends a session, or changes what [`Untouched`]
//! compares. They do not show that nothing at all is written: the turns
//! taken in passing, and their lock files, are not compared. The updater
//! is the stand-in of the update's other tests, there to show it never
//! starts.

use super::*;
use crate::model::policy::{PendingPolicy, PolicySnapshot, PolicyVersion};
use crate::model::sandbox::SandboxRecord;

/// The words a check is refused with when the sandbox is not as its
/// preview was read.
const STALE: &str = "changed after the update's plan was shown (its runtime, its active policy, its state, its services or its open sessions), so the plan no longer says what an update would interrupt. No logical sandbox or update state was changed (local bookkeeping may have occurred).";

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

/// What a test compares to tell the sandbox and its update were left as
/// they were: its record, its active policy (version and snapshot), its
/// pending policy (the record and its snapshot, or none), the bytes of
/// its `policy.toml`, its installed services, its open sessions, the
/// bytes of its update log (or that there is none), whether each update
/// mark is there, and the whole audit log.
#[derive(Debug, PartialEq)]
struct Untouched {
    record: SandboxRecord,
    policy: (PolicyVersion, PolicySnapshot),
    pending: Option<(PendingPolicy, PolicySnapshot)>,
    policy_file: Vec<u8>,
    installed: Vec<ServiceLabel>,
    sessions: Vec<SessionId>,
    log: Option<Vec<u8>>,
    marks: [bool; 3],
    audit: Vec<AuditEntry>,
}

fn untouched(engine: &Engine, name: &SandboxName) -> Untouched {
    let policy = engine.policy(name).unwrap();
    let log = match std::fs::read(engine.update_log(name)) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("the update log cannot be read: {e}"),
    };
    let mark = |kind: &str| {
        engine
            .layout
            .run_dir()
            .join(format!("{name}.update.{kind}"))
            .exists()
    };
    Untouched {
        record: engine.state.get(name).unwrap().unwrap(),
        policy_file: std::fs::read(&policy.file).unwrap(),
        policy: (policy.version, policy.snapshot),
        pending: policy.pending,
        installed: engine.installed_labels(name).unwrap(),
        sessions: open_sessions(engine, name),
        log,
        marks: ["running", "cancel", "paused"].map(mark),
        audit: engine.audit(None).unwrap(),
    }
}

/// Installs the stand-in updater, counting each start, so a test can show
/// none started.
fn no_updater_yet(engine: &mut Engine) -> Rc<Cell<usize>> {
    let spawned = Rc::new(Cell::new(0));
    stand_in_updater(engine, "echo updated", &spawned, |_| {});
    spawned
}

/// The preview reads what the update would interrupt, as `runtime update`
/// says it, and leaves the logical state [`Untouched`] compares as it was.
/// The test checks that no updater starts, no fake service start/stop occurs,
/// and the compared logical state is unchanged. It does not prove zero host
/// side effects: turn acquisition can create lock files, fake service listings
/// occur, and fixed host-inspection commands may run.
#[test]
fn a_preview_reads_what_an_update_interrupts_and_leaves_the_sandbox_as_it_was() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let before = untouched(&engine, &name);
    let started = fake.started.borrow().len();

    let preview = engine.preview_runtime_update(&name).unwrap();
    assert_eq!(preview.sandbox(), &name);
    assert_eq!(preview.preflight().kind, RuntimeKind::Hermes);
    assert_eq!(
        preview.preflight().running_work,
        crate::engine::RunningWork::Count {
            count: 0,
            agents: Vec::new()
        }
    );
    let (plan, _) = engine.update_plan(&name).unwrap();
    assert_eq!(preview.plan(), &plan, "the plan `runtime update` shows");
    assert_eq!(untouched(&engine, &name), before);
    assert_eq!(spawned.get(), 0);
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(fake.started.borrow().len(), started);
}

/// The sandbox's runtime changed from Hermes to OpenClaw while a preview
/// read it: after the preflight read the runtime and before the plan
/// was read. The change is made from the fake service manager's first
/// listing, the one in the preflight's reading of the services. This
/// simulates a concurrent change deterministically; it is not a change
/// made by a live runtime. The preview is refused, never passing with
/// one runtime's preflight and another's plan, and after the change no
/// updater ran, nothing stopped or started, and what [`Untouched`]
/// compares is as it was. A check cannot pass such a preview either: it
/// compares the sandbox to what the preflight and the plan both read.
#[test]
fn a_preview_refuses_a_runtime_changed_while_it_reads() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let engine = Rc::new(engine);
    let after_change = Rc::new(RefCell::new(None));
    let (listings, shared, kept) = (
        Rc::new(Cell::new(0)),
        Rc::downgrade(&engine),
        Rc::clone(&after_change),
    );
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        listings.set(listings.get() + 1);
        if listings.get() != 1 {
            return;
        }
        let engine = shared.upgrade().unwrap();
        let name: SandboxName = "home".parse().unwrap();
        rewrite_record(&engine, &name, |r| r.runtime = Some(RuntimeKind::OpenClaw));
        *kept.borrow_mut() = Some(untouched(&engine, &name));
    }));
    let started = fake.started.borrow().len();

    let read = engine.preview_runtime_update(&name);
    fake.on_installed.borrow_mut().take();
    let said = match read {
        Ok(mixed) => panic!(
            "a preview passed with the preflight of {} and the plan {:?}",
            mixed.preflight().kind,
            mixed.plan().changes
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        said.contains(
            "sandbox home changed while the update's plan was read (its runtime, its active policy, its state, its services or its open sessions)"
        ),
        "{said}"
    );
    let after_change = after_change
        .borrow_mut()
        .take()
        .expect("the change was made");
    assert_eq!(after_change.record.runtime, Some(RuntimeKind::OpenClaw));
    assert_eq!(untouched(&engine, &name), after_change);
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started, "nothing started");
}

/// A check of a preview whose sandbox is as it was read passes, as often
/// as it is asked: no updater, no stop, no start, and what [`Untouched`]
/// compares (the update log's bytes, the marks and the audit log among
/// it) as it was.
#[test]
fn a_check_of_an_unchanged_preview_passes_and_leaves_the_sandbox_as_it_was() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let preview = engine.preview_runtime_update(&name).unwrap();
    let before = untouched(&engine, &name);
    let started = fake.started.borrow().len();

    for _ in 0..2 {
        engine.check_runtime_update_preview(&preview).unwrap();
    }
    assert_eq!(untouched(&engine, &name), before);
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started, "nothing started");
}

/// Declining is dropping the preview: what [`Untouched`] compares is as it
/// was, and no update turn is left held, so `runtime update` runs as
/// before.
#[test]
fn a_declined_preview_leaves_the_sandbox_as_it_was_and_holds_nothing() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let before = untouched(&engine, &name);
    let started = fake.started.borrow().len();

    let preview = engine.preview_runtime_update(&name).unwrap();
    engine.check_runtime_update_preview(&preview).unwrap();
    drop(preview);
    assert_eq!(untouched(&engine, &name), before);
    assert_eq!(spawned.get(), 0);
    assert!(fake.stopped.borrow().is_empty());
    assert_eq!(fake.started.borrow().len(), started);

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded, "{end:?}");
    assert_eq!(spawned.get(), 1);
}

/// Checks `preview` after `drift` changed one thing it was read from, and
/// that the check is refused with `expected`: since the drift, no updater
/// ran, nothing stopped or started, and what [`Untouched`] compares is as
/// it was.
fn refused_after(
    engine: &mut Engine,
    fake: &FakeServices,
    name: &SandboxName,
    drift: impl FnOnce(&Engine),
    expected: &str,
) {
    let spawned = no_updater_yet(engine);
    let preview = engine.preview_runtime_update(name).unwrap();
    drift(engine);
    fake.stopped.borrow_mut().clear();
    let (before, started) = (untouched(engine, name), fake.started.borrow().len());

    let said = engine
        .check_runtime_update_preview(&preview)
        .unwrap_err()
        .to_string();
    assert!(said.contains(expected), "{said}");
    // The update the person confirmed, held to the preview by its digest.
    let refused = engine
        .update_runtime_previewed(&alice(), name, &preview.digest(), None)
        .unwrap_err();
    assert!(
        matches!(refused, Error::UpdatePreviewChanged { .. }),
        "{refused}"
    );
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
    assert_eq!(fake.started.borrow().len(), started, "nothing started");
    assert_eq!(untouched(engine, name), before);
}

/// An unchanged sandbox reads to the same digest each time, and the update
/// held to it runs, once: what it left (another stop, another start) is
/// told by whoever previews again.
#[test]
fn an_update_held_to_an_unchanged_preview_runs() {
    let (_dir, mut engine, _fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let digest = engine.preview_runtime_update(&name).unwrap().digest();
    assert_eq!(digest.len(), 64);
    assert_eq!(
        engine.preview_runtime_update(&name).unwrap().digest(),
        digest
    );
    assert!(!engine.update_may_run(&name));
    let end = done(
        engine
            .update_runtime_previewed(&alice(), &name, &digest, None)
            .unwrap(),
    );
    assert!(end.succeeded, "{end:?}");
    assert_eq!(spawned.get(), 1);
    assert_eq!(end.services, crate::engine::ServicesAfter::StartedAgain);
    assert!(!engine.held_down_by_pause(&name).unwrap());
}

/// A change after the update read the preview's sandbox again and before it
/// stops anything is refused the same way, with nothing stopped.
#[test]
fn a_previewed_update_refuses_a_session_opened_while_it_gets_ready() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let digest = engine.preview_runtime_update(&name).unwrap().digest();
    let job = Rc::new(spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap());
    let opened = Rc::new(Cell::new(None));
    let (kept, held) = (Rc::clone(&opened), Rc::clone(&job));
    at_each_step(&mut engine, move |engine, at| {
        if at == UpdateAt::Ready && kept.get().is_none() {
            kept.set(Some(record_session(
                engine,
                &"home".parse().unwrap(),
                &held,
            )));
        }
    });
    let refused = engine
        .update_runtime_previewed(&alice(), &name, &digest, None)
        .unwrap_err();
    assert!(
        matches!(refused, Error::UpdatePreviewChanged { .. }),
        "{refused}"
    );
    assert_eq!(spawned.get(), 0);
    assert!(fake.stopped.borrow().is_empty());
    end_session(&engine, opened.get().expect("a session opened"));
    drop(engine);
    let mut job = Rc::into_inner(job).expect("the engine's barrier is gone");
    job.kill().unwrap();
    job.wait().unwrap();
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
/// and its check, refuses the check, which leaves the sandbox as it was
/// ([`refused_after`]).
#[test]
fn a_check_refuses_a_preview_whose_runtime_changed() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let drift = |engine: &Engine| {
        rewrite_record(engine, &"home".parse().unwrap(), |r| {
            r.runtime = Some(RuntimeKind::OpenClaw)
        })
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
}

#[test]
fn a_check_refuses_a_preview_whose_policy_changed() {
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
fn a_check_refuses_a_preview_whose_state_changed() {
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
fn a_check_refuses_a_preview_whose_services_changed() {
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
fn a_check_refuses_a_preview_whose_sessions_changed() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let mut job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let opened = Cell::new(None);
    let drift = |engine: &Engine| {
        let name = "home".parse().unwrap();
        opened.set(Some(record_session(engine, &name, &job)));
    };
    refused_after(&mut engine, &fake, &name, drift, STALE);
    let opened = opened.get().expect("a session opened");
    assert!(
        open_sessions(&engine, &name).contains(&opened),
        "the check ended no session"
    );
    end_session(&engine, opened);
    job.kill().unwrap();
    job.wait().unwrap();
}

/// The sandbox removed and created again under the same name between the
/// preview and its check, alike in all else the preview reads (the
/// runtime, the policy version, the state, no service, no session): it is
/// another sandbox, and the check is refused, leaving the sandbox as it
/// was ([`refused_after`]).
#[test]
fn a_check_refuses_a_preview_of_a_sandbox_removed_and_created_again() {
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
        "sandbox home was removed and created again after the update's plan was shown, so the plan was for another sandbox. No logical sandbox or update state was changed (local bookkeeping may have occurred).",
    );
    let again = again.borrow_mut().take().expect("created again");
    assert_ne!(again.instance_id, first.instance_id, "another sandbox");
    assert_eq!(
        (again.runtime, again.state),
        (first.runtime, first.state),
        "alike in what else the preview reads"
    );
    let fresh = engine.preview_runtime_update(&name).unwrap();
    engine.check_runtime_update_preview(&fresh).unwrap();
}

/// A preview read by one enclos install (its data folder) is no reading in
/// another, though both have a sandbox of that name alike in all else: the
/// check there is refused before anything of it is read, and leaves the
/// sandbox of each as it was.
#[test]
fn a_check_refuses_a_preview_read_by_another_install() {
    let (_dir, mut shown_by, shown_fake, name) = hermes_with_services();
    write_stamp(&shown_by, &name, "0.23.1");
    let (_other_dir, mut other, fake, same) = hermes_with_services();
    write_stamp(&other, &same, "0.23.1");
    assert_eq!(name, same);
    let spawned = [no_updater_yet(&mut shown_by), no_updater_yet(&mut other)];
    let preview = shown_by.preview_runtime_update(&name).unwrap();
    let before = [untouched(&shown_by, &name), untouched(&other, &same)];
    let started = [&shown_fake, &fake].map(|f| f.started.borrow().len());

    let said = other
        .check_runtime_update_preview(&preview)
        .unwrap_err()
        .to_string();
    assert!(
        said.contains("was shown by another enclos install, not this one")
            && said.contains("No logical sandbox or update state was changed (local bookkeeping may have occurred)."),
        "{said}"
    );
    assert_eq!(spawned.map(|s| s.get()), [0, 0], "no updater ran");
    for (fake, started) in [&shown_fake, &fake].into_iter().zip(started) {
        assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
        assert_eq!(fake.started.borrow().len(), started, "nothing started");
    }
    assert_eq!(
        [untouched(&shown_by, &name), untouched(&other, &same)],
        before
    );
    shown_by.check_runtime_update_preview(&preview).unwrap();
}

/// A check passed holds nothing off once it returns: a policy change
/// made right after it is in force, and the next check of the same
/// preview is refused. What a later confirmation would act on is read
/// then, never taken from a check before it.
#[test]
fn a_passed_check_holds_nothing_off() {
    let (_dir, mut engine, fake, name) = hermes_with_services();
    write_stamp(&engine, &name, "0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let preview = engine.preview_runtime_update(&name).unwrap();
    engine.check_runtime_update_preview(&preview).unwrap();

    let shown = engine.policy(&name).unwrap().version.version;
    let applied = done(
        engine
            .policy_allow(&alice(), &name, "example.org", Confirm::Yes)
            .unwrap(),
    );
    assert_ne!(applied.version.version, shown, "a new active version");
    let said = engine
        .check_runtime_update_preview(&preview)
        .unwrap_err()
        .to_string();
    assert!(said.contains(STALE), "{said}");
    assert_eq!(spawned.get(), 0, "no updater ran");
    assert!(fake.stopped.borrow().is_empty(), "nothing stopped");
}

/// While `runtime update` holds the sandbox's update claim, before its
/// updater is launched, a new preview is refused, as is the check of one
/// read before. Neither changes compared logical state nor triggers a fake
/// service start/stop; service listings do occur. Another sandbox is not held
/// back. The update then launches its updater normally.
#[test]
fn a_preview_and_its_check_are_refused_while_an_update_claim_is_held_before_launch() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    another_hermes(&engine, "other");
    let spawned = no_updater_yet(&mut engine);
    let earlier = Rc::new(engine.preview_runtime_update(&name).unwrap());
    let said = Rc::new(RefCell::new(Vec::new()));
    let (pending, kept, manager) = (Rc::clone(&earlier), Rc::clone(&said), Rc::downgrade(&fake));
    at_each_step(&mut engine, move |engine, at| {
        // `Command(0)`: the update holds its claim, and its first updater
        // command has not been launched yet.
        if at != UpdateAt::Command(0) {
            return;
        }
        let (name, other): (SandboxName, SandboxName) =
            ("home".parse().unwrap(), "other".parse().unwrap());
        let fake = manager.upgrade().unwrap();
        // Bytes this test puts in the update log (no updater has written to
        // it yet), so it can show the refused preview and check leave them.
        std::fs::write(engine.update_log(&name), "bytes seeded by the test\n").unwrap();
        let (stopped, started) = (fake.stopped.borrow().clone(), fake.started.borrow().len());
        let before = untouched(engine, &name);
        let mut said = kept.borrow_mut();
        said.push(
            engine
                .preview_runtime_update(&name)
                .unwrap_err()
                .to_string(),
        );
        said.push(
            engine
                .check_runtime_update_preview(&pending)
                .unwrap_err()
                .to_string(),
        );
        let beside = engine.preview_runtime_update(&other).unwrap();
        engine.check_runtime_update_preview(&beside).unwrap();
        assert_eq!(
            std::fs::read_to_string(engine.update_log(&name)).unwrap(),
            "bytes seeded by the test\n"
        );
        assert_eq!(*fake.stopped.borrow(), stopped);
        assert_eq!(fake.started.borrow().len(), started);
        assert_eq!(untouched(engine, &name), before);
    });

    let end = done(
        engine
            .update_runtime(&alice(), &name, Confirm::Yes)
            .unwrap(),
    );
    assert!(end.succeeded && !end.cancelled, "{end:?}");
    assert_eq!(spawned.get(), 1, "one updater ran");
    let said = said.borrow();
    assert_eq!(said.len(), 2);
    for said in said.iter() {
        assert!(
            said.contains("a runtime update of sandbox home is already running, so this one did not start. No logical sandbox or update state was changed (local housekeeping may have occurred)"),
            "{said}"
        );
    }
    drop(earlier);
}

/// Refusals that came before anything was stopped say so by their kind: a
/// policy change that waits when the confirmation is read.
#[test]
fn a_previewed_update_that_changed_nothing_says_so() {
    let (_dir, mut engine, fake, name) = running_hermes("0.23.1");
    let spawned = no_updater_yet(&mut engine);
    let digest = engine.preview_runtime_update(&name).unwrap().digest();
    // An open session under rules the edit changes keeps the edit waiting.
    let mut job = spawn_unmarked(std::process::Command::new("/bin/sleep").arg("30")).unwrap();
    let session = record_session(&engine, &name, &job);
    let mut open = engine.state.sessions(&name, true).unwrap().remove(0);
    open.compiled = Some("/compiled/at-launch.sb".into());
    crate::engine::tests::sandbox::put(&engine, &open);
    let current = engine.layout.read_policy(name.as_str()).unwrap();
    let edited = format!("{current}\n[resources]\nopen_files = 512\n");
    let applied = done(
        engine
            .policy_edit(&alice(), &name, &current, &edited, Confirm::Ask)
            .unwrap(),
    );
    assert!(matches!(
        applied.outcome,
        crate::engine::ChangeOutcome::Pending(_)
    ));
    let refused = engine
        .update_runtime_previewed(&alice(), &name, &digest, None)
        .unwrap_err();
    assert!(
        matches!(&refused, Error::UpdateNotStarted { error } if matches!(**error, Error::PolicyPending { .. })),
        "{refused:?}"
    );
    assert_eq!(spawned.get(), 0);
    assert!(fake.stopped.borrow().is_empty());
    end_session(&engine, session);
    drop(engine);
    job.kill().unwrap();
    job.wait().unwrap();
}

/// Services are said to run only when the same processes are there after
/// they settled.
#[test]
fn services_that_do_not_stay_up_are_not_said_to_run() {
    let (_dir, engine, fake, name) = running_hermes("0.23.1");
    let soon = std::time::Duration::from_millis(1);
    let stays_up = |first: u32, then: u32| {
        let each = engine.installed_labels(&name).unwrap().len();
        assert!(each > 0);
        let mut pids = vec![first; each];
        pids.extend(vec![then; each]);
        *fake.pids.borrow_mut() = pids.into();
        let limit = std::time::Duration::ZERO;
        engine.services_keep_running(&name, soon, limit).unwrap()
    };
    assert!(stays_up(7, 7));
    assert!(!stays_up(7, 8), "started again in between");
    fake.pids.borrow_mut().clear();
    assert!(
        !engine.services_keep_running(&name, soon, soon).unwrap(),
        "installed and not running"
    );
}
