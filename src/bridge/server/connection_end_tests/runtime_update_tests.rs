//! A runtime update from a paired device (ADR 0074), over its connection.
//! `enclos` is a stand-in that prints what a run would: the engine's own
//! tests show what a run does.

use super::*;
use enclos_protocol::device::{
    RuntimeUpdateProgress, RuntimeUpdateState, UpdateReason, UpdateServices, UpdateState,
};

/// What the stand-in prints for an update that went well.
const UPDATED: &str = r#"{"sandbox":"lab","succeeded":true,"updated":true,"version_before":"0.23.1","version_after":"0.23.2","services_state":"running","cancelled":false,"stopped_after":null,"audit_unrecorded":null}"#;

struct Updating {
    folder: tempfile::TempDir,
    layout: crate::layout::Layout,
    bridge: Bridge,
    phone: Phone,
    device: PhoneLink,
}

impl Updating {
    /// The host's person's device, connected to a bridge whose `enclos`
    /// keeps its arguments, waits for `release`, then prints `document`.
    fn printing(document: &str) -> Updating {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let layout = provisioning_state(folder.path());
        std::fs::write(layout.data().join("document"), document).unwrap();
        let executable = folder.path().join("fake-enclos");
        std::fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$ENCLOS_HOME/arguments\"\nwhile [ ! -f \"$ENCLOS_HOME/release\" ]; do sleep 0.01; done\ncat \"$ENCLOS_HOME/document\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let host = Host::new(layout.clone(), executable);
        let bridge = bridge_serving(folder.path(), SILENCE, host);
        let phone = paired(&bridge, "n-pixel");
        let store = Store::open(&bridge.store).unwrap();
        store.set_host(PERSON).unwrap();
        let (device, first) = connect(&bridge, &phone);
        assert!(
            matches!(first, Some(ToDevice::Authenticated { capabilities, .. }) if capabilities.contains(&"runtime.update".into()))
        );
        Updating {
            folder,
            layout,
            bridge,
            phone,
            device,
        }
    }

    /// A preview this device was sent `ago`.
    fn previewed(&self, token: &str, ago: Duration) {
        self.previewed_by(&self.phone.id, token, ago);
    }

    fn previewed_by(&self, device: &str, token: &str, ago: Duration) {
        let mut updates = self.bridge.hub.runtime_updates.lock().unwrap();
        updates.hold_read([token, device, PERSON, "lab", "d1ge57"], ago);
    }

    fn release(&self) {
        std::fs::write(self.layout.data().join("release"), "").unwrap();
    }

    fn confirm(&mut self, id: &str, preview: &str) {
        self.device.send(
            id,
            FromDevice::RuntimeUpdate {
                sandbox: "lab".into(),
                preview: preview.into(),
            },
        );
    }

    fn ask_status(&mut self, id: &str, operation: &str) -> RuntimeUpdateState {
        self.ask_status_in(id, operation, "lab")
    }

    fn ask_status_in(&mut self, id: &str, operation: &str, sandbox: &str) -> RuntimeUpdateState {
        self.device.send(
            id,
            FromDevice::RuntimeUpdateStatus {
                sandbox: sandbox.into(),
                operation: MessageId::new(operation).unwrap(),
            },
        );
        self.state()
    }

    /// The next state told, the lists sent after an update passed over.
    fn state(&mut self) -> RuntimeUpdateState {
        loop {
            match self.device.receive() {
                Some(ToDevice::RuntimeUpdateState(state)) => return state,
                Some(ToDevice::SandboxesList { .. }) => {}
                other => panic!("not an update's state: {other:?}"),
            }
        }
    }

    fn error(&mut self) -> ErrorBody {
        loop {
            match self.device.receive() {
                Some(ToDevice::Error(error)) => return error,
                Some(ToDevice::SandboxesList { .. }) => {}
                other => panic!("not an error: {other:?}"),
            }
        }
    }

    /// The arguments of every `enclos` run so far, a line each.
    fn arguments(&self) -> String {
        std::fs::read_to_string(self.layout.data().join("arguments")).unwrap_or_default()
    }

    /// `document` printed for one update: how it is told to have ended.
    fn ended(document: &str) -> RuntimeUpdateProgress {
        let mut test = Updating::printing(document);
        test.previewed("p-1", Duration::ZERO);
        test.release();
        test.confirm("update-1", "p-1");
        assert_eq!(test.state().progress.state, UpdateState::Running);
        let ended = test.state().progress;
        assert_eq!(test.ask_status("ask-1", "update-1").progress, ended);
        ended
    }
}

#[test]
fn a_confirmed_update_runs_once_for_its_device_and_is_told_again_when_asked() {
    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    test.confirm("update-1", "p-1");
    let running = test.state();
    assert_eq!(
        (running.of.as_str(), running.operation.as_str()),
        ("update-1", "update-1")
    );
    assert_eq!(running.sandbox, "lab");
    assert_eq!(running.progress.state, UpdateState::Running);

    // The same message again: where it stands, and no second update.
    test.confirm("update-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    // Its id for something else.
    test.confirm("update-1", "p-2");
    assert_eq!(test.error().code, ErrorCode::Conflict);
    // Another update of the sandbox meanwhile, whose preview is kept.
    test.previewed("p-3", Duration::ZERO);
    test.confirm("update-2", "p-3");
    assert_eq!(test.error().code, ErrorCode::Busy);
    let asked = test.ask_status("ask-1", "update-1");
    assert_eq!(
        (asked.of.as_str(), asked.operation.as_str()),
        ("ask-1", "update-1")
    );
    assert_eq!(asked.progress.state, UpdateState::Running);

    test.release();
    let ended = test.state();
    assert_eq!(ended.operation.as_str(), "update-1");
    assert_eq!(
        ended.progress,
        RuntimeUpdateProgress {
            version_before: Some("0.23.1".into()),
            version_after: Some("0.23.2".into()),
            services: Some(UpdateServices::Running),
            audit_recorded: Some(true),
            ..RuntimeUpdateProgress::only(UpdateState::Finished, None)
        }
    );
    test.confirm("update-1", "p-1");
    assert_eq!(test.state().progress, ended.progress);
    let by = format!(
        "--requested-by={PERSON} (device {}, request update-1)",
        test.phone.id
    );
    assert_eq!(
        test.arguments(),
        format!("--json\nruntime\nupdate\nlab\n--previewed=d1ge57\n{by}\n--time-limit=3600\n"),
        "one run, held to the preview, for who asked"
    );
    let store = Store::open(&test.bridge.store).unwrap();
    assert!(
        store
            .log_lines(20)
            .unwrap()
            .iter()
            .any(|l| l.event == "runtime.update finished")
    );
    // A preview is good for one update.
    test.confirm("update-3", "p-1");
    assert_eq!(
        test.state().progress,
        RuntimeUpdateProgress::only(UpdateState::Refused, Some(UpdateReason::PreviewExpired))
    );
}

#[test]
fn a_preview_gone_or_of_another_device_starts_nothing() {
    let mut test = Updating::printing(UPDATED);
    test.release();
    test.previewed("old", Duration::from_secs(601));
    test.previewed_by("another-device", "theirs", Duration::ZERO);
    for (id, token) in [("u-1", "old"), ("u-2", "theirs"), ("u-3", "never-sent")] {
        test.confirm(id, token);
        assert_eq!(
            test.state().progress,
            RuntimeUpdateProgress::only(UpdateState::Refused, Some(UpdateReason::PreviewExpired)),
            "{token}"
        );
    }
    assert_eq!(test.arguments(), "");
    // Asked later, the refusal is still known.
    assert_eq!(
        test.ask_status("s-1", "u-1").progress.reason,
        Some(UpdateReason::PreviewExpired)
    );
    // Nothing is left taken: the sandbox takes an update.
    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-4", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert_eq!(test.state().progress.state, UpdateState::Finished);
}

#[test]
fn only_the_hosts_person_previews_confirms_or_asks() {
    let mut test = Updating::printing(UPDATED);
    test.release();
    test.previewed("p-1", Duration::ZERO);
    let store = Store::open(&test.bridge.store).unwrap();
    store.set_host("another@example.com").unwrap();
    test.confirm("u-1", "p-1");
    assert_eq!(test.error().code, ErrorCode::NotAllowed);
    test.device.send(
        "v-1",
        FromDevice::RuntimeUpdatePreview {
            sandbox: "lab".into(),
        },
    );
    assert_eq!(test.error().code, ErrorCode::NotAllowed);
    test.device.send(
        "s-1",
        FromDevice::RuntimeUpdateStatus {
            sandbox: "lab".into(),
            operation: MessageId::new("u-1").unwrap(),
        },
    );
    assert_eq!(test.error().code, ErrorCode::NotAllowed);
    assert_eq!(test.arguments(), "");
}

/// Once it is accepted an update goes on, but the device of a person who is
/// no longer the host's is not told how it ended.
#[test]
fn an_end_is_not_told_to_a_device_that_may_no_longer_ask() {
    const OTHER: &str = "another@example.com";

    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert!(
        test.bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "former host route must be registered before host reassignment"
    );
    assert!(
        test.bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "former host device keys must be registered before host reassignment"
    );
    let store = Store::open(&test.bridge.store).unwrap();
    store.set_host(OTHER).unwrap();

    // Connect a positive authorized observer for the newly assigned host so
    // awaiting its post-update `SandboxesList` guarantees both `answer_updater`
    // and `deliver_host_fitting` have completed before we probe the former
    // host's device.
    *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
    let observer_phone = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut observer_device, observer_first) = connect_as(&test.bridge, &observer_phone, OTHER);
    assert!(matches!(
        observer_first,
        Some(ToDevice::Authenticated { .. })
    ));
    await_route_registered(&mut observer_device, "observer-ready");
    assert!(
        test.bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&observer_phone.id),
        "observer route must be registered before releasing the update worker"
    );
    assert!(
        test.bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .contains_key(&observer_phone.id),
        "observer device keys must be registered before releasing the update worker"
    );

    test.release();
    assert!(matches!(
        observer_device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));
    drop(test.bridge.hub.devices.lock().unwrap());
    assert!(
        store
            .log_lines(20)
            .unwrap()
            .iter()
            .any(|l| l.event == "runtime.update finished")
    );
    assert!(test.bridge.hub.provisioning_busy.lock().unwrap().is_empty());
    assert_denied_through_drain(&mut test.device, "u-2", "u-2-drain");

    // Positive control: when host authority is unchanged, the initiating
    // device is told how the update ended.
    let mut control = Updating::printing(UPDATED);
    control.previewed("p-2", Duration::ZERO);
    control.confirm("u-3", "p-2");
    assert_eq!(control.state().progress.state, UpdateState::Running);
    control.release();
    assert_eq!(control.state().progress.state, UpdateState::Finished);
}

#[test]
fn an_expired_update_is_still_reported_running_while_its_process_runs() {
    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-1", "p-1");
    let running = test.state();
    assert_eq!(running.progress.state, UpdateState::Running);

    let store = Store::open(&test.bridge.store).unwrap();
    let old = super::super::super::store::now() - 31 * 24 * 60 * 60;
    store
        .db
        .execute(
            "UPDATE runtime_updates SET at = ?1 WHERE person = ?2 AND device = ?3 AND operation = 'u-1'",
            rusqlite::params![old, PERSON, test.phone.id],
        )
        .unwrap();
    assert_eq!(
        test.ask_status_in("wrong-sandbox", "u-1", "other")
            .progress
            .state,
        UpdateState::Unknown
    );
    assert_eq!(
        test.ask_status("still-running", "u-1").progress.state,
        UpdateState::Running
    );
    test.confirm("u-1", "p-1");
    assert_eq!(test.state(), running);
    test.release();
    assert_eq!(test.state().progress.state, UpdateState::Finished);
}

#[test]
fn an_expired_update_is_unknown_before_and_after_another_admission() {
    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    test.release();
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    let finished = test.state().progress;
    assert_eq!(finished.state, UpdateState::Finished);
    assert_eq!(test.ask_status("fresh", "u-1").progress, finished);

    let store = Store::open(&test.bridge.store).unwrap();
    let old = super::super::super::store::now() - 31 * 24 * 60 * 60;
    store
        .db
        .execute(
            "UPDATE runtime_updates SET at = ?1 WHERE person = ?2 AND device = ?3 AND operation = 'u-1'",
            rusqlite::params![old, PERSON, test.phone.id],
        )
        .unwrap();
    let unknown = RuntimeUpdateProgress::only(UpdateState::Unknown, None);
    assert_eq!(test.ask_status("aged", "u-1").progress, unknown);
    assert_eq!(test.ask_status("missing", "never").progress, unknown);

    test.confirm("u-2", "no-preview");
    assert_eq!(
        test.state().progress.reason,
        Some(UpdateReason::PreviewExpired)
    );
    assert_eq!(test.ask_status("after-insert", "u-1").progress, unknown);

    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress, unknown);
    test.previewed("p-2", Duration::ZERO);
    test.confirm("u-1", "p-2");
    assert_eq!(test.error().code, ErrorCode::Conflict);
}

#[test]
fn an_unreadable_update_result_is_unknown() {
    let mut test = Updating::printing(UPDATED);
    test.confirm("u-1", "no-preview");
    assert_eq!(
        test.state().progress.reason,
        Some(UpdateReason::PreviewExpired)
    );
    let store = Store::open(&test.bridge.store).unwrap();
    store
        .db
        .execute(
            "UPDATE runtime_updates SET result = 'invalid' WHERE person = ?1 AND device = ?2 AND operation = 'u-1'",
            rusqlite::params![PERSON, test.phone.id],
        )
        .unwrap();
    assert_eq!(
        test.ask_status("unreadable", "u-1").progress.state,
        UpdateState::Unknown
    );
}

/// A bridge that ended while an update ran left a receipt with no result:
/// the next one says it is unknown, never that it runs or did not start,
/// and the message sent again starts nothing.
#[test]
fn an_update_of_a_bridge_that_ended_is_unknown_and_not_started_again() {
    let mut test = Updating::printing(UPDATED);
    let store = Store::open(&test.bridge.store).unwrap();
    store
        .db
        .execute(
            "INSERT INTO runtime_updates (person, device, operation, sandbox, preview, at) VALUES (?1, ?2, 'u-1', 'lab', 'p-1', ?3)",
            rusqlite::params![PERSON, test.phone.id, super::super::super::store::now()],
        )
        .unwrap();
    let unknown = RuntimeUpdateProgress::only(UpdateState::Unknown, None);
    assert_eq!(test.ask_status("s-1", "u-1").progress, unknown);
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress, unknown);
    // One this host never had says the same.
    assert_eq!(test.ask_status("s-2", "never").progress, unknown);
    assert_eq!(test.arguments(), "");
}

#[test]
fn each_end_is_told_as_the_host_observed_it() {
    let with = |from: &str, to: &str| {
        assert!(UPDATED.contains(from), "{from}");
        Updating::ended(&UPDATED.replace(from, to))
    };
    // The updater succeeded; what else the host saw is said beside it.
    let finished = with(r#""version_after":"0.23.2""#, r#""version_after":null"#);
    assert_eq!(finished.state, UpdateState::Finished);
    assert_eq!(finished.version_after, None);
    let paused = with(
        r#""services_state":"running""#,
        r#""services_state":"paused""#,
    );
    assert_eq!(paused.services, Some(UpdateServices::Paused));
    let lost = with(
        r#""services_state":"running""#,
        r#""services_state":"unknown","error":{"message":"not put back"}"#,
    );
    assert_eq!(
        (lost.state, lost.services),
        (UpdateState::Finished, Some(UpdateServices::Unknown))
    );
    let unrecorded = with(
        r#""audit_unrecorded":null"#,
        r#""audit_unrecorded":"disk full""#,
    );
    assert_eq!(unrecorded.audit_recorded, Some(false));

    let failed = with(r#""succeeded":true"#, r#""succeeded":false"#);
    assert_eq!(
        (failed.state, failed.reason, failed.services),
        (
            UpdateState::Failed,
            Some(UpdateReason::UpdaterFailed),
            Some(UpdateServices::Running)
        )
    );
    let late = Updating::ended(
        &UPDATED
            .replace(r#""succeeded":true"#, r#""succeeded":false"#)
            .replace(r#""stopped_after":null"#, r#""stopped_after":3600"#),
    );
    assert_eq!(
        (late.state, late.reason),
        (UpdateState::Failed, Some(UpdateReason::TimedOut))
    );
    let cancelled = Updating::ended(
        &UPDATED
            .replace(r#""succeeded":true"#, r#""succeeded":false"#)
            .replace(r#""cancelled":false"#, r#""cancelled":true"#),
    );
    assert_eq!(cancelled.state, UpdateState::Cancelled);
    // A stop after the updater succeeded: the runtime was updated.
    let stopped_late = with(
        r#""services_state":"running","cancelled":false"#,
        r#""services_state":"none","cancelled":true"#,
    );
    assert_eq!(
        (stopped_late.state, stopped_late.services),
        (UpdateState::Finished, Some(UpdateServices::None))
    );
    let another = with(r#""sandbox":"lab""#, r#""sandbox":"other""#);
    assert_eq!(another.state, UpdateState::Unknown);

    let changed = Updating::ended(
        r#"{"sandbox":"lab","updated":false,"ended":"preview_changed","error":{"message":"changed"}}"#,
    );
    assert_eq!(
        (changed.state, changed.reason),
        (UpdateState::Refused, Some(UpdateReason::PreviewChanged))
    );
    let refused = Updating::ended(
        r#"{"sandbox":"lab","updated":false,"ended":"not_started","error":{"message":"a policy change waits"}}"#,
    );
    assert_eq!(
        (refused.state, refused.reason),
        (UpdateState::Refused, Some(UpdateReason::NotStarted))
    );
    let stopped = Updating::ended(
        r#"{"sandbox":"lab","updated":false,"ended":"cancelled","error":{"message":"a stop"}}"#,
    );
    assert_eq!(stopped.state, UpdateState::Cancelled);
    let faulted = Updating::ended(r#"{"error":{"message":"services not stopped"}}"#);
    assert_eq!(
        (faulted.state, faulted.reason),
        (UpdateState::Failed, Some(UpdateReason::NotCompleted))
    );
    assert_eq!(
        Updating::ended("no document").state,
        UpdateState::Unknown,
        "it may have run"
    );
}

/// An error while the update's mark is still there: something of it may run.
#[test]
fn an_error_with_the_updates_mark_left_is_unknown() {
    let mut test = Updating::printing(r#"{"error":{"message":"not seen to end"}}"#);
    std::fs::create_dir_all(test.layout.run_dir()).unwrap();
    std::fs::write(test.layout.run_dir().join("lab.update.running"), "").unwrap();
    test.previewed("p-1", Duration::ZERO);
    test.release();
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert_eq!(test.state().progress.state, UpdateState::Unknown);
}

/// A preview read by this host's own engine: what it says, and that the
/// update it is then confirmed with is held to it.
#[cfg(target_os = "macos")]
#[test]
fn a_preview_says_what_the_update_interrupts_and_holds_it() {
    use crate::state::StateStore;
    let mut test = Updating::printing(UPDATED);
    let ask = |device: &mut PhoneLink, id: &str| {
        device.send(
            id,
            FromDevice::RuntimeUpdatePreview {
                sandbox: "lab".into(),
            },
        )
    };
    ask(&mut test.device, "v-0");
    let refused = test.error();
    assert_eq!(refused.code, ErrorCode::OperationFailed, "no runtime yet");
    assert_eq!(
        refused.message,
        "Sandbox lab cannot be updated now. On the host, `enclos app log` says why."
    );

    let store = crate::state::sqlite::SqliteStateStore::new(
        test.layout.state_db(),
        test.layout.state_lock(),
        crate::state::Wait::Command,
    );
    let lock = store.lock().unwrap();
    let mut record = store.get(&"lab".parse().unwrap()).unwrap().unwrap();
    record.runtime = Some(crate::model::runtime::RuntimeKind::Hermes);
    store.put(&lock, &record).unwrap();
    drop(lock);
    let checkout = test.layout.sandbox_home("lab").join(".hermes/hermes-agent");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("install-stamp.json"),
        r#"{"baseVersion": "0.23.1"}"#,
    )
    .unwrap();
    ask(&mut test.device, "v-1");
    let Some(ToDevice::RuntimeUpdatePreviewed(previewed)) = test.device.receive() else {
        panic!("no preview");
    };
    assert_eq!(previewed.of.as_str(), "v-1");
    assert_eq!(
        (previewed.sandbox.as_str(), previewed.runtime.as_str()),
        ("lab", "hermes")
    );
    assert_eq!(previewed.runtime_version.as_deref(), Some("0.23.1"));
    assert_eq!(previewed.activity, Some(0));
    assert_eq!(test.arguments(), "", "a preview runs nothing");
    test.release();
    test.confirm("u-1", &previewed.preview);
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert_eq!(test.state().progress.state, UpdateState::Finished);
    assert!(
        !test.arguments().contains(&previewed.preview),
        "the token stays with the bridge"
    );
    drop(test.folder);
}

/// A receipt that cannot be written: nothing starts, the sandbox is let go
/// and the preview stays good.
#[test]
fn an_update_whose_receipt_is_not_written_does_not_start() {
    let mut test = Updating::printing(UPDATED);
    test.release();
    test.previewed("p-1", Duration::ZERO);
    let store = Store::open(&test.bridge.store).unwrap();
    store
        .db
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON runtime_updates BEGIN SELECT RAISE(ABORT, 'full'); END",
        )
        .unwrap();
    test.confirm("u-1", "p-1");
    assert_eq!(test.error().code, ErrorCode::Internal);
    assert_eq!(test.arguments(), "");
    store.db.execute_batch("DROP TRIGGER refuse").unwrap();
    test.confirm("u-2", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert_eq!(test.state().progress.state, UpdateState::Finished);
}

/// An `enclos` that cannot be run started nothing, and says so.
#[test]
fn an_update_whose_process_does_not_start_is_refused() {
    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    std::fs::remove_file(test.folder.path().join("fake-enclos")).unwrap();
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert_eq!(
        test.state().progress,
        RuntimeUpdateProgress::only(UpdateState::Refused, Some(UpdateReason::NotStarted))
    );
}

/// Sends `FromDevice::Runtimes` and awaits its reply (`RuntimesList` for the
/// current host, or `NotAllowed` for a non-host) to prove an authenticated
/// connection has entered `run_session` and registered its route in
/// `Hub.devices` and `Hub.device_keys`, then asserts both maps contain
/// `device_id`.
fn await_route_ready(bridge: &Bridge, device: &mut PhoneLink, device_id: &str, id: &str) {
    device.send(id, FromDevice::Runtimes);
    assert!(
        matches!(
            device.receive(),
            Some(ToDevice::RuntimesList { .. })
                | Some(ToDevice::Error(ErrorBody {
                    code: ErrorCode::NotAllowed,
                    of: Some(_),
                    ..
                }))
        ),
        "expected Runtimes readiness reply for {id}"
    );
    assert!(
        bridge.hub.devices.lock().unwrap().contains_key(device_id),
        "route for {device_id} must be registered in Hub.devices"
    );
    assert!(
        bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .contains_key(device_id),
        "device keys for {device_id} must be registered in Hub.device_keys"
    );
}

/// Sends `FromDevice::Runtimes` and awaits the `ToDevice::RuntimesList`
/// response to prove an authenticated connection has entered `run_session` and
/// registered its route in `Hub.devices` and `Hub.device_keys`.
fn await_route_registered(device: &mut PhoneLink, id: &str) {
    device.send(id, FromDevice::Runtimes);
    assert!(
        matches!(device.receive(), Some(ToDevice::RuntimesList { .. })),
        "expected RuntimesList readiness reply for {id}"
    );
}

/// Sends two allowed `FromDevice::Runtimes` probes so `run_session` must loop
/// through a full outbox `drain` before the second reply can arrive. Any
/// unwanted frame drained from the outbox arrives before the second reply and
/// fails the assertion.
fn assert_allowed_through_drain(device: &mut PhoneLink, first_id: &str, second_id: &str) {
    for id in [first_id, second_id] {
        device.send(id, FromDevice::Runtimes);
        assert!(
            matches!(device.receive(), Some(ToDevice::RuntimesList { .. })),
            "expected RuntimesList for {id} without any unwanted outbox frame"
        );
    }
}

/// Sends two denied `FromDevice::Runtimes` probes so `run_session` must loop
/// through a full outbox `drain` after the caller's fan-out barrier before the
/// second reply can arrive. Any unwanted frame drained from the outbox arrives
/// before the second error and fails the assertion using the fixture's bounded
/// socket read timeout.
fn assert_denied_through_drain(device: &mut PhoneLink, first_id: &str, second_id: &str) {
    for id in [first_id, second_id] {
        device.send(id, FromDevice::Runtimes);
        assert!(
            matches!(
                device.receive(),
                Some(ToDevice::Error(ErrorBody {
                    code: ErrorCode::NotAllowed,
                    of: Some(of),
                    ..
                })) if of.as_str() == id
            ),
            "expected NotAllowed for {id} without any unwanted outbox frame"
        );
    }
}

/// A delayed post-update inventory refresh goes only to currently authorized
/// devices of the then-current host person: after host reassignment while an
/// update is in flight, the current host receives it, the former host and any
/// device whose keys no longer match do not, and unchanged authority still
/// receives both the update end and the refreshed inventory.
#[test]
fn a_post_update_inventory_refresh_follows_the_current_host_authority() {
    const OTHER: &str = "another@example.com";

    // Host reassignment while the update is held in flight.
    let mut test = Updating::printing(UPDATED);
    *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
    let other_phone = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut other_device, other_first) = connect_as(&test.bridge, &other_phone, OTHER);
    assert!(matches!(other_first, Some(ToDevice::Authenticated { .. })));
    let rekeyed_phone = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut rekeyed_device, rekeyed_first) = connect_as(&test.bridge, &rekeyed_phone, OTHER);
    assert!(matches!(
        rekeyed_first,
        Some(ToDevice::Authenticated { .. })
    ));

    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    assert!(
        test.bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "former host route must be registered before mutation"
    );
    assert!(
        test.bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "former host device keys must be registered before mutation"
    );
    await_route_ready(
        &test.bridge,
        &mut other_device,
        &other_phone.id,
        "other-pre",
    );
    await_route_ready(
        &test.bridge,
        &mut rekeyed_device,
        &rekeyed_phone.id,
        "rekeyed-pre",
    );

    let store = Store::open(&test.bridge.store).unwrap();
    store
        .db
        .execute(
            "UPDATE devices SET device_key = ?1 WHERE id = ?2",
            rusqlite::params![vec![9u8; 65], rekeyed_phone.id],
        )
        .unwrap();
    store.set_host(OTHER).unwrap();
    await_route_registered(&mut other_device, "other-ready");
    test.release();

    // Current host positive: the authorized device of the new host receives
    // the post-update inventory refresh.
    assert!(matches!(
        other_device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));
    // `deliver_host_fitting` holds `Hub.devices` across the entire fan-out
    // loop, so acquiring it after `other_device` received the frame guarantees
    // the fan-out has finished enqueueing to every recipient.
    drop(test.bridge.hub.devices.lock().unwrap());

    // Old recipient negative: neither the update end nor the inventory refresh
    // is delivered to the former host's device, observed through a subsequent
    // outbox drain after fan-out completion.
    assert_denied_through_drain(&mut test.device, "u-2", "u-2-drain");

    // Connected device whose authorization no longer matches: no inventory
    // refresh is delivered even though it belongs to the current host person,
    // observed through a subsequent outbox drain after fan-out completion.
    assert_denied_through_drain(&mut rekeyed_device, "u-3", "u-3-drain");

    // Unchanged-authority positive control: when authority is unchanged, the
    // initiating host device receives both the terminal state and the
    // refreshed inventory.
    let mut control = Updating::printing(UPDATED);
    control.previewed("p-1", Duration::ZERO);
    control.confirm("u-1", "p-1");
    assert_eq!(control.state().progress.state, UpdateState::Running);
    control.release();
    assert!(matches!(
        control.device.receive(),
        Some(ToDevice::RuntimeUpdateState(state)) if state.progress.state == UpdateState::Finished
    ));
    assert!(matches!(
        control.device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));
}

/// Host-scoped refresh delivery is authorized at actual delivery, not merely
/// when queued: a host reassignment committing after enqueue and before the
/// former host's session drains its outbox suppresses the queued inventory
/// frame instead of sending it, while a subsequent refresh goes only to the
/// newly current host's matching-key devices.
#[test]
fn a_host_refresh_linearizes_at_its_authority_snapshot_against_host_changes() {
    const OTHER: &str = "another@example.com";

    let mut test = Updating::printing(UPDATED);
    *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
    let other_phone = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut other_device, other_first) = connect_as(&test.bridge, &other_phone, OTHER);
    assert!(matches!(other_first, Some(ToDevice::Authenticated { .. })));
    let rekeyed_phone = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut rekeyed_device, rekeyed_first) = connect_as(&test.bridge, &rekeyed_phone, OTHER);
    assert!(matches!(
        rekeyed_first,
        Some(ToDevice::Authenticated { .. })
    ));

    // Confirm every route is registered in `Hub.devices` and `Hub.device_keys`
    // before pausing, enqueueing, or mutating authority.
    await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "host-ready");
    await_route_ready(
        &test.bridge,
        &mut other_device,
        &other_phone.id,
        "other-ready",
    );
    await_route_ready(
        &test.bridge,
        &mut rekeyed_device,
        &rekeyed_phone.id,
        "rekeyed-ready",
    );

    let sample_list = || {
        let listed = test
            .bridge
            .hub
            .provisioning
            .as_ref()
            .unwrap()
            .sandboxes()
            .unwrap();
        ToDevice::SandboxesList {
            sandboxes: listed.sandboxes,
        }
    };

    // Pause the original host's session right before it handles `Runtimes`
    // (and therefore before its next outbox `drain`), enqueue a refresh while
    // `PERSON` is still host, then commit `set_host(OTHER)` before unblocking.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
    let proceed_rx = std::sync::Mutex::new(proceed_rx);
    *test.bridge.hub.received.lock().unwrap() = Some(Box::new(move |body| {
        if matches!(body, FromDevice::Runtimes) {
            let _ = entered_tx.send(());
            let _ = proceed_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        }
    }));

    test.device.send("sync-1", FromDevice::Runtimes);
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Enqueue while `PERSON` is still host.
    test.bridge.hub.deliver_host_fitting(sample_list());

    // Commit host reassignment and rekey `rekeyed_phone` BEFORE `test.device`
    // drains its outbox and sends the queued bytes.
    let store = Store::open(&test.bridge.store).unwrap();
    store
        .db
        .execute(
            "UPDATE devices SET device_key = ?1 WHERE id = ?2",
            rusqlite::params![vec![9u8; 65], rekeyed_phone.id],
        )
        .unwrap();
    store.set_host(OTHER).unwrap();

    // Release the paused session and clear the hook.
    proceed_tx.send(()).unwrap();
    *test.bridge.hub.received.lock().unwrap() = None;

    // `sync-1` is evaluated after `set_host(OTHER)`, so it is denied, and the
    // queued `SandboxesList` is suppressed during the subsequent outbox `drain`
    // because authority already changed before delivery.
    assert!(matches!(
        test.device.receive(),
        Some(ToDevice::Error(ErrorBody {
            code: ErrorCode::NotAllowed,
            of: Some(of),
            ..
        })) if of.as_str() == "sync-1"
    ));
    assert_denied_through_drain(&mut test.device, "sync-1-drain-1", "sync-1-drain-2");

    // `other_device` was not host when refresh #1 was queued; two `Runtimes`
    // round-trips force a full outbox drain and confirm no `SandboxesList`
    // arrived.
    assert_allowed_through_drain(&mut other_device, "r-1", "r-1-drain");

    // Refresh #2 after `set_host(OTHER)` and the key update goes only to
    // `other_device`, not to `test.device` or `rekeyed_device` (each verified
    // through a subsequent outbox drain).
    test.bridge.hub.deliver_host_fitting(sample_list());
    assert!(matches!(
        other_device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));
    drop(test.bridge.hub.devices.lock().unwrap());
    assert_denied_through_drain(&mut test.device, "u-4", "u-4-drain");
    assert_denied_through_drain(&mut rekeyed_device, "u-5", "u-5-drain");
}

/// `deliver_host_fitting` stabilizes the connected-route registry (`devices`
/// before `device_keys`) BEFORE taking the single SQLite `Store::host_devices`
/// snapshot and retains both locks through fan-out, so no route can be
/// registered or replaced between the snapshot and enqueue.
#[test]
fn a_host_refresh_stabilizes_routes_before_its_authority_snapshot() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    let mut test = Updating::printing(UPDATED);
    await_route_registered(&mut test.device, "recipient-ready");
    assert!(
        test.bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "original recipient route must be registered before deliver_host_fitting"
    );
    assert!(
        test.bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .contains_key(&test.phone.id),
        "original recipient device keys must be registered before deliver_host_fitting"
    );
    let late_phone = paired(&test.bridge, "n-pixel");
    let late_stored = Store::open(&test.bridge.store)
        .unwrap()
        .device(&late_phone.id)
        .unwrap()
        .unwrap();

    let sample_list = || {
        let listed = test
            .bridge
            .hub
            .provisioning
            .as_ref()
            .unwrap()
            .sandboxes()
            .unwrap();
        ToDevice::SandboxesList {
            sandboxes: listed.sandboxes,
        }
    };

    let (late_tx, late_rx) = mpsc::channel();
    let _late_tx_keep = late_tx.clone();
    let devices_locked_at_snapshot = Arc::new(AtomicBool::new(false));
    let device_keys_locked_at_snapshot = Arc::new(AtomicBool::new(false));
    let hub = Arc::clone(&test.bridge.hub);
    let devices_flag = Arc::clone(&devices_locked_at_snapshot);
    let keys_flag = Arc::clone(&device_keys_locked_at_snapshot);
    let late_id = late_stored.id.clone();
    let late_noise = late_stored.noise_key.clone();
    let late_device_key = late_stored.device_key.clone();

    *test.bridge.hub.after_host_snapshot.lock().unwrap() = Some(Box::new(move || {
        let keys_busy = matches!(
            hub.device_keys.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        keys_flag.store(keys_busy, Ordering::SeqCst);
        match hub.devices.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => {
                devices_flag.store(true, Ordering::SeqCst);
            }
            Ok(mut devices) => {
                // If `devices` was not already locked before the SQLite
                // snapshot, a route registered right after the snapshot can
                // sneak into this fan-out.
                let generation = hub.generations.fetch_add(1, Ordering::Relaxed);
                devices.insert(
                    late_id.clone(),
                    (PERSON.to_owned(), late_tx.clone().into(), generation),
                );
                hub.device_keys.lock().unwrap().insert(
                    late_id.clone(),
                    (late_noise.clone(), late_device_key.clone(), generation),
                );
            }
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("devices mutex poisoned"),
        }
    }));

    test.bridge.hub.deliver_host_fitting(sample_list());
    *test.bridge.hub.after_host_snapshot.lock().unwrap() = None;

    assert!(
        devices_locked_at_snapshot.load(Ordering::SeqCst),
        "Hub.devices must already be locked before Store::host_devices runs"
    );
    assert!(
        device_keys_locked_at_snapshot.load(Ordering::SeqCst),
        "Hub.device_keys must already be locked before Store::host_devices runs"
    );
    assert!(
        matches!(late_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "a route registered after the snapshot must not receive the earlier refresh"
    );

    // Positive control: the device connected before the snapshot receives it.
    assert!(matches!(
        test.device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));

    // A device connecting after the fan-out does not retroactively receive the
    // earlier refresh, and does receive a subsequent refresh.
    let (mut late_device, late_first) = connect(&test.bridge, &late_phone);
    assert!(matches!(late_first, Some(ToDevice::Authenticated { .. })));
    for id in ["late-1", "late-1-drain"] {
        late_device.send(id, FromDevice::Runtimes);
        assert!(matches!(
            late_device.receive(),
            Some(ToDevice::RuntimesList { .. })
        ));
    }
    test.bridge.hub.deliver_host_fitting(sample_list());
    assert!(matches!(
        late_device.receive(),
        Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
    ));
}

/// Deterministic before/after scheduling for host reassignment at delivery:
/// committing `set_host(OTHER)` immediately before delivery-time authorization
/// suppresses the queued frame (with no global lock held around transport),
/// whereas committing `set_host(OTHER)` after the frame has already been sent
/// does not retract the already-sent frame and suppresses subsequent refreshes.
#[test]
fn a_host_refresh_rechecks_authority_at_delivery_before_and_after_host_change() {
    use std::sync::{Mutex, mpsc};

    const OTHER: &str = "another@example.com";

    let sample_list = |test: &Updating| {
        let listed = test
            .bridge
            .hub
            .provisioning
            .as_ref()
            .unwrap()
            .sandboxes()
            .unwrap();
        ToDevice::SandboxesList {
            sandboxes: listed.sandboxes,
        }
    };

    // Case 1: Host reassignment commits immediately BEFORE delivery-time check.
    {
        let mut test = Updating::printing(UPDATED);
        *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
        let other_phone = paired_as(&test.bridge, "n-pixel", OTHER);
        let (mut other_device, other_first) = connect_as(&test.bridge, &other_phone, OTHER);
        assert!(matches!(other_first, Some(ToDevice::Authenticated { .. })));

        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "pre-host");
        await_route_ready(
            &test.bridge,
            &mut other_device,
            &other_phone.id,
            "pre-other",
        );

        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        let hub = Arc::clone(&test.bridge.hub);
        *test.bridge.hub.before_host_delivery.lock().unwrap() = Some(Arc::new(move |id, _gen| {
            if id == target_id {
                assert!(
                    hub.devices.try_lock().is_ok(),
                    "Hub.devices must not be held before host_delivery_authorized"
                );
                assert!(
                    hub.device_keys.try_lock().is_ok(),
                    "Hub.device_keys must not be held before host_delivery_authorized"
                );
                let _ = entered_tx.send(());
                let _ = proceed_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        Store::open(&test.bridge.store)
            .unwrap()
            .set_host(OTHER)
            .unwrap();
        *test.bridge.hub.before_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        assert_denied_through_drain(&mut test.device, "before-1", "before-2");
        assert_allowed_through_drain(&mut other_device, "other-1", "other-2");

        // Subsequent refresh goes to the new host only.
        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        assert!(matches!(
            other_device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        assert_denied_through_drain(&mut test.device, "before-3", "before-4");
    }

    // Case 2: Host reassignment commits AFTER the frame was already sent.
    {
        let mut test = Updating::printing(UPDATED);
        *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
        let other_phone = paired_as(&test.bridge, "n-pixel", OTHER);
        let (mut other_device, other_first) = connect_as(&test.bridge, &other_phone, OTHER);
        assert!(matches!(other_first, Some(ToDevice::Authenticated { .. })));

        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "post-host");
        await_route_ready(
            &test.bridge,
            &mut other_device,
            &other_phone.id,
            "post-other",
        );

        let (sent_tx, sent_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        let hub = Arc::clone(&test.bridge.hub);
        *test.bridge.hub.after_host_delivery.lock().unwrap() = Some(Arc::new(move |id, _gen| {
            if id == target_id {
                assert!(
                    hub.devices.try_lock().is_ok(),
                    "Hub.devices must not be held across transport send"
                );
                assert!(
                    hub.device_keys.try_lock().is_ok(),
                    "Hub.device_keys must not be held across transport send"
                );
                let _ = sent_tx.send(());
                let _ = proceed_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        Store::open(&test.bridge.store)
            .unwrap()
            .set_host(OTHER)
            .unwrap();
        *test.bridge.hub.after_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        // The already-sent frame arrives; a subsequent refresh does not.
        assert!(matches!(
            test.device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        assert!(matches!(
            other_device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        assert_denied_through_drain(&mut test.device, "after-1", "after-2");
    }
}

/// Deterministic before/after scheduling for both device keys (`device_key`
/// and `noise_key`) at delivery: mutating either key before delivery-time
/// authorization suppresses the queued inventory frame, while mutating after
/// send preserves the already-sent frame and suppresses subsequent refreshes.
#[test]
fn a_host_refresh_rechecks_both_device_keys_at_delivery_before_and_after_mutation() {
    use std::sync::{Mutex, mpsc};

    let sample_list = |test: &Updating| {
        let listed = test
            .bridge
            .hub
            .provisioning
            .as_ref()
            .unwrap()
            .sandboxes()
            .unwrap();
        ToDevice::SandboxesList {
            sandboxes: listed.sandboxes,
        }
    };

    // Case 1: `device_key` mutated immediately BEFORE delivery-time check.
    {
        let mut test = Updating::printing(UPDATED);
        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "dk-ready");

        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        *test.bridge.hub.before_host_delivery.lock().unwrap() = Some(Arc::new(move |id, _gen| {
            if id == target_id {
                let _ = entered_tx.send(());
                let _ = proceed_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        Store::open(&test.bridge.store)
            .unwrap()
            .db
            .execute(
                "UPDATE devices SET device_key = ?1 WHERE id = ?2",
                rusqlite::params![vec![9u8; 65], test.phone.id],
            )
            .unwrap();
        *test.bridge.hub.before_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        assert_denied_through_drain(&mut test.device, "dk-1", "dk-2");
    }

    // Case 2: `noise_key` mutated immediately BEFORE delivery-time check
    // (after `still_paired` has already passed for the current loop iteration).
    {
        let mut test = Updating::printing(UPDATED);
        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "nk-ready");

        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        *test.bridge.hub.before_host_delivery.lock().unwrap() = Some(Arc::new(move |id, _gen| {
            if id == target_id {
                let _ = entered_tx.send(());
                let _ = proceed_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        Store::open(&test.bridge.store)
            .unwrap()
            .db
            .execute(
                "UPDATE devices SET noise_key = ?1 WHERE id = ?2",
                rusqlite::params![vec![8u8; 32], test.phone.id],
            )
            .unwrap();
        *test.bridge.hub.before_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        // The queued `SandboxesList` must be suppressed before `still_paired`
        // closes the connection on the next loop iteration.
        assert_eq!(
            test.device.receive(),
            None,
            "mutated noise_key before delivery must suppress SandboxesList and close connection"
        );
    }

    // Case 3: `device_key` mutated AFTER delivery-time send completed.
    {
        let mut test = Updating::printing(UPDATED);
        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "ak-ready");

        let (sent_tx, sent_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        *test.bridge.hub.after_host_delivery.lock().unwrap() = Some(Arc::new(move |id, _gen| {
            if id == target_id {
                let _ = sent_tx.send(());
                let _ = proceed_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        Store::open(&test.bridge.store)
            .unwrap()
            .db
            .execute(
                "UPDATE devices SET device_key = ?1 WHERE id = ?2",
                rusqlite::params![vec![7u8; 65], test.phone.id],
            )
            .unwrap();
        *test.bridge.hub.after_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        assert!(matches!(
            test.device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        assert_denied_through_drain(&mut test.device, "ak-1", "ak-2");
    }
}

/// Deterministic before/after scheduling for route generation at delivery:
/// superseding a session's route generation before delivery-time authorization
/// suppresses the older session's queued inventory frame, while superseding
/// after send preserves the already-sent frame and routes subsequent refreshes
/// only to the newer generation.
#[test]
fn a_host_refresh_rechecks_route_generation_at_delivery_before_and_after_reconnect() {
    use std::sync::{Mutex, mpsc};

    let sample_list = |test: &Updating| {
        let listed = test
            .bridge
            .hub
            .provisioning
            .as_ref()
            .unwrap()
            .sandboxes()
            .unwrap();
        ToDevice::SandboxesList {
            sandboxes: listed.sandboxes,
        }
    };

    // Case 1: Route generation superseded immediately BEFORE delivery-time check.
    {
        let mut test = Updating::printing(UPDATED);
        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "gen-pre");
        let old_gen = test
            .bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .get(&test.phone.id)
            .unwrap()
            .2;

        let (entered_tx, entered_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        *test.bridge.hub.before_host_delivery.lock().unwrap() =
            Some(Arc::new(move |id, generation| {
                if id == target_id && generation == old_gen {
                    let _ = entered_tx.send(());
                    let _ = proceed_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                }
            }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Reconnect the same device, superseding `old_gen` before releasing it.
        let (mut newer_device, newer_first) = connect(&test.bridge, &test.phone);
        assert!(matches!(newer_first, Some(ToDevice::Authenticated { .. })));
        await_route_ready(
            &test.bridge,
            &mut newer_device,
            &test.phone.id,
            "gen-newer-ready",
        );
        let new_route_gen = test
            .bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .get(&test.phone.id)
            .unwrap()
            .2;
        let new_keys_gen = test
            .bridge
            .hub
            .device_keys
            .lock()
            .unwrap()
            .get(&test.phone.id)
            .unwrap()
            .2;
        assert!(new_route_gen > old_gen);
        assert_eq!(new_keys_gen, new_route_gen);

        *test.bridge.hub.before_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        // The older session is still authenticated for the host's device, so
        // `Runtimes` replies succeed, proving its queued `SandboxesList` was
        // suppressed solely due to route generation supersession.
        assert_allowed_through_drain(&mut test.device, "old-1", "old-2");
        assert_allowed_through_drain(&mut newer_device, "new-1", "new-2");

        // Subsequent refresh goes only to the newer generation.
        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        assert!(matches!(
            newer_device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        assert_allowed_through_drain(&mut test.device, "old-3", "old-4");
    }

    // Case 2: Route generation superseded AFTER delivery-time send completed.
    {
        let mut test = Updating::printing(UPDATED);
        await_route_ready(&test.bridge, &mut test.device, &test.phone.id, "gen-post");
        let old_gen = test
            .bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .get(&test.phone.id)
            .unwrap()
            .2;

        let (sent_tx, sent_rx) = mpsc::channel();
        let (proceed_tx, proceed_rx) = mpsc::channel();
        let proceed_rx = Mutex::new(proceed_rx);
        let target_id = test.phone.id.clone();
        *test.bridge.hub.after_host_delivery.lock().unwrap() =
            Some(Arc::new(move |id, generation| {
                if id == target_id && generation == old_gen {
                    let _ = sent_tx.send(());
                    let _ = proceed_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                }
            }));

        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let (mut newer_device, newer_first) = connect(&test.bridge, &test.phone);
        assert!(matches!(newer_first, Some(ToDevice::Authenticated { .. })));
        await_route_ready(
            &test.bridge,
            &mut newer_device,
            &test.phone.id,
            "gen-post-newer",
        );
        let new_route_gen = test
            .bridge
            .hub
            .devices
            .lock()
            .unwrap()
            .get(&test.phone.id)
            .unwrap()
            .2;
        assert!(new_route_gen > old_gen);

        *test.bridge.hub.after_host_delivery.lock().unwrap() = None;
        proceed_tx.send(()).unwrap();

        // The already-sent frame arrives on the older session; a subsequent
        // refresh goes only to the newer generation.
        assert!(matches!(
            test.device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        test.bridge.hub.deliver_host_fitting(sample_list(&test));
        assert!(matches!(
            newer_device.receive(),
            Some(ToDevice::SandboxesList { sandboxes }) if sandboxes.iter().any(|s| s.sandbox == "lab")
        ));
        assert_allowed_through_drain(&mut test.device, "old-post-1", "old-post-2");
    }
}
