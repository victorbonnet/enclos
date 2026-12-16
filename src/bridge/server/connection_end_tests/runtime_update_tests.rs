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
        self.device.send(
            id,
            FromDevice::RuntimeUpdateStatus {
                sandbox: "lab".into(),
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
    let mut test = Updating::printing(UPDATED);
    test.previewed("p-1", Duration::ZERO);
    test.confirm("u-1", "p-1");
    assert_eq!(test.state().progress.state, UpdateState::Running);
    let store = Store::open(&test.bridge.store).unwrap();
    store.set_host("another@example.com").unwrap();
    test.release();
    assert!(eventually(|| {
        let lines = store.log_lines(20).unwrap();
        lines.iter().any(|l| l.event == "runtime.update finished")
    }));
    assert!(eventually(|| {
        let busy = test.bridge.hub.provisioning_busy.lock().unwrap();
        busy.is_empty()
    }));
    test.device.send("u-2", FromDevice::Runtimes);
    loop {
        match test.device.receive() {
            Some(ToDevice::Error(error)) => {
                assert_eq!(error.of.unwrap().as_str(), "u-2");
                break;
            }
            Some(ToDevice::SandboxesList { .. }) => {}
            other => panic!("told: {other:?}"),
        }
    }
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
