use std::io::BufRead;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};

use super::*;
use crate::engine::listening::Told;
use crate::lifecycle::marker::spawn_unmarked;
use crate::lifecycle::process::reference_of_child;
use crate::model::sandbox::BackendKind;
use crate::model::session::{SessionId, SessionKind, SessionRecord};

/// A sandbox whose sessions share the host's network, as under Seatbelt.
fn sandbox() -> (TempDir, Engine, SandboxName) {
    let backend = FakeBackend::available(BackendKind::Seatbelt);
    let (dir, engine) = engine_with(vec![Box::new(backend)]);
    done(engine.init(&alice(), Confirm::Yes).unwrap());
    let name: SandboxName = "home".parse().unwrap();
    let spec = crate::engine::SandboxSpec {
        name: name.clone(),
        backend: BackendKind::Seatbelt,
        template: "assistant".parse().unwrap(),
    };
    done(engine.create_sandbox(&alice(), spec, Confirm::Yes).unwrap());
    (dir, engine, name)
}

/// Perl, which macOS signs, so the firewall asks nothing of whoever runs
/// the tests, listening at `address` (`INADDR_ANY` or `INADDR_LOOPBACK`)
/// for 30 seconds, and the port it holds.
pub(super) fn listens_at(address: &str) -> (Child, String) {
    let script = format!(
        "{}my $s = listener({address}); print((sockaddr_in(getsockname($s)))[0], qq(\\n)); $| = 1; STDOUT->flush; sleep 30",
        crate::test_ports::perl_listener()
    );
    let mut child = spawn_unmarked(
        Command::new("/usr/bin/perl")
            .args(["-e", &script])
            .stdout(Stdio::piped()),
    )
    .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let port = lines.next().unwrap().unwrap();
    (child, port)
}

/// An open `connect` session of the sandbox whose root is `child`.
pub(super) fn open_session(engine: &Engine, name: &SandboxName, child: &Child) {
    let session = SessionRecord {
        id: SessionId(0),
        sandbox: name.clone(),
        kind: SessionKind::Interactive,
        service: None,
        version: 1,
        snapshot: engine.policy(name).unwrap().snapshot.id,
        compiled: None,
        root: reference_of_child(child).unwrap(),
        pgid: None,
        cgroup: None,
        tracked: Vec::new(),
        started_at: crate::model::now(),
        ended_at: None,
    };
    let lock = engine.state.lock().unwrap();
    engine.state.put_session(&lock, &session).unwrap();
}

#[test]
fn a_member_listening_beyond_loopback_is_ended_and_the_audit_log_says_so() {
    let (_dir, engine, name) = sandbox();
    let (mut child, port) = listens_at("INADDR_ANY");
    open_session(&engine, &name, &child);

    let ended = engine
        .end_network_listeners(&alice(), &name, &mut Told::default())
        .unwrap();

    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status:?}");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0].pid, child.id());
    assert_eq!(ended[0].addresses, [format!("*:{port}")]);
    assert_eq!(ended[0].left, None);
    let entries = engine.audit(None).unwrap();
    let entry = entries.last().unwrap();
    assert_eq!(entry.intent.command, "listener end");
    assert_eq!(entry.intent.target.as_deref(), Some("home"));
    let outcome = &entry.finished.as_ref().unwrap().outcome;
    assert_eq!(outcome.result, AuditResult::Ok);
    assert_eq!(outcome.message, ended[0].describe());
    assert!(
        outcome
            .message
            .starts_with(&format!("ended pid {} ", child.id()))
            && outcome.message.ends_with(&format!("listening on *:{port}")),
        "{}",
        outcome.message
    );
}

#[test]
fn a_member_listening_on_loopback_alone_keeps_running_and_nothing_is_recorded() {
    let (_dir, engine, name) = sandbox();
    let (mut child, _port) = listens_at("INADDR_LOOPBACK");
    open_session(&engine, &name, &child);
    let before = engine.audit(None).unwrap().len();

    let ended = engine
        .end_network_listeners(&alice(), &name, &mut Told::default())
        .unwrap();

    let still_runs = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(ended, []);
    assert!(still_runs);
    assert_eq!(engine.audit(None).unwrap().len(), before);
}
