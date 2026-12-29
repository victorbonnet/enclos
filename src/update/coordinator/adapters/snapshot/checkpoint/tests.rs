use super::*;
use std::process::{Command, Stdio};

#[test]
fn explicit_opt_in_only() {
    const CHILD: &str = "ENCLOS_CHECKPOINT_OPT_IN_TEST";
    let binary = std::env::current_exe().unwrap();
    if let Some(mode) = std::env::var_os(CHILD) {
        let layout = Layout::at(binary.parent().unwrap());
        let session = arm(&layout, &binary, false);
        if mode == "ordinary" {
            assert!(matches!(session, Ok(None)));
        } else {
            assert!(session.is_err());
            let outcome = super::super::update::dispatch_armed(&layout, &binary, false, || {
                panic!("invalid selector or socket reached dispatch")
            });
            assert!(matches!(
                outcome,
                crate::update::host::Outcome::Refused { .. }
            ));
        }
        return;
    }
    for (mode, selector) in [
        ("ordinary", None),
        ("bad selector", Some("")),
        ("bad socket", Some(VERSION)),
    ] {
        let mut command = Command::new(&binary);
        command
            .env_remove(SELECTOR)
            .env(CHILD, mode)
            .stdin(Stdio::null())
            .args(["--exact", std::thread::current().name().unwrap()]);
        if let Some(value) = selector {
            command.env(SELECTOR, value);
        }
        assert!(command.status().unwrap().success());
    }
}

#[test]
fn inherited_one_shot() {
    let binary = std::env::current_exe().unwrap();
    if std::env::var_os(SELECTOR).is_some() {
        let layout = Layout::at(binary.parent().unwrap());
        let _guard = arm(&layout, &binary, false).unwrap().unwrap();
        super::super::update::check_coordinator_file(&layout, &binary);
        // Actual preparation and first confirmed stop, temporary fake manager.
        super::super::tests::checkpoint_stop_fixture();
        assert!(arm(&layout, &binary, false).is_err());
        assert!(rustix::net::sockopt::socket_type(io::stdin()).is_err());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let receipt = dir.path().join("receipt");
    let launch = |hash| {
        supervisor::fixture(
            &binary,
            receipt.clone(),
            hash,
            std::thread::current().name().unwrap(),
            Case::Stop,
        )
    };
    assert!(launch("0".repeat(64)).is_err());
    assert!(!receipt.exists());
    launch(supervisor::hash(File::open(&binary).unwrap()).unwrap()).unwrap();
    let marker = confirmed_marker(&receipt);
    assert!(marker.plan.case == Case::Stop);
    assert_eq!(marker.detail["ordinal"], 1);
    assert_eq!(marker.detail["running"].as_array().unwrap().len(), 2);
    assert_eq!(marker.detail["confirmed"][0], marker.detail["running"][0]);
}

pub(super) fn receipt_events(path: &Path) -> Vec<serde_json::Value> {
    let bytes = fs::read(path).unwrap();
    let mut frames = bytes.as_slice();
    let mut events = Vec::new();
    while !frames.is_empty() {
        let n = u32::from_be_bytes(frames[..4].try_into().unwrap()) as usize;
        events.push(serde_json::from_slice(&frames[4..4 + n]).unwrap());
        frames = &frames[4 + n..];
    }
    events
}

fn confirmed_marker(path: &Path) -> Marker {
    let events = receipt_events(path);
    let [request, body, recorded, outcome, exit] = events.as_slice() else {
        panic!("incomplete or repeated receipt");
    };
    assert_eq!(request[1][1], "requested");
    let marker: Marker = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(request[1][7], marker.plan.nonce);
    assert_eq!(recorded[1][0], "marker");
    assert_eq!(
        recorded[1][1],
        hex(&Sha256::digest(frame(&marker).unwrap()))
    );
    assert_eq!(outcome[1], "continue-confirmed");
    assert_eq!(exit[1][0], "exit");
    marker
}

fn random_test_token() -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    hex(&bytes)
}

#[test]
fn missing_malformed_wrong_or_repeated_ack_fails() {
    let nonce = random_test_token();
    let wrong_nonce = random_test_token();
    let good = reply("continue", &nonce, b"event").unwrap();
    for response in [
        vec![],
        vec![0, 0, 0, 1, b'?'],
        vec![255; 4],
        reply("continue", &wrong_nonce, b"event").unwrap(),
        reply("continue", &nonce, b"other").unwrap(),
        good.repeat(2),
    ] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        server
            .write_all(&reply("probe", &nonce, b"event").unwrap())
            .unwrap();
        server.write_all(&response).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert!(exchange(&mut client, &nonce, b"event", Instant::now() + HOLD).is_err());
    }
}

#[test]
fn expired_hold_and_missing_confirmation_are_not_success() {
    let plan = Plan {
        version: VERSION.into(),
        case: Case::Health,
        nonce: random_test_token(),
        process: process(std::process::id(), &random_test_token()).unwrap(),
        binary: std::env::current_exe().unwrap(),
        data: std::env::temp_dir(),
    };
    let (mut client, mut server) = UnixStream::pair().unwrap();
    assert!(
        exchange(
            &mut client,
            &plan.nonce,
            b"event",
            Instant::now() + Duration::from_millis(5)
        )
        .is_err()
    );
    drop(client);
    let mut event = [0; 5];
    server.read_exact(&mut event).unwrap();
    assert!(supervisor::resume(&mut server, &plan, &event).is_err());

    let (mut client, mut server) = UnixStream::pair().unwrap();
    client
        .write_all(&reply("held", &plan.nonce, &event).unwrap())
        .unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert!(supervisor::resume(&mut server, &plan, &event).is_err());
    let mut stale = plan;
    stale.process.ticks += 1;
    assert!(stale.recheck().is_err());
}

#[test]
fn interruptions_share_one_deadline() {
    let mut calls = 0;
    retry_until(Instant::now() + PLAN, |_| {
        calls += 1;
        if calls == 1 {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(calls, 2);
    let err = retry_until::<()>(Instant::now() + Duration::from_millis(1), |_| {
        Err(io::ErrorKind::Interrupted.into())
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let (mut client, _silent) = UnixStream::pair().unwrap();
    assert!(receive_until(&mut client, false, Instant::now()).is_err());
}

#[test]
fn real_partial_binary_copy_then_resume() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("binary");
    for len in [0, 1, 2, 8192, 17000] {
        let input = vec![37; len];
        fs::write(&path, &input).unwrap();
        let old = identify(&path).unwrap();
        let mut source = File::open(&path).unwrap();
        let mut target = tempfile::tempfile().unwrap();
        let wrote = partial(&mut source, &mut target, &old);
        if len < 2 {
            assert!(wrote.is_err());
            continue;
        }
        let wrote = wrote.unwrap();
        assert!(0 < wrote && wrote < old.size);
        assert_eq!(target.metadata().unwrap().len(), wrote);
        io::copy(&mut source, &mut target).unwrap();
        use std::io::Seek;
        target.rewind().unwrap();
        let mut copied = Vec::new();
        target.read_to_end(&mut copied).unwrap();
        assert_eq!(copied, input);
    }
}

// Exercise the actual arm/dispatch guard and one-shot exchange, without a
// writer lock or a published transaction. Except for copy_all these call
// hooks directly. Their placement around service confirmation, installation,
// health and restore requires a transaction and is outside this fixture.
fn hook(case: Case) {
    use crate::update::host::Outcome;
    let binary = std::env::current_exe().unwrap();
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os(SELECTOR).is_some() {
        let layout = Layout::at(binary.parent().unwrap());
        let outcome = super::super::update::dispatch_armed(
            &layout,
            &binary,
            case == Case::RestoreBinary,
            || {
                exercise(case, dir.path());
                Outcome::Refused {
                    why: "fixture complete".into(),
                }
            },
        );
        assert!(matches!(outcome, Outcome::Refused { why } if why == "fixture complete"));
        return;
    }
    let receipt = dir.path().join("receipt");
    supervisor::fixture(
        &binary,
        receipt.clone(),
        supervisor::hash(File::open(&binary).unwrap()).unwrap(),
        std::thread::current().name().unwrap(),
        case,
    )
    .unwrap();
    let marker = confirmed_marker(&receipt);
    assert!(marker.plan.case == case);
    assert_eq!(marker.transaction, "a".repeat(64));
    let detail = marker.detail;
    match case {
        Case::Stop | Case::Start => {
            let first = usize::from(case == Case::Start);
            assert_eq!(detail["confirmed"][0], detail["running"][first]);
            assert_eq!(detail["ordinal"], 1);
        }
        Case::CopyBinary => {
            assert_eq!(detail["written"], 2);
            assert_eq!(detail["length"], 2);
            assert_eq!(detail["synced"], false);
        }
        Case::Replace => {
            assert_eq!(detail["candidate"], hex(&Sha256::digest(b"new")));
            assert_eq!(detail["live"]["sha256"], detail["candidate"]);
        }
        Case::Health => {
            assert_eq!(detail["serves"], true);
            assert_eq!(
                detail["running"],
                serde_json::json!(["enclos.bridge", "enclos.home.proxy"])
            );
        }
        Case::RestoreBinary => {
            assert_eq!(detail["stage"]["sha256"], hex(&Sha256::digest(b"old")));
            assert_eq!(detail["source"]["sha256"], detail["stage"]["sha256"]);
            assert_eq!(detail["live"]["sha256"], hex(&Sha256::digest(b"new")));
            assert_eq!(detail["synced"], true);
        }
    }
}

fn exercise(case: Case, dir: &Path) {
    let path = dir.join("enclos");
    fs::write(&path, b"old").unwrap();
    let labels = ["enclos.bridge", "enclos.home.proxy"].map(|s| ServiceLabel::parse(s).unwrap());
    let t = Transaction {
        id: "a".repeat(64),
        data: dir.into(),
        binary: identify(&path).unwrap(),
        binary_mode: 0o700,
        candidate: Binding::of(&super::super::tests::verified()).unwrap(),
        backup: dir.join("backup"),
        units: labels.iter().map(|l| (l.to_string(), true)).collect(),
        definitions: BTreeMap::new(),
        stop_order: labels.iter().map(ToString::to_string).collect(),
        restoring: case == Case::RestoreBinary,
        phase: Phase::Stopping,
    };
    match case {
        Case::Stop | Case::Start => {
            assert!(check_running(&labels[..1]).is_err());
            check_running(&labels).unwrap();
            unit(case, &t, &labels[usize::from(case == Case::Start)]).unwrap();
        }
        Case::CopyBinary => {
            copy_all(&t, &|file, _| file.sync_all()).unwrap();
            assert_eq!(fs::read(t.backup.join("enclos")).unwrap(), b"old");
        }
        Case::Replace => {
            fs::write(&path, b"new").unwrap();
            replaced(&t).unwrap();
        }
        Case::Health => healthy(&t.id, &labels).unwrap(),
        Case::RestoreBinary => {
            let source = dir.join("source");
            let stage = dir.join("stage");
            fs::write(&source, b"old").unwrap();
            fs::copy(&source, &stage).unwrap();
            File::open(&stage).unwrap().sync_all().unwrap();
            fs::write(&path, b"new").unwrap();
            restored_stage(&t, &source, &stage, &path).unwrap();
        }
    }
}

#[test]
fn stop_hook() {
    hook(Case::Stop);
}
#[test]
fn copy_hook() {
    hook(Case::CopyBinary);
}
#[test]
fn replace_hook() {
    hook(Case::Replace);
}
#[test]
fn start_hook() {
    hook(Case::Start);
}
#[test]
fn health_hook() {
    hook(Case::Health);
}
#[test]
fn restore_hook() {
    hook(Case::RestoreBinary);
}
