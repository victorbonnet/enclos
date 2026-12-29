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
        )
    };
    assert!(launch("0".repeat(64)).is_err());
    assert!(!receipt.exists());
    launch(supervisor::hash(File::open(&binary).unwrap()).unwrap()).unwrap();
    let bytes = fs::read(&receipt).unwrap();
    let mut frames = bytes.as_slice();
    let mut next = || {
        let n = u32::from_be_bytes(frames[..4].try_into().unwrap()) as usize;
        let body = &frames[4..4 + n];
        frames = &frames[4 + n..];
        serde_json::from_slice::<serde_json::Value>(body).unwrap()
    };
    assert_eq!(next()[1][1], "requested");
    let marker: Marker = serde_json::from_value(next()).unwrap();
    assert!(marker.plan.case == Case::Stop);
    assert_eq!(marker.detail["ordinal"], 1);
    assert_eq!(marker.detail["running"].as_array().unwrap().len(), 2);
    assert_eq!(marker.detail["confirmed"][0], marker.detail["running"][0]);
    assert_eq!(next()[1][0], "marker");
    assert_eq!(next()[1], "continue-confirmed");
    assert_eq!(next()[1][0], "exit");
    assert!(frames.is_empty());
}

#[test]
fn missing_malformed_wrong_or_repeated_ack_fails() {
    let good = reply("continue", "nonce", b"event").unwrap();
    for response in [
        vec![],
        vec![0, 0, 0, 1, b'?'],
        vec![255; 4],
        reply("continue", "other", b"event").unwrap(),
        reply("continue", "nonce", b"other").unwrap(),
        good.repeat(2),
    ] {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        server
            .write_all(&reply("probe", "nonce", b"event").unwrap())
            .unwrap();
        server.write_all(&response).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert!(exchange(&mut client, "nonce", b"event", Instant::now() + HOLD).is_err());
    }
}

#[test]
fn expired_hold_and_missing_confirmation_are_not_success() {
    let plan = Plan {
        version: VERSION.into(),
        case: Case::Health,
        nonce: "a".repeat(64),
        process: process(std::process::id(), &"b".repeat(64)).unwrap(),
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
