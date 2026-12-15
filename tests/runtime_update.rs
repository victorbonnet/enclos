//! A runtime update as the mobile app's bridge runs it (ADR 0074): the
//! preview is read in this process and the update runs in another, the
//! real `enclos`, held to it. Hermes is not installed: a stand-in for
//! `hermes update` writes the install stamp of a newer release. On Linux
//! only in CI's `bubblewrap` job, as it runs a bubblewrap sandbox.

use std::path::Path;
use std::process::{Command, Stdio};

use enclos::bridge::provisioning::Host;
use enclos::layout::Layout;
use enclos::model::audit::Actor;
use enclos::model::sandbox::SandboxName;
use enclos::state::StateStore;
use enclos_protocol::device::{UpdateReason, UpdateServices, UpdateState};

fn runs_here() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    if std::env::var("ENCLOS_BUBBLEWRAP_TESTS").as_deref() != Ok("1") {
        eprintln!("runtime update test not run: CI's bubblewrap job runs it");
        return false;
    }
    assert_eq!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true"),
        "this test runs bubblewrap sandboxes: it runs only on a GitHub-hosted runner"
    );
    true
}

fn enclos(home: &Path, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_enclos"))
        .arg("--text")
        .args(args)
        .env("ENCLOS_HOME", home)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
}

/// Sandbox `lab` with Hermes 0.23.1 recorded and a stand-in `hermes`.
fn lab(home: &Path) {
    enclos(home, &["init"]);
    // No runtime release is looked up on the network.
    let config = home.join("config.toml");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("runtime_releases = false\n");
    std::fs::write(&config, text).unwrap();
    enclos(
        home,
        &["sandbox", "create", "lab", "--template", "assistant"],
    );
    let layout = Layout::at(home);
    let state = enclos::state::sqlite::SqliteStateStore::new(
        layout.state_db(),
        layout.state_lock(),
        enclos::state::Wait::Command,
    );
    let lock = state.lock().unwrap();
    let mut record = state.get(&"lab".parse().unwrap()).unwrap().unwrap();
    record.runtime = Some(enclos::model::runtime::RuntimeKind::Hermes);
    state.put(&lock, &record).unwrap();
    drop(lock);
    let inside = layout.sandbox_home("lab");
    let checkout = inside.join(".hermes/hermes-agent");
    std::fs::create_dir_all(&checkout).unwrap();
    std::fs::write(
        checkout.join("install-stamp.json"),
        r#"{"baseVersion": "0.23.1"}"#,
    )
    .unwrap();
    let bin = inside.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let hermes = bin.join("hermes");
    std::fs::write(
        &hermes,
        "#!/bin/sh\n[ \"$1\" = update ] || exit 64\n[ -f \"$HOME/refuse\" ] && exit 3\nprintf '{\"baseVersion\": \"0.23.2\"}' > \"$HOME/.hermes/hermes-agent/install-stamp.json\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&hermes, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn an_update_confirmed_from_a_device_runs_held_to_its_preview_on_a_runner() {
    if !runs_here() {
        return;
    }
    let under = std::env::var_os("HOME").expect("HOME");
    let root = tempfile::Builder::new()
        .prefix("enclos-ci-")
        .tempdir_in(under)
        .unwrap();
    lab(root.path());
    let host = Host::new(Layout::at(root.path()), env!("CARGO_BIN_EXE_enclos").into());
    let name: SandboxName = "lab".parse().unwrap();
    let by = Actor {
        user: "owner@example.org (device phone-1, request u-1)".into(),
        host: "here".into(),
    };
    let stamp = || {
        let at = root
            .path()
            .join("sandboxes/lab/home/.hermes/hermes-agent/install-stamp.json");
        std::fs::read_to_string(at).unwrap()
    };

    let shown = host.preview_update(&name).unwrap();
    assert_eq!(shown.version.as_deref(), Some("0.23.1"));

    // Not the sandbox that was shown: nothing runs.
    let (refused, _) = host.update(&name, &"0".repeat(64), &by);
    assert_eq!(
        (refused.state, refused.reason),
        (UpdateState::Refused, Some(UpdateReason::PreviewChanged))
    );
    assert!(stamp().contains("0.23.1"));

    // What was shown: the same digest is read in the other process.
    let (ended, why) = host.update(&name, &shown.digest, &by);
    assert_eq!(ended.state, UpdateState::Finished, "{ended:?} {why:?}");
    assert_eq!(ended.version_before.as_deref(), Some("0.23.1"));
    assert_eq!(ended.version_after.as_deref(), Some("0.23.2"));
    assert_eq!(ended.services, Some(UpdateServices::None));
    assert_eq!(ended.audit_recorded, Some(true));
    let audit = std::fs::read_to_string(root.path().join("audit.jsonl")).unwrap();
    assert!(
        audit
            .lines()
            .any(|l| l.contains("runtime update") && l.contains("request u-1")),
        "{audit}"
    );

    // An updater that fails.
    std::fs::write(root.path().join("sandboxes/lab/home/refuse"), "").unwrap();
    let shown = host.preview_update(&name).unwrap();
    let (failed, why) = host.update(&name, &shown.digest, &by);
    assert_eq!(
        (failed.state, failed.reason),
        (UpdateState::Failed, Some(UpdateReason::UpdaterFailed)),
        "{failed:?} {why:?}"
    );
    enclos(root.path(), &["--yes", "sandbox", "rm", "lab"]);
}
