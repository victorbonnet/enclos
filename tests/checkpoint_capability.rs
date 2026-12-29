//! Only query the standalone capability. No supervisor or update invocation.
#![cfg(all(
    target_os = "linux",
    debug_assertions,
    feature = "test-update-checkpoints"
))]

#[test]
fn standalone_capability() {
    let dir = tempfile::tempdir().unwrap();
    let probe = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_enclos"))
            .env_clear()
            .env("HOME", dir.path())
            .current_dir(dir.path())
            .arg("--test-update-checkpoint-capability")
            .args(extra)
            .output()
            .unwrap()
    };
    let output = probe(&[]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"enclos-checkpoint-v2\n");
    assert!(output.stderr.is_empty());
    assert!(!probe(&["--yes"]).status.success());
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}
