use super::*;
use SelectedTrack::{Dev, Release};

#[test]
fn unsupported_before_directory_lookup() {
    let layout = Layout::at("");
    let initial = Selection {
        track: Release,
        generation: 0,
    };
    assert_eq!(read_on(Os::MacOs, &layout), Err(Unsupported));
    assert_eq!(
        change(Os::MacOs, &layout, initial, Dev, |_| panic!(
            "unexpected write"
        )),
        Err(Unsupported)
    );
    #[cfg(target_os = "macos")]
    {
        assert_eq!(read(&layout), Err(Unsupported));
        assert_eq!(compare_and_set(&layout, initial, Dev), Err(Unsupported));
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;
    use std::sync::Barrier;
    use tempfile::TempDir;

    const INITIAL: Selection = Selection {
        track: Release,
        generation: 0,
    };
    const FIRST: Selection = Selection {
        track: Dev,
        generation: 1,
    };

    fn mode(path: &Path, bits: u32) {
        fs::set_permissions(path, Permissions::from_mode(bits)).unwrap();
    }

    fn install() -> (TempDir, Layout) {
        let root = tempfile::tempdir().unwrap();
        mode(root.path(), 0o700);
        let layout = Layout::at(root.path());
        (root, layout)
    }

    fn seed(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        mode(path, 0o600);
    }

    #[test]
    fn only_a_safe_existing_root_gets_the_implicit_default() {
        let (root, layout) = install();
        assert_eq!(read(&layout), Ok(INITIAL));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        let missing = Layout::at(root.path().join("missing"));
        assert_eq!(read(&missing), Err(Io));
        assert_eq!(compare_and_set(&missing, INITIAL, Dev), Err(Io));
        assert!(!missing.data().exists());
        let alias = root.path().join("alias");
        symlink(root.path(), &alias).unwrap();
        for bad in [Layout::at(&alias), Layout::at(alias.join("child"))] {
            assert_eq!(read(&bad), Err(Invalid));
            assert_eq!(compare_and_set(&bad, INITIAL, Dev), Err(Invalid));
        }
        for bits in [0o755, 0o770, 0o2710, 0o2701, 0o300] {
            mode(root.path(), bits);
            assert_eq!(read(&layout), Err(Invalid));
            assert_eq!(compare_and_set(&layout, INITIAL, Dev), Err(Invalid));
        }
        mode(root.path(), 0o700);
        assert!(!layout.host_update_selection_lock().exists());
    }

    #[test]
    fn private_root_inheriting_setgid_supports_selection() {
        let parent = tempfile::tempdir().unwrap();
        mode(parent.path(), 0o2700);
        let layout = Layout::at(parent.path().join("install"));
        layout.create_roots().unwrap();
        assert_eq!(layout.data().metadata().unwrap().mode() & 0o7777, 0o2700);
        assert_eq!(read(&layout), Ok(INITIAL));
        assert_eq!(compare_and_set(&layout, INITIAL, Dev), Ok(FIRST));
        assert_eq!(read(&layout), Ok(FIRST));
    }

    #[test]
    fn changes_survive_reopen_and_stay_per_install() {
        let (root, layout) = install();
        let (_other, other) = install();
        assert_eq!(compare_and_set(&layout, INITIAL, Release), Ok(INITIAL));
        let path = root.path().join("host-update-selection.json");
        assert!(!path.exists());
        let lock = root.path().join("host-update-selection.lock");
        let inode = lock.metadata().unwrap().ino();
        assert_eq!(compare_and_set(&layout, INITIAL, Dev), Ok(FIRST));
        assert_eq!(read(&Layout::at(root.path())), Ok(FIRST));
        assert_eq!(read(&other), Ok(INITIAL));
        let bytes = fs::read(&path).unwrap();
        let original = path.metadata().unwrap().ino();
        assert_eq!(compare_and_set(&layout, FIRST, Dev), Ok(FIRST));
        for stale in [
            INITIAL,
            Selection {
                track: Release,
                generation: 1,
            },
            Selection {
                track: Dev,
                generation: 0,
            },
        ] {
            assert_eq!(compare_and_set(&layout, stale, Dev), Err(Busy));
            assert_eq!(compare_and_set(&layout, stale, Release), Err(Busy));
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(path.metadata().unwrap().ino(), original);
        let second = Selection {
            track: Release,
            generation: 2,
        };
        assert_eq!(compare_and_set(&layout, FIRST, Release), Ok(second));
        assert_eq!(compare_and_set(&layout, INITIAL, Dev), Err(Busy));
        assert_eq!(read(&layout), Ok(second));
        assert_eq!(compare_and_set(&other, INITIAL, Dev), Ok(FIRST));
        assert_eq!(read(&layout), Ok(second));
        assert_eq!(lock.metadata().unwrap().ino(), inode);
    }

    #[test]
    fn malformed_records_are_never_repaired() {
        let (_root, layout) = install();
        let path = layout.host_update_selection();
        let valid = r#"{"version":1,"track":"dev","generation":1}"#;
        let padded = format!("{valid:<LIMIT$}");
        seed(&path, padded.as_bytes());
        assert_eq!(read(&layout), Ok(FIRST));
        for bad in [
            "",
            "{",
            "{}",
            &valid[..valid.len() - 1],
            &format!("{padded} "),
            r#"[1,"dev",1]"#,
            r#"{"version":1,"track":"dev","generation":1,"extra":false}"#,
            r#"{"version":1,"track":"dev","track":"release","generation":1}"#,
            r#"{"version":2,"track":"dev","generation":1}"#,
            r#"{"version":1,"track":"other","generation":1}"#,
            r#"{"version":1,"track":"dev","generation":0}"#,
            r#"{"version":1,"track":"dev","generation":-1}"#,
            r#"{"version":1,"track":"dev","generation":18446744073709551616}"#,
        ] {
            seed(&path, bad.as_bytes());
            assert_eq!(read(&layout), Err(Invalid), "{bad}");
            assert_eq!(compare_and_set(&layout, INITIAL, Dev), Err(Invalid));
            assert_eq!(fs::read(&path).unwrap(), bad.as_bytes());
        }
    }

    #[test]
    fn generation_cannot_wrap() {
        let (_root, layout) = install();
        let path = layout.host_update_selection();
        let bytes = br#"{"version":1,"track":"dev","generation":18446744073709551615}"#;
        seed(&path, bytes);
        let last = Selection {
            track: Dev,
            generation: u64::MAX,
        };
        assert_eq!(compare_and_set(&layout, last, Dev), Ok(last));
        assert_eq!(compare_and_set(&layout, last, Release), Err(Invalid));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn refuse_unsafe_record_and_lock() {
        for is_lock in [true, false] {
            let (root, layout) = install();
            let path = if is_lock {
                layout.host_update_selection_lock()
            } else {
                layout.host_update_selection()
            };
            let target = root.path().join("target");
            let bytes = br#"{"version":1,"track":"dev","generation":1}"#;
            seed(&target, bytes);
            let refuse = || {
                if !is_lock {
                    assert_eq!(read(&layout), Err(Invalid));
                }
                assert_eq!(compare_and_set(&layout, INITIAL, Dev), Err(Invalid));
                assert_eq!(fs::read(&target).unwrap(), bytes);
            };
            symlink(&target, &path).unwrap();
            refuse();
            fs::remove_file(&path).unwrap();
            fs::hard_link(&target, &path).unwrap();
            refuse();
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            refuse();
            fs::remove_dir(&path).unwrap();
            rustix::fs::mkfifoat(rustix::fs::CWD, &path, PRIVATE).unwrap();
            refuse();
            fs::remove_file(&path).unwrap();
            seed(&path, bytes);
            let file = File::open(&path).unwrap();
            // Exercise the real metadata check with a mismatched expected uid
            // without requiring a privileged chown.
            let uid = file.metadata().unwrap().uid();
            assert_eq!(validate(&file, uid), Ok(()));
            assert_eq!(validate(&file, uid ^ 1), Err(Invalid));
            for bits in [0o644, 0o660, 0o700, 0o4600] {
                mode(&path, bits);
                refuse();
            }
        }
    }

    #[test]
    fn dropping_writer_lock_releases_it_even_with_a_retained_descriptor() {
        let (_root, layout) = install();
        let dir = directory(Os::Linux, &layout).unwrap();
        let path = layout.host_update_selection_lock();
        let guard = lock(&dir, &path).unwrap();
        // Like an inherited descriptor, the clone shares the open file description.
        let retained = guard.try_clone().unwrap();
        assert!(matches!(lock(&dir, &path), Err(Busy)));
        drop(guard);

        let independent = lock(&dir, &path).unwrap();
        let inode = independent.metadata().unwrap().ino();
        drop(independent);
        assert_eq!(compare_and_set(&layout, INITIAL, Release), Ok(INITIAL));
        assert_eq!(compare_and_set(&layout, INITIAL, Dev), Ok(FIRST));
        assert_eq!(read(&layout), Ok(FIRST));
        assert_eq!(retained.metadata().unwrap().ino(), inode);
    }

    #[test]
    fn concurrent_writers_have_one_winner() {
        let (_root, layout) = install();
        let barrier = Barrier::new(2);
        let write = || {
            barrier.wait();
            compare_and_set(&layout, INITIAL, Dev)
        };
        std::thread::scope(|scope| {
            let other = scope.spawn(write);
            let results = [write(), other.join().unwrap()];
            assert!(results.contains(&Ok(FIRST)));
            assert!(results.contains(&Err(Busy)));
        });
        assert_eq!(read(&layout), Ok(FIRST));
    }

    #[test]
    fn lock_excludes_another_process() {
        const CHILD: &str = "ENCLOS_SELECTION_LOCK_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let layout = Layout::at(std::env::current_dir().unwrap());
            assert_eq!(read(&layout), Ok(FIRST));
            assert_eq!(compare_and_set(&layout, FIRST, Release), Err(Busy));
            return;
        }
        let (root, layout) = install();
        assert_eq!(compare_and_set(&layout, INITIAL, Dev), Ok(FIRST));
        let path = layout.host_update_selection();
        let bytes = fs::read(&path).unwrap();
        let held = File::open(layout.host_update_selection_lock()).unwrap();
        held.try_lock().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env(CHILD, "1")
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }

    fn retry_after_failed_directory_sync(
        before: impl Fn(Step) -> io::Result<()>,
    ) -> Result<Selection, SelectionError> {
        let (_root, layout) = install();
        let published = change(Os::Linux, &layout, INITIAL, Dev, |step| {
            if step == Step::DirectorySync {
                return Err(io::Error::other("injected"));
            }
            Ok(())
        });
        assert_eq!(published, Err(DurabilityUnknown));
        let current = read(&layout).unwrap();
        assert_eq!(current, FIRST);
        let path = layout.host_update_selection();
        let bytes = fs::read(&path).unwrap();
        let result = change(Os::Linux, &layout, current, Dev, before);
        assert_eq!(read(&layout), Ok(FIRST));
        assert_eq!(fs::read(path).unwrap(), bytes);
        result
    }

    #[test]
    fn same_track_retry_syncs_without_rewriting() {
        let synced = std::cell::Cell::new(false);
        let result = retry_after_failed_directory_sync(|step| {
            assert_eq!(step, Step::DirectorySync);
            synced.set(true);
            Ok(())
        });
        assert!(synced.get());
        assert_eq!(result, Ok(FIRST));
    }

    #[test]
    fn same_track_retry_reports_unknown_if_directory_sync_fails_again() {
        let result = retry_after_failed_directory_sync(|step| {
            assert_eq!(step, Step::DirectorySync);
            Err(io::Error::other("injected"))
        });
        assert_eq!(result, Err(DurabilityUnknown));
    }

    // Injected I/O failures exercise ordering, not power-loss durability on hardware.
    #[test]
    fn publication_failures_distinguish_unchanged_from_unknown() {
        for step in [
            Step::Create,
            Step::Write,
            Step::Flush,
            Step::FileSync,
            Step::Rename,
            Step::DirectorySync,
            Step::Readback,
        ] {
            let (root, layout) = install();
            assert_eq!(compare_and_set(&layout, INITIAL, Dev), Ok(FIRST));
            let path = layout.host_update_selection();
            let bytes = fs::read(&path).unwrap();
            let unrelated = root.path().join(".host-update-selection-unrelated.tmp");
            seed(&unrelated, b"keep");
            let result = change(Os::Linux, &layout, FIRST, Release, |at| {
                if at == step {
                    Err(io::Error::other("injected"))
                } else {
                    Ok(())
                }
            });
            let reopened = read(&Layout::at(root.path())).unwrap();
            if matches!(step, Step::DirectorySync | Step::Readback) {
                assert_eq!(result, Err(DurabilityUnknown));
                assert!(
                    reopened == FIRST
                        || reopened
                            == Selection {
                                track: Release,
                                generation: 2
                            }
                );
            } else {
                assert_eq!(result, Err(Io));
                assert_eq!(reopened, FIRST);
                assert_eq!(fs::read(path).unwrap(), bytes);
            }
            assert_eq!(fs::read(unrelated).unwrap(), b"keep");
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 3);
        }

        let (_root, layout) = install();
        let result = change(Os::Linux, &layout, INITIAL, Dev, |step| {
            if step == Step::Readback {
                seed(
                    &layout.host_update_selection(),
                    br#"{"version":1,"track":"release","generation":1}"#,
                );
            }
            Ok(())
        });
        assert_eq!(result, Err(DurabilityUnknown));
    }
}
