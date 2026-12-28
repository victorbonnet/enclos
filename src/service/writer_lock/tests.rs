//! The writer lock in temporary folders, with this test binary as the
//! other process: no service manager, service, state or journal is touched.

use std::cell::{Cell, RefCell};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use tempfile::TempDir;

use super::*;

/// The child process's test, run alone by its exact name.
const CHILD_TEST: &str = "service::writer_lock::tests::child_process";
const CHILD_ROOT: &str = "ENCLOS_TEST_WRITER_LOCK_ROOT";
const CHILD_MODE: &str = "ENCLOS_TEST_WRITER_LOCK_MODE";
const MARKER: &str = "writer-lock-child: ";

type LockHook = Box<dyn FnOnce(&Path)>;

thread_local! {
    /// Set by a test: the next `fchmod` of a just-created lock file on this
    /// thread fails with it instead of running. Taken once used.
    pub(super) static CHMOD_FAILS: Cell<Option<Errno>> = const { Cell::new(None) };
    /// Set by a test: runs once right before `try_lock` on this thread.
    static BEFORE_TRY_LOCK: RefCell<Option<LockHook>> = const { RefCell::new(None) };
    /// Set by a test: runs once right before `check_named` on this thread.
    static BEFORE_CHECK_NAMED: RefCell<Option<LockHook>> = const { RefCell::new(None) };
}

pub(super) fn run_before_try_lock(lock: &Path) {
    if let Some(hook) = BEFORE_TRY_LOCK.with(|slot| slot.borrow_mut().take()) {
        hook(lock);
    }
}

pub(super) fn run_before_check_named(lock: &Path) {
    if let Some(hook) = BEFORE_CHECK_NAMED.with(|slot| slot.borrow_mut().take()) {
        hook(lock);
    }
}

/// A data folder holding the recovery folder, mode 0700.
fn folder() -> (TempDir, PathBuf) {
    let data = tempfile::tempdir().unwrap();
    let root = candidate_dir(data.path());
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    (data, root)
}

/// What a folder holds, file by file, links not followed.
fn snapshot(root: &Path) -> Vec<(String, u32, u64, u64, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let bytes = match meta.is_file() {
                true => std::fs::read(&path).unwrap(),
                false => Vec::new(),
            };
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, meta.mode(), meta.ino(), meta.nlink(), bytes)
        })
        .collect();
    files.sort();
    files
}

/// `guarded` with an action that counts its runs, which must be none.
fn refused(root: &Path) -> WriterLockError {
    let ran = Cell::new(0);
    let err = guarded(root, |_| ran.set(ran.get() + 1)).unwrap_err();
    assert_eq!(ran.get(), 0, "the protected action ran despite {err}");
    err
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// How long the child has to say it is ready.
const READY_WAIT: Duration = Duration::from_secs(60);

/// How long a fresh acquisition in an ordinary folder may keep finding the
/// lock held, after the guard was dropped, before [`after_drop`] gives up.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

/// Runs `attempt`, which expects the lock in an ordinary folder to be free,
/// until it is not `Busy` or [`RELEASE_WAIT`] has passed, then returns the
/// result unchanged.
///
/// Any thread of this test binary may fork a child while a guard is held,
/// and the child has a copy of the descriptor, on the same open file
/// description, until its `exec`. Dropping the guard unlocks that
/// description before closing it, so the copy no longer keeps the lock
/// (`a_copy_of_the_descriptor_does_not_keep_it_once_the_guard_is_dropped`
/// shows it without this wait); the bounded wait is kept unchanged. A lock
/// held while a guard in this test is alive is still `Busy` to every caller
/// that does not go through here.
fn after_drop<T>(attempt: impl Fn() -> Result<T, WriterLockError>) -> Result<T, WriterLockError> {
    let deadline = Instant::now() + RELEASE_WAIT;
    loop {
        match attempt() {
            Err(WriterLockError::Busy { .. }) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            result => return result,
        }
    }
}

/// The child process, killed and reaped when dropped, also on a panic.
struct Other(Child);

impl Other {
    /// Lets it end on its own (its guard dropped), and that it succeeded.
    fn finish(mut self) {
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }

    /// Kills it, as `SIGKILL` does, and reaps it.
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }

    fn runs(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// This test binary, running [`child_process`] alone, once it says it is
/// ready: holding the lock in `root` given `hold`, else holding nothing.
fn child(root: &Path, mode: &str) -> Other {
    let mut other = Other(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD_TEST, "--test-threads=1"])
            .env(CHILD_ROOT, root)
            .env(CHILD_MODE, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let out = BufReader::new(other.0.stdout.take().unwrap());
    let ready = format!("{MARKER}{mode}");
    let (tell, told) = mpsc::channel();
    // Read to the end, so the child never waits on a full pipe.
    std::thread::spawn(move || {
        for line in out.lines() {
            let Ok(line) = line else { break };
            if line == ready {
                let _ = tell.send(());
            }
        }
    });
    match told.recv_timeout(READY_WAIT) {
        Ok(()) => other,
        Err(e) => panic!("the child did not say it was ready ({e})"),
    }
}

/// Not a test of its own: the other process of the tests below, which run
/// it by its exact name. Run otherwise, it does nothing.
#[test]
fn child_process() {
    let (Some(root), Some(mode)) = (std::env::var_os(CHILD_ROOT), std::env::var_os(CHILD_MODE))
    else {
        return;
    };
    let guard = (mode == "hold")
        .then(|| WriterGuard::acquire(Path::new(&root)).expect("the child takes the lock"));
    // Straight to stdout, which libtest does not capture, on a line of its
    // own: libtest has written `test <name> ... ` with no line end.
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{MARKER}{}", mode.to_string_lossy()).unwrap();
    out.flush().unwrap();
    drop(out);
    // Until the parent closes stdin, or kills this process.
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    drop(guard);
}

#[test]
fn the_candidate_folder_is_in_the_installs_data_folder() {
    assert_eq!(
        candidate_dir(Path::new("/home/u/.local/share/enclos")),
        Path::new("/home/u/.local/share/enclos/host-update-recovery")
    );
}

#[test]
fn a_second_holder_is_busy_before_the_action_runs_and_changes_nothing() {
    let (_data, root) = folder();
    let guard = WriterGuard::acquire(&root).unwrap();
    assert_eq!(guard.lock_path(), root.join(LOCK_FILE));
    let before = snapshot(&root);
    // Another acquisition in this same process: busy, never a wait.
    let err = refused(&root);
    assert!(
        matches!(
            &err,
            WriterLockError::Busy {
                lock,
                created: false
            } if *lock == root.join(LOCK_FILE)
        ),
        "{err}"
    );
    assert_eq!(snapshot(&root), before);
    drop(guard);
}

#[test]
fn the_lock_is_free_again_once_the_guard_is_dropped() {
    let (_data, root) = folder();
    let guard = WriterGuard::acquire(&root).unwrap();
    assert!(matches!(
        WriterGuard::acquire(&root),
        Err(WriterLockError::Busy { .. })
    ));
    drop(guard);
    let ran = after_drop(|| guarded(&root, |guard| guard.lock_path().to_owned())).unwrap();
    assert_eq!(ran, root.join(LOCK_FILE));
    // Released when `guarded` returned.
    drop(after_drop(|| WriterGuard::acquire(&root)).unwrap());
}

#[test]
fn a_copy_of_the_descriptor_does_not_keep_it_once_the_guard_is_dropped() {
    let (_data, root) = folder();
    let guard = WriterGuard::acquire(&root).unwrap();
    // The same open file description, as a child forked from another thread
    // while the guard is held has until its `exec`.
    let copy = guard._file.try_clone().unwrap();
    drop(guard);
    // At once, without `after_drop`: the drop unlocked, not only closed.
    let again = WriterGuard::acquire(&root);
    assert!(again.is_ok(), "{:?}", again.err());
    drop(again);
    drop(copy);
}

#[test]
fn exactly_one_of_many_racing_contenders_takes_it() {
    const CONTENDERS: usize = 16;
    let (_data, root) = folder();
    let barrier = Arc::new(Barrier::new(CONTENDERS));
    let threads: Vec<_> = (0..CONTENDERS)
        .map(|_| {
            let (root, barrier) = (root.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                WriterGuard::acquire(&root)
            })
        })
        .collect();
    // Every guard taken is kept until all have tried.
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let taken = results.iter().filter(|r| r.is_ok()).count();
    let busy = results
        .iter()
        .filter(|r| matches!(r, Err(WriterLockError::Busy { .. })))
        .count();
    assert_eq!((taken, busy), (1, CONTENDERS - 1));
}

#[test]
fn another_process_holding_it_makes_this_one_busy_until_it_exits() {
    let (_data, root) = folder();
    let holder = child(&root, "hold");
    let before = snapshot(&root);
    assert!(matches!(refused(&root), WriterLockError::Busy { .. }));
    assert_eq!(snapshot(&root), before);
    holder.finish();
    drop(WriterGuard::acquire(&root).unwrap());
}

#[test]
fn a_killed_holder_releases_it() {
    let (_data, root) = folder();
    let holder = child(&root, "hold");
    let before = snapshot(&root);
    let err = refused(&root);
    assert!(matches!(err, WriterLockError::Busy { .. }), "{err}");
    assert!(
        err.to_string()
            .contains("; the protected operation did not run"),
        "{err}"
    );
    holder.kill();
    // The kernel let go of the lock; the lock file stays, as it was.
    assert_eq!(snapshot(&root), before);
    drop(WriterGuard::acquire(&root).unwrap());
    assert_eq!(snapshot(&root), before);
}

#[test]
fn the_lock_files_bytes_do_not_say_who_holds_it() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    drop(WriterGuard::acquire(&root).unwrap());
    // Bytes naming this live process, and some that are not text: a free
    // lock is still taken, and the bytes, inode and mode are kept.
    let bytes = [
        format!("{}\n", std::process::id()).into_bytes(),
        vec![0, 0xff, 0xfe, b'\n'],
    ]
    .concat();
    std::fs::write(&lock, &bytes).unwrap();
    let before = snapshot(&root);
    drop(after_drop(|| WriterGuard::acquire(&root)).unwrap());
    assert_eq!(snapshot(&root), before);
    // Held by another process, the same bytes do not make it free.
    let holder = child(&root, "hold");
    assert!(matches!(refused(&root), WriterLockError::Busy { .. }));
    assert_eq!(snapshot(&root), before);
    holder.finish();
    assert_eq!(std::fs::read(&lock).unwrap(), bytes);
}

#[test]
fn a_program_started_while_it_is_held_does_not_keep_it() {
    let (_data, root) = folder();
    let guard = WriterGuard::acquire(&root).unwrap();
    let mut started = child(&root, "idle");
    drop(guard);
    // The program still runs, and holds no copy of the lock.
    let again = after_drop(|| WriterGuard::acquire(&root));
    assert!(again.is_ok(), "{:?}", again.err());
    assert!(started.runs());
    drop(again);
    started.finish();
}

#[test]
fn the_lock_file_is_made_private_and_never_truncated_or_removed() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    drop(WriterGuard::acquire(&root).unwrap());
    assert_eq!(mode_of(&lock), 0o600);
    assert_eq!(std::fs::read(&lock).unwrap(), b"");
    // A file found holding bytes keeps them, and its inode.
    std::fs::write(&lock, b"not read, not truncated").unwrap();
    let ino = std::fs::metadata(&lock).unwrap().ino();
    drop(after_drop(|| WriterGuard::acquire(&root)).unwrap());
    assert_eq!(std::fs::read(&lock).unwrap(), b"not read, not truncated");
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), ino);
}

#[test]
fn a_new_lock_file_whose_mode_cannot_be_set_is_refused_and_said_to_be_created() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    assert!(snapshot(&root).is_empty());
    CHMOD_FAILS.set(Some(Errno::PERM));
    let err = refused(&root);
    // Used, so the failure came after an actual `O_CREAT | O_EXCL`: only
    // that branch sets the mode.
    assert_eq!(
        CHMOD_FAILS.take(),
        None,
        "the injected failure was not reached"
    );
    assert!(
        matches!(&err, WriterLockError::LockFile { created: true, .. }),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "the host-update writer lock {} was newly created by this attempt, but its mode cannot be set ({}); the protected operation did not run",
            lock.display(),
            Errno::PERM
        )
    );
    // The new file, as created: empty, one name, this user's, no mode bit
    // beyond the 0600 asked of `openat` (the umask may clear some).
    let after = snapshot(&root);
    assert_eq!(after.len(), 1, "{after:?}");
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert!(meta.is_file());
    assert_eq!((meta.nlink(), meta.len()), (1, 0));
    assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(meta.mode() & 0o7777 & !0o600, 0);
    // Not removed or replaced: the next attempt opens that same file, and
    // takes it or refuses it as found, never changing it.
    let mode = mode_of(&lock);
    let again = WriterGuard::acquire(&root);
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), meta.ino());
    assert_eq!(mode_of(&lock), mode);
    drop(again);
}

#[test]
fn spellings_through_a_linked_parent_reach_the_same_lock() {
    let (data, root) = folder();
    let links = tempfile::tempdir().unwrap();
    let alias = links.path().join("alias");
    symlink(data.path(), &alias).unwrap();
    let guard = WriterGuard::acquire(&root).unwrap();
    let err = refused(&candidate_dir(&alias));
    assert!(matches!(err, WriterLockError::Busy { .. }), "{err}");
    let dotted = data.path().join(".").join(RECOVERY_DIR);
    assert!(matches!(refused(&dotted), WriterLockError::Busy { .. }));
    drop(guard);
}

#[test]
fn different_folders_do_not_exclude_each_other() {
    // Two installs' folders: two locks. The lock is per install.
    let (_one, first) = folder();
    let (_two, second) = folder();
    let _held = WriterGuard::acquire(&first).unwrap();
    assert!(WriterGuard::acquire(&second).is_ok());
}

#[test]
fn a_linked_lock_file_is_refused_and_its_target_left_alone() {
    let (data, root) = folder();
    let lock = root.join(LOCK_FILE);
    // To nothing: not created through the link.
    let missing = data.path().join("missing");
    symlink(&missing, &lock).unwrap();
    let err = refused(&root);
    assert!(
        matches!(&err, WriterLockError::LockFile { why, .. } if why.contains("symbolic link")),
        "{err}"
    );
    assert!(!missing.exists());
    // To a file of the wrong mode: neither opened as the lock nor changed.
    std::fs::remove_file(&lock).unwrap();
    let target = data.path().join("target");
    std::fs::write(&target, b"target").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&target, &lock).unwrap();
    let before = snapshot(&root);
    assert!(matches!(refused(&root), WriterLockError::LockFile { .. }));
    assert_eq!(snapshot(&root), before);
    assert_eq!(mode_of(&target), 0o644);
    assert_eq!(std::fs::read(&target).unwrap(), b"target");
}

#[test]
fn a_lock_file_open_to_others_is_refused_as_it_is() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    for mode in [0o644, 0o640, 0o400, 0o700] {
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = refused(&root);
        assert!(
            matches!(&err, WriterLockError::LockFile { why, .. } if why.contains("must be 0600")),
            "{mode:o}: {err}"
        );
        assert_eq!(mode_of(&lock), mode, "the mode was changed");
        std::fs::remove_file(&lock).unwrap();
    }
}

#[test]
fn a_lock_file_with_a_second_name_is_refused() {
    let (data, root) = folder();
    let lock = root.join(LOCK_FILE);
    drop(WriterGuard::acquire(&root).unwrap());
    let other = data.path().join("other-name");
    std::fs::hard_link(&lock, &other).unwrap();
    let err = refused(&root);
    assert!(
        matches!(&err, WriterLockError::LockFile { why, .. } if why.contains("more than one name")),
        "{err}"
    );
    assert_eq!(std::fs::metadata(&lock).unwrap().nlink(), 2);
}

#[test]
fn a_folder_or_a_fifo_at_the_lock_path_is_refused() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    std::fs::create_dir(&lock).unwrap();
    let err = refused(&root);
    assert!(matches!(err, WriterLockError::LockFile { .. }), "{err}");
    std::fs::remove_dir(&lock).unwrap();
    // Opened without blocking, then refused.
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &lock,
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let err = refused(&root);
    assert!(
        matches!(&err, WriterLockError::LockFile { why, .. } if why.contains("not a plain file")),
        "{err}"
    );
}

#[test]
fn a_wrong_recovery_folder_is_refused_and_left_alone() {
    let (data, root) = folder();
    let is_root = |err: WriterLockError| matches!(err, WriterLockError::Root { .. });
    // Relative.
    assert!(is_root(refused(Path::new("host-update-recovery"))));
    // Missing: not made.
    let missing = data.path().join("missing");
    assert!(is_root(refused(&missing)));
    assert!(!missing.exists());
    // A link to the right folder.
    let link = data.path().join("link");
    symlink(&root, &link).unwrap();
    assert!(is_root(refused(&link)));
    // A plain file.
    let file = data.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(is_root(refused(&file)));
    // Open to others: refused, mode kept, no lock file made.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    let err = refused(&root);
    assert!(
        matches!(&err, WriterLockError::Root { why, .. } if why.contains("0700")),
        "{err}"
    );
    assert_eq!(mode_of(&root), 0o750);
    assert!(!root.join(LOCK_FILE).exists());
}

/// `path` with `tail` appended as written, `/` and `.` kept.
fn spelled(path: &Path, tail: &str) -> PathBuf {
    let mut spelled = path.as_os_str().to_owned();
    spelled.push(tail);
    PathBuf::from(spelled)
}

/// Trailing forms that make Linux follow a link in the last named component.
const TRAILING: [&str; 7] = ["", "/", "//", "/.", "/./", "/./.", "/.//./"];

#[test]
fn a_linked_recovery_folder_is_refused_in_every_spelling() {
    let (data, root) = folder();
    let link = data.path().join("link");
    symlink(&root, &link).unwrap();
    let before = snapshot(&root);
    assert!(before.is_empty());
    for tail in TRAILING {
        let spelling = spelled(&link, tail);
        let err = refused(&spelling);
        assert!(
            matches!(&err, WriterLockError::Root { root, why }
                if root.as_os_str() == spelling.as_os_str() && why.contains("never through a link")),
            "{tail:?}: {err}"
        );
        // The target: no lock file made, mode kept; the link kept.
        assert_eq!(snapshot(&root), before, "{tail:?}");
        assert_eq!(mode_of(&root), 0o700, "{tail:?}");
        assert_eq!(std::fs::read_link(&link).unwrap(), root, "{tail:?}");
    }
    // Through a linked parent, the linked last component is still refused.
    let links = tempfile::tempdir().unwrap();
    let alias = links.path().join("alias");
    symlink(data.path(), &alias).unwrap();
    for tail in TRAILING {
        let spelling = spelled(&alias.join("link"), tail);
        assert!(
            matches!(refused(&spelling), WriterLockError::Root { .. }),
            "{tail:?}"
        );
        assert_eq!(snapshot(&root), before, "{tail:?}");
    }
}

#[test]
fn a_recovery_folder_spelled_ending_in_dot_dot_is_refused() {
    let (data, root) = folder();
    let inner = root.join("inner");
    std::fs::create_dir(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A link to a child of the folder, whose `..` is the folder itself.
    let link = data.path().join("link");
    symlink(&inner, &link).unwrap();
    let before = snapshot(&root);
    for spelling in [
        spelled(&inner, "/.."),
        spelled(&inner, "/../"),
        spelled(&link, "/.."),
        spelled(&link, "/../."),
    ] {
        let err = refused(&spelling);
        assert!(
            matches!(&err, WriterLockError::Root { why, .. } if why.contains("name")),
            "{}: {err}",
            spelling.display()
        );
        assert_eq!(snapshot(&root), before, "{}", spelling.display());
        assert_eq!(mode_of(&root), 0o700);
    }
    assert!(!root.join(LOCK_FILE).exists());
}

#[test]
fn an_ordinary_folder_is_taken_in_every_spelling_and_reaches_one_lock() {
    let (_data, root) = folder();
    for tail in TRAILING {
        let spelling = spelled(&root, tail);
        let guard = after_drop(|| WriterGuard::acquire(&spelling));
        assert!(guard.is_ok(), "{tail:?}: {:?}", guard.err());
        let before = snapshot(&root);
        // Every other spelling of the same folder is busy meanwhile.
        for other in TRAILING {
            let err = refused(&spelled(&root, other));
            assert!(
                matches!(err, WriterLockError::Busy { .. }),
                "{tail:?} held, {other:?}: {err}"
            );
        }
        assert_eq!(snapshot(&root), before);
        drop(guard);
    }
}

#[test]
fn a_newly_created_lock_file_removed_before_name_check_reports_creation_and_preexisting_does_not() {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    assert!(snapshot(&root).is_empty());

    // Post-creation refusal: this attempt created the lock file, then it was
    // removed before the final name check.
    BEFORE_CHECK_NAMED.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|path| {
            std::fs::remove_file(path).unwrap();
        }));
    });
    let err = refused(&root);
    assert!(
        BEFORE_CHECK_NAMED.with(|slot| slot.borrow().is_none()),
        "the check_named hook was not reached"
    );
    assert!(!lock.exists());
    assert!(
        matches!(
            &err,
            WriterLockError::LockFile {
                lock: err_lock,
                created: true,
                why,
            } if *err_lock == lock && why == "was removed while it was taken"
        ),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "the host-update writer lock {} was newly created by this attempt, but was removed while it was taken; the protected operation did not run",
            lock.display()
        )
    );

    // Pre-existing control: an already existing lock file removed before the
    // final name check must not claim creation by this attempt.
    drop(WriterGuard::acquire(&root).unwrap());
    assert!(lock.exists());
    BEFORE_CHECK_NAMED.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|path| {
            std::fs::remove_file(path).unwrap();
        }));
    });
    let control = refused(&root);
    assert!(
        BEFORE_CHECK_NAMED.with(|slot| slot.borrow().is_none()),
        "the check_named hook was not reached for control"
    );
    assert!(!lock.exists());
    assert!(
        matches!(
            &control,
            WriterLockError::LockFile {
                lock: err_lock,
                created: false,
                why,
            } if *err_lock == lock && why == "was removed while it was taken"
        ),
        "{control}"
    );
    assert_eq!(
        control.to_string(),
        format!(
            "the host-update writer lock {} was removed while it was taken; the protected operation did not run",
            lock.display()
        )
    );
}

#[test]
fn a_newly_created_lock_file_taken_before_flock_reports_busy_with_creation_and_preexisting_does_not()
 {
    let (_data, root) = folder();
    let lock = root.join(LOCK_FILE);
    assert!(snapshot(&root).is_empty());

    // Post-creation Busy: this attempt created the lock file, then another
    // acquisition took the lock before this attempt reached `try_lock`.
    let holder: Rc<RefCell<Option<WriterGuard>>> = Rc::new(RefCell::new(None));
    let holder_in_hook = Rc::clone(&holder);
    let root_in_hook = root.clone();
    BEFORE_TRY_LOCK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |_| {
            let guard = WriterGuard::acquire(&root_in_hook).expect("racing holder takes the lock");
            *holder_in_hook.borrow_mut() = Some(guard);
        }));
    });
    let err = refused(&root);
    assert!(
        BEFORE_TRY_LOCK.with(|slot| slot.borrow().is_none()),
        "the try_lock hook was not reached"
    );
    assert!(holder.borrow().is_some());
    assert!(
        matches!(
            &err,
            WriterLockError::Busy {
                lock: err_lock,
                created: true,
            } if *err_lock == lock
        ),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "the host-update writer lock {} was newly created by this attempt, but is held, by another enclos process or by this one; the protected operation did not run (run the command again once it has ended)",
            lock.display()
        )
    );

    // Pre-existing control: while the same holder still owns the lock, a
    // second attempt opens the existing file and must not claim creation.
    let control = refused(&root);
    assert!(
        matches!(
            &control,
            WriterLockError::Busy {
                lock: err_lock,
                created: false,
            } if *err_lock == lock
        ),
        "{control}"
    );
    assert_eq!(
        control.to_string(),
        format!(
            "the host-update writer lock {} is held, by another enclos process or by this one; the protected operation did not run (run the command again once it has ended)",
            lock.display()
        )
    );
    drop(holder);
}
