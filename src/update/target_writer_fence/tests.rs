//! The fence in temporary folders, with this test binary as the other
//! processes. No service, state, journal or installed executable is touched.

use std::cell::Cell;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use tempfile::TempDir;

use super::*;
use crate::layout::{HOME_VAR, Layout};

/// The other process's test, run alone by its exact name.
const CHILD_TEST: &str = "update::target_writer_fence::tests::child_process";
const CHILD_EXECUTABLE: &str = "ENCLOS_TEST_WRITER_FENCE_EXECUTABLE";
const MARKER: &str = "writer-fence-child: ";
/// How long another process has to say its next line.
const LINE_WAIT: Duration = Duration::from_secs(60);

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A temporary folder with `bin/enclos` in it.
struct Host {
    root: TempDir,
    bin: PathBuf,
    executable: PathBuf,
}

impl Host {
    fn new() -> Host {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        // Whatever the umask of the test run is.
        chmod(&bin, 0o755);
        let executable = bin.join("enclos");
        std::fs::write(&executable, b"binary").unwrap();
        Host {
            root,
            bin,
            executable,
        }
    }

    fn folder(&self) -> PathBuf {
        self.bin.join(".enclos.enclos-update")
    }

    fn lock(&self) -> PathBuf {
        self.folder().join(LOCK_FILE)
    }

    /// The private folder and the lock file, as a first holder leaves them.
    fn used(self) -> Host {
        fenced(&self.executable, |_| ()).unwrap();
        self
    }
}

fn id_of(path: &Path) -> FileId {
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.dev(), meta.ino())
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// `fenced` with work that counts its runs, which must be none.
fn refused(executable: &Path) -> FenceError {
    let ran = Cell::new(0);
    let err = fenced(executable, |_| ran.set(ran.get() + 1)).unwrap_err();
    assert_eq!(ran.get(), 0, "the protected work ran despite: {err}");
    err
}

/// Another process, killed and reaped when dropped, also on a panic.
struct Other {
    process: Child,
    lines: Receiver<String>,
    /// The data folder it resolved from its own environment.
    data: String,
}

impl Other {
    /// Starts it with `home` as its `ENCLOS_HOME`, up to right before it
    /// tries to take the fence of `executable`.
    fn start(executable: &Path, home: &Path) -> Other {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD_TEST, "--test-threads=1"])
            .env(CHILD_EXECUTABLE, executable)
            .env(HOME_VAR, home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = BufReader::new(process.stdout.take().unwrap());
        let (tell, lines) = mpsc::channel();
        // Read to the end, so that it never waits on a full pipe.
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if let Some(said) = line.strip_prefix(MARKER) {
                    let _ = tell.send(said.to_owned());
                }
            }
        });
        let mut other = Other {
            process,
            lines,
            data: String::new(),
        };
        other.data = other.says();
        other
    }

    fn says(&self) -> String {
        self.lines
            .recv_timeout(LINE_WAIT)
            .expect("the other process says its next line")
    }

    /// Lets it try to take the fence.
    fn go(&mut self) {
        let stdin = self.process.stdin.as_mut().unwrap();
        stdin.write_all(b"go\n").unwrap();
    }

    /// Lets it end on its own, its guard dropped.
    fn finish(mut self) {
        drop(self.process.stdin.take());
        assert!(self.process.wait().unwrap().success());
    }

    /// Kills it with `SIGKILL` and reaps it.
    fn kill(mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn describe(guard: &FenceGuard) -> String {
    format!("held {:?} {:?}", guard.target.key, guard.lock)
}

/// Not a test of its own: the other process of the tests below, which run it
/// by its exact name. Run otherwise, it does nothing.
#[test]
fn child_process() {
    let Some(executable) = std::env::var_os(CHILD_EXECUTABLE) else {
        return;
    };
    // Straight to stdout, which libtest does not capture, on a line of its
    // own: libtest has written `test <name> ... ` with no line end.
    let say = |what: &str| {
        let mut out = std::io::stdout().lock();
        writeln!(out, "\n{MARKER}{what}").unwrap();
        out.flush().unwrap();
    };
    let mut stdin = std::io::stdin().lock();
    say(&Layout::from_env().unwrap().data().display().to_string());
    if stdin.read_line(&mut String::new()).unwrap() == 0 {
        return;
    }
    let taken = fenced(Path::new(&executable), |guard| {
        say(&describe(guard));
        // Until the parent closes stdin, or kills this process.
        stdin.read_to_end(&mut Vec::new()).unwrap();
    });
    match taken {
        Ok(()) => {}
        Err(FenceError::Busy) => say("busy"),
        Err(e) => say(&format!("refused: {e}")),
    }
}

#[test]
fn installs_with_different_homes_share_the_fence_of_one_executable() {
    let host = Host::new();
    let homes = ["home-a", "home-b"].map(|home| host.root.path().join(home));
    let mut a = Other::start(&host.executable, &homes[0]);
    let mut b = Other::start(&host.executable, &homes[1]);
    // They are two installs, as enclos itself resolves them.
    assert_ne!(a.data, b.data);

    a.go();
    let held_by_a = a.says();
    b.go();
    assert_eq!(b.says(), "busy");
    a.finish();
    b.finish();

    let mut b = Other::start(&host.executable, &homes[1]);
    b.go();
    // The same key and the same lock file, and the ones on disk.
    assert_eq!(b.says(), held_by_a);
    b.finish();
    let expected = TargetKey {
        parent: id_of(&host.bin),
        name: "enclos".into(),
    };
    let lock = id_of(&host.lock());
    assert_eq!(held_by_a, format!("held {expected:?} {lock:?}"));
}

#[test]
fn a_killed_holder_lets_the_next_one_in_and_the_lock_file_stays() {
    let host = Host::new();
    let mut holder = Other::start(&host.executable, host.root.path());
    holder.go();
    let held = holder.says();
    assert!(held.starts_with("held "), "{held}");
    let before = (id_of(&host.folder()), id_of(&host.lock()));
    assert!(matches!(refused(&host.executable), FenceError::Busy));

    holder.kill();
    let next = fenced(&host.executable, describe).unwrap();
    assert_eq!(next, held);
    assert_eq!((id_of(&host.folder()), id_of(&host.lock())), before);
}

#[test]
fn of_two_racing_processes_one_takes_it() {
    // A new folder each time, so that they also race to create the lock.
    for _ in 0..5 {
        let host = Host::new();
        let mut others = [(); 2].map(|()| Other::start(&host.executable, host.root.path()));
        for other in &mut others {
            other.go();
        }
        // The one that took it keeps it until both have said how it went.
        let mut said = others.each_ref().map(Other::says);
        said.sort();
        assert_eq!(said[0], "busy", "{said:?}");
        assert!(said[1].starts_with("held "), "{said:?}");
        for other in others {
            other.finish();
        }
    }
}

#[test]
fn the_fence_is_private_and_free_again_once_dropped() {
    let host = Host::new();
    // A set-group-ID parent hands that bit to a folder made in it.
    chmod(&host.bin, 0o2755);
    let guard = WriterTarget::pin(&host.executable)
        .unwrap()
        .acquire()
        .unwrap();
    assert_eq!(mode_of(&host.folder()), 0o700);
    assert_eq!(mode_of(&host.lock()), 0o600);
    assert_ne!(guard.lock, id_of(&host.executable));
    // Another guard in the same process is refused, never a wait on itself.
    assert!(matches!(refused(&host.executable), FenceError::Busy));
    drop(guard);
    fenced(&host.executable, |_| ()).unwrap();
}

#[test]
fn replacing_the_executable_by_rename_keeps_the_fence() {
    let host = Host::new();
    let held = fenced(&host.executable, |guard| {
        let old = id_of(&host.executable);
        let staged = host.bin.join("staged");
        std::fs::write(&staged, b"newer").unwrap();
        std::fs::rename(&staged, &host.executable).unwrap();
        assert_ne!(id_of(&host.executable), old);
        assert!(matches!(refused(&host.executable), FenceError::Busy));
        describe(guard)
    })
    .unwrap();
    assert_eq!(fenced(&host.executable, describe).unwrap(), held);
}

#[test]
fn different_names_or_folders_have_different_fences() {
    let (host, other) = (Host::new(), Host::new());
    let second = host.bin.join("enclos-dev");
    std::fs::write(&second, b"binary").unwrap();
    fenced(&host.executable, |a| {
        for executable in [&second, &other.executable] {
            fenced(executable, |b| {
                assert_ne!(a.target.key, b.target.key);
                assert_ne!(a.lock, b.lock);
            })
            .unwrap();
        }
    })
    .unwrap();
}

#[test]
fn a_name_that_is_not_safe_is_refused() {
    let host = Host::new();
    let long = "x".repeat(MAX_NAME + 1);
    let names: [&[u8]; 10] = [
        b"",
        b".",
        b"..",
        b"enclos/",
        b"enclos/.",
        b"enclos-\xff",
        b"enclos\0",
        b"enclos\n",
        b"\x1b[31menclos",
        long.as_bytes(),
    ];
    for name in names {
        let path = host.bin.join(OsStr::from_bytes(name));
        let err = refused(&path);
        // `join` drops nothing: each path ends in the bytes given.
        assert!(matches!(err, FenceError::Name(_)), "{name:?}: {err}");
    }
    // Given apart from the folder, a name cannot reach out of it either.
    let parent = || OwnedFd::from(File::open(&host.bin).unwrap());
    for name in [b"../bin/enclos".as_slice(), b"/enclos", b"", b".."] {
        let err = WriterTarget::at(parent(), name).unwrap_err();
        assert!(matches!(err, FenceError::Name(_)), "{name:?}: {err}");
    }
    assert_eq!(std::fs::read_dir(&host.bin).unwrap().count(), 1);
}

#[test]
fn the_longest_name_still_has_room_for_its_private_folder() {
    let host = Host::new();
    let executable = host.bin.join("x".repeat(MAX_NAME));
    std::fs::write(&executable, b"binary").unwrap();
    let folder = fenced(&executable, |guard| guard.target.folder_name()).unwrap();
    assert_eq!(folder.len(), 255);
    assert!(host.bin.join(folder).join(LOCK_FILE).is_file());
}

#[test]
fn a_parent_that_is_not_trusted_is_refused() {
    let host = Host::new();
    let link = host.root.path().join("link");
    symlink(&host.bin, &link).unwrap();
    let paths = [
        PathBuf::from("bin/enclos"),
        host.root.path().join("missing/enclos"),
        host.executable.join("enclos"),
        link.join("enclos"),
        host.root.path().join("link//enclos"),
        host.root.path().join("link/./enclos"),
    ];
    for path in paths {
        let err = refused(&path);
        assert!(matches!(err, FenceError::Parent(_)), "{path:?}: {err}");
    }
    for mode in [0o775, 0o757, 0o1777] {
        chmod(&host.bin, mode);
        let err = refused(&host.executable);
        assert!(matches!(err, FenceError::Parent(_)), "{mode:o}: {err}");
    }
    assert_eq!(std::fs::read_dir(&host.bin).unwrap().count(), 1);

    // A handle that is not a folder, given apart from any path.
    let file = OwnedFd::from(File::open(&host.executable).unwrap());
    let err = WriterTarget::at(file, b"enclos").unwrap_err();
    assert!(matches!(err, FenceError::Parent(_)), "{err}");
}

#[test]
fn a_parent_of_another_user_is_refused() {
    let system = Path::new("/usr");
    if std::fs::metadata(system).unwrap().uid() == rustix::process::geteuid().as_raw() {
        // Run as the owner of `/usr`: there is no other user's folder here.
        return;
    }
    let err = refused(&system.join("enclos"));
    assert!(
        matches!(&err, FenceError::Parent(why) if why.contains("another user")),
        "{err}"
    );
}

#[test]
fn an_executable_that_could_have_another_key_is_refused() {
    let host = Host::new();
    std::fs::create_dir(host.bin.join("folder")).unwrap();
    symlink("enclos", host.bin.join("link")).unwrap();
    for name in ["missing", "folder", "link"] {
        let err = refused(&host.bin.join(name));
        assert!(matches!(err, FenceError::Executable(_)), "{name}: {err}");
    }
    std::fs::hard_link(&host.executable, host.root.path().join("second")).unwrap();
    let err = refused(&host.executable);
    assert!(matches!(err, FenceError::Executable(_)), "{err}");
    assert!(!host.folder().exists());
}

#[test]
fn a_wrong_private_folder_is_refused_and_left_as_it_is() {
    let host = Host::new().used();
    for mode in [0o755, 0o500, 0o2700] {
        chmod(&host.folder(), mode);
        let err = refused(&host.executable);
        assert!(matches!(err, FenceError::Folder(_)), "{mode:o}: {err}");
        assert_eq!(mode_of(&host.folder()), mode);
    }
    chmod(&host.folder(), 0o700);
    let moved = host.root.path().join("moved");
    std::fs::rename(host.folder(), &moved).unwrap();
    symlink(&moved, host.folder()).unwrap();
    let err = refused(&host.executable);
    assert!(matches!(err, FenceError::Folder(_)), "{err}");
    std::fs::remove_file(host.folder()).unwrap();
    std::fs::write(host.folder(), b"").unwrap();
    let err = refused(&host.executable);
    assert!(matches!(err, FenceError::Folder(_)), "{err}");
}

#[test]
fn a_wrong_lock_file_is_refused_and_left_as_it_is() {
    let host = Host::new().used();
    let (lock, aside) = (host.lock(), host.root.path().join("aside"));
    let check = |what: &str| {
        let before = (id_of(&lock), mode_of(&lock));
        let err = refused(&host.executable);
        assert!(matches!(err, FenceError::LockFile(_)), "{what}: {err}");
        assert_eq!((id_of(&lock), mode_of(&lock)), before, "{what}");
    };
    chmod(&lock, 0o644);
    check("a wrong mode");
    chmod(&lock, 0o600);
    std::fs::hard_link(&lock, &aside).unwrap();
    check("a second name");
    std::fs::remove_file(&lock).unwrap();
    symlink(&aside, &lock).unwrap();
    check("a link");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    check("a folder");
    std::fs::remove_dir(&lock).unwrap();
    let mode = Mode::from_raw_mode(LOCK_MODE);
    rustix::fs::mknodat(rustix::fs::CWD, &lock, FileType::Fifo, mode, 0).unwrap();
    check("a FIFO");
}

#[test]
fn the_executable_cannot_be_its_own_lock_file() {
    let host = Host::new().used();
    std::fs::remove_file(host.lock()).unwrap();
    std::fs::hard_link(&host.executable, host.lock()).unwrap();
    chmod(&host.executable, 0o600);
    // Refused by its second name, before the inodes are compared.
    let err = refused(&host.executable);
    assert!(matches!(err, FenceError::Executable(_)), "{err}");
}

#[test]
fn a_lock_replaced_while_it_is_taken_is_refused() {
    let aside = |host: &Host| host.root.path().join("aside");
    let attempt = |change: &dyn Fn(&Host)| {
        let host = Host::new();
        let target = WriterTarget::pin(&host.executable).unwrap();
        let err = target.acquire_with(|| change(&host)).unwrap_err();
        // The refused attempt let go of what it had locked.
        let left = [host.lock(), aside(&host), aside(&host).join(LOCK_FILE)];
        for file in left.iter().filter(|path| path.is_file()) {
            File::open(file).unwrap().try_lock().unwrap();
        }
        err
    };

    let err = attempt(&|host| {
        std::fs::rename(host.lock(), aside(host)).unwrap();
        std::fs::write(host.lock(), b"").unwrap();
        chmod(&host.lock(), LOCK_MODE);
    });
    assert!(
        matches!(&err, FenceError::LockFile(why) if why.contains("replaced")),
        "{err}"
    );
    let err = attempt(&|host| std::fs::rename(host.lock(), aside(host)).unwrap());
    assert!(matches!(err, FenceError::LockFile(_)), "{err}");
    let err = attempt(&|host| {
        std::fs::rename(host.folder(), aside(host)).unwrap();
        std::fs::create_dir(host.folder()).unwrap();
        chmod(&host.folder(), FOLDER_MODE);
    });
    assert!(
        matches!(&err, FenceError::Folder(why) if why.contains("replaced")),
        "{err}"
    );
}

#[test]
fn the_fence_follows_the_folder_that_was_pinned_not_its_path() {
    let host = Host::new();
    let target = WriterTarget::pin(&host.executable).unwrap();
    let moved = host.root.path().join("moved");
    std::fs::rename(&host.bin, &moved).unwrap();
    std::fs::create_dir(&host.bin).unwrap();
    chmod(&host.bin, 0o755);
    std::fs::write(&host.executable, b"another").unwrap();

    let guard = target.acquire().unwrap();
    assert!(!host.folder().exists());
    assert!(matches!(refused(&moved.join("enclos")), FenceError::Busy));
    // What the old path names now is another executable, with its own fence.
    let key = fenced(&host.executable, |other| other.target.key.clone()).unwrap();
    assert_ne!(key, guard.target.key);
}
