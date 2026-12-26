//! Test-only contract, wired to nothing: a fence that lets one cooperating
//! process at a time change one installed executable, whichever
//! `ENCLOS_HOME` each was started with (for ADR 0093, proposed).
//!
//! Compiled for tests only, so no production code can call it. It admits no
//! update, and ADR 0093 stays unsatisfied: see "Not provided" below.
//!
//! Linux only. Nothing here claims macOS behavior.
//!
//! # The key
//!
//! A [`WriterTarget`] is a parent folder held open plus the exact bytes of
//! the executable's name in it. The executable's inode is not part of it
//! (an update replaces the file by rename), nor is the path as spelled, the
//! install's home, a process ID or a digest. [`TargetKey`] is that key as
//! values, to compare within one run; `(device, inode)` is not an identity
//! that lasts across a remount or a restart.
//!
//! - The parent is opened without following a link at its own name, and must
//!   belong to the effective user, with no write access for group or others.
//! - The name must be UTF-8, at most [`MAX_NAME`] bytes, without `/`, NUL or
//!   another control character, and not empty, `.` or `..`.
//! - The name must be a plain file of this user's with one link. A link or a
//!   second name would be another key for the same executable.
//!
//! # The lock
//!
//! `.<name>.enclos-update/writer.lock`, beside the executable. Every lookup
//! goes through the held parent, then the held folder, never through a link
//! and never by path again. The folder must be this user's with mode exactly
//! 0700; the lock file must be a plain file of this user's with one link and
//! mode exactly 0600, and not the executable itself. A folder's link count is
//! not checked, since file systems count it differently.
//!
//! Either is created only when missing. One that exists is never changed,
//! replaced or removed, and a wrong one is refused as it is. The lock is an
//! exclusive `flock`, taken without waiting. Once it is taken, the parent
//! must still name the same folder, and that folder the same lock file: else
//! what is locked is a file that no other process would open.
//!
//! The guard unlocks when dropped. When its process is killed, the kernel
//! lets go of the lock, and the lock file stays: the next holder checks and
//! locks that same file. There is no stale lock to delete or steal, and the
//! file's contents are never read.
//!
//! # Limits
//!
//! - Only processes that take this same lock are kept out. `install.sh`, an
//!   older enclos, a package manager or a person's `mv` do not take it.
//! - Only on one local file system that supports `flock`. A network file
//!   system may not exclude across hosts; it is not detected.
//! - The parent's own ancestors are not checked, and links in them are
//!   followed. Bind mounts and other mount namespaces are not detected.
//!   Access that the mode bits do not show is not seen.
//! - Nothing is shown against a hostile process of the same user, which can
//!   rename or replace any of this, also right after the last check.
//! - The key follows the folder that was opened. If the folder is moved, the
//!   guard fences it where it is now, not its old path.
//! - A child forked while the guard is held shares the lock until its `exec`;
//!   if this process is killed, such a child keeps the lock until then.
//! - Modes are set past the umask right after creation. Where the umask or a
//!   set-group-ID parent made the mode differ, another process that looks in
//!   between refuses, and a creator killed in between leaves an entry that is
//!   refused until a person removes it.
//!
//! # Not provided
//!
//! - A fence for the manager domain (the services that several installs
//!   share). It needs a root enrolled beforehand and someone with the
//!   authority to enroll it; neither exists.
//! - Production admission: no mark, journal, recovery, install or service
//!   effect, and no check of which other installs use the executable.
#![cfg(target_os = "linux")]

mod tests;

use std::fs::{File, TryLockError};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::file_lock::LockedFile;

const PREFIX: &str = ".";
const SUFFIX: &str = ".enclos-update";
/// The lock file's name in the private folder.
const LOCK_FILE: &str = "writer.lock";
/// The longest executable name, in bytes: the private folder's name, made
/// from it, must fit in the 255 bytes Linux allows for a name.
const MAX_NAME: usize = 255 - PREFIX.len() - SUFFIX.len();

const FOLDER_MODE: u32 = 0o700;
const LOCK_MODE: u32 = 0o600;

/// Why the fence was not taken. The protected work did not run.
#[derive(Debug, thiserror::Error)]
enum FenceError {
    #[error("the executable's name {0}; the protected work did not run")]
    Name(String),
    #[error("the executable's folder {0}; the protected work did not run")]
    Parent(String),
    #[error("the executable {0}; the protected work did not run")]
    Executable(String),
    #[error("the fence's private folder {0}; the protected work did not run")]
    Folder(String),
    #[error("the fence's lock file {0}; the protected work did not run")]
    LockFile(String),
    /// Held by another process, or by another guard in this one.
    #[error("another writer holds the fence of this executable; the protected work did not run")]
    Busy,
}

type FileId = (u64, u64);

fn id(stat: &Stat) -> FileId {
    (stat.st_dev, stat.st_ino)
}

/// What two processes must agree on to exclude each other.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetKey {
    parent: FileId,
    name: String,
}

/// An executable's place: its trusted parent folder, held open, and its name.
#[derive(Debug)]
struct WriterTarget {
    parent: OwnedFd,
    key: TargetKey,
}

impl WriterTarget {
    /// Splits `executable` on its last `/` and pins the parent folder.
    fn pin(executable: &Path) -> Result<WriterTarget, FenceError> {
        if !executable.is_absolute() {
            return Err(FenceError::Parent("is not given by absolute path".into()));
        }
        // Not `Path::file_name`, which drops a trailing `/` or `/.` and so
        // accepts a name the path does not end in.
        let bytes = executable.as_os_str().as_bytes();
        let slash = bytes.iter().rposition(|b| *b == b'/').unwrap_or(0);
        let (parent, name) = bytes.split_at(slash + 1);
        check_name(name)?;
        // `O_NOFOLLOW` would follow a link spelled `link/` or `link/.`:
        // `components` drops both endings.
        let parent: PathBuf = Path::new(std::ffi::OsStr::from_bytes(parent))
            .components()
            .collect();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = rustix::fs::open(&parent, flags, Mode::empty()).map_err(|e| {
            FenceError::Parent(format!(
                "cannot be opened as a folder, never through a link ({e})"
            ))
        })?;
        WriterTarget::at(parent, name)
    }

    /// The target `name` in the folder already open as `parent`.
    fn at(parent: OwnedFd, name: &[u8]) -> Result<WriterTarget, FenceError> {
        let name = check_name(name)?.to_owned();
        let stat = stat_of(&parent)
            .and_then(check_parent)
            .map_err(FenceError::Parent)?;
        let key = TargetKey {
            parent: id(&stat),
            name,
        };
        Ok(WriterTarget { parent, key })
    }

    fn folder_name(&self) -> String {
        format!("{PREFIX}{}{SUFFIX}", self.key.name)
    }

    /// Takes the fence, without waiting.
    fn acquire(self) -> Result<FenceGuard, FenceError> {
        self.acquire_with(|| {})
    }

    /// [`Self::acquire`], with a step for tests between taking the lock and
    /// checking that it is still the one the folders name.
    fn acquire_with(self, locked: impl FnOnce()) -> Result<FenceGuard, FenceError> {
        // Before anything is created beside it.
        self.executable()?;
        let folder_name = self.folder_name();
        let folder = open_folder(&self.parent, &folder_name).map_err(FenceError::Folder)?;
        let folder_id = stat_of(&folder)
            .and_then(check_folder)
            .map(|stat| id(&stat))
            .map_err(FenceError::Folder)?;
        let file = LockedFile::new(open_lock(&folder).map_err(FenceError::LockFile)?);
        let lock = stat_of(&*file)
            .and_then(check_lock)
            .map(|stat| id(&stat))
            .map_err(FenceError::LockFile)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(FenceError::Busy),
            Err(TryLockError::Error(e)) => {
                return Err(FenceError::LockFile(format!("cannot be locked ({e})")));
            }
        }
        locked();
        // From here a refusal drops `file`, which unlocks it.
        named(&self.parent, &folder_name)
            .and_then(check_folder)
            .and_then(|now| same(&now, folder_id))
            .map_err(FenceError::Folder)?;
        named(&folder, LOCK_FILE)
            .and_then(check_lock)
            .and_then(|now| same(&now, lock))
            .map_err(FenceError::LockFile)?;
        // One link rules out a hard link; a bind mount of the executable
        // over the lock file would still show its inode here.
        if id(&self.executable()?) == lock {
            return Err(FenceError::LockFile("is the executable itself".into()));
        }
        Ok(FenceGuard {
            target: self,
            lock,
            _file: file,
        })
    }

    fn executable(&self) -> Result<Stat, FenceError> {
        named(&self.parent, &self.key.name)
            .and_then(check_plain)
            .map_err(FenceError::Executable)
    }
}

/// The fence of one executable, held until dropped or the process ends.
#[derive(Debug)]
#[must_use = "the fence is released as soon as the guard is dropped"]
struct FenceGuard {
    target: WriterTarget,
    lock: FileId,
    _file: LockedFile,
}

/// Runs `protected` while holding the fence of `executable`; on a refusal,
/// returns it without calling `protected`.
fn fenced<T>(executable: &Path, protected: impl FnOnce(&FenceGuard) -> T) -> Result<T, FenceError> {
    let guard = WriterTarget::pin(executable)?.acquire()?;
    Ok(protected(&guard))
}

fn check_name(name: &[u8]) -> Result<&str, FenceError> {
    let refused = |why: String| Err(FenceError::Name(why));
    if name.len() > MAX_NAME {
        return refused(format!("is longer than {MAX_NAME} bytes"));
    }
    match std::str::from_utf8(name) {
        Err(_) => refused("is not UTF-8".into()),
        Ok("") => refused("is empty".into()),
        Ok("." | "..") => refused("names a folder".into()),
        Ok(name) if name.contains('/') => refused("contains a /".into()),
        Ok(name) if name.contains(char::is_control) => {
            refused("contains a control character".into())
        }
        Ok(name) => Ok(name),
    }
}

fn stat_of(fd: impl AsFd) -> Result<Stat, String> {
    rustix::fs::fstat(fd).map_err(|e| format!("cannot be read ({e})"))
}

/// What `folder` names `name` now, a link not followed.
fn named(folder: &OwnedFd, name: &str) -> Result<Stat, String> {
    rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| format!("cannot be found ({e})"))
}

fn same(now: &Stat, opened: FileId) -> Result<(), String> {
    if id(now) != opened {
        return Err("was replaced while the lock was taken".into());
    }
    Ok(())
}

fn check_owner(stat: Stat) -> Result<Stat, String> {
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err("belongs to another user".into());
    }
    Ok(stat)
}

fn check_mode(stat: Stat, mode: u32) -> Result<Stat, String> {
    let found = stat.st_mode & 0o7777;
    if found != mode {
        return Err(format!("has mode {found:04o}; it must be {mode:04o}"));
    }
    Ok(stat)
}

fn check_directory(stat: Stat) -> Result<Stat, String> {
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err("is not a folder".into());
    }
    check_owner(stat)
}

fn check_parent(stat: Stat) -> Result<Stat, String> {
    let stat = check_directory(stat)?;
    if stat.st_mode & 0o022 != 0 {
        return Err(format!(
            "can be written by group or others (mode {:04o})",
            stat.st_mode & 0o7777
        ));
    }
    Ok(stat)
}

fn check_folder(stat: Stat) -> Result<Stat, String> {
    check_mode(check_directory(stat)?, FOLDER_MODE)
}

fn check_plain(stat: Stat) -> Result<Stat, String> {
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err("is not a plain file".into());
    }
    if stat.st_nlink != 1 {
        return Err("has more than one name".into());
    }
    check_owner(stat)
}

fn check_lock(stat: Stat) -> Result<Stat, String> {
    check_mode(check_plain(stat)?, LOCK_MODE)
}

/// The private folder `name` in `parent`, created only when missing.
fn open_folder(parent: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let open = || rustix::fs::openat(parent, name, flags, Mode::empty());
    let cannot = |e: Errno| format!("cannot be opened as a folder, never through a link ({e})");
    match open() {
        Err(Errno::NOENT) => {}
        found => return found.map_err(cannot),
    }
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(FOLDER_MODE)) {
        Ok(()) => {
            let folder = open().map_err(cannot)?;
            set_mode(&folder, FOLDER_MODE)?;
            Ok(folder)
        }
        // Made meanwhile by another process: opened as found.
        Err(Errno::EXIST) => open().map_err(cannot),
        Err(e) => Err(format!("cannot be created ({e})")),
    }
}

/// The lock file in `folder`, created only when missing.
fn open_lock(folder: &OwnedFd) -> Result<File, String> {
    // Non-blocking, so that a FIFO in its place is refused, not waited on.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let open = || rustix::fs::openat(folder, LOCK_FILE, flags, Mode::empty()).map(File::from);
    let cannot = |e: Errno| format!("cannot be opened, never through a link ({e})");
    match open() {
        Err(Errno::NOENT) => {}
        found => return found.map_err(cannot),
    }
    let create = flags | OFlags::CREATE | OFlags::EXCL;
    match rustix::fs::openat(folder, LOCK_FILE, create, Mode::from_raw_mode(LOCK_MODE)) {
        Ok(fd) => {
            set_mode(&fd, LOCK_MODE)?;
            Ok(File::from(fd))
        }
        Err(Errno::EXIST) => open().map_err(cannot),
        Err(e) => Err(format!("cannot be created ({e})")),
    }
}

/// Sets the mode of an entry this process just created, past the umask.
fn set_mode(fd: &OwnedFd, mode: u32) -> Result<(), String> {
    rustix::fs::fchmod(fd, Mode::from_raw_mode(mode))
        .map_err(|e| format!("cannot be given mode {mode:04o} ({e})"))
}
