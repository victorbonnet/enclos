//! Host-update writer lock: a candidate primitive for keeping a second
//! writer away while a host update's service recovery runs
//! ([`super::recovery`], whose limits say it has no writer exclusion).
//! Only `enclos update` takes it (`update::coordinator::adapters::snapshot`),
//! for the whole of a run: two updates of one install exclude each other,
//! and no other command is excluded by it yet.
//!
//! Linux only. Nothing here claims macOS behavior.
//!
//! # API
//!
//! - [`candidate_dir`]`(data)`: `<data>/host-update-recovery`, the proposed
//!   folder for this install's recovery journal and lock. A proposal, not an
//!   existing canonical updater folder; nothing creates it here.
//! - [`WriterGuard::acquire`]`(root)`: opens `root` (an existing absolute
//!   directory, not a symbolic link in any spelling, a trailing `/` or `.`
//!   included, nor a path ending in `..`, this user's, no access for group
//!   or others), opens `writer.lock` in it relative to that folder, never
//!   through a link and close-on-exec, creating it with mode 0600 only when
//!   it is missing, and checks it is a plain file with one name, this
//!   user's, mode exactly 0600. Then takes an exclusive `flock` without
//!   waiting, and checks the folder still names the same file. A lock held
//!   elsewhere is [`WriterLockError::Busy`], told apart from every other
//!   refusal.
//! - [`guarded`]`(root, protected)`: runs `protected` only once the guard is
//!   held, and releases it when `protected` returns; on any refusal,
//!   `protected` is never called.
//!
//! The guard owns the open lock file; dropping it unlocks the file before
//! closing it ([`crate::file_lock::LockedFile`]), and the process ending
//! (also by `SIGKILL`) closes it, which releases the lock unless a forked
//! child still has a copy (see Limits). The file is never written,
//! truncated, renamed or removed, and neither its contents nor a process ID
//! are read as telling who holds it: only the kernel's lock counts. An
//! existing file with the wrong type, owner, mode or link count is refused
//! as it is, never changed. The guard is not `Clone`: nested work is meant
//! to take `&WriterGuard` rather than acquire again. A second acquisition,
//! also in the same process, is `Busy`, never a wait on itself.
//!
//! # Limits
//!
//! - Advisory: only processes that take this same lock are kept away. Old
//!   installed binaries, scripts, a person's `systemctl --user`, the service
//!   manager's own restarts and jobs, and any other tool do not take it.
//! - Per install, not global. The folder is under one install's data
//!   folder, and [`crate::layout::Layout::resolve`] picks that folder from
//!   `ENCLOS_HOME` or the XDG variables, while the systemd user unit folder
//!   and the user's service manager may be shared by several installs. Two
//!   installs take two different locks and do not exclude each other
//!   (`different_folders_do_not_exclude_each_other` shows it). Spellings of
//!   one folder through linked parents reach the same file and do exclude
//!   each other; only the last component is opened without following links.
//! - The parents of `root` are not checked for ownership, and creating
//!   `root` itself (mode 0700, without a race, under a trusted parent) is
//!   left to the slice that integrates it, for Security to review.
//! - Close-on-exec keeps programs started with `exec` from holding the
//!   lock. A `fork` without `exec` would share it, and handing it to a
//!   child on purpose has no protocol here.
//! - A child forked while the guard is held has a copy of the descriptor,
//!   on the same open file description, until its `exec` closes it.
//!   Dropping the guard unlocks that description, so the copy no longer
//!   keeps the lock and a fresh acquisition right after the drop is not
//!   [`WriterLockError::Busy`] because of it. When this process ends
//!   without dropping the guard (`SIGKILL`, for instance), only the close
//!   lets go, and such a child keeps the lock until its `exec`.
//! - Releasing the lock says the holder's process let go, not that work it
//!   asked for is over: a stop or start the service manager accepted may
//!   still run after it.
//! - `flock` on a network file system may not exclude across hosts; such a
//!   folder is not supported, and not detected.
//!
//! # Wait graph
//!
//! Three kinds of statement, kept apart. Nothing below is proven acyclic:
//! the proposed order is an obligation for the slice that integrates the
//! lock, which must trace each full call graph first.
//!
//! ## Shown by the source at this revision
//!
//! Locks that exist:
//!
//! - State lock, `<data>/state.lock` ([`crate::layout::Layout::state_lock`];
//!   `src/state/sqlite/mod.rs`, `lock` / `try_lock`): `flock` polled up to a
//!   bounded wait, then refused.
//! - Per sandbox, `run/<name>.<which>.lock` (`src/engine/holder.rs`,
//!   `file_turn`): the lifecycle turn and the holder turn are waited for;
//!   the update turn never is. Its own comments give the order lifecycle →
//!   update → state → holder and argue it has no cycle (`update_turn`,
//!   `lifecycle_turn`, `holder_turn`); that argument is the source's, not
//!   checked here.
//! - Bridge, `run/app-bridge.lock` (`src/engine/bridge_service.rs`,
//!   `bridge_turn`), and the file a running bridge holds locked.
//! - Audit log (`src/audit/jsonl`): no file lock was found there, only an
//!   in-process mutex for its tip. How appends from several processes are
//!   ordered against the state lock is to verify.
//!
//! Writer families that install, remove, start or stop services (entry
//! points; not shown to be all of them):
//!
//! - `Engine::start_sandbox` → `start_sandbox_in_turn`
//!   (`src/engine/service.rs`), in the lifecycle turn, then removal and
//!   install; `install_services` takes the state lock and may take a holder
//!   turn.
//! - `Engine::stop_sandbox` (`src/engine/sandbox.rs`), in the lifecycle
//!   turn, removes services.
//! - `runtime update` (`src/engine/runtime.rs`, `update_runtime*`): update
//!   turn in the lifecycle turn, stop and restore of its services, and the
//!   lifecycle turn through step 6 and again around step 9; `put_back_paused`
//!   (`src/engine/pause.rs`).
//! - Host and sandbox pause and resume (`src/engine/pause.rs`,
//!   `pause_sandboxes` and `resume_sandboxes` start with the state lock;
//!   `resume_beside_update` takes a lifecycle turn).
//! - Session starts (`src/engine/session.rs`, `session_turn`) and
//!   `ensure_holder` (`src/engine/holder.rs`), which may install a namespace
//!   holder; `connect` may start the sandbox (`src/cli/connect.rs`).
//! - Bridge start, replace and stop (`src/engine/bridge_service.rs`), from
//!   the CLI (`src/cli/app.rs`).
//! - Requests through the bridge, indirect `Engine` callers, other enclos
//!   versions and direct systemd commands: not enumerated.
//!
//! Service shutdown needs the state lock: start and stop remove services
//! outside it on purpose, because a runtime service told to end records its
//! own end under it (`start_sandbox_in_turn`, `stop_sandbox`). And
//! `sandbox stop` cancels a `runtime update` that runs, in its lifecycle
//! turn (`stop_sandbox`, `cancel_update`), waiting for the update to end.
//!
//! ## Shown by this module's tests (Linux, local, temporary folders)
//!
//! Two holders of one folder exclude each other, in threads and in another
//! process; `Busy` comes before the protected action runs and changes no
//! file; the lock is free again after the guard is dropped, also at once
//! while a copy of its descriptor (as a forked child has) is still open,
//! after a holding process exits, and after one is killed (`SIGKILL`), the
//! lock file then still in place with its inode, mode and bytes; a lock
//! file this module created is empty, and bytes found in one (naming this
//! live process, or not text) are kept exactly and change neither a free
//! lock nor a held one into the other; a program
//! started while it was held does not keep it; a link, a wrong mode, a
//! second name, a folder, a FIFO or a relative, missing, linked or open
//! folder is refused with the protected action not run, a linked folder
//! also when spelled with a trailing `/` or `.`, or a folder spelled
//! ending in `..`; a lock file
//! this attempt created whose mode then cannot be set (an injected `fchmod`
//! failure, test builds only), or that is held by another acquisition before
//! `flock` or removed before the final name check (test-build hooks only),
//! is refused with creation provenance reported and the protected action not
//! run, while the same refusals on a pre-existing file do not claim creation.
//! Not run: a real `fchmod` failure, a `flock` OS error, a wrong owner
//! (needs another user), power loss, a network file system, any service
//! manager.
//!
//! ## Proposed, for the integrating slice
//!
//! Writer lock → lifecycle turn → update turn → state lock → holder turn.
//! Taken once, without waiting, at each overlapping writer's outermost
//! public entry, before any existing lock or visible write, and held until
//! no work it started can still write; passed down as `&WriterGuard`. Never
//! taken inside [`super::ServiceManager`] calls, under the state lock, or by
//! a service's shutdown or its end's bookkeeping: the holder waiting for
//! that service to stop would then wait on itself.
//!
//! ## Unresolved
//!
//! - Cancellation: a `runtime update` holding the writer lock and a
//!   `sandbox stop` needing it to cancel that update would refuse the stop
//!   (`Busy`) where today it cancels; that changes behavior and needs a
//!   separate safe way to signal, or a decided refusal.
//! - Sessions and holders: whether a session's start must take the lock,
//!   and so be refused during an update, is undecided.
//! - Pause and resume: whether either waits for a lifecycle turn while
//!   holding the state lock is not traced here.
//! - The bridge: a long-running service must take the lock per request,
//!   never for its lifetime; not designed.
//! - Inheritance: handing the lock to an updater child without a gap.
//! - Other installs, old binaries and noncooperating tools (see Limits).
//! - systemd jobs that go on after the holder exits (see Limits).

#[cfg(test)]
mod tests;

use std::fs::{File, TryLockError};
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::file_lock::LockedFile;

/// The proposed recovery folder's name in an install's data folder.
pub const RECOVERY_DIR: &str = "host-update-recovery";
/// The lock file's name in the recovery folder.
pub const LOCK_FILE: &str = "writer.lock";

const PRIVATE: u32 = 0o600;

/// The proposed recovery folder of the install whose data folder is
/// `data`: per install, not a host-wide or user-wide resource.
pub fn candidate_dir(data: &Path) -> PathBuf {
    data.join(RECOVERY_DIR)
}

/// Refusals report the protected operation did not run, except a refusal of
/// the folder: that one happens before any lock file is opened or created and
/// says nothing was done. When this exact acquisition created the lock file,
/// a later refusal reports that fact (`created: true`); one that comes after
/// a lock file was opened or created does not promise that file is still in
/// place: this implementation never writes, truncates, renames or removes a
/// lock file it opened or created, but a later check can find another process
/// removed or replaced the name.
#[derive(Debug, thiserror::Error)]
pub enum WriterLockError {
    /// Held elsewhere, by another process or another acquisition in this
    /// one: the protected action did not run.
    #[error(
        "the host-update writer lock {lock} {}is held, by another enclos process or by this one; the protected operation did not run (run the command again once it has ended)",
        provenance(.created)
    )]
    Busy { lock: PathBuf, created: bool },
    #[error("the host-update recovery folder {root} {why}; nothing was done")]
    Root { root: PathBuf, why: String },
    #[error(
        "the host-update writer lock {lock} {}{why}; the protected operation did not run",
        provenance(.created)
    )]
    LockFile {
        lock: PathBuf,
        created: bool,
        why: String,
    },
    #[error(
        "the host-update writer lock {lock} {}cannot be taken ({source}); the protected operation did not run",
        provenance(.created)
    )]
    Lock {
        lock: PathBuf,
        created: bool,
        source: std::io::Error,
    },
}

fn provenance(created: &bool) -> &'static str {
    if *created {
        "was newly created by this attempt, but "
    } else {
        ""
    }
}

/// The writer lock, held until dropped or the process ends. Dropping it
/// unlocks before it closes the lock file ([`LockedFile`]).
#[derive(Debug)]
#[must_use = "the lock is released as soon as the guard is dropped"]
pub struct WriterGuard {
    lock: PathBuf,
    _file: LockedFile,
}

impl WriterGuard {
    /// Takes the lock in the recovery folder `root`, without waiting, as the
    /// module says.
    pub fn acquire(root: &Path) -> Result<WriterGuard, WriterLockError> {
        let lock = root.join(LOCK_FILE);
        let dir = open_root(root)?;
        let OpenedLock { file, created } =
            open_lock(&dir).map_err(|(created, why)| WriterLockError::LockFile {
                lock: lock.clone(),
                created,
                why,
            })?;
        let refused = |why: String| WriterLockError::LockFile {
            lock: lock.clone(),
            created,
            why,
        };
        let file = LockedFile::new(file);
        let opened = check_file(&file).map_err(refused)?;
        #[cfg(test)]
        tests::run_before_try_lock(&lock);
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(WriterLockError::Busy { lock, created });
            }
            Err(TryLockError::Error(source)) => {
                return Err(WriterLockError::Lock {
                    lock,
                    created,
                    source,
                });
            }
        }
        // Locked: the folder must still name this file, else what is locked
        // is one no other process opens. Dropping `file` unlocks it, then
        // closes it.
        #[cfg(test)]
        tests::run_before_check_named(&lock);
        check_named(&dir, &opened).map_err(refused)?;
        Ok(WriterGuard { lock, _file: file })
    }

    /// The lock file's path, as given.
    pub fn lock_path(&self) -> &Path {
        &self.lock
    }
}

/// Runs `protected` while holding the lock in `root`; on a refusal,
/// returns it without calling `protected`.
pub fn guarded<T>(
    root: &Path,
    protected: impl FnOnce(&WriterGuard) -> T,
) -> Result<T, WriterLockError> {
    let guard = WriterGuard::acquire(root)?;
    Ok(protected(&guard))
}

fn open_root(root: &Path) -> Result<OwnedFd, WriterLockError> {
    let refused = |why: String| WriterLockError::Root {
        root: root.to_owned(),
        why,
    };
    if !root.is_absolute() {
        return Err(refused("is not an absolute path".into()));
    }
    // `O_NOFOLLOW` covers only the last component as spelled: Linux follows
    // a link before a trailing `/` or `/.`, so `link/` and `link/.` would
    // open its target. `components` drops trailing separators and every `.`
    // past the start, so the path opened ends with the name itself, and any
    // spelling of a link is refused like the link. A path ending in `..` (or
    // `/` alone) names no entry to open without following, and is refused.
    let Some(Component::Normal(_)) = root.components().next_back() else {
        return Err(refused("does not end in a folder's name".into()));
    };
    let named: PathBuf = root.components().collect();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = rustix::fs::open(&named, flags, Mode::empty()).map_err(|e| {
        refused(format!(
            "cannot be opened as a folder, never through a link ({e})"
        ))
    })?;
    let stat = rustix::fs::fstat(&dir).map_err(|e| refused(format!("cannot be read ({e})")))?;
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(refused("belongs to another user".into()));
    }
    if stat.st_mode & 0o077 != 0 {
        return Err(refused(format!(
            "is open to others (mode {:04o}); it must be 0700",
            stat.st_mode & 0o7777
        )));
    }
    Ok(dir)
}

struct OpenedLock {
    file: File,
    created: bool,
}

/// The lock file, opened read-only; created, mode 0600, only when missing.
fn open_lock(dir: &OwnedFd) -> Result<OpenedLock, (bool, String)> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let opened = |e: Errno| match e {
        Errno::LOOP => (false, "is a symbolic link".to_owned()),
        e => (false, format!("cannot be opened ({e})")),
    };
    match rustix::fs::openat(dir, LOCK_FILE, flags, Mode::empty()) {
        Ok(fd) => {
            return Ok(OpenedLock {
                file: File::from(fd),
                created: false,
            });
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(opened(e)),
    }
    let create = flags | OFlags::CREATE | OFlags::EXCL;
    match rustix::fs::openat(dir, LOCK_FILE, create, Mode::from_raw_mode(PRIVATE)) {
        Ok(fd) => {
            // Created here: the mode is set past the umask. An existing
            // file is never changed.
            set_private(&fd).map_err(|e| (true, format!("its mode cannot be set ({e})")))?;
            Ok(OpenedLock {
                file: File::from(fd),
                created: true,
            })
        }
        // Made meanwhile by another process, or a link: opened as found.
        Err(Errno::EXIST) => rustix::fs::openat(dir, LOCK_FILE, flags, Mode::empty())
            .map(|fd| OpenedLock {
                file: File::from(fd),
                created: false,
            })
            .map_err(opened),
        Err(e) => Err((false, format!("cannot be created ({e})"))),
    }
}

/// `fchmod` to 0600 of a file just created. In this module's tests only, a
/// failure can be injected in its place; other builds always call `fchmod`.
fn set_private(fd: &OwnedFd) -> rustix::io::Result<()> {
    #[cfg(test)]
    if let Some(e) = tests::CHMOD_FAILS.take() {
        return Err(e);
    }
    rustix::fs::fchmod(fd, Mode::from_raw_mode(PRIVATE))
}

fn check_file(file: &File) -> Result<Stat, String> {
    let stat = rustix::fs::fstat(file).map_err(|e| format!("cannot be read ({e})"))?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err("is not a plain file".into());
    }
    if stat.st_nlink != 1 {
        return Err("has more than one name".into());
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err("belongs to another user".into());
    }
    if stat.st_mode & 0o7777 != PRIVATE {
        return Err(format!(
            "has mode {:04o}; it must be 0600",
            stat.st_mode & 0o7777
        ));
    }
    Ok(stat)
}

/// That the folder still names `opened`, by one name.
fn check_named(dir: &OwnedFd, opened: &Stat) -> Result<(), String> {
    let now = match rustix::fs::statat(dir, LOCK_FILE, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(now) => now,
        Err(Errno::NOENT) => return Err("was removed while it was taken".into()),
        Err(e) => return Err(format!("cannot be read again ({e})")),
    };
    if (now.st_dev, now.st_ino) != (opened.st_dev, opened.st_ino) {
        return Err("was replaced while it was taken".into());
    }
    if now.st_nlink != 1 {
        return Err("has more than one name".into());
    }
    Ok(())
}
