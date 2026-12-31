//! Per-install host preference. The generation guards cooperative writers only.
//! This neither authorizes an update nor excludes an updater or host rollback.

use std::fs::{File, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::coordinator::SelectedTrack;
use crate::file_lock::LockedFile;
use crate::layout::{Layout, Os};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub track: SelectedTrack,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SelectionError {
    #[error("host track selection is unsupported on this platform")]
    Unsupported,
    #[error("another writer holds the lock or the expected selection is stale")]
    Busy,
    #[error("invalid host track selection or unsafe storage")]
    Invalid,
    #[error("host track selection I/O failed")]
    Io,
    #[error("host track selection durability is unknown, read again")]
    DurabilityUnknown,
}

use SelectionError::{Busy, DurabilityUnknown, Invalid, Io, Unsupported};

/// Read without creating the directory, lock or record.
pub fn read(layout: &Layout) -> Result<Selection, SelectionError> {
    read_on(Os::current(), layout)
}

fn read_on(os: Os, layout: &Layout) -> Result<Selection, SelectionError> {
    let dir = directory(os, layout)?;
    load(&dir, &layout.host_update_selection())
}

/// Keep a confirmed selection stable through a paired update.
pub(crate) fn hold(layout: &Layout, expected: Selection) -> Result<LockedFile, SelectionError> {
    let dir = directory(Os::current(), layout)?;
    let guard = lock(&dir, &layout.host_update_selection_lock())?;
    if load(&dir, &layout.host_update_selection())? != expected {
        return Err(Busy);
    }
    Ok(guard)
}

/// Change the track only if both fields still match under the writer lock.
/// On `DurabilityUnknown`, re-read before deciding how to proceed.
pub fn compare_and_set(
    layout: &Layout,
    expected: Selection,
    desired: SelectedTrack,
) -> Result<Selection, SelectionError> {
    change(Os::current(), layout, expected, desired, |_| Ok(()))
}

fn directory(os: Os, layout: &Layout) -> Result<File, SelectionError> {
    if os != Os::Linux {
        return Err(Unsupported);
    }
    // Pin the directory for every lookup, including rename and readback.
    // Walk one component at a time so NOFOLLOW also covers ancestors.
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let mut components = layout.data().components();
    let first = components.next().ok_or(Invalid)?;
    let mut parent =
        fs::open(first.as_os_str(), flags | access, Mode::empty()).map_err(open_error)?;
    for component in components {
        parent = fs::openat(
            &parent,
            component.as_os_str(),
            flags | access,
            Mode::empty(),
        )
        .map_err(open_error)?;
    }
    let dir = File::from(
        fs::openat(parent, ".", flags | OFlags::RDONLY, Mode::empty()).map_err(open_error)?,
    );
    let meta = dir.metadata().map_err(|_| Io)?;
    // A root created under a setgid parent inherits setgid without granting group access.
    if meta.uid() != rustix::process::geteuid().as_raw()
        || !matches!(meta.mode() & 0o7777, 0o700 | 0o2700)
    {
        return Err(Invalid);
    }
    Ok(dir)
}

fn open_error(error: Errno) -> SelectionError {
    match error {
        Errno::LOOP | Errno::NOTDIR | Errno::ISDIR | Errno::NXIO | Errno::ACCESS => Invalid,
        _ => Io,
    }
}

const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

// Reject special files before opening them (even a nonblocking device open
// can have effects). Still check the opened descriptor independently.
fn checked_name<'a>(dir: &File, path: &'a Path) -> Result<&'a std::ffi::OsStr, SelectionError> {
    let name = path.file_name().ok_or(Invalid)?;
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::RegularFile => {
            Err(Invalid)
        }
        Ok(_) | Err(Errno::NOENT) => Ok(name),
        Err(error) => Err(open_error(error)),
    }
}

fn validate(file: &File, owner: u32) -> Result<(), SelectionError> {
    let meta = file.metadata().map_err(|_| Io)?;
    // A reader may still hold the previous record just after replacement.
    // That snapshot has zero links. Multiple links are never acceptable.
    if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o7777 != 0o600 || meta.nlink() > 1 {
        return Err(Invalid);
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    track: String,
    generation: u64,
}

const LIMIT: usize = 1024;

fn load(dir: &File, path: &Path) -> Result<Selection, SelectionError> {
    let file = match fs::openat(
        dir,
        checked_name(dir, path)?,
        FILE_FLAGS | OFlags::RDONLY,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => {
            return Ok(Selection {
                track: SelectedTrack::Release,
                generation: 0,
            });
        }
        Err(error) => return Err(open_error(error)),
    };
    validate(&file, rustix::process::geteuid().as_raw())?;
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Io)?;
    // Serde also accepts positional arrays for structs. Require an object.
    if bytes.len() > LIMIT || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(Invalid);
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| Invalid)?;
    if record.version != 1 || record.generation == 0 {
        return Err(Invalid);
    }
    let track = match record.track.as_str() {
        "release" => SelectedTrack::Release,
        "dev" => SelectedTrack::Dev,
        _ => return Err(Invalid),
    };
    Ok(Selection {
        track,
        generation: record.generation,
    })
}

fn lock(dir: &File, path: &Path) -> Result<LockedFile, SelectionError> {
    let flags = FILE_FLAGS | OFlags::RDWR | OFlags::CREATE;
    let file =
        File::from(fs::openat(dir, checked_name(dir, path)?, flags, PRIVATE).map_err(open_error)?);
    validate(&file, rustix::process::geteuid().as_raw())?;
    let guard = LockedFile::new(file);
    guard.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => Busy,
        TryLockError::Error(_) => Io,
    })?;
    if guard.metadata().map_err(|_| Io)?.nlink() != 1 {
        return Err(Invalid);
    }
    Ok(guard)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Create,
    Write,
    Flush,
    FileSync,
    Rename,
    DirectorySync,
    Readback,
}

fn change(
    os: Os,
    layout: &Layout,
    expected: Selection,
    desired: SelectedTrack,
    before: impl Fn(Step) -> io::Result<()>,
) -> Result<Selection, SelectionError> {
    let dir = directory(os, layout)?;
    let guard = lock(&dir, &layout.host_update_selection_lock())?;
    let path = layout.host_update_selection();
    let current = load(&dir, &path)?;
    if current != expected {
        return Err(Busy);
    }
    let sync_directory = || {
        before(Step::DirectorySync)
            .and_then(|()| dir.sync_all())
            .map_err(|_| DurabilityUnknown)
    };
    if desired == current.track {
        // A previous rename may be visible even though its directory sync failed.
        sync_directory()?;
        guard.unlock().map_err(|_| Io)?;
        return Ok(current);
    }
    let next = Selection {
        track: desired,
        generation: current.generation.checked_add(1).ok_or(Invalid)?,
    };
    let record = Record {
        version: 1,
        track: match desired {
            SelectedTrack::Release => "release",
            SelectedTrack::Dev => "dev",
        }
        .into(),
        generation: next.generation,
    };
    let bytes = serde_json::to_vec(&record).map_err(|_| Io)?;
    let nonce = getrandom::u64().map_err(|_| Io)?;
    let temp = format!(".host-update-selection-{nonce:016x}.tmp");
    let flags = FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
    before(Step::Create).map_err(|_| Io)?;
    let mut file = File::from(fs::openat(&dir, temp.as_str(), flags, PRIVATE).map_err(|_| Io)?);
    let mut publish = || -> io::Result<()> {
        validate(&file, rustix::process::geteuid().as_raw()).map_err(io::Error::other)?;
        before(Step::Write)?;
        file.write_all(&bytes)?;
        before(Step::Flush)?;
        file.flush()?;
        before(Step::FileSync)?;
        file.sync_all()?;
        before(Step::Rename)?;
        fs::renameat(
            &dir,
            temp.as_str(),
            &dir,
            path.file_name().expect("fixed selection name"),
        )?;
        Ok(())
    };
    if publish().is_err() {
        let _ = fs::unlinkat(&dir, temp.as_str(), AtFlags::empty());
        return Err(Io);
    }

    // Publication has happened. Never roll back or report a definite outcome
    // if directory persistence or verification fails.
    sync_directory()?;
    before(Step::Readback).map_err(|_| DurabilityUnknown)?;
    if load(&dir, &path) != Ok(next) {
        return Err(DurabilityUnknown);
    }
    guard.unlock().map_err(|_| DurabilityUnknown)?;
    Ok(next)
}

#[cfg(test)]
mod tests;
