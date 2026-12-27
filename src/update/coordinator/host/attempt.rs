//! The fixture's record of one host-update attempt, kept apart from the update
//! and restore journals.
//!
//! One file, [`FILE`], in the install's recovery folder. [`closed`] models
//! whether other enclos processes would have to keep off the install's
//! databases. **No enclos process asks it**: this module is compiled for tests
//! only, and an integration must define and validate its own recovery and
//! writer coordination. A record that cannot be read answers closed.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::service::writer_lock::candidate_dir;
use crate::update::coordinator::PortError;
use crate::update::coordinator::adapters::{
    MAX_JOURNAL_BYTES, file_id, hex, open_folder, refuse, remove_if_same,
};

pub(super) const FILE: &str = "host-update-attempt.json";
const VERSION: u32 = 1;

/// How far an attempt got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    /// The attempt is recorded. The binary was not replaced and no migration
    /// was started.
    Begun,
    /// The copies are complete. The binary and databases may be changed.
    Copied,
    /// The new build is kept: no file is put back from here.
    Committed,
    /// A restore began to put files back.
    Restoring,
    /// No file is left to put back, and none is put back from here.
    FilesRestored,
    /// Terminal: the new build is kept, and each service that ran was
    /// started again.
    Updated,
    /// Terminal: the old build is in place, and each service that ran was
    /// started again.
    Restored,
}

impl Phase {
    /// Whether cooperating processes would have to keep off the databases.
    pub(super) fn closes_host(self) -> bool {
        matches!(self, Phase::Begun | Phase::Copied | Phase::Restoring)
    }

    fn may_become(self, next: Phase) -> bool {
        use Phase::*;
        matches!(
            (self, next),
            (Begun, Copied | FilesRestored)
                | (Copied, Committed | Restoring)
                | (Restoring, FilesRestored)
                | (Committed, Updated)
                | (FilesRestored, Restored)
        )
    }
}

/// One file's copy: what its bytes hash to and the mode it is put back with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Copy {
    pub sha256: String,
    pub mode: u32,
}

/// The complete copies. A database that did not exist has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Copies {
    pub binary: Copy,
    pub state: Option<Copy>,
    pub probe_sources: Option<Copy>,
    pub app: Option<Copy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    version: u32,
    /// Random, for this attempt alone: never the candidate's digest.
    pub id: [u8; 32],
    folder: PathBuf,
    pub binary: PathBuf,
    /// The services that ran, in the order they are started again.
    pub units: Vec<String>,
    pub copies: Option<Copies>,
    pub phase: Phase,
}

fn encode(attempt: &Attempt) -> Result<Vec<u8>, PortError> {
    let body = serde_json::to_vec(attempt).map_err(io)?;
    serde_json::to_vec(&(attempt, hex(&Sha256::digest(&body)))).map_err(io)
}

fn io(error: impl std::fmt::Display) -> PortError {
    refuse(format!("the host-update record failed: {error}"))
}

/// The attempt record in one recovery folder.
#[derive(Debug)]
pub(super) struct AttemptFile {
    dir: File,
    folder: PathBuf,
}

impl AttemptFile {
    /// The recovery folder must be this user's, mode 0700 (special bits
    /// allowed), the same condition the restore journal has.
    pub fn open(folder: &Path) -> Result<AttemptFile, PortError> {
        let dir = open_folder(folder).map_err(io)?;
        let stat = rustix::fs::fstat(&dir).map_err(io)?;
        if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o777 != 0o700 {
            return Err(refuse(format!(
                "the recovery folder {} must be this user's with mode 0700",
                folder.display()
            )));
        }
        Ok(AttemptFile {
            dir,
            folder: folder.components().collect(),
        })
    }

    pub fn begin(&self, binary: &Path, units: Vec<String>) -> Result<Attempt, PortError> {
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(io)?;
        Ok(Attempt {
            version: VERSION,
            id,
            folder: self.folder.clone(),
            binary: binary.to_owned(),
            units,
            copies: None,
            phase: Phase::Begun,
        })
    }

    /// The record, synced before it is returned.
    pub fn load(&self) -> Result<Option<Attempt>, PortError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::openat(&self.dir, FILE, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let stat = rustix::fs::fstat(&file).map_err(io)?;
        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_nlink != 1
            || stat.st_uid != rustix::process::geteuid().as_raw()
            || stat.st_mode & 0o7777 != 0o600
        {
            return Err(io("it is not a private file of this user's"));
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let (attempt, _): (Attempt, String) =
            serde_json::from_slice(&bytes).map_err(|_| io("it is not one enclos wrote"))?;
        if attempt.version != VERSION || attempt.folder != self.folder || encode(&attempt)? != bytes
        {
            return Err(io("it is damaged, or was written for another folder"));
        }
        file.sync_all().map_err(io)?;
        sync_folder(&self.dir, Fault::LoadSync, attempt.phase)?;
        Ok(Some(attempt))
    }

    /// Records `next`. After an error, only a fresh [`AttemptFile::load`]
    /// says which phase is recorded.
    pub fn advance(&self, next: Phase) -> Result<(), PortError> {
        self.change(next, |_| {})
    }

    pub fn copied(&self, copies: Copies) -> Result<(), PortError> {
        self.change(Phase::Copied, |attempt| attempt.copies = Some(copies))
    }

    fn change(&self, next: Phase, edit: impl FnOnce(&mut Attempt)) -> Result<(), PortError> {
        let mut attempt = self.load()?.ok_or_else(|| io("it is missing"))?;
        if attempt.phase == next {
            return Ok(());
        }
        if !attempt.phase.may_become(next) {
            return Err(io(format!(
                "{next:?} cannot follow {:?}, so nothing was done",
                attempt.phase
            )));
        }
        attempt.phase = next;
        edit(&mut attempt);
        self.save(&attempt)
    }

    pub fn save(&self, attempt: &Attempt) -> Result<(), PortError> {
        let bytes = encode(attempt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(io("it would be too large"));
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io)?;
        let stage = format!(".host-update-attempt-{}.new", hex(&nonce));
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mut file = File::from(
            rustix::fs::openat(&self.dir, &stage, flags, Mode::from_raw_mode(0o600)).map_err(io)?,
        );
        let id = file_id(&rustix::fs::fstat(&file).map_err(io)?);
        let written = (|| {
            rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600)).map_err(io)?;
            file.write_all(&bytes).map_err(io)?;
            file.sync_all().map_err(io)?;
            injected(Fault::BeforeRename, attempt.phase)?;
            rustix::fs::renameat(&self.dir, &stage, &self.dir, FILE).map_err(io)
        })();
        if let Err(e) = written {
            remove_if_same(&self.dir, &stage, id);
            return Err(e);
        }
        sync_folder(&self.dir, Fault::SaveSync, attempt.phase)
    }

    /// Removes the record of an attempt that ended in `end`. After an error
    /// the record may be gone or still there.
    pub fn remove(&self, end: Phase) -> Result<(), PortError> {
        match rustix::fs::unlinkat(&self.dir, FILE, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => sync_folder(&self.dir, Fault::RemoveSync, end),
            Err(e) => Err(io(e)),
        }
    }
}

fn sync_folder(dir: &File, fault: Fault, phase: Phase) -> Result<(), PortError> {
    injected(fault, phase)?;
    dir.sync_all().map_err(io)
}

/// Why other enclos processes would have to keep off this install's
/// databases, or None when the record gives no reason to. A model for the
/// tests: it excludes no process by itself.
pub(super) fn closed(data: &Path) -> Option<String> {
    let folder = candidate_dir(data);
    match rustix::fs::statat(
        rustix::fs::CWD,
        folder.join(FILE),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Err(Errno::NOENT) => return None,
        Err(e) => return Some(io(e).what),
        Ok(_) => {}
    }
    match AttemptFile::open(&folder).and_then(|file| file.load()) {
        Ok(Some(attempt)) if attempt.phase.closes_host() => {
            Some("a host update is not finished".to_owned())
        }
        Ok(_) => None,
        Err(e) => Some(e.what),
    }
}

/// Where a test can fail a record's save, load or removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    BeforeRename,
    SaveSync,
    LoadSync,
    /// The record is already unlinked.
    RemoveSync,
}

thread_local! {
    /// Fails the next matching step once, on this thread.
    pub(super) static FAIL: std::cell::Cell<Option<(Fault, Phase)>> =
        const { std::cell::Cell::new(None) };
}

fn injected(fault: Fault, phase: Phase) -> Result<(), PortError> {
    if FAIL.get() == Some((fault, phase)) {
        FAIL.set(None);
        return Err(io(format!("injected {fault:?} failure at {phase:?}")));
    }
    Ok(())
}
