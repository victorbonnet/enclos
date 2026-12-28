//! Linux restore journal for a single cooperating updater under the install's
//! same-user update lock. Integration must hold that lock from before
//! [`RestoreJournalFile::open`] until its last use of the journal; nothing
//! here takes or checks it.
//! Integration must supply an already durable private directory and a fresh,
//! per-restore-attempt update ID (never the candidate digest) plus the
//! validated plan from independent update evidence.
//! The binary changes during restore, so its current inode cannot identify it.
//!
//! The directory is the one the update journal ([`super::JournalFile`]) works
//! in, so that a restore does not refuse, after an update's effects, a folder
//! that update was admitted with:
//!
//! - It belongs to this user, the owner has full access, and group and others
//!   have none. Special permission bits are accepted: a folder made under a
//!   setgid parent inherits that bit. The update journal admits the same
//!   special bits, and its first save, before any effect, checks whether the
//!   owner can use the folder (root can write despite a restrictive owner
//!   mode). Requiring owner access here also makes every recovery refusal
//!   happen before file effects when progress cannot be recorded.
//! - Spellings that are equal as a [`Path`] (a trailing or doubled `/`, a
//!   `.`) name the same record. A record written through one path is refused
//!   through another that differs by `..` or a symbolic link, by both
//!   journals. Integration should pass both the same path.
//!
//! Every successful sync is treated as a durability barrier, subject to the
//! filesystem and device honoring it. A later successful sync cannot detect
//! storage that lies about success or a host snapshot rolled back afterward.
//! Old binaries, direct manager commands and hostile same-user processes are
//! also outside this model. No integrated recovery or native power-loss
//! behavior has been demonstrated.
//!
//! Unrenamed staging files left by a process crash are ignored. Integration
//! owns cleanup under the same-user update lock; this journal never removes
//! staging names it did not create in its current process.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use super::restore::{RestoreJournal, RestorePhase, RestorePlan, RestoreRecord, check};
use super::{MAX_JOURNAL_BYTES, PortError, file_id, hex, open_folder, refuse, remove_if_same};

pub(in crate::update::coordinator) const ACTIVE: &str = "host-restore.json";
const PHASES: [RestorePhase; 4] = [
    RestorePhase::Stopping,
    RestorePhase::RestoringFiles,
    RestorePhase::FilesRestored,
    RestorePhase::Restored,
];

fn io(error: impl std::fmt::Display) -> PortError {
    refuse(format!("restore journal I/O failed: {error}"))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Step {
    LoadFile,
    LoadDirectory,
    Write,
    StageSync,
    Rename,
    PublishSync,
    Remove,
    RemoveSync,
}

/// The only legal bytes are the four canonical encodings of the independently
/// known plan. Comparing them directly also rejects duplicate or extra fields,
/// alternate JSON spellings, unknown versions and damaged phase names.
pub struct RestoreJournalFile {
    dir: File,
    folder: PathBuf,
    archive: String,
    plan: RestorePlan,
    encodings: Vec<Vec<u8>>,
    #[cfg(test)]
    trace: std::cell::RefCell<Vec<Step>>,
    #[cfg(test)]
    synced: std::cell::RefCell<Vec<Step>>,
    /// Which file each entry of `synced` reached.
    #[cfg(test)]
    synced_files: std::cell::RefCell<Vec<super::FileId>>,
    #[cfg(test)]
    fail: std::cell::Cell<Option<Step>>,
    #[cfg(test)]
    pub(super) interrupt: std::cell::Cell<Option<(RestorePhase, bool)>>,
}

impl RestoreJournalFile {
    pub fn open(folder: &Path, update: [u8; 32], plan: &RestorePlan) -> Result<Self, PortError> {
        check(plan).map_err(refuse)?;
        if !folder.is_absolute() || update == [0; 32] {
            return Err(refuse("missing restore identity or absolute directory"));
        }
        let dir = open_folder(folder).map_err(io)?;
        private_directory(&dir)?;
        let id = hex(&update);
        // One spelling for all equal paths, as the update journal compares
        // them. Only the record uses it: the folder is opened as it was given.
        let identity: PathBuf = folder.components().collect();
        let mut encodings = Vec::new();
        for phase in PHASES {
            let record = RestoreRecord::new(plan, phase);
            let payload = ("enclos-restore-v1", &identity, &id, record);
            let checksum = hex(&Sha256::digest(serde_json::to_vec(&payload).map_err(io)?));
            let bytes = serde_json::to_vec(&(payload, checksum)).map_err(io)?;
            if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                return Err(refuse("restore record exceeds journal limit"));
            }
            encodings.push(bytes);
        }
        Ok(Self {
            dir,
            folder: folder.to_owned(),
            archive: format!("host-restored-{id}.json"),
            plan: plan.clone(),
            encodings,
            #[cfg(test)]
            trace: Default::default(),
            #[cfg(test)]
            synced: Default::default(),
            #[cfg(test)]
            synced_files: Default::default(),
            #[cfg(test)]
            fail: Default::default(),
            #[cfg(test)]
            interrupt: Default::default(),
        })
    }

    fn before(&self, step: Step) -> Result<(), PortError> {
        #[cfg(test)]
        {
            self.trace.borrow_mut().push(step);
            if self.fail.get() == Some(step) {
                return Err(io(format!("injected {step:?} failure")));
            }
        }
        let _ = step;
        Ok(())
    }

    fn sync(&self, file: &File, step: Step) -> Result<(), PortError> {
        self.before(step)?;
        file.sync_all().map_err(io)?;
        #[cfg(test)]
        {
            self.synced.borrow_mut().push(step);
            let id = file_id(&fs::fstat(file).map_err(io)?);
            self.synced_files.borrow_mut().push(id);
        }
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Option<(File, usize)>, PortError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match fs::openat(&self.dir, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        private_file(&file)?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let index = self
            .encodings
            .iter()
            .position(|expected| bytes == *expected)
            .ok_or_else(|| refuse("invalid restore journal or mismatched update identity"))?;
        Ok(Some((file, index)))
    }

    // Both names can exist during rotation, but must then agree exactly.
    fn visible(&self) -> Result<(Option<usize>, bool), PortError> {
        let named = open_folder(&self.folder).map_err(io)?;
        if private_directory(&named)? != file_id(&fs::fstat(&self.dir).map_err(io)?) {
            return Err(refuse("restore directory changed since opening"));
        }
        let active = self.read(ACTIVE)?;
        let archive = self.read(&self.archive)?;
        if let Some((_, index)) = &archive
            && (*index != PHASES.len() - 1 || active.as_ref().is_some_and(|(_, i)| i != index))
        {
            return Err(refuse("ambiguous restore journal"));
        }
        for (file, _) in active.iter().chain(&archive) {
            self.sync(file, Step::LoadFile)?;
        }
        if active.is_some() || archive.is_some() {
            self.sync(&self.dir, Step::LoadDirectory)?;
        }
        Ok((active.map(|(_, i)| i), archive.is_some()))
    }

    fn publish(&self, name: &str, bytes: &[u8]) -> Result<(), PortError> {
        // An interrupted staging file is never a journal candidate.
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(io)?;
        let stage = format!(".host-restore-{}.new", hex(&nonce));
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mut file = File::from(
            fs::openat(&self.dir, &stage, flags, Mode::from_raw_mode(0o600)).map_err(io)?,
        );
        let id = file_id(&fs::fstat(&file).map_err(io)?);
        let result = (|| {
            private_file(&file)?;
            self.before(Step::Write)?;
            file.write_all(bytes).map_err(io)?;
            self.sync(&file, Step::StageSync)?;
            self.before(Step::Rename)?;
            fs::renameat(&self.dir, &stage, &self.dir, name).map_err(io)
        })();
        if let Err(error) = result {
            remove_if_same(&self.dir, &stage, id);
            return Err(error);
        }
        self.sync(&self.dir, Step::PublishSync)
    }

    /// Retain the terminal record by update ID. Retry after either failed
    /// directory sync revalidates and syncs every surviving name first.
    pub fn rotate(&self) -> Result<(), PortError> {
        let (active, archived) = self.visible()?;
        match active {
            None if archived => return Ok(()),
            Some(i) if PHASES[i] == RestorePhase::Restored => {
                if !archived {
                    self.publish(&self.archive, &self.encodings[i])?;
                }
            }
            _ => return Err(refuse("no terminal restore record to rotate")),
        }
        self.before(Step::Remove)?;
        fs::unlinkat(&self.dir, ACTIVE, AtFlags::empty()).map_err(io)?;
        self.sync(&self.dir, Step::RemoveSync)
    }
}

pub(super) fn private_directory(dir: &File) -> Result<super::FileId, PortError> {
    let stat = fs::fstat(dir).map_err(io)?;
    // Match the update journal's private mode and allow its special bits.
    // Requiring full owner access ensures later phases can be recorded before
    // any recovery file effect begins.
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o777 != 0o700 {
        return Err(refuse(
            "restore directory must belong to this user with mode 0700 (special bits allowed)",
        ));
    }
    Ok(file_id(&stat))
}

pub(super) fn private_file(file: &File) -> Result<(), PortError> {
    let stat = fs::fstat(file).map_err(io)?;
    if !FileType::from_raw_mode(stat.st_mode).is_file()
        || stat.st_nlink != 1
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o7777 != 0o600
    {
        return Err(refuse(
            "expected a single private restore file owned by this user (0600)",
        ));
    }
    Ok(())
}

impl RestoreJournal for RestoreJournalFile {
    fn load(&self) -> Result<Option<RestoreRecord>, PortError> {
        let (active, archived) = self.visible()?;
        let phase = active
            .map(|i| PHASES[i])
            .or(archived.then_some(RestorePhase::Restored));
        Ok(phase.map(|p| RestoreRecord::new(&self.plan, p)))
    }

    fn save(&self, record: &RestoreRecord) -> Result<(), PortError> {
        let (active, archived) = self.visible()?;
        let next = active.map_or(0, |i| i + 1);
        if archived
            || PHASES.get(next) != Some(&record.phase)
            || *record != RestoreRecord::new(&self.plan, record.phase)
        {
            return Err(refuse("invalid restore plan or phase transition"));
        }
        #[cfg(test)]
        if let Some((phase, after_rename)) = self.interrupt.get()
            && phase == record.phase
        {
            self.fail.set(Some(if after_rename {
                Step::PublishSync
            } else {
                Step::Rename
            }));
        }
        self.publish(ACTIVE, &self.encodings[next])?;
        // Confirm the named record through the same barriers as a resume
        // before allowing the next effect or reporting terminal success.
        if self.load()?.as_ref() != Some(record) {
            return Err(refuse("restore publication not confirmed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
