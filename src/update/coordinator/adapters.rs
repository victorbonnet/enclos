//! Production adapters for the coordinator's ports.
//!
//! - [`JournalFile`] keeps the coordinator's [`Record`] in one file of the
//!   install's own private folder, bound to that folder and to the installed
//!   binary, and returns from a save only once the new record is written,
//!   flushed, moved over the old one and its folder synced. A record it
//!   could not load back, or one whose update could outgrow the file, is
//!   refused before the file is touched.
//! - [`BinaryInstaller`] installs the checked bytes of a [`Verified`], and
//!   nothing else: never a path, an archive or a download.
//! - [`UnitServices`] maps the coordinator's [`Services`] onto
//!   [`UpdateUnits`], the two operations an update needs from the service
//!   manager. No implementation of [`UpdateUnits`] is provided here (see its
//!   documentation).
//!
//! No production caller passes any of them to the coordinator's
//! [`super::run`]; outside tests only the Linux `snapshot` module, which
//! `enclos update` calls, constructs one ([`BinaryInstaller`]). `run`
//! constructs and uses [`super::ProductionVerifier`]; its one production
//! caller, [`super::inert::check`], passes its own inert ports, none of
//! these.
//! "Durable" here means what `fsync` of the file and of its folder gives on
//! Linux. This module claims nothing about power loss, macOS, two processes
//! saving at once (there is no lock), restoring the old binary, or an
//! end-to-end update.
//!
//! The separate Linux `snapshot` module takes the per-install writer lock,
//! prepares durably, installs, starts, checks that the services serve and
//! recovers an interrupted transaction, for the hidden `enclos update`. Its
//! journal uses the same active name with a distinct encoding. Neither coordinator resumes the
//! other's transaction. The verification-only CLI still uses inert ports.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Installer, Journal, PortError, Record, Services, Verified};
use crate::runtime::home::wide;
use crate::service::ServiceLabel;

pub mod restore;
pub mod restore_journal;
#[cfg(target_os = "linux")]
pub mod snapshot;

/// The journal's name in the install's private folder.
pub const JOURNAL_FILE: &str = "host-update.json";

/// The name a save stages the next record under, before it replaces
/// [`JOURNAL_FILE`].
pub const TEMP_FILE: &str = "host-update.json.new";

/// The most a journal holds; a larger file is not one enclos wrote.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

/// The only journal format this module writes and reads.
/// [`Record::installing`] adds no field to it (see [`Envelope`]).
const VERSION: u32 = 1;

/// The point after the staged record is synced and before the rename, where
/// a test can halt a save or fail its rename.
pub(crate) const HALT_BEFORE_RENAME: &str = "staged, before the rename";

/// The point after the rename and before the folder sync, where a test can
/// halt a save or fail its folder sync.
pub(crate) const HALT_BEFORE_FOLDER_SYNC: &str = "renamed, before the folder sync";

fn refuse(what: impl Into<String>) -> PortError {
    PortError { what: what.into() }
}

/// The device and inode of a file, compared to tell whether an entry is
/// still the one written.
type FileId = (i128, i128);

fn file_id(stat: &Stat) -> FileId {
    (wide(stat.st_dev), wide(stat.st_ino))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Why `path` could not be opened as a folder: a link is named as one.
fn not_a_folder(path: &Path, e: Errno) -> String {
    match rustix::fs::statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_symlink() => {
            "it is a symbolic link, which is never followed".to_owned()
        }
        Ok(stat) if !FileType::from_raw_mode(stat.st_mode).is_dir() => {
            "it is not a folder".to_owned()
        }
        _ => format!("it cannot be opened ({e})"),
    }
}

/// Opens the folder `path` without following a link at its name.
fn open_folder(path: &Path) -> Result<File, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(CWD, path, flags, Mode::empty())
        .map(File::from)
        .map_err(|e| not_a_folder(path, e))
}

/// Removes `name` from `dir` only while it is still the entry `id`.
fn remove_if_same(dir: &File, name: &str, id: FileId) {
    if let Ok(stat) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
        && file_id(&stat) == id
    {
        let _ = rustix::fs::unlinkat(dir, name, AtFlags::empty());
    }
}

/// The installed binary as it is at one moment: where it is, which file it
/// is, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BinaryIdentity {
    path: PathBuf,
    device: u64,
    inode: u64,
    size: u64,
    modified_ns: i64,
    sha256: String,
}

/// Opens the binary at `path` without following a link at its name and
/// refuses unless it is a plain file of this user's.
fn open_binary(path: &Path) -> Result<(File, Stat), PortError> {
    let cannot = |why: String| refuse(format!("the installed binary {}: {why}", path.display()));
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(CWD, path, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Err(cannot("it does not exist".to_owned())),
        Err(Errno::LOOP) => {
            return Err(cannot(
                "it is a symbolic link, which is never followed".to_owned(),
            ));
        }
        Err(e) => return Err(cannot(format!("it cannot be opened ({e})"))),
    };
    let stat =
        rustix::fs::fstat(&file).map_err(|e| cannot(format!("it cannot be looked at ({e})")))?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(cannot("it is not a plain file".to_owned()));
    }
    let me = rustix::process::geteuid().as_raw();
    if stat.st_uid != me {
        return Err(cannot(format!(
            "it belongs to user id {}, not to this user ({me})",
            stat.st_uid
        )));
    }
    Ok((file, stat))
}

/// The identity of the binary at `path` now: its device, inode, size and
/// modification time from the file opened without following a link, and
/// the SHA-256 of its bytes read through that same handle, no further than
/// the size it had when looked at.
fn identify(path: &Path) -> Result<BinaryIdentity, PortError> {
    let cannot = |why: String| refuse(format!("the installed binary {}: {why}", path.display()));
    let (file, stat) = open_binary(path)?;
    let size = u64::try_from(stat.st_size)
        .map_err(|_| cannot(format!("its size {} is not a size", stat.st_size)))?;
    let mut hasher = Sha256::new();
    let mut reader = file.take(size);
    let mut read = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|e| cannot(format!("it cannot be read ({e})")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        read += n as u64;
    }
    if read != size {
        return Err(cannot(format!(
            "it changed while it was read ({read} of {size} bytes)"
        )));
    }
    let number = |what: &str, value: i128| {
        u64::try_from(value).map_err(|_| cannot(format!("its {what} {value} is not a number")))
    };
    let modified = wide(stat.st_mtime)
        .checked_mul(1_000_000_000)
        .and_then(|ns| ns.checked_add(wide(stat.st_mtime_nsec)))
        .and_then(|ns| i64::try_from(ns).ok())
        .ok_or_else(|| cannot("its modification time is out of range".to_owned()))?;
    Ok(BinaryIdentity {
        path: path.to_owned(),
        device: number("device", wide(stat.st_dev))?,
        inode: number("inode", wide(stat.st_ino))?,
        size,
        modified_ns: modified,
        sha256: hex(&hasher.finalize()),
    })
}

/// What [`JournalFile`] writes: fields in this order, compact, nothing
/// else. The record holds no [`Record::installing`] field (it is not
/// serialized): a load infers it from the fields written, see
/// [`Record::may_have_reached_installer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    folder: PathBuf,
    binary: BinaryIdentity,
    record: Record,
    checksum: String,
}

impl Envelope {
    /// The lowercase hex SHA-256 of the compact encoding of this envelope
    /// with an empty checksum.
    fn checksum(&self) -> Result<String, String> {
        let mut unsigned = self.clone();
        unsigned.checksum = String::new();
        let bytes = serde_json::to_vec(&unsigned)
            .map_err(|_| "the record cannot be written as JSON".to_owned())?;
        Ok(hex(&Sha256::digest(&bytes)))
    }

    /// The exact bytes of this envelope, checksum included.
    fn encode(mut self) -> Result<Vec<u8>, String> {
        self.checksum = self.checksum()?;
        serde_json::to_vec(&self).map_err(|_| "the record cannot be written as JSON".to_owned())
    }

    /// The envelope `bytes` hold, when they are exactly what
    /// [`Envelope::encode`] writes: re-encoding must give the same bytes,
    /// so an unknown or repeated field, whitespace or another spelling is
    /// refused, and the version and checksum must match.
    ///
    /// The record comes back with [`Record::installing`] false, as nothing
    /// in the bytes says otherwise; [`JournalFile::load`] infers it.
    fn decode(bytes: &[u8]) -> Result<Envelope, String> {
        // Not the parser's words, which can quote what the file holds.
        let envelope: Envelope = serde_json::from_slice(bytes)
            .map_err(|_| "it is not a journal enclos wrote".to_owned())?;
        let again = serde_json::to_vec(&envelope)
            .map_err(|_| "it is not a journal enclos wrote".to_owned())?;
        if again != bytes {
            return Err("it is not in the exact form enclos writes".to_owned());
        }
        if envelope.version != VERSION {
            return Err(format!("it is version {}, not {VERSION}", envelope.version));
        }
        if envelope.checksum()? != envelope.checksum {
            return Err("its checksum does not match what it holds".to_owned());
        }
        Ok(envelope)
    }
}

/// The coordinator's journal, one file in the install's own private folder.
///
/// The file is bound to that folder and to the installed binary: each save
/// records the folder and the binary's identity at that moment (device,
/// inode, size, modification time and SHA-256), and each load checks them,
/// so a copy of the journal in another install's folder, a journal written
/// for another binary, or one that says this update installed a binary that
/// is no longer the one in place is refused rather than obeyed.
///
/// A save writes the record to [`TEMP_FILE`] with `O_EXCL`, syncs it,
/// renames it over [`JOURNAL_FILE`] and syncs the folder, and returns `Ok`
/// only then: the file is the old record or the new one, never a mixture, and
/// a record the coordinator saved before an effect is the one a resumed run
/// loads. A save that fails after the rename may leave either record as the
/// one found later (see [`JournalFile::save`]). A refused load leaves the
/// file exactly as it was.
///
/// A file holds at most [`MAX_JOURNAL_BYTES`]. A save refuses, before it
/// touches the folder, a record it could not load back and a record whose
/// update could need a larger one once every unit is stopped, so the
/// coordinator's first save, made before any effect, refuses an update the
/// journal could not follow to its end.
pub struct JournalFile {
    dir: File,
    dir_path: PathBuf,
    binary: PathBuf,
    #[cfg(test)]
    halt: Option<&'static str>,
    #[cfg(test)]
    fail: Option<(&'static str, SaveFailsWhen)>,
}

/// Which records a test makes a save fail for (see
/// [`JournalFile::fail_saves_at`]).
#[cfg(test)]
type SaveFailsWhen = fn(&Record) -> bool;

impl JournalFile {
    /// `folder` is the install's own private folder; `binary` is the
    /// installed binary this journal belongs to.
    ///
    /// Both must be absolute. `folder` is created with mode 0700 when
    /// missing, and refused when it is a symbolic link, not a folder, not
    /// this user's, or open to group or others in any way: 0600 for the file
    /// in a 0700 folder is the tightest permission the running user allows,
    /// which is root's alone when enclos runs as root. `binary` must be a
    /// plain file of this user's; its identity is checked again on every
    /// load and every save.
    pub fn open(folder: &Path, binary: PathBuf) -> Result<JournalFile, PortError> {
        let cannot = |why: String| {
            refuse(format!(
                "the update journal folder {}: {why}",
                folder.display()
            ))
        };
        if !folder.is_absolute() {
            return Err(cannot("it is not an absolute path".to_owned()));
        }
        if !binary.is_absolute() {
            return Err(refuse(format!(
                "the installed binary {}: it is not an absolute path",
                binary.display()
            )));
        }
        match rustix::fs::mkdirat(CWD, folder, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(cannot(format!("it cannot be created ({e})"))),
        }
        let dir = open_folder(folder).map_err(cannot)?;
        let stat =
            rustix::fs::fstat(&dir).map_err(|e| cannot(format!("it cannot be looked at ({e})")))?;
        let me = rustix::process::geteuid().as_raw();
        if stat.st_uid != me {
            return Err(cannot(format!(
                "it belongs to user id {}, not to this user ({me})",
                stat.st_uid
            )));
        }
        if stat.st_mode & 0o077 != 0 {
            return Err(cannot(format!(
                "its mode is {:04o}, so group or others have access; only this user may",
                stat.st_mode & 0o7777
            )));
        }
        open_binary(&binary)?;
        Ok(JournalFile {
            dir,
            dir_path: folder.to_owned(),
            binary,
            #[cfg(test)]
            halt: None,
            #[cfg(test)]
            fail: None,
        })
    }

    /// Makes the next save stop at `step`, one of [`HALT_BEFORE_RENAME`]
    /// and [`HALT_BEFORE_FOLDER_SYNC`], as a killed process would: no
    /// cleanup and no undo.
    #[cfg(test)]
    pub(crate) fn halt_at(&mut self, step: &'static str) {
        assert!(
            [HALT_BEFORE_RENAME, HALT_BEFORE_FOLDER_SYNC].contains(&step),
            "no halt point named {step:?}"
        );
        self.halt = Some(step);
    }

    #[cfg(test)]
    fn halted(&self, step: &'static str) -> Result<(), PortError> {
        match self.halt {
            Some(halt) if halt == step => Err(refuse(format!("halted {step}"))),
            _ => Ok(()),
        }
    }

    /// Makes every later save of a record for which `when` holds fail at
    /// `step` as an I/O error would, through the save's own error handling:
    /// at [`HALT_BEFORE_RENAME`] the rename fails, so the staged file is
    /// removed and the previous record stays; at
    /// [`HALT_BEFORE_FOLDER_SYNC`] the folder sync fails after the new
    /// record replaced the old one.
    #[cfg(test)]
    pub(crate) fn fail_saves_at(&mut self, step: &'static str, when: SaveFailsWhen) {
        assert!(
            [HALT_BEFORE_RENAME, HALT_BEFORE_FOLDER_SYNC].contains(&step),
            "no failure point named {step:?}"
        );
        self.fail = Some((step, when));
    }

    /// The failure a test asked for at `step` when saving `record`; always
    /// `Ok` outside tests.
    fn injected(&self, step: &'static str, record: &Record) -> Result<(), Errno> {
        #[cfg(test)]
        if let Some((at, when)) = self.fail
            && at == step
            && when(record)
        {
            return Err(Errno::IO);
        }
        let _ = (step, record);
        Ok(())
    }

    fn unreadable(&self, why: impl std::fmt::Display) -> PortError {
        refuse(format!(
            "the update journal {}: {why}",
            self.dir_path.join(JOURNAL_FILE).display()
        ))
    }

    fn unwritable(&self, why: impl std::fmt::Display) -> PortError {
        refuse(format!(
            "the update journal {} cannot be saved: {why}",
            self.dir_path.join(JOURNAL_FILE).display()
        ))
    }

    /// The journal's bytes, read relative to the folder without following a
    /// link: None when there is none. Anything but a plain file of this
    /// user's with mode 0600 and at most [`MAX_JOURNAL_BYTES`] is refused.
    fn read(&self) -> Result<Option<Vec<u8>>, PortError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::openat(&self.dir, JOURNAL_FILE, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err(self.unreadable("it is a symbolic link, which is never followed"));
            }
            Err(e) => return Err(self.unreadable(format!("it cannot be opened ({e})"))),
        };
        let stat = rustix::fs::fstat(&file)
            .map_err(|e| self.unreadable(format!("it cannot be looked at ({e})")))?;
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(self.unreadable("it is not a plain file"));
        }
        let me = rustix::process::geteuid().as_raw();
        if stat.st_uid != me {
            return Err(self.unreadable(format!(
                "it belongs to user id {}, not to this user ({me})",
                stat.st_uid
            )));
        }
        if stat.st_mode & 0o7777 != 0o600 {
            return Err(self.unreadable(format!(
                "its mode is {:04o}, not 0600",
                stat.st_mode & 0o7777
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| self.unreadable(format!("it cannot be read ({e})")))?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(self.unreadable(format!("it is larger than {MAX_JOURNAL_BYTES} bytes")));
        }
        Ok(Some(bytes))
    }

    /// Refuses `record`, whose encoding is `bytes`, unless this journal can
    /// hold it and every later record of the same update, and a load would
    /// read `bytes` back. It changes nothing on disk.
    ///
    /// The coordinator saves an update's first record before its first
    /// effect, and only that record's stopped units and installed flag, and
    /// the binary's identity, change afterwards: refusing here an update
    /// whose largest record would not fit makes the update refused before
    /// anything is done, rather than stranded later by a record too large
    /// to save.
    fn admit(&self, record: &Record, bytes: &[u8]) -> Result<(), PortError> {
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(self.unwritable(format!(
                "the record is {} bytes, more than the {MAX_JOURNAL_BYTES} a journal may hold, so the previous record is kept as it was",
                bytes.len()
            )));
        }
        let largest = self.largest(record).map_err(|why| self.unwritable(why))?;
        if largest > MAX_JOURNAL_BYTES {
            return Err(self.unwritable(format!(
                "with all {} of its units stopped, this update's record could take {largest} bytes, more than the {MAX_JOURNAL_BYTES} a journal may hold, so the update is refused before it starts and the previous record is kept as it was",
                record.units.len()
            )));
        }
        Envelope::decode(bytes).map_err(|why| {
            self.unwritable(format!(
                "the record would not read back ({why}), so the previous record is kept as it was"
            ))
        })?;
        Ok(())
    }

    /// The most bytes any record of the update `record` belongs to can take
    /// in this journal: the same source, digest and units, every unit
    /// stopped, installed or not, and the binary's identity with every
    /// number at its longest. The checksum is always 64 hex digits.
    /// [`Record::installing`] is not written, so it takes no bytes.
    ///
    /// The stopped units are those `record` already lists, kept as they are
    /// (a loaded record may list a unit outside `units`, or one twice), then
    /// each unit of `units` not among them, in order: the coordinator keeps
    /// what a record says is stopped and appends only a unit not yet listed.
    fn largest(&self, record: &Record) -> Result<u64, String> {
        let mut stopped = record.stopped.clone();
        for unit in &record.units {
            if !stopped.contains(unit) {
                stopped.push(unit.clone());
            }
        }
        let mut most = 0;
        for installed in [false, true] {
            let envelope = Envelope {
                version: VERSION,
                folder: self.dir_path.clone(),
                binary: BinaryIdentity {
                    path: self.binary.clone(),
                    device: u64::MAX,
                    inode: u64::MAX,
                    size: u64::MAX,
                    modified_ns: i64::MIN,
                    sha256: "0".repeat(64),
                },
                record: Record {
                    source: record.source.clone(),
                    digest: record.digest.clone(),
                    units: record.units.clone(),
                    stopped: stopped.clone(),
                    installing: false,
                    installed,
                },
                checksum: "0".repeat(64),
            };
            let len = serde_json::to_vec(&envelope)
                .map_err(|_| "the record cannot be written as JSON".to_owned())?
                .len();
            most = most.max(len as u64);
        }
        Ok(most)
    }

    /// Removes a [`TEMP_FILE`] a crashed save left, when it is a plain file
    /// of this user's with mode 0600; anything else there is refused and
    /// kept.
    fn remove_leftover(&self) -> Result<(), PortError> {
        let stat = match rustix::fs::statat(&self.dir, TEMP_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => {
                return Err(self.unwritable(format!("{TEMP_FILE} cannot be looked at ({e})")));
            }
        };
        let me = rustix::process::geteuid().as_raw();
        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != me
            || stat.st_mode & 0o7777 != 0o600
        {
            return Err(self.unwritable(format!(
                "{TEMP_FILE} is there and is not a record a save of this user's staged, so it is kept as it is"
            )));
        }
        match rustix::fs::unlinkat(&self.dir, TEMP_FILE, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => {
                Err(self.unwritable(format!("the leftover {TEMP_FILE} cannot be removed ({e})")))
            }
        }
    }
}

impl Journal for JournalFile {
    /// The last record saved, or None.
    ///
    /// The file holds no [`Record::installing`]: once every check below
    /// passes, it is set as [`Record::may_have_reached_installer`] says, so
    /// a record that lists every unit as stopped and is not installed is
    /// read as an install that may have started, whichever run wrote it.
    ///
    /// Refused, leaving the file as it is: a file that is not exactly what
    /// [`JournalFile`] writes (form, version or checksum), one recorded for
    /// another folder or another binary path, and one that says the update
    /// installed the binary (`installed: true`) when the binary in place is
    /// no longer that file: it is stale or was replaced, and is not obeyed.
    ///
    /// When the record says nothing was installed yet, a binary that is not
    /// the one recorded is accepted: the process may have died between the
    /// installer's rename and the save that records the install, and the
    /// coordinator then has a resumed run install the same checked bytes
    /// again. That run verifies the candidate before any effect, so going on
    /// cannot install bytes that were not checked.
    fn load(&self) -> Result<Option<Record>, PortError> {
        let Some(bytes) = self.read()? else {
            return Ok(None);
        };
        let envelope = Envelope::decode(&bytes).map_err(|why| self.unreadable(why))?;
        if envelope.folder != self.dir_path {
            return Err(self.unreadable(format!(
                "it was written for another install's folder, {}",
                envelope.folder.display()
            )));
        }
        let largest = self
            .largest(&envelope.record)
            .map_err(|why| self.unreadable(why))?;
        if largest > MAX_JOURNAL_BYTES {
            return Err(self.unreadable(format!(
                "with all {} of its units stopped, this update's record could take {largest} bytes, more than the {MAX_JOURNAL_BYTES} a journal may hold",
                envelope.record.units.len()
            )));
        }
        if envelope.binary.path != self.binary {
            return Err(self.unreadable(format!(
                "it was written for another binary, {}",
                envelope.binary.path.display()
            )));
        }
        let now = identify(&self.binary)?;
        if envelope.record.installed && now != envelope.binary {
            return Err(self.unreadable(format!(
                "it says this update installed {}, and the binary there now is not that file",
                self.binary.display()
            )));
        }
        let mut record = envelope.record;
        record.installing = record.may_have_reached_installer();
        Ok(Some(record))
    }

    /// Returns `Ok` only once `record` is durable: written to [`TEMP_FILE`]
    /// and synced, renamed over [`JOURNAL_FILE`], and the folder synced.
    ///
    /// An error does not always leave the previous record in place:
    ///
    /// - Before the rename (staging, writing, syncing the staged file, or
    ///   the rename itself), [`JOURNAL_FILE`] is still the previous record.
    ///   The staged file is removed while it is still the one written (one
    ///   that cannot be looked at is left, and no load reads it).
    /// - After the rename, when the folder sync fails, [`JOURNAL_FILE`]
    ///   already holds the new record and a load in this state returns it,
    ///   but the rename is not known to be durable: after a crash either the
    ///   previous or the new record may be found. The caller must treat
    ///   either as possible.
    ///
    /// Before it touches the folder, the save refuses a record the journal
    /// could not load back (see [`JournalFile::admit`]), or one whose update
    /// could later need a record larger than [`MAX_JOURNAL_BYTES`]; the
    /// previous record and any leftover staged file are then kept as they
    /// were.
    fn save(&self, record: &Record) -> Result<(), PortError> {
        let bytes = Envelope {
            version: VERSION,
            folder: self.dir_path.clone(),
            binary: identify(&self.binary)?,
            record: record.clone(),
            checksum: String::new(),
        }
        .encode()
        .map_err(|why| self.unwritable(why))?;
        self.admit(record, &bytes)?;
        self.remove_leftover()?;

        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(
            rustix::fs::openat(&self.dir, TEMP_FILE, flags, Mode::from_raw_mode(0o600))
                .map_err(|e| self.unwritable(format!("{TEMP_FILE} cannot be created ({e})")))?,
        );
        let id = match rustix::fs::fstat(&file) {
            Ok(stat) => file_id(&stat),
            Err(e) => {
                return Err(self.unwritable(format!(
                    "{TEMP_FILE} cannot be looked at ({e}), and is left in place"
                )));
            }
        };
        // Exactly 0600 whatever the umask, as a load requires.
        let staged = rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600))
            .map_err(std::io::Error::from)
            .and_then(|()| file.write_all(&bytes))
            .and_then(|()| file.sync_all());
        if let Err(e) = staged {
            remove_if_same(&self.dir, TEMP_FILE, id);
            return Err(self.unwritable(format!("{TEMP_FILE} cannot be written ({e})")));
        }
        drop(file);

        #[cfg(test)]
        self.halted(HALT_BEFORE_RENAME)?;
        let renamed = self
            .injected(HALT_BEFORE_RENAME, record)
            .and_then(|()| rustix::fs::renameat(&self.dir, TEMP_FILE, &self.dir, JOURNAL_FILE));
        if let Err(e) = renamed {
            remove_if_same(&self.dir, TEMP_FILE, id);
            return Err(self.unwritable(format!(
                "{TEMP_FILE} cannot replace the previous record ({e})"
            )));
        }

        #[cfg(test)]
        self.halted(HALT_BEFORE_FOLDER_SYNC)?;
        let synced = self
            .injected(HALT_BEFORE_FOLDER_SYNC, record)
            .map_err(std::io::Error::from)
            .and_then(|()| self.dir.sync_all());
        synced.map_err(|e| {
            self.unwritable(format!(
                "the new record replaced the old one, but its folder cannot be synced ({e}): a crash could bring the old one back"
            ))
        })
    }

    /// Removes [`JOURNAL_FILE`] and any leftover [`TEMP_FILE`], then syncs
    /// the folder. Nothing there is not an error.
    fn clear(&self) -> Result<(), PortError> {
        for name in [JOURNAL_FILE, TEMP_FILE] {
            match rustix::fs::unlinkat(&self.dir, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => {
                    return Err(refuse(format!(
                        "the update journal {} cannot be removed ({e})",
                        self.dir_path.join(name).display()
                    )));
                }
            }
        }
        self.dir.sync_all().map_err(|e| {
            refuse(format!(
                "the update journal was removed, but its folder {} cannot be synced ({e}): a crash could bring it back",
                self.dir_path.display()
            ))
        })
    }
}

/// Numbers the installer's staging files within one process.
static STAGING: AtomicU64 = AtomicU64::new(0);

/// Installs the checked bytes of a [`Verified`] at the installed binary's
/// path.
///
/// It writes exactly [`Verified::executable`] to a new staging file beside
/// the binary (`.enclos-update.<pid>.<counter>`, created with `O_EXCL`, mode
/// 0755, synced), renames it over the binary in one step and syncs the
/// folder. It never reads the archive, reopens a path for its bytes or
/// fetches anything. Repeating the call writes the same bytes again, which
/// the coordinator relies on: a crash between installing and recording the
/// install makes a resumed run install once more. An error from the folder
/// sync comes after the rename, so the checked bytes are then in place
/// although the install reports an error.
pub struct BinaryInstaller {
    binary: PathBuf,
    folder: PathBuf,
    name: std::ffi::OsString,
    #[cfg(test)]
    fail_folder_sync: bool,
}

impl BinaryInstaller {
    /// Refuse when `binary` is not absolute or its parent is not a directory.
    pub fn new(binary: PathBuf) -> Result<BinaryInstaller, PortError> {
        let cannot = |why: String| {
            refuse(format!(
                "cannot install the update at {}: {why}",
                binary.display()
            ))
        };
        if !binary.is_absolute() {
            return Err(cannot("it is not an absolute path".to_owned()));
        }
        let (Some(folder), Some(name)) = (binary.parent(), binary.file_name()) else {
            return Err(cannot("it names no file in a folder".to_owned()));
        };
        open_folder(folder)
            .map_err(|why| cannot(format!("its folder {}: {why}", folder.display())))?;
        Ok(BinaryInstaller {
            folder: folder.to_owned(),
            name: name.to_owned(),
            binary,
            #[cfg(test)]
            fail_folder_sync: false,
        })
    }

    /// Makes every later install fail its folder sync as an I/O error
    /// would, after the checked bytes replaced the binary.
    #[cfg(test)]
    pub(crate) fn fail_folder_sync(&mut self) {
        self.fail_folder_sync = true;
    }

    /// The folder-sync failure a test asked for; always `Ok` outside tests.
    fn injected_sync_failure(&self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_folder_sync {
            return Err(std::io::Error::from(Errno::IO));
        }
        Ok(())
    }

    fn cannot(&self, why: impl std::fmt::Display) -> PortError {
        refuse(format!(
            "cannot install the update at {}: {why}",
            self.binary.display()
        ))
    }
}

impl Installer for BinaryInstaller {
    fn install(&self, verified: &Verified) -> Result<(), PortError> {
        let bytes = verified.executable();
        if bytes.is_empty() {
            return Err(self.cannot("the checked bytes are empty"));
        }
        let dir = open_folder(&self.folder)
            .map_err(|why| self.cannot(format!("its folder {}: {why}", self.folder.display())))?;
        match rustix::fs::statat(&dir, self.name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if !FileType::from_raw_mode(stat.st_mode).is_file() => {
                return Err(
                    self.cannot("something other than a plain file is there, and is kept as it is")
                );
            }
            Ok(_) | Err(Errno::NOENT) => {}
            Err(e) => return Err(self.cannot(format!("it cannot be looked at ({e})"))),
        }

        let staging = format!(
            ".enclos-update.{}.{}",
            std::process::id(),
            STAGING.fetch_add(1, Ordering::Relaxed)
        );
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(
            rustix::fs::openat(&dir, staging.as_str(), flags, Mode::from_raw_mode(0o755))
                .map_err(|e| self.cannot(format!("{staging} cannot be created ({e})")))?,
        );
        let id = match rustix::fs::fstat(&file) {
            Ok(stat) => file_id(&stat),
            Err(e) => {
                return Err(self.cannot(format!(
                    "{staging} cannot be looked at ({e}), and is left in place"
                )));
            }
        };
        // Exactly 0755 whatever the umask.
        let staged = rustix::fs::fchmod(&file, Mode::from_raw_mode(0o755))
            .map_err(std::io::Error::from)
            .and_then(|()| file.write_all(bytes))
            .and_then(|()| file.sync_all());
        if let Err(e) = staged {
            remove_if_same(&dir, &staging, id);
            return Err(self.cannot(format!("{staging} cannot be written ({e})")));
        }
        drop(file);

        if let Err(e) = rustix::fs::renameat(&dir, staging.as_str(), &dir, self.name.as_os_str()) {
            remove_if_same(&dir, &staging, id);
            return Err(self.cannot(format!("{staging} cannot replace the binary ({e})")));
        }
        let synced = self.injected_sync_failure().and_then(|()| dir.sync_all());
        synced.map_err(|e| {
            self.cannot(format!(
                "the checked bytes replaced the binary, but its folder cannot be synced ({e}): a crash could bring the old binary back"
            ))
        })
    }
}

/// The two operations an update needs from the host's services, kept narrow so
/// that the service-recovery primitive (`enclos#637`) can provide them.
///
/// No implementation is provided here. `enclos#637` (durable Linux service
/// recovery, `src/service/recovery.rs`) is the slice that lands a journaled
/// stop and start of a unit, and it is not on `main` at this base. The
/// service manager's own `ServiceManager::stop` also removes the unit, so a
/// unit stopped that way cannot be started again from its label alone, and
/// building a stop and start here would duplicate #637's journaled stop and
/// restore. When #637 lands, an adapter of about twenty lines implements
/// this trait over `ServiceRecovery::begin` and `restore`, without this
/// module changing.
pub trait UpdateUnits {
    /// Stops `label` when it runs; harmless when it does not.
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError>;
    /// Starts `label` again from its installed definition; harmless when it
    /// already runs, so a resumed run may ask twice.
    fn start(&self, label: &ServiceLabel) -> Result<(), PortError>;
}

/// The coordinator's [`Services`] over [`UpdateUnits`]: a stop is a stop,
/// and a restart starts the unit again from its installed definition.
pub struct UnitServices<'a> {
    units: &'a dyn UpdateUnits,
}

impl<'a> UnitServices<'a> {
    pub fn new(units: &'a dyn UpdateUnits) -> Self {
        UnitServices { units }
    }
}

impl Services for UnitServices<'_> {
    fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError> {
        self.units.stop(unit)
    }

    fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError> {
        self.units.start(unit)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::layout::Os;
    use crate::update::coordinator::{
        Candidate, NEWER, Offered, Outcome, Ports, Refusal, SourceRequirements, Step,
        UpdateRequest, Verifier, run_on,
    };

    /// A folder of its own under the system's temporary folder, removed when
    /// dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "enclos-update-adapters-{}-{}-{name}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).expect("create a scratch folder");
            Scratch(path)
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        /// A binary at `bin/enclos` holding `bytes`.
        fn binary(&self, bytes: &[u8]) -> PathBuf {
            let folder = self.join("bin");
            std::fs::create_dir_all(&folder).expect("create the binary's folder");
            let binary = folder.join("enclos");
            std::fs::write(&binary, bytes).expect("write the binary");
            binary
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn requirements() -> SourceRequirements {
        SourceRequirements {
            repository: "victorbonnet/enclos".to_owned(),
            workflow: "release.yml".to_owned(),
            reference: "refs/tags/v0.7.0".to_owned(),
        }
    }

    fn verified(bytes: &[u8]) -> Verified {
        Verified {
            source: requirements(),
            digest: sha256(bytes),
            executable: bytes.to_vec().into_boxed_slice(),
            builds: NEWER,
        }
    }

    fn labels() -> Vec<ServiceLabel> {
        vec![
            ServiceLabel::parse("enclos.test.sb.first").expect("valid label"),
            ServiceLabel::parse("enclos.test.sb.second").expect("valid label"),
        ]
    }

    fn names() -> Vec<String> {
        labels().iter().map(|l| l.as_str().to_owned()).collect()
    }

    fn record(stopped: usize, installed: bool) -> Record {
        Record {
            source: requirements(),
            digest: hex(&sha256(b"enclos 0.7.0")),
            units: names(),
            stopped: names().into_iter().take(stopped).collect(),
            installing: false,
            installed,
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .expect("look at the entry")
            .permissions()
            .mode()
            & 0o7777
    }

    fn entries(folder: &Path) -> BTreeSet<String> {
        std::fs::read_dir(folder)
            .expect("read the folder")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect()
    }

    /// Test-only verifier double: it hashes the archive and hands its bytes
    /// on as the checked executable. It checks no signature and is no
    /// evidence of real verification.
    struct FakeVerifier;

    impl Verifier for FakeVerifier {
        fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
            Ok(Verified {
                source: candidate.requirements.clone(),
                digest: sha256(&candidate.archive),
                executable: candidate.archive.clone(),
                builds: NEWER,
            })
        }
    }

    /// Records the calls it receives; fails `start` when told to, and each
    /// `stop` once `stops_left` stops were done.
    #[derive(Default)]
    struct FakeUnits {
        calls: RefCell<Vec<String>>,
        fail_start: bool,
        stops_left: Cell<Option<usize>>,
    }

    impl UpdateUnits for FakeUnits {
        fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
            if let Some(left) = self.stops_left.get() {
                if left == 0 {
                    return Err(refuse(format!("{label} would not stop")));
                }
                self.stops_left.set(Some(left - 1));
            }
            self.calls.borrow_mut().push(format!("stop:{label}"));
            Ok(())
        }

        fn start(&self, label: &ServiceLabel) -> Result<(), PortError> {
            self.calls.borrow_mut().push(format!("start:{label}"));
            if self.fail_start {
                return Err(refuse(format!("{label} would not start")));
            }
            Ok(())
        }
    }

    #[test]
    fn a_record_saved_before_an_effect_loads_on_the_next_run() {
        let scratch = Scratch::new("saved");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let saved = record(1, false);

        JournalFile::open(&folder, binary.clone())
            .expect("open the journal")
            .save(&saved)
            .expect("save the record");

        let next = JournalFile::open(&folder, binary).expect("open the journal again");
        assert_eq!(next.load().expect("load the record"), Some(saved));
        assert_eq!(mode(&folder.join(JOURNAL_FILE)), 0o600);
        assert_eq!(mode(&folder), 0o700);
        assert!(!folder.join(TEMP_FILE).exists());
    }

    #[test]
    fn a_missing_journal_loads_as_none_and_clearing_it_is_harmless() {
        let scratch = Scratch::new("missing");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary).expect("open the journal");
        assert_eq!(journal.load().expect("load"), None);
        journal.clear().expect("clear nothing");

        journal.save(&record(0, false)).expect("save");
        journal.clear().expect("clear the record");
        assert_eq!(journal.load().expect("load"), None);
        assert!(entries(&folder).is_empty());
    }

    #[test]
    fn a_crash_before_the_rename_leaves_the_previous_record() {
        let scratch = Scratch::new("before-rename");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let (a, b) = (record(0, false), record(1, false));

        let mut journal = JournalFile::open(&folder, binary.clone()).expect("open");
        journal.save(&a).expect("save A");
        let saved_a = std::fs::read(folder.join(JOURNAL_FILE)).expect("read A");

        journal.halt_at(HALT_BEFORE_RENAME);
        journal
            .save(&b)
            .expect_err("the save halts before the rename");
        drop(journal);

        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read the journal"),
            saved_a,
            "the journal is record A, whole"
        );
        let fresh = JournalFile::open(&folder, binary).expect("open after the crash");
        assert_eq!(fresh.load().expect("load"), Some(a));

        // What the crash left is only the staged file, which no load reads
        // and the next save removes.
        assert!(folder.join(TEMP_FILE).exists());
        fresh.save(&b).expect("save B after the crash");
        assert_eq!(fresh.load().expect("load"), Some(b));
        assert!(!folder.join(TEMP_FILE).exists());
    }

    #[test]
    fn a_crash_after_the_rename_loads_the_new_record() {
        let scratch = Scratch::new("after-rename");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let (a, b) = (record(0, false), record(1, false));

        let mut journal = JournalFile::open(&folder, binary.clone()).expect("open");
        journal.save(&a).expect("save A");
        journal.halt_at(HALT_BEFORE_FOLDER_SYNC);
        journal
            .save(&b)
            .expect_err("the save halts before the folder sync");
        drop(journal);

        let fresh = JournalFile::open(&folder, binary).expect("open after the crash");
        assert_eq!(fresh.load().expect("load"), Some(b));
        assert!(!folder.join(TEMP_FILE).exists());
    }

    #[test]
    fn a_journal_that_records_an_install_the_binary_is_not_is_refused() {
        let scratch = Scratch::new("stale-install");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.7.0");

        JournalFile::open(&folder, binary.clone())
            .expect("open")
            .save(&record(2, true))
            .expect("save");
        let before = std::fs::read(folder.join(JOURNAL_FILE)).expect("read");

        BinaryInstaller::new(binary.clone())
            .expect("installer")
            .install(&verified(b"another enclos"))
            .expect("replace the binary");

        let err = JournalFile::open(&folder, binary)
            .expect("open")
            .load()
            .expect_err("a stale install is refused");
        assert!(err.what.contains("is not that file"), "{err}");
        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
            before,
            "a refused load leaves the journal as it was"
        );
    }

    #[test]
    fn a_journal_of_another_install_or_binary_is_refused() {
        let scratch = Scratch::new("foreign");
        let folder_a = scratch.join("journal-a");
        let folder_b = scratch.join("journal-b");
        let binary_a = scratch.binary(b"enclos 0.6.0");
        let binary_b = scratch.join("bin/enclos-b");
        std::fs::write(&binary_b, b"enclos 0.6.0").expect("write binary B");

        JournalFile::open(&folder_a, binary_a.clone())
            .expect("open A")
            .save(&record(0, false))
            .expect("save A");

        let err = JournalFile::open(&folder_a, binary_b)
            .expect("open A for binary B")
            .load()
            .expect_err("another binary's journal is refused");
        assert!(err.what.contains("another binary"), "{err}");

        let journal_b = JournalFile::open(&folder_b, binary_a).expect("open B");
        std::fs::copy(folder_a.join(JOURNAL_FILE), folder_b.join(JOURNAL_FILE))
            .expect("copy the journal");
        assert_eq!(mode(&folder_b.join(JOURNAL_FILE)), 0o600);
        let err = journal_b
            .load()
            .expect_err("another install's journal is refused");
        assert!(err.what.contains("another install"), "{err}");
    }

    #[test]
    fn a_crash_between_the_install_and_its_record_continues_on_the_same_bytes() {
        let scratch = Scratch::new("crash-install");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let archive = b"enclos 0.7.0";
        let request = UpdateRequest {
            candidate: Candidate {
                archive: archive.to_vec().into_boxed_slice(),
                provenance: b"test-only".to_vec().into_boxed_slice(),
                requirements: requirements(),
            },
            units: labels(),
            offer: Offered::Release("v0.7.0".to_owned()),
        };

        // Every unit stopped and recorded, the install started; nothing
        // recorded as installed.
        let before = Record {
            installing: true,
            ..record(2, false)
        };
        JournalFile::open(&folder, binary.clone())
            .expect("open")
            .save(&before)
            .expect("save");

        // The installer renamed the checked bytes in, and the process died
        // before the save that records it.
        BinaryInstaller::new(binary.clone())
            .expect("installer")
            .install(&verified(archive))
            .expect("install before the crash");
        let crashed = std::fs::metadata(&binary).expect("binary").ino();

        let journal = JournalFile::open(&folder, binary.clone()).expect("open after the crash");
        assert_eq!(journal.load().expect("load"), Some(before));

        let units = FakeUnits::default();
        let services = UnitServices::new(&units);
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let outcome = run_on(
            Os::Linux,
            &request,
            Ports {
                verifier: &FakeVerifier,
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        );
        assert_eq!(outcome, Outcome::Updated);

        assert_eq!(std::fs::read(&binary).expect("read the binary"), archive);
        assert_ne!(
            std::fs::metadata(&binary).expect("binary").ino(),
            crashed,
            "the resumed run installed the checked bytes once more"
        );
        assert_eq!(
            entries(&scratch.join("bin")),
            BTreeSet::from(["enclos".to_owned()])
        );
        assert_eq!(
            *units.calls.borrow(),
            vec![
                "stop:enclos.test.sb.first".to_owned(),
                "stop:enclos.test.sb.second".to_owned(),
                "start:enclos.test.sb.first".to_owned(),
                "start:enclos.test.sb.second".to_owned()
            ],
            "the not-yet-recorded install is repeated only after all units are stopped"
        );
        assert!(entries(&folder).is_empty(), "the journal is cleared");
    }

    #[test]
    fn a_journal_readable_by_group_or_others_is_refused() {
        let scratch = Scratch::new("wide-mode");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary).expect("open");
        journal.save(&record(0, false)).expect("save");
        let path = folder.join(JOURNAL_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let before = std::fs::read(&path).expect("read");

        let err = journal.load().expect_err("mode 0644 is refused");
        assert!(err.what.contains("0644"), "{err}");
        assert_eq!(std::fs::read(&path).expect("read"), before);
        assert_eq!(mode(&path), 0o644);
    }

    #[test]
    fn a_journal_that_is_a_symbolic_link_is_refused() {
        let scratch = Scratch::new("link");
        let real = scratch.join("journal-real");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        JournalFile::open(&real, binary.clone())
            .expect("open the real journal")
            .save(&record(0, false))
            .expect("save");

        let journal = JournalFile::open(&folder, binary).expect("open");
        std::os::unix::fs::symlink(real.join(JOURNAL_FILE), folder.join(JOURNAL_FILE))
            .expect("link");
        let err = journal.load().expect_err("a link is refused");
        assert!(err.what.contains("symbolic link"), "{err}");
        assert!(
            std::fs::symlink_metadata(folder.join(JOURNAL_FILE))
                .expect("link")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn a_journal_whose_bytes_changed_is_refused() {
        let scratch = Scratch::new("tampered");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary).expect("open");
        journal.save(&record(0, false)).expect("save");
        let path = folder.join(JOURNAL_FILE);
        let saved = String::from_utf8(std::fs::read(&path).expect("read")).expect("utf-8");

        let tampered = saved.replace("\"installed\":false", "\"installed\":true");
        assert_ne!(tampered, saved);
        std::fs::write(&path, &tampered).expect("tamper");
        let err = journal.load().expect_err("a changed record is refused");
        assert!(err.what.contains("checksum"), "{err}");
        assert_eq!(std::fs::read(&path).expect("read"), tampered.as_bytes());

        // The same record in another form: a space, then an unknown field.
        for other in [
            saved.replacen('{', "{ ", 1),
            saved.replacen("{\"version\"", "{\"extra\":0,\"version\"", 1),
        ] {
            std::fs::write(&path, &other).expect("rewrite");
            let err = journal.load().expect_err("another form is refused");
            assert!(
                err.what.contains("exact form") || err.what.contains("not a journal"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_journal_folder_others_can_reach_or_that_is_a_link_is_refused() {
        let scratch = Scratch::new("folder");
        let binary = scratch.binary(b"enclos 0.6.0");

        let open = scratch.join("open");
        std::fs::create_dir(&open).expect("mkdir");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let err = JournalFile::open(&open, binary.clone())
            .err()
            .expect("a folder group can enter is refused");
        assert!(err.what.contains("0750"), "{err}");

        let link = scratch.join("link");
        std::os::unix::fs::symlink(scratch.join("bin"), &link).expect("link");
        let err = JournalFile::open(&link, binary.clone())
            .err()
            .expect("a linked folder is refused");
        assert!(err.what.contains("symbolic link"), "{err}");

        let err = JournalFile::open(Path::new("journal"), binary.clone())
            .err()
            .expect("a relative folder is refused");
        assert!(err.what.contains("absolute"), "{err}");

        let err = JournalFile::open(&scratch.join("journal"), scratch.join("bin/missing"))
            .err()
            .expect("a missing binary is refused");
        assert!(err.what.contains("does not exist"), "{err}");
    }

    #[test]
    fn a_leftover_staged_name_that_is_not_ours_refuses_the_save() {
        let scratch = Scratch::new("leftover");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary).expect("open");
        journal.save(&record(0, false)).expect("save");
        let before = std::fs::read(folder.join(JOURNAL_FILE)).expect("read");
        std::fs::create_dir(folder.join(TEMP_FILE)).expect("a folder at the staged name");

        let err = journal
            .save(&record(1, false))
            .expect_err("the save is refused");
        assert!(err.what.contains("kept as it is"), "{err}");
        assert!(folder.join(TEMP_FILE).is_dir());
        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
            before
        );
    }

    /// `count` unit labels of `width` characters each (at least 21).
    fn labels_of(count: usize, width: usize) -> Vec<ServiceLabel> {
        (0..count)
            .map(|i| {
                let label = format!("enclos.test.sb.u{i:0digits$}", digits = width - 16);
                assert_eq!(label.len(), width);
                ServiceLabel::parse(&label).expect("valid")
            })
            .collect()
    }

    /// `count` unit labels of 25 characters each.
    fn many_labels(count: usize) -> Vec<ServiceLabel> {
        labels_of(count, 25)
    }

    /// A record of the update to 0.7.0 over `units`, none stopped yet.
    fn record_of(units: &[ServiceLabel]) -> Record {
        Record {
            source: requirements(),
            digest: hex(&sha256(b"enclos 0.7.0")),
            units: units.iter().map(|l| l.as_str().to_owned()).collect(),
            stopped: Vec::new(),
            installing: false,
            installed: false,
        }
    }

    #[test]
    fn a_loaded_record_that_could_outgrow_the_journal_is_refused_before_effects() {
        let scratch = Scratch::new("loaded-growth");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let record = record_of(&many_labels(1500));
        let bytes = Envelope {
            version: VERSION,
            folder: folder.clone(),
            binary: identify(&binary).expect("identify"),
            record,
            checksum: String::new(),
        }
        .encode()
        .expect("encode a valid prior-format record");
        assert!(bytes.len() as u64 <= MAX_JOURNAL_BYTES);
        std::fs::write(folder.join(JOURNAL_FILE), &bytes).expect("write prior record");
        std::fs::set_permissions(
            folder.join(JOURNAL_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("protect prior record");

        let err = journal
            .load()
            .expect_err("recovery must refuse before an effect can outgrow this record");
        assert!(err.what.contains("65536"), "{err}");
        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
            bytes
        );
    }

    #[test]
    fn an_oversized_record_is_refused_before_anything_changes() {
        let scratch = Scratch::new("oversized");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let good = record(1, false);

        let mut journal = JournalFile::open(&folder, binary.clone()).expect("open");
        journal.save(&good).expect("save the good record");
        let saved = std::fs::read(folder.join(JOURNAL_FILE)).expect("read");

        // A crashed save left a staged file; a refused save must not even
        // remove that.
        journal.halt_at(HALT_BEFORE_RENAME);
        journal.save(&record(2, false)).expect_err("halted");
        drop(journal);
        let staged = std::fs::read(folder.join(TEMP_FILE)).expect("the staged file");

        // Too large as it is, and one whose stopped units would make it too
        // large later, though it fits now.
        let mut whole = record_of(&many_labels(5000));
        whole.stopped = whole.units.clone();
        let growing = record_of(&many_labels(1500));
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        for oversized in [whole, growing] {
            let err = journal
                .save(&oversized)
                .expect_err("an oversized record is refused");
            assert!(err.what.contains("65536"), "{err}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                saved,
                "the previous record is kept byte for byte"
            );
            assert_eq!(
                std::fs::read(folder.join(TEMP_FILE)).expect("read"),
                staged,
                "nothing was removed or staged"
            );
            assert_eq!(
                JournalFile::open(&folder, binary.clone())
                    .expect("open")
                    .load()
                    .expect("the previous record still loads"),
                Some(good.clone())
            );
        }
    }

    #[test]
    fn an_update_whose_last_record_would_not_fit_is_refused_before_any_effect() {
        let scratch = Scratch::new("too-many-units");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let archive = b"enclos 0.7.0";
        // The first record fits; with every unit stopped it would not.
        let request = UpdateRequest {
            candidate: Candidate {
                archive: archive.to_vec().into_boxed_slice(),
                provenance: b"test-only".to_vec().into_boxed_slice(),
                requirements: requirements(),
            },
            units: many_labels(1500),
            offer: Offered::Release("v0.7.0".to_owned()),
        };

        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let units = FakeUnits::default();
        let services = UnitServices::new(&units);
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let outcome = run_on(
            Os::Linux,
            &request,
            Ports {
                verifier: &FakeVerifier,
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        );
        assert!(
            matches!(
                &outcome,
                Outcome::Refused(Refusal::JournalUnwritable { reason }) if reason.contains("65536")
            ),
            "{outcome:?}"
        );
        assert!(units.calls.borrow().is_empty(), "no unit was touched");
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.6.0");
        assert!(entries(&folder).is_empty(), "nothing was written");
    }

    #[test]
    fn the_largest_admitted_record_saves_at_every_step_and_one_byte_more_is_refused() {
        let scratch = Scratch::new("boundary");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");

        // A unit's name counts twice (in the units and, once it is stopped,
        // in the stopped ones), the reference once: pad them until the
        // largest record of the update is exactly the limit.
        let mut at_limit = record_of(&many_labels(4));
        let missing = MAX_JOURNAL_BYTES - journal.largest(&at_limit).expect("size");
        at_limit.units[0].push_str(&"x".repeat((missing / 2) as usize));
        at_limit
            .source
            .reference
            .push_str(&"r".repeat((missing % 2) as usize));
        assert_eq!(journal.largest(&at_limit).expect("size"), MAX_JOURNAL_BYTES);

        let mut over = at_limit.clone();
        over.source.reference.push('r');
        let err = journal
            .save(&over)
            .expect_err("one byte more is refused, though the first record fits");
        assert!(err.what.contains("65536"), "{err}");
        assert!(entries(&folder).is_empty(), "nothing was written");

        // Every record the update saves on its way fits and loads back.
        let mut steps = vec![at_limit.clone()];
        for n in 1..=at_limit.units.len() {
            let mut step = at_limit.clone();
            step.stopped = at_limit.units[..n].to_vec();
            steps.push(step);
        }
        let mut marked = steps.last().expect("a step").clone();
        marked.installing = true;
        steps.push(marked);
        let mut installed = steps.last().expect("a step").clone();
        installed.installing = false;
        installed.installed = true;
        steps.push(installed);
        for step in &steps {
            journal.save(step).expect("save the step");
            let len = std::fs::metadata(folder.join(JOURNAL_FILE))
                .expect("look at the journal")
                .len();
            assert!(len <= MAX_JOURNAL_BYTES, "{len} bytes");
            assert_eq!(
                JournalFile::open(&folder, binary.clone())
                    .expect("open")
                    .load()
                    .expect("the step loads"),
                Some(Record {
                    // Not stored: the step listing every unit reads back
                    // as an install that may have started.
                    installing: step.may_have_reached_installer(),
                    ..step.clone()
                })
            );
        }
    }

    #[test]
    fn stopped_units_outside_the_update_count_toward_its_largest_record() {
        let scratch = Scratch::new("extra-stopped");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");

        // An update whose every unit stopped takes exactly the limit.
        let mut at_limit = record_of(&many_labels(4));
        let missing = MAX_JOURNAL_BYTES - journal.largest(&at_limit).expect("size");
        at_limit.units[0].push_str(&"x".repeat((missing / 2) as usize));
        at_limit
            .source
            .reference
            .push_str(&"r".repeat((missing % 2) as usize));
        assert_eq!(journal.largest(&at_limit).expect("size"), MAX_JOURNAL_BYTES);

        // The same update, with a stopped unit that is not one of its units,
        // and with one of its units stopped twice. Each fits as it is, but
        // the coordinator keeps those entries and appends every unit not yet
        // stopped, so a later record would be larger than the limit.
        let mut outside = at_limit.clone();
        outside.stopped = vec!["enclos.test.sb.elsewhere".to_owned()];
        let mut twice = at_limit.clone();
        twice.stopped = vec![at_limit.units[1].clone(), at_limit.units[1].clone()];
        for growing in [outside, twice] {
            let mut eventual = growing.clone();
            for unit in &growing.units {
                if !eventual.stopped.contains(unit) {
                    eventual.stopped.push(unit.clone());
                }
            }
            assert!(eventual.stopped.len() > growing.units.len());
            assert!(journal.largest(&growing).expect("size") > MAX_JOURNAL_BYTES);

            let err = journal
                .save(&growing)
                .expect_err("a record that would outgrow the journal is refused");
            assert!(err.what.contains("65536"), "{err}");
            assert!(entries(&folder).is_empty(), "nothing was written");

            // Found on disk, it is refused before recovery can act on it.
            let bytes = Envelope {
                version: VERSION,
                folder: folder.clone(),
                binary: identify(&binary).expect("identify"),
                record: growing,
                checksum: String::new(),
            }
            .encode()
            .expect("encode");
            assert!(bytes.len() as u64 <= MAX_JOURNAL_BYTES);
            std::fs::write(folder.join(JOURNAL_FILE), &bytes).expect("write");
            std::fs::set_permissions(
                folder.join(JOURNAL_FILE),
                std::fs::Permissions::from_mode(0o600),
            )
            .expect("protect");
            let err = journal.load().expect_err("refused before effects");
            assert!(err.what.contains("65536"), "{err}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                bytes
            );
            std::fs::remove_file(folder.join(JOURNAL_FILE)).expect("remove");
        }
    }

    /// An update to 0.7.0 of `units`, with the test-only verifier's
    /// candidate.
    fn update_of(units: Vec<ServiceLabel>) -> UpdateRequest {
        UpdateRequest {
            candidate: Candidate {
                archive: b"enclos 0.7.0".to_vec().into_boxed_slice(),
                provenance: b"test-only".to_vec().into_boxed_slice(),
                requirements: requirements(),
            },
            units,
            offer: Offered::Release("v0.7.0".to_owned()),
        }
    }

    #[test]
    fn the_largest_admitted_update_goes_on_after_each_interruption() {
        let scratch = Scratch::new("repeated");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let width = 200;
        let mut count = 1;
        while journal
            .largest(&record_of(&labels_of(count + 1, width)))
            .expect("size")
            <= MAX_JOURNAL_BYTES
        {
            count += 1;
        }
        let run = |request: &UpdateRequest, units: &FakeUnits| {
            let journal = JournalFile::open(&folder, binary.clone()).expect("open");
            let services = UnitServices::new(units);
            let installer = BinaryInstaller::new(binary.clone()).expect("installer");
            run_on(
                Os::Linux,
                request,
                Ports {
                    verifier: &FakeVerifier,
                    services: &services,
                    installer: &installer,
                    journal: &journal,
                },
            )
        };

        // One unit more is refused before anything is done.
        let units = FakeUnits::default();
        let outcome = run(&update_of(labels_of(count + 1, width)), &units);
        assert!(
            matches!(outcome, Outcome::Refused(Refusal::JournalUnwritable { .. })),
            "{outcome:?}"
        );
        assert!(units.calls.borrow().is_empty());
        assert!(entries(&folder).is_empty());

        // The largest admitted update, interrupted every 40 stops and once
        // at a restart, goes on from its record each time to the end.
        let request = update_of(labels_of(count, width));
        let all: Vec<String> = request.units.iter().map(|l| format!("stop:{l}")).collect();
        let (mut stops, mut stop_interruptions, mut restart_failed) = (Vec::new(), 0, false);
        let mut recorded = 0;
        let outcome = loop {
            assert!(stop_interruptions <= count / 40 + 1, "no progress");
            let units = FakeUnits {
                // A resumed run re-stops the durable prefix before continuing;
                // allow those idempotent stops plus forty new units.
                stops_left: Cell::new(Some(40 + recorded)),
                fail_start: !restart_failed,
                ..FakeUnits::default()
            };
            let outcome = run(&request, &units);
            stops.extend(
                units
                    .calls
                    .borrow()
                    .iter()
                    .filter(|c| c.starts_with("stop:"))
                    .cloned(),
            );
            match outcome {
                Outcome::Interrupted {
                    step: Step::Stop, ..
                } => stop_interruptions += 1,
                Outcome::Interrupted {
                    step: Step::Restart,
                    ..
                } if !restart_failed => restart_failed = true,
                other => break other,
            }
            let len = std::fs::metadata(folder.join(JOURNAL_FILE))
                .expect("look at the journal")
                .len();
            assert!(len <= MAX_JOURNAL_BYTES, "{len} bytes");
            let saved = JournalFile::open(&folder, binary.clone())
                .expect("open")
                .load()
                .expect("the record loads")
                .expect("a record");
            assert_eq!(saved.units, record_of(&request.units).units);
            assert_eq!(saved.stopped, saved.units[..saved.stopped.len()]);
            assert!(
                saved.stopped.len() > recorded || saved.installed,
                "progress"
            );
            recorded = saved.stopped.len();
        };
        assert_eq!(outcome, Outcome::Updated);
        assert!(
            stop_interruptions >= 3,
            "{stop_interruptions} interruptions"
        );
        assert!(restart_failed);
        assert!(
            all.iter().all(|unit| stops.contains(unit)),
            "every unit was stopped before the install"
        );
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert!(entries(&folder).is_empty(), "the journal is cleared");
    }

    /// The folder of the process [`killed_at`] starts.
    const CRASH_DIR: &str = "ENCLOS_TEST_UPDATE_CRASH_DIR";
    /// The operation at which that process holds still until it is killed.
    const CRASH_AT: &str = "ENCLOS_TEST_UPDATE_CRASH_AT";
    /// The test that process runs, named exactly.
    const CRASH_TEST: &str =
        "update::coordinator::adapters::tests::runs_an_update_until_it_is_killed";

    /// Holds still after creating `ready`, until the process is killed; fails
    /// the test after a minute.
    fn hold_still(ready: &Path) -> ! {
        std::fs::write(ready, b"").expect("say it holds still");
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("not killed within a minute");
    }

    /// Inert units: each stop and start is only a line appended to
    /// `effects`. The one named `pause` holds still instead, before it is
    /// done.
    struct LoggedUnits {
        effects: PathBuf,
        ready: PathBuf,
        pause: Option<String>,
    }

    impl LoggedUnits {
        fn effect(&self, what: String) -> Result<(), PortError> {
            if self.pause.as_ref() == Some(&what) {
                hold_still(&self.ready);
            }
            let mut log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.effects)
                .expect("open the effects");
            writeln!(log, "{what}").expect("log the effect");
            Ok(())
        }
    }

    impl UpdateUnits for LoggedUnits {
        fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
            self.effect(format!("stop:{label}"))
        }

        fn start(&self, label: &ServiceLabel) -> Result<(), PortError> {
            self.effect(format!("start:{label}"))
        }
    }

    /// The real installer, holding still before (`install`) or after
    /// (`installed`) it installs, when `pause` says so.
    struct PausingInstaller {
        inner: BinaryInstaller,
        ready: PathBuf,
        pause: Option<String>,
    }

    impl Installer for PausingInstaller {
        fn install(&self, verified: &Verified) -> Result<(), PortError> {
            if self.pause.as_deref() == Some("install") {
                hold_still(&self.ready);
            }
            self.inner.install(verified)?;
            if self.pause.as_deref() == Some("installed") {
                hold_still(&self.ready);
            }
            Ok(())
        }
    }

    /// Runs the update of [`labels`] in `dir`: its journal in `journal`,
    /// its binary at `bin/enclos`, its unit effects logged to `effects`.
    fn run_in(dir: &Path, pause: Option<String>) -> Outcome {
        let binary = dir.join("bin/enclos");
        let journal = JournalFile::open(&dir.join("journal"), binary.clone()).expect("open");
        let units = LoggedUnits {
            effects: dir.join("effects"),
            ready: dir.join("ready"),
            pause: pause.clone(),
        };
        let services = UnitServices::new(&units);
        let installer = PausingInstaller {
            inner: BinaryInstaller::new(binary).expect("installer"),
            ready: dir.join("ready"),
            pause,
        };
        run_on(
            Os::Linux,
            &update_of(labels()),
            Ports {
                verifier: &FakeVerifier,
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        )
    }

    /// Not a test on its own: the process [`killed_at`] starts runs it, and
    /// it holds still at [`CRASH_AT`] until killed. Without [`CRASH_DIR`] it
    /// does nothing.
    #[test]
    fn runs_an_update_until_it_is_killed() {
        let Some(dir) = std::env::var_os(CRASH_DIR) else {
            return;
        };
        let at = std::env::var(CRASH_AT).expect("where to hold still");
        let outcome = run_in(Path::new(&dir), Some(at.clone()));
        panic!("the run ended ({outcome:?}) without reaching {at}");
    }

    /// Runs the update in a process of its own, this test binary running
    /// exactly [`CRASH_TEST`], and kills it with SIGKILL once it holds still
    /// at `at`. Its folder, with only inert units and temporary files.
    ///
    /// SIGKILL ends the process, not the machine: what it wrote stays in
    /// the page cache. This shows what a fresh process finds after one
    /// killed between a record and its effect; it is no evidence about
    /// power loss, and the units are not a service manager's.
    fn killed_at(at: &str) -> Scratch {
        struct Reaped(std::process::Child);
        impl Drop for Reaped {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let scratch = Scratch::new("killed");
        scratch.binary(b"enclos 0.6.0");
        let log = File::create(scratch.join("child.log")).expect("create the log");
        let said = || std::fs::read_to_string(scratch.join("child.log")).unwrap_or_default();
        let mut child = Reaped(
            crate::lifecycle::marker::spawn_unmarked(
                std::process::Command::new(std::env::current_exe().expect("this test binary"))
                    .args(["--exact", CRASH_TEST, "--nocapture", "--test-threads=1"])
                    .env(CRASH_DIR, &scratch.0)
                    .env(CRASH_AT, at)
                    .stdin(std::process::Stdio::null())
                    .stdout(log.try_clone().expect("the log"))
                    .stderr(log),
            )
            .expect("start the process"),
        );
        let started = Instant::now();
        while !scratch.join("ready").exists() {
            if let Some(status) = child.0.try_wait().expect("look at the process") {
                panic!("the process ended ({status}) before {at}:\n{}", said());
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the process did not reach {at} within 30 seconds:\n{}",
                said()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.0.kill().expect("kill the process");
        let status = child.0.wait().expect("reap the process");
        assert_eq!(status.signal(), Some(9), "SIGKILL ended it: {status}");
        scratch
    }

    fn effects(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("effects"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Kills the update at `at`, checks what the killed process left, then
    /// has a fresh run go on from it to the end.
    fn killed_then_resumed(at: &str, saved: Record, done: &[&str], binary: &[u8]) {
        let scratch = killed_at(at);
        let dir = &scratch.0;
        assert_eq!(effects(dir), done, "the effects before the kill");
        assert_eq!(std::fs::read(dir.join("bin/enclos")).expect("read"), binary);
        assert_eq!(
            entries(&dir.join("journal")),
            BTreeSet::from([JOURNAL_FILE.to_owned()])
        );
        let journal = JournalFile::open(&dir.join("journal"), dir.join("bin/enclos"))
            .expect("open after the kill");
        assert_eq!(
            journal.load().expect("load after the kill"),
            Some(saved.clone())
        );

        assert_eq!(run_in(dir, None), Outcome::Updated);
        let mut expected = done
            .iter()
            .map(|line| (*line).to_owned())
            .collect::<Vec<_>>();
        if !saved.installed {
            expected.extend([
                "stop:enclos.test.sb.first".to_owned(),
                "stop:enclos.test.sb.second".to_owned(),
            ]);
        }
        expected.extend([
            "start:enclos.test.sb.first".to_owned(),
            "start:enclos.test.sb.second".to_owned(),
        ]);
        assert_eq!(
            effects(dir),
            expected,
            "resume effects match the durable record"
        );
        assert_eq!(
            std::fs::read(dir.join("bin/enclos")).expect("read"),
            b"enclos 0.7.0"
        );
        assert!(
            entries(&dir.join("journal")).is_empty(),
            "the journal is cleared"
        );
    }

    #[test]
    fn a_process_killed_after_a_stop_is_recorded_goes_on_from_that_record() {
        // The record lists both units, so it loads as an install that may
        // have started (see `Record::may_have_reached_installer`): nothing on
        // disk tells a kill here from one after the installer ran.
        killed_then_resumed(
            "stop:enclos.test.sb.second",
            Record {
                installing: true,
                ..record(2, false)
            },
            &["stop:enclos.test.sb.first"],
            b"enclos 0.6.0",
        );
    }

    #[test]
    fn a_process_killed_after_the_install_and_before_its_record_installs_again() {
        killed_then_resumed(
            "installed",
            Record {
                installing: true,
                ..record(2, false)
            },
            &["stop:enclos.test.sb.first", "stop:enclos.test.sb.second"],
            b"enclos 0.7.0",
        );
    }

    #[test]
    fn the_installer_writes_the_checked_bytes_and_nothing_else() {
        let scratch = Scratch::new("installer");
        let binary = scratch.binary(b"enclos 0.6.0");
        let decoy = scratch.join("bin/decoy");
        std::fs::write(&decoy, b"decoy bytes").expect("write the decoy");
        let checked = verified(b"checked enclos bytes");

        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        installer.install(&checked).expect("install");
        assert_eq!(std::fs::read(&binary).expect("read"), checked.executable());
        assert_eq!(mode(&binary), 0o755);
        assert_eq!(std::fs::read(&decoy).expect("read"), b"decoy bytes");

        installer.install(&checked).expect("install again");
        assert_eq!(std::fs::read(&binary).expect("read"), checked.executable());
        assert_eq!(
            entries(&scratch.join("bin")),
            BTreeSet::from(["decoy".to_owned(), "enclos".to_owned()])
        );

        let err = installer
            .install(&verified(b""))
            .expect_err("empty bytes are refused");
        assert!(err.what.contains("empty"), "{err}");
        assert_eq!(std::fs::read(&binary).expect("read"), checked.executable());

        // A folder at the destination is refused before anything is written.
        let other = scratch.join("other");
        std::fs::create_dir_all(other.join("enclos")).expect("a folder at the destination");
        let err = BinaryInstaller::new(other.join("enclos"))
            .expect("installer")
            .install(&checked)
            .expect_err("a folder is refused");
        assert!(err.what.contains("other than a plain file"), "{err}");
        assert_eq!(entries(&other), BTreeSet::from(["enclos".to_owned()]));
        assert!(entries(&other.join("enclos")).is_empty());

        // So is a symbolic link, and what it points to is untouched.
        let linked = scratch.join("linked");
        std::fs::create_dir(&linked).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, linked.join("enclos")).expect("link");
        BinaryInstaller::new(linked.join("enclos"))
            .expect("installer")
            .install(&checked)
            .expect_err("a link is refused");
        assert_eq!(entries(&linked), BTreeSet::from(["enclos".to_owned()]));
        assert_eq!(std::fs::read(&decoy).expect("read"), b"decoy bytes");

        assert!(BinaryInstaller::new(PathBuf::from("bin/enclos")).is_err());
        assert!(BinaryInstaller::new(decoy.join("enclos")).is_err());
    }

    #[test]
    fn services_delegate_stop_and_restart_to_the_narrow_port() {
        let label = ServiceLabel::parse("enclos.test.sb.first").expect("valid label");
        let units = FakeUnits::default();
        let services = UnitServices::new(&units);
        services.stop(&label).expect("stop");
        services.restart(&label).expect("restart");
        assert_eq!(
            *units.calls.borrow(),
            vec![
                "stop:enclos.test.sb.first".to_owned(),
                "start:enclos.test.sb.first".to_owned()
            ]
        );

        let failing = FakeUnits {
            fail_start: true,
            ..FakeUnits::default()
        };
        let err = UnitServices::new(&failing)
            .restart(&label)
            .expect_err("the port's error is returned");
        assert_eq!(err.what, "enclos.test.sb.first would not start");
    }

    /// Test-only verifier double that refuses every candidate with its
    /// refusal, as a preflight that finds the candidate not newer would.
    struct RefusingVerifier(Refusal);

    impl Verifier for RefusingVerifier {
        fn verify(&self, _candidate: &Candidate) -> Result<Verified, Refusal> {
            Err(self.0.clone())
        }
    }

    /// Runs the update of [`labels`] to `enclos 0.7.0` once over the real
    /// journal and `installer`, with `verifier` and the inert `units`.
    fn run_once(
        journal: &JournalFile,
        installer: &dyn Installer,
        verifier: &dyn Verifier,
        units: &FakeUnits,
    ) -> Outcome {
        let services = UnitServices::new(units);
        run_on(
            Os::Linux,
            &update_of(labels()),
            Ports {
                verifier,
                services: &services,
                installer,
                journal,
            },
        )
    }

    fn calls(units: &FakeUnits) -> Vec<String> {
        units.calls.borrow().clone()
    }

    fn strings(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    const STOP_BOTH: [&str; 2] = ["stop:enclos.test.sb.first", "stop:enclos.test.sb.second"];
    const START_BOTH: [&str; 2] = ["start:enclos.test.sb.first", "start:enclos.test.sb.second"];

    /// The bytes a version 1 journal written before [`Record::installing`]
    /// existed holds for `record` (its `installing` is ignored: that code
    /// had no such field) in `folder`, bound to `binary` as it is now. They
    /// are spelled out here in that exact form (fields in its order,
    /// compact), not produced by this module's encoder, and signed as that
    /// code signed them: the SHA-256 of the same bytes with an empty
    /// checksum.
    fn legacy_bytes(folder: &Path, binary: &Path, record: &Record) -> Vec<u8> {
        let id = identify(binary).expect("identify the binary");
        let text = |value: &str| serde_json::to_string(value).expect("a JSON string");
        let list = |value: &[String]| serde_json::to_string(value).expect("a JSON list");
        let body = |checksum: &str| {
            format!(
                concat!(
                    "{{\"version\":1,\"folder\":{folder},\"binary\":{{\"path\":{path},",
                    "\"device\":{device},\"inode\":{inode},\"size\":{size},",
                    "\"modified_ns\":{modified},\"sha256\":{sha}}},",
                    "\"record\":{{\"source\":{{\"repository\":{repository},",
                    "\"workflow\":{workflow},\"reference\":{reference}}},",
                    "\"digest\":{digest},\"units\":{units},\"stopped\":{stopped},",
                    "\"installed\":{installed}}},\"checksum\":{checksum}}}"
                ),
                folder = text(folder.to_str().expect("a UTF-8 folder")),
                path = text(binary.to_str().expect("a UTF-8 path")),
                device = id.device,
                inode = id.inode,
                size = id.size,
                modified = id.modified_ns,
                sha = text(&id.sha256),
                repository = text(&record.source.repository),
                workflow = text(&record.source.workflow),
                reference = text(&record.source.reference),
                digest = text(&record.digest),
                units = list(&record.units),
                stopped = list(&record.stopped),
                installed = record.installed,
                checksum = checksum,
            )
        };
        let checksum = hex(&sha256(body("\"\"").as_bytes()));
        body(&text(&checksum)).into_bytes()
    }

    /// Puts `bytes` in place as the journal in `folder`, mode 0600.
    fn plant(folder: &Path, bytes: &[u8]) {
        let path = folder.join(JOURNAL_FILE);
        std::fs::write(&path, bytes).expect("write the journal");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    #[test]
    fn a_version_1_journal_loads_as_the_record_it_wrote() {
        let scratch = Scratch::new("legacy-load");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");

        // Only a record listing every unit as stopped, and not installed,
        // could have reached the installer: that one loads as an
        // unconfirmed install, the others as an install that did not start
        // or that completed.
        for (stopped, installed, installing) in [
            (0, false, false),
            (1, false, false),
            (2, false, true),
            (2, true, false),
        ] {
            let legacy = record(stopped, installed);
            let bytes = legacy_bytes(&folder, &binary, &legacy);
            let text = String::from_utf8(bytes.clone()).expect("utf-8");
            assert!(text.starts_with("{\"version\":1,"), "{text}");
            assert!(!text.contains("installing"), "{text}");

            // A save today writes exactly these bytes, whatever
            // `installing` says: the mark adds no byte.
            for mark in [false, true] {
                let _ = std::fs::remove_file(folder.join(JOURNAL_FILE));
                journal
                    .save(&Record {
                        installing: mark,
                        ..legacy.clone()
                    })
                    .expect("save");
                assert_eq!(
                    std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                    bytes,
                    "{stopped} stopped, installed: {installed}, installing: {mark}"
                );
            }
            plant(&folder, &bytes);

            assert_eq!(
                journal.load().expect("a version 1 journal loads"),
                Some(Record {
                    installing,
                    ..legacy
                }),
                "{stopped} stopped, installed: {installed}"
            );
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                bytes,
                "a load leaves the file as it was"
            );
        }
    }

    #[test]
    fn a_version_1_journal_drives_service_recovery() {
        let refusing = RefusingVerifier(Refusal::NotNewer);

        // One unit recorded as stopped, nothing installed: a refused resume
        // restarts it and drops the record.
        let scratch = Scratch::new("legacy-refused");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        plant(&folder, &legacy_bytes(&folder, &binary, &record(1, false)));
        let units = FakeUnits::default();
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        assert_eq!(
            run_once(&journal, &installer, &refusing, &units),
            Outcome::Refused(Refusal::NotNewer)
        );
        assert_eq!(calls(&units), strings(&["start:enclos.test.sb.first"]));
        assert!(entries(&folder).is_empty(), "the record is cleared");
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.6.0");

        // The same record, resumed by a candidate that verifies: the update
        // goes on from it.
        plant(&folder, &legacy_bytes(&folder, &binary, &record(1, false)));
        let units = FakeUnits::default();
        assert_eq!(
            run_once(&journal, &installer, &FakeVerifier, &units),
            Outcome::Updated
        );
        assert_eq!(calls(&units), strings(&[STOP_BOTH, START_BOTH].concat()));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert!(entries(&folder).is_empty());

        // Every unit stopped and nothing recorded as installed, while the
        // old code's installer had already put the candidate in place: the
        // candidate is now not newer. Each refused resume restores both
        // units and keeps the record, byte for byte, as an unconfirmed
        // install.
        let scratch = Scratch::new("legacy-unconfirmed");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let planted = legacy_bytes(&folder, &binary, &record(2, false));
        plant(&folder, &planted);
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        installer
            .install(&verified(b"enclos 0.7.0"))
            .expect("the old code installed before it died");
        let kept = Record {
            installing: true,
            ..record(2, false)
        };
        for attempt in ["first", "second"] {
            let units = FakeUnits::default();
            assert_eq!(
                run_once(&journal, &installer, &refusing, &units),
                Outcome::InstallUnconfirmed(Refusal::NotNewer),
                "{attempt}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH), "{attempt}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                planted,
                "{attempt}: the record is kept as it was"
            );
            assert_eq!(journal.load().expect("load"), Some(kept.clone()));
            assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        }

        // A candidate verifying with the recorded digest installs the same
        // checked bytes under stopped units and finishes.
        let units = FakeUnits::default();
        assert_eq!(
            run_once(&journal, &installer, &FakeVerifier, &units),
            Outcome::Updated
        );
        assert_eq!(calls(&units), strings(&[STOP_BOTH, START_BOTH].concat()));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert!(entries(&folder).is_empty());
    }

    #[test]
    fn a_corrupt_version_1_journal_is_refused_before_any_effect() {
        let scratch = Scratch::new("legacy-corrupt");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let valid =
            String::from_utf8(legacy_bytes(&folder, &binary, &record(2, false))).expect("utf-8");

        // The last checksum digit changed.
        let last = valid.len() - 3;
        let digit = if &valid[last..=last] == "0" { "1" } else { "0" };
        let checksum = format!("{}{digit}{}", &valid[..last], &valid[last + 1..]);
        // The record changed under the checksum it had.
        let record_changed = valid.replace("\"installed\":false", "\"installed\":true");
        // The same envelope in another form.
        let spaced = valid.replacen('{', "{ ", 1);
        let repeated = valid.replacen(
            "\"version\":1,\"folder\":",
            "\"folder\":\"\",\"version\":1,\"folder\":",
            1,
        );
        // `valid` changed by `change` with its checksum empty, then signed
        // again over the changed bytes, as a writer would sign them.
        let resigned = |change: &dyn Fn(&str) -> String| {
            let key = "\"checksum\":\"";
            let at = valid.rfind(key).expect("a checksum") + key.len();
            let unsigned = change(&format!("{}\"}}", &valid[..at]));
            let sum = hex(&sha256(unsigned.as_bytes()));
            unsigned.replace("\"checksum\":\"\"", &format!("\"checksum\":\"{sum}\""))
        };
        assert_eq!(
            resigned(&str::to_owned),
            valid,
            "resigning alone changes nothing"
        );
        // An install mark written as a field, correctly signed: no enclos
        // journal holds one.
        let installing_field = resigned(&|unsigned| {
            unsigned.replace(
                "\"installed\":false",
                "\"installing\":true,\"installed\":false",
            )
        });
        // Another version, correctly signed.
        let version_2 =
            resigned(&|unsigned| unsigned.replacen("\"version\":1,", "\"version\":2,", 1));

        for (case, bytes) in [
            ("checksum", checksum),
            ("record changed", record_changed),
            ("spaced", spaced),
            ("repeated field", repeated),
            ("installing field", installing_field),
            ("version 2", version_2),
        ] {
            assert_ne!(bytes, valid, "{case}");
            plant(&folder, bytes.as_bytes());
            let err = journal.load().expect_err(case);
            assert!(
                err.what.contains("checksum")
                    || err.what.contains("exact form")
                    || err.what.contains("not a journal")
                    || err.what.contains("version 2, not 1"),
                "{case}: {err}"
            );

            let units = FakeUnits::default();
            let installer = BinaryInstaller::new(binary.clone()).expect("installer");
            let outcome = run_once(&journal, &installer, &FakeVerifier, &units);
            assert!(
                matches!(
                    &outcome,
                    Outcome::Refused(Refusal::JournalUnreadable { .. })
                ),
                "{case}: {outcome:?}"
            );
            assert!(calls(&units).is_empty(), "{case}: no unit was touched");
            assert_eq!(
                std::fs::read(&binary).expect("read"),
                b"enclos 0.6.0",
                "{case}: nothing was installed"
            );
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                bytes.as_bytes(),
                "{case}: the refused file is left as it was"
            );
            assert_eq!(
                entries(&folder),
                BTreeSet::from([JOURNAL_FILE.to_owned()]),
                "{case}"
            );
        }
    }

    /// The install succeeds and the save recording it fails at its rename:
    /// the journal keeps the record that the install started. A resume
    /// whose candidate is now not newer restores the units and keeps that
    /// record, as often as it is refused; one whose candidate verifies with
    /// the recorded digest installs the same checked bytes again.
    #[test]
    fn a_failed_save_of_the_install_keeps_it_unconfirmed_until_its_bytes_finish_it() {
        let scratch = Scratch::new("record-install-rename");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");

        let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
        failing.fail_saves_at(HALT_BEFORE_RENAME, |record| record.installed);
        let units = FakeUnits::default();
        let outcome = run_once(&failing, &installer, &FakeVerifier, &units);
        assert!(
            matches!(
                &outcome,
                Outcome::Interrupted { step: Step::RecordInstall, error } if error.contains("cannot replace")
            ),
            "{outcome:?}"
        );
        assert_eq!(calls(&units), strings(&STOP_BOTH));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert_eq!(entries(&folder), BTreeSet::from([JOURNAL_FILE.to_owned()]));
        drop(failing);

        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        assert_eq!(
            journal.load().expect("load"),
            Some(Record {
                installing: true,
                ..record(2, false)
            })
        );

        let refusing = RefusingVerifier(Refusal::NotNewer);
        let kept = Record {
            installing: true,
            ..record(2, false)
        };
        let saved = std::fs::read(folder.join(JOURNAL_FILE)).expect("read");
        for attempt in ["first", "second"] {
            let units = FakeUnits::default();
            assert_eq!(
                run_once(&journal, &installer, &refusing, &units),
                Outcome::InstallUnconfirmed(Refusal::NotNewer),
                "{attempt}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH), "{attempt}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                saved,
                "{attempt}: the record is kept as it was"
            );
            assert_eq!(
                journal.load().expect("load"),
                Some(kept.clone()),
                "{attempt}"
            );
            assert_eq!(
                std::fs::read(&binary).expect("read"),
                b"enclos 0.7.0",
                "{attempt}"
            );
        }

        let before = std::fs::metadata(&binary).expect("binary").ino();
        let units = FakeUnits::default();
        assert_eq!(
            run_once(&journal, &installer, &FakeVerifier, &units),
            Outcome::Updated
        );
        assert_eq!(calls(&units), strings(&[STOP_BOTH, START_BOTH].concat()));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert_ne!(
            std::fs::metadata(&binary).expect("binary").ino(),
            before,
            "the checked bytes were installed once more"
        );
        assert!(entries(&folder).is_empty());
    }

    /// The install succeeds and the save recording it replaces the old
    /// record, then fails to sync the folder: the journal says installed,
    /// and binds the binary now in place. A resume refused as not newer
    /// finds the install recorded for this exact request and only
    /// restarts.
    #[test]
    fn a_folder_sync_failure_after_the_install_is_saved_goes_on_from_that_record() {
        let scratch = Scratch::new("record-install-sync");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");

        let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
        failing.fail_saves_at(HALT_BEFORE_FOLDER_SYNC, |record| record.installed);
        let units = FakeUnits::default();
        let outcome = run_once(&failing, &installer, &FakeVerifier, &units);
        assert!(
            matches!(
                &outcome,
                Outcome::Interrupted { step: Step::RecordInstall, error } if error.contains("cannot be synced")
            ),
            "{outcome:?}"
        );
        assert_eq!(calls(&units), strings(&STOP_BOTH));
        drop(failing);
        let installed = std::fs::metadata(&binary).expect("binary").ino();

        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        assert_eq!(journal.load().expect("load"), Some(record(2, true)));
        let units = FakeUnits::default();
        assert_eq!(
            run_once(
                &journal,
                &installer,
                &RefusingVerifier(Refusal::NotNewer),
                &units
            ),
            Outcome::Updated
        );
        assert_eq!(calls(&units), strings(&START_BOTH));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert_eq!(
            std::fs::metadata(&binary).expect("binary").ino(),
            installed,
            "nothing was installed again"
        );
        assert!(entries(&folder).is_empty());
    }

    /// The installer replaces the binary and then fails to sync its folder:
    /// the run is interrupted at the install, the record of the started
    /// install is kept, and a resume refused as not newer keeps it while it
    /// restores the units.
    #[test]
    fn an_install_whose_folder_sync_fails_stays_unconfirmed() {
        let scratch = Scratch::new("install-sync");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");

        let mut failing = BinaryInstaller::new(binary.clone()).expect("installer");
        failing.fail_folder_sync();
        let units = FakeUnits::default();
        let outcome = run_once(&journal, &failing, &FakeVerifier, &units);
        assert!(
            matches!(
                &outcome,
                Outcome::Interrupted { step: Step::Install, error } if error.contains("cannot be synced")
            ),
            "{outcome:?}"
        );
        assert_eq!(calls(&units), strings(&STOP_BOTH));
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
        assert_eq!(
            journal.load().expect("load"),
            Some(Record {
                installing: true,
                ..record(2, false)
            })
        );

        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let units = FakeUnits::default();
        assert_eq!(
            run_once(
                &journal,
                &installer,
                &RefusingVerifier(Refusal::NotNewer),
                &units
            ),
            Outcome::InstallUnconfirmed(Refusal::NotNewer)
        );
        assert_eq!(calls(&units), strings(&START_BOTH));
        assert_eq!(
            journal.load().expect("load"),
            Some(Record {
                installing: true,
                ..record(2, false)
            })
        );
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.7.0");
    }

    /// Whether `outcome` is an interruption of a restore whose save failed
    /// with an error containing `error`, the restarted unit left running.
    fn restore_save_failed(outcome: &Outcome, error: &str) -> bool {
        matches!(
            outcome,
            Outcome::Interrupted { step: Step::Restart, error: got }
                if got.contains(error) && got.contains("is left running")
        )
    }

    /// A refused resume restarts the one unit its record lists and saves
    /// the record without it; that save fails after the rename, at the
    /// folder sync. In this fixture the journal then holds the new record,
    /// and the unit is started and never stopped again. The next refused
    /// resume, with the failure still injected, has nothing left to restart
    /// and clears the record.
    #[test]
    fn a_restore_whose_save_fails_after_the_rename_leaves_the_unit_running() {
        let scratch = Scratch::new("restore-sync");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let refusing = RefusingVerifier(Refusal::NotNewer);
        let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
        plant(&folder, &legacy_bytes(&folder, &binary, &record(1, false)));
        failing.fail_saves_at(HALT_BEFORE_FOLDER_SYNC, |record| record.stopped.is_empty());
        let units = FakeUnits::default();
        let outcome = run_once(&failing, &installer, &refusing, &units);
        assert!(
            restore_save_failed(&outcome, "cannot be synced"),
            "{outcome:?}"
        );
        assert_eq!(
            calls(&units),
            strings(&START_BOTH[..1]),
            "started, and not stopped again"
        );
        assert_eq!(
            failing.load().expect("load"),
            Some(record(0, false)),
            "the new record, which omits the running unit"
        );

        let units = FakeUnits::default();
        assert_eq!(
            run_once(&failing, &installer, &refusing, &units),
            Outcome::Refused(Refusal::NotNewer)
        );
        assert!(calls(&units).is_empty(), "nothing is stopped or started");
        assert!(entries(&folder).is_empty(), "the record is cleared");
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.6.0");
    }

    /// The same restore over a record of a completed install that lists
    /// both units, with every save failing at the folder sync. Each refused
    /// resume restarts the first unit the visible record lists, and the
    /// renamed record omits it while still listing the unit after it and
    /// still saying the install completed. No unit is stopped, and the run
    /// that finds nothing left to restart finishes the recorded install.
    #[test]
    fn repeated_restore_saves_failing_after_the_rename_restart_each_unit_once() {
        let scratch = Scratch::new("restore-sync-repeated");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let refusing = RefusingVerifier(Refusal::NotNewer);
        let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
        plant(&folder, &legacy_bytes(&folder, &binary, &record(2, true)));
        failing.fail_saves_at(HALT_BEFORE_FOLDER_SYNC, |_| true);

        let units = FakeUnits::default();
        let outcome = run_once(&failing, &installer, &refusing, &units);
        assert!(
            restore_save_failed(&outcome, "cannot be synced"),
            "{outcome:?}"
        );
        assert_eq!(calls(&units), strings(&START_BOTH[..1]));
        assert_eq!(
            failing.load().expect("load"),
            Some(Record {
                stopped: names()[1..].to_vec(),
                ..record(2, true)
            }),
            "the unit not yet restarted is still listed, and the install still recorded"
        );

        let units = FakeUnits::default();
        let outcome = run_once(&failing, &installer, &refusing, &units);
        assert!(
            restore_save_failed(&outcome, "cannot be synced"),
            "{outcome:?}"
        );
        assert_eq!(calls(&units), strings(&START_BOTH[1..]));
        assert_eq!(failing.load().expect("load"), Some(record(0, true)));

        let units = FakeUnits::default();
        assert_eq!(
            run_once(&failing, &installer, &refusing, &units),
            Outcome::Updated
        );
        assert!(calls(&units).is_empty());
        assert!(entries(&folder).is_empty());
    }

    /// The restore's save fails at the rename, every time: the journal
    /// keeps the previous record, which lists the restarted unit, and the
    /// unit is not stopped again. A retry restarts it again, which a
    /// restart allows on a running unit; once a save works, the refused
    /// resume restarts it once more and clears the record.
    #[test]
    fn a_restore_whose_save_fails_before_the_rename_leaves_the_unit_running() {
        let scratch = Scratch::new("restore-rename");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        let refusing = RefusingVerifier(Refusal::NotNewer);
        let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
        let planted = legacy_bytes(&folder, &binary, &record(1, false));
        plant(&folder, &planted);
        failing.fail_saves_at(HALT_BEFORE_RENAME, |record| record.stopped.is_empty());
        for attempt in ["first", "second"] {
            let units = FakeUnits::default();
            let outcome = run_once(&failing, &installer, &refusing, &units);
            assert!(
                restore_save_failed(&outcome, "cannot replace"),
                "{attempt}: {outcome:?}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH[..1]), "{attempt}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                planted,
                "{attempt}: the previous record, which lists the running unit"
            );
            assert_eq!(
                entries(&folder),
                BTreeSet::from([JOURNAL_FILE.to_owned()]),
                "{attempt}"
            );
        }
        drop(failing);

        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let units = FakeUnits::default();
        assert_eq!(
            run_once(&journal, &installer, &refusing, &units),
            Outcome::Refused(Refusal::NotNewer)
        );
        assert_eq!(calls(&units), strings(&START_BOTH[..1]));
        assert!(entries(&folder).is_empty());
        assert_eq!(std::fs::read(&binary).expect("read"), b"enclos 0.6.0");
    }

    /// A restore is interrupted in its save, as a killed process would be
    /// (no cleanup), before or after the rename. A fresh journal then loads
    /// the previous record (which lists the restarted unit) or the new one
    /// (which omits it). The fake units saw the start and no stop, and a
    /// refused resume over either record ends with nothing listed and the
    /// record cleared.
    #[test]
    fn a_restore_interrupted_in_its_save_resumes_from_either_record() {
        for (step, found, restarted) in [
            (HALT_BEFORE_RENAME, record(1, false), &START_BOTH[..1]),
            (HALT_BEFORE_FOLDER_SYNC, record(0, false), &[][..]),
        ] {
            let scratch = Scratch::new("restore-halt");
            let folder = scratch.join("journal");
            let binary = scratch.binary(b"enclos 0.6.0");
            let installer = BinaryInstaller::new(binary.clone()).expect("installer");
            let refusing = RefusingVerifier(Refusal::NotNewer);
            let mut halting = JournalFile::open(&folder, binary.clone()).expect("open");
            plant(&folder, &legacy_bytes(&folder, &binary, &record(1, false)));
            halting.halt_at(step);
            let units = FakeUnits::default();
            let outcome = run_once(&halting, &installer, &refusing, &units);
            assert!(
                restore_save_failed(&outcome, "halted"),
                "{step}: {outcome:?}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH[..1]), "{step}");
            drop(halting);

            let journal = JournalFile::open(&folder, binary.clone()).expect("open");
            assert_eq!(journal.load().expect("load"), Some(found), "{step}");
            let units = FakeUnits::default();
            assert_eq!(
                run_once(&journal, &installer, &refusing, &units),
                Outcome::Refused(Refusal::NotNewer),
                "{step}"
            );
            assert_eq!(calls(&units), strings(restarted), "{step}");
            assert!(entries(&folder).is_empty(), "{step}");
        }
    }

    /// A refused resume over an unconfirmed install saves nothing, so a
    /// journal whose every save would fail, before or after the rename,
    /// changes nothing: both units are restarted, and the same file (same
    /// inode, same bytes) still holds the record of the install.
    #[test]
    fn an_unconfirmed_install_is_kept_when_every_save_would_fail() {
        for step in [HALT_BEFORE_RENAME, HALT_BEFORE_FOLDER_SYNC] {
            let scratch = Scratch::new("unconfirmed-failing");
            let folder = scratch.join("journal");
            let binary = scratch.binary(b"enclos 0.6.0");
            let installer = BinaryInstaller::new(binary.clone()).expect("installer");
            let mut failing = JournalFile::open(&folder, binary.clone()).expect("open");
            let planted = legacy_bytes(&folder, &binary, &record(2, false));
            plant(&folder, &planted);
            let inode = std::fs::metadata(folder.join(JOURNAL_FILE))
                .expect("journal")
                .ino();
            failing.fail_saves_at(step, |_| true);
            let units = FakeUnits::default();
            assert_eq!(
                run_once(
                    &failing,
                    &installer,
                    &RefusingVerifier(Refusal::NotNewer),
                    &units
                ),
                Outcome::InstallUnconfirmed(Refusal::NotNewer),
                "{step}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH), "{step}");
            let path = folder.join(JOURNAL_FILE);
            assert_eq!(std::fs::read(&path).expect("read"), planted, "{step}");
            assert_eq!(
                std::fs::metadata(&path).expect("journal").ino(),
                inode,
                "{step}: no save replaced the file"
            );
            assert_eq!(
                failing.load().expect("load"),
                Some(Record {
                    installing: true,
                    ..record(2, false)
                }),
                "{step}"
            );
        }
    }

    /// `record` with its reference padded so that the largest record of
    /// its update takes exactly `MAX_JOURNAL_BYTES - short` bytes in
    /// `journal`.
    fn padded(journal: &JournalFile, record: Record, short: u64) -> Record {
        let base = journal.largest(&record).expect("measure");
        let pad = (MAX_JOURNAL_BYTES - short)
            .checked_sub(base)
            .expect("a small record");
        let mut padded = record;
        padded
            .source
            .reference
            .push_str(&"x".repeat(usize::try_from(pad).expect("a length")));
        assert_eq!(
            journal.largest(&padded).expect("measure"),
            MAX_JOURNAL_BYTES - short
        );
        padded
    }

    /// An old journal whose update's largest record takes exactly
    /// [`MAX_JOURNAL_BYTES`] loads and drives recovery: the install mark
    /// adds no byte to the measure, so no old journal at the bound is
    /// refused. One byte more is refused before any effect, as before.
    #[test]
    fn a_version_1_journal_at_the_size_bound_drives_service_recovery() {
        let refusing = RefusingVerifier(Refusal::NotNewer);

        // One unit stopped, nothing installed: restarted, record cleared.
        let scratch = Scratch::new("legacy-bound-refused");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let one = padded(&journal, record(1, false), 0);
        let bytes = legacy_bytes(&folder, &binary, &one);
        assert!(bytes.len() as u64 <= MAX_JOURNAL_BYTES);
        plant(&folder, &bytes);
        assert_eq!(journal.load().expect("at the bound"), Some(one));
        let units = FakeUnits::default();
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        assert_eq!(
            run_once(&journal, &installer, &refusing, &units),
            Outcome::Refused(Refusal::NotNewer)
        );
        assert_eq!(calls(&units), strings(&["start:enclos.test.sb.first"]));
        assert!(entries(&folder).is_empty(), "the record is cleared");

        // Every unit stopped, nothing recorded as installed, and the
        // candidate already in place: both units restored, record kept
        // byte for byte, for each refused resume.
        let scratch = Scratch::new("legacy-bound-unconfirmed");
        let folder = scratch.join("journal");
        let binary = scratch.binary(b"enclos 0.6.0");
        let journal = JournalFile::open(&folder, binary.clone()).expect("open");
        let both = padded(&journal, record(2, false), 0);
        let planted = legacy_bytes(&folder, &binary, &both);
        plant(&folder, &planted);
        let installer = BinaryInstaller::new(binary.clone()).expect("installer");
        installer
            .install(&verified(b"enclos 0.7.0"))
            .expect("the old code installed before it died");
        assert_eq!(
            journal.load().expect("at the bound"),
            Some(Record {
                installing: true,
                ..both.clone()
            })
        );
        for attempt in ["first", "second"] {
            let units = FakeUnits::default();
            assert_eq!(
                run_once(&journal, &installer, &refusing, &units),
                Outcome::InstallUnconfirmed(Refusal::NotNewer),
                "{attempt}"
            );
            assert_eq!(calls(&units), strings(&START_BOTH), "{attempt}");
            assert_eq!(
                std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
                planted,
                "{attempt}"
            );
        }
        // Saving the marked record at the bound is admitted and writes the
        // same bytes.
        journal
            .save(&Record {
                installing: true,
                ..both.clone()
            })
            .expect("a save at the bound");
        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
            legacy_bytes(&folder, &binary, &both)
        );

        // One byte past the bound: refused, nothing touched, file kept.
        let over = {
            let mut over = both;
            over.source.reference.push('x');
            over
        };
        let bytes = legacy_bytes(&folder, &binary, &over);
        plant(&folder, &bytes);
        let err = journal.load().expect_err("past the bound");
        assert!(err.what.contains("could take"), "{err}");
        let units = FakeUnits::default();
        assert!(matches!(
            run_once(&journal, &installer, &FakeVerifier, &units),
            Outcome::Refused(Refusal::JournalUnreadable { .. })
        ));
        assert!(calls(&units).is_empty());
        assert_eq!(
            std::fs::read(folder.join(JOURNAL_FILE)).expect("read"),
            bytes
        );
    }
}
