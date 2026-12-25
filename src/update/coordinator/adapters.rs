//! Production adapters for the coordinator's ports.
//!
//! - [`JournalFile`] keeps the coordinator's [`Record`] in one file of the
//!   install's own private folder, bound to that folder and to the installed
//!   binary, and returns from a save only once the new record is written,
//!   flushed, moved over the old one and its folder synced.
//! - [`BinaryInstaller`] installs the checked bytes of a [`Verified`], and
//!   nothing else: never a path, an archive or a download.
//! - [`UnitServices`] maps the coordinator's [`Services`] onto
//!   [`UpdateUnits`], the two operations an update needs from the service
//!   manager. No implementation of [`UpdateUnits`] is provided here (see its
//!   documentation).
//!
//! Nothing outside this module's tests constructs any of them: the
//! coordinator's [`super::run`] still has no production caller and no
//! production verifier. "Durable" here means what `fsync` of the file and of
//! its folder gives on Linux. This module claims nothing about power loss,
//! macOS, two processes saving at once (there is no lock), restoring the old
//! binary, or an end-to-end update.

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

/// The journal's name in the install's private folder.
pub const JOURNAL_FILE: &str = "host-update.json";

/// The name a save stages the next record under, before it replaces
/// [`JOURNAL_FILE`].
pub const TEMP_FILE: &str = "host-update.json.new";

/// The most a journal holds; a larger file is not one enclos wrote.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

/// The only journal format this module writes and reads.
const VERSION: u32 = 1;

/// The halt point after the staged record is synced and before the rename.
#[cfg(test)]
pub(crate) const HALT_BEFORE_RENAME: &str = "staged, before the rename";

/// The halt point after the rename and before the folder sync.
#[cfg(test)]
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
/// else.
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
/// renames it over [`JOURNAL_FILE`] and syncs the folder, and returns only
/// then: the file is the old record or the new one, never a mixture, and a
/// record the coordinator saved before an effect is the one a resumed run
/// loads. A refused load leaves the file exactly as it was.
pub struct JournalFile {
    dir: File,
    dir_path: PathBuf,
    binary: PathBuf,
    #[cfg(test)]
    halt: Option<&'static str>,
}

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
        Ok(Some(envelope.record))
    }

    /// Returns only once `record` is durable: written to [`TEMP_FILE`] and
    /// synced, renamed over [`JOURNAL_FILE`], and the folder synced. On an
    /// error the staged file is removed while it is still the one written,
    /// and the previous record stays as it was.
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
        if let Err(e) = rustix::fs::renameat(&self.dir, TEMP_FILE, &self.dir, JOURNAL_FILE) {
            remove_if_same(&self.dir, TEMP_FILE, id);
            return Err(self.unwritable(format!(
                "{TEMP_FILE} cannot replace the previous record ({e})"
            )));
        }

        #[cfg(test)]
        self.halted(HALT_BEFORE_FOLDER_SYNC)?;
        self.dir.sync_all().map_err(|e| {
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
/// install makes a resumed run install once more.
pub struct BinaryInstaller {
    binary: PathBuf,
    folder: PathBuf,
    name: std::ffi::OsString,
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
        })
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
        dir.sync_all().map_err(|e| {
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
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crate::layout::Os;
    use crate::update::coordinator::{
        Candidate, Outcome, Ports, Refusal, SourceRequirements, UpdateRequest, Verifier, run_on,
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
            })
        }
    }

    /// Records the calls it receives; fails `start` when told to.
    #[derive(Default)]
    struct FakeUnits {
        calls: RefCell<Vec<String>>,
        fail_start: bool,
    }

    impl UpdateUnits for FakeUnits {
        fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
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
        };

        // Every unit stopped and recorded; nothing recorded as installed.
        let before = record(2, false);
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
                "start:enclos.test.sb.first".to_owned(),
                "start:enclos.test.sb.second".to_owned()
            ],
            "no unit is stopped again; every unit is started"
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
}
