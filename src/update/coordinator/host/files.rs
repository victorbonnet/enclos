//! The copies an update makes of the binary and databases, and putting them
//! back. The caller holds the writer lock and stopped the services.
//!
//! A copy is never moved or changed after it is made. Each file written here
//! is written whole beside its place, synced, renamed over it, and its
//! folder synced.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use rustix::fs::{AtFlags, CWD, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use super::attempt::{AttemptFile, Copies, Copy, Phase};
use crate::update::coordinator::PortError;
use crate::update::coordinator::adapters::restore::{ChannelPlugin, Database, RestoreFiles};
use crate::update::coordinator::adapters::{hex, open_folder, refuse};

/// What SQLite keeps beside a database, which belongs to that database only.
const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];
const BINARY_COPY: &str = "enclos";

fn failed<'a>(what: &'a str, path: &'a Path) -> impl Fn(&dyn std::fmt::Display) -> PortError + 'a {
    move |e| refuse(format!("cannot {what} {}: {e}", path.display()))
}

/// Where one attempt's copies are, and what they are copies of.
pub(super) struct HostFiles<'a> {
    pub data: &'a Path,
    pub binary: &'a Path,
    pub copies: PathBuf,
    pub attempts: &'a AttemptFile,
}

/// A database held for the duration of a fixture operation.
pub(super) struct Held {
    _conn: Connection,
    file: File,
}

impl Held {
    /// Takes the database lock used by this fixture.
    fn take(path: &Path) -> Result<Held, PortError> {
        let cannot = failed("take alone", path);
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|e| cannot(&e))?;
        let ready = || -> rusqlite::Result<(i64, String)> {
            conn.busy_timeout(Duration::from_millis(200))?;
            conn.pragma_update_and_check(None, "locking_mode", "EXCLUSIVE", |_| Ok(()))?;
            conn.execute_batch("BEGIN EXCLUSIVE; COMMIT")?;
            let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            let check = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
            Ok((busy, check))
        };
        let (busy, check) = ready().map_err(|e| cannot(&e))?;
        if busy != 0 || check != "ok" {
            return Err(cannot(&"it is in use or damaged"));
        }
        let file = File::open(path).map_err(|e| cannot(&e))?;
        Ok(Held { _conn: conn, file })
    }
}

/// Refuses when SQLite reports the database busy or locked.
fn refuse_in_use(path: &Path) -> Result<(), PortError> {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    let taken = || -> rusqlite::Result<()> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_millis(200))?;
        conn.pragma_update_and_check(None, "locking_mode", "EXCLUSIVE", |_| Ok(()))?;
        conn.execute_batch("BEGIN EXCLUSIVE; COMMIT")
    };
    match taken() {
        Err(e) if matches!(e.sqlite_error_code(), Some(DatabaseBusy | DatabaseLocked)) => {
            Err(failed("replace", path)(&e))
        }
        _ => Ok(()),
    }
}

impl HostFiles<'_> {
    fn database(&self, database: Database) -> PathBuf {
        self.data.join(database.file_name())
    }

    /// Copies the binary and each database that exists. The databases stay
    /// taken until what is returned beside the copies is dropped.
    pub fn copy(&self) -> Result<(Copies, Vec<Held>), PortError> {
        let folder = failed("create", &self.copies);
        rustix::fs::mkdirat(CWD, &self.copies, Mode::from_raw_mode(0o700))
            .map_err(|e| folder(&e))?;
        let parent = self.copies.parent().expect("in the recovery folder");
        sync(parent)?;

        let mode = std::os::unix::fs::MetadataExt::mode(
            &std::fs::symlink_metadata(self.binary).map_err(|e| failed("copy", self.binary)(&e))?,
        ) & 0o777;
        let source = open_source(self.binary)?;
        let binary = Copy {
            sha256: replace(&source, &self.copies.join(BINARY_COPY), 0o600, None)?,
            mode,
        };
        let mut held = Vec::new();
        let mut one = |database: Database| -> Result<Option<Copy>, PortError> {
            let path = self.database(database);
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(failed("copy", &path)(&e)),
                Ok(_) => {}
            }
            let taken = Held::take(&path)?;
            let to = self.copies.join(database.file_name());
            let sha256 = replace(&taken.file, &to, 0o600, None)?;
            held.push(taken);
            Ok(Some(Copy {
                sha256,
                mode: 0o600,
            }))
        };
        let copies = Copies {
            binary,
            state: one(Database::State)?,
            probe_sources: one(Database::ProbeSources)?,
            app: one(Database::App)?,
        };
        Ok((copies, held))
    }

    /// The copies, once the attempt durably says their restore began. An
    /// attempt past it refuses: the databases may hold new work.
    fn begun(&self) -> Result<Copies, PortError> {
        self.attempts.advance(Phase::Restoring)?;
        self.attempts
            .load()?
            .and_then(|a| a.copies)
            .ok_or_else(|| refuse("the host-update record names no copies"))
    }

    fn put_back(&self, name: &str, copy: &Copy, to: &Path) -> Result<(), PortError> {
        let source = open_source(&self.copies.join(name))?;
        replace(&source, to, copy.mode, Some(&copy.sha256)).map(drop)
    }

    /// Removes this attempt's copies, once it is over.
    pub fn remove_copies(&self) -> Result<(), PortError> {
        match std::fs::remove_dir_all(&self.copies) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(failed("remove", &self.copies)(&e))
            }
            _ => sync(self.copies.parent().expect("in the recovery folder")),
        }
    }
}

impl RestoreFiles for HostFiles<'_> {
    fn restore_binary(&self) -> Result<(), PortError> {
        let copies = self.begun()?;
        self.put_back(BINARY_COPY, &copies.binary, self.binary)
    }

    fn restore_database(&self, database: Database) -> Result<(), PortError> {
        let copies = self.begun()?;
        let copy = match database {
            Database::State => copies.state,
            Database::ProbeSources => copies.probe_sources,
            Database::App => copies.app,
        };
        let path = self.database(database);
        // Check before replacing the database.
        refuse_in_use(&path)?;
        for side in SIDE_FILES {
            let mut name = path.clone().into_os_string();
            name.push(side);
            remove(Path::new(&name))?;
        }
        match copy {
            Some(copy) => self.put_back(database.file_name(), &copy, &path)?,
            None => remove(&path)?,
        }
        sync(self.data)
    }

    fn restore_channel_plugin(&self, plugin: &ChannelPlugin) -> Result<(), PortError> {
        Err(refuse(format!(
            "no copy of the channel plugin {plugin} was made"
        )))
    }
}

fn open_source(path: &Path) -> Result<File, PortError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(CWD, path, flags, Mode::empty())
        .map(File::from)
        .map_err(|e| failed("read", path)(&e))
}

fn sync(folder: &Path) -> Result<(), PortError> {
    open_folder(folder)
        .map_err(|e| failed("open", folder)(&e))?
        .sync_all()
        .map_err(|e| failed("sync", folder)(&e))
}

fn remove(path: &Path) -> Result<(), PortError> {
    match rustix::fs::unlinkat(CWD, path, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(failed("remove", path)(&e)),
    }
}

/// Puts the bytes of `source` at `to`, whole and synced, and returns their
/// SHA-256. When `expected` is another one, `to` is left as it was.
fn replace(
    mut source: &File,
    to: &Path,
    mode: u32,
    expected: Option<&str>,
) -> Result<String, PortError> {
    let cannot = failed("write", to);
    let (Some(folder), Some(name)) = (to.parent(), to.file_name()) else {
        return Err(cannot(&"it names no file"));
    };
    let mut staged_name = std::ffi::OsString::from(".");
    staged_name.push(name);
    staged_name.push(".host-update");
    let staged = folder.join(staged_name);
    // Only this fixture, under the writer lock, makes this name.
    remove(&staged)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let mut file = rustix::fs::openat(CWD, &staged, flags, Mode::from_raw_mode(0o600))
        .map(File::from)
        .map_err(|e| cannot(&e))?;
    let written = (|| {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = source.read(&mut buffer).map_err(|e| cannot(&e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
            file.write_all(&buffer[..n]).map_err(|e| cannot(&e))?;
        }
        let sha256 = hex(&hasher.finalize());
        if expected.is_some_and(|expected| expected != sha256) {
            return Err(cannot(&"its copy is damaged"));
        }
        rustix::fs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(|e| cannot(&e))?;
        file.sync_all().map_err(|e| cannot(&e))?;
        rustix::fs::renameat(CWD, &staged, CWD, to).map_err(|e| cannot(&e))?;
        Ok(sha256)
    })();
    if written.is_err() {
        let _ = remove(&staged);
    }
    let sha256 = written?;
    sync(folder)?;
    Ok(sha256)
}
