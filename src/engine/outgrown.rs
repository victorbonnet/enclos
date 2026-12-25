//! A program that goes on running while `enclos init` of a later enclos
//! upgrades `state.db` can neither read nor write it any more: a proxy
//! would refuse every connection, and the bridge would collect no refusal,
//! for as long as they run. So each looks at the database's schema as it
//! runs and ends once it is newer than its own, for the service manager to
//! start the program that is at its path by then. A program that is still
//! the same there would only end again, so it is waited for.
//!
//! `enclos launch` does not do this: ending it ends the agents' work.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::Engine;
use crate::error::Result;
use crate::state::sqlite::SqliteStateStore;
use crate::state::{StateError, StateStore, Wait};

/// How often a program looks at the schema, and at its own file.
#[cfg(not(test))]
const LOOK_EVERY: Duration = Duration::from_secs(3);
#[cfg(test)]
const LOOK_EVERY: Duration = Duration::from_millis(20);

/// How long one that starts to find a newer schema waits for its file to be
/// replaced before it ends: how often the service manager then starts it
/// again.
#[cfg(not(test))]
const START_WAIT: Duration = Duration::from_secs(5 * 60);
#[cfg(test)]
const START_WAIT: Duration = Duration::from_secs(2);

/// Watches for this program being outgrown.
pub struct Outgrown {
    store: SqliteStateStore,
    program: OwnProgram,
    /// Whether it goes on until its file is replaced: when what starts it
    /// again would start the same one.
    until_replaced: bool,
    what: &'static str,
}

impl Engine {
    /// The watch of this process, which is `what` (`proxy`), and ends only
    /// once its file is replaced given `until_replaced`.
    pub fn outgrown(&self, what: &'static str, until_replaced: bool) -> Outgrown {
        Outgrown {
            store: SqliteStateStore::new(
                self.layout.state_db(),
                self.layout.state_lock(),
                Wait::Background,
            ),
            program: OwnProgram::at(self.exe.as_deref()),
            until_replaced,
            what,
        }
    }
}

impl Outgrown {
    /// As the program starts: fails when the schema is newer than its own,
    /// once its file is replaced or [`START_WAIT`] passed when something
    /// starts it again each time it fails (`supervised`), else at once.
    pub fn check_at_start(&self, supervised: impl FnOnce() -> bool) -> Result<()> {
        let Some(newer) = self.newer() else {
            return Ok(());
        };
        if supervised() && !self.program.replaced() {
            eprintln!(
                "enclos {}: {newer}. The enclos program at {} is still this one: waiting for a newer one there",
                self.what,
                self.program.shown()
            );
            let begun = Instant::now();
            while begun.elapsed() < START_WAIT && !self.program.replaced() {
                std::thread::sleep(LOOK_EVERY);
            }
        }
        Err(newer.into())
    }

    /// Waits until this program is to end, and says why: `state.db` was
    /// upgraded past it, and its file replaced where it waits for that.
    pub fn wait(&self) -> StateError {
        let mut said = false;
        loop {
            if let Some(newer) = self.newer() {
                if !self.until_replaced || self.program.replaced() {
                    eprintln!(
                        "enclos {}: {newer}. This one ends, so that the newer one takes over",
                        self.what
                    );
                    return newer;
                }
                if !said {
                    said = true;
                    eprintln!(
                        "enclos {}: {newer}. It cannot be used until then: this one ends once the enclos program at {} is replaced",
                        self.what,
                        self.program.shown()
                    );
                }
            }
            std::thread::sleep(LOOK_EVERY);
        }
    }

    /// The error every use of `state.db` gives, if its schema is newer. One
    /// that cannot be read now is looked at again later.
    fn newer(&self) -> Option<StateError> {
        let schema = self.store.schema().ok()?;
        (schema.from > schema.to).then(|| StateError::NewerSchema {
            path: self.store.path().to_owned(),
            found: schema.from,
            current: schema.to,
        })
    }
}

/// The file this program runs from.
struct OwnProgram {
    path: Option<PathBuf>,
    file: Option<FileId>,
}

/// What tells one file from another put at its path, or written over it.
#[derive(PartialEq, Eq)]
struct FileId {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl FileId {
    fn of(path: &Path) -> Option<FileId> {
        let found = std::fs::metadata(path).ok()?;
        Some(FileId {
            device: found.dev(),
            inode: found.ino(),
            size: found.size(),
            changed: (found.mtime(), found.mtime_nsec()),
        })
    }
}

impl OwnProgram {
    fn at(path: Option<&Path>) -> OwnProgram {
        let Some(path) = path else {
            return OwnProgram {
                path: None,
                file: None,
            };
        };
        // On Linux the file that runs is known even when another was put at
        // its path between this process's start and now.
        let running = Path::new("/proc/self/exe");
        let own = std::fs::read_link(running).is_ok_and(|own| own == path);
        // How Linux names the path of a file replaced already.
        let path = match path.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
            Some(path) if own => Path::new(path),
            _ => path,
        };
        OwnProgram {
            file: FileId::of(if own { running } else { path }),
            path: Some(path.to_owned()),
        }
    }

    /// Whether another program is at its path now. Not when none is: the
    /// service manager could start nothing.
    fn replaced(&self) -> bool {
        let now = self.path.as_deref().and_then(FileId::of);
        now.is_some() && now != self.file
    }

    fn shown(&self) -> String {
        match &self.path {
            Some(path) => path.display().to_string(),
            None => "its path".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_replaced_by_another_file_and_not_by_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enclos");
        std::fs::write(&path, "one").unwrap();
        let program = OwnProgram::at(Some(&path));
        assert!(!program.replaced());
        // As the installer does: staged beside it, then moved over it.
        std::fs::write(dir.path().join("new"), "two").unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!program.replaced(), "nothing to start");
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert!(program.replaced());
        // This test's own program is where it was.
        let own = std::env::current_exe().unwrap();
        assert!(!OwnProgram::at(Some(&own)).replaced());
        assert!(!OwnProgram::at(None).replaced());
    }
}
