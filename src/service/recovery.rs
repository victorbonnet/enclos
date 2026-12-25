//! Service recovery: stop a bounded set of services that ran, keep a durable
//! record of exactly which, and start those same services again later, also
//! after the process stopping them died. A building block for the restore of
//! ADR 0093 (proposed), steps 3 and 6 as far as services go; not the updater.
//!
//! Linux only, over the [`ServiceManager`] trait (systemd user units on the
//! host, the fake manager `FakeServices` in tests). Nothing here claims macOS
//! behavior.
//!
//! # API
//!
//! - [`Scope::new`]`(prefix, keep)`: the services in play, every installed
//!   label that starts with `prefix` (`enclos.<install>.` or
//!   `enclos.<install>.<sandbox>.`, ending with a dot) except the labels in
//!   `keep` (at most [`MAX_KEEP`]), which are never read, stopped or started:
//!   such as the update's own service.
//! - [`ServiceRecovery::open`]`(root, manager)`: the caller's recovery folder,
//!   an existing absolute directory, not a symbolic link, owned by this user
//!   and with no access for group or others. Every file operation is relative
//!   to the folder opened here.
//! - [`ServiceRecovery::begin`]`(scope, units)`: refuses unless the folder
//!   holds no journal and no partly written one; takes the inventory; checks
//!   that `units` gives a definition for every service that runs; writes the
//!   journal in phase `stopping`; stops each service that ran, in label order;
//!   checks none of them is still installed; writes phase `stopped`.
//! - [`ServiceRecovery::restore`]`(units)`: both the normal end and the
//!   recovery after an interruption. Reads the journal; once `restored`, does
//!   nothing and asks the manager nothing. Otherwise writes `restoring`, reads
//!   what each journaled service that ran does now, starts those that do not
//!   run, checks that every one runs, and writes `restored`.
//! - [`ServiceRecovery::inspect`]: the journal, read and checked, with no
//!   manager call, for a status that must not guess.
//! - [`ServiceRecovery::clear`]: removes a `restored` journal, and nothing
//!   else, so that a later `begin` may run.
//!
//! # Inventory
//!
//! Listed twice with [`ServiceManager::installed`] around one
//! [`ServiceManager::run_state`] of each label: the two listings must be
//! equal, every label at most [`MAX_LABEL_LEN`] bytes under the prefix, at
//! most [`MAX_ENTRIES`] of them, and each one [`RunState::Runs`] (recorded
//! `runs`, stopped and restored) or [`RunState::Stopped`] (recorded
//! `stopped`, never touched). A label being stopped, a state the manager
//! cannot give, a list it cannot vouch for ([`ServiceManager::can_list`]) or
//! a listing that changed refuses `begin` before anything is written or
//! stopped. Services outside the prefix are never listed.
//!
//! # Journal
//!
//! One file, `service-recovery.json`, mode 0600, in the recovery folder:
//! compact JSON, fields in this order and nothing else, entries and kept
//! labels sorted and unique:
//!
//! ```json
//! {"version":1,"scope":"enclos.1f2e3d4c.","keep":["enclos.1f2e3d4c.update"],
//!  "phase":"stopping","entries":[{"label":"enclos.1f2e3d4c.home.proxy",
//!  "prior":"runs"},{"label":"enclos.1f2e3d4c.idle.proxy","prior":"stopped"}],
//!  "checksum":"<sha-256 hex>"}
//! ```
//!
//! (on one line). `checksum` is the SHA-256 of the same encoding with
//! `"checksum":""`. Labels and states only: no program, argument, variable or
//! log path of a service is written, so the definitions given by `units`
//! never reach the file. A journal is read only when it is a plain file with
//! one name, this user's, mode exactly 0600, at most [`MAX_JOURNAL_BYTES`],
//! its bytes exactly the canonical encoding of what they parse to (so no
//! unknown or duplicate field, whitespace or other spelling), its checksum,
//! version and every bound above right. Anything else is
//! [`RecoveryError::Corrupt`]: the file is kept as it is, and neither
//! `restore`, `begin` nor `clear` acts or asks the manager anything.
//!
//! Each write: a new file `service-recovery.json.new` (created exclusively,
//! mode 0600), written and synced; renamed over the journal; the folder
//! synced. `begin`'s first write renames without replacing
//! (`RENAME_NOREPLACE`), so it never overwrites a journal that appeared
//! meanwhile. A pre-existing `.new` file blocks `begin`, `restore`, `clear`
//! and every journal write ([`RecoveryError::Leftover`]); it is preserved for
//! a person to inspect. Every call, `inspect` and `begin` included, looks for
//! it before the journal: it may be the first write's, with no journal, or a
//! later phase's, beside a valid journal while services may be stopped, so
//! it is never read as telling what the services do. With no journal,
//! `restore` reports `NoJournal` only when there is no temporary evidence
//! either.
//!
//! # Phases and recovery
//!
//! | phase       | written                              | `restore` does                  |
//! |-------------|--------------------------------------|---------------------------------|
//! | (none)      | before the first write               | nothing: `NoJournal`            |
//! | `stopping`  | before the first stop                | puts back what ran              |
//! | `stopped`   | after every stop, checked            | puts back what ran              |
//! | `restoring` | before the first start of a restore  | puts back what ran              |
//! | `restored`  | after every start, checked           | nothing, no manager call        |
//!
//! No service is stopped before `stopping` is durable, so a journal that is
//! missing means nothing was stopped. Putting back reads what each `runs`
//! entry does now: running, it is left alone (never started twice);
//! not installed or stopped, it is started from its definition; being
//! stopped, or unreadable, the whole restore refuses before any start
//! ([`RecoveryError::Ambiguous`]) and the journal stays, to be run again. A
//! definition missing or for another label refuses likewise before any start.
//! A start that fails or a service that does not run afterwards leaves the
//! journal at `restoring`; running `restore` again starts only what still
//! does not run. Entries recorded `stopped`, kept labels, labels outside the
//! prefix, and labels installed since the inventory are never stopped or
//! started by `restore`.
//!
//! # Failpoints
//!
//! In tests, a hook sees each [`Boundary`] and may end the call there, as the
//! process dying would: the call returns at once and undoes nothing. The
//! boundaries are each journal write's synced temporary file, rename and
//! folder sync (per phase), each stop and start (before and after), and a
//! clear's removal.
//!
//! # Limits
//!
//! - No writer exclusion. The caller must hold whatever keeps two
//!   recoveries, or another command starting or stopping these services,
//!   from running beside this one; `RENAME_NOREPLACE` only keeps a first
//!   write from replacing a journal, and is no lock. A command that removes
//!   or installs one of these services meanwhile is not told apart from an
//!   interruption: `restore` starts every `runs` entry that does not run.
//! - The service manager's word is taken: a start that returned and a
//!   [`RunState::Runs`] read once count as running; no wait for a service to
//!   stay up.
//! - Durability is the file system's `fsync` and `rename`, shown here only by
//!   the order of calls in tests, not by power loss or a real crash.
//! - The recovery folder must be private to the caller and on a local file
//!   system that supports `RENAME_NOREPLACE`; otherwise `begin` fails before
//!   anything is stopped.
//! - Not wired into any command, and no native systemd run: the tests use
//!   the fake manager only.

#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{LABEL_PREFIX, RunState, ServiceError, ServiceLabel, ServiceManager, ServiceUnit};

/// The journal's file name in the recovery folder.
pub const JOURNAL_FILE: &str = "service-recovery.json";
/// The file each write of the journal goes to before its rename.
pub const TEMP_FILE: &str = "service-recovery.json.new";
/// The most services one inventory holds, running or not.
pub const MAX_ENTRIES: usize = 128;
/// The most labels a scope keeps out.
pub const MAX_KEEP: usize = 16;
/// The longest label, in bytes.
pub const MAX_LABEL_LEN: usize = 160;
/// The longest scope prefix, in bytes.
pub const MAX_SCOPE_LEN: usize = 64;
/// The largest journal file read; every valid journal is smaller.
pub const MAX_JOURNAL_BYTES: usize = 32 * 1024;

const VERSION: u32 = 1;
const PRIVATE: u32 = 0o600;

/// The services one recovery is about: those installed under `prefix`, but
/// the labels in `keep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    prefix: String,
    keep: Vec<ServiceLabel>,
}

impl Scope {
    /// A scope, when `prefix` is a label prefix under `enclos.` ending with a
    /// dot and every kept label is under it, each named once.
    pub fn new(prefix: &str, keep: &[ServiceLabel]) -> Result<Scope, RecoveryError> {
        let refused = |why: &str| RecoveryError::Scope {
            why: why.to_owned(),
        };
        check_prefix(prefix).map_err(refused)?;
        if keep.len() > MAX_KEEP {
            return Err(refused("it keeps out more labels than a journal holds"));
        }
        let mut keep = keep.to_vec();
        keep.sort();
        if keep.windows(2).any(|w| w[0] == w[1]) {
            return Err(refused("it keeps out one label twice"));
        }
        for label in &keep {
            check_label(prefix, label).map_err(refused)?;
        }
        Ok(Scope {
            prefix: prefix.to_owned(),
            keep,
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The labels kept out, sorted.
    pub fn keep(&self) -> &[ServiceLabel] {
        &self.keep
    }
}

fn check_prefix(prefix: &str) -> Result<(), &'static str> {
    if prefix.len() > MAX_SCOPE_LEN {
        return Err("its prefix is longer than a scope may be");
    }
    if !prefix.starts_with(LABEL_PREFIX) || prefix.len() <= LABEL_PREFIX.len() {
        return Err("its prefix does not name services under `enclos.`");
    }
    if !prefix.ends_with('.') || prefix.contains("..") {
        return Err("its prefix does not end with one dot");
    }
    let safe = prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !safe {
        return Err("its prefix holds a character no label has");
    }
    Ok(())
}

fn check_label(prefix: &str, label: &ServiceLabel) -> Result<(), &'static str> {
    if label.as_str().len() > MAX_LABEL_LEN {
        return Err("a label is longer than a journal holds");
    }
    if !label.as_str().starts_with(prefix) || label.as_str().len() == prefix.len() {
        return Err("a label is not under the scope's prefix");
    }
    Ok(())
}

/// How far a recovery got, as its journal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Written before the first stop: some services that ran may be stopped.
    Stopping,
    /// Every service that ran was stopped, and none was still installed.
    Stopped,
    /// Written before the first start of a restore.
    Restoring,
    /// Every service that ran was seen running again. Final.
    Restored,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::Stopping => "stopping",
            Phase::Stopped => "stopped",
            Phase::Restoring => "restoring",
            Phase::Restored => "restored",
        })
    }
}

/// What a service was doing when the inventory was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Prior {
    /// It ran, or waited to be started again: stopped, then restored.
    Runs,
    /// Installed and not running: left as it is throughout.
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub label: ServiceLabel,
    pub prior: Prior,
}

/// A journal, as written or as read back and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    pub scope: Scope,
    pub phase: Phase,
    /// Sorted by label, each once.
    pub entries: Vec<Entry>,
}

impl Journal {
    /// The services that ran: the only ones stopped and started.
    pub fn running(&self) -> impl Iterator<Item = &ServiceLabel> {
        self.entries
            .iter()
            .filter(|e| e.prior == Prior::Runs)
            .map(|e| &e.label)
    }
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// Started by this call.
    pub started: Vec<ServiceLabel>,
    /// Found running, and left alone.
    pub already_running: Vec<ServiceLabel>,
    /// The journal said `restored` already: nothing was asked of the manager.
    pub earlier: bool,
}

/// A point a test may end a call at, as the process dying would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Boundary {
    /// The journal's temporary file is written and synced, not renamed.
    JournalTemp(Phase),
    /// Renamed over the journal; the folder is not synced.
    JournalRenamed(Phase),
    /// The folder is synced.
    JournalSynced(Phase),
    BeforeStop(ServiceLabel),
    Stopped(ServiceLabel),
    BeforeStart(ServiceLabel),
    Started(ServiceLabel),
    /// A clear removed the journal; the folder is not synced.
    Cleared,
}

/// Test-only interruption hook, boxed so test instrumentation stays compact.
#[cfg(test)]
type InterruptHook<'a> = Box<dyn FnMut(&Boundary) -> bool + 'a>;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("the recovery folder {root}: {why}")]
    Root { root: PathBuf, why: String },
    #[error("the recovery scope is refused: {why}")]
    Scope { why: String },
    #[error(
        "a service-recovery journal is already there, in phase {phase}; nothing was stopped (restore it, then clear it, first)"
    )]
    JournalPresent { phase: Phase },
    #[error(
        "the recovery folder holds temporary journal evidence (service-recovery.json.new); it is retained as it is for inspection, and recovery refuses to act or write the journal while it is there (it does not tell what the services do now)"
    )]
    Leftover,
    #[error("no service-recovery journal: nothing is known to restore, so nothing was done")]
    NoJournal,
    #[error(
        "the service-recovery journal cannot be trusted ({why}); it is kept as it is and nothing was done"
    )]
    Corrupt { why: &'static str },
    #[error("the services cannot be listed without doubt ({why}); nothing was stopped")]
    Inventory { why: String },
    #[error(
        "no definition was given to start {label} again, though it runs; nothing was {nothing}"
    )]
    MissingUnit {
        label: ServiceLabel,
        nothing: &'static str,
    },
    #[error("the definition given for {label} is for another service; nothing was {nothing}")]
    WrongUnit {
        label: ServiceLabel,
        nothing: &'static str,
    },
    #[error("stopping {label} failed ({error}); the journal stays at `stopping`: restore it")]
    Stop {
        label: ServiceLabel,
        error: ServiceError,
    },
    #[error(
        "the stops cannot be shown to have worked ({}); the journal stays at `stopping`: restore it",
        .reasons.join("; ")
    )]
    NotStopped { reasons: Vec<String> },
    #[error(
        "cannot tell what the services to restore do now ({}); nothing was started, and the journal is kept",
        .reasons.join("; ")
    )]
    Ambiguous { reasons: Vec<String> },
    #[error(
        "starting {} failed; the journal stays at `restoring`: restore again",
        .failures.iter().map(|(l, e)| format!("{l} ({e})")).collect::<Vec<_>>().join(", ")
    )]
    Start {
        failures: Vec<(ServiceLabel, ServiceError)>,
    },
    #[error(
        "not running after their start: {}; the journal stays at `restoring`: restore again",
        .reasons.join("; ")
    )]
    NotRestored { reasons: Vec<String> },
    #[error(
        "a journal appeared in the recovery folder while this one was written; nothing was stopped"
    )]
    Raced,
    #[error("{what} failed: {source}")]
    Io {
        what: &'static str,
        source: std::io::Error,
    },
    #[cfg(test)]
    #[error("interrupted at {at:?}")]
    Interrupted { at: Boundary },
}

fn io(what: &'static str) -> impl FnOnce(Errno) -> RecoveryError {
    move |e| RecoveryError::Io {
        what,
        source: e.into(),
    }
}

fn corrupt(why: &'static str) -> RecoveryError {
    RecoveryError::Corrupt { why }
}

/// The journal as it is written, field for field.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u32,
    scope: String,
    keep: Vec<String>,
    phase: Phase,
    entries: Vec<WireEntry>,
    checksum: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEntry {
    label: String,
    prior: Prior,
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn checksum_of(wire: &Wire) -> String {
    let mut unsigned = wire.clone();
    unsigned.checksum.clear();
    hex_sha256(&serde_json::to_vec(&unsigned).expect("a journal serializes"))
}

/// The journal's bytes.
fn encode(journal: &Journal) -> Vec<u8> {
    let mut wire = Wire {
        version: VERSION,
        scope: journal.scope.prefix.clone(),
        keep: journal.scope.keep.iter().map(|l| l.to_string()).collect(),
        phase: journal.phase,
        entries: journal
            .entries
            .iter()
            .map(|e| WireEntry {
                label: e.label.to_string(),
                prior: e.prior,
            })
            .collect(),
        checksum: String::new(),
    };
    wire.checksum = checksum_of(&wire);
    serde_json::to_vec(&wire).expect("a journal serializes")
}

/// `raw` as a journal, when it is exactly one this version writes.
fn decode(raw: &[u8]) -> Result<Journal, &'static str> {
    // Not the parser's words, which may quote what the file holds.
    let wire: Wire =
        serde_json::from_slice(raw).map_err(|_| "it is not a journal this version writes")?;
    if serde_json::to_vec(&wire).ok().as_deref() != Some(raw) {
        return Err("it is not written the one way this version writes it");
    }
    if wire.version != VERSION {
        return Err("its version is not one this version reads");
    }
    if checksum_of(&wire) != wire.checksum {
        return Err("its checksum does not match");
    }
    check_prefix(&wire.scope)?;
    if wire.keep.len() > MAX_KEEP || wire.entries.len() > MAX_ENTRIES {
        return Err("it lists more services than a journal holds");
    }
    let label = |text: &str| -> Result<ServiceLabel, &'static str> {
        let label = ServiceLabel::parse(text).ok_or("it holds something that is not a label")?;
        check_label(&wire.scope, &label)?;
        Ok(label)
    };
    let keep = wire
        .keep
        .iter()
        .map(|t| label(t))
        .collect::<Result<Vec<_>, _>>()?;
    if keep.windows(2).any(|w| w[0] >= w[1]) {
        return Err("its kept labels are not sorted, each once");
    }
    let mut entries = Vec::with_capacity(wire.entries.len());
    for e in &wire.entries {
        let l = label(&e.label)?;
        if keep.contains(&l) {
            return Err("it lists a kept label as a service");
        }
        entries.push(Entry {
            label: l,
            prior: e.prior,
        });
    }
    if entries.windows(2).any(|w| w[0].label >= w[1].label) {
        return Err("its services are not sorted, each once");
    }
    Ok(Journal {
        scope: Scope {
            prefix: wire.scope,
            keep,
        },
        phase: wire.phase,
        entries,
    })
}

/// The definitions of services, by label, that a restore starts again.
pub type Units<'u> = &'u dyn Fn(&ServiceLabel) -> Option<ServiceUnit>;

/// One recovery folder and the service manager it acts through.
pub struct ServiceRecovery<'a> {
    root: PathBuf,
    dir: OwnedFd,
    services: &'a dyn ServiceManager,
    #[cfg(test)]
    hook: Option<InterruptHook<'a>>,
}

impl<'a> ServiceRecovery<'a> {
    /// Opens the recovery folder `root`, which must already exist as a
    /// directory, not a link, of this user's, with no access for others.
    pub fn open(
        root: &Path,
        services: &'a dyn ServiceManager,
    ) -> Result<ServiceRecovery<'a>, RecoveryError> {
        let refused = |why: String| RecoveryError::Root {
            root: root.to_owned(),
            why,
        };
        if !root.is_absolute() {
            return Err(refused("is not an absolute path".into()));
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = rustix::fs::open(root, flags, Mode::empty()).map_err(|e| {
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
        Ok(ServiceRecovery {
            root: root.to_owned(),
            dir,
            services,
            #[cfg(test)]
            hook: None,
        })
    }

    /// The recovery folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[cfg(test)]
    fn with_hook(mut self, hook: impl FnMut(&Boundary) -> bool + 'a) -> Self {
        self.hook = Some(Box::new(hook));
        self
    }

    #[cfg(test)]
    fn at(&mut self, at: Boundary) -> Result<(), RecoveryError> {
        let interrupt = self.hook.as_mut().is_some_and(|hook| hook(&at));
        if interrupt {
            return Err(RecoveryError::Interrupted { at });
        }
        Ok(())
    }

    #[cfg(not(test))]
    fn at(&mut self, _at: Boundary) -> Result<(), RecoveryError> {
        Ok(())
    }

    /// The journal, read and checked, without asking the manager anything;
    /// `None` only when there is neither a journal nor temporary evidence.
    /// Temporary evidence, with or without a journal beside it, is reported
    /// as [`RecoveryError::Leftover`] and left in place.
    pub fn inspect(&self) -> Result<Option<Journal>, RecoveryError> {
        if self.temp_exists()? {
            return Err(RecoveryError::Leftover);
        }
        self.read()
    }

    /// Takes the inventory of `scope`, journals it and stops each service
    /// that runs. On an error after the journal is written, the services are
    /// as far as it got: call [`ServiceRecovery::restore`].
    pub fn begin(&mut self, scope: &Scope, units: Units<'_>) -> Result<Journal, RecoveryError> {
        // Temporary evidence first, as in every other call: a later phase's
        // write may have left it beside a valid journal.
        if self.temp_exists()? {
            return Err(RecoveryError::Leftover);
        }
        if let Some(journal) = self.read()? {
            return Err(RecoveryError::JournalPresent {
                phase: journal.phase,
            });
        }
        let entries = self.inventory(scope)?;
        let mut journal = Journal {
            scope: scope.clone(),
            phase: Phase::Stopping,
            entries,
        };
        let running: Vec<ServiceLabel> = journal.running().cloned().collect();
        check_units(&running, units, "stopped")?;
        self.publish(&journal, true)?;
        for label in &running {
            self.at(Boundary::BeforeStop(label.clone()))?;
            self.services
                .stop(label)
                .map_err(|error| RecoveryError::Stop {
                    label: label.clone(),
                    error,
                })?;
            self.at(Boundary::Stopped(label.clone()))?;
        }
        let now =
            self.services
                .installed(&scope.prefix)
                .map_err(|e| RecoveryError::NotStopped {
                    reasons: vec![format!("the manager did not list its services: {e}")],
                })?;
        let left: Vec<String> = running
            .iter()
            .filter(|l| now.contains(l))
            .map(|l| format!("{l} is still installed"))
            .collect();
        if !left.is_empty() {
            return Err(RecoveryError::NotStopped { reasons: left });
        }
        journal.phase = Phase::Stopped;
        self.publish(&journal, false)?;
        Ok(journal)
    }

    /// Starts again each journaled service that ran and does not run now,
    /// then records the journal `restored`. Run again until it succeeds; once
    /// it has, it does nothing.
    pub fn restore(&mut self, units: Units<'_>) -> Result<Restored, RecoveryError> {
        if self.temp_exists()? {
            return Err(RecoveryError::Leftover);
        }
        let Some(mut journal) = self.read()? else {
            return Err(RecoveryError::NoJournal);
        };
        // A rename the previous process made may not be synced yet.
        rustix::fs::fsync(&self.dir).map_err(io("syncing the recovery folder"))?;
        if journal.phase == Phase::Restored {
            return Ok(Restored {
                started: Vec::new(),
                already_running: Vec::new(),
                earlier: true,
            });
        }
        if journal.phase != Phase::Restoring {
            journal.phase = Phase::Restoring;
            self.publish(&journal, false)?;
        }
        let running: Vec<ServiceLabel> = journal.running().cloned().collect();
        let (to_start, already_running) = self.plan_restore(&journal.scope, &running)?;
        let definitions = check_units(&to_start, units, "started")?;
        let mut failures = Vec::new();
        for unit in &definitions {
            let label = &unit.label;
            self.at(Boundary::BeforeStart(label.clone()))?;
            if let Err(e) = self.services.start(unit) {
                failures.push((label.clone(), e));
                continue;
            }
            self.at(Boundary::Started(label.clone()))?;
        }
        if !failures.is_empty() {
            return Err(RecoveryError::Start { failures });
        }
        self.check_running(&journal.scope, &running)?;
        journal.phase = Phase::Restored;
        self.publish(&journal, false)?;
        Ok(Restored {
            started: to_start,
            already_running,
            earlier: false,
        })
    }

    /// Removes a journal that says `restored`, and nothing else.
    pub fn clear(&mut self) -> Result<(), RecoveryError> {
        if self.temp_exists()? {
            return Err(RecoveryError::Leftover);
        }
        let Some(journal) = self.read()? else {
            return Err(RecoveryError::NoJournal);
        };
        if journal.phase != Phase::Restored {
            return Err(RecoveryError::JournalPresent {
                phase: journal.phase,
            });
        }
        rustix::fs::unlinkat(&self.dir, JOURNAL_FILE, AtFlags::empty())
            .map_err(io("removing the journal"))?;
        self.at(Boundary::Cleared)?;
        rustix::fs::fsync(&self.dir).map_err(io("syncing the recovery folder"))
    }

    /// The services under `scope`, but its kept labels, with what each does,
    /// read without doubt or refused.
    fn inventory(&self, scope: &Scope) -> Result<Vec<Entry>, RecoveryError> {
        let refused = |why: String| RecoveryError::Inventory { why };
        self.services
            .can_list()
            .map_err(|e| refused(format!("the manager's list cannot be relied on: {e}")))?;
        let first = self.listed(scope)?;
        if first.len() > MAX_ENTRIES {
            return Err(refused(format!(
                "{} services, more than the {MAX_ENTRIES} a journal holds",
                first.len()
            )));
        }
        let mut entries = Vec::with_capacity(first.len());
        let mut unsure = Vec::new();
        for label in &first {
            match self.services.run_state(label) {
                Ok(RunState::Runs) => entries.push(Entry {
                    label: label.clone(),
                    prior: Prior::Runs,
                }),
                Ok(RunState::Stopped) => entries.push(Entry {
                    label: label.clone(),
                    prior: Prior::Stopped,
                }),
                Ok(RunState::Stopping) => unsure.push(format!("{label} is being stopped")),
                Err(e) => unsure.push(format!("{label}: {e}")),
            }
        }
        if !unsure.is_empty() {
            return Err(refused(unsure.join("; ")));
        }
        if self.listed(scope)? != first {
            return Err(refused(
                "the services installed changed while they were read".into(),
            ));
        }
        Ok(entries)
    }

    /// The labels installed under `scope`'s prefix, sorted, but its kept
    /// labels.
    fn listed(&self, scope: &Scope) -> Result<Vec<ServiceLabel>, RecoveryError> {
        let refused = |why: String| RecoveryError::Inventory { why };
        let mut labels = self
            .services
            .installed(&scope.prefix)
            .map_err(|e| refused(format!("the manager did not list its services: {e}")))?;
        labels.sort();
        if labels.windows(2).any(|w| w[0] == w[1]) {
            return Err(refused("the manager listed one service twice".into()));
        }
        for label in &labels {
            check_label(&scope.prefix, label).map_err(|why| refused(why.into()))?;
        }
        labels.retain(|l| !scope.keep.contains(l));
        Ok(labels)
    }

    /// Of `running`, those to start and those that run, or a refusal naming
    /// each one whose state cannot be told.
    fn plan_restore(
        &self,
        scope: &Scope,
        running: &[ServiceLabel],
    ) -> Result<(Vec<ServiceLabel>, Vec<ServiceLabel>), RecoveryError> {
        let unsure = |reasons: Vec<String>| RecoveryError::Ambiguous { reasons };
        if running.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        self.services
            .can_list()
            .map_err(|e| unsure(vec![format!("the manager's list cannot be relied on: {e}")]))?;
        let installed = self
            .services
            .installed(&scope.prefix)
            .map_err(|e| unsure(vec![format!("the manager did not list its services: {e}")]))?;
        let (mut start, mut runs, mut reasons) = (Vec::new(), Vec::new(), Vec::new());
        for label in running {
            if !installed.contains(label) {
                start.push(label.clone());
                continue;
            }
            match self.services.run_state(label) {
                Ok(RunState::Runs) => runs.push(label.clone()),
                Ok(RunState::Stopped) => start.push(label.clone()),
                Ok(RunState::Stopping) => reasons.push(format!("{label} is being stopped")),
                Err(e) => reasons.push(format!("{label}: {e}")),
            }
        }
        if !reasons.is_empty() {
            return Err(unsure(reasons));
        }
        Ok((start, runs))
    }

    /// That each of `running` is installed and runs.
    fn check_running(&self, scope: &Scope, running: &[ServiceLabel]) -> Result<(), RecoveryError> {
        if running.is_empty() {
            return Ok(());
        }
        let not = |reasons: Vec<String>| RecoveryError::NotRestored { reasons };
        let installed = self
            .services
            .installed(&scope.prefix)
            .map_err(|e| not(vec![format!("the manager did not list its services: {e}")]))?;
        let mut reasons = Vec::new();
        for label in running {
            if !installed.contains(label) {
                reasons.push(format!("{label} is not installed"));
                continue;
            }
            match self.services.run_state(label) {
                Ok(RunState::Runs) => {}
                Ok(RunState::Stopped) => reasons.push(format!("{label} does not run")),
                Ok(RunState::Stopping) => reasons.push(format!("{label} is being stopped")),
                Err(e) => reasons.push(format!("{label}: {e}")),
            }
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(not(reasons))
        }
    }

    fn temp_exists(&self) -> Result<bool, RecoveryError> {
        match rustix::fs::statat(&self.dir, TEMP_FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(io("looking for a partly written journal")(e)),
        }
    }

    /// The journal, when there is one, checked as the module says.
    fn read(&self) -> Result<Option<Journal>, RecoveryError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.dir, JOURNAL_FILE, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(corrupt("it is a symbolic link")),
            Err(e) => return Err(io("opening the journal")(e)),
        };
        let stat = rustix::fs::fstat(&fd).map_err(io("reading the journal"))?;
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(corrupt("it is not a plain file"));
        }
        if stat.st_nlink != 1 {
            return Err(corrupt("it has more than one name"));
        }
        if stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(corrupt("it belongs to another user"));
        }
        if stat.st_mode & 0o7777 != PRIVATE {
            return Err(corrupt("its mode is not 0600"));
        }
        let size = u64::try_from(stat.st_size).map_err(|_| corrupt("its size is not readable"))?;
        if size > MAX_JOURNAL_BYTES as u64 {
            return Err(corrupt("it is larger than a journal can be"));
        }
        let mut raw = Vec::new();
        File::from(fd)
            .take(MAX_JOURNAL_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|source| RecoveryError::Io {
                what: "reading the journal",
                source,
            })?;
        if raw.len() as u64 != size {
            return Err(corrupt("it changed while it was read"));
        }
        decode(&raw).map(Some).map_err(corrupt)
    }

    /// Writes `journal` durably: temporary file synced, renamed over the
    /// journal (without replacing one when `first`), folder synced.
    fn publish(&mut self, journal: &Journal, first: bool) -> Result<(), RecoveryError> {
        let bytes = encode(journal);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.dir, TEMP_FILE, flags, Mode::from_raw_mode(PRIVATE))
        {
            Ok(fd) => fd,
            Err(Errno::EXIST) => return Err(RecoveryError::Leftover),
            Err(e) => return Err(io("creating the journal's new file")(e)),
        };
        let mut file = File::from(fd);
        let written = file
            .write_all(&bytes)
            .and_then(|()| {
                rustix::fs::fchmod(&file, Mode::from_raw_mode(PRIVATE)).map_err(Into::into)
            })
            .and_then(|()| file.sync_all());
        if let Err(source) = written {
            self.discard_temp();
            return Err(RecoveryError::Io {
                what: "writing the journal's new file",
                source,
            });
        }
        drop(file);
        self.at(Boundary::JournalTemp(journal.phase))?;
        let renamed = if first {
            rustix::fs::renameat_with(
                &self.dir,
                TEMP_FILE,
                &self.dir,
                JOURNAL_FILE,
                RenameFlags::NOREPLACE,
            )
        } else {
            rustix::fs::renameat(&self.dir, TEMP_FILE, &self.dir, JOURNAL_FILE)
        };
        match renamed {
            Ok(()) => {}
            Err(Errno::EXIST) if first => {
                self.discard_temp();
                return Err(RecoveryError::Raced);
            }
            Err(e) => {
                self.discard_temp();
                return Err(io("putting the journal in place")(e));
            }
        }
        self.at(Boundary::JournalRenamed(journal.phase))?;
        rustix::fs::fsync(&self.dir).map_err(io("syncing the recovery folder"))?;
        self.at(Boundary::JournalSynced(journal.phase))
    }

    /// Removes a temporary file this call wrote and did not publish, as far
    /// as it can.
    fn discard_temp(&self) {
        let _ = rustix::fs::unlinkat(&self.dir, TEMP_FILE, AtFlags::empty());
    }
}

/// The definition `units` gives for each of `labels`, each under its own
/// label, or a refusal naming the first that has none.
fn check_units(
    labels: &[ServiceLabel],
    units: Units<'_>,
    nothing: &'static str,
) -> Result<Vec<ServiceUnit>, RecoveryError> {
    labels
        .iter()
        .map(|label| match units(label) {
            None => Err(RecoveryError::MissingUnit {
                label: label.clone(),
                nothing,
            }),
            Some(unit) if unit.label != *label => Err(RecoveryError::WrongUnit {
                label: label.clone(),
                nothing,
            }),
            Some(unit) => Ok(unit),
        })
        .collect()
}
