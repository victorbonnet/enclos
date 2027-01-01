//! One `enclos update`, from the writer lock to a journal that says how it
//! ended. The lock is taken once and held to the end: no step, and no
//! restore after a failed one, lets another updater of this install in.
//!
//! # Order
//!
//! 1. Take the turn, or refuse: another updater holds it.
//! 2. Settle an earlier update first.
//! 3. Check that this program is the installed one, verify the candidate
//!    (its track, provenance and build number).
//!    Also check that no bridge runs in a terminal,
//!    that no runtime update runs, that a running service of this install
//!    runs each open session whose recorded root process is live, and that
//!    each service serves now. Other processes are not looked for.
//! 4. Record, stop and copy ([`super`]), install, migrate and start
//!    ([`super::install`]).
//! 5. Ask the installed program whether each service serves
//!    (`enclos update-health`). A unit the manager runs is not enough.
//! 6. Flush the databases and record [`Phase::Committed`]. From here on
//!    nothing is ever restored.
//! 7. Remove the copies, and the journal last.
//!
//! The result comes from the journal read back from the disk, never from the
//! step that returned: a save that failed may still have replaced it.
//!
//! `RolledBack` says that the files are back and that the services were
//! started, not that they serve. That is asked after it, and until it is
//! shown the run ends as [`Outcome::RestoredUnconfirmed`] and the copies
//! stay. Whatever the answer, nothing is restored a second time.
//!
//! # When this process ends early
//!
//! The journal stays. INT, TERM and HUP are held off while a run lasts,
//! but KILL, a crash and a power cut are not, and nothing starts the
//! recovery by itself.
//!
//! # Not covered
//!
//! - The lock is cooperative and per install. Only updaters take it: another
//!   enclos command, `install.sh`, `systemctl` or a login that starts a
//!   service can still act in the middle. What changes and changes back is not seen.
//! - The bridge serves devices as soon as it starts, before step 6. What it
//!   takes in until then is lost if the update is restored.
//! - A service that breaks after it served for [`STEADY`].
//! - Channel plugins are not refreshed, and `init`'s own changes (its audit
//!   entry, missing folders, a default backend) are not undone.

use std::cell::Cell;
#[cfg(test)]
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::super::BinaryInstaller;
use super::super::restore::RestoreOutcome;
use super::install::{MIGRATION_LIMIT, check_services, install_with, migrate_with, serves_with};
use super::recovery::{RecoveryManager, digest, recover_in_turn};
use super::*;
use crate::model::audit::{Actor, Outcome as Entry};
use crate::update::coordinator::{Installer, ProductionVerifier, Verifier, inert};
use crate::update::host::{Asked, BeforeInstall, Outcome, Replacement, Request};

/// How long the services may take to serve once started. The bridge and a
/// runtime each wait for others first; not measured on a slow host.
const WAIT: Duration = Duration::from_secs(120);

/// How long they must go on serving without a restart. The manager starts a
/// failed one again after 1 to 10 seconds.
const STEADY: Duration = Duration::from_secs(5);

/// Everything a run does outside the files of the transaction. Production
/// has [`Host`] only; tests have stand-ins, for example for the manager,
/// both programs, the installed-program check and the audit log.
pub(super) trait Effects {
    fn manager(&self) -> &dyn RecoveryManager;
    /// That this process runs the very file at `binary`, so that the build
    /// number it knows, which refuses a downgrade, is the installed one's.
    fn is_installed(&self, binary: &Path) -> Result<(), PortError>;
    fn verify(&self) -> Result<Verified, PortError>;
    /// That the update may stop `running`, before anything is recorded.
    fn ready(&self, binary: &Path, running: &[ServiceLabel]) -> Result<(), PortError>;
    fn install(&self, binary: &Path, verified: &Verified) -> Result<(), PortError>;
    fn migrate(&self, binary: &Path, layout: &Layout) -> Result<(), PortError>;
    /// That each of `running` serves, as the program at `binary` says.
    fn serves(&self, binary: &Path, running: &[ServiceLabel]) -> Result<(), PortError>;
    /// Writes an audit entry.
    fn note(&self, command: &str, target: Option<String>, entry: Entry) -> Result<(), PortError>;
    fn sync(&self, file: &File, point: Point) -> io::Result<()>;
}

// Only the library test binary can supply a simulated installed program
// and effects. Take them once, on the thread dispatching the command.
#[cfg(test)]
thread_local! {
    static SIMULATED: RefCell<Option<(PathBuf, Rc<dyn Effects>)>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn with_simulation<T>(
    exe: PathBuf,
    effects: Rc<dyn Effects>,
    dispatch: impl FnOnce() -> T,
) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            SIMULATED.take();
        }
    }

    assert!(SIMULATED.with_borrow(Option::is_none));
    let _clear = Clear;
    SIMULATED.set(Some((exe, effects)));
    let result = dispatch();
    assert!(
        SIMULATED.take().is_none(),
        "did not enter the Linux updater"
    );
    result
}

/// The production entry, reached through [`crate::update::host::run`].
pub(in crate::update) fn run(
    layout: &Layout,
    by: &Actor,
    asked: &Asked,
    check: Option<&BeforeInstall<'_>>,
) -> Outcome {
    let refused = |why: String| Outcome::Refused { why };
    let _held = match HeldSignals::new() {
        Ok(held) => held,
        Err(e) => return refused(format!("signals cannot be held off: {e}")),
    };
    let (request, installed) = match asked {
        Asked::Update(request) => (Some(request), None),
        Asked::Recover { installed } => (None, installed.clone()),
    };
    #[cfg(not(test))]
    let current = std::env::current_exe;
    #[cfg(test)]
    let (exe, simulated) = SIMULATED
        .take()
        .expect("expected an isolated update fixture");
    #[cfg(test)]
    let current = || Ok::<_, io::Error>(exe);
    let binary = match installed.map_or_else(current, Ok) {
        Ok(binary) => binary,
        Err(e) => return refused(format!("cannot find the installed enclos: {e}")),
    };
    let dispatch = || {
        let host = Host {
            layout,
            by,
            request,
            manager: Systemd::for_user(layout.units_dir()),
        };
        #[cfg(not(test))]
        let effects: &dyn Effects = &host;
        #[cfg(test)]
        let effects = simulated.as_ref();
        run_guarded(layout, &binary, host.request.is_none(), effects, check)
    };
    #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
    return dispatch_armed(layout, &binary, request.is_none(), dispatch);
    #[cfg(not(all(feature = "test-update-checkpoints", debug_assertions)))]
    dispatch()
}

// The guard spans exactly one dispatch. Tests can substitute an inert body
// before the writer lock, journal, verification and service operations.
#[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
pub(super) fn dispatch_armed(
    layout: &Layout,
    binary: &Path,
    recover: bool,
    dispatch: impl FnOnce() -> Outcome,
) -> Outcome {
    let _session = match checkpoint::arm(layout, binary, recover) {
        Ok(session) => session,
        Err(e) => return Outcome::Refused { why: e.what },
    };
    dispatch()
}

/// Keeps a Ctrl-C, a closed terminal or a TERM from ending this process
/// between two builds. A program it started still gets a Ctrl-C.
struct HeldSignals(Vec<signal_hook::SigId>);

impl HeldSignals {
    fn new() -> io::Result<Self> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        // A simulated command must not install process-wide handlers.
        if cfg!(test) {
            return Ok(HeldSignals(Vec::new()));
        }
        // The guard first, so that a later failure undoes the earlier ones.
        let mut held = HeldSignals(Vec::new());
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            let came = Arc::new(AtomicBool::new(false));
            held.0.push(signal_hook::flag::register(signal, came)?);
        }
        Ok(held)
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

struct Host<'a> {
    layout: &'a Layout,
    by: &'a Actor,
    request: Option<&'a Request>,
    manager: Systemd,
}

impl Host<'_> {
    /// Opened again for each use, and closed before the databases are
    /// replaced or flushed.
    fn engine(&self) -> Engine {
        Engine::open(self.layout.clone(), Wait::Command)
    }
}

impl Effects for Host<'_> {
    fn manager(&self) -> &dyn RecoveryManager {
        &self.manager
    }

    fn is_installed(&self, binary: &Path) -> Result<(), PortError> {
        let id = |meta: fs::Metadata| (meta.dev(), meta.ino());
        let this = fs::metadata("/proc/self/exe").map(id);
        let there = fs::symlink_metadata(binary).map(id);
        match (this, there) {
            (Ok(this), Ok(there)) if this == there => Ok(()),
            _ => Err(refuse(format!(
                "this enclos is no longer the one installed at {}: run the command again",
                binary.display()
            ))),
        }
    }

    fn verify(&self) -> Result<Verified, PortError> {
        let request = self
            .request
            .ok_or_else(|| refuse("no update was asked for"))?;
        let refused = |e: &dyn std::fmt::Display| refuse(e.to_string());
        let candidate =
            inert::read_candidate(&request.archive, &request.provenance, &request.offer)
                .map_err(|e| refused(&e))?;
        ProductionVerifier::new(request.offer.clone(), request.selected)
            .verify(&candidate)
            .map_err(|e| refused(&e))
    }

    fn ready(&self, binary: &Path, running: &[ServiceLabel]) -> Result<(), PortError> {
        let refused = |e: &dyn std::fmt::Display| refuse(e.to_string());
        if let Some(unit) = self
            .manager
            .update_other_install(self.layout, binary)
            .map_err(|e| refused(&e))?
        {
            return Err(refuse(format!(
                "{unit}, a service of another enclos install, runs {} too: remove it first",
                binary.display()
            )));
        }
        let engine = self.engine();
        engine.check_before_host_update().map_err(|e| refused(&e))?;
        // One that does not serve now could not show that the update broke
        // nothing, and would only have it restored.
        engine
            .services_serve(running, Duration::ZERO, Duration::ZERO)
            .map_err(|e| refuse(format!("the services do not all serve now: {e}")))?;
        crate::notes::say(&format!(
            "the update stops {} service(s) of this install, and starts them again",
            running.len()
        ));
        Ok(())
    }

    fn install(&self, binary: &Path, verified: &Verified) -> Result<(), PortError> {
        BinaryInstaller::new(binary.to_owned())?.install(verified)
    }

    fn migrate(&self, binary: &Path, layout: &Layout) -> Result<(), PortError> {
        migrate_with(binary, layout, MIGRATION_LIMIT)
    }

    fn serves(&self, binary: &Path, running: &[ServiceLabel]) -> Result<(), PortError> {
        crate::notes::say("waiting for the services to serve");
        serves_with(binary, self.layout, running, WAIT, STEADY)
    }

    fn note(&self, command: &str, target: Option<String>, entry: Entry) -> Result<(), PortError> {
        self.engine()
            .note_host_update(self.by, command, target, entry)
            .map_err(|e| refuse(format!("the audit entry could not be written: {e}")))
    }

    fn sync(&self, file: &File, _: Point) -> io::Result<()> {
        file.sync_all()
    }
}

#[cfg(test)]
pub(super) fn run_with(
    layout: &Layout,
    binary: &Path,
    recover_only: bool,
    effects: &dyn Effects,
) -> Outcome {
    run_guarded(layout, binary, recover_only, effects, None)
}

fn valid_identity(t: &Transaction, data: &Path, root: &Path) -> bool {
    digest(&t.id) && t.data == data && t.backup == root.join(format!("backup-{}", t.id))
}

// RolledBack is terminal for the installer, but the restored services may
// still be unconfirmed. Only host recovery may discard those copies.
fn paired_pending(data: &Path, sync: &SyncFile<'_>) -> Result<Option<Transaction>, PortError> {
    let root = candidate_dir(data);
    let record = load_record(&root, &[ACTIVE, JOURNAL_FILE], sync)?;
    if let Some(t) = &record
        && (t.phase != Phase::Committed || !valid_identity(t, data, &root))
    {
        return Err(refuse("an earlier update needs attention"));
    }
    Ok(record)
}

// Preview must neither create the writer directory nor sync or recover files.
// The writer repeats the decision on the very record it would settle.
pub(crate) fn paired_ready(layout: &Layout) -> bool {
    match fs::symlink_metadata(candidate_dir(layout.data())) {
        Err(e) => e.kind() == io::ErrorKind::NotFound,
        Ok(_) => layout
            .data()
            .canonicalize()
            .is_ok_and(|data| paired_pending(&data, &|_, _| Ok(())).is_ok()),
    }
}

pub(super) fn run_guarded(
    layout: &Layout,
    binary: &Path,
    recover_only: bool,
    effects: &dyn Effects,
    check: Option<&BeforeInstall<'_>>,
) -> Outcome {
    let sync = |file: &File, point: Point| effects.sync(file, point);
    let turn = match Turn::take(layout, &sync) {
        Ok(turn) => turn,
        Err(e) => return Outcome::Refused { why: e.what },
    };
    let run = Run {
        layout,
        binary,
        turn: &turn,
        effects,
        check,
        sync: &sync,
        begun: Cell::new(false),
    };
    let pending = if check.is_some() {
        match paired_pending(&turn.data, &sync) {
            Ok(record) => Ok(record),
            Err(_) => {
                return Outcome::Refused {
                    why: "Check the earlier update on the host before confirming another.".into(),
                };
            }
        }
    } else {
        run.pending()
    };
    let outcome = match run.settle_earlier(recover_only, pending) {
        Some(outcome) => outcome,
        None => run.update(),
    };
    run.conclude(outcome)
}

struct Run<'a> {
    layout: &'a Layout,
    binary: &'a Path,
    turn: &'a Turn,
    effects: &'a dyn Effects,
    check: Option<&'a BeforeInstall<'a>>,
    sync: &'a SyncFile<'a>,
    /// Whether the audit log says this update began.
    begun: Cell<bool>,
}

/// Whether the services of a host recorded as restored serve. `notes` are
/// what a person should still know.
enum Readiness {
    /// They do, and the copies were removed, or a note says why not.
    Shown { notes: Vec<String> },
    /// Not shown, as a note says. The copies are kept.
    Unconfirmed { notes: Vec<String> },
}

const COMMAND: &str = "update";
const COMMAND_ENDED: &str = "update ended";

fn error(e: impl std::fmt::Display) -> PortError {
    refuse(format!("the host update could not go on: {e}"))
}

fn replacement(t: &Transaction) -> Replacement {
    Replacement {
        builds: t.candidate.builds,
        digest: t.candidate.digest.clone(),
        source: t.candidate.source.clone(),
    }
}

/// What ran before the update, in the order it was stopped.
fn ran(t: &Transaction) -> Result<Vec<ServiceLabel>, PortError> {
    t.stop_order
        .iter()
        .filter(|name| t.units.get(*name) == Some(&true))
        .map(|name| ServiceLabel::parse(name).ok_or_else(|| refuse("invalid saved service label")))
        .collect()
}

impl Run<'_> {
    /// The transaction on disk, synced as it is read.
    fn pending(&self) -> Result<Option<Transaction>, PortError> {
        let Turn { data, root, .. } = self.turn;
        let found = load_record(root, &[JOURNAL_FILE], self.sync)?;
        match &found {
            // Restore progress goes before the journal does, so alone it is
            // not something a run leaves.
            None => match fs::symlink_metadata(root.join(ACTIVE)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(refuse("a restore is recorded without its update")),
            },
            // Nothing else checks these before files are removed by them.
            Some(t) if t.phase.terminal() => {
                if !valid_identity(t, data, root) {
                    return Err(refuse("invalid update identity"));
                }
            }
            Some(_) => {}
        }
        Ok(found)
    }

    /// `None` when there is nothing left of an earlier update and another
    /// may begin.
    fn settle_earlier(
        &self,
        recover_only: bool,
        pending: Result<Option<Transaction>, PortError>,
    ) -> Option<Outcome> {
        let t = match pending {
            Err(e) => {
                return Some(Outcome::Unfinished {
                    failure: None,
                    why: e.what,
                });
            }
            Ok(None) if recover_only => return Some(Outcome::NothingToRecover),
            Ok(None) => return None,
            Ok(Some(t)) => t,
        };
        let unconfirmed = |notes| Outcome::RestoredUnconfirmed {
            failure: None,
            notes,
        };
        if !t.phase.terminal() {
            return Some(match self.restore() {
                Ok(Readiness::Shown { notes }) => Outcome::Recovered { notes },
                Ok(Readiness::Unconfirmed { notes }) => unconfirmed(notes),
                Err(e) => Outcome::Unfinished {
                    failure: None,
                    why: e.what,
                },
            });
        }
        // The run that restored it may have ended before it asked, or been
        // told no. Asked for an update, the copies go, and `ready` asks.
        if recover_only && t.phase == Phase::RolledBack {
            return Some(match self.after_restore(&t) {
                Readiness::Shown { notes } => Outcome::AlreadyEnded {
                    done: false,
                    update: replacement(&t),
                    notes,
                },
                Readiness::Unconfirmed { notes } => unconfirmed(notes),
            });
        }
        let removed = self.remove_copies(&t);
        if recover_only {
            return Some(Outcome::AlreadyEnded {
                done: t.phase == Phase::Committed,
                update: replacement(&t),
                notes: removed.err().map(|e| e.what).into_iter().collect(),
            });
        }
        removed.err().map(|e| Outcome::Refused { why: e.what })
    }

    fn update(&self) -> Outcome {
        let failure = self.attempt().err().map(|e| e.what);
        let t = match (self.pending(), &failure) {
            (Err(e), _) => {
                return Outcome::Unfinished {
                    failure,
                    why: e.what,
                };
            }
            // Published before the first stop, so nothing was stopped.
            (Ok(None), Some(why)) => return Outcome::Refused { why: why.clone() },
            (Ok(None), None) => {
                return Outcome::Unfinished {
                    failure,
                    why: "the update's journal is gone".into(),
                };
            }
            (Ok(Some(t)), _) => t,
        };
        match (&t.phase, failure) {
            // Also when the save that wrote this said it failed.
            (Phase::Committed, _) => Outcome::Updated {
                update: replacement(&t),
                notes: self
                    .remove_copies(&t)
                    .err()
                    .map(|e| e.what)
                    .into_iter()
                    .collect(),
            },
            (Phase::RolledBack, failure) | (_, failure @ None) => Outcome::Unfinished {
                failure,
                why: "the update's journal is not as this update left it".into(),
            },
            (_, Some(failure)) => match self.restore() {
                Ok(Readiness::Shown { notes }) => Outcome::Restored { failure, notes },
                Ok(Readiness::Unconfirmed { notes }) => Outcome::RestoredUnconfirmed {
                    failure: Some(failure),
                    notes,
                },
                Err(e) => Outcome::Unfinished {
                    failure: Some(failure),
                    why: e.what,
                },
            },
        }
    }

    fn attempt(&self) -> Result<(), PortError> {
        let effects = self.effects;
        effects.is_installed(self.binary)?;
        let prepared = prepare_in_turn(
            self.turn.clone(),
            self.layout,
            self.binary,
            effects.manager(),
            || effects.verify(),
            |verified, running| {
                effects.ready(self.binary, running)?;
                if self.check.is_some_and(|check| !check(verified, running)) {
                    return Err(refuse("the confirmed host update changed"));
                }
                let Builds {
                    installed,
                    candidate,
                } = verified.builds();
                effects.note(
                    COMMAND,
                    Some(format!("build {candidate}")),
                    Entry::ok(format!("replacing build {installed}")),
                )?;
                self.begun.set(true);
                Ok(())
            },
            self.sync,
        )?;
        let running = ran(&prepared.record)?;
        #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
        let transaction = prepared.record.id.clone();
        // Holds the turn too, until the end is recorded.
        let _started = install_with(
            prepared,
            effects.manager(),
            |binary, verified| effects.install(binary, verified),
            |binary, layout| effects.migrate(binary, layout),
            |file, point| effects.sync(file, point),
        )?;
        effects.serves(self.binary, &running)?;
        #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
        checkpoint::healthy(&transaction, &running)?;
        self.commit()
    }

    /// Records the update as done, once what was checked still holds.
    fn commit(&self) -> Result<(), PortError> {
        let mut t = self
            .pending()?
            .ok_or_else(|| refuse("the update's journal is gone"))?;
        if !matches!(t.phase, Phase::Started { .. }) || t.restoring {
            return Err(refuse("the update did not start its services"));
        }
        // Before the last look at the services: it may take long.
        self.flush_databases()?;
        if identify(self.binary)?.sha256 != t.candidate.executable {
            return Err(refuse("the installed executable is not the update's"));
        }
        let labels: Vec<_> = t
            .stop_order
            .iter()
            .filter_map(|name| ServiceLabel::parse(name))
            .collect();
        let units = self
            .effects
            .manager()
            .inventory(self.layout, self.binary, &labels)?;
        let started = t.units.keys().map(String::as_str).collect();
        check_services(&t, &units, &started)?;
        t.phase = Phase::Committed;
        self.end(&t)
    }

    /// Flushes the migrated databases, since the copies go once the update
    /// is done. The services use them meanwhile, so the order matters: each
    /// log before its database. Not shown against a power cut.
    ///
    /// This process has none of these open: closing a second descriptor
    /// would let go of SQLite's locks.
    fn flush_databases(&self) -> Result<(), PortError> {
        let data = &self.turn.data;
        for db in Database::ALL {
            for suffix in ["-wal", ""] {
                let path = data.join(format!("{}{suffix}", db.file_name()));
                if let Some(file) = live_database_file(&path)? {
                    (self.sync)(&file, Point::Database).map_err(error)?;
                }
            }
        }
        (self.sync)(&open_folder(data).map_err(refuse)?, Point::Database).map_err(error)
    }

    /// Saves `t`, in a terminal phase, and reads it back.
    fn end(&self, t: &Transaction) -> Result<(), PortError> {
        let root = &self.turn.root;
        let dir = open_folder(root).map_err(refuse)?;
        // Not the update's ID: a run that was killed may have left that name.
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(error)?;
        publish(root, &dir, &hex(&nonce), &journal_bytes(t)?, self.sync)?;
        match self.pending()? {
            Some(saved) if encode(&saved)? == encode(t)? => Ok(()),
            _ => Err(refuse("the end of the update was not confirmed")),
        }
    }

    /// Restores the transaction on disk, records that, and then asks whether
    /// the services serve. An error means that no restore was recorded, or
    /// that its record was not confirmed.
    fn restore(&self) -> Result<Readiness, PortError> {
        let restored = recover_in_turn(
            self.turn,
            self.layout,
            self.binary,
            self.effects.manager(),
            self.sync,
            |_| {},
        )?;
        match restored {
            RestoreOutcome::Restored => {}
            RestoreOutcome::Refused(refusal) => return Err(refuse(refusal.to_string())),
            RestoreOutcome::Incomplete { phase, step, error } => {
                return Err(refuse(format!(
                    "the restore, last recorded as {phase}, failed at \"{step}\": {error}"
                )));
            }
        }
        let mut t = match self.pending()? {
            Some(t) if t.restoring && !t.phase.terminal() => t,
            _ => return Err(refuse("the restore is not the one recorded")),
        };
        t.phase = Phase::RolledBack;
        self.end(&t)?;
        Ok(self.after_restore(&t))
    }

    /// Whether the services serve after the recorded restore `t`, and only
    /// then removes its copies. Too late to change anything else: the
    /// services hold new work, so a no leaves the copies for a person to
    /// look at and restores nothing.
    fn after_restore(&self, t: &Transaction) -> Readiness {
        let served = ran(t).and_then(|running| {
            // Only the program the journal names is asked. A run that starts
            // from a recorded restore has not checked this yet.
            if t.binary.path != self.binary {
                return Err(refuse(format!(
                    "{} is not the enclos that was restored, {}: name that one with `--installed`",
                    self.binary.display(),
                    t.binary.path.display()
                )));
            }
            self.effects.serves(self.binary, &running)
        });
        match served {
            Err(e) => Readiness::Unconfirmed {
                notes: vec![unconfirmed_note(&t.backup, e)],
            },
            Ok(()) => Readiness::Shown {
                notes: self
                    .remove_copies(t)
                    .err()
                    .map(|e| e.what)
                    .into_iter()
                    .collect(),
            },
        }
    }

    /// Removes what the ended update `t` left, the journal last: while a
    /// copy remains, so does what says whose it is. Repeats safely.
    fn remove_copies(&self, t: &Transaction) -> Result<(), PortError> {
        let Turn { data, root, .. } = self.turn;
        let removed = || -> Result<(), PortError> {
            if !t.phase.terminal() {
                return Err(refuse("the update has not ended"));
            }
            for folder in ["backup", "definitions"] {
                match fs::remove_dir_all(root.join(format!("{folder}-{}", t.id))) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
                    _ => {}
                }
            }
            // What a killed run staged, a copy of a database among it.
            let staged = |name: &str, prefix: &str| {
                name.strip_prefix(prefix).is_some_and(|n| {
                    n.ends_with(".new") && n[..n.len() - 4].bytes().all(|b| b.is_ascii_hexdigit())
                })
            };
            remove_named(root, |name| {
                name == ACTIVE || staged(name, ".snapshot-") || staged(name, ".host-restore-")
            })?;
            remove_named(data, |name| {
                name.strip_prefix(".restore-").is_some_and(|n| {
                    n.get(..32)
                        .is_some_and(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
                })
            })?;
            let sync = |path: &Path| {
                (self.sync)(&open_folder(path).map_err(refuse)?, Point::Removed).map_err(error)
            };
            sync(data)?;
            sync(root)?;
            fs::remove_file(root.join(JOURNAL_FILE)).map_err(error)?;
            sync(root)
        };
        removed().map_err(|e| removal_refusal(root, e))
    }

    /// Writes how a run that changed something ended to the audit log. The
    /// journal decides the outcome: an entry that fails only adds a note.
    fn conclude(&self, mut outcome: Outcome) -> Outcome {
        let entry = match &outcome {
            Outcome::Updated { update, .. } => {
                Entry::ok(format!("build {} serves", update.builds.candidate))
            }
            Outcome::Restored { failure, .. } => {
                Entry::failed(format!("the host was restored: {failure}"))
            }
            Outcome::Recovered { .. } => Entry::ok("an update that did not end was restored"),
            Outcome::RestoredUnconfirmed { failure, .. } => {
                const WHAT: &str =
                    "the previous enclos is in place, but its services were not shown to serve";
                Entry::failed(match failure {
                    Some(failure) => format!("{failure}; {WHAT}"),
                    None => WHAT.to_owned(),
                })
            }
            Outcome::Unfinished { failure, why } => {
                const WHAT: &str = "the host was not confirmed as updated or restored";
                Entry::failed(match failure {
                    Some(failure) => format!("{failure}; {WHAT}: {why}"),
                    None => format!("{WHAT}: {why}"),
                })
            }
            Outcome::Refused { why } if self.begun.get() => {
                Entry::failed(format!("nothing was stopped: {why}"))
            }
            Outcome::Refused { .. } | Outcome::AlreadyEnded { .. } | Outcome::NothingToRecover => {
                return outcome;
            }
        };
        if let Err(e) = self.effects.note(COMMAND_ENDED, None, entry) {
            match &mut outcome {
                Outcome::Updated { notes, .. }
                | Outcome::Restored { notes, .. }
                | Outcome::Recovered { notes }
                | Outcome::RestoredUnconfirmed { notes, .. }
                | Outcome::AlreadyEnded { notes, .. } => notes.push(e.what),
                Outcome::Refused { why } | Outcome::Unfinished { why, .. } => {
                    *why = format!("{why} ({e})");
                }
                Outcome::NothingToRecover => {}
            }
        }
        outcome
    }
}

fn unconfirmed_note(backup: &Path, e: PortError) -> String {
    format!(
        "the services were started again, but {e}. What is left of the copies stays in {} until `enclos --yes update --recover` finds that the services serve, or a later manual update removes them before checking its offer. Paired updates are refused while this record remains",
        backup.display()
    )
}

fn removal_refusal(root: &Path, e: PortError) -> PortError {
    refuse(format!(
        "the copies the update made, in {}, could not all be removed ({e}): `enclos --yes update --recover` tries again",
        root.display()
    ))
}

/// Opens a database file that services may be using, or `None` when there is
/// none. It is looked at once open, not by name as [`present`] does, since
/// a log may come and go while services run.
fn live_database_file(path: &Path) -> Result<Option<File>, PortError> {
    let file = match private_open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(format!("{}: {e}", path.display()))),
    };
    let meta = file.metadata().map_err(error)?;
    if !meta.is_file() || meta.nlink() > 1 || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(refuse(format!("unsafe database file {}", path.display())));
    }
    Ok(Some(file))
}

/// Removes the plain files of `folder` that `chosen` names.
fn remove_named(folder: &Path, chosen: impl Fn(&str) -> bool) -> Result<(), PortError> {
    for entry in fs::read_dir(folder).map_err(error)? {
        let entry = entry.map_err(error)?;
        if entry.file_name().to_str().is_some_and(&chosen) && present(&entry.path())? {
            fs::remove_file(entry.path()).map_err(error)?;
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "test-update-checkpoints", debug_assertions))]
pub(super) fn check_coordinator_file(layout: &Layout, binary: &Path) {
    Host {
        layout,
        by: &Actor::on_this_host("alice".into()),
        request: None,
        manager: Systemd::for_user(layout.units_dir()),
    }
    .is_installed(binary)
    .unwrap();
}

/// The run itself is tested in `super::recovery::tests::update`, with other
/// effects; these are of production's own.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_notes_include_confirmation() {
        let root = Path::new("copies");
        let failure = || refuse("disk");
        let retry = removal_refusal(root, failure());
        assert_eq!(
            retry.what,
            "the copies the update made, in copies, could not all be removed (disk): `enclos --yes update --recover` tries again"
        );
        let note = unconfirmed_note(root, failure());
        assert_eq!(
            note,
            "the services were started again, but disk. What is left of the copies stays in copies until `enclos --yes update --recover` finds that the services serve, or a later manual update removes them before checking its offer. Paired updates are refused while this record remains"
        );
    }

    #[test]
    fn a_live_database_file_may_be_absent_but_not_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("state.db-wal");
        assert!(live_database_file(&log).unwrap().is_none());
        fs::write(&log, b"frames").unwrap();
        assert!(live_database_file(&log).unwrap().is_some());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&log, &link).unwrap();
        assert!(live_database_file(&link).is_err());
        fs::hard_link(&log, dir.path().join("other")).unwrap();
        assert!(live_database_file(&log).is_err());
        assert!(live_database_file(dir.path()).is_err());
    }

    /// A program that another update replaced still knows its own, older
    /// build number, against which a downgrade could look newer.
    #[test]
    fn only_the_running_program_is_the_installed_one() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path());
        let host = Host {
            layout: &layout,
            by: &Actor::on_this_host("alice".into()),
            request: None,
            manager: Systemd::for_user(layout.units_dir()),
        };
        let this = std::env::current_exe().unwrap();
        host.is_installed(&this).unwrap();
        let other = dir.path().join("enclos");
        assert!(host.is_installed(&other).is_err());
        fs::write(&other, b"another build").unwrap();
        assert!(host.is_installed(&other).is_err());
        // Nor is a link to it: the installer would replace the link.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&this, &link).unwrap();
        assert!(host.is_installed(&link).is_err());
    }
}
