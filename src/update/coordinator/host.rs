//! Linux test-only fixture with no production caller: one host update and its
//! restore, tracked by one attempt record (for ADR 0093, proposed).
//!
//! Compiled for tests only, so no command, bridge, service or start of
//! enclos can reach it. It is not the integration ADR 0093 needs, is not end
//! to end, and does not establish how a production update or recovery
//! behaves.
//!
//! # What an integration still owes
//!
//! Missing altogether:
//!
//! - **The migration** of all databases, `app.db` included, by the new
//!   binary, with access to them that nothing else has meanwhile.
//!   [`Migrate`] has no implementation outside tests.
//! - **The channel plugins**: refreshing each agent's plugin, and preserving
//!   the old one so that a restore puts it back. The fixture handles none.
//! - **Discovery**: finding, choosing and downloading a candidate, with a
//!   stored track selection. The tests hand in bytes and a fake verifier.
//! - **Ending every session**, and telling the person before and after.
//! - **A production entry and its caller**, a service of its own apart from
//!   the bridge that also recovers after a restart of the host.
//!
//! At most modelled in part here. These are requirements on a future
//! integration, not guarantees of this fixture. A production integration must
//! define and validate each one independently:
//!
//! - **Safe admission**: service definitions come from a trusted source, and
//!   an update that cannot be carried out safely is refused, with nothing
//!   stopped or changed.
//! - **Shared installs**: the state of every install that shares the binary is
//!   accounted for.
//! - **Storage capacity**: there is room for the update and for its restore.
//! - **Service-manager semantics**: what the real service manager does is
//!   established, including whether a started service keeps running.
//! - **Service state**: what ran before runs again at the end, and what was
//!   stopped stays stopped, a stopped service that is still enabled included.
//! - **Writer coordination**: ordinary writers stay excluded without a gap
//!   from the first change to the end, through any interruption and recovery.
//! - **Durable recovery**: an unfinished update is completed or restored, to
//!   one complete build with the databases that belong to it, and that is
//!   durable before ordinary writers resume.
//! - **Accepted work**: valid work accepted after an update or a restore is
//!   kept.
//! - **Recovery storage**: storage is isolated from sandbox access and has
//!   capacity for the state needed to restore an install.
//! - **The remaining ADR 0093 outcome**: restore the prior build if a service
//!   of the new build does not come up.
//!
//! # Limits
//!
//! Trusted, cooperating agents and writers are assumed, and storage that
//! honors a sync. There is no defense against a hostile process of the same
//! user, commands given directly to the service manager, an old enclos
//! binary, or a host put back from a snapshot. The tests use a fake service
//! manager: they are no evidence about systemd, a VM, the death of a process
//! or a power loss.

use std::fs::File;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use self::attempt::{Attempt, AttemptFile, Phase};
use self::files::HostFiles;
use super::adapters::restore::{
    RestoreOutcome, RestorePlan, RestorePorts, RestoreServices, restore, resume,
};
use super::adapters::restore_journal::{ACTIVE, RestoreJournalFile};
use super::adapters::{
    BinaryInstaller, JOURNAL_FILE, JournalFile, UpdateUnits, hex, open_folder, refuse,
};
use super::manager_units::ManagerUnits;
use super::{
    Candidate, Installer, Journal, Offered, Outcome, PortError, Ports, Refusal, Services,
    UpdateRequest, Verified, Verifier, run_on,
};
use crate::file_lock::LockedFile;
use crate::layout::{Layout, Os};
use crate::service::writer_lock::{WriterGuard, WriterLockError, candidate_dir};
use crate::service::{LABEL_PREFIX, RunState, ServiceLabel, ServiceManager, ServiceUnit};

mod attempt;
mod files;
mod tests;

/// Migrates all databases, `app.db` included, with the binary just installed,
/// and returns once that is done.
trait Migrate {
    fn migrate(&self, installed: &Path) -> Result<(), PortError>;
}

/// An install and what its update acts through.
struct HostUpdate<'a> {
    pub layout: &'a Layout,
    /// The installed binary, which every definition names.
    pub binary: &'a Path,
    pub manager: &'a dyn ServiceManager,
    /// Every service of this install as its engine defines it, in the order
    /// they start. Only those that run are stopped and started again.
    pub definitions: &'a [ServiceUnit],
    pub migrate: &'a dyn Migrate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostOutcome {
    /// The new build is kept, and each service that ran was started again.
    Updated,
    /// This call stopped and changed nothing; the recovery folder and its
    /// lock file may have been created.
    Refused(HostRefusal),
    /// The update ended for `cause`; the old build is in place with its
    /// databases, and each service that ran was started again.
    Restored { cause: String },
    /// That the attempt ended and was cleaned up cannot be confirmed. Its
    /// record, its copies or both may already be gone, so what
    /// [`HostUpdate::recover`] can do depends on whatever state remains.
    Incomplete { cause: String, error: String },
    /// No attempt is recorded.
    NothingToRecover,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum HostRefusal {
    #[error("another enclos process holds the host-update lock")]
    LockHeld,
    #[error("an earlier host update is not finished: recover it first")]
    Unfinished,
    #[error(transparent)]
    Candidate(Refusal),
    #[error("{0}")]
    NotReady(String),
}

fn not_ready(e: PortError) -> HostRefusal {
    HostRefusal::NotReady(e.what)
}

/// Whether `name` is in `root`. Only a file that is not found is absent: any
/// other error is returned.
fn present(root: &Path, name: &str) -> Result<bool, PortError> {
    match root.join(name).symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(refuse(format!("cannot look for {name}: {e}"))),
    }
}

/// Whether an update or a restore journal is there.
fn journaled(root: &Path) -> Result<bool, PortError> {
    Ok(present(root, JOURNAL_FILE)? || present(root, ACTIVE)?)
}

impl HostUpdate<'_> {
    /// Tries to update the host to `candidate`. [`HostOutcome`] says how it
    /// ended.
    fn run(&self, candidate: Candidate, offer: Offered, verifier: &dyn Verifier) -> HostOutcome {
        let root = candidate_dir(self.layout.data());
        let (guard, attempts) = match self.exclude(&root) {
            Ok(held) => held,
            Err(refusal) => return HostOutcome::Refused(refusal),
        };
        let prepared = match self.prepare(&root, &attempts, &candidate, verifier) {
            Ok(prepared) => prepared,
            Err(refusal) => return HostOutcome::Refused(refusal),
        };
        let Prepared {
            attempt,
            selected,
            installer,
            journal,
        } = prepared;

        let cause = match attempts.save(&attempt) {
            Err(e) => e.what,
            Ok(()) => {
                let files = self.files(&root, &attempts, &attempt);
                let outcome = match self.units(&attempts, &selected) {
                    Err(e) => Err(e.what),
                    Ok(units) => {
                        let steps = Steps {
                            host: self,
                            files: &files,
                            attempts: &attempts,
                            installer: &installer,
                        };
                        let request = UpdateRequest {
                            candidate,
                            units: selected.iter().map(|u| u.label.clone()).collect(),
                            offer,
                        };
                        let ports = Ports {
                            verifier,
                            services: &units,
                            installer: &steps,
                            journal: &journal,
                        };
                        match run_on(Os::Linux, &request, ports) {
                            Outcome::Updated => {
                                // Also covers an update with no service selected.
                                attempts.advance(Phase::Committed).map_err(|e| e.what)
                            }
                            Outcome::Refused(r) | Outcome::InstallUnconfirmed(r) => {
                                Err(r.to_string())
                            }
                            Outcome::Interrupted { step, error } => {
                                Err(format!("{step:?}: {error}"))
                            }
                        }
                    }
                };
                match outcome {
                    Ok(()) => "finishing the update".to_owned(),
                    Err(cause) => cause,
                }
            }
        };
        match self.settle(&guard, &root, &attempts, cause.clone()) {
            // No attempt was recorded, so nothing was stopped or changed.
            HostOutcome::NothingToRecover => HostOutcome::Refused(HostRefusal::NotReady(cause)),
            outcome => outcome,
        }
    }

    /// Goes on with the attempt recorded, to whichever end it can reach.
    fn recover(&self) -> HostOutcome {
        let root = candidate_dir(self.layout.data());
        if matches!(root.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            return HostOutcome::NothingToRecover;
        }
        match self.exclude(&root) {
            Ok((guard, attempts)) => {
                let cause = "the update was interrupted".to_owned();
                self.settle(&guard, &root, &attempts, cause)
            }
            Err(refusal) => HostOutcome::Refused(refusal),
        }
    }

    /// The private recovery folder, with the writer lock held in it.
    fn exclude(&self, root: &Path) -> Result<(WriterGuard, AttemptFile), HostRefusal> {
        let failed = |e: &dyn std::fmt::Display| {
            HostRefusal::NotReady(format!("the recovery folder {}: {e}", root.display()))
        };
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(failed(&e)),
            _ => {}
        }
        open_folder(self.layout.data())
            .map_err(|e| failed(&e))?
            .sync_all()
            .map_err(|e| failed(&e))?;
        let attempts = AttemptFile::open(root).map_err(not_ready)?;
        let guard = WriterGuard::acquire(root).map_err(|e| match e {
            WriterLockError::Busy { .. } => HostRefusal::LockHeld,
            e => HostRefusal::NotReady(e.to_string()),
        })?;
        Ok((guard, attempts))
    }

    /// The checks made before the attempt is recorded.
    fn prepare(
        &self,
        root: &Path,
        attempts: &AttemptFile,
        candidate: &Candidate,
        verifier: &dyn Verifier,
    ) -> Result<Prepared, HostRefusal> {
        let recorded = attempts.load().map_err(not_ready)?.is_some();
        if recorded || journaled(root).map_err(not_ready)? {
            return Err(HostRefusal::Unfinished);
        }
        verifier.verify(candidate).map_err(HostRefusal::Candidate)?;
        let selected = self.running().map_err(HostRefusal::NotReady)?;
        if !selected
            .iter()
            .any(|u| u.owner == crate::service::Owner::Install)
        {
            drop(self.no_bridge().map_err(not_ready)?);
        }
        let labels = selected.iter().map(|u| u.label.to_string()).collect();
        let attempt = attempts.begin(self.binary, labels).map_err(not_ready)?;
        self.units(attempts, &selected).map_err(not_ready)?;
        RestoreJournalFile::open(root, attempt.id, &plan(&selected, true)).map_err(not_ready)?;
        Ok(Prepared {
            installer: BinaryInstaller::new(self.binary.to_owned()).map_err(not_ready)?,
            journal: JournalFile::open(root, self.binary.to_owned()).map_err(not_ready)?,
            attempt,
            selected,
        })
    }

    /// The definitions of the services that run, in the order they start.
    fn running(&self) -> Result<Vec<ServiceUnit>, String> {
        let failed = |e: crate::service::ServiceError| e.what;
        let install = self.layout.install_id().map_err(|e| e.to_string())?;
        let prefix = format!("{LABEL_PREFIX}{install}.");
        self.manager.available().map_err(failed)?;
        self.manager.can_list().map_err(failed)?;
        let labels = self.manager.installed(LABEL_PREFIX).map_err(failed)?;
        let mut running = Vec::new();
        for label in &labels {
            // An update covers one install only (ADR 0093).
            if !label.as_str().starts_with(&prefix) {
                return Err(format!("{label} belongs to another install of this user's"));
            }
            match self.manager.run_state(label).map_err(failed)? {
                RunState::Stopped => {}
                RunState::Stopping => return Err(format!("{label} is still stopping")),
                RunState::Runs => {
                    if !self.definitions.iter().any(|u| u.label == *label) {
                        return Err(format!("{label} runs and has no known definition"));
                    }
                    running.push(label);
                }
            }
        }
        if self.manager.installed(LABEL_PREFIX).map_err(failed)? != labels {
            return Err("the services changed while they were read".to_owned());
        }
        Ok(self
            .definitions
            .iter()
            .filter(|u| running.contains(&&u.label))
            .cloned()
            .collect())
    }

    /// The lock a running bridge holds, taken; None when its file is missing.
    fn no_bridge(&self) -> Result<Option<LockedFile>, PortError> {
        let path = self.layout.run_dir().join("app-bridge.serving");
        let file = match File::open(&path) {
            Ok(file) => LockedFile::new(file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(refuse(format!("cannot open {}: {e}", path.display()))),
        };
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(_) => Err(refuse("a bridge of this install runs: stop it first")),
        }
    }

    fn files<'f>(
        &'f self,
        root: &Path,
        attempts: &'f AttemptFile,
        attempt: &Attempt,
    ) -> HostFiles<'f> {
        HostFiles {
            data: self.layout.data(),
            binary: self.binary,
            copies: root.join(format!("copies-{}", hex(&attempt.id))),
            attempts,
        }
    }

    fn units<'u>(
        &'u self,
        attempts: &'u AttemptFile,
        selected: &'u [ServiceUnit],
    ) -> Result<Units<'u>, PortError> {
        // `ManagerUnits` refuses an empty selection; there is none to use.
        let port = match selected {
            [] => None,
            units => Some(ManagerUnits::new(
                self.manager,
                self.layout,
                self.binary,
                units,
            )?),
        };
        Ok(Units {
            manager: self.manager,
            port,
            attempts,
        })
    }

    /// Takes the attempt to its end, as a fresh load of its record states it.
    fn settle(
        &self,
        guard: &WriterGuard,
        root: &Path,
        attempts: &AttemptFile,
        cause: String,
    ) -> HostOutcome {
        let loaded = attempts.load().and_then(|attempt| match attempt {
            None if journaled(root)? => Err(refuse(
                "a journal is there without the attempt it belongs to",
            )),
            attempt => Ok(attempt),
        });
        let attempt = match loaded {
            Ok(Some(attempt)) => attempt,
            Ok(None) => return HostOutcome::NothingToRecover,
            Err(e) => {
                return HostOutcome::Incomplete {
                    cause,
                    error: e.what,
                };
            }
        };
        match self.finish(guard, root, attempts, &attempt) {
            Ok(Phase::Updated) => HostOutcome::Updated,
            Ok(_) => HostOutcome::Restored { cause },
            Err(e) => HostOutcome::Incomplete {
                cause,
                error: e.what,
            },
        }
    }

    /// `_lock` is the writer lock the restore's effects need held.
    fn finish(
        &self,
        _lock: &WriterGuard,
        root: &Path,
        attempts: &AttemptFile,
        attempt: &Attempt,
    ) -> Result<Phase, PortError> {
        if attempt.binary != self.binary {
            return Err(refuse("the attempt recorded is of another binary"));
        }
        let selected = attempt
            .units
            .iter()
            .map(|label| {
                self.definitions
                    .iter()
                    .find(|u| u.label.as_str() == label)
                    .cloned()
                    .ok_or_else(|| refuse(format!("{label} ran and has no known definition")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let plan = plan(&selected, attempt.copies.is_some());
        let journal = RestoreJournalFile::open(root, attempt.id, &plan)?;
        let files = self.files(root, attempts, attempt);
        let end = match attempt.phase {
            Phase::Updated | Phase::Restored => attempt.phase,
            Phase::Committed => {
                let units = self.units(attempts, &selected)?;
                for unit in &selected {
                    Services::restart(&units, &unit.label)?;
                }
                Phase::Updated
            }
            Phase::Begun | Phase::Copied | Phase::Restoring | Phase::FilesRestored => {
                let units = self.units(attempts, &selected)?;
                let ports = RestorePorts {
                    journal: &journal,
                    files: &files,
                    services: &units,
                };
                // Begins a restore or goes on with one, as the record says.
                let outcome = match attempt.phase {
                    Phase::Begun | Phase::Copied => restore(&plan, ports),
                    _ => resume(ports),
                };
                match outcome {
                    RestoreOutcome::Restored => {}
                    RestoreOutcome::Refused(refusal) => return Err(refuse(refusal.to_string())),
                    RestoreOutcome::Incomplete { step, error, .. } => {
                        return Err(refuse(format!("{step}: {error}")));
                    }
                }
                // Also covers a restore with no service selected.
                attempts.advance(Phase::FilesRestored)?;
                Phase::Restored
            }
        };
        attempts.advance(end)?;

        // The attempt ended: clear what it left, its record last.
        JournalFile::open(root, self.binary.to_owned())?.clear()?;
        if present(root, ACTIVE)? {
            journal.rotate()?;
        }
        files.remove_copies()?;
        attempts.remove(end)?;
        Ok(end)
    }
}

/// What [`HostUpdate::prepare`] checked.
struct Prepared {
    attempt: Attempt,
    selected: Vec<ServiceUnit>,
    installer: BinaryInstaller,
    journal: JournalFile,
}

fn plan(selected: &[ServiceUnit], copies_complete: bool) -> RestorePlan {
    let labels: Vec<_> = selected.iter().map(|u| u.label.clone()).collect();
    RestorePlan {
        started: labels.clone(),
        pre_start: labels,
        copies_complete,
        channel_plugins: Vec::new(),
    }
}

/// The coordinator's install step: copies, then the binary, then the
/// databases.
struct Steps<'a> {
    host: &'a HostUpdate<'a>,
    files: &'a HostFiles<'a>,
    attempts: &'a AttemptFile,
    installer: &'a BinaryInstaller,
}

impl Installer for Steps<'_> {
    fn install(&self, verified: &Verified) -> Result<(), PortError> {
        let _bridge = self.host.no_bridge()?;
        let (copies, held) = self.files.copy()?;
        self.attempts.copied(copies)?;
        self.installer.install(verified)?;
        drop(held);
        self.host.migrate.migrate(self.host.binary)
    }
}

/// The selected services, as an update and its restore stop and start them.
struct Units<'a> {
    manager: &'a dyn ServiceManager,
    port: Option<ManagerUnits<'a>>,
    attempts: &'a AttemptFile,
}

impl Units<'_> {
    fn port(&self) -> Result<&ManagerUnits<'_>, PortError> {
        self.port
            .as_ref()
            .ok_or_else(|| refuse("no service was selected"))
    }

    fn remove(&self, label: &ServiceLabel) -> Result<(), PortError> {
        let failed = |e: crate::service::ServiceError| refuse(e.what);
        self.port()?.stop(label)?;
        let installed = || {
            self.manager
                .installed(label.as_str())
                .map(|all| all.contains(label))
                .map_err(failed)
        };
        if installed()? {
            self.manager.stop(label).map_err(failed)?;
            if installed()? {
                return Err(refuse(format!("{label} stopped and is still installed")));
            }
        }
        Ok(())
    }
}

impl Services for Units<'_> {
    fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError> {
        self.remove(unit)
    }

    fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError> {
        self.attempts.advance(Phase::Committed)?;
        self.port()?.start(unit)
    }
}

impl RestoreServices for Units<'_> {
    fn stop(&self, service: &ServiceLabel) -> Result<(), PortError> {
        self.remove(service)
    }

    fn is_running(&self, service: &ServiceLabel) -> Result<bool, PortError> {
        // Every service goes through `start`, which leaves a running one alone.
        let _ = service;
        Ok(false)
    }

    fn start(&self, service: &ServiceLabel) -> Result<(), PortError> {
        self.attempts.advance(Phase::FilesRestored)?;
        self.port()?.start(service)
    }
}
