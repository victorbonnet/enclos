//! An inert host-update check: it builds a [`Candidate`] from a downloaded
//! archive and its build provenance bundle and runs it through
//! [`super::run`], the coordinator's production entry point, with ports that
//! refuse every effect.
//!
//! **Verification only. It cannot apply an update.** No run of [`check`]
//! stops, restarts or installs anything, or writes or clears an update
//! journal, whatever its input: its ports are fixed here, a caller cannot
//! pass in others, and nothing turns them into live ones. A passed check
//! says that [`super::ProductionVerifier`], the one [`super::run`] builds
//! from the offer and the selected track, accepted the exact archive bytes;
//! it is not an update, and nothing here claims an end-to-end update.
//!
//! # What a run does
//!
//! 1. Refuses, before the coordinator runs, a request that names no service
//!    unit, and an archive or bundle that is missing, not a regular file,
//!    empty, larger than the preflight takes, or cannot be read.
//! 2. Builds the [`UpdateRequest`]: the candidate's source requirements are
//!    the offer's own ([`super::Offered`]), never read from the input.
//! 3. Calls [`super::run`]. Its journal port holds no record, so no
//!    interrupted update is resumed or restored, and verification runs
//!    first: a refused candidate ends there, with nothing saved.
//! 4. For a verified candidate, the coordinator's first effect is the save
//!    of its progress record, before any stop. The journal port refuses it,
//!    so the run ends as [`Refusal::JournalUnwritable`] with nothing stopped
//!    or installed. The record it was offered (in memory only) names the
//!    verified digest and source, which is what a passed check reports.
//!
//! The services and installer ports refuse too, should a run ever reach
//! them. Any other ending of the coordinator, or any attempted effect, is
//! reported as a failure of the check, never as a pass.
//!
//! # Why no production adapter is used
//!
//! - `BinaryInstaller` and `UnitServices` ([`super::adapters`]) replace the
//!   binary and stop and restart units. Neither is constructed here.
//! - `JournalFile` is not opened either: opening it creates the install's
//!   private folder, and for a verified candidate the coordinator's next
//!   saves list a unit as stopped before it stops it. Such a record, left
//!   by a check whose stop was refused, would read back as an install that
//!   may have started (`Record::may_have_reached_installer`) and hold a
//!   later real update. The check's journal is in memory, empty, and refuses
//!   every save and clear.
//!
//! # What this does not settle
//!
//! The check never reads or changes a real update journal, so it neither
//! finishes nor restores an interrupted update and restarts nothing. A
//! refused resume that leaves services stopped (the restore of ADR 0093,
//! still proposed) is not addressed by it, and nothing here enables a live
//! update. No writer fence is taken: none is needed while nothing is
//! written.
//!
//! The selected track is the caller's value. No selection is stored yet
//! (see [`SelectedTrack`]), so it stands for no host-owned state; that is
//! acceptable here only because nothing is applied.

use std::cell::{Cell, RefCell};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{
    Candidate, Installer, Journal, Offered, Outcome, PortError, ProductionPorts, Record, Refusal,
    SelectedTrack, Services, SourceRequirements, UpdateRequest, Verified, hex,
};
use crate::service::ServiceLabel;

#[cfg(test)]
mod tests;

/// The largest archive the preflight takes; a larger one is refused before
/// it is read whole.
const ARCHIVE_LIMIT: u64 = 64 * 1024 * 1024;

/// The largest build provenance bundle read. A Sigstore bundle for one
/// build is a few kilobytes.
const BUNDLE_LIMIT: u64 = 4 * 1024 * 1024;

/// What every inert port answers.
const INERT: &str =
    "this check is verification only: it stops, restarts, installs and records nothing";

/// What to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// The downloaded build archive.
    pub archive: PathBuf,
    /// The archive's GitHub build provenance, a Sigstore bundle.
    pub provenance: PathBuf,
    /// What is offered: a release by its exact tag, or the Dev track.
    pub offer: Offered,
    /// The update track the host follows, apart from the offer.
    pub selected: SelectedTrack,
    /// The units an update would stop and start again; none is stopped.
    pub units: Vec<ServiceLabel>,
}

/// A check the production verifier passed. Nothing was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The source the verified provenance names.
    pub source: SourceRequirements,
    /// Lowercase hex SHA-256 of the archive bytes the verifier checked.
    pub digest: String,
}

/// Why a check did not pass. Nothing was applied in any case.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("no service unit was named; an update request names at least one")]
    NoUnits,
    #[error("the archive {path}: {why}")]
    Archive { path: PathBuf, why: String },
    #[error("the build provenance bundle {path}: {why}")]
    Provenance { path: PathBuf, why: String },
    /// The coordinator refused the candidate.
    #[error("{0}")]
    Coordinator(Refusal),
    /// The coordinator ended in a way this check cannot explain as a
    /// verification result, or an effect was attempted. Never a pass.
    #[error("the check ended unexpectedly, and is not a pass: {what}")]
    Unexpected { what: String },
}

/// Checks `input` through [`super::run`] with inert ports. See the module
/// documentation: this never applies an update.
pub fn check(input: &Input) -> Result<Passed, Refused> {
    check_with(input, &InertPorts::default(), super::run)
}

/// **Test-only, simulated host.** The facts [`check_simulated_host`] takes
/// in place of the running binary's: its build mark's number and its
/// platform target. Compiled only with the `test-simulated-host` feature,
/// which no release or Dev archive build enables.
#[cfg(feature = "test-simulated-host")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedHost {
    /// The build number the simulated host's mark reports as installed.
    pub installed: u32,
    /// The simulated host's platform target, such as
    /// `x86_64-unknown-linux-musl`.
    pub target: &'static str,
}

/// **Test-only.** How many times a [`check_simulated_host`] run called each
/// inert port operation. Every one but `loads` was refused without effect;
/// all zero means the coordinator was never reached.
#[cfg(feature = "test-simulated-host")]
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PortAttempts {
    pub loads: usize,
    pub saves: usize,
    pub clears: usize,
    pub stops: usize,
    pub restarts: usize,
    pub installs: usize,
}

/// **Test-only, simulated host; not the production command path.** [`check`]
/// with the running binary's build mark and platform target replaced by
/// `host`: the same input checks, the same [`Passed`] or [`Refused`]
/// reading, the coordinator's own run logic and the real archive preflight
/// with its real signature check, over the same fixed inert ports, which no
/// caller can replace. It also returns how often each port was called, as
/// evidence that nothing was stopped, restarted, installed, saved or
/// cleared.
///
/// It cannot show that a genuinely workflow-marked executable would pass,
/// or that the production `verify-update` entry accepts a build: the host
/// facts here are simulated, and no build mark is read or changed.
#[cfg(feature = "test-simulated-host")]
#[doc(hidden)]
pub fn check_simulated_host(
    input: &Input,
    host: SimulatedHost,
) -> (Result<Passed, Refused>, PortAttempts) {
    let ports = InertPorts::default();
    let result = request(input).and_then(|request| {
        run_inert(
            &request,
            input.selected,
            &ports,
            |request, selected, ports| {
                super::run_simulated_host(request, selected, ports, host.installed, host.target)
            },
        )
    });
    let attempts = ports.attempts();
    (
        result,
        PortAttempts {
            loads: attempts.loads,
            saves: attempts.saves,
            clears: attempts.clears,
            stops: attempts.stops,
            restarts: attempts.restarts,
            installs: attempts.installs,
        },
    )
}

/// [`check`], with the coordinator entry point as a parameter: production
/// passes [`super::run`]; only tests pass another.
fn check_with<R>(input: &Input, ports: &InertPorts, run: R) -> Result<Passed, Refused>
where
    R: FnOnce(&UpdateRequest, SelectedTrack, ProductionPorts<'_>) -> Outcome,
{
    let request = request(input)?;
    run_inert(&request, input.selected, ports, run)
}

/// The request for `input`, refused before any coordinator call when it
/// names no unit or a file cannot be taken.
fn request(input: &Input) -> Result<UpdateRequest, Refused> {
    if input.units.is_empty() {
        return Err(Refused::NoUnits);
    }
    Ok(UpdateRequest {
        candidate: read_candidate(&input.archive, &input.provenance, &input.offer)?,
        units: input.units.clone(),
        offer: input.offer.clone(),
    })
}

/// The unverified candidate the two files hold, for `offer`: the source it
/// must come from is the offer's own, never read from the files.
pub(super) fn read_candidate(
    archive: &Path,
    provenance: &Path,
    offer: &Offered,
) -> Result<Candidate, Refused> {
    Ok(Candidate {
        archive: read_bounded(archive, ARCHIVE_LIMIT).map_err(|why| Refused::Archive {
            path: archive.to_owned(),
            why,
        })?,
        provenance: read_bounded(provenance, BUNDLE_LIMIT).map_err(|why| Refused::Provenance {
            path: provenance.to_owned(),
            why,
        })?,
        requirements: offer.source(),
    })
}

/// Reads the regular file at `path` whole, refusing an empty one and one
/// over `limit` bytes. The type and size are looked at before opening, so
/// a FIFO does not block the check and an oversized file is not read, and
/// again on the opened file. The read itself stays bounded in case the
/// file grows after that.
fn read_bounded(path: &Path, limit: u64) -> Result<Box<[u8]>, String> {
    let too_large = || format!("it is larger than {limit} bytes");
    let takeable = |meta: &std::fs::Metadata| {
        if !meta.is_file() {
            return Err("it is not a regular file".to_owned());
        }
        if meta.len() > limit {
            return Err(too_large());
        }
        Ok(())
    };
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot be read ({e})"))?;
    takeable(&meta)?;
    let file = std::fs::File::open(path).map_err(|e| format!("cannot be read ({e})"))?;
    takeable(
        &file
            .metadata()
            .map_err(|e| format!("cannot be read ({e})"))?,
    )?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot be read ({e})"))?;
    if bytes.is_empty() {
        return Err("it is empty".to_owned());
    }
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    Ok(bytes.into_boxed_slice())
}

/// Runs `request` through `run` with the inert ports and reads the result.
/// Only one ending is a pass: the journal port refused the coordinator's
/// first save of a record for exactly these bytes, which the coordinator
/// makes only after verification, and nothing else was attempted.
fn run_inert<R>(
    request: &UpdateRequest,
    selected: SelectedTrack,
    ports: &InertPorts,
    run: R,
) -> Result<Passed, Refused>
where
    R: FnOnce(&UpdateRequest, SelectedTrack, ProductionPorts<'_>) -> Outcome,
{
    let outcome = run(
        request,
        selected,
        ProductionPorts {
            services: &ports.services,
            installer: &ports.installer,
            journal: &ports.journal,
        },
    );
    let attempts = ports.attempts();
    let unexpected = |what: String| Refused::Unexpected { what };
    if attempts.stops + attempts.restarts + attempts.installs + attempts.clears != 0 {
        return Err(unexpected(format!(
            "an effect was attempted and refused ({attempts:?}); coordinator outcome {outcome:?}"
        )));
    }
    match outcome {
        Outcome::Refused(Refusal::JournalUnwritable { reason }) if reason == INERT => {
            let offered = ports.journal.offered.borrow_mut().take();
            let digest = hex(&Sha256::digest(&request.candidate.archive).into());
            match offered {
                Some(record)
                    if attempts.saves == 1
                        && record.stopped.is_empty()
                        && !record.installing
                        && !record.installed
                        && record.digest == digest
                        && record.source == request.candidate.requirements =>
                {
                    Ok(Passed {
                        source: record.source,
                        digest: record.digest,
                    })
                }
                other => Err(unexpected(format!(
                    "the coordinator's refused save does not show a verified candidate ({attempts:?}, record {other:?})"
                ))),
            }
        }
        Outcome::Refused(refusal) if attempts.saves == 0 => Err(Refused::Coordinator(refusal)),
        other => Err(unexpected(format!(
            "coordinator outcome {other:?} ({attempts:?})"
        ))),
    }
}

/// How many times each port operation was called. Every one but `load`
/// was refused without effect.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Attempts {
    loads: usize,
    saves: usize,
    clears: usize,
    stops: usize,
    restarts: usize,
    installs: usize,
}

/// The only ports a check runs with.
#[derive(Default)]
struct InertPorts {
    journal: InertJournal,
    services: InertServices,
    installer: InertInstaller,
}

impl InertPorts {
    fn attempts(&self) -> Attempts {
        Attempts {
            loads: self.journal.loads.get(),
            saves: self.journal.saves.get(),
            clears: self.journal.clears.get(),
            stops: self.services.stops.get(),
            restarts: self.services.restarts.get(),
            installs: self.installer.installs.get(),
        }
    }
}

fn inert() -> PortError {
    PortError {
        what: INERT.to_owned(),
    }
}

fn bump(counter: &Cell<usize>) {
    counter.set(counter.get() + 1);
}

/// Holds no record and keeps none: every save and clear is refused. The
/// first record offered is kept in memory, as evidence of what the
/// coordinator verified, and goes when the check ends.
#[derive(Default)]
struct InertJournal {
    loads: Cell<usize>,
    saves: Cell<usize>,
    clears: Cell<usize>,
    offered: RefCell<Option<Record>>,
}

impl Journal for InertJournal {
    fn load(&self) -> Result<Option<Record>, PortError> {
        bump(&self.loads);
        Ok(None)
    }

    fn save(&self, record: &Record) -> Result<(), PortError> {
        bump(&self.saves);
        self.offered
            .borrow_mut()
            .get_or_insert_with(|| record.clone());
        Err(inert())
    }

    fn clear(&self) -> Result<(), PortError> {
        bump(&self.clears);
        Err(inert())
    }
}

/// Stops and restarts nothing.
#[derive(Default)]
struct InertServices {
    stops: Cell<usize>,
    restarts: Cell<usize>,
}

impl Services for InertServices {
    fn stop(&self, _: &ServiceLabel) -> Result<(), PortError> {
        bump(&self.stops);
        Err(inert())
    }

    fn restart(&self, _: &ServiceLabel) -> Result<(), PortError> {
        bump(&self.restarts);
        Err(inert())
    }
}

/// Installs nothing.
#[derive(Default)]
struct InertInstaller {
    installs: Cell<usize>,
}

impl Installer for InertInstaller {
    fn install(&self, _: &Verified) -> Result<(), PortError> {
        bump(&self.installs);
        Err(inert())
    }
}
