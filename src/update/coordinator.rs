//! Host-update lifecycle coordinator.
//!
//! This module is the single place that orders candidate verification before
//! any service stop, binary installation, or service restart:
//!
//! - **Verification before mutation**: [`run`] always verifies the candidate
//!   archive bytes against its provenance before stopping any unit or
//!   installing anything, including when resuming an interrupted update.
//! - **Production verifier**: [`ProductionVerifier`] wraps
//!   `crate::build::archive::preflight`. Its policy comes from this module's
//!   constants and the [`Offered`] discovery named; it installs only the
//!   `enclos` member an accepted preflight decoded from the exact archive
//!   bytes it checked. [`run`]'s only production caller is [`inert::check`]
//!   (the hidden `enclos verify-update`), which runs it with ports that
//!   refuse every effect: it verifies, and cannot apply an update. The
//!   production journal and services adapters exist in [`adapters`], and are
//!   still reached by no command. The hidden `enclos update` does not go
//!   through [`run`]: `adapters::snapshot::update` has its own transaction,
//!   over this same verifier.
//! - **Linux only**: macOS is refused immediately before any journal read,
//!   verification, or host mutation.
//! - **Scoped journal**: [`Record`] is this coordinator's own durable
//!   progress record for resuming or refusing an interrupted update; it does
//!   not replace the service-recovery mechanism owned by another card.
//! - **Forward recovery only**: this slice finishes an interrupted update
//!   from the journal (stop, install, restart). ADR 0093's restore of the old
//!   binary and databases on failure belongs to the executor slice and is
//!   not implemented here.
//! - **A refused resume leaves the host as it was**: a run that refuses
//!   after reading the journal restarts every unit the journal says it
//!   stopped and clears its record (unless its install is unconfirmed, see
//!   below), so services keep running on the binary
//!   that is installed (the old one unless the record says the checked bytes
//!   were installed). The candidate bytes are not needed for that, so a
//!   candidate deleted meanwhile neither leaves services stopped nor blocks
//!   the next attempt. Each restart is recorded before the next one, so an
//!   interrupted restore leaves a record of exactly the units still stopped.
//!   When the recorded install is complete and the record is for this exact
//!   request (the source its offer names, its units, and candidate bytes
//!   whose digest is the recorded one, with a refusal that does not disown
//!   the record), the restart is all that was left and the run is
//!   `Updated`. Without candidate bytes nothing proves which build the
//!   record installed, so such a run is refused, with services restored.
//! - **An unconfirmed install is never dropped**: a run records that the
//!   install started ([`Record::installing`]) before it calls the installer.
//!   When the process dies, or the save recording the install fails
//!   (`Interrupted` at [`Step::RecordInstall`]), after the installer may
//!   have replaced the binary, a refused resume restarts the listed units
//!   but keeps the record unchanged and returns
//!   [`Outcome::InstallUnconfirmed`], not `Refused`: the checked bytes may be
//!   on the host, and the record is the only evidence of it. A later run
//!   whose candidate verifies with the recorded digest installs the same
//!   checked bytes again and finishes as `Updated`. The journal format is
//!   unchanged: the mark is not stored, a load infers it from a record that
//!   lists every unit as stopped and is not installed, so a run that died
//!   after its last stop and before the installer is held as unconfirmed
//!   too.
//! - **Each stop is recorded before it runs**: a run saves a unit in the
//!   record's stopped list before stopping it, so no unit is stopped without
//!   the record listing it, and a refused resume that restarts every listed
//!   unit cannot drop the record while a unit stays stopped. If that save
//!   fails, the unit is not stopped.
//! - **No install while a unit runs**: a unit can run while the record lists
//!   it as stopped: its recorded stop failed or the process died before
//!   that stop ran,
//!   or a restore's save after a restart failed (the restarted unit is left
//!   running, whichever record the journal holds), or the
//!   process died between a restore's restart and its save. A run that still
//!   has to install therefore stops every unit of
//!   the request before installing, whatever the record says, so a
//!   [`Services`] stop must be safe to repeat.
//!
//! [`Verified`] has private fields and no public constructor, so only code
//! in this module can mint one. The production adapter over `preflight`
//! therefore lives in this module, and a caller cannot pass in a checked
//! result of its own. A run records `installed` only after the installer
//! returns, so an interruption between installing and recording that fact
//! makes a resumed run install again over the same checked bytes: an
//! installer must be safe to repeat. A resume whose candidate is refused
//! cannot do that, so it reports the install unconfirmed (see above).
//!
//! # One track per host (ADR 0092)
//!
//! The track a host follows is the one its person selected, a
//! [`SelectedTrack`] the caller passes to [`run`] apart from the
//! [`Offered`]. It is not the running build's workflow mark: a host that
//! selects another track keeps its build, marked by the workflow that made
//! it, until an update on the selected track is newer.
//!
//! `preflight` compares build numbers and never compares tracks, so without
//! a rule here a newer Dev build would satisfy a host on Release, and a
//! newer release a host on Dev. [`ProductionVerifier`] refuses an offer on
//! another track than the selected one, in both directions, before the
//! preflight runs ([`Refusal::SelectionMismatch`]). An offer on the selected
//! track goes to the preflight whatever the mark, so:
//!
//! - **Release selected on a Dev build**: a release is taken only when its
//!   number is higher than the running Dev build's, which is ADR 0092's
//!   "keeps the build it has until a release contains it".
//! - **Dev selected on a release build**: the newer Dev build is checked as
//!   any Dev update is. Selecting Dev is the explicit choice made after a
//!   warning (ADR 0092); the selection itself installs nothing.
//!
//! Build numbers stay comparable across tracks, but a number never decides a
//! track, and neither does the mark. An unmarked build is offered no update
//! (ADR 0092), whatever the selection.
//!
//! The selection only narrows what is taken. It does not authorize an
//! install or authenticate a candidate, which stays the preflight's job.
//! [`inert::check`], which applies nothing, and `enclos update` take one
//! from their command line, and no selection is persisted yet;
//! [`SelectedTrack`] says what another integration must guarantee.
//! The tests pass fixture selections, which stand for no stored state.
//!
//! A refused selection on a resume goes through the same recovery as any
//! other refusal (`restore_after_refusal`): it restarts the recorded units,
//! keeps a record whose install is unconfirmed, and never gates recovery.
//!
//! # Anti-rollback limit
//!
//! The only rollback comparison is the preflight's `number > installed`,
//! where `installed` is the number [`Build::this`] reports about the running
//! binary. No part of this module verifies that the running binary is
//! genuine.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::build::archive;
use crate::build::{Build, Track};
use crate::layout::Os;
use crate::service::ServiceLabel;

#[cfg(all(feature = "test-update-checkpoints", not(debug_assertions)))]
compile_error!("test-update-checkpoints requires a debug build with debug assertions");

pub mod adapters;
pub mod inert;
pub mod offer_source;

/// The repository both tracks are published from. It must stay equal to
/// `build::archive`'s constant; the preflight enforces its own pinned copy of
/// the name and numeric ids, so a drift here can only mis-report a source,
/// never widen what is accepted.
const REPOSITORY: &str = "victorbonnet/enclos";

/// What the discovery layer found for this host: the track it follows and,
/// for a release, the exact tag the offer names. This is the only caller
/// input that may shape what the preflight checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offered {
    /// The exact `vX.Y.Z` tag discovery named.
    Release(String),
    Dev,
}

impl Offered {
    fn archive_offer(&self) -> archive::Offer<'_> {
        match self {
            Offered::Release(tag) => archive::Offer::Release(tag),
            Offered::Dev => archive::Offer::Dev,
        }
    }

    pub(crate) fn track(&self) -> Track {
        match self {
            Offered::Release(_) => Track::Release,
            Offered::Dev => Track::Dev,
        }
    }

    /// The source a candidate for this offer must come from, built from the
    /// module constants and the offer alone.
    fn source(&self) -> SourceRequirements {
        let (workflow, reference) = match self {
            Offered::Release(tag) => ("release.yml", format!("refs/tags/{tag}")),
            Offered::Dev => ("dev.yml", "refs/heads/main".to_owned()),
        };
        SourceRequirements {
            repository: REPOSITORY.to_owned(),
            workflow: workflow.to_owned(),
            reference,
        }
    }
}

/// The update track the host follows, as its person selected it (ADR 0092).
///
/// A closed input of its own, supplied apart from the [`Offered`] and from
/// the running build's workflow mark ([`Build::track`]), and never derived
/// from either, from the candidate's [`SourceRequirements`], or from a
/// default: it has no `Default` and no conversion from those types.
///
/// A value of this type is not authority. It neither authorizes an install
/// nor says anything about a candidate's provenance; the offer-source parser
/// uses it to select publication rules, and [`ProductionVerifier`] refuses an
/// offer on another track. No selection is persisted. [`inert::check`], which
/// applies nothing, and `enclos update` each take one from their command line:
/// what the person at the host's terminal says for that run, and no record of
/// the track the host follows. A caller that applies updates for anyone else,
/// such as the bridge, must
/// source the current selection from host-owned authoritative state and
/// synchronize selection changes with a fresh update's stop/install interval.
/// Recovery must continue to follow its journaled request and conservative
/// existing refusal path; it must not be made to depend on a fresh selection
/// read as a blanket gate. This module does neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedTrack {
    Release,
    Dev,
}

impl SelectedTrack {
    pub(crate) fn track(self) -> Track {
        match self {
            SelectedTrack::Release => Track::Release,
            SelectedTrack::Dev => Track::Dev,
        }
    }
}

/// Source identity that the candidate's signed provenance must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRequirements {
    pub repository: String,
    pub workflow: String,
    pub reference: String,
}

/// An unverified update candidate: exact archive bytes, provenance payload,
/// and the source requirements it must satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub archive: Box<[u8]>,
    pub provenance: Box<[u8]>,
    pub requirements: SourceRequirements,
}

/// Inputs to a host-update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRequest {
    pub candidate: Candidate,
    pub units: Vec<ServiceLabel>,
    /// What discovery offered; the production caller builds its
    /// [`ProductionVerifier`] from this same offer.
    pub offer: Offered,
}

/// Proof that a [`Candidate`] passed verification.
///
/// Fields are private and no public constructor exists, so only code in this
/// module can mint one. From [`ProductionVerifier`], [`Self::digest`] is the
/// SHA-256 of the exact archive bytes the preflight verified, and
/// [`Self::executable`] is the decoded `enclos` member of that archive, not
/// the compressed archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    source: SourceRequirements,
    digest: [u8; 32],
    executable: Box<[u8]>,
    builds: Builds,
}

/// The two build numbers the preflight compared to refuse a downgrade.
/// `installed` is what the running binary says of itself (see the module's
/// anti-rollback limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Builds {
    pub installed: u32,
    pub candidate: u32,
}

impl Builds {
    /// Whether the candidate is strictly newer, the only accepted case.
    pub fn newer(self) -> bool {
        self.candidate > self.installed
    }
}

/// What a test's own [`Verified`] says was compared.
#[cfg(test)]
const NEWER: Builds = Builds {
    installed: 1,
    candidate: 2,
};

impl Verified {
    /// The build numbers that were compared.
    pub fn builds(&self) -> Builds {
        self.builds
    }

    /// The verified source metadata.
    pub fn source(&self) -> &SourceRequirements {
        &self.source
    }

    /// SHA-256 digest of the archive bytes the verifier checked.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Lowercase hexadecimal encoding of [`Self::digest`].
    pub fn digest_hex(&self) -> String {
        hex(&self.digest)
    }

    /// The checked bytes the installer must install: the decoded `enclos`
    /// member of the verified archive.
    pub fn executable(&self) -> &[u8] {
        &self.executable
    }
}

/// Lowercase hexadecimal encoding of a SHA-256 digest, as [`Record::digest`]
/// stores it.
fn hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Bytes an accepted preflight hands over. Copied out of `CheckedArchive`
/// through its accessors; nothing reopens a path or refetches anything.
struct Checked {
    provenance: archive::CheckedProvenance,
    archive: Box<[u8]>,
    executable: Box<[u8]>,
    builds: Builds,
}

impl From<archive::CheckedArchive> for Checked {
    fn from(checked: archive::CheckedArchive) -> Self {
        Checked {
            archive: checked.bytes().into(),
            executable: checked.executable().into(),
            provenance: checked.provenance.clone(),
            builds: Builds {
                installed: checked.installed(),
                candidate: checked.number(),
            },
        }
    }
}

/// The preflight seam: the real one is [`archive_preflight`]; only tests
/// substitute another.
type Preflight = fn(Box<[u8]>, &[u8], archive::Offer<'_>) -> Result<Checked, Refusal>;

fn archive_preflight(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: archive::Offer<'_>,
) -> Result<Checked, Refusal> {
    archive::preflight(archive, bundle, offer)
        .map(Checked::from)
        .map_err(map_archive_refusal)
}

/// Each preflight refusal keeps its own coordinator refusal.
fn map_archive_refusal(refusal: archive::Refusal) -> Refusal {
    match refusal {
        archive::Refusal::Unmarked => Refusal::Unmarked,
        archive::Refusal::Unsupported => Refusal::UnsupportedArchive,
        archive::Refusal::Provenance => Refusal::ProvenanceRejected,
        archive::Refusal::Archive => Refusal::MalformedArchive,
        archive::Refusal::NotNewer => Refusal::NotNewer,
    }
}

/// The production adapter over `crate::build::archive::preflight`.
///
/// Policy comes from the module constants and the [`Offered`] only. The
/// [`SelectedTrack`] only refuses an offer on another track; the build mark
/// only has to be present. The candidate's [`SourceRequirements`] is
/// compared, never turned into policy.
/// The anti-rollback check is the preflight's `number > installed`, where
/// `installed` is `Build::this().number` — the number the running binary
/// reports about itself. Nothing here establishes that the running binary is
/// genuine, and nothing here claims it is.
pub struct ProductionVerifier {
    offer: Offered,
    selected: SelectedTrack,
    host: Option<Build>,
    preflight: Preflight,
    /// Test-only simulated host facts (installed build number, platform
    /// target) for the real preflight. Absent from standard builds.
    #[cfg(feature = "test-simulated-host")]
    simulated_host: Option<(u32, &'static str)>,
}

impl ProductionVerifier {
    /// A verifier for `offer` on this host, over the real preflight, for a
    /// host whose person selected the `selected` track. See
    /// [`SelectedTrack`] for what the caller must guarantee about it.
    pub fn new(offer: Offered, selected: SelectedTrack) -> Self {
        Self {
            offer,
            selected,
            host: Build::this(),
            preflight: archive_preflight,
            #[cfg(feature = "test-simulated-host")]
            simulated_host: None,
        }
    }

    /// Test seam: `host` stands in for [`Build::this`] in the mark check
    /// only (the real preflight reads its own), and `preflight` for
    /// [`archive_preflight`].
    #[cfg(test)]
    fn with(
        host: Option<Build>,
        selected: SelectedTrack,
        offer: Offered,
        preflight: Preflight,
    ) -> Self {
        Self {
            offer,
            selected,
            host,
            preflight,
            #[cfg(feature = "test-simulated-host")]
            simulated_host: None,
        }
    }

    /// Test-only (`test-simulated-host` feature, never in a standard
    /// build): a verifier over the real archive preflight and its real
    /// signature check, for a simulated host whose build mark says
    /// `installed` and whose platform target is `target`. Every other check
    /// is the production verifier's own. No build mark is read or changed;
    /// the host facts are simulated, so a result here says nothing about a
    /// genuinely workflow-marked executable.
    #[cfg(feature = "test-simulated-host")]
    fn simulated_host(
        selected: SelectedTrack,
        offer: Offered,
        installed: u32,
        target: &'static str,
    ) -> Self {
        Self {
            offer,
            selected,
            host: Some(Build {
                track: crate::build::Track::Dev,
                number: installed,
                commit: "0000000000000000000000000000000000000000",
            }),
            preflight: archive_preflight,
            simulated_host: Some((installed, target)),
        }
    }

    /// The archive preflight for `candidate`: the real one, or (test-only
    /// feature) the real checks with the simulated host's facts.
    fn check_archive(&self, candidate: &Candidate) -> Result<Checked, Refusal> {
        #[cfg(feature = "test-simulated-host")]
        if let Some((installed, target)) = self.simulated_host {
            return archive::preflight_as(
                candidate.archive.clone(),
                &candidate.provenance,
                self.offer.archive_offer(),
                installed,
                target,
            )
            .map(Checked::from)
            .map_err(map_archive_refusal);
        }
        (self.preflight)(
            candidate.archive.clone(),
            &candidate.provenance,
            self.offer.archive_offer(),
        )
    }
}

impl Verifier for ProductionVerifier {
    fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
        self.verify_checked(candidate).map(|(verified, _)| verified)
    }
}

impl ProductionVerifier {
    /// Keep the checked archive facts together for previews. The installer
    /// needs only the existing Verified value from this same check.
    pub(crate) fn verify_preview(
        &self,
        candidate: &Candidate,
    ) -> Result<(Builds, String, archive::CheckedProvenance), Refusal> {
        let (verified, provenance) = self.verify_checked(candidate)?;
        Ok((verified.builds(), verified.digest_hex(), provenance))
    }

    fn verify_checked(
        &self,
        candidate: &Candidate,
    ) -> Result<(Verified, archive::CheckedProvenance), Refusal> {
        // An unmarked build is offered no update, whatever the selection.
        if self.host.is_none() {
            return Err(Refusal::Unmarked);
        }

        // One track per host (ADR 0092): the offer must be on the selected
        // track, exact in both directions; the build mark's track does not
        // take part. See the module docs. The preflight compares numbers,
        // never tracks.
        let offer_track = self.offer.track();
        if self.selected.track() != offer_track {
            return Err(Refusal::SelectionMismatch {
                selected: self.selected,
                offer: offer_track,
            });
        }

        // The candidate's requirements are compared, never used as policy.
        let source = self.offer.source();
        if source != candidate.requirements {
            return Err(Refusal::WrongSource {
                field: "requirements",
                expected: format!("{source:?}"),
                found: format!("{:?}", candidate.requirements),
            });
        }

        let checked = self.check_archive(candidate)?;
        Ok((
            Verified {
                source,
                digest: Sha256::digest(&checked.archive).into(),
                executable: checked.executable,
                builds: checked.builds,
            },
            checked.provenance,
        ))
    }
}

/// Error returned by a host-update port ([`Services`], [`Installer`],
/// [`Journal`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}")]
pub struct PortError {
    pub what: String,
}

/// Verifies a candidate archive against its provenance and requested source.
pub trait Verifier {
    /// Authenticates the exact archive bytes against the signed provenance
    /// and the requested source. Implemented in production by
    /// [`ProductionVerifier`], which wraps `crate::build::archive::preflight`.
    fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal>;
}

/// Stops and restarts the host service units affected by an update.
///
/// Both operations must be safe to repeat: `stop` must be harmless on a unit
/// that is not running, and `restart` harmless on one that already runs,
/// because a resumed run restarts every requested unit.
pub trait Services {
    /// Stops `unit`. Must succeed for a unit that is already stopped: a run
    /// that still has to install stops every unit again, including the ones
    /// its record lists as stopped.
    fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError>;
    fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError>;
}

/// Installs the verified executable bytes onto the host.
///
/// `install` must be safe to repeat: a crash between installing and
/// recording the install makes a resumed run install the same checked bytes
/// again. An error does not prove that the binary was left unchanged: an
/// implementation may report a durability failure after replacing it. The
/// coordinator therefore keeps the install marked unconfirmed on every error.
pub trait Installer {
    fn install(&self, verified: &Verified) -> Result<(), PortError>;
}

/// Persists the coordinator's progress record across interruptions.
///
/// `save` returns `Ok` only once the record is durable (written, flushed,
/// atomically replacing the previous one, and its folder synced), because a
/// resumed run depends on finding the record saved before each effect.
/// `load` returns the last record saved, and `clear` removes it.
///
/// An error from `save` does not say that the previous record remains: a
/// save can fail after the new record replaced it (for example when the
/// folder sync fails), so a later `load` may return either record, and after
/// a crash either may be the one found. The coordinator therefore only acts
/// on a failed save in ways that are safe with either record.
pub trait Journal {
    fn load(&self) -> Result<Option<Record>, PortError>;
    fn save(&self, record: &Record) -> Result<(), PortError>;
    fn clear(&self) -> Result<(), PortError>;
}

/// Durable progress record for an in-flight host update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub source: SourceRequirements,
    /// Lowercase hex SHA-256 digest matching [`Verified::digest_hex`].
    pub digest: String,
    /// Every unit the update will stop and restart, in order.
    pub units: Vec<String>,
    /// Units that may be stopped, in order. A run saves a unit here before it
    /// stops it, so the update never leaves a unit stopped that this list
    /// omits, while a listed unit may still run (its stop failed or was
    /// interrupted).
    pub stopped: Vec<String>,
    /// Whether the installer may have run for these checked bytes. A run
    /// sets it, and saves the record, before it calls the installer. With
    /// `installed` still false, `true` means the install is unconfirmed:
    /// the process died, the installer returned an error, or the save
    /// recording success failed after the installer may have replaced the
    /// binary.
    ///
    /// It is not serialized, so a saved record is byte for byte what a
    /// record without it was: a journal reads it back as
    /// [`Record::may_have_reached_installer`] says. That holds for every
    /// record a run saves with `true`, and keeps holding while a refused
    /// resume restores service (see `restore_after_refusal`), so the mark
    /// survives a save and a load without any byte of its own.
    #[serde(skip)]
    pub installing: bool,
    /// Whether the checked bytes were installed.
    pub installed: bool,
}

impl Record {
    /// Whether the checked bytes may be on the host although no durable
    /// record says they are.
    fn install_unconfirmed(&self) -> bool {
        self.installing && !self.installed
    }

    /// What a journal that does not store [`Record::installing`] reads it
    /// back as: whether a run may have called the installer for this
    /// record. A run calls it only once every unit of the update is listed
    /// as stopped, and sets `installed` only after it returns, so a record
    /// that lists every unit as stopped and is not installed may stand for
    /// a binary already replaced, and one that leaves a unit off the list
    /// cannot. This also covers a run that died after its last stop and
    /// before the installer: such a record is held as unconfirmed too, the
    /// safe side, as nothing on disk tells the two apart.
    pub(crate) fn may_have_reached_installer(&self) -> bool {
        !self.installed
            && self
                .units
                .iter()
                .all(|unit| self.stopped.iter().any(|stopped| stopped == unit))
    }
}

/// Reasons the coordinator refuses an update before mutating the host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("host update is not supported on {os}")]
    UnsupportedPlatform { os: &'static str },
    #[error("candidate archive bytes do not match provenance (expected {expected}, got {actual})")]
    AlteredBytes { expected: String, actual: String },
    #[error("candidate {field} mismatch (expected {expected}, found {found})")]
    WrongSource {
        field: &'static str,
        expected: String,
        found: String,
    },
    #[error("candidate provenance is missing")]
    ProvenanceMissing,
    #[error("candidate provenance is malformed: {reason}")]
    ProvenanceMalformed { reason: String },
    #[error("update journal digest mismatch (expected {expected}, found {found})")]
    JournalMismatch { expected: String, found: String },
    #[error("update journal is for source {expected:?}, but this run was asked for {found:?}")]
    JournalSource {
        expected: Box<SourceRequirements>,
        found: Box<SourceRequirements>,
    },
    #[error("update journal is for units {expected:?}, but this run was asked for {found:?}")]
    JournalUnits {
        expected: Vec<String>,
        found: Vec<String>,
    },
    #[error("update journal could not be read: {reason}")]
    JournalUnreadable { reason: String },
    #[error("update journal could not be written: {reason}")]
    JournalUnwritable { reason: String },
    #[error("the installed build has no workflow mark, so it is offered no update")]
    Unmarked,
    #[error("the selected update track is {selected:?}, and the update is on the {offer:?} track")]
    SelectionMismatch {
        selected: SelectedTrack,
        offer: Track,
    },
    #[error("unsupported update track, tag or platform")]
    UnsupportedArchive,
    #[error("the archive's GitHub build provenance was rejected")]
    ProvenanceRejected,
    #[error("invalid update archive or build mark")]
    MalformedArchive,
    #[error("the update must be newer than the installed build")]
    NotNewer,
}

/// Result of a host-update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The host runs the checked candidate of this run, or — when a run found
    /// the install of this exact request already recorded — the candidate
    /// that earlier run installed, with every unit restarted.
    Updated,
    /// This run installed nothing. A record of an earlier attempt, if any,
    /// said its install either never started or completed; its units were
    /// restarted and it was cleared.
    Refused(Refusal),
    /// A resume was refused while its record says an earlier run's install
    /// is unconfirmed ([`Record::installing`] without [`Record::installed`]):
    /// the checked bytes that run verified may be installed, or not. Every
    /// unit the record listed as stopped was restarted, and the record is
    /// kept unchanged (still listing those units) as the only evidence of
    /// that install: it is neither `Refused`, which says nothing was
    /// installed, nor `Updated`.
    InstallUnconfirmed(Refusal),
    Interrupted {
        step: Step,
        error: String,
    },
}

/// Mutating step at which a run was interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Stop,
    Install,
    /// The installer returned success, and the save recording the install
    /// failed: the checked bytes are installed. The journal holds the
    /// record saying the install is unconfirmed, or, when the save failed
    /// after replacing it (a failed folder sync), the one saying it is
    /// installed; a resumed run goes on from whichever it loads.
    RecordInstall,
    Restart,
    Clear,
}

/// External capabilities injected into [`run_on`].
pub struct Ports<'a> {
    pub verifier: &'a dyn Verifier,
    pub services: &'a dyn Services,
    pub installer: &'a dyn Installer,
    pub journal: &'a dyn Journal,
}

/// The production ports for [`run`]. There is no verifier to supply: [`run`]
/// always builds [`ProductionVerifier`] from the request's offer and the
/// selected track, so a production caller cannot substitute a weaker check.
pub struct ProductionPorts<'a> {
    pub services: &'a dyn Services,
    pub installer: &'a dyn Installer,
    pub journal: &'a dyn Journal,
}

/// The single host-update entry point. Linux only. Its only production
/// caller is [`inert::check`], with inert ports: no caller passes live
/// ones yet.
///
/// `selected` is the host's current update track, supplied apart from
/// `request.offer`. An offer on another track is refused before the
/// preflight: a fresh run then writes, stops and installs nothing, and a
/// resume restores service as any refused resume does
/// (`restore_after_refusal`). The caller must read it from the
/// host-owned selection and keep it fenced for the run (see
/// [`SelectedTrack`]); nothing here checks where it came from.
pub fn run(
    request: &UpdateRequest,
    selected: SelectedTrack,
    ports: ProductionPorts<'_>,
) -> Outcome {
    let verifier = ProductionVerifier::new(request.offer.clone(), selected);
    run_on(
        Os::current(),
        request,
        Ports {
            verifier: &verifier,
            services: ports.services,
            installer: ports.installer,
            journal: ports.journal,
        },
    )
}

/// Test-only (`test-simulated-host` feature, never in a standard build):
/// [`run`] for a simulated Linux host whose build mark says `installed` and
/// whose platform target is `target`, so the real archive preflight and its
/// real signature check can run from an unmarked test executable. Its only
/// caller is [`inert::check_simulated_host`], with inert ports. It proves
/// nothing about a genuinely workflow-marked executable or the production
/// entry.
#[cfg(feature = "test-simulated-host")]
pub(crate) fn run_simulated_host(
    request: &UpdateRequest,
    selected: SelectedTrack,
    ports: ProductionPorts<'_>,
    installed: u32,
    target: &'static str,
) -> Outcome {
    let verifier =
        ProductionVerifier::simulated_host(selected, request.offer.clone(), installed, target);
    run_on(
        Os::Linux,
        request,
        Ports {
            verifier: &verifier,
            services: ports.services,
            installer: ports.installer,
            journal: ports.journal,
        },
    )
}

/// The end of a run that refuses after it read the journal.
///
/// A refused or impossible resume must not leave the host worse off than it
/// was before the update started, and must not need the candidate bytes to
/// get there: every unit the journal lists as stopped is restarted in
/// recorded order, and the record is then cleared, unless its install is
/// unconfirmed ([`Record::install_unconfirmed`]): that record is kept
/// unchanged, still listing its units as stopped although they run again,
/// and the run is [`Outcome::InstallUnconfirmed`], whatever the refusal.
/// The host ends at an end
/// state — services running on the binary that is installed (the old one
/// unless the record says the checked bytes were installed) — so a candidate
/// deleted meanwhile neither leaves services stopped nor blocks the next
/// attempt.
///
/// When the recorded install is complete and the record is proven to be for
/// this request — its source is the one the request's offer names (and the
/// candidate's requirements), its units are the request's units, the
/// request carries candidate bytes whose SHA-256 is the recorded digest, and
/// the refusal does not disown the record ([`refusal_disowns_record`]) — the
/// restart is all that was left, so the run is `Updated`. Otherwise the
/// refusal is returned. The digest is what binds the record to this
/// candidate: a Dev offer names the same source for every Dev build, so
/// without candidate bytes nothing proves which build the record installed.
///
/// Otherwise, each restarted unit is removed from the record's `stopped`
/// list and the record is saved before the next restart, so an interruption leaves a
/// record that lists exactly the units still stopped. A failed restart is an
/// interruption at that step. When that save fails, the run is an
/// interruption at that step and the unit just restarted is left running:
/// the save may have failed before or after the new record replaced the
/// previous one (see [`Journal::save`]), so the journal may hold either, and
/// a running unit is safe with both. It is never stopped again, which could
/// leave it stopped under a record that omits it. Nothing is installed on
/// these paths.
///
/// After such a failed save, or when the process dies between a restart and
/// its save, a unit may run that the journal lists as stopped. That is safe
/// only because a refused resume restarts it again ([`Services::restart`]
/// allows a running unit) and [`run_on`] stops every unit again before it
/// installs.
fn restore_after_refusal(
    existing: Option<&Record>,
    request: &UpdateRequest,
    refusal: Refusal,
    ports: &Ports<'_>,
) -> Outcome {
    let Some(record) = existing else {
        return Outcome::Refused(refusal);
    };
    let mut record = record.clone();
    // The checked bytes an earlier run verified may be installed, and this
    // record is the only durable trace of that. Nothing in this run can tell
    // whether they are: the candidate was refused, so it cannot be installed
    // again to settle it. Restart every listed unit, and keep the record as
    // it is, rather than drop it under a `Refused` that says nothing was
    // installed. Its stopped list is not shortened: the journal stores the
    // install mark only as "every unit listed as stopped, not installed"
    // (see `Record::installing`), so a shorter list would lose it at the
    // next load. A listed unit that runs is allowed (see `Record::stopped`):
    // a later resume restarts it again, or stops it before it installs.
    if record.install_unconfirmed() {
        for label in &record.stopped {
            let Some(unit) = ServiceLabel::parse(label) else {
                return Outcome::Interrupted {
                    step: Step::Restart,
                    error: format!("the update journal lists an invalid stopped unit {label:?}"),
                };
            };
            if let Err(err) = ports.services.restart(&unit) {
                return Outcome::Interrupted {
                    step: Step::Restart,
                    error: err.what,
                };
            }
        }
        return Outcome::InstallUnconfirmed(refusal);
    }
    while let Some(label) = record.stopped.first().cloned() {
        let Some(unit) = ServiceLabel::parse(&label) else {
            return Outcome::Interrupted {
                step: Step::Restart,
                error: format!("the update journal lists an invalid stopped unit {label:?}"),
            };
        };
        if let Err(err) = ports.services.restart(&unit) {
            return Outcome::Interrupted {
                step: Step::Restart,
                error: err.what,
            };
        }
        // Keep the journal's stopped list accurate for another refused
        // resume. A valid run that still needs to install stops every unit,
        // even one the journal already lists as stopped.
        record.stopped.remove(0);
        if let Err(err) = ports.journal.save(&record) {
            // A failed save does not say which record the journal now holds:
            // it may have failed before replacing the previous record (which
            // lists this unit) or after (a failed folder sync, and the new
            // record omits it). The unit is left running, which is safe with
            // either: a listed unit may run (see `Record::stopped`), and a
            // record that omits a running unit is accurate. Stopping it again
            // would leave a unit stopped that the visible record may omit, so
            // a later refused resume would drop that record and never restart
            // it. The units after this one are still listed in both records.
            return Outcome::Interrupted {
                step: Step::Restart,
                error: format!("{}; {label} was restarted and is left running", err.what),
            };
        }
    }
    if let Err(err) = ports.journal.clear() {
        return Outcome::Interrupted {
            step: Step::Clear,
            error: err.what,
        };
    }
    // A record whose source is not the offer's was made for another request,
    // and only the candidate's own bytes prove it is the build the record
    // installed.
    let candidate_is_recorded = !request.candidate.archive.is_empty()
        && hex(&Sha256::digest(&request.candidate.archive).into()) == record.digest;
    let installed_for_this_request = record.installed
        && !refusal_disowns_record(&refusal)
        && candidate_is_recorded
        && record.source == request.offer.source()
        && record.source == request.candidate.requirements
        && record.units == unit_labels(&request.units);
    if installed_for_this_request {
        Outcome::Updated
    } else {
        Outcome::Refused(refusal)
    }
}

/// Whether `refusal` says the request is not the one a recorded install was
/// made for, or that this host does not take the offer at all, so a refused
/// resume must not report `Updated` for it. The match is exhaustive so that a
/// new refusal needs a decision here.
///
/// The others refuse the candidate's provenance or archive, which can no
/// longer be checked when the run that recorded the install already checked
/// these exact bytes (the digest comparison in [`restore_after_refusal`]
/// proves they are the same).
fn refusal_disowns_record(refusal: &Refusal) -> bool {
    match refusal {
        // Another candidate, source or set of units than the record's.
        Refusal::JournalMismatch { .. }
        | Refusal::JournalSource { .. }
        | Refusal::JournalUnits { .. }
        | Refusal::WrongSource { .. }
        // This host takes no update from this offer.
        | Refusal::SelectionMismatch { .. }
        | Refusal::Unmarked
        | Refusal::UnsupportedPlatform { .. }
        | Refusal::UnsupportedArchive
        | Refusal::JournalUnreadable { .. }
        | Refusal::JournalUnwritable { .. } => true,
        Refusal::AlteredBytes { .. }
        | Refusal::ProvenanceMissing
        | Refusal::ProvenanceMalformed { .. }
        | Refusal::ProvenanceRejected
        | Refusal::MalformedArchive
        | Refusal::NotNewer => false,
    }
}

fn unit_labels(units: &[ServiceLabel]) -> Vec<String> {
    units.iter().map(|unit| unit.as_str().to_owned()).collect()
}

fn run_on(os: Os, request: &UpdateRequest, ports: Ports<'_>) -> Outcome {
    if os != Os::Linux {
        return Outcome::Refused(Refusal::UnsupportedPlatform { os: "macOS" });
    }

    // An unreadable journal cannot say what was stopped, so this refusal
    // restarts nothing.
    let existing = match ports.journal.load() {
        Ok(record) => record,
        Err(err) => {
            return Outcome::Refused(Refusal::JournalUnreadable { reason: err.what });
        }
    };

    // Every refusal from here on goes through `restore_after_refusal`.
    let verified = match ports.verifier.verify(&request.candidate) {
        Ok(verified) => verified,
        Err(refusal) => {
            return restore_after_refusal(existing.as_ref(), request, refusal, &ports);
        }
    };

    if verified.source() != &request.candidate.requirements {
        let refusal = Refusal::WrongSource {
            field: "verified source",
            expected: format!("{:?}", request.candidate.requirements),
            found: format!("{:?}", verified.source()),
        };
        return restore_after_refusal(existing.as_ref(), request, refusal, &ports);
    }

    let digest_hex = verified.digest_hex();
    let units = unit_labels(&request.units);
    let mut record = match existing {
        Some(record) => {
            let mismatch = if record.source != request.candidate.requirements {
                Some(Refusal::JournalSource {
                    expected: Box::new(record.source.clone()),
                    found: Box::new(request.candidate.requirements.clone()),
                })
            } else if record.units != units {
                Some(Refusal::JournalUnits {
                    expected: record.units.clone(),
                    found: units,
                })
            } else if record.digest != digest_hex {
                Some(Refusal::JournalMismatch {
                    expected: record.digest.clone(),
                    found: digest_hex,
                })
            } else {
                None
            };
            if let Some(refusal) = mismatch {
                return restore_after_refusal(Some(&record), request, refusal, &ports);
            }
            record
        }
        None => {
            let record = Record {
                source: verified.source().clone(),
                digest: digest_hex,
                units,
                stopped: Vec::new(),
                installing: false,
                installed: false,
            };
            if let Err(err) = ports.journal.save(&record) {
                return Outcome::Refused(Refusal::JournalUnwritable { reason: err.what });
            }
            record
        }
    };

    // Before an install, every unit is stopped, including the ones the record
    // lists as stopped: an interrupted restore can leave such a unit running
    // (see `restore_after_refusal`), and nothing may be installed under a
    // running unit. Once the install is recorded, no install is left, so a
    // resume only needs to finish restarting and clearing the record.
    //
    // Each stop is recorded durably before it runs, so no unit is ever
    // stopped without the record listing it: a refused resume restarts every
    // listed unit before it drops the record. When that save fails, the unit
    // is not stopped. When the stop fails, or the process dies, after the
    // save, the record lists a unit that may still run; a refused resume
    // restarts it, which `Services::restart` allows on a running unit.
    if !record.installed {
        for unit in &request.units {
            let label = unit.as_str();
            if !record.stopped.iter().any(|stopped| stopped == label) {
                record.stopped.push(label.to_owned());
                if let Err(err) = ports.journal.save(&record) {
                    return Outcome::Interrupted {
                        step: Step::Stop,
                        error: err.what,
                    };
                }
            }
            if let Err(err) = ports.services.stop(unit) {
                return Outcome::Interrupted {
                    step: Step::Stop,
                    error: err.what,
                };
            }
        }
    }

    if !record.installed {
        // The install is recorded as started before the installer runs, so
        // whatever happens after it (a crash, or a failed save of the
        // install) leaves a record saying the checked bytes may be on the
        // host, which a refused resume keeps (see `restore_after_refusal`).
        // A journal that stores the mark only through the full stopped list
        // (`Record::installing`) writes the same bytes again here; the save
        // is kept so the port sees the mark whatever it stores.
        let earlier_install_unconfirmed = record.installing;
        if !earlier_install_unconfirmed {
            record.installing = true;
            if let Err(err) = ports.journal.save(&record) {
                return Outcome::Interrupted {
                    step: Step::Install,
                    error: err.what,
                };
            }
        }
        if let Err(err) = ports.installer.install(&verified) {
            // An installer error may arrive after replacement (for example,
            // when syncing the containing folder fails). Keep the durable
            // install intent in either case: a refusal must not claim that
            // nothing was installed or erase the only recovery evidence.
            // A later matching, verified resume safely repeats these exact
            // bytes; a different or refused candidate leaves the record held.
            return Outcome::Interrupted {
                step: Step::Install,
                error: err.what,
            };
        }
        record.installing = false;
        record.installed = true;
        if let Err(err) = ports.journal.save(&record) {
            return Outcome::Interrupted {
                step: Step::RecordInstall,
                error: err.what,
            };
        }
    }

    for unit in &request.units {
        if let Err(err) = ports.services.restart(unit) {
            return Outcome::Interrupted {
                step: Step::Restart,
                error: err.what,
            };
        }
    }

    if let Err(err) = ports.journal.clear() {
        return Outcome::Interrupted {
            step: Step::Clear,
            error: err.what,
        };
    }

    Outcome::Updated
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;

    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    use super::*;

    #[derive(Debug, Default)]
    struct World {
        calls: Vec<String>,
        journal: Option<Record>,
        /// The digest of every record the journal saved, in order.
        saved_digests: Vec<String>,
        /// Every install attempt, including one a test aborts.
        install_attempts: usize,
        installed_digest: Option<String>,
        installed_bytes: Option<Vec<u8>>,
        abort: Option<&'static str>,
        fail_journal_load: bool,
        fail_journal_save: bool,
        /// Fails only a save whose record lists this unit as stopped.
        fail_save_listing_stopped: Option<&'static str>,
        /// Fails every save once the installer has been called.
        fail_save_after_install_attempt: bool,
        /// What the fake verifier reports as the verified source, when a test
        /// needs a verifier that disagrees with the request.
        verified_source: Option<SourceRequirements>,
        running: BTreeSet<String>,
        /// The units running at each install attempt, in order.
        running_at_install: Vec<BTreeSet<String>>,
    }

    impl World {
        fn with_running(units: &[ServiceLabel]) -> Rc<RefCell<Self>> {
            let running = units.iter().map(|u| u.as_str().to_owned()).collect();
            Rc::new(RefCell::new(Self {
                running,
                ..Self::default()
            }))
        }
    }

    /// Test-only verifier double that hashes the candidate archive bytes and
    /// checks the test provenance JSON structure and source fields.
    ///
    /// A test double cannot check a real cryptographic signature; it only
    /// verifies that the `signature` field is non-empty. Do not treat this
    /// double as evidence of real signature verification.
    struct FakeVerifier {
        world: Rc<RefCell<World>>,
    }

    #[derive(Deserialize)]
    struct TestProvenance {
        repository: String,
        workflow: String,
        reference: String,
        sha256: String,
        signature: String,
        #[allow(dead_code)]
        build: u64,
    }

    impl Verifier for FakeVerifier {
        fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
            self.world.borrow_mut().calls.push("verify".to_owned());

            if candidate.provenance.is_empty() {
                return Err(Refusal::ProvenanceMissing);
            }

            let text = std::str::from_utf8(&candidate.provenance).map_err(|err| {
                Refusal::ProvenanceMalformed {
                    reason: format!("provenance is not valid UTF-8: {err}"),
                }
            })?;

            let prov: TestProvenance =
                serde_json::from_str(text).map_err(|err| Refusal::ProvenanceMalformed {
                    reason: format!("provenance JSON is invalid: {err}"),
                })?;

            if prov.sha256.len() != 64
                || !prov
                    .sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Refusal::ProvenanceMalformed {
                    reason: "sha256 must be 64 lowercase hex characters".to_owned(),
                });
            }

            if prov.signature.is_empty() {
                return Err(Refusal::ProvenanceMalformed {
                    reason: "signature must not be empty".to_owned(),
                });
            }

            let digest: [u8; 32] = Sha256::digest(&candidate.archive).into();
            let mut actual_hex = String::with_capacity(64);
            for byte in digest {
                let _ = write!(&mut actual_hex, "{byte:02x}");
            }

            if actual_hex != prov.sha256 {
                return Err(Refusal::AlteredBytes {
                    expected: prov.sha256,
                    actual: actual_hex,
                });
            }

            if prov.repository != candidate.requirements.repository {
                return Err(Refusal::WrongSource {
                    field: "repository",
                    expected: candidate.requirements.repository.clone(),
                    found: prov.repository,
                });
            }
            if prov.workflow != candidate.requirements.workflow {
                return Err(Refusal::WrongSource {
                    field: "workflow",
                    expected: candidate.requirements.workflow.clone(),
                    found: prov.workflow,
                });
            }
            if prov.reference != candidate.requirements.reference {
                return Err(Refusal::WrongSource {
                    field: "reference",
                    expected: candidate.requirements.reference.clone(),
                    found: prov.reference,
                });
            }

            let source = self
                .world
                .borrow()
                .verified_source
                .clone()
                .unwrap_or_else(|| candidate.requirements.clone());
            Ok(Verified {
                source,
                digest,
                executable: candidate.archive.clone(),
                builds: NEWER,
            })
        }
    }

    struct FakeServices {
        world: Rc<RefCell<World>>,
    }

    impl Services for FakeServices {
        fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            let key = format!("stop:{}", unit.service());
            if w.abort == Some(key.as_str()) {
                return Err(PortError {
                    what: format!("aborted at {key}"),
                });
            }
            w.calls.push(format!("stop:{}", unit.as_str()));
            w.running.remove(unit.as_str());
            Ok(())
        }

        fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            let key = format!("restart:{}", unit.service());
            if w.abort == Some(key.as_str()) {
                return Err(PortError {
                    what: format!("aborted at {key}"),
                });
            }
            w.calls.push(format!("restart:{}", unit.as_str()));
            w.running.insert(unit.as_str().to_owned());
            Ok(())
        }
    }

    struct FakeInstaller {
        world: Rc<RefCell<World>>,
    }

    impl Installer for FakeInstaller {
        fn install(&self, verified: &Verified) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            w.install_attempts += 1;
            let running = w.running.clone();
            w.running_at_install.push(running);
            if w.abort == Some("install") {
                return Err(PortError {
                    what: "aborted at install".to_owned(),
                });
            }
            w.calls.push("install".to_owned());
            w.installed_digest = Some(verified.digest_hex());
            w.installed_bytes = Some(verified.executable().to_vec());
            Ok(())
        }
    }

    struct FakeJournal {
        world: Rc<RefCell<World>>,
    }

    impl Journal for FakeJournal {
        fn load(&self) -> Result<Option<Record>, PortError> {
            let mut w = self.world.borrow_mut();
            w.calls.push("journal:load".to_owned());
            if w.fail_journal_load {
                return Err(PortError {
                    what: "simulated journal read failure".to_owned(),
                });
            }
            // As the real journal does, which stores no `installing`.
            Ok(w.journal.clone().map(|mut record| {
                record.installing = record.may_have_reached_installer();
                record
            }))
        }

        fn save(&self, record: &Record) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            w.calls.push("journal:save".to_owned());
            let listed = w
                .fail_save_listing_stopped
                .is_some_and(|unit| record.stopped.iter().any(|stopped| stopped == unit));
            let after_install = w.fail_save_after_install_attempt && w.install_attempts > 0;
            if w.fail_journal_save || listed || after_install {
                return Err(PortError {
                    what: "simulated journal write failure".to_owned(),
                });
            }
            w.saved_digests.push(record.digest.clone());
            w.journal = Some(record.clone());
            Ok(())
        }

        fn clear(&self) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            if w.abort == Some("journal:clear") {
                return Err(PortError {
                    what: "aborted at journal:clear".to_owned(),
                });
            }
            w.calls.push("journal:clear".to_owned());
            w.journal = None;
            Ok(())
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn default_requirements() -> SourceRequirements {
        SourceRequirements {
            repository: "victorbonnet/enclos".to_owned(),
            workflow: "release.yml".to_owned(),
            reference: "refs/tags/v0.7.0".to_owned(),
        }
    }

    fn provenance_json(req: &SourceRequirements, archive: &[u8]) -> Box<[u8]> {
        let digest = sha256_hex(archive);
        serde_json::json!({
            "repository": req.repository,
            "workflow": req.workflow,
            "reference": req.reference,
            "sha256": digest,
            "signature": "test-only",
            "build": 123
        })
        .to_string()
        .into_bytes()
        .into_boxed_slice()
    }

    fn two_units() -> Vec<ServiceLabel> {
        vec![
            ServiceLabel::parse("enclos.test.sb.first").expect("valid label"),
            ServiceLabel::parse("enclos.test.sb.second").expect("valid label"),
        ]
    }

    fn valid_request(archive: &[u8]) -> UpdateRequest {
        let requirements = default_requirements();
        let provenance = provenance_json(&requirements, archive);
        UpdateRequest {
            candidate: Candidate {
                archive: archive.to_vec().into_boxed_slice(),
                provenance,
                requirements,
            },
            units: two_units(),
            offer: Offered::Release("v0.7.0".to_owned()),
        }
    }

    fn run_in_world(os: Os, request: &UpdateRequest, world: &Rc<RefCell<World>>) -> Outcome {
        let verifier = FakeVerifier {
            world: Rc::clone(world),
        };
        run_with(os, request, world, &verifier)
    }

    /// Records a `verify` call in the world, then delegates to a real
    /// verifier such as [`ProductionVerifier`].
    struct Recording<'a> {
        world: Rc<RefCell<World>>,
        inner: &'a dyn Verifier,
    }

    impl Verifier for Recording<'_> {
        fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
            self.world.borrow_mut().calls.push("verify".to_owned());
            self.inner.verify(candidate)
        }
    }

    fn run_production(
        request: &UpdateRequest,
        world: &Rc<RefCell<World>>,
        verifier: &ProductionVerifier,
    ) -> Outcome {
        let recording = Recording {
            world: Rc::clone(world),
            inner: verifier,
        };
        run_with(Os::Linux, request, world, &recording)
    }

    /// Runs the production entry point: `run` builds its own
    /// [`ProductionVerifier`], so no verifier is injected. `run` refuses
    /// macOS before any port, so only the supported platform uses this.
    #[cfg(not(target_os = "macos"))]
    fn run_entry(
        request: &UpdateRequest,
        selected: SelectedTrack,
        world: &Rc<RefCell<World>>,
    ) -> Outcome {
        let services = FakeServices {
            world: Rc::clone(world),
        };
        let installer = FakeInstaller {
            world: Rc::clone(world),
        };
        let journal = FakeJournal {
            world: Rc::clone(world),
        };
        run(
            request,
            selected,
            ProductionPorts {
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        )
    }

    fn run_with(
        os: Os,
        request: &UpdateRequest,
        world: &Rc<RefCell<World>>,
        verifier: &dyn Verifier,
    ) -> Outcome {
        let services = FakeServices {
            world: Rc::clone(world),
        };
        let installer = FakeInstaller {
            world: Rc::clone(world),
        };
        let journal = FakeJournal {
            world: Rc::clone(world),
        };
        run_on(
            os,
            request,
            Ports {
                verifier,
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        )
    }

    fn has_any_mutation(calls: &[String]) -> bool {
        calls.iter().any(|c| {
            c.starts_with("stop:")
                || c == "install"
                || c.starts_with("restart:")
                || c == "journal:save"
                || c == "journal:clear"
        })
    }

    /// The calls of a resume refused after reading a journal that lists
    /// every unit of `units` as stopped: read, verify, each restart that puts
    /// a service back up followed by the record saved without that stop,
    /// then the record dropped — and nothing else.
    fn refused_resume_calls(units: &[ServiceLabel]) -> Vec<String> {
        let mut calls = vec!["journal:load".to_owned(), "verify".to_owned()];
        for unit in units {
            calls.push(format!("restart:{}", unit.as_str()));
            calls.push("journal:save".to_owned());
        }
        calls.push("journal:clear".to_owned());
        calls
    }

    #[test]
    fn verification_runs_before_any_stop_or_install() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        assert!(w.journal.is_none(), "journal must be cleared after update");
        for unit in &request.units {
            assert!(
                w.running.contains(unit.as_str()),
                "unit {unit} should be running after update"
            );
        }

        assert_eq!(
            w.installed_digest.as_deref(),
            Some(sha256_hex(archive).as_str())
        );
        assert_eq!(w.installed_bytes.as_deref(), Some(archive.as_slice()));

        let pos = |needle: &str| {
            w.calls
                .iter()
                .position(|c| c == needle)
                .unwrap_or_else(|| panic!("missing call {needle} in {:?}", w.calls))
        };

        let verify_idx = pos("verify");
        let first_save_idx = pos("journal:save");
        let stop_first_idx = pos("stop:enclos.test.sb.first");
        let stop_second_idx = pos("stop:enclos.test.sb.second");
        let install_idx = pos("install");
        let restart_first_idx = pos("restart:enclos.test.sb.first");
        let restart_second_idx = pos("restart:enclos.test.sb.second");
        let clear_idx = pos("journal:clear");

        assert_eq!(verify_idx, 1, "journal load is the only call before verify");
        assert_eq!(w.calls[0], "journal:load");
        assert!(verify_idx < first_save_idx);
        assert!(first_save_idx < stop_first_idx);
        assert!(stop_first_idx < stop_second_idx);
        assert!(stop_second_idx < install_idx);
        assert!(install_idx < restart_first_idx);
        assert!(restart_first_idx < restart_second_idx);
        assert_eq!(clear_idx, w.calls.len() - 1);
    }

    #[test]
    fn altered_bytes_refuse_with_no_stop_or_install() {
        let mut request = valid_request(b"enclos-binary-v0.7.0");
        request.candidate.archive[0] ^= 0xff;
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::AlteredBytes { .. })
        ));

        let w = world.borrow();
        assert_eq!(
            w.calls,
            vec!["journal:load".to_owned(), "verify".to_owned()]
        );
        assert!(!has_any_mutation(&w.calls));
        assert!(w.journal.is_none());
        assert!(w.installed_digest.is_none());
    }

    #[test]
    fn wrong_repository_workflow_or_reference_refuses() {
        let archive = b"enclos-binary-v0.7.0";
        let cases = [
            (
                "repository",
                SourceRequirements {
                    repository: "evil/enclos".to_owned(),
                    ..default_requirements()
                },
            ),
            (
                "workflow",
                SourceRequirements {
                    workflow: "other.yml".to_owned(),
                    ..default_requirements()
                },
            ),
            (
                "reference",
                SourceRequirements {
                    reference: "refs/heads/main".to_owned(),
                    ..default_requirements()
                },
            ),
        ];

        for (expected_field, prov_req) in cases {
            let request = UpdateRequest {
                candidate: Candidate {
                    archive: archive.to_vec().into_boxed_slice(),
                    provenance: provenance_json(&prov_req, archive),
                    requirements: default_requirements(),
                },
                units: two_units(),
                offer: Offered::Release("v0.7.0".to_owned()),
            };
            let world = World::with_running(&request.units);

            let outcome = run_in_world(Os::Linux, &request, &world);
            assert!(
                matches!(
                    outcome,
                    Outcome::Refused(Refusal::WrongSource { field, .. }) if field == expected_field
                ),
                "expected WrongSource for {expected_field}, got {outcome:?}"
            );

            let w = world.borrow();
            assert!(!has_any_mutation(&w.calls));
            assert!(w.journal.is_none());
        }
    }

    #[test]
    fn missing_or_malformed_provenance_refuses() {
        let archive = b"enclos-binary-v0.7.0";
        let digest = sha256_hex(archive);

        // Missing provenance
        let mut request = valid_request(archive);
        request.candidate.provenance = Box::new([]);
        let world = World::with_running(&request.units);
        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Refused(Refusal::ProvenanceMissing));
        assert!(!has_any_mutation(&world.borrow().calls));

        // Malformed provenance cases
        let malformed_payloads: &[&[u8]] = &[
            b"not-json-at-all",
            // Missing `build` field
            br#"{"repository":"victorbonnet/enclos","workflow":"release.yml","reference":"refs/tags/v0.7.0","sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature":"test-only"}"#,
            // Non-64-hex sha256
            br#"{"repository":"victorbonnet/enclos","workflow":"release.yml","reference":"refs/tags/v0.7.0","sha256":"not-hex","signature":"test-only","build":1}"#,
        ];

        for payload in malformed_payloads {
            let mut req = valid_request(archive);
            req.candidate.provenance = payload.to_vec().into_boxed_slice();
            let world = World::with_running(&req.units);
            let outcome = run_in_world(Os::Linux, &req, &world);
            assert!(
                matches!(
                    outcome,
                    Outcome::Refused(Refusal::ProvenanceMalformed { .. })
                ),
                "expected ProvenanceMalformed, got {outcome:?}"
            );
            assert!(!has_any_mutation(&world.borrow().calls));
        }

        // Empty signature
        let empty_sig = serde_json::json!({
            "repository": "victorbonnet/enclos",
            "workflow": "release.yml",
            "reference": "refs/tags/v0.7.0",
            "sha256": digest,
            "signature": "",
            "build": 123
        })
        .to_string()
        .into_bytes()
        .into_boxed_slice();
        let mut req = valid_request(archive);
        req.candidate.provenance = empty_sig;
        let world = World::with_running(&req.units);
        let outcome = run_in_world(Os::Linux, &req, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::ProvenanceMalformed { .. })
        ));
        assert!(!has_any_mutation(&world.borrow().calls));
    }

    #[test]
    fn macos_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::MacOs, &request, &world);
        assert_eq!(
            outcome,
            Outcome::Refused(Refusal::UnsupportedPlatform { os: "macOS" })
        );

        let w = world.borrow();
        assert!(w.calls.is_empty(), "macOS must not invoke any port");
        assert!(w.journal.is_none());
    }

    #[test]
    fn an_interruption_at_each_boundary_resumes_to_a_running_host() {
        let boundaries = [
            ("stop:first", Step::Stop),
            ("stop:second", Step::Stop),
            ("install", Step::Install),
            ("restart:first", Step::Restart),
            ("restart:second", Step::Restart),
            ("journal:clear", Step::Clear),
        ];

        for (abort_key, expected_step) in boundaries {
            let request = valid_request(b"enclos-binary-v0.7.0");
            let world = World::with_running(&request.units);
            world.borrow_mut().abort = Some(abort_key);

            let first = run_in_world(Os::Linux, &request, &world);
            assert!(
                matches!(first, Outcome::Interrupted { step, .. } if step == expected_step),
                "abort {abort_key}: expected Interrupted({expected_step:?}), got {first:?}"
            );
            assert!(
                world.borrow().journal.is_some(),
                "abort {abort_key}: journal must remain after interruption"
            );

            // Second, fresh run with abort cleared.
            world.borrow_mut().abort = None;
            let second = run_in_world(Os::Linux, &request, &world);
            assert_eq!(
                second,
                Outcome::Updated,
                "abort {abort_key}: resumed run must succeed"
            );

            let w = world.borrow();
            assert!(
                w.journal.is_none(),
                "abort {abort_key}: journal must be cleared after resume"
            );
            for unit in &request.units {
                assert!(
                    w.running.contains(unit.as_str()),
                    "abort {abort_key}: unit {unit} must be running after resume"
                );
            }

            let install_positions: Vec<usize> = w
                .calls
                .iter()
                .enumerate()
                .filter_map(|(i, c)| (c == "install").then_some(i))
                .collect();
            assert_eq!(
                install_positions.len(),
                1,
                "abort {abort_key}: install must run exactly once across both runs: {:?}",
                w.calls
            );
            let install_idx = install_positions[0];
            // A resume that still has to install stops every unit again; once
            // the install is recorded, a recorded stop is not repeated.
            let install_pending_at_abort = matches!(abort_key, "stop:second" | "install");

            for unit in &request.units {
                let stop_entry = format!("stop:{}", unit.as_str());
                let stop_positions: Vec<usize> = w
                    .calls
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| (c == &stop_entry).then_some(i))
                    .collect();
                let recorded_before_abort = match abort_key {
                    "stop:second" => unit == &request.units[0],
                    "install" => true,
                    _ => false,
                };
                let expected_stops = if install_pending_at_abort && recorded_before_abort {
                    2
                } else {
                    1
                };
                assert_eq!(
                    stop_positions.len(),
                    expected_stops,
                    "abort {abort_key}: unit {unit} stops: {:?}",
                    w.calls
                );
                assert!(
                    stop_positions.iter().all(|&i| i < install_idx),
                    "abort {abort_key}: unit {unit} must be stopped before install"
                );
            }
            assert!(
                w.running_at_install
                    .iter()
                    .all(|running| request.units.iter().all(|u| !running.contains(u.as_str()))),
                "abort {abort_key}: no unit runs at any install attempt"
            );
        }
    }

    #[test]
    fn a_resumed_run_verifies_before_installing() {
        let mut request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().abort = Some("install");

        let first = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                ..
            }
        ));
        assert!(world.borrow().journal.is_some());
        let calls_after_first = world.borrow().calls.len();

        // Alter archive bytes before resuming.
        world.borrow_mut().abort = None;
        request.candidate.archive[0] ^= 0xff;

        let second = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            second,
            Outcome::InstallUnconfirmed(Refusal::AlteredBytes { .. })
        ));

        let w = world.borrow();
        assert!(!w.calls.iter().any(|c| c == "install"));
        assert!(
            all_running(&w, &request.units),
            "a refused resume puts the services back up"
        );
        assert!(
            w.journal.is_some(),
            "the uncertain install record remains for the changed candidate"
        );
        assert_eq!(
            &w.calls[calls_after_first..],
            unconfirmed_resume_calls(&request.units).as_slice(),
            "the resume restores service without discarding install evidence"
        );
    }

    #[test]
    fn a_resumed_run_refuses_when_the_bytes_are_not_the_journalled_candidate() {
        let request_a = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request_a.units);
        world.borrow_mut().abort = Some("install");

        let first = run_in_world(Os::Linux, &request_a, &world);
        assert!(matches!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                ..
            }
        ));
        let calls_after_first = world.borrow().calls.len();

        // Build a different, internally consistent candidate B.
        world.borrow_mut().abort = None;
        let request_b = valid_request(b"enclos-binary-v0.7.1");
        let second = run_in_world(Os::Linux, &request_b, &world);
        assert_eq!(
            second,
            Outcome::InstallUnconfirmed(Refusal::JournalMismatch {
                expected: sha256_hex(b"enclos-binary-v0.7.0"),
                found: sha256_hex(b"enclos-binary-v0.7.1"),
            })
        );

        let w = world.borrow();
        assert!(
            w.journal.is_some(),
            "the uncertain install record is retained for these different bytes"
        );
        assert!(all_running(&w, &request_a.units));
        assert_eq!(
            &w.calls[calls_after_first..],
            unconfirmed_resume_calls(&request_a.units).as_slice(),
        );
    }

    #[test]
    fn a_resumed_run_refuses_when_the_journal_is_for_another_request() {
        let request = valid_request(b"enclos-binary-v0.7.0");

        // A journal left by an interruption of the request above.
        let journal_after_interruption = || {
            let world = World::with_running(&request.units);
            world.borrow_mut().abort = Some("install");
            let first = run_in_world(Os::Linux, &request, &world);
            assert!(matches!(
                first,
                Outcome::Interrupted {
                    step: Step::Install,
                    ..
                }
            ));
            world.borrow_mut().abort = None;
            world
        };

        // Same archive and source, fewer units than the journal recorded.
        let world = journal_after_interruption();
        let mut fewer_units = request.clone();
        fewer_units.units.truncate(1);
        let calls_after_interruption = world.borrow().calls.len();
        let outcome = run_in_world(Os::Linux, &fewer_units, &world);
        assert!(matches!(
            outcome,
            Outcome::InstallUnconfirmed(Refusal::JournalUnits { .. })
        ));
        assert!(world.borrow().journal.is_some());
        assert!(all_running(&world.borrow(), &request.units));
        assert_eq!(
            &world.borrow().calls[calls_after_interruption..],
            unconfirmed_resume_calls(&request.units).as_slice(),
        );

        // Same archive, different confirmed source.
        let world = journal_after_interruption();
        let other_source = SourceRequirements {
            repository: "other/enclos".to_owned(),
            ..default_requirements()
        };
        let mut other_request = request.clone();
        other_request.candidate.provenance =
            provenance_json(&other_source, b"enclos-binary-v0.7.0");
        other_request.candidate.requirements = other_source;
        let calls_after_interruption = world.borrow().calls.len();
        let outcome = run_in_world(Os::Linux, &other_request, &world);
        assert!(matches!(
            outcome,
            Outcome::InstallUnconfirmed(Refusal::JournalSource { .. })
        ));
        assert!(world.borrow().journal.is_some());
        assert!(all_running(&world.borrow(), &request.units));
        assert_eq!(
            &world.borrow().calls[calls_after_interruption..],
            unconfirmed_resume_calls(&request.units).as_slice(),
        );
    }

    #[test]
    fn a_journal_that_cannot_be_read_refuses_without_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_journal_load = true;

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalUnreadable { .. })
        ));

        let w = world.borrow();
        assert_eq!(w.calls, vec!["journal:load".to_owned()]);
        assert!(!has_any_mutation(&w.calls));
    }

    #[test]
    fn a_journal_that_cannot_be_written_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_journal_save = true;

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalUnwritable { .. })
        ));

        let w = world.borrow();
        assert_eq!(
            w.calls,
            vec![
                "journal:load".to_owned(),
                "verify".to_owned(),
                "journal:save".to_owned()
            ]
        );
        assert!(w.journal.is_none());
        assert!(w.installed_digest.is_none());
    }

    #[test]
    fn a_verified_source_that_differs_from_the_request_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().verified_source = Some(SourceRequirements {
            workflow: "other.yml".to_owned(),
            ..default_requirements()
        });

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(
            matches!(
                outcome,
                Outcome::Refused(Refusal::WrongSource {
                    field: "verified source",
                    ..
                })
            ),
            "expected a verified-source refusal, got {outcome:?}"
        );

        let w = world.borrow();
        assert!(!has_any_mutation(&w.calls));
        assert!(w.journal.is_none());
    }

    #[test]
    fn a_resumed_run_repeats_a_stop_the_crash_did_not_record() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);

        // The first unit is stopped but the journal the fresh run reads says
        // nothing was stopped. A run records each stop before it, so this
        // run cannot leave that state; the resume must still cope with it.
        world.borrow_mut().journal = Some(Record {
            source: request.candidate.requirements.clone(),
            digest: sha256_hex(archive),
            units: request
                .units
                .iter()
                .map(|unit| unit.as_str().to_owned())
                .collect(),
            stopped: Vec::new(),
            installing: false,
            installed: false,
        });
        world.borrow_mut().running.remove(request.units[0].as_str());

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        assert!(w.journal.is_none());
        for unit in &request.units {
            assert!(
                w.running.contains(unit.as_str()),
                "unit {unit} must be running after resume"
            );
        }
        assert_eq!(
            w.calls.iter().filter(|call| *call == "install").count(),
            1,
            "install must run once: {:?}",
            w.calls
        );
        assert_eq!(
            w.calls
                .iter()
                .filter(|call| *call == "stop:enclos.test.sb.first")
                .count(),
            1,
            "the unrecorded stop is repeated once: {:?}",
            w.calls
        );
    }

    /// A valid record of `request` that lists no unit as stopped and no
    /// install: what a run leaves after its first save, before any stop.
    fn record_before_any_stop(request: &UpdateRequest) -> Record {
        Record {
            source: request.candidate.requirements.clone(),
            digest: sha256_hex(&request.candidate.archive),
            units: unit_labels(&request.units),
            stopped: Vec::new(),
            installing: false,
            installed: false,
        }
    }

    /// With a valid record on disk, the save that records the stop of the
    /// first unit fails, and the next invocation is refused by verification.
    /// No unit may be stopped without the durable record listing it, or the
    /// refusal would drop the record and leave that unit stopped.
    #[test]
    fn a_failed_save_for_a_stop_then_a_refused_resume_leaves_no_unit_stopped() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);
        let existing = record_before_any_stop(&request);
        world.borrow_mut().journal = Some(existing.clone());
        world.borrow_mut().fail_save_listing_stopped = Some("enclos.test.sb.first");

        let first = run_in_world(Os::Linux, &request, &world);
        assert_eq!(
            first,
            Outcome::Interrupted {
                step: Step::Stop,
                error: "simulated journal write failure".to_owned(),
            }
        );
        {
            let w = world.borrow();
            assert_eq!(
                w.journal.as_ref(),
                Some(&existing),
                "the durable record is kept"
            );
            let record = w.journal.as_ref().expect("the journal is kept");
            for unit in &request.units {
                let label = unit.as_str();
                assert!(
                    w.running.contains(label) || record.stopped.iter().any(|s| s == label),
                    "{label} is stopped but the durable record does not list it: \
                     running {:?}, record {record:?}, calls {:?}",
                    w.running,
                    w.calls
                );
            }
            assert_eq!(w.install_attempts, 0);
            assert_eq!(
                w.calls,
                [
                    "journal:load".to_owned(),
                    "verify".to_owned(),
                    "journal:save".to_owned(),
                ],
                "the failed write-ahead save must happen before any service stop"
            );
        }

        // The next invocation is refused by verification.
        world.borrow_mut().fail_save_listing_stopped = None;
        let mut refused = request.clone();
        refused.candidate.archive[0] ^= 0xff;
        let calls_before = world.borrow().calls.len();
        let second = run_in_world(Os::Linux, &refused, &world);
        assert_eq!(
            second,
            Outcome::Refused(Refusal::AlteredBytes {
                expected: sha256_hex(archive),
                actual: sha256_hex(&refused.candidate.archive),
            })
        );

        let w = world.borrow();
        assert!(
            all_running(&w, &request.units),
            "every unit that ran before the update runs again: {:?}",
            w.running
        );
        assert!(
            w.journal.is_none(),
            "the restore finished, so it is dropped"
        );
        assert_eq!(w.install_attempts, 0);
        assert_eq!(
            &w.calls[calls_before..],
            [
                "journal:load".to_owned(),
                "verify".to_owned(),
                "journal:clear".to_owned(),
            ]
        );
    }

    /// Each stop is recorded before it runs, so a stop that fails after its
    /// record was saved (as a process that dies right after that save) leaves
    /// a record listing a unit that may still run. A refused resume restarts
    /// it, which is harmless on a running unit, before it drops the record.
    #[test]
    fn a_stop_recorded_before_it_failed_is_restored_by_a_refused_resume() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);
        world.borrow_mut().journal = Some(record_before_any_stop(&request));
        world.borrow_mut().abort = Some("stop:first");
        let first_unit = request.units[0].as_str();

        let first = run_in_world(Os::Linux, &request, &world);
        assert_eq!(
            first,
            Outcome::Interrupted {
                step: Step::Stop,
                error: "aborted at stop:first".to_owned(),
            }
        );
        {
            let w = world.borrow();
            let record = w.journal.as_ref().expect("the journal is kept");
            assert_eq!(record.stopped, [first_unit], "the stop was recorded first");
            assert!(w.running.contains(first_unit));
        }

        world.borrow_mut().abort = None;
        let mut refused = request.clone();
        refused.candidate.archive[0] ^= 0xff;
        let calls_before = world.borrow().calls.len();
        let second = run_in_world(Os::Linux, &refused, &world);
        assert!(
            matches!(second, Outcome::Refused(Refusal::AlteredBytes { .. })),
            "got {second:?}"
        );

        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(w.install_attempts, 0);
        assert_eq!(
            &w.calls[calls_before..],
            refused_resume_calls(&request.units[..1]).as_slice()
        );
    }

    // ---- ProductionVerifier ----

    const FIXTURE_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const CHECKED_MEMBER: &[u8] = b"checked member";

    fn marked(track: Track) -> Option<Build> {
        Some(Build {
            track,
            number: 41,
            commit: FIXTURE_COMMIT,
        })
    }

    fn offered_request(offer: Offered, archive: &[u8]) -> UpdateRequest {
        UpdateRequest {
            candidate: Candidate {
                archive: archive.to_vec().into_boxed_slice(),
                provenance: b"{\"recorded\":\"bundle\"}".to_vec().into_boxed_slice(),
                requirements: offer.source(),
            },
            units: two_units(),
            offer,
        }
    }

    #[derive(Deserialize)]
    struct Fixture {
        archive: String,
        member: String,
        archive_sha256: String,
    }

    struct Recorded {
        archive: Vec<u8>,
        member: Vec<u8>,
        archive_sha256: String,
    }

    fn from_hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2), "odd hex length");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn recorded() -> Recorded {
        let fixture: Fixture =
            serde_json::from_str(include_str!("fixtures/checked-dev-archive.json"))
                .expect("fixture is valid JSON");
        Recorded {
            archive: from_hex(&fixture.archive),
            member: from_hex(&fixture.member),
            archive_sha256: fixture.archive_sha256,
        }
    }

    /// Replays the recorded accepted Dev preflight for exactly its archive.
    fn replay_recorded(
        archive: Box<[u8]>,
        _bundle: &[u8],
        offer: archive::Offer<'_>,
    ) -> Result<Checked, Refusal> {
        let recorded = recorded();
        assert!(
            matches!(offer, archive::Offer::Dev),
            "the recording is a Dev archive"
        );
        assert_eq!(
            &archive[..],
            recorded.archive.as_slice(),
            "the seam must receive the candidate's exact archive bytes"
        );
        Ok(Checked {
            provenance: archive::CheckedProvenance::fixture(Track::Dev),
            archive,
            executable: recorded.member.into_boxed_slice(),
            builds: NEWER,
        })
    }

    thread_local! {
        /// How many times an accepting preflight double ran on this thread.
        static PREFLIGHT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Calls of [`accept_release`] and [`accept_dev`] on this thread so far.
    fn preflight_calls() -> usize {
        PREFLIGHT_CALLS.with(std::cell::Cell::get)
    }

    /// Double for an accepting `archive::preflight` on the `v0.7.0` release
    /// offer: it checks nothing and counts its call.
    fn accept_release(
        archive: Box<[u8]>,
        _bundle: &[u8],
        offer: archive::Offer<'_>,
    ) -> Result<Checked, Refusal> {
        PREFLIGHT_CALLS.with(|calls| calls.set(calls.get() + 1));
        assert!(matches!(offer, archive::Offer::Release("v0.7.0")));
        Ok(Checked {
            provenance: archive::CheckedProvenance::fixture(Track::Release),
            archive,
            executable: CHECKED_MEMBER.into(),
            builds: NEWER,
        })
    }

    /// Double for an accepting `archive::preflight` on the Dev offer: it
    /// checks nothing and counts its call.
    fn accept_dev(
        archive: Box<[u8]>,
        _bundle: &[u8],
        offer: archive::Offer<'_>,
    ) -> Result<Checked, Refusal> {
        PREFLIGHT_CALLS.with(|calls| calls.set(calls.get() + 1));
        assert!(matches!(offer, archive::Offer::Dev));
        Ok(Checked {
            provenance: archive::CheckedProvenance::fixture(Track::Dev),
            archive,
            executable: CHECKED_MEMBER.into(),
            builds: NEWER,
        })
    }

    /// Proves the preflight never ran: reaching it fails the test.
    fn never_called(_: Box<[u8]>, _: &[u8], _: archive::Offer<'_>) -> Result<Checked, Refusal> {
        panic!("the preflight must not run")
    }

    // The real preflight's own tests (`build::archive::tests`) show which
    // inputs produce each refusal; these seams only stand in for its answer.
    fn refuse_provenance(
        _: Box<[u8]>,
        _: &[u8],
        _: archive::Offer<'_>,
    ) -> Result<Checked, Refusal> {
        Err(map_archive_refusal(archive::Refusal::Provenance))
    }

    fn refuse_archive(_: Box<[u8]>, _: &[u8], _: archive::Offer<'_>) -> Result<Checked, Refusal> {
        Err(map_archive_refusal(archive::Refusal::Archive))
    }

    fn refuse_not_newer(_: Box<[u8]>, _: &[u8], _: archive::Offer<'_>) -> Result<Checked, Refusal> {
        Err(map_archive_refusal(archive::Refusal::NotNewer))
    }

    fn all_running(world: &World, units: &[ServiceLabel]) -> bool {
        units
            .iter()
            .all(|unit| world.running.contains(unit.as_str()))
    }

    #[test]
    fn every_preflight_refusal_keeps_its_own_coordinator_refusal() {
        let mapped = [
            archive::Refusal::Unmarked,
            archive::Refusal::Unsupported,
            archive::Refusal::Provenance,
            archive::Refusal::Archive,
            archive::Refusal::NotNewer,
        ]
        .map(map_archive_refusal);
        assert_eq!(
            mapped,
            [
                Refusal::Unmarked,
                Refusal::UnsupportedArchive,
                Refusal::ProvenanceRejected,
                Refusal::MalformedArchive,
                Refusal::NotNewer,
            ]
        );
    }

    /// Linux only: on macOS `run` returns `UnsupportedPlatform` before any
    /// ports are called; `macos_refuses_before_any_mutation` covers that.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_unmarked_host_refuses_before_any_journal_mutation() {
        assert_eq!(
            Build::this(),
            None,
            "a cargo test binary carries no workflow mark"
        );
        // The direct call proves the preflight's unmarked refusal mapping.
        assert!(matches!(
            archive_preflight(
                b"any bytes".to_vec().into_boxed_slice(),
                b"{}",
                archive::Offer::Dev
            ),
            Err(Refusal::Unmarked)
        ));
        // `new` reads the same mark and installs the real preflight. A
        // selection, matching the offer or not, gives an unmarked build no
        // update.
        let request = offered_request(Offered::Dev, b"any bytes");
        for selected in [SelectedTrack::Dev, SelectedTrack::Release] {
            assert_eq!(
                ProductionVerifier::new(Offered::Dev, selected).verify(&request.candidate),
                Err(Refusal::Unmarked),
                "{selected:?} selected"
            );

            // The production entry point builds that verifier itself; this
            // path is refused by the host-mark check before the preflight is
            // called.
            let world = World::with_running(&request.units);
            let outcome = run_entry(&request, selected, &world);
            assert_eq!(
                outcome,
                Outcome::Refused(Refusal::Unmarked),
                "{selected:?} selected"
            );

            let w = world.borrow();
            assert_eq!(w.calls, ["journal:load"]);
            assert!(!has_any_mutation(&w.calls));
            assert!(w.journal.is_none());
            assert!(w.saved_digests.is_empty());
            assert_eq!(w.install_attempts, 0);
            assert!(all_running(&w, &request.units));
        }
    }

    /// The selected update track, not the build mark, names the track a
    /// verifier takes an offer on; the mark only has to exist.
    ///
    /// Doubles and limits: `accept_release` and `accept_dev` stand in for an
    /// accepting `archive::preflight` and count their calls
    /// ([`preflight_calls`]); `never_called` fails the test if reached. The
    /// real preflight, with its offer-derived source policy and its strict
    /// `number > installed` check, is not run here. Each selection is a
    /// fixture value handed to the verifier, not a host-owned persisted
    /// selection: none exists yet.
    #[test]
    fn the_selected_track_must_match_the_offer_whatever_the_build_mark() {
        let release = || Offered::Release("v0.7.0".to_owned());
        let mismatch = |selected, offer| Some(Refusal::SelectionMismatch { selected, offer });
        let cases: [(Track, SelectedTrack, Offered, Preflight, Option<Refusal>); 8] = [
            // Same mark, selection and offer.
            (
                Track::Release,
                SelectedTrack::Release,
                release(),
                accept_release,
                None,
            ),
            (
                Track::Dev,
                SelectedTrack::Dev,
                Offered::Dev,
                accept_dev,
                None,
            ),
            // Another mark: the selection and the offer agree, so the
            // preflight decides.
            (
                Track::Dev,
                SelectedTrack::Release,
                release(),
                accept_release,
                None,
            ),
            (
                Track::Release,
                SelectedTrack::Dev,
                Offered::Dev,
                accept_dev,
                None,
            ),
            // The selection and the offer disagree: refused before the
            // preflight, whatever the mark.
            (
                Track::Release,
                SelectedTrack::Release,
                Offered::Dev,
                never_called,
                mismatch(SelectedTrack::Release, Track::Dev),
            ),
            (
                Track::Dev,
                SelectedTrack::Release,
                Offered::Dev,
                never_called,
                mismatch(SelectedTrack::Release, Track::Dev),
            ),
            (
                Track::Dev,
                SelectedTrack::Dev,
                release(),
                never_called,
                mismatch(SelectedTrack::Dev, Track::Release),
            ),
            (
                Track::Release,
                SelectedTrack::Dev,
                release(),
                never_called,
                mismatch(SelectedTrack::Dev, Track::Release),
            ),
        ];

        let archive = b"candidate archive bytes";
        for (mark, selected, offer, preflight, expected) in cases {
            let case = format!("{mark:?} mark, {selected:?} selected, {offer:?}");
            let request = offered_request(offer.clone(), archive);
            let verifier =
                ProductionVerifier::with(marked(mark), selected, offer.clone(), preflight);
            let before = preflight_calls();
            let got = verifier.verify(&request.candidate);
            let reached = preflight_calls() - before;
            match (got, expected) {
                (Err(refusal), Some(expected)) => {
                    assert_eq!(refusal, expected, "{case}");
                    assert_eq!(reached, 0, "{case}: the preflight must not run");
                }
                (Ok(verified), None) => {
                    assert_eq!(reached, 1, "{case}: the accepting preflight ran once");
                    assert_eq!(verified.source(), &offer.source(), "{case}");
                    assert_eq!(verified.executable(), CHECKED_MEMBER, "{case}");
                    assert_eq!(verified.digest_hex(), sha256_hex(archive), "{case}");
                }
                (got, expected) => panic!("{case}: got {got:?}, expected {expected:?}"),
            }
        }
    }

    /// A fresh run whose selection disagrees with the offer, in either
    /// direction, stops nothing, saves nothing and installs nothing.
    #[test]
    fn a_selection_mismatch_refuses_before_any_journal_mutation() {
        let release = || Offered::Release("v0.7.0".to_owned());
        let cases = [
            (Track::Dev, SelectedTrack::Release, Offered::Dev),
            (Track::Release, SelectedTrack::Dev, release()),
        ];
        for (mark, selected, offer) in cases {
            let case = format!("{mark:?} mark, {selected:?} selected, {offer:?}");
            let request = offered_request(offer.clone(), b"candidate archive bytes");
            let verifier =
                ProductionVerifier::with(marked(mark), selected, offer.clone(), never_called);
            let world = World::with_running(&request.units);

            let outcome = run_production(&request, &world, &verifier);
            assert_eq!(
                outcome,
                Outcome::Refused(Refusal::SelectionMismatch {
                    selected,
                    offer: offer.track(),
                }),
                "{case}"
            );

            let w = world.borrow();
            assert_eq!(w.calls, ["journal:load", "verify"], "{case}");
            assert!(!has_any_mutation(&w.calls), "{case}");
            assert!(w.journal.is_none(), "{case}");
            assert!(w.saved_digests.is_empty(), "{case}");
            assert_eq!(w.install_attempts, 0, "{case}");
            assert!(all_running(&w, &request.units), "{case}");
        }
    }

    #[test]
    fn candidate_requirements_are_compared_never_used_as_policy() {
        let offer = Offered::Release("v0.7.0".to_owned());
        let mut request = offered_request(offer.clone(), b"candidate archive bytes");
        request.candidate.requirements.reference = "refs/tags/v9.9.9".to_owned();
        let verifier = ProductionVerifier::with(
            marked(Track::Release),
            SelectedTrack::Release,
            offer,
            never_called,
        );
        assert!(matches!(
            verifier.verify(&request.candidate),
            Err(Refusal::WrongSource {
                field: "requirements",
                ..
            })
        ));
    }

    #[test]
    fn a_refused_archive_stops_before_any_journal_mutation() {
        let cases: [(&str, Preflight, Refusal); 3] = [
            (
                "wrong repository",
                refuse_provenance,
                Refusal::ProvenanceRejected,
            ),
            ("tampered bytes", refuse_archive, Refusal::MalformedArchive),
            ("not newer", refuse_not_newer, Refusal::NotNewer),
        ];
        let archive = recorded().archive;
        for (case, preflight, expected) in cases {
            let request = offered_request(Offered::Dev, &archive);
            let verifier = ProductionVerifier::with(
                marked(Track::Dev),
                SelectedTrack::Dev,
                Offered::Dev,
                preflight,
            );
            let world = World::with_running(&request.units);

            let outcome = run_production(&request, &world, &verifier);
            assert_eq!(outcome, Outcome::Refused(expected), "{case}");

            let w = world.borrow();
            assert_eq!(w.calls, ["journal:load", "verify"], "{case}");
            assert!(!has_any_mutation(&w.calls), "{case}");
            assert!(w.journal.is_none(), "{case}");
            assert!(w.saved_digests.is_empty(), "{case}");
            assert_eq!(w.install_attempts, 0, "{case}");
            assert!(w.installed_bytes.is_none(), "{case}");
            assert!(all_running(&w, &request.units), "{case}");
        }
    }

    /// The fixture records the shape of an accepted preflight: a packaged Dev
    /// archive and the `enclos` member decoded from it. It is not a live
    /// signature check, because no attested, marked archive exists yet; the
    /// seam replays the recording in place of `archive::preflight`.
    #[test]
    fn installs_the_member_bytes_the_preflight_checked() {
        use std::io::Read as _;

        let recorded = recorded();
        // The recording is self-consistent: its digest is over the archive,
        // and the archive's one tar member is the recorded member.
        assert_eq!(sha256_hex(&recorded.archive), recorded.archive_sha256);
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(recorded.archive.as_slice())
            .read_to_end(&mut tar)
            .expect("the recorded archive is gzip");
        assert_eq!(&tar[..6], b"enclos");
        assert_eq!(
            &tar[512..512 + recorded.member.len()],
            recorded.member.as_slice()
        );
        assert_ne!(recorded.member, recorded.archive);

        let request = offered_request(Offered::Dev, &recorded.archive);
        let verifier = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let verified = verifier
            .verify(&request.candidate)
            .expect("the recorded preflight accepts");
        assert_eq!(verified.digest_hex(), recorded.archive_sha256);
        assert_eq!(verified.executable(), recorded.member.as_slice());
        assert_eq!(verified.source(), &Offered::Dev.source());

        let world = World::with_running(&request.units);
        let outcome = run_production(&request, &world, &verifier);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        assert_eq!(
            w.installed_bytes.as_deref(),
            Some(recorded.member.as_slice())
        );
        assert_eq!(
            w.installed_digest.as_deref(),
            Some(recorded.archive_sha256.as_str())
        );
        assert!(!w.saved_digests.is_empty());
        assert!(
            w.saved_digests
                .iter()
                .all(|digest| digest == &recorded.archive_sha256),
            "every journal record names the verified archive: {:?}",
            w.saved_digests
        );
        assert_eq!(w.install_attempts, 1);
        assert!(w.journal.is_none());
        assert!(all_running(&w, &request.units));
    }

    /// Interrupts a working Dev update at install, leaving every unit
    /// stopped and journalled.
    fn interrupted_at_install(request: &UpdateRequest) -> Rc<RefCell<World>> {
        let world = World::with_running(&request.units);
        world.borrow_mut().abort = Some("install");
        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let first = run_production(request, &world, &working);
        assert!(matches!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                ..
            }
        ));
        {
            let w = world.borrow();
            assert!(
                request
                    .units
                    .iter()
                    .all(|unit| !w.running.contains(unit.as_str()))
            );
            let stopped: Vec<String> = request
                .units
                .iter()
                .map(|unit| unit.as_str().to_owned())
                .collect();
            assert_eq!(w.journal.as_ref().map(|r| &r.stopped), Some(&stopped));
        }
        world.borrow_mut().abort = None;
        world
    }

    /// A resume whose candidate no longer verifies puts every unit the
    /// journal says it stopped back up and drops the record, so the host ends
    /// as it was before the update started — no stopped services and no
    /// record that would block the next attempt.
    #[test]
    fn a_refused_resume_restores_the_units_the_journal_says_are_stopped() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = interrupted_at_install(&request);
        let calls_before = world.borrow().calls.len();

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let second = run_production(&request, &world, &refusing);
        assert_eq!(
            second,
            Outcome::InstallUnconfirmed(Refusal::ProvenanceRejected)
        );

        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert_eq!(
            &w.calls[calls_before..],
            unconfirmed_resume_calls(&request.units).as_slice()
        );
        assert!(w.journal.is_some(), "the uncertain install record is kept");
        assert_eq!(w.install_attempts, 1, "no second install");
        assert!(w.installed_bytes.is_none());
    }

    /// A run interrupted after the install was recorded has nothing left to
    /// do but restart the units. A resume that cannot re-verify the candidate
    /// still finishes that work: the bytes were verified by the run that
    /// recorded the install, and restarting needs no candidate at all.
    #[test]
    fn a_refused_resume_after_a_recorded_install_finishes_it() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = World::with_running(&request.units);
        world.borrow_mut().abort = Some("restart:first");

        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let first = run_production(&request, &world, &working);
        assert!(
            matches!(
                first,
                Outcome::Interrupted {
                    step: Step::Restart,
                    ..
                }
            ),
            "got {first:?}"
        );
        {
            let w = world.borrow();
            let record = w.journal.as_ref().expect("the journal records the install");
            assert!(record.installed);
            assert_eq!(w.install_attempts, 1);
        }
        world.borrow_mut().abort = None;

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let second = run_production(&request, &world, &refusing);
        assert_eq!(second, Outcome::Updated);

        let w = world.borrow();
        assert!(w.journal.is_none(), "the finished record is dropped");
        assert!(all_running(&w, &request.units));
        assert_eq!(w.install_attempts, 1, "no second install");
        assert_eq!(
            w.installed_bytes.as_deref(),
            Some(recorded().member.as_slice()),
            "the host keeps the bytes the earlier run verified and installed"
        );
    }

    #[test]
    fn a_failed_recovery_restart_is_reported_as_interrupted() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = interrupted_at_install(&request);
        world.borrow_mut().abort = Some("restart:first");

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let second = run_production(&request, &world, &refusing);
        assert!(
            matches!(
                second,
                Outcome::Interrupted {
                    step: Step::Restart,
                    ..
                }
            ),
            "got {second:?}"
        );

        let w = world.borrow();
        assert!(w.journal.is_some(), "the journal is kept");
        assert_eq!(w.install_attempts, 1, "no second install");
    }

    /// A record of `units` all stopped, with the install of `digest` recorded.
    fn installed_record(
        source: SourceRequirements,
        digest: String,
        units: &[ServiceLabel],
    ) -> Record {
        Record {
            source,
            digest,
            units: unit_labels(units),
            stopped: unit_labels(units),
            installing: false,
            installed: true,
        }
    }

    /// A recorded install of other bytes is not this request's install, so a
    /// digest mismatch restores service and refuses; it never reports
    /// `Updated`.
    #[test]
    fn a_journal_mismatch_over_a_recorded_install_is_never_updated() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&[]);
        world.borrow_mut().journal = Some(installed_record(
            request.offer.source(),
            sha256_hex(b"other bytes"),
            &request.units,
        ));

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(
            outcome,
            Outcome::Refused(Refusal::JournalMismatch {
                expected: sha256_hex(b"other bytes"),
                found: sha256_hex(b"enclos-binary-v0.7.0"),
            })
        );

        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(w.install_attempts, 0);
        assert_eq!(w.calls, refused_resume_calls(&request.units));
    }

    /// A record whose source matches the caller's candidate requirements but
    /// not the source the request's offer names was not made for this
    /// request, so a refused resume over it is not `Updated`.
    #[test]
    fn a_recorded_install_for_another_offer_source_is_never_updated() {
        let mut request = valid_request(b"enclos-binary-v0.7.0");
        request.offer = Offered::Release("v0.8.0".to_owned());
        request.candidate.provenance = Box::default();
        assert_eq!(request.candidate.requirements, default_requirements());
        assert_ne!(request.offer.source(), request.candidate.requirements);

        let world = World::with_running(&[]);
        world.borrow_mut().journal = Some(installed_record(
            request.candidate.requirements.clone(),
            sha256_hex(b"enclos-binary-v0.7.0"),
            &request.units,
        ));

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Refused(Refusal::ProvenanceMissing));

        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(w.install_attempts, 0);
        assert_eq!(w.calls, refused_resume_calls(&request.units));
    }

    /// Each restart of a refused resume is recorded before the next one, so
    /// a failure at the second restart leaves a record that lists only the
    /// unit still stopped.
    #[test]
    fn a_failed_second_recovery_restart_records_only_the_unit_still_stopped() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = recorded_install(&request);
        world.borrow_mut().abort = Some("restart:second");
        let calls_before = world.borrow().calls.len();

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let second = run_production(&request, &world, &refusing);
        assert!(
            matches!(
                second,
                Outcome::Interrupted {
                    step: Step::Restart,
                    ..
                }
            ),
            "got {second:?}"
        );

        {
            let w = world.borrow();
            let [first, still_stopped] = [request.units[0].as_str(), request.units[1].as_str()];
            assert!(w.running.contains(first));
            assert!(!w.running.contains(still_stopped));
            let record = w.journal.as_ref().expect("the journal is kept");
            assert_eq!(record.stopped, [still_stopped]);
            assert_eq!(
                &w.calls[calls_before..],
                [
                    "journal:load".to_owned(),
                    "verify".to_owned(),
                    format!("restart:{first}"),
                    "journal:save".to_owned(),
                ]
            );
            assert_eq!(w.install_attempts, 0, "no install");
        }

        // The record is accurate, so the next refused resume restarts only
        // the unit still stopped and finishes the restore: the install
        // recorded for these exact bytes needed only that.
        world.borrow_mut().abort = None;
        let calls_before = world.borrow().calls.len();
        let third = run_production(&request, &world, &refusing);
        assert_eq!(third, Outcome::Updated);
        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(
            &w.calls[calls_before..],
            refused_resume_calls(&request.units[1..]).as_slice()
        );
        assert_eq!(w.install_attempts, 0, "no install");
    }

    /// A Dev update of the recorded archive whose install was recorded and
    /// whose restarts did not run: every unit listed as stopped and stopped.
    /// A refused resume over it restarts and saves unit by unit (it is not
    /// an unconfirmed install, which keeps its record as it is).
    fn recorded_install(request: &UpdateRequest) -> Rc<RefCell<World>> {
        let world = World::with_running(&[]);
        world.borrow_mut().journal = Some(installed_record(
            request.offer.source(),
            recorded().archive_sha256,
            &request.units,
        ));
        world
    }

    /// When the record without a restarted unit cannot be saved, the unit
    /// is left running and never stopped again: a failed save may already
    /// have replaced the record (see `Journal::save`), and a running unit is
    /// safe under either record. Here the journal keeps the previous record,
    /// which still lists the unit; the next refused resume restarts it again
    /// and finishes.
    #[test]
    fn a_failed_recovery_journal_save_leaves_the_restarted_unit_running() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = recorded_install(&request);
        let journal_before = world.borrow().journal.clone();
        world.borrow_mut().fail_journal_save = true;
        let calls_before = world.borrow().calls.len();

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let second = run_production(&request, &world, &refusing);
        let first = request.units[0].as_str();
        assert!(
            matches!(
                &second,
                Outcome::Interrupted {
                    step: Step::Restart,
                    error,
                } if error.contains(&format!("{first} was restarted and is left running"))
            ),
            "got {second:?}"
        );

        {
            let w = world.borrow();
            assert_eq!(w.journal, journal_before, "the journal is unchanged");
            let record = w.journal.as_ref().expect("the journal is kept");
            assert!(record.stopped.iter().any(|unit| unit == first));
            assert!(w.running.contains(first), "the restarted unit runs");
            assert!(
                !w.running.contains(request.units[1].as_str()),
                "the unit not yet restarted is still stopped, and still listed"
            );
            assert_eq!(
                &w.calls[calls_before..],
                [
                    "journal:load".to_owned(),
                    "verify".to_owned(),
                    format!("restart:{first}"),
                    "journal:save".to_owned(),
                ],
                "no compensating stop"
            );
            assert_eq!(w.install_attempts, 0, "no install");
            assert!(w.installed_bytes.is_none());
        }

        // The same failure again: the unit is restarted again (harmless on a
        // running unit) and still not stopped.
        let calls_before = world.borrow().calls.len();
        let third = run_production(&request, &world, &refusing);
        assert!(
            matches!(
                third,
                Outcome::Interrupted {
                    step: Step::Restart,
                    ..
                }
            ),
            "got {third:?}"
        );
        {
            let w = world.borrow();
            assert!(w.running.contains(first));
            assert!(
                !w.calls[calls_before..]
                    .iter()
                    .any(|call| call.starts_with("stop:")),
                "{:?}",
                w.calls
            );
        }

        // Once saves work, the refused resume restarts every listed unit and
        // finishes the recorded install.
        world.borrow_mut().fail_journal_save = false;
        let fourth = run_production(&request, &world, &refusing);
        assert_eq!(fourth, Outcome::Updated);
        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(w.install_attempts, 0, "no install");
    }

    /// Resumes `request` with a working verifier over a journal that lists
    /// `request.units[0]` as stopped while it runs, and checks that the unit
    /// is stopped before the install, that no unit runs at it, and that the
    /// resume saves `saves` records.
    fn assert_a_valid_resume_stops_the_running_unit_before_installing(
        request: &UpdateRequest,
        world: &Rc<RefCell<World>>,
        saves: usize,
    ) {
        let first = request.units[0].as_str();
        {
            let w = world.borrow();
            assert!(w.running.contains(first), "the precondition: first runs");
            let record = w.journal.as_ref().expect("the journal is kept");
            assert!(!record.installed);
            assert!(record.stopped.iter().any(|unit| unit == first));
        }
        let calls_before = world.borrow().calls.len();
        let attempts_before = world.borrow().install_attempts;

        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let outcome = run_production(request, world, &working);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        let calls = &w.calls[calls_before..];
        let position = |needle: &str| {
            calls
                .iter()
                .position(|call| call == needle)
                .unwrap_or_else(|| panic!("missing {needle} in {calls:?}"))
        };
        assert!(
            position(&format!("stop:{first}")) < position("install"),
            "the running unit is stopped before the install: {calls:?}"
        );
        assert_eq!(w.install_attempts, attempts_before + 1);
        let at_install = w.running_at_install.last().expect("an install ran");
        assert!(
            request
                .units
                .iter()
                .all(|unit| !at_install.contains(unit.as_str())),
            "no unit runs at the install: {at_install:?}"
        );
        assert_eq!(
            calls
                .iter()
                .filter(|call| call.as_str() == "journal:save")
                .count(),
            saves,
            "{calls:?}"
        );
        assert_eq!(
            w.installed_bytes.as_deref(),
            Some(recorded().member.as_slice())
        );
        assert!(w.journal.is_none());
        assert!(all_running(&w, &request.units));
    }

    /// A refused resume whose journal save fails leaves the first unit
    /// running while the journal still lists it as stopped. The next valid
    /// resume must stop it before installing.
    ///
    /// The record lists only the first unit (the save listing the second
    /// failed), so the restore takes the path that saves after each restart:
    /// a record listing every unit would be an unconfirmed install, which a
    /// restore keeps without saving.
    #[test]
    fn a_unit_left_running_by_a_failed_restore_is_stopped_before_install() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_save_listing_stopped = Some("enclos.test.sb.second");
        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        assert!(matches!(
            run_production(&request, &world, &working),
            Outcome::Interrupted {
                step: Step::Stop,
                ..
            }
        ));
        world.borrow_mut().fail_save_listing_stopped = None;
        assert_eq!(
            world.borrow().journal.as_ref().map(|r| r.stopped.clone()),
            Some(vec![request.units[0].as_str().to_owned()])
        );
        world.borrow_mut().fail_journal_save = true;

        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );
        let calls_before = world.borrow().calls.len();
        let second = run_production(&request, &world, &refusing);
        assert!(
            matches!(
                &second,
                Outcome::Interrupted { step: Step::Restart, error }
                    if error.contains("is left running")
            ),
            "got {second:?}"
        );
        assert!(
            !world.borrow().calls[calls_before..]
                .iter()
                .any(|call| call.starts_with("stop:")),
            "the restore stops nothing"
        );

        world.borrow_mut().fail_journal_save = false;
        // The second unit's stop, the install mark, and the install.
        assert_a_valid_resume_stops_the_running_unit_before_installing(&request, &world, 3);
    }

    /// The process dies after a restore restarted the first unit and before
    /// it saved the record without it: the unit runs, the record says it is
    /// stopped. The next valid resume must stop it before installing.
    #[test]
    fn a_unit_restarted_before_a_crash_is_stopped_before_install() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let world = interrupted_at_install(&request);
        world
            .borrow_mut()
            .running
            .insert(request.units[0].as_str().to_owned());

        // The install mark is already recorded: only the install is saved.
        assert_a_valid_resume_stops_the_running_unit_before_installing(&request, &world, 1);
    }

    /// A Dev offer names the same source for every Dev build, so a recorded
    /// Dev install of bytes A says nothing about a request for bytes B, nor
    /// about a request with no bytes, nor about one this host refuses to
    /// take at all. None of those refused resumes is `Updated`; each still
    /// restores the units and drops the record.
    #[test]
    fn a_recorded_dev_install_is_updated_only_for_its_own_bytes() {
        let bytes_a = recorded().archive;
        let record_a = |units: &[ServiceLabel]| {
            installed_record(Offered::Dev.source(), sha256_hex(&bytes_a), units)
        };
        let mut no_bytes = offered_request(Offered::Dev, &bytes_a);
        no_bytes.candidate.archive = Box::default();

        /// A case, the request, the host mark, the selection, the preflight
        /// double and the expected outcome.
        type Case = (
            &'static str,
            UpdateRequest,
            Option<Build>,
            SelectedTrack,
            Preflight,
            Outcome,
        );
        let dev = SelectedTrack::Dev;
        let cases: [Case; 6] = [
            (
                "other Dev bytes, provenance refused",
                offered_request(Offered::Dev, b"dev build 43 archive"),
                marked(Track::Dev),
                dev,
                refuse_provenance,
                Outcome::Refused(Refusal::ProvenanceRejected),
            ),
            (
                "other Dev bytes, not newer",
                offered_request(Offered::Dev, b"dev build 43 archive"),
                marked(Track::Dev),
                dev,
                refuse_not_newer,
                Outcome::Refused(Refusal::NotNewer),
            ),
            (
                "no candidate bytes",
                no_bytes,
                marked(Track::Dev),
                dev,
                refuse_archive,
                Outcome::Refused(Refusal::MalformedArchive),
            ),
            // The selection read for this run no longer matches the Dev
            // offer: the resume is refused, and still restores the units
            // and drops the record.
            (
                "same bytes, Release selected",
                offered_request(Offered::Dev, &bytes_a),
                marked(Track::Dev),
                SelectedTrack::Release,
                never_called,
                Outcome::Refused(Refusal::SelectionMismatch {
                    selected: SelectedTrack::Release,
                    offer: Track::Dev,
                }),
            ),
            (
                "same bytes, unmarked host",
                offered_request(Offered::Dev, &bytes_a),
                None,
                dev,
                never_called,
                Outcome::Refused(Refusal::Unmarked),
            ),
            // The control: the exact recorded bytes still finish the update.
            (
                "same bytes, provenance refused",
                offered_request(Offered::Dev, &bytes_a),
                marked(Track::Dev),
                dev,
                refuse_provenance,
                Outcome::Updated,
            ),
        ];

        for (case, request, host, selected, preflight, expected) in cases {
            let world = World::with_running(&[]);
            world.borrow_mut().journal = Some(record_a(&request.units));
            let verifier = ProductionVerifier::with(host, selected, Offered::Dev, preflight);

            let outcome = run_production(&request, &world, &verifier);
            assert_eq!(outcome, expected, "{case}");

            let w = world.borrow();
            assert!(all_running(&w, &request.units), "{case}");
            assert!(w.journal.is_none(), "{case}");
            assert_eq!(w.install_attempts, 0, "{case}");
            assert_eq!(w.calls, refused_resume_calls(&request.units), "{case}");
        }
    }

    /// A working Dev update whose install succeeds and whose save recording
    /// it fails: the checked member is on the host, every unit is stopped,
    /// and the durable record says only that the install started.
    fn unrecorded_install(request: &UpdateRequest) -> Rc<RefCell<World>> {
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_save_after_install_attempt = true;
        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let first = run_production(request, &world, &working);
        assert_eq!(
            first,
            Outcome::Interrupted {
                step: Step::RecordInstall,
                error: "simulated journal write failure".to_owned(),
            },
            "a completed install whose record failed is not an install failure"
        );
        {
            let w = world.borrow();
            assert_eq!(w.install_attempts, 1);
            assert_eq!(
                w.installed_bytes.as_deref(),
                Some(recorded().member.as_slice())
            );
            let record = w.journal.as_ref().expect("the record is kept");
            assert!(record.installing && !record.installed, "{record:?}");
            assert_eq!(record.digest, recorded().archive_sha256);
            assert_eq!(record.stopped, unit_labels(&request.units));
            assert!(
                request
                    .units
                    .iter()
                    .all(|u| !w.running.contains(u.as_str()))
            );
        }
        world.borrow_mut().fail_save_after_install_attempt = false;
        world
    }

    /// The calls of a refused resume over an unconfirmed install whose
    /// record lists `units` as stopped: read, verify, each restart, and no
    /// save or clear, so the record keeps every unit listed.
    fn unconfirmed_resume_calls(units: &[ServiceLabel]) -> Vec<String> {
        let mut calls = vec!["journal:load".to_owned(), "verify".to_owned()];
        for unit in units {
            calls.push(format!("restart:{}", unit.as_str()));
        }
        calls
    }

    /// The install succeeds, the save recording it fails, and the next
    /// resume is refused (the installed build now makes the candidate not
    /// newer, its provenance is refused, or another candidate is offered).
    /// The candidate's bytes may be on the host, so the resume restores
    /// service but keeps the only record of that install and does not
    /// report `Refused`. Further refused resumes keep it too, and a resume
    /// whose candidate verifies with the recorded digest finishes the
    /// update over the same checked bytes.
    #[test]
    fn a_refused_resume_keeps_an_unrecorded_install_until_its_own_bytes_finish_it() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let other = offered_request(Offered::Dev, b"dev build 43 archive");
        let cases: [(&str, &UpdateRequest, Preflight, Refusal); 3] = [
            ("not newer", &request, refuse_not_newer, Refusal::NotNewer),
            (
                "provenance refused",
                &request,
                refuse_provenance,
                Refusal::ProvenanceRejected,
            ),
            (
                "another candidate",
                &other,
                accept_dev,
                Refusal::JournalMismatch {
                    expected: recorded().archive_sha256,
                    found: sha256_hex(b"dev build 43 archive"),
                },
            ),
        ];

        for (case, resumed, preflight, refusal) in cases {
            let world = unrecorded_install(&request);
            // Kept as it is, every unit still listed as stopped: that list
            // is how the journal stores the install mark.
            let kept = world.borrow().journal.clone().expect("a record");

            let refusing = ProductionVerifier::with(
                marked(Track::Dev),
                SelectedTrack::Dev,
                Offered::Dev,
                preflight,
            );
            for attempt in ["first", "second"] {
                let calls_before = world.borrow().calls.len();
                let outcome = run_production(resumed, &world, &refusing);
                assert_eq!(
                    outcome,
                    Outcome::InstallUnconfirmed(refusal.clone()),
                    "{case}, {attempt} refused resume"
                );
                let w = world.borrow();
                assert!(all_running(&w, &request.units), "{case}, {attempt}");
                assert_eq!(
                    w.journal.as_ref(),
                    Some(&kept),
                    "{case}, {attempt}: the record of the unconfirmed install is kept"
                );
                assert_eq!(
                    &w.calls[calls_before..],
                    unconfirmed_resume_calls(&request.units).as_slice(),
                    "{case}, {attempt}"
                );
                assert_eq!(w.install_attempts, 1, "{case}, {attempt}: no install");
            }

            // The same candidate verifies again: the same checked bytes are
            // installed once more under stopped units, and the update ends.
            let calls_before = world.borrow().calls.len();
            let working = ProductionVerifier::with(
                marked(Track::Dev),
                SelectedTrack::Dev,
                Offered::Dev,
                replay_recorded,
            );
            assert_eq!(
                run_production(&request, &world, &working),
                Outcome::Updated,
                "{case}"
            );
            let w = world.borrow();
            assert_eq!(w.install_attempts, 2, "{case}");
            assert_eq!(
                w.installed_bytes.as_deref(),
                Some(recorded().member.as_slice()),
                "{case}"
            );
            assert_eq!(
                w.installed_digest.as_deref(),
                Some(recorded().archive_sha256.as_str()),
                "{case}"
            );
            let at_install = w.running_at_install.last().expect("an install ran");
            assert!(
                request
                    .units
                    .iter()
                    .all(|unit| !at_install.contains(unit.as_str())),
                "{case}: no unit runs at the install"
            );
            assert!(
                w.saved_digests
                    .iter()
                    .all(|digest| digest == &recorded().archive_sha256),
                "{case}"
            );
            assert!(w.journal.is_none(), "{case}");
            assert!(all_running(&w, &request.units), "{case}");
            assert_eq!(
                w.calls.last().map(String::as_str),
                Some("journal:clear"),
                "{case}: {:?}",
                &w.calls[calls_before..]
            );
        }
    }

    /// An installer error may arrive after replacement, so its pre-write
    /// intent remains unconfirmed and a refused resume must preserve it.
    #[test]
    fn an_install_error_keeps_the_record_unconfirmed() {
        let request = offered_request(Offered::Dev, &recorded().archive);
        let working = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            replay_recorded,
        );
        let refusing = ProductionVerifier::with(
            marked(Track::Dev),
            SelectedTrack::Dev,
            Offered::Dev,
            refuse_provenance,
        );

        // The installer fails before success; the pre-written install intent
        // remains the only durable evidence needed for a safe refused resume.
        let world = World::with_running(&request.units);
        world.borrow_mut().abort = Some("install");
        let first = run_production(&request, &world, &working);
        assert_eq!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                error: "aborted at install".to_owned(),
            }
        );
        assert_eq!(
            world
                .borrow()
                .calls
                .iter()
                .filter(|call| call.as_str() == "journal:save")
                .count(),
            request.units.len() + 2,
            "initial, stop-intent, and install-intent saves only"
        );
        assert!(
            world
                .borrow()
                .journal
                .as_ref()
                .is_some_and(Record::install_unconfirmed)
        );
        world.borrow_mut().abort = None;
        let second = run_production(&request, &world, &refusing);
        assert_eq!(
            second,
            Outcome::InstallUnconfirmed(Refusal::ProvenanceRejected)
        );
        assert!(world.borrow().journal.is_some());
        assert!(all_running(&world.borrow(), &request.units));

        // An earlier run's install is unconfirmed, and this run's installer
        // fails: the earlier install may still be on the host.
        let world = unrecorded_install(&request);
        world.borrow_mut().abort = Some("install");
        let calls_before = world.borrow().calls.len();
        let resumed = run_production(&request, &world, &working);
        assert_eq!(
            resumed,
            Outcome::Interrupted {
                step: Step::Install,
                error: "aborted at install".to_owned(),
            }
        );
        assert!(
            !world.borrow().calls[calls_before..]
                .iter()
                .any(|call| call == "journal:save"),
            "nothing is saved: the record already lists every stop and the install start"
        );
        assert!(
            world
                .borrow()
                .journal
                .as_ref()
                .is_some_and(Record::install_unconfirmed)
        );
        world.borrow_mut().abort = None;
        let refused = run_production(&request, &world, &refusing);
        assert_eq!(
            refused,
            Outcome::InstallUnconfirmed(Refusal::ProvenanceRejected)
        );
        let w = world.borrow();
        assert!(w.journal.as_ref().is_some_and(Record::install_unconfirmed));
        assert!(all_running(&w, &request.units));
        assert_eq!(
            w.installed_bytes.as_deref(),
            Some(recorded().member.as_slice()),
            "the first run's install is what the kept record stands for"
        );
    }

    /// A refusal that names another source disowns a recorded install even
    /// when the candidate bytes are the recorded ones.
    #[test]
    fn a_wrong_source_refusal_over_the_recorded_bytes_is_never_updated() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&[]);
        world.borrow_mut().journal = Some(installed_record(
            request.offer.source(),
            sha256_hex(archive),
            &request.units,
        ));
        world.borrow_mut().verified_source = Some(SourceRequirements {
            workflow: "other.yml".to_owned(),
            ..default_requirements()
        });

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(
            matches!(
                outcome,
                Outcome::Refused(Refusal::WrongSource {
                    field: "verified source",
                    ..
                })
            ),
            "got {outcome:?}"
        );

        let w = world.borrow();
        assert!(all_running(&w, &request.units));
        assert!(w.journal.is_none());
        assert_eq!(w.install_attempts, 0);
        assert_eq!(w.calls, refused_resume_calls(&request.units));
    }
}
