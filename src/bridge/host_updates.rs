//! The contract by which a paired device would ask for an update of the whole
//! host (ADR 0093, proposed; its slice 5). **Only a preview's refusal is
//! wired to the bridge.**
//!
//! A device can send `host.update.preview`, which no capability announces,
//! and [`answer_preview`] always refuses it. A confirmation or a status has no
//! message the bridge reads. This module cannot update a host: it holds no way
//! to start [`crate::update::host::run`], and [`HostUpdateConfirmResult`] has
//! no variant that says an update started. It is not the runtime update of
//! ADR 0074 and shares nothing with it.
//!
//! # What works
//!
//! [`answer_preview`] tells one who may not ask from a host that cannot show a
//! preview. It returns a refusal and nothing else, so a preview the host has
//! no evidence for cannot be sent by mistake.
//!
//! [`check_candidate`], which no message reaches, runs Stage 4's [`ProductionVerifier`] over bytes the
//! host already holds, on Linux. It reads no file, opens no connection,
//! writes nothing and stops nothing. What it accepts is that archive, against
//! that offer, that track and the build number the running program states of
//! itself. It does not say that the offer is the one this host should have,
//! that the program running is the one installed, what an update would
//! interrupt, or that confirming would be safe.
//!
//! # What does not, and why
//!
//! [`HostUpdates::unwired`] is the only constructor outside this module's
//! tests, and it answers every request with
//! [`HostUpdateRefusal::Unsupported`]. Each [`HostUpdateMissing`] names a part
//! that does not exist yet. Two limits follow:
//!
//! - **A stale confirmation cannot be told from a fresh one.** That takes a
//!   preview the bridge issued, held for one device, one use and a limited
//!   time. None is issued, so every confirmation is refused.
//! - **A repeated confirmation is not recognized.** That takes a durable
//!   receipt. Nothing runs twice only because nothing runs at all.
//!
//! Once each part exists, the host's person has to be checked again at the
//! preview, the confirmation and the result, as here, and a receipt has to be
//! durable before the update starts.

use enclos_protocol::MessageId;

use crate::layout::Os;
use crate::update::coordinator::{
    Builds, Candidate, Offered, ProductionVerifier, Refusal, SelectedTrack, Verifier,
};

#[cfg(test)]
mod tests;

/// A part this build lacks, without which a request cannot be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateMissing {
    /// Host update, its verification included, is for Linux alone.
    Platform,
    /// An adapter over the bridge's own check that the host's person asks,
    /// from a device still paired with the same keys.
    AuthorityAdapter,
    /// What finds the build this host is offered, and its archive and
    /// provenance. A device never names them.
    OfferSource,
    /// The update track the host follows, tied to the offer it selects.
    /// [`crate::update::selection`] stores one, and nothing here reads it:
    /// without an offer it decides nothing.
    TrackSelection,
    /// What reads what an update would interrupt, to be read again when it is
    /// confirmed.
    InterruptionReading,
    /// A preview bound to one device, one use and a limited time.
    PreviewToken,
    /// The durable record of an operation and of how it ended, which a device
    /// that lost its connection, or a restarted bridge, can read.
    Receipts,
    /// An update that runs as a service of its own. Run in the bridge, it
    /// would stop the bridge, and itself with it.
    UpdateService,
}

/// What a preview for a device lacks.
const PREVIEW_LACKS: &[HostUpdateMissing] = &[
    HostUpdateMissing::AuthorityAdapter,
    HostUpdateMissing::OfferSource,
    HostUpdateMissing::TrackSelection,
    HostUpdateMissing::InterruptionReading,
    HostUpdateMissing::PreviewToken,
];

/// What a preview the bridge was asked for lacks, once the bridge checked who
/// asks.
const ASKED_PREVIEW_LACKS: &[HostUpdateMissing] = &[
    HostUpdateMissing::OfferSource,
    HostUpdateMissing::TrackSelection,
    HostUpdateMissing::InterruptionReading,
    HostUpdateMissing::PreviewToken,
];

/// What a confirmation lacks.
const CONFIRM_LACKS: &[HostUpdateMissing] = &[
    HostUpdateMissing::AuthorityAdapter,
    HostUpdateMissing::OfferSource,
    HostUpdateMissing::TrackSelection,
    HostUpdateMissing::InterruptionReading,
    HostUpdateMissing::PreviewToken,
    HostUpdateMissing::Receipts,
    HostUpdateMissing::UpdateService,
];

/// What a status lacks.
const STATUS_LACKS: &[HostUpdateMissing] = &[
    HostUpdateMissing::AuthorityAdapter,
    HostUpdateMissing::Receipts,
];

/// Why a request was not served. The request changed nothing; that says
/// nothing of any other update of this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateRefusal {
    /// The one who asks is not the host's person, or the device is no longer
    /// paired with these keys.
    NotAllowed,
    /// Whether they may ask could not be read, so they may not.
    AuthorityUnread,
    /// The confirmation names no preview.
    InvalidConfirmation,
    /// This build cannot serve the request.
    Unsupported {
        missing: &'static [HostUpdateMissing],
    },
}

/// A build the host holds in memory, and what it is checked against. Every
/// part comes from the host, never from a device. No production source of one
/// exists ([`HostUpdateMissing::OfferSource`],
/// [`HostUpdateMissing::TrackSelection`]); a source must bound the size of
/// what it reads.
pub struct HostUpdateCandidate {
    /// The exact archive and provenance bytes. Its source requirements are
    /// compared with the offer's, never used as policy.
    pub candidate: Candidate,
    pub offer: Offered,
    pub selected: SelectedTrack,
}

/// What the check of a candidate said. Neither variant can be confirmed: it
/// holds no preview token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostUpdatePreview {
    CandidateVerified(HostUpdateSummary),
    CandidateRefused(HostUpdateCandidateRefusal),
}

/// A verified candidate, without its bytes, a path or a service's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostUpdateSummary {
    /// The offer the candidate was checked against, not one the host was
    /// shown to have.
    pub offer: Offered,
    /// `installed` is what the running program states of itself.
    pub builds: Builds,
    /// Lowercase hex SHA-256 of the archive.
    pub digest: String,
}

/// Why a candidate was refused, without the host's own error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateCandidateRefusal {
    /// The running build carries no workflow mark, so it is offered none.
    HostUnmarked,
    /// The offer is on another track than the one selected.
    OtherTrack,
    WrongSource,
    Provenance,
    /// The offer's tag, track or this host's platform is not one enclos
    /// publishes a build for.
    UnsupportedBuild,
    MalformedArchive,
    NotNewer,
    /// The verifier ended in a way a check alone does not explain.
    Unexpected,
}

/// A device's confirmation of a preview it was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostUpdateConfirmation {
    /// The message that confirms, which would name the operation.
    pub operation: MessageId,
    /// The preview it says it was shown. No preview has a token yet, so any
    /// value is only a claim.
    pub preview: String,
}

/// The answer to a confirmation. There is no variant for an update that
/// started, runs or ended, since none can.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateConfirmResult {
    /// This confirmation started nothing.
    NotStarted(HostUpdateRefusal),
}

/// Where an operation stands, for a device that comes back. There is no
/// variant yet for one that runs, or that ended as updated or restored: only
/// a receipt could say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateStatus {
    /// The host recorded that the update stopped before it was settled. The
    /// host may be between two builds, or its services stopped.
    Interrupted,
    /// The host cannot say. The update may have run, may still run, or may
    /// never have started.
    Unknown,
}

/// Whether the one who asks may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateAuthority {
    HostPerson,
    NotAllowed,
    Unread,
    /// Nothing answers the question in this build.
    NotWired,
}

/// What the host's records hold of an operation. A lost connection is not
/// evidence: it says nothing of the update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostUpdateEvidence {
    /// This build keeps no records.
    NotKept,
    Unreadable,
    NoRecord,
    /// Begun, with no ending and no word whether it still runs.
    Begun,
    /// Recorded as stopped before it was settled.
    Unsettled,
}

/// What `evidence` allows to be said. No record is not "never started".
pub fn reconcile(evidence: HostUpdateEvidence) -> Result<HostUpdateStatus, HostUpdateRefusal> {
    match evidence {
        HostUpdateEvidence::NotKept => Err(HostUpdateRefusal::Unsupported {
            missing: STATUS_LACKS,
        }),
        HostUpdateEvidence::Unreadable
        | HostUpdateEvidence::NoRecord
        | HostUpdateEvidence::Begun => Ok(HostUpdateStatus::Unknown),
        HostUpdateEvidence::Unsettled => Ok(HostUpdateStatus::Interrupted),
    }
}

/// The bridge's answer to `host.update.preview`, from what its own check said
/// of the one who asks. Always a refusal: this build has no offer to show, nor
/// what installing one would interrupt. Reads nothing.
pub(super) fn answer_preview(authority: HostUpdateAuthority) -> HostUpdateRefusal {
    answer_preview_on(Os::current(), authority)
}

/// [`answer_preview`] on `os`. Who asks comes first, so that one who may not
/// learns nothing of the host.
fn answer_preview_on(os: Os, authority: HostUpdateAuthority) -> HostUpdateRefusal {
    match (allowed(authority, PREVIEW_LACKS), os) {
        (Err(refusal), _) => refusal,
        (Ok(()), Os::MacOs) => HostUpdateRefusal::Unsupported {
            missing: &[HostUpdateMissing::Platform],
        },
        (Ok(()), Os::Linux) => HostUpdateRefusal::Unsupported {
            missing: ASKED_PREVIEW_LACKS,
        },
    }
}

/// Whether `authority` lets a request go on. `lacks` is what the request
/// lacks where nothing answers who asks.
fn allowed(
    authority: HostUpdateAuthority,
    lacks: &'static [HostUpdateMissing],
) -> Result<(), HostUpdateRefusal> {
    match authority {
        HostUpdateAuthority::HostPerson => Ok(()),
        HostUpdateAuthority::NotAllowed => Err(HostUpdateRefusal::NotAllowed),
        HostUpdateAuthority::Unread => Err(HostUpdateRefusal::AuthorityUnread),
        HostUpdateAuthority::NotWired => Err(HostUpdateRefusal::Unsupported { missing: lacks }),
    }
}

/// Checks `candidate` with Stage 4's production verifier, and does nothing
/// else. See the module documentation for what an accepted one does not say.
pub fn check_candidate(
    candidate: &HostUpdateCandidate,
) -> Result<HostUpdatePreview, HostUpdateRefusal> {
    check_on(Os::current(), candidate, |asked| {
        ProductionVerifier::new(asked.offer.clone(), asked.selected)
            .verify(&asked.candidate)
            .map(|verified| (verified.builds(), verified.digest_hex()))
    })
}

/// [`check_candidate`] on `os`, with the verifier as a parameter for tests.
fn check_on(
    os: Os,
    candidate: &HostUpdateCandidate,
    verify: impl FnOnce(&HostUpdateCandidate) -> Result<(Builds, String), Refusal>,
) -> Result<HostUpdatePreview, HostUpdateRefusal> {
    // The verifier does not look at the system itself: Stage 4's entry points
    // refuse macOS before they reach it.
    if os == Os::MacOs {
        return Err(HostUpdateRefusal::Unsupported {
            missing: &[HostUpdateMissing::Platform],
        });
    }
    Ok(match verify(candidate) {
        Ok((builds, digest)) => HostUpdatePreview::CandidateVerified(HostUpdateSummary {
            offer: candidate.offer.clone(),
            builds,
            digest,
        }),
        Err(refusal) => HostUpdatePreview::CandidateRefused(candidate_refusal(&refusal)),
    })
}

fn candidate_refusal(refusal: &Refusal) -> HostUpdateCandidateRefusal {
    match refusal {
        Refusal::Unmarked => HostUpdateCandidateRefusal::HostUnmarked,
        Refusal::SelectionMismatch { .. } => HostUpdateCandidateRefusal::OtherTrack,
        Refusal::WrongSource { .. } => HostUpdateCandidateRefusal::WrongSource,
        Refusal::AlteredBytes { .. }
        | Refusal::ProvenanceMissing
        | Refusal::ProvenanceMalformed { .. }
        | Refusal::ProvenanceRejected => HostUpdateCandidateRefusal::Provenance,
        Refusal::UnsupportedArchive => HostUpdateCandidateRefusal::UnsupportedBuild,
        Refusal::MalformedArchive => HostUpdateCandidateRefusal::MalformedArchive,
        Refusal::NotNewer => HostUpdateCandidateRefusal::NotNewer,
        // The coordinator's own run gives these, never a verifier.
        Refusal::UnsupportedPlatform { .. }
        | Refusal::JournalMismatch { .. }
        | Refusal::JournalSource { .. }
        | Refusal::JournalUnits { .. }
        | Refusal::JournalUnreadable { .. }
        | Refusal::JournalUnwritable { .. } => HostUpdateCandidateRefusal::Unexpected,
    }
}

/// What a request needs of the host. All of it only reads: there is nothing
/// here that starts an update. Private, so that no caller can bring its own
/// answer to who may ask.
trait Host {
    fn authority(&self) -> HostUpdateAuthority;
    fn check(
        &self,
        candidate: &HostUpdateCandidate,
    ) -> Result<HostUpdatePreview, HostUpdateRefusal>;
    fn evidence(&self, operation: &MessageId) -> HostUpdateEvidence;
}

/// This build: nobody may ask, and nothing is recorded.
struct Unwired;

impl Host for Unwired {
    fn authority(&self) -> HostUpdateAuthority {
        HostUpdateAuthority::NotWired
    }

    fn check(
        &self,
        candidate: &HostUpdateCandidate,
    ) -> Result<HostUpdatePreview, HostUpdateRefusal> {
        check_candidate(candidate)
    }

    fn evidence(&self, _: &MessageId) -> HostUpdateEvidence {
        HostUpdateEvidence::NotKept
    }
}

/// The three requests of a paired device. Who asks is checked first, at each.
pub struct HostUpdates {
    host: Box<dyn Host>,
}

impl HostUpdates {
    /// Refuses every request as [`HostUpdateRefusal::Unsupported`].
    pub fn unwired() -> Self {
        Self {
            host: Box::new(Unwired),
        }
    }

    /// Checks a candidate the host holds, for the one who asks.
    pub fn preview(
        &self,
        candidate: &HostUpdateCandidate,
    ) -> Result<HostUpdatePreview, HostUpdateRefusal> {
        self.allowed(PREVIEW_LACKS)?;
        self.host.check(candidate)
    }

    /// Starts nothing, whoever asks and whatever `confirmation` names.
    pub fn confirm(&self, confirmation: &HostUpdateConfirmation) -> HostUpdateConfirmResult {
        HostUpdateConfirmResult::NotStarted(match self.allowed(CONFIRM_LACKS) {
            Err(refusal) => refusal,
            Ok(()) if confirmation.preview.trim().is_empty() => {
                HostUpdateRefusal::InvalidConfirmation
            }
            Ok(()) => HostUpdateRefusal::Unsupported {
                missing: CONFIRM_LACKS,
            },
        })
    }

    /// Where `operation` stands, by the host's records alone.
    pub fn status(&self, operation: &MessageId) -> Result<HostUpdateStatus, HostUpdateRefusal> {
        self.allowed(STATUS_LACKS)?;
        reconcile(self.host.evidence(operation))
    }

    fn allowed(&self, lacks: &'static [HostUpdateMissing]) -> Result<(), HostUpdateRefusal> {
        allowed(self.host.authority(), lacks)
    }
}
