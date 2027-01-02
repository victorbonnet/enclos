//! Every host here is a fake, apart from [`HostUpdates::unwired`], two runs of
//! the production verifier over bytes in memory, and the stored selection of a
//! temporary install. A verifier passed as a parameter is a mock: that it
//! accepts says nothing of the production preflight, which no test here
//! passes.

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::build::Track;
use crate::update::coordinator::SourceRequirements;

#[cfg(all(target_os = "linux", feature = "test-simulated-host"))]
impl SelectedTrackSnapshot<'_> {
    pub(crate) fn check_preview_fixture(
        self,
        candidate: Candidate,
        offer: Offered,
        installed: u32,
    ) -> Result<(SelectedTrackCheck, Candidate), SelectedTrackRefusal> {
        self.check_retaining_with(candidate, offer, |asked| {
            ProductionVerifier::for_preview_fixture(asked.selected, asked.offer.clone(), installed)
                .verify_preview(&asked.candidate)
        })
    }
}

#[cfg(all(target_os = "linux", feature = "test-simulated-host"))]
impl HostUpdateCandidate {
    /// [`check_candidate`] with the real verifier, for a simulated host.
    pub(crate) fn check_preview_fixture(
        &self,
        installed: u32,
    ) -> Result<HostUpdatePreview, HostUpdateRefusal> {
        check_on(Os::current(), self, |asked| {
            ProductionVerifier::for_preview_fixture(asked.selected, asked.offer.clone(), installed)
                .verify_preview(&asked.candidate)
        })
    }
}

/// How often each part of the host was asked.
#[derive(Default)]
struct Asked {
    authority: Cell<usize>,
    checks: Cell<usize>,
    evidence: Cell<usize>,
}

impl Asked {
    fn counts(&self) -> [usize; 3] {
        [self.authority.get(), self.checks.get(), self.evidence.get()]
    }
}

struct Fake {
    authority: HostUpdateAuthority,
    evidence: HostUpdateEvidence,
    asked: Rc<Asked>,
}

fn bump(count: &Cell<usize>) {
    count.set(count.get() + 1);
}

impl Host for Fake {
    fn authority(&self) -> HostUpdateAuthority {
        bump(&self.asked.authority);
        self.authority
    }

    fn check(
        &self,
        candidate: &HostUpdateCandidate,
    ) -> Result<HostUpdatePreview, HostUpdateRefusal> {
        bump(&self.asked.checks);
        check_on(Os::Linux, candidate, |_| {
            Ok((
                BUILDS,
                "ab".repeat(32),
                CheckedProvenance::fixture(Track::Dev),
            ))
        })
    }

    fn evidence(&self, _: &MessageId) -> HostUpdateEvidence {
        bump(&self.asked.evidence);
        self.evidence
    }
}

const BUILDS: Builds = Builds {
    installed: 1,
    candidate: 2,
};

fn fake(authority: HostUpdateAuthority, evidence: HostUpdateEvidence) -> (HostUpdates, Rc<Asked>) {
    let asked = Rc::new(Asked::default());
    let host = Box::new(Fake {
        authority,
        evidence,
        asked: Rc::clone(&asked),
    });
    (HostUpdates { host }, asked)
}

fn candidate() -> HostUpdateCandidate {
    HostUpdateCandidate {
        candidate: Candidate {
            archive: Box::from(*b"not an archive"),
            provenance: Box::from(*b"not a bundle"),
            requirements: SourceRequirements {
                repository: "victorbonnet/enclos".into(),
                workflow: "dev.yml".into(),
                reference: "refs/heads/main".into(),
            },
        },
        offer: Offered::Dev,
        selected: SelectedTrack::Dev,
    }
}

fn operation() -> MessageId {
    MessageId::new("m-1").unwrap()
}

fn confirmation(preview: &str) -> HostUpdateConfirmation {
    HostUpdateConfirmation {
        operation: operation(),
        preview: preview.into(),
    }
}

/// Without a wildcard: a variant that says an update started breaks this.
fn why_not_started(result: HostUpdateConfirmResult) -> HostUpdateRefusal {
    match result {
        HostUpdateConfirmResult::NotStarted(why) => why,
    }
}

#[test]
fn the_unwired_contract_supports_no_request() {
    let updates = HostUpdates::unwired();
    assert_eq!(
        updates.preview(&candidate()),
        Err(HostUpdateRefusal::Unsupported {
            missing: PREVIEW_LACKS
        })
    );
    for preview in ["p-1", ""] {
        assert_eq!(
            why_not_started(updates.confirm(&confirmation(preview))),
            HostUpdateRefusal::Unsupported {
                missing: CONFIRM_LACKS
            }
        );
    }
    assert_eq!(
        updates.status(&operation()),
        Err(HostUpdateRefusal::Unsupported {
            missing: &[
                HostUpdateMissing::AuthorityAdapter,
                HostUpdateMissing::Receipts,
            ],
        })
    );
}

/// Both systems are named here: no macOS is tested.
#[test]
fn an_asked_preview_is_refused_for_who_asks_then_for_what_is_missing() {
    for os in [Os::Linux, Os::MacOs] {
        for (authority, refusal) in [
            (
                HostUpdateAuthority::NotAllowed,
                HostUpdateRefusal::NotAllowed,
            ),
            (
                HostUpdateAuthority::Unread,
                HostUpdateRefusal::AuthorityUnread,
            ),
            (
                HostUpdateAuthority::NotWired,
                HostUpdateRefusal::Unsupported {
                    missing: PREVIEW_LACKS,
                },
            ),
        ] {
            assert_eq!(preview_allowed(os, authority), Err(refusal), "{os:?}");
        }
    }
    assert_eq!(
        preview_allowed(Os::Linux, HostUpdateAuthority::HostPerson),
        Ok(())
    );
    assert_eq!(
        preview_allowed(Os::MacOs, HostUpdateAuthority::HostPerson),
        Err(HostUpdateRefusal::Unsupported {
            missing: &[HostUpdateMissing::Platform]
        })
    );
}

#[test]
fn one_who_may_not_ask_is_refused_before_anything_is_read() {
    for (authority, refusal) in [
        (
            HostUpdateAuthority::NotAllowed,
            HostUpdateRefusal::NotAllowed,
        ),
        (
            HostUpdateAuthority::Unread,
            HostUpdateRefusal::AuthorityUnread,
        ),
    ] {
        let (updates, asked) = fake(authority, HostUpdateEvidence::Unsettled);
        assert_eq!(updates.preview(&candidate()), Err(refusal));
        assert_eq!(why_not_started(updates.confirm(&confirmation(""))), refusal);
        assert_eq!(updates.status(&operation()), Err(refusal));
        assert_eq!(asked.counts(), [3, 0, 0]);
    }
}

#[test]
fn a_confirmation_without_a_preview_is_invalid() {
    let (updates, _) = fake(HostUpdateAuthority::HostPerson, HostUpdateEvidence::NotKept);
    for preview in ["", "  "] {
        assert_eq!(
            why_not_started(updates.confirm(&confirmation(preview))),
            HostUpdateRefusal::InvalidConfirmation
        );
    }
}

/// No preview has a token, so none can be told stale: even right after a
/// verified candidate, every one is refused alike.
#[test]
fn a_confirmation_is_unsupported_however_fresh_its_preview() {
    let (updates, _) = fake(HostUpdateAuthority::HostPerson, HostUpdateEvidence::NotKept);
    let Ok(HostUpdatePreview::CandidateVerified(summary)) = updates.preview(&candidate()) else {
        panic!("the fake verifier accepts");
    };
    for preview in [summary.digest.as_str(), "stale", "never-issued"] {
        assert_eq!(
            why_not_started(updates.confirm(&confirmation(preview))),
            HostUpdateRefusal::Unsupported {
                missing: CONFIRM_LACKS
            }
        );
    }
}

#[test]
fn a_repeated_confirmation_starts_nothing_either_time() {
    let (updates, asked) = fake(HostUpdateAuthority::HostPerson, HostUpdateEvidence::Begun);
    let first = updates.confirm(&confirmation("p-1"));
    let second = updates.confirm(&confirmation("p-1"));
    assert_eq!(first, second);
    assert_eq!(
        why_not_started(second),
        HostUpdateRefusal::Unsupported {
            missing: CONFIRM_LACKS
        }
    );
    // Who asks is checked each time, and nothing else of the host is used.
    assert_eq!(asked.counts(), [2, 0, 0]);
}

#[test]
fn reconciliation_without_receipts_reports_only_missing_receipts() {
    assert_eq!(
        reconcile(HostUpdateEvidence::NotKept),
        Err(HostUpdateRefusal::Unsupported {
            missing: &[HostUpdateMissing::Receipts],
        })
    );
}

/// The device lost the answer to its confirmation, and asks a bridge that
/// started again.
#[test]
fn a_device_that_comes_back_is_told_only_what_the_records_show() {
    let unsupported = Err(HostUpdateRefusal::Unsupported {
        missing: &[HostUpdateMissing::Receipts],
    });
    for (evidence, told) in [
        (HostUpdateEvidence::NotKept, unsupported),
        (
            HostUpdateEvidence::Unreadable,
            Ok(HostUpdateStatus::Unknown),
        ),
        (HostUpdateEvidence::NoRecord, Ok(HostUpdateStatus::Unknown)),
        (HostUpdateEvidence::Begun, Ok(HostUpdateStatus::Unknown)),
        (
            HostUpdateEvidence::Unsettled,
            Ok(HostUpdateStatus::Interrupted),
        ),
    ] {
        let (before, _) = fake(HostUpdateAuthority::HostPerson, evidence);
        let _ = before.confirm(&confirmation("p-1"));
        drop(before);
        let (after, asked) = fake(HostUpdateAuthority::HostPerson, evidence);
        assert_eq!(after.status(&operation()), told, "{evidence:?}");
        assert_eq!(after.status(&operation()), told, "{evidence:?}");
        assert_eq!(asked.counts(), [2, 0, 2]);
    }
}

#[test]
fn a_verified_candidate_is_summed_up_as_its_offer_builds_and_digest() {
    let (updates, asked) = fake(HostUpdateAuthority::HostPerson, HostUpdateEvidence::NotKept);
    assert_eq!(
        updates.preview(&candidate()),
        Ok(HostUpdatePreview::CandidateVerified(HostUpdateSummary {
            offer: Offered::Dev,
            builds: BUILDS,
            digest: "ab".repeat(32),
            provenance: CheckedProvenance::fixture(Track::Dev),
        }))
    );
    assert_eq!(asked.counts(), [1, 1, 0]);
}

#[test]
fn macos_is_unsupported_before_the_verifier_is_asked() {
    assert_eq!(
        check_on(Os::MacOs, &candidate(), |_| panic!("the verifier ran")),
        Err(HostUpdateRefusal::Unsupported {
            missing: &[HostUpdateMissing::Platform]
        })
    );
}

/// The production verifier itself. Which refusal depends on whether this test
/// program carries a workflow mark.
#[test]
fn the_production_verifier_refuses_bytes_that_are_no_build() {
    let checked = check_candidate(&candidate());
    match Os::current() {
        Os::Linux => assert!(
            matches!(checked, Ok(HostUpdatePreview::CandidateRefused(_))),
            "{checked:?}"
        ),
        Os::MacOs => assert!(checked.is_err(), "{checked:?}"),
    }
}

#[test]
fn a_verifiers_refusal_keeps_its_reason_and_drops_the_hosts_text() {
    let text = || "/home/alice/secret".to_owned();
    for (refusal, reason) in [
        (Refusal::Unmarked, HostUpdateCandidateRefusal::HostUnmarked),
        (
            Refusal::SelectionMismatch {
                selected: SelectedTrack::Release,
                offer: Track::Dev,
            },
            HostUpdateCandidateRefusal::OtherTrack,
        ),
        (
            Refusal::WrongSource {
                field: "requirements",
                expected: text(),
                found: text(),
            },
            HostUpdateCandidateRefusal::WrongSource,
        ),
        (
            Refusal::ProvenanceRejected,
            HostUpdateCandidateRefusal::Provenance,
        ),
        (
            Refusal::UnsupportedArchive,
            HostUpdateCandidateRefusal::UnsupportedBuild,
        ),
        (
            Refusal::MalformedArchive,
            HostUpdateCandidateRefusal::MalformedArchive,
        ),
        (Refusal::NotNewer, HostUpdateCandidateRefusal::NotNewer),
        (
            Refusal::JournalUnreadable { reason: text() },
            HostUpdateCandidateRefusal::Unexpected,
        ),
    ] {
        let checked = check_on(Os::Linux, &candidate(), |_| Err(refusal));
        assert_eq!(checked, Ok(HostUpdatePreview::CandidateRefused(reason)));
    }
}

/// The verifier copies what it is given, so it is not given this.
#[test]
fn oversized_bytes_are_refused_before_the_verifier_copies_them() {
    let zeros = |len: usize| vec![0; len].into_boxed_slice();
    let mut archive = candidate();
    archive.candidate.archive = zeros(ARCHIVE_LIMIT + 1);
    let mut provenance = candidate();
    provenance.candidate.provenance = zeros(PROVENANCE_LIMIT + 1);
    for (oversized, reason) in [
        (archive, HostUpdateCandidateRefusal::MalformedArchive),
        (provenance, HostUpdateCandidateRefusal::Provenance),
    ] {
        assert_eq!(
            check_on(Os::Linux, &oversized, |_| panic!("the verifier ran")),
            Ok(HostUpdatePreview::CandidateRefused(reason))
        );
    }
}

#[test]
fn bytes_at_the_limits_reach_the_verifier() {
    let mut largest = candidate();
    largest.candidate.archive = vec![0; ARCHIVE_LIMIT].into_boxed_slice();
    largest.candidate.provenance = vec![0; PROVENANCE_LIMIT].into_boxed_slice();
    assert!(matches!(
        check_on(Os::Linux, &largest, |_| Ok((
            BUILDS,
            "ab".repeat(32),
            CheckedProvenance::fixture(Track::Dev)
        ))),
        Ok(HostUpdatePreview::CandidateVerified(_))
    ));
}

/// The selection is a real record in a temporary install. It is supported on
/// Linux alone.
#[cfg(target_os = "linux")]
mod selected_track {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    const RECORD: &str = "host-update-selection.json";

    /// An install with no selection stored, which means Release.
    fn install() -> (TempDir, Layout) {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), Permissions::from_mode(0o700)).unwrap();
        let layout = Layout::at(root.path());
        (root, layout)
    }

    fn select(layout: &Layout, track: SelectedTrack) -> Selection {
        selection::compare_and_set(layout, selection::read(layout).unwrap(), track).unwrap()
    }

    /// Every file of the install, by name, with its bytes.
    fn files(root: &TempDir) -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| (entry.file_name(), fs::read(entry.path()).unwrap()))
            .collect();
        files.sort();
        files
    }

    /// A mock verifier's acceptance: no archive is checked.
    fn mock_accepts(
        asked: &HostUpdateCandidate,
    ) -> Result<(Builds, String, CheckedProvenance), Refusal> {
        Ok((
            BUILDS,
            "ab".repeat(32),
            CheckedProvenance::fixture(asked.offer.track()),
        ))
    }

    #[test]
    fn a_mock_verifier_is_given_the_stored_track_and_the_exact_candidate() {
        for (track, offer) in [
            (SelectedTrack::Release, Offered::Release("v0.7.0".into())),
            (SelectedTrack::Dev, Offered::Dev),
        ] {
            let (root, layout) = install();
            let stored = select(&layout, track);
            assert_eq!(stored.track, track);
            let before = files(&root);
            let snapshot = SelectedTrackSnapshot::read(&layout).unwrap();
            assert_eq!(snapshot.selection(), stored);
            let sent = candidate().candidate;
            let bytes = sent.archive.as_ptr();
            let checked = snapshot.check_with(sent, offer.clone(), |asked| {
                assert_eq!(asked.selected, track);
                assert_eq!(asked.offer, offer);
                assert_eq!(asked.candidate, candidate().candidate);
                assert_eq!(asked.candidate.archive.as_ptr(), bytes, "copied");
                mock_accepts(asked)
            });
            assert_eq!(
                checked,
                Ok(SelectedTrackCheck {
                    selection: stored,
                    preview: HostUpdatePreview::CandidateVerified(HostUpdateSummary {
                        offer,
                        builds: BUILDS,
                        digest: "ab".repeat(32),
                        provenance: CheckedProvenance::fixture(track.track()),
                    }),
                })
            );
            assert_eq!(files(&root), before);
        }
    }

    #[test]
    fn a_mock_verifiers_refusal_of_the_other_track_is_kept() {
        let (_root, layout) = install();
        let snapshot = SelectedTrackSnapshot::read(&layout).unwrap();
        let selection = snapshot.selection();
        assert_eq!(selection.track, SelectedTrack::Release);
        assert_eq!(
            snapshot.check_with(candidate().candidate, Offered::Dev, |asked| {
                Err(Refusal::SelectionMismatch {
                    selected: asked.selected,
                    offer: Track::Dev,
                })
            }),
            Ok(SelectedTrackCheck {
                selection,
                preview: HostUpdatePreview::CandidateRefused(
                    HostUpdateCandidateRefusal::OtherTrack
                ),
            })
        );
    }

    /// The production verifier itself, over bytes that are no build. A test
    /// program without a workflow mark is refused for that, before the
    /// preflight; only with one does the preflight refuse the bytes.
    #[test]
    fn the_production_verifier_refuses_no_build_for_the_stored_track() {
        let (root, layout) = install();
        let selection = select(&layout, SelectedTrack::Dev);
        let before = files(&root);
        let reason = match crate::build::Build::this() {
            None => HostUpdateCandidateRefusal::HostUnmarked,
            Some(_) => HostUpdateCandidateRefusal::MalformedArchive,
        };
        assert_eq!(
            SelectedTrackSnapshot::read(&layout)
                .unwrap()
                .check(candidate().candidate, Offered::Dev),
            Ok(SelectedTrackCheck {
                selection,
                preview: HostUpdatePreview::CandidateRefused(reason),
            })
        );
        assert_eq!(files(&root), before);
    }

    #[test]
    fn an_unreadable_selection_gives_no_snapshot_and_is_not_repaired() {
        let (root, layout) = install();
        select(&layout, SelectedTrack::Dev);
        fs::write(root.path().join(RECORD), b"{}").unwrap();
        let before = files(&root);
        assert_eq!(
            SelectedTrackSnapshot::read(&layout).unwrap_err(),
            SelectedTrackRefusal::SelectionUnread(SelectionError::Invalid)
        );
        assert_eq!(files(&root), before);

        let missing = Layout::at(root.path().join("missing"));
        assert_eq!(
            SelectedTrackSnapshot::read(&missing).unwrap_err(),
            SelectedTrackRefusal::SelectionUnread(SelectionError::Io)
        );
        assert!(!missing.data().exists());
    }

    /// Changed while the offer is sought, or while the verifier runs, and
    /// changed back: the track alone would not tell.
    #[test]
    fn a_selection_changed_since_the_snapshot_drops_an_accepted_candidate() {
        for back in [false, true] {
            let change = |layout: &Layout| {
                select(layout, SelectedTrack::Release);
                if back {
                    select(layout, SelectedTrack::Dev);
                }
            };
            for during in [false, true] {
                let (_root, layout) = install();
                select(&layout, SelectedTrack::Dev);
                let snapshot = SelectedTrackSnapshot::read(&layout).unwrap();
                if !during {
                    change(&layout);
                }
                let checked = snapshot.check_with(candidate().candidate, Offered::Dev, |asked| {
                    if during {
                        change(&layout);
                    }
                    mock_accepts(asked)
                });
                assert_eq!(
                    checked,
                    Err(SelectedTrackRefusal::SelectionChanged),
                    "back: {back}, during: {during}"
                );
            }
        }
    }

    #[test]
    fn a_selection_unreadable_after_the_check_drops_an_accepted_candidate() {
        let (root, layout) = install();
        select(&layout, SelectedTrack::Dev);
        let snapshot = SelectedTrackSnapshot::read(&layout).unwrap();
        let checked = snapshot.check_with(candidate().candidate, Offered::Dev, |asked| {
            fs::write(root.path().join(RECORD), b"{").unwrap();
            mock_accepts(asked)
        });
        assert_eq!(
            checked,
            Err(SelectedTrackRefusal::SelectionUnread(
                SelectionError::Invalid
            ))
        );
    }
}

/// The module's code, comments aside, names nothing that runs an update,
/// changes the selected track, or reaches a service, a program, the network
/// or the bridge's server. The one file it reads is the selection's, through
/// its own module. A guard against wiring it by accident, not a proof.
#[test]
fn the_code_names_no_way_to_run_an_update() {
    let code: String = include_str!("../host_updates.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert!(code.contains("ProductionVerifier::new"));
    for name in [
        "update::host",
        "coordinator::run",
        "adapters",
        "Installer",
        "Services",
        "Journal,",
        "service::",
        "server",
        "std::process",
        "std::fs",
        "std::net",
        "std::thread",
        "Serialize",
        "compare_and_set",
    ] {
        assert!(!code.contains(name), "{name}");
    }
}
