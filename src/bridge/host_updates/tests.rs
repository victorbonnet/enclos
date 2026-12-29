//! Every host here is a fake, apart from [`HostUpdates::unwired`] and one run
//! of the production verifier over bytes in memory.

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::build::Track;
use crate::update::coordinator::SourceRequirements;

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
        check_on(Os::Linux, candidate, |_| Ok((BUILDS, "ab".repeat(32))))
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
            missing: STATUS_LACKS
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
            assert_eq!(answer_preview_on(os, authority), refusal, "{os:?}");
        }
    }
    for (os, missing) in [
        (Os::Linux, ASKED_PREVIEW_LACKS),
        (Os::MacOs, &[HostUpdateMissing::Platform][..]),
    ] {
        assert_eq!(
            answer_preview_on(os, HostUpdateAuthority::HostPerson),
            HostUpdateRefusal::Unsupported { missing }
        );
    }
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

/// The device lost the answer to its confirmation, and asks a bridge that
/// started again.
#[test]
fn a_device_that_comes_back_is_told_only_what_the_records_show() {
    let unsupported = Err(HostUpdateRefusal::Unsupported {
        missing: STATUS_LACKS,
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

/// The module's code, comments aside, names nothing that runs an update or
/// reaches a service, a program, a file or the bridge's server. A guard
/// against wiring it by accident, not a proof.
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
    ] {
        assert!(!code.contains(name), "{name}");
    }
}
