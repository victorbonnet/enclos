//! `host.update.verified_preview`: either preview, with what was verified of
//! the offered archive. As in the track tests, the paired device, the stored
//! selection, the gates, the token and the reply are real, and the verifier's
//! answer and the interruption reading are given. The two `signed_` tests
//! next to these run the production verifier over a signed Dev build.

use super::super::connection_end_tests::{PERSON, connect_with, error_of};
use super::track_tests::{Hosted, OTHER, found, hosted, newest, verified};
use super::*;

const DECLARED: Capability = Capability::HostUpdateVerifiedPreviewV1;

fn id(text: &str) -> MessageId {
    MessageId::new(text).unwrap()
}

fn followed(
    test: &Hosted,
    of: &str,
    shape: Shape,
    prepare: impl FnOnce(&Layout) -> Result<Outcome, Refusal>,
) -> PreviewResponse {
    let caller = (&test.store, &test.device, PERSON);
    test.bridge
        .hub
        .preview_as(caller, id(of), Os::Linux, shape, prepare)
}

fn named(
    test: &Hosted,
    of: &str,
    shape: Shape,
    track: Track,
    prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
) -> PreviewResponse {
    let caller = (&test.store, &test.device, PERSON);
    test.bridge
        .hub
        .track_preview_as(caller, id(of), Os::Linux, track, shape, prepare)
}

fn archive(track: Track) -> VerifiedArchive {
    VerifiedArchive {
        sha256: "a".repeat(64),
        commit: "a".repeat(40),
        workflow: track,
        platform: Platform::LinuxX86_64,
    }
}

fn offered(response: PreviewResponse) -> VerifiedPreviewed {
    match response.into_wire() {
        ToDevice::HostUpdateVerifiedPreviewed(body) => body,
        other => panic!("no verified preview: {other:?}"),
    }
}

#[test]
fn a_verified_preview_of_the_followed_track_confirms_as_the_earlier_one_does() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    let prepared = |_: &Layout| super::tests::prepared(selected, 9, true);
    let ToDevice::HostUpdatePreviewed(earlier) =
        followed(&test, "q-1", Shape::V1, prepared).into_wire()
    else {
        panic!("no preview");
    };
    let body = offered(followed(&test, "q-2", Shape::Verified, prepared));
    let confirm = body.confirm.clone().unwrap();
    assert_ne!(confirm.preview, earlier.preview);
    assert_eq!(
        body,
        VerifiedPreviewed {
            of: id("q-2"),
            target: Target::Followed,
            track: Track::Dev,
            tag: earlier.tag,
            installed: earlier.installed,
            offered: earlier.offered,
            interrupts: earlier.interrupts,
            archive: archive(Track::Dev),
            confirm: Some(Confirmation {
                preview: confirm.preview.clone(),
                expires_in: 300,
            }),
        }
    );
    {
        // What was shown is what the token is bound to.
        let slot = test.bridge.hub.host_preview.lock().unwrap();
        let held = slot.as_ref().unwrap();
        assert_eq!(held.token, confirm.preview);
        assert_eq!(held.binding.digest, body.archive.sha256);
        assert_eq!(held.binding.provenance.commit, body.archive.commit);
        assert_eq!(held.binding.tag, body.tag);
        assert_eq!(held.binding.offered, body.offered);
    }

    let launches = std::cell::Cell::new(0);
    let spend = |token: &Preview, digest: &str| {
        test.bridge.hub.confirm_with(
            (&test.store, &test.device, PERSON),
            &id("op"),
            token,
            |layout| {
                let Outcome::Offer(mut binding) = prepared(layout)? else {
                    panic!("no offer");
                };
                binding.digest = digest.to_owned();
                Ok((Outcome::Offer(binding), ()))
            },
            |_, _, ()| {
                launches.set(launches.get() + 1);
                Ok(())
            },
        )
    };
    let (same, other) = ("a".repeat(64), "b".repeat(64));
    // The earlier preview is stale, and does not spend the one held.
    assert!(spend(&earlier.preview, &same).is_err());
    // Another archive than the one shown is not installed.
    assert!(spend(&confirm.preview, &other).is_err());
    assert!(spend(&confirm.preview, &same).is_err());
    assert_eq!(launches.get(), 0);
    let fresh = offered(followed(&test, "q-3", Shape::Verified, prepared));
    let token = fresh.confirm.unwrap().preview;
    assert!(spend(&token, &same).is_ok());
    assert!(spend(&token, &same).is_err());
    assert_eq!(launches.get(), 1);
}

#[test]
fn a_verified_preview_of_a_named_track_gives_facts_and_nothing_to_confirm() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    for (n, (track, target)) in [(Track::Release, Target::Release), (Track::Dev, Target::Dev)]
        .into_iter()
        .enumerate()
    {
        let earlier = followed(&test, "q", Shape::Verified, |_| {
            super::tests::prepared(selected, 9, true)
        });
        let token = offered(earlier).confirm.unwrap().preview;
        let before = test.files();
        // Each answer names the request it is for.
        let of = format!("t-{n}");
        let body = offered(named(&test, &of, Shape::Verified, track, |_, asked| {
            found(asked)
        }));
        let (tag, workflow) = match track {
            Track::Release => ("v0.9.0", "release"),
            Track::Dev => ("dev-9", "dev"),
        };
        assert_eq!(body.target, target);
        assert_eq!(
            serde_json::to_string(&ToDevice::HostUpdateVerifiedPreviewed(body)).unwrap(),
            format!(
                r#"{{"type":"host.update.verified_previewed","of":"{of}","target":"{workflow}","track":"{workflow}","tag":"{tag}","installed":7,"offered":9,"interrupts":{{"bridge":true,"sandboxes":[]}},"archive":{{"sha256":"{}","commit":"{}","workflow":"{workflow}","platform":"x86_64-unknown-linux-musl"}}}}"#,
                "a".repeat(64),
                "a".repeat(40),
            )
        );
        assert!(test.holds_no_token());
        let confirmed = test.bridge.hub.confirm_with::<()>(
            (&test.store, &test.device, PERSON),
            &id("op"),
            &token,
            |_| panic!("a lookup ran"),
            |_, _, ()| panic!("an update was launched"),
        );
        assert_eq!(confirmed.unwrap_err().0, ErrorCode::Conflict);
        assert_eq!(test.files(), before);
    }
}

/// Without a build that was verified and is of the track asked for, the
/// answer is the one a v1 device gets, which has no room for a fact of an
/// archive.
#[test]
fn without_a_verified_offer_no_archive_fact_is_sent() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    let refused = |reason| ToDevice::HostUpdatePreviewRefused {
        of: id("q"),
        reason,
    };
    let interrupts = || {
        Some(Interrupts {
            bridge: true,
            sandboxes: vec![],
        })
    };
    let candidate = HostUpdatePreview::CandidateRefused;
    let checked = |track, change: &dyn Fn(&mut host_updates::HostUpdateSummary)| {
        let mut preview = verified(newest(track).0);
        let HostUpdatePreview::CandidateVerified(summary) = &mut preview else {
            unreachable!()
        };
        change(summary);
        preview
    };
    let dev = SelectedTrack::Dev;
    for (what, tag, checked, reason) in [
        (
            "provenance rejected",
            "dev-9",
            candidate(HostUpdateCandidateRefusal::Provenance),
            Refusal::BuildRefused,
        ),
        (
            "malformed archive",
            "dev-9",
            candidate(HostUpdateCandidateRefusal::MalformedArchive),
            Refusal::BuildRefused,
        ),
        (
            "another platform",
            "dev-9",
            candidate(HostUpdateCandidateRefusal::UnsupportedBuild),
            Refusal::BuildRefused,
        ),
        (
            "another track's offer",
            "dev-9",
            verified(newest(SelectedTrack::Release).0),
            Refusal::PublicationInvalid,
        ),
        (
            "another build's tag",
            "dev-10",
            checked(dev, &|_| {}),
            Refusal::PublicationInvalid,
        ),
        (
            "another workflow",
            "dev-9",
            checked(dev, &|s| {
                s.provenance.workflow = crate::build::Track::Release
            }),
            Refusal::PublicationInvalid,
        ),
        // A verifier gives none of these; were it to, nothing is sent.
        (
            "a malformed digest",
            "dev-9",
            checked(dev, &|s| s.digest = "A".repeat(64)),
            Refusal::Internal,
        ),
        (
            "a malformed commit",
            "dev-9",
            checked(dev, &|s| s.provenance.commit.push('a')),
            Refusal::Internal,
        ),
        (
            "a platform without paired updates",
            "dev-9",
            checked(dev, &|s| {
                s.provenance.target = "aarch64-apple-darwin".into()
            }),
            Refusal::Internal,
        ),
    ] {
        let response = named(&test, "q", Shape::Verified, Track::Dev, |_, asked| {
            establish(asked, 7, tag.into(), checked.clone(), interrupts)
        });
        assert_eq!(response.verification, PreviewVerification::Unavailable);
        assert_eq!(response.into_wire(), refused(reason), "named: {what}");
        let response = followed(&test, "q", Shape::Verified, |_| {
            finish(selected, 7, tag.into(), checked, interrupts)
        });
        assert_eq!(response.verification, PreviewVerification::Unavailable);
        assert_eq!(response.into_wire(), refused(reason), "followed: {what}");
        assert!(test.holds_no_token(), "{what}");
    }

    let not_newer = || candidate(HostUpdateCandidateRefusal::NotNewer);
    let up_to_date = ToDevice::HostUpdateUpToDate(UpToDate {
        of: id("q"),
        track: Track::Dev,
        installed: 9,
        newest: "dev-9".into(),
    });
    let response = named(&test, "q", Shape::Verified, Track::Dev, |_, asked| {
        establish(asked, 9, "dev-9".into(), not_newer(), || None)
    });
    assert_eq!(response.into_wire(), up_to_date);
    let response = followed(&test, "q", Shape::Verified, |_| {
        finish(selected, 9, "dev-9".into(), not_newer(), || None)
    });
    assert_eq!(response.into_wire(), up_to_date);

    // Whole facts of the other track, and a choice changed meanwhile.
    let response = named(&test, "q", Shape::Verified, Track::Dev, |_, _| {
        found(SelectedTrack::Release)
    });
    assert_eq!(response.into_wire(), refused(Refusal::Internal));
    let response = followed(&test, "q", Shape::Verified, |_| {
        test.select(SelectedTrack::Release);
        super::tests::prepared(selected, 9, true)
    });
    assert_eq!(response.into_wire(), refused(Refusal::SelectionChanged));
    assert!(test.holds_no_token());
}

#[test]
fn an_answer_that_would_not_fit_is_refused_and_leaves_no_token() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    // Room for the v1 reply, and not for the archive's facts too.
    let prepared = |_: &Layout| {
        finish(selected, 7, "dev-9".into(), verified(Offered::Dev), || {
            Some(Interrupts {
                bridge: true,
                sandboxes: vec![
                    enclos_protocol::device::host_update_v1::InterruptedSandbox {
                        sandbox: "a".repeat(65_100),
                        services: 1,
                        activity: None,
                    },
                ],
            })
        })
    };
    assert!(matches!(
        followed(&test, "q", Shape::V1, prepared).into_wire(),
        ToDevice::HostUpdatePreviewed(_)
    ));
    assert!(!test.holds_no_token());
    assert_eq!(
        followed(&test, "q", Shape::Verified, prepared).into_wire(),
        ToDevice::HostUpdatePreviewRefused {
            of: id("q"),
            reason: Refusal::ImpactUnavailable,
        }
    );
    assert!(test.holds_no_token());
}

#[test]
fn the_capability_is_announced_only_to_a_device_that_names_it() {
    let earlier = ["host.update", "host.update.track_preview"];
    assert_eq!(capabilities(&[]), earlier);
    assert_eq!(
        capabilities(&[Capability::Pause, Capability::Unknown]),
        earlier
    );
    let both = capabilities(&[Capability::Pause, DECLARED]);
    assert_eq!(both[..2], earlier);
    assert_eq!(both[2..], ["host.update.verified_preview.v1"]);
}

/// Over a connection, through the production path. A test build carries no
/// workflow mark, so what it says of itself is that it has none.
#[test]
fn a_connection_that_did_not_negotiate_it_gets_no_verified_preview() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    let earlier = followed(&test, "q", Shape::V1, |_| {
        super::tests::prepared(selected, 9, true)
    });
    assert!(matches!(
        earlier.into_wire(),
        ToDevice::HostUpdatePreviewed(_)
    ));
    let before = test.files();
    let ask = |id: &str, target: &str| {
        format!(
            r#"{{"v":1,"id":"{id}","type":"host.update.verified_preview","target":"{target}"}}"#
        )
    };

    let (mut device, _) = connect_with(&test.bridge, &test.phone, PERSON, vec![]);
    for target in ["followed", "release", "dev"] {
        device.send_raw(ask("r-1", target).as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Unsupported, Some("r-1".to_owned())),
            "{target}"
        );
    }
    // Nothing ran: the token of the earlier preview is still there.
    assert!(!test.holds_no_token());
    drop(device);

    let reason = match crate::build::Build::this() {
        None => Refusal::UnmarkedBuild,
        // No configuration file here says that lookups are allowed.
        Some(_) => Refusal::HostNotReady,
    };
    let (mut device, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![DECLARED]);
    // This host cannot update, so it announces none of the three.
    let Some(ToDevice::Authenticated { capabilities, .. }) = first else {
        panic!("not authenticated: {first:?}");
    };
    assert!(!capabilities.iter().any(|c| c.starts_with("host.update")));
    for (id_, target) in [("r-2", "followed"), ("r-3", "release"), ("r-4", "dev")] {
        device.send_raw(ask(id_, target).as_bytes());
        assert_eq!(
            device.receive(),
            Some(ToDevice::HostUpdatePreviewRefused {
                of: id(id_),
                reason
            }),
            "{target}"
        );
    }
    assert!(test.holds_no_token());
    device.send_raw(ask("r-5", "nightly").as_bytes());
    assert_eq!(
        error_of(device.receive()),
        (ErrorCode::BadMessage, Some("r-5".to_owned()))
    );
    // Naming the capability gives no authority.
    test.store.set_host(OTHER).unwrap();
    for target in ["followed", "release", "dev"] {
        device.send_raw(ask("r-6", target).as_bytes());
        assert_eq!(
            device.receive(),
            Some(ToDevice::HostUpdatePreviewRefused {
                of: id("r-6"),
                reason: Refusal::NotAllowed,
            }),
            "{target}"
        );
    }
    assert_eq!(test.files(), before);
}
