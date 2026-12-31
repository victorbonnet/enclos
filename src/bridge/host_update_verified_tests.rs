//! `host.update.verified_preview`: either preview, with what was verified of
//! the offered archive. As in the track tests, the paired device, the stored
//! selection, the gates, the token and the reply are real, and the verifier's
//! answer and the interruption reading are given. The two `signed_` tests
//! next to these run the production verifier over a signed Dev build.

use super::super::connection_end_tests::{PERSON, PhoneLink, connect_with, error_of, paired_as};
use super::track_tests::{self, Hosted, OTHER, found, newest, verified};
use super::*;
use std::os::unix::fs::PermissionsExt;

const DECLARED: Capability = Capability::HostUpdateVerifiedPreviewV1;

/// Gives this machine's part of the readiness. The update journal is read.
fn platform(test: &Hosted, ready: bool) {
    *test.bridge.hub.host_update_platform.lock().unwrap() = Some(ready);
}

/// A host whose machine is ready for an update.
fn hosted() -> Hosted {
    let test = track_tests::hosted();
    platform(&test, true);
    test
}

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

#[test]
fn readiness_lost_while_the_build_is_checked_leaves_no_fact_and_no_token() {
    let test = hosted();
    let selected = test.select(SelectedTrack::Dev);
    let refused = |reason| ToDevice::HostUpdatePreviewRefused {
        of: id("q"),
        reason,
    };
    let up_to_date = |selection| Outcome::Current {
        selection,
        installed: 9,
        tag: "dev-9".into(),
    };
    let not_newer = || HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer);
    for current in [false, true] {
        platform(&test, true);
        let response = followed(&test, "q", Shape::Verified, |_| {
            platform(&test, false);
            if current {
                return Ok(up_to_date(selected));
            }
            super::tests::prepared(selected, 9, true)
        });
        assert_eq!(response.verification, PreviewVerification::Unavailable);
        assert_eq!(response.into_wire(), refused(Refusal::HostNotReady));
        assert!(test.holds_no_token());

        platform(&test, true);
        let response = named(&test, "q", Shape::Verified, Track::Dev, |_, asked| {
            platform(&test, false);
            if current {
                return establish(asked, 9, "dev-9".into(), not_newer(), || None);
            }
            found(asked)
        });
        assert_eq!(response.verification, PreviewVerification::Unavailable);
        assert_eq!(response.into_wire(), refused(Refusal::HostNotReady));
    }

    // What the lookup itself found wrong is still what is said.
    platform(&test, true);
    let response = followed(&test, "q", Shape::Verified, |_| {
        platform(&test, false);
        super::tests::prepared(selected, 9, false)
    });
    assert_eq!(response.into_wire(), refused(Refusal::ImpactUnavailable));

    // Someone who may no longer ask is not told how the host is.
    platform(&test, true);
    let response = followed(&test, "q", Shape::Verified, |_| {
        platform(&test, false);
        test.store.set_host(OTHER).unwrap();
        super::tests::prepared(selected, 9, true)
    });
    assert_eq!(response.into_wire(), refused(Refusal::NotAllowed));
    test.store.set_host(PERSON).unwrap();

    // The earlier previews keep their own gates, and a host that is ready
    // again answers.
    let prepared = |_: &Layout| super::tests::prepared(selected, 9, true);
    assert!(matches!(
        followed(&test, "q", Shape::V1, prepared).into_wire(),
        ToDevice::HostUpdatePreviewed(_)
    ));
    platform(&test, true);
    let body = offered(followed(&test, "q", Shape::Verified, prepared));
    assert_eq!(held(&test), body.confirm.map(|confirm| confirm.preview));
}

const TARGETS: [&str; 3] = ["followed", "release", "dev"];

fn request(id: &str, target: &str) -> String {
    format!(r#"{{"v":1,"id":"{id}","type":"host.update.verified_preview","target":"{target}"}}"#)
}

/// The host update words of the `authenticated` that opened a connection.
#[track_caller]
fn announced(first: Option<ToDevice>) -> Vec<String> {
    let Some(ToDevice::Authenticated { capabilities, .. }) = first else {
        panic!("not authenticated: {first:?}");
    };
    capabilities
        .into_iter()
        .filter(|word| word.starts_with("host.update"))
        .collect()
}

/// Every target is answered `unsupported`, by the request's ID.
#[track_caller]
fn assert_unsupported(device: &mut PhoneLink, of: &str) {
    for target in TARGETS {
        device.send_raw(request(of, target).as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::Unsupported, Some(of.to_owned())),
            "{target}"
        );
    }
}

/// Every target is refused for `reason`, by the request's ID.
#[track_caller]
fn assert_refused(device: &mut PhoneLink, of: &str, reason: Refusal) {
    for target in TARGETS {
        device.send_raw(request(of, target).as_bytes());
        assert_eq!(
            device.receive(),
            Some(ToDevice::HostUpdatePreviewRefused { of: id(of), reason }),
            "{target}"
        );
    }
}

/// What a request that passed every gate is told here, where the lookup is
/// the production one: a test build carries no workflow mark, so what it
/// says of itself is that it has none.
fn reached_the_lookup() -> Refusal {
    match crate::build::Build::this() {
        None => Refusal::UnmarkedBuild,
        // No configuration file here says that lookups are allowed.
        Some(_) => Refusal::HostNotReady,
    }
}

/// The token of an earlier preview, as the hub holds it now.
fn held(test: &Hosted) -> Option<Preview> {
    let slot = test.bridge.hub.host_preview.lock().unwrap();
    slot.as_ref().map(|held| held.token.clone())
}

fn hold_a_token(test: &Hosted) -> Option<Preview> {
    let selected = test.select(SelectedTrack::Dev);
    let earlier = followed(test, "q", Shape::V1, |_| {
        super::tests::prepared(selected, 9, true)
    });
    let ToDevice::HostUpdatePreviewed(earlier) = earlier.into_wire() else {
        panic!("no preview");
    };
    Some(earlier.preview)
}

/// Over a connection, through the production path, which finds that this
/// host cannot update.
#[test]
fn a_connection_that_did_not_negotiate_it_gets_no_verified_preview() {
    let test = track_tests::hosted();
    let token = hold_a_token(&test);
    let before = test.files();
    // Naming the word is not enough: this host announces none of the three.
    for declared in [vec![], vec![DECLARED]] {
        let (mut device, first) = connect_with(&test.bridge, &test.phone, PERSON, declared);
        assert_eq!(announced(first), Vec::<String>::new());
        assert_unsupported(&mut device, "r-1");
        device.send_raw(request("r-2", "nightly").as_bytes());
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("r-2".to_owned()))
        );
        // Nothing ran: the token of the earlier preview is still there.
        assert_eq!(held(&test), token);
    }
    assert_eq!(test.files(), before);
}

#[test]
fn a_host_that_becomes_ready_is_negotiated_with_by_the_next_connection_alone() {
    let test = track_tests::hosted();
    let token = hold_a_token(&test);
    platform(&test, false);
    let (mut old, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![DECLARED]);
    assert_eq!(announced(first), Vec::<String>::new());

    platform(&test, true);
    assert_unsupported(&mut old, "o-1");
    let (mut new, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![DECLARED]);
    assert_eq!(announced(first), capabilities(&[DECLARED]));
    // The same device's newer connection changes nothing for this one.
    assert_unsupported(&mut old, "o-2");
    assert_eq!(held(&test), token);

    assert_refused(&mut new, "n-1", reached_the_lookup());
    assert!(test.holds_no_token());
}

#[test]
fn a_negotiated_connection_is_refused_while_the_host_is_not_ready() {
    let test = track_tests::hosted();
    platform(&test, true);
    let (mut device, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![DECLARED]);
    assert_eq!(announced(first), capabilities(&[DECLARED]));
    assert_refused(&mut device, "n-1", reached_the_lookup());

    // Refused, not `unsupported`: what was negotiated does not change.
    platform(&test, false);
    hold_a_token(&test);
    assert_refused(&mut device, "n-2", Refusal::HostNotReady);
    assert!(test.holds_no_token());

    platform(&test, true);
    assert_refused(&mut device, "n-3", reached_the_lookup());

    // An update journal that cannot be read is no readiness either.
    let root = crate::service::writer_lock::candidate_dir(test.layout().data());
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = root.join("host-update.json");
    std::fs::write(&journal, b"unreadable transaction").unwrap();
    assert_refused(&mut device, "n-4", Refusal::HostNotReady);
    std::fs::remove_file(journal).unwrap();
    assert_refused(&mut device, "n-5", reached_the_lookup());
}

/// What was negotiated gives no authority: it is read at each request.
#[test]
fn a_negotiated_connection_is_refused_once_its_authority_is_gone() {
    let test = hosted();
    let (mut device, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![DECLARED]);
    assert_eq!(announced(first), capabilities(&[DECLARED]));
    let token = hold_a_token(&test);

    test.store.set_host(OTHER).unwrap();
    assert_refused(&mut device, "a-1", Refusal::NotAllowed);
    test.store.set_host(PERSON).unwrap();

    // Paired again with another device key.
    let set = |column: &str, key: &[u8]| {
        let sql = format!("UPDATE devices SET {column} = ?1 WHERE id = ?2");
        let values = rusqlite::params![key, test.phone.id];
        assert_eq!(test.store.db.execute(&sql, values).unwrap(), 1);
    };
    set("device_key", &[9; 65]);
    assert_refused(&mut device, "a-2", Refusal::NotAllowed);
    set("device_key", &test.device.device_key);
    assert_eq!(held(&test), token);
    assert_refused(&mut device, "a-3", reached_the_lookup());

    // The rest is asked without a connection: the bridge ends one whose
    // noise key is no longer paired, or whose store cannot be read.
    let token = hold_a_token(&test);
    let assert_answered = |reason| {
        for target in [Target::Followed, Target::Release, Target::Dev] {
            let caller = (&test.store, &test.device, PERSON);
            let hub = &test.bridge.hub;
            assert_eq!(
                hub.host_update_verified_preview(caller, id("a-4"), target, true),
                ToDevice::HostUpdatePreviewRefused {
                    of: id("a-4"),
                    reason,
                }
            );
        }
        assert_eq!(held(&test), token);
    };
    set("noise_key", &[9; 32]);
    assert_eq!(device.receive(), None);
    assert_answered(Refusal::NotAllowed);
    set("noise_key", &test.device.noise_key);
    test.store.db.execute("DROP TABLE settings", []).unwrap();
    assert_answered(Refusal::AuthorityUnavailable);
}

/// On a host that is ready, so that only who asks and what they named differ.
#[test]
fn naming_the_word_negotiates_nothing_for_a_device_it_is_not_announced_to() {
    let test = track_tests::hosted();
    let token = hold_a_token(&test);
    platform(&test, true);

    let (mut device, first) = connect_with(&test.bridge, &test.phone, PERSON, vec![]);
    assert_eq!(announced(first), capabilities(&[]));
    assert_unsupported(&mut device, "h-1");

    *test.bridge.whois_login.lock().unwrap() = OTHER.to_owned();
    let guest = paired_as(&test.bridge, "n-pixel", OTHER);
    let (mut device, first) = connect_with(&test.bridge, &guest, OTHER, vec![DECLARED]);
    assert_eq!(announced(first), Vec::<String>::new());
    assert_unsupported(&mut device, "g-1");
    // Nor once they are the host's person: that takes a new connection.
    test.store.set_host(OTHER).unwrap();
    assert_unsupported(&mut device, "g-2");
    assert_eq!(held(&test), token);
}
