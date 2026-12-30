//! `host.update.track_preview`: the preview of a track a device names. The
//! paired device, the stored selection, the gates and the reply are real.
//! Which parts of the lookup are given is said at each test. Nothing here
//! shows a real host, its services or an update.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::super::connection_end_tests::{
    Bridge, PERSON, Phone, bridge, connect_with, error_of, paired,
};
use super::*;
use crate::bridge::host_updates::HostUpdateSummary;
use crate::update::coordinator::Builds;

pub(super) const OTHER: &str = "another@example.com";

pub(super) struct Hosted {
    folder: tempfile::TempDir,
    pub(super) bridge: Bridge,
    pub(super) phone: Phone,
    pub(super) store: Store,
    pub(super) device: Device,
}

pub(super) fn hosted() -> Hosted {
    let folder = tempfile::tempdir().unwrap();
    let bridge = bridge(folder.path());
    let phone = paired(&bridge, "n-pixel");
    let store = Store::open(&bridge.store).unwrap();
    store.set_host(PERSON).unwrap();
    let device = store.device(&phone.id).unwrap().unwrap();
    let data = bridge.hub.layout.data();
    std::fs::create_dir_all(data).unwrap();
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700)).unwrap();
    Hosted {
        folder,
        bridge,
        phone,
        store,
        device,
    }
}

impl Hosted {
    pub(super) fn layout(&self) -> &Layout {
        &self.bridge.hub.layout
    }

    pub(super) fn select(&self, track: SelectedTrack) -> Selection {
        let now = selection::read(self.layout()).unwrap();
        selection::compare_and_set(self.layout(), now, track).unwrap()
    }

    /// Every file and folder of the install, with each file's bytes.
    pub(super) fn files(&self) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn walk(folder: &Path, found: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                    found.insert(path, None);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    found.insert(path, Some(bytes));
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(&self.folder.path().join("enclos"), &mut found);
        found
    }

    fn ask(
        &self,
        track: Track,
        prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
    ) -> ToDevice {
        self.ask_on(Os::Linux, track, prepare)
    }

    fn ask_on(
        &self,
        os: Os,
        track: Track,
        prepare: impl FnOnce(&Layout, SelectedTrack) -> Result<Facts, Refusal>,
    ) -> ToDevice {
        self.bridge.hub.track_preview_with(
            (&self.store, &self.device, PERSON),
            of(),
            os,
            track,
            prepare,
        )
    }

    pub(super) fn holds_no_token(&self) -> bool {
        self.bridge.hub.host_preview.lock().unwrap().is_none()
    }
}

fn of() -> MessageId {
    MessageId::new("t-1").unwrap()
}

fn refused(reason: Refusal) -> ToDevice {
    ToDevice::HostUpdatePreviewRefused { of: of(), reason }
}

fn interrupts() -> Interrupts {
    Interrupts {
        bridge: true,
        sandboxes: vec![],
    }
}

pub(super) fn verified(offer: Offered) -> HostUpdatePreview {
    HostUpdatePreview::CandidateVerified(HostUpdateSummary {
        provenance: crate::build::archive::CheckedProvenance::fixture(offer.track()),
        offer,
        builds: Builds {
            installed: 7,
            candidate: 9,
        },
        digest: "a".repeat(64),
    })
}

/// The build of `track` a verifier accepted, with the tag it is found under.
pub(super) fn newest(track: SelectedTrack) -> (Offered, &'static str) {
    match track {
        SelectedTrack::Release => (Offered::Release("v0.9.0".into()), "v0.9.0"),
        SelectedTrack::Dev => (Offered::Dev, "dev-9"),
    }
}

pub(super) fn found(track: SelectedTrack) -> Result<Facts, Refusal> {
    let (offer, tag) = newest(track);
    establish(track, 7, tag.into(), verified(offer), || Some(interrupts()))
}

#[test]
fn track_provenance_stays_internal_and_requires_the_verified_workflow() {
    let test = hosted();
    let ask = |workflow| {
        test.bridge.hub.track_preview_response(
            (&test.store, &test.device, PERSON),
            of(),
            Os::Linux,
            Track::Release,
            |_, track| {
                let (offer, tag) = newest(track);
                let mut checked = verified(offer);
                let HostUpdatePreview::CandidateVerified(summary) = &mut checked else {
                    unreachable!()
                };
                summary.provenance.workflow = workflow;
                establish(track, 7, tag.into(), checked, || Some(interrupts()))
            },
        )
    };
    let response = ask(crate::build::Track::Release);
    assert_eq!(
        response.verification,
        PreviewVerification::ArchiveDigestAndSignedProvenanceChecked {
            digest: "a".repeat(64),
            provenance: CheckedProvenance::fixture(crate::build::Track::Release),
        }
    );
    assert_eq!(
        serde_json::to_string(&response.into_wire()).unwrap(),
        r#"{"type":"host.update.track_previewed","of":"t-1","track":"release","tag":"v0.9.0","installed":7,"offered":9,"interrupts":{"bridge":true,"sandboxes":[]}}"#
    );
    let wrong = ask(crate::build::Track::Dev);
    assert_eq!(wrong.verification, PreviewVerification::Unavailable);
    assert_eq!(wrong.into_wire(), refused(Refusal::PublicationInvalid));
    assert!(test.holds_no_token());
}

/// The verifier's answer and the interruption reading are given.
#[test]
fn the_track_named_is_answered_whatever_the_host_follows_and_nothing_changes() {
    let test = hosted();
    for stored in ["none", "release", "dev", "unreadable"] {
        match stored {
            "none" => {}
            "release" => {
                // Back from Dev, since Release alone would store no record.
                test.select(SelectedTrack::Dev);
                test.select(SelectedTrack::Release);
            }
            "dev" => {
                test.select(SelectedTrack::Dev);
            }
            _ => std::fs::write(test.layout().host_update_selection(), b"{}").unwrap(),
        }
        let before = test.files();
        assert_eq!(
            test.layout().host_update_selection().exists(),
            stored != "none"
        );
        for track in [Track::Release, Track::Dev] {
            let (asked, tag) = match track {
                Track::Release => (SelectedTrack::Release, "v0.9.0"),
                Track::Dev => (SelectedTrack::Dev, "dev-9"),
            };
            let reply = test.ask(track, |_, given| {
                assert_eq!(given, asked);
                found(given)
            });
            assert_eq!(
                reply,
                ToDevice::HostUpdateTrackPreviewed(TrackPreviewed {
                    of: of(),
                    track,
                    tag: tag.into(),
                    installed: 7,
                    offered: 9,
                    interrupts: interrupts(),
                }),
                "{stored}"
            );
            let not_newer =
                HostUpdatePreview::CandidateRefused(HostUpdateCandidateRefusal::NotNewer);
            assert_eq!(
                test.ask(track, |_, given| establish(
                    given,
                    9,
                    tag.into(),
                    not_newer,
                    || panic!("nothing to interrupt")
                )),
                ToDevice::HostUpdateUpToDate(UpToDate {
                    of: of(),
                    track,
                    installed: 9,
                    newest: tag.into(),
                }),
                "{stored}"
            );
            assert!(test.holds_no_token());
        }
        assert_eq!(test.files(), before, "{stored}");
    }
}

#[test]
fn facts_that_do_not_match_the_track_asked_for_are_refused() {
    let test = hosted();
    let before = test.files();
    for (track, asked, other) in [
        (Track::Release, SelectedTrack::Release, SelectedTrack::Dev),
        (Track::Dev, SelectedTrack::Dev, SelectedTrack::Release),
    ] {
        // Whole facts of the other track.
        assert_eq!(
            test.ask(track, |_, _| found(other)),
            refused(Refusal::Internal)
        );
        let (own, tag) = newest(asked);
        let (others, other_tag) = newest(other);
        let refusal = HostUpdatePreview::CandidateRefused;
        for (what, tag, installed, checked, impact, reason) in [
            (
                "the verifier accepted the other track's offer",
                tag,
                7,
                verified(others),
                Some(interrupts()),
                Refusal::PublicationInvalid,
            ),
            (
                "the tag is not the one checked",
                other_tag,
                7,
                verified(own.clone()),
                Some(interrupts()),
                Refusal::PublicationInvalid,
            ),
            (
                "another build runs than the one compared",
                tag,
                8,
                verified(own.clone()),
                Some(interrupts()),
                Refusal::PublicationInvalid,
            ),
            (
                "the verifier refused the track",
                tag,
                7,
                refusal(HostUpdateCandidateRefusal::OtherTrack),
                Some(interrupts()),
                Refusal::BuildRefused,
            ),
            (
                "the provenance was rejected",
                tag,
                7,
                refusal(HostUpdateCandidateRefusal::Provenance),
                Some(interrupts()),
                Refusal::BuildRefused,
            ),
            (
                "the services could not be read",
                tag,
                7,
                verified(own),
                None,
                Refusal::ImpactUnavailable,
            ),
        ] {
            assert_eq!(
                test.ask(track, |_, given| establish(
                    given,
                    installed,
                    tag.into(),
                    checked,
                    || impact
                )),
                refused(reason),
                "{track:?}: {what}"
            );
            assert!(test.holds_no_token());
        }
    }
    // The previous release, found under a tag the archive was not checked for.
    let stale = verified(Offered::Release("v0.8.0".into()));
    assert_eq!(
        test.ask(Track::Release, |_, given| establish(
            given,
            7,
            "v0.9.0".into(),
            stale,
            || Some(interrupts())
        )),
        refused(Refusal::PublicationInvalid)
    );
    assert_eq!(test.files(), before);
}

#[test]
fn a_track_preview_passes_the_gates_of_any_other_preview() {
    let test = hosted();
    let unasked = |_: &Layout, _: SelectedTrack| panic!("the lookup ran");
    assert_eq!(
        test.ask_on(Os::MacOs, Track::Dev, unasked),
        refused(Refusal::Unsupported)
    );
    {
        let _other = test.bridge.hub.host_preview.lock().unwrap();
        assert_eq!(test.ask(Track::Dev, unasked), refused(Refusal::Busy));
    }

    // An earlier update that is not settled.
    let root = crate::service::writer_lock::candidate_dir(test.layout().data());
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = root.join("host-update.json");
    std::fs::write(&journal, b"unreadable transaction").unwrap();
    assert_eq!(
        test.ask(Track::Dev, unasked),
        refused(Refusal::HostNotReady)
    );
    assert_eq!(std::fs::read(&journal).unwrap(), b"unreadable transaction");
    std::fs::remove_file(journal).unwrap();

    // The host's person changes while the lookup runs, then has changed.
    assert_eq!(
        test.ask(Track::Dev, |_, given| {
            test.store.set_host(OTHER).unwrap();
            found(given)
        }),
        refused(Refusal::NotAllowed)
    );
    assert_eq!(test.ask(Track::Dev, unasked), refused(Refusal::NotAllowed));
    assert!(test.holds_no_token());
}

/// What a device was shown last is a track preview, so the token it still
/// has from an earlier preview starts nothing.
#[test]
fn a_track_preview_leaves_nothing_to_confirm() {
    let test = hosted();
    let hub = &test.bridge.hub;
    let selected = test.select(SelectedTrack::Dev);
    for track in [Track::Release, Track::Dev] {
        let ToDevice::HostUpdatePreviewed(earlier) =
            hub.preview_with(&test.store, &test.device, PERSON, of(), Os::Linux, |_| {
                super::tests::prepared(selected, 9, true)
            })
        else {
            panic!("no preview of the host's own track");
        };
        assert!(!test.holds_no_token());
        let before = test.files();
        assert!(matches!(
            test.ask(track, |_, given| found(given)),
            ToDevice::HostUpdateTrackPreviewed(_)
        ));
        let looked = Cell::new(false);
        let confirmed = hub.confirm_with(
            (&test.store, &test.device, PERSON),
            &of(),
            &earlier.preview,
            |_| {
                looked.set(true);
                Ok((super::tests::prepared(selected, 9, true)?, ()))
            },
            |_, _, ()| panic!("an update was launched"),
        );
        assert_eq!(confirmed.unwrap_err().0, ErrorCode::Conflict);
        assert!(!looked.get());
        assert_eq!(test.files(), before);
    }
}

/// Over a connection, through the production path. A test build carries no
/// workflow mark, so what it says of itself is that it has none.
#[test]
fn a_connected_device_names_a_track_and_no_other_fact() {
    let test = hosted();
    let before = test.files();
    let (mut device, _) = connect_with(&test.bridge, &test.phone, PERSON, vec![]);
    let reason = match crate::build::Build::this() {
        None => Refusal::UnmarkedBuild,
        // No configuration file here says that lookups are allowed.
        Some(_) => Refusal::HostNotReady,
    };
    for track in ["release", "dev"] {
        device.send_raw(
            format!(r#"{{"v":1,"id":"t-1","type":"host.update.track_preview","track":"{track}"}}"#)
                .as_bytes(),
        );
        assert_eq!(device.receive(), Some(refused(reason)), "{track}");
    }
    for claim in [
        r#""track":"nightly""#,
        r#""track":"dev","tag":"dev-9""#,
        r#""track":"dev","digest":"ab""#,
    ] {
        device.send_raw(
            format!(r#"{{"v":1,"id":"t-1","type":"host.update.track_preview",{claim}}}"#)
                .as_bytes(),
        );
        assert_eq!(
            error_of(device.receive()),
            (ErrorCode::BadMessage, Some("t-1".to_owned())),
            "{claim}"
        );
    }
    assert_eq!(test.files(), before);

    test.store.set_host(OTHER).unwrap();
    device.send_raw(br#"{"v":1,"id":"t-1","type":"host.update.track_preview","track":"dev"}"#);
    assert_eq!(device.receive(), Some(refused(Refusal::NotAllowed)));
}

/// Simulated: the host's mark and target, the HTTP replies and the service
/// impact. The discovery and the production verifier, its signature check
/// included, are real, over a published Dev build. No signed release is among
/// the fixtures, so an accepted one is shown only with a given verifier.
#[cfg(feature = "test-simulated-host")]
#[test]
fn a_signed_build_is_checked_against_the_track_named_and_not_the_hosts_own() {
    use crate::update::publication::{Answer, ListingError};

    const DIGEST: &str = "6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721";
    const ARCHIVE: &str = "enclos-x86_64-unknown-linux-musl.tar.gz";
    let published = |tag: &str, prerelease: bool| {
        format!(
            r#"{{"tag_name":"{tag}","draft":false,"prerelease":{prerelease},"published_at":"2026-01-02T00:00:00Z"}}"#
        )
    };
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/marked-linux-dev-498");
    // The signed Dev build 498, whatever the publication says it is.
    let download = |track: SelectedTrack, publication: Option<String>| {
        let mut requests = 0;
        offer::fetch_fixture(track, |ask, _| {
            requests += 1;
            Ok(Answer::new(match requests {
                1 => {
                    let latest = ask.url.ends_with("/releases/latest");
                    assert_eq!(latest, track == SelectedTrack::Release);
                    publication
                        .clone()
                        .ok_or(ListingError::TimedOut)?
                        .into_bytes()
                }
                2 => std::fs::read(fixtures.join(ARCHIVE)).unwrap(),
                3 => {
                    assert!(ask.url.ends_with(DIGEST));
                    let bundle =
                        std::fs::read_to_string(fixtures.join("attestation.jsonl")).unwrap();
                    format!(r#"{{"attestations":[{{"bundle":{bundle}}}]}}"#).into_bytes()
                }
                _ => panic!("unexpected HTTP request"),
            }))
        })
    };

    let test = hosted();
    std::fs::write(test.layout().config_file(), "").unwrap();
    let before = test.files();
    let ask = |track, installed, publication: Option<String>| {
        test.ask(track, |layout, asked| {
            inspect_track_with(
                layout,
                Host::Fixture(installed),
                asked,
                |track| download(track, publication),
                || Some(interrupts()),
            )
        })
    };

    // The host follows Release: it never stored a choice.
    let dev = format!("[{}]", published("dev-498", true));
    assert_eq!(
        ask(Track::Dev, 497, Some(dev.clone())),
        ToDevice::HostUpdateTrackPreviewed(TrackPreviewed {
            of: of(),
            track: Track::Dev,
            tag: "dev-498".into(),
            installed: 497,
            offered: 498,
            interrupts: interrupts(),
        })
    );
    assert_eq!(
        ask(Track::Dev, 498, Some(dev.clone())),
        ToDevice::HostUpdateUpToDate(UpToDate {
            of: of(),
            track: Track::Dev,
            installed: 498,
            newest: "dev-498".into(),
        })
    );
    for (track, publication, reason) in [
        // The very same signed bytes, published as a release.
        (
            Track::Release,
            Some(published("v0.9.0", false)),
            Refusal::BuildRefused,
        ),
        // An older build under the newest tag.
        (
            Track::Dev,
            Some(format!("[{}]", published("dev-499", true))),
            Refusal::PublicationInvalid,
        ),
        (Track::Dev, Some("[{}]".into()), Refusal::PublicationInvalid),
        (
            Track::Dev,
            Some(format!("[{}]", published("v0.9.0", false))),
            Refusal::NothingPublished,
        ),
        (Track::Release, None, Refusal::SourceUnavailable),
    ] {
        assert_eq!(ask(track, 497, publication), refused(reason), "{reason:?}");
    }
    assert!(!test.layout().host_update_selection().exists());
    assert!(!test.layout().host_update_selection_lock().exists());
    assert_eq!(test.files(), before);

    // A host that turned lookups off is not made to look by a device.
    std::fs::write(test.layout().config_file(), "enclos_releases = false").unwrap();
    assert_eq!(
        test.ask(Track::Dev, |layout, asked| inspect_track_with(
            layout,
            Host::Fixture(497),
            asked,
            |_| panic!("the network was reached"),
            || Some(interrupts()),
        )),
        refused(Refusal::HostNotReady)
    );
}
