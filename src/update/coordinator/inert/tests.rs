//! Tests of the inert check, in three groups that prove different things.
//!
//! 1. **Actual entry** (`entry_*`): [`check`] itself, and [`check_with`]
//!    with the real [`super::super::run`], so that the inert ports can be
//!    counted. Real files, the real request builder, the real `run`, and
//!    the real [`ProductionVerifier::new`] it builds. A `cargo test` binary
//!    carries no workflow mark, so every candidate that reaches the
//!    coordinator is refused at the verifier's host-mark check, before
//!    `build::archive::preflight` runs. These tests prove the entry's own
//!    refusals and that the real path ends with no effect; they do not show
//!    which preflight check would refuse a candidate on a marked build.
//! 2. **Real checks, substituted host facts** (`real_checks_*`): the
//!    coordinator's `run_on` with [`ProductionVerifier`] built through its
//!    test seam (`ProductionVerifier::with`), so that a host mark is
//!    present, over `build::archive::preflight_as`: the preflight's own
//!    checks and its real Sigstore verification against the embedded trust
//!    root, with the installed build number and the platform target given
//!    instead of read from the running binary. The signed inputs are the
//!    recorded macOS Dev build 483 archive and its GitHub build provenance
//!    (`tests/fixtures/marked-macos-dev-483`), used as downloaded. The
//!    repository's other genuine signed fixture, Linux Dev build 498
//!    (`tests/fixtures/marked-linux-dev-498`), is not used here but by the
//!    `verify-update` command's simulated-host tests
//!    (`src/cli/verify_update.rs`). Nothing is signed here: changed copies
//!    and the synthetic Release-shaped archive of the tag test carry no
//!    signature of their own. This shows the real checks accepting and
//!    refusing through the coordinator and the inert ports, but not the
//!    production `preflight`'s reading of the mark and target, not a Linux
//!    archive, and not a signed Release archive.
//! 3. **Coordinator behavior with injected answers** (`seam_*`): the same
//!    coordinator with a preflight that must not be reached, or a fixed
//!    outcome, to show what the verifier refuses before the preflight and
//!    how the check reads endings. No preflight runs in these.

use std::io::Write as _;
use std::path::Path;

use super::super::{
    Checked, NEWER, Ports, Preflight, ProductionVerifier, archive, map_archive_refusal, run_on,
};
use super::*;
use crate::build::{Build, Track};
use crate::layout::Os;

// Share only the simulated host facts with the bridge tests. No inert
// coordinator run or update ports are needed for a read-only preview.
#[cfg(all(target_os = "linux", feature = "test-simulated-host"))]
impl super::super::ProductionVerifier {
    pub(crate) fn for_preview_fixture(
        selected: super::super::SelectedTrack,
        offer: super::super::Offered,
        installed: u32,
    ) -> Self {
        Self::simulated_host(selected, offer, installed, "x86_64-unknown-linux-musl")
    }
}

const NO_EFFECT_BEFORE_RUN: Attempts = Attempts {
    loads: 0,
    saves: 0,
    clears: 0,
    stops: 0,
    restarts: 0,
    installs: 0,
};

/// A run the coordinator refused: it read the (empty) journal and nothing
/// else.
const REFUSED_BY_THE_COORDINATOR: Attempts = Attempts {
    loads: 1,
    ..NO_EFFECT_BEFORE_RUN
};

/// A run the coordinator verified: it read the journal and tried its first
/// save, which the inert journal refused. Nothing was stopped, restarted,
/// installed or cleared.
const VERIFIED_AND_STOPPED_AT_THE_FIRST_SAVE: Attempts = Attempts {
    loads: 1,
    saves: 1,
    ..NO_EFFECT_BEFORE_RUN
};

/// The recorded Dev build 483 (see the module documentation and
/// `build::archive::tests`).
const SIGNED_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/marked-macos-dev-483"
);
const SIGNED_ARCHIVE: &str = "enclos-aarch64-apple-darwin.tar.gz";
const SIGNED_BUNDLE: &str = "attestation.jsonl";
const SIGNED_TARGET: &str = "aarch64-apple-darwin";
const SIGNED_NUMBER: u32 = 483;
const SIGNED_COMMIT: &str = "46e41b5d3c925deef969879fce14c457cab25caa";

fn signed_archive() -> PathBuf {
    Path::new(SIGNED_DIR).join(SIGNED_ARCHIVE)
}

fn signed_bundle() -> PathBuf {
    Path::new(SIGNED_DIR).join(SIGNED_BUNDLE)
}

/// The SHA-256 the workflow published beside the recorded archive.
fn signed_sha256() -> String {
    let text =
        std::fs::read_to_string(Path::new(SIGNED_DIR).join(format!("{SIGNED_ARCHIVE}.sha256")))
            .expect("published checksum");
    let (digest, name) = text.trim_end().split_once("  ").expect("sha256sum line");
    assert_eq!(name, SIGNED_ARCHIVE);
    digest.to_owned()
}

fn units() -> Vec<ServiceLabel> {
    vec![
        ServiceLabel::parse("enclos.test.sb.first").expect("valid label"),
        ServiceLabel::parse("enclos.test.sb.second").expect("valid label"),
    ]
}

fn input_for(
    archive: PathBuf,
    provenance: PathBuf,
    offer: Offered,
    selected: SelectedTrack,
) -> Input {
    Input {
        archive,
        provenance,
        offer,
        selected,
        units: units(),
    }
}

/// The recorded signed archive and its own bundle, as given.
fn signed_input(offer: Offered, selected: SelectedTrack) -> Input {
    input_for(signed_archive(), signed_bundle(), offer, selected)
}

/// Writes `files` into a new temporary folder.
fn folder(files: &[(&str, &[u8])]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    for (name, bytes) in files {
        std::fs::File::create(dir.path().join(name))
            .and_then(|mut f| f.write_all(bytes))
            .expect("write");
    }
    dir
}

// ---------------------------------------------------------------------------
// 1. Actual entry
// ---------------------------------------------------------------------------

/// Runs the actual entry: [`check`], and its body with the real `run` and
/// countable ports. Both must give the same answer.
fn entry(input: &Input) -> (Result<Passed, Refused>, Attempts) {
    let ports = InertPorts::default();
    let got = check_with(input, &ports, super::super::run);
    assert_eq!(check(input), got, "check and its body differ");
    (got, ports.attempts())
}

#[test]
fn entry_refuses_a_missing_archive_before_the_coordinator_runs() {
    let mut input = signed_input(Offered::Dev, SelectedTrack::Dev);
    let dir = tempfile::tempdir().expect("temp dir");
    input.archive = dir.path().join("absent.tar.gz");
    let (got, attempts) = entry(&input);
    assert!(
        matches!(&got, Err(Refused::Archive { path, .. }) if *path == input.archive),
        "{got:?}"
    );
    assert_eq!(attempts, NO_EFFECT_BEFORE_RUN);
}

#[test]
fn entry_refuses_an_unreadable_archive_before_the_coordinator_runs() {
    let dir = folder(&[("empty.tar.gz", b""), ("locked.tar.gz", b"archive bytes")]);
    let oversized = dir.path().join("oversized.tar.gz");
    std::fs::File::create(&oversized)
        .and_then(|f| f.set_len(ARCHIVE_LIMIT + 1))
        .expect("sparse file");
    let mut cases = vec![
        ("a folder", dir.path().to_owned()),
        ("an empty file", dir.path().join("empty.tar.gz")),
        ("a file over the limit", oversized),
    ];
    // Unreadable by mode only where the mode is enforced: root reads anyway.
    if !rustix::process::geteuid().is_root() {
        use std::os::unix::fs::PermissionsExt as _;
        let locked = dir.path().join("locked.tar.gz");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        cases.push(("a file with no read permission", locked));
    }
    for (case, path) in cases {
        let mut input = signed_input(Offered::Dev, SelectedTrack::Dev);
        input.archive = path;
        let (got, attempts) = entry(&input);
        assert!(
            matches!(&got, Err(Refused::Archive { path, .. }) if *path == input.archive),
            "{case}: {got:?}"
        );
        assert_eq!(attempts, NO_EFFECT_BEFORE_RUN, "{case}");
    }
}

#[test]
fn entry_refuses_a_missing_unreadable_or_oversized_provenance_bundle_before_the_coordinator_runs() {
    let dir = folder(&[("empty.sigstore.json", b"")]);
    let oversized = dir.path().join("oversized.sigstore.json");
    std::fs::File::create(&oversized)
        .and_then(|f| f.set_len(BUNDLE_LIMIT + 1))
        .expect("sparse file");
    for (case, path) in [
        ("missing", dir.path().join("absent.sigstore.json")),
        ("a folder", dir.path().to_owned()),
        ("empty", dir.path().join("empty.sigstore.json")),
        ("over the limit", oversized),
    ] {
        let mut input = signed_input(Offered::Dev, SelectedTrack::Dev);
        input.provenance = path;
        let (got, attempts) = entry(&input);
        assert!(
            matches!(&got, Err(Refused::Provenance { path, .. }) if *path == input.provenance),
            "{case}: {got:?}"
        );
        assert_eq!(attempts, NO_EFFECT_BEFORE_RUN, "{case}");
    }
}

#[test]
fn entry_refuses_an_empty_unit_list_before_the_coordinator_runs() {
    let mut input = signed_input(Offered::Dev, SelectedTrack::Dev);
    input.units.clear();
    let (got, attempts) = entry(&input);
    assert_eq!(got, Err(Refused::NoUnits));
    assert_eq!(attempts, NO_EFFECT_BEFORE_RUN);
}

#[test]
fn entry_takes_the_source_requirements_from_the_offer() {
    for offer in [Offered::Dev, Offered::Release("v0.7.0".to_owned())] {
        let input = signed_input(offer.clone(), SelectedTrack::Dev);
        let request = request(&input).expect("request");
        assert_eq!(request.candidate.requirements, offer.source());
        assert_eq!(request.offer, offer);
        assert_eq!(request.units, input.units);
        assert_eq!(
            &request.candidate.archive[..],
            std::fs::read(&input.archive).expect("read").as_slice()
        );
        assert_eq!(
            &request.candidate.provenance[..],
            std::fs::read(&input.provenance).expect("read").as_slice()
        );
    }
}

/// Real inputs through the real `run`: an unmarked build is refused by the
/// production verifier's host-mark check whatever the candidate, with only
/// the (empty) journal read. The invalid bundle, the other track and the
/// unsupported tag here are never looked at: this shows no effect through
/// the actual entry, not that those checks refuse.
#[cfg(not(target_os = "macos"))]
#[test]
fn entry_on_an_unmarked_build_refuses_every_candidate_before_any_effect() {
    assert_eq!(
        Build::this(),
        None,
        "a cargo test binary carries no workflow mark"
    );
    let garbage = folder(&[
        ("enclos.tar.gz", b"not an archive"),
        ("bundle.json", b"{\"not\":\"a bundle\"}"),
    ]);
    let garbage_bundle = garbage.path().join("bundle.json");
    let cases = [
        (
            "garbage archive and bundle",
            input_for(
                garbage.path().join("enclos.tar.gz"),
                garbage_bundle.clone(),
                Offered::Dev,
                SelectedTrack::Dev,
            ),
        ),
        (
            "signed archive, invalid bundle",
            input_for(
                signed_archive(),
                garbage_bundle,
                Offered::Dev,
                SelectedTrack::Dev,
            ),
        ),
        (
            "signed archive and its bundle",
            signed_input(Offered::Dev, SelectedTrack::Dev),
        ),
        (
            "a Dev offer on the Release track",
            signed_input(Offered::Dev, SelectedTrack::Release),
        ),
        (
            "an unsupported release tag",
            signed_input(Offered::Release("v1.2".to_owned()), SelectedTrack::Release),
        ),
    ];
    for (case, input) in cases {
        let (got, attempts) = entry(&input);
        assert_eq!(got, Err(Refused::Coordinator(Refusal::Unmarked)), "{case}");
        assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR, "{case}");
    }
}

/// The actual entry on the system the tests run on. macOS is refused before
/// any port is called, the journal's load included; an unmarked Linux build
/// after that load.
#[test]
fn entry_refuses_a_readable_candidate_for_its_platform_before_any_effect() {
    let (refusal, expected) = match Os::current() {
        Os::MacOs => (
            Refusal::UnsupportedPlatform { os: "macOS" },
            NO_EFFECT_BEFORE_RUN,
        ),
        Os::Linux => (Refusal::Unmarked, REFUSED_BY_THE_COORDINATOR),
    };
    let (got, attempts) = entry(&signed_input(Offered::Dev, SelectedTrack::Dev));
    assert_eq!(got, Err(Refused::Coordinator(refusal)));
    assert_eq!(attempts, expected);
}

// ---------------------------------------------------------------------------
// 2. Real checks, substituted host facts
// ---------------------------------------------------------------------------

thread_local! {
    static PREFLIGHT_CALLS: Cell<usize> = const { Cell::new(0) };
}

fn preflight_calls() -> usize {
    PREFLIGHT_CALLS.with(Cell::get)
}

/// The real preflight checks on a host whose build is `installed`, for the
/// recorded archive's platform.
fn real_checks(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: archive::Offer<'_>,
    installed: u32,
) -> Result<Checked, Refusal> {
    PREFLIGHT_CALLS.with(|c| c.set(c.get() + 1));
    archive::preflight_as(archive, bundle, offer, installed, SIGNED_TARGET)
        .map(Checked::from)
        .map_err(map_archive_refusal)
}

/// On the build just before the recorded one.
fn real_checks_before(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: archive::Offer<'_>,
) -> Result<Checked, Refusal> {
    real_checks(archive, bundle, offer, SIGNED_NUMBER - 1)
}

/// On the recorded build itself.
fn real_checks_at(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: archive::Offer<'_>,
) -> Result<Checked, Refusal> {
    real_checks(archive, bundle, offer, SIGNED_NUMBER)
}

/// `run`'s body with a host mark present and `preflight` in place of the
/// production one. `Os::Linux`, as `run` passes on Linux.
fn seam(
    preflight: Preflight,
) -> impl FnOnce(&UpdateRequest, SelectedTrack, ProductionPorts<'_>) -> Outcome {
    seam_on(Os::Linux, preflight)
}

/// [`seam`] on `os`.
fn seam_on(
    os: Os,
    preflight: Preflight,
) -> impl FnOnce(&UpdateRequest, SelectedTrack, ProductionPorts<'_>) -> Outcome {
    move |request: &UpdateRequest, selected: SelectedTrack, ports: ProductionPorts<'_>| {
        let host = Some(Build {
            track: Track::Dev,
            number: SIGNED_NUMBER - 1,
            commit: SIGNED_COMMIT,
        });
        let verifier = ProductionVerifier::with(host, selected, request.offer.clone(), preflight);
        run_on(
            os,
            request,
            Ports {
                verifier: &verifier,
                services: ports.services,
                installer: ports.installer,
                journal: ports.journal,
            },
        )
    }
}

/// Runs `input` as the entry does, through [`seam`]`(preflight)`, and
/// returns the result, the port calls and how many times the preflight ran.
fn through(input: &Input, preflight: Preflight) -> (Result<Passed, Refused>, Attempts, usize) {
    let ports = InertPorts::default();
    let before = preflight_calls();
    let got = check_with(input, &ports, seam(preflight));
    (got, ports.attempts(), preflight_calls() - before)
}

#[test]
fn real_checks_accept_the_signed_dev_archive_and_the_inert_journal_stops_the_coordinator_before_any_effect()
 {
    let input = signed_input(Offered::Dev, SelectedTrack::Dev);
    let (got, attempts, preflights) = through(&input, real_checks_before);
    assert_eq!(
        got,
        Ok(Passed {
            source: Offered::Dev.source(),
            digest: signed_sha256(),
        })
    );
    assert_eq!(preflights, 1);
    assert_eq!(attempts, VERIFIED_AND_STOPPED_AT_THE_FIRST_SAVE);
}

#[test]
fn real_checks_refuse_provenance_that_does_not_cover_the_archive_before_any_effect() {
    let mut changed = std::fs::read(signed_archive()).expect("read");
    // The last byte is the gzip size trailer: the header and the mark stay
    // valid, only the digest the signature covers changes.
    *changed.last_mut().expect("bytes") ^= 1;
    let real_bundle = std::fs::read(signed_bundle()).expect("read");
    let mut truncated_bundle = real_bundle.clone();
    truncated_bundle.truncate(real_bundle.len() / 2);
    let dir = folder(&[
        ("changed.tar.gz", &changed),
        ("not-a-bundle.json", b"{\"not\":\"a bundle\"}"),
        ("truncated.jsonl", &truncated_bundle),
    ]);
    let cases = [
        (
            "changed archive bytes, real bundle",
            input_for(
                dir.path().join("changed.tar.gz"),
                signed_bundle(),
                Offered::Dev,
                SelectedTrack::Dev,
            ),
        ),
        (
            "real archive, not a bundle",
            input_for(
                signed_archive(),
                dir.path().join("not-a-bundle.json"),
                Offered::Dev,
                SelectedTrack::Dev,
            ),
        ),
        (
            "real archive, truncated bundle",
            input_for(
                signed_archive(),
                dir.path().join("truncated.jsonl"),
                Offered::Dev,
                SelectedTrack::Dev,
            ),
        ),
    ];
    for (case, input) in cases {
        let (got, attempts, preflights) = through(&input, real_checks_before);
        assert_eq!(
            got,
            Err(Refused::Coordinator(Refusal::ProvenanceRejected)),
            "{case}"
        );
        assert_eq!(preflights, 1, "{case}");
        assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR, "{case}");
    }
}

#[test]
fn real_checks_refuse_a_signed_build_that_is_not_newer_before_any_effect() {
    let input = signed_input(Offered::Dev, SelectedTrack::Dev);
    let (got, attempts, preflights) = through(&input, real_checks_at);
    assert_eq!(got, Err(Refused::Coordinator(Refusal::NotNewer)));
    assert_eq!(preflights, 1);
    assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR);
}

/// A Release offer, on the Release track, for the recorded Dev archive:
/// the archive's mark names the Dev track, so the real checks refuse it
/// before its signature is looked at.
#[test]
fn real_checks_refuse_a_release_offer_for_a_dev_archive_before_any_effect() {
    let input = signed_input(
        Offered::Release("v0.7.0".to_owned()),
        SelectedTrack::Release,
    );
    let (got, attempts, preflights) = through(&input, real_checks_before);
    assert_eq!(got, Err(Refused::Coordinator(Refusal::MalformedArchive)));
    assert_eq!(preflights, 1);
    assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR);
}

/// A tag that is not `vX.Y.Z` is refused by the real checks before any
/// signature is looked at, so the archive here is synthetic and unsigned:
/// one gzip stream whose header names a Release build for the recorded
/// platform, so that the track and target checks before the tag pass.
#[test]
fn real_checks_refuse_an_unsupported_release_tag_before_any_effect() {
    let mut gzip = flate2::GzBuilder::new()
        .filename(format!(
            "enclos-v1-release-{SIGNED_NUMBER}-{SIGNED_COMMIT}-{SIGNED_TARGET}.tar"
        ))
        .write(Vec::new(), flate2::Compression::default());
    gzip.write_all(&[0; 1024]).expect("compress");
    let unsigned = gzip.finish().expect("compress");
    let dir = folder(&[("release.tar.gz", &unsigned)]);
    for tag in ["v1.2", "v01.2.3", "1.2.3", "v1.2.3-rc1"] {
        let input = input_for(
            dir.path().join("release.tar.gz"),
            signed_bundle(),
            Offered::Release(tag.to_owned()),
            SelectedTrack::Release,
        );
        let (got, attempts, preflights) = through(&input, real_checks_before);
        assert_eq!(
            got,
            Err(Refused::Coordinator(Refusal::UnsupportedArchive)),
            "{tag}"
        );
        assert_eq!(preflights, 1, "{tag}");
        assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR, "{tag}");
    }
}

// ---------------------------------------------------------------------------
// 3. Coordinator behavior with injected answers
// ---------------------------------------------------------------------------

fn never_called(_: Box<[u8]>, _: &[u8], _: archive::Offer<'_>) -> Result<Checked, Refusal> {
    panic!("the preflight must not run")
}

/// The check on macOS, from any system: the coordinator refuses the platform
/// before the preflight and before any port is called, the journal's load
/// included, though the host is marked and the candidate is signed for it.
#[test]
fn seam_macos_is_refused_before_any_port_is_called() {
    let input = signed_input(Offered::Dev, SelectedTrack::Dev);
    let ports = InertPorts::default();
    let got = check_with(&input, &ports, seam_on(Os::MacOs, never_called));
    assert_eq!(
        got,
        Err(Refused::Coordinator(Refusal::UnsupportedPlatform {
            os: "macOS"
        }))
    );
    assert_eq!(ports.attempts(), NO_EFFECT_BEFORE_RUN);
}

/// The selected track refuses an offer on the other one in the verifier,
/// before the preflight, whatever the archive.
#[test]
fn seam_an_offer_on_another_track_is_refused_before_the_preflight_and_any_effect() {
    let release = || Offered::Release("v0.7.0".to_owned());
    for (selected, offer) in [
        (SelectedTrack::Release, Offered::Dev),
        (SelectedTrack::Dev, release()),
    ] {
        let case = format!("{selected:?} selected, {offer:?}");
        let input = signed_input(offer.clone(), selected);
        let (got, attempts, preflights) = through(&input, never_called);
        assert_eq!(
            got,
            Err(Refused::Coordinator(Refusal::SelectionMismatch {
                selected,
                offer: offer.track(),
            })),
            "{case}"
        );
        assert_eq!(preflights, 0, "{case}");
        assert_eq!(attempts, REFUSED_BY_THE_COORDINATOR, "{case}");
    }
}

/// Not reachable through the entry, which takes the requirements from the
/// offer (`entry_takes_the_source_requirements_from_the_offer`): a request
/// built here names another source, and the verifier refuses it before the
/// preflight.
#[test]
fn seam_source_requirements_that_differ_from_the_offer_are_refused_before_the_preflight() {
    let input = signed_input(
        Offered::Release("v0.7.0".to_owned()),
        SelectedTrack::Release,
    );
    let mut request = request(&input).expect("request");
    request.candidate.requirements.reference = "refs/tags/v9.9.9".to_owned();
    let ports = InertPorts::default();
    let got = run_inert(&request, input.selected, &ports, seam(never_called));
    assert!(
        matches!(
            &got,
            Err(Refused::Coordinator(Refusal::WrongSource {
                field: "requirements",
                ..
            }))
        ),
        "{got:?}"
    );
    assert_eq!(ports.attempts(), REFUSED_BY_THE_COORDINATOR);
}

#[test]
fn seam_the_inert_ports_refuse_every_effect() {
    let ports = InertPorts::default();
    let unit = &units()[0];
    assert_eq!(ports.journal.load(), Ok(None));
    let record = Record {
        source: Offered::Dev.source(),
        digest: "00".repeat(32),
        units: vec![unit.as_str().to_owned()],
        stopped: Vec::new(),
        installing: false,
        installed: false,
    };
    assert_eq!(ports.journal.save(&record), Err(inert()));
    assert_eq!(ports.journal.clear(), Err(inert()));
    assert_eq!(ports.services.stop(unit), Err(inert()));
    assert_eq!(ports.services.restart(unit), Err(inert()));
    let verified = Verified {
        source: Offered::Dev.source(),
        digest: [0; 32],
        executable: b"member".to_vec().into_boxed_slice(),
        builds: NEWER,
    };
    assert_eq!(ports.installer.install(&verified), Err(inert()));
    assert_eq!(
        ports.attempts(),
        Attempts {
            loads: 1,
            saves: 1,
            clears: 1,
            stops: 1,
            restarts: 1,
            installs: 1,
        }
    );
}

/// An ending the check cannot explain as a verification result is never a
/// pass, nor is a refused save that shows no verified record. The endings
/// are fixed here; no coordinator runs.
#[test]
fn seam_an_unexplained_coordinator_ending_is_never_a_pass() {
    let input = signed_input(Offered::Dev, SelectedTrack::Dev);
    let endings: [fn() -> Outcome; 3] = [
        || Outcome::Updated,
        || Outcome::InstallUnconfirmed(Refusal::NotNewer),
        || {
            Outcome::Refused(Refusal::JournalUnwritable {
                reason: INERT.to_owned(),
            })
        },
    ];
    for ending in endings {
        let ports = InertPorts::default();
        let got = check_with(&input, &ports, |_: &UpdateRequest, _, _| ending());
        assert!(matches!(got, Err(Refused::Unexpected { .. })), "{got:?}");
    }
}
