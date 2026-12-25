use super::*;
use flate2::{Compression, GzBuilder};
use std::io::Write;

const TARGET: &str = "x86_64-unknown-linux-musl";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const HOST: u32 = 41;
const PAYLOAD: &[u8] = b"inert fixture";
const DEV: &str = ".github/workflows/dev.yml";
const MAIN: &str = "refs/heads/main";

/// The two allowed tracks: archive track name, offer, workflow and ref.
const TRACKS: [(&str, Offer<'static>, &str, &str); 2] = [
    ("dev", Offer::Dev, DEV, MAIN),
    (
        "release",
        Offer::Release("v0.7.0"),
        ".github/workflows/release.yml",
        "refs/tags/v0.7.0",
    ),
];

fn tar() -> Vec<u8> {
    let mut tar = vec![0; 2048];
    tar[..6].copy_from_slice(b"enclos");
    tar[124..136].copy_from_slice(format!("{:011o}\0", PAYLOAD.len()).as_bytes());
    tar[148..156].fill(b' ');
    tar[156] = b'0';
    tar[257..265].copy_from_slice(b"ustar\x0000");
    let sum: usize = tar.iter().map(|b| usize::from(*b)).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar[512..512 + PAYLOAD.len()].copy_from_slice(PAYLOAD);
    tar
}

fn pack(track: &str, number: &str, tar: &[u8]) -> Box<[u8]> {
    let name = format!("enclos-v1-{track}-{number}-{COMMIT}-{TARGET}.tar");
    let mut gzip = GzBuilder::new()
        .filename(name)
        .write(Vec::new(), Compression::fast());
    gzip.write_all(tar).unwrap();
    gzip.finish().unwrap().into_boxed_slice()
}

// Synthetic certificate facts exercise the policy supplied to the library.
// They are not a real GitHub signature chain. No test trust root, alternate
// verifier or report input in the public API.
#[derive(Clone, Copy)]
struct Evidence<'a> {
    digest: Subject,
    source: &'a str,
    signer: &'a str,
    workflow: &'a str,
    source_ref: &'a str,
    revision: &'a str,
    commit: &'a str,
}

impl Evidence<'_> {
    fn verify(self, digest: Subject, policy: GithubPolicy) -> Result<(), Refusal> {
        let source = &policy.source;
        let signer = &policy.signer;
        Verifier::github_public_good(policy.clone()).unwrap();
        if self.digest != digest
            || source.repository
                != RepositoryIdentity::parse(self.source)
                    .unwrap()
                    .with_owner_id(951998)
                    .with_repository_id(1424427343)
            || signer.repository != RepositoryIdentity::parse(self.signer).unwrap()
            || source.git_ref != RefPolicy::Exact(self.source_ref.into())
            || signer.path.as_str() != self.workflow
            || signer.revision != WorkflowRevisionPolicy::Ref(self.revision.into())
            || source.commit != Some(CommitSha::new(self.commit).unwrap())
        {
            return Err(Refusal::Provenance);
        }
        Ok(())
    }
}

/// Synthetic facts that match `bytes` on the given workflow and ref.
fn evidence<'a>(bytes: &[u8], workflow: &'a str, git_ref: &'a str) -> Evidence<'a> {
    Evidence {
        digest: Subject::sha256_of(bytes),
        source: "victorbonnet/enclos",
        signer: "victorbonnet/enclos",
        workflow,
        source_ref: git_ref,
        revision: git_ref,
        commit: COMMIT,
    }
}

fn check_with(
    bytes: Box<[u8]>,
    offer: Offer<'_>,
    target: &str,
    proof: Evidence<'_>,
) -> Result<CheckedArchive, Refusal> {
    check(bytes, offer, HOST, target, |d, p| proof.verify(d, p))
}

fn check_dev(bytes: Box<[u8]>) -> Result<CheckedArchive, Refusal> {
    let proof = evidence(&bytes, DEV, MAIN);
    check_with(bytes, Offer::Dev, TARGET, proof)
}

/// Synthetic certificate facts, not a real GitHub signature chain: this shows
/// the production policy accepts the allowed identities on both tracks.
#[test]
fn synthetic_signed_fact_set_passes_policy_check() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let proof = evidence(&bytes, workflow, git_ref);
        let checked = check_with(bytes.clone(), offer, TARGET, proof)
            .unwrap_or_else(|e| panic!("{track} refused: {e}"));
        assert_eq!(checked.bytes(), &bytes[..]);
        assert_eq!(checked.executable(), PAYLOAD);
        assert_eq!(checked.number(), HOST + 1);
    }
}

#[test]
fn refuses_altered_archive_bytes() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let proof = evidence(&bytes, workflow, git_ref);
        let mut changed = bytes.clone();
        changed[4] ^= 1; // mtime only, same decoded member
        assert_eq!(
            check_with(changed, offer, TARGET, proof).err(),
            Some(Refusal::Provenance)
        );
        assert_eq!(
            check_with(pack(track, "43", &tar()), offer, TARGET, proof).err(),
            Some(Refusal::Provenance)
        );
    }
}

#[test]
fn refuses_wrong_repository() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let good = evidence(&bytes, workflow, git_ref);
        for bad in [
            Evidence {
                source: "elsewhere/enclos",
                ..good
            },
            Evidence {
                signer: "elsewhere/enclos",
                ..good
            },
        ] {
            assert_eq!(
                check_with(bytes.clone(), offer, TARGET, bad).err(),
                Some(Refusal::Provenance)
            );
        }
    }
}

#[test]
fn refuses_wrong_workflow() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let good = evidence(&bytes, workflow, git_ref);
        let bad = Evidence {
            workflow: ".github/workflows/other.yml",
            ..good
        };
        assert_eq!(
            check_with(bytes, offer, TARGET, bad).err(),
            Some(Refusal::Provenance)
        );
    }
}

#[test]
fn refuses_wrong_ref() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let good = evidence(&bytes, workflow, git_ref);
        for bad in [
            Evidence {
                source_ref: "refs/heads/other",
                ..good
            },
            Evidence {
                revision: "refs/tags/v0.7.1",
                ..good
            },
        ] {
            assert_eq!(
                check_with(bytes.clone(), offer, TARGET, bad).err(),
                Some(Refusal::Provenance)
            );
        }
    }
}

#[test]
fn refuses_wrong_commit() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, "42", &tar());
        let bad = Evidence {
            commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ..evidence(&bytes, workflow, git_ref)
        };
        assert_eq!(
            check_with(bytes, offer, TARGET, bad).err(),
            Some(Refusal::Provenance)
        );
    }
}

#[test]
fn refuses_missing_provenance() {
    for (track, offer, _, _) in TRACKS {
        let bytes = pack(track, "42", &tar());
        assert_eq!(
            check(bytes, offer, HOST, TARGET, |d, p| authenticate(d, p, b"")).err(),
            Some(Refusal::Provenance)
        );
    }
}

#[test]
fn refuses_malformed_provenance() {
    for (track, offer, _, _) in TRACKS {
        for bundle in ["{", "{}", r#"{"mediaType":"unsupported"}"#] {
            let bytes = pack(track, "42", &tar());
            assert_eq!(
                check(bytes, offer, HOST, TARGET, |d, p| authenticate(
                    d,
                    p,
                    bundle.as_bytes()
                ))
                .err(),
                Some(Refusal::Provenance),
                "{track} bundle {bundle}"
            );
        }
    }
}

#[test]
fn refuses_equal_build_number() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, &HOST.to_string(), &tar());
        let proof = evidence(&bytes, workflow, git_ref);
        assert_eq!(
            check_with(bytes, offer, TARGET, proof).err(),
            Some(Refusal::NotNewer)
        );
    }
}

#[test]
fn refuses_older_build_number() {
    for (track, offer, workflow, git_ref) in TRACKS {
        let bytes = pack(track, &(HOST - 1).to_string(), &tar());
        let proof = evidence(&bytes, workflow, git_ref);
        assert_eq!(
            check_with(bytes, offer, TARGET, proof).err(),
            Some(Refusal::NotNewer)
        );
    }
}

#[test]
fn malformed_archive_or_member_is_refused() {
    for number in ["0", "042", "+42", "4294967296", ""] {
        assert_eq!(
            check_dev(pack("dev", number, &tar())).err(),
            Some(Refusal::Archive),
            "number {number:?}"
        );
    }
    // Wrong track name for the offer.
    assert_eq!(
        check_dev(pack("release", "42", &tar())).err(),
        Some(Refusal::Archive)
    );
    let mut extra = tar();
    extra.extend(tar());
    assert_eq!(
        check_dev(pack("dev", "42", &extra)).err(),
        Some(Refusal::Archive)
    );
    let mut truncated = pack("dev", "42", &tar()).into_vec();
    truncated.pop();
    assert_eq!(
        check_dev(truncated.into_boxed_slice()).err(),
        Some(Refusal::Archive)
    );
    let mut streams = pack("dev", "42", &tar()).into_vec();
    streams.extend(pack("dev", "42", &tar()).iter());
    assert_eq!(
        check_dev(streams.into_boxed_slice()).err(),
        Some(Refusal::Archive)
    );
}

#[test]
fn unsupported_release_tags_are_refused() {
    let bytes = pack("release", "42", &tar());
    for tag in [
        "v",
        "v1.2",
        "v01.2.3",
        "v1.2.3/other",
        "refs/tags/v1.2.3",
        "main",
    ] {
        assert_eq!(
            check(bytes.clone(), Offer::Release(tag), HOST, TARGET, |_, _| {
                panic!("invalid tag reached verifier")
            })
            .err(),
            Some(Refusal::Unsupported),
            "tag {tag}"
        );
    }
}

#[test]
fn embedded_trust_root_matches_pinned_fingerprint() {
    assert_eq!(
        attestation_verify::TrustStore::embedded_public_good()
            .unwrap()
            .fingerprint,
        ROOT
    );
}

#[test]
fn packager_marks_the_archive_without_changing_the_member() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    std::fs::write(&input, PAYLOAD).unwrap();
    let output = std::process::Command::new("scripts/package-release.sh")
        .env("ENCLOS_BUILD_NUMBER", "42")
        .env("ENCLOS_BUILD_TRACK", "dev")
        .env("ENCLOS_BUILD_COMMIT", COMMIT)
        .env("TMPDIR", dir.path())
        .arg(&input)
        .arg(TARGET)
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = std::fs::read(dir.path().join(format!("enclos-{TARGET}.tar.gz"))).unwrap();
    let checked = check_dev(bytes.clone().into_boxed_slice())
        .unwrap_or_else(|e| panic!("packaged archive refused: {e}"));
    assert_eq!(checked.bytes(), &bytes[..]);
    assert_eq!(checked.executable(), PAYLOAD);
    assert_eq!(checked.number(), HOST + 1);
}

#[test]
fn no_mark_wrong_target_or_invalid_tar_member_is_refused() {
    let mut unmarked = GzBuilder::new().write(Vec::new(), Compression::fast());
    unmarked.write_all(&tar()).unwrap();
    let mut wrong_name = tar();
    wrong_name[0] = b'/';
    let mut link = tar();
    link[156] = b'2';
    for header in [&mut wrong_name, &mut link] {
        header[148..156].fill(b' ');
        let sum: usize = header[..512].iter().map(|b| usize::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }
    let mut bad_sum = tar();
    bad_sum[100] = b'7';
    let mut no_end = tar();
    no_end.truncate(1024);
    for (bytes, target) in [
        (unmarked.finish().unwrap().into_boxed_slice(), TARGET),
        (pack("dev", "42", &tar()), "aarch64-unknown-linux-musl"),
        (pack("dev", "42", &wrong_name), TARGET),
        (pack("dev", "42", &link), TARGET),
        (pack("dev", "42", &bad_sum), TARGET),
        (pack("dev", "42", &no_end), TARGET),
    ] {
        let proof = evidence(&bytes, DEV, MAIN);
        assert_eq!(
            check_with(bytes, Offer::Dev, target, proof).err(),
            Some(Refusal::Archive)
        );
    }
}
