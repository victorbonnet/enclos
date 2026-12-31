//! Offline host update archive preflight (ADR 0093 is proposed). No path,
//! URL, caller-supplied digest, verified report or candidate build number as
//! input.
//!
//! # What is checked
//!
//! All checks run over the exact compressed bytes of the download:
//!
//! - their SHA-256 digest;
//! - GitHub build provenance for that digest, signed for
//!   `victorbonnet/enclos` (source and signer) by either the Release workflow
//!   on a version tag (`refs/tags/vX.Y.Z`) or the Dev workflow on
//!   `refs/heads/main`;
//! - a build number strictly greater than the running build's. The number is
//!   read from the gzip header mark and parsed only after verification.
//!
//! The archive must also hold a single gzip stream with one regular `enclos`
//! tar member. The result keeps the checked bytes and that decoded member.
//!
//! # Trust root upkeep
//!
//! The verifier is `attestation-verify` 0.1.2 with its embedded Sigstore
//! public-good trusted root, pinned here by SHA-256 fingerprint
//! `efe219604a80ad73be4c010b799cfcc3bd85c4fc37ff54f701ae4db7ebdeef95`.
//! The snapshot has no automatic refresh and no overall expiry. Before a
//! release, and on upstream rotation or incident notices, maintainers must
//! re-derive the current public-good root from independently authenticated
//! Sigstore TUF metadata. After review, they update the dependency, the
//! pinned fingerprint and this documentation together.
//!
//! # Freshness limit
//!
//! There is no automatic trust refresh. A host can miss later revocations
//! indefinitely, and a rotation can make updates fail closed. Component
//! validity at the authenticated log time does not establish current trust.
//!
//! # Accepted limitation
//!
//! A file swapped inside our own CI before signing is not detected. The exact
//! run, attempt, matrix and runner identity is not checked here. That is
//! follow-up work.
//!
//! # Not part of this module
//!
//! The host updater that will call this preflight, the service stop and the
//! execution of the checked executable are not part of this module. Nothing
//! here claims an ordering at a production call site or an integration.

use super::Build;
use attestation_verify::{
    Bundle, CommitSha, GithubPolicy, RefPolicy, RepositoryIdentity, SignerPolicy, SourcePolicy,
    Subject, Verifier, WorkflowPath, WorkflowRevisionPolicy,
};
use flate2::bufread::GzDecoder;
use std::io::Read;

#[cfg(test)]
mod tests;

const ROOT: &str = "efe219604a80ad73be4c010b799cfcc3bd85c4fc37ff54f701ae4db7ebdeef95";
const REPOSITORY: &str = "victorbonnet/enclos";

/// A release tag from discovery is only an expectation. Both certificate
/// identities must independently match the exact ref.
#[derive(Clone, Copy)]
pub enum Offer<'a> {
    Release(&'a str),
    Dev,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the installed build has no workflow mark")]
    Unmarked,
    #[error("unsupported update track, tag or platform")]
    Unsupported,
    #[error("cannot verify the archive's GitHub build provenance")]
    Provenance,
    #[error("invalid update archive or build mark")]
    Archive,
    #[error("the update must be newer than the installed build")]
    NotNewer,
}

/// The archive digest and signed provenance were checked against this policy.
/// This says nothing about an installed executable or release notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedProvenance {
    pub(crate) commit: String,
    pub(crate) workflow: super::Track,
    pub(crate) target: String,
}

#[cfg(test)]
impl CheckedProvenance {
    pub(crate) fn fixture(workflow: super::Track) -> Self {
        Self {
            commit: "a".repeat(40),
            workflow,
            target: "x86_64-unknown-linux-musl".into(),
        }
    }
}

/// Own the checked download and its sole decoded member. No reopening a
/// download by name or passing a second archive to an extraction tool.
pub struct CheckedArchive {
    pub(crate) provenance: CheckedProvenance,
    archive: Box<[u8]>,
    executable: Box<[u8]>,
    number: u32,
    installed: u32,
}

impl CheckedArchive {
    pub fn bytes(&self) -> &[u8] {
        &self.archive
    }

    pub fn executable(&self) -> &[u8] {
        &self.executable
    }

    pub fn number(&self) -> u32 {
        self.number
    }

    /// The installed build number that [`Self::number`] was compared with.
    pub fn installed(&self) -> u32 {
        self.installed
    }
}

/// Check one raw Sigstore bundle against the complete compressed archive.
/// Success alone does not authorize an install or a service stop.
pub fn preflight(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: Offer<'_>,
) -> Result<CheckedArchive, Refusal> {
    let host = Build::this().ok_or(Refusal::Unmarked)?;
    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        _ => return Err(Refusal::Unsupported),
    };
    check(archive, offer, host.number, target, |digest, policy| {
        authenticate(digest, policy, bundle)
    })
}

/// Test seam: [`preflight`]'s checks and its real signature check on
/// `bundle`, with the two facts it reads from the running binary given
/// instead: the installed build number (from the build mark, absent in a
/// test binary) and the platform target. It lets tests run real checks on
/// retained signed macOS and Linux fixtures from an unmarked test binary.
/// The test-only feature is opt-in and does not change production dispatch.
#[cfg(any(test, feature = "test-simulated-host"))]
pub(crate) fn preflight_as(
    archive: Box<[u8]>,
    bundle: &[u8],
    offer: Offer<'_>,
    installed: u32,
    target: &str,
) -> Result<CheckedArchive, Refusal> {
    check(archive, offer, installed, target, |digest, policy| {
        authenticate(digest, policy, bundle)
    })
}

fn authenticate(digest: Subject, policy: GithubPolicy, bundle: &[u8]) -> Result<(), Refusal> {
    let bundle = Bundle::from_json(bundle).map_err(|_| Refusal::Provenance)?;
    let verifier = Verifier::github_public_good(policy).map_err(|_| Refusal::Provenance)?;
    let report = verifier
        .verify_digest(&digest, &bundle)
        .map_err(|_| Refusal::Provenance)?;
    if report.trust.fingerprint != ROOT {
        return Err(Refusal::Provenance);
    }
    Ok(())
}

fn policy(offer: Offer<'_>, commit: &str) -> Result<GithubPolicy, Refusal> {
    let (path, git_ref) = match offer {
        Offer::Dev => (".github/workflows/dev.yml", "refs/heads/main".to_owned()),
        Offer::Release(tag) => {
            let version = tag.strip_prefix('v').ok_or(Refusal::Unsupported)?;
            let mut parts = version.split('.');
            for _ in 0..3 {
                let part = parts.next().ok_or(Refusal::Unsupported)?;
                if part.is_empty()
                    || !part.bytes().all(|b| b.is_ascii_digit())
                    || (part.len() > 1 && part.starts_with('0'))
                    || part.parse::<u64>().is_err()
                {
                    return Err(Refusal::Unsupported);
                }
            }
            if parts.next().is_some() {
                return Err(Refusal::Unsupported);
            }
            (".github/workflows/release.yml", format!("refs/tags/{tag}"))
        }
    };
    let repo = RepositoryIdentity::parse(REPOSITORY).map_err(|_| Refusal::Provenance)?;
    GithubPolicy::builder()
        .source(SourcePolicy {
            repository: repo
                .clone()
                .with_owner_id(951998)
                .with_repository_id(1424427343),
            git_ref: RefPolicy::Exact(git_ref.clone()),
            commit: Some(CommitSha::new(commit).map_err(|_| Refusal::Archive)?),
        })
        .signer(SignerPolicy {
            repository: repo,
            path: WorkflowPath::new(path).map_err(|_| Refusal::Provenance)?,
            revision: WorkflowRevisionPolicy::Ref(git_ref),
        })
        .build()
        .map_err(|_| Refusal::Provenance)
}

fn check(
    archive: Box<[u8]>,
    offer: Offer<'_>,
    installed: u32,
    target: &str,
    verify: impl FnOnce(Subject, GithubPolicy) -> Result<(), Refusal>,
) -> Result<CheckedArchive, Refusal> {
    if archive.len() > 64 * 1024 * 1024 || archive.get(3) != Some(&8) {
        return Err(Refusal::Archive);
    }
    let digest = Subject::sha256_of(&archive);
    let mut gzip = GzDecoder::new(&archive[..]);
    // Before verification the header can only narrow the certificate policy.
    let name = gzip
        .header()
        .and_then(|h| h.filename())
        .and_then(|s| str::from_utf8(s).ok())
        .ok_or(Refusal::Archive)?;
    let prefix = match offer {
        Offer::Dev => "enclos-v1-dev-",
        Offer::Release(_) => "enclos-v1-release-",
    };
    let (number, commit) = name
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(&format!("-{target}.tar")))
        .and_then(|s| s.split_once('-'))
        .ok_or(Refusal::Archive)?;
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Refusal::Archive);
    }
    verify(digest, policy(offer, commit)?)?;
    let number = number
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == number)
        .ok_or(Refusal::Archive)?;
    if number <= installed {
        return Err(Refusal::NotNewer);
    }
    let commit = commit.to_owned();
    let mut tar = Vec::new();
    const LIMIT: u64 = 256 * 1024 * 1024;
    gzip.by_ref()
        .take(LIMIT + 1)
        .read_to_end(&mut tar)
        .map_err(|_| Refusal::Archive)?;
    if tar.len() as u64 > LIMIT || !gzip.into_inner().is_empty() {
        return Err(Refusal::Archive);
    }
    let size = member_size(&tar).ok_or(Refusal::Archive)?;
    tar.copy_within(512..512 + size, 0);
    tar.truncate(size);
    Ok(CheckedArchive {
        provenance: CheckedProvenance {
            commit,
            workflow: match offer {
                Offer::Release(_) => super::Track::Release,
                Offer::Dev => super::Track::Dev,
            },
            target: target.to_owned(),
        },
        archive,
        executable: tar.into_boxed_slice(),
        number,
        installed,
    })
}

// Accept only the packager's single regular enclos member. No path resolution,
// links, extended headers, concatenated streams or trailing nonzero data.
fn member_size(tar: &[u8]) -> Option<usize> {
    fn octal(field: &[u8]) -> Option<usize> {
        let digits = str::from_utf8(field).ok()?.trim_end_matches(['\0', ' ']);
        if digits.len() == field.len() || !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        usize::from_str_radix(digits, 8).ok()
    }
    let h = tar.get(..512)?;
    if !tar.len().is_multiple_of(512)
        || &h[..6] != b"enclos"
        || h[6..100] != [0; 94]
        || !matches!(h[156], 0 | b'0')
        || h[157..257] != [0; 100]
        || !matches!(&h[257..265], b"ustar\x0000" | b"ustar  \0")
        || h[345..] != [0; 167]
    {
        return None;
    }
    let sum = h[..148]
        .iter()
        .chain(&h[156..])
        .map(|b| usize::from(*b))
        .sum::<usize>()
        + 8 * 32;
    let size = octal(&h[124..136])?;
    if sum != octal(&h[148..156])?
        || size == 0
        || size > tar.len()
        || 512 + size.next_multiple_of(512) + 1024 > tar.len()
        || tar[512 + size..].iter().any(|&b| b != 0)
    {
        return None;
    }
    Some(size)
}
