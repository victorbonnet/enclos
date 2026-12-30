//! Public GitHub discovery. Only the track and local architecture are inputs.
//! The stage lives entirely in memory. Drop all bytes after preflight.
use super::coordinator::{Candidate, Offered, SelectedTrack, offer_source};
use super::publication::{
    self, Answer, Ask, ListingError, ORIGIN, REPOSITORY, REQUEST_TIMEOUT, TOTAL_TIMEOUT,
};
use crate::policy::sha256_hex;
use serde::Deserialize;
use std::time::{Duration, Instant};

pub(crate) struct Download {
    pub tag: String,
    pub offer: Offered,
    pub candidate: Candidate,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Empty,
    Invalid,
    Offline,
    Unsupported,
}

impl From<ListingError> for Failure {
    fn from(e: ListingError) -> Self {
        match e {
            ListingError::Unreachable(_)
            | ListingError::RateLimited
            | ListingError::TimedOut
            | ListingError::Status(403 | 429 | 500..=599) => Self::Offline,
            _ => Self::Invalid,
        }
    }
}

pub(crate) fn download(track: SelectedTrack) -> Result<Download, Failure> {
    let agent = publication::agent();
    fetch(track, std::env::consts::ARCH, |ask, timeout| {
        publication::get(&agent, ask, timeout)
    })
}

#[cfg(all(test, target_os = "linux", feature = "test-simulated-host"))]
pub(crate) fn fetch_fixture(
    track: SelectedTrack,
    get: impl FnMut(Ask<'_>, Duration) -> Result<Answer, ListingError>,
) -> Result<Download, Failure> {
    fetch(track, "x86_64", get)
}

fn inspect(
    track: SelectedTrack,
    p: &publication::Publication,
) -> Result<offer_source::Facts<'_>, Failure> {
    p.published_at.ok_or(Failure::Invalid)?;
    offer_source::inspect(
        track,
        Some(offer_source::Publication {
            repository: REPOSITORY,
            tag_name: &p.tag,
            draft: p.draft,
            prerelease: p.prerelease,
        }),
    )
    .map_err(|_| Failure::Invalid)
}

fn fetch(
    track: SelectedTrack,
    arch: &str,
    mut get: impl FnMut(Ask<'_>, Duration) -> Result<Answer, ListingError>,
) -> Result<Download, Failure> {
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(Failure::Unsupported);
    }
    let start = Instant::now();
    let mut request = |ask: Ask<'_>, timeout: Duration| {
        let left = TOTAL_TIMEOUT.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(ListingError::TimedOut);
        }
        let limit = ask.limit;
        let answer = get(ask, left.min(timeout))?;
        if start.elapsed() >= TOTAL_TIMEOUT {
            return Err(ListingError::TimedOut);
        }
        if answer.body().len() > limit {
            return Err(ListingError::TooLarge);
        }
        Ok(answer)
    };
    let publication = match track {
        // GitHub's latest stable release is also the installer's choice.
        SelectedTrack::Release => {
            let url = format!("{ORIGIN}repos/{REPOSITORY}/releases/latest");
            let reply = request(Ask::page(&url), REQUEST_TIMEOUT)?;
            if reply.status() == 404 {
                return Err(Failure::Empty);
            }
            publication::check_status(&reply)?;
            publication::parse_one(reply.body())?
        }
        SelectedTrack::Dev => {
            let all = publication::list_with(TOTAL_TIMEOUT, |url, timeout| {
                request(Ask::page(url), timeout)
            })?;
            let mut newest = None;
            for p in all.iter().filter(|p| !p.draft && p.tag.starts_with("dev-")) {
                let facts = inspect(track, p)?;
                let number = facts.tag[4..]
                    .parse::<u32>()
                    .map_err(|_| Failure::Invalid)?;
                if newest.is_none_or(|(n, _)| number > n) {
                    newest = Some((number, p))
                }
            }
            newest.ok_or(Failure::Empty)?.1.clone()
        }
    };
    let facts = inspect(track, &publication)?;
    let url = format!(
        "https://github.com/{REPOSITORY}/releases/download/{}/enclos-{arch}-unknown-linux-musl.tar.gz",
        facts.tag
    );
    fn asset(url: &str) -> Ask<'_> {
        Ask {
            url,
            accept: "application/octet-stream",
            limit: 64 * 1024 * 1024,
        }
    }
    let mut reply = request(asset(&url), REQUEST_TIMEOUT)?;
    // The download endpoint redirects once to a short-lived signed asset.
    // Never log the location, accept an arbitrary authority or follow a chain.
    if reply.status() == 302 {
        let mut locations = reply.headers().get_all("location").iter();
        let location = locations
            .next()
            .and_then(|v| v.to_str().ok())
            .ok_or(Failure::Invalid)?;
        if locations.next().is_some()
            || !location.starts_with(
                "https://release-assets.githubusercontent.com/github-production-release-asset/",
            )
            || location.contains(['#', '\\'])
            || location.parse::<ureq::http::Uri>().is_err()
        {
            return Err(Failure::Invalid);
        }
        reply = request(asset(location), REQUEST_TIMEOUT)?;
    }
    publication::check_status(&reply)?;
    let archive = reply.into_body().into_boxed_slice();
    let digest = sha256_hex(&archive);
    let url = format!("{ORIGIN}repos/{REPOSITORY}/attestations/sha256:{digest}");
    let reply = request(Ask::page(&url), REQUEST_TIMEOUT)?;
    publication::check_status(&reply)?;
    // Pass the original bundle bytes through without reserializing signed data
    // or collapsing duplicate fields. Refuse ambiguous sets.
    #[derive(Deserialize)]
    struct Attestations {
        attestations: [Attestation; 1],
    }
    #[derive(Deserialize)]
    struct Attestation {
        bundle: Box<serde_json::value::RawValue>,
    }
    let Attestations {
        attestations: [attestation],
    } = serde_json::from_slice(reply.body()).map_err(|_| Failure::Invalid)?;
    Ok(Download {
        tag: facts.tag.to_owned(),
        offer: facts.offer,
        candidate: Candidate {
            archive,
            provenance: attestation.bundle.get().as_bytes().into(),
            requirements: facts.requirements,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::Response;

    fn ok(body: &str) -> Answer {
        Response::new(body.as_bytes().to_vec())
    }
    fn published(tag: &str, pre: bool) -> String {
        format!(
            r#"{{"tag_name":"{tag}","draft":false,"prerelease":{pre},"published_at":"2026-01-01T00:00:00Z"}}"#
        )
    }

    #[test]
    fn exact_asset_and_raw_digest_bundle_on_both_tracks() {
        for (track, tag) in [
            (SelectedTrack::Release, "v1.2.3"),
            (SelectedTrack::Dev, "dev-100"),
        ] {
            let release = published("v1.2.3", false);
            let listing = format!(
                "[{release},{},{}]",
                published("dev-100", true),
                published("dev-99", true)
            );
            let signed = "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?signature=test";
            let mut replies = [
                ok(if track == SelectedTrack::Dev {
                    &listing
                } else {
                    &release
                }),
                Response::builder()
                    .status(302)
                    .header("location", signed)
                    .body(vec![])
                    .unwrap(),
                ok("archive"),
                ok(r#"{"attestations":[{"bundle":{ "payload": 1 }}]}"#),
            ]
            .into_iter();
            let mut urls = vec![];
            let download = fetch(track, "aarch64", |ask, timeout| {
                assert!(timeout <= REQUEST_TIMEOUT);
                urls.push(ask.url.to_string());
                Ok(replies.next().unwrap())
            })
            .unwrap();
            assert_eq!(download.tag, tag);
            assert_eq!(
                urls[1],
                format!(
                    "https://github.com/victorbonnet/enclos/releases/download/{tag}/enclos-aarch64-unknown-linux-musl.tar.gz"
                )
            );
            assert_eq!(urls[2], signed);
            assert_eq!(
                urls[3],
                format!(
                    "https://api.github.com/repos/victorbonnet/enclos/attestations/sha256:{}",
                    sha256_hex(b"archive")
                )
            );
            assert_eq!(&*download.candidate.provenance, br#"{ "payload": 1 }"#);
            assert_eq!(&*download.candidate.archive, b"archive");
            assert_eq!(download.candidate.requirements.repository, REPOSITORY);
        }
    }

    #[test]
    fn fail_closed_without_guessing_an_older_build() {
        assert_eq!(
            fetch(SelectedTrack::Dev, "x86_64", |_, _| Err(
                ListingError::TimedOut
            ))
            .err(),
            Some(Failure::Offline)
        );
        for (body, expected) in [
            ("[]".to_string(), Failure::Empty),
            (
                format!(
                    "[{},{}]",
                    published("dev-8", true),
                    published("dev-09", true)
                ),
                Failure::Invalid,
            ),
            (format!("[{}]", published("dev-9", false)), Failure::Invalid),
            ("[{}]".into(), Failure::Invalid),
        ] {
            assert_eq!(
                fetch(SelectedTrack::Dev, "x86_64", |ask, _| {
                    assert!(ask.url.starts_with(ORIGIN));
                    Ok(ok(&body))
                })
                .err(),
                Some(expected)
            )
        }
        let mut replies = [
            ok(&published("v1.0.0", false)),
            Response::builder()
                .status(302)
                .header(
                    "location",
                    "https://release-assets.githubusercontent.com.example.org/file",
                )
                .body(vec![])
                .unwrap(),
        ]
        .into_iter();
        assert_eq!(
            fetch(SelectedTrack::Release, "x86_64", |_, _| Ok(replies
                .next()
                .unwrap()))
            .err(),
            Some(Failure::Invalid)
        );
    }
}
