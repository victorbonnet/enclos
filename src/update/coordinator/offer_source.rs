//! Read-only identity check for one injected publication (proposed ADRs 0092/0093).
//! This is a projection of release metadata, not a wire format or a live lookup.
//! Stage 5 integration still needs a bounded host client to establish the latest
//! stable release or highest published Dev number across all pages, and bind
//! that exact publication to the archive and provenance it retrieves.
//! Only preflight authenticates bytes and checks forward progress. In particular,
//! a Dev tag's number must still be matched to the checked build before use.

use super::{Offered, REPOSITORY, SelectedTrack, SourceRequirements};

pub struct Publication<'a> {
    /// Repository identity established by the source adapter, not inferred from the tag.
    pub repository: &'a str,
    pub tag_name: &'a str,
    pub draft: bool,
    pub prerelease: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Facts<'a> {
    /// Keep the exact publication even though Offered::Dev carries no number.
    pub tag: &'a str,
    pub offer: Offered,
    pub requirements: SourceRequirements,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No source record was supplied; this does not mean no update is available.
    Unavailable,
    WrongRepository,
    Draft,
    InvalidForTrack,
    TooLong,
}

/// Validate only the supplied record. Absence says nothing about currency.
pub fn inspect(
    selected: SelectedTrack,
    publication: Option<Publication<'_>>,
) -> Result<Facts<'_>, Refusal> {
    let record = publication.ok_or(Refusal::Unavailable)?;
    if record.repository != REPOSITORY {
        return Err(Refusal::WrongRepository);
    }
    if record.draft {
        return Err(Refusal::Draft);
    }
    let tag = record.tag_name;
    // Bound work before splitting, parsing or copying any tag. Archive policy
    // accepts three decimal u64s only, even when release.yml permits metadata.
    let limit = match selected {
        SelectedTrack::Release => 1 + 3 * 20 + 2,
        SelectedTrack::Dev => 4 + 10, // dev- and a positive u32
    };
    if tag.len() > limit {
        return Err(Refusal::TooLong);
    }
    let offer = match selected {
        SelectedTrack::Release if !record.prerelease && release_tag(tag) => {
            Offered::Release(tag.to_owned())
        }
        SelectedTrack::Dev if record.prerelease && dev_tag(tag) => Offered::Dev,
        _ => return Err(Refusal::InvalidForTrack),
    };
    Ok(Facts {
        tag,
        requirements: offer.source(),
        offer,
    })
}

fn release_tag(tag: &str) -> bool {
    let Some(version) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = version.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            (part == "0" || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u64>().is_ok()
        })
    }) && parts.next().is_none()
}

fn dev_tag(tag: &str) -> bool {
    tag.strip_prefix("dev-").is_some_and(|number| {
        !number.starts_with('0')
            && number.bytes().all(|b| b.is_ascii_digit())
            && number.parse::<u32>().is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::SelectedTrack::{Dev, Release};
    use super::*;

    // Synthetic records only. No GitHub, host state or candidate verification.
    fn fixture(tag: &str, prerelease: bool) -> Publication<'_> {
        Publication {
            repository: "victorbonnet/enclos",
            tag_name: tag,
            draft: false,
            prerelease,
        }
    }

    #[test]
    fn fixture_identities_keep_exact_tags_and_derive_policy() {
        let release = inspect(Release, Some(fixture("v0.7.0", false))).unwrap();
        assert_eq!(release.tag, "v0.7.0");
        assert_eq!(release.offer, Offered::Release("v0.7.0".into()));
        assert_eq!(release.requirements.repository, "victorbonnet/enclos");
        assert_eq!(release.requirements.workflow, "release.yml");
        assert_eq!(release.requirements.reference, "refs/tags/v0.7.0");

        let dev = inspect(Dev, Some(fixture("dev-42", true))).unwrap();
        assert_eq!(dev.tag, "dev-42");
        assert_eq!(dev.offer, Offered::Dev);
        assert_eq!(dev.requirements.repository, "victorbonnet/enclos");
        assert_eq!(dev.requirements.workflow, "dev.yml");
        assert_eq!(dev.requirements.reference, "refs/heads/main");
    }

    #[test]
    fn refuses_missing_foreign_draft_and_mismatched_fixtures() {
        assert_eq!(inspect(Dev, None), Err(Refusal::Unavailable));
        let mut foreign = fixture("dev-1", true);
        foreign.repository = "other/enclos";
        assert_eq!(inspect(Dev, Some(foreign)), Err(Refusal::WrongRepository));
        let mut draft = fixture("v1.2.3", false);
        draft.draft = true;
        assert_eq!(inspect(Release, Some(draft)), Err(Refusal::Draft));
        for (track, tag, prerelease) in [
            (Release, "dev-1", true),
            (Dev, "v1.2.3", false),
            (Dev, "dev-1", false),
            (Release, "v1.2.3", true),
        ] {
            assert_eq!(
                inspect(track, Some(fixture(tag, prerelease))),
                Err(Refusal::InvalidForTrack)
            );
        }
    }

    #[test]
    fn malformed_fixture_tags_are_never_normalized() {
        for tag in [
            "",
            "1.2.3",
            "v1.2",
            "v1..3",
            "v1.2.3.4",
            "v01.2.3",
            "v1.+2.3",
            "v1.2.3-rc.1",
            "v1.2.3+meta",
            "v1.2.3\n",
            "v18446744073709551616.0.0",
        ] {
            assert_eq!(
                inspect(Release, Some(fixture(tag, false))),
                Err(Refusal::InvalidForTrack),
                "{tag:?}"
            );
        }
        for tag in [
            "dev-",
            "dev-0",
            "dev-01",
            "dev-+1",
            "dev-１",
            "dev-1/2",
            "dev-4294967296",
        ] {
            assert_eq!(
                inspect(Dev, Some(fixture(tag, true))),
                Err(Refusal::InvalidForTrack),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn fixture_tag_limits_are_inclusive() {
        let max = u64::MAX;
        let release = format!("v{max}.{max}.{max}");
        for (track, tag, prerelease) in [
            (Release, release.as_str(), false),
            (Dev, "dev-4294967295", true),
        ] {
            assert!(inspect(track, Some(fixture(tag, prerelease))).is_ok());
            let longer = format!("{tag}0");
            assert_eq!(
                inspect(track, Some(fixture(&longer, prerelease))),
                Err(Refusal::TooLong)
            );
        }
    }
}
