//! Which build of enclos this is (ADR 0092, proposed): the release and Dev
//! workflows mark what they build with its track, its build number and its
//! commit (`scripts/build-mark.sh`). One built elsewhere, such as with
//! cargo, has no mark.

pub mod archive;

use std::sync::LazyLock;

use serde::Serialize;
use serde_json::{Value, json};

/// The version in `Cargo.toml`, which a Dev build shares with the release
/// before it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Which of the two workflows made a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Track {
    Release,
    Dev,
}

/// The mark of a build one of enclos's workflows made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Build {
    pub track: Track,
    /// How many commits `main` has up to the one built: what a release and
    /// a Dev build are compared by.
    pub number: u32,
    /// The commit, in full.
    pub commit: &'static str,
}

static THIS: LazyLock<Option<Build>> = LazyLock::new(|| {
    Build::read(
        option_env!("ENCLOS_BUILD_TRACK"),
        option_env!("ENCLOS_BUILD_NUMBER"),
        option_env!("ENCLOS_BUILD_COMMIT"),
    )
});

static VERSION_LINE: LazyLock<String> = LazyLock::new(|| version_of(Build::this()));

impl Build {
    /// This program's mark; `None` for one built elsewhere.
    pub fn this() -> Option<Build> {
        *THIS
    }

    /// A mark with a part missing or malformed is none: the workflows check
    /// that what they built says what it should.
    fn read(
        track: Option<&str>,
        number: Option<&str>,
        commit: Option<&'static str>,
    ) -> Option<Build> {
        let track = match track? {
            "release" => Track::Release,
            "dev" => Track::Dev,
            _ => return None,
        };
        let number = number?.parse().ok().filter(|n| *n > 0)?;
        let commit = commit.filter(|c| {
            c.len() == 40 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })?;
        Some(Build {
            track,
            number,
            commit,
        })
    }
}

/// What `enclos --version` says after the name. A release says its version
/// alone, which `install.sh` compares with the release's tag.
pub fn version() -> &'static str {
    &VERSION_LINE
}

fn version_of(build: Option<Build>) -> String {
    match build {
        Some(Build {
            track: Track::Dev,
            number,
            commit,
        }) => format!("{VERSION} (Dev build {number}, {})", &commit[..8]),
        _ => VERSION.to_owned(),
    }
}

/// The version and the mark, for `status` and `doctor` in JSON.
pub fn json() -> Value {
    json!({"version": VERSION, "build": Build::this()})
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "e4cdcbaba8c6d63cfdc48d8d278d9adc643c7d5c";

    #[test]
    fn a_dev_build_says_its_number_and_commit_and_a_release_its_version_alone() {
        let dev = Build::read(Some("dev"), Some("406"), Some(COMMIT));
        assert_eq!(
            version_of(dev),
            format!("{VERSION} (Dev build 406, e4cdcbab)")
        );
        let release = Build::read(Some("release"), Some("407"), Some(COMMIT));
        assert_eq!(release.unwrap().number, 407);
        assert_eq!(version_of(release), VERSION);
        assert_eq!(version_of(None), VERSION);
        assert_eq!(
            serde_json::to_value(dev).unwrap(),
            json!({"track": "dev", "number": 406, "commit": COMMIT})
        );
    }

    #[test]
    fn a_mark_with_a_part_missing_or_malformed_is_none() {
        for (track, number, commit) in [
            (None, Some("406"), Some(COMMIT)),
            (Some("dev"), None, Some(COMMIT)),
            (Some("dev"), Some("406"), None),
            (Some("nightly"), Some("406"), Some(COMMIT)),
            (Some("dev"), Some("0"), Some(COMMIT)),
            (Some("dev"), Some("-1"), Some(COMMIT)),
            (Some("dev"), Some("406"), Some("e4cdcbab")),
            (Some(""), Some(""), Some("")),
        ] {
            assert_eq!(Build::read(track, number, commit), None);
        }
    }
}
