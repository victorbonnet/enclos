//! Whether the disk enclos keeps its data on is about to be full: then a
//! sandbox's proxy can record no connection and refuses them all (ADR
//! 0027), and nothing enclos would keep is kept.

use std::io;
use std::path::Path;

use serde::Serialize;

use crate::engine::human_bytes;
use crate::host::HostCheck;

/// Below this, a disk is low on space whatever its size.
const LEAST: u64 = 1_000_000_000;
/// A share of a disk below which it is low on space, 5 %, up to [`MOST`].
const SHARE: u64 = 20;
/// Above this, a disk is not low on space whatever its size.
const MOST: u64 = 5_000_000_000;

/// The space of the disk that holds a path, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiskSpace {
    /// What this user's programs can still take.
    pub free: u64,
    pub total: u64,
    /// Whether so little is free that the user should make room.
    pub low: bool,
}

impl DiskSpace {
    fn of(free: u64, total: u64) -> DiskSpace {
        DiskSpace {
            free,
            total,
            low: free < (total / SHARE).clamp(LEAST, MOST),
        }
    }

    /// What it means, when it is low.
    pub fn warning(&self) -> Option<String> {
        self.low.then(|| {
            format!(
                "only {} free of {}: once the disk is full, the proxies refuse every connection, as they can record none",
                human_bytes(self.free),
                human_bytes(self.total)
            )
        })
    }
}

/// The space of the disk that holds `path`, or the closest folder above it
/// that is there. One system call: cheap enough to ask often.
pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    let mut missing = None;
    for folder in path.ancestors() {
        match rustix::fs::statvfs(folder) {
            Ok(found) => {
                return Ok(DiskSpace::of(
                    found.f_bavail.saturating_mul(found.f_frsize),
                    found.f_blocks.saturating_mul(found.f_frsize),
                ));
            }
            Err(e) if e == rustix::io::Errno::NOENT => missing = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(missing.unwrap_or(rustix::io::Errno::NOENT).into())
}

/// `enclos doctor`'s line on the disk that holds `data`.
pub fn check(data: &Path) -> HostCheck {
    let what = "disk space";
    match disk_space(data) {
        Ok(space) => match space.warning() {
            None => HostCheck::fine(what, format!("{} free", human_bytes(space.free))),
            Some(warning) => HostCheck::note(
                what,
                warning,
                Some(format!(
                    "make room on the disk that holds {}; `enclos status` shows what each sandbox takes",
                    data.display()
                )),
            ),
        },
        Err(e) => HostCheck::note(
            what,
            format!("cannot tell what is free for {}: {e}", data.display()),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_is_low_below_a_share_of_it_within_limits() {
        const GB: u64 = 1_000_000_000;
        for (free, total, low) in [
            (GB - 1, 8 * GB, true),
            (GB, 8 * GB, false),
            (2 * GB, 50 * GB, true),
            (3 * GB, 50 * GB, false),
            (4 * GB, 4000 * GB, true),
            (6 * GB, 4000 * GB, false),
            (0, 0, true),
        ] {
            assert_eq!(DiskSpace::of(free, total).low, low, "{free} of {total}");
        }
        assert_eq!(DiskSpace::of(6 * GB, 50 * GB).warning(), None);
        let warning = DiskSpace::of(GB / 2, 50 * GB).warning().unwrap();
        assert!(warning.contains("500 MB free of 50 GB"), "{warning}");
    }

    #[test]
    fn the_disk_of_a_folder_not_made_yet_is_that_of_the_one_above() {
        let dir = tempfile::tempdir().unwrap();
        let there = disk_space(dir.path()).unwrap();
        let not_yet = disk_space(&dir.path().join("a/b")).unwrap();
        assert!(there.total > 0);
        assert_eq!(there.total, not_yet.total);
    }
}
