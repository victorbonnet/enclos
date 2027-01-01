//! `enclos update` as the CLI calls it: replaces this install's enclos with
//! a downloaded build (ADR 0093, proposed). [`run`] is the one entry. macOS is refused here,
//! before any of the update's own steps; the CLI has by then resolved the
//! install's layout. Linux goes to
//! [`super::coordinator::adapters::snapshot::update`].

use std::path::PathBuf;

use super::coordinator::{Builds, Offered, SelectedTrack, SourceRequirements};
use crate::layout::{Layout, Os};
use crate::model::audit::Actor;

/// What `enclos update` is asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Install a downloaded build, or restore an earlier update that did not
    /// end, in which case this one is not begun.
    Update(Request),
    /// Only settle an earlier update that did not end.
    Recover {
        /// Where enclos is installed, for a copy of the old one that runs
        /// from elsewhere because the installed one does not start; the
        /// program that runs when `None`. From the person, never from the
        /// journal, which must name the same.
        installed: Option<PathBuf>,
    },
}

/// A downloaded build to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The build archive.
    pub archive: PathBuf,
    /// Its GitHub build provenance, a Sigstore bundle.
    pub provenance: PathBuf,
    /// What is offered: a release by its exact tag, or a Dev build.
    pub offer: Offered,
    /// A manual request uses the caller's `--track` without reading the host's
    /// stored selection. A paired worker supplies the confirmed track after
    /// checking it against the host's stored selection under the cooperative lock.
    pub selected: SelectedTrack,
}

/// The build an update installs, as its verified provenance names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub builds: Builds,
    /// Lowercase hex SHA-256 of the archive.
    pub digest: String,
    pub source: SourceRequirements,
}

/// How a run ended. Only a journal read back from the disk says
/// [`Outcome::Updated`] or that a restore ended. That a restore ended does
/// not say that the services serve: only a check after it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The new build is installed, the services that ran before were shown
    /// to serve, and that is recorded. `notes` say what is still left.
    Updated {
        update: Replacement,
        notes: Vec<String>,
    },
    /// This run stopped, installed and restored nothing.
    Refused {
        why: String,
    },
    /// This run's update failed. The previous enclos is in place, and the
    /// services that ran were shown to serve. Recovery preserves live
    /// databases when installation has not begun.
    Restored {
        failure: String,
        notes: Vec<String>,
    },
    /// An earlier update had not ended. It is restored, the services that
    /// ran were shown to serve, and no other update was begun.
    Recovered {
        notes: Vec<String>,
    },
    /// Recovery of the files is recorded, but the restarted services have
    /// not been shown to serve. The remaining copies are kept. `notes` say why.
    RestoredUnconfirmed {
        /// Why this run's own update failed, when it began one.
        failure: Option<String>,
        notes: Vec<String>,
    },
    /// An earlier update had ended, `done` or restored, and only its copies
    /// were left. For a restored one the services were shown to serve now.
    AlreadyEnded {
        done: bool,
        update: Replacement,
        notes: Vec<String>,
    },
    NothingToRecover,
    /// The host may be between two builds, or its services stopped. The
    /// journal and the copies are kept for the next run, which goes on from
    /// them.
    Unfinished {
        /// Why this run's own update failed, when it began one.
        failure: Option<String>,
        /// Why it was not settled.
        why: String,
    },
}

/// Runs what is `asked` on the install `layout` names, for `by`.
pub fn run(layout: &Layout, by: &Actor, asked: &Asked) -> Outcome {
    run_guarded(layout, by, asked, None)
}

/// An additional condition on a fresh install, checked under the writer
/// lock against the actual verification and service inventory. A paired run must refuse
/// an unfinished transaction before attempting any recovery.
pub(crate) type BeforeInstall<'a> =
    dyn Fn(&super::coordinator::Verified, &[crate::service::ServiceLabel]) -> bool + 'a;

pub(crate) fn run_guarded(
    layout: &Layout,
    by: &Actor,
    asked: &Asked,
    check: Option<&BeforeInstall<'_>>,
) -> Outcome {
    run_on(Os::current(), || {
        #[cfg(target_os = "linux")]
        return super::coordinator::adapters::snapshot::update::run(layout, by, asked, check);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (layout, by, asked, check);
            Outcome::Refused {
                why: "host update is not supported here".into(),
            }
        }
    })
}

fn run_on(os: Os, update: impl FnOnce() -> Outcome) -> Outcome {
    match os {
        Os::Linux => update(),
        Os::MacOs => Outcome::Refused {
            why: "host update is not supported on macOS".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The choice by platform alone, wherever this runs: no macOS is tested.
    #[test]
    fn macos_is_refused_before_the_update_is_entered() {
        let refused = run_on(Os::MacOs, || panic!("the update ran"));
        assert_eq!(
            refused,
            Outcome::Refused {
                why: "host update is not supported on macOS".into()
            }
        );
        let ran = run_on(Os::Linux, || Outcome::NothingToRecover);
        assert_eq!(ran, Outcome::NothingToRecover);
    }
}
