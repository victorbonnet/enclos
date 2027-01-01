//! `enclos update`: replaces this install's enclos with a downloaded build,
//! or restores one an earlier update left halfway (`enclos::update::host`).
//! Linux only, and hidden: it was shown with simulated services alone, not
//! yet on a real host (design §8). `enclos update-health` is what an update
//! asks the installed program, the new one or the one put back.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, ValueEnum};

use enclos::engine::Engine;
use enclos::error::{Error, Result, exit};
use enclos::layout::Layout;
use enclos::model::audit::Actor;
use enclos::model::plan::{Confirm, Plan};
use enclos::service::ServiceLabel;
use enclos::update::coordinator::{Offered, SelectedTrack};
use enclos::update::host::{self, Asked, Outcome, Replacement, Request};

use crate::cli::output;

#[derive(Args)]
pub struct UpdateArgs {
    /// Internal service entry. The request comes only from a durable bridge claim.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["archive", "provenance", "track", "release", "dev", "recover", "installed"]
    )]
    paired_operation: Option<String>,
    /// The downloaded build archive, read whole (at most 64 MiB).
    #[arg(long, value_name = "PATH", required_unless_present_any = ["recover", "paired_operation"])]
    archive: Option<PathBuf>,
    /// The archive's GitHub build provenance: its Sigstore bundle.
    #[arg(long, value_name = "PATH", required_unless_present_any = ["recover", "paired_operation"])]
    provenance: Option<PathBuf>,
    /// For a manual update, --track supplies the track. An offer on another
    /// track is refused; stored selection is neither read nor changed. The
    /// paired worker checks the host's stored selection and holds the
    /// cooperative selection lock while it runs the update.
    #[arg(long, value_enum, required_unless_present_any = ["recover", "paired_operation"])]
    track: Option<TrackArg>,
    /// The offer is the release with this exact tag, such as v0.7.0.
    #[arg(
        long,
        value_name = "TAG",
        conflicts_with = "dev",
        required_unless_present_any = ["dev", "recover", "paired_operation"]
    )]
    release: Option<String>,
    /// The offer is a Dev build.
    #[arg(long)]
    dev: bool,
    /// Install nothing: restore an update that did not end, or remove what
    /// one that ended left.
    #[arg(
        long,
        conflicts_with_all = ["archive", "provenance", "track", "release", "dev"]
    )]
    recover: bool,
    /// Where enclos is installed, when this is a copy of the old enclos run
    /// from elsewhere because the installed one does not start.
    // clap does not hold `requires` against an argument `--recover`
    // conflicts with, so those are named too.
    #[arg(
        long,
        value_name = "PATH",
        requires = "recover",
        conflicts_with_all = ["archive", "provenance", "track", "release", "dev"]
    )]
    installed: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum TrackArg {
    Release,
    Dev,
}

impl UpdateArgs {
    fn asked(self) -> Asked {
        // clap requires all of them unless `--recover` is given.
        let (Some(archive), Some(provenance), Some(track)) =
            (self.archive, self.provenance, self.track)
        else {
            return Asked::Recover {
                installed: self.installed,
            };
        };
        Asked::Update(Request {
            archive,
            provenance,
            offer: match self.release {
                Some(tag) => Offered::Release(tag),
                None => Offered::Dev,
            },
            selected: match track {
                TrackArg::Release => SelectedTrack::Release,
                TrackArg::Dev => SelectedTrack::Dev,
            },
        })
    }
}

pub fn run(layout: &Layout, by: &Actor, confirm: Confirm, args: UpdateArgs) -> Result<u8> {
    if let Some(key) = &args.paired_operation {
        if confirm != Confirm::Yes {
            return Err(Error::NeedsConfirmation {
                what: "running a confirmed host update".into(),
            });
        }
        return match enclos::bridge::server::run_paired_update(layout, key) {
            Ok(outcome) => Ok(Told::of(&outcome, false).print()),
            Err(_) => {
                eprintln!("enclos: the paired update could not be confirmed");
                Ok(exit::ERROR)
            }
        };
    }
    entry(confirm, args, |asked| host::run(layout, by, asked))
}

/// The command's one implementation, over the update itself: production
/// passes [`host::run`].
fn entry(confirm: Confirm, args: UpdateArgs, update: impl FnOnce(&Asked) -> Outcome) -> Result<u8> {
    let asked = args.asked();
    let (what, change) = match &asked {
        Asked::Update(request) => (
            "updating enclos stops every service of this install and starts them again, which interrupts the work of their agents, and it",
            format!(
                "check {} and its provenance; if it is a newer build of enclos on this track, stop every service of this install, replace enclos, migrate its databases and start the services again; first restore an earlier update that did not end, and then install nothing",
                request.archive.display()
            ),
        ),
        Asked::Recover { .. } => (
            "restoring an update that did not end can stop and start every service of this install, and it",
            "restore an update of enclos that did not end, or remove the copies one that ended left"
                .to_owned(),
        ),
    };
    match confirm {
        Confirm::Yes => {}
        Confirm::Ask => return Err(Error::NeedsConfirmation { what: what.into() }),
        Confirm::DryRun => {
            output::show_plan(&Plan {
                changes: vec![change],
                ..Plan::default()
            });
            return Ok(exit::OK);
        }
    }
    let outcome = update(&asked);
    let told = Told::of(&outcome, matches!(asked, Asked::Recover { .. }));
    Ok(told.print())
}

/// An outcome as it is told: a word for a script, a sentence for a person,
/// and the command's exit code.
struct Told {
    word: &'static str,
    said: String,
    code: u8,
    update: Option<Replacement>,
    notes: Vec<String>,
}

impl Told {
    /// Only what was asked for is a success: an update that restored an
    /// earlier one installed nothing, and a restore whose services were not
    /// shown to serve is not known to have brought the host back.
    fn of(outcome: &Outcome, recover: bool) -> Told {
        const AGAIN: &str = "Run `enclos --yes update --recover` once what stopped it is mended: it goes on from there";
        // Which copy, and how it is run, is the procedure's to say.
        const FROM_A_COPY: &str = "If the installed enclos does not start, recovery needs a copy of the previous executable and `--installed <path>`: follow the `Recovery procedure` in `docs/design.md` in the enclos repository";
        let told = |word, said: String, ok: bool| Told {
            word,
            said,
            code: match ok {
                true => exit::OK,
                false => exit::ERROR,
            },
            update: None,
            notes: Vec::new(),
        };
        match outcome {
            Outcome::Updated { update, notes } => Told {
                update: Some(update.clone()),
                notes: notes.clone(),
                ..told(
                    "updated",
                    format!(
                        "enclos was updated from build {} to build {}, and the services that ran before serve again.",
                        update.builds.installed, update.builds.candidate
                    ),
                    true,
                )
            },
            Outcome::Refused { why } => told(
                "refused",
                format!("the update was refused, and nothing was stopped or installed: {why}"),
                false,
            ),
            Outcome::Restored { failure, notes } => Told {
                notes: notes.clone(),
                ..told(
                    "restored",
                    format!(
                        "the update failed ({failure}). The previous enclos is in place and the services that ran before serve again."
                    ),
                    false,
                )
            },
            Outcome::Recovered { notes } => Told {
                notes: notes.clone(),
                ..told(
                    "recovered",
                    match recover {
                        true => "Recovery finished. The previous enclos is in place and the services that ran before serve again.".to_owned(),
                        false => "an earlier update did not end, and was restored first; nothing was installed. Run the command again to update".to_owned(),
                    },
                    recover,
                )
            },
            Outcome::RestoredUnconfirmed { failure, notes } => {
                let first = match failure {
                    Some(failure) => format!("the update failed: {failure}. The"),
                    None => "an earlier update was undone, and nothing was installed. The".into(),
                };
                Told {
                    notes: notes.clone(),
                    ..told(
                        "restored_unconfirmed",
                        format!(
                            "{first} enclos from before it and its databases are in place, but its services were not confirmed to serve. Look at the services, then run `enclos --yes update --recover`: it checks them again and leaves the databases in place"
                        ),
                        false,
                    )
                }
            }
            Outcome::AlreadyEnded {
                done,
                update,
                notes,
            } => Told {
                update: Some(update.clone()),
                notes: notes.clone(),
                ..told(
                    match done {
                        true => "already_updated",
                        false => "already_restored",
                    },
                    match done {
                        true => format!(
                            "The last update, to build {}, was done; only its copies were left.",
                            update.builds.candidate
                        ),
                        false => format!(
                            "The last update, to build {}, was restored; only its copies were left.",
                            update.builds.candidate
                        ),
                    },
                    true,
                )
            },
            Outcome::NothingToRecover => told(
                "nothing_to_recover",
                "No update is left to restore.".to_owned(),
                true,
            ),
            Outcome::Unfinished { failure, why } => {
                let first = match failure {
                    Some(failure) => format!("the update failed ({failure}), and "),
                    None => String::new(),
                };
                told(
                    "unfinished",
                    format!(
                        "{first}the host was not confirmed as updated or restored: {why}. Services may be stopped. {AGAIN}. {FROM_A_COPY}"
                    ),
                    false,
                )
            }
        }
    }

    fn print(self) -> u8 {
        if output::json() {
            let document = serde_json::json!({
                "outcome": self.word,
                "update": self.update.as_ref().map(|u| serde_json::json!({
                    "build_before": u.builds.installed,
                    "build": u.builds.candidate,
                    "sha256": u.digest,
                    "source": {
                        "repository": u.source.repository,
                        "workflow": u.source.workflow,
                        "reference": u.source.reference,
                    },
                })),
                "notes": self.notes,
            });
            return output::conclude(document, self.code, || self.said);
        }
        match self.code {
            exit::OK => println!("{}", self.said),
            _ => eprintln!("error: {}", self.said),
        }
        for note in &self.notes {
            output::note(note);
        }
        self.code
    }
}

#[derive(Args)]
pub struct UpdateHealthArgs {
    /// A service that must serve, by its label. With none, only the state
    /// database is read.
    #[arg(long = "unit", value_name = "LABEL", value_parser = label)]
    units: Vec<ServiceLabel>,
    /// How long they may take to.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    wait: u32,
    /// How long they must then go on without a restart.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    steady: u32,
}

fn label(text: &str) -> std::result::Result<ServiceLabel, String> {
    ServiceLabel::parse(text).ok_or_else(|| format!("{text:?} is not an enclos service label"))
}

/// Exits 0 only when each service serves. An update of any later build runs
/// this command of the build it installed, so its name, its arguments and
/// what 0 means do not change.
pub fn health(engine: &Engine, args: UpdateHealthArgs) -> Result<u8> {
    let seconds = |n: u32| Duration::from_secs(n.into());
    engine.services_serve(&args.units, seconds(args.wait), seconds(args.steady))?;
    match output::json() {
        true => output::emit(&serde_json::json!({"serve": true})),
        false => println!("Every service asked about serves."),
    }
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;
    use crate::{Cli, Command};
    use enclos::update::coordinator::{Builds, SourceRequirements};

    fn parse(args: &[&str]) -> std::result::Result<UpdateArgs, clap::Error> {
        let cli = Cli::try_parse_from(["enclos", "update"].iter().chain(args))?;
        match cli.command {
            Command::Update(args) => Ok(args),
            _ => panic!("not update"),
        }
    }

    const FILES: [&str; 4] = ["--archive", "/a", "--provenance", "/b"];

    fn dev() -> UpdateArgs {
        parse(&[&FILES[..], &["--track", "dev", "--dev"]].concat()).expect("parses")
    }

    fn recover() -> UpdateArgs {
        parse(&["--recover"]).expect("parses")
    }

    fn replacement() -> Replacement {
        Replacement {
            builds: Builds {
                installed: 7,
                candidate: 9,
            },
            digest: "ab".repeat(32),
            source: SourceRequirements {
                repository: "r".into(),
                workflow: "w".into(),
                reference: "f".into(),
            },
        }
    }

    #[test]
    fn paired_worker_is_exclusive_and_needs_yes() {
        let key = "a".repeat(64);
        let args = ["--paired-operation", key.as_str()];
        assert!(parse(&args).is_ok());
        assert!(parse(&[&args[..], &["--recover"]].concat()).is_err());
        assert!(parse(&[&args[..], &FILES[..], &["--dev", "--track", "dev"]].concat()).is_err());
        let layout = Layout::at("unused");
        let actor = Actor::on_this_host("fixture".to_owned());
        for confirm in [Confirm::Ask, Confirm::DryRun] {
            assert!(matches!(
                run(&layout, &actor, confirm, parse(&args).unwrap()),
                Err(Error::NeedsConfirmation { .. })
            ));
        }
    }

    #[test]
    fn both_commands_are_hidden() {
        let cli = Cli::command();
        for name in ["update", "update-health"] {
            let command = cli.find_subcommand(name).expect("exists");
            assert!(command.is_hide_set(), "{name}");
        }
    }

    #[test]
    fn the_track_help_tells_manual_and_paired_updates_apart() {
        let mut cli = Cli::command();
        let command = cli.find_subcommand_mut("update").expect("exists");
        let help = command.render_long_help().to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for part in [
            "For a manual update, --track supplies the track",
            "An offer on another track is refused",
            "stored selection is neither read nor changed",
            "The paired worker checks the host's stored selection",
            "holds the cooperative selection lock while it runs the update",
        ] {
            assert!(help.contains(part), "{part}: {help}");
        }
    }

    #[test]
    fn an_update_names_its_files_track_and_one_offer_and_a_recovery_none() {
        for wrong in [
            &["--track", "dev", "--dev"][..],
            &["--archive", "/a", "--track", "dev", "--dev"],
            &[&FILES[..], &["--dev"]].concat(),
            &[&FILES[..], &["--track", "dev"]].concat(),
            &[
                &FILES[..],
                &["--track", "dev", "--dev", "--release", "v1.0.0"],
            ]
            .concat(),
            &["--recover", "--dev"],
            &["--recover", "--archive", "/a"],
            &[],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
        let installed = Asked::Recover { installed: None };
        assert_eq!(recover().asked(), installed);
        let from_a_copy = parse(&["--recover", "--installed", "/bin/enclos"]);
        assert_eq!(
            from_a_copy.expect("parses").asked(),
            Asked::Recover {
                installed: Some("/bin/enclos".into())
            }
        );
        let update = [
            &FILES[..],
            &["--track", "dev", "--dev", "--installed", "/x"],
        ];
        assert!(parse(&update.concat()).is_err());
        let release = [&FILES[..], &["--track", "dev", "--release", "v1.0.0"]].concat();
        assert_eq!(
            parse(&release).expect("parses").asked(),
            Asked::Update(Request {
                archive: "/a".into(),
                provenance: "/b".into(),
                // Taken apart: the update refuses the mismatch.
                offer: Offered::Release("v1.0.0".into()),
                selected: SelectedTrack::Dev,
            })
        );
    }

    #[test]
    fn nothing_runs_without_yes_or_in_a_dry_run() {
        for args in [dev, recover] {
            let refused = entry(Confirm::Ask, args(), |_| panic!("ran"));
            assert_eq!(
                refused.expect_err("asks").exit_code(),
                exit::NEEDS_CONFIRMATION
            );
            let shown = entry(Confirm::DryRun, args(), |_| panic!("ran"));
            assert_eq!(shown.expect("shown"), exit::OK);
        }
    }

    fn assert_confirmed_recovery(message: &str) {
        assert!(
            message.contains("`enclos --yes update --recover`"),
            "{message}"
        );
        assert!(!message.contains("enclos update --recover"), "{message}");
    }

    /// Only what was asked for exits 0, and no text claims more than its
    /// outcome does.
    #[test]
    fn each_outcome_is_told_as_it_is() {
        let notes = || vec!["left".to_owned()];
        let (failure, why) = ("broke".to_owned(), "disk".to_owned());
        let updated = Outcome::Updated {
            update: replacement(),
            notes: notes(),
        };
        let recovered = Outcome::Recovered { notes: notes() };
        let ended = |done| Outcome::AlreadyEnded {
            done,
            update: replacement(),
            notes: notes(),
        };
        let restored = Outcome::Restored {
            failure: failure.clone(),
            notes: notes(),
        };
        let unconfirmed = |failure| Outcome::RestoredUnconfirmed {
            failure,
            notes: notes(),
        };
        let failed_unconfirmed = unconfirmed(Some(failure.clone()));
        let unfinished = Outcome::Unfinished {
            failure: Some(failure),
            why: why.clone(),
        };
        for (args, outcome, word, code) in [
            (dev as fn() -> UpdateArgs, updated, "updated", exit::OK),
            (dev, Outcome::Refused { why }, "refused", exit::ERROR),
            (dev, restored, "restored", exit::ERROR),
            (dev, recovered.clone(), "recovered", exit::ERROR),
            (recover, recovered, "recovered", exit::OK),
            (recover, ended(true), "already_updated", exit::OK),
            (recover, ended(false), "already_restored", exit::OK),
            (
                recover,
                Outcome::NothingToRecover,
                "nothing_to_recover",
                exit::OK,
            ),
            (dev, unfinished, "unfinished", exit::ERROR),
            (dev, failed_unconfirmed, "restored_unconfirmed", exit::ERROR),
            (dev, unconfirmed(None), "restored_unconfirmed", exit::ERROR),
            (
                recover,
                unconfirmed(None),
                "restored_unconfirmed",
                exit::ERROR,
            ),
        ] {
            let told = Told::of(&outcome, args().recover);
            assert_eq!((told.word, told.code), (word, code));
            assert_eq!(
                told.said.contains("was updated"),
                word == "updated",
                "{}",
                told.said
            );
            if word == "unfinished" {
                assert!(told.said.contains("broke") && told.said.contains("disk"));
                assert_confirmed_recovery(&told.said);
                for part in [
                    "If the installed enclos does not start",
                    "a copy of the previous executable and `--installed <path>`",
                    "the `Recovery procedure` in `docs/design.md` in the enclos repository",
                ] {
                    assert!(told.said.contains(part), "{part}: {}", told.said);
                }
            }
            assert_eq!(
                told.said.contains("not confirmed to serve"),
                word == "restored_unconfirmed",
                "{}",
                told.said
            );
            if word == "restored_unconfirmed" {
                assert_eq!(told.notes, ["left"]);
                assert_confirmed_recovery(&told.said);
            }
            let ran = entry(Confirm::Yes, args(), |_| outcome).expect("runs");
            assert_eq!(ran, code, "{word}");
        }
    }
}
