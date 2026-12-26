//! `enclos verify-update`: check a downloaded enclos build archive and its
//! build provenance as an update would before it stops anything. Hidden,
//! and verification only: it never stops, restarts or installs anything,
//! writes no update journal, and cannot apply an update
//! (`enclos::update::coordinator::inert`). It opens nothing of the enclos
//! folder.

use std::path::PathBuf;

use clap::{ArgGroup, Args, ValueEnum};

use enclos::error::{Result, exit};
use enclos::service::ServiceLabel;
use enclos::update::coordinator::inert::{self, Input, Passed, Refused};
use enclos::update::coordinator::{Offered, SelectedTrack};

/// What `--help` ends with, so that no one reads the command as an update.
const INERT: &str = "Verification only: this command never stops, restarts or installs anything, writes no update journal, and cannot apply an update.";

#[derive(Args)]
#[command(
    group(ArgGroup::new("offer").required(true).args(["release", "dev"])),
    after_help = INERT,
)]
pub struct VerifyUpdateArgs {
    /// The downloaded build archive, read whole (at most 64 MiB).
    #[arg(long, value_name = "PATH")]
    archive: PathBuf,
    /// The archive's GitHub build provenance: its Sigstore bundle.
    #[arg(long, value_name = "PATH")]
    provenance: PathBuf,
    /// The update track this host follows. Given here, as no selection is
    /// stored yet; an offer on another track is refused.
    #[arg(long, value_enum)]
    track: TrackArg,
    /// The offer is the release with this exact tag, such as v0.7.0.
    #[arg(long, value_name = "TAG")]
    release: Option<String>,
    /// The offer is a Dev build.
    #[arg(long)]
    dev: bool,
    /// A service an update would stop and start again, by its label; at
    /// least one. None is stopped.
    #[arg(long = "unit", value_name = "LABEL", required = true, value_parser = label)]
    units: Vec<ServiceLabel>,
}

#[derive(Clone, Copy, ValueEnum)]
enum TrackArg {
    Release,
    Dev,
}

fn label(text: &str) -> std::result::Result<ServiceLabel, String> {
    ServiceLabel::parse(text).ok_or_else(|| format!("{text:?} is not an enclos service label"))
}

impl VerifyUpdateArgs {
    fn input(self) -> Input {
        let offer = match self.release {
            Some(tag) => Offered::Release(tag),
            None => Offered::Dev,
        };
        Input {
            archive: self.archive,
            provenance: self.provenance,
            offer,
            selected: match self.track {
                TrackArg::Release => SelectedTrack::Release,
                TrackArg::Dev => SelectedTrack::Dev,
            },
            units: self.units,
        }
    }
}

pub fn run(args: VerifyUpdateArgs) -> Result<u8> {
    let input = args.input();
    Ok(report(&input, inert::check(&input)))
}

/// Prints the check's result and returns the command's exit code: 0 when
/// the build passed, 1 when it was refused.
fn report(input: &Input, result: std::result::Result<Passed, Refused>) -> u8 {
    use std::io::Write as _;
    let code = match result {
        Ok(_) => exit::OK,
        Err(_) => exit::ERROR,
    };
    if crate::cli::output::json() {
        let document = match &result {
            Ok(passed) => serde_json::json!({
                "verified": true,
                "applied": false,
                "sha256": passed.digest,
                "source": {
                    "repository": passed.source.repository,
                    "workflow": passed.source.workflow,
                    "reference": passed.source.reference,
                },
            }),
            Err(_) => serde_json::json!({"verified": false, "applied": false}),
        };
        return crate::cli::output::conclude(document, code, || match &result {
            Ok(_) => String::new(),
            Err(refused) => format!("refused: {refused}; nothing was stopped or installed"),
        });
    }
    match &result {
        Ok(passed) => {
            println!(
                "Verified: {} is a build of {} by {} on {}, sha256 {}.",
                input.archive.display(),
                passed.source.repository,
                passed.source.workflow,
                passed.source.reference,
                passed.digest
            );
            println!("Nothing was stopped or installed. {INERT}");
        }
        Err(refused) => {
            let _ = writeln!(
                std::io::stderr(),
                "error: refused: {refused}; nothing was stopped or installed. {INERT}"
            );
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;
    use crate::{Cli, Command};

    fn parse(args: &[&str]) -> std::result::Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("enclos").chain(args.iter().copied()))
    }

    fn args(cli: Cli) -> VerifyUpdateArgs {
        match cli.command {
            Command::VerifyUpdate(args) => args,
            _ => panic!("not verify-update"),
        }
    }

    #[test]
    fn the_command_is_hidden_and_its_help_says_it_cannot_apply_an_update() {
        let mut cli = Cli::command();
        let command = cli
            .find_subcommand_mut("verify-update")
            .expect("verify-update exists");
        assert!(command.is_hide_set());
        let help = command.render_long_help().to_string();
        assert!(help.contains("cannot apply an update"), "{help}");
        assert!(help.contains("never stops, restarts or installs"), "{help}");
    }

    #[test]
    fn the_cli_refuses_an_empty_unit_list() {
        let got = parse(&[
            "verify-update",
            "--archive",
            "/a",
            "--provenance",
            "/b",
            "--track",
            "dev",
            "--dev",
        ]);
        assert!(got.is_err(), "no --unit must not parse");
    }

    #[test]
    fn the_cli_refuses_an_offer_that_is_neither_or_both_a_release_and_dev() {
        let base = [
            "verify-update",
            "--archive",
            "/a",
            "--provenance",
            "/b",
            "--track",
            "release",
            "--unit",
            "enclos.x.sb.first",
        ];
        assert!(parse(&base).is_err(), "no offer");
        let both: Vec<&str> = base
            .iter()
            .copied()
            .chain(["--release", "v0.7.0", "--dev"])
            .collect();
        assert!(parse(&both).is_err(), "two offers");
    }

    #[test]
    fn the_cli_takes_the_selected_track_apart_from_the_offer() {
        let cli = parse(&[
            "verify-update",
            "--archive",
            "/a",
            "--provenance",
            "/b",
            "--track",
            "release",
            "--dev",
            "--unit",
            "enclos.x.sb.first",
        ])
        .expect("parses");
        let input = args(cli).input();
        assert_eq!(input.selected, SelectedTrack::Release);
        assert_eq!(input.offer, Offered::Dev);
        assert_eq!(input.units.len(), 1);
    }

    /// The recorded Dev build 483 archive and its real GitHub build
    /// provenance, as downloaded (`build::archive::tests`).
    const SIGNED_DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/marked-macos-dev-483"
    );

    /// Parses `verify-update` for these files, a Dev offer and `track`.
    fn verify(archive: &std::path::Path, provenance: &std::path::Path, track: &str) -> Cli {
        parse(&[
            "verify-update",
            "--archive",
            archive.to_str().expect("utf-8"),
            "--provenance",
            provenance.to_str().expect("utf-8"),
            "--track",
            track,
            "--dev",
            "--unit",
            "enclos.x.sb.first",
        ])
        .expect("parses")
    }

    /// The command as `main` dispatches it (`crate::run`), and the check its
    /// arguments make: a missing archive or bundle is refused by the entry
    /// before the coordinator runs. Exit 1.
    #[test]
    fn the_cli_refuses_a_missing_archive_or_bundle_before_the_coordinator() {
        let dir = tempfile::tempdir().expect("temp dir");
        let present = dir.path().join("present");
        std::fs::write(&present, b"bytes").expect("write");
        let absent = dir.path().join("absent");
        let refused = inert::check(&args(verify(&absent, &present, "dev")).input());
        assert!(
            matches!(&refused, Err(Refused::Archive { path, .. }) if *path == absent),
            "{refused:?}"
        );
        let refused = inert::check(&args(verify(&present, &absent, "dev")).input());
        assert!(
            matches!(&refused, Err(Refused::Provenance { path, .. }) if *path == absent),
            "{refused:?}"
        );
        assert_eq!(
            crate::run(verify(&absent, &present, "dev")).expect("runs"),
            exit::ERROR
        );
        assert_eq!(
            crate::run(verify(&present, &absent, "dev")).expect("runs"),
            exit::ERROR
        );
    }

    /// The command as `main` dispatches it, through the real
    /// `coordinator::run`: a `cargo test` binary carries no workflow mark,
    /// so the production verifier refuses every candidate at its host-mark
    /// check, before the preflight. The invalid bundle and the other track
    /// are therefore never looked at: this shows the refusal and exit code
    /// through the CLI, not which preflight check would refuse on a marked
    /// build. `inert`'s `entry_*` tests count the ports on the same path.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_cli_refuses_on_an_unmarked_build_before_any_effect() {
        assert_eq!(enclos::build::Build::this(), None);
        let dir = tempfile::tempdir().expect("temp dir");
        let archive = dir.path().join("enclos.tar.gz");
        let invalid = dir.path().join("enclos.tar.gz.sigstore.json");
        std::fs::write(&archive, b"archive bytes").expect("write");
        std::fs::write(&invalid, b"{}").expect("write");
        let signed = std::path::Path::new(SIGNED_DIR);
        let signed_archive = signed.join("enclos-aarch64-apple-darwin.tar.gz");
        let signed_bundle = signed.join("attestation.jsonl");
        for (case, archive, provenance, track) in [
            ("an invalid bundle", &archive, &invalid, "dev"),
            (
                "the signed archive and its bundle",
                &signed_archive,
                &signed_bundle,
                "dev",
            ),
            (
                "a Dev offer on the Release track",
                &signed_archive,
                &signed_bundle,
                "release",
            ),
        ] {
            assert_eq!(
                inert::check(&args(verify(archive, provenance, track)).input()),
                Err(Refused::Coordinator(
                    enclos::update::coordinator::Refusal::Unmarked
                )),
                "{case}"
            );
            assert_eq!(
                crate::run(verify(archive, provenance, track)).expect("runs"),
                exit::ERROR,
                "{case}"
            );
        }
    }
}
