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
    entry(args, inert::check)
}

/// The command's one implementation: the [`Input`] its arguments make, the
/// check `check` runs on it, and the report and exit code of its result.
/// Production passes [`inert::check`]; only the test-only simulated-host
/// route passes another, and both keep the check's fixed inert ports.
fn entry(
    args: VerifyUpdateArgs,
    check: impl FnOnce(&Input) -> std::result::Result<Passed, Refused>,
) -> Result<u8> {
    let input = args.input();
    let result = check(&input);
    Ok(report(&input, result))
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
    #[cfg(not(target_os = "macos"))]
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

    /// Set, to `text` or `json`, only in the child [`assert_prints`] starts.
    const CHILD: &str = "ENCLOS_VERIFY_UPDATE_PRINTS";

    /// Ends what the test harness prints in the child before the command.
    const MARK: &str = "--- the command's own output ---";

    /// A readable file, for a refusal that never looks at its bytes.
    const READABLE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/marked-linux-dev-498/attestation.jsonl"
    );

    /// Asserts all that `command` prints, and its exit code: with `--text`,
    /// exactly `stdout` and `stderr`; with `--json`, `document` alone on
    /// stdout and nothing on stderr.
    ///
    /// The output is chosen once for a process and printed on its own
    /// stdout and stderr, so each form runs in a child: this test binary
    /// running only `test`, the calling test, which comes back here and runs
    /// `command` as `main` does.
    fn assert_prints(
        test: &str,
        command: impl FnOnce() -> Result<u8>,
        code: u8,
        (stdout, stderr): (&str, &str),
        document: &serde_json::Value,
    ) {
        if let Some(form) = std::env::var_os(CHILD) {
            println!("\n{MARK}");
            eprintln!("\n{MARK}");
            crate::cli::output::choose("verify-update", form == "json", form == "text");
            let code = command().expect("runs");
            std::process::exit(crate::written(code, false).into());
        }
        for form in ["text", "json"] {
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", test, "--nocapture", "--test-threads=1"])
                .env(CHILD, form)
                .output()
                .expect("runs");
            let own = |bytes: &[u8]| {
                let all = String::from_utf8(bytes.to_vec()).expect("utf-8");
                match all.split_once(&format!("\n{MARK}\n")) {
                    Some((_, own)) => own.to_owned(),
                    None => panic!("{test} did not reach the command: {child:?}"),
                }
            };
            let (out, err) = (own(&child.stdout), own(&child.stderr));
            assert_eq!(child.status.code(), Some(code.into()), "{form}: {child:?}");
            if form == "text" {
                assert_eq!((out.as_str(), err.as_str()), (stdout, stderr));
            } else {
                let printed: serde_json::Value =
                    serde_json::from_str(&out).expect("one JSON document on stdout");
                assert_eq!(&printed, document);
                assert_eq!(err, "", "stderr beside the document");
            }
        }
    }

    /// [`assert_prints`] for a command refused for `why`.
    fn assert_prints_refusal(test: &str, command: impl FnOnce() -> Result<u8>, why: &str) {
        assert_prints(
            test,
            command,
            exit::ERROR,
            (
                "",
                &format!("error: refused: {why}; nothing was stopped or installed. {INERT}\n"),
            ),
            &serde_json::json!({
                "schema_version": crate::cli::output::SCHEMA_VERSION,
                "verified": false,
                "applied": false,
                "error": {
                    "message": format!("refused: {why}; nothing was stopped or installed"),
                    "kind": "error",
                    "exit_code": 1,
                },
            }),
        );
    }

    /// A refusal by the entry, before the coordinator runs.
    #[test]
    fn a_missing_archive_is_printed_as_text_and_json() {
        let absent = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/absent.tar.gz");
        let why = format!(
            "the archive {absent}: cannot be read ({})",
            std::fs::read(absent).expect_err("archive is absent")
        );
        assert_prints_refusal(
            "cli::verify_update::tests::a_missing_archive_is_printed_as_text_and_json",
            || crate::run(verify(absent.as_ref(), READABLE.as_ref(), "dev")),
            &why,
        );
    }

    /// A refusal by the real coordinator, for the host's own reason: macOS
    /// is not supported, and on Linux a `cargo test` binary is unmarked.
    #[test]
    fn a_coordinator_refusal_is_printed_as_text_and_json() {
        let why = if cfg!(target_os = "macos") {
            "host update is not supported on macOS"
        } else {
            "the installed build has no workflow mark, so it is offered no update"
        };
        assert_prints_refusal(
            "cli::verify_update::tests::a_coordinator_refusal_is_printed_as_text_and_json",
            || crate::run(verify(READABLE.as_ref(), READABLE.as_ref(), "dev")),
            why,
        );
    }

    /// **Test-only simulated-host route** (`test-simulated-host` feature;
    /// `just test` and CI enable it with `--all-features`).
    ///
    /// Each case runs the command's one implementation ([`entry`]) on parsed
    /// `verify-update` arguments, with [`inert::check_simulated_host`] as its
    /// check: the coordinator's run logic, the real archive preflight and
    /// its real signature check on the retained genuine Linux Dev 498
    /// archive and bundle, and the fixed inert ports, with only the build
    /// mark's number and the platform target simulated. Cases that need
    /// other files make them in a temporary folder, and sign nothing.
    ///
    /// What this does not show: that a genuinely workflow-marked executable
    /// containing this entry passes, or that the production `verify-update`
    /// dispatch (`crate::run`, [`run`]) accepts a build. A `cargo test`
    /// binary is unmarked, so Linux refuses it at the mark check. macOS
    /// refuses the platform before the mark check.
    #[cfg(feature = "test-simulated-host")]
    mod simulated_host {
        use std::path::{Path, PathBuf};

        use enclos::update::coordinator::Refusal;
        use enclos::update::coordinator::inert::{PortAttempts, SimulatedHost};

        use super::*;

        /// Original GitHub Dev 498 x86_64 Linux-musl asset and its
        /// independently verified provenance bundle, as downloaded (see the
        /// fixture's README). Genuine inputs: no local signature, no
        /// simulated build mark. Only read here, never written.
        const LINUX_SIGNED_DIR: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/marked-linux-dev-498"
        );

        /// The fixture archive's SHA-256, recorded in its README.
        const LINUX_SHA256: &str =
            "6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721";

        /// The genuine macOS Dev 483 fixture: another build's valid bundle.
        const MACOS_SIGNED_DIR: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/marked-macos-dev-483"
        );

        /// A simulated Linux x86_64 host with `installed` in its mark.
        fn host(installed: u32) -> SimulatedHost {
            SimulatedHost {
                installed,
                target: "x86_64-unknown-linux-musl",
            }
        }

        fn linux_archive() -> PathBuf {
            Path::new(LINUX_SIGNED_DIR).join("enclos-x86_64-unknown-linux-musl.tar.gz")
        }

        fn linux_bundle() -> PathBuf {
            Path::new(LINUX_SIGNED_DIR).join("attestation.jsonl")
        }

        /// What one run through [`entry`] gave: the exit code, the check's
        /// result and the inert ports' call counts.
        struct Run {
            code: u8,
            result: std::result::Result<Passed, Refused>,
            attempts: PortAttempts,
        }

        /// Runs the command's one implementation on `cli` with the
        /// simulated-host check.
        fn run_entry(cli: Cli, simulated: SimulatedHost) -> Run {
            let mut seen = None;
            let code = entry(args(cli), |input| {
                let (result, attempts) = inert::check_simulated_host(input, simulated);
                seen = Some((result.clone(), attempts));
                result
            })
            .expect("runs");
            let (result, attempts) = seen.expect("the entry ran its check");
            Run {
                code,
                result,
                attempts,
            }
        }

        /// Parses `verify-update` for a Release offer of `tag`.
        fn verify_release(archive: &Path, provenance: &Path, tag: &str, track: &str) -> Cli {
            parse(&[
                "verify-update",
                "--archive",
                archive.to_str().expect("utf-8"),
                "--provenance",
                provenance.to_str().expect("utf-8"),
                "--track",
                track,
                "--release",
                tag,
                "--unit",
                "enclos.x.sb.first",
            ])
            .expect("parses")
        }

        /// Nothing was stopped, restarted, installed, saved or cleared.
        fn assert_no_effect(run: &Run, case: &str) {
            let PortAttempts {
                saves,
                clears,
                stops,
                restarts,
                installs,
                ..
            } = run.attempts;
            assert_eq!(
                (saves, clears, stops, restarts, installs),
                (0, 0, 0, 0, 0),
                "{case}: {:?}",
                run.attempts
            );
        }

        /// A refusal by the coordinator, reached with an inert journal that
        /// was loaded once and never written, and nothing else attempted.
        fn assert_coordinator_refused(run: &Run, case: &str, expected: impl Fn(&Refusal) -> bool) {
            assert!(
                matches!(&run.result, Err(Refused::Coordinator(refusal)) if expected(refusal)),
                "{case}: {:?}",
                run.result
            );
            assert_eq!(run.code, exit::ERROR, "{case}");
            assert_eq!(run.attempts.loads, 1, "{case}: the coordinator ran");
            assert_no_effect(run, case);
        }

        /// A refusal by the entry before the coordinator: no port called.
        fn assert_refused_before_coordinator(
            run: &Run,
            case: &str,
            expected: impl Fn(&Refused) -> bool,
        ) {
            assert!(
                matches!(&run.result, Err(refused) if expected(refused)),
                "{case}: {:?}",
                run.result
            );
            assert_eq!(run.code, exit::ERROR, "{case}");
            assert_eq!(
                run.attempts,
                PortAttempts::default(),
                "{case}: the coordinator was not reached"
            );
        }

        fn assert_verified_without_effect(run: &Run) {
            let passed = run.result.as_ref().expect("passed");
            assert_eq!(passed.digest, LINUX_SHA256);
            assert_eq!(
                (
                    passed.source.repository.as_str(),
                    passed.source.workflow.as_str(),
                    passed.source.reference.as_str(),
                ),
                ("victorbonnet/enclos", "dev.yml", "refs/heads/main")
            );
            assert_eq!(run.code, exit::OK);
            assert_eq!(
                run.attempts,
                PortAttempts {
                    loads: 1,
                    saves: 1,
                    ..PortAttempts::default()
                },
                "one load, one refused save, nothing else"
            );
        }

        /// The genuine archive and bundle pass the real preflight on a
        /// simulated host with an older build. The inert journal refuses
        /// the first save before anything can be stopped or installed.
        #[test]
        fn the_genuine_linux_build_passes_the_real_preflight_without_effect() {
            let run = run_entry(verify(&linux_archive(), &linux_bundle(), "dev"), host(497));
            assert_verified_without_effect(&run);
        }

        /// What the command prints for a build that passed: what was
        /// verified, and that nothing was applied.
        #[test]
        fn a_verified_build_is_printed_as_text_and_json() {
            let archive = linux_archive();
            assert_prints(
                "cli::verify_update::tests::simulated_host::a_verified_build_is_printed_as_text_and_json",
                || {
                    let run = run_entry(verify(&archive, &linux_bundle(), "dev"), host(497));
                    assert_verified_without_effect(&run);
                    Ok(run.code)
                },
                exit::OK,
                (
                    &format!(
                        "Verified: {} is a build of victorbonnet/enclos by dev.yml on refs/heads/main, sha256 {LINUX_SHA256}.\nNothing was stopped or installed. {INERT}\n",
                        archive.display()
                    ),
                    "",
                ),
                &serde_json::json!({
                    "schema_version": crate::cli::output::SCHEMA_VERSION,
                    "verified": true,
                    "applied": false,
                    "sha256": LINUX_SHA256,
                    "source": {
                        "repository": "victorbonnet/enclos",
                        "workflow": "dev.yml",
                        "reference": "refs/heads/main",
                    },
                }),
            );
        }

        /// A missing or unreadable archive or bundle is refused by the
        /// entry before the coordinator runs.
        #[test]
        fn missing_or_unreadable_files_are_refused_before_the_coordinator() {
            let dir = tempfile::tempdir().expect("temp dir");
            let absent = dir.path().join("absent");
            let a_directory = dir.path().join("a-directory");
            std::fs::create_dir(&a_directory).expect("create dir");
            let empty = dir.path().join("empty");
            std::fs::write(&empty, b"").expect("write");
            let (archive, bundle) = (linux_archive(), linux_bundle());
            let archive_refused = |path: &Path| {
                let path = path.to_owned();
                move |refused: &Refused| matches!(refused, Refused::Archive { path: p, .. } if *p == path)
            };
            let bundle_refused = |path: &Path| {
                let path = path.to_owned();
                move |refused: &Refused| matches!(refused, Refused::Provenance { path: p, .. } if *p == path)
            };
            for (case, archive_path, bundle_path, archive_side) in [
                ("a missing archive", &absent, &bundle, true),
                ("a missing bundle", &archive, &absent, false),
                (
                    "an archive that is a directory",
                    &a_directory,
                    &bundle,
                    true,
                ),
                (
                    "a bundle that is a directory",
                    &archive,
                    &a_directory,
                    false,
                ),
                ("an empty archive", &empty, &bundle, true),
                ("an empty bundle", &archive, &empty, false),
            ] {
                let run = run_entry(verify(archive_path, bundle_path, "dev"), host(497));
                if archive_side {
                    assert_refused_before_coordinator(&run, case, archive_refused(archive_path));
                } else {
                    assert_refused_before_coordinator(&run, case, bundle_refused(bundle_path));
                }
            }
        }

        /// The real signature check refuses a bundle that is not valid
        /// provenance for these archive bytes. The tampered copies are made
        /// in a temporary folder; the retained fixtures are only read.
        #[test]
        fn invalid_provenance_is_refused_by_the_real_preflight_without_effect() {
            let dir = tempfile::tempdir().expect("temp dir");
            let genuine = std::fs::read(linux_bundle()).expect("read retained bundle");

            let malformed = dir.path().join("malformed.jsonl");
            let mut bytes = genuine.clone();
            *bytes.last_mut().expect("nonempty bundle") ^= 1;
            std::fs::write(&malformed, &bytes).expect("write test copy");

            // One base64 character of the bundle's signed material changed:
            // the bundle still parses, and its signature no longer holds.
            let altered = dir.path().join("altered.jsonl");
            let mut bytes = genuine.clone();
            let at = bytes.len() - 10;
            assert_eq!(bytes[at], b't', "the retained bundle is the one expected");
            bytes[at] = b'u';
            std::fs::write(&altered, &bytes).expect("write test copy");

            let another_build = Path::new(MACOS_SIGNED_DIR).join("attestation.jsonl");

            for (case, bundle) in [
                ("a malformed bundle", &malformed),
                ("a bundle with altered signed material", &altered),
                ("another genuine build's bundle", &another_build),
            ] {
                let run = run_entry(verify(&linux_archive(), bundle, "dev"), host(497));
                assert_coordinator_refused(&run, case, |refusal| {
                    *refusal == Refusal::ProvenanceRejected
                });
            }
        }

        /// A Release offer is from another source than the Dev workflow
        /// that built this archive. The real preflight refuses it before
        /// any signature check: the archive's build mark names the Dev
        /// track, which a Release offer never accepts. That comes before the
        /// tag check, so the unsupported tag here is never looked at; see
        /// [`an_unsupported_release_tag_is_refused_before_provenance_without_effect`].
        #[test]
        fn an_unsupported_source_is_refused_without_effect() {
            for (case, tag) in [
                ("a Release offer for a Dev build", "v0.7.0"),
                ("a Release offer with an unsupported tag", "latest"),
            ] {
                let run = run_entry(
                    verify_release(&linux_archive(), &linux_bundle(), tag, "release"),
                    host(497),
                );
                assert_coordinator_refused(&run, case, |refusal| {
                    *refusal == Refusal::MalformedArchive
                });
            }
        }

        /// An unsigned gzip stream whose header matches the Release track
        /// and simulated target, so the preflight reaches the tag check.
        fn release_archive(dir: &Path, host: SimulatedHost) -> PathBuf {
            use std::io::Write as _;

            let mut gzip = flate2::GzBuilder::new()
                .filename(format!(
                    "enclos-v1-release-498-{}-{}.tar",
                    "a".repeat(40),
                    host.target
                ))
                .write(Vec::new(), flate2::Compression::default());
            gzip.write_all(&[0; 1024]).expect("compress");
            let archive = dir.join("release.tar.gz");
            std::fs::write(&archive, gzip.finish().expect("compress")).expect("write");
            archive
        }

        #[test]
        fn an_unsupported_release_tag_is_printed_as_text_and_json() {
            assert_prints_refusal(
                "cli::verify_update::tests::simulated_host::an_unsupported_release_tag_is_printed_as_text_and_json",
                || {
                    let dir = tempfile::tempdir().expect("temp dir");
                    let host = host(497);
                    let archive = release_archive(dir.path(), host);
                    let cli = verify_release(&archive, &linux_bundle(), "latest", "release");
                    let run = run_entry(cli, host);
                    assert_coordinator_refused(&run, "latest", |refusal| {
                        *refusal == Refusal::UnsupportedArchive
                    });
                    Ok(run.code)
                },
                "unsupported update track, tag or platform",
            );
        }

        /// With the same archive, bundle and host, a supported tag gets
        /// as far as provenance. The genuine Dev 498 bundle cannot cover
        /// these synthetic bytes; no signed Release build is shown to pass.
        #[test]
        fn an_unsupported_release_tag_is_refused_before_provenance_without_effect() {
            let dir = tempfile::tempdir().expect("temp dir");
            let host = host(497);
            let archive = release_archive(dir.path(), host);

            for (tag, expected) in [
                ("latest", Refusal::UnsupportedArchive),
                ("v0.7.0", Refusal::ProvenanceRejected),
            ] {
                let run = run_entry(
                    verify_release(&archive, &linux_bundle(), tag, "release"),
                    host,
                );
                assert_coordinator_refused(&run, tag, |refusal| *refusal == expected);
            }
        }

        /// The anti-rollback check: a build no newer than the simulated
        /// host's is refused after its provenance is verified.
        #[test]
        fn a_build_not_newer_than_the_installed_one_is_refused_without_effect() {
            for installed in [498, 499, u32::MAX] {
                let run = run_entry(
                    verify(&linux_archive(), &linux_bundle(), "dev"),
                    host(installed),
                );
                assert_coordinator_refused(&run, &format!("installed {installed}"), |refusal| {
                    *refusal == Refusal::NotNewer
                });
            }
        }

        /// An offer on another track than the selected one is refused
        /// before the preflight, in both directions.
        #[test]
        fn an_offer_on_a_different_track_is_refused_without_effect() {
            for (case, cli) in [
                (
                    "a Dev offer on the Release track",
                    verify(&linux_archive(), &linux_bundle(), "release"),
                ),
                (
                    "a Release offer on the Dev track",
                    verify_release(&linux_archive(), &linux_bundle(), "v0.7.0", "dev"),
                ),
            ] {
                let run = run_entry(cli, host(497));
                assert_coordinator_refused(&run, case, |refusal| {
                    matches!(refusal, Refusal::SelectionMismatch { .. })
                });
            }
        }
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
