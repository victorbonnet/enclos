//! Host-update lifecycle coordinator.
//!
//! This module is the single place that orders candidate verification before
//! any service stop, binary installation, or service restart:
//!
//! - **Verification before mutation**: [`run`] always verifies the candidate
//!   archive bytes against its provenance before stopping any unit or
//!   installing anything, including when resuming an interrupted update.
//! - **Missing production verifier**: the expected production [`Verifier`]
//!   implementation wraps
//!   `crate::build::archive::preflight(Box<[u8]>, &[u8], Offer) -> Result<CheckedArchive, _>`,
//!   which the updater work still has to provide. That function does not
//!   exist in this revision, so this module ships no production `Verifier`
//!   implementation and [`run`] has no production caller yet. The
//!   production journal, installer and services adapters now exist in
//!   [`adapters`], and are still reached by no caller.
//! - **Linux only**: macOS is refused immediately before any journal read,
//!   verification, or host mutation.
//! - **Scoped journal**: [`Record`] is this coordinator's own durable
//!   progress record for resuming or refusing an interrupted update; it does
//!   not replace the service-recovery mechanism owned by another card.
//! - **Forward recovery only**: this slice finishes an interrupted update
//!   from the journal (stop, install, restart). ADR 0093's restore of the old
//!   binary and databases on failure belongs to the executor slice and is
//!   not implemented here.
//!
//! [`Verified`] has private fields and no public constructor, so only code
//! in this module can mint one. The future production adapter over
//! `preflight` must therefore live in this module, and a caller cannot pass
//! in a checked result of its own. A run records `installed` only after the
//! installer returns, so an interruption between installing and recording
//! that fact makes a resumed run install again over the same checked bytes:
//! an installer must be safe to repeat.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::layout::Os;
use crate::service::ServiceLabel;

pub mod adapters;

/// Source identity that the candidate's signed provenance must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRequirements {
    pub repository: String,
    pub workflow: String,
    pub reference: String,
}

/// An unverified update candidate: exact archive bytes, provenance payload,
/// and the source requirements it must satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub archive: Box<[u8]>,
    pub provenance: Box<[u8]>,
    pub requirements: SourceRequirements,
}

/// Inputs to a host-update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRequest {
    pub candidate: Candidate,
    pub units: Vec<ServiceLabel>,
}

/// Proof that a [`Candidate`] passed verification.
///
/// Fields are private and no public constructor exists, so only code in this
/// module can mint one; the production adapter over `preflight` belongs here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    source: SourceRequirements,
    digest: [u8; 32],
    executable: Box<[u8]>,
}

impl Verified {
    /// The verified source metadata.
    pub fn source(&self) -> &SourceRequirements {
        &self.source
    }

    /// SHA-256 digest of the archive bytes, as verified.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Lowercase hexadecimal encoding of [`Self::digest`].
    pub fn digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.digest {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// The checked bytes the installer must install.
    pub fn executable(&self) -> &[u8] {
        &self.executable
    }
}

/// Error returned by a host-update port ([`Services`], [`Installer`],
/// [`Journal`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what}")]
pub struct PortError {
    pub what: String,
}

/// Verifies a candidate archive against its provenance and requested source.
pub trait Verifier {
    /// Authenticates the exact archive bytes against the signed provenance
    /// and the requested source. Implemented in production by wrapping
    /// `crate::build::archive::preflight` (see module docs).
    fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal>;
}

/// Stops and restarts the host service units affected by an update.
///
/// Both must be safe to repeat: `stop` must be harmless on a unit that is
/// not running, and `restart` harmless on one that already runs, because a
/// resumed run restarts every requested unit.
pub trait Services {
    fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError>;
    fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError>;
}

/// Installs the verified executable bytes onto the host.
///
/// `install` must be safe to repeat: a crash between installing and
/// recording the install makes a resumed run install the same checked bytes
/// again.
pub trait Installer {
    fn install(&self, verified: &Verified) -> Result<(), PortError>;
}

/// Persists the coordinator's progress record across interruptions.
///
/// `save` returns only once the record is durable (written, flushed,
/// atomically replacing the previous one, and its folder synced), because a
/// resumed run depends on finding the record saved before each effect.
/// `load` returns the last record saved, and `clear` removes it.
pub trait Journal {
    fn load(&self) -> Result<Option<Record>, PortError>;
    fn save(&self, record: &Record) -> Result<(), PortError>;
    fn clear(&self) -> Result<(), PortError>;
}

/// Durable progress record for an in-flight host update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub source: SourceRequirements,
    /// Lowercase hex SHA-256 digest matching [`Verified::digest_hex`].
    pub digest: String,
    /// Every unit the update will stop and restart, in order.
    pub units: Vec<String>,
    /// Units already stopped, in order.
    pub stopped: Vec<String>,
    /// Whether the checked bytes were installed.
    pub installed: bool,
}

/// Reasons the coordinator refuses an update before mutating the host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("host update is not supported on {os}")]
    UnsupportedPlatform { os: &'static str },
    #[error("candidate archive bytes do not match provenance (expected {expected}, got {actual})")]
    AlteredBytes { expected: String, actual: String },
    #[error("candidate {field} mismatch (expected {expected}, found {found})")]
    WrongSource {
        field: &'static str,
        expected: String,
        found: String,
    },
    #[error("candidate provenance is missing")]
    ProvenanceMissing,
    #[error("candidate provenance is malformed: {reason}")]
    ProvenanceMalformed { reason: String },
    #[error("update journal digest mismatch (expected {expected}, found {found})")]
    JournalMismatch { expected: String, found: String },
    #[error("update journal is for source {expected:?}, but this run was asked for {found:?}")]
    JournalSource {
        expected: Box<SourceRequirements>,
        found: Box<SourceRequirements>,
    },
    #[error("update journal is for units {expected:?}, but this run was asked for {found:?}")]
    JournalUnits {
        expected: Vec<String>,
        found: Vec<String>,
    },
    #[error("update journal could not be read: {reason}")]
    JournalUnreadable { reason: String },
    #[error("update journal could not be written: {reason}")]
    JournalUnwritable { reason: String },
}

/// Result of a host-update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Updated,
    Refused(Refusal),
    Interrupted { step: Step, error: String },
}

/// Mutating step at which a run was interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Stop,
    Install,
    Restart,
    Clear,
}

/// External capabilities injected into [`run`].
pub struct Ports<'a> {
    pub verifier: &'a dyn Verifier,
    pub services: &'a dyn Services,
    pub installer: &'a dyn Installer,
    pub journal: &'a dyn Journal,
}

/// The single host-update entry point. Linux only. Unwired at this base:
/// no production caller exists and no production `Verifier` is provided.
pub fn run(request: &UpdateRequest, ports: Ports<'_>) -> Outcome {
    run_on(Os::current(), request, ports)
}

fn run_on(os: Os, request: &UpdateRequest, ports: Ports<'_>) -> Outcome {
    if os != Os::Linux {
        return Outcome::Refused(Refusal::UnsupportedPlatform { os: "macOS" });
    }

    let existing = match ports.journal.load() {
        Ok(record) => record,
        Err(err) => {
            return Outcome::Refused(Refusal::JournalUnreadable { reason: err.what });
        }
    };

    let verified = match ports.verifier.verify(&request.candidate) {
        Ok(verified) => verified,
        Err(refusal) => return Outcome::Refused(refusal),
    };

    if verified.source() != &request.candidate.requirements {
        return Outcome::Refused(Refusal::WrongSource {
            field: "verified source",
            expected: format!("{:?}", request.candidate.requirements),
            found: format!("{:?}", verified.source()),
        });
    }

    let digest_hex = verified.digest_hex();
    let units: Vec<String> = request
        .units
        .iter()
        .map(|unit| unit.as_str().to_owned())
        .collect();
    let mut record = match existing {
        Some(record) => {
            if record.source != request.candidate.requirements {
                return Outcome::Refused(Refusal::JournalSource {
                    expected: Box::new(record.source),
                    found: Box::new(request.candidate.requirements.clone()),
                });
            }
            if record.units != units {
                return Outcome::Refused(Refusal::JournalUnits {
                    expected: record.units,
                    found: units,
                });
            }
            if record.digest != digest_hex {
                return Outcome::Refused(Refusal::JournalMismatch {
                    expected: record.digest,
                    found: digest_hex,
                });
            }
            record
        }
        None => {
            let record = Record {
                source: verified.source().clone(),
                digest: digest_hex,
                units,
                stopped: Vec::new(),
                installed: false,
            };
            if let Err(err) = ports.journal.save(&record) {
                return Outcome::Refused(Refusal::JournalUnwritable { reason: err.what });
            }
            record
        }
    };

    for unit in &request.units {
        let label = unit.as_str();
        if record.stopped.iter().any(|stopped| stopped == label) {
            continue;
        }
        if let Err(err) = ports.services.stop(unit) {
            return Outcome::Interrupted {
                step: Step::Stop,
                error: err.what,
            };
        }
        record.stopped.push(label.to_owned());
        if let Err(err) = ports.journal.save(&record) {
            return Outcome::Interrupted {
                step: Step::Stop,
                error: err.what,
            };
        }
    }

    if !record.installed {
        if let Err(err) = ports.installer.install(&verified) {
            return Outcome::Interrupted {
                step: Step::Install,
                error: err.what,
            };
        }
        record.installed = true;
        if let Err(err) = ports.journal.save(&record) {
            return Outcome::Interrupted {
                step: Step::Install,
                error: err.what,
            };
        }
    }

    for unit in &request.units {
        if let Err(err) = ports.services.restart(unit) {
            return Outcome::Interrupted {
                step: Step::Restart,
                error: err.what,
            };
        }
    }

    if let Err(err) = ports.journal.clear() {
        return Outcome::Interrupted {
            step: Step::Clear,
            error: err.what,
        };
    }

    Outcome::Updated
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;

    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    use super::*;

    #[derive(Debug, Default)]
    struct World {
        calls: Vec<String>,
        journal: Option<Record>,
        installed_digest: Option<String>,
        installed_bytes: Option<Vec<u8>>,
        abort: Option<&'static str>,
        fail_journal_load: bool,
        fail_journal_save: bool,
        /// What the fake verifier reports as the verified source, when a test
        /// needs a verifier that disagrees with the request.
        verified_source: Option<SourceRequirements>,
        running: BTreeSet<String>,
    }

    impl World {
        fn with_running(units: &[ServiceLabel]) -> Rc<RefCell<Self>> {
            let running = units.iter().map(|u| u.as_str().to_owned()).collect();
            Rc::new(RefCell::new(Self {
                running,
                ..Self::default()
            }))
        }
    }

    /// Test-only verifier double that hashes the candidate archive bytes and
    /// checks the test provenance JSON structure and source fields.
    ///
    /// A test double cannot check a real cryptographic signature; it only
    /// verifies that the `signature` field is non-empty. Do not treat this
    /// double as evidence of real signature verification.
    struct FakeVerifier {
        world: Rc<RefCell<World>>,
    }

    #[derive(Deserialize)]
    struct TestProvenance {
        repository: String,
        workflow: String,
        reference: String,
        sha256: String,
        signature: String,
        #[allow(dead_code)]
        build: u64,
    }

    impl Verifier for FakeVerifier {
        fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
            self.world.borrow_mut().calls.push("verify".to_owned());

            if candidate.provenance.is_empty() {
                return Err(Refusal::ProvenanceMissing);
            }

            let text = std::str::from_utf8(&candidate.provenance).map_err(|err| {
                Refusal::ProvenanceMalformed {
                    reason: format!("provenance is not valid UTF-8: {err}"),
                }
            })?;

            let prov: TestProvenance =
                serde_json::from_str(text).map_err(|err| Refusal::ProvenanceMalformed {
                    reason: format!("provenance JSON is invalid: {err}"),
                })?;

            if prov.sha256.len() != 64
                || !prov
                    .sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Refusal::ProvenanceMalformed {
                    reason: "sha256 must be 64 lowercase hex characters".to_owned(),
                });
            }

            if prov.signature.is_empty() {
                return Err(Refusal::ProvenanceMalformed {
                    reason: "signature must not be empty".to_owned(),
                });
            }

            let digest: [u8; 32] = Sha256::digest(&candidate.archive).into();
            let mut actual_hex = String::with_capacity(64);
            for byte in digest {
                let _ = write!(&mut actual_hex, "{byte:02x}");
            }

            if actual_hex != prov.sha256 {
                return Err(Refusal::AlteredBytes {
                    expected: prov.sha256,
                    actual: actual_hex,
                });
            }

            if prov.repository != candidate.requirements.repository {
                return Err(Refusal::WrongSource {
                    field: "repository",
                    expected: candidate.requirements.repository.clone(),
                    found: prov.repository,
                });
            }
            if prov.workflow != candidate.requirements.workflow {
                return Err(Refusal::WrongSource {
                    field: "workflow",
                    expected: candidate.requirements.workflow.clone(),
                    found: prov.workflow,
                });
            }
            if prov.reference != candidate.requirements.reference {
                return Err(Refusal::WrongSource {
                    field: "reference",
                    expected: candidate.requirements.reference.clone(),
                    found: prov.reference,
                });
            }

            let source = self
                .world
                .borrow()
                .verified_source
                .clone()
                .unwrap_or_else(|| candidate.requirements.clone());
            Ok(Verified {
                source,
                digest,
                executable: candidate.archive.clone(),
            })
        }
    }

    struct FakeServices {
        world: Rc<RefCell<World>>,
    }

    impl Services for FakeServices {
        fn stop(&self, unit: &ServiceLabel) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            let key = format!("stop:{}", unit.service());
            if w.abort == Some(key.as_str()) {
                return Err(PortError {
                    what: format!("aborted at {key}"),
                });
            }
            w.calls.push(format!("stop:{}", unit.as_str()));
            w.running.remove(unit.as_str());
            Ok(())
        }

        fn restart(&self, unit: &ServiceLabel) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            let key = format!("restart:{}", unit.service());
            if w.abort == Some(key.as_str()) {
                return Err(PortError {
                    what: format!("aborted at {key}"),
                });
            }
            w.calls.push(format!("restart:{}", unit.as_str()));
            w.running.insert(unit.as_str().to_owned());
            Ok(())
        }
    }

    struct FakeInstaller {
        world: Rc<RefCell<World>>,
    }

    impl Installer for FakeInstaller {
        fn install(&self, verified: &Verified) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            if w.abort == Some("install") {
                return Err(PortError {
                    what: "aborted at install".to_owned(),
                });
            }
            w.calls.push("install".to_owned());
            w.installed_digest = Some(verified.digest_hex());
            w.installed_bytes = Some(verified.executable().to_vec());
            Ok(())
        }
    }

    struct FakeJournal {
        world: Rc<RefCell<World>>,
    }

    impl Journal for FakeJournal {
        fn load(&self) -> Result<Option<Record>, PortError> {
            let mut w = self.world.borrow_mut();
            w.calls.push("journal:load".to_owned());
            if w.fail_journal_load {
                return Err(PortError {
                    what: "simulated journal read failure".to_owned(),
                });
            }
            Ok(w.journal.clone())
        }

        fn save(&self, record: &Record) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            w.calls.push("journal:save".to_owned());
            if w.fail_journal_save {
                return Err(PortError {
                    what: "simulated journal write failure".to_owned(),
                });
            }
            w.journal = Some(record.clone());
            Ok(())
        }

        fn clear(&self) -> Result<(), PortError> {
            let mut w = self.world.borrow_mut();
            if w.abort == Some("journal:clear") {
                return Err(PortError {
                    what: "aborted at journal:clear".to_owned(),
                });
            }
            w.calls.push("journal:clear".to_owned());
            w.journal = None;
            Ok(())
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn default_requirements() -> SourceRequirements {
        SourceRequirements {
            repository: "victorbonnet/enclos".to_owned(),
            workflow: "release.yml".to_owned(),
            reference: "refs/tags/v0.7.0".to_owned(),
        }
    }

    fn provenance_json(req: &SourceRequirements, archive: &[u8]) -> Box<[u8]> {
        let digest = sha256_hex(archive);
        serde_json::json!({
            "repository": req.repository,
            "workflow": req.workflow,
            "reference": req.reference,
            "sha256": digest,
            "signature": "test-only",
            "build": 123
        })
        .to_string()
        .into_bytes()
        .into_boxed_slice()
    }

    fn two_units() -> Vec<ServiceLabel> {
        vec![
            ServiceLabel::parse("enclos.test.sb.first").expect("valid label"),
            ServiceLabel::parse("enclos.test.sb.second").expect("valid label"),
        ]
    }

    fn valid_request(archive: &[u8]) -> UpdateRequest {
        let requirements = default_requirements();
        let provenance = provenance_json(&requirements, archive);
        UpdateRequest {
            candidate: Candidate {
                archive: archive.to_vec().into_boxed_slice(),
                provenance,
                requirements,
            },
            units: two_units(),
        }
    }

    fn run_in_world(os: Os, request: &UpdateRequest, world: &Rc<RefCell<World>>) -> Outcome {
        let verifier = FakeVerifier {
            world: Rc::clone(world),
        };
        let services = FakeServices {
            world: Rc::clone(world),
        };
        let installer = FakeInstaller {
            world: Rc::clone(world),
        };
        let journal = FakeJournal {
            world: Rc::clone(world),
        };
        run_on(
            os,
            request,
            Ports {
                verifier: &verifier,
                services: &services,
                installer: &installer,
                journal: &journal,
            },
        )
    }

    fn has_any_mutation(calls: &[String]) -> bool {
        calls.iter().any(|c| {
            c.starts_with("stop:")
                || c == "install"
                || c.starts_with("restart:")
                || c == "journal:save"
                || c == "journal:clear"
        })
    }

    #[test]
    fn verification_runs_before_any_stop_or_install() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        assert!(w.journal.is_none(), "journal must be cleared after update");
        for unit in &request.units {
            assert!(
                w.running.contains(unit.as_str()),
                "unit {unit} should be running after update"
            );
        }

        assert_eq!(
            w.installed_digest.as_deref(),
            Some(sha256_hex(archive).as_str())
        );
        assert_eq!(w.installed_bytes.as_deref(), Some(archive.as_slice()));

        let pos = |needle: &str| {
            w.calls
                .iter()
                .position(|c| c == needle)
                .unwrap_or_else(|| panic!("missing call {needle} in {:?}", w.calls))
        };

        let verify_idx = pos("verify");
        let first_save_idx = pos("journal:save");
        let stop_first_idx = pos("stop:enclos.test.sb.first");
        let stop_second_idx = pos("stop:enclos.test.sb.second");
        let install_idx = pos("install");
        let restart_first_idx = pos("restart:enclos.test.sb.first");
        let restart_second_idx = pos("restart:enclos.test.sb.second");
        let clear_idx = pos("journal:clear");

        assert_eq!(verify_idx, 1, "journal load is the only call before verify");
        assert_eq!(w.calls[0], "journal:load");
        assert!(verify_idx < first_save_idx);
        assert!(first_save_idx < stop_first_idx);
        assert!(stop_first_idx < stop_second_idx);
        assert!(stop_second_idx < install_idx);
        assert!(install_idx < restart_first_idx);
        assert!(restart_first_idx < restart_second_idx);
        assert_eq!(clear_idx, w.calls.len() - 1);
    }

    #[test]
    fn altered_bytes_refuse_with_no_stop_or_install() {
        let mut request = valid_request(b"enclos-binary-v0.7.0");
        request.candidate.archive[0] ^= 0xff;
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::AlteredBytes { .. })
        ));

        let w = world.borrow();
        assert_eq!(
            w.calls,
            vec!["journal:load".to_owned(), "verify".to_owned()]
        );
        assert!(!has_any_mutation(&w.calls));
        assert!(w.journal.is_none());
        assert!(w.installed_digest.is_none());
    }

    #[test]
    fn wrong_repository_workflow_or_reference_refuses() {
        let archive = b"enclos-binary-v0.7.0";
        let cases = [
            (
                "repository",
                SourceRequirements {
                    repository: "evil/enclos".to_owned(),
                    ..default_requirements()
                },
            ),
            (
                "workflow",
                SourceRequirements {
                    workflow: "other.yml".to_owned(),
                    ..default_requirements()
                },
            ),
            (
                "reference",
                SourceRequirements {
                    reference: "refs/heads/main".to_owned(),
                    ..default_requirements()
                },
            ),
        ];

        for (expected_field, prov_req) in cases {
            let request = UpdateRequest {
                candidate: Candidate {
                    archive: archive.to_vec().into_boxed_slice(),
                    provenance: provenance_json(&prov_req, archive),
                    requirements: default_requirements(),
                },
                units: two_units(),
            };
            let world = World::with_running(&request.units);

            let outcome = run_in_world(Os::Linux, &request, &world);
            assert!(
                matches!(
                    outcome,
                    Outcome::Refused(Refusal::WrongSource { field, .. }) if field == expected_field
                ),
                "expected WrongSource for {expected_field}, got {outcome:?}"
            );

            let w = world.borrow();
            assert!(!has_any_mutation(&w.calls));
            assert!(w.journal.is_none());
        }
    }

    #[test]
    fn missing_or_malformed_provenance_refuses() {
        let archive = b"enclos-binary-v0.7.0";
        let digest = sha256_hex(archive);

        // Missing provenance
        let mut request = valid_request(archive);
        request.candidate.provenance = Box::new([]);
        let world = World::with_running(&request.units);
        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Refused(Refusal::ProvenanceMissing));
        assert!(!has_any_mutation(&world.borrow().calls));

        // Malformed provenance cases
        let malformed_payloads: &[&[u8]] = &[
            b"not-json-at-all",
            // Missing `build` field
            br#"{"repository":"victorbonnet/enclos","workflow":"release.yml","reference":"refs/tags/v0.7.0","sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature":"test-only"}"#,
            // Non-64-hex sha256
            br#"{"repository":"victorbonnet/enclos","workflow":"release.yml","reference":"refs/tags/v0.7.0","sha256":"not-hex","signature":"test-only","build":1}"#,
        ];

        for payload in malformed_payloads {
            let mut req = valid_request(archive);
            req.candidate.provenance = payload.to_vec().into_boxed_slice();
            let world = World::with_running(&req.units);
            let outcome = run_in_world(Os::Linux, &req, &world);
            assert!(
                matches!(
                    outcome,
                    Outcome::Refused(Refusal::ProvenanceMalformed { .. })
                ),
                "expected ProvenanceMalformed, got {outcome:?}"
            );
            assert!(!has_any_mutation(&world.borrow().calls));
        }

        // Empty signature
        let empty_sig = serde_json::json!({
            "repository": "victorbonnet/enclos",
            "workflow": "release.yml",
            "reference": "refs/tags/v0.7.0",
            "sha256": digest,
            "signature": "",
            "build": 123
        })
        .to_string()
        .into_bytes()
        .into_boxed_slice();
        let mut req = valid_request(archive);
        req.candidate.provenance = empty_sig;
        let world = World::with_running(&req.units);
        let outcome = run_in_world(Os::Linux, &req, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::ProvenanceMalformed { .. })
        ));
        assert!(!has_any_mutation(&world.borrow().calls));
    }

    #[test]
    fn macos_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);

        let outcome = run_in_world(Os::MacOs, &request, &world);
        assert_eq!(
            outcome,
            Outcome::Refused(Refusal::UnsupportedPlatform { os: "macOS" })
        );

        let w = world.borrow();
        assert!(w.calls.is_empty(), "macOS must not invoke any port");
        assert!(w.journal.is_none());
    }

    #[test]
    fn an_interruption_at_each_boundary_resumes_to_a_running_host() {
        let boundaries = [
            ("stop:first", Step::Stop),
            ("stop:second", Step::Stop),
            ("install", Step::Install),
            ("restart:first", Step::Restart),
            ("restart:second", Step::Restart),
            ("journal:clear", Step::Clear),
        ];

        for (abort_key, expected_step) in boundaries {
            let request = valid_request(b"enclos-binary-v0.7.0");
            let world = World::with_running(&request.units);
            world.borrow_mut().abort = Some(abort_key);

            let first = run_in_world(Os::Linux, &request, &world);
            assert!(
                matches!(first, Outcome::Interrupted { step, .. } if step == expected_step),
                "abort {abort_key}: expected Interrupted({expected_step:?}), got {first:?}"
            );
            assert!(
                world.borrow().journal.is_some(),
                "abort {abort_key}: journal must remain after interruption"
            );

            // Second, fresh run with abort cleared.
            world.borrow_mut().abort = None;
            let second = run_in_world(Os::Linux, &request, &world);
            assert_eq!(
                second,
                Outcome::Updated,
                "abort {abort_key}: resumed run must succeed"
            );

            let w = world.borrow();
            assert!(
                w.journal.is_none(),
                "abort {abort_key}: journal must be cleared after resume"
            );
            for unit in &request.units {
                assert!(
                    w.running.contains(unit.as_str()),
                    "abort {abort_key}: unit {unit} must be running after resume"
                );
            }

            let install_positions: Vec<usize> = w
                .calls
                .iter()
                .enumerate()
                .filter_map(|(i, c)| (c == "install").then_some(i))
                .collect();
            assert_eq!(
                install_positions.len(),
                1,
                "abort {abort_key}: install must run exactly once across both runs: {:?}",
                w.calls
            );
            let install_idx = install_positions[0];

            for unit in &request.units {
                let stop_entry = format!("stop:{}", unit.as_str());
                let stop_positions: Vec<usize> = w
                    .calls
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| (c == &stop_entry).then_some(i))
                    .collect();
                assert_eq!(
                    stop_positions.len(),
                    1,
                    "abort {abort_key}: unit {unit} must be stopped exactly once: {:?}",
                    w.calls
                );
                assert!(
                    stop_positions[0] < install_idx,
                    "abort {abort_key}: unit {unit} must be stopped before install"
                );
            }
        }
    }

    #[test]
    fn a_resumed_run_verifies_before_installing() {
        let mut request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().abort = Some("install");

        let first = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                ..
            }
        ));
        assert!(world.borrow().journal.is_some());

        // Alter archive bytes before resuming.
        world.borrow_mut().abort = None;
        request.candidate.archive[0] ^= 0xff;

        let second = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            second,
            Outcome::Refused(Refusal::AlteredBytes { .. })
        ));

        let w = world.borrow();
        assert!(!w.calls.iter().any(|c| c == "install"));
        assert!(w.journal.is_some(), "journal must remain on refusal");
    }

    #[test]
    fn a_resumed_run_refuses_when_the_bytes_are_not_the_journalled_candidate() {
        let request_a = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request_a.units);
        world.borrow_mut().abort = Some("install");

        let first = run_in_world(Os::Linux, &request_a, &world);
        assert!(matches!(
            first,
            Outcome::Interrupted {
                step: Step::Install,
                ..
            }
        ));
        let calls_after_first = world.borrow().calls.len();

        // Build a different, internally consistent candidate B.
        world.borrow_mut().abort = None;
        let request_b = valid_request(b"enclos-binary-v0.7.1");
        let second = run_in_world(Os::Linux, &request_b, &world);
        assert_eq!(
            second,
            Outcome::Refused(Refusal::JournalMismatch {
                expected: sha256_hex(b"enclos-binary-v0.7.0"),
                found: sha256_hex(b"enclos-binary-v0.7.1"),
            })
        );

        let w = world.borrow();
        assert!(w.journal.is_some(), "journal must remain on mismatch");
        assert!(
            !has_any_mutation(&w.calls[calls_after_first..]),
            "resumed refusal must not mutate: {:?}",
            &w.calls[calls_after_first..]
        );
    }

    #[test]
    fn a_resumed_run_refuses_when_the_journal_is_for_another_request() {
        let request = valid_request(b"enclos-binary-v0.7.0");

        // A journal left by an interruption of the request above.
        let journal_after_interruption = || {
            let world = World::with_running(&request.units);
            world.borrow_mut().abort = Some("install");
            let first = run_in_world(Os::Linux, &request, &world);
            assert!(matches!(
                first,
                Outcome::Interrupted {
                    step: Step::Install,
                    ..
                }
            ));
            world.borrow_mut().abort = None;
            world
        };

        // Same archive and source, fewer units than the journal recorded.
        let world = journal_after_interruption();
        let mut fewer_units = request.clone();
        fewer_units.units.truncate(1);
        let calls_after_interruption = world.borrow().calls.len();
        let outcome = run_in_world(Os::Linux, &fewer_units, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalUnits { .. })
        ));
        assert!(world.borrow().journal.is_some());
        assert!(!has_any_mutation(
            &world.borrow().calls[calls_after_interruption..]
        ));

        // Same archive, different confirmed source.
        let world = journal_after_interruption();
        let other_source = SourceRequirements {
            repository: "other/enclos".to_owned(),
            ..default_requirements()
        };
        let mut other_request = request.clone();
        other_request.candidate.provenance =
            provenance_json(&other_source, b"enclos-binary-v0.7.0");
        other_request.candidate.requirements = other_source;
        let calls_after_interruption = world.borrow().calls.len();
        let outcome = run_in_world(Os::Linux, &other_request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalSource { .. })
        ));
        assert!(world.borrow().journal.is_some());
        assert!(!has_any_mutation(
            &world.borrow().calls[calls_after_interruption..]
        ));
    }

    #[test]
    fn a_journal_that_cannot_be_read_refuses_without_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_journal_load = true;

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalUnreadable { .. })
        ));

        let w = world.borrow();
        assert_eq!(w.calls, vec!["journal:load".to_owned()]);
        assert!(!has_any_mutation(&w.calls));
    }

    #[test]
    fn a_journal_that_cannot_be_written_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().fail_journal_save = true;

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(matches!(
            outcome,
            Outcome::Refused(Refusal::JournalUnwritable { .. })
        ));

        let w = world.borrow();
        assert_eq!(
            w.calls,
            vec![
                "journal:load".to_owned(),
                "verify".to_owned(),
                "journal:save".to_owned()
            ]
        );
        assert!(w.journal.is_none());
        assert!(w.installed_digest.is_none());
    }

    #[test]
    fn a_verified_source_that_differs_from_the_request_refuses_before_any_mutation() {
        let request = valid_request(b"enclos-binary-v0.7.0");
        let world = World::with_running(&request.units);
        world.borrow_mut().verified_source = Some(SourceRequirements {
            workflow: "other.yml".to_owned(),
            ..default_requirements()
        });

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert!(
            matches!(
                outcome,
                Outcome::Refused(Refusal::WrongSource {
                    field: "verified source",
                    ..
                })
            ),
            "expected a verified-source refusal, got {outcome:?}"
        );

        let w = world.borrow();
        assert!(!has_any_mutation(&w.calls));
        assert!(w.journal.is_none());
    }

    #[test]
    fn a_resumed_run_repeats_a_stop_the_crash_did_not_record() {
        let archive = b"enclos-binary-v0.7.0";
        let request = valid_request(archive);
        let world = World::with_running(&request.units);

        // A crash after stopping the first unit left no record of that stop,
        // so the journal the fresh run reads still says nothing was stopped.
        world.borrow_mut().journal = Some(Record {
            source: request.candidate.requirements.clone(),
            digest: sha256_hex(archive),
            units: request
                .units
                .iter()
                .map(|unit| unit.as_str().to_owned())
                .collect(),
            stopped: Vec::new(),
            installed: false,
        });
        world.borrow_mut().running.remove(request.units[0].as_str());

        let outcome = run_in_world(Os::Linux, &request, &world);
        assert_eq!(outcome, Outcome::Updated);

        let w = world.borrow();
        assert!(w.journal.is_none());
        for unit in &request.units {
            assert!(
                w.running.contains(unit.as_str()),
                "unit {unit} must be running after resume"
            );
        }
        assert_eq!(
            w.calls.iter().filter(|call| *call == "install").count(),
            1,
            "install must run once: {:?}",
            w.calls
        );
        assert_eq!(
            w.calls
                .iter()
                .filter(|call| *call == "stop:enclos.test.sb.first")
                .count(),
            1,
            "the unrecorded stop is repeated once: {:?}",
            w.calls
        );
    }
}
