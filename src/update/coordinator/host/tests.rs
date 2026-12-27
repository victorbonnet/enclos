//! Isolated Linux fixtures: real files, locks, journals and SQLite databases
//! in a temporary folder, with a fake service manager, a fake verifier and
//! injected failures. They run no service and no real update, and are no
//! evidence about systemd, a VM, a process kill or a power loss.

use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::Connection;
use sha2::{Digest, Sha256};

use super::super::adapters::restore::{RestoreJournal, RestorePhase, RestoreRecord};
use super::attempt::{AttemptFile, FAIL, Fault, Phase, closed};
use super::*;
use crate::service::Owner;
use crate::service::fake::FakeServices;
use crate::state::sqlite::SqliteStateStore;
use crate::state::{StateStore, Wait};

const OLD: &[u8] = b"old build";
const NEW: &[u8] = b"new build";

/// Accepts any archive but the bytes `forged`; checks no signature.
struct FixtureVerifier;

impl Verifier for FixtureVerifier {
    fn verify(&self, candidate: &Candidate) -> Result<Verified, Refusal> {
        if &*candidate.archive == b"forged" {
            return Err(Refusal::ProvenanceRejected);
        }
        Ok(Verified {
            source: candidate.requirements.clone(),
            digest: Sha256::digest(&candidate.archive).into(),
            executable: candidate.archive.clone(),
        })
    }
}

struct Migrator<F>(F);

impl<F: Fn() -> Result<(), PortError>> Migrate for Migrator<F> {
    fn migrate(&self, _: &Path) -> Result<(), PortError> {
        (self.0)()
    }
}

struct Lab {
    _dir: tempfile::TempDir,
    layout: Layout,
    binary: PathBuf,
    services: FakeServices,
    definitions: Vec<ServiceUnit>,
}

impl Lab {
    /// The bridge and `home`'s proxy run; `idle`'s proxy is installed and
    /// stopped. Both databases exist, and `probe-sources.db` does not.
    fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("enclos");
        private_folder(&data);
        make_databases(&data);
        let layout = Layout::at(&data);
        let binary = dir.path().join("enclos-bin");
        std::fs::write(&binary, OLD).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let install = layout.install_id().unwrap();
        let unit = |name: &str, owner| ServiceUnit {
            label: ServiceLabel::parse(&format!("enclos.{install}.{name}")).unwrap(),
            program: binary.clone(),
            args: Vec::new(),
            log: data.join("log"),
            env: layout.env(),
            stop_timeout: Duration::ZERO,
            owner,
        };
        let definitions = vec![
            unit("bridge", Owner::Install),
            unit("home.proxy", Owner::Sandbox),
            unit("idle.proxy", Owner::Sandbox),
        ];
        let services = FakeServices::default();
        services.started.replace(definitions.clone());
        services
            .unloaded
            .replace(vec![definitions[2].label.clone()]);
        Lab {
            _dir: dir,
            layout,
            binary,
            services,
            definitions,
        }
    }

    fn act<T>(&self, migrate: &dyn Migrate, act: impl FnOnce(&HostUpdate<'_>) -> T) -> T {
        act(&HostUpdate {
            layout: &self.layout,
            binary: &self.binary,
            manager: &self.services,
            definitions: &self.definitions,
            migrate,
        })
    }

    fn update(&self, archive: &[u8], migrate: impl Fn() -> Result<(), PortError>) -> HostOutcome {
        let offer = Offered::Dev;
        let candidate = Candidate {
            archive: archive.into(),
            provenance: Box::default(),
            requirements: offer.source(),
        };
        self.act(&Migrator(migrate), |host| {
            host.run(candidate, offer, &FixtureVerifier)
        })
    }

    fn recover(&self) -> HostOutcome {
        self.act(&Migrator(|| panic!("a recovery migrated")), |host| {
            host.recover()
        })
    }

    fn root(&self) -> PathBuf {
        candidate_dir(self.layout.data())
    }

    fn phase(&self) -> Option<Phase> {
        AttemptFile::open(&self.root())
            .unwrap()
            .load()
            .unwrap()
            .map(|a| a.phase)
    }

    /// Whether the record would let another enclos process at the databases.
    /// None asks it yet: this shows the record's answer, not an exclusion.
    fn open(&self) -> bool {
        closed(self.layout.data()).is_none()
    }

    fn binary(&self) -> Vec<u8> {
        std::fs::read(&self.binary).unwrap()
    }

    fn runs(&self, name: &str) -> bool {
        self.definitions.iter().any(|u| {
            u.label.as_str().ends_with(name)
                && self.services.started.borrow().contains(u)
                && !self.services.unloaded.borrow().contains(&u.label)
        })
    }

    /// `home` and the bridge run, `idle` is as it was, and nothing of the
    /// attempt is left but the lock file and an ended restore's archive.
    fn assert_settled(&self) {
        assert!(self.runs("bridge") && self.runs("home.proxy"));
        let idle = &self.definitions[2];
        assert!(self.services.started.borrow().contains(idle));
        assert!(!self.services.stopped.borrow().contains(&idle.label));
        assert!(!self.runs("idle.proxy"));
        assert!(self.open());
        for entry in std::fs::read_dir(self.root()).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(
                name == "writer.lock" || name.starts_with("host-restored-"),
                "{name} is left"
            );
        }
    }

    fn assert_untouched(&self) {
        assert!(self.services.stopped.borrow().is_empty());
        assert_eq!(self.binary(), OLD);
        assert!(self.open());
    }
}

/// Writes `text` in both databases, as a service or migration would.
fn write_work(data: &Path, text: &str) {
    for name in ["state.db", "app.db"] {
        let db = Connection::open(data.join(name)).unwrap();
        db.execute_batch("CREATE TABLE IF NOT EXISTS work (text TEXT)")
            .unwrap();
        db.execute("INSERT INTO work VALUES (?1)", [text]).unwrap();
    }
}

fn work(data: &Path) -> Vec<Vec<String>> {
    ["state.db", "app.db"]
        .iter()
        .map(|name| {
            let db = Connection::open(data.join(name)).unwrap();
            let mut rows = db.prepare("SELECT text FROM work ORDER BY rowid").unwrap();
            rows.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        })
        .collect()
}

fn both(texts: &[&str]) -> Vec<Vec<String>> {
    vec![texts.iter().map(|t| t.to_string()).collect(); 2]
}

fn failed(what: &str) -> Result<(), PortError> {
    Err(refuse(what))
}

#[test]
fn a_verified_update_ends_with_the_new_build_and_what_ran_running() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    let outcome = lab.update(NEW, || {
        assert!(!lab.open(), "the record answers closed");
        assert!(!lab.runs("bridge") && !lab.runs("home.proxy") && !lab.runs("idle.proxy"));
        assert_eq!(lab.binary(), NEW);
        write_work(&data, "migrated");
        Ok(())
    });
    assert_eq!(outcome, HostOutcome::Updated);
    assert_eq!(lab.binary(), NEW);
    assert_eq!(work(&data), both(&["before", "migrated"]));
    lab.assert_settled();
    assert_eq!(lab.recover(), HostOutcome::NothingToRecover);
}

#[test]
fn a_held_writer_lock_refuses_before_any_effect() {
    let lab = Lab::new();
    private_folder(&lab.root());
    let held = WriterGuard::acquire(&lab.root()).unwrap();
    let refused = HostOutcome::Refused(HostRefusal::LockHeld);
    assert_eq!(lab.update(NEW, || failed("migrated")), refused);
    assert_eq!(lab.recover(), refused);
    lab.assert_untouched();
    assert_eq!(lab.phase(), None);
    drop(held);
    assert_eq!(lab.update(NEW, || Ok(())), HostOutcome::Updated);
}

#[test]
fn what_cannot_be_checked_refuses_before_any_effect() {
    let refused = |lab: &Lab, archive: &[u8]| {
        let outcome = lab.update(archive, || failed("migrated"));
        assert!(matches!(outcome, HostOutcome::Refused(_)), "{outcome:?}");
        lab.assert_untouched();
    };
    refused(&Lab::new(), b"forged");

    let lab = Lab::new();
    lab.services.seed("enclos.0badcafe.home.proxy");
    refused(&lab, NEW);

    let mut lab = Lab::new();
    lab.definitions.remove(1);
    refused(&lab, NEW);

    let mut lab = Lab::new();
    lab.definitions[1].program = "/other/enclos".into();
    refused(&lab, NEW);

    // A recovery folder with another mode.
    let lab = Lab::new();
    private_folder(&lab.root());
    std::fs::set_permissions(lab.root(), std::fs::Permissions::from_mode(0o500)).unwrap();
    refused(&lab, NEW);
    std::fs::set_permissions(lab.root(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let lab = Lab::new();
    private_folder(&lab.root());
    std::fs::write(lab.root().join(ACTIVE), "left by an attempt").unwrap();
    refused(&lab, NEW);
    let recovery = lab.recover();
    assert!(
        matches!(recovery, HostOutcome::Incomplete { .. }),
        "{recovery:?}"
    );
    lab.assert_untouched();

    // A bridge that runs outside the service manager.
    let lab = Lab::new();
    let bridge = lab.definitions[0].label.clone();
    lab.services.unloaded.borrow_mut().push(bridge);
    std::fs::create_dir_all(lab.layout.run_dir()).unwrap();
    let serving = std::fs::File::create(lab.layout.run_dir().join("app-bridge.serving")).unwrap();
    serving.lock().unwrap();
    refused(&lab, NEW);

    let lab = Lab::new();
    FAIL.set(Some((Fault::BeforeRename, Phase::Begun)));
    refused(&lab, NEW);
}

#[test]
fn a_failed_migration_puts_back_the_binary_and_both_databases() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    let outcome = lab.update(NEW, || {
        write_work(&data, "half migrated");
        std::fs::write(data.join("probe-sources.db"), "made by the new build").unwrap();
        failed("the migration failed")
    });
    let HostOutcome::Restored { cause } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(cause.contains("the migration failed"), "{cause}");
    assert_eq!(lab.binary(), OLD);
    let mode = std::fs::metadata(&lab.binary).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(work(&data), both(&["before"]));
    assert!(!data.join("probe-sources.db").exists());
    lab.assert_settled();
}

#[test]
fn an_unfinished_update_is_restored_by_a_recovery() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    // Unwinding only simulates an interruption: no process is killed.
    let interrupted = catch_unwind(AssertUnwindSafe(|| {
        lab.update(NEW, || {
            write_work(&data, "half migrated");
            panic!("simulated interruption")
        })
    }));
    assert!(interrupted.is_err());
    assert_eq!(lab.phase(), Some(Phase::Copied));
    assert!(!lab.root().join(ACTIVE).exists());
    assert!(!lab.open(), "the record answers closed");
    assert!(!lab.runs("bridge") && !lab.runs("home.proxy"));
    assert_eq!(
        lab.update(NEW, || Ok(())),
        HostOutcome::Refused(HostRefusal::Unfinished)
    );
    let outcome = lab.recover();
    assert!(
        matches!(outcome, HostOutcome::Restored { .. }),
        "{outcome:?}"
    );
    assert_eq!(lab.binary(), OLD);
    assert_eq!(work(&data), both(&["before"]));
    lab.assert_settled();
}

#[test]
fn an_incomplete_restore_is_finished_by_a_later_recovery() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    let reader = std::cell::RefCell::new(None);
    let outcome = lab.update(NEW, || {
        write_work(&data, "half migrated");
        let db = Connection::open(data.join("state.db")).unwrap();
        db.query_row("SELECT count(*) FROM work", [], |_| Ok(()))
            .unwrap();
        reader.replace(Some(db));
        failed("the migration failed")
    });
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(lab.phase(), Some(Phase::Restoring));
    assert!(!lab.open() && !lab.runs("bridge"));
    drop(reader.take());

    let (journal, aside) = (lab.root().join(ACTIVE), lab.root().join("aside"));
    std::fs::rename(&journal, &aside).unwrap();
    let outcome = lab.recover();
    let HostOutcome::Incomplete { error, .. } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(error.contains("no restore is journaled"), "{error}");
    assert_eq!(work(&data)[0], ["before", "half migrated"]);
    assert!(!lab.open() && !lab.runs("bridge"));

    std::fs::rename(&aside, &journal).unwrap();
    let outcome = lab.recover();
    assert!(
        matches!(outcome, HostOutcome::Restored { .. }),
        "{outcome:?}"
    );
    assert_eq!(work(&data), both(&["before"]));
    lab.assert_settled();
}

#[test]
fn a_failed_record_save_ends_on_one_complete_build() {
    for (fault, updated) in [(Fault::SaveSync, true), (Fault::BeforeRename, false)] {
        let lab = Lab::new();
        FAIL.set(Some((fault, Phase::Committed)));
        let outcome = lab.update(NEW, || Ok(()));
        assert_eq!(FAIL.get(), None, "the failure was reached");
        assert_eq!(outcome == HostOutcome::Updated, updated, "{outcome:?}");
        assert_eq!(lab.binary(), if updated { NEW } else { OLD });
        lab.assert_settled();
    }
}

#[test]
fn a_failed_record_removal_is_incomplete_with_nothing_left_to_recover() {
    for (end, build) in [(Phase::Updated, NEW), (Phase::Restored, OLD)] {
        let lab = Lab::new();
        FAIL.set(Some((Fault::RemoveSync, end)));
        let outcome = lab.update(NEW, || match end {
            Phase::Updated => Ok(()),
            _ => failed("the migration failed"),
        });
        assert_eq!(FAIL.get(), None, "the failure was reached");
        let HostOutcome::Incomplete { error, .. } = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(error.contains("RemoveSync"), "{error}");
        // The record and copies are gone, so no recovery can confirm the end.
        assert_eq!(lab.phase(), None);
        assert_eq!(lab.binary(), build);
        lab.assert_settled();
        assert_eq!(lab.recover(), HostOutcome::NothingToRecover);
    }
}

#[test]
fn a_journal_that_cannot_be_looked_for_is_not_absent() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(present(dir.path(), ACTIVE), Ok(false));
    let file = dir.path().join(ACTIVE);
    std::fs::write(&file, "journal").unwrap();
    assert_eq!(present(dir.path(), ACTIVE), Ok(true));
    // Looking inside a file fails, and not because nothing is found.
    let error = present(&file, ACTIVE).unwrap_err();
    assert!(error.what.contains("cannot look for"), "{}", error.what);
    assert!(journaled(&file).is_err());
}

#[test]
fn a_record_that_cannot_be_confirmed_answers_closed() {
    let lab = Lab::new();
    lab.services.refuse.replace(Some("home.proxy".to_owned()));
    let outcome = lab.update(NEW, || Ok(()));
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(lab.phase(), Some(Phase::Committed));
    FAIL.set(Some((Fault::LoadSync, Phase::Committed)));
    assert!(!lab.open(), "the record is not confirmed");
    assert!(lab.open());
}

#[test]
fn work_after_an_update_is_kept() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    lab.services.refuse.replace(Some("home.proxy".to_owned()));
    let theirs = data.clone();
    lab.services.on_start.replace(Some(Box::new(move |label| {
        if label.as_str().ends_with("bridge") {
            write_work(&theirs, "new work");
        }
    })));
    let outcome = lab.update(NEW, || Ok(()));
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(work(&data), both(&["before", "new work"]));
    assert!(lab.open(), "the record answers open");
    lab.services.refuse.replace(None);
    assert_eq!(lab.recover(), HostOutcome::Updated);
    assert_eq!(lab.binary(), NEW);
    assert_eq!(work(&data), both(&["before", "new work"]));
    lab.assert_settled();
}

#[test]
fn work_after_a_restore_is_kept() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    let journal = lab.root().join(ACTIVE);
    lab.services.refuse.replace(Some("home.proxy".to_owned()));
    let theirs = data.clone();
    lab.services.on_start.replace(Some(Box::new(move |label| {
        if label.as_str().ends_with("bridge") {
            write_work(&theirs, "new work");
        }
    })));
    let outcome = lab.update(NEW, || failed("the migration failed"));
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(lab.phase(), Some(Phase::FilesRestored));
    let kept = std::fs::read(&journal).unwrap();

    // An older restore record.
    std::fs::remove_file(&journal).unwrap();
    let attempt = AttemptFile::open(&lab.root()).unwrap().load().unwrap();
    let plan = plan(&lab.definitions[..2], true);
    let older = RestoreJournalFile::open(&lab.root(), attempt.unwrap().id, &plan).unwrap();
    let labels = |units: &[ServiceLabel]| units.iter().map(|l| l.to_string()).collect();
    for phase in [RestorePhase::Stopping, RestorePhase::RestoringFiles] {
        let record = RestoreRecord {
            started: labels(&plan.started),
            pre_start: labels(&plan.pre_start),
            copies_complete: plan.copies_complete,
            channel_plugins: Vec::new(),
            phase,
        };
        older.save(&record).unwrap();
    }
    let outcome = lab.recover();
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(work(&data), both(&["before", "new work"]));

    std::fs::write(&journal, kept).unwrap();
    lab.services.refuse.replace(None);
    let outcome = lab.recover();
    assert!(
        matches!(outcome, HostOutcome::Restored { .. }),
        "{outcome:?}"
    );
    assert_eq!(work(&data), both(&["before", "new work"]));
    lab.assert_settled();
}

#[test]
fn a_failed_service_stop_leaves_the_old_build_in_place() {
    // The stop fails once.
    let lab = Lab::new();
    lab.services.strand.replace(Some("home.proxy".to_owned()));
    lab.services.strand_once.replace(true);
    let outcome = lab.update(NEW, || panic!("migrated"));
    assert!(
        matches!(outcome, HostOutcome::Restored { .. }),
        "{outcome:?}"
    );
    assert!(
        lab.services
            .stopped
            .borrow()
            .contains(&lab.definitions[1].label)
    );
    assert_eq!(lab.binary(), OLD);
    lab.assert_settled();

    // The stop fails every time.
    let lab = Lab::new();
    lab.services.strand.replace(Some("home.proxy".to_owned()));
    let outcome = lab.update(NEW, || panic!("migrated"));
    assert!(
        matches!(outcome, HostOutcome::Incomplete { .. }),
        "{outcome:?}"
    );
    assert_eq!(lab.binary(), OLD);
    assert!(!lab.open() && !lab.runs("bridge"));
}

#[test]
fn a_database_in_use_leaves_the_old_build_in_place() {
    let lab = Lab::new();
    let data = lab.layout.data().to_owned();
    write_work(&data, "before");
    let db = Connection::open(data.join("state.db")).unwrap();
    db.query_row("SELECT count(*) FROM work", [], |_| Ok(()))
        .unwrap();
    let outcome = lab.update(NEW, || panic!("migrated"));
    assert!(
        matches!(outcome, HostOutcome::Restored { .. }),
        "{outcome:?}"
    );
    db.execute("INSERT INTO work VALUES ('theirs')", [])
        .unwrap();
    assert_eq!(lab.binary(), OLD);
    assert_eq!(work(&data)[0], ["before", "theirs"]);
    lab.assert_settled();
}

fn private_folder(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Makes `state.db` and `app.db` as enclos does.
fn make_databases(data: &Path) {
    let state = SqliteStateStore::new(
        data.join("state.db"),
        data.join("state.lock"),
        Wait::Command,
    );
    let lock = state.lock().unwrap();
    state.migrate(&lock).unwrap();
    crate::bridge::store::Store::open(&data.join("app.db")).unwrap();
}

#[test]
fn the_record_answers_closed_or_open_by_phase() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(closed(dir.path()), None);
    let root = candidate_dir(dir.path());
    private_folder(&root);
    let file = AttemptFile::open(&root).unwrap();
    let mut attempt = file.begin(Path::new("/opt/enclos"), vec![]).unwrap();
    for (phase, closes) in [
        (Phase::Begun, true),
        (Phase::Copied, true),
        (Phase::Restoring, true),
        (Phase::Committed, false),
        (Phase::FilesRestored, false),
        (Phase::Updated, false),
        (Phase::Restored, false),
    ] {
        attempt.phase = phase;
        file.save(&attempt).unwrap();
        assert_eq!(closed(dir.path()).is_some(), closes, "{phase:?}");
    }
    std::fs::write(root.join("host-update-attempt.json"), "torn").unwrap();
    assert!(closed(dir.path()).is_some());
    file.remove(Phase::Restored).unwrap();
    assert_eq!(closed(dir.path()), None);
}
