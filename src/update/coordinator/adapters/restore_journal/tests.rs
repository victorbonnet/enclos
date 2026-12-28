//! Simulated process crashes and injected I/O errors on temporary files.
//! Reopening discards process state. Selecting old or new directory contents
//! models storage outcomes, without cutting power or running host services.

use std::cell::Cell;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

use super::super::JournalFile;
use super::super::restore::{
    ChannelPlugin, Database, RestoreFiles, RestoreOutcome, RestorePorts, RestoreServices, resume,
};
use super::*;
use crate::service::ServiceLabel;
use crate::update::coordinator::{Journal, Record, SourceRequirements};
use RestorePhase::*;
use Step::*;

fn folder() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    dir
}

fn plan() -> RestorePlan {
    RestorePlan {
        started: vec![],
        pre_start: vec![ServiceLabel::parse("enclos.home.bridge").unwrap()],
        copies_complete: true,
        channel_plugins: vec![],
    }
}

fn open(dir: &tempfile::TempDir) -> RestoreJournalFile {
    RestoreJournalFile::open(dir.path(), [1; 32], &plan()).unwrap()
}

fn seed(dir: &tempfile::TempDir, phase: RestorePhase) -> RestoreJournalFile {
    let journal = open(dir);
    for p in PHASES {
        journal.save(&RestoreRecord::new(&plan(), p)).unwrap();
        if p == phase {
            break;
        }
    }
    journal.trace.borrow_mut().clear();
    journal.synced.borrow_mut().clear();
    journal
}

#[test]
fn first_publication_requires_a_durable_reread() {
    for fault in [LoadFile, LoadDirectory] {
        let dir = folder();
        let journal = open(&dir);
        let record = RestoreRecord::new(&plan(), Stopping);
        journal.fail.set(Some(fault));
        assert!(journal.save(&record).is_err());
        assert_eq!(open(&dir).load().unwrap(), Some(record));
    }
}

#[derive(Default)]
struct Host {
    copies: Cell<usize>,
    started: Cell<bool>,
    starts: Cell<usize>,
    new_work: Cell<bool>,
    interrupt_start: Cell<bool>,
}

impl Host {
    fn run(&self, journal: &dyn RestoreJournal) -> RestoreOutcome {
        resume(RestorePorts {
            journal,
            files: self,
            services: self,
        })
    }
}

impl RestoreFiles for Host {
    fn restore_binary(&self) -> Result<(), PortError> {
        self.copies.set(self.copies.get() + 1);
        Ok(())
    }

    fn restore_database(&self, _: Database) -> Result<(), PortError> {
        self.new_work.set(false);
        Ok(())
    }

    fn restore_channel_plugin(&self, _: &ChannelPlugin) -> Result<(), PortError> {
        unreachable!()
    }
}

impl RestoreServices for Host {
    fn stop(&self, _: &ServiceLabel) -> Result<(), PortError> {
        unreachable!()
    }

    fn is_running(&self, _: &ServiceLabel) -> Result<bool, PortError> {
        Ok(self.started.get())
    }

    fn start(&self, _: &ServiceLabel) -> Result<(), PortError> {
        self.started.set(true);
        if self.starts.get() == 0 {
            self.new_work.set(true);
        }
        self.starts.set(self.starts.get() + 1);
        if self.interrupt_start.replace(false) {
            return Err(refuse("simulated crash after writer committed"));
        }
        Ok(())
    }
}

#[test]
fn failed_publication_stops_before_start_and_either_visible_phase_can_resume() {
    for fault in [Write, StageSync, Rename, PublishSync] {
        for old in [true, false] {
            let dir = folder();
            let journal = seed(&dir, RestoringFiles);
            let path = dir.path().join(ACTIVE);
            let previous = fs::read(&path).unwrap();
            let host = Host::default();
            journal.fail.set(Some(fault));
            assert!(matches!(
                host.run(&journal),
                RestoreOutcome::Incomplete {
                    phase: RestoringFiles,
                    ..
                }
            ));
            assert!(!host.started.get());
            let steps = [
                LoadFile,
                LoadDirectory,
                LoadFile,
                LoadDirectory,
                Write,
                StageSync,
                Rename,
                PublishSync,
            ];
            let end = steps.iter().position(|s| *s == fault).unwrap();
            assert_eq!(*journal.trace.borrow(), steps[..=end]);
            assert_eq!(fs::read(&path).unwrap() == previous, fault != PublishSync);
            if old && fault == PublishSync {
                fs::write(&path, previous).unwrap();
            }
            for error in [LoadFile, LoadDirectory, LoadDirectory] {
                let fresh = open(&dir);
                fresh.fail.set(Some(error));
                assert!(matches!(host.run(&fresh), RestoreOutcome::Refused(_)));
                assert_eq!(
                    *fresh.trace.borrow(),
                    if error == LoadFile {
                        vec![LoadFile]
                    } else {
                        vec![LoadFile, LoadDirectory]
                    }
                );
                assert_eq!(
                    *fresh.synced.borrow(),
                    if error == LoadFile {
                        vec![]
                    } else {
                        vec![LoadFile]
                    }
                );
                assert_eq!(host.copies.get(), 1);
                assert!(!host.started.get());
            }
            let fresh = open(&dir);
            assert_eq!(host.run(&fresh), RestoreOutcome::Restored);
            assert_eq!(&fresh.trace.borrow()[..2], &[LoadFile, LoadDirectory]);
            assert_eq!(&fresh.synced.borrow()[..2], &[LoadFile, LoadDirectory]);
            assert_eq!(
                host.copies.get(),
                if old || fault != PublishSync { 2 } else { 1 }
            );
            assert!(host.new_work.get());
        }
    }
}

#[test]
fn resume_refuses_missing_invalid_or_mismatched_evidence() {
    let dir = folder();
    let host = Host::default();
    let journal = open(&dir);
    assert!(matches!(host.run(&journal), RestoreOutcome::Refused(_)));
    assert!(journal.rotate().is_err());
    let journal = seed(&dir, RestoringFiles);
    let path = dir.path().join(ACTIVE);
    let valid = fs::read(&path).unwrap();
    let other = RestoreJournalFile::open(dir.path(), [2; 32], &plan()).unwrap();
    let mut changed = plan();
    changed.copies_complete = false;
    let wrong_plan = RestoreJournalFile::open(dir.path(), [1; 32], &changed).unwrap();
    for bad in [&other, &wrong_plan] {
        assert!(bad.load().is_err());
        assert!(bad.trace.borrow().is_empty());
    }
    assert!(journal.rotate().is_err());
    assert!(
        journal
            .save(&RestoreRecord::new(&plan(), Restored))
            .is_err()
    );
    assert!(
        journal
            .save(&RestoreRecord::new(&plan(), Stopping))
            .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), valid);
    let mut damaged = valid.clone();
    damaged[10] ^= 1;
    for bad in [
        vec![],
        b"{}".to_vec(),
        damaged,
        [valid.as_slice(), b" "].concat(),
        vec![0; MAX_JOURNAL_BYTES as usize + 1],
    ] {
        fs::write(&path, &bad).unwrap();
        let fresh = open(&dir);
        assert!(matches!(host.run(&fresh), RestoreOutcome::Refused(_)));
        assert!(fresh.rotate().is_err());
        assert!(fresh.trace.borrow().is_empty());
        assert_eq!(fs::read(&path).unwrap(), bad);
    }
    assert_eq!(host.copies.get(), 0);
    assert!(!host.started.get());
}

#[test]
fn resume_refuses_before_copy_when_directory_cannot_record_progress() {
    if rustix::process::geteuid().is_root() {
        return; // Root can create the next journal entry despite mode 0500.
    }
    let dir = folder();
    let journal = seed(&dir, RestoringFiles);
    fs::set_permissions(dir.path(), Permissions::from_mode(0o500)).unwrap();
    let host = Host::default();

    assert!(matches!(host.run(&journal), RestoreOutcome::Refused(_)));
    assert_eq!(
        host.copies.get(),
        0,
        "no binary copy before progress can be journaled"
    );
    assert!(!host.started.get(), "no writer starts");
}

#[test]
fn permissions_and_aliases_fail_closed() {
    let dir = folder();
    let journal = seed(&dir, Stopping);
    let path = dir.path().join(ACTIVE);
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    assert!(journal.load().is_err());
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let alias = dir.path().join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(journal.load().is_err());
    fs::remove_file(&path).unwrap();
    symlink(alias, &path).unwrap();
    assert!(journal.load().is_err());
    fs::remove_file(&path).unwrap();
    fs::write(&path, &journal.encodings[0]).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();
    assert!(journal.load().is_err());
    assert!(RestoreJournalFile::open(dir.path(), [1; 32], &plan()).is_err());
}

/// The update's own journal in `folder`, which a host passes before any effect
/// of the update whose failure this restore journal then follows.
fn update_journal(folder: &Path, binary: &Path) -> Result<JournalFile, PortError> {
    JournalFile::open(folder, binary.to_owned())
}

fn update_record() -> Record {
    Record {
        source: SourceRequirements {
            repository: "victorbonnet/enclos".to_owned(),
            workflow: "release.yml".to_owned(),
            reference: "refs/tags/v0.7.0".to_owned(),
        },
        digest: "0".repeat(64),
        units: vec!["enclos.home.bridge".to_owned()],
        stopped: vec![],
        installing: false,
        installed: false,
    }
}

/// A folder the update journal works in must not first be refused by the
/// restore, after the update's effects. A folder made under a setgid parent
/// inherits that bit on Linux, also when the update journal creates it.
#[test]
fn admits_the_folder_modes_the_update_journal_can_work_in() {
    let parent = folder();
    let binary = parent.path().join("enclos");
    fs::write(&binary, b"old").unwrap();
    for mode in [0o700, 0o2700, 0o1700, 0o3700, 0o500, 0o710, 0o701, 0o2750] {
        let dir = tempfile::tempdir_in(parent.path()).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(mode)).unwrap();
        let set = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(set, mode, "the test folder did not keep its mode");

        let update = update_journal(dir.path(), &binary);
        assert_eq!(
            update.is_ok(),
            mode & 0o077 == 0,
            "update journal, mode {mode:04o}"
        );
        let admitted = mode & 0o777 == 0o700;
        let restore = RestoreJournalFile::open(dir.path(), [1; 32], &plan());
        assert_eq!(
            restore.is_ok(),
            admitted,
            "restore journal, mode {mode:04o}"
        );
        if admitted {
            update.unwrap().save(&update_record()).unwrap();
            seed(&dir, Restored).rotate().unwrap();
            assert_eq!(open(&dir).load().unwrap().unwrap().phase, Restored);
        }
    }
}

/// The update journal opens a folder its owner cannot write, but its first
/// save, made before any effect, fails. Restore rejects it before recovery.
#[test]
fn a_folder_its_owner_cannot_write_fails_before_any_recovery_effect() {
    if rustix::process::geteuid().is_root() {
        return; // Root writes there whatever the mode.
    }
    let parent = folder();
    let binary = parent.path().join("enclos");
    fs::write(&binary, b"old").unwrap();
    let dir = tempfile::tempdir_in(parent.path()).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o500)).unwrap();
    let update = update_journal(dir.path(), &binary).unwrap();
    assert!(update.save(&update_record()).is_err());
    assert!(RestoreJournalFile::open(dir.path(), [1; 32], &plan()).is_err());
}

/// Both journals bind their record to the folder's path. A spelling the
/// update journal reads its record back through must work for the restore.
#[test]
fn accepts_the_folder_spellings_the_update_journal_treats_as_equal() {
    let parent = folder();
    let binary = parent.path().join("enclos");
    fs::write(&binary, b"old").unwrap();
    let real = parent.path().join("journal");
    symlink(parent.path(), parent.path().join("up")).unwrap();
    symlink(&real, parent.path().join("link")).unwrap();
    for (spelling, equal) in [
        ("journal", true),
        ("journal/", true),
        ("journal/.", true),
        ("./journal", true),
        ("/journal", true), // `spelled` doubles the separator.
        ("journal/../journal", false),
        ("up/journal", false),
        ("link", false),
        ("link/", false),
    ] {
        let spelled = PathBuf::from(format!("{}/{spelling}", parent.path().display()));
        for (writer, reader) in [(&real, &spelled), (&spelled, &real)] {
            let _ = fs::remove_dir_all(&real);
            fs::create_dir(&real).unwrap();
            fs::set_permissions(&real, Permissions::from_mode(0o700)).unwrap();

            let update = update_journal(writer, &binary)
                .and_then(|j| j.save(&update_record()))
                .and_then(|()| update_journal(reader, &binary)?.load());
            assert_eq!(
                matches!(update, Ok(Some(_))),
                equal,
                "update journal, {writer:?} then {reader:?}: {update:?}"
            );
            let begun = RestoreRecord::new(&plan(), Stopping);
            let restore = RestoreJournalFile::open(writer, [1; 32], &plan())
                .and_then(|j| j.save(&begun))
                .and_then(|()| RestoreJournalFile::open(reader, [1; 32], &plan())?.load());
            assert_eq!(
                matches!(restore, Ok(Some(_))),
                equal,
                "restore journal, {writer:?} then {reader:?}: {restore:?}"
            );
        }
    }
}

#[test]
fn replacing_the_private_directory_invalidates_an_open_handle() {
    let parent = folder();
    let dir = tempfile::tempdir_in(parent.path()).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let journal = seed(&dir, FilesRestored);
    fs::rename(dir.path(), parent.path().join("previous")).unwrap();
    fs::create_dir(dir.path()).unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    assert!(journal.load().is_err());
    assert!(
        journal
            .save(&RestoreRecord::new(&plan(), Restored))
            .is_err()
    );
    assert!(journal.trace.borrow().is_empty());
}

#[test]
fn rotation_keeps_terminal_evidence_through_every_failure() {
    for fault in [
        LoadFile,
        LoadDirectory,
        Write,
        StageSync,
        Rename,
        PublishSync,
        Remove,
        RemoveSync,
    ] {
        let dir = folder();
        let journal = seed(&dir, Restored);
        journal.fail.set(Some(fault));
        assert!(journal.rotate().is_err());
        let active = dir.path().join(ACTIVE);
        let archive = dir.path().join(&journal.archive);
        assert_eq!(active.exists(), fault != RemoveSync);
        assert_eq!(
            archive.exists(),
            matches!(fault, PublishSync | Remove | RemoveSync)
        );
        let fresh = open(&dir);
        assert_eq!(fresh.load().unwrap().unwrap().phase, Restored);
        fresh.rotate().unwrap();
        assert!(!active.exists());
        assert!(archive.exists());
        assert_eq!(open(&dir).load().unwrap().unwrap().phase, Restored);
        assert!(fresh.save(&RestoreRecord::new(&plan(), Stopping)).is_err());
        fs::write(&archive, b"broken").unwrap();
        assert!(fresh.rotate().is_err());
        assert!(fresh.load().is_err());
    }
}

/// The archive's rename is visible but its directory sync failed, so both
/// names survive with nothing known durable. The retry must sync each of them
/// and the directory, by inode, before it removes the active name.
#[test]
fn rotation_retry_after_failed_publish_sync_syncs_surviving_names_before_unlink() {
    let dir = folder();
    let journal = seed(&dir, Restored);
    let active = dir.path().join(ACTIVE);
    let archive = dir.path().join(&journal.archive);
    journal.fail.set(Some(PublishSync));
    assert!(journal.rotate().is_err());
    assert_eq!(
        *journal.synced.borrow(),
        [LoadFile, LoadDirectory, StageSync]
    );
    drop(journal);

    let id = |path: &Path| file_id(&rustix::fs::lstat(path).unwrap());
    let survivors = [id(&active), id(&archive), id(dir.path())];
    assert_ne!(survivors[0], survivors[1]);

    // A retry that stops anywhere up to the unlink keeps both names.
    for (fault, reached) in [(LoadFile, 0), (LoadDirectory, 2), (Remove, 3)] {
        let retry = open(&dir);
        retry.fail.set(Some(fault));
        assert!(retry.rotate().is_err());
        assert_eq!(*retry.synced_files.borrow(), survivors[..reached]);
        assert_eq!([id(&active), id(&archive)], survivors[..2]);
    }

    let retry = open(&dir);
    retry.rotate().unwrap();
    assert_eq!(
        *retry.trace.borrow(),
        [LoadFile, LoadFile, LoadDirectory, Remove, RemoveSync]
    );
    assert_eq!(
        *retry.synced.borrow(),
        [LoadFile, LoadFile, LoadDirectory, RemoveSync]
    );
    let [first, second, directory] = survivors;
    assert_eq!(
        *retry.synced_files.borrow(),
        [first, second, directory, directory]
    );
    assert!(!active.exists());
    assert_eq!(id(&archive), second);
}

#[test]
fn conflicting_active_and_archive_are_never_resolved_by_guessing() {
    let dir = folder();
    let journal = seed(&dir, RestoringFiles);
    let active = dir.path().join(ACTIVE);
    let archive = dir.path().join(&journal.archive);
    fs::copy(&active, &archive).unwrap();
    fs::write(&archive, journal.encodings.last().unwrap()).unwrap();
    assert!(journal.load().is_err());
    assert!(journal.rotate().is_err());
    assert!(active.exists() && archive.exists());
    assert!(journal.trace.borrow().is_empty());
}

/// Negative control. Reproduce the old load contract by trusting a visible
/// record without re-establishing its durability.
struct VisibilityOnly<'a>(&'a RestoreJournalFile);

impl RestoreJournal for VisibilityOnly<'_> {
    fn load(&self) -> Result<Option<RestoreRecord>, PortError> {
        Ok(self
            .0
            .read(ACTIVE)?
            .map(|(_, i)| RestoreRecord::new(&plan(), PHASES[i])))
    }

    fn save(&self, _: &RestoreRecord) -> Result<(), PortError> {
        unreachable!("second crash precedes terminal save")
    }
}

fn two_crashes(negative_control: bool) -> Host {
    let dir = folder();
    let path = dir.path().join(ACTIVE);
    let journal = seed(&dir, RestoringFiles);
    let durable = fs::read(&path).unwrap();
    let host = Host::default();
    journal.fail.set(Some(PublishSync));
    assert!(matches!(
        host.run(&journal),
        RestoreOutcome::Incomplete { .. }
    ));
    assert!(!host.started.get());
    drop(journal); // First crash. FilesRestored is visible but uncertain.
    let restart = open(&dir);
    host.interrupt_start.set(true);
    let outcome = if negative_control {
        host.run(&VisibilityOnly(&restart))
    } else {
        host.run(&restart)
    };
    assert!(matches!(
        outcome,
        RestoreOutcome::Incomplete {
            phase: FilesRestored,
            ..
        }
    ));
    assert!(host.new_work.get());
    // Second crash after a writer. The model loses every unsynced rename.
    // No terminal save has had a chance to establish another barrier.
    match restart.synced.borrow().as_slice() {
        [] => fs::write(&path, durable).unwrap(),
        [LoadFile, LoadDirectory] => (),
        other => panic!("unexpected successful syncs before writer: {other:?}"),
    }
    // After the second crash the writer is stopped. Only its first start
    // committed work, so restarting it cannot hide a destructive re-copy.
    host.started.set(false);
    assert_eq!(host.run(&open(&dir)), RestoreOutcome::Restored);
    host
}

#[test]
fn simulated_two_crashes_preserve_new_work_after_restart_barriers() {
    let host = two_crashes(false);
    assert_eq!(host.copies.get(), 1);
    assert!(host.new_work.get());
}

#[test]
fn negative_control_visibility_alone_loses_new_work_after_two_crashes() {
    let host = two_crashes(true);
    assert_eq!(host.copies.get(), 2);
    assert!(!host.new_work.get());
}
