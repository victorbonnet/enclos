//! The install and start over a fixture: temporary files, the real
//! [`BinaryInstaller`] and the parent module's fake service manager. They
//! show the order of effects, what is refused and what the journal keeps.
//! The new binary is a stand-in: a function, or a shell script that is
//! installed and run. `tests/cli.rs` has the real `enclos init` migrate an
//! older database when run the same way. Nothing here shows systemd, a
//! crash, or two real builds.

use super::super::install::{Started, install_with, migrate_with, serves_with};
use super::*;
use crate::update::coordinator::Installer;
use crate::update::coordinator::adapters::BinaryInstaller;
use std::cell::Cell;
use std::time::Duration;

fn replace(binary: &Path, verified: &Verified) -> Result<(), PortError> {
    BinaryInstaller::new(binary.to_owned())?.install(verified)
}

fn sync_all(file: &File, _: Point) -> io::Result<()> {
    file.sync_all()
}

/// A sandbox and the bridge that ran, stopped and copied.
fn stopped(fault: Option<&'static str>) -> (Host, Prepared) {
    let mut h = Host::new();
    h.fault = fault;
    h.sandbox();
    h.seed("home.holder", false);
    let prepared = h.run().unwrap();
    (h, prepared)
}

impl Host {
    fn finish(&self, prepared: Prepared) -> Result<Started, PortError> {
        install_with(prepared, self, replace, |b, l| self.migrate(b, l), sync_all)
    }

    /// Stands for the new binary: from here on, this version's store refuses
    /// the database, so using it later fails the test.
    fn migrate(&self, binary: &Path, layout: &Layout) -> Result<(), PortError> {
        // The program to run is the installed one, and it is the new one.
        assert_eq!(binary, self.exe);
        assert_eq!(fs::read(binary).unwrap(), self.candidate);
        assert_eq!(self.record().phase, Phase::Installed { present: PRESENT });
        // The update turn is held, and the lock it takes is free.
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(state(layout).try_lock().unwrap().is_some());
        assert!(self.starts.borrow().is_empty());
        self.migrations.set(self.migrations.get() + 1);
        Connection::open(layout.state_db())
            .unwrap()
            .pragma_update(None, "user_version", 999)
            .unwrap();
        // As one that committed, and whose end was not seen.
        match self.fault {
            Some("migration failed") => Err(refuse("migration failed")),
            _ => Ok(()),
        }
    }

    /// The copies are whole, and the transaction refuses another attempt.
    fn assert_kept(&self) {
        let record = self.record();
        assert_eq!(
            fs::read(record.backup.join("enclos")).unwrap(),
            b"old executable"
        );
        let copy = Connection::open(record.backup.join("state.db")).unwrap();
        let (sandboxes, version): (i64, i64) = copy
            .query_row(
                "SELECT count(*), (SELECT user_version FROM pragma_user_version) FROM sandboxes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(sandboxes, 1);
        assert_ne!(version, 999);
        for (label, digest) in &record.definitions {
            let copy = format!("definitions-{}/{label}.service", record.id);
            let bytes = fs::read(self.root().join(copy)).unwrap();
            assert_eq!(&hex(&Sha256::digest(bytes)), digest);
        }
        assert!(self.run().is_err());
    }
}

const PRESENT: [bool; 3] = [true, false, false];

#[test]
fn installs_the_verified_bytes_then_starts_only_what_ran_bridge_last() {
    let (h, prepared) = stopped(None);
    let before = h.record().units;
    let trace = RefCell::new(Vec::new());
    let started = install_with(
        prepared,
        &h,
        |binary, verified| {
            assert_eq!(h.record().phase, Phase::Installing { present: PRESENT });
            assert_eq!(fs::read(binary).unwrap(), b"old executable");
            assert!(state(&h.layout).try_lock().unwrap().is_none());
            trace.borrow_mut().push("install".to_owned());
            replace(binary, verified)
        },
        |binary, layout| {
            trace.borrow_mut().push("migrate".to_owned());
            h.migrate(binary, layout)
        },
        |file, point| {
            file.sync_all()?;
            let starts = h.starts.borrow().len();
            trace.borrow_mut().push(format!("{point:?} {starts}"));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        trace.into_inner(),
        [
            "Journal 0",
            "Published 0",
            "install",
            "Journal 0",
            "Published 0",
            "migrate",
            "Journal 0",
            "Published 0",
            "Journal 2",
            "Published 2"
        ]
    );
    assert_eq!(
        *h.starts.borrow(),
        [h.label("home.proxy"), h.label("bridge")]
    );
    assert_eq!(*h.units.borrow(), before);
    assert_eq!(fs::read(&h.exe).unwrap(), b"new");
    assert_eq!(h.record().phase, Phase::Started { present: PRESENT });
    // Unfinished: the turn is held, and once dropped the journal blocks.
    assert!(WriterGuard::acquire(&h.root()).is_err());
    drop(started);
    h.assert_kept();
}

#[test]
fn a_candidate_that_is_not_newer_or_is_empty_refuses_before_any_stop() {
    for change in [
        (|v| v.builds.candidate = v.builds.installed) as fn(&mut Verified),
        |v| v.builds.candidate = 0,
        |v| v.executable = Box::default(),
    ] {
        let h = Host::new();
        let mut candidate = verified();
        change(&mut candidate);
        let result = prepare(&h.layout, &h.exe, &h, || Ok(candidate), sync_all);
        assert!(result.is_err());
        assert!(h.stops.borrow().is_empty());
        assert!(!h.root().join(JOURNAL_FILE).exists());
    }
}

/// Runs the install after `change`, which must refuse it before the intent.
fn refused(what: &str, change: impl FnOnce(&Host, &mut Prepared)) {
    let (h, mut prepared) = stopped(None);
    change(&h, &mut prepared);
    let journal = fs::read(h.root().join(JOURNAL_FILE)).ok();
    let exe = fs::read(&h.exe).unwrap();
    let result = install_with(
        prepared,
        &h,
        |_, _| panic!("{what}: installed"),
        |_, _| panic!("{what}: migrated"),
        sync_all,
    );
    assert!(result.is_err(), "{what}");
    assert!(h.starts.borrow().is_empty(), "{what}");
    assert_eq!(fs::read(&h.exe).unwrap(), exe, "{what}");
    assert_eq!(
        fs::read(h.root().join(JOURNAL_FILE)).ok(),
        journal,
        "{what}"
    );
}

#[test]
fn other_bytes_provenance_or_builds_than_the_journal_names_refuse() {
    refused("bytes", |_, p| p.verified.executable = Box::from(*b"evil"));
    refused("digest", |_, p| p.verified.digest = [8; 32]);
    refused("source", |_, p| {
        p.verified.source = Offered::Release("v9.9.9".into()).source();
    });
    refused("other build", |_, p| p.verified.builds.candidate += 1);
    refused("downgrade", |_, p| p.verified.builds.candidate = 0);
}

/// Saves the journal again with `change`, its checksum right.
fn rewrite(h: &Host, change: impl FnOnce(&mut Transaction)) {
    let mut record = h.record();
    change(&mut record);
    fs::write(h.root().join(JOURNAL_FILE), encode(&record).unwrap()).unwrap();
}

#[test]
fn a_journal_that_is_not_this_complete_snapshot_refuses() {
    refused("missing", |h, _| {
        fs::remove_file(h.root().join(JOURNAL_FILE)).unwrap();
    });
    refused("damaged", |h, _| {
        fs::write(h.root().join(JOURNAL_FILE), b"{}").unwrap();
    });
    refused("phase", |h, _| rewrite(h, |r| r.phase = Phase::Copying));
    refused("builds", |h, _| {
        rewrite(h, |r| r.candidate.builds.candidate = 0);
    });
    refused("transaction", |h, _| rewrite(h, |r| r.id = "0".repeat(64)));
    refused("both incomplete", |h, p| {
        rewrite(h, |r| r.phase = Phase::Copying);
        p.record.phase = Phase::Copying;
    });
    refused("restore", |h, _| {
        fs::write(h.root().join(ACTIVE), b"unfinished").unwrap();
    });
}

#[test]
fn copies_databases_binary_or_services_that_changed_refuse() {
    refused("definition copy", |h, p| {
        let copy = format!(
            "definitions-{}/{}.service",
            p.record.id,
            h.label("home.proxy")
        );
        fs::write(h.root().join(copy), b"changed").unwrap();
    });
    refused("executable copy", |_, p| {
        fs::write(p.record.backup.join("enclos"), b"changed").unwrap();
    });
    refused("missing database copy", |_, p| {
        fs::remove_file(p.record.backup.join("state.db")).unwrap();
    });
    refused("installed binary", |h, _| {
        fs::write(&h.exe, b"another").unwrap();
    });
    refused("installed binary's mode", |h, _| {
        fs::set_permissions(&h.exe, fs::Permissions::from_mode(0o755)).unwrap();
    });
    // A database changed after its copy.
    refused("late commit", |h, _| {
        let db = Connection::open(h.layout.state_db()).unwrap();
        db.execute_batch("UPDATE sandboxes SET proxy_port=41009")
            .unwrap();
    });
    refused("new database", |h, _| {
        let db = Connection::open(h.layout.app_store()).unwrap();
        db.execute_batch("CREATE TABLE late(n)").unwrap();
    });
    refused("restarted service", |h, _| h.seed("bridge", true));
    refused("started service", |h, _| h.seed("home.holder", true));
    refused("removed service", |h, _| {
        h.units.borrow_mut().remove(&h.label("home.holder"));
    });
    refused("new service", |h, _| h.seed("home.gateway", false));
}

#[test]
fn a_commit_still_in_the_log_refuses() {
    let (h, prepared) = stopped(None);
    // Kept open, so that closing does not move the commit out of the log.
    let db = Connection::open(h.layout.state_db()).unwrap();
    db.execute_batch("PRAGMA wal_autocheckpoint=0; UPDATE sandboxes SET proxy_port=41009")
        .unwrap();
    assert!(h.finish(prepared).is_err());
    assert_eq!(fs::read(&h.exe).unwrap(), b"old executable");
    assert_eq!(h.record().phase, Phase::Complete { present: PRESENT });
}

#[test]
fn a_failed_install_starts_nothing_and_stays_recorded_as_unconfirmed() {
    type Install = fn(&Path, &Verified) -> Result<(), PortError>;
    let cases: [(Install, &[u8]); 3] = [
        (|_, _| Err(refuse("no space")), b"old executable"),
        // The bytes are in place, but the folder's sync failed.
        (
            |binary, verified| {
                let mut installer = BinaryInstaller::new(binary.to_owned())?;
                installer.fail_folder_sync();
                installer.install(verified)
            },
            b"new",
        ),
        // An installer that reports success over other bytes.
        (
            |binary, _| fs::write(binary, b"other").map_err(error),
            b"other",
        ),
    ];
    for (install, left) in cases {
        let (h, prepared) = stopped(None);
        let migrate = |_: &Path, _: &Layout| panic!("migrated");
        assert!(install_with(prepared, &h, install, migrate, sync_all).is_err());
        assert_eq!(fs::read(&h.exe).unwrap(), left);
        assert_eq!(h.record().phase, Phase::Installing { present: PRESENT });
        assert!(h.starts.borrow().is_empty());
        h.assert_kept();
    }
}

#[test]
fn a_failed_journal_sync_stops_before_the_effect_it_guards() {
    let complete = Phase::Complete { present: PRESENT };
    let installing = || Phase::Installing { present: PRESENT };
    let installed = || Phase::Installed { present: PRESENT };
    let migrated = || Phase::Migrated { present: PRESENT };
    let started = Phase::Started { present: PRESENT };
    let old = &b"old executable"[..];
    let cases = [
        (complete, old, 0, 0),
        (installing(), old, 0, 0),
        (installing(), &b"new"[..], 0, 0),
        (installed(), b"new", 0, 0),
        (installed(), b"new", 1, 0),
        (migrated(), b"new", 1, 0),
        (migrated(), b"new", 1, 2),
        (started, b"new", 1, 2),
    ];
    for (index, (phase, exe, migrations, starts)) in cases.into_iter().enumerate() {
        let (h, prepared) = stopped(None);
        let calls = Cell::new(0);
        let migrate = |b: &Path, l: &Layout| h.migrate(b, l);
        let result = install_with(prepared, &h, replace, migrate, |file, _| {
            calls.set(calls.get() + 1);
            if calls.get() == index + 1 {
                return Err(io::Error::other("sync failed"));
            }
            file.sync_all()
        });
        assert!(result.is_err(), "{index}");
        assert_eq!(h.record().phase, phase, "{index}");
        assert_eq!(fs::read(&h.exe).unwrap(), exe, "{index}");
        assert_eq!(h.migrations.get(), migrations, "{index}");
        assert_eq!(h.starts.borrow().len(), starts, "{index}");
        h.assert_kept();
    }
}

#[test]
fn a_failed_start_is_recorded_with_its_unit_and_keeps_the_copies() {
    for fault in [
        "bridge start refused",
        "bridge start reply lost",
        "bridge dies at start",
    ] {
        let (h, prepared) = stopped(Some(fault));
        assert!(h.finish(prepared).is_err(), "{fault}");
        assert_eq!(
            h.record().phase,
            Phase::StartFailed {
                present: PRESENT,
                unit: h.label("bridge")
            }
        );
        assert_eq!(h.starts.borrow().len(), 2);
        assert_eq!(fs::read(&h.exe).unwrap(), b"new");
        h.assert_kept();
    }
}

#[test]
fn a_failed_migration_starts_nothing_is_recorded_and_keeps_the_copies() {
    let (h, prepared) = stopped(Some("migration failed"));
    let what = h.finish(prepared).err().unwrap().what;
    assert_eq!(what, "migration failed");
    assert_eq!(
        h.record().phase,
        Phase::MigrationFailed { present: PRESENT }
    );
    assert!(h.starts.borrow().is_empty());
    assert_eq!(h.units.borrow().get(&h.label("bridge")), None);
    assert_eq!(fs::read(&h.exe).unwrap(), b"new");
    h.assert_kept();
}

#[test]
fn a_migration_failure_that_cannot_be_recorded_starts_nothing() {
    let (h, prepared) = stopped(Some("migration failed"));
    let migrate = |b: &Path, l: &Layout| h.migrate(b, l);
    let result = install_with(prepared, &h, replace, migrate, |file, _| {
        if h.migrations.get() > 0 {
            return Err(io::Error::other("sync failed"));
        }
        file.sync_all()
    });
    let what = result.err().unwrap().what;
    assert!(
        what.contains("migration failed") && what.contains("sync failed"),
        "{what}"
    );
    assert_eq!(h.record().phase, Phase::Installed { present: PRESENT });
    assert!(h.starts.borrow().is_empty());
    h.assert_kept();
}

#[test]
fn a_service_back_before_the_migration_stops_it() {
    let (h, prepared) = stopped(None);
    let result = install_with(
        prepared,
        &h,
        |binary, verified| {
            replace(binary, verified)?;
            h.seed("bridge", true);
            Ok(())
        },
        |_, _| panic!("migrated beside a running service"),
        sync_all,
    );
    assert!(result.is_err());
    assert_eq!(h.record().phase, Phase::Installed { present: PRESENT });
    assert!(h.starts.borrow().is_empty());
}

#[test]
fn an_install_without_a_state_database_is_not_given_one() {
    let h = Host::new();
    let prepared = h.run().unwrap();
    let migrate = |_: &Path, _: &Layout| panic!("migrated");
    let started = install_with(prepared, &h, replace, migrate, sync_all).unwrap();
    assert!(!h.layout.state_db().exists());
    assert_eq!(*h.starts.borrow(), [h.label("bridge")]);
    drop(started);
}

/// Installs `candidate`, a shell script, and has it run as the new binary.
fn run_installed(candidate: &'static [u8], limit: Duration) -> (Host, Result<Started, PortError>) {
    let mut h = Host::new();
    h.candidate = candidate;
    h.sandbox();
    let prepared = h.run().unwrap();
    let result = install_with(
        prepared,
        &h,
        |binary, verified| {
            replace(binary, verified)?;
            // The same bytes in a file this process never had open to write,
            // which a program another test starts could still hold.
            crate::test_scripts::copy_program(binary, binary);
            Ok(())
        },
        |binary, layout| migrate_with(binary, layout, limit),
        sync_all,
    );
    (h, result)
}

const LONG: Duration = Duration::from_secs(60);

#[test]
fn the_installed_binary_itself_is_run_on_this_install_alone() {
    // CARGO_MANIFEST_DIR stands for whatever this process inherited.
    let (h, result) = run_installed(
        b"#!/bin/sh
echo \"new|$0|$*|$HOME|$ENCLOS_HOME|${CARGO_MANIFEST_DIR-unset}\" >> \"$ENCLOS_HOME/ran\"
",
        LONG,
    );
    let _started = result.unwrap();
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    assert_eq!(
        fs::read_to_string(h.layout.data().join("ran")).unwrap(),
        format!(
            "new|{}|--text init|{}|{}|unset\n",
            h.exe.display(),
            h.layout.user_home().display(),
            h.layout.data().display()
        )
    );
    assert_eq!(h.starts.borrow().len(), 2);
}

#[test]
fn an_installed_binary_that_fails_or_hangs_starts_nothing() {
    let short = Duration::from_millis(300);
    let cases: [(&[u8], Duration, &str); 3] = [
        (
            b"#!/bin/sh\necho 'error: no space' >&2\nexit 1\n",
            LONG,
            "exit status: 1: error: no space",
        ),
        (b"#!/bin/sh\nexec /bin/sleep 30\n", short, "did not answer"),
        (b"#!/nonexistent/program\n", LONG, "init: "),
    ];
    for (candidate, limit, why) in cases {
        let (h, result) = run_installed(candidate, limit);
        let what = result.err().unwrap().what;
        assert!(what.contains(why), "{what}");
        assert_eq!(
            h.record().phase,
            Phase::MigrationFailed { present: PRESENT }
        );
        assert!(h.starts.borrow().is_empty());
        h.assert_kept();
    }
}

/// The question the installed program is asked, of a script that stands in
/// for it: only its exit code 0 is a yes, and a program without the command
/// is a no.
#[test]
fn only_an_installed_binary_that_says_so_shows_that_its_services_serve() {
    let h = Host::new();
    let units = [h.label("bridge"), h.label("home.proxy")];
    let labels = units.clone().map(|u| ServiceLabel::parse(&u).unwrap());
    let ask = |script: &str| {
        crate::test_scripts::write_script(&h.exe, script);
        let (wait, steady) = (Duration::from_secs(120), Duration::from_secs(5));
        serves_with(&h.exe, &h.layout, &labels, wait, steady).map_err(|e| e.what)
    };
    let args = format!(
        "--text update-health --wait 120 --steady 5 --unit {} --unit {}",
        units[0], units[1]
    );
    ask(&format!(
        "[ \"$*\" = '{args}' ] && [ \"$ENCLOS_HOME\" = '{}' ] && [ -z \"$CARGO_MANIFEST_DIR\" ]",
        h.layout.data().display()
    ))
    .unwrap();
    let why = ask("echo 'error: the bridge is not ready' >&2; exit 1").unwrap_err();
    assert!(why.contains("not shown to serve") && why.contains("the bridge is not ready"));
    assert!(ask("echo 'unrecognized subcommand' >&2; exit 2").is_err());
}

#[test]
fn a_folder_the_installed_binary_would_not_find_refuses_to_run_it() {
    use std::os::unix::ffi::OsStrExt;
    let folder = std::ffi::OsStr::from_bytes(b"/tmp/enclos-\xff");
    let what = migrate_with(Path::new("/nonexistent"), &Layout::at(folder), LONG)
        .unwrap_err()
        .what;
    assert!(what.contains("would not find this install"), "{what}");
}

#[test]
fn a_start_failure_that_cannot_be_recorded_leaves_the_migration_recorded() {
    let (h, prepared) = stopped(Some("bridge start refused"));
    let migrate = |b: &Path, l: &Layout| h.migrate(b, l);
    let result = install_with(prepared, &h, replace, migrate, |file, _| {
        if !h.starts.borrow().is_empty() {
            return Err(io::Error::other("sync failed"));
        }
        file.sync_all()
    });
    let what = result.err().unwrap().what;
    assert!(
        what.contains("start refused") && what.contains("sync failed"),
        "{what}"
    );
    assert_eq!(h.record().phase, Phase::Migrated { present: PRESENT });
    h.assert_kept();
}
