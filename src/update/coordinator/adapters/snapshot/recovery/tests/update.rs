//! The whole of `enclos update` through [`run_with`], which production calls
//! with other effects. Real here: the lock, the journals, the copies, SQLite,
//! the installer and the restore, all in a temporary folder. Simulated:
//! installed-program identity, the service manager, the verifier's answer,
//! the new program's migration, whether a service serves, and the audit log.
//! A run that dies is a panic
//! unwinding out of it at one step: it runs no more of the update's code,
//! but it is no killed process and no power cut, and what was written is
//! seen whether or not it reached the disk. Nothing here shows systemd or a
//! real service.

use super::super::super::update::{Effects, run_with};
use super::*;
use crate::model::audit::{Actor, AuditResult, Outcome as Entry};
use crate::update::coordinator::{Builds, NEWER};
use crate::update::host::Outcome;
use rusqlite::config::DbConfig;
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Sim {
    h: Host,
    builds: Builds,
    /// What fails, each time it is asked.
    fails: Cell<&'static str>,
    /// The step the run dies at, counted from 1; 0 for none.
    dies_at: Cell<usize>,
    interrupt_after_install: Cell<bool>,
    steps: Cell<usize>,
    /// A sync that fails, given the point and the journal's phase.
    sync_fails: fn(Point, Option<&Phase>) -> bool,
    /// Whether the files of `state.db` change while they are flushed.
    changes: Cell<bool>,
    /// What each database file held when it was last flushed.
    flushed: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl Sim {
    fn retained() -> Self {
        // A panic inside Host::new can still drop its TempDir before we get it.
        let mut s = Self::new();
        s.h._dir.disable_cleanup(true);
        s
    }

    fn new() -> Self {
        Sim {
            h: Host::new(),
            builds: NEWER,
            fails: Cell::new(""),
            dies_at: Cell::new(0),
            interrupt_after_install: Cell::new(false),
            steps: Cell::new(0),
            sync_fails: |_, _| false,
            changes: Cell::new(false),
            flushed: Default::default(),
        }
    }

    /// Keeps what a flush of `file` puts on the disk.
    fn flush(&self, file: &File) {
        let id = |m: fs::Metadata| (m.dev(), m.ino());
        let data = self.h.layout.data();
        let name = fs::read_dir(data)
            .unwrap()
            .map(|e| e.unwrap())
            .find(|e| id(e.metadata().unwrap()) == id(file.metadata().unwrap()))
            .map(|e| e.file_name().into_string().unwrap());
        // `None` is the folder itself.
        let Some(name) = name else { return };
        let bytes = fs::read(data.join(&name)).unwrap();
        let of_state = name.starts_with("state.db");
        self.flushed.borrow_mut().insert(name, bytes);
        if of_state && self.changes.take() {
            let log = data.join("state.db-wal");
            assert_ne!(fs::metadata(&log).unwrap().len(), 0);
            let db = Connection::open(self.h.layout.state_db()).unwrap();
            db.query_row("SELECT count(*) FROM migrated", [], |_| Ok(()))
                .unwrap();
            db.close().unwrap();
            assert!(!log.exists());
        }
    }

    fn failing(what: &'static str) -> Self {
        let s = Self::new();
        s.fails.set(what);
        s
    }

    /// Dies here, if it is to.
    fn step(&self) {
        self.steps.set(self.steps.get() + 1);
        if self.steps.get() == self.dies_at.get() {
            panic!("the run dies at step {}", self.steps.get());
        }
    }

    /// One effect: dies before it, or after it, and fails when it is to.
    fn effect<T>(
        &self,
        name: &'static str,
        effect: impl FnOnce() -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        self.step();
        if self.fails.get() == name {
            return Err(refuse(format!("{name} failed")));
        }
        let done = effect();
        self.step();
        done
    }

    fn say(&self, what: impl Into<String>) {
        self.h.effects.borrow_mut().push(what.into());
    }

    fn said(&self) -> Vec<String> {
        self.h.effects.borrow().clone()
    }

    fn run(&self, recover_only: bool) -> Outcome {
        run_with(&self.h.layout, &self.h.exe, recover_only, self)
    }

    fn update(&self) -> Outcome {
        self.run(false)
    }

    /// Runs until it dies at `step`; false when it ended before.
    fn dies(&self, step: usize, recover_only: bool) -> bool {
        self.steps.set(0);
        self.dies_at.set(step);
        let died = catch_unwind(AssertUnwindSafe(|| self.run(recover_only))).is_err();
        self.dies_at.set(0);
        // As the kernel lets go of a dead process's lock.
        assert!(WriterGuard::acquire(&self.h.root()).is_ok());
        died
    }

    /// Every later run finds nothing wrong.
    fn mend(&self) {
        self.fails.set("");
        self.h.fault.set("");
    }

    fn journal(&self) -> Option<Transaction> {
        load_record(&self.h.root(), &[JOURNAL_FILE], &sync).unwrap()
    }

    fn migrated(&self) -> bool {
        Connection::open(self.h.layout.state_db())
            .unwrap()
            .table_exists(None, "migrated")
            .unwrap()
    }

    fn services_are_back(&self) {
        let units = self.h.units.borrow();
        let running: Vec<_> = units.iter().map(|(n, u)| (n.clone(), u.running)).collect();
        assert_eq!(
            running,
            [
                (self.h.label("bridge"), true),
                (self.h.label("idle.proxy"), false),
                (self.h.label("work.proxy"), true),
            ]
        );
    }

    /// Everything is as before the update.
    fn is_old(&self) {
        assert_eq!(fs::read(&self.h.exe).unwrap(), b"old");
        assert_eq!(fs::metadata(&self.h.exe).unwrap().mode() & 0o7777, 0o751);
        assert!(!self.migrated());
        assert!(!self.h.layout.app_store().exists());
        self.services_are_back();
    }

    fn is_new(&self) {
        assert_eq!(fs::read(&self.h.exe).unwrap(), b"new");
        assert!(self.migrated());
        assert!(self.h.layout.app_store().exists());
        self.services_are_back();
    }

    /// No copy and no journal is left, here or beside the databases.
    fn is_clean(&self) {
        let names = |folder: &Path| -> Vec<_> {
            fs::read_dir(folder)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        assert_eq!(names(&self.h.root()), ["writer.lock"]);
        let data = names(self.h.layout.data());
        assert!(!data.iter().any(|n| n.starts_with(".restore-")), "{data:?}");
    }
}

impl Manager for Sim {
    fn inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        self.h.inventory(layout, binary, allowed)
    }
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        self.effect("stop", || self.h.stop(label))
    }
    fn start(&self, label: &ServiceLabel, definition: &str) -> Result<(), PortError> {
        self.effect("start", || {
            self.h.start(label, definition)?;
            // The new bridge makes the database there was none of.
            if !self.h.record().restoring && *label.as_str() == self.h.label("bridge") {
                Connection::open(self.h.layout.app_store())
                    .and_then(|db| db.execute_batch("CREATE TABLE IF NOT EXISTS new(n)"))
                    .map_err(error)?;
            }
            Ok(())
        })
    }
}

impl RecoveryManager for Sim {
    fn reload(&self) -> Result<(), PortError> {
        self.effect("reload", || self.h.reload())
    }
    fn stop_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        self.h.stop_inventory(layout, binary, allowed)
    }
}

impl Effects for Sim {
    fn manager(&self) -> &dyn RecoveryManager {
        self
    }
    fn is_installed(&self, _: &Path) -> Result<(), PortError> {
        self.effect("is_installed", || Ok(()))
    }
    fn verify(&self) -> Result<Verified, PortError> {
        self.say("verify");
        self.effect("verify", || {
            Ok(Verified {
                source: Offered::Dev.source(),
                digest: [7; 32],
                builds: self.builds,
                executable: Box::from(&b"new"[..]),
            })
        })
    }
    fn ready(&self, _: &Path, running: &[ServiceLabel]) -> Result<(), PortError> {
        assert_eq!(running.len(), 2);
        assert!(self.journal().is_none());
        self.effect("ready", || Ok(()))
    }
    fn install(&self, binary: &Path, verified: &Verified) -> Result<(), PortError> {
        self.effect("install", || {
            self.say("install");
            install_binary(binary, verified)?;
            if self.interrupt_after_install.take() {
                panic!("synthetic interruption after replacement");
            }
            Ok(())
        })
    }
    fn migrate(&self, binary: &Path, layout: &Layout) -> Result<(), PortError> {
        assert_eq!(fs::read(binary).unwrap(), b"new");
        self.effect("migrate", || {
            self.say("migrate");
            // Leaves the files as enclos's own connections do.
            Connection::open(layout.state_db())
                .and_then(|db| {
                    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
                    db.execute_batch("CREATE TABLE migrated(n)")
                })
                .map_err(error)
        })
    }
    fn serves(&self, binary: &Path, running: &[ServiceLabel]) -> Result<(), PortError> {
        // The lock is held, and not yet recorded as done.
        assert!(WriterGuard::acquire(&self.h.root()).is_err());
        let phase = self.h.record().phase;
        let new = fs::read(binary).unwrap() == b"new";
        assert_eq!(new, matches!(phase, Phase::Started { .. }));
        assert_eq!(new, phase != Phase::RolledBack);
        let names: Vec<_> = running.iter().map(ToString::to_string).collect();
        assert_eq!(names, [self.h.label("bridge"), self.h.label("work.proxy")]);
        self.say(if new { "serves new" } else { "serves old" });
        if self.fails.get() == "new serves" && new {
            return Err(refuse("the bridge is not ready"));
        }
        if self.fails.get() == "bridge ends after it served" && new {
            let mut units = self.h.units.borrow_mut();
            units.get_mut(&self.h.label("bridge")).unwrap().running = false;
        }
        self.effect("serves", || Ok(()))
    }
    fn note(&self, command: &str, _: Option<String>, entry: Entry) -> Result<(), PortError> {
        self.effect("note", || {
            let result = match entry.result {
                AuditResult::Ok => "ok",
                AuditResult::Failed => "failed",
            };
            self.say(format!("note {command}: {result}"));
            Ok(())
        })
    }
    fn sync(&self, file: &File, point: Point) -> io::Result<()> {
        self.step();
        // Not through `journal`, which refuses a half written one.
        let phase = fs::read(self.h.root().join(JOURNAL_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<(String, Transaction, String)>(&b).ok())
            .map(|(_, t, _)| t.phase);
        if (self.sync_fails)(point, phase.as_ref()) {
            return Err(io::Error::other("sync failed"));
        }
        file.sync_all()?;
        if point == Point::Database {
            self.flush(file);
        }
        Ok(())
    }
}

// Parse and dispatch the same command as the binary. Only the layout,
// current executable and external effects come from this temporary host.
fn wired(s: &Rc<Sim>, args: &[&str]) -> u8 {
    use super::super::super::update::with_simulation;

    let root = s.h._dir.path();
    let (cli, name) = crate::parse(
        ["enclos", "--yes", "update"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .chain(args.iter().map(|arg| match *arg {
                "build" | "bundle" => root.join(arg).into_os_string(),
                _ => std::ffi::OsString::from(arg),
            })),
    )
    .unwrap();
    assert_eq!(name, "update");
    assert!(s.h.layout.user_home().starts_with(root));
    assert!(s.h.exe.starts_with(root));
    assert!(s.h.layout.data().starts_with(root));
    assert!(s.h.layout.units_dir().starts_with(root));
    with_simulation(s.h.exe.clone(), s.clone(), || {
        crate::dispatch(
            cli,
            Some((
                s.h.layout.clone(),
                Actor::on_this_host("fixture".to_owned()),
            )),
        )
        .unwrap()
    })
}

const DEV: &[&str] = &[
    "--archive",
    "build",
    "--provenance",
    "bundle",
    "--track",
    "dev",
    "--dev",
];

#[test]
fn wired_fixture_is_released_even_if_dispatch_panics_before_entry() {
    use super::super::super::update::with_simulation;
    let s = Rc::new(Sim::new());
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            with_simulation(s.h.exe.clone(), s.clone(), || panic!("before dispatch"))
        }))
        .is_err()
    );
    assert_eq!(Rc::strong_count(&s), 1);
    assert_eq!(wired(&s, &["--recover"]), crate::error::exit::OK);
    assert!(s.said().is_empty());
}

#[test]
fn wired_update_installs_or_restores_after_failed_health() {
    use crate::error::exit;

    let s = Rc::new(Sim::new());
    assert_eq!(wired(&s, DEV), exit::OK);
    s.is_new();
    s.is_clean();

    let s = Rc::new(Sim::failing("new serves"));
    assert_eq!(wired(&s, DEV), exit::ERROR);
    let said = s.said();
    assert_eq!(
        said.iter()
            .filter(|e| e.starts_with("serves"))
            .collect::<Vec<_>>(),
        ["serves new", "serves old"]
    );
    s.is_old();
    s.is_clean();
}

#[test]
fn wired_reentry_respects_the_lock_and_recovers_before_another_update() {
    use crate::error::exit;

    for recover in [true, false] {
        let s = Rc::new(Sim::new());
        s.interrupt_after_install.set(true);
        let interrupted = catch_unwind(AssertUnwindSafe(|| wired(&s, DEV))).unwrap_err();
        assert_eq!(
            interrupted.downcast_ref::<&str>(),
            Some(&"synthetic interruption after replacement")
        );
        assert_eq!(Rc::strong_count(&s), 1);
        assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
        assert_eq!(fs::read(&s.h.exe).unwrap(), b"new");
        s.h.effects.borrow_mut().clear();
        s.steps.set(0);
        let lock = WriterGuard::acquire(&s.h.root()).unwrap();
        let args = ["--recover", "--installed", s.h.exe.to_str().unwrap()];
        for request in [&args[..], DEV] {
            assert_eq!(wired(&s, request), exit::ERROR);
        }
        assert_eq!(s.steps.get(), 0);
        assert!(s.said().is_empty());
        drop(lock);
        assert_eq!(
            wired(
                &s,
                &[
                    "--recover",
                    "--installed",
                    s.h._dir.path().join("wrong").to_str().unwrap()
                ]
            ),
            exit::ERROR
        );
        assert!(s.journal().is_some());
        if recover {
            assert_eq!(wired(&s, &args), exit::OK);
        } else {
            assert_eq!(wired(&s, DEV), exit::ERROR);
        }
        assert!(!s.said().iter().any(|e| e == "verify" || e == "install"));
        s.is_old();
        s.is_clean();
    }
}

#[test]
fn reentry_after_a_complete_snapshot_preserves_a_later_committed_state_write() {
    use crate::error::exit;

    let s = Rc::new(Sim::new());
    let prepared = s.h.prepare().unwrap();
    drop(prepared);

    let store = state(&s.h.layout);
    let guard = store.lock().unwrap();
    let db = Connection::open(s.h.layout.state_db()).unwrap();
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .unwrap();
    db.execute_batch("UPDATE sandboxes SET proxy_port=41009 WHERE name='work'")
        .unwrap();
    let before: i64 = db
        .query_row(
            "SELECT proxy_port FROM sandboxes WHERE name='work'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(db);
    drop(guard);
    let path = s.h.layout.state_db();
    let files = live_files(&path);
    assert!(files[1].as_ref().is_some_and(|wal| !wal.is_empty()));

    assert_eq!(wired(&s, &["--recover"]), exit::OK);
    assert_eq!(live_files(&path), files);
    s.services_are_back();
    assert!(s.said().iter().any(|e| e == "serves old"));
    s.is_clean();

    s.h.effects.borrow_mut().clear();
    assert_eq!(wired(&s, &["--recover"]), exit::OK);
    assert!(s.said().is_empty());
    s.services_are_back();
    s.is_clean();
    assert_eq!(live_files(&path), files);

    let db = Connection::open(s.h.layout.state_db()).unwrap();
    let after: i64 = db
        .query_row(
            "SELECT proxy_port FROM sandboxes WHERE name='work'",
            [],
            |r| r.get(0),
        )
        .unwrap();

    assert_eq!(before, 41009);
    assert_eq!(after, before, "recovery must not overwrite committed state");
}

#[test]
fn ambiguous_live_data_keeps_both_the_journal_and_the_snapshot_on_retry() {
    for installing in [false, true] {
        let s = Sim::new();
        let prepared = s.h.prepare().unwrap();
        let live = s.h.layout.state_db();
        let saved = s.h.record().backup.join("state.db");
        let copy = fs::read(&saved).unwrap();
        if installing {
            assert!(
                install::install_with(
                    prepared,
                    &s.h,
                    |_, _| Err(refuse("before replacement")),
                    |_, _| unreachable!(),
                    sync,
                )
                .is_err()
            );
            assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
            Connection::open(&live)
                .unwrap()
                .execute_batch("CREATE TABLE accepted(n)")
                .unwrap();
        } else {
            drop(prepared);
            fs::remove_file(&live).unwrap();
        }
        for _ in 0..2 {
            assert!(matches!(s.run(true), Outcome::Unfinished { .. }));
            assert!(s.journal().is_some());
            assert_eq!(fs::read(&saved).unwrap(), copy);
            if installing {
                assert!(
                    Connection::open(&live)
                        .unwrap()
                        .table_exists(None, "accepted")
                        .unwrap()
                );
            } else {
                assert!(!live.exists());
            }
        }
    }
}

#[test]
fn installing_before_replacement_refuses_live_logs_or_a_missing_database() {
    for suffix in ["-wal", "-journal", ""] {
        let s = Sim::new();
        let prepared = s.h.prepare().unwrap();
        assert!(
            install::install_with(
                prepared,
                &s.h,
                |_, _| Err(refuse("before replacement")),
                |_, _| unreachable!(),
                sync,
            )
            .is_err()
        );
        let t = s.h.record();
        assert!(matches!(t.phase, Phase::Installing { .. }));
        let path = s.h.layout.state_db();
        if suffix.is_empty() {
            fs::remove_file(&path).unwrap();
        } else {
            fs::write(
                s.h.layout.data().join(format!("state.db{suffix}")),
                b"pending",
            )
            .unwrap();
        }
        let files = live_files(&path);
        let saved = saved_files(&s.h);
        for _ in 0..2 {
            let Outcome::Unfinished { why, .. } = s.run(true) else {
                panic!("unexpected recovery with {suffix:?}");
            };
            assert!(why.contains("original executable still installed"), "{why}");
            assert_eq!(identify(&s.h.exe).unwrap(), t.binary);
            assert_eq!(live_files(&path), files);
            assert_eq!(saved_files(&s.h), saved);
            assert_eq!(s.h.record().phase, t.phase);
        }
    }
}

#[test]
fn installing_with_another_copy_of_the_old_binary_keeps_divergent_data() {
    let s = Sim::new();
    let prepared = s.h.prepare().unwrap();
    assert!(
        install::install_with(
            prepared,
            &s.h,
            |_, _| Err(refuse("before replacement")),
            |_, _| unreachable!(),
            sync,
        )
        .is_err()
    );
    let t = s.h.record();
    assert!(matches!(t.phase, Phase::Installing { .. }));
    let other = s.h.exe.with_extension("other");
    fs::copy(&s.h.exe, &other).unwrap();
    fs::rename(other, &s.h.exe).unwrap();
    let live = identify(&s.h.exe).unwrap();
    assert_eq!(live.sha256, t.binary.sha256);
    assert_ne!(live.inode, t.binary.inode);
    let app = s.h.layout.app_store();
    let files = wal_database(42);
    write_live(&app, &files);
    for _ in 0..2 {
        assert!(matches!(s.run(true), Outcome::Unfinished { .. }));
        assert_eq!(live_files(&app), files);
        assert_eq!(identify(&s.h.exe).unwrap(), live);
        assert_eq!(s.h.record().phase, t.phase);
        assert!(t.backup.join("state.db").exists());
    }
}

#[test]
fn complete_refuses_orphaned_sidecars_and_preserves_new_wal_databases() {
    for index in 0..3 {
        let s = Sim::new();
        drop(s.h.prepare().unwrap());
        let app = s.h.layout.app_store();
        let side = &sidecars(&app)[index];
        fs::write(side, b"orphan").unwrap();
        let saved = s.h.record().backup.join("state.db");
        for _ in 0..2 {
            assert!(matches!(s.run(true), Outcome::Unfinished { .. }));
            assert!(saved.exists());
            assert!(s.journal().is_some());
            assert_eq!(fs::read(side).unwrap(), b"orphan");
        }
        fs::remove_file(side).unwrap();
        let files = wal_database(42);
        write_live(&app, &files);
        assert!(matches!(s.run(true), Outcome::Recovered { .. }));
        assert_eq!(live_files(&app), files);
        assert_eq!(work_row(&app), 42);
        s.is_clean();
    }
}

#[test]
fn installing_retries_before_and_after_the_binary_rename() {
    // One directory sync for each database, then the executable.
    for boundary in 1..=4 {
        let s = Sim::new();
        let prepared = s.h.prepare().unwrap();
        assert!(
            install::install_with(
                prepared,
                &s.h,
                |path, verified| {
                    install_binary(path, verified)?;
                    Err(refuse("lost install reply"))
                },
                |_, _| unreachable!(),
                sync
            )
            .is_err()
        );
        s.migrate(&s.h.exe, &s.h.layout).unwrap();
        let count = Cell::new(0);
        let outcome = run(&s.h.layout, &s.h.exe, &s.h, &|file, point| {
            if point == Point::RestoreDirectory {
                count.set(count.get() + 1);
                if count.get() == boundary {
                    return Err(io::Error::other("interrupted restore"));
                }
            }
            file.sync_all()
        })
        .unwrap();
        assert!(matches!(outcome, RestoreOutcome::Incomplete { .. }));
        assert_eq!(count.get(), boundary);
        assert_eq!(
            fs::read(&s.h.exe).unwrap(),
            if boundary == 4 { b"old" } else { b"new" }
        );
        assert!(matches!(s.run(true), Outcome::Recovered { .. }));
        s.is_old();
        s.is_clean();
    }
}

#[test]
fn database_recovery_follows_the_install_phase_across_restart_failure_and_reentry() {
    for replacing in [false, true] {
        let s = Sim::new();
        let prepared = s.h.prepare().unwrap();
        if replacing {
            // The replacement took effect but was never acknowledged.
            assert!(
                install::install_with(
                    prepared,
                    &s.h,
                    |path, verified| {
                        install_binary(path, verified)?;
                        Err(refuse("lost install reply"))
                    },
                    |_, _| unreachable!(),
                    sync,
                )
                .is_err()
            );
            assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
            // Simulate another command using the replacement before recovery.
            s.migrate(&s.h.exe, &s.h.layout).unwrap();
            assert!(s.migrated());
        } else {
            drop(prepared);
            assert!(matches!(s.h.record().phase, Phase::Complete { .. }));
        }

        let saved = s.h.record().backup.join("state.db");
        let original = fs::read(&saved).unwrap();
        let app = s.h.layout.app_store();
        Connection::open(&app)
            .unwrap()
            .execute_batch("CREATE TABLE accepted(n)")
            .unwrap();
        s.fails.set("start");
        assert!(matches!(s.run(true), Outcome::Unfinished { .. }));
        assert!(s.journal().unwrap().restoring);
        assert_eq!(journaled_phase(&s.h), Some(RestorePhase::FilesRestored));
        assert_eq!(fs::read(&saved).unwrap(), original);
        assert_eq!(fs::read(&s.h.exe).unwrap(), b"old");
        assert!(!s.migrated());
        assert_eq!(app.exists(), !replacing);
        s.fails.set("serves");
        assert!(matches!(s.run(true), Outcome::RestoredUnconfirmed { .. }));
        assert_eq!(s.journal().unwrap().phase, Phase::RolledBack);
        assert_eq!(fs::read(&saved).unwrap(), original);
        s.services_are_back();
        s.mend();
        assert!(matches!(
            s.run(true),
            Outcome::AlreadyEnded { done: false, .. }
        ));
        if replacing {
            s.is_old();
        } else {
            assert!(
                Connection::open(&app)
                    .unwrap()
                    .table_exists(None, "accepted")
                    .unwrap()
            );
        }
        s.is_clean();
        assert_eq!(s.run(true), Outcome::NothingToRecover);
    }
}

#[test]
fn an_update_ends_as_updated_once_its_services_serve_and_leaves_no_copy() {
    let s = Sim::new();
    let Outcome::Updated { update, notes } = s.update() else {
        panic!("not updated");
    };
    assert_eq!((update.builds, notes), (NEWER, vec![]));
    assert_eq!(update.digest, "07".repeat(32));
    let (bridge, proxy) = (s.h.label("bridge"), s.h.label("work.proxy"));
    assert_eq!(
        s.said(),
        [
            "verify".to_owned(),
            "note update: ok".to_owned(),
            format!("stop {bridge}"),
            format!("stop {proxy}"),
            "install".to_owned(),
            "migrate".to_owned(),
            format!("start {proxy}"),
            format!("start {bridge}"),
            "serves new".to_owned(),
            "note update ended: ok".to_owned(),
        ]
    );
    s.is_new();
    s.is_clean();
    assert_eq!(s.run(true), Outcome::NothingToRecover);
}

/// Nothing is stopped or recorded for a candidate the verifier refuses (a
/// wrong track or provenance), one that is not newer, a program that is not
/// the installed one, a host that is not ready, or an audit log that takes
/// no entry.
#[test]
fn what_is_refused_before_the_first_stop_changes_nothing() {
    let not_newer = [(2, 2), (3, 2)].map(|(installed, candidate)| Sim {
        builds: Builds {
            installed,
            candidate,
        },
        ..Sim::new()
    });
    let refused = ["is_installed", "verify", "ready", "note"].map(Sim::failing);
    for s in not_newer.into_iter().chain(refused) {
        let why = match s.update() {
            Outcome::Refused { why } => why,
            other => panic!("{other:?}"),
        };
        assert!(
            why.contains(s.fails.get()) && (s.fails.get() != "" || why.contains("not newer")),
            "{why}"
        );
        assert!(s.said().iter().all(|e| e == "verify"), "{:?}", s.said());
        s.is_old();
        s.is_clean();
        // The control: the same host takes an update that is newer.
        s.mend();
        let s = Sim { builds: NEWER, ..s };
        assert!(matches!(s.update(), Outcome::Updated { .. }));
        s.is_new();
    }
}

#[test]
fn a_held_lock_refuses_an_update_and_a_recovery_before_anything() {
    let s = Sim::new();
    s.h.trial();
    let guard = WriterGuard::acquire(&s.h.root()).unwrap();
    let journal = fs::read(s.h.root().join(JOURNAL_FILE)).unwrap();
    for recover_only in [false, true] {
        let Outcome::Refused { why } = s.run(recover_only) else {
            panic!("not refused");
        };
        assert!(why.contains("is held"), "{why}");
    }
    assert_eq!(s.steps.get(), 0);
    assert!(s.said().is_empty());
    assert_eq!(fs::read(s.h.root().join(JOURNAL_FILE)).unwrap(), journal);
    drop(guard);
    assert_eq!(s.run(true), Outcome::Recovered { notes: vec![] });
    s.is_old();
}

#[test]
fn services_that_do_not_serve_restore_the_host() {
    let s = Sim::failing("new serves");
    let Outcome::Restored { failure, notes } = s.update() else {
        panic!("not restored");
    };
    assert_eq!(failure, "the bridge is not ready");
    assert!(notes.is_empty(), "{notes:?}");
    let said = s.said();
    // Asked again of the program put back, and recorded as failed.
    let serves: Vec<_> = said.iter().filter(|e| e.starts_with("serves")).collect();
    assert_eq!(serves, ["serves new", "serves old"]);
    assert_eq!(said.last().unwrap(), "note update ended: failed");
    s.is_old();
    s.is_clean();
}

#[test]
fn a_failure_at_any_later_step_restores_the_host() {
    for fails in ["install", "migrate", "bridge ends after it served"] {
        let s = Sim::failing(fails);
        assert!(matches!(s.update(), Outcome::Restored { .. }), "{fails}");
        s.is_old();
        s.is_clean();
    }
    // A stop or a start whose reply is lost, though it took effect.
    for fault in ["stopped", "trial"] {
        let s = Sim::new();
        s.h.fault.set(fault);
        let outcome = s.update();
        // The manager refuses again as the restore stops what was started.
        if matches!(outcome, Outcome::Unfinished { .. }) {
            assert!(s.journal().is_some());
            s.mend();
            assert_eq!(s.run(true), Outcome::Recovered { notes: vec![] });
        } else {
            assert!(matches!(outcome, Outcome::Restored { .. }), "{outcome:?}");
        }
        s.is_old();
        s.is_clean();
    }
}

#[test]
fn a_restore_that_fails_is_told_as_unfinished_and_goes_on_later() {
    // The new program serves nothing, and the manager does not read its
    // units again, which only a restore asks.
    let s = Sim::failing("new serves");
    s.h.fault.set("reload");
    let Outcome::Unfinished { failure, why } = s.update() else {
        panic!("not unfinished");
    };
    assert_eq!(failure.as_deref(), Some("the bridge is not ready"));
    assert!(why.contains("reload failed"), "{why}");
    let backup = s.journal().unwrap().backup;
    assert_eq!(fs::read(backup.join("enclos")).unwrap(), b"old");
    assert_eq!(fs::read(&s.h.exe).unwrap(), b"new");

    s.mend();
    s.h.effects.borrow_mut().clear();
    // An update asked for now restores first, and installs nothing.
    assert_eq!(s.update(), Outcome::Recovered { notes: vec![] });
    let said = s.said();
    assert!(!said.iter().any(|e| e == "verify" || e == "install"));
    s.is_old();
    s.is_clean();
    assert!(matches!(s.update(), Outcome::Updated { .. }));
    s.is_new();
}

#[test]
fn persistent_restore_file_sync_failure_keeps_the_snapshot_until_retry() {
    let healthy = Sim::new();
    healthy.h.trial();
    healthy.migrate(&healthy.h.exe, &healthy.h.layout).unwrap();
    assert!(healthy.migrated());
    assert_eq!(healthy.run(true), Outcome::Recovered { notes: vec![] });
    healthy.is_old();
    healthy.is_clean();

    let mut s = Sim::new();
    s.h.trial();
    s.migrate(&s.h.exe, &s.h.layout).unwrap();
    assert!(s.migrated());
    let before = s.h.record();
    let copies = saved_files(&s.h);
    s.sync_fails = |point, _| point == Point::RestoreFile;
    for _ in 0..2 {
        s.h.effects.borrow_mut().clear();
        let outcome = s.run(true);
        let Outcome::Unfinished { failure: None, why } = outcome else {
            panic!("{outcome:?}");
        };
        assert!(why.contains("sync failed"), "{why}");
        let t = s.journal().unwrap();
        assert!(t.restoring);
        assert_eq!(t.phase, before.phase);
        assert_eq!(journaled_phase(&s.h), Some(RestorePhase::RestoringFiles));
        assert_eq!(saved_files(&s.h), copies);
        assert_eq!(fs::read(&s.h.exe).unwrap(), b"new");
        assert!(s.migrated(), "failed file restore changed the database");
        let staged = fs::read_dir(s.h.layout.data())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .any(|name| name.to_string_lossy().starts_with(".restore-"));
        assert!(!staged, "failed restore left a staged file");
        assert!(s.h.units.borrow().values().all(|u| !u.running));
        let said = s.said();
        assert!(!said.iter().any(|e| e.starts_with("start ")));
        assert_eq!(said.last().unwrap(), "note update ended: failed");
    }

    s.sync_fails = |_, _| false;
    assert_eq!(s.run(true), Outcome::Recovered { notes: vec![] });
    s.is_old();
    s.is_clean();
}

/// The same for a database: at `Installing` the databases go back before the
/// executable, so the sync that keeps failing is the one of `state.db`.
#[test]
fn persistent_database_restore_sync_failure_after_a_wired_install_keeps_everything_until_retry() {
    use crate::error::exit;

    // The wired update dies once the executable is replaced, and another
    // command then uses the replacement, leaving its writes in the log.
    let interrupted = || {
        let s = Rc::new(Sim::new());
        s.interrupt_after_install.set(true);
        assert!(catch_unwind(AssertUnwindSafe(|| wired(&s, DEV))).is_err());
        assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
        s.migrate(&s.h.exe, &s.h.layout).unwrap();
        s.h.effects.borrow_mut().clear();
        s
    };
    let recovers = |s: &Rc<Sim>| {
        let path = s.h.layout.state_db();
        let copy = fs::read(s.h.record().backup.join("state.db")).unwrap();
        assert_eq!(wired(s, &["--recover"]), exit::OK);
        assert_eq!(live_files(&path), [Some(copy), None, None, None]);
        assert_eq!(s.said().last().unwrap(), "note update ended: ok");
        s.is_old();
        s.is_clean();
    };
    // The control: the same host recovers when its storage is healthy.
    recovers(&interrupted());

    let mut s = interrupted();
    Rc::get_mut(&mut s).unwrap().sync_fails = |point, phase| {
        point == Point::RestoreFile && matches!(phase, Some(Phase::Installing { .. }))
    };
    let before = s.h.record();
    let copies = saved_files(&s.h);
    let replacement = identify(&s.h.exe).unwrap();
    let path = s.h.layout.state_db();
    // Read, never opened: closing a connection could fold the log away.
    let files = live_files(&path);
    assert!(files[1].as_ref().is_some_and(|wal| !wal.is_empty()));
    assert!(files[2].is_some() && files[3].is_none());
    // Once as the command, which gives only an exit code, and once below it,
    // for the step that failed.
    for command in [true, false] {
        s.h.effects.borrow_mut().clear();
        if command {
            assert_eq!(wired(&s, &["--recover"]), exit::ERROR);
        } else {
            let outcome = s.run(true);
            let Outcome::Unfinished { failure: None, why } = outcome else {
                panic!("{outcome:?}");
            };
            assert!(
                why.contains("\"restore database state.db\": ") && why.contains("sync failed"),
                "{why}"
            );
        }
        let t = s.journal().unwrap();
        assert!(t.restoring);
        assert_eq!(t.phase, before.phase);
        assert_eq!(journaled_phase(&s.h), Some(RestorePhase::RestoringFiles));
        assert_eq!(saved_files(&s.h), copies);
        assert_eq!(live_files(&path), files);
        assert_eq!(identify(&s.h.exe).unwrap(), replacement);
        let staged = fs::read_dir(s.h.layout.data())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .any(|name| name.to_string_lossy().starts_with(".restore-"));
        assert!(!staged, "failed restore left a staged file");
        assert!(s.h.units.borrow().values().all(|u| !u.running));
        let said = s.said();
        assert!(!said.iter().any(|e| e.starts_with("start ")));
        assert_eq!(said.last().unwrap(), "note update ended: failed");
    }

    Rc::get_mut(&mut s).unwrap().sync_fails = |_, _| false;
    recovers(&s);
}

/// A run that dies at each step of an update, and what `--recover` then
/// makes of the host: the old enclos until the update is recorded as done,
/// the new one from then on, and never a mix.
#[test]
fn a_run_that_dies_anywhere_leaves_a_host_that_recovers_to_one_build() {
    let (mut old, mut restored, mut done) = (0, 0, 0);
    for step in 1.. {
        let s = Sim::new();
        if !s.dies(step, false) {
            break;
        }
        let journal = s.journal().map(|t| t.phase);
        let outcome = s.run(true);
        match (&journal, &outcome) {
            (Some(Phase::Committed), Outcome::AlreadyEnded { done: true, .. }) => done += 1,
            // The journal goes last.
            (None, Outcome::NothingToRecover) if done > 0 => {}
            (None, Outcome::NothingToRecover) => old += 1,
            (Some(phase), Outcome::Recovered { notes }) if !phase.terminal() => {
                assert!(notes.is_empty(), "{step}: {notes:?}");
                restored += 1;
            }
            other => panic!("{step}: {other:?}"),
        }
        assert!(s.journal().is_none(), "{step}");
        if done > 0 {
            s.is_new();
            s.is_clean();
            continue;
        }
        s.is_old();
        if restored > 0 {
            s.is_clean();
        }
        // The host takes the update after all.
        assert!(matches!(s.update(), Outcome::Updated { .. }), "{step}");
        s.is_new();
    }
    assert!(old > 0 && restored > 20 && done > 0);
}

/// The same for a restore, in the failed update's own run and in a later
/// one: whatever it dies at, the next goes on to the old enclos.
#[test]
fn a_restore_that_dies_anywhere_goes_on_to_the_old_build() {
    for in_a_later_run in [false, true] {
        let mut died = 0;
        for step in 1.. {
            let s = Sim::failing("new serves");
            if in_a_later_run {
                s.h.trial();
            }
            if !s.dies(step, in_a_later_run) {
                break;
            }
            s.mend();
            let ended = match s.journal() {
                None => {
                    assert_eq!(s.run(true), Outcome::NothingToRecover);
                    s.is_old();
                    continue;
                }
                Some(t) => t.phase.terminal(),
            };
            died += 1;
            let outcome = s.run(true);
            match ended {
                true => assert!(
                    matches!(outcome, Outcome::AlreadyEnded { done: false, .. }),
                    "{step}: {outcome:?}"
                ),
                false => assert_eq!(outcome, Outcome::Recovered { notes: vec![] }, "{step}"),
            }
            s.is_old();
            s.is_clean();
        }
        assert!(died > 20, "{died}");
    }
}

/// A save that fails does not say which record is there: only the one read
/// back decides, and what is recorded as done is never restored.
#[test]
fn an_end_whose_save_fails_is_read_back_before_it_is_told() {
    // Not renamed yet: the update is not done, and is restored.
    let s = Sim {
        sync_fails: |point, phase| {
            point == Point::Database && matches!(phase, Some(Phase::Started { .. }))
        },
        ..Sim::new()
    };
    assert!(matches!(s.update(), Outcome::Restored { .. }));
    s.is_old();
    s.is_clean();

    // Renamed, and synced when it is read back.
    let s = Sim {
        sync_fails: |point, phase| {
            point == Point::Published && matches!(phase, Some(Phase::Committed))
        },
        ..Sim::new()
    };
    assert!(matches!(s.update(), Outcome::Updated { .. }));
    s.is_new();
    s.is_clean();

    // Never synced: neither told as done nor restored.
    let s = Sim {
        sync_fails: |_, phase| matches!(phase, Some(Phase::Committed)),
        ..Sim::new()
    };
    let outcome = s.update();
    assert!(matches!(outcome, Outcome::Unfinished { .. }), "{outcome:?}");
    s.is_new();
    let s = Sim {
        sync_fails: |_, _| false,
        ..s
    };
    assert!(matches!(
        s.run(true),
        Outcome::AlreadyEnded { done: true, .. }
    ));
    s.is_new();
    s.is_clean();
}

/// What an update flushes before it is recorded as done holds the migration,
/// also when the services use the databases meanwhile. This is no power cut,
/// and says nothing of a disk.
#[test]
fn what_is_flushed_before_an_update_is_done_holds_the_migration() {
    for changes in [false, true] {
        let s = Sim {
            changes: Cell::new(changes),
            ..Sim::new()
        };
        assert!(matches!(s.update(), Outcome::Updated { .. }));
        assert!(!s.changes.get());
        let disk = tempfile::tempdir().unwrap();
        for (name, bytes) in s.flushed.borrow().iter() {
            fs::write(disk.path().join(name), bytes).unwrap();
        }
        let db = Connection::open(disk.path().join("state.db")).unwrap();
        let migrated = db.table_exists(None, "migrated").unwrap();
        assert!(migrated, "changes: {changes}");
        let check: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(check, "ok");
        s.is_new();
        s.is_clean();
    }
}

#[test]
fn services_that_do_not_serve_after_a_restore_are_told_and_keep_the_copies() {
    let s = Sim::failing("serves");
    let Outcome::RestoredUnconfirmed {
        failure: Some(failure),
        notes,
    } = s.update()
    else {
        panic!("not restored, or said to serve");
    };
    assert_eq!(failure, "serves failed");
    assert_eq!(s.said().last().unwrap(), "note update ended: failed");
    let t = s.journal().unwrap();
    assert_eq!(t.phase, Phase::RolledBack);
    assert!(t.backup.join("state.db").exists());
    assert!(
        notes.len() == 1
            && notes[0].contains("serves failed")
            && notes[0].contains("`enclos --yes update --recover`"),
        "{notes:?}"
    );
    assert!(notes[0].contains(t.backup.to_str().unwrap()), "{notes:?}");
    s.is_old();
    // What the services wrote since stays: nothing is restored again.
    fs::write(s.h.layout.app_store(), b"accepted").unwrap();
    // Nor is it told as a success while they still do not serve, or when
    // another program than the restored one would be asked.
    let other = s.h.layout.data().join("other");
    for (binary, why) in [(&s.h.exe, "serves failed"), (&other, "--installed")] {
        s.h.effects.borrow_mut().clear();
        let Outcome::RestoredUnconfirmed {
            failure: None,
            notes,
        } = run_with(&s.h.layout, binary, true, &s)
        else {
            panic!("told as confirmed");
        };
        assert!(
            notes.len() == 1
                && notes[0].contains(why)
                && notes[0].contains("`enclos --yes update --recover`"),
            "{notes:?}"
        );
        let said = s.said();
        assert!(
            !said.iter().any(|e| e.starts_with("st")),
            "nothing is stopped or started again: {said:?}"
        );
        assert_eq!(s.journal().unwrap().phase, Phase::RolledBack);
        assert!(t.backup.join("state.db").exists());
        assert_eq!(fs::read(s.h.layout.app_store()).unwrap(), b"accepted");
    }
    s.mend();
    assert!(matches!(
        s.run(true),
        Outcome::AlreadyEnded { done: false, .. }
    ));
    assert_eq!(fs::read(s.h.layout.app_store()).unwrap(), b"accepted");
    s.is_clean();
}

/// The same for a restore of an earlier run's update, whether it is asked
/// for or found by the next update, which then goes on once they serve.
#[test]
fn an_earlier_update_restored_without_serving_is_not_told_as_recovered() {
    for recover_only in [false, true] {
        let s = Sim::new();
        s.h.trial();
        s.fails.set("serves");
        let outcome = s.run(recover_only);
        let Outcome::RestoredUnconfirmed {
            failure: None,
            notes,
        } = outcome
        else {
            panic!("{outcome:?}");
        };
        let t = s.journal().unwrap();
        assert_eq!(t.phase, Phase::RolledBack);
        assert!(t.backup.join("state.db").exists());
        assert!(
            notes.len() == 1
                && notes[0].contains("serves failed")
                && notes[0].contains("`enclos --yes update --recover`"),
            "{notes:?}"
        );
        assert_eq!(s.said().last().unwrap(), "note update ended: failed");
        s.is_old();
        s.mend();
        assert!(matches!(s.update(), Outcome::Updated { .. }));
        s.is_new();
        s.is_clean();
    }
}

#[test]
fn copies_that_cannot_be_removed_do_not_change_what_the_update_is() {
    let s = Sim {
        sync_fails: |point, phase| {
            point == Point::Removed && matches!(phase, Some(Phase::Committed))
        },
        ..Sim::new()
    };
    let Outcome::Updated { notes, .. } = s.update() else {
        panic!("not updated");
    };
    assert!(
        notes.len() == 1 && notes[0].contains("`enclos --yes update --recover`"),
        "{notes:?}"
    );
    assert_eq!(s.journal().unwrap().phase, Phase::Committed);
    // Another update waits until they are gone.
    s.h.effects.borrow_mut().clear();
    let Outcome::Refused { why } = s.update() else {
        panic!("another update was not refused");
    };
    assert!(why.contains("`enclos --yes update --recover`"), "{why}");
    assert!(s.said().is_empty());
    // It then removes them and goes on to its own checks.
    let s = Sim {
        sync_fails: |_, _| false,
        fails: Cell::new("verify"),
        ..s
    };
    assert!(matches!(s.update(), Outcome::Refused { .. }));
    assert_eq!(s.said(), ["verify"]);
    s.is_new();
    s.is_clean();
}

#[test]
fn a_journal_that_cannot_be_read_or_a_restore_without_one_stops_every_run() {
    for name in [JOURNAL_FILE, ACTIVE] {
        let s = Sim::new();
        drop(Turn::take(&s.h.layout, &sync).unwrap());
        let mut file = private_new(&s.h.root().join(name)).unwrap();
        file.write_all(b"unknown").unwrap();
        assert!(!super::super::super::update::paired_ready(&s.h.layout));
        assert!(matches!(run_paired(&s), Outcome::Refused { .. }));
        assert!(s.said().is_empty());
        for recover_only in [false, true] {
            assert!(matches!(
                s.run(recover_only),
                Outcome::Unfinished { failure: None, .. }
            ));
        }
        assert_eq!(s.said(), ["note update ended: failed"; 2]);
        assert_eq!(fs::read(s.h.root().join(name)).unwrap(), b"unknown");
        s.is_old();
    }
}

/// Only a bridge, and no `state.db`: none is migrated or made, whether the
/// update is done or restored.
#[test]
fn an_install_without_a_state_database_is_updated_and_restored_without_one() {
    for (fails, new) in [("", true), ("new start", false)] {
        let s = Sim::failing(fails);
        for path in std::iter::once(s.h.layout.state_db()).chain(sidecars(&s.h.layout.state_db())) {
            let _ = fs::remove_file(path);
        }
        let bridge = s.h.label("bridge");
        s.h.units.borrow_mut().retain(|name, _| *name == bridge);
        let only = OnlyBridge(&s, new);
        let outcome = run_with(&s.h.layout, &s.h.exe, false, &only);
        assert_eq!(matches!(outcome, Outcome::Updated { .. }), new);
        assert_eq!(matches!(outcome, Outcome::Restored { .. }), !new);
        assert!(!s.said().iter().any(|e| e == "migrate"));
        assert!(!s.h.layout.state_db().exists());
        assert_eq!(s.h.layout.app_store().exists(), new);
        assert!(s.h.units.borrow()[&bridge].running);
        s.is_clean();
    }
}

/// [`Sim`] for an install whose only service is the bridge; `.1` says
/// whether the new one serves.
struct OnlyBridge<'a>(&'a Sim, bool);

impl Effects for OnlyBridge<'_> {
    fn manager(&self) -> &dyn RecoveryManager {
        self.0
    }
    fn is_installed(&self, binary: &Path) -> Result<(), PortError> {
        self.0.is_installed(binary)
    }
    fn verify(&self) -> Result<Verified, PortError> {
        self.0.verify()
    }
    fn ready(&self, _: &Path, running: &[ServiceLabel]) -> Result<(), PortError> {
        assert_eq!(running.len(), 1);
        Ok(())
    }
    fn install(&self, binary: &Path, verified: &Verified) -> Result<(), PortError> {
        self.0.install(binary, verified)
    }
    fn migrate(&self, binary: &Path, layout: &Layout) -> Result<(), PortError> {
        self.0.migrate(binary, layout)
    }
    fn serves(&self, binary: &Path, _: &[ServiceLabel]) -> Result<(), PortError> {
        if fs::read(binary).unwrap() == b"new" && !self.1 {
            return Err(refuse("not ready"));
        }
        Ok(())
    }
    fn note(&self, command: &str, target: Option<String>, entry: Entry) -> Result<(), PortError> {
        self.0.note(command, target, entry)
    }
    fn sync(&self, file: &File, point: Point) -> io::Result<()> {
        self.0.sync(file, point)
    }
}

// Each run owns only its unique directory. Keep it for inspection until the
// test runner's owner removes it or cleans this worktree's target directory.
fn evidence_dir(case: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/update-reentry-evidence");
    fs::create_dir_all(&parent).unwrap();
    let dir = tempfile::Builder::new()
        .prefix(&format!("{case}-"))
        .tempdir_in(parent)
        .unwrap()
        .keep();
    eprintln!("retained update evidence: {}", dir.display());
    dir
}

#[derive(Debug)]
struct Evidence {
    exported: PathBuf,
    receipt: PathBuf,
    captured: Vec<u8>,
}

impl Evidence {
    fn write(exported: PathBuf, captured: Vec<u8>) -> io::Result<Self> {
        use sha2::{Digest, Sha256};

        let receipt = exported.with_added_extension("sha256");
        File::create_new(&exported)?.write_all(&captured)?;
        File::create_new(&receipt)?.write_all(&Sha256::digest(&captured))?;
        Ok(Self {
            exported,
            receipt,
            captured,
        })
    }

    fn verify(&self) -> io::Result<()> {
        use sha2::{Digest, Sha256};

        let received = fs::read(&self.exported)?;
        if received != self.captured
            || fs::read(&self.receipt)? != Sha256::digest(received).as_slice()
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(())
    }
}

fn interrupted_wired_install() -> Rc<Sim> {
    let s = Rc::new(Sim::retained());
    s.interrupt_after_install.set(true);
    let interrupted = catch_unwind(AssertUnwindSafe(|| wired(&s, DEV))).unwrap_err();
    assert_eq!(
        interrupted.downcast_ref::<&str>(),
        Some(&"synthetic interruption after replacement")
    );
    assert_eq!(Rc::strong_count(&s), 1);
    assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
    assert_eq!(fs::read(&s.h.exe).unwrap(), b"new");
    s
}

fn export_before_reentry<T>(
    s: Rc<Sim>,
    destination: &Path,
    after_write: impl Fn(&Evidence),
    reenter: impl FnOnce(Rc<Sim>, [Evidence; 2]) -> T,
) -> io::Result<T> {
    let export = |name: &str, source: &Path| -> io::Result<Evidence> {
        let item = Evidence::write(destination.join(name), fs::read(source)?)?;
        after_write(&item);
        item.verify()?;
        Ok(item)
    };
    let installing = export(JOURNAL_FILE, &s.h.root().join(JOURNAL_FILE))?;
    let replacement = export("installing.bin", &s.h.exe)?;
    Ok(reenter(s, [installing, replacement]))
}

#[test]
fn wired_reentry_requires_verified_installing_journal_and_replacement() {
    use io::ErrorKind::{AlreadyExists, InvalidData, NotFound};

    #[derive(Clone, Copy, Debug)]
    enum Failure {
        FailedExport,
        MissingReceipt,
        MissingExport,
        InvalidReceipt,
        ChangedExport,
    }
    use Failure::*;

    for name in [JOURNAL_FILE, "installing.bin"] {
        for failure in [
            FailedExport,
            MissingReceipt,
            MissingExport,
            InvalidReceipt,
            ChangedExport,
        ] {
            let s = interrupted_wired_install();
            let root = s.h._dir.path().to_owned();
            let journal = s.h.root().join(JOURNAL_FILE);
            let captured = fs::read(&journal).unwrap();
            let exe = s.h.exe.clone();
            let replacement = fs::read(&exe).unwrap();
            let steps = s.steps.get();
            let effects = s.said();
            let destination = evidence_dir(&format!("wired-{name}-{failure:?}"));
            let target = destination.join(name);
            if matches!(failure, FailedExport) {
                File::create_new(&target).unwrap();
            }

            let result = export_before_reentry::<()>(
                Rc::clone(&s),
                &destination,
                |item| {
                    let original = if item.exported == destination.join(JOURNAL_FILE) {
                        &captured
                    } else {
                        &replacement
                    };
                    assert_eq!(&item.captured, original, "{name} {failure:?}");
                    if item.exported != target {
                        return;
                    }
                    match failure {
                        FailedExport => panic!("export unexpectedly succeeded"),
                        MissingReceipt => fs::remove_file(&item.receipt).unwrap(),
                        MissingExport => fs::remove_file(&item.exported).unwrap(),
                        InvalidReceipt => fs::write(&item.receipt, [0; 32]).unwrap(),
                        ChangedExport => fs::write(&item.exported, b"changed").unwrap(),
                    }
                },
                |_, _| panic!("unexpected reentry for {name} {failure:?}"),
            );
            let expected = match failure {
                FailedExport => AlreadyExists,
                MissingReceipt | MissingExport => NotFound,
                InvalidReceipt | ChangedExport => InvalidData,
            };
            assert_eq!(result.unwrap_err().kind(), expected, "{name} {failure:?}");
            assert_eq!(s.steps.get(), steps, "{name} {failure:?}");
            assert_eq!(s.said(), effects, "{name} {failure:?}");
            assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
            if name == JOURNAL_FILE {
                assert!(!destination.join("installing.bin").try_exists().unwrap());
            }
            drop(Rc::into_inner(s).expect("export released the fixture"));
            // After Sim drops, both original files must still be intact.
            assert_eq!(fs::read(journal).unwrap(), captured, "{name} {failure:?}");
            assert_eq!(fs::read(exe).unwrap(), replacement, "{name} {failure:?}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}

fn run_paired(s: &Sim) -> Outcome {
    super::super::super::update::run_guarded(&s.h.layout, &s.h.exe, false, s, Some(&|_, _| true))
}

fn retained_commit() -> Sim {
    let committed = Sim {
        sync_fails: |point, phase| {
            point == Point::Removed && matches!(phase, Some(Phase::Committed))
        },
        ..Sim::new()
    };
    assert!(matches!(committed.update(), Outcome::Updated { .. }));
    assert_eq!(committed.journal().unwrap().phase, Phase::Committed);
    Sim {
        sync_fails: |_, _| false,
        ..committed
    }
}

fn unconfirmed_restore() -> Sim {
    let s = Sim::failing("serves");
    assert!(matches!(s.update(), Outcome::RestoredUnconfirmed { .. }));
    assert_eq!(s.journal().unwrap().phase, Phase::RolledBack);
    s.mend();
    s.h.effects.borrow_mut().clear();
    s
}

fn recovery_evidence(s: &Sim) -> BTreeMap<PathBuf, Vec<u8>> {
    let t = s.journal().unwrap();
    let mut files = vec![s.h.root().join(JOURNAL_FILE)];
    let progress = s.h.root().join(ACTIVE);
    if progress.exists() {
        files.push(progress);
    }
    for dir in [t.backup, s.h.root().join(format!("definitions-{}", t.id))] {
        let copies = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect::<Vec<_>>();
        assert!(!copies.is_empty());
        files.extend(copies);
    }
    files
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

#[test]
fn host_update_capability_refuses_an_unconfirmed_restore() {
    use crate::bridge::server::host_update_capability_for_journal as capable;
    let clean = Sim::new();
    assert!(capable(&clean.h.layout));
    let committed = retained_commit();
    assert!(capable(&committed.h.layout));

    let s = unconfirmed_restore();
    let check = || {
        let before = recovery_evidence(&s);
        assert!(!capable(&s.h.layout));
        assert_eq!(recovery_evidence(&s), before);
    };
    check();
    // Restore progress alone also blocks preview. The RolledBack journal
    // must suffice even when that separate file is absent.
    fs::remove_file(s.h.root().join(ACTIVE)).unwrap();
    check();
}

#[test]
fn locked_paired_update_preserves_an_unconfirmed_restore() {
    let s = unconfirmed_restore();
    let check = || {
        let before = recovery_evidence(&s);
        let db = fs::read(s.h.layout.state_db()).unwrap();
        let binary = fs::read(&s.h.exe).unwrap();
        let result = run_paired(&s);
        assert!(matches!(result, Outcome::Refused { .. }), "{result:?}");
        assert!(s.said().is_empty());
        assert_eq!(fs::read(s.h.layout.state_db()).unwrap(), db);
        assert_eq!(fs::read(&s.h.exe).unwrap(), binary);
        assert_eq!(recovery_evidence(&s), before);
    };
    check();
    fs::remove_file(s.h.root().join(ACTIVE)).unwrap();
    check();

    // A committed update can be cleaned up before verifying a new offer.
    let committed = retained_commit();
    committed.h.effects.borrow_mut().clear();
    committed.fails.set("verify");
    assert!(matches!(run_paired(&committed), Outcome::Refused { .. }));
    assert_eq!(committed.said(), ["verify"]);
    committed.is_clean();
}

#[test]
fn paired_update_never_recovers_an_earlier_install() {
    let s = Rc::new(Sim::new());
    s.interrupt_after_install.set(true);
    assert!(catch_unwind(AssertUnwindSafe(|| wired(&s, DEV))).is_err());
    assert!(matches!(s.h.record().phase, Phase::Installing { .. }));
    let journal = s.h.root().join(JOURNAL_FILE);
    assert!(!super::super::super::update::paired_ready(&s.h.layout));
    let before = fs::read(&journal).unwrap();
    fs::write(s.h.layout.app_store(), b"later changes").unwrap();
    s.h.effects.borrow_mut().clear();
    assert!(matches!(run_paired(&s), Outcome::Refused { .. }));
    assert_eq!(fs::read(journal).unwrap(), before);
    assert_eq!(fs::read(&s.h.exe).unwrap(), b"new");
    assert_eq!(fs::read(s.h.layout.app_store()).unwrap(), b"later changes");
    assert!(s.said().is_empty());
    let clean = Sim::new();
    assert!(super::super::super::update::paired_ready(&clean.h.layout));
    assert!(matches!(run_paired(&clean), Outcome::Updated { .. }));
    clean.is_new();
}

#[test]
fn paired_update_rechecks_verified_build_and_impact_before_stopping() {
    let sim = Sim::new();
    let checked = Cell::new(false);
    let result = super::super::super::update::run_guarded(
        &sim.h.layout,
        &sim.h.exe,
        false,
        &sim,
        Some(&|verified, running| {
            assert_eq!(verified.builds(), NEWER);
            assert!(!running.is_empty());
            checked.set(true);
            false
        }),
    );
    assert!(checked.get());
    assert!(matches!(result, Outcome::Refused { .. }));
    sim.is_old();
    sim.is_clean();
}
