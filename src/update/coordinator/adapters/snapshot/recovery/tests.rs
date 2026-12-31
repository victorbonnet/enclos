//! Simulated interruption and injected I/O/manager failures only. Real
//! temporary files and SQLite, no service manager, process kill or power cut.
use super::*;
use crate::model::sandbox::{BackendKind, SandboxRecord, SandboxState};
use crate::service::{Owner, ServiceUnit, systemd::unit_file};
use crate::update::coordinator::{Installer, adapters::BinaryInstaller};
use std::cell::{Cell, RefCell};
use std::time::Duration;

mod update;

struct Host {
    _dir: tempfile::TempDir,
    layout: Layout,
    exe: PathBuf,
    units: RefCell<Inventory>,
    stale: Cell<bool>,
    restarting: Cell<bool>,
    reloads: Cell<usize>,
    fault: Cell<&'static str>,
    effects: RefCell<Vec<String>>,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path()).with_user_home(dir.path());
        let exe = dir.path().join("enclos");
        fs::write(&exe, b"old").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o751)).unwrap();
        let h = Self {
            _dir: dir,
            layout,
            exe,
            units: Default::default(),
            stale: Cell::new(false),
            restarting: Cell::new(false),
            reloads: Cell::new(0),
            fault: Cell::new(""),
            effects: Default::default(),
        };
        let store = state(&h.layout);
        let lock = store.lock().unwrap();
        store.migrate(&lock).unwrap();
        for name in ["work", "idle"] {
            store
                .put(
                    &lock,
                    &SandboxRecord {
                        name: name.parse().unwrap(),
                        instance_id: format!("inst-{name}"),
                        backend: BackendKind::Bubblewrap,
                        created_from: "assistant".parse().unwrap(),
                        proxy_port: if name == "work" { 41000 } else { 41001 },
                        runtime: None,
                        state: SandboxState::Running,
                        created_at: "2026-01-02T03:04:05.678Z".parse().unwrap(),
                    },
                )
                .unwrap();
            h.seed(
                &format!("{name}.proxy"),
                Owner::Sandbox,
                &[
                    "proxy",
                    "run",
                    name,
                    "--record",
                    "--port",
                    if name == "work" { "41000" } else { "41001" },
                ],
                h.layout.sandbox_dir(name).join("logs/proxy.log"),
                name == "work",
            );
        }
        h.seed(
            "bridge",
            Owner::Install,
            &["app", "serve", "--port", "1234", "--transport", "tailscale"],
            h.layout.app_bridge_log(),
            true,
        );
        h
    }
    fn with_all_databases() -> Self {
        let h = Self::new();
        for path in [h.layout.probe_sources(), h.layout.app_store()] {
            Connection::open(path)
                .unwrap()
                .execute_batch("CREATE TABLE work(n); INSERT INTO work VALUES(42);")
                .unwrap();
        }
        h
    }
    fn saved_files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let record = self.record();
        let folder = self.root().join(format!("definitions-{}", record.id));
        let mut paths = vec![record.backup.join("enclos")];
        for db in Database::ALL {
            paths.push(record.backup.join(db.file_name()));
        }
        for name in record.definitions.keys() {
            paths.push(folder.join(format!("{name}.service")));
        }
        paths
            .into_iter()
            .map(|path| {
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect()
    }
    fn label(&self, suffix: &str) -> String {
        format!("enclos.{}.{suffix}", self.layout.install_id().unwrap())
    }
    fn seed(&self, suffix: &str, owner: Owner, args: &[&str], log: PathBuf, running: bool) {
        let name = self.label(suffix);
        let definition = unit_file(&ServiceUnit {
            label: ServiceLabel::parse(&name).unwrap(),
            program: self.exe.clone(),
            args: args.iter().map(Into::into).collect(),
            env: self.layout.env(),
            owner,
            log,
            stop_timeout: Duration::from_secs(90),
        })
        .unwrap();
        self.units.borrow_mut().insert(
            name,
            UpdateUnit {
                definition,
                running,
                identity: (1, 2, 0o644),
            },
        );
    }
    fn root(&self) -> PathBuf {
        candidate_dir(self.layout.data())
    }
    fn record(&self) -> Transaction {
        load_record(&self.root(), &[JOURNAL_FILE], &sync)
            .unwrap()
            .unwrap()
    }
    fn prepare(&self) -> Result<Prepared, PortError> {
        self.prepare_with(sync)
    }
    /// Breaks `app.db` at the first copy sync: the executable's, after the
    /// preflight and the `Copying` record but before any database is reserved.
    fn prepare_breaking_app_store_while_copying(&self) -> Result<Prepared, PortError> {
        let broken = Cell::new(false);
        self.prepare_with(|file, point| {
            if point == Point::Copy && !broken.replace(true) {
                assert_eq!(self.record().phase, Phase::Copying);
                fs::write(self.layout.app_store(), b"broken").unwrap();
            }
            sync(file, point)
        })
    }
    fn prepare_with(
        &self,
        sync: impl Fn(&File, Point) -> io::Result<()>,
    ) -> Result<Prepared, PortError> {
        prepare(
            &self.layout,
            &self.exe,
            self,
            || {
                Ok(Verified {
                    source: Offered::Dev.source(),
                    digest: [7; 32],
                    builds: crate::update::coordinator::NEWER,
                    executable: Box::from(&b"new"[..]),
                })
            },
            sync,
        )
    }
    fn trial(&self) {
        let prepared = self.prepare().unwrap();
        // A failed bridge start after both starts took effect.
        self.fault.set("trial");
        assert!(
            install::install_with(prepared, self, install_binary, |_, _| Ok(()), sync).is_err()
        );
        assert!(
            matches!(self.record().phase, Phase::StartFailed { unit, .. } if unit == self.label("bridge"))
        );
        self.fault.set("");
        self.effects.borrow_mut().clear();
    }
    fn recover(&self) -> Result<RestoreOutcome, PortError> {
        run(&self.layout, &self.exe, self, &sync)
    }
    fn assert_restored(&self) {
        assert_eq!(fs::read(&self.exe).unwrap(), b"old");
        assert_eq!(fs::metadata(&self.exe).unwrap().mode() & 0o7777, 0o751);
        let units = self.units.borrow();
        assert_eq!(units.len(), 3);
        assert!(units[&self.label("bridge")].running);
        assert!(units[&self.label("work.proxy")].running);
        assert!(!units[&self.label("idle.proxy")].running);
    }
    fn done(&self) {
        self.fault.set("");
        assert_eq!(self.recover().unwrap(), RestoreOutcome::Restored);
        self.assert_restored();
        self.effects.borrow_mut().clear();
        assert_eq!(self.recover().unwrap(), RestoreOutcome::Restored);
        assert!(self.effects.borrow().is_empty());
    }
}

fn assert_unchanged(files: &[(PathBuf, Vec<u8>)]) {
    for (path, bytes) in files {
        assert!(
            fs::read(path).unwrap() == *bytes,
            "changed {}",
            path.display()
        );
    }
}

fn install_binary(path: &Path, verified: &Verified) -> Result<(), PortError> {
    BinaryInstaller::new(path.to_owned())?.install(verified)
}

fn sync(f: &File, _: Point) -> io::Result<()> {
    f.sync_all()
}

impl RecoveryManager for Host {
    fn reload(&self) -> Result<(), PortError> {
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(self.record().restoring);
        self.reloads.set(self.reloads.get() + 1);
        if self.fault.get() == "reload" {
            return Err(refuse("reload failed"));
        }
        if self.fault.get() != "still loaded" {
            self.stale.set(false);
        }
        Ok(())
    }

    fn stop_inventory(
        &self,
        _: &Layout,
        _: &Path,
        _: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        // A tolerant inventory includes units in the activating/no-PID state;
        // stopping the proxy settles that state before strict inventory.
        if self.stale.get() {
            return Err(refuse("loaded unit with missing file"));
        }
        Ok(self
            .units
            .borrow()
            .iter()
            .map(|(name, u)| {
                (
                    name.clone(),
                    UpdateUnit {
                        running: u.running,
                        definition: u.definition.clone(),
                        identity: u.identity,
                    },
                )
            })
            .collect())
    }
}

impl Manager for Host {
    fn inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        if self.restarting.get() {
            return Err(refuse("proxy activating without a PID"));
        }
        self.stop_inventory(layout, binary, allowed)
    }

    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(state(&self.layout).try_lock().unwrap().is_some());
        self.effects.borrow_mut().push(format!("stop {label}"));
        if self.fault.get() == "stop" {
            return Err(refuse("stop failed"));
        }
        self.units.borrow_mut().remove(label.as_str());
        if label.as_str() == self.label("work.proxy") {
            self.restarting.set(false);
        }
        if self.fault.get() == "stopped" {
            self.stale.set(true);
            return Err(refuse("lost stop reply"));
        }
        Ok(())
    }
    fn start(&self, label: &ServiceLabel, definition: &str) -> Result<(), PortError> {
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(state(&self.layout).try_lock().unwrap().is_some());
        assert!(!self.units.borrow().contains_key(label.as_str()));
        let expected = if self.record().restoring {
            b"old"
        } else {
            b"new"
        };
        assert_eq!(fs::read(&self.exe).unwrap(), expected);
        self.effects.borrow_mut().push(format!("start {label}"));
        if self.fault.get() == "start" {
            return Err(refuse("start failed"));
        }
        self.units.borrow_mut().insert(
            label.to_string(),
            UpdateUnit {
                running: true,
                definition: definition.to_owned(),
                identity: (2, 3, 0o644),
            },
        );
        if self.fault.get() == "started"
            || (self.fault.get() == "trial" && label.as_str() == self.label("bridge"))
        {
            return Err(refuse("lost start reply"));
        }
        Ok(())
    }
}

#[test]
fn restores_wal_snapshots_and_removes_newer_sidecars_and_absent_databases() {
    for app in [false, true] {
        let h = Host::new();
        let mut writers = Vec::new();
        for path in [
            h.layout.state_db(),
            h.layout.probe_sources(),
            h.layout.app_store(),
        ] {
            if path == h.layout.app_store() && !app {
                continue;
            }
            let db = Connection::open(&path).unwrap();
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
                .unwrap();
            if path == h.layout.state_db() {
                db.execute_batch(
                    "UPDATE sandboxes SET instance_id = 'wal-work' WHERE name = 'work'",
                )
                .unwrap();
            } else {
                db.execute_batch("CREATE TABLE work(n); INSERT INTO work VALUES(42);")
                    .unwrap();
            }
            assert!(fs::metadata(&sidecars(&path)[0]).unwrap().len() > 0);
            writers.push(db);
        }
        h.trial();
        drop(writers);
        let backup = h.record().backup;
        for db in Database::ALL {
            let path = h.layout.data().join(db.file_name());
            fs::write(&path, b"trial").unwrap();
            for side in sidecars(&path) {
                fs::write(side, b"newer").unwrap();
            }
        }
        h.done();
        for db in Database::ALL {
            let path = h.layout.data().join(db.file_name());
            for side in sidecars(&path) {
                assert!(!side.exists());
            }
            if db == Database::App && !app {
                assert!(!path.exists());
                continue;
            }
            assert_eq!(
                fs::read(&path).unwrap(),
                fs::read(backup.join(db.file_name())).unwrap()
            );
            let conn = Connection::open(path).unwrap();
            if db == Database::State {
                assert_eq!(
                    conn.query_row(
                        "SELECT instance_id FROM sandboxes WHERE name = 'work'",
                        [],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                    "wal-work"
                );
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM sandboxes", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    2
                );
            } else {
                assert_eq!(
                    conn.query_row("SELECT n FROM work", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    42
                );
            }
        }
    }
}

#[test]
fn failed_database_stage_sync_keeps_live_logs_until_retry() {
    let h = Host::new();
    h.trial();
    let path = h.layout.state_db();
    for side in sidecars(&path) {
        fs::write(side, b"trial log").unwrap();
    }
    let binary_synced = Cell::new(false);
    let result = run(&h.layout, &h.exe, &h, &|file, point| {
        if point == Point::RestoreFile && binary_synced.replace(true) {
            return Err(io::Error::other("database file sync failed"));
        }
        file.sync_all()
    });
    assert!(matches!(
        result,
        Ok(RestoreOutcome::Incomplete {
            phase: RestorePhase::RestoringFiles,
            ..
        })
    ));
    for side in sidecars(&path) {
        assert_eq!(fs::read(side).unwrap(), b"trial log");
    }
    h.done();
}

#[test]
fn simulated_interruption_at_every_restore_publication() {
    for phase in [
        RestorePhase::Stopping,
        RestorePhase::RestoringFiles,
        RestorePhase::FilesRestored,
        RestorePhase::Restored,
    ] {
        for after in [false, true] {
            let h = Host::with_all_databases();
            h.trial();
            let saved = h.saved_files();
            let result = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
                journal.interrupt.set(Some((phase, after)))
            });
            assert!(!matches!(result, Ok(RestoreOutcome::Restored)));
            assert_unchanged(&saved);
            if phase <= RestorePhase::FilesRestored {
                assert!(!h.effects.borrow().iter().any(|e| e.starts_with("start")));
            }
            let accepted =
                phase == RestorePhase::Restored || phase == RestorePhase::FilesRestored && after;
            if accepted {
                fs::write(h.layout.app_store(), b"accepted").unwrap();
            }
            h.done();
            if accepted {
                assert_eq!(fs::read(h.layout.app_store()).unwrap(), b"accepted");
            }
        }
    }
}

const RESTORE_PHASES: [RestorePhase; 4] = [
    RestorePhase::Stopping,
    RestorePhase::RestoringFiles,
    RestorePhase::FilesRestored,
    RestorePhase::Restored,
];

/// A database file and its `-wal`, `-shm` and `-journal`, `None` where absent.
type LiveFiles = [Option<Vec<u8>>; 4];

const NO_FILES: LiveFiles = [None, None, None, None];

fn live_files(path: &Path) -> LiveFiles {
    let [wal, shm, journal] = sidecars(path);
    [path.to_owned(), wal, shm, journal].map(|p| match fs::read(&p) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => panic!("{}: {e}", p.display()),
    })
}

/// A real SQLite database whose only row is still in its WAL, so losing or
/// replacing a sidecar loses the row. Copied while the writer is open, because
/// closing it would fold the WAL into the database.
fn wal_database(n: i64) -> LiveFiles {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("work.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
        .unwrap();
    db.execute_batch(&format!(
        "CREATE TABLE work(n); INSERT INTO work VALUES({n});"
    ))
    .unwrap();
    let files = live_files(&path);
    assert!(files[..3].iter().all(Option::is_some));
    files
}

fn write_live(path: &Path, files: &LiveFiles) {
    let [wal, shm, _] = sidecars(path);
    for (target, bytes) in [path.to_owned(), wal, shm].iter().zip(files) {
        fs::write(target, bytes.as_ref().unwrap()).unwrap();
    }
}

fn work_row(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT n FROM work", [], |r| r.get(0))
        .unwrap()
}

/// Everything a retry restores from: the copies and the saved definitions.
fn saved_files(h: &Host) -> BTreeMap<PathBuf, Vec<u8>> {
    let t = h.record();
    [
        t.backup.clone(),
        h.root().join(format!("definitions-{}", t.id)),
    ]
    .iter()
    .flat_map(|folder| fs::read_dir(folder).unwrap())
    .map(|entry| {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        (path, bytes)
    })
    .collect()
}

/// The phase in the active restore journal, read without the adapter.
fn journaled_phase(h: &Host) -> Option<RestorePhase> {
    let bytes = match fs::read(h.root().join(ACTIVE)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => panic!("{e}"),
    };
    let ((_, _, _, record), _): ((String, PathBuf, String, RestoreRecord), String) =
        serde_json::from_slice(&bytes).unwrap();
    Some(record.phase)
}

/// Whether `result` is exactly the journal error injected before or after the
/// rename that publishes `phase`. Any other failure is not the interruption.
fn interrupted(
    result: &Result<RestoreOutcome, PortError>,
    phase: RestorePhase,
    after: bool,
) -> bool {
    use crate::update::coordinator::adapters::restore::RestoreStep;
    let step = if after { "PublishSync" } else { "Rename" };
    let error = format!("restore journal I/O failed: injected {step} failure");
    let confirmed = RESTORE_PHASES.into_iter().rfind(|p| *p < phase);
    *result
        == match confirmed {
            // The first publication precedes the restore run and its outcome.
            None => Err(refuse(error)),
            Some(confirmed) => Ok(RestoreOutcome::Incomplete {
                phase: confirmed,
                step: RestoreStep::Record(phase),
                error,
            }),
        }
}

/// Synchronous simulation: the journal seam returns an error just before the
/// rename or just after it (at the directory sync), the call returns, and the
/// same process recovers again. Temporary files, real SQLite and the fake
/// manager only. It shows nothing about process death, a native service
/// manager or what survives a power cut.
#[test]
fn simulated_publication_interruptions_roll_back_absent_databases_only_before_files_restored() {
    let optional = [Database::ProbeSources, Database::App];
    let trial_work = wal_database(7);
    let later_work = wal_database(8);
    // `None` is the control: every database existed before the update.
    for absent in [None, Some(Database::ProbeSources), Some(Database::App)] {
        for (index, phase) in RESTORE_PHASES.into_iter().enumerate() {
            for after in [false, true] {
                let case = format!("absent {absent:?}, {phase:?}, after rename {after}");
                let h = Host::new();
                let live = |db: Database| h.layout.data().join(db.file_name());
                for db in optional {
                    assert_eq!(live_files(&live(db)), NO_FILES, "{case}");
                    if absent != Some(db) {
                        Connection::open(live(db))
                            .unwrap()
                            .execute_batch("CREATE TABLE work(n); INSERT INTO work VALUES(42);")
                            .unwrap();
                    }
                }
                h.trial();
                let saved = saved_files(&h);
                let transaction = encode(&h.record()).unwrap();
                let backup = h.record().backup;
                for db in Database::ALL {
                    assert_eq!(
                        saved.contains_key(&backup.join(db.file_name())),
                        absent != Some(db),
                        "{case}"
                    );
                }
                // What a file restore must leave: the copy alone, or nothing.
                let original = |db: Database| -> LiveFiles {
                    let copy = saved.get(&backup.join(db.file_name())).cloned();
                    [copy, None, None, None]
                };
                let evidence_kept = |restoring: bool| {
                    assert_eq!(saved_files(&h), saved, "{case}");
                    let mut t = h.record();
                    assert_eq!(t.restoring, restoring, "{case}");
                    t.restoring = false;
                    assert_eq!(encode(&t).unwrap(), transaction, "{case}");
                };
                for db in optional {
                    write_live(&live(db), &trial_work);
                }

                let result = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
                    journal.interrupt.set(Some((phase, after)))
                });
                assert!(interrupted(&result, phase, after), "{case}: {result:?}");

                // A failed rename leaves the previous phase, a failed sync
                // after it the new one. The first publication comes before
                // the update journal records the restore intent.
                let held = if after {
                    Some(phase)
                } else {
                    index.checked_sub(1).map(|i| RESTORE_PHASES[i])
                };
                assert_eq!(journaled_phase(&h), held, "{case}");
                evidence_kept(phase != RestorePhase::Stopping);
                // All files are put back before FilesRestored is published.
                let files_back = phase >= RestorePhase::FilesRestored;
                let exe: &[u8] = if files_back { b"old" } else { b"new" };
                assert_eq!(fs::read(&h.exe).unwrap(), exe, "{case}");
                for db in optional {
                    let expected = if files_back {
                        original(db)
                    } else {
                        trial_work.clone()
                    };
                    assert_eq!(live_files(&live(db)), expected, "{case}: {db}");
                }
                assert_eq!(
                    h.effects.borrow().iter().any(|e| e.starts_with("start")),
                    phase == RestorePhase::Restored,
                    "{case}"
                );

                // New databases and sidecars appear before the retry. The
                // journaled phase alone decides: below FilesRestored they are
                // discarded, from there on they may be accepted work.
                for db in optional {
                    write_live(&live(db), &later_work);
                }
                let accepted = held >= Some(RestorePhase::FilesRestored);
                let recovered = || {
                    assert_eq!(journaled_phase(&h), Some(RestorePhase::Restored), "{case}");
                    evidence_kept(true);
                    for db in optional {
                        let expected = if accepted {
                            later_work.clone()
                        } else {
                            original(db)
                        };
                        assert_eq!(live_files(&live(db)), expected, "{case}: {db}");
                    }
                    assert_eq!(
                        live_files(&live(Database::State)),
                        original(Database::State),
                        "{case}"
                    );
                };
                assert_eq!(h.recover(), Ok(RestoreOutcome::Restored), "{case}");
                recovered();
                let idle = h.label("idle.proxy");
                assert!(
                    !h.effects.borrow().iter().any(|e| e.contains(&idle)),
                    "{case}"
                );

                // Recovering again does nothing. `done` also checks the old
                // executable, its mode and the original running/idle units.
                h.effects.borrow_mut().clear();
                let reloads = h.reloads.get();
                assert_eq!(h.recover(), Ok(RestoreOutcome::Restored), "{case}");
                assert!(h.effects.borrow().is_empty(), "{case}");
                h.done();
                assert_eq!(h.reloads.get(), reloads, "{case}");
                recovered();

                // Last, because opening a database can change its sidecars.
                for db in optional {
                    if accepted {
                        assert_eq!(work_row(&live(db)), 8, "{case}: {db}");
                    } else if absent != Some(db) {
                        assert_eq!(work_row(&live(db)), 42, "{case}: {db}");
                    }
                }
                let sandboxes: String = Connection::open(live(Database::State))
                    .unwrap()
                    .query_row(
                        "SELECT group_concat(instance_id) FROM \
                         (SELECT instance_id FROM sandboxes ORDER BY name)",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(sandboxes, "inst-idle,inst-work", "{case}");
            }
        }
    }
}

/// Negative control for the matrix: a retry that starts at `FilesRestored`
/// never publishes `RestoringFiles`, so that hook cannot fire. The check must
/// say so even when the retry fails for another reason, which merely testing
/// for an outcome other than `Restored` would take for the interruption.
#[test]
fn simulated_interruption_check_rejects_a_hook_that_was_never_reached() {
    for (fault, completes) in [("", true), ("start", false)] {
        let h = Host::new();
        h.trial();
        let reached = (RestorePhase::FilesRestored, true);
        let result = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
            journal.interrupt.set(Some(reached))
        });
        assert!(interrupted(&result, reached.0, reached.1), "{result:?}");
        assert!(!interrupted(&result, reached.0, false), "wrong side");
        assert_eq!(journaled_phase(&h), Some(RestorePhase::FilesRestored));

        h.fault.set(fault);
        let missed = (RestorePhase::RestoringFiles, true);
        let result = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
            journal.interrupt.set(Some(missed))
        });
        assert_eq!(result == Ok(RestoreOutcome::Restored), completes);
        assert!(!interrupted(&result, missed.0, missed.1), "{result:?}");
        h.done();
    }
}

#[test]
fn restarting_proxy_does_not_block_stopping_the_bridge_or_itself() {
    let h = Host::new();
    h.trial();
    h.restarting.set(true);
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert_eq!(
        &h.effects.borrow()[..2],
        [
            format!("stop {}", h.label("bridge")),
            format!("stop {}", h.label("work.proxy")),
        ]
    );
    h.done();
}

#[test]
fn retry_reloads_after_file_removal_and_refuses_failed_or_ineffective_reload() {
    let h = Host::new();
    h.trial();
    h.fault.set("stopped");
    assert!(matches!(
        h.recover().unwrap(),
        RestoreOutcome::Incomplete { .. }
    ));
    assert!(h.stale.get());
    h.effects.borrow_mut().clear();
    for fault in ["reload", "still loaded"] {
        h.fault.set(fault);
        assert!(h.recover().is_err());
        assert!(h.effects.borrow().is_empty());
        assert_eq!(fs::read(&h.exe).unwrap(), b"new");
    }
    h.done();
    assert_eq!(h.reloads.get(), 4);
}

#[test]
fn injected_manager_failures_preserve_progress_and_new_work() {
    for fault in ["stop", "stopped", "start", "started"] {
        let h = Host::new();
        h.trial();
        h.fault.set(fault);
        assert!(matches!(
            h.recover().unwrap(),
            RestoreOutcome::Incomplete { .. }
        ));
        if fault.starts_with("stop") {
            assert_eq!(fs::read(&h.exe).unwrap(), b"new");
        } else {
            fs::write(h.layout.app_store(), b"accepted").unwrap();
        }
        h.done();
        if fault.starts_with("start") {
            assert_eq!(fs::read(h.layout.app_store()).unwrap(), b"accepted");
        }
    }
}

#[test]
fn injected_sync_failure_at_each_update_load_publication_and_file_boundary() {
    let h = Host::new();
    h.trial();
    let points = RefCell::new(Vec::new());
    assert_eq!(
        run(&h.layout, &h.exe, &h, &|f, p| {
            points.borrow_mut().push(p);
            f.sync_all()
        })
        .unwrap(),
        RestoreOutcome::Restored
    );
    for (index, point) in points.into_inner().into_iter().enumerate() {
        let h = Host::new();
        h.trial();
        let count = Cell::new(0);
        let result = run(&h.layout, &h.exe, &h, &|f, p| {
            let n = count.get();
            count.set(n + 1);
            if n == index {
                assert_eq!(p, point);
                return Err(io::Error::other("injected sync failure"));
            }
            f.sync_all()
        });
        assert!(!matches!(result, Ok(RestoreOutcome::Restored)));
        if !matches!(point, Point::RestoreFile | Point::RestoreDirectory) {
            assert!(h.effects.borrow().is_empty());
        }
        assert!(!h.effects.borrow().iter().any(|e| e.starts_with("start")));
        h.done();
    }
}

#[test]
fn incomplete_preparation_restarts_only_missing_units_without_copying() {
    for copying in [false, true] {
        let h = Host::new();
        let prepared = if copying {
            h.prepare_breaking_app_store_while_copying()
        } else {
            h.fault.set("stopped");
            h.prepare()
        };
        assert!(prepared.is_err());
        assert_eq!(
            h.record().phase,
            if copying {
                Phase::Copying
            } else {
                Phase::Stopping
            }
        );
        fs::write(h.layout.app_store(), b"keep").unwrap();
        h.done();
        assert_eq!(fs::read(h.layout.app_store()).unwrap(), b"keep");
    }
}

/// A preparation that failed before its copies were complete.
fn failed_preparation(phase: &Phase) -> Host {
    let h = Host::new();
    let prepared = match phase {
        Phase::Stopping => {
            h.fault.set("stopped");
            h.prepare()
        }
        Phase::Copying => h.prepare_breaking_app_store_while_copying(),
        _ => unreachable!("not an early phase"),
    };
    assert!(prepared.is_err());
    assert_eq!(h.record().phase, *phase);
    h.fault.set("");
    h.effects.borrow_mut().clear();
    h
}

/// Every refusal has a control in the same state whose transaction is
/// untouched, and the changed host recovers once its transaction is put back.
fn changed_identity_refuses_before_effects(early: Phase) {
    // Without restore progress, then with progress already bound to the
    // transaction, before and after the restore intent is saved.
    for interrupted in [
        None,
        Some(RestorePhase::Stopping),
        Some(RestorePhase::RestoringFiles),
    ] {
        for changed in [false, true] {
            let h = failed_preparation(&early);
            if let Some(phase) = interrupted {
                let result = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
                    journal.interrupt.set(Some((phase, true)))
                });
                assert!(!matches!(result, Ok(RestoreOutcome::Restored)));
                assert_eq!(h.record().restoring, phase == RestorePhase::RestoringFiles);
            }
            assert_eq!(h.root().join(ACTIVE).exists(), interrupted.is_some());
            assert!(h.effects.borrow().is_empty());
            if !changed {
                h.done();
                continue;
            }

            let mut t = h.record();
            let original = encode(&t).unwrap();
            let definitions = |id: &str| h.root().join(format!("definitions-{id}"));
            let old_id = std::mem::replace(&mut t.id, "ab".repeat(32));
            let refusal = if interrupted.is_some() {
                // Consistent under its new ID, so only the identity bound to
                // the restore progress can tell the two transactions apart.
                t.backup = h.root().join(format!("backup-{}", t.id));
                fs::rename(definitions(&old_id), definitions(&t.id)).unwrap();
                "mismatched update identity"
            } else {
                "invalid update identity"
            };
            fs::write(h.root().join(JOURNAL_FILE), encode(&t).unwrap()).unwrap();

            let state = || {
                let units: Vec<_> = h
                    .units
                    .borrow()
                    .iter()
                    .map(|(name, unit)| (name.clone(), unit.running))
                    .collect();
                (
                    units,
                    h.reloads.get(),
                    [JOURNAL_FILE, ACTIVE].map(|name| fs::read(h.root().join(name)).ok()),
                    [h.exe.clone(), h.layout.state_db(), h.layout.app_store()]
                        .map(|path| fs::read(path).ok()),
                )
            };
            let before = state();
            let error = h.recover().unwrap_err().what;
            assert!(error.contains(refusal), "{interrupted:?}: {error}");
            assert!(h.effects.borrow().is_empty());
            assert!(state() == before, "{interrupted:?}: changed by a refusal");

            if interrupted.is_some() {
                fs::rename(definitions(&t.id), definitions(&old_id)).unwrap();
            }
            fs::write(h.root().join(JOURNAL_FILE), original).unwrap();
            h.done();
        }
    }
}

#[test]
fn changed_identity_while_stopping_refuses_before_effects() {
    changed_identity_refuses_before_effects(Phase::Stopping);
}

#[test]
fn changed_identity_while_copying_refuses_before_effects() {
    changed_identity_refuses_before_effects(Phase::Copying);
}

#[test]
fn failure_before_the_first_file_is_not_labelled_a_binary_restore() {
    let failed_step = |h: &Host, sync: &SyncFile<'_>| match run(&h.layout, &h.exe, h, sync) {
        Ok(RestoreOutcome::Incomplete {
            phase: RestorePhase::RestoringFiles,
            step,
            error,
        }) => (step.to_string(), error),
        other => panic!("{other:?}"),
    };

    // The saved binary is intact. A missing database copy is refused before
    // any file is replaced.
    let h = Host::new();
    h.trial();
    fs::remove_file(h.record().backup.join("state.db")).unwrap();
    let (step, error) = failed_step(&h, &sync);
    assert!(error.contains("snapshot disagrees with presence marker"));
    assert_eq!(fs::read(&h.exe).unwrap(), b"new");
    assert_eq!(step, "prepare file restore");

    // A failure while replacing the binary keeps its own label.
    let h = Host::new();
    h.trial();
    let (step, error) = failed_step(&h, &|file, point| {
        if point == Point::RestoreFile {
            return Err(io::Error::other("binary sync failed"));
        }
        file.sync_all()
    });
    assert!(error.contains("binary sync failed"));
    assert_eq!(step, "restore binary");
    h.done();
}

#[test]
fn lock_and_ambiguous_evidence_refuse_before_effects() {
    let h = Host::with_all_databases();
    let prepared = h.prepare().unwrap();
    let effects = h.effects.borrow().clone();
    let reloads = h.reloads.get();
    let mut saved = h.saved_files();
    for path in [h.root().join(JOURNAL_FILE), h.exe.clone()] {
        let bytes = fs::read(&path).unwrap();
        saved.push((path, bytes));
    }
    assert!(h.recover().is_err());
    assert_eq!(*h.effects.borrow(), effects);
    assert_eq!(h.reloads.get(), reloads);
    assert_unchanged(&saved);
    assert!(!h.root().join(ACTIVE).exists());

    drop(prepared);
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert_eq!(
        &h.effects.borrow()[effects.len()..],
        [
            format!("start {}", h.label("work.proxy")),
            format!("start {}", h.label("bridge")),
        ]
    );
    assert_eq!(h.reloads.get(), reloads + 1);
    h.assert_restored();

    let h = Host::new();
    drop(h.prepare().unwrap());
    let mut t = h.record();
    let original = encode(&t).unwrap();
    let path = h.root().join(JOURNAL_FILE);
    h.effects.borrow_mut().clear();
    for field in [
        "identity",
        "order",
        "definition",
        "source",
        "digest",
        "executable",
        "builds",
        "failed unit",
        "missing progress",
        "checksum",
    ] {
        t = h.record();
        match field {
            "identity" => t.backup = h.root(),
            "order" => {
                t.stop_order.pop();
            }
            "definition" => t.definitions.clear(),
            "source" => t.candidate.source.workflow.clear(),
            "digest" => t.candidate.digest.clear(),
            "executable" => t.candidate.executable.clear(),
            "builds" => t.candidate.builds.candidate = t.candidate.builds.installed,
            "failed unit" => {
                t.phase = Phase::StartFailed {
                    present: [true, false, false],
                    unit: h.label("idle.proxy"),
                }
            }
            "missing progress" => t.restoring = true,
            _ => (),
        }
        let mut bytes = encode(&t).unwrap();
        if field == "checksum" {
            bytes.pop();
        }
        fs::write(&path, bytes).unwrap();
        assert!(h.recover().is_err(), "{field}");
        fs::write(&path, &original).unwrap();
    }
    assert!(h.effects.borrow().is_empty());
    h.done();
}

#[test]
fn missing_or_unexpected_copy_and_unsafe_sidecar_fail_closed() {
    for problem in ["missing", "extra", "link", "corrupt"] {
        let h = Host::new();
        h.trial();
        let backup = h.record().backup;
        let copy = backup.join("state.db");
        let bytes = fs::read(&copy).unwrap();
        let link = h.layout.app_store().with_extension("db-wal");
        match problem {
            "missing" => fs::remove_file(&copy).unwrap(),
            "extra" => fs::write(backup.join("app.db"), b"extra").unwrap(),
            "link" => std::os::unix::fs::symlink(&copy, &link).unwrap(),
            _ => fs::write(&copy, b"broken").unwrap(),
        }
        assert!(matches!(
            h.recover().unwrap(),
            RestoreOutcome::Incomplete {
                phase: RestorePhase::RestoringFiles,
                ..
            }
        ));
        assert!(!h.effects.borrow().iter().any(|e| e.starts_with("start")));
        match problem {
            "extra" => fs::remove_file(backup.join("app.db")).unwrap(),
            "link" => fs::remove_file(link).unwrap(),
            _ => {
                fs::write(&copy, bytes).unwrap();
                fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        h.done();
    }
}

#[test]
fn resume_re_stops_a_service_that_reappears_before_file_restore() {
    let h = Host::new();
    h.trial();
    let interrupted = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
        journal
            .interrupt
            .set(Some((RestorePhase::RestoringFiles, true)));
    });
    assert!(matches!(interrupted, Ok(RestoreOutcome::Incomplete { .. })));
    h.effects.borrow_mut().clear();
    h.seed(
        "bridge",
        Owner::Install,
        &["app", "serve", "--port", "1234", "--transport", "tailscale"],
        h.layout.app_bridge_log(),
        true,
    );
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert!(
        h.effects
            .borrow()
            .iter()
            .any(|e| e == &format!("stop {}", h.label("bridge")))
    );
    assert_eq!(fs::read(&h.exe).unwrap(), b"old");
    h.effects.borrow_mut().clear();
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert!(h.effects.borrow().is_empty());
}

#[test]
fn resume_re_stops_a_restarting_service_before_file_restore() {
    let h = Host::new();
    h.trial();
    let interrupted = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
        journal
            .interrupt
            .set(Some((RestorePhase::RestoringFiles, true)));
    });
    assert!(matches!(interrupted, Ok(RestoreOutcome::Incomplete { .. })));
    h.effects.borrow_mut().clear();
    h.seed(
        "work.proxy",
        Owner::Sandbox,
        &["proxy", "run", "work", "--record", "--port", "41000"],
        h.layout.sandbox_dir("work").join("logs/proxy.log"),
        true,
    );
    h.restarting.set(true);
    h.effects.borrow_mut().clear();
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert_eq!(fs::read(&h.exe).unwrap(), b"old");
    assert!(
        h.effects
            .borrow()
            .iter()
            .any(|effect| effect == &format!("stop {}", h.label("work.proxy")))
    );
    h.done();
}

#[test]
fn resume_refuses_missing_progress_or_changed_transaction_without_recopying() {
    let h = Host::new();
    h.trial();
    let interrupted = recover_with(&h.layout, &h.exe, &h, &sync, |journal| {
        journal
            .interrupt
            .set(Some((RestorePhase::FilesRestored, true)));
    });
    assert!(matches!(interrupted, Ok(RestoreOutcome::Incomplete { .. })));
    fs::write(h.layout.app_store(), b"accepted").unwrap();
    let progress = h.root().join(ACTIVE);
    let held = h.root().join("held");
    fs::rename(&progress, &held).unwrap();
    assert!(h.recover().is_err(), "missing progress is ambiguous");
    fs::rename(held, progress).unwrap();
    let mut t = h.record();
    let original = encode(&t).unwrap();
    t.phase = Phase::StartFailed {
        present: [true, true, false],
        unit: h.label("bridge"),
    };
    fs::write(h.root().join(JOURNAL_FILE), encode(&t).unwrap()).unwrap();
    assert!(h.recover().is_err(), "presence bits are bound to progress");
    fs::write(h.root().join(JOURNAL_FILE), original).unwrap();
    h.done();
    assert_eq!(fs::read(h.layout.app_store()).unwrap(), b"accepted");
}

#[test]
fn wrong_live_binary_and_damaged_saved_definition_refuse_before_stop() {
    let h = Host::new();
    h.trial();
    fs::write(&h.exe, b"unrelated").unwrap();
    assert!(h.recover().is_err());
    fs::write(&h.exe, b"new").unwrap();
    let path = h.root().join(format!(
        "definitions-{}/{}.service",
        h.record().id,
        h.label("bridge")
    ));
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"damaged").unwrap();
    assert!(h.recover().is_err());
    assert!(h.effects.borrow().is_empty());
    assert_eq!(h.reloads.get(), 0);
    fs::write(&path, original).unwrap();
    h.done();
}

#[test]
fn missing_stop_order_is_not_reconstructed() {
    let h = Host::new();
    drop(h.prepare().unwrap());
    let mut t = h.record();
    t.stop_order.clear();
    fs::write(h.root().join(JOURNAL_FILE), encode(&t).unwrap()).unwrap();
    h.effects.borrow_mut().clear();
    assert!(h.recover().is_err());
    assert!(h.effects.borrow().is_empty());
}

#[test]
fn ambiguous_installer_sync_after_replacement() {
    let h = Host::new();
    let prepared = h.prepare().unwrap();
    assert!(
        install::install_with(
            prepared,
            &h,
            |path, verified| {
                let mut installer = BinaryInstaller::new(path.to_owned())?;
                installer.fail_folder_sync();
                installer.install(verified)
            },
            |_, _| unreachable!(),
            sync
        )
        .is_err()
    );
    assert!(matches!(h.record().phase, Phase::Installing { .. }));
    assert_eq!(fs::read(&h.exe).unwrap(), b"new");
    h.done();
}

#[test]
fn recover_each_interrupted_install_publication_including_unconfirmed_starts() {
    let present = [true, false, false];
    let phases = [
        Phase::Complete { present },
        Phase::Installing { present },
        Phase::Installing { present },
        Phase::Installed { present },
        Phase::Installed { present },
        Phase::Migrated { present },
        Phase::Migrated { present },
        Phase::Started { present },
    ];
    for (index, phase) in phases.into_iter().enumerate() {
        let h = Host::new();
        let prepared = h.prepare().unwrap();
        let binding = Binding::of(prepared.verified()).unwrap();
        let calls = Cell::new(0);
        let result = install::install_with(
            prepared,
            &h,
            install_binary,
            |_, _| Ok(()),
            |file, _| {
                let n = calls.get();
                calls.set(n + 1);
                if n == index {
                    return Err(io::Error::other("interrupted install publication"));
                }
                file.sync_all()
            },
        );
        assert!(result.is_err());
        assert_eq!(h.record().phase, phase);
        h.done();
        assert_eq!(h.record().candidate, binding);
    }
}

#[test]
fn migration_error_after_commit_restores_the_original_database() {
    let h = Host::new();
    let prepared = h.prepare().unwrap();
    let result = install::install_with(
        prepared,
        &h,
        install_binary,
        |_, layout| {
            Connection::open(layout.state_db())
                .unwrap()
                .execute_batch("CREATE TABLE trial(n)")
                .unwrap();
            Err(refuse("lost migration result"))
        },
        sync,
    );
    assert!(result.is_err());
    assert!(matches!(h.record().phase, Phase::MigrationFailed { .. }));
    h.done();
    let db = Connection::open(h.layout.state_db()).unwrap();
    assert!(!db.table_exists(None, "trial").unwrap());
}

#[test]
fn old_binary_identity_may_change_when_recovery_reenters() {
    let h = Host::new();
    let prepared = h.prepare().unwrap();
    let old = fs::read(&h.exe).unwrap();
    let mode = fs::metadata(&h.exe).unwrap().mode() & 0o7777;
    fs::remove_file(&h.exe).unwrap();
    fs::write(&h.exe, old).unwrap();
    fs::set_permissions(&h.exe, fs::Permissions::from_mode(mode)).unwrap();
    drop(prepared);
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert_eq!(fs::read(&h.exe).unwrap(), b"old");
    assert_eq!(
        h.effects
            .borrow()
            .iter()
            .filter(|e| e.starts_with("start"))
            .count(),
        2
    );
}

#[test]
fn started_holds_the_turn_until_dropped_and_is_not_a_terminal_commit() {
    let h = Host::new();
    let prepared = h.prepare().unwrap();
    let started = install::install_with(prepared, &h, install_binary, |_, _| Ok(()), sync).unwrap();
    assert!(matches!(h.record().phase, Phase::Started { .. }));
    assert!(h.recover().is_err());
    assert!(!h.root().join(ACTIVE).exists());
    drop(started);
    h.effects.borrow_mut().clear();
    assert_eq!(h.recover().unwrap(), RestoreOutcome::Restored);
    assert_eq!(
        *h.effects.borrow(),
        [
            format!("stop {}", h.label("bridge")),
            format!("stop {}", h.label("work.proxy")),
            format!("start {}", h.label("work.proxy")),
            format!("start {}", h.label("bridge")),
        ]
    );
    h.done();
}

#[test]
fn retry_after_failed_restart_left_an_inactive_definition() {
    let h = Host::new();
    h.trial();
    h.fault.set("started");
    assert!(matches!(
        h.recover(),
        Ok(RestoreOutcome::Incomplete {
            phase: RestorePhase::FilesRestored,
            ..
        })
    ));
    h.units
        .borrow_mut()
        .get_mut(&h.label("work.proxy"))
        .unwrap()
        .running = false;
    fs::write(h.layout.app_store(), b"accepted").unwrap();
    h.done();
    assert_eq!(fs::read(h.layout.app_store()).unwrap(), b"accepted");
}

#[test]
fn old_snapshot_without_stop_order_or_intent_cannot_authorize_recovery() {
    let h = Host::new();
    drop(h.prepare().unwrap());
    let mut record = serde_json::to_value(h.record()).unwrap();
    let fields = record.as_object_mut().unwrap();
    fields.remove("stop_order");
    fields.remove("restoring");
    let version = "enclos-snapshot-v2";
    let checksum = hex(&Sha256::digest(
        serde_json::to_vec(&(version, &record)).unwrap(),
    ));
    fs::write(
        h.root().join(JOURNAL_FILE),
        serde_json::to_vec(&(version, record, checksum)).unwrap(),
    )
    .unwrap();
    h.effects.borrow_mut().clear();
    assert!(h.recover().is_err());
    assert!(!h.root().join(ACTIVE).exists());
    assert!(h.effects.borrow().is_empty());
}
