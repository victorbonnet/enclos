use super::*;
use crate::model::sandbox::{BackendKind, SandboxRecord, SandboxState};
use crate::service::{Owner, ServiceUnit, systemd::unit_file};
use crate::update::coordinator::{NEWER, Offered};
use std::cell::RefCell;

mod install;

/// Temporary files and a fake service manager: no systemd, no real binary.
struct Host {
    _dir: tempfile::TempDir,
    layout: Layout,
    exe: PathBuf,
    /// The update's executable.
    candidate: &'static [u8],
    units: RefCell<BTreeMap<String, bool>>,
    stops: RefCell<Vec<String>>,
    starts: RefCell<Vec<String>>,
    /// How often the stand-in for the new binary was asked to migrate.
    migrations: std::cell::Cell<usize>,
    fault: Option<&'static str>,
}

pub(super) fn verified() -> Verified {
    Verified {
        source: Offered::Dev.source(),
        digest: [7; 32],
        executable: Box::from(&b"new"[..]),
        builds: NEWER,
    }
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path());
        Self::with_layout(dir, layout)
    }
    fn with_layout(dir: tempfile::TempDir, layout: Layout) -> Self {
        let exe = dir.path().join("enclos");
        fs::write(&exe, b"old executable").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let host = Self {
            _dir: dir,
            layout,
            exe,
            candidate: b"new",
            units: Default::default(),
            stops: Default::default(),
            starts: Default::default(),
            migrations: Default::default(),
            fault: None,
        };
        host.seed("bridge", true);
        host
    }
    fn verified(&self) -> Verified {
        Verified {
            executable: Box::from(self.candidate),
            ..verified()
        }
    }
    fn label(&self, suffix: &str) -> String {
        format!("enclos.{}.{suffix}", self.layout.install_id().unwrap())
    }
    fn seed(&self, suffix: &str, running: bool) {
        self.units.borrow_mut().insert(self.label(suffix), running);
    }
    fn sandbox(&self) {
        let store = state(&self.layout);
        let lock = store.lock().unwrap();
        store.migrate(&lock).unwrap();
        store
            .put(
                &lock,
                &SandboxRecord {
                    name: "home".parse().unwrap(),
                    instance_id: "inst-home".into(),
                    backend: BackendKind::Bubblewrap,
                    created_from: "assistant".parse().unwrap(),
                    proxy_port: 41000,
                    runtime: None,
                    state: SandboxState::Running,
                    created_at: "2026-01-02T03:04:05.678Z".parse().unwrap(),
                },
            )
            .unwrap();
        self.seed("home.proxy", true);
    }
    fn root(&self) -> PathBuf {
        candidate_dir(self.layout.data())
    }
    fn record(&self) -> Transaction {
        read_record(&self.root()).unwrap().unwrap()
    }
    fn run(&self) -> Result<Prepared, PortError> {
        self.with_sync(|file, _| file.sync_all())
    }
    fn with_sync(
        &self,
        sync: impl Fn(&File, Point) -> io::Result<()>,
    ) -> Result<Prepared, PortError> {
        self.with_manager(self, sync)
    }
    fn with_manager(
        &self,
        manager: &dyn Manager,
        sync: impl Fn(&File, Point) -> io::Result<()>,
    ) -> Result<Prepared, PortError> {
        prepare(
            &self.layout,
            &self.exe,
            manager,
            || Ok(self.verified()),
            sync,
        )
    }
}

impl Manager for Host {
    fn inventory(&self, _: &Layout, _: &Path, _: &[ServiceLabel]) -> Result<Inventory, PortError> {
        if self.fault == Some("pending") && !self.stops.borrow().is_empty() {
            return Err(refuse("pending job"));
        }
        Ok(self
            .units
            .borrow()
            .iter()
            .map(|(label, &running)| {
                let definition =
                    if self.fault == Some("changed") && self.root().join(JOURNAL_FILE).exists() {
                        "Environment=\"PATH=/different\"\n".into()
                    } else if label.ends_with(".bridge") {
                        "Environment=\"PATH=/login/bin:/bin\"\n".into()
                    } else {
                        format!("Description={label}\n")
                    };
                (
                    label.clone(),
                    UpdateUnit {
                        running,
                        definition,
                        identity: (1, 2, 0o664),
                    },
                )
            })
            .collect())
    }
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(state(&self.layout).try_lock().unwrap().is_some());
        let record = self.record();
        assert_eq!(record.phase, Phase::Stopping);
        assert!(record.units[label.as_str()]);
        for (name, digest) in &record.definitions {
            let copy = self
                .root()
                .join(format!("definitions-{}/{name}.service", record.id));
            assert_eq!(&hex(&Sha256::digest(fs::read(copy).unwrap())), digest);
        }
        assert!(record.units.keys().eq(record.definitions.keys()));
        assert_eq!(record.candidate, Binding::of(&self.verified()).unwrap());
        assert_eq!(record.candidate.digest, "07".repeat(32));
        assert!(!record.backup.exists());
        self.stops.borrow_mut().push(label.to_string());
        #[cfg(feature = "test-update-stop-marker")]
        if std::env::var_os("ENCLOS_STOP_MARKER_TEST_TRACE").is_some() {
            eprintln!("enclos-test-update manager-stop label={label}");
        }
        if self.fault != Some("still running") {
            self.units.borrow_mut().remove(label.as_str());
        }
        if self.fault == Some("after effect") {
            return Err(refuse("lost reply"));
        }
        Ok(())
    }
    fn start(&self, label: &ServiceLabel, definition: &str) -> Result<(), PortError> {
        // The update turn is held, the state lock is not, and the install
        // and the migration are on disk and recorded.
        assert!(WriterGuard::acquire(&self.root()).is_err());
        assert!(state(&self.layout).try_lock().unwrap().is_some());
        let record = self.record();
        assert!(matches!(record.phase, Phase::Migrated { .. }));
        assert_eq!(fs::read(&self.exe).unwrap(), self.candidate);
        self.starts.borrow_mut().push(label.to_string());
        let bridge = label.as_str().ends_with(".bridge");
        if bridge && self.fault == Some("bridge start refused") {
            return Err(refuse("start refused"));
        }
        let running = self.fault != Some("bridge dies at start") || !bridge;
        self.units.borrow_mut().insert(label.to_string(), running);
        let digest = hex(&Sha256::digest(definition.as_bytes()));
        assert_eq!(digest, record.definitions[label.as_str()]);
        if bridge && self.fault == Some("bridge start reply lost") {
            return Err(refuse("lost reply"));
        }
        Ok(())
    }
}

#[test]
fn definition_is_private_and_durable_before_stop() {
    let h = Host::new();
    let _prepared = h
        .with_sync(|file, point| {
            file.sync_all()?;
            if point == Point::Published && h.stops.borrow().is_empty() {
                let record = h.record();
                let folder = h.root().join(format!("definitions-{}", record.id));
                private_directory(&open_folder(&folder).unwrap()).unwrap();
                let copy = folder.join(format!("{}.service", h.label("bridge")));
                private_file(&private_open(&copy).unwrap()).unwrap();
                assert_eq!(
                    fs::read_to_string(copy).unwrap(),
                    "Environment=\"PATH=/login/bin:/bin\"\n"
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn stopping_journal_reserves_space_for_completion_before_copying_units() {
    let h = Host::new();
    let _prepared = h.run().unwrap();
    let mut record = h.record();
    record.phase = Phase::Stopping;
    let unit = h.label("bridge");
    let remaining = MAX_JOURNAL_BYTES as usize - encode(&record).unwrap().len();
    record
        .definitions
        .values_mut()
        .next()
        .unwrap()
        .push_str(&"x".repeat(remaining - 64 - unit.len()));
    assert!(journal_bytes(&record).is_ok());
    // The longest later phase still fits.
    record.phase = Phase::StartFailed {
        present: [false; 3],
        unit,
    };
    assert!(journal_bytes(&record).is_ok());
    record.phase = Phase::Stopping;
    record.definitions.values_mut().next().unwrap().push('x');
    assert!(journal_bytes(&record).is_err());
}

#[test]
fn changed_source_definition_refuses_before_stop() {
    let mut h = Host::new();
    h.fault = Some("changed");
    assert!(h.run().is_err());
    assert!(h.stops.borrow().is_empty());
}

#[test]
fn changed_definition_backup_refuses_before_stop() {
    let h = Host::new();
    let result = h.with_sync(|file, point| {
        file.sync_all()?;
        if point == Point::Published && h.stops.borrow().is_empty() {
            let folder = h.root().join(format!("definitions-{}", h.record().id));
            fs::write(
                folder.join(format!("{}.service", h.label("bridge"))),
                "changed",
            )?;
        }
        Ok(())
    });
    assert!(result.is_err());
    assert!(h.stops.borrow().is_empty());
}

#[test]
fn copy_reserves_all_present_databases_until_directory_sync() {
    let h = Host::new();
    h.sandbox();
    let other = Connection::open(h.layout.state_db()).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    let _prepared = h
        .with_sync(|file, point| {
            if point == Point::BackupDirectory {
                assert_eq!(
                    other
                        .execute_batch("BEGIN IMMEDIATE")
                        .unwrap_err()
                        .sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy)
                );
            }
            file.sync_all()
        })
        .unwrap();
    other.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
}

#[test]
fn replaced_recovery_directory_refuses_publication_before_first_stop() {
    let h = Host::new();
    let moved = h.layout.data().join("moved");
    let result = h.with_sync(|file, point| {
        file.sync_all()?;
        if point == Point::Published {
            fs::rename(h.root(), &moved)?;
            fs::DirBuilder::new().mode(0o700).create(h.root())?;
        }
        Ok(())
    });
    assert!(result.is_err());
    assert!(h.stops.borrow().is_empty());
    assert_eq!(read_record(&moved).unwrap().unwrap().phase, Phase::Stopping);
}
#[test]
fn refused_candidate_leaves_services_and_journal_untouched() {
    let h = Host::new();
    let result = prepare(
        &h.layout,
        &h.exe,
        &h,
        || Err(refuse("not newer")),
        |file, _| file.sync_all(),
    );
    assert!(result.is_err());
    assert!(h.stops.borrow().is_empty());
    assert!(!h.root().join(JOURNAL_FILE).exists());
}

#[test]
fn orphaned_wal_and_symlinks_are_not_absence() {
    for symlink in [false, true] {
        let h = Host::new();
        if symlink {
            std::os::unix::fs::symlink(&h.exe, h.layout.probe_sources()).unwrap();
        } else {
            fs::write(h.layout.probe_sources().with_extension("db-wal"), b"orphan").unwrap();
        }
        assert!(h.run().is_err());
        assert!(h.stops.borrow().is_empty());
        assert!(read_record(&h.root()).unwrap().is_none());
    }
}

#[test]
fn mixed_presence_and_rollback_journal_database() {
    let h = Host::new();
    let db = Connection::open(h.layout.app_store()).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=DELETE; CREATE TABLE messages(n); INSERT INTO messages VALUES(123)",
    )
    .unwrap();
    let _prepared = h.run().unwrap();
    let record = h.record();
    assert_eq!(
        record.phase,
        Phase::Complete {
            present: [false, false, true]
        }
    );
    let copy = Connection::open(record.backup.join("app.db")).unwrap();
    assert_eq!(
        copy.query_row("SELECT n FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        123
    );
}
#[test]
fn stops_bridge_before_proxy_and_preserves_initially_stopped_units() {
    let h = Host::new();
    h.sandbox();
    h.seed("home.holder", false);
    let before = h.units.borrow().clone();
    let prepared = h.run().unwrap();
    assert!(WriterGuard::acquire(&h.root()).is_err());
    assert_eq!(
        *h.stops.borrow(),
        [h.label("bridge"), h.label("home.proxy")]
    );
    assert_eq!(h.units.borrow().get(&h.label("home.holder")), Some(&false));
    assert_eq!(h.record().units, before);
    assert_eq!(prepared.verified.executable(), b"new");
    assert_eq!(
        fs::read(h.record().backup.join("enclos")).unwrap(),
        b"old executable"
    );
    assert_eq!(fs::read(&h.exe).unwrap(), b"old executable");
}

#[test]
fn rejects_empty_foreign_and_unknown_scope_before_stop() {
    for name in [
        "",
        "home.proxy",
        "bridge.extra",
        "update",
        "../oops",
        "foreign",
    ] {
        let h = Host::new();
        match name {
            "" => h.units.borrow_mut().clear(),
            "foreign" => {
                h.units
                    .borrow_mut()
                    .insert("enclos.deadbeef.bridge".into(), true);
            }
            _ => h.seed(name, true),
        }
        assert!(h.run().is_err(), "{name}");
        assert!(h.stops.borrow().is_empty());
    }
}

#[test]
fn contention_and_existing_restore_refuse_before_effects() {
    let h = Host::new();
    fs::DirBuilder::new().mode(0o700).create(h.root()).unwrap();
    let guard = WriterGuard::acquire(&h.root()).unwrap();
    assert!(h.run().is_err());
    drop(guard);
    fs::write(h.root().join("host-restore.json"), b"unfinished").unwrap();
    assert!(h.run().is_err());
    assert!(h.stops.borrow().is_empty());
}

// Isolate the selector and capture the actual marker without mutating the
// test runner's environment. Only the temporary fixture's fake manager runs.
#[cfg(feature = "test-update-stop-marker")]
#[test]
fn confirmed_partial_stop_marker() {
    const CHILD: &str = "ENCLOS_STOP_MARKER_TEST_CHILD";
    const SELECTOR: &str = "ENCLOS_TEST_UPDATE_MARKER";
    const TRACE: &str = "ENCLOS_STOP_MARKER_TEST_TRACE";
    if std::env::var_os(CHILD).is_some() {
        if let Ok(fault) = std::env::var("ENCLOS_STOP_MARKER_TEST_FAULT") {
            let mut h = Host::new();
            h.sandbox();
            h.fault = Some(match fault.as_str() {
                "after effect" => "after effect",
                "still running" => "still running",
                "pending" => "pending",
                _ => panic!("unknown marker fault {fault}"),
            });
            assert!(h.run().is_err());
            return;
        }
        let h = Host::new();
        h.sandbox();
        h.seed("home.holder", false);
        let prepared = h.run().unwrap();
        let bridge = h.label("bridge");
        let proxy = h.label("home.proxy");
        assert_eq!(*h.stops.borrow(), [bridge.clone(), proxy.clone()]);
        println!(
            "\nenclos-test-update expectation running={bridge},{proxy} transaction={} pid={} instrumentation=test-update-stop-marker",
            prepared.record.id,
            std::process::id()
        );
        // A completed snapshot must not emit a second stop marker.
        let running = [bridge, proxy].map(|s| ServiceLabel::parse(&s).unwrap());
        observe_partial_stop(&prepared.record, &running[0], &running);

        // A single running service is not a partial-stop boundary.
        let _single = Host::new().run().unwrap();
        return;
    }

    for selector in [
        None,
        Some("copy:1"),
        Some("stop-confirmed:2"),
        Some(""),
        Some("stop-confirmed:1"),
    ] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(TRACE, "1")
            .env_remove(SELECTOR);
        if let Some(value) = selector {
            command.env(SELECTOR, value);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("1 passed; 0 failed"), "{stdout}");
        let lines: Vec<_> = String::from_utf8(output.stderr)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("enclos-test-update "))
            .map(str::to_owned)
            .collect();
        let markers: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("stop-confirmed ordinal=1"))
            .collect();
        if selector == Some("stop-confirmed:1") {
            assert_eq!(markers.len(), 1, "{lines:?}");
            assert!(lines[0].starts_with("enclos-test-update manager-stop label="));
            assert!(lines[1].contains("stop-confirmed ordinal=1"), "{lines:?}");
            assert!(lines[2].starts_with("enclos-test-update manager-stop label="));
            let first_label = lines[0].split("label=").nth(1).unwrap();
            let second_label = lines[2].split("label=").nth(1).unwrap();
            assert!(lines[1].contains(&format!("label={first_label} ")));
            let expectation = stdout
                .lines()
                .find(|line| line.starts_with("enclos-test-update expectation "))
                .unwrap();
            let expected_fields = expectation
                .strip_prefix("enclos-test-update expectation ")
                .unwrap();
            assert!(
                lines[1].contains(expected_fields),
                "{lines:?} {expectation}"
            );
            assert!(
                lines[1].contains(&format!("running={first_label},{second_label}")),
                "{lines:?}"
            );
            assert!(
                lines[1].contains("pid=")
                    && lines[1].contains("instrumentation=test-update-stop-marker")
            );
        } else {
            assert!(markers.is_empty(), "{selector:?}: {lines:?}");
        }
    }

    for fault in ["after effect", "still running", "pending"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(SELECTOR, "stop-confirmed:1")
            .env(TRACE, "1")
            .env("ENCLOS_STOP_MARKER_TEST_FAULT", fault)
            .output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("1 passed; 0 failed"), "{fault}: {stdout}");
        let lines: Vec<_> = String::from_utf8(output.stderr)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("enclos-test-update "))
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 1, "{fault}: {lines:?}");
        assert!(
            lines[0].starts_with("enclos-test-update manager-stop label="),
            "{fault}: {lines:?}"
        );
    }

    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    let full = File::options().write(true).open("/dev/full").unwrap();
    command
        .args([
            "--exact",
            std::thread::current().name().unwrap(),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env(SELECTOR, "stop-confirmed:1")
        .env_remove(TRACE)
        .stderr(std::process::Stdio::from(full));
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn ambiguous_partial_stop_and_failed_confirmation_keep_original_intent() {
    for fault in ["after effect", "still running", "pending"] {
        let mut h = Host::new();
        h.sandbox();
        h.fault = Some(fault);
        let before = h.units.borrow().clone();
        assert!(h.run().is_err());
        assert_eq!(h.record().units, before);
        assert_eq!(h.record().phase, Phase::Stopping);
        assert!(h.run().is_err());
        assert_eq!(h.stops.borrow().len(), 1);
    }
}

#[test]
fn committed_wal_rows_survive_in_all_three_standalone_copies() {
    let h = Host::new();
    h.sandbox();
    let paths = [
        h.layout.state_db(),
        h.layout.probe_sources(),
        h.layout.app_store(),
    ];
    let _writers = paths
        .iter()
        .enumerate()
        .map(|(i, path)| {
            let db = Connection::open(path).unwrap();
            db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
                .unwrap();
            if i == 0 {
                db.execute_batch("UPDATE sandboxes SET proxy_port=41001")
                    .unwrap();
            } else {
                db.execute_batch(&format!(
                    "CREATE TABLE sentinel(n); INSERT INTO sentinel VALUES({i});"
                ))
                .unwrap();
            }
            assert!(
                fs::metadata(format!("{}-wal", path.display()))
                    .unwrap()
                    .len()
                    > 32
            );
            db
        })
        .collect::<Vec<_>>();
    let _prepared = h.run().unwrap();
    let record = h.record();
    assert_eq!(record.phase, Phase::Complete { present: [true; 3] });
    for (i, name) in ["state.db", "probe-sources.db", "app.db"]
        .iter()
        .enumerate()
    {
        let path = record.backup.join(name);
        assert!(!path.with_extension("db-wal").exists());
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let query = if i == 0 {
            "SELECT proxy_port-41001 FROM sandboxes"
        } else {
            "SELECT n FROM sentinel"
        };
        assert_eq!(
            db.query_row(query, [], |r| r.get::<_, i64>(0)).unwrap(),
            i as i64
        );
    }
}

#[test]
fn absence_is_explicit_and_never_creates_a_source() {
    let h = Host::new();
    let _prepared = h.run().unwrap();
    assert_eq!(
        h.record().phase,
        Phase::Complete {
            present: [false; 3]
        }
    );
    for path in [
        h.layout.state_db(),
        h.layout.probe_sources(),
        h.layout.app_store(),
    ] {
        assert!(!path.exists());
        assert!(!h.record().backup.join(path.file_name().unwrap()).exists());
    }
}

fn preflight_refusal(h: &Host) -> PortError {
    let error = h.run().err().unwrap();
    assert!(h.stops.borrow().is_empty());
    assert!(read_record(&h.root()).unwrap().is_none());
    error
}

#[test]
fn preflight_refuses_corrupt_database_before_stop() {
    for db in Database::ALL {
        let h = Host::new();
        fs::write(h.layout.data().join(db.file_name()), b"not a database").unwrap();
        preflight_refusal(&h);
    }
}

#[test]
fn preflight_refuses_empty_database_before_stop() {
    let h = Host::new();
    fs::write(h.layout.app_store(), b"").unwrap();
    assert_eq!(preflight_refusal(&h).what, "empty SQLite database");
}

#[test]
fn wal_preflight_reads_alongside_a_writer_without_checkpointing() {
    let h = Host::new();
    let path = h.layout.app_store();
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE entries(n); BEGIN IMMEDIATE")
        .unwrap();
    let [wal, _, _] = sidecars(&path);
    let before = fs::read(&wal).unwrap();
    assert!(!before.is_empty());
    preflight_database(&path).unwrap();
    assert_eq!(fs::read(wal).unwrap(), before);
}

#[test]
fn preflight_accepts_healthy_databases() {
    let h = Host::new();
    h.sandbox();
    for path in [h.layout.probe_sources(), h.layout.app_store()] {
        Connection::open(path)
            .unwrap()
            .execute_batch("CREATE TABLE entries(n)")
            .unwrap();
    }
    let _prepared = h.run().unwrap();
    assert!(!h.stops.borrow().is_empty());
    assert_eq!(h.record().phase, Phase::Complete { present: [true; 3] });
}

#[test]
fn corruption_after_stop_retains_incomplete_snapshot() {
    let h = Host::new();
    let result = h.with_sync(|file, point| {
        if point == Point::Copy {
            fs::write(h.layout.app_store(), b"not a database")?;
        }
        file.sync_all()
    });
    assert!(result.is_err());
    assert_eq!(h.record().phase, Phase::Copying);
    assert!(h.record().backup.join("enclos").exists());
    assert!(h.run().is_err());
}

/// How a copy fails: reading its source, or writing its target.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CopyFault {
    Read,
    Write,
    /// A write reporting `ErrorKind::StorageFull`. No disk is filled.
    StorageFull,
}

impl CopyFault {
    fn message(self) -> &'static str {
        match self {
            Self::Read => "injected copy read failure",
            Self::Write => "injected copy write failure",
            // The standard library's text for the kind: the update's error
            // keeps only text, so this is what shows the kind got through.
            Self::StorageFull => "no storage space",
        }
    }
    fn error(self) -> io::Error {
        match self {
            Self::Read | Self::Write => io::Error::other(self.message()),
            Self::StorageFull => io::ErrorKind::StorageFull.into(),
        }
    }
}

thread_local! {
    /// How many copies on this thread succeed before one fails, and how it
    /// fails. That one disarms it, so a retry meets no fault.
    static COPIES_LEFT: std::cell::Cell<Option<(usize, CopyFault)>> =
        const { std::cell::Cell::new(None) };
}

/// `io::copy`, as in production, except that the copy a test picked fails
/// after four bytes, reading its source or writing its target.
pub(super) fn copy_bytes(from: &mut File, to: &mut File) -> io::Result<u64> {
    match COPIES_LEFT.take() {
        Some((0, fault @ CopyFault::Read)) => io::copy(
            &mut Failing {
                file: from,
                room: 4,
                fault,
            },
            to,
        ),
        Some((0, fault @ (CopyFault::Write | CopyFault::StorageFull))) => io::copy(
            from,
            &mut Failing {
                file: to,
                room: 4,
                fault,
            },
        ),
        left => {
            COPIES_LEFT.set(left.map(|(n, fault)| (n - 1, fault)));
            io::copy(from, to)
        }
    }
}

/// A file that takes part in a copy for `room` bytes, then fails with `fault`.
struct Failing<'a> {
    file: &'a mut File,
    room: usize,
    fault: CopyFault,
}

impl Read for Failing<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.fault.error());
        }
        let len = bytes.len().min(self.room);
        let n = self.file.read(&mut bytes[..len])?;
        self.room -= n;
        Ok(n)
    }
}

impl Write for Failing<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.fault.error());
        }
        let n = self.file.write(&bytes[..bytes.len().min(self.room)])?;
        self.room -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[test]
fn failed_copy_keeps_the_partial_backup_and_refuses_a_retry() {
    let healthy: &[(&str, &[u8])] = &[("enclos", b"old executable"), ("state.db", b"SQLite")];
    let no_executable: &[(&str, &[u8])] = &[("enclos", b"old ")];
    let no_database: &[(&str, &[u8])] = &[("enclos", b"old executable"), ("state.db", b"SQLi")];
    // This host has two files to copy, so a fault on a third never fires.
    for (succeed, fault, saved) in [
        (0, CopyFault::Read, no_executable),
        (0, CopyFault::Write, no_executable),
        (1, CopyFault::Read, no_database),
        (1, CopyFault::Write, no_database),
        (1, CopyFault::StorageFull, no_database),
        (2, CopyFault::Write, healthy),
    ] {
        let h = Host::new();
        h.sandbox();
        let before = h.units.borrow().clone();
        COPIES_LEFT.set(Some((succeed, fault)));
        let result = h.run();
        let left = COPIES_LEFT.take();
        let failed = succeed < 2;
        assert_eq!(left, if failed { None } else { Some((0, fault)) });

        let stops = [h.label("bridge"), h.label("home.proxy")];
        assert_eq!(*h.stops.borrow(), stops);
        assert!(h.units.borrow().is_empty());
        let record = h.record();
        assert_eq!(record.units, before);
        let backup = || {
            fs::read_dir(&record.backup)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let name = entry.file_name().into_string().unwrap();
                    (name, fs::read(entry.path()).unwrap())
                })
                .collect::<BTreeMap<_, _>>()
        };
        let kept = backup();
        assert!(kept.keys().eq(saved.iter().map(|(name, _)| name)));
        for (name, bytes) in saved {
            // Only the healthy database is compared by its first bytes.
            if failed || *name == "enclos" {
                assert_eq!(kept[*name], *bytes, "{name}");
            } else {
                assert!(kept[*name].starts_with(bytes), "{name}");
            }
        }
        assert_eq!(fs::read(&h.exe).unwrap(), b"old executable");

        if !failed {
            assert!(result.is_ok());
            let present = [true, false, false];
            assert_eq!(record.phase, Phase::Complete { present });
            continue;
        }
        assert_eq!(
            result.err().unwrap().what,
            format!("host update preparation failed: {}", fault.message())
        );
        assert_eq!(record.phase, Phase::Copying);

        let journal = fs::read(h.root().join(JOURNAL_FILE)).unwrap();
        let retry = prepare(
            &h.layout,
            &h.exe,
            &h,
            || panic!("a retry must be refused before verification"),
            |file, _| file.sync_all(),
        );
        assert_eq!(retry.err().unwrap().what, "host update requires recovery");
        assert_eq!(*h.stops.borrow(), stops);
        assert!(h.starts.borrow().is_empty());
        assert_eq!(fs::read(h.root().join(JOURNAL_FILE)).unwrap(), journal);
        assert_eq!(backup(), kept);
    }
}

#[test]
fn complete_publication_follows_all_file_and_directory_syncs() {
    let trace = RefCell::new(Vec::new());
    let h = Host::new();
    h.sandbox();
    let _prepared = h
        .with_sync(|file, point| {
            file.sync_all()?;
            trace.borrow_mut().push(point);
            Ok(())
        })
        .unwrap();
    let points = trace.into_inner();
    assert!(points.starts_with(&[
        Point::Root,
        Point::Parent,
        Point::Definition,
        Point::Definition,
        Point::DefinitionsDirectory,
        Point::Root,
        Point::Journal,
        Point::Published,
    ]));
    assert!(points.ends_with(&[
        Point::Copy,
        Point::Copy,
        Point::BackupDirectory,
        Point::Root,
        Point::Journal,
        Point::Published
    ]));
    for index in 0..points.len() {
        let h = Host::new();
        h.sandbox();
        let i = std::cell::Cell::new(0);
        assert!(
            h.with_sync(|file, _| {
                let n = i.get();
                i.set(n + 1);
                if n == index {
                    return Err(io::Error::other("sync failed"));
                }
                file.sync_all()
            })
            .is_err()
        );
        if index <= 7 {
            assert!(h.stops.borrow().is_empty());
        } else if !h.stops.borrow().is_empty() {
            let record = h.record();
            if index + 1 < points.len() {
                assert!(!matches!(record.phase, Phase::Complete { .. }));
            }
            assert!(h.run().is_err());
        }
    }
}

/// Stands in for `systemctl`: logs its arguments, keeps each unit's "load
/// active pid" in a file, and exits 64 on any command not listed here and
/// any unit without such a file. `got` compares the arguments one by one:
/// joined with spaces, `stop a` and `'stop a'` would be the same.
const FAKE_SYSTEMCTL: &str = r#"
units='UNITS' loaded='LOADED' prefix='PREFIX' failing='FAILING'
# The number of arguments, then each of them, all ended by NUL.
printf '%s\0' "$#" "$@" >>'CALLS'
n=$# a1=${1-} a2=${2-} a3=${3-} a4=${4-} a5=${5-} a6=${6-} a7=${7-} a8=${8-} a9=${9-}
got() {
  [ "$#" = "$n" ] && [ "${1-}" = "$a1" ] && [ "${2-}" = "$a2" ] && [ "${3-}" = "$a3" ] &&
    [ "${4-}" = "$a4" ] && [ "${5-}" = "$a5" ] && [ "${6-}" = "$a6" ] &&
    [ "${7-}" = "$a7" ] && [ "${8-}" = "$a8" ] && [ "${9-}" = "$a9" ]
}
answer() {
  case "$1" in */*) exit 64 ;; esac
  [ -f "$loaded/$1" ] || exit 64
  read -r load active pid <"$loaded/$1" || exit 64
}
must_be_loaded() { answer "$1"; [ "$load" = loaded ] || exit 64; }
if got --user show --property=UnitPath; then
  echo "UnitPath=$units"
elif got --user show --all --property=Id,LoadState,ActiveState,MainPID,Job,FragmentPath,DropInPaths,NeedDaemonReload "$a5"; then
  answer "$a5"
  printf '%s\n' "Id=$a5" "LoadState=$load" "ActiveState=$active" "MainPID=$pid" \
    "Job=" "FragmentPath=$units/$a5" "DropInPaths=" "NeedDaemonReload=no"
elif got --user show "$a3" --property=LoadState,ActiveState,MainPID; then
  answer "$a3"
  printf '%s\n' "LoadState=$load" "ActiveState=$active" "MainPID=$pid"
elif got --user list-units --all --plain --full --no-legend --no-pager --type=service "$prefix*.service"; then
  for file in "$loaded"/*; do
    answer "${file##*/}"
    if [ "$load" = loaded ]; then echo "${file##*/} loaded $active scripted"; fi
  done
elif got --user list-jobs --no-legend --no-pager --full "$prefix*.service"; then
  if [ -f "$0.refuse-list-jobs" ]; then exit 1; fi
elif got --user stop "$a3"; then
  must_be_loaded "$a3"
  if [ "$a3" = "$failing" ]; then echo 'scripted refusal' >&2; exit 1; fi
  echo 'loaded inactive 0' >"$loaded/$a3"
elif got --user reset-failed "$a3"; then
  must_be_loaded "$a3"
elif got --user disable --no-reload "$a4"; then
  must_be_loaded "$a4"
elif got --user daemon-reload; then
  for file in "$loaded"/*; do
    if [ ! -e "$units/${file##*/}" ]; then echo 'not-found inactive 0' >"$file"; fi
  done
else
  exit 64
fi"#;

const SHOW_FOR_UPDATE: [&str; 4] = [
    "--user",
    "show",
    "--all",
    "--property=Id,LoadState,ActiveState,MainPID,Job,FragmentPath,DropInPaths,NeedDaemonReload",
];

/// The arguments of one call, or a published journal.
type Entry = Vec<String>;

fn call(args: &[&str]) -> Entry {
    args.iter().map(|&arg| arg.to_owned()).collect()
}

/// Scripted manager evidence only: `prepare` drives the real [`Systemd`]
/// adapter, which runs `FAKE_SYSTEMCTL` on an install in a temporary folder.
/// It shows what enclos asks of the manager and when, not how systemd
/// answers, and nothing of a real host or VM.
struct Scripted {
    host: Host,
    systemd: Systemd,
    script: PathBuf,
    loaded: PathBuf,
    calls: PathBuf,
}

impl Scripted {
    /// The bridge and a sandbox's proxy run; its holder is installed but
    /// stopped. Stopping the unit `failing` is refused.
    fn new(failing: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        // One level down, so that the layout's own units folder, beside
        // its root, is in the temporary folder too.
        let layout = Layout::at(dir.path().join("install"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(layout.data())
            .unwrap();
        let script = dir.path().join("systemctl");
        let calls = dir.path().join("calls");
        let loaded = dir.path().join("loaded");
        let host = Host::with_layout(dir, layout);
        host.sandbox();
        host.seed("home.holder", false);

        let units_dir = host.layout.units_dir();
        fs::create_dir_all(units_dir).unwrap();
        fs::create_dir(&loaded).unwrap();
        for (suffix, args) in [
            ("bridge", "app serve --port 1234 --transport tailscale"),
            ("home.proxy", "proxy run home --record --port 41000"),
            ("home.holder", "holder run home"),
        ] {
            let label = host.label(suffix);
            let (owner, log) = match suffix.split_once('.') {
                None => (Owner::Install, host.layout.app_bridge_log()),
                Some((sandbox, service)) => (
                    Owner::Sandbox,
                    host.layout
                        .sandbox_dir(sandbox)
                        .join(format!("logs/{service}.log")),
                ),
            };
            let text = unit_file(&ServiceUnit {
                label: ServiceLabel::parse(&label).unwrap(),
                program: host.exe.clone(),
                args: args.split(' ').map(Into::into).collect(),
                log,
                env: host.layout.env(),
                stop_timeout: std::time::Duration::from_secs(90),
                owner,
            })
            .unwrap();
            let name = format!("{label}.service");
            let path = units_dir.join(&name);
            fs::write(&path, text).unwrap();
            // Whatever the umask, a mode the adapter accepts.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let state = if host.units.borrow()[&label] {
                "loaded active 42\n"
            } else {
                "loaded inactive 0\n"
            };
            fs::write(loaded.join(name), state).unwrap();
        }
        let failing = failing.map(|f| format!("{}.service", host.label(f)));
        let body = FAKE_SYSTEMCTL
            .replace("UNITS", units_dir.to_str().unwrap())
            .replace("LOADED", loaded.to_str().unwrap())
            .replace("PREFIX", &host.label(""))
            .replace("FAILING", &failing.unwrap_or_default())
            .replace("CALLS", calls.to_str().unwrap());
        crate::test_scripts::write_script(&script, &body);
        let systemd = Systemd::scripted(units_dir, &script);
        Self {
            host,
            systemd,
            script,
            loaded,
            calls,
        }
    }

    /// Runs `prepare`, logging each published journal among the calls.
    fn run(&self) -> Result<Prepared, PortError> {
        self.host.with_manager(&self.systemd, |file, point| {
            file.sync_all()?;
            if point == Point::Published {
                let mut log = File::options().append(true).open(&self.calls)?;
                write!(log, "2\0journal\0{:?}\0", self.host.record().phase)?;
            }
            Ok(())
        })
    }

    /// Every call and published journal, as logged.
    fn entries(&self) -> Vec<Entry> {
        let text = fs::read_to_string(&self.calls).unwrap();
        let mut fields = text.split_terminator('\0').map(str::to_owned);
        let mut entries = Vec::new();
        while let Some(count) = fields.next() {
            let count = count.parse().unwrap();
            let entry: Entry = fields.by_ref().take(count).collect();
            assert_eq!(entry.len(), count);
            entries.push(entry);
        }
        entries
    }

    /// Every call and published journal, in order. The `show`s of one
    /// inventory follow the folder's listing, which has no order: sorted.
    fn trace(&self) -> Vec<Entry> {
        let mut entries = self.entries();
        let show = |entry: &Entry| entry.get(..4).is_some_and(|args| args == SHOW_FOR_UPDATE);
        for shows in entries.chunk_by_mut(|a, b| show(a) && show(b)) {
            shows.sort();
        }
        entries
    }

    fn unit_name(&self, suffix: &str) -> String {
        format!("{}.service", self.host.label(suffix))
    }

    /// The calls of one inventory of these units, given sorted.
    fn inventory(&self, installed: &[&str]) -> Vec<Entry> {
        let all = self.unit_name("*");
        let mut calls = vec![call(&["--user", "show", "--property=UnitPath"])];
        calls.extend(installed.iter().map(|suffix| {
            let mut show = call(&SHOW_FOR_UPDATE);
            show.push(self.unit_name(suffix));
            show
        }));
        calls.push(call(&[
            "--user",
            "list-units",
            "--all",
            "--plain",
            "--full",
            "--no-legend",
            "--no-pager",
            "--type=service",
            &all,
        ]));
        calls.push(call(&[
            "--user",
            "list-jobs",
            "--no-legend",
            "--no-pager",
            "--full",
            &all,
        ]));
        calls
    }

    /// The calls of a stop the manager refuses.
    fn refused_stop(&self, suffix: &str) -> Vec<Entry> {
        let name = self.unit_name(suffix);
        vec![
            call(&[
                "--user",
                "show",
                &name,
                "--property=LoadState,ActiveState,MainPID",
            ]),
            call(&["--user", "stop", &name]),
        ]
    }

    /// The calls of a stop that succeeds.
    fn stop(&self, suffix: &str) -> Vec<Entry> {
        let name = self.unit_name(suffix);
        let mut calls = self.refused_stop(suffix);
        calls.extend([
            call(&["--user", "reset-failed", &name]),
            call(&["--user", "disable", "--no-reload", &name]),
            call(&["--user", "daemon-reload"]),
        ]);
        calls
    }

    /// A control on the stand-in itself: it accepts each command the adapter
    /// uses, and refuses it, changing nothing, with an argument missing,
    /// added or joined to the next one, or for a unit it does not have.
    fn check_stand_in(&self) {
        let run = |args: &Entry| {
            std::process::Command::new(&self.script)
                .args(args)
                .output()
                .unwrap()
        };
        let name = self.unit_name("bridge");
        let unknown = [
            String::new(),
            "enclos.deadbeef.bridge.service".to_owned(),
            self.unit_name("other.proxy"),
            self.unit_name("*"),
            self.host.label("bridge"),
            format!("../loaded/{name}"),
        ];
        let accepted = [self.inventory(&["bridge"]), self.stop("bridge")].concat();
        let mut refused = Vec::new();
        for args in &accepted {
            refused.push(args[..args.len() - 1].to_vec());
            refused.push([&args[..], &[String::new()]].concat());
            for i in 1..args.len() {
                let mut joined = args.clone();
                let next = joined.remove(i);
                joined[i - 1] = format!("{} {next}", joined[i - 1]);
                refused.push(joined);
            }
            if let Some(at) = args.iter().position(|arg| *arg == name) {
                for other in &unknown {
                    let mut args = args.clone();
                    args[at] = other.clone();
                    refused.push(args);
                }
            }
        }

        let before = Self::definitions(&self.loaded);
        for args in &refused {
            let out = run(args);
            assert_eq!(out.status.code(), Some(64), "{args:?}");
            assert!(out.stdout.is_empty(), "{args:?}");
        }
        assert_eq!(Self::definitions(&self.loaded), before);
        for args in &accepted {
            assert!(run(args).status.success(), "{args:?}");
        }
        assert_eq!(self.entries(), [refused, accepted].concat());
    }

    /// The files in `folder`, by name.
    fn definitions(folder: &Path) -> BTreeMap<String, String> {
        fs::read_dir(folder)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    fs::read_to_string(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    fn installed(&self) -> BTreeMap<String, String> {
        Self::definitions(self.host.layout.units_dir())
    }

    fn saved(&self) -> BTreeMap<String, String> {
        let folder = format!("definitions-{}", self.host.record().id);
        Self::definitions(&self.host.root().join(folder))
    }
}

fn journal(phase: Phase) -> Vec<Entry> {
    vec![call(&["journal", &format!("{phase:?}")])]
}

#[test]
fn scripted_systemctl_stops_running_units_in_order_then_snapshots() {
    Scripted::new(None).check_stand_in();

    let s = Scripted::new(None);
    let before = s.installed();
    let _prepared = s.run().unwrap();

    let all = s.inventory(&["bridge", "home.holder", "home.proxy"]);
    let no_bridge = s.inventory(&["home.holder", "home.proxy"]);
    let holder = s.inventory(&["home.holder"]);
    let complete = Phase::Complete {
        present: [true, false, false],
    };
    assert_eq!(
        s.trace(),
        [
            all.clone(),
            journal(Phase::Stopping),
            all,
            s.stop("bridge"),
            no_bridge.clone(),
            no_bridge,
            s.stop("home.proxy"),
            holder.clone(),
            // Again under the state lock, then after the copies.
            holder.clone(),
            journal(Phase::Copying),
            holder,
            journal(complete),
        ]
        .concat()
    );

    let record = s.host.record();
    assert_eq!(record.units, *s.host.units.borrow());
    assert_eq!(s.saved(), before);
    let mut left = before;
    let holder = format!("{}.service", s.host.label("home.holder"));
    left.retain(|name, _| *name == holder);
    assert_eq!(s.installed(), left);
    assert_eq!(
        fs::read(record.backup.join("enclos")).unwrap(),
        b"old executable"
    );
    assert_eq!(fs::read(&s.host.exe).unwrap(), b"old executable");
    let copy = Connection::open(record.backup.join("state.db")).unwrap();
    assert_eq!(
        copy.query_row("SELECT proxy_port FROM sandboxes", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        41000
    );
}

#[test]
fn scripted_systemctl_inventory_failure_aborts_before_stop_or_snapshot() {
    let s = Scripted::new(None);
    fs::write(s.script.with_extension("refuse-list-jobs"), b"").unwrap();
    let installed = s.installed();
    let loaded = Scripted::definitions(&s.loaded);

    let error = s.run().err().unwrap();
    assert_eq!(
        error.what,
        "host update preparation failed: cannot establish update service scope: systemctl query failed"
    );
    assert_eq!(
        s.trace(),
        s.inventory(&["bridge", "home.holder", "home.proxy"])
    );
    assert_eq!(s.installed(), installed);
    assert_eq!(Scripted::definitions(&s.loaded), loaded);
    assert!(read_record(&s.host.root()).unwrap().is_none());
    for entry in fs::read_dir(s.host.root()).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.as_encoded_bytes().starts_with(b"backup-"), "{name:?}");
    }
    assert_eq!(fs::read(&s.host.exe).unwrap(), b"old executable");
}

#[test]
fn scripted_systemctl_refusing_a_stop_ends_the_update_without_a_snapshot() {
    for failing in ["bridge", "home.proxy"] {
        let s = Scripted::new(Some(failing));
        let before = s.installed();
        let error = s.run().err().unwrap();
        assert_eq!(
            error.what,
            format!(
                "host update preparation failed: systemd did not stop {}: scripted refusal",
                s.host.label(failing)
            )
        );

        let all = s.inventory(&["bridge", "home.holder", "home.proxy"]);
        let mut expected = [all.clone(), journal(Phase::Stopping), all].concat();
        let mut left = before.clone();
        if failing == "home.proxy" {
            let no_bridge = s.inventory(&["home.holder", "home.proxy"]);
            expected.extend([s.stop("bridge"), no_bridge.clone(), no_bridge].concat());
            left.remove(&format!("{}.service", s.host.label("bridge")));
        }
        expected.extend(s.refused_stop(failing));
        assert_eq!(s.trace(), expected);

        // The refused unit stays installed, and the journal keeps what ran.
        assert_eq!(s.installed(), left);
        assert_eq!(s.saved(), before);
        let record = s.host.record();
        assert_eq!(record.phase, Phase::Stopping);
        assert_eq!(record.units, *s.host.units.borrow());
        assert!(!record.backup.exists());
        assert_eq!(fs::read(&s.host.exe).unwrap(), b"old executable");

        // Another attempt needs recovery first and asks the manager nothing.
        let again = s.run().err().unwrap();
        assert_eq!(again.what, "host update requires recovery");
        assert_eq!(s.trace(), expected);
    }
}

#[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
pub(super) fn checkpoint_stop_fixture() {
    let h = Host::new();
    h.sandbox();
    let prepared = h.run().unwrap();
    assert_eq!(h.stops.borrow().len(), 2);
    drop(prepared);
}
