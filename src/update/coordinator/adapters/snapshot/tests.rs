use super::*;
use crate::model::sandbox::{BackendKind, SandboxRecord, SandboxState};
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

fn verified() -> Verified {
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
        prepare(&self.layout, &self.exe, self, || Ok(self.verified()), sync)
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
        assert_eq!(h.record().phase, Phase::Copying);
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

#[test]
fn corrupt_third_database_retains_incomplete_snapshot() {
    let h = Host::new();
    fs::write(h.layout.app_store(), b"not a database").unwrap();
    assert!(h.run().is_err());
    assert_eq!(h.record().phase, Phase::Copying);
    assert!(h.record().backup.join("enclos").exists());
    assert!(h.run().is_err());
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
