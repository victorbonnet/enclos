use super::*;
use crate::model::sandbox::{BackendKind, SandboxRecord, SandboxState};
use crate::service::{Owner, ServiceUnit, systemd::unit_file};
use crate::update::coordinator::Offered;
use std::cell::RefCell;

struct Host {
    _dir: tempfile::TempDir,
    layout: Layout,
    exe: PathBuf,
    units: RefCell<BTreeMap<String, bool>>,
    stops: RefCell<Vec<String>>,
    fault: Option<&'static str>,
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
            units: Default::default(),
            stops: Default::default(),
            fault: None,
        };
        host.seed("bridge", true);
        host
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
            || {
                Ok(Verified {
                    source: Offered::Dev.source(),
                    digest: [7; 32],
                    executable: Box::from(&b"new"[..]),
                })
            },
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
        assert_eq!(record.digest, "07".repeat(32));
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
    let remaining = MAX_JOURNAL_BYTES as usize - encode(&record).unwrap().len();
    record
        .definitions
        .values_mut()
        .next()
        .unwrap()
        .push_str(&"x".repeat(remaining - 64));
    assert!(journal_bytes(&record).is_ok());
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

/// Stands in for `systemctl`: logs its arguments, keeps each unit's "load
/// active pid" in a file, and exits 64 on any command not listed here.
const FAKE_SYSTEMCTL: &str = r#"
units='UNITS' loaded='LOADED' prefix='PREFIX' failing='FAILING'
printf '%s\n' "$*" >>'CALLS'
answer() { read -r load active pid <"$loaded/$1" || exit 64; }
[ "$1" = --user ] || exit 64
shift
for name; do :; done
case "$*" in
"show --property=UnitPath") echo "UnitPath=$units" ;;
"show --all --property=Id,LoadState,ActiveState,MainPID,Job,FragmentPath,DropInPaths,NeedDaemonReload $name")
  answer "$name"
  printf '%s\n' "Id=$name" "LoadState=$load" "ActiveState=$active" "MainPID=$pid" \
    "Job=" "FragmentPath=$units/$name" "DropInPaths=" "NeedDaemonReload=no" ;;
"show $2 --property=LoadState,ActiveState,MainPID")
  answer "$2"
  printf '%s\n' "LoadState=$load" "ActiveState=$active" "MainPID=$pid" ;;
"list-units --all --plain --full --no-legend --no-pager --type=service $prefix*.service")
  for file in "$loaded"/*; do
    answer "${file##*/}"
    if [ "$load" = loaded ]; then echo "${file##*/} loaded $active scripted"; fi
  done ;;
"list-jobs --no-legend --no-pager --full $prefix*.service") ;;
"stop $name")
  if [ "$name" = "$failing" ]; then echo 'scripted refusal' >&2; exit 1; fi
  echo 'loaded inactive 0' >"$loaded/$name" ;;
"reset-failed $name" | "disable --no-reload $name") ;;
daemon-reload)
  for file in "$loaded"/*; do
    if [ ! -e "$units/${file##*/}" ]; then echo 'not-found inactive 0' >"$file"; fi
  done ;;
*) exit 64 ;;
esac"#;

const SHOW_FOR_UPDATE: &str = "--user show --all --property=Id,LoadState,ActiveState,MainPID,Job,FragmentPath,DropInPaths,NeedDaemonReload";

/// Scripted manager evidence only: `prepare` drives the real [`Systemd`]
/// adapter, which runs `FAKE_SYSTEMCTL` on an install in a temporary folder.
/// It shows what enclos asks of the manager and when, not how systemd
/// answers, and nothing of a real host or VM.
struct Scripted {
    host: Host,
    systemd: Systemd,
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
            calls,
        }
    }

    /// Runs `prepare`, logging each published journal among the calls.
    fn run(&self) -> Result<Prepared, PortError> {
        self.host.with_manager(&self.systemd, |file, point| {
            file.sync_all()?;
            if point == Point::Published {
                let mut log = File::options().append(true).open(&self.calls)?;
                writeln!(log, "journal {:?}", self.host.record().phase)?;
            }
            Ok(())
        })
    }

    /// Every call and published journal, in order. The `show`s of one
    /// inventory follow the folder's listing, which has no order: sorted.
    fn trace(&self) -> Vec<String> {
        let text = fs::read_to_string(&self.calls).unwrap();
        let mut lines: Vec<_> = text.lines().map(str::to_owned).collect();
        let show = |line: &String| line.starts_with(SHOW_FOR_UPDATE);
        for shows in lines.chunk_by_mut(|a, b| show(a) && show(b)) {
            shows.sort();
        }
        lines
    }

    /// The calls of one inventory of these units, given sorted.
    fn inventory(&self, installed: &[&str]) -> Vec<String> {
        let all = self.host.label("*.service");
        let mut calls = vec!["--user show --property=UnitPath".to_owned()];
        calls.extend(
            installed
                .iter()
                .map(|s| format!("{SHOW_FOR_UPDATE} {}.service", self.host.label(s))),
        );
        calls.push(format!(
            "--user list-units --all --plain --full --no-legend --no-pager --type=service {all}"
        ));
        calls.push(format!(
            "--user list-jobs --no-legend --no-pager --full {all}"
        ));
        calls
    }

    /// The calls of a stop the manager refuses.
    fn refused_stop(&self, suffix: &str) -> Vec<String> {
        let name = format!("{}.service", self.host.label(suffix));
        vec![
            format!("--user show {name} --property=LoadState,ActiveState,MainPID"),
            format!("--user stop {name}"),
        ]
    }

    /// The calls of a stop that succeeds.
    fn stop(&self, suffix: &str) -> Vec<String> {
        let name = format!("{}.service", self.host.label(suffix));
        let mut calls = self.refused_stop(suffix);
        calls.extend([
            format!("--user reset-failed {name}"),
            format!("--user disable --no-reload {name}"),
            "--user daemon-reload".to_owned(),
        ]);
        calls
    }

    /// The unit files in `folder`, by name.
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

fn journal(phase: Phase) -> Vec<String> {
    vec![format!("journal {phase:?}")]
}

#[test]
fn scripted_systemctl_stops_running_units_in_order_then_snapshots() {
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
