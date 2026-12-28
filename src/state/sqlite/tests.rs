use std::os::unix::fs::PermissionsExt;

use tempfile::TempDir;

use super::*;
use crate::model::sandbox::BackendKind;

pub(super) fn store() -> (TempDir, SqliteStateStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStateStore::new(
        dir.path().join("state.db"),
        dir.path().join("state.lock"),
        crate::state::Wait::Command,
    );
    (dir, store)
}

pub(super) fn record(name: &str) -> SandboxRecord {
    SandboxRecord {
        name: name.parse().unwrap(),
        instance_id: format!("inst-{name}"),
        backend: BackendKind::Seatbelt,
        created_from: "assistant".parse().unwrap(),
        proxy_port: 41000,
        runtime: None,
        state: SandboxState::Created,
        created_at: "2026-01-02T03:04:05.678Z".parse().unwrap(),
    }
}

#[test]
fn migrate_creates_the_database_once() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    let first = store.migrate(&lock).unwrap();
    assert_eq!(
        first,
        Migration {
            from: 0,
            to: schema::current()
        }
    );
    assert!(first.changed());
    let second = store.migrate(&lock).unwrap();
    assert!(!second.changed());
    let mode = std::fs::metadata(&store.db).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// The proxy reads the policy for each connection: a write that holds the
/// database, as one waiting on a slow disk does, must not make it wait.
#[test]
fn a_read_does_not_wait_for_a_write_in_progress() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let writer = Connection::open(&store.db).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let started = Instant::now();
    store.list().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    writer.execute_batch("ROLLBACK").unwrap();
}

/// SQLite does not wait for the lock a transaction that read first needs to
/// write: it fails at once with `database is locked`. Applying a pending
/// policy reads it first, while a proxy may be logging a connection.
#[test]
fn a_write_that_reads_first_waits_for_a_write_in_progress() {
    use crate::model::audit::Actor;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let resolve = |text: &str| crate::policy::resolve(text, None).unwrap();
    let active = resolve("extends = \"assistant\"\n");
    let pending = resolve("extends = \"assistant\"\n[filesystem]\nwrite_add = [\"~/work\"]\n");
    store.save_policy(&lock, &name, &active, &by, None).unwrap();
    store
        .save_pending(&lock, &name, &pending, None, &by, None)
        .unwrap();

    let writer = Connection::open(&store.db).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let done = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        writer.execute_batch("COMMIT")
    });
    let applied = store.apply_pending(&lock, &name, &pending.id, &by);
    done.join().unwrap().unwrap();
    assert_eq!(applied.unwrap().unwrap().version, 2);
}

/// A write no person waits on outlasts a write lock held 12 seconds, as a
/// commit that waits on a stalled disk holds it; a command's write still
/// fails after its 10. Every length here is a tenth of the real one. The
/// lock is held until the command's write has given up too: SQLite counts
/// its own sleeps, which a loaded machine stretches.
#[test]
fn a_background_write_waits_out_a_lock_held_past_a_commands_wait() {
    const SCALE: u32 = 10;
    assert_eq!(Wait::Command.limit(), Duration::from_secs(10));
    assert_eq!(Wait::Background.limit(), Duration::from_secs(60));
    let held = Duration::from_secs(12) / SCALE;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    drop(lock);
    let waiting = |wait: Wait| SqliteStateStore {
        write_wait: wait.limit() / SCALE,
        ..store.clone()
    };
    let (command, background) = (waiting(Wait::Command), waiting(Wait::Background));

    let holder = Connection::open(&store.db).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    let write = |store: SqliteStateStore, name: &'static str| {
        std::thread::spawn(move || {
            let done = store.put(&StateLock::for_tests(), &record(name));
            (done, started.elapsed())
        })
    };
    let (command, background) = (write(command, "cmd"), write(background, "bg"));
    let (done, after) = command.join().unwrap();
    std::thread::sleep(held.saturating_sub(started.elapsed()));
    let released = started.elapsed();
    holder.execute_batch("COMMIT").unwrap();

    assert!(
        matches!(
            &done,
            Err(StateError::Sqlite {
                source: rusqlite::Error::SqliteFailure(e, _),
                ..
            }) if e.code == rusqlite::ErrorCode::DatabaseBusy
        ),
        "{done:?}"
    );
    assert!(
        after >= Wait::Command.limit() / SCALE,
        "failed after {after:?}"
    );
    let (done, after) = background.join().unwrap();
    done.unwrap();
    assert!(
        after >= released && released >= held,
        "written after {after:?}, the lock released after {released:?}"
    );
    assert!(store.get(&"bg".parse().unwrap()).unwrap().is_some());
}

/// Each call opens its own connection, so it is often the only one open as
/// it closes. Closing must leave the write-ahead log in place: copying it
/// into `state.db` and deleting it holds the whole database through two
/// flushes, and the next write's new log takes a third under the write lock.
#[test]
fn a_connection_closing_alone_leaves_the_log_in_place() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let mut log = store.db.clone().into_os_string();
    log.push("-wal");
    let log = std::fs::metadata(&log).map(|m| m.len());
    assert!(
        log.as_ref().is_ok_and(|&len| len > 32),
        "the log after the connection closed: {log:?}"
    );
    assert_eq!(
        store.get(&"home".parse().unwrap()).unwrap(),
        Some(record("home"))
    );
}

/// The variable that has [`reads_the_state_when_asked`] read the
/// `state.db` it names.
const READER_DB: &str = "ENCLOS_TEST_READER_DB";

/// What [`another_process_never_makes_a_read_kept_open_wait`] runs in a
/// child, as another enclos command: reads the state, a connection at a
/// time, until killed, with a file `reading` beside it once it has read.
/// Passes at once otherwise.
#[test]
fn reads_the_state_when_asked() {
    let Some(db) = std::env::var_os(READER_DB) else {
        return;
    };
    let db = PathBuf::from(db);
    let store = SqliteStateStore::new(&db, db.with_file_name("state.lock"), Wait::Command);
    store.list().unwrap();
    std::fs::write(db.with_file_name("reading"), "").unwrap();
    loop {
        let _ = store.list();
    }
}

/// The proxy reads the active policy for each connection, while other
/// commands open and close their own. A connection that opens while none is
/// open rebuilds the log's index from the whole log and holds every read
/// off until it is done; with a connection kept open in the proxy's
/// process, none rebuilds it, so no read waits. Its reads here wait for no
/// lock at all, and fail if they would.
#[test]
fn another_process_never_makes_a_read_kept_open_wait() {
    let (_dir, store) = store();
    let name: SandboxName = "home".parse().unwrap();
    {
        let lock = store.lock().unwrap();
        store.migrate(&lock).unwrap();
        let snap = crate::policy::resolve("extends = \"assistant\"\n", None).unwrap();
        let by = Actor {
            user: "alice".into(),
            host: "mac".into(),
        };
        store
            .create_sandbox(&lock, &record("home"), &snap, &by)
            .unwrap();
        // A log of about 2 MB, as a proxy's network log makes it.
        store
            .open()
            .unwrap()
            .execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
                 INSERT INTO net_events
                   (at, sandbox, host, port, method, verdict, bytes_up, bytes_down, duration_ms)
                 SELECT '2026-01-02T03:04:05Z', 'home', printf('%d.example.com', i), 443,
                        'CONNECT', 'allowed', 0, 0, 0 FROM n",
            )
            .unwrap();
    }
    let reader = SqliteStateStore {
        write_wait: Duration::ZERO,
        ..store.clone()
    };
    let _open = reader.keep_open().unwrap();

    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Child(
        crate::lifecycle::marker::spawn_unmarked(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "state::sqlite::tests::reads_the_state_when_asked",
                    "--test-threads=1",
                ])
                .env(READER_DB, &store.db)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null()),
        )
        .unwrap(),
    );
    let started = Instant::now();
    while !store.db.with_file_name("reading").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none() && started.elapsed() < Duration::from_secs(30),
            "the other process did not read"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let started = Instant::now();
    let mut reads = 0;
    while started.elapsed() < Duration::from_secs(1) {
        let read = reader.active_policy(&name);
        assert!(
            matches!(read, Ok(Some(_))),
            "read {reads}, after {:?}: {read:?}",
            started.elapsed()
        );
        reads += 1;
    }
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the other process stopped reading"
    );
}

#[test]
fn reads_before_init_say_to_run_init() {
    let (_dir, store) = store();
    let err = store.list().unwrap_err();
    assert!(matches!(err, StateError::NotInitialized { .. }), "{err}");
    assert!(err.to_string().contains("enclos init"));
}

#[test]
fn lock_fails_when_the_folder_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let store = SqliteStateStore::new(
        missing.join("state.db"),
        missing.join("state.lock"),
        crate::state::Wait::Command,
    );
    assert!(matches!(
        store.lock(),
        Err(StateError::NotInitialized { .. })
    ));
}

#[test]
fn put_get_list_remove() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();

    store.put(&lock, &record("lab")).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let names: Vec<_> = store.list().unwrap().into_iter().map(|r| r.name).collect();
    assert_eq!(names, ["home".parse().unwrap(), "lab".parse().unwrap()]);

    let mut failed = record("home");
    failed.state = SandboxState::Failed {
        reason: "proxy did not start".into(),
    };
    store.put(&lock, &failed).unwrap();
    assert_eq!(store.get(&failed.name).unwrap(), Some(failed.clone()));

    store.remove(&lock, &failed.name).unwrap();
    assert_eq!(store.get(&failed.name).unwrap(), None);
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn rejects_an_outdated_schema() {
    let (_dir, store) = store();
    Connection::open(&store.db).unwrap();
    assert!(matches!(
        store.list(),
        Err(StateError::OutdatedSchema { found: 0, .. })
    ));
}

#[test]
fn outdated_schema_error_gives_safe_stop_guidance() {
    let (_dir, store) = store();
    Connection::open(&store.db).unwrap();
    let err = store.list().unwrap_err();
    assert!(matches!(err, StateError::OutdatedSchema { found: 0, .. }));
    let rendered = err.to_string();
    assert!(!rendered.contains("Run `enclos init` to upgrade it"));
    assert!(!rendered.contains("Run enclos init to upgrade it"));
    assert!(rendered.contains("Stop and leave the installation as it is"));
    assert!(rendered.contains("Do not run `enclos init`"));
    assert!(rendered.contains("https://github.com/victorbonnet/enclos/issues/new"));
}

#[test]
fn rejects_a_newer_schema() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    conn.pragma_update(None, "user_version", schema::current() + 1)
        .unwrap();
    assert!(matches!(store.list(), Err(StateError::NewerSchema { .. })));
    let lock = store.lock().unwrap();
    assert!(matches!(
        store.migrate(&lock),
        Err(StateError::NewerSchema { .. })
    ));
}

#[test]
fn a_new_database_has_each_sessions_cgroup() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let conn = Connection::open(&store.db).unwrap();
    let declared: String = conn
        .query_row(
            "SELECT type FROM pragma_table_info('sessions') WHERE name = 'cgroup'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(declared, "TEXT");
}

#[test]
fn rejects_a_schema_its_migrations_do_not_make() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    // An unreleased build that named a column differently, at the same version.
    let conn = Connection::open(&store.db).unwrap();
    conn.execute_batch("ALTER TABLE sandboxes RENAME COLUMN backend TO kind")
        .unwrap();
    assert!(matches!(
        store.list(),
        Err(StateError::UnknownSchema { .. })
    ));
    assert!(matches!(
        store.migrate(&lock),
        Err(StateError::UnknownSchema { .. })
    ));
}

#[test]
fn reports_a_corrupt_record() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let conn = Connection::open(&store.db).unwrap();
    conn.execute(
        "INSERT INTO sandboxes (name, backend, state, failed_reason, created_at)
         VALUES ('home', 'docker', 'created', NULL, 'x')",
        [],
    )
    .unwrap();
    assert!(matches!(store.list(), Err(StateError::Corrupt { .. })));
}

#[test]
fn the_lock_is_exclusive_until_dropped() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    let other = File::options().write(true).open(&store.lock_file).unwrap();
    assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
    drop(lock);
    assert!(other.try_lock().is_ok());
}

#[test]
fn policy_versions_append_and_identical_snapshots_are_stored_once() {
    use crate::model::audit::Actor;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let snap = crate::policy::resolve("extends = \"assistant\"\n", None).unwrap();

    let v1 = store.save_policy(&lock, &name, &snap, &by, None).unwrap();
    let v2 = store
        .save_policy(&lock, &name, &snap, &by, Some(1))
        .unwrap();
    assert_eq!((v1.version, v2.version, v2.restores), (1, 2, Some(1)));

    let (active, stored) = store.active_policy(&name).unwrap().unwrap();
    assert_eq!(active, v2);
    assert_eq!(stored, snap);
    assert_eq!(store.policy_history(&name).unwrap(), [v1, v2]);

    // Removing the sandbox removes its history.
    store.remove(&lock, &name).unwrap();
    assert!(store.policy_history(&name).unwrap().is_empty());
}

#[test]
fn a_version_is_read_from_its_own_sandbox_and_a_replaced_rollback_restores_nothing() {
    use crate::model::audit::Actor;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let (a, b): (SandboxName, SandboxName) = ("home".parse().unwrap(), "lab".parse().unwrap());
    store.put(&lock, &record("home")).unwrap();
    store.put(&lock, &record("lab")).unwrap();
    let resolve = |text: &str| crate::policy::resolve(text, None).unwrap();
    let (one, two) = (
        resolve("extends = \"assistant\"\n"),
        resolve("extends = \"assistant\"\n[network]\nallow_add = [\"b.example.com\"]\n"),
    );
    store.save_policy(&lock, &a, &one, &by, None).unwrap();
    store.save_policy(&lock, &b, &one, &by, None).unwrap();
    store.save_policy(&lock, &b, &two, &by, None).unwrap();
    assert_eq!(store.policy_version(&b, 2).unwrap().unwrap().1, two);
    assert!(store.policy_version(&a, 2).unwrap().is_none());

    store
        .save_pending(&lock, &a, &two, None, &by, Some(1))
        .unwrap();
    store
        .save_pending(&lock, &a, &two, None, &by, None)
        .unwrap();
    assert_eq!(store.pending_policy(&a).unwrap().unwrap().0.restores, None);
    let applied = store
        .apply_pending(&lock, &a, &two.id, &by)
        .unwrap()
        .unwrap();
    assert_eq!(applied.restores, None);
}

#[test]
fn a_pending_policy_waits_beside_the_active_one_until_applied_or_dropped() {
    use crate::model::audit::Actor;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let resolve = |text: &str| crate::policy::resolve(text, None).unwrap();
    let v1 = resolve("extends = \"assistant\"\n");
    let pending = resolve("extends = \"assistant\"\n[filesystem]\nwrite_add = [\"~/work\"]\n");
    let live = resolve("extends = \"assistant\"\n[network]\nallow_add = [\"a.example.com\"]\n");
    store.save_policy(&lock, &name, &v1, &by, None).unwrap();

    // A network change applies at once beside the pending one.
    let (version, saved) = store
        .save_pending(&lock, &name, &pending, Some(&live), &by, Some(1))
        .unwrap();
    assert_eq!(version.unwrap().version, 2);
    let (shown, stored) = store.pending_policy(&name).unwrap().unwrap();
    assert_eq!((&shown, &stored), (&saved, &pending));
    assert_eq!(stored.overrides_text(), pending.overrides_text());
    assert_eq!(store.active_policy(&name).unwrap().unwrap().1, live);

    // Applied only while it is still the one asked for.
    assert_eq!(
        store.apply_pending(&lock, &name, &live.id, &by).unwrap(),
        None
    );
    let applied = store
        .apply_pending(&lock, &name, &pending.id, &by)
        .unwrap()
        .unwrap();
    assert_eq!(applied.version, 3);
    assert_eq!(applied.restores, Some(1), "the rollback it was");
    assert!(store.pending_policy(&name).unwrap().is_none());
    assert_eq!(store.active_policy(&name).unwrap().unwrap().1, pending);

    // Dropped, or replaced by a new active version.
    store
        .save_pending(&lock, &name, &v1, None, &by, None)
        .unwrap();
    assert!(store.discard_pending(&lock, &name).unwrap());
    assert!(!store.discard_pending(&lock, &name).unwrap());
    store
        .save_pending(&lock, &name, &v1, None, &by, None)
        .unwrap();
    store.save_policy(&lock, &name, &live, &by, None).unwrap();
    assert!(store.pending_policy(&name).unwrap().is_none());
}

#[test]
fn a_tunnel_closed_for_the_name_it_asks_for_is_denied_with_that_name() {
    use crate::model::net::{NameSeen, NetEvent, Reason, Verdict};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let opened = NetEvent {
        at: "2026-01-01T10:00:00Z".parse().unwrap(),
        sandbox: name.clone(),
        host: "api.example.com".into(),
        port: 443,
        method: "CONNECT".into(),
        address: Some("93.184.216.34".into()),
        verdict: Verdict::Allowed,
        reason: None,
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    let row = store.record(&opened).unwrap();
    let closed = NetEvent {
        verdict: Verdict::Denied,
        reason: Some(Reason::NameMismatch),
        name_seen: Some(NameSeen::Name("evil.example.com".into())),
        duration_ms: 4,
        ..opened
    };
    store.finish(row, &closed).unwrap();
    assert_eq!(store.events(&name, None).unwrap(), [closed]);
    let denied = store.denied(&name).unwrap();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].reason, Reason::NameMismatch);
}

#[test]
fn a_secret_set_again_keeps_when_it_was_made_and_goes_with_its_sandbox() {
    use crate::model::audit::Actor;
    use crate::model::secret::SecretRef;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let snap = crate::policy::resolve("extends = \"assistant\"\n", None).unwrap();
    store
        .create_sandbox(&lock, &record("home"), &snap, &by)
        .unwrap();
    let secret: SecretRef = "home/telegram".parse().unwrap();
    assert!(
        store
            .put_secret(&lock, &secret, StoreName::Keychain)
            .unwrap()
    );
    let first = store.secrets(&name).unwrap().remove(0);
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert!(
        !store
            .put_secret(&lock, &secret, StoreName::Keychain)
            .unwrap()
    );
    let again = store.secrets(&name).unwrap().remove(0);
    assert_eq!(again.created_at, first.created_at);
    assert!(again.updated_at > first.updated_at, "{again:?}");
    store.remove(&lock, &name).unwrap();
    assert!(store.secrets(&name).unwrap().is_empty());
    assert!(!store.remove_secret(&lock, &secret).unwrap());
}

/// A secret stays in the store it first went to, whatever replaces its value.
#[test]
fn a_secret_records_its_store_when_it_is_new_only() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let by = crate::model::audit::Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let snap = crate::policy::resolve("extends = \"assistant\"\n", None).unwrap();
    store
        .create_sandbox(&lock, &record("home"), &snap, &by)
        .unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let secret: SecretRef = "home/telegram".parse().unwrap();
    store.put_secret(&lock, &secret, StoreName::File).unwrap();
    assert_eq!(store.secrets(&name).unwrap()[0].store, StoreName::File);
    store
        .put_secret(&lock, &secret, StoreName::Libsecret)
        .unwrap();
    assert_eq!(store.secrets(&name).unwrap()[0].store, StoreName::File);
}

/// The migrations of the last release, 0.2.0: what a user's database holds.
const RELEASED_MIGRATIONS: usize = 9;

/// A database as the release left it, rows and all, opens through `migrate`,
/// and every secret it holds was in the Keychain.
#[test]
fn a_released_database_keeps_its_rows_and_its_secrets_are_in_the_keychain() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    for sql in &schema::MIGRATIONS[..RELEASED_MIGRATIONS] {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", RELEASED_MIGRATIONS as u32)
        .unwrap();
    conn.execute_batch(
        "INSERT INTO sandboxes (name, backend, state, created_at)
             VALUES ('home', 'seatbelt', 'created', '2026-01-02T03:04:05.678Z');
         INSERT INTO sessions (id, sandbox, kind, version, snapshot, root_pid, root_start, started_at)
             VALUES (7, 'home', 'exec', 1, 'snap', 42, 'start', '2026-01-02T03:04:06.678Z');
         INSERT INTO secrets (sandbox, name, created_at, updated_at)
             VALUES ('home', 'telegram', '2026-01-02T03:04:05.678Z', '2026-01-02T03:04:05.678Z');",
    )
    .unwrap();
    drop(conn);

    let lock = store.lock().unwrap();
    let migrated = store.migrate(&lock).unwrap();
    assert_eq!(migrated.from, RELEASED_MIGRATIONS as u32);
    assert_eq!(migrated.to, schema::current());

    let name: SandboxName = "home".parse().unwrap();
    let secrets = store.secrets(&name).unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].secret.to_string(), "home/telegram");
    assert_eq!(secrets[0].store, StoreName::Keychain);
    let secret = secrets[0].secret.clone();
    assert!(!store.put_secret(&lock, &secret, StoreName::File).unwrap());
    assert_eq!(store.secrets(&name).unwrap()[0].store, StoreName::Keychain);
    assert!(store.get(&name).unwrap().is_some());
    let sessions = store.sessions(&name, true).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, SessionId(7));
    assert_eq!(sessions[0].root.pid, 42);
    assert_eq!(sessions[0].cgroup, None);
    store.track(&lock, SessionId(7), &[]).unwrap();
    store.end_session(&lock, SessionId(7)).unwrap();
    assert!(store.sessions(&name, true).unwrap().is_empty());
    assert_eq!(store.sessions(&name, false).unwrap()[0].cgroup, None);
    assert!(store.remove_secret(&lock, &secret).unwrap());
    assert!(store.secrets(&name).unwrap().is_empty());
}

#[test]
fn a_new_sandbox_and_its_first_policy_are_recorded_together_or_not_at_all() {
    use crate::model::audit::Actor;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let by = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let snap = crate::policy::resolve("extends = \"assistant\"\n", None).unwrap();

    // The policy version is written after the record: failing it must take
    // the record back too.
    let conn = Connection::open(&store.db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_policy BEFORE INSERT ON policy_versions
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .unwrap();
    let err = store
        .create_sandbox(&lock, &record("home"), &snap, &by)
        .unwrap_err();
    assert!(err.to_string().contains("injected failure"), "{err}");
    assert_eq!(store.get(&name).unwrap(), None);
    assert!(store.policy_history(&name).unwrap().is_empty());

    conn.execute_batch("DROP TRIGGER fail_policy").unwrap();
    let v1 = store
        .create_sandbox(&lock, &record("home"), &snap, &by)
        .unwrap();
    assert_eq!((v1.version, &v1.by, v1.restores), (1, &by, None));
    assert_eq!(store.get(&name).unwrap(), Some(record("home")));
    assert_eq!(
        store.active_policy(&name).unwrap().unwrap(),
        (v1.clone(), snap.clone())
    );

    // A name already recorded is an error, and changes nothing.
    let mut other = record("home");
    other.proxy_port = 41001;
    store.create_sandbox(&lock, &other, &snap, &by).unwrap_err();
    assert_eq!(store.get(&name).unwrap(), Some(record("home")));
    assert_eq!(store.policy_history(&name).unwrap(), [v1]);
}

#[test]
fn the_network_log_filters_by_time_and_groups_denials() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    use crate::state::NetLogStore;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let event = |at: &str, host: &str, verdict, reason| NetEvent {
        at: at.parse().unwrap(),
        sandbox: name.clone(),
        host: host.into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict,
        reason,
        bytes_up: 1,
        bytes_down: 2,
        duration_ms: 3,
        name_seen: Some(crate::model::net::NameSeen::Name(host.into())),
    };
    // Whole seconds and milliseconds mixed: the order must still be by time.
    for e in [
        event(
            "2026-01-01T10:00:05Z",
            "api.example.com",
            Verdict::Allowed,
            None,
        ),
        event(
            "2026-01-01T10:00:05.500Z",
            "evil.example.com",
            Verdict::Denied,
            Some(Reason::NotAllowed),
        ),
        event(
            "2026-01-01T10:00:06Z",
            "evil.example.com",
            Verdict::Denied,
            Some(Reason::NotAllowed),
        ),
    ] {
        store.record(&e).unwrap();
    }
    // A tunnel opened first and closed last: listed by when it opened, with
    // the bytes it moved and why it closed, once it closed.
    let long = event(
        "2026-01-01T10:00:04Z",
        "long.example.com",
        Verdict::Allowed,
        None,
    );
    let row = store.record(&long).unwrap();
    store
        .finish(
            row,
            &NetEvent {
                bytes_down: 5_000_000,
                reason: Some(Reason::Idle),
                ..long
            },
        )
        .unwrap();
    let all = store.events(&name, None).unwrap();
    assert_eq!(all.len(), 4);
    assert_eq!(
        (all[0].host.as_str(), all[0].bytes_down, all[0].reason),
        ("long.example.com", 5_000_000, Some(Reason::Idle))
    );
    assert_eq!(
        store.last_event(&name).unwrap(),
        Some("2026-01-01T10:00:06Z".parse().unwrap())
    );
    // Another sandbox's later events are its own; one without any has none.
    store.put(&lock, &record("other")).unwrap();
    let other: SandboxName = "other".parse().unwrap();
    assert_eq!(store.last_event(&other).unwrap(), None);
    store
        .record(&NetEvent {
            sandbox: other.clone(),
            ..event(
                "2026-01-02T00:00:00Z",
                "x.example.com",
                Verdict::Allowed,
                None,
            )
        })
        .unwrap();
    assert_eq!(
        store.last_event(&name).unwrap(),
        Some("2026-01-01T10:00:06Z".parse().unwrap())
    );
    let since = "2026-01-01T10:00:05.200Z".parse().unwrap();
    assert_eq!(store.events(&name, Some(since)).unwrap().len(), 2);

    let denied = store.denied(&name).unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(
        (denied[0].host.as_str(), denied[0].count),
        ("evil.example.com", 2)
    );
    assert_eq!(denied[0].first, "2026-01-01T10:00:05.500Z".parse().unwrap());
}

#[test]
fn sessions_keep_their_members_until_they_end() {
    use crate::model::session::{ProcessRef, SessionKind, SessionRecord};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let at = |pid: u32| ProcessRef {
        pid,
        started: format!("Thu Oct 8 09:31:{pid} 2026"),
    };
    let mut session = SessionRecord {
        id: SessionId(0),
        sandbox: name.clone(),
        kind: SessionKind::Service,
        service: Some("gateway".into()),
        version: 1,
        snapshot: crate::model::policy::SnapshotId("x".into()),
        compiled: Some("/Users/alice/.enclos/sandboxes/home/compiled/a.sb".into()),
        root: at(10),
        pgid: None,
        cgroup: Some("/enclos.1f2e3d4c.home.slice/s.scope".parse().unwrap()),
        tracked: vec![at(11)],
        started_at: "2026-10-08T09:31:10Z".parse().unwrap(),
        ended_at: None,
    };
    session.id = store.put_session(&lock, &session).unwrap();
    assert_eq!(store.sessions(&name, true).unwrap(), [session.clone()]);

    // Tracking replaces what was recorded.
    store.track(&lock, session.id, &[at(12), at(13)]).unwrap();
    session.tracked = vec![at(12), at(13)];
    assert_eq!(store.sessions(&name, true).unwrap(), [session.clone()]);

    // Once ended, it is no longer running, and tracking no longer changes it.
    store.end_session(&lock, session.id).unwrap();
    assert!(store.sessions(&name, true).unwrap().is_empty());
    store.track(&lock, session.id, &[]).unwrap();
    let ended = store.sessions(&name, false).unwrap();
    assert_eq!(ended[0].tracked, session.tracked);
    assert!(ended[0].ended_at.is_some());

    // Removing the sandbox removes its sessions.
    store.remove(&lock, &name).unwrap();
    assert!(store.sessions(&name, false).unwrap().is_empty());
}

/// A row is no way around what a `Cgroup` promises: `kill` writes to it.
#[test]
fn a_cgroup_in_the_database_that_is_no_scope_is_a_read_error() {
    use crate::model::session::{ProcessRef, SessionKind, SessionRecord};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let session = SessionRecord {
        id: SessionId(0),
        sandbox: name.clone(),
        kind: SessionKind::Exec,
        service: None,
        version: 1,
        snapshot: crate::model::policy::SnapshotId("x".into()),
        compiled: None,
        root: ProcessRef {
            pid: 10,
            started: "start".into(),
        },
        pgid: None,
        cgroup: None,
        tracked: Vec::new(),
        started_at: "2026-10-08T09:31:10Z".parse().unwrap(),
        ended_at: None,
    };
    store.put_session(&lock, &session).unwrap();
    let conn = Connection::open(&store.db).unwrap();
    for path in ["/", "/user.slice", "../up.scope"] {
        conn.execute("UPDATE sessions SET cgroup = ?1", [path])
            .unwrap();
        let err = store.sessions(&name, true).unwrap_err();
        assert!(
            err.to_string().contains("is not the path of a scope"),
            "{err}"
        );
    }
}

#[test]
fn only_a_service_session_names_a_service() {
    use crate::model::session::{ProcessRef, SessionKind, SessionRecord};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let session = |kind, service: Option<&str>| SessionRecord {
        id: SessionId(0),
        sandbox: name.clone(),
        kind,
        service: service.map(str::to_owned),
        version: 1,
        snapshot: crate::model::policy::SnapshotId("x".into()),
        compiled: None,
        root: ProcessRef {
            pid: 10,
            started: "Thu Oct 8 09:31:10 2026".into(),
        },
        pgid: None,
        cgroup: None,
        tracked: Vec::new(),
        started_at: "2026-10-08T09:31:10Z".parse().unwrap(),
        ended_at: None,
    };
    let mut interactive = session(SessionKind::Interactive, None);
    interactive.id = store.put_session(&lock, &interactive).unwrap();
    assert_eq!(store.sessions(&name, true).unwrap(), [interactive]);
    for (kind, service) in [
        (SessionKind::Service, None),
        (SessionKind::Interactive, Some("gateway")),
        (SessionKind::Proxy, Some("gateway")),
    ] {
        assert!(
            store.put_session(&lock, &session(kind, service)).is_err(),
            "{kind:?} with {service:?} was recorded"
        );
    }
}

#[test]
fn a_session_and_its_sandboxs_state_are_written_together_or_not_at_all() {
    use crate::model::session::{ProcessRef, SessionKind, SessionRecord};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    store.put(&lock, &record("home")).unwrap();
    let session = |sandbox: &str| SessionRecord {
        id: SessionId(0),
        sandbox: sandbox.parse().unwrap(),
        kind: SessionKind::Interactive,
        service: None,
        version: 1,
        snapshot: crate::model::policy::SnapshotId("x".into()),
        compiled: None,
        root: ProcessRef {
            pid: 10,
            started: "Thu Oct 8 09:31:10 2026".into(),
        },
        pgid: None,
        cgroup: None,
        tracked: Vec::new(),
        started_at: "2026-10-08T09:31:10Z".parse().unwrap(),
        ended_at: None,
    };
    let mut running = record("home");
    running.state = SandboxState::Running;

    // The session names no sandbox there is: its insert fails after the
    // record was saved, and the record's change is undone with it.
    store
        .start_session(&lock, &session("other"), &running)
        .unwrap_err();
    assert_eq!(
        store.get(&name).unwrap().unwrap().state,
        SandboxState::Created
    );

    let id = store
        .start_session(&lock, &session("home"), &running)
        .unwrap();
    assert_eq!(
        store.get(&name).unwrap().unwrap().state,
        SandboxState::Running
    );
    assert_eq!(store.sessions(&name, true).unwrap()[0].id, id);

    let mut stopped = running.clone();
    stopped.state = SandboxState::Stopped;
    store.end_sessions(&lock, &[id], &stopped).unwrap();
    assert!(store.sessions(&name, true).unwrap().is_empty());
    assert_eq!(
        store.get(&name).unwrap().unwrap().state,
        SandboxState::Stopped
    );
}

#[test]
fn reports_corrupt_session_members() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let conn = Connection::open(&store.db).unwrap();
    conn.execute(
        "INSERT INTO sessions (sandbox, kind, version, snapshot, root_pid, root_start, tracked,
             started_at)
         VALUES ('home', 'interactive', 1, 'x', 10, 't', '[[1]]', '2026-10-08T09:31:10Z')",
        [],
    )
    .unwrap();
    let name: SandboxName = "home".parse().unwrap();
    assert!(matches!(
        store.sessions(&name, true),
        Err(StateError::Corrupt { .. })
    ));
}

#[test]
fn agents_are_recorded_once_each_and_go_with_their_sandbox() {
    use crate::model::agent::AgentRecord;
    use crate::model::runtime::RuntimeKind;
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let mut sandbox = record("home");
    sandbox.runtime = Some(RuntimeKind::Hermes);
    store.put(&lock, &sandbox).unwrap();
    assert_eq!(
        store.get(&name).unwrap().unwrap().runtime,
        Some(RuntimeKind::Hermes)
    );
    let agent = |n: &str| AgentRecord {
        name: n.parse().unwrap(),
        created_at: "2026-10-08T09:31:10Z".parse().unwrap(),
    };
    store.insert_agent(&lock, &name, &agent("zed")).unwrap();
    store.insert_agent(&lock, &name, &agent("main")).unwrap();
    let names: Vec<String> = store
        .agents(&name)
        .unwrap()
        .iter()
        .map(|a| a.name.to_string())
        .collect();
    assert_eq!(names, ["main", "zed"]);
    // A second record of the same agent is an error, not a duplicate.
    assert!(store.insert_agent(&lock, &name, &agent("main")).is_err());
    assert_eq!(store.agents(&name).unwrap().len(), 2);
    store
        .remove_agent(&lock, &name, &"zed".parse().unwrap())
        .unwrap();
    assert_eq!(store.agents(&name).unwrap().len(), 1);
    // Removing the sandbox removes its agents.
    store.remove(&lock, &name).unwrap();
    assert!(store.agents(&name).unwrap().is_empty());
    store.put(&lock, &record("home")).unwrap();
    assert!(store.agents(&name).unwrap().is_empty());
}

#[test]
fn reports_a_corrupt_agent_or_runtime() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let conn = Connection::open(&store.db).unwrap();
    conn.execute(
        "INSERT INTO agents (sandbox, name, created_at) VALUES ('home', 'Bad Name', 'x')",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.agents(&name),
        Err(StateError::Corrupt { .. })
    ));
    conn.execute(
        "UPDATE sandboxes SET runtime = 'claude' WHERE name = 'home'",
        [],
    )
    .unwrap();
    assert!(matches!(store.get(&name), Err(StateError::Corrupt { .. })));
}

#[test]
fn a_runtime_version_is_replaced_forgotten_and_goes_with_its_sandbox() {
    use crate::model::runtime::{RuntimeKind, RuntimeVersion};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let at = now();
    let v = |s: &str| RuntimeVersion::new(s).unwrap();
    assert_eq!(store.runtime_version(&name).unwrap(), None);

    let claw = RuntimeKind::OpenClaw;
    store
        .put_runtime_version(&lock, &name, claw, &v("2026.11.3"), at)
        .unwrap();
    store
        .put_runtime_version(&lock, &name, claw, &v("2026.11.5"), at)
        .unwrap();
    assert_eq!(
        store.runtime_version(&name).unwrap(),
        Some((claw, v("2026.11.5")))
    );
    // A record of the sandbox written again keeps it: only removal goes.
    store.put(&lock, &record("home")).unwrap();
    assert!(store.runtime_version(&name).unwrap().is_some());

    assert!(store.forget_runtime_version(&lock, &name).unwrap());
    assert!(!store.forget_runtime_version(&lock, &name).unwrap());
    assert_eq!(store.runtime_version(&name).unwrap(), None);

    store
        .put_runtime_version(&lock, &name, claw, &v("2026.11.5"), at)
        .unwrap();
    store.remove(&lock, &name).unwrap();
    store.put(&lock, &record("home")).unwrap();
    assert_eq!(store.runtime_version(&name).unwrap(), None);
}

#[test]
fn reports_a_corrupt_runtime_version() {
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let conn = Connection::open(&store.db).unwrap();
    for (runtime, version) in [("claude", "1.0"), ("openclaw", "1.0; rm -rf ~")] {
        conn.execute(
            "INSERT INTO runtime_versions (sandbox, runtime, version, at) VALUES ('home', ?1, ?2, 'x')
             ON CONFLICT (sandbox) DO UPDATE SET runtime = ?1, version = ?2",
            params![runtime, version],
        )
        .unwrap();
        assert!(
            matches!(
                store.runtime_version(&name),
                Err(StateError::Corrupt { .. })
            ),
            "{runtime} {version}"
        );
    }
}

#[test]
fn diagnostic_provenance_excludes_only_host_registered_probe_connections() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    let (dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let tag = "a".repeat(64);
    let event = NetEvent {
        at: now(),
        sandbox: name.clone(),
        host: "10.0.0.1".into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict: Verdict::Denied,
        reason: Some(Reason::PrivateAddress),
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    store.begin_probe(&name, &tag).unwrap();
    store.record_probe(&event, Some(&tag)).unwrap();
    assert_eq!(
        store.denied(&name).unwrap().len(),
        1,
        "diagnostic stays in the network log"
    );
    assert!(store.denied_for_approval(&name).unwrap().is_empty());
    store.record_probe(&event, Some(&"b".repeat(64))).unwrap();
    assert_eq!(
        store.denied_for_approval(&name).unwrap()[0].count,
        1,
        "an unregistered client marker is ordinary traffic"
    );
    store.end_probe(&tag).unwrap();
    store.record_probe(&event, Some(&tag)).unwrap();
    assert_eq!(
        store.denied_for_approval(&name).unwrap()[0].count,
        2,
        "closed tags cannot suppress later traffic"
    );
    assert_eq!(store.events(&name, None).unwrap().len(), 3);
    assert_eq!(
        std::fs::metadata(dir.path().join("probe-sources.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn diagnostic_provenance_is_scoped_to_one_sandbox_and_does_not_change_enforcement() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    store.put(&lock, &record("other")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let tag = "a".repeat(64);
    store.begin_probe(&name, &tag).unwrap();
    let other: SandboxName = "other".parse().unwrap();
    let e = NetEvent {
        at: now(),
        sandbox: other.clone(),
        host: "10.0.0.1".into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict: Verdict::Denied,
        reason: Some(Reason::PrivateAddress),
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    store.record_probe(&e, Some(&tag)).unwrap();
    assert_eq!(store.denied_for_approval(&other).unwrap().len(), 1);
    assert_eq!(
        store.events(&other, None).unwrap()[0].verdict,
        Verdict::Denied
    );
}

#[test]
fn diagnostic_provenance_expires_and_survives_log_reader_reconnects() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    let (dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let tag = "a".repeat(64);
    store.begin_probe(&name, &tag).unwrap();
    let event = NetEvent {
        at: now(),
        sandbox: name.clone(),
        host: "10.0.0.1".into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict: Verdict::Denied,
        reason: Some(Reason::PrivateAddress),
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    store.record_probe(&event, Some(&tag)).unwrap();
    let other = SqliteStateStore::new(&store.db, &store.lock_file, crate::state::Wait::Command);
    assert!(other.denied_for_approval(&name).unwrap().is_empty());
    let sources = Connection::open(dir.path().join("probe-sources.db")).unwrap();
    sources
        .execute("UPDATE runs SET expires='2000-01-01T00:00:00.000Z'", [])
        .unwrap();
    store.record_probe(&event, Some(&tag)).unwrap();
    assert_eq!(other.denied_for_approval(&name).unwrap()[0].count, 1);
}

#[test]
fn diagnostic_provenance_missing_or_corrupt_metadata_preserves_the_log_and_approval_candidates() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    let (dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let event = NetEvent {
        at: now(),
        sandbox: name.clone(),
        host: "10.0.0.1".into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict: Verdict::Denied,
        reason: Some(Reason::PrivateAddress),
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    let path = dir.path().join("probe-sources.db");
    std::fs::write(&path, []).unwrap();
    store.record_probe(&event, Some(&"a".repeat(64))).unwrap();
    assert_eq!(store.denied_for_approval(&name).unwrap()[0].count, 1);
    std::fs::write(&path, b"not a sqlite database").unwrap();
    store.record_probe(&event, Some(&"a".repeat(64))).unwrap();
    assert_eq!(store.denied_for_approval(&name).unwrap()[0].count, 2);
    // Not writable: `policy test` runs its probes untagged.
    assert!(store.begin_probe(&name, &"a".repeat(64)).is_err());
    // The tables are there but not as written: it attaches, and cannot be
    // queried; the unfiltered list, not an error every collection.
    std::fs::remove_file(&path).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE runs (x); CREATE TABLE events (x);")
        .unwrap();
    assert_eq!(store.denied_for_approval(&name).unwrap()[0].count, 2);
}

#[test]
fn diagnostic_provenance_of_removed_log_rows_is_removed() {
    use crate::model::net::{NetEvent, Reason, Verdict};
    let (dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("home")).unwrap();
    let name: SandboxName = "home".parse().unwrap();
    let tag = "a".repeat(64);
    store.begin_probe(&name, &tag).unwrap();
    let event = NetEvent {
        at: now(),
        sandbox: name.clone(),
        host: "10.0.0.1".into(),
        port: 443,
        method: "CONNECT".into(),
        address: None,
        verdict: Verdict::Denied,
        reason: Some(Reason::PrivateAddress),
        bytes_up: 0,
        bytes_down: 0,
        duration_ms: 0,
        name_seen: None,
    };
    store.record_probe(&event, Some(&tag)).unwrap();
    let sources = Connection::open(dir.path().join("probe-sources.db")).unwrap();
    let count = || -> i64 {
        sources
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(), 1);
    // Still in the log: kept by the next run.
    store.begin_probe(&name, &"b".repeat(64)).unwrap();
    assert_eq!(count(), 1);
    Connection::open(dir.path().join("state.db"))
        .unwrap()
        .execute("DELETE FROM net_events", [])
        .unwrap();
    store.begin_probe(&name, &"c".repeat(64)).unwrap();
    assert_eq!(count(), 0);
}

#[test]
fn host_pause_rows_survive_reopen_advance_revision_and_cascade() {
    use crate::model::audit::Actor;
    use crate::model::pause::SandboxPauseRecord;

    let (dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("alpha")).unwrap();
    store.put(&lock, &record("beta")).unwrap();

    let alice = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let t0: Timestamp = "2026-11-25T12:00:00.000Z".parse().unwrap();
    let host1 = store.ensure_host_pause(&lock, false, &alice, t0).unwrap();
    assert!(!host1.pause_all);
    assert!(host1.revision >= t0.as_millisecond() as u64);

    // Same timestamp (or earlier) still strictly advances revision.
    let alpha: SandboxName = "alpha".parse().unwrap();
    let rev2 = store
        .put_sandbox_pause(
            &lock,
            &SandboxPauseRecord {
                sandbox: alpha.clone(),
                labels: vec!["enclos.alpha.gateway".into()],
                kept: vec!["enclos.alpha.proxy".into()],
                released: None,
                at: t0,
                by: alice.clone(),
            },
            t0,
        )
        .unwrap();
    assert_eq!(rev2, host1.revision + 1);

    // Upgrading to pause_all sets it to true; a subsequent subset ensure never clears it.
    let host3 = store.ensure_host_pause(&lock, true, &alice, t0).unwrap();
    assert!(host3.pause_all);
    assert_eq!(host3.revision, rev2 + 1);
    let host4 = store.ensure_host_pause(&lock, false, &alice, t0).unwrap();
    assert!(host4.pause_all);
    assert_eq!(host4.revision, host3.revision + 1);

    // Release bumps revision and persists released timestamp.
    let t1: Timestamp = "2026-11-25T12:00:01.000Z".parse().unwrap();
    let rev5 = store
        .release_sandbox_pause(&lock, &alpha, &alice, t1)
        .unwrap();
    assert!(rev5 > host4.revision);
    assert!(rev5 >= t1.as_millisecond() as u64);

    // Reopen store from disk: rows survive.
    drop(lock);
    let reopened = SqliteStateStore::new(
        dir.path().join("state.db"),
        dir.path().join("state.lock"),
        Wait::Command,
    );
    let host_again = reopened.host_pause().unwrap().unwrap();
    assert_eq!(host_again.revision, rev5);
    assert!(host_again.pause_all);
    let row_again = reopened.sandbox_pause(&alpha).unwrap().unwrap();
    assert_eq!(row_again.labels, vec!["enclos.alpha.gateway"]);
    assert_eq!(row_again.kept, vec!["enclos.alpha.proxy"]);
    assert_eq!(row_again.released, Some(t1));

    // Removing the sandbox cascades its sandbox_pauses row away.
    let lock = reopened.lock().unwrap();
    reopened.remove(&lock, &alpha).unwrap();
    assert!(reopened.sandbox_pause(&alpha).unwrap().is_none());
    assert!(reopened.sandbox_pauses().unwrap().is_empty());

    // Clearing the host pause removes the host row; a later creation starts with a new revision.
    reopened.clear_host_pause(&lock).unwrap();
    assert!(reopened.host_pause().unwrap().is_none());
    let t2: Timestamp = "2026-11-25T12:00:02.000Z".parse().unwrap();
    let next_host = reopened
        .ensure_host_pause(&lock, false, &alice, t2)
        .unwrap();
    assert!(next_host.revision > rev5);
}

#[test]
fn begin_pause_is_atomic_and_rolls_back_wholly_on_row_failure() {
    use crate::model::audit::Actor;
    use crate::model::pause::SandboxPauseRecord;

    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("alpha")).unwrap();
    store.put(&lock, &record("beta")).unwrap();

    let alice = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let t0: Timestamp = "2026-11-25T12:00:00.000Z".parse().unwrap();
    let alpha: SandboxName = "alpha".parse().unwrap();
    let missing: SandboxName = "missing".parse().unwrap();

    // Case 1: no host_pause in force yet. A failing row (foreign key for
    // nonexistent sandbox `missing`) rolls back both `host_pause` and `alpha`.
    let err = store
        .begin_pause(
            &lock,
            true,
            false,
            &alice,
            t0,
            &[
                SandboxPauseRecord {
                    sandbox: alpha.clone(),
                    labels: vec!["enclos.alpha.gateway".into()],
                    kept: vec!["enclos.alpha.proxy".into()],
                    released: None,
                    at: t0,
                    by: alice.clone(),
                },
                SandboxPauseRecord {
                    sandbox: missing.clone(),
                    labels: vec!["enclos.missing.gateway".into()],
                    kept: vec![],
                    released: None,
                    at: t0,
                    by: alice.clone(),
                },
            ],
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("FOREIGN KEY") || err.to_string().contains("constraint"),
        "{err}"
    );
    assert!(store.host_pause().unwrap().is_none());
    assert!(store.sandbox_pauses().unwrap().is_empty());

    // Case 2: host_pause already in force. A later begin_pause that fails on
    // a row rolls back the revision bump, pause_all upgrade, and earlier rows.
    let initial = store
        .begin_pause(
            &lock,
            false,
            false,
            &alice,
            t0,
            &[SandboxPauseRecord {
                sandbox: alpha.clone(),
                labels: vec!["enclos.alpha.gateway".into()],
                kept: vec!["enclos.alpha.proxy".into()],
                released: None,
                at: t0,
                by: alice.clone(),
            }],
        )
        .unwrap();
    assert!(!initial.pause_all);
    assert_eq!(store.sandbox_pauses().unwrap().len(), 1);

    let beta: SandboxName = "beta".parse().unwrap();
    let t1: Timestamp = "2026-11-25T12:00:05.000Z".parse().unwrap();
    assert!(
        store
            .begin_pause(
                &lock,
                true,
                false,
                &alice,
                t1,
                &[
                    SandboxPauseRecord {
                        sandbox: beta.clone(),
                        labels: vec!["enclos.beta.gateway".into()],
                        kept: vec![],
                        released: None,
                        at: t1,
                        by: alice.clone(),
                    },
                    SandboxPauseRecord {
                        sandbox: missing,
                        labels: vec![],
                        kept: vec![],
                        released: None,
                        at: t1,
                        by: alice.clone(),
                    },
                ],
            )
            .is_err()
    );
    let after = store.host_pause().unwrap().unwrap();
    assert_eq!(after.revision, initial.revision);
    assert!(!after.pause_all);
    let rows = store.sandbox_pauses().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sandbox, alpha);
}

#[test]
fn begin_pause_supersede_overwrites_actor_and_time_and_rolls_back_on_error() {
    use crate::model::audit::Actor;
    use crate::model::pause::SandboxPauseRecord;

    let (_dir, store) = store();
    let lock = store.lock().unwrap();
    store.migrate(&lock).unwrap();
    store.put(&lock, &record("alpha")).unwrap();
    store.put(&lock, &record("beta")).unwrap();

    let alice = Actor {
        user: "alice".into(),
        host: "mac".into(),
    };
    let bob = Actor {
        user: "bob".into(),
        host: "linux".into(),
    };
    let t0: Timestamp = "2026-11-25T12:00:00.000Z".parse().unwrap();
    let t1: Timestamp = "2026-11-25T12:05:00.000Z".parse().unwrap();
    let t2: Timestamp = "2026-11-25T12:10:00.000Z".parse().unwrap();
    let alpha: SandboxName = "alpha".parse().unwrap();
    let beta: SandboxName = "beta".parse().unwrap();
    let missing: SandboxName = "missing".parse().unwrap();

    let dead = store
        .begin_pause(
            &lock,
            false,
            false,
            &alice,
            t0,
            &[SandboxPauseRecord {
                sandbox: alpha.clone(),
                labels: vec!["enclos.alpha.gateway".into()],
                kept: vec![],
                released: None,
                at: t0,
                by: alice.clone(),
            }],
        )
        .unwrap();

    // A failing supersede rolls back `by`, `at`, `revision`, `pause_all` and rows wholly.
    assert!(
        store
            .begin_pause(
                &lock,
                true,
                true,
                &bob,
                t1,
                &[
                    SandboxPauseRecord {
                        sandbox: beta.clone(),
                        labels: vec!["enclos.beta.gateway".into()],
                        kept: vec![],
                        released: None,
                        at: t1,
                        by: bob.clone(),
                    },
                    SandboxPauseRecord {
                        sandbox: missing,
                        labels: vec![],
                        kept: vec![],
                        released: None,
                        at: t1,
                        by: bob.clone(),
                    },
                ],
            )
            .is_err()
    );
    let unchanged = store.host_pause().unwrap().unwrap();
    assert_eq!(unchanged.revision, dead.revision);
    assert_eq!(unchanged.by, alice);
    assert_eq!(unchanged.at, t0);
    assert!(!unchanged.pause_all);
    assert!(store.sandbox_pause(&beta).unwrap().is_none());

    // A succeeding supersede overwrites `by`, `at`, sets `pause_all`, and advances revision.
    let fresh = store
        .begin_pause(
            &lock,
            false,
            true,
            &bob,
            t2,
            &[SandboxPauseRecord {
                sandbox: beta.clone(),
                labels: vec!["enclos.beta.gateway".into()],
                kept: vec![],
                released: None,
                at: t2,
                by: bob.clone(),
            }],
        )
        .unwrap();
    assert!(fresh.revision > dead.revision);
    assert_eq!(fresh.by, bob);
    assert_eq!(fresh.at, t2);
    assert!(!fresh.pause_all);

    let stored = store.host_pause().unwrap().unwrap();
    assert_eq!(stored, fresh);
    assert!(store.sandbox_pause(&beta).unwrap().is_some());
}

#[test]
fn migrates_from_13_to_14_and_documented_reversal_matches_13() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    for sql in &schema::MIGRATIONS[..13] {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 13u32).unwrap();
    conn.execute_batch(
        "INSERT INTO sandboxes (name, backend, state, created_at)
             VALUES ('home', 'seatbelt', 'running', '2026-01-02T03:04:05.678Z');",
    )
    .unwrap();
    drop(conn);

    let lock = store.lock().unwrap();
    let migrated = store.migrate(&lock).unwrap();
    assert_eq!(migrated.from, 13);
    assert_eq!(migrated.to, schema::current());
    assert_eq!(schema::current(), 16);

    // Existing sandbox row is untouched and receives a non-empty instance_id.
    let home: SandboxName = "home".parse().unwrap();
    let rec = store.get(&home).unwrap().unwrap();
    assert_eq!(rec.state, SandboxState::Running);
    assert!(!rec.instance_id.is_empty());
    assert!(store.host_pause().unwrap().is_none());
    assert!(store.sandbox_pauses().unwrap().is_empty());

    // Documented reversal yields a database the 13-table schema accepts.
    let conn = Connection::open(&store.db).unwrap();
    conn.execute_batch(
        "ALTER TABLE sandboxes DROP COLUMN instance_id; DROP TABLE sandbox_pauses; DROP TABLE host_pause; PRAGMA user_version = 13;",
    )
    .unwrap();
    let expected13 = Connection::open_in_memory().unwrap();
    for sql in &schema::MIGRATIONS[..13] {
        expected13.execute_batch(sql).unwrap();
    }
    assert_eq!(columns(&conn).unwrap(), columns(&expected13).unwrap());
}

#[test]
fn migration_15_assigns_unique_instance_ids_to_existing_sandboxes() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    for sql in &schema::MIGRATIONS[..14] {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 14u32).unwrap();
    conn.execute_batch(
        "INSERT INTO sandboxes (name, backend, state, created_at)
             VALUES ('home', 'seatbelt', 'created', '2026-01-02T03:04:05.678Z'),
                    ('work', 'bubblewrap', 'stopped', '2026-01-02T03:04:06.678Z');",
    )
    .unwrap();
    drop(conn);

    let lock = store.lock().unwrap();
    let migrated = store.migrate(&lock).unwrap();
    assert_eq!(migrated.from, 14);
    assert_eq!(migrated.to, 16);

    let home = store.get(&"home".parse().unwrap()).unwrap().unwrap();
    let work = store.get(&"work".parse().unwrap()).unwrap().unwrap();
    assert!(!home.instance_id.is_empty());
    assert!(!work.instance_id.is_empty());
    assert_ne!(home.instance_id, work.instance_id);
}

#[test]
fn a_failed_migration_16_rolls_back_migration_15() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    for sql in &schema::MIGRATIONS[..14] {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 14u32).unwrap();
    // The schema check compares columns, so this collision occurs only at migration 16.
    conn.execute_batch(
        "INSERT INTO sandboxes (name, backend, state, created_at)
             VALUES ('work', 'bubblewrap', 'stopped', '2026-01-02T03:04:06.678Z');
         CREATE INDEX net_events_denied ON net_events (at);",
    )
    .unwrap();
    drop(conn);

    let lock = store.lock().unwrap();
    assert!(matches!(
        store.migrate(&lock),
        Err(StateError::Sqlite { source, .. }) if source.to_string().contains("net_events_denied")
    ));

    let conn = Connection::open(&store.db).unwrap();
    assert_eq!(user_version(&conn).unwrap(), 14);
    let columns: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('sandboxes') WHERE name = 'instance_id'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(columns, 0);
    let state: String = conn
        .query_row(
            "SELECT state FROM sandboxes WHERE name = 'work'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "stopped");
}

/// A database at schema 15 holding connections gains the index over the
/// refused ones, and reading a sandbox's refusals then reads that index
/// alone: not the table, and so not the connections that were allowed.
#[test]
fn migration_16_reads_refusals_from_an_index_of_the_refused_alone() {
    let (_dir, store) = store();
    let conn = Connection::open(&store.db).unwrap();
    for sql in &schema::MIGRATIONS[..15] {
        conn.execute_batch(sql).unwrap();
    }
    conn.pragma_update(None, "user_version", 15u32).unwrap();
    conn.execute_batch(
        "INSERT INTO sandboxes (name, backend, state, created_at)
             VALUES ('home', 'seatbelt', 'running', '2026-01-02T03:04:05.678Z');
         INSERT INTO net_events (at, sandbox, host, port, method, verdict, reason, bytes_up, bytes_down, duration_ms)
             VALUES ('2026-01-02T03:04:06.000Z', 'home', 'allowed.example', 443, 'CONNECT', 'allowed', NULL, 1, 1, 1),
                    ('2026-01-02T03:04:07.000Z', 'home', 'refused.example', 443, 'CONNECT', 'denied', 'not-allowed', 0, 0, 0),
                    ('2026-01-02T03:04:08.000Z', 'home', 'refused.example', 443, 'CONNECT', 'denied', 'not-allowed', 0, 0, 0);",
    )
    .unwrap();
    drop(conn);

    let lock = store.lock().unwrap();
    let migrated = store.migrate(&lock).unwrap();
    assert_eq!((migrated.from, migrated.to), (15, schema::current()));

    let home: SandboxName = "home".parse().unwrap();
    let denied = store.denied(&home).unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(
        (denied[0].host.as_str(), denied[0].count),
        ("refused.example", 2)
    );

    let conn = Connection::open(&store.db).unwrap();
    for exclude_probes in [false, true] {
        if exclude_probes {
            conn.execute_batch(
                "ATTACH ':memory:' AS probe_sources;
                 CREATE TABLE probe_sources.events (event INTEGER, sandbox TEXT, at TEXT);",
            )
            .unwrap();
        }
        let plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                netlog::denied_sql(exclude_probes)
            ))
            .unwrap()
            .query_map(["home"], |row| row.get(3))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let reads_net_events: Vec<_> = plan
            .iter()
            .filter(|step| step.contains("net_events"))
            .collect();
        assert!(
            reads_net_events
                .iter()
                .all(|step| step.contains("USING COVERING INDEX net_events_denied")),
            "{plan:?}"
        );
        assert!(!reads_net_events.is_empty(), "{plan:?}");
    }
}
