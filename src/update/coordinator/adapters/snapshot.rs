//! Linux preparation, under the cooperative per-install writer lock.
//! Ordinary commands don't all take it. A manager restart or manual writer
//! can still race us. Neither host rollback nor hostile writers are covered.
//! [`update`] is the one entry: it holds the lock over this preparation,
//! `install`, the check that the services serve, the terminal record and any
//! recovery. This implements part of proposed ADR 0093. It deliberately
//! leaves initially inactive definitions alone, so login may start them
//! later. No plugin refresh, replacement, migration or restart takes place
//! here; `install` has the next step.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::restore::Database;
use super::restore_journal::{ACTIVE, private_directory, private_file};
use super::{
    BinaryIdentity, JOURNAL_FILE, MAX_JOURNAL_BYTES, hex, identify, open_binary, open_folder,
    refuse,
};
use crate::engine::Engine;
use crate::layout::Layout;
use crate::service::writer_lock::{WriterGuard, candidate_dir};
use crate::service::{ServiceLabel, ServiceManager, systemd::Systemd};
use crate::state::{StateStore, Wait, sqlite::SqliteStateStore};
use crate::update::coordinator::{Builds, Offered, PortError, SourceRequirements, Verified};

use crate::service::systemd::UpdateUnit;

#[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
mod checkpoint;
#[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
pub use checkpoint::{checkpoint_capability, supervise};
mod install;
mod recovery;
pub mod update;

// Tests can make one copy fail part way.
#[cfg(not(test))]
use std::io::copy as copy_bytes;
#[cfg(test)]
use tests::copy_bytes;

type Inventory = BTreeMap<String, UpdateUnit>;

trait Manager {
    fn inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError>;
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError>;
    /// Puts back the definition the stop removed, exactly, and starts it.
    fn start(&self, label: &ServiceLabel, definition: &str) -> Result<(), PortError>;
}

impl Manager for Systemd {
    fn inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        self.update_inventory(layout, binary, allowed)
            .map_err(error)
    }
    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        ServiceManager::stop(self, label).map_err(error)
    }
    fn start(&self, label: &ServiceLabel, definition: &str) -> Result<(), PortError> {
        self.update_start(label, definition).map_err(error)
    }
}

fn error(e: impl std::fmt::Display) -> PortError {
    refuse(format!("host update preparation failed: {e}"))
}

fn state(layout: &Layout) -> SqliteStateStore {
    SqliteStateStore::new(layout.state_db(), layout.state_lock(), Wait::Command)
}

// Only the engine determines membership. A manager listing may narrow
// this set to installed units, never extend it. Reverse startup order
// within each sandbox, with the bridge first to stop accepting new work.
fn scope(layout: &Layout, store: &SqliteStateStore) -> Result<Vec<ServiceLabel>, PortError> {
    let engine = Engine::open(layout.clone(), Wait::Command);
    let mut labels = vec![engine.bridge_label().map_err(error)?];
    if database_present(&layout.state_db())? {
        for sandbox in store.list().map_err(error)? {
            labels.extend(
                engine
                    .service_labels(&sandbox.name)
                    .map_err(error)?
                    .into_iter()
                    .rev(),
            );
        }
    }
    Ok(labels)
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
enum Phase {
    // All running units may have been stopped, even on a manager error.
    Stopping,
    Copying,
    // Database::ALL order. A false bit denotes a confirmed absence.
    Complete { present: [bool; 3] },
    // Saved before the replacement. Either executable may be in place:
    // compare its SHA-256 with `binary` and `candidate`.
    Installing { present: [bool; 3] },
    // The candidate is in place and synced, and nothing was started. Saved
    // before it migrates `state.db`, which may be at either schema.
    Installed { present: [bool; 3] },
    // Migration success is unconfirmed. It may have committed. Nothing started.
    MigrationFailed { present: [bool; 3] },
    // The candidate said it migrated `state.db`, or there was none. SQLite
    // does not flush that commit, so a power cut may take it back. Saved
    // before the first start, and not again until the starts end: any unit
    // may have been started, and may have written to the databases.
    Migrated { present: [bool; 3] },
    // Starting stopped at `unit`, which may run, as those before it may.
    StartFailed { present: [bool; 3], unit: String },
    // Each unit that ran was seen running once. Not a health check, not a
    // finished update: the copies are still needed.
    Started { present: [bool; 3] },
    // Terminal: the new build's services were checked, and the update is
    // done. Nothing is restored from here on. Only the copies are left to
    // remove, then this journal.
    Committed,
    // Terminal: the restore put everything back and started what ran, which
    // was not yet shown to serve. Once it is, the same is left to do.
    RolledBack,
}

impl Phase {
    fn terminal(&self) -> bool {
        matches!(self, Phase::Committed | Phase::RolledBack)
    }
}

/// What the verifier accepted, as journaled before the first stop.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    source: SourceRequirements,
    // SHA-256 of the archive the provenance names, then of its executable.
    digest: String,
    executable: String,
    builds: Builds,
}

impl Binding {
    fn of(verified: &Verified) -> Result<Self, PortError> {
        if !verified.builds().newer() {
            return Err(refuse("the update is not newer than the installed build"));
        }
        if verified.executable().is_empty() {
            return Err(refuse("the update's executable is empty"));
        }
        Ok(Self {
            source: verified.source().clone(),
            digest: verified.digest_hex(),
            executable: hex(&Sha256::digest(verified.executable())),
            builds: verified.builds(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    id: String,
    data: PathBuf,
    binary: BinaryIdentity,
    binary_mode: u32,
    candidate: Binding,
    backup: PathBuf,
    units: BTreeMap<String, bool>,
    // SHA-256 by label, stored beside this journal in definitions-<id>/<label>.service.
    definitions: BTreeMap<String, String>,
    // A sorted map alone cannot reconstruct engine stop order.
    stop_order: Vec<String>,
    restoring: bool,
    phase: Phase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Point {
    Root,
    Parent,
    Journal,
    Published,
    Definition,
    DefinitionsDirectory,
    Copy,
    BackupDirectory,
    LoadJournal,
    LoadDirectory,
    RestoreFile,
    RestoreDirectory,
    // A migrated database or its log, before the update is recorded as done.
    Database,
    // A folder that copies or the journal were removed from.
    Removed,
}
type SyncFile<'a> = dyn Fn(&File, Point) -> io::Result<()> + 'a;

fn private_new(path: &Path) -> Result<File, PortError> {
    let file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(error)?;
    private_file(&file)?;
    Ok(file)
}

fn private_open(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
}

// Use the active update name so a v1 coordinator also refuses this
// transaction. Neither an old update nor an active restore may be replaced.
fn read_record(root: &Path) -> Result<Option<Transaction>, PortError> {
    load_record(root, &[ACTIVE, JOURNAL_FILE], &|file, _| file.sync_all())
}

fn load_record(
    root: &Path,
    names: &[&str],
    sync: &SyncFile<'_>,
) -> Result<Option<Transaction>, PortError> {
    let dir = open_folder(root).map_err(refuse)?;
    private_directory(&dir)?;
    for &name in names {
        let file = match private_open(&root.join(name)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(error(e)),
        };
        private_file(&file)?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        sync(&file, Point::LoadJournal).map_err(error)?;
        sync(&dir, Point::LoadDirectory).map_err(error)?;
        if name == ACTIVE || bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(refuse("active restore or oversized update journal"));
        }
        let (_, record, _): (String, Transaction, String) =
            serde_json::from_slice(&bytes).map_err(error)?;
        if encode(&record)? != bytes {
            return Err(refuse("invalid host update journal"));
        }
        return Ok(Some(record));
    }
    Ok(None)
}

fn encode(record: &Transaction) -> Result<Vec<u8>, PortError> {
    // Earlier snapshots lack the order needed to resume safely.
    let version = "enclos-snapshot-v3";
    let checksum = hex(&Sha256::digest(
        serde_json::to_vec(&(version, record)).map_err(error)?,
    ));
    serde_json::to_vec(&(version, record, checksum)).map_err(error)
}

fn still_named(path: &Path, dir: &File) -> Result<(), PortError> {
    if private_directory(dir)? != private_directory(&open_folder(path).map_err(refuse)?)? {
        return Err(refuse("update directory changed during preparation"));
    }
    Ok(())
}

// Keep the bytes out of the bounded journal. Reopen each synced name
// after publication, before allowing stop to unlink the originals.
fn save_definitions(
    root: &Path,
    dir: &File,
    record: &Transaction,
    units: &Inventory,
    sync: &SyncFile<'_>,
) -> Result<(), PortError> {
    let intent = journal_bytes(record)?;
    let folder = root.join(format!("definitions-{}", record.id));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(error)?;
    let copies = open_folder(&folder).map_err(refuse)?;
    private_directory(&copies)?;
    let mut identities = Vec::new();
    for (label, unit) in units {
        let path = folder.join(format!("{label}.service"));
        let mut file = private_new(&path)?;
        file.write_all(unit.definition.as_bytes()).map_err(error)?;
        sync(&file, Point::Definition).map_err(error)?;
        let meta = file.metadata().map_err(error)?;
        identities.push((path, label, meta.dev(), meta.ino()));
    }
    sync(&copies, Point::DefinitionsDirectory).map_err(error)?;
    sync(dir, Point::Root).map_err(error)?;
    still_named(&folder, &copies)?;
    publish(root, dir, &record.id, &intent, sync)?;
    still_named(&folder, &copies)?;
    for (path, label, dev, ino) in identities {
        let file = private_open(&path).map_err(error)?;
        private_file(&file)?;
        let meta = file.metadata().map_err(error)?;
        let mut bytes = Vec::new();
        file.take(units[label].definition.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        if (meta.dev(), meta.ino()) != (dev, ino)
            || hex(&Sha256::digest(&bytes)) != record.definitions[label]
        {
            return Err(refuse("service definition backup changed"));
        }
    }
    Ok(())
}

fn journal_bytes(record: &Transaction) -> Result<Vec<u8>, PortError> {
    let bytes = encode(record)?;
    // Before stopping, reserve room for the longest later phase: a
    // StartFailed naming the longest label.
    let room = 64 + record.units.keys().map(String::len).max().unwrap_or(0) as u64;
    if bytes.len() as u64 + room > MAX_JOURNAL_BYTES
        && record.phase == Phase::Stopping
        && !record.restoring
        || bytes.len() as u64 > MAX_JOURNAL_BYTES
    {
        return Err(refuse("host update journal too large"));
    }
    Ok(bytes)
}

fn publish(
    root: &Path,
    dir: &File,
    id: &str,
    bytes: &[u8],
    sync: &SyncFile<'_>,
) -> Result<(), PortError> {
    still_named(root, dir)?;
    let stage = root.join(format!(".snapshot-{id}.new"));
    let mut file = private_new(&stage)?;
    file.write_all(bytes).map_err(error)?;
    sync(&file, Point::Journal).map_err(error)?;
    still_named(root, dir)?;
    fs::rename(stage, root.join(JOURNAL_FILE)).map_err(error)?;
    sync(dir, Point::Published).map_err(error)?;
    still_named(root, dir)
}

/// The update turn: the writer lock, held by whoever has a copy, and the
/// recovery folder it is in.
#[derive(Clone)]
struct Turn {
    guard: Rc<WriterGuard>,
    data: PathBuf,
    root: PathBuf,
}

impl Turn {
    /// Takes the turn without waiting, in the recovery folder, made here
    /// when missing.
    fn take(layout: &Layout, sync: &SyncFile<'_>) -> Result<Self, PortError> {
        let data = layout.data().canonicalize().map_err(error)?;
        let root = candidate_dir(&data);
        match fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(error(e)),
        }
        let guard = Rc::new(WriterGuard::acquire(&root).map_err(error)?);
        let dir = open_folder(&root).map_err(refuse)?;
        private_directory(&dir)?;
        sync(&dir, Point::Root).map_err(error)?;
        sync(&open_folder(&data).map_err(refuse)?, Point::Parent).map_err(error)?;
        Ok(Self { guard, data, root })
    }
}

/// Holds the update turn and the exact verified bytes for the next step,
/// `install`, with the transaction as it was last saved. Dropping it leaves
/// the transaction on disk and blocks another attempt.
#[must_use]
struct Prepared {
    guard: Rc<WriterGuard>,
    verified: Verified,
    layout: Layout,
    root: PathBuf,
    dir: File,
    // In the order they were stopped.
    labels: Vec<ServiceLabel>,
    record: Transaction,
}

#[cfg(test)]
impl Prepared {
    fn verified(&self) -> &Verified {
        &self.verified
    }
}

/// [`prepare_in_turn`] in a turn of its own, with nothing to check before
/// the first stop.
#[cfg(test)]
fn prepare(
    layout: &Layout,
    binary: &Path,
    manager: &dyn Manager,
    verify: impl FnOnce() -> Result<Verified, PortError>,
    sync: impl Fn(&File, Point) -> io::Result<()>,
) -> Result<Prepared, PortError> {
    let turn = Turn::take(layout, &sync)?;
    prepare_in_turn(turn, layout, binary, manager, verify, |_, _| Ok(()), &sync)
}

/// For the installed executable at `binary`, before its replacement: checks
/// the candidate, then asks `ready` about the candidate and the services
/// that run. Until both agree nothing is recorded or stopped.
fn prepare_in_turn(
    turn: Turn,
    layout: &Layout,
    binary: &Path,
    manager: &dyn Manager,
    verify: impl FnOnce() -> Result<Verified, PortError>,
    ready: impl FnOnce(&Verified, &[ServiceLabel]) -> Result<(), PortError>,
    sync: &SyncFile<'_>,
) -> Result<Prepared, PortError> {
    let Turn { guard, data, root } = turn;
    let dir = open_folder(&root).map_err(refuse)?;
    private_directory(&dir)?;
    if read_record(&root)?.is_some() {
        return Err(refuse("host update requires recovery"));
    }
    let verified = verify()?;
    let candidate = Binding::of(&verified)?;
    let identity = identify(binary)?;
    let binary_mode = fs::metadata(binary).map_err(error)?.permissions().mode() & 0o7777;
    if !binary.is_absolute()
        || identity.size == 0
        || binary_mode & 0o100 == 0
        || binary_mode & 0o7022 != 0
    {
        return Err(refuse("invalid installed executable"));
    }
    for db in Database::ALL {
        preflight_database(&data.join(db.file_name()))?;
    }
    let store = state(layout);
    let (labels, units) = {
        let _lock = store.lock().map_err(error)?;
        let labels = scope(layout, &store)?;
        let units = manager.inventory(layout, binary, &labels)?;
        if units.is_empty()
            || units
                .keys()
                .any(|name| !labels.iter().any(|l| l.as_str() == name))
        {
            return Err(refuse("empty or unknown service inventory"));
        }
        (labels, units)
    };
    let running: Vec<_> = labels
        .iter()
        .filter(|l| units.get(l.as_str()).is_some_and(|unit| unit.running))
        .cloned()
        .collect();
    #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
    checkpoint::check_running(&running)?;
    ready(&verified, &running)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(error)?;
    let id = hex(&nonce);
    let mut record = Transaction {
        backup: root.join(format!("backup-{id}")),
        id,
        data,
        binary: identity,
        binary_mode,
        candidate,
        units: units
            .iter()
            .map(|(label, unit)| (label.clone(), unit.running))
            .collect(),
        definitions: units
            .iter()
            .map(|(label, unit)| {
                (
                    label.clone(),
                    hex(&Sha256::digest(unit.definition.as_bytes())),
                )
            })
            .collect(),
        stop_order: labels
            .iter()
            .filter(|l| units.contains_key(l.as_str()))
            .map(ToString::to_string)
            .collect(),
        restoring: false,
        phase: Phase::Stopping,
    };
    save_definitions(&root, &dir, &record, &units, sync)?;
    // Shutdown may itself take the state lock.
    let mut expected = units;
    let confirm = |expected: &Inventory| -> Result<(), PortError> {
        if manager.inventory(layout, binary, &labels)? != *expected {
            return Err(refuse("service inventory changed or stop unconfirmed"));
        }
        Ok(())
    };
    for label in &labels {
        if expected
            .get(label.as_str())
            .is_some_and(|unit| unit.running)
        {
            confirm(&expected)?;
            manager.stop(label)?;
            expected.remove(label.as_str());
            confirm(&expected)?;
            #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
            if running.first() == Some(label) {
                checkpoint::unit(checkpoint::Case::Stop, &record, label)?;
            }
            #[cfg(feature = "test-update-stop-marker")]
            observe_partial_stop(&record, label, &running);
        }
    }
    let _lock = store.lock().map_err(error)?;
    confirm(&expected)?;
    if scope(layout, &store)? != labels {
        return Err(refuse("sandbox inventory changed"));
    }
    record.phase = Phase::Copying;
    publish(&root, &dir, &record.id, &journal_bytes(&record)?, sync)?;
    let present = copy_all(&record, sync)?;
    sync(&dir, Point::Root).map_err(error)?;
    confirm(&expected)?;
    record.phase = Phase::Complete { present };
    publish(&root, &dir, &record.id, &journal_bytes(&record)?, sync)?;
    Ok(Prepared {
        guard,
        verified,
        layout: layout.clone(),
        root,
        dir,
        labels,
        record,
    })
}

// Observation only. No pause, acknowledgement or proof of process exit.
// A missing or unwritable stderr must not turn a stop into an update error.
#[cfg(feature = "test-update-stop-marker")]
fn observe_partial_stop(record: &Transaction, label: &ServiceLabel, running: &[ServiceLabel]) {
    if record.phase != Phase::Stopping
        || running.len() < 2
        || &running[0] != label
        || std::env::var("ENCLOS_TEST_UPDATE_MARKER").as_deref() != Ok("stop-confirmed:1")
    {
        return;
    }
    let saved = running.iter().map(ServiceLabel::as_str).collect::<Vec<_>>();
    let line = format!(
        "enclos-test-update stop-confirmed ordinal=1 label={label} running={} transaction={} pid={} instrumentation=test-update-stop-marker\n",
        saved.join(","),
        record.id,
        std::process::id()
    );
    let _ = io::stderr().lock().write_all(line.as_bytes());
}

fn present(path: &Path) -> Result<bool, PortError> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.is_file() && m.nlink() == 1 && m.uid() == rustix::process::geteuid().as_raw() =>
        {
            Ok(true)
        }
        Ok(_) => Err(refuse(format!("unsafe database file {}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(error(e)),
    }
}

// rusqlite's optional backup feature is not enabled. Get a self-contained
// main file through SQLite itself. TRUNCATE must finish, then BEGIN IMMEDIATE
// excludes writers (including checkpoints with new frames). Check again
// under that reservation for commits in the gap. In rollback mode SQLite
// recovers any hot journal on open and reserves the only writer as well.
// Keep every reservation and raw descriptor until all copies are complete:
// closing a second descriptor can release SQLite's POSIX locks.
struct Reserved {
    _db: Connection,
    source: File,
}

fn sidecars(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    })
}

fn database_present(path: &Path) -> Result<bool, PortError> {
    let exists = present(path)?;
    for side in sidecars(path) {
        if present(&side)? && !exists {
            return Err(refuse("database missing beside SQLite sidecar"));
        }
    }
    Ok(exists)
}

// Read the current SQLite view, including committed WAL frames, without
// checkpointing or reserving a writer. SQLite may create empty WAL or
// shared-memory sidecars, and this read can delay rollback-mode writers. A hot
// rollback journal cannot be recovered read-only and may be refused. This
// early check cannot rule out later races, busy databases, insufficient space,
// or copy, sync or journal failures. The post-stop reservation and copy check
// remain.
fn preflight_database(path: &Path) -> Result<(), PortError> {
    if !database_present(path)? {
        return Ok(());
    }
    // SQLite treats an empty file as a new database.
    if fs::metadata(path).map_err(error)?.len() == 0 {
        return Err(refuse("empty SQLite database"));
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(error)?;
    let result: String = db
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(error)?;
    if result != "ok" {
        return Err(refuse("SQLite database failed integrity check"));
    }
    Ok(())
}

fn reserve(path: &Path) -> Result<Option<Reserved>, PortError> {
    if !database_present(path)? {
        return Ok(None);
    }
    let source = private_open(path).map_err(error)?;
    if source.metadata().map_err(error)?.len() == 0 {
        return Err(refuse("empty SQLite database"));
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(error)?;
    let result = db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(error)?;
    if !matches!(result, (0, 0, 0) | (0, -1, -1)) {
        return Err(refuse("SQLite checkpoint incomplete"));
    }
    db.execute_batch("BEGIN IMMEDIATE").map_err(error)?;
    let [wal, _, _] = sidecars(path);
    if present(&wal)? && fs::metadata(wal).map_err(error)?.len() != 0 {
        return Err(refuse("SQLite log changed during checkpoint"));
    }
    Ok(Some(Reserved { _db: db, source }))
}

fn copy_all(record: &Transaction, sync: &SyncFile<'_>) -> Result<[bool; 3], PortError> {
    let folder = &record.backup;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(folder)
        .map_err(error)?;
    let dir = open_folder(folder).map_err(refuse)?;
    private_directory(&dir)?;
    let exe = folder.join("enclos");
    let mut target = private_new(&exe)?;
    let (mut binary, _) = open_binary(&record.binary.path)?;
    #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
    checkpoint::begin_copy(record, &mut binary, &mut target)?;
    copy_bytes(&mut binary, &mut target).map_err(error)?;
    sync(&target, Point::Copy).map_err(error)?;
    if identify(&exe)?.sha256 != record.binary.sha256
        || identify(&record.binary.path)? != record.binary
    {
        return Err(refuse("installed executable changed during snapshot"));
    }
    let mut reserved = Vec::new();
    for db in Database::ALL {
        reserved.push(reserve(&record.data.join(db.file_name()))?);
    }
    let mut presence = [false; 3];
    for (i, db) in Database::ALL.into_iter().enumerate() {
        let path = folder.join(db.file_name());
        if let Some(reservation) = &mut reserved[i] {
            let mut out = private_new(&path)?;
            copy_bytes(&mut reservation.source, &mut out).map_err(error)?;
            // Close the checker before syncing. A WAL-mode open can
            // create temporary sidecars even for an integrity check.
            let check = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(error)?;
            let result: String = check
                .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                .map_err(error)?;
            check.close().map_err(|(_, e)| error(e))?;
            if result != "ok"
                || present(&path.with_extension("db-wal"))?
                || present(&path.with_extension("db-shm"))?
                || present(&path.with_extension("db-journal"))?
            {
                return Err(refuse("SQLite snapshot failed integrity check"));
            }
            sync(&out, Point::Copy).map_err(error)?;
            presence[i] = true;
        } else if database_present(&record.data.join(db.file_name()))? {
            return Err(refuse("database appeared during snapshot"));
        }
    }
    sync(&dir, Point::BackupDirectory).map_err(error)?;
    still_named(folder, &dir)?;
    Ok(presence)
}

#[cfg(test)]
mod tests;
