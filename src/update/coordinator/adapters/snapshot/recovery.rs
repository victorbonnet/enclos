//! Linux recovery of a snapshot transaction, never an install authorization.
//! The legacy coordinator's Record uses the same filename but lacks copies,
//! presence bits and original running state, so cannot authorize this path.
//! The caller supplies the installation path independently of both journals.
//! As in preparation, cooperative writers must stay out until FilesRestored.
//! Neither this lock nor an inventory proves exclusion across a process gap.
//! Manual writers, old binaries, login restarts and host rollback remain risks.
//! Through Complete, recovery preserves later database commits. At Installing,
//! divergent data stops recovery unless the candidate is in place.
//! Otherwise, from Installing until FilesRestored, rollback restores
//! the saved databases and removes any absent at snapshot time.
//! After FilesRestored, retries leave all databases alone. A successful
//! outcome leaves both journals and all copies: [`super::update`], the only caller,
//! records the end and removes them. A transaction already recorded as ended
//! is refused here, so a finished update is never rolled back.

use super::super::restore::{
    ChannelPlugin, RestoreFiles, RestoreJournal, RestoreOutcome, RestorePhase, RestorePlan,
    RestorePorts, RestoreRecord, RestoreServices, go_on,
};
use super::super::restore_journal::RestoreJournalFile;
use super::*;
use std::collections::BTreeSet;

fn error(e: impl std::fmt::Display) -> PortError {
    refuse(format!("host update recovery failed: {e}"))
}

pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn source_valid(source: &SourceRequirements) -> bool {
    if *source == Offered::Dev.source() {
        return true;
    }
    let Some(tag) = source.reference.strip_prefix("refs/tags/v") else {
        return false;
    };
    let parts: Vec<_> = tag.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| p.parse::<u64>().is_ok_and(|n| n.to_string() == *p))
        && *source == Offered::Release(format!("v{tag}")).source()
}

fn validate(
    t: &Transaction,
    data: &Path,
    installed: &Path,
    root: &Path,
) -> Result<BinaryIdentity, PortError> {
    if !digest(&t.id)
        || t.id == "0".repeat(64)
        || !digest(&t.candidate.digest)
        || !digest(&t.candidate.executable)
        || !t.candidate.builds.newer()
        || !source_valid(&t.candidate.source)
        || t.data != data
        || t.backup != root.join(format!("backup-{}", t.id))
        || !installed.is_absolute()
        || t.binary.path != installed
        || t.binary.size == 0
        || !digest(&t.binary.sha256)
        || t.binary_mode & !0o755 != 0
        || t.binary_mode & 0o100 == 0
        || t.units.is_empty()
        || !t.units.keys().eq(t.definitions.keys())
        || matches!(&t.phase, Phase::StartFailed { unit, .. } if t.units.get(unit) != Some(&true))
        || matches!(
            t.phase,
            Phase::MigrationFailed {
                present: [false, ..]
            }
        )
    {
        return Err(refuse("invalid update identity, saved units or executable"));
    }
    let live = identify(installed)?;
    let mode = fs::symlink_metadata(installed).map_err(error)?.mode() & 0o7777;
    let same_original = live.size == t.binary.size && live.sha256 == t.binary.sha256;
    let original = same_original && mode == t.binary_mode;
    let restored = live.sha256 == t.binary.sha256 && mode == t.binary_mode;
    let candidate = live.sha256 == t.candidate.executable;
    // only the saved content and mode identify the expected old executable.
    let expected = match t.phase {
        Phase::Stopping | Phase::Copying => original,
        Phase::Complete { .. } => original || t.restoring && restored,
        Phase::Installing { .. } => original || candidate || t.restoring && restored,
        Phase::Installed { .. }
        | Phase::MigrationFailed { .. }
        | Phase::Migrated { .. }
        | Phase::StartFailed { .. }
        | Phase::Started { .. } => candidate || t.restoring && restored,
        Phase::Committed | Phase::RolledBack => false,
    };
    if !expected {
        return Err(refuse("unexpected installed executable"));
    }
    Ok(live)
}

pub(super) trait RecoveryManager: Manager {
    fn reload(&self) -> Result<(), PortError>;
    fn stop_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError>;
}

impl RecoveryManager for Systemd {
    fn reload(&self) -> Result<(), PortError> {
        self.update_reload().map_err(error)
    }

    fn stop_inventory(
        &self,
        layout: &Layout,
        binary: &Path,
        allowed: &[ServiceLabel],
    ) -> Result<Inventory, PortError> {
        self.update_stop_inventory(layout, binary, allowed)
            .map_err(error)
    }
}

struct Services<'a> {
    layout: &'a Layout,
    transaction: &'a Transaction,
    manager: &'a dyn RecoveryManager,
    labels: Vec<ServiceLabel>,
    saved: BTreeMap<String, String>,
}

impl<'a> Services<'a> {
    fn open(
        layout: &'a Layout,
        transaction: &'a Transaction,
        manager: &'a dyn RecoveryManager,
        root: &Path,
    ) -> Result<Self, PortError> {
        let t = transaction;
        let folder = root.join(format!("definitions-{}", t.id));
        private_directory(&open_folder(&folder).map_err(refuse)?)?;
        let order = &t.stop_order;
        if order.len() != t.units.len()
            || !order
                .iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .eq(t.units.keys())
        {
            return Err(refuse("invalid saved unit order"));
        }
        let mut labels = Vec::new();
        let mut saved = BTreeMap::new();
        let mut remaining = 16 * 1024 * 1024u64;
        for name in order {
            let label =
                ServiceLabel::parse(name).ok_or_else(|| refuse("invalid saved service label"))?;
            let file = private_open(&folder.join(format!("{name}.service"))).map_err(error)?;
            private_file(&file)?;
            let mut text = String::new();
            file.take(remaining.min(65536) + 1)
                .read_to_string(&mut text)
                .map_err(error)?;
            if text.len() as u64 > remaining.min(65536)
                || hex(&Sha256::digest(text.as_bytes())) != t.definitions[name]
            {
                return Err(refuse("invalid saved service definition"));
            }
            remaining -= text.len() as u64;
            Systemd::validate_saved_unit(layout, &t.binary.path, &label, &text).map_err(error)?;
            saved.insert(name.clone(), text);
            labels.push(label);
        }
        Ok(Self {
            layout,
            transaction,
            manager,
            labels,
            saved,
        })
    }

    fn inventory(&self) -> Result<Inventory, PortError> {
        self.checked(self.manager.inventory(
            self.layout,
            &self.transaction.binary.path,
            &self.labels,
        )?)
    }

    fn stop_inventory(&self) -> Result<Inventory, PortError> {
        self.checked(self.manager.stop_inventory(
            self.layout,
            &self.transaction.binary.path,
            &self.labels,
        )?)
    }

    fn checked(&self, units: Inventory) -> Result<Inventory, PortError> {
        let t = self.transaction;
        if units.iter().any(|(name, u)| {
            t.definitions.get(name) != Some(&hex(&Sha256::digest(u.definition.as_bytes())))
        }) || t
            .units
            .iter()
            .any(|(name, running)| !running && units.get(name).is_none_or(|u| u.running))
        {
            return Err(refuse(
                "unexpected service definition or initially inactive unit changed",
            ));
        }
        Ok(units)
    }
}

impl RestoreServices for Services<'_> {
    fn confirm_running(&self) -> Result<(), PortError> {
        let units = self.inventory()?;
        if self
            .transaction
            .units
            .iter()
            .any(|(name, running)| units.get(name).is_none_or(|u| u.running != *running))
        {
            return Err(refuse("pre-update running set not restored"));
        }
        Ok(())
    }

    fn stop(&self, label: &ServiceLabel) -> Result<(), PortError> {
        if self.stop_inventory()?.contains_key(label.as_str()) {
            self.manager.stop(label)?;
            if self.stop_inventory()?.contains_key(label.as_str()) {
                return Err(refuse("service removal unconfirmed"));
            }
        }
        Ok(())
    }
    fn is_running(&self, label: &ServiceLabel) -> Result<bool, PortError> {
        Ok(self
            .inventory()?
            .get(label.as_str())
            .is_some_and(|u| u.running))
    }
    fn start(&self, label: &ServiceLabel) -> Result<(), PortError> {
        // A failed start may have left a validated, inactive definition.
        // Remove it before the manager's no-replace publication.
        if let Some(unit) = self.inventory()?.get(label.as_str()) {
            if unit.running {
                return Ok(());
            }
            self.manager.stop(label)?;
            if self.inventory()?.contains_key(label.as_str()) {
                return Err(refuse("inactive service removal unconfirmed"));
            }
        }
        self.manager.start(label, &self.saved[label.as_str()])?;
        if !self.is_running(label)? {
            return Err(refuse("service restart unconfirmed"));
        }
        Ok(())
    }
}

#[cfg(test)]
fn run(
    layout: &Layout,
    installed: &Path,
    manager: &dyn RecoveryManager,
    sync: &SyncFile<'_>,
) -> Result<RestoreOutcome, PortError> {
    recover_with(layout, installed, manager, sync, |_| {})
}

/// [`recover_in_turn`] in a turn of its own.
#[cfg(test)]
fn recover_with(
    layout: &Layout,
    installed: &Path,
    manager: &dyn RecoveryManager,
    sync: &SyncFile<'_>,
    configure: impl FnOnce(&RestoreJournalFile),
) -> Result<RestoreOutcome, PortError> {
    let data = layout.data().canonicalize().map_err(error)?;
    let root = candidate_dir(&data);
    let guard = Rc::new(WriterGuard::acquire(&root).map_err(error)?);
    let turn = Turn { guard, data, root };
    recover_in_turn(&turn, layout, installed, manager, sync, configure)
}

/// Restores the unfinished transaction on disk, in the turn the caller
/// holds. Progress is durable: an interrupted or failed restore goes on from
/// it, and what is recorded as restored is not written again.
pub(super) fn recover_in_turn(
    turn: &Turn,
    layout: &Layout,
    installed: &Path,
    manager: &dyn RecoveryManager,
    sync: &SyncFile<'_>,
    configure: impl FnOnce(&RestoreJournalFile),
) -> Result<RestoreOutcome, PortError> {
    let Turn { data, root, .. } = turn;
    let load = || {
        load_record(root, &[JOURNAL_FILE], sync)?.ok_or_else(|| refuse("no snapshot transaction"))
    };
    let mut t = load()?;
    let live = validate(&t, data, installed, root)?;
    let restoring = t.restoring;
    t.restoring = false;
    // Bind even the presence bits and definition hashes, not just the labels.
    let identity = Sha256::digest(encode(&t)?).into();
    let services = Services::open(layout, &t, manager, root)?;
    let presence = match t.phase {
        // `validate` refused these already.
        Phase::Committed | Phase::RolledBack => {
            return Err(refuse("the update already ended"));
        }
        // Started records an observation only: the services were not yet
        // shown to serve, so it is rolled back like the phases before it.
        Phase::Complete { present }
        | Phase::Installing { present }
        | Phase::Installed { present }
        | Phase::MigrationFailed { present }
        | Phase::Migrated { present }
        | Phase::StartFailed { present, .. }
        | Phase::Started { present } => Some(present),
        Phase::Stopping | Phase::Copying => None,
    };
    let running: Vec<_> = services
        .labels
        .iter()
        .filter(|l| t.units[l.as_str()])
        .cloned()
        .collect();
    let plan = RestorePlan {
        started: if presence.is_some() {
            running.clone()
        } else {
            vec![]
        },
        pre_start: running.into_iter().rev().collect(),
        copies_complete: presence.is_some(),
        // This snapshot performs no plugin refresh and records no plugin copies.
        channel_plugins: vec![],
    };
    let journal = RestoreJournalFile::open(root, identity, &plan)?;
    configure(&journal);
    let phase = match journal.load()? {
        Some(record) if restoring || record.phase == RestorePhase::Stopping => record.phase,
        None if !restoring => {
            journal.save(&RestoreRecord::new(&plan, RestorePhase::Stopping))?;
            RestorePhase::Stopping
        }
        _ => return Err(refuse("missing or inconsistent restore progress")),
    };
    if phase >= RestorePhase::FilesRestored && live.sha256 != t.binary.sha256 {
        return Err(refuse(
            "restored executable does not match the saved identity",
        ));
    }
    // Persist independent evidence before the first effect. A failed
    // publication can leave either side visible. Never skip the fresh load.
    let mut expected = load()?;
    if expected.restoring != restoring {
        return Err(refuse("restore intent changed"));
    }
    expected.restoring = false;
    if encode(&expected)? != encode(&t)? {
        return Err(refuse("update transaction changed"));
    }
    if !restoring {
        expected.restoring = true;
        let dir = open_folder(root).map_err(refuse)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(error)?;
        publish(root, &dir, &hex(&nonce), &journal_bytes(&expected)?, sync)?;
        if encode(&load()?)? != encode(&expected)? {
            return Err(refuse("restore intent not confirmed"));
        }
    }
    if phase < RestorePhase::Restored {
        // A previous stop may have removed the file but missed its reload.
        // Refresh only after confirming both journals and saved definitions.
        // Still reject any missing fragment the manager continues to list.
        manager.reload()?;
        if phase <= RestorePhase::RestoringFiles && !plan.started.is_empty() {
            services.stop_inventory()?;
        } else {
            services.inventory()?;
        }
    }
    let files = Files {
        services: &services,
        presence,
        sync,
    };
    Ok(go_on(
        &plan,
        phase,
        &RestorePorts {
            journal: &journal,
            files: &files,
            services: &services,
        },
    ))
}

struct Files<'a> {
    services: &'a Services<'a>,
    presence: Option<[bool; 3]>,
    sync: &'a SyncFile<'a>,
}

fn remove(path: &Path) -> Result<(), PortError> {
    if present(path)? {
        fs::remove_file(path).map_err(error)?;
    }
    Ok(())
}

impl Files<'_> {
    fn replace(
        &self,
        source: &Path,
        target: &Path,
        mode: u32,
        binary: bool,
    ) -> Result<(), PortError> {
        let mut input = private_open(source).map_err(error)?;
        private_file(&input)?;
        let parent = target
            .parent()
            .ok_or_else(|| refuse("missing restore directory"))?;
        let dir = open_folder(parent).map_err(refuse)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(error)?;
        let stage = parent.join(format!(".restore-{}", hex(&nonce)));
        let mut out = private_new(&stage)?;
        let result = (|| {
            let size = io::copy(&mut input, &mut out).map_err(error)?;
            if size == 0 || size != input.metadata().map_err(error)?.len() {
                return Err(refuse("short restore copy"));
            }
            if binary {
                if identify(&stage)?.sha256 != self.services.transaction.binary.sha256 {
                    return Err(refuse("wrong executable backup"));
                }
                out.set_permissions(fs::Permissions::from_mode(mode))
                    .map_err(error)?;
            } else {
                // Check the staged copy. Opening the snapshot itself in WAL
                // mode could change the evidence by creating sidecars.
                let check = Connection::open_with_flags(
                    &stage,
                    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )
                .map_err(error)?;
                let result: String = check
                    .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                    .map_err(error)?;
                check.close().map_err(|(_, e)| error(e))?;
                if result != "ok" {
                    return Err(refuse("invalid SQLite backup"));
                }
                for side in sidecars(&stage) {
                    if present(&side)? {
                        return Err(refuse("unexpected staged SQLite log"));
                    }
                }
            }
            (self.sync)(&out, Point::RestoreFile).map_err(error)?;
            #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
            if binary {
                checkpoint::restored_stage(self.services.transaction, source, &stage, target)?;
            }
            // Keep the live database and its logs together until the
            // replacement has passed integrity checking and file sync.
            if !binary {
                for side in sidecars(target) {
                    remove(&side)?;
                }
            }
            fs::rename(&stage, target).map_err(error)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&stage);
        }
        result?;
        (self.sync)(&dir, Point::RestoreDirectory).map_err(error)
    }
}

impl RestoreFiles for Files<'_> {
    fn begin(&self) -> Result<Option<crate::state::StateLock>, PortError> {
        let lock = state(self.services.layout).lock().map_err(error)?;
        let t = self.services.transaction;
        if self.services.inventory()?.values().any(|u| u.running) {
            return Err(refuse("services no longer quiescent"));
        }
        private_directory(&open_folder(&t.backup).map_err(refuse)?)?;
        let exe = t.backup.join("enclos");
        private_file(&private_open(&exe).map_err(error)?)?;
        let old = identify(&exe)?;
        if old.sha256 != t.binary.sha256 || old.size != t.binary.size {
            return Err(refuse("invalid saved binary"));
        }
        for (db, existed) in Database::ALL
            .into_iter()
            .zip(self.presence.ok_or_else(|| refuse("copies incomplete"))?)
        {
            let copy = t.backup.join(db.file_name());
            if present(&copy)? != existed {
                return Err(refuse("snapshot disagrees with presence marker"));
            }
            if existed {
                private_file(&private_open(&copy).map_err(error)?)?;
            }
            for side in sidecars(&copy) {
                if present(&side)? {
                    return Err(refuse("unexpected snapshot sidecar"));
                }
            }
            let live = t.data.join(db.file_name());
            if matches!(t.phase, Phase::Complete { .. }) {
                if !database_present(&live)? && existed {
                    return Err(refuse(format!("{db} disappeared after its snapshot")));
                }
            } else {
                present(&live)?;
                for side in sidecars(&live) {
                    present(&side)?;
                }
            }
        }
        // The original identity means the rename never happened. Another
        // copy of the old program is ambiguous, including after a retry.
        // Neither authorizes discarding divergent databases.
        if let Phase::Installing { present } = t.phase {
            let live = identify(&t.binary.path)?;
            if live.sha256 == t.binary.sha256 {
                let why = if live == t.binary {
                    "original executable still installed"
                } else {
                    "cannot confirm replacement from another copy of the original executable"
                };
                install::check_snapshot(t, present).map_err(|e| refuse(format!("{why}: {e}")))?;
            } else if live.sha256 != t.candidate.executable {
                return Err(refuse("unexpected executable during installation recovery"));
            }
        }
        Ok(Some(lock))
    }
    fn databases_first(&self) -> bool {
        // At Installing the journal alone cannot prove replacement. Keep
        // the candidate visible across retries until every DB is synced.
        matches!(self.services.transaction.phase, Phase::Installing { .. })
    }
    fn restore_binary(&self) -> Result<(), PortError> {
        let t = self.services.transaction;
        self.replace(
            &t.backup.join("enclos"),
            &t.binary.path,
            t.binary_mode,
            true,
        )
    }
    fn restore_database(&self, db: Database) -> Result<(), PortError> {
        let t = self.services.transaction;
        // At Complete the updater has neither installed nor migrated. Once
        // Installing is recorded, another command may use the replacement
        // even if its acknowledgement was lost before recording Installed.
        if matches!(t.phase, Phase::Complete { .. }) {
            return Ok(());
        }
        let path = t.data.join(db.file_name());
        let index = Database::ALL
            .iter()
            .position(|d| *d == db)
            .expect("known database");
        if self.presence.ok_or_else(|| refuse("copies incomplete"))?[index] {
            self.replace(&t.backup.join(db.file_name()), &path, 0o600, false)
        } else {
            for side in sidecars(&path) {
                remove(&side)?;
            }
            remove(&path)?;
            (self.sync)(
                &open_folder(&t.data).map_err(refuse)?,
                Point::RestoreDirectory,
            )
            .map_err(error)
        }
    }
    fn restore_channel_plugin(&self, _: &ChannelPlugin) -> Result<(), PortError> {
        Err(refuse("this snapshot has no plugin backups"))
    }
}

#[cfg(test)]
mod tests;
