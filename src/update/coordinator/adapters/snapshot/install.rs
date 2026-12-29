//! Installs the candidate a [`Prepared`] holds, has it migrate `state.db`
//! and starts what ran before.
//!
//! This process is the old binary, so it migrates nothing and opens no
//! database once the new binary is in place. It runs the installed binary's
//! `enclos init`, the step the release notes give a person after an install:
//! services refuse an older `state.db`, and only `init` upgrades one. The
//! new services bring `app.db` and `probe-sources.db` up to date as they
//! open them. `init` also does what it does for a person, and a restore
//! must know it: it adds an audit entry, creates enclos folders that are
//! missing, and names a default backend in a `config.toml` that is missing
//! or still holds `init`'s own placeholder. The copies hold none of these.
//!
//! One step of [`super::update`], not an update by itself:
//!
//! - **No recovery here.** Failure can leave some services stopped. The
//!   journal and copies remain, and [`super::update`] runs
//!   [`super::recovery`] in the same turn. [`Started`] does not authorize
//!   removing the copies: only a journal in a terminal phase does.
//! - **Writers are not guaranteed quiescent.** A database that no longer
//!   equals its copy refuses the install, but nothing here keeps every
//!   writer away throughout: another command can still run.

use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::layout::Os;
use crate::lifecycle::bounded::output_within;

/// The most one saved definition holds, as when it was captured.
const MAX_DEFINITION_BYTES: u64 = 64 * 1024;

/// How long the installed binary may take to migrate. Generous, to end only
/// one that hangs; not measured on a large database or a slow disk.
pub(super) const MIGRATION_LIMIT: Duration = Duration::from_secs(10 * 60);

/// What the installed binary needs of this process's environment to ask the
/// user's service manager.
const MANAGER_VARS: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

/// The new binary is installed and each service that ran was seen running
/// once. The transaction stays on disk, unfinished, and the update turn is
/// held until this is dropped.
#[must_use]
pub(super) struct Started {
    _guard: Rc<WriterGuard>,
}

/// Runs `enclos init` of the program at `binary` on the install `layout`
/// names. It takes the state lock, which the caller must not hold, and
/// exits 0 only once its migration is committed.
pub(super) fn migrate_with(
    binary: &Path,
    layout: &Layout,
    limit: Duration,
) -> Result<(), PortError> {
    run_installed(binary, layout, &["init"], &[], limit).map_err(|why| {
        refuse(format!(
            "the installed enclos did not migrate state.db: {why}"
        ))
    })
}

/// Asks the program at `binary` whether each of `running` serves, and goes
/// on serving for `steady` without a restart, within `wait`
/// (`enclos update-health`). The installed program answers for its own
/// services and databases, which this one may not be able to read. One
/// without the command, or that does not answer, has not said yes.
pub(super) fn serves_with(
    binary: &Path,
    layout: &Layout,
    running: &[ServiceLabel],
    wait: Duration,
    steady: Duration,
) -> Result<(), PortError> {
    let seconds = |d: Duration| d.as_secs().to_string();
    let (wait_arg, steady_arg) = (seconds(wait), seconds(steady));
    let mut args = vec![
        "update-health",
        "--wait",
        &wait_arg,
        "--steady",
        &steady_arg,
    ];
    for label in running {
        args.extend(["--unit", label.as_str()]);
    }
    let env: Vec<_> = MANAGER_VARS
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), std::env::var(name).ok()?)))
        .collect();
    // Past its own limits, for one that hangs.
    let limit = wait + steady + Duration::from_secs(60);
    run_installed(binary, layout, &args, &env, limit)
        .map_err(|why| refuse(format!("the services were not shown to serve: {why}")))
}

/// Runs the program at `binary` with `args` on the install `layout` names,
/// with nothing else of this process's environment but `extra`.
fn run_installed(
    binary: &Path,
    layout: &Layout,
    args: &[&str],
    extra: &[(String, String)],
    limit: Duration,
) -> Result<(), String> {
    let mut env = layout.env();
    env.push(("HOME".into(), layout.user_home().display().to_string()));
    // `init` creates an install where it finds none, so one that would look
    // elsewhere (a path that is not UTF-8) must not run.
    let set = |name: &str| env.iter().find(|(n, _)| n == name).map(|(_, v)| v.into());
    let found = Layout::resolve(Os::current(), set).map_err(|e| e.to_string())?;
    if (found.data(), found.config()) != (layout.data(), layout.config()) {
        return Err("it would not find this install".into());
    }
    let what = format!("{} {}", binary.display(), args[0]);
    let mut command = Command::new(binary);
    command
        .arg("--text")
        .args(args)
        .env_clear()
        .envs(env)
        .envs(extra.iter().cloned());
    let out = output_within(&mut command, limit).map_err(|e| format!("{what}: {e}"))?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{what} ended with {}: {}", out.status, said.trim()));
    }
    Ok(())
}

pub(super) fn install_with(
    prepared: Prepared,
    manager: &dyn Manager,
    install: impl FnOnce(&Path, &Verified) -> Result<(), PortError>,
    migrate: impl FnOnce(&Path, &Layout) -> Result<(), PortError>,
    sync: impl Fn(&File, Point) -> io::Result<()>,
) -> Result<Started, PortError> {
    let Prepared {
        guard,
        verified,
        layout,
        root,
        dir,
        labels,
        mut record,
    } = prepared;
    let Phase::Complete { present } = record.phase else {
        return Err(refuse("the snapshot is not complete"));
    };
    still_named(&root, &dir)?;
    // Reading syncs what it finds, so this phase is durable from here on.
    match read_record(&root)? {
        Some(saved) if encode(&saved)? == encode(&record)? => (),
        _ => return Err(refuse("the update journal is not this snapshot's")),
    }
    if Binding::of(&verified)? != record.candidate {
        return Err(refuse("the update is not the one the journal names"));
    }
    let definitions = saved_definitions(&root, &record)?;
    let binary = record.binary.path.clone();
    let save = |record: &Transaction| {
        let bytes = journal_bytes(record)?;
        publish(&root, &dir, &record.id, &bytes, &sync)
    };
    let confirm = |record: &Transaction, started: &BTreeSet<&str>| {
        let units = manager.inventory(&layout, &binary, &labels)?;
        check_services(record, &units, started)
    };

    // A failure, with what kept it from being recorded, if anything did.
    let recorded = |record: &Transaction, failure: PortError| match save(record) {
        Ok(()) => failure,
        Err(e) => refuse(format!("{failure}; recording this failed too: {e}")),
    };

    {
        let _lock = state(&layout).lock().map_err(error)?;
        confirm(&record, &BTreeSet::new())?;
        check_snapshot(&record, present)?;
        let mode = fs::symlink_metadata(&binary).map_err(error)?.mode() & 0o7777;
        if identify(&binary)? != record.binary || mode != record.binary_mode {
            return Err(refuse("the installed executable changed since its copy"));
        }
        record.phase = Phase::Installing { present };
        save(&record)?;
        install(&binary, &verified)?;
        if identify(&binary)?.sha256 != record.candidate.executable {
            return Err(refuse("the installed executable is not the update's"));
        }
        #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
        checkpoint::replaced(&record)?;
        record.phase = Phase::Installed { present };
        save(&record)?;
    }

    // Without a `state.db`, `init` would make one that a restore, which
    // knows it as absent, would have to remove.
    let [state_db, ..] = present;
    if state_db {
        confirm(&record, &BTreeSet::new())?;
        if let Err(failure) = migrate(&binary, &layout) {
            record.phase = Phase::MigrationFailed { present };
            return Err(recorded(&record, failure));
        }
    }
    record.phase = Phase::Migrated { present };
    save(&record)?;

    // The reverse of the stops: each sandbox's services in their startup
    // order, and the bridge, which accepts new work, last.
    let mut started = BTreeSet::new();
    for label in labels.iter().rev() {
        if record.units.get(label.as_str()) != Some(&true) {
            continue;
        }
        started.insert(label.as_str());
        if let Err(failure) = manager
            .start(label, &definitions[label.as_str()])
            .and_then(|()| confirm(&record, &started))
        {
            record.phase = Phase::StartFailed {
                present,
                unit: label.to_string(),
            };
            return Err(recorded(&record, failure));
        }
        #[cfg(all(feature = "test-update-checkpoints", debug_assertions))]
        if started.len() == 1 {
            checkpoint::unit(checkpoint::Case::Start, &record, label)?;
        }
    }
    record.phase = Phase::Started { present };
    save(&record)?;
    Ok(Started { _guard: guard })
}

/// The definitions saved before the stops, each with its journaled digest.
fn saved_definitions(
    root: &Path,
    record: &Transaction,
) -> Result<BTreeMap<String, String>, PortError> {
    let folder = root.join(format!("definitions-{}", record.id));
    private_directory(&open_folder(&folder).map_err(refuse)?)?;
    let mut definitions = BTreeMap::new();
    for (label, digest) in &record.definitions {
        let file = private_open(&folder.join(format!("{label}.service"))).map_err(error)?;
        private_file(&file)?;
        let mut text = String::new();
        file.take(MAX_DEFINITION_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(error)?;
        if hex(&Sha256::digest(text.as_bytes())) != *digest {
            return Err(refuse("service definition backup changed"));
        }
        definitions.insert(label.clone(), text);
    }
    Ok(definitions)
}

/// What ran is running again when in `started`, and gone otherwise. What
/// did not run is as it was. Nothing else is installed.
pub(super) fn check_services(
    record: &Transaction,
    units: &Inventory,
    started: &BTreeSet<&str>,
) -> Result<(), PortError> {
    let expected: BTreeMap<&str, (bool, String)> = record
        .units
        .iter()
        .filter(|(label, ran)| !**ran || started.contains(label.as_str()))
        .map(|(label, ran)| (label.as_str(), (*ran, record.definitions[label].clone())))
        .collect();
    let found: BTreeMap<&str, (bool, String)> = units
        .iter()
        .map(|(label, unit)| {
            let digest = hex(&Sha256::digest(unit.definition.as_bytes()));
            (label.as_str(), (unit.running, digest))
        })
        .collect();
    if found != expected {
        return Err(refuse("services are not as the update left them"));
    }
    Ok(())
}

/// The copies are checked before installation. Raw reads are safe here as
/// this process has no transaction open (see [`Reserved`]).
pub(super) fn check_snapshot(record: &Transaction, copied: [bool; 3]) -> Result<(), PortError> {
    let folder = &record.backup;
    private_directory(&open_folder(folder).map_err(refuse)?)?;
    let copy = |name: &str| -> Result<String, PortError> {
        let path = folder.join(name);
        private_file(&private_open(&path).map_err(error)?)?;
        Ok(identify(&path)?.sha256)
    };
    if copy("enclos")? != record.binary.sha256 {
        return Err(refuse("the copy of the installed executable changed"));
    }
    for (db, copied) in Database::ALL.into_iter().zip(copied) {
        let live = record.data.join(db.file_name());
        if database_present(&live)? != copied || present(&folder.join(db.file_name()))? != copied {
            return Err(refuse(format!("{db} or its copy appeared or is missing")));
        }
        if !copied {
            continue;
        }
        let [wal, _, journal] = sidecars(&live);
        for side in [wal, journal] {
            if present(&side)? && fs::metadata(side).map_err(error)?.len() != 0 {
                return Err(refuse(format!("{db} was written to after its copy")));
            }
        }
        if identify(&live)?.sha256 != copy(db.file_name())? {
            return Err(refuse(format!("{db} or its copy changed")));
        }
    }
    Ok(())
}
