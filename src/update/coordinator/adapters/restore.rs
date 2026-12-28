//! Restore executor for ADR 0093 (proposed): after a failed host update, put
//! the host back from the copies the update made and start again what ran.
//!
//! # Order
//!
//! [`restore`] (first run) and [`resume`] (after an interruption) take these
//! steps, each phase written to the [`RestoreJournal`] before the first effect
//! of the next one:
//!
//! 1. [`RestorePhase::Stopping`]: stop every service the attempted update
//!    started ([`RestorePlan::started`]).
//! 2. [`RestorePhase::RestoringFiles`]: skip all files unless the copies
//!    are complete ([`RestorePlan::copies_complete`]). Recover the binary
//!    and each [`Database`] in the order specified by [`RestoreFiles`], then
//!    put back each refreshed [`ChannelPlugin`]. The snapshot adapter
//!    preserves live databases at `Complete` and restores their original
//!    contents or absence from `Installing` onward. Its preflight refuses
//!    missing originals at `Complete` and divergent data at `Installing`
//!    unless the live executable proves the candidate was installed.
//! 3. [`RestorePhase::FilesRestored`]: written once every file is back. Only
//!    then does anything start: each pre-start service
//!    ([`RestorePlan::pre_start`], the services that ran before the update)
//!    that does not run yet.
//! 4. [`RestorePhase::Restored`]: final; a later run does nothing.
//!
//! # Repeating
//!
//! The copies are never moved or written: [`RestoreFiles`] has no operation
//! that could, and each of its restores copies from them again. So until the
//! journal holds [`RestorePhase::FilesRestored`] a resumed run repeats every
//! file restore from the copies, whatever an interruption left half written.
//! From [`RestorePhase::FilesRestored`] on, the databases may hold new work
//! from the services started again, so no file is ever written again and a
//! resumed run only starts the pre-start services that do not run.
//!
//! A port or journal write that fails ends the run with
//! [`RestoreOutcome::Incomplete`], naming the last confirmed phase.
//! After a failed save either phase may be visible. Only a fresh validated,
//! re-synced load decides where to resume.
//!
//! # Boundary
//!
//! The public generic entries remain disabled outside tests. Linux snapshot
//! recovery enters the executor with validated, locked evidence. Integration must
//! hold the same-user update lock, exclude cooperating writers until
//! FilesRestored is durable, and supply durable file restores. A snapshot of
//! running services cannot establish that no writer ran during a gap.
//! Tests model these conditions with fake files and services. The file-backed
//! journal lives in [`super::restore_journal`]. The first call to [`restore`]
//! may create a new restore record, so integration must use [`resume`] whenever
//! its independent update evidence says a restore has already begun; a missing
//! record on that recovery path is a refusal, never permission to start over.
//! A new restore attempt needs a fresh identity, independent of the candidate
//! digest.
//!
//! This executor does not remove restore copies or journal records, verify
//! that started services remain healthy, or report a failure to a person.
//! `super::snapshot::update` does those for `enclos update`. No macOS
//! behavior is claimed.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::sandbox::is_short_name;
use crate::service::ServiceLabel;
use crate::update::coordinator::PortError;

/// One of the install's databases the update copied before migrating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Database {
    /// `state.db`.
    State,
    /// `probe-sources.db`.
    ProbeSources,
    /// `app.db`.
    App,
}

impl Database {
    /// Every database, in the order a restore puts them back.
    pub const ALL: [Database; 3] = [Database::State, Database::ProbeSources, Database::App];

    /// The database's file name in the install's home.
    pub fn file_name(self) -> &'static str {
        match self {
            Database::State => "state.db",
            Database::ProbeSources => "probe-sources.db",
            Database::App => "app.db",
        }
    }
}

impl fmt::Display for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.file_name())
    }
}

/// The channel plugin of one agent in one sandbox, whose old copy the update
/// kept before refreshing it. Both names follow the sandbox naming rule
/// ([`is_short_name`]); a plan or journal naming anything else is refused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelPlugin {
    pub sandbox: String,
    pub agent: String,
}

impl fmt::Display for ChannelPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.sandbox, self.agent)
    }
}

/// What a restore puts back, from the update's own journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    /// Services the attempted update started, stopped first.
    pub started: Vec<ServiceLabel>,
    /// Services that ran before the update began: exactly the set started
    /// again, and only once every file is back.
    pub pre_start: Vec<ServiceLabel>,
    /// Whether the update's journal said the copies of the binary and the
    /// databases were complete. When false, no file is put back.
    pub copies_complete: bool,
    /// Agents whose channel plugin the update refreshed, put back from their
    /// copies. Empty unless `copies_complete`.
    pub channel_plugins: Vec<ChannelPlugin>,
}

/// How far a restore got, as its journal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePhase {
    /// Written before the first stop: some started services may be stopped.
    Stopping,
    /// Every started service was stopped; files may be partly put back.
    RestoringFiles,
    /// Every file is back. Files are never written again from here.
    FilesRestored,
    /// Every pre-start service was started or found running. Final.
    Restored,
}

impl fmt::Display for RestorePhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RestorePhase::Stopping => "stopping",
            RestorePhase::RestoringFiles => "restoring_files",
            RestorePhase::FilesRestored => "files_restored",
            RestorePhase::Restored => "restored",
        })
    }
}

/// The restore's durable record: its plan and the phase it reached. A
/// record with a field this executor does not know fails to deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRecord {
    pub started: Vec<String>,
    pub pre_start: Vec<String>,
    pub copies_complete: bool,
    pub channel_plugins: Vec<ChannelPlugin>,
    pub phase: RestorePhase,
}

impl RestoreRecord {
    pub(super) fn new(plan: &RestorePlan, phase: RestorePhase) -> RestoreRecord {
        let names =
            |labels: &[ServiceLabel]| labels.iter().map(|l| l.as_str().to_owned()).collect();
        RestoreRecord {
            started: names(&plan.started),
            pre_start: names(&plan.pre_start),
            copies_complete: plan.copies_complete,
            channel_plugins: plan.channel_plugins.clone(),
            phase,
        }
    }

    fn plan(&self) -> Result<RestorePlan, String> {
        let labels = |names: &[String]| {
            names
                .iter()
                .map(|n| {
                    ServiceLabel::parse(n).ok_or_else(|| format!("{n:?} is not a service label"))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let plan = RestorePlan {
            started: labels(&self.started)?,
            pre_start: labels(&self.pre_start)?,
            copies_complete: self.copies_complete,
            channel_plugins: self.channel_plugins.clone(),
        };
        check(&plan)?;
        Ok(plan)
    }
}

/// Keeps the restore's [`RestoreRecord`] across interruptions.
///
/// Save must sync the complete file, atomically replace and sync the directory.
/// A failure may leave either record visible. Load must validate identity and
/// bytes and sync the opened file and directory before returning a record.
pub trait RestoreJournal {
    fn load(&self) -> Result<Option<RestoreRecord>, PortError>;
    fn save(&self, record: &RestoreRecord) -> Result<(), PortError>;
}

/// Puts the install's files back from the copies the update made.
///
/// Each replacement reads its copy, never moves or changes it, replaces
/// the installed file whole, and returns only after syncing the data
/// and all affected directories, including log removals. Each
/// must be safe to repeat any number of times, also after an interruption
/// left the installed file half written. A database restore also removes
/// the log beside the file, which belongs to the newer database.
pub trait RestoreFiles {
    /// Hold the state lock over all replacements, never over service calls.
    fn begin(&self) -> Result<Option<crate::state::StateLock>, PortError> {
        Ok(None)
    }
    /// Keep the candidate in place until the databases are back when
    /// its presence is the only evidence that installation took effect.
    fn databases_first(&self) -> bool {
        false
    }
    fn restore_binary(&self) -> Result<(), PortError>;
    /// Preserve later commits if installation never started. Otherwise
    /// restore the saved database or remove one absent at snapshot time.
    fn restore_database(&self, database: Database) -> Result<(), PortError>;
    fn restore_channel_plugin(&self, plugin: &ChannelPlugin) -> Result<(), PortError>;
}

/// The three operations a restore needs from the service manager.
///
/// `stop` must be harmless on a service that does not run.
pub trait RestoreServices {
    fn confirm_running(&self) -> Result<(), PortError> {
        Ok(())
    }
    fn stop(&self, service: &ServiceLabel) -> Result<(), PortError>;
    fn is_running(&self, service: &ServiceLabel) -> Result<bool, PortError>;
    fn start(&self, service: &ServiceLabel) -> Result<(), PortError>;
}

/// The capabilities injected into [`restore`] and [`resume`].
pub struct RestorePorts<'a> {
    pub journal: &'a dyn RestoreJournal,
    pub files: &'a dyn RestoreFiles,
    pub services: &'a dyn RestoreServices,
}

/// Result of one restore run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Every file is back and every pre-start service runs.
    Restored,
    /// No file restore or service operation was attempted.
    Refused(RestoreRefusal),
    /// The run stopped at `step`. `phase` is the last confirmed phase.
    Incomplete {
        phase: RestorePhase,
        step: RestoreStep,
        error: String,
    },
}

/// Why a run refused to proceed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreRefusal {
    #[error("restore requires continuous writer exclusion")]
    WritersNotExcluded,
    #[error("restore journal could not be read: {reason}")]
    JournalUnreadable { reason: String },
    #[error("restore journal could not be written: {reason}")]
    JournalUnwritable { reason: String },
    #[error("restore journal cannot be acted on: {reason}")]
    JournalInvalid { reason: String },
    #[error("no restore is journaled")]
    NothingJournaled,
    #[error("restore plan cannot be acted on: {reason}")]
    PlanInvalid { reason: String },
    #[error("restore journal is for another plan")]
    PlanMismatch,
}

/// The step at which a run stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreStep {
    /// Writing the journal's next phase.
    Record(RestorePhase),
    StopStarted(ServiceLabel),
    /// Locking and checking before the first file is put back.
    PrepareFiles,
    Binary,
    Database(Database),
    ChannelPlugin(ChannelPlugin),
    /// Reading whether a pre-start service runs.
    CheckPreStart(ServiceLabel),
    StartPreStart(ServiceLabel),
    ConfirmRunning,
}

impl fmt::Display for RestoreStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestoreStep::Record(phase) => write!(f, "record {phase}"),
            RestoreStep::StopStarted(s) => write!(f, "stop started service {s}"),
            RestoreStep::PrepareFiles => f.write_str("prepare file restore"),
            RestoreStep::Binary => f.write_str("restore binary"),
            RestoreStep::Database(d) => write!(f, "restore database {d}"),
            RestoreStep::ChannelPlugin(p) => write!(f, "restore channel plugin {p}"),
            RestoreStep::CheckPreStart(s) => write!(f, "check pre-start service {s}"),
            RestoreStep::ConfirmRunning => f.write_str("confirm restored services"),
            RestoreStep::StartPreStart(s) => write!(f, "start pre-start service {s}"),
        }
    }
}

pub(super) fn check(plan: &RestorePlan) -> Result<(), String> {
    fn unique<T: Ord + fmt::Display>(what: &str, items: &[T]) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        match items.iter().find(|i| !seen.insert(*i)) {
            Some(i) => Err(format!("{what} {i} is named twice")),
            None => Ok(()),
        }
    }
    unique("started service", &plan.started)?;
    unique("pre-start service", &plan.pre_start)?;
    unique("channel plugin", &plan.channel_plugins)?;
    if let Some(p) = plan
        .channel_plugins
        .iter()
        .find(|p| !is_short_name(&p.sandbox) || !is_short_name(&p.agent))
    {
        return Err(format!(
            "channel plugin {p:?} does not name a valid sandbox and agent"
        ));
    }
    if !plan.copies_complete && !plan.channel_plugins.is_empty() {
        return Err("channel plugins are named but the copies were not complete".into());
    }
    Ok(())
}

/// Begins a new restore attempt of `plan`, or goes on with it when a journal
/// holds that plan. Integration must use [`resume`] when independent update
/// evidence says this restore attempt already began; `restore` treats a
/// missing journal as a new attempt. Refuses a plan the journal does not hold
/// when it holds another, and an unreadable journal.
pub fn restore(plan: &RestorePlan, ports: RestorePorts<'_>) -> RestoreOutcome {
    if let Err(reason) = check(plan) {
        return RestoreOutcome::Refused(RestoreRefusal::PlanInvalid { reason });
    }
    match journaled(&ports) {
        Err(refusal) => RestoreOutcome::Refused(refusal),
        Ok(Some((held, phase))) if held == *plan => go_on(&held, phase, &ports),
        Ok(Some(_)) => RestoreOutcome::Refused(RestoreRefusal::PlanMismatch),
        Ok(None) => {
            let begun = RestoreRecord::new(plan, RestorePhase::Stopping);
            if let Err(e) = ports.journal.save(&begun) {
                return RestoreOutcome::Refused(RestoreRefusal::JournalUnwritable {
                    reason: e.what,
                });
            }
            go_on(plan, RestorePhase::Stopping, &ports)
        }
    }
}

/// Goes on with the restore the journal holds, from its phase. Refuses, with
/// nothing changed, when the journal holds none or cannot be read.
pub fn resume(ports: RestorePorts<'_>) -> RestoreOutcome {
    match journaled(&ports) {
        Err(refusal) => RestoreOutcome::Refused(refusal),
        Ok(None) => RestoreOutcome::Refused(RestoreRefusal::NothingJournaled),
        Ok(Some((plan, phase))) => go_on(&plan, phase, &ports),
    }
}

fn journaled(
    ports: &RestorePorts<'_>,
) -> Result<Option<(RestorePlan, RestorePhase)>, RestoreRefusal> {
    // Only the simulated host currently provides continuous writer exclusion.
    if !cfg!(test) {
        return Err(RestoreRefusal::WritersNotExcluded);
    }
    let record = ports
        .journal
        .load()
        .map_err(|e| RestoreRefusal::JournalUnreadable { reason: e.what })?;
    record
        .map(|r| {
            r.plan()
                .map(|plan| (plan, r.phase))
                .map_err(|reason| RestoreRefusal::JournalInvalid { reason })
        })
        .transpose()
}

/// A run in progress: the plan, the phase its journal holds and the ports.
struct Run<'a, 'p> {
    plan: &'a RestorePlan,
    phase: RestorePhase,
    ports: &'a RestorePorts<'p>,
}

impl Run<'_, '_> {
    fn effect<T>(
        &self,
        step: impl FnOnce() -> RestoreStep,
        r: Result<T, PortError>,
    ) -> Result<T, RestoreOutcome> {
        r.map_err(|e| RestoreOutcome::Incomplete {
            phase: self.phase,
            step: step(),
            error: e.what,
        })
    }

    fn advance(&mut self, next: RestorePhase) -> Result<(), RestoreOutcome> {
        let saved = self
            .ports
            .journal
            .save(&RestoreRecord::new(self.plan, next));
        self.effect(|| RestoreStep::Record(next), saved)?;
        self.phase = next;
        Ok(())
    }

    fn stop_started(&mut self) -> Result<(), RestoreOutcome> {
        for s in &self.plan.started {
            self.effect(
                || RestoreStep::StopStarted(s.clone()),
                self.ports.services.stop(s),
            )?;
        }
        if self.phase == RestorePhase::Stopping {
            self.advance(RestorePhase::RestoringFiles)?;
        }
        Ok(())
    }

    fn restore_files(&mut self) -> Result<(), RestoreOutcome> {
        let _lock;
        if self.plan.copies_complete {
            let files = self.ports.files;
            _lock = self.effect(|| RestoreStep::PrepareFiles, files.begin())?;
            let databases_first = files.databases_first();
            if !databases_first {
                self.effect(|| RestoreStep::Binary, files.restore_binary())?;
            }
            for d in Database::ALL {
                self.effect(|| RestoreStep::Database(d), files.restore_database(d))?;
            }
            if databases_first {
                self.effect(|| RestoreStep::Binary, files.restore_binary())?;
            }
            for p in &self.plan.channel_plugins {
                self.effect(
                    || RestoreStep::ChannelPlugin(p.clone()),
                    files.restore_channel_plugin(p),
                )?;
            }
        }
        self.advance(RestorePhase::FilesRestored)
    }

    fn start_pre_start(&mut self) -> Result<(), RestoreOutcome> {
        let services = self.ports.services;
        for s in &self.plan.pre_start {
            let running = self.effect(
                || RestoreStep::CheckPreStart(s.clone()),
                services.is_running(s),
            )?;
            if !running {
                self.effect(|| RestoreStep::StartPreStart(s.clone()), services.start(s))?;
            }
        }
        self.effect(|| RestoreStep::ConfirmRunning, services.confirm_running())?;
        self.advance(RestorePhase::Restored)
    }
}

pub(super) fn go_on(
    plan: &RestorePlan,
    phase: RestorePhase,
    ports: &RestorePorts<'_>,
) -> RestoreOutcome {
    let mut run = Run { plan, phase, ports };
    let steps = (|| {
        if run.phase <= RestorePhase::RestoringFiles {
            // A crash can leave unit definitions available to login, or a
            // cooperative manager may start one again before recovery resumes.
            // Re-stop the saved running set before every file-restore attempt.
            run.stop_started()?;
        }
        if run.phase == RestorePhase::RestoringFiles {
            run.restore_files()?;
        }
        if run.phase == RestorePhase::FilesRestored {
            run.start_pre_start()?;
        }
        Ok(())
    })();
    match steps {
        Ok(()) => RestoreOutcome::Restored,
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    const OLD_BINARY: &[u8] = b"enclos 0.7.0";
    const NEW_BINARY: &[u8] = b"enclos 0.8.0";
    const TORN: &[u8] = b"half written";

    fn label(text: &str) -> ServiceLabel {
        ServiceLabel::parse(text).unwrap()
    }

    fn bridge() -> ServiceLabel {
        label("enclos.home.bridge")
    }

    fn work_proxy() -> ServiceLabel {
        label("enclos.home.work.proxy")
    }

    fn work_runtime() -> ServiceLabel {
        label("enclos.home.work.hermes")
    }

    /// The update's own service: never stopped or started by a restore.
    fn update_service() -> ServiceLabel {
        label("enclos.home.update")
    }

    /// The proxy of a sandbox that was stopped before the update.
    fn idle_proxy() -> ServiceLabel {
        label("enclos.home.idle.proxy")
    }

    /// The services that ran before the update began.
    fn pre_start() -> Vec<ServiceLabel> {
        vec![bridge(), work_proxy(), work_runtime()]
    }

    fn coder() -> ChannelPlugin {
        ChannelPlugin {
            sandbox: "work".into(),
            agent: "coder".into(),
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct DbFile {
        file: Vec<u8>,
        /// The log beside the database.
        log: Option<Vec<u8>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Files {
        binary: Vec<u8>,
        databases: BTreeMap<Database, DbFile>,
        channel_plugins: BTreeMap<ChannelPlugin, Vec<u8>>,
    }

    /// The files as the update copied them: every database through SQLite,
    /// so with no log beside it.
    fn copied() -> Files {
        let db = |d: Database| DbFile {
            file: format!("{d} v7").into_bytes(),
            log: None,
        };
        Files {
            binary: OLD_BINARY.to_vec(),
            databases: Database::ALL.into_iter().map(|d| (d, db(d))).collect(),
            channel_plugins: [(coder(), b"coder plugin 0.7".to_vec())].into(),
        }
    }

    /// An in-memory host: installed files, their copies, running services and
    /// the restore journal, kept as JSON. Fails the named effect once.
    struct Host {
        copies: Files,
        live: RefCell<Files>,
        running: RefCell<BTreeSet<ServiceLabel>>,
        journal: RefCell<Option<String>>,
        unreadable: Cell<bool>,
        fail: RefCell<Option<String>>,
        effects: RefCell<Vec<String>>,
    }

    impl Host {
        /// The host after step 3: every service but the update's stopped,
        /// the copies complete and the installed files still the old ones.
        fn stopped() -> Host {
            Host {
                copies: copied(),
                live: RefCell::new(copied()),
                running: RefCell::new([update_service()].into()),
                journal: RefCell::new(None),
                unreadable: Cell::new(false),
                fail: RefCell::new(None),
                effects: RefCell::new(Vec::new()),
            }
        }

        /// Step 5 done: the new binary is in place and the databases migrated.
        fn installed() -> Host {
            let host = Host::stopped();
            {
                let mut live = host.live.borrow_mut();
                live.binary = NEW_BINARY.to_vec();
                for (d, db) in live.databases.iter_mut() {
                    *db = DbFile {
                        file: format!("{d} v8").into_bytes(),
                        log: Some(format!("{d} v8 log").into_bytes()),
                    };
                }
            }
            host
        }

        /// Failed in step 6: the bridge and the work sandbox's proxy started,
        /// the coder's channel plugin refreshed, its runtime failed to start.
        fn restarting() -> Host {
            let host = Host::installed();
            host.live
                .borrow_mut()
                .channel_plugins
                .insert(coder(), b"coder plugin 0.8".to_vec());
            host.running.borrow_mut().extend([bridge(), work_proxy()]);
            host
        }

        fn ports(&self) -> RestorePorts<'_> {
            RestorePorts {
                journal: self,
                files: self,
                services: self,
            }
        }

        fn fail_once(&self, effect: &str) {
            *self.fail.borrow_mut() = Some(effect.to_owned());
        }

        fn failing(&self, effect: &str) -> bool {
            let mut fail = self.fail.borrow_mut();
            let hit = fail.as_deref() == Some(effect);
            if hit {
                *fail = None;
            }
            hit
        }

        fn attempt(&self, effect: String, torn: impl FnOnce()) -> Result<(), PortError> {
            if self.failing(&effect) {
                torn();
                return Err(PortError {
                    what: format!("{effect}: injected failure"),
                });
            }
            self.effects.borrow_mut().push(effect);
            Ok(())
        }

        fn take_effects(&self) -> Vec<String> {
            self.effects.take()
        }

        fn record(&self) -> Option<RestoreRecord> {
            self.journal
                .borrow()
                .as_deref()
                .map(|json| serde_json::from_str(json).unwrap())
        }

        fn phase(&self) -> Option<RestorePhase> {
            self.record().map(|r| r.phase)
        }

        fn running(&self) -> BTreeSet<ServiceLabel> {
            self.running.borrow().clone()
        }
    }

    impl RestoreJournal for Host {
        fn load(&self) -> Result<Option<RestoreRecord>, PortError> {
            if self.unreadable.get() {
                return Err(PortError {
                    what: "journal unreadable".into(),
                });
            }
            self.journal
                .borrow()
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| PortError {
                    what: format!("journal does not parse: {e}"),
                })
        }

        fn save(&self, record: &RestoreRecord) -> Result<(), PortError> {
            self.attempt(format!("save {}", record.phase), || {})?;
            *self.journal.borrow_mut() = Some(serde_json::to_string(record).unwrap());
            Ok(())
        }
    }

    impl RestoreFiles for Host {
        fn restore_binary(&self) -> Result<(), PortError> {
            self.attempt("restore binary".into(), || {
                self.live.borrow_mut().binary = TORN.to_vec();
            })?;
            self.live.borrow_mut().binary = self.copies.binary.clone();
            Ok(())
        }

        fn restore_database(&self, database: Database) -> Result<(), PortError> {
            let torn = || {
                let mut live = self.live.borrow_mut();
                live.databases.get_mut(&database).unwrap().file = TORN.to_vec();
            };
            self.attempt(format!("restore {database}"), torn)?;
            let copy = self.copies.databases[&database].clone();
            self.live.borrow_mut().databases.insert(database, copy);
            Ok(())
        }

        fn restore_channel_plugin(&self, plugin: &ChannelPlugin) -> Result<(), PortError> {
            let copy = self
                .copies
                .channel_plugins
                .get(plugin)
                .cloned()
                .ok_or(PortError {
                    what: format!("no copy of channel plugin {plugin}"),
                })?;
            self.attempt(format!("restore channel plugin {plugin}"), || {
                self.live
                    .borrow_mut()
                    .channel_plugins
                    .insert(plugin.clone(), TORN.to_vec());
            })?;
            self.live
                .borrow_mut()
                .channel_plugins
                .insert(plugin.clone(), copy);
            Ok(())
        }
    }

    impl RestoreServices for Host {
        fn stop(&self, service: &ServiceLabel) -> Result<(), PortError> {
            self.attempt(format!("stop {service}"), || {})?;
            self.running.borrow_mut().remove(service);
            Ok(())
        }

        fn is_running(&self, service: &ServiceLabel) -> Result<bool, PortError> {
            if self.failing(&format!("check {service}")) {
                return Err(PortError {
                    what: format!("check {service}: injected failure"),
                });
            }
            Ok(self.running.borrow().contains(service))
        }

        fn start(&self, service: &ServiceLabel) -> Result<(), PortError> {
            self.attempt(format!("start {service}"), || {})?;
            self.running.borrow_mut().insert(service.clone());
            Ok(())
        }
    }

    fn plan(started: Vec<ServiceLabel>, channel_plugins: Vec<ChannelPlugin>) -> RestorePlan {
        RestorePlan {
            started,
            pre_start: pre_start(),
            copies_complete: true,
            channel_plugins,
        }
    }

    /// The plan of a failure in step 6 ([`Host::restarting`]).
    fn restarting_plan() -> RestorePlan {
        plan(vec![bridge(), work_proxy()], vec![coder()])
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    const FILE_RESTORES: [&str; 4] = [
        "restore binary",
        "restore state.db",
        "restore probe-sources.db",
        "restore app.db",
    ];

    const STARTS: [&str; 3] = [
        "start enclos.home.bridge",
        "start enclos.home.work.proxy",
        "start enclos.home.work.hermes",
    ];

    /// Binary, all three databases (without the newer log) and every channel
    /// plugin are the copies; exactly the pre-start services and the
    /// update's own run; the copies are as the update made them.
    fn assert_restored(host: &Host) {
        let live = host.live.borrow();
        assert_eq!(live.binary, OLD_BINARY, "binary");
        for d in Database::ALL {
            assert_eq!(live.databases[&d], copied().databases[&d], "{d}");
        }
        assert_eq!(
            live.channel_plugins,
            copied().channel_plugins,
            "channel plugins"
        );
        let mut expected: BTreeSet<_> = pre_start().into_iter().collect();
        expected.insert(update_service());
        assert_eq!(host.running(), expected, "running services");
        assert!(!host.running().contains(&idle_proxy()));
        assert_eq!(host.copies, copied(), "copies kept");
        assert_eq!(host.phase(), Some(RestorePhase::Restored));
    }

    #[test]
    fn a_failure_after_the_services_stop_restores_the_files_then_starts_what_ran() {
        let host = Host::stopped();
        assert_eq!(
            restore(&plan(vec![], vec![]), host.ports()),
            RestoreOutcome::Restored
        );
        let mut expected = strings(&["save stopping", "save restoring_files"]);
        expected.extend(strings(&FILE_RESTORES));
        expected.push("save files_restored".into());
        expected.extend(strings(&STARTS));
        expected.push("save restored".into());
        assert_eq!(host.take_effects(), expected);
        assert_restored(&host);
    }

    #[test]
    fn a_failure_before_the_copies_were_complete_touches_no_file() {
        let host = Host::stopped();
        let original_log = Some(b"state.db v7 log".to_vec());
        host.live
            .borrow_mut()
            .databases
            .get_mut(&Database::State)
            .unwrap()
            .log = original_log.clone();
        let untouched = host.live.borrow().clone();
        let incomplete = RestorePlan {
            copies_complete: false,
            ..plan(vec![], vec![])
        };

        assert_eq!(restore(&incomplete, host.ports()), RestoreOutcome::Restored);
        let effects = host.take_effects();
        assert!(
            effects.iter().all(|e| !e.starts_with("restore")),
            "{effects:?}"
        );
        assert_eq!(
            *host.live.borrow(),
            untouched,
            "originals untouched, their log kept"
        );
        assert!(
            host.running()
                .is_superset(&pre_start().into_iter().collect())
        );
        assert_eq!(host.phase(), Some(RestorePhase::Restored));

        let host = Host::stopped();
        let with_plugins = RestorePlan {
            copies_complete: false,
            ..plan(vec![], vec![coder()])
        };
        assert!(matches!(
            restore(&with_plugins, host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::PlanInvalid { .. })
        ));
        assert!(host.take_effects().is_empty());
        assert_eq!(host.record(), None);
    }

    #[test]
    fn a_failure_after_the_binary_install_puts_back_the_old_binary_and_databases() {
        let host = Host::installed();
        assert_eq!(
            restore(&plan(vec![], vec![]), host.ports()),
            RestoreOutcome::Restored
        );
        assert_restored(&host);
    }

    #[test]
    fn a_failure_during_the_update_restart_stops_what_it_started_before_any_file() {
        let host = Host::restarting();
        assert_eq!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Restored
        );
        let mut expected = strings(&[
            "save stopping",
            "stop enclos.home.bridge",
            "stop enclos.home.work.proxy",
            "save restoring_files",
        ]);
        expected.extend(strings(&FILE_RESTORES));
        expected.push("restore channel plugin work/coder".into());
        expected.push("save files_restored".into());
        expected.extend(strings(&STARTS));
        expected.push("save restored".into());
        assert_eq!(host.take_effects(), expected);
        assert_restored(&host);
    }

    #[test]
    fn a_restore_interrupted_while_stopping_touches_no_file_and_resumes() {
        let host = Host::restarting();
        host.fail_once("stop enclos.home.work.proxy");
        let outcome = restore(&restarting_plan(), host.ports());
        assert!(
            matches!(
                &outcome,
                RestoreOutcome::Incomplete { phase: RestorePhase::Stopping, step: RestoreStep::StopStarted(s), error }
                    if *s == work_proxy() && error.contains("injected")
            ),
            "{outcome:?}"
        );
        assert_eq!(
            host.live.borrow().binary,
            NEW_BINARY,
            "no file before every stop"
        );
        assert_eq!(host.phase(), Some(RestorePhase::Stopping));
        host.take_effects();

        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        let effects = host.take_effects();
        assert_eq!(
            effects[..3],
            strings(&[
                "stop enclos.home.bridge",
                "stop enclos.home.work.proxy",
                "save restoring_files"
            ])
        );
        assert_restored(&host);
    }

    #[test]
    fn a_restore_interrupted_among_its_files_repeats_them_from_the_copies() {
        let host = Host::restarting();
        host.fail_once("restore app.db");
        let outcome = restore(&restarting_plan(), host.ports());
        assert_eq!(
            outcome,
            RestoreOutcome::Incomplete {
                phase: RestorePhase::RestoringFiles,
                step: RestoreStep::Database(Database::App),
                error: "restore app.db: injected failure".into(),
            }
        );
        {
            let live = host.live.borrow();
            assert_eq!(live.binary, OLD_BINARY);
            assert_eq!(live.databases[&Database::App].file, TORN);
            assert_eq!(live.channel_plugins[&coder()], b"coder plugin 0.8");
        }
        assert_eq!(
            host.running(),
            [update_service()].into(),
            "nothing started yet"
        );
        assert_eq!(host.phase(), Some(RestorePhase::RestoringFiles));
        assert_eq!(host.copies, copied());
        host.take_effects();

        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        let mut expected = strings(&["stop enclos.home.bridge", "stop enclos.home.work.proxy"]);
        expected.extend(strings(&FILE_RESTORES));
        expected.push("restore channel plugin work/coder".into());
        expected.push("save files_restored".into());
        expected.extend(strings(&STARTS));
        expected.push("save restored".into());
        assert_eq!(
            host.take_effects(),
            expected,
            "re-stop before repeating file restoration"
        );
        assert_restored(&host);
    }

    #[test]
    fn a_restore_interrupted_while_starting_never_writes_a_file_again() {
        let host = Host::restarting();
        host.fail_once("start enclos.home.work.hermes");
        let outcome = restore(&restarting_plan(), host.ports());
        assert_eq!(
            outcome,
            RestoreOutcome::Incomplete {
                phase: RestorePhase::FilesRestored,
                step: RestoreStep::StartPreStart(work_runtime()),
                error: "start enclos.home.work.hermes: injected failure".into(),
            }
        );
        assert_eq!(
            host.running(),
            [update_service(), bridge(), work_proxy()].into()
        );
        host.take_effects();
        // The bridge started again accepts a message into app.db.
        let new_work = DbFile {
            file: b"app.db v7 and a message".to_vec(),
            log: Some(b"app.db v7 message log".to_vec()),
        };
        host.live
            .borrow_mut()
            .databases
            .insert(Database::App, new_work.clone());

        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        assert_eq!(
            host.take_effects(),
            strings(&["start enclos.home.work.hermes", "save restored"])
        );
        assert_eq!(
            host.live.borrow().databases[&Database::App],
            new_work,
            "new work kept"
        );
        host.live
            .borrow_mut()
            .databases
            .insert(Database::App, copied().databases[&Database::App].clone());
        assert_restored(&host);

        let host = Host::restarting();
        host.fail_once("check enclos.home.bridge");
        assert_eq!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Incomplete {
                phase: RestorePhase::FilesRestored,
                step: RestoreStep::CheckPreStart(bridge()),
                error: "check enclos.home.bridge: injected failure".into(),
            }
        );
        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        assert_restored(&host);
    }

    #[test]
    fn a_journal_write_that_fails_keeps_the_previous_record_readable() {
        let host = Host::restarting();
        host.fail_once("save files_restored");
        assert_eq!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Incomplete {
                phase: RestorePhase::RestoringFiles,
                step: RestoreStep::Record(RestorePhase::FilesRestored),
                error: "save files_restored: injected failure".into(),
            }
        );
        let kept = host.load().unwrap().unwrap();
        assert_eq!(kept.phase, RestorePhase::RestoringFiles);
        assert_eq!(kept.plan().unwrap(), restarting_plan());
        assert_eq!(host.running(), [update_service()].into(), "nothing started");
        host.take_effects();

        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        let effects = host.take_effects();
        assert_eq!(
            effects[..6],
            strings(&[
                "stop enclos.home.bridge",
                "stop enclos.home.work.proxy",
                "restore binary",
                "restore state.db",
                "restore probe-sources.db",
                "restore app.db",
            ]),
            "re-stop then restore all files from the copies"
        );
        assert_restored(&host);
    }

    #[test]
    fn a_journal_that_cannot_be_begun_changes_nothing() {
        let host = Host::restarting();
        let before = host.live.borrow().clone();
        host.fail_once("save stopping");
        assert!(matches!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::JournalUnwritable { .. })
        ));
        assert!(host.take_effects().is_empty());
        assert_eq!(host.record(), None);
        assert_eq!(*host.live.borrow(), before);
        assert!(
            host.running().contains(&bridge()),
            "started services not stopped"
        );
    }

    #[test]
    fn an_unreadable_or_invalid_journal_refuses_every_effect() {
        let host = Host::restarting();
        host.fail_once("restore binary");
        assert!(matches!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Incomplete { .. }
        ));
        host.take_effects();
        let before = host.live.borrow().clone();
        let running = host.running();
        let journal = host.journal.borrow().clone();

        host.unreadable.set(true);
        for outcome in [
            restore(&restarting_plan(), host.ports()),
            resume(host.ports()),
        ] {
            assert!(
                matches!(
                    outcome,
                    RestoreOutcome::Refused(RestoreRefusal::JournalUnreadable { .. })
                ),
                "{outcome:?}"
            );
        }
        host.unreadable.set(false);

        let mut invalid = host.record().unwrap();
        invalid.pre_start.push("not a label".into());
        *host.journal.borrow_mut() = Some(serde_json::to_string(&invalid).unwrap());
        assert!(matches!(
            resume(host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::JournalInvalid { .. })
        ));
        *host.journal.borrow_mut() = journal.clone();

        assert!(host.take_effects().is_empty());
        assert_eq!(*host.live.borrow(), before);
        assert_eq!(host.running(), running);
        assert_eq!(*host.journal.borrow(), journal, "journal kept");
        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        assert_restored(&host);
    }

    #[test]
    fn a_restored_journal_is_final() {
        let host = Host::restarting();
        assert_eq!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Restored
        );
        host.take_effects();
        host.running.borrow_mut().remove(&work_runtime());
        assert_eq!(
            restore(&restarting_plan(), host.ports()),
            RestoreOutcome::Restored
        );
        assert_eq!(resume(host.ports()), RestoreOutcome::Restored);
        assert!(host.take_effects().is_empty());
        assert!(!host.running().contains(&work_runtime()));
    }

    #[test]
    fn another_plan_or_no_journal_is_refused() {
        let host = Host::restarting();
        assert_eq!(
            resume(host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::NothingJournaled)
        );
        host.fail_once("restore binary");
        restore(&restarting_plan(), host.ports());
        host.take_effects();
        assert_eq!(
            restore(&plan(vec![bridge()], vec![]), host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::PlanMismatch)
        );
        let doubled = plan(vec![bridge(), bridge()], vec![]);
        assert!(matches!(
            restore(&doubled, host.ports()),
            RestoreOutcome::Refused(RestoreRefusal::PlanInvalid { .. })
        ));
        assert!(host.take_effects().is_empty());
        assert_eq!(host.phase(), Some(RestorePhase::RestoringFiles));
    }

    /// Names a channel plugin's sandbox or agent cannot have: a path,
    /// a flag, whitespace, NUL or another control character, one letter,
    /// nothing, uppercase, too long.
    const UNSAFE_NAMES: [&str; 13] = [
        "..",
        "../etc",
        "work/coder",
        "/work",
        "-rf",
        "work coder",
        " work",
        "work\0",
        "work\ncoder",
        "w",
        "",
        "Work",
        "a12345678901234567890123456789012345678901",
    ];

    /// The coder's channel plugin with its sandbox, then its agent, unsafe.
    fn unsafe_plugins() -> Vec<ChannelPlugin> {
        UNSAFE_NAMES
            .iter()
            .flat_map(|name| {
                [
                    ChannelPlugin {
                        sandbox: (*name).into(),
                        ..coder()
                    },
                    ChannelPlugin {
                        agent: (*name).into(),
                        ..coder()
                    },
                ]
            })
            .collect()
    }

    #[test]
    fn a_plan_naming_an_unsafe_sandbox_or_agent_is_refused_before_any_effect() {
        assert!(is_short_name(&coder().sandbox) && is_short_name(&coder().agent));
        for plugin in unsafe_plugins() {
            let host = Host::restarting();
            let before = host.live.borrow().clone();
            let running = host.running();
            let outcome = restore(&plan(vec![bridge()], vec![plugin.clone()]), host.ports());
            assert!(
                matches!(
                    outcome,
                    RestoreOutcome::Refused(RestoreRefusal::PlanInvalid { .. })
                ),
                "{plugin:?}: {outcome:?}"
            );
            assert!(host.take_effects().is_empty(), "{plugin:?}");
            assert_eq!(host.record(), None, "{plugin:?}: nothing journaled");
            assert_eq!(*host.live.borrow(), before, "{plugin:?}");
            assert_eq!(host.running(), running, "{plugin:?}");
        }
    }

    #[test]
    fn a_journal_naming_an_unsafe_sandbox_or_agent_is_refused_before_any_effect() {
        for plugin in unsafe_plugins() {
            let host = Host::restarting();
            let before = host.live.borrow().clone();
            let running = host.running();
            let record = RestoreRecord {
                channel_plugins: vec![plugin.clone()],
                ..RestoreRecord::new(&restarting_plan(), RestorePhase::RestoringFiles)
            };
            let journal = Some(serde_json::to_string(&record).unwrap());
            *host.journal.borrow_mut() = journal.clone();

            for outcome in [
                resume(host.ports()),
                restore(&restarting_plan(), host.ports()),
            ] {
                assert!(
                    matches!(
                        outcome,
                        RestoreOutcome::Refused(RestoreRefusal::JournalInvalid { .. })
                    ),
                    "{plugin:?}: {outcome:?}"
                );
            }
            assert!(host.take_effects().is_empty(), "{plugin:?}");
            assert_eq!(*host.journal.borrow(), journal, "{plugin:?}: journal kept");
            assert_eq!(*host.live.borrow(), before, "{plugin:?}");
            assert_eq!(host.running(), running, "{plugin:?}");
        }
    }

    #[test]
    fn a_journal_with_an_unknown_field_is_refused_before_any_effect() {
        let valid = serde_json::to_value(RestoreRecord::new(
            &restarting_plan(),
            RestorePhase::RestoringFiles,
        ))
        .unwrap();
        let mut in_record = valid.clone();
        in_record["phase_after"] = "restored".into();
        let mut in_plugin = valid.clone();
        in_plugin["channel_plugins"][0]["path"] = "/etc".into();

        for unknown in [in_record, in_plugin] {
            let json = unknown.to_string();
            assert!(
                serde_json::from_str::<RestoreRecord>(&json).is_err(),
                "{json}"
            );
            let host = Host::restarting();
            let before = host.live.borrow().clone();
            let running = host.running();
            *host.journal.borrow_mut() = Some(json.clone());

            for outcome in [
                resume(host.ports()),
                restore(&restarting_plan(), host.ports()),
            ] {
                assert!(
                    matches!(
                        &outcome,
                        RestoreOutcome::Refused(RestoreRefusal::JournalUnreadable { reason })
                            if reason.contains("unknown field")
                    ),
                    "{json}: {outcome:?}"
                );
            }
            assert!(host.take_effects().is_empty(), "{json}");
            assert_eq!(*host.journal.borrow(), Some(json.clone()), "journal kept");
            assert_eq!(*host.live.borrow(), before, "{json}");
            assert_eq!(host.running(), running, "{json}");
        }
        assert!(serde_json::from_value::<RestoreRecord>(valid).is_ok());
    }
}
