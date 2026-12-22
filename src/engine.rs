//! The engine: the API every client calls, and the only place components
//! meet (design §9). Reads are not audited. Every write takes the state lock,
//! opens an audit entry, does the work and closes the entry, also on failure.
//! Removing a sandbox's services is done outside the lock, which a runtime
//! service told to end needs, and is audited before and after instead
//! (`remove_services`).

mod agent_rm;
mod agents;
mod app;
mod approvals;
mod bridge_service;
mod compile;
mod configure;
mod dashboard;
mod doctor;
mod history;
mod holder;
mod import;
mod launch;
mod listener;
mod loopback;
mod markers;
mod mobile_policy;
mod net;
mod outgrown;
mod pause;
pub mod pause_state;
mod pending;
mod policy;
mod portable;
mod portable_state;
mod probe;
mod proxy;
mod releases;
mod restart;
mod runtime;
mod sandbox;
mod secrets;
mod service;
mod session;
mod settings_secrets;
mod staging;
mod start;
mod state_check;
mod status;
#[cfg(test)]
pub(crate) mod tests;
mod unenforced;
mod upgrade;
mod usage;

pub use crate::runtime::settings::{Held, SettingsFinding};
pub use agent_rm::{AgentRemoved, FilesKept, Leftover};
pub use agents::{Added, AgentAdded, AgentCheck, AgentDiff};
pub use app::{AppAgent, AppAgents, AppEndpoint};
pub use approvals::{AccessPlan, normalized};
pub use bridge_service::{BridgeService, BridgeStarted, BridgeTurn};
pub use configure::{ChannelRequest, ChannelSet, Configured, Setting};
pub(crate) use dashboard::TaskBoardUpstream;
pub use dashboard::{DashboardEnd, DashboardOpen};
pub use doctor::{
    BackendCheck, BackendState, Doctor, Drift, DriftKind, LineChange, Lines, MAX_LINES,
    NextSession, RanFile, Running, SandboxCheck, Sandboxes, Written,
};
pub use history::{PolicyDiff, PolicyHistory, Side};
pub use import::{Archive, LeftCopy};
pub use listener::ServiceWait;
pub use outgrown::Outgrown;
pub use pause::{
    PauseOutcome, PauseReport, PauseScope, ResumeOutcome, ResumeReport, SandboxPauseResult,
    SandboxResumeResult,
};
pub use pause_state::{
    HostPauseRead, HostPauseView, HostPauseWord, NotPausedWhy, SandboxPauseInput, SandboxPauseRead,
    SandboxPauseView,
};
pub use pending::{Discarded, EditFiles, Restarted};
pub use policy::{ChangeOutcome, PendingEnd, PolicyApplied, PolicyView, policy_differences};
pub use portable::{AgentImportOptions, ImportedAgentExport};
pub use probe::TestReport;
pub use releases::Releases;
pub use runtime::{
    FreshDefaultSeen, INSTALL_STOP_TIME, InstallEnd, RunningWork, ServicesAfter, UpdateEnd,
    UpdatePreflight, UpdatePreview, interrupted_install_guidance,
};
pub use sandbox::{SandboxSpec, SandboxView, SessionView, StopReport};
pub use secrets::{Grant, SecretLeft, SecretSet, SecretView};
pub use service::{PROXY_WAIT, SandboxStarted, Unit};
#[cfg(test)]
pub(crate) use session::KeepWaiting;
pub use session::{Left, SessionEnd};
#[cfg(all(test, target_os = "macos"))]
pub(crate) use staging::home_files_script;
use staging::{Curl, Downloader};
pub use state_check::{Finding, Remedy, Repair, Subject};
pub use status::{
    AgentKind, AgentList, AgentStatus, Disk, Fact, IDLE_DAYS, LatestRelease, NetworkListener,
    Presence, RuntimeStatus, RuntimeVersions, SandboxStatus, ServiceLine, ServiceState, StatusView,
    Suggestion, Unlisted, human_bytes, printable_line,
};
pub use upgrade::RunningAtUpgrade;
#[cfg(test)]
pub(crate) use usage::parse_usage_fixture;
pub use usage::{
    AgentRecords, AgentUsage, ChatUsage, Cost, CostKind, HourUsage, ModelUsage, PricesRead,
    REPORT_FORMAT, SandboxUsage, Tokens, Total, UsageView,
};

#[cfg(test)]
pub(crate) fn read_usage_fixture(
    path: &std::path::Path,
    home: &std::path::Path,
    names: &[&str],
) -> std::result::Result<Vec<AgentUsage>, String> {
    usage::read_report(path, home).map(|text| parse_usage_fixture(&text, names))
}

use std::path::PathBuf;
use std::time::Duration;

use crate::audit::AuditLog;
use crate::audit::jsonl::JsonlAuditLog;
use crate::backend::{self, Backend, Probe};
use crate::config;
use crate::error::{Error, Result};
use crate::layout::{Layout, Os};
use crate::lifecycle::cgroup::{Hierarchy, Scopes};
use crate::lifecycle::process::PsError;
use crate::lifecycle::stop::Stopped;
use crate::model::audit::{Actor, AuditEntry, AuditFilter, Intent, Outcome, Since, VerifyReport};
use crate::model::now;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::policy::{PolicySnapshot, PolicyVersion};
use crate::model::sandbox::{BackendKind, SandboxName};
use crate::model::session::SessionRecord;
use crate::state::sqlite::SqliteStateStore;
use crate::state::{Migration, StateLock, StateStore, Wait};

pub struct Engine {
    layout: Layout,
    state: Box<dyn StateStore>,
    audit: Box<dyn AuditLog>,
    backends: Vec<Box<dyn Backend>>,
    /// The enclos program, to start the proxy and services with.
    exe: Option<std::path::PathBuf>,
    services: Box<dyn crate::service::ServiceManager>,
    /// Where secrets' values are kept (ADR 0022).
    secrets: Box<dyn crate::secrets::Stores>,
    /// How an installer reaches the host.
    downloader: Box<dyn Downloader>,
    /// How a session's members are stopped when `enclos launch` is told to
    /// end, and when it or `sandbox start` stops the sessions a new one
    /// replaces: `lifecycle::stop::stop`, unless a test stands in one that
    /// leaves them running.
    stop_members: StopMembers,
    /// How a session's program runs in a scope of its own, with a cgroup
    /// (design §8): set on Linux; none on macOS and in tests, so they never
    /// reach the host's systemd.
    scopes: Option<Scopes>,
    /// The fields this command accepts running not enforced where the host
    /// does not enforce them (`--accept-unenforced`, ADR 0038).
    accepting: Vec<crate::model::unenforced::UnenforcedField>,
    /// For a test, a barrier `runtime update` calls at each of its steps
    /// ([`runtime::UpdateAt`]), where the test runs another command of the
    /// same sandbox in between, on this thread.
    #[cfg(test)]
    update_at: Option<UpdateBarrier>,
    /// For a test, what starts the updater's process and records its
    /// session, under the state lock, in place of the backend's: the rest
    /// of the session (its audit entry, the wait, the end) is the real one.
    #[cfg(test)]
    update_spawn: Option<UpdateSpawn>,
    /// For a test, what tells which processes may hold an update's output
    /// pipe, in place of the host's look ([`crate::lifecycle::proc::pipe_holders`]):
    /// a process that cannot be read, stood in, would be one for every test
    /// that looks meanwhile.
    #[cfg(test)]
    pipe_look: Option<PipeLook>,
}

#[cfg(test)]
type UpdateBarrier = Box<dyn Fn(&Engine, runtime::UpdateAt)>;

/// Given a pipe's inode and when its maker started.
#[cfg(test)]
type PipeLook = Box<
    dyn Fn(u64, Option<u64>) -> std::result::Result<crate::lifecycle::proc::PipeHolders, String>,
>;

/// Given the update's output pipe, and what to set once its process
/// started (`Starting::Update`'s `spawned`).
#[cfg(test)]
type UpdateSpawn = Box<
    dyn Fn(
        &Engine,
        &StateLock,
        &SandboxName,
        &std::io::PipeWriter,
        &std::cell::Cell<bool>,
    ) -> Result<start::Started<()>>,
>;

/// This system's own backend.
const SYSTEM_BACKEND: BackendKind = match crate::layout::Os::current() {
    crate::layout::Os::MacOs => BackendKind::Seatbelt,
    crate::layout::Os::Linux => BackendKind::Bubblewrap,
};

/// How often [`Engine::write_in_background`] tries the state lock again.
const LOCK_POLL: Duration = Duration::from_millis(50);

/// Stops a session's members within a grace period, reading its cgroup in
/// the hierarchy given, as `lifecycle::stop::stop` does.
type StopMembers =
    fn(&Hierarchy, &SessionRecord, Duration) -> std::result::Result<Stopped, PsError>;

/// What `enclos init` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub data: PathBuf,
    pub config: PathBuf,
    /// Folders and files that did not exist before.
    pub created: Vec<PathBuf>,
    pub migration: Migration,
    /// The first backend available on this host now: the one written to
    /// `config.toml` when this run created it.
    pub default_backend: Option<BackendKind>,
    /// Each backend this host cannot use now, and why: an unsupported
    /// system, or a bad value of a variable such as
    /// `ENCLOS_SEATBELT_BASELINE`.
    pub unavailable: Vec<Unavailable>,
    /// What became of a `config.toml` that was there already, when a
    /// backend is available now: none when it names one.
    pub config_backend: Option<ConfigBackend>,
    /// What ran, on the earlier enclos, as `state.db` was upgraded under it.
    pub running: Option<RunningAtUpgrade>,
}

/// An existing `config.toml` that named no default backend, though one is
/// available now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigBackend {
    /// It held the line init writes while none is available: the backend
    /// is written in its place.
    Written(BackendKind),
    /// It was changed by hand: left as it is, for the user to name one.
    NotNamed(BackendKind),
    /// It could not be read or does not parse, and why: left as it is.
    Unchecked(String),
}

/// A backend this host cannot use now, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    pub backend: BackendKind,
    pub reason: String,
}

impl InitReport {
    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.created.is_empty() {
            parts.push(format!("created {} paths", self.created.len()));
        }
        if self.migration.from > 0 && self.migration.changed() {
            parts.push(format!(
                "upgraded state.db from schema {} to {}",
                self.migration.from, self.migration.to
            ));
        }
        if let Some(running) = &self.running {
            parts.push(format!("while running: {}", running.lines().join(", ")));
        }
        if parts.is_empty() {
            "already initialized; nothing changed".to_owned()
        } else {
            parts.join("; ")
        }
    }
}

impl Engine {
    /// The engine with the real implementations, listed here explicitly,
    /// whose writes to the state database wait for another's as `wait`
    /// says: whether a person waits on this program.
    pub fn open(layout: Layout, wait: Wait) -> Engine {
        let state = SqliteStateStore::new(layout.state_db(), layout.state_lock(), wait);
        let audit = JsonlAuditLog::new(layout.audit_log());
        let services = crate::service::host(&layout);
        let secrets: Box<dyn crate::secrets::Stores> = match layout.install_id() {
            Ok(install) => crate::secrets::host(format!("enclos.{install}"), layout.secrets_file()),
            Err(e) => Box::new(crate::secrets::Unavailable {
                why: format!("enclos cannot tell this install apart from others: {e}"),
            }),
        };
        Engine::new(
            layout,
            Box::new(state),
            Box::new(audit),
            backend::registered(),
        )
        .with_services(services)
        .with_secrets(secrets)
        .with_scopes((Os::current() == Os::Linux).then(Scopes::host))
    }

    pub fn new(
        layout: Layout,
        state: Box<dyn StateStore>,
        audit: Box<dyn AuditLog>,
        backends: Vec<Box<dyn Backend>>,
    ) -> Engine {
        Engine {
            layout,
            state,
            audit,
            backends,
            exe: std::env::current_exe().ok(),
            services: Box::new(crate::service::Unsupported {
                why: "this engine has no service manager",
            }),
            stop_members: crate::lifecycle::stop::stop,
            downloader: Box::new(Curl),
            scopes: None,
            accepting: Vec::new(),
            secrets: Box::new(crate::secrets::Unavailable {
                why: "this engine has no secret store".to_owned(),
            }),
            #[cfg(test)]
            update_at: None,
            #[cfg(test)]
            update_spawn: None,
            #[cfg(test)]
            pipe_look: None,
        }
    }

    /// The same engine, running each session's program in a scope as
    /// `scopes` says, or in none.
    pub fn with_scopes(mut self, scopes: Option<Scopes>) -> Engine {
        self.scopes = scopes;
        self
    }

    /// Where a session's cgroup is read: the scopes' hierarchy, or the
    /// host's for an engine with no scopes, whose sessions record none.
    fn cgroups(&self) -> std::borrow::Cow<'_, Hierarchy> {
        match &self.scopes {
            Some(scopes) => std::borrow::Cow::Borrowed(scopes.hierarchy()),
            None => std::borrow::Cow::Owned(Hierarchy::host()),
        }
    }

    /// The same engine with another secret store.
    pub fn with_secrets(mut self, secrets: Box<dyn crate::secrets::Stores>) -> Engine {
        self.secrets = secrets;
        self
    }

    /// The same engine with another way to download an installer.
    #[cfg(test)]
    pub(crate) fn with_downloader(mut self, downloader: Box<dyn Downloader>) -> Engine {
        self.downloader = downloader;
        self
    }

    /// The same engine with another service manager.
    pub fn with_services(mut self, services: Box<dyn crate::service::ServiceManager>) -> Engine {
        self.services = services;
        self
    }

    /// Creates the enclos folders, `config.toml`, `state.db` and
    /// `audit.jsonl`, or upgrades `state.db`. Safe to run again. While
    /// anything of the earlier enclos runs, the upgrade needs `--yes`.
    pub fn init(&self, by: &Actor, confirm: Confirm) -> Result<Planned<InitReport>> {
        let created = self.layout.missing();
        let upgrade = self.running_at_upgrade()?;
        if confirm == Confirm::DryRun {
            let schema = self.state.schema()?;
            let mut changes = Vec::new();
            if schema.from > 0 && schema.from < schema.to {
                changes.push(format!(
                    "upgrade state.db from schema {} to {}",
                    schema.from, schema.to
                ));
            }
            if let Some((_, running)) = &upgrade {
                changes.push(format!(
                    "need --yes to do so while these run: {}",
                    running.lines().join(", ")
                ));
            }
            return Ok(Planned::DryRun(Plan {
                create: created,
                changes,
            }));
        }
        if let (Some((schema, running)), Confirm::Ask) = (&upgrade, confirm) {
            return Err(self.upgrade_refused(*schema, running));
        }
        // The top folders hold the lock and the audit log, so they come first.
        self.layout.create_roots()?;
        let lock = self.state.lock()?;
        // Looked at again under the lock, just before the upgrade: a service
        // may have started since. Not one snapshot with the upgrade: the
        // service manager can still start one after this look.
        if confirm == Confirm::Ask
            && let Some((schema, running)) = self.running_at_upgrade()?
        {
            return Err(self.upgrade_refused(schema, &running));
        }
        let summary = |report: &InitReport| Outcome::ok(report.summary());
        let report = self.write_holding(lock, by, "init", None, summary, |lock| {
            self.layout.create_dirs()?;
            let migration = self.state.migrate(lock)?;
            let (default_backend, unavailable) = self.probe_backends();
            let written = self
                .layout
                .write_config(&config::initial(default_backend))?;
            let config_backend = match (written, default_backend) {
                (false, Some(kind)) => self.fill_config_backend(kind),
                _ => None,
            };
            Ok(InitReport {
                data: self.layout.data().to_owned(),
                config: self.layout.config().to_owned(),
                created,
                migration,
                default_backend,
                unavailable,
                config_backend,
                running: upgrade.map(|(_, running)| running),
            })
        })?;
        Ok(Planned::Done(report))
    }

    /// Audit entries, oldest first, opened within `since` if given.
    pub fn audit(&self, since: Option<Since>) -> Result<Vec<AuditEntry>> {
        let filter = AuditFilter {
            since: since.and_then(|since| now().checked_sub(since.duration()).ok()),
        };
        Ok(self.audit.entries(&filter)?)
    }

    /// Checks the audit log's hash chain. Holds the state lock so that a
    /// command still running is not reported as unfinished.
    pub fn verify_audit(&self) -> Result<VerifyReport> {
        let _lock = self.state.lock()?;
        Ok(self.audit.verify()?)
    }

    /// Fails with the sandbox's name when it does not exist. Reads its record
    /// only: no lock, no process listing.
    pub fn require_sandbox(&self, name: &SandboxName) -> Result<()> {
        match self.state.get(name)? {
            Some(_) => Ok(()),
            None => Err(Error::NoSuchSandbox {
                name: name.to_string(),
            }),
        }
    }

    /// The sandbox's active policy version and its snapshot. A record
    /// without one is refused with the steps that make it again from its
    /// own backend and template.
    fn active_policy(&self, name: &SandboxName) -> Result<(PolicyVersion, PolicySnapshot)> {
        if let Some(active) = self.state.active_policy(name)? {
            return Ok(active);
        }
        let record = self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })?;
        Err(Error::NoPolicy {
            sandbox: name.to_string(),
            backend: record.backend.to_string(),
            template: record.created_from.to_string(),
        })
    }

    /// The program started as the sandbox's proxy, for tests that stand one
    /// in.
    #[cfg(test)]
    pub(crate) fn with_exe(mut self, exe: PathBuf) -> Engine {
        self.exe = Some(exe);
        self
    }

    /// The same engine stopping a session's members with `stop`, for tests
    /// of members that outlive being stopped.
    #[cfg(test)]
    pub(crate) fn with_stop_members(mut self, stop: StopMembers) -> Engine {
        self.stop_members = stop;
        self
    }

    /// Names `kind` in a `config.toml` written while no backend was
    /// available, when it still holds init's own line for that; says what
    /// it did, or why not, rather than fail `init` over it.
    fn fill_config_backend(&self, kind: BackendKind) -> Option<ConfigBackend> {
        let text = match self.layout.read_config() {
            Ok(text) => text,
            Err(e) => return Some(ConfigBackend::Unchecked(e.to_string())),
        };
        match config::backend_named(&text) {
            Ok(config::BackendNamed::Named) => None,
            Ok(config::BackendNamed::NotNamed) => Some(ConfigBackend::NotNamed(kind)),
            Ok(config::BackendNamed::Placeholder) => Some(
                match self
                    .layout
                    .replace_config(&config::with_backend(&text, kind))
                {
                    Ok(()) => ConfigBackend::Written(kind),
                    Err(e) => ConfigBackend::Unchecked(e.to_string()),
                },
            ),
            Err(why) => Some(ConfigBackend::Unchecked(format!(
                "it does not parse: {why}"
            ))),
        }
    }

    /// The backend a sandbox is made with when `sandbox create` names none:
    /// the default backend `config.toml` names, which `enclos init` wrote
    /// for this host; where it names none, or is not there, the first
    /// available here, as init picks it, else this system's own (Seatbelt
    /// on macOS, bubblewrap elsewhere), whose probe then says why it
    /// cannot run.
    pub fn default_backend(&self) -> Result<BackendKind> {
        let path = self.layout.config_file();
        let named = match std::fs::read_to_string(&path) {
            Ok(text) => config::default_backend(&text)
                .map_err(|reason| Error::DefaultBackend { path, reason })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(Error::DefaultBackend {
                    path,
                    reason: e.to_string(),
                });
            }
        };
        Ok(named
            .or_else(|| self.probe_backends().0)
            .unwrap_or(SYSTEM_BACKEND))
    }

    /// The first backend available here, and why each unavailable one is
    /// not.
    fn probe_backends(&self) -> (Option<BackendKind>, Vec<Unavailable>) {
        let mut first = None;
        let mut unavailable = Vec::new();
        for backend in &self.backends {
            match backend.probe() {
                Probe::Available => {
                    first.get_or_insert(backend.kind());
                }
                Probe::Unavailable { reason } => unavailable.push(Unavailable {
                    backend: backend.kind(),
                    reason,
                }),
            }
        }
        (first, unavailable)
    }

    /// Writes one closed audit entry, taking the lock only for the write,
    /// for a change made outside the lock (removing a sandbox's services,
    /// since a runtime service told to end needs the lock to record its
    /// end). The entry may come before or after the change. Not built on
    /// `write`, whose entry fails only when its work does.
    fn note(
        &self,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: Outcome,
    ) -> Result<()> {
        let lock = self.state.lock()?;
        let intent = Intent {
            by: by.clone(),
            command: command.to_owned(),
            target,
        };
        let ticket = self.audit.begin(&lock, intent)?;
        self.audit.finish(ticket, outcome)?;
        Ok(())
    }

    /// As [`Engine::note`], waiting for the state lock only until `until`
    /// (looked at once when that has passed), for a command whose own wait
    /// ends then: past it, the lock held is an error, and nothing is written.
    fn note_until(
        &self,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: Outcome,
        until: std::time::Instant,
    ) -> Result<()> {
        let lock = loop {
            match self.state.try_lock()? {
                Some(lock) => break lock,
                None if std::time::Instant::now() < until => std::thread::sleep(LOCK_POLL),
                None => {
                    return Err(crate::state::StateError::Locked {
                        path: self.layout.state_lock(),
                    }
                    .into());
                }
            }
        };
        let intent = Intent {
            by: by.clone(),
            command: command.to_owned(),
            target,
        };
        let ticket = self.audit.begin(&lock, intent)?;
        self.audit.finish(ticket, outcome)?;
        Ok(())
    }

    /// Runs `work` as one audited, state-changing command: takes the lock,
    /// opens an audit entry, runs the work and closes the entry with its
    /// outcome, also when the work fails.
    fn write<T>(
        &self,
        by: &Actor,
        command: &str,
        target: Option<String>,
        summary: impl FnOnce(&T) -> String,
        work: impl FnOnce(&StateLock) -> Result<T>,
    ) -> Result<T> {
        self.write_with_outcome(by, command, target, |v| Outcome::ok(summary(v)), work)
    }

    /// As [`Engine::write`], with the entry's outcome made from what the work
    /// returns: for a command that can partly fail and still report, such as
    /// `state repair`.
    fn write_with_outcome<T>(
        &self,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: impl FnOnce(&T) -> Outcome,
        work: impl FnOnce(&StateLock) -> Result<T>,
    ) -> Result<T> {
        let lock = self.state.lock()?;
        self.write_holding(lock, by, command, target, outcome, work)
    }

    /// As [`Engine::write`], for a program the service manager runs, which
    /// no person waits on: it waits for the state lock as long as its writes
    /// wait for `state.db` (`Wait::Background`, design §11), rather than the
    /// 10 seconds a command waits, and returns `None`, having written
    /// nothing, once `ended` is set. `sandbox start` holds the lock while it
    /// installs the sandbox's services, and the service manager runs each as
    /// it is installed, the proxy first, which records itself under the
    /// lock: on a loaded host, installing the others took longer than 10
    /// seconds, and the proxy gave up.
    fn write_in_background<T>(
        &self,
        ended: &std::sync::atomic::AtomicBool,
        by: &Actor,
        command: &str,
        target: Option<String>,
        summary: impl FnOnce(&T) -> String,
        work: impl FnOnce(&StateLock) -> Result<T>,
    ) -> Result<Option<T>> {
        let waited = std::time::Instant::now();
        let lock = loop {
            if ended.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(None);
            }
            match self.state.try_lock()? {
                Some(lock) => break lock,
                None if waited.elapsed() < Wait::Background.limit() => {
                    std::thread::sleep(LOCK_POLL);
                }
                None => {
                    return Err(crate::state::StateError::Locked {
                        path: self.layout.state_lock(),
                    }
                    .into());
                }
            }
        };
        let outcome = |v: &T| Outcome::ok(summary(v));
        self.write_holding(lock, by, command, target, outcome, work)
            .map(Some)
    }

    /// The rest of [`Engine::write_with_outcome`], once `lock` is taken.
    fn write_holding<T>(
        &self,
        lock: StateLock,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: impl FnOnce(&T) -> Outcome,
        work: impl FnOnce(&StateLock) -> Result<T>,
    ) -> Result<T> {
        let intent = Intent {
            by: by.clone(),
            command: command.to_owned(),
            target,
        };
        let ticket = self.audit.begin(&lock, intent)?;
        match work(&lock) {
            Ok(value) => {
                self.audit.finish(ticket, outcome(&value))?;
                Ok(value)
            }
            Err(error) => {
                // The work's error matters more; a failure to close the entry
                // leaves it unfinished, which `enclos audit verify` reports.
                let _ = self
                    .audit
                    .finish(ticket, Outcome::failed(error.to_string()));
                Err(error)
            }
        }
    }
}
