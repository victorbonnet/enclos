//! A sandbox's background services (design §4, ADRs 0002, 0021): its proxy
//! and the services its runtime declares, run by the host's service manager
//! while the user is logged in. `sandbox start` installs them, so they come
//! back at each login; `sandbox stop` removes them.

use std::cell::RefCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::Engine;
use super::session::END_WAIT;
use crate::error::{Error, Result};
use crate::layout::LayoutError;
use crate::model::audit::{Actor, Intent, Outcome};
use crate::model::sandbox::{SandboxName, SandboxRecord, SandboxState};
use crate::model::session::SessionKind;
use crate::model::unenforced::NotEnforced;
use crate::runtime::{RuntimeService, ServiceName, adapter};
use crate::service::{
    LABEL_PREFIX, Owner, RunState, ServiceError, ServiceLabel, ServiceStatus, ServiceUnit,
};
use crate::state::StateLock;

/// One of a sandbox's services: its proxy, its namespace holder for a
/// backend whose sessions join one (ADR 0039), or one its runtime declares,
/// by the name the runtime gives it, which is never `proxy` or `holder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Proxy,
    Holder,
    Runtime(ServiceName),
}

impl Unit {
    pub fn as_str(self) -> &'static str {
        match self {
            Unit::Proxy => "proxy",
            Unit::Holder => "holder",
            Unit::Runtime(name) => name.as_str(),
        }
    }
}

/// What `sandbox start` did: the services it installed, and what the
/// sandbox runs with not enforced on this host, every one accepted (ADR
/// 0038).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxStarted {
    pub labels: Vec<ServiceLabel>,
    pub not_enforced: Vec<NotEnforced>,
}

/// How long `launch` and `connect` wait for the sandbox's proxy to record
/// itself as running (`proxy run --record`).
pub const PROXY_WAIT: Duration = Duration::from_secs(15);
/// How long a runtime service's members have to exit after TERM, and again
/// after KILL, when its `enclos launch` is told to end.
pub const STOP_GRACE: Duration = Duration::from_secs(30);
/// How long the service manager waits for `launch` after telling it to end,
/// before killing it: TERM, `STOP_GRACE`, KILL, `STOP_GRACE`, then
/// recording the end, which waits for the state lock up to `END_WAIT`.
pub const STOP_TIMEOUT: Duration =
    Duration::from_secs(2 * STOP_GRACE.as_secs() + END_WAIT.as_secs() + 10);

impl Engine {
    /// The start of every label of the sandbox's services. Labels are
    /// shared by every enclos install of the user (`ENCLOS_HOME`), and a
    /// sandbox name is unique only within one, so the label names the
    /// install too: the first 8 hex digits of the SHA-256 of its data
    /// folder, with links and `.` resolved, so that every spelling of the
    /// folder names the same services.
    fn label_prefix(&self, name: &SandboxName) -> Result<String> {
        let install = self.layout.install_id()?;
        Ok(format!("{LABEL_PREFIX}{install}.{name}."))
    }

    /// The service manager's label of one of the sandbox's services.
    pub fn label(&self, name: &SandboxName, unit: Unit) -> Result<ServiceLabel> {
        let text = format!("{}{}", self.label_prefix(name)?, unit.as_str());
        Ok(ServiceLabel::parse(&text).expect("a label is built from short names"))
    }

    /// The services `start_sandbox` installs for a runtime declaring
    /// `services`: the proxy, the namespace holder when the sandbox's
    /// sessions join one, then those, as declared.
    fn units_for(services: &[RuntimeService], holder: bool) -> Vec<Unit> {
        std::iter::once(Unit::Proxy)
            .chain(holder.then_some(Unit::Holder))
            .chain(services.iter().map(|s| Unit::Runtime(s.name)))
            .collect()
    }

    fn units(&self, record: &SandboxRecord) -> Vec<Unit> {
        let services = record
            .runtime
            .map(|kind| adapter(kind).services())
            .unwrap_or_default();
        Self::units_for(&services, self.holder_of(record.backend).is_some())
    }

    /// The labels `start_sandbox` installs.
    pub fn service_labels(&self, name: &SandboxName) -> Result<Vec<ServiceLabel>> {
        let record = self.record(name)?;
        self.units(&record)
            .into_iter()
            .map(|u| self.label(name, u))
            .collect()
    }

    /// The labels of the sandbox installed now, the proxy last: those this
    /// enclos would install, and any other under the sandbox's prefix, such
    /// as one a runtime no longer declares.
    pub(super) fn installed_labels(&self, name: &SandboxName) -> Result<Vec<ServiceLabel>> {
        let mut labels = self.services.installed(&self.label_prefix(name)?)?;
        // Recorded running with nothing to show: it may be that the manager
        // is looking elsewhere, and calling that nothing to stop would leave
        // units running and starting at each login.
        if labels.is_empty()
            && matches!(self.state.get(name)?, Some(r) if r.state == SandboxState::Running)
        {
            self.services.can_list()?;
        }
        let proxy = self.label(name, Unit::Proxy)?;
        labels.sort_by_key(|l| (*l == proxy, l.clone()));
        Ok(labels)
    }

    fn logs_dir(&self, name: &SandboxName) -> PathBuf {
        self.layout.sandbox_dir(name.as_str()).join("logs")
    }

    pub(super) fn log_file(&self, name: &SandboxName, unit: Unit) -> PathBuf {
        self.service_log(name, unit.as_str())
    }

    /// The log of the sandbox's service called `service`.
    pub(super) fn service_log(&self, name: &SandboxName, service: &str) -> PathBuf {
        self.logs_dir(name).join(format!("{service}.log"))
    }

    /// Where `enclos runtime update` keeps the last 64 KiB of the updater's
    /// output on the host (ADR 0074). `enclos logs` already tails every
    /// `*.log` in this folder.
    pub fn update_log(&self, name: &SandboxName) -> PathBuf {
        self.layout.update_log(name.as_str())
    }

    /// Makes the folder of the sandbox's logs, which a service's unit
    /// appends to: the service manager makes no folder, and does not start
    /// a unit whose log it cannot open.
    pub(super) fn create_logs_dir(&self, name: &SandboxName) -> Result<()> {
        let logs = self.logs_dir(name);
        std::fs::create_dir_all(&logs).map_err(|source| LayoutError::Io { path: logs, source })?;
        Ok(())
    }

    /// Has the service manager install `unit`, once its log is the user's
    /// alone: the manager would make it for the user's group to write, and
    /// for all to read.
    pub(super) fn install(&self, unit: &ServiceUnit) -> Result<()> {
        crate::service::log::make_private(&unit.log).map_err(|source| LayoutError::Io {
            path: unit.log.clone(),
            source,
        })?;
        Ok(self.services.start(unit)?)
    }

    /// The proxy's log, whether the service manager or a session started
    /// it, so that `enclos logs` shows it either way.
    pub(super) fn proxy_log(&self, name: &SandboxName) -> PathBuf {
        self.log_file(name, Unit::Proxy)
    }

    /// The log of `enclos dashboard`'s program, beside the services' so
    /// that `enclos logs` shows it.
    pub(super) fn dashboard_log(&self, name: &SandboxName) -> PathBuf {
        self.logs_dir(name).join("dashboard.log")
    }

    pub(super) fn record(&self, name: &SandboxName) -> Result<SandboxRecord> {
        self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
            name: name.to_string(),
        })
    }

    /// Installs the sandbox's proxy, its namespace holder and its runtime's
    /// services, replacing those it has already but a namespace holder that
    /// answers, whose namespace holds the sessions still open (ADR 0039). A
    /// namespace holder is looked at again and installed in the sandbox's
    /// holder turn ([`Engine::holder_turn`]), under the lock: one a session
    /// installed since this start's checks, and may have joined, is left as
    /// it is, never installed over. If one cannot be installed, none stays
    /// installed but such a namespace holder, and the sandbox is marked
    /// failed. The services start on their
    /// own; `proxy_started` says when the proxy has. Each field the sandbox
    /// runs with not enforced on this host, every one accepted, is said in
    /// one line once its services are installed (ADR 0038), as each of its
    /// sessions says it too.
    ///
    /// The whole start runs in the sandbox's lifecycle turn
    /// ([`Engine::lifecycle_turn`]), so no `sandbox stop` or step 6 of
    /// `runtime update` removes services between what it looks at and what
    /// it installs or undoes.
    ///
    /// While a `runtime update` of the sandbox runs, the start is refused
    /// before anything is changed, and the person asked to try again once
    /// it ends (ADR 0074, proposed): the update ended the services and
    /// sessions, its updater runs through a session of its own whose proxy a
    /// start would end, and its step 9 decides what is installed afterwards.
    pub fn start_sandbox(&self, by: &Actor, name: &SandboxName) -> Result<SandboxStarted> {
        self.require_sandbox(name)?;
        let _turn = self.lifecycle_turn(name)?;
        self.refuse_while_updating(name, "started")?;
        self.start_sandbox_in_turn(by, name, false)
    }

    /// [`Engine::start_sandbox`], for a caller that holds the sandbox's
    /// lifecycle turn.
    ///
    /// The removal before the install, and the undo of a failed one, are
    /// outside the state lock, so a session's `ensure_holder` may install a
    /// namespace holder and join it meanwhile. Neither stops a namespace
    /// holder but in its holder turn, after asking again whether it is to
    /// stay ([`Engine::holder_to_keep`]): the removal keeps one that answers
    /// then, or that was not installed when this start looked, before it
    /// asked whether one answers, as a session installed it since; the undo
    /// removes only what this start asked the manager to install, and of
    /// that a namespace holder only when it does not answer.
    ///
    /// Given `hold_paused`, for step 9 of `runtime update`: the runtime
    /// services a host or sandbox pause record in force holds down, as read
    /// under the state lock the install is made under, are not installed,
    /// and stay owed to that pause, so that `sandbox resume` installs them
    /// (ADR 0079, [`Engine::held_by_pause`]).
    pub(super) fn start_sandbox_in_turn(
        &self,
        by: &Actor,
        name: &SandboxName,
        hold_paused: bool,
    ) -> Result<SandboxStarted> {
        let StartChecks {
            kept,
            holder_installed,
        } = self.start_checks(name, true)?;
        let kept_ref = kept.as_slice();
        let kept = kept.as_ref();
        let keep_before = || {
            match holder_installed {
            false => Some(
                "it was installed since this start looked, as by a session that may have joined its network namespace".to_owned(),
            ),
            true => self.holder_to_keep(name),
        }
        };
        let guarded = self.guards_holder(name)?;
        // Outside the lock, here and on failure: a runtime service told to
        // end stops its runtime and records its end, which needs the lock.
        self.remove_services_where(
            by,
            name,
            "before sandbox start",
            IfUnrecorded::Stop,
            |l| !kept_ref.contains(l),
            None,
            guarded.then_some(&keep_before as &dyn Fn() -> Option<String>),
        )?
        .into_result()?;
        let trace = RefCell::new(Trace::default());
        let started = self
            .install_services(by, name, kept, None, hold_paused, &trace)
            // None may stay installed but that namespace holder, and none
            // this start did not ask to install.
            .map_err(|error| {
                let trace = trace.borrow();
                let chosen = |l: &ServiceLabel| {
                    trace.attempted.contains(l) && !kept_ref.contains(l) && !trace.kept.contains(l)
                };
                let keep_after = || self.holder_to_keep(name);
                let keep = guarded.then_some(&keep_after as &dyn Fn() -> Option<String>);
                self.undo_start(by, name, error, chosen, keep, &trace)
            })?
            .expect("a whole start is never overtaken");
        for n in &started.not_enforced {
            crate::notes::say(&n.gap.said_at_start(name.as_str()));
        }
        Ok(started)
    }

    /// [`Engine::start_sandbox`] for what a failed step 6 of `runtime
    /// update` stopped (`plan`, ADR 0074), after the same checks, every
    /// other service of the sandbox staying as it is, installed or not,
    /// running or not.
    ///
    /// Nothing another command decided since the caller looked is undone,
    /// and no stop is asked of a unit another command may have installed:
    /// every install is made under the state lock, so all this decides is
    /// decided under it. Under the lock, before anything is installed, the
    /// record must still say `plan.state`, what the caller read: another
    /// state means a lifecycle command ran since (a `sandbox stop`, which
    /// removes the services and records the sandbox stopped), whose decision
    /// stands, so nothing is installed and nothing recorded
    /// ([`PutBackStart::Overtaken`]). Each of `plan.absent` is then
    /// installed only if it is not installed by then: one that is was
    /// installed by another start, under the lock, and stays as that start
    /// left it. `plan.replace`, the one whose stop failed and that read
    /// stopped or being stopped, is asked again under the lock what it
    /// does: gone, it is installed; stopped, it has no job left to end, so
    /// it is removed there and installed; running, which may be its stop
    /// that failed not having ended it as well as another command or the
    /// manager starting it again, it is left as it is
    /// ([`LeftAsItIs::Runs`]); still being stopped, or not readable,
    /// it is left as it is ([`LeftAsItIs`]), as a stop asked of it again
    /// could end a unit of the same label that another command installed
    /// since, and would hold the lock while the job ends. The others are put
    /// back whatever becomes of it. Each is installed on its own: one the
    /// manager refuses, or whose sessions cannot be ended first, keeps none
    /// of the others from being installed, and none installed is removed for
    /// it, as each can run without the others (a runtime service waits for
    /// its proxy). There is no undo: the one refused, maybe installed in
    /// part, is left as it is and said, with the sandbox recorded failed, so
    /// that no stop is ever asked outside the lock of a label another command
    /// may have installed since.
    ///
    /// A namespace holder is looked at and installed, or removed when it is
    /// `plan.replace` and stopped, only in the sandbox's holder turn
    /// ([`Engine::holder_turn`]), held from before the listing to the end of
    /// the install: a first session installs one outside the state lock
    /// ([`Engine::ensure_holder`]), in that turn too, so the two never both
    /// find none and install one each, the second replacing the first, which
    /// would split the sandbox (ADR 0039). One installed or answering when
    /// it looks is left as it is. When another command holds the turn, it is
    /// making sure of one: none is installed, removed or asked anything here,
    /// and it is said as not put back, the sandbox recorded failed. What the
    /// sessions recorded open are left in when step 6 removed the namespace
    /// holder is the caller's to say, whoever installs the next one.
    ///
    /// The manager's units carry no owner, so what this cannot see is a
    /// command that acts after this install's lock: a `sandbox stop` whose
    /// removal ran before this install and whose lock comes after it, which
    /// then finds the services installed again and leaves the sandbox
    /// running, as it does after any start (design §4). launchd tells a
    /// unit being stopped from this process's own bootouts, so a unit of the
    /// same label another command installed since may read as being
    /// stopped: it is left as it is, never stopped, and said to be still
    /// being stopped.
    pub(super) fn put_back_services(
        &self,
        by: &Actor,
        name: &SandboxName,
        plan: &PutBackPlan<'_>,
    ) -> Result<PutBackStart> {
        let kept = self.start_checks(name, false)?.kept;
        let kept = kept.as_ref();
        let wanted: Vec<ServiceLabel> = plan
            .absent
            .iter()
            .filter(|l| Some(*l) != kept)
            .cloned()
            .collect();
        let skipped = RefCell::new(Vec::new());
        let left = RefCell::new(None);
        let failed = RefCell::new(Vec::new());
        let only = Only {
            wanted: &wanted,
            replace: plan.replace.filter(|l| Some(*l) != kept),
            unsure: plan.unsure,
            state: plan.state,
            skipped: &skipped,
            left: &left,
            failed: &failed,
        };
        let trace = RefCell::new(Trace::default());
        // No undo: what was installed stays, as each can run without the
        // others, and no stop is asked outside the lock of a label another
        // command may have installed since.
        // A pause recorded before or during the update keeps its members
        // down and owed to it (ADR 0079), as at step 9.
        let started = match self.install_services(by, name, kept, Some(&only), true, &trace) {
            Ok(started) => started,
            // Before any install was asked: nothing of it to say, but what
            // became of `plan.replace` under the lock, when it was removed
            // or left as it is before that failure.
            Err(error) if trace.borrow().attempted.is_empty() => {
                return match left.into_inner() {
                    None => Err(error),
                    Some(left) => Ok(PutBackStart::NoneInstalled { error, left }),
                };
            }
            // After: the record or the audit entry could not be written,
            // and what the manager took and refused stays as it is.
            Err(error) => {
                let trace = trace.into_inner();
                return Ok(PutBackStart::FailedAfterInstalls {
                    error,
                    accepted: trace.accepted,
                    left: left.into_inner(),
                    failed: failed.into_inner(),
                    recorded: trace.written,
                });
            }
        };
        let Some(started) = started else {
            return Ok(PutBackStart::Overtaken);
        };
        for n in &started.not_enforced {
            crate::notes::say(&n.gap.said_at_start(name.as_str()));
        }
        Ok(PutBackStart::Installed {
            started,
            meanwhile: skipped.into_inner(),
            left: left.into_inner(),
            failed: failed.into_inner(),
        })
    }

    /// Whether the sandbox's namespace holder is there now, answering or
    /// installed, for a put-back about to install one, in the holder turn:
    /// the first session of a sandbox installs one outside the state lock
    /// ([`Engine::ensure_holder`]), so the put-back's listing under the
    /// lock does not settle it.
    fn holder_there(&self, record: &SandboxRecord) -> Result<bool> {
        if matches!(self.held_namespace(record), Some(Ok(_))) {
            return Ok(true);
        }
        self.unit_installed(&record.name, Unit::Holder)
    }

    /// The undo of a failed install: removes those installed now that
    /// `chosen` picks, even when its first entry cannot be written, as the
    /// start's entry records the attempt, and returns `error` with what the
    /// undo could not do. A namespace holder among them is stopped only in
    /// its turn, and left installed when `keep_holder` then says why.
    ///
    /// It runs after the install's lock, which a runtime service told to
    /// end needs, so another start may install units of the same labels
    /// meanwhile. Before it asks any stop, the record must still say what
    /// the install left (`trace`): else a command ran since, and what is
    /// installed stays as that command left it; a record that cannot be
    /// read is not taken for unchanged. A command that changes the record
    /// while the undo's stops run is said after them, as one whose units
    /// the undo may have stopped.
    fn undo_start(
        &self,
        by: &Actor,
        name: &SandboxName,
        error: Error,
        chosen: impl Fn(&ServiceLabel) -> bool,
        keep_holder: Option<&dyn Fn() -> Option<String>>,
        trace: &Trace,
    ) -> Error {
        let expected = trace.written.clone().or_else(|| trace.seen.clone());
        let unchanged = || -> std::result::Result<(), String> {
            match self.record(name) {
                Err(e) => Err(format!(
                    "whether a command ran meanwhile cannot be told: the sandbox's record could not be read ({e})"
                )),
                Ok(r) if Some(&r.state) != expected.as_ref() => {
                    Err("a command that ran meanwhile changed the sandbox".to_owned())
                }
                Ok(_) => Ok(()),
            }
        };
        let undo = "after a failed sandbox start";
        let removal = self.remove_services_where(
            by,
            name,
            undo,
            IfUnrecorded::RemoveAnyway,
            chosen,
            Some(&unchanged),
            keep_holder,
        );
        let asked = matches!(&removal, Ok(r) if r.removed > 0 || r.failed.is_some());
        let error = match removal {
            Err(left) => Error::CleanupFailed {
                error: Box::new(error),
                left: left.to_string(),
            },
            Ok(Removal {
                labels,
                failed: None,
                unrecorded: Some(audit),
                ..
            }) => Error::CleanupUnrecorded {
                error: Box::new(error),
                done: format!("removed {}", joined(&labels)),
                audit: Box::new(audit),
            },
            Ok(removal) => match removal.into_result() {
                Ok(_) => error,
                Err(left) => Error::CleanupFailed {
                    error: Box::new(error),
                    left: left.to_string(),
                },
            },
        };
        match asked.then(unchanged) {
            Some(Err(why)) => Error::FailedAfter {
                error: Box::new(error),
                done: format!(
                    "its undo, while which {why}: the undo may have removed services of it that command installed, and `enclos status {name}` shows what is installed"
                ),
            },
            _ => error,
        }
    }

    /// What becomes of [`Only::replace`] under the lock, given what is
    /// installed `now`: gone, it is to be installed; stopped, it is removed
    /// here, with no job left to end, and is to be installed; running, it
    /// is left as it is, whether its stop never ended it or something
    /// started it again; else it is left as it is. A namespace holder
    /// (`holder`, its turn held) that answers is left as it is too, never
    /// removed: its namespace may hold sessions (ADR 0039).
    fn replace_holding(
        &self,
        lock: &StateLock,
        by: &Actor,
        record: &SandboxRecord,
        one: &ServiceLabel,
        now: &[ServiceLabel],
        holder: bool,
    ) -> Replaced {
        let name = &record.name;
        if !now.contains(one) {
            return Replaced::Install;
        }
        if holder && matches!(self.held_namespace(record), Some(Ok(_))) {
            return Replaced::Left(LeftAsItIs::Runs);
        }
        match self.services.run_state(one) {
            Ok(RunState::Runs) => Replaced::Left(LeftAsItIs::Runs),
            Ok(RunState::Stopping) => Replaced::Left(LeftAsItIs::StillStopping),
            Err(e) => Replaced::Left(LeftAsItIs::CannotTell(e)),
            Ok(RunState::Stopped) => {
                let target = Some(name.to_string());
                let begun = Outcome::ok(format!("removing {one} before sandbox start"));
                if let Err(e) =
                    self.note_holding(lock, by, "services remove", target.clone(), begun)
                {
                    return Replaced::Left(LeftAsItIs::NotRemoved(Box::new(e)));
                }
                let stopped = self.services.stop(one);
                let outcome = match &stopped {
                    Ok(()) => Outcome::ok(format!("removed {one}")),
                    Err(e) => Outcome::failed(format!(
                        "removed none; could not remove {one}: {e}; whether {one} is still installed is not known; not asked to stop: none"
                    )),
                };
                let recorded = self.note_holding(lock, by, "services removed", target, outcome);
                match (stopped, recorded) {
                    (Err(e), _) => Replaced::Left(LeftAsItIs::NotRemoved(Box::new(e.into()))),
                    // Removed: only its entry is missing, and it is not
                    // installed again unrecorded.
                    (Ok(()), Err(audit)) => {
                        Replaced::Left(LeftAsItIs::RemovedUnrecorded(Box::new(audit)))
                    }
                    (Ok(()), Ok(())) => Replaced::Install,
                }
            }
        }
    }

    /// One audit entry, opened and closed at once, under `lock`.
    fn note_holding(
        &self,
        lock: &StateLock,
        by: &Actor,
        command: &str,
        target: Option<String>,
        outcome: Outcome,
    ) -> Result<()> {
        let intent = Intent {
            by: by.clone(),
            command: command.to_owned(),
            target,
        };
        let ticket = self.audit.begin(lock, intent)?;
        self.audit.finish(ticket, outcome)?;
        Ok(())
    }

    /// Whether the sandbox's sessions join a namespace holder, so that a
    /// removal that may leave one stops it only in its turn.
    fn guards_holder(&self, name: &SandboxName) -> Result<bool> {
        Ok(self.holder_of(self.record(name)?.backend).is_some())
    }

    /// What every start checks before it removes anything, and the
    /// namespace holder it keeps as it runs, if one answers. Given
    /// `list_holder`, whether a namespace holder is installed is listed
    /// before it is asked whether one answers, for a sandbox whose sessions
    /// join one: one installed after that listing was installed since.
    fn start_checks(&self, name: &SandboxName, list_holder: bool) -> Result<StartChecks> {
        self.require_sandbox(name)?;
        // Before anything is stopped: an unavailable manager (no login
        // session, another system) would leave the sandbox with nothing.
        self.services.available()?;
        // A damaged audit log would refuse the audited install after the
        // removal, leaving the sandbox with nothing.
        self.audit.check()?;
        // Nor is a service installed that could not start under its limits:
        // refused here, before anything is removed, rather than at each
        // start with only the service's log to say why. Each start checks
        // them again, under the service manager's own hard limit.
        let record = self.record(name)?;
        self.launch_limits(&record, &self.active_policy(name)?.1.policy)?;
        let holder_installed = match list_holder && self.holder_of(record.backend).is_some() {
            true => self.unit_installed(name, Unit::Holder)?,
            false => false,
        };
        // Replacing it would split the sandbox: its open sessions would stay
        // in the old namespace, cut off from the proxy (ADR 0039).
        Ok(StartChecks {
            kept: self.answering_holder(&record)?,
            holder_installed,
        })
    }

    /// What the service manager runs for the sandbox's service `unit`: this
    /// program, with the layout in its environment, and, but for the
    /// namespace holder, which reads no secret, what reaches the sandbox's
    /// secret stores (`store_env`).
    pub(super) fn service_unit(
        &self,
        record: &SandboxRecord,
        unit: Unit,
        store_env: &[(String, String)],
    ) -> Result<ServiceUnit> {
        let name = &record.name;
        let exe = self.exe.clone().ok_or_else(|| Error::Session {
            what: "cannot find the enclos program".into(),
        })?;
        let words = |words: &[&str]| words.iter().map(|w| (*w).into()).collect();
        let args = match unit {
            Unit::Proxy => words(&[
                "proxy",
                "run",
                name.as_str(),
                "--record",
                "--port",
                &record.proxy_port.to_string(),
            ]),
            Unit::Holder => words(&["holder", "run", name.as_str()]),
            Unit::Runtime(service) => words(&["launch", name.as_str(), service.as_str()]),
        };
        let stores = match unit {
            Unit::Holder => &[][..],
            Unit::Proxy | Unit::Runtime(_) => store_env,
        };
        Ok(ServiceUnit {
            label: self.label(name, unit)?,
            program: exe,
            args,
            log: self.log_file(name, unit),
            env: self
                .layout
                .env()
                .into_iter()
                .chain(stores.iter().cloned())
                .collect(),
            stop_timeout: STOP_TIMEOUT,
            owner: Owner::Sandbox,
        })
    }

    /// Installs the sandbox's services, but `kept`, which stays as it runs,
    /// and, given `only`, those of `only.wanted` alone that are not
    /// installed under the lock, and `only.replace` as
    /// [`Engine::replace_holding`] finds it, provided the record still says
    /// `only.state`: else nothing, and `None`. Given `only`, each is
    /// installed on its own, the sessions it replaces ended first for it
    /// alone, and those refused or not asked are told back in `only.failed`
    /// ([`Engine::put_back_services`]); a namespace holder among them is
    /// looked at and installed in the holder turn alone. Given `hold_paused`,
    /// the runtime services a pause record holds down are left out
    /// ([`Engine::held_by_pause`]), neither installed nor said failed. `trace` keeps what the undo of
    /// a failed install needs.
    fn install_services(
        &self,
        by: &Actor,
        name: &SandboxName,
        kept: Option<&ServiceLabel>,
        only: Option<&Only<'_>>,
        hold_paused: bool,
        trace: &RefCell<Trace>,
    ) -> Result<Option<SandboxStarted>> {
        let view = self.policy(name)?;
        let lock = self.state.lock()?;
        let record = self.record(name)?;
        let seen = record.state.clone();
        trace.borrow_mut().seen = Some(seen.clone());
        let holder = self.label(name, Unit::Holder)?;
        // Held to the end of the install, when a put-back may install or
        // remove a namespace holder: a session's `ensure_holder` looks and
        // installs in it too, outside the state lock, and the two finding
        // none would install one each, the second replacing the first,
        // which a session may have joined meanwhile (ADR 0039). Taken
        // without waiting, as the state lock is held: another holding it is
        // making sure of one, so none is installed or removed here.
        let turn = match only {
            Some(o)
                if seen == *o.state
                    && (o.wanted.contains(&holder) || o.replace == Some(&holder)) =>
            {
                Some(self.holder_turn(name, false))
            }
            _ => None,
        };
        // Under the lock, before its entry: what another command decided
        // since the caller looked stands, and leaves nothing to record.
        let mut wanted = None;
        if let Some(only) = only {
            if seen != *only.state {
                return Ok(None);
            }
            let mut asked: Vec<ServiceLabel> = only.wanted.to_vec();
            let mut replace = only.replace;
            let declined = match &turn {
                Some(Ok(None)) => Some(
                    "another command of the sandbox, such as a session starting, was making sure of its namespace holder at the same time, so none was installed or removed here, as one installed by each would replace the other".to_owned(),
                ),
                Some(Err(e)) => Some(format!(
                    "the namespace holder's turn could not be taken ({e}), so none was installed or removed here"
                )),
                Some(Ok(Some(_))) | None => None,
            };
            if let Some(why) = declined {
                asked.retain(|l| *l != holder);
                replace = replace.filter(|l| **l != holder);
                only.failed.borrow_mut().push(NotPutBack {
                    label: holder.clone(),
                    why,
                    asked: false,
                    declared: true,
                });
            }
            let now = self.installed_labels(name)?;
            let (there, mut absent): (Vec<ServiceLabel>, Vec<ServiceLabel>) =
                asked.into_iter().partition(|l| now.contains(l));
            *only.skipped.borrow_mut() = there;
            if let Some(one) = replace {
                match self.replace_holding(&lock, by, &record, one, &now, *one == holder) {
                    Replaced::Install => absent.push(one.clone()),
                    Replaced::Left(why) => *only.left.borrow_mut() = Some((one.clone(), why)),
                }
            }
            // None left to install, none declined, and none left in a state
            // not seen running: no start to record, and the record stays as
            // the other command left it.
            if absent.is_empty() && only.undone().is_none() {
                return Ok(Some(SandboxStarted::default()));
            }
            wanted = Some(absent);
        }
        let wanted = wanted.as_deref();
        let started = self.write_holding(
            lock,
            by,
            "sandbox start",
            Some(name.to_string()),
            // Its entry lists what the sandbox runs with not enforced (ADR
            // 0038).
            |started: &SandboxStarted| {
                let note = super::unenforced::not_enforced_note(&started.not_enforced);
                match only.and_then(Only::undone) {
                    None => Outcome::ok(format!("{}{note}", joined(&started.labels))),
                    Some(undone) => Outcome::failed(format!(
                        "installed {}; {undone}{note}",
                        joined(&started.labels),
                    )),
                }
            },
            |lock| {
                let mut record = self.record(name)?;
                let at = format!("at policy v{}", view.version.version);
                let not_enforced =
                    self.record_acceptances(lock, by, name, &view.snapshot.policy, &at)?;
                let installed = (|| -> Result<Vec<ServiceLabel>> {
                    // A put-back is to install again each that step 6
                    // removed, which may be one installed under the
                    // sandbox's prefix that its runtime no longer declares
                    // (`installed_labels`): this enclos has no unit to
                    // build for it. It is named as not put back, never
                    // dropped, so that the sandbox is recorded failed and
                    // the person told to put its services back before the
                    // next update.
                    if let (Some(only), Some(wanted)) = (only, wanted) {
                        let declared = self
                            .units(&record)
                            .into_iter()
                            .map(|u| self.label(name, u))
                            .collect::<Result<Vec<_>>>()?;
                        for label in wanted.iter().filter(|l| !declared.contains(l)) {
                            only.failed.borrow_mut().push(NotPutBack {
                                label: label.clone(),
                                why: "the sandbox's runtime no longer declares it, so enclos has no unit to install for it".to_owned(),
                                asked: false,
                                declared: false,
                            });
                        }
                    }
                    self.backend_of(name)?;
                    let store_env =
                        self.service_store_env(&self.policy(name)?.snapshot.policy)?;
                    let mut units: Vec<(Unit, ServiceUnit)> = Vec::new();
                    for unit in self.units(&record) {
                        let service = self.service_unit(&record, unit, &store_env)?;
                        let chosen = Some(&service.label) != kept
                            && wanted.is_none_or(|wanted| wanted.contains(&service.label));
                        if chosen {
                            units.push((unit, service));
                        }
                    }
                    if hold_paused {
                        let held = self.held_by_pause(lock, by, &record)?;
                        units.retain(|(_, s)| !held.contains(&s.label));
                    }
                    self.create_logs_dir(name)?;
                    let Some(only) = only else {
                        // A namespace holder is looked at again and
                        // installed in the holder turn, held to the end of
                        // the installs: this start's checks found none
                        // answering, and since then, outside the lock, a
                        // session's `ensure_holder` may have installed one
                        // and joined it. Installing over that one would end
                        // its network namespace and split the sandbox (ADR
                        // 0039), so one there now is left as it is, and so is
                        // one installed while the turn is held elsewhere,
                        // which is waited for: the turn is the innermost
                        // lock, as nothing holding it waits for the state
                        // lock.
                        let mut turn = None;
                        if units.iter().any(|(u, _)| *u == Unit::Holder) {
                            turn = self.holder_turn(name, true)?;
                            if self.holder_there(&record)? {
                                units.retain(|(u, _)| *u != Unit::Holder);
                                trace.borrow_mut().kept.push(holder.clone());
                            }
                        }
                        // A proxy `connect` started would hold the port the
                        // service needs, and what a runtime service left
                        // running would run beside the new one.
                        self.stop_sessions(
                            lock,
                            name,
                            |s| matches!(s.kind, SessionKind::Proxy | SessionKind::Service),
                            &format!(
                                "`enclos sandbox start` stopped there. End what still runs, then run `enclos sandbox start {name}` again"
                            ),
                            &mut Vec::new(),
                        )?;
                        for (_, unit) in &units {
                            // Asked, it may be installed in part when it
                            // fails.
                            trace.borrow_mut().attempted.push(unit.label.clone());
                            self.install(unit)?;
                        }
                        drop(turn);
                        return Ok(units.into_iter().map(|(_, u)| u.label).collect());
                    };
                    // A put-back installs each on its own: one refused, or
                    // whose sessions cannot be ended first, keeps none of
                    // the others from being put back, and none it installed
                    // is removed for it, as each can run without the others
                    // (a runtime service waits for its proxy). The one
                    // refused is left as it is, maybe installed in part,
                    // never stopped: `sandbox start` replaces it.
                    let mut done = Vec::new();
                    for (unit, service) in &units {
                        let label = &service.label;
                        let not_put_back = |why: String, asked: bool| NotPutBack {
                            label: label.clone(),
                            why,
                            asked,
                            declared: true,
                        };
                        // In the holder turn, taken before the listing: one
                        // installed or answering now, by a first session,
                        // may hold that session, and replacing it would split
                        // the sandbox (ADR 0039).
                        if *label == holder {
                            match self.holder_there(&record) {
                                Ok(false) => {}
                                Ok(true) => {
                                    only.skipped.borrow_mut().push(label.clone());
                                    continue;
                                }
                                Err(e) => {
                                    only.failed.borrow_mut().push(not_put_back(
                                        format!(
                                            "whether a namespace holder was installed meanwhile could not be told ({e}), so none was installed"
                                        ),
                                        false,
                                    ));
                                    continue;
                                }
                            }
                        }
                        // What this one replaces, and it alone: a proxy
                        // `connect` started would hold the port the proxy
                        // service needs, and what a runtime service left
                        // running would run beside the new one. A service
                        // left as it is keeps its sessions, and a `connect`'s
                        // proxy beside one stopped by hand is the person's.
                        let replaced = |s: &crate::model::session::SessionRecord| match unit {
                            Unit::Proxy => s.kind == SessionKind::Proxy,
                            Unit::Runtime(service) => {
                                s.kind == SessionKind::Service
                                    && s.service.as_deref() == Some(service.as_str())
                            }
                            Unit::Holder => false,
                        };
                        if let Err(e) =
                            self.stop_sessions(lock, name, replaced, "it was not installed again", &mut Vec::new())
                        {
                            only.failed
                                .borrow_mut()
                                .push(not_put_back(e.to_string(), false));
                            continue;
                        }
                        trace.borrow_mut().attempted.push(label.clone());
                        match self.install(service) {
                            Ok(()) => {
                                trace.borrow_mut().accepted.push(label.clone());
                                done.push(label.clone());
                            }
                            Err(e) => only
                                .failed
                                .borrow_mut()
                                .push(not_put_back(e.to_string(), true)),
                        }
                    }
                    Ok(done)
                })();
                // A put-back is whole only when each it was to put back is
                // installed, or seen running: one refused, not asked, not
                // declared, or left in a state not seen running (still
                // being stopped, unreadable, not removed) records the
                // sandbox failed and awaiting a whole start
                // ([`not_all_put_back`]), so that an update is refused
                // until it is put back as a whole, whatever session starts
                // meanwhile. So does one that failed part way, as what step
                // 6 removed is not all back.
                record.state = match (&installed, only, only.and_then(Only::undone)) {
                    // A whole start over a sandbox awaiting one keeps that
                    // until its audit entry is closed too, and records it
                    // running only then (below): a start that fails at any
                    // point repairs nothing, and its undo finds the record
                    // as it left it.
                    (Ok(_), None, None) if awaits_repair(&record.state) => record.state.clone(),
                    (Ok(_), _, None) => SandboxState::Running,
                    (Ok(_), _, Some(undone)) => not_all_put_back(&format!("start failed: {undone}")),
                    (Err(e), Some(_), _) => not_all_put_back(&format!("start failed: {e}")),
                    // A whole start that failed repaired nothing: a sandbox
                    // that awaited one still does, whatever it left.
                    (Err(e), None, _) => {
                        failed_keeping_repair(&record.state, format!("start failed: {e}"))
                    }
                };
                self.state.put(lock, &record)?;
                trace.borrow_mut().written = Some(record.state.clone());
                Ok(SandboxStarted {
                    labels: installed?,
                    not_enforced,
                })
            },
        )?;
        // The whole start succeeded, its entry closed: what awaited it no
        // longer does. A record that cannot be written leaves the sandbox
        // awaiting a whole start, and this start fails, its undo removing
        // what it installed, as for any other failure.
        if only.is_none() && awaits_repair(&seen) {
            let lock = self.state.lock()?;
            let mut record = self.record(name)?;
            if record.state == seen {
                record.state = SandboxState::Running;
                self.state.put(&lock, &record)?;
            }
        }
        Ok(Some(started))
    }

    /// Removes every service of the sandbox installed now but those `kept`, the
    /// proxy last; `stop_sandbox` calls this first, keeping none, and
    /// `start_sandbox` before it installs and after a failed install, keeping
    /// a namespace holder that answers, as `why` says.
    ///
    /// Outside the lock, which a runtime service told to end needs to
    /// record its end, so two audit entries surround the removal: one
    /// naming what is about to be removed, closed before the first removal,
    /// then one saying what was removed and what is left. Nothing is written
    /// when none is installed. If the first entry cannot be written, this
    /// fails without removing anything, unless `if_unrecorded` says to go
    /// on. If the second cannot be written, the first still shows the
    /// removal began, and the [`Removal`] says why the result is not
    /// recorded.
    pub(super) fn remove_services(
        &self,
        by: &Actor,
        name: &SandboxName,
        why: &str,
        if_unrecorded: IfUnrecorded,
        kept: &[ServiceLabel],
    ) -> Result<Removal> {
        self.remove_services_where(
            by,
            name,
            why,
            if_unrecorded,
            |l| !kept.contains(l),
            None,
            None,
        )
    }

    /// [`Engine::remove_services`] for those installed now that `chosen`
    /// picks, every other staying as it is: the choice is made on the
    /// listing the removal reads, so one installed since the caller last
    /// looked is chosen or not as any other. Given `still`, asked once
    /// that listing found some to remove and before anything is written or
    /// stopped, a reason from it fails the removal with none asked.
    ///
    /// Given `keep_holder`, the sandbox's namespace holder, when chosen, is
    /// stopped only in its holder turn, and only when `keep_holder`, asked
    /// in that turn just before, gives no reason to keep it: a session's
    /// `ensure_holder` installs one in that turn, outside the state lock,
    /// and joins it once it answers (ADR 0039). One kept is not stopped, and
    /// the entry closing the removal says so and why. Nothing waits for the
    /// state lock while the turn is held: the entries are written before it
    /// is taken and after it is let go.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn remove_services_where(
        &self,
        by: &Actor,
        name: &SandboxName,
        why: &str,
        if_unrecorded: IfUnrecorded,
        chosen: impl Fn(&ServiceLabel) -> bool,
        still: Option<&dyn Fn() -> std::result::Result<(), String>>,
        keep_holder: Option<&dyn Fn() -> Option<String>>,
    ) -> Result<Removal> {
        let holder = self.label(name, Unit::Holder)?;
        let mut labels = self.installed_labels(name)?;
        labels.retain(|l| chosen(l));
        if labels.is_empty() {
            return Ok(Removal {
                labels,
                removed: 0,
                failed: None,
                unrecorded: None,
            });
        }
        if let Some(Err(reason)) = still.map(|still| still()) {
            return Err(Error::Session {
                what: format!(
                    "{} installed, as {reason}: no stop was asked, so what is installed stays as it is",
                    joined(&labels)
                ),
            });
        }
        let target = Some(name.to_string());
        let message = format!("removing {} {why}", joined(&labels));
        let begun = self.note(by, "services remove", target.clone(), Outcome::ok(message));
        if if_unrecorded == IfUnrecorded::Stop {
            begun?;
        }
        let mut failed = None;
        // The namespace holder left installed in its turn, and why: taken
        // out of `labels`, which then holds those asked to stop.
        let mut kept = None;
        let mut i = 0;
        while i < labels.len() {
            let stopped = match keep_holder.filter(|_| labels[i] == holder) {
                None => self.services.stop(&labels[i]),
                Some(keep) => {
                    let turn = self.holder_turn(name, true);
                    let why = match &turn {
                        Err(e) => Some(format!("its turn could not be taken ({e})")),
                        Ok(_) => keep(),
                    };
                    if let Some(why) = why {
                        kept = Some((labels.remove(i), why));
                        continue;
                    }
                    let stopped = self.services.stop(&labels[i]);
                    drop(turn);
                    stopped
                }
            };
            if let Err(e) = stopped {
                failed = Some((i, e));
                break;
            }
            i += 1;
        }
        let left = match &kept {
            Some((label, why)) => format!("; left {label} installed: {why}"),
            None => String::new(),
        };
        // A stop that failed may have done part of its work (systemd can
        // delete the unit file and then fail at `daemon-reload`), so that
        // one is said to be unknown. Those after it were asked no stop,
        // which is all this says of them: the listing it read is no proof
        // of what is installed now, as another command may have removed
        // or installed one since.
        let outcome = match &failed {
            None => Outcome::ok(format!("removed {}{left}", joined(&labels))),
            Some((i, e)) => {
                let (done, rest) = labels.split_at(*i);
                let at = &labels[*i];
                Outcome::failed(format!(
                    "removed {}; could not remove {at}: {e}; whether {at} is still installed is not known; not asked to stop: {}{left}",
                    joined(done),
                    joined(&rest[1..])
                ))
            }
        };
        // When the first entry was not written either, this one still
        // records the whole removal.
        let unrecorded = self.note(by, "services removed", target, outcome).err();
        let removed = failed.as_ref().map_or(labels.len(), |(i, _)| *i);
        Ok(Removal {
            labels,
            removed,
            failed: failed.map(|(_, e)| e),
            unrecorded,
        })
    }

    /// Whether the sandbox was started, so services of it are installed,
    /// running or not: its proxy's or its runtime's. A namespace holder
    /// alone does not count, as the first session of a sandbox that was
    /// never started installs it (ADR 0039).
    pub(super) fn has_services(&self, name: &SandboxName) -> Result<bool> {
        let holder = self.label(name, Unit::Holder)?;
        Ok(self.installed_labels(name)?.iter().any(|l| *l != holder))
    }

    /// For each path of `runtime update` that installs its runtime services
    /// again (step 9, step 6's put-back, the put-back of what an agent's
    /// command paused), under the state `lock` its install is made under:
    /// the labels of the sandbox's runtime services that a host
    /// or sandbox pause record in force now holds down (ADR 0079), which are
    /// not installed. Held is a member whose row is not released, or one
    /// with no row while the pause covers every sandbox. Each held is
    /// recorded owed to that pause, beside the services the start installs
    /// that stay running (the proxy, the namespace holder), so that
    /// `sandbox resume` installs it. A pause asked while an update runs
    /// records its coverage all the same ([`Engine::pause_sandboxes`]), an
    /// empty row when no runtime service is installed then.
    pub(super) fn held_by_pause(
        &self,
        lock: &StateLock,
        by: &Actor,
        record: &SandboxRecord,
    ) -> Result<Vec<ServiceLabel>> {
        let name = &record.name;
        let Some(host) = self.state.host_pause()? else {
            return Ok(Vec::new());
        };
        let row = self.state.sandbox_pause(name)?;
        let held = match &row {
            Some(row) => row.released.is_none(),
            None => host.pause_all,
        };
        if !held {
            return Ok(Vec::new());
        }
        let mut runtime = Vec::new();
        let mut others = Vec::new();
        for unit in self.units(record) {
            let label = self.label(name, unit)?;
            match unit {
                Unit::Runtime(_) => runtime.push(label),
                Unit::Proxy | Unit::Holder => others.push(label.to_string()),
            }
        }
        if runtime.is_empty() {
            return Ok(runtime);
        }
        let at = crate::model::now();
        let mut owed = crate::model::pause::SandboxPauseRecord {
            sandbox: name.clone(),
            labels: Vec::new(),
            kept: others,
            released: None,
            at,
            by: by.clone(),
        };
        if let Some(row) = row {
            owed.labels = row.labels;
            owed.at = row.at;
            owed.by = row.by;
        }
        for label in &runtime {
            let label = label.to_string();
            if !owed.labels.contains(&label) {
                owed.labels.push(label);
            }
        }
        self.state.put_sandbox_pause(lock, &owed, at)?;
        Ok(runtime)
    }

    /// Whether the sandbox's service `unit` is installed, running or not.
    pub(super) fn unit_installed(&self, name: &SandboxName, unit: Unit) -> Result<bool> {
        let label = self.label(name, unit)?;
        Ok(self.installed_labels(name)?.contains(&label))
    }

    /// Each installed service of the sandbox and whether it runs.
    pub fn service_status(&self, name: &SandboxName) -> Result<Vec<(ServiceLabel, ServiceStatus)>> {
        self.installed_labels(name)?
            .into_iter()
            .map(|l| {
                let status = self.services.status(&l)?;
                Ok((l, status))
            })
            .collect()
    }

    /// Whether the sandbox's proxy records itself as running within `wait`:
    /// a service manager starts it after `start_sandbox` returns, and a
    /// proxy that cannot take its port never does (`enclos logs` says why).
    pub fn proxy_started(&self, name: &SandboxName, wait: Duration) -> Result<bool> {
        self.require_sandbox(name)?;
        let start = Instant::now();
        loop {
            if self.proxy_runs(name)? {
                return Ok(true);
            }
            if start.elapsed() >= wait {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The service logs of a sandbox, the proxy's first.
    pub fn log_files(&self, name: &SandboxName) -> Result<Vec<PathBuf>> {
        self.require_sandbox(name)?;
        let logs = self.logs_dir(name);
        let entries = match std::fs::read_dir(&logs) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(LayoutError::Io { path: logs, source }.into()),
        };
        let proxy = self.log_file(name, Unit::Proxy);
        let mut files = Vec::new();
        for entry in entries {
            let path = entry
                .map_err(|source| LayoutError::Io {
                    path: logs.clone(),
                    source,
                })?
                .path();
            if path.extension().is_some_and(|x| x == "log") {
                files.push(path);
            }
        }
        files.sort_by_key(|p| (*p != proxy, p.clone()));
        Ok(files)
    }

    /// [`Engine::log_files`] to show the last `lines` lines of each: before
    /// one that holds fewer, as after it was emptied for its size, the file
    /// that keeps what it held before (`service::log`).
    pub fn log_files_for(&self, name: &SandboxName, lines: usize) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for log in self.log_files(name)? {
            let older = crate::service::log::older(&log);
            if older.is_file() && crate::service::log::holds_fewer(&log, lines) {
                files.push(older);
            }
            files.push(log);
        }
        Ok(files)
    }
}

/// How the reason begins of a sandbox recorded failed because a put-back
/// after a failed step 6 of `runtime update` left services it ran missing,
/// or in a state not seen running ([`not_all_put_back`]).
pub(super) const NOT_ALL_PUT_BACK: &str =
    "runtime update failed: its services were not all put back";

/// The state recorded when a put-back after a failed step 6 left services
/// the sandbox ran missing or in doubt, `why`. Only a whole `sandbox start`,
/// which installs its services as a whole and records it running, or a
/// `sandbox stop` replaces it: a session's start keeps it
/// ([`awaits_repair`]), so the next update refuses the sandbox while
/// services of it are installed, however many sessions ran since.
pub(super) fn not_all_put_back(why: &str) -> SandboxState {
    SandboxState::Failed {
        reason: format!("{NOT_ALL_PUT_BACK} ({why})"),
    }
}

/// Whether `state` is one [`not_all_put_back`] recorded: the sandbox's
/// services wait to be put back as a whole, and no session's start or
/// failure records anything over it.
pub(super) fn awaits_repair(state: &SandboxState) -> bool {
    matches!(state, SandboxState::Failed { reason } if reason.starts_with(NOT_ALL_PUT_BACK))
}

/// The failure `reason` recorded over `before`: one that awaits a whole
/// start ([`awaits_repair`]) keeps that, with `reason` after it, as only a
/// whole start or a stop that succeeds repairs it; any other is replaced.
pub(super) fn failed_keeping_repair(before: &SandboxState, reason: String) -> SandboxState {
    match before {
        SandboxState::Failed { reason: kept } if awaits_repair(before) => SandboxState::Failed {
            reason: format!("{kept}; then {reason}"),
        },
        _ => SandboxState::Failed { reason },
    }
}

/// What `remove_services` does when the entry opening a removal cannot be
/// written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IfUnrecorded {
    /// Removes nothing and fails: the command changes nothing.
    Stop,
    /// Removes the services anyway, when none may stay installed.
    RemoveAnyway,
}

/// What [`Engine::put_back_services`] is to put back after a failed step 6
/// of `runtime update`.
pub(super) struct PutBackPlan<'a> {
    /// Those that ran before step 6, that it removed, and that were gone
    /// when the caller read: each is installed again unless one is installed
    /// by then.
    pub absent: &'a [ServiceLabel],
    /// The one whose stop failed and that read stopped or being stopped:
    /// asked again under the lock, and installed again only if it is gone
    /// or stopped by then.
    pub replace: Option<&'a ServiceLabel>,
    /// The one whose stop failed and that is still installed, when whether
    /// that stop ended it could not be told, and why: left as it is, and
    /// the sandbox recorded failed, as it may not run.
    pub unsure: Option<&'a (ServiceLabel, ServiceError)>,
    /// The record's state as the caller read it, before deciding.
    pub state: &'a SandboxState,
}

/// What [`Engine::put_back_services`] did.
#[derive(Debug)]
pub(super) enum PutBackStart {
    /// The record no longer said what the caller read, under the lock: a
    /// lifecycle command ran since. Nothing was installed or recorded.
    Overtaken,
    /// It installed `started`; `meanwhile` were installed by another
    /// command, and were left as they are; `left` is
    /// [`PutBackPlan::replace`] when it was left as it is, and why;
    /// `failed` those whose install was refused or not asked, and why,
    /// each left as it is, and the sandbox recorded failed.
    Installed {
        started: SandboxStarted,
        meanwhile: Vec<ServiceLabel>,
        left: Option<(ServiceLabel, LeftAsItIs)>,
        failed: Vec<NotPutBack>,
    },
    /// It asked the manager to install some, then failed (`error`): the
    /// sandbox's record or the audit entry of its start could not be
    /// written. The manager took the install of `accepted`, `left` is as
    /// in [`PutBackStart::Installed`], and `failed` were refused or not
    /// asked, each left as it is. `recorded` is the state it wrote to the
    /// record, when it did, so `error` is the audit entry's; `None` when
    /// the record was not written, which still says what it said before.
    FailedAfterInstalls {
        error: Error,
        accepted: Vec<ServiceLabel>,
        left: Option<(ServiceLabel, LeftAsItIs)>,
        failed: Vec<NotPutBack>,
        recorded: Option<SandboxState>,
    },
    /// It failed (`error`) before it asked the manager to install any,
    /// after it found [`PutBackPlan::replace`] under the lock and left it
    /// as `left` says: removed, maybe, with the audit entry of that removal
    /// not closed ([`LeftAsItIs::RemovedUnrecorded`]), which is said.
    NoneInstalled {
        error: Error,
        left: (ServiceLabel, LeftAsItIs),
    },
}

/// One [`Engine::put_back_services`] did not install, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NotPutBack {
    pub label: ServiceLabel,
    pub why: String,
    /// Whether the manager was asked to install it: one it refused may be
    /// installed in part. One not asked (its sessions could not be ended
    /// first, or a namespace holder was left to another command) is as it
    /// was.
    pub asked: bool,
    /// Whether the sandbox's runtime still declares it, so that `sandbox
    /// start` installs it. One installed under the sandbox's prefix by an
    /// earlier enclos, or for a service its runtime no longer declares, has
    /// no unit this enclos can build: it is never installed again.
    pub declared: bool,
}

/// Why [`PutBackPlan::replace`] was left as it is, not installed again.
#[derive(Debug)]
pub(super) enum LeftAsItIs {
    /// The manager reports it running when asked again under the lock, or,
    /// a namespace holder, it answers: the stop of it that failed may not
    /// have ended it, or another command or the manager started it again,
    /// which cannot be told apart. It is not stopped again.
    Runs,
    /// The manager still reports it being stopped: no stop is asked again.
    StillStopping,
    /// What it does could not be read: it is not taken for stopped.
    CannotTell(ServiceError),
    /// It read stopped, and its removal before the install failed, or its
    /// entry opening the removal could not be written, so none was asked.
    NotRemoved(Box<Error>),
    /// It read stopped and was removed, but the audit entry saying so could
    /// not be closed: it is not installed again, so that no install follows
    /// a removal the audit log does not record.
    RemovedUnrecorded(Box<Error>),
}

impl LeftAsItIs {
    /// Why the one left as it is may not run, as the sandbox's record and
    /// its start's audit entry say it; `None` when it was seen running.
    pub(super) fn unresolved(&self) -> Option<String> {
        match self {
            LeftAsItIs::Runs => None,
            LeftAsItIs::StillStopping => Some("still being stopped".to_owned()),
            LeftAsItIs::CannotTell(e) => Some(format!("what it does could not be read: {e}")),
            LeftAsItIs::NotRemoved(e) => Some(format!("its unit could not be removed first: {e}")),
            LeftAsItIs::RemovedUnrecorded(e) => Some(format!(
                "its unit was removed, then the audit entry of its removal could not be closed ({e}), so it was not installed again"
            )),
        }
    }
}

/// What [`Engine::replace_holding`] found.
enum Replaced {
    /// Gone, or stopped and removed: to be installed.
    Install,
    /// Left as it is.
    Left(LeftAsItIs),
}

/// What [`Engine::install_services`] installs for
/// [`Engine::put_back_services`], and what it tells back.
struct Only<'a> {
    wanted: &'a [ServiceLabel],
    replace: Option<&'a ServiceLabel>,
    unsure: Option<&'a (ServiceLabel, ServiceError)>,
    state: &'a SandboxState,
    /// Those of `wanted` installed already under the lock, or a namespace
    /// holder found there in its turn, left alone.
    skipped: &'a RefCell<Vec<ServiceLabel>>,
    /// `replace` left as it is, and why.
    left: &'a RefCell<Option<(ServiceLabel, LeftAsItIs)>>,
    /// Those whose install was refused, or not asked, and why.
    failed: &'a RefCell<Vec<NotPutBack>>,
}

impl Only<'_> {
    /// What this put-back leaves undone, as the sandbox's record and its
    /// start's audit entry say it: those refused or not asked, then
    /// `replace` when it was left in a state not seen running, then `unsure`.
    /// `None` when every one is installed or seen running.
    fn undone(&self) -> Option<String> {
        let failed = self.failed.borrow();
        let mut parts = Vec::new();
        if !failed.is_empty() {
            parts.push(not_installed(&failed));
        }
        if let Some((label, why)) = &*self.left.borrow()
            && let Some(why) = why.unresolved()
        {
            parts.push(format!("left {label} as it is ({why})"));
        }
        if let Some((label, e)) = self.unsure {
            parts.push(format!(
                "left {label} as it is (whether the update stopped it could not be told: {e})"
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// What [`Engine::start_checks`] found.
struct StartChecks {
    /// The namespace holder that answers, which the start keeps.
    kept: Option<ServiceLabel>,
    /// Whether a namespace holder was installed when the start listed,
    /// before it asked whether one answers; `false` when not listed.
    holder_installed: bool,
}

/// What an install did, for the undo of a failed one.
#[derive(Debug, Default)]
struct Trace {
    /// The record's state under the install's lock, before it changed it.
    seen: Option<SandboxState>,
    /// The state the install recorded, once it did.
    written: Option<SandboxState>,
    /// Each it asked the manager to install, in order, the one that failed
    /// included: a put-back that fails after asking names these, which it
    /// leaves as they are.
    attempted: Vec<ServiceLabel>,
    /// Those of `attempted` whose install the manager took, in order.
    accepted: Vec<ServiceLabel>,
    /// A namespace holder a whole start found there in its turn, installed
    /// by another command since the start's checks, and left as it is: its
    /// undo leaves it too, as a session may have joined it (ADR 0039).
    kept: Vec<ServiceLabel>,
}

/// What `remove_services` did.
pub(super) struct Removal {
    /// The services installed when it began that it chose, the proxy last,
    /// but a namespace holder it left installed in its turn.
    pub labels: Vec<ServiceLabel>,
    /// How many of `labels`, from the first, it removed: their stops were
    /// done. All of them unless one failed.
    pub removed: usize,
    /// The removal that failed, of `labels[removed]`, which may have done
    /// part of its work, so whether that one is still installed is not
    /// known; it asked no stop of those after it, which says nothing of
    /// whether they are installed now.
    pub failed: Option<ServiceError>,
    /// Why the audit log does not record the removal's result.
    pub unrecorded: Option<Error>,
}

/// The stops a removal asked and how each ended, as its own loop saw them:
/// never inferred from what is installed afterwards, which another command
/// or the person may have changed meanwhile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Stops {
    /// Those whose stop was done, in order: each was removed.
    pub done: Vec<ServiceLabel>,
    /// The one whose stop failed, after `done`: the manager may have taken
    /// it in part (ended its job, removed its unit and failed after). No
    /// stop was asked after it.
    pub failed: Option<ServiceLabel>,
}

impl Removal {
    /// The stops it asked, and how each ended.
    pub fn stops(&self) -> Stops {
        Stops {
            done: self.labels[..self.removed].to_vec(),
            failed: self
                .failed
                .as_ref()
                .and_then(|_| self.labels.get(self.removed).cloned()),
        }
    }

    /// The services removed, or what failed: the removal, its audit entry,
    /// or both.
    pub fn into_result(self) -> Result<Vec<ServiceLabel>> {
        match (self.failed, self.unrecorded) {
            (None, None) => Ok(self.labels),
            (Some(e), None) => Err(e.into()),
            (failed, Some(audit)) => Err(Error::Unrecorded {
                what: match failed {
                    None => format!("removed {}", joined(&self.labels)),
                    Some(e) => e.to_string(),
                },
                audit: Box::new(audit),
            }),
        }
    }
}

/// Those a put-back did not install, and why, as its audit entry and the
/// sandbox's record say them: `could not install a (why); did not install
/// b (why)`, the second for one the manager was not asked to install.
fn not_installed(refused: &[NotPutBack]) -> String {
    refused
        .iter()
        .map(|n| match n.asked {
            true => format!("could not install {} ({})", n.label, n.why),
            false => format!("did not install {} ({})", n.label, n.why),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Labels as an audit message lists them: `a, b`, or `none`.
fn joined(labels: &[ServiceLabel]) -> String {
    if labels.is_empty() {
        return "none".to_owned();
    }
    labels
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_units_are_the_proxy_then_each_declared_service() {
        use crate::runtime::SandboxCommand;
        let service = |name| RuntimeService {
            name: ServiceName::new(name),
            command: SandboxCommand::from_words(&["x"]),
            restart: None,
        };
        assert_eq!(Engine::units_for(&[], false), [Unit::Proxy]);
        assert_eq!(
            Engine::units_for(&[service("mail"), service("gateway")], false),
            [
                Unit::Proxy,
                Unit::Runtime(ServiceName::new("mail")),
                Unit::Runtime(ServiceName::new("gateway")),
            ]
        );
        // A sandbox whose sessions join a namespace holder has one, before
        // its runtime's services, also with none of those.
        assert_eq!(Engine::units_for(&[], true), [Unit::Proxy, Unit::Holder]);
        assert_eq!(
            Engine::units_for(&[service("gateway")], true),
            [
                Unit::Proxy,
                Unit::Holder,
                Unit::Runtime(ServiceName::new("gateway")),
            ]
        );
    }

    #[test]
    fn the_stop_timeout_covers_both_grace_periods_and_recording_the_end() {
        assert!(STOP_TIMEOUT > 2 * STOP_GRACE + END_WAIT);
    }

    /// launchd kills a runtime service's job at its `ExitTimeOut`, the stop
    /// timeout; `stop` waits for it to be gone at least that long.
    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_waits_for_a_stop_longer_than_the_stop_timeout() {
        assert!(crate::service::launchd::UNLOAD_WAIT > STOP_TIMEOUT);
    }
}
